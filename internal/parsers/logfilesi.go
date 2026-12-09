package parsers

import (
	"encoding/binary"
	"fmt"
	"strings"
	"time"

	"github.com/DanDreadless/atropos/internal/timeutil"
)

// Changes to a file's $STANDARD_INFORMATION times, from the transaction log.
//
// NTFS logs a change to an attribute held in a file record as "update
// resident value" (operation 0x07 both ways): the record header gives the
// offset of the attribute in the file record and of the change in the
// attribute, the redo data the bytes written, the undo data the bytes they
// replaced. $STANDARD_INFORMATION is the first attribute of every file
// record, at offset 0x38 in the records NTFS 3.1 writes (Windows XP and
// later), and its content starts 0x18 into it with four times: created,
// modified, changed (the file record) and accessed. A change covering
// those bytes is a time being set, with its value before and after: what
// a program setting a file's times leaves behind, which the file table,
// holding only the newest value, does not show.
//
// Which file: the header names the place in $MFT (a cluster, and a 512-byte
// block in it), not the record number. The volume's geometry gives the
// number; a $LogFile on its own gives it too, as the log's own "initialise
// file record" records hold their record numbers (logGeometry).

const (
	opUpdateResidentValue = 0x07
	siRecordOffset        = 0x38 // the first attribute of an NTFS 3.1 file record
	siTimesOffset         = 0x18 // a resident attribute's content, where the times are
)

var siTimeNames = [4]string{"created", "modified", "changed", "accessed"}

// logVolume is what a volume gives the log reader; nil for a $LogFile alone.
type logVolume struct {
	clusterSize, recordSize int64
	dirPath                 func(entry uint64) string // a directory's path
	entryPath               func(entry uint64) string // any record's path as the file table has it now
}

// logGeometry is the cluster and record size that turn a log record's place
// in $MFT into a record number.
type logGeometry struct {
	clusterSize, recordSize int64
	from                    string
}

// inferLogGeometry reads the geometry from the log's own records: each
// "initialise file record" holds the record's number and size, so the
// cluster size is the one that puts every such record where it says it is.
func inferLogGeometry(recs []logRecord) (logGeometry, bool) {
	le := binary.LittleEndian
	votes := map[[2]int64]int{}
	for _, r := range recs {
		if r.redoOp != opInitFileRecord || len(r.redo) < 0x30 || len(r.hdr) < 0x20 || string(r.redo[:4]) != "FILE" {
			continue
		}
		vcn, block := le.Uint64(r.hdr[0x18:]), int64(le.Uint16(r.hdr[0x14:]))
		rs, entry := int64(le.Uint32(r.redo[0x1C:])), int64(le.Uint32(r.redo[0x2C:]))
		if vcn == 0 || vcn > 1<<40 || rs < 256 || rs > 65536 || rs&(rs-1) != 0 {
			continue
		}
		for cs := int64(512); cs <= 2<<20; cs <<= 1 {
			if int64(vcn)*cs+block*512 == entry*rs {
				votes[[2]int64{cs, rs}]++
			}
		}
	}
	var best [2]int64
	for g, n := range votes {
		if n > votes[best] || n == votes[best] && (g[0] < best[0] || g[0] == best[0] && g[1] < best[1]) {
			best = g
		}
	}
	if votes[best] == 0 {
		return logGeometry{}, false
	}
	return logGeometry{best[0], best[1], fmt.Sprintf("worked out from %d of the log's own file records", votes[best])}, true
}

// logEntry is the record number a log record's change is in.
func (g logGeometry) logEntry(r logRecord) (uint64, bool) {
	le := binary.LittleEndian
	if g.recordSize == 0 || len(r.hdr) < 0x20 {
		return 0, false
	}
	vcn, block := le.Uint64(r.hdr[0x18:]), uint64(le.Uint16(r.hdr[0x14:]))
	if vcn > 1<<40 {
		return 0, false
	}
	return (vcn*uint64(g.clusterSize) + block*512) / uint64(g.recordSize), true
}

// siChange is one time of $STANDARD_INFORMATION set from one value to
// another.
type siChange struct {
	field    int
	old, new time.Time
}

// siTimeChanges reads the times an "update resident value" record changes in
// $STANDARD_INFORMATION; partial says some time was covered only in part
// (NTFS leaves out bytes the old and new values share), so its value is not
// known.
func siTimeChanges(r logRecord) (changes []siChange, partial bool) {
	le := binary.LittleEndian
	if r.redoOp != opUpdateResidentValue || r.undoOp != opUpdateResidentValue || len(r.hdr) < 0x14 ||
		le.Uint16(r.hdr[0x10:]) != siRecordOffset {
		return nil, false
	}
	at := int(le.Uint16(r.hdr[0x12:]))
	for i := 0; i < 4; i++ {
		lo := siTimesOffset + 8*i
		hi := lo + 8
		inRedo := lo >= at && hi <= at+len(r.redo)
		inUndo := lo >= at && hi <= at+len(r.undo)
		touches := lo < at+len(r.redo) && hi > at
		if !inRedo || !inUndo {
			if touches {
				partial = true
			}
			continue
		}
		nv, ov := le.Uint64(r.redo[lo-at:]), le.Uint64(r.undo[lo-at:])
		if nv == ov {
			continue
		}
		n, nok := indexTime(nv)
		o, ook := indexTime(ov)
		if !nok || !ook {
			partial = true
			continue
		}
		changes = append(changes, siChange{i, o, n})
	}
	return changes, partial
}

// siChangeEvent is the event for one record's changes. The log has no clock,
// so it is placed at the latest of the old and new values: when times move
// forward, as with any write, that is the change itself; when they are
// moved back, it is the earliest the change can have happened.
func siChangeEvent(ctx *Context, r logRecord, changes []siChange, entry uint64, entryOK bool, path, pathFrom, where string, geo logGeometry, how string) (Event, bool) {
	var latest time.Time
	var parts, back, round []string
	fields := map[string]any{"lsn": r.lsn, "redo_operation": r.redoOp, "undo_operation": r.undoOp,
		"cluster_size": geo.clusterSize, "record_size": geo.recordSize, "geometry_from": geo.from}
	for _, c := range changes {
		name := siTimeNames[c.field]
		for _, t := range []time.Time{c.old, c.new} {
			if t.After(latest) {
				latest = t
			}
		}
		fields["old_"+name] = c.old.Format(time.RFC3339Nano)
		fields["new_"+name] = c.new.Format(time.RFC3339Nano)
		parts = append(parts, fmt.Sprintf("%s %s → %s", name, c.old.Format("2006-01-02 15:04:05.0000000"), c.new.Format("2006-01-02 15:04:05.0000000")))
		if c.new.Before(c.old) {
			back = append(back, name)
		}
		if c.new.Nanosecond() == 0 {
			round = append(round, name)
		}
	}
	typ := "$LogFile-times-updated"
	what := "the log records this file's times being changed"
	if len(back) > 0 {
		typ = "$LogFile-times-backdated"
		what = "the log records this file's times being set earlier than they were (" + strings.Join(back, ", ") + "), as a program setting a file's times does: an extractor or installer keeping an archive's times, a copy keeping the original's, or a timestamp being forged"
		switch how {
		case backdatedTunnelling:
			what = "the log records this file's creation time moving back to that of the file of the same name it replaced in its folder moments before: NTFS does this itself (tunnelling), as when a program saves by writing a new file and renaming it over the old"
		case backdatedAsWritten:
			what += "; it was set just after the file was given its name or its record was written, as extractors, installers and copy tools do (and as a program dropped and backdated at once would)"
		case backdatedInPlace:
			what += "; it was set on a file already in place, not as it was written"
		}
		if how != "" {
			fields["backdated_as"] = how
		}
		fields["moved_back"] = back
	}
	if len(round) > 0 {
		fields["no_fraction"] = round
	}
	fields["changed_times"] = len(changes)
	name := path
	if entryOK {
		fields["entry"] = entry
		if name == "" {
			name = fmt.Sprintf("file record %d", entry)
		}
	}
	if pathFrom != "" {
		fields["path_from"] = pathFrom
	}
	stamp, ok := timeutil.FromTimeNative(latest, "")
	if !ok {
		return Event{}, false
	}
	msg := fmt.Sprintf("%s: %s. %s. The log has no clock: this is the latest of the old and new times, so the change happened then or later", name, strings.Join(parts, "; "), what)
	return Event{Stamp: stamp, Type: typ, Category: CatFileSystem, Source: "logfile", Host: ctx.Host, Path: clean(path),
		Message: trunc(clean(msg), maxMessage), Fields: fields, Ref: fmt.Sprintf("%srecord at offset %d, LSN %d", where, r.offset, r.lsn)}, true
}
