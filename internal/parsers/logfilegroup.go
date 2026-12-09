package parsers

import (
	"fmt"
	"strings"
	"time"

	"github.com/DanDreadless/atropos/internal/timeutil"
)

// The log's operations, read together: NTFS writes a rename as the old name
// removed from its directory and the new name added, for the same file
// record, with no other name of that record between; and a deletion as the
// name removed and then the file record freed ("deallocate file record").
// The separate name events stay on the timeline; these say what they were.

const opDeallocFileRecord = 0x03

type logGroups struct {
	removed map[uint64]logRemoval // by record number: a name removed, its file not yet renamed or freed
	seen    map[string]bool
	// For telling how a time came to be set back: the last name each record
	// was given (or its record written afresh), and the names lately removed
	// from a directory, by directory and name.
	named map[uint64]logNamed
	gone  map[logNameKey]logRemoval
	// The changed time each record was last given, and where in the log.
	changed map[uint64]logChanged
}

type logChanged struct {
	lsn uint64
	at  time.Time
}

type logNamed struct {
	lsn  uint64
	key  logNameKey
	init bool      // the record was written afresh, not given a name
	at   time.Time // the latest of the times its entry held then
}

type logNameKey struct {
	parent uint64
	name   string // as NTFS compares names: case ignored
}

// asWrittenWindow is how far back in the log, in LSN units (eight bytes
// each), a name given to a file or its record being written counts as the
// same act as a time set on it: an extractor, installer or copy tool sets a
// file's times as it writes it, or just after moving it into place. On a
// Windows 11 system volume 411 of 429 times set back were within 2,000 of
// the file's name being added (8 December 2026).
const asWrittenWindow = 2000

// asWrittenSeconds is the same measured by the clock: a time set within this
// long of the file's name being added counts as set as it was written. A
// large file pushes the log on by more than asWrittenWindow while it is
// written: an archive extractor set the times of DLLs of several megabytes
// three seconds after creating them (9 December 2026). The moment a time was
// set is the new changed time NTFS writes with it, so this is used only
// when the changed time moved forward, not when it was set too. NTFS often
// writes the changed time in the record before the one setting a time back
// and leaves it out of that one: then the moment is the changed time
// written just before, within asWrittenWindow in the log.
const asWrittenSeconds = 10 * time.Second

// How a time set back came about, in the event's "backdated_as".
const (
	backdatedTunnelling = "tunnelling"
	backdatedAsWritten  = "as-written"
	backdatedInPlace    = "in-place"
)

type logRemoval struct {
	e    indexEntry
	path string
	lsn  uint64
}

func newLogGroups() *logGroups {
	return &logGroups{removed: map[uint64]logRemoval{}, seen: map[string]bool{}, named: map[uint64]logNamed{}, gone: map[logNameKey]logRemoval{}, changed: map[uint64]logChanged{}}
}

// latestOf is the latest of an entry's four times, where an event read from
// a log with no clock is placed.
func latestOf(e indexEntry) time.Time {
	t := e.created
	for _, x := range []time.Time{e.modified, e.changed, e.accessed} {
		if x.After(t) {
			t = x
		}
	}
	return t
}

// nameRemoved remembers a removal until the next operation on its record.
func (g *logGroups) nameRemoved(e indexEntry, path string, lsn uint64) {
	if e.sequence == 0 {
		return
	}
	if len(g.removed) >= 1<<16 {
		g.removed = map[uint64]logRemoval{} // bounded: a hostile log cannot grow it
	}
	g.removed[e.entry] = logRemoval{e, path, lsn}
}

// forget drops a removal once its record has been written afresh.
func (g *logGroups) forget(entry uint64) { delete(g.removed, entry) }

func nameKey(e indexEntry) logNameKey {
	return logNameKey{e.parentEntry, strings.ToLower(e.name)}
}

// sawName remembers a name added to a record, or its record written afresh.
func (g *logGroups) sawName(e indexEntry, lsn uint64, init bool) {
	if len(g.named) >= 1<<16 {
		g.named = map[uint64]logNamed{} // bounded
	}
	g.named[e.entry] = logNamed{lsn, nameKey(e), init, latestOf(e)}
}

// sawTimes remembers the changed time a record of the log gave a file.
func (g *logGroups) sawTimes(entry, lsn uint64, changes []siChange) {
	for _, c := range changes {
		if c.field == 2 {
			if len(g.changed) >= 1<<16 {
				g.changed = map[uint64]logChanged{} // bounded
			}
			g.changed[entry] = logChanged{lsn, c.new}
		}
	}
}

// sawRemoval remembers a name removed from a directory, with the times its
// index entry held, for tunnelling.
func (g *logGroups) sawRemoval(e indexEntry, lsn uint64) {
	if len(g.gone) >= 1<<16 {
		g.gone = map[logNameKey]logRemoval{} // bounded
	}
	g.gone[nameKey(e)] = logRemoval{e: e, lsn: lsn}
}

// backdatedAs says how a time set back on a file record came about.
// Tunnelling: NTFS gives a file created (or renamed) into a directory the
// creation time of the file of the same name removed from it moments
// before, so a program that saves by writing a new file and renaming it
// over the old keeps the old creation time; the log shows the creation
// time moving back. It is that only when the creation time alone moved,
// the record had just been given the name, the name had been removed from
// another record just before, and the new value is that file's creation
// time exactly. As written: the record was given a name, or written
// afresh, just before (in the log, or by the clock). In place: neither, a
// time set on a file already there.
func (g *logGroups) backdatedAs(entry uint64, lsn uint64, back, all []siChange) string {
	n, ok := g.named[entry]
	if !ok || lsn < n.lsn {
		return backdatedInPlace
	}
	if lsn-n.lsn > asWrittenWindow {
		set, known, inRecord := time.Time{}, false, false
		for _, c := range all {
			if c.field == 2 {
				inRecord = true
				if !c.new.Before(c.old) {
					set, known = c.new, true
				}
			}
		}
		if last, ok := g.changed[entry]; !inRecord && ok && last.lsn <= lsn && lsn-last.lsn <= asWrittenWindow {
			set, known = last.at, true
		}
		if !known || n.at.IsZero() || set.Before(n.at.Add(-time.Second)) || set.Sub(n.at) > asWrittenSeconds {
			return backdatedInPlace
		}
	}
	if len(back) == 1 && back[0].field == 0 && !n.init {
		if r, ok := g.gone[n.key]; ok && r.e.entry != entry && r.lsn <= n.lsn && n.lsn-r.lsn <= asWrittenWindow && r.e.created.Equal(back[0].new) {
			return backdatedTunnelling
		}
	}
	return backdatedAsWritten
}

// nameAdded gives the rename when the record's last name operation was the
// removal of another name.
func (g *logGroups) nameAdded(ctx *Context, e indexEntry, path string, rec logRecord, where string) (Event, bool) {
	old, ok := g.removed[e.entry]
	if !ok || e.sequence == 0 {
		return Event{}, false
	}
	delete(g.removed, e.entry)
	if old.e.sequence != e.sequence || old.e.name == e.name && old.e.parentEntry == e.parentEntry {
		return Event{}, false
	}
	key := "renamed|" + old.e.key() + "|" + e.key()
	if g.seen[key] {
		return Event{}, false
	}
	g.seen[key] = true
	typ, verb := "$LogFile-renamed", "renamed"
	if old.e.parentEntry != e.parentEntry {
		typ, verb = "$LogFile-moved", "moved"
		if old.e.name != e.name {
			verb = "moved and renamed"
		}
	}
	stamp, ok := timeutil.FromTimeNative(latestOf(e), "")
	if !ok {
		return Event{}, false
	}
	fields := map[string]any{"entry": e.entry, "sequence": e.sequence, "old_name": old.e.name, "new_name": e.name,
		"old_parent_entry": old.e.parentEntry, "new_parent_entry": e.parentEntry, "old_path": old.path,
		"removed_lsn": old.lsn, "added_lsn": rec.lsn, "is_dir": e.isDir()}
	msg := fmt.Sprintf("%s %s to %s: the log records the old name removed (LSN %d) and the new one added (LSN %d) for the same file record. The log has no clock: this is the latest of the file's own times, so it happened then or later",
		old.path, verb, path, old.lsn, rec.lsn)
	return Event{Stamp: stamp, Type: typ, Category: CatFileSystem, Source: "logfile", Host: ctx.Host, Path: path,
		Message: trunc(clean(msg), maxMessage), Fields: fields, Ref: fmt.Sprintf("%srecord at offset %d, LSN %d", where, rec.offset, rec.lsn)}, true
}

// freed gives the deletion when a record whose name was just removed is
// freed.
func (g *logGroups) freed(ctx *Context, entry uint64, rec logRecord, where string) (Event, bool) {
	old, ok := g.removed[entry]
	if !ok {
		return Event{}, false
	}
	delete(g.removed, entry)
	key := "deleted|" + old.e.key()
	if g.seen[key] {
		return Event{}, false
	}
	g.seen[key] = true
	stamp, ok := timeutil.FromTimeNative(latestOf(old.e), "")
	if !ok {
		return Event{}, false
	}
	fields := map[string]any{"entry": entry, "sequence": old.e.sequence, "name": old.e.name, "parent_entry": old.e.parentEntry,
		"size": old.e.size, "is_dir": old.e.isDir(), "removed_lsn": old.lsn, "freed_lsn": rec.lsn}
	msg := fmt.Sprintf("%s deleted: the log records its name removed (LSN %d) and its file record freed (LSN %d). The log has no clock: this is the latest of the file's own times, so it happened then or later",
		old.path, old.lsn, rec.lsn)
	return Event{Stamp: stamp, Type: "$LogFile-deleted", Category: CatFileSystem, Source: "logfile", Host: ctx.Host, Path: old.path,
		Message: trunc(clean(msg), maxMessage), Fields: fields, Ref: fmt.Sprintf("%srecord at offset %d, LSN %d", where, rec.offset, rec.lsn)}, true
}
