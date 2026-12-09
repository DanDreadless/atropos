package analysis

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/DanDreadless/atropos/internal/store"
)

// KindLogTimeSetBack: the NTFS transaction log recorded one of a file's
// $STANDARD_INFORMATION times being written with a value earlier than the
// one it replaced, on a file already in place. Unlike the other checks this
// needs no second artefact: the log holds the old value and the new.
//
// Only those set on a file already in place are listed. Read on a Windows
// 11 system volume (8 December 2026), 429 times were set back and none was
// suspicious: 79 were NTFS tunnelling (a file saved by writing a new one
// and renaming it over the old takes the old one's creation time), and
// nearly all the rest were set as the file was written or moved into place
// by installers, updaters, an editor and Windows' own components; whole
// seconds and creation times moved back were common among them. Those are
// counted and stay on the timeline (backdated_as on each event). A program
// dropped and backdated at once looks the same as an extractor; the
// journal, older copies and ShimCache still compare such a file.
const KindLogTimeSetBack = "time-set-back-in-transaction-log"

const (
	logBackAsWritten  = "transaction log times set back as a file was written or moved in (not listed)"
	logBackTunnelling = "transaction log creation times moved back by NTFS tunnelling (not listed)"
)

// logTimeContradictions reads the log's changes to files' times that moved a
// time back on a file already in place.
func logTimeContradictions(s *store.Store, rep *Report, add func(Finding)) error {
	defer func() {
		if n := rep.Compared[logBackAsWritten]; n > 0 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("Of the times the transaction log records being set earlier than they were, %d were set as the file was written or moved into place, as extractors, installers, updaters and copy tools do, and are not listed; a program dropped and backdated at once looks the same. They are on the timeline: search type:$LogFile-times-backdated as-written.", n))
		}
		if n := rep.Compared[logBackTunnelling]; n > 0 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("%d creation times the transaction log records moving back were NTFS giving a file the creation time of the file of the same name it replaced (tunnelling), and are not listed.", n))
		}
	}()
	return s.Stream(store.Query{Text: "source:logfile"}, func(e store.EventRow) error {
		switch e.TSType {
		case "$LogFile-times-updated":
			rep.Compared["transaction log changes to files' times"]++
			return nil
		case "$LogFile-times-backdated":
			rep.Compared["transaction log changes to files' times"]++
		default:
			return nil
		}
		var f map[string]any
		if json.Unmarshal(e.Fields, &f) != nil {
			return nil
		}
		switch f["backdated_as"] {
		case "as-written":
			rep.Compared[logBackAsWritten]++
			return nil
		case "tunnelling":
			rep.Compared[logBackTunnelling]++
			return nil
		}
		names, _ := f["moved_back"].([]any)
		round, _ := f["no_fraction"].([]any)
		var moved []string
		var gap int64
		var fileTime, otherTime string
		for _, n := range names {
			name, _ := n.(string)
			oldS, _ := f["old_"+name].(string)
			newS, _ := f["new_"+name].(string)
			o, oerr := time.Parse(time.RFC3339Nano, oldS)
			nw, nerr := time.Parse(time.RFC3339Nano, newS)
			if oerr != nil || nerr != nil {
				continue
			}
			moved = append(moved, fmt.Sprintf("%s from %s to %s", name, utc(o.UnixNano()), utc(nw.UnixNano())))
			if g := int64(o.Sub(nw) / time.Second); g > gap || fileTime == "" {
				gap, fileTime, otherTime = g, utc(nw.UnixNano()), utc(o.UnixNano())
			}
		}
		if len(moved) == 0 {
			return nil
		}
		createdBack := false
		for _, n := range names {
			if n == "created" {
				createdBack = true
			}
		}
		path := e.Path
		if path == "" {
			if entry, ok := f["entry"].(float64); ok {
				path = fmt.Sprintf("file record %d", int64(entry))
			} else {
				path = "a file whose record is not known"
			}
		}
		summary := fmt.Sprintf("The NTFS transaction log recorded %s's times being set earlier than they were, on a file already in place: %s. A write moves a file's times forward to the present; only setting them moves them back.",
			path, strings.Join(moved, "; "))
		if f["backdated_as"] == nil {
			summary = strings.Replace(summary, ", on a file already in place:", ":", 1) // the file record was not known
		}
		if len(round) > 0 {
			summary += " The new value has no fraction of a second."
		}
		details := map[string]any{"lsn": f["lsn"], "created_moved_back": createdBack, "no_fraction": len(round) > 0}
		if p, ok := f["path_from"]; ok {
			details["path_from"] = p
		}
		if n, ok := f["entry"]; ok {
			details["mft_entry"] = n
		}
		add(Finding{
			Kind: KindLogTimeSetBack, Path: path, Host: e.Host, Summary: summary,
			Caveat:   "Times set as a file is written or moved in (extractors, installers, copy tools) are not listed, but a program can also set a file's times later: synchronisation clients, backup and restore tools, and an editor or tool that keeps a file's times on purpose. A whole-second value or a creation time moved back is common among those and proves nothing alone. The log holds only the last hours or days of a busy volume.",
			FileTime: fileTime, OtherTime: otherTime, GapSeconds: gap,
			EventIDs: []int64{e.ID}, EvidenceIDs: []int64{e.EvidenceID}, Details: details,
		})
		return nil
	})
}
