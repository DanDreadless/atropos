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
// one it replaced. Unlike the other checks this needs no second artefact:
// the log holds the old value and the new.
const KindLogTimeSetBack = "time-set-back-in-transaction-log"

// logTimeContradictions reads the log's changes to files' times that moved a
// time back.
func logTimeContradictions(s *store.Store, rep *Report, add func(Finding)) error {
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
		summary := fmt.Sprintf("The NTFS transaction log recorded %s's times being set earlier than they were: %s. A write moves a file's times forward to the present; only setting them moves them back.",
			path, strings.Join(moved, "; "))
		if len(round) > 0 {
			summary += " The new value has no fraction of a second, which Windows' own clock almost never gives and tools that set times often do."
		}
		details := map[string]any{"lsn": f["lsn"], "created_moved_back": createdBack}
		if p, ok := f["path_from"]; ok {
			details["path_from"] = p
		}
		if n, ok := f["entry"]; ok {
			details["mft_entry"] = n
		}
		add(Finding{
			Kind: KindLogTimeSetBack, Path: path, Host: e.Host, Summary: summary,
			Caveat:   "Programs that keep a file's original times do this: archive extractors and installers (the modified time, and sometimes the creation time, from the archive), copy tools that keep times, and synchronisation clients. A creation time moved back, or a whole-second value, is less usual. The log holds only the last hours or days of a busy volume.",
			FileTime: fileTime, OtherTime: otherTime, GapSeconds: gap, AlsoFlagged: createdBack || len(round) > 0,
			EventIDs: []int64{e.ID}, EvidenceIDs: []int64{e.EvidenceID}, Details: details,
		})
		return nil
	})
}
