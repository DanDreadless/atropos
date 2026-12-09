package analysis

import (
	"encoding/json"
	"fmt"
	"sort"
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
// journal, older copies and ShimCache still compare such a file. On a test
// machine with planted timestomps (9 December 2026) the one still in the
// log was listed, and so were times moved back by milliseconds as programs
// rewrote a time they had read a moment before: those are now counted.
const KindLogTimeSetBack = "time-set-back-in-transaction-log"

const (
	logBackAsWritten  = "transaction log times set back as a file was written or moved in (not listed)"
	logBackTunnelling = "transaction log creation times moved back by NTFS tunnelling (not listed)"
	logBackTiny       = "transaction log times moved back by less than a second (not listed)"
)

// logMove is one time the log records moving back.
type logMove struct {
	name     string
	old, new int64
}

// logCand is a time set back on a file in place, before it is named from
// the file table and joined with the changes made to the same file at the
// same moment.
type logCand struct {
	event, evidence int64
	host, path      string
	entry           int64 // -1: not known
	at              int64 // the event's time: the latest of old and new
	moves           []logMove
	lsn             any
	pathFrom        any
	noFraction      bool
	unknownHow      bool // the log did not say which file record, so not how
}

// logFileName is what the file table says of a file record now.
type logFileName struct {
	path, host string
	evidence   int64
	si         map[byte]int64 // M, A, C, B
	flagged    bool
}

// logTimeCandidates reads the log's changes to files' times that moved a
// time back on a file already in place.
func logTimeCandidates(s *store.Store, rep *Report) ([]logCand, error) {
	var out []logCand
	err := s.Stream(store.Query{Text: "source:logfile"}, func(e store.EventRow) error {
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
		at := func(name string) (int64, bool) {
			v, _ := f[name].(string)
			t, err := time.Parse(time.RFC3339Nano, v)
			if err != nil {
				return 0, false
			}
			return t.UnixNano(), true
		}
		c := logCand{event: e.ID, evidence: e.EvidenceID, host: e.Host, path: e.Path, entry: -1, at: e.TSUTC,
			lsn: f["lsn"], pathFrom: f["path_from"], unknownHow: f["backdated_as"] == nil}
		names, _ := f["moved_back"].([]any)
		var most int64
		for _, n := range names {
			name, _ := n.(string)
			o, ok1 := at("old_" + name)
			nw, ok2 := at("new_" + name)
			if !ok1 || !ok2 {
				continue
			}
			c.moves = append(c.moves, logMove{name, o, nw})
			if o-nw > most {
				most = o - nw
			}
		}
		if len(c.moves) == 0 {
			return nil
		}
		// A program rewriting a time it read a moment before moves it back
		// by milliseconds; nobody hides a file's age that way.
		if most < int64(time.Second) {
			rep.Compared[logBackTiny]++
			return nil
		}
		if round, _ := f["no_fraction"].([]any); len(round) > 0 {
			c.noFraction = true
		}
		if n, ok := f["entry"].(float64); ok {
			c.entry = int64(n)
		}
		if len(out) < 1<<16 { // bounded; the findings are capped far below this
			out = append(out, c)
		}
		return nil
	})
	return out, err
}

// logTimeFindings names each file from the file table when the log did not,
// joins the changes made to one file within a second (NTFS writes a
// creation time and a modified time set together as two records), and
// lists them.
func logTimeFindings(cands []logCand, names map[int64][]logFileName, rep *Report, add func(Finding)) {
	defer func() {
		if n := rep.Compared[logBackAsWritten]; n > 0 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("Of the times the transaction log records being set earlier than they were, %d were set as the file was written or moved into place, as extractors, installers, updaters and copy tools do, and are not listed; a program dropped and backdated at once looks the same. They are on the timeline: search type:$LogFile-times-backdated as-written.", n))
		}
		if n := rep.Compared[logBackTunnelling]; n > 0 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("%d creation times the transaction log records moving back were NTFS giving a file the creation time of the file of the same name it replaced (tunnelling), and are not listed.", n))
		}
		if n := rep.Compared[logBackTiny]; n > 0 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("%d times the transaction log records moving back by less than a second, as a program rewriting a time it had just read does, are not listed. They are on the timeline: search type:$LogFile-times-backdated.", n))
		}
	}()
	key := func(c logCand) string {
		if c.entry >= 0 {
			return fmt.Sprintf("%d|e%d", c.evidence, c.entry)
		}
		return fmt.Sprintf("%d|p%s", c.evidence, c.path)
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if a, b := key(cands[i]), key(cands[j]); a != b {
			return a < b
		}
		return cands[i].at < cands[j].at
	})
	for i := 0; i < len(cands); {
		j := i + 1
		for j < len(cands) && key(cands[j]) == key(cands[i]) && cands[j].at-cands[j-1].at <= int64(time.Second) {
			j++
		}
		logTimeFinding(cands[i:j], names, add)
		i = j
	}
}

func logTimeFinding(group []logCand, names map[int64][]logFileName, add func(Finding)) {
	first := group[0]
	var moved []string
	var gap int64
	var fileTime, otherTime string
	createdBack, noFraction, unknownHow := false, false, false
	var events []int64
	for _, c := range group {
		events = append(events, c.event)
		noFraction = noFraction || c.noFraction
		unknownHow = unknownHow || c.unknownHow
		for _, m := range c.moves {
			moved = append(moved, fmt.Sprintf("%s from %s to %s", m.name, utc(m.old), utc(m.new)))
			if g := (m.old - m.new) / int64(time.Second); g > gap || fileTime == "" {
				gap, fileTime, otherTime = g, utc(m.new), utc(m.old)
			}
			createdBack = createdBack || m.name == "created"
		}
	}
	details := map[string]any{"lsn": first.lsn, "created_moved_back": createdBack, "no_fraction": noFraction}
	if len(group) > 1 {
		var lsns []any
		for _, c := range group {
			lsns = append(lsns, c.lsn)
		}
		details["lsn"] = lsns
	}
	if first.pathFrom != nil {
		details["path_from"] = first.pathFrom
	}
	evidence := []int64{first.evidence}
	path, flagged := first.path, false
	if first.entry >= 0 {
		details["mft_entry"] = first.entry
		// The file table's record of that number, on the same host, whose
		// time is now exactly a value the log wrote: the same file, and
		// its time not changed since.
		if f, ok := sameFile(group, names[first.entry]); ok {
			if path == "" {
				path = f.path
				details["path_from_file_table"] = true
			}
			flagged = f.flagged
			evidence = append(evidence, f.evidence)
		}
		if path == "" {
			path = fmt.Sprintf("file record %d", first.entry)
		}
	} else if path == "" {
		path = "a file whose record is not known"
	}
	summary := fmt.Sprintf("The NTFS transaction log recorded %s's times being set earlier than they were, on a file already in place: %s. A write moves a file's times forward to the present; only setting them moves them back.",
		path, strings.Join(moved, "; "))
	if unknownHow {
		summary = strings.Replace(summary, ", on a file already in place:", ":", 1) // the file record was not known
	}
	if noFraction {
		summary += " The new value has no fraction of a second."
	}
	if details["path_from_file_table"] == true {
		summary += " The log does not name the file; the file table's record of the same number holds the time the log wrote, so it is this file."
	}
	add(Finding{
		Kind: KindLogTimeSetBack, Path: path, Host: first.host, Summary: summary,
		Caveat:   "Times set as a file is written or moved in (extractors, installers, copy tools) are not listed, nor times moved back by less than a second, but a program can also set a file's times later: synchronisation clients, backup and restore tools, and an editor or tool that keeps a file's times on purpose. A whole-second value or a creation time moved back is common among those and proves nothing alone. The log holds only the last hours or days of a busy volume.",
		FileTime: fileTime, OtherTime: otherTime, GapSeconds: gap, AlsoFlagged: flagged,
		EventIDs: events, EvidenceIDs: evidence, Details: details,
	})
}

// sameFile finds, among the file table's records of one number, the one on
// the same host whose time is now exactly a value the log wrote to it.
func sameFile(group []logCand, recs []logFileName) (logFileName, bool) {
	letter := map[string]byte{"modified": 'M', "accessed": 'A', "changed": 'C', "created": 'B'}
	for _, r := range recs {
		if hostsDiffer(r.host, group[0].host) {
			continue
		}
		for _, c := range group {
			for _, m := range c.moves {
				if v, ok := r.si[letter[m.name]]; ok && v == m.new {
					return r, true
				}
			}
		}
	}
	return logFileName{}, false
}
