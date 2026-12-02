package store

import (
	"strings"
	"testing"
)

// A re-parse carries the examiner's notes to the same events of the new run,
// as new annotations naming the ones they came from. A note whose event is
// found twice or not at all, or that was withdrawn, stays behind.
func TestReparseCarriesNotes(t *testing.T) {
	s := open(t)
	e := &Evidence{SHA256: strings.Repeat("b", 64), SHA1: "s1", MD5: "m5", Size: 3, Name: "a.log", Origin: "/x/a.log", BatchID: 1, Kind: "text", DetectReason: "test"}
	if err := s.AddEvidence(e); err != nil {
		t.Fatal(err)
	}
	ev := func(sec int64, ref, msg string) Event {
		return Event{TSUTC: sec * 1e9, TSType: "logged", Source: "log", Message: msg, RecordRef: ref}
	}
	parse := func(events ...Event) []int64 {
		run, err := s.BeginRun(e.ID, "text-log", "1", "")
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range events {
			run.Add(x)
		}
		if _, err := run.Finish("parsed", ""); err != nil {
			t.Fatal(err)
		}
		var ids []int64
		rows, _ := s.w.Query(`SELECT id FROM events WHERE run_id = ? ORDER BY id`, run.ID)
		for rows.Next() {
			var id int64
			rows.Scan(&id)
			ids = append(ids, id)
		}
		rows.Close()
		return ids
	}
	old := parse(ev(100, "line 1", "kept"), ev(200, "line 2", "split in two"), ev(300, "line 3", "gone"), ev(400, "line 4", "withdrawn"))
	tag, _ := s.Annotate(old[0], "tag", "suspicious", nil)
	comment, _ := s.Annotate(old[0], "comment", "first sign of the intruder", nil)
	if _, err := s.AddToGroup("Lateral movement", []int64{old[0]}, "test"); err != nil {
		t.Fatal(err)
	}
	s.Annotate(old[1], "tag", "suspicious", nil)
	s.Annotate(old[2], "tag", "suspicious", nil)
	w, _ := s.Annotate(old[3], "tag", "mistake", nil)
	s.Annotate(old[3], "retract", "", &w)

	// The new parse words a message differently, which does not matter;
	// line 2 now gives two events at the same time; line 3 is gone.
	neu := parse(ev(100, "line 1", "kept, reworded"), ev(200, "line 2", "one"), ev(200, "line 2", "two"), ev(400, "line 4", "withdrawn"))

	notes, err := s.Annotations(neu[0])
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*int64{}
	for _, n := range notes {
		got[n.Kind+":"+n.Body] = n.RefersTo
	}
	if len(notes) != 3 || got["tag:suspicious"] == nil || *got["tag:suspicious"] != tag ||
		got["comment:first sign of the intruder"] == nil || *got["comment:first sign of the intruder"] != comment || got["group:Lateral movement"] == nil {
		t.Errorf("notes on the re-parsed event: %+v", notes)
	}
	for _, id := range neu[1:] {
		if n, _ := s.Annotations(id); len(n) != 0 {
			t.Errorf("event %d was given %+v", id, n)
		}
	}
	// The originals are where they were.
	if n, _ := s.Annotations(old[0]); len(n) != 3 {
		t.Errorf("the earlier event has %d notes, want its 3", len(n))
	}
	// The group and the tag search find the new event.
	if rows, _ := s.Search(Query{Text: "tag:suspicious"}); len(rows) != 1 || rows[0].ID != neu[0] {
		t.Errorf("tag search: %+v", rows)
	}
	var detail string
	s.w.QueryRow(`SELECT details FROM audit WHERE action = 'annotation.carried'`).Scan(&detail)
	for _, want := range []string{`"carried":3`, `"not_carried_found_more_than_once":1`, `"not_carried_not_found":1`} {
		if !strings.Contains(detail, want) {
			t.Errorf("audit %s lacks %s", detail, want)
		}
	}
	if got, _ := s.GetEvidence(e.ID); got.CarriedNotes != "3 notes carried from the earlier parse; 1 note not carried: its event appears more than once in the new parse; 1 note not carried: its event is not in the new parse." {
		t.Errorf("the item says %q", got.CarriedNotes)
	}
	// A run that is interrupted (never finished) and one that finds nothing
	// do not strand the notes: the next parse carries them from the last
	// run that had events.
	if _, err := s.BeginRun(e.ID, "text-log", "1", ""); err != nil {
		t.Fatal(err)
	}
	parse()
	// A third parse carries the carried notes on.
	third := parse(ev(100, "line 1", "kept"))
	if n, _ := s.Annotations(third[0]); len(n) != 3 {
		t.Errorf("third parse: %+v", n)
	}
	if _, bad, _ := s.VerifyRuns(); len(bad) != 0 {
		t.Errorf("runs fail verification: %v", bad)
	}
}
