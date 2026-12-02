package store

import (
	"path/filepath"
	"strings"
	"testing"
)

// Groups are timelines the examiner builds from the main one. They live in
// the notes layer: nothing about an event changes when it is picked.
func TestGroups(t *testing.T) {
	s := open(t)
	seed(t, s)
	var ids []int64
	rows, _ := s.Search(Query{})
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	var before string
	s.w.QueryRow(`SELECT group_concat(message || macb || fields, '|') FROM events`).Scan(&before)

	g, err := s.CreateGroup("  Malware   delivery ", "how it got in")
	if err != nil || g.Name != "Malware delivery" {
		t.Fatalf("create: %+v %v", g, err)
	}
	for name, why := range map[string]string{"malware DELIVERY": "duplicate ignoring case", "": "empty", "   ": "blank",
		strings.Repeat("x", 61): "too long", `say "hi"`: "quote", "a\x00b": "control character"} {
		if _, err := s.CreateGroup(name, ""); err == nil {
			t.Errorf("group name accepted (%s): %q", why, name)
		}
	}

	audited := func() int64 { n, _, _, _ := s.VerifyAudit(); return n }
	a0 := audited()
	n, err := s.AddToGroup(g.Name, append(ids[:2:2], 999999), "selected events")
	if err != nil || n != 2 {
		t.Fatalf("add: %d %v (an id that is not an event must be skipped, not fail)", n, err)
	}
	if audited() != a0+1 {
		t.Errorf("a bulk add wrote %d audit entries, want one", audited()-a0)
	}
	if n, _ := s.AddToGroup(g.Name, ids, "again"); n != 1 {
		t.Errorf("adding all three when two are members added %d, want 1", n)
	}
	for q, want := range map[Query]int{
		{Group: "Malware delivery"}: 3, {Group: "malware delivery"}: 3, {Group: "Other"}: 0,
		{Text: `group:"Malware delivery"`}: 3, {Text: `-group:"Malware delivery"`}: 0,
		{Group: "Malware delivery", Text: "powersh"}: 1,
	} {
		got, err := s.Search(q)
		if err != nil || len(got) != want {
			t.Errorf("%+v: %d events (%v), want %d", q, len(got), err, want)
		}
	}
	got, _ := s.Search(Query{Group: g.Name})
	if len(got[0].Groups) != 1 || got[0].Groups[0] != "Malware delivery" || len(got[0].Tags) != 1 {
		t.Errorf("row shows groups %v and tags %v", got[0].Groups, got[0].Tags)
	}
	if sum, _ := s.Summarise(Query{Group: g.Name}, 5); sum.Count != 3 {
		t.Errorf("summary of the group counts %d", sum.Count)
	}

	if n, _ := s.RemoveFromGroup(g.Name, ids[:1]); n != 1 {
		t.Errorf("remove: %d", n)
	}
	if n, _ := s.RemoveFromGroup(g.Name, ids[:1]); n != 0 {
		t.Errorf("removing a non-member removed %d", n)
	}
	list, _ := s.Groups()
	var mine *Group
	for i := range list {
		if list[i].ID == g.ID {
			mine = &list[i]
		}
	}
	if mine == nil || mine.Count != 2 || mine.Note != "how it got in" {
		t.Fatalf("listing: %+v", list)
	}
	// Removed membership is retracted, not deleted, and can be added again.
	var kept int
	s.w.QueryRow(`SELECT count(*) FROM annotations WHERE kind='group'`).Scan(&kept)
	if kept != 3 {
		t.Errorf("%d membership rows remain, want all 3 kept", kept)
	}
	if n, _ := s.AddToGroup(g.Name, ids[:1], "back"); n != 1 {
		t.Errorf("re-adding a removed event added %d", n)
	}

	// MatchingIDs is how "everything this search shows" becomes a list.
	if m, err := s.MatchingIDs(Query{Text: "logon"}, 10); err != nil || len(m) != 1 {
		t.Errorf("matching ids: %v %v", m, err)
	}
	if _, err := s.MatchingIDs(Query{}, 2); err == nil {
		t.Error("a search larger than the limit was not refused")
	}

	if err := s.ArchiveGroup(g.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.ArchiveGroup(g.ID); err == nil {
		t.Error("archived a group twice")
	}
	list, _ = s.Groups()
	for _, x := range list {
		if x.ID == g.ID {
			t.Error("archived group still listed")
		}
	}
	// The name is free again, and the events picked before come back with it.
	g2, err := s.CreateGroup("Malware delivery", "")
	if err != nil {
		t.Fatal(err)
	}
	list, _ = s.Groups()
	if last := list[len(list)-1]; last.ID != g2.ID || last.Count != 3 {
		t.Errorf("recreated group: %+v", last)
	}

	var after string
	s.w.QueryRow(`SELECT group_concat(message || macb || fields, '|') FROM events`).Scan(&after)
	if before != after {
		t.Error("grouping changed event rows")
	}
	if checked, bad, _ := s.VerifyRuns(); checked != 1 || len(bad) != 0 {
		t.Errorf("run digests after grouping: %v", bad)
	}
	if _, _, broken, _ := s.VerifyAudit(); broken != 0 {
		t.Errorf("audit chain broken at %d", broken)
	}
}

// Renaming a group moves its events to the new name by withdrawing and
// adding, archives the old group, and changes nothing in place.
func TestRenameGroup(t *testing.T) {
	s := open(t)
	seed(t, s)
	rows, _ := s.Search(Query{})
	var ids []int64
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	g, _ := s.CreateGroup("Malware", "how it got in")
	other, _ := s.CreateGroup("Exfiltration", "")
	s.AddToGroup(g.Name, ids[:2], "selected events")
	s.AddToGroup(other.Name, ids[2:], "selected events")
	var before int
	s.w.QueryRow(`SELECT count(*) FROM annotations`).Scan(&before)

	for name, why := range map[string]string{"Malware": "the same name", "exfiltration": "another open group's name", "": "empty"} {
		if _, err := s.RenameGroup(g.ID, name); err == nil {
			t.Errorf("rename to %q accepted (%s)", name, why)
		}
	}
	if _, err := s.RenameGroup(999, "X"); err == nil {
		t.Error("renamed a group that does not exist")
	}
	ng, err := s.RenameGroup(g.ID, " Initial  access ")
	if err != nil || ng.Name != "Initial access" || ng.Note != "how it got in" || ng.ID == g.ID {
		t.Fatalf("rename: %+v %v", ng, err)
	}
	list, _ := s.Groups()
	names := map[string]int64{"Malware": -1}
	for _, x := range list {
		names[x.Name] = x.Count
	}
	if len(list) != 3 || names["Malware"] != -1 || names["Initial access"] != 2 || names["Exfiltration"] != 1 {
		t.Errorf("groups after the rename: %+v", list)
	}
	if got, _ := s.Search(Query{Group: "Malware"}); len(got) != 0 {
		t.Errorf("%d events still under the old name", len(got))
	}
	if got, _ := s.Search(Query{Text: `group:"Initial access"`}); len(got) != 2 || got[0].Groups[0] != "Initial access" {
		t.Errorf("events under the new name: %+v", got)
	}
	if _, err := s.GroupByID(g.ID); err == nil {
		t.Error("the old group is still open")
	}
	var after, archived int
	s.w.QueryRow(`SELECT count(*) FROM annotations`).Scan(&after)
	if after != before+4 {
		t.Errorf("%d annotations added, want 4 (two withdrawn, two added)", after-before)
	}
	s.w.QueryRow(`SELECT count(*) FROM groups WHERE archives = ? AND note = 'renamed to Initial access'`, g.ID).Scan(&archived)
	if archived != 1 {
		t.Error("the old group is not archived with a note naming the new")
	}
	var details string
	s.w.QueryRow(`SELECT details FROM audit WHERE action = 'group.rename'`).Scan(&details)
	if !strings.Contains(details, `"events_moved":2`) || !strings.Contains(details, `"from":"Malware"`) {
		t.Errorf("audit: %s", details)
	}
	// A change of case alone is a rename too.
	if ng2, err := s.RenameGroup(ng.ID, "initial access"); err != nil || ng2.Name != "initial access" {
		t.Fatalf("rename by case: %+v %v", ng2, err)
	} else if got, _ := s.Search(Query{Group: "initial access"}); len(got) != 2 {
		t.Errorf("after a change of case %d events", len(got))
	}
	if _, _, broken, _ := s.VerifyAudit(); broken != 0 {
		t.Errorf("audit chain broken at %d", broken)
	}
}

// A case made by a build with a different storage format is refused with an
// explanation, not opened and silently misread.
func TestOtherStorageFormatIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "case.db")
	s, err := Open(path, "tester")
	if err != nil {
		t.Fatal(err)
	}
	dropTriggers(t, s)
	s.w.Exec(`UPDATE case_meta SET value = '1' WHERE key = 'schema_version'`)
	s.Close()
	if _, err := Open(path, "tester"); err == nil || !strings.Contains(err.Error(), "storage format 1") {
		t.Errorf("opening a format-1 case: %v", err)
	}
}
