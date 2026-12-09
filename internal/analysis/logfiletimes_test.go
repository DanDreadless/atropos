package analysis

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/store"
)

func logChange(path, typ string, f map[string]any) store.Event {
	b, _ := json.Marshal(f)
	return store.Event{TSUTC: ns("2024-03-01 10:00:00"), TSType: typ, Source: "logfile", Path: path, Message: "log: " + path, Fields: string(b)}
}

// A time the transaction log saw being set earlier than it was, on a file
// already in place, is a finding on its own, with no file table in the
// case; one moved forward is not, and nor is one set as the file was
// written or by NTFS tunnelling, which are counted. The furthest back comes
// first; nothing here is "also flagged in the file table", which the log
// cannot say.
func TestLogTimeSetBack(t *testing.T) {
	b := open(t)
	b.run("ntfs-logfile", "ntfs-logfile",
		logChange("/report.docx", "$LogFile-times-updated", map[string]any{"old_modified": "2024-03-01T09:00:00.1234567Z", "new_modified": "2024-03-01T10:00:00.7654321Z"}),
		logChange("/setup/lib.dll", "$LogFile-times-backdated", map[string]any{"moved_back": []string{"modified"}, "backdated_as": "in-place",
			"old_modified": "2024-03-01T10:00:00.5Z", "new_modified": "2021-06-01T08:30:12.25Z", "entry": 77, "lsn": 9}),
		logChange("/setup/new.dll", "$LogFile-times-backdated", map[string]any{"moved_back": []string{"modified"}, "backdated_as": "as-written",
			"old_modified": "2024-03-01T10:00:00.5Z", "new_modified": "2021-06-01T08:30:12Z", "entry": 78, "lsn": 11}),
		logChange("/notes.txt", "$LogFile-times-backdated", map[string]any{"moved_back": []string{"created"}, "backdated_as": "tunnelling",
			"old_created": "2024-03-01T10:00:00.5Z", "new_created": "2023-06-01T08:30:12.123Z", "entry": 79, "lsn": 12}),
		logChange("", "$LogFile-times-backdated", map[string]any{"moved_back": []string{"created", "modified"}, "no_fraction": []string{"created", "modified"},
			"old_created": "2024-03-01T09:59:58.1Z", "new_created": "2010-01-01T00:00:00Z", "old_modified": "2024-03-01T09:59:59.1Z", "new_modified": "2010-01-01T00:00:00Z",
			"entry": 88, "lsn": 10, "path_from": "the log's own name for the record"}),
	)
	rep, err := Timestomp(b.s)
	if err != nil {
		t.Fatal(err)
	}
	got := kinds(rep)[KindLogTimeSetBack]
	if len(got) != 2 || got[0] != "file record 88" || got[1] != "/setup/lib.dll" {
		t.Fatalf("%v %+v", got, rep.Findings)
	}
	f := rep.Findings[0]
	if f.AlsoFlagged || f.FileTime != "2010-01-01 00:00:00.000000" || f.OtherTime != "2024-03-01 09:59:59.100000" ||
		!strings.Contains(f.Summary, "created from 2024-03-01 09:59:58.100000 to 2010-01-01 00:00:00.000000") ||
		!strings.Contains(f.Summary, "no fraction of a second") || f.Details["created_moved_back"] != true {
		t.Errorf("%+v", f)
	}
	if rep.Findings[1].AlsoFlagged || !strings.Contains(rep.Findings[1].Summary, "on a file already in place") || rep.Compared["transaction log changes to files' times"] != 5 ||
		rep.Compared[logBackAsWritten] != 1 || rep.Compared[logBackTunnelling] != 1 {
		t.Errorf("%+v %v", rep.Findings[1], rep.Compared)
	}
	notes := strings.Join(rep.Notes, " ")
	if !strings.Contains(notes, "set earlier than they were, 1 were set as the file was written") ||
		!strings.Contains(notes, "type:$LogFile-times-backdated as-written") || !strings.Contains(notes, "(tunnelling)") {
		t.Errorf("notes %v", rep.Notes)
	}
	if !strings.Contains(strings.Join(rep.Notes, " "), "only the transaction log's changes to files' times were checked") {
		t.Errorf("notes %v", rep.Notes)
	}
}

// From a test machine with planted timestomps (9 December 2026): the log
// does not name the file record it changed, and the file table's record of
// that number, whose times are now the values the log wrote, does; a
// creation time and a modified time set together (two log records) are one
// finding; the same file set back again minutes later is another; and a
// time moved back by milliseconds is counted, not listed.
func TestLogTimeSetBackNamedAndJoined(t *testing.T) {
	b := open(t)
	inPlace := func(field, old, new string, entry int, at string) store.Event {
		e := logChange("", "$LogFile-times-backdated", map[string]any{"moved_back": []string{field}, "backdated_as": "in-place",
			"old_" + field: old, "new_" + field: new, "entry": entry, "lsn": 1})
		e.TSUTC = ns(at)
		return e
	}
	b.run("ntfs-logfile", "ntfs-logfile",
		inPlace("created", "2026-12-09T14:08:23.0602808Z", "2020-07-01T11:00:00Z", 41471, "2026-12-09 14:26:03"),
		inPlace("modified", "2026-12-09T14:08:23.0602808Z", "2020-07-01T11:00:00Z", 41471, "2026-12-09 14:26:03"),
		inPlace("modified", "2026-12-09T14:30:00Z", "2019-01-01T00:00:00Z", 41471, "2026-12-09 14:30:00"),
		inPlace("modified", "2026-12-09T14:26:46.950041Z", "2026-12-09T14:26:46.948027Z", 150884, "2026-12-09 14:26:46"),
	)
	b.run("ntfs-mft", "ntfs-mft", mft("/ProgramData/SvcCache/draft-final.txt", 41471, "2020-07-01 11:00:00", "2020-07-01 11:00:00", "SI<FN")...)
	b.run("ntfs-mft", "ntfs-mft", mft("/other/volume.txt", 41471, "2025-01-01 00:00:00", "2025-01-01 00:00:00", "")...)
	rep, err := Timestomp(b.s)
	if err != nil {
		t.Fatal(err)
	}
	var got []Finding
	for _, f := range rep.Findings {
		if f.Kind == KindLogTimeSetBack {
			got = append(got, f)
		}
	}
	if len(got) != 2 {
		t.Fatalf("%d findings: %+v", len(got), got)
	}
	var joined, later Finding
	for _, f := range got {
		if len(f.EventIDs) == 2 {
			joined = f
		} else {
			later = f
		}
	}
	if joined.Path != "/ProgramData/SvcCache/draft-final.txt" || !joined.AlsoFlagged || len(joined.EvidenceIDs) != 2 ||
		!strings.Contains(joined.Summary, "created from 2026-12-09 14:08:23.060280 to 2020-07-01 11:00:00.000000; modified from") ||
		!strings.Contains(joined.Summary, "the file table's record of the same number holds the time the log wrote") {
		t.Errorf("joined %+v", joined)
	}
	// Set back again later, to a value the file table no longer holds: the
	// file is not named on the strength of its record number alone.
	if later.Path != "file record 41471" || later.AlsoFlagged || len(later.EvidenceIDs) != 1 {
		t.Errorf("later %+v", later)
	}
	if rep.Compared[logBackTiny] != 1 || !strings.Contains(strings.Join(rep.Notes, " "), "1 times the transaction log records moving back by less than a second") {
		t.Errorf("%v %v", rep.Compared, rep.Notes)
	}
}
