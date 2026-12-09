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
