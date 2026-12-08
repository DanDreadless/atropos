package analysis

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/store"
)

func shortcut(target string, entry int, typ, when, host string) store.Event {
	f, _ := json.Marshal(map[string]any{"target_mft_entry": entry, "target_mft_sequence": 1, "target": target})
	return store.Event{TSUTC: ns(when), TSType: typ, Source: "lnk", Path: target, Host: host, Message: "shortcut: " + target, Fields: string(f)}
}

// A shortcut's copy of its target's times, joined to the file table by the
// target's entry and sequence and its path, shows a time moved back.
func TestTimestompShortcut(t *testing.T) {
	b := open(t)
	var files []store.Event
	files = append(files, mft(`/Users/a/report.docx`, 40, "2020-01-01 00:00:00", "2023-05-01 09:00:00", "")...)
	files = append(files, mft(`/Users/a/tool.exe`, 41, "2023-05-02 09:00:00", "2019-03-03 00:00:00", "")...)
	fine := mft(`/Users/a/fine.txt`, 42, "2023-06-01 00:00:00", "2023-05-01 00:00:00", "")
	for i := range fine {
		fine[i].Host = "PC1" // so a shortcut from another named host is not compared
	}
	files = append(files, fine...)
	files = append(files, mft(`/Users/a/other.txt`, 43, "2020-01-01 00:00:00", "2020-01-01 00:00:00", "")...)
	b.run("mft", "ntfs-mft", files...)
	b.run("lnk", "lnk",
		shortcut(`C:\Users\a\report.docx`, 40, "link-target-modified", "2023-05-03 10:00:00", ""), // moved back
		shortcut(`C:\Users\a\tool.exe`, 41, "link-target-created", "2023-05-02 09:00:00", ""),     // creation moved back
		shortcut(`C:\Users\a\fine.txt`, 42, "link-target-modified", "2023-05-20 00:00:00", ""),    // the file was written since
		shortcut(`E:\other.txt`, 43, "link-target-modified", "2023-05-20 00:00:00", ""),           // another volume's entry 43
	)
	b.run("lnk", "lnk", shortcut(`C:\Users\a\fine.txt`, 42, "link-target-created", "2023-05-20 00:00:00", "OTHERPC"))
	rep, err := Timestomp(b.s)
	if err != nil {
		t.Fatal(err)
	}
	got := kinds(rep)[KindTimeBeforeShortcut]
	if strings.Join(got, "|") != "/Users/a/tool.exe|/Users/a/report.docx" {
		t.Fatalf("%v %+v", got, rep.Findings)
	}
	for _, f := range rep.Findings {
		if f.Kind != KindTimeBeforeShortcut {
			continue
		}
		switch f.Path {
		case "/Users/a/report.docx":
			if f.Details["time"] != "modified" || f.FileTime != "2020-01-01 00:00:00.000000" || f.OtherTime != "2023-05-03 10:00:00.000000" || len(f.EventIDs) != 2 {
				t.Errorf("%+v", f)
			}
		case "/Users/a/tool.exe":
			if f.Details["time"] != "created" || !strings.Contains(f.Caveat, "a program set it") {
				t.Errorf("%+v", f)
			}
		}
	}
	if rep.Compared["shortcut target times"] != 5 {
		t.Errorf("%v", rep.Compared)
	}
}
