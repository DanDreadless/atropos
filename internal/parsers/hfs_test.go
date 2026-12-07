package parsers

import (
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/detect"
	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
)

// An HFS+ volume on the timeline: the four times of every file, the date
// added, a download's addresses and quarantine mark, hard links, deleted
// files from the catalog and the journal, and a file deleted while open.
func TestHFSVolumeTimeline(t *testing.T) {
	v := imagetest.HFSPlusVolume()
	v.Journal = &imagetest.HFSJournal{
		Pending: &imagetest.HFSFile{ID: 95, Parent: 23, Name: "new.txt", Data: []byte("new\n")},
		Old:     &imagetest.HFSFile{ID: 96, Parent: 23, Name: "journal-gone.txt"},
	}
	p := write(t, "mac.raw", v.Build())
	res := run(t, p, func(c *Context) {
		if c.Kind != detect.HFSVolume {
			t.Fatalf("kind %s", c.Kind)
		}
	})
	if res.err != nil || len(res.warns) > 0 {
		t.Fatalf("%v %v", res.err, res.warns)
	}
	f000 := eventsAt(res, "/docs/f000")
	types := map[string]string{}
	for _, e := range f000 {
		types[e.Type] = utc(e)
	}
	for typ, at := range map[string]string{"hfs ...B": "2024-03-05T10:00:00Z", "hfs M...": "2024-03-05T10:01:00Z",
		"hfs ..C.": "2024-03-05T10:02:00Z", "hfs .A..": "2024-03-05T10:03:00Z"} {
		if types[typ] != at {
			t.Errorf("f000 %s: %q, want %s (%v)", typ, types[typ], at, types)
		}
	}
	if e := f000[0]; e.Fields["catalog_id"] != uint64(300) || e.Fields["uid"] != uint32(501) || e.Source != "hfs" || e.Ref != "catalog id 300; record in folder id 23" {
		t.Errorf("%v %s", e.Fields, e.Ref)
	}
	var dl, qt, added bool
	for _, e := range eventsAt(res, "/Users/dan/Downloads/tool.zip") {
		switch e.Type {
		case "download recorded on file":
			dl = strings.Contains(e.Message, "from https://example.com/files/tool.zip (referred by https://example.com/download)")
		case "quarantine mark set":
			qt = utc(e) == "2024-03-05T10:30:00Z" && strings.Contains(e.Message, "by Safari") && e.Fields["quarantine_event_id"] == "2B6E3C1A-1111-2222-3333-444455556666"
		case "hfs date added":
			added = utc(e) == "2024-03-05T10:31:00Z" && e.MACB == ""
		}
		if e.Fields["quarantine_agent"] != "Safari" || e.Fields["quarantine_meaning"] != "downloaded, from a sandboxed program" {
			t.Errorf("%s: %v", e.Type, e.Fields)
		}
	}
	if !dl || !qt || !added {
		t.Errorf("download %v, quarantine %v, date added %v", dl, qt, added)
	}
	for path, from := range map[string]string{
		"/docs/gone.txt":          "catalog node 9, which is no longer in use",
		"/Users/olddir/inner.txt": "catalog node 9, which is no longer in use",
		"/docs/slack.txt":         "the free space of catalog node 6",
		"/docs/journal-gone.txt":  "a copy of catalog node 1 in the journal (block list at byte 512)",
	} {
		es := eventsAt(res, path)
		if len(es) == 0 || es[0].Fields["deleted"] != true || es[0].Fields["found_in"] != from || !strings.HasPrefix(es[0].Type, "deleted hfs") {
			t.Errorf("%s: %+v", path, es)
		}
	}
	if es := eventsAt(res, "/docs/new.txt"); len(es) == 0 || es[0].Fields["deleted"] != nil {
		t.Errorf("new.txt, from the pending transaction: %+v", es)
	}
	if es := eventsAt(res, "/^^^^HFS+ Private Data/temp31"); len(es) == 0 || !strings.Contains(es[0].Message, "deleted while a program still had it open") {
		t.Errorf("temp31: %+v", es)
	}
	if es := eventsAt(res, "/docs/link1"); len(es) == 0 || es[0].Fields["links"] != uint16(2) || es[0].Fields["catalog_id"] != uint64(30) {
		t.Errorf("link1: %+v", es)
	}
	if es := eventsAt(res, "/docs/zfork.bin"); len(es) == 0 || es[0].Fields["compression"] != "zlib" || es[0].Fields["size"] != int64(150000) {
		t.Errorf("zfork: %+v", es)
	}
	notes := strings.Join(res.notes, "\n")
	for _, want := range []string{"5 deleted files and folders recovered from catalog records (3 from catalog nodes no longer in use, 1 from the free space of nodes in use, 1 from copies of catalog nodes in the journal, which held 2 block lists)",
		"1 earlier name of files that still exist", "its journal held 1 block lists not yet written in place", "1 files deleted while still open"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
	if res.facts["hfs.volume_id"] != "0123456789abcdef" || res.facts["hfs.volume_label"] != "Builder HD" {
		t.Errorf("facts %v", res.facts)
	}
}
