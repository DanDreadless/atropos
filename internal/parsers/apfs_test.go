package parsers

import (
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/detect"
	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
)

// An APFS container on the timeline: each volume's names with their four
// times to the nanosecond, the date added, a download's quarantine mark,
// hard links, compressed files, a snapshot's changed and deleted files,
// deleted files from an earlier checkpoint, and a file deleted while open.
func TestAPFSVolumeTimeline(t *testing.T) {
	p := write(t, "mac.img", imagetest.APFSMac())
	res := run(t, p, func(c *Context) {
		if c.Kind != detect.APFSContainer {
			t.Fatalf("kind %s", c.Kind)
		}
	})
	if res.err != nil || len(res.warns) > 0 {
		t.Fatalf("%v %v", res.err, res.warns)
	}
	types := map[string]string{}
	for _, e := range eventsAt(res, "/p2/docs/report.txt") {
		types[e.Type] = e.Stamp.Raw
		if e.Type == "apfs date added" {
			continue
		}
		if e.Source != "apfs" || e.Fields["inode"] != uint64(22) || e.Fields["volume_role"] != "Data" || e.Ref != "partition p2, inode 22; name in folder inode 21" {
			t.Errorf("%s %v %s", e.Source, e.Fields, e.Ref)
		}
	}
	for typ, at := range map[string]string{"apfs ...B": "2024-03-05T10:00:00.123456789Z", "apfs M...": "2024-03-05T10:01:00.123456789Z",
		"apfs ..C.": "2024-03-05T10:02:00.123456789Z", "apfs .A..": "2024-03-05T10:03:00.123456789Z", "apfs date added": "2024-03-05T10:00:00.123456789Z"} {
		if types[typ] != at {
			t.Errorf("report %s: %q, want %s (%v)", typ, types[typ], at, types)
		}
	}
	var qt, dl bool
	for _, e := range eventsAt(res, "/p2/Users/dan/Downloads/tool.zip") {
		switch e.Type {
		case "quarantine mark set":
			qt = e.Source == "apfs" && utc(e) == "2024-03-05T10:30:00Z" && e.Fields["quarantine_agent"] == "Safari"
		case "download recorded on file":
			dl = strings.Contains(e.Message, "from https://example.com/files/tool.zip")
		}
	}
	if !qt || !dl {
		t.Errorf("quarantine %v, download %v", qt, dl)
	}
	snap := "/p2/<snapshot com.apple.TimeMachine.2024-03-05-090000.local>"
	if es := eventsAt(res, snap+"/docs/report.txt"); len(es) == 0 || es[0].Fields["since_snapshot"] != "changed since" ||
		es[0].Fields["snapshot"] != "com.apple.TimeMachine.2024-03-05-090000.local" || !strings.Contains(es[0].Ref, `snapshot "com.apple.TimeMachine.2024-03-05-090000.local" (transaction 5)`) {
		t.Errorf("snapshot report: %+v", es)
	}
	if es := eventsAt(res, snap+"/docs/gone.txt"); len(es) == 0 || !strings.Contains(es[0].Message, "no longer in the volume") {
		t.Errorf("snapshot gone: %+v", es)
	}
	if es := eventsAt(res, "/p2/docs/ckpt-gone.txt"); len(es) == 0 || es[0].Fields["deleted"] != true || es[0].Fields["checkpoint_transaction"] != uint64(8) ||
		!strings.HasPrefix(es[0].Type, "deleted apfs") || !strings.Contains(es[0].Message, "earlier checkpoint of the container (transaction 8)") {
		t.Errorf("checkpoint deletion: %+v", es)
	}
	if es := eventsAt(res, "/p2/<orphan files>/inode 31"); len(es) == 0 || !strings.Contains(es[0].Message, "deleted while a program still had it open") ||
		es[0].Fields["former_path"] != "/p2still-open.txt" && es[0].Fields["former_path"] != "still-open.txt" {
		t.Errorf("orphan: %+v", es)
	}
	if es := eventsAt(res, "/p2/docs/link2"); len(es) == 0 || es[0].Fields["links"] != uint16(2) {
		t.Errorf("link2: %+v", es)
	}
	if es := eventsAt(res, "/p2/docs/zfork.bin"); len(es) == 0 || es[0].Fields["compression"] != "zlib" || es[0].Fields["bsd_flags"] != "0x20" {
		t.Errorf("zfork: %+v", es)
	}
	if es := eventsAt(res, "/p1/System/Library/CoreServices/SystemVersion.plist"); len(es) == 0 || es[0].Fields["volume_role"] != "System" {
		t.Errorf("system volume: %+v", es)
	}
	notes := strings.Join(res.notes, "\n")
	for _, want := range []string{
		`"Macintosh HD - Data" (Data), 1 snapshot, UUID a0011122-3344-4555-8666-778899aabb01: 81 names (2 of them names of files shared by hard links); 1 snapshot read, in which 1 files changed and 1 went since they were taken`,
		"3 deleted files and folders recovered from 1 earlier checkpoint of the container; 1 earlier name of files that still exist",
		"inodes no name leads to: 1 deleted while still open, 0 in use with no name",
		`p3: APFS volume in the container; contains APFS volume "Secret", encrypted`,
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
	if res.facts["apfs.p2.volume_role"] != "Data" || res.facts["apfs.p2.volume_label"] != "Macintosh HD - Data" || res.facts["apfs.p2.volume_uuid"] != "a0011122-3344-4555-8666-778899aabb01" {
		t.Errorf("facts %v", res.facts)
	}
}
