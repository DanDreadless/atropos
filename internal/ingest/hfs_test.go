package ingest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/analysis"
	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
)

// An HFS+ volume image is recognised by content, read by the isolated
// worker as in-process, and its files, deleted ones and the quarantine
// mark of a download reach the timeline.
func TestHFSThroughIngest(t *testing.T) {
	img := imagetest.HFSPlus()
	digests := map[string]int64{}
	for _, mode := range []string{"in-process", "isolated"} {
		t.Run(mode, func(t *testing.T) {
			c := newCase(t)
			if mode == "isolated" {
				c.isolate(t, "atropos-worker")
			}
			p := filepath.Join(t.TempDir(), "mac.img")
			if err := os.WriteFile(p, img, 0o600); err != nil {
				t.Fatal(err)
			}
			c.ingest(t, p)
			for q, want := range map[string]int64{
				"SELECT COUNT(*) FROM evidence WHERE kind = 'hfs-volume-image'":                              1,
				"SELECT COUNT(*) FROM events WHERE source = 'hfs' AND ts_type = 'quarantine mark set'":       1,
				"SELECT COUNT(*) FROM events WHERE source = 'hfs' AND path = '/docs/gone.txt'":               4,
				"SELECT COUNT(*) FROM events WHERE source = 'hfs' AND ts_type = 'download recorded on file'": 2,
			} {
				if n := c.count(t, q); n != want {
					t.Errorf("%d, want %d: %s", n, want, q)
				}
			}
			// The program downloaded with its quarantine mark removed is
			// found; the zip that keeps its mark is not.
			rep, err := analysis.Anomalies(c.s)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, a := range rep.Findings {
				if a.Kind == analysis.AnomQuarantineGone {
					got = append(got, a.Subject+": "+a.Detail)
				}
			}
			if len(got) != 1 || got[0] != "/Users/dan/Downloads/app: downloaded from https://example.com/files/tool.zip, no quarantine mark" {
				t.Errorf("findings %q", got)
			}
			digests[mode] = c.count(t, "SELECT COUNT(*) FROM events")
			c.verifyOK(t)
		})
	}
	if digests["in-process"] != digests["isolated"] {
		t.Errorf("event counts differ: %v", digests)
	}
}

// An HFS+ file whose creation time was set later than its last change
// (SetFile -d into the future) is reported with the Mac's own wording.
func TestHFSTimeContradiction(t *testing.T) {
	h := imagetest.HFSTime
	img := imagetest.HFSVolume{Name: "T", Files: []imagetest.HFSFile{
		{ID: 16, Parent: 2, Name: "plain.txt", Data: []byte("a")},
		{ID: 17, Parent: 2, Name: "future.txt", Data: []byte("b"), Times: [5]int64{h + 86400, h, h + 60, h + 60, 0}},
	}}.Build()
	c := newCase(t)
	p := filepath.Join(t.TempDir(), "t.img")
	if err := os.WriteFile(p, img, 0o600); err != nil {
		t.Fatal(err)
	}
	c.ingest(t, p)
	rep, err := analysis.Timestomp(c.s)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range rep.Findings {
		got = append(got, f.Kind+" "+f.Path)
		if f.Kind == analysis.KindExtCreatedAfterChanged && !strings.Contains(f.Summary, "setattrlist") {
			t.Errorf("%s", f.Summary)
		}
	}
	if len(got) != 1 || got[0] != analysis.KindExtCreatedAfterChanged+" /future.txt" {
		t.Errorf("findings %q", got)
	}
}
