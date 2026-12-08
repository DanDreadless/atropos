package ingest

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/analysis"
	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
)

// An APFS container is recognised by content and read by the isolated
// worker as in-process: each volume's files, a snapshot's changes and the
// deletions from an earlier checkpoint reach the timeline, a downloaded
// program with no quarantine mark is found, and the standard artefacts
// come out of the Data volume.
func TestAPFSThroughIngest(t *testing.T) {
	img := imagetest.APFSMac()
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
				"SELECT COUNT(*) FROM evidence WHERE kind = 'apfs-container-image'":                                                  1,
				"SELECT COUNT(*) FROM events WHERE source = 'apfs' AND ts_type = 'quarantine mark set'":                              1,
				"SELECT COUNT(*) FROM events WHERE source = 'apfs' AND path = '/p2/docs/ckpt-gone.txt'":                              5,
				"SELECT COUNT(*) FROM events WHERE source = 'apfs' AND path LIKE '/p2/<snapshot %>/docs/gone.txt'":                   5,
				"SELECT COUNT(*) FROM events WHERE source = 'apfs' AND path = '/p1/System/Library/CoreServices/SystemVersion.plist'": 5,
			} {
				if n := c.count(t, q); n != want {
					t.Errorf("%d, want %d: %s", n, want, q)
				}
			}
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
			if len(got) != 1 || got[0] != "/p2/Users/dan/Downloads/app: downloaded from https://example.com/files/tool.zip, no quarantine mark" {
				t.Errorf("findings %q", got)
			}
			e := c.byName(t, "mac.img")
			kids, err := c.in.Extract(&e, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			var out []string
			for _, k := range kids {
				out = append(out, strings.TrimPrefix(k.Origin, e.Origin+"!"))
			}
			sort.Strings(out)
			if strings.Join(out, ",") != "/p2/private/var/log/system.log" {
				t.Errorf("copied out %q", out)
			}
			digests[mode] = c.count(t, "SELECT COUNT(*) FROM events")
			c.verifyOK(t)
		})
	}
	if digests["in-process"] != digests["isolated"] {
		t.Errorf("event counts differ: %v", digests)
	}
}

// An APFS file whose creation time was set later than its last change is
// reported with the Mac's wording.
func TestAPFSTimeContradiction(t *testing.T) {
	T := imagetest.APFSTime
	img := imagetest.APFSContainer{Volumes: []imagetest.APFSVolume{{Name: "T", Files: []imagetest.APFSFile{
		{ID: 16, Parent: 2, Name: "plain.txt", Data: []byte("a")},
		{ID: 17, Parent: 2, Name: "future.txt", Data: []byte("b"), Times: [4]int64{T + 86400e9, T, T + 60e9, T + 60e9}},
	}}}}.Build()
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
		if !strings.Contains(f.Summary, "The APFS volume") || !strings.Contains(f.Summary, "setattrlist") {
			t.Errorf("%s", f.Summary)
		}
	}
	if len(got) != 1 || got[0] != analysis.KindExtCreatedAfterChanged+" /p1/future.txt" {
		t.Errorf("findings %q", got)
	}
}
