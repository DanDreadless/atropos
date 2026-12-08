package ingest

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
)

// An Apple disk image is recognised by its trailer and read by the
// isolated worker as in-process: its checksums are checked, the volumes of
// the disk inside reach the timeline, and the standard artefacts come out
// of it.
func TestDMGThroughIngest(t *testing.T) {
	img := imagetest.DMG(imagetest.APFSGPT(imagetest.APFSMac()), imagetest.DMGOptions{Methods: []uint64{imagetest.DMGZlib, imagetest.DMGADC}})
	digests := map[string]int64{}
	for _, mode := range []string{"in-process", "isolated"} {
		t.Run(mode, func(t *testing.T) {
			c := newCase(t)
			if mode == "isolated" {
				c.isolate(t, "atropos-worker")
			}
			p := filepath.Join(t.TempDir(), "mac.dmg")
			if err := os.WriteFile(p, img, 0o600); err != nil {
				t.Fatal(err)
			}
			c.ingest(t, p)
			for q, want := range map[string]int64{
				"SELECT COUNT(*) FROM evidence WHERE kind = 'dmg-image'":                                           1,
				"SELECT COUNT(*) FROM facts WHERE key = 'dmg.verified' AND value = 'yes'":                          1,
				"SELECT COUNT(*) FROM events WHERE source = 'apfs' AND ts_type = 'quarantine mark set'":            1,
				"SELECT COUNT(*) FROM events WHERE source = 'apfs' AND path = '/p3/docs/ckpt-gone.txt'":            5,
				"SELECT COUNT(*) FROM events WHERE source = 'apfs' AND path LIKE '/p3/<snapshot %>/docs/gone.txt'": 5,
			} {
				if n := c.count(t, q); n != want {
					t.Errorf("%d, want %d: %s", n, want, q)
				}
			}
			e := c.byName(t, "mac.dmg")
			kids, err := c.in.Extract(&e, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			var out []string
			for _, k := range kids {
				out = append(out, strings.TrimPrefix(k.Origin, e.Origin+"!"))
			}
			sort.Strings(out)
			if strings.Join(out, ",") != "/p3/private/var/log/system.log" {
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
