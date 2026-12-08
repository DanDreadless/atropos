package ingest

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
	"github.com/DanDreadless/atropos/internal/store"
)

// An Apple sparse bundle: its Info.plist is recognised by its contents, and
// its bands are the files named for them in the bands folder beside it.
// The disk is read through the Info.plist, in-process and isolated alike;
// the bands are not read on their own, and a file of a band's name in
// another bundle's folder is not taken.
func TestSparseBundleThroughIngest(t *testing.T) {
	disk := imagetest.APFSGPT(imagetest.APFSMac())
	files := imagetest.SparseBundle(disk, 64<<10)
	counts := map[string]int64{}
	for _, mode := range []string{"in-process", "isolated"} {
		t.Run(mode, func(t *testing.T) {
			c := newCase(t)
			if mode == "isolated" {
				c.isolate(t, "atropos-worker")
			}
			root := filepath.Join(t.TempDir(), "Mac.sparsebundle")
			other := filepath.Join(t.TempDir(), "Other.sparsebundle")
			var paths []string
			write := func(p string, b []byte) {
				os.MkdirAll(filepath.Dir(p), 0o700)
				if err := os.WriteFile(p, b, 0o600); err != nil {
					t.Fatal(err)
				}
				paths = append(paths, p)
			}
			for name, b := range files {
				write(filepath.Join(root, filepath.FromSlash(name)), b)
			}
			write(filepath.Join(other, "bands", "0"), []byte("not this one\n"))
			sort.Strings(paths)
			c.ingest(t, paths...)
			var info, band0, token, decoy store.Evidence
			for _, e := range c.evidence(t) {
				switch {
				case strings.Contains(e.Origin, "Other.sparsebundle"):
					decoy = e
				case e.Kind == "dmg-sparsebundle" && e.DuplicateOf == nil: // Info.plist or its copy
					info = e
				case e.Name == "0":
					band0 = e
				case e.Name == "token":
					token = e
				}
			}
			if info.Kind != "dmg-sparsebundle" || info.Status != "parsed" || info.EventCount == 0 {
				t.Fatalf("Info.plist: %+v", info)
			}
			for _, x := range []store.Evidence{band0, token} {
				if x.Parser != "sparsebundle-part" || x.EventCount != 0 || !strings.Contains(x.Notes, "of the Apple sparse bundle whose Info.plist is evidence #"+strconv.FormatInt(info.ID, 10)) {
					t.Errorf("%s: %+v", x.Name, x)
				}
			}
			if !strings.Contains(band0.Notes, "band 0 (bytes 0 to 65535 of the disk)") {
				t.Error(band0.Notes)
			}
			if decoy.Parser == "sparsebundle-part" {
				t.Errorf("a band of another folder was taken: %+v", decoy)
			}
			for q, want := range map[string]int64{
				"SELECT COUNT(*) FROM facts WHERE key = 'dmg.format' AND value = 'sparse bundle (UDSB)'":                      1,
				"SELECT COUNT(*) FROM events WHERE source = 'apfs' AND ts_type = 'quarantine mark set'":                       1,
				"SELECT COUNT(*) FROM events WHERE source = 'apfs' AND path = '/p3/docs/ckpt-gone.txt'":                       5,
				"SELECT COUNT(*) FROM events WHERE evidence_id <> " + strconv.FormatInt(info.ID, 10) + " AND source = 'apfs'": 0,
			} {
				if n := c.count(t, q); n != want {
					t.Errorf("%d, want %d: %s", n, want, q)
				}
			}
			kids, err := c.in.Extract(&info, nil, true)
			if err != nil || len(kids) != 1 || !strings.HasSuffix(kids[0].Origin, "!/p3/private/var/log/system.log") {
				t.Errorf("copied out %+v %v", kids, err)
			}
			counts[mode] = c.count(t, "SELECT COUNT(*) FROM events")
			c.verifyOK(t)
		})
	}
	if counts["in-process"] != counts["isolated"] {
		t.Errorf("event counts differ: %v", counts)
	}
}

// Without its bands, the Info.plist says what is missing.
func TestSparseBundleWithoutBands(t *testing.T) {
	files := imagetest.SparseBundle(imagetest.APFSGPT(imagetest.APFSMac()), 64<<10)
	p := filepath.Join(t.TempDir(), "Info.plist")
	os.WriteFile(p, files["Info.plist"], 0o600)
	c := newCase(t)
	c.ingest(t, p)
	e := c.byName(t, "Info.plist")
	if e.Kind != "dmg-sparsebundle" || !strings.Contains(e.Notes, "bands of this sparse bundle is in the case: add the bundle's folder") {
		t.Errorf("%s %s: %s", e.Kind, e.Status, e.Notes)
	}
}
