package ingest

import (
	"path/filepath"
	"testing"
)

// A file deleted while still open, in a volume copied while mounted
// (testdata/linux/orphan/gen.sh): on the timeline, and copied out of
// <orphan files> as evidence whose hash is the file's before deletion.
func TestExtOrphanThroughIngest(t *testing.T) {
	img := filepath.Join("..", "..", "testdata", "linux", "orphan", "orphanfile.ext4")
	if !fileExists(img) {
		t.Skip("no orphan samples; run testdata/linux/orphan/gen.sh")
	}
	for _, mode := range []string{"in-process", "isolated"} {
		t.Run(mode, func(t *testing.T) {
			c := newCase(t)
			if mode == "isolated" {
				c.isolate(t, "atropos-worker")
			}
			c.ingest(t, img)
			if n := c.count(t, "SELECT COUNT(*) FROM events WHERE path = '/<orphan files>/inode 14' AND ts_type LIKE 'deleted ext %' AND message LIKE '%deleted while a program still had it open%'"); n == 0 {
				t.Error("no timeline events for the orphan")
			}
			e := c.byName(t, "orphanfile.ext4")
			kids, err := c.in.Extract(&e, []string{"/<orphan files>"}, false)
			if err != nil || len(kids) != 1 {
				t.Fatalf("%v, %d children", err, len(kids))
			}
			if kids[0].SHA256 != "0b11eefb99542c6d2195add13d18cd90951b07ef3192e63a1e866baf75ad7bdc" || kids[0].Origin != e.Origin+"!/<orphan files>/inode 14" {
				t.Errorf("child %s %s", kids[0].SHA256, kids[0].Origin)
			}
			c.verifyOK(t)
		})
	}
}
