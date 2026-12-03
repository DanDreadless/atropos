package imagefs

import (
	"bytes"
	"testing"

	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
)

// Deleting a folder frees its clusters in the FAT, and its first cluster
// keeps the folder's entries until reused. A deleted folder is entered when
// that cluster is free and still begins with its own "." entry; free
// clusters that begin a folder no entry names are given as orphans.
func TestFATDeletedAndOrphanFolders(t *testing.T) {
	img := imagetest.FAT16WithFreeFolders()
	got := map[string]FATEntry{}
	carve, err := WalkFATCarving(bytes.NewReader(img), int64(len(img)), func(e FATEntry) error {
		if _, dup := got[e.Path]; dup {
			t.Errorf("%s given twice", e.Path)
		}
		got[e.Path] = e
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/_LDDIR/_LANS.TXT", "/_LDDIR/_UB", "/_LDDIR/_UB/_EEP.TXT"} {
		if e, ok := got[p]; !ok || !e.Deleted || !e.InFreeCluster || e.Orphan {
			t.Errorf("%s: %+v (present %v)", p, e, ok)
		}
	}
	for _, p := range []string{"/$OrphanFolders/cluster 20", "/$OrphanFolders/cluster 20/LOST.TXT", "/$OrphanFolders/cluster 20/INNER", "/$OrphanFolders/cluster 20/INNER/ALSO.TXT"} {
		if e, ok := got[p]; !ok || !e.Deleted || !e.InFreeCluster || !e.Orphan {
			t.Errorf("%s: %+v (present %v)", p, e, ok)
		}
	}
	if e := got["/$OrphanFolders/cluster 20/LOST.TXT"]; e.Size != 9 || e.Cluster != 22 || e.Offset != int64(49664+18*2048+64) {
		t.Errorf("orphan file: %+v", e)
	}
	for p := range got {
		switch p {
		case "/_EUSED/IMG_0001.JPG", "/$OrphanFolders/cluster 21", "/$OrphanFolders/cluster 30", "/_OTDIR/DECOY.TXT":
			t.Errorf("%s should not be there", p)
		}
	}
	// OLDDIR, SUB, and INNER inside the orphan.
	if carve.Entered != 3 || carve.Orphans != 1 || carve.Cut || carve.Examined == 0 {
		t.Errorf("carve: %+v", carve)
	}
	if e := got["/DCIM/img_0001.jpg"]; e.Deleted || e.InFreeCluster {
		t.Errorf("a file in use: %+v", e)
	}
}
