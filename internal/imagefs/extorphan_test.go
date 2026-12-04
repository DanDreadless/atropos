package imagefs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func orphanSample(t *testing.T, name string) []byte {
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "linux", "orphan", name))
	if err != nil {
		t.Skip("no orphan samples in testdata/linux/orphan")
	}
	return b
}

// Volumes copied while mounted with a deleted file still held open
// (testdata/linux/orphan/gen.sh): listed in the orphan file (ext4's default
// since e2fsprogs 1.47) or on the older chain from s_last_orphan. The file
// is found, browsable, and its contents hash to the value taken before it
// was deleted.
func TestExtDeletedWhileOpen(t *testing.T) {
	for _, c := range []struct{ image, where, inode, sha string }{
		{"orphanfile.ext4", "in the orphan file", "14", "0b11eefb99542c6d2195add13d18cd90951b07ef3192e63a1e866baf75ad7bdc"},
		{"orphanlist.ext4", "on the orphan list", "13", "0aa41979588d0db46899ce19bf2b18ebd5cfadc9d70425550b4a5d59b6453f72"},
	} {
		b := orphanSample(t, c.image)
		var got []string
		if err := WalkExt(bytes.NewReader(b), int64(len(b)), func(e ExtEntry) error {
			if e.Orphan != "" {
				got = append(got, e.Path+" | "+e.Orphan)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		path := "/" + OrphanDir + "/inode " + c.inode
		if want := path + " | deleted while open (" + c.where + ")"; strings.Join(got, "\n") != want {
			t.Errorf("%s: %q, want %q", c.image, got, want)
		}
		fsys, err := Open(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatal(err)
		}
		if root := listing(t, fsys, "/"); root != OrphanDir+" lost+found keep.txt" {
			t.Errorf("%s root %q", c.image, root)
		}
		r, n, err := fsys.Open(path)
		if err != nil || n != 20000 {
			t.Fatalf("%s: %v (%d bytes)", c.image, err, n)
		}
		h := sha256.New()
		io.Copy(h, r)
		if s := hex.EncodeToString(h.Sum(nil)); s != c.sha {
			t.Errorf("%s: %s", c.image, s)
		}
		for _, bad := range []string{"/" + OrphanDir + "/inode 2", "/" + OrphanDir + "/inode x", "/" + OrphanDir + "/inode 12"} {
			if _, _, err := fsys.Open(bad); err == nil {
				t.Errorf("%s opened", bad)
			}
		}
	}
}

// A deleted folder's files, whose names went with it, and a name removed
// with debugfs while the inode stayed in use (e2fsck calls it unattached).
func TestExtUnnamedInodes(t *testing.T) {
	b := orphanSample(t, "unnamed.ext4")
	var got []string
	WalkExt(bytes.NewReader(b), int64(len(b)), func(e ExtEntry) error {
		if e.Orphan != "" {
			s := e.Path + " | " + e.Orphan + " | " + e.Type
			if e.InodeFree && e.DeletedAt.Valid && e.Born.Valid {
				s += " | dated"
			}
			got = append(got, s)
		}
		return nil
	})
	want := []string{
		"/<unnamed inode 13> | deleted, no name | directory | dated",
		"/<unnamed inode 14> | deleted, no name | file | dated",
		"/<unnamed inode 15> | deleted, no name | file | dated",
		"/<unnamed inode 16> | in use, no name | file",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got:\n%s", strings.Join(got, "\n"))
	}
	fsys, _ := Open(bytes.NewReader(b), int64(len(b)))
	if root := listing(t, fsys, "/"); root != "lost+found keep.txt" {
		t.Errorf("root %q", root)
	}
}

// Damaged orphan chains, orphan files and inode tables must not crash or hang.
func TestExtOrphanCorrupt(t *testing.T) {
	b := orphanSample(t, "orphanlist.ext4")
	f, err := openExt(bytes.NewReader(b), 0, int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	table, _ := f.inodeTable(0)
	at := int(int64(table) * f.block)
	seed := uint32(3)
	next := func(n int) int { seed = seed*1664525 + 1013904223; return int(seed>>8) % n }
	for i := 0; i < 200; i++ {
		c := append([]byte{}, b...)
		for k := 0; k < 1+next(10); k++ {
			switch next(3) {
			case 0: // s_last_orphan
				c[1024+0xE8+next(4)] = byte(next(256))
			default: // the first 20 inodes, dtime chains included
				c[at+next(20*int(f.inodeSize))] = byte(next(256))
			}
		}
		WalkExt(bytes.NewReader(c), int64(len(c)), func(ExtEntry) error { return nil })
		if fsys, err := Open(bytes.NewReader(c), int64(len(c))); err == nil {
			for _, e := range func() []Entry { l, _ := fsys.List("/" + OrphanDir); return l }() {
				if r, _, err := fsys.Open(e.Path); err == nil {
					io.Copy(io.Discard, r)
				}
			}
		}
	}
}
