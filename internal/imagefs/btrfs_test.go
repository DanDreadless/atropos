package imagefs

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The Btrfs samples are written by the Linux kernel itself
// (testdata/linux/btrfs/gen.sh, run by vm.sh in a QEMU machine inside a
// container, as Docker Desktop's kernel has no Btrfs): "main" with mkfs's
// defaults, "old" with 4 KiB nodes, mixed block groups, xxhash checksums,
// holes recorded and every file zlib-compressed, and a Fedora-style disk.
// While each was mounted, find, stat, sha256sum, getfattr, getcap and
// getfacl recorded it; the reader must agree with all of it.

func btrfsSample(t *testing.T, name string) (*os.File, int64) {
	t.Helper()
	f, err := os.Open("../../testdata/linux/btrfs/" + name)
	if err != nil {
		t.Skip("testdata/linux/btrfs not present: run gen.sh through vm.sh")
	}
	t.Cleanup(func() { f.Close() })
	st, _ := f.Stat()
	return f, st.Size()
}

func btrfsLines(t *testing.T, name string) []string {
	b, err := os.ReadFile("../../testdata/linux/btrfs/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

type btrfsWalked struct {
	live, deleted, noName map[string]ExtEntry
	stats                 BtrfsStats
}

func walkBtrfsSample(t *testing.T, r io.ReaderAt, size int64) btrfsWalked {
	w := btrfsWalked{live: map[string]ExtEntry{}, deleted: map[string]ExtEntry{}, noName: map[string]ExtEntry{}}
	st, err := WalkBtrfsStats(r, size, func(e ExtEntry) error {
		m := w.live
		switch {
		case e.Orphan != "":
			m = w.noName
		case e.Deleted:
			m = w.deleted
		}
		if _, dup := m[e.Path]; dup {
			t.Errorf("%s listed twice", e.Path)
		}
		m[e.Path] = e
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	w.stats = st
	return w
}

func TestBtrfsAgainstKernel(t *testing.T) {
	for _, name := range []string{"main", "old"} {
		t.Run(name, func(t *testing.T) {
			r, size := btrfsSample(t, name+".btrfs")
			w := walkBtrfsSample(t, r, size)
			got := w.live
			want := 0
			for _, l := range btrfsLines(t, name+".find.out") {
				// %p|%i|%y|%s|%m|%n|%U|%G|%T@|%A@|%C@
				c := strings.Split(l, "|")
				if c[0] == "." {
					continue
				}
				want++
				p := strings.TrimPrefix(c[0], ".")
				e, ok := got[p]
				if !ok {
					t.Errorf("%s: not found", p)
					continue
				}
				ino, _ := strconv.ParseUint(c[1], 10, 64)
				typ := map[string]string{"f": "file", "d": "directory", "l": "symbolic link", "p": "fifo"}[c[2]]
				size, _ := strconv.ParseInt(c[3], 10, 64)
				mode, _ := strconv.ParseUint(c[4], 8, 16)
				if e.Inode != ino || e.Type != typ {
					t.Errorf("%s: %+v; find says %s", p, e, l)
				}
				if ino == btrfsEmptySubvol {
					continue // a subvolume a snapshot only names: the kernel makes up its times
				}
				links, _ := strconv.Atoi(c[5])
				if int(e.Links) != links || uint64(e.Mode&0o7777) != mode || fmt.Sprint(e.UID) != c[6] || fmt.Sprint(e.GID) != c[7] {
					t.Errorf("%s: %+v; find says %s", p, e, l)
				}
				if typ != "directory" && e.Size != size {
					t.Errorf("%s: size %d, find says %d", p, e.Size, size)
				}
				if p == "/@" {
					continue // the held-open file was made in it after find ran
				}
				if !e.Modified.T.Equal(findTime(c[8])) || !e.Changed.T.Equal(findTime(c[10])) {
					t.Errorf("%s: modified %v changed %v; find says %s", p, e.Modified.T, e.Changed.T, l)
				}
				// sha256sum read the files after find ran, moving access times on.
				if e.Accessed.T.Before(findTime(c[9])) {
					t.Errorf("%s: accessed %v; find says %s", p, e.Accessed.T, l)
				}
			}
			if len(got) != want {
				for p := range got {
					found := false
					for _, l := range btrfsLines(t, name+".find.out") {
						if strings.HasPrefix(l, "."+p+"|") {
							found = true
							break
						}
					}
					if !found {
						t.Errorf("%s: not listed by find", p)
					}
				}
				t.Errorf("%d names read, find lists %d", len(got), want)
			}
			for _, l := range btrfsLines(t, name+".birth.out") {
				n, b, _ := strings.Cut(l, "|")
				p := strings.TrimPrefix(n, ".")
				if e, ok := got[p]; p != "" && ok && e.Inode != btrfsEmptySubvol && (!e.Born.Valid || !e.Born.T.Equal(findTime(b))) {
					t.Errorf("%s: born %v, stat says %v", p, e.Born.T, findTime(b))
				}
			}
			// Subvolumes and the snapshot.
			if !got["/@"].SubvolumeRoot || !got["/@home"].SubvolumeRoot || !got["/@/srv"].SubvolumeRoot || !got["/.snapshots/1"].Snapshot {
				t.Errorf("subvolume roots: %+v %+v", got["/@"], got["/.snapshots/1"])
			}
			if got["/@/etc/passwd"].Subvolume == got["/@home/alice/.bash_history"].Subvolume {
				t.Error("@ and @home are not told apart")
			}
			// The snapshot: what it shares unchanged with @ is marked so; the
			// file changed since, and the files deleted from @ since, are not.
			if e := got["/.snapshots/1/etc/passwd"]; !e.Snapshot || !e.Unchanged {
				t.Errorf("snapshot passwd: %+v", e)
			}
			for _, p := range []string{"/.snapshots/1/changed.txt", "/.snapshots/1/block/doomed-3.txt", "/.snapshots/1/small/b.txt", "/.snapshots/1/renamed-before.txt"} {
				if e := got[p]; !e.Snapshot || e.Unchanged {
					t.Errorf("%s: %+v", p, e)
				}
			}
			// Deleted names from old copies of the tree, with their inodes.
			for _, p := range []string{"/@/block/doomed-3.txt", "/@/block/doomed-7.txt", "/@/block/doomed-15.txt", "/@/small/b.txt",
				"/@/gone", "/@/gone/top.txt", "/@/gone/sub", "/@/gone/sub/deep.txt"} {
				e, ok := w.deleted[p]
				if !ok || !e.InodeFree || !e.OldTree || !e.Changed.Valid || !e.Born.Valid || e.Generation == 0 {
					t.Errorf("deleted %s: %+v (found %v)", p, e, ok)
					continue
				}
				// Its times, as the snapshot (taken before the deletions) has them.
				if s, ok := got["/.snapshots/1"+strings.TrimPrefix(p, "/@")]; ok && (!s.Born.T.Equal(e.Born.T) || s.Size != e.Size || s.Type != e.Type) {
					t.Errorf("deleted %s: %+v; the snapshot has %+v", p, e, s)
				}
			}
			if _, ok := w.deleted["/@/renamed-before.txt"]; ok || w.stats.Earlier == 0 {
				t.Errorf("a renamed file's old name is not a deletion (%d earlier names)", w.stats.Earlier)
			}
			for p, e := range w.deleted {
				if !strings.HasPrefix(p, "/@/") {
					t.Errorf("unexpected deleted name %s: %+v", p, e)
				}
			}
			// The held-open file, named by an old copy of the tree.
			held := 0
			for p, e := range w.noName {
				switch e.Orphan {
				case "deleted while open (on the orphan list)":
					held++
					if e.FormerPath != "/@/held.txt" || e.Size != 5000 || !strings.HasPrefix(p, "/"+OrphanDir+"/subvolume ") {
						t.Errorf("held: %s %+v", p, e)
					}
				case "deleted, no name":
				default:
					t.Errorf("unexpected: %s %+v", p, e)
				}
			}
			if held != 1 {
				t.Errorf("%d held-open files", held)
			}
			if w.stats.Subvolumes != 3 || w.stats.Snapshots != 1 {
				t.Errorf("stats: %+v", w.stats)
			}
			// Attributes, as getfattr, getcap and getfacl show them.
			if x := got["/@home/alice/Downloads/tool"]; ExtOrigin(x.Xattrs) != "https://downloads.example.invalid/tool" {
				t.Errorf("download address: %+v", x.Xattrs)
			}
			var caps []string
			for _, x := range got["/@/ping-copy"].Xattrs {
				if x.Name == "security.capability" {
					caps, _, _ = ExtCapabilities(x.Value)
				}
			}
			if strings.Join(caps, ",") != "cap_setuid,cap_net_raw" {
				t.Errorf("capabilities %v", caps)
			}
			keep := got["/@/keep"]
			var acl string
			n := 0
			for _, x := range keep.Xattrs {
				switch {
				case x.Name == "system.posix_acl_access":
					acl, _ = ExtACL(x.Value)
				case strings.HasPrefix(x.Name, "user.attr"):
					n++
					if string(x.Value) != "value "+strings.TrimPrefix(x.Name, "user.attr") {
						t.Errorf("%s = %q", x.Name, x.Value)
					}
				case x.Name == "user.big":
					if string(x.Value) != strings.Repeat("v", 3000) {
						t.Errorf("user.big: %d bytes", len(x.Value))
					}
				}
			}
			if n != 30 || keep.XattrErr != nil {
				t.Errorf("keep: %d attributes, %v", n, keep.XattrErr)
			}
			if acl != "user::rwx,user:1000:rwx,group::r-x,mask::rwx,other::r-x" {
				t.Errorf("ACL %q", acl)
			}
			if l := got["/@/long-link"]; l.Target != strings.TrimSpace(btrfsLines(t, name+".link.out")[0]) {
				t.Errorf("long link target %q", l.Target)
			}
			// Contents, through the FS interface: compressed (zlib, LZO, zstd,
			// inline and not), sparse, preallocated, reflinked and fragmented.
			v, err := openBtrfsView(r, 0, size)
			if err != nil {
				t.Fatal(err)
			}
			sums := btrfsLines(t, name+".sha.out")
			if len(sums) < 3500 {
				t.Fatalf("%d sums", len(sums))
			}
			for _, l := range sums {
				sum, n, _ := strings.Cut(l, "  ")
				p := strings.TrimPrefix(n, ".")
				rd, k, err := v.Open(p)
				if err != nil {
					t.Errorf("%s: %v", p, err)
					continue
				}
				h := sha256.New()
				if c, err := io.Copy(h, rd); err != nil || c != k {
					t.Errorf("%s: read %d of %d: %v", p, c, k, err)
				}
				if fmt.Sprintf("%x", h.Sum(nil)) != sum {
					t.Errorf("%s: content differs", p)
				}
			}
			// The held file's data, from the orphan folder.
			files, _ := v.List("/" + OrphanDir)
			if len(files) != 1 {
				t.Fatalf("orphan folder: %+v", files)
			}
			rd, _, err := v.Open(files[0].Path)
			if err != nil {
				t.Fatal(err)
			}
			h := sha256.New()
			io.Copy(h, rd)
			if fmt.Sprintf("%x", h.Sum(nil)) != strings.TrimSpace(btrfsLines(t, name+".held.sha")[0]) {
				t.Error("held file's content differs")
			}
		})
	}
}

func TestBtrfsListing(t *testing.T) {
	r, size := btrfsSample(t, "main.btrfs")
	v, err := openBtrfsView(r, 0, size)
	if err != nil {
		t.Fatal(err)
	}
	if d := v.Describe(); !strings.HasPrefix(d, `Btrfs volume "main", UUID `) {
		t.Errorf("describe: %s", d)
	}
	root, _ := v.List("/")
	var names []string
	for _, e := range root {
		names = append(names, e.Name+"="+e.Note)
	}
	if s := strings.Join(names, ","); !strings.Contains(s, "@=subvolume 256") || !strings.Contains(s, "@home=subvolume 257") || !strings.Contains(s, OrphanDir) {
		t.Errorf("root: %s", s)
	}
	snaps, _ := v.List("/.snapshots")
	if len(snaps) != 1 || !strings.HasPrefix(snaps[0].Note, "snapshot, subvolume ") || !strings.HasSuffix(snaps[0].Note, "read-only") {
		t.Errorf("snapshots: %+v", snaps)
	}
	list, err := v.List("/@home/alice/Downloads")
	if err != nil || len(list) != 1 || list[0].Note != "downloaded from https://downloads.example.invalid/tool" {
		t.Errorf("%v %+v", err, list)
	}
	if list, _ = v.List("/@/node"); len(list) != 3000 {
		t.Errorf("node directory: %d entries", len(list))
	}
	if list, _ := v.List("/.snapshots/1/srv"); len(list) != 0 {
		t.Errorf("a subvolume the snapshot only names: %+v", list)
	}
	if roots := BtrfsSystemRoots(v); strings.Join(roots, ",") != "/@,/@home,/@/srv" {
		t.Errorf("system roots %v", roots)
	}
}

// The Fedora-style disk: GPT, an EFI partition, and Btrfs with root and
// home subvolumes mounted with zstd compression.
func TestBtrfsDisk(t *testing.T) {
	r, size := btrfsSample(t, "disk.raw")
	fsys, err := Open(r, size)
	if err != nil {
		t.Fatal(err)
	}
	vols := BtrfsVolumes(fsys)
	if len(vols) != 1 || vols[0].Where != "/p2" || vols[0].Label != "fedora" {
		t.Fatalf("%+v", vols)
	}
	if roots := BtrfsSystemRoots(fsys); strings.Join(roots, ",") != "/p2/root,/p2/home" {
		t.Errorf("system roots %v", roots)
	}
	for _, l := range btrfsLines(t, "disk.sha.out") {
		sum, n, _ := strings.Cut(l, "  ")
		p := "/p2" + strings.TrimPrefix(n, ".")
		rd, _, err := fsys.Open(p)
		if err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		h := sha256.New()
		io.Copy(h, rd)
		if fmt.Sprintf("%x", h.Sum(nil)) != sum {
			t.Errorf("%s: content differs", p)
		}
	}
}

// Damaged metadata must give errors, never a crash or a hang.
func TestBtrfsCorrupt(t *testing.T) {
	for _, name := range []string{"main", "old"} {
		r, size := btrfsSample(t, name+".btrfs")
		rec := &recorder{r: r}
		WalkBtrfs(rec, size, func(ExtEntry) error { return nil })
		// The metadata the walk read, less the big scans of the metadata
		// space (changes there are found by the rounds that hit tree blocks).
		var meta [][2]int64
		for _, m := range rec.ranges {
			if m[1] <= 65536 {
				meta = append(meta, m)
			}
		}
		rng := uint64(12345)
		next := func(n int64) int64 {
			rng ^= rng << 13
			rng ^= rng >> 7
			rng ^= rng << 17
			return int64(rng % uint64(n))
		}
		rounds := 1000
		if testing.Short() {
			rounds = 20
		}
		for i := 0; i < rounds; i++ {
			c := corrupt{r: r, changed: map[int64]byte{}}
			for k := 0; k < 1+int(next(32)); k++ {
				m := meta[next(int64(len(meta)))]
				c.changed[m[0]+next(m[1])] = byte(next(256))
			}
			done := make(chan any, 1)
			go func() {
				defer func() { done <- recover() }()
				n := 0
				WalkBtrfs(c, size, func(ExtEntry) error {
					if n++; n > 1_000_000 {
						return io.EOF
					}
					return nil
				})
				if v, err := openBtrfsView(c, 0, size); err == nil {
					for _, dir := range []string{"/", "/@", "/@/z", "/@/lz", "/@/zl"} {
						list, _ := v.List(dir)
						for _, e := range list {
							if !e.IsDir {
								if rd, _, err := v.Open(e.Path); err == nil {
									io.Copy(io.Discard, io.LimitReader(rd, 1<<20))
								}
							}
						}
					}
				}
			}()
			select {
			case p := <-done:
				if p != nil {
					t.Fatalf("%s round %d: panic %v (changes %v)", name, i, p, c.changed)
				}
			case <-time.After(60 * time.Second):
				t.Fatalf("%s round %d: hung (changes %v)", name, i, c.changed)
			}
		}
	}
}

// Damaged compressed data must give an error or short output, never a
// crash; and the LZO reader must give back what was put in.
func TestBtrfsDecompressDamaged(t *testing.T) {
	var zb bytes.Buffer
	zw := zlib.NewWriter(&zb)
	zw.Write(bytes.Repeat([]byte("abcdefgh"), 2000))
	zw.Close()
	inputs := [][]byte{zb.Bytes(), {0x11, 0, 0}, {}, {0xff, 0xff, 0xff, 0xff}}
	rng := uint64(99)
	for i := 0; i < 3000; i++ {
		src := inputs[i%len(inputs)]
		b := append([]byte{}, src...)
		for k := 0; k < 4 && len(b) > 0; k++ {
			rng ^= rng << 13
			rng ^= rng >> 7
			rng ^= rng << 17
			b[rng%uint64(len(b))] = byte(rng >> 8)
		}
		for _, kind := range []byte{btrfsCompZlib, btrfsCompLZO, btrfsCompZstd} {
			out, _ := btrfsDecompress(kind, b, 16000, 4096)
			if len(out) > 16000 {
				t.Fatalf("%d bytes out", len(out))
			}
		}
		lzo1x(b, 4096)
	}
}
