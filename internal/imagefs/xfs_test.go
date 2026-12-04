package imagefs

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The XFS samples are made by the Linux kernel itself (testdata/linux/xfs/
// gen.sh, in a privileged container): version 5 with and without bigtime,
// and version 4 (filled by mkfs.xfs, as current kernels no longer mount
// it). While each was mounted, find, stat and sha256sum recorded every
// file; the reader must agree with all of it.

func xfsSample(t *testing.T, name string) (*os.File, int64) {
	t.Helper()
	f, err := os.Open("../../testdata/linux/xfs/" + name + ".xfs")
	if err != nil {
		t.Skip("testdata/linux/xfs not present: run gen.sh")
	}
	t.Cleanup(func() { f.Close() })
	st, _ := f.Stat()
	return f, st.Size()
}

// findTime turns find's seconds with ten decimals into a time.
func findTime(s string) time.Time {
	sec, frac, _ := strings.Cut(s, ".")
	n, _ := strconv.ParseInt(sec, 10, 64)
	frac = (frac + "000000000")[:9]
	ns, _ := strconv.ParseInt(frac, 10, 64)
	return time.Unix(n, ns).UTC()
}

func readLines(t *testing.T, name string) []string {
	b, err := os.ReadFile("../../testdata/linux/xfs/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func TestXFSAgainstKernel(t *testing.T) {
	for _, tc := range []struct {
		name, find string
		born       bool
	}{{"v5", "v5.find.out", true}, {"v5nobig", "v5nobig.find.out", true}, {"v4", "v4.tree.out", false}} {
		t.Run(tc.name, func(t *testing.T) {
			r, size := xfsSample(t, tc.name)
			got := map[string]ExtEntry{}
			deleted := map[string]ExtEntry{}
			if err := WalkXFS(r, size, func(e ExtEntry) error {
				switch {
				case e.Orphan != "":
					t.Errorf("unexpected inode with no name: %+v", e)
				case e.Deleted:
					deleted[e.Path] = e
				default:
					if _, dup := got[e.Path]; dup {
						t.Errorf("%s listed twice", e.Path)
					}
					got[e.Path] = e
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			lines := readLines(t, tc.find)
			want := 0
			for _, l := range lines {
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
				links, _ := strconv.Atoi(c[5])
				if tc.name == "v4" {
					// mkfs.xfs filled it from a copy: other inode numbers, its
					// own times (checked against xfs_db below) and hard links
					// made separate files.
					ino, links = e.Inode, int(e.Links)
				}
				if e.Inode != ino || e.Type != typ || int(e.Links) != links || uint64(e.Mode&0o7777) != mode || fmt.Sprint(e.UID) != c[6] || fmt.Sprint(e.GID) != c[7] {
					t.Errorf("%s: %+v; find says %s", p, e, l)
				}
				if typ != "directory" && e.Size != size {
					t.Errorf("%s: size %d, find says %d", p, e.Size, size)
				}
				if tc.name != "v4" && !e.Modified.T.Equal(findTime(c[8])) {
					t.Errorf("%s: modified %v, find says %v", p, e.Modified.T, findTime(c[8]))
				}
				// sha256sum read the files after find ran, moving access times on.
				if tc.name != "v4" && (e.Accessed.T.Before(findTime(c[9])) || !e.Changed.T.Equal(findTime(c[10]))) {
					t.Errorf("%s: accessed %v changed %v; find says %s", p, e.Accessed.T, e.Changed.T, l)
				}
				if !tc.born && e.Born.Valid {
					t.Errorf("%s: a version 4 inode has no creation time", p)
				}
			}
			if len(got) != want {
				t.Errorf("%d names read, find lists %d", len(got), want)
			}
			if tc.born {
				for _, l := range readLines(t, tc.name+".birth.out") {
					name, w, _ := strings.Cut(l, "|")
					p := strings.TrimPrefix(name, ".")
					if p == "" {
						continue
					}
					if e := got[p]; !e.Born.Valid || !e.Born.T.Equal(findTime(w)) {
						t.Errorf("%s: born %v, stat says %v", p, e.Born.T, findTime(w))
					}
				}
				// The four deleted names: three with their freed inodes'
				// times, and one whose inode the script's later files reused.
				for _, p := range []string{"/block/f7.txt", "/block/f8.txt", "/block/f20.txt"} {
					e, ok := deleted[p]
					if !ok || !e.InodeFree || e.Type != "file" || !e.Changed.Valid || !e.Born.Valid || e.Mode != 0 {
						t.Errorf("deleted %s: %+v (found %v)", p, e, ok)
					}
				}
				if e := deleted["/leaf/entry-with-a-longer-name-100.txt"]; !e.InodeReused || e.Inode != got["/home/alice/Downloads/tool"].Inode || e.Changed.Valid {
					t.Errorf("deleted leaf name: %+v", e)
				}
				if len(deleted) != 4 {
					t.Errorf("%d deleted names, want 4: %v", len(deleted), deleted)
				}
				if x := got["/home/alice/Downloads/tool"]; ExtOrigin(x.Xattrs) != "https://downloads.example.invalid/tool" {
					t.Errorf("download address: %+v", x.Xattrs)
				}
				if l := got["/long-link"]; l.Target != strings.TrimSpace(readLines(t, tc.name+".link.out")[0]) {
					t.Errorf("long link target %q", l.Target)
				}
			}
			if tc.name == "v4" {
				xfsdbTimes(t, got)
			}
			// Contents, through the FS interface.
			v, err := openXFSView(r, 0, size)
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range readLines(t, tc.name+".sha.out") {
				sum, name, _ := strings.Cut(l, "  ")
				p := strings.TrimPrefix(name, ".")
				rd, n, err := v.Open(p)
				if err != nil {
					t.Errorf("%s: %v", p, err)
					continue
				}
				h := sha256.New()
				if k, err := io.Copy(h, rd); err != nil || k != n {
					t.Errorf("%s: read %d of %d: %v", p, k, n, err)
				}
				if fmt.Sprintf("%x", h.Sum(nil)) != sum {
					t.Errorf("%s: content differs", p)
				}
			}
		})
	}
}

func TestXFSListing(t *testing.T) {
	r, size := xfsSample(t, "v5")
	v, err := openXFSView(r, 0, size)
	if err != nil {
		t.Fatal(err)
	}
	if d := v.Describe(); !strings.Contains(d, `XFS (version 5) volume "v5"`) {
		t.Errorf("describe: %s", d)
	}
	list, err := v.List("/home/alice/Downloads")
	if err != nil || len(list) != 1 || list[0].Note != "downloaded from https://downloads.example.invalid/tool" {
		t.Errorf("%v %+v", err, list)
	}
	list, _ = v.List("/node")
	if len(list) != 3000 {
		t.Errorf("node directory: %d entries", len(list))
	}
}

// xfsdbTimes checks version 4's times and sizes against xfs_db's reading.
func xfsdbTimes(t *testing.T, got map[string]ExtEntry) {
	var path string
	vals := map[string]string{}
	check := func() {
		if path == "" {
			return
		}
		e := got[path]
		at := func(k string) time.Time {
			tm, err := time.Parse("Mon Jan _2 15:04:05 2006", vals[k+".sec"])
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			ns, _ := strconv.Atoi(vals[k+".nsec"])
			return tm.Add(time.Duration(ns))
		}
		if !e.Accessed.T.Equal(at("core.atime")) || !e.Modified.T.Equal(at("core.mtime")) || !e.Changed.T.Equal(at("core.ctime")) ||
			fmt.Sprint(e.Links) != vals["core.nlinkv2"] || (!e.IsDir && fmt.Sprint(e.Size) != vals["core.size"]) {
			t.Errorf("%s: %+v; xfs_db says %v", path, e, vals)
		}
	}
	n := 0
	for _, l := range readLines(t, "v4.xfsdb.out") {
		if p, ok := strings.CutPrefix(l, "== "); ok {
			check()
			path, vals = p, map[string]string{}
			n++
			continue
		}
		k, v, _ := strings.Cut(l, " = ")
		vals[k] = v
	}
	check()
	if n != 8 {
		t.Errorf("%d paths in xfs_db's output", n)
	}
}

func TestXFSSpecial(t *testing.T) {
	r, size := xfsSample(t, "special")
	got := map[string]ExtEntry{}
	var noName []ExtEntry
	if err := WalkXFS(r, size, func(e ExtEntry) error {
		if e.Orphan != "" {
			noName = append(noName, e)
		} else {
			got[e.Path] = e
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Capabilities and the ACL, as getcap and getfacl show them.
	var caps []string
	var acl string
	for _, x := range got["/capped"].Xattrs {
		if x.Name == "security.capability" {
			caps, _, _ = ExtCapabilities(x.Value)
		}
	}
	for _, x := range got["/acl.txt"].Xattrs {
		if x.Name == "system.posix_acl_access" {
			acl, _ = ExtACL(x.Value)
		}
	}
	if strings.Join(caps, ",") != "cap_setuid,cap_net_raw" { // in the kernel's order
		t.Errorf("capabilities %v", caps)
	}
	if acl != "user::rw-,user:1000:rw-,group::r--,group:100:r--,mask::rw-,other::r--" {
		t.Errorf("ACL %q", acl)
	}
	// Forty attributes in a leaf block, and a 9,000-byte value in blocks of
	// its own.
	m := got["/many"]
	if len(m.Xattrs) != 40 || m.XattrErr != nil {
		t.Errorf("many: %d attributes, %v", len(m.Xattrs), m.XattrErr)
	}
	for _, x := range m.Xattrs {
		n := strings.TrimPrefix(x.Name, "user.attribute-number-")
		if string(x.Value) != "value of attribute "+n {
			t.Errorf("%s = %q", x.Name, x.Value)
		}
	}
	b := got["/bigattr"]
	if len(b.Xattrs) != 1 || b.Xattrs[0].Name != "user.big" || string(b.Xattrs[0].Value) != strings.Repeat("Q", 9000) {
		t.Errorf("bigattr: %v %d", b.XattrErr, len(b.Xattrs))
	}
	// The deleted folder and its three files, which no name leads to: the
	// root is small enough to be held in its inode, and the kernel zeroes
	// a name removed from such a folder.
	if _, ok := got["/gone"]; ok {
		t.Error("a name removed from a short-form folder was found")
	}
	kinds := map[string]int{}
	lost := strings.TrimSpace(readLines(t, "special.lost.ino")[0])
	for _, e := range noName {
		kinds[e.Orphan]++
		switch e.Orphan {
		case "deleted while open (on the unlinked list)":
			if e.Path != "/<orphan files>/inode "+fmt.Sprint(e.Inode) || e.Size != 20000 || e.Links != 0 || e.Type != "file" {
				t.Errorf("held: %+v", e)
			}
		case "in use, no name":
			if fmt.Sprint(e.Inode) != lost || e.Size != 16 || e.Links != 1 {
				t.Errorf("lost: %+v", e)
			}
		case "deleted, no name":
			if !e.InodeFree || !e.Changed.Valid || e.Type != "unknown" {
				t.Errorf("deleted, no name: %+v", e)
			}
		}
	}
	if kinds["deleted while open (on the unlinked list)"] != 1 || kinds["in use, no name"] != 1 || kinds["deleted, no name"] != 4 || len(noName) != 6 {
		t.Errorf("inodes no name leads to: %v", kinds)
	}
	// The held file's data, through the image browser.
	v, _ := openXFSView(r, 0, size)
	root, _ := v.List("/")
	var dir *Entry
	for i := range root {
		if root[i].Name == OrphanDir {
			dir = &root[i]
		}
	}
	if dir == nil {
		t.Fatal("no orphan folder")
	}
	files, _ := v.List("/" + OrphanDir)
	if len(files) != 1 {
		t.Fatalf("%v", files)
	}
	rd, n, err := v.Open(files[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	io.Copy(h, rd)
	if fmt.Sprintf("%x", h.Sum(nil)) != strings.TrimSpace(readLines(t, "special.held.sha")[0]) || n != 20000 {
		t.Error("held file's content differs")
	}
}

// recorder notes the ranges a walk reads; corrupt overlays changed bytes.
type recorder struct {
	r      io.ReaderAt
	ranges [][2]int64
}

func (x *recorder) ReadAt(p []byte, off int64) (int, error) {
	x.ranges = append(x.ranges, [2]int64{off, int64(len(p))})
	return x.r.ReadAt(p, off)
}

type corrupt struct {
	r       io.ReaderAt
	changed map[int64]byte
}

func (c corrupt) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.r.ReadAt(p, off)
	for at, v := range c.changed {
		if at >= off && at < off+int64(n) {
			p[at-off] = v
		}
	}
	return n, err
}

// Damaged metadata must give errors, never a crash or a hang.
func TestXFSCorrupt(t *testing.T) {
	for _, name := range []string{"special", "v5"} {
		r, size := xfsSample(t, name)
		rec := &recorder{r: r}
		WalkXFS(rec, size, func(ExtEntry) error { return nil })
		meta := rec.ranges
		rng := uint64(12345)
		next := func(n int64) int64 {
			rng ^= rng << 13
			rng ^= rng >> 7
			rng ^= rng << 17
			return int64(rng % uint64(n))
		}
		rounds := 1000
		if testing.Short() {
			rounds = 30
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
				WalkXFS(c, size, func(ExtEntry) error {
					if n++; n > 1_000_000 {
						return io.EOF
					}
					return nil
				})
				if v, err := openXFSView(c, 0, size); err == nil {
					list, _ := v.List("/")
					for _, e := range list {
						if !e.IsDir {
							if rd, _, err := v.Open(e.Path); err == nil {
								io.Copy(io.Discard, io.LimitReader(rd, 1<<20))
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
			case <-time.After(30 * time.Second):
				t.Fatalf("%s round %d: hung (changes %v)", name, i, c.changed)
			}
		}
	}
}

// dfVFS's public XFS volume, against dfVFS's own test expectations
// (tests/vfs/xfs_file_entry.py and tests/file_io/xfs_file_io.py).
func TestXFSDFVFS(t *testing.T) {
	f, err := os.Open("../../testdata/xfs/xfs.raw")
	if err != nil {
		t.Skip("testdata/xfs/xfs.raw not present: run scripts/fetch-testdata.sh")
	}
	defer f.Close()
	st, _ := f.Stat()
	got := map[string]ExtEntry{}
	if err := WalkXFS(f, st.Size(), func(e ExtEntry) error {
		if !e.Deleted && e.Orphan == "" {
			got[e.Path] = e
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	v, _ := openXFSView(f, 0, st.Size())
	root, _ := v.List("/")
	var names []string
	for _, e := range root {
		names = append(names, e.Name)
	}
	if strings.Join(names, ",") != "a_directory,a_link,passwords.txt" {
		t.Errorf("root: %v", names)
	}
	a := got["/a_directory/another_file"]
	if a.Inode != 11078 || a.Mode != 0o100664 || a.Links != 1 || a.UID != 1000 || a.GID != 1000 || a.Size != 22 ||
		!a.Modified.Valid || !a.Accessed.Valid || !a.Changed.Valid || !a.Born.Valid {
		t.Errorf("another_file: %+v", a)
	}
	if p := got["/passwords.txt"]; p.Inode != 11077 || p.Size != 116 {
		t.Errorf("passwords.txt: %+v", p)
	}
	if d := got["/a_directory"]; d.Inode != 11075 || !d.IsDir {
		t.Errorf("a_directory: %+v", d)
	}
	if l := got["/a_link"]; l.Inode != 11079 || !strings.HasSuffix(l.Target, "another_file") {
		t.Errorf("a_link: %+v", l)
	}
	x := got["/a_directory/a_file"]
	// Two attributes, as dfVFS counts: an SELinux label and user.myxattr.
	if x.Inode != 11076 || len(x.Xattrs) != 2 || x.Xattrs[0].Name != "security.selinux" || ExtXattrText(x.Xattrs[0]) != "unconfined_u:object_r:unlabeled_t:s0" ||
		x.Xattrs[1].Name != "user.myxattr" || string(x.Xattrs[1].Value) != "My extended attribute" {
		t.Errorf("a_file: %+v", x)
	}
	if r, n, err := v.Open("/passwords.txt"); err != nil || n != 116 {
		t.Errorf("open: %v %d", err, n)
	} else if b, _ := io.ReadAll(r); len(b) != 116 {
		t.Errorf("read %d bytes", len(b))
	}
}
