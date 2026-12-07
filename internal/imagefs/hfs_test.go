package imagefs

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
)

func hfsWalk(t *testing.T, r io.ReaderAt, size int64) (map[string]ExtEntry, HFSStats) {
	t.Helper()
	got := map[string]ExtEntry{}
	st, err := WalkHFSStats(r, size, func(e ExtEntry) error {
		if _, dup := got[e.Path]; dup {
			t.Errorf("%s twice", e.Path)
		}
		got[e.Path] = e
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return got, st
}

func hfsRead(t *testing.T, fs FS, path string) []byte {
	t.Helper()
	r, n, err := fs.Open(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	b, err := io.ReadAll(r)
	if err != nil || int64(len(b)) != n {
		t.Fatalf("%s: %d bytes of %d, %v", path, len(b), n, err)
	}
	return b
}

// dfVFS's public HFS+ volume and its Apple Partition Map disk, against The
// Sleuth Kit 4.12.1 (fls -m for names and times, icat for contents; see
// docs/COMPARISON.md).
func TestHFSSamples(t *testing.T) {
	open := func(name string) (*os.File, int64) {
		f, err := os.Open("../../testdata/macos/hfs/" + name)
		if err != nil {
			t.Skip("testdata/macos/hfs not present: run scripts/fetch-testdata.sh")
		}
		st, _ := f.Stat()
		t.Cleanup(func() { f.Close() })
		return f, st.Size()
	}
	f, size := open("hfsplus.raw")
	got, st := hfsWalk(t, f, size)
	var names []string
	for p := range got {
		names = append(names, p)
	}
	sort.Strings(names)
	want := "/.HFS+ Private Directory Data^ /.fseventsd /.fseventsd/00000000171494cb /.fseventsd/00000000171494cc /.fseventsd/fseventsd-uuid " +
		"/^^^^HFS+ Private Data /a_directory /a_directory/a_file /a_directory/a_resourcefork /a_directory/another_file /a_link /passwords.txt"
	if strings.Join(names, " ") != want || st.Deleted != 0 {
		t.Errorf("names %v, %d deleted", names, st.Deleted)
	}
	e := got["/a_directory/a_file"]
	at := time.Date(2022, 1, 14, 7, 19, 42, 0, time.UTC)
	if e.Inode != 19 || e.Size != 53 || e.Mode != 0100644 || !e.Modified.T.Equal(at) || !e.Born.T.Equal(at) || !e.Changed.T.Equal(at) || !e.Accessed.T.Equal(at) {
		t.Errorf("a_file: %+v", e)
	}
	if len(e.Xattrs) != 1 || e.Xattrs[0].Name != "myxattr" || string(e.Xattrs[0].Value) != "My extended attribute" {
		t.Errorf("a_file attributes: %+v", e.Xattrs)
	}
	if l := got["/a_link"]; l.Type != "symbolic link" || l.Target != "a_directory/another_file" {
		t.Errorf("a_link: %+v", l)
	}
	if r := got["/a_directory/a_resourcefork"]; len(r.Xattrs) != 1 || string(r.Xattrs[0].Value) != "My resource fork\n" {
		t.Errorf("resource fork: %+v", r.Xattrs)
	}
	if u := got["/.fseventsd/fseventsd-uuid"]; !u.Born.T.Equal(at) || !u.Modified.T.Equal(at.Add(4*time.Second)) || !u.Added.T.Equal(at) {
		t.Errorf("fseventsd-uuid: %+v", u)
	}
	fs, err := Open(f, size)
	if err != nil {
		t.Fatal(err)
	}
	if d := fs.Describe(); d != `HFS+ volume "hfsplus_test", id c7ad25cb22ff8791` {
		t.Errorf("%s", d)
	}
	for p, h := range map[string]string{ // icat's
		"/a_directory/a_file":          "4a49638d0e1055fd9e4c17fef7fdf4d6ccf892b6d9c2f64164203c4bfb0ec92d",
		"/passwords.txt":               "02a2a6af2f1ecf4720d7d49d640f0d0a269a7ec733e41973bdd34f09dad0e252",
		"/a_directory/another_file":    "c7fbc0e821c0871805a99584c6a384533909f68a6bbe9a2a687d28d9f3b10c16",
		"/.fseventsd/fseventsd-uuid":   "4a3a8010129b8b03eaf0a57b2947dea402e69e8e718e7bde36f5e4204df547ff",
		"/.fseventsd/00000000171494cb": "f668578232ceb08dba9f9f3e091565fc8cc11cec63e450f3b850e04c453c51dd",
		"/.fseventsd/00000000171494cc": "96ab3370de0590836a68157441daec7ba58caabb4f2d2f954059e085ec5b975e",
	} {
		if s := fmt.Sprintf("%x", sha256.Sum256(hfsRead(t, fs, p))); s != h {
			t.Errorf("%s: sha256 %s, icat %s", p, s, h)
		}
	}

	a, asize := open("apm.dmg")
	d, err := Open(a, asize)
	if err != nil {
		t.Fatal(err)
	}
	if p := Partitions(d); len(p) != 1 || p[0] != "p1: APM partition disk image (Apple_HFS); contains HFS+" {
		t.Errorf("%v", p)
	}
	vols := HFSVolumes(d)
	if len(vols) != 1 || vols[0].Where != "/p1" || vols[0].Label != "hfsplus_test" {
		t.Fatalf("%+v", vols)
	}
	if got, _ := hfsWalk(t, vols[0].R, vols[0].Size); len(got) != 7 || got["/a_directory/a_file"].Size != 53 {
		t.Errorf("%d names", len(got))
	}
	if b := hfsRead(t, d, "/p1/passwords.txt"); !bytes.HasPrefix(b, []byte("place,user,password\n")) {
		t.Errorf("%q", b)
	}

	// Plain HFS (Mac OS Standard) is named, not read.
	h, hsize := open("hfs.raw")
	if s := sniff(h, 0); s != "HFS (Mac OS Standard)" {
		t.Errorf("hfs.raw: %s", s)
	}
	if _, err := Open(h, hsize); err == nil {
		t.Errorf("plain HFS opened")
	}
}

func TestHFSBuilt(t *testing.T) {
	img := imagetest.HFSPlus()
	r := bytes.NewReader(img)
	got, st := hfsWalk(t, r, int64(len(img)))
	fs, err := Open(r, int64(len(img)))
	if err != nil {
		t.Fatal(err)
	}
	if d := fs.Describe(); d != `HFS+ volume "Builder HD", id 0123456789abcdef` {
		t.Errorf("%s", d)
	}
	// Contents: ten extents, two from the overflow file; compressed data.
	for p, want := range map[string][]byte{
		"/docs/report.bin":    imagetest.HFSFragment,
		"/docs/zinline.txt":   imagetest.HFSZInline,
		"/docs/zfork.bin":     imagetest.HFSZFork,
		"/docs/stored.txt":    []byte("stored"),
		"/docs/link1":         imagetest.HFSShared,
		"/docs/link2":         imagetest.HFSShared,
		"/docs/tm/inside.txt": []byte("inside\n"),
	} {
		if b := hfsRead(t, fs, p); !bytes.Equal(b, want) {
			t.Errorf("%s: %d bytes, want %d", p, len(b), len(want))
		}
	}
	if _, _, err := fs.Open("/docs/lzvn.bin"); err == nil || !strings.Contains(err.Error(), "LZVN") {
		t.Errorf("lzvn: %v", err)
	}
	if _, _, err := fs.Open("/docs/sym"); err == nil || !strings.Contains(err.Error(), "symbolic link to report.bin") {
		t.Errorf("sym: %v", err)
	}
	list, err := fs.List("/docs")
	if err != nil {
		t.Fatal(err)
	}
	notes := map[string]string{}
	for _, e := range list {
		notes[e.Name] = fmt.Sprintf("%v %d %s", e.IsDir, e.Size, e.Note)
	}
	for n, w := range map[string]string{"tm": "true 0 folder hard link (Time Machine)", "link1": "false 20 hard link (2 names)",
		"zfork.bin": "false 150000 compressed", "sym": "false 10 symbolic link to report.bin"} {
		if notes[n] != w {
			t.Errorf("%s: %q, want %q", n, notes[n], w)
		}
	}
	// The walk: hard links under each name with the shared file's id and
	// times, iNode100 not on its own; a folder hard link not followed.
	if l := got["/docs/link1"]; l.Inode != 30 || l.Links != 2 || l.Size != int64(len(imagetest.HFSShared)) || got["/docs/link2"].Inode != 30 {
		t.Errorf("link1: %+v", l)
	}
	if _, ok := got["/^^^^HFS+ Private Data/iNode100"]; ok || st.HardLinks != 2 {
		t.Errorf("iNode100 listed, %d hard links", st.HardLinks)
	}
	if tm := got["/docs/tm"]; tm.Type != "folder hard link" || tm.Target != "/.HFS+ Private Directory Data^/dir_200" {
		t.Errorf("tm: %+v", tm)
	}
	if o := got["/^^^^HFS+ Private Data/temp31"]; !strings.HasPrefix(o.Orphan, "deleted while open") {
		t.Errorf("temp31: %+v", o)
	}
	if z := got["/docs/zfork.bin"]; z.Size != 150000 || z.Compression != "zlib" || z.Flags != 0x20 {
		t.Errorf("zfork: %+v", z)
	}
	tool := got["/Users/dan/Downloads/tool.zip"]
	if ExtOrigin(tool.Xattrs) != imagetest.HFSWhereFrom || ExtReferrer(tool.Xattrs) != imagetest.HFSReferrer ||
		!tool.Added.T.Equal(time.Unix(imagetest.HFSTime+1860, 0)) {
		t.Errorf("tool.zip: %+v", tool)
	}
	var q Quarantine
	for _, x := range tool.Xattrs {
		if x.Name == MacQuarantine {
			q, _ = ParseQuarantine(x.Value)
		}
		if x.Name == MacWhereFroms {
			if s := ExtXattrText(x); s != "["+imagetest.HFSWhereFrom+", "+imagetest.HFSReferrer+"]" {
				t.Errorf("where froms shown as %q", s)
			}
		}
	}
	if q.Flags != 0x83 || q.Agent != "Safari" || !q.Time.Equal(time.Date(2024, 3, 5, 10, 30, 0, 0, time.UTC)) || q.EventID != "2B6E3C1A-1111-2222-3333-444455556666" {
		t.Errorf("quarantine %+v", q)
	}
	e := got["/docs/f000"]
	if !e.Born.T.Equal(time.Unix(imagetest.HFSTime, 0)) || !e.Modified.T.Equal(time.Unix(imagetest.HFSTime+60, 0)) ||
		!e.Changed.T.Equal(time.Unix(imagetest.HFSTime+120, 0)) || !e.Accessed.T.Equal(time.Unix(imagetest.HFSTime+180, 0)) || e.UID != 501 {
		t.Errorf("f000: %+v", e)
	}
	// Deleted: from the unused node (a deleted folder's file under its
	// path), from node free space; an earlier name of a live file counted.
	for p, from := range map[string]string{
		"/docs/gone.txt":          "catalog node 9, which is no longer in use",
		"/Users/olddir":           "catalog node 9, which is no longer in use",
		"/Users/olddir/inner.txt": "catalog node 9, which is no longer in use",
		"/docs/slack.txt":         "the free space of catalog node 6",
	} {
		if d := got[p]; !d.Deleted || d.FoundIn != from || !d.Born.T.Equal(time.Unix(imagetest.HFSTime-86400, 0)) {
			t.Errorf("%s: %+v", p, d)
		}
	}
	if _, ok := got["/docs/draft.txt"]; ok || st.Earlier != 1 || st.Deleted != 4 || st.FromUnused != 3 || st.FromSlack != 1 {
		t.Errorf("stats %+v", st)
	}
	if len(got) != 21+60+4-1 { // the files, the filler, the deleted; iNode100 under its links
		t.Errorf("%d names", len(got))
	}
}

func TestHFSJournal(t *testing.T) {
	v := imagetest.HFSPlusVolume()
	v.Journal = &imagetest.HFSJournal{
		Pending: &imagetest.HFSFile{ID: 95, Parent: 23, Name: "new.txt", Data: []byte("new\n")},
		Old:     &imagetest.HFSFile{ID: 96, Parent: 23, Name: "journal-gone.txt"},
	}
	img := v.Build()
	got, st := hfsWalk(t, bytes.NewReader(img), int64(len(img)))
	if n := got["/docs/new.txt"]; n.Deleted || n.Size != 4 {
		t.Errorf("the pending transaction was not put in place: %+v", n)
	}
	if g := got["/docs/journal-gone.txt"]; !g.Deleted || !strings.HasPrefix(g.FoundIn, "a copy of catalog node 1 in the journal (block list at byte 512)") {
		t.Errorf("journal-gone: %+v", g)
	}
	if !st.Journaled || st.JournalLists != 2 || st.FromJournal != 1 || !strings.Contains(st.ReplayNote, "1 block lists not yet written in place") {
		t.Errorf("%+v", st)
	}
	fs, _ := Open(bytes.NewReader(img), int64(len(img)))
	if b := hfsRead(t, fs, "/docs/new.txt"); string(b) != "new\n" || !strings.Contains(fs.Describe(), "journaled") {
		t.Errorf("%q %s", b, fs.Describe())
	}
	// A damaged block list header: nothing replayed, and said so.
	jib := binary.BigEndian.Uint32(img[1024+12:])
	joff := int64(binary.BigEndian.Uint64(img[int64(jib)*4096+36:]))
	start := int64(binary.LittleEndian.Uint64(img[joff+8:]))
	bad := append([]byte(nil), img...)
	bad[joff+start+4] ^= 0xFF
	got, st = hfsWalk(t, bytes.NewReader(bad), int64(len(bad)))
	if _, ok := got["/docs/new.txt"]; ok || !strings.Contains(st.ReplayNote, "is damaged") {
		t.Errorf("damaged: new.txt present %v, %q", ok, st.ReplayNote)
	}
}

func TestHFSVariants(t *testing.T) {
	v := imagetest.HFSPlusVolume()
	v.HFSX = true
	hfsx := v.Build()
	plain := imagetest.HFSPlus()
	for name, img := range map[string][]byte{
		"HFSX":    hfsx,
		"wrapped": imagetest.HFSWrapped(plain),
		"APM":     imagetest.APM(plain, "Mac", "Apple_HFS"),
	} {
		fs, err := Open(bytes.NewReader(img), int64(len(img)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		prefix := ""
		if name == "APM" {
			prefix = "/p1"
		}
		if b := hfsRead(t, fs, prefix+"/docs/zfork.bin"); !bytes.Equal(b, imagetest.HFSZFork) {
			t.Errorf("%s: content", name)
		}
		vols := HFSVolumes(fs)
		if len(vols) != 1 {
			t.Fatalf("%s: %d volumes", name, len(vols))
		}
		got, _ := hfsWalk(t, vols[0].R, vols[0].Size)
		if len(got) != 84 {
			t.Errorf("%s: %d names", name, len(got))
		}
		switch name {
		case "HFSX":
			if vols[0].Kind != "HFSX" || !vols[0].IsHFS() {
				t.Errorf("%+v", vols[0])
			}
		case "wrapped":
			if !strings.Contains(fs.Describe(), "inside an HFS wrapper") {
				t.Errorf("%s", fs.Describe())
			}
		}
	}
}

// Damaged metadata must give errors, never a crash or a hang.
func TestHFSCorrupt(t *testing.T) {
	v := imagetest.HFSPlusVolume()
	v.Journal = &imagetest.HFSJournal{
		Pending: &imagetest.HFSFile{ID: 95, Parent: 23, Name: "new.txt", Data: []byte("new\n")},
		Old:     &imagetest.HFSFile{ID: 96, Parent: 23, Name: "journal-gone.txt"},
	}
	img := v.Build()
	r := bytes.NewReader(img)
	size := int64(len(img))
	rec := &recorder{r: r}
	WalkHFS(rec, size, func(ExtEntry) error { return nil })
	if fs, err := openHFSView(rec, 0, size); err == nil {
		for _, p := range []string{"/docs/zfork.bin", "/docs/zinline.txt", "/docs/report.bin"} {
			if rd, _, err := fs.Open(p); err == nil {
				io.Copy(io.Discard, rd)
			}
		}
	}
	meta := rec.ranges
	rng := uint64(98765)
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
			c.changed[m[0]+next(max(m[1], 1))] = byte(next(256))
		}
		done := make(chan any, 1)
		go func() {
			defer func() { done <- recover() }()
			n := 0
			WalkHFS(c, size, func(ExtEntry) error {
				if n++; n > 1_000_000 {
					return io.EOF
				}
				return nil
			})
			if v, err := openHFSView(c, 0, size); err == nil {
				for _, d := range []string{"/", "/docs", "/docs/tm"} {
					list, _ := v.List(d)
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
				t.Fatalf("round %d: panic %v (changes %v)", i, p, c.changed)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("round %d: hung (changes %v)", i, c.changed)
		}
	}
	// Truncated anywhere.
	for _, n := range []int64{0, 1000, 1536, 8192, 20000, size / 2, size - 1} {
		WalkHFS(bytes.NewReader(img[:n]), n, func(ExtEntry) error { return nil })
		Open(bytes.NewReader(img[:n]), n)
	}
}
