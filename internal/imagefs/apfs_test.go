package imagefs

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"math/rand"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
)

func apfsWalkT(t *testing.T, r io.ReaderAt, size int64, index int) (map[string]ExtEntry, APFSStats) {
	t.Helper()
	got := map[string]ExtEntry{}
	st, err := WalkAPFSStats(r, 0, size, index, func(e ExtEntry) error {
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

// dfVFS's public APFS container and its encrypted disk image, against The
// Sleuth Kit 4.12.1 (fls -m and istat for names and times, icat for
// contents; see docs/COMPARISON.md).
func TestAPFSSamples(t *testing.T) {
	open := func(name string) (*os.File, int64) {
		f, err := os.Open("../../testdata/macos/apfs/" + name)
		if err != nil {
			t.Skip("testdata/macos/apfs not present: run scripts/fetch-testdata.sh")
		}
		st, _ := f.Stat()
		t.Cleanup(func() { f.Close() })
		return f, st.Size()
	}
	f, size := open("apfs.raw")
	fs, err := OpenSet(f, size, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := fs.Describe(); !strings.HasPrefix(d, "APFS container, 1 volume") {
		t.Errorf("describe %q", d)
	}
	for path, sum := range map[string]string{
		"/p1/a_directory/a_file":          "4a49638d0e1055fd9e4c17fef7fdf4d6ccf892b6d9c2f64164203c4bfb0ec92d",
		"/p1/a_directory/another_file":    "c7fbc0e821c0871805a99584c6a384533909f68a6bbe9a2a687d28d9f3b10c16",
		"/p1/a_directory/a_resourcefork":  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"/p1/passwords.txt":               "02a2a6af2f1ecf4720d7d49d640f0d0a269a7ec733e41973bdd34f09dad0e252",
		"/p1/.fseventsd/fseventsd-uuid":   "7aae48e2eb21a9a2dcbf82448bd3df97da64747d815e101e8c5fd02a098d97a6",
		"/p1/.fseventsd/000000001714941a": "5be616427d4b664e6b3e93f1b8ac6fb1df72c09c9e54551590082fd5d6878d87",
		"/p1/.fseventsd/000000001714941b": "f0e46637ed3f06116c086e12a08725bb150b90deb757951d9b0ce11d06c204da",
	} {
		if got := fmt.Sprintf("%x", sha256.Sum256(hfsRead(t, fs, path))); got != sum {
			t.Errorf("%s: sha256 %s", path, got)
		}
	}
	got, st := apfsWalkT(t, f, size, 0)
	if len(got) != 10 || st.Checkpoints != 2 || st.Deleted != 0 {
		t.Errorf("%d entries, %+v", len(got), st)
	}
	e := got["/a_directory/another_file"]
	want := map[string]string{"B": "2022-01-14T07:19:41.217430182Z", "M": "2022-01-14T07:19:41.220637293Z",
		"C": "2022-01-14T07:19:41.220637293Z", "A": "2022-01-14T07:19:41.217430182Z", "added": "2022-01-14T07:19:41.217430182Z"}
	for k, x := range map[string]ExtTime{"B": e.Born, "M": e.Modified, "C": e.Changed, "A": e.Accessed, "added": e.Added} {
		if x.T.Format(time.RFC3339Nano) != want[k] {
			t.Errorf("another_file %s: %v", k, x.T)
		}
	}
	if e.Inode != 19 || e.UID != 99 || e.Mode != 0100644 || e.Size != 22 {
		t.Errorf("another_file %+v", e)
	}
	if l := got["/a_link"]; l.Target != "a_directory/another_file" || l.Type != "symbolic link" {
		t.Errorf("a_link %+v", l)
	}
	var rsrc, mine bool
	for _, x := range got["/a_directory/a_resourcefork"].Xattrs {
		rsrc = rsrc || x.Name == "com.apple.ResourceFork" && fmt.Sprintf("%x", sha256.Sum256(x.Value)) == "8c9eea71ce8d2f7c15dd3918235881aa9067f87df6e147639c60601c9028fb3a"
	}
	for _, x := range got["/a_directory/a_file"].Xattrs {
		mine = mine || x.Name == "myxattr" && len(x.Value) == 21
	}
	if !rsrc || !mine {
		t.Errorf("resource fork %v, myxattr %v", rsrc, mine)
	}

	f, size = open("apfs_encrypted.dmg")
	fs, err = OpenSet(f, size, nil)
	if err != nil {
		t.Fatal(err)
	}
	list, _ := fs.List("/")
	if len(list) != 2 || !strings.Contains(list[1].Note, `"SingleVolume", encrypted`) || list[1].IsDir || strings.Contains(list[1].Note, "not readable by Atropos yet") {
		t.Errorf("%+v", list)
	}
	if vs := APFSVolumes(fs); len(vs) != 0 {
		t.Errorf("an encrypted volume listed for the timeline: %+v", vs)
	}
}

func TestAPFSBuilt(t *testing.T) {
	img := imagetest.APFSMac()
	r := bytes.NewReader(img)
	fs, err := OpenSet(r, int64(len(img)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := fs.Describe(); !strings.HasPrefix(d, "APFS container, 3 volumes") {
		t.Errorf("describe %q", d)
	}
	for path, want := range map[string][]byte{
		"/p1/System/Library/CoreServices/SystemVersion.plist": []byte("<plist>14.4</plist>\n"), // sealed: extents in their own tree
		"/p2/docs/report.txt":         imagetest.APFSReportNow,
		"/p2/DOCS/Report.TXT":         imagetest.APFSReportNow, // case-insensitive
		"/p2/docs/big.bin":            imagetest.APFSBig,
		"/p2/docs/sparse.bin":         imagetest.APFSSparse,
		"/p2/docs/zinline.txt":        imagetest.HFSZInline,
		"/p2/docs/zfork.bin":          imagetest.HFSZFork,
		"/p2/docs/lzvn.bin":           imagetest.HFSZFork,
		"/p2/docs/lzfse.txt":          imagetest.HFSLZVN,
		"/p2/docs/link1":              imagetest.APFSShared,
		"/p2/docs/link2":              imagetest.APFSShared,
		"/p2/<orphan files>/inode 31": imagetest.APFSOpen,
		"/p2/<snapshot com.apple.TimeMachine.2024-03-05-090000.local>/docs/report.txt": imagetest.APFSReportThen,
		"/p2/<snapshot com.apple.TimeMachine.2024-03-05-090000.local>/docs/gone.txt":   []byte("gone\n"),
	} {
		if got := hfsRead(t, fs, path); !bytes.Equal(got, want) {
			t.Errorf("%s: %d bytes, want %d", path, len(got), len(want))
		}
	}
	if _, _, err := fs.Open("/p2/docs/sym"); err == nil || !strings.Contains(err.Error(), "symbolic link to report.txt") {
		t.Errorf("sym: %v", err)
	}
	if _, _, err := fs.Open("/p3/x"); err == nil {
		t.Error("the encrypted volume opened")
	}
	top, _ := fs.List("/p2")
	names := map[string]string{}
	for _, e := range top {
		names[e.Name] = e.Note
	}
	if !strings.Contains(names["<snapshot com.apple.TimeMachine.2024-03-05-090000.local>"], "snapshot taken 2024-03-05 09:00:00") ||
		!strings.Contains(names[OrphanDir], "1 files") || len(names) != 5 {
		t.Errorf("/p2: %v", names)
	}
	docs, _ := fs.List("/p2/docs")
	notes := map[string]string{}
	for _, e := range docs {
		notes[e.Name] = e.Note
	}
	if !strings.Contains(notes["zfork.bin"], "compressed (zlib)") || !strings.Contains(notes["link1"], "hard link (2 names)") ||
		!strings.Contains(notes["sym"], "symbolic link to report.txt") || !strings.Contains(notes["report.txt"], "added 2024-03-05 10:00:00 UTC") {
		t.Errorf("docs notes %v", notes)
	}
	vols := APFSVolumes(fs)
	if len(vols) != 2 || vols[1].Where != "/p2" || vols[1].Role != "Data" || vols[1].Index != 1 || vols[1].Label != "Macintosh HD - Data" {
		t.Fatalf("volumes %+v", vols)
	}

	got, st := apfsWalkT(t, r, int64(len(img)), 1)
	if st.HardLinks != 2 || st.Snapshots != 1 || st.SnapChanged != 1 || st.SnapGone != 1 || st.Checkpoints != 1 || st.Deleted != 3 || st.Earlier != 1 {
		t.Errorf("stats %+v", st)
	}
	if st.SnapUnchanged == 0 || st.SnapUnchanged > 20 {
		t.Errorf("%d unchanged files read in the snapshot: shared leaves were not passed over", st.SnapUnchanged)
	}
	tool := got["/Users/dan/Downloads/tool.zip"]
	if tool.Added.T.Unix() != time.Date(2024, 3, 5, 10, 31, 0, 0, time.UTC).Unix() || len(tool.Xattrs) != 2 || ExtOrigin(tool.Xattrs) != imagetest.HFSWhereFrom {
		t.Errorf("tool.zip %+v", tool)
	}
	if e := got["/docs/zfork.bin"]; e.Compression != "zlib" || e.Size != int64(len(imagetest.HFSZFork)) || e.Flags != 0x20 {
		t.Errorf("zfork %+v", e)
	}
	if e := got["/docs/link2"]; e.Links != 2 || e.Inode != 26 {
		t.Errorf("link2 %+v", e)
	}
	if e := got["/"+OrphanDir+"/inode 31"]; !strings.HasPrefix(e.Orphan, "deleted while open") || e.FormerPath != "still-open.txt" {
		t.Errorf("orphan %+v", e)
	}
	snap := "/<snapshot com.apple.TimeMachine.2024-03-05-090000.local>"
	if e := got[snap+"/docs/report.txt"]; !e.Snapshot || e.SinceSnapshot != "changed since" || e.Size != int64(len(imagetest.APFSReportThen)) ||
		e.Modified.T.UnixNano() != imagetest.APFSTime-86000e9 {
		t.Errorf("snapshot report %+v", e)
	}
	if e := got[snap+"/docs/gone.txt"]; e.SinceSnapshot != "gone since" || e.SnapshotName != "com.apple.TimeMachine.2024-03-05-090000.local" {
		t.Errorf("snapshot gone %+v", e)
	}
	if _, ok := got[snap+"/docs/many/f001"]; ok {
		t.Error("an unchanged snapshot file is on the timeline")
	}
	for _, p := range []string{"/docs/ckpt-gone.txt", "/Users/olddir", "/Users/olddir/inner.txt"} {
		if e := got[p]; !e.Deleted || !strings.Contains(e.FoundIn, "earlier checkpoint of the container (transaction 8)") {
			t.Errorf("%s: %+v", p, e)
		}
	}
	if _, ok := got["/docs/many/f000-old"]; ok {
		t.Error("an earlier name of a file still there is listed as deleted")
	}
	if len(got) != 21+60+1+2+3 {
		t.Errorf("%d entries", len(got))
	}
	if _, st := apfsWalkT(t, r, int64(len(img)), 0); !st.Sealed {
		t.Errorf("system volume %+v", st)
	}
}

// A case-sensitive volume (plain directory keys) in a GPT disk.
func TestAPFSVariants(t *testing.T) {
	c := imagetest.APFSMacContainer()
	v := c.Volumes[1]
	v.CaseSensitive, v.Snapshot, v.Earlier = true, nil, nil
	c.Volumes = []imagetest.APFSVolume{v}
	img := imagetest.APFSGPT(c.Build())
	r := bytes.NewReader(img)
	fs, err := OpenSet(r, int64(len(img)), nil)
	if err != nil {
		t.Fatal(err)
	}
	list, _ := fs.List("/")
	if len(list) != 2 || !strings.Contains(list[0].Note, "APFS container, 1 volume") || strings.Contains(list[0].Note, "not readable") ||
		!strings.Contains(list[1].Note, "case-sensitive") {
		t.Fatalf("%+v", list)
	}
	if got := hfsRead(t, fs, "/p2/docs/report.txt"); !bytes.Equal(got, imagetest.APFSReportNow) {
		t.Errorf("report %q", got)
	}
	if _, _, err := fs.Open("/p2/DOCS/report.txt"); err == nil {
		t.Error("a case-sensitive volume matched a name in another case")
	}
	if _, _, err := fs.Open("/p1/x"); err == nil || !strings.Contains(err.Error(), "open its volumes instead") {
		t.Errorf("container partition: %v", err)
	}
	vols := APFSVolumes(fs)
	if len(vols) != 1 || vols[0].Where != "/p2" || vols[0].Offset != 40*512 {
		t.Fatalf("%+v", vols)
	}
	n := 0
	if err := WalkAPFS(vols[0].R, vols[0].Offset, vols[0].Size, vols[0].Index, func(ExtEntry) error { n++; return nil }); err != nil || n != 21+60+1 {
		t.Errorf("%d entries, %v", n, err)
	}
}

// Damaged containers must not crash, hang or loop.
func TestAPFSCorrupt(t *testing.T) {
	good := imagetest.APFSMac()
	rng := rand.New(rand.NewSource(7))
	try := func(img []byte) {
		r := bytes.NewReader(img)
		fs, err := OpenSet(r, int64(len(img)), nil)
		if err == nil {
			var visit func(p string, depth int)
			visit = func(p string, depth int) {
				es, _ := fs.List(p)
				for _, e := range es {
					if e.IsDir && depth < 8 {
						visit(e.Path, depth+1)
					} else if rd, _, err := fs.Open(e.Path); err == nil {
						io.Copy(io.Discard, io.LimitReader(rd, 1<<20))
					}
				}
			}
			visit("/", 0)
		}
		for i := 0; i < 3; i++ {
			WalkAPFS(r, 0, int64(len(img)), i, func(ExtEntry) error { return nil })
		}
	}
	for round := 0; round < 400; round++ {
		img := append([]byte(nil), good...)
		for k := 0; k < 1+rng.Intn(40); k++ {
			// Damage within blocks, then fix the checksum half the time so
			// the damage reaches the parsing.
			blk := rng.Intn(len(img) / 4096)
			b := img[blk*4096 : (blk+1)*4096]
			b[32+rng.Intn(4096-32)] ^= byte(1 + rng.Intn(255))
			if rng.Intn(2) == 0 {
				b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7] = 0, 0, 0, 0, 0, 0, 0, 0
				copy(b, apfsSumBytes(b))
			}
		}
		try(img)
	}
	for _, n := range []int{4096, 3 * 4096, len(good) / 2, len(good) - 4096} {
		try(good[:n])
	}
}

func apfsSumBytes(b []byte) []byte {
	s := apfsChecksum(b)
	out := make([]byte, 8)
	for i := range out {
		out[i] = byte(s >> (8 * i))
	}
	return out
}
