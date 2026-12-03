package imagefs

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A GPT disk made in Debian 13 with LVM 2.03.31 (testdata/linux/lvm/gen.sh):
// an ext4 partition, then two physical volumes in one volume group, with
// a volume spread over both in two segments, one on the first only, and
// one striped across both in 64 KB stripes. The hashes were taken inside
// the container before the file systems were made.
func TestLVMRealDisk(t *testing.T) {
	p := filepath.Join("..", "..", "testdata", "linux", "lvm", "lvm-disk.raw")
	f, err := os.Open(p)
	if err != nil {
		t.Skip("no LVM sample in testdata/linux/lvm")
	}
	defer f.Close()
	st, _ := f.Stat()
	fsys, err := Open(f, st.Size())
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	got := strings.Join(Partitions(fsys), "\n")
	for _, want := range []string{
		"p1: GPT partition; contains ext4",
		"p2: GPT partition; contains LVM physical volume",
		"p3: GPT partition; contains LVM physical volume",
		"p4: LVM logical volume vgtest/data; contains ext4",
		"p5: LVM logical volume vgtest/root; contains ext4",
		"p6: LVM logical volume vgtest/stripe; contains ext4",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("partitions:\n%s\nlack %q", got, want)
		}
	}
	hash := func(path string) string {
		r, _, err := fsys.Open(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		h := sha256.New()
		if _, err := io.Copy(h, r); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return hex.EncodeToString(h.Sum(nil))
	}
	// 15 MB across both segments of root.
	if h := hash("/p5/home/alice/big.bin"); h != "5122671d621b99a577d1ed7af71cf257180b39e5a736a868097361814670c158" {
		t.Errorf("big.bin %s", h)
	}
	// 1.2 MB in 64 KB stripes alternating between the two volumes.
	if h := hash("/p6/numbers.txt"); h != "5af7b95208fdcff454bab3f5eddf567a688a3796c703d4fef91072e38645c062" {
		t.Errorf("numbers.txt %s", h)
	}
	if vols := ExtVolumes(fsys); len(vols) != 4 || vols[2].Label != "root" || vols[2].Where != "/p5" {
		t.Errorf("ext volumes %+v", vols)
	}
}

// The physical volume alone, as an image of /dev/sdb2 would be, and
// with the second volume of its group missing.
func TestLVMOnePhysicalVolume(t *testing.T) {
	p := filepath.Join("..", "..", "testdata", "linux", "lvm", "lvm-disk.raw")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Skip("no LVM sample in testdata/linux/lvm")
	}
	// p2 starts at 9 MB (sfdisk: 1 MB of table, 8 MB of p1) and is 40 MB.
	pv := b[9<<20 : 49<<20]
	fsys, err := Open(strings.NewReader(string(pv)), int64(len(pv)))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(Partitions(fsys), "\n")
	for _, want := range []string{
		"p1: LVM logical volume vgtest/data; contains ext4",
		"p2: LVM logical volume vgtest/root; contains LVM volume partly on a physical volume that is not in this image",
		"p3: LVM logical volume vgtest/stripe; contains LVM volume partly on a physical volume that is not in this image",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("partitions:\n%s\nlack %q", got, want)
		}
	}
	if !strings.HasPrefix(fsys.Describe(), "LVM physical volume with 3 logical volumes") {
		t.Errorf("describe %q", fsys.Describe())
	}
}

func TestLVMParseLimits(t *testing.T) {
	for _, s := range []string{
		"vg {", "vg { a = [1, 2", `vg { a = "x`, "}", "vg { = 1 }", strings.Repeat("a {", 40) + strings.Repeat("}", 40),
	} {
		if _, err := lvmParse(s); err == nil {
			t.Errorf("%q parsed", s)
		}
	}
	m, err := lvmParse("# c\nvg {\nid = \"a-b\"\nn = 5\nl = [\"pv0\", 3,\n\"pv1\", 4]\nsub {\nx = 1.5\n}\n}\ncontents = \"Text\"\n")
	if err != nil {
		t.Fatal(err)
	}
	vg := m["vg"].(map[string]any)
	if vg["id"] != "a-b" || vg["n"] != int64(5) || len(vg["l"].([]any)) != 4 || vg["sub"].(map[string]any)["x"] != 1.5 || m["contents"] != "Text" {
		t.Errorf("%v", m)
	}
}

// Damaged labels, metadata headers and text must not crash or hang.
func TestLVMCorrupt(t *testing.T) {
	p := filepath.Join("..", "..", "testdata", "linux", "lvm", "lvm-disk.raw")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Skip("no LVM sample in testdata/linux/lvm")
	}
	pv := append([]byte{}, b[9<<20:49<<20]...)
	text := strings.Index(string(pv[:2<<20]), "vgtest {")
	seed := uint32(7)
	next := func(n int) int { seed = seed*1664525 + 1013904223; return int(seed>>8) % n }
	for i := 0; i < 300; i++ {
		c := append([]byte{}, pv[:2<<20]...)
		for k := 0; k < 1+next(8); k++ {
			var at int
			switch next(3) {
			case 0:
				at = 512 + next(512) // label and PV header
			case 1:
				at = 4096 + next(512) // metadata area header
			default:
				at = text + next(16000) // the text copies
			}
			c[at] = byte(next(256))
		}
		c = append(c, pv[2<<20:]...)
		fsys, err := Open(strings.NewReader(string(c)), int64(len(c)))
		if err != nil {
			continue
		}
		Partitions(fsys)
		LVMHistory(fsys)
		for _, v := range ExtVolumes(fsys) {
			buf := make([]byte, 4096)
			v.R.ReadAt(buf, v.Size-4096)
		}
		fsys.Close()
	}
}
