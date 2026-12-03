package imagefs

import (
	"bytes"
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
)

func vmdkDesc(cid, parent, hint, extents string) string {
	d := "# Disk DescriptorFile\nversion=1\nCID=" + cid + "\nparentCID=" + parent + "\ncreateType=\"custom\"\n"
	if hint != "" {
		d += "parentFileNameHint=\"" + hint + "\"\n"
	}
	return d + "\n# Extent description\n" + extents
}

// changed returns base with the picture's contents replaced and the grain
// that held the deleted file's old contents written as zeros.
func changed(t *testing.T, base []byte) []byte {
	t.Helper()
	d := append([]byte(nil), base...)
	i := bytes.Index(d, []byte("JPEGJPEGJPEG"))
	j := bytes.Index(d, []byte("top secret"))
	if i < 0 || j < 0 {
		t.Fatal("fixture")
	}
	copy(d[i:], "PNG!PNG!PNG!")
	g := j / 4096 * 4096
	clear(d[g : g+4096])
	return d
}

func readDisk(t *testing.T, d vdisk) []byte {
	t.Helper()
	b, err := io.ReadAll(io.NewSectionReader(d, 0, d.Size()))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A differencing disk holds only what changed since its parent: a grain it
// never wrote is the parent's, and a grain it wrote as zeros is zeros. The
// parent is the disk whose CID the child names as parentCID.
func TestVMDKDifferencingDescriptors(t *testing.T) {
	base := imagetest.MBR(imagetest.FAT16(), 0x0E)
	child := changed(t, base)
	sectors := strconv.Itoa(len(base) / 512)
	parentDesc := vmdkDesc("aaaa1111", "ffffffff", "", "RW "+sectors+" FLAT \"base-flat.vmdk\" 0\n")
	childDesc := vmdkDesc("bbbb2222", "aaaa1111", "base.vmdk", "RW "+sectors+" SPARSE \"base-000001-s001.vmdk\"\n")
	delta := imagetest.VMDKDelta(child, base, "")
	if len(delta) > len(base)/4 {
		t.Fatalf("the delta holds %d bytes: more than the changes", len(delta))
	}
	others := []EWFSegment{
		{bytes.NewReader(delta), int64(len(delta))},
		{strings.NewReader(parentDesc), int64(len(parentDesc))},
		{bytes.NewReader(base), int64(len(base))},
	}
	v, used, err := openVMDKSetN(strings.NewReader(childDesc), int64(len(childDesc)), others, 0)
	if err != nil {
		t.Fatal(err)
	}
	if used != 3 || !bytes.Equal(readDisk(t, v), child) {
		t.Fatalf("used %d; the disk read through the child differs from what it should hold", used)
	}
	fsys, err := OpenSet(strings.NewReader(childDesc), int64(len(childDesc)), others)
	if err != nil {
		t.Fatal(err)
	}
	if b := readAll(t, fsys, "/p1/DCIM/img_0001.jpg"); string(b) != "PNG!PNG!PNG!" {
		t.Errorf("the changed file: %q", b)
	}
	if !strings.Contains(fsys.Describe(), "recording the changes to a VMDK disk of 1 extent(s) (1 flat)") {
		t.Errorf("describe: %s", fsys.Describe())
	}

	for name, c := range map[string]struct {
		others []EWFSegment
		want   string
	}{
		"no parent":          {others[:1], `no disk with that CID is in the case`},
		"parent empty":       {[]EWFSegment{others[0], {}}, `("base.vmdk", CID aaaa1111)`},
		"another disk":       {[]EWFSegment{others[0], {strings.NewReader(strings.Replace(parentDesc, "aaaa1111", "cccc3333", 1)), int64(len(parentDesc))}, others[2]}, "has CID cccc3333, not aaaa1111"},
		"its extent missing": {[]EWFSegment{others[0], others[1]}, `the parent disk ("base.vmdk"): extent 1 of the VMDK disk ("base-flat.vmdk") is not in the case`},
	} {
		if _, err := OpenSet(strings.NewReader(childDesc), int64(len(childDesc)), c.others); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Single-file disks (a descriptor inside each), three deep: each reads
// through to the one before.
func TestVMDKDifferencingMonolithic(t *testing.T) {
	base := imagetest.MBR(imagetest.FAT16(), 0x0E)
	mid := changed(t, base)
	top := append([]byte(nil), mid...)
	copy(top[bytes.Index(top, []byte("PNG!PNG!PNG!")):], "GIF!GIF!GIF!")
	sectors := strconv.Itoa(len(base) / 512)
	b := imagetest.VMDKDelta(base, nil, vmdkDesc("00000001", "ffffffff", "", "RW "+sectors+" SPARSE \"base.vmdk\"\n"))
	m := imagetest.VMDKDelta(mid, base, vmdkDesc("00000002", "00000001", "base.vmdk", "RW "+sectors+" SPARSE \"base-000001.vmdk\"\n"))
	tp := imagetest.VMDKDelta(top, mid, vmdkDesc("00000003", "00000002", "base-000001.vmdk", "RW "+sectors+" SPARSE \"base-000002.vmdk\"\n"))
	others := []EWFSegment{{bytes.NewReader(m), int64(len(m))}, {bytes.NewReader(b), int64(len(b))}}
	v, used, err := openVMDKMono(bytes.NewReader(tp), int64(len(tp)), others, 0)
	if err != nil {
		t.Fatal(err)
	}
	if used != 2 || !bytes.Equal(readDisk(t, v), top) {
		t.Fatalf("used %d; the top disk reads wrongly", used)
	}
	fsys, err := OpenSet(bytes.NewReader(tp), int64(len(tp)), others)
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, fsys, "/p1/DCIM/img_0001.jpg"); string(got) != "GIF!GIF!GIF!" {
		t.Errorf("%q", got)
	}
	// Without its parent, a disk of changes is not read as a whole disk.
	if _, err := OpenSet(bytes.NewReader(tp), int64(len(tp)), nil); err == nil || !strings.Contains(err.Error(), "no disk with that CID") {
		t.Errorf("alone: %v", err)
	}
	// The base on its own is a whole disk.
	if _, err := OpenSet(bytes.NewReader(b), int64(len(b)), nil); err != nil {
		t.Errorf("the base: %v", err)
	}
}
