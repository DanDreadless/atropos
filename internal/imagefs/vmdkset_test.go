package imagefs

import (
	"bytes"
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
)

// vmdkSplit is a disk holding the FAT16 test volume, split as a descriptor
// would describe it: the first 4 MiB in a sparse extent, a zero extent of
// the same length as the disk's next 4 KiB (which are zero), and the rest
// in a flat extent that starts two sectors into its file.
func vmdkSplit(t *testing.T) (disk []byte, desc string, sparse, flat []byte) {
	disk = imagetest.MBR(imagetest.FAT16(), 0x0E)
	const first = 4 << 20
	// A zero extent stands for sectors that hold zeros.
	z := disk[first : first+4096]
	if !bytes.Equal(z, make([]byte, 4096)) {
		t.Fatal("the fixture's disk is not zero where the zero extent goes")
	}
	rest := disk[first+4096:]
	sparse = imagetest.VMDKSparse(disk[:first])
	flat = append([]byte("JUNKJUNK"+strings.Repeat("\x00", 1016)), rest...)
	desc = "# Disk DescriptorFile\nversion=1\nencoding=\"UTF-8\"\nCID=7a1b2c3d\nparentCID=ffffffff\ncreateType=\"custom\"\n\n# Extent description\n" +
		"RW 8192 SPARSE \"my disk-s001.vmdk\"\nRW 8 ZERO\nRW " + strconv.Itoa(len(rest)/512) + " FLAT \"my disk-flat.vmdk\" 2\n\n# The Disk Data Base\nddb.virtualHWVersion = \"21\"\n"
	return
}

func TestVMDKDescriptorWithExtents(t *testing.T) {
	disk, desc, sparse, flat := vmdkSplit(t)
	d, err := ParseVMDKDescriptor([]byte(desc))
	if err != nil || len(d.Extents) != 3 || d.Extents[0].File != "my disk-s001.vmdk" || d.Extents[2].Offset != 2 || d.Extents[1].Type != "ZERO" || d.CreateType != "custom" {
		t.Fatalf("%+v %v", d, err)
	}
	segs := []EWFSegment{{bytes.NewReader(sparse), int64(len(sparse))}, {bytes.NewReader(flat), int64(len(flat))}}
	set, err := openVMDKSet(strings.NewReader(desc), int64(len(desc)), segs)
	if err != nil {
		t.Fatal(err)
	}
	if set.Size() != int64(len(disk)) {
		t.Fatalf("size %d, want %d", set.Size(), len(disk))
	}
	got, err := io.ReadAll(io.NewSectionReader(set, 0, set.Size()))
	if err != nil || !bytes.Equal(got, disk) {
		t.Fatalf("the disk read through the descriptor differs (%v)", err)
	}
	// Reads that cross from one extent into the next.
	buf := make([]byte, 10000)
	if _, err := set.ReadAt(buf, 4<<20-3000); err != nil || !bytes.Equal(buf, disk[4<<20-3000:4<<20+7000]) {
		t.Errorf("a read across extents: %v", err)
	}
	fsys, err := OpenSet(strings.NewReader(desc), int64(len(desc)), segs)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fsys.Describe(), "3 extent(s) (1 sparse, 1 flat, 1 zero)") {
		t.Errorf("describe: %s", fsys.Describe())
	}
	if b := readAll(t, fsys, "/p1/DCIM/img_0001.jpg"); string(b) != "JPEGJPEGJPEG" {
		t.Errorf("a file read through the descriptor: %q", b)
	}

	// Extents that are not the ones the descriptor means, or are missing.
	small := imagetest.VMDKSparse(disk[:1<<20])
	for name, c := range map[string]struct {
		segs []EWFSegment
		want string
	}{
		"missing":          {[]EWFSegment{segs[0], {}}, `extent 3 of the VMDK disk ("my disk-flat.vmdk") is not in the case`},
		"none":             {nil, `extent 1 of the VMDK disk ("my disk-s001.vmdk") is not in the case`},
		"flat too short":   {[]EWFSegment{segs[0], {bytes.NewReader(flat[:5000]), 5000}}, "too short"},
		"sparse of a size": {[]EWFSegment{{bytes.NewReader(small), int64(len(small))}, segs[1]}, "holds 2048 sectors where the descriptor says 8192"},
		"swapped":          {[]EWFSegment{segs[1], segs[0]}, `extent 1 ("my disk-s001.vmdk")`},
	} {
		if _, err := OpenSet(strings.NewReader(desc), int64(len(desc)), c.segs); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	diff := strings.Replace(desc, "parentCID=ffffffff", "parentCID=12345678\nparentFileNameHint=\"base.vmdk\"", 1)
	if _, err := OpenSet(strings.NewReader(diff), int64(len(diff)), segs); err == nil || !strings.Contains(err.Error(), "no disk with that CID is in the case") {
		t.Errorf("a differencing disk: %v", err)
	}
}
