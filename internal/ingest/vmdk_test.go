package ingest

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
	"github.com/DanDreadless/atropos/internal/store"
)

// A VMDK disk described by a separate descriptor: its extents are the items
// of the names it gives, beside it. The disk is put on the timeline through
// the descriptor, and the extents are not read again on their own. An item
// of the same name in another folder is not taken.
func TestVMDKDescriptorAndExtents(t *testing.T) {
	disk := imagetest.MBR(imagetest.FAT16(), 0x0E)
	const first = 4 << 20
	rest := disk[first:]
	desc := "# Disk DescriptorFile\nversion=1\nCID=7a1b2c3d\nparentCID=ffffffff\ncreateType=\"custom\"\n" +
		"RW 8192 SPARSE \"my disk-s001.vmdk\"\nRW " + strconv.Itoa(len(rest)/512) + " FLAT \"my disk-flat.vmdk\" 0\n"
	root := filepath.Join(t.TempDir(), "vm")
	other := filepath.Join(t.TempDir(), "elsewhere")
	os.MkdirAll(root, 0o700)
	os.MkdirAll(other, 0o700)
	files := map[string][]byte{
		filepath.Join(root, "my disk.vmdk"):       []byte(desc),
		filepath.Join(root, "my disk-s001.vmdk"):  imagetest.VMDKSparse(disk[:first]),
		filepath.Join(root, "My Disk-flat.VMDK"):  rest, // the case of a name may differ
		filepath.Join(other, "my disk-flat.vmdk"): []byte("not this one\n"),
	}
	for p, b := range files {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := newCase(t)
	var paths []string
	for p := range files {
		paths = append(paths, p)
	}
	c.ingest(t, paths...)
	var d, flat, sparse, decoy store.Evidence
	for _, e := range c.evidence(t) {
		switch {
		case e.Name == "my disk.vmdk":
			d = e
		case e.Name == "My Disk-flat.VMDK":
			flat = e
		case e.Name == "my disk-s001.vmdk":
			sparse = e
		case strings.Contains(e.Origin, "elsewhere"):
			decoy = e
		}
	}
	if d.Kind != "vmdk-descriptor" || d.Status != "parsed" || d.EventCount == 0 {
		t.Fatalf("descriptor: %+v", d)
	}
	for _, x := range []store.Evidence{flat, sparse} {
		if x.Parser != "vmdk-extent" || x.EventCount != 0 || !strings.Contains(x.Notes, "of the VMDK disk described by evidence #"+strconv.FormatInt(d.ID, 10)) {
			t.Errorf("extent %s: %+v", x.Name, x)
		}
	}
	if decoy.Parser == "vmdk-extent" {
		t.Errorf("a file of the same name in another folder was taken for an extent: %+v", decoy)
	}
	// The files of the volume are on the timeline, once.
	rows, err := c.s.Search(store.Query{Text: `"Report final.docx"`, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Errorf("%d events for the report, want its three times once each", len(rows))
	}
	for _, r := range rows {
		if r.EvidenceID != d.ID {
			t.Errorf("an event from evidence #%d, not the descriptor", r.EvidenceID)
		}
	}
	c.verifyOK(t)
}

// A descriptor whose extents are not in the case says which is missing.
func TestVMDKDescriptorWithoutExtents(t *testing.T) {
	p := filepath.Join(t.TempDir(), "lonely.vmdk")
	os.WriteFile(p, []byte("# Disk DescriptorFile\nparentCID=ffffffff\nRW 2048 FLAT \"lonely-flat.vmdk\" 0\n"), 0o600)
	c := newCase(t)
	c.ingest(t, p)
	e := c.byName(t, "lonely.vmdk")
	if !strings.Contains(e.Notes, `extent 1 of the VMDK disk ("lonely-flat.vmdk") is not in the case`) {
		t.Errorf("%s: %s", e.Status, e.Notes)
	}
}

// A disk of changes (a VMware snapshot) is read through its parent, which
// is the disk in the case whose CID it names, wherever that was submitted
// from. A single-file disk of changes without its parent is not read as a
// whole disk.
func TestVMDKDifferencingThroughIngest(t *testing.T) {
	base := imagetest.MBR(imagetest.FAT16(), 0x0E)
	child := append([]byte(nil), base...)
	copy(child[bytes.Index(child, []byte("JPEGJPEGJPEG")):], "PNG!PNG!PNG!")
	sectors := strconv.Itoa(len(base) / 512)
	desc := func(cid, parent, extent string) string {
		return "# Disk DescriptorFile\nversion=1\nCID=" + cid + "\nparentCID=" + parent + "\nparentFileNameHint=\"base.vmdk\"\n" + extent
	}
	vm := filepath.Join(t.TempDir(), "vm")
	snap := filepath.Join(t.TempDir(), "copied elsewhere") // the parent need not be beside it
	os.MkdirAll(vm, 0o700)
	os.MkdirAll(snap, 0o700)
	files := map[string][]byte{
		filepath.Join(vm, "base.vmdk"):               []byte(desc("aaaa1111", "ffffffff", "RW "+sectors+" FLAT \"base-flat.vmdk\" 0\n")),
		filepath.Join(vm, "base-flat.vmdk"):          base,
		filepath.Join(snap, "base-000001.vmdk"):      []byte(desc("bbbb2222", "aaaa1111", "RW "+sectors+" SPARSE \"base-000001-s001.vmdk\"\n")),
		filepath.Join(snap, "base-000001-s001.vmdk"): imagetest.VMDKDelta(child, base, ""),
		filepath.Join(snap, "orphan-000002.vmdk"):    imagetest.VMDKDelta(child, base, desc("dddd4444", "99999999", "RW "+sectors+" SPARSE \"orphan-000002.vmdk\"\n")),
	}
	var paths []string
	for p, b := range files {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	c := newCase(t)
	c.ingest(t, paths...)
	snapshot, parent, orphan := c.byName(t, "base-000001.vmdk"), c.byName(t, "base.vmdk"), c.byName(t, "orphan-000002.vmdk")
	if snapshot.Status != "parsed" || snapshot.EventCount == 0 || parent.Status != "parsed" || parent.EventCount == 0 {
		t.Fatalf("snapshot %+v\nparent %+v", snapshot, parent)
	}
	facts, err := c.s.Facts("image.contents")
	if err != nil {
		t.Fatal(err)
	}
	through := false
	for _, f := range facts {
		if f.EvidenceID == snapshot.ID {
			through = strings.Contains(f.Value, "recording the changes to a VMDK disk of 1 extent(s) (1 flat)")
		}
	}
	if !through {
		t.Errorf("the snapshot was not read through its parent: %+v", facts)
	}
	if orphan.EventCount != 0 || !strings.Contains(orphan.Notes, "no disk with that CID is in the case") {
		t.Errorf("a disk of changes without its parent: %+v", orphan)
	}
	c.verifyOK(t)
}
