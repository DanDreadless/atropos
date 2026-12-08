package imagefs

import (
	"bytes"
	"errors"
	"math/rand"
	"os"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
)

// dfVFS's public images (fetched by scripts/fetch-testdata.sh), made by
// hdiutil: a zlib-compressed UDIF image and a sparse image, each a GPT disk
// with an HFS+ volume. Checked against The Sleuth Kit run on the disks
// Atropos reads out of them (see docs/COMPARISON.md): every name, size and
// time agrees, and so do the block tables' checksums.
func TestDMGSamples(t *testing.T) {
	for _, c := range []struct {
		file, describe string
		names          int
	}{
		{"hfsplus_zlib.dmg", "inside an Apple disk image (UDIF UDZO, zlib)", 8},
		{"hfsplus.sparseimage", "inside an Apple sparse disk image (4 of 4 bands of 1024 KiB written)", 12},
	} {
		b, err := os.ReadFile("../../testdata/macos/dmg/" + c.file)
		if err != nil {
			t.Skip("testdata/macos/dmg not present: run scripts/fetch-testdata.sh")
		}
		fs, err := Open(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		if d := fs.Describe(); !strings.HasPrefix(d, "Disk image with GPT partition table") || !strings.HasSuffix(d, c.describe) {
			t.Errorf("%s: %s", c.file, d)
		}
		vols := HFSVolumes(fs)
		if len(vols) != 1 || vols[0].Where != "/p1" {
			t.Fatalf("%s: %+v", c.file, vols)
		}
		n := 0
		WalkHFS(vols[0].R, vols[0].Size, func(e ExtEntry) error { n++; return nil })
		if n != c.names {
			t.Errorf("%s: %d names, want %d", c.file, n, c.names)
		}
		if strings.HasSuffix(c.file, ".dmg") {
			d, err := OpenDMG(bytes.NewReader(b), int64(len(b)))
			if err != nil {
				t.Fatal(err)
			}
			check, err := d.Verify(nil)
			if err != nil || check.Parts != 7 || len(check.Bad) != 0 || check.Master != "yes" {
				t.Errorf("verify: %+v %v", check, err)
			}
			if d.Format() != "UDZO" || len(d.Parts) != 7 || d.Parts[4].Name != "disk image (Apple_HFS : 4)" || d.Parts[4].First != 40 {
				t.Errorf("%s %+v", d.Format(), d.Parts[4])
			}
		}
	}
}

// dmgDisk is a GPT disk holding the test APFS container, then a part of
// 16 sectors holding the one run the builder can store with bzip2.
func dmgDisk() ([]byte, []imagetest.DMGPart) {
	disk := imagetest.APFSGPT(imagetest.APFSMac())
	n := int64(len(disk) / 512)
	disk = append(disk, imagetest.DMGBzip2Plain...)
	return disk, []imagetest.DMGPart{
		{Name: "Protective Master Boot Record (MBR)", First: 0, Count: 1},
		{Name: "GPT Header (Primary GPT Header)", First: 1, Count: 1},
		{Name: "GPT Partition Data (Primary GPT Table)", First: 2, Count: 32},
		{Name: " (Apple_Free)", First: 34, Count: 6, Free: true},
		{Name: "Container (Apple_APFS)", First: 40, Count: n - 40 - 34},
		{Name: "GPT Partition Data (Backup GPT Table)", First: n - 34, Count: 34},
		{Name: "bzip2 run", First: n, Count: 16},
	}
}

func dmgReadAll(t *testing.T, d interface {
	ReadAt([]byte, int64) (int, error)
	Size() int64
}) []byte {
	t.Helper()
	b := make([]byte, d.Size())
	// In uneven pieces, so reads cross runs and bands.
	for off := 0; off < len(b); {
		n := min(len(b)-off, 3000+off%7777)
		if _, err := d.ReadAt(b[off:off+n], int64(off)); err != nil {
			t.Fatalf("read at %d: %v", off, err)
		}
		off += n
	}
	return b
}

// A UDIF image with every kind of run: stored, zlib, ADC, LZFSE, LZMA and
// xz, bzip2, zeros and free; block tables in a property list or a resource
// fork; checksums checked.
func TestDMGBuilt(t *testing.T) {
	disk, parts := dmgDisk()
	methods := []uint64{imagetest.DMGRaw, imagetest.DMGZlib, imagetest.DMGADC, imagetest.DMGLZFSE, imagetest.DMGLZMA, imagetest.DMGXz}
	for _, rf := range []bool{false, true} {
		img := imagetest.DMG(disk, imagetest.DMGOptions{Parts: parts, Methods: methods, RunSectors: 16, ResourceFork: rf})
		d, err := OpenDMG(bytes.NewReader(img), int64(len(img)))
		if err != nil {
			t.Fatalf("resource fork %v: %v", rf, err)
		}
		if got := dmgReadAll(t, d); !bytes.Equal(got, disk) {
			t.Fatalf("resource fork %v: the disk read differs", rf)
		}
		if want := map[bool]string{false: "property list", true: "resource fork"}[rf]; d.Table != want {
			t.Errorf("table %s", d.Table)
		}
		if f := d.Format(); f != "UDZO+UDBZ+UDCO+ULFO+ULMO" || d.Methods() != "zlib, bzip2, ADC, LZFSE, LZMA, uncompressed" {
			t.Errorf("%s: %s", f, d.Methods())
		}
		if d.Parts[6].Compressed["bzip2"] != 16 || d.Parts[3].Free != 6 {
			t.Errorf("%+v %+v", d.Parts[6], d.Parts[3])
		}
		check, err := d.Verify(nil)
		if err != nil || check.Parts != 7 || len(check.Bad) != 0 || check.Master != "yes" {
			t.Errorf("verify: %+v %v", check, err)
		}
		fs, err := Open(bytes.NewReader(img), int64(len(img)))
		if err != nil {
			t.Fatal(err)
		}
		if v := APFSVolumes(fs); len(v) != 2 { // the third is encrypted
			t.Errorf("%s: %d APFS volumes", fs.Describe(), len(v))
		}
		if !strings.Contains(fs.Describe(), "inside an Apple disk image (UDIF UDZO+UDBZ+UDCO+ULFO+ULMO,") {
			t.Error(fs.Describe())
		}
	}
	// A spoiled checksum is found, and named.
	img := imagetest.DMG(disk, imagetest.DMGOptions{Parts: parts, BadCRC: 5})
	d, _ := OpenDMG(bytes.NewReader(img), int64(len(img)))
	check, _ := d.Verify(nil)
	if len(check.Bad) != 1 || !strings.HasPrefix(check.Bad[0], "Container (Apple_APFS) : 4 (CRC-32") || check.Master != "yes" {
		t.Errorf("%+v", check)
	}
	// One table for the whole disk, zlib only: hdiutil's UDZO.
	img = imagetest.DMG(disk, imagetest.DMGOptions{})
	d, _ = OpenDMG(bytes.NewReader(img), int64(len(img)))
	if !bytes.Equal(dmgReadAll(t, d), disk) || d.Format() != "UDZO" {
		t.Error("whole disk")
	}
}

func TestDMGSparseAndEncrypted(t *testing.T) {
	disk, _ := dmgDisk()
	img := imagetest.SparseImage(disk, 64)
	s, err := openSparseImage(bytes.NewReader(img), int64(len(img)))
	if err != nil {
		t.Fatal(err)
	}
	if got := dmgReadAll(t, s); !bytes.Equal(got, disk) {
		t.Fatal("sparse image: the disk read differs")
	}
	if len(img) >= len(disk) {
		t.Errorf("bands of zeros were stored: %d bytes for %d", len(img), len(disk))
	}
	fs, err := Open(bytes.NewReader(img), int64(len(img)))
	if err != nil || len(APFSVolumes(fs)) != 2 {
		t.Fatalf("%v", err)
	}
	for _, enc := range [][]byte{append([]byte("encrcdsa\x00\x00\x00\x02"), make([]byte, 5000)...), append(make([]byte, 5000), "cdsaencr"...)} {
		if _, err := Open(bytes.NewReader(enc), int64(len(enc))); !errors.Is(err, ErrEncryptedDMG) {
			t.Errorf("encrypted: %v", err)
		}
	}
	// A segment of a segmented image is refused with a reason.
	seg := imagetest.DMG(disk, imagetest.DMGOptions{})
	seg[len(seg)-512+59], seg[len(seg)-512+63] = 1, 3
	if _, err := Open(bytes.NewReader(seg), int64(len(seg))); err == nil || !strings.Contains(err.Error(), "segment 1 of 3") {
		t.Errorf("segmented: %v", err)
	}
}

func TestADC(t *testing.T) {
	if b, err := os.ReadFile("../../testdata/lzfse/adc.1"); err == nil {
		got, err := adcDecode(b, 1<<20)
		if want := []byte{0xfe, 0xed, 0xfa, 0xce, 0xce, 0xce, 0xce, 0xfe, 0xed, 0xfa, 0xce}; err != nil || !bytes.Equal(got, want) {
			t.Errorf("libfmos adc.1: % x %v", got, err)
		}
	}
	data := lzTestData()[:60000]
	z := imagetest.ADC(data)
	got, err := adcDecode(z, len(data))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("%d of %d bytes, %v", len(got), len(data), err)
	}
	if len(z) > len(data)/2 {
		t.Errorf("compressed to %d of %d bytes", len(z), len(data))
	}
}

// Damaged images must not crash, hang or allocate without bound.
func TestDMGCorrupt(t *testing.T) {
	disk, parts := dmgDisk()
	methods := []uint64{imagetest.DMGRaw, imagetest.DMGZlib, imagetest.DMGADC, imagetest.DMGLZFSE, imagetest.DMGLZMA}
	images := [][]byte{
		imagetest.DMG(disk, imagetest.DMGOptions{Parts: parts, Methods: methods, RunSectors: 256}),
		imagetest.DMG(disk, imagetest.DMGOptions{Parts: parts, Methods: methods, RunSectors: 256, ResourceFork: true}),
		imagetest.SparseImage(disk, 256),
	}
	rng := rand.New(rand.NewSource(11))
	for round := 0; round < 900; round++ {
		img := append([]byte(nil), images[round%len(images)]...)
		// Damage the tables and trailer more often than the data.
		for k := 0; k < 1+rng.Intn(8); k++ {
			at := rng.Intn(len(img))
			if rng.Intn(2) == 0 {
				at = len(img) - 1 - rng.Intn(min(len(img), 9000))
			}
			img[at] ^= byte(1 + rng.Intn(255))
		}
		if round%10 == 0 {
			img = img[:rng.Intn(len(img))]
		}
		fs, err := Open(bytes.NewReader(img), int64(len(img)))
		if err != nil {
			continue
		}
		for _, v := range APFSVolumes(fs) {
			WalkAPFS(v.R, v.Offset, v.Size, v.Index, func(e ExtEntry) error { return nil })
		}
		fs.Close()
	}
}
