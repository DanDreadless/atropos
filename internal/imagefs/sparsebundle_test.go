package imagefs

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
)

// bundleSegments gives a built bundle's Info.plist, and its token and bands
// as OpenSet takes them.
func bundleSegments(files map[string][]byte) ([]byte, []EWFSegment) {
	segs := []EWFSegment{{R: bytes.NewReader(files["token"]), Size: int64(len(files["token"]))}}
	for name, b := range files {
		if !strings.HasPrefix(name, "bands/") {
			continue
		}
		i, ok := SparseBundleBand(name[6:])
		if !ok {
			panic(name)
		}
		for int64(len(segs)) <= i+1 {
			segs = append(segs, EWFSegment{})
		}
		segs[i+1] = EWFSegment{R: bytes.NewReader(b), Size: int64(len(b))}
	}
	return files["Info.plist"], segs
}

func TestSparseBundle(t *testing.T) {
	disk, _ := dmgDisk()
	disk = append(disk, make([]byte, 200<<10)...) // a band of zeros at the end, never written
	files := imagetest.SparseBundle(disk, 64<<10)
	// A band written only part way: what follows reads as zeros.
	var names []string
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if b := files[n]; strings.HasPrefix(n, "bands/") && len(b) == 64<<10 && b[len(b)-1] == 0 {
			files[n] = bytes.TrimRight(b, "\x00")
			break
		}
	}
	info, segs := bundleSegments(files)
	s, err := openSparseBundle(bytes.NewReader(info), int64(len(info)), segs)
	if err != nil {
		t.Fatal(err)
	}
	if got := dmgReadAll(t, s); !bytes.Equal(got, disk) {
		t.Fatal("the disk read differs")
	}
	if d := s.Describe(); !strings.HasPrefix(d, "an Apple sparse bundle (") || !strings.HasSuffix(d, " bands of 64 KiB present)") || s.present >= int(s.info.Bands()) {
		t.Errorf("%s", d)
	}
	fs, err := OpenSet(bytes.NewReader(info), int64(len(info)), segs)
	if err != nil || len(APFSVolumes(fs)) != 2 {
		t.Fatalf("%v", err)
	}
	if !strings.Contains(fs.Describe(), "inside an Apple sparse bundle") {
		t.Error(fs.Describe())
	}
	if !IsSparseBundleInfo(info) || IsSparseBundleInfo([]byte(strings.Replace(string(info), "sparsebundle", "sparseimage", 1))) {
		t.Error("recognition")
	}
	// Without its bands, it says so.
	if _, err := Open(bytes.NewReader(info), int64(len(info))); err == nil || !strings.Contains(err.Error(), "bands of this sparse bundle is in the case") {
		t.Errorf("no bands: %v", err)
	}
	// A band larger than the band size is refused.
	big := append([]EWFSegment(nil), segs...)
	big[1] = EWFSegment{R: bytes.NewReader(make([]byte, 65<<10)), Size: 65 << 10}
	if _, err := OpenSet(bytes.NewReader(info), int64(len(info)), big); err == nil || !strings.Contains(err.Error(), "band 0 is 66560 bytes") {
		t.Errorf("large band: %v", err)
	}
	// An encrypted bundle: its token holds the encryption header.
	enc := append([]EWFSegment(nil), segs...)
	tok := append([]byte("encrcdsa\x00\x00\x00\x02"), make([]byte, 5000)...)
	enc[0] = EWFSegment{R: bytes.NewReader(tok), Size: int64(len(tok))}
	if _, err := OpenSet(bytes.NewReader(info), int64(len(info)), enc); !errors.Is(err, ErrEncryptedDMG) {
		t.Errorf("encrypted: %v", err)
	}
}

func TestSparseBundleBandNames(t *testing.T) {
	for name, want := range map[string]int64{"0": 0, "a": 10, "f": 15, "10": 16, "1ff": 511} {
		if got, ok := SparseBundleBand(name); !ok || got != want {
			t.Errorf("%s: %d %v", name, got, ok)
		}
	}
	for _, name := range []string{"", "00", "0a", "g", "A", "1.bak", "-1", "fffffffffffffff"} {
		if _, ok := SparseBundleBand(name); ok {
			t.Errorf("%q taken for a band", name)
		}
	}
}

// Many band files are opened as they are read, a few at a time.
func TestOpenFilesLazily(t *testing.T) {
	dir := t.TempDir()
	var paths []string
	for i := 0; i < 200; i++ {
		p := filepath.Join(dir, fmt.Sprintf("%x", i))
		os.WriteFile(p, []byte{byte(i), byte(i >> 8)}, 0o600)
		paths = append(paths, p)
	}
	paths = append(paths, "")
	segs, closeAll := OpenFiles(paths)
	defer closeAll()
	if len(segs) != 201 || segs[200].R != nil {
		t.Fatalf("%d segments", len(segs))
	}
	for round := 0; round < 3; round++ {
		for i := 0; i < 200; i += 1 + round {
			b := make([]byte, 2)
			if _, err := segs[i].R.ReadAt(b, 0); err != nil || b[0] != byte(i) || b[1] != byte(i>>8) || segs[i].Size != 2 {
				t.Fatalf("file %d: % x %v", i, b, err)
			}
		}
	}
	if n := len(segs[0].R.(*lazyFile).pool.open); n > 32 {
		t.Errorf("%d files open", n)
	}
}

// Damaged Info.plists and bands must not crash, hang or allocate without bound.
func TestSparseBundleCorrupt(t *testing.T) {
	disk, _ := dmgDisk()
	files := imagetest.SparseBundle(disk, 32<<10)
	info, segs := bundleSegments(files)
	rng := rand.New(rand.NewSource(12))
	for round := 0; round < 300; round++ {
		in := append([]byte(nil), info...)
		if round%3 == 0 {
			for k := 0; k < 1+rng.Intn(4); k++ {
				in[rng.Intn(len(in))] = "0123456789-x<>"[rng.Intn(14)]
			}
		}
		bands := append([]EWFSegment(nil), segs...)
		for k := 0; k < 1+rng.Intn(6); k++ {
			i := 1 + rng.Intn(len(bands)-1)
			if bands[i].R == nil {
				continue
			}
			b := make([]byte, bands[i].Size)
			bands[i].R.ReadAt(b, 0)
			for j := 0; j < 1+rng.Intn(64); j++ {
				b[rng.Intn(len(b))] ^= byte(1 + rng.Intn(255))
			}
			if rng.Intn(4) == 0 {
				b = b[:rng.Intn(len(b))]
			}
			bands[i] = EWFSegment{R: bytes.NewReader(b), Size: int64(len(b))}
		}
		fs, err := OpenSet(bytes.NewReader(in), int64(len(in)), bands)
		if err != nil {
			continue
		}
		for _, v := range APFSVolumes(fs) {
			WalkAPFS(v.R, v.Offset, v.Size, v.Index, func(e ExtEntry) error { return nil })
		}
		fs.Close()
	}
}

// openBundleDir opens a sparse bundle folder as the ingester would offer it.
func openBundleDir(t *testing.T, dir string) (FS, error) {
	t.Helper()
	info, err := os.ReadFile(filepath.Join(dir, "Info.plist"))
	if err != nil {
		t.Skip("testdata/macos/sparsebundle not present: run scripts/fetch-testdata.sh")
	}
	paths := []string{filepath.Join(dir, "token")}
	ents, _ := os.ReadDir(filepath.Join(dir, "bands"))
	for _, e := range ents {
		i, ok := SparseBundleBand(e.Name())
		if !ok {
			continue
		}
		for int64(len(paths)) <= i+1 {
			paths = append(paths, "")
		}
		paths[i+1] = filepath.Join(dir, "bands", e.Name())
	}
	segs, closeAll := OpenFiles(paths)
	t.Cleanup(closeAll)
	return OpenSet(bytes.NewReader(info), int64(len(info)), segs)
}

// Sparse bundles made by hdiutil (fetched by scripts/fetch-testdata.sh).
// The disks read from them are the bands laid end to end (checked against
// one rebuilt by a separate script), and The Sleuth Kit's fls lists the
// same names and times on them (docs/COMPARISON.md).
func TestSparseBundleSamples(t *testing.T) {
	const d = "../../testdata/macos/sparsebundle/"
	for _, c := range []struct{ dir, describe string }{
		{"Beacon.sparsebundle", "Disk image with GPT partition table, 2 partitions, inside an Apple sparse bundle (5 of 129 bands of 8192 KiB present)"},
		{"none-fat.sparsebundle", `FAT16 volume "UNTITLED", serial 39CF-0F0B, inside an Apple sparse bundle (3 of 12 bands of 8192 KiB present)`},
		{"gpt-exfat.sparsebundle", "Disk image with GPT partition table, 1 partitions, inside an Apple sparse bundle (4 of 12 bands of 8192 KiB present)"},
	} {
		fs, err := openBundleDir(t, d+c.dir)
		if err != nil {
			t.Errorf("%s: %v", c.dir, err)
			continue
		}
		if fs.Describe() != c.describe {
			t.Errorf("%s: %s", c.dir, fs.Describe())
		}
		fs.Close()
	}
	// Encrypted: the token holds the header (version 2, "encrcdsa" first)
	// or ends with the footer (version 1, "cdsaencr").
	for _, dir := range []string{"none-fat-aes128.sparsebundle", "testimage.AES-128.64k.header_v1.sparsebundle", "testimage.AES-128.64k.header_v2.sparsebundle"} {
		if _, err := openBundleDir(t, d+dir); !errors.Is(err, ErrEncryptedDMG) {
			t.Errorf("%s: %v", dir, err)
		}
	}
}
