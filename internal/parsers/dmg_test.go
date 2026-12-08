package parsers

import (
	"fmt"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/detect"
	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
)

// An Apple disk image: what it says about itself, its checksums checked,
// and the volumes of the disk inside on the timeline.
func TestDMGImage(t *testing.T) {
	disk := imagetest.APFSGPT(imagetest.APFSMac())
	img := imagetest.DMG(disk, imagetest.DMGOptions{Methods: []uint64{imagetest.DMGZlib, imagetest.DMGLZFSE}})
	res := run(t, write(t, "image.dmg", img), func(c *Context) {
		if c.Kind != detect.DMG {
			t.Fatalf("kind %s", c.Kind)
		}
	})
	if res.err != nil || len(res.warns) > 0 {
		t.Fatalf("%v %v", res.err, res.warns)
	}
	for k, v := range map[string]string{"dmg.format": "UDIF UDZO+ULFO", "dmg.compression": "zlib, LZFSE", "dmg.verified": "yes", "dmg.image_type": "device",
		"apfs.p3.volume_label": "Macintosh HD - Data"} {
		if res.facts[k] != v {
			t.Errorf("fact %s: %q, want %q", k, res.facts[k], v)
		}
	}
	if !strings.Contains(strings.Join(res.notes, "\n"), "verified: ") {
		t.Errorf("notes %v", res.notes)
	}
	if es := eventsAt(res, "/p3/docs/report.txt"); len(es) == 0 || es[0].Source != "apfs" {
		t.Errorf("no APFS events from inside the image: %d", len(es))
	}

	// A spoiled checksum is reported, and the image still read.
	img = imagetest.DMG(disk, imagetest.DMGOptions{BadCRC: 1})
	res = run(t, write(t, "bad.dmg", img), nil)
	if res.facts["dmg.verified"] != "NO" || len(res.warns) != 1 || !strings.HasPrefix(res.warns[0], "NOT VERIFIED") || len(eventsAt(res, "/p3/docs/report.txt")) == 0 {
		t.Errorf("%v %v", res.facts["dmg.verified"], res.warns)
	}

	// A sparse image.
	res = run(t, write(t, "image.sparseimage", imagetest.SparseImage(disk, 64)), nil)
	if res.facts["dmg.format"] != "sparse image (UDSP)" || len(eventsAt(res, "/p3/docs/report.txt")) == 0 || len(res.warns) > 0 {
		t.Errorf("sparse: %v %v", res.facts, res.warns)
	}

	// An encrypted image is named, not opened.
	res = run(t, write(t, "secret.dmg", append([]byte("encrcdsa\x00\x00\x00\x02"), make([]byte, 8192)...)), nil)
	if res.facts["dmg.format"] != "encrypted" || len(res.warns) > 0 || !strings.Contains(strings.Join(res.notes, ""), "not opened") {
		t.Errorf("encrypted: %v %v %v", res.facts, res.notes, res.warns)
	}
}

// A sparse bundle: read through its Info.plist, with its token and bands
// as the ingester offers them (Context.Segments).
func TestSparseBundleParser(t *testing.T) {
	files := imagetest.SparseBundle(imagetest.APFSGPT(imagetest.APFSMac()), 64<<10)
	segs := []string{write(t, "token", files["token"])}
	for i := 0; ; i++ {
		b, ok := files[fmt.Sprintf("bands/%x", i)]
		if !ok {
			// Bands of zeros were not written; stop past the last.
			last := true
			for j := i + 1; j < i+64; j++ {
				if _, ok := files[fmt.Sprintf("bands/%x", j)]; ok {
					last = false
				}
			}
			if last {
				break
			}
			segs = append(segs, "")
			continue
		}
		segs = append(segs, write(t, fmt.Sprintf("%x", i), b))
	}
	res := run(t, write(t, "Info.plist", files["Info.plist"]), func(c *Context) { c.Segments = segs })
	if res.err != nil || len(res.warns) > 0 {
		t.Fatalf("%v %v", res.err, res.warns)
	}
	want := map[string]string{"dmg.format": "sparse bundle (UDSB)", "dmg.band_size": "65536", "dmg.backingstore_version": "1", "apfs.p3.volume_label": "Macintosh HD - Data"}
	for k, v := range want {
		if res.facts[k] != v {
			t.Errorf("fact %s: %q, want %q", k, res.facts[k], v)
		}
	}
	if !strings.HasSuffix(res.facts["dmg.bands_present"], " of "+fmt.Sprint((len(imagetest.APFSGPT(imagetest.APFSMac()))+65535)/65536)) {
		t.Errorf("bands %s", res.facts["dmg.bands_present"])
	}
	if es := eventsAt(res, "/p3/docs/report.txt"); len(es) == 0 {
		t.Error("no events from inside the bundle")
	}
	// Without its bands: a warning that says what to add.
	res = run(t, write(t, "Info.plist", files["Info.plist"]), nil)
	if len(res.warns) != 1 || !strings.Contains(res.warns[0], "add the bundle's folder") {
		t.Errorf("%v", res.warns)
	}
}
