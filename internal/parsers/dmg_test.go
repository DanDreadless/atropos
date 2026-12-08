package parsers

import (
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
