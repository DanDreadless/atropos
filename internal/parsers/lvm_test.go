package parsers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The LVM disk of testdata/linux/lvm/gen.sh: each change LVM made is on
// the timeline from the copies left in the metadata ring buffer, and the
// files inside the logical volumes are on it too.
func TestLVMTimeline(t *testing.T) {
	p := filepath.Join("..", "..", "testdata", "linux", "lvm", "lvm-disk.raw")
	if _, err := os.Stat(p); err != nil {
		t.Skip("no LVM sample in testdata/linux/lvm")
	}
	r := run(t, p, nil)
	if r.err != nil || len(r.warns) > 0 {
		t.Fatalf("%v %v", r.err, r.warns)
	}
	var history []string
	big := 0
	for _, e := range r.events {
		switch {
		case e.Type == "lvm-metadata-written":
			s := strings.TrimPrefix(e.Message, "LVM volume group vgtest changed ")
			if i := strings.Index(s, " '--config"); i > 0 {
				s = s[:i]
			}
			if e.Fields["current"] == true {
				s += " current"
			}
			history = append(history, s)
			if e.Category != CatDevice || e.Source != "lvm" || e.Stamp.UTC.Year() != 2026 {
				t.Errorf("event %+v", e)
			}
		case e.Path == "/p5/home/alice/big.bin":
			big++
		}
	}
	want := []string{
		"(metadata copy 1): Write from vgcreate",
		"(metadata copy 2): Write from lvcreate",
		"(metadata copy 3): Write from lvcreate",
		"(metadata copy 4): Write from lvextend",
		"(metadata copy 5): Write from lvcreate current",
	}
	if strings.Join(history, "\n") != strings.Join(want, "\n") {
		t.Errorf("history\n%s\nwant\n%s", strings.Join(history, "\n"), strings.Join(want, "\n"))
	}
	if big == 0 {
		t.Error("files inside the logical volume are not on the timeline")
	}
	if !strings.Contains(strings.Join(r.notes, "\n"), "p5: LVM logical volume vgtest/root; contains ext4") {
		t.Errorf("notes %v", r.notes)
	}
}
