package ingest

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/analysis"
)

// An ext4 volume written by the kernel (testdata/linux/journal/gen.sh): the
// journal's inode copies go on the timeline, and the two edits made behind
// the journal's back (touch -d on report.txt, debugfs on notes.txt' creation
// time) are timestamp findings.
func TestExtJournalFindings(t *testing.T) {
	img := filepath.Join("..", "..", "testdata", "linux", "journal", "clean.ext4")
	if !fileExists(img) {
		t.Skip("no journal samples; run testdata/linux/journal/gen.sh")
	}
	c := newCase(t)
	c.ingest(t, img)
	if n := c.count(t, "SELECT COUNT(*) FROM events WHERE source = 'ext-journal'"); n != 10 {
		t.Errorf("%d journal events", n)
	}
	if n := c.count(t, "SELECT COUNT(*) FROM events WHERE source = 'ext-journal' AND path = '/report.txt'"); n != 3 {
		t.Errorf("%d journal events for report.txt", n)
	}
	if f := c.fact("ext.journal"); !strings.Contains(f, "5 committed transactions still in it") {
		t.Errorf("fact %q", f)
	}
	ts, err := analysis.Timestomp(c.s)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range ts.Findings {
		got = append(got, f.Kind+" "+f.Path+" "+f.FileTime[:10]+" vs "+f.OtherTime[:10])
	}
	want := []string{
		"ext-journal-creation-changed /notes.txt 2019-01-01 vs 2026-12-04",
		"ext-journal-modified-moved-back /report.txt 2020-01-01 vs 2026-12-04",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("findings:\n%s", strings.Join(got, "\n"))
	}
	if ts.Compared["ext journal inode copies"] != 10 {
		t.Errorf("compared %v", ts.Compared)
	}
	c.verifyOK(t)
}
