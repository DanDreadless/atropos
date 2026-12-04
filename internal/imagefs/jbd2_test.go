package imagefs

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Volumes made by the kernel's own ext4 in a privileged container
// (testdata/linux/journal/gen.sh). dirty.ext4 was copied while mounted, a
// few seconds after its last changes were committed to the journal and
// before they were written in place; fixed.ext4 is the same copy after
// e2fsck replayed its journal.
func journalSample(t *testing.T, name string) []byte {
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "linux", "journal", name))
	if err != nil {
		t.Skip("no journal samples in testdata/linux/journal")
	}
	return b
}

func listing(t *testing.T, fsys FS, dir string) string {
	l, err := fsys.List(dir)
	if err != nil {
		t.Fatalf("%s: %v", dir, err)
	}
	var out []string
	for _, e := range l {
		out = append(out, e.Name)
	}
	return strings.Join(out, " ")
}

func TestJournalReplayedLikeE2fsck(t *testing.T) {
	dirty, fixed := journalSample(t, "dirty.ext4"), journalSample(t, "fixed.ext4")
	d, err := Open(bytes.NewReader(dirty), int64(len(dirty)))
	if err != nil {
		t.Fatal(err)
	}
	x, err := Open(bytes.NewReader(fixed), int64(len(fixed)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.Describe(), "1 committed transactions (9 blocks) were replayed in memory") || strings.Contains(x.Describe(), "replayed") {
		t.Errorf("describe:\n%s\n%s", d.Describe(), x.Describe())
	}
	for _, dir := range []string{"/", "/newdir"} {
		if a, b := listing(t, d, dir), listing(t, x, dir); a != b {
			t.Errorf("%s: replayed %q, e2fsck %q", dir, a, b)
		}
	}
	// Without the journal, the deleted notes.txt is still there and the new
	// names are not.
	if got := listing(t, d, "/"); got != "lost+found newdir pending.txt report.txt" {
		t.Errorf("root %q", got)
	}
	if bytes.Equal(dirty[:1<<20], fixed[:1<<20]) {
		t.Error("samples identical")
	}
	// The image itself is untouched.
	if again := journalSample(t, "dirty.ext4"); !bytes.Equal(again, dirty) {
		t.Error("dirty image changed")
	}
}

func TestJournalHistory(t *testing.T) {
	b := journalSample(t, "clean.ext4")
	j, err := ReadExtJournal(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	if j.Transactions != 5 || !strings.HasPrefix(j.Describe, "jbd2 version 2 journal of 1024 blocks (64-bit, checksum v3), clean") {
		t.Errorf("%d transactions, %s", j.Transactions, j.Describe)
	}
	var got []string
	for _, c := range j.Copies {
		got = append(got, strings.TrimSpace(strings.Join([]string{itoa(c.Seq), itoa(c.Inode), c.Type, c.Now, strings.Join(c.Odd, ",")}, " ")))
	}
	want := []string{
		"2 2 directory changed since",
		"2 11 directory unchanged", // lost+found
		"2 12 file unchanged",      // the orphan file, which has no name
		"2 13 file changed since",
		"2 14 file changed since creation-time-changed",    // notes.txt, crtime set by debugfs
		"2 15 file deleted since",                          // gone.txt before rm
		"4 13 file changed since modified-time-moved-back", // report.txt before touch -d
		"5 13 file unchanged",
		"6 2 directory unchanged",
		"6 15 file unchanged", // gone.txt's inode being freed
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("copies:\n%s", strings.Join(got, "\n"))
	}
	for _, c := range j.Copies {
		if c.Seq == 4 && (c.Size != 11 || c.Modified.T.Format("2006") != "2026" || c.NowModified.T.Format("2006") != "2020") {
			t.Errorf("report.txt copy %+v", c)
		}
		if c.Seq == 6 && c.Inode == 15 && !c.DeletedAt.Valid {
			t.Errorf("gone.txt freed without a deletion time")
		}
	}
}

func itoa[T ~uint32](n T) string { return strconv.FormatUint(uint64(n), 10) }

// Damaged journals must not crash, hang or stop the volume opening.
func TestJournalCorrupt(t *testing.T) {
	b := journalSample(t, "dirty.ext4")
	f, err := openExt(bytes.NewReader(b), 0, int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	j, err := f.openJournal()
	if err != nil {
		t.Fatal(err)
	}
	start, _ := j.where(0)
	span := int(int64(j.start+40) * j.block)
	seed := uint32(11)
	next := func(n int) int { seed = seed*1664525 + 1013904223; return int(seed>>8) % n }
	for i := 0; i < 300; i++ {
		c := append([]byte{}, b...)
		for k := 0; k < 1+next(16); k++ {
			at := int(start) + next(span)
			if next(2) == 0 {
				at = int(start) + int(int64(next(int(j.start)+12))*j.block) + next(64) // a block header
			}
			c[at] = byte(next(256))
		}
		fsys, err := Open(bytes.NewReader(c), int64(len(c)))
		if err == nil {
			fsys.List("/")
			fsys.Describe()
			fsys.Close()
		}
		ReadExtJournal(bytes.NewReader(c), int64(len(c)))
	}
}
