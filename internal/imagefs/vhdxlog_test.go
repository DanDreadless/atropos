package imagefs

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
)

var logID = [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

// vhdxWithLog builds a VHDX whose log holds changes not yet written into
// the file, and the disk it holds once they are applied:
//   - entry 9, before the active sequence's tail (already written in place:
//     its junk must not be applied);
//   - entry 10, the tail: the picture's sector rewritten;
//   - entry 11, the head, carried from the log's end round to its start: the
//     block table entry of a block written to the end of the file but not
//     yet in the table, and zeros over the deleted file's old contents;
//   - entry 12 after it, which fails its checksum, and entry 3, a sequence
//     of its own that is older, both writing junk.
func vhdxWithLog(t *testing.T) (file, want, plain []byte) {
	t.Helper()
	disk := imagetest.MBR(imagetest.FAT16(), 0x0E)
	file, blockAt := imagetest.VHDX(disk)
	plain = append([]byte(nil), file...)
	want = append([]byte(nil), disk...)

	pic := bytes.Index(disk, []byte("JPEGJPEGJPEG"))
	gone := bytes.Index(disk, []byte("top secret"))
	if pic < 0 || gone < 0 {
		t.Fatal("fixture")
	}
	fileAt := func(d int) int64 { return blockAt[d/imagetest.VHDXBlockSize] + int64(d%imagetest.VHDXBlockSize) }
	sector := func(d int) int { return d &^ 4095 }
	copy(want[pic:], "PNG!PNG!PNG!")
	picSector := append([]byte(nil), want[sector(pic):sector(pic)+4096]...)
	clear(want[sector(gone) : sector(gone)+4096])

	// A block that is all zeros, so not in the file: give it contents.
	empty := -1
	for b, at := range blockAt {
		if at == 0 {
			empty = b
			break
		}
	}
	if empty < 0 {
		t.Fatal("no empty block")
	}
	newBlock := bytes.Repeat([]byte("written before the crash "), imagetest.VHDXBlockSize/25+1)[:imagetest.VHDXBlockSize]
	copy(want[empty*imagetest.VHDXBlockSize:], newBlock)
	newAt := int64(len(file))
	file = append(file, newBlock...)
	batSector := append([]byte(nil), file[imagetest.VHDXBATOffset:imagetest.VHDXBATOffset+4096]...)
	binary.LittleEndian.PutUint64(batSector[8*empty:], uint64(newAt)|6)

	junk := bytes.Repeat([]byte{0xEE}, 4096)
	const L = imagetest.VHDXLogLength
	end := uint64(len(file))
	put := func(off int, seq uint64, tail int, w ...imagetest.VHDXWrite) {
		imagetest.VHDXPutLog(file, off, imagetest.VHDXLogEntry(logID, seq, uint32(tail), end, w))
	}
	put(L-5*4096, 9, L-5*4096, imagetest.VHDXWrite{Offset: fileAt(0), Data: junk})
	put(L-3*4096, 10, L-3*4096, imagetest.VHDXWrite{Offset: fileAt(sector(pic)), Data: picSector})
	put(L-1*4096, 11, L-3*4096,
		imagetest.VHDXWrite{Offset: imagetest.VHDXBATOffset, Data: batSector},
		imagetest.VHDXWrite{Offset: fileAt(sector(gone)), Zero: 4096})
	bad := imagetest.VHDXLogEntry(logID, 12, uint32(L-3*4096), end, []imagetest.VHDXWrite{{Offset: fileAt(0), Data: junk}})
	bad[100] ^= 1
	imagetest.VHDXPutLog(file, 2*4096, bad)
	put(100*4096, 3, 100*4096, imagetest.VHDXWrite{Offset: fileAt(0), Zero: 4096})
	imagetest.VHDXSetLog(file, logID)
	return file, want, plain
}

func TestVHDXLogReplay(t *testing.T) {
	file, want, plain := vhdxWithLog(t)
	v, err := openVHDX(bytes.NewReader(file), int64(len(file)), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := readDisk(t, v)
	if !bytes.Equal(got, want) {
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("the disk differs from what it holds after the replay, first at byte %d", i)
			}
		}
	}
	if d := v.Describe(); !strings.Contains(d, "its 2 entries (sequence 10 to 11) applied as the disk is read, the file itself unchanged") {
		t.Errorf("describe: %s", d)
	}
	fsys, err := OpenSet(bytes.NewReader(file), int64(len(file)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if b := readAll(t, fsys, "/p1/DCIM/img_0001.jpg"); string(b) != "PNG!PNG!PNG!" {
		t.Errorf("the file the log changed: %q", b)
	}

	// The same log, but the header names none: nothing applied.
	off := append([]byte(nil), file...)
	imagetest.VHDXSetLog(off, [16]byte{})
	v, err = openVHDX(bytes.NewReader(off), int64(len(off)), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if b := readDisk(t, v); bytes.Equal(b, want) || strings.Contains(v.Describe(), "log") {
		t.Errorf("a log not in use was applied: %s", v.Describe())
	}
	// The header names a log, but no entry is of it.
	other := append([]byte(nil), plain...)
	imagetest.VHDXSetLog(other, logID)
	v, err = openVHDX(bytes.NewReader(other), int64(len(other)), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(v.Describe(), "the log holds no complete entry") {
		t.Errorf("an empty log: %s", v.Describe())
	}
	// A log whose place is past the end of the file: read as it is.
	h, err := vhdxHeader(bytes.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	if r, what := vhdxLog(bytes.NewReader(file), imagetest.VHDXLogOffset+4096, h); r == nil || !strings.Contains(what, "could not be read (the file ends before it does), so its last changes may be missing") {
		t.Errorf("cut: %s", what)
	}
}

// Every sector of the log the start of an entry that fails only its
// checksum: the search gives up instead of taking long.
func TestVHDXLogHostile(t *testing.T) {
	log := make([]byte, 1<<20)
	e := imagetest.VHDXLogEntry(logID, 1, 0, 0, nil)
	for off := 0; off < len(log); off += 4096 {
		copy(log[off:], e)
		binary.LittleEndian.PutUint32(log[off+8:], uint32(len(log))) // each as long as the log
	}
	if _, err := vhdxActive(log, logID); err == nil || !strings.Contains(err.Error(), "nearly valid") {
		t.Errorf("%v", err)
	}
}
