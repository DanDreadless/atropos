package parsers

import (
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// fileNameBytes is a $FILE_NAME value: parent, four times, sizes, flags,
// name.
func fileNameBytes(parent uint64, name string, at time.Time, size uint64) []byte {
	le := binary.LittleEndian
	u := utf16.Encode([]rune(name))
	b := make([]byte, 0x42+2*len(u))
	le.PutUint64(b, parent|1<<48)
	ft := uint64(at.UnixNano()/100) + 116444736000000000
	for i := 0; i < 4; i++ {
		le.PutUint64(b[8+8*i:], ft)
	}
	le.PutUint64(b[0x28:], (size+511)&^511)
	le.PutUint64(b[0x30:], size)
	b[0x40], b[0x41] = byte(len(u)), 1
	for i, c := range u {
		le.PutUint16(b[0x42+2*i:], c)
	}
	return b
}

// indexEntryBytes is an index entry: the file's record, lengths, then the
// file name.
func indexEntryBytes(entry uint64, fn []byte) []byte {
	le := binary.LittleEndian
	b := make([]byte, (0x10+len(fn)+7)&^7)
	le.PutUint64(b, entry|1<<48)
	le.PutUint16(b[8:], uint16(len(b)))
	le.PutUint16(b[10:], uint16(len(fn)))
	copy(b[0x10:], fn)
	return b
}

// A directory record, number 40, whose index root holds one name; a name
// removed from it lies past the record's used end, beside a former
// $FILE_NAME of the directory itself.
func TestIndexRootSlack(t *testing.T) {
	le := binary.LittleEndian
	when := time.Date(2024, 2, 3, 4, 5, 6, 700000000, time.UTC)
	rec := make([]byte, 1024)
	copy(rec, "FILE")
	le.PutUint16(rec[4:], 0x30) // update sequence array
	le.PutUint16(rec[6:], 3)
	le.PutUint16(rec[0x30:], 7)
	le.PutUint16(rec[510:], 7)
	le.PutUint16(rec[1022:], 7)
	le.PutUint16(rec[0x14:], 0x38)
	le.PutUint32(rec[0x1C:], 1024)

	live := indexEntryBytes(50, fileNameBytes(40, "kept.txt", when, 10))
	last := make([]byte, 0x10)
	le.PutUint16(last[8:], 0x10)
	le.PutUint16(last[12:], 2)
	content := make([]byte, 0x20)
	le.PutUint32(content[0x10:], 0x10)
	le.PutUint32(content[0x14:], uint32(0x10+len(live)+len(last)))
	le.PutUint32(content[0x18:], uint32(0x10+len(live)+len(last)))
	content = append(append(content, live...), last...)

	name := utf16.Encode([]rune("$I30"))
	attr := make([]byte, 0x20)
	le.PutUint32(attr, 0x90)
	attr[9] = byte(len(name))
	le.PutUint16(attr[0x0A:], 0x18)
	for i, c := range name {
		le.PutUint16(attr[0x18+2*i:], c)
	}
	le.PutUint32(attr[0x10:], uint32(len(content)))
	le.PutUint16(attr[0x14:], 0x20)
	attr = append(attr, content...)
	le.PutUint32(attr[4:], uint32(len(attr)))
	p := 0x38
	copy(rec[p:], attr)
	p += len(attr)
	le.PutUint32(rec[p:], 0xFFFFFFFF)
	p += 8
	le.PutUint32(rec[0x18:], uint32(p))
	gone := indexEntryBytes(51, fileNameBytes(40, "removed.docx", when.Add(-time.Hour), 2048))
	copy(rec[p+8:], gone)
	own := fileNameBytes(5, "Old Folder Name", when, 0)
	copy(rec[p+8+len(gone)+8:], own)

	l, s, ok := indexRootEntries(rec, 40, 40*1024)
	if !ok || len(l) != 1 || l[0].name != "kept.txt" || l[0].entry != 50 {
		t.Fatalf("live %+v %v", l, ok)
	}
	if len(s) != 1 || s[0].name != "removed.docx" || s[0].entry != 51 || s[0].size != 2048 || !s[0].slack || s[0].offset != 40*1024+int64(p+8) {
		t.Fatalf("slack %+v", s)
	}
	// Not a file record, or damaged: nothing.
	bad := append([]byte(nil), rec...)
	le.PutUint16(bad[510:], 8)
	if _, _, ok := indexRootEntries(bad, 40, 0); ok {
		t.Error("torn record read")
	}
	if _, _, ok := indexRootEntries(rec[:100], 40, 0); ok {
		t.Error("short record read")
	}
}

// On a real volume: System Volume Information's index root still holds the
// entry for a shadow copy's store file as it was before the file was
// shrunk, 32 MiB where the file is now 416 KiB.
func TestIndexRootSlackFromARealVolume(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "vss", "vss.raw")
	if !exists(path) {
		t.Skip("no vss.raw; run scripts/fetch-testdata.sh")
	}
	r := run(t, path, nil)
	var got []Event
	for _, e := range r.events {
		if e.Type == "$I30-slack ...B" || e.Type == "$I30-slack MAC." {
			got = append(got, e)
		}
	}
	if len(got) != 2 || got[0].Fields["entry"] != uint64(43) || got[0].Fields["size"] != uint64(33554432) ||
		got[0].Ref != "index root in MFT entry 36, slack entry at offset 37496 of $MFT" ||
		!strings.HasPrefix(got[0].Path, "/System Volume Information/{") {
		t.Fatalf("%+v", got)
	}
}
