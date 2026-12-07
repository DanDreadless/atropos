package parsers

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/detect"
)

// fsePage builds one stream of the given version from records.
func fsePage(ver byte, recs ...[3]any) []byte {
	var body bytes.Buffer
	for _, r := range recs {
		body.WriteString(r[0].(string))
		body.WriteByte(0)
		binary.Write(&body, binary.LittleEndian, r[1].(uint64))
		binary.Write(&body, binary.LittleEndian, r[2].(uint32))
		if ver >= 2 {
			binary.Write(&body, binary.LittleEndian, uint64(len(r[0].(string))+100))
		}
		if ver >= 3 {
			binary.Write(&body, binary.LittleEndian, uint32(0xAAAAAAAA))
		}
	}
	h := make([]byte, 12)
	copy(h, []byte{'0' + ver, 'S', 'L', 'D'})
	binary.LittleEndian.PutUint32(h[8:], uint32(12+body.Len()))
	return append(h, body.Bytes()...)
}

func TestFSEvents(t *testing.T) {
	two := append(fsePage(3,
		[3]any{"Users/dan/Downloads/tool.zip", uint64(0x500), uint32(0x00800001)},
		[3]any{"Users/dan/Downloads/tool.zip", uint64(0x501), uint32(0x00800002)},
	), fsePage(1, [3]any{"private/tmp/x", uint64(0x10), uint32(0x01000088)})...)
	r := run(t, write(t, "a", two), nil)
	if r.err != nil || len(r.events) != 0 || len(r.warns) != 0 {
		t.Fatalf("err %v, %d events, warnings %v", r.err, len(r.events), r.warns)
	}
	want := "event id\tflags\tnode id\tpath\n" +
		"0x0000000000000500\tCreated,File\t128\tUsers/dan/Downloads/tool.zip\n" +
		"0x0000000000000501\tRemoved,File\t128\tUsers/dan/Downloads/tool.zip\n" +
		"0x0000000000000010\tRenamed,FolderCreated,Folder\t\tprivate/tmp/x\n"
	if r.text != want {
		t.Errorf("text\n%s\nwant\n%s", r.text, want)
	}
	if len(r.notes) != 2 || !strings.HasPrefix(r.notes[0], "3 records in 2 streams (format version 1 and 3), event ids 0x0000000000000010 to 0x0000000000000501; Created 1, Removed 1, Renamed 1, FolderCreated 1") {
		t.Errorf("notes %q", r.notes)
	}

	// Damage: a stream size past the end, and a record cut short.
	bad := fsePage(2, [3]any{"a", uint64(1), uint32(1)}, [3]any{"bbbb", uint64(2), uint32(1)})
	bad = bad[:len(bad)-5]
	r = runWith(t, fseventsParser{}, openFile(t, write(t, "b", bad)), detect.FSEvents, nil)
	if r.err != nil || len(r.warns) != 2 || !strings.Contains(r.text, "\ta\n") || strings.Contains(r.text, "bbbb") {
		t.Errorf("damaged: err %v, warnings %q, text %q", r.err, r.warns, r.text)
	}
	r = runWith(t, fseventsParser{}, openFile(t, write(t, "c", []byte("2SLD\x00\x00\x00\x00\x0c\x00\x00\x00junk"))), detect.FSEvents, nil)
	if r.err == nil {
		t.Errorf("no records: no error")
	}
	// Detection: a text file starting "1SLD" is not taken for one.
	if k := detect.Identify(bytes.NewReader([]byte("1SLD is a word, and this text goes on for a while")), 50).Kind; k == detect.FSEvents {
		t.Errorf("text detected as %s", k)
	}
}

func openFile(t *testing.T, p string) *os.File {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// plaso's two sample pages, versions 1 and 2. Every line was also compared
// with a separate reading of dtformats' layout in Python (7 December 2026:
// 18 records, identical); here the count and the first record are checked.
func TestFSEventsSamples(t *testing.T) {
	for _, c := range []struct {
		name, kind, first string
		lines             int
	}{
		{"fsevents-00000000001a0b79", "2", "0x00000000001A00E8\tMount\t0\t", 6},
		{"fsevents-0000000002d89b58", "1", "0x0000000002D89009\tMount\t\t", 12},
	} {
		gz, err := os.Open(sample(t, "macos", "fsevents", c.name))
		if err != nil {
			t.Fatal(err)
		}
		zr, err := gzip.NewReader(gz)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(zr)
		gz.Close()
		if err != nil {
			t.Fatal(err)
		}
		r := run(t, write(t, c.name, raw), nil)
		lines := strings.Split(strings.TrimSuffix(r.text, "\n"), "\n")
		if r.err != nil || len(r.warns) != 0 || len(lines) != c.lines+1 || lines[1] != c.first {
			t.Errorf("%s: err %v, warnings %v, %d lines, first %q", c.name, r.err, r.warns, len(lines)-1, lines[1])
		}
		if !strings.Contains(r.notes[0], "format version "+c.kind) {
			t.Errorf("%s: %q", c.name, r.notes[0])
		}
	}
}
