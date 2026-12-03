package parsers

import (
	"bufio"
	"fmt"
	"strings"
	"testing"
	"unicode/utf16"
)

// A JSON array is read one record at a time: every record of a long one
// comes out in order, and a fault part-way keeps what came before it with a
// warning rather than losing the lot.
func TestJSONArrayIsStreamed(t *testing.T) {
	var b strings.Builder
	b.WriteString("[\n")
	for i := 0; i < 5000; i++ {
		if i > 0 {
			b.WriteString(",\n")
		}
		fmt.Fprintf(&b, `{"time":"2024-03-01T10:%02d:%02dZ","event":"e%d"}`, i/60%60, i%60, i)
	}
	whole := b.String() + "\n]\n"
	r := run(t, write(t, "big.json", []byte(whole)), nil)
	if r.err != nil || len(r.events) != 5000 || r.events[4999].Message != "e4999" || r.events[4999].Ref != "record 5000" || len(r.warns) != 0 {
		t.Fatalf("whole array: err=%v events=%d warns=%v", r.err, len(r.events), r.warns)
	}
	broken := b.String() + `, {"time": "2024-03-01T11:00:00Z", "event": }` + "\n]\n"
	r = run(t, write(t, "broken.json", []byte(broken)), nil)
	if r.err != nil || len(r.events) != 5000 || len(r.warns) != 1 || !strings.Contains(r.warns[0], "past element 5000") {
		t.Errorf("broken tail: err=%v events=%d warns=%v", r.err, len(r.events), r.warns)
	}
	// Elements that are not objects are passed over; records are numbered
	// among the objects, as before.
	r = run(t, write(t, "mixed.json", []byte(`[1, "x", {"time":"2024-03-01T10:00:00Z","event":"a"}, null, {"time":"2024-03-01T10:00:01Z","event":"b"}]`)), nil)
	if r.err != nil || len(r.events) != 2 || r.events[1].Ref != "record 2" {
		t.Errorf("mixed array: err=%v events=%+v", r.err, r.events)
	}
}

func TestLooksLikeJSONLines(t *testing.T) {
	for text, want := range map[string]bool{
		"{\"a\":1}\n{\"a\":2}\n":          true,
		"{\"a\":1}\r\n\r\n{\"a\":2}\r\n":  true,
		"{\n  \"a\": 1\n}\n":              false, // pretty-printed: the first line is not whole
		"{\"a\":1}\n":                     false, // one object
		"{\"a\":1}\n[1]\n":                false,
		"{\"a\":1} trailing\n{\"a\":2}\n": false,
	} {
		if got := looksLikeJSONLines(bufio.NewReader(strings.NewReader(text))); got != want {
			t.Errorf("%q: %v, want %v", text, got, want)
		}
	}
}

// Syslog is read in two passes. UTF-16 text is decoded once and read twice
// from memory, and lines before the first entry are counted, not placed.
func TestSyslogTwoPasses(t *testing.T) {
	log := "starting\nbanner\nDec 31 23:59:59 gw kernel: last of the year\n  more\nJan  1 00:00:01 gw cron[9]: first\n"
	enc := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(log)) {
		enc = append(enc, byte(u), byte(u>>8))
	}
	for name, body := range map[string][]byte{"utf-8": []byte(log), "utf-16": enc} {
		r := run(t, write(t, "messages", body), nil)
		if r.err != nil || len(r.events) != 2 || utc(r.events[0]) != "2023-12-31T23:59:59Z" || utc(r.events[1]) != "2024-01-01T00:00:01Z" ||
			!strings.HasSuffix(r.events[0].Message, "\n  more") || r.events[1].Ref != "line 5" {
			t.Errorf("%s: err=%v events=%+v", name, r.err, r.events)
			continue
		}
		if notes := strings.Join(r.notes, "|"); !strings.Contains(notes, "2 lines before the first timestamped entry") {
			t.Errorf("%s: notes %v", name, r.notes)
		}
	}
	// A line longer than any line read stops the reading, and says so.
	long := "Jan  1 00:00:01 gw a: one\nJan  1 00:00:02 gw a: " + strings.Repeat("x", maxLine+10) + "\nJan  1 00:00:03 gw a: three\n"
	r := run(t, write(t, "messages", []byte(long)), nil)
	if r.err != nil || len(r.events) != 1 || len(r.warns) != 1 || !strings.Contains(r.warns[0], "reading stopped after line 1") {
		t.Errorf("over-long line: err=%v events=%d warns=%v", r.err, len(r.events), r.warns)
	}
}
