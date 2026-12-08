package parsers

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The sample volume's log, written by Windows, holds the times of files
// being changed as they were written. Each is placed at the newer value
// and names its file from the log's own records.
func TestLogFileTimeChanges(t *testing.T) {
	r := run(t, sample(t, "test.ntfs.dd"), nil)
	var ones []Event
	n := 0
	for _, e := range r.events {
		if e.Type == "$LogFile-times-backdated" {
			t.Errorf("nothing in the sample is set back: %+v", e)
		}
		if e.Type != "$LogFile-times-updated" {
			continue
		}
		n++
		if e.Path == "/ones.bin" {
			ones = append(ones, e)
		}
	}
	if n != 34 || len(ones) == 0 || r.facts["logfile.geometry"] != "1024-byte clusters, 1024-byte file records" {
		t.Fatalf("%d changes, %d to ones.bin, facts %v", n, len(ones), r.facts)
	}
	e := ones[0]
	if utc(e) != "2018-09-24T07:54:50.5652903Z" || e.Fields["old_modified"] != "2018-09-24T07:54:50.5497455Z" ||
		e.Fields["new_modified"] != "2018-09-24T07:54:50.5652903Z" || e.Fields["path_from"] != "the log's own name for the record" ||
		e.Category != CatFileSystem || e.MACB != "" || !strings.HasPrefix(e.Ref, "$LogFile in the volume, record at offset ") {
		t.Errorf("%+v", e)
	}
}

// A time set earlier than it was: one of the sample's real changes with its
// new creation time moved back, in the log saved on its own, where the
// cluster size is worked out from the log's own file records.
func TestLogFileTimeBackdated(t *testing.T) {
	b, err := os.ReadFile(sample(t, "test.ntfs.dd"))
	if err != nil {
		t.Fatal(err)
	}
	at := bytes.Index(b, []byte("RSTR"))
	log := append([]byte(nil), b[at:at+2<<20]...)
	recs, err := readLogRecords(bytes.NewReader(log), int64(len(log)), func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	back := time.Date(2009, 7, 14, 1, 2, 3, 0, time.UTC)
	ft := uint64(back.UnixNano()/100) + 116444736000000000
	geo, ok := inferLogGeometry(recs)
	if !ok {
		t.Fatal("no geometry")
	}
	field := ""
	for _, rec := range recs {
		if entry, _ := geo.logEntry(rec); entry < 24 {
			continue // the volume's own files
		}
		if rec.redoOp != opUpdateResidentValue || le.Uint16(rec.hdr[0x10:]) != siRecordOffset || (le.Uint16(rec.hdr[0x12:])-siTimesOffset)%8 != 0 || le.Uint16(rec.hdr[0x12:]) > 0x30 || len(rec.redo) < 8 || len(rec.undo) < 8 {
			continue
		}
		// The first new time, where it lies in the file: clear of the
		// last two bytes of each sector, which the fixups replace.
		pos := rec.offset + logRecordHeader + int64(le.Uint16(log[rec.offset+logRecordHeader+4:]))
		if pos/512 != (pos+7)/512 || (pos+7)%512 >= 510 || pos%512 >= 510 {
			continue
		}
		le.PutUint64(log[pos:], ft)
		field = siTimeNames[(le.Uint16(rec.hdr[0x12:])-siTimesOffset)/8]
		break
	}
	if field == "" {
		t.Fatal("no change to a file's time to move back")
	}
	path := filepath.Join(t.TempDir(), "saved-log")
	if err := os.WriteFile(path, log, 0o600); err != nil {
		t.Fatal(err)
	}
	r := run(t, path, nil)
	var got []Event
	for _, e := range r.events {
		if e.Type == "$LogFile-times-backdated" {
			got = append(got, e)
		}
	}
	if len(got) != 1 || r.facts["logfile.geometry"] != "1024-byte clusters, 1024-byte file records" {
		t.Fatalf("%d backdated, facts %v, notes %v", len(got), r.facts, r.notes)
	}
	e := got[0]
	mb, _ := e.Fields["moved_back"].([]string)
	nf, _ := e.Fields["no_fraction"].([]string)
	if e.Fields["new_"+field] != "2009-07-14T01:02:03Z" || len(mb) != 1 || mb[0] != field || len(nf) != 1 || nf[0] != field ||
		e.Fields["entry"] == nil || e.Path == "" || !strings.Contains(e.Message, "set earlier than they were ("+field+")") ||
		!strings.Contains(e.Fields["geometry_from"].(string), "worked out from") {
		t.Errorf("%+v", e)
	}
	// It is placed at the latest of the old and new times, not at the
	// forged one.
	if strings.HasPrefix(utc(e), "2009") {
		t.Errorf("placed at the forged time: %s", utc(e))
	}
}

// A change that covers part of a time (NTFS leaves out the bytes old and
// new share) does not give that time.
func TestLogFileTimePartial(t *testing.T) {
	hdr := make([]byte, 0x20)
	le := binary.LittleEndian
	le.PutUint16(hdr[0x10:], siRecordOffset)
	le.PutUint16(hdr[0x12:], 0x20) // from the modified time on
	ft := func(y int) []byte {
		b := make([]byte, 8)
		le.PutUint64(b, uint64(time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano()/100)+116444736000000000)
		return b
	}
	redo := append(ft(2020), ft(2021)[:5]...)
	undo := append(ft(2019), ft(2018)[:5]...)
	ch, partial := siTimeChanges(logRecord{redoOp: 7, undoOp: 7, hdr: hdr, redo: redo, undo: undo})
	if len(ch) != 1 || ch[0].field != 1 || ch[0].old.Year() != 2019 || ch[0].new.Year() != 2020 || !partial {
		t.Errorf("%+v %v", ch, partial)
	}
	// Another attribute, or the record's later fields, are not times.
	le.PutUint16(hdr[0x10:], 0x98)
	if ch, partial := siTimeChanges(logRecord{redoOp: 7, undoOp: 7, hdr: hdr, redo: redo, undo: undo}); len(ch) != 0 || partial {
		t.Errorf("other attribute: %+v", ch)
	}
	le.PutUint16(hdr[0x10:], siRecordOffset)
	le.PutUint16(hdr[0x12:], 0x4C)
	if ch, partial := siTimeChanges(logRecord{redoOp: 7, undoOp: 7, hdr: hdr, redo: redo, undo: undo}); len(ch) != 0 || partial {
		t.Errorf("security id and USN: %+v", ch)
	}
}

// A rename is the old name removed and the new one added for the same file
// record; a deletion is the name removed and the record freed. The sample's
// folders were created as "New folder" and renamed, and deleted.bin deleted;
// formatting it renamed the security file, record 9, from $Quota.
func TestLogFileRenamesAndDeletions(t *testing.T) {
	for _, standalone := range []bool{false, true} {
		path := sample(t, "test.ntfs.dd")
		if standalone {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			at := bytes.Index(b, []byte("RSTR"))
			path = filepath.Join(t.TempDir(), "saved-log")
			if err := os.WriteFile(path, b[at:at+2<<20], 0o600); err != nil {
				t.Fatal(err)
			}
		}
		r := run(t, path, nil)
		var got []string
		for _, e := range r.events {
			switch e.Type {
			case "$LogFile-renamed", "$LogFile-moved":
				got = append(got, e.Type[9:]+" "+e.Fields["old_path"].(string)+" > "+e.Path)
			case "$LogFile-deleted":
				got = append(got, "deleted "+e.Path)
				if e.MACB != "" || !strings.Contains(e.Message, "no clock") || e.Fields["freed_lsn"].(uint64) <= e.Fields["removed_lsn"].(uint64) {
					t.Errorf("%+v", e)
				}
			}
		}
		want := "renamed /$Quota > /$Secure|renamed /New folder > /Folder A|renamed /Folder A/New folder > /Folder A/Folder B|renamed /Folder A/Folder B/New Text Document.txt > /Folder A/Folder B/Hello world text document.txt|deleted /deleted.bin"
		if standalone {
			// No volume: the names alone, without their folders.
			want = "renamed $Quota > $Secure|renamed New folder > Folder A|renamed New folder > Folder B|renamed New Text Document.txt > Hello world text document.txt|deleted deleted.bin"
		}
		if strings.Join(got, "|") != want {
			t.Errorf("standalone %v:\n got %v\nwant %v", standalone, strings.Join(got, "|"), want)
		}
	}
}

// Once the log has wrapped, a record from the earlier pass whose next page
// was written again on a later pass is skipped, with a warning, rather than
// read with the later pass's bytes in it.
func TestLogFileWrappedContinuation(t *testing.T) {
	b, err := os.ReadFile(sample(t, "test.ntfs.dd"))
	if err != nil {
		t.Fatal(err)
	}
	at := bytes.Index(b, []byte("RSTR"))
	log := append([]byte(nil), b[at:at+2<<20]...)
	quiet := func(string, ...any) {}
	before, err := readLogRecords(bytes.NewReader(log), int64(len(log)), quiet)
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	// The sample's first record to run on into the next page, and that
	// page made to look as if a later pass wrote it.
	const spilled, endsOnNext = 1051070, 1051629
	moved := 0
	for p := 0; p+0x1000 <= len(log); p += 0x1000 {
		if string(log[p:p+4]) == "RCRD" && le.Uint64(log[p+0x20:]) == endsOnNext {
			le.PutUint64(log[p+0x08:], endsOnNext+1<<20)
			le.PutUint64(log[p+0x20:], endsOnNext+1<<20)
			moved++
		}
	}
	if moved == 0 {
		t.Fatal("no page to move to a later pass")
	}
	var warns []string
	after, err := readLogRecords(bytes.NewReader(log), int64(len(log)), func(f string, a ...any) { warns = append(warns, fmt.Sprintf(f, a...)) })
	if err != nil {
		t.Fatal(err)
	}
	has := func(recs []logRecord) bool {
		for _, r := range recs {
			if r.lsn == spilled {
				return true
			}
		}
		return false
	}
	if !has(before) || has(after) || len(after) != len(before)-1 || len(warns) != 1 || !strings.Contains(warns[0], "the log has wrapped") {
		t.Errorf("%d then %d records, warnings %v", len(before), len(after), warns)
	}
}
