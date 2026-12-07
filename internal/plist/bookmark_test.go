package plist_test

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/plist"
	"github.com/DanDreadless/atropos/internal/plist/plisttest"
)

func TestBookmark(t *testing.T) {
	b := plisttest.SampleBookmark()
	if !plist.IsBookmark(b) {
		t.Fatal("not recognised")
	}
	bm, err := plist.ParseBookmark(b)
	if err != nil || len(bm.Problems) != 0 {
		t.Fatalf("%v %v", err, bm.Problems)
	}
	if bm.Path != "/Users/dan/Downloads/tool.zip" || bm.VolumeName != "Macintosh HD" || bm.UserName != "dan" || !bm.HasUID || bm.UID != 501 ||
		!bm.HasRoot || !bm.VolumeIsRoot || bm.VolumePath != "/" || len(bm.IDs) != 2 || bm.IDs[1] != 42 ||
		bm.VolumeUUID != "0A81F3B1-51D9-3335-B3E3-169C3640360D" {
		t.Errorf("%+v", bm)
	}
	if bm.TargetCreated == nil || bm.TargetCreated.Time.Format("2006-01-02T15:04:05.000000Z") != "2023-05-06T07:08:09.123456Z" ||
		bm.VolumeCreated == nil || bm.VolumeCreated.Time.Year() != 2020 {
		t.Errorf("dates %v %v", bm.TargetCreated, bm.VolumeCreated)
	}

	// Hostile: an array holding itself stops at the depth limit; a table
	// of contents pointing at itself is read once; offsets and lengths past
	// the end are refused; a wrong size is not taken for a bookmark.
	self := plisttest.Bookmark([]plisttest.BookmarkItem{{Type: 0x0601, Array: []int{0}}, plisttest.BookmarkString("ok")}, []uint32{0x1004, 0xF017})
	bm, err = plist.ParseBookmark(self)
	if err != nil || len(bm.Problems) != 1 || !strings.Contains(bm.Problems[0], "nested") || bm.DisplayName != "ok" {
		t.Errorf("self: %v %+v", err, bm)
	}
	loop := append([]byte(nil), b...)
	toc := binary.LittleEndian.Uint32(loop[48:])
	binary.LittleEndian.PutUint32(loop[48+toc+12:], toc) // next table: itself
	if bm, err = plist.ParseBookmark(loop); err != nil || bm.Path != "/Users/dan/Downloads/tool.zip" || len(bm.Problems) != 1 {
		t.Errorf("loop: %v %+v", err, bm)
	}
	past := append([]byte(nil), b...)
	binary.LittleEndian.PutUint32(past[48+toc+20+4:], 1<<30) // first entry's item offset
	if bm, err = plist.ParseBookmark(past); err != nil || len(bm.Problems) != 1 || !strings.Contains(bm.Problems[0], "past the end") {
		t.Errorf("past: %v %+v", err, bm)
	}
	if plist.IsBookmark(b[:len(b)-1]) || plist.IsBookmark([]byte("book and more text than twenty bytes")) {
		t.Error("cut or text taken for a bookmark")
	}
	// Every truncation and every byte changed: no panic, no hang.
	for i := range b {
		c := append([]byte(nil), b...)
		c[i] ^= 0xFF
		plist.ParseBookmark(c)
		plist.ParseBookmark(b[:i])
	}
}
