package demo

import (
	"encoding/binary"
	"time"
)

// Change journal reasons used by the story.
const (
	usnDataExtend      = 0x00000002
	usnNamedDataExtend = 0x00000020
	usnFileCreate      = 0x00000100
	usnFileDelete      = 0x00000200
	usnRenameOld       = 0x00001000
	usnRenameNew       = 0x00002000
	usnBasicInfo       = 0x00008000
	usnStreamChange    = 0x00200000
	usnClose           = 0x80000000
)

// usnRecord builds one USN_RECORD_V2. Entries are the demo $MFT's, all at
// sequence 1, so the journal and the file table agree about which file is
// which.
func usnRecord(usn uint64, entry, parent uint32, t time.Time, reason uint32, name string) []byte {
	le := binary.LittleEndian
	n := wide(name)
	size := (60 + len(n) + 7) &^ 7
	b := make([]byte, size)
	le.PutUint32(b[0:], uint32(size))
	le.PutUint16(b[4:], 2)
	le.PutUint64(b[8:], uint64(entry)|1<<48)
	le.PutUint64(b[16:], uint64(parent)|1<<48)
	le.PutUint64(b[24:], usn)
	le.PutUint64(b[32:], filetime(t))
	le.PutUint32(b[40:], reason)
	le.PutUint32(b[52:], 0x20) // archive
	le.PutUint16(b[56:], uint16(len(n)))
	le.PutUint16(b[58:], 60)
	copy(b[60:], n)
	return b
}

// usnJournal writes WS-ICARUS's $UsnJrnl:$J for the files of the story, in
// true time like the $MFT: Chrome saving each download under a temporary
// name and renaming it when complete, the Zone.Identifier stream being
// added, Defender deleting mimi.zip as it quarantines it, and upd.exe being
// created at 10:51 and its times changed a second later, which is the
// backdating the $MFT shows. The start of a $J is sparse, read as zeros.
func usnJournal() []byte {
	const downloads, temp = 8, 12
	const procdump, upd, mimi = 9, 13, 14
	ms := func(hhmmss string, n int) time.Time { return icarus(hhmmss).Add(time.Duration(n) * time.Millisecond) }
	type rec struct {
		entry, parent uint32
		t             time.Time
		reason        uint32
		name          string
	}
	pdPart, mimiPart := "Unconfirmed 431232.crdownload", "Unconfirmed 1184512.crdownload"
	recs := []rec{
		{procdump, downloads, ms("08:44:50", 120), usnFileCreate, pdPart},
		{procdump, downloads, ms("08:44:50", 125), usnFileCreate | usnDataExtend, pdPart},
		{procdump, downloads, ms("08:44:58", 40), usnFileCreate | usnDataExtend | usnRenameOld, pdPart},
		{procdump, downloads, ms("08:44:58", 40), usnRenameNew, "procdump64.exe"},
		{procdump, downloads, ms("08:44:58", 60), usnRenameNew | usnStreamChange | usnNamedDataExtend, "procdump64.exe"},
		{procdump, downloads, ms("08:44:58", 61), usnRenameNew | usnStreamChange | usnNamedDataExtend | usnClose, "procdump64.exe"},

		{mimi, downloads, ms("08:46:50", 300), usnFileCreate, mimiPart},
		{mimi, downloads, ms("08:46:50", 305), usnFileCreate | usnDataExtend, mimiPart},
		{mimi, downloads, ms("08:47:04", 80), usnFileCreate | usnDataExtend | usnRenameOld, mimiPart},
		{mimi, downloads, ms("08:47:04", 80), usnRenameNew, "mimi.zip"},
		{mimi, downloads, ms("08:47:04", 95), usnRenameNew | usnStreamChange | usnNamedDataExtend | usnClose, "mimi.zip"},
		{mimi, downloads, ms("08:47:07", 260), usnFileDelete | usnClose, "mimi.zip"},

		{upd, temp, ms("10:51:08", 410), usnFileCreate, "upd.exe"},
		{upd, temp, ms("10:51:08", 415), usnFileCreate | usnDataExtend, "upd.exe"},
		{upd, temp, ms("10:51:08", 430), usnFileCreate | usnDataExtend | usnClose, "upd.exe"},
		{upd, temp, ms("10:51:09", 700), usnBasicInfo, "upd.exe"},
		{upd, temp, ms("10:51:09", 701), usnBasicInfo | usnClose, "upd.exe"},
	}
	const sparse = 4096
	out := make([]byte, sparse)
	for _, r := range recs {
		out = append(out, usnRecord(uint64(len(out)), r.entry, r.parent, r.t, r.reason, r.name)...)
	}
	return out
}
