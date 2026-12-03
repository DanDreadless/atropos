package utmp

import (
	"encoding/binary"
	"io"
	"time"
)

// lastlog (/var/log/lastlog) keeps one struct lastlog per user id, at the
// offset uid × record size: the time, terminal and remote host of that
// user's most recent logon. A user who never logged on is a record of zeros,
// usually a hole in a sparse file. As with utmp, x86-64 and 32-bit glibc keep
// the time in 32 bits (292-byte records) and ARM64 in 64 bits (296 bytes).

// LastlogLayout is one of the two record layouts.
type LastlogLayout struct {
	Size int
	Name string
	wide bool
}

var (
	Lastlog292     = LastlogLayout{Size: 292, Name: "292-byte records (x86-64 or 32-bit Linux)"}
	Lastlog296     = LastlogLayout{Size: 296, Name: "296-byte records (ARM64 or another 64-bit Linux)", wide: true}
	lastlogLayouts = []LastlogLayout{Lastlog292, Lastlog296}
)

// LastRecord is one user's last logon.
type LastRecord struct {
	UID      int64
	Sec      int64
	Line     string
	Host     string
	Off      int64
	Problems string
}

// Time is the logon's time in UTC, and whether it is plausible.
func (r LastRecord) Time() (time.Time, bool) {
	t := time.Unix(r.Sec, 0).UTC()
	return t, r.Sec > 0 && t.Year() >= 1980 && t.Year() <= 2100
}

// DecodeLast reads the record for uid from b (l.Size bytes). empty means the
// user never logged on.
func DecodeLast(b []byte, l LastlogLayout, uid int64) (r LastRecord, empty bool) {
	if allZero(b[:l.Size]) {
		return LastRecord{}, true
	}
	r = LastRecord{UID: uid, Off: uid * int64(l.Size)}
	text := b[4:]
	if l.wide {
		r.Sec = int64(binary.LittleEndian.Uint64(b))
		text = b[8:]
	} else {
		r.Sec = int64(int32(binary.LittleEndian.Uint32(b)))
	}
	var ok1, ok2 bool
	r.Line, ok1 = cString(text[:32])
	r.Host, ok2 = cString(text[32:288])
	switch {
	case !ok1 || !ok2:
		r.Problems = "terminal or host is not text"
	default:
		if _, ok := r.Time(); !ok {
			r.Problems = "implausible time"
		}
	}
	return r, false
}

// lastlogProbe is how much of a file detection reads: the records of the
// first 14,000 or so user ids, which covers root and local accounts.
const lastlogProbe = 4 << 20

// DetectLastlog decides whether a file is lastlog. Its length must be a
// whole number of records; every record in the first 4 MB must be zeros or
// a valid logon; and at least one must be a logon.
func DetectLastlog(r io.ReaderAt, size int64) (LastlogLayout, bool) {
	var fits []LastlogLayout
	for _, l := range lastlogLayouts {
		if size < int64(l.Size) || size%int64(l.Size) != 0 {
			continue
		}
		n := min(size, lastlogProbe) / int64(l.Size) * int64(l.Size)
		buf := make([]byte, n)
		if k, _ := r.ReadAt(buf, 0); int64(k) != n {
			continue
		}
		logons, ok := 0, true
		for i := int64(0); i < n/int64(l.Size) && ok; i++ {
			rec, empty := DecodeLast(buf[i*int64(l.Size):], l, i)
			switch {
			case empty:
			case rec.Problems != "":
				ok = false
			default:
				logons++
			}
		}
		if ok && logons > 0 {
			fits = append(fits, l)
		}
	}
	if len(fits) != 1 {
		return LastlogLayout{}, false // none, or (in theory) both: not guessed
	}
	return fits[0], true
}

// LastlogHeadPossible is a cheap first test on a file's first bytes, so
// that detection reads further only when the start could be lastlog.
func LastlogHeadPossible(head []byte, size int64) bool {
	for _, l := range lastlogLayouts {
		if size < int64(l.Size) || size%int64(l.Size) != 0 {
			continue
		}
		good := true
		for i := 0; (i+1)*l.Size <= len(head) && good; i++ {
			if rec, empty := DecodeLast(head[i*l.Size:], l, int64(i)); !empty && rec.Problems != "" {
				good = false
			}
		}
		if good {
			return true
		}
	}
	return false
}
