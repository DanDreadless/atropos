// Package utmp reads the login records Linux keeps in utmp (who is logged on
// now), wtmp (every logon, logoff, boot and shutdown) and btmp (failed
// logons). All three hold the same glibc struct utmp, one after another, with
// no header and no magic number, so a file is recognised by its records'
// structure.
//
// The struct has two layouts. On x86-64 and on 32-bit systems glibc keeps the
// session and time fields 32 bits wide (__WORDSIZE_TIME64_COMPAT32), giving
// 384-byte records. On other 64-bit systems (ARM64, as on a Raspberry Pi or
// an ARM cloud server; POWER, RISC-V) they are 64 bits, which with alignment
// gives 400 bytes. Tools built for one layout misread the other entirely, so
// the layout is decided from the content, never assumed.
//
// Both layouts are little-endian here; big-endian systems (s390x, old POWER)
// are not read.
package utmp

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"time"
)

// Record types (ut_type).
const (
	Empty        = 0
	RunLevel     = 1
	BootTime     = 2
	NewTime      = 3
	OldTime      = 4
	InitProcess  = 5
	LoginProcess = 6
	UserProcess  = 7
	DeadProcess  = 8
	Accounting   = 9
)

// Layout is where the fields that differ in width sit.
type Layout struct {
	Size    int    // bytes per record
	Name    string // for notes and facts
	session int    // ut_session
	sec     int    // ut_tv.tv_sec
	usec    int    // ut_tv.tv_usec
	wide    bool   // session and time fields are 64 bits
	addr    int    // ut_addr_v6
}

var (
	// Layout384 is x86-64 and 32-bit glibc.
	Layout384 = Layout{Size: 384, Name: "384-byte records (x86-64 or 32-bit Linux)", session: 336, sec: 340, usec: 344, addr: 348}
	// Layout400 is ARM64 and other 64-bit glibc without the 32-bit compatibility layout.
	Layout400 = Layout{Size: 400, Name: "400-byte records (ARM64 or another 64-bit Linux)", session: 336, sec: 344, usec: 352, wide: true, addr: 360}
	layouts   = []Layout{Layout384, Layout400}
)

// Record is one decoded struct utmp.
type Record struct {
	Type     int
	PID      int32
	Line     string // terminal: tty1, pts/0, "~" for boot and run-level records
	ID       string // inittab id or terminal suffix
	User     string
	Host     string // remote host name or address; the kernel release on a boot record
	Term     int16  // exit status of a dead process
	Exit     int16
	Session  int64
	Sec      int64
	Usec     int64
	Addr     netip.Addr // remote address, if one was recorded
	Off      int64      // where the record starts in the file
	Problems string     // why the record is not trusted, if it is not
}

// Time is the record's time in UTC, and whether it is plausible.
func (r Record) Time() (time.Time, bool) {
	if r.Sec <= 0 || r.Usec < 0 || r.Usec >= 1e6 {
		return time.Time{}, false
	}
	t := time.Unix(r.Sec, r.Usec*1000).UTC()
	return t, t.Year() >= 1980 && t.Year() <= 2100
}

// Decode reads one record of layout l from b (at least l.Size bytes).
func Decode(b []byte, l Layout, off int64) Record {
	le := binary.LittleEndian
	r := Record{
		Type: int(int16(le.Uint16(b[0:]))), PID: int32(le.Uint32(b[4:])),
		Term: int16(le.Uint16(b[332:])), Exit: int16(le.Uint16(b[334:])), Off: off,
	}
	var bad []string
	field := func(name string, p []byte) string {
		s, ok := cString(p)
		if !ok {
			bad = append(bad, name+" is not text")
		}
		return s
	}
	r.Line = field("terminal", b[8:40])
	r.ID = field("id", b[40:44])
	r.User = field("user", b[44:76])
	r.Host = field("host", b[76:332])
	if l.wide {
		r.Session = int64(le.Uint64(b[l.session:]))
		r.Sec = int64(le.Uint64(b[l.sec:]))
		r.Usec = int64(le.Uint64(b[l.usec:]))
	} else {
		r.Session = int64(int32(le.Uint32(b[l.session:])))
		r.Sec = int64(int32(le.Uint32(b[l.sec:])))
		r.Usec = int64(int32(le.Uint32(b[l.usec:])))
	}
	a := b[l.addr : l.addr+16]
	switch {
	case allZero(a):
	case allZero(a[4:]):
		r.Addr = netip.AddrFrom4([4]byte(a[:4])) // IPv4 is stored in the first word
	default:
		r.Addr = netip.AddrFrom16([16]byte(a)).Unmap()
	}
	if r.Type < Empty || r.Type > Accounting {
		bad = append(bad, "unknown record type")
	}
	if r.PID < 0 {
		bad = append(bad, "negative process id")
	}
	if r.Type != Empty {
		if _, ok := r.Time(); !ok {
			bad = append(bad, "implausible time")
		}
	}
	if len(bad) > 0 {
		r.Problems = strings.Join(bad, ", ")
	}
	return r
}

// Detect decides whether a file is a run of utmp records, from its first
// bytes (head) and length. It needs every whole record in head to decode
// cleanly and at least one to be a real, dated entry. A file whose length is
// not a whole number of records is still accepted (a log cut off mid-write
// keeps its partial last record); where both layouts fit, the one that
// divides the length wins.
func Detect(head []byte, size int64) (Layout, bool) {
	var fits []Layout
	for _, l := range layouts {
		if size < int64(l.Size) || len(head) < l.Size {
			continue
		}
		n := len(head) / l.Size
		if int64(n*l.Size) > size {
			n = int(size) / l.Size
		}
		dated := 0
		ok := true
		for i := 0; i < n && ok; i++ {
			r := Decode(head[i*l.Size:], l, int64(i*l.Size))
			if r.Problems != "" {
				ok = false
			} else if r.Type != Empty {
				dated++
			}
		}
		if ok && dated > 0 {
			fits = append(fits, l)
		}
	}
	switch len(fits) {
	case 0:
		return Layout{}, false
	case 1:
		return fits[0], true
	}
	for _, l := range fits {
		if size%int64(l.Size) == 0 {
			return l, true
		}
	}
	return fits[0], true
}

// cString is the text before the first NUL, and whether it is printable.
// Padding after the NUL is not looked at: some writers leave old bytes there.
func cString(p []byte) (string, bool) {
	n := 0
	for n < len(p) && p[n] != 0 {
		if p[n] < 0x20 || p[n] == 0x7f {
			return "", false
		}
		n++
	}
	return string(p[:n]), true
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
