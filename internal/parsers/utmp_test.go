package parsers

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/DanDreadless/atropos/internal/detect"
	"github.com/DanDreadless/atropos/internal/utmp"
)

// utmpRec builds one glibc struct utmp in the 384-byte (x86-64) or 400-byte
// (ARM64) layout.
func utmpRec(size, typ int, pid int32, line, id, user, host, when, addr string) []byte {
	b := make([]byte, size)
	le := binary.LittleEndian
	le.PutUint16(b, uint16(typ))
	le.PutUint32(b[4:], uint32(pid))
	copy(b[8:40], line)
	copy(b[40:44], id)
	copy(b[44:76], user)
	copy(b[76:332], host)
	if when != "" {
		t, err := time.Parse(time.RFC3339Nano, when)
		if err != nil {
			panic(err)
		}
		sec, usec := t.Unix(), int64(t.Nanosecond()/1000)
		if size == 384 {
			le.PutUint32(b[340:], uint32(sec))
			le.PutUint32(b[344:], uint32(usec))
		} else {
			le.PutUint64(b[344:], uint64(sec))
			le.PutUint64(b[352:], uint64(usec))
		}
	}
	if addr != "" {
		at := 348
		if size == 400 {
			at = 360
		}
		a := netip.MustParseAddr(addr)
		if a.Is4() {
			v := a.As4()
			copy(b[at:], v[:])
		} else {
			v := a.As16()
			copy(b[at:], v[:])
		}
	}
	return b
}

func wtmpSample(size int) []byte {
	var out []byte
	add := func(r []byte) { out = append(out, r...) }
	add(utmpRec(size, utmp.BootTime, 0, "~", "~~", "reboot", "6.12.47+rpt-rpi-2712", "2026-11-20T08:00:00.250000Z", ""))
	add(utmpRec(size, utmp.RunLevel, '5'|'N'<<8, "~", "~~", "runlevel", "6.12.47+rpt-rpi-2712", "2026-11-20T08:00:05Z", ""))
	add(utmpRec(size, utmp.LoginProcess, 700, "tty1", "1", "LOGIN", "", "2026-11-20T08:00:06Z", ""))
	add(utmpRec(size, utmp.UserProcess, 1234, "pts/0", "ts/0", "dan", "203.0.113.7", "2026-11-20T09:15:00.123456Z", "203.0.113.7"))
	add(utmpRec(size, utmp.UserProcess, 1300, "pts/1", "ts/1", "eve", "jump.example.org", "2026-11-20T09:20:00Z", "2001:db8::5"))
	add(utmpRec(size, utmp.DeadProcess, 1234, "pts/0", "ts/0", "", "", "2026-11-20T10:45:00.123456Z", ""))
	add(utmpRec(size, utmp.OldTime, 0, "|", "", "", "", "2026-11-20T11:00:00Z", ""))
	add(utmpRec(size, utmp.NewTime, 0, "{", "", "", "", "2026-11-20T13:00:00Z", ""))
	add(utmpRec(size, utmp.RunLevel, '0', "~", "~~", "shutdown", "6.12.47+rpt-rpi-2712", "2026-11-20T13:30:00Z", ""))
	add(make([]byte, size)) // an empty slot
	return out
}

func TestLinuxLoginRecords(t *testing.T) {
	for _, size := range []int{384, 400} {
		data := wtmpSample(size)
		if k := kindOf(data); k != detect.LinuxLogins {
			t.Fatalf("%d: identified as %q", size, k)
		}
		r := run(t, write(t, "renamed.bin", data), nil)
		if r.err != nil || len(r.warns) > 0 {
			t.Fatalf("%d: err %v warns %v", size, r.err, r.warns)
		}
		if r.facts["linux_logins.layout"] != fmt.Sprint(size) || r.facts["linux_logins.role"] != "wtmp or utmp" {
			t.Errorf("%d: facts %v", size, r.facts)
		}
		var got []string
		for _, e := range r.events {
			if e.Source != "wtmp" || e.Category == "" || e.MACB != "" || e.Ref == "" {
				t.Errorf("%d: %+v", size, e)
			}
			got = append(got, utc(e)+" "+e.Type+" | "+e.Message)
		}
		want := []string{
			"2026-11-20T08:00:00.25Z system-boot | System booted (kernel 6.12.47+rpt-rpi-2712)",
			"2026-11-20T08:00:05Z run-level-change | Run level changed to 5 from N",
			"2026-11-20T09:15:00.123456Z logon | Logon: dan on pts/0 from 203.0.113.7",
			"2026-11-20T09:20:00Z logon | Logon: eve on pts/1 from jump.example.org (2001:db8::5)",
			"2026-11-20T10:45:00.123456Z logoff | Logoff: dan on pts/0, after 1h30m0s",
			"2026-11-20T11:00:00Z clock-changed (old time) | System clock about to be changed; this was the time before",
			"2026-11-20T13:00:00Z clock-changed (new time) | System clock changed from 2026-11-20T11:00:00Z; shift +2h0m0s",
			"2026-11-20T13:30:00Z system-shutdown | System shut down",
		}
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("%d: events\n%s\nwant\n%s", size, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		dan, off := r.events[2], r.events[4]
		if dan.User != "dan" || dan.Category != CatAccount || dan.Fields["remote_address"] != "203.0.113.7" || dan.Fields["terminal"] != "pts/0" {
			t.Errorf("%d: logon %+v", size, dan)
		}
		if off.User != "dan" || off.Fields["session_seconds"] != int64(5400) || !strings.Contains(fmt.Sprint(off.Fields["user_from"]), "still open") {
			t.Errorf("%d: logoff %+v", size, off)
		}
		// The login prompt is not on the timeline; the empty slot at the end
		// of this append-only file is noted as zeros a stop can leave.
		if len(r.notes) != 2 || !strings.Contains(r.notes[0], "1 records are not on the timeline") || !strings.Contains(r.notes[1], "ends with 1 records of zeros") {
			t.Errorf("%d: notes %v", size, r.notes)
		}
		// A log copied while being written ends mid-record.
		r = run(t, write(t, "cut.bin", append(data, data[:100]...)), nil)
		if r.err != nil || len(r.events) != 8 || len(r.notes) != 3 || !strings.Contains(r.notes[0], "100 bytes of an incomplete record") {
			t.Errorf("%d: cut: err %v, %d events, notes %v", size, r.err, len(r.events), r.notes)
		}
	}
}

func TestLinuxFailedLogons(t *testing.T) {
	// sshd and login write a failed attempt to btmp as a login-prompt record
	// naming the user.
	var data []byte
	data = append(data, utmpRec(384, utmp.LoginProcess, 4100, "ssh:notty", "", "root", "198.51.100.9", "2026-11-21T02:00:01Z", "198.51.100.9")...)
	data = append(data, utmpRec(384, utmp.LoginProcess, 4101, "ssh:notty", "", "admin", "198.51.100.9", "2026-11-21T02:00:03Z", "198.51.100.9")...)
	r := run(t, write(t, "x", data), nil)
	if r.err != nil || r.facts["linux_logins.role"] != "btmp" || len(r.events) != 2 {
		t.Fatalf("err %v facts %v, %d events", r.err, r.facts, len(r.events))
	}
	e := r.events[1]
	if e.Source != "btmp" || e.Type != "logon-failed" || e.User != "admin" || e.Message != "Failed logon: admin on ssh:notty from 198.51.100.9" {
		t.Errorf("%+v", e)
	}
	// Logons alone could be wtmp or btmp: said so, never guessed.
	data = utmpRec(384, utmp.UserProcess, 4100, "pts/3", "ts/3", "dan", "203.0.113.7", "2026-11-21T02:00:01Z", "203.0.113.7")
	r = run(t, write(t, "y", data), nil)
	if r.err != nil || r.facts["linux_logins.role"] != "undetermined" || len(r.events) != 1 || r.events[0].Type != "logon (or failed logon)" {
		t.Errorf("err %v facts %v events %+v", r.err, r.facts, r.events)
	}
}

func TestLinuxLoginRecordsNotOverIdentified(t *testing.T) {
	logon := utmpRec(384, utmp.UserProcess, 1, "pts/0", "ts/0", "dan", "", "2026-11-21T02:00:01Z", "")
	bad := append([]byte(nil), logon...)
	bad[45] = 0x01 // a control character within the user name
	future := utmpRec(384, utmp.UserProcess, 1, "pts/0", "ts/0", "dan", "", "2026-11-21T02:00:01Z", "")
	binary.LittleEndian.PutUint32(future[340:], 0) // no time
	for name, data := range map[string][]byte{
		"empty slots only": make([]byte, 384*4),
		"text":             []byte(strings.Repeat("Nov 20 09:15:00 host sshd[1234]: Accepted publickey for dan\n", 40)),
		"control char":     bad,
		"no time":          future,
		"too short":        logon[:383],
		"type 10":          append([]byte{10, 0}, logon[2:]...),
	} {
		if k := kindOf(data); k == detect.LinuxLogins {
			t.Errorf("%s: wrongly identified as login records", name)
		}
	}
	// Each layout is told apart from the other.
	for _, size := range []int{384, 400} {
		r := run(t, write(t, "z", wtmpSample(size)[:size*5]), nil)
		if r.facts["linux_logins.layout"] != fmt.Sprint(size) {
			t.Errorf("%d read as %v", size, r.facts["linux_logins.layout"])
		}
	}
}

func TestLinuxLoginRecordsDamaged(t *testing.T) {
	data := wtmpSample(400)
	for n := 0; n <= len(data); n += 37 {
		_ = run(t, write(t, "t", data[:n]), nil)
	}
	for i := 0; i < len(data); i += 13 {
		d := append([]byte(nil), data...)
		d[i] ^= 0xA5
		r := run(t, write(t, "c", d), nil)
		if r.err == nil && r.facts["linux_logins.layout"] != "" && len(r.events) == 0 && len(r.warns) == 0 {
			t.Errorf("flip at %d: nothing read and nothing said", i)
		}
	}
}

// A real wtmp from a Raspberry Pi 5 (the owner's; testdata is not committed) (Debian 13, ARM64), compared with what
// utmpdump and last report for it: 188 records, 121 USER_PROCESS, 48
// LOGIN_PROCESS (all "LOGIN" prompts) and 19 DEAD_PROCESS.
func TestLinuxLoginRecordsRealARM64(t *testing.T) {
	r := run(t, sample(t, "linux", "wtmp-arm64"), nil)
	if r.err != nil || len(r.warns) > 0 || r.facts["linux_logins.layout"] != "400" {
		t.Fatalf("err %v warns %v facts %v", r.err, r.warns, r.facts)
	}
	n := map[string]int{}
	for _, e := range r.events {
		n[e.Type]++
	}
	if n["logon"] != 121 || n["logoff"] != 19 || len(r.events) != 140 {
		t.Errorf("events by type %v", n)
	}
	// The same records written by glibc on x86-64 (utmpdump on ARM64, then
	// utmpdump -r on AMD64) give the same events.
	x := run(t, sample(t, "linux", "wtmp-amd64"), nil)
	if x.err != nil || x.facts["linux_logins.layout"] != "384" || len(x.events) != len(r.events) {
		t.Fatalf("x86-64: err %v facts %v, %d events", x.err, x.facts, len(x.events))
	}
	for i := range r.events {
		a, b := r.events[i], x.events[i]
		a.Ref, b.Ref = "", ""
		if fmt.Sprint(a) != fmt.Sprint(b) {
			t.Fatalf("event %d differs: %v / %v", i, a, b)
		}
	}
}

const wtmpdbSchema = `CREATE TABLE wtmp(ID INTEGER PRIMARY KEY, Type INTEGER, User TEXT NOT NULL, Login INTEGER, Logout INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT) STRICT`

func TestWtmpDB(t *testing.T) {
	p := makeDB(t, "renamed.bin", wtmpdbSchema,
		`INSERT INTO wtmp VALUES (1, 1, 'reboot', 1763625600250000, 1763660000000000, '~', '6.12.47+rpt-rpi-2712', NULL)`,
		`INSERT INTO wtmp VALUES (2, 3, 'dan', 1763630100123456, 1763635500123456, 'pts/0', '203.0.113.7', 'sshd')`,
		`INSERT INTO wtmp VALUES (3, 3, 'eve', 1763630400000000, NULL, 'pts/1', 'jump.example.org', 'sshd')`,
		`INSERT INTO wtmp VALUES (4, 1, 'soft-reboot', 1763661000000000, NULL, '~', '6.12.47+rpt-rpi-2712', NULL)`,
		`INSERT INTO wtmp VALUES (5, 9, 'x', 1763661000000000, NULL, NULL, NULL, NULL)`,
		`INSERT INTO wtmp VALUES (6, 3, 'y', NULL, NULL, NULL, NULL, NULL)`)
	r := run(t, p, nil)
	if r.err != nil || len(r.warns) > 0 {
		t.Fatalf("err %v warns %v", r.err, r.warns)
	}
	var got []string
	for _, e := range r.events {
		if e.Source != "wtmpdb" || e.Category == "" || e.Ref == "" {
			t.Errorf("%+v", e)
		}
		got = append(got, utc(e)+" "+e.Type+" | "+e.Message)
	}
	want := []string{
		"2025-11-20T08:00:00.25Z system-boot | System booted (kernel 6.12.47+rpt-rpi-2712)",
		"2025-11-20T17:33:20Z system-shutdown | System shut down, after 9h33m20s up",
		"2025-11-20T09:15:00.123456Z logon | Logon: dan on pts/0 from 203.0.113.7 (sshd)",
		"2025-11-20T10:45:00.123456Z logoff | Logoff: dan on pts/0, after 1h30m0s",
		"2025-11-20T09:20:00Z logon | Logon: eve on pts/1 from jump.example.org (sshd)",
		"2025-11-20T17:50:00Z system-boot | System soft-rebooted (userspace restarted, kernel kept) (kernel 6.12.47+rpt-rpi-2712)",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("events\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(r.events) == 6 {
		if r.events[2].Fields["remote_address"] != "203.0.113.7" || r.events[4].Fields["logout"] == nil || r.events[5].Fields["shutdown"] == nil {
			t.Errorf("fields %+v / %+v / %+v", r.events[2].Fields, r.events[4].Fields, r.events[5].Fields)
		}
	}
	if !strings.Contains(strings.Join(r.notes, "|"), "1 wtmpdb rows of a type not known") || !strings.Contains(strings.Join(r.notes, "|"), "1 wtmpdb rows have no login time") {
		t.Errorf("notes %v", r.notes)
	}
	// A table called wtmp without wtmpdb's columns is not read as one.
	p = makeDB(t, "other.db", `CREATE TABLE wtmp(a, b)`, `INSERT INTO wtmp VALUES (1, 2)`)
	if r := run(t, p, nil); len(r.events) != 0 {
		t.Errorf("an unrelated wtmp table gave %d events", len(r.events))
	}
}

// The real wtmpdb of the same Raspberry Pi: 99 sshd sessions, one with no
// logout, as wtmpdb last 0.73.0 lists them.
func TestWtmpDBReal(t *testing.T) {
	r := run(t, sample(t, "linux", "wtmpdb-arm64.db"), nil)
	if r.err != nil || len(r.warns) > 0 {
		t.Fatalf("err %v warns %v", r.err, r.warns)
	}
	n := map[string]int{}
	for _, e := range r.events {
		n[e.Type]++
	}
	if n["logon"] != 99 || n["logoff"] != 98 || len(r.events) != 197 {
		t.Errorf("events by type %v", n)
	}
}

// lastlogFile builds a lastlog with a record for each user id given.
func lastlogFile(size int, uids int, recs map[int][3]string) []byte {
	b := make([]byte, size*uids)
	for uid, r := range recs {
		t, err := time.Parse(time.RFC3339, r[0])
		if err != nil {
			panic(err)
		}
		at := b[uid*size:]
		text := at[4:]
		if size == 296 {
			binary.LittleEndian.PutUint64(at, uint64(t.Unix()))
			text = at[8:]
		} else {
			binary.LittleEndian.PutUint32(at, uint32(t.Unix()))
		}
		copy(text[:32], r[1])
		copy(text[32:288], r[2])
	}
	return b
}

func TestLastlog(t *testing.T) {
	for _, size := range []int{292, 296} {
		data := lastlogFile(size, 1002, map[int][3]string{
			0:    {"2026-11-20T08:00:00Z", "tty1", ""},
			1001: {"2026-11-20T09:15:00Z", "pts/0", "203.0.113.7"},
		})
		if k := kindOf(data); k != detect.LinuxLastlog {
			t.Fatalf("%d: identified as %q", size, k)
		}
		r := run(t, write(t, "renamed.bin", data), nil)
		if r.err != nil || len(r.warns) > 0 || r.facts["linux_lastlog.layout"] != fmt.Sprint(size) || len(r.events) != 2 {
			t.Fatalf("%d: err %v warns %v facts %v, %d events", size, r.err, r.warns, r.facts, len(r.events))
		}
		e := r.events[1]
		if utc(e) != "2026-11-20T09:15:00Z" || e.Source != "lastlog" || e.Type != "last-logon" || e.Category != CatAccount ||
			e.Fields["uid"] != int64(1001) || e.Fields["remote_address"] != "203.0.113.7" || e.Message != "Last logon of user id 1001 on pts/0 from 203.0.113.7" {
			t.Errorf("%d: %+v", size, e)
		}
	}
	good := lastlogFile(292, 3, map[int][3]string{0: {"2026-11-20T08:00:00Z", "tty1", ""}})
	bad := append([]byte(nil), good...)
	bad[5] = 0x02 // a control character within the terminal
	for name, data := range map[string][]byte{
		"zeros":        make([]byte, 292*50),
		"bad terminal": bad,
		"not whole":    good[:len(good)-1],
		"no time":      lastlogFile(292, 3, map[int][3]string{0: {"1970-01-01T00:00:00Z", "tty1", "x"}}),
	} {
		if k := kindOf(data); k == detect.LinuxLastlog {
			t.Errorf("%s: wrongly identified as lastlog", name)
		}
	}
}

// Real files: the Raspberry Pi's lastlog (ARM64, 1,001 records, one logon,
// user id 1000), and one written on x86-64 by the shadow suite's lastlog -S
// for root and user id 1001; and the Pi's file imported by lastlog2 -i.
func TestLastlogReal(t *testing.T) {
	r := run(t, sample(t, "linux", "lastlog-arm64"), nil)
	if r.err != nil || len(r.warns) > 0 || r.facts["linux_lastlog.layout"] != "296" || len(r.events) != 1 ||
		r.events[0].Fields["uid"] != int64(1000) || utc(r.events[0]) != "2026-12-03T14:35:56Z" || r.events[0].Fields["terminal"] != "pts/1" {
		t.Errorf("arm64: err %v warns %v facts %v events %+v", r.err, r.warns, r.facts, r.events)
	}
	x := run(t, sample(t, "linux", "lastlog-amd64"), nil)
	if x.err != nil || x.facts["linux_lastlog.layout"] != "292" || len(x.events) != 2 || x.events[1].Fields["uid"] != int64(1001) ||
		x.events[1].Message != "Last logon of user id 1001 on lastlog from localhost" {
		t.Errorf("amd64: err %v facts %v events %+v", x.err, x.facts, x.events)
	}
	d := run(t, sample(t, "linux", "lastlog2-arm64.db"), nil)
	if d.err != nil || len(d.events) != 1 || d.events[0].Source != "lastlog2" || d.events[0].User != "user1000" ||
		utc(d.events[0]) != utc(r.events[0]) || d.events[0].Fields["remote_host"] != r.events[0].Fields["remote_host"] {
		t.Errorf("lastlog2: err %v events %+v", d.err, d.events)
	}
}

func TestLastlog2(t *testing.T) {
	p := makeDB(t, "x.db", `CREATE TABLE Lastlog2(Name TEXT PRIMARY KEY, Time INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT)`,
		`INSERT INTO Lastlog2 VALUES ('dan', 1763630100, 'pts/0', '203.0.113.7', 'sshd')`,
		`INSERT INTO Lastlog2 VALUES ('never', 0, NULL, NULL, NULL)`)
	r := run(t, p, nil)
	if r.err != nil || len(r.events) != 1 {
		t.Fatalf("err %v, %d events", r.err, len(r.events))
	}
	e := r.events[0]
	if utc(e) != "2025-11-20T09:15:00Z" || e.User != "dan" || e.Message != "Last logon of dan on pts/0 from 203.0.113.7 (sshd)" || len(r.notes) != 1 {
		t.Errorf("%+v notes %v", e, r.notes)
	}
}

const passwdSample = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
sshd:x:100:65534::/run/sshd:/usr/sbin/nologin
# a comment
dan:x:1000:1000:Dan,,,:/home/dan:/bin/bash
`

func TestPasswdAndGroup(t *testing.T) {
	r := run(t, write(t, "renamed.txt", []byte(passwdSample)), nil)
	if r.err != nil || len(r.events) != 0 || len(r.warns) != 0 || !strings.Contains(r.text, "dan:x:1000") {
		t.Fatalf("passwd: err %v, %d events, warns %v", r.err, len(r.events), r.warns)
	}
	if r.facts["linux.account"] != `dan: uid 1000, gid 1000, home /home/dan, shell /bin/bash, comment "Dan,,,"` {
		t.Errorf("passwd facts %v", r.facts)
	}
	r = run(t, write(t, "g", []byte("root:x:0:\nsudo:x:27:dan,eve\n")), nil)
	if r.err != nil || r.facts["linux.group"] != "sudo (gid 27): dan,eve" {
		t.Errorf("group: err %v facts %v", r.err, r.facts)
	}
	// A bad line past the first 2 KB is reported, not read.
	long := passwdSample + strings.Repeat("user:x:2000:2000::/home/user:/bin/sh\n", 60) + "broken line\n"
	if r = run(t, write(t, "p", []byte(long)), nil); len(r.warns) != 1 {
		t.Errorf("warns %v", r.warns)
	}
	// Never shadow (its second field is the hash), and not other colon text.
	for name, s := range map[string]string{
		"shadow":  "root:$y$j9T$abc$def:20000:0:99999:7:::\ndan:!:20000:0:99999:7:::\n",
		"hash":    "root:$6$salt$hash:0:0:root:/root:/bin/bash\ndan:x:1000:1000::/home/dan:/bin/bash\n",
		"times":   "12:30:00 started\n12:31:00 done\n",
		"one":     "root:x:0:0:root:/root:/bin/bash\n",
		"ini-ish": "a:b:c:d\ne:f:g:h\n",
	} {
		if r := run(t, write(t, name, []byte(s)), nil); r.facts["linux.account"] != "" || r.facts["linux.group"] != "" {
			t.Errorf("%s read as accounts: %v", name, r.facts)
		}
	}
}
