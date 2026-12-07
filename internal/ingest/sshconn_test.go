package ingest

import (
	"database/sql"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DanDreadless/atropos/internal/analysis"
	"github.com/DanDreadless/atropos/internal/store"
)

// wtmpLogon is one 384-byte (x86-64) wtmp record of a logon.
func wtmpLogon(typ int, line, user, host, addr string, at time.Time) []byte {
	b := make([]byte, 384)
	binary.LittleEndian.PutUint16(b, uint16(typ))
	binary.LittleEndian.PutUint32(b[4:], 4242)
	copy(b[8:], line)
	copy(b[44:], user)
	copy(b[76:], host)
	binary.LittleEndian.PutUint32(b[340:], uint32(at.Unix()))
	if addr != "" {
		a := netip.MustParseAddr(addr).As4()
		copy(b[348:], a[:])
	}
	return b
}

// A Linux host's wtmp records logons from a Windows host of the case (known
// by the address its SYSTEM hive gives), from a computer named only by DNS,
// and from places that are not other computers: the host itself, an X
// display, a terminal multiplexer. Only the first two are connections, and
// a logoff is never one.
func TestSSHLogonsAreConnections(t *testing.T) {
	dir := t.TempDir()
	at := func(hm string) time.Time {
		t, _ := time.Parse("2006-01-02 15:04", "2026-11-02 "+hm)
		return t
	}
	var wtmp []byte
	for _, r := range [][]byte{
		wtmpLogon(7, "pts/0", "dan", "10.1.2.30", "10.1.2.30", at("09:00")),
		wtmpLogon(8, "pts/0", "", "", "", at("09:40")),
		wtmpLogon(7, "pts/1", "root", "jump.example.org", "", at("10:00")),
		wtmpLogon(7, "pts/2", "dan", "127.0.0.1", "127.0.0.1", at("10:05")),
		wtmpLogon(7, "tty7", "dan", ":0", "", at("10:06")),
		wtmpLogon(7, "pts/3", "dan", "tmux(1234).%0", "", at("10:07")),
	} {
		wtmp = append(wtmp, r...)
	}
	// A second Linux host keeps wtmpdb (SQLite) instead.
	dbPath := filepath.Join(t.TempDir(), "wtmp.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE wtmp(ID INTEGER PRIMARY KEY, Type INTEGER, User TEXT NOT NULL, Login INTEGER, Logout INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT) STRICT`,
		`INSERT INTO wtmp VALUES (1, 3, 'dan', ` + itoa(at("11:00").UnixMicro()) + `, NULL, 'pts/0', '10.1.2.30', 'sshd')`,
		`INSERT INTO wtmp VALUES (2, 3, 'dan', ` + itoa(at("11:05").UnixMicro()) + `, NULL, 'tty1', NULL, 'login')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	dbBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	// and its lastlog: user id 1000's last logon is the same one.
	lastlog := make([]byte, 292*1001)
	binary.LittleEndian.PutUint32(lastlog[292*1000:], uint32(at("11:00").Unix()))
	copy(lastlog[292*1000+4:], "pts/0")
	copy(lastlog[292*1000+36:], "10.1.2.30")
	files := map[string][]byte{
		"WS-A/SYSTEM":    systemHive(t, "WS-A", "10.1.2.30"),
		"LNX-WEB/wtmp1":  wtmp,
		"LNX-DB/wtmp.db": dbBytes,
		"LNX-DB/lastlog": lastlog,
		// A third keeps only an auth log, with ISO times.
		"LNX-APP/auth.log": []byte(`2026-11-02T12:00:00.000000+00:00 lnx-app sshd-session[900]: Accepted publickey for dan from 10.1.2.30 port 50000 ssh2` + "\n" +
			"2026-11-02T12:01:00.000000+00:00 lnx-app sshd-session[901]: Failed password for root from 10.1.2.30 port 50001 ssh2" + "\n"),
		// A fourth keeps an audit log: one accepted SSH logon and one refused.
		"LNX-AUD/audit.log": []byte(fmt.Sprintf("type=USER_LOGIN msg=audit(%d.000:10): pid=5 uid=0 auid=1000 ses=2 msg='op=login acct=\"dan\" exe=\"/usr/sbin/sshd\" hostname=10.1.2.30 addr=10.1.2.30 terminal=ssh res=success'\n"+
			"type=USER_LOGIN msg=audit(%d.000:11): pid=6 uid=0 auid=4294967295 ses=4294967295 msg='op=login acct=\"root\" exe=\"/usr/sbin/sshd\" hostname=? addr=10.1.2.30 terminal=ssh res=failed'\n",
			at("13:00").Unix(), at("13:01").Unix())),
		// A Mac: its unified log as log show --style ndjson writes it.
		"MAC-A/log.ndjson": []byte(`{"traceID":1,"eventMessage":"Accepted publickey for dan from 10.1.2.30 port 50002 ssh2: ED25519 SHA256:x","eventType":"logEvent","subsystem":"","category":"","processImagePath":"/usr/sbin/sshd","timestamp":"2026-11-02 06:00:00.000000-0800","machTimestamp":5,"messageType":"Default","processID":77}` + "\n" +
			`{"count":1,"finished":1}` + "\n"),
	}
	for p, b := range files {
		p = filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := newCase(t)
	for _, host := range []string{"WS-A", "LNX-WEB", "LNX-DB", "LNX-APP", "LNX-AUD", "MAC-A"} {
		hst, err := c.s.AddHost(host)
		if err != nil {
			t.Fatal(err)
		}
		batch, _ := c.s.NextBatch()
		if err := c.s.AssignBatch(batch, &hst.ID, ""); err != nil {
			t.Fatal(err)
		}
		paths, _ := filepath.Glob(filepath.Join(dir, host, "*"))
		var evs []*store.Evidence
		for _, f := range paths {
			e, err := c.in.IntakePath(batch, f)
			if err != nil {
				t.Fatal(err)
			}
			evs = append(evs, e)
		}
		c.in.Process(evs)
	}
	rep, err := analysis.Connections(c.s)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, cn := range rep.Connections {
		got = append(got, cn.Kind+" "+cn.From+" -> "+cn.To+" "+cn.Account+" "+time.Unix(0, cn.Start).UTC().Format("15:04")+" "+cn.SeenOn)
	}
	sort.Strings(got)
	want := []string{
		"ssh computer:JUMP.EXAMPLE.ORG -> host:LNX-WEB root 10:00 target",
		"ssh host:WS-A -> host:LNX-APP dan 12:00 target",
		"ssh host:WS-A -> host:LNX-AUD dan 13:00 target",
		"ssh host:WS-A -> host:LNX-DB dan 11:00 target",
		"ssh host:WS-A -> host:LNX-WEB dan 09:00 target",
		"ssh host:WS-A -> host:MAC-A dan 14:00 target",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("connections\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, cn := range rep.Connections {
		if cn.To == "host:LNX-DB" && (cn.Target == nil || len(cn.Target.Events) != 2) {
			t.Errorf("LNX-DB: the wtmpdb and lastlog records of one logon should make one connection: %+v", cn.Target)
		}
		if cn.From == "host:WS-A" && !strings.Contains(strings.Join(cn.Reasons, " | "), "an SSH client keeps no log of its own") {
			t.Errorf("reasons %v", cn.Reasons)
		}
	}
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }

// A lastlog's user id is named from the passwd file of the same host, never
// from another host's: the same id is a different person on each.
func TestLastlogNamedFromPasswd(t *testing.T) {
	dir := t.TempDir()
	lastlog := make([]byte, 292*1001)
	binary.LittleEndian.PutUint32(lastlog[292*1000:], uint32(time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC).Unix()))
	copy(lastlog[292*1000+4:], "pts/0")
	files := map[string]string{
		"LNX-WEB/lastlog": string(lastlog),
		"LNX-WEB/passwd":  "root:x:0:0:root:/root:/bin/bash\ndan:x:1000:1000::/home/dan:/bin/bash\n",
		"LNX-DB/passwd":   "root:x:0:0:root:/root:/bin/bash\neve:x:1000:1000::/home/eve:/bin/bash\n",
	}
	for p, b := range files {
		p = filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := newCase(t)
	for _, host := range []string{"LNX-DB", "LNX-WEB"} {
		hst, err := c.s.AddHost(host)
		if err != nil {
			t.Fatal(err)
		}
		// Each file its own submission to the host, as files added later are.
		paths, _ := filepath.Glob(filepath.Join(dir, host, "*"))
		for _, f := range paths {
			batch, _ := c.s.NextBatch()
			if err := c.s.AssignBatch(batch, &hst.ID, ""); err != nil {
				t.Fatal(err)
			}
			e, err := c.in.IntakePath(batch, f)
			if err != nil {
				t.Fatal(err)
			}
			c.in.Process([]*store.Evidence{e})
		}
	}
	rows, err := c.s.Search(store.Query{Text: "source:lastlog"})
	if err != nil || len(rows) != 1 {
		t.Fatalf("err %v, %d lastlog events", err, len(rows))
	}
	ev, err := c.s.GetEvent(rows[0].ID) // as the event panel loads it, with its fields
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.s.LinuxAccount(ev)
	if err != nil || a == nil || a.Name != "dan" || !strings.Contains(a.Note, "/etc/passwd gives this user id now") {
		t.Fatalf("named %+v, err %v", a, err)
	}
}
