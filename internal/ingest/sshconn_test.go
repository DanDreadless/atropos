package ingest

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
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
	files := map[string][]byte{
		"WS-A/SYSTEM":   systemHive(t, "WS-A", "10.1.2.30"),
		"LNX-WEB/wtmp1": wtmp,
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
	for _, host := range []string{"WS-A", "LNX-WEB"} {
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
		"ssh host:WS-A -> host:LNX-WEB dan 09:00 target",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("connections\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, cn := range rep.Connections {
		if cn.From == "host:WS-A" && !strings.Contains(strings.Join(cn.Reasons, " | "), "an SSH client keeps no log of its own") {
			t.Errorf("reasons %v", cn.Reasons)
		}
	}
}
