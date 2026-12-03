package parsers

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Lines copied from logs Debian 13's apt and dpkg, Rocky 9's dnf and
// Fedora 45's dnf5 wrote installing and removing nmap
// (testdata/linux/pkg; the timestamps are 3 December 2026, UTC).
const (
	realDpkg = "2026-12-03 19:49:55 startup archives unpack\n" +
		"2026-12-03 19:49:55 install libdbus-1-3:amd64 <none> 1.16.2-2\n" +
		"2026-12-03 19:49:55 status half-installed libdbus-1-3:amd64 1.16.2-2\n" +
		"2026-12-03 19:49:57 remove nmap:amd64 7.95+dfsg-3 <none>\n" +
		"2026-12-03 19:49:58 purge nmap-common:all 7.95+dfsg-3 <none>\n" +
		"2026-12-03 19:50:00 upgrade libc6:amd64 2.41-12 2.41-12+deb13u5\n"
	realRpm = "2026-12-03T19:50:49+0000 INFO --- logging initialized ---\n" +
		"2026-12-03T19:50:54+0000 SUBDEBUG Installed: libpcap-14:1.10.0-4.el9_9.2.x86_64\n" +
		"2026-12-03T19:50:54+0000 SUBDEBUG Installed: nmap-3:7.92-5.el9.x86_64\n" +
		"2026-12-03T19:50:55+0000 SUBDEBUG Erase: nmap-3:7.92-5.el9.x86_64\n"
	realDnf5 = "2026-12-03T19:50:06+0000 [7] INFO --- DNF5 launched with arguments: \"dnf -q -y install nmap\" ---\n" +
		"2026-12-03T19:50:14+0000 [7] DEBUG [librepo] lr_download: Target: Packages/n/nmap-7.92-12.fc45.x86_64.rpm (-)\n"
	realApt = "\nStart-Date: 2026-12-03  19:49:55\nCommandline: apt-get -qq install -y nmap\n" +
		"Install: libpcap0.8t64:amd64 (1.10.5-2, automatic), nmap:amd64 (7.95+dfsg-3), adduser:amd64 (3.152, automatic)\n" +
		"End-Date: 2026-12-03  19:49:56\n\n" +
		"Start-Date: 2026-12-03  19:49:57\nCommandline: apt-get -qq remove -y nmap\nRequested-By: dan (1000)\n" +
		"Remove: nmap:amd64 (7.95+dfsg-3)\nUpgrade: libc6:amd64 (2.41-12, 2.41-12+deb13u5)\nEnd-Date: 2026-12-03  19:49:57\n"
)

func TestPackageLogs(t *testing.T) {
	types := func(evs []Event) string {
		var out []string
		for _, e := range evs {
			out = append(out, e.Type)
		}
		return strings.Join(out, " ")
	}
	r := run(t, write(t, "dpkg.log", []byte(realDpkg)), nil)
	if got := types(r.events); got != "logged package-installed logged package-removed package-purged package-upgraded" {
		t.Errorf("dpkg: %s", got)
	}
	if e := r.events[5]; e.Fields["package"] != "libc6:amd64" || e.Fields["old_version"] != "2.41-12" || e.Fields["version"] != "2.41-12+deb13u5" {
		t.Errorf("dpkg upgrade: %v", e.Fields)
	}

	r = run(t, write(t, "dnf.rpm.log", []byte(realRpm)), nil)
	if got := types(r.events); got != "logged package-installed package-installed package-removed" {
		t.Errorf("rpm: %s", got)
	}
	if e := r.events[2]; e.Fields["package"] != "nmap" || e.Fields["version"] != "3:7.92-5.el9.x86_64" || utc(e) != "2026-12-03T19:50:54Z" {
		t.Errorf("rpm install: %v %s", e.Fields, utc(e))
	}

	r = run(t, write(t, "dnf5.log", []byte(realDnf5)), nil)
	if e := r.events[0]; e.Type != "package-manager-run" || e.Fields["command"] != "dnf -q -y install nmap" || r.events[1].Type != "logged" {
		t.Errorf("dnf5 log: %+v", r.events)
	}

	r = run(t, write(t, "history.log", []byte(realApt)), nil)
	if got := types(r.events); got != "package-transaction package-installed package-installed package-installed package-transaction package-removed package-upgraded" {
		t.Fatalf("apt: %s", got)
	}
	tx, dep, asked := r.events[0], r.events[1], r.events[2]
	if tx.Fields["command"] != "apt-get -qq install -y nmap" || !strings.Contains(tx.Message, "3 install") || tx.Stamp.Raw != "2026-12-03 19:49:55" {
		t.Errorf("apt transaction: %+v", tx)
	}
	if dep.Fields["automatic"] != true || asked.Fields["automatic"] != nil || asked.Fields["package"] != "nmap:amd64" || asked.Fields["version"] != "7.95+dfsg-3" {
		t.Errorf("apt items: %v / %v", dep.Fields, asked.Fields)
	}
	if rm := r.events[4]; rm.User != "dan" || rm.Fields["requested_by"] != "dan (1000)" {
		t.Errorf("apt requested by: %+v", rm)
	}
	if up := r.events[6]; up.Fields["old_version"] != "2.41-12" || up.Fields["version"] != "2.41-12+deb13u5" {
		t.Errorf("apt upgrade: %v", up.Fields)
	}
	// Not apt history: a line that only begins like one.
	if looksLikeAptHistory([]byte("Start-Date: soon\nhello\n")) {
		t.Error("look-alike taken as apt history")
	}
}

// TestDnfHistoryDatabases reads the dnf 4 (Rocky 9) and dnf5 (Fedora 45)
// history databases and compares their install-and-remove transactions
// with what `dnf history info` printed for them.
func TestDnfHistoryDatabases(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata", "linux", "pkg")
	for _, c := range []struct {
		file, source string
		trans        int64
		cmd          string
		uid          any
		items        string
	}{
		{"dnf4-history.sqlite", "dnf4", 2, "-q -y install nmap", "unset (not run from a logon session)",
			"install libibverbs dependency, install libnl3 dependency, install libpcap dependency, install nmap user, install nmap-ncat dependency"},
		{"dnf5-transaction_history.sqlite", "dnf5", 4, "dnf -q -y remove nmap", int64(0),
			"remove libibverbs clean, remove libnl3 clean, remove libpcap clean, remove libssh2 clean, remove nmap user, remove nmap-ncat clean, remove rdma-core-common clean"},
	} {
		p := filepath.Join(dir, c.file)
		if _, err := os.Stat(p); err != nil {
			t.Skip("no dnf samples in testdata/linux/pkg")
		}
		r := run(t, p, nil)
		if r.err != nil {
			t.Fatal(r.err)
		}
		var tx *Event
		var items []string
		for i, e := range r.events {
			if e.Fields["transaction"] != c.trans {
				continue
			}
			if e.Type == "package-transaction" {
				tx = &r.events[i]
				continue
			}
			items = append(items, fmt.Sprintf("%s %s %s", strings.ToLower(fmt.Sprint(e.Fields["action"])), e.Fields["package"], strings.ToLower(fmt.Sprint(e.Fields["reason"]))))
		}
		if tx == nil || tx.Source != c.source || tx.Fields["command"] != c.cmd || tx.Fields["uid"] != c.uid || tx.Fields["state"] != "Ok" {
			t.Errorf("%s: transaction %+v", c.file, tx)
		}
		if got := strings.Join(items, ", "); got != c.items {
			t.Errorf("%s:\n got %s\nwant %s", c.file, got, c.items)
		}
	}
}
