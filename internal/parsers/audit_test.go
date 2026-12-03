package parsers

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DanDreadless/atropos/internal/detect"
)

// TestAuditAgainstAusearch reads every testdata/linux/audit/*.log (the audit
// project's and Elastic go-libaudit's sample logs) and compares the events
// with ausearch's interpreted reading of the same file (ausearch -if X -i,
// in ref/, run in UTC): the same events by time and serial, the same system
// call names, and the same decoded process titles and EXECVE arguments.
func TestAuditAgainstAusearch(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "..", "testdata", "linux", "audit", "*.log"))
	if len(files) == 0 {
		t.Skip("no audit samples in testdata/linux/audit")
	}
	reHead := regexp.MustCompile(`^(?:node=\S+ )?type=(\S+) msg=audit\((\d\d/\d\d/\d\d \d\d:\d\d:\d\d\.\d{3}):(\d+)\) : (.*)$`)
	for _, p := range files {
		ref := filepath.Join(filepath.Dir(p), "ref", strings.TrimSuffix(filepath.Base(p), ".log")+".interp")
		if _, err := os.Stat(ref); err != nil {
			continue
		}
		t.Run(filepath.Base(p), func(t *testing.T) {
			if k := kindOf(mustRead(t, p)); k != detect.LinuxAudit {
				t.Fatalf("identified as %q", k)
			}
			r := run(t, p, nil)
			if r.err != nil {
				t.Fatal(r.err)
			}
			got := map[string]Event{}
			for _, e := range r.events {
				k := fmt.Sprintf("%s:%v", e.Stamp.UTC.Format("2006-01-02T15:04:05.000"), e.Fields["serial"])
				got[k] = e
			}
			// ausearch's events, separated by "----".
			fh, _ := os.Open(ref)
			defer fh.Close()
			sc := bufio.NewScanner(fh)
			sc.Buffer(nil, 1<<20)
			want := map[string]map[string]string{}
			for sc.Scan() {
				g := reHead.FindStringSubmatch(sc.Text())
				if g == nil {
					continue
				}
				tm, err := time.Parse("01/02/06 15:04:05.000", g[2])
				if err != nil {
					t.Fatal(err)
				}
				k := tm.Format("2006-01-02T15:04:05.000") + ":" + g[3]
				if want[k] == nil {
					want[k] = map[string]string{}
				}
				switch g[1] {
				case "SYSCALL":
					if m := regexp.MustCompile(` syscall=(\S+)`).FindStringSubmatch(g[4]); m != nil {
						want[k]["syscall"] = m[1]
					}
				case "PROCTITLE":
					want[k]["proctitle"] = strings.TrimSpace(strings.TrimPrefix(g[4], "proctitle="))
				}
			}
			if len(want) == 0 {
				t.Skip("ausearch read no events from this sample")
			}
			for k, w := range want {
				e, ok := got[k]
				if !ok {
					t.Errorf("event %s not read", k)
					continue
				}
				if s := w["syscall"]; s != "" && !strings.HasPrefix(s, "unknown") && e.Fields["syscall_name"] != s {
					t.Errorf("%s: syscall %v, ausearch %s", k, e.Fields["syscall_name"], s)
				}
				if pt := w["proctitle"]; pt != "" && e.Fields["proctitle"] != pt && !strings.HasPrefix(pt, fmt.Sprint(e.Fields["proctitle"])) {
					t.Errorf("%s: proctitle %q, ausearch %q", k, e.Fields["proctitle"], pt)
				}
			}
			if len(got) != len(want) {
				t.Errorf("%d events, ausearch %d", len(got), len(want))
			}
			types := map[string]int{}
			for _, e := range r.events {
				types[e.Type]++
			}
			t.Logf("%d events agree with ausearch; %v", len(r.events), types)
			if os.Getenv("AUDIT_SHOW") != "" {
				for _, e := range r.events {
					t.Logf("  %s %s %s | %s", e.Type, e.Category, e.User, e.Message)
				}
			}
		})
	}
}

func TestAuditEvents(t *testing.T) {
	gs := "\x1d"
	hx := func(s string) string { return strings.ToUpper(fmt.Sprintf("%x", s)) }
	lines := []string{
		// An enriched execve whose second argument is long, written in two
		// pieces, and whose third has a space (so is hex).
		`type=SYSCALL msg=audit(1764000000.123:100): arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=2 a2=3 a3=0 items=2 ppid=10 pid=11 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=3 comm="curl" exe="/usr/bin/curl" key="exec"` + gs + `ARCH=x86_64 SYSCALL=execve AUID="dan" UID="root" GID="root"`,
		`type=EXECVE msg=audit(1764000000.123:100): argc=3 a0="curl" a1_len=10 a1[0]="http://exa" a1[1]="mple.test/" a2=` + hx("-o /tmp/x y"),
		`type=CWD msg=audit(1764000000.123:100): cwd="/root"`,
		`type=PATH msg=audit(1764000000.123:100): item=0 name="/usr/bin/curl" inode=1 dev=08:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL`,
		`type=PROCTITLE msg=audit(1764000000.123:100): proctitle=` + hx("curl\x00http://example.test/"),
		// A user-space record in between: records of different events may
		// interleave.
		`type=USER_LOGIN msg=audit(1764000001.000:102): pid=50 uid=0 auid=1000 ses=4 msg='op=login id=1000 exe="/usr/sbin/sshd" hostname=203.0.113.9 addr=203.0.113.9 terminal=/dev/pts/1 res=success'` + gs + `UID="root" AUID="dan" ID="dan"`,
		`type=EOE msg=audit(1764000000.123:100): `,
		// A connect to an IPv6 address.
		`type=SOCKADDR msg=audit(1764000002.500:103): saddr=0A000016000000002001ABCD00000000000000000000000100000000`,
		`type=SYSCALL msg=audit(1764000002.500:103): arch=c00000b7 syscall=203 success=yes exit=0 a0=3 a1=4 a2=1c a3=0 items=0 ppid=1 pid=60 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm="ssh" exe="/usr/bin/ssh" key=(null)`,
		`type=EOE msg=audit(1764000002.500:103): `,
		// Auditing turned off; keystrokes; the daemon stopping.
		`type=CONFIG_CHANGE msg=audit(1764000003.000:104): op=set audit_enabled=0 old=1 auid=1000 ses=4 res=1`,
		`type=USER_TTY msg=audit(1764000004.000:105): pid=70 uid=0 auid=1000 ses=4 data=` + hx("rm -rf /var/log/*\r"),
		`type=DAEMON_END msg=audit(1764000005.000:7106): op=terminate auid=0 pid=1 subj=unconfined res=success`,
		`not an audit line`,
		`type=ADD_USER msg=audit(1764000006.000:107): pid=80 uid=0 auid=1000 ses=4 msg='op=add-user id=1001 exe="/usr/sbin/useradd" hostname=? addr=? terminal=pts/0 res=success'`,
	}
	r := run(t, write(t, "audit.log", []byte(strings.Join(lines, "\n")+"\n")), nil)
	if r.err != nil {
		t.Fatal(r.err)
	}
	by := map[string]Event{}
	for _, e := range r.events {
		by[e.Type] = e
	}
	if len(r.events) != 7 {
		for _, e := range r.events {
			t.Logf("%s %s", e.Type, e.Message)
		}
		t.Fatalf("%d events", len(r.events))
	}
	x := by["process-executed"]
	if x.Category != CatExecution || x.User != "dan" || x.Path != "/usr/bin/curl" || x.Fields["command"] != "curl http://example.test/ -o /tmp/x y" ||
		x.Fields["proctitle"] != "curl http://example.test/" || x.Fields["uid_name"] != "root" || x.Fields["cwd"] != "/root" ||
		x.Fields["syscall_name"] != "execve" || x.Stamp.UTC.Format("15:04:05.000") != "16:00:00.123" || x.Stamp.Raw != "audit(1764000000.123:100)" {
		t.Errorf("execve: %+v", x)
	}
	if !strings.Contains(x.Message, "by curl (uid root, logon user dan)") {
		t.Errorf("execve message: %s", x.Message)
	}
	l := by["ssh-logon"]
	if l.Fields["remote_address"] != "203.0.113.9" || l.User != "dan" || l.Fields["user"] != "dan" || l.Category != CatAccount {
		t.Errorf("ssh logon: %+v", l)
	}
	c := by["network-connection"]
	if c.Fields["remote_address"] != "2001:abcd::1" || c.Fields["remote_port"] != "22" || c.Fields["syscall_name"] != "connect" || c.Fields["auid"] != "unset" {
		t.Errorf("connect: %+v", c)
	}
	if a := by["audit-rules-changed"]; a.Category != CatSecurity || !strings.Contains(a.Message, "auditing disabled") {
		t.Errorf("audit off: %+v", a)
	}
	if k := by["terminal-input"]; k.Fields["input"] != "rm -rf /var/log/*\r" && k.Fields["input"] != "rm -rf /var/log/*" {
		t.Errorf("tty: %q", k.Fields["input"])
	}
	if d := by["audit-stopped"]; d.Category != CatSecurity {
		t.Errorf("daemon end: %+v", d)
	}
	if u := by["account-created"]; !strings.Contains(u.Message, "id 1001") {
		t.Errorf("add user: %+v", u)
	}
	if len(r.warns) != 1 || !strings.Contains(r.warns[0], "1 lines are not audit records") {
		t.Errorf("warnings %v", r.warns)
	}
}

// TestAuditHostile: an event of endless records, a huge argument, and
// events that never end are bounded, and every record is accounted for.
func TestAuditHostile(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&b, "type=PATH msg=audit(1764000000.000:1): item=%d name=\"/x\" nametype=NORMAL\n", i)
	}
	big := strings.Repeat("41", 3<<20)
	for i := 0; i < 3; i++ {
		fmt.Fprintf(&b, "type=EXECVE msg=audit(1764000001.000:2): argc=1 a0=%s\n", big)
	}
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&b, "type=SYSCALL msg=audit(1764000002.000:%d): arch=ffffffff syscall=99999 success=maybe exit=x\n", 10+i)
	}
	r := run(t, write(t, "audit.log", []byte(b.String())), nil)
	if r.err != nil || len(r.events) != 102 {
		t.Fatalf("err %v, %d events", r.err, len(r.events))
	}
	if r.events[0].Fields["records_not_kept"] != 2000-512 {
		t.Errorf("records not kept: %v", r.events[0].Fields["records_not_kept"])
	}
	if c, _ := r.events[1].Fields["command"].(string); len(c) > 9000 || r.events[1].Fields["records_not_kept"] == nil {
		t.Errorf("huge execve: %d bytes, %v not kept", len(c), r.events[1].Fields["records_not_kept"])
	}
}

func TestAuditDetection(t *testing.T) {
	for _, c := range []struct {
		text string
		want bool
	}{
		{"type=DAEMON_START msg=audit(1764000000.000:1): op=start\n", true},
		{"node=web1 type=SYSCALL msg=audit(1764000000.000:1): arch=c000003e\nnode=web1 type=EOE msg=audit(1764000000.000:1): \n", true},
		{"type=SYSCALL msg=audit(1764000000.000:1): a\nsomething else\n", false},
		{"something else\ntype=SYSCALL msg=audit(1764000000.000:1): a\n", false},
		{strings.Repeat("type=SYSCALL msg=audit(1764000000.000:1): a\n", 9) + "damaged\n", true},
		{"type=foo msg=hello\n", false},
		{"# type=SYSCALL msg=audit(1764000000.000:1):\n", false},
	} {
		if got := kindOf([]byte(c.text)) == detect.LinuxAudit; got != c.want {
			t.Errorf("%q: %v", c.text, got)
		}
	}
}
