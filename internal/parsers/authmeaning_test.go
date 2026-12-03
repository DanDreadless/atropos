package parsers

import (
	"fmt"
	"strings"
	"testing"
)

func TestAuthMeanings(t *testing.T) {
	for _, c := range []struct {
		program, msg, typ, cat, user, fields string
	}{
		{"sshd", "Accepted publickey for dan from 203.0.113.7 port 50122 ssh2: ED25519 SHA256:AbC/dEf+123", "ssh-logon", CatAccount, "dan",
			"auth_method=publickey key=ED25519 SHA256:AbC/dEf+123 remote_address=203.0.113.7 remote_port=50122"},
		{"sshd-session", "Accepted password for root from 2001:db8::5 port 2222 ssh2", "ssh-logon", CatAccount, "root", "auth_method=password remote_address=2001:db8::5"},
		{"sshd", "Accepted keyboard-interactive/pam for eve from 198.51.100.4 port 1 ssh2", "ssh-logon", CatAccount, "eve", "auth_method=keyboard-interactive/pam"},
		{"sshd", "Failed password for invalid user admin from 198.51.100.9 port 4242 ssh2", "ssh-logon-failed", CatAccount, "admin", "invalid_user=true remote_address=198.51.100.9"},
		{"sshd", "Failed publickey for dan from 203.0.113.7 port 50122 ssh2: RSA SHA256:x", "ssh-logon-failed", CatAccount, "dan", "auth_method=publickey"},
		{"sshd", "Invalid user oracle from 198.51.100.9 port 4243", "ssh-invalid-user", CatAccount, "oracle", "remote_port=4243"},
		{"sshd", "error: maximum authentication attempts exceeded for root from 198.51.100.9 port 4244 ssh2 [preauth]", "ssh-logon-failed", CatAccount, "root", ""},
		{"sshd", "Disconnected from user dan 203.0.113.7 port 50122", "ssh-disconnected", CatAccount, "dan", ""},
		{"sshd", "Connection closed by authenticating user root 198.51.100.9 port 4245 [preauth]", "ssh-closed-before-logon", CatAccount, "root", "before_authentication=true"},
		{"sshd", "pam_unix(sshd:session): session opened for user dan(uid=1000) by dan(uid=0)", "session-opened", CatAccount, "dan", "by_user=dan service=sshd uid=1000"},
		{"sshd", "pam_unix(sshd:session): session closed for user dan", "session-closed", CatAccount, "dan", "service=sshd"},
		{"sshd", "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.9  user=root", "logon-failed", CatAccount, "root", "remote_host=198.51.100.9 terminal=ssh"},
		{"sudo", "     dan : TTY=pts/0 ; PWD=/home/dan ; USER=root ; COMMAND=/usr/bin/apt install nmap ; echo done", "sudo-command", CatExecution, "dan",
			"command=/usr/bin/apt install nmap ; echo done run_as=root terminal=pts/0 working_dir=/home/dan"},
		{"sudo", "dan : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/dan ; USER=root ; COMMAND=/bin/bash", "sudo-failed", CatAccount, "dan", "reason=3 incorrect password attempts"},
		{"sudo", "eve : user NOT in sudoers ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/cat /etc/shadow", "sudo-refused", CatSecurity, "eve", "command=/bin/cat /etc/shadow"},
		{"sudo", "pam_unix(sudo:session): session opened for user root(uid=0) by dan(uid=1000)", "session-opened", CatAccount, "root", "by_user=dan service=sudo"},
		{"su", "(to root) dan on pts/0", "su", CatAccount, "dan", "target_user=root terminal=pts/0"},
		{"su", "FAILED SU (to root) eve on pts/1", "su-failed", CatAccount, "eve", "target_user=root"},
		{"su", "Successful su for root by dan", "su", CatAccount, "dan", "target_user=root"},
		{"login", "FAILED LOGIN (1) on '/dev/tty1' FOR 'dan', Authentication failure", "logon-failed", CatAccount, "dan", "terminal=/dev/tty1"},
		{"systemd-logind", "New session 12 of user dan.", "session-started", CatAccount, "dan", "session=12"},
		{"systemd-logind", "Removed session 12.", "session-removed", CatAccount, "", "session=12"},
		{"useradd", "new user: name=backup2, UID=0, GID=0, home=/root, shell=/bin/bash, from=/dev/pts/0", "account-created", CatAccount, "backup2", "from=/dev/pts/0 uid=0"},
		{"useradd", "new group: name=eve, GID=1001", "group-created", CatAccount, "", "gid=1001 group=eve"},
		{"groupadd", "group added to /etc/group: name=ops, GID=1002", "group-created", CatAccount, "", "group=ops"},
		{"usermod", "add 'eve' to group 'sudo'", "group-member-added", CatAccount, "eve", "file=/etc/group group=sudo"},
		{"usermod", "add 'eve' to shadow group 'sudo'", "group-member-added", CatAccount, "eve", "file=/etc/gshadow"},
		{"userdel", "delete user 'eve'", "account-deleted", CatAccount, "eve", ""},
		{"usermod", "change user 'eve' shell from '/bin/sh' to '/bin/bash'", "account-changed", CatAccount, "eve", "changed=shell to_value=/bin/bash"},
		{"passwd", "pam_unix(passwd:chauthtok): password changed for eve", "password-changed", CatAccount, "eve", "service=passwd"},
	} {
		a, ok := readAuth(c.program, c.msg)
		if !ok {
			t.Errorf("%s %q: not read", c.program, c.msg)
			continue
		}
		if a.Type != c.typ || a.Category != c.cat || a.User != c.user || a.Summary == "" {
			t.Errorf("%s %q: %s %s %q %q", c.program, c.msg, a.Type, a.Category, a.User, a.Summary)
		}
		for _, kv := range strings.Fields(strings.ReplaceAll(c.fields, " ; ", "\x00;\x00")) {
			_ = kv
		}
		for _, want := range splitKV(c.fields) {
			if got := fmt.Sprint(a.Fields[want[0]]); got != want[1] {
				t.Errorf("%s %q: %s = %q, want %q", c.program, c.msg, want[0], got, want[1])
			}
		}
	}
	// What is not an authentication message is left alone.
	for _, c := range [][2]string{
		{"sshd", "Server listening on 0.0.0.0 port 22."},
		{"sudo", "a : b"},
		{"cron", "pam_unix(cron:session) something else"},
		{"kernel", "Accepted publickey for dan from 1.2.3.4 port 1 ssh2"},
		{"useradd", "failed adding user 'x', exit code: 9"},
	} {
		if a, ok := readAuth(c[0], c[1]); ok {
			t.Errorf("%s %q read as %s", c[0], c[1], a.Type)
		}
	}
}

// splitKV splits "k=v k2=v with spaces" at each " name=" so values may
// hold spaces.
func splitKV(s string) [][2]string {
	var out [][2]string
	for s != "" {
		k, rest, _ := strings.Cut(s, "=")
		next := len(rest)
		for _, w := range []string{"auth_method", "key", "remote_address", "remote_port", "invalid_user", "before_authentication", "by_user", "service", "uid",
			"remote_host", "terminal", "command", "run_as", "working_dir", "reason", "target_user", "session", "from", "gid", "group", "file", "changed", "to_value"} {
			if i := strings.Index(rest, " "+w+"="); i >= 0 && i < next {
				next = i
			}
		}
		out = append(out, [2]string{k, rest[:next]})
		s = strings.TrimPrefix(rest[next:], " ")
	}
	return out
}

func TestAuthLogLines(t *testing.T) {
	classic := "Nov 20 09:15:00 web1 sshd[812]: Accepted publickey for dan from 203.0.113.7 port 50122 ssh2\n" +
		"Nov 20 09:16:00 web1 sudo:      dan : TTY=pts/0 ; PWD=/home/dan ; USER=root ; COMMAND=/usr/bin/id\n" +
		"Nov 20 09:17:00 web1 CRON[900]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)\n" +
		"Nov 20 09:18:00 web1 kernel: [  1.0] something\n"
	iso := "2026-11-20T09:15:00.123456+00:00 web1 sshd-session[812]: Accepted password for dan from 203.0.113.7 port 50122 ssh2\n" +
		"2026-11-20T09:16:00.000000+00:00 web1 useradd[901]: new user: name=eve, UID=1001, GID=1001, home=/home/eve, shell=/bin/bash, from=/dev/pts/0\n" +
		"2026-11-20T09:17:00.000000+00:00 web1 systemd[1]: Started cron.service.\n" +
		"2026-11-20T09:18:00.000000+00:00 web1 sshd-session[812]: Disconnected from user dan 203.0.113.7 port 50122\n"
	for name, c := range map[string]struct {
		text  string
		types []string
	}{
		"classic": {classic, []string{"ssh-logon", "sudo-command", "session-opened", "logged"}},
		"iso":     {iso, []string{"ssh-logon", "account-created", "logged", "ssh-disconnected"}},
	} {
		r := run(t, write(t, "auth.log", []byte(c.text)), nil)
		if r.err != nil || len(r.events) != 4 {
			t.Fatalf("%s: err %v, %d events", name, r.err, len(r.events))
		}
		for i, e := range r.events {
			if e.Type != c.types[i] {
				t.Errorf("%s line %d: %s, want %s (%s)", name, i+1, e.Type, c.types[i], e.Message)
			}
		}
		e := r.events[0]
		if e.User != "dan" || e.Category != CatAccount || e.Fields["remote_address"] != "203.0.113.7" || e.Fields["meaning"] == nil {
			t.Errorf("%s: %+v", name, e)
		}
		if name == "iso" {
			if e.Fields["program"] != "sshd-session" || e.Fields["pid"] != "812" || r.events[2].Fields != nil {
				t.Errorf("iso: program fields only on lines read for meaning: %+v / %+v", e.Fields, r.events[2].Fields)
			}
		}
	}
}
