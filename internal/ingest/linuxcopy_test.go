package ingest

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The standard artefacts from a Linux volume (testdata/linux/copyout/gen.sh):
// logs, account files, start-up entries, histories and authorized keys are
// copied out; private keys, links and ordinary documents are not; the shadow
// file reaches the vault without its hashes; the host name, zone and system
// name arrive as facts.
func TestStandardArtefactsFromLinux(t *testing.T) {
	vol := filepath.Join("..", "..", "testdata", "linux", "copyout", "copyout.ext4")
	if !fileExists(vol) {
		t.Skip("no Linux sample; run testdata/linux/copyout/gen.sh")
	}
	for _, mode := range []string{"in-process", "isolated"} {
		t.Run(mode, func(t *testing.T) {
			c := newCase(t)
			if mode == "isolated" {
				c.isolate(t, "atropos-worker")
			}
			c.ingest(t, vol)
			img := c.byName(t, "copyout.ext4")
			kids, err := c.in.Extract(&img, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, k := range kids {
				got = append(got, strings.TrimPrefix(k.Origin, img.Origin+"!"))
			}
			sort.Strings(got)
			want := []string{
				"/etc (Linux system details written by Atropos)",
				"/etc/crontab", "/etc/cron.d/x", "/etc/group", "/etc/passwd",
				"/etc/shadow (password hashes removed)", "/etc/ssh/sshd_config", "/etc/systemd/system/x.service",
				"/home/alice/.bash_history", "/home/alice/.bashrc", "/home/alice/.ssh/authorized_keys",
				"/root/.bash_history", "/var/log/apt/history.log", "/var/log/auth.log", "/var/spool/cron/crontabs/alice",
			}
			sort.Strings(want)
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("copied out:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			for _, k := range kids {
				b, err := os.ReadFile(c.in.V.Path(k.SHA256))
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(b), "FAKEHASH") || strings.Contains(string(b), "PRIVATE") {
					t.Errorf("%s reached the vault with a hash or private key:\n%s", k.Origin, b)
				}
			}
			if sh := c.byName(t, "shadow (password hashes removed)"); sh.Status != "parsed" {
				t.Errorf("shadow: %s", sh.Status)
			}
			for key, want := range map[string]string{
				"linux.hostname": "testhost", "linux.timezone": "Europe/London", "linux.os": "Debian GNU/Linux 13 (trixie)",
				"linux.localtime": "symbolic link to /usr/share/zoneinfo/Europe/London", "linux.machine_id": "0123456789abcdef0123456789abcdef",
			} {
				if v := c.fact(key); v != want {
					t.Errorf("%s = %q, want %q", key, v, want)
				}
			}
			if n := c.count(t, "SELECT COUNT(*) FROM events WHERE ts_type = 'password-changed'"); n != 3 {
				t.Errorf("%d password changes", n)
			}
			if n := c.count(t, "SELECT COUNT(*) FROM events WHERE fields LIKE '%FAKEHASH%' OR message LIKE '%FAKEHASH%'"); n != 0 {
				t.Errorf("%d events hold a hash", n)
			}
			c.verifyOK(t)
		})
	}
}
