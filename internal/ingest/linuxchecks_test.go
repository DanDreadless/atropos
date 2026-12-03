package ingest

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/analysis"
	"github.com/DanDreadless/atropos/internal/store"
)

// TestLinuxChecks: an ext4 volume made by mke2fs and debugfs
// (testdata/linux/ext-anti/gen.sh), a passwd file, a shell history and an
// audit record give the Linux findings, and nothing for the files left
// alone.
func TestLinuxChecks(t *testing.T) {
	img := filepath.Join("..", "..", "testdata", "linux", "ext-anti", "anti.ext4")
	if _, err := os.Stat(img); err != nil {
		t.Skip("no ext4 sample in testdata/linux/ext-anti")
	}
	dir := t.TempDir()
	files := map[string]string{
		"passwd": "root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n",
		"bash_history": "#1764755000\n/tmp/.x/agent --quiet\n#1764755010\nls -la /tmp\n#1764755020\nsudo bash /dev/shm/s.sh\n" +
			"#1764755030\ncp /tmp/a /tmp/b\n",
		"audit.log": `type=SYSCALL msg=audit(1764755000.100:42): arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=2 a2=3 a3=0 items=1 ppid=10 pid=11 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=3 comm="kworker" exe="/dev/shm/.k/kworker" key=(null)
type=EXECVE msg=audit(1764755000.100:42): argc=1 a0="/dev/shm/.k/kworker"
type=EOE msg=audit(1764755000.100:42):
type=SYSCALL msg=audit(1764755001.100:43): arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=2 a2=3 a3=0 items=1 ppid=10 pid=12 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=3 comm="ls" exe="/usr/bin/ls" key=(null)
type=EXECVE msg=audit(1764755001.100:43): argc=1 a0="ls"
type=EOE msg=audit(1764755001.100:43):
`,
	}
	c := newCase(t)
	batch, _ := c.s.NextBatch()
	var evs []*store.Evidence
	add := func(p string) {
		e, err := c.in.IntakePath(batch, p)
		if err != nil {
			t.Fatal(err)
		}
		evs = append(evs, e)
	}
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		add(p)
	}
	add(img)
	c.in.Process(evs)

	rep, err := analysis.Anomalies(c.s)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range rep.Findings {
		switch a.Kind {
		case analysis.AnomRunTemp, analysis.AnomRunStaging, analysis.AnomLogCleared, analysis.AnomProtection, analysis.AnomRootAccount:
			got = append(got, a.Kind+" "+a.Subject)
		}
	}
	sort.Strings(got)
	want := []string{
		"log-cleared /home/alice/.bash_history",
		"log-cleared /root/.bash_history",
		"log-cleared /var/log/wtmp",
		"protection-event /etc/systemd/system/auditd.service",
		"run-from-temp /dev/shm/.k/kworker",
		"run-from-temp /dev/shm/s.sh",
		"run-from-temp /tmp/.x/agent",
		"second-root-account toor",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("findings\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	ts, err := analysis.Timestomp(c.s)
	if err != nil {
		t.Fatal(err)
	}
	got = nil
	for _, f := range ts.Findings {
		got = append(got, f.Kind+" "+f.Path+" "+f.FileTime+" > "+f.OtherTime)
	}
	want = []string{
		"ext-modified-after-changed /usr/bin/future 2031-06-01 12:00:00.000000 > 2026-12-03 21:22:58.000000",
		"ext-created-after-changed /usr/bin/reborn 2031-01-01 12:00:00.000000 > 2026-12-03 21:22:58.000000",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("timestamp findings\n%s\nwant\n%s\nnotes %v", strings.Join(got, "\n"), strings.Join(want, "\n"), ts.Notes)
	}
	if ts.Compared["ext inode times"] == 0 || !strings.Contains(strings.Join(ts.Notes, "\n"), "only the ext volumes' own inode times") {
		t.Errorf("compared %v notes %v", ts.Compared, ts.Notes)
	}
}
