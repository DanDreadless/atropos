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

// Extended attributes through ingest (testdata/linux/xattr/gen.sh): the
// download address goes on the timeline and joins an audit record of the
// file running; a program given cap_setuid is listed and one given only
// cap_net_raw is not.
func TestExtXattrFindings(t *testing.T) {
	img := filepath.Join("..", "..", "testdata", "linux", "xattr", "xattr.ext4")
	if !fileExists(img) {
		t.Skip("no xattr sample; run testdata/linux/xattr/gen.sh")
	}
	audit := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(audit, []byte(`type=SYSCALL msg=audit(1764755000.100:42): arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=2 a2=3 a3=0 items=1 ppid=10 pid=11 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=3 comm="tool" exe="/home/alice/Downloads/tool" key=(null)
type=EXECVE msg=audit(1764755000.100:42): argc=1 a0="/home/alice/Downloads/tool"
type=EOE msg=audit(1764755000.100:42):
`), 0o600); err != nil {
		t.Fatal(err)
	}
	c := newCase(t)
	batch, _ := c.s.NextBatch()
	var evs []*store.Evidence
	for _, p := range []string{img, audit} {
		e, err := c.in.IntakePath(batch, p)
		if err != nil {
			t.Fatal(err)
		}
		evs = append(evs, e)
	}
	c.in.Process(evs)
	if n := c.count(t, "SELECT COUNT(*) FROM events WHERE ts_type = 'download recorded on file' AND path = '/home/alice/Downloads/tool' AND message LIKE '%from https://downloads.example.invalid/tool (referred by https://www.example.invalid/page)%'"); n != 1 {
		t.Errorf("%d download events", n)
	}
	if n := c.count(t, "SELECT COUNT(*) FROM events WHERE source = 'ext' AND path = '/usr/local/bin/helper' AND fields LIKE '%\"capabilities\":[\"cap_setuid\",\"cap_net_raw\"]%'"); n == 0 {
		t.Error("no capabilities on helper's events")
	}
	rep, err := analysis.Anomalies(c.s)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range rep.Findings {
		got = append(got, a.Kind+" "+a.Subject+" | "+a.Detail)
	}
	sort.Strings(got)
	want := []string{
		"privileged-file-capability /usr/local/bin/helper | file capabilities cap_setuid,cap_net_raw, in effect as soon as it runs",
		"run-and-from-the-internet /home/alice/Downloads/tool | fetched from https://downloads.example.invalid/tool",
		"run-from-downloads /home/alice/Downloads/tool | ",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("findings:\n%s", strings.Join(got, "\n"))
	}
	c.verifyOK(t)
}
