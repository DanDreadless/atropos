package ingest

import (
	"github.com/DanDreadless/atropos/internal/analysis"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// An XFS volume made by the kernel (testdata/linux/xfs/gen-special.sh),
// through ingest: its names on the timeline as source xfs, its download
// address and capabilities in the fields, the inodes no name leads to, and
// a file deleted while open copied out of <orphan files> with its hash.
func TestXFSThroughIngest(t *testing.T) {
	img := filepath.Join("..", "..", "testdata", "linux", "xfs", "special.xfs")
	v5 := filepath.Join("..", "..", "testdata", "linux", "xfs", "v5.xfs")
	if !fileExists(img) || !fileExists(v5) {
		t.Skip("no XFS samples; run testdata/linux/xfs/gen.sh and gen-special.sh")
	}
	for _, mode := range []string{"in-process", "isolated"} {
		t.Run(mode, func(t *testing.T) {
			c := newCase(t)
			if mode == "isolated" {
				c.isolate(t, "atropos-worker")
			}
			c.ingest(t, img)
			c.ingest(t, v5)
			for q, want := range map[string]int{
				"SELECT COUNT(*) FROM events WHERE source = 'xfs' AND path = '/capped' AND fields LIKE '%cap_setuid%'":                               1,
				"SELECT COUNT(*) FROM events WHERE source = 'xfs' AND ts_type LIKE 'deleted xfs %' AND path LIKE '/<orphan files>/inode %'":          1,
				"SELECT COUNT(*) FROM events WHERE source = 'xfs' AND message LIKE '%xfs_repair would move it to lost+found%'":                       1,
				"SELECT COUNT(*) FROM events WHERE source = 'xfs' AND path = '/home/alice/Downloads/tool' AND ts_type = 'download recorded on file'": 1,
				"SELECT COUNT(*) FROM events WHERE source = 'xfs' AND path = '/block/f7.txt' AND ts_type LIKE 'deleted xfs %'":                       1,
				"SELECT COUNT(*) FROM facts WHERE key = 'xfs.volume' AND value LIKE 'XFS (version 5) volume \"special\"%'":                           1,
			} {
				if n := c.count(t, q); n < int64(want) {
					t.Errorf("%d, want %d: %s", n, want, q)
				}
			}
			// Things out of place reads XFS as it reads ext.
			rep, err := analysis.Anomalies(c.s)
			if err != nil {
				t.Fatal(err)
			}
			caps := 0
			for _, a := range rep.Findings {
				if a.Kind == "privileged-file-capability" && a.Subject == "/capped" && a.Detail == "file capabilities cap_setuid,cap_net_raw, in effect as soon as it runs" {
					caps++
				}
			}
			if caps != 1 {
				t.Errorf("%d capability findings: %+v", caps, rep.Findings)
			}
			e := c.byName(t, "special.xfs")
			kids, err := c.in.Extract(&e, []string{"/<orphan files>"}, false)
			if err != nil || len(kids) != 1 {
				t.Fatalf("%v, %d children", err, len(kids))
			}
			if want := readTrim(t, filepath.Join("..", "..", "testdata", "linux", "xfs", "special.held.sha")); kids[0].SHA256 != want {
				t.Errorf("child %s, want %s", kids[0].SHA256, want)
			}
			c.verifyOK(t)
		})
	}
}

func readTrim(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// A disk laid out as Red Hat's installer lays one out (testdata/linux/xfs/
// gen-rhel.sh): GPT, /boot as XFS, and an XFS root in an LVM logical
// volume. Both volumes reach the timeline, and the standard artefacts come
// out of the root.
func TestXFSInLVMDisk(t *testing.T) {
	img := filepath.Join("..", "..", "testdata", "linux", "xfs", "rhel-disk.raw")
	if !fileExists(img) {
		t.Skip("no RHEL-style disk; run testdata/linux/xfs/gen-rhel.sh")
	}
	c := newCase(t)
	c.ingest(t, img)
	for q, want := range map[string]int64{
		"SELECT COUNT(*) FROM facts WHERE key LIKE 'xfs.p%.volume' AND value LIKE 'XFS (version 5) volume%'":                      2,
		"SELECT COUNT(*) FROM events WHERE source = 'xfs' AND path LIKE '/p%/etc/hostname'":                                       1,
		"SELECT COUNT(*) FROM events WHERE source = 'xfs' AND path LIKE '/p%/vmlinuz-test'":                                       1,
		"SELECT COUNT(*) FROM events WHERE source = 'xfs' AND path LIKE '/p%/var/log/file5.log' AND ts_type LIKE 'deleted xfs %'": 1,
	} {
		if n := c.count(t, q); n < want {
			t.Errorf("%d, want %d: %s", n, want, q)
		}
	}
	e := c.byName(t, "rhel-disk.raw")
	kids, err := c.in.Extract(&e, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, k := range kids {
		got = append(got, strings.TrimPrefix(k.Origin, e.Origin+"!"))
	}
	sort.Strings(got)
	if s := strings.Join(got, "\n"); !strings.Contains(s, "/etc (Linux system details written by Atropos)") || !strings.Contains(s, "/etc/passwd") {
		t.Errorf("copied out:\n%s", s)
	}
	if n := c.count(t, "SELECT COUNT(*) FROM facts WHERE key = 'linux.hostname' AND value = 'rhelhost'"); n == 0 {
		t.Error("no host name fact")
	}
	c.verifyOK(t)
}
