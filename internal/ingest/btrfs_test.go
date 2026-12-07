package ingest

import (
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/analysis"
)

// A Btrfs volume made by the kernel (testdata/linux/btrfs/gen.sh), through
// ingest: its names in every subvolume on the timeline as source btrfs,
// the snapshot's unchanged files left off, deleted names from old copies
// of the tree, the download address and capabilities in the fields, and the
// file deleted while open copied out of <orphan files> with its hash.
func TestBtrfsThroughIngest(t *testing.T) {
	img := filepath.Join("..", "..", "testdata", "linux", "btrfs", "main.btrfs")
	if !fileExists(img) {
		t.Skip("no Btrfs samples; run testdata/linux/btrfs/gen.sh through vm.sh")
	}
	for _, mode := range []string{"in-process", "isolated"} {
		t.Run(mode, func(t *testing.T) {
			c := newCase(t)
			if mode == "isolated" {
				c.isolate(t, "atropos-worker")
			}
			c.ingest(t, img)
			for q, want := range map[string][2]int64{
				"SELECT COUNT(*) FROM events WHERE source = 'btrfs' AND path = '/@/ping-copy' AND fields LIKE '%cap_setuid%'":                            {1, 99},
				"SELECT COUNT(*) FROM events WHERE source = 'btrfs' AND path = '/@home/alice/Downloads/tool' AND ts_type = 'download recorded on file'":  {1, 1},
				"SELECT COUNT(*) FROM events WHERE source = 'btrfs' AND path = '/@/block/doomed-7.txt' AND ts_type LIKE 'deleted btrfs %'":               {1, 99},
				"SELECT COUNT(*) FROM events WHERE source = 'btrfs' AND path = '/@/gone/sub/deep.txt' AND fields LIKE '%recovered_from_old_tree%'":       {1, 99},
				"SELECT COUNT(*) FROM events WHERE source = 'btrfs' AND path LIKE '/<orphan files>/subvolume %' AND message LIKE '%It was /@/held.txt%'": {1, 99},
				"SELECT COUNT(*) FROM events WHERE source = 'btrfs' AND path = '/.snapshots/1/changed.txt'":                                              {1, 99},
				"SELECT COUNT(*) FROM events WHERE source = 'btrfs' AND path = '/.snapshots/1/etc/passwd'":                                               {0, 0},
				"SELECT COUNT(*) FROM facts WHERE key = 'btrfs.volume' AND value LIKE 'Btrfs volume \"main\"%'":                                          {1, 1},
			} {
				if n := c.count(t, q); n < want[0] || n > want[1] {
					t.Errorf("%d, want %d to %d: %s", n, want[0], want[1], q)
				}
			}
			rep, err := analysis.Anomalies(c.s)
			if err != nil {
				t.Fatal(err)
			}
			caps := 0
			for _, a := range rep.Findings {
				if a.Kind == "privileged-file-capability" && a.Subject == "/@/ping-copy" {
					caps++
				}
			}
			if caps != 1 {
				t.Errorf("%d capability findings", caps)
			}
			e := c.byName(t, "main.btrfs")
			kids, err := c.in.Extract(&e, []string{"/<orphan files>"}, false)
			if err != nil || len(kids) != 1 {
				t.Fatalf("%v, %d children", err, len(kids))
			}
			if want := readTrim(t, filepath.Join("..", "..", "testdata", "linux", "btrfs", "main.held.sha")); kids[0].SHA256 != want {
				t.Errorf("child %s, want %s", kids[0].SHA256, want)
			}
			c.verifyOK(t)
		})
	}
}

// A Fedora-style disk: the standard artefacts come out of the root
// subvolume, and the volume reaches the timeline.
func TestBtrfsDiskThroughIngest(t *testing.T) {
	img := filepath.Join("..", "..", "testdata", "linux", "btrfs", "disk.raw")
	if !fileExists(img) {
		t.Skip("no Btrfs disk; run testdata/linux/btrfs/gen.sh through vm.sh")
	}
	c := newCase(t)
	c.ingest(t, img)
	if n := c.count(t, "SELECT COUNT(*) FROM events WHERE source = 'btrfs' AND path = '/p2/root/var/log/messages'"); n == 0 {
		t.Error("no events for the root subvolume")
	}
	e := c.byName(t, "disk.raw")
	kids, err := c.in.Extract(&e, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, k := range kids {
		got = append(got, strings.TrimPrefix(k.Origin, e.Origin+"!"))
	}
	sort.Strings(got)
	if s := strings.Join(got, "\n"); !strings.Contains(s, "/p2/root/etc/passwd") || !strings.Contains(s, "/p2/root/etc (Linux system details written by Atropos)") {
		t.Errorf("copied out:\n%s", s)
	}
	if n := c.count(t, "SELECT COUNT(*) FROM facts WHERE key = 'linux.hostname' AND value = 'fedora-box'"); n == 0 {
		t.Error("no host name fact")
	}
	c.verifyOK(t)
}
