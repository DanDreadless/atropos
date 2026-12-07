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

// Property lists through ingest, in-process and in the worker: Safari's
// downloads and an install history on the timeline, and a launchd job that
// runs a program from /Users/Shared reported, while one that runs a system
// program is not.
func TestPlistThroughIngest(t *testing.T) {
	const head = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">`
	files := map[string]string{
		"com.example.agent.plist": head + `<dict><key>Label</key><string>com.example.agent</string><key>ProgramArguments</key>
			<array><string>/Users/Shared/.cache/agent</string></array><key>RunAtLoad</key><true/></dict></plist>`,
		"com.apple.cron.plist": head + `<dict><key>Label</key><string>com.vix.cron</string><key>Program</key><string>/usr/sbin/cron</string></dict></plist>`,
		"InstallHistory.plist": head + `<array><dict><key>date</key><date>2024-01-02T03:04:05Z</date><key>displayName</key><string>Tool</string>
			<key>processName</key><string>installer</string></dict></array></plist>`,
	}
	for _, mode := range []string{"in-process", "isolated"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			c := newCase(t)
			if mode == "isolated" {
				c.isolate(t, "atropos-worker")
			}
			batch, _ := c.s.NextBatch()
			var evs []*store.Evidence
			for name, body := range files {
				p := filepath.Join(dir, name)
				if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				e, err := c.in.IntakePath(batch, p)
				if err != nil {
					t.Fatal(err)
				}
				evs = append(evs, e)
			}
			c.in.Process(evs)
			for q, want := range map[string]int64{
				"SELECT COUNT(*) FROM evidence WHERE kind = 'property-list'":                                                3,
				"SELECT COUNT(*) FROM events WHERE source = 'install-history' AND ts_type = 'software-installed'":           1,
				"SELECT COUNT(*) FROM facts WHERE key = 'macos.launchd_program' AND value = '/Users/Shared/.cache/agent'":   1,
				"SELECT COUNT(*) FROM facts WHERE key = 'macos.launchd_job' AND value LIKE 'com.vix.cron: /usr/sbin/cron%'": 1,
			} {
				if n := c.count(t, q); n != want {
					t.Errorf("%d, want %d: %s", n, want, q)
				}
			}
			rep, err := analysis.Anomalies(c.s)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, a := range rep.Findings {
				if a.Kind == analysis.AnomPersistence {
					got = append(got, a.Subject+" in "+a.Evidence)
				}
			}
			sort.Strings(got)
			if s := strings.Join(got, "\n"); s != "/Users/Shared/.cache/agent in com.example.agent.plist" {
				t.Errorf("findings:\n%s", s)
			}
			c.verifyOK(t)
		})
	}
	img := filepath.Join("..", "..", "testdata", "macos", "plist", "Downloads.plist")
	if !fileExists(img) {
		t.Skip("no plist samples; run scripts/fetch-testdata.sh")
	}
	c := newCase(t)
	c.ingest(t, img)
	if n := c.count(t, "SELECT COUNT(*) FROM events WHERE source = 'browser' AND ts_type IN ('download-started', 'download-finished')"); n != 8 {
		t.Errorf("%d download events", n)
	}
}
