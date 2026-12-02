package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/store"
)

// ingest --detail states the host's details before the files are read, so
// its time zone applies to them; a key that is not a host field is refused
// before anything is added to the case.
func TestIngestDetails(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "atropos-test.exe")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	logFile := filepath.Join(dir, "app.log")
	os.WriteFile(logFile, []byte("2024-07-15 12:00:00 local entry\n"), 0o600)
	caseDir := filepath.Join(dir, "case")
	run := func(args ...string) (string, error) {
		out, err := exec.Command(bin, append([]string{"ingest", "--case", caseDir, "--examiner", "tester"}, args...)...).CombinedOutput()
		return string(out), err
	}
	if out, err := run("--host", "WS-1", "--detail", "time_zone=Asia/Tokyo", "--detail", "clock_offset=3 minutes ahead", logFile); err != nil {
		t.Fatalf("ingest: %v\n%s", err, out)
	}
	if out, err := run("--host", "WS-2", "--detail", "nosuchkey=1", logFile); err == nil || !strings.Contains(out, "KEY one of the host fields") {
		t.Errorf("a mistyped key: err %v, %s", err, out)
	}
	if out, err := run("--detail", "time_zone=UTC", logFile); err == nil || !strings.Contains(out, "--detail describes the host named by --host") {
		t.Errorf("--detail without --host: err %v, %s", err, out)
	}
	s, err := store.Open(filepath.Join(caseDir, "case.db"), "tester")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	d, err := s.Details()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, h := range d.Hosts {
		names = append(names, h.Name)
		if h.Name == "WS-1" && (h.Values["time_zone"].Value != "Asia/Tokyo" || h.Values["clock_offset"].Value != "3 minutes ahead") {
			t.Errorf("WS-1's details %+v", h.Values)
		}
	}
	if strings.Join(names, " ") != "WS-1" {
		t.Errorf("hosts %v: the refused ingest added one", names)
	}
	rows, err := s.Search(store.Query{Text: "local entry"})
	if err != nil || len(rows) != 1 || rows[0].Host != "WS-1" || rows[0].TZName != "Asia/Tokyo" {
		t.Errorf("event: %+v (%v)", rows, err)
	}
}
