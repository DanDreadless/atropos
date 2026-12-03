package ingest

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A parser that keeps reporting progress is not stopped by the time limit,
// however long it takes in all; one that stops reporting is.
func TestTimeLimitRunsFromTheLastProgress(t *testing.T) {
	c := newCase(t)
	c.isolate(t, "atropos-progress")
	c.in.ParseTimeout = 400 * time.Millisecond
	var seen []string
	c.in.OnProgress = func(_, what string) { seen = append(seen, what) }
	c.ingest(t, filepath.Join(corpus(t), "app.log"))
	e := c.byName(t, "app.log")
	if strings.Contains(e.Notes, "time limit") || e.Status == "failed" {
		t.Errorf("stopped while reporting progress: %s (%s)", e.Status, e.Notes)
	}
	if len(seen) != 12 || seen[11] != "step 12 of 12" {
		t.Errorf("progress seen: %v", seen)
	}

	c = newCase(t)
	c.isolate(t, "atropos-progress-then-hang")
	c.in.ParseTimeout = 400 * time.Millisecond
	start := time.Now()
	c.ingest(t, filepath.Join(corpus(t), "app.log"))
	if e := c.byName(t, "app.log"); !strings.Contains(e.Notes, "time limit of 400ms without finishing or reporting progress") {
		t.Errorf("a parser that stopped reporting: %s", e.Notes)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("held for %s", d)
	}
}

// An E01 image is read again and compared with its stored hash on demand,
// in this process or a worker, without a new parse run: the outcome is a
// fact and an audit entry, and the case still verifies. A later segment is
// refused, as is anything that is not an E01 image.
func TestVerifyImageAgain(t *testing.T) {
	for _, mode := range []string{"in-process", "isolated"} {
		t.Run(mode, func(t *testing.T) {
			c := newCase(t)
			if mode == "isolated" {
				c.isolate(t, "atropos-worker")
			}
			c.ingest(t, e01Files(t)...)
			first, second := c.byName(t, "zulu.bin"), c.byName(t, "alpha.bin")
			runs := c.count(t, `SELECT count(*) FROM runs`)
			progress := 0
			c.in.OnProgress = func(string, string) { progress++ }
			words, err := c.in.VerifyImage(&first)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(words, "verified again: ") || !strings.Contains(words, "in 3 segment file(s)") {
				t.Errorf("%s", words)
			}
			if c.fact("ewf.verified_again") != "yes" || progress == 0 {
				t.Errorf("fact %q, %d progress reports", c.fact("ewf.verified_again"), progress)
			}
			if c.count(t, `SELECT count(*) FROM runs`) != runs {
				t.Error("verifying again made a parse run")
			}
			if c.count(t, `SELECT count(*) FROM audit WHERE action='image.verified_again'`) != 1 {
				t.Error("not in the audit log")
			}
			if _, err := c.in.VerifyImage(&second); err == nil || !strings.Contains(err.Error(), "verify the image from its first segment") {
				t.Errorf("a later segment: %v", err)
			}
			c.verifyOK(t)
		})
	}
	c := newCase(t)
	c.ingest(t, filepath.Join(corpus(t), "app.log"))
	e := c.byName(t, "app.log")
	if _, err := c.in.VerifyImage(&e); err == nil || !strings.Contains(err.Error(), "not an E01 image") {
		t.Errorf("not an image: %v", err)
	}
}

func (c *testCase) count(t *testing.T, q string) int64 {
	t.Helper()
	var n int64
	if err := c.s.RawWriter().QueryRow(q).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
