package store

import (
	"strings"
	"testing"
)

// Counts are kept between searches, and every change to the case that can
// change a count is seen at once: a kept answer is never served stale.
func TestKeptCountsFollowTheCase(t *testing.T) {
	s := open(t)
	eventID, _ := seed(t, s)
	count := func(text string) int64 {
		t.Helper()
		sum, err := s.Summarise(Query{Text: text}, 10)
		if err != nil {
			t.Fatal(err)
		}
		f, err := s.FacetsFor(Query{Text: text})
		if err != nil {
			t.Fatal(err)
		}
		var n int64
		for _, v := range f["source"] {
			n += v
		}
		if n != sum.Count {
			t.Fatalf("%q: facets %d, summary %d", text, n, sum.Count)
		}
		return sum.Count
	}
	if count("") != 3 || count("tag:later") != 0 || count("delta") != 0 {
		t.Fatal("seeded counts")
	}
	if len(s.memo.vals) == 0 {
		t.Fatal("nothing was kept")
	}
	// A tag.
	if _, err := s.TagEvents("later", []int64{eventID}, "test"); err != nil {
		t.Fatal(err)
	}
	if n := count("tag:later"); n != 1 {
		t.Errorf("after tagging: %d", n)
	}
	// Events added by a new item's run, counted while the run is going.
	e := &Evidence{SHA256: strings.Repeat("b", 64), SHA1: "s", MD5: "m", Size: 1, Name: "b.log", Origin: "/x/b.log", BatchID: 2, Kind: "text", DetectReason: "test"}
	if err := s.AddEvidence(e); err != nil {
		t.Fatal(err)
	}
	run, err := s.BeginRun(e.ID, "text-log", "1", "")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < batchSize+1; i++ { // more than one batch, so some are written before Finish
		if err := run.Add(Event{TSUTC: int64(1700000100+i) * 1e9, TSType: "logged", TZSource: "native-utc", MACB: "....", Category: "log", Source: "log", Message: "delta", RecordRef: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	if n := count("delta"); n != batchSize {
		t.Errorf("during the run: %d", n)
	}
	if _, err := run.Finish("parsed", ""); err != nil {
		t.Fatal(err)
	}
	if n := count("delta"); n != batchSize+1 {
		t.Errorf("after the run: %d", n)
	}
	// Excluded, then included again.
	if err := s.SetExcluded(e.ID, true, "test"); err != nil {
		t.Fatal(err)
	}
	if n := count(""); n != 3 {
		t.Errorf("excluded: %d", n)
	}
	if err := s.SetExcluded(e.ID, false, ""); err != nil {
		t.Fatal(err)
	}
	if n := count(""); n != batchSize+4 {
		t.Errorf("included again: %d", n)
	}
}
