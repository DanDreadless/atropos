package store

import (
	"fmt"
	"strings"
	"testing"
)

// A page of a word search is found either by walking the timeline and
// asking each event whether it holds the words (a bare word turned into the
// words it begins), or by gathering the matches first. The two give the
// same pages, whatever else the search says.
func TestWordSearchWaysAgree(t *testing.T) {
	s := open(t)
	e := &Evidence{SHA256: strings.Repeat("c", 64), SHA1: "s", MD5: "m", Size: 1, Name: "c.log", Origin: "/x/c.log", BatchID: 1, Kind: "text", DetectReason: "test"}
	if err := s.AddEvidence(e); err != nil {
		t.Fatal(err)
	}
	run, err := s.BeginRun(e.ID, "text-log", "1", "")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30000; i++ {
		msg := []string{"common entry", "Commonly seen", "COMMONS entry"}[i%3]
		if i%7 == 0 {
			msg += " sevens"
		}
		if i%1000 == 3 {
			msg += " rare"
		}
		if i%3 != 1 {
			msg += " svc-backup.log" // 20,000 events
		}
		// Times repeat, so the order falls to the id within a time.
		if err := run.Add(Event{TSUTC: int64(1700000000+(i*7919)%10000) * 1e9, TSType: "logged", TZSource: "native-utc", MACB: "....", Category: "log", Source: "log",
			Host: []string{"A", "B", "C"}[i%3], Message: msg, RecordRef: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := run.Finish("parsed", ""); err != nil {
		t.Fatal(err)
	}
	ids := func(q Query) string {
		var all []string
		for page := 0; page < 3; page++ {
			rows, err := s.Search(q)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) == 0 {
				break
			}
			for _, r := range rows {
				all = append(all, fmt.Sprint(r.ID))
			}
			q.AfterTS, q.AfterID = rows[len(rows)-1].TSUTC, rows[len(rows)-1].ID
		}
		return strings.Join(all, ",")
	}
	for _, c := range []struct {
		q    Query
		walk bool
	}{
		{Query{Text: "common", Limit: 500}, true}, // common, commonly, commons
		{Query{Text: "COMM", Limit: 500, Desc: true}, true},
		{Query{Text: `"common"`, Limit: 500}, false}, // 10,000 events: not common enough
		{Query{Text: "comm host:B", Limit: 300}, true},
		{Query{Text: "common -sevens", Limit: 400}, true},
		{Query{Text: "entry comm", Limit: 500, Desc: true}, true},
		{Query{Text: "comm", Limit: 500, From: 1700005000 * 1e9, To: 1700006000 * 1e9}, true},
		{Query{Text: "rare", Limit: 10}, false},
		{Query{Text: "c", Limit: 100}, false}, // also begins the host "c": walked or not, the same
		{Query{Text: "comm-x", Limit: 100}, false},
		{Query{Text: "common-entry", Limit: 500}, false}, // 10,000 events: "common entry", not "COMMONS entry"
		{Query{Text: "commons.ent", Limit: 500, Desc: true}, false},
		{Query{Text: "comm entry-", Limit: 300}, false},
		{Query{Text: "svc-back", Limit: 500}, true},
		{Query{Text: "SVC-BACKUP.L host:C", Limit: 300, Desc: true}, true},
		{Query{Text: `"svc-backup.log"`, Limit: 500}, true},
		{Query{Text: "svc-backup.log -sevens comm", Limit: 400}, true},
	} {
		s.noWalk = false
		before := s.walks.Load()
		walked := ids(c.q)
		used := s.walks.Load() - before
		s.noWalk = true
		gathered := ids(c.q)
		if walked != gathered {
			t.Errorf("%+v: the two ways differ (%d and %d bytes)", c.q, len(walked), len(gathered))
		}
		if (used > 0) != c.walk && c.q.Text != "c" {
			t.Errorf("%+v: walked %d pages, want walking %v", c.q, used, c.walk)
		}
	}
}

// A bare word is turned into the words in the index that begin with it,
// and so is the last word of a phrase; the words before it stay as they are.
func TestExpandWords(t *testing.T) {
	s := open(t)
	seed(t, s) // "alpha powershell.exe started", "beta logon by dan", "gamma $MFT touched"
	for in, want := range map[string]string{
		`"pow"*`:  `("powershell")`,
		`"POW"*`:  `("powershell")`,
		`"$mf"*`:  `("$mft")`,
		`"beta"`:  `"beta"`,
		`"zzz"*`:  "",
		`"café"*`: "",
		// Punctuation separates words: the last one typed is the prefix.
		`"powershell.e"*`:     `("powershell exe")`,
		`"POWERSHELL-EXE"`:    `"powershell exe"`,
		`"logon by d"*`:       `("logon by dan")`,
		`"by d"*`:             `("by dan")`,
		`"powershell."*`:      "",
		`"x y z q r s t u v"`: "",
	} {
		got, _, ok := s.expand(in)
		if !ok {
			got = ""
		}
		if got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}
