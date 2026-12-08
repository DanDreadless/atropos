package parsers

import (
	"fmt"
	"strings"
	"testing"
)

func trailRecords(n int, at string) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"eventVersion":"1.08","eventTime":"%s","eventSource":"s3.amazonaws.com","eventName":"GetObject%d","sourceIPAddress":"198.51.100.%d","recipientAccountId":"111111111111"}`, at, i, i%250)
	}
	return b.String()
}

// An object wrapping its records is read one record at a time, whatever its
// size: past the limit for reading an object whole, which used to leave it
// unread.
func TestJSONWrapperStreamed(t *testing.T) {
	old := maxWholeJSON
	maxWholeJSON = 1 << 10
	defer func() { maxWholeJSON = old }()
	doc := `{"Records":[` + trailRecords(200, "2022-06-30T21:00:00Z") + `]}`
	res := cloudRun(t, "big.json", doc)
	if res.err != nil || len(res.events) != 200 || len(res.warns) > 0 {
		t.Fatalf("%d events, %v %v", len(res.events), res.err, res.warns)
	}
	if e := res.events[199]; e.Ref != "record 200" || e.Type != "GetObject199" || e.Source != "cloudtrail" {
		t.Errorf("%+v", e)
	}
	if res.facts["json.records"] != "Records" {
		t.Errorf("facts %v", res.facts)
	}
}

// The records are the array with the most objects, the first in the file
// when two have as many: never Go's map order, which differs run to run.
func TestJSONWrapperChoice(t *testing.T) {
	a := `"a":[` + trailRecords(3, "2022-01-01T00:00:00Z") + `]`
	b := `"b":[` + trailRecords(3, "2023-01-01T00:00:00Z") + `]`
	c := `"c":[` + trailRecords(2, "2024-01-01T00:00:00Z") + `]`
	for _, tc := range []struct{ doc, want string }{
		{`{"meta":{"x":[1,2]},` + a + `,` + b + `}`, "2022"},
		{`{` + b + `,` + a + `,"n":5}`, "2023"},
		{`{` + c + `,"skip":[1,2,3,4,{"y":1}],` + b + `}`, "2023"},
	} {
		for round := 0; round < 20; round++ {
			res := cloudRun(t, "w.json", tc.doc)
			if len(res.events) == 0 || !strings.HasPrefix(utc(res.events[0]), tc.want) {
				t.Fatalf("%s: %+v %v", tc.doc[:20], res.events, res.err)
			}
		}
	}
	// An array of objects inside a record that is itself one of those
	// read is not a wrapper: a Workspace activity's events, a unified
	// audit log record's parameters.
	res := cloudRun(t, "ws.json", wsLogin)
	if len(res.events) != 1 || res.events[0].Type != "sign-in" {
		t.Errorf("workspace activity: %+v %v", res.events, res.err)
	}
	// Several documents one after another: wrappers joined end to end
	// (zcat of a trail's files), records as jq prints them by default (over
	// several lines each), and wrappers one per line, as JSON lines.
	two := `{"Records":[` + trailRecords(2, "2022-01-01T00:00:00Z") + `]}` + "\n" + `{"Records":[` + trailRecords(2, "2022-01-02T00:00:00Z") + `]}` + "\n"
	jq := strings.ReplaceAll(strings.ReplaceAll(trailRecords(3, "2022-01-03T00:00:00Z"), "},{", "}\n{"), `,"`, ",\n  \"")
	for _, tc := range []struct {
		name, doc string
		refs      []string
	}{
		{"joined", strings.ReplaceAll(two, `[{`, "[\n{"), []string{"record 1", "record 2", "record 3", "record 4"}},
		{"jq", jq + "\n", []string{"record 1", "record 2", "record 3"}},
		{"lines", two, []string{"line 1 record 1", "line 1 record 2", "line 2 record 1", "line 2 record 2"}},
	} {
		res := cloudRun(t, tc.name+".json", tc.doc)
		var refs []string
		for _, e := range res.events {
			refs = append(refs, e.Ref)
			if e.Source != "cloudtrail" {
				t.Errorf("%s: %+v", tc.name, e)
			}
		}
		if strings.Join(refs, "|") != strings.Join(tc.refs, "|") || len(res.warns) > 0 {
			t.Errorf("%s: %v %v %v", tc.name, refs, res.err, res.warns)
		}
	}
	// A record with a time of its own is a record, whatever arrays it holds.
	res = cloudRun(t, "rec.json", `{"timestamp":"2024-05-01T10:00:00Z","msg":"backup done","files":[{"name":"a"},{"name":"b"}]}`)
	if len(res.events) != 1 || res.events[0].Message != "backup done" {
		t.Errorf("dated record: %+v", res.events)
	}
}

// A wrapper cut short keeps the records before the cut, and says so.
func TestJSONWrapperCut(t *testing.T) {
	doc := `{"Records":[` + trailRecords(5, "2022-06-30T21:00:00Z") + `]}`
	cut := doc[:strings.Index(doc, `"GetObject4"`)]
	res := cloudRun(t, "cut.json", cut)
	if len(res.events) != 4 || len(res.warns) != 1 || !strings.Contains(res.warns[0], "could not be read past record 4") {
		t.Errorf("%d events, %v %v", len(res.events), res.err, res.warns)
	}
	// Cut after the records: they are all read, with a warning.
	res = cloudRun(t, "cut2.json", doc[:len(doc)-1]+`,"next`)
	if len(res.events) != 5 || len(res.warns) != 1 || !strings.Contains(res.warns[0], "could not be read past record 5") {
		t.Errorf("%d events, %v %v", len(res.events), res.err, res.warns)
	}
	// Nesting deep enough to exhaust a recursive reader.
	deep := `{"x":` + strings.Repeat("[", 200000) + strings.Repeat("]", 200000) + `,"Records":[` + trailRecords(1, "2022-06-30T21:00:00Z") + `]}`
	cloudRun(t, "deep.json", deep)
}
