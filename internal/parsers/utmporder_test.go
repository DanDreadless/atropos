package parsers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/utmp"
)

func orderEvents(r result) []string {
	var out []string
	for _, e := range r.events {
		if e.Type == "login-record-out-of-order" || e.Type == "login-records-zeroed" {
			out = append(out, e.Type+" "+e.Ref+" "+utc(e))
		}
	}
	return out
}

func TestLoginRecordOrder(t *testing.T) {
	for _, size := range []int{384, 400} {
		rec := func(typ int, pid int32, line, id, user, when string) []byte {
			return utmpRec(size, typ, pid, line, id, user, "", when, "")
		}
		var b []byte
		add := func(r ...[]byte) {
			for _, x := range r {
				b = append(b, x...)
			}
		}
		add(
			rec(utmp.BootTime, 0, "~", "~~", "reboot", "2026-11-20T08:00:00Z"),        // 0
			rec(utmp.UserProcess, 10, "pts/0", "ts/0", "dan", "2026-11-20T09:00:00Z"), // 1
			rec(utmp.DeadProcess, 10, "pts/0", "ts/0", "", "2026-11-20T09:30:00Z"),    // 2
			rec(utmp.UserProcess, 11, "pts/0", "ts/0", "dan", "2026-11-20T09:29:30Z"), // 3: 30 s back, within the slack
			make([]byte, size), // 4: zeroed
			rec(utmp.DeadProcess, 11, "pts/0", "ts/0", "", "2026-11-20T10:00:00Z"),    // 5
			rec(utmp.UserProcess, 12, "pts/1", "ts/1", "eve", "2026-11-20T08:30:00Z"), // 6: 90 minutes back
			rec(utmp.OldTime, 0, "|", "", "", "2026-11-20T10:10:00Z"),                 // 7
			rec(utmp.NewTime, 0, "{", "", "", "2026-11-20T09:10:00Z"),                 // 8: the clock put back, and recorded
			rec(utmp.UserProcess, 13, "pts/2", "ts/2", "dan", "2026-11-20T09:15:00Z"), // 9
			rec(utmp.BootTime, 0, "~", "~~", "reboot", "2026-11-20T07:00:00Z"),        // 10: a boot from a stale saved time
			rec(utmp.UserProcess, 14, "pts/0", "ts/0", "dan", "2026-11-20T07:05:00Z"), // 11
			make([]byte, size), make([]byte, size), // 12, 13: zeros at the end
		)
		r := run(t, write(t, "wtmp", b), nil)
		if r.err != nil {
			t.Fatal(r.err)
		}
		want := []string{
			"login-records-zeroed records 4 to 4 at offset " + map[int]string{384: "1536", 400: "1600"}[size] + " 2026-11-20T09:29:30Z",
			"login-record-out-of-order record 6 at offset " + map[int]string{384: "2304", 400: "2400"}[size] + " 2026-11-20T08:30:00Z",
		}
		if got := orderEvents(r); strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("%d:\n%s\nwant\n%s", size, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		if !strings.Contains(strings.Join(r.notes, "\n"), "ends with 2 records of zeros") {
			t.Errorf("%d: notes %v", size, r.notes)
		}
	}
}

// utmp keeps one slot per terminal: slots in any order and free slots of
// zeros are what it is, so nothing is reported.
func TestLoginRecordOrderNotForUtmp(t *testing.T) {
	var b []byte
	for _, r := range [][]byte{
		utmpRec(384, utmp.BootTime, 0, "~", "~~", "reboot", "", "2026-11-20T08:00:00Z", ""),
		utmpRec(384, utmp.UserProcess, 30, "pts/3", "ts/3", "dan", "", "2026-11-20T12:00:00Z", ""),
		make([]byte, 384),
		utmpRec(384, utmp.DeadProcess, 20, "pts/1", "ts/1", "", "", "2026-11-20T09:00:00Z", ""),
		utmpRec(384, utmp.UserProcess, 40, "pts/0", "ts/0", "eve", "", "2026-11-20T10:00:00Z", ""),
	} {
		b = append(b, r...)
	}
	r := run(t, write(t, "utmp", b), nil)
	if got := orderEvents(r); len(got) != 0 || r.facts["linux_logins.append_only"] != "" {
		t.Errorf("%v %v", got, r.facts)
	}
}

// Real wtmp files from x86-64 and ARM64, a utmpdump round trip, one with a
// record moved to the end with utmpdump and one with a record overwritten
// by dd (testdata/linux/wtmp-edit/gen.sh).
func TestLoginRecordOrderReal(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata", "linux")
	for name, want := range map[string]string{
		"wtmp-amd64": "", "wtmp-arm64": "", "wtmp-edit/wtmp-roundtrip": "",
		"wtmp-edit/wtmp-moved":  "login-record-out-of-order record 187",
		"wtmp-edit/wtmp-zeroed": "login-records-zeroed records 3 to 3",
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if _, err := os.Stat(p); err != nil {
			t.Skip("no wtmp samples in testdata/linux")
		}
		r := run(t, p, nil)
		got := orderEvents(r)
		switch {
		case want == "" && len(got) != 0, want != "" && (len(got) != 1 || !strings.HasPrefix(got[0], want)):
			t.Errorf("%s: %v, want %q", name, got, want)
		}
	}
}
