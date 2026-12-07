package parsers

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/DanDreadless/atropos/internal/detect"
	pt "github.com/DanDreadless/atropos/internal/plist/plisttest"
)

func sorted(s []string) []string {
	sort.Strings(s)
	return s
}

func byType(r result) map[string][]Event {
	m := map[string][]Event{}
	for _, e := range r.events {
		m[e.Type] = append(m[e.Type], e)
	}
	return m
}

// A list's dates go on the timeline with their key paths and the values
// beside them; a list kept as data inside it is read too; Apple's "never"
// dates are left off and counted, and its zero date is marked.
func TestPlistDates(t *testing.T) {
	when := time.Date(2023, 5, 6, 7, 8, 9, 123456000, time.UTC)
	inner := pt.Binary(pt.D("LastSeen", pt.Date(when.Add(time.Hour))))
	b := pt.Binary(pt.D(
		"RememberedNetworks", pt.Array{pt.D("SSIDString", "cafe-wifi", "SecurityType", "Open", "LastConnected", pt.Date(when), "Count", 3)},
		"Blob", inner,
		"Never", pt.Date(time.Date(4001, 1, 1, 0, 0, 0, 0, time.UTC)),
		"Unset", pt.Date(time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)),
	))
	r := run(t, write(t, "prefs", b), func(c *Context) { c.Origin = `/Users/alice/Library/Preferences/x` })
	if r.err != nil {
		t.Fatal(r.err)
	}
	ev := byType(r)["plist-date"]
	if len(ev) != 3 {
		t.Fatalf("%d events: %+v", len(ev), r.events)
	}
	e := ev[0]
	if e.Path != "/RememberedNetworks[0]/LastConnected" || utc(e) != "2023-05-06T07:08:09.123456Z" || e.Source != "plist" || e.Category != CatLog ||
		e.User != "alice" || e.MACB != "" || !strings.Contains(e.Message, `SSIDString "cafe-wifi"`) {
		t.Errorf("event: %+v", e)
	}
	ctx := e.Fields["context"].(map[string]any)
	if ctx["SSIDString"] != "cafe-wifi" || ctx["Count"] != "3" || e.Fields["user_from"] == nil || !strings.Contains(e.Stamp.Raw, "Mac absolute time 705049689.123456") {
		t.Errorf("fields: %+v raw %q", e.Fields, e.Stamp.Raw)
	}
	if ev[1].Path != "/Blob (embedded list)/LastSeen" || utc(ev[1]) != "2023-05-06T08:08:09.123456Z" {
		t.Errorf("embedded: %+v", ev[1])
	}
	if ev[2].Path != "/Unset" || ev[2].Fields["unset_value"] == nil {
		t.Errorf("unset: %+v", ev[2])
	}
	notes := strings.Join(r.notes, "\n")
	if !strings.Contains(notes, "1 dates before 1980 or after 2100") || !strings.Contains(notes, "1 dates are exactly 1 January 2001") {
		t.Errorf("notes: %v", r.notes)
	}
	if !strings.Contains(r.text, `/RememberedNetworks[0]/SSIDString = "cafe-wifi"`) || !strings.Contains(r.text, "/Never = Mac absolute time") {
		t.Errorf("text:\n%s", r.text)
	}
	// The same input gives the same output.
	again := run(t, write(t, "prefs", b), func(c *Context) { c.Origin = `/Users/alice/Library/Preferences/x` })
	if !reflect.DeepEqual(again.events, r.events) || again.text != r.text {
		t.Error("not deterministic")
	}
}

// Lists recognised by their shape, never their names.
func TestPlistMeanings(t *testing.T) {
	xml := func(body string) []byte {
		return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">` + body + "</plist>\n")
	}
	// Install history.
	r := run(t, write(t, "a", xml(`<array><dict><key>date</key><date>2024-01-02T03:04:05Z</date><key>displayName</key><string>Tool</string>
		<key>displayVersion</key><string>1.2</string><key>processName</key><string>installer</string>
		<key>packageIdentifiers</key><array><string>com.example.tool</string></array></dict></array>`)), nil)
	if ev := byType(r)["software-installed"]; len(ev) != 1 || utc(ev[0]) != "2024-01-02T03:04:05Z" || ev[0].Message != "Installed Tool 1.2 by installer (1 package)" ||
		ev[0].Source != "install-history" || len(r.events) != 1 {
		t.Errorf("install: %+v", r.events)
	}
	// Safari downloads.
	added := time.Date(2022, 12, 14, 18, 39, 23, 76410000, time.UTC)
	r = run(t, write(t, "b", pt.Binary(pt.D("DownloadHistory", pt.Array{pt.D(
		"DownloadEntryURL", "https://example.org/f.pdf", "DownloadEntryPath", "/Users/me/Downloads/f.pdf",
		"DownloadEntryProgressTotalToLoad", 187453, "DownloadEntryProgressBytesSoFar", 187453,
		"DownloadEntryDateAddedKey", pt.Date(added), "DownloadEntryDateFinishedKey", pt.Date(added.Add(92471*time.Microsecond)),
		"DownloadEntryIdentifier", "577F7102")}))), nil)
	ev := byType(r)
	if len(r.events) != 2 || len(ev["download-started"]) != 1 || len(ev["download-finished"]) != 1 {
		t.Fatalf("downloads: %+v", r.events)
	}
	s := ev["download-started"][0]
	if s.Source != "browser" || s.Category != CatBrowser || s.Path != "/Users/me/Downloads/f.pdf" || s.Fields["domain"] != "example.org" ||
		s.Fields["size"] != int64(187453) || utc(s) != "2022-12-14T18:39:23.07641Z" || utc(ev["download-finished"][0]) != "2022-12-14T18:39:23.168881Z" {
		t.Errorf("download: %+v", s)
	}
	// Safari's old history, its dates kept as text.
	r = run(t, write(t, "c", pt.Binary(pt.D("WebHistoryFileVersion", 1, "WebHistoryDates", pt.Array{
		pt.D("", "http://example.com/a", "lastVisitedDate", "395010381.4", "title", "A", "visitCount", 2),
		pt.D("", "http://example.com/b", "lastVisitedDate", "not a time"),
	}))), nil)
	if len(r.events) != 1 || r.events[0].Type != "url-last-visited" || utc(r.events[0]) != "2013-07-08T21:06:21.4Z" || r.events[0].Fields["visit_count"] != int64(2) ||
		len(r.warns) != 1 {
		t.Errorf("history: %+v %v", r.events, r.warns)
	}
	// A launchd job: facts, no events.
	r = run(t, write(t, "d", xml(`<dict><key>Label</key><string>com.example.updater</string>
		<key>ProgramArguments</key><array><string>/Users/Shared/.u/agent</string><string>--quiet</string><string>a b</string></array>
		<key>RunAtLoad</key><true/><key>StartInterval</key><integer>600</integer></dict>`)), nil)
	if len(r.events) != 0 || r.facts["macos.launchd_job"] != `com.example.updater: /Users/Shared/.u/agent --quiet "a b" (runs at load (start-up or log-in); every 600 seconds)` ||
		r.facts["macos.launchd_program"] != "/Users/Shared/.u/agent" || r.err != nil {
		t.Errorf("launchd: %v %v %v", r.facts, r.events, r.err)
	}
	// SystemConfiguration's names.
	r = run(t, write(t, "e", xml(`<dict><key>NetworkServices</key><dict/><key>System</key><dict>
		<key>System</key><dict><key>ComputerName</key><string>Alice's MacBook</string><key>HostName</key><string>mbp</string></dict>
		<key>Network</key><dict><key>HostNames</key><dict><key>LocalHostName</key><string>Alices-MacBook</string></dict></dict></dict></dict>`)), nil)
	if r.facts["macos.computer_name"] != "Alice's MacBook" || r.facts["macos.hostname"] != "mbp" || r.facts["macos.local_hostname"] != "Alices-MacBook" {
		t.Errorf("names: %v", r.facts)
	}
	// Login items, and recent items.
	r = run(t, write(t, "f", pt.Binary(pt.D("SessionItems", pt.D("Controller", "CustomListItems", "CustomListItems", pt.Array{pt.D("Name", "Helper", "Alias", []byte{0, 1})}),
		"RecentDocuments", pt.D("CustomListItems", pt.Array{pt.D("Name", "notes.txt")})))), nil)
	if len(r.factList) != 2 || r.factList[0][1] != "Helper" || r.factList[1][1] != "notes.txt" {
		t.Errorf("lists: %v", r.factList)
	}
}

// Public samples from plaso's test data (scripts/fetch-testdata.sh); the
// dates agree with Python's plistlib (scripts/compare/plist.py).
func TestPlistSamples(t *testing.T) {
	dir := sample(t, "macos", "plist")
	want := map[string]struct {
		types string
		first string
	}{
		"Downloads.plist":                     {"bookmark-target-created:5 bookmark-volume-created:5 download-finished:4 download-started:4", "2022-12-14T19:05:26.862793Z"},
		"History.plist":                       {"url-last-visited:18", "2013-07-08T21:06:21.4Z"},
		"InstallHistory.plist":                {"software-installed:7", "2013-11-12T02:59:35Z"},
		"com.apple.airport.preferences.plist": {"plist-date:4", "2013-07-30T00:29:26Z"},
		"com.apple.bluetooth.plist":           {"plist-date:12", "2012-10-19T17:06:31.557044Z"},
		"com.apple.TimeMachine.plist":         {"plist-date:14", "2013-09-14T13:24:11Z"},
		"com.apple.spotlight.plist":           {"plist-date:9", "2013-12-29T15:33:32.00513Z"},
		"com.apple.iPod.plist":                {"plist-date:4", "1995-11-22T18:25:07Z"},
		"NSKeyedArchiver.plist":               {"plist-date:1", "2024-02-12T17:40:49Z"},
		"signed.plist":                        {"plist-date:1", "2024-02-11T10:20:30Z"},
		"com.apple.security.KCN.plist":        {"plist-date:1", "2019-09-16T18:42:44Z"},
		"launchd.plist":                       {"", ""},
		"StartupParameters.plist":             {"", ""},
	}
	for name, w := range want {
		r := run(t, filepath.Join(dir, name), nil)
		if r.err != nil {
			t.Errorf("%s: %v", name, r.err)
			continue
		}
		counts := map[string]int{}
		for _, e := range r.events {
			counts[e.Type]++
		}
		var got []string
		for k, n := range counts {
			got = append(got, fmt.Sprintf("%s:%d", k, n))
		}
		if s := strings.Join(sorted(got), " "); s != w.types {
			t.Errorf("%s: %s, want %s", name, s, w.types)
		}
		if len(r.events) > 0 && utc(r.events[0]) != w.first {
			t.Errorf("%s: first %s, want %s", name, utc(r.events[0]), w.first)
		}
	}
	if r := run(t, filepath.Join(dir, "launchd.plist"), nil); !strings.HasPrefix(r.facts["macos.launchd_job"], "com.foobar.test: /Test --flag arg1 (runs at load") {
		t.Errorf("launchd: %v", r.facts)
	}
	if r := run(t, filepath.Join(dir, "com.apple.loginitems.plist"), nil); r.facts["macos.shared_file_list_item"] != "iTunesHelper" {
		t.Errorf("login items: %v", r.facts)
	}
	if r := run(t, filepath.Join(dir, "signed_truncated.plist"), nil); len(r.events) != 1 || len(r.warns) != 1 {
		t.Errorf("signed_truncated: %d events, %v", len(r.events), r.warns)
	}
	if r := run(t, filepath.Join(dir, "truncated.plist"), nil); r.err == nil {
		t.Error("truncated.plist read")
	}
}

// Damaged lists through the parser: never a panic or a hang.
func TestPlistDamage(t *testing.T) {
	var many pt.Array
	for i := 0; i < 20; i++ {
		many = append(many, pt.D("DownloadEntryURL", "https://example.org/", "DownloadEntryDateAddedKey", pt.Date(time.Unix(1700000000+int64(i), 0)),
			"Blob", pt.Binary(pt.D("x", pt.Date(time.Unix(1700000000, 0))))))
	}
	good := pt.Binary(pt.D("DownloadHistory", many))
	path := filepath.Join(t.TempDir(), "x")
	rng := rand.New(rand.NewSource(3))
	for round := 0; round < 500; round++ {
		b := append([]byte(nil), good...)
		for k := 0; k < 1+rng.Intn(6); k++ {
			b[8+rng.Intn(len(b)-8)] = byte(rng.Intn(256))
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		f, _ := os.Open(path)
		runWith(t, plistParser{}, f, detect.PList, nil)
		f.Close()
	}
}

// A shared file list as macOS 10.13 and later keep recent items and login
// items (.sfl2: an NSKeyedArchiver archive whose items hold bookmark
// data): the bookmark's path is a fact, its dates are events with the key
// path, and the path is in the text.
func TestPlistBookmarkInArchive(t *testing.T) {
	bm := pt.SampleBookmark()
	dict := func(keys, vals []pt.UID) pt.Dict {
		var k, v pt.Array
		for i := range keys {
			k, v = append(k, keys[i]), append(v, vals[i])
		}
		return pt.D("NS.keys", k, "NS.objects", v, "$class", pt.UID(6))
	}
	archive := pt.D("$archiver", "NSKeyedArchiver", "$version", 100000, "$top", pt.D("root", pt.UID(1)),
		"$objects", pt.Array{"$null",
			dict([]pt.UID{2}, []pt.UID{3}),
			"items",
			pt.D("NS.objects", pt.Array{pt.UID(4)}, "$class", pt.UID(7)),
			dict([]pt.UID{5}, []pt.UID{8}),
			"Bookmark",
			pt.D("$classname", "NSDictionary", "$classes", pt.Array{"NSDictionary", "NSObject"}),
			pt.D("$classname", "NSArray", "$classes", pt.Array{"NSArray", "NSObject"}),
			bm,
		})
	r := run(t, write(t, "a.sfl2", pt.Binary(archive)), nil)
	if r.err != nil || len(r.warns) != 0 {
		t.Fatalf("%v %v", r.err, r.warns)
	}
	if r.facts["macos.shared_file_list_item"] != "/Users/dan/Downloads/tool.zip" {
		t.Errorf("facts %v", r.facts)
	}
	got := map[string]string{}
	for _, e := range r.events {
		got[e.Type] = utc(e) + " " + e.Fields["key_path"].(string) + " " + e.Path
	}
	if got["bookmark-target-created"] != "2023-05-06T07:08:09.123456Z /items[0]/Bookmark (bookmark)/target_created /Users/dan/Downloads/tool.zip" ||
		got["bookmark-volume-created"] != "2020-01-01T08:00:00Z /items[0]/Bookmark (bookmark)/volume_created /Users/dan/Downloads/tool.zip" || len(r.events) != 2 {
		t.Errorf("%v", got)
	}
	if !strings.Contains(r.text, "/items[0]/Bookmark (bookmark)/path = /Users/dan/Downloads/tool.zip") {
		t.Errorf("text %q", r.text)
	}
}

// Safari's download records keep a bookmark of the file: its path is on
// each download event.
func TestPlistSafariDownloadBookmark(t *testing.T) {
	r := run(t, sample(t, "macos", "plist", "Downloads.plist"), nil)
	n := 0
	for _, e := range r.events {
		if e.Type == "download-started" && e.Fields["bookmark_path"] == "/Users/me/Downloads/paint.net.4.3.12.install.anycpu.web.zip.download/paint.net.4.3.12.install.anycpu.web.zip" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d download events with the first bookmark's path", n)
	}
}
