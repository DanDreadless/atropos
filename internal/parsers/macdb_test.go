package parsers

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

// plaso's public macOS databases. Every dated row of each was also compared
// with a reading in Python's sqlite3 (scripts/compare/macdb.py, 7 December
// 2026: 190 rows, no differences); here the counts and a few values.
func TestMacDatabaseSamples(t *testing.T) {
	for _, c := range []struct {
		file  string
		types map[string]int
		check func(t *testing.T, r result)
	}{
		{"quarantine.db", map[string]int{"quarantine download-quarantined": 14}, func(t *testing.T, r result) {
			e := r.events[0]
			if utc(e) != "2013-07-08T16:24:27.020743Z" || e.Fields["agent_bundle_id"] != "com.apple.Safari" || e.Fields["origin_url"] != "https://www.google.com/" ||
				e.Message != "Downloaded by Safari: https://dl.google.com/chrome/mac/stable/GGRO/googlechrome.dmg (from the page https://www.google.com/)" {
				t.Errorf("%s %q %v", utc(e), e.Message, e.Fields)
			}
		}},
		{"History.db", map[string]int{"browser url-visited": 25, "browser history-deleted": 6}, func(t *testing.T, r result) {
			var redirected, all, period int
			for _, e := range r.events {
				if e.Category == CatBrowserAuto {
					redirected++
				}
				if e.Type == "history-deleted" {
					if strings.Contains(e.Message, "everything up to this time") {
						all++
					} else {
						period++
					}
				}
			}
			if redirected == 0 || all != 4 || period != 2 {
				t.Errorf("redirected %d, deletions of everything %d, of a period %d", redirected, all, period)
			}
			if e := r.events[0]; utc(e) != "2017-11-09T21:23:34.791503Z" || e.Fields["title"] != "Ubuntu Start Page" {
				t.Errorf("%s %v", utc(e), e.Fields)
			}
		}},
		{"TCC-test.db", map[string]int{"tcc privacy-permission-set": 21}, func(t *testing.T, r result) {
			if e := r.events[0]; e.Fields["decision"] != "allowed" || e.Fields["client"] != "com.apple.weather" || e.Category != CatSecurity {
				t.Errorf("%v", e.Fields)
			}
		}},
		{"mac_notificationcenter.db", map[string]int{"notification-center notification-delivered": 6}, func(t *testing.T, r result) {
			if e := r.events[0]; e.Message != "Notification from com.google.santagui: Santa: KeePassXC can now be run" || utc(e) != "2018-05-02T10:59:18.930156Z" {
				t.Errorf("%s %q", utc(e), e.Message)
			}
		}},
		{"knowledgec-10.13.db", map[string]int{"knowledgec app-in-focus": 17, "knowledgec display-backlight": 2, "knowledgec activity-level": 2}, nil},
		{"knowledgec-10.14.db", map[string]int{"knowledgec app-in-focus": 52, "knowledgec app-usage": 11, "knowledgec app-activity": 7,
			"knowledgec display-backlight": 5, "knowledgec url-visited": 7, "knowledgec activity-level": 10}, func(t *testing.T, r result) {
			for _, e := range r.events {
				if e.Type == "url-visited" && e.Path == "https://www.instagram.com/?hl=en" {
					if e.Category != CatBrowser || e.Fields["seconds_from_utc"] != int64(-25200) || e.Message != "Visited (Safari, KnowledgeC): https://www.instagram.com/?hl=en — Instagram" {
						t.Errorf("%q %v", e.Message, e.Fields)
					}
					return
				}
			}
			t.Errorf("no KnowledgeC visit to instagram")
		}},
		{"application_usage.sqlite", map[string]int{"application-usage app-last-used": 5}, func(t *testing.T, r result) {
			if e := r.events[0]; e.Path != "/Applications/Safari.app" || e.Fields["count"] != int64(1) || utc(e) != "2014-05-07T18:52:02Z" {
				t.Errorf("%s %s %v", utc(e), e.Path, e.Fields)
			}
		}},
	} {
		t.Run(c.file, func(t *testing.T) {
			r := run(t, sample(t, "macos", "sqlite", c.file), nil)
			if r.err != nil || len(r.warns) != 0 {
				t.Fatalf("err %v, warnings %v", r.err, r.warns)
			}
			got := map[string]int{}
			for _, e := range r.events {
				got[e.Source+" "+e.Type]++
			}
			if len(got) != len(c.types) {
				t.Errorf("types %v, want %v", got, c.types)
			}
			for k, n := range c.types {
				if got[k] != n {
					t.Errorf("%s: %d, want %d", k, got[k], n)
				}
			}
			if c.check != nil {
				c.check(t, r)
			}
		})
	}
}

// TCC.db as macOS 11 and later write it (auth_value, auth_reason), with a
// program named by its path, a refusal and a row with no time.
func TestMacTCCNewSchema(t *testing.T) {
	p := filepath.Join(t.TempDir(), "TCC.db")
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, client_type INTEGER NOT NULL, auth_value INTEGER NOT NULL, auth_reason INTEGER NOT NULL,
			auth_version INTEGER NOT NULL, csreq BLOB, policy_id INTEGER, indirect_object_identifier_type INTEGER, indirect_object_identifier TEXT NOT NULL DEFAULT 'UNUSED',
			indirect_object_code_identity BLOB, flags INTEGER, last_modified INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (service, client, client_type, indirect_object_identifier))`,
		`INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version, last_modified) VALUES ('kTCCServiceSystemPolicyAllFiles', '/Users/Shared/.x/agent', 1, 2, 4, 1, 1701000000)`,
		`INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version, last_modified) VALUES ('kTCCServiceMicrophone', 'us.zoom.xos', 0, 0, 2, 1, 1701000100)`,
		`INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version, indirect_object_identifier, last_modified) VALUES ('kTCCServiceAppleEvents', 'com.apple.Terminal', 0, 2, 3, 1, 'com.apple.finder', 1701000200)`,
		`INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version) VALUES ('kTCCServiceCamera', 'com.example.cam', 0, 2, 2, 1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	r := run(t, p, nil)
	if r.err != nil || len(r.events) != 3 || len(r.notes) != 1 {
		t.Fatalf("err %v, %d events, notes %v", r.err, len(r.events), r.notes)
	}
	want := []string{
		"Privacy permission allowed: Full Disk Access for /Users/Shared/.x/agent",
		"Privacy permission denied: Microphone for us.zoom.xos",
		"Privacy permission allowed: Automation (controlling another app) for com.apple.Terminal (over com.apple.finder)",
	}
	for i, e := range r.events {
		if e.Message != want[i] {
			t.Errorf("%q, want %q", e.Message, want[i])
		}
	}
	if e := r.events[0]; e.Path != "/Users/Shared/.x/agent" || e.Fields["auth_reason"] != int64(4) || e.Fields["client_type"] != "path" || utc(e) != "2023-11-26T12:00:00Z" {
		t.Errorf("%s %s %v", utc(e), e.Path, e.Fields)
	}
	if r.events[1].Path != "" {
		t.Errorf("a bundle id is not a path: %q", r.events[1].Path)
	}
}
