package ingest

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/DanDreadless/atropos/internal/analysis"
)

// TCC.db through ingest: a program in /Users/Shared allowed full disk
// access is reported; an installed app allowed the same, a program in /tmp
// refused, and one in /Applications allowed are not.
func TestTCCThroughIngest(t *testing.T) {
	p := filepath.Join(t.TempDir(), "TCC.db")
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, client_type INTEGER NOT NULL, auth_value INTEGER NOT NULL, auth_reason INTEGER NOT NULL,
			indirect_object_identifier TEXT NOT NULL DEFAULT 'UNUSED', last_modified INTEGER NOT NULL DEFAULT 0)`,
		`INSERT INTO access VALUES ('kTCCServiceSystemPolicyAllFiles', '/Users/Shared/.x/agent', 1, 2, 4, 'UNUSED', 1701000000)`,
		`INSERT INTO access VALUES ('kTCCServiceSystemPolicyAllFiles', 'com.example.backup', 0, 2, 2, 'UNUSED', 1701000050)`,
		`INSERT INTO access VALUES ('kTCCServiceAccessibility', '/private/tmp/helper', 1, 0, 2, 'UNUSED', 1701000100)`,
		`INSERT INTO access VALUES ('kTCCServiceScreenCapture', '/Applications/Tool.app/Contents/MacOS/Tool', 1, 2, 2, 'UNUSED', 1701000200)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	for _, mode := range []string{"in-process", "isolated"} {
		t.Run(mode, func(t *testing.T) {
			c := newCase(t)
			if mode == "isolated" {
				c.isolate(t, "atropos-worker")
			}
			c.ingest(t, p)
			if n := c.count(t, "SELECT COUNT(*) FROM events WHERE source = 'tcc'"); n != 4 {
				t.Errorf("%d tcc events", n)
			}
			rep, err := analysis.Anomalies(c.s)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, a := range rep.Findings {
				if a.Kind == analysis.AnomPrivacyGrant {
					got = append(got, a.Subject+": "+a.Detail)
				}
			}
			if len(got) != 1 || got[0] != "/Users/Shared/.x/agent: allowed Full Disk Access (kTCCServiceSystemPolicyAllFiles)" {
				t.Errorf("findings %q", got)
			}
			c.verifyOK(t)
		})
	}
}
