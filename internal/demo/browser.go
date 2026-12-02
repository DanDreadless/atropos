package demo

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // the driver Atropos reads browser databases with
)

// webkit is a Chromium time: microseconds since 1601.
func webkit(t time.Time) int64 { return t.UnixMicro() + 11644473600*1000000 }

// sqliteFile builds a database from statements and returns its bytes. The
// file is the same on every run for one version of the SQLite library.
func sqliteFile(stmts ...string) ([]byte, error) {
	dir, err := os.MkdirTemp("", "atropos-demo-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "db")
	db, err := sql.Open("sqlite", p)
	if err != nil {
		return nil, err
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			db.Close()
			return nil, fmt.Errorf("%s: %w", s, err)
		}
	}
	if err := db.Close(); err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

// chromeProfile writes icarus's Chrome History, Cookies and Login Data: the
// search, the site and the two downloads of 08:43 to 08:47, the second
// judged dangerous and kept. The saved password is made-up bytes, and
// Atropos never reads it.
func chromeProfile(dir string) error {
	w := func(hhmmss string) int64 { return webkit(icarus(hhmmss)) }
	const typed, link = 1, 0
	const chainStartEnd = 0x10000000 | 0x20000000
	history, err := sqliteFile(
		`CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)`,
		`INSERT INTO meta VALUES ('version','70'),('last_compatible_version','16')`,
		`CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER DEFAULT 0 NOT NULL,
			typed_count INTEGER DEFAULT 0 NOT NULL, last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0 NOT NULL)`,
		`CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT, url INTEGER NOT NULL, visit_time INTEGER NOT NULL, from_visit INTEGER,
			external_referrer_url TEXT, transition INTEGER DEFAULT 0 NOT NULL, visit_duration INTEGER DEFAULT 0 NOT NULL, opener_visit INTEGER,
			originator_cache_guid TEXT, app_id TEXT)`,
		`CREATE TABLE visit_source(id INTEGER PRIMARY KEY, source INTEGER NOT NULL)`,
		`CREATE TABLE keyword_search_terms(keyword_id INTEGER NOT NULL, url_id INTEGER NOT NULL, term LONGVARCHAR NOT NULL, normalized_term LONGVARCHAR NOT NULL)`,
		`CREATE TABLE downloads(id INTEGER PRIMARY KEY, guid VARCHAR NOT NULL, current_path LONGVARCHAR NOT NULL, target_path LONGVARCHAR NOT NULL,
			start_time INTEGER NOT NULL, received_bytes INTEGER NOT NULL, total_bytes INTEGER NOT NULL, state INTEGER NOT NULL, danger_type INTEGER NOT NULL,
			interrupt_reason INTEGER NOT NULL, hash BLOB NOT NULL, end_time INTEGER NOT NULL, opened INTEGER NOT NULL, last_access_time INTEGER NOT NULL,
			referrer VARCHAR NOT NULL, site_url VARCHAR NOT NULL, tab_url VARCHAR NOT NULL, tab_referrer_url VARCHAR NOT NULL,
			by_ext_id VARCHAR NOT NULL, by_ext_name VARCHAR NOT NULL, last_modified VARCHAR NOT NULL, mime_type VARCHAR(255) NOT NULL,
			original_mime_type VARCHAR(255) NOT NULL)`,
		`CREATE TABLE downloads_url_chains(id INTEGER NOT NULL, chain_index INTEGER NOT NULL, url LONGVARCHAR NOT NULL, PRIMARY KEY (id, chain_index))`,
		fmt.Sprintf(`INSERT INTO urls VALUES
			(1,'https://search.example.com/?q=procdump+download','procdump download - Search',1,1,%d,0),
			(2,'https://tools.example.com/downloads/','Downloads - Example Tools',2,1,%d,0),
			(3,'https://tools.example.com/downloads/procdump64.exe','',1,0,%d,1),
			(4,'https://tools.example.com/downloads/mimi.zip','',1,0,%d,1),
			(5,'https://intranet.olympus.example/','Olympus Intranet',41,3,%d,0)`,
			w("08:43:30"), w("08:46:40"), w("08:44:50"), w("08:46:50"), w("08:31:02")),
		fmt.Sprintf(`INSERT INTO visits VALUES
			(1,5,%d,0,'',%d,1200000000,0,'',''),
			(2,1,%d,0,'',%d,22000000,0,'',''),
			(3,2,%d,2,'',%d,180000000,2,'',''),
			(4,3,%d,3,'',%d,0,0,'',''),
			(5,2,%d,0,'',%d,8000000,0,'',''),
			(6,4,%d,5,'',%d,0,0,'','')`,
			w("08:31:02"), typed|0x02000000|chainStartEnd,
			w("08:43:30"), typed|0x02000000|chainStartEnd,
			w("08:43:52"), link|chainStartEnd,
			w("08:44:50"), link|chainStartEnd,
			w("08:46:40"), typed|0x02000000|chainStartEnd,
			w("08:46:50"), link|chainStartEnd),
		`INSERT INTO keyword_search_terms VALUES (2,1,'procdump download','procdump download')`,
		fmt.Sprintf(`INSERT INTO downloads VALUES
			(1,'5b0c7f2e-3d1a-4e8b-9f6c-2a1b3c4d5e6f','C:\Users\icarus\Downloads\procdump64.exe','C:\Users\icarus\Downloads\procdump64.exe',%d,431232,431232,1,0,0,x'',%d,1,%d,
			 'https://tools.example.com/downloads/','https://tools.example.com/','https://tools.example.com/downloads/','https://search.example.com/?q=procdump+download','','','Tue, 10 Nov 2026 09:00:00 GMT','application/x-msdownload','application/x-msdownload'),
			(2,'6c1d8a3f-4e2b-4f9c-8a7d-3b2c4d5e6f70','C:\Users\icarus\Downloads\mimi.zip','C:\Users\icarus\Downloads\mimi.zip',%d,1184512,1184512,1,6,0,x'',%d,0,0,
			 'https://tools.example.com/downloads/','https://tools.example.com/','https://tools.example.com/downloads/','','','','Tue, 10 Nov 2026 09:00:00 GMT','application/zip','application/zip')`,
			w("08:44:50"), w("08:44:58"), w("08:46:02"), w("08:46:50"), w("08:47:04")),
		`INSERT INTO downloads_url_chains VALUES (1,0,'https://tools.example.com/downloads/procdump64.exe'),(2,0,'https://tools.example.com/downloads/mimi.zip')`,
	)
	if err != nil {
		return err
	}
	cookies, err := sqliteFile(
		`CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)`,
		`INSERT INTO meta VALUES ('version','24')`,
		`CREATE TABLE cookies(creation_utc INTEGER NOT NULL, host_key TEXT NOT NULL, top_frame_site_key TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL,
			encrypted_value BLOB NOT NULL, path TEXT NOT NULL, expires_utc INTEGER NOT NULL, is_secure INTEGER NOT NULL, is_httponly INTEGER NOT NULL,
			last_access_utc INTEGER NOT NULL, has_expires INTEGER NOT NULL, is_persistent INTEGER NOT NULL, priority INTEGER NOT NULL, samesite INTEGER NOT NULL,
			source_scheme INTEGER NOT NULL, source_port INTEGER NOT NULL, last_update_utc INTEGER NOT NULL)`,
		fmt.Sprintf(`INSERT INTO cookies VALUES
			(%d,'.tools.example.com','','visitor','',x'76313000a1b2c3d4e5f60718293a4b5c','/',%d,1,1,%d,1,1,1,0,2,443,%d),
			(%d,'intranet.olympus.example','','session','',x'76313000f0e1d2c3b4a5968778695a4b','/',0,1,1,%d,0,0,1,1,2,443,%d)`,
			w("08:43:52"), webkit(icarus("08:43:52").Add(365*24*time.Hour)), w("08:46:50"), w("08:46:50"),
			w("08:31:02"), w("12:10:44"), w("08:31:02")),
	)
	if err != nil {
		return err
	}
	logins, err := sqliteFile(
		`CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)`,
		`INSERT INTO meta VALUES ('version','40')`,
		`CREATE TABLE logins(origin_url VARCHAR NOT NULL, action_url VARCHAR, username_element VARCHAR, username_value VARCHAR, password_element VARCHAR,
			password_value BLOB, submit_element VARCHAR, signon_realm VARCHAR NOT NULL, date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL,
			scheme INTEGER NOT NULL, times_used INTEGER, date_last_used INTEGER NOT NULL DEFAULT 0, date_password_modified INTEGER NOT NULL DEFAULT 0)`,
		fmt.Sprintf(`INSERT INTO logins VALUES
			('https://tools.example.com/login','https://tools.example.com/login','user','icarus.w','pass',x'763130009c8b7a6958473625140312f0','',
			 'https://tools.example.com/',%d,0,0,2,%d,%d)`,
			webkit(icarus("09:00:00").Add(-40*24*time.Hour)), w("08:43:58"), webkit(icarus("09:00:00").Add(-40*24*time.Hour))),
	)
	if err != nil {
		return err
	}
	base := "WS-ICARUS/Users/icarus/AppData/Local/Google/Chrome/User Data/Default/"
	for name, data := range map[string][]byte{"History": history, "Network/Cookies": cookies, "Login Data": logins} {
		if err := put(dir, base+name, data); err != nil {
			return err
		}
	}
	return nil
}
