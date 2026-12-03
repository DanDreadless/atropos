package parsers

import (
	"database/sql"
	"fmt"
	"net/netip"
	"time"

	"github.com/DanDreadless/atropos/internal/timeutil"
)

// wtmpdb is the SQLite successor to wtmp (github.com/thkukuk/wtmpdb), used
// by Debian 13, openSUSE and others, at /var/lib/wtmpdb/wtmp.db or
// /var/log/wtmp.db. Unlike wtmp it keeps one row per session, with its
// login and logout times (microseconds since 1970, UTC) together:
//
//	CREATE TABLE wtmp(ID INTEGER PRIMARY KEY, Type INTEGER, User TEXT NOT NULL,
//	  Login INTEGER, Logout INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT)
//
// Types are wtmpdb.h's: 1 a boot (User "reboot" or "soft-reboot",
// RemoteHost the kernel release, Logout the shutdown), 2 a run level
// (unused with systemd), 3 a user session. An empty Logout is a session
// still open when the file was copied, or one ended by a crash.

const (
	wtmpdbBoot     = 1
	wtmpdbRunLevel = 2
	wtmpdbUser     = 3
)

// isWtmpDB says whether a database's wtmp table has wtmpdb's columns: a
// table called wtmp alone could be anything.
func isWtmpDB(db *sql.DB, tables map[string]bool) bool {
	if !tables["wtmp"] {
		return false
	}
	c := sqlColumns(db, "wtmp")
	for _, k := range []string{"type", "user", "login", "logout", "tty", "remotehost"} {
		if !c[k] {
			return false
		}
	}
	return true
}

func wtmpDB(ctx *Context, db *sql.DB) (int, error) {
	rows, err := sqlSelect(db, "wtmp", "ID", "Type", "User", "Login", "Logout", "TTY", "RemoteHost", "Service")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n, other, undated := 0, 0, 0
	for rows.Next() {
		var id, typ, login, logout sql.NullInt64
		var user, tty, remote, service sql.NullString
		if err := rows.Scan(&id, &typ, &user, &login, &logout, &tty, &remote, &service); err != nil {
			return n, err
		}
		u, line, host, svc := clean(user.String), clean(tty.String), clean(remote.String), clean(service.String)
		ref := fmt.Sprintf("wtmp row ID %d", id.Int64)
		base := func() map[string]any {
			f := map[string]any{"record_type": typ.Int64, "row_id": id.Int64}
			if u != "" {
				f["user"] = u
			}
			if line != "" {
				f["terminal"] = line
			}
			if svc != "" {
				f["service"] = svc
			}
			return f
		}
		in, okIn := timeutil.FromUnixMicro(login.Int64, "unix-us")
		out, okOut := timeutil.FromUnixMicro(logout.Int64, "unix-us")
		if !okIn {
			undated++
			continue
		}
		on := ""
		if line != "" {
			on = " on " + line
		}
		emit := func(e Event) error {
			e.Source, e.Host, e.Ref = "wtmpdb", ctx.Host, ref
			n++
			return ctx.Emit(e)
		}
		switch typ.Int64 {
		case wtmpdbUser:
			f := base()
			from := ""
			if host != "" {
				f["remote_host"] = host
				from = " from " + host
				if a, err := netip.ParseAddr(host); err == nil {
					f["remote_address"] = a.Unmap().String()
				}
			}
			if svc != "" {
				from += " (" + svc + ")"
			}
			if !okOut {
				f["logout"] = "none recorded: still logged on when the file was copied, or the system stopped first"
			}
			if err := emit(Event{Stamp: in, Type: "logon", Category: CatAccount, User: u, Fields: f, Message: "Logon: " + u + on + from}); err != nil {
				return n, err
			}
			if okOut {
				g := base()
				if host != "" {
					g["remote_host"] = host
				}
				d := out.UTC.Sub(in.UTC)
				g["session_seconds"] = int64(d / time.Second)
				g["logon_time"] = in.UTC.Format(time.RFC3339Nano)
				if err := emit(Event{Stamp: out, Type: "logoff", Category: CatAccount, User: u, Fields: g,
					Message: fmt.Sprintf("Logoff: %s%s, after %s", u, on, roundDur(d))}); err != nil {
					return n, err
				}
			}
		case wtmpdbBoot:
			f := base()
			msg := "System booted"
			if u == "soft-reboot" {
				msg = "System soft-rebooted (userspace restarted, kernel kept)"
			}
			if host != "" {
				f["kernel"] = host
				msg += " (kernel " + host + ")"
			}
			if !okOut {
				f["shutdown"] = "none recorded: still running when the file was copied, or it crashed or lost power"
			}
			if err := emit(Event{Stamp: in, Type: "system-boot", Category: CatLog, Fields: f, Message: msg}); err != nil {
				return n, err
			}
			if okOut {
				g := base()
				g["boot_time"] = in.UTC.Format(time.RFC3339Nano)
				if err := emit(Event{Stamp: out, Type: "system-shutdown", Category: CatSecurity, Fields: g,
					Message: "System shut down, after " + roundDur(out.UTC.Sub(in.UTC)) + " up"}); err != nil {
					return n, err
				}
			}
		case wtmpdbRunLevel:
			if err := emit(Event{Stamp: in, Type: "run-level-change", Category: CatLog, Fields: base(), Message: "Run level record" + on}); err != nil {
				return n, err
			}
		default:
			other++
		}
	}
	if err := rows.Err(); err != nil {
		return n, err
	}
	if other > 0 {
		ctx.Note("%d wtmpdb rows of a type not known (not 1, 2 or 3) are not on the timeline", other)
	}
	if undated > 0 {
		ctx.Note("%d wtmpdb rows have no login time and are not on the timeline", undated)
	}
	return n, nil
}
