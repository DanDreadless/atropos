package parsers

import (
	"bufio"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/DanDreadless/atropos/internal/timeutil"
	"github.com/DanDreadless/atropos/internal/utmp"
)

// lastlogParser reads /var/log/lastlog: each user id's most recent logon,
// with its terminal and remote host. Earlier logons are not kept, and the
// file names users only by id: /etc/passwd gives their names.
type lastlogParser struct{}

func (lastlogParser) Name() string    { return "linux-lastlog" }
func (lastlogParser) Version() string { return "1 (native)" }

func (lastlogParser) Parse(ctx *Context) error {
	l, ok := utmp.DetectLastlog(ctx.File, ctx.Size)
	if !ok {
		return errors.New("not a lastlog file")
	}
	ctx.Fact("linux_lastlog.layout", fmt.Sprint(l.Size), l.Name)
	br := bufio.NewReaderSize(io.NewSectionReader(ctx.File, 0, ctx.Size), 64<<10)
	buf := make([]byte, l.Size)
	bad, firstBad := 0, ""
	for uid := int64(0); ; uid++ {
		if _, err := io.ReadFull(br, buf); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return err
		}
		rec, empty := utmp.DecodeLast(buf, l, uid)
		if empty {
			continue
		}
		if rec.Problems != "" {
			if bad++; firstBad == "" {
				firstBad = fmt.Sprintf("user id %d at offset %d: %s", uid, rec.Off, rec.Problems)
			}
			continue
		}
		t, _ := rec.Time()
		stamp, _ := timeutil.FromTimeNative(t, fmt.Sprintf("unix %d", rec.Sec))
		if err := emitLastLogon(ctx, "lastlog", stamp, "", fmt.Sprintf("user id %d", uid), clean(rec.Line), clean(rec.Host), "",
			map[string]any{"uid": uid}, fmt.Sprintf("record for user id %d at offset %d", uid, rec.Off)); err != nil {
			return err
		}
	}
	if bad > 0 {
		ctx.Warn("%d records could not be read and were left out (first: %s)", bad, firstBad)
	}
	ctx.Note("lastlog keeps only each user's most recent logon, and names users by id: /etc/passwd gives their names")
	return nil
}

// isLastlog2 says whether a database is lastlog2's (util-linux, the SQLite
// successor to lastlog on Debian 13 and others).
func isLastlog2(db *sql.DB, tables map[string]bool) bool {
	if !tables["lastlog2"] {
		return false
	}
	c := sqlColumns(db, "Lastlog2")
	return c["name"] && c["time"] && c["tty"] && c["remotehost"]
}

// lastlog2 reads Lastlog2(Name, Time, TTY, RemoteHost, Service): each
// user's most recent logon, by name, time in seconds since 1970 UTC.
func lastlog2(ctx *Context, db *sql.DB) (int, error) {
	rows, err := sqlSelect(db, "Lastlog2", "Name", "Time", "TTY", "RemoteHost", "Service")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n, undated := 0, 0
	for rows.Next() {
		var name, tty, remote, service sql.NullString
		var sec sql.NullInt64
		if err := rows.Scan(&name, &sec, &tty, &remote, &service); err != nil {
			return n, err
		}
		u := clean(name.String)
		stamp, ok := timeutil.FromUnixMicro(sec.Int64*1e6, "unix")
		if !ok || sec.Int64 > 1<<40 {
			undated++
			continue
		}
		if err := emitLastLogon(ctx, "lastlog2", stamp, u, u, clean(tty.String), clean(remote.String), clean(service.String),
			map[string]any{"user": u}, "Lastlog2 row for "+u); err != nil {
			return n, err
		}
		n++
	}
	if undated > 0 {
		ctx.Note("%d lastlog2 rows have no usable time (a user who never logged on) and are not on the timeline", undated)
	}
	return n, rows.Err()
}

func emitLastLogon(ctx *Context, source string, stamp timeutil.Stamp, user, who, line, host, service string, f map[string]any, ref string) error {
	f["meaning"] = "the most recent logon of this account; earlier ones are not kept here"
	msg := "Last logon of " + who
	if line != "" {
		f["terminal"] = line
		msg += " on " + line
	}
	if host != "" {
		f["remote_host"] = host
		msg += " from " + host
		if a, err := netip.ParseAddr(host); err == nil {
			f["remote_address"] = a.Unmap().String()
		}
	}
	if service != "" {
		f["service"] = service
		msg += " (" + service + ")"
	}
	return ctx.Emit(Event{Stamp: stamp, Type: "last-logon", Category: CatAccount, Source: source, Host: ctx.Host, User: user,
		Path: "", Message: msg, Fields: f, Ref: ref})
}
