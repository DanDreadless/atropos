package parsers

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/DanDreadless/atropos/internal/timeutil"
	"github.com/DanDreadless/atropos/internal/utmp"
)

// utmpParser reads Linux login records: wtmp (logons, logoffs, boots,
// shutdowns, clock changes), utmp (sessions open now) and btmp (failed
// logons). They share one format and nothing in a file names which it is,
// so the file's role is worked out from what it contains (see fileRole) and
// recorded as a fact. Times are UTC seconds and microseconds.
type utmpParser struct{}

func (utmpParser) Name() string { return "linux-logins" }
func (utmpParser) Version() string {
	return "2 (native; records out of order or zeroed in an append-only file)"
}

// Roles a login-record file can have.
const (
	roleSessions     = "wtmp or utmp"
	roleFailures     = "btmp"
	roleUndetermined = "undetermined"
)

var utmpTypeNames = map[int]string{
	utmp.Empty: "EMPTY", utmp.RunLevel: "RUN_LVL", utmp.BootTime: "BOOT_TIME", utmp.NewTime: "NEW_TIME",
	utmp.OldTime: "OLD_TIME", utmp.InitProcess: "INIT_PROCESS", utmp.LoginProcess: "LOGIN_PROCESS",
	utmp.UserProcess: "USER_PROCESS", utmp.DeadProcess: "DEAD_PROCESS", utmp.Accounting: "ACCOUNTING",
}

func (utmpParser) Parse(ctx *Context) error {
	head := make([]byte, 4096)
	n, _ := ctx.File.ReadAt(head, 0)
	layout, ok := utmp.Detect(head[:n], ctx.Size)
	if !ok {
		return errors.New("not a run of Linux login records")
	}
	ctx.Fact("linux_logins.layout", fmt.Sprint(layout.Size), layout.Name)

	// First pass: what kinds of record the file holds, to decide its role.
	var counts [utmp.Accounting + 1]int
	namedPrompts, bad := 0, 0
	terminals := map[string]int{}
	repeated := 0
	firstBad := ""
	if err := eachUtmp(ctx, layout, func(i int, r utmp.Record) error {
		if r.Problems != "" {
			bad++
			if firstBad == "" {
				firstBad = fmt.Sprintf("record %d at offset %d: %s", i, r.Off, r.Problems)
			}
			return nil
		}
		counts[r.Type]++
		if r.Type == utmp.LoginProcess && r.User != "" && r.User != "LOGIN" {
			namedPrompts++
		}
		if r.Type == utmp.UserProcess || r.Type == utmp.DeadProcess || r.Type == utmp.LoginProcess {
			if k := r.ID + "\x00" + r.Line; strings.Trim(k, "\x00 ") != "" {
				terminals[k]++
				if terminals[k] == 2 {
					repeated++
				}
			}
		}
		return nil
	}); err != nil {
		return err
	}
	role, why := fileRole(counts, namedPrompts)
	ctx.Fact("linux_logins.role", role, why)
	// utmp keeps one slot per terminal and reuses it, so its records are
	// in slot order and free slots are zeros. wtmp and btmp are only ever
	// appended to: the same terminal comes back in many records, each
	// later than the last. Only then are order and zeros checked.
	appendOnly := repeated > 0
	if appendOnly {
		ctx.Fact("linux_logins.append_only", "yes", fmt.Sprintf("%d terminals appear in more than one record, as only an append-only log (wtmp or btmp) has; its records' order was checked", repeated))
	}
	source := "wtmp"
	if role == roleFailures {
		source = "btmp"
	}

	// Second pass: the events. Logoffs name only the terminal, so the user and
	// session length come from the logon still open on it (said so in the event).
	type open struct {
		user, host string
		at         time.Time
	}
	sessions := map[string]open{}
	var lastOld *utmp.Record
	skipped := 0
	// For the order check: the latest time since the last boot or recorded
	// clock change, and runs of zeroed records waiting for a dated record
	// after them.
	var latest, prevT time.Time
	latestRec, prevRec := -1, -1
	zeroFrom, zeros := -1, 0
	outOfOrder, wiped := 0, 0
	const maxOrderEvents = 200
	err := eachUtmp(ctx, layout, func(i int, r utmp.Record) error {
		if r.Problems != "" {
			return nil
		}
		if appendOnly && r.Type == utmp.Empty && r.Sec == 0 && r.PID == 0 && r.User == "" && r.Line == "" && r.ID == "" && r.Host == "" {
			if zeros == 0 {
				zeroFrom = i
			}
			zeros++
			return nil
		}
		t, _ := r.Time()
		if appendOnly && r.Type != utmp.Empty {
			if zeros > 0 && prevRec >= 0 && wiped < maxOrderEvents {
				wiped++
				st, _ := timeutil.FromTimeNative(prevT, fmt.Sprintf("time of record %d, the last dated record before them", prevRec))
				if err := ctx.Emit(Event{Stamp: st, Type: "login-records-zeroed", Category: CatSecurity, Source: source, Host: ctx.Host,
					Ref:     fmt.Sprintf("records %d to %d at offset %d", zeroFrom, zeroFrom+zeros-1, int64(zeroFrom)*int64(layout.Size)),
					Message: fmt.Sprintf("%d record(s) of zeros between records %d and %d, which are dated %s and %s. This file is only appended to, so the records were overwritten, as log-wiping tools do; the time is that of the record before them", zeros, prevRec, i, prevT.Format(time.RFC3339), t.Format(time.RFC3339)),
					Fields:  map[string]any{"zeroed_records": zeros, "first_zeroed_record": zeroFrom, "before": prevT.Format(time.RFC3339Nano), "after": t.Format(time.RFC3339Nano), "file_role": role}}); err != nil {
					return err
				}
			}
			zeros = 0
			switch {
			case r.Type == utmp.BootTime || r.Type == utmp.NewTime || r.Type == utmp.OldTime || latestRec < 0:
				// A boot (a computer with no clock of its own starts from
				// a saved time) or a recorded clock change starts afresh.
				latest, latestRec = t, i
			case latest.Sub(t) > time.Minute:
				outOfOrder++
				if outOfOrder <= maxOrderEvents {
					st, _ := timeutil.FromTimeNative(t, fmt.Sprintf("unix %d.%06d", r.Sec, r.Usec))
					if err := ctx.Emit(Event{Stamp: st, Type: "login-record-out-of-order", Category: CatSecurity, Source: source, Host: ctx.Host,
						Ref: fmt.Sprintf("record %d at offset %d", i, r.Off),
						Message: fmt.Sprintf("Record %d (%s %s) is %s earlier than record %d (%s), with no boot or clock change recorded between them. This file is only appended to, so records were removed and put back or edited, or the clock was moved back without a record of it",
							i, utmpTypeNames[r.Type], clean(r.User), roundDur(latest.Sub(t)), latestRec, latest.Format(time.RFC3339)),
						Fields: map[string]any{"record_type": utmpTypeNames[r.Type], "user": clean(r.User), "earlier_by_seconds": int64(latest.Sub(t) / time.Second),
							"later_record": latestRec, "later_time": latest.Format(time.RFC3339Nano), "file_role": role}}); err != nil {
						return err
					}
				}
			case t.After(latest):
				latest, latestRec = t, i
			}
			prevT, prevRec = t, i
		}
		stamp, _ := timeutil.FromTimeNative(t, fmt.Sprintf("unix %d.%06d", r.Sec, r.Usec))
		user, line, host := clean(r.User), clean(r.Line), clean(r.Host)
		fields := map[string]any{"record_type": utmpTypeNames[r.Type], "file_role": role}
		if user != "" {
			fields["user"] = user
		}
		if line != "" {
			fields["terminal"] = line
		}
		if id := strings.TrimSpace(clean(r.ID)); id != "" {
			fields["id"] = id
		}
		if r.PID != 0 {
			fields["pid"] = r.PID
		}
		ref := fmt.Sprintf("record %d at offset %d", i, r.Off)
		ev := Event{Stamp: stamp, Source: source, Host: ctx.Host, Ref: ref, Fields: fields}
		from := ""
		remote := func() {
			if host != "" {
				fields["remote_host"] = host
				from = " from " + host
			}
			if r.Addr.IsValid() && !r.Addr.IsUnspecified() {
				fields["remote_address"] = r.Addr.String()
				if host != r.Addr.String() {
					from += " (" + r.Addr.String() + ")"
				}
			}
			if r.Session != 0 {
				fields["session"] = r.Session
			}
		}
		on := ""
		if line != "" {
			on = " on " + line
		}

		switch r.Type {
		case utmp.UserProcess:
			remote()
			ev.User = user
			ev.Category = CatAccount
			switch role {
			case roleFailures:
				ev.Type, ev.Message = "logon-failed", "Failed logon: "+user+on+from
			case roleUndetermined:
				ev.Type, ev.Message = "logon (or failed logon)", "Logon, or a failed logon if this file is btmp: "+user+on+from
			default:
				ev.Type, ev.Message = "logon", "Logon: "+user+on+from
				sessions[line] = open{user: user, host: host, at: t}
			}
		case utmp.LoginProcess:
			if user == "" || user == "LOGIN" {
				skipped++ // a login prompt waiting on a terminal
				return nil
			}
			remote()
			ev.User = user
			ev.Category = CatAccount
			if role == roleSessions {
				// Not a failure: wtmp keeps none. A login program left it.
				ev.Type, ev.Message = "login-process", "Login process for "+user+on+from+" (not itself a logon)"
				break
			}
			ev.Type, ev.Message = "logon-failed", "Failed logon: "+user+on+from
		case utmp.DeadProcess:
			ev.Category = CatAccount
			ev.Type = "logoff"
			fields["exit_status"] = fmt.Sprintf("termination %d, exit %d", r.Term, r.Exit)
			if s, ok := sessions[line]; ok && line != "" {
				delete(sessions, line)
				ev.User = s.user
				fields["user"] = s.user
				fields["user_from"] = "the logon still open on this terminal (" + s.at.Format(time.RFC3339) + ")"
				if s.host != "" {
					fields["remote_host"] = s.host
				}
				d := t.Sub(s.at)
				fields["session_seconds"] = int64(d / time.Second)
				ev.Message = fmt.Sprintf("Logoff: %s%s, after %s", s.user, on, roundDur(d))
			} else {
				ev.Message = "Session ended" + on + " (no logon for it earlier in this file)"
			}
		case utmp.BootTime:
			sessions = map[string]open{} // sessions open at a boot ended without a logoff record
			ev.Category = CatLog
			ev.Type = "system-boot"
			ev.Message = "System booted"
			if host != "" {
				fields["kernel"] = host
				ev.Message += " (kernel " + host + ")"
			}
		case utmp.RunLevel:
			if user == "shutdown" {
				ev.Category, ev.Type, ev.Message = CatSecurity, "system-shutdown", "System shut down"
				break
			}
			now, before := byte(r.PID&0xff), byte(r.PID>>8&0xff)
			ev.Category, ev.Type = CatLog, "run-level-change"
			ev.Message = "Run level changed"
			if now >= '0' && now <= 'z' {
				fields["run_level"] = string(now)
				ev.Message += " to " + string(now)
				if before >= '0' && before <= 'z' {
					fields["previous_run_level"] = string(before)
					ev.Message += " from " + string(before)
				}
			}
			if now == '0' || now == '6' {
				ev.Category = CatSecurity
			}
		case utmp.OldTime:
			rr := r
			lastOld = &rr
			ev.Category, ev.Type, ev.Message = CatSecurity, "clock-changed (old time)", "System clock about to be changed; this was the time before"
		case utmp.NewTime:
			ev.Category, ev.Type, ev.Message = CatSecurity, "clock-changed (new time)", "System clock changed; this is the new time"
			if lastOld != nil {
				if before, ok := lastOld.Time(); ok {
					shift := t.Sub(before)
					fields["previous_time"] = before.Format(time.RFC3339Nano)
					fields["shift_seconds"] = int64(shift / time.Second)
					ev.Message = fmt.Sprintf("System clock changed from %s; shift %s", before.Format(time.RFC3339), signedDur(shift))
				}
			}
			lastOld = nil
		default: // empty slots, init processes, accounting
			skipped++
			return nil
		}
		if r.Type != utmp.OldTime {
			lastOld = nil
		}
		return ctx.Emit(ev)
	})
	if err != nil {
		return err
	}
	if bad > 0 {
		ctx.Warn("%d of the file's records could not be read and were left out (first: %s)", bad, firstBad)
	}
	if rest := ctx.Size % int64(layout.Size); rest != 0 {
		ctx.Note("the file ends with %d bytes of an incomplete record, as when a log is copied while being written; they are not read", rest)
	}
	if skipped > 0 {
		ctx.Note("%d records are not on the timeline: login prompts waiting on a terminal, init processes, accounting and empty slots", skipped)
	}
	if outOfOrder > 0 {
		ctx.Note("%d records are more than a minute earlier than a record before them in the same boot (the first %d are on the timeline as login-record-out-of-order)", outOfOrder, min(outOfOrder, maxOrderEvents))
	}
	if zeros > 0 {
		ctx.Note("the file ends with %d records of zeros; a computer stopping while the file was being written can leave these, so they are not reported as wiped", zeros)
	}
	return nil
}

// fileRole works out from its records whether a file is wtmp/utmp or btmp.
// wtmp and utmp record a session's life: logoffs, boots, run-level changes.
// btmp holds only failed attempts, which login and sshd write as login-prompt
// records naming the user (in wtmp a prompt's user is "LOGIN").
func fileRole(counts [utmp.Accounting + 1]int, namedPrompts int) (string, string) {
	lifecycle := counts[utmp.DeadProcess] + counts[utmp.BootTime] + counts[utmp.RunLevel]
	switch {
	case lifecycle > 0:
		return roleSessions, fmt.Sprintf("it records %d logoffs, boots or run-level changes, which btmp never holds", lifecycle)
	case namedPrompts > 0:
		return roleFailures, fmt.Sprintf("it holds %d login-prompt records naming a user and no logoffs or boots: failed attempts, as login and sshd write them to btmp", namedPrompts)
	}
	return roleUndetermined, "it has only logon records, which wtmp, utmp and btmp can all hold; its logons are labelled as possibly failed"
}

// eachUtmp calls fn for every whole record in the file.
func eachUtmp(ctx *Context, l utmp.Layout, fn func(i int, r utmp.Record) error) error {
	br := bufio.NewReaderSize(io.NewSectionReader(ctx.File, 0, ctx.Size), 64<<10)
	buf := make([]byte, l.Size)
	for i := 0; ; i++ {
		if _, err := io.ReadFull(br, buf); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil
			}
			return err
		}
		if err := fn(i, utmp.Decode(buf, l, int64(i)*int64(l.Size))); err != nil {
			return err
		}
	}
}

func roundDur(d time.Duration) string {
	if d < 0 {
		return "a negative time (the clock went back)"
	}
	return d.Round(time.Second).String()
}

func signedDur(d time.Duration) string {
	if d >= 0 {
		return "+" + d.Round(time.Second).String()
	}
	return "-" + (-d).Round(time.Second).String()
}
