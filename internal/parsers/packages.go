package parsers

import (
	"bufio"
	"database/sql"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/DanDreadless/atropos/internal/timeutil"
)

// Package manager records: what software was installed, upgraded or
// removed, and when.
//
//   - dpkg.log (Debian, Ubuntu): "DATE TIME ACTION PACKAGE:ARCH OLD NEW", in
//     local time. Its install, upgrade, remove and purge lines are given
//     their meaning; the status lines around them stay log lines.
//   - dnf.rpm.log (RHEL 8 and 9, Fedora before 41): "TIME LEVEL Installed:
//     NEVRA" and Erase, Upgrade, Upgraded, Downgrade, Reinstall, Obsolete.
//   - dnf.log and dnf5.log: the line naming the command dnf was run with.
//   - apt's history.log: blocks from Start-Date to End-Date with the command
//     line, who asked (when run through sudo) and every package changed.
//   - dnf's history database (dnf 4: history.sqlite; dnf5:
//     transaction_history.sqlite): every transaction with its command line,
//     user id, times and outcome, and each package with its action and why
//     it was changed.
//
// Package events are log events: no category is kept for software alone.

var (
	reDpkgAction = regexp.MustCompile(`^ ?(install|upgrade|remove|purge) ([a-z0-9][a-z0-9+.-]*(?::[a-z0-9]+)?) (\S+) (\S+)$`)
	reRpmLog     = regexp.MustCompile(`^ ?[A-Z]+ (Installed|Erase|Upgrade|Upgraded|Downgrade|Downgraded|Reinstall|Reinstalled|Obsolete|Obsoleted): (\S+)$`)
	reDnfCommand = regexp.MustCompile(`^ (?:\[\d+\] INFO --- DNF5 launched with arguments: "(.*)" ---|DDEBUG Command: (.*))$`)
	reAptItem    = regexp.MustCompile(`([^\s,(][^\s(]*) \(([^)]*)\)`)
	reAptStart   = regexp.MustCompile(`^Start-Date: (\d{4}-\d{2}-\d{2})  ?(\d{2}:\d{2}:\d{2})$`)
)

var rpmActions = map[string][2]string{
	"Installed": {"package-installed", "installed"}, "Erase": {"package-removed", "removed"},
	"Upgrade": {"package-upgraded", "upgraded to this version"}, "Upgraded": {"package-replaced", "replaced by an upgrade"},
	"Downgrade": {"package-downgraded", "downgraded to this version"}, "Downgraded": {"package-replaced", "replaced by a downgrade"},
	"Reinstall": {"package-reinstalled", "reinstalled"}, "Reinstalled": {"package-replaced", "replaced by a reinstall"},
	"Obsolete": {"package-installed", "installed, making another obsolete"}, "Obsoleted": {"package-replaced", "made obsolete"},
}

// rpmName splits a NEVRA (name-[epoch:]version-release.arch) into its name
// and the rest; it returns the whole string as the name when it does not
// have that shape.
func rpmName(nevra string) (name, evra string) {
	i := strings.LastIndexByte(nevra, '-')
	if i <= 0 {
		return nevra, ""
	}
	j := strings.LastIndexByte(nevra[:i], '-')
	if j <= 0 {
		return nevra, ""
	}
	return nevra[:j], nevra[j+1:]
}

// applyPackageLine gives an ISO-timestamped log line its meaning when it is
// a package manager's (rest is the line after its time).
func applyPackageLine(ev *Event, rest string) {
	set := func(typ, pkg, summary string, f map[string]any) {
		ev.Type = typ
		f["package"] = pkg
		f["meaning"] = summary
		ev.Fields = f
	}
	if g := reDpkgAction.FindStringSubmatch(rest); g != nil {
		name := g[2]
		f := map[string]any{"package_manager": "dpkg"}
		if g[3] != "<none>" {
			f["old_version"] = g[3]
		}
		if g[4] != "<none>" {
			f["version"] = g[4]
		}
		switch g[1] {
		case "install":
			if g[3] != "<none>" {
				set("package-reinstalled", name, "Package "+name+" being installed over "+g[3]+" (dpkg)", f)
				return
			}
			set("package-installed", name, "Package "+name+" "+g[4]+" being installed (dpkg)", f)
		case "upgrade":
			set("package-upgraded", name, "Package "+name+" being upgraded from "+g[3]+" to "+g[4]+" (dpkg)", f)
		case "remove":
			set("package-removed", name, "Package "+name+" "+g[3]+" being removed (dpkg)", f)
		case "purge":
			set("package-purged", name, "Package "+name+" being purged with its configuration (dpkg)", f)
		}
		return
	}
	if g := reRpmLog.FindStringSubmatch(rest); g != nil {
		a := rpmActions[g[1]]
		name, evra := rpmName(g[2])
		set(a[0], name, "Package "+g[2]+" "+a[1]+" (rpm, through dnf)", map[string]any{"package_manager": "dnf", "nevra": g[2], "version": evra})
		return
	}
	if g := reDnfCommand.FindStringSubmatch(rest); g != nil {
		cmd := g[1] + g[2]
		ev.Type = "package-manager-run"
		ev.Fields = map[string]any{"package_manager": "dnf", "command": cmd, "meaning": "dnf run: " + cmd}
	}
}

// looksLikeAptHistory says whether head is apt's history.log.
func looksLikeAptHistory(head []byte) bool {
	for _, l := range headLines(head) {
		if strings.TrimSpace(l) == "" {
			continue
		}
		return reAptStart.MatchString(l)
	}
	return false
}

var aptActions = map[string][2]string{
	"Install": {"package-installed", "installed"}, "Reinstall": {"package-reinstalled", "reinstalled"},
	"Upgrade": {"package-upgraded", "upgraded"}, "Downgrade": {"package-downgraded", "downgraded"},
	"Remove": {"package-removed", "removed"}, "Purge": {"package-purged", "purged with its configuration"},
}

func parseAptHistory(ctx *Context, br *bufio.Reader) error {
	sc := newScanner(br)
	type block struct {
		stamp    timeutil.Stamp
		line     int
		fields   map[string]string
		order    []string
		hasStart bool
	}
	var b *block
	n, lineNo, orphan := 0, 0, 0
	flush := func() error {
		if b == nil {
			return nil
		}
		blk := b
		b = nil
		cmd := clean(blk.fields["Commandline"])
		by := clean(blk.fields["Requested-By"])
		user := by
		if i := strings.Index(user, " ("); i > 0 {
			user = user[:i]
		}
		tf := map[string]any{"package_manager": "apt", "command": cmd}
		if by != "" {
			tf["requested_by"] = by
		}
		if e := blk.fields["End-Date"]; e != "" {
			tf["end"] = clean(e)
		}
		if e := blk.fields["Error"]; e != "" {
			tf["error"] = clean(e)
		}
		ref := fmt.Sprintf("line %d", blk.line)
		var counts []string
		var items []Event
		for _, k := range blk.order {
			a, ok := aptActions[k]
			if !ok {
				continue
			}
			list := reAptItem.FindAllStringSubmatch(blk.fields[k], -1)
			counts = append(counts, fmt.Sprintf("%d %s", len(list), strings.ToLower(k)))
			for _, m := range list {
				name := clean(m[1])
				f := map[string]any{"package_manager": "apt", "package": name, "command": cmd}
				if user != "" {
					f["requested_by"] = by
				}
				parts := strings.Split(m[2], ", ")
				ver := parts[0]
				reason := "asked for"
				for _, p := range parts[1:] {
					if p == "automatic" {
						reason = "a dependency"
						f["automatic"] = true
					} else if k == "Upgrade" || k == "Downgrade" {
						f["old_version"], ver = parts[0], p
					}
				}
				f["version"] = clean(ver)
				summary := "Package " + name + " " + clean(ver) + " " + a[1] + " (apt, " + reason + ")"
				f["meaning"] = summary
				items = append(items, Event{Stamp: blk.stamp, Type: a[0], Category: CatLog, Source: "apt", Host: ctx.Host, User: user,
					Message: summary, Fields: f, Ref: ref})
			}
		}
		summary := "apt: " + cmd
		if len(counts) > 0 {
			summary += " (" + strings.Join(counts, ", ") + ")"
		}
		tf["meaning"] = summary
		if err := ctx.Emit(Event{Stamp: blk.stamp, Type: "package-transaction", Category: CatLog, Source: "apt", Host: ctx.Host, User: user,
			Message: summary, Fields: tf, Ref: ref}); err != nil {
			return err
		}
		n++
		for _, e := range items {
			if err := ctx.Emit(e); err != nil {
				return err
			}
		}
		return nil
	}
	for sc.Scan() {
		lineNo++
		l := strings.TrimRight(sc.Text(), "\r")
		if g := reAptStart.FindStringSubmatch(l); g != nil {
			if err := flush(); err != nil {
				return err
			}
			t, err := time.Parse("2006-01-02 15:04:05", g[1]+" "+g[2])
			if err != nil || !timeutil.Plausible(t) {
				orphan++
				continue
			}
			b = &block{stamp: timeutil.FromLocal(t, g[1]+" "+g[2], ctx.Local), line: lineNo, fields: map[string]string{}}
			continue
		}
		k, v, ok := strings.Cut(l, ": ")
		if !ok || b == nil {
			if strings.TrimSpace(l) != "" {
				orphan++
			}
			continue
		}
		if _, dup := b.fields[k]; !dup {
			b.order = append(b.order, k)
		}
		if len(b.fields[k]) < 1<<20 {
			b.fields[k] += v
		}
	}
	if err := sc.Err(); err != nil {
		ctx.Warn("reading stopped after line %d: %v", lineNo, err)
	}
	if err := flush(); err != nil {
		return err
	}
	if n == 0 {
		return ErrNothingExtracted
	}
	if orphan > 0 {
		ctx.Note("%d lines are outside any Start-Date block and were not read", orphan)
	}
	return nil
}

// isDnfHistory says which dnf history database this is: "dnf4", "dnf5" or "".
func isDnfHistory(db *sql.DB, tables map[string]bool) string {
	if !tables["trans"] || !tables["trans_item"] || !tables["rpm"] {
		return ""
	}
	c := sqlColumns(db, "trans")
	switch {
	case c["dt_begin"] && c["cmdline"] && c["user_id"] && sqlColumns(db, "rpm")["name"]:
		return "dnf4"
	case c["dt_begin"] && c["description"] && c["user_id"] && tables["trans_item_action"] && tables["pkg_name"]:
		return "dnf5"
	}
	return ""
}

// dnf 4's enumerations (libdnf's TransactionItemAction, TransactionItemReason
// and TransactionState); dnf5 keeps them in tables of their own.
var (
	dnf4Actions = map[int64]string{1: "Install", 2: "Downgrade", 3: "Downgraded", 4: "Obsolete", 5: "Obsoleted", 6: "Upgrade", 7: "Upgraded",
		8: "Remove", 9: "Reinstall", 10: "Reinstalled", 11: "Reason Change"}
	dnf4Reasons   = map[int64]string{0: "Unknown", 1: "Dependency", 2: "User", 3: "Clean", 4: "Weak Dependency", 5: "Group"}
	dnf4States    = map[int64]string{0: "Unknown", 1: "Ok", 2: "Error"}
	dnf5States    = map[int64]string{1: "Started", 2: "Ok", 3: "Error"}
	dnfActionType = map[string]string{"Install": "package-installed", "Downgrade": "package-downgraded", "Downgraded": "package-replaced",
		"Obsolete": "package-installed", "Obsoleted": "package-replaced", "Upgrade": "package-upgraded", "Upgraded": "package-replaced",
		"Remove": "package-removed", "Reinstall": "package-reinstalled", "Reinstalled": "package-replaced", "Reason Change": "package-reason-changed",
		"Replaced": "package-replaced", "Enable": "package-module-changed", "Disable": "package-module-changed", "Reset": "package-module-changed"}
)

func dnfHistory(ctx *Context, db *sql.DB, kind string) (int, error) {
	var q string
	if kind == "dnf4" {
		q = `SELECT t.id, t.dt_begin, t.dt_end, t.user_id, t.cmdline, t.state, t.releasever, ti.action, ti.reason, ti.state,
			r.name, r.epoch, r.version, r.release, r.arch, COALESCE(rp.repoid, '')
			FROM trans t LEFT JOIN trans_item ti ON ti.trans_id = t.id LEFT JOIN rpm r ON r.item_id = ti.item_id
			LEFT JOIN repo rp ON rp.id = ti.repo_id ORDER BY t.id, ti.id`
	} else {
		q = `SELECT t.id, t.dt_begin, t.dt_end, t.user_id, t.description, t.state_id, t.releasever, a.name, rs.name, ti.state_id,
			n.name, r.epoch, r.version, r.release, ar.name, COALESCE(rp.repoid, '')
			FROM trans t LEFT JOIN trans_item ti ON ti.trans_id = t.id LEFT JOIN rpm r ON r.item_id = ti.item_id
			LEFT JOIN pkg_name n ON n.id = r.name_id LEFT JOIN arch ar ON ar.id = r.arch_id
			LEFT JOIN trans_item_action a ON a.id = ti.action_id LEFT JOIN trans_item_reason rs ON rs.id = ti.reason_id
			LEFT JOIN repo rp ON rp.id = ti.repo_id ORDER BY t.id, ti.id`
	}
	rows, err := db.Query(q)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	type trans struct {
		id     int64
		stamp  timeutil.Stamp
		f      map[string]any
		items  []Event
		counts map[string]int
		order  []string
	}
	var cur *trans
	n, undated := 0, 0
	flush := func() error {
		if cur == nil {
			return nil
		}
		t := cur
		cur = nil
		var counts []string
		for _, a := range t.order {
			counts = append(counts, fmt.Sprintf("%d %s", t.counts[a], strings.ToLower(a)))
		}
		cmd, _ := t.f["command"].(string)
		summary := "dnf transaction " + fmt.Sprint(t.id) + ": " + cmd
		if len(counts) > 0 {
			summary += " (" + strings.Join(counts, ", ") + ")"
		}
		t.f["meaning"] = summary
		ref := fmt.Sprintf("trans row id %d", t.id)
		if err := ctx.Emit(Event{Stamp: t.stamp, Type: "package-transaction", Category: CatLog, Source: kind, Host: ctx.Host,
			Message: summary, Fields: t.f, Ref: ref}); err != nil {
			return err
		}
		n++
		for _, e := range t.items {
			e.Ref = ref
			if err := ctx.Emit(e); err != nil {
				return err
			}
		}
		return nil
	}
	for rows.Next() {
		var id, begin, end, uid, state sql.NullInt64
		var cmd, release sql.NullString
		var action, reason, istate, name, version, rel, arch, repo sql.NullString
		var epoch sql.NullInt64
		if kind == "dnf4" {
			var a, r, s sql.NullInt64
			if err := rows.Scan(&id, &begin, &end, &uid, &cmd, &state, &release, &a, &r, &s, &name, &epoch, &version, &rel, &arch, &repo); err != nil {
				return n, err
			}
			action = sql.NullString{String: dnf4Actions[a.Int64], Valid: a.Valid}
			reason = sql.NullString{String: dnf4Reasons[r.Int64], Valid: r.Valid}
			istate = sql.NullString{String: dnf4States[s.Int64], Valid: s.Valid}
		} else {
			var s sql.NullInt64
			if err := rows.Scan(&id, &begin, &end, &uid, &cmd, &state, &release, &action, &reason, &s, &name, &epoch, &version, &rel, &arch, &repo); err != nil {
				return n, err
			}
			istate = sql.NullString{String: dnf5States[s.Int64], Valid: s.Valid}
		}
		if cur == nil || cur.id != id.Int64 {
			if err := flush(); err != nil {
				return n, err
			}
			st, ok := timeutil.FromUnixMicro(begin.Int64*1e6, "unix")
			if !ok || begin.Int64 > 1<<40 {
				undated++
				cur = nil
				continue
			}
			f := map[string]any{"package_manager": "dnf", "transaction": id.Int64, "command": clean(cmd.String),
				"uid": uid.Int64, "releasever": clean(release.String)}
			if uid.Int64 < 0 || uid.Int64 == 4294967295 {
				f["uid"] = "unset (not run from a logon session)"
			}
			states := dnf4States
			if kind == "dnf5" {
				states = dnf5States
			}
			if s := states[state.Int64]; s != "" {
				f["state"] = s
			} else {
				f["state"] = fmt.Sprint(state.Int64)
			}
			if end.Valid && end.Int64 >= begin.Int64 {
				f["duration_s"] = end.Int64 - begin.Int64
			}
			cur = &trans{id: id.Int64, stamp: st, f: f, counts: map[string]int{}}
		}
		if cur == nil || !name.Valid {
			continue
		}
		a := action.String
		if _, seen := cur.counts[a]; !seen {
			cur.order = append(cur.order, a)
		}
		cur.counts[a]++
		if len(cur.items) >= 100000 {
			continue
		}
		ver := version.String + "-" + rel.String
		if epoch.Int64 != 0 {
			ver = fmt.Sprint(epoch.Int64) + ":" + ver
		}
		pkg := clean(name.String)
		typ := dnfActionType[a]
		if typ == "" {
			typ = "package-changed"
		}
		f := map[string]any{"package_manager": "dnf", "package": pkg, "version": clean(ver), "arch": clean(arch.String),
			"action": a, "reason": reason.String, "transaction": cur.id, "command": cur.f["command"]}
		if repo.String != "" {
			f["repository"] = clean(repo.String)
		}
		if istate.String != "" && istate.String != "Ok" {
			f["item_state"] = istate.String
		}
		summary := "Package " + pkg + " " + clean(ver) + "." + clean(arch.String) + ": " + strings.ToLower(a) + " (dnf, reason " + strings.ToLower(reason.String) + ")"
		f["meaning"] = summary
		cur.items = append(cur.items, Event{Stamp: cur.stamp, Type: typ, Category: CatLog, Source: kind, Host: ctx.Host, Message: summary, Fields: f})
	}
	if err := rows.Err(); err != nil {
		return n, err
	}
	if err := flush(); err != nil {
		return n, err
	}
	if undated > 0 {
		ctx.Note("%d dnf transactions have no usable time and are not on the timeline", undated)
	}
	return n, nil
}
