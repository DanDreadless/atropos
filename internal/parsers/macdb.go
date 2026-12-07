package parsers

import (
	"database/sql"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DanDreadless/atropos/internal/plist"
	"github.com/DanDreadless/atropos/internal/timeutil"
)

// macOS's own SQLite databases, each recognised by its tables and columns,
// never by the file's name: the quarantine events (what was downloaded,
// by which program, from where), Safari's History.db (visits, redirects,
// and the ranges of history deleted), TCC.db (which program was allowed or
// refused the camera, microphone, full disk access and the rest), the
// Notification Center database (each notification with its title and
// text), KnowledgeC (app use, screen and lock state, web visits, with the
// local offset of each), and the application usage database of older
// releases. Most times are Mac absolute time: seconds since 1 January 2001
// UTC, kept as a double; TCC and application usage keep Unix seconds.

func macStamp(secs float64) (timeutil.Stamp, bool) {
	if secs == 0 || math.IsNaN(secs) || math.IsInf(secs, 0) {
		return timeutil.Stamp{}, false
	}
	t, ok := plist.MacTime(secs)
	if !ok || !timeutil.Plausible(t) {
		return timeutil.Stamp{}, false
	}
	return timeutil.FromTimeNative(t, "Mac absolute time "+strconv.FormatFloat(secs, 'f', -1, 64))
}

const macTimeFormat = "Mac absolute time: seconds since 1 January 2001 UTC, read to the microsecond"

func unixSecStamp(secs int64) (timeutil.Stamp, bool) {
	if secs <= 0 {
		return timeutil.Stamp{}, false
	}
	t := time.Unix(secs, 0)
	if !timeutil.Plausible(t) {
		return timeutil.Stamp{}, false
	}
	return timeutil.FromTimeNative(t, fmt.Sprintf("unix %d", secs))
}

func nstr(s sql.NullString) string {
	if !s.Valid {
		return ""
	}
	return clean(s.String)
}

// macDatabases runs every reader whose tables the database has.
func macDatabases(ctx *Context, db *sql.DB, tables map[string]bool) int {
	done := 0
	run := func(what string, f func(*Context, *sql.DB) (int, error)) {
		n, err := f(ctx, db)
		if err != nil {
			ctx.Warn("%s: %v", what, err)
		}
		done += n
	}
	if tables["lsquarantineevent"] {
		run("quarantine events", macQuarantine)
	}
	if tables["history_items"] && tables["history_visits"] {
		run("Safari history", safariHistoryDB)
	}
	if tables["access"] {
		if c, _ := columns(db, "access"); c["service"] && c["client"] && c["client_type"] {
			run("privacy permissions (TCC)", macTCC)
		}
	}
	if tables["record"] && tables["app"] {
		if c, _ := columns(db, "record"); c["data"] && c["delivered_date"] && c["app_id"] {
			run("Notification Center", macNotifications)
		}
	}
	if tables["zobject"] && tables["zsource"] {
		if c, _ := columns(db, "ZOBJECT"); c["zstreamname"] && c["zstartdate"] {
			run("KnowledgeC", macKnowledgeC)
		}
	}
	if tables["application_usage"] {
		if c, _ := columns(db, "application_usage"); c["bundle_id"] && c["last_time"] {
			run("application usage", macAppUsage)
		}
	}
	return done
}

// ------------------------------------------------------------ quarantine ----

// macQuarantine reads LSQuarantineEvent (QuarantineEventsV2, and the
// older QuarantineEvents): each file a program downloaded and marked as from
// the internet, the Mac counterpart of a Zone.Identifier. The record names
// where the file came from, not where it was saved.
func macQuarantine(ctx *Context, db *sql.DB) (int, error) {
	c, err := columns(db, "LSQuarantineEvent")
	if err != nil {
		return 0, err
	}
	q := `SELECT ` + sel(c, "lsquarantineeventidentifier", "LSQuarantineEventIdentifier", "''") + `, ` +
		sel(c, "lsquarantinetimestamp", "LSQuarantineTimeStamp", "0") + `, ` +
		sel(c, "lsquarantineagentbundleidentifier", "LSQuarantineAgentBundleIdentifier", "NULL") + `, ` +
		sel(c, "lsquarantineagentname", "LSQuarantineAgentName", "NULL") + `, ` +
		sel(c, "lsquarantinedataurlstring", "LSQuarantineDataURLString", "NULL") + `, ` +
		sel(c, "lsquarantinesendername", "LSQuarantineSenderName", "NULL") + `, ` +
		sel(c, "lsquarantinesenderaddress", "LSQuarantineSenderAddress", "NULL") + `, ` +
		sel(c, "lsquarantinetypenumber", "LSQuarantineTypeNumber", "NULL") + `, ` +
		sel(c, "lsquarantineorigintitle", "LSQuarantineOriginTitle", "NULL") + `, ` +
		sel(c, "lsquarantineoriginurlstring", "LSQuarantineOriginURLString", "NULL") +
		` FROM LSQuarantineEvent ORDER BY rowid`
	rows, err := db.Query(q)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n, odd := 0, 0
	for rows.Next() {
		var id string
		var ts sql.NullFloat64
		var bundle, agent, data, sender, senderAddr, title, origin sql.NullString
		var typ sql.NullInt64
		if err := rows.Scan(&id, &ts, &bundle, &agent, &data, &sender, &senderAddr, &typ, &title, &origin); err != nil {
			return n, err
		}
		st, ok := macStamp(ts.Float64)
		if !ok {
			odd++
			continue
		}
		f := map[string]any{"time_format": macTimeFormat, "event_id": clean(id)}
		set := func(k, v string) {
			if v != "" {
				f[k] = v
			}
		}
		set("agent", nstr(agent))
		set("agent_bundle_id", nstr(bundle))
		set("url", nstr(data))
		set("origin_url", nstr(origin))
		set("origin_title", nstr(title))
		set("sender_name", nstr(sender))
		set("sender_address", nstr(senderAddr))
		if typ.Valid {
			f["quarantine_type"] = typ.Int64
		}
		if d := urlDomain(nstr(data)); d != "" {
			f["domain"] = d
		}
		user := profileUser(ctx, f)
		who := nstr(agent)
		if who == "" {
			who = nstr(bundle)
		}
		if who == "" {
			who = "a program"
		}
		msg := fmt.Sprintf("Downloaded by %s: %s", who, trunc(nstr(data), 500))
		if o := nstr(origin); o != "" && o != nstr(data) {
			msg += " (from the page " + trunc(o, 300) + ")"
		}
		if nstr(data) == "" {
			msg = fmt.Sprintf("Downloaded by %s, no address recorded", who)
		}
		f["meaning"] = "a file this program downloaded and marked as from the internet; the record does not name where the file was saved"
		if err := ctx.Emit(Event{Stamp: st, Type: "download-quarantined", Category: CatBrowser, Source: "quarantine", Host: ctx.Host, User: user,
			Path: nstr(data), Message: trunc(msg, maxMessage), Fields: f, Ref: "LSQuarantineEvent " + clean(id)}); err != nil {
			return n, err
		}
		n++
	}
	if odd > 0 {
		ctx.Note("%d quarantine events have no readable time and are not on the timeline", odd)
	}
	return n, rows.Err()
}

// --------------------------------------------------------------- Safari ----

// safariHistoryDB reads Safari's History.db (Safari 7 and later): every
// visit with its page's address and title, redirects, and the ranges of
// history someone deleted (history_tombstones).
func safariHistoryDB(ctx *Context, db *sql.DB) (int, error) {
	vc, err := columns(db, "history_visits")
	if err != nil {
		return 0, err
	}
	q := `SELECT v.id, v.visit_time, i.url, i.visit_count, ` +
		sel(vc, "title", "v.title", "NULL") + `, ` +
		sel(vc, "load_successful", "v.load_successful", "1") + `, ` +
		sel(vc, "http_non_get", "v.http_non_get", "0") + `, ` +
		sel(vc, "synthesized", "v.synthesized", "0") + `, ` +
		sel(vc, "redirect_source", "v.redirect_source", "NULL") + `, ` +
		sel(vc, "redirect_destination", "v.redirect_destination", "NULL") + `, ` +
		sel(vc, "origin", "v.origin", "NULL") +
		` FROM history_visits v JOIN history_items i ON i.id = v.history_item ORDER BY v.id`
	rows, err := db.Query(q)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n, odd := 0, 0
	for rows.Next() {
		var id int64
		var vt sql.NullFloat64
		var u string
		var count sql.NullInt64
		var title sql.NullString
		var ok1, nonGet, synth sql.NullInt64
		var rsrc, rdst, origin sql.NullInt64
		if err := rows.Scan(&id, &vt, &u, &count, &title, &ok1, &nonGet, &synth, &rsrc, &rdst, &origin); err != nil {
			return n, err
		}
		st, ok := macStamp(vt.Float64)
		if !ok {
			odd++
			continue
		}
		f := map[string]any{"browser": "Safari", "url": clean(u), "visit_id": id, "time_format": macTimeFormat}
		if t := nstr(title); t != "" {
			f["title"] = t
		}
		if count.Valid {
			f["visit_count"] = count.Int64
		}
		if ok1.Valid && ok1.Int64 == 0 {
			f["load_successful"] = false
		}
		if nonGet.Int64 != 0 {
			f["http_non_get"] = true
		}
		if synth.Int64 != 0 {
			f["synthesized"] = true
		}
		if rsrc.Valid {
			f["redirected_from_visit"] = rsrc.Int64
		}
		if rdst.Valid {
			f["redirected_to_visit"] = rdst.Int64
		}
		if origin.Valid {
			f["origin"] = origin.Int64
		}
		if d := urlDomain(u); d != "" {
			f["domain"] = d
		}
		user := profileUser(ctx, f)
		cat, how := CatBrowser, ""
		if rsrc.Valid {
			cat, how = CatBrowserAuto, " (reached by a redirect)"
		}
		msg := "Visited (Safari)" + how + ": " + trunc(clean(u), 500)
		if t := nstr(title); t != "" {
			msg += " — " + trunc(t, 200)
		}
		if err := ctx.Emit(Event{Stamp: st, Type: "url-visited", Category: cat, Source: "browser", Host: ctx.Host, User: user,
			Path: clean(u), Message: msg, Fields: f, Ref: fmt.Sprintf("history_visits id %d", id)}); err != nil {
			return n, err
		}
		n++
	}
	if err := rows.Err(); err != nil {
		return n, err
	}
	rows.Close()
	tables, _ := db.Query(`SELECT 1 FROM sqlite_master WHERE type='table' AND name='history_tombstones'`)
	has := tables.Next()
	tables.Close()
	if has {
		tn, todd, err := safariTombstones(ctx, db)
		n += tn
		odd += todd
		if err != nil {
			return n, err
		}
	}
	if odd > 0 {
		ctx.Note("%d Safari history rows have no readable time and are not on the timeline", odd)
	}
	return n, nil
}

func safariTombstones(ctx *Context, db *sql.DB) (int, int, error) {
	rows, err := db.Query(`SELECT id, start_time, end_time, url FROM history_tombstones ORDER BY id`)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	n, odd := 0, 0
	for rows.Next() {
		var id int64
		var start, end sql.NullFloat64
		var u sql.NullString
		if err := rows.Scan(&id, &start, &end, &u); err != nil {
			return n, odd, err
		}
		f := map[string]any{"browser": "Safari", "time_format": macTimeFormat,
			"meaning": "Safari's history was deleted for this period; the event's time is the start of the period, and when the deletion was made is not recorded"}
		st, ok := macStamp(start.Float64)
		all := false
		if !ok && start.Valid && start.Float64 < -60e9 {
			// Apple's "distant past" (year 1): everything before the end
			// was deleted. The end is then usually the moment of clearing.
			st, ok = macStamp(end.Float64)
			all = true
			f["meaning"] = "all of Safari's history up to this time was deleted (the period starts at Apple's \"distant past\"); the time is the end of the period, which for this kind of deletion is usually when it was made"
			f["start_time"] = "distant past (year 1)"
		}
		if !ok {
			odd++
			continue
		}
		what := "all addresses"
		if x := nstr(u); x != "" {
			f["url"] = x
			what = trunc(x, 500)
		}
		endTxt := ""
		if es, ok := macStamp(end.Float64); ok {
			f["end_time"] = es.UTC.UTC().Format(time.RFC3339Nano)
			endTxt = " to " + es.UTC.UTC().Format("2006-01-02 15:04:05")
		}
		user := profileUser(ctx, f)
		msg := fmt.Sprintf("Safari history deleted (%s), for the period from this time%s", what, endTxt)
		if all {
			msg = fmt.Sprintf("Safari history deleted (%s), everything up to this time", what)
		}
		if err := ctx.Emit(Event{Stamp: st, Type: "history-deleted", Category: CatBrowser, Source: "browser", Host: ctx.Host, User: user,
			Path: nstr(u), Message: msg, Fields: f,
			Ref: fmt.Sprintf("history_tombstones id %d", id)}); err != nil {
			return n, odd, err
		}
		n++
	}
	return n, odd, rows.Err()
}

// ------------------------------------------------------------------ TCC ----

// tccServices names the services most often asked about.
var tccServices = map[string]string{
	"SystemPolicyAllFiles": "Full Disk Access", "Accessibility": "Accessibility (control of the computer)",
	"ScreenCapture": "Screen Recording", "Microphone": "Microphone", "Camera": "Camera", "ListenEvent": "Input Monitoring",
	"PostEvent": "sending keystrokes and clicks", "AppleEvents": "Automation (controlling another app)",
	"SystemPolicyDesktopFolder": "the Desktop folder", "SystemPolicyDocumentsFolder": "the Documents folder",
	"SystemPolicyDownloadsFolder": "the Downloads folder", "SystemPolicyRemovableVolumes": "removable volumes",
	"SystemPolicyNetworkVolumes": "network volumes", "SystemPolicySysAdminFiles": "administrator files",
	"AddressBook": "Contacts", "Calendar": "Calendars", "Reminders": "Reminders", "Photos": "Photos", "Location": "Location",
	"DeveloperTool": "Developer Tools", "EndpointSecurityClient": "Endpoint Security", "BluetoothAlways": "Bluetooth",
}

// tccAuth is auth_value in TCC.db from macOS 11 (Big Sur).
var tccAuth = map[int64]string{0: "denied", 1: "unknown", 2: "allowed", 3: "limited"}

// macTCC reads TCC.db's access table: each program's permission for a
// service, and when it was last changed. Before macOS 11 the table has
// allowed (0 or 1); from 11, auth_value and auth_reason.
func macTCC(ctx *Context, db *sql.DB) (int, error) {
	c, err := columns(db, "access")
	if err != nil {
		return 0, err
	}
	q := `SELECT service, client, client_type, ` +
		sel(c, "allowed", "allowed", "NULL") + `, ` +
		sel(c, "auth_value", "auth_value", "NULL") + `, ` +
		sel(c, "auth_reason", "auth_reason", "NULL") + `, ` +
		sel(c, "prompt_count", "prompt_count", "NULL") + `, ` +
		sel(c, "indirect_object_identifier", "indirect_object_identifier", "NULL") + `, ` +
		sel(c, "last_modified", "last_modified", "0") + ` FROM access ORDER BY rowid`
	rows, err := db.Query(q)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n, undated := 0, 0
	for rows.Next() {
		var service, client string
		var ctype sql.NullInt64
		var allowed, authValue, authReason, prompts sql.NullInt64
		var indirect sql.NullString
		var mod sql.NullInt64
		if err := rows.Scan(&service, &client, &ctype, &allowed, &authValue, &authReason, &prompts, &indirect, &mod); err != nil {
			return n, err
		}
		svc := strings.TrimPrefix(service, "kTCCService")
		name := tccServices[svc]
		if name == "" {
			name = svc
		}
		decision := "unknown"
		switch {
		case authValue.Valid:
			if d, ok := tccAuth[authValue.Int64]; ok {
				decision = d
			} else {
				decision = fmt.Sprintf("auth_value %d", authValue.Int64)
			}
		case allowed.Valid:
			decision = map[bool]string{true: "allowed", false: "denied"}[allowed.Int64 != 0]
		}
		f := map[string]any{"service": clean(service), "service_name": name, "client": clean(client), "decision": decision,
			"time_format": "Unix seconds (last_modified)", "meaning": "when this permission was last set, by the user, the system or a profile"}
		switch ctype.Int64 {
		case 0:
			f["client_type"] = "bundle identifier"
		case 1:
			f["client_type"] = "path"
		default:
			f["client_type"] = ctype.Int64
		}
		if authReason.Valid {
			f["auth_reason"] = authReason.Int64
		}
		if prompts.Valid {
			f["prompt_count"] = prompts.Int64
		}
		if ind := nstr(indirect); ind != "" && ind != "UNUSED" {
			f["target"] = ind
		}
		st, ok := unixSecStamp(mod.Int64)
		if !ok {
			undated++
			continue
		}
		user := profileUser(ctx, f)
		cat := CatSecurity
		msg := fmt.Sprintf("Privacy permission %s: %s for %s", decision, name, clean(client))
		if t, ok := f["target"].(string); ok {
			msg += " (over " + t + ")"
		}
		path := ""
		if ctype.Int64 == 1 {
			path = clean(client)
		}
		if err := ctx.Emit(Event{Stamp: st, Type: "privacy-permission-set", Category: cat, Source: "tcc", Host: ctx.Host, User: user,
			Path: path, Message: msg, Fields: f, Ref: fmt.Sprintf("access %s / %s", clean(service), clean(client))}); err != nil {
			return n, err
		}
		n++
	}
	if undated > 0 {
		ctx.Note("%d permissions have no time of their own (last_modified) and are not on the timeline", undated)
	}
	return n, rows.Err()
}

// ---------------------------------------------------- Notification Center ----

// macNotifications reads the Notification Center database (macOS 10.10
// on): each notification delivered, with the app that sent it, and its
// title, subtitle and text from the property list kept with it.
func macNotifications(ctx *Context, db *sql.DB) (int, error) {
	rows, err := db.Query(`SELECT r.rec_id, a.identifier, r.data, r.delivered_date, r.presented FROM record r LEFT JOIN app a ON a.app_id = r.app_id ORDER BY r.rec_id`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n, odd, unread := 0, 0, 0
	for rows.Next() {
		var id int64
		var app sql.NullString
		var data []byte
		var delivered sql.NullFloat64
		var presented sql.NullInt64
		if err := rows.Scan(&id, &app, &data, &delivered, &presented); err != nil {
			return n, err
		}
		f := map[string]any{"app": nstr(app), "time_format": macTimeFormat}
		if presented.Valid {
			f["presented"] = presented.Int64 != 0
		}
		secs := delivered.Float64
		if len(data) > 0 && len(data) < 4<<20 {
			if doc, err := plist.Parse(data); err == nil {
				root := doc.Root
				if a := root.Get("app").Text(); a != "" && f["app"] == "" {
					f["app"] = clean(a)
				}
				req := root.Get("req")
				for _, k := range []struct{ key, field string }{{"titl", "title"}, {"subt", "subtitle"}, {"body", "body"}} {
					if s := req.Get(k.key).Text(); s != "" {
						f[k.field] = trunc(clean(s), 2000)
					}
				}
				if secs == 0 {
					if d := root.Get("date"); d != nil && d.Kind == plist.Real {
						secs = d.Real
					}
				}
			} else {
				unread++
			}
		}
		st, ok := macStamp(secs)
		if !ok {
			odd++
			continue
		}
		user := profileUser(ctx, f)
		msg := "Notification from " + f["app"].(string)
		if f["app"] == "" {
			msg = "Notification"
		}
		for _, k := range []string{"title", "subtitle", "body"} {
			if s, ok := f[k].(string); ok {
				msg += ": " + trunc(s, 500)
			}
		}
		if err := ctx.Emit(Event{Stamp: st, Type: "notification-delivered", Category: CatLog, Source: "notification-center", Host: ctx.Host, User: user,
			Message: trunc(msg, maxMessage), Fields: f, Ref: fmt.Sprintf("record rec_id %d", id)}); err != nil {
			return n, err
		}
		n++
	}
	if odd > 0 {
		ctx.Note("%d notifications have no readable delivery time and are not on the timeline", odd)
	}
	if unread > 0 {
		ctx.Warn("%d notifications' property lists could not be read; they are on the timeline without their text", unread)
	}
	return n, rows.Err()
}

// ------------------------------------------------------------ KnowledgeC ----

// knowledgeStreams gives the streams most often read their meaning.
var knowledgeStreams = map[string]struct{ typ, cat, what string }{
	"/app/inFocus":           {"app-in-focus", CatExecution, "App in use (in front)"},
	"/app/usage":             {"app-usage", CatExecution, "App in use"},
	"/app/activity":          {"app-activity", CatExecution, "App activity"},
	"/app/webUsage":          {"app-web-usage", CatBrowser, "Web use in an app"},
	"/safari/history":        {"url-visited", CatBrowser, "Visited (Safari, KnowledgeC)"},
	"/display/isBacklit":     {"display-backlight", CatLog, "Display backlight"},
	"/device/isLocked":       {"device-lock-state", CatAccount, "Screen lock"},
	"/device/isPluggedIn":    {"device-plugged-in", CatLog, "Power adapter"},
	"/media/nowPlaying":      {"media-playing", CatLog, "Media playing"},
	"/notification/usage":    {"notification-usage", CatLog, "Notification"},
	"/bluetooth/isConnected": {"bluetooth-connection", CatDevice, "Bluetooth device"},
	"/activity/level":        {"activity-level", CatLog, "Activity level"},
}

// macKnowledgeC reads ZOBJECT: each record of a stream with its start and
// end, the value (an app's bundle id, an address, or a number), the source
// device, the offset from UTC the Mac had then, and the structured
// metadata kept with it.
func macKnowledgeC(ctx *Context, db *sql.DB) (int, error) {
	oc, err := columns(db, "ZOBJECT")
	if err != nil {
		return 0, err
	}
	sc, _ := columns(db, "ZSOURCE")
	mc, _ := columns(db, "ZSTRUCTUREDMETADATA")
	q := `SELECT o.Z_PK, o.ZSTREAMNAME, o.ZSTARTDATE, ` + sel(oc, "zenddate", "o.ZENDDATE", "NULL") + `, ` +
		sel(oc, "zcreationdate", "o.ZCREATIONDATE", "NULL") + `, ` + sel(oc, "zvaluestring", "o.ZVALUESTRING", "NULL") + `, ` +
		sel(oc, "zvalueinteger", "o.ZVALUEINTEGER", "NULL") + `, ` + sel(oc, "zvaluedouble", "o.ZVALUEDOUBLE", "NULL") + `, ` +
		sel(oc, "zsecondsfromgmt", "o.ZSECONDSFROMGMT", "NULL") + `, ` +
		sel(sc, "zbundleid", "s.ZBUNDLEID", "NULL") + `, ` + sel(sc, "zdeviceid", "s.ZDEVICEID", "NULL") + `, ` +
		sel(oc, "zstructuredmetadata", "o.ZSTRUCTUREDMETADATA", "NULL") +
		` FROM ZOBJECT o LEFT JOIN ZSOURCE s ON s.Z_PK = o.ZSOURCE ORDER BY o.Z_PK`
	if !sc["z_pk"] {
		q = strings.Replace(q, " LEFT JOIN ZSOURCE s ON s.Z_PK = o.ZSOURCE", "", 1)
	}
	rows, err := db.Query(q)
	if err != nil {
		return 0, err
	}
	type rec struct {
		pk                 int64
		stream             string
		start, end, create sql.NullFloat64
		vs                 sql.NullString
		vi                 sql.NullInt64
		vd                 sql.NullFloat64
		gmt                sql.NullInt64
		bundle, device     sql.NullString
		meta               sql.NullInt64
	}
	var recs []rec
	for rows.Next() {
		var r rec
		var stream sql.NullString
		if err := rows.Scan(&r.pk, &stream, &r.start, &r.end, &r.create, &r.vs, &r.vi, &r.vd, &r.gmt, &r.bundle, &r.device, &r.meta); err != nil {
			rows.Close()
			return 0, err
		}
		r.stream = nstr(stream)
		recs = append(recs, r)
		if len(recs) > 5_000_000 {
			ctx.Warn("KnowledgeC: more than 5,000,000 records; the rest were not read")
			break
		}
	}
	rows.Close()
	meta := knowledgeMetadata(db, mc)
	n, odd := 0, 0
	streams := map[string]int{}
	for _, r := range recs {
		st, ok := macStamp(r.start.Float64)
		if !ok {
			odd++
			continue
		}
		streams[r.stream]++
		f := map[string]any{"stream": r.stream, "time_format": macTimeFormat, "meaning": "the time is the start of the record; its end is in end_time"}
		if es, ok := macStamp(r.end.Float64); ok {
			f["end_time"] = es.UTC.UTC().Format(time.RFC3339Nano)
			if d := r.end.Float64 - r.start.Float64; d >= 0 {
				f["duration_seconds"] = math.Round(d*1e6) / 1e6
			}
		}
		if cs, ok := macStamp(r.create.Float64); ok {
			f["recorded_time"] = cs.UTC.UTC().Format(time.RFC3339Nano)
		}
		value := ""
		switch {
		case r.vs.Valid && r.vs.String != "":
			value = clean(r.vs.String)
			f["value"] = value
		case r.vi.Valid:
			value = strconv.FormatInt(r.vi.Int64, 10)
			f["value"] = r.vi.Int64
		case r.vd.Valid:
			value = strconv.FormatFloat(r.vd.Float64, 'f', -1, 64)
			f["value"] = r.vd.Float64
		}
		if r.gmt.Valid {
			f["seconds_from_utc"] = r.gmt.Int64
		}
		if b := nstr(r.bundle); b != "" {
			f["source_bundle_id"] = b
		}
		if d := nstr(r.device); d != "" {
			f["device_id"] = d
			f["device_note"] = "a device id on the record's source: often a record synced from another device"
		}
		if m := meta[r.meta.Int64]; r.meta.Valid && len(m) > 0 {
			f["metadata"] = m
		}
		ks, known := knowledgeStreams[r.stream]
		if !known {
			ks = struct{ typ, cat, what string }{"knowledgec-record", CatLog, "KnowledgeC " + r.stream}
		}
		path := ""
		if ks.cat == CatBrowser && strings.Contains(value, "://") {
			path = value
			if d := urlDomain(value); d != "" {
				f["domain"] = d
			}
		}
		msg := ks.what
		if value != "" {
			msg += ": " + trunc(value, 500)
		}
		if m, ok := f["metadata"].(map[string]any); ok {
			keys := make([]string, 0, len(m))
			for k := range m {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if t, isStr := m[k].(string); isStr && strings.HasSuffix(k, ".title") && t != "" {
					msg += " — " + trunc(t, 200)
					break
				}
			}
		}
		if r.stream == "/display/isBacklit" || r.stream == "/device/isLocked" || r.stream == "/device/isPluggedIn" || r.stream == "/bluetooth/isConnected" {
			if r.vi.Valid {
				msg = ks.what + map[bool]string{true: ": on", false: ": off"}[r.vi.Int64 != 0]
				if r.stream == "/device/isLocked" {
					msg = ks.what + map[bool]string{true: ": locked", false: ": unlocked"}[r.vi.Int64 != 0]
				}
			}
		}
		if d, ok := f["duration_seconds"].(float64); ok && d > 0 {
			msg += fmt.Sprintf(" (for %s)", (time.Duration(d * float64(time.Second))).Round(time.Second))
		}
		user := profileUser(ctx, f)
		if err := ctx.Emit(Event{Stamp: st, Type: ks.typ, Category: ks.cat, Source: "knowledgec", Host: ctx.Host, User: user, Path: path,
			Message: trunc(msg, maxMessage), Fields: f, Ref: fmt.Sprintf("ZOBJECT Z_PK %d", r.pk)}); err != nil {
			return n, err
		}
		n++
	}
	if len(streams) > 0 {
		var names []string
		for s := range streams {
			names = append(names, s)
		}
		sort.Strings(names)
		var parts []string
		for _, s := range names {
			parts = append(parts, fmt.Sprintf("%s %d", s, streams[s]))
		}
		ctx.Note("KnowledgeC records by stream: %s", strings.Join(parts, ", "))
	}
	if odd > 0 {
		ctx.Note("%d KnowledgeC records have no readable start time and are not on the timeline", odd)
	}
	return n, nil
}

// knowledgeMetadata reads ZSTRUCTUREDMETADATA whole: per row, its columns
// that hold a value, named without Core Data's prefixes.
func knowledgeMetadata(db *sql.DB, mc map[string]bool) map[int64]map[string]any {
	out := map[int64]map[string]any{}
	if !mc["z_pk"] {
		return out
	}
	rows, err := db.Query(`SELECT * FROM ZSTRUCTUREDMETADATA LIMIT 1000000`)
	if err != nil {
		return out
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if rows.Scan(ptrs...) != nil {
			continue
		}
		var pk int64
		m := map[string]any{}
		for i, c := range cols {
			lc := strings.ToLower(c)
			switch lc {
			case "z_pk":
				if v, ok := vals[i].(int64); ok {
					pk = v
				}
				continue
			case "z_ent", "z_opt":
				continue
			}
			name := strings.TrimPrefix(strings.TrimPrefix(lc, "z_dk"), "z")
			name = strings.TrimPrefix(name, "_")
			// Z_DKSAFARIHISTORYMETADATAKEY__TITLE: safarihistory.title.
			if i := strings.Index(name, "metadatakey__"); i >= 0 {
				name = name[:i] + "." + name[i+len("metadatakey__"):]
			}
			switch v := vals[i].(type) {
			case nil:
			case string:
				if v != "" {
					m[name] = trunc(clean(v), 1000)
				}
			case []byte:
				if len(v) > 0 {
					m[name] = fmt.Sprintf("(%d bytes)", len(v))
				}
			case int64, float64:
				m[name] = v
			}
		}
		if len(m) > 0 {
			out[pk] = m
		}
	}
	return out
}

// ------------------------------------------------------- application usage ----

// macAppUsage reads the application_usage database of older macOS
// (10.5 to 10.7): per app and event, the last time and how many times.
func macAppUsage(ctx *Context, db *sql.DB) (int, error) {
	c, err := columns(db, "application_usage")
	if err != nil {
		return 0, err
	}
	rows, err := db.Query(`SELECT ` + sel(c, "event", "event", "''") + `, bundle_id, ` + sel(c, "app_version", "app_version", "''") + `, ` +
		sel(c, "app_path", "app_path", "''") + `, last_time, ` + sel(c, "number_times", "number_times", "0") + ` FROM application_usage ORDER BY rowid`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n, odd := 0, 0
	for rows.Next() {
		var ev, bundle, ver, path sql.NullString
		var last, times sql.NullInt64
		if err := rows.Scan(&ev, &bundle, &ver, &path, &last, &times); err != nil {
			return n, err
		}
		st, ok := unixSecStamp(last.Int64)
		if !ok {
			odd++
			continue
		}
		f := map[string]any{"usage_event": nstr(ev), "bundle_id": nstr(bundle), "app_version": nstr(ver), "count": times.Int64,
			"time_format": "Unix seconds", "meaning": "the last time of this event for this app, and how many times it happened"}
		user := profileUser(ctx, f)
		if err := ctx.Emit(Event{Stamp: st, Type: "app-last-used", Category: CatExecution, Source: "application-usage", Host: ctx.Host, User: user,
			Path: nstr(path), Message: fmt.Sprintf("Last %s: %s (%d times)", nstr(ev), nstr(path), times.Int64), Fields: f,
			Ref: fmt.Sprintf("application_usage %s / %s", nstr(ev), nstr(bundle))}); err != nil {
			return n, err
		}
		n++
	}
	if odd > 0 {
		ctx.Note("%d application usage rows have no readable time", odd)
	}
	return n, rows.Err()
}
