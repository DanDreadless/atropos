package parsers

import (
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/DanDreadless/atropos/internal/plist"
	"github.com/DanDreadless/atropos/internal/timeutil"
)

// Apple property lists, binary and XML (internal/plist). Every date a list
// holds goes on the timeline with the path of keys that leads to it, since
// most of what macOS records (Wi-Fi networks, Bluetooth devices, Time
// Machine backups, software updates) is kept this way and the key is all
// that says what the date means. Some lists are recognised by their shape,
// never by their file name, and given their meaning:
//
//   - install history (/Library/Receipts/InstallHistory.plist): each
//     installation, with its packages;
//   - Safari's Downloads.plist: each download's start and end;
//   - Safari's History.plist (Safari 6 and before): each address's last
//     visit, a date kept as text;
//   - a launchd job (LaunchAgents and LaunchDaemons): what it runs and when,
//     as facts, since it holds no times;
//   - shared file lists (login items and recent items in older macOS): each
//     item's name, as facts;
//   - SystemConfiguration's preferences.plist: the computer's names.
//
// An NSKeyedArchiver archive is read as the objects it encodes, and a binary
// property list kept as data inside another is read too. All values are
// kept as text, one line per value, for searching.

type plistParser struct{}

func (plistParser) Name() string { return "plist" }
func (plistParser) Version() string {
	return "2 (native: binary and xml, nskeyedarchiver archives and lists embedded as data; bookmark data (path, volume, the target's and volume's creation dates); every date with its key path; install history, safari downloads and history, launchd jobs, shared file lists, the computer's names)"
}

const (
	maxPlist        = 64 << 20
	maxPlistText    = 16 << 20
	maxPlistNested  = 4
	maxPlistEmbeds  = 1000
	maxPlistWarns   = 20
	maxPlistContext = 12
)

func (plistParser) Parse(ctx *Context) error {
	if ctx.Size > maxPlist {
		return fmt.Errorf("property list of %d bytes is larger than the %d read", ctx.Size, maxPlist)
	}
	b, err := io.ReadAll(io.NewSectionReader(ctx.File, 0, ctx.Size))
	if err != nil {
		return err
	}
	return parsePlist(ctx, b)
}

// plistRun is one property list being read, with what is embedded in it.
type plistRun struct {
	ctx      *Context
	consumed map[*plist.Value]bool
	text     strings.Builder
	cut      bool
	events   int
	facts    int
	odd      int // dates outside what a timeline can hold
	unset    int // dates at the start of Apple's time, 1 January 2001
	embeds   int
	warns    int
}

func parsePlist(ctx *Context, b []byte) error {
	doc, err := plist.Parse(b)
	if err != nil {
		return err
	}
	r := &plistRun{ctx: ctx, consumed: map[*plist.Value]bool{}}
	if err := r.list(doc, "", 0); err != nil {
		return err
	}
	if doc.Trailing > 0 {
		ctx.Note("%d bytes after the end of the list (a signature, say) were not read", doc.Trailing)
	}
	if r.odd > 0 {
		ctx.Note("%d dates before 1980 or after 2100 (Apple writes its earliest and latest possible dates as \"never\" and \"always\") are not on the timeline; they are in the text", r.odd)
	}
	if r.unset > 0 {
		ctx.Note("%d dates are exactly 1 January 2001 00:00:00 UTC, the start of Apple's time: often a value that was never set; they are on the timeline and marked", r.unset)
	}
	if r.warns > maxPlistWarns {
		ctx.Warn("%d more damaged values are not listed one by one", r.warns-maxPlistWarns)
	}
	ctx.Text("property list values, one per line", r.cut, r.text.String())
	if r.events == 0 && r.facts == 0 {
		ctx.Note("the list holds no dates; its values are kept as text")
	}
	return nil
}

// list reads one document: the file, or a list embedded in it as data.
func (r *plistRun) list(doc *plist.Doc, prefix string, nested int) error {
	ctx := r.ctx
	for _, p := range doc.Problems {
		r.warns++
		if r.warns <= maxPlistWarns {
			ctx.Warn("%s%s", where(prefix), p)
		}
	}
	root := doc.Root
	if plist.IsArchive(root) {
		u, problems, err := plist.Unarchive(root)
		if err != nil {
			return err
		}
		for _, p := range problems {
			r.warns++
			if r.warns <= maxPlistWarns {
				ctx.Warn("%s%s", where(prefix), p)
			}
		}
		if prefix == "" {
			ctx.Note("an NSKeyedArchiver archive (%s form): read as the objects it encodes; key paths name those objects' fields", doc.Form)
		}
		root = u
	}
	if err := r.meanings(root, prefix); err != nil {
		return err
	}
	return r.walk(root, prefix, nil, nested, doc.Form)
}

func where(prefix string) string {
	if prefix == "" {
		return ""
	}
	return "in the list embedded at " + prefix + ": "
}

// keyPath joins a dictionary key onto a path.
func keyPath(path, key string) string { return path + "/" + key }

// walk visits every value: dates become events, everything becomes text,
// and binary lists kept as data are read in turn.
func (r *plistRun) walk(v *plist.Value, path string, parent *plist.Value, nested int, form string) error {
	switch v.Kind {
	case plist.Dict:
		for i, k := range v.Keys {
			if err := r.walk(v.Vals[i], keyPath(path, k), v, nested, form); err != nil {
				return err
			}
		}
		return nil
	case plist.Array, plist.Set:
		for i, c := range v.Items {
			if err := r.walk(c, fmt.Sprintf("%s[%d]", path, i), v, nested, form); err != nil {
				return err
			}
		}
		return nil
	}
	r.line(path, plistScalar(v))
	switch v.Kind {
	case plist.Date:
		if !r.consumed[v] {
			return r.date(v, path, parent, form)
		}
	case plist.Data:
		if plist.IsBookmark(v.Data) && r.embeds < maxPlistEmbeds {
			r.embeds++
			return r.bookmark(v, path, form)
		}
		if plist.IsBinary(v.Data) && nested < maxPlistNested && r.embeds < maxPlistEmbeds {
			r.embeds++
			doc, err := plist.Parse(v.Data)
			if err != nil {
				r.warns++
				if r.warns <= maxPlistWarns {
					r.ctx.Warn("%s: data that starts as a binary property list could not be read: %v", path, err)
				}
				return nil
			}
			return r.list(doc, path+" (embedded list)", nested+1)
		}
	}
	return nil
}

// bookmark reads bookmark data kept in a list: what it points to as text,
// the target's and volume's creation dates as events, and for a shared
// file list's item (an .sfl2 or .sfl3 archive's "Bookmark") the path as a
// fact.
func (r *plistRun) bookmark(v *plist.Value, path, form string) error {
	bm, err := plist.ParseBookmark(v.Data)
	if err != nil {
		return nil
	}
	at := path + " (bookmark)"
	for _, p := range bm.Problems {
		r.warns++
		if r.warns <= maxPlistWarns {
			r.ctx.Warn("%s: %s", at, p)
		}
	}
	for _, kv := range [][2]string{{"path", bm.Path}, {"volume_name", bm.VolumeName}, {"volume_path", bm.VolumePath}, {"volume_uuid", bm.VolumeUUID},
		{"user_name", bm.UserName}, {"display_name", bm.DisplayName}} {
		if kv[1] != "" {
			r.line(at+"/"+kv[0], kv[1])
		}
	}
	fields := map[string]any{"form": form, "bookmark_path": clean(bm.Path)}
	if bm.VolumeName != "" {
		fields["volume_name"] = clean(bm.VolumeName)
	}
	if bm.VolumeUUID != "" {
		fields["volume_uuid"] = clean(bm.VolumeUUID)
	}
	if bm.VolumePath != "" {
		fields["volume_path"] = clean(bm.VolumePath)
	}
	if bm.VolumeSize > 0 {
		fields["volume_size"] = bm.VolumeSize
	}
	if bm.UserName != "" {
		fields["bookmark_user"] = clean(bm.UserName)
	}
	if bm.HasUID {
		fields["bookmark_uid"] = bm.UID
	}
	if len(bm.IDs) > 0 {
		fields["inode"] = bm.IDs[len(bm.IDs)-1]
	}
	if strings.HasSuffix(path, "/Bookmark") && bm.Path != "" {
		r.fact("macos.shared_file_list_item", bm.Path, "the file a shared file list's item points to, from its bookmark at "+clean(path))
	}
	for _, d := range []struct {
		v                 *plist.Value
		key, typ, meaning string
		cat               string
	}{
		{bm.TargetCreated, "target_created", "bookmark-target-created", "the creation time of the file or folder the bookmark points to, as the bookmark recorded it when it was made", CatFileSystem},
		{bm.VolumeCreated, "volume_created", "bookmark-volume-created", "the creation time of the volume the bookmark's target is on, as the bookmark recorded it", CatLog},
	} {
		if d.v == nil {
			continue
		}
		r.line(at+"/"+d.key, plistScalar(d.v))
		st, ok := plistStamp(d.v)
		if !ok {
			r.odd++
			continue
		}
		f := map[string]any{"key_path": clean(at + "/" + d.key), "time_format": "Mac absolute time: seconds since 1 January 2001 UTC, a big-endian double in the bookmark, read to the microsecond", "meaning": d.meaning}
		for k, x := range fields {
			f[k] = x
		}
		what := "File or folder"
		if d.typ == "bookmark-volume-created" {
			what = "Volume " + strconv.Quote(clean(bm.VolumeName)) + " of"
		}
		msg := fmt.Sprintf("%s created, as a bookmark recorded it: %s", what, clean(bm.Path))
		if err := r.emit(Event{Stamp: st, Type: d.typ, Category: d.cat, Source: "plist", Path: clean(bm.Path), Message: msg, Fields: f,
			Ref: v.Ref + ", " + d.v.Ref}); err != nil {
			return err
		}
	}
	return nil
}

func (r *plistRun) line(path, value string) {
	if r.cut {
		return
	}
	l := clean(path) + " = " + clean(value) + "\n"
	if r.text.Len()+len(l) > maxPlistText {
		r.cut = true
		return
	}
	r.text.WriteString(l)
}

// plistScalar renders a value that is not a collection.
func plistScalar(v *plist.Value) string {
	switch v.Kind {
	case plist.Null:
		if strings.Contains(v.Ref, "(") {
			return "null " + v.Ref[strings.Index(v.Ref, "("):]
		}
		return "null"
	case plist.Bool:
		return strconv.FormatBool(v.Bool)
	case plist.Int:
		if v.Big {
			return strconv.FormatUint(uint64(v.Int), 10)
		}
		return strconv.FormatInt(v.Int, 10)
	case plist.Real:
		return strconv.FormatFloat(v.Real, 'g', -1, 64)
	case plist.Date:
		if v.RawDate != "" {
			return v.RawDate
		}
		if plausibleMac(v) {
			return v.Time.Format(time.RFC3339Nano)
		}
		return "Mac absolute time " + strconv.FormatFloat(v.Secs, 'f', -1, 64)
	case plist.Data:
		if utf8.Valid(v.Data) && printable(v.Data) {
			return strconv.Quote(trunc(string(v.Data), 1024))
		}
		n := min(len(v.Data), 64)
		s := fmt.Sprintf("<%d bytes> %s", len(v.Data), hex.EncodeToString(v.Data[:n]))
		if n < len(v.Data) {
			s += "…"
		}
		return s
	case plist.String:
		return strconv.Quote(trunc(v.Str, 4096))
	case plist.UID:
		return fmt.Sprintf("UID %d", v.UID)
	}
	return v.Kind.String()
}

func printable(b []byte) bool {
	for _, c := range b {
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' {
			return false
		}
	}
	return len(b) > 0
}

func plausibleMac(v *plist.Value) bool {
	return !v.Time.IsZero() && timeutil.Plausible(v.Time)
}

// plistStamp is a date's place on the timeline.
func plistStamp(v *plist.Value) (timeutil.Stamp, bool) {
	if !plausibleMac(v) {
		return timeutil.Stamp{}, false
	}
	raw := v.RawDate
	if raw == "" {
		raw = "Mac absolute time " + strconv.FormatFloat(v.Secs, 'f', -1, 64)
	}
	return timeutil.FromTimeNative(v.Time, raw)
}

func plistTimeFormat(v *plist.Value) string {
	if v.RawDate != "" {
		return "an ISO 8601 date in UTC (XML property list)"
	}
	return "Mac absolute time: seconds since 1 January 2001 UTC, kept as a double and read to the microsecond"
}

// date puts a date found nowhere more specific on the timeline, with the
// values beside it for context.
func (r *plistRun) date(v *plist.Value, path string, parent *plist.Value, form string) error {
	st, ok := plistStamp(v)
	if !ok {
		r.odd++
		return nil
	}
	fields := map[string]any{"key_path": clean(path), "time_format": plistTimeFormat(v), "form": form,
		"meaning": "a date kept in a property list under this key; what it records is whatever the program that wrote the list uses the key for"}
	if v.Secs == 0 {
		r.unset++
		fields["unset_value"] = "exactly 1 January 2001 00:00:00 UTC, the start of Apple's time: often a value that was never set"
	}
	var brief []string
	if parent != nil && parent.Kind == plist.Dict {
		context := map[string]any{}
		for i, k := range parent.Keys {
			c := parent.Vals[i]
			if c == v || len(context) >= maxPlistContext {
				continue
			}
			switch c.Kind {
			case plist.String:
				context[clean(k)] = clean(trunc(c.Str, 512))
				if len(brief) < 3 && c.Str != "" {
					brief = append(brief, clean(k)+" "+strconv.Quote(clean(trunc(c.Str, 80))))
				}
			case plist.Int, plist.Real, plist.Bool:
				context[clean(k)] = plistScalar(c)
			case plist.Date:
				context[clean(k)] = plistScalar(c)
			}
		}
		if len(context) > 0 {
			fields["context"] = context
		}
	}
	msg := "Property list date " + clean(path)
	if len(brief) > 0 {
		msg += " (" + strings.Join(brief, ", ") + ")"
	}
	return r.emit(Event{Stamp: st, Type: "plist-date", Category: CatLog, Source: "plist", Path: clean(path), Message: msg, Fields: fields, Ref: v.Ref})
}

func (r *plistRun) emit(e Event) error {
	e.Host = r.ctx.Host
	if e.User == "" {
		e.User = profileUser(r.ctx, e.Fields)
	}
	r.events++
	return r.ctx.Emit(e)
}

func (r *plistRun) fact(key, value, detail string) {
	r.facts++
	r.ctx.Fact(key, clean(value), detail)
}

// meanings recognises lists by their shape and records what they mean.
func (r *plistRun) meanings(root *plist.Value, prefix string) error {
	if prefix != "" {
		return nil // embedded lists get dates and text only
	}
	switch {
	case isInstallHistory(root):
		return r.installHistory(root)
	case root.Get("DownloadHistory") != nil && root.Get("DownloadHistory").Kind == plist.Array:
		return r.safariDownloads(root.Get("DownloadHistory"))
	case root.Get("WebHistoryDates") != nil && root.Get("WebHistoryDates").Kind == plist.Array:
		return r.safariHistory(root.Get("WebHistoryDates"))
	case root.Get("Label").Text() != "" && (root.Get("Program").Text() != "" || root.Get("ProgramArguments") != nil):
		r.launchdJob(root)
	}
	r.sharedFileLists(root, "")
	r.systemNames(root)
	return nil
}

func isInstallHistory(root *plist.Value) bool {
	if root.Kind != plist.Array || len(root.Items) == 0 {
		return false
	}
	for _, it := range root.Items {
		if it.Get("date") == nil || it.Get("date").Kind != plist.Date || (it.Get("displayName") == nil && it.Get("processName") == nil) {
			return false
		}
	}
	return true
}

func (r *plistRun) installHistory(root *plist.Value) error {
	for i, it := range root.Items {
		d := it.Get("date")
		r.consumed[d] = true
		st, ok := plistStamp(d)
		if !ok {
			r.odd++
			continue
		}
		name, version, process := it.Get("displayName").Text(), it.Get("displayVersion").Text(), it.Get("processName").Text()
		fields := map[string]any{"display_name": clean(name), "display_version": clean(version), "process_name": clean(process), "key_path": fmt.Sprintf("[%d]/date", i),
			"time_format": plistTimeFormat(d), "meaning": "macOS's installer recorded this installation then (InstallHistory.plist)"}
		var pkgs []string
		if p := it.Get("packageIdentifiers"); p != nil {
			for _, x := range p.Items {
				if len(pkgs) < 500 {
					pkgs = append(pkgs, clean(x.Text()))
				}
			}
			fields["packages"] = pkgs
		}
		if c := it.Get("contentType").Text(); c != "" {
			fields["content_type"] = clean(c)
		}
		what := strings.TrimSpace(name + " " + version)
		if what == "" {
			what = "(no name)"
		}
		msg := fmt.Sprintf("Installed %s", clean(what))
		if process != "" {
			msg += " by " + clean(process)
		}
		if len(pkgs) > 0 {
			msg += fmt.Sprintf(" (%d package%s)", len(pkgs), map[bool]string{true: "", false: "s"}[len(pkgs) == 1])
		}
		if err := r.emit(Event{Stamp: st, Type: "software-installed", Category: CatLog, Source: "install-history", Path: clean(what),
			Message: msg, Fields: fields, Ref: fmt.Sprintf("entry %d, %s", i, d.Ref)}); err != nil {
			return err
		}
	}
	return nil
}

func (r *plistRun) safariDownloads(list *plist.Value) error {
	for i, it := range list.Items {
		from := it.Get("DownloadEntryURL").Text()
		path := it.Get("DownloadEntryPath").Text()
		fields := map[string]any{"browser": "Safari", "url": clean(from), "download_path": clean(path)}
		if p := it.Get("DownloadEntryPostPath").Text(); p != "" {
			fields["path_after_download"] = clean(p)
			fields["path_after_download_meaning"] = "where the file was moved when the download ended (Safari unpacks or renames some downloads)"
		}
		size := int64(-1)
		for _, k := range []struct{ key, field string }{{"DownloadEntryProgressTotalToLoad", "size"}, {"DownloadEntryProgressBytesSoFar", "bytes_received"}} {
			if v := it.Get(k.key); v != nil && v.Kind == plist.Int {
				fields[k.field] = v.Int
				if k.field == "size" {
					size = v.Int
				}
			}
		}
		if b := it.Get("DownloadEntryBookmarkBlob"); b != nil && b.Kind == plist.Data {
			if bm, err := plist.ParseBookmark(b.Data); err == nil && bm.Path != "" {
				fields["bookmark_path"] = clean(bm.Path)
				fields["bookmark_path_meaning"] = "where the file was when Safari made its bookmark of it"
			}
		}
		if id := it.Get("DownloadEntryIdentifier").Text(); id != "" {
			fields["download_id"] = clean(id)
		}
		if d := urlDomain(from); d != "" {
			fields["domain"] = d
		}
		if v := it.Get("DownloadEntryRemoveWhenDoneKey"); v != nil && v.Kind == plist.Bool {
			fields["remove_when_done"] = v.Bool
		}
		sz := ""
		if size >= 0 {
			sz = fmt.Sprintf(" (%d bytes)", size)
		}
		for _, t := range []struct{ key, kind, word string }{{"DownloadEntryDateAddedKey", "download-started", "Download started"},
			{"DownloadEntryDateFinishedKey", "download-finished", "Download finished"}} {
			d := it.Get(t.key)
			if d == nil || d.Kind != plist.Date {
				continue
			}
			r.consumed[d] = true
			st, ok := plistStamp(d)
			if !ok {
				r.odd++
				continue
			}
			f := map[string]any{"time_format": plistTimeFormat(d), "key_path": fmt.Sprintf("/DownloadHistory[%d]/%s", i, t.key)}
			for k, v := range fields {
				f[k] = v
			}
			if err := r.emit(Event{Stamp: st, Type: t.kind, Category: CatBrowser, Source: "browser", Path: clean(path),
				Message: fmt.Sprintf("%s: %s%s from %s (Safari)", t.word, clean(path), sz, clean(trunc(from, 300))),
				Fields:  f, Ref: fmt.Sprintf("DownloadHistory[%d], %s", i, d.Ref)}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *plistRun) safariHistory(list *plist.Value) error {
	bad := 0
	for i, it := range list.Items {
		u := it.Get("").Text()
		raw := it.Get("lastVisitedDate").Text()
		secs, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if u == "" || err != nil || math.IsNaN(secs) {
			bad++
			continue
		}
		tm, ok := plist.MacTime(secs)
		if !ok || !timeutil.Plausible(tm) {
			r.odd++
			continue
		}
		st, _ := timeutil.FromTimeNative(tm, "Mac absolute time "+raw)
		fields := map[string]any{"browser": "Safari", "url": clean(u), "key_path": fmt.Sprintf("/WebHistoryDates[%d]/lastVisitedDate", i), "time_format": "Mac absolute time kept as text: seconds since 1 January 2001 UTC, read to the microsecond",
			"meaning": "the last visit to this address (Safari's History.plist keeps no earlier visits)"}
		if t := it.Get("title").Text(); t != "" {
			fields["title"] = clean(t)
		}
		if v := it.Get("visitCount"); v != nil && v.Kind == plist.Int {
			fields["visit_count"] = v.Int
		}
		if rd := it.Get("redirectURLs"); rd != nil {
			var urls []string
			for _, x := range rd.Items {
				urls = append(urls, clean(x.Text()))
			}
			fields["redirected_to"] = urls
		}
		if d := urlDomain(u); d != "" {
			fields["domain"] = d
		}
		title := ""
		if t, ok := fields["title"].(string); ok {
			title = " — " + trunc(t, 200)
		}
		if err := r.emit(Event{Stamp: st, Type: "url-last-visited", Category: CatBrowser, Source: "browser", Path: clean(u),
			Message: fmt.Sprintf("Last visited (Safari): %s%s", clean(trunc(u, 500)), title), Fields: fields,
			Ref: fmt.Sprintf("WebHistoryDates[%d], %s", i, it.Ref)}); err != nil {
			return err
		}
	}
	if bad > 0 {
		r.ctx.Warn("%d history entries have no address or no readable last-visit date", bad)
	}
	return nil
}

// launchdJob records what a launchd job runs and when, as facts.
func (r *plistRun) launchdJob(root *plist.Value) {
	label := root.Get("Label").Text()
	var args []string
	if pa := root.Get("ProgramArguments"); pa != nil {
		for _, a := range pa.Items {
			args = append(args, a.Text())
		}
	}
	program := root.Get("Program").Text()
	if program == "" && len(args) > 0 {
		program = args[0]
	}
	command := program
	if len(args) > 1 || (len(args) == 1 && args[0] != program) {
		rest := args
		if len(rest) > 0 && rest[0] == program {
			rest = rest[1:]
		}
		quoted := make([]string, len(rest))
		for i, a := range rest {
			quoted[i] = a
			if strings.ContainsAny(a, " \t\"'") || a == "" {
				quoted[i] = strconv.Quote(a)
			}
		}
		command = strings.TrimSpace(program + " " + strings.Join(quoted, " "))
	}
	var when []string
	flag := func(key, words string) {
		if v := root.Get(key); v != nil && ((v.Kind == plist.Bool && v.Bool) || v.Kind == plist.Dict) {
			when = append(when, words)
		}
	}
	flag("RunAtLoad", "at load (start-up or log-in)")
	flag("KeepAlive", "kept running")
	flag("StartOnMount", "when a volume is mounted")
	if v := root.Get("StartInterval"); v != nil && v.Kind == plist.Int {
		when = append(when, fmt.Sprintf("every %d seconds", v.Int))
	}
	if v := root.Get("StartCalendarInterval"); v != nil {
		when = append(when, "at set calendar times")
	}
	for _, k := range []string{"WatchPaths", "QueueDirectories"} {
		if v := root.Get(k); v != nil {
			var ps []string
			for _, p := range v.Items {
				ps = append(ps, p.Text())
			}
			when = append(when, "when "+strings.Join(ps, ", ")+" change")
		}
	}
	value := label + ": " + command
	if len(when) > 0 {
		value += " (runs " + strings.Join(when, "; ") + ")"
	}
	if u := root.Get("UserName").Text(); u != "" {
		value += " as " + u
	}
	if v := root.Get("Disabled"); v != nil && v.Kind == plist.Bool && v.Bool {
		value += " [disabled in this file]"
	}
	r.fact("macos.launchd_job", value, "a launchd job: in a LaunchAgents or LaunchDaemons folder, launchd starts it as described (the file holds no times; its file times say when it changed)")
	if program != "" {
		r.fact("macos.launchd_program", program, "the program the launchd job "+clean(strconv.Quote(label))+" runs")
	}
}

// sharedFileLists records the items of the shared file lists older macOS
// keeps in plists (login items, recent applications, documents and
// servers): each a name, a bookmark or alias, no time.
func (r *plistRun) sharedFileLists(v *plist.Value, path string) {
	if v.Kind != plist.Dict {
		return
	}
	if items := v.Get("CustomListItems"); items != nil && items.Kind == plist.Array {
		list := strings.TrimPrefix(path, "/")
		if list == "" {
			list = "a list"
		}
		meaning := "an item in the shared file list " + clean(list)
		if list == "SessionItems" {
			meaning = "a login item: opened when the user logs in (com.apple.loginitems)"
		} else if strings.HasPrefix(list, "Recent") {
			meaning = "an item in " + clean(list) + ": recently used (com.apple.recentitems; in order, most recent first, with no times)"
		}
		for i, it := range items.Items {
			name := it.Get("Name").Text()
			if name == "" {
				continue
			}
			r.fact("macos.shared_file_list_item", name, fmt.Sprintf("%s, entry %d", meaning, i))
		}
	}
	for i, k := range v.Keys {
		r.sharedFileLists(v.Vals[i], keyPath(path, k))
	}
}

// systemNames records the names in SystemConfiguration's preferences.plist.
func (r *plistRun) systemNames(root *plist.Value) {
	sys := root.Get("System")
	if sys == nil || root.Get("NetworkServices") == nil {
		return
	}
	for _, n := range []struct {
		path        []string
		key, detail string
	}{
		{[]string{"System", "ComputerName"}, "macos.computer_name", "the computer's name as macOS shows it (SystemConfiguration preferences.plist, System/System/ComputerName)"},
		{[]string{"System", "HostName"}, "macos.hostname", "the host name set for the computer (System/System/HostName)"},
		{[]string{"Network", "HostNames", "LocalHostName"}, "macos.local_hostname", "the computer's Bonjour name, without .local (System/Network/HostNames/LocalHostName)"},
	} {
		v := sys
		for _, k := range n.path {
			v = v.Get(k)
		}
		if s := v.Text(); s != "" {
			r.fact(n.key, s, n.detail)
		}
	}
}
