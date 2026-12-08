package parsers

import (
	"fmt"
	"strings"

	"github.com/DanDreadless/atropos/internal/imagefs"
	"github.com/DanDreadless/atropos/internal/timeutil"
)

// hfsQuarantineFields adds a file's quarantine mark, decoded, to its
// events' fields.
func hfsQuarantineFields(fields map[string]any, xs []imagefs.ExtXattr) {
	for _, x := range xs {
		if x.Name != imagefs.MacQuarantine {
			continue
		}
		q, ok := imagefs.ParseQuarantine(x.Value)
		if !ok {
			continue
		}
		fields["quarantine_flags"] = fmt.Sprintf("0x%04x", q.Flags)
		if names := imagefs.QuarantineFlags(q.Flags); len(names) > 0 {
			fields["quarantine_meaning"] = strings.Join(names, ", ")
		}
		if q.Agent != "" {
			fields["quarantine_agent"] = clean(q.Agent)
		}
		if q.EventID != "" {
			fields["quarantine_event_id"] = clean(q.EventID)
		}
		if !q.Time.IsZero() {
			fields["quarantine_time"] = q.Time.Format("2006-01-02T15:04:05Z")
		}
	}
}

// hfsExtraEvents puts on the timeline what an HFS+ file records besides
// its four times (APFS likewise): the date it was added to its folder, and the quarantine
// mark a download was given, with when and by what.
func hfsExtraEvents(ctx *Context, src string, e imagefs.ExtEntry, path string, fields map[string]any, ref string) error {
	copyFields := func() map[string]any {
		f := make(map[string]any, len(fields)+4)
		for k, v := range fields {
			f[k] = v
		}
		return f
	}
	if e.Added.Valid {
		if stamp, ok := timeutil.FromTimeNative(e.Added.T, ""); ok {
			msg := fmt.Sprintf("Added to its folder: %s %s (the Finder's Date Added, set when it was created in, moved to or copied into the folder)", e.Type, path)
			if e.Deleted {
				msg += "; a deleted file, recovered from " + e.FoundIn
			}
			if e.SnapshotName != "" {
				msg += "; in snapshot " + clean(e.SnapshotName)
			}
			if err := ctx.Emit(Event{Stamp: stamp, Type: src + " date added", Category: CatFileSystem, Source: src, Host: ctx.Host, Path: path,
				Message: msg, Fields: copyFields(), Ref: ref + ", date added"}); err != nil {
				return err
			}
		}
	}
	for _, x := range e.Xattrs {
		if x.Name != imagefs.MacQuarantine {
			continue
		}
		q, ok := imagefs.ParseQuarantine(x.Value)
		if !ok {
			continue
		}
		if q.Time.IsZero() {
			continue
		}
		stamp, ok := timeutil.FromTimeNative(q.Time, "")
		if !ok {
			continue
		}
		f := copyFields()
		who := clean(q.Agent)
		if who == "" {
			who = "a program not named"
		}
		msg := fmt.Sprintf("Quarantine mark set on %s by %s", path, who)
		if o, _ := f["origin_url"].(string); o != "" {
			msg += " (downloaded from " + trunc(o, 500) + ")"
		}
		msg += "; Gatekeeper checks a marked program when it is first opened"
		if q.Flags&0x40 != 0 {
			msg += ", and this one was opened with the user's approval"
		}
		f["meaning"] = "the program that saved the file marked it as from the internet; the event id matches the same download in the user's QuarantineEventsV2 database"
		if err := ctx.Emit(Event{Stamp: stamp, Type: "quarantine mark set", Category: CatBrowser, Source: src, Host: ctx.Host, Path: path,
			Message: trunc(msg, maxMessage), Fields: f, Ref: ref + ", com.apple.quarantine"}); err != nil {
			return err
		}
	}
	return nil
}
