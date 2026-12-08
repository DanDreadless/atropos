package parsers

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/DanDreadless/atropos/internal/timeutil"
)

// The macOS unified log as `log show --style ndjson` (one JSON object a line)
// or `--style json` (an array of the same objects) writes it, on the Mac or
// from a collected .logarchive. The records are recognised by their fields
// (eventMessage or eventType with machTimestamp and timestamp), never by the
// file's name. Their time is the Mac's local time with its offset, written
// to the microsecond ("2024-01-02 03:04:05.123456-0800"); the process is
// named from its image path; sshd and sudo messages are given the same
// meaning as on Linux, since macOS ships OpenSSH and sudo and both write the
// same words. ndjson ends with a summary object ({"count":…,"finished":1}),
// which is not a record.

// unifiedLogRecord says whether m has the shape of a unified log record.
func unifiedLogRecord(m map[string]any) bool {
	_, mach := m["machTimestamp"]
	_, ts := m["timestamp"]
	_, msg := m["eventMessage"]
	_, typ := m["eventType"]
	return mach && ts && (msg || typ)
}

// unifiedLogSummary says whether m is the object that ends ndjson output.
func unifiedLogSummary(m map[string]any) bool {
	if len(m) > 3 {
		return false
	}
	_, c := m["count"]
	_, f := m["finished"]
	return c && f
}

func unifiedLogTime(raw string) (timeutil.Stamp, bool) {
	raw = strings.TrimSpace(raw)
	for _, l := range []string{"2006-01-02 15:04:05.999999999-0700", "2006-01-02 15:04:05.999999999-07:00", time.RFC3339Nano} {
		if t, err := time.Parse(l, raw); err == nil && timeutil.Plausible(t) {
			return timeutil.FromExplicit(t, raw), true
		}
	}
	return timeutil.Stamp{}, false
}

func ulNum(v any) string {
	switch x := v.(type) {
	case json.Number:
		return x.String()
	case float64:
		return fmt.Sprintf("%.0f", x)
	case string:
		return x
	}
	return ""
}

// unifiedLogEvent makes the event for one record; ok is false when its time
// cannot be read.
func unifiedLogEvent(ctx *Context, m map[string]any, ref string) (Event, bool) {
	stamp, ok := unifiedLogTime(str(m["timestamp"]))
	if !ok {
		return Event{}, false
	}
	procPath := str(m["processImagePath"])
	program := path.Base(procPath)
	if procPath == "" {
		program = str(m["process"])
	}
	pid := ulNum(m["processID"])
	raw := str(m["eventMessage"])
	f := map[string]any{"time_format": "the Mac's local time with its offset, as `log show` writes it"}
	set := func(k string, v any) {
		if s, isStr := v.(string); isStr && s == "" {
			return
		}
		if v != nil {
			f[k] = v
		}
	}
	set("process", program)
	set("process_path", procPath)
	set("pid", pid)
	if sender := str(m["senderImagePath"]); sender != "" && sender != procPath {
		set("sender", sender)
	}
	set("subsystem", str(m["subsystem"]))
	set("log_category", str(m["category"]))
	set("message_type", str(m["messageType"]))
	set("event_type", str(m["eventType"]))
	set("boot_uuid", str(m["bootUUID"]))
	if a := ulNum(m["activityIdentifier"]); a != "" && a != "0" {
		set("activity_id", a)
	}
	set("user_id", ulNum(m["userID"]))
	set("trace_id", ulNum(m["traceID"]))
	if fs := str(m["formatString"]); fs != "" && fs != raw {
		set("format_string", trunc(fs, 1024))
	}
	msg := raw
	if msg == "" {
		msg = str(m["eventType"])
	}
	if program != "" {
		who := program
		if pid != "" {
			who += "[" + pid + "]"
		}
		msg = who + ": " + msg
	}
	if s := str(m["subsystem"]); s != "" {
		if c := str(m["category"]); c != "" {
			s += ":" + c
		}
		msg = msg + " (" + s + ")"
	}
	ev := Event{Stamp: stamp, Type: "logged", Category: CatLog, Source: "unified-log", Host: ctx.Host,
		Message: trunc(clean(msg), maxMessage), Fields: f, Ref: ref}
	applyAuth(&ev, program, raw)
	if ev.Type == "logged" {
		applyMacMeaning(&ev, program, str(m["subsystem"]), str(m["category"]), raw)
	}
	return ev, true
}
