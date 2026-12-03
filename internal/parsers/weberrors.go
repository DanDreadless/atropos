package parsers

import (
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/DanDreadless/atropos/internal/timeutil"
)

// Apache httpd and nginx error logs. Both write local time with no zone,
// so times follow the case's local context (tagged assumed when that is
// assumed). Each line keeps its level, module, process, client, request
// and the server's own message code; a few messages are given a meaning:
// the server starting, reloading and stopping, a failed web logon, access
// refused, a file that does not exist and a request the server rejected.
// Lines with no time (a stack trace, a message written before the log was
// open) join the entry above, as in every line format.

var (
	// [Thu Dec 03 21:00:24.590393 2026] [core:info] ... (2.4) or
	// [Thu Dec 03 21:00:24 2026] [error] ... (2.2).
	reApacheErr    = regexp.MustCompile(`^\[((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ \d]\d \d\d:\d\d:\d\d(?:\.\d{1,9})? \d{4})\] \[(?:([A-Za-z0-9_.\-]+):)?(emerg|alert|crit|error|warn|notice|info|debug|trace[1-8])\] ?(.*)$`)
	reApachePid    = regexp.MustCompile(`^\[pid (\d+)(?::tid (\d+))?\] ?`)
	reApacheSrc    = regexp.MustCompile(`^[A-Za-z0-9_.\-]+\.[ch]\(\d+\): ?`)
	reApacheErrno  = regexp.MustCompile(`^\((-?\d+)\)([^:\[]*): ?`)
	reApacheClient = regexp.MustCompile(`^\[(?:client|remote) ([^\]\s]+)\] ?`)
	reApacheCode   = regexp.MustCompile(`^(AH\d{5}): ?`)
	reApacheRefer  = regexp.MustCompile(`, referer: (\S*)$`)

	// 2026/12/03 21:00:24 [error] 13#13: *1 message, client: ..., ...
	reNginxErr  = regexp.MustCompile(`^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(emerg|alert|crit|error|warn|notice|info|debug)\] (\d+)#(\d+): (?:\*(\d+) )?(.*)$`)
	reNginxCtx  = regexp.MustCompile(`, (client|server|request|subrequest|upstream|host|referrer): ("(?:[^"\\]|\\.)*"|[^,]*)`)
	reNginxUser = regexp.MustCompile(`^user "((?:[^"\\]|\\.)*)"(?:: password mismatch| was not found in "((?:[^"\\]|\\.)*)")`)

	reApacheUser = regexp.MustCompile(`^user (\S+?)(?:: authentication failure for "([^"]*)"|( not found)): ?(.*)$`)
)

type webMeaning struct {
	typ, cat, user, summary string
}

// apacheMeanings by the message code httpd gives each message.
var apacheMeanings = map[string]webMeaning{
	"AH00489": {"web-server-started", CatLog, "", "Apache started (or finished a restart)"},
	"AH00163": {"web-server-started", CatLog, "", "Apache started (or finished a restart)"},
	"AH00493": {"web-server-reloaded", CatLog, "", "Apache graceful restart (SIGUSR1)"},
	"AH00171": {"web-server-reloaded", CatLog, "", "Apache graceful restart requested"},
	"AH00494": {"web-server-reloaded", CatLog, "", "Apache restart (SIGHUP)"},
	"AH00491": {"web-server-stopped", CatLog, "", "Apache stopping (SIGTERM)"},
	"AH00169": {"web-server-stopped", CatLog, "", "Apache stopping (SIGTERM)"},
	"AH00492": {"web-server-stopped", CatLog, "", "Apache stopping gracefully (SIGWINCH)"},
	"AH01630": {"web-access-denied", CatSecurity, "", "Refused by the server's access rules"},
	"AH01797": {"web-access-denied", CatSecurity, "", "Refused by the server's access rules"},
	"AH00035": {"web-access-denied", CatSecurity, "", "Refused: the file system does not let the server read it"},
	"AH00132": {"web-access-denied", CatSecurity, "", "Refused: the file system does not let the server read it"},
	"AH01276": {"web-access-denied", CatSecurity, "", "Refused: no index and directory listing is off"},
	"AH00128": {"web-not-found", CatNetwork, "", "Requested file does not exist"},
	"AH00135": {"web-bad-request", CatNetwork, "", "Request refused as malformed"},
	"AH00126": {"web-bad-request", CatNetwork, "", "Request refused as malformed"},
	"AH10244": {"web-bad-request", CatNetwork, "", "Request refused as malformed"},
	"AH00565": {"web-bad-request", CatNetwork, "", "Request refused as malformed"},
	"AH00566": {"web-bad-request", CatNetwork, "", "Request refused as malformed"},
	"AH00567": {"web-bad-request", CatNetwork, "", "Request refused as malformed"},
	"AH02429": {"web-bad-request", CatNetwork, "", "Request refused as malformed"},
}

// splitClient splits "1.2.3.4:5678" and "[::1]:5678"; anything else is
// kept whole as the address.
func splitClient(s string) (ip, port string) {
	if h, p, err := net.SplitHostPort(s); err == nil && net.ParseIP(h) != nil {
		return h, p
	}
	return s, ""
}

func webEvent(ev *Event, server string, f map[string]any, m webMeaning, ok bool) {
	ev.Fields = f
	f["server_software"] = server
	if !ok {
		return
	}
	ev.Type, ev.Category = m.typ, m.cat
	if m.user != "" {
		ev.User = m.user
	}
	f["meaning"] = m.summary
}

// apacheErrorLine reads one line of an Apache error log.
func apacheErrorLine(ctx *Context, line, ref string) (Event, bool) {
	g := reApacheErr.FindStringSubmatch(line)
	if g == nil {
		return Event{}, false
	}
	t, err := time.Parse("Mon Jan _2 15:04:05.999999999 2006", g[1])
	if err != nil || !timeutil.Plausible(t) {
		return Event{}, false
	}
	ev := Event{Stamp: timeutil.FromLocal(t, g[1], ctx.Local), Type: "web-server-log", Category: CatLog, Source: "log", Host: ctx.Host,
		Message: trunc(line, maxMessage), Ref: ref}
	f := map[string]any{"level": g[3]}
	if g[2] != "" {
		f["module"] = g[2]
	}
	rest := g[4]
	if p := reApachePid.FindStringSubmatch(rest); p != nil {
		f["pid"] = p[1]
		if p[2] != "" {
			f["tid"] = p[2]
		}
		rest = rest[len(p[0]):]
	}
	if p := reApacheSrc.FindString(rest); p != "" {
		f["source_file"] = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(p), ":"))
		rest = rest[len(p):]
	}
	if p := reApacheErrno.FindStringSubmatch(rest); p != nil {
		f["os_error"] = "(" + p[1] + ")" + strings.TrimSpace(p[2])
		rest = rest[len(p[0]):]
	}
	if p := reApacheClient.FindStringSubmatch(rest); p != nil {
		ip, port := splitClient(p[1])
		f["client"] = ip
		if port != "" {
			f["client_port"] = port
		}
		rest = rest[len(p[0]):]
	}
	code := ""
	if p := reApacheCode.FindStringSubmatch(rest); p != nil {
		code = p[1]
		f["code"] = code
		rest = rest[len(p[0]):]
	}
	if p := reApacheRefer.FindStringSubmatchIndex(rest); p != nil {
		f["referrer"] = rest[p[2]:p[3]]
		rest = rest[:p[0]]
	}
	f["text"] = rest
	m, known := apacheMeanings[code]
	switch {
	case code == "AH01617" || code == "AH01618" || code == "AH01807" || code == "AH01808":
		if u := reApacheUser.FindStringSubmatch(rest); u != nil {
			m, known = webMeaning{"web-logon-failed", CatAccount, u[1], "Web logon failed: wrong password"}, true
			if u[3] != "" {
				m.summary = "Web logon failed: no such user"
			}
			if u[2] != "" {
				ev.Path = u[2]
			} else {
				ev.Path = u[4]
			}
		}
	case known && (m.typ == "web-not-found" || m.typ == "web-access-denied"):
		// The file the message is about: "...: /path" or "access to /x".
		if i := strings.LastIndex(rest, ": /"); i >= 0 {
			ev.Path = strings.TrimSpace(rest[i+2:])
		} else if strings.HasPrefix(rest, "access to ") {
			ev.Path = strings.Fields(rest)[2]
		}
	}
	webEvent(&ev, "apache", f, m, known)
	return ev, true
}

// nginxErrorLine reads one line of an nginx error log.
func nginxErrorLine(ctx *Context, line, ref string) (Event, bool) {
	g := reNginxErr.FindStringSubmatch(line)
	if g == nil {
		return Event{}, false
	}
	t, err := time.Parse("2006/01/02 15:04:05", g[1])
	if err != nil || !timeutil.Plausible(t) {
		return Event{}, false
	}
	ev := Event{Stamp: timeutil.FromLocal(t, g[1], ctx.Local), Type: "web-server-log", Category: CatLog, Source: "log", Host: ctx.Host,
		Message: trunc(line, maxMessage), Ref: ref}
	f := map[string]any{"level": g[2], "pid": g[3], "tid": g[4]}
	if g[5] != "" {
		f["connection"] = g[5]
	}
	msg := g[6]
	// The context nginx appends: ", client: X, server: Y, request: "...", ...".
	if i := strings.Index(msg, ", client: "); i >= 0 {
		for _, c := range reNginxCtx.FindAllStringSubmatch(msg[i:], -1) {
			v := c[2]
			if strings.HasPrefix(v, `"`) {
				v = strings.ReplaceAll(strings.Trim(v, `"`), `\"`, `"`)
			}
			key := c[1]
			if key == "host" {
				key = "vhost"
			}
			f[key] = v
		}
		msg = msg[:i]
	}
	if r, _ := f["request"].(string); r != "" {
		if p := strings.Fields(r); len(p) >= 2 {
			ev.Path = p[1]
		}
	}
	f["text"] = msg
	var m webMeaning
	known := true
	switch {
	case reNginxUser.MatchString(msg):
		u := reNginxUser.FindStringSubmatch(msg)
		m = webMeaning{"web-logon-failed", CatAccount, u[1], "Web logon failed: wrong password"}
		if u[2] != "" {
			m.summary = "Web logon failed: no such user"
			f["password_file"] = u[2]
		}
	case strings.HasPrefix(msg, "access forbidden by rule"):
		m = webMeaning{"web-access-denied", CatSecurity, "", "Refused by the server's access rules"}
	case strings.Contains(msg, "(13: Permission denied)") || strings.Contains(msg, " is forbidden"):
		m = webMeaning{"web-access-denied", CatSecurity, "", "Refused: the file system or configuration does not allow it"}
	case strings.Contains(msg, "(2: No such file or directory)") && (strings.HasPrefix(msg, "open() ") || strings.Contains(msg, " is not found ")):
		m = webMeaning{"web-not-found", CatNetwork, "", "Requested file does not exist"}
	case strings.HasPrefix(msg, "client sent invalid") || strings.HasPrefix(msg, "client sent too long") || strings.HasPrefix(msg, "client sent plain HTTP"):
		m = webMeaning{"web-bad-request", CatNetwork, "", "Request refused as malformed"}
	case strings.HasPrefix(msg, "nginx/") && g[2] == "notice":
		m = webMeaning{"web-server-started", CatLog, "", "nginx started"}
	case strings.Contains(msg, "(SIGHUP) received") && strings.HasSuffix(msg, "reconfiguring"):
		m = webMeaning{"web-server-reloaded", CatLog, "", "nginx reloading its configuration (SIGHUP)"}
	case strings.HasPrefix(msg, "signal ") && (strings.HasSuffix(msg, ", shutting down") || strings.HasSuffix(msg, ", exiting")):
		m = webMeaning{"web-server-stopped", CatLog, "", "nginx stopping"}
	default:
		known = false
	}
	webEvent(&ev, "nginx", f, m, known)
	return ev, true
}
