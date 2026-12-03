package parsers

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DanDreadless/atropos/internal/timeutil"
)

// Lines written by Apache httpd 2.4.71 and nginx 1.31.10 (official images,
// LogLevel info, given a missing file, a path above the root, a folder it
// cannot read, an unknown method, a wrong password, an unknown user, a
// denied folder with a referrer, and a dead upstream; then a reload and a
// stop).
const realApacheErrors = `[Thu Dec 03 21:00:20.244988 2026] [mpm_event:notice] [pid 14:tid 14] AH00489: Apache/2.4.71 (Unix) configured -- resuming normal operations
[Thu Dec 03 21:00:24.590393 2026] [core:info] [pid 18:tid 30] [client 172.20.0.4:59738] AH00128: File does not exist: /usr/local/apache2/htdocs/missing.php
[Thu Dec 03 21:00:24.593669 2026] [core:error] [pid 18:tid 37] [client 172.20.0.4:59742] AH10244: invalid URI path (/../../etc/passwd)
[Thu Dec 03 21:00:24.596919 2026] [core:error] [pid 18:tid 41] (13)Permission denied: [client 172.20.0.4:59750] AH00035: access to /secret/index.html denied (filesystem path '/usr/local/apache2/htdocs/secret/index.html') because search permissions are missing on a component of the path
[Thu Dec 03 21:00:24.604075 2026] [auth_basic:error] [pid 18:tid 54] [client 172.20.0.4:59768] AH01617: user bob: authentication failure for "/priv/": Password Mismatch
[Thu Dec 03 21:00:24.607622 2026] [auth_basic:error] [pid 18:tid 58] [client 172.20.0.4:59780] AH01618: user alice not found: /priv/
[Thu Dec 03 21:00:24.611003 2026] [authz_core:error] [pid 18:tid 65] [client 172.20.0.4:59790] AH01630: client denied by server configuration: /usr/local/apache2/htdocs/deny/, referer: http://evil.example/
[Thu Dec 03 21:00:27.064529 2026] [mpm_event:notice] [pid 14:tid 14] AH00493: SIGUSR1 received.  Doing graceful restart
AH00558: httpd: Could not reliably determine the server's fully qualified domain name, using 172.20.0.3. Set the 'ServerName' directive globally to suppress this message
[Thu Dec 03 21:00:28.094949 2026] [mpm_event:notice] [pid 14:tid 14] AH00491: caught SIGTERM, shutting down
`

const realNginxErrors = `2026/12/03 21:00:19 [notice] 11#11: nginx/1.31.10
2026/12/03 21:00:24 [error] 13#13: *1 open() "/usr/share/nginx/html/missing.php" failed (2: No such file or directory), client: 172.20.0.4, server: localhost, request: "GET /missing.php HTTP/1.1", host: "ng"
2026/12/03 21:00:24 [info] 13#13: *1 client 172.20.0.4 closed keepalive connection
2026/12/03 21:00:24 [info] 14#14: *2 client sent invalid request while reading client request line, client: 172.20.0.4, server: localhost, request: "GET /../../etc/passwd HTTP/1.1"
2026/12/03 21:00:24 [error] 13#13: *5 user "bob": password mismatch, client: 172.20.0.4, server: localhost, request: "GET /priv/ HTTP/1.1", host: "ng"
2026/12/03 21:00:24 [error] 13#13: *6 user "alice" was not found in "/etc/nginx/htpasswd", client: 172.20.0.4, server: localhost, request: "GET /priv/ HTTP/1.1", host: "ng"
2026/12/03 21:00:24 [error] 13#13: *7 access forbidden by rule, client: 172.20.0.4, server: localhost, request: "GET /deny/ HTTP/1.1", host: "ng", referrer: "http://evil.example/"
2026/12/03 21:00:24 [error] 13#13: *8 connect() failed (111: Connection refused) while connecting to upstream, client: 172.20.0.4, server: localhost, request: "GET /up/?q=1 HTTP/1.1", upstream: "http://127.0.0.1:9/up/?q=1", host: "ng"
2026/12/03 21:00:24 [notice] 12#12: signal 1 (SIGHUP) received from 22, reconfiguring
2026/12/03 21:00:25 [notice] 12#12: signal 3 (SIGQUIT) received from 26, shutting down
`

func webSummary(r result) []string {
	var out []string
	for _, e := range r.events {
		s := fmt.Sprintf("%s %s %s", e.Stamp.Raw, e.Type, e.Category)
		for _, k := range []string{"client", "code", "module", "level", "vhost", "referrer", "upstream"} {
			if v, ok := e.Fields[k]; ok {
				s += fmt.Sprintf(" %s=%v", k, v)
			}
		}
		if e.User != "" {
			s += " user=" + e.User
		}
		if e.Path != "" {
			s += " path=" + e.Path
		}
		out = append(out, s)
	}
	return out
}

func TestWebServerErrorLogs(t *testing.T) {
	for _, c := range []struct {
		name, text string
		want       []string
	}{
		{"error_log", realApacheErrors, []string{
			"Thu Dec 03 21:00:20.244988 2026 web-server-started log code=AH00489 module=mpm_event level=notice",
			"Thu Dec 03 21:00:24.590393 2026 web-not-found network client=172.20.0.4 code=AH00128 module=core level=info path=/usr/local/apache2/htdocs/missing.php",
			"Thu Dec 03 21:00:24.593669 2026 web-bad-request network client=172.20.0.4 code=AH10244 module=core level=error",
			"Thu Dec 03 21:00:24.596919 2026 web-access-denied security client=172.20.0.4 code=AH00035 module=core level=error path=/secret/index.html",
			"Thu Dec 03 21:00:24.604075 2026 web-logon-failed account client=172.20.0.4 code=AH01617 module=auth_basic level=error user=bob path=/priv/",
			"Thu Dec 03 21:00:24.607622 2026 web-logon-failed account client=172.20.0.4 code=AH01618 module=auth_basic level=error user=alice path=/priv/",
			"Thu Dec 03 21:00:24.611003 2026 web-access-denied security client=172.20.0.4 code=AH01630 module=authz_core level=error referrer=http://evil.example/ path=/usr/local/apache2/htdocs/deny/",
			"Thu Dec 03 21:00:27.064529 2026 web-server-reloaded log code=AH00493 module=mpm_event level=notice",
			"Thu Dec 03 21:00:28.094949 2026 web-server-stopped log code=AH00491 module=mpm_event level=notice",
		}},
		{"error.log", realNginxErrors, []string{
			"2026/12/03 21:00:19 web-server-started log level=notice",
			"2026/12/03 21:00:24 web-not-found network client=172.20.0.4 level=error vhost=ng path=/missing.php",
			"2026/12/03 21:00:24 web-server-log log level=info",
			"2026/12/03 21:00:24 web-bad-request network client=172.20.0.4 level=info path=/../../etc/passwd",
			"2026/12/03 21:00:24 web-logon-failed account client=172.20.0.4 level=error vhost=ng user=bob path=/priv/",
			"2026/12/03 21:00:24 web-logon-failed account client=172.20.0.4 level=error vhost=ng user=alice path=/priv/",
			"2026/12/03 21:00:24 web-access-denied security client=172.20.0.4 level=error vhost=ng referrer=http://evil.example/ path=/deny/",
			"2026/12/03 21:00:24 web-server-log log client=172.20.0.4 level=error vhost=ng upstream=http://127.0.0.1:9/up/?q=1 path=/up/?q=1",
			"2026/12/03 21:00:24 web-server-reloaded log level=notice",
			"2026/12/03 21:00:25 web-server-stopped log level=notice",
		}},
	} {
		r := run(t, write(t, c.name, []byte(c.text)), nil)
		if r.err != nil {
			t.Fatalf("%s: %v", c.name, r.err)
		}
		if got := webSummary(r); strings.Join(got, "\n") != strings.Join(c.want, "\n") {
			t.Errorf("%s:\n%s\nwant\n%s", c.name, strings.Join(got, "\n"), strings.Join(c.want, "\n"))
		}
		for _, e := range r.events {
			// The log has no zone: the case's context (assumed UTC here) applies.
			if e.Stamp.ZoneFrom != timeutil.ZoneAssumed {
				t.Errorf("%s: zone from %q", c.name, e.Stamp.ZoneFrom)
				break
			}
		}
	}
	// The untimed line joins the restart entry above it.
	r := run(t, write(t, "error_log", []byte(realApacheErrors)), nil)
	if !strings.Contains(r.events[7].Message, "AH00558") {
		t.Errorf("continuation line: %q", r.events[7].Message)
	}
}

// An Apache 2.2 line (no module, no pid) and one with the source file
// LogLevel debug adds.
func TestApacheErrorOlderAndDebugLines(t *testing.T) {
	text := "[Wed Oct 11 14:32:52 2000] [error] [client 127.0.0.1] client denied by server configuration: /export/home/live/ap/htdocs/test\n" +
		"[Thu Dec 03 21:00:24.611003 2026] [authz_core:debug] [pid 18:tid 65] mod_authz_core.c(845): [client 172.20.0.4:59790] AH01626: authorization result of Require all denied: denied\n"
	r := run(t, write(t, "error_log", []byte(text)), nil)
	got := webSummary(r)
	want := []string{
		"Wed Oct 11 14:32:52 2000 web-server-log log client=127.0.0.1 level=error",
		"Thu Dec 03 21:00:24.611003 2026 web-server-log log client=172.20.0.4 code=AH01626 module=authz_core level=debug",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if r.events[1].Fields["source_file"] != "mod_authz_core.c(845)" {
		t.Errorf("source file %v", r.events[1].Fields["source_file"])
	}
}

// TestWebErrorLogSamples reads the whole generated logs when present.
func TestWebErrorLogSamples(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata", "linux", "web")
	for name, want := range map[string]int{"apache.error.log": 17, "nginx.error.log": 51} {
		p := filepath.Join(dir, name)
		if _, err := os.Stat(p); err != nil {
			t.Skip("no web server logs in testdata/linux/web")
		}
		r := run(t, p, nil)
		if r.err != nil || len(r.events) != want || len(r.notes) != 0 {
			t.Errorf("%s: %v, %d events, notes %v", name, r.err, len(r.events), r.notes)
		}
	}
}
