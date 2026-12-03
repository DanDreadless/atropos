package parsers

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/DanDreadless/atropos/internal/auditlog"
	"github.com/DanDreadless/atropos/internal/timeutil"
)

// auditParser reads the Linux audit daemon's log. Each event (the records
// sharing a time and serial) is one timeline event, at its time in UTC with
// millisecond precision, given its meaning: a program run with its
// arguments, a file created or deleted, a connection, a logon, a sudo
// command, an account changed, the audit rules changed, an access denied.
// The event keeps the main record's fields, decoded where the format
// encodes them, and the others' under their record type.
type auditParser struct{}

func (auditParser) Name() string { return "linux-audit" }
func (auditParser) Version() string {
	return "1 (native; raw and enriched formats; x86_64, i386, aarch64 and arm system call names)"
}

func (auditParser) Parse(ctx *Context) error {
	sc := newScanner(io.NewSectionReader(ctx.File, 0, ctx.Size))
	lineNo, bad, records, events := 0, 0, 0, 0
	firstBad := ""
	nodes := map[string]bool{}
	g := &auditlog.Grouper{Emit: func(e *auditlog.Event) error {
		events++
		if events%10000 == 0 {
			ctx.ReportProgress("%d events read", events)
		}
		if e.Node != "" && len(nodes) < 50 {
			nodes[e.Node] = true
		}
		return ctx.Emit(auditEvent(ctx, e))
	}}
	for sc.Scan() {
		lineNo++
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		r, ok := auditlog.Parse(line, lineNo)
		if !ok {
			if bad++; firstBad == "" {
				firstBad = fmt.Sprintf("line %d", lineNo)
			}
			continue
		}
		records++
		if err := g.Add(r); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		ctx.Warn("reading stopped after line %d: %v; the events before it are on the timeline", lineNo, err)
	}
	if err := g.Close(); err != nil {
		return err
	}
	if bad > 0 {
		ctx.Warn("%d lines are not audit records and were not read (first: %s)", bad, firstBad)
	}
	if records == 0 {
		return errors.New("no audit records")
	}
	names := make([]string, 0, len(nodes))
	for n := range nodes {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		ctx.Fact("audit.node", clean(n), "a node name (node=) its records give")
	}
	ctx.Note("%d records in %d events", records, events)
	return nil
}

// auditAux are record types that add to an event's main record.
var auditAux = map[string]bool{
	"EOE": true, "PROCTITLE": true, "PATH": true, "CWD": true, "EXECVE": true, "SOCKADDR": true, "OBJ_PID": true,
	"BPRM_FCAPS": true, "CAPSET": true, "FD_PAIR": true, "MMAP": true, "IPC": true, "MQ_OPEN": true, "MQ_SENDRECV": true,
	"MQ_NOTIFY": true, "MQ_GETSETATTR": true, "KERN_MODULE": true,
	"TIME_INJOFFSET": true, "TIME_ADJNTPVAL": true, "UNKNOWN[1335]": true,
}

var reAVCPerm = regexp.MustCompile(`denied\s+\{\s*([^}]*?)\s*\}`)

const (
	auditMaxCommand = 8 << 10
	auditMaxFields  = 300
	auditUnset      = "4294967295"
)

func auditEvent(ctx *Context, e *auditlog.Event) Event {
	// The main record: a security policy's denial, which is what the event
	// means even with its system call beside it; else the system call;
	// else the first record that is not one of a system call's companions.
	var main *auditlog.Record
	for i := range e.Records {
		if r := &e.Records[i]; auditDenial(r) {
			main = r
			break
		}
	}
	for i := range e.Records {
		if main == nil && e.Records[i].Type == "SYSCALL" {
			main = &e.Records[i]
			break
		}
	}
	if main == nil {
		for i := range e.Records {
			if !auditAux[e.Records[i].Type] {
				main = &e.Records[i]
				break
			}
		}
	}
	if main == nil {
		main = &e.Records[0]
	}
	f := map[string]any{"serial": e.Serial}
	if e.Node != "" {
		f["node"] = e.Node
	}
	var types []string
	for _, r := range e.Records {
		types = append(types, r.Type)
	}
	f["records"] = types
	if e.Dropped > 0 {
		f["records_not_kept"] = e.Dropped
	}
	put := func(k, v string) {
		if len(f) < auditMaxFields {
			f[k] = clean(v)
		}
	}
	for _, x := range main.Fields {
		v := x.Value
		if (x.Name == "auid" || x.Name == "ses" || x.Name == "old-auid" || x.Name == "old-ses") && (v == auditUnset || v == "-1") {
			v = "unset"
		}
		if x.Name == "key" {
			v = strings.ReplaceAll(v, "\x01", ", ")
		}
		if _, dup := f[x.Name]; !dup {
			put(x.Name, v)
		}
	}
	if main.Text != "" {
		put("text", main.Text)
	}
	nameKeys := make([]string, 0, len(main.Names))
	for k := range main.Names {
		nameKeys = append(nameKeys, k)
	}
	sort.Strings(nameKeys)
	for _, k := range nameKeys {
		put(strings.ToLower(k)+"_name", main.Names[k])
	}

	// What the other records add.
	var args []string
	argPieces := map[string]*strings.Builder{}
	var pieceOrder []string
	var cwd, proctitle string
	var paths []auditPath
	var sock *auditSock
	for _, r := range e.Records {
		switch r.Type {
		case "CWD":
			cwd = clean(r.Get("cwd"))
		case "PROCTITLE":
			proctitle = clean(strings.TrimRight(strings.ReplaceAll(r.Get("proctitle"), "\x00", " "), " "))
		case "PATH":
			paths = append(paths, auditPath{name: clean(r.Get("name")), nametype: r.Get("nametype"), item: r.Get("item"), mode: r.Get("mode")})
		case "SOCKADDR":
			if s, ok := readSockaddr(r.Get("saddr")); ok {
				sock = &s
			} else if r.Names["SADDR"] != "" {
				put("sockaddr", r.Names["SADDR"])
			}
		case "SYSCALL":
			if r.Line == main.Line {
				continue
			}
			if name, arch := syscallName(r.Get("arch"), r.Get("syscall")); name != "" {
				put("syscall_name", name)
				put("arch_name", arch)
			}
			for _, x := range r.Fields {
				if _, dup := f["syscall."+x.Name]; !dup {
					put("syscall."+x.Name, x.Value)
				}
			}
		case "EXECVE":
			for _, x := range r.Fields {
				if x.Name == "argc" || !strings.HasPrefix(x.Name, "a") || strings.HasSuffix(x.Name, "_len") {
					continue
				}
				if i := strings.IndexByte(x.Name, '['); i > 0 {
					base := x.Name[:i]
					b := argPieces[base]
					if b == nil {
						b = &strings.Builder{}
						argPieces[base] = b
						pieceOrder = append(pieceOrder, base)
						args = append(args, "\x00"+base)
					}
					if b.Len() < auditMaxCommand {
						b.WriteString(x.Value)
					}
					continue
				}
				args = append(args, x.Value)
			}
		default:
			if r.Type == main.Type && r.Line == main.Line {
				continue
			}
			prefix := strings.ToLower(r.Type) + "."
			for _, x := range r.Fields {
				if _, dup := f[prefix+x.Name]; !dup {
					put(prefix+x.Name, x.Value)
				}
			}
		}
	}
	command := ""
	if len(args) > 0 {
		for i, a := range args {
			if strings.HasPrefix(a, "\x00") {
				args[i] = argPieces[a[1:]].String()
			}
			args[i] = clean(args[i])
		}
		command = trunc(strings.Join(args, " "), auditMaxCommand)
		put("command", command)
	}
	if cwd != "" {
		put("cwd", cwd)
	}
	if proctitle != "" {
		put("proctitle", trunc(proctitle, auditMaxCommand))
	}
	var pathList []string
	for _, p := range paths {
		s := p.name
		if p.nametype != "" {
			s += " (" + strings.ToLower(p.nametype) + ")"
		}
		pathList = append(pathList, s)
	}
	if len(pathList) > 0 {
		f["paths"] = pathList
	}
	if sock != nil {
		if sock.addr != "" {
			put("remote_address", sock.addr)
			put("remote_port", strconv.Itoa(sock.port))
		}
		put("sockaddr", sock.text)
	}

	ev := Event{Stamp: auditStamp(e), Category: CatLog, Source: "audit", Host: ctx.Host, Fields: f,
		Ref: fmt.Sprintf("line %d, event serial %d", e.Records[0].Line, e.Serial)}
	if e.Node != "" {
		ev.Host = e.Node
	}
	ev.User = auditUser(main)
	auditMeaning(&ev, main, f, command, cwd, paths, sock)
	return ev
}

func auditStamp(e *auditlog.Event) timeutil.Stamp {
	raw := fmt.Sprintf("audit(%d.%03d:%d)", e.Sec, e.Ms, e.Serial)
	st, _ := timeutil.FromUnixMicro(e.Sec*1e6+e.Ms*1000, "audit")
	st.Raw = raw
	return st
}

// auditUser is the account an event is about: the account a user-space
// tool names (acct), else the logon (audit) user, else the user id the
// process ran as, by name when the log is enriched.
func auditUser(r *auditlog.Record) string {
	if a := clean(r.Get("acct")); a != "" && a != "?" && a != "(unknown)" && a != "(invalid user)" {
		return a
	}
	if n := r.Names["AUID"]; n != "" && n != "unset" {
		return n
	}
	if n := r.Names["UID"]; n != "" {
		return n
	}
	return ""
}

type auditPath struct{ name, nametype, item, mode string }

type auditSock struct {
	family int
	addr   string
	port   int
	text   string
}

// readSockaddr decodes a SOCKADDR record's saddr: a struct sockaddr in hex.
func readSockaddr(h string) (auditSock, bool) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) < 2 {
		return auditSock{}, false
	}
	s := auditSock{family: int(binary.LittleEndian.Uint16(b))}
	switch {
	case s.family == 2 && len(b) >= 8:
		a := netip.AddrFrom4([4]byte(b[4:8]))
		s.addr, s.port = a.String(), int(binary.BigEndian.Uint16(b[2:]))
		s.text = netip.AddrPortFrom(a, uint16(s.port)).String()
	case s.family == 10 && len(b) >= 24:
		a := netip.AddrFrom16([16]byte(b[8:24])).Unmap()
		s.addr, s.port = a.String(), int(binary.BigEndian.Uint16(b[2:]))
		s.text = netip.AddrPortFrom(a, uint16(s.port)).String()
	case s.family == 1:
		p := b[2:]
		if i := strings.IndexByte(string(p[min(1, len(p)):]), 0); len(p) > 0 && p[0] == 0 {
			s.text = "unix socket @" + clean(string(p[1:1+max(i, 0)]))
		} else if i := strings.IndexByte(string(p), 0); i >= 0 {
			s.text = "unix socket " + clean(string(p[:i]))
		} else {
			s.text = "unix socket " + clean(string(p))
		}
	case s.family == 16:
		s.text = "netlink"
	default:
		s.text = fmt.Sprintf("address family %d", s.family)
	}
	return s, true
}

var errnoNames = map[int]string{1: "EPERM", 2: "ENOENT", 3: "ESRCH", 4: "EINTR", 5: "EIO", 9: "EBADF", 11: "EAGAIN", 12: "ENOMEM",
	13: "EACCES", 14: "EFAULT", 16: "EBUSY", 17: "EEXIST", 18: "EXDEV", 20: "ENOTDIR", 21: "EISDIR", 22: "EINVAL", 24: "EMFILE",
	26: "ETXTBSY", 28: "ENOSPC", 30: "EROFS", 36: "ENAMETOOLONG", 38: "ENOSYS", 39: "ENOTEMPTY", 95: "EOPNOTSUPP",
	97: "EAFNOSUPPORT", 98: "EADDRINUSE", 99: "EADDRNOTAVAIL", 101: "ENETUNREACH", 110: "ETIMEDOUT", 111: "ECONNREFUSED",
	113: "EHOSTUNREACH", 115: "EINPROGRESS"}

func syscallName(arch, num string) (string, string) {
	a, err := strconv.ParseUint(arch, 16, 32)
	if err != nil {
		return "", ""
	}
	an := auditArches[uint32(a)]
	n, err := strconv.Atoi(num)
	if an == "" || err != nil {
		return "", an
	}
	return auditSyscalls[an][n], an
}

// auditWho describes who did something: the program, the user id it ran
// as and the logon user.
func auditWho(r *auditlog.Record) string {
	who := clean(r.Get("comm"))
	if exe := clean(r.Get("exe")); who == "" && exe != "" && exe != "?" {
		who = path.Base(exe)
	}
	var ids []string
	if u := r.Get("uid"); u != "" {
		if n := r.Names["UID"]; n != "" {
			u = n
		}
		ids = append(ids, "uid "+u)
	}
	if a := r.Get("auid"); a != "" && a != auditUnset && a != "-1" {
		if n := r.Names["AUID"]; n != "" {
			a = n
		}
		ids = append(ids, "logon user "+a)
	}
	switch {
	case who == "" && len(ids) == 0 && r.Get("pid") == "":
		return "an unrecorded process"
	case who == "" && len(ids) == 0:
		return "process " + r.Get("pid")
	case who == "":
		return strings.Join(ids, ", ")
	case len(ids) > 0:
		who += " (" + strings.Join(ids, ", ") + ")"
	}
	return who
}

func auditMeaning(ev *Event, main *auditlog.Record, f map[string]any, command, cwd string, paths []auditPath, sock *auditSock) {
	set := func(typ, cat, summary string) {
		ev.Type, ev.Category = typ, cat
		f["meaning"] = summary
		ev.Message = summary
	}
	res := strings.ToLower(main.Get("res"))
	failed := res == "failed" || res == "no" || res == "0"
	outcome := func(s string) string {
		if failed {
			return s + " (failed)"
		}
		return s
	}
	switch t := main.Type; {
	case t == "SYSCALL":
		auditSyscall(ev, main, f, command, cwd, paths, sock, set)
		return
	case t == "USER_LOGIN" || t == "USER_AUTH" || t == "USER_ERR":
		acct := auditAccount(main, f)
		exe := clean(main.Get("exe"))
		term := clean(main.Get("terminal"))
		addr, host := main.Get("addr"), main.Get("hostname")
		if addr != "" && addr != "?" {
			if a, err := netip.ParseAddr(addr); err == nil {
				f["remote_address"] = a.Unmap().String()
			}
		}
		if host != "" && host != "?" && host != addr {
			f["remote_host"] = clean(host)
		}
		if term != "" && term != "?" {
			f["terminal"] = term
		}
		ssh := strings.HasSuffix(exe, "/sshd") || strings.Contains(path.Base(exe), "sshd-") || term == "ssh" || term == "sshd"
		from := ""
		if a, ok := f["remote_address"].(string); ok {
			from = " from " + a
		}
		switch {
		case t == "USER_LOGIN" && ssh && !failed:
			set("ssh-logon", CatAccount, "SSH logon: "+acct+from)
		case t == "USER_LOGIN" && !failed:
			set("logon", CatAccount, "Logon: "+acct+" on "+term+from)
		case ssh:
			set("ssh-logon-failed", CatAccount, "Failed SSH logon: "+acct+from+" ("+strings.ToLower(t)+")")
		case t == "USER_AUTH" && !failed:
			set("authenticated", CatAccount, "Authenticated: "+acct+" by "+auditWho(main)+" on "+term+from)
		default:
			set("logon-failed", CatAccount, "Failed logon or authentication: "+acct+" by "+auditWho(main)+" on "+term+from)
		}
		return
	case t == "USER_ACCT":
		set(map[bool]string{true: "account-check-failed", false: "account-checked"}[failed], CatAccount,
			outcome("Account check (PAM accounting): "+auditAccount(main, f)+" by "+auditWho(main)))
	case t == "CRED_ACQ" || t == "CRED_DISP" || t == "CRED_REFR":
		w := map[string]string{"CRED_ACQ": "acquired", "CRED_DISP": "disposed of", "CRED_REFR": "refreshed"}[t]
		set("credentials-"+strings.Fields(w)[0], CatAccount, outcome("Credentials "+w+": "+auditAccount(main, f)+" by "+auditWho(main)))
	case t == "USER_START":
		set("session-opened", CatAccount, outcome("Session opened: "+auditAccount(main, f)+" by "+auditWho(main)))
	case t == "USER_END":
		set("session-closed", CatAccount, outcome("Session closed: "+auditAccount(main, f)+" by "+auditWho(main)))
	case t == "USER_LOGOUT":
		set("logoff", CatAccount, outcome("Logoff: "+auditAccount(main, f)))
	case t == "LOGIN":
		old, now := main.Get("old-auid"), main.Get("auid")
		if now == auditUnset {
			now = "unset"
		}
		set("logon-user-set", CatAccount, outcome("Logon user set to "+now+" for process "+main.Get("pid")+" (was "+map[bool]string{true: "unset", false: old}[old == auditUnset]+")"))
	case t == "USER_CMD":
		cmd := clean(main.Get("cmd"))
		f["command"] = cmd
		if failed {
			set("sudo-failed", CatAccount, "Command refused: "+cmd+" by "+auditWho(main))
		} else {
			set("sudo-command", CatExecution, "Command run with privilege: "+cmd+" by "+auditWho(main))
		}
		ev.Path = cmd
		if i := strings.IndexByte(cmd, ' '); i > 0 {
			ev.Path = cmd[:i]
		}
	case t == "ADD_USER":
		set("account-created", CatAccount, outcome("Account created: "+auditTarget(main)))
	case t == "DEL_USER":
		set("account-deleted", CatAccount, outcome("Account deleted: "+auditTarget(main)))
	case t == "ADD_GROUP":
		set("group-created", CatAccount, outcome("Group created: "+auditTarget(main)))
	case t == "DEL_GROUP":
		set("group-deleted", CatAccount, outcome("Group deleted: "+auditTarget(main)))
	case t == "USER_MGMT" || t == "ROLE_ASSIGN" || t == "ROLE_REMOVE" || t == "USER_MAC_CONFIG_CHANGE":
		set("account-changed", CatAccount, outcome("Account changed ("+clean(main.Get("op"))+"): "+auditTarget(main)))
	case t == "GRP_MGMT":
		set("group-changed", CatAccount, outcome("Group changed ("+clean(main.Get("op"))+"): "+auditTarget(main)))
	case t == "USER_CHAUTHTOK" || t == "GRP_CHAUTHTOK":
		set(map[bool]string{true: "password-change-failed", false: "password-changed"}[failed], CatAccount,
			outcome("Password change ("+clean(main.Get("op"))+"): "+auditTarget(main)))
	case t == "ACCT_LOCK" || t == "ACCT_UNLOCK":
		set(map[string]string{"ACCT_LOCK": "account-locked", "ACCT_UNLOCK": "account-unlocked"}[t], CatAccount, outcome(strings.ToLower(t[5:])+"ed: "+auditTarget(main)))
	case t == "USER_ROLE_CHANGE":
		set("role-changed", CatAccount, outcome("Role changed: "+ev.User))
	case t == "SERVICE_START" || t == "SERVICE_STOP":
		unit := clean(main.Get("unit"))
		f["unit"] = unit
		set(map[string]string{"SERVICE_START": "service-started", "SERVICE_STOP": "service-stopped"}[t], CatLog,
			outcome(map[string]string{"SERVICE_START": "Service started: ", "SERVICE_STOP": "Service stopped: "}[t]+unit))
	case t == "SYSTEM_BOOT":
		set("system-boot", CatLog, "System boot")
	case t == "SYSTEM_SHUTDOWN":
		set("system-shutdown", CatLog, "System shutdown")
	case t == "SYSTEM_RUNLEVEL":
		set("run-level-change", CatLog, "Run level changed to "+main.Get("new-level"))
	case t == "DAEMON_START":
		set("audit-started", CatLog, "Audit daemon started")
	case t == "DAEMON_END" || t == "DAEMON_ABORT":
		set("audit-stopped", CatSecurity, "Audit daemon stopped: no system activity was recorded after this until it started again")
	case t == "DAEMON_CONFIG" || t == "DAEMON_RECONFIG":
		set("audit-config-changed", CatSecurity, "Audit daemon configuration reloaded")
	case t == "DAEMON_ROTATE" || t == "DAEMON_RESUME" || t == "DAEMON_ACCEPT" || t == "DAEMON_CLOSE":
		set("audit-daemon", CatLog, "Audit daemon: "+strings.ToLower(t[7:]))
	case t == "CONFIG_CHANGE":
		op := clean(main.Get("op"))
		what := op
		if op == "" {
			// A setting changed: audit_backlog_limit=64 old=8192.
			for _, x := range main.Fields {
				switch x.Name {
				case "auid", "ses", "subj", "res", "old", "pid", "uid", "key", "list", "audit_pid", "audit_enabled":
				default:
					if what == "" {
						what = x.Name + " set to " + clean(x.Value)
						if o := main.Get("old"); o != "" {
							what += " (was " + clean(o) + ")"
						}
					}
				}
			}
		}
		if k := main.Get("key"); k != "" && k != "(null)" {
			what += " (key " + clean(k) + ")"
		}
		if v := main.Get("audit_enabled"); v != "" {
			what += " auditing " + map[string]string{"0": "disabled", "1": "enabled", "2": "enabled and locked"}[v]
			if v == "0" {
				what += ": nothing more is recorded until it is enabled again"
			}
		}
		set("audit-rules-changed", CatSecurity, outcome("Audit rules changed: "+strings.TrimSpace(what)+" by "+auditWho(main)))
	case t == "USYS_CONFIG" || t == "USER_DEVICE" || t == "SOFTWARE_UPDATE":
		set(strings.ToLower(strings.ReplaceAll(t, "_", "-")), CatLog, outcome(t+": "+clean(main.Get("op"))+" "+clean(main.Get("sw"))))
	case t == "AVC" || t == "USER_AVC" || t == "SELINUX_ERR" || t == "APPARMOR_DENIED":
		body := main.Body
		if main.Text != "" {
			body = main.Text
		}
		denied := auditDenial(main)
		if !denied && strings.Contains(body, `apparmor="STATUS"`) {
			set("mac-policy-changed", CatSecurity, "AppArmor policy: "+clean(main.Get("operation"))+" "+clean(main.Get("name")))
			return
		}
		what := clean(main.Get("comm"))
		if op := clean(main.Get("operation")); op != "" {
			what += " (" + op + ")"
		} else if m := reAVCPerm.FindStringSubmatch(body); m != nil {
			what += " (" + m[1] + ")"
		}
		if n := clean(main.Get("name")); n != "" {
			what += " on " + n
		} else if n := clean(main.Get("path")); n != "" {
			what += " on " + n
		}
		if denied {
			set("access-denied", CatSecurity, "Access denied by the security policy: "+what)
		} else {
			set("mac-event", CatSecurity, "Security policy event: "+what)
		}
	case t == "ANOM_ABEND":
		set("process-crashed", CatLog, "Process ended abnormally: "+clean(main.Get("comm"))+" (signal "+main.Get("sig")+")")
	case t == "ANOM_PROMISCUOUS":
		set("promiscuous-mode", CatSecurity, "Network device promiscuous mode changed: "+clean(main.Get("dev"))+" to "+main.Get("prom"))
	case strings.HasPrefix(t, "ANOM_") || strings.HasPrefix(t, "RESP_"):
		set("audit-anomaly", CatSecurity, "Anomaly reported ("+t+"): "+auditWho(main))
	case t == "USER_TTY" || t == "TTY":
		data := clean(main.Get("data"))
		f["input"] = data
		set("terminal-input", CatExecution, "Typed at a terminal (TTY auditing): "+trunc(data, 300))
	case t == "KERN_MODULE":
		set("kernel-module-loaded", CatSecurity, "Kernel module: "+clean(main.Get("name")))
	case t == "NETFILTER_CFG":
		set("firewall-changed", CatSecurity, "Firewall table changed: "+clean(main.Get("table"))+" ("+clean(main.Get("op"))+")")
	case t == "TIME_ADJNTPVAL" || t == "TIME_INJOFFSET":
		set("clock-changed", CatLog, "Clock adjusted")
	default:
		set("audit-"+strings.ToLower(strings.ReplaceAll(t, "_", "-")), CatLog, t+": "+auditWho(main))
	}
}

func auditDenial(r *auditlog.Record) bool {
	switch r.Type {
	case "AVC", "USER_AVC":
		return strings.Contains(r.Body, "denied") || r.Get("apparmor") == "DENIED"
	case "APPARMOR_DENIED", "SELINUX_ERR":
		return true
	}
	return false
}

// auditAccount names the account a user-space record is about, and marks
// a name sshd could not match to an account.
func auditAccount(r *auditlog.Record, f map[string]any) string {
	a := clean(r.Get("acct"))
	switch {
	case a == "(invalid user)" || a == "(unknown)":
		f["invalid_user"] = true
		return "an account that does not exist"
	case a != "" && a != "?":
		f["user"] = a
		return a
	}
	if n := r.Names["ID"]; n != "" {
		f["user"] = n
		return n
	}
	if id := r.Get("id"); id != "" {
		return "user id " + id
	}
	if n := r.Names["AUID"]; n != "" && n != "unset" {
		return n
	}
	if a == "?" {
		return "an unknown account"
	}
	return "an unnamed account"
}

// auditTarget names the account an account-management record is about.
func auditTarget(r *auditlog.Record) string {
	for _, k := range []string{"acct", "id", "grp"} {
		if v := clean(r.Get(k)); v != "" && v != "?" {
			if k == "id" {
				return "id " + v + " by " + auditWho(r)
			}
			return v + " by " + auditWho(r)
		}
	}
	return "by " + auditWho(r)
}

func auditSyscall(ev *Event, r *auditlog.Record, f map[string]any, command, cwd string, paths []auditPath, sock *auditSock, set func(typ, cat, summary string)) {
	name, arch := syscallName(r.Get("arch"), r.Get("syscall"))
	if arch != "" {
		f["arch_name"] = arch
	}
	if name != "" {
		f["syscall_name"] = name
	}
	ok := r.Get("success") != "no"
	exit, _ := strconv.Atoi(r.Get("exit"))
	errText := ""
	if !ok && exit < 0 {
		errText = errnoNames[-exit]
		if errText == "" {
			errText = "error " + strconv.Itoa(-exit)
		}
		f["error"] = errText
	}
	who := auditWho(r)
	abs := func(p string) string {
		if p != "" && !strings.HasPrefix(p, "/") && cwd != "" {
			return path.Join(cwd, p)
		}
		return p
	}
	// The path the call acted on: the one created or deleted, else the first
	// that is not a parent directory.
	target := ""
	for _, want := range []string{"CREATE", "DELETE", "NORMAL", ""} {
		for _, p := range paths {
			if p.nametype != "PARENT" && (want == "" || p.nametype == want) && p.name != "" && p.name != "(null)" {
				target = abs(p.name)
				break
			}
		}
		if target != "" {
			break
		}
	}
	has := func(nt string) bool {
		for _, p := range paths {
			if p.nametype == nt {
				return true
			}
		}
		return false
	}
	result := func(typ, cat, summary string) {
		if !ok {
			// A connect on a non-blocking socket returns EINPROGRESS: the
			// connection was being made.
			if errText == "EINPROGRESS" {
				set(typ, cat, summary+" (in progress when the call returned)")
				return
			}
			c := CatLog
			if errText == "EACCES" || errText == "EPERM" {
				c = CatSecurity
			}
			set(typ+"-failed", c, summary+" (failed: "+errText+")")
			return
		}
		set(typ, cat, summary)
	}
	key := ""
	if k, _ := f["key"].(string); k != "" && k != "(null)" {
		key = " [rule key " + k + "]"
	}
	call := name
	if call == "" {
		call = "system call " + r.Get("syscall")
	}
	switch {
	case name == "execve" || name == "execveat" || (command != "" && name == ""):
		ev.Path = clean(r.Get("exe"))
		if ev.Path == "" {
			ev.Path = target
		}
		cmd := command
		if cmd == "" {
			cmd, _ = f["proctitle"].(string)
		}
		result("process-executed", CatExecution, "Ran "+ev.Path+": "+trunc(cmd, 500)+" by "+who+key)
	case sock != nil && sock.addr != "" && (name == "connect" || name == "sendto" || name == "sendmsg" || name == ""):
		ev.Path = clean(r.Get("exe"))
		result("network-connection", CatNetwork, "Connection to "+sock.text+" by "+who+key)
	case sock != nil && (name == "bind" || name == "listen"):
		ev.Path = clean(r.Get("exe"))
		result("network-listen", CatNetwork, "Bound "+sock.text+" by "+who+key)
	case sock != nil && (name == "accept" || name == "accept4"):
		ev.Path = clean(r.Get("exe"))
		result("network-accept", CatNetwork, "Accepted a connection from "+sock.text+" by "+who+key)
	case name == "init_module" || name == "finit_module":
		ev.Path = target
		result("kernel-module-loaded", CatSecurity, "Kernel module loaded by "+who+key)
	case name == "delete_module":
		result("kernel-module-unloaded", CatSecurity, "Kernel module unloaded by "+who+key)
	case name == "settimeofday" || name == "clock_settime" || name == "stime":
		result("clock-changed", CatSecurity, "Clock set ("+call+") by "+who+key)
	case name == "adjtimex" || name == "clock_adjtime":
		result("clock-adjusted", CatLog, "Clock adjusted ("+call+") by "+who+key)
	case name == "mount" || name == "fsmount" || name == "move_mount":
		ev.Path = target
		result("filesystem-mounted", CatDevice, "Mounted "+target+" by "+who+key)
	case name == "umount" || name == "umount2":
		ev.Path = target
		result("filesystem-unmounted", CatDevice, "Unmounted "+target+" by "+who+key)
	case name == "ptrace" || name == "process_vm_writev":
		result("process-traced", CatSecurity, call+" by "+who+key)
	case strings.HasPrefix(name, "rename") && has("DELETE") && has("CREATE"):
		ev.Path = target
		from := ""
		for _, p := range paths {
			if p.nametype == "DELETE" {
				from = abs(p.name)
			}
		}
		result("file-renamed", CatFileSystem, "Renamed "+from+" to "+target+" by "+who+key)
	case has("DELETE") && (strings.HasPrefix(name, "unlink") || name == "rmdir" || name == ""):
		for _, p := range paths {
			if p.nametype == "DELETE" {
				target = abs(p.name)
			}
		}
		ev.Path = target
		result("file-deleted", CatDeletion, "Deleted "+target+" by "+who+key)
	case has("CREATE"):
		ev.Path = target
		result("file-created", CatFileSystem, "Created "+target+" ("+call+") by "+who+key)
	case strings.Contains(name, "chmod") || strings.Contains(name, "chown") || strings.Contains(name, "xattr") || strings.HasPrefix(name, "utime"):
		ev.Path = target
		result("file-attributes-changed", CatFileSystem, call+" on "+target+" by "+who+key)
	case name == "open" || name == "openat" || name == "openat2" || name == "creat" || name == "truncate" || name == "ftruncate":
		ev.Path = target
		result("file-opened", CatFileOpening, "Opened "+target+" ("+call+") by "+who+key)
	default:
		ev.Path = target
		s := call + " by " + who
		if target != "" {
			s += " on " + target
		}
		result("audit-syscall", CatLog, s+key)
	}
}
