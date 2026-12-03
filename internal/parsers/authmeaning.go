package parsers

import (
	"regexp"
	"strings"
)

// authMeaning reads what a Linux authentication or account message means:
// sshd logons and failures, sudo commands, su, console logins, logind
// sessions, PAM sessions and failures, and the shadow suite's account and
// group changes. It is shared by every place such a message is found: the
// systemd journal (SYSLOG_IDENTIFIER and MESSAGE), and auth.log, secure and
// syslog lines in either timestamp style. The wording matched is OpenSSH's,
// sudo's, util-linux's, shadow's, systemd's and Linux-PAM's own; a message
// not matched keeps its general meaning ("logged").
type authResult struct {
	Type     string
	Category string
	User     string
	Fields   map[string]any
	Summary  string // what it means, put before the message
}

var (
	reSSHAccepted = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port (\d+)(?: ssh2)?(?:: (.+))?$`)
	reSSHFailed   = regexp.MustCompile(`^Failed (\S+) for (invalid user )?(\S*) from (\S+) port (\d+)`)
	reSSHInvalid  = regexp.MustCompile(`^Invalid user (\S*) from (\S+)(?: port (\d+))?`)
	reSSHMaxAuth  = regexp.MustCompile(`^error: maximum authentication attempts exceeded for (invalid user )?(\S*) from (\S+) port (\d+)`)
	reSSHDisconn  = regexp.MustCompile(`^Disconnected from (authenticating |invalid )?user (\S*) (\S+) port (\d+)`)
	reSSHClosed   = regexp.MustCompile(`^Connection closed by (authenticating |invalid )?user (\S*) (\S+) port (\d+)`)

	rePAMOpen  = regexp.MustCompile(`^pam_unix\(([^:]+):session\): session opened for user ([^\s(]+)(?:\(uid=(\d+)\))?(?: by ([^\s(]*)(?:\(uid=(\d+)\))?)?`)
	rePAMClose = regexp.MustCompile(`^pam_unix\(([^:]+):session\): session closed for user ([^\s(]+)`)
	rePAMFail  = regexp.MustCompile(`^pam_unix\(([^:]+):auth\): authentication failure;(.*)$`)
	rePAMPass  = regexp.MustCompile(`^pam_unix\(([^:]+):chauthtok\): password changed for (\S+)`)
	reKV       = regexp.MustCompile(`(\w+)=(\S*)`)

	reSuUtil    = regexp.MustCompile(`^(FAILED SU )?\(to ([^)]+)\) (\S+) on (\S+)`)
	reSuShadow  = regexp.MustCompile(`^(Successful|FAILED) su for (\S+) by (\S+)`)
	reLoginFail = regexp.MustCompile(`^FAILED LOGIN \(\d+\) on '([^']*)' FOR '([^']*)', (.*)$`)
	reLoginRoot = regexp.MustCompile(`^ROOT LOGIN +on '([^']*)'(?: FROM '([^']*)')?`)

	reLogindNew     = regexp.MustCompile(`^New session (\S+) of user (\S+?)\.?$`)
	reLogindOut     = regexp.MustCompile(`^Session (\S+) logged out\.`)
	reLogindRemoved = regexp.MustCompile(`^Removed session (\S+?)\.?$`)

	reNewUser     = regexp.MustCompile(`^new user: name=([^,]+), UID=(\d+), GID=(\d+), home=([^,]+), shell=([^,]+)(?:, from=(\S+))?`)
	reNewGroup    = regexp.MustCompile(`^(?:new group|group added to /etc/group): name=([^,]+), GID=(\d+)`)
	reAddToGroup  = regexp.MustCompile(`^add '([^']+)' to (shadow )?group '([^']+)'`)
	reDelUser     = regexp.MustCompile(`^delete user '([^']+)'`)
	reDelGroup    = regexp.MustCompile(`^(?:removed group|group) '([^']+)'(?: removed| owned by '([^']+)')?`)
	reChangeUser  = regexp.MustCompile(`^change user '([^']+)' (\w+) from '([^']*)' to '([^']*)'`)
	reUserPassMod = regexp.MustCompile(`^(lock|unlock|change) user '([^']+)' password`)
)

func readAuth(program, msg string) (authResult, bool) {
	msg = strings.TrimSpace(msg)
	f := map[string]any{}
	r := func(typ, cat, user, summary string) (authResult, bool) {
		if user != "" {
			f["user"] = user
		}
		return authResult{Type: typ, Category: cat, User: user, Fields: f, Summary: summary}, true
	}
	addr := func(ip, port string) {
		f["remote_address"] = ip
		if port != "" {
			f["remote_port"] = port
		}
	}
	// PAM's own messages carry the service; they come from any program.
	if g := rePAMOpen.FindStringSubmatch(msg); g != nil {
		f["service"] = g[1]
		if g[3] != "" {
			f["uid"] = g[3]
		}
		if g[4] != "" {
			f["by_user"] = g[4]
		}
		return r("session-opened", CatAccount, g[2], "Session opened for "+g[2]+" ("+g[1]+")")
	}
	if g := rePAMClose.FindStringSubmatch(msg); g != nil {
		f["service"] = g[1]
		return r("session-closed", CatAccount, g[2], "Session closed for "+g[2]+" ("+g[1]+")")
	}
	if g := rePAMFail.FindStringSubmatch(msg); g != nil {
		f["service"] = g[1]
		user := ""
		for _, kv := range reKV.FindAllStringSubmatch(g[2], -1) {
			switch kv[1] {
			case "user":
				user = kv[2]
			case "rhost":
				if kv[2] != "" {
					f["remote_host"] = kv[2]
				}
			case "tty":
				if kv[2] != "" {
					f["terminal"] = kv[2]
				}
			case "ruser":
				if kv[2] != "" {
					f["remote_user"] = kv[2]
				}
			}
		}
		return r("logon-failed", CatAccount, user, "Authentication failed ("+g[1]+")")
	}
	if g := rePAMPass.FindStringSubmatch(msg); g != nil {
		f["service"] = g[1]
		return r("password-changed", CatAccount, g[2], "Password changed for "+g[2])
	}

	switch prog := strings.ToLower(program); {
	case prog == "sshd" || strings.HasPrefix(prog, "sshd-"):
		if g := reSSHAccepted.FindStringSubmatch(msg); g != nil {
			f["auth_method"] = g[1]
			addr(g[3], g[4])
			if g[5] != "" {
				f["key"] = g[5]
			}
			return r("ssh-logon", CatAccount, g[2], "SSH logon: "+g[2]+" from "+g[3]+" by "+g[1])
		}
		if g := reSSHFailed.FindStringSubmatch(msg); g != nil {
			f["auth_method"] = g[1]
			addr(g[4], g[5])
			if g[2] != "" {
				f["invalid_user"] = true
			}
			return r("ssh-logon-failed", CatAccount, g[3], "Failed SSH logon: "+g[3]+" from "+g[4])
		}
		if g := reSSHInvalid.FindStringSubmatch(msg); g != nil {
			addr(g[2], g[3])
			f["invalid_user"] = true
			return r("ssh-invalid-user", CatAccount, g[1], "SSH attempt for an account that does not exist: "+g[1]+" from "+g[2])
		}
		if g := reSSHMaxAuth.FindStringSubmatch(msg); g != nil {
			addr(g[3], g[4])
			if g[1] != "" {
				f["invalid_user"] = true
			}
			return r("ssh-logon-failed", CatAccount, g[2], "SSH attempts exceeded for "+g[2]+" from "+g[3])
		}
		if g := reSSHDisconn.FindStringSubmatch(msg); g != nil {
			addr(g[3], g[4])
			if g[1] != "" {
				f["before_authentication"] = true
				return r("ssh-closed-before-logon", CatAccount, g[2], "SSH connection ended before logon: "+g[2]+" from "+g[3])
			}
			return r("ssh-disconnected", CatAccount, g[2], "SSH session ended: "+g[2]+" from "+g[3])
		}
		if g := reSSHClosed.FindStringSubmatch(msg); g != nil {
			addr(g[3], g[4])
			f["before_authentication"] = true
			return r("ssh-closed-before-logon", CatAccount, g[2], "SSH connection ended before logon: "+g[2]+" from "+g[3])
		}
	case prog == "sudo":
		return readSudo(msg, f)
	case prog == "su":
		if g := reSuUtil.FindStringSubmatch(msg); g != nil {
			f["target_user"], f["terminal"] = g[2], g[4]
			if g[1] != "" {
				return r("su-failed", CatAccount, g[3], "Failed su to "+g[2]+" by "+g[3])
			}
			return r("su", CatAccount, g[3], "su to "+g[2]+" by "+g[3])
		}
		if g := reSuShadow.FindStringSubmatch(msg); g != nil {
			f["target_user"] = g[2]
			if g[1] == "FAILED" {
				return r("su-failed", CatAccount, g[3], "Failed su to "+g[2]+" by "+g[3])
			}
			return r("su", CatAccount, g[3], "su to "+g[2]+" by "+g[3])
		}
	case prog == "login":
		if g := reLoginFail.FindStringSubmatch(msg); g != nil {
			f["terminal"], f["reason"] = g[1], g[3]
			return r("logon-failed", CatAccount, g[2], "Failed console logon: "+g[2]+" on "+g[1])
		}
		if g := reLoginRoot.FindStringSubmatch(msg); g != nil {
			f["terminal"] = g[1]
			if g[2] != "" {
				f["remote_host"] = g[2]
			}
			return r("logon", CatAccount, "root", "root logon on "+g[1])
		}
	case prog == "systemd-logind":
		if g := reLogindNew.FindStringSubmatch(msg); g != nil {
			f["session"] = g[1]
			return r("session-started", CatAccount, g[2], "Session "+g[1]+" started for "+g[2])
		}
		if g := reLogindOut.FindStringSubmatch(msg); g != nil {
			f["session"] = g[1]
			return r("session-logged-out", CatAccount, "", "Session "+g[1]+" logged out")
		}
		if g := reLogindRemoved.FindStringSubmatch(msg); g != nil {
			f["session"] = g[1]
			return r("session-removed", CatAccount, "", "Session "+g[1]+" removed")
		}
	case prog == "useradd" || prog == "groupadd" || prog == "usermod" || prog == "userdel" || prog == "groupdel" || prog == "groupmod" || prog == "gpasswd" || prog == "adduser":
		if g := reNewUser.FindStringSubmatch(msg); g != nil {
			f["uid"], f["gid"], f["home"], f["shell"] = g[2], g[3], g[4], g[5]
			if g[6] != "" {
				f["from"] = g[6]
			}
			s := "Account created: " + g[1] + " (uid " + g[2] + ")"
			if g[2] == "0" {
				s += ": a second account with user id 0 has root's powers"
			}
			return r("account-created", CatAccount, g[1], s)
		}
		if g := reNewGroup.FindStringSubmatch(msg); g != nil {
			f["group"], f["gid"] = g[1], g[2]
			return r("group-created", CatAccount, "", "Group created: "+g[1]+" (gid "+g[2]+")")
		}
		if g := reAddToGroup.FindStringSubmatch(msg); g != nil {
			f["group"] = g[3]
			if g[2] != "" {
				f["file"] = "/etc/gshadow"
			} else {
				f["file"] = "/etc/group"
			}
			return r("group-member-added", CatAccount, g[1], g[1]+" added to group "+g[3])
		}
		if g := reDelUser.FindStringSubmatch(msg); g != nil {
			return r("account-deleted", CatAccount, g[1], "Account deleted: "+g[1])
		}
		if g := reChangeUser.FindStringSubmatch(msg); g != nil {
			f["changed"], f["from_value"], f["to_value"] = g[2], g[3], g[4]
			return r("account-changed", CatAccount, g[1], "Account "+g[1]+": "+g[2]+" changed from "+g[3]+" to "+g[4])
		}
		if g := reUserPassMod.FindStringSubmatch(msg); g != nil {
			return r("account-changed", CatAccount, g[2], "Account "+g[2]+": password "+g[1]+"ed")
		}
		if g := reDelGroup.FindStringSubmatch(msg); g != nil && strings.Contains(msg, "remove") {
			f["group"] = g[1]
			return r("group-deleted", CatAccount, "", "Group deleted: "+g[1])
		}
	}
	return authResult{}, false
}

// readSudo reads sudo's log line: "user : [reason ; ]KEY=value ; ... ;
// COMMAND=..." (COMMAND is last and is taken whole: it may hold " ; ").
func readSudo(msg string, f map[string]any) (authResult, bool) {
	user, rest, ok := strings.Cut(msg, " : ")
	user = strings.TrimSpace(user)
	if !ok || user == "" || strings.ContainsAny(user, " \t") {
		return authResult{}, false
	}
	if i := strings.Index(rest, "COMMAND="); i >= 0 {
		f["command"] = rest[i+len("COMMAND="):]
		rest = rest[:i]
	}
	var reason string
	for _, part := range strings.Split(rest, " ; ") {
		part = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(part), ";"))
		k, v, isKV := strings.Cut(part, "=")
		switch {
		case part == "":
		case isKV && k == "TTY":
			f["terminal"] = v
		case isKV && k == "PWD":
			f["working_dir"] = v
		case isKV && k == "USER":
			f["run_as"] = v
		case isKV && k == "GROUP":
			f["run_as_group"] = v
		case isKV && k == "ENV":
			f["env"] = v
		case !isKV && reason == "":
			reason = part
		}
	}
	if len(f) == 0 {
		return authResult{}, false // none of sudo's own parts: not a sudo line
	}
	f["user"] = user
	cmd, _ := f["command"].(string)
	runAs, _ := f["run_as"].(string)
	if runAs == "" {
		runAs = "root"
	}
	if reason != "" {
		f["reason"] = reason
		cat := CatAccount
		typ := "sudo-failed"
		if strings.Contains(reason, "NOT in sudoers") || strings.Contains(reason, "command not allowed") {
			cat = CatSecurity
			typ = "sudo-refused"
		}
		return authResult{Type: typ, Category: cat, User: user, Fields: f, Summary: "sudo " + reason + ": " + user + " for " + cmd}, true
	}
	if cmd == "" {
		return authResult{}, false
	}
	return authResult{Type: "sudo-command", Category: CatExecution, User: user, Fields: f, Summary: "sudo: " + user + " ran as " + runAs + ": " + cmd}, true
}

// applyAuth gives an event the meaning of its message, if it has one,
// keeping its own fields.
func applyAuth(ev *Event, program, msg string) {
	a, ok := readAuth(program, msg)
	if !ok {
		return
	}
	ev.Type, ev.Category = a.Type, a.Category
	if a.User != "" {
		ev.User = a.User
	}
	if ev.Fields == nil {
		ev.Fields = map[string]any{}
	}
	for k, v := range a.Fields {
		if _, taken := ev.Fields[k]; !taken {
			ev.Fields[k] = v
		}
	}
	ev.Fields["meaning"] = a.Summary
}
