package parsers

import (
	"regexp"
	"strings"
)

// Meanings for macOS's own messages in the unified log: logons at the login
// window, the screen locking and unlocking, Gatekeeper's decisions, privacy
// (TCC) decisions and XProtect Remediator's reports. Each rule matches a
// phrase published from real logs, and only that; anything else stays
// "logged". The sources, and the macOS releases they come from:
//
//   - screen lock: the distributed notifications com.apple.sessionagent.
//     screenIsLocked and screenIsUnlocked, which loginwindow logs as it
//     sends them (mac4n6, "Analysis of Apple Unified Logs", entry 4, 2020);
//   - logon: loginwindow's "com.apple.sessionDidLogin" (the same), and
//     "[Login1 doLogin] | shortUsername" and SecurityAgent's
//     "Authentication failure" (Velociraptor's MacOS.UnifiedLogHunter);
//     opendirectoryd's "ODRecordVerifyPassword failed" (Eclectic Light,
//     10.12);
//   - Gatekeeper: syspolicyd's "GK eval - was allowed: N, show prompt: N"
//     and "Prompt shown" (Eclectic Light, 14.6.1), and CoreServicesUIAgent's
//     "Saving rejection record:" and "Gatekeeper rejection record"
//     (MacOS.UnifiedLogHunter);
//   - TCC: tccd's "AUTHREQ_RESULT: msgID=…, authValue=N" and
//     "AUTHREQ_CTX: msgID=…, … service=…" (Apple's developer forums), with
//     authValue read as auth_value is in TCC.db;
//   - XProtect Remediator: subsystem com.apple.XProtectFramework.PluginAPI,
//     category XPEvent.structured (MacOS.UnifiedLogHunter).
//
// None has been checked against a log exported from a Mac by the project.

var (
	reGKAllowed  = regexp.MustCompile(`GK eval - was allowed: (\d+), show prompt: (\d+)`)
	reTCCResult  = regexp.MustCompile(`AUTHREQ_RESULT: msgID=([0-9.]+), authValue=(\d+)(?:, authReason=(\d+))?`)
	reTCCContext = regexp.MustCompile(`AUTHREQ_CTX: msgID=([0-9.]+),.*?service=(kTCCService\w+)`)
	reTCCAttrib  = regexp.MustCompile(`AUTHREQ_ATTRIBUTION: msgID=([0-9.]+),`)
	reBinaryPath = regexp.MustCompile(`binary_path=([^,}]+)`)
	reShortUser  = regexp.MustCompile(`shortUsername\s*[:=]?\s*([A-Za-z0-9._-]+)`)
)

type macMeaning struct {
	typ, category, summary, user string
	fields                       map[string]any
}

// readMacMeaning gives a record of macOS's own its meaning, if it has one.
func readMacMeaning(program, subsystem, category, msg string) (macMeaning, bool) {
	f := map[string]any{}
	switch {
	case strings.Contains(msg, "com.apple.sessionagent.screenIsLocked"):
		return macMeaning{"screen-locked", CatAccount, "the screen was locked", "", f}, true
	case strings.Contains(msg, "com.apple.sessionagent.screenIsUnlocked"):
		return macMeaning{"screen-unlocked", CatAccount, "the screen was unlocked", "", f}, true
	case program == "loginwindow" && strings.Contains(msg, "[Login1 doLogin] | shortUsername"):
		user := ""
		if m := reShortUser.FindStringSubmatch(msg[strings.Index(msg, "shortUsername"):]); m != nil {
			user = m[1]
		}
		return macMeaning{"console-logon", CatAccount, "a logon with a password at the login window", user, f}, true
	case program == "loginwindow" && strings.Contains(msg, "com.apple.sessionDidLogin"):
		return macMeaning{"console-logon", CatAccount, "a session began at the login window", "", f}, true
	case program == "SecurityAgent" && strings.Contains(msg, "Authentication failure"):
		return macMeaning{"console-logon-failed", CatAccount, "a password was refused at the login window or an authorisation prompt", "", f}, true
	case program == "opendirectoryd" && strings.Contains(msg, "ODRecordVerifyPassword failed"):
		return macMeaning{"password-check-failed", CatAccount, "a password was checked and refused", "", f}, true
	}
	if program == "syspolicyd" || strings.HasPrefix(subsystem, "com.apple.syspolicy") {
		if m := reGKAllowed.FindStringSubmatch(msg); m != nil {
			f["gatekeeper_allowed"], f["gatekeeper_prompt"] = m[1] == "1", m[2] == "1"
			if m[1] == "1" {
				return macMeaning{"gatekeeper-allowed", CatSecurity, "Gatekeeper allowed a program to run", "", f}, true
			}
			return macMeaning{"gatekeeper-not-allowed", CatSecurity, "Gatekeeper did not allow a program to run", "", f}, true
		}
		if strings.HasPrefix(msg, "Prompt shown") {
			return macMeaning{"gatekeeper-prompt", CatSecurity, "Gatekeeper asked the user whether to open a program", "", f}, true
		}
	}
	if program == "CoreServicesUIAgent" && (strings.HasPrefix(msg, "Saving rejection record:") || strings.Contains(msg, "Gatekeeper rejection record")) {
		return macMeaning{"gatekeeper-rejected", CatSecurity, "Gatekeeper refused to open a file", "", f}, true
	}
	if program == "tccd" {
		if m := reTCCResult.FindStringSubmatch(msg); m != nil {
			decision := m[2]
			if d, ok := map[string]string{"0": "denied", "1": "unknown", "2": "allowed", "3": "limited"}[m[2]]; ok {
				decision = d
			}
			f["tcc_msg_id"], f["tcc_decision"] = m[1], decision
			if m[3] != "" {
				f["tcc_auth_reason"] = m[3]
			}
			return macMeaning{"tcc-decision", CatSecurity, "a privacy (TCC) decision: " + decision + "; the AUTHREQ_CTX record with the same tcc_msg_id names the service", "", f}, true
		}
		if m := reTCCContext.FindStringSubmatch(msg); m != nil {
			f["tcc_msg_id"], f["tcc_service"] = m[1], m[2]
			return macMeaning{"tcc-request", CatSecurity, "a privacy (TCC) request for " + m[2], "", f}, true
		}
		if m := reTCCAttrib.FindStringSubmatch(msg); m != nil {
			f["tcc_msg_id"] = m[1]
			if b := reBinaryPath.FindStringSubmatch(msg); b != nil {
				f["tcc_binary_path"] = strings.TrimSpace(b[1])
			}
			return macMeaning{"tcc-attribution", CatSecurity, "which program a privacy (TCC) request was for", "", f}, true
		}
	}
	if subsystem == "com.apple.XProtectFramework.PluginAPI" && category == "XPEvent.structured" {
		if strings.Contains(msg, "NoThreatDetected") {
			return macMeaning{"xprotect-remediator-clean", CatSecurity, "an XProtect Remediator scan found nothing", "", f}, true
		}
		return macMeaning{"xprotect-remediator-report", CatSecurity, "an XProtect Remediator report that does not say no threat was found: read the message", "", f}, true
	}
	return macMeaning{}, false
}

// applyMacMeaning gives ev the meaning of a record of macOS's own.
func applyMacMeaning(ev *Event, program, subsystem, category, msg string) {
	m, ok := readMacMeaning(program, subsystem, category, msg)
	if !ok {
		return
	}
	ev.Type, ev.Category = m.typ, m.category
	if m.user != "" {
		ev.User = m.user
	}
	for k, v := range m.fields {
		ev.Fields[k] = v
	}
	ev.Fields["meaning"] = m.summary
}
