package parsers

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/DanDreadless/atropos/internal/timeutil"
)

// Linux files that make something run again: crontabs, systemd units and
// timers, SSH authorized_keys and /etc/ld.so.preload. They are recognised
// by their lines, never by their names. They hold no times of their own
// (the one exception: the header Debian's crontab command writes, giving
// when the crontab was installed), so each entry is a fact, and the whole
// file is kept as text, where the command rules look through it. Analysis
// reports entries that run something from a temporary folder, and any
// library preloaded into every program.

const maxPersistFile = 4 << 20

var (
	reCronEnv     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\s*=`)
	reCronField   = regexp.MustCompile(`^(?i:[0-9*/,\-]+|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|sun|mon|tue|wed|thu|fri|sat)(?:[-,](?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|sun|mon|tue|wed|thu|fri|sat|[0-9]+))*)$`)
	reCronSpecial = regexp.MustCompile(`^@(?:reboot|yearly|annually|monthly|weekly|daily|midnight|hourly)$`)
	reCronHeader  = regexp.MustCompile(`^# \((\S+) installed on ([A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d \d{4})\)$`)
	reCronUserCol = regexp.MustCompile(`(?i)#.*\b(?:dow|\*)\s+user(?:-name)?\s+command`)
	reUnitSection = regexp.MustCompile(`^\[(Unit|Service|Timer|Socket|Path|Mount|Automount|Install|Swap|Slice|Scope)\]$`)
	reUnitKey     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*\s*=`)
	reAnySection  = regexp.MustCompile(`^\[[A-Za-z ]+\]$`)
	rePreloadLine = regexp.MustCompile(`^/\S+\.so(?:\.[0-9.]+)?$`)
)

var sshKeyTypes = map[string]string{
	"ssh-rsa": "RSA", "ssh-dss": "DSA", "ssh-ed25519": "ED25519", "ecdsa-sha2-nistp256": "ECDSA", "ecdsa-sha2-nistp384": "ECDSA",
	"ecdsa-sha2-nistp521": "ECDSA", "sk-ssh-ed25519@openssh.com": "ED25519-SK", "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA-SK",
	"ssh-rsa-cert-v01@openssh.com": "RSA-CERT", "ssh-ed25519-cert-v01@openssh.com": "ED25519-CERT",
}

// meaningfulLines are head's whole lines that are not blank or comments.
func meaningfulLines(head []byte) []string {
	var out []string
	for _, l := range headLines(head) {
		t := strings.TrimSpace(l)
		if t != "" && !strings.HasPrefix(t, "#") {
			out = append(out, t)
		}
	}
	return out
}

// cronJob splits a crontab line into its schedule and the rest, or says
// it is not one.
func cronJob(l string) (schedule, rest string, ok bool) {
	f := strings.Fields(l)
	if len(f) >= 2 && reCronSpecial.MatchString(f[0]) {
		return f[0], strings.TrimSpace(strings.TrimPrefix(l, f[0])), true
	}
	if len(f) < 6 {
		return "", "", false
	}
	for _, x := range f[:5] {
		if !reCronField.MatchString(x) {
			return "", "", false
		}
	}
	rest = l
	for i := 0; i < 5; i++ {
		rest = strings.TrimLeft(rest, " \t")
		rest = rest[strings.IndexAny(rest+" ", " \t"):]
	}
	return strings.Join(f[:5], " "), strings.TrimSpace(rest), true
}

// sshKey reads an authorized_keys line: options, key type, key, comment.
func sshKey(l string) (opts, typ, fp, comment string, ok bool) {
	// Options come first and may hold quoted spaces; the key type is the
	// first field outside quotes that is a known type.
	inQuote := false
	start := 0
	for i := 0; i <= len(l); i++ {
		if i < len(l) && l[i] == '"' {
			inQuote = !inQuote
		}
		if i == len(l) || (!inQuote && (l[i] == ' ' || l[i] == '\t')) {
			word := l[start:i]
			if _, known := sshKeyTypes[word]; known {
				rest := strings.Fields(l[i:])
				if len(rest) == 0 {
					return "", "", "", "", false
				}
				blob, err := base64.StdEncoding.DecodeString(rest[0])
				if err != nil || len(blob) < 4+len(word) || int(binary.BigEndian.Uint32(blob)) != len(word) || string(blob[4:4+len(word)]) != word {
					return "", "", "", "", false
				}
				sum := sha256.Sum256(blob)
				return strings.TrimSpace(l[:start]), word, "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), strings.Join(rest[1:], " "), true
			}
			start = i + 1
		}
	}
	return "", "", "", "", false
}

// looksLikePersistence says which kind of file head is: "crontab",
// "systemd-unit", "authorized-keys", "preload" or "".
func looksLikePersistence(head []byte) string {
	lines := meaningfulLines(head)
	if len(lines) == 0 {
		return ""
	}
	all := func(ok func(string) bool) bool {
		for _, l := range lines {
			if !ok(l) {
				return false
			}
		}
		return true
	}
	jobs := 0
	if all(func(l string) bool {
		if _, _, ok := cronJob(l); ok {
			jobs++
			return true
		}
		return reCronEnv.MatchString(l)
	}) && jobs > 0 {
		return "crontab"
	}
	if reUnitSection.MatchString(lines[0]) && len(lines) >= 2 && all(func(l string) bool {
		return reAnySection.MatchString(l) || reUnitKey.MatchString(l)
	}) {
		return "systemd-unit"
	}
	if all(func(l string) bool { _, _, _, _, ok := sshKey(l); return ok }) {
		return "authorized-keys"
	}
	if all(func(l string) bool {
		for _, p := range strings.FieldsFunc(l, func(r rune) bool { return r == ' ' || r == '\t' || r == ':' }) {
			if !rePreloadLine.MatchString(p) {
				return false
			}
		}
		return true
	}) {
		return "preload"
	}
	return ""
}

var systemAccounts = map[string]bool{"root": true, "nobody": true, "daemon": true, "www-data": true, "backup": true, "postgres": true,
	"mysql": true, "nagios": true, "zabbix": true, "apache": true, "nginx": true, "smmsp": true}

func parsePersistence(ctx *Context, kind string, doc []byte) error {
	text := strings.ReplaceAll(string(doc), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	n := 0
	switch kind {
	case "crontab":
		// The sixth field is the user in /etc/crontab and /etc/cron.d: say
		// so when the file's own comment does, or when every job names a
		// system account there.
		system := false
		for _, l := range lines {
			if reCronUserCol.MatchString(l) {
				system = true
			}
		}
		if !system {
			system = true
			jobs := 0
			for _, l := range lines {
				if _, rest, ok := cronJob(strings.TrimSpace(l)); ok && !strings.HasPrefix(strings.TrimSpace(l), "#") {
					jobs++
					f := strings.Fields(rest)
					if len(f) < 2 || !systemAccounts[f[0]] {
						system = false
					}
				}
			}
			system = system && jobs > 0
		}
		format := "a user's crontab (no user field: the jobs run as the crontab's owner)"
		if system {
			format = "a system crontab (/etc/crontab or /etc/cron.d: the sixth field is the user)"
		}
		ctx.Fact("linux.crontab_format", format, "how the file's lines were read")
		var jobs []string
		installed := ""
		var installedAt timeutil.Stamp
		for i, l := range lines {
			t := strings.TrimSpace(l)
			if g := reCronHeader.FindStringSubmatch(t); g != nil && installed == "" {
				if tm, err := time.Parse("Mon Jan _2 15:04:05 2006", g[2]); err == nil && timeutil.Plausible(tm) {
					installed, installedAt = g[1], timeutil.FromLocal(tm, g[2], ctx.Local)
				}
				continue
			}
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			if reCronEnv.MatchString(t) {
				ctx.Fact("linux.cron_env", clean(t), fmt.Sprintf("line %d: a variable set for the jobs below", i+1))
				continue
			}
			sched, rest, ok := cronJob(t)
			if !ok {
				continue
			}
			v := sched + ": " + clean(rest)
			if system {
				if f := strings.Fields(rest); len(f) >= 2 {
					v = sched + " as " + clean(f[0]) + ": " + clean(strings.TrimSpace(strings.TrimPrefix(rest, f[0])))
				}
			}
			ctx.Fact("linux.cron", v, fmt.Sprintf("line %d of a crontab", i+1))
			jobs = append(jobs, v)
			n++
		}
		if installed != "" {
			f := map[string]any{"installed_from": clean(installed), "jobs": jobs,
				"meaning": "the crontab command installed this crontab then (its own header says so; editing the file directly does not change it)"}
			msg := fmt.Sprintf("Crontab installed from %s: %d job(s)", clean(installed), len(jobs))
			if err := ctx.Emit(Event{Stamp: installedAt, Type: "crontab-installed", Category: CatPersistence, Source: "crontab", Host: ctx.Host,
				Message: msg, Fields: f, Ref: "line 2 (header)"}); err != nil {
				return err
			}
		}
	case "systemd-unit":
		section := ""
		var parts []string
		keep := map[string]bool{"Description": true, "ExecStart": true, "ExecStartPre": true, "ExecStartPost": true, "ExecStop": true,
			"ExecReload": true, "User": true, "Group": true, "WantedBy": true, "RequiredBy": true, "OnCalendar": true, "OnBootSec": true,
			"OnStartupSec": true, "OnActiveSec": true, "OnUnitActiveSec": true, "OnUnitInactiveSec": true, "Unit": true, "ListenStream": true,
			"ListenDatagram": true, "PathExists": true, "PathChanged": true, "PathModified": true, "Environment": true, "EnvironmentFile": true,
			"Type": true, "Restart": true, "WorkingDirectory": true}
		for i, l := range lines {
			t := strings.TrimSpace(l)
			if g := reAnySection.FindString(t); g != "" {
				section = strings.Trim(g, "[]")
				continue
			}
			k, v, ok := strings.Cut(t, "=")
			if !ok || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
				continue
			}
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			if strings.HasPrefix(k, "Exec") || keep[k] {
				ctx.Fact("linux.systemd_setting", fmt.Sprintf("[%s] %s=%s", section, k, clean(v)), fmt.Sprintf("line %d of a systemd unit", i+1))
				if strings.HasPrefix(k, "Exec") || k == "OnCalendar" || k == "OnBootSec" || k == "WantedBy" || k == "User" || k == "Unit" {
					parts = append(parts, k+"="+clean(v))
				}
				n++
			}
		}
		if len(parts) > 0 {
			ctx.Fact("linux.systemd_unit", clean(ctx.Name)+": "+strings.Join(parts, "; "), "what this unit runs and when (the file's name is shown as it was collected)")
		}
	case "authorized-keys":
		for i, l := range lines {
			t := strings.TrimSpace(l)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			opts, typ, fp, comment, ok := sshKey(t)
			if !ok {
				ctx.Warn("line %d is not a key and was not read", i+1)
				continue
			}
			v := sshKeyTypes[typ] + " " + fp
			if comment != "" {
				v += " " + strconv.Quote(clean(comment))
			}
			if opts != "" {
				v += ", options " + clean(opts)
			}
			ctx.Fact("linux.authorized_key", v, fmt.Sprintf("line %d: an SSH public key (in an authorized_keys file, it may log on as the file's owner; sshd's logs name it by this fingerprint)", i+1))
			n++
		}
	case "preload":
		for i, l := range lines {
			t := strings.TrimSpace(l)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			for _, p := range strings.FieldsFunc(t, func(r rune) bool { return r == ' ' || r == '\t' || r == ':' }) {
				ctx.Fact("linux.ld_preload", clean(p), fmt.Sprintf("line %d of a list of shared libraries; in /etc/ld.so.preload each is loaded into every program started", i+1))
				n++
			}
		}
	}
	if n == 0 {
		return ErrNothingExtracted
	}
	ctx.Text("full text", false, text)
	ctx.Note("%d entries read as facts; apart from a crontab's install header, the file records no times, so its file times (from the volume) say when it changed", n)
	return nil
}
