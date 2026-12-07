package analysis

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/DanDreadless/atropos/internal/store"
)

// Linux programs have no extension, so the folder rules above never see
// them. These look at Linux paths: programs run from a temporary folder,
// shell histories and logs pointed at /dev/null or emptied, and security
// services masked so systemd will not start them.

var (
	reLinuxTempDir = regexp.MustCompile(`^(?:/tmp|/var/tmp|/dev/shm|/run/shm)/`)
	// A program in /dev other than shared memory, or in a web server's
	// document root.
	reLinuxOddDir = regexp.MustCompile(`^(?:/dev/(?:[^s/]|s[^h]|sh[^m])|/var/www/|/srv/www/|/srv/http/)`)
	// A path from a temporary folder where a shell would run it: at the
	// start of a command, or given to an interpreter or a launcher.
	reShellTempRun = regexp.MustCompile(`(?:^|[;&|(` + "`" + `]\s*|\$\(\s*|\b(?:sudo|nohup|exec|setsid|env|time|nice|(?:ba|da|z|k|c)?sh|python[0-9.]*|perl|ruby|php[0-9.]*|node|source)\s+(?:-\S+\s+)*|(?:^|[\s;&|])\.\s+)((?:/tmp|/var/tmp|/dev/shm|/run/shm)/[^\s;&|<>"'` + "`" + `)]+)`)

	reLinuxDownloads = regexp.MustCompile(`^/(?:home/[^/]+|root)/Downloads/`)
	// An ext volume's partition folder at the start of a path.
	reExtPartition = regexp.MustCompile(`^/p\d+/`)

	reHistoryName = regexp.MustCompile(`^\.(?:bash|zsh|sh|ash|mysql|psql|sqlite|python|node_repl|rediscli)_history$|^\.history$|^fish_history$`)
	// Services whose masking switches off logging, auditing or protection.
	reGuardUnit = regexp.MustCompile(`^(?:auditd|rsyslog|syslog|syslog-ng|systemd-journald|journald|apparmor|selinux-autorelabel|ufw|firewalld|nftables|iptables|fail2ban|clamav-daemon|clamav-freshclam|aide|wazuh-agent|osqueryd|falco|crowdstrike|falcon-sensor|sysmon|auditbeat|filebeat|elastic-agent|sshguard)\.(?:service|socket)$`)
)

type extEntryFields struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Size   int64  `json:"size"`
	Target string `json:"link_target"`
}

// privilegedCaps are file capabilities that give a program root's power
// over the system, its files or its users.
var privilegedCaps = map[string]bool{
	"cap_setuid": true, "cap_setgid": true, "cap_sys_admin": true, "cap_dac_override": true, "cap_dac_read_search": true,
	"cap_sys_ptrace": true, "cap_sys_module": true, "cap_chown": true, "cap_fowner": true, "cap_setfcap": true, "cap_sys_rawio": true,
	"cap_bpf": true,
}

func linuxEvent(e store.EventRow, execution, fileEvent bool, hit func(store.EventRow, string, string, string)) {
	linuxFS := e.Source == "ext" || e.Source == "xfs" || e.Source == "btrfs"
	if fileEvent && linuxFS && strings.Contains(e.MACB, "C") && bytes.Contains(e.Fields, []byte(`"capabilities"`)) {
		var f struct {
			Caps []string `json:"capabilities"`
			Eff  bool     `json:"capabilities_effective"`
		}
		if json.Unmarshal(e.Fields, &f) == nil {
			var strong []string
			for _, c := range f.Caps {
				if privilegedCaps[c] {
					strong = append(strong, c)
				}
			}
			if len(strong) > 0 {
				d := "file capabilities " + strings.Join(f.Caps, ",")
				if f.Eff {
					d += ", in effect as soon as it runs"
				}
				hit(e, AnomFileCapability, e.Path, d)
			}
		}
	}
	switch {
	case e.TSType == "login-record-out-of-order" || e.TSType == "login-records-zeroed":
		what := "a record earlier than one before it"
		if e.TSType == "login-records-zeroed" {
			what = "records overwritten with zeros"
		}
		hit(e, AnomLogCleared, "Login records ("+e.Source+") edited", what+" in a file that is only appended to")
	case execution && strings.HasPrefix(e.Path, "/"):
		switch {
		case reLinuxTempDir.MatchString(e.Path):
			hit(e, AnomRunTemp, e.Path, "")
		case reLinuxOddDir.MatchString(e.Path):
			hit(e, AnomRunStaging, e.Path, "")
		case reLinuxDownloads.MatchString(e.Path):
			hit(e, AnomRunDownloads, e.Path, "")
		}
	case execution && e.Source == "shell-history":
		if m := reShellTempRun.FindStringSubmatch(e.Message); m != nil {
			hit(e, AnomRunTemp, m[1], "run from a shell: "+e.Message)
		}
	case fileEvent && linuxFS && strings.Contains(e.MACB, "C"):
		// One event per inode: its changed time is when it was emptied or
		// made a link.
		if !bytes.Contains(e.Fields, []byte(`"link_target":"/dev/null"`)) && !bytes.Contains(e.Fields, []byte(`"size":0,`)) {
			return
		}
		var f extEntryFields
		if json.Unmarshal(e.Fields, &f) != nil {
			return
		}
		toNull := f.Type == "symbolic link" && f.Target == "/dev/null"
		history := reHistoryName.MatchString(f.Name)
		switch {
		case toNull && history:
			hit(e, AnomLogCleared, e.Path, "a shell history linked to /dev/null: nothing typed is kept")
		case toNull && strings.HasPrefix(e.Path, "/var/log/"):
			hit(e, AnomLogCleared, e.Path, "a log linked to /dev/null: nothing written to it is kept")
		case toNull && reGuardUnit.MatchString(f.Name) && strings.Contains(e.Path, "/systemd/"):
			hit(e, AnomProtection, e.Path, "masked (linked to /dev/null), so systemd will not start it")
		case history && f.Type == "file" && f.Size == 0:
			hit(e, AnomLogCleared, e.Path, "an empty shell history (emptied, or the account never kept one)")
		}
	}
}

// rootAccounts reports accounts other than root with user id 0, from the
// accounts read out of /etc/passwd.
func rootAccounts(s *store.Store, found map[string]*Anomaly, rep *AnomalyReport) error {
	facts, err := s.Facts("linux.account")
	if err != nil {
		return err
	}
	seen := map[int64]*store.Evidence{}
	for _, f := range facts {
		name, rest, ok := strings.Cut(f.Value, ": ")
		if !ok || name == "root" || !strings.HasPrefix(rest, "uid 0,") {
			continue
		}
		e, done := seen[f.EvidenceID]
		if !done {
			e, err = s.GetEvidence(f.EvidenceID)
			if err != nil || e.DuplicateOf != nil || e.Excluded {
				e = nil
			}
			seen[f.EvidenceID] = e
		}
		if e == nil {
			continue
		}
		k := AnomRootAccount + "\x00" + name + "\x00" + e.Name
		if _, dup := found[k]; dup {
			continue
		}
		if rep.Counts[AnomRootAccount] >= MaxPerKind {
			rep.Truncated[AnomRootAccount] = true
			return nil
		}
		rep.Counts[AnomRootAccount]++
		a := &Anomaly{Kind: AnomRootAccount, Subject: name, Detail: f.Value, EvidenceID: f.EvidenceID, Evidence: e.Name,
			sources: map[string]bool{"text of a file": true}}
		if g := reLineIn.FindStringSubmatch(f.Detail); g != nil {
			a.Lines = []int{atoi(g[1])}
		}
		found[k] = a
	}
	return nil
}

var reLineIn = regexp.MustCompile(`\bline (\d+)\b`)

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}
