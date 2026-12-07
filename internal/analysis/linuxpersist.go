package analysis

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/DanDreadless/atropos/internal/store"
)

// reLinuxTemp finds a path under a Linux temporary folder in a command.
var reLinuxTemp = regexp.MustCompile(`(?:^|[\s"'=;:|&(<>])((?:/tmp|/var/tmp|/dev/shm|/run/shm)/[^\s"';|&<>)]*)`)

// reMacTemp finds a program kept in a macOS temporary or shared folder.
var reMacTemp = regexp.MustCompile(`^(?:/private)?(?:/tmp|/var/tmp)/|^/Users/Shared/`)

var reFactLine = regexp.MustCompile(`^line (\d+)\b`)

// linuxPersistence turns the facts the Linux persistence reader records
// into findings: a cron job or systemd unit that runs something from a
// temporary folder, and any library listed for preloading; and the same for
// the launchd jobs the property list reader records on macOS (a program in
// a temporary folder or /Users/Shared, which every account can write).
func linuxPersistence(s *store.Store, found map[string]*Anomaly, rep *AnomalyReport) error {
	evidence := map[int64]*store.Evidence{}
	usable := func(id int64) *store.Evidence {
		if e, ok := evidence[id]; ok {
			return e
		}
		e, err := s.GetEvidence(id)
		if err != nil || e.DuplicateOf != nil || e.Excluded {
			e = nil
		}
		evidence[id] = e
		return e
	}
	for _, key := range []string{"linux.cron", "linux.systemd_setting", "linux.ld_preload", "macos.launchd_program"} {
		facts, err := s.Facts(key)
		if err != nil {
			return err
		}
		for _, f := range facts {
			e := usable(f.EvidenceID)
			if e == nil {
				continue
			}
			var subject, detail string
			switch key {
			case "linux.ld_preload":
				subject = f.Value
				detail = "listed for preloading: if this file is /etc/ld.so.preload, the library is loaded into every program started"
			case "macos.launchd_program":
				if !reMacTemp.MatchString(f.Value) {
					continue
				}
				subject = f.Value
				detail = "a launchd job runs it (" + f.Detail + "); the folder is one every account can write to"
			case "linux.systemd_setting":
				if !strings.Contains(f.Value, "] Exec") {
					continue
				}
				fallthrough
			default:
				m := reLinuxTemp.FindStringSubmatch(f.Value)
				if m == nil {
					continue
				}
				subject = m[1]
				what := "a cron job runs it"
				if key == "linux.systemd_setting" {
					what = "a systemd unit runs it"
				}
				detail = what + ": " + f.Value
			}
			k := AnomPersistence + "\x00" + subject + "\x00" + strconv.FormatInt(f.EvidenceID, 10)
			if a, dup := found[k]; dup {
				// The same entry again (a second run of the parser).
				if g := reFactLine.FindStringSubmatch(f.Detail); g != nil {
					if n, _ := strconv.Atoi(g[1]); n > 0 && !containsInt(a.Lines, n) {
						a.Lines = append(a.Lines, n)
					}
				}
				continue
			}
			if rep.Counts[AnomPersistence] >= MaxPerKind {
				rep.Truncated[AnomPersistence] = true
				return nil
			}
			rep.Counts[AnomPersistence]++
			a := &Anomaly{Kind: AnomPersistence, Subject: subject, Detail: detail, EvidenceID: f.EvidenceID, Evidence: e.Name,
				sources: map[string]bool{map[bool]string{true: "a property list", false: "text of a file"}[key == "macos.launchd_program"]: true}}
			if g := reFactLine.FindStringSubmatch(f.Detail); g != nil {
				if n, _ := strconv.Atoi(g[1]); n > 0 {
					a.Lines = []int{n}
				}
			}
			found[k] = a
		}
	}
	return nil
}

func containsInt(list []int, n int) bool {
	for _, x := range list {
		if x == n {
			return true
		}
	}
	return false
}
