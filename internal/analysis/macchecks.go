package analysis

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	"github.com/DanDreadless/atropos/internal/store"
)

// reMacDownloads finds a program in a user's Downloads folder on macOS.
var reMacDownloads = regexp.MustCompile(`^/Users/[^/]+/Downloads/`)

// macEvent looks at macOS events: a program kept in a temporary, shared or
// Downloads folder that TCC allowed a privacy permission (TCC names such a
// program by its path; an installed app is named by its bundle id).
func macEvent(e store.EventRow, hit func(store.EventRow, string, string, string)) {
	if (e.Source == "hfs" || e.Source == "apfs") && e.TSType == "download recorded on file" {
		macQuarantineGone(e, hit)
		return
	}
	if e.Source != "tcc" || e.TSType != "privacy-permission-set" || e.Path == "" {
		return
	}
	if !reMacTemp.MatchString(e.Path) && !reMacDownloads.MatchString(e.Path) {
		return
	}
	var f struct {
		Decision string `json:"decision"`
		Name     string `json:"service_name"`
		Service  string `json:"service"`
	}
	if json.Unmarshal(e.Fields, &f) != nil || f.Decision != "allowed" {
		return
	}
	hit(e, AnomPrivacyGrant, e.Path, "allowed "+f.Name+" ("+f.Service+")")
}

// reMacProgram names what Gatekeeper checks when it is opened: apps,
// installer packages, disk images, scripts the Finder runs.
var reMacProgram = regexp.MustCompile(`(?i)\.(app|pkg|mpkg|dmg|command|tool|terminal|scpt|jar)$`)

// macQuarantineGone finds a downloaded program, by its recorded address,
// whose quarantine mark is gone.
func macQuarantineGone(e store.EventRow, hit func(store.EventRow, string, string, string)) {
	var f struct {
		Type       string `json:"type"`
		Mode       string `json:"mode"`
		Quarantine string `json:"quarantine_flags"`
		Origin     string `json:"origin_url"`
		Deleted    bool   `json:"deleted"`
		Snapshot   string `json:"snapshot"` // APFS: the file as a snapshot holds it, not as it is now
	}
	if json.Unmarshal(e.Fields, &f) != nil || f.Quarantine != "" || f.Origin == "" || f.Deleted || f.Snapshot != "" {
		return
	}
	mode, _ := strconv.ParseUint(f.Mode, 8, 32)
	program := f.Type == "file" && mode&0o111 != 0 || reMacProgram.MatchString(strings.TrimSuffix(e.Path, "/"))
	if !program {
		return
	}
	hit(e, AnomQuarantineGone, e.Path, "downloaded from "+f.Origin+", no quarantine mark")
}
