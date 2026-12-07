package analysis

import (
	"encoding/json"
	"regexp"

	"github.com/DanDreadless/atropos/internal/store"
)

// reMacDownloads finds a program in a user's Downloads folder on macOS.
var reMacDownloads = regexp.MustCompile(`^/Users/[^/]+/Downloads/`)

// macEvent looks at macOS events: a program kept in a temporary, shared or
// Downloads folder that TCC allowed a privacy permission (TCC names such a
// program by its path; an installed app is named by its bundle id).
func macEvent(e store.EventRow, hit func(store.EventRow, string, string, string)) {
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
