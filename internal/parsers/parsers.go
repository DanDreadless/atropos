// Package parsers turns identified artefacts into normalised timeline events.
package parsers

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/DanDreadless/atropos/internal/detect"
	"github.com/DanDreadless/atropos/internal/timeutil"
)

// Event is what a parser emits. The pipeline adds provenance and stores it.
type Event struct {
	Stamp timeutil.Stamp
	Type  string // what the timestamp means
	// MACB says which file-system style time this is: Modified, Accessed,
	// Changed (metadata) or Born, in the layout mactime and log2timeline use
	// ("M...", ".A..", "MACB"). Empty means the timestamp is none of those.
	MACB string
	// Category is what the event is evidence of (see the Cat* constants).
	Category string
	Source   string // artefact family
	Host     string
	User     string
	Path     string
	Message  string
	Fields   map[string]any
	Ref      string // location within the source file
}

// Context is everything a parser is given. File is a read-only handle to the
// vault copy of the evidence.
type Context struct {
	File *os.File
	Size int64
	Name string // submitted name, for display only
	// Origin is where the item was taken from (a path on the examiner's
	// machine, inside an image, or as dropped). Never used to identify the
	// file; a parser may read the profile's owner from it (ProfileUser).
	Origin string
	Kind   string
	Host   string                // host established for this batch, if any
	Local  timeutil.LocalContext // how to interpret zoneless local times

	// Segments are other files in the case that may be further segments of
	// the same split image. Set only for an image kind that is split across
	// files (E01): such an image is one piece of evidence in several files.
	Segments []string
	// WorkDir is the case's directory for temporary working copies (a
	// database with its write-ahead log applied). Never evidence.
	WorkDir string

	// ReceivedYear anchors formats that omit the year entirely.
	ReceivedYear  int
	ReceivedMonth int

	Emit func(Event) error
	Fact func(key, value, detail string)
	// Warn records a degradation (the run is marked partial); Note records
	// information the examiner should see that does not reduce completeness.
	Warn func(format string, args ...any)
	Note func(format string, args ...any)
	Text func(method string, truncated bool, body string)
	// Progress, which may be nil, says how far a long piece of work has got
	// ("verifying: 42%"). It is shown while the parser runs and never
	// stored. A parser that reports progress is stopped by the time limit
	// only when that long passes without a report.
	Progress func(what string)
}

// Progress reports how far a parser has got, if anyone is listening.
func (c *Context) ReportProgress(format string, args ...any) {
	if c.Progress != nil {
		c.Progress(fmt.Sprintf(format, args...))
	}
}

type Parser interface {
	Name() string
	Version() string
	Parse(ctx *Context) error
}

// Categories: what an event is evidence of. They follow the "Evidence of..."
// grouping used in SANS Windows forensics material, so an examiner can ask
// "show me program execution" across every artefact at once.
const (
	CatExecution   = "execution"    // a program ran
	CatFileOpening = "file-opening" // a file or folder was opened
	CatFileSystem  = "file-system"  // a file or directory time from the volume
	CatBrowser     = "browser"      // web browsing and downloads
	// CatBrowserAuto is a page the browser loaded by itself: a hop in a
	// redirect chain, a frame inside a page, a start page.
	CatBrowserAuto = "browser-automatic"
	CatAccount     = "account"     // logons, logoffs and account changes
	CatNetwork     = "network"     // connections, shares, name lookups
	CatPersistence = "persistence" // services and scheduled tasks
	CatDevice      = "device"      // external devices
	CatRegistry    = "registry"    // a registry key was written
	CatSecurity    = "security"    // detections, and tampering with logs or protection
	CatDeletion    = "deletion"    // a file was deleted
	CatLog         = "log"         // any other logged entry
)

// For returns the dedicated parser for a detected kind, or nil.
func For(kind string) Parser {
	switch kind {
	case detect.EVTX:
		return evtxParser{}
	case detect.Registry:
		return registryParser{}
	case detect.RegistryLog:
		return regLogParser{}
	case detect.MFT, detect.NTFSVolume:
		return ntfsParser{}
	case detect.Prefetch:
		return prefetchParser{}
	case detect.LNK:
		return lnkParser{}
	case detect.SQLite:
		return sqliteParser{}
	case detect.SQLiteWAL:
		return walParser{}
	case detect.Text, detect.TextUTF16:
		return textParser{}
	case detect.NTFSIndex:
		return i30Parser{}
	case detect.NTFSLog:
		return logFileParser{}
	case detect.RecycleI:
		return recycleParser{}
	case detect.WMIRepo:
		return wmiParser{}
	case detect.EWF:
		return ewfParser{}
	case detect.DMG:
		return dmgParser{}
	case detect.SparseBundle:
		return sparseBundleParser{}
	case detect.FATVolume, detect.ExtVolume, detect.XFSVolume, detect.BtrfsVolume, detect.HFSVolume, detect.APFSContainer, detect.MBRDisk, detect.VHD, detect.VHDX, detect.VMDK, detect.VMDKDescriptor:
		return diskImageParser{}
	case detect.SNSS:
		return snssParser{}
	case detect.Thumbcache:
		return thumbcacheParser{}
	case detect.ODL:
		return odlParser{}
	case detect.ODLKeystore:
		return keystoreParser{}
	case detect.MozLz4:
		return mozLz4Parser{}
	case detect.DefenderDH:
		return defenderParser{}
	case detect.WinNotepad:
		return winNotepadParser{}
	case detect.USN:
		return usnParser{}
	case detect.OLE, detect.JumpList:
		return jumpListParser{}
	case detect.ESE:
		return srumParser{}
	case detect.LinuxLogins:
		return utmpParser{}
	case detect.LinuxLastlog:
		return lastlogParser{}
	case detect.Journal:
		return journalParser{}
	case detect.LinuxAudit:
		return auditParser{}
	case detect.FSEvents:
		return fseventsParser{}
	case detect.PList:
		return plistParser{}
	}
	return nil
}

// Generic is the fallback applied to anything without a dedicated parser, and
// to anything whose dedicated parser produced nothing.
func Generic() Parser { return genericParser{} }

// Priority orders a batch so artefacts that establish context (the registry,
// which names the host and its time zone) are parsed before those that use it.
func Priority(kind string) int {
	if kind == detect.Registry {
		return 0
	}
	return 1
}

// clean makes a string safe to store and index.
func clean(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	return strings.ReplaceAll(s, "\x00", "")
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// FieldsJSON renders event fields deterministically (map keys are sorted).
func FieldsJSON(m map[string]any) string {
	if len(m) == 0 {
		return "{}"
	}
	b, err := json.Marshal(m)
	if err != nil {
		return fmt.Sprintf(`{"_error":%q}`, err.Error())
	}
	return clean(string(b))
}

// Clean is exported for the pipeline.
func Clean(s string) string { return clean(s) }

// profileOwner matches a Windows profile folder in a path: Users\NAME\ or
// Documents and Settings\NAME\.
var profileOwner = regexp.MustCompile(`(?i)(?:^|[/\\!:])(?:users|documents and settings)[/\\]([^/\\]+)[/\\]`)

// ProfileUser is the Windows account whose profile folder the item was taken
// from, when its origin says so, as in C:\Users\dan\AppData\...\History or
// an image's Users/dan/...; "" when it does not. It is an inference from a
// folder name, and the events that carry it say so. The profile folder
// nearest the file is the one it belongs to: a copy kept under an
// examiner's own profile (C:\Users\examiner\cases\Users\alice\...) is
// alice's, not the examiner's.
func ProfileUser(origin string) string {
	all := profileOwner.FindAllStringSubmatch(origin, -1)
	if all == nil {
		return ""
	}
	m := all[len(all)-1]
	switch strings.ToLower(m[1]) {
	case "public", "default", "default user", "all users":
		return ""
	}
	return m[1]
}

// SameHost says whether two names are one computer: equal ignoring case, or
// the same before the first dot (WS-042 and ws-042.corp.example).
func SameHost(a, b string) bool {
	short := func(s string) string { s, _, _ = strings.Cut(strings.TrimSpace(s), "."); return s }
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	return strings.EqualFold(a, b) || (a != "" && strings.EqualFold(short(a), short(b)))
}
