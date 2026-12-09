package analysis

import (
	"strconv"
	"strings"
	"time"
)

// How a creation time earlier than the change journal's record of the file
// being created came about, from the journal's own records of the file.
//
// On a test machine with four planted timestomps (9 December 2026) this
// check listed 791 files, nearly all from installers and extractors, which
// write a file and set its times in the same moment: the journal shows its
// times being set (BASIC_INFO_CHANGE) within seconds of the file being
// created or renamed into place. The planted ones were set 41 seconds to
// 18 minutes after. A file saved by deleting the old one and creating a
// new one of the same name in the same folder within NTFS's fifteen
// seconds takes the old one's creation time (tunnelling) with no time set
// at all.
const (
	journalAsWritten   = "change journal: creation times set as the file was written or moved in (not listed)"
	journalTunnelling  = "change journal: creation times from NTFS tunnelling (not listed)"
	journalNotCreation = "change journal: first record held is not the file's creation (not listed)"

	// asWrittenTime is how soon after a file is created or renamed into
	// place a time set on it counts as set as it was written: the same
	// measure the transaction log's parser uses.
	asWrittenTime = int64(10 * time.Second)
	// tunnelTime is how long NTFS remembers a removed name's creation time.
	tunnelTime = int64(15 * time.Second)
)

// journalCreationRecord says whether a record with FILE_CREATE is the one
// written as the file was created. NTFS writes a record as each new reason
// is added, so the first carries FILE_CREATE alone, or with the attributes
// and security set in the same call. One that already holds data written,
// a time set or the file closed was written later, and the records before
// it were purged from the journal: a log file open since before then is
// "created" at the moment it was closed (62 of 80 listed on a test
// machine, 9 December 2026).
func journalCreationRecord(reasons []string) bool {
	for _, r := range reasons {
		switch r {
		case "FILE_CREATE", "EA_CHANGE", "SECURITY_CHANGE", "OBJECT_ID_CHANGE", "NAMED_DATA_EXTEND":
		default:
			return false
		}
	}
	return true
}

// journalFile is what the journal records of one file (by entry-sequence).
type journalFile struct {
	arrivals []journalName // created, or renamed into a name
	set      []int64       // its times or attributes set (BASIC_INFO_CHANGE)
	tooMany  bool          // more of either than kept
}

type journalName struct {
	ts  int64
	key string // parent entry-sequence and the name as NTFS compares it
}

// journalHow holds the journal's records of files' arrivals, times set, and
// names removed from folders.
type journalHow struct {
	files   map[string]*journalFile
	removed map[string][]journalRemoval // by journalName.key
}

type journalRemoval struct {
	ts  int64
	ref string
}

func newJournalHow() *journalHow {
	return &journalHow{files: map[string]*journalFile{}, removed: map[string][]journalRemoval{}}
}

func journalKey(name string, parent, parentSeq uint64) string {
	return strconv.FormatUint(parent, 10) + "-" + strconv.FormatUint(parentSeq, 10) + "|" + strings.ToLower(name)
}

// see takes one journal record.
func (j *journalHow) see(ref string, ts int64, reasons []string, name string, parent, parentSeq uint64) {
	var arrive, set, gone bool
	for _, r := range reasons {
		switch r {
		case "FILE_CREATE", "RENAME_NEW_NAME":
			arrive = true
		case "BASIC_INFO_CHANGE":
			set = true
		case "FILE_DELETE", "RENAME_OLD_NAME":
			gone = true
		}
	}
	if !arrive && !set && !gone {
		return
	}
	key := journalKey(name, parent, parentSeq)
	if gone {
		rs := j.removed[key]
		if len(rs) < 8 && (len(rs) == 0 || rs[len(rs)-1].ts != ts || rs[len(rs)-1].ref != ref) && (rs != nil || len(j.removed) < 1<<20) {
			j.removed[key] = append(rs, journalRemoval{ts, ref})
		}
	}
	if !arrive && !set {
		return
	}
	f := j.files[ref]
	if f == nil {
		if len(j.files) >= 1<<21 {
			return // bounded
		}
		f = &journalFile{}
		j.files[ref] = f
	}
	if arrive {
		if n := len(f.arrivals); n == 0 || f.arrivals[n-1].ts != ts || f.arrivals[n-1].key != key {
			if n >= 16 {
				f.tooMany = true
			} else {
				f.arrivals = append(f.arrivals, journalName{ts, key})
			}
		}
	}
	if set {
		if n := len(f.set); n == 0 || f.set[n-1] != ts {
			if n >= 32 {
				f.tooMany = true
			} else {
				f.set = append(f.set, ts)
			}
		}
	}
}

// how says how the file's creation time came to be earlier than the
// journal saw it created: "" when a time was set on it after it was in
// place (or the journal does not say), so it is listed; journalTunnelling;
// or journalAsWritten.
func (j *journalHow) how(ref string) string {
	f := j.files[ref]
	if f == nil || f.tooMany {
		return ""
	}
	for _, s := range f.set {
		near := false
		for _, a := range f.arrivals {
			if d := s - a.ts; d >= -int64(time.Second) && d <= asWrittenTime {
				near = true
				break
			}
		}
		if !near {
			return "" // set later, on a file in place
		}
	}
	for _, a := range f.arrivals {
		for _, r := range j.removed[a.key] {
			if r.ref != ref && a.ts >= r.ts && a.ts-r.ts <= tunnelTime {
				return journalTunnelling
			}
		}
	}
	if len(f.set) > 0 {
		return journalAsWritten
	}
	return ""
}
