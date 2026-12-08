package analysis

import (
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/DanDreadless/atropos/internal/store"
)

// KindTimeBeforeShortcut: a shortcut (or a jump list's copy of one) recorded
// its target's modified or creation time, with the target's file-table entry
// and sequence, and the file table now gives the same file an earlier one.
// Both are the file's own times, copied exactly; a time moving backwards
// was set.
const KindTimeBeforeShortcut = "time-earlier-than-shortcut"

type shortcutTime struct {
	other
	field string // "modified" or "created"
}

// shortcutTargets reads the target times shortcuts recorded, by the
// target's "entry-sequence". The path is kept so a match needs both: entry
// 100-1 on a USB stick is not entry 100-1 on the system volume.
func shortcutTargets(s *store.Store, rep *Report) (map[string][]shortcutTime, error) {
	out := map[string][]shortcutTime{}
	for _, src := range []string{"lnk", "jump-list"} {
		err := s.Stream(store.Query{Text: "source:" + src}, func(e store.EventRow) error {
			field := map[string]string{"link-target-modified": "modified", "link-target-created": "created"}[e.TSType]
			if field == "" {
				return nil
			}
			var f struct {
				Entry    uint64 `json:"target_mft_entry"`
				Sequence uint64 `json:"target_mft_sequence"`
			}
			if json.Unmarshal(e.Fields, &f) != nil || f.Entry == 0 || f.Sequence == 0 || normPath(e.Path) == "" {
				return nil
			}
			rep.Compared["shortcut target times"]++
			k := strconv.FormatUint(f.Entry, 10) + "-" + strconv.FormatUint(f.Sequence, 10)
			if len(out) >= 1<<20 && out[k] == nil {
				return nil // bounded
			}
			out[k] = append(out[k], shortcutTime{other{ts: e.TSUTC, event: e.ID, evidence: e.EvidenceID, host: e.Host, path: e.Path}, field})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// shortcutContradictions compares one file with what shortcuts recorded.
func shortcutContradictions(ref string, f *mftFile, recorded []shortcutTime, add func(Finding)) {
	for _, field := range []string{"modified", "created"} {
		now, nowEvent := f.siM, f.siMEvent
		if field == "created" {
			now, nowEvent = f.siB, f.siBEvent
		}
		if now == 0 {
			continue
		}
		var worst *shortcutTime
		for i := range recorded {
			o := &recorded[i]
			if o.field != field || hostsDiffer(o.host, f.host) || normPath(o.path) != normPath(f.path) || o.ts-now <= shimTolerance {
				continue
			}
			if worst == nil || o.ts > worst.ts {
				worst = o
			}
		}
		if worst == nil {
			continue
		}
		caveat := "A shortcut copies its target's times exactly when it is made or updated, and the file table entry and sequence say it is the same file. A modified time moves back when a program sets it, or when the file's contents are replaced by a copy keeping an older time (a restore, some copy and sync tools)."
		if field == "created" {
			caveat = "A shortcut copies its target's times exactly when it is made or updated, and the file table entry and sequence say it is the same file. Nothing in ordinary use moves a file's creation time back: a program set it."
		}
		add(Finding{
			Kind: KindTimeBeforeShortcut, Path: f.path, Host: f.host,
			Summary: fmt.Sprintf("A shortcut recorded %s's %s time as %s. The file table now gives the same file (entry %s) a %s time of %s, which is earlier.",
				f.path, field, utc(worst.ts), ref, field, utc(now)),
			Caveat:   caveat,
			FileTime: utc(now), OtherTime: utc(worst.ts), GapSeconds: (worst.ts - now) / 1e9,
			AlsoFlagged: f.flagged, EventIDs: []int64{nowEvent, worst.event}, EvidenceIDs: []int64{f.evidence, worst.evidence},
			Details: map[string]any{"mft_entry": ref, "time": field, "shortcut_path": worst.path},
		})
	}
}
