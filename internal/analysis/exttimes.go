package analysis

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/DanDreadless/atropos/internal/store"
)

// Kinds from an ext or XFS volume's own inode times. Every change to a file sets
// its changed time (ctime) to the present, and its creation time (crtime)
// is set with the changed time when the inode is given out, so neither the
// modified nor the creation time can be later than the changed time unless
// something set it directly. The ext and XFS readers mark the inodes; these
// turn the marks into findings. The kinds keep the names they were given
// for ext.
const (
	KindExtModifiedAfterChanged = "ext-modified-after-changed"
	KindExtCreatedAfterChanged  = "ext-created-after-changed"
)

// extInode gathers one marked inode's events.
type extInode struct {
	path, host     string
	evidence       int64
	odd            []string
	m, c, b        int64
	mEvent, cEvent int64
	bEvent         int64
	inode          int64
	volume         string
	fs             string // "ext", "XFS", "Btrfs", "HFS+" or "APFS"
}

func extContradictions(s *store.Store, rep *Report, add func(Finding)) error {
	inodes := map[string]*extInode{}
	var order []string
	visit := func(e store.EventRow) error {
		if e.MACB == "" {
			return nil // a deletion time
		}
		rep.Compared["ext inode times"]++
		if !bytes.Contains(e.Fields, []byte(`"time_contradictions"`)) {
			return nil
		}
		var f struct {
			Odd    []string `json:"time_contradictions"`
			Inode  int64    `json:"inode"`
			Volume string   `json:"volume_uuid"`
			Subvol int64    `json:"subvolume"` // Btrfs: inode numbers repeat between subvolumes
			// HFS+ names its catalog id and volume id instead.
			Catalog int64  `json:"catalog_id"`
			VolID   string `json:"volume_id"`
			// APFS: a snapshot's copy of an inode is checked on its own.
			Snapshot string `json:"snapshot"`
		}
		if json.Unmarshal(e.Fields, &f) != nil || len(f.Odd) == 0 {
			return nil
		}
		if e.Source == "hfs" {
			f.Inode, f.Volume = f.Catalog, f.VolID
		}
		// One inode, however many names it has.
		key := fmt.Sprintf("%d\x00%s\x00%d\x00%d\x00%s", e.EvidenceID, f.Volume, f.Subvol, f.Inode, f.Snapshot)
		in := inodes[key]
		if in == nil {
			if len(inodes) >= 4*MaxPerKind {
				return nil
			}
			in = &extInode{path: e.Path, host: e.Host, evidence: e.EvidenceID, odd: f.Odd, inode: f.Inode, volume: f.Volume, fs: "ext"}
			switch e.Source {
			case "xfs":
				in.fs = "XFS"
			case "btrfs":
				in.fs = "Btrfs"
			case "hfs":
				in.fs = "HFS+"
			case "apfs":
				in.fs = "APFS"
			}
			inodes[key] = in
			order = append(order, key)
		}
		if strings.Contains(e.MACB, "M") {
			in.m, in.mEvent = e.TSUTC, e.ID
		}
		if strings.Contains(e.MACB, "C") {
			in.c, in.cEvent = e.TSUTC, e.ID
		}
		if strings.Contains(e.MACB, "B") {
			in.b, in.bEvent = e.TSUTC, e.ID
		}
		return nil
	}
	for _, src := range []string{"ext", "xfs", "btrfs", "hfs", "apfs"} {
		if err := s.Stream(store.Query{Text: "source:" + src}, visit); err != nil {
			return err
		}
	}
	for _, key := range order {
		in := inodes[key]
		if in.cEvent == 0 {
			continue
		}
		details := map[string]any{"inode": in.inode, "volume_uuid": in.volume}
		if slices.Contains(in.odd, "modified-after-changed") && in.mEvent != 0 {
			add(Finding{
				Kind: KindExtModifiedAfterChanged, Path: in.path, Host: in.host,
				Summary: fmt.Sprintf("The %s volume gives %s a modified time of %s, later than its changed time of %s. Writing to a file or setting its modified time sets the changed time to the present, so the modified time was set to a time that had not yet come.",
					in.fs, in.path, utc(in.m), utc(in.c)),
				Caveat:   "Setting a file's time into the future (touch -d, or a copy or archive that keeps the times of files from a computer whose clock was ahead) does this, as does moving this computer's clock back afterwards. A clock change shows in the login records and the journal.",
				FileTime: utc(in.m), OtherTime: utc(in.c), GapSeconds: (in.m - in.c) / int64(time.Second),
				EventIDs: []int64{in.mEvent, in.cEvent}, EvidenceIDs: []int64{in.evidence}, Details: details,
			})
		}
		if slices.Contains(in.odd, "created-after-changed") && in.bEvent != 0 && (in.fs == "HFS+" || in.fs == "APFS") {
			// macOS can set a creation time (setattrlist), which sets the
			// changed time to the present: a later creation time was set
			// into the future.
			add(Finding{
				Kind: KindExtCreatedAfterChanged, Path: in.path, Host: in.host,
				Summary: fmt.Sprintf("The %s volume gives %s a creation time of %s, later than its changed time of %s. Setting a file's creation time (setattrlist, as SetFile -d and some copy tools do) sets its changed time to the present, so the creation time was set to a time that had not yet come.",
					in.fs, in.path, utc(in.b), utc(in.c)),
				Caveat:   "A copy or archive that keeps the times of files from a computer whose clock was ahead does this, as does moving this computer's clock back afterwards, or editing the catalog directly.",
				FileTime: utc(in.b), OtherTime: utc(in.c), GapSeconds: (in.b - in.c) / int64(time.Second),
				EventIDs: []int64{in.bEvent, in.cEvent}, EvidenceIDs: []int64{in.evidence}, Details: details,
			})
		} else if slices.Contains(in.odd, "created-after-changed") && in.bEvent != 0 {
			add(Finding{
				Kind: KindExtCreatedAfterChanged, Path: in.path, Host: in.host,
				Summary: fmt.Sprintf("The %s volume gives %s a creation time of %s, later than its changed time of %s. The creation time is set together with the changed time when the file is made, and the changed time only moves forward after that; no system call sets the creation time.",
					in.fs, in.path, utc(in.b), utc(in.c)),
				Caveat:   "Editing the inode directly (debugfs, xfs_db or btrfs-corrupt-block, or a tool writing to the disk) does this, and so does moving the clock back. It is rare otherwise.",
				FileTime: utc(in.b), OtherTime: utc(in.c), GapSeconds: (in.b - in.c) / int64(time.Second),
				EventIDs: []int64{in.bEvent, in.cEvent}, EvidenceIDs: []int64{in.evidence}, Details: details,
			})
		}
	}
	return nil
}
