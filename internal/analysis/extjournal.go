package analysis

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/DanDreadless/atropos/internal/store"
)

// Kinds from an ext volume's journal. Each committed transaction holds a
// copy of the inodes it changed; the reader compares each with the inode
// today and marks what no ordinary change explains.
const (
	KindExtJournalModifiedBack    = "ext-journal-modified-moved-back"
	KindExtJournalCreationChanged = "ext-journal-creation-changed"
)

func extJournalContradictions(s *store.Store, rep *Report, add func(Finding)) error {
	seen := map[string]bool{}
	return s.Stream(store.Query{Text: "source:ext-journal"}, func(e store.EventRow) error {
		rep.Compared["ext journal inode copies"]++
		if !bytes.Contains(e.Fields, []byte(`"journal_contradictions"`)) {
			return nil
		}
		var f struct {
			Odd          []string `json:"journal_contradictions"`
			Inode        int64    `json:"inode"`
			Volume       string   `json:"volume_uuid"`
			Transaction  int64    `json:"transaction"`
			CopyModified string   `json:"copy_modified"`
			CopyBorn     string   `json:"copy_born"`
			NowModified  string   `json:"now_modified"`
			NowBorn      string   `json:"now_born"`
		}
		if json.Unmarshal(e.Fields, &f) != nil {
			return nil
		}
		path := e.Path
		if path == "" {
			path = fmt.Sprintf("inode %d", f.Inode)
		}
		gap := func(a, b string) int64 {
			ta, ea := time.Parse("2006-01-02 15:04:05.999999999", a)
			tb, eb := time.Parse("2006-01-02 15:04:05.999999999", b)
			if ea != nil || eb != nil {
				return 0
			}
			return int64(ta.Sub(tb) / time.Second)
		}
		short := func(s string) string {
			if len(s) > 26 {
				return s[:26]
			}
			return s
		}
		commit := utc(e.TSUTC)
		details := map[string]any{"inode": f.Inode, "volume_uuid": f.Volume, "transaction": f.Transaction, "commit_time": commit}
		for _, kind := range []string{KindExtJournalModifiedBack, KindExtJournalCreationChanged} {
			mark := map[string]string{KindExtJournalModifiedBack: "modified-time-moved-back", KindExtJournalCreationChanged: "creation-time-changed"}[kind]
			if !slices.Contains(f.Odd, mark) {
				continue
			}
			key := fmt.Sprintf("%s\x00%d\x00%s\x00%d", kind, e.EvidenceID, f.Volume, f.Inode)
			if seen[key] || len(seen) >= 4*MaxPerKind {
				continue
			}
			seen[key] = true
			if kind == KindExtJournalModifiedBack {
				add(Finding{
					Kind: kind, Path: path, Host: e.Host,
					Summary: fmt.Sprintf("The ext journal's copy of %s, committed at %s, gives it a modified time of %s. Today its modified time is %s, earlier. Writing to a file moves its modified time forward to the present; only setting it moves it back.",
						path, commit, short(f.CopyModified), short(f.NowModified)),
					Caveat:   "Setting the time (touch -d), or replacing the file's contents with a copy that keeps an older time (cp -p, rsync -t, an archive unpacked over it), does this. A file whose times are set as it is unpacked is not listed: the copy must have held its modified time for over a minute after the file was created.",
					FileTime: short(f.NowModified), OtherTime: short(f.CopyModified), GapSeconds: gap(f.CopyModified, f.NowModified),
					EventIDs: []int64{e.ID}, EvidenceIDs: []int64{e.EvidenceID}, Details: details,
				})
				continue
			}
			add(Finding{
				Kind: kind, Path: path, Host: e.Host,
				Summary: fmt.Sprintf("The ext journal's copy of %s, committed at %s, gives it a creation time of %s. Today its creation time is %s, and it is still the same file (the inode's generation number is unchanged). No system call sets the creation time.",
					path, commit, short(f.CopyBorn), short(f.NowBorn)),
				Caveat:   "Editing the inode directly (debugfs, or a tool writing to the disk) does this. The journal does not record such an edit, which is why the old time survives in it.",
				FileTime: short(f.NowBorn), OtherTime: short(f.CopyBorn), GapSeconds: gap(f.CopyBorn, f.NowBorn),
				EventIDs: []int64{e.ID}, EvidenceIDs: []int64{e.EvidenceID}, Details: details,
			})
		}
		return nil
	})
}
