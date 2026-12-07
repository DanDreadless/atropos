package imagefs

import (
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

// HFSStats counts what WalkHFSStats found besides the names in use.
type HFSStats struct {
	Deleted     int // deleted names recovered, by where first found
	FromUnused  int
	FromSlack   int
	FromJournal int
	// Earlier counts old copies of records of files that still exist, under
	// another name or in another folder (renamed or moved).
	Earlier      int
	UnusedNodes  int // catalog nodes not in use that were read
	JournalLists int // block lists found in the journal's buffer
	HardLinks    int // files shared by hard links, under each of their names
	Journaled    bool
	ReplayNote   string
}

type hfsFolder struct {
	parent uint32
	name   string
}

// WalkHFS calls fn for every file and folder in an HFS+ volume that starts
// at the beginning of r, then for the deleted ones whose catalog records
// survive.
func WalkHFS(r io.ReaderAt, size int64, fn func(ExtEntry) error) error {
	_, err := WalkHFSStats(r, size, fn)
	return err
}

func WalkHFSStats(r io.ReaderAt, size int64, fn func(ExtEntry) error) (HFSStats, error) {
	f, err := openHFS(r, 0, size)
	if err != nil {
		return HFSStats{}, err
	}
	st := HFSStats{Journaled: f.attrs&hfsJournaledBit != 0, ReplayNote: f.replayNote}
	folders := map[uint32]hfsFolder{}
	live := map[uint32]hfsFolder{}
	inodes := map[uint32]hfsRec{} // iNode<n> in the hidden folder, by n
	linked := map[uint32]bool{}
	var cands []hfsCand
	var firstErr error
	// First pass: the folders, for paths, and the files hard links share.
	err = f.catalog.leaves(func(n uint32, nd *hfsNode) error {
		for _, rec := range nd.recs {
			k, d, ok := f.catalog.split(rec, false)
			if !ok {
				continue
			}
			c, ok := parseCat(k, d)
			if !ok {
				continue
			}
			live[c.id] = hfsFolder{c.parent, c.name}
			switch {
			case c.typ == hfsCatFolder:
				folders[c.id] = hfsFolder{c.parent, c.name}
			case c.parent == f.privDir && f.privDir != 0 && strings.HasPrefix(c.raw, "iNode"):
				if v, err := strconv.ParseUint(c.raw[5:], 10, 32); err == nil {
					inodes[uint32(v)] = c
				}
			case c.isLink():
				linked[c.special] = true
			}
		}
		for _, c := range f.carve(nd) {
			cands = append(cands, hfsCand{c, fmt.Sprintf("the free space of catalog node %d", n), &st.FromSlack})
		}
		return nil
	})
	if err != nil {
		firstErr = err
	}
	paths := map[uint32]string{hfsRootID: "/"}
	var pathOf func(id uint32, depth int) (string, bool)
	pathOf = func(id uint32, depth int) (string, bool) {
		if p, ok := paths[id]; ok {
			return p, true
		}
		d, ok := folders[id]
		if !ok || depth > 512 {
			return "", false
		}
		pp, ok := pathOf(d.parent, depth+1)
		if !ok {
			return "", false
		}
		p := join(pp, d.name)
		paths[id] = p
		return p, true
	}
	under := func(parent uint32, name string) string {
		if p, ok := pathOf(parent, 0); ok {
			return join(p, name)
		}
		return fmt.Sprintf("/<folder id %d>/%s", parent, name)
	}
	// Second pass: every file and folder.
	err = f.catalog.leaves(func(n uint32, nd *hfsNode) error {
		for _, rec := range nd.recs {
			k, d, ok := f.catalog.split(rec, false)
			if !ok {
				continue
			}
			c, ok := parseCat(k, d)
			if !ok || c.parent == 1 {
				continue // the root folder
			}
			if c.parent == f.privDir && f.privDir != 0 && strings.HasPrefix(c.raw, "iNode") {
				if v, err := strconv.ParseUint(c.raw[5:], 10, 32); err == nil && linked[uint32(v)] {
					continue // shown under each of its names
				}
			}
			e := f.entry(c, under(c.parent, c.name))
			if c.isLink() {
				if t, ok := inodes[c.special]; ok {
					f.fillEntry(&e, t)
					e.Inode = uint64(t.id)
					st.HardLinks++
				}
			}
			if c.isDirLink() {
				e.Type, e.IsDir = "folder hard link", false
				if p, ok := pathOf(f.privDirDir, 0); ok {
					e.Target = join(p, "dir_"+strconv.FormatUint(uint64(c.special), 10))
				}
			}
			if c.parent == f.privDir && f.privDir != 0 && strings.HasPrefix(c.raw, "temp") {
				e.Orphan = "deleted while open (kept in the volume's hidden folder until closed)"
			}
			if err := fn(e); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return st, err
	}
	// Deleted names: catalog nodes no longer in use, then the journal.
	if m, err := f.catalog.inUse(); err == nil {
		for n := uint32(1); n < f.catalog.totalNodes; n++ {
			if int(n/8) < len(m) && m[n/8]&(0x80>>(n%8)) != 0 {
				continue
			}
			b, err := f.catalog.node(n)
			if err != nil {
				break
			}
			recs := f.staleLeaf(b)
			if recs == nil {
				continue
			}
			st.UnusedNodes++
			for _, c := range recs {
				cands = append(cands, hfsCand{c, fmt.Sprintf("catalog node %d, which is no longer in use", n), &st.FromUnused})
			}
		}
	} else if firstErr == nil {
		firstErr = fmt.Errorf("catalog node map: %v", err)
	}
	if j := f.journal; j != nil {
		ns := f.catalog.nodeSize
		j.lists(func(at int64, bl hfsBlockList) {
			st.JournalLists++
			for _, b := range bl.blocks {
				pos := int64(0)
				for _, s := range f.catalog.data.segs {
					if b.vol >= s.at && b.vol < s.at+s.n {
						logical := pos + b.vol - s.at
						for k := int64(0); k+ns <= b.size; k += ns {
							if (logical+k)%ns != 0 {
								break
							}
							data, err := j.read(b.at+k, ns)
							if err != nil {
								break
							}
							for _, c := range f.staleLeaf(data) {
								cands = append(cands, hfsCand{c, fmt.Sprintf("a copy of catalog node %d in the journal (block list at byte %d)", (logical+k)/ns, at), &st.FromJournal})
							}
						}
					}
					pos += s.n
				}
			}
		})
	}
	// Each deleted file once: the copy with the latest attribute change.
	best := map[uint32]hfsCand{}
	for _, c := range cands {
		if l, ok := live[c.r.id]; ok {
			if l.parent != c.r.parent || l.name != c.r.name {
				st.Earlier++
			}
			continue
		}
		if o, ok := best[c.r.id]; !ok || c.r.attrMod > o.r.attrMod || c.r.attrMod == o.r.attrMod && c.r.mod > o.r.mod {
			best[c.r.id] = c
		}
	}
	ids := make([]uint32, 0, len(best))
	for id, c := range best {
		ids = append(ids, id)
		if c.r.typ == hfsCatFolder {
			if _, ok := folders[id]; !ok {
				folders[id] = hfsFolder{c.r.parent, c.r.name}
			}
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		c := best[id]
		e := f.entry(c.r, under(c.r.parent, c.r.name))
		e.Xattrs, e.XattrErr = nil, nil
		e.Deleted, e.FoundIn = true, c.from
		if e.Size == 0 && c.r.typ == hfsCatFile {
			e.Size = c.r.data.size
		}
		*c.count++
		st.Deleted++
		if err := fn(e); err != nil {
			return st, err
		}
	}
	return st, firstErr
}

type hfsCand struct {
	r     hfsRec
	from  string
	count *int
}

// entry builds the ExtEntry for a catalog record.
func (f *hfsFS) entry(c hfsRec, path string) ExtEntry {
	e := ExtEntry{Path: path, Inode: uint64(c.id), Dir: uint64(c.parent)}
	f.fillEntry(&e, c)
	return e
}

func (f *hfsFS) fillEntry(e *ExtEntry, c hfsRec) {
	e.Type, e.IsDir = c.entryType(), c.typ == hfsCatFolder
	e.Mode, e.UID, e.GID = c.mode, c.owner, c.group
	e.Links = 1
	if c.parent == f.privDir && f.privDir != 0 && strings.HasPrefix(c.raw, "iNode") {
		e.Links = uint16(min(c.special, 0xFFFF))
	}
	e.Modified, e.Accessed, e.Changed, e.Born = hfsDate(c.mod), hfsDate(c.access), hfsDate(c.attrMod), hfsDate(c.create)
	e.Backup = hfsDate(c.backup)
	if c.added != 0 {
		e.Added = ExtTime{T: time.Unix(int64(c.added), 0).UTC(), Valid: true}
	}
	e.Flags = uint32(c.adminFlags)<<16 | uint32(c.ownerFlags)
	if c.typ == hfsCatFile {
		e.FinderType, e.Creator = c.fileType, c.creator
		e.Size = c.data.size
		e.Target = f.target(c)
	}
	e.Xattrs, e.XattrErr = f.xattrs(c)
	if c.ownerFlags&hfsUFCompressed != 0 {
		if h, ok := decmpfsFrom(e.Xattrs); ok {
			e.Size, e.Compression = h.size, decmpfsMethod(h.method)
		}
	}
}

// staleLeaf reads the records of a catalog leaf node that is not in the
// tree: an unused node, or an earlier copy in the journal.
func (f *hfsFS) staleLeaf(b []byte) []hfsRec {
	if int64(len(b)) != f.catalog.nodeSize || int8(b[8]) != -1 || b[9] != 1 {
		return nil
	}
	nd, err := f.catalog.parseNode(b)
	if err != nil {
		return nil
	}
	var out []hfsRec
	for _, rec := range nd.recs {
		k, d, ok := f.catalog.split(rec, false)
		if !ok {
			continue
		}
		if c, ok := parseCat(k, d); ok && f.plausible(c) {
			out = append(out, c)
		}
	}
	return append(out, f.carve(nd)...)
}

// plausible checks a record found outside the tree.
func (f *hfsFS) plausible(c hfsRec) bool {
	limit := f.nextID
	if limit < hfsFirstUserID {
		limit = ^uint32(0)
	}
	return c.id >= hfsFirstUserID && c.id < limit && c.parent >= 1 && c.parent < limit && c.name != "" && c.create != 0
}

// carve looks for whole records left in a node's free space: a record
// removed from a node has the ones after it moved down over it, which can
// leave the last record's bytes beyond the new end.
func (f *hfsFS) carve(nd *hfsNode) []hfsRec {
	if nd.limit-nd.free < 2+6+88 {
		return nil
	}
	return f.carveBytes(nd.b[nd.free:nd.limit])
}

// carveBytes looks for catalog records in a run of free bytes.
func (f *hfsFS) carveBytes(b []byte) []hfsRec {
	var out []hfsRec
	be := binary.BigEndian
	for p := 0; p+2+6 <= len(b); {
		kl := int(be.Uint16(b[p:]))
		if kl < 6 || kl > 516 || kl&1 == 1 || p+2+kl+2 > len(b) || int(be.Uint16(b[p+6:]))*2+6 != kl {
			p += 2
			continue
		}
		k := b[p : p+2+kl]
		d := b[p+2+kl:]
		need := 0
		switch be.Uint16(d) {
		case hfsCatFolder:
			need = 88
		case hfsCatFile:
			need = 248
		}
		if need == 0 || len(d) < need {
			p += 2
			continue
		}
		c, ok := parseCat(k, d[:need])
		if !ok || !f.plausible(c) {
			p += 2
			continue
		}
		out = append(out, c)
		p += 2 + kl + need
	}
	return out
}
