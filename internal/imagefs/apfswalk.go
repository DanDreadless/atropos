package imagefs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// The timeline's view of an APFS volume: every name in the live tree;
// inodes no name leads to; each snapshot's files that changed or went
// since it was taken; and files deleted since one of the container's
// earlier checkpoints, whose trees are still on the disk.
//
// A snapshot or an earlier checkpoint shares every node that did not
// change with the live tree, so only the nodes that differ are read: the
// live tree's node blocks are gathered first, and any subtree of an older
// tree at one of those blocks is the same and passed over.

const (
	apfsWalkMaxDirs   = 1 << 22
	apfsOldMaxRecords = 1 << 21
)

// APFSStats counts what a walk found besides the live names.
type APFSStats struct {
	HardLinks     int    // names of files that have more than one
	Snapshots     int    // snapshots read
	SnapChanged   int    // files in a snapshot different now
	SnapGone      int    // files in a snapshot no longer in the volume
	SnapUnchanged int    // files read in a snapshot's changed nodes that are the same now
	SnapErrors    int    // snapshots that could not be read
	Checkpoints   int    // earlier checkpoints whose tree was read
	Deleted       int    // deleted files and folders from them
	Earlier       int    // earlier names of files that still exist
	Sealed        bool   // a sealed system volume
	Note          string // about the container's checkpoints
}

// WalkAPFS calls fn for the entries of the index-th volume of the APFS
// container at off in r.
func WalkAPFS(r io.ReaderAt, off, size int64, index int, fn func(ExtEntry) error) error {
	_, err := WalkAPFSStats(r, off, size, index, fn)
	return err
}

// WalkAPFSStats is WalkAPFS, saying what else it found.
func WalkAPFSStats(r io.ReaderAt, off, size int64, index int, fn func(ExtEntry) error) (APFSStats, error) {
	var st APFSStats
	c, err := openAPFS(r, off, size)
	if err != nil {
		return st, err
	}
	st.Note = c.note
	var v *apfsVol
	for _, x := range c.volumes() {
		if x.index == index {
			v = x
		}
	}
	if v == nil {
		return st, fmt.Errorf("no volume %d in the container", index)
	}
	if v.tree == nil {
		return st, fmt.Errorf("%s: %v", v.describe(), v.err)
	}
	st.Sealed = v.incompat&apfsIncompatSealed != 0
	w := &apfsWalk{v: v, fn: fn, st: &st, named: map[uint64]bool{}, dirs: map[uint64]bool{}}
	if err := w.dir(apfsRootDir, "", 0); err != nil {
		return st, err
	}
	for _, in := range v.unnamed(w.named) {
		e := w.fill(in, "/"+OrphanDir+fmt.Sprintf("/inode %d", in.id), 0, in.parent)
		e.Orphan = "in use, no name"
		if in.parent == apfsPrivDir || in.nlink == 0 {
			e.Orphan = "deleted while open (in the volume's private folder)"
		}
		if in.name != "" {
			e.FormerPath = in.name
		}
		if err := fn(e); err != nil {
			return st, err
		}
	}
	live := v.liveNodes()
	gone := map[uint64]bool{}
	for _, s := range v.snaps {
		sv, err := v.snapshot(s)
		if err != nil {
			st.SnapErrors++
			continue
		}
		st.Snapshots++
		if err := w.snapshot(sv, s, live, gone); err != nil {
			return st, err
		}
	}
	return st, w.checkpoints(c, live, gone)
}

type apfsWalk struct {
	v     *apfsVol
	fn    func(ExtEntry) error
	st    *APFSStats
	named map[uint64]bool
	dirs  map[uint64]bool
}

func (w *apfsWalk) dir(id uint64, path string, depth int) error {
	if depth > 256 || w.dirs[id] || len(w.dirs) > apfsWalkMaxDirs {
		return nil
	}
	w.dirs[id] = true
	kids, err := w.v.children(id, 0)
	if err != nil && len(kids) == 0 {
		return nil // an unreadable folder loses its names, not the walk
	}
	sort.SliceStable(kids, func(i, j int) bool { return kids[i].name < kids[j].name })
	for _, k := range kids {
		in, err := w.v.inode(k.id)
		if err != nil {
			continue
		}
		w.named[k.id] = true
		p := path + "/" + k.name
		e := w.fill(in, p, k.added, id)
		if in.nlink > 1 && !in.isDir() {
			w.st.HardLinks++
		}
		if err := w.fn(e); err != nil {
			return err
		}
		if in.isDir() {
			if err := w.dir(k.id, p, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// fill makes an entry from an inode of the walk's volume.
func (w *apfsWalk) fill(in *apfsInode, path string, added, dir uint64) ExtEntry {
	return apfsEntry(w.v, in, path, added, dir)
}

func apfsEntry(v *apfsVol, in *apfsInode, path string, added, dir uint64) ExtEntry {
	e := ExtEntry{Path: path, Inode: in.id, Type: in.entryType(), IsDir: in.isDir(), Mode: in.mode, UID: in.uid, GID: in.gid,
		Modified: apfsTime(in.mod), Accessed: apfsTime(in.access), Changed: apfsTime(in.change), Born: apfsTime(in.create),
		Added: apfsTime(added), Flags: in.bsd, Dir: dir}
	if !e.IsDir {
		e.Links = uint16(min(max(in.nlink, 0), 65535))
		e.Size = v.fileSize(in)
		if h, ok := v.decmpfs(in); ok {
			e.Compression = decmpfsMethod(h.method)
		}
	}
	if e.Type == "symbolic link" {
		e.Target = v.target(in)
	}
	e.Xattrs, e.XattrErr = v.xattrs(in)
	return e
}

// liveNodes returns the blocks of every node of the live tree, read from
// its index nodes alone.
func (v *apfsVol) liveNodes() map[uint64]bool {
	out := map[uint64]bool{v.tree.root: true}
	var visit func(addr uint64, depth int)
	visit = func(addr uint64, depth int) {
		nd, err := v.tree.node(addr)
		if err != nil || nd.level == 0 || depth > apfsMaxDepth {
			return
		}
		for i := 0; i < nd.n; i++ {
			_, val, ok := nd.kv(i)
			if !ok {
				continue
			}
			ch, err := v.tree.child(val)
			if err != nil || out[ch] {
				continue
			}
			out[ch] = true
			if nd.level > 1 {
				visit(ch, depth+1)
			}
		}
	}
	visit(v.tree.root, 0)
	return out
}

// apfsChanged holds the records of an older tree's nodes that are not in
// the live tree.
type apfsChanged struct {
	inodes map[uint64][]byte
	drecs  []apfsDirent
	parent map[uint64]uint64 // a drec's folder, by its index in drecs
	from   []uint64
}

func (v *apfsVol) changedRecords(old *apfsVol, live map[uint64]bool) *apfsChanged {
	ch := &apfsChanged{inodes: map[uint64][]byte{}}
	n := 0
	hashed := v.hashedNames()
	old.tree.scan(nil, func(addr uint64) bool { return live[addr] }, func(k, d []byte) bool {
		if len(k) < 8 {
			return true
		}
		o := apfsOrd(k)
		switch o & 15 {
		case apfsTInode:
			ch.inodes[o>>4] = append([]byte(nil), d...)
		case apfsTDirRec:
			if e, ok := parseAPFSDirent(k, d, hashed); ok {
				ch.drecs = append(ch.drecs, e)
				ch.from = append(ch.from, o>>4)
			}
		}
		n++
		return n < apfsOldMaxRecords
	})
	if live[old.tree.root] {
		return &apfsChanged{inodes: map[uint64][]byte{}}
	}
	return ch
}

// pathIn returns where an inode was in an older tree: through its parents
// and their names there, or in the live volume for a parent that is
// still there.
func (w *apfsWalk) pathIn(old *apfsVol, id uint64, names map[uint64]apfsDirent, memo map[uint64]string, depth int) string {
	if id == apfsRootDir {
		return ""
	}
	if p, ok := memo[id]; ok {
		return p
	}
	if depth > 128 {
		return fmt.Sprintf("/<folder id %d>", id)
	}
	var parent uint64
	name := ""
	if e, ok := names[id]; ok {
		name = e.name
	}
	in, err := old.inode(id)
	if err != nil {
		in, err = w.v.inode(id)
	}
	if err == nil {
		parent = in.parent
		if name == "" {
			name = in.name
		}
		if name == "" {
			for _, k := range mustChildren(old, parent) {
				if k.id == id {
					name = k.name
				}
			}
		}
	}
	var p string
	switch {
	case parent == 0 || name == "":
		p = fmt.Sprintf("/<folder id %d>", id)
	default:
		p = w.pathIn(old, parent, names, memo, depth+1) + "/" + name
	}
	memo[id] = p
	return p
}

func mustChildren(v *apfsVol, dir uint64) []apfsDirent {
	k, _ := v.children(dir, 100000)
	return k
}

// sameInode reports whether a file is the same now as in an older tree,
// apart from its access time.
func sameInode(a, b *apfsInode) bool {
	return a.mod == b.mod && a.change == b.change && a.create == b.create && a.size == b.size && a.mode == b.mode &&
		a.uid == b.uid && a.gid == b.gid && a.parent == b.parent && a.bsd == b.bsd
}

// snapshot puts on the timeline a snapshot's files that changed or went
// since it was taken.
func (w *apfsWalk) snapshot(sv *apfsVol, s apfsSnap, live, gone map[uint64]bool) error {
	ch := w.v.changedRecords(sv, live)
	names := map[uint64]apfsDirent{}
	for _, e := range ch.drecs {
		names[e.id] = e
	}
	memo := map[uint64]string{}
	ids := make([]uint64, 0, len(ch.inodes))
	for id := range ch.inodes {
		if id >= apfsFirstUser {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	base := "/" + apfsSnapFolder(s)
	for _, id := range ids {
		old, err := sv.inode(id)
		if err != nil {
			continue
		}
		now, err := w.v.inode(id)
		state := "changed since"
		switch {
		case err != nil:
			state = "gone since"
			w.st.SnapGone++
			gone[id] = true
		case sameInode(old, now):
			w.st.SnapUnchanged++
			continue
		default:
			w.st.SnapChanged++
		}
		e := apfsEntry(sv, old, base+w.pathIn(sv, id, names, memo, 0), names[id].added, old.parent)
		e.Snapshot, e.SnapshotName, e.SinceSnapshot = true, s.name, state
		e.Generation = s.xid
		if err := w.fn(e); err != nil {
			return err
		}
	}
	return nil
}

// checkpoints reads the trees of the container's earlier checkpoints for
// files and folders no longer in the volume.
func (w *apfsWalk) checkpoints(c *apfsContainer, live, gone map[uint64]bool) error {
	le := binary.LittleEndian
	seen := map[uint64]bool{}
	for _, cp := range c.older {
		if w.v.index >= len(cp.fs) || cp.fs[w.v.index] != w.v.vid {
			continue
		}
		om, err := c.omapTree(cp.omap)
		if err != nil {
			continue
		}
		p, ok := om.lookup(w.v.vid, cp.xid)
		if !ok {
			continue
		}
		b, err := c.object(p, apfsObjFS)
		if err != nil || string(b[32:36]) != "APSB" || string(b[240:256]) != string(w.v.uuid[:]) || apfsXid(b) == w.v.xid {
			continue
		}
		old := &apfsVol{c: c, index: w.v.index, vid: w.v.vid, name: w.v.name, incompat: w.v.incompat, xid: apfsXid(b)}
		if old.omap, err = c.omapTree(le.Uint64(b[128:])); err != nil {
			continue
		}
		if old.tree, err = old.openRoot(le.Uint64(b[136:]), le.Uint32(b[116:])); err != nil {
			continue
		}
		if seen[old.xid] {
			continue
		}
		seen[old.xid] = true
		w.st.Checkpoints++
		if err := w.oldTree(old, cp.xid, live, gone); err != nil {
			return err
		}
	}
	return nil
}

func (w *apfsWalk) oldTree(old *apfsVol, cpXid uint64, live, gone map[uint64]bool) error {
	ch := w.v.changedRecords(old, live)
	names := map[uint64]apfsDirent{}
	for i, e := range ch.drecs {
		names[e.id] = e
		// A name gone from its folder whose file is still there: renamed,
		// moved or a hard link removed.
		if _, err := w.v.inode(e.id); err == nil {
			if k, ok := w.v.child(ch.from[i], e.name); !ok || k.id != e.id {
				w.st.Earlier++
			}
		}
	}
	memo := map[uint64]string{}
	ids := make([]uint64, 0, len(ch.inodes))
	for id := range ch.inodes {
		if id >= apfsFirstUser && !gone[id] {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		if _, err := w.v.inode(id); err == nil {
			continue // still there
		}
		in, err := old.inode(id)
		if err != nil {
			continue
		}
		gone[id] = true
		w.st.Deleted++
		e := apfsEntry(old, in, w.pathIn(old, id, names, memo, 0), names[id].added, in.parent)
		e.Deleted = true
		e.Generation = old.xid
		e.FoundIn = fmt.Sprintf("an earlier checkpoint of the container (transaction %d)", cpXid)
		if e.XattrErr != nil && strings.Contains(e.XattrErr.Error(), "outside") {
			e.XattrErr = errors.New("its attributes' data is no longer readable")
		}
		if err := w.fn(e); err != nil {
			return err
		}
	}
	return nil
}
