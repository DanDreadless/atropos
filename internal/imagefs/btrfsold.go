package imagefs

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Inodes no name leads to, and deleted names and inodes from old copies of
// the tree.

const (
	btrfsOldMaxBytes = 16 << 30 // metadata read looking for old tree blocks
	btrfsOldMaxItems = 1 << 21
)

// orphans returns the inodes a subvolume lists as deleted while still open.
func (f *btrfsFS) orphans(sub *btrfsSubvol) (map[uint64]bool, error) {
	out := map[uint64]bool{}
	err := f.items(sub.root, sub.level, btrfsOrphanObj, btrfsOrphanItem, func(k btrfsKey, _ []byte) bool {
		out[k.off] = true
		return len(out) < extOrphanMax
	})
	return out, err
}

// unnamed calls fn for the inodes of each subvolume walked that no name
// leads to: deleted while open (the subvolume's orphan list), or in use
// with no name.
func (w *btrfsWalk) unnamed() error {
	f := w.f
	ids := make([]uint64, 0, len(w.visited))
	for id := range w.visited {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	scanned := 0
	for _, id := range ids {
		sub := f.subvols[id]
		open, err := f.orphans(sub)
		w.note(err)
		var found []*btrfsInode
		err = f.iterate(sub.root, sub.level, btrfsKey{btrfsFirstFree, btrfsInodeItem, 0}, func(k btrfsKey, d []byte) bool {
			if k.obj > btrfsLastFree {
				return false
			}
			if k.typ != btrfsInodeItem {
				return true
			}
			if scanned++; scanned > extScanMaxInodes {
				return false
			}
			if !w.named[btrfsIno{id, k.obj}] && k.obj != sub.dirid {
				if in := parseBtrfsInode(sub, k.obj, d); in != nil {
					found = append(found, in)
				}
			}
			return true
		})
		w.note(err)
		if scanned > extScanMaxInodes {
			w.note(fmt.Errorf("more than %d inodes; the rest were not looked at for files with no name", extScanMaxInodes))
		}
		for _, in := range found {
			e := ExtEntry{Inode: in.n, Subvolume: id, Path: fmt.Sprintf("/<unnamed inode %d, subvolume %d>", in.n, id), Type: "unknown",
				FormerPath: w.formerPath[btrfsIno{id, in.n}]}
			f.fill(&e, in)
			switch {
			case in.nlink == 0:
				e.Orphan = "deleted while open"
				if open[in.n] {
					e.Orphan += " (on the orphan list)"
					e.Path = "/" + OrphanDir + "/" + btrfsOrphanName(id, in.n)
				}
			default:
				e.Orphan = "in use, no name"
			}
			if err := w.fn(e); err != nil {
				return err
			}
		}
	}
	return nil
}

func btrfsOrphanName(sub, n uint64) string {
	return "subvolume " + strconv.FormatUint(sub, 10) + " inode " + strconv.FormatUint(n, 10)
}

// ---- old copies of the tree ----

type btrfsOldName struct {
	sub, dir, index, child uint64
	name                   string
	ftype                  byte
	subvolume              bool // names a subvolume, not an inode
	gen                    uint64
}

type btrfsOldInode struct {
	in  *btrfsInode
	gen uint64 // the generation of the tree block it was found in
}

type btrfsOld struct {
	names  map[[3]uint64]*btrfsOldName  // subvolume, directory, index
	inodes map[btrfsIno][]btrfsOldInode // every copy found
	blocks int
	capped bool
}

// scanOld reads every tree block in the metadata space and keeps, from
// leaves of subvolume trees, the names and inodes in them: the current
// tree's and old copies' alike, which the caller tells apart.
func (f *btrfsFS) scanOld() *btrfsOld {
	o := &btrfsOld{names: map[[3]uint64]*btrfsOldName{}, inodes: map[btrfsIno][]btrfsOldInode{}}
	le := binary.LittleEndian
	read := int64(0)
	items := 0
	const batch = 1 << 20
	for _, c := range f.chunks {
		if c.typ&btrfsBGMetadata == 0 || c.phys < 0 {
			continue
		}
		for base := uint64(0); base < c.length; base += batch {
			if read >= btrfsOldMaxBytes || items >= btrfsOldMaxItems {
				o.capped = true
				return o
			}
			n := min(uint64(batch), c.length-base)
			at := c.phys + int64(base)
			if at+int64(n) > f.size {
				if at >= f.size {
					break
				}
				n = uint64(f.size - at)
			}
			buf, err := readAt(f.r, at, int(n))
			if err != nil {
				break
			}
			read += int64(n)
			for p := 0; p+f.nodesize <= len(buf); p += f.sector {
				b := buf[p : p+f.nodesize]
				logical := c.logical + base + uint64(p)
				if le.Uint64(b[48:]) != logical || b[100] != 0 || string(b[32:48]) != string(f.metaFSID[:]) {
					continue
				}
				owner := le.Uint64(b[88:])
				sub := f.subvols[owner]
				if sub == nil || !f.csumOK(b) {
					continue
				}
				o.blocks++
				gen := le.Uint64(b[80:])
				leafItems(b, func(k btrfsKey, d []byte) bool {
					switch k.typ {
					case btrfsInodeItem:
						if k.obj < btrfsFirstFree || k.obj > btrfsLastFree {
							return true
						}
						if in := parseBtrfsInode(sub, k.obj, d); in != nil {
							key := btrfsIno{owner, k.obj}
							for _, x := range o.inodes[key] {
								if x.in.transid == in.transid && x.in.generation == in.generation && x.in.size == in.size && x.in.nlink == in.nlink &&
									x.in.ctime.T.Equal(in.ctime.T) && x.in.mtime.T.Equal(in.mtime.T) && x.in.atime.T.Equal(in.atime.T) {
									return true
								}
							}
							o.inodes[key] = append(o.inodes[key], btrfsOldInode{in, gen})
							items++
						}
					case btrfsDirIndex:
						dirItems(d, func(loc btrfsKey, ft byte, name, _ []byte) {
							key := [3]uint64{owner, k.obj, k.off}
							if x := o.names[key]; x != nil && x.gen >= gen {
								return
							}
							o.names[key] = &btrfsOldName{sub: owner, dir: k.obj, index: k.off, child: loc.obj, name: string(name),
								ftype: ft, subvolume: loc.typ == btrfsRootItem, gen: gen}
							items++
						})
					case btrfsInodeRef:
						// The name kept with the inode: index, length, name, repeated.
						for q := 0; q+10 <= len(d); {
							idx, nl := le.Uint64(d[q:]), int(le.Uint16(d[q+8:]))
							if q+10+nl > len(d) {
								break
							}
							key := [3]uint64{owner, k.off, idx}
							if x := o.names[key]; x == nil || x.gen < gen {
								ft := byte(0)
								if x != nil {
									ft = x.ftype
								}
								o.names[key] = &btrfsOldName{sub: owner, dir: k.off, index: idx, child: k.obj, name: string(d[q+10 : q+10+nl]), ftype: ft, gen: gen}
								items++
							}
							q += 10 + nl
						}
					}
					return true
				})
			}
		}
	}
	return o
}

// old calls fn for the deleted names and inodes found in old copies of the
// tree: names no longer in their folder whose inode is gone (or now
// another file's), each with its inode as last written before it was
// deleted, then deleted inodes no surviving name leads to.
func (w *btrfsWalk) old() error {
	f := w.f
	o := f.scanOld()
	w.oldBlocks, w.oldCapped = o.blocks, o.capped
	// Which subvolumes' inodes are current, checked once each.
	type state struct {
		exists bool
		gen    uint64
		nlink  uint32
	}
	cur := map[btrfsIno]state{}
	current := func(k btrfsIno) state {
		if s, ok := cur[k]; ok {
			return s
		}
		var s state
		if sub := f.subvols[k.sub]; sub != nil {
			if in, err := f.inode(sub, k.n); err == nil {
				s = state{true, in.generation, in.nlink}
			}
		}
		cur[k] = s
		return s
	}
	// The copy of a deleted inode to show: the last written, from the file
	// the name belonged to (not a later file given the same number).
	copyOf := func(k btrfsIno) *btrfsOldInode {
		s := current(k)
		var best *btrfsOldInode
		for i, x := range o.inodes[k] {
			if s.exists && x.in.generation == s.gen {
				continue
			}
			if best == nil || btrfsLater(x, *best) {
				best = &o.inodes[k][i]
			}
		}
		return best
	}
	keys := make([][3]uint64, 0, len(o.names))
	for k := range o.names {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		if a[1] != b[1] {
			return a[1] < b[1]
		}
		return a[2] < b[2]
	})
	// A deleted folder's own old name gives the path of what was in it.
	byChild := map[btrfsIno]*btrfsOldName{}
	for _, k := range keys {
		x := o.names[k]
		if !x.subvolume {
			byChild[btrfsIno{x.sub, x.child}] = x
		}
	}
	var dirPath func(sub, dir uint64, depth int) string
	dirPath = func(sub, dir uint64, depth int) string {
		if p, ok := w.dirs[btrfsIno{sub, dir}]; ok {
			return p
		}
		if x := byChild[btrfsIno{sub, dir}]; x != nil && depth < extMaxDepth && x.dir != dir {
			return join(dirPath(sub, x.dir, depth+1), strings.ToValidUTF8(x.name, "?"))
		}
		return fmt.Sprintf("/<deleted folder, inode %d of subvolume %d>", dir, sub)
	}
	shown := map[btrfsIno]bool{}
	for _, k := range keys {
		x := o.names[k]
		if x.subvolume || !w.visited[x.sub] || x.child < btrfsFirstFree || x.child == x.dir {
			continue
		}
		sub := f.subvols[x.sub]
		// Still in its folder: the current tree has this entry.
		live := false
		f.iterate(sub.root, sub.level, btrfsKey{x.dir, btrfsDirIndex, x.index}, func(kk btrfsKey, d []byte) bool {
			if kk.obj == x.dir && kk.typ == btrfsDirIndex && kk.off == x.index {
				dirItems(d, func(loc btrfsKey, _ byte, name, _ []byte) {
					if loc.obj == x.child && string(name) == x.name {
						live = true
					}
				})
			}
			return false
		})
		if live {
			continue
		}
		ck := btrfsIno{x.sub, x.child}
		c := copyOf(ck)
		s := current(ck)
		path := join(dirPath(x.sub, x.dir, 0), strings.ToValidUTF8(x.name, "?"))
		if s.exists && c == nil {
			if s.nlink == 0 {
				// Deleted while open: the inode is listed with the files no
				// name leads to, and this was its name.
				if _, ok := w.formerPath[ck]; !ok {
					w.formerPath[ck] = path
				}
				continue
			}
			// The file is still there under another name: renamed, moved,
			// or one of its hard links removed.
			w.earlier++
			continue
		}
		e := ExtEntry{Path: path, Inode: x.child, Dir: x.dir,
			DirOffset: int64(x.index), Subvolume: x.sub, Deleted: true, Type: "unknown", OldTree: true}
		if m, ok := xfsFtypeMode[x.ftype]; ok {
			e.Type, e.IsDir = extType(m), m == extModeDir
		}
		if c == nil {
			e.InodeReused = true // no copy of its inode was found: no times belong to it
		} else {
			e.InodeFree, e.Generation = true, c.gen
			w.oldFill(&e, c.in)
			shown[ck] = true
		}
		w.oldNames++
		if err := w.fn(e); err != nil {
			return err
		}
	}
	// Deleted inodes no surviving name leads to.
	ino := make([]btrfsIno, 0, len(o.inodes))
	for k := range o.inodes {
		ino = append(ino, k)
	}
	sort.Slice(ino, func(i, j int) bool {
		if ino[i].sub != ino[j].sub {
			return ino[i].sub < ino[j].sub
		}
		return ino[i].n < ino[j].n
	})
	for _, k := range ino {
		if shown[k] || !w.visited[k.sub] {
			continue
		}
		c := copyOf(k)
		if c == nil {
			continue
		}
		if s := current(k); s.exists {
			// Its number now belongs to another file, and no name of the
			// deleted one survives.
		}
		e := ExtEntry{Inode: k.n, Subvolume: k.sub, Path: fmt.Sprintf("/<deleted inode %d, subvolume %d>", k.n, k.sub), Type: "unknown",
			Orphan: "deleted, no name", InodeFree: true, OldTree: true, Generation: c.gen}
		w.oldFill(&e, c.in)
		w.oldInodes++
		if err := w.fn(e); err != nil {
			return err
		}
	}
	return nil
}

// oldFill fills an entry from an old copy of its inode: its kind, size,
// owner and times as last written, but not its attributes or link target
// (the items holding them may be gone).
func (w *btrfsWalk) oldFill(e *ExtEntry, in *btrfsInode) {
	mode := uint16(in.mode)
	e.Type, e.IsDir = extType(mode), mode&extModeType == extModeDir
	e.Size, e.Mode, e.UID, e.GID = in.size, mode, in.uid, in.gid
	e.Links = uint16(min(in.nlink, 0xFFFF))
	e.Modified, e.Accessed, e.Changed, e.Born = in.mtime, in.atime, in.ctime, in.otime
	if e.IsDir {
		e.Size = 0
	}
}

// btrfsLater reports whether copy a of an inode was written after copy b:
// by the inode's own transaction, then the tree block's, then its times;
// within one transaction a file grows as it is written, so then by size.
func btrfsLater(a, b btrfsOldInode) bool {
	switch {
	case a.in.transid != b.in.transid:
		return a.in.transid > b.in.transid
	case a.gen != b.gen:
		return a.gen > b.gen
	case !a.in.ctime.T.Equal(b.in.ctime.T):
		return a.in.ctime.T.After(b.in.ctime.T)
	case !a.in.mtime.T.Equal(b.in.mtime.T):
		return a.in.mtime.T.After(b.in.mtime.T)
	}
	return a.in.size > b.in.size
}
