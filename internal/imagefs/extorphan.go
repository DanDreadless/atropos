package imagefs

import (
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// Inodes no name leads to. Three kinds:
//
//   - Deleted while still open. A file removed while a program holds it
//     open keeps its inode and data until it is closed; the kernel lists
//     such inodes so they can be freed after a crash, either in a chain
//     through the inodes' deletion-time field starting at the superblock's
//     s_last_orphan, or (the orphan_file feature, ext4's default since
//     e2fsprogs 1.47) in a file of inode numbers. A volume imaged while
//     mounted, or after a crash, can hold them: a program that deleted
//     itself while running is one. Their data is intact and readable,
//     under <orphan files> in the image browser.
//   - In use, with no name: e2fsck would move these to lost+found.
//   - Deleted, with no name left: their directory was deleted too, or the
//     directory entry was overwritten. ext4 clears a deleted file's map of
//     its data, but its times (and when it was deleted) stay in the inode.
//
// Reserved inodes, quota files, the orphan file and inodes holding an
// attribute's value are unnamed by design and passed over.

const (
	// OrphanDir is the folder at the root of an ext volume, in the image
	// browser, holding the inodes deleted while still open.
	OrphanDir = "<orphan files>"

	extOrphanMax      = 100000
	extScanMaxInodes  = 16 << 20
	extFlagEAInode    = 0x200000
	extGroupInodeInit = 0x1 // bg_flags: INODE_UNINIT
	extROCompatGDT    = 0x10
	extROCompatCsum   = 0x400
)

// orphanList returns the inodes the volume lists as deleted while open.
func (f *extFS) orphanList() (map[uint32]string, error) {
	out := map[uint32]string{}
	var firstErr error
	// The chain through i_dtime.
	for n, k := f.lastOrphan, 0; n != 0 && k < extOrphanMax; k++ {
		if _, seen := out[n]; seen || n > f.inodes {
			break
		}
		in, err := f.inode(n)
		if err != nil {
			firstErr = err
			break
		}
		out[n] = "on the orphan list"
		n = in.rawDtime
	}
	// The orphan file: blocks of inode numbers, each ending in eight bytes
	// of magic and checksum.
	if f.orphanFile != 0 {
		in, err := f.inode(f.orphanFile)
		if err == nil {
			var r io.Reader
			var n int64
			if r, n, err = f.data(in, 64<<20); err == nil {
				b := make([]byte, n)
				if _, err = io.ReadFull(r, b); err == nil {
					le := binary.LittleEndian
					for blk := int64(0); blk+f.block <= n; blk += f.block {
						page := b[blk : blk+f.block]
						if le.Uint32(page[f.block-8:]) != 0x0B10CA04 {
							continue
						}
						for p := int64(0); p+4 <= f.block-8; p += 4 {
							if v := le.Uint32(page[p:]); v != 0 && v <= f.inodes && len(out) < extOrphanMax {
								out[v] = "in the orphan file"
							}
						}
					}
				}
			}
		}
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("orphan file (inode %d): %v", f.orphanFile, err)
		}
	}
	return out, firstErr
}

// special reports inodes that have no name by design.
func (f *extFS) special(n uint32, in *extInode) bool {
	if n < f.firstIno {
		return true
	}
	for _, s := range f.specialInodes {
		if n == s {
			return true
		}
	}
	return in != nil && in.flags&extFlagEAInode != 0
}

// unnamed calls fn for every inode no name leads to, as an entry whose
// Orphan field says which kind it is. named holds the inodes the names
// reached, one bit each.
func (f *extFS) unnamed(named []uint64, fn func(ExtEntry) error) error {
	isNamed := func(n uint32) bool { return int(n/64) < len(named) && named[n/64]&(1<<(n%64)) != 0 }
	orphans, firstErr := f.orphanList()
	le := binary.LittleEndian
	csum := f.rocompat&(extROCompatGDT|extROCompatCsum) != 0
	scanned := 0
	for g := uint32(0); g < f.groups; g++ {
		d, err := f.descriptor(g)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		used := uint64(f.ipg)
		if csum {
			if le.Uint16(d[0x12:])&extGroupInodeInit != 0 {
				continue // no inode in this group has ever been used
			}
			unused := uint64(le.Uint16(d[0x1C:]))
			if f.descSize >= 64 {
				unused |= uint64(le.Uint16(d[0x32:])) << 16
			}
			if unused <= used {
				used -= unused
			}
		}
		if used == 0 {
			continue
		}
		if scanned += int(used); scanned > extScanMaxInodes {
			return fmt.Errorf("more than %d inodes; the rest were not looked at for files with no name", extScanMaxInodes)
		}
		table, err := f.inodeTable(g)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		bm := uint64(le.Uint32(d[0x4:]))
		if f.descSize >= 64 {
			bm |= uint64(le.Uint32(d[0x24:])) << 32
		}
		var bitmap []byte
		if bm != 0 && bm < f.blocks {
			bitmap, _ = readAt(f.r, int64(bm)*f.block, int(f.block))
		}
		allocated := func(i uint64) bool { return bitmap != nil && i/8 < uint64(len(bitmap)) && bitmap[i/8]&(1<<(i%8)) != 0 }
		// The used part of the table, a megabyte at a time.
		chunk := uint64(1<<20) / uint64(f.inodeSize)
		for start := uint64(0); start < used; start += chunk {
			count := min(chunk, used-start)
			buf, err := readAt(f.r, int64(table)*f.block+int64(start)*f.inodeSize, int(int64(count)*f.inodeSize))
			if err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("group %d's inode table: %v", g, err)
				}
				break
			}
			for i := uint64(0); i < count; i++ {
				idx := start + i
				n := g*f.ipg + uint32(idx) + 1
				if n > f.inodes {
					break
				}
				if isNamed(n) || n < f.firstIno {
					continue
				}
				raw := buf[i*uint64(f.inodeSize) : (i+1)*uint64(f.inodeSize)]
				in := f.parseInode(n, append([]byte{}, raw...))
				if f.special(n, in) || in.mode == 0 && !in.ctime.Valid && !in.dtime.Valid {
					continue
				}
				e := ExtEntry{Inode: uint64(n), Type: extType(in.mode), IsDir: in.mode&extModeType == extModeDir, Size: in.size,
					Mode: in.mode, UID: in.uid, GID: in.gid, Links: in.links,
					Modified: in.mtime, Accessed: in.atime, Changed: in.ctime, Born: in.crtime}
				where, listed := orphans[n]
				switch {
				case allocated(idx) && in.links == 0:
					e.Orphan = "deleted while open"
					e.Path = fmt.Sprintf("/<unnamed inode %d>", n)
					if listed {
						// The same path as in the image browser.
						e.Orphan += " (" + where + ")"
						e.Path = "/" + OrphanDir + "/inode " + strconv.FormatUint(uint64(n), 10)
					}
				case allocated(idx):
					e.Orphan = "in use, no name"
					e.Path = fmt.Sprintf("/<unnamed inode %d>", n)
				case in.links == 0 && in.mode != 0:
					e.Orphan = "deleted, no name"
					e.Path = fmt.Sprintf("/<unnamed inode %d>", n)
					e.InodeFree, e.DeletedAt = true, in.dtime
				default:
					continue
				}
				if e.IsDir {
					e.Size = 0
				}
				if !e.InodeFree {
					e.Target = f.target(in)
					xs, err := f.xattrs(in)
					for _, x := range xs {
						if x.Name != "system.data" {
							e.Xattrs = append(e.Xattrs, x)
						}
					}
					e.XattrErr = err
				}
				if err := fn(e); err != nil {
					return err
				}
			}
		}
	}
	return firstErr
}

// orphanEntries lists the inodes deleted while open, for the browser.
func (v *extView) orphanEntries() []Entry {
	v.orphanOnce.Do(func() {
		list, _ := v.f.orphanList()
		ns := make([]uint32, 0, len(list))
		for n := range list {
			ns = append(ns, n)
		}
		sort.Slice(ns, func(i, j int) bool { return ns[i] < ns[j] })
		for _, n := range ns {
			in, err := v.f.inode(n)
			if err != nil || in.mode == 0 || in.links != 0 || v.f.special(n, in) {
				continue
			}
			name := "inode " + strconv.FormatUint(uint64(n), 10)
			x := Entry{Name: name, Path: "/" + OrphanDir + "/" + name, IsDir: in.mode&extModeType == extModeDir, Size: in.size,
				Modified: unixNano(in.mtime), Accessed: unixNano(in.atime), Changed: unixNano(in.ctime), Born: unixNano(in.crtime),
				Note: "deleted while still open (" + list[n] + "); " + extType(in.mode)}
			if x.IsDir {
				x.Size = 0
			}
			v.orphans = append(v.orphans, x)
		}
	})
	return v.orphans
}

// orphanInode returns the inode an <orphan files> path names.
func (v *extView) orphanInode(path string) (*extInode, bool, error) {
	rest, ok := strings.CutPrefix(path, "/"+OrphanDir+"/inode ")
	if !ok {
		return nil, false, nil
	}
	n, err := strconv.ParseUint(rest, 10, 32)
	if err != nil {
		return nil, true, fmt.Errorf("%s: no such file", path)
	}
	for _, e := range v.orphanEntries() {
		if e.Path == path {
			in, err := v.f.inode(uint32(n))
			return in, true, err
		}
	}
	return nil, true, fmt.Errorf("%s: no such file", path)
}
