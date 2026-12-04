package imagefs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// XFS, the default file system of Red Hat Enterprise Linux and its
// relatives since version 7, and common on large Linux storage. Written
// from the XFS Algorithms & Data Structures document and the kernel's
// libxfs headers (xfs_format.h, xfs_da_format.h). Everything on disk is
// big-endian.
//
// The volume is split into allocation groups, each with its own inodes and
// free space. An inode number encodes where the inode is: its allocation
// group, the block within the group and the slot within the block. Version
// 5 volumes (the default since xfsprogs 3.2.3, 2015) add checksums, a
// creation time and the inode's own number to every inode; version 4 has
// neither. "bigtime" volumes (the default since xfsprogs 5.15) keep times as
// nanoseconds from 1901, good until 2486.
//
// What a deleted file leaves: XFS sets the inode's mode, size and map of its
// data to zero when it frees it, but leaves all four times, the changed time
// being when it was deleted. The directory entry becomes free space: its
// first four bytes are overwritten by the free-space marker, which takes
// the top half of the inode number, and the name, the file type and the
// low half of the inode number stay until the space is reused.
//
// Not read: the log (the volume's journal; a volume imaged while mounted
// may have changes in it not yet written to their place), the realtime
// section, and reflinked (shared) data, which reads correctly but is not
// marked as shared.

const (
	xfsMagic         = 0x58465342 // "XFSB"
	xfsInodeMagic    = 0x494E     // "IN"
	xfsMaxDepth      = 64
	xfsMaxExtents    = 1 << 20
	xfsDirLeafOffset = 32 << 30 // directory data blocks lie below this byte offset
	xfsNullAgino     = 0xFFFFFFFF

	xfsFmtDev     = 0
	xfsFmtLocal   = 1
	xfsFmtExtents = 2
	xfsFmtBtree   = 3

	xfsIncompatFtype   = 0x1
	xfsIncompatSparse  = 0x2
	xfsIncompatBigtime = 0x8
	xfsFeat2Ftype      = 0x200
	xfsFlag2Bigtime    = 0x8
	xfsFlag2Nrext64    = 0x10
	xfsFlag2Metadata   = 0x20
)

type xfsFS struct {
	r          io.ReaderAt
	size       int64
	block      int64
	sect       int64
	inodeSize  int64
	agblocks   uint32
	agcount    uint32
	agblklog   uint
	inopblog   uint
	dirblk     int64
	rootino    uint64
	v5         bool
	ftype      bool
	sparse     bool
	incompat   uint32
	version    uint16
	label      string
	uuid       [16]byte
	icount     uint64
	ifree      uint64
	specialIno map[uint64]bool
	inoBits    uint // bits an inode number can need
}

func openXFS(r io.ReaderAt, off, size int64) (*xfsFS, error) {
	if off != 0 {
		r = &shifted{r, off}
		size -= off
	}
	sb, err := readAt(r, 0, 512)
	if err != nil {
		return nil, err
	}
	be := binary.BigEndian
	if be.Uint32(sb) != xfsMagic {
		return nil, errors.New("no XFS superblock")
	}
	f := &xfsFS{r: r, size: size, specialIno: map[uint64]bool{}}
	f.block = int64(be.Uint32(sb[4:]))
	f.rootino = be.Uint64(sb[56:])
	f.agblocks, f.agcount = be.Uint32(sb[84:]), be.Uint32(sb[88:])
	f.version = be.Uint16(sb[100:])
	f.sect, f.inodeSize = int64(be.Uint16(sb[102:])), int64(be.Uint16(sb[104:]))
	f.label = cstr(sb[108:120])
	f.agblklog, f.inopblog = uint(sb[124]), uint(sb[123])
	f.icount, f.ifree = be.Uint64(sb[128:]), be.Uint64(sb[136:])
	copy(f.uuid[:], sb[32:48])
	switch {
	case f.block < 512 || f.block > 65536 || f.block&(f.block-1) != 0:
		return nil, fmt.Errorf("XFS block size %d is not valid", f.block)
	case f.inodeSize < 256 || f.inodeSize > 2048 || f.inodeSize&(f.inodeSize-1) != 0 || f.inodeSize > f.block:
		return nil, fmt.Errorf("XFS inode size %d is not valid", f.inodeSize)
	case f.sect < 512 || f.sect > 32768:
		return nil, fmt.Errorf("XFS sector size %d is not valid", f.sect)
	case f.agcount == 0 || f.agblocks == 0 || f.agblklog > 31 || f.inopblog > 7 || uint32(1)<<f.agblklog < f.agblocks:
		return nil, errors.New("XFS allocation group sizes are not valid")
	case int64(1)<<f.inopblog != f.block/f.inodeSize:
		return nil, errors.New("XFS inodes per block do not match the block and inode sizes")
	}
	dirblklog := uint(sb[192])
	if dirblklog > 6 {
		return nil, fmt.Errorf("XFS directory block size 2^%d blocks is not valid", dirblklog)
	}
	f.dirblk = f.block << dirblklog
	f.v5 = f.version&0xF == 5
	if f.v5 {
		f.incompat = be.Uint32(sb[216:])
		f.ftype = f.incompat&xfsIncompatFtype != 0
		f.sparse = f.incompat&xfsIncompatSparse != 0
	} else if f.version&0x8000 != 0 && be.Uint32(sb[200:])&xfsFeat2Ftype != 0 {
		f.ftype = true
	}
	agBits := uint(0)
	for n := f.agcount - 1; n > 0; n >>= 1 {
		agBits++
	}
	f.inoBits = agBits + f.agblklog + f.inopblog
	// Inodes with no name by design: the realtime bitmap and summary, and
	// the quota files.
	for _, o := range []int{64, 72, 160, 168, 232} {
		if o+8 <= len(sb) {
			if n := be.Uint64(sb[o:]); n != 0 && n != ^uint64(0) {
				f.specialIno[n] = true
			}
		}
	}
	if _, err := f.inode(f.rootino); err != nil {
		return nil, fmt.Errorf("XFS root directory: %v", err)
	}
	return f, nil
}

func (f *xfsFS) kind() string {
	if f.v5 {
		return "XFS (version 5)"
	}
	return "XFS (version 4)"
}

// fsbByte returns the byte offset of a file system block number.
func (f *xfsFS) fsbByte(fsb uint64) (int64, bool) {
	ag, agb := fsb>>f.agblklog, fsb&(1<<f.agblklog-1)
	if ag >= uint64(f.agcount) || agb >= uint64(f.agblocks) {
		return 0, false
	}
	return (int64(ag)*int64(f.agblocks) + int64(agb)) * f.block, true
}

func (f *xfsFS) inoByte(n uint64) (int64, bool) {
	ag := n >> (f.agblklog + f.inopblog)
	agino := n & (1<<(f.agblklog+f.inopblog) - 1)
	agb, slot := agino>>f.inopblog, agino&(1<<f.inopblog-1)
	if ag >= uint64(f.agcount) || agb >= uint64(f.agblocks) {
		return 0, false
	}
	at := (int64(ag)*int64(f.agblocks)+int64(agb))*f.block + int64(slot)*f.inodeSize
	return at, at+f.inodeSize <= f.size
}

type xfsInode struct {
	n                           uint64
	raw                         []byte
	mode                        uint16
	version, format, aformat    byte
	uid, gid, nlink             uint32
	size                        int64
	nextents, anextents         uint64
	forkoff                     int
	flags2                      uint64
	nextUnlinked                uint32
	atime, mtime, ctime, crtime ExtTime
	dfork, afork                []byte
}

func (f *xfsFS) inode(n uint64) (*xfsInode, error) {
	at, ok := f.inoByte(n)
	if !ok {
		return nil, fmt.Errorf("inode %d is outside the volume", n)
	}
	b, err := readAt(f.r, at, int(f.inodeSize))
	if err != nil {
		return nil, err
	}
	return f.parseInode(n, b)
}

func xfsStamp(b []byte, big bool) ExtTime {
	be := binary.BigEndian
	if big {
		v := be.Uint64(b)
		if v == 0 {
			return ExtTime{}
		}
		return ExtTime{T: time.Unix(int64(v/1e9)-(1<<31), int64(v%1e9)).UTC(), Valid: true}
	}
	s, ns := int32(be.Uint32(b)), be.Uint32(b[4:])
	if s == 0 && ns == 0 || ns >= 1e9 {
		return ExtTime{}
	}
	return ExtTime{T: time.Unix(int64(s), int64(ns)).UTC(), Valid: true}
}

func (f *xfsFS) parseInode(n uint64, b []byte) (*xfsInode, error) {
	be := binary.BigEndian
	if be.Uint16(b) != xfsInodeMagic {
		return nil, fmt.Errorf("inode %d: no inode signature", n)
	}
	in := &xfsInode{n: n, raw: b, mode: be.Uint16(b[2:]), version: b[4], format: b[5],
		uid: be.Uint32(b[8:]), gid: be.Uint32(b[12:]), nlink: be.Uint32(b[16:]),
		size: int64(be.Uint64(b[56:])), forkoff: int(b[82]), aformat: b[83], nextUnlinked: be.Uint32(b[96:])}
	core := 100
	if in.version == 1 {
		in.nlink = uint32(be.Uint16(b[6:]))
	}
	if in.version == 3 {
		core = 176
		in.flags2 = be.Uint64(b[120:])
	}
	if in.size < 0 {
		in.size = 0
	}
	if in.flags2&xfsFlag2Nrext64 != 0 {
		in.nextents, in.anextents = be.Uint64(b[24:]), uint64(be.Uint32(b[76:]))
	} else {
		in.nextents, in.anextents = uint64(be.Uint32(b[76:])), uint64(be.Uint16(b[80:]))
	}
	big := in.flags2&xfsFlag2Bigtime != 0
	in.atime, in.mtime, in.ctime = xfsStamp(b[32:], big), xfsStamp(b[40:], big), xfsStamp(b[48:], big)
	if in.version == 3 {
		in.crtime = xfsStamp(b[144:], big)
	}
	dsize := len(b) - core
	if in.forkoff > 0 {
		if core+in.forkoff*8 >= len(b) {
			return nil, fmt.Errorf("inode %d: attribute fork offset is outside the inode", n)
		}
		dsize = in.forkoff * 8
		in.afork = b[core+dsize:]
	}
	in.dfork = b[core : core+dsize]
	return in, nil
}

// xfsExt is one extent: a run of a fork's blocks.
type xfsExt struct {
	off, fsb, count uint64
	unwritten       bool
}

func xfsExtent(b []byte) xfsExt {
	be := binary.BigEndian
	l0, l1 := be.Uint64(b), be.Uint64(b[8:])
	return xfsExt{off: l0 >> 9 & (1<<54 - 1), fsb: (l0&0x1FF)<<43 | l1>>21, count: l1 & 0x1FFFFF, unwritten: l0>>63 != 0}
}

// extents returns a fork's extents in order of their place in the file.
func (f *xfsFS) extents(n uint64, fork []byte, format byte, count uint64) ([]xfsExt, error) {
	var out []xfsExt
	switch format {
	case xfsFmtExtents:
		count = min(count, uint64(len(fork)/16))
		for i := uint64(0); i < count; i++ {
			out = append(out, xfsExtent(fork[i*16:]))
		}
	case xfsFmtBtree:
		if len(fork) < 4 {
			return nil, fmt.Errorf("inode %d: data map root is too small", n)
		}
		be := binary.BigEndian
		level, recs := int(be.Uint16(fork)), int(be.Uint16(fork[2:]))
		maxr := (len(fork) - 4) / 16
		if recs > maxr || level == 0 || level > 10 {
			return nil, fmt.Errorf("inode %d: data map root is not valid", n)
		}
		seen := map[uint64]bool{}
		for i := 0; i < recs; i++ {
			if err := f.bmapBlock(n, be.Uint64(fork[4+maxr*8+i*8:]), level-1, seen, &out); err != nil {
				return out, err
			}
		}
	default:
		return nil, nil
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].off < out[j].off })
	return out, nil
}

func (f *xfsFS) bmapBlock(n, fsb uint64, level int, seen map[uint64]bool, out *[]xfsExt) error {
	if seen[fsb] || len(seen) > 1<<16 {
		return fmt.Errorf("inode %d: data map has a loop or is too large", n)
	}
	seen[fsb] = true
	at, ok := f.fsbByte(fsb)
	if !ok {
		return fmt.Errorf("inode %d: data map block %d is outside the volume", n, fsb)
	}
	b, err := readAt(f.r, at, int(f.block))
	if err != nil {
		return err
	}
	be := binary.BigEndian
	hdr := 24
	if m := string(b[:4]); m == "BMA3" {
		hdr = 72
	} else if m != "BMAP" {
		return fmt.Errorf("inode %d: data map block %d has no signature", n, fsb)
	}
	if int(be.Uint16(b[4:])) != level {
		return fmt.Errorf("inode %d: data map block %d is at the wrong level", n, fsb)
	}
	recs := int(be.Uint16(b[6:]))
	maxr := (len(b) - hdr) / 16
	if recs > maxr {
		return fmt.Errorf("inode %d: data map block %d claims too many records", n, fsb)
	}
	for i := 0; i < recs; i++ {
		if level == 0 {
			if len(*out) >= xfsMaxExtents {
				return fmt.Errorf("inode %d: more than %d extents", n, xfsMaxExtents)
			}
			*out = append(*out, xfsExtent(b[hdr+i*16:]))
			continue
		}
		if err := f.bmapBlock(n, be.Uint64(b[hdr+maxr*8+i*8:]), level-1, seen, out); err != nil {
			return err
		}
	}
	return nil
}

// segs turns extents into the byte runs of the first limit bytes.
func (f *xfsFS) segs(n uint64, exts []xfsExt, limit int64) ([]dataSeg, error) {
	var segs []dataSeg
	pos := int64(0)
	for _, e := range exts {
		if pos >= limit {
			break
		}
		start := int64(e.off) * f.block
		if start < pos {
			return nil, fmt.Errorf("inode %d: extents overlap", n)
		}
		if start > pos {
			segs = append(segs, dataSeg{-1, min(start, limit) - pos})
			pos = min(start, limit)
			if pos >= limit {
				break
			}
		}
		at, ok := f.fsbByte(e.fsb)
		ln := int64(e.count) * f.block
		if !ok || at+ln > f.size {
			return nil, fmt.Errorf("inode %d: an extent lies outside the volume", n)
		}
		ln = min(ln, limit-pos)
		if e.unwritten {
			at = -1 // allocated, never written: reads as zeros
		}
		segs = append(segs, dataSeg{at, ln})
		pos += ln
	}
	if pos < limit {
		segs = append(segs, dataSeg{-1, limit - pos})
	}
	return segs, nil
}

// data returns the first limit bytes of a file's data.
func (f *xfsFS) data(in *xfsInode, limit int64) (io.Reader, int64, error) {
	n := min(in.size, limit)
	switch in.format {
	case xfsFmtLocal:
		if n > int64(len(in.dfork)) {
			return nil, 0, fmt.Errorf("inode %d: inline data is larger than its space", in.n)
		}
		return bytes.NewReader(in.dfork[:n]), n, nil
	case xfsFmtExtents, xfsFmtBtree:
		exts, err := f.extents(in.n, in.dfork, in.format, in.nextents)
		if err != nil {
			return nil, 0, err
		}
		segs, err := f.segs(in.n, exts, n)
		if err != nil {
			return nil, 0, err
		}
		return &segReader{r: f.r, segs: segs}, n, nil
	}
	return nil, 0, fmt.Errorf("inode %d: data in format %d is not read", in.n, in.format)
}

func xfsType(mode uint16) string { return extType(mode) }

// target returns a symbolic link's target.
func (f *xfsFS) target(in *xfsInode) string {
	if in.mode&extModeType != extModeLink || in.size <= 0 || in.size > 4096 {
		return ""
	}
	if in.format == xfsFmtLocal {
		if in.size > int64(len(in.dfork)) {
			return ""
		}
		return strings.ToValidUTF8(string(in.dfork[:in.size]), "?")
	}
	exts, err := f.extents(in.n, in.dfork, in.format, in.nextents)
	if err != nil {
		return ""
	}
	var out []byte
	for _, e := range exts {
		at, ok := f.fsbByte(e.fsb)
		if !ok {
			return ""
		}
		for i := uint64(0); i < e.count && int64(len(out)) < in.size; i++ {
			b, err := readAt(f.r, at+int64(i)*f.block, int(f.block))
			if err != nil {
				return ""
			}
			if f.v5 {
				if string(b[:4]) != "XSLM" {
					return ""
				}
				b = b[56:]
			}
			out = append(out, b...)
		}
	}
	if int64(len(out)) < in.size {
		return ""
	}
	return strings.ToValidUTF8(string(out[:in.size]), "?")
}

// ---- directories ----

type xfsDirent struct {
	name    string
	ino     uint64
	ftype   byte
	offset  int64 // byte offset in the directory's data
	deleted bool
	partIno bool // deleted, and only the low 32 bits of the inode number survive
}

var xfsFtypeMode = map[byte]uint16{1: 0x8000, 2: 0x4000, 3: 0x2000, 4: 0x6000, 5: 0x1000, 6: 0xC000, 7: 0xA000}

func (f *xfsFS) dirents(dir *xfsInode) ([]xfsDirent, error) {
	switch dir.format {
	case xfsFmtLocal:
		return f.shortDir(dir)
	case xfsFmtExtents, xfsFmtBtree:
	default:
		return nil, fmt.Errorf("directory inode %d is in format %d", dir.n, dir.format)
	}
	exts, err := f.extents(dir.n, dir.dfork, dir.format, dir.nextents)
	if err != nil {
		return nil, err
	}
	var out []xfsDirent
	var firstErr error
	per := uint64(f.dirblk / f.block)
	for _, e := range exts {
		at, ok := f.fsbByte(e.fsb)
		if !ok || at+int64(e.count)*f.block > f.size {
			firstErr = fmt.Errorf("directory inode %d: an extent lies outside the volume", dir.n)
			continue
		}
		for i := uint64(0); i+per <= e.count; i += per {
			logical := int64(e.off+i) * f.block
			if logical >= xfsDirLeafOffset {
				break
			}
			b, err := readAt(f.r, at+int64(i)*f.block, int(f.dirblk))
			if err != nil {
				firstErr = err
				break
			}
			out = f.dataBlock(b, logical, out)
			if len(out) > MaxListing*4 {
				return out, fmt.Errorf("directory inode %d has too many entries", dir.n)
			}
		}
	}
	return out, firstErr
}

func (f *xfsFS) entrySize(namelen int) int {
	n := 8 + 1 + namelen + 2
	if f.ftype {
		n++
	}
	return (n + 7) &^ 7
}

// dataBlock reads the names in one directory data block, deleted ones in
// its free space included.
func (f *xfsFS) dataBlock(b []byte, logical int64, out []xfsDirent) []xfsDirent {
	be := binary.BigEndian
	hdr, end := 0, len(b)
	switch string(b[:4]) {
	case "XD2B", "XD2D":
		hdr = 16
	case "XDB3", "XDD3":
		hdr = 64
	default:
		return out
	}
	if m := string(b[:4]); m == "XD2B" || m == "XDB3" {
		// A single-block directory: its hash index and tail fill the end.
		count := int(be.Uint32(b[len(b)-8:]))
		if count < 0 || 8+count*8 > len(b)-hdr {
			return out
		}
		end = len(b) - 8 - count*8
	}
	for p := hdr; p+8 <= end; {
		if be.Uint16(b[p:]) == 0xFFFF {
			ln := int(be.Uint16(b[p+2:]))
			if ln < 8 || ln%8 != 0 || p+ln > end {
				return out
			}
			out = f.carve(b, p, p+ln, logical, out)
			p += ln
			continue
		}
		d, size, ok := f.parseDirent(b, p, end, false)
		if !ok {
			return out
		}
		d.offset = logical + int64(p)
		out = append(out, d)
		p += size
	}
	return out
}

func (f *xfsFS) parseDirent(b []byte, p, end int, deleted bool) (xfsDirent, int, bool) {
	be := binary.BigEndian
	if p+12 > end {
		return xfsDirent{}, 0, false
	}
	nl := int(b[p+8])
	size := f.entrySize(nl)
	if nl == 0 || p+size > end {
		return xfsDirent{}, 0, false
	}
	name := b[p+9 : p+9+nl]
	if !plausibleExtName(name) {
		return xfsDirent{}, 0, false
	}
	d := xfsDirent{name: string(name), ino: be.Uint64(b[p:])}
	if f.ftype {
		d.ftype = b[p+9+nl]
		if d.ftype > 7 {
			return xfsDirent{}, 0, false
		}
	}
	tag := int(be.Uint16(b[p+size-2:]))
	if !deleted && tag != p {
		return xfsDirent{}, 0, false
	}
	return d, size, true
}

// carve looks for deleted names in a free region of a directory block.
// The region's first entry lost the top half of its inode number to the
// free-space marker; entries after it, freed in turn and merged into the
// region, keep theirs.
func (f *xfsFS) carve(b []byte, start, end int, logical int64, out []xfsDirent) []xfsDirent {
	be := binary.BigEndian
	for q := start; q+12 <= end; {
		d, size, ok := f.parseDirent(b, q, end, true)
		if ok {
			tag := int(be.Uint16(b[q+size-2:]))
			// The tag still names the entry's own place, unless the free
			// region's tag, at its end, overwrote it.
			if tag != q && !(q+size == end && tag == start) {
				ok = false
			}
		}
		if !ok {
			q += 8
			continue
		}
		if q == start || be.Uint16(b[q:]) == 0xFFFF {
			d.ino &= 0xFFFFFFFF
			d.partIno = f.inoBits > 32
		}
		if d.name != "." && d.name != ".." && d.ino != 0 {
			d.offset, d.deleted = logical+int64(q), true
			out = append(out, d)
		}
		q += size
	}
	return out
}

// shortDir reads a directory small enough to be held in its inode.
func (f *xfsFS) shortDir(dir *xfsInode) ([]xfsDirent, error) {
	b := dir.dfork
	be := binary.BigEndian
	if len(b) < 6 {
		return nil, fmt.Errorf("directory inode %d is too small", dir.n)
	}
	count, i8 := int(b[0]), b[1] != 0
	inoLen := 4
	if i8 {
		count, inoLen = int(b[1]), 8
	}
	readIno := func(p int) uint64 {
		if i8 {
			return be.Uint64(b[p:])
		}
		return uint64(be.Uint32(b[p:]))
	}
	p := 2 + inoLen
	if p > len(b) {
		return nil, fmt.Errorf("directory inode %d is damaged", dir.n)
	}
	out := []xfsDirent{{name: "..", ino: readIno(2)}}
	for k := 0; k < count; k++ {
		if p+3 > len(b) {
			return out, fmt.Errorf("directory inode %d: an entry runs past the inode", dir.n)
		}
		nl := int(b[p])
		size := 3 + nl + inoLen
		if f.ftype {
			size++
		}
		if nl == 0 || p+size > len(b) {
			return out, fmt.Errorf("directory inode %d: an entry runs past the inode", dir.n)
		}
		d := xfsDirent{name: string(b[p+3 : p+3+nl]), offset: int64(be.Uint16(b[p+1:]))}
		q := p + 3 + nl
		if f.ftype {
			d.ftype = b[q]
			q++
		}
		d.ino = readIno(q)
		out = append(out, d)
		p += size
	}
	return out, nil
}

// entry builds the ExtEntry for a name.
func (f *xfsFS) entry(dir uint64, path string, d xfsDirent) (ExtEntry, *xfsInode) {
	e := ExtEntry{Path: path, Inode: d.ino, Dir: dir, DirOffset: d.offset, Deleted: d.deleted, Type: "unknown"}
	if m, ok := xfsFtypeMode[d.ftype]; ok {
		e.Type, e.IsDir = extType(m), m == extModeDir
	}
	if d.partIno {
		// The inode the name had cannot be told from others with the same
		// low half: no times belong to it.
		e.InodeReused = true
		return e, nil
	}
	in, err := f.inode(d.ino)
	if err != nil {
		if d.deleted {
			e.InodeReused = true // the inode's block now holds something else
		}
		return e, nil
	}
	if d.deleted {
		if in.mode != 0 {
			e.InodeReused = true
			return e, nil
		}
		// A freed inode: its mode, size and map are gone, its times stay.
		e.InodeFree = true
		e.Modified, e.Accessed, e.Changed, e.Born = in.mtime, in.atime, in.ctime, in.crtime
		return e, nil
	}
	f.fill(&e, in)
	return e, in
}

func (f *xfsFS) fill(e *ExtEntry, in *xfsInode) {
	e.Type, e.IsDir = extType(in.mode), in.mode&extModeType == extModeDir
	e.Size, e.Mode, e.UID, e.GID = in.size, in.mode, in.uid, in.gid
	e.Links = uint16(min(in.nlink, 0xFFFF))
	e.Modified, e.Accessed, e.Changed, e.Born = in.mtime, in.atime, in.ctime, in.crtime
	if e.IsDir {
		e.Size = 0
	}
	e.Target = f.target(in)
	e.Xattrs, e.XattrErr = f.xattrs(in)
}

// WalkXFS calls fn for every name in an XFS volume that starts at the
// beginning of r, deleted ones found in directory free space included,
// directories before their contents, then for every inode no name leads
// to.
func WalkXFS(r io.ReaderAt, size int64, fn func(ExtEntry) error) error {
	f, err := openXFS(r, 0, size)
	if err != nil {
		return err
	}
	root, err := f.inode(f.rootino)
	if err != nil {
		return err
	}
	named := map[uint64]bool{f.rootino: true}
	var firstErr error
	var walk func(path string, dir *xfsInode, depth int) error
	walk = func(path string, dir *xfsInode, depth int) error {
		if depth > extMaxDepth {
			return nil
		}
		list, err := f.dirents(dir)
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("%s: %v", path, err)
		}
		for _, d := range list {
			if d.name == "." || d.name == ".." {
				continue
			}
			e, in := f.entry(dir.n, join(path, strings.ToValidUTF8(d.name, "?")), d)
			switch {
			case !d.deleted:
				if named[d.ino] && e.IsDir {
					continue // a directory reached twice: damage
				}
				named[d.ino] = true
			case !e.InodeReused:
				named[d.ino] = true // a deleted name whose inode is still free
			}
			if err := fn(e); err != nil {
				return err
			}
			if e.IsDir && !e.Deleted && in != nil {
				if err := walk(e.Path, in, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk("/", root, 0); err != nil {
		return err
	}
	if err := f.unnamed(named, fn); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// ---- inodes no name leads to ----

// agi returns an allocation group's inode header.
func (f *xfsFS) agi(ag uint32) ([]byte, error) {
	b, err := readAt(f.r, int64(ag)*int64(f.agblocks)*f.block+2*f.sect, int(f.sect))
	if err != nil {
		return nil, err
	}
	if string(b[:4]) != "XAGI" {
		return nil, fmt.Errorf("allocation group %d has no inode header", ag)
	}
	return b, nil
}

func (f *xfsFS) agIno(ag uint32, agino uint32) uint64 {
	return uint64(ag)<<(f.agblklog+f.inopblog) | uint64(agino)
}

// unlinked returns the inodes the volume lists as deleted while open: each
// allocation group keeps them in 64 lists, chained through the inodes.
func (f *xfsFS) unlinked() (map[uint64]bool, error) {
	out := map[uint64]bool{}
	var firstErr error
	be := binary.BigEndian
	for ag := uint32(0); ag < f.agcount; ag++ {
		b, err := f.agi(ag)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for k := 0; k < 64 && 40+k*4+4 <= len(b); k++ {
			for agino, steps := be.Uint32(b[40+k*4:]), 0; agino != xfsNullAgino && steps < extOrphanMax; steps++ {
				n := f.agIno(ag, agino)
				if out[n] {
					break
				}
				in, err := f.inode(n)
				if err != nil {
					if firstErr == nil {
						firstErr = err
					}
					break
				}
				out[n] = true
				agino = in.nextUnlinked
			}
		}
	}
	return out, firstErr
}

type xfsChunk struct {
	start uint32 // first inode of the chunk, in the group
	free  uint64 // a bit per inode: free
	holes uint16 // sparse chunks: a bit per four inodes not allocated
}

// chunks returns an allocation group's inode chunks from its inode B-tree.
func (f *xfsFS) chunks(ag uint32) ([]xfsChunk, error) {
	b, err := f.agi(ag)
	if err != nil {
		return nil, err
	}
	be := binary.BigEndian
	var out []xfsChunk
	seen := map[uint32]bool{}
	var visit func(agb uint32, level int) error
	visit = func(agb uint32, level int) error {
		if seen[agb] || len(seen) > 1<<16 || agb >= f.agblocks {
			return fmt.Errorf("allocation group %d: inode B-tree is damaged", ag)
		}
		seen[agb] = true
		blk, err := readAt(f.r, (int64(ag)*int64(f.agblocks)+int64(agb))*f.block, int(f.block))
		if err != nil {
			return err
		}
		hdr := 16
		if m := string(blk[:4]); m == "IAB3" {
			hdr = 56
		} else if m != "IABT" {
			return fmt.Errorf("allocation group %d: inode B-tree block %d has no signature", ag, agb)
		}
		if int(be.Uint16(blk[4:])) != level {
			return fmt.Errorf("allocation group %d: inode B-tree block %d is at the wrong level", ag, agb)
		}
		recs := int(be.Uint16(blk[6:]))
		if level == 0 {
			if recs > (len(blk)-hdr)/16 {
				return fmt.Errorf("allocation group %d: inode B-tree block %d claims too many records", ag, agb)
			}
			for i := 0; i < recs; i++ {
				r := blk[hdr+i*16:]
				c := xfsChunk{start: be.Uint32(r), free: be.Uint64(r[8:])}
				if f.sparse {
					c.holes = be.Uint16(r[4:])
				}
				out = append(out, c)
			}
			return nil
		}
		maxr := (len(blk) - hdr) / 8
		if recs > maxr {
			return fmt.Errorf("allocation group %d: inode B-tree block %d claims too many records", ag, agb)
		}
		for i := 0; i < recs; i++ {
			if err := visit(be.Uint32(blk[hdr+maxr*4+i*4:]), level-1); err != nil {
				return err
			}
		}
		return nil
	}
	level := int(be.Uint32(b[24:]))
	if level < 1 || level > 10 {
		return nil, fmt.Errorf("allocation group %d: inode B-tree depth %d is not valid", ag, level)
	}
	err = visit(be.Uint32(b[20:]), level-1)
	return out, err
}

// unnamed calls fn for every inode no name leads to, as ExtEntry does for
// ext: deleted while open, in use with no name, and deleted with no name
// left (its times only: XFS clears the rest).
func (f *xfsFS) unnamed(named map[uint64]bool, fn func(ExtEntry) error) error {
	open, firstErr := f.unlinked()
	scanned := 0
	for ag := uint32(0); ag < f.agcount; ag++ {
		cs, err := f.chunks(ag)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		for _, c := range cs {
			if scanned += 64; scanned > extScanMaxInodes {
				return fmt.Errorf("more than %d inodes; the rest were not looked at for files with no name", extScanMaxInodes)
			}
			for i := uint32(0); i < 64; i++ {
				if c.holes&(1<<(i/4)) != 0 {
					continue
				}
				n := f.agIno(ag, c.start+i)
				if named[n] || f.specialIno[n] || n == f.rootino {
					continue
				}
				in, err := f.inode(n)
				if err != nil {
					continue
				}
				if in.flags2&xfsFlag2Metadata != 0 {
					continue // the volume's own metadata
				}
				free := c.free&(1<<i) != 0
				e := ExtEntry{Inode: n, Path: fmt.Sprintf("/<unnamed inode %d>", n), Type: "unknown"}
				switch {
				case !free && in.mode != 0 && in.nlink == 0:
					f.fill(&e, in)
					e.Orphan = "deleted while open"
					if open[n] {
						e.Orphan += " (on the unlinked list)"
						e.Path = "/" + OrphanDir + "/inode " + strconv.FormatUint(n, 10)
					}
				case !free && in.mode != 0:
					f.fill(&e, in)
					e.Orphan = "in use, no name"
				case free && in.mode == 0 && (in.ctime.Valid || in.mtime.Valid):
					e.Orphan, e.InodeFree = "deleted, no name", true
					e.Modified, e.Accessed, e.Changed, e.Born = in.mtime, in.atime, in.ctime, in.crtime
				default:
					continue
				}
				if err := fn(e); err != nil {
					return err
				}
			}
		}
	}
	return firstErr
}

// ---- the FS interface ----

type xfsView struct {
	f          *xfsFS
	orphanOnce sync.Once
	orphans    []Entry
}

func (v *xfsView) Describe() string {
	f := v.f
	s := f.kind() + " volume"
	if f.label != "" {
		s += fmt.Sprintf(" %q", f.label)
	}
	u := f.uuid
	return s + fmt.Sprintf(", UUID %x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

func (v *xfsView) Close() {}

func (v *xfsView) lookup(parts []string) (*xfsInode, string, error) {
	in, err := v.f.inode(v.f.rootino)
	if err != nil {
		return nil, "", err
	}
	path := "/"
	for _, p := range parts {
		if in.mode&extModeType != extModeDir {
			return nil, "", fmt.Errorf("%s is not a directory", path)
		}
		list, _ := v.f.dirents(in)
		var next uint64
		for _, d := range list {
			if !d.deleted && d.name == p {
				next = d.ino
				break
			}
		}
		if next == 0 {
			return nil, "", fmt.Errorf("%s: no such file or directory", join(path, p))
		}
		if in, err = v.f.inode(next); err != nil {
			return nil, "", err
		}
		path = join(path, p)
	}
	return in, path, nil
}

func (v *xfsView) orphanEntries() []Entry {
	v.orphanOnce.Do(func() {
		list, _ := v.f.unlinked()
		ns := make([]uint64, 0, len(list))
		for n := range list {
			ns = append(ns, n)
		}
		sort.Slice(ns, func(i, j int) bool { return ns[i] < ns[j] })
		for _, n := range ns {
			in, err := v.f.inode(n)
			if err != nil || in.mode == 0 || in.nlink != 0 {
				continue
			}
			name := "inode " + strconv.FormatUint(n, 10)
			x := Entry{Name: name, Path: "/" + OrphanDir + "/" + name, IsDir: in.mode&extModeType == extModeDir, Size: in.size,
				Modified: unixNano(in.mtime), Accessed: unixNano(in.atime), Changed: unixNano(in.ctime), Born: unixNano(in.crtime),
				Note: "deleted while still open (on the unlinked list); " + extType(in.mode)}
			if x.IsDir {
				x.Size = 0
			}
			v.orphans = append(v.orphans, x)
		}
	})
	return v.orphans
}

func (v *xfsView) List(path string) ([]Entry, error) {
	_, parts, err := clean(path)
	if err != nil {
		return nil, err
	}
	if len(parts) >= 1 && parts[0] == OrphanDir {
		if len(parts) > 1 {
			return nil, fmt.Errorf("%s is a file", path)
		}
		return v.orphanEntries(), nil
	}
	dir, dpath, err := v.lookup(parts)
	if err != nil {
		return nil, err
	}
	if dir.mode&extModeType != extModeDir {
		return nil, fmt.Errorf("%s is a file", path)
	}
	list, _ := v.f.dirents(dir)
	var out []Entry
	for _, d := range list {
		if d.deleted || d.name == "." || d.name == ".." {
			continue
		}
		e, _ := v.f.entry(dir.n, join(dpath, d.name), d)
		x := Entry{Name: d.name, Path: e.Path, IsDir: e.IsDir, Size: e.Size,
			Modified: unixNano(e.Modified), Accessed: unixNano(e.Accessed), Changed: unixNano(e.Changed), Born: unixNano(e.Born)}
		switch e.Type {
		case "file", "directory":
			if u := ExtOrigin(e.Xattrs); u != "" {
				x.Note = "downloaded from " + u
			}
		case "symbolic link":
			x.Note = "symbolic link to " + e.Target
		default:
			x.Note = e.Type
		}
		out = append(out, x)
		if len(out) >= MaxListing {
			break
		}
	}
	if len(parts) == 0 {
		if o := v.orphanEntries(); len(o) > 0 {
			out = append(out, Entry{Name: OrphanDir, Path: "/" + OrphanDir, IsDir: true,
				Note: fmt.Sprintf("%d files deleted while a program still had them open; their data is intact", len(o))})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (v *xfsView) Open(path string) (io.Reader, int64, error) {
	_, parts, err := clean(path)
	if err != nil {
		return nil, 0, err
	}
	if len(parts) == 0 {
		return nil, 0, errors.New("the root is a directory")
	}
	var in *xfsInode
	full := "/" + strings.Join(parts, "/")
	if rest, ok := strings.CutPrefix(full, "/"+OrphanDir+"/inode "); ok {
		found := false
		for _, e := range v.orphanEntries() {
			if e.Path == full {
				found = true
			}
		}
		n, perr := strconv.ParseUint(rest, 10, 64)
		if !found || perr != nil {
			return nil, 0, fmt.Errorf("%s: no such file", path)
		}
		in, err = v.f.inode(n)
	} else {
		in, _, err = v.lookup(parts)
	}
	if err != nil {
		return nil, 0, err
	}
	switch in.mode & extModeType {
	case extModeFile:
	case extModeDir:
		return nil, 0, fmt.Errorf("%s is a directory", path)
	case extModeLink:
		return nil, 0, fmt.Errorf("%s is a symbolic link to %s; links are not followed", path, v.f.target(in))
	default:
		return nil, 0, fmt.Errorf("%s is a %s, which has no content", path, extType(in.mode))
	}
	r, n, err := v.f.data(in, in.size)
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %v", path, err)
	}
	return r, n, nil
}

func openXFSView(r io.ReaderAt, off, size int64) (FS, error) {
	f, err := openXFS(r, off, size)
	if err != nil {
		return nil, err
	}
	return &xfsView{f: f}, nil
}

// XFSVolumes returns the XFS volumes an opened image holds, described as
// ExtVolumes with Kind "XFS (version N)".
func XFSVolumes(fsys FS) []ExtVolume {
	vol := func(v *xfsView, where string) ExtVolume {
		u := v.f.uuid
		return ExtVolume{Where: where, Describe: v.Describe(), Kind: v.f.kind(), Label: v.f.label, R: v.f.r, Size: v.f.size,
			UUID: fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])}
	}
	switch v := fsys.(type) {
	case *xfsView:
		return []ExtVolume{vol(v, "/")}
	case *disk:
		var out []ExtVolume
		for _, p := range v.parts {
			if xv, ok := p.fs.(*xfsView); ok {
				out = append(out, vol(xv, fmt.Sprintf("/p%d", p.index)))
			}
		}
		return out
	case vdiskFS:
		return XFSVolumes(v.FS)
	case ewfFS:
		return XFSVolumes(v.FS)
	}
	return nil
}

// IsXFS reports whether v is an XFS volume.
func (v ExtVolume) IsXFS() bool { return strings.HasPrefix(v.Kind, "XFS") }
