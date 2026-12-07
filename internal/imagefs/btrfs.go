package imagefs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"sort"
	"strings"
	"time"
)

// Btrfs, the default file system of Fedora (since 33), openSUSE and SUSE
// Linux Enterprise, and common on NAS boxes (Synology, some QNAP). Written
// from the Btrfs on-disk format documentation (btrfs.readthedocs.io) and
// the kernel's uapi/linux/btrfs_tree.h. Everything on disk is little-endian.
//
// Everything is a B-tree of keyed items: (object id, type, offset). The
// root tree lists the other trees; each subvolume (a separately mountable
// file tree, and every snapshot) is a tree of its own, whose inodes,
// names, attributes and data maps are items in it. Addresses in the trees
// are logical: the chunk tree maps them to places on the devices.
//
// What a deleted file leaves: Btrfs never changes metadata in place. A
// change writes the changed tree blocks to new places, and the old copies
// stay until their space is reused. So a deleted file's name, its inode
// (times, size, owner) and its data map survive in old copies of the tree
// for a while, and are found by reading every tree block in the metadata
// space (btrfsold.go).
//
// Read from one device only: a volume spread over several (RAID 0, 10, 5
// or 6, or "single" over more than one) cannot be read from one image.
// Not read: the log tree (changes made durable by fsync since the last
// commit, replayed by the kernel at the next mount), encrypted files, and
// extent-tree-v2 and RAID stripe tree volumes.

const (
	btrfsSuperOff  = 0x10000
	btrfsMagic     = "_BHRfS_M"
	btrfsHeader    = 101
	btrfsItemSize  = 25
	btrfsPtrSize   = 33
	btrfsMaxLevel  = 8
	btrfsCacheMax  = 4096
	btrfsMaxStripe = 16

	btrfsFirstFree   = 256
	btrfsLastFree    = ^uint64(0) - 256
	btrfsFSTree      = 5
	btrfsOrphanObj   = ^uint64(0) - 4 // -5
	btrfsEmptySubvol = 2

	btrfsInodeItem   = 1
	btrfsInodeRef    = 12
	btrfsInodeExtref = 13
	btrfsXattrItem   = 24
	btrfsOrphanItem  = 48
	btrfsDirItem     = 84
	btrfsDirIndex    = 96
	btrfsExtentData  = 108
	btrfsRootItem    = 132
	btrfsRootBackref = 144
	btrfsRootRef     = 156
	btrfsChunkItem   = 228

	btrfsBGData     = 1
	btrfsBGSystem   = 2
	btrfsBGMetadata = 4
	btrfsRAID0      = 1 << 3
	btrfsRAID10     = 1 << 6
	btrfsRAID5      = 1 << 7
	btrfsRAID6      = 1 << 8

	btrfsIncompatMetadataUUID = 1 << 10
	btrfsIncompatExtentTreeV2 = 1 << 13
	btrfsIncompatStripeTree   = 1 << 14

	btrfsCsumCRC32C = 0
)

var btrfsCastagnoli = crc32.MakeTable(crc32.Castagnoli)

type btrfsKey struct {
	obj uint64
	typ byte
	off uint64
}

func (a btrfsKey) less(b btrfsKey) bool {
	if a.obj != b.obj {
		return a.obj < b.obj
	}
	if a.typ != b.typ {
		return a.typ < b.typ
	}
	return a.off < b.off
}

func btrfsReadKey(b []byte) btrfsKey {
	le := binary.LittleEndian
	return btrfsKey{le.Uint64(b), b[8], le.Uint64(b[9:])}
}

type btrfsChunk struct {
	logical, length, typ uint64
	phys                 int64 // where it starts on this device; -1: not on this device in a readable form
	why                  string
}

type btrfsSubvol struct {
	id         uint64
	root       uint64 // logical address of the tree's root block
	level      byte
	dirid      uint64
	flags      uint64
	uuid       [16]byte
	parentUUID [16]byte
	otransid   uint64
	otime      ExtTime
	ctime      ExtTime
	parent     uint64 // the tree that names it (from its back reference), 0 for the top level
	parentDir  uint64
	name       string
}

func (s *btrfsSubvol) snapshot() bool { return s.parentUUID != [16]byte{} }
func (s *btrfsSubvol) readOnly() bool { return s.flags&1 != 0 }

type btrfsFS struct {
	r          io.ReaderAt
	size       int64
	sb         []byte
	fsid       [16]byte
	metaFSID   [16]byte
	devid      uint64
	devTotal   uint64
	generation uint64
	sector     int
	nodesize   int
	csumType   uint16
	incompat   uint64
	label      string
	numDevices uint64
	logRoot    uint64
	chunks     []btrfsChunk // sorted by logical address
	rootTree   uint64
	rootLevel  byte
	subvols    map[uint64]*btrfsSubvol
	cache      map[uint64][]byte
	unreadable int // chunks not readable from this device
}

func btrfsSuper(r io.ReaderAt, off int64) ([]byte, error) {
	sb, err := readAt(r, off, 4096)
	if err != nil {
		return nil, err
	}
	if string(sb[0x40:0x48]) != btrfsMagic || binary.LittleEndian.Uint64(sb[0x30:]) != uint64(off) {
		return nil, errors.New("no Btrfs superblock")
	}
	return sb, nil
}

func openBtrfs(r io.ReaderAt, off, size int64) (*btrfsFS, error) {
	if off != 0 {
		r = &shifted{r, off}
		size -= off
	}
	sb, err := btrfsSuper(r, btrfsSuperOff)
	if err != nil {
		// The primary copy damaged: the kernel will not mount it either,
		// but btrfs-progs reads the copies at 64 MiB and 256 GiB.
		for _, m := range []int64{64 << 20, 256 << 30} {
			if m+4096 <= size {
				if sb, err = btrfsSuper(r, m); err == nil {
					break
				}
			}
		}
		if err != nil {
			return nil, err
		}
	}
	le := binary.LittleEndian
	f := &btrfsFS{r: r, size: size, sb: sb, cache: map[uint64][]byte{}, subvols: map[uint64]*btrfsSubvol{}}
	copy(f.fsid[:], sb[0x20:])
	f.metaFSID = f.fsid
	f.generation = le.Uint64(sb[0x48:])
	f.rootTree, f.rootLevel = le.Uint64(sb[0x50:]), sb[0xc6]
	f.logRoot = le.Uint64(sb[0x60:])
	f.numDevices = le.Uint64(sb[0x88:])
	f.sector, f.nodesize = int(le.Uint32(sb[0x90:])), int(le.Uint32(sb[0x94:]))
	f.incompat = le.Uint64(sb[0xbc:])
	f.csumType = le.Uint16(sb[0xc4:])
	f.devid, f.devTotal = le.Uint64(sb[0xc9:]), le.Uint64(sb[0xc9+8:])
	f.label = cstr(sb[0x12b : 0x12b+256])
	if f.incompat&btrfsIncompatMetadataUUID != 0 {
		copy(f.metaFSID[:], sb[0x23b:])
	}
	pow2 := func(n int) bool { return n >= 4096 && n <= 65536 && n&(n-1) == 0 }
	switch {
	case !pow2(f.sector) || !pow2(f.nodesize) || f.nodesize < f.sector:
		return nil, fmt.Errorf("Btrfs sector size %d or node size %d is not valid", f.sector, f.nodesize)
	case f.incompat&(btrfsIncompatExtentTreeV2|btrfsIncompatStripeTree) != 0:
		return nil, errors.New("Btrfs volumes with the experimental extent tree v2 or RAID stripe tree are not read")
	}
	if err := f.readChunks(); err != nil {
		return nil, err
	}
	if err := f.readSubvols(); err != nil {
		return nil, err
	}
	if f.subvols[btrfsFSTree] == nil {
		return nil, errors.New("Btrfs top-level subvolume not found")
	}
	return f, nil
}

func (f *btrfsFS) kind() string { return "Btrfs" }

// addChunk records one chunk, at its place on this device if it can be
// read from here.
func (f *btrfsFS) addChunk(logical uint64, c []byte) error {
	le := binary.LittleEndian
	if len(c) < 48 {
		return errors.New("Btrfs chunk item is too short")
	}
	ch := btrfsChunk{logical: logical, length: le.Uint64(c), typ: le.Uint64(c[24:]), phys: -1}
	n := int(le.Uint16(c[44:]))
	if n == 0 || n > btrfsMaxStripe || 48+n*32 > len(c) {
		return errors.New("Btrfs chunk item has an invalid number of stripes")
	}
	if ch.length == 0 || ch.length > 1<<40 {
		return errors.New("Btrfs chunk has an invalid length")
	}
	if ch.typ&(btrfsRAID0|btrfsRAID10|btrfsRAID5|btrfsRAID6) != 0 && n > 1 {
		ch.why = "striped over several devices"
	} else {
		for i := 0; i < n; i++ {
			s := c[48+i*32:]
			if le.Uint64(s) == f.devid {
				ch.phys = int64(le.Uint64(s[8:]))
				break
			}
		}
		if ch.phys < 0 {
			ch.why = "on another device"
		}
	}
	if ch.phys < 0 {
		f.unreadable++
	}
	for _, o := range f.chunks {
		if o.logical == ch.logical {
			return nil
		}
	}
	f.chunks = append(f.chunks, ch)
	sort.Slice(f.chunks, func(i, j int) bool { return f.chunks[i].logical < f.chunks[j].logical })
	return nil
}

func (f *btrfsFS) readChunks() error {
	le := binary.LittleEndian
	n := int(le.Uint32(f.sb[0xa0:]))
	if n > 2048 {
		return errors.New("Btrfs system chunk array is too large")
	}
	arr := f.sb[0x32b : 0x32b+n]
	for p := 0; p+17 <= len(arr); {
		k := btrfsReadKey(arr[p:])
		p += 17
		if k.typ != btrfsChunkItem || p+48 > len(arr) {
			return errors.New("Btrfs system chunk array is damaged")
		}
		ns := int(le.Uint16(arr[p+44:]))
		size := 48 + ns*32
		if p+size > len(arr) {
			return errors.New("Btrfs system chunk array is damaged")
		}
		if err := f.addChunk(k.off, arr[p:p+size]); err != nil {
			return err
		}
		p += size
	}
	chunkRoot, level := le.Uint64(f.sb[0x58:]), f.sb[0xc7]
	return f.iterate(chunkRoot, level, btrfsKey{256, btrfsChunkItem, 0}, func(k btrfsKey, d []byte) bool {
		if k.typ == btrfsChunkItem {
			f.addChunk(k.off, d)
		}
		return true
	})
}

func (f *btrfsFS) chunkAt(logical uint64) *btrfsChunk {
	i := sort.Search(len(f.chunks), func(i int) bool { return f.chunks[i].logical+f.chunks[i].length > logical })
	if i < len(f.chunks) && f.chunks[i].logical <= logical {
		return &f.chunks[i]
	}
	return nil
}

// phys returns where a logical address is on this device, and how many
// bytes from there are in the same chunk.
func (f *btrfsFS) phys(logical uint64) (int64, uint64, error) {
	c := f.chunkAt(logical)
	if c == nil {
		return 0, 0, fmt.Errorf("logical address %d is in no chunk", logical)
	}
	if c.phys < 0 {
		return 0, 0, fmt.Errorf("logical address %d is in a chunk %s", logical, c.why)
	}
	at := c.phys + int64(logical-c.logical)
	return at, c.logical + c.length - logical, nil
}

func (f *btrfsFS) readLogical(logical uint64, n int) ([]byte, error) {
	out := make([]byte, 0, n)
	for len(out) < n {
		at, left, err := f.phys(logical)
		if err != nil {
			return nil, err
		}
		k := min(uint64(n-len(out)), left)
		b, err := readAt(f.r, at, int(k))
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
		logical += k
	}
	return out, nil
}

// node reads a tree block and checks it is the one asked for.
func (f *btrfsFS) node(logical uint64, level int) ([]byte, error) {
	if b, ok := f.cache[logical]; ok {
		if int(b[100]) != level && level >= 0 {
			return nil, fmt.Errorf("tree block %d is at the wrong level", logical)
		}
		return b, nil
	}
	b, err := f.readLogical(logical, f.nodesize)
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	if le.Uint64(b[48:]) != logical || !bytes.Equal(b[32:48], f.metaFSID[:]) {
		return nil, fmt.Errorf("tree block %d is not where the tree says", logical)
	}
	if level >= 0 && int(b[100]) != level {
		return nil, fmt.Errorf("tree block %d is at the wrong level", logical)
	}
	if len(f.cache) >= btrfsCacheMax {
		clear(f.cache)
	}
	f.cache[logical] = b
	return b, nil
}

// csumOK checks a tree block's checksum, when the volume uses CRC32C (the
// default); blocks of volumes using other checksums are taken as they are.
func (f *btrfsFS) csumOK(b []byte) bool {
	if f.csumType != btrfsCsumCRC32C {
		return true
	}
	return binary.LittleEndian.Uint32(b) == crc32.Checksum(b[32:], btrfsCastagnoli)
}

// leafItems calls fn for each item of a leaf, in key order.
func leafItems(b []byte, fn func(k btrfsKey, d []byte) bool) bool {
	le := binary.LittleEndian
	n := int(le.Uint32(b[96:]))
	if btrfsHeader+n*btrfsItemSize > len(b) {
		return true
	}
	data := b[btrfsHeader:]
	for i := 0; i < n; i++ {
		it := b[btrfsHeader+i*btrfsItemSize:]
		off, size := int(le.Uint32(it[17:])), int(le.Uint32(it[21:]))
		if off+size > len(data) || off < 0 {
			continue
		}
		if !fn(btrfsReadKey(it), data[off:off+size]) {
			return false
		}
	}
	return true
}

// iterate calls fn for every item of a tree from key from on, in order,
// until fn returns false.
func (f *btrfsFS) iterate(root uint64, level byte, from btrfsKey, fn func(btrfsKey, []byte) bool) error {
	if level > btrfsMaxLevel {
		return fmt.Errorf("tree at %d claims level %d", root, level)
	}
	var walk func(addr uint64, level int, depth int) (bool, error)
	walk = func(addr uint64, level int, depth int) (bool, error) {
		if depth > btrfsMaxLevel {
			return false, errors.New("tree is too deep")
		}
		b, err := f.node(addr, level)
		if err != nil {
			return false, err
		}
		le := binary.LittleEndian
		n := int(le.Uint32(b[96:]))
		if level == 0 {
			if btrfsHeader+n*btrfsItemSize > len(b) {
				return false, fmt.Errorf("tree block %d claims too many items", addr)
			}
			cont := leafItems(b, func(k btrfsKey, d []byte) bool {
				if k.less(from) {
					return true
				}
				return fn(k, d)
			})
			return cont, nil
		}
		if btrfsHeader+n*btrfsPtrSize > len(b) {
			return false, fmt.Errorf("tree block %d claims too many pointers", addr)
		}
		start := 0
		for i := 1; i < n; i++ {
			if from.less(btrfsReadKey(b[btrfsHeader+i*btrfsPtrSize:])) {
				break
			}
			start = i
		}
		for i := start; i < n; i++ {
			p := b[btrfsHeader+i*btrfsPtrSize:]
			cont, err := walk(le.Uint64(p[17:]), level-1, depth+1)
			if err != nil || !cont {
				return cont, err
			}
		}
		return true, nil
	}
	_, err := walk(root, int(level), 0)
	return err
}

// items returns the items of one object and type in a tree.
func (f *btrfsFS) items(root uint64, level byte, obj uint64, typ byte, fn func(k btrfsKey, d []byte) bool) error {
	return f.iterate(root, level, btrfsKey{obj, typ, 0}, func(k btrfsKey, d []byte) bool {
		if k.obj != obj || k.typ != typ {
			return false
		}
		return fn(k, d)
	})
}

func btrfsStamp(b []byte) ExtTime {
	le := binary.LittleEndian
	s, ns := int64(le.Uint64(b)), le.Uint32(b[8:])
	if s == 0 && ns == 0 || ns >= 1e9 {
		return ExtTime{}
	}
	return ExtTime{T: time.Unix(s, int64(ns)).UTC(), Valid: true}
}

func (f *btrfsFS) readSubvols() error {
	err := f.iterate(f.rootTree, f.rootLevel, btrfsKey{}, func(k btrfsKey, d []byte) bool {
		le := binary.LittleEndian
		switch {
		case k.typ == btrfsRootItem && (k.obj == btrfsFSTree || k.obj >= btrfsFirstFree && k.obj <= btrfsLastFree):
			if len(d) < 239 || len(f.subvols) > 1<<16 {
				return true
			}
			s := &btrfsSubvol{id: k.obj, dirid: le.Uint64(d[168:]), root: le.Uint64(d[176:]), flags: le.Uint64(d[208:]), level: d[238]}
			if len(d) >= 351 {
				copy(s.uuid[:], d[247:])
				copy(s.parentUUID[:], d[263:])
				s.otransid = le.Uint64(d[303:])
				s.ctime, s.otime = btrfsStamp(d[327:]), btrfsStamp(d[339:])
			}
			if refs := le.Uint32(d[216:]); refs == 0 {
				return true // deleted, being cleaned up
			}
			if old := f.subvols[k.obj]; old == nil {
				f.subvols[k.obj] = s
			}
		case k.typ == btrfsRootBackref && len(d) >= 18:
			if s := f.subvols[k.obj]; s != nil && s.parent == 0 {
				nl := int(le.Uint16(d[16:]))
				if 18+nl <= len(d) {
					s.parent, s.parentDir, s.name = k.off, le.Uint64(d), string(d[18:18+nl])
				}
			}
		}
		return true
	})
	return err
}

// ---- inodes ----

type btrfsInode struct {
	sub                        *btrfsSubvol
	n                          uint64
	generation, transid        uint64
	size                       int64
	nlink, uid, gid, mode      uint32
	flags                      uint64
	atime, ctime, mtime, otime ExtTime
}

func parseBtrfsInode(sub *btrfsSubvol, n uint64, d []byte) *btrfsInode {
	if len(d) < 160 {
		return nil
	}
	le := binary.LittleEndian
	in := &btrfsInode{sub: sub, n: n, generation: le.Uint64(d), transid: le.Uint64(d[8:]), size: int64(le.Uint64(d[16:])),
		nlink: le.Uint32(d[40:]), uid: le.Uint32(d[44:]), gid: le.Uint32(d[48:]), mode: le.Uint32(d[52:]), flags: le.Uint64(d[64:]),
		atime: btrfsStamp(d[112:]), ctime: btrfsStamp(d[124:]), mtime: btrfsStamp(d[136:]), otime: btrfsStamp(d[148:])}
	if in.size < 0 {
		in.size = 0
	}
	return in
}

func (f *btrfsFS) inode(sub *btrfsSubvol, n uint64) (*btrfsInode, error) {
	var in *btrfsInode
	err := f.iterate(sub.root, sub.level, btrfsKey{n, btrfsInodeItem, 0}, func(k btrfsKey, d []byte) bool {
		if k.obj == n && k.typ == btrfsInodeItem {
			in = parseBtrfsInode(sub, n, d)
		}
		return false
	})
	if err != nil {
		return nil, err
	}
	if in == nil {
		return nil, fmt.Errorf("subvolume %d has no inode %d", sub.id, n)
	}
	return in, nil
}

// ---- names ----

type btrfsDirent struct {
	name  string
	loc   btrfsKey // the inode (type 1), or the subvolume (type 132) it names
	ftype byte
	index uint64
}

// dirItems splits a directory or attribute item: several entries share one
// item when their names hash alike.
func dirItems(d []byte, fn func(loc btrfsKey, ftype byte, name, data []byte)) {
	le := binary.LittleEndian
	for p := 0; p+30 <= len(d); {
		dl, nl := int(le.Uint16(d[p+25:])), int(le.Uint16(d[p+27:]))
		if p+30+nl+dl > len(d) {
			return
		}
		fn(btrfsReadKey(d[p:]), d[p+29], d[p+30:p+30+nl], d[p+30+nl:p+30+nl+dl])
		p += 30 + nl + dl
	}
}

func (f *btrfsFS) dirents(sub *btrfsSubvol, dir uint64) ([]btrfsDirent, error) {
	var out []btrfsDirent
	err := f.items(sub.root, sub.level, dir, btrfsDirIndex, func(k btrfsKey, d []byte) bool {
		dirItems(d, func(loc btrfsKey, ft byte, name, _ []byte) {
			out = append(out, btrfsDirent{name: string(name), loc: loc, ftype: ft, index: k.off})
		})
		return len(out) <= MaxListing*4
	})
	if len(out) > MaxListing*4 {
		return out, fmt.Errorf("directory %d has too many entries", dir)
	}
	return out, err
}

// ---- data ----

type btrfsPiece struct {
	n    int64
	at   int64 // on the device; -1 zeros, -2 mem
	mem  []byte
	comp func() ([]byte, error) // decompressed on first read
}

type btrfsReader struct {
	pieces []btrfsPiece
	i      int
	in     int64
	r      io.ReaderAt
}

func (s *btrfsReader) Read(p []byte) (int, error) {
	for s.i < len(s.pieces) && s.in >= s.pieces[s.i].n {
		s.i++
		s.in = 0
	}
	if s.i >= len(s.pieces) {
		return 0, io.EOF
	}
	c := &s.pieces[s.i]
	n := min(int64(len(p)), c.n-s.in)
	if c.comp != nil {
		m, err := c.comp()
		if err != nil {
			return 0, err
		}
		c.mem, c.comp, c.at = m, nil, -2
	}
	switch c.at {
	case -1:
		clear(p[:n])
	case -2:
		k := copy(p[:n], c.mem[min(int64(len(c.mem)), s.in):])
		clear(p[k:n]) // a compressed extent that decompressed short reads as zeros past its end
	default:
		k, err := s.r.ReadAt(p[:n], c.at+s.in)
		s.in += int64(k)
		if err == io.EOF && int64(k) == n {
			err = nil
		} else if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return k, err
	}
	s.in += n
	return int(n), nil
}

// extents returns the pieces of a file's first limit bytes.
func (f *btrfsFS) pieces(in *btrfsInode, limit int64) ([]btrfsPiece, error) {
	le := binary.LittleEndian
	var out []btrfsPiece
	pos := int64(0)
	var firstErr error
	count := 0
	err := f.items(in.sub.root, in.sub.level, in.n, btrfsExtentData, func(k btrfsKey, d []byte) bool {
		if pos >= limit {
			return false
		}
		if count++; count > xfsMaxExtents {
			firstErr = fmt.Errorf("inode %d: more than %d extents", in.n, xfsMaxExtents)
			return false
		}
		if len(d) < 21 {
			firstErr = fmt.Errorf("inode %d: a data map item is too short", in.n)
			return false
		}
		start := int64(k.off)
		if start < pos {
			firstErr = fmt.Errorf("inode %d: data map items overlap", in.n)
			return false
		}
		if start > pos { // a hole (volumes with no-holes record none)
			out = append(out, btrfsPiece{n: min(start, limit) - pos, at: -1})
			pos = min(start, limit)
			if pos >= limit {
				return false
			}
		}
		ram, comp, enc, typ := int64(le.Uint64(d[8:])), d[16], d[17], d[20]
		if enc != 0 || le.Uint16(d[18:]) != 0 {
			firstErr = fmt.Errorf("inode %d: encrypted data is not read", in.n)
			return false
		}
		if typ == 0 { // inline: the data is in the item
			raw := d[21:]
			var mem []byte
			if comp == btrfsCompNone {
				mem = raw
			} else {
				m, err := btrfsDecompress(comp, raw, int(min(ram, btrfsMaxRAM)), f.sector)
				if err != nil {
					firstErr = fmt.Errorf("inode %d: inline data: %v", in.n, err)
					return false
				}
				mem = m
			}
			n := min(int64(len(mem)), limit-pos)
			if comp != btrfsCompNone {
				n = min(ram, limit-pos)
			}
			out = append(out, btrfsPiece{n: n, at: -2, mem: mem})
			pos += n
			return true
		}
		if len(d) < 53 {
			firstErr = fmt.Errorf("inode %d: a data map item is too short", in.n)
			return false
		}
		bytenr, diskLen, off, num := le.Uint64(d[21:]), int64(le.Uint64(d[29:])), int64(le.Uint64(d[37:])), int64(le.Uint64(d[45:]))
		if num <= 0 || num > 1<<40 || off < 0 {
			firstErr = fmt.Errorf("inode %d: a data map item is not valid", in.n)
			return false
		}
		n := min(num, limit-pos)
		switch {
		case bytenr == 0 || typ == 2: // a hole, or allocated and never written
			out = append(out, btrfsPiece{n: n, at: -1})
		case comp == btrfsCompNone:
			at, left, err := f.phys(bytenr + uint64(off))
			if err != nil || uint64(n) > left || at+n > f.size {
				firstErr = fmt.Errorf("inode %d: an extent lies outside the volume", in.n)
				return false
			}
			out = append(out, btrfsPiece{n: n, at: at})
		default:
			if diskLen <= 0 || diskLen > btrfsMaxRAM || ram > btrfsMaxRAM || off+n > ram {
				firstErr = fmt.Errorf("inode %d: a compressed extent is not valid", in.n)
				return false
			}
			want := int(off + n)
			out = append(out, btrfsPiece{n: n, comp: func() ([]byte, error) {
				raw, err := f.readLogical(bytenr, int(diskLen))
				if err != nil {
					return nil, err
				}
				m, err := btrfsDecompress(comp, raw, want, f.sector)
				if err != nil && len(m) < want {
					return nil, fmt.Errorf("inode %d: %v", in.n, err)
				}
				if int64(len(m)) < off {
					return nil, nil
				}
				return m[off:], nil
			}})
		}
		pos += n
		return true
	})
	if err == nil {
		err = firstErr
	}
	if err != nil {
		return nil, err
	}
	if pos < limit {
		out = append(out, btrfsPiece{n: limit - pos, at: -1})
	}
	return out, nil
}

func (f *btrfsFS) data(in *btrfsInode, limit int64) (io.Reader, int64, error) {
	n := min(in.size, limit)
	ps, err := f.pieces(in, n)
	if err != nil {
		return nil, 0, err
	}
	return &btrfsReader{pieces: ps, r: f.r}, n, nil
}

// target returns a symbolic link's target, kept as the link's inline data.
func (f *btrfsFS) target(in *btrfsInode) string {
	if uint16(in.mode)&extModeType != extModeLink || in.size <= 0 || in.size > 4096 {
		return ""
	}
	r, n, err := f.data(in, in.size)
	if err != nil {
		return ""
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return ""
	}
	return strings.ToValidUTF8(string(b), "?")
}

// xattrs returns an inode's extended attributes. Btrfs keeps them under
// their full names, ACLs in the system call's own form.
func (f *btrfsFS) xattrs(in *btrfsInode) ([]ExtXattr, error) {
	var out []ExtXattr
	var firstErr error
	err := f.items(in.sub.root, in.sub.level, in.n, btrfsXattrItem, func(k btrfsKey, d []byte) bool {
		dirItems(d, func(_ btrfsKey, _ byte, name, value []byte) {
			if len(out) >= extXattrMaxCount {
				if firstErr == nil {
					firstErr = fmt.Errorf("more than %d extended attributes", extXattrMaxCount)
				}
				return
			}
			keep := value[:min(len(value), ExtXattrMaxValue)]
			out = append(out, ExtXattr{Name: strings.ToValidUTF8(string(name), "?"), Value: append([]byte{}, keep...), Truncated: len(keep) < len(value)})
		})
		return true
	})
	if err == nil {
		err = firstErr
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, err
}

func (f *btrfsFS) fill(e *ExtEntry, in *btrfsInode) {
	mode := uint16(in.mode)
	e.Type, e.IsDir = extType(mode), mode&extModeType == extModeDir
	e.Size, e.Mode, e.UID, e.GID = in.size, mode, in.uid, in.gid
	e.Links = uint16(min(in.nlink, 0xFFFF))
	e.Modified, e.Accessed, e.Changed, e.Born = in.mtime, in.atime, in.ctime, in.otime
	if e.IsDir {
		e.Size = 0
	}
	e.Target = f.target(in)
	e.Xattrs, e.XattrErr = f.xattrs(in)
}

// ---- the walk ----

// btrfsSubvolFor returns the subvolume a directory entry leads into, if it
// names one that this tree holds (a snapshot keeps the names of the
// subvolumes inside what it copied, but not the subvolumes: those show as
// empty folders).
func (f *btrfsFS) subvolFor(sub *btrfsSubvol, dir uint64, d btrfsDirent) *btrfsSubvol {
	if d.loc.typ != btrfsRootItem {
		return nil
	}
	s := f.subvols[d.loc.obj]
	if s == nil || s.parent != sub.id || s.parentDir != dir {
		return nil
	}
	return s
}

// WalkBtrfs calls fn for every name in a Btrfs volume that starts at the
// beginning of r, in every subvolume and snapshot, directories before their
// contents; then for every inode no name leads to, and for deleted names
// and inodes found in old copies of the tree.
func WalkBtrfs(r io.ReaderAt, size int64, fn func(ExtEntry) error) error {
	_, err := WalkBtrfsStats(r, size, fn)
	return err
}

// BtrfsStats says what a walk of a Btrfs volume found beyond its names.
type BtrfsStats struct {
	Subvolumes, Snapshots int
	// OldBlocks is how many tree blocks of subvolumes were read from the
	// metadata space looking for deleted names (old copies and current
	// blocks alike); OldCapped, that the scan stopped at its limit.
	OldBlocks int
	OldCapped bool
	// Earlier counts old names of files that still exist under another
	// name (renamed, moved, or a hard link removed); they are not walked.
	Earlier int
	// LogTree: the volume has a log tree, changes made durable by fsync
	// since the last commit, which are not read.
	LogTree bool
	// Unreadable counts chunks not on this device in a readable form.
	Unreadable, Devices int
}

// WalkBtrfs, and what the walk found besides.
func WalkBtrfsStats(r io.ReaderAt, size int64, fn func(ExtEntry) error) (BtrfsStats, error) {
	f, err := openBtrfs(r, 0, size)
	if err != nil {
		return BtrfsStats{}, err
	}
	w := &btrfsWalk{f: f, fn: fn, named: map[btrfsIno]bool{}, dirs: map[btrfsIno]string{}, formerPath: map[btrfsIno]string{}}
	err = w.run()
	st := BtrfsStats{OldBlocks: w.oldBlocks, OldCapped: w.oldCapped, Earlier: w.earlier, LogTree: f.logRoot != 0,
		Unreadable: f.unreadable, Devices: int(f.numDevices)}
	for id := range w.visited {
		if id == btrfsFSTree {
			continue
		}
		if f.subvols[id].snapshot() {
			st.Snapshots++
		} else {
			st.Subvolumes++
		}
	}
	return st, err
}

type btrfsIno struct{ sub, n uint64 }

type btrfsWalk struct {
	f        *btrfsFS
	fn       func(ExtEntry) error
	named    map[btrfsIno]bool
	dirs     map[btrfsIno]string // directories' paths, for deleted names found in old tree copies
	firstErr error
	visited  map[uint64]bool
	// What the old tree copies gave, for the notes.
	oldBlocks, oldNames, oldInodes, earlier int
	oldCapped                               bool
	formerPath                              map[btrfsIno]string
}

func (w *btrfsWalk) note(err error) {
	if err != nil && w.firstErr == nil {
		w.firstErr = err
	}
}

func (w *btrfsWalk) run() error {
	f := w.f
	w.visited = map[uint64]bool{}
	top := f.subvols[btrfsFSTree]
	if err := w.subvol(top, "/", 0); err != nil {
		return err
	}
	// Old copies first: they give files deleted while open their names.
	if err := w.old(); err != nil {
		return err
	}
	if err := w.unnamed(); err != nil {
		return err
	}
	return w.firstErr
}

// subvol walks a subvolume whose root folder is at path.
func (w *btrfsWalk) subvol(sub *btrfsSubvol, path string, depth int) error {
	if w.visited[sub.id] {
		return nil
	}
	w.visited[sub.id] = true
	w.named[btrfsIno{sub.id, sub.dirid}] = true
	w.dirs[btrfsIno{sub.id, sub.dirid}] = path
	return w.dir(sub, sub.dirid, path, depth)
}

func (w *btrfsWalk) dir(sub *btrfsSubvol, dir uint64, path string, depth int) error {
	f := w.f
	if depth > extMaxDepth {
		return nil
	}
	list, err := f.dirents(sub, dir)
	if err != nil {
		w.note(fmt.Errorf("%s: %v", path, err))
	}
	for _, d := range list {
		p := join(path, strings.ToValidUTF8(d.name, "?"))
		e := ExtEntry{Path: p, Inode: d.loc.obj, Dir: dir, DirOffset: int64(d.index), Subvolume: sub.id, Type: "unknown"}
		if m, ok := xfsFtypeMode[d.ftype]; ok {
			e.Type, e.IsDir = extType(m), m == extModeDir
		}
		if s := f.subvolFor(sub, dir, d); s != nil {
			// The root folder of another subvolume.
			in, err := f.inode(s, s.dirid)
			if err != nil {
				w.note(fmt.Errorf("%s: %v", p, err))
				continue
			}
			e.Inode, e.Subvolume = s.dirid, s.id
			f.fill(&e, in)
			e.SubvolumeRoot = true
			e.Snapshot = s.snapshot()
			if err := w.fn(e); err != nil {
				return err
			}
			if err := w.subvol(s, p, depth+1); err != nil {
				return err
			}
			continue
		}
		if d.loc.typ == btrfsRootItem {
			// A subvolume this tree only names (in a snapshot): an empty
			// folder, inode 2, with no times of its own.
			e.Inode, e.Type, e.IsDir = btrfsEmptySubvol, "directory", true
			if err := w.fn(e); err != nil {
				return err
			}
			continue
		}
		key := btrfsIno{sub.id, d.loc.obj}
		in, err := f.inode(sub, d.loc.obj)
		if err != nil {
			w.note(fmt.Errorf("%s: %v", p, err))
			continue
		}
		f.fill(&e, in)
		if w.named[key] && e.IsDir {
			continue // a directory reached twice: damage
		}
		w.named[key] = true
		if sub.snapshot() {
			e.Snapshot = true
			e.Unchanged = w.unchanged(sub, in)
		}
		if err := w.fn(e); err != nil {
			return err
		}
		if e.IsDir {
			w.dirs[key] = p
			if err := w.dir(sub, in.n, p, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// unchanged reports whether a snapshot's inode is the same, unchanged but
// for its access time, in the subvolume the snapshot was taken from: the
// timeline leaves those out, as they repeat the subvolume's own.
func (w *btrfsWalk) unchanged(snap *btrfsSubvol, in *btrfsInode) bool {
	var src *btrfsSubvol
	for _, s := range w.f.subvols {
		if s.uuid == snap.parentUUID {
			src = s
			break
		}
	}
	if src == nil {
		return false
	}
	o, err := w.f.inode(src, in.n)
	if err != nil {
		return false
	}
	// Reading a file moves its access time (and the inode's transaction)
	// without changing it: that alone does not count. Any other change
	// moves the changed time.
	return o.generation == in.generation && o.ctime.T.Equal(in.ctime.T) && o.mtime.T.Equal(in.mtime.T) && o.size == in.size && o.mode == in.mode
}

// ---- the FS interface ----

type btrfsView struct {
	f *btrfsFS
}

func btrfsUUID(u [16]byte) string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

func (v *btrfsView) Describe() string {
	f := v.f
	s := "Btrfs volume"
	if f.label != "" {
		s += fmt.Sprintf(" %q", f.label)
	}
	s += ", UUID " + btrfsUUID(f.fsid)
	if f.numDevices > 1 {
		s += fmt.Sprintf(" (device %d of %d)", f.devid, f.numDevices)
	}
	return s
}

func (v *btrfsView) Close() {}

// lookup follows a path from the top-level subvolume, into the subvolumes
// it passes through.
func (v *btrfsView) lookup(parts []string) (*btrfsInode, string, error) {
	f := v.f
	sub := f.subvols[btrfsFSTree]
	in, err := f.inode(sub, sub.dirid)
	if err != nil {
		return nil, "", err
	}
	path := "/"
	for _, p := range parts {
		if uint16(in.mode)&extModeType != extModeDir {
			return nil, "", fmt.Errorf("%s is not a directory", path)
		}
		list, _ := f.dirents(sub, in.n)
		var next *btrfsDirent
		for i := range list {
			if list[i].name == p {
				next = &list[i]
				break
			}
		}
		if next == nil {
			return nil, "", fmt.Errorf("%s: no such file or directory", join(path, p))
		}
		path = join(path, p)
		if s := f.subvolFor(sub, in.n, *next); s != nil {
			sub = s
			if in, err = f.inode(sub, sub.dirid); err != nil {
				return nil, "", err
			}
			continue
		}
		if next.loc.typ == btrfsRootItem {
			return nil, "", fmt.Errorf("%s is a subvolume that is not in this snapshot (an empty folder)", path)
		}
		if in, err = f.inode(sub, next.loc.obj); err != nil {
			return nil, "", err
		}
	}
	return in, path, nil
}

func (v *btrfsView) orphanEntries() []Entry {
	f := v.f
	ids := make([]uint64, 0, len(f.subvols))
	for id := range f.subvols {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	var out []Entry
	for _, id := range ids {
		sub := f.subvols[id]
		list, _ := f.orphans(sub)
		ns := make([]uint64, 0, len(list))
		for n := range list {
			ns = append(ns, n)
		}
		sort.Slice(ns, func(i, j int) bool { return ns[i] < ns[j] })
		for _, n := range ns {
			in, err := f.inode(sub, n)
			if err != nil || in.nlink != 0 {
				continue
			}
			name := btrfsOrphanName(id, n)
			x := Entry{Name: name, Path: "/" + OrphanDir + "/" + name, IsDir: uint16(in.mode)&extModeType == extModeDir, Size: in.size,
				Modified: unixNano(in.mtime), Accessed: unixNano(in.atime), Changed: unixNano(in.ctime), Born: unixNano(in.otime),
				Note: "deleted while still open (on the subvolume's orphan list); " + extType(uint16(in.mode))}
			if x.IsDir {
				x.Size = 0
			}
			out = append(out, x)
		}
	}
	return out
}

func (v *btrfsView) List(path string) ([]Entry, error) {
	f := v.f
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
	if uint16(dir.mode)&extModeType != extModeDir {
		return nil, fmt.Errorf("%s is a file", path)
	}
	list, _ := f.dirents(dir.sub, dir.n)
	var out []Entry
	for _, d := range list {
		x := Entry{Name: d.name, Path: join(dpath, d.name)}
		in := (*btrfsInode)(nil)
		if s := f.subvolFor(dir.sub, dir.n, d); s != nil {
			in, _ = f.inode(s, s.dirid)
			x.Note = fmt.Sprintf("subvolume %d", s.id)
			if s.snapshot() {
				x.Note = fmt.Sprintf("snapshot, subvolume %d", s.id)
				if s.otime.Valid {
					x.Note += ", taken " + s.otime.T.Format("2006-01-02 15:04:05 UTC")
				}
			}
			if s.readOnly() {
				x.Note += ", read-only"
			}
		} else if d.loc.typ == btrfsRootItem {
			x.IsDir, x.Note = true, "a subvolume not in this snapshot: an empty folder"
		} else {
			in, _ = f.inode(dir.sub, d.loc.obj)
		}
		if in != nil {
			mode := uint16(in.mode)
			x.IsDir, x.Size = mode&extModeType == extModeDir, in.size
			x.Modified, x.Accessed, x.Changed, x.Born = unixNano(in.mtime), unixNano(in.atime), unixNano(in.ctime), unixNano(in.otime)
			if x.IsDir {
				x.Size = 0
			}
			if x.Note == "" {
				switch t := extType(mode); t {
				case "file", "directory":
					if xs, _ := f.xattrs(in); len(xs) > 0 {
						if u := ExtOrigin(xs); u != "" {
							x.Note = "downloaded from " + u
						}
					}
				case "symbolic link":
					x.Note = "symbolic link to " + f.target(in)
				default:
					x.Note = t
				}
			}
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

func (v *btrfsView) Open(path string) (io.Reader, int64, error) {
	f := v.f
	_, parts, err := clean(path)
	if err != nil {
		return nil, 0, err
	}
	if len(parts) == 0 {
		return nil, 0, errors.New("the root is a directory")
	}
	var in *btrfsInode
	if len(parts) == 2 && parts[0] == OrphanDir {
		for _, e := range v.orphanEntries() {
			if e.Name == parts[1] {
				var sid, n uint64
				if _, err := fmt.Sscanf(e.Name, "subvolume %d inode %d", &sid, &n); err == nil && f.subvols[sid] != nil {
					in, err = f.inode(f.subvols[sid], n)
					if err != nil {
						return nil, 0, err
					}
				}
			}
		}
		if in == nil {
			return nil, 0, fmt.Errorf("%s: no such file", path)
		}
	} else if in, _, err = v.lookup(parts); err != nil {
		return nil, 0, err
	}
	switch uint16(in.mode) & extModeType {
	case extModeFile:
	case extModeDir:
		return nil, 0, fmt.Errorf("%s is a directory", path)
	case extModeLink:
		return nil, 0, fmt.Errorf("%s is a symbolic link to %s; links are not followed", path, f.target(in))
	default:
		return nil, 0, fmt.Errorf("%s is a %s, which has no content", path, extType(uint16(in.mode)))
	}
	r, n, err := f.data(in, in.size)
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %v", path, err)
	}
	return r, n, nil
}

func openBtrfsView(r io.ReaderAt, off, size int64) (FS, error) {
	f, err := openBtrfs(r, off, size)
	if err != nil {
		return nil, err
	}
	return &btrfsView{f: f}, nil
}

// BtrfsVolumes returns the Btrfs volumes an opened image holds, described
// as ExtVolumes with Kind "Btrfs".
func BtrfsVolumes(fsys FS) []ExtVolume {
	vol := func(v *btrfsView, where string) ExtVolume {
		return ExtVolume{Where: where, Describe: v.Describe(), Kind: v.f.kind(), Label: v.f.label, R: v.f.r, Size: v.f.size,
			UUID: btrfsUUID(v.f.fsid)}
	}
	switch v := fsys.(type) {
	case *btrfsView:
		return []ExtVolume{vol(v, "/")}
	case *disk:
		var out []ExtVolume
		for _, p := range v.parts {
			if bv, ok := p.fs.(*btrfsView); ok {
				out = append(out, vol(bv, fmt.Sprintf("/p%d", p.index)))
			}
		}
		return out
	case vdiskFS:
		return BtrfsVolumes(v.FS)
	case ewfFS:
		return BtrfsVolumes(v.FS)
	}
	return nil
}

// IsBtrfs reports whether v is a Btrfs volume.
func (v ExtVolume) IsBtrfs() bool { return v.Kind == "Btrfs" }

// BtrfsSystemRoots returns the paths, within an opened image, of the
// subvolumes of its Btrfs volumes that are not snapshots: where a
// distribution keeps its root (Fedora's "root", Ubuntu's "@"), so the
// standard artefacts are looked for there as well as at each volume's top.
func BtrfsSystemRoots(fsys FS) []string {
	var out []string
	add := func(v *btrfsView, where string) {
		f := v.f
		ids := make([]uint64, 0, len(f.subvols))
		for id, s := range f.subvols {
			if id != btrfsFSTree && !s.snapshot() {
				ids = append(ids, id)
			}
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		for _, id := range ids {
			if p := v.subvolPath(id, 0); p != "" {
				out = append(out, strings.TrimSuffix(where, "/")+p)
			}
		}
	}
	switch v := fsys.(type) {
	case *btrfsView:
		add(v, "/")
	case *disk:
		for _, p := range v.parts {
			if bv, ok := p.fs.(*btrfsView); ok {
				add(bv, fmt.Sprintf("/p%d", p.index))
			}
		}
	case vdiskFS:
		return BtrfsSystemRoots(v.FS)
	case ewfFS:
		return BtrfsSystemRoots(v.FS)
	}
	return out
}

// subvolPath returns where a subvolume's root folder is, from the volume's
// top, through the names its back references give ("" if it cannot be
// reached).
func (v *btrfsView) subvolPath(id uint64, depth int) string {
	f := v.f
	if id == btrfsFSTree {
		return "/"
	}
	s := f.subvols[id]
	if s == nil || s.parent == 0 || depth > extMaxDepth {
		return ""
	}
	base := v.subvolPath(s.parent, depth+1)
	parent := f.subvols[s.parent]
	if base == "" || parent == nil {
		return ""
	}
	// The folder holding it, by the names leading up from it.
	var names []string
	dir := s.parentDir
	for steps := 0; dir != parent.dirid; steps++ {
		if steps > extMaxDepth {
			return ""
		}
		var up uint64
		var name string
		f.items(parent.root, parent.level, dir, btrfsInodeRef, func(k btrfsKey, d []byte) bool {
			if len(d) >= 10 {
				if nl := int(binary.LittleEndian.Uint16(d[8:])); 10+nl <= len(d) {
					up, name = k.off, string(d[10:10+nl])
				}
			}
			return false
		})
		if name == "" {
			return ""
		}
		names = append([]string{name}, names...)
		dir = up
	}
	p := base
	for _, n := range names {
		p = join(p, n)
	}
	return join(p, s.name)
}
