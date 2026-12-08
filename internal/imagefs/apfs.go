package imagefs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
)

// APFS, the Mac's file system since macOS 10.13 (and every iPhone's since
// iOS 10.3). The layout is Apple's "Apple File System Reference". All of it
// is little-endian and made of blocks (4 KiB on every Mac) that each start
// with an object header: a Fletcher-64 checksum, the object's id, the
// transaction that wrote it and its type.
//
// A partition holds a container. Its superblock is copied into a ring of
// checkpoints, the newest valid one being the container's state; block 0
// holds a copy that may be older. The container holds volumes (on a Mac
// since 10.15 a "Macintosh HD" system volume, sealed and read-only from
// macOS 11, its "- Data" volume with the users' files, and Preboot,
// Recovery and VM), each a superblock found through the container's object
// map, which turns an object's virtual id and a transaction into the block
// that holds it as of that transaction. Each volume has its own object map
// and a file system B-tree whose records are keyed by an object id (an
// inode number) and a record type: the inode, its extended attributes, its
// data's extents, and for a folder one record per name in it. Every node
// that changes is written to a new place (copy on write), so earlier
// checkpoints and snapshots see earlier trees, sharing what did not
// change.
//
// Atropos presents each volume as a partition of its own, as it does LVM's
// logical volumes; a volume's snapshots are folders at its root,
// <snapshot NAME>. Volumes encrypted with FileVault are named and not
// opened.

const (
	apfsMaxDepth   = 12
	apfsCacheNodes = 4096
	apfsMaxVolumes = 100
	apfsMaxExtents = 1 << 20

	apfsCountOrphansBelow = 200000

	apfsObjNX       = 0x01
	apfsObjBtree    = 0x02
	apfsObjNode     = 0x03
	apfsObjOmap     = 0x0b
	apfsObjFS       = 0x0d
	apfsObjFSTree   = 0x0e
	apfsObjSnapMeta = 0x10
	apfsObjFext     = 0x1f
	apfsTypeMask    = 0xffff
	apfsPhysical    = 0x40000000

	apfsTSnapMeta   = 1
	apfsTInode      = 3
	apfsTXattr      = 4
	apfsTSibling    = 5
	apfsTFileExtent = 8
	apfsTDirRec     = 9
	apfsIDMask      = 1<<60 - 1

	apfsRootDir    = 2
	apfsPrivDir    = 3
	apfsFirstUser  = 16
	apfsUFCompress = 0x20

	apfsIncompatCaseInsens = 0x01
	apfsIncompatNormInsens = 0x08
	apfsIncompatSealed     = 0x20
	apfsFSUnencrypted      = 0x01

	apfsBtreePhysical = 0x10
	apfsNodeRoot      = 0x01
	apfsNodeLeaf      = 0x02
	apfsNodeFixed     = 0x04

	apfsXattrStream   = 0x01
	apfsXattrEmbedded = 0x02

	apfsSymlinkXattr = "com.apple.fs.symlink"
	apfsRsrcXattr    = "com.apple.ResourceFork"
	apfsSnapPrefix   = "<snapshot "
)

// apfsChecksum is the Fletcher-64 checksum of an object: over its 32-bit
// words after the checksum itself.
func apfsChecksum(b []byte) uint64 {
	const m = 0xFFFFFFFF
	var s1, s2 uint64
	for i := 8; i+4 <= len(b); i += 4 {
		s1 += uint64(binary.LittleEndian.Uint32(b[i:]))
		s2 += s1
		if i&0xFFF == 0 { // keep the sums small; the result is the same
			s1 %= m
			s2 %= m
		}
	}
	s1 %= m
	s2 %= m
	c1 := m - ((s1 + s2) % m)
	c2 := m - ((s1 + c1) % m)
	return c2<<32 | c1
}

func apfsObjOK(b []byte) bool {
	return len(b) >= 32 && binary.LittleEndian.Uint64(b) == apfsChecksum(b) && !bytes.Equal(b[:8], make([]byte, 8))
}

func apfsType(b []byte) uint32    { return binary.LittleEndian.Uint32(b[24:]) & apfsTypeMask }
func apfsSubtype(b []byte) uint32 { return binary.LittleEndian.Uint32(b[28:]) }
func apfsXid(b []byte) uint64     { return binary.LittleEndian.Uint64(b[16:]) }

// apfsTime reads a time in nanoseconds since 1970, UTC.
func apfsTime(v uint64) ExtTime {
	if v == 0 || v > 1<<63 {
		return ExtTime{}
	}
	return ExtTime{T: time.Unix(0, int64(v)).UTC(), Valid: true}
}

// apfsCheckpoint is one of the container's checkpoints: its transaction,
// its object map and its volumes' virtual ids.
type apfsCheckpoint struct {
	xid  uint64
	omap uint64
	fs   []uint64
}

type apfsContainer struct {
	r      io.ReaderAt
	off    int64
	size   int64
	bs     int64
	blocks uint64
	uuid   [16]byte
	cur    apfsCheckpoint
	older  []apfsCheckpoint // earlier checkpoints still whole, newest first
	note   string           // what was odd about the checkpoints

	mu    sync.Mutex
	cache map[uint64][]byte
}

func (c *apfsContainer) block(paddr uint64) ([]byte, error) {
	c.mu.Lock()
	b, ok := c.cache[paddr]
	c.mu.Unlock()
	if ok {
		return b, nil
	}
	if paddr == 0 || paddr >= c.blocks || int64(paddr)*c.bs+c.bs > c.size {
		return nil, fmt.Errorf("block %d is outside the container", paddr)
	}
	b, err := readAt(c.r, c.off+int64(paddr)*c.bs, int(c.bs))
	if err != nil {
		return nil, fmt.Errorf("block %d: %v", paddr, err)
	}
	c.mu.Lock()
	if len(c.cache) >= apfsCacheNodes {
		clear(c.cache)
	}
	c.cache[paddr] = b
	c.mu.Unlock()
	return b, nil
}

// object reads the object at paddr and checks its checksum and type.
func (c *apfsContainer) object(paddr uint64, typ uint32) ([]byte, error) {
	b, err := c.block(paddr)
	if err != nil {
		return nil, err
	}
	if !apfsObjOK(b) {
		return nil, fmt.Errorf("block %d: checksum does not match", paddr)
	}
	if typ != 0 && apfsType(b) != typ {
		return nil, fmt.Errorf("block %d holds an object of type 0x%x, not 0x%x", paddr, apfsType(b), typ)
	}
	return b, nil
}

func apfsNXSB(b []byte) (apfsCheckpoint, bool) {
	if len(b) < 1400 || string(b[32:36]) != "NXSB" || apfsType(b) != apfsObjNX {
		return apfsCheckpoint{}, false
	}
	le := binary.LittleEndian
	cp := apfsCheckpoint{xid: apfsXid(b), omap: le.Uint64(b[160:])}
	n := min(int(le.Uint32(b[180:])), apfsMaxVolumes)
	if n == 0 {
		n = apfsMaxVolumes
	}
	for i := 0; i < n; i++ {
		cp.fs = append(cp.fs, le.Uint64(b[184+8*i:]))
	}
	return cp, true
}

func openAPFS(r io.ReaderAt, off, size int64) (*apfsContainer, error) {
	b, err := readAt(r, off, 4096)
	if err != nil {
		return nil, err
	}
	if string(b[32:36]) != "NXSB" {
		return nil, errors.New("no APFS container superblock")
	}
	le := binary.LittleEndian
	bs := int64(le.Uint32(b[36:]))
	if bs < 4096 || bs > 65536 || bs&(bs-1) != 0 {
		return nil, fmt.Errorf("block size %d", bs)
	}
	c := &apfsContainer{r: r, off: off, size: size, bs: bs, blocks: le.Uint64(b[40:]), cache: map[uint64][]byte{}}
	if c.blocks == 0 || c.blocks > uint64(size/bs)+1 {
		// An image cut short: read what is there.
		c.blocks = uint64(size / bs)
	}
	b0, err := readAt(r, off, int(bs))
	if err != nil {
		return nil, err
	}
	copy(c.uuid[:], b0[72:88])
	// The checkpoint descriptor area: every valid container superblock in
	// it, newest first. One whose object map cannot be read is passed over.
	var found []apfsCheckpoint
	descBase, descBlocks := le.Uint64(b0[112:]), le.Uint32(b0[104:])
	if descBlocks&0x80000000 == 0 && descBlocks <= 1<<16 {
		for i := uint64(0); i < uint64(descBlocks); i++ {
			d, err := c.block(descBase + i)
			if err != nil || !apfsObjOK(d) {
				continue
			}
			if cp, ok := apfsNXSB(d); ok && bytes.Equal(d[72:88], c.uuid[:]) {
				found = append(found, cp)
			}
		}
	} else {
		c.note = "the checkpoint descriptor area is a B-tree, which Atropos does not read; the copy of the superblock in block 0 is used"
	}
	sort.Slice(found, func(i, j int) bool { return found[i].xid > found[j].xid })
	for len(found) > 0 {
		if _, err := c.object(found[0].omap, apfsObjOmap); err == nil {
			break
		}
		found = found[1:]
	}
	if len(found) == 0 {
		if !apfsObjOK(b0) {
			return nil, errors.New("no valid container superblock in block 0 or the checkpoints")
		}
		cp, ok := apfsNXSB(b0)
		if !ok {
			return nil, errors.New("no valid container superblock")
		}
		found = []apfsCheckpoint{cp}
	}
	c.cur, c.older = found[0], found[1:]
	clear(c.cache)
	return c, nil
}

// ------------------------------------------------------------- B-trees ----

type apfsTree struct {
	c        *apfsContainer
	root     uint64 // the root node's block
	physical bool   // children are block numbers, not virtual ids
	omap     *apfsTree
	xid      uint64 // the newest transaction to see, for virtual children
	keyLen   int    // fixed-size trees
	valLen   int
	fixed    bool
	nodes    map[uint64]bool // when set, every node block visited is added
}

type apfsNode struct {
	b      []byte
	level  int
	n      int
	toc    int
	keys   int
	vend   int
	fixed  bool
	keyLen int
	valLen int
}

func (t *apfsTree) node(paddr uint64) (*apfsNode, error) {
	b, err := t.c.object(paddr, 0)
	if err != nil {
		return nil, err
	}
	if typ := apfsType(b); typ != apfsObjBtree && typ != apfsObjNode {
		return nil, fmt.Errorf("block %d is not a B-tree node", paddr)
	}
	if t.nodes != nil {
		t.nodes[paddr] = true
	}
	le := binary.LittleEndian
	flags := le.Uint16(b[32:])
	nd := &apfsNode{b: b, level: int(le.Uint16(b[34:])), n: int(le.Uint32(b[36:])), fixed: flags&apfsNodeFixed != 0,
		keyLen: t.keyLen, valLen: t.valLen}
	nd.toc = 56 + int(le.Uint16(b[40:]))
	nd.keys = nd.toc + int(le.Uint16(b[42:]))
	nd.vend = len(b)
	if flags&apfsNodeRoot != 0 {
		nd.vend -= 40
	}
	each := 8
	if nd.fixed {
		each = 4
	}
	if nd.keys > nd.vend || nd.toc+nd.n*each > nd.keys || nd.level > apfsMaxDepth {
		return nil, fmt.Errorf("block %d: node layout out of range", paddr)
	}
	if (flags&apfsNodeLeaf != 0) != (nd.level == 0) {
		return nil, fmt.Errorf("block %d: leaf flag and level disagree", paddr)
	}
	return nd, nil
}

// kv returns a node's i-th key and value (ok false for a removed entry).
func (nd *apfsNode) kv(i int) (k, v []byte, ok bool) {
	le := binary.LittleEndian
	var ko, kl, vo, vl int
	if nd.fixed {
		e := nd.b[nd.toc+4*i:]
		ko, vo = int(le.Uint16(e)), int(le.Uint16(e[2:]))
		kl, vl = nd.keyLen, nd.valLen
		if nd.level > 0 {
			vl = 8
		}
	} else {
		e := nd.b[nd.toc+8*i:]
		ko, kl, vo, vl = int(le.Uint16(e)), int(le.Uint16(e[2:])), int(le.Uint16(e[4:])), int(le.Uint16(e[6:]))
	}
	if vo == 0xFFFF || kl == 0 {
		return nil, nil, false
	}
	ks, vs := nd.keys+ko, nd.vend-vo
	if ks+kl > nd.vend || vs < nd.keys || vs+vl > nd.vend || vl < 0 {
		return nil, nil, false
	}
	return nd.b[ks : ks+kl], nd.b[vs : vs+vl], true
}

func (c *apfsContainer) openTree(rootAddr uint64, omap *apfsTree, xid uint64) (*apfsTree, error) {
	t := &apfsTree{c: c, root: rootAddr, omap: omap, xid: xid}
	b, err := c.object(rootAddr, apfsObjBtree)
	if err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint16(b[32:])&apfsNodeRoot == 0 {
		return nil, fmt.Errorf("block %d is not a B-tree root", rootAddr)
	}
	info := b[len(b)-40:]
	le := binary.LittleEndian
	flags := le.Uint32(info)
	t.physical = flags&apfsBtreePhysical != 0
	t.keyLen, t.valLen = int(le.Uint32(info[8:])), int(le.Uint32(info[12:]))
	t.fixed = le.Uint16(b[32:])&apfsNodeFixed != 0
	if t.fixed && (t.keyLen <= 0 || t.valLen <= 0 || t.keyLen > 256 || t.valLen > 256) {
		return nil, fmt.Errorf("block %d: fixed key or value size out of range", rootAddr)
	}
	if !t.physical && omap == nil {
		return nil, errors.New("a virtual tree with no object map")
	}
	return t, nil
}

// child resolves an index entry's value to the block of the child node.
func (t *apfsTree) child(v []byte) (uint64, error) {
	if len(v) < 8 {
		return 0, errors.New("index value too short")
	}
	id := binary.LittleEndian.Uint64(v)
	if t.physical {
		return id, nil
	}
	p, ok := t.omap.lookup(id, t.xid)
	if !ok {
		return 0, fmt.Errorf("object %d is not in the object map", id)
	}
	return p, nil
}

// scan calls fn for every record from the first not less than the target,
// in key order, until fn returns false. less reports whether a key is
// before the target; skip, if given, is asked of each child block and
// leaves it out when it returns true.
func (t *apfsTree) scan(less func(k []byte) bool, skip func(uint64) bool, fn func(k, v []byte) bool) error {
	_, err := t.scanNode(t.root, 0, less, skip, fn)
	return err
}

func (t *apfsTree) scanNode(addr uint64, depth int, less func([]byte) bool, skip func(uint64) bool, fn func(k, v []byte) bool) (bool, error) {
	if depth > apfsMaxDepth {
		return false, errors.New("tree too deep")
	}
	nd, err := t.node(addr)
	if err != nil {
		return false, err
	}
	if nd.level == 0 {
		for i := 0; i < nd.n; i++ {
			k, v, ok := nd.kv(i)
			if !ok || (less != nil && less(k)) {
				continue
			}
			if !fn(k, v) {
				return false, nil
			}
		}
		return true, nil
	}
	start := 0
	if less != nil {
		for i := 0; i < nd.n; i++ {
			if k, _, ok := nd.kv(i); ok && less(k) {
				start = i
			} else if ok {
				break
			}
		}
	}
	var firstErr error
	for i := start; i < nd.n; i++ {
		_, v, ok := nd.kv(i)
		if !ok {
			continue
		}
		ch, err := t.child(v)
		if err == nil && skip != nil && skip(ch) {
			continue
		}
		var more bool
		if err == nil {
			more, err = t.scanNode(ch, depth+1, less, skip, fn)
		}
		if err != nil {
			// A node that cannot be read loses its records, not the rest.
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if !more {
			return false, firstErr
		}
	}
	return true, firstErr
}

// lookup finds an object in an object map: the newest version not newer
// than xid.
func (t *apfsTree) lookup(oid, xid uint64) (uint64, bool) {
	le := binary.LittleEndian
	addr := t.root
	for depth := 0; depth <= apfsMaxDepth; depth++ {
		nd, err := t.node(addr)
		if err != nil {
			return 0, false
		}
		best := -1
		for i := 0; i < nd.n; i++ {
			k, _, ok := nd.kv(i)
			if !ok || len(k) < 16 {
				continue
			}
			ko, kx := le.Uint64(k), le.Uint64(k[8:])
			if ko < oid || (ko == oid && kx <= xid) {
				best = i
			} else {
				break
			}
		}
		if best < 0 {
			return 0, false
		}
		k, v, _ := nd.kv(best)
		if nd.level == 0 {
			if le.Uint64(k) != oid || len(v) < 16 || le.Uint32(v)&1 != 0 { // OMAP_VAL_DELETED
				return 0, false
			}
			return le.Uint64(v[8:]), true
		}
		addr = le.Uint64(v)
	}
	return 0, false
}

// omapTree opens the B-tree of the object map at paddr.
func (c *apfsContainer) omapTree(paddr uint64) (*apfsTree, error) {
	b, err := c.object(paddr, apfsObjOmap)
	if err != nil {
		return nil, fmt.Errorf("object map: %v", err)
	}
	t, err := c.openTree(binary.LittleEndian.Uint64(b[48:]), nil, 0)
	if err != nil {
		return nil, fmt.Errorf("object map: %v", err)
	}
	if !t.physical || !t.fixed || t.keyLen != 16 || t.valLen != 16 {
		return nil, errors.New("object map: not a fixed-size physical tree")
	}
	return t, nil
}

// ------------------------------------------------------------- volumes ----

type apfsSnap struct {
	xid     uint64
	name    string
	sblock  uint64
	created ExtTime
}

type apfsVol struct {
	c         *apfsContainer
	index     int
	vid       uint64 // the superblock's virtual id
	name      string
	role      uint16
	uuid      [16]byte
	incompat  uint64
	fsFlags   uint64
	encrypted bool
	xid       uint64
	omap      *apfsTree
	tree      *apfsTree
	fext      *apfsTree // sealed volumes keep file extents here
	snapMeta  uint64
	snaps     []apfsSnap
	snapName  string // set on a snapshot's view of the volume
	files     uint64
	dirs      uint64
	lastMod   ExtTime
	formatted string
	modified  string
	err       error // why the volume could not be opened
}

func apfsRoleName(r uint16) string {
	switch r {
	case 0:
		return ""
	case 1:
		return "System"
	case 2:
		return "User"
	case 4:
		return "Recovery"
	case 8:
		return "VM"
	case 0x10:
		return "Preboot"
	case 0x20:
		return "Installer"
	case 0x40:
		return "Data"
	case 0x80:
		return "Baseband"
	case 0xC0:
		return "Update"
	case 0x100:
		return "xART"
	case 0x140:
		return "Hardware"
	case 0x180:
		return "Backup"
	case 0x240:
		return "Enterprise"
	case 0x2C0:
		return "Prelogin"
	}
	return fmt.Sprintf("role 0x%x", r)
}

func apfsCString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return strings.ToValidUTF8(string(b), "?")
}

// volumes reads the volumes of a checkpoint.
func (c *apfsContainer) volumes() []*apfsVol {
	om, err := c.omapTree(c.cur.omap)
	var out []*apfsVol
	for i, oid := range c.cur.fs {
		if oid == 0 {
			continue
		}
		v := &apfsVol{c: c, index: i, vid: oid}
		out = append(out, v)
		if err != nil {
			v.err = err
			continue
		}
		p, ok := om.lookup(oid, c.cur.xid)
		if !ok {
			v.err = fmt.Errorf("volume superblock %d is not in the container's object map", oid)
			continue
		}
		b, err := c.object(p, apfsObjFS)
		if err != nil || string(b[32:36]) != "APSB" {
			v.err = fmt.Errorf("volume superblock: %v", err)
			continue
		}
		v.load(b)
	}
	return out
}

// load reads a volume superblock and opens its trees.
func (v *apfsVol) load(b []byte) {
	le := binary.LittleEndian
	v.xid = apfsXid(b)
	v.incompat = le.Uint64(b[56:])
	v.fsFlags = le.Uint64(b[264:])
	v.encrypted = v.fsFlags&apfsFSUnencrypted == 0
	copy(v.uuid[:], b[240:256])
	v.files, v.dirs = le.Uint64(b[184:]), le.Uint64(b[192:])
	v.lastMod = apfsTime(le.Uint64(b[256:]))
	v.formatted = apfsCString(b[272:304])
	v.modified = apfsCString(b[320:352])
	v.name = apfsCString(b[704:960])
	v.role = le.Uint16(b[964:])
	v.snapMeta = le.Uint64(b[152:])
	if v.encrypted {
		v.err = errors.New("encrypted (FileVault); Atropos does not decrypt it")
		return
	}
	var err error
	if v.omap, err = v.c.omapTree(le.Uint64(b[128:])); err != nil {
		v.err = err
		return
	}
	v.tree, v.err = v.openRoot(le.Uint64(b[136:]), le.Uint32(b[116:]))
	if v.err != nil {
		v.err = fmt.Errorf("file system tree: %v", v.err)
		return
	}
	if v.incompat&apfsIncompatSealed != 0 {
		if oid := le.Uint64(b[1032:]); oid != 0 {
			if t, err := v.openRoot(oid, le.Uint32(b[1040:])); err == nil && t.fixed && t.keyLen == 16 && t.valLen == 16 {
				v.fext = t
			}
		}
	}
	v.readSnaps()
}

// openRoot opens one of the volume's trees from its id and type.
func (v *apfsVol) openRoot(oid uint64, typ uint32) (*apfsTree, error) {
	p := oid
	if typ&apfsPhysical == 0 {
		var ok bool
		if p, ok = v.omap.lookup(oid, v.xid); !ok {
			return nil, fmt.Errorf("root %d is not in the volume's object map", oid)
		}
	}
	return v.c.openTree(p, v.omap, v.xid)
}

// readSnaps lists the volume's snapshots from its snapshot metadata tree.
func (v *apfsVol) readSnaps() {
	if v.snapMeta == 0 {
		return
	}
	t, err := v.c.openTree(v.snapMeta, v.omap, v.xid)
	if err != nil {
		return
	}
	le := binary.LittleEndian
	t.scan(nil, nil, func(k, d []byte) bool {
		if len(k) < 8 || k[7]>>4 != apfsTSnapMeta || len(d) < 50 {
			return true
		}
		n := int(le.Uint16(d[48:]))
		name := ""
		if 50+n <= len(d) {
			name = apfsCString(d[50 : 50+n])
		}
		v.snaps = append(v.snaps, apfsSnap{xid: le.Uint64(k) & apfsIDMask, sblock: le.Uint64(d[8:]), created: apfsTime(le.Uint64(d[16:])), name: name})
		return len(v.snaps) < 1000
	})
	sort.Slice(v.snaps, func(i, j int) bool { return v.snaps[i].xid < v.snaps[j].xid })
}

// snapshot opens the volume as a snapshot saw it: the snapshot's copy of
// the volume superblock, read through the volume's object map as of the
// snapshot's transaction.
func (v *apfsVol) snapshot(s apfsSnap) (*apfsVol, error) {
	b, err := v.c.object(s.sblock, apfsObjFS)
	if err != nil {
		return nil, fmt.Errorf("snapshot %q: %v", s.name, err)
	}
	le := binary.LittleEndian
	sv := &apfsVol{c: v.c, index: v.index, vid: v.vid, name: v.name, role: v.role, uuid: v.uuid, incompat: v.incompat,
		xid: s.xid, omap: v.omap, snapName: s.name}
	sv.tree, err = sv.openRoot(le.Uint64(b[136:]), le.Uint32(b[116:]))
	if err != nil {
		return nil, fmt.Errorf("snapshot %q: %v", s.name, err)
	}
	if v.incompat&apfsIncompatSealed != 0 {
		if oid := le.Uint64(b[1032:]); oid != 0 {
			if t, err := sv.openRoot(oid, le.Uint32(b[1040:])); err == nil && t.fixed {
				sv.fext = t
			}
		}
	}
	return sv, nil
}

func (v *apfsVol) describe() string {
	s := "APFS volume"
	if v.name != "" {
		s += fmt.Sprintf(" %q", v.name)
	}
	if r := apfsRoleName(v.role); r != "" {
		s += " (" + r + ")"
	}
	var props []string
	if v.incompat&apfsIncompatCaseInsens == 0 {
		props = append(props, "case-sensitive")
	}
	if v.incompat&apfsIncompatSealed != 0 {
		props = append(props, "sealed")
	}
	if v.encrypted {
		props = append(props, "encrypted")
	}
	if len(v.snaps) > 0 {
		props = append(props, plural(len(v.snaps), "snapshot"))
	}
	if len(props) > 0 {
		s += ", " + strings.Join(props, ", ")
	}
	return s + ", UUID " + apfsUUID(v.uuid)
}

func apfsUUID(u [16]byte) string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// ------------------------------------------------------------- records ----

// apfsOrd orders file system keys: by object id, then record type.
func apfsOrd(k []byte) uint64 {
	w := binary.LittleEndian.Uint64(k)
	return (w&apfsIDMask)<<4 | w>>60
}

// records calls fn for each record of one object, of types from first to
// last, in key order.
func (v *apfsVol) records(id uint64, first, last uint8, fn func(typ uint8, k, d []byte) bool) error {
	from, to := id<<4|uint64(first), id<<4|uint64(last)
	return v.tree.scan(func(k []byte) bool { return len(k) < 8 || apfsOrd(k) < from }, nil, func(k, d []byte) bool {
		if len(k) < 8 {
			return true
		}
		o := apfsOrd(k)
		if o > to {
			return false
		}
		return fn(uint8(o&15), k, d)
	})
}

type apfsInode struct {
	id, parent, private         uint64
	create, mod, change, access uint64
	iflags                      uint64
	nlink                       int32
	bsd                         uint32
	uid, gid                    uint32
	mode                        uint16
	size, alloced               int64
	hasStream                   bool
	name                        string
	xattrs                      []apfsXattr
}

type apfsXattr struct {
	name   string
	flags  uint16
	data   []byte // embedded
	stream uint64 // the data stream's id, for one kept outside the record
	size   int64
}

func apfsXfields(b []byte, fn func(typ uint8, d []byte)) {
	if len(b) < 4 {
		return
	}
	le := binary.LittleEndian
	n := int(le.Uint16(b))
	pos := 4 + 4*n
	if pos > len(b) {
		return
	}
	for i := 0; i < n; i++ {
		t, size := b[4+4*i], int(le.Uint16(b[4+4*i+2:]))
		if pos+size > len(b) {
			return
		}
		fn(t, b[pos:pos+size])
		pos += (size + 7) &^ 7
	}
}

func parseAPFSInode(id uint64, d []byte) (*apfsInode, bool) {
	if len(d) < 92 {
		return nil, false
	}
	le := binary.LittleEndian
	in := &apfsInode{id: id, parent: le.Uint64(d), private: le.Uint64(d[8:]), create: le.Uint64(d[16:]), mod: le.Uint64(d[24:]),
		change: le.Uint64(d[32:]), access: le.Uint64(d[40:]), iflags: le.Uint64(d[48:]), nlink: int32(le.Uint32(d[56:])),
		bsd: le.Uint32(d[68:]), uid: le.Uint32(d[72:]), gid: le.Uint32(d[76:]), mode: le.Uint16(d[80:])}
	apfsXfields(d[92:], func(t uint8, x []byte) {
		switch t {
		case 4: // INO_EXT_TYPE_NAME
			in.name = apfsCString(x)
		case 8: // INO_EXT_TYPE_DSTREAM
			if len(x) >= 16 {
				in.size, in.alloced, in.hasStream = int64(le.Uint64(x)&(1<<62-1)), int64(le.Uint64(x[8:])&(1<<62-1)), true
			}
		}
	})
	return in, true
}

func (in *apfsInode) isDir() bool { return in.mode&extModeType == extModeDir }

func (in *apfsInode) entryType() string {
	switch in.mode & extModeType {
	case extModeDir:
		return "directory"
	case extModeFile:
		return "file"
	case extModeLink:
		return "symbolic link"
	case 0x2000, 0x6000:
		return "device"
	case 0x1000:
		return "fifo"
	case 0xC000:
		return "socket"
	}
	return "unknown"
}

func parseAPFSXattr(k, d []byte) (apfsXattr, bool) {
	le := binary.LittleEndian
	if len(k) < 10 || len(d) < 4 {
		return apfsXattr{}, false
	}
	n := int(le.Uint16(k[8:]))
	if 10+n > len(k) {
		return apfsXattr{}, false
	}
	x := apfsXattr{name: apfsCString(k[10 : 10+n]), flags: le.Uint16(d)}
	dl := int(le.Uint16(d[2:]))
	if 4+dl > len(d) {
		return apfsXattr{}, false
	}
	xd := d[4 : 4+dl]
	switch {
	case x.flags&apfsXattrEmbedded != 0:
		x.data, x.size = xd, int64(len(xd))
	case x.flags&apfsXattrStream != 0 && len(xd) >= 16:
		x.stream, x.size = le.Uint64(xd), int64(le.Uint64(xd[8:])&(1<<62-1))
	default:
		return apfsXattr{}, false
	}
	return x, true
}

// inode reads an object's inode record and its extended attributes.
func (v *apfsVol) inode(id uint64) (*apfsInode, error) {
	var in *apfsInode
	var xs []apfsXattr
	err := v.records(id, apfsTInode, apfsTXattr, func(typ uint8, k, d []byte) bool {
		switch typ {
		case apfsTInode:
			in, _ = parseAPFSInode(id, d)
		case apfsTXattr:
			if x, ok := parseAPFSXattr(k, d); ok && len(xs) < 1000 {
				xs = append(xs, x)
			}
		}
		return true
	})
	if in == nil {
		if err == nil {
			err = fmt.Errorf("no inode %d", id)
		}
		return nil, err
	}
	in.xattrs = xs
	return in, nil
}

type apfsDirent struct {
	name    string
	id      uint64
	added   uint64
	dtype   uint16
	sibling uint64
}

func (v *apfsVol) hashedNames() bool {
	return v.incompat&(apfsIncompatCaseInsens|apfsIncompatNormInsens) != 0
}

// parseDirent reads a directory record: hashed keys (a length and hash,
// then the name) on volumes insensitive to case or normalisation, plain
// keys (a length, then the name) otherwise; the key's own length decides
// when the two disagree.
func parseAPFSDirent(k, d []byte, hashed bool) (apfsDirent, bool) {
	le := binary.LittleEndian
	if len(d) < 18 || len(k) < 11 {
		return apfsDirent{}, false
	}
	var name []byte
	hl := int(le.Uint32(k[8:]) & 0x3FF)
	pl := int(le.Uint16(k[8:]))
	switch {
	case hashed && 12+hl == len(k):
		name = k[12:]
	case 10+pl == len(k):
		name = k[10:]
	case 12+hl == len(k):
		name = k[12:]
	default:
		return apfsDirent{}, false
	}
	e := apfsDirent{name: apfsCString(name), id: le.Uint64(d), added: le.Uint64(d[8:]), dtype: le.Uint16(d[16:]) & 0xF}
	apfsXfields(d[18:], func(t uint8, x []byte) {
		if t == 1 && len(x) >= 8 { // DREC_EXT_TYPE_SIBLING_ID
			e.sibling = le.Uint64(x)
		}
	})
	return e, e.name != ""
}

// children lists a folder's names.
func (v *apfsVol) children(dir uint64, limit int) ([]apfsDirent, error) {
	var out []apfsDirent
	hashed := v.hashedNames()
	err := v.records(dir, apfsTDirRec, apfsTDirRec, func(_ uint8, k, d []byte) bool {
		if e, ok := parseAPFSDirent(k, d, hashed); ok {
			out = append(out, e)
		}
		return limit <= 0 || len(out) < limit
	})
	return out, err
}

// child finds a name in a folder, ignoring case on a case-insensitive
// volume.
func (v *apfsVol) child(dir uint64, name string) (apfsDirent, bool) {
	var found apfsDirent
	ok := false
	fold := v.incompat&apfsIncompatCaseInsens != 0
	hashed := v.hashedNames()
	v.records(dir, apfsTDirRec, apfsTDirRec, func(_ uint8, k, d []byte) bool {
		e, good := parseAPFSDirent(k, d, hashed)
		if good && (e.name == name || (fold && strings.EqualFold(e.name, name))) {
			found, ok = e, true
			return e.name != name // an exact match wins over a folded one
		}
		return true
	})
	return found, ok
}

// ---------------------------------------------------------------- data ----

// extents returns where a data stream's bytes are, up to size, with holes
// as runs at -1.
func (v *apfsVol) extents(stream uint64, size int64) ([]dataSeg, error) {
	le := binary.LittleEndian
	var segs []dataSeg
	var pos int64
	var bad error
	add := func(logical, length, phys uint64) bool {
		if int64(logical) > pos {
			segs = append(segs, dataSeg{at: -1, n: int64(logical) - pos})
			pos = int64(logical)
		}
		if int64(logical) < pos || length == 0 {
			return true // overlapping or empty: keep the first
		}
		at := int64(-1)
		if phys != 0 {
			if phys >= v.c.blocks {
				bad = fmt.Errorf("an extent points past the end of the container (block %d)", phys)
				return false
			}
			at = v.c.off + int64(phys)*v.c.bs
		}
		segs = append(segs, dataSeg{at: at, n: int64(length)})
		pos += int64(length)
		return pos < size && len(segs) < apfsMaxExtents
	}
	var err error
	if v.fext != nil {
		err = v.fext.scan(func(k []byte) bool { return le.Uint64(k) < stream }, nil, func(k, d []byte) bool {
			if le.Uint64(k) != stream {
				return false
			}
			return add(le.Uint64(k[8:]), le.Uint64(d)&(1<<56-1), le.Uint64(d[8:]))
		})
	} else {
		from := stream<<4 | apfsTFileExtent
		err = v.tree.scan(func(k []byte) bool { return len(k) < 8 || apfsOrd(k) < from }, nil, func(k, d []byte) bool {
			if len(k) < 16 || apfsOrd(k) != from || len(d) < 16 {
				return len(k) >= 8 && apfsOrd(k) <= from
			}
			return add(le.Uint64(k[8:]), le.Uint64(d)&(1<<56-1), le.Uint64(d[8:]))
		})
	}
	if bad != nil {
		return nil, bad
	}
	if err != nil && len(segs) == 0 {
		return nil, err
	}
	if pos < size {
		segs = append(segs, dataSeg{at: -1, n: size - pos})
	}
	// Cut to the stream's size.
	var out []dataSeg
	left := size
	for _, s := range segs {
		if left <= 0 {
			break
		}
		s.n = min(s.n, left)
		left -= s.n
		out = append(out, s)
	}
	return out, nil
}

// segAt reads a list of runs at any offset.
type segAt struct {
	r    io.ReaderAt
	segs []dataSeg
	size int64
}

func (s *segAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= s.size {
		return 0, io.EOF
	}
	done := 0
	var pos int64
	for _, sg := range s.segs {
		if done == len(p) {
			break
		}
		if off+int64(done) >= pos+sg.n {
			pos += sg.n
			continue
		}
		in := off + int64(done) - pos
		n := min(int64(len(p)-done), sg.n-in)
		if sg.at < 0 {
			clear(p[done : done+int(n)])
		} else if k, err := s.r.ReadAt(p[done:done+int(n)], sg.at+in); k < int(n) {
			if err == nil || err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return done + k, err
		}
		done += int(n)
		pos += sg.n
	}
	if done < len(p) {
		return done, io.EOF
	}
	return done, nil
}

func (v *apfsVol) stream(id uint64, size int64) (*segAt, error) {
	segs, err := v.extents(id, size)
	if err != nil {
		return nil, err
	}
	return &segAt{r: v.c.r, segs: segs, size: size}, nil
}

// xattrValue reads an extended attribute's value, at most limit bytes.
func (v *apfsVol) xattrValue(x apfsXattr, limit int64) ([]byte, error) {
	if x.stream == 0 {
		return x.data, nil
	}
	s, err := v.stream(x.stream, x.size)
	if err != nil {
		return nil, err
	}
	n := min(x.size, limit)
	b := make([]byte, n)
	if _, err := s.ReadAt(b, 0); err != nil && err != io.EOF {
		return nil, err
	}
	return b, nil
}

// xattrs returns an inode's extended attributes as Atropos shows them,
// other than the symbolic link target and the compressed data, which are
// the file's own content. Large values are cut to 64 KiB.
func (v *apfsVol) xattrs(in *apfsInode) ([]ExtXattr, error) {
	var out []ExtXattr
	var first error
	for _, x := range in.xattrs {
		if x.name == apfsSymlinkXattr {
			continue
		}
		val, err := v.xattrValue(x, 64<<10)
		if err != nil {
			if first == nil {
				first = fmt.Errorf("%s: %v", x.name, err)
			}
			continue
		}
		out = append(out, ExtXattr{Name: x.name, Value: val})
	}
	return out, first
}

func (v *apfsVol) target(in *apfsInode) string {
	for _, x := range in.xattrs {
		if x.name == apfsSymlinkXattr {
			b, _ := v.xattrValue(x, 4096)
			return apfsCString(b)
		}
	}
	return ""
}

func (v *apfsVol) decmpfs(in *apfsInode) (decmpfs, bool) {
	if in.bsd&apfsUFCompress == 0 {
		return decmpfs{}, false
	}
	for _, x := range in.xattrs {
		if x.name == "com.apple.decmpfs" {
			b, err := v.xattrValue(x, 1<<20)
			if err != nil {
				return decmpfs{}, false
			}
			return decmpfsFrom([]ExtXattr{{Name: x.name, Value: b}})
		}
	}
	return decmpfs{}, false
}

// fileSize is a file's size as macOS gives it.
func (v *apfsVol) fileSize(in *apfsInode) int64 {
	if h, ok := v.decmpfs(in); ok {
		return h.size
	}
	return in.size
}

// content returns a file's data, decompressed if it is compressed.
func (v *apfsVol) content(in *apfsInode) (io.Reader, int64, error) {
	if h, ok := v.decmpfs(in); ok {
		var rsrc io.ReaderAt
		var rsize int64
		for _, x := range in.xattrs {
			if x.name == apfsRsrcXattr {
				if x.stream != 0 {
					s, err := v.stream(x.stream, x.size)
					if err != nil {
						return nil, 0, fmt.Errorf("resource fork: %v", err)
					}
					rsrc, rsize = s, x.size
				} else {
					rsrc, rsize = bytes.NewReader(x.data), int64(len(x.data))
				}
			}
		}
		b, err := decmpfsDecode(h, rsrc, rsize)
		if err != nil {
			return nil, 0, err
		}
		return bytes.NewReader(b), int64(len(b)), nil
	}
	if !in.hasStream || in.size == 0 {
		return bytes.NewReader(nil), 0, nil
	}
	segs, err := v.extents(in.private, in.size)
	if err != nil {
		return nil, 0, err
	}
	return &segReader{r: v.c.r, segs: segs}, in.size, nil
}

// ---------------------------------------------------------------- view ----

// apfsView is one volume, or one of its snapshots, as a file system.
type apfsView struct {
	v       *apfsVol
	live    *apfsVol // the volume itself, when v is a snapshot
	mu      sync.Mutex
	snaps   map[string]*apfsView
	orphans []*apfsInode
	orphOK  bool
}

func (a *apfsView) Describe() string {
	if a.v.snapName != "" {
		return a.live.describe() + ", snapshot " + a.v.snapName
	}
	return a.v.describe()
}

func (a *apfsView) Close() {}

func apfsSnapFolder(s apfsSnap) string { return apfsSnapPrefix + s.name + ">" }

// snapView opens a snapshot by its folder name.
func (a *apfsView) snapView(folder string) (*apfsView, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if sv, ok := a.snaps[folder]; ok {
		return sv, nil
	}
	for _, s := range a.v.snaps {
		if apfsSnapFolder(s) == folder {
			sv, err := a.v.snapshot(s)
			if err != nil {
				return nil, err
			}
			if a.snaps == nil {
				a.snaps = map[string]*apfsView{}
			}
			a.snaps[folder] = &apfsView{v: sv, live: a.v}
			return a.snaps[folder], nil
		}
	}
	return nil, fmt.Errorf("no snapshot %s", folder)
}

// route sends a path into a snapshot or the orphan folder.
func (a *apfsView) route(parts []string) (*apfsView, []string, error) {
	if len(parts) > 0 && a.v.snapName == "" && strings.HasPrefix(parts[0], apfsSnapPrefix) && strings.HasSuffix(parts[0], ">") {
		sv, err := a.snapView(parts[0])
		return sv, parts[1:], err
	}
	return a, parts, nil
}

func (a *apfsView) lookup(parts []string) (*apfsInode, error) {
	cur := uint64(apfsRootDir)
	path := "/"
	for i, p := range parts {
		if i == 0 && p == OrphanDir {
			return nil, errors.New("not a file")
		}
		e, ok := a.v.child(cur, p)
		if !ok {
			return nil, fmt.Errorf("%s: no such file or directory", join(path, p))
		}
		cur, path = e.id, join(path, p)
	}
	return a.v.inode(cur)
}

func (a *apfsView) entry(name, path string, in *apfsInode, added uint64) Entry {
	x := Entry{Name: name, Path: path, IsDir: in.isDir(), Modified: unixNano(apfsTime(in.mod)), Accessed: unixNano(apfsTime(in.access)),
		Changed: unixNano(apfsTime(in.change)), Born: unixNano(apfsTime(in.create))}
	var notes []string
	switch t := in.entryType(); t {
	case "file":
		x.Size = a.v.fileSize(in)
		if in.nlink > 1 {
			notes = append(notes, fmt.Sprintf("hard link (%d names)", in.nlink))
		}
		if h, ok := a.v.decmpfs(in); ok {
			notes = append(notes, "compressed ("+decmpfsMethod(h.method)+")")
		}
	case "directory":
	case "symbolic link":
		notes = append(notes, "symbolic link to "+a.v.target(in))
	default:
		notes = append(notes, t)
	}
	if t := apfsTime(added); t.Valid {
		notes = append(notes, "added "+t.T.Format("2006-01-02 15:04:05")+" UTC")
	}
	x.Note = strings.Join(notes, "; ")
	return x
}

func (a *apfsView) List(path string) ([]Entry, error) {
	_, parts, err := clean(path)
	if err != nil {
		return nil, err
	}
	base := ""
	if len(parts) > 0 && strings.HasPrefix(parts[0], apfsSnapPrefix) && a.v.snapName == "" {
		base = "/" + parts[0]
	}
	w, rest, err := a.route(parts)
	if err != nil {
		return nil, err
	}
	if len(rest) > 0 && rest[0] == OrphanDir && w.v.snapName == "" {
		return w.orphanEntries(base), nil
	}
	cur := uint64(apfsRootDir)
	for _, p := range rest {
		e, ok := w.v.child(cur, p)
		if !ok {
			return nil, fmt.Errorf("%s: no such file or directory", path)
		}
		cur = e.id
	}
	dirIn, err := w.v.inode(cur)
	if err != nil {
		return nil, err
	}
	if !dirIn.isDir() {
		return nil, fmt.Errorf("%s is a file", path)
	}
	dpath := base + "/" + strings.Join(rest, "/")
	kids, err := w.v.children(cur, 0)
	if err != nil && len(kids) == 0 {
		return nil, err
	}
	var out []Entry
	for _, k := range kids {
		in, err := w.v.inode(k.id)
		if err != nil {
			out = append(out, Entry{Name: k.name, Path: join(dpath, k.name), Note: "inode not readable: " + err.Error()})
			continue
		}
		out = append(out, w.entry(k.name, join(dpath, k.name), in, k.added))
	}
	if len(rest) == 0 && w.v.snapName == "" {
		for _, s := range w.v.snaps {
			out = append(out, Entry{Name: apfsSnapFolder(s), Path: "/" + apfsSnapFolder(s), IsDir: true, Born: unixNano(s.created),
				Note: fmt.Sprintf("snapshot taken %s (transaction %d): the volume as it was then", s.created.T.Format("2006-01-02 15:04:05 UTC"), s.xid)})
		}
		// Finding them reads every record of the volume: on a large one,
		// the folder is shown without counting them first.
		if w.v.files+w.v.dirs > apfsCountOrphansBelow {
			out = append(out, Entry{Name: OrphanDir, Path: "/" + OrphanDir, IsDir: true,
				Note: "files no folder names (deleted while a program still had them open, or in use with no name); opening it reads the whole volume"})
		} else if orph := w.orphanEntries(""); len(orph) > 0 {
			out = append(out, Entry{Name: OrphanDir, Path: "/" + OrphanDir, IsDir: true,
				Note: fmt.Sprintf("%d files no folder names: deleted while a program still had them open, or in use with no name", len(orph))})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// orphanEntries lists the inodes no name leads to.
func (a *apfsView) orphanEntries(base string) []Entry {
	a.mu.Lock()
	if !a.orphOK {
		a.orphans = a.v.unnamed(nil)
		a.orphOK = true
	}
	list := a.orphans
	a.mu.Unlock()
	var out []Entry
	for _, in := range list {
		name := fmt.Sprintf("inode %d", in.id)
		x := a.entry(name, base+"/"+OrphanDir+"/"+name, in, 0)
		if in.name != "" {
			x.Note = strings.TrimPrefix(x.Note+"; was named "+in.name, "; ")
		}
		out = append(out, x)
	}
	return out
}

func (a *apfsView) Open(path string) (io.Reader, int64, error) {
	_, parts, err := clean(path)
	if err != nil {
		return nil, 0, err
	}
	w, rest, err := a.route(parts)
	if err != nil {
		return nil, 0, err
	}
	if len(rest) == 0 {
		return nil, 0, fmt.Errorf("%s is a directory", path)
	}
	var in *apfsInode
	if rest[0] == OrphanDir && len(rest) == 2 && w.v.snapName == "" {
		var id uint64
		if _, err := fmt.Sscanf(rest[1], "inode %d", &id); err != nil {
			return nil, 0, fmt.Errorf("%s: no such file", path)
		}
		in, err = w.v.inode(id)
	} else {
		in, err = w.lookup(rest)
	}
	if err != nil {
		return nil, 0, err
	}
	switch t := in.entryType(); t {
	case "file":
	case "directory":
		return nil, 0, fmt.Errorf("%s is a directory", path)
	case "symbolic link":
		return nil, 0, fmt.Errorf("%s is a symbolic link to %s; links are not followed", path, w.v.target(in))
	default:
		return nil, 0, fmt.Errorf("%s is a %s, which has no content", path, t)
	}
	r, n, err := w.v.content(in)
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %v", path, err)
	}
	return r, n, nil
}

// unnamed returns the inodes of the volume that no folder names, apart
// from the volume's own (below 16). named, if given, holds the inodes
// already reached by name; otherwise every folder is read to find them.
func (v *apfsVol) unnamed(named map[uint64]bool) []*apfsInode {
	if named == nil {
		named = map[uint64]bool{}
		hashed := v.hashedNames()
		v.tree.scan(nil, nil, func(k, d []byte) bool {
			if len(k) >= 8 && apfsOrd(k)&15 == apfsTDirRec {
				if e, ok := parseAPFSDirent(k, d, hashed); ok {
					named[e.id] = true
				}
			}
			return len(named) < 1<<24
		})
	}
	var out []*apfsInode
	v.tree.scan(nil, nil, func(k, d []byte) bool {
		if len(k) < 8 || apfsOrd(k)&15 != apfsTInode {
			return true
		}
		id := apfsOrd(k) >> 4
		if id < apfsFirstUser || named[id] {
			return true
		}
		if in, ok := parseAPFSInode(id, d); ok {
			out = append(out, in)
		}
		return len(out) < extOrphanMax
	})
	for i, in := range out {
		if full, err := v.inode(in.id); err == nil {
			out[i] = full
		}
	}
	return out
}

// ------------------------------------------------------------- opening ----

// apfsDisk opens a container as a disk whose partitions are its volumes.
func apfsParts(r io.ReaderAt, off, size int64, first int, where string) ([]partition, string, error) {
	c, err := openAPFS(r, off, size)
	if err != nil {
		return nil, "", err
	}
	vols := c.volumes()
	var parts []partition
	for _, v := range vols {
		p := partition{index: first + len(parts), offset: off, length: size, label: "APFS volume " + where}
		if v.err != nil && v.tree == nil {
			p.content = v.describe() + " (not opened: " + v.err.Error() + ")"
		} else {
			p.fs, p.content = &apfsView{v: v}, v.describe()
		}
		parts = append(parts, p)
	}
	desc := fmt.Sprintf("APFS container, %s, UUID %s", plural(len(vols), "volume"), apfsUUID(c.uuid))
	if len(parts) > 0 {
		desc += fmt.Sprintf(" (partitions p%d to p%d)", first, first+len(parts)-1)
	}
	if c.note != "" {
		desc += "; " + c.note
	}
	return parts, desc, nil
}

func openAPFSDisk(r io.ReaderAt, size int64) (FS, error) {
	parts, desc, err := apfsParts(r, 0, size, 1, "in the container")
	if err != nil {
		return nil, err
	}
	if len(parts) == 0 {
		return nil, errors.New("an APFS container with no volumes")
	}
	return &disk{scheme: "APFS", parts: parts, notes: []string{desc}}, nil
}

// APFSVolumes returns the APFS volumes an opened image holds that could
// be opened, described as ExtVolumes with Kind "APFS" and Index the
// volume's place in its container.
func APFSVolumes(fsys FS) []ExtVolume {
	vol := func(a *apfsView, where string) ExtVolume {
		v := a.v
		return ExtVolume{Where: where, Describe: v.describe(), Kind: "APFS", Label: v.name, R: v.c.r, Size: v.c.size,
			UUID: apfsUUID(v.uuid), Index: v.index, Offset: v.c.off, Role: apfsRoleName(v.role)}
	}
	switch v := fsys.(type) {
	case *disk:
		var out []ExtVolume
		for _, p := range v.parts {
			if av, ok := p.fs.(*apfsView); ok {
				out = append(out, vol(av, fmt.Sprintf("/p%d", p.index)))
			}
		}
		return out
	case vdiskFS:
		return APFSVolumes(v.FS)
	case ewfFS:
		return APFSVolumes(v.FS)
	}
	return nil
}

// IsAPFS reports whether v is an APFS volume.
func (v ExtVolume) IsAPFS() bool { return v.Kind == "APFS" }
