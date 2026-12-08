package imagetest

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"sort"
	"time"
	"unicode/utf16"

	"github.com/DanDreadless/atropos/internal/plist/plisttest"
)

// APFS containers laid out as Apple's "Apple File System Reference"
// describes, for tests: 4 KiB blocks, checkpoints in a descriptor area,
// the container's object map naming each volume's superblock, and for
// each volume an object map and a file system B-tree (an index root over
// leaves), with snapshots and an earlier checkpoint that share the
// leaves that did not change, as copy on write leaves them.

const apfsBS = 4096

// APFSTime is the time every test file is given unless set, in Unix
// nanoseconds: created at T, modified T+60s, changed T+120s, accessed
// T+180s, and added to its folder at T.
var APFSTime = time.Date(2024, 3, 5, 10, 0, 0, 123456789, time.UTC).UnixNano()

// APFSFile is one file or folder of a test volume.
type APFSFile struct {
	ID, Parent uint64
	Name       string
	Dir        bool
	Mode       uint16 // with the type bits; 0 gives 0100644, 040755 or 0120755
	UID, GID   uint32
	Times      [4]int64 // created, modified, changed, accessed, Unix ns
	Added      int64    // when put in its folder, Unix ns; 0 gives the creation time
	Data       []byte
	Link       string // a symbolic link's target
	Xattrs     []APFSXattr
	BSD        uint32
	Names      []APFSName // further names: hard links
	NLink      int32      // set to give a link count other than the names'
	Unnamed    bool       // no folder names it
	Fragment   bool       // one extent per block, the second block's first
}

// APFSName is a further name of a file.
type APFSName struct {
	Parent uint64
	Name   string
}

// APFSXattr is an extended attribute, in its record or (Stream) in a
// data stream of its own.
type APFSXattr struct {
	Name   string
	Value  []byte
	Stream bool
}

// APFSSnapshot is a snapshot of a volume: its files when it was taken.
type APFSSnapshot struct {
	Name    string
	Created int64
	Files   []APFSFile
}

// APFSVolume describes a test volume. Earlier, when set, is the volume's
// files as of an earlier checkpoint of the container.
type APFSVolume struct {
	Name          string
	Role          uint16
	CaseSensitive bool // plain directory keys, names compared exactly
	Sealed        bool // file extents in a tree of their own
	Encrypted     bool
	Files         []APFSFile
	Snapshot      *APFSSnapshot
	Earlier       []APFSFile
}

// APFSContainer describes a test container.
type APFSContainer struct {
	Volumes []APFSVolume
}

const (
	apfsSnapXid  = 5
	apfsEarlyXid = 8
	apfsLiveXid  = 10
)

type apfsImg struct {
	b    []byte
	next uint64
}

func (m *apfsImg) alloc(n int) uint64 {
	at := m.next
	m.next += uint64(n)
	if need := int(m.next) * apfsBS; need > len(m.b) {
		m.b = append(m.b, make([]byte, need-len(m.b)+64*apfsBS)...)
	}
	return at
}

func (m *apfsImg) blk(n uint64) []byte { return m.b[n*apfsBS : (n+1)*apfsBS] }

// apfsSum is the Fletcher-64 checksum of an object.
func apfsSum(b []byte) uint64 {
	const mod = 0xFFFFFFFF
	var s1, s2 uint64
	for i := 8; i+4 <= len(b); i += 4 {
		s1 = (s1 + uint64(binary.LittleEndian.Uint32(b[i:]))) % mod
		s2 = (s2 + s1) % mod
	}
	c1 := mod - ((s1 + s2) % mod)
	c2 := mod - ((s1 + c1) % mod)
	return c2<<32 | c1
}

func apfsObj(b []byte, oid, xid uint64, typ, sub uint32) {
	le := binary.LittleEndian
	le.PutUint64(b[8:], oid)
	le.PutUint64(b[16:], xid)
	le.PutUint32(b[24:], typ)
	le.PutUint32(b[28:], sub)
}

func apfsSeal(b []byte) { binary.LittleEndian.PutUint64(b, apfsSum(b)) }

type apfsRec struct {
	id   uint64
	typ  uint8
	sub  []byte // orders records of one object and type
	k, v []byte
}

func apfsHdr(id uint64, typ uint8) []byte {
	return binary.LittleEndian.AppendUint64(nil, id|uint64(typ)<<60)
}

func apfsXf(fields ...[]byte) []byte {
	// fields: type, then data, alternately packed as [type byte]+data.
	le := binary.LittleEndian
	hdr := le.AppendUint16(nil, uint16(len(fields)))
	var data []byte
	for _, f := range fields {
		data = append(data, f[1:]...)
		for len(data)%8 != 0 {
			data = append(data, 0)
		}
	}
	hdr = le.AppendUint16(hdr, uint16(len(data)))
	for _, f := range fields {
		hdr = append(hdr, f[0], 0)
		hdr = le.AppendUint16(hdr, uint16(len(f)-1))
	}
	return append(hdr, data...)
}

func apfsDstream(size int64) []byte {
	le := binary.LittleEndian
	b := le.AppendUint64(nil, uint64(size))
	b = le.AppendUint64(b, uint64((size+apfsBS-1)/apfsBS*apfsBS))
	return append(b, make([]byte, 24)...)
}

// apfsVolBuild holds a volume's leaves and omap entries across its
// versions.
type apfsVolBuild struct {
	m       *apfsImg
	vol     APFSVolume
	base    uint64 // virtual ids of this volume's tree nodes
	omap    []apfsMapEnt
	latest  map[uint64]apfsVer // per node oid: the newest version written
	data    map[string]uint64  // file data already written
	fext    [][2][]byte        // sealed: the live version's extents
	streams uint64
}

type apfsVer struct {
	content string
	xid     uint64
}

type apfsMapEnt struct{ oid, xid, paddr uint64 }

func (vb *apfsVolBuild) writeData(key string, d []byte) uint64 {
	if b, ok := vb.data[key]; ok {
		return b
	}
	n := (len(d) + apfsBS - 1) / apfsBS
	at := vb.m.alloc(max(n, 1))
	copy(vb.m.b[at*apfsBS:], d)
	vb.data[key] = at
	return at
}

// extents writes a stream's data and returns its extent records.
func (vb *apfsVolBuild) extents(stream uint64, d []byte, fragment bool, live bool) []apfsRec {
	if len(d) == 0 {
		return nil
	}
	le := binary.LittleEndian
	var out []apfsRec
	add := func(logical uint64, length int, phys uint64) {
		if vb.vol.Sealed {
			if live {
				k := le.AppendUint64(le.AppendUint64(nil, stream), logical)
				v := le.AppendUint64(le.AppendUint64(nil, uint64(length)), phys)
				vb.fext = append(vb.fext, [2][]byte{k, v})
			}
			return
		}
		k := append(apfsHdr(stream, 8), le.AppendUint64(nil, logical)...)
		v := le.AppendUint64(le.AppendUint64(nil, uint64(length)), phys)
		v = le.AppendUint64(v, 0)
		out = append(out, apfsRec{id: stream, typ: 8, sub: binary.BigEndian.AppendUint64(nil, logical), k: k, v: v})
	}
	key := string(le.AppendUint64(nil, stream)) + string(d)
	switch {
	case fragment && len(d) > apfsBS:
		// Each block its own extent, written in the opposite order.
		n := (len(d) + apfsBS - 1) / apfsBS
		for i := n - 1; i >= 0; i-- {
			part := d[i*apfsBS : min(len(d), (i+1)*apfsBS)]
			phys := vb.writeData(key+string(rune(i)), part)
			add(uint64(i*apfsBS), (len(part)+apfsBS-1)/apfsBS*apfsBS, phys)
		}
	case bytes.Contains(d, make([]byte, apfsBS)) && len(d) > 2*apfsBS:
		// A sparse file: blocks of zeros are holes.
		for i := 0; i*apfsBS < len(d); i++ {
			part := d[i*apfsBS : min(len(d), (i+1)*apfsBS)]
			if bytes.Equal(part, make([]byte, len(part))) {
				continue
			}
			add(uint64(i*apfsBS), apfsBS, vb.writeData(key+string(rune(i)), part))
		}
	default:
		add(0, (len(d)+apfsBS-1)/apfsBS*apfsBS, vb.writeData(key, d))
	}
	sort.Slice(vb.fext, func(i, j int) bool { return bytes.Compare(vb.fext[i][0], vb.fext[j][0]) < 0 })
	return out
}

func (f APFSFile) times() [4]int64 {
	t := f.Times
	if t == [4]int64{} {
		t = [4]int64{APFSTime, APFSTime + 60e9, APFSTime + 120e9, APFSTime + 180e9}
	}
	return t
}

func (f APFSFile) mode() uint16 {
	switch {
	case f.Mode != 0:
		return f.Mode
	case f.Dir:
		return 040755
	case f.Link != "":
		return 0120755
	}
	return 0100644
}

func apfsNameHash(name string) uint32 { return crc32.ChecksumIEEE([]byte(name)) & 0x3FFFFF }

// records gives a version of the volume as file system records.
func (vb *apfsVolBuild) records(files []APFSFile, live bool) []apfsRec {
	le := binary.LittleEndian
	children := map[uint64]int{}
	for _, f := range files {
		if !f.Unnamed {
			children[f.Parent]++
		}
		for _, n := range f.Names {
			children[n.Parent]++
		}
	}
	all := append([]APFSFile{
		{ID: 2, Parent: 1, Name: "root", Dir: true},
		{ID: 3, Parent: 1, Name: "private-dir", Dir: true},
	}, files...)
	var out []apfsRec
	for _, f := range all {
		t := f.times()
		mode := f.mode()
		v := le.AppendUint64(nil, f.Parent)
		v = le.AppendUint64(v, f.ID) // private id: the data stream is the inode's
		for _, x := range t[:3] {
			v = le.AppendUint64(v, uint64(x))
		}
		v = le.AppendUint64(v, uint64(t[3]))
		v = le.AppendUint64(v, 0) // internal flags
		nl := int32(1 + len(f.Names))
		if f.Dir {
			nl = int32(children[f.ID])
		}
		if f.NLink != 0 {
			nl = f.NLink
		}
		if f.NLink < 0 {
			nl = 0
		}
		v = le.AppendUint32(v, uint32(nl))
		v = le.AppendUint32(v, 0) // protection class
		v = le.AppendUint32(v, 0) // write generation
		v = le.AppendUint32(v, f.BSD)
		uid, gid := f.UID, f.GID
		if uid == 0 && gid == 0 && f.ID >= 16 {
			uid, gid = 501, 20
		}
		v = le.AppendUint32(v, uid)
		v = le.AppendUint32(v, gid)
		v = le.AppendUint16(v, mode)
		v = le.AppendUint16(v, 0)
		v = le.AppendUint64(v, 0) // uncompressed size
		xf := [][]byte{append([]byte{4}, append([]byte(f.Name), 0)...)}
		if len(f.Data) > 0 {
			xf = append(xf, append([]byte{8}, apfsDstream(int64(len(f.Data)))...))
		}
		v = append(v, apfsXf(xf...)...)
		out = append(out, apfsRec{id: f.ID, typ: 3, k: apfsHdr(f.ID, 3), v: v})
		names := f.Names
		if !f.Unnamed && f.ID > 3 {
			names = append([]APFSName{{f.Parent, f.Name}}, names...)
		}
		added := f.Added
		if added == 0 {
			added = t[0]
		}
		dtype := uint16(8)
		switch {
		case f.Dir:
			dtype = 4
		case f.Link != "":
			dtype = 10
		}
		for _, n := range names {
			nm := append([]byte(n.Name), 0)
			var k []byte
			var sub []byte
			if vb.vol.CaseSensitive {
				k = le.AppendUint16(apfsHdr(n.Parent, 9), uint16(len(nm)))
				sub = []byte(n.Name)
			} else {
				h := apfsNameHash(n.Name)
				k = le.AppendUint32(apfsHdr(n.Parent, 9), uint32(len(nm))|h<<10)
				sub = append(binary.BigEndian.AppendUint32(nil, h), n.Name...)
			}
			k = append(k, nm...)
			dv := le.AppendUint64(nil, f.ID)
			dv = le.AppendUint64(dv, uint64(added))
			dv = le.AppendUint16(dv, dtype)
			out = append(out, apfsRec{id: n.Parent, typ: 9, sub: sub, k: k, v: dv})
		}
		xs := f.Xattrs
		if f.Link != "" {
			xs = append([]APFSXattr{{Name: "com.apple.fs.symlink", Value: append([]byte(f.Link), 0)}}, xs...)
		}
		for i, x := range xs {
			nm := append([]byte(x.Name), 0)
			k := append(le.AppendUint16(apfsHdr(f.ID, 4), uint16(len(nm))), nm...)
			var xv []byte
			if x.Stream {
				sid := 1_000_000 + f.ID*16 + uint64(i)
				xd := append(le.AppendUint64(nil, sid), apfsDstream(int64(len(x.Value)))...)
				xv = append(le.AppendUint16(le.AppendUint16(nil, 1), uint16(len(xd))), xd...)
				out = append(out, vb.extents(sid, x.Value, false, live)...)
			} else {
				fl := uint16(2)
				if x.Name == "com.apple.fs.symlink" {
					fl |= 4
				}
				xv = append(le.AppendUint16(le.AppendUint16(nil, fl), uint16(len(x.Value))), x.Value...)
			}
			out = append(out, apfsRec{id: f.ID, typ: 4, sub: []byte(x.Name), k: k, v: xv})
		}
		out = append(out, vb.extents(f.ID, f.Data, f.Fragment, live)...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.id != b.id {
			return a.id < b.id
		}
		if a.typ != b.typ {
			return a.typ < b.typ
		}
		return bytes.Compare(a.sub, b.sub) < 0
	})
	return out
}

// apfsNode lays out a B-tree node with variable-size keys and values.
func apfsNode(kv [][2][]byte, level int, root bool, oid, xid uint64, typ, sub uint32, nodes int) ([]byte, bool) {
	b := make([]byte, apfsBS)
	le := binary.LittleEndian
	flags := uint16(0)
	if root {
		flags |= 1
	}
	if level == 0 {
		flags |= 2
	}
	toc := 8 * len(kv)
	vend := apfsBS
	if root {
		vend -= 40
	}
	kpos, vpos := 56+toc, vend
	var longK, longV int
	for i, e := range kv {
		if kpos+len(e[0]) > vpos-len(e[1]) {
			return nil, false
		}
		copy(b[kpos:], e[0])
		vpos -= len(e[1])
		copy(b[vpos:], e[1])
		t := b[56+8*i:]
		le.PutUint16(t, uint16(kpos-56-toc))
		le.PutUint16(t[2:], uint16(len(e[0])))
		le.PutUint16(t[4:], uint16(vend-vpos))
		le.PutUint16(t[6:], uint16(len(e[1])))
		kpos += len(e[0])
		longK, longV = max(longK, len(e[0])), max(longV, len(e[1]))
	}
	le.PutUint16(b[32:], flags)
	le.PutUint16(b[34:], uint16(level))
	le.PutUint32(b[36:], uint32(len(kv)))
	le.PutUint16(b[40:], 0)
	le.PutUint16(b[42:], uint16(toc))
	le.PutUint16(b[44:], uint16(kpos-56-toc))
	le.PutUint16(b[46:], uint16(vpos-kpos))
	if root {
		info := b[apfsBS-40:]
		bflags := uint32(0)
		if typ&0x40000000 != 0 {
			bflags |= 0x10
		}
		le.PutUint32(info, bflags)
		le.PutUint32(info[4:], apfsBS)
		le.PutUint32(info[16:], uint32(longK))
		le.PutUint32(info[20:], uint32(longV))
		le.PutUint64(info[24:], uint64(len(kv)))
		le.PutUint64(info[32:], uint64(nodes))
	}
	t := uint32(3)
	if root {
		t = 2
	}
	apfsObj(b, oid, xid, t|typ&0xC0000000, sub)
	apfsSeal(b)
	return b, true
}

// apfsFixedRoot lays out a single-node tree of 16-byte keys and values
// (an object map, or a sealed volume's extents).
func apfsFixedRoot(kv [][2][]byte, paddr, xid uint64, sub uint32) []byte {
	b := make([]byte, apfsBS)
	le := binary.LittleEndian
	toc := 4 * len(kv)
	vend := apfsBS - 40
	for i, e := range kv {
		koff := 16 * i
		copy(b[56+toc+koff:], e[0])
		voff := 16 * (i + 1)
		copy(b[vend-voff:], e[1])
		le.PutUint16(b[56+4*i:], uint16(koff))
		le.PutUint16(b[56+4*i+2:], uint16(voff))
	}
	le.PutUint16(b[32:], 1|2|4)
	le.PutUint32(b[36:], uint32(len(kv)))
	le.PutUint16(b[42:], uint16(toc))
	info := b[apfsBS-40:]
	le.PutUint32(info, 0x10|0x4) // physical; ghosts allowed
	le.PutUint32(info[4:], apfsBS)
	le.PutUint32(info[8:], 16)
	le.PutUint32(info[12:], 16)
	le.PutUint32(info[16:], 16)
	le.PutUint32(info[20:], 16)
	le.PutUint64(info[24:], uint64(len(kv)))
	le.PutUint64(info[32:], 1)
	apfsObj(b, paddr, xid, 0x40000002, sub)
	apfsSeal(b)
	return b
}

// node writes a node, or reuses the newest version of it if the content
// is the same, and returns its virtual id.
func (vb *apfsVolBuild) node(oid, xid uint64, content string, make func() []byte) {
	if l, ok := vb.latest[oid]; ok && l.content == content {
		return
	}
	at := vb.m.alloc(1)
	copy(vb.m.blk(at), make())
	vb.omap = append(vb.omap, apfsMapEnt{oid, xid, at})
	vb.latest[oid] = apfsVer{content, xid}
}

// tree writes one version of the file system tree and returns its root's
// virtual id.
func (vb *apfsVolBuild) tree(files []APFSFile, xid uint64, live bool) uint64 {
	recs := vb.records(files, live)
	// Leaves: records grouped by object id in eights, so a change touches
	// only its own leaf, and split when they would not fit.
	type leaf struct {
		oid uint64
		kv  [][2][]byte
	}
	var leaves []leaf
	for i := 0; i < len(recs); {
		bucket := recs[i].id / 8
		var group [][2][]byte
		for i < len(recs) && recs[i].id/8 == bucket {
			group = append(group, [2][]byte{recs[i].k, recs[i].v})
			i++
		}
		for part := 0; len(group) > 0; part++ {
			n, size := 0, 56
			for n < len(group) && size+8+len(group[n][0])+len(group[n][1]) < apfsBS-64 {
				size += 8 + len(group[n][0]) + len(group[n][1])
				n++
			}
			leaves = append(leaves, leaf{vb.base + 0x100 + bucket*16 + uint64(part), group[:n]})
			group = group[n:]
		}
	}
	var index [][2][]byte
	for _, l := range leaves {
		var c bytes.Buffer
		for _, e := range l.kv {
			c.Write(e[0])
			c.Write(e[1])
		}
		kv := l.kv
		oid := l.oid
		vb.node(oid, xid, c.String(), func() []byte {
			b, ok := apfsNode(kv, 0, false, oid, xid, 0, 0x0e, 0)
			if !ok {
				panic("apfs test leaf too full")
			}
			return b
		})
		index = append(index, [2][]byte{kv[0][0], binary.LittleEndian.AppendUint64(nil, oid)})
	}
	var c bytes.Buffer
	for _, e := range index {
		c.Write(e[0])
		c.Write(e[1])
	}
	root := vb.base + 4
	vb.node(root, xid, c.String(), func() []byte {
		b, ok := apfsNode(index, 1, true, root, xid, 0, 0x0e, len(leaves)+1)
		if !ok {
			panic("apfs test index too full")
		}
		return b
	})
	return root
}

func (vb *apfsVolBuild) omapObj(xid uint64) uint64 {
	le := binary.LittleEndian
	sort.Slice(vb.omap, func(i, j int) bool {
		if vb.omap[i].oid != vb.omap[j].oid {
			return vb.omap[i].oid < vb.omap[j].oid
		}
		return vb.omap[i].xid < vb.omap[j].xid
	})
	var kv [][2][]byte
	for _, e := range vb.omap {
		k := le.AppendUint64(le.AppendUint64(nil, e.oid), e.xid)
		v := le.AppendUint64(le.AppendUint64(nil, uint64(apfsBS)<<32), e.paddr)
		kv = append(kv, [2][]byte{k, v})
	}
	if len(kv) > 100 {
		panic("apfs test object map too full")
	}
	root := vb.m.alloc(1)
	copy(vb.m.blk(root), apfsFixedRoot(kv, root, xid, 0x0b))
	return apfsOmapPhys(vb.m, root, xid)
}

func apfsOmapPhys(m *apfsImg, treeRoot, xid uint64) uint64 {
	at := m.alloc(1)
	b := m.blk(at)
	le := binary.LittleEndian
	le.PutUint32(b[40:], 0x40000002)
	le.PutUint32(b[44:], 0x40000002)
	le.PutUint64(b[48:], treeRoot)
	apfsObj(b, at, xid, 0x4000000b, 0)
	apfsSeal(b)
	return at
}

func apfsU16(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// superblock writes a volume superblock.
func (vb *apfsVolBuild) superblock(at, oid, xid, omap, root, snapMeta, fext uint64, uuid [16]byte) {
	b := vb.m.blk(at)
	le := binary.LittleEndian
	v := vb.vol
	copy(b[32:], "APSB")
	inc := uint64(0)
	if !v.CaseSensitive {
		inc |= 1
	} else {
		inc |= 0 // case-sensitive and sensitive to normalisation: plain keys
	}
	if v.Sealed {
		inc |= 0x20
	}
	le.PutUint64(b[56:], inc)
	le.PutUint64(b[64:], uint64(APFSTime+3600e9))
	le.PutUint32(b[116:], 2) // virtual B-tree
	le.PutUint32(b[124:], 0x40000002)
	le.PutUint64(b[128:], omap)
	le.PutUint64(b[136:], root)
	le.PutUint64(b[152:], snapMeta)
	le.PutUint64(b[184:], uint64(len(v.Files)))
	copy(b[240:256], uuid[:])
	le.PutUint64(b[256:], uint64(APFSTime+3000e9))
	if !v.Encrypted {
		le.PutUint64(b[264:], 1)
	}
	copy(b[272:], "newfs_apfs (2142.81.1)")
	copy(b[320:], "apfs_kext (2142.81.1)")
	copy(b[704:], v.Name)
	le.PutUint16(b[964:], v.Role)
	le.PutUint64(b[1032:], fext)
	le.PutUint32(b[1040:], 0x40000002)
	apfsObj(b, oid, xid, 0x0d, 0)
	apfsSeal(b)
}

// Build lays the container out.
func (c APFSContainer) Build() []byte {
	m := &apfsImg{next: 16}
	m.alloc(0)
	le := binary.LittleEndian
	var early, live []apfsMapEnt // the container's object map entries
	hasEarly := false
	for i, v := range c.Volumes {
		oid := uint64(1024 + i)
		uuid := [16]byte{0xA0, byte(i), 0x11, 0x22, 0x33, 0x44, 0x45, 0x55, 0x86, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, byte(i)}
		vb := &apfsVolBuild{m: m, vol: v, base: uint64(0x10000 * (i + 1)), latest: map[uint64]apfsVer{}, data: map[string]uint64{}}
		if v.Encrypted {
			at := m.alloc(1)
			vb.superblock(at, oid, apfsLiveXid, 0, 0, 0, 0, uuid)
			live = append(live, apfsMapEnt{oid, apfsLiveXid, at})
			continue
		}
		var snapRoot, earlyRoot uint64
		if v.Snapshot != nil {
			snapRoot = vb.tree(v.Snapshot.Files, apfsSnapXid, false)
		}
		if v.Earlier != nil {
			hasEarly = true
			earlyRoot = vb.tree(v.Earlier, apfsEarlyXid, false)
		}
		liveRoot := vb.tree(v.Files, apfsLiveXid, true)
		var fext uint64
		if v.Sealed {
			fext = m.alloc(1)
			copy(m.blk(fext), apfsFixedRoot(vb.fext, fext, apfsLiveXid, 0x1f))
		}
		omap := vb.omapObj(apfsLiveXid)
		var snapMeta uint64
		if s := v.Snapshot; s != nil {
			sb := m.alloc(1)
			vb.superblock(sb, oid, apfsSnapXid, omap, snapRoot, 0, 0, uuid)
			name := append([]byte(s.Name), 0)
			mv := le.AppendUint64(nil, 0)
			mv = le.AppendUint64(mv, sb)
			mv = le.AppendUint64(mv, uint64(s.Created))
			mv = le.AppendUint64(mv, uint64(s.Created))
			mv = le.AppendUint64(mv, 0)
			mv = le.AppendUint32(mv, 0x40000002)
			mv = le.AppendUint32(mv, 0)
			mv = le.AppendUint16(mv, uint16(len(name)))
			mv = append(mv, name...)
			nk := append(le.AppendUint16(apfsHdr(1<<60-1, 11), uint16(len(name))), name...)
			snapMeta = m.alloc(1)
			b, _ := apfsNode([][2][]byte{{apfsHdr(apfsSnapXid, 1), mv}, {nk, le.AppendUint64(nil, apfsSnapXid)}}, 0, true, snapMeta, apfsLiveXid, 0x40000000, 0x10, 1)
			copy(m.blk(snapMeta), b)
		}
		if v.Earlier != nil {
			at := m.alloc(1)
			vb.superblock(at, oid, apfsEarlyXid, omap, earlyRoot, snapMeta, 0, uuid)
			early = append(early, apfsMapEnt{oid, apfsEarlyXid, at})
		}
		at := m.alloc(1)
		vb.superblock(at, oid, apfsLiveXid, omap, liveRoot, snapMeta, fext, uuid)
		live = append(live, apfsMapEnt{oid, apfsLiveXid, at})
	}
	// The container's object map holds every version of each volume's
	// superblock.
	var kv [][2][]byte
	ents := append(append([]apfsMapEnt(nil), early...), live...)
	sort.Slice(ents, func(i, j int) bool {
		if ents[i].oid != ents[j].oid {
			return ents[i].oid < ents[j].oid
		}
		return ents[i].xid < ents[j].xid
	})
	for _, e := range ents {
		kv = append(kv, [2][]byte{le.AppendUint64(le.AppendUint64(nil, e.oid), e.xid), le.AppendUint64(le.AppendUint64(nil, uint64(apfsBS)<<32), e.paddr)})
	}
	root := m.alloc(1)
	copy(m.blk(root), apfsFixedRoot(kv, root, apfsLiveXid, 0x0b))
	omap := apfsOmapPhys(m, root, apfsLiveXid)
	m.alloc(8) // some free space at the end
	m.b = m.b[:m.next*apfsBS]
	nx := func(xid uint64) []byte {
		b := make([]byte, apfsBS)
		copy(b[32:], "NXSB")
		le.PutUint32(b[36:], apfsBS)
		le.PutUint64(b[40:], m.next)
		copy(b[72:88], []byte{0xC0, 0x7A, 0x1E, 0x55, 0x01, 0x02, 0x43, 0x04, 0x85, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C})
		le.PutUint64(b[88:], 0x100000)
		le.PutUint64(b[96:], apfsLiveXid+1)
		le.PutUint32(b[104:], 4) // descriptor blocks
		le.PutUint64(b[112:], 1)
		le.PutUint64(b[160:], omap)
		le.PutUint32(b[180:], 100)
		for i := range c.Volumes {
			le.PutUint64(b[184+8*i:], uint64(1024+i))
		}
		apfsObj(b, 1, xid, 0x80000001, 0)
		apfsSeal(b)
		return b
	}
	copy(m.blk(2), nx(apfsLiveXid))
	if hasEarly {
		copy(m.blk(1), nx(apfsEarlyXid))
		copy(m.blk(0), nx(apfsEarlyXid)) // block 0's copy is older, as it may be
	} else {
		copy(m.blk(0), nx(apfsLiveXid))
	}
	return m.b
}

// APFSGPT puts a container in a GPT disk, partition 1 from sector 40.
func APFSGPT(container []byte) []byte {
	img := make([]byte, 40*512+len(container)+34*512)
	le := binary.LittleEndian
	img[446+4] = 0xEE
	le.PutUint32(img[446+8:], 1)
	le.PutUint32(img[446+12:], uint32(len(img)/512-1))
	img[510], img[511] = 0x55, 0xAA
	h := img[512:]
	copy(h, "EFI PART")
	le.PutUint32(h[8:], 0x10000)
	le.PutUint32(h[12:], 92)
	le.PutUint64(h[24:], 1)
	le.PutUint64(h[40:], 34)
	le.PutUint64(h[72:], 2)
	le.PutUint32(h[80:], 128)
	le.PutUint32(h[84:], 128)
	e := img[1024:]
	copy(e, []byte{0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC})
	e[16] = 1
	le.PutUint64(e[32:], 40)
	le.PutUint64(e[40:], uint64(40+len(container)/512-1))
	copy(e[56:], apfsU16("Container"))
	copy(img[40*512:], container)
	return img
}

// APFS file contents in APFSMac.
var (
	APFSReportNow  = []byte("report, second draft\n")
	APFSReportThen = []byte("report, first draft\n")
	APFSShared     = []byte("shared by two names\n")
	APFSBig        = hfsPattern(3*apfsBS + 100)
	APFSSparse     = append(append(bytes.Repeat([]byte{'a'}, apfsBS), make([]byte, apfsBS)...), bytes.Repeat([]byte{'b'}, 100)...)
	APFSSystemLog  = []byte("Mar  5 10:00:00 mac syslogd[100]: ASL Sender Statistics\n")
	APFSOpen       = []byte("deleted while open\n")
)

// APFSMac returns a container like a Mac's, with three volumes:
//
// p1 "Macintosh HD" (System), sealed: /System/Library/CoreServices/
// SystemVersion.plist, and an empty /Users.
//
// p2 "Macintosh HD - Data" (Data), case-insensitive:
//
//	/Users/dan/Downloads/tool.zip  19  quarantine mark (Safari, 2024-03-05
//	                                   10:30:00) and where-from addresses,
//	                                   added 2024-03-05 10:31:00
//	/Users/dan/Downloads/app       20  mode 0755, where-froms, no quarantine
//	/docs/report.txt               22  APFSReportNow (APFSReportThen in the
//	                                   snapshot, with earlier times)
//	/docs/big.bin                  23  APFSBig, one extent per block
//	/docs/zinline.txt              24  zlib in com.apple.decmpfs
//	/docs/zfork.bin                25  zlib in com.apple.ResourceFork
//	/docs/link1, /docs/link2       26  hard links (two names)
//	/docs/sym                      27  symbolic link to report.txt
//	/docs/sparse.bin               28  APFSSparse, a hole in the middle
//	/docs/lzvn.bin                 29  HFSZFork, LZVN in com.apple.ResourceFork
//	/docs/lzfse.txt                30  HFSLZVN, LZFSE in com.apple.decmpfs
//	/private/var/log/system.log    43  APFSSystemLog
//	/docs/many/f000 ... f059       300-359
//	inode 31, named still-open.txt, in the private folder with no links:
//	deleted while open
//
// Its snapshot "com.apple.TimeMachine.2024-03-05-090000.local" (taken
// 2024-03-05 09:00) also has /docs/gone.txt (90), deleted since. The
// earlier checkpoint also has /docs/ckpt-gone.txt (91) and
// /Users/olddir (92) with inner.txt (93), and f000 under the name
// f000-old.
//
// p3 "Secret", encrypted.
func APFSMac() []byte { return APFSMacContainer().Build() }

// APFSMacContainer is APFSMac's description, for variants.
func APFSMacContainer() APFSContainer {
	T := APFSTime
	q := []byte("0083;65e6f428;Safari;2B6E3C1A-1111-2222-3333-444455556666")
	wf := plisttest.Binary(plisttest.Array{HFSWhereFrom, HFSReferrer})
	zin := decmpfsAttr(3, len(HFSZInline), zlibBytes(HFSZInline))
	zfk := decmpfsAttr(4, len(HFSZFork), nil)
	lzr := decmpfsAttr(8, len(HFSZFork), nil)
	lzf := decmpfsAttr(11, len(HFSLZVN), LZFSEStream(HFSLZVN))
	files := []APFSFile{
		{ID: 16, Parent: 2, Name: "Users", Dir: true},
		{ID: 17, Parent: 16, Name: "dan", Dir: true},
		{ID: 18, Parent: 17, Name: "Downloads", Dir: true},
		{ID: 19, Parent: 18, Name: "tool.zip", Data: []byte("PK\x03\x04 not really a zip"), Added: T + 1860e9,
			Xattrs: []APFSXattr{{Name: "com.apple.metadata:kMDItemWhereFroms", Value: wf}, {Name: "com.apple.quarantine", Value: q}}},
		{ID: 20, Parent: 18, Name: "app", Mode: 0100755, Data: []byte("#!/bin/sh\necho hi\n"),
			Xattrs: []APFSXattr{{Name: "com.apple.metadata:kMDItemWhereFroms", Value: wf}}},
		{ID: 21, Parent: 2, Name: "docs", Dir: true},
		{ID: 22, Parent: 21, Name: "report.txt", Data: APFSReportNow},
		{ID: 23, Parent: 21, Name: "big.bin", Data: APFSBig, Fragment: true},
		{ID: 24, Parent: 21, Name: "zinline.txt", BSD: 0x20, Xattrs: []APFSXattr{{Name: zin.Name, Value: zin.Value}}},
		{ID: 25, Parent: 21, Name: "zfork.bin", BSD: 0x20, Xattrs: []APFSXattr{{Name: zfk.Name, Value: zfk.Value},
			{Name: "com.apple.ResourceFork", Value: zlibResourceFork(HFSZFork), Stream: true}}},
		{ID: 26, Parent: 21, Name: "link1", Data: APFSShared, Names: []APFSName{{21, "link2"}}},
		{ID: 27, Parent: 21, Name: "sym", Link: "report.txt"},
		{ID: 28, Parent: 21, Name: "sparse.bin", Data: APFSSparse},
		{ID: 29, Parent: 21, Name: "lzvn.bin", BSD: 0x20, Xattrs: []APFSXattr{{Name: lzr.Name, Value: lzr.Value},
			{Name: "com.apple.ResourceFork", Value: LZVNResourceFork(HFSZFork), Stream: true}}},
		{ID: 30, Parent: 21, Name: "lzfse.txt", BSD: 0x20, Xattrs: []APFSXattr{{Name: lzf.Name, Value: lzf.Value}}},
		{ID: 31, Parent: 3, Name: "still-open.txt", Data: APFSOpen, Unnamed: true, NLink: -1},
		{ID: 40, Parent: 2, Name: "private", Dir: true},
		{ID: 41, Parent: 40, Name: "var", Dir: true},
		{ID: 42, Parent: 41, Name: "log", Dir: true},
		{ID: 43, Parent: 42, Name: "system.log", Data: APFSSystemLog},
		{ID: 50, Parent: 21, Name: "many", Dir: true},
	}
	filler := func(rename bool) []APFSFile {
		var out []APFSFile
		for i := 0; i < 60; i++ {
			name := "f0" + string(rune('0'+i/10)) + string(rune('0'+i%10))
			if rename && i == 0 {
				name = "f000-old"
			}
			out = append(out, APFSFile{ID: uint64(300 + i), Parent: 50, Name: name, Data: []byte{byte(i)}})
		}
		return out
	}
	live := append(append([]APFSFile(nil), files...), filler(false)...)
	old := [4]int64{T - 86400e9, T - 86000e9, T - 85000e9, T - 84000e9}
	snap := append([]APFSFile(nil), live...)
	for i := range snap {
		if snap[i].ID == 22 {
			snap[i].Data, snap[i].Times = APFSReportThen, old
		}
	}
	snap = append(snap, APFSFile{ID: 90, Parent: 21, Name: "gone.txt", Data: []byte("gone\n"), Times: old})
	early := append(append([]APFSFile(nil), files...), filler(true)...)
	early = append(early,
		APFSFile{ID: 91, Parent: 21, Name: "ckpt-gone.txt", Data: []byte("gone after the checkpoint\n"), Times: old},
		APFSFile{ID: 92, Parent: 16, Name: "olddir", Dir: true, Times: old},
		APFSFile{ID: 93, Parent: 92, Name: "inner.txt", Times: old})
	return APFSContainer{Volumes: []APFSVolume{
		{Name: "Macintosh HD", Role: 1, Sealed: true, Files: []APFSFile{
			{ID: 16, Parent: 2, Name: "System", Dir: true},
			{ID: 17, Parent: 16, Name: "Library", Dir: true},
			{ID: 18, Parent: 17, Name: "CoreServices", Dir: true},
			{ID: 19, Parent: 18, Name: "SystemVersion.plist", Data: []byte("<plist>14.4</plist>\n"), Fragment: false},
			{ID: 20, Parent: 2, Name: "Users", Dir: true},
		}},
		{Name: "Macintosh HD - Data", Role: 0x40, Files: live, Earlier: early,
			Snapshot: &APFSSnapshot{Name: "com.apple.TimeMachine.2024-03-05-090000.local", Created: T - 3600e9, Files: snap}},
		{Name: "Secret", Encrypted: true},
	}}
}
