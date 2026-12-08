package imagetest

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"sort"
	"time"
	"unicode/utf16"

	"github.com/DanDreadless/atropos/internal/plist/plisttest"
)

// HFS+ volumes laid out as TN1150 describes, for tests: a volume header,
// the allocation bitmap, and the extents overflow, catalog and attributes
// B-trees (4 KiB nodes), with files placed in 4 KiB blocks after them.

// HFSFile is one file or folder of a test volume.
type HFSFile struct {
	ID, Parent uint32
	Name       string
	Folder     bool
	Mode       uint16 // with the type bits; 0 gives 0100644 or 040755
	UID, GID   uint32
	// Created, Modified, AttrMod, Accessed, Backup as Unix seconds.
	Times      [5]int64
	Data, Rsrc []byte
	Fragment   bool // spread the data fork over one extent per block
	FileType   string
	Creator    string
	Special    uint32
	OwnerFlags byte
	Added      int32 // date added, Unix seconds; 0 for none
	Xattrs     []HFSXattr
}

// HFSXattr is an extended attribute held inline in the attributes file.
type HFSXattr struct {
	Name  string
	Value []byte
}

// HFSTime is the time every test file is given unless set: created at
// T, modified T+60, attributes changed T+120, accessed T+180.
var HFSTime = time.Date(2024, 3, 5, 10, 0, 0, 0, time.UTC).Unix()

// HFSVolume describes a test volume.
type HFSVolume struct {
	Name  string
	HFSX  bool
	Files []HFSFile
	// Unused are records left in a catalog node no longer in use; Slack a
	// record left in the free space of the last catalog leaf.
	Unused []HFSFile
	Slack  *HFSFile
	// Journal, when set, makes the volume journaled: Pending is a file
	// whose record is only in a transaction not yet written in place;
	// Old a record found only in an applied transaction's copy of a node.
	Journal *HFSJournal
}

// HFSJournal describes a test volume's journal.
type HFSJournal struct {
	Pending *HFSFile
	Old     *HFSFile
}

const hfsBS = 4096
const hfsNode = 4096

func hfsDateOf(unix int64) uint32 {
	if unix == 0 {
		return 0
	}
	return uint32(unix + 2082844800)
}

func u16name(s string) []uint16 { return utf16.Encode([]rune(s)) }

func catKey(parent uint32, name string) []byte {
	u := u16name(name)
	k := make([]byte, 8+2*len(u))
	be := binary.BigEndian
	be.PutUint16(k, uint16(6+2*len(u)))
	be.PutUint32(k[2:], parent)
	be.PutUint16(k[6:], uint16(len(u)))
	for i, c := range u {
		be.PutUint16(k[8+2*i:], c)
	}
	return k
}

type btRec struct{ key, data []byte }

type hfsAlloc struct {
	next  uint32
	extra []uint32 // blocks used, for the bitmap
}

func (a *hfsAlloc) take(n uint32) uint32 {
	s := a.next
	a.next += n
	return s
}

func putFork(b []byte, size int64, exts [][2]uint32) {
	be := binary.BigEndian
	be.PutUint64(b, uint64(size))
	var total uint32
	for i, e := range exts {
		if i < 8 {
			be.PutUint32(b[16+8*i:], e[0])
			be.PutUint32(b[20+8*i:], e[1])
		}
		total += e[1]
	}
	be.PutUint32(b[12:], total)
}

// btree lays out a B-tree's nodes: leaves holding recs in order, index
// nodes above them, the header node first, and free nodes after; extra
// nodes are put in the free ones (node numbers returned).
func btree(recs []btRec, maxKey int, varKeys bool, extraFree int, keyCmp byte) (nodes [][]byte, leafOf []int, leafRecs [][]btRec) {
	be := binary.BigEndian
	fits := func(rs []btRec, more btRec) bool {
		n := 14 + 2*(len(rs)+2)
		for _, r := range rs {
			n += len(r.key) + len(r.data)
		}
		return n+len(more.key)+len(more.data) <= hfsNode
	}
	pack := func(rs []btRec) [][]btRec {
		var out [][]btRec
		var cur []btRec
		for _, r := range rs {
			if len(cur) > 0 && !fits(cur, r) {
				out = append(out, cur)
				cur = nil
			}
			cur = append(cur, r)
		}
		if len(cur) > 0 || len(out) == 0 {
			out = append(out, cur)
		}
		return out
	}
	write := func(kind int8, height byte, rs []btRec) []byte {
		b := make([]byte, hfsNode)
		b[8], b[9] = byte(kind), height
		be.PutUint16(b[10:], uint16(len(rs)))
		off := 14
		for i, r := range rs {
			be.PutUint16(b[hfsNode-2*(i+1):], uint16(off))
			off += copy(b[off:], r.key)
			off += copy(b[off:], r.data)
		}
		be.PutUint16(b[hfsNode-2*(len(rs)+1):], uint16(off))
		return b
	}
	levels := [][][]btRec{pack(recs)}
	leafRecs = levels[0]
	type nodeRef struct {
		n   uint32
		key []byte
	}
	next := uint32(1)
	var refs []nodeRef
	nodes = [][]byte{nil}
	var levelNodes [][]int
	for {
		lv := levels[len(levels)-1]
		height := byte(len(levels))
		kind := int8(-1)
		if height > 1 {
			kind = 0
		}
		var idx []int
		refs = refs[:0]
		for _, rs := range lv {
			nodes = append(nodes, write(kind, height, rs))
			idx = append(idx, len(nodes)-1)
			k := []byte{0, 0}
			if len(rs) > 0 {
				k = rs[0].key
			}
			refs = append(refs, nodeRef{next, k})
			next++
		}
		levelNodes = append(levelNodes, idx)
		for i, n := range idx { // sibling links
			if i+1 < len(idx) {
				be.PutUint32(nodes[n], uint32(idx[i+1]))
			}
			if i > 0 {
				be.PutUint32(nodes[n][4:], uint32(idx[i-1]))
			}
		}
		if len(lv) == 1 {
			break
		}
		var up []btRec
		for _, r := range refs {
			k := r.key
			if !varKeys {
				k = append(append([]byte(nil), k...), make([]byte, maxKey+2-len(k))...)
				be.PutUint16(k, uint16(maxKey))
			}
			d := make([]byte, 4)
			be.PutUint32(d, r.n)
			up = append(up, btRec{k, d})
		}
		levels = append(levels, pack(up))
	}
	for _, n := range levelNodes[0] {
		leafOf = append(leafOf, n)
	}
	used := len(nodes)
	for i := 0; i < extraFree; i++ {
		nodes = append(nodes, make([]byte, hfsNode))
	}
	total := len(nodes)
	// The header node.
	h := make([]byte, hfsNode)
	h[8] = 1
	be.PutUint16(h[10:], 3)
	r := h[14:]
	be.PutUint16(r, uint16(len(levels)))
	root := uint32(0)
	if len(recs) > 0 {
		root = uint32(levelNodes[len(levelNodes)-1][0])
	}
	be.PutUint32(r[2:], root)
	be.PutUint32(r[6:], uint32(len(recs)))
	if len(recs) > 0 {
		be.PutUint32(r[10:], uint32(levelNodes[0][0]))
		be.PutUint32(r[14:], uint32(levelNodes[0][len(levelNodes[0])-1]))
	} else {
		be.PutUint16(r, 0)
	}
	be.PutUint16(r[18:], hfsNode)
	be.PutUint16(r[20:], uint16(maxKey))
	be.PutUint32(r[22:], uint32(total))
	be.PutUint32(r[26:], uint32(total-used))
	r[37] = keyCmp
	attrs := uint32(2)
	if varKeys {
		attrs |= 4
	}
	be.PutUint32(r[38:], attrs)
	mapAt := 14 + 106 + 128
	for i := 0; i < used; i++ {
		h[mapAt+i/8] |= 0x80 >> (i % 8)
	}
	be.PutUint16(h[hfsNode-2:], 14)
	be.PutUint16(h[hfsNode-4:], 14+106)
	be.PutUint16(h[hfsNode-6:], uint16(mapAt))
	be.PutUint16(h[hfsNode-8:], uint16(hfsNode-8))
	nodes[0] = h
	return nodes, leafOf, leafRecs
}

func leafNode(rs []btRec) []byte {
	b := make([]byte, hfsNode)
	be := binary.BigEndian
	b[8], b[9] = 0xFF, 1
	be.PutUint16(b[10:], uint16(len(rs)))
	off := 14
	for i, r := range rs {
		be.PutUint16(b[hfsNode-2*(i+1):], uint16(off))
		off += copy(b[off:], r.key)
		off += copy(b[off:], r.data)
	}
	be.PutUint16(b[hfsNode-2*(len(rs)+1):], uint16(off))
	return b
}

func defaults(f HFSFile) HFSFile {
	if f.Times == [5]int64{} {
		f.Times = [5]int64{HFSTime, HFSTime + 60, HFSTime + 120, HFSTime + 180, 0}
	}
	if f.Mode == 0 {
		if f.Folder {
			f.Mode = 040755
		} else {
			f.Mode = 0100644
		}
	}
	if f.UID == 0 && f.GID == 0 {
		f.UID, f.GID = 501, 20
	}
	return f
}

// catRecord builds a file's or folder's record, its data and resource
// forks given as extents.
func catRecord(f HFSFile, data, rsrc [][2]uint32) btRec {
	f = defaults(f)
	be := binary.BigEndian
	var d []byte
	if f.Folder {
		d = make([]byte, 88)
		be.PutUint16(d, 1)
	} else {
		d = make([]byte, 248)
		be.PutUint16(d, 2)
	}
	flags := uint16(2)
	if len(f.Xattrs) > 0 {
		flags |= 4
	}
	if f.Added != 0 {
		flags |= 0x80
		be.PutUint32(d[68:], uint32(f.Added))
	}
	be.PutUint16(d[2:], flags)
	be.PutUint32(d[8:], f.ID)
	for i, t := range f.Times {
		be.PutUint32(d[12+4*i:], hfsDateOf(t))
	}
	be.PutUint32(d[32:], f.UID)
	be.PutUint32(d[36:], f.GID)
	d[41] = f.OwnerFlags
	be.PutUint16(d[42:], f.Mode)
	be.PutUint32(d[44:], f.Special)
	if !f.Folder {
		copy(d[48:52], f.FileType)
		copy(d[52:56], f.Creator)
		putFork(d[88:], int64(len(f.Data)), data)
		putFork(d[168:], int64(len(f.Rsrc)), rsrc)
	}
	return btRec{catKey(f.Parent, f.Name), d}
}

func threadRecord(f HFSFile) btRec {
	be := binary.BigEndian
	u := u16name(f.Name)
	d := make([]byte, 10+2*len(u))
	typ := uint16(4)
	if f.Folder {
		typ = 3
	}
	be.PutUint16(d, typ)
	be.PutUint32(d[4:], f.Parent)
	be.PutUint16(d[8:], uint16(len(u)))
	for i, c := range u {
		be.PutUint16(d[10+2*i:], c)
	}
	return btRec{catKey(f.ID, ""), d}
}

func sortRecs(rs []btRec, cmp func(a, b []byte) int) {
	sort.SliceStable(rs, func(i, j int) bool { return cmp(rs[i].key, rs[j].key) < 0 })
}

func catCmp(a, b []byte) int {
	be := binary.BigEndian
	pa, pb := be.Uint32(a[2:]), be.Uint32(b[2:])
	if pa != pb {
		if pa < pb {
			return -1
		}
		return 1
	}
	return bytes.Compare(a[8:], b[8:])
}

// Build lays the volume out: 1024 blocks of 4 KiB (4 MiB).
func (v HFSVolume) Build() []byte {
	const blocks = 1024
	img := make([]byte, blocks*hfsBS)
	be := binary.BigEndian
	alloc := &hfsAlloc{next: 2} // block 0: header; 1: bitmap
	place := func(b []byte) [][2]uint32 {
		if len(b) == 0 {
			return nil
		}
		n := uint32((len(b) + hfsBS - 1) / hfsBS)
		s := alloc.take(n)
		copy(img[int(s)*hfsBS:], b)
		return [][2]uint32{{s, n}}
	}
	// Files' data first, so extents are known.
	var cat, ext, attr []btRec
	all := append([]HFSFile(nil), v.Files...)
	if v.Journal != nil && v.Journal.Pending != nil {
		all = append(all, *v.Journal.Pending)
	}
	var pendingKey []byte
	for _, f := range all {
		var data [][2]uint32
		if f.Fragment && len(f.Data) > 0 {
			for i := 0; i < len(f.Data); i += hfsBS {
				s := alloc.take(2) // a gap after each block
				copy(img[int(s)*hfsBS:], f.Data[i:min(len(f.Data), i+hfsBS)])
				data = append(data, [2]uint32{s, 1})
			}
			for i := 8; i < len(data); i += 8 {
				k := make([]byte, 12)
				be.PutUint16(k, 10)
				be.PutUint32(k[4:], f.ID)
				be.PutUint32(k[8:], uint32(i))
				d := make([]byte, 64)
				for j := 0; j < 8 && i+j < len(data); j++ {
					be.PutUint32(d[8*j:], data[i+j][0])
					be.PutUint32(d[8*j+4:], data[i+j][1])
				}
				ext = append(ext, btRec{k, d})
			}
		} else {
			data = place(f.Data)
		}
		rsrc := place(f.Rsrc)
		r := catRecord(f, data, rsrc)
		cat = append(cat, r, threadRecord(f))
		if v.Journal != nil && v.Journal.Pending != nil && f.ID == v.Journal.Pending.ID {
			pendingKey = r.key
		}
		for _, x := range f.Xattrs {
			u := u16name(x.Name)
			k := make([]byte, 14+2*len(u))
			be.PutUint16(k, uint16(12+2*len(u)))
			be.PutUint32(k[4:], f.ID)
			be.PutUint16(k[12:], uint16(len(u)))
			for i, c := range u {
				be.PutUint16(k[14+2*i:], c)
			}
			d := make([]byte, 16+len(x.Value)+len(x.Value)%2)
			be.PutUint32(d, 0x10)
			be.PutUint32(d[12:], uint32(len(x.Value)))
			copy(d[16:], x.Value)
			attr = append(attr, btRec{k, d})
		}
	}
	// The root folder and the volume name.
	root := HFSFile{ID: 2, Parent: 1, Name: v.Name, Folder: true}
	cat = append(cat, catRecord(root, nil, nil), threadRecord(root))
	sortRecs(cat, catCmp)
	sortRecs(ext, func(a, b []byte) int {
		return bytes.Compare(append(a[4:8:8], a[2], a[8], a[9], a[10], a[11]), append(b[4:8:8], b[2], b[8], b[9], b[10], b[11]))
	})
	sortRecs(attr, func(a, b []byte) int { return bytes.Compare(append(a[4:8:8], a[14:]...), append(b[4:8:8], b[14:]...)) })
	keyCmp := byte(0xCF)
	if v.HFSX {
		keyCmp = 0xBC
	}
	catNodes, leafOf, leafRecs := btree(cat, 516, true, 2, keyCmp)
	extNodes, _, _ := btree(ext, 10, false, 1, 0)
	attrNodes, _, _ := btree(attr, 266, true, 1, 0)
	// Deleted records: a free node holding them as a leaf.
	if len(v.Unused) > 0 {
		var rs []btRec
		for _, f := range v.Unused {
			rs = append(rs, catRecord(f, nil, nil))
		}
		sortRecs(rs, catCmp)
		catNodes[len(catNodes)-1] = leafNode(rs)
	}
	if v.Slack != nil {
		last := catNodes[leafOf[len(leafOf)-1]]
		free := int(be.Uint16(last[hfsNode-2*(int(be.Uint16(last[10:]))+1):]))
		r := catRecord(*v.Slack, nil, nil)
		copy(last[free:], append(r.key, r.data...))
	}
	// The pending transaction holds the node with the new record; on the
	// volume that node is as it was before.
	var pendingNode int
	var pendingCopy []byte
	if pendingKey != nil {
		for i, rs := range leafRecs {
			for j, r := range rs {
				if bytes.Equal(r.key, pendingKey) {
					pendingNode = leafOf[i]
					pendingCopy = append([]byte(nil), catNodes[pendingNode]...)
					before := append(append([]btRec(nil), rs[:j]...), rs[j+1:]...)
					// its thread record too
					var kept []btRec
					for _, b := range before {
						if !(binary.BigEndian.Uint32(b.key[2:]) == v.Journal.Pending.ID && be.Uint16(b.key[6:]) == 0) {
							kept = append(kept, b)
						}
					}
					n := leafNode(kept)
					copy(n[:8], catNodes[pendingNode][:8])
					catNodes[pendingNode] = n
				}
			}
		}
	}
	tree := func(nodes [][]byte) ([][2]uint32, int64) {
		var b []byte
		for _, n := range nodes {
			b = append(b, n...)
		}
		return place(b), int64(len(b))
	}
	extExt, extSize := tree(extNodes)
	catExt, catSize := tree(catNodes)
	attrExt, attrSize := tree(attrNodes)
	// The journal: an info block, then 64 KiB (512-byte units).
	var jib uint32
	if v.Journal != nil {
		jib = alloc.take(1)
		jstart := alloc.take(16)
		info := img[int(jib)*hfsBS:]
		be.PutUint32(info, 1)
		be.PutUint64(info[36:], uint64(jstart)*hfsBS)
		be.PutUint64(info[44:], 16*hfsBS)
		j := img[int(jstart)*hfsBS : int(jstart+16)*hfsBS]
		le := binary.LittleEndian
		const unit, blhdr = 512, 1024
		at := int64(unit)
		list := func(blocks []int64, datas [][]byte) int64 {
			start := at
			h := j[at:]
			used := int64(blhdr)
			for _, d := range datas {
				used += int64(len(d))
			}
			le.PutUint16(h, 32)
			le.PutUint16(h[2:], uint16(len(blocks)+1))
			le.PutUint32(h[4:], uint32(used))
			for i, b := range blocks {
				e := h[16+16*(i+1):]
				le.PutUint64(e, uint64(b/unit))
				le.PutUint32(e[8:], uint32(len(datas[i])))
			}
			c := append([]byte(nil), h[:32]...)
			le.PutUint32(h[8:], hfsSum(c))
			p := at + blhdr
			for _, d := range datas {
				copy(j[p:], d)
				p += int64(len(d))
			}
			at += used
			return start
		}
		catAt := int64(catExt[0][0]) * hfsBS
		if v.Journal.Old != nil {
			// An applied transaction: an earlier copy of the first leaf,
			// with a record since removed.
			rs := append(append([]btRec(nil), leafRecs[0][:min(3, len(leafRecs[0]))]...), catRecord(*v.Journal.Old, nil, nil))
			sortRecs(rs, catCmp)
			list([]int64{catAt + int64(leafOf[0])*hfsNode}, [][]byte{leafNode(rs)})
		}
		start := at
		if pendingCopy != nil {
			list([]int64{catAt + int64(pendingNode)*hfsNode}, [][]byte{pendingCopy})
		}
		le.PutUint32(j, 0x4a4e4c78)
		le.PutUint32(j[4:], 0x12345678)
		le.PutUint64(j[8:], uint64(start))
		le.PutUint64(j[16:], uint64(at))
		le.PutUint64(j[24:], 16*hfsBS)
		le.PutUint32(j[32:], blhdr)
		le.PutUint32(j[40:], unit)
	}
	// The bitmap and the volume header.
	used := alloc.next
	for i := uint32(0); i < used; i++ {
		img[hfsBS+int(i/8)] |= 0x80 >> (i % 8)
	}
	h := img[1024:1536]
	if v.HFSX {
		copy(h, "HX")
		be.PutUint16(h[2:], 5)
	} else {
		copy(h, "H+")
		be.PutUint16(h[2:], 4)
	}
	attrs := uint32(0x100)
	copy(h[8:], "10.0")
	if v.Journal != nil {
		attrs |= 0x2000
		copy(h[8:], "HFSJ")
		be.PutUint32(h[12:], jib)
	}
	be.PutUint32(h[4:], attrs)
	be.PutUint32(h[16:], hfsDateOf(HFSTime-3600)) // local time, by design
	be.PutUint32(h[20:], hfsDateOf(HFSTime+600))
	be.PutUint32(h[40:], hfsBS)
	be.PutUint32(h[44:], blocks)
	be.PutUint32(h[48:], blocks-used)
	be.PutUint32(h[64:], 1000)
	be.PutUint64(h[104:], 0x0123456789abcdef)
	putFork(h[112:], hfsBS, [][2]uint32{{1, 1}})
	putFork(h[192:], extSize, extExt)
	putFork(h[272:], catSize, catExt)
	putFork(h[352:], attrSize, attrExt)
	copy(img[len(img)-1024:], h)
	return img
}

func hfsSum(b []byte) uint32 {
	var c int32
	for _, x := range b {
		c = (c << 8) ^ (c + int32(x))
	}
	return uint32(^c)
}

func zlibBytes(b []byte) []byte {
	var out bytes.Buffer
	w := zlib.NewWriter(&out)
	w.Write(b)
	w.Close()
	return out.Bytes()
}

func decmpfsAttr(method uint32, size int, data []byte) HFSXattr {
	h := make([]byte, 16)
	copy(h, "fpmc")
	binary.LittleEndian.PutUint32(h[4:], method)
	binary.LittleEndian.PutUint64(h[8:], uint64(size))
	return HFSXattr{"com.apple.decmpfs", append(h, data...)}
}

// zlibResourceFork lays out the resource fork of a file compressed with
// method 4: 64 KiB blocks, each compressed.
func zlibResourceFork(data []byte) []byte {
	var blocks [][]byte
	for i := 0; i < len(data); i += 65536 {
		blocks = append(blocks, zlibBytes(data[i:min(len(data), i+65536)]))
	}
	le := binary.LittleEndian
	table := make([]byte, 4+8*len(blocks))
	le.PutUint32(table, uint32(len(blocks)))
	off := len(table)
	var body []byte
	for i, b := range blocks {
		le.PutUint32(table[4+8*i:], uint32(off))
		le.PutUint32(table[8+8*i:], uint32(len(b)))
		off += len(b)
		body = append(body, b...)
	}
	res := append(table, body...)
	out := make([]byte, 0x104)
	be := binary.BigEndian
	be.PutUint32(out, 0x100)
	be.PutUint32(out[4:], uint32(0x104+len(res)))
	be.PutUint32(out[8:], uint32(4+len(res)))
	be.PutUint32(out[0x100:], uint32(len(res)))
	out = append(out, res...)
	return append(out, make([]byte, 50)...) // a resource map, not read
}

// HFS file contents in HFSPlus.
var (
	HFSShared    = []byte("shared by two names\n")
	HFSZInline   = bytes.Repeat([]byte("compressed inline. "), 40)
	HFSZFork     = hfsPattern(150000)
	HFSLZVN      = bytes.Repeat([]byte("compressed with LZVN, as macOS 10.9 and later compress system files. "), 20)
	HFSFragment  = hfsPattern(10*hfsBS - 100)
	HFSWhereFrom = "https://example.com/files/tool.zip"
	HFSReferrer  = "https://example.com/download"
)

func hfsPattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/251)
	}
	return b
}

// HFSPlus returns a 4 MiB HFS+ volume, "Builder HD":
//
//	/Users/dan/Downloads/tool.zip  21  quarantine mark (Safari, 2024-03-05
//	                                   10:30:00), where-from addresses,
//	                                   date added 2024-03-05 10:31:00
//	/Users/dan/Downloads/app       22  mode 0755, where-froms, no quarantine
//	/docs/report.bin               24  HFSFragment, ten extents: two in the
//	                                   extents overflow file
//	/docs/zinline.txt              25  zlib in com.apple.decmpfs
//	/docs/zfork.bin                26  zlib in the resource fork (3 blocks)
//	/docs/stored.txt               27  stored in com.apple.decmpfs
//	/docs/link1, /docs/link2       28, 29  hard links to iNode100 (id 30)
//	/docs/lzvn.bin                 32  HFSLZVN, LZVN in com.apple.decmpfs
//	/docs/sym                      33  symbolic link to report.bin
//	/docs/tm                       34  folder hard link to dir_200 (id 40)
//	/docs/f000 ... f059            300-359  filler, so the catalog has
//	                                   several leaves under an index node
//	the hidden folder              iNode100 (30), temp31 (31): deleted while open
//
// In a catalog node no longer in use: gone.txt (90, in /docs), olddir
// (91, in /Users) and olddir/inner.txt (92), and draft.txt (24 under an
// earlier name). In the free space of the last leaf: slack.txt (93).
func HFSPlus() []byte { return HFSPlusVolume().Build() }

// HFSPlusVolume is HFSPlus's description, for variants.
func HFSPlusVolume() HFSVolume {
	q := []byte("0083;65e6f428;Safari;2B6E3C1A-1111-2222-3333-444455556666")
	wf := plisttest.Binary(plisttest.Array{HFSWhereFrom, HFSReferrer})
	fs := []HFSFile{
		{ID: 16, Parent: 2, Name: "\x00\x00\x00\x00HFS+ Private Data", Folder: true, Mode: 040000},
		{ID: 17, Parent: 2, Name: ".HFS+ Private Directory Data\r", Folder: true, Mode: 041555},
		{ID: 18, Parent: 2, Name: "Users", Folder: true},
		{ID: 19, Parent: 18, Name: "dan", Folder: true},
		{ID: 20, Parent: 19, Name: "Downloads", Folder: true},
		{ID: 21, Parent: 20, Name: "tool.zip", Data: []byte("PK\x03\x04 not really a zip"), Added: int32(HFSTime + 1860),
			Xattrs: []HFSXattr{{"com.apple.metadata:kMDItemWhereFroms", wf}, {"com.apple.quarantine", q}}},
		{ID: 22, Parent: 20, Name: "app", Mode: 0100755, Data: []byte("#!/bin/sh\necho hi\n"),
			Xattrs: []HFSXattr{{"com.apple.metadata:kMDItemWhereFroms", wf}}},
		{ID: 23, Parent: 2, Name: "docs", Folder: true},
		{ID: 24, Parent: 23, Name: "report.bin", Data: HFSFragment, Fragment: true},
		{ID: 25, Parent: 23, Name: "zinline.txt", OwnerFlags: 0x20, Xattrs: []HFSXattr{decmpfsAttr(3, len(HFSZInline), zlibBytes(HFSZInline))}},
		{ID: 26, Parent: 23, Name: "zfork.bin", OwnerFlags: 0x20, Rsrc: zlibResourceFork(HFSZFork), Xattrs: []HFSXattr{decmpfsAttr(4, len(HFSZFork), nil)}},
		{ID: 27, Parent: 23, Name: "stored.txt", OwnerFlags: 0x20, Xattrs: []HFSXattr{decmpfsAttr(3, 6, []byte("\xffstored"))}},
		{ID: 28, Parent: 23, Name: "link1", FileType: "hlnk", Creator: "hfs+", Special: 100},
		{ID: 29, Parent: 23, Name: "link2", FileType: "hlnk", Creator: "hfs+", Special: 100},
		{ID: 30, Parent: 16, Name: "iNode100", Data: HFSShared, Special: 2},
		{ID: 31, Parent: 16, Name: "temp31", Data: []byte("still open\n")},
		{ID: 32, Parent: 23, Name: "lzvn.bin", OwnerFlags: 0x20, Xattrs: []HFSXattr{decmpfsAttr(7, len(HFSLZVN), LZVN(HFSLZVN))}},
		{ID: 33, Parent: 23, Name: "sym", Mode: 0120755, Data: []byte("report.bin"), FileType: "slnk", Creator: "rhap"},
		{ID: 34, Parent: 23, Name: "tm", FileType: "fdrp", Creator: "MACS", Special: 200},
		{ID: 40, Parent: 17, Name: "dir_200", Folder: true},
		{ID: 41, Parent: 40, Name: "inside.txt", Data: []byte("inside\n")},
	}
	for i := 0; i < 60; i++ {
		fs = append(fs, HFSFile{ID: uint32(300 + i), Parent: 23, Name: "f0" + string(rune('0'+i/10)) + string(rune('0'+i%10)), Data: []byte{byte(i)}})
	}
	old := [5]int64{HFSTime - 86400, HFSTime - 86000, HFSTime - 85000, HFSTime - 84000, 0}
	return HFSVolume{Name: "Builder HD", Files: fs,
		Unused: []HFSFile{
			{ID: 90, Parent: 23, Name: "gone.txt", Times: old},
			{ID: 91, Parent: 18, Name: "olddir", Folder: true, Times: old},
			{ID: 92, Parent: 91, Name: "inner.txt", Times: old},
			{ID: 24, Parent: 23, Name: "draft.txt", Times: old},
		},
		Slack: &HFSFile{ID: 93, Parent: 23, Name: "slack.txt", Times: old},
	}
}

// HFSWrapped puts an HFS+ volume inside an HFS wrapper, as Mac OS 8.1 to
// 9 formatted disks: the wrapper's master directory block names the
// embedded volume, which starts 8 KiB in.
func HFSWrapped(vol []byte) []byte {
	img := make([]byte, 8192+len(vol))
	m := img[1024:]
	be := binary.BigEndian
	copy(m, "BD")
	be.PutUint32(m[0x14:], hfsBS)
	be.PutUint16(m[0x1C:], 16) // allocation blocks start at sector 16
	copy(m[0x7C:], "H+")
	be.PutUint16(m[0x7E:], 0)
	be.PutUint16(m[0x80:], uint16(len(vol)/hfsBS))
	copy(img[8192:], vol)
	return img
}

// APM puts a volume in an Apple Partition Map disk: the driver
// descriptor, the map's own entry and the volume's, which starts at
// sector 64.
func APM(vol []byte, name, typ string) []byte {
	img := make([]byte, 64*512+len(vol))
	be := binary.BigEndian
	copy(img, "ER")
	be.PutUint16(img[2:], 512)
	entry := func(i int, start, n uint32, name, typ string) {
		e := img[512*(1+i):]
		copy(e, "PM")
		be.PutUint32(e[4:], 2)
		be.PutUint32(e[8:], start)
		be.PutUint32(e[12:], n)
		copy(e[16:48], name)
		copy(e[48:80], typ)
	}
	entry(0, 1, 63, "Apple", "Apple_partition_map")
	entry(1, 64, uint32(len(vol)/512), name, typ)
	copy(img[64*512:], vol)
	return img
}
