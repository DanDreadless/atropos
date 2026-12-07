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
	"time"
	"unicode/utf16"
)

// HFS+ (Mac OS Extended), the Mac's file system before APFS (macOS 10.13)
// and still on older Macs, Time Machine disks and external drives, and its
// case-sensitive form HFSX. The layout is Apple's Technical Note TN1150.
// Everything is big-endian. The volume header, 1024 bytes in, gives the
// block size and the five special files as forks: up to eight extents each,
// more in the extents overflow B-tree. The catalog B-tree holds every file
// and folder: a leaf record keyed by its parent folder's id and its name,
// and a thread record keyed by its own id that names its parent; the
// attributes B-tree holds extended attributes. Dates are seconds since
// 1904, UTC, except the volume's creation date, which is local time.
//
// What a deleted file leaves: its catalog records are removed from their
// node, and the records after them moved down, so a removed record can be
// left whole in the node's free space; a node emptied by deletions is
// given back but keeps its contents until reused. On a journaled volume
// (the default since Mac OS X 10.3) the journal holds earlier copies of
// catalog nodes. All three are read for names whose file no longer exists.
//
// Hard links are a file record of type hlnk pointing at a file named
// iNode<n> in a hidden folder; Time Machine's folder hard links point at
// dir_<n> in another. Compressed files (decmpfs, Mac OS X 10.6 on) keep
// their data in an extended attribute or the resource fork.

const (
	hfsEpoch       = 2082844800 // seconds from 1904-01-01 to 1970-01-01
	hfsMaxExtents  = 1 << 20
	hfsMaxDepth    = 16
	hfsMaxNodeSize = 32768

	hfsCatFolder       = 1
	hfsCatFile         = 2
	hfsCatFolderThread = 3
	hfsCatFileThread   = 4

	hfsRootID      = 2
	hfsExtentsID   = 3
	hfsCatalogID   = 4
	hfsAttrID      = 8
	hfsFirstUserID = 16

	hfsUFCompressed  = 0x20 // ownerFlags: the data is in com.apple.decmpfs
	hfsHasDateAdded  = 0x80 // catalog record flags
	hfsJournaledBit  = 0x2000
	hfsUnmountedBit  = 0x100
	hfsInconsistent  = 0x800
	hfsPrivateDir    = "\x00\x00\x00\x00HFS+ Private Data"
	hfsPrivateDirDir = ".HFS+ Private Directory Data\r"
)

type hfsExtent struct{ start, count uint32 }

type hfsFork struct {
	size   int64
	blocks uint32
	ext    [8]hfsExtent
}

func parseHFSFork(b []byte) hfsFork {
	be := binary.BigEndian
	f := hfsFork{size: int64(be.Uint64(b)), blocks: be.Uint32(b[12:])}
	for i := range f.ext {
		f.ext[i] = hfsExtent{be.Uint32(b[16+8*i:]), be.Uint32(b[20+8*i:])}
	}
	if f.size < 0 {
		f.size = 0
	}
	return f
}

// hfsDate converts an HFS+ date; zero means not set.
func hfsDate(v uint32) ExtTime {
	if v == 0 {
		return ExtTime{}
	}
	return ExtTime{T: time.Unix(int64(v)-hfsEpoch, 0).UTC(), Valid: true}
}

type hfsFS struct {
	r        io.ReaderAt // the volume, with a pending journal replayed
	raw      io.ReaderAt // the volume as it is in the image
	size     int64
	sig      string // "H+" or "HX"
	wrapped  bool   // inside an HFS (Mac OS Standard) wrapper
	block    int64
	blocks   uint32
	attrs    uint32
	nextID   uint32
	mounted  string
	created  uint32 // local time
	modified ExtTime
	backup   ExtTime
	checked  ExtTime
	files    uint32
	folders  uint32
	uuid     uint64
	jib      uint32 // journal info block

	extents, catalog, attributes *hfsTree
	name                         string
	privDir, privDirDir          uint32
	journal                      *hfsJournal
	replayNote                   string
}

// hfsWrapped finds the HFS+ volume embedded in an HFS wrapper (Mac OS 8.1
// to 9 put HFS+ inside one so older systems saw a volume they could read):
// the master directory block, 1024 bytes in, gives its extent.
func hfsWrapped(r io.ReaderAt, off, size int64) (int64, int64, bool) {
	b, err := readAt(r, off+1024, 162)
	if err != nil || string(b[:2]) != "BD" || string(b[0x7C:0x7E]) != "H+" {
		return 0, 0, false
	}
	be := binary.BigEndian
	alloc := int64(be.Uint32(b[0x14:]))
	first := int64(be.Uint16(b[0x1C:])) * 512
	start, count := int64(be.Uint16(b[0x7E:])), int64(be.Uint16(b[0x80:]))
	if alloc < 512 || alloc%512 != 0 || count == 0 {
		return 0, 0, false
	}
	at, n := first+start*alloc, count*alloc
	if at <= 0 || at+n > size {
		return 0, 0, false
	}
	return off + at, n, true
}

func openHFS(r io.ReaderAt, off, size int64) (*hfsFS, error) {
	wrapped := false
	if at, n, ok := hfsWrapped(r, off, size+off); ok {
		off, size, wrapped = at, n, true
	}
	vol := io.NewSectionReader(r, off, size)
	h, err := readAt(vol, 1024, 512)
	if err != nil {
		return nil, err
	}
	be := binary.BigEndian
	sig := string(h[:2])
	if (sig != "H+" || be.Uint16(h[2:]) != 4) && (sig != "HX" || be.Uint16(h[2:]) != 5) {
		return nil, errors.New("no HFS+ volume header")
	}
	f := &hfsFS{r: vol, raw: vol, size: size, sig: sig, wrapped: wrapped, attrs: be.Uint32(h[4:]),
		mounted: strings.TrimRight(string(h[8:12]), "\x00"), jib: be.Uint32(h[12:]), created: be.Uint32(h[16:]),
		modified: hfsDate(be.Uint32(h[20:])), backup: hfsDate(be.Uint32(h[24:])), checked: hfsDate(be.Uint32(h[28:])),
		files: be.Uint32(h[32:]), folders: be.Uint32(h[36:]), block: int64(be.Uint32(h[40:])), blocks: be.Uint32(h[44:]),
		nextID: be.Uint32(h[64:]), uuid: be.Uint64(h[104:])}
	if f.block < 512 || f.block > 1<<20 || f.block&(f.block-1) != 0 {
		return nil, fmt.Errorf("block size %d is not valid", f.block)
	}
	if f.attrs&hfsJournaledBit != 0 && f.jib != 0 {
		f.openJournal()
	}
	if f.extents, err = f.openTree(hfsExtentsID, parseHFSFork(h[192:])); err != nil {
		return nil, fmt.Errorf("extents overflow file: %v", err)
	}
	if f.catalog, err = f.openTree(hfsCatalogID, parseHFSFork(h[272:])); err != nil {
		return nil, fmt.Errorf("catalog: %v", err)
	}
	if af := parseHFSFork(h[352:]); af.size > 0 {
		if f.attributes, err = f.openTree(hfsAttrID, af); err != nil {
			f.attributes = nil // attributes are left out, the files are not
		}
	}
	if t, ok := f.thread(hfsRootID); ok {
		f.name = t.name
	}
	for _, c := range f.children(hfsRootID, 0) {
		switch {
		case c.raw == hfsPrivateDir && c.typ == hfsCatFolder:
			f.privDir = c.id
		case c.raw == hfsPrivateDirDir && c.typ == hfsCatFolder:
			f.privDirDir = c.id
		}
	}
	return f, nil
}

func (f *hfsFS) kind() string {
	if f.sig == "HX" {
		return "HFSX"
	}
	return "HFS+"
}

// ---- forks ----

// segs maps a fork to where it is on the volume: its eight extents, then
// those the extents overflow file holds for it, cut to its logical size.
func (f *hfsFS) segs(id uint32, rsrc bool, fd hfsFork) ([]dataSeg, error) {
	var exts []hfsExtent
	var got uint32
	for _, e := range fd.ext {
		if e.count == 0 {
			break
		}
		exts = append(exts, e)
		got += e.count
	}
	var forkType byte
	if rsrc {
		forkType = 0xFF
	}
	for got < fd.blocks && f.extents != nil && id != hfsExtentsID {
		more := f.overflow(id, forkType, got)
		if len(more) == 0 {
			break
		}
		for _, e := range more {
			if e.count == 0 {
				break
			}
			exts = append(exts, e)
			got += e.count
		}
		if len(exts) > hfsMaxExtents {
			return nil, errors.New("too many extents")
		}
	}
	left := fd.size
	var out []dataSeg
	for _, e := range exts {
		if left <= 0 {
			break
		}
		at, n := int64(e.start)*f.block, int64(e.count)*f.block
		if e.start+e.count > f.blocks && f.blocks != 0 || at+n > f.size {
			return out, fmt.Errorf("an extent (block %d, %d blocks) is past the end of the volume", e.start, e.count)
		}
		n = min(n, left)
		out = append(out, dataSeg{at, n})
		left -= n
	}
	if left > 0 {
		return out, fmt.Errorf("%d bytes of the fork have no extent", left)
	}
	return out, nil
}

// overflow returns the extents record that continues a fork at a block.
func (f *hfsFS) overflow(id uint32, forkType byte, start uint32) []hfsExtent {
	cmp := func(key []byte) int {
		if len(key) < 12 {
			return 1
		}
		k := [3]uint64{uint64(binary.BigEndian.Uint32(key[4:])), uint64(key[2]), uint64(binary.BigEndian.Uint32(key[8:]))}
		t := [3]uint64{uint64(id), uint64(forkType), uint64(start)}
		for i := range k {
			if k[i] != t[i] {
				if k[i] < t[i] {
					return -1
				}
				return 1
			}
		}
		return 0
	}
	var out []hfsExtent
	f.extents.seek(func(key []byte) bool { return cmp(key) <= 0 }, func(key, data []byte) (bool, error) {
		switch c := cmp(key); {
		case c < 0:
			return true, nil
		case c > 0 || len(data) < 64:
			return false, nil
		}
		for i := 0; i < 8; i++ {
			out = append(out, hfsExtent{binary.BigEndian.Uint32(data[8*i:]), binary.BigEndian.Uint32(data[8*i+4:])})
		}
		return false, nil
	})
	return out
}

// forkAt reads a fork by its logical offsets.
type forkAt struct {
	r    io.ReaderAt
	segs []dataSeg
	size int64
}

func (f *forkAt) ReadAt(p []byte, off int64) (int, error) {
	done := 0
	pos := int64(0)
	for _, s := range f.segs {
		if done == len(p) {
			break
		}
		at := off + int64(done)
		if at >= pos+s.n {
			pos += s.n
			continue
		}
		in := at - pos
		n := min(int64(len(p)-done), s.n-in)
		k, err := f.r.ReadAt(p[done:done+int(n)], s.at+in)
		done += k
		if err != nil && !(err == io.EOF && int64(k) == n) {
			return done, err
		}
		pos += s.n
	}
	if done < len(p) {
		return done, io.EOF
	}
	return done, nil
}

func (f *hfsFS) fork(id uint32, rsrc bool, fd hfsFork) (*forkAt, error) {
	segs, err := f.segs(id, rsrc, fd)
	if err != nil {
		return nil, err
	}
	return &forkAt{r: f.r, segs: segs, size: fd.size}, nil
}

// ---- B-trees ----

type hfsTree struct {
	f          *hfsFS
	id         uint32
	data       *forkAt
	nodeSize   int64
	root       uint32
	firstLeaf  uint32
	totalNodes uint32
	depth      uint16
	bigKeys    bool
	varKeys    bool
	maxKey     int
	binary     bool // HFSX catalog: names compared as binary
	cache      map[uint32][]byte
}

type hfsNode struct {
	b      []byte
	flink  uint32
	kind   int8
	height uint8
	recs   [][]byte
	free   int // where the node's free space begins
	limit  int // where the record offsets begin
}

func (f *hfsFS) openTree(id uint32, fd hfsFork) (*hfsTree, error) {
	d, err := f.fork(id, false, fd)
	if err != nil {
		return nil, err
	}
	h := make([]byte, 106)
	if _, err := d.ReadAt(h, 0); err != nil {
		return nil, fmt.Errorf("header node: %v", err)
	}
	be := binary.BigEndian
	if int8(h[8]) != 1 {
		return nil, errors.New("the first node is not a header node")
	}
	r := h[14:]
	t := &hfsTree{f: f, id: id, data: d, depth: be.Uint16(r), root: be.Uint32(r[2:]), firstLeaf: be.Uint32(r[10:]),
		nodeSize: int64(be.Uint16(r[18:])), maxKey: int(be.Uint16(r[20:])), totalNodes: be.Uint32(r[22:]),
		binary: r[37] == 0xBC, cache: map[uint32][]byte{}}
	attrs := be.Uint32(r[38:])
	t.bigKeys, t.varKeys = attrs&2 != 0, attrs&4 != 0
	if t.nodeSize < 512 || t.nodeSize > hfsMaxNodeSize || t.nodeSize&(t.nodeSize-1) != 0 {
		return nil, fmt.Errorf("node size %d is not valid", t.nodeSize)
	}
	if max := uint32(fd.size / t.nodeSize); t.totalNodes > max {
		t.totalNodes = max
	}
	return t, nil
}

func (t *hfsTree) node(n uint32) ([]byte, error) {
	if b, ok := t.cache[n]; ok {
		return b, nil
	}
	if n >= t.totalNodes {
		return nil, fmt.Errorf("node %d is past the end of the tree", n)
	}
	b := make([]byte, t.nodeSize)
	if _, err := t.data.ReadAt(b, int64(n)*t.nodeSize); err != nil {
		return nil, fmt.Errorf("node %d: %v", n, err)
	}
	if len(t.cache) >= 1024 {
		clear(t.cache)
	}
	t.cache[n] = b
	return b, nil
}

// parseNode splits a node into its records.
func (t *hfsTree) parseNode(b []byte) (*hfsNode, error) {
	be := binary.BigEndian
	nd := &hfsNode{b: b, flink: be.Uint32(b), kind: int8(b[8]), height: b[9]}
	count := int(be.Uint16(b[10:]))
	size := len(b)
	if count > (size-14)/2 {
		return nil, errors.New("more records than fit")
	}
	nd.limit = size - 2*(count+1)
	offs := make([]int, count+1)
	for i := range offs {
		offs[i] = int(be.Uint16(b[size-2*(i+1):]))
	}
	for i := 0; i < count; i++ {
		s, e := offs[i], offs[i+1]
		if s < 14 || e < s || e > nd.limit {
			return nil, fmt.Errorf("record %d is outside the node", i)
		}
		nd.recs = append(nd.recs, b[s:e])
	}
	nd.free = offs[count]
	if nd.free < 14 || nd.free > nd.limit {
		nd.free = nd.limit
	}
	return nd, nil
}

// split divides a record into key and data. Index records in a tree with
// fixed-length index keys have the maximum length whatever is stored.
func (t *hfsTree) split(rec []byte, index bool) ([]byte, []byte, bool) {
	if len(rec) < 2 {
		return nil, nil, false
	}
	n := int(binary.BigEndian.Uint16(rec)) + 2
	if index && !t.varKeys {
		n = t.maxKey + 2
	}
	if n&1 == 1 {
		n++
	}
	if n > len(rec) {
		return nil, nil, false
	}
	return rec[:n], rec[n:], true
}

// seek finds the first leaf record at or after a key and calls fn with it
// and those after it, until fn returns false. le says whether a key sorts
// at or before the one sought.
func (t *hfsTree) seek(le func(key []byte) bool, fn func(key, data []byte) (bool, error)) error {
	n := t.root
	if n == 0 {
		return nil
	}
	for depth := 0; ; depth++ {
		if depth > hfsMaxDepth {
			return errors.New("the tree is deeper than it can be")
		}
		b, err := t.node(n)
		if err != nil {
			return err
		}
		nd, err := t.parseNode(b)
		if err != nil {
			return fmt.Errorf("node %d: %v", n, err)
		}
		if nd.kind == -1 {
			break
		}
		if nd.kind != 0 || len(nd.recs) == 0 {
			return fmt.Errorf("node %d is not an index node", n)
		}
		next := uint32(0)
		for i, rec := range nd.recs {
			k, d, ok := t.split(rec, true)
			if !ok || len(d) < 4 {
				return fmt.Errorf("node %d: record %d is damaged", n, i)
			}
			if i == 0 || le(k) {
				next = binary.BigEndian.Uint32(d)
			} else {
				break
			}
		}
		n = next
	}
	for visited := uint32(0); n != 0 && visited <= t.totalNodes; visited++ {
		b, err := t.node(n)
		if err != nil {
			return err
		}
		nd, err := t.parseNode(b)
		if err != nil || nd.kind != -1 {
			return fmt.Errorf("leaf node %d is damaged", n)
		}
		for _, rec := range nd.recs {
			k, d, ok := t.split(rec, false)
			if !ok {
				continue
			}
			more, err := fn(k, d)
			if err != nil || !more {
				return err
			}
		}
		n = nd.flink
	}
	return nil
}

// leaves calls fn for every leaf node in order, following the chain from
// the first.
func (t *hfsTree) leaves(fn func(n uint32, nd *hfsNode) error) error {
	n := t.firstLeaf
	for visited := uint32(0); n != 0; visited++ {
		if visited > t.totalNodes {
			return errors.New("the chain of leaf nodes loops")
		}
		b, err := t.node(n)
		if err != nil {
			return err
		}
		nd, err := t.parseNode(b)
		if err != nil || nd.kind != -1 {
			return fmt.Errorf("leaf node %d is damaged", n)
		}
		if err := fn(n, nd); err != nil {
			return err
		}
		n = nd.flink
	}
	return nil
}

// inUse returns the tree's node allocation map: the header node's map
// record, continued in map nodes.
func (t *hfsTree) inUse() ([]byte, error) {
	b, err := t.node(0)
	if err != nil {
		return nil, err
	}
	nd, err := t.parseNode(b)
	if err != nil || len(nd.recs) < 3 {
		return nil, errors.New("the header node has no map record")
	}
	m := append([]byte(nil), nd.recs[2]...)
	next := nd.flink
	for i := uint32(0); next != 0 && int64(len(m))*8 < int64(t.totalNodes) && i <= t.totalNodes; i++ {
		b, err := t.node(next)
		if err != nil {
			return m, err
		}
		mn, err := t.parseNode(b)
		if err != nil || mn.kind != 2 || len(mn.recs) == 0 {
			return m, fmt.Errorf("map node %d is damaged", next)
		}
		m = append(m, mn.recs[0]...)
		next = mn.flink
	}
	return m, nil
}

// ---- the catalog ----

type hfsRec struct {
	parent     uint32
	name       string // as shown: "/" as ":", control characters as "^"
	raw        string // as stored, for the special folders
	typ        int16
	id         uint32
	flags      uint16
	valence    uint32
	create     uint32
	mod        uint32
	attrMod    uint32
	access     uint32
	backup     uint32
	owner      uint32
	group      uint32
	adminFlags uint8
	ownerFlags uint8
	mode       uint16
	special    uint32
	fileType   string
	creator    string
	added      int32 // date added, Unix seconds, when flags say there is one
	data, rsrc hfsFork
}

// hfsName decodes a catalog name. It is shown as the Mac's POSIX layer
// shows it: a "/" (allowed in a name) as ":", and, as The Sleuth Kit
// shows them, control characters as "^".
func hfsName(b []byte) (shown, raw string) {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.BigEndian.Uint16(b[2*i:])
	}
	raw = string(utf16.Decode(u))
	shown = strings.Map(func(r rune) rune {
		switch {
		case r == '/':
			return ':'
		case r < 0x20 || r == 0x7F:
			return '^'
		}
		return r
	}, raw)
	return shown, raw
}

// catKey reads a catalog key: the parent folder's id and the name.
func catKey(key []byte) (uint32, []byte, bool) {
	if len(key) < 8 {
		return 0, nil, false
	}
	n := int(binary.BigEndian.Uint16(key[6:]))
	if n > 255 || 8+2*n > len(key) {
		return 0, nil, false
	}
	return binary.BigEndian.Uint32(key[2:]), key[8 : 8+2*n], true
}

// parseCat reads a folder or file record.
func parseCat(key, d []byte) (hfsRec, bool) {
	parent, nb, ok := catKey(key)
	if !ok || len(d) < 2 {
		return hfsRec{}, false
	}
	be := binary.BigEndian
	r := hfsRec{parent: parent, typ: int16(be.Uint16(d))}
	r.name, r.raw = hfsName(nb)
	switch r.typ {
	case hfsCatFolder:
		if len(d) < 88 {
			return r, false
		}
		r.valence = be.Uint32(d[4:])
	case hfsCatFile:
		if len(d) < 248 {
			return r, false
		}
		r.fileType, r.creator = string(d[48:52]), string(d[52:56])
		r.data, r.rsrc = parseHFSFork(d[88:]), parseHFSFork(d[168:])
	default:
		return r, false
	}
	r.flags, r.id = be.Uint16(d[2:]), be.Uint32(d[8:])
	r.create, r.mod, r.attrMod, r.access, r.backup = be.Uint32(d[12:]), be.Uint32(d[16:]), be.Uint32(d[20:]), be.Uint32(d[24:]), be.Uint32(d[28:])
	r.owner, r.group, r.adminFlags, r.ownerFlags = be.Uint32(d[32:]), be.Uint32(d[36:]), d[40], d[41]
	r.mode, r.special = be.Uint16(d[42:]), be.Uint32(d[44:])
	if r.flags&hfsHasDateAdded != 0 {
		r.added = int32(be.Uint32(d[68:]))
	}
	return r, true
}

type hfsThread struct {
	parent uint32
	name   string
}

// thread finds a file's or folder's thread record: its parent and name.
func (f *hfsFS) thread(id uint32) (hfsThread, bool) {
	var out hfsThread
	found := false
	cmp := func(key []byte) int {
		p, nb, ok := catKey(key)
		switch {
		case !ok:
			return 1
		case p < id:
			return -1
		case p == id && len(nb) == 0:
			return 0
		}
		return 1
	}
	f.catalog.seek(func(k []byte) bool { return cmp(k) <= 0 }, func(k, d []byte) (bool, error) {
		switch c := cmp(k); {
		case c < 0:
			return true, nil
		case c > 0:
			return false, nil
		}
		be := binary.BigEndian
		if len(d) >= 10 && (be.Uint16(d) == hfsCatFolderThread || be.Uint16(d) == hfsCatFileThread) {
			n := int(be.Uint16(d[8:]))
			if 10+2*n <= len(d) {
				out.parent = be.Uint32(d[4:])
				out.name, _ = hfsName(d[10 : 10+2*n])
				found = true
			}
		}
		return false, nil
	})
	return out, found
}

// children returns the records of a folder's contents, up to limit (0: no
// limit beyond MaxListing).
func (f *hfsFS) children(parent uint32, limit int) []hfsRec {
	if limit <= 0 || limit > MaxListing {
		limit = MaxListing
	}
	var out []hfsRec
	le := func(k []byte) bool {
		p, nb, ok := catKey(k)
		return ok && (p < parent || p == parent && len(nb) == 0)
	}
	f.catalog.seek(le, func(k, d []byte) (bool, error) {
		p, nb, ok := catKey(k)
		switch {
		case !ok || p < parent:
			return true, nil
		case p > parent:
			return false, nil
		case len(nb) == 0:
			return true, nil // the folder's own thread record
		}
		if r, ok := parseCat(k, d); ok {
			out = append(out, r)
		}
		return len(out) < limit, nil
	})
	return out
}

// child finds a name in a folder, as names are shown.
func (f *hfsFS) child(parent uint32, name string) (hfsRec, bool) {
	for _, c := range f.children(parent, 0) {
		if c.name == name {
			return c, true
		}
	}
	return hfsRec{}, false
}

// isLink says whether a file record is a hard link to a file (hlnk) or to
// a folder (fdrp, Time Machine's).
func (r hfsRec) isLink() bool {
	return r.typ == hfsCatFile && r.fileType == "hlnk" && r.creator == "hfs+"
}
func (r hfsRec) isDirLink() bool {
	return r.typ == hfsCatFile && r.fileType == "fdrp" && r.creator == "MACS"
}

// resolve follows a file hard link to the file it shares (iNode<n> in the
// hidden folder).
func (f *hfsFS) resolve(r hfsRec) (hfsRec, bool) {
	if !r.isLink() || f.privDir == 0 {
		return r, false
	}
	t, ok := f.child(f.privDir, "iNode"+strconv.FormatUint(uint64(r.special), 10))
	if !ok || t.typ != hfsCatFile {
		return r, false
	}
	return t, true
}

func (r hfsRec) entryType() string {
	if r.mode&extModeType != 0 {
		return extType(r.mode)
	}
	if r.typ == hfsCatFolder {
		return "directory"
	}
	return "file"
}

// target reads a symbolic link's target, held in its data fork.
func (f *hfsFS) target(r hfsRec) string {
	if r.mode&extModeType != extModeLink || r.data.size <= 0 || r.data.size > 4096 {
		return ""
	}
	d, err := f.fork(r.id, false, r.data)
	if err != nil {
		return ""
	}
	b := make([]byte, r.data.size)
	if _, err := d.ReadAt(b, 0); err != nil {
		return ""
	}
	return strings.ToValidUTF8(string(b), "?")
}

// ---- extended attributes ----

// xattrs returns a file's extended attributes, in the attributes file's
// order (by name), and its resource fork as com.apple.ResourceFork, as
// macOS shows it.
func (f *hfsFS) xattrs(r hfsRec) ([]ExtXattr, error) {
	var out []ExtXattr
	var firstErr error
	if r.typ == hfsCatFile && r.rsrc.size > 0 && r.ownerFlags&hfsUFCompressed == 0 {
		x := ExtXattr{Name: "com.apple.ResourceFork"}
		if d, err := f.fork(r.id, true, r.rsrc); err == nil {
			n := min(r.rsrc.size, ExtXattrMaxValue)
			x.Value = make([]byte, n)
			if _, err := d.ReadAt(x.Value, 0); err != nil {
				firstErr = err
			}
			x.Truncated = n < r.rsrc.size
		} else {
			firstErr = err
		}
		out = append(out, x)
	}
	if f.attributes == nil {
		return out, firstErr
	}
	id := r.id
	cmp := func(key []byte) int {
		if len(key) < 14 {
			return 1
		}
		switch fid := binary.BigEndian.Uint32(key[4:]); {
		case fid < id:
			return -1
		case fid > id:
			return 1
		}
		return 0
	}
	le := func(key []byte) bool {
		c := cmp(key)
		return c < 0 || c == 0 && binary.BigEndian.Uint16(key[12:]) == 0
	}
	err := f.attributes.seek(le, func(key, d []byte) (bool, error) {
		switch c := cmp(key); {
		case c < 0:
			return true, nil
		case c > 0:
			return false, nil
		}
		n := int(binary.BigEndian.Uint16(key[12:]))
		if 14+2*n > len(key) || len(d) < 4 {
			return true, nil
		}
		_, name := hfsName(key[14 : 14+2*n])
		name = strings.ToValidUTF8(name, "?")
		be := binary.BigEndian
		switch be.Uint32(d) {
		case 0x10: // inline data
			if len(d) < 16 {
				return true, nil
			}
			size := int(be.Uint32(d[12:]))
			if 16+size > len(d) {
				size = len(d) - 16
			}
			v := d[16 : 16+size]
			x := ExtXattr{Name: name, Value: append([]byte(nil), v[:min(len(v), ExtXattrMaxValue)]...), Truncated: len(v) > ExtXattrMaxValue}
			out = append(out, x)
		case 0x20: // in a fork of its own
			if len(d) < 88 {
				return true, nil
			}
			fd := parseHFSFork(d[8:])
			x := ExtXattr{Name: name}
			// Its further extents (records of type 0x30) are in this tree,
			// not the extents overflow file: only its first eight are read.
			fd.blocks = 0
			for _, e := range fd.ext {
				fd.blocks += e.count
			}
			if fr, err := f.fork(id, false, hfsFork{size: min(fd.size, int64(fd.blocks)*f.block), blocks: fd.blocks, ext: fd.ext}); err == nil {
				n := min(fr.size, ExtXattrMaxValue)
				x.Value = make([]byte, n)
				if _, err := fr.ReadAt(x.Value, 0); err != nil && firstErr == nil {
					firstErr = fmt.Errorf("%s: %v", name, err)
				}
				x.Truncated = n < fd.size
			} else if firstErr == nil {
				firstErr = fmt.Errorf("%s: %v", name, err)
			}
			out = append(out, x)
		}
		return len(out) < 1000, nil
	})
	if err != nil && firstErr == nil {
		firstErr = err
	}
	return out, firstErr
}

// ---- the FS interface ----

type hfsView struct{ f *hfsFS }

func (f *hfsFS) describe() string {
	s := f.kind() + " volume"
	if f.name != "" {
		s += fmt.Sprintf(" %q", f.name)
	}
	if f.wrapped {
		s += " (inside an HFS wrapper)"
	}
	if f.attrs&hfsJournaledBit != 0 {
		s += ", journaled"
	}
	return s + fmt.Sprintf(", id %016x", f.uuid)
}

func (v *hfsView) Describe() string { return v.f.describe() }
func (v *hfsView) Close()           {}

// lookup follows a path through the catalog: folders, and folder hard
// links into the folder they share.
func (v *hfsView) lookup(parts []string) (hfsRec, error) {
	cur := hfsRec{typ: hfsCatFolder, id: hfsRootID}
	path := "/"
	for _, p := range parts {
		if cur.typ != hfsCatFolder {
			return cur, fmt.Errorf("%s is not a directory", path)
		}
		c, ok := v.f.child(cur.id, p)
		if !ok {
			return cur, fmt.Errorf("%s: no such file or directory", join(path, p))
		}
		if c.isDirLink() {
			if d, ok := v.f.dirLink(c); ok {
				c = d
			}
		}
		cur, path = c, join(path, p)
	}
	return cur, nil
}

// dirLink follows a folder hard link to the folder it shares.
func (f *hfsFS) dirLink(r hfsRec) (hfsRec, bool) {
	if f.privDirDir == 0 {
		return r, false
	}
	d, ok := f.child(f.privDirDir, "dir_"+strconv.FormatUint(uint64(r.special), 10))
	return d, ok && d.typ == hfsCatFolder
}

func (v *hfsView) List(path string) ([]Entry, error) {
	_, parts, err := clean(path)
	if err != nil {
		return nil, err
	}
	dir, err := v.lookup(parts)
	if err != nil {
		return nil, err
	}
	if dir.typ != hfsCatFolder {
		return nil, fmt.Errorf("%s is a file", path)
	}
	dpath := "/" + strings.Join(parts, "/")
	var out []Entry
	for _, c := range v.f.children(dir.id, 0) {
		shown := c
		note := ""
		switch {
		case c.isLink():
			if t, ok := v.f.resolve(c); ok {
				shown = t
				note = fmt.Sprintf("hard link (%d names)", t.special)
			}
		case c.isDirLink():
			if t, ok := v.f.dirLink(c); ok {
				shown = t
				note = "folder hard link (Time Machine)"
			}
		}
		typ := shown.entryType()
		x := Entry{Name: c.name, Path: join(dpath, c.name), IsDir: shown.typ == hfsCatFolder,
			Modified: unixNano(hfsDate(shown.mod)), Accessed: unixNano(hfsDate(shown.access)),
			Changed: unixNano(hfsDate(shown.attrMod)), Born: unixNano(hfsDate(shown.create))}
		if shown.typ == hfsCatFile {
			x.Size = v.f.fileSize(shown)
		}
		switch {
		case typ == "symbolic link":
			note = "symbolic link to " + v.f.target(shown)
		case typ != "file" && typ != "directory":
			note = typ
		case shown.ownerFlags&hfsUFCompressed != 0:
			note = strings.TrimPrefix(note+"; compressed", "; ")
		}
		x.Note = note
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// fileSize is a file's size as macOS gives it: a compressed file's from
// its compression header.
func (f *hfsFS) fileSize(r hfsRec) int64 {
	if r.ownerFlags&hfsUFCompressed != 0 {
		if h, ok := f.decmpfsHeader(r); ok {
			return h.size
		}
	}
	return r.data.size
}

func (v *hfsView) Open(path string) (io.Reader, int64, error) {
	_, parts, err := clean(path)
	if err != nil {
		return nil, 0, err
	}
	if len(parts) == 0 {
		return nil, 0, errors.New("the root is a directory")
	}
	r, err := v.lookup(parts)
	if err != nil {
		return nil, 0, err
	}
	if r.isLink() {
		if t, ok := v.f.resolve(r); ok {
			r = t
		}
	}
	switch t := r.entryType(); {
	case r.typ == hfsCatFolder:
		return nil, 0, fmt.Errorf("%s is a directory", path)
	case t == "symbolic link":
		return nil, 0, fmt.Errorf("%s is a symbolic link to %s; links are not followed", path, v.f.target(r))
	case t != "file":
		return nil, 0, fmt.Errorf("%s is a %s, which has no content", path, t)
	}
	rd, n, err := v.f.content(r)
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %v", path, err)
	}
	return rd, n, nil
}

// content returns a file's data: its data fork, or for a compressed file
// the data decompressed.
func (f *hfsFS) content(r hfsRec) (io.Reader, int64, error) {
	if r.ownerFlags&hfsUFCompressed != 0 {
		if h, ok := f.decmpfsHeader(r); ok {
			b, err := f.decompress(r, h)
			if err != nil {
				return nil, 0, err
			}
			return bytes.NewReader(b), int64(len(b)), nil
		}
	}
	d, err := f.fork(r.id, false, r.data)
	if err != nil {
		return nil, 0, err
	}
	return io.NewSectionReader(d, 0, r.data.size), r.data.size, nil
}

func openHFSView(r io.ReaderAt, off, size int64) (FS, error) {
	f, err := openHFS(r, off, size)
	if err != nil {
		return nil, err
	}
	return &hfsView{f: f}, nil
}

// HFSVolumes returns the HFS+ volumes an opened image holds, described as
// ExtVolumes with Kind "HFS+" or "HFSX".
func HFSVolumes(fsys FS) []ExtVolume {
	vol := func(v *hfsView, where string) ExtVolume {
		return ExtVolume{Where: where, Describe: v.Describe(), Kind: v.f.kind(), Label: v.f.name, R: v.f.raw, Size: v.f.size,
			UUID: fmt.Sprintf("%016x", v.f.uuid)}
	}
	switch v := fsys.(type) {
	case *hfsView:
		return []ExtVolume{vol(v, "/")}
	case *disk:
		var out []ExtVolume
		for _, p := range v.parts {
			if hv, ok := p.fs.(*hfsView); ok {
				out = append(out, vol(hv, fmt.Sprintf("/p%d", p.index)))
			}
		}
		return out
	case vdiskFS:
		return HFSVolumes(v.FS)
	case ewfFS:
		return HFSVolumes(v.FS)
	}
	return nil
}

// IsHFS reports whether v is an HFS+ or HFSX volume.
func (v ExtVolume) IsHFS() bool { return v.Kind == "HFS+" || v.Kind == "HFSX" }
