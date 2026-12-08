package imagefs

import (
	"bytes"
	"compress/bzip2"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"sort"
	"strings"
	"sync"

	"github.com/DanDreadless/atropos/internal/plist"
	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

// Apple disk images: UDIF (.dmg) and sparse images (.sparseimage).
//
// A UDIF image is the disk's data in runs, each stored as it is, compressed
// (zlib, bzip2, ADC, LZFSE or LZMA) or left out as zeros, then a property
// list whose "blkx" entries are block tables ("mish"), one for each
// partition of the disk, and a 512-byte trailer ("koly") at the very end
// saying where the parts are. Very old images keep the block tables in a
// resource fork in the file instead of the property list. Written from
// libyal's libmodi documentation ("Mac OS disk image types") and checked
// on dfVFS's public images; the checksums were worked out from them: each
// block table's CRC-32 covers its partition's data except runs marked free,
// and the trailer's master checksum is the CRC-32 of the block tables'.
//
// A sparse image is a 4 KiB header ("sprs") with a table of bands: the
// band of the disk each band of the file holds; bands never written are
// zeros.
//
// Encrypted images ("encrcdsa", "cdsaencr") are named and not opened, and a
// sparse bundle is a folder of band files known only by their names, which
// Atropos does not match.

const (
	dmgSector    = 512
	dmgMaxChunk  = 64 << 20 // decompressed bytes of one run
	dmgMaxRuns   = 1 << 21
	dmgCacheRuns = 16       // decompressed runs kept
	dmgCacheMax  = 96 << 20 // and at most this many bytes of them
)

// UDIF run types.
const (
	dmgZero    = 0x00000000
	dmgRaw     = 0x00000001
	dmgFree    = 0x00000002
	dmgADC     = 0x80000004
	dmgZlib    = 0x80000005
	dmgBzip2   = 0x80000006
	dmgLZFSE   = 0x80000007
	dmgLZMA    = 0x80000008
	dmgComment = 0x7ffffffe
	dmgEnd     = 0xffffffff
)

// ErrEncryptedDMG says an Apple disk image is encrypted.
var ErrEncryptedDMG = errors.New("an encrypted Apple disk image: it is named, not opened, as Atropos does not decrypt")

// IsDMGTrailer reports whether b, the last 512 bytes of a file of size
// bytes, is a UDIF trailer whose parts lie inside the file.
func IsDMGTrailer(b []byte, size int64) bool {
	if len(b) < 512 || string(b[:4]) != "koly" {
		return false
	}
	be := binary.BigEndian
	if be.Uint32(b[4:]) != 4 || be.Uint32(b[8:]) != 512 {
		return false
	}
	in := func(off, n uint64) bool { return off <= uint64(size) && n <= uint64(size)-off }
	return in(be.Uint64(b[24:]), be.Uint64(b[32:])) && in(be.Uint64(b[40:]), be.Uint64(b[48:])) && in(be.Uint64(b[216:]), be.Uint64(b[224:]))
}

// IsSparseImage reports whether b begins a sparse disk image.
func IsSparseImage(b []byte) bool {
	if len(b) < 64 || string(b[:4]) != "sprs" {
		return false
	}
	be := binary.BigEndian
	return be.Uint32(b[4:]) == 3 && be.Uint32(b[8:]) != 0 && be.Uint32(b[16:]) != 0
}

// IsEncryptedDMG reports whether a file is an encrypted Apple disk image:
// version 2 begins "encrcdsa", version 1 ends "cdsaencr".
func IsEncryptedDMG(r io.ReaderAt, size int64) bool {
	if b, err := readAt(r, 0, 8); err == nil && string(b) == "encrcdsa" {
		return true
	}
	if size >= 8 {
		if b, err := readAt(r, size-8, 8); err == nil && string(b) == "cdsaencr" {
			return true
		}
	}
	return false
}

// dmgRun is one run of a block table, placed on the disk.
type dmgRun struct {
	sector, count int64 // on the disk, in sectors
	typ           uint32
	off, length   int64 // in the file
	part          int   // its block table
}

// DMGPart is one block table of a UDIF image: a partition of the disk as
// the image lists it.
type DMGPart struct {
	Name          string
	First, Count  int64 // sectors
	CRC           uint32
	HasCRC        bool
	Runs          int
	ComputedCRC   uint32
	Free, Zeroed  int64 // sectors marked free, and left out as zeros
	Compressed    map[string]int64
	compressedLen int64
}

// UDIF is an opened UDIF image.
type UDIF struct {
	r           io.ReaderAt
	fsize, size int64
	runs        []dmgRun
	Parts       []DMGPart
	Variant     uint32 // 1 a device, 2 a partition
	Flags       uint32
	Master      uint32
	HasMaster   bool
	Table       string // "property list" or "resource fork"
	// Segment and Segments: a segmented image's place in its set (each
	// segment a file); 0 or 1 of 1 for a single file.
	Segment, Segments uint32
	mu                sync.Mutex
	cache             map[int][]byte
	order             []int
	cached            int
	methods           map[uint32]int64 // sectors by run type
	DataChecksum      uint32
	HasData           bool
	dataOff           int64
	dataLen           int64
}

// openUDIF opens a UDIF image from its trailer.
func openUDIF(r io.ReaderAt, size int64) (*UDIF, error) {
	if size < 512 {
		return nil, errors.New("too short for a UDIF trailer")
	}
	k, err := readAt(r, size-512, 512)
	if err != nil || !IsDMGTrailer(k, size) {
		return nil, errors.New("no UDIF trailer")
	}
	be := binary.BigEndian
	d := &UDIF{r: r, fsize: size, Flags: be.Uint32(k[12:]), Variant: be.Uint32(k[488:]), cache: map[int][]byte{}, methods: map[uint32]int64{}}
	d.dataOff, d.dataLen = int64(be.Uint64(k[24:])), int64(be.Uint64(k[32:]))
	d.Segment, d.Segments = be.Uint32(k[56:]), be.Uint32(k[60:])
	if d.Segments > 1 {
		return nil, fmt.Errorf("segment %d of %d of a segmented image, which Atropos does not join: convert it to one file with hdiutil convert", d.Segment, d.Segments)
	}
	if be.Uint32(k[80:]) == 2 && be.Uint32(k[84:]) == 32 {
		d.DataChecksum, d.HasData = be.Uint32(k[88:]), true
	}
	if be.Uint32(k[352:]) == 2 && be.Uint32(k[356:]) == 32 {
		d.Master, d.HasMaster = be.Uint32(k[360:]), true
	}
	sectors := int64(be.Uint64(k[492:]))
	var tables []dmgTable
	if xo, xn := int64(be.Uint64(k[216:])), int64(be.Uint64(k[224:])); xn > 0 {
		if xn > 64<<20 {
			return nil, fmt.Errorf("its property list of %d bytes is not credible", xn)
		}
		b, err := readAt(r, xo, int(xn))
		if err != nil {
			return nil, fmt.Errorf("its property list: %v", err)
		}
		if tables, err = dmgPlistTables(b); err != nil {
			return nil, err
		}
		d.Table = "property list"
	} else if ro, rn := int64(be.Uint64(k[40:])), int64(be.Uint64(k[48:])); rn > 0 {
		if rn > 64<<20 {
			return nil, fmt.Errorf("its resource fork of %d bytes is not credible", rn)
		}
		b, err := readAt(r, ro, int(rn))
		if err != nil {
			return nil, fmt.Errorf("its resource fork: %v", err)
		}
		if tables, err = dmgResourceTables(b); err != nil {
			return nil, err
		}
		d.Table = "resource fork"
	} else {
		// No block tables: the data fork is the disk as it is.
		tables = []dmgTable{{name: "whole disk", data: nil}}
		d.Table = "none"
		n := d.dataLen / dmgSector
		d.runs = []dmgRun{{sector: 0, count: n, typ: dmgRaw, off: d.dataOff, length: n * dmgSector}}
		d.Parts = []DMGPart{{Name: "whole disk", Count: n, Runs: 1}}
		d.methods[dmgRaw] = n
		d.size = n * dmgSector
		return d, nil
	}
	var end int64
	for i, t := range tables {
		p, runs, err := d.parseTable(t, i)
		if err != nil {
			return nil, fmt.Errorf("block table %d (%s): %v", i, t.name, err)
		}
		d.Parts = append(d.Parts, p)
		d.runs = append(d.runs, runs...)
		if len(d.runs) > dmgMaxRuns {
			return nil, errors.New("more runs than any disk image holds")
		}
		end = max(end, p.First+p.Count)
	}
	if len(d.Parts) == 0 {
		return nil, errors.New("its property list holds no block tables")
	}
	sort.SliceStable(d.runs, func(i, j int) bool { return d.runs[i].sector < d.runs[j].sector })
	for i := 1; i < len(d.runs); i++ {
		if a := d.runs[i-1]; a.sector+a.count > d.runs[i].sector {
			return nil, fmt.Errorf("runs overlap at sector %d", d.runs[i].sector)
		}
	}
	if sectors < end {
		sectors = end
	}
	if sectors <= 0 || sectors > 64<<40/dmgSector {
		return nil, fmt.Errorf("a disk of %d sectors is not credible", sectors)
	}
	d.size = sectors * dmgSector
	return d, nil
}

// dmgTable is a block table as stored, with the name it is listed under.
type dmgTable struct {
	name string
	data []byte
}

func dmgPlistTables(b []byte) ([]dmgTable, error) {
	doc, err := plist.Parse(b)
	if err != nil {
		return nil, fmt.Errorf("its property list: %v", err)
	}
	blkx := doc.Root.Get("resource-fork").Get("blkx")
	if blkx == nil || blkx.Kind != plist.Array {
		return nil, errors.New(`its property list has no "blkx" block tables`)
	}
	var out []dmgTable
	for _, v := range blkx.Items {
		data := v.Get("Data")
		if data == nil || data.Kind != plist.Data {
			continue
		}
		name := v.Get("CFName").Text()
		if name == "" {
			name = v.Get("Name").Text()
		}
		out = append(out, dmgTable{name: name, data: data.Data})
	}
	return out, nil
}

// dmgResourceTables reads the "blkx" resources of a classic resource fork.
func dmgResourceTables(b []byte) ([]dmgTable, error) {
	be := binary.BigEndian
	bad := errors.New("its resource fork is damaged")
	if len(b) < 16 {
		return nil, bad
	}
	dataOff, mapOff := int(be.Uint32(b)), int(be.Uint32(b[4:]))
	if mapOff < 0 || mapOff+30 > len(b) || dataOff < 0 || dataOff > len(b) {
		return nil, bad
	}
	m := b[mapOff:]
	typeList, nameList := int(be.Uint16(m[24:])), int(be.Uint16(m[26:]))
	if typeList+2 > len(m) {
		return nil, bad
	}
	tl := m[typeList:]
	types := int(be.Uint16(tl)) + 1
	var out []dmgTable
	for i := 0; i < types && 2+8*i+8 <= len(tl); i++ {
		e := tl[2+8*i:]
		if string(e[:4]) != "blkx" {
			continue
		}
		count, refs := int(be.Uint16(e[4:]))+1, int(be.Uint16(e[6:]))
		for j := 0; j < count; j++ {
			at := typeList + refs + 12*j
			if at+12 > len(m) {
				return nil, bad
			}
			ref := m[at:]
			name := fmt.Sprintf("resource %d", int16(be.Uint16(ref)))
			if no := int(be.Uint16(ref[2:])); no != 0xFFFF && nameList+no < len(m) {
				nl := int(m[nameList+no])
				if nameList+no+1+nl <= len(m) {
					name = string(m[nameList+no+1 : nameList+no+1+nl])
				}
			}
			off := dataOff + int(be.Uint32(ref[4:])&0xFFFFFF)
			if off+4 > len(b) {
				return nil, bad
			}
			n := int(be.Uint32(b[off:]))
			if n < 0 || off+4+n > len(b) {
				return nil, bad
			}
			out = append(out, dmgTable{name: name, data: b[off+4 : off+4+n]})
		}
	}
	if len(out) == 0 {
		return nil, errors.New(`its resource fork has no "blkx" block tables`)
	}
	return out, nil
}

func (d *UDIF) parseTable(t dmgTable, idx int) (DMGPart, []dmgRun, error) {
	be := binary.BigEndian
	b := t.data
	p := DMGPart{Name: t.name, Compressed: map[string]int64{}}
	if len(b) < 204 || string(b[:4]) != "mish" {
		return p, nil, errors.New(`no "mish" signature`)
	}
	p.First, p.Count = int64(be.Uint64(b[8:])), int64(be.Uint64(b[16:]))
	start := d.dataOff + int64(be.Uint64(b[24:]))
	if be.Uint32(b[64:]) == 2 && be.Uint32(b[68:]) == 32 {
		p.CRC, p.HasCRC = be.Uint32(b[72:]), true
	}
	n := int(be.Uint32(b[200:]))
	if n < 0 || 204+40*n > len(b) {
		return p, nil, fmt.Errorf("%d runs in a table of %d bytes", n, len(b))
	}
	if p.First < 0 || p.Count < 0 || p.First > 1<<47 || p.Count > 1<<47 {
		return p, nil, errors.New("its sectors are not credible")
	}
	var runs []dmgRun
	for i := 0; i < n; i++ {
		e := b[204+40*i:]
		typ := be.Uint32(e)
		if typ == dmgComment || typ == dmgEnd {
			continue
		}
		r := dmgRun{sector: int64(be.Uint64(e[8:])), count: int64(be.Uint64(e[16:])), typ: typ,
			off: int64(be.Uint64(e[24:])), length: int64(be.Uint64(e[32:])), part: idx}
		if r.sector < 0 || r.count < 0 || r.sector+r.count > p.Count {
			return p, nil, fmt.Errorf("run %d lies outside its partition", i)
		}
		if r.count == 0 {
			continue
		}
		r.sector += p.First
		switch typ {
		case dmgZero:
			p.Zeroed += r.count
		case dmgFree:
			p.Free += r.count
		case dmgRaw, dmgADC, dmgZlib, dmgBzip2, dmgLZFSE, dmgLZMA:
			r.off += start
			if r.off < 0 || r.length < 0 || r.off > d.fsize || r.length > d.fsize-r.off {
				return p, nil, fmt.Errorf("run %d lies outside the file", i)
			}
			if typ != dmgRaw && r.count*dmgSector > dmgMaxChunk {
				return p, nil, fmt.Errorf("run %d decompresses to %d bytes", i, r.count*dmgSector)
			}
			p.Compressed[dmgMethod(typ)] += r.count
			p.compressedLen += r.length
		default:
			return p, nil, fmt.Errorf("run %d is of type 0x%08x, which Atropos does not know", i, typ)
		}
		d.methods[typ] += r.count
		p.Runs++
		runs = append(runs, r)
	}
	return p, runs, nil
}

func dmgMethod(t uint32) string {
	switch t {
	case dmgRaw:
		return "uncompressed"
	case dmgADC:
		return "ADC"
	case dmgZlib:
		return "zlib"
	case dmgBzip2:
		return "bzip2"
	case dmgLZFSE:
		return "LZFSE"
	case dmgLZMA:
		return "LZMA"
	case dmgZero:
		return "zeros"
	case dmgFree:
		return "free"
	}
	return fmt.Sprintf("type 0x%08x", t)
}

// Format names the image as hdiutil would: UDZO for zlib, UDBZ for bzip2,
// UDCO for ADC, ULFO for LZFSE, ULMO for LZMA, UDRO when uncompressed.
func (d *UDIF) Format() string {
	var names []string
	for _, c := range []struct {
		t    uint32
		name string
	}{{dmgZlib, "UDZO"}, {dmgBzip2, "UDBZ"}, {dmgADC, "UDCO"}, {dmgLZFSE, "ULFO"}, {dmgLZMA, "ULMO"}} {
		if d.methods[c.t] > 0 {
			names = append(names, c.name)
		}
	}
	if len(names) == 0 {
		return "UDRO"
	}
	return strings.Join(names, "+")
}

// Methods lists how the image stores its data, as words.
func (d *UDIF) Methods() string {
	var out []string
	for _, t := range []uint32{dmgZlib, dmgBzip2, dmgADC, dmgLZFSE, dmgLZMA, dmgRaw} {
		if d.methods[t] > 0 {
			out = append(out, dmgMethod(t))
		}
	}
	if len(out) == 0 {
		return "nothing stored"
	}
	return strings.Join(out, ", ")
}

func (d *UDIF) Size() int64 { return d.size }

func (d *UDIF) Describe() string {
	if d.Table == "none" {
		return "an Apple disk image (UDIF, uncompressed)"
	}
	return fmt.Sprintf("an Apple disk image (UDIF %s, %s)", d.Format(), d.Methods())
}

// run returns the index of the run holding sector s, or -1 for a sector
// no run covers (zeros).
func (d *UDIF) run(s int64) int {
	i := sort.Search(len(d.runs), func(i int) bool { return d.runs[i].sector > s }) - 1
	if i >= 0 && s < d.runs[i].sector+d.runs[i].count {
		return i
	}
	return -1
}

func (d *UDIF) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	done := 0
	for done < len(p) {
		if off >= d.size {
			return done, io.EOF
		}
		s := off / dmgSector
		i := d.run(s)
		var n int64
		dst := p[done:]
		if i < 0 {
			// Up to the next run, or the end.
			next := d.size
			if j := sort.Search(len(d.runs), func(j int) bool { return d.runs[j].sector > s }); j < len(d.runs) {
				next = d.runs[j].sector * dmgSector
			}
			n = min(int64(len(dst)), next-off, d.size-off)
			clear(dst[:n])
		} else {
			r := d.runs[i]
			in := off - r.sector*dmgSector
			n = min(int64(len(dst)), r.count*dmgSector-in, d.size-off)
			switch r.typ {
			case dmgZero, dmgFree:
				clear(dst[:n])
			case dmgRaw:
				// Bytes past what the run stores read as zeros.
				have := max(0, min(n, r.length-in))
				if have > 0 {
					if _, err := d.r.ReadAt(dst[:have], r.off+in); err != nil && err != io.EOF {
						return done, err
					}
				}
				clear(dst[have:n])
			default:
				b, err := d.chunk(i)
				if err != nil {
					return done, err
				}
				copy(dst[:n], b[in:])
			}
		}
		done += int(n)
		off += n
	}
	return done, nil
}

// chunk returns run i decompressed, from a small cache.
func (d *UDIF) chunk(i int) ([]byte, error) {
	d.mu.Lock()
	if b, ok := d.cache[i]; ok {
		d.mu.Unlock()
		return b, nil
	}
	d.mu.Unlock()
	r := d.runs[i]
	src, err := readAt(d.r, r.off, int(r.length))
	if err != nil {
		return nil, fmt.Errorf("run at sector %d: %v", r.sector, err)
	}
	want := int(r.count * dmgSector)
	b, err := dmgDecompress(r.typ, src, want)
	if err != nil {
		return nil, fmt.Errorf("%s run at sector %d: %v", dmgMethod(r.typ), r.sector, err)
	}
	if len(b) < want {
		// What it held, then zeros: a run cut short reads as far as it goes.
		b = append(b, make([]byte, want-len(b))...)
	}
	d.mu.Lock()
	if _, ok := d.cache[i]; !ok {
		for len(d.order) > 0 && (len(d.order) >= dmgCacheRuns || d.cached+len(b) > dmgCacheMax) {
			d.cached -= len(d.cache[d.order[0]])
			delete(d.cache, d.order[0])
			d.order = d.order[1:]
		}
		d.cache[i] = b
		d.cached += len(b)
		d.order = append(d.order, i)
	}
	d.mu.Unlock()
	return b, nil
}

func dmgDecompress(typ uint32, src []byte, want int) ([]byte, error) {
	limited := func(r io.Reader, err error) ([]byte, error) {
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(r, int64(want)))
		if err != nil && len(b) < want {
			return b, err
		}
		return b, nil
	}
	switch typ {
	case dmgZlib:
		return limited(zlib.NewReader(bytes.NewReader(src)))
	case dmgBzip2:
		return limited(bzip2.NewReader(bytes.NewReader(src)), nil)
	case dmgADC:
		return adcDecode(src, want)
	case dmgLZFSE:
		return lzfseDecode(src, want)
	case dmgLZMA:
		if bytes.HasPrefix(src, []byte("\xFD7zXZ\x00")) {
			return limited(xz.NewReader(bytes.NewReader(src)))
		}
		return limited(lzma.NewReader(bytes.NewReader(src)))
	}
	return nil, fmt.Errorf("type 0x%08x", typ)
}

// adcDecode decodes Apple Data Compression: each opcode a run of up to 128
// literals, or a match of 3 to 18 bytes up to 1 KiB back (two bytes) or of
// 4 to 67 bytes up to 64 KiB back (three bytes).
func adcDecode(src []byte, limit int) ([]byte, error) {
	out := make([]byte, 0, min(limit, dmgMaxChunk))
	for i := 0; i < len(src) && len(out) < limit; {
		b := src[i]
		var n, d int
		switch {
		case b&0x80 != 0:
			n = int(b&0x7F) + 1
			if i+1+n > len(src) {
				return out, errLZ
			}
			out = append(out, src[i+1:i+1+min(n, limit-len(out))]...)
			i += 1 + n
			continue
		case b&0x40 != 0:
			if i+3 > len(src) {
				return out, errLZ
			}
			n, d = int(b&0x3F)+4, int(src[i+1])<<8|int(src[i+2])
			i += 3
		default:
			if i+2 > len(src) {
				return out, errLZ
			}
			n, d = int(b&0x3F)>>2+3, int(b&3)<<8|int(src[i+1])
			i += 2
		}
		d++
		if d > len(out) {
			return out, errLZ
		}
		for k := 0; k < n && len(out) < limit; k++ {
			out = append(out, out[len(out)-d])
		}
	}
	return out, nil
}

// DMGCheck is what checking a UDIF image's checksums found.
type DMGCheck struct {
	Parts    int // block tables with a CRC-32
	Bad      []string
	Master   string // "yes", "NO" or "" when the image has none
	DataFork string
}

// Verify reads every run of the image and checks each block table's CRC-32
// and the master checksum over them; progress is called as it goes.
func (d *UDIF) Verify(progress func(done, total int64)) (DMGCheck, error) {
	var c DMGCheck
	var total, done int64
	for _, r := range d.runs {
		if r.typ != dmgFree {
			total += r.count * dmgSector
		}
	}
	crcs := make([]uint32, len(d.Parts))
	byPart := make([][]int, len(d.Parts))
	for i, r := range d.runs {
		byPart[r.part] = append(byPart[r.part], i)
	}
	buf := make([]byte, 1<<20)
	for pi := range d.Parts {
		h := crc32.NewIEEE()
		for _, i := range byPart[pi] {
			r := d.runs[i]
			if r.typ == dmgFree {
				continue
			}
			for at := r.sector * dmgSector; at < (r.sector+r.count)*dmgSector; {
				n := min(int64(len(buf)), (r.sector+r.count)*dmgSector-at)
				if _, err := d.ReadAt(buf[:n], at); err != nil && err != io.EOF {
					return c, err
				}
				h.Write(buf[:n])
				at += n
				done += n
				if progress != nil && total > 0 {
					progress(done, total)
				}
			}
		}
		crcs[pi] = h.Sum32()
		d.Parts[pi].ComputedCRC = crcs[pi]
		if d.Parts[pi].HasCRC {
			c.Parts++
			if crcs[pi] != d.Parts[pi].CRC {
				c.Bad = append(c.Bad, fmt.Sprintf("%s (CRC-32 %08x, %08x stored)", d.Parts[pi].Name, crcs[pi], d.Parts[pi].CRC))
			}
		}
	}
	if d.HasMaster {
		h := crc32.NewIEEE()
		for _, p := range d.Parts {
			h.Write(binary.BigEndian.AppendUint32(nil, p.CRC))
		}
		c.Master = "yes"
		if h.Sum32() != d.Master {
			c.Master = "NO"
		}
	}
	if d.HasData {
		h := crc32.NewIEEE()
		if _, err := io.Copy(h, io.NewSectionReader(d.r, d.dataOff, d.dataLen)); err == nil {
			c.DataFork = "yes"
			if h.Sum32() != d.DataChecksum {
				c.DataFork = "NO"
			}
		}
	}
	return c, nil
}

// sparseImage is a sparse disk image.
type sparseImage struct {
	r     io.ReaderAt
	fsize int64
	size  int64
	band  int64           // bytes
	at    map[int64]int64 // band of the disk → offset in the file
	short int             // bands the 4 KiB header has no room to list
}

func openSparseImage(r io.ReaderAt, size int64) (*sparseImage, error) {
	h, err := readAt(r, 0, 4096)
	if err != nil || !IsSparseImage(h) {
		return nil, errors.New("not a sparse disk image")
	}
	be := binary.BigEndian
	s := &sparseImage{r: r, fsize: size, band: int64(be.Uint32(h[8:])) * dmgSector, size: int64(be.Uint32(h[16:])) * dmgSector, at: map[int64]int64{}}
	if s.band <= 0 || s.band > 1<<30 {
		return nil, fmt.Errorf("a band of %d bytes is not credible", s.band)
	}
	n := (s.size + s.band - 1) / s.band
	room := int64((4096 - 64) / 4)
	if n > room {
		s.short = int(n - room)
		n = room
	}
	for i := int64(0); i < n; i++ {
		v := int64(be.Uint32(h[64+4*i:]))
		if v == 0 {
			continue
		}
		off := 4096 + i*s.band
		if v-1 >= (s.size+s.band-1)/s.band || off >= size {
			continue // a band the disk or file has no room for
		}
		if _, dup := s.at[v-1]; !dup {
			s.at[v-1] = off
		}
	}
	return s, nil
}

func (s *sparseImage) Size() int64 { return s.size }

func (s *sparseImage) Describe() string {
	d := fmt.Sprintf("an Apple sparse disk image (%d of %d bands of %d KiB written)", len(s.at), (s.size+s.band-1)/s.band, s.band>>10)
	if s.short > 0 {
		d += fmt.Sprintf("; %d bands past what its header can list are read as zeros", s.short)
	}
	return d
}

func (s *sparseImage) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	done := 0
	for done < len(p) {
		if off >= s.size {
			return done, io.EOF
		}
		b, in := off/s.band, off%s.band
		n := min(int64(len(p)-done), s.band-in, s.size-off)
		dst := p[done : done+int(n)]
		if at, ok := s.at[b]; ok {
			got, err := s.r.ReadAt(dst, at+in)
			if err != nil && err != io.EOF {
				return done, err
			}
			clear(dst[got:]) // the last band may be cut short in the file
		} else {
			clear(dst)
		}
		done += int(n)
		off += n
	}
	return done, nil
}

// OpenDMG opens a UDIF image for its own facts and checksums; Open reads
// the disk inside it.
func OpenDMG(r io.ReaderAt, size int64) (*UDIF, error) { return openUDIF(r, size) }
