package imagetest

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"strings"

	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

// Apple disk images for tests: UDIF images built from a disk with every
// kind of run, sparse images, and the start of an encrypted image.

// UDIF run types.
const (
	DMGZero  = 0x00000000
	DMGRaw   = 0x00000001
	DMGFree  = 0x00000002
	DMGADC   = 0x80000004
	DMGZlib  = 0x80000005
	DMGBzip2 = 0x80000006
	DMGLZFSE = 0x80000007
	DMGLZMA  = 0x80000008   // an LZMA stream ("alone" format)
	DMGXz    = 0x1_80000008 // the same type, as an xz stream
)

// DMGBzip2Plain is the one run the builder can store with bzip2 (Go has
// no bzip2 compressor): 8 KiB of text; DMGBzip2Data is it compressed by
// Python's bz2 module at level 9.
var (
	DMGBzip2Plain = func() []byte {
		var b bytes.Buffer
		for i := 0; i < 300; i++ {
			fmt.Fprintf(&b, "bzip2 run %04d of an Apple disk image\n", i)
		}
		return b.Bytes()[:8192]
	}()
	DMGBzip2Data, _ = hex.DecodeString("425a6839314159265359ecdf7c950006bedd80401040007fe0200037afda104002dd82275260318000000021ea9535327fffaaa54310d01a30a7faaa9321ffea94232341a0c13529291a7a9901a1a6434ebec24fdd513caa27049fa1278fbfb7c7c3c7ddf2f1f2f3f1000000000000000000000000000000000000000000000000000e6666ee6f6edcedd800014e79e6e566db4b696d2da5b4b696d2da5baeb9d4b696d2da5b4b696d2da5b4b696ebae752da6575d70b9ce1739c2e7385ce70b9ce1739c6e739d75d75d75d000539bb9ce737739ce6ee739cddce7399b95cb772b772b772b772b772e00002bf318c6738cecd8ce706720000d6b5ad6b5aaa805555555555500000400003055555555558800002aaaaaaaaac40001540000315555555554000031555555555400076eddbb76bb6db6db6db6db6de1513d049aa27979093824f3127a093d6a279893b849ed513d449fe127e449fd127b544efa89df513aa89dc24f11275513a127b544f6a89ff177245385090ecdf7c950")
)

// DMGPart is a block table to build: a part of the disk, by sectors.
type DMGPart struct {
	Name         string
	First, Count int64
	Free         bool // its zero runs are marked free (Apple_Free)
}

// DMGOptions shape a UDIF image.
type DMGOptions struct {
	Parts []DMGPart // nil: one table for the whole disk
	// Methods are used in turn for runs that are not all zeros; a run of
	// DMGBzip2Plain is stored with bzip2 whatever its turn.
	Methods      []uint64
	RunSectors   int64 // sectors to a run (default 64)
	ResourceFork bool  // block tables in a resource fork, not a property list
	BadCRC       int   // 1 + the table whose CRC-32 is spoiled
}

// DMG builds a UDIF image of disk (a whole number of sectors).
func DMG(disk []byte, o DMGOptions) []byte {
	be := binary.BigEndian
	if o.RunSectors == 0 {
		o.RunSectors = 64
	}
	if len(o.Methods) == 0 {
		o.Methods = []uint64{DMGZlib}
	}
	sectors := int64(len(disk) / 512)
	if o.Parts == nil {
		o.Parts = []DMGPart{{Name: "whole disk", First: 0, Count: sectors}}
	}
	var data []byte
	var tables [][]byte
	var crcs []uint32
	turn := 0
	for pi, p := range o.Parts {
		type run struct {
			typ           uint32
			sector, count int64
			off, length   int64
		}
		var runs []run
		h := crc32.NewIEEE()
		for s := int64(0); s < p.Count; s += o.RunSectors {
			n := min(o.RunSectors, p.Count-s)
			chunk := disk[(p.First+s)*512 : (p.First+s+n)*512]
			if bytes.Count(chunk, []byte{0}) == len(chunk) {
				t := uint32(DMGZero)
				if p.Free {
					t = DMGFree
				} else {
					h.Write(chunk)
				}
				runs = append(runs, run{typ: t, sector: s, count: n, off: int64(len(data))})
				continue
			}
			h.Write(chunk)
			m := o.Methods[turn%len(o.Methods)]
			turn++
			if bytes.Equal(chunk, DMGBzip2Plain) {
				m = DMGBzip2
			}
			z := dmgCompress(m, chunk)
			runs = append(runs, run{typ: uint32(m), sector: s, count: n, off: int64(len(data)), length: int64(len(z))})
			data = append(data, z...)
		}
		sum := h.Sum32()
		if o.BadCRC == pi+1 {
			sum ^= 1
		}
		crcs = append(crcs, sum)
		t := make([]byte, 204)
		copy(t, "mish")
		be.PutUint32(t[4:], 1)
		be.PutUint64(t[8:], uint64(p.First))
		be.PutUint64(t[16:], uint64(p.Count))
		be.PutUint32(t[32:], 2056)
		be.PutUint32(t[36:], uint32(pi))
		be.PutUint32(t[64:], 2)
		be.PutUint32(t[68:], 32)
		be.PutUint32(t[72:], sum)
		be.PutUint32(t[200:], uint32(len(runs)+2))
		entry := func(typ uint32, sector, count, off, length int64) {
			e := make([]byte, 40)
			be.PutUint32(e, typ)
			be.PutUint64(e[8:], uint64(sector))
			be.PutUint64(e[16:], uint64(count))
			be.PutUint64(e[24:], uint64(off))
			be.PutUint64(e[32:], uint64(length))
			t = append(t, e...)
		}
		entry(0x7ffffffe, 0, 0, 0, 0) // a comment, as hdiutil writes before some runs
		for _, r := range runs {
			entry(r.typ, r.sector, r.count, r.off, r.length)
		}
		entry(0xffffffff, p.Count, 0, 0, 0)
		tables = append(tables, t)
	}
	out := append([]byte(nil), data...)
	k := make([]byte, 512)
	copy(k, "koly")
	be.PutUint32(k[4:], 4)
	be.PutUint32(k[8:], 512)
	be.PutUint32(k[12:], 1)
	be.PutUint64(k[32:], uint64(len(data)))
	if o.ResourceFork {
		rf := dmgResourceFork(tables, o.Parts)
		be.PutUint64(k[40:], uint64(len(out)))
		be.PutUint64(k[48:], uint64(len(rf)))
		out = append(out, rf...)
	} else {
		x := dmgPlist(tables, o.Parts)
		be.PutUint64(k[216:], uint64(len(out)))
		be.PutUint64(k[224:], uint64(len(x)))
		out = append(out, x...)
	}
	mh := crc32.NewIEEE()
	for _, c := range crcs {
		mh.Write(be.AppendUint32(nil, c))
	}
	be.PutUint32(k[352:], 2)
	be.PutUint32(k[356:], 32)
	be.PutUint32(k[360:], mh.Sum32())
	be.PutUint32(k[488:], 1)
	be.PutUint64(k[492:], uint64(sectors))
	return append(out, k...)
}

func dmgCompress(m uint64, b []byte) []byte {
	var w bytes.Buffer
	switch m {
	case DMGRaw:
		return append([]byte(nil), b...)
	case DMGZlib:
		z := zlib.NewWriter(&w)
		z.Write(b)
		z.Close()
	case DMGADC:
		return ADC(b)
	case DMGLZFSE:
		return LZFSEStream(b)
	case DMGLZMA:
		z, _ := lzma.NewWriter(&w)
		z.Write(b)
		z.Close()
	case DMGXz:
		z, _ := xz.NewWriter(&w)
		z.Write(b)
		z.Close()
	case DMGBzip2:
		if !bytes.Equal(b, DMGBzip2Plain) {
			panic("only DMGBzip2Plain can be stored with bzip2")
		}
		return append([]byte(nil), DMGBzip2Data...)
	default:
		panic(fmt.Sprintf("method %x", m))
	}
	return w.Bytes()
}

func dmgPlist(tables [][]byte, parts []DMGPart) []byte {
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>resource-fork</key>\n\t<dict>\n\t\t<key>blkx</key>\n\t\t<array>\n")
	for i, t := range tables {
		name := fmt.Sprintf("%s : %d", parts[i].Name, i)
		fmt.Fprintf(&b, "\t\t\t<dict>\n\t\t\t\t<key>Attributes</key>\n\t\t\t\t<string>0x0050</string>\n\t\t\t\t<key>CFName</key>\n\t\t\t\t<string>%s</string>\n\t\t\t\t<key>Data</key>\n\t\t\t\t<data>\n", name)
		enc := base64.StdEncoding.EncodeToString(t)
		for len(enc) > 0 {
			n := min(len(enc), 52)
			fmt.Fprintf(&b, "\t\t\t\t%s\n", enc[:n])
			enc = enc[n:]
		}
		fmt.Fprintf(&b, "\t\t\t\t</data>\n\t\t\t\t<key>ID</key>\n\t\t\t\t<string>%d</string>\n\t\t\t\t<key>Name</key>\n\t\t\t\t<string>%s</string>\n\t\t\t</dict>\n", i-1, name)
	}
	b.WriteString("\t\t</array>\n\t</dict>\n</dict>\n</plist>\n")
	return []byte(b.String())
}

// dmgResourceFork lays the tables out as "blkx" resources of a classic
// resource fork, as images made before Mac OS X 10.2 keep them.
func dmgResourceFork(tables [][]byte, parts []DMGPart) []byte {
	be := binary.BigEndian
	var data, names []byte
	var refs []byte
	for i, t := range tables {
		ref := make([]byte, 12)
		be.PutUint16(ref, uint16(i))
		be.PutUint16(ref[2:], uint16(len(names)))
		be.PutUint32(ref[4:], uint32(len(data))) // attributes 0, then the offset
		refs = append(refs, ref...)
		data = be.AppendUint32(data, uint32(len(t)))
		data = append(data, t...)
		names = append(names, byte(len(parts[i].Name)))
		names = append(names, parts[i].Name...)
	}
	// The map: 16 bytes copying the header, 4 + 2 + 2, the two list offsets,
	// then the type list (one type) and the references, then the names.
	typeList := 28
	tl := make([]byte, 2+8)
	be.PutUint16(tl, 0) // one type
	copy(tl[2:], "blkx")
	be.PutUint16(tl[6:], uint16(len(tables)-1))
	be.PutUint16(tl[8:], uint16(len(tl)))
	m := make([]byte, 28)
	be.PutUint16(m[24:], uint16(typeList))
	be.PutUint16(m[26:], uint16(typeList+len(tl)+len(refs)))
	m = append(append(append(m, tl...), refs...), names...)
	h := make([]byte, 256)
	be.PutUint32(h, 256)
	be.PutUint32(h[4:], uint32(256+len(data)))
	be.PutUint32(h[8:], uint32(len(data)))
	be.PutUint32(h[12:], uint32(len(m)))
	copy(m, h[:16])
	return append(append(h, data...), m...)
}

// ADC compresses data as Apple Data Compression, greedily, using literal
// runs and both forms of match.
func ADC(src []byte) []byte {
	var out []byte
	lit := 0
	flush := func(i int) {
		for lit < i {
			n := min(i-lit, 128)
			out = append(out, 0x80|byte(n-1))
			out = append(out, src[lit:lit+n]...)
			lit += n
		}
	}
	for i := 0; i < len(src); {
		bestD, bestN := 0, 0
		for d := 1; d <= min(i, 65536); d++ {
			if src[i-d] != src[i] {
				continue
			}
			n := 0
			for i+n < len(src) && n < 67 && src[i+n] == src[i+n-d] {
				n++
			}
			if n > bestN {
				bestD, bestN = d, n
			}
			if d > 1100 && bestN >= 4 || bestN == 67 {
				break
			}
		}
		switch {
		case bestN >= 3 && bestN <= 18 && bestD <= 1024:
			flush(i)
			out = append(out, byte(bestN-3)<<2|byte((bestD-1)>>8), byte(bestD-1))
		case bestN >= 4:
			flush(i)
			out = append(out, 0x40|byte(bestN-4), byte((bestD-1)>>8), byte(bestD-1))
		default:
			i++
			continue
		}
		i += bestN
		lit = i
	}
	flush(len(src))
	return out
}

// SparseImage builds a sparse disk image of disk with bands of the given
// sectors: bands that are all zeros are left out, and the rest are stored
// last first, so the table is needed to read them.
func SparseImage(disk []byte, bandSectors int) []byte {
	be := binary.BigEndian
	band := bandSectors * 512
	h := make([]byte, 4096)
	copy(h, "sprs")
	be.PutUint32(h[4:], 3)
	be.PutUint32(h[8:], uint32(bandSectors))
	be.PutUint32(h[12:], 1)
	be.PutUint32(h[16:], uint32(len(disk)/512))
	be.PutUint32(h[32:], uint32(len(disk)/512))
	var bands []byte
	slot := 0
	for b := (len(disk)+band-1)/band - 1; b >= 0; b-- {
		chunk := disk[b*band : min(len(disk), (b+1)*band)]
		if bytes.Count(chunk, []byte{0}) == len(chunk) {
			continue
		}
		be.PutUint32(h[64+4*slot:], uint32(b+1))
		slot++
		c := make([]byte, band)
		copy(c, chunk)
		bands = append(bands, c...)
	}
	return append(h, bands...)
}

// SparseBundle returns the files of a sparse bundle holding disk, by their
// paths in the bundle's folder, as hdiutil writes them: Info.plist and its
// copy Info.bckup, an empty token, and a band file for each band that is
// not all zeros, the last cut short where its disk ends.
func SparseBundle(disk []byte, bandSize int) map[string][]byte {
	info := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>band-size</key>
	<integer>` + fmt.Sprint(bandSize) + `</integer>
	<key>bundle-backingstore-version</key>
	<integer>1</integer>
	<key>diskimage-bundle-type</key>
	<string>com.apple.diskimage.sparsebundle</string>
	<key>size</key>
	<integer>` + fmt.Sprint(len(disk)) + `</integer>
</dict>
</plist>
`)
	out := map[string][]byte{"Info.plist": info, "Info.bckup": info, "token": {}}
	for i := 0; i*bandSize < len(disk); i++ {
		band := disk[i*bandSize : min(len(disk), (i+1)*bandSize)]
		if bytes.Count(band, []byte{0}) == len(band) {
			continue
		}
		out[fmt.Sprintf("bands/%x", i)] = band
	}
	return out
}
