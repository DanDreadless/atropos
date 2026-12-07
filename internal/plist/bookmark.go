package plist

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"
)

// Apple's bookmark data ("book"), which CFURL writes to remember a file
// (CFURLCreateBookmarkData): Safari's download records, the shared file
// lists (.sfl2, .sfl3), Background Task Management, Finder and many
// preferences keep one where older releases kept an alias. The layout is
// the one mac_alias (Alastair Houghton) and others publish: a header
// ("book", total size, a version, header size), then at the header's end
// the offset of the first table of contents, relative to the header's end
// like every other offset. A table of contents is its size, 0xFFFFFFFE, its
// id, the next table's offset and a count, then entries of key, item offset
// and four reserved bytes. An item is its length, its type (the high three
// bytes the kind, the low one the sub-kind) and its bytes. Everything is
// little-endian except dates: big-endian doubles of Mac absolute time.

// Bookmark is what a bookmark says about the file it points to.
type Bookmark struct {
	Path          string   // "/" and the path components (kBookmarkPath, 0x1004)
	Components    []string //
	IDs           []int64  // the inode (CNID) of each component (0x1005)
	TargetCreated *Value   // the target's creation date when the bookmark was made (0x1040), a Date
	VolumePath    string   // 0x2002
	VolumeURL     string   // 0x2005
	VolumeName    string   // 0x2010
	VolumeUUID    string   // 0x2011
	VolumeSize    int64    // 0x2012
	VolumeCreated *Value   // 0x2013, a Date
	VolumeIsRoot  bool     // 0x2030
	HasRoot       bool
	UserName      string // the user who made it (0xC011)
	UID           int64  // 0xC012
	HasUID        bool
	DisplayName   string // 0xF017
	FileName      string // 0x1020
	Problems      []string
}

// IsBookmark says whether b starts as bookmark data: the magic, a total
// size equal to its length and a header that fits.
func IsBookmark(b []byte) bool {
	if len(b) < 20 || string(b[:4]) != "book" {
		return false
	}
	size := binary.LittleEndian.Uint32(b[4:])
	hdr := binary.LittleEndian.Uint32(b[12:])
	return int64(size) == int64(len(b)) && hdr >= 16 && int64(hdr)+4 <= int64(size)
}

const (
	bmMaxDepth = 8
	bmMaxItems = 10000
	bmMaxTOCs  = 64
)

var errBookmark = errors.New("not bookmark data")

type bmReader struct {
	b     []byte
	hdr   int
	items int
}

// item decodes the item at off (relative to the header's end) as a Value:
// strings, data, numbers, dates, booleans, UUIDs, URLs, arrays and
// dictionaries; anything else is data.
func (r *bmReader) item(off uint32, depth int) (*Value, error) {
	r.items++
	if r.items > bmMaxItems {
		return nil, fmt.Errorf("more than %d items", bmMaxItems)
	}
	if depth > bmMaxDepth {
		return nil, fmt.Errorf("items nested more than %d deep", bmMaxDepth)
	}
	p := int64(r.hdr) + int64(off)
	if p+8 > int64(len(r.b)) {
		return nil, fmt.Errorf("item offset %d is past the end", off)
	}
	length := int64(binary.LittleEndian.Uint32(r.b[p:]))
	typ := binary.LittleEndian.Uint32(r.b[p+4:])
	if p+8+length > int64(len(r.b)) {
		return nil, fmt.Errorf("item at %d runs past the end", off)
	}
	d := r.b[p+8 : p+8+length]
	ref := fmt.Sprintf("bookmark item at offset %d", off)
	sub := typ & 0xFF
	switch typ &^ 0xFF {
	case 0x0100:
		s := string(d)
		if !utf8.ValidString(s) {
			s = strings.ToValidUTF8(s, "�")
		}
		return &Value{Kind: String, Str: s, Ref: ref}, nil
	case 0x0300:
		switch {
		case sub == 1 && len(d) >= 1:
			return &Value{Kind: Int, Int: int64(int8(d[0])), Ref: ref}, nil
		case sub == 2 && len(d) >= 2:
			return &Value{Kind: Int, Int: int64(int16(binary.LittleEndian.Uint16(d))), Ref: ref}, nil
		case sub == 3 && len(d) >= 4:
			return &Value{Kind: Int, Int: int64(int32(binary.LittleEndian.Uint32(d))), Ref: ref}, nil
		case sub == 4 && len(d) >= 8:
			return &Value{Kind: Int, Int: int64(binary.LittleEndian.Uint64(d)), Ref: ref}, nil
		case sub == 5 && len(d) >= 4:
			return &Value{Kind: Real, Real: float64(math.Float32frombits(binary.LittleEndian.Uint32(d))), Ref: ref}, nil
		case sub == 6 && len(d) >= 8:
			return &Value{Kind: Real, Real: math.Float64frombits(binary.LittleEndian.Uint64(d)), Ref: ref}, nil
		}
	case 0x0400:
		if len(d) >= 8 {
			secs := math.Float64frombits(binary.BigEndian.Uint64(d))
			v := &Value{Kind: Date, Secs: secs, Ref: ref}
			if t, ok := MacTime(secs); ok {
				v.Time = t
			} else {
				v.Time = time.Time{}
			}
			return v, nil
		}
	case 0x0500:
		return &Value{Kind: Bool, Bool: sub == 1, Ref: ref}, nil
	case 0x0800:
		if len(d) == 16 {
			return &Value{Kind: String, Str: fmt.Sprintf("%X-%X-%X-%X-%X", d[0:4], d[4:6], d[6:8], d[8:10], d[10:16]), Ref: ref}, nil
		}
	case 0x0900:
		if sub == 2 && len(d) >= 8 {
			base, err := r.item(binary.LittleEndian.Uint32(d), depth+1)
			if err != nil {
				return nil, err
			}
			rel, err := r.item(binary.LittleEndian.Uint32(d[4:]), depth+1)
			if err != nil {
				return nil, err
			}
			return &Value{Kind: String, Str: base.Text() + rel.Text(), Ref: ref}, nil
		}
		return &Value{Kind: String, Str: strings.ToValidUTF8(string(d), "�"), Ref: ref}, nil
	case 0x0600:
		v := &Value{Kind: Array, Ref: ref}
		for i := 0; i+4 <= len(d); i += 4 {
			c, err := r.item(binary.LittleEndian.Uint32(d[i:]), depth+1)
			if err != nil {
				return nil, err
			}
			v.Items = append(v.Items, c)
		}
		return v, nil
	case 0x0700:
		v := &Value{Kind: Dict, Ref: ref}
		for i := 0; i+8 <= len(d); i += 8 {
			k, err := r.item(binary.LittleEndian.Uint32(d[i:]), depth+1)
			if err != nil {
				return nil, err
			}
			c, err := r.item(binary.LittleEndian.Uint32(d[i+4:]), depth+1)
			if err != nil {
				return nil, err
			}
			v.Keys = append(v.Keys, k.Text())
			v.Vals = append(v.Vals, c)
		}
		return v, nil
	case 0x0A00:
		return &Value{Kind: Null, Ref: ref}, nil
	}
	return &Value{Kind: Data, Data: d, Ref: ref}, nil
}

// ParseBookmark reads bookmark data. The fields of every table of contents
// are read, the first table holding a key giving its value. A damaged item
// is listed in Problems and the rest are read.
func ParseBookmark(b []byte) (*Bookmark, error) {
	if !IsBookmark(b) {
		return nil, errBookmark
	}
	r := &bmReader{b: b, hdr: int(binary.LittleEndian.Uint32(b[12:]))}
	bm := &Bookmark{}
	toc := binary.LittleEndian.Uint32(b[r.hdr:])
	got := map[uint32]*Value{}
	seen := map[uint32]bool{}
	for n := 0; toc != 0 && n < bmMaxTOCs; n++ {
		if seen[toc] {
			bm.Problems = append(bm.Problems, fmt.Sprintf("table of contents at %d is listed twice", toc))
			break
		}
		seen[toc] = true
		base := int64(r.hdr) + int64(toc)
		if base+20 > int64(len(b)) {
			bm.Problems = append(bm.Problems, fmt.Sprintf("table of contents at %d is past the end", toc))
			break
		}
		if binary.LittleEndian.Uint32(b[base+4:]) != 0xFFFFFFFE {
			bm.Problems = append(bm.Problems, fmt.Sprintf("table of contents at %d has no 0xFFFFFFFE mark", toc))
			break
		}
		next := binary.LittleEndian.Uint32(b[base+12:])
		count := int64(binary.LittleEndian.Uint32(b[base+16:]))
		if base+20+12*count > int64(len(b)) {
			bm.Problems = append(bm.Problems, fmt.Sprintf("table of contents at %d lists more entries than fit", toc))
			break
		}
		for i := int64(0); i < count; i++ {
			e := base + 20 + 12*i
			key := binary.LittleEndian.Uint32(b[e:])
			if key&0x80000000 != 0 {
				continue // a key given as a string item: none of those read here
			}
			if _, ok := got[key]; ok {
				continue
			}
			v, err := r.item(binary.LittleEndian.Uint32(b[e+4:]), 0)
			if err != nil {
				bm.Problems = append(bm.Problems, fmt.Sprintf("key 0x%04X: %v", key, err))
				if r.items > bmMaxItems {
					return bm, nil
				}
				continue
			}
			got[key] = v
		}
		toc = next
	}
	text := func(k uint32) string {
		if v := got[k]; v != nil && (v.Kind == String) {
			return v.Str
		}
		return ""
	}
	if v := got[0x1004]; v != nil && v.Kind == Array {
		for _, c := range v.Items {
			bm.Components = append(bm.Components, c.Text())
		}
		bm.Path = "/" + strings.Join(bm.Components, "/")
	}
	if v := got[0x1005]; v != nil && v.Kind == Array {
		for _, c := range v.Items {
			if c.Kind == Int {
				bm.IDs = append(bm.IDs, c.Int)
			}
		}
	}
	if v := got[0x1040]; v != nil && v.Kind == Date {
		bm.TargetCreated = v
	}
	if v := got[0x2013]; v != nil && v.Kind == Date {
		bm.VolumeCreated = v
	}
	bm.VolumePath, bm.VolumeURL, bm.VolumeName, bm.VolumeUUID = text(0x2002), text(0x2005), text(0x2010), text(0x2011)
	if v := got[0x2012]; v != nil && v.Kind == Int {
		bm.VolumeSize = v.Int
	}
	if v := got[0x2030]; v != nil && v.Kind == Bool {
		bm.VolumeIsRoot, bm.HasRoot = v.Bool, true
	}
	bm.UserName, bm.DisplayName, bm.FileName = text(0xC011), text(0xF017), text(0x1020)
	if v := got[0xC012]; v != nil && v.Kind == Int {
		bm.UID, bm.HasUID = v.Int, true
	}
	return bm, nil
}
