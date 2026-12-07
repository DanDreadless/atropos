// Package plisttest writes binary property lists for tests, as
// CoreFoundation lays them out (no object is shared, so every value is its
// own object).
package plisttest

import (
	"encoding/binary"
	"math"
	"time"
	"unicode/utf16"
)

// Values are built from these.
type (
	Dict struct {
		Keys []string
		Vals []any
	}
	UID   uint64
	Date  time.Time
	Array []any
)

// D builds a dictionary from key, value pairs.
func D(kv ...any) Dict {
	var d Dict
	for i := 0; i+1 < len(kv); i += 2 {
		d.Keys = append(d.Keys, kv[i].(string))
		d.Vals = append(d.Vals, kv[i+1])
	}
	return d
}

// Binary encodes v: Dict, Array, string, int, int64, float64, bool, Date,
// []byte, UID or nil.
func Binary(v any) []byte {
	w := &writer{}
	top := w.add(v)
	body := append([]byte("bplist00"), w.data...)
	var offs []int
	for _, o := range w.offs {
		offs = append(offs, o+8)
	}
	table := len(body)
	for _, o := range offs {
		body = binary.BigEndian.AppendUint32(body, uint32(o))
	}
	t := make([]byte, 32)
	t[6], t[7] = 4, 4
	binary.BigEndian.PutUint64(t[8:], uint64(len(offs)))
	binary.BigEndian.PutUint64(t[16:], uint64(top))
	binary.BigEndian.PutUint64(t[24:], uint64(table))
	return append(body, t...)
}

type writer struct {
	data []byte
	offs []int
	refs [][]int // per object, the objects it refers to, patched in later
}

func (w *writer) head(kind byte, n int) {
	if n < 15 {
		w.data = append(w.data, kind<<4|byte(n))
		return
	}
	w.data = append(w.data, kind<<4|0x0f, 0x12)
	w.data = binary.BigEndian.AppendUint32(w.data, uint32(n))
}

// add writes v and its members, and returns v's object number. A
// collection's references are written after its members are numbered.
func (w *writer) add(v any) int {
	switch x := v.(type) {
	case Dict:
		var kids []int
		for _, k := range x.Keys {
			kids = append(kids, w.add(k))
		}
		for _, c := range x.Vals {
			kids = append(kids, w.add(c))
		}
		return w.collection(0xD, len(x.Keys), kids)
	case Array:
		var kids []int
		for _, c := range x {
			kids = append(kids, w.add(c))
		}
		return w.collection(0xA, len(x), kids)
	}
	i := len(w.offs)
	w.offs = append(w.offs, len(w.data))
	switch x := v.(type) {
	case nil:
		w.data = append(w.data, 0x00)
	case bool:
		w.data = append(w.data, map[bool]byte{false: 0x08, true: 0x09}[x])
	case int:
		w.data = append(w.data, 0x13)
		w.data = binary.BigEndian.AppendUint64(w.data, uint64(x))
	case int64:
		w.data = append(w.data, 0x13)
		w.data = binary.BigEndian.AppendUint64(w.data, uint64(x))
	case float64:
		w.data = append(w.data, 0x23)
		w.data = binary.BigEndian.AppendUint64(w.data, math.Float64bits(x))
	case Date:
		t := time.Time(x)
		secs := float64(t.Unix()-978307200) + float64(t.Nanosecond())/1e9
		w.data = append(w.data, 0x33)
		w.data = binary.BigEndian.AppendUint64(w.data, math.Float64bits(secs))
	case []byte:
		w.head(0x4, len(x))
		w.data = append(w.data, x...)
	case UID:
		w.data = append(w.data, 0x83)
		w.data = binary.BigEndian.AppendUint32(w.data, uint32(x))
	case string:
		ascii := true
		for _, c := range x {
			if c > 0x7f {
				ascii = false
			}
		}
		if ascii {
			w.head(0x5, len(x))
			w.data = append(w.data, x...)
		} else {
			u := utf16.Encode([]rune(x))
			w.head(0x6, len(u))
			for _, c := range u {
				w.data = binary.BigEndian.AppendUint16(w.data, c)
			}
		}
	default:
		panic("plisttest: cannot write this value")
	}
	return i
}

func (w *writer) collection(kind byte, n int, kids []int) int {
	i := len(w.offs)
	w.offs = append(w.offs, len(w.data))
	w.head(kind, n)
	for _, k := range kids {
		w.data = binary.BigEndian.AppendUint32(w.data, uint32(k))
	}
	return i
}

// Raw returns a binary list made of objects given as bytes, with the
// top object top: for building damaged and hostile lists by hand. refSize
// is the size of references inside the objects.
func Raw(objects [][]byte, top int, refSize int) []byte {
	body := []byte("bplist00")
	var offs []int
	for _, o := range objects {
		offs = append(offs, len(body))
		body = append(body, o...)
	}
	table := len(body)
	for _, o := range offs {
		body = binary.BigEndian.AppendUint32(body, uint32(o))
	}
	t := make([]byte, 32)
	t[6], t[7] = 4, byte(refSize)
	binary.BigEndian.PutUint64(t[8:], uint64(len(offs)))
	binary.BigEndian.PutUint64(t[16:], uint64(top))
	binary.BigEndian.PutUint64(t[24:], uint64(table))
	return append(body, t...)
}

// BookmarkItem is one item of bookmark data: its type and bytes, or for an
// array the indexes of the items it holds.
type BookmarkItem struct {
	Type  uint32
	Bytes []byte
	Array []int
}

// Bookmark lays out bookmark data as CFURL writes it: a 48-byte header,
// the items, then one table of contents giving each key the item at the
// same index in keys (a key of 0 is left out of the table).
func Bookmark(items []BookmarkItem, keys []uint32) []byte {
	const hdr = 48
	body := make([]byte, 4) // the first table's offset, filled in below
	offs := make([]uint32, len(items))
	for i, it := range items {
		offs[i] = uint32(len(body))
		d := it.Bytes
		if it.Array != nil {
			d = nil
			for _, j := range it.Array {
				d = binary.LittleEndian.AppendUint32(d, uint32(j)) // fixed below
			}
		}
		body = binary.LittleEndian.AppendUint32(body, uint32(len(d)))
		body = binary.LittleEndian.AppendUint32(body, it.Type)
		body = append(body, d...)
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
	}
	for i, it := range items {
		for k, j := range it.Array {
			binary.LittleEndian.PutUint32(body[offs[i]+8+uint32(4*k):], offs[j])
		}
	}
	toc := uint32(len(body))
	binary.LittleEndian.PutUint32(body, toc)
	var entries []byte
	n := 0
	for i, k := range keys {
		if k == 0 {
			continue
		}
		entries = binary.LittleEndian.AppendUint32(entries, k)
		entries = binary.LittleEndian.AppendUint32(entries, offs[i])
		entries = binary.LittleEndian.AppendUint32(entries, 0)
		n++
	}
	body = binary.LittleEndian.AppendUint32(body, uint32(12+len(entries)))
	body = binary.LittleEndian.AppendUint32(body, 0xFFFFFFFE)
	body = binary.LittleEndian.AppendUint32(body, 1)
	body = binary.LittleEndian.AppendUint32(body, 0)
	body = binary.LittleEndian.AppendUint32(body, uint32(n))
	body = append(body, entries...)
	h := make([]byte, hdr)
	copy(h, "book")
	binary.LittleEndian.PutUint32(h[4:], uint32(hdr+len(body)))
	binary.LittleEndian.PutUint32(h[8:], 0x10040000)
	binary.LittleEndian.PutUint32(h[12:], hdr)
	return append(h, body...)
}

// BookmarkString is a string item.
func BookmarkString(s string) BookmarkItem { return BookmarkItem{Type: 0x0101, Bytes: []byte(s)} }

func bookmarkDate(secs float64) BookmarkItem {
	return BookmarkItem{Type: 0x0400, Bytes: binary.BigEndian.AppendUint64(nil, math.Float64bits(secs))}
}

func bookmarkInt(n int64) BookmarkItem {
	return BookmarkItem{Type: 0x0304, Bytes: binary.LittleEndian.AppendUint64(nil, uint64(n))}
}

// SampleBookmark is a bookmark to /Users/dan/Downloads/tool.zip on
// "Macintosh HD", made by dan (uid 501).
func SampleBookmark() []byte {
	return Bookmark([]BookmarkItem{
		BookmarkString("Users"), BookmarkString("dan"), BookmarkString("Downloads"), BookmarkString("tool.zip"),
		{Type: 0x0601, Array: []int{0, 1, 2, 3}},
		bookmarkInt(12884923172), bookmarkInt(42), {Type: 0x0601, Array: []int{5, 6}},
		bookmarkDate(705049689.123456), BookmarkString("Macintosh HD"), BookmarkString("0A81F3B1-51D9-3335-B3E3-169C3640360D"), bookmarkDate(599558400),
		BookmarkString("dan"), {Type: 0x0303, Bytes: binary.LittleEndian.AppendUint32(nil, 501)}, {Type: 0x0501}, BookmarkString("/"),
	}, []uint32{0, 0, 0, 0, 0x1004, 0, 0, 0x1005, 0x1040, 0x2010, 0x2011, 0x2013, 0xC011, 0xC012, 0x2030, 0x2002})
}
