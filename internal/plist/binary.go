package plist

import (
	"encoding/binary"
	"fmt"
	"math"
	"unicode/utf16"
)

// The binary form, as CoreFoundation writes it (CFBinaryPList.c): the
// header "bplist00", the objects, a table of their offsets, and a 32-byte
// trailer giving the sizes of offsets and references, the number of
// objects, the top object and where the offset table starts. Each object
// starts with a marker byte: its type in the high four bits, and in the low
// four a size or count (15 meaning the count follows as an integer object).

type binReader struct {
	b        []byte
	offSize  int
	refSize  int
	num      uint64
	table    int
	bud      budget
	problems []string
}

func parseBinary(b []byte) (*Doc, error) {
	if len(b) < 8+1+32 {
		return nil, fmt.Errorf("binary property list of %d bytes is too short to hold an object and its trailer", len(b))
	}
	t := b[len(b)-32:]
	r := &binReader{b: b, offSize: int(t[6]), refSize: int(t[7]), num: binary.BigEndian.Uint64(t[8:])}
	top := binary.BigEndian.Uint64(t[16:])
	table := binary.BigEndian.Uint64(t[24:])
	end := uint64(len(b) - 32)
	switch {
	case r.offSize < 1 || r.offSize > 8 || r.refSize < 1 || r.refSize > 8:
		return nil, fmt.Errorf("trailer gives offsets of %d bytes and references of %d: not a binary property list's", r.offSize, r.refSize)
	case r.num == 0 || r.num > end:
		return nil, fmt.Errorf("trailer gives %d objects in %d bytes", r.num, len(b))
	case top >= r.num:
		return nil, fmt.Errorf("trailer's top object %d is past the %d objects", top, r.num)
	case table < 9 || table > end || (end-table)/uint64(r.offSize) < r.num:
		return nil, fmt.Errorf("trailer's offset table at %d, for %d objects, does not fit the file", table, r.num)
	}
	r.table = int(table)
	onStack := map[uint64]bool{}
	root, err := r.object(top, 0, onStack)
	if err != nil {
		return nil, err
	}
	return &Doc{Root: root, Form: "binary", Problems: r.problems}, nil
}

// uint reads an n-byte big-endian unsigned number at off.
func (r *binReader) uint(off, n int) uint64 {
	var v uint64
	for _, c := range r.b[off : off+n] {
		v = v<<8 | uint64(c)
	}
	return v
}

// bad records a damaged object and stands a null in its place.
func (r *binReader) bad(ref string, format string, args ...any) *Value {
	why := fmt.Sprintf(format, args...)
	r.problems = append(r.problems, ref+": "+why)
	return &Value{Kind: Null, Ref: ref + " (unreadable: " + why + ")"}
}

// object decodes object i. An error is returned only when the whole list
// must be refused (too many values); damage stays local to the object.
func (r *binReader) object(i uint64, depth int, onStack map[uint64]bool) (*Value, error) {
	if err := r.bud.take(); err != nil {
		return nil, err
	}
	ref := fmt.Sprintf("object %d", i)
	if i >= r.num {
		return r.bad(ref, "past the %d objects", r.num), nil
	}
	off64 := r.uint(r.table+int(i)*r.offSize, r.offSize)
	if off64 < 8 || off64 >= uint64(r.table) {
		return r.bad(ref, "its offset %d is outside the objects", off64), nil
	}
	off := int(off64)
	ref = fmt.Sprintf("object %d at offset 0x%x", i, off)
	if depth > MaxDepth {
		return r.bad(ref, "nested more than %d deep", MaxDepth), nil
	}
	limit := r.table // objects end where the offset table starts
	marker := r.b[off]
	hi, lo := marker>>4, int(marker&0x0f)
	// count reads a size or count from the marker, or from the integer
	// object after it, and says where the object's content starts.
	count := func() (n, start int, ok bool) {
		if lo != 0x0f {
			return lo, off + 1, true
		}
		if off+2 > limit || r.b[off+1]>>4 != 0x1 {
			return 0, 0, false
		}
		w := 1 << (r.b[off+1] & 0x0f)
		if w > 8 || off+2+w > limit {
			return 0, 0, false
		}
		v := r.uint(off+2, w)
		if v > uint64(limit) {
			return 0, 0, false
		}
		return int(v), off + 2 + w, true
	}
	switch hi {
	case 0x0:
		switch marker {
		case 0x00:
			return &Value{Kind: Null, Ref: ref}, nil
		case 0x08, 0x09:
			return &Value{Kind: Bool, Bool: marker == 0x09, Ref: ref}, nil
		}
		return r.bad(ref, "marker 0x%02x is not a known value", marker), nil
	case 0x1:
		w := 1 << lo
		if w > 16 || off+1+w > limit {
			return r.bad(ref, "an integer of %d bytes does not fit", w), nil
		}
		v := &Value{Kind: Int, Ref: ref}
		switch w {
		case 1, 2, 4:
			v.Int = int64(r.uint(off+1, w)) // unsigned in these sizes
		case 8:
			v.Int = int64(r.uint(off+1, 8))
		case 16:
			v.Int, v.Big = int64(r.uint(off+9, 8)), true
		}
		return v, nil
	case 0x2:
		w := 1 << lo
		if (w != 4 && w != 8) || off+1+w > limit {
			return r.bad(ref, "a real of %d bytes", w), nil
		}
		if w == 4 {
			return &Value{Kind: Real, Real: float64(math.Float32frombits(uint32(r.uint(off+1, 4)))), Ref: ref}, nil
		}
		return &Value{Kind: Real, Real: math.Float64frombits(r.uint(off+1, 8)), Ref: ref}, nil
	case 0x3:
		if marker != 0x33 || off+9 > limit {
			return r.bad(ref, "a date must be marker 0x33 and 8 bytes"), nil
		}
		secs := math.Float64frombits(r.uint(off+1, 8))
		t, _ := MacTime(secs)
		return &Value{Kind: Date, Secs: secs, Time: t, Ref: ref}, nil
	case 0x4, 0x5, 0x6:
		n, start, ok := count()
		width := 1
		if hi == 0x6 {
			width = 2
		}
		if !ok || n > (limit-start)/width {
			return r.bad(ref, "its length runs past the objects"), nil
		}
		raw := r.b[start : start+n*width]
		switch hi {
		case 0x4:
			return &Value{Kind: Data, Data: raw, Ref: ref}, nil
		case 0x5:
			// ASCII by definition; Latin-1 is how CoreFoundation reads a
			// stray high byte.
			rs := make([]rune, len(raw))
			for k, c := range raw {
				rs[k] = rune(c)
			}
			return &Value{Kind: String, Str: string(rs), Ref: ref}, nil
		}
		u := make([]uint16, n)
		for k := range u {
			u[k] = binary.BigEndian.Uint16(raw[2*k:])
		}
		return &Value{Kind: String, Str: string(utf16.Decode(u)), Ref: ref}, nil
	case 0x8:
		w := lo + 1
		if w > 8 || off+1+w > limit {
			return r.bad(ref, "a UID of %d bytes", w), nil
		}
		return &Value{Kind: UID, UID: r.uint(off+1, w), Ref: ref}, nil
	case 0xA, 0xB, 0xC, 0xD:
		n, start, ok := count()
		refs := n
		if hi == 0xD {
			refs = 2 * n
		}
		if !ok || refs > (limit-start)/r.refSize {
			return r.bad(ref, "its %d references run past the objects", refs), nil
		}
		if onStack[i] {
			return r.bad(ref, "it contains itself"), nil
		}
		onStack[i] = true
		defer delete(onStack, i)
		child := func(k int) (*Value, error) {
			return r.object(r.uint(start+k*r.refSize, r.refSize), depth+1, onStack)
		}
		if hi != 0xD {
			kind := Array
			if hi != 0xA {
				kind = Set
			}
			v := &Value{Kind: kind, Ref: ref, Items: make([]*Value, 0, n)}
			for k := 0; k < n; k++ {
				c, err := child(k)
				if err != nil {
					return nil, err
				}
				v.Items = append(v.Items, c)
			}
			return v, nil
		}
		v := &Value{Kind: Dict, Ref: ref, Keys: make([]string, 0, n), Vals: make([]*Value, 0, n)}
		for k := 0; k < n; k++ {
			kv, err := child(k)
			if err != nil {
				return nil, err
			}
			val, err := child(n + k)
			if err != nil {
				return nil, err
			}
			key := kv.Str
			if kv.Kind != String {
				// Keys are strings; anything else is named by what it is.
				key = fmt.Sprintf("(%s key, %s)", kv.Kind, kv.Ref)
			}
			v.Keys = append(v.Keys, key)
			v.Vals = append(v.Vals, val)
		}
		return v, nil
	}
	return r.bad(ref, "marker 0x%02x is not a known type", marker), nil
}
