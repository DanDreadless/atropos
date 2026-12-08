package parsers

import (
	"encoding/binary"
	"unicode/utf16"
)

// A small directory keeps its whole index in the $INDEX_ROOT attribute,
// inside its own file record. When a name is removed the attribute shrinks
// and the attributes after it move up, so the bytes the removed entries took
// are left in the unused end of the file record, past what it now uses, and
// any space the index has allocated beyond what it uses is left in the
// attribute. Both are read here, from the record as it is stored.

// indexRootEntries reads a directory's file record: the live entries of its
// $INDEX_ROOT, and the entries of this directory left in unused space. The
// record's own former $FILE_NAME attributes, also found in that space, name
// the directory itself, not a file in it, and are not returned.
func indexRootEntries(record []byte, id uint64, base int64) (live, slack []indexEntry, ok bool) {
	le := binary.LittleEndian
	if len(record) < 0x38 || string(record[:4]) != "FILE" {
		return nil, nil, false
	}
	rec := append([]byte(nil), record...)
	if !applyFixups(rec) {
		return nil, nil, false
	}
	used, alloc := int(le.Uint32(rec[0x18:])), int(le.Uint32(rec[0x1C:]))
	if alloc > len(rec) {
		alloc = len(rec)
	}
	if used < 0x38 || used > alloc {
		return nil, nil, false
	}
	for p := int(le.Uint16(rec[0x14:])); p+0x18 <= used; {
		typ, alen := le.Uint32(rec[p:]), int(le.Uint32(rec[p+4:]))
		if typ == 0xFFFFFFFF || alen < 0x18 || p+alen > used {
			break
		}
		if typ == 0x90 && rec[p+8] == 0 && attrName(rec[p:p+alen]) == "$I30" {
			clen, coff := int(le.Uint32(rec[p+0x10:])), int(le.Uint16(rec[p+0x14:]))
			if coff+clen > alen || clen < 0x20 {
				break
			}
			c := rec[p+coff : p+coff+clen]
			node := 0x10
			first := node + int(le.Uint32(c[node:]))
			end := node + int(le.Uint32(c[node+4:]))
			allocEnd := node + int(le.Uint32(c[node+8:]))
			if first < 0x20 || end < first || end > len(c) {
				break
			}
			for pos := first; pos+0x10 <= end; {
				length := int(le.Uint16(c[pos+8:]))
				if le.Uint16(c[pos+12:])&2 != 0 || length < 0x10 {
					break
				}
				if e, n, good := parseIndexEntry(c[pos:end], false); good {
					e.offset = base + int64(p+coff+pos)
					live = append(live, e)
					pos += n
					continue
				}
				pos += length
			}
			if allocEnd > end && allocEnd <= len(c) {
				slack = append(slack, carveIndexEntries(c[:allocEnd], (end+7)&^7, base+int64(p+coff))...)
			}
		}
		p += alen
	}
	for _, e := range carveIndexEntries(rec[:alloc], (used+7)&^7, base) {
		if e.parentEntry == id {
			slack = append(slack, e)
		}
	}
	return live, slack, true
}

// attrName is an attribute's name, from its header.
func attrName(a []byte) string {
	n, off := int(a[9]), int(binary.LittleEndian.Uint16(a[0x0A:]))
	if n == 0 || off+2*n > len(a) {
		return ""
	}
	u := make([]uint16, n)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(a[off+2*i:])
	}
	return string(utf16.Decode(u))
}
