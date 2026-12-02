package artw

import (
	"encoding/binary"
	"fmt"
	"math"
	"time"
	"unicode/utf16"
)

// ESE column types, as the catalog numbers them.
const (
	ESEBoolean    = 1
	ESEByte       = 2 // stored unsigned, though ESE calls it signed
	ESEShort      = 3
	ESELong       = 4
	ESECurrency   = 5
	ESEDouble     = 7
	ESEDateTime   = 8 // an OLE date: days since 30 December 1899, in a double
	ESEBinary     = 9
	ESEText       = 10
	ESELongBinary = 11
	ESELongText   = 12
	ESEULong      = 14
	ESELongLong   = 15
	ESEGUID       = 16
	ESEUShort     = 17
)

// ESEColumn is one column of a table.
type ESEColumn struct {
	Name string
	Type int
}

// ESETable is a table and its rows. A row has one value per column, in
// column order; nil is a null. Values by type: integers for the integer
// types, float64 for doubles, time.Time for DateTime, []byte for binary,
// string for text (written as UTF-16).
type ESETable struct {
	Name    string
	Columns []ESEColumn
	Rows    [][]any
}

const esePage = 4096

func eseFixedSize(t int) int {
	switch t {
	case ESEBoolean, ESEByte:
		return 1
	case ESEShort, ESEUShort:
		return 2
	case ESELong, ESEULong:
		return 4
	case ESECurrency, ESEDouble, ESEDateTime, ESELongLong:
		return 8
	case ESEGUID:
		return 16
	}
	return 0 // variable or tagged
}

func eseTagged(t int) bool { return t == ESELongBinary || t == ESELongText }

type eseCol struct {
	ESEColumn
	id  uint32
	idx int // in the caller's column order
}

// eseLayout gives each column its identifier: fixed columns from 1,
// variable (Text, Binary) from 128 and tagged (Long Text, Long Binary) from
// 256, as ESE does. The result is in identifier order.
func eseLayout(cols []ESEColumn) []eseCol {
	var fixed, variable, tagged []eseCol
	for i, c := range cols {
		switch {
		case eseFixedSize(c.Type) > 0:
			fixed = append(fixed, eseCol{c, uint32(1 + len(fixed)), i})
		case eseTagged(c.Type):
			tagged = append(tagged, eseCol{c, uint32(256 + len(tagged)), i})
		default:
			variable = append(variable, eseCol{c, uint32(128 + len(variable)), i})
		}
	}
	return append(append(fixed, variable...), tagged...)
}

func eseBytes(v any, typ int) []byte {
	le := binary.LittleEndian
	n := eseFixedSize(typ)
	if v == nil {
		return make([]byte, n)
	}
	switch x := v.(type) {
	case []byte:
		return x
	case string:
		var b []byte
		for _, u := range utf16.Encode([]rune(x)) {
			b = le.AppendUint16(b, u)
		}
		return b
	case time.Time:
		days := float64(x.UnixNano())/float64(24*time.Hour) + 25569
		return le.AppendUint64(nil, math.Float64bits(days))
	case float64:
		return le.AppendUint64(nil, math.Float64bits(x))
	case bool:
		if x {
			return []byte{1}
		}
		return []byte{0}
	}
	var u uint64
	switch x := v.(type) {
	case int:
		u = uint64(x)
	case int32:
		u = uint64(x)
	case int64:
		u = uint64(x)
	case uint8:
		u = uint64(x)
	case uint16:
		u = uint64(x)
	case uint32:
		u = uint64(x)
	case uint64:
		u = x
	default:
		panic(fmt.Sprintf("artw: an ESE value of type %T", v))
	}
	b := le.AppendUint64(nil, u)
	return b[:n]
}

// eseRecord is a row as ESE stores it: the data definition header, the
// fixed columns and their null bitmap, the variable columns' end offsets
// and data, then the tagged columns' identifiers and offsets and data.
func eseRecord(cols []eseCol, row []any) []byte {
	le := binary.LittleEndian
	var fixed, varEnds, varData, tags, tagData []byte
	lastFixed, lastVar := 0, 127
	var nulls []bool
	ntagged := 0
	for _, c := range cols {
		if eseTagged(c.Type) && row[c.idx] != nil {
			ntagged++
		}
	}
	for _, c := range cols {
		v := row[c.idx]
		switch {
		case eseFixedSize(c.Type) > 0:
			fixed = append(fixed, eseBytes(v, c.Type)...)
			nulls = append(nulls, v == nil)
			lastFixed = int(c.id)
		case eseTagged(c.Type):
			if v == nil {
				continue
			}
			tags = le.AppendUint16(tags, uint16(c.id))
			tags = le.AppendUint16(tags, uint16(4*ntagged+len(tagData)))
			tagData = append(tagData, eseBytes(v, c.Type)...)
		default:
			lastVar = int(c.id)
			if v == nil {
				varEnds = le.AppendUint16(varEnds, 0x8000|uint16(len(varData)))
				continue
			}
			varData = append(varData, eseBytes(v, c.Type)...)
			varEnds = le.AppendUint16(varEnds, uint16(len(varData)))
		}
	}
	bitmap := make([]byte, (len(nulls)+7)/8)
	for i, n := range nulls {
		if n {
			bitmap[i/8] |= 1 << (i % 8)
		}
	}
	b := []byte{byte(lastFixed), byte(lastVar), 0, 0}
	b = append(b, fixed...)
	b = append(b, bitmap...)
	le.PutUint16(b[2:], uint16(len(b)))
	b = append(b, varEnds...)
	b = append(b, varData...)
	b = append(b, tags...)
	return append(b, tagData...)
}

// eseCatalogColumns are the fixed columns of the catalog (MSysObjects) that
// readers use, and its Name, which holds ASCII rather than UTF-16.
var eseCatalogColumns = []ESEColumn{
	{"ObjidTable", ESELong}, {"Type", ESEShort}, {"Id", ESELong}, {"ColtypOrPgnoFDP", ESELong},
	{"SpaceUsage", ESELong}, {"Flags", ESELong}, {"PagesOrLocale", ESELong}, {"Name", ESEText},
}

// esePages packs records into a chain of leaf pages, each record a node
// with a four-byte key, and returns the pages. first is the chain's first
// page number; objid is the tree's owner.
func esePages(records [][]byte, first, objid uint32) [][]byte {
	le := binary.LittleEndian
	var pages [][]byte
	var cur [][]byte
	used := 0
	flush := func() {
		pages = append(pages, eseLeaf(cur, objid))
		cur, used = nil, 0
	}
	for i, r := range records {
		node := le.AppendUint16(nil, 4)
		node = binary.BigEndian.AppendUint32(node, uint32(i+1))
		node = append(node, r...)
		if len(node)+4 > esePage-40-8 {
			panic("artw: an ESE record larger than a page")
		}
		if used+len(node)+4 > esePage-40-8 {
			flush()
		}
		cur = append(cur, node)
		used += len(node) + 4
	}
	if len(cur) > 0 || len(pages) == 0 {
		flush()
	}
	for i, p := range pages {
		if i == 0 {
			le.PutUint32(p[36:], le.Uint32(p[36:])|1) // root
		} else {
			le.PutUint32(p[16:], first+uint32(i-1))
		}
		if i+1 < len(pages) {
			le.PutUint32(p[20:], first+uint32(i+1))
		}
	}
	return pages
}

// eseLeaf is one leaf page (a small page: a 40-byte header). Tag 0, the
// page's external header, is empty; the nodes follow in tag order.
func eseLeaf(nodes [][]byte, objid uint32) []byte {
	le := binary.LittleEndian
	p := make([]byte, esePage)
	le.PutUint32(p[24:], objid)
	off := 0
	tag := func(i, size, at int) {
		le.PutUint16(p[esePage-4*(i+1):], uint16(size))
		le.PutUint16(p[esePage-4*(i+1)+2:], uint16(at))
	}
	tag(0, 0, 0)
	for i, n := range nodes {
		copy(p[40+off:], n)
		tag(i+1, len(n), off)
		off += len(n)
	}
	ntags := len(nodes) + 1
	le.PutUint16(p[28:], uint16(esePage-40-off-4*ntags))
	le.PutUint16(p[32:], uint16(off))
	le.PutUint16(p[34:], uint16(ntags))
	le.PutUint32(p[36:], 2) // leaf
	return p
}

// ESE writes an Extensible Storage Engine database (format 0x620, revision
// 0x14, 4 KiB pages) holding the tables given, as Windows writes SRUM and
// other databases: a file header and its copy, the catalog's tree at page 4,
// then each table's rows. Each tree is a chain of leaf pages; there are no
// indexes, space trees or long values, so a record must fit in a page.
// Page checksums are not written.
func ESE(tables []ESETable, created time.Time) []byte {
	le := binary.LittleEndian
	type built struct {
		cols    []eseCol
		records [][]byte
		pages   [][]byte
		first   uint32
	}
	bs := make([]built, len(tables))
	for i, t := range tables {
		bs[i].cols = eseLayout(t.Columns)
		for _, r := range t.Rows {
			if len(r) != len(t.Columns) {
				panic(fmt.Sprintf("artw: a row of %d values in table %s of %d columns", len(r), t.Name, len(t.Columns)))
			}
			bs[i].records = append(bs[i].records, eseRecord(bs[i].cols, r))
		}
	}
	catCols := eseLayout(eseCatalogColumns)
	catalog := func() [][]byte {
		var recs [][]byte
		for i, t := range tables {
			objid := uint32(i + 2)
			recs = append(recs, eseRecord(catCols, []any{objid, 1, objid, bs[i].first, 80, 0, 0, []byte(t.Name)}))
			for _, c := range bs[i].cols {
				size := eseFixedSize(c.Type)
				if size == 0 {
					size = 255
					if eseTagged(c.Type) {
						size = 0
					}
				}
				var codepage any = 0
				if c.Type == ESEText || c.Type == ESELongText {
					codepage = 1200
				}
				recs = append(recs, eseRecord(catCols, []any{objid, 2, c.id, c.Type, size, 0, codepage, []byte(c.Name)}))
			}
		}
		return recs
	}
	// The catalog's size does not depend on where the tables lie.
	catPages := len(esePages(catalog(), 4, 1))
	next := uint32(4 + catPages)
	for i := range bs {
		bs[i].first = next
		bs[i].pages = esePages(bs[i].records, next, uint32(i+2))
		next += uint32(len(bs[i].pages))
	}
	cat := esePages(catalog(), 4, 1)

	out := make([]byte, (int(next)+1)*esePage)
	h := out[:esePage]
	le.PutUint32(h[4:], 0x89ABCDEF)
	le.PutUint32(h[8:], 0x620)
	le.PutUint32(h[12:], 0) // a database
	le.PutUint32(h[52:], 3) // shut down cleanly
	sig := h[24:]
	le.PutUint32(sig, uint32(created.Unix()))
	ct := created.UTC()
	copy(sig[4:], []byte{byte(ct.Second()), byte(ct.Minute()), byte(ct.Hour()), byte(ct.Day()), byte(ct.Month()), byte(ct.Year() - 1900)})
	le.PutUint32(h[232:], 0x14)
	le.PutUint32(h[236:], esePage)
	sum := uint32(0x89ABCDEF)
	for i := 4; i < esePage; i += 4 {
		sum ^= le.Uint32(h[i:])
	}
	le.PutUint32(h[0:], sum)
	copy(out[esePage:], h) // the header's copy
	place := func(first uint32, pages [][]byte) {
		for i, p := range pages {
			copy(out[(int(first)+i+1)*esePage:], p)
		}
	}
	place(4, cat)
	for _, b := range bs {
		place(b.first, b.pages)
	}
	return out
}
