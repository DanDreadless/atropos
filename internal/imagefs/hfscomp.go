package imagefs

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// HFS+ compression (decmpfs, Mac OS X 10.6 on): a file flagged
// UF_COMPRESSED has an empty data fork and a com.apple.decmpfs attribute:
// "fpmc", a method, the size uncompressed, and for small files the data
// itself; larger ones keep it in the resource fork as 64 KiB blocks. Read
// here: zlib (methods 3 and 4), LZVN (7 and 8, macOS 10.9 on), LZFSE (11
// and 12, 10.11 on) and data stored as it is (1, 9 and 10). LZBITMAP (13,
// 14) is named and not decompressed.

const (
	hfsMaxDecompressed = 512 << 20
	hfsCompBlock       = 64 << 10
)

type decmpfs struct {
	method uint32
	size   int64
	inline []byte
}

func (f *hfsFS) decmpfsHeader(r hfsRec) (decmpfs, bool) {
	xs, _ := f.xattrs(r)
	return decmpfsFrom(xs)
}

// decmpfsFrom reads the compression header among a file's attributes.
func decmpfsFrom(xs []ExtXattr) (decmpfs, bool) {
	for _, x := range xs {
		if x.Name != "com.apple.decmpfs" {
			continue
		}
		v := x.Value
		if len(v) < 16 || string(v[:4]) != "fpmc" {
			return decmpfs{}, false
		}
		le := binary.LittleEndian
		size := le.Uint64(v[8:])
		if size > 1<<62 {
			return decmpfs{}, false
		}
		return decmpfs{method: le.Uint32(v[4:]), size: int64(size), inline: v[16:]}, true
	}
	return decmpfs{}, false
}

func decmpfsMethod(m uint32) string {
	switch m {
	case 1, 9:
		return "stored"
	case 3, 4:
		return "zlib"
	case 7, 8:
		return "LZVN"
	case 11, 12:
		return "LZFSE"
	case 10:
		return "stored in chunks"
	case 13, 14:
		return "LZBITMAP"
	case 5:
		return "sparse"
	}
	return fmt.Sprintf("method %d", m)
}

// decompress returns a compressed file's data.
func (f *hfsFS) decompress(r hfsRec, h decmpfs) ([]byte, error) {
	var rsrc io.ReaderAt
	var size int64
	if r.rsrc.size > 0 {
		d, err := f.fork(r.id, true, r.rsrc)
		if err != nil {
			return nil, fmt.Errorf("resource fork: %v", err)
		}
		rsrc, size = d, r.rsrc.size
	}
	return decmpfsDecode(h, rsrc, size)
}

// decmpfsDecode returns the data of a file compressed by decmpfs (HFS+
// and APFS alike), from its header and, for the larger methods, its
// resource fork.
func decmpfsDecode(h decmpfs, rsrc io.ReaderAt, rsrcSize int64) ([]byte, error) {
	if h.size > hfsMaxDecompressed {
		return nil, fmt.Errorf("compressed, %d bytes uncompressed: more than Atropos decompresses", h.size)
	}
	var out []byte
	var err error
	switch h.method {
	case 1, 9:
		out = h.inline
	case 3:
		out, err = hfsZlibBlock(h.inline, h.size)
	case 4:
		if rsrc == nil {
			return nil, errors.New("compressed into its resource fork, which it does not have")
		}
		out, err = zlibFork(rsrc, rsrcSize, h.size)
	case 7:
		out, err = lzvnChunk(h.inline, int(h.size))
	case 11:
		out, err = lzfseChunk(h.inline, int(h.size))
	case 8, 10, 12:
		if rsrc == nil {
			return nil, errors.New("compressed into its resource fork, which it does not have")
		}
		dec := lzvnChunk
		switch h.method {
		case 10:
			dec = func(b []byte, _ int) ([]byte, error) { return b, nil }
		case 12:
			dec = lzfseChunk
		}
		out, err = chunkedFork(rsrc, rsrcSize, h.size, dec)
	default:
		return nil, fmt.Errorf("compressed with %s, which Atropos does not decompress", decmpfsMethod(h.method))
	}
	if err != nil {
		return nil, fmt.Errorf("compressed with %s: %v", decmpfsMethod(h.method), err)
	}
	if int64(len(out)) != h.size {
		return out, fmt.Errorf("compressed with %s: %d bytes decompressed, the header says %d", decmpfsMethod(h.method), len(out), h.size)
	}
	return out, nil
}

// lzvnChunk decodes LZVN data, or after a first byte of 06 (which would
// otherwise end the stream at once) the data as it is.
func lzvnChunk(b []byte, limit int) ([]byte, error) {
	if len(b) > 0 && b[0] == 0x06 {
		return b[1:min(len(b), limit+1)], nil
	}
	return lzvnDecode(b, limit)
}

// lzfseChunk decodes an LZFSE stream, or data stored as it is: after a
// first byte of FF, or of 06 as for LZVN.
func lzfseChunk(b []byte, limit int) ([]byte, error) {
	if len(b) > 0 && (b[0] == 0xFF || b[0] == 0x06) {
		return b[1:min(len(b), limit+1)], nil
	}
	return lzfseDecode(b, limit)
}

// chunkedFork reads a resource fork of LZVN, LZFSE or stored chunks: a
// table of little-endian offsets, one more than the chunks, the first
// being the table's own size; each chunk holds 64 KiB of the file.
func chunkedFork(d io.ReaderAt, rsize, size int64, dec func([]byte, int) ([]byte, error)) ([]byte, error) {
	count := (size + hfsCompBlock - 1) / hfsCompBlock
	if 4*(count+1) > rsize {
		return nil, errors.New("the resource fork is too short for its chunk table")
	}
	table := make([]byte, 4*(count+1))
	if _, err := d.ReadAt(table, 0); err != nil {
		return nil, fmt.Errorf("chunk table: %v", err)
	}
	le := binary.LittleEndian
	if int64(le.Uint32(table)) != 4*(count+1) {
		return nil, fmt.Errorf("the chunk table's first offset is %d, %d expected", le.Uint32(table), 4*(count+1))
	}
	out := make([]byte, 0, min(size, 16<<20))
	for i := int64(0); i < count; i++ {
		from, to := int64(le.Uint32(table[4*i:])), int64(le.Uint32(table[4*i+4:]))
		if to < from || to > rsize || to-from > 2*hfsCompBlock {
			return nil, fmt.Errorf("chunk %d is outside the resource fork", i)
		}
		b := make([]byte, to-from)
		if _, err := d.ReadAt(b, from); err != nil && err != io.EOF {
			return nil, fmt.Errorf("chunk %d: %v", i, err)
		}
		want := min(hfsCompBlock, size-int64(len(out)))
		blk, err := dec(b, int(want))
		if err != nil {
			return nil, fmt.Errorf("chunk %d: %v", i, err)
		}
		if int64(len(blk)) != want {
			return nil, fmt.Errorf("chunk %d gave %d bytes, %d expected", i, len(blk), want)
		}
		out = append(out, blk...)
	}
	return out, nil
}

// hfsZlibBlock decompresses one block: zlib, or after a byte whose low
// four bits are all set, the data as it is.
func hfsZlibBlock(b []byte, limit int64) ([]byte, error) {
	if len(b) == 0 {
		return nil, nil
	}
	if b[0]&0x0F == 0x0F {
		return b[1:min(len(b), int(limit)+1)], nil
	}
	z, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer z.Close()
	out, err := io.ReadAll(io.LimitReader(z, limit+1))
	if int64(len(out)) > limit {
		return nil, errors.New("decompresses to more than its size")
	}
	return out, err
}

// zlibFork reads the resource fork of a file compressed with method 4: a
// resource fork header, then at its data offset the length of the data,
// the number of blocks and each block's offset and length (little-endian,
// from just after the length).
func zlibFork(d io.ReaderAt, rsize, size int64) ([]byte, error) {
	h := make([]byte, 16)
	if _, err := d.ReadAt(h, 0); err != nil {
		return nil, fmt.Errorf("resource fork header: %v", err)
	}
	base := int64(binary.BigEndian.Uint32(h)) + 4
	nb := make([]byte, 4)
	if _, err := d.ReadAt(nb, base); err != nil {
		return nil, fmt.Errorf("block table: %v", err)
	}
	count := int64(binary.LittleEndian.Uint32(nb))
	if want := (size + hfsCompBlock - 1) / hfsCompBlock; count != want || base+4+8*count > rsize {
		return nil, fmt.Errorf("the block table lists %d blocks, %d expected", count, want)
	}
	table := make([]byte, 8*count)
	if _, err := d.ReadAt(table, base+4); err != nil {
		return nil, fmt.Errorf("block table: %v", err)
	}
	out := make([]byte, 0, min(size, 16<<20))
	for i := int64(0); i < count; i++ {
		off, n := int64(binary.LittleEndian.Uint32(table[8*i:])), int64(binary.LittleEndian.Uint32(table[8*i+4:]))
		if n > 2*hfsCompBlock || base+off+n > rsize {
			return nil, fmt.Errorf("block %d is outside the resource fork", i)
		}
		b := make([]byte, n)
		if _, err := d.ReadAt(b, base+off); err != nil {
			return nil, fmt.Errorf("block %d: %v", i, err)
		}
		blk, err := hfsZlibBlock(b, min(hfsCompBlock, size-int64(len(out))))
		if err != nil {
			return nil, fmt.Errorf("block %d: %v", i, err)
		}
		out = append(out, blk...)
	}
	return out, nil
}
