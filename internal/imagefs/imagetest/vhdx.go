package imagetest

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"strings"
)

// The layout of the VHDX files VHDX builds: everything 1 MiB aligned.
const (
	VHDXLogOffset = 1 << 20
	VHDXLogLength = 1 << 20
	VHDXBATOffset = 3 << 20
	VHDXBlockSize = 1 << 20
	vhdxMetaAt    = 2 << 20
	vhdxFirstData = 4 << 20
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// guid gives the bytes of a GUID written as text, in the order VHDX stores
// them (the first three groups little-endian).
func guid(s string) []byte {
	b, _ := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	out := make([]byte, 16)
	out[0], out[1], out[2], out[3] = b[3], b[2], b[1], b[0]
	out[4], out[5], out[6], out[7] = b[5], b[4], b[7], b[6]
	copy(out[8:], b[8:])
	return out
}

// VHDX returns a dynamic VHDX image holding disk (a whole number of 512-byte
// sectors): blocks of 1 MiB, those all zero left out. blockAt gives the
// file offset of each block, 0 for one left out. Its log is empty and its
// header names none.
func VHDX(disk []byte) (file []byte, blockAt []int64) {
	le := binary.LittleEndian
	blocks := (len(disk) + VHDXBlockSize - 1) / VHDXBlockSize
	file = make([]byte, vhdxFirstData)
	copy(file, "vhdxfile")
	for i, off := range []int{64 << 10, 128 << 10} {
		h := file[off : off+4096]
		copy(h, "head")
		le.PutUint64(h[8:], uint64(i+1))
		copy(h[16:], guid("11111111-2222-3333-4444-555555555555"))
		copy(h[32:], guid("66666666-7777-8888-9999-aaaaaaaaaaaa"))
		le.PutUint16(h[66:], 1)
		le.PutUint32(h[68:], VHDXLogLength)
		le.PutUint64(h[72:], VHDXLogOffset)
		le.PutUint32(h[4:], crc32.Checksum(h, castagnoli))
	}
	for _, off := range []int{192 << 10, 256 << 10} {
		t := file[off : off+64<<10]
		copy(t, "regi")
		le.PutUint32(t[8:], 2)
		e := t[16:]
		copy(e, guid("2dc27766-f623-4200-9d64-115e9bfd4a08"))
		le.PutUint64(e[16:], VHDXBATOffset)
		le.PutUint32(e[24:], 1<<20)
		le.PutUint32(e[28:], 1)
		e = t[48:]
		copy(e, guid("8b7ca206-4790-4b9a-b8fe-575f050f886e"))
		le.PutUint64(e[16:], vhdxMetaAt)
		le.PutUint32(e[24:], 1<<20)
		le.PutUint32(e[28:], 1)
		le.PutUint32(t[4:], crc32.Checksum(t, castagnoli))
	}
	m := file[vhdxMetaAt:]
	copy(m, "metadata")
	le.PutUint16(m[10:], 3)
	for i, it := range []struct {
		id  string
		val []byte
	}{
		{"caa16737-fa36-4d43-b3b6-33f0aa44e76b", le.AppendUint32(le.AppendUint32(nil, VHDXBlockSize), 0)},
		{"2fa54224-cd1b-4876-b211-5dbed83bf4b8", le.AppendUint64(nil, uint64(len(disk)))},
		{"8141bf1d-a96f-4709-ba47-f233a8faab5f", le.AppendUint32(nil, 512)},
	} {
		e := m[32+32*i:]
		copy(e, guid(it.id))
		at := 64<<10 + 16*i
		le.PutUint32(e[16:], uint32(at))
		le.PutUint32(e[20:], uint32(len(it.val)))
		copy(m[at:], it.val)
	}
	blockAt = make([]int64, blocks)
	zero := make([]byte, VHDXBlockSize)
	for b := 0; b < blocks; b++ {
		chunk := make([]byte, VHDXBlockSize)
		copy(chunk, disk[b*VHDXBlockSize:])
		if bytes.Equal(chunk, zero) {
			continue
		}
		blockAt[b] = int64(len(file))
		// One chunk of 4096 blocks: block b's entry is the b'th.
		le.PutUint64(file[VHDXBATOffset+8*b:], uint64(len(file))|6)
		file = append(file, chunk...)
	}
	return file, blockAt
}

// VHDXSetLog writes guid into both headers as the log in use (all zeros:
// none), with their checksums.
func VHDXSetLog(file []byte, id [16]byte) {
	for _, off := range []int{64 << 10, 128 << 10} {
		h := file[off : off+4096]
		copy(h[48:], id[:])
		binary.LittleEndian.PutUint32(h[4:], 0)
		binary.LittleEndian.PutUint32(h[4:], crc32.Checksum(h, castagnoli))
	}
}

// VHDXWrite is one change in a log entry: Data (4096 bytes) written at
// Offset, or, with Data nil, Zero bytes of zeros.
type VHDXWrite struct {
	Offset int64
	Data   []byte
	Zero   int64
}

// VHDXLogEntry returns a log entry: its header, its descriptors and a data
// sector for each write of data.
func VHDXLogEntry(id [16]byte, seq uint64, tail uint32, last uint64, writes []VHDXWrite) []byte {
	le := binary.LittleEndian
	descSectors := (64 + 32*len(writes) + 4095) / 4096
	var data [][]byte
	for _, w := range writes {
		if w.Data != nil {
			data = append(data, w.Data)
		}
	}
	e := make([]byte, (descSectors+len(data))*4096)
	copy(e, "loge")
	le.PutUint32(e[8:], uint32(len(e)))
	le.PutUint32(e[12:], tail)
	le.PutUint64(e[16:], seq)
	le.PutUint32(e[24:], uint32(len(writes)))
	copy(e[32:], id[:])
	le.PutUint64(e[48:], last)
	le.PutUint64(e[56:], last)
	n := 0
	for i, w := range writes {
		d := e[64+32*i:]
		if w.Data == nil {
			copy(d, "zero")
			le.PutUint64(d[8:], uint64(w.Zero))
		} else {
			copy(d, "desc")
			copy(d[4:8], w.Data[4092:])
			copy(d[8:16], w.Data[:8])
			s := e[(descSectors+n)*4096:]
			copy(s, "data")
			le.PutUint32(s[4:], uint32(seq>>32))
			copy(s[8:4092], w.Data[8:4092])
			le.PutUint32(s[4092:], uint32(seq))
			n++
		}
		le.PutUint64(d[16:], uint64(w.Offset))
		le.PutUint64(d[24:], seq)
	}
	le.PutUint32(e[4:], crc32.Checksum(e, castagnoli))
	return e
}

// VHDXPutLog writes an entry into the log of file at off within it,
// carrying on from the log's start past its end, as the log is circular.
func VHDXPutLog(file []byte, off int, entry []byte) {
	for i, b := range entry {
		file[VHDXLogOffset+(off+i)%VHDXLogLength] = b
	}
}
