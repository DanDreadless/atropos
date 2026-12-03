// Package journal reads systemd journal files (*.journal), from systemd's
// published description of the format (docs/JOURNAL_FILE_FORMAT.md in the
// systemd source). All integers are little-endian.
//
// A file is a header, then objects, each 8-byte aligned and starting with a
// type and a size. An ENTRY object is one logged record: its times, its boot
// and a list of DATA objects, each one "FIELD=value" (shared between entries
// with the same value). DATA payloads may be compressed with xz, lz4 or zstd.
// Since systemd 252 files may be "compact": offsets in entries and entry
// arrays are 32 bits and DATA objects carry two more fields.
//
// Entries are found by walking the objects in file order rather than through
// the entry arrays: a file copied while journald had it open (state ONLINE)
// or damaged at its end still gives every complete entry before the damage.
// Hash tables, entry arrays and seals (TAG objects) are not used.
package journal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
	"github.com/ulikunitz/xz"
)

// Signature is the first eight bytes of every journal file.
var Signature = []byte("LPKSHHRH")

// Header flags.
const (
	IncompatXZ        = 1 << 0
	IncompatLZ4       = 1 << 1
	IncompatKeyedHash = 1 << 2
	IncompatZSTD      = 1 << 3
	IncompatCompact   = 1 << 4
	incompatKnown     = IncompatXZ | IncompatLZ4 | IncompatKeyedHash | IncompatZSTD | IncompatCompact

	CompatSealed = 1 << 0
)

// Object types.
const (
	objUnused    = 0
	objData      = 1
	objField     = 2
	objEntry     = 3
	objDataHash  = 4
	objFieldHash = 5
	objEntryArr  = 6
	objTag       = 7
)

// Object compression flags.
const (
	objXZ   = 1 << 0
	objLZ4  = 1 << 1
	objZSTD = 1 << 2
)

// States a file can be in.
var States = map[uint8]string{0: "OFFLINE", 1: "ONLINE", 2: "ARCHIVED"}

// MaxField bounds one field's value once decompressed.
const MaxField = 16 << 20

// Header is the part of the file header that is read.
type Header struct {
	Compatible, Incompatible uint32
	State                    uint8
	FileID, MachineID        [16]byte
	TailBootID, SeqnumID     [16]byte
	HeaderSize, ArenaSize    uint64
	TailObject               uint64
	NObjects, NEntries       uint64
	HeadRealtime             uint64
	TailRealtime             uint64
}

// Compact says whether the file uses 32-bit offsets.
func (h Header) Compact() bool { return h.Incompatible&IncompatCompact != 0 }

// ParseHeader reads and checks a header.
func ParseHeader(b []byte, size int64) (Header, error) {
	var h Header
	if len(b) < 208 || !bytes.Equal(b[:8], Signature) {
		return h, errors.New("not a journal file")
	}
	le := binary.LittleEndian
	h.Compatible, h.Incompatible, h.State = le.Uint32(b[8:]), le.Uint32(b[12:]), b[16]
	copy(h.FileID[:], b[24:])
	copy(h.MachineID[:], b[40:])
	copy(h.TailBootID[:], b[56:])
	copy(h.SeqnumID[:], b[72:])
	h.HeaderSize, h.ArenaSize = le.Uint64(b[88:]), le.Uint64(b[96:])
	h.TailObject, h.NObjects, h.NEntries = le.Uint64(b[136:]), le.Uint64(b[144:]), le.Uint64(b[152:])
	h.HeadRealtime, h.TailRealtime = le.Uint64(b[184:]), le.Uint64(b[192:])
	switch {
	case h.HeaderSize < 208 || h.HeaderSize > 4096 || h.HeaderSize%8 != 0:
		return h, fmt.Errorf("header size %d is not plausible", h.HeaderSize)
	case int64(h.HeaderSize) > size:
		return h, errors.New("the file is shorter than its header")
	case h.Incompatible&^incompatKnown != 0:
		return h, fmt.Errorf("incompatible flags %#x include ones this reader does not know", h.Incompatible)
	}
	return h, nil
}

// Field is one FIELD=value of an entry.
type Field struct {
	Name  string
	Value []byte
	// Truncated is set when the value was cut at MaxField.
	Truncated bool
}

// Entry is one logged record.
type Entry struct {
	Offset    int64
	Seqnum    uint64
	Realtime  uint64 // microseconds since 1970, UTC
	Monotonic uint64 // microseconds since its boot
	BootID    [16]byte
	Fields    []Field
	// Problems lists fields that could not be read (damaged or cut off).
	Problems []string
}

// Reader walks a journal file.
type Reader struct {
	r      io.ReaderAt
	size   int64
	H      Header
	cache  map[uint64]Field
	cached int
	zstd   *zstd.Decoder
	// End is where the walk stopped, and Stopped why, when it stopped
	// before the end of the written area.
	End     int64
	Stopped string
}

// Open reads the header.
func Open(r io.ReaderAt, size int64) (*Reader, error) {
	b := make([]byte, 4096)
	n, _ := r.ReadAt(b, 0)
	h, err := ParseHeader(b[:n], size)
	if err != nil {
		return nil, err
	}
	d, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(MaxField+1<<20), zstd.WithDecoderMaxWindow(MaxField))
	if err != nil {
		return nil, err
	}
	return &Reader{r: r, size: size, H: h, cache: map[uint64]Field{}, zstd: d}, nil
}

// Close releases the decompressor.
func (j *Reader) Close() { j.zstd.Close() }

const cacheLimit = 32 << 20

func (j *Reader) objectHeader(off uint64) (typ, flags uint8, size uint64, err error) {
	var b [16]byte
	if off%8 != 0 || int64(off)+16 > j.size {
		return 0, 0, 0, fmt.Errorf("object offset %d is outside the file or not aligned", off)
	}
	if _, err := j.r.ReadAt(b[:], int64(off)); err != nil {
		return 0, 0, 0, err
	}
	return b[0], b[1], binary.LittleEndian.Uint64(b[8:]), nil
}

// Entries calls fn for each entry, in file order.
func (j *Reader) Entries(fn func(Entry) error) error {
	end := j.size
	if a := int64(j.H.HeaderSize + j.H.ArenaSize); j.H.ArenaSize > 0 && a > 0 && a < end {
		end = a
	}
	off := j.H.HeaderSize
	for int64(off)+16 <= end {
		typ, _, size, err := j.objectHeader(off)
		if err != nil {
			return err
		}
		if typ == objUnused && size == 0 {
			// Space journald set aside and has not written yet.
			if off <= j.H.TailObject {
				j.Stopped = fmt.Sprintf("an empty object at offset %d, before the last object the header names (%d)", off, j.H.TailObject)
			}
			break
		}
		if typ > objTag || size < 16 || int64(off)+int64(size) > end || size > uint64(end) {
			j.Stopped = fmt.Sprintf("an object at offset %d of type %d and size %d that cannot be right", off, typ, size)
			break
		}
		if typ == objEntry {
			e, err := j.entry(off, size)
			if err != nil {
				j.Stopped = fmt.Sprintf("an entry at offset %d: %v", off, err)
				break
			}
			if err := fn(e); err != nil {
				return err
			}
		}
		off += (size + 7) &^ 7
	}
	j.End = int64(off)
	return nil
}

func (j *Reader) entry(off, size uint64) (Entry, error) {
	if size < 64 {
		return Entry{}, errors.New("too small for an entry")
	}
	b := make([]byte, size)
	if _, err := j.r.ReadAt(b, int64(off)); err != nil {
		return Entry{}, err
	}
	le := binary.LittleEndian
	e := Entry{Offset: int64(off), Seqnum: le.Uint64(b[16:]), Realtime: le.Uint64(b[24:]), Monotonic: le.Uint64(b[32:])}
	copy(e.BootID[:], b[40:56])
	items := b[64:]
	step := 16
	if j.H.Compact() {
		step = 4
	}
	for i := 0; i+step <= len(items); i += step {
		var d uint64
		if step == 4 {
			d = uint64(le.Uint32(items[i:]))
		} else {
			d = le.Uint64(items[i:])
		}
		f, err := j.data(d)
		if err != nil {
			e.Problems = append(e.Problems, fmt.Sprintf("item %d (offset %d): %v", i/step, d, err))
			continue
		}
		e.Fields = append(e.Fields, f)
	}
	return e, nil
}

func (j *Reader) data(off uint64) (Field, error) {
	if f, ok := j.cache[off]; ok {
		return f, nil
	}
	typ, flags, size, err := j.objectHeader(off)
	if err != nil {
		return Field{}, err
	}
	start := uint64(64)
	if j.H.Compact() {
		start = 72
	}
	if typ != objData || size < start || int64(off)+int64(size) > j.size {
		return Field{}, fmt.Errorf("not a data object (type %d, size %d)", typ, size)
	}
	raw := make([]byte, size-start)
	if _, err := j.r.ReadAt(raw, int64(off+start)); err != nil {
		return Field{}, err
	}
	payload, truncated, err := j.decompress(flags, raw)
	if err != nil {
		return Field{}, err
	}
	name, value, ok := bytes.Cut(payload, []byte("="))
	if !ok {
		return Field{}, errors.New("data without '='")
	}
	f := Field{Name: string(name), Value: value, Truncated: truncated}
	if j.cached+len(payload) > cacheLimit {
		j.cache, j.cached = map[uint64]Field{}, 0
	}
	j.cache[off] = f
	j.cached += len(payload)
	return f, nil
}

func (j *Reader) decompress(flags uint8, raw []byte) ([]byte, bool, error) {
	switch {
	case flags&objXZ != 0:
		r, err := xz.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, false, fmt.Errorf("xz: %w", err)
		}
		return readLimited(r)
	case flags&objLZ4 != 0:
		if len(raw) < 8 {
			return nil, false, errors.New("lz4: too short")
		}
		n := binary.LittleEndian.Uint64(raw)
		truncated := false
		if n > MaxField {
			n, truncated = MaxField, true
		}
		out := make([]byte, n)
		k, err := lz4.UncompressBlock(raw[8:], out)
		if err != nil && !truncated {
			return nil, false, fmt.Errorf("lz4: %w", err)
		}
		return out[:k], truncated, nil
	case flags&objZSTD != 0:
		if err := j.zstd.Reset(bytes.NewReader(raw)); err != nil {
			return nil, false, fmt.Errorf("zstd: %w", err)
		}
		return readLimited(j.zstd)
	}
	return raw, false, nil
}

func readLimited(r io.Reader) ([]byte, bool, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxField+1))
	if err != nil {
		return nil, false, err
	}
	if len(b) > MaxField {
		return b[:MaxField], true, nil
	}
	return b, false, nil
}
