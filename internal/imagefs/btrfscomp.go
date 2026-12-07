package imagefs

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
)

// Btrfs compresses a file's data extent by extent (at most 128 KiB of the
// file each) when mounted with compress= or when a folder or file has the
// compression property: Fedora mounts with zstd by default. An extent small
// enough to sit in the tree itself (inline) can be compressed too.

const (
	btrfsCompNone = 0
	btrfsCompZlib = 1
	btrfsCompLZO  = 2
	btrfsCompZstd = 3

	btrfsMaxRAM = 1 << 20 // the most one extent may decompress to here (Btrfs itself writes at most 128 KiB)
)

var btrfsZstd, _ = zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(64<<20))

// btrfsDecompress returns the first want bytes of a compressed extent.
func btrfsDecompress(kind byte, in []byte, want int, sector int) ([]byte, error) {
	if want < 0 || want > btrfsMaxRAM {
		return nil, fmt.Errorf("a compressed extent claims %d bytes", want)
	}
	switch kind {
	case btrfsCompZlib:
		zr, err := zlib.NewReader(bytes.NewReader(in))
		if err != nil {
			return nil, err
		}
		out, err := io.ReadAll(io.LimitReader(zr, int64(want)))
		if err != nil && len(out) < want {
			return nil, err
		}
		return out, nil
	case btrfsCompZstd:
		out, err := btrfsZstd.DecodeAll(in, make([]byte, 0, want))
		if err != nil {
			// A frame cut short still gives what came before the cut.
			if len(out) == 0 {
				return nil, err
			}
		}
		if len(out) > want {
			out = out[:want]
		}
		return out, nil
	case btrfsCompLZO:
		return btrfsLZO(in, want, sector)
	}
	return nil, fmt.Errorf("compression type %d is not known", kind)
}

// btrfsLZO reads Btrfs's LZO layout: the total length, then segments, each
// a length and LZO1X data for at most one sector of the file. A segment's
// length never straddles a sector of the compressed data: when fewer than
// four bytes are left in the sector, the next segment starts in the next.
func btrfsLZO(in []byte, want, sector int) ([]byte, error) {
	le := binary.LittleEndian
	if len(in) < 4 {
		return nil, errors.New("LZO data is too short")
	}
	total := int(le.Uint32(in))
	if total > len(in) || total < 4 {
		return nil, fmt.Errorf("LZO data claims %d bytes, %d are there", total, len(in))
	}
	if sector < 4096 {
		sector = 4096
	}
	out := make([]byte, 0, want)
	pos := 4
	for pos < total && len(out) < want {
		if left := sector - pos%sector; left < 4 {
			pos += left
		}
		if pos+4 > total {
			break
		}
		n := int(le.Uint32(in[pos:]))
		pos += 4
		if n <= 0 || pos+n > total {
			return out, fmt.Errorf("an LZO segment of %d bytes runs past the data", n)
		}
		seg, err := lzo1x(in[pos:pos+n], max(sector, 4096))
		if err != nil {
			return out, err
		}
		out = append(out, seg...)
		pos += n
	}
	if len(out) > want {
		out = out[:want]
	}
	return out, nil
}

var errLZO = errors.New("LZO data is damaged")

// lzo1x decompresses one LZO1X block of at most limit bytes, checking every
// read and copy, as the kernel's lzo1x_decompress_safe does.
func lzo1x(in []byte, limit int) ([]byte, error) {
	out := make([]byte, 0, limit)
	ip := 0
	byteAt := func() (int, bool) {
		if ip >= len(in) {
			return 0, false
		}
		ip++
		return int(in[ip-1]), true
	}
	// zeroRun reads the length extension: a byte per 255, then the rest.
	zeroRun := func(base int) (int, bool) {
		n := 0
		for ip < len(in) && in[ip] == 0 {
			ip++
			n++
			if n > 1<<20 {
				return 0, false
			}
		}
		b, ok := byteAt()
		return n*255 + base + b, ok
	}
	literals := func(t int) bool {
		if t < 0 || ip+t > len(in) || len(out)+t > limit {
			return false
		}
		out = append(out, in[ip:ip+t]...)
		ip += t
		return true
	}
	match := func(dist, t int) bool {
		start := len(out) - dist
		if start < 0 || t < 0 || len(out)+t > limit {
			return false
		}
		for i := 0; i < t; i++ { // byte by byte: a match may overlap what it writes
			out = append(out, out[start+i])
		}
		return true
	}
	state, next := 0, 0
	if len(in) > 0 && in[0] > 17 {
		t := int(in[0]) - 17
		ip = 1
		if t < 4 {
			next = t
			if !literals(next) {
				return nil, errLZO
			}
			state = next
		} else {
			if !literals(t) {
				return nil, errLZO
			}
			state = 4
		}
	}
	for {
		t, ok := byteAt()
		if !ok {
			return nil, errLZO
		}
		var dist int
		switch {
		case t < 16:
			switch state {
			case 0:
				if t == 0 {
					if t, ok = zeroRun(15); !ok {
						return nil, errLZO
					}
				}
				if !literals(t + 3) {
					return nil, errLZO
				}
				state = 4
				continue
			case 4:
				b, ok := byteAt()
				if !ok {
					return nil, errLZO
				}
				next = t & 3
				dist = 1 + 0x800 + t>>2 + b<<2
				t = 3
			default:
				b, ok := byteAt()
				if !ok {
					return nil, errLZO
				}
				next = t & 3
				dist = 1 + t>>2 + b<<2
				t = 2
			}
		case t >= 64:
			b, ok := byteAt()
			if !ok {
				return nil, errLZO
			}
			next = t & 3
			dist = 1 + (t>>2)&7 + b<<3
			t = t>>5 + 1
		case t >= 32:
			t = t&31 + 2
			if t == 2 {
				if t, ok = zeroRun(31); !ok {
					return nil, errLZO
				}
				t += 2
			}
			if ip+2 > len(in) {
				return nil, errLZO
			}
			v := int(binary.LittleEndian.Uint16(in[ip:]))
			ip += 2
			dist = 1 + v>>2
			next = v & 3
		default: // 16 to 31
			far := (t & 8) << 11
			t = t&7 + 2
			if t == 2 {
				if t, ok = zeroRun(7); !ok {
					return nil, errLZO
				}
				t += 2
			}
			if ip+2 > len(in) {
				return nil, errLZO
			}
			v := int(binary.LittleEndian.Uint16(in[ip:]))
			ip += 2
			dist = far + v>>2
			next = v & 3
			if dist == 0 {
				if t != 3 {
					return nil, errLZO
				}
				return out, nil // the end marker
			}
			dist += 0x4000
		}
		if !match(dist, t) {
			return nil, errLZO
		}
		state = next
		if !literals(next) {
			return nil, errLZO
		}
	}
}
