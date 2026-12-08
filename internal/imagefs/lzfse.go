package imagefs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
)

// LZVN and LZFSE, Apple's compression formats, as decmpfs uses them for
// files compressed by macOS 10.9 and later (LZVN) and 10.11 and later
// (LZFSE). Written from the reference implementation Apple published
// (github.com/lzfse/lzfse, BSD licence), which describes both formats.
//
// LZVN is a byte-oriented LZ77: each opcode gives a run of literals to copy
// from the input and a match to copy from the output already written.
//
// LZFSE is a stream of blocks, each starting with a magic: "bvx-" (stored),
// "bvxn" (LZVN), "bvx1" and "bvx2" (LZFSE proper, the second with its
// header packed), and "bvx$" at the end. An LZFSE block holds literals and
// (literal length, match length, distance) triples, each coded with
// finite-state entropy (tANS) from frequency tables in the header, and read
// backwards from the end of their payload.

var errLZ = errors.New("damaged compressed data")

// lzvnDecode decodes an LZVN stream, writing at most limit bytes.
func lzvnDecode(src []byte, limit int) ([]byte, error) {
	out := make([]byte, 0, min(limit, 16<<20))
	var d int // the previous match distance
	i := 0
	copyMatch := func(m int) error {
		if m == 0 {
			return nil
		}
		if d <= 0 || d > len(out) {
			return errLZ
		}
		if len(out)+m > limit {
			return errors.New("decompresses to more than its size")
		}
		for k := 0; k < m; k++ {
			out = append(out, out[len(out)-d])
		}
		return nil
	}
	lits := func(at, n int) error {
		if at+n > len(src) {
			return errLZ
		}
		if len(out)+n > limit {
			return errors.New("decompresses to more than its size")
		}
		out = append(out, src[at:at+n]...)
		return nil
	}
	for i < len(src) {
		op := src[i]
		var l, m, opLen int
		switch {
		case op == 0x06: // end of stream
			return out, nil
		case op == 0x0E || op == 0x16: // no operation
			i++
			continue
		case op >= 0xA0 && op <= 0xBF: // medium distance
			if i+3 > len(src) {
				return nil, errLZ
			}
			b1, b2 := int(src[i+1]), int(src[i+2])
			l = int(op>>3) & 3
			m = (int(op&7)<<2 | b1&3) + 3
			d = b1>>2 | b2<<6
			opLen = 3
		case op == 0xE0: // many literals
			if i+2 > len(src) {
				return nil, errLZ
			}
			l, opLen = int(src[i+1])+16, 2
		case op > 0xE0 && op <= 0xEF:
			l, opLen = int(op&0x0F), 1
		case op == 0xF0: // a long match at the previous distance
			if i+2 > len(src) {
				return nil, errLZ
			}
			m, opLen = int(src[i+1])+16, 2
		case op > 0xF0:
			m, opLen = int(op&0x0F), 1
		case op >= 0x70 && op <= 0x7F, op >= 0xD0 && op <= 0xDF:
			return nil, errLZ
		case op&7 == 7: // large distance
			if i+3 > len(src) {
				return nil, errLZ
			}
			l, m = int(op>>6), int(op>>3&7)+3
			d = int(src[i+1]) | int(src[i+2])<<8
			opLen = 3
		case op&7 == 6: // previous distance (0x06, 0x0E and 0x16 are above)
			if op < 0x40 {
				return nil, errLZ
			}
			l, m, opLen = int(op>>6), int(op>>3&7)+3, 1
		default: // small distance
			if i+2 > len(src) {
				return nil, errLZ
			}
			l, m = int(op>>6), int(op>>3&7)+3
			d = int(op&7)<<8 | int(src[i+1])
			opLen = 2
		}
		if err := lits(i+opLen, l); err != nil {
			return nil, err
		}
		i += opLen + l
		if err := copyMatch(m); err != nil {
			return nil, err
		}
	}
	return out, nil // a stream cut short of its end marker: what it held
}

// LZFSE's tables.
const (
	lzfseLSymbols   = 20
	lzfseMSymbols   = 20
	lzfseDSymbols   = 64
	lzfseLitSymbols = 256
	lzfseLStates    = 64
	lzfseMStates    = 64
	lzfseDStates    = 256
	lzfseLitStates  = 1024
	lzfseMaxMatches = 10000
	lzfseMaxLits    = 4 * lzfseMaxMatches
)

var (
	lzfseLBits = [lzfseLSymbols]uint8{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8}
	lzfseMBits = [lzfseMSymbols]uint8{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11}
	lzfseDBits = [lzfseDSymbols]uint8{0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7,
		8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 14, 14, 14, 14, 15, 15, 15, 15}
	lzfseLBase = lzfseBases(lzfseLBits[:])
	lzfseMBase = lzfseBases(lzfseMBits[:])
	lzfseDBase = lzfseBases(lzfseDBits[:])
)

// lzfseBases gives each symbol's first value: the values of the symbols
// before it, each covering 2^bits values.
func lzfseBases(b []uint8) []int32 {
	out := make([]int32, len(b))
	for i := 1; i < len(b); i++ {
		out[i] = out[i-1] + 1<<b[i-1]
	}
	return out
}

// lzfseHeader is a block header, unpacked.
type lzfseHeader struct {
	rawBytes, literals, matches  int
	litPayload, lmdPayload       int
	litBits, lmdBits             int
	litState                     [4]int
	lState, mState, dState       int
	lFreq, mFreq, dFreq, litFreq []uint16
	headerSize                   int
}

// lzfseFreqValue decodes one frequency of a packed header: a code of 2 to
// 14 bits from the low bits of v.
func lzfseFreqValue(v uint32) (int, int) {
	nbits := [32]int{2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14}
	value := [32]int{0, 2, 1, 4, 0, 3, 1, -1, 0, 2, 1, 5, 0, 3, 1, -1, 0, 2, 1, 6, 0, 3, 1, -1, 0, 2, 1, 7, 0, 3, 1, -1}
	b := v & 31
	n := nbits[b]
	switch n {
	case 8:
		return 8 + int(v>>4&0xF), n
	case 14:
		return 24 + int(v>>4&0x3FF), n
	}
	return value[b], n
}

func lzfseParseHeader(b []byte, v2 bool) (lzfseHeader, error) {
	le := binary.LittleEndian
	var h lzfseHeader
	freqs := make([]uint16, lzfseLSymbols+lzfseMSymbols+lzfseDSymbols+lzfseLitSymbols)
	if !v2 {
		// The unpacked form: counts, states and the four tables as 16-bit
		// values.
		const n = 48 + 2*(lzfseLSymbols+lzfseMSymbols+lzfseDSymbols+lzfseLitSymbols)
		if len(b) < n {
			return h, errLZ
		}
		h.rawBytes, h.literals = int(le.Uint32(b[4:])), int(le.Uint32(b[12:]))
		h.matches, h.litPayload, h.lmdPayload = int(le.Uint32(b[16:])), int(le.Uint32(b[20:])), int(le.Uint32(b[24:]))
		h.litBits = int(int32(le.Uint32(b[28:])))
		for i := range h.litState {
			h.litState[i] = int(le.Uint16(b[32+2*i:]))
		}
		h.lmdBits = int(int32(le.Uint32(b[40:])))
		h.lState, h.mState, h.dState = int(le.Uint16(b[44:])), int(le.Uint16(b[46:])), int(le.Uint16(b[48:]))
		for i := range freqs {
			freqs[i] = le.Uint16(b[50+2*i:])
		}
		h.headerSize = 50 + 2*len(freqs)
	} else {
		if len(b) < 32 {
			return h, errLZ
		}
		f := func(v uint64, off, n uint) int { return int(v >> off & (1<<n - 1)) }
		v0, v1, v2v := le.Uint64(b[8:]), le.Uint64(b[16:]), le.Uint64(b[24:])
		h.rawBytes = int(le.Uint32(b[4:]))
		h.literals, h.litPayload, h.matches = f(v0, 0, 20), f(v0, 20, 20), f(v0, 40, 20)
		h.litBits = f(v0, 60, 3) - 7
		for i := range h.litState {
			h.litState[i] = f(v1, uint(10*i), 10)
		}
		h.lmdPayload, h.lmdBits = f(v1, 40, 20), f(v1, 60, 3)-7
		h.headerSize = f(v2v, 0, 32)
		h.lState, h.mState, h.dState = f(v2v, 32, 10), f(v2v, 42, 10), f(v2v, 52, 10)
		if h.headerSize < 32 || h.headerSize > len(b) {
			return h, errLZ
		}
		if h.headerSize > 32 {
			src, end := 32, h.headerSize
			var acc uint32
			nb := 0
			for i := range freqs {
				for src < end && nb+8 <= 32 {
					acc |= uint32(b[src]) << nb
					nb += 8
					src++
				}
				v, n := lzfseFreqValue(acc)
				if n > nb {
					return h, errLZ
				}
				freqs[i] = uint16(v)
				acc >>= n
				nb -= n
			}
			if nb >= 8 || src != end {
				return h, errLZ
			}
		}
	}
	h.lFreq = freqs[:lzfseLSymbols]
	h.mFreq = freqs[lzfseLSymbols : lzfseLSymbols+lzfseMSymbols]
	h.dFreq = freqs[lzfseLSymbols+lzfseMSymbols : lzfseLSymbols+lzfseMSymbols+lzfseDSymbols]
	h.litFreq = freqs[lzfseLSymbols+lzfseMSymbols+lzfseDSymbols:]
	if h.literals > lzfseMaxLits || h.matches > lzfseMaxMatches || h.litBits > 0 || h.litBits < -7 || h.lmdBits > 0 || h.lmdBits < -7 {
		return h, errLZ
	}
	for _, s := range h.litState {
		if s >= lzfseLitStates {
			return h, errLZ
		}
	}
	if h.lState >= lzfseLStates || h.mState >= lzfseMStates || h.dState >= lzfseDStates {
		return h, errLZ
	}
	return h, nil
}

// fseEntry is a state of a decoding table: how many bits to read for the
// next state, what to add to them, and the symbol (or value) it gives.
type fseEntry struct {
	k      int8  // bits for the next state
	symbol uint8 // literals
	delta  int16
	vbits  uint8 // values: extra bits, and the symbol's first value
	vbase  int32
}

// fseTable builds a decoding table from symbol frequencies, which must
// sum to no more than the number of states.
func fseTable(nstates int, freq []uint16, vbits []uint8, vbase []int32) ([]fseEntry, error) {
	t := make([]fseEntry, 0, nstates)
	nclz := bits.LeadingZeros32(uint32(nstates))
	sum := 0
	for i, f16 := range freq {
		f := int(f16)
		if f == 0 {
			continue
		}
		sum += f
		if sum > nstates {
			return nil, errLZ
		}
		k := bits.LeadingZeros32(uint32(f)) - nclz
		j0 := (2*nstates)>>k - f
		for j := 0; j < f; j++ {
			e := fseEntry{symbol: uint8(i)}
			if vbits != nil {
				e.vbits, e.vbase = vbits[i], vbase[i]
			}
			if j < j0 {
				e.k, e.delta = int8(k), int16((f+j)<<k-nstates)
			} else {
				e.k, e.delta = int8(k-1), int16((j-j0)<<(k-1))
			}
			t = append(t, e)
		}
	}
	for len(t) < nstates {
		t = append(t, fseEntry{}) // states no symbol reaches; a valid stream never uses them
	}
	return t, nil
}

// fseIn reads bits backwards from the end of a payload.
type fseIn struct {
	b     []byte
	pos   int // bytes before pos are still to be read
	acc   uint64
	nbits int
}

// newFSEIn starts reading backwards from the end of b. Refilling may read
// bytes before the payload proper, as Apple's decoder does (back to the
// start of the block): their bits are loaded but never used.
func newFSEIn(b []byte, end int, n int) (*fseIn, error) {
	s := &fseIn{b: b, pos: end}
	le := binary.LittleEndian
	if n != 0 {
		if s.pos < 8 {
			return nil, errLZ
		}
		s.pos -= 8
		s.acc = le.Uint64(b[s.pos:])
		s.nbits = n + 64
	} else {
		if s.pos < 7 {
			return nil, errLZ
		}
		s.pos -= 7
		var x [8]byte
		copy(x[:], b[s.pos:s.pos+7])
		s.acc = le.Uint64(x[:])
		s.nbits = 56
	}
	if s.nbits < 56 || s.nbits >= 64 || s.acc>>uint(s.nbits) != 0 {
		return nil, errLZ
	}
	return s, nil
}

func (s *fseIn) flush() error {
	n := (63 - s.nbits) &^ 7
	if s.pos-n/8 < 0 {
		return errLZ
	}
	s.pos -= n / 8
	var x [8]byte
	copy(x[:], s.b[s.pos:])
	in := binary.LittleEndian.Uint64(x[:])
	if n > 0 {
		s.acc = s.acc<<uint(n) | in&(1<<uint(n)-1)
	}
	s.nbits += n
	return nil
}

func (s *fseIn) pull(n int) (uint64, error) {
	if n > s.nbits || n < 0 {
		return 0, errLZ
	}
	s.nbits -= n
	r := s.acc >> uint(s.nbits)
	s.acc &= 1<<uint(s.nbits) - 1
	return r, nil
}

// lzfseBlock decodes one LZFSE block (v1 or v2) after its magic, appending
// to out. It returns the bytes of input it used.
func lzfseBlock(src []byte, v2 bool, out []byte, limit int) ([]byte, int, error) {
	h, err := lzfseParseHeader(src, v2)
	if err != nil {
		return out, 0, err
	}
	if h.headerSize+h.litPayload+h.lmdPayload > len(src) || len(out)+h.rawBytes > limit {
		return out, 0, errLZ
	}
	litT, err := fseTable(lzfseLitStates, h.litFreq, nil, nil)
	if err != nil {
		return out, 0, err
	}
	lT, err := fseTable(lzfseLStates, h.lFreq, lzfseLBits[:], lzfseLBase)
	if err != nil {
		return out, 0, err
	}
	mT, err := fseTable(lzfseMStates, h.mFreq, lzfseMBits[:], lzfseMBase)
	if err != nil {
		return out, 0, err
	}
	dT, err := fseTable(lzfseDStates, h.dFreq, lzfseDBits[:], lzfseDBase)
	if err != nil {
		return out, 0, err
	}
	// The literals, four interleaved states.
	in, err := newFSEIn(src, h.headerSize+h.litPayload, h.litBits)
	if err != nil {
		return out, 0, fmt.Errorf("literals: %v", err)
	}
	lits := make([]byte, (h.literals+3)&^3)
	st := h.litState
	for i := 0; i < len(lits); i += 4 {
		if err := in.flush(); err != nil {
			return out, 0, fmt.Errorf("literals: %v", err)
		}
		for j := 0; j < 4; j++ {
			e := litT[st[j]]
			v, err := in.pull(int(e.k))
			if err != nil {
				return out, 0, fmt.Errorf("literal %d: %v", i+j, err)
			}
			lits[i+j] = e.symbol
			st[j] = int(e.delta) + int(v)
			if st[j] < 0 || st[j] >= lzfseLitStates {
				return out, 0, errLZ
			}
		}
	}
	// The literal, match and distance triples.
	lmdStart := h.headerSize + h.litPayload
	in, err = newFSEIn(src[lmdStart:], h.lmdPayload, h.lmdBits)
	if err != nil {
		return out, 0, fmt.Errorf("matches: %v", err)
	}
	value := func(t []fseEntry, state *int, n int) (int, error) {
		e := t[*state]
		v, err := in.pull(int(e.k) + int(e.vbits))
		if err != nil {
			return 0, err
		}
		*state = int(e.delta) + int(v>>e.vbits)
		if *state < 0 || *state >= n {
			return 0, errLZ
		}
		return int(e.vbase) + int(v&(1<<e.vbits-1)), nil
	}
	ls, ms, ds := h.lState, h.mState, h.dState
	start := len(out)
	litPos, d := 0, 0
	for i := 0; i < h.matches; i++ {
		if err := in.flush(); err != nil {
			return out, 0, err
		}
		l, err := value(lT, &ls, lzfseLStates)
		if err != nil {
			return out, 0, err
		}
		m, err := value(mT, &ms, lzfseMStates)
		if err != nil {
			return out, 0, err
		}
		nd, err := value(dT, &ds, lzfseDStates)
		if err != nil {
			return out, 0, err
		}
		if nd != 0 {
			d = nd
		}
		if litPos+l > len(lits) || len(out)-start+l+m > h.rawBytes {
			return out, 0, fmt.Errorf("match %d (%d literals, %d bytes at %d) is past the block's end", i, l, m, d)
		}
		out = append(out, lits[litPos:litPos+l]...)
		litPos += l
		if m > 0 {
			if d <= 0 || d > len(out) {
				return out, 0, errLZ
			}
			for k := 0; k < m; k++ {
				out = append(out, out[len(out)-d])
			}
		}
	}
	if len(out)-start != h.rawBytes {
		return out, 0, fmt.Errorf("a block gave %d bytes, its header says %d", len(out)-start, h.rawBytes)
	}
	return out, h.headerSize + h.litPayload + h.lmdPayload, nil
}

// lzfseDecode decodes an LZFSE stream, writing at most limit bytes.
func lzfseDecode(src []byte, limit int) ([]byte, error) {
	le := binary.LittleEndian
	out := make([]byte, 0, min(limit, 16<<20))
	for i := 0; ; {
		if i+4 > len(src) {
			return out, errors.New("the stream ends without its end marker")
		}
		switch string(src[i : i+4]) {
		case "bvx$":
			return out, nil
		case "bvx-":
			if i+8 > len(src) {
				return out, errLZ
			}
			n := int(le.Uint32(src[i+4:]))
			if i+8+n > len(src) || len(out)+n > limit {
				return out, errLZ
			}
			out = append(out, src[i+8:i+8+n]...)
			i += 8 + n
		case "bvxn":
			if i+12 > len(src) {
				return out, errLZ
			}
			raw, n := int(le.Uint32(src[i+4:])), int(le.Uint32(src[i+8:]))
			if i+12+n > len(src) || len(out)+raw > limit {
				return out, errLZ
			}
			b, err := lzvnDecode(src[i+12:i+12+n], raw)
			if err != nil {
				return out, err
			}
			if len(b) != raw {
				return out, fmt.Errorf("an LZVN block gave %d bytes, its header says %d", len(b), raw)
			}
			out = append(out, b...)
			i += 12 + n
		case "bvx1", "bvx2":
			var used int
			var err error
			out, used, err = lzfseBlock(src[i:], src[i+3] == '2', out, limit)
			if err != nil {
				return out, err
			}
			i += used
		default:
			return out, fmt.Errorf("no block magic at byte %d", i)
		}
	}
}
