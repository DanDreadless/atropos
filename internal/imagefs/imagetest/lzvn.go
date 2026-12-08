package imagetest

import "encoding/binary"

// LZVN compresses data as LZVN, greedily, using every form of opcode: runs
// of literals, matches at small, medium and large distances, matches at
// the previous distance with and without literals before them, and long
// matches continued at the same distance. It is for tests: the decoder is
// checked against data Apple's own encoder made as well.
func LZVN(src []byte) []byte {
	var out []byte
	prevD := 0
	lit := 0
	flushTo := func(keep, i int) {
		// Emit literals until at most keep remain before i.
		for i-lit > keep {
			n := min(i-lit-keep, 271)
			if n < 16 {
				out = append(out, 0xE0|byte(n))
			} else {
				out = append(out, 0xE0, byte(n-16))
			}
			out = append(out, src[lit:lit+n]...)
			lit += n
		}
	}
	// maxM is how long a match a distance opcode can give with l literals:
	// the opcode table has other uses for the rest.
	maxM := [4]int{10, 8, 6, 4}
	for i := 0; i < len(src); {
		d, m := lzvnFind(src, i, prevD)
		if m < 3 {
			i++
			continue
		}
		l := min(i-lit, 3)
		flushTo(l, i)
		switch {
		case d == prevD && l == 0:
			// Only the match, at the previous distance.
		case d == prevD:
			// Literals, then a match at the previous distance.
			k := min(m, maxM[l])
			out = append(out, byte(l<<6|(k-3)<<3|6))
			out = append(out, src[lit:lit+l]...)
			lit += l
			i += k
			m -= k
		case d < 1536:
			k := min(m, maxM[l])
			out = append(out, byte(l<<6|(k-3)<<3|d>>8), byte(d))
			out = append(out, src[lit:lit+l]...)
			lit += l
			i += k
			m -= k
		case d < 16384:
			k := min(m, 34)
			out = append(out, 0xA0|byte(l<<3)|byte((k-3)>>2), byte((k-3)&3)|byte(d&0x3F)<<2, byte(d>>6))
			out = append(out, src[lit:lit+l]...)
			lit += l
			i += k
			m -= k
		default:
			k := min(m, maxM[l])
			out = append(out, byte(l<<6|(k-3)<<3|7))
			out = binary.LittleEndian.AppendUint16(out, uint16(d))
			out = append(out, src[lit:lit+l]...)
			lit += l
			i += k
			m -= k
		}
		prevD = d
		for m > 0 { // the rest of the match, at the same distance
			k := min(m, 271)
			if k < 16 {
				out = append(out, 0xF0|byte(k))
			} else {
				out = append(out, 0xF0, byte(k-16))
			}
			i += k
			m -= k
		}
		lit = i
		if len(out)%97 == 0 {
			out = append(out, 0x0E) // a no-operation now and then
		}
	}
	flushTo(0, len(src))
	return append(out, 0x06, 0, 0, 0, 0, 0, 0, 0)
}

// lzvnFind finds the longest earlier match for src[i:], preferring the
// previous distance and looking back up to 65535 bytes.
func lzvnFind(src []byte, i, prevD int) (int, int) {
	length := func(d int) int {
		n := 0
		for i+n < len(src) && src[i+n] == src[i+n-d] && n < 1000 {
			n++
		}
		return n
	}
	bestD, bestM := 0, 0
	if prevD > 0 && prevD <= i {
		bestD, bestM = prevD, length(prevD)
	}
	if bestM >= 8 {
		return bestD, bestM
	}
	for d := 1; d <= min(i, 65535); d++ {
		if src[i] != src[i-d] {
			continue
		}
		if n := length(d); n > bestM+1 {
			bestD, bestM = d, n
		}
		if d > 256 && d < 60000 && bestM >= 3 {
			d += 7 // keep the search quick; tests need no better
		}
	}
	return bestD, bestM
}

// LZFSEStream wraps data in an LZFSE stream: stored blocks and LZVN blocks
// alternately, then the end marker.
func LZFSEStream(src []byte) []byte {
	le := binary.LittleEndian
	var out []byte
	for i, part := 0, 0; i < len(src); part++ {
		n := min(len(src)-i, 5000)
		chunk := src[i : i+n]
		if part%2 == 0 {
			out = append(out, "bvx-"...)
			out = le.AppendUint32(out, uint32(n))
			out = append(out, chunk...)
		} else {
			z := LZVN(chunk)
			out = append(out, "bvxn"...)
			out = le.AppendUint32(out, uint32(n))
			out = le.AppendUint32(out, uint32(len(z)))
			out = append(out, z...)
		}
		i += n
	}
	return append(out, "bvx$"...)
}

// LZVNResourceFork lays out a resource fork as decmpfs method 8 keeps
// one: a table of chunk offsets, then each 64 KiB chunk compressed, the
// first stored as it is (after an 06) to cover that form too.
func LZVNResourceFork(data []byte) []byte {
	var chunks [][]byte
	for i := 0; i < len(data); i += 65536 {
		c := data[i:min(len(data), i+65536)]
		if i == 0 {
			chunks = append(chunks, append([]byte{0x06}, c...))
		} else {
			chunks = append(chunks, LZVN(c))
		}
	}
	le := binary.LittleEndian
	off := 4 * (len(chunks) + 1)
	var out []byte
	for _, c := range chunks {
		out = le.AppendUint32(out, uint32(off))
		off += len(c)
	}
	out = le.AppendUint32(out, uint32(off))
	for _, c := range chunks {
		out = append(out, c...)
	}
	return out
}
