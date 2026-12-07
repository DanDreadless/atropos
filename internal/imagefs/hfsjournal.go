package imagefs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// The HFS+ journal (Mac OS X 10.2 on, the default from 10.3): a circular
// buffer of transactions, each a block list header naming the volume's
// blocks it holds new copies of, then those copies. The journal info block
// (named in the volume header) gives where the journal is; the journal
// header gives the oldest transaction not yet written in place (start)
// and where the next will go (end). Both are in the byte order of the Mac
// that wrote them, which the header's endian field shows. Block numbers
// are in units of the journal header's size (the disk's sector size).
//
// A volume imaged while mounted, or after a crash, can have transactions
// between start and end: macOS writes them in place at the next mount, and
// they are put in place here too (in memory), as for ext. Every block list
// left in the buffer, applied or not, holds earlier copies of catalog
// nodes: they are read for the names of deleted files.

const (
	hfsJournalMagic  = 0x4a4e4c78
	hfsJournalEndian = 0x12345678
	hfsMaxJournal    = 1 << 30
	hfsMaxReplay     = 256 << 20
)

type hfsJournal struct {
	r       io.ReaderAt // the volume, unreplayed
	off     int64       // where the journal is on the volume
	size    int64
	unit    int64 // jhdr_size: the header's size and the unit of block numbers
	blhdr   int64
	start   int64
	end     int64
	order   binary.ByteOrder
	pending int // block lists between start and end
}

// hfsChecksum is the journal's checksum of a header, its own field zeroed.
func hfsChecksum(b []byte) uint32 {
	var c int32
	for _, x := range b {
		c = (c << 8) ^ (c + int32(x))
	}
	return uint32(^c)
}

func (f *hfsFS) openJournal() {
	if f.wrapped {
		f.replayNote = "its journal is not read: block numbers in a journal inside an HFS wrapper count from the wrapper"
		return
	}
	jib, err := readAt(f.raw, int64(f.jib)*f.block, 52)
	if err != nil {
		f.replayNote = fmt.Sprintf("its journal info block could not be read (%v)", err)
		return
	}
	be := binary.BigEndian
	flags := be.Uint32(jib)
	if flags&1 == 0 {
		f.replayNote = "its journal is on another device, which is not in this image: the newest changes may be missing"
		return
	}
	j := &hfsJournal{r: f.raw, off: int64(be.Uint64(jib[36:])), size: int64(be.Uint64(jib[44:]))}
	if j.size < 4096 || j.size > hfsMaxJournal || j.off <= 0 || j.off+j.size > f.size {
		f.replayNote = "its journal info block gives a journal outside the volume"
		return
	}
	h, err := readAt(f.raw, j.off, 44)
	if err != nil {
		f.replayNote = fmt.Sprintf("its journal header could not be read (%v)", err)
		return
	}
	switch {
	case binary.LittleEndian.Uint32(h) == hfsJournalMagic && binary.LittleEndian.Uint32(h[4:]) == hfsJournalEndian:
		j.order = binary.LittleEndian
	case be.Uint32(h) == hfsJournalMagic && be.Uint32(h[4:]) == hfsJournalEndian:
		j.order = be
	default:
		f.replayNote = "its journal header has no JNLx mark"
		return
	}
	o := j.order
	j.start, j.end = int64(o.Uint64(h[8:])), int64(o.Uint64(h[16:]))
	j.blhdr, j.unit = int64(o.Uint32(h[32:])), int64(o.Uint32(h[40:]))
	if js := int64(o.Uint64(h[24:])); js != j.size {
		j.size = min(j.size, js)
	}
	if j.unit < 512 || j.unit > 65536 || j.unit&(j.unit-1) != 0 || j.blhdr < j.unit || j.blhdr > 1<<20 ||
		j.start < j.unit || j.start >= j.size || j.end < j.unit || j.end >= j.size {
		f.replayNote = "its journal header is damaged"
		return
	}
	f.journal = j
	if j.start == j.end {
		return
	}
	over := map[int64][]byte{}
	held := int64(0)
	at := j.start
	for n := 0; at != j.end; n++ {
		bl, ok := j.blockList(at)
		if !ok || n > 1<<16 {
			f.replayNote = fmt.Sprintf("its journal has changes not yet written in place, and the block list at byte %d of it is damaged: %d were put in place, the rest are missing", at, j.pending)
			break
		}
		for _, b := range bl.blocks {
			if held += b.size; held > hfsMaxReplay {
				break
			}
			data, err := j.read(b.at, b.size)
			if err != nil {
				continue
			}
			for i := int64(0); i < b.size; i += j.unit {
				over[b.vol/j.unit+i/j.unit] = data[i : i+j.unit]
			}
		}
		j.pending++
		if held > hfsMaxReplay {
			f.replayNote = fmt.Sprintf("its journal has more changes not yet written in place than Atropos holds in memory (%d MiB): %d block lists were put in place, the rest are missing", hfsMaxReplay>>20, j.pending)
			break
		}
		at = j.wrap(at + bl.used)
	}
	if len(over) > 0 {
		f.r = &hfsReplayed{r: f.raw, unit: j.unit, m: over}
		if f.replayNote == "" {
			f.replayNote = fmt.Sprintf("its journal held %d block lists not yet written in place, which were put in place as macOS does when it mounts the volume", j.pending)
		}
	}
}

// wrap keeps an offset in the journal's circular buffer, which runs from
// the end of the header to the journal's end.
func (j *hfsJournal) wrap(at int64) int64 {
	if at >= j.size {
		at = j.unit + (at - j.size)
	}
	return at
}

// read reads n bytes from the journal at an offset, across its end.
func (j *hfsJournal) read(at, n int64) ([]byte, error) {
	if n < 0 || n > 1<<24 {
		return nil, errors.New("block too large")
	}
	out := make([]byte, n)
	done := int64(0)
	for done < n {
		at = j.wrap(at)
		k := min(n-done, j.size-at)
		if _, err := j.r.ReadAt(out[done:done+k], j.off+at); err != nil {
			return nil, err
		}
		done += k
		at += k
	}
	return out, nil
}

type hfsJBlock struct {
	vol  int64 // where on the volume
	at   int64 // where its copy is in the journal
	size int64
}

type hfsBlockList struct {
	used   int64
	blocks []hfsJBlock
}

// blockList reads and checks the block list header at an offset.
func (j *hfsJournal) blockList(at int64) (hfsBlockList, bool) {
	h, err := j.read(at, 32)
	if err != nil {
		return hfsBlockList{}, false
	}
	o := j.order
	maxBlocks, num := int64(o.Uint16(h)), int64(o.Uint16(h[2:]))
	used, sum := int64(o.Uint32(h[4:])), o.Uint32(h[8:])
	if num < 1 || num > maxBlocks || 16+16*num > j.blhdr || used < j.blhdr || used > j.size-j.unit {
		return hfsBlockList{}, false
	}
	c := append([]byte(nil), h...)
	clear(c[8:12])
	if hfsChecksum(c) != sum {
		return hfsBlockList{}, false
	}
	b, err := j.read(at, j.blhdr)
	if err != nil {
		return hfsBlockList{}, false
	}
	bl := hfsBlockList{used: used}
	pos := at + j.blhdr
	total := j.blhdr
	for i := int64(1); i < num; i++ {
		e := b[16*(i+1):] // binfo[0] is the header's own; the blocks follow
		bnum, size := o.Uint64(e), int64(o.Uint32(e[8:]))
		if size <= 0 || size%j.unit != 0 || size > 1<<20 {
			return hfsBlockList{}, false
		}
		total += size
		if total > used {
			return hfsBlockList{}, false
		}
		if bnum != ^uint64(0) && bnum < 1<<50 {
			bl.blocks = append(bl.blocks, hfsJBlock{vol: int64(bnum) * j.unit, at: pos, size: size})
		}
		pos += size
	}
	if total != used {
		return hfsBlockList{}, false
	}
	return bl, true
}

// lists calls fn for every block list found in the journal's buffer,
// applied or not, in the buffer's order.
func (j *hfsJournal) lists(fn func(at int64, bl hfsBlockList)) {
	buf := make([]byte, 1<<20)
	for base := j.unit; base < j.size; base += int64(len(buf)) {
		n := min(int64(len(buf)), j.size-base)
		if _, err := j.r.ReadAt(buf[:n], j.off+base); err != nil {
			return
		}
		for p := int64(0); p+32 <= n; p += j.unit {
			o := j.order
			if num, maxBlocks := o.Uint16(buf[p+2:]), o.Uint16(buf[p:]); num == 0 || num > maxBlocks {
				continue
			}
			if bl, ok := j.blockList(base + p); ok {
				fn(base+p, bl)
			}
		}
	}
}

// hfsReplayed is a volume with the journal's pending blocks in place.
type hfsReplayed struct {
	r    io.ReaderAt
	unit int64
	m    map[int64][]byte
}

func (v *hfsReplayed) ReadAt(p []byte, off int64) (int, error) {
	done := 0
	for done < len(p) {
		at := off + int64(done)
		u, in := at/v.unit, at%v.unit
		n := int(min(int64(len(p)-done), v.unit-in))
		if b, ok := v.m[u]; ok {
			copy(p[done:done+n], b[in:])
			done += n
			continue
		}
		k, err := v.r.ReadAt(p[done:done+n], at)
		done += k
		if err != nil {
			return done, err
		}
	}
	return done, nil
}
