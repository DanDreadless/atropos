package imagefs

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
)

// VHDX log replay, from [MS-VHDX] 2.3 ("Log"). Windows writes changes to a
// VHDX's block table and metadata first to a circular log in the file and
// only then in place; a file copied before the second step (from a host
// that crashed, or was imaged live) holds them only in its log, and its
// header names the log as in use. The disk such a file holds is the one
// after the log is replayed. Atropos never writes to evidence, so the log
// is applied in memory: a vhdxReplayed reads as the file would after the
// replay, and the file is left as it was.

const (
	vhdxLogSector = 4096
	// maxVHDXLog bounds the log read into memory. Hyper-V's is 1 MiB.
	maxVHDXLog = 64 << 20
	// maxVHDXFile bounds the offsets a log may write at.
	maxVHDXFile = 1 << 46
)

// vhdxEntry is a valid log entry.
type vhdxEntry struct {
	off    int64 // within the log
	length int64
	seq    uint64
	tail   int64
	last   int64 // LastFileOffset
	flush  int64 // FlushedFileOffset
	writes []vhdxLogWrite
}

type vhdxLogWrite struct {
	at   int64
	data []byte // a sector, or nil for zeros
	zero int64
}

// vhdxReplayed is a VHDX file as it reads after its log is replayed.
type vhdxReplayed struct {
	r       io.ReaderAt
	size    int64 // of the file
	end     int64 // of the file after the replay
	sectors map[int64][]byte
	zeros   [][2]int64
}

func (o *vhdxReplayed) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative offset")
	}
	done := 0
	for done < len(p) {
		at := off + int64(done)
		if at >= o.end {
			return done, io.EOF
		}
		sector := at &^ (vhdxLogSector - 1)
		n := min(int64(len(p)-done), sector+vhdxLogSector-at, o.end-at)
		dst := p[done : done+int(n)]
		switch s, ok := o.sectors[sector]; {
		case ok:
			copy(dst, s[at-sector:])
		case o.zeroed(at):
			clear(dst)
		case at >= o.size:
			clear(dst) // the file as the log made it longer
		default:
			if at+n > o.size {
				clear(dst[o.size-at:])
				dst = dst[:o.size-at]
			}
			if _, err := o.r.ReadAt(dst, at); err != nil && err != io.EOF {
				return done, err
			}
		}
		done += int(n)
	}
	return done, nil
}

func (o *vhdxReplayed) zeroed(at int64) bool {
	for _, z := range o.zeros {
		if at >= z[0] && at < z[1] {
			return true
		}
	}
	return false
}

// vhdxLog replays the log that the header h names, if it names one. It
// gives the file as read after the replay (r itself when there is nothing
// to replay) and what was done, for Describe ("" when the log is not in
// use). A log that cannot be read leaves r as it is, and says so.
func vhdxLog(r io.ReaderAt, size int64, h []byte) (io.ReaderAt, string) {
	le := binary.LittleEndian
	var id [16]byte
	copy(id[:], h[48:64])
	if id == [16]byte{} {
		return r, ""
	}
	notRead := func(why string) (io.ReaderAt, string) {
		return r, " whose log, which holds changes not yet written into the file, could not be read (" + why + "), so its last changes may be missing"
	}
	length, offset := int64(le.Uint32(h[68:])), int64(le.Uint64(h[72:]))
	switch {
	case length < 1<<20 || length%(1<<20) != 0 || offset < 1<<20 || offset%(1<<20) != 0:
		return notRead("its place in the file is not credible")
	case length > maxVHDXLog:
		return notRead(fmt.Sprintf("it is larger than %d MiB", maxVHDXLog>>20))
	case offset+length > size:
		return notRead("the file ends before it does")
	}
	log, err := readFull(r, offset, int(length))
	if err != nil {
		return notRead(err.Error())
	}
	active, err := vhdxActive(log, id)
	if err != nil {
		return notRead(err.Error())
	}
	if len(active) == 0 {
		return r, " whose header says its log is in use, though the log holds no complete entry, so there was nothing to apply"
	}
	o := &vhdxReplayed{r: r, size: size, end: max(size, active[len(active)-1].last), sectors: map[int64][]byte{}}
	for _, e := range active {
		for _, w := range e.writes {
			if w.data == nil {
				// Zeros replace what an earlier entry wrote there.
				for s := range o.sectors {
					if s >= w.at && s < w.at+w.zero {
						delete(o.sectors, s)
					}
				}
				o.zeros = append(o.zeros, [2]int64{w.at, w.at + w.zero})
				o.end = max(o.end, w.at+w.zero)
				continue
			}
			o.sectors[w.at] = w.data
			o.end = max(o.end, w.at+vhdxLogSector)
		}
	}
	what := fmt.Sprintf(" whose log held changes not yet written into the file: its %d entr%s (sequence %d to %d) applied as the disk is read, the file itself unchanged",
		len(active), map[bool]string{true: "y", false: "ies"}[len(active) == 1], active[0].seq, active[len(active)-1].seq)
	if f := active[len(active)-1].flush; f > size {
		what += fmt.Sprintf("; the file is %d bytes, though the log says it held %d when last written, so it may be cut short", size, f)
	}
	return o, what
}

// vhdxActive finds the active sequence of a log: of the runs of valid
// entries with consecutive sequence numbers, the one whose last entry (its
// head) has the highest sequence number, from the entry that the head
// names as its tail. Entries before the tail were already written into the
// file. A run whose tail is not in it is not complete, and not used.
func vhdxActive(log []byte, id [16]byte) ([]vhdxEntry, error) {
	L := int64(len(log))
	// A hostile log could make every sector the start of a long entry that
	// fails only its checksum; this bounds the bytes checksummed.
	budget := 8 * L
	var best []vhdxEntry
	for pos := int64(0); pos < L; {
		e, ok := vhdxLogEntry(log, pos, id, &budget)
		if budget < 0 {
			return nil, fmt.Errorf("too many entries that are nearly valid")
		}
		if !ok {
			pos += vhdxLogSector
			continue
		}
		run := []vhdxEntry{e}
		used := e.length
		for next := (pos + e.length) % L; used < L; {
			n, ok := vhdxLogEntry(log, next, id, &budget)
			if !ok || n.seq != run[len(run)-1].seq+1 || used+n.length > L {
				break
			}
			run = append(run, n)
			used += n.length
			next = (next + n.length) % L
		}
		head := run[len(run)-1]
		for i := range run {
			if run[i].off == head.tail && (best == nil || head.seq > best[len(best)-1].seq) {
				best = run[i:]
				break
			}
		}
		// The entries after the first in this run start runs that are part
		// of it; carry on after those that do not wrap around the log.
		for _, x := range run {
			if x.off < pos {
				break
			}
			pos = x.off + x.length
		}
	}
	return best, nil
}

// vhdxLogEntry reads the entry at off in the log, if a valid one starts
// there: its header, descriptors and data sectors all consistent with one
// another and the log, and its checksum right. It may carry on from the
// log's start past its end.
func vhdxLogEntry(log []byte, off int64, id [16]byte, budget *int64) (vhdxEntry, bool) {
	le := binary.LittleEndian
	L := int64(len(log))
	at := func(o int64) []byte { // a sector of the entry
		s := (off + o) % L
		return log[s : s+vhdxLogSector]
	}
	h := at(0)
	if string(h[:4]) != "loge" || !bytes.Equal(h[32:48], id[:]) {
		return vhdxEntry{}, false
	}
	e := vhdxEntry{off: off, length: int64(le.Uint32(h[8:])), tail: int64(le.Uint32(h[12:])), seq: le.Uint64(h[16:]),
		flush: int64(le.Uint64(h[48:])), last: int64(le.Uint64(h[56:]))}
	count := int64(le.Uint32(h[24:]))
	if e.length < vhdxLogSector || e.length%vhdxLogSector != 0 || e.length > L || e.tail%vhdxLogSector != 0 || e.tail >= L ||
		count > (e.length/vhdxLogSector)*(vhdxLogSector/32) || e.last < 0 || e.last > maxVHDXFile {
		return vhdxEntry{}, false
	}
	descSectors := (64 + 32*count + vhdxLogSector - 1) / vhdxLogSector
	if descSectors*vhdxLogSector > e.length {
		return vhdxEntry{}, false
	}
	desc := func(i int64) []byte {
		o := 64 + 32*i
		return at(o / vhdxLogSector * vhdxLogSector)[o%vhdxLogSector:][:32]
	}
	data := int64(0)
	for i := int64(0); i < count; i++ {
		d := desc(i)
		fo := int64(le.Uint64(d[16:]))
		if le.Uint64(d[24:]) != e.seq || fo < 0 || fo%vhdxLogSector != 0 || fo > maxVHDXFile {
			return vhdxEntry{}, false
		}
		switch string(d[:4]) {
		case "zero":
			n := int64(le.Uint64(d[8:]))
			if n <= 0 || n%vhdxLogSector != 0 || n > maxVHDXFile {
				return vhdxEntry{}, false
			}
			e.writes = append(e.writes, vhdxLogWrite{at: fo, zero: n})
		case "desc":
			if (descSectors+data+1)*vhdxLogSector > e.length {
				return vhdxEntry{}, false
			}
			s := at((descSectors + data) * vhdxLogSector)
			if string(s[:4]) != "data" || le.Uint32(s[4:]) != uint32(e.seq>>32) || le.Uint32(s[4092:]) != uint32(e.seq) {
				return vhdxEntry{}, false
			}
			sector := make([]byte, vhdxLogSector)
			copy(sector, d[8:16])
			copy(sector[8:], s[8:4092])
			copy(sector[4092:], d[4:8])
			e.writes = append(e.writes, vhdxLogWrite{at: fo, data: sector})
			data++
		default:
			return vhdxEntry{}, false
		}
	}
	*budget -= e.length
	if *budget < 0 {
		return vhdxEntry{}, false
	}
	whole := make([]byte, 0, e.length)
	for o := int64(0); o < e.length; o += vhdxLogSector {
		whole = append(whole, at(o)...)
	}
	sum := le.Uint32(whole[4:])
	le.PutUint32(whole[4:], 0)
	if crc32.Checksum(whole, crc32c) != sum {
		return vhdxEntry{}, false
	}
	return e, true
}
