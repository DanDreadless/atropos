package imagefs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// The ext3 and ext4 journal (jbd2). Written from the kernel's
// Documentation/filesystems/ext4/journal.rst and include/linux/jbd2.h.
//
// The journal is a ring of blocks in a file of its own (inode 8, usually).
// Each transaction is one or more descriptor blocks, each followed by the
// blocks it lists (whole copies of file system blocks: inode tables,
// directories, bitmaps), then a commit block with the time it was
// committed. Revoke blocks cancel earlier copies of a block. Everything in
// the journal is big-endian.
//
// Two uses. A volume imaged while mounted, or not unmounted cleanly, says
// its journal needs recovery: the newest committed changes are in the
// journal and not yet in place. They are replayed here, in memory, as the
// kernel would on mounting; the image is not changed. And every committed
// transaction still in the ring, replayed or long since written back, is a
// dated copy of the blocks it held: the inode copies among them say what a
// file's inode held at that moment (ReadExtJournal).
//
// Not done: checksums are not verified (a transaction counts when a commit
// block with its sequence number follows), fast commits (ext4's
// fast_commit feature) are not replayed, and an external journal device is
// named only.

const (
	jbdMagic      = 0xC03B3998
	jbdDescriptor = 1
	jbdCommit     = 2
	jbdSuperV1    = 3
	jbdSuperV2    = 4
	jbdRevoke     = 5

	jbdIncompatRevoke = 0x1
	jbdIncompat64Bit  = 0x2
	jbdIncompatAsync  = 0x4
	jbdIncompatCsumV2 = 0x8
	jbdIncompatCsumV3 = 0x10
	jbdIncompatFast   = 0x20

	jbdTagEscape   = 0x1
	jbdTagSameUUID = 0x2
	jbdTagLast     = 0x8

	jbdMaxBlocks = 1 << 24 // 64 GB of journal at 4 KB a block
)

type jbd2 struct {
	r        io.ReaderAt // the volume, never a replayed view of it
	block    int64
	maxLen   uint32
	first    uint32
	seq      uint32
	start    uint32
	compat   uint32
	incompat uint32
	version  int
	runs     []extRun // the journal file's blocks on the volume
}

// jbdTag is one block a transaction holds: the file system block it is a
// copy of, and where in the journal the copy is.
type jbdTag struct {
	fsBlock uint64
	at      uint32
	escaped bool
}

type jbdTrans struct {
	seq     uint32
	commit  ExtTime
	tags    []jbdTag
	revokes []uint64
	done    bool // a commit block with this sequence was found
}

// openJournal reads the journal superblock of an internal journal.
func (f *extFS) openJournal() (*jbd2, error) {
	if f.journalInum == 0 {
		if f.journalDev != 0 {
			return nil, errors.New("the journal is on a separate device, which is not read")
		}
		return nil, errors.New("the volume has no journal")
	}
	in, err := f.inode(f.journalInum)
	if err != nil {
		return nil, fmt.Errorf("journal inode: %v", err)
	}
	runs, err := f.runs(in)
	if err != nil {
		return nil, fmt.Errorf("journal inode: %v", err)
	}
	j := &jbd2{r: f.raw, block: f.block, runs: runs}
	b, err := j.read(0)
	if err != nil {
		return nil, err
	}
	be := binary.BigEndian
	if be.Uint32(b) != jbdMagic {
		return nil, errors.New("the journal has no jbd2 superblock")
	}
	switch be.Uint32(b[4:]) {
	case jbdSuperV1:
		j.version = 1
	case jbdSuperV2:
		j.version = 2
		j.compat, j.incompat = be.Uint32(b[0x24:]), be.Uint32(b[0x28:])
	default:
		return nil, errors.New("the journal superblock is of an unknown type")
	}
	if bs := be.Uint32(b[0xC:]); int64(bs) != f.block {
		return nil, fmt.Errorf("the journal's block size, %d, is not the volume's", bs)
	}
	j.maxLen, j.first, j.seq, j.start = be.Uint32(b[0x10:]), be.Uint32(b[0x14:]), be.Uint32(b[0x18:]), be.Uint32(b[0x1C:])
	have := uint64((in.size + f.block - 1) / f.block)
	if j.maxLen > jbdMaxBlocks || uint64(j.maxLen) > have || j.first == 0 || j.first >= j.maxLen || j.start >= j.maxLen {
		return nil, errors.New("the journal superblock gives an impossible size or start")
	}
	return j, nil
}

// read returns journal block n.
func (j *jbd2) read(n uint32) ([]byte, error) {
	off, ok := j.where(n)
	if !ok {
		return nil, fmt.Errorf("journal block %d is not mapped", n)
	}
	return readAt(j.r, off, int(j.block))
}

// where returns the volume offset of journal block n.
func (j *jbd2) where(n uint32) (int64, bool) {
	i := sort.Search(len(j.runs), func(i int) bool { return j.runs[i].logical+j.runs[i].count > uint64(n) })
	if i == len(j.runs) || j.runs[i].logical > uint64(n) || j.runs[i].zero {
		return 0, false
	}
	r := j.runs[i]
	return int64(r.physical+uint64(n)-r.logical) * j.block, true
}

func (j *jbd2) next(n uint32) uint32 {
	if n+1 >= j.maxLen {
		return j.first
	}
	return n + 1
}

func (j *jbd2) is64() bool { return j.incompat&jbdIncompat64Bit != 0 }

func (j *jbd2) tagSize() int {
	if j.incompat&jbdIncompatCsumV3 != 0 {
		return 16
	}
	n := 12
	if j.incompat&jbdIncompatCsumV2 != 0 {
		n += 2
	}
	if !j.is64() {
		n -= 4
	}
	return n
}

// tags reads a descriptor block's list. The blocks it lists follow it.
func (j *jbd2) tags(b []byte, at uint32) []jbdTag {
	be := binary.BigEndian
	end := len(b)
	if j.incompat&(jbdIncompatCsumV2|jbdIncompatCsumV3) != 0 {
		end -= 4 // the block's own checksum
	}
	size := j.tagSize()
	var out []jbdTag
	pos := at
	for p := 12; p+size <= end; {
		t := b[p:]
		var blk uint64
		var flags uint32
		if j.incompat&jbdIncompatCsumV3 != 0 {
			blk, flags = uint64(be.Uint32(t)), be.Uint32(t[4:])
			if j.is64() {
				blk |= uint64(be.Uint32(t[8:])) << 32
			}
		} else {
			blk, flags = uint64(be.Uint32(t)), uint32(be.Uint16(t[6:]))
			if j.is64() {
				blk |= uint64(be.Uint32(t[8:])) << 32
			}
		}
		pos = j.next(pos)
		out = append(out, jbdTag{fsBlock: blk, at: pos, escaped: flags&jbdTagEscape != 0})
		p += size
		if flags&jbdTagSameUUID == 0 {
			p += 16
		}
		if flags&jbdTagLast != 0 || len(out) > int(j.maxLen) {
			break
		}
	}
	return out
}

func (j *jbd2) revokes(b []byte) []uint64 {
	be := binary.BigEndian
	n := int(be.Uint32(b[12:]))
	if n > len(b) {
		n = len(b)
	}
	size := 4
	if j.is64() {
		size = 8
	}
	var out []uint64
	for p := 16; p+size <= n; p += size {
		if size == 8 {
			out = append(out, be.Uint64(b[p:]))
		} else {
			out = append(out, uint64(be.Uint32(b[p:])))
		}
	}
	return out
}

func commitTime(b []byte) ExtTime {
	be := binary.BigEndian
	sec, nsec := be.Uint64(b[0x30:]), be.Uint32(b[0x38:])
	if sec == 0 || sec > 1<<40 || nsec >= 1e9 {
		return ExtTime{}
	}
	return ExtTime{T: time.Unix(int64(sec), int64(nsec)).UTC(), Valid: true}
}

// header returns a block's type and sequence when it is a journal block.
func header(b []byte) (typ, seq uint32, ok bool) {
	be := binary.BigEndian
	if len(b) < 64 || be.Uint32(b) != jbdMagic {
		return 0, 0, false
	}
	return be.Uint32(b[4:]), be.Uint32(b[8:]), true
}

// recovery follows the log from its start as the kernel does on mounting,
// and returns the committed transactions that still need replaying.
func (j *jbd2) recovery() ([]*jbdTrans, error) {
	if j.start == 0 {
		return nil, nil
	}
	var out []*jbdTrans
	var cur *jbdTrans
	pos, seq := j.start, j.seq
	for steps := uint32(0); steps <= j.maxLen; steps++ {
		b, err := j.read(pos)
		if err != nil {
			return out, err
		}
		typ, s, ok := header(b)
		if !ok || s != seq {
			break
		}
		if cur == nil {
			cur = &jbdTrans{seq: seq}
		}
		switch typ {
		case jbdDescriptor:
			t := j.tags(b, pos)
			cur.tags = append(cur.tags, t...)
			if len(t) > 0 {
				pos = t[len(t)-1].at
				steps += uint32(len(t))
			}
		case jbdRevoke:
			cur.revokes = append(cur.revokes, j.revokes(b)...)
		case jbdCommit:
			cur.commit, cur.done = commitTime(b), true
			out = append(out, cur)
			cur = nil
			seq++
		default:
			steps = j.maxLen
		}
		pos = j.next(pos)
	}
	return out, nil
}

// replayMap gives, for each file system block the committed transactions
// rewrite, where its newest copy is, honouring revokes: a block revoked by
// a transaction is not replayed from that transaction or any before it.
func replayMap(ts []*jbdTrans) map[uint64]jbdTag {
	revoked := map[uint64]uint32{}
	for _, t := range ts {
		for _, b := range t.revokes {
			if s, ok := revoked[b]; !ok || int32(t.seq-s) > 0 {
				revoked[b] = t.seq
			}
		}
	}
	m := map[uint64]jbdTag{}
	for _, t := range ts {
		for _, g := range t.tags {
			if s, ok := revoked[g.fsBlock]; ok && int32(t.seq-s) <= 0 {
				continue
			}
			m[g.fsBlock] = g
		}
	}
	return m
}

// copyOf returns a tag's block as it was, undoing the escape that keeps a
// copy that starts with the journal's magic number from looking like a
// journal block.
func (j *jbd2) copyOf(t jbdTag) ([]byte, error) {
	b, err := j.read(t.at)
	if err != nil {
		return nil, err
	}
	if t.escaped {
		binary.BigEndian.PutUint32(b, jbdMagic)
	}
	return b, nil
}

// replayed is a volume seen with the journal's changes put in place.
type replayed struct {
	r     io.ReaderAt
	j     *jbd2
	block int64
	m     map[uint64]jbdTag
}

func (v *replayed) ReadAt(p []byte, off int64) (int, error) {
	done := 0
	for done < len(p) {
		at := off + int64(done)
		blk, in := uint64(at/v.block), at%v.block
		n := int(min(int64(len(p)-done), v.block-in))
		if t, ok := v.m[blk]; ok {
			b, err := v.j.copyOf(t)
			if err != nil {
				return done, err
			}
			copy(p[done:done+n], b[in:])
		} else {
			k, err := v.r.ReadAt(p[done:done+n], at)
			done += k
			if err != nil {
				return done, err
			}
			continue
		}
		done += n
	}
	return done, nil
}

// replay puts a volume's pending journal in place, in memory.
func (f *extFS) replay() {
	j, err := f.openJournal()
	if err != nil {
		f.replayNote = fmt.Sprintf("its journal could not be replayed (%v), so the newest changes may be missing", err)
		return
	}
	ts, err := j.recovery()
	if len(ts) == 0 {
		if err != nil {
			f.replayNote = fmt.Sprintf("its journal could not be replayed (%v), so the newest changes may be missing", err)
		} else {
			f.replayNote = "its journal was marked as needing recovery but held no committed transaction to replay"
		}
		return
	}
	m := replayMap(ts)
	f.r = &replayed{r: f.raw, j: j, block: f.block, m: m}
	f.replayed = len(ts)
	f.replayNote = fmt.Sprintf("its journal had not been replayed; %d committed transactions (%d blocks) were replayed in memory, as mounting would, and the image is unchanged", len(ts), len(m))
	if err != nil {
		f.replayNote += fmt.Sprintf("; the log ended early (%v)", err)
	}
	if j.incompat&jbdIncompatFast != 0 {
		f.replayNote += "; fast commits, if any, were not replayed"
	}
}

// scan finds every committed transaction still in the ring, in order of
// sequence number.
func (j *jbd2) scan() ([]*jbdTrans, error) {
	byseq := map[uint32]*jbdTrans{}
	get := func(s uint32) *jbdTrans {
		t := byseq[s]
		if t == nil {
			t = &jbdTrans{seq: s}
			byseq[s] = t
		}
		return t
	}
	var firstErr error
	for n := j.first; n < j.maxLen; n++ {
		off, ok := j.where(n)
		if !ok {
			continue
		}
		h, err := readAt(j.r, off, 64)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		typ, s, ok := header(h)
		if !ok {
			continue
		}
		switch typ {
		case jbdDescriptor, jbdRevoke:
			b, err := j.read(n)
			if err != nil {
				continue
			}
			if typ == jbdDescriptor {
				get(s).tags = append(get(s).tags, j.tags(b, n)...)
			} else {
				get(s).revokes = append(get(s).revokes, j.revokes(b)...)
			}
		case jbdCommit:
			t := get(s)
			t.done = true
			if c := commitTime(h); c.Valid {
				t.commit = c
			}
		}
	}
	var out []*jbdTrans
	for _, t := range byseq {
		if t.done && len(t.tags) > 0 {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(a, b int) bool { return int32(out[a].seq-out[b].seq) < 0 })
	return out, firstErr
}

func (j *jbd2) describe() string {
	var feats []string
	for _, x := range []struct {
		bit  uint32
		name string
	}{{jbdIncompat64Bit, "64-bit"}, {jbdIncompatRevoke, "revoke"}, {jbdIncompatAsync, "async commit"}, {jbdIncompatCsumV2, "checksum v2"}, {jbdIncompatCsumV3, "checksum v3"}, {jbdIncompatFast, "fast commit"}} {
		if j.incompat&x.bit != 0 {
			feats = append(feats, x.name)
		}
	}
	s := fmt.Sprintf("jbd2 version %d journal of %d blocks", j.version, j.maxLen)
	if len(feats) > 0 {
		s += " (" + strings.Join(feats, ", ") + ")"
	}
	if j.start == 0 {
		s += ", clean"
	} else {
		s += fmt.Sprintf(", needing recovery from block %d, sequence %d", j.start, j.seq)
	}
	return s
}

// ExtJournal is what a volume's journal holds, for the timeline.
type ExtJournal struct {
	Describe     string
	Transactions int // committed transactions still in the ring
	Oldest       ExtTime
	Newest       ExtTime
	Copies       []ExtInodeCopy
	Capped       bool
}

// ExtInodeCopy is an inode as a committed transaction wrote it.
type ExtInodeCopy struct {
	Seq                               uint32
	Commit                            ExtTime
	JournalBlock                      uint32
	Inode                             uint32
	Type                              string
	Size                              int64
	Mode                              uint16
	UID, GID                          uint32
	Links                             uint16
	Modified, Accessed, Changed, Born ExtTime
	DeletedAt                         ExtTime
	// Now says how the inode stands today: "unchanged", "changed since",
	// "deleted since" (the same file's inode is now free) or "reused" (the
	// inode now belongs to another file).
	Now string
	// Odd lists what no ordinary change explains between this copy and
	// the inode today: "modified-time-moved-back", "creation-time-changed".
	Odd []string
	// The inode's modified and creation times today, when it is still the
	// same file's.
	NowModified, NowBorn ExtTime
}

// ExtJournalMaxCopies bounds the inode copies taken from one journal.
const ExtJournalMaxCopies = 200000

// extCopyWindow is how long before a commit an inode's changed time may
// be for the inode to count as changed in that transaction: the kernel
// commits every five seconds by default, and writes back within thirty.
const extCopyWindow = 60 * time.Second

// ReadExtJournal reads the journal of the ext volume at the start of r: a
// description, and the inodes each committed transaction still in the
// ring changed (those whose changed or deletion time falls in the minute
// before the commit; the other inodes in the same table block are copies
// of unchanged neighbours), each compared with the inode today.
func ReadExtJournal(r io.ReaderAt, size int64) (*ExtJournal, error) {
	f, err := openExt(r, 0, size)
	if err != nil {
		return nil, err
	}
	j, err := f.openJournal()
	if err != nil {
		return nil, err
	}
	out := &ExtJournal{Describe: j.describe()}
	ts, scanErr := j.scan()
	out.Transactions = len(ts)
	for _, t := range ts {
		if t.commit.Valid {
			if !out.Oldest.Valid || t.commit.T.Before(out.Oldest.T) {
				out.Oldest = t.commit
			}
			if !out.Newest.Valid || t.commit.T.After(out.Newest.T) {
				out.Newest = t.commit
			}
		}
	}
	if len(ts) == 0 {
		return out, scanErr
	}
	// Where each group's inode table lies, to tell inode table copies from
	// the rest.
	type tableRange struct {
		start, end uint64
		group      uint32
	}
	if f.groups > 1<<20 {
		return out, errors.New("too many block groups to place the inode tables")
	}
	perTable := (uint64(f.ipg)*uint64(f.inodeSize) + uint64(f.block) - 1) / uint64(f.block)
	var tables []tableRange
	for g := uint32(0); g < f.groups; g++ {
		if s, err := f.inodeTable(g); err == nil {
			tables = append(tables, tableRange{s, s + perTable, g})
		}
	}
	sort.Slice(tables, func(a, b int) bool { return tables[a].start < tables[b].start })
	tableOf := func(blk uint64) (tableRange, bool) {
		i := sort.Search(len(tables), func(i int) bool { return tables[i].end > blk })
		if i < len(tables) && tables[i].start <= blk {
			return tables[i], true
		}
		return tableRange{}, false
	}
	per := f.block / f.inodeSize
	seen := map[string]bool{}
	for _, t := range ts {
		if !t.commit.Valid {
			continue
		}
		for _, tag := range t.tags {
			tr, ok := tableOf(tag.fsBlock)
			if !ok {
				continue
			}
			b, err := j.copyOf(tag)
			if err != nil {
				continue
			}
			for k := int64(0); k < per; k++ {
				idx := uint64(tag.fsBlock-tr.start)*uint64(per) + uint64(k)
				if idx >= uint64(f.ipg) {
					break
				}
				n := tr.group*f.ipg + uint32(idx) + 1
				if n > f.inodes {
					break
				}
				if n < f.firstIno && n != extRootInode {
					continue // the journal, resize and other reserved inodes
				}
				raw := b[k*f.inodeSize : (k+1)*f.inodeSize]
				c := f.parseInode(n, raw)
				changed := func(x ExtTime) bool {
					return x.Valid && !x.T.After(t.commit.T.Add(2*time.Second)) && t.commit.T.Sub(x.T) < extCopyWindow
				}
				if c.mode == 0 || !changed(c.ctime) && !changed(c.dtime) {
					continue
				}
				// The same bytes written again in a later transaction say nothing new.
				key := fmt.Sprintf("%d\x00%x", n, raw)
				if seen[key] {
					continue
				}
				seen[key] = true
				if len(out.Copies) >= ExtJournalMaxCopies {
					out.Capped = true
					return out, scanErr
				}
				out.Copies = append(out.Copies, f.compareCopy(t, tag, c))
			}
		}
	}
	return out, scanErr
}

func (f *extFS) compareCopy(t *jbdTrans, tag jbdTag, c *extInode) ExtInodeCopy {
	x := ExtInodeCopy{Seq: t.seq, Commit: t.commit, JournalBlock: tag.at, Inode: c.n, Type: extType(c.mode), Size: c.size,
		Mode: c.mode, UID: c.uid, GID: c.gid, Links: c.links,
		Modified: c.mtime, Accessed: c.atime, Changed: c.ctime, Born: c.crtime}
	if c.links == 0 {
		x.DeletedAt = c.dtime
	}
	if c.mode&extModeType == extModeDir {
		x.Size = 0
	}
	cur, err := f.inode(c.n)
	switch {
	case err != nil:
		x.Now = "unknown"
		return x
	case cur.mode == 0 || cur.generation != c.generation:
		x.Now = "reused"
		return x
	case cur.links == 0 && c.links > 0:
		x.Now = "deleted since"
		return x
	}
	same := cur.size == c.size && cur.mode == c.mode && cur.links == c.links && cur.uid == c.uid && cur.gid == c.gid &&
		cur.mtime == c.mtime && cur.ctime == c.ctime && cur.crtime == c.crtime
	x.NowModified, x.NowBorn = cur.mtime, cur.crtime
	x.Now = "changed since"
	if same {
		x.Now = "unchanged"
	}
	// Writing to a file or touching it moves its modified time to the
	// present, never back; only setting it (touch -d, a copy keeping its
	// times) moves it back. A file given its times on being unpacked has
	// them set within moments of its creation, so only a file that had
	// held this copy's modified time for over a minute counts.
	if c.mtime.Valid && cur.mtime.Valid && c.mtime.T.Sub(cur.mtime.T) > time.Second &&
		c.crtime.Valid && c.mtime.T.Sub(c.crtime.T) > time.Minute {
		x.Odd = append(x.Odd, "modified-time-moved-back")
	}
	// No system call sets the creation time.
	if c.crtime.Valid && cur.crtime.Valid && (c.crtime.T.Sub(cur.crtime.T) > time.Second || cur.crtime.T.Sub(c.crtime.T) > time.Second) {
		x.Odd = append(x.Odd, "creation-time-changed")
	}
	return x
}
