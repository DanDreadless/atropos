package parsers

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"
)

// fseventsParser reads a page file of macOS's file system event log
// (/.fseventsd on each volume), once ingest has taken off its gzip layer.
// The file is one or more streams: a 12-byte header ("1SLD" for Mac OS X
// 10.5 to 10.12, "2SLD" from 10.13, "3SLD" in newer releases; four unknown
// bytes; the stream's size, header included) and records: a path ending in
// a zero byte, an event id (8 bytes), flags (4 bytes), and from version 2 a
// node id (the file's inode number, 8 bytes); version 3 adds 4 more bytes,
// whose meaning is not known. All little-endian. The layout is libyal's
// dtformats description, with version 3 as FSEventsParser and mac_apt read
// it; the flags are XNU's FSE_* constants (bsd/sys/fsevents.h) as bits.
//
// The records hold no time. fseventsd writes each page's records sorted by
// path; the event ids only rise, so they order the records, across every
// page of a volume, but date none of them. They are
// kept as text, one record a line, to be searched (a name created, renamed
// or removed), and nothing goes on the timeline.
type fseventsParser struct{}

func (fseventsParser) Name() string { return "fsevents" }
func (fseventsParser) Version() string {
	return "1 (native: versions 1, 2 and 3, every record as a line of text with its event id, flags and node id; undated)"
}

const (
	maxFSEvents     = 256 << 20
	maxFSEventsPath = 4096 // PATH_MAX on macOS is 1024; fseventsd truncates longer ones
)

var fseFlags = []struct {
	bit  uint32
	name string
}{
	{0x00000001, "Created"},
	{0x00000002, "Removed"},
	{0x00000004, "InodeMetadataModified"},
	{0x00000008, "Renamed"},
	{0x00000010, "Modified"},
	{0x00000020, "Exchanged"},
	{0x00000040, "FinderInfoModified"},
	{0x00000080, "FolderCreated"},
	{0x00000100, "PermissionChanged"},
	{0x00000200, "ExtendedAttributeModified"},
	{0x00000400, "ExtendedAttributeRemoved"},
	{0x00000800, "DocumentIdCreated"},
	{0x00001000, "DocumentRevision"},
	{0x00002000, "UnmountPending"},
	{0x00004000, "Cloned"},
	{0x00010000, "ModeClone"},
	{0x00020000, "PathTruncated"},
	{0x00040000, "RemoteFolderEvent"},
	{0x00080000, "LastHardLinkRemoved"},
	{0x00100000, "HardLink"},
	{0x00400000, "SymbolicLink"},
	{0x00800000, "File"},
	{0x01000000, "Folder"},
	{0x02000000, "Mount"},
	{0x04000000, "Unmount"},
	{0x20000000, "EndOfTransaction"},
}

func fseFlagNames(f uint32) string {
	var out []string
	for _, x := range fseFlags {
		if f&x.bit != 0 {
			out = append(out, x.name)
			f &^= x.bit
		}
	}
	if f != 0 {
		out = append(out, fmt.Sprintf("0x%08X", f))
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ",")
}

func (fseventsParser) Parse(ctx *Context) error {
	if ctx.Size > maxFSEvents {
		return fmt.Errorf("file system event log of %d bytes is larger than the %d read", ctx.Size, maxFSEvents)
	}
	b, err := io.ReadAll(io.NewSectionReader(ctx.File, 0, ctx.Size))
	if err != nil {
		return err
	}
	var text strings.Builder
	cut := false
	line := func(s string) {
		if cut {
			return
		}
		if text.Len()+len(s)+1 > maxText {
			cut = true
			return
		}
		text.WriteString(s)
		text.WriteByte('\n')
	}
	line("event id\tflags\tnode id\tpath")
	records, streams := 0, 0
	counts := map[string]int{}
	var lowID, highID uint64
	versions := map[byte]bool{}
	off := 0
	for off < len(b) {
		if len(b)-off < 12 || b[off+1] != 'S' || b[off+2] != 'L' || b[off+3] != 'D' || b[off] < '1' || b[off] > '3' {
			ctx.Warn("at offset %d: no stream header (\"1SLD\", \"2SLD\" or \"3SLD\"); the %d bytes from there were not read", off, len(b)-off)
			break
		}
		ver := b[off] - '0'
		size := int(binary.LittleEndian.Uint32(b[off+8:]))
		end := off + size
		if size < 12 || end > len(b) {
			ctx.Warn("at offset %d: stream size %d runs past the end of the file (%d bytes); its records up to the end are read", off, size, len(b))
			end = len(b)
		}
		versions[ver] = true
		streams++
		tail := 12
		if ver >= 2 {
			tail += 8
		}
		if ver >= 3 {
			tail += 4
		}
		p := off + 12
		for p < end {
			z := bytes.IndexByte(b[p:end], 0)
			if z < 0 || z > maxFSEventsPath || end-(p+z+1) < tail {
				ctx.Warn("at offset %d: a record runs past the end of its stream (ending at %d); the rest of the stream was not read", p, end)
				break
			}
			path := b[p : p+z]
			q := p + z + 1
			id := binary.LittleEndian.Uint64(b[q:])
			flags := binary.LittleEndian.Uint32(b[q+8:])
			node := ""
			if ver >= 2 {
				node = fmt.Sprint(binary.LittleEndian.Uint64(b[q+12:]))
			}
			ps := string(path)
			if !utf8.ValidString(ps) {
				ps = strings.ToValidUTF8(ps, "�")
			}
			if records == 0 || id < lowID {
				lowID = id
			}
			if id > highID {
				highID = id
			}
			records++
			for _, x := range fseFlags {
				if flags&x.bit != 0 && x.bit <= 0x80 {
					counts[x.name]++
				}
			}
			line(fmt.Sprintf("0x%016X\t%s\t%s\t%s", id, fseFlagNames(flags), node, clean(ps)))
			p = q + tail
		}
		off += size
		if size < 12 {
			break
		}
	}
	if records == 0 {
		return fmt.Errorf("no records were read from the file system event log")
	}
	var vs []string
	for v := range versions {
		vs = append(vs, fmt.Sprint(v))
	}
	sort.Strings(vs)
	var cs []string
	for _, x := range fseFlags {
		if n := counts[x.name]; n > 0 {
			cs = append(cs, fmt.Sprintf("%s %d", x.name, n))
		}
	}
	ctx.Note("%d records in %d streams (format version %s), event ids 0x%016X to 0x%016X; %s", records, streams, strings.Join(vs, " and "), lowID, highID, strings.Join(cs, ", "))
	ctx.Note("the file system event log keeps no time: its records can be ordered by event id but not dated, so none is on the timeline; they are kept as text, one record a line")
	if cut {
		ctx.Warn("the text holds the first %d bytes of records; the rest were counted but not kept", maxText)
	}
	ctx.Text("file system events, one per line: event id, flags, node id, path", cut, text.String())
	return nil
}
