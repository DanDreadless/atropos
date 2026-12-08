// Package imagefs reads the file systems inside disk images and optical disc
// images, so an examiner can look through one and choose what goes on the
// timeline. It only ever reads: an image is opened through an io.ReaderAt
// and nothing here can write to it.
//
// What it understands: ISO 9660 discs (with Joliet names), NTFS, FAT,
// exFAT, ext2/3/4, XFS and Btrfs volumes, and raw disk images partitioned with MBR or GPT whose
// partitions hold those, and
// any of those inside an Expert Witness (E01) image, split or not.
// Other file systems are recognised and listed as present but not readable.
package imagefs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"
)

// Entry is one file or directory in an image.
type Entry struct {
	Name  string `json:"name"`
	Path  string `json:"path"` // absolute within the image, forward slashes
	IsDir bool   `json:"is_dir"`
	Size  int64  `json:"size"`
	// Times are unix nanoseconds in UTC; zero means the file system does not
	// record that time.
	Modified int64 `json:"modified,string"`
	Accessed int64 `json:"accessed,string"`
	Changed  int64 `json:"changed,string"`
	Born     int64 `json:"born,string"`
	// LocalTime is set when the file system stores wall-clock times with no
	// zone that could be relied on, so the times above are not known UTC.
	LocalTime bool   `json:"local_time,omitempty"`
	Note      string `json:"note,omitempty"`
}

// FS is a read-only view of what is inside an image.
type FS interface {
	// Describe says what the image is, for the examiner.
	Describe() string
	// List returns the entries of a directory. The root is "/".
	List(path string) ([]Entry, error)
	// Open returns the content of a file and its size.
	Open(path string) (io.Reader, int64, error)
	Close()
}

// ErrNoFileSystem means the image holds nothing this package can read.
var ErrNoFileSystem = errors.New("no readable file system was found in this image")

// MaxListing bounds one directory listing, so a damaged or hostile directory
// cannot produce an unbounded reply.
const MaxListing = 100000

// clean normalises a path given by a caller: forward slashes, a leading
// slash, and no "." or ".." elements, which have no business in a request.
func clean(p string) (string, []string, error) {
	p = strings.ReplaceAll(p, "\\", "/")
	var parts []string
	for _, e := range strings.Split(p, "/") {
		switch e {
		case "", ".":
		case "..":
			return "", nil, errors.New("path may not contain ..")
		default:
			parts = append(parts, e)
		}
	}
	return "/" + strings.Join(parts, "/"), parts, nil
}

func join(dir, name string) string {
	if dir == "/" {
		return "/" + name
	}
	return dir + "/" + name
}

// Open works out what r holds and returns a view of it.
func Open(r io.ReaderAt, size int64) (FS, error) { return OpenSet(r, size, nil) }

// OpenSet is Open for an image that may be split across files: others are
// files that might be further segments of the same E01 image. Those that are
// not are ignored.
func OpenSet(r io.ReaderAt, size int64, others []EWFSegment) (FS, error) {
	if ewfIsSignature(r) {
		return openEWF(r, size, others)
	}
	if head, err := readAt(r, 0, 32); err == nil && IsVMDKDescriptor(head) {
		// others are the descriptor's extents, in its order, then its
		// parent's files if it records changes to a parent.
		d, err := openVMDKSet(r, size, others)
		if err != nil {
			return nil, err
		}
		return openVDisk(d)
	}
	if head, err := readAt(r, 0, 24); err == nil && IsThumbcache(head) {
		return openThumbcache(r, size)
	}
	// Apple disk images: the UDIF trailer at the end, before anything is
	// read from the start, which may be compressed data or a raw disk.
	if IsEncryptedDMG(r, size) {
		return nil, ErrEncryptedDMG
	}
	if size >= 512 {
		if tail, err := readAt(r, size-512, 512); err == nil && IsDMGTrailer(tail, size) {
			d, err := openUDIF(r, size)
			if err != nil {
				return nil, fmt.Errorf("Apple disk image (UDIF): %v", err)
			}
			return openVDisk(d)
		}
	}
	// A sparse bundle's Info.plist: others are its token and its bands.
	if size <= 1<<20 {
		if b, err := readAt(r, 0, int(size)); err == nil && IsSparseBundleInfo(b) {
			d, err := openSparseBundle(r, size, others)
			if err != nil {
				if errors.Is(err, ErrEncryptedDMG) {
					return nil, err
				}
				return nil, fmt.Errorf("Apple sparse bundle: %v", err)
			}
			return openVDisk(d)
		}
	}
	if head, err := readAt(r, 0, 64); err == nil && IsSparseImage(head) {
		d, err := openSparseImage(r, size)
		if err != nil {
			return nil, fmt.Errorf("Apple sparse disk image: %v", err)
		}
		return openVDisk(d)
	}
	if head, err := readAt(r, 0, 8); err == nil {
		switch {
		case string(head) == "vhdxfile":
			d, err := openVHDX(r, size, others, 0)
			if err != nil {
				return nil, err
			}
			return openVDisk(d)
		case string(head) == "conectix":
			// A dynamic or differencing VHD begins with a copy of its footer.
			d, err := openVHD(r, size, others, 0)
			if err != nil {
				return nil, err
			}
			return openVDisk(d)
		case string(head[:4]) == "KDMV":
			// others: its parent, if it records changes to one (see
			// openVMDKParent).
			d, _, err := openVMDKMono(r, size, others, 0)
			if err != nil {
				return nil, err
			}
			return openVDisk(d)
		}
	}
	// An optical disc first: many are also given a boot sector so they can
	// start a computer from a USB stick, and would otherwise look like a disk.
	// A disc with a UDF side is read through it: it holds files of any size,
	// which ISO 9660 cannot; if it cannot be read, ISO 9660 is tried.
	if fs, err := openUDFView(r, size); err == nil {
		return fs, nil
	}
	if fs, err := openISO(r, size); err == nil {
		return fs, nil
	}
	if isNTFS(r, 0) {
		return openNTFS(r, 0, size, "NTFS volume")
	}
	switch sniff(r, 0) {
	case "ext2/3/4":
		if fs, err := openExtView(r, 0, size); err == nil {
			return fs, nil
		}
	case "XFS":
		if fs, err := openXFSView(r, 0, size); err == nil {
			return fs, nil
		}
	case "Btrfs":
		if fs, err := openBtrfsView(r, 0, size); err == nil {
			return fs, nil
		}
	case "HFS+":
		if fs, err := openHFSView(r, 0, size); err == nil {
			return fs, nil
		}
	case "APFS":
		if fs, err := openAPFSDisk(r, size); err == nil {
			return fs, nil
		}
	case "FAT", "FAT32", "exFAT":
		// A volume on its own; its boot sector also ends 55 AA, like a disk's.
		if fs, err := openFATView(r, 0, size, ""); err == nil {
			return fs, nil
		}
	}
	if d, err := openDisk(r, size); err == nil {
		return d, nil
	}
	// A whole disk made an LVM physical volume, with no partition table.
	if pv, ok := lvmFindPV(r, 0, size); ok {
		pv.where = "the start of the image"
		d := &disk{scheme: "LVM"}
		d.addLVM([]*lvmPV{pv})
		if len(d.parts) > 0 {
			return d, nil
		}
	}
	return nil, ErrNoFileSystem
}

func readAt(r io.ReaderAt, off int64, n int) ([]byte, error) {
	b := make([]byte, n)
	got, err := r.ReadAt(b, off)
	if got < n {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return b, nil
}

// ---------------------------------------------------------- partitions ----

type partition struct {
	index   int
	offset  int64
	length  int64
	label   string // type and name, for the examiner
	fs      FS     // nil when the content is not readable
	content string // what was found inside
	lvm     bool   // an LVM logical volume: offset is within the volume, not the disk
	holder  bool   // an APFS container, whose volumes are listed as partitions after it
}

type disk struct {
	scheme string
	parts  []partition
	notes  []string // what could not be read, for the examiner
	pvs    []*lvmPV // LVM physical volumes, for their metadata history
}

func sniff(r io.ReaderAt, off int64) string {
	b, err := readAt(r, off, 2048)
	if err != nil {
		return "unreadable"
	}
	switch {
	case string(b[3:11]) == "NTFS    ":
		return "NTFS"
	case string(b[3:11]) == "EXFAT   ":
		return "exFAT"
	case string(b[82:87]) == "FAT32":
		return "FAT32"
	case string(b[54:57]) == "FAT": // "FAT12   ", "FAT16   ", or plain "FAT     "
		return "FAT"
	case string(b[3:11]) == "-FVE-FS-":
		return "BitLocker (encrypted)"
	case b[1080] == 0x53 && b[1081] == 0xEF:
		return "ext2/3/4"
	case bytes.Equal(b[:4], []byte("XFSB")):
		return "XFS"
	case isBtrfs(r, off):
		return "Btrfs"
	case bytes.Equal(b[1024:1026], []byte("H+")) || bytes.Equal(b[1024:1026], []byte("HX")):
		return "HFS+"
	case bytes.Equal(b[1024:1026], []byte("BD")):
		if bytes.Equal(b[1024+0x7C:1024+0x7E], []byte("H+")) {
			return "HFS+"
		}
		return "HFS (Mac OS Standard)"
	case bytes.Equal(b[32:36], []byte("NXSB")):
		return "APFS"
	case bytes.Equal(b[:8], make([]byte, 8)):
		return "empty or unknown"
	}
	return "unknown"
}

func isNTFS(r io.ReaderAt, off int64) bool { return sniff(r, off) == "NTFS" }

// isBtrfs looks for a Btrfs superblock, 64 KiB into the volume.
func isBtrfs(r io.ReaderAt, off int64) bool {
	b, err := readAt(r, off+btrfsSuperOff, 0x50)
	return err == nil && string(b[0x40:0x48]) == btrfsMagic && binary.LittleEndian.Uint64(b[0x30:]) == btrfsSuperOff
}

func openDisk(r io.ReaderAt, size int64) (FS, error) {
	if d, ok := openAPM(r, size); ok {
		return d, nil
	}
	mbr, err := readAt(r, 0, 512)
	if err != nil || mbr[510] != 0x55 || mbr[511] != 0xAA {
		return nil, ErrNoFileSystem
	}
	le := binary.LittleEndian
	d := &disk{scheme: "MBR"}
	var pvs []*lvmPV
	add := func(off, length int64, label string) {
		if off <= 0 || off >= size || len(d.parts) >= 128 {
			return
		}
		length = min(length, size-off)
		p := partition{index: len(d.parts) + 1, offset: off, length: length, label: label}
		if pv, ok := lvmFindPV(r, off, length); ok {
			pv.where = fmt.Sprintf("partition %d", p.index)
			pvs = append(pvs, pv)
			p.content = "LVM physical volume"
		} else if sniff(r, off) == "APFS" {
			// The container's volumes follow it as partitions of their own.
			vols, desc, err := apfsParts(r, off, length, p.index+1, fmt.Sprintf("in partition %d", p.index))
			p.content, p.holder = desc, true
			if err != nil {
				p.content, p.holder = "APFS container (could not be opened: "+err.Error()+")", false
			}
			d.parts = append(d.parts, p)
			d.parts = append(d.parts, vols...)
			return
		} else {
			p.fs, p.content = openVolume(r, off, length)
		}
		d.parts = append(d.parts, p)
	}
	protective := false
	for i := 0; i < 4; i++ {
		e := mbr[446+i*16:]
		if e[4] == 0xEE {
			protective = true
		}
	}
	if protective {
		for _, sector := range []int64{512, 4096} {
			h, err := readAt(r, sector, 92)
			if err != nil || string(h[:8]) != "EFI PART" {
				continue
			}
			d.scheme = "GPT"
			first, n, each := int64(le.Uint64(h[72:])), int(le.Uint32(h[80:])), int(le.Uint32(h[84:]))
			if n > 256 || each < 128 || each > 4096 {
				break
			}
			for i := 0; i < n; i++ {
				e, err := readAt(r, first*sector+int64(i*each), 128)
				if err != nil {
					break
				}
				if bytes.Equal(e[:16], make([]byte, 16)) {
					continue
				}
				u := make([]uint16, 0, 36)
				for j := 56; j+1 < 128; j += 2 {
					if c := le.Uint16(e[j:]); c != 0 {
						u = append(u, c)
					} else {
						break
					}
				}
				start, end := int64(le.Uint64(e[32:])), int64(le.Uint64(e[40:]))
				add(start*sector, (end-start+1)*sector, strings.TrimSpace("GPT partition "+string(utf16.Decode(u))))
			}
			break
		}
	} else {
		for i := 0; i < 4; i++ {
			e := mbr[446+i*16:]
			if e[4] == 0 {
				continue
			}
			add(int64(le.Uint32(e[8:]))*512, int64(le.Uint32(e[12:]))*512, fmt.Sprintf("MBR partition, type 0x%02X", e[4]))
		}
	}
	d.addLVM(pvs)
	if len(d.parts) == 0 {
		return nil, ErrNoFileSystem
	}
	return d, nil
}

// openVolume opens the file system at off, if Atropos can read it, and
// says what it is.
func openVolume(r io.ReaderAt, off, length int64) (FS, string) {
	content := sniff(r, off)
	switch content {
	case "NTFS":
		if fs, err := openNTFS(r, off, off+length, "NTFS"); err == nil {
			return fs, content
		} else {
			return nil, "NTFS (could not be opened: " + err.Error() + ")"
		}
	case "ext2/3/4":
		if fs, err := openExtView(r, off, off+length); err == nil {
			return fs, fs.(*extView).f.kind()
		} else {
			return nil, content + " (could not be opened: " + err.Error() + ")"
		}
	case "XFS":
		if fs, err := openXFSView(r, off, off+length); err == nil {
			return fs, fs.(*xfsView).f.kind()
		} else {
			return nil, content + " (could not be opened: " + err.Error() + ")"
		}
	case "Btrfs":
		if fs, err := openBtrfsView(r, off, off+length); err == nil {
			return fs, "Btrfs"
		} else {
			return nil, content + " (could not be opened: " + err.Error() + ")"
		}
	case "HFS+":
		if fs, err := openHFSView(r, off, length); err == nil {
			return fs, fs.(*hfsView).f.kind()
		} else {
			return nil, content + " (could not be opened: " + err.Error() + ")"
		}
	case "FAT", "FAT32", "exFAT":
		if fs, err := openFATView(r, off, off+length, ""); err == nil {
			return fs, content
		} else {
			return nil, content + " (could not be opened: " + err.Error() + ")"
		}
	}
	return nil, content
}

// openAPM reads an Apple Partition Map, which Macs used before Intel (and
// Apple's disk images still can): a driver descriptor ("ER") giving the
// block size, then a map entry ("PM") per partition from the next block,
// each giving the number of entries, its start, length, name and type.
func openAPM(r io.ReaderAt, size int64) (*disk, bool) {
	h, err := readAt(r, 0, 4)
	if err != nil {
		return nil, false
	}
	be := binary.BigEndian
	bs := int64(512)
	if string(h[:2]) == "ER" {
		if v := int64(be.Uint16(h[2:])); v == 512 || v == 1024 || v == 2048 || v == 4096 {
			bs = v
		}
	}
	first, err := readAt(r, bs, 8)
	if err != nil || string(first[:2]) != "PM" {
		return nil, false
	}
	count := int64(be.Uint32(first[4:]))
	if count < 1 || count > 256 {
		return nil, false
	}
	d := &disk{scheme: "APM"}
	for i := int64(0); i < count; i++ {
		e, err := readAt(r, bs*(1+i), 80)
		if err != nil || string(e[:2]) != "PM" {
			break
		}
		start, n := int64(be.Uint32(e[8:]))*bs, int64(be.Uint32(e[12:]))*bs
		name := strings.TrimRight(string(e[16:48]), "\x00")
		typ := strings.TrimRight(string(e[48:80]), "\x00")
		if typ == "Apple_partition_map" || typ == "Apple_Free" || typ == "Apple_Void" || start <= 0 || start >= size || len(d.parts) >= 128 {
			continue
		}
		n = min(n, size-start)
		p := partition{index: len(d.parts) + 1, offset: start, length: n,
			label: strings.TrimSpace(fmt.Sprintf("APM partition %s (%s)", strings.ToValidUTF8(name, "?"), strings.ToValidUTF8(typ, "?")))}
		p.fs, p.content = openVolume(r, start, n)
		d.parts = append(d.parts, p)
	}
	return d, len(d.parts) > 0
}

// addLVM adds the logical volumes of the image's LVM physical volumes as
// further partitions, each opened as a volume of its own.
func (d *disk) addLVM(pvs []*lvmPV) {
	if len(pvs) == 0 {
		return
	}
	d.pvs = append(d.pvs, pvs...)
	vols, notes := lvmVolumes(pvs)
	d.notes = append(d.notes, notes...)
	for _, v := range vols {
		if len(d.parts) >= 256 {
			break
		}
		p := partition{index: len(d.parts) + 1, label: "LVM logical volume " + v.vg + "/" + v.name, length: v.size}
		if v.r == nil {
			p.content = v.why
		} else {
			p.fs, p.content = openVolume(v.r, 0, v.size)
			p.lvm = true
		}
		d.parts = append(d.parts, p)
	}
}

func (d *disk) Describe() string {
	if d.scheme == "LVM" {
		return fmt.Sprintf("LVM physical volume with %d logical volumes", len(d.parts))
	}
	if d.scheme == "APFS" && len(d.notes) > 0 {
		return d.notes[0]
	}
	return fmt.Sprintf("Disk image with %s partition table, %d partitions", d.scheme, len(d.parts))
}

func (d *disk) Close() {
	for _, p := range d.parts {
		if p.fs != nil {
			p.fs.Close()
		}
	}
}

func (d *disk) find(parts []string) (*partition, error) {
	for i := range d.parts {
		if fmt.Sprintf("p%d", d.parts[i].index) == parts[0] {
			if d.parts[i].fs == nil && d.parts[i].holder {
				return nil, fmt.Errorf("partition %d is %s; open its volumes instead", d.parts[i].index, d.parts[i].content)
			}
			if d.parts[i].fs == nil {
				return nil, fmt.Errorf("partition %d holds %s, which Atropos cannot read yet", d.parts[i].index, d.parts[i].content)
			}
			return &d.parts[i], nil
		}
	}
	return nil, fmt.Errorf("no partition %q in this image", parts[0])
}

func (d *disk) List(path string) ([]Entry, error) {
	_, parts, err := clean(path)
	if err != nil {
		return nil, err
	}
	if len(parts) == 0 {
		var out []Entry
		for _, p := range d.parts {
			note := fmt.Sprintf("%s; contains %s", p.label, p.content)
			if p.fs == nil && !p.holder && !strings.Contains(p.content, "(not opened: ") {
				note += " (not readable by Atropos yet)"
			}
			out = append(out, Entry{Name: fmt.Sprintf("p%d", p.index), Path: fmt.Sprintf("/p%d", p.index), IsDir: p.fs != nil, Size: p.length, Note: note})
		}
		return out, nil
	}
	p, err := d.find(parts)
	if err != nil {
		return nil, err
	}
	list, err := p.fs.List("/" + strings.Join(parts[1:], "/"))
	for i := range list {
		list[i].Path = "/" + parts[0] + list[i].Path
	}
	return list, err
}

func (d *disk) Open(path string) (io.Reader, int64, error) {
	_, parts, err := clean(path)
	if err != nil {
		return nil, 0, err
	}
	if len(parts) < 2 {
		return nil, 0, errors.New("not a file")
	}
	p, err := d.find(parts)
	if err != nil {
		return nil, 0, err
	}
	return p.fs.Open("/" + strings.Join(parts[1:], "/"))
}
