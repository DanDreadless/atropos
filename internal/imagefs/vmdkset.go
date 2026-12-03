package imagefs

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// A VMDK disk may be described by a text file of its own (the descriptor)
// and held in other files (its extents), each giving a run of the disk's
// sectors in order:
//
//	# Disk DescriptorFile
//	version=1
//	CID=7a1b2c3d
//	parentCID=ffffffff
//	createType="twoGbMaxExtentSparse"
//	RW 4192256 SPARSE "disk-s001.vmdk"
//	RW 2048 FLAT "disk-flat.vmdk" 0
//	RW 1024 ZERO
//
// A sparse extent is a "KDMV" file holding only the grains written; a flat
// one is the sectors themselves, from a sector offset in the file; a zero
// one has no file. Nothing inside an extent says which disk it belongs to,
// and a flat one is bare sectors, so an extent is known only by the name
// the descriptor gives it. Which file in the case has that name is decided
// by the caller (the ingester: the item at that path beside the
// descriptor); here each is checked by size against what the descriptor
// says of it.
//
// Written from Joachim Metz's "VMware Virtual Disk (VMDK) format"
// (libvmdk) and VMware's Virtual Disk Format 5.0 description.

// VMDKDescriptorMagic begins a descriptor file.
const VMDKDescriptorMagic = "# Disk DescriptorFile"

// maxVMDKDescriptor bounds the size of a descriptor read.
const maxVMDKDescriptor = 1 << 20

// VMDKExtent is one line of a descriptor's extent list.
type VMDKExtent struct {
	Access  string // RW, RDONLY or NOACCESS
	Sectors int64
	Type    string // FLAT, SPARSE, ZERO, VMFS, VMFSSPARSE, SESPARSE, ...
	File    string // as written, "" for ZERO
	Offset  int64  // in sectors, FLAT and VMFS only
}

// VMDKDescriptor is what a descriptor says.
type VMDKDescriptor struct {
	CID        string // lower case
	CreateType string
	ParentCID  string
	ParentHint string
	Extents    []VMDKExtent
}

// IsVMDKDescriptor says whether b begins as a descriptor does.
func IsVMDKDescriptor(b []byte) bool {
	return bytes.HasPrefix(bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF}), []byte(VMDKDescriptorMagic))
}

// ParseVMDKDescriptor reads a descriptor's settings and extent list.
func ParseVMDKDescriptor(b []byte) (*VMDKDescriptor, error) {
	if !IsVMDKDescriptor(b) {
		return nil, errors.New("not a VMDK descriptor")
	}
	if len(b) > maxVMDKDescriptor {
		b = b[:maxVMDKDescriptor]
	}
	d := &VMDKDescriptor{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && !strings.ContainsAny(k, " \t") {
			v = strings.Trim(strings.TrimSpace(v), `"`)
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "cid":
				d.CID = strings.ToLower(v)
			case "createtype":
				d.CreateType = v
			case "parentcid":
				d.ParentCID = strings.ToLower(v)
			case "parentfilenamehint":
				d.ParentHint = v
			}
			continue
		}
		x, err := vmdkExtentLine(line)
		if err != nil {
			return nil, err
		}
		if x != nil {
			d.Extents = append(d.Extents, *x)
			if len(d.Extents) > 4096 {
				return nil, errors.New("the descriptor lists more than 4,096 extents")
			}
		}
	}
	if len(d.Extents) == 0 {
		return nil, errors.New("the descriptor lists no extents")
	}
	return d, nil
}

// vmdkExtentLine reads `RW 2048 FLAT "name" 0`; a line of another shape
// gives nil.
func vmdkExtentLine(line string) (*VMDKExtent, error) {
	f := strings.Fields(line)
	if len(f) < 3 {
		return nil, nil
	}
	access := strings.ToUpper(f[0])
	if access != "RW" && access != "RDONLY" && access != "NOACCESS" {
		return nil, nil
	}
	n, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil || n <= 0 || n > 1<<40 {
		return nil, fmt.Errorf("extent line %q: the sector count is not credible", line)
	}
	x := &VMDKExtent{Access: access, Sectors: n, Type: strings.ToUpper(f[2])}
	if x.Type == "ZERO" {
		return x, nil
	}
	// The name is quoted and may hold spaces.
	i := strings.IndexByte(line, '"')
	j := strings.LastIndexByte(line, '"')
	if i < 0 || j <= i {
		return nil, fmt.Errorf("extent line %q has no quoted file name", line)
	}
	x.File = line[i+1 : j]
	if rest := strings.Fields(line[j+1:]); len(rest) > 0 {
		if x.Offset, err = strconv.ParseInt(rest[0], 10, 64); err != nil || x.Offset < 0 {
			return nil, fmt.Errorf("extent line %q: the offset is not a number", line)
		}
	}
	return x, nil
}

type vmdkPart struct {
	start, size int64 // bytes, in the disk
	r           io.ReaderAt
}

type vmdkSet struct {
	d     *VMDKDescriptor
	parts []vmdkPart
	size  int64
	kinds string
	chain string
}

// differencing says whether d records only the changes since a parent.
func (d *VMDKDescriptor) differencing() bool {
	return d != nil && d.ParentCID != "" && d.ParentCID != "ffffffff"
}

// openVMDKAny opens a descriptor or a "KDMV" file, with others holding,
// in order, the extents of each descriptor and the file of each parent
// (see openVMDKParent). It says how many of others it used.
func openVMDKAny(r io.ReaderAt, size int64, others []EWFSegment, depth int) (vdisk, *VMDKDescriptor, int, error) {
	head, err := readAt(r, 0, 32)
	if err != nil {
		return nil, nil, 0, err
	}
	if IsVMDKDescriptor(head) {
		v, used, err := openVMDKSetN(r, size, others, depth)
		if err != nil {
			return nil, nil, 0, err
		}
		return v, v.d, used, nil
	}
	v, used, err := openVMDKMono(r, size, others, depth)
	if err != nil {
		return nil, nil, 0, err
	}
	return v, v.desc, used, nil
}

// openVMDKMono opens a "KDMV" file on its own; if the descriptor inside it
// says it records changes to a parent, others begins with the parent.
func openVMDKMono(r io.ReaderAt, size int64, others []EWFSegment, depth int) (*vmdk, int, error) {
	v, err := openVMDK(r, size)
	if err != nil {
		return nil, 0, err
	}
	if !v.desc.differencing() {
		return v, 0, nil
	}
	parent, used, err := openVMDKParent(v.desc, v.size, others, depth)
	if err != nil {
		return nil, 0, err
	}
	v.parent = func(p []byte, off int64) error { return readParent(parent, p, off) }
	v.chain = ", recording the changes to " + parent.Describe()
	return v, used, nil
}

// openVMDKParent opens the parent of a disk whose descriptor is d: the
// first of others, and after it the parent's own extents and parent. The
// parent is the one whose descriptor's CID is d's parentCID, which VMware
// checks the same way; the name d gives it (parentFileNameHint) is only
// said, never used to find it.
func openVMDKParent(d *VMDKDescriptor, size int64, others []EWFSegment, depth int) (vdisk, int, error) {
	if depth >= maxVDiskChain {
		return nil, 0, fmt.Errorf("more than %d VMDK disks each record changes to the next", maxVDiskChain)
	}
	if len(others) == 0 || others[0].R == nil {
		return nil, 0, fmt.Errorf("this VMDK disk records only the changes since its parent (%q, CID %s), and no disk with that CID is in the case. Add the parent disk's files and parse it again", d.ParentHint, d.ParentCID)
	}
	p, pd, used, err := openVMDKAny(others[0].R, others[0].Size, others[1:], depth+1)
	if err != nil {
		return nil, 0, fmt.Errorf("the parent disk (%q): %v", d.ParentHint, err)
	}
	if pd == nil || pd.CID != d.ParentCID {
		got := "none"
		if pd != nil {
			got = pd.CID
		}
		return nil, 0, fmt.Errorf("the disk offered as the parent has CID %s, not %s: it is not this disk's parent", got, d.ParentCID)
	}
	if p.Size() != size {
		return nil, 0, fmt.Errorf("the parent disk holds %d bytes and this one %d: it is not this disk's parent", p.Size(), size)
	}
	return p, 1 + used, nil
}

// readParent reads a parent's sectors, all of which exist.
func readParent(parent io.ReaderAt, p []byte, off int64) error {
	n, err := parent.ReadAt(p, off)
	if n == len(p) {
		return nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}

// openVMDKSet opens the disk a descriptor describes. extents are the files
// of its extents with a file, in the descriptor's order; R is nil for one
// not found.
func openVMDKSet(r io.ReaderAt, size int64, extents []EWFSegment) (*vmdkSet, error) {
	v, _, err := openVMDKSetN(r, size, extents, 0)
	return v, err
}

// openVMDKSetN is openVMDKSet, saying how many of extents it used (its
// own, then its parent's files when it records changes to one).
func openVMDKSetN(r io.ReaderAt, size int64, extents []EWFSegment, depth int) (*vmdkSet, int, error) {
	if size > maxVMDKDescriptor {
		size = maxVMDKDescriptor
	}
	b, err := readAt(r, 0, int(size))
	if err != nil {
		return nil, 0, err
	}
	d, err := ParseVMDKDescriptor(b)
	if err != nil {
		return nil, 0, err
	}
	v := &vmdkSet{d: d}
	counts := map[string]int{}
	k := 0
	for i, x := range d.Extents {
		part := vmdkPart{start: v.size, size: x.Sectors * 512}
		counts[strings.ToLower(x.Type)]++
		switch x.Type {
		case "ZERO":
		case "FLAT", "VMFS", "SPARSE":
			if k >= len(extents) || extents[k].R == nil {
				return nil, 0, fmt.Errorf("extent %d of the VMDK disk (%q) is not in the case. Add every file the descriptor names, from the same folder as the descriptor, and parse it again", i+1, x.File)
			}
			seg := extents[k]
			k++
			if x.Type == "SPARSE" {
				s, err := openVMDK(seg.R, seg.Size)
				if err != nil {
					return nil, 0, fmt.Errorf("extent %d (%q): %v", i+1, x.File, err)
				}
				if s.size != part.size {
					return nil, 0, fmt.Errorf("extent %d (%q) holds %d sectors where the descriptor says %d: it is not the file the descriptor means", i+1, x.File, s.size/512, x.Sectors)
				}
				part.r = s
			} else {
				if seg.Size < (x.Offset+x.Sectors)*512 {
					return nil, 0, fmt.Errorf("extent %d (%q) is %d bytes, too short for the %d sectors from sector %d the descriptor gives it: it is not the file the descriptor means, or it is cut short", i+1, x.File, seg.Size, x.Sectors, x.Offset)
				}
				part.r = io.NewSectionReader(seg.R, x.Offset*512, part.size)
			}
		default:
			return nil, 0, fmt.Errorf("extent %d (%q) is of type %s, which is not read", i+1, x.File, x.Type)
		}
		v.parts = append(v.parts, part)
		v.size += part.size
		if v.size > 64<<40 {
			return nil, 0, errors.New("the descriptor describes a disk larger than 64 TiB")
		}
	}
	var kinds []string
	for _, t := range []string{"sparse", "flat", "vmfs", "zero"} {
		if counts[t] > 0 {
			kinds = append(kinds, fmt.Sprintf("%d %s", counts[t], t))
		}
	}
	v.kinds = strings.Join(kinds, ", ")
	if !d.differencing() {
		return v, k, nil
	}
	parent, used, err := openVMDKParent(d, v.size, extents[k:], depth)
	if err != nil {
		return nil, 0, err
	}
	for i := range v.parts {
		part := v.parts[i]
		switch x := part.r.(type) {
		case *vmdk:
			x.parent = func(p []byte, off int64) error { return readParent(parent, p, part.start+off) }
		case nil:
			// A zero extent in a disk of changes: nothing written there.
			v.parts[i].r = io.NewSectionReader(parent, part.start, part.size)
		}
	}
	v.chain = ", recording the changes to " + parent.Describe()
	return v, k + used, nil
}

func (v *vmdkSet) Size() int64 { return v.size }

func (v *vmdkSet) Describe() string {
	return fmt.Sprintf("a VMDK disk of %d extent(s) (%s) described by a separate descriptor; each extent taken from the file of the name the descriptor gives it, beside the descriptor, and checked by size%s", len(v.parts), v.kinds, v.chain)
}

func (v *vmdkSet) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	done := 0
	for done < len(p) {
		if off >= v.size {
			return done, io.EOF
		}
		// The part holding off.
		lo, hi := 0, len(v.parts)-1
		for lo < hi {
			mid := (lo + hi + 1) / 2
			if v.parts[mid].start <= off {
				lo = mid
			} else {
				hi = mid - 1
			}
		}
		part := v.parts[lo]
		in := off - part.start
		n := int64(len(p) - done)
		if n > part.size-in {
			n = part.size - in
		}
		dst := p[done : done+int(n)]
		if part.r == nil {
			clear(dst)
		} else if k, err := part.r.ReadAt(dst, in); k < len(dst) {
			if err == nil || err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return done + k, err
		}
		done += int(n)
		off += n
	}
	return done, nil
}

// VMDKDescriptorOf reads the descriptor of a VMDK item: the whole file for
// a descriptor, the one written inside a "KDMV" file for a monolithic disk.
// A KDMV file with none (an extent of a disk described elsewhere) gives nil.
func VMDKDescriptorOf(r io.ReaderAt, size int64) (*VMDKDescriptor, error) {
	head, err := readAt(r, 0, 32)
	if err != nil {
		return nil, err
	}
	if IsVMDKDescriptor(head) {
		if size > maxVMDKDescriptor {
			size = maxVMDKDescriptor
		}
		b, err := readAt(r, 0, int(size))
		if err != nil {
			return nil, err
		}
		return ParseVMDKDescriptor(b)
	}
	v, err := openVMDK(r, size)
	if err != nil {
		return nil, err
	}
	return v.desc, nil
}

// Differencing says whether the disk records only the changes since a
// parent.
func (d *VMDKDescriptor) Differencing() bool { return d.differencing() }
