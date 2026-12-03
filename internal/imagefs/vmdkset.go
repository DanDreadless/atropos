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
}

// openVMDKSet opens the disk a descriptor describes. extents are the files
// of its extents with a file, in the descriptor's order; R is nil for one
// not found.
func openVMDKSet(r io.ReaderAt, size int64, extents []EWFSegment) (*vmdkSet, error) {
	if size > maxVMDKDescriptor {
		size = maxVMDKDescriptor
	}
	b, err := readAt(r, 0, int(size))
	if err != nil {
		return nil, err
	}
	d, err := ParseVMDKDescriptor(b)
	if err != nil {
		return nil, err
	}
	if d.ParentCID != "" && d.ParentCID != "ffffffff" {
		return nil, fmt.Errorf("this VMDK disk records only the changes since its parent (%q), and differencing VMDK disks are not read", d.ParentHint)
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
				return nil, fmt.Errorf("extent %d of the VMDK disk (%q) is not in the case. Add every file the descriptor names, from the same folder as the descriptor, and parse it again", i+1, x.File)
			}
			seg := extents[k]
			k++
			if x.Type == "SPARSE" {
				s, err := openVMDK(seg.R, seg.Size)
				if err != nil {
					return nil, fmt.Errorf("extent %d (%q): %v", i+1, x.File, err)
				}
				if s.size != part.size {
					return nil, fmt.Errorf("extent %d (%q) holds %d sectors where the descriptor says %d: it is not the file the descriptor means", i+1, x.File, s.size/512, x.Sectors)
				}
				part.r = s
			} else {
				if seg.Size < (x.Offset+x.Sectors)*512 {
					return nil, fmt.Errorf("extent %d (%q) is %d bytes, too short for the %d sectors from sector %d the descriptor gives it: it is not the file the descriptor means, or it is cut short", i+1, x.File, seg.Size, x.Sectors, x.Offset)
				}
				part.r = io.NewSectionReader(seg.R, x.Offset*512, part.size)
			}
		default:
			return nil, fmt.Errorf("extent %d (%q) is of type %s, which is not read", i+1, x.File, x.Type)
		}
		v.parts = append(v.parts, part)
		v.size += part.size
		if v.size > 64<<40 {
			return nil, errors.New("the descriptor describes a disk larger than 64 TiB")
		}
	}
	var kinds []string
	for _, t := range []string{"sparse", "flat", "vmfs", "zero"} {
		if counts[t] > 0 {
			kinds = append(kinds, fmt.Sprintf("%d %s", counts[t], t))
		}
	}
	v.kinds = strings.Join(kinds, ", ")
	return v, nil
}

func (v *vmdkSet) Size() int64 { return v.size }

func (v *vmdkSet) Describe() string {
	return fmt.Sprintf("a VMDK disk of %d extent(s) (%s) described by a separate descriptor; each extent taken from the file of the name the descriptor gives it, beside the descriptor, and checked by size", len(v.parts), v.kinds)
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
