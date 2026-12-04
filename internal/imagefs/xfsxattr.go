package imagefs

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
)

// XFS extended attributes, given the names Linux shows (user., trusted.,
// security.), so a download address, file capabilities or an SELinux label
// read the same as on ext. Few attributes fit in the inode itself (short
// form); more go in leaf blocks of the attribute fork, and a large value in
// blocks of its own. POSIX ACLs are kept by XFS as trusted.SGI_ACL_FILE and
// SGI_ACL_DEFAULT in its own format, and are shown here as
// system.posix_acl_access and _default.

const (
	xfsAttrLocal  = 0x01
	xfsAttrRoot   = 0x02
	xfsAttrSecure = 0x04
	xfsAttrParent = 0x08
	xfsAttrIncomp = 0x80
)

func xfsAttrName(flags byte, name []byte) (string, bool) {
	if flags&(xfsAttrIncomp|xfsAttrParent) != 0 {
		return "", false // half-written, or a parent pointer (the file's own names)
	}
	n := strings.ToValidUTF8(string(name), "?")
	switch {
	case flags&xfsAttrSecure != 0:
		return "security." + n, true
	case flags&xfsAttrRoot != 0:
		switch n {
		case "SGI_ACL_FILE":
			return "system.posix_acl_access", true
		case "SGI_ACL_DEFAULT":
			return "system.posix_acl_default", true
		}
		return "trusted." + n, true
	}
	return "user." + n, true
}

// xfsACL converts XFS's ACL (a count, then twelve-byte big-endian entries
// of tag, id and permissions) to the system call's form ExtACL reads.
func xfsACL(v []byte) []byte {
	be, le := binary.BigEndian, binary.LittleEndian
	if len(v) < 4 {
		return v
	}
	n := int(be.Uint32(v))
	if n > 1024 || 4+n*12 > len(v) {
		return v
	}
	out := make([]byte, 4, 4+n*8)
	le.PutUint32(out, 2)
	for i := 0; i < n; i++ {
		e := v[4+i*12:]
		var x [8]byte
		le.PutUint16(x[0:], uint16(be.Uint32(e)))
		le.PutUint16(x[2:], be.Uint16(e[8:]))
		le.PutUint32(x[4:], be.Uint32(e[4:]))
		out = append(out, x[:]...)
	}
	return out
}

func (f *xfsFS) xattrs(in *xfsInode) ([]ExtXattr, error) {
	if in.forkoff == 0 || len(in.afork) == 0 {
		return nil, nil
	}
	var out []ExtXattr
	var firstErr error
	add := func(flags byte, name, value []byte, full int64) {
		n, ok := xfsAttrName(flags, name)
		if !ok {
			return
		}
		if len(out) >= extXattrMaxCount {
			if firstErr == nil {
				firstErr = fmt.Errorf("more than %d extended attributes", extXattrMaxCount)
			}
			return
		}
		x := ExtXattr{Name: n, Value: append([]byte{}, value...), Truncated: full > int64(len(value))}
		if strings.HasPrefix(n, "system.posix_acl_") {
			x.Value = xfsACL(x.Value)
		}
		out = append(out, x)
	}
	be := binary.BigEndian
	switch in.aformat {
	case xfsFmtLocal:
		b := in.afork
		if len(b) < 4 {
			return nil, fmt.Errorf("inode %d: attribute fork is too small", in.n)
		}
		total, count := int(be.Uint16(b)), int(b[2])
		if total > len(b) {
			return nil, fmt.Errorf("inode %d: attribute fork claims more than its space", in.n)
		}
		for p, k := 4, 0; k < count; k++ {
			if p+3 > total {
				return out, fmt.Errorf("inode %d: an attribute runs past its space", in.n)
			}
			nl, vl, fl := int(b[p]), int(b[p+1]), b[p+2]
			if p+3+nl+vl > total {
				return out, fmt.Errorf("inode %d: an attribute runs past its space", in.n)
			}
			add(fl, b[p+3:p+3+nl], b[p+3+nl:p+3+nl+vl], int64(vl))
			p += 3 + nl + vl
		}
	case xfsFmtExtents, xfsFmtBtree:
		exts, err := f.extents(in.n, in.afork, in.aformat, in.anextents)
		if err != nil {
			return nil, err
		}
		blocks := map[uint64]int64{} // attribute fork block → volume offset
		for _, e := range exts {
			at, ok := f.fsbByte(e.fsb)
			if !ok {
				firstErr = fmt.Errorf("inode %d: an attribute extent lies outside the volume", in.n)
				continue
			}
			for i := uint64(0); i < e.count && len(blocks) < 4096; i++ {
				blocks[e.off+i] = at + int64(i)*f.block
			}
		}
		keys := make([]uint64, 0, len(blocks))
		for k := range blocks {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
		for _, k := range keys {
			b, err := readAt(f.r, blocks[k], int(f.block))
			if err != nil {
				firstErr = err
				continue
			}
			f.attrLeaf(in, b, blocks, add, &firstErr)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, firstErr
}

// attrLeaf reads the attributes of one leaf block (other blocks of the
// fork, index nodes and remote values, are passed over by their magic).
func (f *xfsFS) attrLeaf(in *xfsInode, b []byte, blocks map[uint64]int64, add func(byte, []byte, []byte, int64), firstErr *error) {
	be := binary.BigEndian
	hdr := 0
	switch be.Uint16(b[8:]) {
	case 0xFBEE:
		hdr = 32
	case 0x3BEE:
		hdr = 80
	default:
		return
	}
	count := int(be.Uint16(b[hdr-32+12:]))
	if f.v5 {
		count = int(be.Uint16(b[56:]))
	}
	if hdr+count*8 > len(b) {
		return
	}
	for i := 0; i < count; i++ {
		e := b[hdr+i*8:]
		idx, fl := int(be.Uint16(e[4:])), e[6]
		if idx+4 > len(b) {
			continue
		}
		if fl&xfsAttrLocal != 0 {
			vl, nl := int(be.Uint16(b[idx:])), int(b[idx+2])
			if idx+3+nl+vl > len(b) {
				continue
			}
			add(fl, b[idx+3:idx+3+nl], b[idx+3+nl:idx+3+nl+vl], int64(vl))
			continue
		}
		// A value in blocks of its own.
		if idx+9 > len(b) {
			continue
		}
		vblk, vl, nl := uint64(be.Uint32(b[idx:])), int64(be.Uint32(b[idx+4:])), int(b[idx+8])
		if idx+9+nl > len(b) {
			continue
		}
		keep := min(vl, ExtXattrMaxValue)
		var val []byte
		for blk := vblk; int64(len(val)) < keep; blk++ {
			at, ok := blocks[blk]
			if !ok {
				break
			}
			rb, err := readAt(f.r, at, int(f.block))
			if err != nil {
				break
			}
			if f.v5 {
				if string(rb[:4]) != "XARM" {
					break
				}
				rb = rb[56:]
			}
			val = append(val, rb...)
		}
		if int64(len(val)) < keep {
			if *firstErr == nil {
				*firstErr = fmt.Errorf("inode %d: a remote attribute value could not be read", in.n)
			}
			continue
		}
		add(fl, b[idx+9:idx+9+nl], val[:keep], vl)
	}
}
