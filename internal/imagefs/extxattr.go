package imagefs

import (
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Extended attributes on ext2/3/4: name and value pairs kept beside an
// inode, in the space after its extra fields and in one block of their
// own (i_file_acl). Written from the kernel's fs/ext4/xattr.h and the ext4
// data structures document. A value too big for either may live in an
// inode of its own (the ea_inode feature).
//
// What they hold that matters: where a downloaded file came from
// (user.xdg.origin.url and user.xdg.referrer.url, written by Chrome and
// other Chromium browsers, and by wget and curl when asked), file
// capabilities (security.capability, which give a program root's powers
// in part without the setuid bit), access control lists, SELinux labels,
// and the rest of an inline file's data (system.data).

const (
	extXattrMagic    = 0xEA020000
	extXattrMaxCount = 256
	// ExtXattrMaxValue bounds the bytes of one value that are kept.
	ExtXattrMaxValue = 64 << 10
)

// ExtXattr is one extended attribute.
type ExtXattr struct {
	Name      string
	Value     []byte
	Truncated bool // only the first ExtXattrMaxValue bytes were kept
}

var extXattrPrefix = map[byte]string{
	1: "user.", 2: "system.posix_acl_access", 3: "system.posix_acl_default", 4: "trusted.",
	6: "security.", 7: "system.", 8: "system.richacl",
}

// xattrs returns an inode's extended attributes, sorted by name: those in
// the inode first, then those in its attribute block.
func (f *extFS) xattrs(in *extInode) ([]ExtXattr, error) {
	var out []ExtXattr
	var firstErr error
	le := binary.LittleEndian
	if start := 0x80 + in.extra; in.extra > 0 && start+4 <= len(in.raw) && le.Uint32(in.raw[start:]) == extXattrMagic {
		region := in.raw[start+4:]
		out = f.xattrEntries(region, region, out, &firstErr)
	}
	if in.fileACL != 0 {
		if in.fileACL >= f.blocks {
			firstErr = fmt.Errorf("inode %d: attribute block %d is outside the volume", in.n, in.fileACL)
		} else if b, err := readAt(f.r, int64(in.fileACL)*f.block, int(f.block)); err != nil {
			firstErr = err
		} else if le.Uint32(b) != extXattrMagic || le.Uint32(b[8:]) != 1 {
			if firstErr == nil {
				firstErr = fmt.Errorf("inode %d: attribute block %d has no attribute header", in.n, in.fileACL)
			}
		} else {
			out = f.xattrEntries(b[32:], b, out, &firstErr)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, firstErr
}

// xattrEntries reads a list of entries; values are at offsets from base.
func (f *extFS) xattrEntries(entries, base []byte, out []ExtXattr, firstErr *error) []ExtXattr {
	le := binary.LittleEndian
	fail := func(format string, a ...any) {
		if *firstErr == nil {
			*firstErr = fmt.Errorf(format, a...)
		}
	}
	for pos := 0; pos+16 <= len(entries) && le.Uint32(entries[pos:]) != 0; {
		if len(out) >= extXattrMaxCount {
			fail("more than %d extended attributes", extXattrMaxCount)
			break
		}
		nameLen, idx := int(entries[pos]), entries[pos+1]
		voff, vinum, vsize := int(le.Uint16(entries[pos+2:])), le.Uint32(entries[pos+4:]), int64(le.Uint32(entries[pos+8:]))
		if pos+16+nameLen > len(entries) {
			fail("an extended attribute entry runs past its space")
			break
		}
		prefix, ok := extXattrPrefix[idx]
		if !ok {
			prefix = fmt.Sprintf("(name index %d).", idx)
		}
		x := ExtXattr{Name: prefix + strings.ToValidUTF8(string(entries[pos+16:pos+16+nameLen]), "?")}
		pos += (16 + nameLen + 3) &^ 3
		keep := min(vsize, ExtXattrMaxValue)
		x.Truncated = keep < vsize
		switch {
		case vinum != 0:
			// The value fills an inode of its own.
			vin, err := f.inode(vinum)
			if err != nil {
				fail("%s: %v", x.Name, err)
				continue
			}
			if vin.flags&extFlagInline != 0 {
				// An inline inode's data may itself be in an attribute: never
				// follow one, which could lead back here.
				fail("%s: its value's inode %d holds inline data", x.Name, vinum)
				continue
			}
			r, n, err := f.data(vin, keep)
			if err != nil {
				fail("%s: %v", x.Name, err)
				continue
			}
			x.Value = make([]byte, n)
			if _, err := io.ReadFull(r, x.Value); err != nil {
				fail("%s: %v", x.Name, err)
				continue
			}
		case int64(voff)+vsize > int64(len(base)):
			fail("%s: its value runs past its space", x.Name)
			continue
		default:
			x.Value = append([]byte{}, base[voff:int64(voff)+keep]...)
		}
		out = append(out, x)
	}
	return out
}

// ExtCapabilities decodes a security.capability value: the capabilities
// a program gains when run, and whether they are in effect at once.
func ExtCapabilities(v []byte) (caps []string, effective bool, ok bool) {
	if len(v) < 12 {
		return nil, false, false
	}
	le := binary.LittleEndian
	magic := le.Uint32(v)
	var permitted, inheritable uint64
	switch magic &^ 1 {
	case 0x01000000:
		permitted, inheritable = uint64(le.Uint32(v[4:])), uint64(le.Uint32(v[8:]))
	case 0x02000000, 0x03000000:
		if len(v) < 20 {
			return nil, false, false
		}
		permitted = uint64(le.Uint32(v[4:])) | uint64(le.Uint32(v[12:]))<<32
		inheritable = uint64(le.Uint32(v[8:])) | uint64(le.Uint32(v[16:]))<<32
	default:
		return nil, false, false
	}
	for bit := 0; bit < 64; bit++ {
		if (permitted|inheritable)&(1<<bit) == 0 {
			continue
		}
		name := fmt.Sprintf("cap_%d", bit)
		if bit < len(capNames) {
			name = capNames[bit]
		}
		if inheritable&(1<<bit) != 0 && permitted&(1<<bit) == 0 {
			name += " (inheritable only)"
		}
		caps = append(caps, name)
	}
	return caps, magic&1 != 0, true
}

// capNames are the kernel's capability numbers (include/uapi/linux/capability.h).
var capNames = []string{
	"cap_chown", "cap_dac_override", "cap_dac_read_search", "cap_fowner", "cap_fsetid", "cap_kill", "cap_setgid", "cap_setuid",
	"cap_setpcap", "cap_linux_immutable", "cap_net_bind_service", "cap_net_broadcast", "cap_net_admin", "cap_net_raw", "cap_ipc_lock", "cap_ipc_owner",
	"cap_sys_module", "cap_sys_rawio", "cap_sys_chroot", "cap_sys_ptrace", "cap_sys_pacct", "cap_sys_admin", "cap_sys_boot", "cap_sys_nice",
	"cap_sys_resource", "cap_sys_time", "cap_sys_tty_config", "cap_mknod", "cap_lease", "cap_audit_write", "cap_audit_control", "cap_setfcap",
	"cap_mac_override", "cap_mac_admin", "cap_syslog", "cap_wake_alarm", "cap_block_suspend", "cap_audit_read", "cap_perfmon", "cap_bpf",
	"cap_checkpoint_restore",
}

// ExtACL decodes a POSIX access control list (system.posix_acl_access or
// _default) as getfacl writes one, entries separated by commas. ext4 keeps
// them in its own form (version 1: four-byte entries for the owner, group,
// mask and others, eight-byte ones naming a user or group); the system
// call's form (version 2, every entry eight bytes) is read too.
func ExtACL(v []byte) (string, bool) {
	le := binary.LittleEndian
	if len(v) < 4 {
		return "", false
	}
	version := le.Uint32(v)
	if version != 1 && version != 2 {
		return "", false
	}
	var parts []string
	for p := 4; p < len(v); {
		if p+4 > len(v) {
			return "", false
		}
		tag, perm := le.Uint16(v[p:]), le.Uint16(v[p+2:])
		var id uint32
		named := tag == 0x02 || tag == 0x08
		switch {
		case version == 2 || named:
			if p+8 > len(v) {
				return "", false
			}
			id = le.Uint32(v[p+4:])
			p += 8
		default:
			p += 4
		}
		rwx := []byte("---")
		for i, c := range "rwx" {
			if perm&(4>>i) != 0 {
				rwx[i] = byte(c)
			}
		}
		switch tag {
		case 0x01:
			parts = append(parts, "user::"+string(rwx))
		case 0x02:
			parts = append(parts, fmt.Sprintf("user:%d:%s", id, rwx))
		case 0x04:
			parts = append(parts, "group::"+string(rwx))
		case 0x08:
			parts = append(parts, fmt.Sprintf("group:%d:%s", id, rwx))
		case 0x10:
			parts = append(parts, "mask::"+string(rwx))
		case 0x20:
			parts = append(parts, "other::"+string(rwx))
		default:
			return "", false
		}
	}
	return strings.Join(parts, ","), len(parts) > 0
}

// ExtXattrText shows a value for the examiner: text as it is (without a
// trailing NUL), capabilities and ACLs decoded, anything else in hex.
func ExtXattrText(x ExtXattr) string {
	switch x.Name {
	case "security.capability":
		if caps, eff, ok := ExtCapabilities(x.Value); ok {
			s := strings.Join(caps, ",")
			if eff {
				s += " (effective)"
			}
			return s
		}
	case "system.posix_acl_access", "system.posix_acl_default":
		if s, ok := ExtACL(x.Value); ok {
			return s
		}
	}
	if strings.HasPrefix(string(x.Value), "bplist00") && !x.Truncated {
		if s, ok := macPlistText(x.Value); ok {
			return strings.ToValidUTF8(s, "?")
		}
	}
	v := x.Value
	for len(v) > 0 && v[len(v)-1] == 0 {
		v = v[:len(v)-1]
	}
	printable := len(v) > 0
	for _, c := range string(v) {
		if c == '�' || c < 0x20 && c != '\t' && c != '\n' || c == 0x7f {
			printable = false
			break
		}
	}
	s := ""
	if printable {
		s = string(v)
		if len(s) > 2000 {
			s = s[:2000] + "…"
		}
	} else {
		n := min(len(x.Value), 64)
		s = fmt.Sprintf("%x", x.Value[:n])
		if n < len(x.Value) {
			s += "…"
		}
		s = "hex " + s
	}
	if x.Truncated {
		s += " (value cut at 64 KB)"
	}
	return s
}

// ExtOrigin returns the address a file was downloaded from, as the
// browser or tool that saved it recorded it (user.xdg.origin.url).
// On macOS it is the first address in kMDItemWhereFroms.
func ExtOrigin(xs []ExtXattr) string {
	if s := extXattrString(xs, "user.xdg.origin.url"); s != "" {
		return s
	}
	return macWhereFrom(xs, 0)
}

// ExtReferrer returns the page that led to a download (user.xdg.referrer.url).
// On macOS it is the second address in kMDItemWhereFroms.
func ExtReferrer(xs []ExtXattr) string {
	if s := extXattrString(xs, "user.xdg.referrer.url"); s != "" {
		return s
	}
	return macWhereFrom(xs, 1)
}

func macWhereFrom(xs []ExtXattr, i int) string {
	for _, x := range xs {
		if x.Name == MacWhereFroms {
			if l := macStrings(x.Value); i < len(l) {
				return strings.ToValidUTF8(l[i], "?")
			}
		}
	}
	return ""
}

func extXattrString(xs []ExtXattr, name string) string {
	for _, x := range xs {
		if x.Name == name {
			return strings.ToValidUTF8(strings.TrimRight(string(x.Value), "\x00"), "?")
		}
	}
	return ""
}
