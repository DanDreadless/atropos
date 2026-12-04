package imagefs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A volume whose attributes the kernel wrote (testdata/linux/xattr/gen.sh,
// with setfattr, setcap and setfacl): download addresses, capabilities,
// an ACL, a value in the attribute block, one in an inode of its own
// (ea_inode), and an inline file longer than the inode's 60 bytes.
func TestExtXattrs(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "linux", "xattr", "xattr.ext4"))
	if err != nil {
		t.Skip("no xattr sample in testdata/linux/xattr")
	}
	got := map[string]map[string]string{}
	err = WalkExt(bytes.NewReader(b), int64(len(b)), func(e ExtEntry) error {
		if e.XattrErr != nil {
			t.Errorf("%s: %v", e.Path, e.XattrErr)
		}
		m := map[string]string{}
		for _, x := range e.Xattrs {
			m[x.Name] = ExtXattrText(x)
		}
		got[e.Path] = m
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]map[string]string{
		"/home/alice/Downloads/tool": {"user.xdg.origin.url": "https://downloads.example.invalid/tool", "user.xdg.referrer.url": "https://www.example.invalid/page"},
		"/usr/local/bin/helper":      {"security.capability": "cap_setuid,cap_net_raw (effective)"},
		"/usr/local/bin/pinger":      {"security.capability": "cap_net_raw (effective)"},
		"/home/alice/shared.txt":     {"system.posix_acl_access": "user::rw-,user:1001:rw-,group::r--,mask::rw-,other::r--"},
		"/home/alice/big-attr.txt":   {"user.notes": strings.Repeat("n", 2000)},
		"/home/alice/huge-attr.txt":  {"user.huge": strings.Repeat("h", 2000) + "…"},
		"/home/alice/inline.txt":     {},
	} {
		if len(got[path]) != len(want) {
			t.Errorf("%s: %v", path, got[path])
		}
		for k, v := range want {
			if got[path][k] != v {
				t.Errorf("%s %s = %.80q, want %.80q", path, k, got[path][k], v)
			}
		}
	}
	fsys, err := Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	hash := func(p string) string {
		r, _, err := fsys.Open(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		h := sha256.New()
		io.Copy(h, r)
		return hex.EncodeToString(h.Sum(nil))
	}
	// 90 bytes: 60 in the inode, 30 in system.data.
	if h := hash("/home/alice/inline.txt"); h != "a51e383d9f72324dffc223a86ae0a8b89236fe1834de55831fa78cd1c4d3b63b" {
		t.Errorf("inline.txt %s", h)
	}
	if h := hash("/home/alice/Downloads/tool"); h != "514d742e76f48540a89aaa75a7ff0eca649848088ccf6e456389d5f4ecf03dcd" {
		t.Errorf("tool %s", h)
	}
	l, _ := fsys.List("/home/alice/Downloads")
	if len(l) != 1 || l[0].Note != "downloaded from https://downloads.example.invalid/tool" {
		t.Errorf("listing %+v", l)
	}
}

func TestExtCapabilitiesAndACL(t *testing.T) {
	// v2: cap_setuid permitted, cap_net_bind_service inheritable only, not effective.
	v := []byte{0, 0, 0, 2, 0x80, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	caps, eff, ok := ExtCapabilities(v)
	if !ok || eff || strings.Join(caps, ",") != "cap_setuid,cap_net_bind_service (inheritable only)" {
		t.Errorf("%v %v %v", caps, eff, ok)
	}
	for _, bad := range [][]byte{nil, {1, 2, 3}, make([]byte, 20)} {
		if _, _, ok := ExtCapabilities(bad); ok {
			t.Errorf("%x decoded", bad)
		}
	}
	if _, ok := ExtACL([]byte{2, 0, 0, 0, 0x40, 0, 7, 0, 0, 0, 0, 0}); ok {
		t.Error("unknown ACL tag decoded")
	}
	if s := ExtXattrText(ExtXattr{Name: "security.selinux", Value: []byte("system_u:object_r:bin_t:s0\x00")}); s != "system_u:object_r:bin_t:s0" {
		t.Errorf("%q", s)
	}
	if s := ExtXattrText(ExtXattr{Name: "user.bin", Value: []byte{1, 2, 0xff}}); s != "hex 0102ff" {
		t.Errorf("%q", s)
	}
}

// Damaged attribute space must not crash, hang or recurse.
func TestExtXattrCorrupt(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "linux", "xattr", "xattr.ext4"))
	if err != nil {
		t.Skip("no xattr sample in testdata/linux/xattr")
	}
	f, err := openExt(bytes.NewReader(b), 0, int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	table, _ := f.inodeTable(0)
	tableAt := int(int64(table) * f.block)
	seed := uint32(5)
	next := func(n int) int { seed = seed*1664525 + 1013904223; return int(seed>>8) % n }
	for i := 0; i < 300; i++ {
		c := append([]byte{}, b...)
		for k := 0; k < 1+next(12); k++ {
			// The attribute space of the first 32 inodes.
			ino := next(32)
			c[tableAt+ino*int(f.inodeSize)+0x80+next(int(f.inodeSize)-0x80)] = byte(next(256))
		}
		WalkExt(bytes.NewReader(c), int64(len(c)), func(ExtEntry) error { return nil })
		if fsys, err := Open(bytes.NewReader(c), int64(len(c))); err == nil {
			if r, _, err := fsys.Open("/home/alice/inline.txt"); err == nil {
				io.Copy(io.Discard, r)
			}
		}
	}
}
