// Package detect identifies an artefact from its content. File names are
// never trusted for identification: evidence is routinely renamed, and a name
// proves nothing about what a file is.
package detect

import (
	"bytes"

	"encoding/binary"
	"fmt"
	"github.com/DanDreadless/atropos/internal/auditlog"
	"io"
	"unicode/utf8"

	"github.com/DanDreadless/atropos/internal/plist"
	"github.com/DanDreadless/atropos/internal/utmp"
	"github.com/DanDreadless/atropos/internal/winnotepad"
)

// Artefact kinds. Kinds with a dedicated parser are routed to it; the rest
// are recognised, recorded and given generic handling.
const (
	EVTX     = "windows-event-log"
	Registry = "windows-registry-hive"
	// RegistryLog is a hive's transaction log (.LOG, .LOG1, .LOG2): it
	// begins with a copy of the hive's base block, marked as a log.
	RegistryLog = "windows-registry-log"
	Prefetch    = "windows-prefetch"
	LNK         = "windows-shortcut"
	MFT         = "ntfs-mft"
	NTFSVolume  = "ntfs-volume-image"
	NTFSIndex   = "ntfs-directory-index"
	NTFSLog     = "ntfs-transaction-log"
	SQLite      = "sqlite-database"
	SQLiteWAL   = "sqlite-wal"
	Text        = "text"
	TextUTF16   = "text-utf16"
	Zip         = "zip-archive"
	Gzip        = "gzip"
	Xz          = "xz"
	Bzip2       = "bzip2"
	Tar         = "tar-archive"
	ESE         = "ese-database"
	EWF         = "ewf-image"
	VHDX        = "vhdx-image"
	VMDK        = "vmdk-image"
	// VMDKDescriptor is the text file describing a VMDK disk held in other
	// files (its extents).
	VMDKDescriptor = "vmdk-descriptor"
	// SparseBundle is the Info.plist of an Apple sparse bundle, whose disk
	// is held in band files beside it.
	SparseBundle  = "dmg-sparsebundle"
	VHD           = "vhd-image"
	MBRDisk       = "disk-image"
	FATVolume     = "fat-volume-image"
	ExtVolume     = "ext-volume-image"
	XFSVolume     = "xfs-volume-image"
	BtrfsVolume   = "btrfs-volume-image"
	HFSVolume     = "hfs-volume-image"
	APFSContainer = "apfs-container-image"
	// DMG is an Apple disk image: UDIF (.dmg, any compression), a sparse
	// image, or an encrypted image (named, not opened).
	DMG         = "dmg-image"
	ISO         = "iso-image"
	RecycleI    = "recycle-bin-record"
	WinNotepad  = "windows-notepad-state"
	DefenderDH  = "defender-detection-record"
	MozLz4      = "mozilla-lz4"
	SNSS        = "chromium-session"
	Thumbcache  = "thumbnail-cache"
	ODL         = "onedrive-log"
	ODLKeystore = "onedrive-keystore"
	Picture     = "picture"
	WMIRepo     = "wmi-repository"
	USN         = "ntfs-usn-journal"
	// LinuxLogins is utmp, wtmp or btmp: glibc login records, recognised by
	// their structure (they have no magic number). See internal/utmp.
	LinuxLogins = "linux-login-records"
	// LinuxLastlog is /var/log/lastlog: each user id's last logon, in records
	// at uid × size, recognised by structure. See internal/utmp.
	LinuxLastlog = "linux-lastlog"
	// LinuxAudit is the Linux audit daemon's log (/var/log/audit/audit.log).
	LinuxAudit = "linux-audit"
	Journal    = "systemd-journal"
	JumpList   = "jump-list-custom"
	// PList is an Apple property list, binary or XML.
	PList = "property-list"
	// FSEvents is a page file of macOS's file system event log
	// (/.fseventsd), once its gzip layer is taken off.
	FSEvents = "fsevents"
	SevenZip = "7z-archive"
	PE       = "pe-executable"
	ELF      = "elf-executable"
	PDF      = "pdf"
	OLE      = "ole-compound-file"
	PCAP     = "packet-capture"
	Empty    = "empty"
	Unknown  = "unknown"
)

type Result struct {
	Kind   string
	Reason string
}

type sig struct {
	off    int
	magic  []byte
	kind   string
	reason string
}

var sigs = []sig{
	{0, []byte("ElfFile\x00"), EVTX, `signature "ElfFile" at offset 0`},
	{0, []byte("regf"), Registry, `signature "regf" at offset 0`},
	{0, []byte("MAM\x04"), Prefetch, `compressed prefetch signature "MAM\x04" at offset 0`},
	{4, []byte("SCCA"), Prefetch, `signature "SCCA" at offset 4`},
	{0, []byte{0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46}, LNK, "shell link header size and class identifier at offset 0"},
	{3, []byte("NTFS    "), NTFSVolume, `NTFS boot sector signature at offset 3`},
	{0, []byte("SQLite format 3\x00"), SQLite, `signature "SQLite format 3" at offset 0`},
	{0, []byte{0x37, 0x7F, 0x06, 0x82, 0x00, 0x2D, 0xE2, 0x18}, SQLiteWAL, "SQLite write-ahead log signature and format version 3007000 at offset 0"},
	{0, []byte{0x37, 0x7F, 0x06, 0x83, 0x00, 0x2D, 0xE2, 0x18}, SQLiteWAL, "SQLite write-ahead log signature and format version 3007000 at offset 0"},
	{4, []byte{0xEF, 0xCD, 0xAB, 0x89}, ESE, "ESE database signature at offset 4"},
	{0, []byte("EVF\x09\x0d\x0a\xff\x00"), EWF, "Expert Witness Format signature at offset 0"},
	{0, []byte("EBFGONED"), ODL, `OneDrive log signature "EBFGONED" at offset 0`},
	{0, []byte("bplist00"), PList, `Apple binary property list signature "bplist00" at offset 0`},
	{0, []byte("LPKSHHRH"), Journal, `systemd journal signature "LPKSHHRH" at offset 0`},
	{0, []byte("CMMM"), Thumbcache, `Windows thumbnail cache signature "CMMM" at offset 0`},
	{0, []byte("SNSS"), SNSS, `Chromium session file signature "SNSS" at offset 0`},
	{0, []byte("mozLz40\x00"), MozLz4, `Mozilla LZ4 signature "mozLz40" at offset 0`},
	{0, []byte("vhdxfile"), VHDX, `signature "vhdxfile" at offset 0`},
	{0, []byte("KDMV"), VMDK, `signature "KDMV" at offset 0`},
	{0, []byte("# Disk DescriptorFile"), VMDKDescriptor, `"# Disk DescriptorFile" at offset 0: a VMDK disk's descriptor`},
	{0, []byte("\xEF\xBB\xBF# Disk DescriptorFile"), VMDKDescriptor, `"# Disk DescriptorFile" after a byte order mark: a VMDK disk's descriptor`},
	{0, []byte("encrcdsa"), DMG, `"encrcdsa" at offset 0: an encrypted Apple disk image`},
	{0, []byte("sprs\x00\x00\x00\x03"), DMG, `"sprs" and version 3 at offset 0: an Apple sparse disk image`},
	{0, []byte("conectix"), VHD, `VHD footer copy "conectix" at offset 0 (a dynamic or differencing VHD)`},
	{0, []byte("PK\x03\x04"), Zip, "ZIP local file header at offset 0"},
	{0, []byte("PK\x05\x06"), Zip, "empty ZIP end-of-directory record at offset 0"},
	{0, []byte{0x1f, 0x8b}, Gzip, "gzip signature at offset 0"},
	{0, []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}, Xz, "xz signature at offset 0"},
	// "BZh" and a block size, then the first block's magic number (the
	// digits of pi); an empty stream has none and is left alone.
	{4, []byte{0x31, 0x41, 0x59, 0x26, 0x53, 0x59}, Bzip2, "bzip2 block signature at offset 4"},
	{257, []byte("ustar"), Tar, `tar signature "ustar" at offset 257`},
	{0, []byte{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C}, SevenZip, "7z signature at offset 0"},
	{0, []byte("%PDF-"), PDF, `signature "%PDF-" at offset 0`},
	{0, []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, OLE, "OLE compound file signature at offset 0"},
	{0, []byte{0x7F, 'E', 'L', 'F'}, ELF, "ELF signature at offset 0"},
	{0, []byte{0xD4, 0xC3, 0xB2, 0xA1}, PCAP, "pcap signature at offset 0"},
	{0, []byte{0xA1, 0xB2, 0xC3, 0xD4}, PCAP, "pcap signature at offset 0"},
	{0, []byte{0x0A, 0x0D, 0x0D, 0x0A}, PCAP, "pcapng section header at offset 0"},
}

// Identify inspects the start of a file.
func Identify(r io.ReaderAt, size int64) Result {
	if size == 0 {
		return Result{Empty, "file has no content"}
	}
	head := make([]byte, 4096)
	n, _ := r.ReadAt(head, 0)
	head = head[:n]

	// A UDIF disk image is known by its trailer: what comes first may be
	// compressed data, or a raw disk that would be taken for one.
	if r := dmgTrailer(r, size); r != "" {
		return Result{DMG, r}
	}
	// A sparse bundle's Info.plist, by the bundle type it gives: the disk is
	// in the bands beside it.
	if (plist.IsXML(head) || plist.IsBinary(head)) && size <= 1<<20 {
		whole := make([]byte, size)
		if n, _ := r.ReadAt(whole, 0); int64(n) == size {
			if doc, err := plist.Parse(whole); err == nil && doc.Root.Get("diskimage-bundle-type").Text() == "com.apple.diskimage.sparsebundle" {
				return Result{SparseBundle, `property list whose diskimage-bundle-type is "com.apple.diskimage.sparsebundle": the Info.plist of an Apple sparse bundle`}
			}
		}
	}
	for _, s := range sigs {
		if len(head) >= s.off+len(s.magic) && bytes.Equal(head[s.off:s.off+len(s.magic)], s.magic) {
			// A transaction log starts with "regf" too; its file type says it is a log.
			if s.kind == Registry && len(head) >= 32 {
				switch binary.LittleEndian.Uint32(head[28:]) {
				case 1, 2, 6:
					return Result{RegistryLog, `signature "regf" at offset 0 with file type ` + fmt.Sprint(binary.LittleEndian.Uint32(head[28:])) + ` (a transaction log)`}
				}
			}
			return Result{s.kind, s.reason}
		}
	}
	// A page of macOS's file system event log: "1SLD", "2SLD" or "3SLD",
	// then a stream size that covers at least its header and one record.
	if len(head) >= 25 && head[1] == 'S' && head[2] == 'L' && head[3] == 'D' && head[0] >= '1' && head[0] <= '3' {
		if n := binary.LittleEndian.Uint32(head[8:]); n >= 25 && int64(n) <= size {
			return Result{FSEvents, fmt.Sprintf(`macOS file system event log page: signature %q and a stream size of %d at offset 8`, head[:4], n)}
		}
	}
	// An XML property list: its first element is <plist>. It may carry
	// binary data after its end (a signature), so it is not left to the
	// text check.
	if plist.IsXML(head) {
		return Result{PList, `Apple XML property list: <plist> is the first element`}
	}
	// An optical disc image keeps its signature at sector 16, past anything
	// else looked at here. It is checked before the boot sector test because
	// many discs carry a boot sector too.
	iso := make([]byte, 5)
	if n, _ := r.ReadAt(iso, 32769); n == 5 && string(iso) == "CD001" {
		return Result{ISO, `ISO 9660 signature "CD001" at offset 32769`}
	} else if n == 5 && string(iso) == "BEA01" {
		// A disc with only UDF: its recognition sequence begins BEA01 and
		// names NSR02 or NSR03 in one of the next sectors.
		nsr := make([]byte, 5)
		for _, off := range []int64{34817, 36865} {
			if k, _ := r.ReadAt(nsr, off); k == 5 && (string(nsr) == "NSR02" || string(nsr) == "NSR03") {
				return Result{ISO, `UDF disc: "BEA01" at offset 32769 and "` + string(nsr) + `" after it`}
			}
		}
	}
	// Btrfs keeps its superblock 64 KiB in, where it says it is, and leaves
	// what comes before to a boot loader.
	sb := make([]byte, 0x98)
	if n, _ := r.ReadAt(sb, 0x10000); n == len(sb) && string(sb[0x40:0x48]) == "_BHRfS_M" && binary.LittleEndian.Uint64(sb[0x30:]) == 0x10000 {
		if ns := binary.LittleEndian.Uint32(sb[0x94:]); ns >= 4096 && ns <= 65536 && ns&(ns-1) == 0 {
			return Result{BtrfsVolume, `Btrfs superblock: "_BHRfS_M" at offset 0x10040, recording its own place, and a valid node size`}
		}
	}
	// A raw $MFT is a run of 1024-byte FILE records.
	if len(head) >= 1028 && (bytes.HasPrefix(head, []byte("FILE")) || bytes.HasPrefix(head, []byte("BAAD"))) {
		next := head[1024:1028]
		if bytes.Equal(next, []byte("FILE")) || bytes.Equal(next, []byte("BAAD")) {
			return Result{MFT, `"FILE" record signatures at offsets 0 and 1024`}
		}
	}
	// A directory index saved on its own is a run of 4096-byte INDX records,
	// each protected by an eight-sector check array.
	if len(head) >= 0x40 && bytes.HasPrefix(head, []byte("INDX")) {
		if off, n := binary.LittleEndian.Uint16(head[4:]), binary.LittleEndian.Uint16(head[6:]); off >= 0x28 && off <= 0x40 && n == 9 {
			return Result{NTFSIndex, `NTFS directory index: "INDX" record with an eight-sector check array at offset 0`}
		}
	}
	// The NTFS transaction log opens with two restart pages.
	if len(head) >= 0x30 && bytes.HasPrefix(head, []byte("RSTR")) {
		sys := int64(binary.LittleEndian.Uint32(head[0x10:]))
		second := make([]byte, 4)
		if n, _ := r.ReadAt(second, sys); sys >= 0x200 && sys <= 0x10000 && n == 4 && (string(second) == "RSTR" || string(second) == "RCRD") {
			return Result{NTFSLog, `NTFS transaction log: "RSTR" restart pages at offset 0 and one page on`}
		}
	}
	// Windows Notepad's state files begin "NP", which proves nothing. They
	// are accepted only when a known layout's checksum agrees.
	if winnotepad.Signature(head) && size <= 64<<20 {
		whole := make([]byte, size)
		if n, _ := r.ReadAt(whole, 0); int64(n) == size {
			if f, err := winnotepad.Decode(whole); err == nil {
				return Result{WinNotepad, `Windows Notepad state file (` + f.Kind + `): "NP" at offset 0 and a matching CRC-32`}
			}
		}
	}
	if defenderDetection(head) {
		return Result{DefenderDH, `Microsoft Defender detection record: a number, a GUID and "Magic.Version:" as the first three values`}
	}
	// Two letters are a weak signature: prose can begin "MZ". A DOS header is
	// binary, so text is ruled out first.
	if recycleRecord(head, size) {
		return Result{RecycleI, "Recycle Bin $I record: version, size and deletion time are consistent with the file's length"}
	}
	if usnJournal(head) {
		return Result{USN, "NTFS change journal: a valid USN record follows the leading padding"}
	}
	if l, ok := utmp.Detect(head, size); ok {
		return Result{LinuxLogins, "Linux login records (utmp/wtmp/btmp): " + l.Name + " whose types, process ids, text fields and times are all valid"}
	}
	if utmp.LastlogHeadPossible(head, size) {
		if l, ok := utmp.DetectLastlog(r, size); ok {
			return Result{LinuxLastlog, "Linux lastlog: a whole number of " + l.Name + ", each in the first 4 MB empty or a logon with a valid time, terminal and host"}
		}
	}
	if i := bytes.Index(head, lnkClass); i >= 16 && i <= 64 && binary.LittleEndian.Uint32(head) <= 16 {
		return Result{JumpList, "custom jump list: a short header followed by a shell link"}
	}
	// A change journal copied out whole begins with a long run of zeros. Look
	// further in before giving up, but only when the start is entirely empty.
	if size > int64(len(head)) && allZero(head) {
		buf := make([]byte, 1<<20)
		for off := int64(len(head)) &^ 7; off < size && off < 64<<20; off += int64(len(buf)) {
			n, _ := r.ReadAt(buf, off)
			if n == 0 {
				break
			}
			if !allZero(buf[:n]) {
				if usnJournal(buf[:n]) {
					return Result{USN, "NTFS change journal: a valid USN record follows the leading padding"}
				}
				break
			}
		}
	}
	if len(head) >= 0x40 && head[0] == 'M' && head[1] == 'Z' && !looksText(head) {
		return Result{PE, `"MZ" signature at offset 0`}
	}
	// ext2/3/4: the superblock at 1024, its signature at 0x38 within it,
	// with a block size and group sizes that make sense.
	if len(head) >= 2048 && head[1080] == 0x53 && head[1081] == 0xEF && binary.LittleEndian.Uint32(head[1048:]) <= 6 &&
		binary.LittleEndian.Uint32(head[1056:]) != 0 && binary.LittleEndian.Uint32(head[1064:]) != 0 {
		return Result{ExtVolume, "ext2/3/4 superblock: signature 0xEF53 at offset 1080 and valid block and group sizes"}
	}
	// XFS: "XFSB", a power-of-two block size, and allocation groups.
	if len(head) >= 512 && string(head[:4]) == "XFSB" {
		be := binary.BigEndian
		if bs := be.Uint32(head[4:]); bs >= 512 && bs <= 65536 && bs&(bs-1) == 0 && be.Uint32(head[84:]) != 0 && be.Uint32(head[88:]) != 0 {
			return Result{XFSVolume, `XFS superblock: "XFSB" at offset 0, a valid block size and allocation groups`}
		}
	}
	// HFS+ and HFSX: the volume header 1024 bytes in, its signature and
	// version, and a power-of-two block size; or an HFS wrapper whose
	// master directory block names an embedded HFS+ volume.
	if len(head) >= 1536 {
		be := binary.BigEndian
		sig, ver, bs := string(head[1024:1026]), be.Uint16(head[1026:]), be.Uint32(head[1064:])
		if (sig == "H+" && ver == 4 || sig == "HX" && ver == 5) && bs >= 512 && bs <= 1<<20 && bs&(bs-1) == 0 && be.Uint32(head[1068:]) != 0 {
			return Result{HFSVolume, `HFS+ volume header: "` + sig + `" at offset 1024, its version and a valid block size`}
		}
		if sig == "BD" && string(head[1024+0x7C:1024+0x7E]) == "H+" {
			return Result{HFSVolume, `HFS wrapper: "BD" at offset 1024, naming an embedded HFS+ volume`}
		}
	}
	// An APFS container: its superblock in block 0, "NXSB" after the
	// object header, with a power-of-two block size and a block count.
	if len(head) >= 48 && string(head[32:36]) == "NXSB" {
		le := binary.LittleEndian
		if bs := le.Uint32(head[36:]); bs >= 4096 && bs <= 65536 && bs&(bs-1) == 0 && le.Uint64(head[40:]) != 0 && le.Uint32(head[24:])&0xffff == 1 {
			return Result{APFSContainer, `APFS container superblock: "NXSB" in block 0, a valid block size and block count`}
		}
	}
	// An Apple Partition Map: a driver descriptor ("ER") and map entries
	// ("PM") from the second block.
	if len(head) >= 1024 && string(head[:2]) == "ER" && string(head[512:514]) == "PM" {
		return Result{MBRDisk, `Apple Partition Map: "ER" at offset 0 and a "PM" entry at offset 512`}
	}
	if len(head) >= 512 && head[510] == 0x55 && head[511] == 0xAA && !looksText(head) {
		if r := fatBoot(head); r != "" {
			return Result{FATVolume, r}
		}
		return Result{MBRDisk, "boot sector signature 55AA at offset 510"}
	}
	if wmiRepository(r, size) {
		return Result{WMIRepo, "WMI repository (OBJECTS.DATA): 8 KiB pages whose first megabyte holds many records that begin with a class-name hash, and WMI's system class names"}
	}
	if t := PictureType(head); t != "" {
		return Result{Picture, t + " picture, by its signature"}
	}
	if odlKeystore(head) {
		return Result{ODLKeystore, "OneDrive keystore: a JSON list of objects with CreatedTime, Key and Version"}
	}
	if auditlog.LooksLike(head) {
		return Result{LinuxAudit, `Linux audit log: every line begins "type=NAME msg=audit(time:serial):"`}
	}
	if len(head) >= 2 && head[0] == 0xFF && head[1] == 0xFE {
		return Result{TextUTF16, "UTF-16 little-endian byte order mark"}
	}
	if looksUTF16(head) {
		return Result{TextUTF16, "content is consistent with UTF-16 little-endian text"}
	}
	if looksText(head) {
		return Result{Text, "content is printable text"}
	}
	if zshMetafied(head) {
		return Result{Text, "zsh history: \": time:elapsed;command\" lines, text once zsh's escaping of bytes 0x83 and above is undone"}
	}
	return Result{Unknown, "no known signature matched"}
}

// fatBoot recognises the boot sector of a FAT or exFAT volume: its type
// name, and a sector and cluster size that make sense.
func fatBoot(b []byte) string {
	le := binary.LittleEndian
	if string(b[3:11]) == "EXFAT   " && b[108] >= 9 && b[108] <= 12 && b[109] <= 16 {
		return `exFAT boot sector: "EXFAT" at offset 3 and a valid sector and cluster size`
	}
	bps, spc := le.Uint16(b[11:]), b[13]
	if bps < 512 || bps > 4096 || bps&(bps-1) != 0 || spc == 0 || spc&(spc-1) != 0 || le.Uint16(b[14:]) == 0 || b[16] == 0 {
		return ""
	}
	switch {
	case string(b[82:87]) == "FAT32":
		return `FAT32 boot sector: "FAT32" at offset 82 and a valid BIOS parameter block`
	case string(b[54:57]) == "FAT":
		return `FAT12/16 boot sector: "FAT" at offset 54 and a valid BIOS parameter block`
	}
	return ""
}

var lnkClass = []byte{0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// filetimePlausible accepts times between 1980 and 2100, as the rest of
// Atropos does.
func filetimePlausible(ft uint64) bool {
	const y1980, y2100 = 119600064000000000, 157469184000000000
	return ft >= y1980 && ft < y2100
}

// defenderDetection recognises a file from Defender's DetectionHistory
// folder. It is a run of sized, typed values: the threat's number (8 bytes),
// the detection's GUID (16 bytes, type 0x1E), then a UTF-16 string (type
// 0x15) beginning "Magic.Version:".
func defenderDetection(b []byte) bool {
	if len(b) < 0x30+28 {
		return false
	}
	le := binary.LittleEndian
	if le.Uint32(b) != 8 || le.Uint32(b[0x10:]) != 16 || le.Uint32(b[0x14:]) != 0x1E || le.Uint32(b[0x2C:]) != 0x15 {
		return false
	}
	for i, c := range "Magic.Version:" {
		if b[0x30+2*i] != byte(c) || b[0x30+2*i+1] != 0 {
			return false
		}
	}
	return true
}

// recycleRecord recognises a Recycle Bin $I record. Version 1 is a fixed
// 544 bytes; version 2 states the length of its path.
func recycleRecord(b []byte, size int64) bool {
	if len(b) < 28 {
		return false
	}
	le := binary.LittleEndian
	switch le.Uint64(b) {
	case 1:
		if size != 544 {
			return false
		}
	case 2:
		if n := int64(le.Uint32(b[24:])); n == 0 || n > 32768 || size != 28+2*n {
			return false
		}
	default:
		return false
	}
	return filetimePlausible(le.Uint64(b[16:]))
}

// usnJournal recognises an NTFS change journal: zero padding, then a
// well-formed version 2 record.
func usnJournal(b []byte) bool {
	le := binary.LittleEndian
	for i := 0; i+60 <= len(b); i += 8 {
		if le.Uint64(b[i:]) == 0 {
			continue
		}
		r := b[i:]
		n, nameLen := int(le.Uint32(r)), int(le.Uint16(r[56:]))
		return n >= 60 && n <= 1024 && n%8 == 0 && le.Uint16(r[4:]) == 2 && le.Uint16(r[6:]) == 0 &&
			le.Uint16(r[58:]) == 60 && nameLen > 0 && nameLen%2 == 0 && 60+nameLen <= n && filetimePlausible(le.Uint64(r[32:]))
	}
	return false
}

// zshMetafied says whether b is a zsh history whose commands hold bytes zsh
// escaped (0x83, then the byte XOR 0x20), which makes it invalid UTF-8.
func zshMetafied(b []byte) bool {
	if !bytes.HasPrefix(b, []byte(": ")) || bytes.IndexByte(b, 0x83) < 0 {
		return false
	}
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] == 0x83 && i+1 < len(b) {
			i++
			out = append(out, b[i]^0x20)
			continue
		}
		out = append(out, b[i])
	}
	return looksText(out)
}

func looksText(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	// A sample may end mid-rune; trim up to three trailing bytes before judging.
	for i := 0; i < 3 && len(b) > 0 && !utf8.Valid(b); i++ {
		b = b[:len(b)-1]
	}
	if !utf8.Valid(b) {
		return false
	}
	ctrl := 0
	for _, c := range b {
		if c == 0 {
			return false
		}
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			ctrl++
		}
	}
	return ctrl*50 < len(b)
}

func looksUTF16(b []byte) bool {
	if len(b) < 64 {
		return false
	}
	zeros, printable := 0, 0
	for i := 0; i+1 < len(b); i += 2 {
		if b[i+1] == 0 {
			zeros++
			if b[i] >= 0x20 && b[i] < 0x7F || b[i] == '\n' || b[i] == '\r' || b[i] == '\t' {
				printable++
			}
		}
	}
	pairs := len(b) / 2
	return zeros*10 >= pairs*9 && printable*10 >= pairs*9
}

// wmiRepository recognises the WMI repository's object store. The file has
// no signature: it is a run of 8 KiB pages. What marks it is what it holds:
// records that each begin with a SHA-256 written as 64 hexadecimal
// characters in UTF-16, and the names of WMI's own system classes.
func wmiRepository(r io.ReaderAt, size int64) bool {
	if size < 8192 || size%8192 != 0 {
		return false
	}
	buf := make([]byte, 1<<20)
	n, _ := r.ReadAt(buf, 0)
	buf = buf[:n]
	if !bytes.Contains(buf, []byte("__NAMESPACE")) && !bytes.Contains(buf, []byte("__SystemSecurity")) && !bytes.Contains(buf, []byte("__PARAMETERS")) {
		return false
	}
	runs, run := 0, 0
	for i := 0; i+1 < len(buf); i += 2 {
		c := buf[i]
		if buf[i+1] == 0 && (c >= '0' && c <= '9' || c >= 'A' && c <= 'F') {
			run++
			continue
		}
		if run >= 64 {
			runs++
		}
		run = 0
	}
	// Hashes may start on an odd byte as well.
	run = 0
	for i := 1; i+1 < len(buf); i += 2 {
		c := buf[i]
		if buf[i+1] == 0 && (c >= '0' && c <= '9' || c >= 'A' && c <= 'F') {
			run++
			continue
		}
		if run >= 64 {
			runs++
		}
		run = 0
	}
	return runs >= 8
}

// odlKeystore recognises OneDrive's general.keystore: a short JSON list whose
// objects carry CreatedTime, Key and Version.
func odlKeystore(head []byte) bool {
	t := bytes.TrimPrefix(head, []byte("\xEF\xBB\xBF"))
	if len(t) > 4096 || !bytes.HasPrefix(bytes.TrimSpace(t), []byte("[")) {
		return false
	}
	return bytes.Contains(t, []byte(`"Key"`)) && bytes.Contains(t, []byte(`"Version"`)) && bytes.Contains(t, []byte(`"CreatedTime"`))
}

// PictureType names a raster picture by its first bytes: JPEG, PNG, GIF,
// WebP or BMP, or "". Only these are ever shown in the browser; SVG, which
// can carry script, is not among them.
func PictureType(b []byte) string {
	switch {
	case len(b) >= 4 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF:
		return "JPEG"
	case bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")):
		return "PNG"
	case bytes.HasPrefix(b, []byte("GIF87a")) || bytes.HasPrefix(b, []byte("GIF89a")):
		return "GIF"
	case len(b) >= 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP":
		return "WebP"
	case len(b) >= 18 && b[0] == 'B' && b[1] == 'M' && binary.LittleEndian.Uint32(b[6:]) == 0:
		// "BM" alone is too weak: the reserved field must be zero and the
		// header size one that BMP defines.
		switch binary.LittleEndian.Uint32(b[14:]) {
		case 12, 40, 52, 56, 108, 124:
			return "BMP"
		}
	}
	return ""
}

// dmgTrailer describes a UDIF trailer ("koly", version 4, 512 bytes) at
// the end of the file whose data fork, resource fork and property list lie
// inside the file, or the end marker of a version 1 encrypted image; "" if
// neither.
func dmgTrailer(r io.ReaderAt, size int64) string {
	if size < 512 {
		return ""
	}
	k := make([]byte, 512)
	if n, _ := r.ReadAt(k, size-512); n < 512 {
		return ""
	}
	if string(k[504:]) == "cdsaencr" {
		return `"cdsaencr" at the end: an encrypted Apple disk image (version 1)`
	}
	be := binary.BigEndian
	if string(k[:4]) != "koly" || be.Uint32(k[4:]) != 4 || be.Uint32(k[8:]) != 512 {
		return ""
	}
	in := func(off, n uint64) bool { return off <= uint64(size) && n <= uint64(size)-off }
	if !in(be.Uint64(k[24:]), be.Uint64(k[32:])) || !in(be.Uint64(k[40:]), be.Uint64(k[48:])) || !in(be.Uint64(k[216:]), be.Uint64(k[224:])) {
		return ""
	}
	return `Apple disk image (UDIF): a "koly" trailer in the last 512 bytes whose parts lie inside the file`
}
