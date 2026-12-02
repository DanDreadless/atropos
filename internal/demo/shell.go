package demo

import (
	"encoding/binary"
	"time"

	"github.com/DanDreadless/atropos/internal/artw"
)

// dosDateTime packs a time as shell items store it (two-second precision).
func dosDateTime(t time.Time) (date, tm uint16) {
	return uint16((t.Year()-1980)<<9 | int(t.Month())<<5 | t.Day()), uint16(t.Hour()<<11 | t.Minute()<<5 | t.Second()/2)
}

// guidBytes lays out a GUID as Windows stores it (the first three groups
// little-endian).
func guidBytes(a uint32, b, c uint16, d [8]byte) []byte {
	le := binary.LittleEndian
	g := le.AppendUint32(nil, a)
	g = le.AppendUint16(g, b)
	g = le.AppendUint16(g, c)
	return append(g, d[:]...)
}

// rootItem is a root folder item (type 0x1F) naming a known folder.
func rootItem(guid []byte) []byte {
	b := []byte{20, 0, 0x1F, 0x50}
	return append(b, guid...)
}

// driveItem is a drive item (type 0x2F), "E:\".
func driveItem(letter byte) []byte {
	b := make([]byte, 25)
	b[0] = 25
	b[2] = 0x2F
	copy(b[3:], []byte{letter, ':', '\\'})
	return b
}

// folderItem is a folder entry (type 0x31) with the version 9 extension
// block Windows 10 and 11 write: modified time in the item, created and
// accessed in the block, and the long name.
func folderItem(short, long string, modified, created, accessed time.Time) []byte {
	le := binary.LittleEndian
	b := make([]byte, 14)
	b[2] = 0x31
	d, t := dosDateTime(modified)
	le.PutUint16(b[8:], d)
	le.PutUint16(b[10:], t)
	le.PutUint16(b[12:], 0x10)
	b = append(b, append([]byte(short), 0)...)
	if len(b)%2 == 1 {
		b = append(b, 0)
	}
	e := make([]byte, 0x2E)
	le.PutUint16(e[2:], 9)
	copy(e[4:], []byte{0x04, 0x00, 0xEF, 0xBE})
	d, t = dosDateTime(created)
	le.PutUint16(e[8:], d)
	le.PutUint16(e[10:], t)
	d, t = dosDateTime(accessed)
	le.PutUint16(e[12:], d)
	le.PutUint16(e[14:], t)
	e = append(e, wideZ(long)...)
	e = append(e, 0, 0)
	le.PutUint16(e, uint16(len(e)))
	b = append(b, e...)
	le.PutUint16(b, uint16(len(b)))
	return b
}

// usrClass writes icarus's UsrClass.dat with the folders he opened in
// Explorer: the USB stick and its tools folder at 11:52, and Downloads.
func usrClass(dir string) error {
	start := icarus("00:00:00").Add(-200 * 24 * time.Hour)
	root := &artw.Key{Name: "ROOT", Written: start}
	bag := `Local Settings\Software\Microsoft\Windows\Shell\BagMRU`
	thisPC := guidBytes(0x20D04FE0, 0x3AEA, 0x1069, [8]byte{0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30, 0x30, 0x9D})
	userFiles := guidBytes(0x59031A47, 0x3F72, 0x44A7, [8]byte{0x89, 0xC5, 0x55, 0x95, 0xFE, 0x6B, 0x30, 0xEE})
	stickMade := at("09:00:00").Add(-50 * 24 * time.Hour)
	root.Path(bag, icarus("11:52:30")).Values = []artw.Value{
		bin("0", rootItem(thisPC)), bin("1", rootItem(userFiles)), bin("MRUListEx", mruListEx(0, 1))}
	root.Path(bag+`\0`, icarus("11:52:30")).Values = []artw.Value{bin("0", driveItem('E')), bin("MRUListEx", mruListEx(0))}
	root.Path(bag+`\0\0`, icarus("11:52:30")).Values = []artw.Value{
		bin("0", folderItem("tools", "tools", icarus("11:52:18"), stickMade, icarus("11:52:18"))), bin("MRUListEx", mruListEx(0))}
	root.Path(bag+`\0\0\0`, icarus("11:52:30"))
	root.Path(bag+`\1`, icarus("08:45:10")).Values = []artw.Value{
		bin("0", folderItem("DOWNLO~1", "Downloads", icarus("08:47:06"), start, icarus("08:47:06"))), bin("MRUListEx", mruListEx(0))}
	root.Path(bag+`\1\0`, icarus("08:45:10"))
	hive, err := artw.Hive(root, `\??\C:\Users\icarus\AppData\Local\Microsoft\Windows\UsrClass.dat`, icarus("12:30:00"))
	if err != nil {
		return err
	}
	return put(dir, "WS-ICARUS/Users/icarus/AppData/Local/Microsoft/Windows/UsrClass.dat", hive)
}
