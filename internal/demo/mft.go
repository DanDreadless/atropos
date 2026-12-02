package demo

import (
	"encoding/binary"
	"time"
)

// mftAttr builds one resident attribute.
func mftAttr(typ uint32, name string, content []byte) []byte {
	le := binary.LittleEndian
	n := wide(name)
	a := make([]byte, 24)
	le.PutUint16(a[10:], 24)
	a = append(a, n...)
	for len(a)%8 != 0 {
		a = append(a, 0)
	}
	le.PutUint32(a[16:], uint32(len(content)))
	le.PutUint16(a[20:], uint16(len(a)))
	a = append(a, content...)
	for len(a)%8 != 0 {
		a = append(a, 0)
	}
	le.PutUint32(a[0:], typ)
	le.PutUint32(a[4:], uint32(len(a)))
	a[9] = byte(len(n) / 2)
	return a
}

// fileRecord assembles a 1024-byte file record with its update sequence
// applied, as NTFS writes it.
func fileRecord(entry uint32, dir bool, attrs ...[]byte) []byte {
	le := binary.LittleEndian
	rec := make([]byte, 1024)
	copy(rec, "FILE")
	le.PutUint16(rec[4:], 0x30)
	le.PutUint16(rec[6:], 3)
	le.PutUint16(rec[0x10:], 1)
	le.PutUint16(rec[0x12:], 1)
	le.PutUint16(rec[0x14:], 0x38)
	flags := uint16(1)
	if dir {
		flags |= 2
	}
	le.PutUint16(rec[0x16:], flags)
	le.PutUint32(rec[0x1C:], 1024)
	le.PutUint32(rec[0x2C:], entry)
	off := 0x38
	for _, a := range attrs {
		off += copy(rec[off:], a)
	}
	le.PutUint32(rec[off:], 0xFFFFFFFF)
	le.PutUint32(rec[0x18:], uint32(off+8))
	le.PutUint16(rec[0x30:], 0xBEEF)
	for i := 1; i <= 2; i++ {
		copy(rec[0x30+i*2:], rec[i*512-2:i*512])
		le.PutUint16(rec[i*512-2:], 0xBEEF)
	}
	return rec
}

// times4 is created, modified, record changed, accessed.
type times4 [4]time.Time

func same4(t time.Time) times4 { return times4{t, t, t, t} }

func stdInfo(t times4) []byte {
	b := make([]byte, 72)
	for i, x := range t {
		binary.LittleEndian.PutUint64(b[i*8:], filetime(x))
	}
	return b
}

func fileName(parent uint32, name string, t times4, dir bool) []byte {
	le := binary.LittleEndian
	b := make([]byte, 66)
	le.PutUint64(b[0:], uint64(parent)|1<<48)
	for i, x := range t {
		le.PutUint64(b[8+i*8:], filetime(x))
	}
	if dir {
		le.PutUint32(b[56:], 0x10000000)
	}
	b[64], b[65] = byte(len([]rune(name))), 3
	return append(b, wide(name)...)
}

// mft writes WS-ICARUS's file table, cut down to the files of the story: the
// download with the stream that marks it as from the internet, and the
// program the cleared PowerShell started, whose $STANDARD_INFORMATION
// creation time was set back to 2019 while its $FILE_NAME times kept the
// truth. Times are as WS-ICARUS's clock had them.
func mft() []byte {
	installed := icarus("09:12:00").Add(-400 * 24 * time.Hour)
	profile := icarus("08:30:00").Add(-200 * 24 * time.Hour)
	zone := []byte("[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://tools.example.com/downloads/\r\nHostUrl=https://tools.example.com/downloads/procdump64.exe\r\n")
	file := func(entry, parent uint32, name string, si, fn times4, dir bool, extra ...[]byte) []byte {
		attrs := append([][]byte{mftAttr(0x10, "", stdInfo(si)), mftAttr(0x30, "", fileName(parent, name, fn, dir))}, extra...)
		if !dir {
			attrs = append([][]byte{attrs[0], attrs[1], mftAttr(0x80, "", []byte("MZ"))}, extra...)
		}
		return fileRecord(entry, dir, attrs...)
	}
	recs := [][]byte{
		file(0, 5, "$MFT", same4(installed), same4(installed), false),
		file(1, 5, "$MFTMirr", same4(installed), same4(installed), false),
		make([]byte, 1024), make([]byte, 1024), make([]byte, 1024),
		file(5, 5, ".", same4(installed), same4(installed), true),
		file(6, 5, "Users", same4(installed), same4(installed), true),
		file(7, 6, "icarus", same4(profile), same4(profile), true),
		file(8, 7, "Downloads", times4{profile, icarus("08:47:06"), icarus("08:47:06"), icarus("08:47:06")}, same4(profile), true),
		file(9, 8, "procdump64.exe", times4{icarus("08:44:50"), icarus("08:44:58"), icarus("08:44:58"), icarus("11:53:40")}, same4(icarus("08:44:50")), false,
			mftAttr(0x80, "Zone.Identifier", zone)),
		file(10, 7, "AppData", same4(profile), same4(profile), true),
		file(11, 10, "Local", same4(profile), same4(profile), true),
		file(12, 11, "Temp", times4{profile, icarus("10:51:08"), icarus("10:51:08"), icarus("10:51:08")}, same4(profile), true),
		// Timestomped: $STANDARD_INFORMATION says 2019, $FILE_NAME says 10:51.
		file(13, 12, "upd.exe", times4{time.Date(2019, 3, 12, 8, 0, 0, 0, time.UTC), time.Date(2019, 3, 12, 8, 0, 0, 0, time.UTC), icarus("10:51:09"), icarus("10:51:09")},
			same4(icarus("10:51:08")), false),
	}
	var out []byte
	for _, r := range recs {
		out = append(out, r...)
	}
	return out
}
