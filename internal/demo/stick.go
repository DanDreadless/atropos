package demo

import (
	"encoding/binary"
	"fmt"
	"time"

	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
)

// fatStamp is a FAT date and time: local wall time to two seconds.
func fatStamp(t time.Time) (date, tm uint16) {
	return uint16((t.Year()-1980)<<9 | int(t.Month())<<5 | t.Day()), uint16(t.Hour()<<11 | t.Minute()<<5 | t.Second()/2)
}

// fatEntry is one 32-byte directory entry. name is the 11-character 8.3
// form; case is Windows NT's lower-case flags (0x08 name, 0x10 extension).
func fatEntry(name string, attr, lower byte, cluster uint16, size uint32, created, modified, accessed time.Time) []byte {
	le := binary.LittleEndian
	e := make([]byte, 32)
	copy(e, name)
	e[11], e[12] = attr, lower
	e[13] = byte(created.Second()%2*100 + created.Nanosecond()/10_000_000)
	cd, ct := fatStamp(created)
	md, mt := fatStamp(modified)
	ad, _ := fatStamp(accessed)
	le.PutUint16(e[14:], ct)
	le.PutUint16(e[16:], cd)
	le.PutUint16(e[18:], ad)
	le.PutUint16(e[22:], mt)
	le.PutUint16(e[24:], md)
	le.PutUint16(e[26:], cluster)
	le.PutUint32(e[28:], size)
	return e
}

// stickVolume is the Kingston stick's FAT16 file system, as it was when
// it was seized: 16 MiB, 2 KiB clusters, labelled KINGSTON, with the serial
// number the prefetch files record for it. Its times are the wall clock of
// whichever computer wrote them, as FAT keeps no zone: WS-ICARUS's is three
// minutes fast.
//
//	\tools             made with the stick; last changed 12:23:10 on
//	                   SRV-DELPHI, when LSASS.DMP was deleted
//	\tools\SVCUPD.EXE  copied on in October, modified before it was copied
//	\tools\LSASS.DMP   deleted: procdump wrote it on WS-ICARUS at 11:53, and
//	                   FAT has lost its first letter; its clusters are free
//	                   but still hold the dump's header
func stickVolume() []byte {
	const bps, spc, reserved, nfats, rootEntries, total, fatSize = 512, 4, 1, 2, 512, 32768, 32
	const cluster = spc * bps
	img := make([]byte, total*bps)
	le := binary.LittleEndian
	b := img[:512]
	copy(b, []byte{0xEB, 0x3C, 0x90})
	copy(b[3:], "MSDOS5.0")
	le.PutUint16(b[11:], bps)
	b[13] = spc
	le.PutUint16(b[14:], reserved)
	b[16] = nfats
	le.PutUint16(b[17:], rootEntries)
	le.PutUint16(b[19:], total)
	b[21] = 0xF8
	le.PutUint16(b[22:], fatSize)
	b[36], b[38] = 0x80, 0x29
	le.PutUint32(b[39:], usbSerial)
	copy(b[43:], "KINGSTON   ")
	copy(b[54:], "FAT16   ")
	b[510], b[511] = 0x55, 0xAA

	made := stick.created.Add(40 * time.Second)
	svcCopied := stick.created.Add(14*time.Minute + 6*time.Second + 300*time.Millisecond)
	svcBuilt := time.Date(2026, 9, 28, 16, 40, 12, 0, time.UTC)
	svcRun := at("12:21:50")
	dumpMade, dumpDone := icarus("11:53:41").Add(200*time.Millisecond), icarus("11:53:44")
	deleted := at("12:23:10")

	const svcSize, dumpSize = 24576, 6 << 20
	svcFirst := uint16(3)
	svcClusters := uint16(svcSize / cluster)
	dumpFirst := svcFirst + svcClusters

	// The FAT: the directory, and svcupd.exe's chain. The dump's chain was
	// freed when it was deleted.
	fat := map[int]uint16{0: 0xFFF8, 1: 0xFFFF, 2: 0xFFFF}
	for c := svcFirst; c < svcFirst+svcClusters; c++ {
		fat[int(c)] = c + 1
	}
	fat[int(svcFirst+svcClusters-1)] = 0xFFFF
	for k := 0; k < nfats; k++ {
		base := (reserved + k*fatSize) * bps
		for c, v := range fat {
			le.PutUint16(img[base+c*2:], v)
		}
	}
	rootOff := (reserved + nfats*fatSize) * bps
	dataOff := rootOff + rootEntries*32
	clusterAt := func(c uint16) int { return dataOff + int(c-2)*cluster }

	label := make([]byte, 32)
	copy(label, "KINGSTON   ")
	label[11] = 0x08
	copy(img[rootOff:], label)
	copy(img[rootOff+32:], fatEntry("TOOLS      ", 0x10, 0x08, 2, 0, made, deleted, deleted))

	var dir []byte
	dir = append(dir, fatEntry(".          ", 0x10, 0, 2, 0, made, deleted, deleted)...)
	dir = append(dir, fatEntry("..         ", 0x10, 0, 0, 0, made, deleted, deleted)...)
	dir = append(dir, fatEntry("SVCUPD  EXE", 0x20, 0x18, svcFirst, svcSize, svcCopied, svcBuilt, svcRun)...)
	dump := fatEntry("LSASS   DMP", 0x20, 0, dumpFirst, dumpSize, dumpMade, dumpDone, deleted)
	dump[0] = 0xE5
	dir = append(dir, dump...)
	copy(img[clusterAt(2):], dir)

	// svcupd.exe: a DOS stub and nothing else of note.
	copy(img[clusterAt(svcFirst):], "MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff")
	copy(img[clusterAt(svcFirst)+0x4E:], "This program cannot be run in DOS mode.\r\r\n$")
	// The dump's first cluster still holds a minidump header.
	d := img[clusterAt(dumpFirst):]
	copy(d, "MDMP")
	le.PutUint16(d[4:], 0xA793)
	le.PutUint32(d[8:], 17)
	le.PutUint32(d[12:], 0x20)
	le.PutUint32(d[20:], uint32(dumpDone.Unix()))
	copy(d[0x400:], wide(`C:\Windows\System32\lsass.exe`))
	return img
}

// stickImage is the stick imaged as an EnCase file with one segment: the
// volume behind an MBR, as the whole device was imaged.
func stickImage() []byte {
	acquired := at("15:30:00").Add(24 * time.Hour).Unix()
	header := fmt.Sprintf("DEMO-2026-11\tEX-03\tKingston DataTraveler 3.0, found at WS-ICARUS\tdemo\tmade-up evidence for the Atropos demo\t7.0\tWindows\t%d\t%d\t0",
		acquired, acquired)
	return imagetest.E01(imagetest.MBR(stickVolume(), 0x06), imagetest.E01Options{Compress: true, Header: header})[0]
}

// stickFiles writes the stick's image, which belongs to no computer.
func stickFiles(dir string) error {
	return put(dir, "USB-stick/KINGSTON-DT3.E01", stickImage())
}
