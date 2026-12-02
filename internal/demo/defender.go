package demo

import (
	"encoding/binary"
	"strings"
)

// Value types of a Defender DetectionHistory record (see
// internal/parsers/defender.go, which reads them).
const (
	dhNumber6  = 0x06
	dhNumber8  = 0x08
	dhFiletime = 0x0A
	dhString   = 0x15
	dhGUID     = 0x1E
	dhBinary   = 0x28
)

func dhVal(typ uint32, data []byte) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(len(data)))
	b = binary.LittleEndian.AppendUint32(b, typ)
	b = append(b, data...)
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	return b
}

func dhNum(n uint32) []byte { return dhVal(dhNumber6, binary.LittleEndian.AppendUint32(nil, n)) }
func dhStr(s string) []byte { return dhVal(dhString, wideZ(s)) }

// detectionRecord is the DetectionHistory record of the mimi.zip
// detection, as Defender keeps it under
// Scans\History\Service\DetectionHistory: the threat (severe, a tool,
// quarantined, found in real time), the file with its size and SHA-256 (both
// made up), who and what was running, and when it was found and dealt with.
func detectionRecord() []byte {
	le := binary.LittleEndian
	var kv []byte
	add := func(key string, typ uint32, val []byte) {
		k := wideZ(key)
		kv = le.AppendUint32(kv, uint32(len(k)))
		kv = append(kv, k...)
		kv = le.AppendUint32(kv, typ)
		kv = append(kv, val...)
	}
	sha := wideZ(strings.Repeat("3e7f", 16))
	add("ThreatTrackingSha256", 6, append(le.AppendUint32(nil, uint32(len(sha))), sha...))
	add("ThreatTrackingStartTime", 4, le.AppendUint64(nil, filetime(icarus("08:47:04"))))
	add("ThreatTrackingSize", 4, le.AppendUint64(nil, 1184512))
	blob := le.AppendUint32(nil, 1)
	blob = le.AppendUint32(blob, 20)
	blob = le.AppendUint32(blob, uint32(len(kv)))
	blob = le.AppendUint32(blob, uint32(24+len(kv)))
	blob = le.AppendUint32(blob, 0)
	blob = le.AppendUint32(blob, uint32(len(kv)))
	blob = append(blob, kv...)
	ft := func(hhmmss string) []byte { return dhVal(dhFiletime, le.AppendUint64(nil, filetime(icarus(hhmmss)))) }
	id := guidBytes(0x7D2E4A19, 0x5C3B, 0x4F8A, [8]byte{0x9E, 0x1D, 0x2C, 0x3B, 0x4A, 0x59, 0x68, 0x77})
	var b []byte
	for _, v := range [][]byte{
		dhVal(dhNumber8, le.AppendUint64(nil, 2147735503)), dhVal(dhGUID, id),
		// The threat: severity 5 (severe), category 34 (tool), status 3 (quarantined), one resource.
		dhStr("Magic.Version:1.2"), dhStr("HackTool:Win64/Mikatz!dha"), dhNum(0), dhNum(5), dhNum(34), dhNum(112), dhNum(4), dhNum(3), dhNum(2), dhNum(1),
		dhStr("Magic.Version:1.2"), dhStr("file"), dhStr(`C:\Users\icarus\Downloads\mimi.zip`), dhNum(0x10000001), dhNum(uint32(len(blob))), dhVal(dhBinary, blob),
		ft("08:47:07"), dhNum(0), dhNum(8), dhVal(dhGUID, make([]byte, 16)), dhNum(1), dhNum(2), dhStr(`OLYMPUS\icarus`), dhNum(3),
		dhStr(`C:\Program Files\Google\Chrome\Application\chrome.exe`),
		dhNum(3), dhNum(0), dhNum(0), ft("08:47:06"), dhNum(0), ft("08:47:07"), dhNum(0), dhNum(0), dhNum(0), dhStr(`NT AUTHORITY\SYSTEM`), dhNum(0),
	} {
		b = append(b, v...)
	}
	return b
}
