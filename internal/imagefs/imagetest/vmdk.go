package imagetest

import (
	"bytes"
	"encoding/binary"
)

// VMDKSparse returns a hosted sparse VMDK extent ("KDMV") holding disk,
// whose length must be a multiple of 4096: grains of 4096 bytes, 512 grain
// table entries to a table, and grains that are all zero left out. Its
// header names no descriptor, as in a disk whose descriptor is a file of
// its own.
func VMDKSparse(disk []byte) []byte {
	const grain, gtes = 4096, 512
	le := binary.LittleEndian
	grains := len(disk) / grain
	tables := (grains + gtes - 1) / gtes
	gdSectors := (tables*4 + 511) / 512
	gtSectors := gtes * 4 / 512
	firstGT := 1 + gdSectors
	firstGrain := firstGT + tables*gtSectors
	out := make([]byte, firstGrain*512)
	h := out[:512]
	copy(h, "KDMV")
	le.PutUint32(h[4:], 1)
	le.PutUint64(h[12:], uint64(len(disk)/512))
	le.PutUint64(h[20:], grain/512)
	le.PutUint32(h[44:], gtes)
	le.PutUint64(h[56:], 1) // grain directory at sector 1
	le.PutUint64(h[64:], uint64(firstGrain))
	copy(h[73:], "\n \r\n")
	for t := 0; t < tables; t++ {
		le.PutUint32(out[512+t*4:], uint32(firstGT+t*gtSectors))
	}
	zero := make([]byte, grain)
	for g := 0; g < grains; g++ {
		b := disk[g*grain : (g+1)*grain]
		if bytes.Equal(b, zero) {
			continue
		}
		le.PutUint32(out[(firstGT+(g/gtes)*gtSectors)*512+(g%gtes)*4:], uint32(len(out)/512))
		out = append(out, b...)
	}
	return out
}
