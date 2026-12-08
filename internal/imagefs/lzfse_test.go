package imagefs

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/rand"
	"os"
	"testing"

	"github.com/DanDreadless/atropos/internal/imagefs/imagetest"
)

// libfmos's test data (fetched by scripts/fetch-testdata.sh): an LZVN
// stream and an LZFSE block with a packed header, as Apple's tools make
// them.
func TestLZFSESamples(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile("../../testdata/lzfse/" + name)
		if err != nil {
			t.Skip("testdata/lzfse not present: run scripts/fetch-testdata.sh")
		}
		return b
	}
	got, err := lzvnDecode(read("lzvn.1"), 1<<20)
	if err != nil || string(got) != "My compressed file\n" {
		t.Errorf("lzvn: %q %v", got, err)
	}
	got, err = lzfseDecode(read("lzfse.1"), 1<<20)
	if sum := fmt.Sprintf("%x", sha256.Sum256(got)); err != nil || len(got) != 4096 || sum != "d32c64f8f92f45c39852623ffc8d3d8442e4906b3dae8b5a6700ab80470e8e06" {
		t.Errorf("lzfse: %d bytes, %s, %v", len(got), sum, err)
	}
	if _, err := lzfseDecode(read("lzfse.1"), 4000); err == nil {
		t.Error("lzfse: more than the limit")
	}
}

func lzTestData() []byte {
	var b bytes.Buffer
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&b, "The quick brown fox %d jumps over the lazy dog.\n", i%97)
	}
	x := uint32(1)
	for i := 0; i < 20000; i++ { // noise, then the text again from far back
		x = x*1103515245 + 12345
		b.WriteByte(byte(x >> 16))
	}
	b.Write(b.Bytes()[100:30000])
	b.Write(bytes.Repeat([]byte{0}, 5000))
	return b.Bytes()
}

// The LZVN decoder against every form of opcode, and LZFSE's stored and
// LZVN blocks.
func TestLZVNRoundTrip(t *testing.T) {
	data := lzTestData()
	z := imagetest.LZVN(data)
	got, err := lzvnDecode(z, len(data))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("%d of %d bytes, %v", len(got), len(data), err)
	}
	if len(z) > len(data)/2 {
		t.Errorf("compressed to %d of %d bytes: the encoder is not using matches", len(z), len(data))
	}
	if _, err := lzvnDecode(z, len(data)-1); err == nil {
		t.Error("lzvn: more than the limit")
	}
	s := imagetest.LZFSEStream(data)
	got, err = lzfseDecode(s, len(data))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("lzfse stream: %d of %d bytes, %v", len(got), len(data), err)
	}
	// A resource fork of chunks, the first stored.
	fork := imagetest.LZVNResourceFork(data)
	got, err = decmpfsDecode(decmpfs{method: 8, size: int64(len(data))}, bytes.NewReader(fork), int64(len(fork)))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("method 8: %d of %d bytes, %v", len(got), len(data), err)
	}
	for _, c := range []struct {
		m    uint32
		data []byte
	}{{7, imagetest.LZVN(data[:3000])}, {7, append([]byte{6}, data[:3000]...)}, {11, imagetest.LZFSEStream(data[:3000])}} {
		got, err := decmpfsDecode(decmpfs{method: c.m, size: 3000, inline: c.data}, nil, 0)
		if err != nil || !bytes.Equal(got, data[:3000]) {
			t.Errorf("method %d: %d bytes, %v", c.m, len(got), err)
		}
	}
}

// Damaged streams must not crash, hang or write past their limit.
func TestLZCorrupt(t *testing.T) {
	data := lzTestData()[:40000]
	streams := [][]byte{imagetest.LZVN(data), imagetest.LZFSEStream(data)}
	if b, err := os.ReadFile("../../testdata/lzfse/lzfse.1"); err == nil {
		streams = append(streams, b)
	}
	rng := rand.New(rand.NewSource(3))
	for round := 0; round < 3000; round++ {
		s := append([]byte(nil), streams[round%len(streams)]...)
		for k := 0; k < 1+rng.Intn(6); k++ {
			s[rng.Intn(len(s))] ^= byte(1 + rng.Intn(255))
		}
		if rng.Intn(4) == 0 {
			s = s[:rng.Intn(len(s))]
		}
		limit := 1 + rng.Intn(50000)
		var got []byte
		if round%len(streams) == 0 {
			got, _ = lzvnDecode(s, limit)
		} else {
			got, _ = lzfseDecode(s, limit)
		}
		if len(got) > limit {
			t.Fatalf("round %d: %d bytes past a limit of %d", round, len(got), limit)
		}
	}
}
