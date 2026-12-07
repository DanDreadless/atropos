package ingest

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// A page of the file system event log, gzip as fseventsd writes it: ingest
// takes off the gzip layer, the page inside is recognised by content and
// its records are kept as searchable text, with no events.
func TestFSEventsThroughIngest(t *testing.T) {
	var body bytes.Buffer
	for i, p := range []string{"Users/dan/Downloads/tool.zip", "private/tmp/stage2"} {
		body.WriteString(p)
		body.WriteByte(0)
		binary.Write(&body, binary.LittleEndian, uint64(0x900+i))
		binary.Write(&body, binary.LittleEndian, uint32(0x00800002)) // Removed, File
		binary.Write(&body, binary.LittleEndian, uint64(4242+i))
	}
	page := make([]byte, 12)
	copy(page, "2SLD")
	binary.LittleEndian.PutUint32(page[8:], uint32(12+body.Len()))
	page = append(page, body.Bytes()...)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(page)
	zw.Close()
	for _, mode := range []string{"in-process", "isolated"} {
		t.Run(mode, func(t *testing.T) {
			c := newCase(t)
			if mode == "isolated" {
				c.isolate(t, "atropos-worker")
			}
			p := filepath.Join(t.TempDir(), "0000000000000a01")
			if err := os.WriteFile(p, gz.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}
			c.ingest(t, p)
			for q, want := range map[string]int64{
				"SELECT COUNT(*) FROM evidence WHERE kind = 'fsevents'": 1,
				"SELECT COUNT(*) FROM evidence_text_fts WHERE evidence_text_fts MATCH 'stage2'": 1,
				"SELECT COUNT(*) FROM runs r JOIN run_results x ON x.run_id = r.id JOIN evidence e ON e.id = r.evidence_id WHERE e.kind = 'fsevents' AND x.status = 'parsed' AND x.event_count = 0": 1,
			} {
				if n := c.count(t, q); n != want {
					t.Errorf("%d, want %d: %s", n, want, q)
				}
			}
			c.verifyOK(t)
		})
	}
}
