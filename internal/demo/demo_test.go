package demo

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

func tree(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		out[filepath.ToSlash(rel)] = b
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The demo evidence is the same on every run, and demo/evidence in the
// repository is exactly what the generator writes: change the generator,
// then run go run ./scripts/mkdemo -out demo/evidence (into an emptied
// folder) and commit both.
func TestDemoIsReproducibleAndCommitted(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	if err := Write(a); err != nil {
		t.Fatal(err)
	}
	if err := Write(b); err != nil {
		t.Fatal(err)
	}
	first, second := tree(t, a), tree(t, b)
	if len(first) < 30 {
		t.Fatalf("only %d files", len(first))
	}
	for p, data := range first {
		if !bytes.Equal(data, second[p]) {
			t.Errorf("%s differs between two runs", p)
		}
	}
	committed := tree(t, filepath.Join("..", "..", "demo", "evidence"))
	var names []string
	for p := range first {
		names = append(names, p)
	}
	sort.Strings(names)
	for _, p := range names {
		if !bytes.Equal(first[p], committed[p]) {
			t.Errorf("demo/evidence/%s is not what the generator writes now; regenerate it", p)
		}
	}
	for p := range committed {
		if _, ok := first[p]; !ok {
			t.Errorf("demo/evidence/%s is not written by the generator; remove it", p)
		}
	}
}
