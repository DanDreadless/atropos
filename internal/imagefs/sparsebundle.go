package imagefs

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"

	"github.com/DanDreadless/atropos/internal/plist"
)

// An Apple sparse bundle (.sparsebundle) is a folder: Info.plist (and its
// copy Info.bckup) gives the size of the disk and of its bands; the
// "bands" folder holds band i of the disk in a file named i in hex ("0",
// "a", "10"); a band never written has no file and reads as zeros, and a
// band file may be shorter than a band, the rest being zeros. "token" is
// empty, or holds the encryption header of an encrypted bundle, whose bands
// are encrypted.
//
// Nothing in a band says which bundle it belongs to, so the bands are
// found by name beside the Info.plist (see internal/ingest/sparsebundle.go):
// the second exception, after VMDK extents, to identifying files by their
// contents, agreed by the owner on 8 December 2026. The Info.plist itself
// is recognised by its contents.
//
// Written from Joachim Metz's notes (Keramics, "Mac OS sparse bundle
// format") and the bundles hdiutil makes.

// SparseBundleType is the bundle type an Info.plist of a sparse bundle gives.
const SparseBundleType = "com.apple.diskimage.sparsebundle"

// SparseBundleInfo is what a sparse bundle's Info.plist says.
type SparseBundleInfo struct {
	BandSize int64 // bytes in a full band
	Size     int64 // bytes of disk
	Version  int64 // bundle-backingstore-version
}

// Bands is how many bands the disk has room for.
func (i *SparseBundleInfo) Bands() int64 { return (i.Size + i.BandSize - 1) / i.BandSize }

// ParseSparseBundleInfo reads a sparse bundle's Info.plist (XML or binary).
func ParseSparseBundleInfo(b []byte) (*SparseBundleInfo, error) {
	if len(b) > 1<<20 {
		return nil, errors.New("too large for a sparse bundle's Info.plist")
	}
	doc, err := plist.Parse(b)
	if err != nil {
		return nil, err
	}
	root := doc.Root
	if root.Get("diskimage-bundle-type").Text() != SparseBundleType {
		return nil, errors.New("not a sparse bundle's Info.plist")
	}
	num := func(k string) (int64, bool) {
		v := root.Get(k)
		if v == nil || v.Kind != plist.Int || v.Big {
			return 0, false
		}
		return v.Int, true
	}
	info := &SparseBundleInfo{}
	var ok1, ok2 bool
	info.BandSize, ok1 = num("band-size")
	info.Size, ok2 = num("size")
	info.Version, _ = num("bundle-backingstore-version")
	switch {
	case !ok1 || !ok2:
		return nil, errors.New("the Info.plist of a sparse bundle without its band-size or size")
	case info.BandSize < 512 || info.BandSize > 4<<30:
		return nil, fmt.Errorf("a band of %d bytes is not credible", info.BandSize)
	case info.Size <= 0 || info.Size > 1<<50:
		return nil, fmt.Errorf("a disk of %d bytes is not credible", info.Size)
	}
	return info, nil
}

// IsSparseBundleInfo reports whether b, a whole file, is a sparse bundle's
// Info.plist.
func IsSparseBundleInfo(b []byte) bool {
	if !plist.IsXML(b) && !plist.IsBinary(b) {
		return false
	}
	_, err := ParseSparseBundleInfo(b)
	return err == nil
}

// SparseBundleBand gives the band a file of the bands folder holds: its
// name is the band's number in hex, lower case, without leading zeros.
func SparseBundleBand(name string) (int64, bool) {
	if name == "" || len(name) > 13 || (len(name) > 1 && name[0] == '0') {
		return 0, false
	}
	for _, c := range name {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(name, 16, 64)
	return n, err == nil
}

type sparseBundle struct {
	info    *SparseBundleInfo
	bands   []EWFSegment // by band; R nil for one not present
	present int
}

// openSparseBundle reads the disk of a sparse bundle whose Info.plist is r;
// others are its token, then its bands in order, "" (a nil R) standing for
// a band not present.
func openSparseBundle(r io.ReaderAt, size int64, others []EWFSegment) (*sparseBundle, error) {
	if size > 1<<20 {
		return nil, errors.New("too large for a sparse bundle's Info.plist")
	}
	b, err := readAt(r, 0, int(size))
	if err != nil {
		return nil, err
	}
	info, err := ParseSparseBundleInfo(b)
	if err != nil {
		return nil, err
	}
	if len(others) > 0 && others[0].R != nil && IsEncryptedDMG(others[0].R, others[0].Size) {
		return nil, ErrEncryptedDMG
	}
	s := &sparseBundle{info: info}
	if len(others) > 1 {
		s.bands = others[1:]
	}
	if int64(len(s.bands)) > info.Bands() {
		s.bands = s.bands[:info.Bands()]
	}
	for i, band := range s.bands {
		if band.R == nil {
			continue
		}
		if band.Size > info.BandSize {
			return nil, fmt.Errorf("band %x is %d bytes, more than the bundle's band size of %d", i, band.Size, info.BandSize)
		}
		s.present++
	}
	if s.present == 0 {
		return nil, fmt.Errorf("none of the %d bands of this sparse bundle is in the case: add the bundle's folder, with its bands folder", info.Bands())
	}
	return s, nil
}

func (s *sparseBundle) Size() int64 { return s.info.Size }

func (s *sparseBundle) Describe() string {
	d := fmt.Sprintf("an Apple sparse bundle (%d of %d bands of %d KiB present", s.present, s.info.Bands(), s.info.BandSize>>10)
	if s.info.Version != 1 {
		d += fmt.Sprintf(", backing store version %d", s.info.Version)
	}
	return d + ")"
}

func (s *sparseBundle) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	done := 0
	for done < len(p) {
		if off >= s.info.Size {
			return done, io.EOF
		}
		b, in := off/s.info.BandSize, off%s.info.BandSize
		n := min(int64(len(p)-done), s.info.BandSize-in, s.info.Size-off)
		dst := p[done : done+int(n)]
		got := 0
		if b < int64(len(s.bands)) && s.bands[b].R != nil && in < s.bands[b].Size {
			var err error
			got, err = s.bands[b].R.ReadAt(dst[:min(n, s.bands[b].Size-in)], in)
			if err != nil && err != io.EOF {
				return done, err
			}
		}
		clear(dst[got:]) // a band not written, or written short
		done += int(n)
		off += n
	}
	return done, nil
}

// OpenFiles opens the files at paths as segments for OpenSet, "" giving an
// empty segment that keeps its place. Past a few dozen files (a sparse
// bundle may have tens of thousands of bands) each is opened when first
// read, and only the most recently read few are kept open. close closes
// them all.
func OpenFiles(paths []string) (segs []EWFSegment, close func()) {
	const direct = 64
	pool := &filePool{max: 32}
	var opened []*os.File
	for _, p := range paths {
		if p == "" {
			segs = append(segs, EWFSegment{})
			continue
		}
		if len(paths) <= direct {
			f, err := os.OpenFile(p, os.O_RDONLY, 0)
			if err != nil {
				segs = append(segs, EWFSegment{})
				continue
			}
			opened = append(opened, f)
			if st, err := f.Stat(); err == nil {
				segs = append(segs, EWFSegment{R: f, Size: st.Size()})
			} else {
				segs = append(segs, EWFSegment{})
			}
			continue
		}
		st, err := os.Stat(p)
		if err != nil {
			segs = append(segs, EWFSegment{})
			continue
		}
		segs = append(segs, EWFSegment{R: &lazyFile{pool: pool, path: p}, Size: st.Size()})
	}
	return segs, func() {
		for _, f := range opened {
			f.Close()
		}
		pool.closeAll()
	}
}

type filePool struct {
	mu   sync.Mutex
	max  int
	open []*lazyFile // least recently read first
}

type lazyFile struct {
	pool *filePool
	path string
	f    *os.File
}

func (l *lazyFile) ReadAt(p []byte, off int64) (int, error) {
	pl := l.pool
	pl.mu.Lock()
	defer pl.mu.Unlock()
	if l.f == nil {
		f, err := os.OpenFile(l.path, os.O_RDONLY, 0)
		if err != nil {
			return 0, err
		}
		l.f = f
		if len(pl.open) >= pl.max {
			old := pl.open[0]
			old.f.Close()
			old.f = nil
			pl.open = pl.open[1:]
		}
	} else {
		for i, o := range pl.open {
			if o == l {
				pl.open = append(pl.open[:i], pl.open[i+1:]...)
				break
			}
		}
	}
	pl.open = append(pl.open, l)
	return l.f.ReadAt(p, off)
}

func (pl *filePool) closeAll() {
	pl.mu.Lock()
	defer pl.mu.Unlock()
	for _, o := range pl.open {
		o.f.Close()
		o.f = nil
	}
	pl.open = nil
}
