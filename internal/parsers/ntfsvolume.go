package parsers

import (
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/DanDreadless/atropos/internal/imagefs"
	"github.com/DanDreadless/atropos/internal/timeutil"

	ntfs "www.velocidex.com/golang/go-ntfs/parser"
)

// Limits on what is read from inside a volume. A directory index or a log
// larger than these is not a normal one, and evidence must not be able to
// make Atropos read without end.
const (
	maxIndexStream = 256 << 20
	maxLogFile     = 1 << 30
)

// volumeIndexSlack reads the index of every directory in use on a volume and
// emits what is left in the unused space of each: in its index records
// ($INDEX_ALLOCATION), and in its file record, where a small directory keeps
// its whole index ($INDEX_ROOT). Live entries are not emitted: the file
// table already puts those files on the timeline.
func volumeIndexSlack(ctx *Context, vol *ntfs.NTFSContext, dirs map[int64]string) error {
	ids := make([]int64, 0, len(dirs))
	for id := range dirs {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	mft, mftSize := volumeMFT(vol)
	recovered, fromRoot, dirsWith, failed := 0, 0, 0, 0
	var record []byte
	if mft != nil {
		record = make([]byte, vol.RecordSize) // checked by volumeMFT
	}
	for _, id := range ids {
		streams, err := indexAllocations(vol, id)
		if err != nil {
			failed++
			continue
		}
		dir := dirs[id]
		seen := map[string]bool{}
		var found []indexEntry
		for _, st := range streams {
			if st.size > maxIndexStream {
				ctx.Warn("the index of %s is %d bytes; only the first %d were read", dirs[id], st.size, maxIndexStream)
				st.size = maxIndexStream
			}
			live, slack := readIndexStream(st.r, st.size, func(format string, a ...any) {
				ctx.Warn("index of %s: "+format, append([]any{dir}, a...)...)
			})
			for _, e := range live {
				seen[e.key()] = true
			}
			found = append(found, slack...)
		}
		var rootSlack []indexEntry
		if mft != nil && len(record) >= 0x38 && (id+1)*int64(len(record)) <= mftSize {
			if _, err := mft.ReadAt(record, id*int64(len(record))); err == nil {
				if live, slack, ok := indexRootEntries(record, uint64(id), id*int64(len(record))); ok {
					for _, e := range live {
						seen[e.key()] = true
					}
					rootSlack = slack
				}
			}
		}
		n := 0
		emit := func(e indexEntry, ref string) error {
			if seen[e.key()] {
				return nil // a leftover copy of a live entry
			}
			seen[e.key()] = true
			n++
			return emitIndexEntry(ctx, e, "i30", "$I30-slack",
				"recovered from unused space in the directory's index, so the file was deleted, renamed, moved, or had these times before they changed",
				joinDir(dir, clean(e.name)), ref, map[string]any{"directory": dir, "directory_entry": id})
		}
		for _, e := range found {
			if err := emit(e, fmt.Sprintf("index of MFT entry %d, slack entry at offset %d", id, e.offset)); err != nil {
				return err
			}
		}
		before := n
		for _, e := range rootSlack {
			if err := emit(e, fmt.Sprintf("index root in MFT entry %d, slack entry at offset %d of $MFT", id, e.offset)); err != nil {
				return err
			}
		}
		fromRoot += n - before
		recovered += n
		if n > 0 {
			dirsWith++
		}
	}
	if failed > 0 {
		ctx.Warn("the indexes of %d directories could not be read", failed)
	}
	ctx.Note("directory indexes: %d entries recovered from unused space in %d of %d directories, %d of them from the index root inside a directory's file record. A recovered entry's times are the file's own, as the directory last recorded them, not when it was removed", recovered, dirsWith, len(ids), fromRoot)
	return nil
}

// volumeMFT opens the file table's data, for reading records as they are
// stored; nil if it cannot be opened.
func volumeMFT(vol *ntfs.NTFSContext) (r io.ReaderAt, size int64) {
	defer func() {
		if p := recover(); p != nil {
			r, size = nil, 0
		}
	}()
	if vol.RecordSize < 0x200 || vol.RecordSize > 0x10000 {
		return nil, 0
	}
	rng, err := ntfs.GetDataForPath(vol, "$MFT")
	if err != nil {
		return nil, 0
	}
	return rng, ntfs.RangeSize(rng)
}

type indexStream struct {
	r    io.ReaderAt
	size int64
}

// indexAllocations returns a directory's $INDEX_ALLOCATION streams. The
// library is isolated here: a damaged record must cost one directory.
func indexAllocations(vol *ntfs.NTFSContext, id int64) (out []indexStream, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("parser panic: %v", r)
		}
	}()
	entry, err := vol.GetMFT(id)
	if err != nil {
		return nil, err
	}
	for _, attr := range entry.EnumerateAttributes(vol) {
		if attr.Type().Value == ntfs.ATTR_TYPE_INDEX_ALLOCATION && attr.Name() == "$I30" {
			out = append(out, indexStream{attr.Data(vol), attr.DataSize()})
		}
	}
	return out, nil
}

// volumeLogFile reads the transaction log from inside a volume.
func volumeLogFile(ctx *Context, vol *ntfs.NTFSContext, dirs map[int64]string) (err error) {
	var r io.ReaderAt
	var size int64
	func() {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("parser panic: %v", p)
			}
		}()
		rng, gerr := ntfs.GetDataForPath(vol, "$LogFile")
		if gerr != nil {
			err = gerr
			return
		}
		r, size = rng, ntfs.RangeSize(rng)
	}()
	if err != nil {
		ctx.Warn("the transaction log ($LogFile) could not be opened: %v", err)
		return nil
	}
	if size > maxLogFile {
		ctx.Warn("the transaction log is %d bytes; only the first %d were read", size, maxLogFile)
		size = maxLogFile
	}
	lv := &logVolume{clusterSize: vol.ClusterSize, recordSize: vol.RecordSize,
		dirPath:   func(entry uint64) string { return dirs[int64(entry)] },
		entryPath: func(entry uint64) string { return entryPathNow(vol, dirs, entry) }}
	if _, perr := parseLogFile(ctx, r, size, "$LogFile in the volume, ", lv); perr != nil {
		// A log that cannot be read must not cost the file table already parsed.
		if !errors.Is(perr, errLogUnreadable) {
			return perr // the store refused an event: stop
		}
		ctx.Warn("the transaction log ($LogFile) could not be read: %v", perr)
	}
	return nil
}

// entryPathNow is a file record's path as the file table holds it now: its
// long name under its parent directory's path. The library is isolated
// here: a damaged record names nothing.
func entryPathNow(vol *ntfs.NTFSContext, dirs map[int64]string, entry uint64) (path string) {
	defer func() {
		if recover() != nil {
			path = ""
		}
	}()
	if entry > 1<<40 {
		return ""
	}
	if dir, ok := dirs[int64(entry)]; ok {
		return dir
	}
	m, err := vol.GetMFT(int64(entry))
	if err != nil {
		return ""
	}
	for _, fn := range m.FileName(vol) {
		if fn.NameType().Value == 2 { // the 8.3 name
			continue
		}
		name := clean(fn.Name())
		if dir := dirs[int64(fn.MftReference())]; dir != "" {
			return joinDir(dir, name)
		}
		return name
	}
	return ""
}

// volumeShadowCopies puts the making of each of the volume's shadow copies
// on the timeline. Their contents are browsed on the Images tab.
func volumeShadowCopies(ctx *Context) error {
	copies, err := imagefs.ShadowCopies(ctx.File, ctx.Size)
	if err != nil {
		ctx.Warn("%v", err)
		return nil
	}
	return emitShadowCopies(ctx, copies, "")
}

// emitShadowCopies puts a volume's shadow copies on the timeline; where is
// the partition ("p1"), or empty for a volume on its own.
func emitShadowCopies(ctx *Context, copies []imagefs.ShadowCopy, where string) error {
	if len(copies) == 0 {
		return nil
	}
	for _, c := range copies {
		stamp, ok := timeutil.FromFiletime(c.Created)
		if !ok {
			ctx.Warn("shadow copy %s has no usable creation time", c.ID)
			continue
		}
		fields := map[string]any{"store_id": c.ID, "volume_size": c.VolumeSize, "has_store": c.HasStore}
		ref := fmt.Sprintf("shadow copy catalog entry at offset %d", c.Offset)
		if where != "" {
			fields["partition"] = where
			ref = "partition " + where + ", " + ref
		}
		if err := ctx.Emit(Event{
			Stamp: stamp, Type: "shadow-copy-created", Category: CatFileSystem, Source: "vss", Host: ctx.Host,
			Message: "Volume shadow copy created: {" + c.ID + "}", Fields: fields, Ref: ref,
		}); err != nil {
			return err
		}
	}
	key, on := "vss.shadow_copies", "this volume"
	if where != "" {
		key, on = "vss."+where+".shadow_copies", "partition "+where
	}
	ctx.Fact(key, fmt.Sprint(len(copies)), "volume shadow copies listed in the volume's catalog")
	ctx.Note("%d volume shadow copies are on %s: earlier states of it, which often still hold files since deleted. Each appears on the Images tab as a folder <shadow copy N> at the volume's root, to browse and copy files out of", len(copies), on)
	return nil
}
