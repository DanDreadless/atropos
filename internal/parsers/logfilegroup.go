package parsers

import (
	"fmt"
	"time"

	"github.com/DanDreadless/atropos/internal/timeutil"
)

// The log's operations, read together: NTFS writes a rename as the old name
// removed from its directory and the new name added, for the same file
// record, with no other name of that record between; and a deletion as the
// name removed and then the file record freed ("deallocate file record").
// The separate name events stay on the timeline; these say what they were.

const opDeallocFileRecord = 0x03

type logGroups struct {
	removed map[uint64]logRemoval // by record number: a name removed, its file not yet renamed or freed
	seen    map[string]bool
}

type logRemoval struct {
	e    indexEntry
	path string
	lsn  uint64
}

func newLogGroups() *logGroups {
	return &logGroups{removed: map[uint64]logRemoval{}, seen: map[string]bool{}}
}

// latestOf is the latest of an entry's four times, where an event read from
// a log with no clock is placed.
func latestOf(e indexEntry) time.Time {
	t := e.created
	for _, x := range []time.Time{e.modified, e.changed, e.accessed} {
		if x.After(t) {
			t = x
		}
	}
	return t
}

// nameRemoved remembers a removal until the next operation on its record.
func (g *logGroups) nameRemoved(e indexEntry, path string, lsn uint64) {
	if e.sequence == 0 {
		return
	}
	if len(g.removed) >= 1<<16 {
		g.removed = map[uint64]logRemoval{} // bounded: a hostile log cannot grow it
	}
	g.removed[e.entry] = logRemoval{e, path, lsn}
}

// forget drops a removal once its record has been written afresh.
func (g *logGroups) forget(entry uint64) { delete(g.removed, entry) }

// nameAdded gives the rename when the record's last name operation was the
// removal of another name.
func (g *logGroups) nameAdded(ctx *Context, e indexEntry, path string, rec logRecord, where string) (Event, bool) {
	old, ok := g.removed[e.entry]
	if !ok || e.sequence == 0 {
		return Event{}, false
	}
	delete(g.removed, e.entry)
	if old.e.sequence != e.sequence || old.e.name == e.name && old.e.parentEntry == e.parentEntry {
		return Event{}, false
	}
	key := "renamed|" + old.e.key() + "|" + e.key()
	if g.seen[key] {
		return Event{}, false
	}
	g.seen[key] = true
	typ, verb := "$LogFile-renamed", "renamed"
	if old.e.parentEntry != e.parentEntry {
		typ, verb = "$LogFile-moved", "moved"
		if old.e.name != e.name {
			verb = "moved and renamed"
		}
	}
	stamp, ok := timeutil.FromTimeNative(latestOf(e), "")
	if !ok {
		return Event{}, false
	}
	fields := map[string]any{"entry": e.entry, "sequence": e.sequence, "old_name": old.e.name, "new_name": e.name,
		"old_parent_entry": old.e.parentEntry, "new_parent_entry": e.parentEntry, "old_path": old.path,
		"removed_lsn": old.lsn, "added_lsn": rec.lsn, "is_dir": e.isDir()}
	msg := fmt.Sprintf("%s %s to %s: the log records the old name removed (LSN %d) and the new one added (LSN %d) for the same file record. The log has no clock: this is the latest of the file's own times, so it happened then or later",
		old.path, verb, path, old.lsn, rec.lsn)
	return Event{Stamp: stamp, Type: typ, Category: CatFileSystem, Source: "logfile", Host: ctx.Host, Path: path,
		Message: trunc(clean(msg), maxMessage), Fields: fields, Ref: fmt.Sprintf("%srecord at offset %d, LSN %d", where, rec.offset, rec.lsn)}, true
}

// freed gives the deletion when a record whose name was just removed is
// freed.
func (g *logGroups) freed(ctx *Context, entry uint64, rec logRecord, where string) (Event, bool) {
	old, ok := g.removed[entry]
	if !ok {
		return Event{}, false
	}
	delete(g.removed, entry)
	key := "deleted|" + old.e.key()
	if g.seen[key] {
		return Event{}, false
	}
	g.seen[key] = true
	stamp, ok := timeutil.FromTimeNative(latestOf(old.e), "")
	if !ok {
		return Event{}, false
	}
	fields := map[string]any{"entry": entry, "sequence": old.e.sequence, "name": old.e.name, "parent_entry": old.e.parentEntry,
		"size": old.e.size, "is_dir": old.e.isDir(), "removed_lsn": old.lsn, "freed_lsn": rec.lsn}
	msg := fmt.Sprintf("%s deleted: the log records its name removed (LSN %d) and its file record freed (LSN %d). The log has no clock: this is the latest of the file's own times, so it happened then or later",
		old.path, old.lsn, rec.lsn)
	return Event{Stamp: stamp, Type: "$LogFile-deleted", Category: CatFileSystem, Source: "logfile", Host: ctx.Host, Path: old.path,
		Message: trunc(clean(msg), maxMessage), Fields: fields, Ref: fmt.Sprintf("%srecord at offset %d, LSN %d", where, rec.offset, rec.lsn)}, true
}
