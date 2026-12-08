package parsers

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/DanDreadless/atropos/internal/imagefs"
	"github.com/DanDreadless/atropos/internal/timeutil"
)

// extTimeline puts an ext2/3/4, XFS or Btrfs volume's names on the
// timeline with their inodes' times, which are UTC. A deleted name found in a directory's
// unused space gets its inode's times only while the inode is free: once
// the inode belongs to another file, those times are that file's.
func extTimeline(ctx *Context, v imagefs.ExtVolume) error {
	src, walk, what, repair := "ext", imagefs.WalkExt, "an ext2, ext3 or ext4 volume in the image", "e2fsck"
	var bst imagefs.BtrfsStats
	var hst imagefs.HFSStats
	var ast imagefs.APFSStats
	switch {
	case v.IsAPFS():
		src, what, repair = "apfs", "an APFS volume in the image", "fsck_apfs"
		walk = func(r io.ReaderAt, size int64, fn func(imagefs.ExtEntry) error) error {
			var err error
			ast, err = imagefs.WalkAPFSStats(r, v.Offset, size, v.Index, fn)
			return err
		}
	case v.IsHFS():
		src, what, repair = "hfs", "an HFS+ volume in the image", "fsck_hfs"
		walk = func(r io.ReaderAt, size int64, fn func(imagefs.ExtEntry) error) error {
			var err error
			hst, err = imagefs.WalkHFSStats(r, size, fn)
			return err
		}
	case v.IsXFS():
		src, walk, what, repair = "xfs", imagefs.WalkXFS, "an XFS volume in the image", "xfs_repair"
	case v.IsBtrfs():
		src, what, repair = "btrfs", "a Btrfs volume in the image", "btrfs check"
		walk = func(r io.ReaderAt, size int64, fn func(imagefs.ExtEntry) error) error {
			var err error
			bst, err = imagefs.WalkBtrfsStats(r, size, fn)
			return err
		}
	}
	btrfs, hfs, apfs := src == "btrfs", src == "hfs", src == "apfs"
	mac := hfs || apfs
	key := src
	if v.Where != "/" {
		key += "." + strings.TrimPrefix(v.Where, "/")
	}
	ctx.Fact(key+".volume", v.Describe, what)
	if hfs {
		ctx.Fact(key+".volume_id", v.UUID, "the volume's 64-bit identifier, from the Finder information in its volume header")
	} else if apfs {
		ctx.Fact(key+".volume_uuid", v.UUID, "the volume's UUID, which diskutil and macOS's logs use to name it")
		if v.Role != "" {
			ctx.Fact(key+".volume_role", v.Role, "the volume's role in its container (System, Data, Preboot and so on)")
		}
	} else {
		ctx.Fact(key+".volume_uuid", v.UUID, "the volume's UUID, which /etc/fstab and the kernel's logs use to name it")
	}
	if v.Label != "" {
		ctx.Fact(key+".volume_label", v.Label, "volume label from the superblock")
	}
	names, deleted, reused, freed, unnamed, unchanged := 0, 0, 0, 0, map[string]int{}, 0
	paths := map[uint64]string{} // an inode's first name, for the journal's copies
	err := walk(v.R, v.Size, func(e imagefs.ExtEntry) error {
		if e.Unchanged {
			// A snapshot's file, the same in the subvolume it was taken
			// from: its times are already on the timeline there.
			unchanged++
			return nil
		}
		if e.Orphan != "" {
			k := e.Orphan
			if strings.HasPrefix(k, "deleted while open") {
				k = "deleted while open"
			}
			unnamed[k]++
		} else {
			names++
		}
		if !e.InodeReused && !btrfs && !mac {
			if p, ok := paths[e.Inode]; !ok || p == "" {
				paths[e.Inode] = e.Path
			}
		}
		if e.Deleted {
			deleted++
		}
		if e.InodeReused {
			// No time belongs to this name; it is counted, not emitted.
			reused++
			return nil
		}
		path := e.Path
		if v.Where != "/" {
			path = v.Where + e.Path
		}
		fields := map[string]any{
			"name": path[strings.LastIndex(path, "/")+1:], "inode": e.Inode, "type": e.Type, "size": e.Size,
			"mode": fmt.Sprintf("%06o", e.Mode), "uid": e.UID, "gid": e.GID, "links": e.Links,
			"volume": v.Describe, "volume_uuid": v.UUID,
		}
		if e.Target != "" {
			fields["link_target"] = e.Target
		}
		if e.FormerPath != "" {
			fp := e.FormerPath
			if v.Where != "/" {
				fp = v.Where + fp
			}
			fields["former_path"] = fp
		}
		if btrfs {
			fields["subvolume"] = e.Subvolume
			if e.SubvolumeRoot {
				fields["subvolume_root"] = true
			}
			if e.Snapshot {
				fields["snapshot"] = true
			}
			if e.OldTree {
				fields["tree_generation"] = e.Generation
			}
		}
		if hfs {
			delete(fields, "volume_uuid")
			fields["volume_id"] = v.UUID
			fields["catalog_id"] = e.Inode
			delete(fields, "inode")
			if e.Backup.Valid {
				fields["backup_date"] = e.Backup.T.Format(time.RFC3339)
			}
			if e.Flags != 0 {
				fields["bsd_flags"] = fmt.Sprintf("0x%x", e.Flags)
			}
			if e.FinderType != string(make([]byte, 4)) && e.FinderType != "" {
				fields["finder_type"], fields["finder_creator"] = clean(e.FinderType), clean(e.Creator)
			}
			if e.Compression != "" {
				fields["compression"] = e.Compression
			}
			if e.Type != "directory" && e.Links == 1 {
				delete(fields, "links")
			}
		}
		if apfs {
			if v.Role != "" {
				fields["volume_role"] = v.Role
			}
			if e.Flags != 0 {
				fields["bsd_flags"] = fmt.Sprintf("0x%x", e.Flags)
			}
			if e.Compression != "" {
				fields["compression"] = e.Compression
			}
			if e.IsDir || e.Links == 1 {
				delete(fields, "links")
			}
			if e.Snapshot {
				fields["snapshot"] = clean(e.SnapshotName)
				fields["since_snapshot"] = e.SinceSnapshot
			}
		}
		origin, referrer := extAttrFields(fields, e.Xattrs)
		if mac {
			hfsQuarantineFields(fields, e.Xattrs)
		}
		if e.XattrErr != nil {
			fields["xattr_error"] = trunc(e.XattrErr.Error(), 300)
		}
		ref := fmt.Sprintf("inode %d; name at byte %d of directory inode %d", e.Inode, e.DirOffset, e.Dir)
		if btrfs {
			ref = fmt.Sprintf("subvolume %d, inode %d; name at index %d of directory inode %d", e.Subvolume, e.Inode, e.DirOffset, e.Dir)
			if e.OldTree {
				ref += fmt.Sprintf("; from an old copy of the tree written in transaction %d", e.Generation)
			}
		}
		if hfs {
			ref = fmt.Sprintf("catalog id %d; record in folder id %d", e.Inode, e.Dir)
			if e.FoundIn != "" {
				ref += "; found in " + e.FoundIn
			}
		}
		if apfs {
			ref = fmt.Sprintf("inode %d; name in folder inode %d", e.Inode, e.Dir)
			switch {
			case e.Snapshot:
				ref += fmt.Sprintf("; snapshot %q (transaction %d)", clean(e.SnapshotName), e.Generation)
			case e.FoundIn != "":
				ref += "; found in " + e.FoundIn
			}
		}
		if v.Where != "/" {
			ref = fmt.Sprintf("partition %s, %s", strings.TrimPrefix(v.Where, "/"), ref)
		}
		what := ""
		if e.Snapshot {
			what = "; as it was in the snapshot " + clean(e.SnapshotName) + ", and changed since"
			if e.SinceSnapshot == "gone since" {
				what = "; as it was in the snapshot " + clean(e.SnapshotName) + ", and no longer in the volume: deleted (or moved off it) since the snapshot was taken. Its contents can be copied out of the snapshot's folder on the Images tab"
			}
		}
		if e.Deleted {
			fields["deleted"] = true
			fields["recovered_from_slack"] = true
			what = "; a deleted name, recovered from unused space in its directory, whose inode is still free. Deleting a file sets its inode's changed and modified times to when it happened"
			if src == "xfs" {
				what = "; a deleted name, recovered from free space in its directory, whose inode is still free. XFS clears a freed inode's type, size and map of its data but keeps its times; deleting sets the changed time to when it happened"
			}
			if hfs {
				delete(fields, "recovered_from_slack")
				fields["found_in"] = e.FoundIn
				what = "; a deleted file or folder, its catalog record recovered from " + e.FoundIn + ". The times are the file's as last recorded; the deletion itself is not dated, and its data may since have been overwritten"
			}
			if apfs {
				delete(fields, "recovered_from_slack")
				fields["found_in"] = e.FoundIn
				fields["checkpoint_transaction"] = e.Generation
				what = "; a deleted file or folder, its inode and name recovered from the tree of " + e.FoundIn + ": APFS writes changed metadata to new places, and the container keeps its last few checkpoints. The times are the file's as last recorded; the deletion itself is not dated (it came after that checkpoint), and its data may since have been overwritten"
			}
			if btrfs {
				delete(fields, "recovered_from_slack")
				fields["recovered_from_old_tree"] = true
				what = fmt.Sprintf("; a deleted name, recovered with its inode from an old copy of the tree (transaction %d): Btrfs writes changed metadata to new places and leaves the old copies until the space is reused. The times are the file's as last written before it was deleted; the deletion itself is not dated", e.Generation)
			}
		}
		gone := e.Deleted
		if e.Orphan != "" {
			fields["orphan"] = e.Orphan
			ref = fmt.Sprintf("inode %d; no name leads to it", e.Inode)
			if btrfs {
				ref = fmt.Sprintf("subvolume %d, inode %d; no name leads to it", e.Subvolume, e.Inode)
				if e.OldTree {
					ref += fmt.Sprintf("; from an old copy of the tree written in transaction %d", e.Generation)
				}
			}
			if v.Where != "/" {
				ref = fmt.Sprintf("partition %s, %s", strings.TrimPrefix(v.Where, "/"), ref)
			}
			if apfs {
				ref = fmt.Sprintf("inode %d; no name leads to it", e.Inode)
				if v.Where != "/" {
					ref = fmt.Sprintf("partition %s, %s", strings.TrimPrefix(v.Where, "/"), ref)
				}
			}
			switch {
			case apfs && strings.HasPrefix(e.Orphan, "deleted while open"):
				fields["deleted"] = true
				gone = true
				what = "; no folder names it and the volume keeps it in its private folder: deleted while a program still had it open, so the volume was imaged while mounted or the system stopped first." + formerName(fields) + " Its contents can be copied out from " + imagefs.OrphanDir + " on the Images tab"
			case apfs:
				what = "; an inode in use that no folder names (fsck_apfs would report it): its name was removed without freeing it, or a folder was damaged." + formerName(fields)
			case hfs:
				fields["deleted"] = true
				gone = true
				ref = fmt.Sprintf("catalog id %d; in the volume's hidden folder", e.Inode)
				what = "; deleted while a program still had it open: macOS moves such a file into the volume's hidden folder (" + path + ") and removes it when it is closed, so the volume was imaged while mounted or the system stopped first. Its contents can be copied out on the Images tab"
			case strings.HasPrefix(e.Orphan, "deleted while open"):
				fields["deleted"] = true
				gone = true
				what = "; deleted while a program still had it open, so its inode and data were kept (the volume lists it " +
					strings.TrimSuffix(strings.TrimPrefix(e.Orphan, "deleted while open ("), ")") +
					"): the volume was imaged while mounted or the system stopped before the file was closed." + formerName(fields) + " Its contents can be copied out from " + imagefs.OrphanDir + " on the Images tab. Deleting sets its changed time to when it happened"
			case e.Orphan == "in use, no name":
				what = "; an inode in use that no directory names (" + repair + " would move it to lost+found): its name was removed without freeing it, or a directory was damaged"
			default:
				fields["deleted"] = true
				gone = true
				what = "; a deleted file or folder whose name survives nowhere (its folder was deleted too, or the name was overwritten), found in the inode table. Its data is not recoverable from the inode: deletion clears the map of where it was. Deleting sets its changed and modified times to when it happened"
				if src == "xfs" {
					what = "; a deleted file or folder whose name survives nowhere (its folder was deleted too, or the name was overwritten), found in the inode table. XFS clears a freed inode's type, size and map of its data, so neither its kind nor its data can be told from it; its times stay, and deleting sets the changed time to when it happened"
				}
				if btrfs {
					fields["recovered_from_old_tree"] = true
					what = fmt.Sprintf("; a deleted file or folder whose inode survives in an old copy of the tree (transaction %d) but whose name does not. The times are the file's as last written before it was deleted; the deletion itself is not dated", e.Generation)
				}
			}
			if e.Orphan == "in use, no name" || e.Orphan == "deleted, no name" {
				fields["unnamed"] = true
			}
		}
		var t [4]time.Time
		for i, x := range []imagefs.ExtTime{e.Modified, e.Accessed, e.Changed, e.Born} {
			if x.Valid {
				t[i] = x.T
			}
		}
		// Times no ordinary operation can give. Every change to the data
		// or to the modified time sets the changed time to the present,
		// and the creation time is set once, with the changed time, when
		// the inode is given out; so neither can be later than the changed
		// time. Setting a time into the future (touch -d), editing the
		// inode directly (debugfs) or moving the clock back can.
		if c := e.Changed; c.Valid {
			var odd []string
			if e.Modified.Valid && e.Modified.T.Sub(c.T) > time.Second {
				odd = append(odd, "modified-after-changed")
			}
			if e.Born.Valid && e.Born.T.Sub(c.T) > time.Second {
				odd = append(odd, "created-after-changed")
			}
			if len(odd) > 0 {
				fields["time_contradictions"] = odd
				what += "; " + strings.Join(odd, ", ") + ": its times contradict each other (see the timestamp checks)"
			}
		}
		groups := macb(t[0], t[1], t[2], t[3])
		keys := make([]time.Time, 0, len(groups))
		for k := range groups {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i].Before(keys[j]) })
		for _, k := range keys {
			stamp, ok := timeutil.FromTimeNative(k, "")
			if !ok {
				continue
			}
			typ := src + " " + groups[k]
			if gone {
				typ = "deleted " + typ
			}
			if err := ctx.Emit(Event{
				Stamp: stamp, Type: typ, MACB: groups[k], Category: CatFileSystem, Source: src, Host: ctx.Host, Path: path,
				Message: fmt.Sprintf("%s %s  %s %s (%d bytes)%s", src, groups[k], e.Type, path, e.Size, what),
				Fields:  fields, Ref: ref,
			}); err != nil {
				return err
			}
		}
		if origin != "" || referrer != "" {
			if err := extDownload(ctx, src, e, path, origin, referrer, fields, ref); err != nil {
				return err
			}
		}
		if mac {
			if err := hfsExtraEvents(ctx, src, e, path, fields, ref); err != nil {
				return err
			}
		}
		if e.InodeFree && e.DeletedAt.Valid {
			if e.Orphan == "" {
				freed++
			}
			if stamp, ok := timeutil.FromTimeNative(e.DeletedAt.T, ""); ok {
				how := "and the name was recovered from its directory"
				if e.Orphan != "" {
					how = "and no name for it survives"
				}
				if err := ctx.Emit(Event{
					Stamp: stamp, Type: "inode freed (deletion time)", Category: CatDeletion, Source: "ext", Host: ctx.Host, Path: path,
					Message: fmt.Sprintf("Deleted: %s %s; its inode %d was freed at this time, %s", e.Type, path, e.Inode, how),
					Fields:  fields, Ref: ref,
				}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		ctx.Warn("%s: %v", v.Describe, err)
	}
	switch {
	case apfs:
		msg := fmt.Sprintf("%d names (%d of them names of files shared by hard links)", names-deleted-ast.SnapChanged-ast.SnapGone, ast.HardLinks)
		if ast.Snapshots > 0 {
			msg += fmt.Sprintf("; %s read, in which %d files changed and %d went since they were taken (%d others read there are the same now and left off the timeline)", plural(ast.Snapshots, "snapshot"), ast.SnapChanged, ast.SnapGone, ast.SnapUnchanged)
		}
		if ast.Checkpoints > 0 {
			msg += fmt.Sprintf("; %d deleted files and folders recovered from %s of the container; %s of files that still exist (renamed, moved or a hard link removed) are not put on the timeline", ast.Deleted, plural(ast.Checkpoints, "earlier checkpoint"), plural(ast.Earlier, "earlier name"))
		} else {
			msg += "; the container holds no earlier checkpoint of this volume to look for deleted files in"
		}
		ctx.Note("%s: %s", v.Describe, msg)
		if ast.SnapErrors > 0 {
			ctx.Warn("%s: %d snapshots could not be read", v.Describe, ast.SnapErrors)
		}
		if ast.Note != "" {
			ctx.Note("%s: %s", v.Describe, ast.Note)
		}
		if len(unnamed) > 0 {
			ctx.Note("%s: inodes no name leads to: %d deleted while still open, %d in use with no name", v.Describe, unnamed["deleted while open"], unnamed["in use, no name"])
		}
		return nil
	case hfs:
		ctx.Note("%s: %d names (%d of them names of files shared by hard links); %d deleted files and folders recovered from catalog records (%d from catalog nodes no longer in use, %d from the free space of nodes in use, %d from copies of catalog nodes in the journal, which held %d block lists); %s of files that still exist (renamed or moved) are not put on the timeline", v.Describe,
			names-deleted, hst.HardLinks, hst.Deleted, hst.FromUnused, hst.FromSlack, hst.FromJournal, hst.JournalLists, plural(hst.Earlier, "earlier name"))
		if hst.ReplayNote != "" {
			ctx.Note("%s: %s", v.Describe, hst.ReplayNote)
		}
		if len(unnamed) > 0 {
			ctx.Note("%s: %d files deleted while still open, kept in the volume's hidden folder", v.Describe, unnamed["deleted while open"])
		}
		return nil
	case btrfs:
		ctx.Note("%s: %d names in the top level, %s and %s; %d of them deleted names recovered from old copies of the tree (%d tree blocks read from the metadata space%s); %d deleted names whose inode was not found are counted but not put on the timeline; %s of files that still exist (renamed, moved or a hard link removed) are not put on it", v.Describe,
			names, plural(bst.Subvolumes, "subvolume"), plural(bst.Snapshots, "snapshot"), deleted, bst.OldBlocks, map[bool]string{true: ", stopped at the limit", false: ""}[bst.OldCapped], reused, plural(bst.Earlier, "earlier name"))
		if unchanged > 0 {
			ctx.Note("%s: %d entries in snapshots are the same, unchanged, as in the subvolume the snapshot was taken from, and are left off the timeline (their times are there under the subvolume's path); the Images tab shows every snapshot in full", v.Describe, unchanged)
		}
	case src == "xfs":
		ctx.Note("%s: %d names, %d of them deleted names recovered from directory free space; %d deleted names whose inode now belongs to another file, or whose inode number was partly overwritten on a volume with inode numbers over 32 bits, are counted but not put on the timeline", v.Describe, names, deleted, reused)
	default:
		ctx.Note("%s: %d names, %d of them deleted names recovered from directory slack (%d with a deletion time); %d deleted names whose inode now belongs to another file are counted but not put on the timeline", v.Describe, names, deleted, freed, reused)
	}
	if len(unnamed) > 0 {
		from := "from the inode table"
		if btrfs {
			from = "from the subvolumes' trees and old copies of them"
		}
		ctx.Note("%s: inodes no name leads to, %s: %d deleted while still open, %d in use with no name, %d deleted with no name left", v.Describe, from,
			unnamed["deleted while open"], unnamed["in use, no name"], unnamed["deleted, no name"])
	}
	if src == "xfs" {
		ctx.Note("%s: the XFS log (its journal) is not read: on a volume imaged while mounted, its last changes may be in the log and not yet in place", v.Describe)
		return nil
	}
	if btrfs {
		if bst.LogTree {
			ctx.Warn("%s: the volume has a log tree, changes made durable by fsync since its last commit, which the kernel replays at the next mount; it is not read, so those last changes are missing here", v.Describe)
		}
		if bst.Unreadable > 0 {
			ctx.Warn("%s: %d chunks are on other devices of the volume (it spans %d) or striped across them, and cannot be read from this image; what is in them is missing", v.Describe, bst.Unreadable, bst.Devices)
		}
		return nil
	}
	return extJournalTimeline(ctx, v, key, paths)
}

// extAttrFields adds an inode's extended attributes to its events' fields:
// all of them, shown as text, under "xattrs", and the ones searched for
// on their own besides. It returns the download addresses.
func extAttrFields(fields map[string]any, xs []imagefs.ExtXattr) (origin, referrer string) {
	if len(xs) == 0 {
		return "", ""
	}
	all := map[string]string{}
	for _, x := range xs {
		all[clean(x.Name)] = clean(imagefs.ExtXattrText(x))
		switch x.Name {
		case "security.capability":
			if caps, eff, ok := imagefs.ExtCapabilities(x.Value); ok {
				fields["capabilities"] = caps
				fields["capabilities_effective"] = eff
			}
		case "security.selinux":
			fields["selinux_label"] = all[x.Name]
		case "system.posix_acl_access":
			fields["acl"] = all[x.Name]
		}
	}
	fields["xattrs"] = all
	origin, referrer = clean(imagefs.ExtOrigin(xs)), clean(imagefs.ExtReferrer(xs))
	if origin != "" {
		fields["origin_url"] = trunc(origin, 2000)
	}
	if referrer != "" {
		fields["referrer_url"] = trunc(referrer, 2000)
	}
	return origin, referrer
}

// extDownload puts a file's recorded download address on the timeline, at
// the file's creation time (or, on volumes without one, its modified
// time): the browser or tool sets the attribute as it saves the file.
func extDownload(ctx *Context, src string, e imagefs.ExtEntry, path, origin, referrer string, fields map[string]any, ref string) error {
	at, basis := e.Born, "creation time"
	if !at.Valid {
		at, basis = e.Modified, "modified time (the volume records no creation time)"
	}
	if !at.Valid {
		return nil
	}
	stamp, ok := timeutil.FromTimeNative(at.T, "")
	if !ok {
		return nil
	}
	f := map[string]any{}
	for k, v := range fields {
		f[k] = v
	}
	f["time_from"] = basis
	msg := "Downloaded: " + path
	if origin != "" {
		msg += " from " + trunc(origin, 500)
	}
	if referrer != "" {
		msg += " (referred by " + trunc(referrer, 500) + ")"
	}
	msg += "; recorded in its extended attributes by the browser or tool that saved it, dated by the file's " + basis
	if e.Deleted {
		msg += "; a deleted file, whose inode is still free"
	}
	return ctx.Emit(Event{Stamp: stamp, Type: "download recorded on file", Category: CatBrowser, Source: src, Host: ctx.Host, Path: path,
		Message: msg, Fields: f, Ref: ref + ", extended attributes"})
}

// extJournalTimeline puts the inodes each committed transaction in the
// volume's journal changed on the timeline at the commit time: the inode as
// it was then, beside what it is now. The commit time is the kernel's own
// clock at the moment of the change, kept apart from the inode's times, so a
// file whose times were later set back still shows when it was really
// written.
func extJournalTimeline(ctx *Context, v imagefs.ExtVolume, key string, paths map[uint64]string) error {
	j, err := imagefs.ReadExtJournal(v.R, v.Size)
	if j == nil {
		if err != nil && !strings.Contains(err.Error(), "has no journal") {
			ctx.Note("%s: journal not read: %v", v.Describe, err)
		}
		return nil
	}
	if err != nil {
		ctx.Warn("%s: journal: %v", v.Describe, err)
	}
	desc := fmt.Sprintf("%s; %d committed transactions still in it", j.Describe, j.Transactions)
	if j.Oldest.Valid {
		desc += fmt.Sprintf(", committed from %s to %s", j.Oldest.T.Format(time.RFC3339), j.Newest.T.Format(time.RFC3339))
	}
	ctx.Fact(key+".journal", desc, "the volume's journal (jbd2): each committed transaction is a dated copy of the blocks it changed")
	day := func(t imagefs.ExtTime) string {
		if !t.Valid {
			return ""
		}
		return t.T.Format("2006-01-02 15:04:05.000000000")
	}
	for _, c := range j.Copies {
		stamp, ok := timeutil.FromTimeNative(c.Commit.T, fmt.Sprintf("transaction %d commit time", c.Seq))
		if !ok {
			continue
		}
		path, named := paths[uint64(c.Inode)]
		shown := path
		if v.Where != "/" && named {
			path = v.Where + path
			shown = path
		}
		if !named {
			path, shown = "", fmt.Sprintf("inode %d (no name for it was found)", c.Inode)
		}
		fields := map[string]any{
			"inode": c.Inode, "transaction": c.Seq, "journal_block": c.JournalBlock, "type": c.Type, "size": c.Size,
			"mode": fmt.Sprintf("%06o", c.Mode), "uid": c.UID, "gid": c.GID, "links": c.Links, "now": c.Now,
			"volume": v.Describe, "volume_uuid": v.UUID,
		}
		for k, t := range map[string]imagefs.ExtTime{"copy_modified": c.Modified, "copy_accessed": c.Accessed, "copy_changed": c.Changed,
			"copy_born": c.Born, "copy_deleted": c.DeletedAt, "now_modified": c.NowModified, "now_born": c.NowBorn} {
			if t.Valid {
				fields[k] = day(t)
			}
		}
		state := fmt.Sprintf("%s, %d bytes, %d links, modified %s", c.Type, c.Size, c.Links, day(c.Modified))
		if c.DeletedAt.Valid {
			state = fmt.Sprintf("%s being deleted at %s", c.Type, day(c.DeletedAt))
		}
		now := map[string]string{
			"unchanged":     "the inode is the same today",
			"changed since": "the inode has changed since",
			"deleted since": "the file has been deleted since, and this is its inode as it was before",
			"reused":        "the inode now belongs to another file",
			"unknown":       "the inode today could not be read",
		}[c.Now]
		msg := fmt.Sprintf("ext journal transaction %d committed: %s written as %s; %s", c.Seq, shown, state, now)
		if len(c.Odd) > 0 {
			fields["journal_contradictions"] = c.Odd
			msg += "; " + strings.Join(c.Odd, ", ") + " since this copy (see the timestamp checks)"
		}
		ref := fmt.Sprintf("journal block %d, transaction %d, inode %d", c.JournalBlock, c.Seq, c.Inode)
		if v.Where != "/" {
			ref = fmt.Sprintf("partition %s, %s", strings.TrimPrefix(v.Where, "/"), ref)
		}
		if err := ctx.Emit(Event{Stamp: stamp, Type: "ext journal inode copy", Category: CatFileSystem, Source: "ext-journal", Host: ctx.Host,
			Path: path, Message: msg, Fields: fields, Ref: ref}); err != nil {
			return err
		}
	}
	note := fmt.Sprintf("%s: %d inode copies from the journal's committed transactions are on the timeline at their commit times", v.Describe, len(j.Copies))
	if j.Capped {
		note += fmt.Sprintf(" (the first %d; the rest were not read)", imagefs.ExtJournalMaxCopies)
	}
	ctx.Note("%s", note)
	return nil
}

// formerName says what a file deleted while open was called, when an old
// copy of the tree kept its name.
func formerName(fields map[string]any) string {
	if p, ok := fields["former_path"].(string); ok {
		return " It was " + p + ", by an old copy of the tree."
	}
	return ""
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}
