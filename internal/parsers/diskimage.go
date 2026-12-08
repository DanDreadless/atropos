package parsers

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/DanDreadless/atropos/internal/imagefs"
	"github.com/DanDreadless/atropos/internal/timeutil"
)

// diskImageParser puts the FAT, exFAT, ext2/3/4, XFS and Btrfs volumes of an image on
// the timeline: a volume on its own (a USB stick, a memory card, a Linux
// partition imaged by itself), or the partitions of a raw disk, VHD, VHDX
// or VMDK image. Every name is read, in use or deleted.
//
// NTFS partitions inside an image are not walked here: their file table
// says far more, and the Windows artefacts action copies it out.
type diskImageParser struct{}

func (diskImageParser) Name() string { return "disk-image" }
func (diskImageParser) Version() string {
	return "17 (native: APFS: every volume of a container as a partition, snapshots (what changed or went since each), deleted files from earlier checkpoints, inodes no name leads to, hard links, extended attributes, compressed files (zlib, LZVN, LZFSE), dates added; volumes encrypted with FileVault named only; HFS+ and HFSX: the catalog with hard links, extended attributes (quarantine marks, download addresses), compressed files (zlib, LZVN, LZFSE), dates added, deleted files from unused catalog nodes, node free space and the journal, the journal replayed in memory; Apple partition maps; Btrfs: every subvolume and snapshot, compressed data (zlib, LZO, zstd), deleted names and inodes from old copies of the tree, files deleted while open, inodes in use with no name, extended attributes; XFS versions 4 and 5: names and inodes, deleted names from directory free space, inodes no name leads to, extended attributes; LVM logical volumes, linear and striped, and the metadata history; ext inodes no name leads to (deleted while open, in use, deleted); ext extended attributes (download addresses, capabilities, ACLs, SELinux labels) and inline data past 60 bytes; ext journals replayed in memory when the volume needs recovery, and the inode copies in their committed transactions; VHDX logs replayed in memory; VMDK disks described by a separate descriptor, and differencing VMDK disks read through their parent; shadow copies of NTFS partitions; FAT12/16/32 and exFAT directory entries, deleted and orphaned FAT folders from free clusters; ext2/3/4 inodes and names, deleted names from directory slack, inode times that contradict each other)"
}

func (diskImageParser) Parse(ctx *Context) error {
	var others []imagefs.EWFSegment
	for _, p := range ctx.Segments {
		if p == "" {
			// A VMDK descriptor's extent that is not in the case: its place
			// in the list stands for it.
			others = append(others, imagefs.EWFSegment{})
			continue
		}
		f, err := os.OpenFile(p, os.O_RDONLY, 0)
		if err != nil {
			continue
		}
		defer f.Close()
		if st, err := f.Stat(); err == nil {
			others = append(others, imagefs.EWFSegment{R: f, Size: st.Size()})
		}
	}
	fsys, err := imagefs.OpenSet(ctx.File, ctx.Size, others)
	if err != nil {
		if errors.Is(err, imagefs.ErrNoFileSystem) {
			ctx.Note("%v", err)
			return nil
		}
		ctx.Warn("%v", err)
		return nil
	}
	defer fsys.Close()
	return imageVolumes(ctx, fsys)
}

// imageVolumes walks the FAT, exFAT and ext volumes of an opened image, and
// says what the rest of it holds.
func imageVolumes(ctx *Context, fsys imagefs.FS) error {
	ctx.Fact("image.contents", trunc(fsys.Describe(), 500), "what the image holds, as Atropos opened it")
	for _, p := range imagefs.Partitions(fsys) {
		ctx.Note("%s", p)
	}
	for _, v := range imagefs.ShadowCopiesIn(fsys) {
		if v.Where == "/" {
			continue // a volume on its own: the NTFS parser lists them
		}
		if err := emitShadowCopies(ctx, v.Copies, strings.TrimPrefix(v.Where, "/")); err != nil {
			return err
		}
	}
	if err := lvmHistory(ctx, imagefs.LVMHistory(fsys)); err != nil {
		return err
	}
	fat, ext := imagefs.FATVolumes(fsys), append(append(imagefs.ExtVolumes(fsys), imagefs.XFSVolumes(fsys)...), imagefs.BtrfsVolumes(fsys)...)
	ext = append(append(ext, imagefs.HFSVolumes(fsys)...), imagefs.APFSVolumes(fsys)...)
	if len(fat)+len(ext) == 0 {
		ctx.Note("no FAT, exFAT, ext, XFS, Btrfs, HFS+ or APFS volume in this image to put on the timeline. Open it on the Images tab to browse it and choose what goes on the timeline; for an NTFS partition, the standard artefacts action copies out its file table")
		return nil
	}
	for _, v := range fat {
		if err := fatTimeline(ctx, v); err != nil {
			return err
		}
	}
	for _, v := range ext {
		if err := extTimeline(ctx, v); err != nil {
			return err
		}
	}
	return nil
}

// lvmHistory puts each copy of an LVM volume group's metadata on the
// timeline: LVM writes a new copy for every change, naming the command and
// the time, and older copies stay in the ring buffer until overwritten.
func lvmHistory(ctx *Context, recs []imagefs.LVMRecord) error {
	for _, r := range recs {
		if r.Time <= 0 {
			continue
		}
		stamp, ok := timeutil.FromTimeNative(time.Unix(r.Time, 0), fmt.Sprintf("creation_time %d", r.Time))
		if !ok {
			continue
		}
		what := clean(r.Description)
		if what == "" {
			what = "no description"
		}
		msg := fmt.Sprintf("LVM volume group %s changed (metadata copy %d): %s", clean(r.VG), r.Seqno, what)
		if r.Current {
			msg += " (the current copy)"
		}
		f := map[string]any{"volume_group": clean(r.VG), "vg_id": clean(r.VGID), "seqno": r.Seqno, "description": clean(r.Description),
			"current": r.Current, "read_from": r.Where}
		if r.Host != "" {
			f["creation_host"] = clean(r.Host)
		}
		if err := ctx.Emit(Event{Stamp: stamp, Type: "lvm-metadata-written", Category: CatDevice, Source: "lvm", Host: ctx.Host,
			Message: msg, Fields: f, Ref: fmt.Sprintf("%s, metadata area, copy %d", r.Where, r.Seqno)}); err != nil {
			return err
		}
	}
	if len(recs) > 0 {
		ctx.Fact("lvm.metadata_copies", fmt.Sprint(len(recs)), "copies of LVM volume group metadata found in the image's metadata areas")
	}
	return nil
}
