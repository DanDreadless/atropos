package parsers

import (
	"errors"
	"fmt"
	"strings"

	"github.com/DanDreadless/atropos/internal/imagefs"
)

// dmgParser reads an Apple disk image: a UDIF image (.dmg, any of its
// compressions) or a sparse image (.sparseimage). It records what the image
// says about itself, checks a UDIF image's checksums by reading it in full,
// and puts the volumes of the disk inside on the timeline as the disk-image
// parser does. An encrypted image is named, not opened.
type dmgParser struct{}

func (dmgParser) Name() string { return "dmg-image" }
func (dmgParser) Version() string {
	return "1 (native: UDIF images, uncompressed or compressed with zlib, bzip2, ADC, LZFSE or LZMA, block tables in a property list or a resource fork, each partition's CRC-32 and the master checksum checked; sparse images; encrypted images named only; the volumes inside put on the timeline as by disk-image)"
}

func (dmgParser) Parse(ctx *Context) error {
	if imagefs.IsEncryptedDMG(ctx.File, ctx.Size) {
		ctx.Fact("dmg.format", "encrypted", "the kind of Apple disk image")
		ctx.Note("an encrypted Apple disk image: it is named, not opened, as Atropos does not decrypt. Open it on a Mac with its password (hdiutil attach) and image the volume inside, or convert it to an unencrypted image (hdiutil convert)")
		return nil
	}
	if d, err := imagefs.OpenDMG(ctx.File, ctx.Size); err == nil {
		if err := dmgFacts(ctx, d); err != nil {
			return err
		}
	} else if !strings.Contains(err.Error(), "no UDIF trailer") {
		ctx.Warn("Apple disk image (UDIF): %v", err)
		return nil
	} else {
		ctx.Fact("dmg.format", "sparse image (UDSP)", "the kind of Apple disk image")
	}
	fsys, err := imagefs.Open(ctx.File, ctx.Size)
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

func dmgFacts(ctx *Context, d *imagefs.UDIF) error {
	ctx.Fact("dmg.format", "UDIF "+d.Format(), "the kind of Apple disk image, as hdiutil names it (UDZO zlib, UDBZ bzip2, UDCO ADC, ULFO LZFSE, ULMO LZMA, UDRO uncompressed)")
	ctx.Fact("dmg.compression", d.Methods(), "how the image stores the disk's data")
	ctx.Fact("dmg.media_size", fmt.Sprint(d.Size()), "size in bytes of the disk inside the image")
	switch d.Variant {
	case 1:
		ctx.Fact("dmg.image_type", "device", "the image holds a whole disk")
	case 2:
		ctx.Fact("dmg.image_type", "partition", "the image holds one partition")
	}
	var names []string
	for _, p := range d.Parts {
		names = append(names, fmt.Sprintf("%s (sectors %d to %d)", p.Name, p.First, p.First+p.Count-1))
	}
	ctx.Fact("dmg.block_tables", trunc(strings.Join(names, "; "), 2000), "the parts of the disk as the image lists them, from its "+d.Table)
	if d.Table == "none" {
		ctx.Note("an uncompressed Apple disk image with no block tables: its data is the disk as it is. There is no checksum to verify it by")
		return nil
	}
	check, err := d.Verify(func(done, total int64) {
		ctx.ReportProgress("verifying the image: %d%% (%s of %s)", done*100/total, gb(done), gb(total))
	})
	if err != nil {
		ctx.Warn("the image could not be read in full, so its checksums are not verified: %v", err)
		return nil
	}
	of := fmt.Sprintf("%d bytes of disk in %d block tables", d.Size(), len(d.Parts))
	switch {
	case len(check.Bad) > 0 || check.Master == "NO" || check.DataFork == "NO":
		ctx.Fact("dmg.verified", "NO", "the data read from the image does not have the checksums stored in it")
		what := check.Bad
		if check.Master == "NO" {
			what = append(what, "the master checksum over the block tables")
		}
		if check.DataFork == "NO" {
			what = append(what, "the checksum of the data fork")
		}
		ctx.Warn("NOT VERIFIED: %s read in full, but these do not have the checksum stored in the image: %s. The image has changed since it was made, or was written wrongly", of, strings.Join(what, "; "))
	case check.Parts == 0 && check.Master == "" && check.DataFork == "":
		ctx.Fact("dmg.verified", "no stored checksum", "the image holds no checksum to compare with")
		ctx.Note("%s read in full. The image stores no checksum of its data, so there is nothing to compare with", of)
	default:
		ctx.Fact("dmg.verified", "yes", "every block table's CRC-32, and the master checksum, match the data read")
		ctx.Note("verified: %s read in full, and %d block tables' CRC-32 checksums and the master checksum match those stored in the image when it was made", of, check.Parts)
	}
	return nil
}
