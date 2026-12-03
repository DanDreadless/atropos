package ingest

import (
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/DanDreadless/atropos/internal/detect"
	"github.com/DanDreadless/atropos/internal/imagefs"
	"github.com/DanDreadless/atropos/internal/store"
)

// A VMDK disk described by a separate descriptor is held in other files,
// its extents, which say nothing of the disk they belong to (a flat extent
// is bare sectors). They are therefore the one thing in Atropos matched by
// name: an extent is the item whose submitted path is the name the
// descriptor gives it, taken from the descriptor's own folder (inside the
// same archive or image, where the descriptor came from one). The reader
// then checks each by size against the descriptor. The owner agreed to this
// exception to identifying by content on 3 December 2026.

// vmdkKey is a path compared without regard to case or the kind of slash.
func vmdkKey(p string) string {
	return strings.ToLower(path.Clean(strings.ReplaceAll(p, `\`, "/")))
}

// vmdkDir is the folder an item was submitted from, as a vmdkKey.
func vmdkDir(origin string) string {
	k := vmdkKey(origin)
	if i := strings.LastIndexByte(k, '/'); i >= 0 {
		return k[:i]
	}
	return ""
}

// vmdkDescriptor reads a descriptor item from the vault.
func (in *Ingester) vmdkDescriptor(e *store.Evidence) (*imagefs.VMDKDescriptor, error) {
	f, err := in.V.Open(e.SHA256)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, err
	}
	return imagefs.ParseVMDKDescriptor(b)
}

// vmdkWanted gives the paths, as vmdkKeys, of a descriptor's extents that
// have a file, in its order.
func vmdkWanted(e *store.Evidence, d *imagefs.VMDKDescriptor) []string {
	dir := vmdkDir(e.Origin)
	var out []string
	for _, x := range d.Extents {
		if x.File == "" {
			continue
		}
		out = append(out, vmdkKey(dir+"/"+x.File))
	}
	return out
}

// vmdkExtents returns the vault copy of each of a descriptor's extents
// that has a file, in its order, and "" for one not in the case (or not
// told apart from another item submitted at the same path with other
// contents).
func (in *Ingester) vmdkExtents(e *store.Evidence) []string {
	d, err := in.vmdkDescriptor(e)
	if err != nil {
		return nil
	}
	all, err := in.S.ListEvidence()
	if err != nil {
		return nil
	}
	byPath := map[string][]store.Evidence{}
	for _, o := range all {
		if o.ID != e.ID && o.DuplicateOf == nil {
			k := vmdkKey(o.Origin)
			byPath[k] = append(byPath[k], o)
		}
	}
	var out []string
	for _, want := range vmdkWanted(e, d) {
		p := ""
		if c := byPath[want]; len(c) > 0 {
			sha := c[0].SHA256
			same := true
			for _, o := range c[1:] {
				same = same && o.SHA256 == sha
			}
			if same {
				p = in.V.Path(sha)
			}
		}
		out = append(out, p)
	}
	return out
}

// parseVMDKExtent records, for an item that a descriptor in the case names
// as an extent, that it is read through that descriptor, and does not
// parse it on its own: a flat extent would otherwise be read as the part
// of a disk it holds, and its events given twice.
func (in *Ingester) parseVMDKExtent(e *store.Evidence) (bool, error) {
	if e.Kind == detect.VMDKDescriptor {
		return false, nil
	}
	descs, err := in.S.EvidenceOfKind(detect.VMDKDescriptor)
	if err != nil || len(descs) == 0 {
		return false, nil
	}
	me := vmdkKey(e.Origin)
	for i := range descs {
		desc := &descs[i]
		if desc.DuplicateOf != nil || vmdkDir(desc.Origin) != vmdkDir(e.Origin) {
			continue
		}
		d, err := in.vmdkDescriptor(desc)
		if err != nil {
			continue
		}
		for n, want := range vmdkWanted(desc, d) {
			if want != me {
				continue
			}
			run, err := in.S.BeginRun(e.ID, "vmdk-extent", "1", "")
			if err != nil {
				return true, err
			}
			digest, err := run.Finish("parsed", fmt.Sprintf("extent %d of the VMDK disk described by evidence #%d (%s), which names this file; the disk is read through the descriptor, so this file is not read on its own. It was matched by its name and folder, as nothing inside an extent says which disk it belongs to", n+1, desc.ID, desc.Name))
			if err != nil {
				return true, err
			}
			return true, in.S.Audit("parse.complete", fmt.Sprintf("evidence:%d", e.ID), map[string]any{
				"run": run.ID, "parser": "vmdk-extent", "parser_version": "1", "tool_version": store.ToolVersion,
				"status": "parsed", "events": 0, "event_digest": digest, "zone_context": "",
				"sha256": e.SHA256, "warnings": 0, "extent_of": desc.ID,
			})
		}
	}
	return false, nil
}
