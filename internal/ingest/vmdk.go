package ingest

import (
	"fmt"
	"os"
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

// vmdkDescriptor reads the descriptor of a VMDK item from the vault: a
// descriptor file, or the one inside a monolithic disk (nil if none).
func (in *Ingester) vmdkDescriptor(e *store.Evidence) (*imagefs.VMDKDescriptor, error) {
	f, err := os.Open(in.V.Path(e.SHA256))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return imagefs.VMDKDescriptorOf(f, e.Size)
}

// vmdkParents gives, for a disk whose descriptor is d, the files of its
// parent, the parent's extents, its parent, and so on, as the reader takes
// them (imagefs.openVMDKParent). A parent is the VMDK item in the case
// whose descriptor's CID is the parentCID: found by content, as VMware
// itself checks it. "" stands for a parent not found, or not told apart
// from another disk of the same CID with other contents.
func (in *Ingester) vmdkParents(self *store.Evidence, d *imagefs.VMDKDescriptor) []string {
	if d == nil || !d.Differencing() {
		return nil
	}
	var cands []store.Evidence
	for _, k := range []string{detect.VMDKDescriptor, detect.VMDK} {
		list, _ := in.S.EvidenceOfKind(k)
		cands = append(cands, list...)
	}
	descs := map[int64]*imagefs.VMDKDescriptor{}
	seen := map[int64]bool{self.ID: true}
	var out []string
	for depth := 0; d.Differencing() && depth < 16; depth++ {
		var found *store.Evidence
		ambiguous := false
		for i := range cands {
			c := &cands[i]
			if seen[c.ID] || c.DuplicateOf != nil {
				continue
			}
			cd, ok := descs[c.ID]
			if !ok {
				cd, _ = in.vmdkDescriptor(c)
				descs[c.ID] = cd
			}
			if cd == nil || cd.CID != d.ParentCID {
				continue
			}
			if found != nil && found.SHA256 != c.SHA256 {
				ambiguous = true
			}
			if found == nil {
				found = c
			}
		}
		if found == nil || ambiguous {
			return append(out, "")
		}
		seen[found.ID] = true
		out = append(out, in.V.Path(found.SHA256))
		if found.Kind == detect.VMDKDescriptor {
			out = append(out, in.vmdkExtents(found)...)
		}
		d = descs[found.ID]
	}
	return out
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
	if err != nil || d == nil {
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
		if err != nil || d == nil {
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
