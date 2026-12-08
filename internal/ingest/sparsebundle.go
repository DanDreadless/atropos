package ingest

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/DanDreadless/atropos/internal/detect"
	"github.com/DanDreadless/atropos/internal/imagefs"
	"github.com/DanDreadless/atropos/internal/store"
)

// An Apple sparse bundle is a folder whose Info.plist (recognised by its
// contents) gives the disk's size and band size, and whose disk is in band
// files in its "bands" folder, each named by its number in hex. A band says
// nothing of the bundle it belongs to, so the bands are found as a VMDK
// descriptor's extents are: by their paths beside the Info.plist, inside
// the same archive or image where it came from one; the reader then checks
// each by size. The owner agreed to this second exception to identifying
// by content on 8 December 2026. The token file beside it is taken in the
// same way, to tell an encrypted bundle.

// bundleKey joins a folder and a name as a vmdkKey.
func bundleKey(dir, name string) string {
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

// sparseBundleInfo reads a sparse bundle's Info.plist from the vault.
func (in *Ingester) sparseBundleInfo(e *store.Evidence) (*imagefs.SparseBundleInfo, error) {
	f, err := os.Open(in.V.Path(e.SHA256))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil {
		return nil, err
	}
	return imagefs.ParseSparseBundleInfo(b)
}

// sparseBundleFiles returns the vault copies of a sparse bundle's token,
// then of its bands in order up to the last present: "" for one not in the
// case, or not told apart from another item at the same path with other
// contents. Duplicates are taken: two bands may hold the same data.
func (in *Ingester) sparseBundleFiles(e *store.Evidence) []string {
	info, err := in.sparseBundleInfo(e)
	if err != nil {
		return nil
	}
	all, err := in.S.ListEvidence()
	if err != nil {
		return nil
	}
	dir := vmdkDir(e.Origin)
	tokenKey, bandsDir := bundleKey(dir, "token"), bundleKey(dir, "bands")
	type pick struct {
		sha      string
		conflict bool
	}
	token := pick{}
	bands := map[int64]*pick{}
	last := int64(-1)
	take := func(p *pick, sha string) {
		if p.sha != "" && p.sha != sha {
			p.conflict = true
		}
		p.sha = sha
	}
	for _, o := range all {
		if o.ID == e.ID {
			continue
		}
		k := vmdkKey(o.Origin)
		if k == tokenKey {
			take(&token, o.SHA256)
			continue
		}
		if vmdkDir(o.Origin) != bandsDir {
			continue
		}
		i, ok := imagefs.SparseBundleBand(k[strings.LastIndexByte(k, '/')+1:])
		if !ok || i >= info.Bands() {
			continue
		}
		if bands[i] == nil {
			bands[i] = &pick{}
		}
		take(bands[i], o.SHA256)
		last = max(last, i)
	}
	path := func(p *pick) string {
		if p == nil || p.sha == "" || p.conflict {
			return ""
		}
		return in.V.Path(p.sha)
	}
	out := []string{path(&token)}
	for i := int64(0); i <= last; i++ {
		out = append(out, path(bands[i]))
	}
	return out
}

// parseSparseBundlePart records, for a band or token of a sparse bundle in
// the case, that it is read through the bundle's Info.plist, and does not
// parse it on its own: band 0 would otherwise be read as the start of a
// disk, and its events given twice.
func (in *Ingester) parseSparseBundlePart(e *store.Evidence) (bool, error) {
	if e.Kind == detect.SparseBundle {
		return false, nil
	}
	k := vmdkKey(e.Origin)
	name := k[strings.LastIndexByte(k, '/')+1:]
	dir := vmdkDir(e.Origin)
	var bundleDir, what string
	if name == "token" {
		bundleDir, what = dir, "the token"
	} else if i, ok := imagefs.SparseBundleBand(name); ok && (dir == "bands" || strings.HasSuffix(dir, "/bands")) {
		_ = i
		bundleDir = vmdkDir(dir)
	} else {
		return false, nil
	}
	descs, err := in.S.EvidenceOfKind(detect.SparseBundle)
	if err != nil || len(descs) == 0 {
		return false, nil
	}
	for i := range descs {
		desc := &descs[i]
		if desc.DuplicateOf != nil || vmdkDir(desc.Origin) != bundleDir {
			continue
		}
		info, err := in.sparseBundleInfo(desc)
		if err != nil {
			continue
		}
		if name != "token" {
			n, _ := imagefs.SparseBundleBand(name)
			if n >= info.Bands() {
				continue
			}
			what = fmt.Sprintf("band %x (bytes %d to %d of the disk)", n, n*info.BandSize, min(info.Size, (n+1)*info.BandSize)-1)
		}
		note := fmt.Sprintf("%s of the Apple sparse bundle whose Info.plist is evidence #%d (%s); the disk is read through the Info.plist, so this file is not read on its own. It was matched by its name and folder, as nothing inside it says which bundle it belongs to", what, desc.ID, desc.Name)
		if others, err := in.S.ListEvidence(); err == nil {
			for _, o := range others {
				if o.ID != e.ID && o.SHA256 != e.SHA256 && vmdkKey(o.Origin) == k {
					note += fmt.Sprintf(". Evidence #%d was submitted at the same path with other contents, so neither is read: the bundle reads this part as zeros", o.ID)
					break
				}
			}
		}
		run, err := in.S.BeginRun(e.ID, "sparsebundle-part", "1", "")
		if err != nil {
			return true, err
		}
		digest, err := run.Finish("parsed", note)
		if err != nil {
			return true, err
		}
		return true, in.S.Audit("parse.complete", fmt.Sprintf("evidence:%d", e.ID), map[string]any{
			"run": run.ID, "parser": "sparsebundle-part", "parser_version": "1", "tool_version": store.ToolVersion,
			"status": "parsed", "events": 0, "event_digest": digest, "zone_context": "",
			"sha256": e.SHA256, "warnings": 0, "part_of": desc.ID,
		})
	}
	return false, nil
}
