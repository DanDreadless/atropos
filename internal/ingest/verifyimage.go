package ingest

import (
	"fmt"
	"io"
	"os"

	"github.com/DanDreadless/atropos/internal/detect"
	"github.com/DanDreadless/atropos/internal/imagefs"
	"github.com/DanDreadless/atropos/internal/store"
)

// verifyEWF, in the worker: reads an E01 image's media in full and gives,
// as facts, the hashes computed and those its imaging tool stored.
func verifyEWF(f io.ReaderAt, size int64, others []imagefs.EWFSegment, s sink) error {
	info, err := imagefs.InspectEWF(f, size)
	if err != nil {
		return err
	}
	if info.Segment != 1 {
		return fmt.Errorf("this is segment %d of its image; verify the image from its first segment", info.Segment)
	}
	img, err := imagefs.OpenEWF(imagefs.EWFSegment{R: f, Size: size}, others)
	if err != nil {
		return err
	}
	md5sum, sha1sum, err := img.MediaHashesProgress(func(done, total int64) {
		if s.progress != nil {
			s.progress(fmt.Sprintf("verifying the image again: %d%% (%.1f GB of %.1f GB)", done*100/total, float64(done)/1e9, float64(total)/1e9))
		}
	})
	if err != nil {
		return fmt.Errorf("the image could not be read in full: %v", err)
	}
	for _, kv := range [][2]string{
		{"computed_md5", md5sum}, {"computed_sha1", sha1sum}, {"stored_md5", img.Info.MD5}, {"stored_sha1", img.Info.SHA1},
		{"segments", fmt.Sprint(img.Segments)}, {"media_size", fmt.Sprint(img.Size())},
	} {
		s.fact(kv[0], kv[1], "")
	}
	return nil
}

// VerifyImage reads an E01 image's media in full again, in a worker, and
// compares its hashes with those the imaging tool stored in it, without a
// new parse run. The outcome is added as a fact (ewf.verified_again) and to
// the audit log, and returned in words.
func (in *Ingester) VerifyImage(e *store.Evidence) (string, error) {
	if e.Kind != detect.EWF {
		return "", fmt.Errorf("evidence #%d is %s, not an E01 image", e.ID, e.Kind)
	}
	if e.DuplicateOf != nil {
		return "", fmt.Errorf("evidence #%d duplicates #%d; verify that one", e.ID, *e.DuplicateOf)
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	in.setStatus(func(s *Status) { s.Current, s.CurrentID = e.Name+": verifying the image again", e.ID })
	defer in.setStatus(func(s *Status) { s.CurrentID = 0 })
	got := map[string]string{}
	out := quietSink()
	out.fact = func(k, v, _ string) { got[k] = v }
	out.progress = func(what string) {
		in.setStatus(func(s *Status) { s.Current = e.Name + ": " + what })
		if in.OnProgress != nil {
			in.OnProgress(e.Name, what)
		}
	}
	if _, err := os.Stat(in.V.Path(e.SHA256)); err != nil {
		return "", err
	}
	j := job{Op: "verify-ewf", Path: in.V.Path(e.SHA256), Size: e.Size, Kind: e.Kind, Name: e.Name, Segments: in.segments(e)}
	if err := in.run(j, out); err != nil {
		in.S.Audit("image.verified_again", fmt.Sprintf("evidence:%d", e.ID), map[string]any{"result": "not read", "error": err.Error()})
		return "", err
	}
	md5ok := got["stored_md5"] == "" || got["stored_md5"] == got["computed_md5"]
	sha1ok := got["stored_sha1"] == "" || got["stored_sha1"] == got["computed_sha1"]
	of := fmt.Sprintf("%s bytes of media in %s segment file(s)", got["media_size"], got["segments"])
	var result, words string
	switch {
	case got["stored_md5"] == "" && got["stored_sha1"] == "":
		result, words = "no stored hash", of+" read in full, every chunk passing its checksum; the image stores no hash to compare with"
	case md5ok && sha1ok:
		result, words = "yes", "verified again: "+of+" read in full, with the hash stored in the image when it was made"
	default:
		result, words = "NO", "NOT VERIFIED: "+of+" read in full, and the hash computed (MD5 "+got["computed_md5"]+") is not the one stored in the image (MD5 "+got["stored_md5"]+")"
	}
	if err := in.S.AddFact(e.ID, "ewf.verified_again", result, words+"; MD5 "+got["computed_md5"]+", SHA-1 "+got["computed_sha1"]); err != nil {
		return "", err
	}
	if err := in.S.Audit("image.verified_again", fmt.Sprintf("evidence:%d", e.ID), map[string]any{
		"result": result, "computed_md5": got["computed_md5"], "computed_sha1": got["computed_sha1"],
		"stored_md5": got["stored_md5"], "stored_sha1": got["stored_sha1"], "segments": got["segments"], "media_size": got["media_size"],
	}); err != nil {
		return "", err
	}
	return fmt.Sprintf("Evidence #%d (%s): %s", e.ID, e.Name, words), nil
}

// VerifyImageAsync verifies an image again in the background; the outcome
// is shown as the last result in Status.
func (in *Ingester) VerifyImageAsync(e *store.Evidence) {
	in.begin()
	go func() {
		defer in.end()
		words, err := in.VerifyImage(e)
		if err != nil {
			words = fmt.Sprintf("Evidence #%d (%s) could not be verified again: %v", e.ID, e.Name, err)
		}
		in.lastMu.Lock()
		in.last = words
		in.lastMu.Unlock()
	}()
}
