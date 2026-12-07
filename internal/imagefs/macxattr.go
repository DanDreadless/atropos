package imagefs

import (
	"strconv"
	"strings"
	"time"

	"github.com/DanDreadless/atropos/internal/plist"
)

// macOS extended attributes that say where a file came from.
//
// com.apple.quarantine is set by the program that saved a download (a
// browser, Mail, AirDrop) and checked by Gatekeeper when the file is first
// opened: "flags;time;agent;event id", the flags and the time (Unix
// seconds) in hex. The event id is the LSQuarantineEventIdentifier of the
// same download in the user's QuarantineEventsV2 database.
//
// com.apple.metadata:kMDItemWhereFroms is a binary property list, an array
// of the address downloaded and the page it was linked from; Safari,
// Chrome and others set it with the quarantine mark, and it stays if the
// mark is removed. kMDItemDownloadedDate is an array holding the date.

const (
	MacQuarantine = "com.apple.quarantine"
	MacWhereFroms = "com.apple.metadata:kMDItemWhereFroms"
	MacDownloaded = "com.apple.metadata:kMDItemDownloadedDate"
)

// Quarantine is a decoded com.apple.quarantine value.
type Quarantine struct {
	Flags   uint32
	Time    time.Time // zero if not given
	Agent   string    // the program that set it
	EventID string
}

// ParseQuarantine decodes com.apple.quarantine.
func ParseQuarantine(v []byte) (Quarantine, bool) {
	parts := strings.Split(strings.TrimRight(string(v), "\x00"), ";")
	if len(parts) < 2 {
		return Quarantine{}, false
	}
	fl, err := strconv.ParseUint(parts[0], 16, 32)
	if err != nil {
		return Quarantine{}, false
	}
	q := Quarantine{Flags: uint32(fl)}
	if t, err := strconv.ParseUint(parts[1], 16, 40); err == nil && t > 0 {
		q.Time = time.Unix(int64(t), 0).UTC()
	}
	if len(parts) > 2 {
		q.Agent = strings.ToValidUTF8(parts[2], "?")
	}
	if len(parts) > 3 {
		q.EventID = strings.ToValidUTF8(parts[3], "?")
	}
	return q, true
}

// QuarantineFlags names the flags of a quarantine mark that are known.
func QuarantineFlags(f uint32) []string {
	var out []string
	for _, x := range []struct {
		bit  uint32
		name string
	}{{0x0001, "downloaded"}, {0x0002, "from a sandboxed program"}, {0x0004, "hard (cannot be cleared by the user)"},
		{0x0040, "approved by the user (opened after the Gatekeeper prompt)"}} {
		if f&x.bit != 0 {
			out = append(out, x.name)
		}
	}
	return out
}

// macStrings reads a binary property list holding an array of strings, or
// a single string.
func macStrings(v []byte) []string {
	d, err := plist.Parse(v)
	if err != nil || d.Root == nil {
		return nil
	}
	var out []string
	switch d.Root.Kind {
	case plist.String:
		out = append(out, d.Root.Str)
	case plist.Array:
		for _, it := range d.Root.Items {
			if it.Kind == plist.String {
				out = append(out, it.Str)
			}
		}
	}
	return out
}

// MacDownloadedDate reads kMDItemDownloadedDate.
func MacDownloadedDate(xs []ExtXattr) (time.Time, bool) {
	for _, x := range xs {
		if x.Name != MacDownloaded {
			continue
		}
		d, err := plist.Parse(x.Value)
		if err != nil || d.Root == nil {
			return time.Time{}, false
		}
		v := d.Root
		if v.Kind == plist.Array && len(v.Items) > 0 {
			v = v.Items[0]
		}
		if v.Kind == plist.Date && !v.Time.IsZero() {
			return v.Time, true
		}
	}
	return time.Time{}, false
}

// macPlistText shows a property list value as text.
func macPlistText(v []byte) (string, bool) {
	d, err := plist.Parse(v)
	if err != nil || d.Root == nil {
		return "", false
	}
	var show func(v *plist.Value) string
	show = func(v *plist.Value) string {
		switch v.Kind {
		case plist.String:
			return v.Str
		case plist.Date:
			return v.Time.UTC().Format(time.RFC3339Nano)
		case plist.Array:
			parts := make([]string, 0, len(v.Items))
			for _, it := range v.Items {
				parts = append(parts, show(it))
			}
			return "[" + strings.Join(parts, ", ") + "]"
		}
		return v.Text()
	}
	if d.Root.Kind != plist.String && d.Root.Kind != plist.Date && d.Root.Kind != plist.Array {
		return "", false
	}
	return show(d.Root), true
}
