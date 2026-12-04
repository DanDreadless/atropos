package parsers

import (
	"bytes"
	"fmt"
	"strings"
)

// The standard artefacts copy-out cannot bring some of a Linux system's
// identity as files the timeline can recognise: /etc/hostname and
// /etc/timezone are a single word each, and /etc/localtime is usually a
// symbolic link whose target is the zone's name. So the copy-out writes them
// into one small text file of its own, headed LinuxDetailsHeader and saying
// where each value was read, and this reader turns it into facts.

// LinuxDetailsHeader is the first line of the file the copy-out writes.
const LinuxDetailsHeader = "Atropos: Linux system details read from a disk image"

// linuxDetailFacts maps the file's keys to facts.
var linuxDetailFacts = map[string][2]string{
	"hostname":   {"linux.hostname", "the host name in /etc/hostname"},
	"timezone":   {"linux.timezone", "the time zone in /etc/timezone"},
	"localtime":  {"linux.localtime", "what /etc/localtime is: a link to a zone file, or the zone rule at the end of its own copy"},
	"os":         {"linux.os", "the system's name and version in os-release"},
	"machine-id": {"linux.machine_id", "the machine id in /etc/machine-id, which the system journal's files also record"},
}

func looksLikeLinuxDetails(head []byte) bool {
	return bytes.HasPrefix(head, []byte(LinuxDetailsHeader+"\n"))
}

func parseLinuxDetails(ctx *Context, doc []byte) error {
	lines := strings.Split(string(doc), "\n")
	from, n := "", 0
	for _, l := range lines[1:] {
		k, v, ok := strings.Cut(l, ": ")
		if !ok {
			continue
		}
		v = clean(v)
		if k == "volume" {
			from = v
			continue
		}
		f, known := linuxDetailFacts[k]
		if !known || v == "" {
			continue
		}
		where := f[1]
		if from != "" {
			where += fmt.Sprintf(" (volume %s of the image)", from)
		}
		ctx.Fact(f[0], trunc(v, 300), where)
		n++
	}
	if n == 0 {
		return ErrNothingExtracted
	}
	ctx.Note("%d details of the Linux system read as facts; the copy-out wrote them from the image's files, which hold no times", n)
	ctx.Text("full text", false, trunc(string(doc), 16<<10))
	return nil
}
