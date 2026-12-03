package parsers

import (
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/DanDreadless/atropos/internal/journal"
	"github.com/DanDreadless/atropos/internal/timeutil"
)

// journalParser reads systemd journal files. Each entry is an event at its
// realtime stamp (UTC microseconds, as __REALTIME_TIMESTAMP), with every
// field it carries. The message is shown as syslog shows it: the
// identifier, the process id, then MESSAGE.
type journalParser struct{}

func (journalParser) Name() string { return "systemd-journal" }
func (journalParser) Version() string {
	return "2 (native; xz, lz4 and zstd fields; compact files; sshd, sudo, su, login, logind, PAM and account changes given their meaning)"
}

// maxJournalValue bounds one field's text in an event's fields.
const maxJournalValue = 8 << 10

func (journalParser) Parse(ctx *Context) error {
	j, err := journal.Open(ctx.File, ctx.Size)
	if err != nil {
		return err
	}
	defer j.Close()
	h := j.H
	state := journal.States[h.State]
	if state == "" {
		state = fmt.Sprintf("unknown (%d)", h.State)
	}
	ctx.Fact("journal.state", state, "OFFLINE: closed cleanly; ONLINE: open for writing when copied; ARCHIVED: rotated")
	ctx.Fact("journal.machine_id", hex.EncodeToString(h.MachineID[:]), "the machine id (/etc/machine-id) of the system that wrote it")
	ctx.Fact("journal.file_id", hex.EncodeToString(h.FileID[:]), "this file's own id")
	var flags []string
	for _, f := range []struct {
		bit  uint32
		name string
	}{{journal.IncompatXZ, "xz"}, {journal.IncompatLZ4, "lz4"}, {journal.IncompatZSTD, "zstd"}, {journal.IncompatKeyedHash, "keyed hash"}, {journal.IncompatCompact, "compact"}} {
		if h.Incompatible&f.bit != 0 {
			flags = append(flags, f.name)
		}
	}
	if h.Compatible&journal.CompatSealed != 0 {
		flags = append(flags, "sealed (forward secure sealing; seals are not verified)")
	}
	if len(flags) > 0 {
		ctx.Fact("journal.format", strings.Join(flags, ", "), "the file's format flags")
	}

	hostnames := map[string]bool{}
	n, undated, damaged := 0, 0, 0
	firstDamage := ""
	err = j.Entries(func(e journal.Entry) error {
		if len(e.Problems) > 0 {
			if damaged++; firstDamage == "" {
				firstDamage = fmt.Sprintf("entry at offset %d: %s", e.Offset, e.Problems[0])
			}
		}
		stamp, ok := timeutil.FromUnixMicro(int64(e.Realtime), "unix-us")
		if !ok || e.Realtime > 1<<62 {
			undated++
			return nil
		}
		fields := map[string]any{
			"seqnum": e.Seqnum, "boot_id": hex.EncodeToString(e.BootID[:]), "monotonic_us": e.Monotonic,
		}
		get := map[string]string{}
		for _, f := range e.Fields {
			v := journalValue(f)
			if prev, dup := fields[f.Name]; dup {
				// A field may repeat within an entry; keep every value.
				if list, isList := prev.([]string); isList {
					fields[f.Name] = append(list, v)
				} else {
					fields[f.Name] = []string{fmt.Sprint(prev), v}
				}
				continue
			}
			fields[f.Name] = v
			get[f.Name] = v
		}
		if len(e.Problems) > 0 {
			fields["unreadable_fields"] = e.Problems
		}
		if hn := get["_HOSTNAME"]; hn != "" && len(hostnames) < 20 {
			hostnames[hn] = true
		}
		ident := get["SYSLOG_IDENTIFIER"]
		if ident == "" {
			ident = get["_COMM"]
		}
		msg := get["MESSAGE"]
		if ident != "" {
			if pid := get["_PID"]; pid != "" {
				ident += "[" + pid + "]"
			}
			msg = ident + ": " + msg
		}
		n++
		if n%10000 == 0 {
			ctx.ReportProgress("%d entries read", n)
		}
		ev := Event{Stamp: stamp, Type: "logged", Category: CatLog, Source: "journal", Host: ctx.Host,
			Message: msg, Fields: fields, Ref: fmt.Sprintf("entry at offset %d, seqnum %d", e.Offset, e.Seqnum)}
		program := get["SYSLOG_IDENTIFIER"]
		if program == "" {
			program = get["_COMM"]
		}
		applyAuth(&ev, program, get["MESSAGE"])
		return ctx.Emit(ev)
	})
	if err != nil {
		return err
	}
	names := make([]string, 0, len(hostnames))
	for hn := range hostnames {
		names = append(names, hn)
	}
	sort.Strings(names)
	for _, hn := range names {
		ctx.Fact("journal.hostname", clean(hn), "a host name (_HOSTNAME) its entries give")
	}
	if j.Stopped != "" {
		ctx.Warn("the journal could not be read past offset %d (%s): %d entries before it were read, and any after it are missing", j.End, j.Stopped, n)
	}
	if state == "ONLINE" {
		ctx.Note("the journal was open for writing when it was copied (ONLINE): every complete entry was read, and the last may have been cut off")
	}
	if damaged > 0 {
		ctx.Warn("%d entries have fields that could not be read; the rest of each entry was kept (first: %s)", damaged, firstDamage)
	}
	if undated > 0 {
		ctx.Note("%d entries have no usable time and are not on the timeline", undated)
	}
	if n == 0 && undated == 0 {
		return errors.New("the journal holds no entries")
	}
	if n != int(h.NEntries) && j.Stopped == "" {
		ctx.Note("the header counts %d entries; %d were found by walking the file (a file copied while being written can differ)", h.NEntries, n+undated)
	}
	return nil
}

// journalValue is a field's value as text: binary values (a coredump, a
// blob) are described rather than kept.
func journalValue(f journal.Field) string {
	v := f.Value
	if !utf8.Valid(v) || strings.ContainsRune(string(v), 0) {
		return fmt.Sprintf("[%d bytes of binary data]", len(v))
	}
	s := string(v)
	if len(s) > maxJournalValue {
		return s[:maxJournalValue] + fmt.Sprintf(" [cut at %d of %d bytes]", maxJournalValue, len(s))
	}
	if f.Truncated {
		s += " [cut: the value is larger than the reader's limit]"
	}
	return s
}
