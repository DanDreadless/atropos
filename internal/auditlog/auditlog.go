// Package auditlog reads the Linux audit daemon's log (/var/log/audit/
// audit.log): one record per line, "type=NAME msg=audit(SECONDS.MILLIS:
// SERIAL): field=value ...", optionally preceded by "node=HOST". The records
// of one event share a time and serial; the kernel ends a multi-record event
// with an EOE record. With log_format=ENRICHED, auditd appends the names of
// ids after a 0x1D byte (UID="root" ...).
//
// Values the kernel or a user-space tool might write with spaces or unusual
// bytes in them are "encoded": written in double quotes when they hold
// nothing unusual, and otherwise as upper-case hex of the bytes. Which
// fields can be encoded is fixed by the format (auparse's own list); a bare
// hex value of one of them is decoded, and of any other field is left alone.
package auditlog

import (
	"bytes"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
)

var reHead = regexp.MustCompile(`^(?:node=(\S+) )?type=([A-Z0-9_]+|UNKNOWN\[\d+\]) msg=audit\((\d{1,12})\.(\d{3}):(\d+)\): ?`)

// LooksLike says whether head is the start of an audit log: its first
// line is an audit record, and so are at least nine in ten of its whole
// lines (blank lines aside), so one damaged line does not hide a log. A
// first record longer than head is accepted on its start alone.
func LooksLike(head []byte) bool {
	i := bytes.LastIndexByte(head, '\n')
	if i < 0 {
		return len(head) >= 4096 && reHead.Match(head)
	}
	n, good := 0, 0
	for _, l := range bytes.Split(head[:i], []byte("\n")) {
		l = bytes.TrimRight(l, "\r")
		if len(l) == 0 {
			continue
		}
		ok := reHead.Match(l)
		if n == 0 && !ok {
			return false
		}
		n++
		if ok {
			good++
		}
	}
	return n > 0 && good*10 >= n*9
}

// Field is one name=value of a record, in the order written.
type Field struct {
	Name, Value string
	// Encoded is set when the value was hex and has been decoded.
	Encoded bool
}

// Record is one line.
type Record struct {
	Node    string
	Type    string
	Sec, Ms int64
	Serial  uint64
	Line    int
	Fields  []Field
	Names   map[string]string // the ENRICHED part: UID -> "root" and the like
	Text    string            // a user-space record's msg='...' when it is not name=value pairs
	Body    string            // everything after the header (and before the enriched names)
}

// Get returns the first value of a field ("" if absent).
func (r *Record) Get(name string) string {
	for _, f := range r.Fields {
		if f.Name == name {
			return f.Value
		}
	}
	return ""
}

// Has says whether the record has a field.
func (r *Record) Has(name string) bool {
	for _, f := range r.Fields {
		if f.Name == name {
			return true
		}
	}
	return false
}

// encoded lists fields whose values may be hex-encoded (auparse's escaped
// fields). EXECVE's arguments (a0, a1 ...) are handled with the record type.
var encoded = map[string]bool{
	"name": true, "path": true, "comm": true, "ocomm": true, "exe": true, "cwd": true, "proctitle": true,
	"cmd": true, "acct": true, "data": true, "key": true, "watch": true, "dir": true, "root_dir": true,
	"new_group": true, "grp": true, "vm": true, "old-vm": true, "new-vm": true, "device": true, "file": true,
}

// Parse reads one line. ok is false when it is not an audit record.
func Parse(line string, lineNo int) (Record, bool) {
	m := reHead.FindStringSubmatchIndex(line)
	if m == nil {
		return Record{}, false
	}
	g := func(i int) string {
		if m[2*i] < 0 {
			return ""
		}
		return line[m[2*i]:m[2*i+1]]
	}
	r := Record{Node: g(1), Type: g(2), Line: lineNo}
	r.Sec, _ = strconv.ParseInt(g(3), 10, 64)
	r.Ms, _ = strconv.ParseInt(g(4), 10, 64)
	r.Serial, _ = strconv.ParseUint(g(5), 10, 64)
	rest := line[m[1]:]
	if i := strings.IndexByte(rest, 0x1d); i >= 0 {
		names := rest[i+1:]
		rest = rest[:i]
		r.Names = map[string]string{}
		for _, f := range tokens(names) {
			r.Names[f.Name] = unquote(f.Value)
		}
	}
	r.Body = rest
	execve := r.Type == "EXECVE"
	for _, f := range tokens(rest) {
		if f.Name == "msg" && strings.HasPrefix(f.Value, "'") {
			inner := strings.TrimSuffix(strings.TrimPrefix(f.Value, "'"), "'")
			fs := tokens(inner)
			if len(fs) == 0 || !strings.Contains(inner, "=") {
				r.Text = inner
				continue
			}
			for _, x := range fs {
				r.Fields = append(r.Fields, value(x, execve))
			}
			continue
		}
		r.Fields = append(r.Fields, value(f, execve))
	}
	return r, true
}

func isArg(name string) bool {
	// a0, a12, a3[0] (a long argument written in pieces)
	if len(name) < 2 || name[0] != 'a' {
		return false
	}
	s := name[1:]
	if i := strings.IndexByte(s, '['); i > 0 && strings.HasSuffix(s, "]") {
		if _, err := strconv.Atoi(s[i+1 : len(s)-1]); err != nil {
			return false
		}
		s = s[:i]
	}
	_, err := strconv.Atoi(s)
	return err == nil
}

func value(f Field, execve bool) Field {
	v := f.Value
	switch {
	case strings.HasPrefix(v, `"`):
		f.Value = unquote(v)
	case (encoded[f.Name] || (execve && isArg(f.Name))) && v != "(null)" && v != "?" && isHex(v):
		b, _ := hex.DecodeString(v)
		f.Value, f.Encoded = string(b), true
	}
	return f
}

func isHex(s string) bool {
	if len(s) == 0 || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'F' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' && s[len(s)-1] == '"' || s[0] == '\'' && s[len(s)-1] == '\'') {
		return s[1 : len(s)-1]
	}
	return strings.TrimPrefix(strings.TrimPrefix(s, `"`), `'`)
}

// tokens splits name=value pairs; a value may be in double or single
// quotes (and then holds spaces). Words without "=" are skipped.
func tokens(s string) []Field {
	var out []Field
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		start := i
		for i < len(s) && s[i] != '=' && s[i] != ' ' {
			i++
		}
		if i >= len(s) || s[i] != '=' {
			continue // a word on its own (a closing quote, "denied" in an avc)
		}
		name := s[start:i]
		i++
		vs := i
		if i < len(s) && (s[i] == '"' || s[i] == '\'') {
			q := s[i]
			if j := strings.IndexByte(s[i+1:], q); j >= 0 {
				i += j + 2
			} else {
				i = len(s)
			}
		} else {
			for i < len(s) && s[i] != ' ' {
				i++
			}
		}
		if name != "" {
			out = append(out, Field{Name: name, Value: s[vs:i]})
		}
	}
	return out
}

// Event is the records of one event.
type Event struct {
	Node    string
	Sec, Ms int64
	Serial  uint64
	Records []Record
	// Dropped counts records past MaxRecords or MaxEventBytes, not kept.
	Dropped int
	bytes   int
}

// MaxRecords and MaxEventBytes bound what is kept of one event (an execve
// with many long arguments writes several EXECVE records; a path walk many
// PATHs). Records past either are counted, not kept.
const (
	MaxRecords    = 512
	MaxEventBytes = 1 << 20
)

// window is how many events may be open at once: records of different
// events can interleave when several CPUs log together.
const window = 16

// Grouper gathers records into events. An event is complete at its EOE
// record or when window newer events have started; the rest are complete
// at the end.
type Grouper struct {
	open []*Event
	Emit func(*Event) error
}

func key(r *Record, e *Event) bool {
	return e.Serial == r.Serial && e.Sec == r.Sec && e.Ms == r.Ms && e.Node == r.Node
}

// Add files a record.
func (g *Grouper) Add(r Record) error {
	var e *Event
	idx := -1
	for i, o := range g.open {
		if key(&r, o) {
			e, idx = o, i
			break
		}
	}
	if e == nil {
		if len(g.open) >= window {
			if err := g.flush(0); err != nil {
				return err
			}
		}
		e = &Event{Node: r.Node, Sec: r.Sec, Ms: r.Ms, Serial: r.Serial}
		g.open = append(g.open, e)
		idx = len(g.open) - 1
	}
	if r.Type == "EOE" {
		return g.flush(idx)
	}
	if len(e.Records) >= MaxRecords || (len(e.Records) > 0 && e.bytes+len(r.Body) > MaxEventBytes) {
		e.Dropped++
		return nil
	}
	e.bytes += len(r.Body)
	e.Records = append(e.Records, r)
	return nil
}

func (g *Grouper) flush(i int) error {
	e := g.open[i]
	g.open = append(g.open[:i], g.open[i+1:]...)
	if len(e.Records) == 0 {
		return nil
	}
	return g.Emit(e)
}

// Close completes every open event, oldest first.
func (g *Grouper) Close() error {
	for len(g.open) > 0 {
		if err := g.flush(0); err != nil {
			return err
		}
	}
	return nil
}
