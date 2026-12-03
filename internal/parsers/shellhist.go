package parsers

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/DanDreadless/atropos/internal/timeutil"
)

// Shell history files with times. Each command is an execution event at the
// time the shell gives it:
//
//   - bash with HISTTIMEFORMAT set writes "#SECONDS" before each command
//     (the time the command was entered); the command is every line up to
//     the next such line.
//   - zsh's extended history (EXTENDED_HISTORY, or SHARE_HISTORY):
//     ": START:ELAPSED;command", a command of several lines continued with a
//     backslash at the end of each line but its last. zsh "metafies" bytes
//     0x83 and above: 0x83 then the byte XOR 0x20.
//   - fish: "- cmd: command" then "  when: SECONDS", backslashes and
//     newlines escaped, and "  paths:" listing the files it named.
//
// A history without times (bash's default) cannot be told by content from
// any other text, and stays text: searchable, and scanned by the command
// rules, but not on the timeline.

var (
	reBashStamp = regexp.MustCompile(`^#(\d{9,11})$`)
	reZshLine   = regexp.MustCompile(`^: (\d{9,11}):(\d+);`)
	reFishWhen  = regexp.MustCompile(`^  when: (\d{9,11})$`)
)

const maxShellCommand = 8000

func historyStamp(s string) (timeutil.Stamp, bool) {
	sec, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return timeutil.Stamp{}, false
	}
	t := time.Unix(sec, 0).UTC()
	if t.Year() < 1995 || t.Year() > 2100 {
		return timeutil.Stamp{}, false
	}
	st, ok := timeutil.FromUnixMicro(sec*1e6, "unix")
	st.Raw = s
	return st, ok
}

// headLines returns the whole lines of head (the last, perhaps cut, is left
// out unless head ends with a newline).
func headLines(head []byte) []string {
	i := bytes.LastIndexByte(head, '\n')
	if i < 0 {
		return nil
	}
	return strings.Split(strings.ReplaceAll(string(head[:i]), "\r", ""), "\n")
}

// looksLikeShellHistory says which dated history head is: "bash", "zsh",
// "fish" or "".
func looksLikeShellHistory(head []byte) string {
	lines := headLines(head)
	var nonEmpty []string
	for _, l := range lines {
		if strings.TrimSpace(l) != "" {
			nonEmpty = append(nonEmpty, l)
		}
	}
	if len(nonEmpty) < 2 {
		return ""
	}
	first := nonEmpty[0]
	bashStamps := 0
	for _, l := range nonEmpty {
		if reBashStamp.MatchString(l) {
			bashStamps++
		}
	}
	switch {
	// A history whose first commands were kept before HISTTIMEFORMAT was
	// set begins without times; two time lines are then needed.
	case reBashStamp.MatchString(first) || bashStamps >= 2:
		// Every "#digits" line must be a plausible time, and they must not
		// follow one another without a command between (a list of numbers).
		stamps, prevStamp := 0, false
		for _, l := range nonEmpty {
			if g := reBashStamp.FindStringSubmatch(l); g != nil {
				if _, ok := historyStamp(g[1]); !ok || prevStamp {
					return ""
				}
				stamps++
				prevStamp = true
				continue
			}
			prevStamp = false
		}
		if stamps >= 1 {
			return "bash"
		}
	case reZshLine.MatchString(first):
		good, n, cont := 0, 0, false
		for _, l := range nonEmpty {
			n++
			if cont || reZshLine.MatchString(l) {
				good++
			}
			cont = strings.HasSuffix(l, `\`)
		}
		if g := reZshLine.FindStringSubmatch(first); g != nil {
			if _, ok := historyStamp(g[1]); !ok {
				return ""
			}
		}
		if good*10 >= n*9 {
			return "zsh"
		}
	case strings.HasPrefix(first, "- cmd: "):
		for _, l := range nonEmpty {
			if g := reFishWhen.FindStringSubmatch(l); g != nil {
				if _, ok := historyStamp(g[1]); ok {
					return "fish"
				}
				return ""
			}
			if !strings.HasPrefix(l, "- cmd: ") && !strings.HasPrefix(l, "  ") {
				return ""
			}
		}
	}
	return ""
}

// unmetafy undoes zsh's metafication of bytes 0x83 and above.
func unmetafy(s string) string {
	if strings.IndexByte(s, 0x83) < 0 {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == 0x83 && i+1 < len(s) {
			i++
			b = append(b, s[i]^0x20)
			continue
		}
		b = append(b, s[i])
	}
	return string(b)
}

// fishUnescape undoes fish's escaping of backslashes and newlines.
func fishUnescape(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case 'n':
				b.WriteByte('\n')
				i++
				continue
			case '\\':
				b.WriteByte('\\')
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func parseShellHistory(ctx *Context, shell string, br *bufio.Reader) error {
	sc := newScanner(br)
	type entry struct {
		stamp   timeutil.Stamp
		lines   []string
		size    int
		line    int
		elapsed string
		paths   []string
	}
	var cur *entry
	n, undated, backwards, lineNo := 0, 0, 0, 0
	var last time.Time
	emit := func() error {
		if cur == nil {
			return nil
		}
		e := cur
		cur = nil
		if e.stamp.UTC.IsZero() {
			undated++
			return nil
		}
		cmd := strings.Join(e.lines, "\n")
		if shell == "zsh" {
			cmd = unmetafy(cmd)
		}
		cmd = clean(cmd)
		if strings.TrimSpace(cmd) == "" {
			return nil
		}
		f := map[string]any{"shell": shell, "command": trunc(cmd, maxShellCommand),
			"time_meaning": map[string]string{
				"bash": "when the command was entered (bash writes the history when each shell exits, so sessions can interleave)",
				"zsh":  "when the command started",
				"fish": "when the command was entered",
			}[shell]}
		if e.elapsed != "" {
			f["duration_s"] = e.elapsed
		}
		if len(e.paths) > 0 {
			f["paths"] = e.paths
		}
		if len(e.lines) > 1 {
			f["command_lines"] = len(e.lines)
		}
		if e.stamp.UTC.Before(last) {
			backwards++
		}
		last = e.stamp.UTC
		n++
		msg := cmd
		if i := strings.IndexByte(msg, '\n'); i >= 0 {
			msg = msg[:i] + fmt.Sprintf(" (and %d more lines)", strings.Count(cmd, "\n"))
		}
		return ctx.Emit(Event{Stamp: e.stamp, Type: "shell-command", Category: CatExecution, Source: "shell-history", Host: ctx.Host,
			Message: trunc(msg, 1000), Fields: f, Ref: fmt.Sprintf("line %d", e.line)})
	}
	add := func(l string) {
		if cur == nil {
			undated++
			return
		}
		if cur.size < maxShellCommand {
			cur.lines = append(cur.lines, l)
			cur.size += len(l) + 1
		}
	}
	zshCont := false
	for sc.Scan() {
		lineNo++
		l := strings.TrimRight(sc.Text(), "\r")
		switch shell {
		case "bash":
			if g := reBashStamp.FindStringSubmatch(l); g != nil {
				if st, ok := historyStamp(g[1]); ok {
					if err := emit(); err != nil {
						return err
					}
					cur = &entry{stamp: st, line: lineNo + 1}
					continue
				}
			}
			if l == "" && (cur == nil || len(cur.lines) == 0) {
				continue
			}
			add(l)
		case "zsh":
			if !zshCont {
				if g := reZshLine.FindStringSubmatch(l); g != nil {
					if st, ok := historyStamp(g[1]); ok {
						if err := emit(); err != nil {
							return err
						}
						cur = &entry{stamp: st, line: lineNo, elapsed: g[2]}
						l = l[len(g[0]):]
					}
				} else if strings.TrimSpace(l) == "" {
					continue
				}
			}
			zshCont = strings.HasSuffix(l, `\`)
			if zshCont {
				l = strings.TrimSuffix(l, `\`)
			}
			add(l)
		case "fish":
			switch {
			case strings.HasPrefix(l, "- cmd: "):
				if err := emit(); err != nil {
					return err
				}
				// The time comes on a later line; the entry waits for it.
				cur = &entry{line: lineNo, lines: []string{fishUnescape(strings.TrimPrefix(l, "- cmd: "))}}
			case reFishWhen.MatchString(l) && cur != nil:
				if st, ok := historyStamp(reFishWhen.FindStringSubmatch(l)[1]); ok {
					cur.stamp = st
				}
			case strings.HasPrefix(l, "    - ") && cur != nil && len(cur.paths) < 100:
				cur.paths = append(cur.paths, clean(fishUnescape(strings.TrimPrefix(l, "    - "))))
			}
		}
	}
	if err := sc.Err(); err != nil {
		ctx.Warn("reading stopped after line %d: %v; the commands before it are on the timeline", lineNo, err)
	}
	if err := emit(); err != nil {
		return err
	}
	if n == 0 {
		return ErrNothingExtracted
	}
	ctx.Fact("shell_history.shell", shell, "the shell whose history this is, by the file's format")
	if undated > 0 {
		ctx.Note("%d lines have no time (before the first timed command, or entries without one) and are not on the timeline; the whole file is searchable text", undated)
	}
	if backwards > 0 {
		ctx.Note("the times go backwards %d times: shells write their history when they exit, so commands from sessions open at once interleave", backwards)
	}
	return nil
}
