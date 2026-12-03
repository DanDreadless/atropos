package parsers

import "strings"

// commandLines returns the lines after a command's first that belong to it.
// A transcript writes a command typed over several lines as typed and its
// output straight after, with nothing between; PowerShell asks for another
// line while the command is unfinished (an open bracket, quote, here-string
// or block comment, or a pipe or backtick at the end of a line), so the
// command is taken to end at the first line where it is finished. The
// console without PSReadLine first echoes the first line again after ">> ";
// that echo is left out. A command never finished (the file cut short, or
// not PowerShell) gives nothing, so only its first line is used.
func commandLines(first string, rest []string) []string {
	text := first
	var more []string
	for i, l := range rest {
		if !unfinished(text) || len(more) >= 200 {
			break
		}
		l = strings.TrimRight(l, " \t")
		if strings.HasPrefix(l, "**********") || strings.HasPrefix(l, "Command start time:") {
			break
		}
		if _, ok := promptLine(l); ok {
			break
		}
		if i == 0 && l == ">> "+first {
			continue
		}
		more = append(more, l)
		text += "\n" + l
	}
	if unfinished(text) {
		return nil
	}
	return more
}

// unfinished says whether PowerShell would ask for another line after text.
func unfinished(text string) bool {
	depth := 0
	var quote byte // ' or " while in a string
	here := ""     // the line that closes an open here-string
	comment := false
	lines := strings.Split(text, "\n")
	for _, line := range lines {
		if here != "" {
			if strings.HasPrefix(line, here) {
				here = ""
			}
			continue
		}
		for j := 0; j < len(line); j++ {
			c := line[j]
			if comment {
				if c == '#' && j+1 < len(line) && line[j+1] == '>' {
					comment = false
					j++
				}
				continue
			}
			if quote != 0 {
				switch {
				case c == '`' && quote == '"':
					j++
				case c == quote && j+1 < len(line) && line[j+1] == quote:
					j++ // a doubled quote stands for one
				case c == quote:
					quote = 0
				}
				continue
			}
			switch c {
			case '`':
				j++
			case '<':
				if j+1 < len(line) && line[j+1] == '#' {
					comment = true
					j++
				}
			case '#':
				j = len(line) // the rest of the line is a comment
			case '\'', '"':
				if j > 0 && line[j-1] == '@' && strings.TrimSpace(line[j+1:]) == "" {
					here = string(c) + "@"
					j = len(line)
				} else {
					quote = c
				}
			case '(', '{', '[':
				depth++
			case ')', '}', ']':
				if depth > 0 {
					depth--
				}
			}
		}
	}
	if depth > 0 || quote != 0 || here != "" || comment {
		return true
	}
	last := strings.TrimRight(lines[len(lines)-1], " \t")
	return strings.HasSuffix(last, "|") || strings.HasSuffix(last, "`")
}
