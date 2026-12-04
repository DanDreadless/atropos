package parsers

import (
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// /etc/passwd and /etc/group are the Linux counterparts of the SAM hive's
// accounts and groups. They hold no times, so they give facts, not events:
// one per account (name, user and group id, home, shell, the comment field)
// and one per group (name, id, members). Their facts are what name the user
// ids in lastlog (store.LinuxAccount).
//
// They are recognised by their lines' shape, as the text formats above are:
// every line in the first 2 KB (comments and blank lines aside) has exactly
// seven fields with numeric ids (passwd) or exactly four with a numeric id
// (group), a valid name, and a password field that is a placeholder ("x",
// "*", "!" or empty). /etc/shadow has nine fields and is read in shadow.go,
// which keeps its dates and never the hash.

var linuxNameRE = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9_.-]*\$?$`)

func placeholder(p string) bool {
	return p == "x" || p == "*" || p == "!" || p == "!!" || p == ""
}

func numeric(s string) bool {
	_, err := strconv.ParseUint(s, 10, 32)
	return err == nil
}

// accountLines returns the head's whole, meaningful lines.
func accountLines(head []byte) [][]string {
	if i := bytes.LastIndexByte(head, '\n'); i >= 0 {
		head = head[:i]
	} else {
		return nil
	}
	var out [][]string
	for _, l := range strings.Split(string(head), "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		out = append(out, strings.Split(l, ":"))
	}
	return out
}

func passwdLine(f []string) bool {
	return len(f) == 7 && linuxNameRE.MatchString(f[0]) && placeholder(f[1]) && numeric(f[2]) && numeric(f[3])
}

func groupLine(f []string) bool {
	return len(f) == 4 && linuxNameRE.MatchString(f[0]) && placeholder(f[1]) && numeric(f[2])
}

// looksLikeAccounts says whether head is passwd or group ("passwd",
// "group" or "").
func looksLikeAccounts(head []byte) string {
	lines := accountLines(head)
	if len(lines) < 2 {
		return ""
	}
	for _, kind := range []string{"passwd", "group"} {
		ok := true
		for _, f := range lines {
			if (kind == "passwd" && !passwdLine(f)) || (kind == "group" && !groupLine(f)) {
				ok = false
				break
			}
		}
		if ok {
			return kind
		}
	}
	return ""
}

const maxAccountsFile = 8 << 20

func parseAccounts(ctx *Context, kind string, doc []byte) error {
	n, bad := 0, 0
	for i, l := range strings.Split(string(doc), "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, ":")
		where := fmt.Sprintf("line %d of /etc/%s", i+1, kind)
		switch {
		case kind == "passwd" && passwdLine(f):
			v := fmt.Sprintf("%s: uid %s, gid %s, home %s, shell %s", clean(f[0]), f[2], f[3], clean(f[5]), clean(f[6]))
			if c := clean(f[4]); c != "" {
				v += ", comment " + strconv.Quote(c)
			}
			ctx.Fact("linux.account", v, "an account in "+where)
			n++
		case kind == "group" && groupLine(f):
			members := clean(f[3])
			if members == "" {
				members = "no listed members"
			}
			ctx.Fact("linux.group", fmt.Sprintf("%s (gid %s): %s", clean(f[0]), f[2], members), "a group in "+where)
			n++
		default:
			bad++
		}
	}
	if bad > 0 {
		ctx.Warn("%d lines of the %s file are not in its format and were not read", bad, kind)
	}
	if n == 0 {
		return ErrNothingExtracted
	}
	ctx.Note("%d %s entries read as facts; the file records no times, so nothing is on the timeline", n, kind)
	ctx.Text("full text", len(doc) > 64<<10, trunc(string(doc), 64<<10))
	return nil
}
