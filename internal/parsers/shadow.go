package parsers

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/DanDreadless/atropos/internal/timeutil"
)

// /etc/shadow holds each account's password hash and the dates that go with
// it: when the password was last changed (in days since 1970), the minimum
// and maximum days between changes, the warning and grace periods, and the
// day the account expires. Atropos keeps the dates and never the hash: a
// copy taken out of an image has its hashes removed before it reaches the
// vault (ShadowRedact), and this reader says only whether a password is set,
// locked or absent, and with which scheme.
//
// It is recognised by its lines' shape: of the meaningful lines in the first
// 2 KB, at least two and more than half have nine fields, a valid name, and
// numbers or nothing in the third to eighth. One damaged line must not let a
// copy keep its hashes, so the rest are tolerated here and reported when read.

func shadowLine(f []string) bool {
	if len(f) != 9 || !linuxNameRE.MatchString(f[0]) || strings.ContainsAny(f[1], " \t") {
		return false
	}
	for _, v := range f[2:8] {
		if v != "" && !numericSigned(v) {
			return false
		}
	}
	return true
}

func numericSigned(s string) bool {
	_, err := strconv.ParseInt(s, 10, 32)
	return err == nil
}

func looksLikeShadow(head []byte) bool {
	lines := accountLines(head)
	n := 0
	for _, f := range lines {
		if shadowLine(f) {
			n++
		}
	}
	return n >= 2 && 2*n > len(lines)
}

// hashSchemes names crypt(3)'s scheme prefixes.
var hashSchemes = map[string]string{
	"1": "MD5", "2a": "bcrypt", "2b": "bcrypt", "2y": "bcrypt", "5": "SHA-256", "6": "SHA-512",
	"y": "yescrypt", "gy": "gost-yescrypt", "7": "scrypt", "sha1": "SHA-1", "md5": "Sun MD5",
}

// redactedHash is what replaces a hash in a copy taken out of an image.
const (
	redactedHash = "(removed)"
	redactedDES  = "(removed-DES)"
)

// passwordState says what a shadow password field means, without the hash.
// redacted is the field as it is kept: the locks and the scheme prefix,
// with the hash itself replaced.
func passwordState(p string) (state, redacted string) {
	locks := len(p) - len(strings.TrimLeft(p, "!"))
	rest := p[locks:]
	lock := strings.Repeat("!", locks)
	var what string
	switch {
	case rest == "" && locks == 0:
		return "no password: a login that asks for one accepts an empty password", ""
	case rest == "" || rest == "*" || rest == "x" || rest == "!":
		if locks > 0 {
			return "locked, no password set", p
		}
		return "no password: password logins disabled", p
	case rest == redactedHash:
		what, redacted = "a password (hash removed on copy-out)", p
	case strings.HasPrefix(rest, "$"):
		id, _, _ := strings.Cut(rest[1:], "$")
		name := hashSchemes[id]
		if name == "" {
			name = "scheme $" + clean(id) + "$"
		}
		what, redacted = "a "+name+" password", lock+"$"+id+"$"+redactedHash
		if strings.HasSuffix(rest, redactedHash) {
			what = "a " + name + " password (hash removed on copy-out)"
		}
	case rest == redactedDES:
		what, redacted = "a DES password (hash removed on copy-out)", p
	case len(rest) == 13:
		what, redacted = "a DES password (crypt's oldest scheme)", lock+redactedDES
	default:
		what, redacted = "a password in an unrecognised form", lock+redactedHash
	}
	if locks > 0 {
		return "locked; holds " + what, redacted
	}
	return "set: " + what, redacted
}

// ShadowRedact returns a shadow file with every password hash replaced, and
// true, if doc is a shadow file; otherwise doc unchanged and false. Lines
// that are not in the shadow format lose everything after the name, as any
// of them could hold a hash.
func ShadowRedact(doc []byte) ([]byte, bool) {
	if !looksLikeShadow(doc[:min(len(doc), 2048)]) {
		return doc, false
	}
	var out bytes.Buffer
	lines := strings.Split(string(doc), "\n")
	for i, l := range lines {
		cr := strings.HasSuffix(l, "\r")
		l = strings.TrimSuffix(l, "\r")
		f := strings.Split(l, ":")
		switch {
		case l == "" || strings.HasPrefix(l, "#"):
		case shadowLine(f):
			_, f[1] = passwordState(f[1])
			l = strings.Join(f, ":")
		default:
			l, _, _ = strings.Cut(l, ":")
			l += ":" + redactedHash
		}
		out.WriteString(l)
		if cr {
			out.WriteByte('\r')
		}
		if i < len(lines)-1 {
			out.WriteByte('\n')
		}
	}
	return out.Bytes(), true
}

// shadowDay turns a shadow day number into a date.
func shadowDay(s string) (time.Time, bool) {
	n, err := strconv.ParseInt(s, 10, 32)
	if err != nil || n <= 0 || n > 200000 {
		return time.Time{}, false
	}
	return time.Unix(n*86400, 0).UTC(), true
}

func parseShadow(ctx *Context, doc []byte) error {
	n, bad := 0, 0
	for i, l := range strings.Split(string(doc), "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, ":")
		if !shadowLine(f) {
			bad++
			continue
		}
		n++
		name := clean(f[0])
		state, _ := passwordState(f[1])
		where := fmt.Sprintf("line %d of /etc/shadow", i+1)
		v := name + ": password " + state
		changed, hasChanged := shadowDay(f[2])
		switch {
		case f[2] == "0":
			v += "; must be changed at the next login"
		case hasChanged:
			v += "; last changed " + changed.Format("2006-01-02")
		}
		for _, p := range []struct {
			i    int
			what string
		}{{3, "minimum days between changes"}, {4, "maximum days"}, {5, "warning days"}, {6, "days usable after expiry"}} {
			if f[p.i] != "" && !(p.i == 4 && f[p.i] == "99999") {
				v += fmt.Sprintf(", %s %s", p.what, f[p.i])
			}
		}
		if exp, ok := shadowDay(f[7]); ok {
			v += "; account expires " + exp.Format("2006-01-02")
		}
		ctx.Fact("linux.shadow", v, "an account's password state and dates in "+where+" (the hash itself is never kept)")
		if !hasChanged {
			continue
		}
		stamp, ok := timeutil.FromTimeNative(changed, "lastchg "+f[2])
		if !ok {
			continue
		}
		if err := ctx.Emit(Event{Stamp: stamp, Type: "password-changed", Category: CatAccount, Source: "shadow", Host: ctx.Host, User: name,
			Message: fmt.Sprintf("Password of %s last set on %s (shadow records the day only, not the time)", name, changed.Format("2006-01-02")),
			Fields:  map[string]any{"account": name, "password": state, "day_number": f[2], "precision": "day"}, Ref: where}); err != nil {
			return err
		}
	}
	if bad > 0 {
		ctx.Warn("%d lines of the shadow file are not in its format and were not read", bad)
	}
	if n == 0 {
		return ErrNothingExtracted
	}
	ctx.Note("%d shadow entries read; each password's last change is on the timeline at the start of its day (UTC), as shadow records only the day", n)
	red, _ := ShadowRedact(doc)
	ctx.Text("full text, password hashes removed", len(red) > 64<<10, trunc(string(red), 64<<10))
	return nil
}
