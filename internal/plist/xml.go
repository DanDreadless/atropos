package plist

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
)

// IsXML says whether b is an XML property list: after an optional byte
// order mark, the XML declaration, comments and the document type, the
// first element is <plist>.
func IsXML(b []byte) bool {
	s := b
	if len(s) > 4096 {
		s = s[:4096]
	}
	s = bytes.TrimPrefix(s, []byte{0xEF, 0xBB, 0xBF})
	for {
		s = bytes.TrimLeft(s, " \t\r\n")
		var end []byte
		switch {
		case bytes.HasPrefix(s, []byte("<?")):
			end = []byte("?>")
		case bytes.HasPrefix(s, []byte("<!--")):
			end = []byte("-->")
		case bytes.HasPrefix(s, []byte("<!DOCTYPE")):
			end = []byte(">")
			if i, j := bytes.IndexByte(s, '['), bytes.IndexByte(s, '>'); i >= 0 && i < j {
				end = []byte("]>")
			}
		default:
			if !bytes.HasPrefix(s, []byte("<plist")) || len(s) < 7 {
				return false
			}
			c := s[6]
			return c == '>' || c == '/' || c == ' ' || c == '\t' || c == '\r' || c == '\n'
		}
		i := bytes.Index(s, end)
		if i < 0 {
			return false
		}
		s = s[i+len(end):]
	}
}

type xmlReader struct {
	d        *xml.Decoder
	b        []byte
	bud      budget
	problems []string
}

// errBudget is the one error that refuses a whole XML list.
var errBudget = errors.New("budget")

func parseXML(b []byte) (*Doc, error) {
	r := &xmlReader{b: b, d: xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})))}
	r.d.Strict = true
	r.d.CharsetReader = func(label string, in io.Reader) (io.Reader, error) {
		switch strings.ToLower(label) {
		case "utf-8", "utf8", "us-ascii", "ascii":
			return in, nil
		}
		return nil, fmt.Errorf("the declared encoding %q is not read", label)
	}
	// The <plist> element, then the one value inside it.
	var plistStart bool
	for !plistStart {
		tok, err := r.d.Token()
		if err != nil {
			return nil, fmt.Errorf("no <plist> element: %v", err)
		}
		if se, ok := tok.(xml.StartElement); ok {
			if se.Name.Local != "plist" {
				return nil, fmt.Errorf("the first element is <%s>, not <plist>", se.Name.Local)
			}
			plistStart = true
		}
	}
	doc := &Doc{Form: "xml"}
	for {
		tok, err := r.d.Token()
		if err != nil {
			r.problems = append(r.problems, r.where()+": the list ends before </plist> ("+err.Error()+")")
			break
		}
		if se, ok := tok.(xml.StartElement); ok {
			if doc.Root != nil {
				r.problems = append(r.problems, r.where()+": a second value in <plist> is not read")
				if err := r.d.Skip(); err != nil {
					break
				}
				continue
			}
			v, err := r.value(se, 0)
			doc.Root = v
			if errors.Is(err, errBudget) {
				return nil, fmt.Errorf("more than %d values: refused", MaxValues)
			}
			if err != nil {
				r.problems = append(r.problems, err.Error())
				break
			}
			continue
		}
		if ee, ok := tok.(xml.EndElement); ok && ee.Name.Local == "plist" {
			rest := bytes.TrimSpace(b[min(int(r.d.InputOffset()), len(b)):])
			doc.Trailing = len(rest)
			break
		}
	}
	if doc.Root == nil {
		if len(r.problems) > 0 {
			return nil, errors.New(r.problems[0])
		}
		doc.Root = &Value{Kind: Null, Ref: "an empty <plist>"}
	}
	doc.Problems = r.problems
	return doc, nil
}

func (r *xmlReader) where() string {
	line, _ := r.d.InputPos()
	return fmt.Sprintf("line %d", line)
}

// text reads an element's character data up to its end. Nested elements
// are not allowed in a value; they are skipped and reported.
func (r *xmlReader) text() (string, error) {
	var sb strings.Builder
	for {
		tok, err := r.d.Token()
		if err != nil {
			return sb.String(), fmt.Errorf("%s: %v", r.where(), err)
		}
		switch t := tok.(type) {
		case xml.CharData:
			if sb.Len()+len(t) > 64<<20 {
				return "", fmt.Errorf("%s: a value of more than 64 MiB", r.where())
			}
			sb.Write(t)
		case xml.StartElement:
			r.problems = append(r.problems, fmt.Sprintf("%s: <%s> inside a value is not read", r.where(), t.Name.Local))
			if err := r.d.Skip(); err != nil {
				return sb.String(), fmt.Errorf("%s: %v", r.where(), err)
			}
		case xml.EndElement:
			return sb.String(), nil
		}
	}
}

// value reads the element started by se. A partial value is returned with
// an error when the document breaks off inside it.
func (r *xmlReader) value(se xml.StartElement, depth int) (*Value, error) {
	if err := r.bud.take(); err != nil {
		return nil, errBudget
	}
	ref := r.where()
	bad := func(format string, args ...any) *Value {
		why := fmt.Sprintf(format, args...)
		r.problems = append(r.problems, ref+": "+why)
		return &Value{Kind: Null, Ref: ref + " (unreadable: " + why + ")"}
	}
	if depth > MaxDepth {
		v := bad("nested more than %d deep", MaxDepth)
		return v, r.d.Skip()
	}
	switch se.Name.Local {
	case "dict", "array":
		v := &Value{Kind: Array, Ref: ref}
		if se.Name.Local == "dict" {
			v.Kind = Dict
		}
		key, haveKey := "", false
		for {
			tok, err := r.d.Token()
			if err != nil {
				return v, fmt.Errorf("%s: the list ends inside a <%s> (%v)", r.where(), se.Name.Local, err)
			}
			switch t := tok.(type) {
			case xml.EndElement:
				if haveKey {
					r.problems = append(r.problems, fmt.Sprintf("%s: key %q has no value", r.where(), key))
				}
				return v, nil
			case xml.StartElement:
				if v.Kind == Dict && t.Name.Local == "key" {
					if haveKey {
						r.problems = append(r.problems, fmt.Sprintf("%s: key %q has no value", r.where(), key))
					}
					k, err := r.text()
					if err != nil {
						return v, err
					}
					key, haveKey = k, true
					continue
				}
				if v.Kind == Dict && !haveKey {
					r.problems = append(r.problems, fmt.Sprintf("%s: a <%s> with no key is not read", r.where(), t.Name.Local))
					if err := r.d.Skip(); err != nil {
						return v, err
					}
					continue
				}
				c, err := r.value(t, depth+1)
				if c != nil {
					if v.Kind == Dict {
						v.Keys, v.Vals = append(v.Keys, key), append(v.Vals, c)
						haveKey = false
					} else {
						v.Items = append(v.Items, c)
					}
				}
				if err != nil {
					return v, err
				}
			}
		}
	case "true", "false":
		_, err := r.text()
		return &Value{Kind: Bool, Bool: se.Name.Local == "true", Ref: ref}, err
	}
	s, err := r.text()
	if err != nil {
		return nil, err
	}
	switch se.Name.Local {
	case "string":
		return &Value{Kind: String, Str: s, Ref: ref}, nil
	case "integer":
		t := strings.TrimSpace(s)
		neg := strings.HasPrefix(t, "-")
		u := strings.TrimLeft(t, "+-")
		var n uint64
		var perr error
		if strings.HasPrefix(u, "0x") || strings.HasPrefix(u, "0X") {
			n, perr = strconv.ParseUint(u[2:], 16, 64)
		} else {
			n, perr = strconv.ParseUint(u, 10, 64)
		}
		if perr != nil || u == "" {
			return bad("integer %q", trunc(t)), nil
		}
		if neg {
			if n > 1<<63 {
				return bad("integer %q", trunc(t)), nil
			}
			return &Value{Kind: Int, Int: -int64(n), Ref: ref}, nil
		}
		return &Value{Kind: Int, Int: int64(n), Big: n > math.MaxInt64, Ref: ref}, nil
	case "real":
		t := strings.ToLower(strings.TrimSpace(s))
		switch t {
		case "nan":
			return &Value{Kind: Real, Real: math.NaN(), Ref: ref}, nil
		case "inf", "+inf", "infinity", "+infinity":
			return &Value{Kind: Real, Real: math.Inf(1), Ref: ref}, nil
		case "-inf", "-infinity":
			return &Value{Kind: Real, Real: math.Inf(-1), Ref: ref}, nil
		}
		f, perr := strconv.ParseFloat(t, 64)
		if perr != nil {
			return bad("real %q", trunc(t)), nil
		}
		return &Value{Kind: Real, Real: f, Ref: ref}, nil
	case "date":
		t := strings.TrimSpace(s)
		tm, perr := time.Parse(time.RFC3339Nano, t)
		if perr != nil {
			return bad("date %q", trunc(t)), nil
		}
		tm = tm.UTC()
		secs := float64(tm.Unix()-macEpoch.Unix()) + float64(tm.Nanosecond())/1e9
		return &Value{Kind: Date, Time: tm, Secs: secs, RawDate: t, Ref: ref}, nil
	case "data":
		clean := strings.Map(func(c rune) rune {
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
				return -1
			}
			return c
		}, s)
		d, perr := base64.StdEncoding.DecodeString(clean)
		if perr != nil {
			d, perr = base64.RawStdEncoding.DecodeString(strings.TrimRight(clean, "="))
		}
		if perr != nil {
			return bad("data that is not base64"), nil
		}
		return &Value{Kind: Data, Data: d, Ref: ref}, nil
	}
	return bad("<%s> is not a property list value", se.Name.Local), nil
}

func trunc(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}
