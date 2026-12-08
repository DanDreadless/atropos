package parsers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// A JSON document that starts with an object is read as a sequence of JSON
// values, in two passes, so that nothing large is held in memory whole: an
// export that wraps its records in an object (CloudTrail's {"Records":[…]},
// Graph's {"value":[…]}, the Reports API's {"items":[…]}), several such
// files joined end to end (zcat), and records one after another as jq
// prints them by default, over several lines each. The first pass walks
// each value's members, keeping each value except arrays and counting the
// objects in each array one element at a time, and decides what the value
// is; the second reads the records.

// maxJSONDepth bounds nesting in values built from tokens, which recurse.
const maxJSONDepth = 10000

var errJSONDepth = errors.New("JSON nested too deeply")

// jsonObjectWalk is what the first pass found of one object.
type jsonObjectWalk struct {
	top     map[string]any  // every member, an array as an empty one
	keys    map[string]bool // the member names
	member  int             // the member array with the most objects, by position; -1 for none
	name    string          // its name
	objects int             // the objects in it
	size    int64           // the value's length in bytes
	broken  error           // where the walk stopped, if it did
	cut     bool            // and it stopped inside that array
}

// wrapper says whether the object holds records rather than being one: it
// has an array of objects, is none of the objects read whole (a browser's
// file, a record of a cloud audit trail or the unified log), and has no
// time of its own. Its records are the member array with the most
// objects, the first in the file when several have as many.
func (w *jsonObjectWalk) wrapper(ctx *Context) bool {
	if w.member < 0 || browserJSONKeys(w.keys) || cloudRecord(w.top) || unifiedLogRecord(w.top) {
		return false
	}
	_, _, dated := jsonStamp(ctx, w.top)
	return !dated
}

// walkJSONObject walks the object that comes next in dec.
func walkJSONObject(dec *json.Decoder) jsonObjectWalk {
	w := jsonObjectWalk{top: map[string]any{}, keys: map[string]bool{}, member: -1}
	start := dec.InputOffset()
	defer func() { w.size = dec.InputOffset() - start }()
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		w.broken = fmt.Errorf("not a JSON object")
		return w
	}
	for i := 0; dec.More(); i++ {
		kt, err := dec.Token()
		if err != nil {
			w.broken = err
			return w
		}
		key, _ := kt.(string)
		w.keys[key] = true
		vt, err := dec.Token()
		if err != nil {
			w.broken = err
			return w
		}
		if vt != json.Delim('[') {
			v, err := tokenValue(dec, vt, 0)
			if err != nil {
				w.broken = err
				return w
			}
			w.top[key] = v
			continue
		}
		w.top[key] = []any{}
		n := 0
		for dec.More() {
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				// Cut short inside an array: what was read of it counts.
				if n > w.objects {
					w.member, w.name, w.objects, w.cut = i, key, n, true
				}
				w.broken = err
				return w
			}
			if b := bytes.TrimLeft(raw, " \t\r\n"); len(b) > 0 && b[0] == '{' {
				n++
			}
		}
		if _, err := dec.Token(); err != nil {
			w.broken = err
			return w
		}
		if n > w.objects {
			w.member, w.name, w.objects = i, key, n
		}
	}
	if _, err := dec.Token(); err != nil {
		w.broken = err
	}
	return w
}

// tokenValue builds the value whose first token has been read.
func tokenValue(dec *json.Decoder, t json.Token, depth int) (any, error) {
	d, ok := t.(json.Delim)
	if !ok {
		return t, nil // string, json.Number, bool or nil
	}
	if depth >= maxJSONDepth {
		return nil, errJSONDepth
	}
	switch d {
	case '{':
		m := map[string]any{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, err
			}
			vt, err := dec.Token()
			if err != nil {
				return nil, err
			}
			v, err := tokenValue(dec, vt, depth+1)
			if err != nil {
				return nil, err
			}
			k, _ := kt.(string)
			m[k] = v
		}
		_, err := dec.Token()
		return m, err
	case '[':
		a := []any{}
		for dec.More() {
			vt, err := dec.Token()
			if err != nil {
				return nil, err
			}
			v, err := tokenValue(dec, vt, depth+1)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
		_, err := dec.Token()
		return a, err
	}
	return nil, fmt.Errorf("unexpected %v", d)
}

// skipJSONValue passes over the value whose first token has been read,
// building nothing.
func skipJSONValue(dec *json.Decoder, t json.Token) error {
	depth := 0
	for {
		if d, ok := t.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
		if depth == 0 {
			return nil
		}
		var err error
		if t, err = dec.Token(); err != nil {
			return err
		}
	}
}

// jsonValuePlan is what the second pass does with one value: read it as a
// record, or read the records in one of its member arrays.
type jsonValuePlan struct {
	wrapper bool
	member  int
	name    string
	objects int
	size    int64
}

// jsonValues is the first pass over a sequence of JSON values.
type jsonValues struct {
	plans  []jsonValuePlan
	first  jsonObjectWalk // the first value, kept whole when it is the only one
	broken error          // where the walk stopped, if it did
	cut    bool           // inside a wrapper whose records are read: the second pass meets the fault and says so
}

func planJSONValues(ctx *Context, r io.Reader) jsonValues {
	var v jsonValues
	dec := json.NewDecoder(r)
	dec.UseNumber()
	for dec.More() {
		w := walkJSONObject(dec)
		if len(v.plans) == 0 {
			v.first = w
		}
		if w.broken != nil {
			v.broken = w.broken
			if w.member >= 0 && w.wrapper(ctx) {
				v.cut = true
				v.plans = append(v.plans, jsonValuePlan{true, w.member, w.name, w.objects, w.size})
			}
			return v
		}
		v.plans = append(v.plans, jsonValuePlan{w.wrapper(ctx), w.member, w.name, w.objects, w.size})
	}
	if _, err := dec.Token(); err != io.EOF {
		v.broken = fmt.Errorf("not JSON after value %d", len(v.plans))
	}
	return v
}

// streamJSONValues is the second pass: each record, one at a time, as an
// event, its place among the file's records its reference. A fault stops
// the reading with a warning, keeping the records before it.
func streamJSONValues(ctx *Context, r io.Reader, v jsonValues) error {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	if len(v.plans) > 1 {
		ctx.Fact("json.documents", fmt.Sprint(len(v.plans)), "the file holds JSON documents one after another; each is read")
	}
	named := false
	records, skipped := 0, 0
	emit := func(x any) error {
		m, ok := x.(map[string]any)
		if !ok {
			return nil
		}
		records++
		ev, ok := jsonEvent(ctx, m, fmt.Sprintf("record %d", records))
		if !ok {
			skipped++
			return nil
		}
		return ctx.Emit(ev)
	}
	stop := func(i int, err error) {
		ctx.Warn("the JSON could not be read past record %d (in document %d of %d): %v; the records before it are on the timeline", records, i+1, len(v.plans), err)
	}
	for i, p := range v.plans {
		if !p.wrapper {
			if p.size > maxWholeJSON {
				t, err := dec.Token()
				if err == nil {
					err = skipJSONValue(dec, t)
				}
				if err != nil {
					stop(i, err)
					break
				}
				ctx.Warn("document %d is one JSON object of %d bytes, more than the %d read whole; it was not read", i+1, p.size, maxWholeJSON)
				continue
			}
			var x any
			if err := dec.Decode(&x); err != nil {
				stop(i, err)
				break
			}
			if err := emit(x); err != nil {
				return err
			}
			continue
		}
		if !named {
			ctx.Fact("json.records", p.name, fmt.Sprintf("the records are the objects in the %q array of the document that holds them", p.name))
			named = true
		}
		err := func() error {
			if _, err := dec.Token(); err != nil { // {
				return err
			}
			for m := 0; dec.More(); m++ {
				if _, err := dec.Token(); err != nil { // the name
					return err
				}
				vt, err := dec.Token()
				if err != nil {
					return err
				}
				if m != p.member {
					if err := skipJSONValue(dec, vt); err != nil {
						return err
					}
					continue
				}
				if vt != json.Delim('[') {
					return fmt.Errorf("%q is no longer an array", p.name)
				}
				for dec.More() {
					var x any
					if err := dec.Decode(&x); err != nil {
						return err
					}
					if err := emit(x); err != nil {
						return &emitError{err}
					}
				}
				if _, err := dec.Token(); err != nil { // ]
					return err
				}
			}
			_, err := dec.Token() // }
			return err
		}()
		var ee *emitError
		if errors.As(err, &ee) {
			return ee.err
		}
		if err != nil {
			stop(i, err)
			break
		}
	}
	if v.broken != nil && !v.cut {
		ctx.Warn("the JSON is damaged or cut short after document %d (%v); what is before it is read", len(v.plans), v.broken)
	}
	if records == 0 || skipped == records {
		return ErrNothingExtracted
	}
	if skipped > 0 {
		ctx.Warn("%d of %d JSON records had no recognised timestamp field and were not placed on the timeline", skipped, records)
	}
	return nil
}

type emitError struct{ err error }

func (e *emitError) Error() string { return e.err.Error() }

// wrapperRecords gives the records of a wrapper read whole (a line of JSON
// lines), or nil when the object is itself a record.
func wrapperRecords(ctx *Context, line string, m map[string]any) []any {
	dec := json.NewDecoder(bytes.NewReader([]byte(line)))
	dec.UseNumber()
	w := walkJSONObject(dec)
	if w.broken != nil || !w.wrapper(ctx) {
		return nil
	}
	return arr(m[w.name])
}
