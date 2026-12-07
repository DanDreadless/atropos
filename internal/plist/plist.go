// Package plist reads Apple property lists: the binary form ("bplist00")
// and the XML form, into one tree of values, and NSKeyedArchiver archives
// (a binary or XML property list whose objects refer to each other by
// number) into the tree they encode.
//
// Property lists are evidence and may be hostile. Every count and offset is
// checked against the data before it is used, an object that contains
// itself is refused, nesting is limited, and so is the number of values a
// file may expand to (one object can be referred to many times, so a small
// file could otherwise stand for an enormous tree).
package plist

import (
	"errors"
	"fmt"
	"math"
	"time"
)

// Kind is what a value is.
type Kind uint8

const (
	Null Kind = iota
	Bool
	Int
	Real
	Date
	Data
	String
	UID // a reference to another object, in NSKeyedArchiver archives
	Array
	Set
	Dict
)

func (k Kind) String() string {
	return [...]string{"null", "boolean", "integer", "real", "date", "data", "string", "uid", "array", "set", "dictionary"}[k]
}

// Value is one node of a property list.
type Value struct {
	Kind Kind
	Bool bool
	// Int is an integer's value. A 16-byte integer in a binary list keeps
	// its low 64 bits here, and Big is set.
	Int  int64
	Big  bool
	Real float64
	// Time is a date's instant, in UTC. Secs is the same date as stored:
	// seconds since 1 January 2001 UTC (binary lists store it so; for XML
	// it is computed from the text, which is in RawDate).
	Time    time.Time
	Secs    float64
	RawDate string
	Data    []byte
	Str     string
	UID     uint64
	// Items are an array's or a set's members in stored order.
	Items []*Value
	// Keys and Vals are a dictionary's entries in stored order.
	Keys []string
	Vals []*Value
	// Ref is where the value was read: "object 12 at offset 0x1a4" in a
	// binary list, "line 30" in XML; for an unarchived object, its number in
	// the archive.
	Ref string
}

// Get returns a dictionary's value for key, or nil.
func (v *Value) Get(key string) *Value {
	if v == nil || v.Kind != Dict {
		return nil
	}
	for i, k := range v.Keys {
		if k == key {
			return v.Vals[i]
		}
	}
	return nil
}

// Text returns the string value of v, or "" when v is not a string.
func (v *Value) Text() string {
	if v == nil || v.Kind != String {
		return ""
	}
	return v.Str
}

// Limits on what one property list may expand to.
const (
	MaxDepth  = 256
	MaxValues = 4 << 20
)

// ErrNotPlist says the data is not a property list in either form.
var ErrNotPlist = errors.New("not a property list")

// macEpoch is the start of Apple's absolute time: 1 January 2001 UTC.
var macEpoch = time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)

// MacTime converts seconds since 1 January 2001 UTC, as a double, to an
// instant rounded to the microsecond: at today's dates a double cannot
// tell apart times closer than about a tenth of a microsecond, so finer
// digits would be noise (".4" would read ".399999976"). ok is false for
// NaN, infinities and values beyond 2^40 seconds; Apple's "distant" past
// and future are returned with ok true, and callers judge plausibility.
func MacTime(secs float64) (time.Time, bool) {
	if math.IsNaN(secs) || math.IsInf(secs, 0) || math.Abs(secs) > 1<<40 {
		return time.Time{}, false
	}
	whole := math.Floor(secs)
	us := math.Round((secs - whole) * 1e6)
	return time.Unix(macEpoch.Unix()+int64(whole), int64(us)*1000).UTC(), true
}

// Doc is a property list as read.
type Doc struct {
	Root *Value
	Form string // "binary" or "xml"
	// Trailing is how many bytes followed the end of an XML list (a
	// signature, say); they are not read.
	Trailing int
	// Problems are the parts that could not be read: each such value is
	// left as a null whose Ref says why, and the rest is read.
	Problems []string
}

// Parse reads a property list in either form. An error means nothing could
// be read; damage to single objects is listed in Doc.Problems instead.
func Parse(b []byte) (*Doc, error) {
	if IsBinary(b) {
		return parseBinary(b)
	}
	if IsXML(b) {
		return parseXML(b)
	}
	return nil, ErrNotPlist
}

// IsBinary says whether b starts as a binary property list.
func IsBinary(b []byte) bool {
	return len(b) >= 8 && string(b[:8]) == "bplist00"
}

// budget counts values as a list is expanded, and refuses too many.
type budget struct{ n int }

func (b *budget) take() error {
	b.n++
	if b.n > MaxValues {
		return fmt.Errorf("more than %d values: refused", MaxValues)
	}
	return nil
}
