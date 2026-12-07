package plist

import "fmt"

// NSKeyedArchiver writes a graph of objects as a property list: a
// dictionary whose "$objects" array holds every object, "$top" names the
// roots, and objects refer to one another by UID (their place in
// "$objects"). Each object that is not a plain value is a dictionary whose
// "$class" refers to a dictionary giving the class's name.

// IsArchive says whether v is an NSKeyedArchiver archive.
func IsArchive(v *Value) bool {
	return v.Get("$objects") != nil && v.Get("$objects").Kind == Array && v.Get("$top") != nil && v.Get("$top").Kind == Dict
}

// foundation are the classes read as values rather than as objects.
var foundation = map[string]bool{"NSDictionary": true, "NSMutableDictionary": true, "NSArray": true, "NSMutableArray": true,
	"NSSet": true, "NSMutableSet": true, "NSOrderedSet": true, "NSMutableOrderedSet": true, "NSString": true, "NSMutableString": true,
	"NSDate": true, "NSData": true, "NSMutableData": true, "NSURL": true, "NSUUID": true}

type unarchiver struct {
	objs     []*Value
	bud      budget
	problems []string
}

// Unarchive turns an archive into the tree of values it encodes: Foundation
// collections become arrays, sets and dictionaries, strings, dates, data
// and URLs become values, and any other object becomes a dictionary of its
// fields with its class's name under "$class". An object reached again
// inside itself (archives may hold cycles, a child pointing to its parent)
// becomes a null that says so. The root is the object "$top" calls "root",
// or else a dictionary of every top object.
func Unarchive(v *Value) (*Value, []string, error) {
	if !IsArchive(v) {
		return nil, nil, fmt.Errorf("not an NSKeyedArchiver archive")
	}
	u := &unarchiver{objs: v.Get("$objects").Items}
	top := v.Get("$top")
	onStack := map[uint64]bool{}
	if r := top.Get("root"); r != nil && len(top.Keys) == 1 {
		out, err := u.conv(r, 0, onStack)
		return out, u.problems, err
	}
	out := &Value{Kind: Dict, Ref: "$top"}
	for i, k := range top.Keys {
		c, err := u.conv(top.Vals[i], 0, onStack)
		if err != nil {
			return nil, nil, err
		}
		out.Keys, out.Vals = append(out.Keys, k), append(out.Vals, c)
	}
	return out, u.problems, nil
}

// conv copies a value, replacing every UID by the object it names.
func (u *unarchiver) conv(v *Value, depth int, onStack map[uint64]bool) (*Value, error) {
	if err := u.bud.take(); err != nil {
		return nil, err
	}
	if depth > MaxDepth {
		u.problems = append(u.problems, v.Ref+": nested more than the limit")
		return &Value{Kind: Null, Ref: v.Ref + " (nested too deep)"}, nil
	}
	switch v.Kind {
	case UID:
		return u.object(v.UID, depth, onStack)
	case Array, Set:
		out := &Value{Kind: v.Kind, Ref: v.Ref}
		for _, c := range v.Items {
			x, err := u.conv(c, depth+1, onStack)
			if err != nil {
				return nil, err
			}
			out.Items = append(out.Items, x)
		}
		return out, nil
	case Dict:
		out := &Value{Kind: Dict, Ref: v.Ref}
		for i, k := range v.Keys {
			x, err := u.conv(v.Vals[i], depth+1, onStack)
			if err != nil {
				return nil, err
			}
			out.Keys, out.Vals = append(out.Keys, k), append(out.Vals, x)
		}
		return out, nil
	}
	return v, nil
}

func (u *unarchiver) object(i uint64, depth int, onStack map[uint64]bool) (*Value, error) {
	ref := fmt.Sprintf("archive object %d", i)
	if i >= uint64(len(u.objs)) {
		u.problems = append(u.problems, ref+": past the archive's objects")
		return &Value{Kind: Null, Ref: ref + " (missing)"}, nil
	}
	o := u.objs[i]
	if o.Kind == String && o.Str == "$null" {
		return &Value{Kind: Null, Ref: ref}, nil
	}
	if onStack[i] {
		return &Value{Kind: Null, Ref: ref + " (refers back to an object that contains it)"}, nil
	}
	onStack[i] = true
	defer delete(onStack, i)
	// The class is named by the first Foundation class it descends from
	// ("$classes" lists the class, then its ancestors), so a subclass of
	// NSString is read as a string; otherwise by its own name.
	cls := ""
	if c := o.Get("$class"); c != nil && c.Kind == UID && c.UID < uint64(len(u.objs)) {
		def := u.objs[c.UID]
		cls = def.Get("$classname").Text()
		if chain := def.Get("$classes"); chain != nil {
			for _, a := range chain.Items {
				if foundation[a.Text()] {
					cls = a.Text()
					break
				}
			}
		}
	}
	if o.Kind != Dict || cls == "" {
		out, err := u.conv(o, depth+1, onStack)
		if err == nil && out.Kind != UID {
			out.Ref = ref
		}
		return out, err
	}
	field := func(k string) (*Value, error) {
		f := o.Get(k)
		if f == nil {
			return nil, nil
		}
		return u.conv(f, depth+1, onStack)
	}
	switch cls {
	case "NSDictionary", "NSMutableDictionary":
		keys, err := field("NS.keys")
		if err != nil {
			return nil, err
		}
		vals, err := field("NS.objects")
		if err != nil {
			return nil, err
		}
		out := &Value{Kind: Dict, Ref: ref}
		if keys != nil && vals != nil {
			for k := 0; k < len(keys.Items) && k < len(vals.Items); k++ {
				name := keys.Items[k].Str
				if keys.Items[k].Kind != String {
					name = fmt.Sprintf("(%s key)", keys.Items[k].Kind)
				}
				out.Keys, out.Vals = append(out.Keys, name), append(out.Vals, vals.Items[k])
			}
		}
		return out, nil
	case "NSArray", "NSMutableArray", "NSSet", "NSMutableSet", "NSOrderedSet", "NSMutableOrderedSet":
		items, err := field("NS.objects")
		if err != nil {
			return nil, err
		}
		out := &Value{Kind: Array, Ref: ref}
		if cls != "NSArray" && cls != "NSMutableArray" {
			out.Kind = Set
		}
		if items != nil {
			out.Items = items.Items
		}
		return out, nil
	case "NSString", "NSMutableString":
		s, err := field("NS.string")
		if err != nil || s == nil {
			return &Value{Kind: String, Ref: ref}, err
		}
		if s.Kind == Data { // some archivers store the UTF-8 bytes
			return &Value{Kind: String, Str: string(s.Data), Ref: ref}, nil
		}
		return &Value{Kind: String, Str: s.Str, Ref: ref}, nil
	case "NSDate":
		if t := o.Get("NS.time"); t != nil && (t.Kind == Real || t.Kind == Int) {
			secs := t.Real
			if t.Kind == Int {
				secs = float64(t.Int)
			}
			tm, _ := MacTime(secs)
			return &Value{Kind: Date, Secs: secs, Time: tm, Ref: ref}, nil
		}
	case "NSData", "NSMutableData":
		for _, k := range []string{"NS.data", "NS.bytes"} {
			if d := o.Get(k); d != nil && d.Kind == Data {
				return &Value{Kind: Data, Data: d.Data, Ref: ref}, nil
			}
		}
	case "NSURL":
		base, err := field("NS.base")
		if err != nil {
			return nil, err
		}
		rel, err := field("NS.relative")
		if err != nil {
			return nil, err
		}
		s := ""
		if base != nil && base.Kind == String {
			s = base.Str
		}
		if rel != nil && rel.Kind == String {
			s += rel.Str
		}
		return &Value{Kind: String, Str: s, Ref: ref}, nil
	case "NSUUID":
		if d := o.Get("NS.uuidbytes"); d != nil && d.Kind == Data && len(d.Data) == 16 {
			b := d.Data
			return &Value{Kind: String, Str: fmt.Sprintf("%X-%X-%X-%X-%X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), Ref: ref}, nil
		}
	}
	// Any other class: its fields, and its name.
	out := &Value{Kind: Dict, Ref: ref, Keys: []string{"$class"}, Vals: []*Value{{Kind: String, Str: cls, Ref: ref}}}
	for k, key := range o.Keys {
		if key == "$class" {
			continue
		}
		x, err := u.conv(o.Vals[k], depth+1, onStack)
		if err != nil {
			return nil, err
		}
		out.Keys, out.Vals = append(out.Keys, key), append(out.Vals, x)
	}
	return out, nil
}
