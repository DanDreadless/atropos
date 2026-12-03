package imagefs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// LVM2: a physical volume (PV) is a partition or disk with a label in one
// of its first four sectors. Its metadata area holds the volume group's
// layout as text, in a ring buffer whose header points at the current
// copy. A logical volume (LV) is a list of segments, each a run of extents
// on one PV (linear) or spread over several in fixed-size stripes. Only
// those two kinds are read; thin, RAID, mirror, cache and snapshot volumes
// are named and left closed.

const (
	lvmMaxText  = 4 << 20
	lvmMaxDepth = 16
	lvmMaxItems = 200000
	lvmMDAMagic = " LVM2 x[5A%r0N*>"
)

type lvmArea struct{ off, size int64 }

// lvmPV is a physical volume found in an image.
type lvmPV struct {
	r          io.ReaderAt
	base, size int64
	uuid       string // 32 characters, without the dashes the metadata uses
	mdas       []lvmArea
	where      string
}

// lvmFindPV looks for a PV label at base.
func lvmFindPV(r io.ReaderAt, base, size int64) (*lvmPV, bool) {
	le := binary.LittleEndian
	for i := int64(0); i < 4; i++ {
		b, err := readAt(r, base+i*512, 512)
		if err != nil {
			return nil, false
		}
		if string(b[:8]) != "LABELONE" || string(b[24:32]) != "LVM2 001" || int64(le.Uint64(b[8:])) != i {
			continue
		}
		at := int(le.Uint32(b[20:]))
		if at < 32 || at+40 > 512 {
			return nil, false
		}
		h := b[at:]
		pv := &lvmPV{r: r, base: base, size: size, uuid: string(h[:32])}
		// Data areas, then metadata areas, each list ending in a zero entry.
		j, list := 40, 0
		for j+16 <= len(h) && list < 2 {
			off, n := int64(le.Uint64(h[j:])), int64(le.Uint64(h[j+8:]))
			j += 16
			if off == 0 && n == 0 {
				list++
				continue
			}
			if list == 1 && off > 0 && off < size && n >= 1024 && off+n <= size {
				pv.mdas = append(pv.mdas, lvmArea{off, n})
			}
		}
		return pv, true
	}
	return nil, false
}

// lvmText returns the current metadata text of the PV's first readable
// metadata area, and the area's whole contents for its history.
func (pv *lvmPV) lvmText() (current string, area []byte, err error) {
	le := binary.LittleEndian
	for _, m := range pv.mdas {
		h, err := readAt(pv.r, pv.base+m.off, 512)
		if err != nil || string(h[4:20]) != lvmMDAMagic {
			continue
		}
		size := int64(le.Uint64(h[32:]))
		if size != m.size || size > lvmMaxText+512 {
			size = min(m.size, lvmMaxText+512)
		}
		buf, err := readAt(pv.r, pv.base+m.off, int(size))
		if err != nil {
			continue
		}
		for k := 40; k+24 <= 512; k += 24 {
			off, n, flags := int64(le.Uint64(h[k:])), int64(le.Uint64(h[k+8:])), le.Uint32(h[k+20:])
			if off == 0 {
				break
			}
			if flags&1 != 0 || off < 512 || off >= size || n <= 0 || n > size-512 {
				continue
			}
			var t []byte
			if off+n <= size {
				t = buf[off : off+n]
			} else { // wrapped round the ring
				t = append(append([]byte{}, buf[off:size]...), buf[512:512+(off+n-size)]...)
			}
			if i := bytes.IndexByte(t, 0); i >= 0 {
				t = t[:i]
			}
			return string(t), buf, nil
		}
	}
	return "", nil, errors.New("no readable LVM metadata area")
}

// ---- the metadata's text format ----

type lvmParser struct {
	s     string
	i     int
	items int
}

func lvmParse(s string) (map[string]any, error) {
	p := &lvmParser{s: s}
	return p.section(0, false)
}

func (p *lvmParser) skip() {
	for p.i < len(p.s) {
		switch c := p.s[p.i]; {
		case c == '#':
			for p.i < len(p.s) && p.s[p.i] != '\n' {
				p.i++
			}
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *lvmParser) ident() string {
	start := p.i
	for p.i < len(p.s) {
		c := p.s[p.i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '=' || c == '{' || c == '}' || c == '[' || c == ']' || c == ',' || c == '"' || c == '#' {
			break
		}
		p.i++
	}
	return p.s[start:p.i]
}

func (p *lvmParser) section(depth int, nested bool) (map[string]any, error) {
	if depth > lvmMaxDepth {
		return nil, errors.New("LVM metadata nested too deeply")
	}
	out := map[string]any{}
	for {
		p.skip()
		if p.i >= len(p.s) {
			if nested {
				return nil, errors.New("LVM metadata ends inside a section")
			}
			return out, nil
		}
		if p.s[p.i] == '}' {
			if !nested {
				return nil, errors.New("unexpected } in LVM metadata")
			}
			p.i++
			return out, nil
		}
		if p.items++; p.items > lvmMaxItems {
			return nil, errors.New("LVM metadata too large")
		}
		key := p.ident()
		if key == "" {
			return nil, fmt.Errorf("unexpected %q in LVM metadata", p.s[p.i])
		}
		p.skip()
		if p.i >= len(p.s) {
			return nil, errors.New("LVM metadata ends after a name")
		}
		switch p.s[p.i] {
		case '{':
			p.i++
			sub, err := p.section(depth+1, true)
			if err != nil {
				return nil, err
			}
			out[key] = sub
		case '=':
			p.i++
			v, err := p.value()
			if err != nil {
				return nil, err
			}
			out[key] = v
		default:
			return nil, fmt.Errorf("expected = or { after %q in LVM metadata", key)
		}
	}
}

func (p *lvmParser) value() (any, error) {
	p.skip()
	if p.i >= len(p.s) {
		return nil, errors.New("LVM metadata ends before a value")
	}
	switch p.s[p.i] {
	case '"':
		p.i++
		var b strings.Builder
		for p.i < len(p.s) && p.s[p.i] != '"' {
			if p.s[p.i] == '\\' && p.i+1 < len(p.s) {
				p.i++
			}
			b.WriteByte(p.s[p.i])
			p.i++
		}
		if p.i >= len(p.s) {
			return nil, errors.New("unterminated string in LVM metadata")
		}
		p.i++
		return b.String(), nil
	case '[':
		p.i++
		var list []any
		for {
			p.skip()
			if p.i >= len(p.s) {
				return nil, errors.New("unterminated list in LVM metadata")
			}
			if p.s[p.i] == ']' {
				p.i++
				return list, nil
			}
			if p.s[p.i] == ',' {
				p.i++
				continue
			}
			if p.items++; p.items > lvmMaxItems {
				return nil, errors.New("LVM metadata too large")
			}
			v, err := p.value()
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
	}
	w := p.ident()
	if n, err := strconv.ParseInt(w, 10, 64); err == nil {
		return n, nil
	}
	if f, err := strconv.ParseFloat(w, 64); err == nil {
		return f, nil
	}
	if w == "" {
		return nil, fmt.Errorf("unexpected %q in LVM metadata", p.s[p.i])
	}
	return w, nil
}

func lvmInt(m map[string]any, k string) (int64, bool) {
	v, ok := m[k].(int64)
	return v, ok && v >= 0
}

func lvmStr(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func lvmHas(m map[string]any, k, want string) bool {
	l, _ := m[k].([]any)
	for _, v := range l {
		if v == want {
			return true
		}
	}
	return false
}

// ---- volume groups and logical volumes ----

// lvmVolume is one logical volume, opened or not.
type lvmVolume struct {
	vg, name string
	r        io.ReaderAt // nil when it cannot be read
	size     int64
	why      string // what it is when r is nil
}

type lvLeg struct {
	r   io.ReaderAt
	off int64
}

type lvSeg struct {
	start, length int64 // bytes, in the LV
	stripe        int64 // stripe size in bytes, when there are several legs
	legs          []lvLeg
}

type lvReader struct {
	segs []lvSeg
	size int64
}

func (l *lvReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	n := 0
	for n < len(p) {
		o := off + int64(n)
		if o >= l.size {
			return n, io.EOF
		}
		k := sort.Search(len(l.segs), func(i int) bool { return l.segs[i].start+l.segs[i].length > o })
		if k == len(l.segs) || l.segs[k].start > o {
			return n, errors.New("logical volume has a hole")
		}
		s := l.segs[k]
		rel := o - s.start
		var leg lvLeg
		var at, avail int64
		if len(s.legs) == 1 {
			leg, at, avail = s.legs[0], s.legs[0].off+rel, s.length-rel
		} else {
			chunk, within := rel/s.stripe, rel%s.stripe
			leg = s.legs[chunk%int64(len(s.legs))]
			at = leg.off + chunk/int64(len(s.legs))*s.stripe + within
			avail = s.stripe - within
		}
		avail = min(avail, s.start+s.length-o, int64(len(p)-n))
		m, err := leg.r.ReadAt(p[n:n+int(avail)], at)
		n += m
		if err != nil && !(errors.Is(err, io.EOF) && int64(m) == avail) {
			return n, err
		}
	}
	return n, nil
}

// lvmVolumes builds the logical volumes of every volume group whose
// physical volumes are among pvs. A volume using a PV not in the image is
// named and left closed.
func lvmVolumes(pvs []*lvmPV) (vols []lvmVolume, notes []string) {
	byUUID := map[string]*lvmPV{}
	for _, pv := range pvs {
		byUUID[pv.uuid] = pv
	}
	done := map[string]bool{}
	for _, pv := range pvs {
		text, _, err := pv.lvmText()
		if err != nil {
			notes = append(notes, fmt.Sprintf("LVM physical volume at %s: %v", pv.where, err))
			continue
		}
		top, err := lvmParse(text)
		if err != nil {
			notes = append(notes, fmt.Sprintf("LVM physical volume at %s: %v", pv.where, err))
			continue
		}
		for vgName, v := range top {
			vg, ok := v.(map[string]any)
			if !ok {
				continue
			}
			pvsec, _ := vg["physical_volumes"].(map[string]any)
			if pvsec == nil {
				continue
			}
			id := lvmStr(vg, "id")
			if done[id] {
				continue
			}
			done[id] = true
			eSec, ok := lvmInt(vg, "extent_size")
			if !ok || eSec == 0 || eSec > 1<<30 {
				notes = append(notes, "LVM volume group "+vgName+": no usable extent size")
				continue
			}
			eb := eSec * 512
			type pvRef struct {
				pv      *lvmPV
				peStart int64
			}
			refs := map[string]pvRef{}
			for name, x := range pvsec {
				m, _ := x.(map[string]any)
				if m == nil {
					continue
				}
				ps, _ := lvmInt(m, "pe_start")
				refs[name] = pvRef{byUUID[strings.ReplaceAll(lvmStr(m, "id"), "-", "")], ps * 512}
			}
			lvsec, _ := vg["logical_volumes"].(map[string]any)
			names := make([]string, 0, len(lvsec))
			for n := range lvsec {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, lvName := range names {
				lv, _ := lvsec[lvName].(map[string]any)
				if lv == nil || !lvmHas(lv, "status", "VISIBLE") {
					continue // internal parts of other volumes
				}
				vol := lvmVolume{vg: vgName, name: lvName}
				var segs []lvSeg
				for k, x := range lv {
					if !strings.HasPrefix(k, "segment") || k == "segment_count" {
						continue
					}
					m, _ := x.(map[string]any)
					if m == nil {
						continue
					}
					if t := lvmStr(m, "type"); t != "striped" {
						vol.why = "an LVM " + t + " volume, which Atropos cannot read yet"
						break
					}
					se, ok1 := lvmInt(m, "start_extent")
					ec, ok2 := lvmInt(m, "extent_count")
					sc, ok3 := lvmInt(m, "stripe_count")
					stripes, _ := m["stripes"].([]any)
					if !ok1 || !ok2 || !ok3 || sc == 0 || ec == 0 || ec%sc != 0 || len(stripes) != int(2*sc) || ec > 1<<40/eb {
						vol.why = "LVM volume with a segment Atropos does not understand"
						break
					}
					seg := lvSeg{start: se * eb, length: ec * eb}
					if sc > 1 {
						ss, ok := lvmInt(m, "stripe_size")
						if !ok || ss == 0 {
							vol.why = "LVM striped volume with no stripe size"
							break
						}
						seg.stripe = ss * 512
					}
					for s := 0; s < int(sc); s++ {
						pvName, _ := stripes[2*s].(string)
						ext, ok := stripes[2*s+1].(int64)
						ref, known := refs[pvName]
						switch {
						case !known || !ok || ext < 0:
							vol.why = "LVM volume whose metadata names an unknown physical volume"
						case ref.pv == nil:
							vol.why = "LVM volume partly on a physical volume that is not in this image"
						case ref.peStart+(ext+ec/sc)*eb > ref.pv.size:
							vol.why = "LVM volume whose metadata points past the end of its physical volume"
						}
						if vol.why != "" {
							break
						}
						seg.legs = append(seg.legs, lvLeg{ref.pv.r, ref.pv.base + ref.peStart + ext*eb})
					}
					if vol.why != "" {
						break
					}
					segs = append(segs, seg)
				}
				if vol.why == "" {
					sort.Slice(segs, func(i, j int) bool { return segs[i].start < segs[j].start })
					var at int64
					for _, s := range segs {
						if s.start != at {
							vol.why = "LVM volume whose segments leave a gap"
							break
						}
						at += s.length
					}
					if vol.why == "" && at > 0 {
						vol.r, vol.size = &lvReader{segs: segs, size: at}, at
					} else if vol.why == "" {
						vol.why = "an empty LVM volume"
					}
				}
				vols = append(vols, vol)
			}
		}
	}
	return vols, notes
}

// LVMRecord is one copy of a volume group's metadata kept in a metadata
// area's ring buffer. Every change LVM makes writes a new copy, saying
// which command made it and when, so the older copies still in the buffer
// are a history of the group.
type LVMRecord struct {
	VG, VGID    string
	Seqno       int64
	Time        int64 // creation_time: seconds since 1970, UTC
	Description string
	Host        string
	Where       string // the physical volume it was read from
	Current     bool   // the copy the area's header points at
}

// lvmHistory reads every copy of the metadata in the PV's first readable
// metadata area.
func (pv *lvmPV) lvmHistory() []LVMRecord {
	current, area, err := pv.lvmText()
	if err != nil || len(area) <= 512 {
		return nil
	}
	var out []LVMRecord
	for _, chunk := range bytes.Split(area[512:], []byte{0}) {
		i := bytes.IndexByte(chunk, '{')
		if i < 0 || len(chunk) > lvmMaxText {
			continue
		}
		// A copy starts with "name {"; a fragment of an overwritten one
		// does not parse and is passed over.
		start := bytes.LastIndexByte(chunk[:i], '\n') + 1
		text := string(chunk[start:])
		top, err := lvmParse(text)
		if err != nil {
			continue
		}
		for name, v := range top {
			vg, ok := v.(map[string]any)
			if !ok || vg["physical_volumes"] == nil {
				continue
			}
			seq, _ := lvmInt(vg, "seqno")
			t, _ := lvmInt(top, "creation_time")
			out = append(out, LVMRecord{VG: name, VGID: lvmStr(vg, "id"), Seqno: seq, Time: t,
				Description: lvmStr(top, "description"), Host: lvmStr(top, "creation_host"), Where: pv.where,
				Current: strings.TrimSpace(text) == strings.TrimSpace(current)})
		}
	}
	return out
}

// LVMHistory returns the metadata copies found in an opened image's LVM
// physical volumes, one per volume group and sequence number, in order.
func LVMHistory(fsys FS) []LVMRecord {
	var d *disk
	switch v := fsys.(type) {
	case *disk:
		d = v
	case vdiskFS:
		return LVMHistory(v.FS)
	case ewfFS:
		return LVMHistory(v.FS)
	default:
		return nil
	}
	seen := map[string]bool{}
	var out []LVMRecord
	for _, pv := range d.pvs {
		for _, r := range pv.lvmHistory() {
			k := r.VGID + "\x00" + strconv.FormatInt(r.Seqno, 10)
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].VGID != out[j].VGID {
			return out[i].VGID < out[j].VGID
		}
		return out[i].Seqno < out[j].Seqno
	})
	return out
}
