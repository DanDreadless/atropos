package plist

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pt "github.com/DanDreadless/atropos/internal/plist/plisttest"
)

func mustParse(t *testing.T, b []byte) *Doc {
	t.Helper()
	d, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// Every kind of value, written as CoreFoundation would, reads back the same.
func TestBinaryValues(t *testing.T) {
	when := time.Date(2024, 3, 1, 10, 11, 12, 345678000, time.UTC)
	var many pt.Array
	for i := 0; i < 40; i++ {
		many = append(many, i)
	}
	long := strings.Repeat("x", 300)
	b := pt.Binary(pt.D(
		"str", "hello",
		"uni", "naïve café ☕",
		"long", long,
		"int", -42,
		"big", int64(1)<<40,
		"real", 2.5,
		"yes", true,
		"no", false,
		"when", pt.Date(when),
		"data", []byte{1, 2, 3},
		"uid", pt.UID(7),
		"many", many,
		"nested", pt.D("inner", pt.Array{"a", pt.D("deep", 1)}),
		"nil", nil,
	))
	d := mustParse(t, b)
	r := d.Root
	if d.Form != "binary" || len(d.Problems) != 0 {
		t.Fatalf("%s %v", d.Form, d.Problems)
	}
	check := func(name string, ok bool) {
		t.Helper()
		if !ok {
			t.Errorf("%s: %+v", name, r.Get(name))
		}
	}
	check("str", r.Get("str").Text() == "hello")
	check("uni", r.Get("uni").Text() == "naïve café ☕")
	check("long", r.Get("long").Text() == long)
	check("int", r.Get("int").Kind == Int && r.Get("int").Int == -42)
	check("big", r.Get("big").Int == 1<<40)
	check("real", r.Get("real").Real == 2.5)
	check("yes", r.Get("yes").Kind == Bool && r.Get("yes").Bool)
	check("no", r.Get("no").Kind == Bool && !r.Get("no").Bool)
	check("when", r.Get("when").Kind == Date && r.Get("when").Time.Equal(when))
	check("data", bytes.Equal(r.Get("data").Data, []byte{1, 2, 3}))
	check("uid", r.Get("uid").Kind == UID && r.Get("uid").UID == 7)
	check("many", len(r.Get("many").Items) == 40 && r.Get("many").Items[39].Int == 39)
	check("nested", r.Get("nested").Get("inner").Items[1].Get("deep").Int == 1)
	check("nil", r.Get("nil").Kind == Null)
	if strings.Join(r.Keys, ",") != "str,uni,long,int,big,real,yes,no,when,data,uid,many,nested,nil" {
		t.Errorf("keys out of order: %v", r.Keys)
	}
}

// A double cannot hold a time finer than about a tenth of a microsecond at
// today's dates; times are read to the microsecond.
func TestMacTime(t *testing.T) {
	for secs, want := range map[float64]string{
		0:                "2001-01-01T00:00:00Z",
		395010381.4:      "2013-07-08T21:06:21.4Z",
		692737526.862793: "2022-12-14T19:05:26.862793Z",
		-31622400:        "2000-01-01T00:00:00Z",
	} {
		got, ok := MacTime(secs)
		if !ok || got.Format(time.RFC3339Nano) != want {
			t.Errorf("%v: %v, want %s", secs, got, want)
		}
	}
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 1e300} {
		if _, ok := MacTime(bad); ok {
			t.Errorf("%v read as a time", bad)
		}
	}
	// Apple's distantFuture (year 4001) is a time, judged elsewhere.
	if tm, ok := MacTime(63113904000); !ok || tm.Year() != 4001 {
		t.Errorf("distant future: %v %v", tm, ok)
	}
}

// Lists built to break a reader: each is refused or read with its damage
// recorded, never a panic or a hang.
func TestBinaryHostile(t *testing.T) {
	arrayOf := func(refs ...byte) []byte { return append([]byte{0xA0 | byte(len(refs))}, refs...) }
	// An array that contains itself, and one that contains its parent.
	d := mustParse(t, pt.Raw([][]byte{arrayOf(0)}, 0, 1))
	if len(d.Problems) != 1 || !strings.Contains(d.Problems[0], "contains itself") {
		t.Errorf("self: %v", d.Problems)
	}
	d = mustParse(t, pt.Raw([][]byte{arrayOf(1), arrayOf(0)}, 0, 1))
	if len(d.Problems) != 1 || !strings.Contains(d.Problems[0], "contains itself") {
		t.Errorf("cycle: %v", d.Problems)
	}
	// Forty arrays, each referring twice to the next: 2^40 values from a
	// few hundred bytes. Refused by the count of values.
	var objs [][]byte
	for i := 0; i < 40; i++ {
		objs = append(objs, arrayOf(byte(i+1), byte(i+1)))
	}
	objs = append(objs, []byte{0x10, 1})
	start := time.Now()
	if _, err := Parse(pt.Raw(objs, 0, 1)); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("expansion: %v", err)
	}
	if time.Since(start) > 20*time.Second {
		t.Errorf("expansion took %v", time.Since(start))
	}
	// Nesting deeper than the limit.
	objs = nil
	for i := 0; i < MaxDepth+10; i++ {
		objs = append(objs, []byte{0xA1, 0, 0})
		binary.BigEndian.PutUint16(objs[i][1:], uint16(i+1))
	}
	objs = append(objs, []byte{0x10, 1})
	d = mustParse(t, pt.Raw(objs, 0, 2))
	if len(d.Problems) != 1 || !strings.Contains(d.Problems[0], "nested more than") {
		t.Errorf("depth: %v", d.Problems)
	}
	// A reference past the objects, a string longer than the file, an
	// unknown marker: each a null in place, the rest read.
	d = mustParse(t, pt.Raw([][]byte{arrayOf(1, 2, 3, 9), {0x5F, 0x13, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, {0x71}, {0x51, 'k'}}, 0, 1))
	if len(d.Problems) != 3 || len(d.Root.Items) != 4 || d.Root.Items[1].Kind != Null || d.Root.Items[2].Kind != String || d.Root.Items[3].Kind != Null {
		t.Errorf("damaged members: %v %+v", d.Problems, d.Root.Items)
	}
	// Trailers that cannot be right.
	good := pt.Binary(pt.D("a", 1))
	for name, mod := range map[string]func([]byte){
		"offset size 0":     func(b []byte) { b[len(b)-26] = 0 },
		"no objects":        func(b []byte) { binary.BigEndian.PutUint64(b[len(b)-24:], 0) },
		"top past objects":  func(b []byte) { binary.BigEndian.PutUint64(b[len(b)-16:], 99) },
		"table past end":    func(b []byte) { binary.BigEndian.PutUint64(b[len(b)-8:], 1<<62) },
		"huge object count": func(b []byte) { binary.BigEndian.PutUint64(b[len(b)-24:], 1<<62) },
	} {
		b := append([]byte(nil), good...)
		mod(b)
		if _, err := Parse(b); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// Damage anywhere, and a file cut anywhere, must not crash or hang the
// reader.
func TestBinaryDamage(t *testing.T) {
	var many pt.Array
	for i := 0; i < 30; i++ {
		many = append(many, pt.D("name", "item", "when", pt.Date(time.Unix(1700000000+int64(i), 0)), "data", []byte("bplist00"), "n", i))
	}
	good := pt.Binary(pt.D("list", many, "uni", "ünï", "nested", pt.Binary(pt.D("x", 1))))
	for n := 0; n < len(good); n++ {
		Parse(good[:n])
	}
	rng := rand.New(rand.NewSource(1))
	for round := 0; round < 3000; round++ {
		b := append([]byte(nil), good...)
		for k := 0; k < 1+rng.Intn(8); k++ {
			b[8+rng.Intn(len(b)-8)] = byte(rng.Intn(256))
		}
		if d, err := Parse(b); err == nil && IsArchive(d.Root) {
			Unarchive(d.Root)
		}
	}
}

const xmlHead = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
`

func TestXMLValues(t *testing.T) {
	doc := xmlHead + `<plist version="1.0">
<dict>
	<key>s</key><string>a &amp; b</string>
	<key>i</key><integer>-17</integer>
	<key>h</key><integer>0x1F</integer>
	<key>r</key><real>1.25</real>
	<key>n</key><real>nan</real>
	<key>t</key><true/>
	<key>f</key><false/>
	<key>d</key><date>2013-11-12T02:59:35Z</date>
	<key>b</key><data>
		AQID
		BA==
	</data>
	<key>a</key><array><string>x</string><dict/></array>
	<key>e</key><string></string>
</dict>
</plist>
`
	d := mustParse(t, []byte(doc))
	r := d.Root
	if d.Form != "xml" || len(d.Problems) != 0 || d.Trailing != 0 {
		t.Fatalf("%s %v %d", d.Form, d.Problems, d.Trailing)
	}
	if r.Get("s").Text() != "a & b" || r.Get("i").Int != -17 || r.Get("h").Int != 31 || r.Get("r").Real != 1.25 ||
		!math.IsNaN(r.Get("n").Real) || !r.Get("t").Bool || r.Get("f").Bool || r.Get("f").Kind != Bool ||
		!bytes.Equal(r.Get("b").Data, []byte{1, 2, 3, 4}) || len(r.Get("a").Items) != 2 || r.Get("e").Kind != String {
		t.Errorf("values: %+v", r)
	}
	dt := r.Get("d")
	if !dt.Time.Equal(time.Date(2013, 11, 12, 2, 59, 35, 0, time.UTC)) || dt.RawDate != "2013-11-12T02:59:35Z" || dt.Secs != 405917975 {
		t.Errorf("date: %+v", dt)
	}
	if r.Get("d").Ref != "line 12" {
		t.Errorf("ref %q", r.Get("d").Ref)
	}
}

func TestXMLDamage(t *testing.T) {
	// A key with no value, a value with no key, a bad integer, a broken
	// date, an unknown element: each reported, the rest read.
	d := mustParse(t, []byte(`<plist><dict><key>a</key><key>b</key><integer>1</integer><string>lost</string>
		<key>c</key><integer>12x</integer><key>d</key><date>yesterday</date><key>e</key><colour/><key>f</key><string>ok</string></dict></plist>`))
	if len(d.Problems) != 5 || d.Root.Get("b").Int != 1 || d.Root.Get("f").Text() != "ok" || d.Root.Get("c").Kind != Null {
		t.Errorf("%v %+v", d.Problems, d.Root)
	}
	// A list cut off inside: what was read is kept.
	d = mustParse(t, []byte(`<plist><dict><key>a</key><string>one</string><key>b</key><arr`))
	if d.Root.Get("a").Text() != "one" || len(d.Problems) == 0 {
		t.Errorf("cut: %v %+v", d.Problems, d.Root)
	}
	// Data after the end.
	d = mustParse(t, []byte("<plist><string>x</string></plist>\n----BEGIN SIGNATURE----\x00\x01"))
	if d.Trailing == 0 || d.Root.Text() != "x" {
		t.Errorf("trailing %d", d.Trailing)
	}
	// Entities defined in the document are not expanded.
	bomb := `<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]><plist><string>&b;</string></plist>`
	if !IsXML([]byte(bomb)) {
		t.Fatal("not recognised")
	}
	if d, err := Parse([]byte(bomb)); err == nil && strings.Contains(d.Root.Text(), "aaaa") {
		t.Errorf("entity expanded: %q", d.Root.Text())
	}
	// Other encodings are not guessed at.
	if _, err := Parse([]byte(`<?xml version="1.0" encoding="UTF-16"?><plist><string>x</string></plist>`)); err == nil {
		t.Error("UTF-16 declared and read as UTF-8")
	}
	for _, s := range []string{"<root><plist/></root>", "<plistx/>", "hello", "<?xml version=\"1.0\"?>"} {
		if IsXML([]byte(s)) {
			t.Errorf("%q taken for a property list", s)
		}
	}
	// Every cut of a real-looking list.
	full := []byte(xmlHead + `<plist version="1.0"><dict><key>a</key><array><dict><key>d</key><date>2013-11-12T02:59:35Z</date></dict></array><key>b</key><data>AQID</data></dict></plist>`)
	for n := 0; n < len(full); n++ {
		Parse(full[:n])
	}
	rng := rand.New(rand.NewSource(2))
	for round := 0; round < 2000; round++ {
		b := append([]byte(nil), full...)
		b[rng.Intn(len(b))] = byte(rng.Intn(256))
		Parse(b)
	}
}

// An NSKeyedArchiver archive is read as the objects it encodes: Foundation
// classes (and subclasses of them) as values, other classes as their
// fields, cycles broken.
func TestUnarchive(t *testing.T) {
	cls := func(name string, chain ...string) pt.Dict {
		var cs pt.Array
		for _, c := range append([]string{name}, chain...) {
			cs = append(cs, c)
		}
		return pt.D("$classname", name, "$classes", cs)
	}
	objects := pt.Array{
		"$null", // 0
		pt.D("$class", pt.UID(2), "NS.keys", pt.Array{pt.UID(3), pt.UID(4), pt.UID(5)}, "NS.objects", pt.Array{pt.UID(6), pt.UID(8), pt.UID(10)}), // 1
		cls("NSMutableDictionary", "NSDictionary", "NSObject"), // 2
		"name", // 3
		"when", // 4
		"node", // 5
		pt.D("$class", pt.UID(7), "NS.string", "Report.pdf"),                              // 6
		cls("MyString", "NSString", "NSObject"),                                           // 7
		pt.D("$class", pt.UID(9), "NS.time", 692737526.862793),                            // 8
		cls("NSDate", "NSObject"),                                                         // 9
		pt.D("$class", pt.UID(11), "parent", pt.UID(10), "label", "x", "gone", pt.UID(0)), // 10
		cls("Node", "NSObject"),                                                           // 11
	}
	arch := pt.Binary(pt.D("$version", 100000, "$archiver", "NSKeyedArchiver", "$top", pt.D("root", pt.UID(1)), "$objects", objects))
	d := mustParse(t, arch)
	if !IsArchive(d.Root) {
		t.Fatal("not an archive")
	}
	u, problems, err := Unarchive(d.Root)
	if err != nil || len(problems) != 0 {
		t.Fatal(err, problems)
	}
	if u.Kind != Dict || u.Get("name").Text() != "Report.pdf" {
		t.Errorf("dictionary: %+v", u)
	}
	if w := u.Get("when"); w.Kind != Date || w.Time.Format(time.RFC3339Nano) != "2022-12-14T19:05:26.862793Z" {
		t.Errorf("date: %+v", w)
	}
	n := u.Get("node")
	if n.Get("$class").Text() != "Node" || n.Get("label").Text() != "x" || n.Get("parent").Kind != Null ||
		!strings.Contains(n.Get("parent").Ref, "refers back") || n.Get("gone").Kind != Null {
		t.Errorf("object: %+v", n)
	}
}

// Public samples from plaso's test data (scripts/fetch-testdata.sh), read
// the same as Python's plistlib reads them (checked once over all thirty
// with scripts/compare/plist.py's approach); a few values are pinned here.
func TestSamples(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata", "macos", "plist")
	read := func(name string) *Doc {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Skip("no plist samples; run scripts/fetch-testdata.sh")
		}
		d, err := Parse(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return d
	}
	d := read("Downloads.plist")
	first := d.Root.Get("DownloadHistory").Items[0]
	if first.Get("DownloadEntryDateAddedKey").Time.Format(time.RFC3339Nano) != "2022-12-14T19:05:26.862793Z" ||
		first.Get("DownloadEntryURL").Text() != "https://www.dotpdn.com/files/paint.net.4.3.12.install.anycpu.web.zip" {
		t.Errorf("Downloads.plist: %+v", first)
	}
	d = read("com.apple.airport.preferences.plist")
	if nets := d.Root.Get("RememberedNetworks"); len(nets.Items) != 4 || nets.Items[0].Get("SSIDString").Text() != "europa" {
		t.Errorf("airport: %+v", nets)
	}
	d = read("signed.plist")
	if d.Trailing != 541 || d.Root.Get("Name").Text() != "test" {
		t.Errorf("signed: %d %+v", d.Trailing, d.Root)
	}
	d = read("NSKeyedArchiver.plist")
	u, _, err := Unarchive(d.Root)
	if err != nil || u.Get("MyString").Text() != "Some string" || u.Get("MyDate").Kind != Date {
		t.Errorf("archive: %v %+v", err, u)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "truncated.plist"))
	if _, err := Parse(b); err == nil {
		t.Error("truncated.plist read")
	}
}
