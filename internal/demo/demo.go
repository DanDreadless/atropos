// Package demo writes the demo case's evidence: made-up artefacts from three
// computers of a made-up company, telling one story, so that every part of
// Atropos has something to show (scripts/mkdemo, demo/README.md). No real
// machine, person or network is described: the domain is olympus.example, the
// addresses are private or documentation ranges, the web sites are
// example.com, and every identifier, serial number and hash is invented.
//
// It builds on internal/evtxw/lateraldemo, whose event logs, icarus's
// NTUSER.DAT and jump list, and the SYSTEM and Amcache hives tell how icarus
// and svc_hermes moved between WS-ICARUS, SRV-DELPHI and DC-OLYMPUS on 20 November
// 2026. To those it adds, in true time (UTC; WS-ICARUS's clock is three
// minutes fast, and what it writes is three minutes ahead):
//
//	08:44  icarus downloads procdump64.exe and mimi.zip from tools.example.com
//	08:46  procdump64.exe runs (prefetch, UserAssist, BAM, ShimCache)
//	08:47  Defender quarantines mimi.zip (MPLog, detection history, $J)
//	10:40  a local account "prometheus" is made on WS-ICARUS and put in Administrators
//	10:48  a Run key and a Startup shortcut start encoded PowerShell at logon
//	10:49  a PowerShell session, transcribed, runs whoami and Invoke-Command
//	10:49  PowerShell script blocks, later cleared from their log, still in it
//	10:51  upd.exe created, and its creation time set back to 2019 ($MFT, $J)
//	11:05  the service svcupd on SRV-DELPHI (its SYSTEM hive)
//	11:20  the task Cleanup on DC-OLYMPUS (its definition file)
//	11:53  procdump64.exe runs again and writes to the USB stick (prefetch)
//	12:02  icarus deletes procdump64.exe (Recycle Bin)
//	12:21  svcupd.exe runs on SRV-DELPHI from the same stick (prefetch)
//
// and WS-ICARUS's SAM, SECURITY and SOFTWARE hives, Excel's link to the
// share, the networks the laptop joined, and an encoded command in icarus's
// PowerShell history.
package demo

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/DanDreadless/atropos/internal/artw"
	"github.com/DanDreadless/atropos/internal/evtxw/lateraldemo"
)

// Made-up identifiers.
const (
	domainSID   = "S-1-5-21-1004336348-1177238915-682003330"
	icarusRID   = 1104
	usbSerial   = 0x1A2B3C4D
	sysSerial   = 0x5E6F7A8B
	srvSerial   = 0x9C0D1E2F
	icarusClock = 3 * time.Minute
	encoded     = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAcwA6AC8ALwB0AG8AbwBsAHMALgBlAHgAYQBtAHAAbABlAC4AYwBvAG0ALwB1AC4AcABzADEAJwApAA=="
)

// The machine SID of WS-ICARUS's own accounts: S-1-5-21-2000000001-2000000002-2000000003.
var machineSubs = [3]uint32{2000000001, 2000000002, 2000000003}

// at is a true time of the day of the story.
func at(hhmmss string) time.Time {
	t, err := time.Parse("15:04:05", hhmmss)
	if err != nil {
		panic(err)
	}
	return lateraldemo.Day.Add(time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute + time.Duration(t.Second())*time.Second)
}

// icarus is a true time as WS-ICARUS's clock showed it.
func icarus(hhmmss string) time.Time { return at(hhmmss).Add(icarusClock) }

func filetime(t time.Time) uint64 { return uint64(t.UnixNano()/100) + 116444736000000000 }

func wide(s string) []byte {
	var b []byte
	for _, c := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}

func wideZ(s string) []byte { return append(wide(s), 0, 0) }

func bin(name string, data []byte) artw.Value { return artw.Value{Name: name, Type: 3, Data: data} }

// Write writes the demo evidence into dir: one folder per host.
func Write(dir string) error {
	lateraldemo.ExtraUserKeys = userKeys
	lateraldemo.ExtraSystemKeys = systemKeys
	defer func() { lateraldemo.ExtraUserKeys, lateraldemo.ExtraSystemKeys = nil, nil }()
	if err := lateraldemo.Write(dir); err != nil {
		return err
	}
	// lateraldemo's own guide is for the Connections view alone; the demo's
	// is demo/README.md.
	if err := os.Remove(filepath.Join(dir, "README.txt")); err != nil {
		return err
	}
	for _, step := range []func(string) error{samHive, securityHive, softwareHive, icarusFiles, chromeProfile, usrClass, serverFiles, dcFiles, stickFiles} {
		if err := step(dir); err != nil {
			return err
		}
	}
	return nil
}

func put(dir, rel string, data []byte) error {
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, data, 0o644)
}

// ---- icarus's NTUSER.DAT ----

func rot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}

// userAssist is a Windows 7 and later UserAssist value: run count at 4,
// focus count at 8, focus time at 12, last run at 60.
func userAssist(runs, focus, ms uint32, last time.Time) []byte {
	b := make([]byte, 72)
	le := binary.LittleEndian
	le.PutUint32(b[4:], runs)
	le.PutUint32(b[8:], focus)
	le.PutUint32(b[12:], ms)
	le.PutUint64(b[60:], filetime(last))
	return b
}

func mruListEx(order ...uint32) []byte {
	var b []byte
	for _, n := range order {
		b = binary.LittleEndian.AppendUint32(b, n)
	}
	return binary.LittleEndian.AppendUint32(b, 0xFFFFFFFF)
}

func userKeys(root *artw.Key, local func(time.Time) time.Time) {
	exp := `Software\Microsoft\Windows\CurrentVersion\Explorer\`
	ua := root.Path(exp+`UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count`, local(at("11:53:40")))
	ua.Values = []artw.Value{
		bin(rot13(`C:\Users\icarus\Downloads\procdump64.exe`), userAssist(2, 2, 4100, local(at("11:53:40")))),
		bin(rot13(`{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe`), userAssist(6, 9, 812000, local(at("10:49:02")))),
		bin(rot13(`Microsoft.Office.EXCEL.EXE.15`), userAssist(14, 30, 3600000, local(at("11:50:05")))),
	}
	root.Path(exp+`TypedPaths`, local(at("11:52:30"))).Values = []artw.Value{artw.SZ("url1", `E:\tools`), artw.SZ("url2", `C:\Users\icarus\Downloads`)}
	root.Path(exp+`WordWheelQuery`, local(at("09:05:44"))).Values = []artw.Value{
		bin("MRUListEx", mruListEx(1, 0)), bin("0", wideZ("budget")), bin("1", wideZ("password"))}
	root.Path(exp+`RunMRU`, local(at("10:47:10"))).Values = []artw.Value{
		artw.SZ("MRUList", "ba"), artw.SZ("a", `cmd\1`), artw.SZ("b", `powershell -nop -w hidden\1`)}
	// Started at logon: encoded PowerShell under a plausible name.
	root.Path(`Software\Microsoft\Windows\CurrentVersion\Run`, local(at("10:48:00"))).Values = []artw.Value{
		artw.SZ("OneDriveUpdate", `powershell.exe -nop -w hidden -enc `+encoded)}
	root.Path(`Software\Microsoft\Internet Explorer\TypedURLs`, local(at("08:44:20"))).Values = []artw.Value{
		artw.SZ("url1", "https://tools.example.com/downloads/")}
}

// ---- SYSTEM hives: what the story adds to each ----

// shimEntry is one Windows 10 ShimCache entry, with the executed tag.
func shimEntry(path string, modified time.Time, executed bool) []byte {
	le := binary.LittleEndian
	var data []byte
	if executed {
		data = le.AppendUint32(le.AppendUint32(nil, 0x100), 4)
		data = append(data, 1, 0, 0, 0)
	}
	p := wide(path)
	e := []byte("10ts")
	e = le.AppendUint32(e, 0)
	e = le.AppendUint32(e, uint32(2+len(p)+8+4+len(data)))
	e = le.AppendUint16(e, uint16(len(p)))
	e = append(e, p...)
	e = le.AppendUint64(e, filetime(modified))
	e = le.AppendUint32(e, uint32(len(data)))
	return append(e, data...)
}

func shimCache(entries ...[]byte) []byte {
	v := make([]byte, 0x34)
	binary.LittleEndian.PutUint32(v, 0x34)
	for _, e := range entries {
		v = append(v, e...)
	}
	return v
}

func bamEntry(t time.Time) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint64(b, filetime(t))
	return b
}

func systemKeys(host string, root *artw.Key, local func(time.Time) time.Time) {
	cs := `ControlSet001\`
	start := local(lateraldemo.Day.Add(-30 * 24 * time.Hour))
	root.Path(cs+`Control\TimeZoneInformation`, start).Values = []artw.Value{artw.SZ("TimeZoneKeyName", "UTC"), artw.DWORD("Bias", 0)}
	ip := map[string]string{"WS-ICARUS": "10.1.1.20", "SRV-DELPHI": "10.1.1.50", "DC-OLYMPUS": "10.1.1.10"}[host]
	tcp := cs + `Services\Tcpip\Parameters`
	root.Path(tcp, start).Values = []artw.Value{artw.SZ("Hostname", host), artw.SZ("NV Domain", "olympus.example")}
	root.Path(tcp+`\Interfaces\{6f3b1a2c-4d5e-4f60-8a7b-9c0d1e2f3a4b}`, start).Values = []artw.Value{
		artw.DWORD("EnableDHCP", 0), artw.MultiSZ("IPAddress", ip), artw.MultiSZ("SubnetMask", "255.255.255.0")}
	shim := cs + `Control\Session Manager\AppCompatCache`
	bam := cs + `Services\bam\State\UserSettings\`
	switch host {
	case "WS-ICARUS":
		root.Path(shim, local(at("11:53:41"))).Values = []artw.Value{bin("AppCompatCache", shimCache(
			shimEntry(`C:\Users\icarus\Downloads\procdump64.exe`, at("08:44:58"), true),
			shimEntry(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, lateraldemo.Day.Add(-200*24*time.Hour), true),
			shimEntry(`E:\tools\procdump64.exe`, at("11:52:20"), false),
		))}
		root.Path(bam+fmt.Sprintf("%s-%d", domainSID, icarusRID), local(at("11:53:45"))).Values = []artw.Value{
			bin(`\Device\HarddiskVolume3\Users\icarus\Downloads\procdump64.exe`, bamEntry(local(at("11:53:45")))),
			bin(`\Device\HarddiskVolume3\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, bamEntry(local(at("10:52:30")))),
		}
	case "SRV-DELPHI":
		svc := root.Path(cs+`Services\svcupd`, at("11:05:02"))
		svc.Values = []artw.Value{artw.SZ("ImagePath", `C:\Windows\Temp\svcupd.exe`), artw.DWORD("Start", 2), artw.DWORD("Type", 16),
			artw.SZ("DisplayName", "Windows Update Helper"), artw.SZ("ObjectName", "LocalSystem")}
		root.Path(shim, at("12:21:51")).Values = []artw.Value{bin("AppCompatCache", shimCache(
			shimEntry(`C:\Windows\Temp\svcupd.exe`, at("12:21:38"), true),
		))}
	}
}

// ---- WS-ICARUS's SAM: its own accounts and groups ----

func sid(auth byte, subs ...uint32) []byte {
	b := []byte{1, byte(len(subs)), 0, 0, 0, 0, 0, auth}
	for _, s := range subs {
		b = binary.LittleEndian.AppendUint32(b, s)
	}
	return b
}

func machineSID(rid uint32) []byte {
	return sid(5, 21, machineSubs[0], machineSubs[1], machineSubs[2], rid)
}

// samF is an account's F value: last logon at 8, password set at 24, expiry
// at 32, last failed logon at 40, RID at 48, flags at 56, failed logons at
// 64, logons at 66.
func samF(rid uint32, flags uint16, lastLogon, pwSet time.Time, logons uint16) []byte {
	le := binary.LittleEndian
	f := make([]byte, 80)
	if !lastLogon.IsZero() {
		le.PutUint64(f[8:], filetime(lastLogon))
	}
	if !pwSet.IsZero() {
		le.PutUint64(f[24:], filetime(pwSet))
	}
	le.PutUint64(f[32:], 0x7FFFFFFFFFFFFFFF)
	le.PutUint32(f[48:], rid)
	le.PutUint16(f[56:], flags)
	le.PutUint16(f[66:], logons)
	return f
}

// samV is an account's V value: a table of offsets and lengths (from 0xCC),
// then the name, full name and comment.
func samV(name, full, comment string) []byte {
	le := binary.LittleEndian
	v := make([]byte, 0xCC)
	for i, s := range []string{name, full, comment} {
		w := wide(s)
		le.PutUint32(v[(i+1)*12:], uint32(len(v)-0xCC))
		le.PutUint32(v[(i+1)*12+4:], uint32(len(w)))
		v = append(v, w...)
		for len(v)%4 != 0 {
			v = append(v, 0)
		}
	}
	return v
}

// samC is a local group's C value: name, comment and member SIDs.
func samC(name, comment string, members ...[]byte) []byte {
	le := binary.LittleEndian
	data := wide(name)
	commOff := len(data)
	data = append(data, wide(comment)...)
	memOff := len(data)
	for _, m := range members {
		data = append(data, m...)
	}
	h := make([]byte, 0x34)
	le.PutUint32(h[0x14:], uint32(len(wide(name))))
	le.PutUint32(h[0x1C:], uint32(commOff))
	le.PutUint32(h[0x20:], uint32(len(wide(comment))))
	le.PutUint32(h[0x28:], uint32(memOff))
	le.PutUint32(h[0x2C:], uint32(len(data)-memOff))
	le.PutUint32(h[0x30:], uint32(len(members)))
	return append(h, data...)
}

func samHive(dir string) error {
	start := icarus("00:00:00").Add(-200 * 24 * time.Hour)
	root := &artw.Key{Name: "ROOT", Written: start}
	acct := `SAM\Domains\Account`
	v := make([]byte, 40)
	for _, n := range machineSubs {
		v = binary.LittleEndian.AppendUint32(v, n)
	}
	root.Path(acct, start).Values = []artw.Value{bin("V", v)}
	users := []struct {
		rid             uint32
		name, full, cmt string
		flags           uint16
		last, pw        time.Time
		logons          uint16
		made            time.Time
	}{
		{500, "Administrator", "", "Built-in account for administering the computer/domain", 0x0211, time.Time{}, start, 0, start},
		{501, "Guest", "", "Built-in account for guest access to the computer/domain", 0x0215, time.Time{}, time.Time{}, 0, start},
		{1001, "prometheus", "IT Support", "", 0x0210, icarus("10:41:15"), icarus("10:40:12"), 1, icarus("10:40:12")},
	}
	for _, u := range users {
		k := root.Path(fmt.Sprintf(`%s\Users\%08X`, acct, u.rid), u.made)
		k.Values = []artw.Value{bin("F", samF(u.rid, u.flags, u.last, u.pw, u.logons)), bin("V", samV(u.name, u.full, u.cmt))}
		root.Path(acct+`\Users\Names\`+u.name, u.made)
	}
	root.Path(`SAM\Domains\Builtin\Aliases\00000220`, icarus("10:40:30")).Values = []artw.Value{bin("C", samC("Administrators",
		"Administrators have complete and unrestricted access to the computer/domain",
		machineSID(500), sid(5, 21, 1004336348, 1177238915, 682003330, 512), machineSID(1001)))}
	root.Path(`SAM\Domains\Builtin\Aliases\00000221`, start).Values = []artw.Value{bin("C", samC("Users",
		"Users are prevented from making accidental or intentional system-wide changes", sid(5, 4), sid(5, 11), sid(5, 21, 1004336348, 1177238915, 682003330, 513)))}
	hive, err := artw.Hive(root, `\SystemRoot\System32\Config\SAM`, icarus("12:30:00"))
	if err != nil {
		return err
	}
	return put(dir, "WS-ICARUS/SAM", hive)
}

// ---- WS-ICARUS's SECURITY: the audit policy and the domain ----

func lsaString(s string) []byte {
	le := binary.LittleEndian
	w := wide(s)
	b := le.AppendUint16(le.AppendUint16(nil, uint16(len(w))), uint16(len(w)+2))
	return append(le.AppendUint32(b, 8), append(w, 0, 0)...)
}

// auditPolicy is a PolAdtEv value: settings from offset 12, one word per
// subcategory, then the subcategory count of each of the nine categories.
func auditPolicy(set map[int]uint16) []byte {
	counts := []int{5, 11, 14, 3, 6, 6, 6, 4, 4} // the Windows 10 layout Atropos names
	total := 0
	for _, n := range counts {
		total += n
	}
	le := binary.LittleEndian
	b := make([]byte, 12+2*total+2)
	le.PutUint16(b[0:], 0x0100)
	le.PutUint16(b[4:], 9)
	le.PutUint16(b[8:], uint16(len(b)))
	for i, v := range set {
		le.PutUint16(b[12+2*i:], v)
	}
	for _, n := range counts {
		b = le.AppendUint16(b, uint16(n))
	}
	return b
}

func securityHive(dir string) error {
	start := icarus("00:00:00").Add(-200 * 24 * time.Hour)
	root := &artw.Key{Name: "ROOT", Written: start}
	// Windows 11's defaults, and process creation (success) turned on by
	// group policy a week before.
	set := map[int]uint16{0: 1, 2: 3, 4: 3, 5: 3, 6: 1, 7: 1, 9: 1, 13: 3, 33: 1, 39: 1, 40: 1, 45: 1, 47: 1}
	root.Path(`Policy\PolAdtEv`, icarus("08:00:00").Add(-7*24*time.Hour)).Values = []artw.Value{{Name: "", Type: 0, Data: auditPolicy(set)}}
	root.Path(`Policy\PolAcDmS`, start).Values = []artw.Value{{Name: "", Type: 0, Data: sid(5, 21, machineSubs[0], machineSubs[1], machineSubs[2])}}
	root.Path(`Policy\PolAcDmN`, start).Values = []artw.Value{{Name: "", Type: 0, Data: lsaString("WS-ICARUS")}}
	root.Path(`Policy\PolPrDmN`, start.Add(2*time.Hour)).Values = []artw.Value{{Name: "", Type: 0, Data: lsaString("OLYMPUS")}}
	root.Path(`Policy\PolPrDmS`, start.Add(2*time.Hour)).Values = []artw.Value{{Name: "", Type: 0, Data: sid(5, 21, 1004336348, 1177238915, 682003330)}}
	root.Path(`Recovery`, start)
	root.Path(`RXACT`, start)
	hive, err := artw.Hive(root, `\SystemRoot\System32\Config\SECURITY`, icarus("12:30:00"))
	if err != nil {
		return err
	}
	return put(dir, "WS-ICARUS/SECURITY", hive)
}

// ---- WS-ICARUS's SOFTWARE: the networks the laptop joined ----

// systemTime is a SYSTEMTIME, as NetworkList stores local times.
func systemTime(t time.Time) []byte {
	b := make([]byte, 16)
	for i, n := range []int{t.Year(), int(t.Month()), int(t.Weekday()), t.Day(), t.Hour(), t.Minute(), t.Second(), 0} {
		binary.LittleEndian.PutUint16(b[i*2:], uint16(n))
	}
	return b
}

func softwareHive(dir string) error {
	start := icarus("00:00:00").Add(-200 * 24 * time.Hour)
	root := &artw.Key{Name: "ROOT", Written: start}
	root.Path(`Classes\.txt`, start)
	root.Path(`Microsoft\Windows NT\CurrentVersion`, start).Values = []artw.Value{
		artw.SZ("ProductName", "Windows 10 Pro"), artw.SZ("DisplayVersion", "24H2"), artw.SZ("CurrentBuild", "26100"),
		artw.SZ("RegisteredOwner", "icarus"), artw.SZ("RegisteredOrganization", "Olympus Example Ltd")}
	nl := `Microsoft\Windows NT\CurrentVersion\NetworkList\`
	for _, n := range []struct {
		guid, name, kind, sig, mac, dns string
		managed                         bool
		typ                             uint32
		first, last                     time.Time
	}{
		{"{3F2A1B0C-5D4E-4F6A-8B7C-1D2E3F4A5B6C}", "olympus.example", "Managed", "8A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D", "\x00\x15\x5d\x01\x02\x03", "olympus.example", true, 6,
			start.Add(time.Hour), icarus("08:30:12")},
		{"{7C6B5A49-3827-4615-8A9B-0C1D2E3F4A5B}", "Airport Free WiFi", "Unmanaged", "010103000F0000F0080000000F0000F0C0FFEE00", "\x02\x1a\x2b\x3c\x4d\x5e", "", false, 71,
			icarus("07:10:44").Add(-2 * 24 * time.Hour), icarus("07:55:02").Add(-2 * 24 * time.Hour)},
	} {
		root.Path(nl+`Profiles\`+n.guid, n.last).Values = []artw.Value{
			artw.SZ("ProfileName", n.name), artw.SZ("Description", n.name), artw.DWORD("NameType", n.typ), artw.DWORD("Category", map[bool]uint32{true: 2, false: 0}[n.managed]),
			bin("DateCreated", systemTime(n.first)), bin("DateLastConnected", systemTime(n.last)), artw.DWORD("Managed", map[bool]uint32{true: 1, false: 0}[n.managed])}
		vals := []artw.Value{artw.SZ("ProfileGuid", n.guid), artw.SZ("FirstNetwork", n.name), bin("DefaultGatewayMac", []byte(n.mac))}
		if n.dns != "" {
			vals = append(vals, artw.SZ("DnsSuffix", n.dns))
		}
		root.Path(nl+`Signatures\`+n.kind+`\`+n.sig, n.first).Values = vals
	}
	// Explorer's Start menu cache is a Windows 7 key; Windows 10 has none.
	hive, err := artw.Hive(root, `\SystemRoot\System32\Config\SOFTWARE`, icarus("12:30:00"))
	if err != nil {
		return err
	}
	return put(dir, "WS-ICARUS/SOFTWARE", hive)
}
