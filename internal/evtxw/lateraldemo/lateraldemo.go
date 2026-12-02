// Package lateraldemo writes a made-up set of Windows event logs (and one
// user's NTUSER.DAT and jump list) from three
// hosts that connect to each other by Remote Desktop, file shares,
// PsExec, PowerShell remoting, a remote scheduled task, WMI and DCOM: for trying
// the Connections view (scripts/mklateral) and for the tests. No real machine, person or network is described: the domain is
// olympus.example, and the addresses are private or documentation ranges.
//
// The story, in true time (UTC) on 20 November 2026:
//
//	08:55  203.0.113.45 -> SRV-DELPHI  RDP     svc_hermes  (the target's side only)
//	09:14  WS-ICARUS -> SRV-DELPHI      RDP     icarus       (both ends)
//	09:22  WS-ICARUS -> SRV-DELPHI      share   icarus       (both ends: net use, 5140)
//	09:41  SRV-DELPHI -> DC-OLYMPUS          RDP     svc_hermes  (both ends)
//	09:48  SRV-DELPHI -> DC-OLYMPUS          PsExec  svc_hermes  (both ends)
//	10:05  WS-ICARUS -> 10.9.9.9        RDP     icarus       (the source's side only)
//	10:20  WS-ICARUS -> DC-OLYMPUS            service icarus       (the target's side only)
//	10:30  WS-ICARUS -> DC-OLYMPUS            RDP     icarus       (the target's side only)
//	10:50  WS-ICARUS -> SRV-DELPHI      WinRM   icarus       (both ends: Invoke-Command)
//	11:05  a service installed on SRV-DELPHI with nothing from the network near it
//	11:20  SRV-DELPHI -> DC-OLYMPUS          task    svc_hermes  (both ends: schtasks /s)
//	11:35  WS-ICARUS -> DC-OLYMPUS            WMI     icarus       (both ends: wmic /node:)
//	11:50  WS-ICARUS -> SRV-DELPHI      share   icarus       (both ends: Excel's jump list, 5140)
//	12:05  WS-ICARUS -> SRV-DELPHI      DCOM    icarus       (both ends: MMC20.Application)
//	08:10  a task icarus makes on his own workstation, taken as local
//
// icarus's NTUSER.DAT names SRV-DELPHI, DC-OLYMPUS and 10.9.9.9 as Remote Desktop
// servers (supporting those connections), TROY (a computer outside the
// case, named nowhere else: a connection with no time), \\SRV-DELPHI\Finance
// and \\DC-OLYMPUS\C$ (the second supports nothing, so it stands alone).
//
// WS-ICARUS's SYSTEM hive records a USB stick, a Kingston DataTraveler,
// first plugged in at 08:40 and last connected from 11:52 to 11:58; SRV-DELPHI's
// records the same stick from 12:20 to 12:24.
//
// Their Amcache hives record the same file: procdump64.exe in icarus's
// Downloads (08:45) and c:\windows\temp\svcupd.exe on SRV-DELPHI (12:21),
// and each its own notepad.exe, which is the same on both and links nothing.
//
// WS-ICARUS's clock is three minutes fast.
package lateraldemo

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/DanDreadless/atropos/internal/artw"
	"github.com/DanDreadless/atropos/internal/evtxw"
)

// ExtraUserKeys and ExtraSystemKeys, when set, add keys to icarus's
// NTUSER.DAT and to a host's SYSTEM hive before they are written: the demo
// case (internal/demo) adds the rest of each host's story this way. local
// turns a true time into the host's clock. Unset, the output is as the
// Connections tests expect it.
var (
	ExtraUserKeys   func(root *artw.Key, local func(time.Time) time.Time)
	ExtraSystemKeys func(host string, root *artw.Key, local func(time.Time) time.Time)
)

// Day is the day of the story, at midnight UTC.
var Day = day

// Host is one of the made-up hosts, as it would be described.
type Host struct {
	Name, IP, OtherName, Clock string
}

// Hosts are the three hosts, with what to state for each.
var Hosts = []Host{
	{"WS-ICARUS", "10.1.1.20", "WS-ICARUS.olympus.example", "3 minutes ahead"},
	{"SRV-DELPHI", "10.1.1.50", "SRV-DELPHI.olympus.example", ""},
	{"DC-OLYMPUS", "10.1.1.10", "DC-OLYMPUS.olympus.example", ""},
}

type host struct {
	name, ip string
	clock    time.Duration // how far its clock is ahead of true time
	logs     map[string][]evtxw.Record
}

const domain = "OLYMPUS"

var day = time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)

func at(hhmmss string) time.Time {
	t, err := time.Parse("15:04:05", hhmmss)
	if err != nil {
		panic(err)
	}
	return day.Add(time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute + time.Duration(t.Second())*time.Second)
}

const (
	chSecurity = "Security"
	chClient   = "Microsoft-Windows-TerminalServices-RDPClient/Operational"
	chRCM      = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"
	chLSM      = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
	chCore     = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational"
	chSystem   = "System"
	chWinRM    = "Microsoft-Windows-WinRM/Operational"
)

var providers = map[string][2]string{
	chSecurity: {"Microsoft-Windows-Security-Auditing", "{54849625-5478-4994-A5BA-3E3B0328C30D}"},
	chClient:   {"Microsoft-Windows-TerminalServices-ClientActiveXCore", "{28AA95BB-D444-4719-A36F-40462168127E}"},
	chRCM:      {"Microsoft-Windows-TerminalServices-RemoteConnectionManager", "{C76BAA63-AE81-421C-B425-340B4B24157F}"},
	chLSM:      {"Microsoft-Windows-TerminalServices-LocalSessionManager", "{5D896912-022D-40AA-A3A8-4FA5515C76D7}"},
	chCore:     {"Microsoft-Windows-RemoteDesktopServices-RdpCoreTS", "{1139C61B-B549-4251-8ED3-27250A1EDEC8}"},
	chSystem:   {"Service Control Manager", "{555908d1-a6d7-4695-8e1e-26931d2012f4}"},
	chWinRM:    {"Microsoft-Windows-WinRM", "{A7975C8F-AC13-49F1-87DA-5A984A4AB417}"},
}

// log adds an event at true time t, written as h's clock showed it.
func (h *host) log(ch string, eid uint16, t time.Time, data []evtxw.KV, ud []evtxw.KV) {
	p := providers[ch]
	r := evtxw.Record{
		Provider: p[0], ProviderGUID: p[1], EventID: eid, Level: 4, Time: t.Add(h.clock),
		ProcessID: 1012, ThreadID: 2240, Channel: ch, Computer: h.name + ".olympus.example", Data: data,
	}
	if ch == chSecurity {
		r.Level, r.Keywords, r.ProcessID, r.ThreadID = 0, 0x8020000000000000, 712, 820
	}
	if ud != nil {
		r.UserData = &evtxw.UserData{Element: "EventXML", NS: "Event_NS", Fields: ud}
		r.Data = nil
	}
	if ch != chSecurity {
		r.UserSID = "S-1-5-18"
	}
	h.logs[ch] = append(h.logs[ch], r)
}

func kv(pairs ...any) []evtxw.KV {
	var out []evtxw.KV
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, evtxw.KV{Name: pairs[i].(string), Value: pairs[i+1]})
	}
	return out
}

var logonSeq uint64

func nextLogon() evtxw.Hex64 { logonSeq += 0x1b7; return evtxw.Hex64(logonSeq) }

func logon(h *host, t time.Time, logonType uint32, user, workstation, ip string, port int, id evtxw.Hex64) {
	proc, pkg := "User32 ", "Negotiate"
	if logonType == 3 {
		proc, pkg = "NtLmSsp ", "NTLM"
	}
	if logonType == 5 {
		proc, pkg = "Advapi  ", "Negotiate"
	}
	h.log(chSecurity, 4624, t, kv(
		"SubjectUserSid", "S-1-5-18", "SubjectUserName", h.name+"$", "SubjectDomainName", domain, "SubjectLogonId", evtxw.Hex64(0x3e7),
		"TargetUserSid", "S-1-5-21-1004336348-1177238915-682003330-1"+fmt.Sprint(len(user)*37), "TargetUserName", user, "TargetDomainName", domain,
		"TargetLogonId", id, "LogonType", logonType, "LogonProcessName", proc, "AuthenticationPackageName", pkg,
		"WorkstationName", workstation, "LogonGuid", "{00000000-0000-0000-0000-000000000000}", "TransmittedServices", "-",
		"LmPackageName", "-", "KeyLength", uint32(0), "ProcessId", evtxw.Hex64(0x2c8), "ProcessName", `C:\Windows\System32\svchost.exe`,
		"IpAddress", ip, "IpPort", fmt.Sprint(port), "ImpersonationLevel", "%%1833", "ElevatedToken", "%%1842",
	), nil)
}

// rdpIn is what the host connected to records for one Remote Desktop
// session from fromIP (workstation the client's name), user logging on.
func rdpIn(h *host, t, end time.Time, user, workstation, fromIP string, port int, session string) {
	h.log(chCore, 131, t, kv("ConnType", "TCP", "ClientIP", fmt.Sprintf("%s:%d", fromIP, port)), nil)
	logon(h, t.Add(2*time.Second), 3, user, workstation, fromIP, port, nextLogon()) // network level authentication
	h.log(chRCM, 1149, t.Add(3*time.Second), nil, kv("Param1", user, "Param2", domain, "Param3", fromIP))
	id := nextLogon()
	logon(h, t.Add(4*time.Second), 10, user, workstation, fromIP, port, id)
	h.log(chSecurity, 4672, t.Add(4*time.Second), kv("SubjectUserSid", "S-1-5-21-1004336348-1177238915-682003330-1105",
		"SubjectUserName", user, "SubjectDomainName", domain, "SubjectLogonId", id, "PrivilegeList", "SeBackupPrivilege\n\t\t\tSeRestorePrivilege"), nil)
	who := domain + `\` + user
	h.log(chLSM, 21, t.Add(5*time.Second), nil, kv("User", who, "SessionID", session, "Address", fromIP))
	h.log(chLSM, 22, t.Add(6*time.Second), nil, kv("User", who, "SessionID", session, "Address", fromIP))
	h.log(chLSM, 24, end, nil, kv("User", who, "SessionID", session, "Address", fromIP))
	h.log(chSecurity, 4779, end, kv("AccountName", user, "AccountDomain", domain, "LogonID", id, "SessionName", "RDP-Tcp#3",
		"ClientName", workstation, "ClientAddress", fromIP), nil)
	h.log(chLSM, 23, end.Add(20*time.Second), nil, kv("User", who, "SessionID", session))
	h.log(chSecurity, 4634, end.Add(21*time.Second), kv("TargetUserSid", "S-1-5-21-1004336348-1177238915-682003330-1105",
		"TargetUserName", user, "TargetDomainName", domain, "TargetLogonId", id, "LogonType", uint32(10)), nil)
}

// rdpOut is what the client records when user connects to target (as typed:
// a name or an address), whose address is targetIP.
func rdpOut(h *host, t time.Time, localUser, user, target, targetIP string) {
	h.log(chClient, 1024, t.Add(-2*time.Second), kv("Name", "Server Name", "Value", target, "CustomLevel", "Info"), nil)
	h.log(chSecurity, 4648, t.Add(-1*time.Second), kv(
		"SubjectUserSid", "S-1-5-21-1004336348-1177238915-682003330-1104", "SubjectUserName", localUser, "SubjectDomainName", domain,
		"SubjectLogonId", evtxw.Hex64(0x2f1c4), "LogonGuid", "{00000000-0000-0000-0000-000000000000}",
		"TargetUserName", user, "TargetDomainName", domain, "TargetLogonGuid", "{00000000-0000-0000-0000-000000000000}",
		"TargetServerName", target, "TargetInfo", "TERMSRV/"+target, "ProcessId", evtxw.Hex64(0x1a38),
		"ProcessName", `C:\Windows\System32\mstsc.exe`, "IpAddress", "-", "IpPort", "-"), nil)
	if targetIP != "" {
		h.log(chClient, 1102, t.Add(1*time.Second), kv("Name", "Server Address", "Value", targetIP, "CustomLevel", "Info"), nil)
	}
}

const userSID = "S-1-5-21-1004336348-1177238915-682003330-1104"

// process is a program started on h by user, with its command line
// (Security 4688, with command-line auditing on).
func process(h *host, t time.Time, user, image, cmd string) {
	processAs(h, t, user, image, cmd, `C:\Windows\System32\cmd.exe`, "-")
}

// processAs is a program started on h with the parent given, and the account
// it runs as when that is not its creator (4688 names both from Windows 10).
func processAs(h *host, t time.Time, user, image, cmd, parent, runAs string) {
	td := "-"
	if runAs != "-" {
		td = domain
	}
	h.log(chSecurity, 4688, t, kv(
		"SubjectUserSid", userSID, "SubjectUserName", user, "SubjectDomainName", domain, "SubjectLogonId", evtxw.Hex64(0x2f1c4),
		"NewProcessId", evtxw.Hex64(0x1f30), "NewProcessName", image, "TokenElevationType", "%%1936", "ProcessId", evtxw.Hex64(0x1a10),
		"CommandLine", cmd, "TargetUserSid", "S-1-0-0", "TargetUserName", runAs, "TargetDomainName", td, "TargetLogonId", evtxw.Hex64(0),
		"ParentProcessName", parent, "MandatoryLabel", "S-1-16-12288"), nil)
}

// task is h recording a scheduled task created by user (Security 4698).
func task(h *host, t time.Time, user, name, command string) {
	xml := `<?xml version="1.0" encoding="UTF-16"?>` + "\r\n" + `<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions Context="Author"><Exec><Command>` +
		command + `</Command></Exec></Actions></Task>`
	h.log(chSecurity, 4698, t, kv("SubjectUserSid", userSID, "SubjectUserName", user, "SubjectDomainName", domain, "SubjectLogonId", evtxw.Hex64(0x7d3e2),
		"TaskName", name, "TaskContent", xml), nil)
}

// share is h recording user at fromIP connecting to a share (5140), or,
// with rel, checking an object on it (5145) with the access mask given.
func share(h *host, t time.Time, user, fromIP string, port int, name, local, rel string, mask uint32) {
	data := kv("SubjectUserSid", userSID, "SubjectUserName", user, "SubjectDomainName", domain, "SubjectLogonId", evtxw.Hex64(0x6c2a1),
		"ObjectType", "File", "IpAddress", fromIP, "IpPort", fmt.Sprint(port), "ShareName", `\\*\`+name, "ShareLocalPath", local)
	if rel == "" {
		h.log(chSecurity, 5140, t, append(data, kv("AccessMask", uint32(1), "AccessList", "%%4416")...), nil)
		return
	}
	h.log(chSecurity, 5145, t, append(data, kv("RelativeTargetName", rel, "AccessMask", mask, "AccessList", "%%4416", "AccessReason", "-")...), nil)
}

// service is h installing a service (System 7045).
func service(h *host, t time.Time, name, image string) {
	h.log(chSystem, 7045, t, kv("ServiceName", name, "ImagePath", image, "ServiceType", "user mode service",
		"StartType", "demand start", "AccountName", "LocalSystem"), nil)
}

// background is ordinary activity, so the RDP events are not alone.
func background(h *host, user string) {
	for i, hhmm := range []string{"07:58:12", "08:30:00", "09:00:00", "09:30:00", "10:00:00", "10:30:00", "11:00:00"} {
		logon(h, at(hhmm), 5, "SYSTEM", "", "-", 0, evtxw.Hex64(0x3e7))
		if user != "" && i == 0 {
			logon(h, at(hhmm).Add(40*time.Second), 2, user, h.name, "127.0.0.1", 0, nextLogon())
		}
	}
}

// Write writes each host's logs into a folder of its own under dir0
// (WS-ICARUS, SRV-DELPHI, DC-OLYMPUS), named as Windows names them, and README.txt.
func Write(dir0 string) error {
	logonSeq = 0x5a3f00 // the same files every time
	icarus := &host{name: "WS-ICARUS", ip: "10.1.1.20", clock: 3 * time.Minute, logs: map[string][]evtxw.Record{}}
	file := &host{name: "SRV-DELPHI", ip: "10.1.1.50", logs: map[string][]evtxw.Record{}}
	dc := &host{name: "DC-OLYMPUS", ip: "10.1.1.10", logs: map[string][]evtxw.Record{}}
	background(icarus, "icarus")
	background(file, "")
	background(dc, "")

	// 08:55 Someone on the internet logs on to the file server as svc_hermes
	// after two failures. Only the file server's side exists.
	for i, s := range []string{"08:54:31", "08:54:47"} {
		file.log(chSecurity, 4625, at(s), kv("TargetUserName", "svc_hermes", "TargetDomainName", domain, "Status", evtxw.Hex64(0xc000006d),
			"SubStatus", evtxw.Hex64(0xc000006a), "LogonType", uint32(3), "WorkstationName", "DESKTOP-J4H2Q9P",
			"IpAddress", "203.0.113.45", "IpPort", fmt.Sprint(51320+i)), nil)
	}
	rdpIn(file, at("08:55:10"), at("09:31:02"), "svc_hermes", "DESKTOP-J4H2Q9P", "203.0.113.45", 51388, "3")

	// 09:14 icarus connects from his workstation to the file server, typing
	// its name. Both ends exist; his clock is three minutes fast.
	rdpOut(icarus, at("09:14:20"), "icarus", "icarus", "SRV-DELPHI", "10.1.1.50")
	rdpIn(file, at("09:14:20"), at("09:52:40"), "icarus", "WS-ICARUS", "10.1.1.20", 50642, "4")

	// 09:41 From the file server, svc_hermes connects to the domain
	// controller by address.
	rdpOut(file, at("09:41:05"), "svc_hermes", "svc_hermes", "10.1.1.10", "10.1.1.10")
	rdpIn(dc, at("09:41:05"), at("10:12:30"), "svc_hermes", "SRV-DELPHI", "10.1.1.50", 49733, "2")

	// 10:05 icarus's workstation tries an address that is not in the case.
	rdpOut(icarus, at("10:05:44"), "icarus", "icarus", "10.9.9.9", "")

	// 10:30 The domain controller records a session from icarus's address,
	// but his workstation has no record of it (its client log was cleared,
	// or another program was used).
	rdpIn(dc, at("10:30:15"), at("10:44:00"), "icarus", "WS-ICARUS", "10.1.1.20", 50990, "3")

	// 09:22 icarus maps the file server's Finance share and opens a file.
	process(icarus, at("09:22:30"), "icarus", `C:\Windows\System32\net.exe`, `net  use F: \\SRV-DELPHI\Finance /persistent:no`)
	logon(file, at("09:22:31"), 3, "icarus", "WS-ICARUS", "10.1.1.20", 50710, nextLogon())
	share(file, at("09:22:31"), "icarus", "10.1.1.20", 50710, "Finance", `\??\D:\Shares\Finance`, "", 0)
	share(file, at("09:23:02"), "icarus", "10.1.1.20", 50710, "Finance", `\??\D:\Shares\Finance`, `Q4\budget.xlsx`, 0x120089)

	// 09:48 svc_hermes runs PsExec on the file server against the domain
	// controller: it copies its service to ADMIN$, installs and starts it,
	// and talks to it over named pipes.
	process(file, at("09:48:10"), "svc_hermes", `C:\Tools\PsExec64.exe`, `PsExec64.exe \\DC-OLYMPUS -accepteula -s cmd.exe`)
	logon(dc, at("09:48:11"), 3, "svc_hermes", "SRV-DELPHI", "10.1.1.50", 49801, nextLogon())
	share(dc, at("09:48:11"), "svc_hermes", "10.1.1.50", 49801, "ADMIN$", `\??\C:\Windows`, "", 0)
	share(dc, at("09:48:11"), "svc_hermes", "10.1.1.50", 49801, "ADMIN$", `\??\C:\Windows`, "PSEXESVC.exe", 0x120196)
	share(dc, at("09:48:12"), "svc_hermes", "10.1.1.50", 49801, "IPC$", "", "svcctl", 0x12019f)
	service(dc, at("09:48:12"), "PSEXESVC", `%SystemRoot%\PSEXESVC.exe`)
	share(dc, at("09:48:13"), "svc_hermes", "10.1.1.50", 49801, "IPC$", "", "PSEXESVC-SRV-DELPHI-4312-stdin", 0x12019f)
	share(dc, at("09:48:13"), "svc_hermes", "10.1.1.50", 49801, "IPC$", "", "PSEXESVC-SRV-DELPHI-4312-stdout", 0x12019f)
	share(dc, at("09:48:13"), "svc_hermes", "10.1.1.50", 49801, "IPC$", "", "srvsvc", 0x12019f) // ordinary: not read

	// 10:20 From icarus's address, a program is copied to the domain
	// controller's ADMIN$ and installed as a service. His workstation has no
	// record of it (no command was logged there).
	logon(dc, at("10:20:00"), 3, "icarus", "WS-ICARUS", "10.1.1.20", 50912, nextLogon())
	share(dc, at("10:20:01"), "icarus", "10.1.1.20", 50912, "ADMIN$", `\??\C:\Windows`, "updsvc.exe", 0x120196)
	share(dc, at("10:20:02"), "icarus", "10.1.1.20", 50912, "IPC$", "", "svcctl", 0x12019f)
	service(dc, at("10:20:03"), "UpdSvc", `%SystemRoot%\updsvc.exe`)

	// 11:05 An agent installed on the file server from its own console:
	// nothing from the network near it, so no connection.
	service(file, at("11:05:00"), "BackupAgent", `"C:\Program Files\BackupAgent\agent.exe"`)

	// 10:50 icarus runs a command on the file server over PowerShell
	// remoting (WinRM). The client logs the session it creates; the server
	// logs the shell and the remoting host starting as him.
	process(icarus, at("10:50:05"), "icarus", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		`powershell.exe -NoProfile -Command "Invoke-Command -ComputerName SRV-DELPHI -ScriptBlock { Get-ChildItem D:\Shares }"`)
	icarus.log(chWinRM, 6, at("10:50:06"), kv("connection", "SRV-DELPHI/wsman?PSVersion=5.1.19041.4648"), nil)
	logon(file, at("10:50:06"), 3, "icarus", "WS-ICARUS", "10.1.1.20", 51022, nextLogon())
	file.log(chWinRM, 91, at("10:50:07"), kv("resourceUri", "http://schemas.microsoft.com/powershell/Microsoft.PowerShell", "shellId", "{6A8F1C3B-2E4D-4F70-9B1A-5C3D2E1F0A9B}"), nil)
	processAs(file, at("10:50:07"), "SRV-DELPHI$", `C:\Windows\System32\wsmprovhost.exe`, `C:\Windows\system32\wsmprovhost.exe -Embedding`,
		`C:\Windows\System32\svchost.exe`, "icarus")

	// 11:20 svc_hermes, on the file server, makes a task on the domain
	// controller with schtasks /s.
	process(file, at("11:20:30"), "svc_hermes", `C:\Windows\System32\schtasks.exe`,
		`schtasks.exe /create /s DC-OLYMPUS /tn Cleanup /tr C:\Windows\Temp\cleanup.bat /sc once /st 23:00 /ru SYSTEM`)
	logon(dc, at("11:20:31"), 3, "svc_hermes", "SRV-DELPHI", "10.1.1.50", 49910, nextLogon())
	share(dc, at("11:20:31"), "svc_hermes", "10.1.1.50", 49910, "IPC$", "", "atsvc", 0x12019f)
	task(dc, at("11:20:32"), "svc_hermes", `\Cleanup`, `C:\Windows\Temp\cleanup.bat`)

	// 11:35 icarus starts a program on the domain controller through WMI.
	process(icarus, at("11:35:40"), "icarus", `C:\Windows\System32\wbem\WMIC.exe`,
		`wmic /node:DC-OLYMPUS process call create "cmd.exe /c whoami > C:\Windows\Temp\w.txt"`)
	logon(dc, at("11:35:41"), 3, "icarus", "WS-ICARUS", "10.1.1.20", 51130, nextLogon())
	processAs(dc, at("11:35:42"), "DC-OLYMPUS$", `C:\Windows\System32\cmd.exe`, `cmd.exe /c whoami > C:\Windows\Temp\w.txt`,
		`C:\Windows\System32\wbem\WmiPrvSE.exe`, "icarus")

	// 08:10 A task icarus makes on his own workstation: no network logon by
	// his near it, so it is taken as local and named in the notes.
	task(icarus, at("08:10:00"), "icarus", `\Backup reminder`, `C:\Users\icarus\remind.cmd`)

	// 11:50 icarus opens a spreadsheet on the file server's share in Excel:
	// his jump list has it, the file server its share access.
	logon(file, at("11:50:18"), 3, "icarus", "WS-ICARUS", "10.1.1.20", 51188, nextLogon())
	share(file, at("11:50:18"), "icarus", "10.1.1.20", 51188, "Finance", `\??\D:\Shares\Finance`, "", 0)
	share(file, at("11:50:19"), "icarus", "10.1.1.20", 51188, "Finance", `\??\D:\Shares\Finance`, `Q3 results.xlsx`, 0x120089)

	// 12:05 icarus makes MMC20.Application on the file server over DCOM and
	// runs a command through it: PowerShell on his side; a network logon,
	// mmc.exe started by the DCOM launcher as him, and its child there.
	process(icarus, at("12:05:10"), "icarus", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		`powershell -c "$m=[activator]::CreateInstance([type]::GetTypeFromProgID('MMC20.Application','SRV-DELPHI')); $m.Document.ActiveView.ExecuteShellCommand('cmd.exe',$null,'/c hostname','7')"`)
	logon(file, at("12:05:11"), 3, "icarus", "WS-ICARUS", "10.1.1.20", 51240, nextLogon())
	processAs(file, at("12:05:12"), "SRV-DELPHI$", `C:\Windows\System32\mmc.exe`, `C:\Windows\system32\mmc.exe -Embedding`, `C:\Windows\System32\svchost.exe`, "icarus")
	processAs(file, at("12:05:13"), "SRV-DELPHI$", `C:\Windows\System32\cmd.exe`, `"C:\Windows\System32\cmd.exe" /c hostname`, `C:\Windows\System32\mmc.exe`, "icarus")

	// Ordinary network logons with nothing else: not connections.
	logon(dc, at("08:40:00"), 3, "icarus", "WS-ICARUS", "10.1.1.20", 50001, nextLogon())
	logon(dc, at("08:40:00"), 3, "SRV-DELPHI$", "SRV-DELPHI", "10.1.1.50", 50002, nextLogon())

	names := map[string]string{
		chSecurity: "Security.evtx",
		chClient:   "Microsoft-Windows-TerminalServices-RDPClient%4Operational.evtx",
		chRCM:      "Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx",
		chLSM:      "Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx",
		chCore:     "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS%4Operational.evtx",
		chSystem:   "System.evtx",
		chWinRM:    "Microsoft-Windows-WinRM%4Operational.evtx",
	}
	for _, h := range []*host{icarus, file, dc} {
		dir := filepath.Join(dir0, h.name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		for ch, recs := range h.logs {
			sort.SliceStable(recs, func(i, j int) bool { return recs[i].Time.Before(recs[j].Time) })
			f, err := os.Create(filepath.Join(dir, names[ch]))
			if err != nil {
				return err
			}
			if err := evtxw.Write(f, recs); err != nil {
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
		}
	}
	if err := userFiles(icarus, filepath.Join(dir0, icarus.name)); err != nil {
		return err
	}
	// The same stick, later, on the file server.
	if err := systemHive(file, filepath.Join(dir0, file.name), "12:20:00", [4]string{"12:20:00", "12:20:00", "12:20:00", "12:24:10"}); err != nil {
		return err
	}
	// The same file in both Amcache hives, under another name on the server.
	if err := amcache(icarus, filepath.Join(dir0, icarus.name), `c:\users\icarus\downloads\procdump64.exe`, "08:45:30"); err != nil {
		return err
	}
	if err := amcache(file, filepath.Join(dir0, file.name), `c:\windows\temp\svcupd.exe`, "12:21:40"); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir0, "README.txt"), []byte(strings.TrimLeft(readme, "\n")), 0o644); err != nil {
		return err
	}
	return nil
}

// userFiles writes icarus's own records of where he connected: his
// NTUSER.DAT (the Remote Desktop server lists and MountPoints2, whose times
// are only the keys' last writes) and Excel's jump list. Times are as him
// clock had them.
func userFiles(h *host, dir string) error {
	local := func(t time.Time) time.Time { return t.Add(h.clock) }
	start := local(day.Add(-30 * 24 * time.Hour))
	root := &artw.Key{Name: "ROOT", Written: start}
	root.Path(`Environment`, start).Values = []artw.Value{artw.SZ("TEMP", `%USERPROFILE%\AppData\Local\Temp`)}
	root.Path(`Control Panel\Desktop`, start)
	tsc := `Software\Microsoft\Terminal Server Client`
	for _, s := range []struct {
		name string
		at   time.Time
	}{
		{"SRV-DELPHI", local(at("09:14:25"))},
		{"10.9.9.9", local(at("10:05:50"))},
		{"DC-OLYMPUS", local(at("10:30:20"))},
		// A server named nowhere else: an undated connection to a
		// computer outside the case.
		{"TROY", local(day.Add(-18*24*time.Hour + 14*time.Hour))},
	} {
		root.Path(tsc+`\Servers\`+s.name, s.at).Values = []artw.Value{artw.SZ("UsernameHint", domain+`\icarus`)}
	}
	root.Path(tsc+`\Default`, local(at("10:30:20"))).Values = []artw.Value{
		artw.SZ("MRU0", "DC-OLYMPUS"), artw.SZ("MRU1", "10.9.9.9"), artw.SZ("MRU2", "SRV-DELPHI"), artw.SZ("MRU3", "TROY")}
	mp := `Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\`
	root.Path(mp+`##SRV-DELPHI#Finance`, local(at("09:22:31"))).Values = []artw.Value{artw.DWORD("BaseClass", 0)}
	root.Path(mp+`##DC-OLYMPUS#C$`, local(at("10:20:01"))).Values = []artw.Value{artw.DWORD("BaseClass", 0)}
	if ExtraUserKeys != nil {
		ExtraUserKeys(root, local)
	}
	hive, err := artw.Hive(root, `\??\C:\Users\icarus\ntuser.dat`, local(at("12:00:00")))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "NTUSER.DAT"), hive, 0o644); err != nil {
		return err
	}
	if err := systemHive(h, dir, "11:52:04", [4]string{"08:40:11", "08:40:11", "11:52:04", "11:58:30"}); err != nil {
		return err
	}
	jl := artw.JumpList([]artw.JumpEntry{
		{Path: `C:\Users\icarus\Documents\expenses.xlsx`, LastUsed: local(at("08:31:12")), Count: 4, Machine: "WS-ICARUS"},
		{Path: `\\SRV-DELPHI\Finance\Q3 results.xlsx`, LastUsed: local(at("11:50:20")), Count: 1, Machine: "SRV-DELPHI"},
	})
	return os.WriteFile(filepath.Join(dir, "6e855c85de07bc6a.automaticDestinations-ms"), jl, 0o644)
}

// systemHive writes a host's SYSTEM hive: its name, and the USB stick
// (Enum\USBSTOR) with the times Windows keeps for it (first installed,
// first connected, last connected, last removed) and when its key was
// written. Its times are as the host's clock had them.
func systemHive(h *host, dir, written string, times [4]string) error {
	local := func(t time.Time) time.Time { return t.Add(h.clock) }
	start := local(day.Add(-30 * 24 * time.Hour))
	root := &artw.Key{Name: "ROOT", Written: start}
	root.Path(`Select`, start).Values = []artw.Value{artw.DWORD("Current", 1)}
	root.Path(`ControlSet001\Control\ComputerName\ComputerName`, start).Values = []artw.Value{artw.SZ("ComputerName", h.name)}
	stick := `ControlSet001\Enum\USBSTOR\Disk&Ven_Kingston&Prod_DataTraveler_3.0&Rev_PMAP\60A44C3FAE22EEA0797900F7&0`
	root.Path(stick, local(at(written))).Values = []artw.Value{artw.SZ("FriendlyName", "Kingston DataTraveler 3.0 USB Device")}
	for i, id := range []string{"0064", "0065", "0066", "0067"} {
		t := local(at(times[i]))
		ft := make([]byte, 8)
		binary.LittleEndian.PutUint64(ft, uint64(t.UnixNano()/100+116444736000000000))
		root.Path(stick+`\Properties\{83da6326-97a6-4088-9453-a1923f573b29}\`+id, t).Values = []artw.Value{{Name: "", Type: 0x10, Data: ft}}
	}
	if ExtraSystemKeys != nil {
		ExtraSystemKeys(h.name, root, local)
	}
	hive, err := artw.Hive(root, `\REGISTRY\MACHINE\SYSTEM`, local(at("12:00:00")))
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "SYSTEM"), hive, 0o644)
}

// Made-up SHA-1s: the tool's, and notepad.exe's.
const (
	toolSHA1    = "9d3c5a4f1b2e7a6c8d0f1e2a3b4c5d6e7f809a1b"
	notepadSHA1 = "c2a1e3f4d5b6a7980f1e2d3c4b5a69788796a5b4"
)

// amcache writes a host's Amcache.hve: the tool at path (its entry written
// at written by the host's clock) and notepad.exe a month before.
func amcache(h *host, dir, path, written string) error {
	local := func(t time.Time) time.Time { return t.Add(h.clock) }
	start := local(day.Add(-30 * 24 * time.Hour))
	root := &artw.Key{Name: "ROOT", Written: start}
	inv := `Root\InventoryApplicationFile\`
	for _, f := range []struct {
		path, sha1 string
		at         time.Time
	}{
		{`c:\windows\system32\notepad.exe`, notepadSHA1, start},
		{path, toolSHA1, local(at(written))},
	} {
		name := f.path[strings.LastIndex(f.path, `\`)+1:]
		root.Path(inv+name+"|"+f.sha1[:16], f.at).Values = []artw.Value{
			artw.SZ("LowerCaseLongPath", f.path), artw.SZ("FileId", "0000"+f.sha1), artw.SZ("Name", name)}
	}
	hive, err := artw.Hive(root, `\??\C:\Windows\AppCompat\Programs\Amcache.hve`, local(at("12:30:00")))
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "Amcache.hve"), hive, 0o644)
}

const readme = `
Made-up event logs from three hosts that connect to each other by Remote
Desktop, file shares, PsExec, PowerShell remoting, a scheduled task, WMI, DCOM,
with one user's NTUSER.DAT and Excel jump list
(scripts/mklateral). Nothing here
describes a real machine, person or network.

1. Make a new case, and on the Details tab add three hosts:

     Computer name   IP addresses   Other names              Clock difference
     WS-ICARUS        10.1.1.20      WS-ICARUS.olympus.example    3 minutes ahead
     SRV-DELPHI      10.1.1.50      SRV-DELPHI.olympus.example  (leave empty)
     DC-OLYMPUS            10.1.1.10      DC-OLYMPUS.olympus.example        (leave empty)

   Time zone: UTC for all three.

2. Add each folder's files, choosing its host in the add dialog. WS-ICARUS's
   folder also holds icarus's NTUSER.DAT and Excel's jump list, and the
   computer's SYSTEM hive (a USB stick) and Amcache.hve; SRV-DELPHI's holds
   its SYSTEM hive, with the same stick, and its Amcache.hve.

3. Open the Connections tab. It should show, on 20 November 2026 (UTC):

   no time WS-ICARUS -> TROY       Remote Desktop  icarus       source only
          (only icarus's registry names it; its key was written on 2 November)
   08:55  203.0.113.45 -> SRV-DELPHI  Remote Desktop  svc_hermes  target only
                                      (an address outside the case)
   09:14  WS-ICARUS -> SRV-DELPHI      Remote Desktop  icarus       both ends: strong
   09:22  WS-ICARUS -> SRV-DELPHI      File share      icarus       both ends: strong
   09:41  SRV-DELPHI -> DC-OLYMPUS          Remote Desktop  svc_hermes  both ends: strong
   09:48  SRV-DELPHI -> DC-OLYMPUS          PsExec          svc_hermes  both ends: strong
   10:05  WS-ICARUS -> 10.9.9.9        Remote Desktop  icarus       source only
   10:20  WS-ICARUS -> DC-OLYMPUS            Remote service  icarus       target only
   no time WS-ICARUS -> DC-OLYMPUS           File share      icarus       source only
          (\\DC-OLYMPUS\C$ in icarus's MountPoints2, its key written at 10:20)
   10:30  WS-ICARUS -> DC-OLYMPUS            Remote Desktop  icarus       target only
   10:50  WS-ICARUS -> SRV-DELPHI      WinRM           icarus       both ends: strong
   11:20  SRV-DELPHI -> DC-OLYMPUS          Scheduled task  svc_hermes  both ends: strong
   11:35  WS-ICARUS -> DC-OLYMPUS            WMI             icarus       both ends: strong
   11:50  WS-ICARUS -> SRV-DELPHI      File share      icarus       both ends: strong
          (Excel's jump list on one end, the share's access on the other)
   12:05  WS-ICARUS -> SRV-DELPHI      DCOM            icarus       both ends: strong
          (MMC20.Application made from PowerShell; mmc.exe and cmd.exe)

   icarus's registry also names SRV-DELPHI, 10.9.9.9 and DC-OLYMPUS as Remote
   Desktop servers, and \\SRV-DELPHI\Finance as a share: those are added to
   the reasons of the connections above, not shown again.

   Without WS-ICARUS's clock difference stated, its connections are three
   minutes apart and pair only as "possible"; with it, the times agree to
   within seconds. A service installed on SRV-DELPHI at 11:05 with nothing
   from the network near it is named in the notes, not shown as a
   connection, and so is a task icarus made on his own workstation at 08:10.
   The Connections tab's "Started remotely" filter shows PsExec, the
   service, PowerShell remoting, the task, WMI and DCOM together.
`
