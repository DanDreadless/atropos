package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Observables are who and what an event involves, taken out of its fields
// once so that links between hosts can be found without reading every event:
// the address a Remote Desktop session came from, the computer a client
// connected to, the account used. Like the run summaries they are derived
// from a sealed run, never change, and are rebuilt under a new version when
// how they are taken changes.
//
// An act names the kind of connection and which end recorded it: "rdp-out"
// on the computer connecting, "rdp-in" on the computer connected to; "smb-"
// for a file share, "exec-" for a program started remotely (PsExec, a
// service or task created over the network, WinRM, WMI); "logon-in" for a
// network logon, which only supports the others. "device" is a USB storage
// device in a computer's SYSTEM hive (its first install, first and last
// connection, removal, and its key's last write): never a connection, it
// is shown with the host it was plugged into, and links hosts that both
// had it. "file" is a file's hash where a record gives one: Sysmon (the
// Hashes of programs started, drivers loaded, files written, deleted or
// blocked), Amcache's SHA-1 of the first 31.4 MB, and a browser download's
// SHA-256; the same hash on two hosts links them. A record can be both a
// "file" and another act (Sysmon 1 naming a remote computer).
//
// "ssh-in" is a Linux logon from another computer in wtmp or wtmpdb (or a
// user's last logon in lastlog or lastlog2, or sshd's "Accepted" in the
// journal or an auth log): the remote host
// or address sshd (or telnet, rlogin) records on the terminal it opens. A
// failed attempt in btmp is not one: it is not a connection that was made.
//
// "rdp-named" and "smb-named" are the connecting computer's registry
// naming a computer it connected to (the Remote Desktop server lists,
// MountPoints2). Their time is the key's last write, not a connection's, so
// they support a connection and are never paired by time.
//
// A record of remote execution at the target that names no source (a
// service installed, a task created, a program WMI started) carries a "via"
// item saying how it was started: service, task, wmi or winrm. The analysis
// ties it to a network logon by time, and by account where it names one.

// "cloud-in" is a successful sign-in to a cloud service (Microsoft 365,
// Entra ID, AWS, Google Workspace or Google Cloud) from an address: the
// service is a "cloud" item (target), recorded by the service itself, so
// the analysis shows it as its own node whatever host its logs were added
// under. A failed sign-in is not one.
const observablesVersion = 21

const observablesSchema = `
CREATE TABLE IF NOT EXISTS observables (
  event_id    INTEGER NOT NULL,
  run_id      INTEGER NOT NULL REFERENCES runs(id),
  evidence_id INTEGER NOT NULL,
  ts_utc      INTEGER NOT NULL,
  host        TEXT NOT NULL,      -- the event's host
  act         TEXT NOT NULL,      -- what the event shows: rdp-out, rdp-in, smb-in, exec-out, logon-in...
  what        TEXT NOT NULL,      -- the event, briefly: "RDP client connecting (1024)"
  kind        TEXT NOT NULL,      -- ip, host, account, share, file, service, task, class, program, via, logon, session, end, device, serial, hash, cloud
  value       TEXT NOT NULL,
  role        TEXT NOT NULL,      -- source, target, subject, object
  version     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS observables_run ON observables(run_id, version);
CREATE INDEX IF NOT EXISTS observables_act ON observables(act, version);
CREATE INDEX IF NOT EXISTS observables_event ON observables(event_id);
CREATE TABLE IF NOT EXISTS observables_done (
  run_id  INTEGER NOT NULL REFERENCES runs(id),
  version INTEGER NOT NULL,
  PRIMARY KEY (run_id, version)
);
`

// Observable is one thing an event involves.
type Observable struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Role  string `json:"role"`
}

// ObservedEvent is an event with what it involves.
type ObservedEvent struct {
	EventID    int64        `json:"event_id"`
	EvidenceID int64        `json:"evidence_id"`
	TSUTC      int64        `json:"ts_utc,string"`
	Host       string       `json:"host"`
	Act        string       `json:"act"`
	What       string       `json:"what"`
	Items      []Observable `json:"items"`
}

// Channels read.
const (
	chSystem   = "System"
	chSysmon   = "Microsoft-Windows-Sysmon/Operational"
	chSecurity = "Security"
	chRDPCli   = "Microsoft-Windows-TerminalServices-RDPClient/Operational"
	chRCM      = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"
	chLSM      = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
	chCoreTS   = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational"
	chWinRM    = "Microsoft-Windows-WinRM/Operational"
	chWMI      = "Microsoft-Windows-WMI-Activity/Operational"
	chPart     = "Microsoft-Windows-Partition/Diagnostic"
)

// computeObservables takes the observables out of one sealed run.
func (s *Store) computeObservables(runID int64) error {
	var done int
	if err := s.w.QueryRow(`SELECT count(*) FROM observables_done WHERE run_id = ? AND version = ?`, runID, observablesVersion).Scan(&done); err != nil || done > 0 {
		return err
	}
	// Only event-log records of the channels read; the category narrows
	// them before any JSON is looked at. DCOM's refusals (System 10016)
	// are filed as general log records.
	rows, err := s.r.Query(`SELECT id, evidence_id, ts_utc, host, fields FROM events
		WHERE run_id = ? AND source = 'evtx' AND (category IN ('account', 'network', 'execution', 'persistence')
			OR (category = 'log' AND json_extract(fields, '$.event_id') = '10016')
			OR json_extract(fields, '$.channel') IN (?, ?))
		AND json_extract(fields, '$.channel') IN (?,?,?,?,?,?,?,?,?,?)`, runID, chSysmon, chPart, chSecurity, chRDPCli, chRCM, chLSM, chCoreTS, chSystem, chSysmon, chWinRM, chPart, chWMI)
	if err != nil {
		return err
	}
	var found []ObservedEvent
	for rows.Next() {
		var oe ObservedEvent
		var fields string
		if err := rows.Scan(&oe.EventID, &oe.EvidenceID, &oe.TSUTC, &oe.Host, &fields); err != nil {
			rows.Close()
			return err
		}
		hashed := oe
		if observeEvent(&oe, fields) {
			found = append(found, oe)
		}
		if strings.Contains(fields, `"Hash`) && observeSysmonHash(&hashed, fields) {
			found = append(found, hashed)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	// Phones and cameras among the USB devices, by their keys' values.
	phones, err := s.portableDevices(runID)
	if err != nil {
		return err
	}
	// The connecting computer's own records outside its logs: the
	// registry's Remote Desktop server lists and MountPoints2, and jump
	// list entries on a share; and USB storage devices.
	rows, err = s.r.Query(`SELECT id, evidence_id, ts_utc, host, ts_type, path, fields FROM events
		WHERE run_id = ? AND source IN ('registry', 'jumplist', 'browser', 'defender') AND ts_type IN (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		runID, "rdp-client-server-key-last-write", "rdp-client-recent-key-last-write", "network-share-key-last-write", "jumplist-entry-last-used",
		"usb-device-key-last-write", "device-first-installed", "device-first-arrival", "device-last-connected", "device-last-removed",
		"amcache-file-recorded", "amcache-file-hash-recorded", "amcache-driver-recorded", "download-started", "download-finished", "defender-detection")
	if err != nil {
		return err
	}
	for rows.Next() {
		var oe ObservedEvent
		var typ, path, fields string
		if err := rows.Scan(&oe.EventID, &oe.EvidenceID, &oe.TSUTC, &oe.Host, &typ, &path, &fields); err != nil {
			rows.Close()
			return err
		}
		if observeArtefact(&oe, typ, path, fields) || observePhone(&oe, typ, fields, phones) {
			found = append(found, oe)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	// Linux logons from another computer (wtmp, wtmpdb; a user's last logon
	// in lastlog and lastlog2).
	rows, err = s.r.Query(`SELECT id, evidence_id, ts_utc, host, source, fields FROM events
		WHERE run_id = ? AND ((source IN ('wtmp', 'wtmpdb') AND ts_type = 'logon') OR (source IN ('lastlog', 'lastlog2') AND ts_type = 'last-logon')
			OR (source IN ('journal', 'log', 'audit', 'unified-log') AND ts_type = 'ssh-logon'))`, runID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var oe ObservedEvent
		var source, fields string
		if err := rows.Scan(&oe.EventID, &oe.EvidenceID, &oe.TSUTC, &oe.Host, &source, &fields); err != nil {
			rows.Close()
			return err
		}
		if observeLinuxLogon(&oe, source, fields) {
			found = append(found, oe)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	// Sign-ins to cloud services, from their audit trails.
	rows, err = s.r.Query(`SELECT id, evidence_id, ts_utc, host, source, fields FROM events
		WHERE run_id = ? AND source IN ('m365', 'entra', 'cloudtrail', 'workspace', 'google-audit', 'okta') AND ts_type = 'sign-in'`, runID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var oe ObservedEvent
		var source, fields string
		if err := rows.Scan(&oe.EventID, &oe.EvidenceID, &oe.TSUTC, &oe.Host, &source, &fields); err != nil {
			rows.Close()
			return err
		}
		if observeCloudSignIn(&oe, source, fields) {
			found = append(found, oe)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	// The SOFTWARE hive's list of portable devices: a USB disk's volume
	// name, by its device and serial.
	rows, err = s.r.Query(`SELECT id, evidence_id, ts_utc, host, path, fields FROM events
		WHERE run_id = ? AND source = 'registry' AND ts_type = 'registry-key-last-write' AND path LIKE '%\Windows Portable Devices\Devices\%'`, runID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var oe ObservedEvent
		var path, fields string
		if err := rows.Scan(&oe.EventID, &oe.EvidenceID, &oe.TSUTC, &oe.Host, &path, &fields); err != nil {
			rows.Close()
			return err
		}
		if observePortableName(&oe, path, fields) {
			found = append(found, oe)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	tx, err := s.w.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ins, err := tx.Prepare(`INSERT INTO observables(event_id,run_id,evidence_id,ts_utc,host,act,what,kind,value,role,version) VALUES (?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer ins.Close()
	for _, oe := range found {
		for _, it := range oe.Items {
			if _, err := ins.Exec(oe.EventID, runID, oe.EvidenceID, oe.TSUTC, oe.Host, oe.Act, oe.What, it.Kind, it.Value, it.Role, observablesVersion); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec(`INSERT INTO observables_done(run_id, version) VALUES (?, ?)`, runID, observablesVersion); err != nil {
		return err
	}
	return tx.Commit()
}

// observeEvent reads what one event-log record involves. It reports false
// for a record that shows nothing read here.
func observeEvent(oe *ObservedEvent, fieldsJSON string) bool {
	var f struct {
		Channel string `json:"channel"`
		EventID string `json:"event_id"`
		Event   struct {
			EventData map[string]any `json:"EventData"`
			UserData  map[string]any `json:"UserData"`
			System    struct {
				Computer string `json:"Computer"`
			} `json:"System"`
		} `json:"event"`
	}
	if json.Unmarshal([]byte(fieldsJSON), &f) != nil {
		return false
	}
	d := f.Event.EventData
	if d == nil {
		// Terminal Services events keep their values one level down, in
		// UserData/EventXML.
		for _, v := range f.Event.UserData {
			if m, ok := v.(map[string]any); ok {
				d = m
				break
			}
		}
	}
	get := func(k string) string { return clean(fieldString(d[k])) }
	add := func(kind, value, role string) {
		if value != "" {
			oe.Items = append(oe.Items, Observable{kind, value, role})
		}
	}
	// target: a computer named as typed, which may be an address.
	target := func(v string) {
		if ip, ok := normIP(v); ok {
			add("ip", ip, "target")
		} else if h := normHostName(v); h != "" {
			add("host", h, "target")
		}
	}
	source := func(v string) {
		if ip, ok := normIP(v); ok {
			add("ip", ip, "source")
		}
	}
	// The logon id and session number tie a session's end to its start.
	logonID := func(v string) {
		if v = strings.ToLower(v); v != "" && v != "0x0" && v != "0x3e7" && v != "0x3e4" && v != "0x3e5" {
			add("logon", v, "subject")
		}
	}
	session := func(v string) {
		if v != "" {
			add("session", v, "subject")
		}
	}
	account := func(domain, user, role string) {
		if user == "" {
			return
		}
		if domain != "" && !strings.Contains(user, `\`) {
			user = domain + `\` + user
		}
		add("account", user, role)
	}
	switch f.Channel + "/" + f.EventID {
	case chSecurity + "/4624":
		switch get("LogonType") {
		case "10", "12": // remote interactive; cached remote interactive
		case "3":
			// A network logon: by itself it says only that something
			// authenticated from there, so it supports the other acts.
			// Computer accounts, anonymous logons and the host itself are
			// left out: they are constant and say nothing of a person.
			ip, ok := normIP(get("IpAddress"))
			user := get("TargetUserName")
			if !ok || isLoopbackIP(ip) || user == "" || strings.HasSuffix(user, "$") || strings.EqualFold(user, "ANONYMOUS LOGON") {
				return false
			}
			oe.Act, oe.What = "logon-in", "Network logon (Security 4624, type 3)"
			add("ip", ip, "source")
			if h := normHostName(get("WorkstationName")); h != "" {
				add("host", h, "source")
			}
			account(get("TargetDomainName"), user, "target")
			return true
		default:
			return false
		}
		oe.Act, oe.What = "rdp-in", "Remote Desktop logon (Security 4624, type "+get("LogonType")+")"
		source(get("IpAddress"))
		if h := normHostName(get("WorkstationName")); h != "" {
			add("host", h, "source")
		}
		account(get("TargetDomainName"), get("TargetUserName"), "target")
		logonID(get("TargetLogonId"))
	case chSecurity + "/4778":
		oe.Act, oe.What = "rdp-in", "Session reconnected (Security 4778)"
		source(get("ClientAddress"))
		if h := normHostName(get("ClientName")); h != "" {
			add("host", h, "source")
		}
		account(get("AccountDomain"), get("AccountName"), "target")
		logonID(get("LogonID"))
	case chSecurity + "/4779":
		// The end of a session (rdp-end): tied to its start by the logon id.
		oe.Act, oe.What = "rdp-end", "Session disconnected (Security 4779)"
		add("end", "disconnect", "object")
		source(get("ClientAddress"))
		account(get("AccountDomain"), get("AccountName"), "target")
		logonID(get("LogonID"))
	case chSecurity + "/4634", chSecurity + "/4647":
		if f.EventID == "4634" {
			if lt := get("LogonType"); lt != "10" && lt != "12" {
				return false // network and console logoffs: constant, and no session
			}
			oe.Act, oe.What = "rdp-end", "Logoff (Security 4634)"
		} else {
			oe.Act, oe.What = "rdp-end", "User-initiated logoff (Security 4647)"
		}
		add("end", "logoff", "object")
		account(get("TargetDomainName"), get("TargetUserName"), "target")
		logonID(get("TargetLogonId"))
		tied := false
		for _, it := range oe.Items {
			tied = tied || it.Kind == "logon"
		}
		if !tied {
			return false // no logon id: nothing to tie it to
		}
	case chLSM + "/23", chLSM + "/24":
		names := map[string]string{"23": "Remote Desktop session logoff (23)", "24": "Remote Desktop session disconnected (24)"}
		how := map[string]string{"23": "logoff", "24": "disconnect"}
		oe.Act, oe.What = "rdp-end", names[f.EventID]
		add("end", how[f.EventID], "object")
		if ip, ok := normIP(get("Address")); ok {
			add("ip", ip, "source")
		}
		account("", get("User"), "target")
		session(get("SessionID"))
	case chSecurity + "/4648":
		svc, rest, _ := strings.Cut(get("TargetInfo"), "/")
		switch strings.ToUpper(svc) {
		case "TERMSRV":
			oe.Act, oe.What = "rdp-out", "Explicit credentials for Remote Desktop (Security 4648)"
		case "CIFS":
			oe.Act, oe.What = "smb-out", "Explicit credentials for a file share (Security 4648)"
		case "WSMAN":
			oe.Act, oe.What = "exec-out", "Explicit credentials for remote management (WinRM, Security 4648)"
		case "HTTP":
			// HTTP is any web server; only the remote management clients
			// make it remote management.
			switch baseName(get("ProcessName")) {
			case "powershell.exe", "pwsh.exe", "powershell_ise.exe", "winrs.exe", "wsmprovhost.exe":
				oe.Act, oe.What = "exec-out", "Explicit credentials for remote management (WinRM, Security 4648)"
			default:
				return false
			}
		case "RPCSS":
			// The remote activation of WMI and DCOM: wmic /node: and
			// Invoke-WmiMethod -ComputerName with a user named.
			oe.Act, oe.What = "exec-out", "Explicit credentials for remote WMI or DCOM (RPCSS, Security 4648)"
		default:
			return false
		}
		t := get("TargetServerName")
		if t == "" || strings.EqualFold(t, "localhost") {
			t = rest
		}
		target(t)
		account(get("TargetDomainName"), get("TargetUserName"), "target")
		account(get("SubjectDomainName"), get("SubjectUserName"), "subject")
	case chRCM + "/1149":
		oe.Act, oe.What = "rdp-in", "Remote Desktop authentication succeeded (1149)"
		source(get("Param3"))
		account(get("Param2"), get("Param1"), "target")
	case chLSM + "/21", chLSM + "/22", chLSM + "/25":
		ip, ok := normIP(get("Address"))
		if !ok {
			return false // "LOCAL": a session at the console
		}
		names := map[string]string{"21": "Remote Desktop session logon (21)", "22": "Remote Desktop shell started (22)", "25": "Remote Desktop session reconnected (25)"}
		oe.Act, oe.What = "rdp-in", names[f.EventID]
		add("ip", ip, "source")
		account("", get("User"), "target")
		session(get("SessionID"))
	case chCoreTS + "/131":
		oe.Act, oe.What = "rdp-in", "Remote Desktop connection accepted (RdpCoreTS 131)"
		v := get("ClientIP")
		if ap, err := netip.ParseAddrPort(v); err == nil {
			v = ap.Addr().String()
		} else if i := strings.LastIndex(v, ":"); i > 0 && strings.Count(v, ":") == 1 {
			v = v[:i]
		}
		source(v)
	case chRDPCli + "/1024":
		oe.Act, oe.What = "rdp-out", "Remote Desktop client connecting (1024)"
		target(get("Value"))
	case chRDPCli + "/1102":
		oe.Act, oe.What = "rdp-out", "Remote Desktop client connected (1102)"
		target(get("Value"))
	case chSecurity + "/5140", chSecurity + "/5145":
		if !observeShare(oe, f.EventID, get, add, account) {
			return false
		}
	case chSystem + "/7045", chSecurity + "/4697":
		// A service installed. The record has no source: the analysis
		// ties it to a network logon or share access near it in time.
		name := get("ServiceName")
		if name == "" {
			return false
		}
		oe.Act = "exec-in"
		if f.EventID == "7045" {
			oe.What = "Service installed: " + name + " (System 7045)"
			add("program", get("ImagePath"), "object")
		} else {
			oe.What = "Service installed: " + name + " (Security 4697)"
			add("program", get("ServiceFileName"), "object")
			account(get("SubjectDomainName"), get("SubjectUserName"), "target")
		}
		add("service", name, "object")
		add("via", "service", "object")
	case chSecurity + "/4698", chSecurity + "/4702":
		// A scheduled task created or changed. Like a service it records
		// no source, and tasks are made locally all the time, so only those
		// by a person's account are read; the analysis ties them to a
		// network logon by the same account.
		name, user := get("TaskName"), get("SubjectUserName")
		if name == "" || !personAccount(user) {
			return false
		}
		content := get("TaskContent")
		oe.Act, oe.What = "exec-in", "Scheduled task created: "+name+" (Security 4698)"
		if f.EventID == "4702" {
			content = get("TaskContentNew")
			oe.What = "Scheduled task changed: " + name + " (Security 4702)"
		}
		add("task", name, "object")
		add("program", taskCommand(content), "object")
		account(get("SubjectDomainName"), user, "target")
		add("via", "task", "object")
	case chWinRM + "/6":
		// The client: "Creating WSMan Session. The connection string is:
		// dc01/wsman?PSVersion=5.1".
		conn := get("connection")
		if conn == "" {
			for _, v := range d {
				if s := fieldString(v); strings.Contains(strings.ToLower(s), "wsman") {
					conn = s
					break
				}
			}
		}
		t := wsmanHost(conn)
		if t == "" {
			return false
		}
		oe.Act, oe.What = "exec-out", "Remote management session to "+t+" (WinRM 6)"
		target(t)
	case chWMI + "/5858":
		// A WMI operation that failed, with the computer that asked for it
		// (Operation_ClientFailure: ClientMachine, User, Operation). The
		// channel records no successful operation, so only a remote one
		// that failed is seen here. Read from the documented field names:
		// no public sample holds one of these records.
		client := get("ClientMachine")
		short := func(n string) string {
			n = strings.ToUpper(strings.TrimSpace(n))
			if i := strings.IndexByte(n, '.'); i > 0 && !isIPText(n) {
				n = n[:i]
			}
			return n
		}
		c := short(client)
		if c == "" || c == "LOCALHOST" || c == "." || c == short(f.Event.System.Computer) || c == short(oe.Host) {
			return false
		}
		if ip, ok := normIP(client); ok {
			if isLoopbackIP(ip) {
				return false
			}
			add("ip", ip, "source")
		} else if h := normHostName(client); h != "" {
			add("host", h, "source")
		} else {
			return false
		}
		oe.Act, oe.What = "exec-in", "WMI operation from another computer, which failed (WMI-Activity 5858)"
		if u := get("User"); u != "" && personAccount(u) {
			account("", u, "target")
		}
		add("via", "wmi", "object")
	case chWinRM + "/91":
		// The server: a shell created. The record often carries nothing
		// readable (its shell id fails to decode), so it is tied by time.
		oe.Act, oe.What = "exec-in", "Remote management shell created (WinRM 91)"
		add("via", "winrm", "object")
	case chSecurity + "/4688", chSysmon + "/1":
		image, parent, parentCmd, user := get("NewProcessName"), get("ParentProcessName"), "", ""
		if f.EventID == "1" {
			image, parent, parentCmd, user = get("Image"), get("ParentImage"), get("ParentCommandLine"), get("User")
		} else {
			// The new process's own account (Windows 10 on) before the
			// creator's, which for a program WMI starts is the computer.
			for _, p := range [][2]string{{"TargetDomainName", "TargetUserName"}, {"SubjectDomainName", "SubjectUserName"}} {
				if u := get(p[1]); u != "" && !strings.HasSuffix(u, "$") {
					user = u
					if d := get(p[0]); d != "" {
						user = d + `\` + u
					}
					break
				}
			}
		}
		if !observeCommand(oe, image, parent, get("CommandLine"), parentCmd, user, add) {
			return false
		}
	case chSysmon + "/3":
		if !observeNetConn(oe, get, add) {
			return false
		}
	case chPart + "/1006":
		// A disk arriving or leaving. Only USB (bus type 7): its parent is
		// the USB device, USB\VID_xxxx&PID_xxxx\<serial>, the serial
		// USBSTOR's key carries too. A capacity of 0 is the record of its
		// removal.
		parts := strings.Split(get("ParentId"), `\`)
		if get("BusType") != "7" || len(parts) != 3 || !strings.EqualFold(parts[0], "USB") || parts[2] == "" {
			return false
		}
		name := strings.Join(strings.Fields(get("Manufacturer")+" "+get("Model")), " ")
		if name == "" {
			name = parts[1]
		}
		add("device", name, "object")
		add("serial", parts[2], "object")
		oe.Act = "device"
		if c := get("Capacity"); c == "0" {
			oe.What = "USB storage removed: " + name + " (Partition/Diagnostic 1006, capacity 0)"
		} else {
			oe.What = "USB storage connected: " + name + " (Partition/Diagnostic 1006, " + c + " bytes)"
		}
	case chSystem + "/10016":
		// DCOM refusing a caller permission to start or use an object. One
		// from another computer names its address and account.
		if !strings.EqualFold(get("param2"), "Remote") {
			return false
		}
		from := get("param9")
		if ip, ok := normIP(from); ok {
			if isLoopbackIP(ip) {
				return false
			}
			add("ip", ip, "source")
		} else if h := normHostName(from); h != "" && !strings.ContainsAny(h, "()") {
			add("host", h, "source")
		} else {
			return false
		}
		account(get("param6"), get("param7"), "target")
		class := strings.ToUpper(strings.Trim(get("param4"), "{}"))
		name := dcomClasses[class]
		if name == "" {
			name = "{" + class + "}"
		}
		oe.Act, oe.What = "exec-in", "Remote DCOM "+strings.ToLower(get("param3"))+" refused: "+name+" (System 10016)"
		add("class", name, "object")
		add("via", "dcom-refused", "object")
	default:
		return false
	}
	return len(oe.Items) > 0
}

// observeNetConn reads a Sysmon network connection (event 3). Which end is
// this computer is not always the same field: older Sysmon put this
// computer in Source for a connection it accepted, newer puts the other
// computer there. It is decided by the host names Sysmon gives, then by
// who initiated it, then by which end has the server's port.
func observeNetConn(oe *ObservedEvent, get func(string) string, add func(string, string, string)) bool {
	sIP, sok := normIP(get("SourceIp"))
	dIP, dok := normIP(get("DestinationIp"))
	if !sok || !dok {
		return false
	}
	sPort, _ := strconv.Atoi(get("SourcePort"))
	dPort, _ := strconv.Atoi(get("DestinationPort"))
	initiated := strings.EqualFold(get("Initiated"), "true")
	short := func(h string) string { return shortName(strings.ToUpper(strings.TrimSpace(h))) }
	me, sh, dh := short(oe.Host), short(get("SourceHostname")), short(get("DestinationHostname"))
	server := func(p int) bool { return p > 0 && (p < 1024 || p == 3389 || p == 5985 || p == 5986) }
	var localIsSource bool
	switch {
	case me != "" && sh == me && dh != me:
		localIsSource = true
	case me != "" && dh == me && sh != me:
		localIsSource = false
	case initiated:
		localIsSource = true
	default:
		localIsSource = server(sPort) && !server(dPort)
	}
	remote, rName, lPort, rPort := dIP, get("DestinationHostname"), sPort, dPort
	if !localIsSource {
		remote, rName, lPort, rPort = sIP, get("SourceHostname"), dPort, sPort
	}
	if isLoopbackIP(remote) || remote == sIP && remote == dIP {
		return false
	}
	role, port := "target", rPort
	if !initiated {
		role, port = "source", lPort
	}
	add("ip", remote, role)
	if n := normHostName(rName); n != "" && short(rName) != me && !strings.ContainsAny(n, "()") {
		add("host", n, role)
	}
	base := baseName(get("Image"))
	dir := "out"
	if !initiated {
		dir = "in"
	}
	switch {
	case !initiated && (dcomServers[base] || base == "explorer.exe"):
		oe.Act, oe.What = "exec-in", "Network connection accepted by "+base+", as a DCOM object does (Sysmon 3)"
		add("via", "dcom", "object")
		add("program", get("Image"), "object")
	case port == 3389:
		oe.Act, oe.What = "rdp-"+dir, "Network connection to Remote Desktop, port 3389 (Sysmon 3)"
	case port == 5985 || port == 5986:
		oe.Act, oe.What = "exec-"+dir, fmt.Sprintf("Network connection to remote management (WinRM), port %d (Sysmon 3)", port)
		if !initiated {
			add("via", "winrm", "object")
		}
	case port == 445 || port == 139:
		oe.Act, oe.What = "net-"+dir, fmt.Sprintf("Network connection to file sharing, port %d (Sysmon 3)", port)
	case port == 135:
		oe.Act, oe.What = "net-"+dir, "Network connection to the RPC endpoint mapper, port 135 (Sysmon 3)"
	default:
		return false
	}
	if u := get("User"); personAccount(u) {
		add("account", u, map[bool]string{true: "subject", false: "target"}[initiated])
	}
	return true
}

func shortName(n string) string {
	if i := strings.IndexByte(n, '.'); i > 0 {
		return n[:i]
	}
	return n
}

// observeShare reads Security 5140 (a share connected to) and 5145 (an
// object on it checked). Shares every domain member reads (SYSVOL, NETLOGON,
// print$), computer accounts and the host itself are left out. On IPC$ only
// the named pipes of remote execution count: the service and task managers,
// and pipes named as PsExec and its imitators name them.
func observeShare(oe *ObservedEvent, eid string, get func(string) string, add func(string, string, string), account func(string, string, string)) bool {
	ip, ok := normIP(get("IpAddress"))
	user := get("SubjectUserName")
	if !ok || isLoopbackIP(ip) || strings.HasSuffix(user, "$") {
		return false
	}
	share := get("ShareName")
	if i := strings.LastIndexByte(share, '\\'); i >= 0 {
		share = share[i+1:]
	}
	shareU := strings.ToUpper(share)
	rel := get("RelativeTargetName")
	relL := strings.ToLower(rel)
	switch {
	case shareU == "" || shareU == "SYSVOL" || shareU == "NETLOGON" || shareU == "PRINT$":
		return false
	case shareU == "IPC$":
		if eid != "5145" {
			return false
		}
		switch {
		case relL == "svcctl":
			oe.Act, oe.What = "exec-in", "Service manager reached over the network (svcctl, Security 5145)"
		case relL == "atsvc":
			oe.Act, oe.What = "exec-in", "Task Scheduler reached over the network (atsvc, Security 5145)"
		case strings.HasSuffix(relL, "-stdin") || strings.HasSuffix(relL, "-stdout") || strings.HasSuffix(relL, "-stderr") ||
			strings.HasPrefix(relL, "psexesvc") || strings.HasPrefix(relL, "remcom") || strings.HasPrefix(relL, "paexec"):
			oe.Act, oe.What = "exec-in", "Pipe named as PsExec names them: "+rel+" (Security 5145)"
		default:
			return false
		}
	case eid == "5145" && isProgram(relL) && writes(get("AccessMask")):
		// A program written to ADMIN$ (the Windows folder) is how PsExec
		// and its kind deliver their service; elsewhere it is a file copy,
		// named so it stands out.
		oe.Act, oe.What = "smb-in", "Program written to "+share+": "+rel+" (Security 5145)"
		if shareU == "ADMIN$" {
			oe.Act = "exec-in"
		}
		add("program", rel, "object")
	case eid == "5140":
		oe.Act, oe.What = "smb-in", "Share connected: "+share+" (Security 5140)"
	default:
		oe.Act, oe.What = "smb-in", "Share object checked: "+share+`\`+rel+" (Security 5145)"
	}
	add("ip", ip, "source")
	account(get("SubjectDomainName"), user, "target")
	add("share", share, "object")
	return true
}

func isProgram(name string) bool {
	for _, ext := range []string{".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".sys"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

// writes reports whether an access mask asks to write data or append to a
// file (WriteData 0x2, AppendData 0x4).
func writes(mask string) bool {
	m, err := strconv.ParseUint(strings.TrimSpace(mask), 0, 64)
	return err == nil && m&0x6 != 0
}

// observeCommand reads a process created (Security 4688 with its command
// line, Sysmon 1). At the computer connecting: a command that names another
// computer, as PsExec and its kind, sc, at and schtasks do with \\name,
// wmic with /node:, winrs with -r:, schtasks with /s and PowerShell's
// remoting commands with -ComputerName, is remote execution; any other
// command naming \\name or \\name\share (net use, copy, a program run from a
// share) is the share. At the computer connected to: the PsExec service, the
// PowerShell remoting and winrs hosts starting, and programs that WMI or
// those hosts start, are remote execution with no source.
func observeCommand(oe *ObservedEvent, image, parent, cmd, parentCmd, user string, add func(string, string, string)) bool {
	base, pbase := baseName(image), baseName(parent)
	switch {
	case dcomServers[base] && embedding(cmd):
		// Started by the DCOM launcher for a caller: from another computer
		// or this one, so only a person's, and the analysis wants a
		// network logon by that account.
		if !personAccount(user) {
			return false
		}
		oe.Act, oe.What = "exec-in", "Started as a DCOM object: "+base
		add("via", "dcom", "object")
	case dcomServers[pbase] && (embedding(parentCmd) || (parentCmd == "" && pbase == "mmc.exe")):
		// A program a DCOM object started. Security 4688 gives no parent
		// command line, so there only MMC's children are read: MMC starts
		// nothing of its own accord.
		if !personAccount(user) {
			return false
		}
		oe.Act, oe.What = "exec-in", "Program started by a DCOM object: "+base+" (by "+pbase+")"
		add("via", "dcom", "object")
	case base == "psexesvc.exe":
		oe.Act, oe.What = "exec-in", "PsExec service started (PSEXESVC.exe)"
		add("via", "service", "object")
	case base == "wsmprovhost.exe":
		oe.Act, oe.What = "exec-in", "PowerShell remoting session started (wsmprovhost.exe)"
		add("via", "winrm", "object")
	case base == "winrshost.exe":
		oe.Act, oe.What = "exec-in", "Remote shell host started (winrshost.exe)"
		add("via", "winrm", "object")
	case pbase == "wsmprovhost.exe" || pbase == "winrshost.exe":
		oe.Act, oe.What = "exec-in", "Program started over remote management: "+base+" (by "+pbase+")"
		add("via", "winrm", "object")
	case pbase == "wmiprvse.exe":
		// WMI starts programs for local software all the time; only those
		// run as a person's account are read, and the analysis wants a
		// network logon by that account.
		if !personAccount(user) {
			return false
		}
		oe.Act, oe.What = "exec-in", "Program started by WMI: "+base+" (by WmiPrvSE.exe)"
		add("via", "wmi", "object")
	default:
		return observeCommandOut(oe, image, base, cmd, user, add)
	}
	if personAccount(user) {
		add("account", user, "target")
	}
	add("program", image, "object")
	return true
}

func observeCommandOut(oe *ObservedEvent, image, base, cmd, user string, add func(string, string, string)) bool {
	prog := base
	if prog == "" {
		prog = "a program"
	}
	target, how := remoteArg(base, cmd)
	if target != "" {
		oe.Act, oe.What = "exec-out", how+" "+target+": "+prog
	} else {
		for _, s := range []string{image, cmd} {
			if t := uncHosts(s); len(t) > 0 {
				target = t[0]
				break
			}
		}
		if target == "" {
			return false
		}
		switch base {
		case "psexec.exe", "psexec64.exe", "paexec.exe", "paexec64.exe", "remcom.exe", "sc.exe", "at.exe", "schtasks.exe", "wmic.exe", "winrs.exe":
			oe.Act, oe.What = "exec-out", `Program run against \\`+target+": "+prog
		default:
			oe.Act, oe.What = "smb-out", `Command naming \\`+target+": "+prog
		}
	}
	if ip, ok := normIP(target); ok {
		add("ip", ip, "target")
	} else {
		add("host", target, "target")
	}
	if u := credentialArg(cmd); u != "" {
		add("account", u, "target")
	}
	add("account", user, "subject")
	add("program", image, "object")
	return true
}

var reDCOMType = regexp.MustCompile(`(?i)GetTypeFrom(?:ProgID|CLSID)\s*\(\s*["']?[^,"')]*["']?\s*,\s*["']([^"')]+)["']`)

// dcomServers are programs other computers start as DCOM objects to run
// commands: MMC20.Application, HTML applications (LethalHTA) and Office's
// automation objects. ShellWindows and ShellBrowserWindow run inside
// explorer.exe, which is told apart only by its network connections.
var dcomServers = map[string]bool{"mmc.exe": true, "mshta.exe": true, "excel.exe": true, "winword.exe": true,
	"powerpnt.exe": true, "outlook.exe": true, "visio.exe": true}

// embedding: a command line of a program started as a COM server.
func embedding(cmd string) bool {
	lc := strings.ToLower(cmd)
	return strings.Contains(lc, "-embedding") || strings.Contains(lc, "/embedding") || strings.Contains(lc, "/automation")
}

// dcomClasses names the classes used to run commands over DCOM, by CLSID.
var dcomClasses = map[string]string{
	"49B2791A-B1AE-4C90-9B8E-E860BA07F889": "MMC20.Application",
	"9BA05972-F6A8-11CF-A442-00A0C90A8F39": "ShellWindows",
	"C08AFD90-F2A1-11D1-8455-00A0C91F3880": "ShellBrowserWindow",
	"00024500-0000-0000-C000-000000000046": "Excel.Application",
	"0006F03A-0000-0000-C000-000000000046": "Outlook.Application",
	"3050F4D8-98B5-11CF-BB82-00AA00BDCE0B": "an HTML application (mshta)",
}

// remoteArg is the computer a remote management command names other than as
// \\name, and how it is named: wmic /node:name, winrs -r:name, schtasks
// /s name, and PowerShell's remoting and WMI commands with -ComputerName
// name (or Enter-PSSession name).
func remoteArg(base, cmd string) (target, how string) {
	f := strings.Fields(cmd)
	tok := func(i int) string { return strings.Trim(f[i], `"'`) }
	pick := func(v string) string {
		v = strings.Trim(v, `"'`)
		if i := strings.IndexByte(v, ','); i >= 0 {
			v = v[:i] // the first of several
		}
		v = strings.Trim(v, `"'`)
		if v == "" || v == "." || strings.ContainsAny(v, "$@({*%") {
			return "" // a variable, a list in a file, the local computer
		}
		if ip, ok := normIP(v); ok {
			if isLoopbackIP(ip) {
				return ""
			}
			return ip
		}
		return normHostName(v)
	}
	switch base {
	case "wmic.exe":
		for i := range f {
			if t := tok(i); len(t) > 6 && strings.EqualFold(t[:6], "/node:") {
				return pick(t[6:]), "WMI command against"
			}
		}
	case "winrs.exe":
		for i := range f {
			t := tok(i)
			lt := strings.ToLower(t)
			for _, p := range []string{"-r:", "/r:", "-remote:", "/remote:"} {
				if strings.HasPrefix(lt, p) {
					return pick(wsmanHost(t[len(p):])), "Remote shell against"
				}
			}
		}
	case "schtasks.exe":
		for i := 0; i+1 < len(f); i++ {
			if strings.EqualFold(tok(i), "/s") {
				return pick(strings.TrimLeft(tok(i+1), `\`)), "Scheduled task command against"
			}
		}
	case "powershell.exe", "pwsh.exe", "powershell_ise.exe":
		// A DCOM object made on another computer:
		// [type]::GetTypeFromProgID("MMC20.Application", "host").
		if m := reDCOMType.FindStringSubmatch(cmd); m != nil {
			if t := pick(m[1]); t != "" {
				return t, "DCOM object made on"
			}
		}
		lc := strings.ToLower(cmd)
		remote := false
		for _, c := range []string{"invoke-command", "enter-pssession", "new-pssession", "invoke-wmimethod", "invoke-cimmethod", "new-cimsession"} {
			if strings.Contains(lc, c) {
				remote = true
			}
		}
		if !remote {
			return "", ""
		}
		for i := 0; i+1 < len(f); i++ {
			lt := strings.ToLower(tok(i))
			switch {
			case lt == "-computername" || lt == "-cn":
				return pick(tok(i + 1)), "PowerShell remoting to"
			case strings.HasPrefix(lt, "-computername:"):
				return pick(tok(i)[len("-computername:"):]), "PowerShell remoting to"
			case lt == "enter-pssession" && !strings.HasPrefix(tok(i+1), "-"):
				return pick(tok(i + 1)), "PowerShell remoting to"
			}
		}
	}
	return "", ""
}

// wsmanHost is the computer of a WinRM connection string: "dc01/wsman?...",
// "http://10.0.0.5:5985/wsman", "https://[fe80::1]:5986/wsman".
func wsmanHost(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?"); i >= 0 {
		s = s[:i]
	}
	if strings.HasPrefix(s, "[") {
		if i := strings.IndexByte(s, ']'); i > 0 {
			s = s[1:i]
		}
	} else if strings.Count(s, ":") == 1 {
		s = s[:strings.IndexByte(s, ':')]
	}
	if ip, ok := normIP(s); ok {
		if isLoopbackIP(ip) {
			return ""
		}
		return ip
	}
	return normHostName(s)
}

// taskCommand is the first program a task's XML runs (<Command>).
func taskCommand(xml string) string {
	_, rest, ok := strings.Cut(xml, "<Command>")
	if !ok {
		return ""
	}
	cmd, _, _ := strings.Cut(rest, "</Command>")
	return strings.TrimSpace(cmd)
}

// personAccount reports whether an account is a person's rather than the
// computer's or a service's own.
func personAccount(user string) bool {
	if user == "" || strings.HasSuffix(user, "$") {
		return false
	}
	u := user
	if i := strings.LastIndexByte(u, '\\'); i >= 0 {
		u = u[i+1:]
	}
	switch strings.ToUpper(u) {
	case "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "LOCALSYSTEM", "-":
		return false
	}
	return true
}

// baseName is a path's last element in lower case.
func baseName(p string) string {
	p = strings.ToLower(strings.Trim(p, `" `))
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		p = p[i+1:]
	}
	return p
}

// uncHosts lists the computers a command line names as \\name, in order,
// leaving out the local computer and device paths (\\?\, \\.\).
func uncHosts(s string) []string {
	var out []string
	for i := 0; i+2 < len(s); i++ {
		if s[i] != '\\' || s[i+1] != '\\' {
			continue
		}
		if i > 0 && !strings.ContainsRune(" \t\"'=>:(,", rune(s[i-1])) {
			continue
		}
		j := i + 2
		for j < len(s) && !strings.ContainsRune("\\/\"' ,;|&<>\t", rune(s[j])) {
			j++
		}
		name := s[i+2 : j]
		i = j
		if ip, ok := normIP(name); ok {
			if !isLoopbackIP(ip) {
				out = append(out, ip)
			}
			continue
		}
		if name == "" || name == "?" || name == "." || strings.ContainsAny(name, "*%$") {
			continue
		}
		if h := normHostName(name); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// credentialArg is the account a command gives to connect as: PsExec's
// -u name, net use's /user:name or /u:name.
func credentialArg(cmd string) string {
	f := strings.Fields(cmd)
	for i, a := range f {
		la := strings.ToLower(a)
		switch {
		case la == "-u" && i+1 < len(f):
			return strings.Trim(f[i+1], `"`)
		case strings.HasPrefix(la, "/user:"):
			return strings.Trim(a[6:], `"`)
		case strings.HasPrefix(la, "/u:"):
			return strings.Trim(a[3:], `"`)
		}
	}
	return ""
}

// isLoopbackIP: the host itself.
func isLoopbackIP(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.IsLoopback()
}

func fieldString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		if x == float64(int64(x)) {
			return fmt.Sprintf("%d", int64(x))
		}
		return fmt.Sprint(x)
	default:
		return fmt.Sprint(x)
	}
}

func clean(s string) string {
	s = strings.TrimSpace(s)
	if s == "-" {
		return ""
	}
	return s
}

// normIP gives an address in canonical form (an IPv4 address mapped into
// IPv6 as plain IPv4); false for anything else.
func normIP(s string) (string, bool) {
	s = strings.Trim(strings.TrimSpace(s), "[]")
	if i := strings.IndexByte(s, '%'); i > 0 {
		s = s[:i]
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.IsUnspecified() {
		return "", false
	}
	return a.Unmap().String(), true
}

// observeArtefact reads what a registry key or jump list entry involves. A
// jump list entry on \\computer\share is a file opened there, at the time
// it gives ("smb-out"). The registry's Remote Desktop server list and recent
// list and its MountPoints2 shares name computers this account connected to,
// but their times are only when the key was last written ("rdp-named",
// "smb-named"): they support a connection, never time one.
func observeArtefact(oe *ObservedEvent, typ, path, fieldsJSON string) bool {
	var f struct {
		Application string `json:"application"`
		Device      string `json:"device"`
		Serial      string `json:"serial"`
		Bus         string `json:"bus"`
		Key         string `json:"key"`
		SHA1Head    string `json:"sha1_first_31mb"`
		SHA256      string `json:"sha256"`
		SHA1        string `json:"sha1"`
		Values      map[string]struct {
			Data string `json:"data"`
		} `json:"values"`
	}
	_ = json.Unmarshal([]byte(fieldsJSON), &f)
	add := func(kind, value, role string) {
		if value != "" {
			oe.Items = append(oe.Items, Observable{kind, value, role})
		}
	}
	server := func(v string) bool {
		v = strings.TrimSpace(v)
		if strings.HasPrefix(v, "[") {
			if i := strings.IndexByte(v, ']'); i > 0 {
				v = v[1:i]
			}
		} else if strings.Count(v, ":") == 1 {
			v, _, _ = strings.Cut(v, ":") // a port
		}
		if ip, ok := normIP(v); ok {
			if isLoopbackIP(ip) {
				return false
			}
			add("ip", ip, "target")
			return true
		}
		if h := normHostName(v); h != "" && !strings.ContainsAny(h, `\*%$`) {
			add("host", h, "target")
			return true
		}
		return false
	}
	// share is \\computer\share of a path, and the computer.
	share := func(p string) (string, string) {
		if !strings.HasPrefix(p, `\\`) {
			return "", ""
		}
		hs := uncHosts(p)
		if len(hs) == 0 {
			return "", ""
		}
		parts := strings.SplitN(p[2:], `\`, 3)
		if len(parts) < 2 || parts[1] == "" {
			return "", ""
		}
		h := hs[0]
		if i := strings.IndexByte(h, '@'); i > 0 {
			h = h[:i] // WebDAV: name@SSL, name@port
		}
		return `\\` + parts[0] + `\` + parts[1], h
	}
	switch typ {
	case "rdp-client-server-key-last-write":
		if !server(path) {
			return false
		}
		oe.Act, oe.What = "rdp-named", "Remote Desktop server in this account's list: "+path+" (registry, Terminal Server Client\\Servers)"
		if hint := clean(f.Values["UsernameHint"].Data); hint != "" {
			add("account", hint, "target")
			oe.What += ", signing in as " + hint
		}
	case "rdp-client-recent-key-last-write":
		var names []string
		for i := 0; i < 10; i++ {
			v := clean(f.Values[fmt.Sprintf("MRU%d", i)].Data)
			if v != "" && server(v) {
				names = append(names, v)
			}
		}
		if len(names) == 0 {
			return false
		}
		add("via", "recent-list", "object")
		oe.Act, oe.What = "rdp-named", "Remote Desktop recent connections list: "+strings.Join(names, ", ")+" (registry, Terminal Server Client\\Default)"
	case "network-share-key-last-write":
		sh, h := share(path)
		if sh == "" {
			return false
		}
		add(map[bool]string{true: "ip", false: "host"}[isIPText(h)], h, "target")
		add("share", sh, "object")
		oe.Act, oe.What = "smb-named", "Network share in this account's MountPoints2: "+sh+" (registry)"
	case "jumplist-entry-last-used":
		sh, h := share(path)
		if sh == "" {
			return false
		}
		add(map[bool]string{true: "ip", false: "host"}[isIPText(h)], h, "target")
		add("share", sh, "object")
		add("file", path, "object")
		app := f.Application
		if app == "" {
			app = "an application"
		}
		oe.Act, oe.What = "smb-out", "File on a share opened (jump list of "+app+"): "+path
	case "amcache-file-recorded", "amcache-file-hash-recorded", "amcache-driver-recorded":
		h := hexHash(f.SHA1Head, 40)
		if h == "" {
			return false
		}
		add("hash", "sha1:"+h, "object")
		add("file", path, "object")
		oe.Act, oe.What = "file", "File recorded in Amcache with its SHA-1 (of the first 31.4 MB): "+path
	case "download-started", "download-finished":
		h := hexHash(f.SHA256, 64)
		if h == "" {
			return false
		}
		add("hash", "sha256:"+h, "object")
		add("file", path, "object")
		oe.Act, oe.What = "file", "File downloaded by the browser, with its SHA-256: "+path
	case "defender-detection":
		// A detection history record gives the hashes of the file Defender
		// tracked, where it tracked one.
		h1, h256 := hexHash(f.SHA1, 40), hexHash(f.SHA256, 64)
		if h1 == "" && h256 == "" {
			return false
		}
		if h1 != "" {
			add("hash", "sha1:"+h1, "object")
		}
		if h256 != "" {
			add("hash", "sha256:"+h256, "object")
		}
		add("file", path, "object")
		oe.Act, oe.What = "file", "File detected by Defender, with its hashes: "+path
	case "device-first-installed", "device-first-arrival", "device-last-connected", "device-last-removed":
		// Only storage: the USB bus also lists every mouse, hub and
		// receiver, and SCSI the computer's own disks.
		if f.Bus != "USBSTOR" || f.Device == "" || f.Serial == "" {
			return false
		}
		name := deviceName(f.Device)
		add("device", name, "object")
		add("serial", deviceSerial(f.Serial), "object")
		oe.Act, oe.What = "device", "USB storage "+deviceTimes[typ]+": "+name+" (registry, Enum\\USBSTOR)"
	case "usb-device-key-last-write":
		// ...\Enum\USBSTOR\<device>\<serial>; the path is its FriendlyName.
		parts := strings.Split(f.Key, `\`)
		if len(parts) < 2 {
			return false
		}
		name := clean(path)
		if name == "" || name == parts[len(parts)-2] {
			name = deviceName(parts[len(parts)-2])
		}
		add("device", name, "object")
		add("serial", deviceSerial(parts[len(parts)-1]), "object")
		oe.Act, oe.What = "device", "USB storage device's key last written: "+name+" (registry, Enum\\USBSTOR)"
	default:
		return false
	}
	return true
}

// usbKey is what a SYSTEM hive's Enum\USB\<device>\<instance> key says
// of the device.
type usbKey struct {
	dev, inst                                        string // as in the key's path
	class, service, compat, friendly, desc, idPrefix string
}

// portable says whether a USB device key is a phone, camera or media
// player: Windows' portable devices class (WPD), its MTP driver, or the
// compatible IDs of MTP or of the still image class (PTP).
func (k usbKey) portable() bool {
	c := strings.ToLower(k.compat)
	return strings.EqualFold(k.class, "WPD") || strings.EqualFold(k.service, "WUDFWpdMtp") || strings.EqualFold(k.service, "WpdMtp") ||
		strings.Contains(c, "ms_comp_mtp") || strings.Contains(c, "class_06&subclass_01&prot_01")
}

// name is the device's name as Windows shows it: FriendlyName, or the text
// of DeviceDesc after its driver file reference ("@oem12.inf,%x%;Galaxy").
func (k usbKey) name() string {
	if k.friendly != "" {
		return k.friendly
	}
	if i := strings.LastIndexByte(k.desc, ';'); i >= 0 {
		return strings.TrimSpace(k.desc[i+1:])
	}
	return k.desc
}

// portableDevices finds the phones and cameras among a SYSTEM hive's USB
// devices, by device and instance in lower case ("vid_04e8&pid_6860\r58m"),
// with their names. A composite device (a phone that is also a modem or a
// debugging bridge) has a key per interface, VID_x&PID_y&MI_00 with an
// instance Windows made up beginning with the parent's ParentIdPrefix: the
// portable interface marks the parent, whose instance is the serial.
func (s *Store) portableDevices(runID int64) (map[string]string, error) {
	rows, err := s.r.Query(`SELECT path, fields FROM events WHERE run_id = ? AND source = 'registry' AND ts_type = 'registry-key-last-write'
		AND path LIKE '%\Enum\USB\%'`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []usbKey
	for rows.Next() {
		var path, fields string
		if err := rows.Scan(&path, &fields); err != nil {
			return nil, err
		}
		i := strings.Index(strings.ToLower(path), `\enum\usb\`)
		if i < 0 {
			continue
		}
		parts := strings.Split(path[i+len(`\enum\usb\`):], `\`)
		if len(parts) != 2 {
			continue
		}
		var f struct {
			Values map[string]struct {
				Data string `json:"data"`
			} `json:"values"`
		}
		_ = json.Unmarshal([]byte(fields), &f)
		v := func(n string) string {
			for k, x := range f.Values {
				if strings.EqualFold(k, n) {
					return strings.TrimSpace(x.Data)
				}
			}
			return ""
		}
		keys = append(keys, usbKey{dev: parts[0], inst: parts[1], class: v("Class"), service: v("Service"), compat: v("CompatibleIDs"),
			friendly: v("FriendlyName"), desc: v("DeviceDesc"), idPrefix: v("ParentIdPrefix")})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, k := range keys {
		if !k.portable() {
			continue
		}
		dl := strings.ToLower(k.dev)
		i := strings.Index(dl, "&mi_")
		if i < 0 {
			out[dl+`\`+strings.ToLower(k.inst)] = k.name()
			continue
		}
		for _, p := range keys {
			if strings.EqualFold(p.dev, k.dev[:i]) && p.idPrefix != "" && strings.HasPrefix(strings.ToLower(k.inst), strings.ToLower(p.idPrefix)+"&") {
				name := p.friendly
				if name == "" {
					name = k.name()
				}
				if name == "" {
					name = p.name()
				}
				out[strings.ToLower(p.dev)+`\`+strings.ToLower(p.inst)] = name
			}
		}
	}
	return out, nil
}

// observePortableName reads a key of SOFTWARE's Windows Portable
// Devices\Devices, named for the device's instance with "#" for "\"
// (SWD#WPDBUSENUM#_??_USBSTOR#DISK&VEN_x&PROD_y&REV_z#<serial>&0#{guid}).
// Its FriendlyName is the name Windows showed for it: for a USB disk, its
// volume's name when it was connected. Only USB disks with a serial of
// their own; the time is only the key's last write.
func observePortableName(oe *ObservedEvent, path, fieldsJSON string) bool {
	parts := strings.Split(path, `\`)
	segs := strings.Split(parts[len(parts)-1], "#")
	at := -1
	for i, x := range segs {
		if strings.EqualFold(x, "_??_USBSTOR") {
			at = i
		}
	}
	if at < 0 || at+2 >= len(segs) {
		return false
	}
	serial := deviceSerial(segs[at+2])
	if len(serial) < 3 || serial[1] == '&' {
		return false
	}
	var f struct {
		Values map[string]struct {
			Data string `json:"data"`
		} `json:"values"`
	}
	_ = json.Unmarshal([]byte(fieldsJSON), &f)
	label := ""
	for k, x := range f.Values {
		if strings.EqualFold(k, "FriendlyName") {
			label = strings.TrimSpace(x.Data)
		}
	}
	if label == "" {
		return false
	}
	name := deviceName(segs[at+1])
	oe.Items = append(oe.Items, Observable{"device", name, "object"}, Observable{"serial", serial, "object"}, Observable{"volume", label, "object"})
	oe.Act, oe.What = "device", "USB storage device's volume name "+label+": "+name+" (SOFTWARE, Windows Portable Devices; the key last written)"
	return true
}

// observePhone reads a USB device's connection times from the SYSTEM hive
// when the device is a phone or camera (portableDevices) with a serial of
// its own.
func observePhone(oe *ObservedEvent, typ, fieldsJSON string, phones map[string]string) bool {
	if deviceTimes[typ] == "" {
		return false
	}
	var f struct {
		Device string `json:"device"`
		Serial string `json:"serial"`
		Bus    string `json:"bus"`
	}
	if json.Unmarshal([]byte(fieldsJSON), &f) != nil || f.Bus != "USB" || len(f.Serial) < 3 || f.Serial[1] == '&' {
		return false
	}
	name, ok := phones[strings.ToLower(f.Device+`\`+f.Serial)]
	if !ok {
		return false
	}
	if name == "" {
		name = f.Device
	}
	oe.Items = append(oe.Items, Observable{"device", name, "object"}, Observable{"serial", f.Serial, "object"})
	oe.Act, oe.What = "device", "Phone or camera (MTP or PTP) "+strings.TrimPrefix(deviceTimes[typ], "device ")+": "+name+" (registry, Enum\\USB)"
	return true
}

// hexHash is h in lower case when it is n hexadecimal digits and not all
// zeros; otherwise "".
func hexHash(h string, n int) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if len(h) != n || strings.Trim(h, "0") == "" {
		return ""
	}
	for _, c := range h {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	return h
}

// sysmonHashed are the Sysmon records that give a file's hashes, with the
// field naming the file and what the record is.
var sysmonHashed = map[string][2]string{
	"1":  {"Image", "Program started (Sysmon 1)"},
	"6":  {"ImageLoaded", "Driver loaded (Sysmon 6)"},
	"15": {"TargetFilename", "File stream written (Sysmon 15)"},
	"23": {"TargetFilename", "File deleted (Sysmon 23)"},
	"26": {"TargetFilename", "File deleted (Sysmon 26)"},
	"29": {"TargetFilename", "Executable file written (Sysmon 29)"},
}

// observeSysmonHash reads the SHA-1 and SHA-256 of the file a Sysmon
// record names ("SHA1=…,MD5=…,SHA256=…,IMPHASH=…", in Hashes or, for
// 15, Hash).
func observeSysmonHash(oe *ObservedEvent, fieldsJSON string) bool {
	var f struct {
		Channel string `json:"channel"`
		EventID string `json:"event_id"`
		Event   struct {
			EventData map[string]any `json:"EventData"`
		} `json:"event"`
	}
	if json.Unmarshal([]byte(fieldsJSON), &f) != nil || f.Channel != chSysmon {
		return false
	}
	which, ok := sysmonHashed[f.EventID]
	if !ok {
		return false
	}
	get := func(k string) string { s, _ := f.Event.EventData[k].(string); return strings.TrimSpace(s) }
	file := get(which[0])
	hashes := get("Hashes")
	if hashes == "" {
		hashes = get("Hash")
	}
	if file == "" || hashes == "" {
		return false
	}
	for _, part := range strings.Split(hashes, ",") {
		k, v, _ := strings.Cut(part, "=")
		switch strings.ToUpper(strings.TrimSpace(k)) {
		case "SHA1":
			if h := hexHash(v, 40); h != "" {
				oe.Items = append(oe.Items, Observable{"hash", "sha1:" + h, "object"})
			}
		case "SHA256":
			if h := hexHash(v, 64); h != "" {
				oe.Items = append(oe.Items, Observable{"hash", "sha256:" + h, "object"})
			}
		}
	}
	if len(oe.Items) == 0 {
		return false
	}
	oe.Items = append(oe.Items, Observable{"file", file, "object"})
	oe.Act, oe.What = "file", which[1]+": "+file
	return true
}

var deviceTimes = map[string]string{
	"device-first-installed": "device first installed",
	"device-first-arrival":   "device first connected",
	"device-last-connected":  "device last connected",
	"device-last-removed":    "device last removed",
}

// deviceName makes "Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00" read
// "SanDisk Cruzer Blade".
func deviceName(id string) string {
	var ven, prod string
	for _, p := range strings.Split(id, "&") {
		switch {
		case strings.HasPrefix(strings.ToLower(p), "ven_"):
			ven = p[4:]
		case strings.HasPrefix(strings.ToLower(p), "prod_"):
			prod = p[5:]
		}
	}
	n := strings.TrimSpace(strings.ReplaceAll(strings.TrimSpace(ven+" "+prod), "_", " "))
	if n == "" {
		return id
	}
	return n
}

// deviceSerial is the serial without the "&0" Windows adds; one whose
// second character is "&" was made up by Windows, the device having none,
// and is kept whole.
func deviceSerial(s string) string {
	if len(s) > 2 && s[1] != '&' {
		if i := strings.LastIndexByte(s, '&'); i > 0 {
			return s[:i]
		}
	}
	return s
}

func isIPText(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

// normHostName is a computer name in upper case, without a leading "\\".
// observeLinuxLogon reads a wtmp logon. Only a logon naming another
// computer is a connection: a local console, an X display (":0") and a
// terminal multiplexer ("tmux(123).%0") name none.
func observeLinuxLogon(oe *ObservedEvent, source, fieldsJSON string) bool {
	var f struct {
		User    string `json:"user"`
		Term    string `json:"terminal"`
		Host    string `json:"remote_host"`
		Address string `json:"remote_address"`
	}
	if json.Unmarshal([]byte(fieldsJSON), &f) != nil {
		return false
	}
	ip, ok := normIP(f.Address)
	if !ok {
		ip, ok = normIP(f.Host)
	}
	name := ""
	if _, isIP := normIP(f.Host); !isIP && linuxHostName.MatchString(f.Host) {
		name = normHostName(f.Host)
	}
	if (ok && isLoopbackIP(ip)) || (!ok && name == "") {
		return false
	}
	switch {
	case source == "journal" || source == "log" || source == "audit" || source == "unified-log":
		oe.Act, oe.What = "ssh-in", "SSH logon accepted by sshd ("+map[string]string{"journal": "journal", "log": "auth log", "audit": "audit log", "unified-log": "macOS unified log"}[source]+")"
	default:
		oe.Act, oe.What = "ssh-in", "Remote logon on "+f.Term+" ("+source+")"
	}
	if ok {
		oe.Items = append(oe.Items, Observable{"ip", ip, "source"})
	}
	if name != "" {
		oe.Items = append(oe.Items, Observable{"host", name, "source"})
	}
	if f.User != "" {
		oe.Items = append(oe.Items, Observable{"account", f.User, "target"})
	}
	return true
}

// observeCloudSignIn reads a successful sign-in to a cloud service. Only one
// from an address is a connection.
func observeCloudSignIn(oe *ObservedEvent, source, fieldsJSON string) bool {
	var f struct {
		Service string `json:"service"`
		IP      string `json:"client_ip"`
		Account string `json:"account"`
		Op      string `json:"operation"`
		SignIn  string `json:"sign_in"`
	}
	if json.Unmarshal([]byte(fieldsJSON), &f) != nil || f.SignIn != "success" || f.Service == "" {
		return false
	}
	ip, ok := normIP(f.IP)
	if !ok {
		return false
	}
	words := map[string]string{"m365": "Microsoft 365 sign-in", "entra": "Entra ID sign-in", "cloudtrail": "AWS console sign-in",
		"workspace": "Google Workspace sign-in", "google-audit": "Google sign-in", "okta": "Okta sign-in"}[source]
	oe.Act, oe.What = "cloud-in", words
	oe.Items = append(oe.Items, Observable{"ip", ip, "source"}, Observable{"cloud", f.Service, "target"})
	if f.Account != "" {
		oe.Items = append(oe.Items, Observable{"account", f.Account, "target"})
	}
	return true
}

// linuxHostName is a DNS name as wtmp records one: labels of letters, digits
// and hyphens, with at least one letter.
var linuxHostName = regexp.MustCompile(`^(?i)[a-z0-9-]*[a-z][a-z0-9-]*(\.[a-z0-9-]+)*\.?$`)

func normHostName(s string) string {
	s = strings.ToUpper(strings.TrimLeft(strings.TrimSpace(s), `\`))
	if s == "" || s == "-" || s == "LOCALHOST" || strings.ContainsAny(s, " \t/") {
		return ""
	}
	return s
}

// EventObserved says what an event shows about a connection between
// computers ("RDP client connecting (1024)"), or "" when it shows none: the
// event is read by the current observables of an included run.
func (s *Store) EventObserved(eventID int64) (string, error) {
	var what string
	err := s.r.QueryRow(`SELECT o.what FROM observables o JOIN current_runs c ON c.run_id = o.run_id AND c.evidence_id`+notExcluded+`
		WHERE o.event_id = ? AND o.version = ? LIMIT 1`, eventID, observablesVersion).Scan(&what)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return what, err
}

// ObservedEvents lists the observed events of the current, included runs
// with one of the acts given, in time order. ok is false while some run has
// not been read yet (BuildDerived is still working).
func (s *Store) ObservedEvents(acts ...string) (out []ObservedEvent, ok bool, err error) {
	var missing int
	if err := s.r.QueryRow(`SELECT count(*) FROM current_runs c
		WHERE NOT EXISTS (SELECT 1 FROM observables_done d WHERE d.run_id = c.run_id AND d.version = ?)`, observablesVersion).Scan(&missing); err != nil {
		return nil, false, err
	}
	if len(acts) == 0 {
		return nil, missing == 0, nil
	}
	q := `SELECT o.event_id, o.evidence_id, o.ts_utc, o.host, o.act, o.what, o.kind, o.value, o.role
		FROM observables o JOIN current_runs c ON c.run_id = o.run_id AND c.evidence_id` + notExcluded + `
		WHERE o.version = ? AND o.act IN (?` + strings.Repeat(",?", len(acts)-1) + `)
		ORDER BY o.ts_utc, o.event_id, o.act, o.rowid`
	args := []any{observablesVersion}
	for _, a := range acts {
		args = append(args, a)
	}
	rows, err := s.r.Query(q, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var cur *ObservedEvent
	for rows.Next() {
		var oe ObservedEvent
		var it Observable
		if err := rows.Scan(&oe.EventID, &oe.EvidenceID, &oe.TSUTC, &oe.Host, &oe.Act, &oe.What, &it.Kind, &it.Value, &it.Role); err != nil {
			return nil, false, err
		}
		if cur == nil || cur.EventID != oe.EventID || cur.Act != oe.Act {
			out = append(out, oe)
			cur = &out[len(out)-1]
		}
		cur.Items = append(cur.Items, it)
	}
	return out, missing == 0, rows.Err()
}

// buildObservables reads every sealed run not yet read (BuildDerived).
func (s *Store) buildObservables(ctx context.Context) error {
	rows, err := s.r.Query(`SELECT r.run_id FROM run_results r
		WHERE NOT EXISTS (SELECT 1 FROM observables_done d WHERE d.run_id = r.run_id AND d.version = ?) ORDER BY r.run_id`, observablesVersion)
	if err != nil {
		return err
	}
	var todo []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		todo = append(todo, id)
	}
	rows.Close()
	for _, id := range todo {
		if ctx.Err() != nil {
			return nil
		}
		if err := s.computeObservables(id); err != nil && err != sql.ErrNoRows {
			return fmt.Errorf("reading observables of run %d: %w", id, err)
		}
	}
	return nil
}
