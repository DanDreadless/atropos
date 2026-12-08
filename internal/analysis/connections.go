package analysis

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/DanDreadless/atropos/internal/store"
)

// Connections pairs the two ends of the same connection recorded on two
// hosts of the case: one host's Remote Desktop client connecting, and the
// other's logon from it; a command on one naming a share on the other, and
// that share's access; PsExec run on one, and its service installed on the
// other. Each end is found in that host's own evidence; a
// pair is made when each names the other (by a stated name or address, or an
// address learned from a logon record that gives both) and the times agree
// once each host's stated clock difference is taken off. A connection seen
// at one end only is kept too: the other host may not be in the case, or its
// logs may be missing.
//
// It is a reading of the evidence, never evidence itself, and it is worked
// out afresh each time from the observables and the hosts' details. A pair
// is consistent with one connection; it does not prove it.

const (
	// Events on one host belong to one connection when they are within
	// this of its first event.
	connCluster = 2 * time.Minute
	// Ends further apart than this (after clock correction) are not paired.
	connWindow = 10 * time.Minute
	// Ends closer than this, naming each other and the same account, pair
	// strongly.
	connStrong = 60 * time.Second
)

// ConnNode is a computer or address in the connections graph.
type ConnNode struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Kind   string `json:"kind"` // host (in the case), address, computer (a name not in the case), loopback, cloud (a service whose audit trail is in the case)
	InCase bool   `json:"in_case"`
	Detail string `json:"detail,omitempty"`
}

// ConnEvent is one event of a connection's end.
type ConnEvent struct {
	ID   int64  `json:"id"`
	TS   int64  `json:"ts_utc,string"`
	What string `json:"what"`
}

// ConnEnd is what one host recorded of a connection.
type ConnEnd struct {
	Node      string      `json:"node"`
	Start     int64       `json:"start_utc,string"`     // as the host's clock had it
	Corrected int64       `json:"corrected_utc,string"` // with its stated clock difference taken off
	Account   string      `json:"account,omitempty"`
	Events    []ConnEvent `json:"events"`
}

// Connection is one connection from one computer to another.
type Connection struct {
	Kind       string   `json:"kind"` // rdp, smb (a file share), exec (a program started remotely), usb (the same USB storage device), file (the same file, by hash)
	From       string   `json:"from"`
	To         string   `json:"to"`
	Start      int64    `json:"start_utc,string"` // corrected
	Account    string   `json:"account,omitempty"`
	SeenOn     string   `json:"seen_on"`    // both, source, target
	Confidence string   `json:"confidence"` // strong, possible, one-end
	Apart      *int64   `json:"apart_ns,string,omitempty"`
	Source     *ConnEnd `json:"source,omitempty"`
	Target     *ConnEnd `json:"target,omitempty"`
	Reasons    []string `json:"reasons"`
	EventIDs   []int64  `json:"event_ids"`
	// Named are the source's records naming the other computer without
	// timing a connection (the registry's server lists, MountPoints2).
	Named []ConnEvent `json:"named,omitempty"`
	// Undated: the connection rests on such records alone, so its time is
	// only when a registry key was last written; or, with NoTime, it has
	// no time at all, and NoTime says why.
	Undated bool   `json:"undated,omitempty"`
	NoTime  string `json:"no_time,omitempty"`
	// Ended is when a Remote Desktop session ended on the computer
	// connected to (corrected), and EndHow how: "logged off", or
	// "disconnected" when no logoff was found.
	Ended  int64  `json:"ended_utc,string,omitempty"`
	EndHow string `json:"end_how,omitempty"`
}

// ConnEdge sums the connections between two nodes.
type ConnEdge struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Kind     string `json:"kind"`
	Count    int    `json:"count"`
	Strong   int    `json:"strong"`
	Possible int    `json:"possible"`
	OneEnd   int    `json:"one_end"`
	First    int64  `json:"first_utc,string"`
	Last     int64  `json:"last_utc,string"`
}

// ConnLeaf is what a host of the case opens into on the graph: an account
// its connections name, or a USB storage device its SYSTEM hive records.
type ConnLeaf struct {
	Node   string `json:"node"`
	Kind   string `json:"kind"` // account, device
	Label  string `json:"label"`
	Detail string `json:"detail,omitempty"` // a device's serial
	// An account: the connections it signed in to this host by, and those
	// it made from it.
	In  int `json:"in,omitempty"`
	Out int `json:"out,omitempty"`
	// First and Last are corrected for the host's stated clock.
	First  int64       `json:"first_utc,string"`
	Last   int64       `json:"last_utc,string"`
	Events []ConnEvent `json:"events"`
}

// ConnRead is one kind of connection and the records read for it at each
// end; Done is false for what is not read yet, and Why then says why.
type ConnRead struct {
	What        string   `json:"what"`
	Done        bool     `json:"done"`
	Connecting  []string `json:"connecting,omitempty"` // on the computer connecting
	ConnectedTo []string `json:"connected_to,omitempty"`
	Either      []string `json:"either,omitempty"` // records that are not of one end
	Why         string   `json:"why,omitempty"`
}

// connRead is what Connections looks for.
var connRead = []ConnRead{
	{What: "Remote Desktop", Done: true,
		Connecting:  []string{"RDPClient 1024, 1102", "Security 4648 to TERMSRV", "Sysmon 3 to port 3389", `the account's Terminal Server Client servers and recent list (registry; the time is a key's last write)`},
		ConnectedTo: []string{"Security 4624 type 10 or 12, 4778", "RemoteConnectionManager 1149", "LocalSessionManager 21, 22, 25", "RdpCoreTS 131", "Sysmon 3 on port 3389", "the session's end: Security 4634, 4647, 4779, LocalSessionManager 23, 24"}},
	{What: "File shares", Done: true,
		Connecting:  []string{`commands naming \\computer (Security 4688 with command lines, Sysmon 1)`, "Security 4648 to cifs", `jump list entries on \\computer\share`, "MountPoints2 (registry; the time is a key's last write)"},
		ConnectedTo: []string{"Security 5140, 5145"}},
	{What: "Programs started remotely", Done: true,
		Connecting:  []string{`PsExec, PAExec, RemCom, sc, at and schtasks against \\computer`, "wmic /node:, winrs -r:, schtasks /s", "PowerShell remoting with -ComputerName, WinRM 6", "Security 4648 to RPCSS, WSMAN or HTTP from PowerShell"},
		ConnectedTo: []string{"the service and task managers' pipes, PsExec's pipes", "programs written to ADMIN$", "services installed (System 7045, Security 4697)", "scheduled tasks made or changed under a person's account (Security 4698, 4702)", "WinRM 91, the PowerShell remoting and winrs hosts and what they start", "programs WMI starts under a person's account", "WMI operations from another computer that failed (WMI-Activity 5858, from the documented fields: no real record seen)", "Sysmon 3 on ports 5985, 5986"}},
	{What: "DCOM", Done: true,
		Connecting:  []string{"PowerShell's GetTypeFromProgID or GetTypeFromCLSID naming a computer", "Security 4648 to RPCSS"},
		ConnectedTo: []string{"MMC, mshta or Office started as a DCOM object (-Embedding) under a person's account, and what they start", "network connections accepted by them or by explorer.exe (Sysmon 3: ShellWindows, ShellBrowserWindow)", "a remote launch refused (System 10016)"}},
	{What: "Network logons and connections, which support the others", Done: true,
		ConnectedTo: []string{"Security 4624 type 3", "Sysmon 3 to file sharing (445, 139) and the RPC endpoint mapper (135)"},
		Why:         "not shown alone: a domain controller or file server has thousands"},
	{What: "The same USB storage device, phone or camera on two hosts", Done: true,
		Either: []string{`SYSTEM hive, Enum\USBSTOR, by serial (not a serial Windows made up)`, "Partition/Diagnostic 1006 for USB disks (bus type 7), by the serial in its ParentId; capacity 0 is a removal", `phones and cameras (MTP, PTP) in the SYSTEM hive's Enum\USB, by serial: the device, or the parent of an interface, of Windows' portable devices class or MTP driver (from published key layouts; not checked on a real phone)`}},
	{What: "The same file on two hosts", Done: true,
		Either: []string{"SHA-1 and SHA-256 from Sysmon 1, 6, 15, 23, 26, 29", "Amcache's SHA-1 (of the first 31.4 MB)", "a browser download's SHA-256", "Defender's detection history (the hashes of the file it tracked)", "the case's own evidence items: an executable, document, archive, picture, shortcut or script collected from each host (no time of its own)", `not files only under Windows (but not its Temp), Program Files or ProgramData\Microsoft`}},
	{What: "Shortcut files", Why: "their times are the target's; the shortcut file's own times are needed"},
	{What: "ShellWindows and ShellBrowserWindow without Sysmon 3", Why: "they run inside explorer.exe and leave no record of their own"},
	{What: "The rest of the WMI-Activity log (5857, 5860, 5861)", Why: "they name no other computer, and the log records no WMI operation that succeeded"},
	{What: "Remote Desktop's (mstsc) jump list", Why: "the layout of its entries has not been confirmed"},
}

// ConnectionsReport is the whole reading.
type ConnectionsReport struct {
	Ready       bool                 `json:"ready"` // every run has been read
	Nodes       []ConnNode           `json:"nodes"`
	Edges       []ConnEdge           `json:"edges"`
	Connections []Connection         `json:"connections"`
	Leaves      []ConnLeaf           `json:"leaves"`
	Hosts       []store.HostIdentity `json:"hosts"`
	Notes       []string             `json:"notes"` // about this case: clocks, addresses, what is still being read
	// Read lists the kinds of record looked for, and Rules how ends are
	// paired: the same for every case.
	Read   []ConnRead `json:"read"`
	Rules  []string   `json:"rules"`
	Events int        `json:"events"` // observed events read
}

type connCtx struct {
	hosts   map[string]*store.HostIdentity // by name, upper case
	byName  map[string]string              // any stated name or short name -> host
	byIP    map[string]string              // stated address -> host
	learned map[string]learnedIP
	notes   []string
}

type learnedIP struct {
	host  string
	event int64
	hive  *store.HiveFact // the address is recorded in the host's own SYSTEM hive
}

// how says where an address of a host was learned.
func (l learnedIP) how() string {
	if l.hive != nil {
		return fmt.Sprintf("the SYSTEM hive of item %d", l.hive.EvidenceID)
	}
	return fmt.Sprintf("event %d", l.event)
}

// hiveHow is the part of a hive address fact's detail saying how the
// address was set: "leased by DHCP (obtained …)" or "set on the interface".
func hiveHow(detail string) string {
	d := strings.TrimPrefix(detail, "an address of this computer, ")
	if i := strings.LastIndex(d, ", from "); i > 0 && strings.Contains(d[i:], `\Interfaces\`) {
		d = d[:i]
	}
	return d
}

func shortName(n string) string {
	if i := strings.IndexByte(n, '.'); i > 0 {
		return n[:i]
	}
	return n
}

// hostByName is the case host a computer name means, or "".
func (c *connCtx) hostByName(n string) string {
	n = strings.ToUpper(strings.TrimSpace(n))
	if n == "" {
		return ""
	}
	if h, ok := c.byName[n]; ok {
		return h
	}
	return c.byName[shortName(n)]
}

func hostNode(h string) string { return "host:" + h }

// Connections reads the links between hosts.
func Connections(s *store.Store) (*ConnectionsReport, error) {
	ids, err := s.HostIdentities()
	if err != nil {
		return nil, err
	}
	evs, ready, err := s.ObservedEvents("rdp-in", "ssh-in", "rdp-out", "smb-in", "smb-out", "exec-in", "exec-out", "logon-in", "net-in", "net-out", "rdp-named", "smb-named", "rdp-end", "device", "file", "cloud-in")
	if err != nil {
		return nil, err
	}
	rep := &ConnectionsReport{Ready: ready, Hosts: ids, Events: len(evs), Nodes: []ConnNode{}, Edges: []ConnEdge{}, Connections: []Connection{}, Leaves: []ConnLeaf{}}
	c := &connCtx{hosts: map[string]*store.HostIdentity{}, byName: map[string]string{}, byIP: map[string]string{}, learned: map[string]learnedIP{}}
	shortSeen := map[string]string{}
	for i := range ids {
		h := &ids[i]
		c.hosts[strings.ToUpper(h.Name)] = h
		for _, n := range h.Names {
			c.byName[n] = h.Name
			sn := shortName(n)
			if other, dup := shortSeen[sn]; dup && other != h.Name {
				shortSeen[sn] = "" // ambiguous: two hosts share the short name
			} else if !dup {
				shortSeen[sn] = h.Name
			}
		}
		for _, ip := range h.IPs {
			if other, dup := c.byIP[ip]; dup && other != h.Name {
				c.notes = append(c.notes, fmt.Sprintf("%s is stated as an address of both %s and %s, so it is not used to match either", ip, other, h.Name))
				c.byIP[ip] = ""
				continue
			}
			c.byIP[ip] = h.Name
		}
		for _, u := range h.Unread {
			c.notes = append(c.notes, h.Name+": "+u)
		}
	}
	// The full names hosts' own SYSTEM hives give, where nothing stated
	// says otherwise.
	hiveName := map[string]string{}
	for _, h := range ids {
		for _, f := range h.HiveNames {
			n := strings.ToUpper(f.Value)
			if other, ok := c.byName[n]; ok {
				if other != h.Name {
					c.notes = append(c.notes, fmt.Sprintf("%s's SYSTEM hive (item %d) gives its name as %s, but that is stated as a name of %s; the stated name is used", h.Name, f.EvidenceID, n, other))
				}
				continue
			}
			if other, ok := hiveName[n]; ok && other != h.Name {
				hiveName[n] = ""
				continue
			}
			hiveName[n] = h.Name
		}
	}
	for n, h := range hiveName {
		if h != "" {
			c.byName[n] = h
			c.hosts[strings.ToUpper(h)].Names = append(c.hosts[strings.ToUpper(h)].Names, n)
		}
	}
	for sn, h := range shortSeen {
		if _, full := c.byName[sn]; !full && h != "" {
			c.byName[sn] = h
		}
	}
	for ip, h := range c.byIP {
		if h == "" {
			delete(c.byIP, ip)
		}
	}

	// An address is learned for a host from its own SYSTEM hive (the last
	// address each interface had), and from a logon record that names both
	// the workstation and the address it came from.
	conflict := map[string]bool{}
	for _, h := range ids {
		for i := range h.HiveIPs {
			f := &h.HiveIPs[i]
			ip := f.Value
			if stated, ok := c.byIP[ip]; ok {
				if stated != h.Name && !conflict["s"+ip] {
					conflict["s"+ip] = true
					c.notes = append(c.notes, fmt.Sprintf("%s's SYSTEM hive (item %d) records %s as its address, but that is stated as an address of %s; the stated address is used", h.Name, f.EvidenceID, ip, stated))
				}
				continue
			}
			if l, ok := c.learned[ip]; ok && l.host != h.Name {
				if !conflict[ip] {
					conflict[ip] = true
					c.notes = append(c.notes, fmt.Sprintf("%s is recorded as an address by the SYSTEM hives of both %s (item %d) and %s (item %d), so it is not used to match either: addresses change hands", ip, l.host, l.hive.EvidenceID, h.Name, f.EvidenceID))
				}
				continue
			}
			if _, ok := c.learned[ip]; !ok {
				c.learned[ip] = learnedIP{host: h.Name, hive: f}
			}
		}
	}
	for _, e := range evs {
		if !strings.HasSuffix(e.Act, "-in") {
			continue
		}
		ip, name := item(e, "ip", "source"), item(e, "host", "source")
		if ip == "" || name == "" || isLoopback(ip) {
			continue
		}
		h := c.hostByName(name)
		if h == "" {
			continue
		}
		if stated, ok := c.byIP[ip]; ok {
			if stated != h && !conflict["s"+ip] {
				conflict["s"+ip] = true
				c.notes = append(c.notes, fmt.Sprintf("Event %d gives workstation %s at %s, but %s is stated as an address of %s; the stated address is used", e.EventID, name, ip, ip, stated))
			}
			continue
		}
		if l, ok := c.learned[ip]; ok && l.host != h {
			if !conflict[ip] {
				conflict[ip] = true
				c.notes = append(c.notes, fmt.Sprintf("%s was used by both %s (%s) and %s (event %d), so it is not used to match either: addresses change hands", ip, l.host, l.how(), h, e.EventID))
			}
			continue
		}
		if _, ok := c.learned[ip]; !ok {
			c.learned[ip] = learnedIP{host: h, event: e.EventID}
		}
	}
	for ip := range conflict {
		delete(c.learned, ip)
	}
	var learnedNotes []string
	for ip, l := range c.learned {
		if l.hive != nil {
			learnedNotes = append(learnedNotes, fmt.Sprintf("%s is taken to be %s's address: its SYSTEM hive (item %d) records it as %s. That is the address the computer last had, not necessarily the one it had at the time: state the host's addresses on the Details tab to rely on them instead", ip, l.host, l.hive.EvidenceID, hiveHow(l.hive.Detail)))
			continue
		}
		learnedNotes = append(learnedNotes, fmt.Sprintf("%s is taken to be %s's address: event %d records a logon from workstation %s at that address. State the host's addresses on the Details tab to rely on them instead", ip, l.host, l.event, l.host))
	}
	sort.Strings(learnedNotes)
	c.notes = append(c.notes, learnedNotes...)

	nodes := map[string]ConnNode{}
	for _, h := range ids {
		nodes[hostNode(h.Name)] = ConnNode{ID: hostNode(h.Name), Label: h.Name, Kind: "host", InCase: true}
	}
	label := func(id string) string {
		if n, ok := nodes[id]; ok {
			return n.Label
		}
		return id
	}
	// where gives the node of the host an event was recorded on.
	where := func(e store.ObservedEvent) (string, *store.HostIdentity) {
		if h := c.hostByName(e.Host); h != "" {
			return hostNode(h), c.hosts[strings.ToUpper(h)]
		}
		n := strings.ToUpper(e.Host)
		if n == "" {
			n = "(unknown)"
		}
		id := "computer:" + n
		if _, ok := nodes[id]; !ok {
			nodes[id] = ConnNode{ID: id, Label: n, Kind: "computer", Detail: "events from this computer were added, but it is not a host of the case"}
		}
		return id, nil
	}
	corrected := func(ts int64, h *store.HostIdentity) int64 {
		if h == nil {
			return ts
		}
		return ts - int64(h.Clock)
	}
	external := func(kind, v, recorder string) string {
		switch {
		case kind == "ip" && isLoopback(v):
			id := "loopback:" + recorder
			label := nodes[recorder].Label
			nodes[id] = ConnNode{ID: id, Label: v + " on " + label, Kind: "loopback",
				Detail: "a connection from the host itself: often a tunnel (a port forwarded over SSH, a proxy) that hides where it really came from"}
			return id
		case kind == "ip":
			id := "ip:" + v
			if _, ok := nodes[id]; !ok {
				nodes[id] = ConnNode{ID: id, Label: v, Kind: "address", Detail: "an address not stated or learned for any host of the case"}
			}
			return id
		default:
			id := "computer:" + v
			if _, ok := nodes[id]; !ok {
				nodes[id] = ConnNode{ID: id, Label: v, Kind: "computer", Detail: "a computer name that is not a host of the case"}
			}
			return id
		}
	}
	// resolve finds the computer an event names in role, with the reason.
	resolve := func(e store.ObservedEvent, role, recorder string) (string, string) {
		ip, name := item(e, "ip", role), item(e, "host", role)
		if ip != "" && !isLoopback(ip) {
			if h, ok := c.byIP[ip]; ok {
				return hostNode(h), fmt.Sprintf("%s, an address stated for %s", ip, h)
			}
			if l, ok := c.learned[ip]; ok {
				if l.hive != nil {
					return hostNode(l.host), fmt.Sprintf("%s, the address %s's SYSTEM hive records", ip, l.host)
				}
				return hostNode(l.host), fmt.Sprintf("%s, the address %s had in event %d", ip, l.host, l.event)
			}
		}
		if name != "" {
			if h := c.hostByName(name); h != "" {
				if strings.EqualFold(name, h) {
					return hostNode(h), name
				}
				return hostNode(h), fmt.Sprintf("%s, a name of %s", name, h)
			}
		}
		if ip != "" {
			return external("ip", ip, recorder), ip
		}
		if name != "" {
			return external("host", name, recorder), name
		}
		return "", ""
	}

	type cluster struct {
		node    string // the host that recorded it
		id      *store.HostIdentity
		family  string // rdp, ssh, or smb for shares, remote execution and network logons
		kinds   map[string]bool
		other   string // the computer at the other end
		why     string // how the other end was named
		start   int64
		last    int64
		corr    int64
		account string
		events  []store.ObservedEvent
		byTime  []string // events tied to it by time alone
		paired  bool
	}
	// kind is what the connection was, from the most telling of its events.
	kindOf := func(cl *cluster) string {
		switch {
		case cl.family == "rdp", cl.family == "ssh", cl.family == "cloud":
			return cl.family
		case cl.kinds["exec"]:
			return "exec"
		case cl.kinds["smb"]:
			return "smb"
		}
		return "" // network logons alone: not shown
	}
	var ins, outs []*cluster
	type sourceless struct {
		e   store.ObservedEvent
		rec string
		id  *store.HostIdentity
	}
	var loose []sourceless
	var named, ends, devices, files []store.ObservedEvent
	open := map[string]*cluster{}
	for _, e := range evs {
		if strings.HasSuffix(e.Act, "-named") {
			named = append(named, e)
			continue
		}
		if e.Act == "rdp-end" {
			ends = append(ends, e)
			continue
		}
		if e.Act == "device" {
			devices = append(devices, e)
			continue
		}
		if e.Act == "file" {
			files = append(files, e)
			continue
		}
		rec, hid := where(e)
		kind, dir, _ := strings.Cut(e.Act, "-")
		family := "smb"
		if kind == "rdp" || kind == "ssh" || kind == "cloud" {
			family = kind
		}
		if kind == "cloud" {
			// Recorded by the service, not by a computer of the case.
			svc := item(e, "cloud", "target")
			if svc == "" {
				continue
			}
			rec, hid = "cloud:"+svc, nil
			if _, ok := nodes[rec]; !ok {
				nodes[rec] = ConnNode{ID: rec, Label: svc, Kind: "cloud",
					Detail: "a cloud service whose audit trail is in the case: it records the sign-ins to it and the address each came from"}
			}
		}
		role := "target"
		if dir == "in" {
			role = "source"
		}
		other, why := resolve(e, role, rec)
		if other == "" {
			if dir == "in" && family == "smb" {
				loose = append(loose, sourceless{e, rec, hid})
			}
			continue
		}
		if other == rec {
			continue // the host naming itself
		}
		key := dir + "\x00" + family + "\x00" + rec
		if dir == "in" || family == "smb" {
			key += "\x00" + other // one connection per computer at the other end
		}
		cl := open[key]
		if cl == nil || e.TSUTC-cl.last > int64(connCluster) {
			cl = &cluster{node: rec, id: hid, family: family, kinds: map[string]bool{}, start: e.TSUTC, corr: corrected(e.TSUTC, hid)}
			open[key] = cl
			if dir == "in" {
				ins = append(ins, cl)
			} else {
				outs = append(outs, cl)
			}
		}
		cl.events = append(cl.events, e)
		cl.kinds[kind] = true
		cl.last = e.TSUTC
		// The other end: a host of the case is preferred to a bare address
		// or name (a client's 1024 has the name typed, its 1102 the address).
		if cl.other == "" || (!strings.HasPrefix(cl.other, "host:") && strings.HasPrefix(other, "host:")) {
			cl.other, cl.why = other, why
		}
		a := item(e, "account", "target")
		if a == "" && dir == "out" {
			a = item(e, "account", "subject")
		}
		if a != "" && (cl.account == "" || (!strings.Contains(cl.account, `\`) && strings.Contains(a, `\`))) {
			cl.account = a
		}
	}
	// A service installed, a task created, a program WMI or WinRM started:
	// each records no source. It is tied to the nearest share access or
	// network logon on the same host, within the clustering time, and when
	// it names a person's account, only to one by that account.
	var untied, local []string
	for _, l := range loose {
		acct := item(l.e, "account", "target")
		var best *cluster
		var bestD int64
		for _, cl := range ins {
			if cl.family != "smb" || cl.node != l.rec {
				continue
			}
			if acct != "" {
				same := false
				for _, e := range cl.events {
					if a := item(e, "account", "target"); a != "" && sameAccount(a, acct) {
						same = true
						break
					}
				}
				if !same {
					continue
				}
			}
			var d int64
			switch {
			case l.e.TSUTC < cl.start:
				d = cl.start - l.e.TSUTC
			case l.e.TSUTC > cl.last:
				d = l.e.TSUTC - cl.last
			}
			if d <= int64(connCluster) && (best == nil || d < bestD) {
				best, bestD = cl, d
			}
		}
		if best == nil {
			w := fmt.Sprintf("%s on %s (event %d)", l.e.What, label(l.rec), l.e.EventID)
			// Tasks and programs WMI starts are made on the host itself
			// all the time: one with no logon to tie it to is taken as
			// local. Services and remote shells are named.
			if v := item(l.e, "via", "object"); v == "task" || v == "wmi" || v == "dcom" {
				local = append(local, w)
			} else {
				untied = append(untied, w)
			}
			continue
		}
		best.events = append(best.events, l.e)
		best.kinds["exec"] = true
		if acct != "" {
			best.byTime = append(best.byTime, fmt.Sprintf("%s (event %d) records no source; it is tied to this connection by time and by its account, %s", l.e.What, l.e.EventID, acct))
		} else {
			best.byTime = append(best.byTime, fmt.Sprintf("%s (event %d) records no source; it is tied to this connection by time alone", l.e.What, l.e.EventID))
		}
		sort.SliceStable(best.events, func(a, b int) bool { return best.events[a].TSUTC < best.events[b].TSUTC })
	}
	if len(untied) > 0 {
		sort.Strings(untied)
		c.notes = append(c.notes, fmt.Sprintf("%d remote-execution record%s had no network logon or share access within %s to say where %s came from, so %s not shown as %s: %s",
			len(untied), plural(len(untied), "", "s"), fmtDur(connCluster), plural(len(untied), "it", "they"), plural(len(untied), "it is", "they are"), plural(len(untied), "a connection", "connections"), strings.Join(untied, "; ")))
	}
	if len(local) > 0 {
		sort.Strings(local)
		shown := local
		more := ""
		if len(shown) > 10 {
			shown, more = shown[:10], fmt.Sprintf("; and %d more", len(local)-10)
		}
		c.notes = append(c.notes, fmt.Sprintf("%d scheduled task%s or program%s started by WMI or DCOM under a person's account had no network logon by that account within %s, so %s taken as made on the host itself: %s%s",
			len(local), plural(len(local), "", "s"), plural(len(local), "", "s"), fmtDur(connCluster), plural(len(local), "it is", "they are"), strings.Join(shown, "; "), more))
	}
	keep := ins[:0]
	for _, cl := range ins {
		if kindOf(cl) != "" {
			keep = append(keep, cl)
		}
	}
	ins = keep

	end := func(cl *cluster) *ConnEnd {
		ce := &ConnEnd{Node: cl.node, Start: cl.start, Corrected: cl.corr, Account: cl.account}
		for _, e := range cl.events {
			ce.Events = append(ce.Events, ConnEvent{ID: e.EventID, TS: e.TSUTC, What: e.What})
		}
		return ce
	}
	clockWords := func(h *store.HostIdentity) string {
		if h == nil || !h.ClockStated || h.Clock == 0 {
			return ""
		}
		dir := "ahead"
		d := h.Clock
		if d < 0 {
			dir, d = "behind", -d
		}
		return fmt.Sprintf("%s's clock (stated as %s %s)", h.Name, fmtDur(d), dir)
	}
	outWords := func(cl *cluster) string {
		switch kindOf(cl) {
		case "rdp":
			return fmt.Sprintf("%s's Remote Desktop client connected to %s", label(cl.node), cl.why)
		case "ssh":
			return fmt.Sprintf("%s opened a remote shell on %s", label(cl.node), cl.why)
		case "exec":
			return fmt.Sprintf("%s ran a program against %s", label(cl.node), cl.why)
		case "":
			return fmt.Sprintf("%s made a network connection to %s", label(cl.node), cl.why)
		}
		files := 0
		for _, e := range cl.events {
			if item(e, "file", "object") != "" {
				files++
			}
		}
		switch {
		case files == len(cl.events):
			return fmt.Sprintf("%s opened a file on a share on %s", label(cl.node), cl.why)
		case files > 0:
			return fmt.Sprintf("%s ran a command naming a share on %s and opened a file there", label(cl.node), cl.why)
		}
		return fmt.Sprintf("%s ran a command naming a share on %s", label(cl.node), cl.why)
	}
	inWords := func(cl *cluster) string {
		switch kindOf(cl) {
		case "rdp":
			return fmt.Sprintf("%s recorded a Remote Desktop logon from %s", label(cl.node), cl.why)
		case "cloud":
			return fmt.Sprintf("%s recorded a successful sign-in from %s", label(cl.node), cl.why)
		case "ssh":
			return fmt.Sprintf("%s recorded a remote logon from %s (an SSH logon in its journal or auth log, or a remote terminal logon in its login records, which telnet and rlogin write too)", label(cl.node), cl.why)
		case "exec":
			// How, from the records with no source tied to it: one way
			// named, or the general words.
			vias := map[string]bool{}
			for _, e := range cl.events {
				if v := item(e, "via", "object"); v != "" {
					vias[v] = true
				}
			}
			words := "a service or task started remotely"
			if len(vias) == 1 {
				switch {
				case vias["task"]:
					words = "a scheduled task made remotely"
				case vias["wmi"]:
					words = "a program started remotely by WMI"
				case vias["winrm"]:
					words = "a remote management (WinRM) session"
				case vias["dcom"]:
					words = "a program started remotely by DCOM"
				case vias["dcom-refused"]:
					words = "a refused remote DCOM launch"
				}
			} else if len(vias) > 1 {
				words = "programs started remotely"
			}
			return fmt.Sprintf("%s recorded %s from %s", label(cl.node), words, cl.why)
		}
		return fmt.Sprintf("%s recorded share access from %s", label(cl.node), cl.why)
	}
	// details names the shares, services and programs an end involved.
	details := func(cl *cluster) []string {
		var out []string
		for _, k := range []struct{ kind, words string }{{"share", "shares"}, {"file", "files opened"}, {"service", "services installed"}, {"task", "scheduled tasks"}, {"class", "DCOM objects refused"}, {"program", "programs"}} {
			seen := map[string]bool{}
			var vs []string
			for _, e := range cl.events {
				for _, it := range e.Items {
					if it.Kind == k.kind && it.Role == "object" && !seen[it.Value] {
						seen[it.Value] = true
						vs = append(vs, it.Value)
					}
				}
			}
			if len(vs) > 0 {
				out = append(out, fmt.Sprintf("%s on %s: %s", k.words, label(cl.node), strings.Join(vs, ", ")))
			}
		}
		return append(out, cl.byTime...)
	}
	stronger := func(a, b string) string {
		rank := map[string]int{"smb": 1, "exec": 2, "rdp": 3, "ssh": 3, "cloud": 3}
		if rank[b] > rank[a] {
			return b
		}
		return a
	}

	// Pair the nearest ends first.
	type cand struct {
		o, i *cluster
		dt   int64
	}
	var cands []cand
	for _, o := range outs {
		if !strings.HasPrefix(o.other, "host:") {
			continue
		}
		for _, i := range ins {
			if i.family != o.family || i.node != o.other || i.other != o.node {
				continue
			}
			dt := i.corr - o.corr
			if abs64(dt) <= int64(connWindow) {
				cands = append(cands, cand{o, i, dt})
			}
		}
	}
	sort.SliceStable(cands, func(a, b int) bool { return abs64(cands[a].dt) < abs64(cands[b].dt) })
	for _, cd := range cands {
		if cd.o.paired || cd.i.paired {
			continue
		}
		cd.o.paired, cd.i.paired = true, true
		conn := Connection{Kind: stronger(kindOf(cd.o), kindOf(cd.i)), From: cd.o.node, To: cd.i.node, Start: cd.o.corr, SeenOn: "both", Confidence: "strong",
			Source: end(cd.o), Target: end(cd.i)}
		dt := cd.dt
		conn.Apart = &dt
		conn.Reasons = append(conn.Reasons, outWords(cd.o), inWords(cd.i))
		var corr []string
		for _, w := range []string{clockWords(cd.o.id), clockWords(cd.i.id)} {
			if w != "" {
				corr = append(corr, w)
			}
		}
		gap := fmtDur(time.Duration(abs64(dt)))
		apart := gap + " apart"
		if len(corr) > 0 {
			apart += " after correcting " + strings.Join(corr, " and ")
		}
		if abs64(dt) > int64(connStrong) {
			conn.Confidence = "possible"
			apart += fmt.Sprintf("; more than %s, so possibly a different connection, or a clock difference not stated", fmtDur(connStrong))
		}
		conn.Reasons = append(conn.Reasons, apart)
		switch {
		case cd.o.account != "" && cd.i.account != "" && sameAccount(cd.o.account, cd.i.account):
			conn.Account = cd.i.account
			conn.Reasons = append(conn.Reasons, "the same account at both ends: "+cd.i.account)
		case cd.o.account != "" && cd.i.account != "":
			conn.Account = cd.i.account
			conn.Confidence = "possible"
			conn.Reasons = append(conn.Reasons, fmt.Sprintf("different accounts at each end: %s on %s, %s on %s (other credentials can be given when connecting)",
				cd.o.account, label(cd.o.node), cd.i.account, label(cd.i.node)))
		default:
			conn.Account = cd.i.account + cd.o.account
		}
		conn.Reasons = append(conn.Reasons, details(cd.o)...)
		conn.Reasons = append(conn.Reasons, details(cd.i)...)
		rep.Connections = append(rep.Connections, conn)
	}
	for _, o := range outs {
		if o.paired || o.other == "" {
			continue
		}
		k := kindOf(o)
		if k == "" {
			continue // network connections alone, like network logons, only support
		}
		conn := Connection{Kind: k, From: o.node, To: o.other, Start: o.corr, Account: o.account, SeenOn: "source", Confidence: "one-end", Source: end(o)}
		conn.Reasons = append(conn.Reasons, outWords(o))
		switch {
		case !nodes[o.other].InCase:
			conn.Reasons = append(conn.Reasons, fmt.Sprintf("%s is not a host of this case", label(o.other)))
		case k == "rdp":
			conn.Reasons = append(conn.Reasons, fmt.Sprintf("%s has no matching logon within %s: the connection may have failed, or that host's logs for the time are missing or were not added", label(o.other), fmtDur(connWindow)))
		default:
			conn.Reasons = append(conn.Reasons, fmt.Sprintf("%s has no matching record within %s: share access is logged only when file share auditing is on, and service installs are in its System log, which may not have been added", label(o.other), fmtDur(connWindow)))
		}
		conn.Reasons = append(conn.Reasons, details(o)...)
		rep.Connections = append(rep.Connections, conn)
	}
	for _, i := range ins {
		if i.paired || i.other == "" {
			continue
		}
		k := kindOf(i)
		conn := Connection{Kind: k, From: i.other, To: i.node, Start: i.corr, Account: i.account, SeenOn: "target", Confidence: "one-end", Target: end(i)}
		conn.Reasons = append(conn.Reasons, inWords(i))
		switch n := nodes[i.other]; {
		case n.InCase && k == "cloud":
			conn.Reasons = append(conn.Reasons, fmt.Sprintf("the address is %s's: a sign-in leaves no record of its own on the computer, beyond its browser history or the program's logs", n.Label))
		case k == "cloud" && n.Kind == "address":
			conn.Reasons = append(conn.Reasons, fmt.Sprintf("%s is not an address stated or learned for a host of the case; state a host's public addresses on the Details tab to tie sign-ins to it", n.Label))
		case n.InCase && k == "ssh":
			conn.Reasons = append(conn.Reasons, fmt.Sprintf("%s has no record of connecting within %s: an SSH client keeps no log of its own, only the shell history of whoever ran it", n.Label, fmtDur(connWindow)))
		case n.InCase && k == "rdp":
			conn.Reasons = append(conn.Reasons, fmt.Sprintf("%s has no record of connecting within %s: its client log may have been cleared or not added, or another program was used", n.Label, fmtDur(connWindow)))
		case n.InCase:
			conn.Reasons = append(conn.Reasons, fmt.Sprintf("%s has no record of it within %s: the commands a computer runs are logged only with process auditing and command lines (Security 4688) or Sysmon, and a share opened in Explorer leaves no such record", n.Label, fmtDur(connWindow)))
		case n.Kind == "loopback":
			conn.Reasons = append(conn.Reasons, "it came from the host itself: "+n.Detail)
		default:
			conn.Reasons = append(conn.Reasons, fmt.Sprintf("%s is not a host of this case", n.Label))
		}
		conn.Reasons = append(conn.Reasons, details(i)...)
		rep.Connections = append(rep.Connections, conn)
	}
	// The registry's lists name computers connected to, without a time of
	// connection. Each supports the connections from its host to the one
	// it names; with none, it is shown alone, its time only the key's.
	type namedGroup struct {
		family, rec, other, why string
		id                      *store.HostIdentity
		events                  []store.ObservedEvent
	}
	groups := map[string]*namedGroup{}
	var gorder []string
	for _, e := range named {
		rec, hid := where(e)
		family := "smb"
		if strings.HasPrefix(e.Act, "rdp-") {
			family = "rdp"
		}
		for _, it := range e.Items {
			if it.Role != "target" || (it.Kind != "host" && it.Kind != "ip") {
				continue
			}
			other, why := resolve(store.ObservedEvent{Items: []store.Observable{it}}, "target", rec)
			if other == "" || other == rec {
				continue
			}
			k := family + "\x00" + rec + "\x00" + other
			g := groups[k]
			if g == nil {
				g = &namedGroup{family: family, rec: rec, other: other, why: why, id: hid}
				groups[k] = g
				gorder = append(gorder, k)
			}
			if len(g.events) == 0 || g.events[len(g.events)-1].EventID != e.EventID {
				g.events = append(g.events, e)
			}
		}
	}
	byID := map[int64]store.ObservedEvent{}
	for _, e := range evs {
		byID[e.EventID] = e
	}
	stamp := func(ts int64) string { return time.Unix(0, ts).UTC().Format("2006-01-02 15:04:05 UTC") }
	for _, k := range gorder {
		g := groups[k]
		// The recent list names every server at once: used only for one no
		// server-list key names.
		own := g.events[:0:0]
		for _, e := range g.events {
			if item(e, "via", "object") != "recent-list" {
				own = append(own, e)
			}
		}
		if len(own) > 0 {
			g.events = own
		}
		var evs []ConnEvent
		var says []string
		shares := map[string]bool{}
		for _, e := range g.events {
			evs = append(evs, ConnEvent{ID: e.EventID, TS: e.TSUTC, What: e.What})
			says = append(says, fmt.Sprintf("%s (event %d, the key last written %s)", e.What, e.EventID, stamp(e.TSUTC)))
			if sh := item(e, "share", "object"); sh != "" {
				shares[strings.ToUpper(sh[strings.LastIndexByte(sh, '\\')+1:])] = true
			}
		}
		// usesShare: a program started remotely is supported by a share
		// only when its own records involve that share.
		usesShare := func(cn *Connection) bool {
			for _, end := range []*ConnEnd{cn.Source, cn.Target} {
				if end == nil {
					continue
				}
				for _, ce := range end.Events {
					for _, it := range byID[ce.ID].Items {
						if it.Kind == "share" && shares[strings.ToUpper(it.Value[strings.LastIndexByte(it.Value, '\\')+1:])] {
							return true
						}
					}
				}
			}
			return false
		}
		matched := false
		for i := range rep.Connections {
			cn := &rep.Connections[i]
			if cn.From != g.rec || cn.To != g.other || (g.family == "rdp") != (cn.Kind == "rdp") {
				continue
			}
			if cn.Kind == "exec" && !usesShare(cn) {
				continue
			}
			matched = true
			cn.Named = append(cn.Named, evs...)
			cn.Reasons = append(cn.Reasons, fmt.Sprintf("%s's registry also names %s: %s", label(g.rec), label(g.other), strings.Join(says, "; ")))
		}
		if matched {
			continue
		}
		last := g.events[len(g.events)-1]
		acct := ""
		if g.family == "rdp" {
			acct = item(last, "account", "target")
		}
		conn := Connection{Kind: g.family, From: g.rec, To: g.other, Start: corrected(last.TSUTC, g.id), Account: acct, SeenOn: "source", Confidence: "one-end", Undated: true,
			Source: &ConnEnd{Node: g.rec, Start: last.TSUTC, Corrected: corrected(last.TSUTC, g.id), Account: acct, Events: evs}}
		if g.family == "rdp" {
			conn.Reasons = append(conn.Reasons, fmt.Sprintf("%s's registry names %s as a computer this account connected to by Remote Desktop: %s", label(g.rec), g.why, strings.Join(says, "; ")))
			conn.Reasons = append(conn.Reasons, "the time is only when the registry key was last written, which Windows does when a connection is made or its details saved; the connection may have been earlier, and there may have been several")
		} else {
			conn.Reasons = append(conn.Reasons, fmt.Sprintf("%s's registry names a share on %s that this account used: %s", label(g.rec), g.why, strings.Join(says, "; ")))
			conn.Reasons = append(conn.Reasons, "the time is only when the registry key was last written, usually when the share was first used; it may have been used before or after")
		}
		if nodes[g.other].InCase {
			conn.Reasons = append(conn.Reasons, fmt.Sprintf("no record of a connection between %s and %s was found in either host's logs", label(g.rec), label(g.other)))
		} else {
			conn.Reasons = append(conn.Reasons, fmt.Sprintf("%s is not a host of this case", label(g.other)))
		}
		rep.Connections = append(rep.Connections, conn)
	}

	rep.Connections = append(rep.Connections, c.deviceLinks(devices)...)
	items, err := s.ListEvidence()
	if err != nil {
		return nil, err
	}
	rep.Connections = append(rep.Connections, c.fileLinks(files, collectedFiles(items))...)

	// How long each Remote Desktop session lasted: its logoff, or failing
	// that its disconnection, on the computer connected to, tied to the
	// records that began it by the logon id, or by the session number and
	// the account.
	for i := range rep.Connections {
		cn := &rep.Connections[i]
		if cn.Kind != "rdp" || cn.Target == nil {
			continue
		}
		logons, sessions := map[string]bool{}, map[string]bool{}
		for _, ev := range cn.Target.Events {
			for _, it := range byID[ev.ID].Items {
				switch it.Kind {
				case "logon":
					logons[it.Value] = true
				case "session":
					sessions[it.Value] = true
				}
			}
		}
		if len(logons)+len(sessions) == 0 {
			continue
		}
		var matched []store.ObservedEvent
		var off, disc *store.ObservedEvent
		var hid *store.HostIdentity
		for j := range ends {
			e := ends[j]
			if e.TSUTC < cn.Target.Start {
				continue
			}
			node, h := where(e)
			if node != cn.Target.Node {
				continue
			}
			ok := logons[item(e, "logon", "subject")]
			if !ok && sessions[item(e, "session", "subject")] {
				a := item(e, "account", "target")
				ok = a != "" && cn.Target.Account != "" && sameAccount(a, cn.Target.Account)
			}
			if !ok {
				continue
			}
			if off != nil && e.TSUTC > off.TSUTC+int64(connCluster) {
				break // the records of the logoff are together; what follows is later
			}
			hid = h
			matched = append(matched, e)
			if item(e, "end", "object") == "logoff" {
				if off == nil {
					off = &ends[j]
				}
			} else if disc == nil {
				disc = &ends[j]
			}
		}
		if off == nil && disc == nil {
			continue
		}
		last := off
		cn.EndHow = "logged off"
		if last == nil {
			last, cn.EndHow = disc, "disconnected"
			// Only the records of the first disconnection.
			keep := matched[:0]
			for _, e := range matched {
				if e.TSUTC <= disc.TSUTC+int64(connCluster) {
					keep = append(keep, e)
				}
			}
			matched = keep
		}
		cn.Ended = corrected(last.TSUTC, hid)
		at := func(e *store.ObservedEvent) string {
			return fmt.Sprintf("%s by %s's clock, %s, event %d", time.Unix(0, e.TSUTC).UTC().Format("15:04:05"), label(cn.Target.Node), e.What, e.EventID)
		}
		lasted := fmtDur(time.Duration(last.TSUTC - cn.Target.Start))
		switch {
		case off != nil && disc != nil && disc.TSUTC <= off.TSUTC:
			cn.Reasons = append(cn.Reasons, fmt.Sprintf("the session lasted %s: disconnected at %s, and logged off at %s", lasted, at(disc), at(off)))
		case off != nil:
			cn.Reasons = append(cn.Reasons, fmt.Sprintf("the session lasted %s: logged off at %s", lasted, at(off)))
		default:
			cn.Reasons = append(cn.Reasons, fmt.Sprintf("the session was disconnected after %s, at %s; no logoff was found, so it may have been left open or reconnected later", lasted, at(disc)))
		}
		for _, e := range matched {
			cn.Target.Events = append(cn.Target.Events, ConnEvent{ID: e.EventID, TS: e.TSUTC, What: e.What})
		}
	}

	sort.SliceStable(rep.Connections, func(a, b int) bool {
		x, y := rep.Connections[a], rep.Connections[b]
		if x.Start != y.Start {
			return x.Start < y.Start
		}
		return x.From+x.To < y.From+y.To
	})

	edges := map[string]*ConnEdge{}
	var order []string
	used := map[string]bool{}
	for i := range rep.Connections {
		cn := &rep.Connections[i]
		for _, e := range []*ConnEnd{cn.Source, cn.Target} {
			if e != nil {
				for _, ev := range e.Events {
					cn.EventIDs = append(cn.EventIDs, ev.ID)
				}
			}
		}
		for _, ev := range cn.Named {
			cn.EventIDs = append(cn.EventIDs, ev.ID)
		}
		sort.Slice(cn.EventIDs, func(a, b int) bool { return cn.EventIDs[a] < cn.EventIDs[b] })
		used[cn.From], used[cn.To] = true, true
		k := cn.Kind + "\x00" + cn.From + "\x00" + cn.To
		ed := edges[k]
		if ed == nil {
			ed = &ConnEdge{From: cn.From, To: cn.To, Kind: cn.Kind, First: cn.Start, Last: cn.Start}
			edges[k] = ed
			order = append(order, k)
		}
		ed.Count++
		switch cn.Confidence {
		case "strong":
			ed.Strong++
		case "possible":
			ed.Possible++
		default:
			ed.OneEnd++
		}
		// A connection with no time at all (Start 0) gives the edge none.
		if cn.Start != 0 && (ed.First == 0 || cn.Start < ed.First) {
			ed.First = cn.Start
		}
		if cn.Start > ed.Last {
			ed.Last = cn.Start
		}
	}
	for _, k := range order {
		rep.Edges = append(rep.Edges, *edges[k])
	}
	var nodeIDs []string
	for id, n := range nodes {
		if n.InCase || used[id] {
			nodeIDs = append(nodeIDs, id)
		}
	}
	sort.Slice(nodeIDs, func(a, b int) bool {
		x, y := nodes[nodeIDs[a]], nodes[nodeIDs[b]]
		if x.InCase != y.InCase {
			return x.InCase
		}
		return x.Label < y.Label
	})
	for _, id := range nodeIDs {
		rep.Nodes = append(rep.Nodes, nodes[id])
	}

	rep.Leaves = c.leaves(rep.Connections, devices)

	for _, h := range ids {
		if w := clockWords(&h); w != "" {
			rep.Notes = append(rep.Notes, "Times of "+h.Name+" are corrected for "+w+".")
		}
	}
	rep.Notes = append(rep.Notes, c.notes...)
	if len(ids) == 0 {
		rep.Notes = append(rep.Notes, "No hosts are described in this case. Describe them on the Details tab, with their addresses and other names, so connections between them can be matched.")
	}
	if !ready {
		rep.Notes = append(rep.Notes, "Some evidence is still being read for connections; open this again shortly for the full picture.")
	}
	rep.Read = connRead
	rep.Rules = []string{
		fmt.Sprintf("Ends are paired when each names the other and they are within %s once stated clock differences are taken off; strongly when within %s and with the same account. A pair is consistent with one connection, not proof of it.", fmtDur(connWindow), fmtDur(connStrong)),
		"Records on the computer connected to that name no source (a service installed, a task made, a program WMI started) are tied to a network logon or share access within two minutes, by the same account where they name one.",
		"The registry's lists of computers and shares give no time of a connection: they support the connections between the same two computers, and stand alone, marked as having no time, where there is none.",
		"A USB storage device or a file on two hosts links them from the host that had it first, at its first record on the next.",
	}
	return rep, nil
}

func item(e store.ObservedEvent, kind, role string) string {
	for _, it := range e.Items {
		if it.Kind == kind && it.Role == role {
			return it.Value
		}
	}
	return ""
}

// leaves are the accounts each host's connections name, and the USB
// storage devices its SYSTEM hive records, for the graph to open a host
// into.
func (c *connCtx) leaves(conns []Connection, devices []store.ObservedEvent) []ConnLeaf {
	byKey := map[string]*ConnLeaf{}
	var order []string
	leaf := func(node, kind, key, label string, ts int64) *ConnLeaf {
		k := node + "\x00" + kind + "\x00" + key
		l := byKey[k]
		if l == nil {
			l = &ConnLeaf{Node: node, Kind: kind, Label: label, First: ts, Last: ts, Events: []ConnEvent{}}
			byKey[k] = l
			order = append(order, k)
		}
		if ts < l.First {
			l.First = ts
		}
		if ts > l.Last {
			l.Last = ts
		}
		return l
	}
	acct := func(a string) string { return strings.ToLower(a) }
	for _, cn := range conns {
		if cn.Undated {
			continue
		}
		if e := cn.Target; e != nil && e.Account != "" && strings.HasPrefix(e.Node, "host:") {
			l := leaf(e.Node, "account", acct(e.Account), e.Account, cn.Start)
			l.In++
			l.Events = append(l.Events, e.Events...)
		}
		if e := cn.Source; e != nil && e.Account != "" && strings.HasPrefix(e.Node, "host:") {
			l := leaf(e.Node, "account", acct(e.Account), e.Account, cn.Start)
			l.Out++
			l.Events = append(l.Events, e.Events...)
		}
	}
	volumes := map[*ConnLeaf][]string{}
	for _, e := range devices {
		h := c.hostByName(e.Host)
		if h == "" {
			continue // not a host of the case: there is no node to open
		}
		serial := item(e, "serial", "object")
		ts := e.TSUTC
		if hi := c.hosts[strings.ToUpper(h)]; hi != nil {
			ts -= int64(hi.Clock)
		}
		l := leaf(hostNode(h), "device", strings.ToUpper(serial), item(e, "device", "object"), ts)
		if v := item(e, "volume", "object"); v != "" {
			volumes[l] = append(volumes[l], v)
		}
		l.Detail = "serial " + serial
		// The friendly name from the key reads better than the vendor and
		// product.
		if strings.Contains(e.What, "key last written") && item(e, "volume", "object") == "" {
			l.Label = item(e, "device", "object")
		}
		l.Events = append(l.Events, ConnEvent{ID: e.EventID, TS: e.TSUTC, What: e.What})
	}
	for l, vs := range volumes {
		sort.Strings(vs)
		vs = compactSorted(vs)
		l.Detail += ", volume " + strings.Join(vs, ", ")
	}
	out := make([]ConnLeaf, 0, len(order))
	for _, k := range order {
		l := byKey[k]
		sort.SliceStable(l.Events, func(a, b int) bool { return l.Events[a].TS < l.Events[b].TS })
		out = append(out, *l)
	}
	sort.SliceStable(out, func(a, b int) bool {
		x, y := out[a], out[b]
		if x.Node != y.Node {
			return x.Node < y.Node
		}
		if x.Kind != y.Kind {
			return x.Kind < y.Kind
		}
		return x.First < y.First
	})
	return out
}

// deviceLinks are USB storage devices recorded on more than one host of
// the case, by serial: a link from the host that had it first to the next,
// at the time it first arrived there. A serial Windows made up (its second
// character "&") belongs to one computer and is never matched.
func (c *connCtx) deviceLinks(devices []store.ObservedEvent) []Connection {
	type onHost struct {
		node, name  string
		id          *store.HostIdentity
		first, last int64 // corrected
		raw         int64 // the first, as the host's clock had it
		events      []ConnEvent
	}
	bySerial := map[string]map[string]*onHost{}
	var serials []string
	labels := map[string]string{}
	sources := map[string]map[string]bool{}
	phone := map[string]bool{}
	for _, e := range devices {
		h := c.hostByName(e.Host)
		serial := item(e, "serial", "object")
		if h == "" || len(serial) < 3 || serial[1] == '&' {
			continue
		}
		k := strings.ToUpper(serial)
		if bySerial[k] == nil {
			bySerial[k] = map[string]*onHost{}
			serials = append(serials, k)
		}
		node := hostNode(h)
		o := bySerial[k][node]
		if o == nil {
			o = &onHost{node: node, name: h, id: c.hosts[strings.ToUpper(h)], first: math.MaxInt64, last: math.MinInt64}
			bySerial[k][node] = o
		}
		o.events = append(o.events, ConnEvent{ID: e.EventID, TS: e.TSUTC, What: e.What})
		if sources[k] == nil {
			sources[k] = map[string]bool{}
		}
		if strings.HasPrefix(e.What, "Phone or camera") {
			phone[k] = true
		}
		if item(e, "volume", "object") != "" {
			sources[k]["the SOFTWARE hive"] = true
		} else if strings.Contains(e.What, "Partition/Diagnostic") {
			sources[k]["the Partition/Diagnostic log"] = true
		} else {
			sources[k]["the SYSTEM hive"] = true
		}
		keyWrite := strings.Contains(e.What, "key last written")
		volume := item(e, "volume", "object")
		if volume == "" && (keyWrite || strings.Contains(e.What, "Partition/Diagnostic") && !strings.HasPrefix(item(e, "device", "object"), "VID_")) {
			labels[k] = item(e, "device", "object")
		} else if labels[k] == "" {
			labels[k] = item(e, "device", "object")
		}
		// A key's last write is not when the device was there: only the
		// times Windows keeps for the device date it.
		if !keyWrite {
			ts := e.TSUTC
			if o.id != nil {
				ts -= int64(o.id.Clock)
			}
			if ts < o.first {
				o.first, o.raw = ts, e.TSUTC
			}
			if ts > o.last {
				o.last = ts
			}
		}
	}
	var out []Connection
	for _, k := range serials {
		var hosts []*onHost
		for _, o := range bySerial[k] {
			if o.first != math.MaxInt64 {
				hosts = append(hosts, o)
			}
		}
		if len(hosts) < 2 {
			continue
		}
		sort.Slice(hosts, func(a, b int) bool { return hosts[a].first < hosts[b].first })
		when := func(o *onHost) string {
			f := time.Unix(0, o.first).UTC().Format("2006-01-02 15:04:05")
			if o.last == o.first {
				return fmt.Sprintf("on %s at %s", o.name, f)
			}
			return fmt.Sprintf("on %s from %s to %s", o.name, f, time.Unix(0, o.last).UTC().Format("2006-01-02 15:04:05"))
		}
		end := func(o *onHost) *ConnEnd {
			evs := append([]ConnEvent(nil), o.events...)
			sort.SliceStable(evs, func(a, b int) bool { return evs[a].TS < evs[b].TS })
			return &ConnEnd{Node: o.node, Start: o.raw, Corrected: o.first, Events: evs}
		}
		for i := 0; i+1 < len(hosts); i++ {
			a, b := hosts[i], hosts[i+1]
			what := "USB storage device"
			if phone[k] {
				what = "phone or camera"
			}
			reasons := []string{
				fmt.Sprintf("the same %s, %s (serial %s), is recorded on both computers (read from %s)", what, labels[k], k, joinSet(sources[k])),
				fmt.Sprintf("%s; %s (UTC, each host's stated clock difference taken off)", when(a), when(b)),
			}
			if b.first <= a.last {
				reasons = append(reasons, fmt.Sprintf("its times on the two overlap: it was plugged into %s before it was last connected to %s, so it went between them more than once", b.name, a.name))
			} else {
				reasons = append(reasons, fmt.Sprintf("it was first connected to %s after it was last connected to %s", b.name, a.name))
			}
			reasons = append(reasons, "a serial shows the same device, not who carried it or what was copied")
			out = append(out, Connection{Kind: "usb", From: a.node, To: b.node, Start: b.first, SeenOn: "both", Confidence: "strong",
				Source: end(a), Target: end(b), Reasons: reasons})
		}
	}
	return out
}

// compactSorted drops repeats from a sorted list.
func compactSorted(s []string) []string {
	out := s[:0]
	for i, x := range s {
		if i == 0 || x != s[i-1] {
			out = append(out, x)
		}
	}
	return out
}

// joinSet is a set's members in order, joined with "and".
func joinSet(m map[string]bool) string {
	var l []string
	for k := range m {
		l = append(l, k)
	}
	sort.Strings(l)
	return strings.Join(l, " and ")
}

// commonPlace says whether a file is where every Windows computer has its
// own copy: under Windows (but not its Temp), Program Files or
// ProgramData\Microsoft. The same hash there on two hosts is the same
// Windows or the same program installed, not a file moved.
func commonPlace(p string) bool {
	p = strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	p = strings.TrimPrefix(p, `\\?\`)
	if len(p) > 1 && p[1] == ':' {
		p = p[2:]
	}
	for _, pre := range []string{`%systemroot%\`, `\systemroot\`, `%windir%\`, `system32\`} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	if strings.HasPrefix(p, `\windows\`) {
		return !strings.HasPrefix(p, `\windows\temp\`)
	}
	for _, pre := range []string{`\program files\`, `\program files (x86)\`, `\programdata\microsoft\`} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// collectedFile is an evidence item of the case that is a file a person
// or a program might carry from one computer to another, with the host
// its submission is from.
type collectedFile struct {
	ID           int64
	Host, Origin string
	SHA1, SHA256 string
}

// collectedKinds are the kinds of evidence item that may be the same file
// on two hosts. Logs, hives, databases and images are each a computer's
// own: the same copy from two hosts is the same evidence added twice.
var collectedKinds = map[string]bool{"pe-executable": true, "elf-executable": true, "pdf": true, "ole-compound-file": true,
	"zip-archive": true, "7z-archive": true, "gzip": true, "tar-archive": true, "picture": true, "windows-shortcut": true,
	"text": true, "text-utf16": true, "unknown": true}

// collectedFiles are the case's items of those kinds that came from a
// host and are not excluded.
func collectedFiles(items []store.Evidence) []collectedFile {
	var out []collectedFile
	for _, e := range items {
		if !collectedKinds[e.Kind] || e.Excluded || e.Assigned == nil || e.Assigned.HostName == "" || e.Size == 0 {
			continue
		}
		if base(e.Name) == "desktop.ini" {
			continue
		}
		origin := e.Origin
		if origin == "" {
			origin = e.Name
		}
		out = append(out, collectedFile{ID: e.ID, Host: e.Assigned.HostName, Origin: origin,
			SHA1: hexLower(e.SHA1, 40), SHA256: hexLower(e.SHA256, 64)})
	}
	return out
}

// collectedCommon is commonPlace for an item's origin, which may begin
// with the image or archive it came out of.
func collectedCommon(origin string) bool {
	p := strings.ToLower(strings.ReplaceAll(origin, "/", `\`))
	for _, in := range []string{`\windows\`, `\program files\`, `\program files (x86)\`, `\programdata\microsoft\`} {
		if i := strings.Index(p, in); i >= 0 {
			return commonPlace(p[i:])
		}
	}
	return false
}

// base is a path's file name, in lower case.
func base(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		p = p[i+1:]
	}
	return strings.ToLower(p)
}

func hexLower(h string, n int) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if len(h) != n {
		return ""
	}
	return h
}

// fileLinks are files with the same hash on more than one host of the
// case: a link from the host that had it first to the next, at its first
// record there. The hashes one record gives (a SHA-1 and a SHA-256) are
// of one file, so a file is matched on either. Files that are only ever
// in a common place (commonPlace) are left out, unless Defender detected
// them.
func (c *connCtx) fileLinks(files []store.ObservedEvent, collected []collectedFile) []Connection {
	// Union the hashes of each record into files.
	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		if parent[x] == "" || parent[x] == x {
			parent[x] = x
			return x
		}
		r := find(parent[x])
		parent[x] = r
		return r
	}
	hashesOf := func(e store.ObservedEvent) []string {
		var hs []string
		for _, it := range e.Items {
			if it.Kind == "hash" {
				hs = append(hs, it.Value)
			}
		}
		return hs
	}
	collectedHashes := func(x collectedFile) []string {
		var hs []string
		if x.SHA1 != "" {
			hs = append(hs, "sha1:"+x.SHA1)
		}
		if x.SHA256 != "" {
			hs = append(hs, "sha256:"+x.SHA256)
		}
		return hs
	}
	var all [][]string
	for _, e := range files {
		all = append(all, hashesOf(e))
	}
	for _, x := range collected {
		all = append(all, collectedHashes(x))
	}
	for _, hs := range all {
		for _, h := range hs {
			find(h)
		}
		for i := 1; i < len(hs); i++ {
			a, b := find(hs[0]), find(hs[i])
			if a != b {
				if b < a {
					a, b = b, a
				}
				parent[b] = a
			}
		}
	}
	type onHost struct {
		node, name  string
		first, last int64 // corrected
		raw         int64
		paths       []string
		events      []ConnEvent
		amcache     bool
		items       []string // evidence items of the case with this content
		itemNames   []string
	}
	type file struct {
		hashes map[string]bool
		hosts  map[string]*onHost
		odd    bool // some copy is not in a common place
	}
	byFile := map[string]*file{}
	var order []string
	for _, e := range files {
		hs := hashesOf(e)
		h := c.hostByName(e.Host)
		if len(hs) == 0 || h == "" {
			continue
		}
		k := find(hs[0])
		f := byFile[k]
		if f == nil {
			f = &file{hashes: map[string]bool{}, hosts: map[string]*onHost{}}
			byFile[k] = f
			order = append(order, k)
		}
		for _, x := range hs {
			f.hashes[x] = true
		}
		node := hostNode(h)
		o := f.hosts[node]
		if o == nil {
			o = &onHost{node: node, name: h, first: math.MaxInt64, last: math.MinInt64}
			f.hosts[node] = o
		}
		ts := e.TSUTC
		if id := c.hosts[strings.ToUpper(h)]; id != nil {
			ts -= int64(id.Clock)
		}
		if ts < o.first {
			o.first, o.raw = ts, e.TSUTC
		}
		if ts > o.last {
			o.last = ts
		}
		path := item(e, "file", "object")
		// A file Defender detected is worth showing wherever it was.
		if !commonPlace(path) || strings.Contains(e.What, "Defender") {
			f.odd = true
		}
		seen := false
		for _, x := range o.paths {
			if strings.EqualFold(x, path) {
				seen = true
			}
		}
		if !seen {
			o.paths = append(o.paths, path)
		}
		if strings.Contains(e.What, "Amcache") {
			o.amcache = true
		}
		o.events = append(o.events, ConnEvent{ID: e.EventID, TS: e.TSUTC, What: e.What})
	}
	// The case's own evidence items with the same content, collected from
	// a host: the file itself, with no time of its own.
	for _, x := range collected {
		hs := collectedHashes(x)
		h := c.hostByName(x.Host)
		if len(hs) == 0 || h == "" {
			continue
		}
		k := find(hs[0])
		f := byFile[k]
		if f == nil {
			f = &file{hashes: map[string]bool{}, hosts: map[string]*onHost{}}
			byFile[k] = f
			order = append(order, k)
		}
		for _, v := range hs {
			f.hashes[v] = true
		}
		node := hostNode(h)
		o := f.hosts[node]
		if o == nil {
			o = &onHost{node: node, name: h, first: math.MaxInt64, last: math.MinInt64}
			f.hosts[node] = o
		}
		if !collectedCommon(x.Origin) {
			f.odd = true
		}
		o.items = append(o.items, fmt.Sprintf("item %d (%s)", x.ID, x.Origin))
		o.itemNames = append(o.itemNames, x.Origin)
	}
	var out []Connection
	for _, k := range order {
		f := byFile[k]
		if len(f.hosts) < 2 || !f.odd {
			continue
		}
		var hosts []*onHost
		for _, o := range f.hosts {
			hosts = append(hosts, o)
		}
		sort.Slice(hosts, func(a, b int) bool {
			if hosts[a].first != hosts[b].first {
				return hosts[a].first < hosts[b].first
			}
			return hosts[a].node < hosts[b].node
		})
		var hs []string
		for x := range f.hashes {
			hs = append(hs, strings.Replace(strings.ToUpper(x[:strings.IndexByte(x, ':')])+" "+x[strings.IndexByte(x, ':')+1:], "SHA", "SHA-", 1))
		}
		sort.Strings(hs)
		where := func(o *onHost) string {
			var w []string
			if len(o.paths) > 0 {
				w = append(w, fmt.Sprintf("as %s, first recorded %s", strings.Join(o.paths, ", "), time.Unix(0, o.first).UTC().Format("2006-01-02 15:04:05")))
			}
			if len(o.items) > 0 {
				w = append(w, "collected as "+strings.Join(o.items, ", "))
			}
			return "on " + o.name + " " + strings.Join(w, "; and ")
		}
		end := func(o *onHost) *ConnEnd {
			evs := append([]ConnEvent(nil), o.events...)
			sort.SliceStable(evs, func(a, b int) bool { return evs[a].TS < evs[b].TS })
			return &ConnEnd{Node: o.node, Start: o.raw, Corrected: o.first, Events: evs}
		}
		for i := 0; i+1 < len(hosts); i++ {
			a, b := hosts[i], hosts[i+1]
			reasons := []string{
				"the same file, by its " + strings.Join(hs, " and ") + ", is on both computers",
				where(a) + "; " + where(b) + " (UTC, each host's stated clock difference taken off)",
			}
			names := map[string]bool{}
			for _, o := range []*onHost{a, b} {
				for _, p := range append(append([]string(nil), o.paths...), o.itemNames...) {
					names[base(p)] = true
				}
			}
			if len(names) > 1 {
				reasons = append(reasons, "its name is not the same on both: it was renamed, or saved under another name")
			}
			if a.amcache || b.amcache {
				reasons = append(reasons, "Amcache's SHA-1 covers only a file's first 31.4 MB, and its time is when its key was last written, not when the file arrived")
			}
			reasons = append(reasons, "a hash shows the same content, not how it went from one computer to the other")
			conn := Connection{Kind: "file", From: a.node, To: b.node, Start: b.first, SeenOn: "both", Confidence: "strong",
				Source: end(a), Target: end(b), Reasons: reasons}
			if b.first == math.MaxInt64 {
				// b has the file only as collected evidence: no time, and
				// no way to say which way it went.
				conn.Undated = true
				conn.Target = &ConnEnd{Node: b.node, Events: []ConnEvent{}}
				if a.first == math.MaxInt64 {
					conn.Start = 0
					conn.NoTime = "the file was collected from both, and that gives no time"
					conn.Source = &ConnEnd{Node: a.node, Events: []ConnEvent{}}
				} else {
					conn.Start = a.first
					conn.NoTime = "the file was collected from " + b.name + ", and that gives no time"
				}
				conn.Reasons = append(conn.Reasons, "it is drawn from the host with a record of it, or else by name: which way it went is not known")
			}
			out = append(out, conn)
		}
	}
	return out
}

func isLoopback(ip string) bool {
	return strings.HasPrefix(ip, "127.") || ip == "::1"
}

func sameAccount(a, b string) bool {
	user := func(s string) string {
		if i := strings.LastIndexByte(s, '\\'); i >= 0 {
			s = s[i+1:]
		}
		if i := strings.IndexByte(s, '@'); i > 0 {
			s = s[:i]
		}
		return strings.ToLower(s)
	}
	return user(a) == user(b)
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

// fmtDur writes a duration as people say it: "2 seconds", "3 minutes 10 seconds".
func fmtDur(d time.Duration) string {
	d = d.Round(time.Second)
	if d < time.Second {
		return "under a second"
	}
	h, m, s := int(d/time.Hour), int(d%time.Hour/time.Minute), int(d%time.Minute/time.Second)
	var parts []string
	unit := func(n int, w string) {
		if n == 1 {
			parts = append(parts, "1 "+w)
		} else if n > 1 {
			parts = append(parts, fmt.Sprintf("%d %ss", n, w))
		}
	}
	unit(h, "hour")
	unit(m, "minute")
	unit(s, "second")
	return strings.Join(parts, " ")
}

// WriteConnectionsText writes the connections as plain text, one per
// paragraph, in time order.
func WriteConnectionsText(w io.Writer, r *ConnectionsReport) error {
	label := map[string]string{}
	for _, n := range r.Nodes {
		label[n.ID] = n.Label
	}
	ts := func(ns int64) string { return time.Unix(0, ns).UTC().Format("2006-01-02 15:04:05") }
	fmt.Fprintf(w, "Connections between hosts: %d (from %d events)\n", len(r.Connections), r.Events)
	for _, c := range r.Connections {
		seen := map[string]string{"both": "both ends", "source": "the connecting end only", "target": "the end connected to only"}[c.SeenOn]
		when := ts(c.Start) + " UTC"
		if c.NoTime != "" {
			when = "no time (" + c.NoTime + ")"
		} else if c.Undated {
			when = "no time (a registry key written " + when + ")"
		}
		fmt.Fprintf(w, "\n%s  %s -> %s  %s", when, label[c.From], label[c.To], ConnKindWords[c.Kind])
		if c.Account != "" {
			fmt.Fprintf(w, "  %s", c.Account)
		}
		if c.EndHow != "" {
			fmt.Fprintf(w, "  (%s %s UTC)", c.EndHow, ts(c.Ended))
		}
		fmt.Fprintf(w, "\n  %s, seen at %s; events %s\n", c.Confidence, seen, joinIDs(c.EventIDs))
		for _, why := range c.Reasons {
			fmt.Fprintf(w, "  - %s\n", why)
		}
	}
	if len(r.Notes) > 0 {
		fmt.Fprintln(w, "\nNotes:")
		for _, n := range r.Notes {
			if _, err := fmt.Fprintf(w, "  - %s\n", n); err != nil {
				return err
			}
		}
	}
	fmt.Fprintln(w, "\nRead:")
	for _, x := range r.Read {
		if !x.Done {
			fmt.Fprintf(w, "  [ ] %s: not read yet (%s)\n", x.What, x.Why)
			continue
		}
		fmt.Fprintf(w, "  [x] %s\n", x.What)
		for _, end := range []struct {
			label string
			list  []string
		}{{"connecting", x.Connecting}, {"connected to", x.ConnectedTo}, {"", x.Either}} {
			if len(end.list) == 0 {
				continue
			}
			if end.label != "" {
				fmt.Fprintf(w, "      %s: %s\n", end.label, strings.Join(end.list, "; "))
			} else {
				fmt.Fprintf(w, "      %s\n", strings.Join(end.list, "; "))
			}
		}
		if x.Why != "" {
			fmt.Fprintf(w, "      (%s)\n", x.Why)
		}
	}
	fmt.Fprintln(w, "\nHow ends are paired:")
	for _, x := range r.Rules {
		if _, err := fmt.Fprintf(w, "  - %s\n", x); err != nil {
			return err
		}
	}
	return nil
}

func joinIDs(ids []int64) string {
	var b strings.Builder
	for i, id := range ids {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprint(&b, id)
	}
	return b.String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// ConnKindWords names each kind of connection.
var ConnKindWords = map[string]string{"rdp": "Remote Desktop", "ssh": "SSH or remote terminal", "smb": "File share", "exec": "Program started remotely", "usb": "The same USB device", "file": "The same file", "cloud": "Cloud sign-in"}
