package ingest

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/DanDreadless/atropos/internal/detect"
	"github.com/DanDreadless/atropos/internal/imagefs"
	"github.com/DanDreadless/atropos/internal/parsers"
	"github.com/DanDreadless/atropos/internal/store"
)

// Disk and disc images are not unpacked on arrival: one can hold a million
// files, nearly all of them irrelevant. Instead the examiner browses the
// image and chooses what goes on the timeline, or asks for the standard set
// of Windows artefacts. Whatever is chosen is copied out, hashed and
// registered as child evidence of the image, exactly like a member of a zip,
// and then parsed in the ordinary way.
//
// Reading a file system out of an image is parsing hostile input, so it is
// done by the same isolated worker as every other parser.

// Browsable reports whether evidence of this kind can be looked inside.
func Browsable(kind string) bool {
	return kind == detect.ISO || kind == detect.MBRDisk || kind == detect.NTFSVolume || kind == detect.FATVolume || kind == detect.ExtVolume || kind == detect.XFSVolume || kind == detect.BtrfsVolume || kind == detect.HFSVolume || kind == detect.APFSContainer || kind == detect.DMG || kind == detect.Thumbcache || kind == detect.EWF ||
		kind == detect.VHD || kind == detect.VHDX || kind == detect.VMDK || kind == detect.VMDKDescriptor
}

// segments returns the vault copies of the other files in the case that may
// be segments of the same split image as e. An E01 image usually arrives as
// several files; they are matched by the identifier inside them, by the
// reader, so every E01 file in the case is offered.
//
// A registry hive is offered every transaction log in the case in the same
// way: the logs say by their contents which hive they belong to.
func (in *Ingester) segments(e *store.Evidence) []string {
	// A differencing virtual disk is offered every disk image in the case:
	// its parent may be a fixed VHD, which looks like a raw disk or volume.
	var want []string
	switch e.Kind {
	case detect.EWF:
		want = []string{detect.EWF}
	case detect.Registry:
		want = []string{detect.RegistryLog}
	case detect.SQLite:
		// A database is offered every write-ahead log; its pages say which fits.
		want = []string{detect.SQLiteWAL}
	case detect.ODL:
		// A OneDrive log is offered every keystore; the key that decrypts it fits.
		want = []string{detect.ODLKeystore}
	case detect.VHD, detect.VHDX:
		want = []string{detect.VHD, detect.VHDX, detect.MBRDisk, detect.NTFSVolume, detect.FATVolume, detect.ExtVolume, detect.XFSVolume, detect.BtrfsVolume, detect.HFSVolume, detect.APFSContainer}
	case detect.VMDKDescriptor:
		// Its extents, by the names it gives them, then its parent's files
		// if it records changes to a parent (found by CID).
		d, _ := in.vmdkDescriptor(e)
		return append(in.vmdkExtents(e), in.vmdkParents(e, d)...)
	case detect.VMDK:
		// A monolithic disk of changes: its parent's files.
		d, _ := in.vmdkDescriptor(e)
		return in.vmdkParents(e, d)
	default:
		return nil
	}
	all, err := in.S.ListEvidence()
	if err != nil {
		return nil
	}
	var out []string
	for _, o := range all {
		if slices.Contains(want, o.Kind) && o.ID != e.ID && o.SHA256 != e.SHA256 && o.DuplicateOf == nil {
			out = append(out, in.V.Path(o.SHA256))
		}
	}
	return out
}

// DefaultMaxExtract bounds how many files one extraction may copy out.
const DefaultMaxExtract = 50000

// triagePatterns are the Windows artefacts worth having from any system
// volume, as paths from the root of the volume. A single star matches within
// one name; a double star matches any depth of directories.
var triagePatterns = []string{
	"$MFT",
	"$LogFile",
	"$Extend/$UsnJrnl:$J",
	"Windows/System32/config/SYSTEM",
	"Windows/System32/config/SOFTWARE",
	"Windows/System32/config/SAM",
	"Windows/System32/config/SECURITY",
	"Windows/System32/config/SYSTEM.LOG*",
	"Windows/System32/config/SOFTWARE.LOG*",
	"Windows/System32/config/SAM.LOG*",
	"Windows/System32/config/SECURITY.LOG*",
	"Windows/System32/winevt/Logs/*.evtx",
	"Windows/Prefetch/*.pf",
	"Windows/AppCompat/Programs/Amcache.hve",
	"Windows/AppCompat/Programs/Amcache.hve.LOG*",
	"Windows/System32/Tasks/**",
	"Windows/System32/sru/SRUDB.dat",
	"ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb",
	"ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.db",
	"ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.db-wal",
	"Windows/System32/wbem/Repository/OBJECTS.DATA",
	"Windows/System32/LogFiles/Firewall/*.log",
	"Users/*/NTUSER.DAT",
	"Users/*/NTUSER.DAT.LOG*",
	"Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat",
	"Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat.LOG*",
	"Users/*/AppData/Roaming/Microsoft/Windows/Recent/**",
	"Users/*/AppData/Local/Microsoft/Windows/Explorer/thumbcache_*.db",
	"Users/*/AppData/Local/Microsoft/OneDrive/settings/*/SyncEngineDatabase.db",
	"Users/*/AppData/Local/Microsoft/OneDrive/settings/*/SyncEngineDatabase.db-wal",
	"Users/*/AppData/Local/Microsoft/OneDrive/settings/*/SafeDelete.db",
	"Users/*/AppData/Local/Microsoft/OneDrive/settings/*/SafeDelete.db-wal",
	"Users/*/AppData/Local/Microsoft/OneDrive/logs/**",
	"Users/*/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
	"Users/*/Documents/PowerShell_transcript.*.txt",
	"ProgramData/Microsoft/Windows Defender/Support/MPLog-*.log",
	"ProgramData/Microsoft/Windows Defender/Scans/History/Service/DetectionHistory/*/*",
	"Users/*/AppData/Local/Google/Chrome/User Data/*/History",
	"Users/*/AppData/Local/Microsoft/Edge/User Data/*/History",
	"Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/places.sqlite",
	"Users/*/AppData/Local/Google/Chrome/User Data/*/Network/Cookies",
	"Users/*/AppData/Local/Google/Chrome/User Data/*/Web Data",
	"Users/*/AppData/Local/Google/Chrome/User Data/*/Login Data",
	"Users/*/AppData/Local/Google/Chrome/User Data/*/Shortcuts",
	"Users/*/AppData/Local/Google/Chrome/User Data/*/Favicons",
	"Users/*/AppData/Local/Google/Chrome/User Data/*/Top Sites",
	"Users/*/AppData/Local/Google/Chrome/User Data/*/Network Action Predictor",
	"Users/*/AppData/Local/Google/Chrome/User Data/*/Bookmarks",
	"Users/*/AppData/Local/Google/Chrome/User Data/*/Preferences",
	"Users/*/AppData/Local/Google/Chrome/User Data/*/Secure Preferences",
	"Users/*/AppData/Local/Microsoft/Edge/User Data/*/Network/Cookies",
	"Users/*/AppData/Local/Microsoft/Edge/User Data/*/Web Data",
	"Users/*/AppData/Local/Microsoft/Edge/User Data/*/Login Data",
	"Users/*/AppData/Local/Microsoft/Edge/User Data/*/Shortcuts",
	"Users/*/AppData/Local/Microsoft/Edge/User Data/*/Favicons",
	"Users/*/AppData/Local/Microsoft/Edge/User Data/*/Top Sites",
	"Users/*/AppData/Local/Microsoft/Edge/User Data/*/Network Action Predictor",
	"Users/*/AppData/Local/Microsoft/Edge/User Data/*/Bookmarks",
	"Users/*/AppData/Local/Microsoft/Edge/User Data/*/Preferences",
	"Users/*/AppData/Local/Microsoft/Edge/User Data/*/Secure Preferences",
	"Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/cookies.sqlite",
	// Open and recently closed tabs, and the write-ahead logs that hold a
	// running browser's newest database rows.
	"Users/*/AppData/Local/Google/Chrome/User Data/*/Sessions/*",
	"Users/*/AppData/Local/Microsoft/Edge/User Data/*/Sessions/*",
	"Users/*/AppData/Local/Google/Chrome/User Data/*/*-wal",
	"Users/*/AppData/Local/Google/Chrome/User Data/*/Network/*-wal",
	"Users/*/AppData/Local/Microsoft/Edge/User Data/*/*-wal",
	"Users/*/AppData/Local/Microsoft/Edge/User Data/*/Network/*-wal",
	"Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/*.sqlite-wal",
	"Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/formhistory.sqlite",
	"Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/extensions.json",
	"Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/sessionstore.jsonlz4",
	"Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/sessionstore-backups/*.jsonlz4",
	"Users/*/AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalState/TabState/*.bin",
	"Users/*/AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalState/WindowState/*.bin",
	"Users/*/AppData/Roaming/Notepad++/session.xml",
	"Users/*/AppData/Roaming/Notepad++/config.xml",
	"Users/*/AppData/Roaming/Notepad++/backup/*",
	"Documents and Settings/*/NTUSER.DAT",
	"$Recycle.Bin/*/$I*",

	// Linux. Private keys (the host's in /etc/ssh, the users' in .ssh) are
	// not taken; shadow files lose their password hashes on the way out
	// (copyOut). The host name, time zone and system name are written into
	// one file of their own (linuxDetails).
	"var/log/**",
	"etc/passwd", "etc/passwd-", "etc/group", "etc/group-", "etc/shadow", "etc/shadow-",
	"etc/crontab", "etc/anacrontab", "etc/cron.d/*", "etc/cron.hourly/*", "etc/cron.daily/*", "etc/cron.weekly/*", "etc/cron.monthly/*",
	"etc/systemd/system/**", "etc/systemd/user/**",
	"etc/ssh/sshd_config", "etc/ssh/sshd_config.d/*", "etc/ssh/ssh_config", "etc/ssh/ssh_config.d/*",
	"etc/ld.so.preload", "etc/rc.local", "etc/sudoers", "etc/sudoers.d/*", "etc/hosts",
	"etc/profile", "etc/profile.d/*", "etc/bash.bashrc", "etc/zsh/zshrc",
	"var/spool/cron/**",
	"var/lib/dnf/history.sqlite", "var/lib/dnf/history.sqlite-wal", "var/lib/lastlog/lastlog2.db", "var/lib/wtmpdb/wtmp.db",
	"home/*/.*", "root/.*",
	"home/*/.ssh/authorized_keys*", "home/*/.ssh/known_hosts*", "home/*/.ssh/config", "home/*/.ssh/*.pub",
	"root/.ssh/authorized_keys*", "root/.ssh/known_hosts*", "root/.ssh/config", "root/.ssh/*.pub",
	"home/*/.config/systemd/user/**", "root/.config/systemd/user/**",
	"home/*/.mozilla/firefox/*/places.sqlite", "home/*/.mozilla/firefox/*/cookies.sqlite", "home/*/.mozilla/firefox/*/formhistory.sqlite",
	"home/*/.mozilla/firefox/*/*.sqlite-wal", "home/*/.mozilla/firefox/*/extensions.json",
	"home/*/.config/google-chrome/*/History", "home/*/.config/google-chrome/*/History-wal", "home/*/.config/google-chrome/*/Network/Cookies",
	"home/*/.config/chromium/*/History", "home/*/.config/chromium/*/History-wal", "home/*/.config/chromium/*/Network/Cookies",
	"home/*/.config/microsoft-edge/*/History", "home/*/.config/microsoft-edge/*/History-wal",

	// macOS. The account records in private/var/db/dslocal are not taken:
	// they hold the password hashes. /etc is private/etc on a Mac volume.
	".fseventsd/*",
	"private/var/log/system.log*", "private/var/log/install.log*", "private/var/log/wifi.log*",
	"private/var/db/application_usage.sqlite", "private/var/db/CoreDuet/Knowledge/knowledgeC.db*",
	"private/var/db/com.apple.backgroundtaskmanagement/*",
	"private/var/folders/*/*/0/com.apple.notificationcenter/db2/db*",
	"private/etc/hosts", "private/etc/sudoers", "private/etc/sudoers.d/*", "private/etc/ssh/sshd_config", "private/etc/ssh/sshd_config.d/*",
	"private/etc/zshrc", "private/etc/profile", "private/etc/bashrc", "private/var/at/tabs/*",
	"Library/LaunchAgents/*", "Library/LaunchDaemons/*", "Library/StartupItems/**",
	"Library/Receipts/InstallHistory.plist",
	"Library/Preferences/com.apple.loginwindow.plist", "Library/Preferences/SystemConfiguration/preferences.plist",
	"Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist", "Library/Preferences/com.apple.TimeMachine.plist",
	"Library/Application Support/com.apple.TCC/TCC.db*",
	"Users/*/.*", "var/root/.*",
	"Users/*/.ssh/authorized_keys*", "Users/*/.ssh/known_hosts*", "Users/*/.ssh/config", "Users/*/.ssh/*.pub",
	"Users/*/Library/LaunchAgents/*",
	"Users/*/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2*",
	"Users/*/Library/Preferences/com.apple.loginitems.plist", "Users/*/Library/Preferences/com.apple.recentitems.plist",
	"Users/*/Library/Application Support/com.apple.sharedfilelist/**",
	"Users/*/Library/Application Support/com.apple.backgroundtaskmanagementagent/*",
	"Users/*/Library/Application Support/com.apple.TCC/TCC.db*",
	"Users/*/Library/Application Support/Knowledge/knowledgeC.db*",
	"Users/*/Library/Group Containers/group.com.apple.usernoted/db2/db*",
	"Users/*/Library/Safari/History.db*", "Users/*/Library/Safari/Downloads.plist",
	"Users/*/Library/Application Support/Google/Chrome/*/History", "Users/*/Library/Application Support/Google/Chrome/*/History-wal",
	"Users/*/Library/Application Support/Google/Chrome/*/Network/Cookies",
	"Users/*/Library/Application Support/Microsoft Edge/*/History", "Users/*/Library/Application Support/Microsoft Edge/*/History-wal",
	"Users/*/Library/Application Support/Firefox/Profiles/*/places.sqlite", "Users/*/Library/Application Support/Firefox/Profiles/*/cookies.sqlite",
	"Users/*/Library/Application Support/Firefox/Profiles/*/*.sqlite-wal",
}

// notRegular reports whether a listed entry is a link, device, fifo or
// socket, which the standard artefacts pass over: there is nothing to copy.
func notRegular(e imagefs.Entry) bool {
	return strings.HasPrefix(e.Note, "symbolic link to ") || e.Note == "device" || e.Note == "fifo" || e.Note == "socket"
}

// matchTriage reports whether segs (lower case) is a complete match for a
// pattern, and whether it could become one by going deeper.
func matchTriage(pat, segs []string) (full, partial bool) {
	if len(pat) == 0 {
		return len(segs) == 0, false
	}
	if pat[0] == "**" {
		if len(segs) == 0 {
			return false, true
		}
		// The double star covers this name and may cover more.
		f1, _ := matchTriage(pat[1:], segs[1:])
		f2, _ := matchTriage(pat, segs[1:])
		return f1 || f2 || len(segs) == 1 && len(pat) == 1, true
	}
	if len(segs) == 0 {
		return false, true
	}
	if ok, _ := path.Match(pat[0], segs[0]); !ok {
		return false, false
	}
	return matchTriage(pat[1:], segs[1:])
}

type extractor struct {
	fs    imagefs.FS
	j     job
	s     sink
	files int
	bytes int64
	full  bool
	pats  [][]string
}

func (x *extractor) copyOut(inner string) {
	if x.full {
		return
	}
	if x.files >= x.j.MaxFiles {
		x.full = true
		x.s.warn(fmt.Sprintf("limit of %d files per extraction reached; the rest were not copied out", x.j.MaxFiles))
		return
	}
	r, size, err := x.fs.Open(inner)
	if err != nil {
		x.s.warn(fmt.Sprintf("%s: %v", inner, err))
		return
	}
	if x.bytes+size > x.j.MaxBytes {
		x.s.warn(fmt.Sprintf("%s (%d bytes) would exceed the extraction size limit and was not copied out", inner, size))
		return
	}
	tmp, err := os.CreateTemp(x.j.OutDir, "extract-*")
	if err != nil {
		x.s.warn(fmt.Sprintf("%s: %v", inner, err))
		return
	}
	n, cerr := io.Copy(tmp, io.LimitReader(r, size))
	if err := tmp.Close(); cerr == nil {
		cerr = err
	}
	if cerr != nil || n != size {
		os.Remove(tmp.Name())
		x.s.warn(fmt.Sprintf("%s: only %d of %d bytes could be read (%v); not copied out", inner, n, size, cerr))
		return
	}
	if n <= 8<<20 {
		// A shadow file, found by its contents, loses its password hashes
		// before it reaches the vault: Atropos keeps its dates only.
		if b, err := os.ReadFile(tmp.Name()); err == nil {
			if red, ok := parsers.ShadowRedact(b); ok {
				if err := os.WriteFile(tmp.Name(), red, 0o600); err != nil {
					os.Remove(tmp.Name())
					x.s.warn(fmt.Sprintf("%s: %v", inner, err))
					return
				}
				n, inner = int64(len(red)), inner+" (password hashes removed)"
			}
		}
	}
	x.files++
	x.bytes += n
	if err := x.s.file(tmp.Name(), inner); err != nil {
		x.s.warn(fmt.Sprintf("%s: %v", inner, err))
	}
}

// add copies out a file, or everything under a directory.
func (x *extractor) add(inner string, depth int) {
	if x.full || depth > 64 {
		return
	}
	list, err := x.fs.List(inner)
	if err != nil {
		x.copyOut(inner)
		// A file chosen on its own brings its mark of the web, if it has one.
		if !strings.Contains(path.Base(inner), ":") {
			if _, _, err := x.fs.Open(inner + ":" + zoneStream); err == nil {
				x.copyOut(inner + ":" + zoneStream)
			}
		}
		return
	}
	for _, e := range list {
		switch {
		case e.IsDir:
			x.add(e.Path, depth+1)
		case !strings.Contains(e.Name, ":"):
			x.copyOut(e.Path)
		case strings.HasSuffix(strings.ToLower(e.Name), ":"+strings.ToLower(zoneStream)):
			// Of a file's alternate streams, only the mark of the web is
			// taken along unasked: it says where the file came from. Any
			// other stream is copied out when chosen by name.
			x.copyOut(e.Path)
		}
	}
}

// zoneStream is the alternate data stream Windows attaches to a file that
// arrived from another security zone.
const zoneStream = "Zone.Identifier"

// triage walks only the directories that can lead to a wanted artefact.
func (x *extractor) triage(dir string, segs []string, depth int) {
	if x.full || depth > 32 {
		return
	}
	list, err := x.fs.List(dir)
	if err != nil {
		return
	}
	for _, e := range list {
		here := append(append([]string{}, segs...), strings.ToLower(e.Name))
		want, deeper := false, false
		for _, p := range x.pats {
			full, partial := matchTriage(p, here)
			want, deeper = want || full, deeper || partial
		}
		switch {
		case e.IsDir && deeper:
			x.triage(e.Path, here, depth+1)
		case !e.IsDir && want && !notRegular(e):
			x.copyOut(e.Path)
		}
	}
}

// linuxDetails writes the host name, time zone, system name and machine id
// of a Linux root into one file and copies that out: each is a single word
// or a link, which no reader could recognise on its own.
func (x *extractor) linuxDetails(root string) {
	if x.full {
		return
	}
	etc := strings.TrimSuffix(root, "/") + "/etc"
	list, err := x.fs.List(etc)
	if err != nil {
		return
	}
	entries := map[string]imagefs.Entry{}
	for _, e := range list {
		entries[e.Name] = e
	}
	if _, ok := entries["passwd"]; !ok {
		return // not the root of a Linux system
	}
	read := func(name string, max int64) string {
		e, ok := entries[name]
		if !ok || e.IsDir || notRegular(e) || e.Size > max {
			return ""
		}
		r, size, err := x.fs.Open(e.Path)
		if err != nil {
			return ""
		}
		b, _ := io.ReadAll(io.LimitReader(r, min(size, max)))
		return string(b)
	}
	firstLine := func(s string) string {
		s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
		return strings.TrimSpace(s)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\nvolume: %s\n", parsers.LinuxDetailsHeader, root)
	add := func(k, v string) {
		v = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return ' '
			}
			return r
		}, v)
		if v = strings.TrimSpace(v); v != "" {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	add("hostname", firstLine(read("hostname", 4096)))
	add("timezone", firstLine(read("timezone", 4096)))
	if e, ok := entries["localtime"]; ok {
		if strings.HasPrefix(e.Note, "symbolic link to ") {
			add("localtime", e.Note)
		} else if z := read("localtime", 1<<20); strings.HasPrefix(z, "TZif") {
			// The POSIX rule at the end of a version 2 or later zone file.
			z = strings.TrimSuffix(z, "\n")
			if i := strings.LastIndexByte(z, '\n'); i >= 0 && len(z)-i < 100 {
				add("localtime", "a copy of a zone file, whose rule is "+z[i+1:])
			}
		}
	}
	osr := read("os-release", 64<<10)
	if osr == "" {
		if r, size, err := x.fs.Open(strings.TrimSuffix(root, "/") + "/usr/lib/os-release"); err == nil && size <= 64<<10 {
			bb, _ := io.ReadAll(r)
			osr = string(bb)
		}
	}
	for _, l := range strings.Split(osr, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "PRETTY_NAME="); ok {
			add("os", strings.Trim(v, `"'`))
		}
	}
	add("machine-id", firstLine(read("machine-id", 4096)))
	tmp, err := os.CreateTemp(x.j.OutDir, "extract-*")
	if err != nil {
		return
	}
	_, werr := tmp.WriteString(b.String())
	if err := tmp.Close(); werr != nil || err != nil {
		os.Remove(tmp.Name())
		return
	}
	x.files++
	x.bytes += int64(b.Len())
	if err := x.s.file(tmp.Name(), etc+" (Linux system details written by Atropos)"); err != nil {
		x.s.warn(fmt.Sprintf("%s: %v", etc, err))
	}
}

// runImage is the image half of the worker: list a directory, or copy files out.
func runImage(j job, s sink) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("image reader panic: %v", r)
		}
	}()
	f, err := os.OpenFile(j.Path, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	var others []imagefs.EWFSegment
	for _, p := range j.Segments {
		if p == "" {
			// A VMDK descriptor's extent that is not in the case: its place
			// in the list stands for it.
			others = append(others, imagefs.EWFSegment{})
			continue
		}
		sf, err := os.OpenFile(p, os.O_RDONLY, 0)
		if err != nil {
			continue
		}
		defer sf.Close()
		if st, err := sf.Stat(); err == nil {
			others = append(others, imagefs.EWFSegment{R: sf, Size: st.Size()})
		}
	}
	if j.Op == "verify-ewf" {
		return verifyEWF(f, j.Size, others, s)
	}
	fs, err := imagefs.OpenSet(f, j.Size, others)
	if err != nil {
		return err
	}
	defer fs.Close()
	if j.Op == "browse" {
		list, err := fs.List(j.Inner)
		if err != nil {
			return err
		}
		s.listing(fs.Describe(), list)
		return nil
	}
	x := &extractor{fs: fs, j: j, s: s}
	if j.Triage {
		for _, p := range triagePatterns {
			x.pats = append(x.pats, strings.Split(strings.ToLower(p), "/"))
		}
		// A partitioned disk, or an APFS container, has its volumes one
		// level down.
		roots := []string{"/"}
		if d := fs.Describe(); strings.HasPrefix(d, "Disk image") || strings.HasPrefix(d, "LVM physical volume") || strings.HasPrefix(d, "APFS container") {
			roots = nil
			if top, err := fs.List("/"); err == nil {
				for _, p := range top {
					if p.IsDir {
						roots = append(roots, p.Path)
					}
				}
			}
		}
		// Btrfs keeps a system's root in a subvolume (Fedora's "root",
		// Ubuntu's "@"), a folder below the volume's top.
		roots = append(roots, imagefs.BtrfsSystemRoots(fs)...)
		for _, r := range roots {
			x.triage(r, nil, 0)
			x.linuxDetails(r)
		}
		if x.files == 0 {
			s.warn("none of the standard Windows, Linux or macOS artefacts were found in this image")
		}
	}
	for _, p := range j.Items {
		x.add(p, 0)
	}
	return nil
}

// run executes a job here or in a worker, as the ingester is configured.
func (in *Ingester) run(j job, s sink) error {
	if in.WorkerExe != "" {
		return in.runIsolated(j, s)
	}
	if j.Op != "" {
		return runImage(j, s)
	}
	return runJob(j, s)
}

func quietSink() sink {
	return sink{
		event: func(store.Event) error { return nil }, fact: func(string, string, string) {},
		warn: func(string) {}, note: func(string) {}, text: func(string, bool, string) {},
		listing: func(string, []imagefs.Entry) {}, file: func(string, string) error { return nil },
	}
}

// Browse lists one directory inside an image.
func (in *Ingester) Browse(e *store.Evidence, dir string) (describe string, entries []imagefs.Entry, err error) {
	if !Browsable(e.Kind) {
		return "", nil, fmt.Errorf("evidence #%d is %s, which has no contents to browse", e.ID, e.Kind)
	}
	s := quietSink()
	s.listing = func(d string, l []imagefs.Entry) { describe, entries = d, l }
	err = in.run(job{Op: "browse", Path: in.V.Path(e.SHA256), Size: e.Size, Inner: dir, Segments: in.segments(e)}, s)
	if entries == nil {
		entries = []imagefs.Entry{}
	}
	return describe, entries, err
}

// Extract copies files out of an image, registers each as child evidence of
// the image and parses them. paths may name files or directories; triage
// adds the standard Windows artefacts. It returns the children registered.
func (in *Ingester) Extract(e *store.Evidence, paths []string, triage bool) ([]*store.Evidence, error) {
	in.begin()
	defer in.end()
	children, err := in.extract(e, paths, triage)
	in.process(children)
	return children, err
}

// ExtractAsync is Extract in the background.
func (in *Ingester) ExtractAsync(e *store.Evidence, paths []string, triage bool) {
	in.begin()
	go func() {
		defer in.end()
		children, _ := in.extract(e, paths, triage)
		in.process(children)
	}()
}

func (in *Ingester) extract(e *store.Evidence, paths []string, triage bool) ([]*store.Evidence, error) {
	if !Browsable(e.Kind) {
		return nil, fmt.Errorf("evidence #%d is %s, which has no contents to extract", e.ID, e.Kind)
	}
	if len(paths) == 0 && !triage {
		return nil, errors.New("nothing was chosen to extract")
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	in.setStatus(func(s *Status) { s.Current = "copying files out of " + e.Name })
	room := in.MaxUnpack
	if room <= 0 {
		room = DefaultMaxUnpack
	}
	var children []*store.Evidence
	var notes []string
	s := quietSink()
	s.warn = func(n string) { notes = append(notes, n) }
	s.file = func(tmp, inner string) error {
		defer os.Remove(tmp)
		f, err := os.Open(tmp)
		if err != nil {
			return err
		}
		defer f.Close()
		c, err := in.Intake(e.BatchID, path.Base(inner), e.Origin+"!"+inner, f, &e.ID, e.Depth+1)
		if err != nil {
			return err
		}
		children = append(children, c)
		in.setStatus(func(s *Status) { s.Current = fmt.Sprintf("copying files out of %s (%d so far)", e.Name, len(children)) })
		return nil
	}
	err := in.run(job{Op: "extract", Path: in.V.Path(e.SHA256), Size: e.Size, Items: paths, Triage: triage, Segments: in.segments(e),
		OutDir: in.V.WorkDir(), MaxFiles: DefaultMaxExtract, MaxBytes: room}, s)
	if err != nil {
		notes = append(notes, err.Error())
	}
	var total int64
	for _, c := range children {
		total += c.Size
	}
	in.S.Audit("image.extract", fmt.Sprintf("evidence:%d", e.ID), map[string]any{
		"requested": paths, "standard_artefacts": triage, "files": len(children), "bytes": total, "notes": capNotes(notes),
	})
	summary := fmt.Sprintf("%d file(s) copied out of %s and added as evidence", len(children), e.Name)
	if len(notes) > 0 {
		summary += fmt.Sprintf("; %d could not be: %s", len(notes), strings.Join(capNotes(notes), "; "))
	}
	in.lastMu.Lock()
	in.last = summary
	in.lastMu.Unlock()
	return children, err
}

// LastExtract says how the most recent extraction went.
func (in *Ingester) LastExtract() string {
	in.lastMu.Lock()
	defer in.lastMu.Unlock()
	return in.last
}
