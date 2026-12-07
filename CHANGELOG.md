# Changelog

## Unreleased

### What it reads

- **Bookmark data in property lists**: where Safari's downloads, recent items and login items (`.sfl2`, `.sfl3`) point: the path, the volume's name and UUID, the user, and the target's and volume's creation dates on the timeline.
- **macOS databases**: the quarantine events (each file a program downloaded, with the program, the address and the page it came from), Safari's `History.db` (every visit, redirects, and the periods of history deleted), `TCC.db` (which program was allowed or refused full disk access, the camera, the microphone, screen recording and the rest), Notification Center (each notification's app, title and text), KnowledgeC (apps in use, Safari visits, screen and power state) and the application usage database of older releases. Things out of place reports a program in a temporary, shared or Downloads folder given a privacy permission.
- **The macOS file system event log** (`/.fseventsd`), formats 1 to 3: every record (a name created, changed, renamed or removed, with its event id and inode number) as a line of searchable text. The log keeps no times, so its records are not on the timeline.
- **The macOS unified log** as `log show --style ndjson` or `--style json` exports it: every entry with its process, subsystem, category, message type and boot, to the microsecond; SSH logons and sudo commands given their meaning as on Linux, and SSH logons shown as connections. The log's own `tracev3` files are not read.
- **Apple property lists**, binary and XML, the files macOS keeps most of its settings and history in: every date in a list goes on the timeline with the path of keys that leads to it and the values beside it (`source:plist`), so Wi-Fi networks last joined, Bluetooth devices, Time Machine backups and software updates are dated. Some are read for their meaning: installed software (`InstallHistory.plist`), Safari's downloads and its history from before Safari 7, launchd jobs (what each runs and when, as facts; one running a program from a temporary folder or `/Users/Shared` is reported in Things out of place), login items and recent items of older macOS, and the computer's names. Archives written by NSKeyedArchiver are read as the objects they hold, and lists kept inside lists are read too. Every value can be searched as text. Apple stores these times to well under a microsecond in a floating-point number; they are read to the microsecond.
- **Linux login records**: wtmp, btmp and utmp, from x86-64, 32-bit and ARM64 systems (two record layouts, told apart by content). Logons with the remote host and address, failed logons, logoffs with the session's length, boots with the kernel release, run-level changes, shutdowns and clock changes. Whether a file is wtmp or btmp is worked out from its records and said.
- **lastlog** and **lastlog2**: each account's most recent logon, with its terminal and remote host. lastlog names accounts by user id; the event's panel gives the name from the same host's `/etc/passwd`.
- **/etc/passwd and /etc/group**: each account (user and group id, home, shell) and each group with its members, as facts of the host. `/etc/shadow` is read for its dates only (see Linux standard artefacts).
- **XFS volumes** (the default on Red Hat Enterprise Linux and its relatives; versions 4 and 5, on their own, in partitioned disks and in LVM): browsed on the Images tab and put on the timeline like ext (`source:xfs`), with every name's four times to the nanosecond, deleted names recovered from directory free space with their inodes' times, files deleted while open under `<orphan files>`, inodes no name leads to, and extended attributes (download addresses, capabilities, ACLs, SELinux labels). The standard artefacts come out of an XFS root as out of ext. The XFS log is not read.
- **Btrfs volumes** (the default on Fedora, openSUSE and SUSE, and common on NAS boxes; on their own and in partitioned disks): browsed on the Images tab, every subvolume and snapshot, and put on the timeline like ext (`source:btrfs`) with every name's four times to the nanosecond. Compressed files (zlib, LZO, zstd) read and copied out in full. Deleted files and folders come back from old copies of the file system's tree, with their names, size, owner and times as last written before deletion. Files deleted while open are listed under `<orphan files>`, with the name they had, and can be copied out. A snapshot's files that are unchanged from the subvolume it was taken from are left off the timeline and counted, so a system with many snapshots does not repeat every file; what changed or went since stays on. Extended attributes, capabilities, ACLs and SELinux labels as on ext. The standard artefacts come out of the root subvolume (Fedora's `root`, Ubuntu's `@`). Not read: the log tree (changes since the last commit made durable by fsync), and volumes spread over several devices.
- **ext files with no name**: a file deleted while a program still had it open (on a volume imaged while mounted, or after a crash) keeps its data; it is listed under `<orphan files>` on the Images tab and can be copied out. Inodes in use with no name, and deleted files and folders whose names survive nowhere, go on the timeline with their times.
- **Extended attributes on ext volumes**: the address a file was downloaded from (recorded by Chromium browsers, and by wget and curl with `--xattr`) is shown beside it in the image browser and goes on the timeline; file capabilities, access control lists and SELinux labels are decoded into the file's events. Things out of place lists a Linux program given root's powers by file capabilities, a downloaded Linux program that ran, and a Linux program run from Downloads. Inline files longer than 60 bytes are read in full.
- **ext journal**: an ext3 or ext4 volume imaged while mounted, or not shut down cleanly, has its journal replayed in memory, so its newest changes are seen; the image is unchanged. Every inode the journal's committed transactions changed goes on the timeline at the commit time, as it was then beside what it is now. Two new timestamp checks compare those copies with the inode today: a modified time moved back, and a creation time changed.
- **Linux standard artefacts**: the Images tab's button is now **Add standard artefacts** and on a Linux volume copies out `/var/log`, the account files, crontabs, systemd units, SSH settings, shell histories and start-up files, `authorized_keys`, `/var/spool/cron` and browser histories (never private keys). The host name, time zone, system name and machine id become facts. `/etc/shadow` is read for each account's password state and dates, with the day each password was last changed on the timeline; a copy taken out of an image loses its password hashes before it reaches the case.
- **LVM**: logical volumes inside a disk image open like partitions (linear, or striped across physical volumes in the same image), so the ext4 inside most Linux installs can be browsed and goes on the timeline. Each change LVM recorded in its metadata history (a volume created, extended or removed, with the command and time) goes on the timeline too.
- **Linux checks**: Things out of place now reports Linux programs run from `/tmp`, `/var/tmp` or `/dev/shm` (audit log, shell history), shell histories and logs linked to `/dev/null`, empty shell histories, masked logging or security services, an account other than root with user id 0, and wtmp or btmp records out of order or overwritten with zeros. The file time checks read ext volumes too: a modified or creation time later than the inode's own changed time is listed. The "Event log cleared" finding is now "Log cleared or switched off".
- **Apache and nginx error logs**: each line with its level, module, process and client; the request, virtual host, upstream and referrer nginx adds; and Apache's message code. The server starting, reloading and stopping, failed web logons (with the user), requests refused by access rules or file permissions, files that do not exist and malformed requests are named as such. Times are local, so the case's time zone applies.
- **Linux start-up entries**: crontabs (each job with its schedule and user, and when the crontab command installed the file), systemd units and timers (what they run and when), SSH keys in `authorized_keys` (with the fingerprint sshd logs and options such as forced commands) and `/etc/ld.so.preload`. Things out of place reports a cron job or unit that runs something from `/tmp`, `/var/tmp` or `/dev/shm`, and any preloaded library.
- **Software installed and removed on Linux**: apt's history (the command line and who asked for it), dpkg's log, dnf's and rpm's logs, and dnf's own history database (RHEL 8 and 9, Fedora): each transaction with its command and user, and each package with its version and whether it was asked for or came as a dependency.
- **Shell history with times**: bash (with `HISTTIMEFORMAT`), zsh's extended history and fish, each command at its time, as program execution; zsh's escaping of non-ASCII text is undone.
- **Linux commands in Things out of place**: a download piped into a shell, remote shells (`/dev/tcp`, netcat, Python), shell history or logs wiped, auditing or SELinux, AppArmor and the firewall switched off, a set-user-id bit set, `/etc/shadow` read, a key added to `authorized_keys`, an account with root's user id, `/etc/ld.so.preload`. They apply to shell history, the audit log and any text.
- **The Linux audit log** (`audit.log`, raw or enriched): each event with its meaning: programs run with their full command line, files created, deleted and renamed, connections made and accepted, logons and failed logons, sudo commands, accounts changed, kernel modules loaded, the clock set, SELinux and AppArmor denials, keys typed under TTY auditing, and the audit rules or daemon being changed or stopped. System call names for x86-64, ARM and 32-bit x86. Accepted SSH logons are connections on the Connections tab.
- **Logons, sudo and account changes on Linux**, in the journal and in `auth.log`, `secure` and syslog files (classic or ISO times): SSH logons with the address, method and key, failed and invalid-user attempts, disconnections, sudo commands with who ran them as whom and where, sudo refusals, su, console logon failures, sessions, and accounts and groups created, changed and deleted. Accepted SSH logons from either are connections on the Connections tab.
- **The systemd journal**: every entry with all of its fields, in every format systemd writes (xz, lz4 or zstd compression; the compact format of systemd 252 and later). A journal copied while it was open is read up to its last complete entry.
- **wtmpdb**, the SQLite database newer distributions (Debian 13, openSUSE) keep instead of or beside wtmp: sessions with their logon and logoff, boots and shutdowns.

### Checked

- **Bookmarks against mac_alias**: the five bookmarks in plaso's Safari `Downloads.plist` agree on every field and date.
- **macOS databases against Python's sqlite3**: every dated row of plaso's seven public databases is on the timeline at the same time, to the microsecond (190 rows).
- **The file system event log against a separate reading**: plaso's two public pages give the same 18 records, line for line, as a Python reading of libyal's published layout.
- **Property lists against Python's plistlib**: plaso's 30 public sample lists decode to the same values, and every date on the timeline agrees with plistlib's to the microsecond, with no differences. See `docs/COMPARISON.md`.
- **XFS against dissect.xfs and the kernel**: every name, inode, size, link target and time on volumes the kernel wrote and on dfVFS's public sample, with no differences. See `docs/COMPARISON.md`.
- **Btrfs against dissect.btrfs and the kernel**: every name, inode, size, link target and time in every subvolume and snapshot of volumes the kernel wrote, and every file's content, with no differences. dissect.btrfs follows a subvolume that a snapshot only names into the subvolume itself, where the kernel shows an empty folder. See `docs/COMPARISON.md`.
- **ext against The Sleuth Kit** (listed as not yet verified in 0.3.0): Debian 13's public cloud image, 25,250 names and 128 files with no name, and every ext test volume, with no differences; a replayed journal against e2fsck's replay, the journal's transactions against `jls`, and files deleted while open against `istat` and `icat`. See `docs/COMPARISON.md`.

### Connections

- **SSH**: a Linux logon from another computer, as wtmp records it, is a connection on the Connections tab (seen at the Linux end; an SSH client keeps no log).

## 0.3.0 — 3 December 2026

The first release with downloadable binaries. It is a preview: everything listed works and is tested, against public sample artefacts and public disk images, and a small amount of real data rather than casework. What has not been verified is listed at the end.

### Downloads

One archive per platform (Windows, Linux and macOS, each for amd64 and arm64), holding the `atropos` binary, `LICENSE`, `README.md`, `THIRD_PARTY_NOTICES.md` and `licenses/`, the licence texts of everything compiled in. `SHA256SUMS` lists the archives and the bare binaries. The build is reproducible: `bash scripts/build.sh` at this tag, with the same Go version (1.26), gives the same bytes.

### What it reads

- **Windows event logs**, including records recovered from a log's unused space after it was cleared.
- **Registry hives**: SYSTEM, SOFTWARE, SAM, SECURITY, NTUSER.DAT, UsrClass.dat and Amcache, with transaction logs applied, deleted keys and values recovered, and ShimCache, BAM, UserAssist, shellbags, MountPoints2, USB devices, networks, recent files, typed paths and local accounts and groups.
- **The NTFS file table** (`$MFT`), the transaction log (`$LogFile`), the change journal (`$UsnJrnl:$J`) and old entries in directory index slack.
- **Program execution**: prefetch, Amcache, SRUM, jump lists and shortcut files, Explorer's Start menu cache.
- **Browsers**: Chromium and Firefox history, downloads, cookies (never their values), form data, saved logins (never the passwords), bookmarks, sessions and extensions, with write-ahead logs applied.
- **Defender** detections and logs, **PowerShell** transcripts (commands typed over several lines included), **OneDrive** logs and databases, **WMI** persistence, **Windows Search**, thumbnail caches, the Recycle Bin, and text logs (W3C, syslog, JSON and others).
- **Archives**: zip, tar, gzip, xz and bzip2.
- **Disk images**: E01 (split or not), raw disks with MBR or GPT, VHD and VHDX (fixed, dynamic, differencing; a VHDX's pending log applied in memory), VMDK (one file, or a descriptor with its extents; snapshots read through their parent), ISO 9660 and UDF discs. Inside them NTFS (with shadow copies), FAT12/16/32 (with deleted folders), exFAT and ext2/3/4 are browsed, and the standard Windows artefacts copied out in one step.

### What it does with them

- One UTC timeline, searchable by word, field, host, category and time, saying for each time how its zone was established.
- **Several hosts in one case**, each with its own name, time zone and clock offset, and the connections between them: Remote Desktop, file shares, remote execution (PsExec, WMI, WinRM, scheduled tasks, DCOM), the same USB device or file on two hosts, drawn as a graph and as lanes in time.
- **Checks across artefacts**: things out of place (tools often used by intruders, programs run from Temp or Downloads, encoded commands, persistence in unusual folders, Defender detections) and contradictions between a file's times in the file table and what ShimCache, Amcache, prefetch, the change journal, the transaction log or a program's own build time recorded.
- Tags, comments and groups, kept in a layer of their own and carried across a re-parse; exports to CSV, JSON lines, Timesketch and bodyfile; an HTML or JSON case report.
- **Evidence is never changed** and every step is audited: each file is stored once under its SHA-256, events and the audit log are append-only, and `atropos verify` re-hashes the evidence, recomputes every run's digest and walks the hash-chained audit log. `verify --images` also reads each E01 image again against the hash its imaging tool stored.
- **Evidence is treated as hostile**: each file is parsed in a worker process with a memory limit and a time limit (counted from the parser's last report of progress), archives stop at a size limit, and nothing from evidence runs in the browser or in a spreadsheet opened from an export.

### Changes since the source was first published (15 November 2026)

- Hosts first: a case holds several computers, and the connections between them are drawn and listed.
- More of the registry (local groups, audit policy, machine SID, typed paths, Start menu cache), prefetch volumes, shortcut tracking identifiers, recovered event records.
- A demo case of made-up evidence from three computers and a USB stick (`demo/`).
- Notes carried across a re-parse; renaming groups; copying host details between hosts; a viewer for an item's indexed text.
- Scale: tested to ten million events; the timeline pages through any number of rows.
- xz and bzip2; Firefox saved logins; PowerShell commands over several lines; deleted folders on FAT.
- VMDK descriptors and snapshots; VHDX log replay.
- A timestamp check against prefetch, listed only when the file table's two creation times disagree.
- Large E01 images: progress while verifying, a time limit that follows progress, and verifying again on demand.
- The time zone of a SYSTEM hive whose zone name carries leftovers after its end (seen on a public image) is now read.
- Security: requests from another port on the same machine are refused, and the server checks the address it actually listens on, not only the name it was given.

### Not yet verified

- Most parsers are compared record by record with established tools (see `docs/COMPARISON.md`); ShimCache, BAM, USB devices, services, shellbags, LNK files, jump lists and the Recycle Bin against RECmd and RegRipper are not yet.
- The file table, transaction log and change journal on a real, lived-in machine (they are tested on public samples), and the timestamp checks on real data.
- FAT deleted folders and exFAT on a real USB stick; ext against The Sleuth Kit; VMDK snapshots and a VHDX pending log written by VMware and Hyper-V themselves (both tested on files built to the specification).
- PowerShell 7 transcripts.
- One library, `go-ese` (SRUM and Windows Search), is pinned to an untagged commit, because its latest tagged release (v0.2.0) misreads real SRUM databases.
- Memory images are out of scope.
