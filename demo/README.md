# The demo case

A made-up incident on the three computers of a made-up company, for trying Atropos without real evidence. Every file in `evidence/` was written by `go run ./scripts/mkdemo`. None of it comes from a real machine, person or network: the domain is `corp.example`, the addresses are private or documentation ranges (`10.1.1.0/24`, `203.0.113.45`), the web site is `tools.example.com`, and every account, identifier, serial number and hash is invented.

## Build it

From a clone of the repository (Go installed):

```sh
bash demo/build.sh                                   # or: powershell -File demo\build.ps1
go run . serve --case demo-case                      # open the address it prints
```

`build.sh` ingests each computer's folder with its host name and details (time zone UTC; WS-ALICE's clock three minutes fast; each computer's address and full name), as you would state them on the Details tab. With a built binary: `ATROPOS=./atropos bash demo/build.sh`. The case folder, `demo-case/`, is yours: it records your examiner name and where the files lay, and is not part of the repository.

## The story

20 November 2026, all times UTC. alice works on **WS-ALICE**, a Windows 11 laptop joined to the domain CORP. **SRV-FILE01** is the file server and **DC01** the domain controller. `svc_backup` is a service account.

| Time | What happened | Where Atropos finds it |
|---|---|---|
| 08:44 | alice downloads `procdump64.exe` and `mimi.zip` from tools.example.com | the download's `Zone.Identifier` (zone 3, internet), Amcache, the typed address |
| 08:46 | `procdump64.exe` runs | prefetch, UserAssist, BAM, ShimCache |
| 08:47 | Defender quarantines `mimi.zip` (`HackTool:Win64/Mikatz!dha`) | Defender's MPLog |
| 08:55 | someone at 203.0.113.45 signs in to SRV-FILE01 by Remote Desktop as svc_backup | SRV-FILE01's logs only |
| 09:14 to 12:05 | alice and svc_backup move between the three computers: Remote Desktop, the Finance share, PsExec, a remote service, PowerShell remoting, a remote scheduled task, WMI and DCOM | both ends' event logs, alice's registry and Excel's jump list |
| 10:40 | a local account `support` is made on WS-ALICE and put in Administrators | the SAM hive (the account, its creation, the group's members); the command history |
| 10:48 | a Run key and a Startup shortcut start an encoded PowerShell command at logon | alice's NTUSER.DAT; the shortcut, which records no times |
| 10:49 | a transcribed PowerShell session: `whoami /priv`, the local administrators, `Invoke-Command` to SRV-FILE01, the encoded command | the transcript (each command at its own time), the command history, Defender's MPLog |
| 10:51 | PowerShell downloads and runs a script in memory | script blocks in the PowerShell log, which was cleared at 12:14: the old records are recovered from its unused space |
| 11:05 | a service `svcupd` is installed on SRV-FILE01, running from `C:\Windows\Temp` | System 7045 and SRV-FILE01's SYSTEM hive |
| 11:20 | svc_backup makes the task `Cleanup` on DC01 | Security 4698 and the task's definition file |
| 11:52 to 11:58 | a Kingston USB stick is plugged in to WS-ALICE; `procdump64.exe` runs again and writes `LSASS.DMP` to it | SYSTEM's USB records, prefetch (the stick's volume and the dump file), typed paths |
| 12:02 | alice deletes `procdump64.exe` | the Recycle Bin |
| 12:20 to 12:24 | the same stick on SRV-FILE01; `svcupd.exe` runs from it | SRV-FILE01's SYSTEM hive, Amcache and prefetch (the same volume serial) |

WS-ALICE's SECURITY hive gives its audit policy (process creation audited) and its domain; its SOFTWARE hive the networks the laptop joined (the office, and an airport's Wi-Fi two days before).

## What to look at

- **Timeline.** Every event of the three computers on one UTC timeline. Try `host:WS-ALICE`, `source:prefetch`, `type:"event-logged (recovered)"`, `procdump`, or the *Execution* and *Account* chips. Select an event for its detail: the Defender detection, a prefetch run with its volumes, Excel's shortcut to the share.
- **Connections.** 17 connections between the hosts: each Remote Desktop session with its length, the shares, the programs started remotely, and the same USB stick and the same file seen on two computers. Without WS-ALICE's stated clock difference its connections pair only as "possible"; with it, the two ends agree to within seconds. The graph and the lanes show the same.
- **Analysis.** 19 things out of place in seven kinds: the Defender detection, encoded and hidden PowerShell, an LSASS dump, a download run in memory, a service and a task running from `C:\Windows\Temp`, tools intruders use, and the encoded command found in the text of the history file, the transcript and the undated shortcut.
- **Evidence.** Every file with its hashes, how it was identified, and the notes of its parse (the PowerShell log's recovered records, the shortcut kept as text).
- **Details.** The three hosts as `build.sh` described them, beside what the evidence says (each SYSTEM hive's computer name, zone and address).
- **Report.** The case as one HTML page.

## Not in the demo yet

A browser profile, Defender's detection history files, SRUM, a file table (`$MFT`) and change journal, a disk image, and shellbags. Each is read by Atropos; the demo has no made-up copy of them yet.
