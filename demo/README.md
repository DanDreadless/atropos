# The demo case

A made-up incident on the three computers of a made-up company, and a USB stick, for trying Atropos without real evidence. Every file in `evidence/` was written by `go run ./scripts/mkdemo`. None of it comes from a real machine, person or network: the domain is `olympus.example`, the addresses are private or documentation ranges (`10.1.1.0/24`, `203.0.113.45`), the web site is `tools.example.com`, and every account, identifier, serial number and hash is invented.

The names follow Greek myth: icarus, who flew too close to the sun, works on WS-ICARUS; the backdoor account is prometheus, who stole fire; the outside computer is TROY.

## Build it

From a clone of the repository (Go installed):

```sh
bash demo/build.sh                                   # or: powershell -File demo\build.ps1
go run . serve --case demo-case                      # open the address it prints
```

`build.sh` ingests each computer's folder with its host name and details (time zone UTC; WS-ICARUS's clock three minutes fast; each computer's address and full name), as you would state them on the Details tab, and the stick's image as evidence from no computer, with UTC stated for the local times FAT records. With a built binary: `ATROPOS=./atropos bash demo/build.sh`. The case folder, `demo-case/`, is yours: it records your examiner name and where the files lay, and is not part of the repository.

WS-ICARUS's clock is three minutes fast, and the timeline shows its times as its clock recorded them (`procdump64.exe` first runs at 08:49 there). The clock difference stated for it is what lets the Connections tab pair its records with the other computers' to the second. The story below is in true time.

## The story

20 November 2026, all times UTC. icarus works on **WS-ICARUS**, a Windows 11 laptop joined to the domain OLYMPUS. **SRV-DELPHI** is the file server and **DC-OLYMPUS** the domain controller. `svc_hermes` is a service account.

| Time | What happened | Where Atropos finds it |
|---|---|---|
| 08:43 | icarus searches for procdump and opens tools.example.com | Chrome's history (the search term, typed and followed visits), a cookie, a saved login (never its password) |
| 08:44 | icarus downloads `procdump64.exe`, and at 08:46 `mimi.zip`, which Chrome judges dangerous and he keeps | Chrome's downloads, the file table (`procdump64.exe` with its `Zone.Identifier` stream: zone 3, internet), the change journal (each file saved as `Unconfirmed ….crdownload`, renamed when complete, and the stream added), Amcache, the typed address |
| 08:46 | `procdump64.exe` runs | prefetch, UserAssist, BAM, ShimCache |
| 08:47 | Defender quarantines `mimi.zip` (`HackTool:Win64/Mikatz!dha`) | Defender's MPLog and its detection history record (the threat, the file's size and hash, the process, the remediation); the change journal's deletion of the file |
| 08:55 | someone at 203.0.113.45 signs in to SRV-DELPHI by Remote Desktop as svc_hermes | SRV-DELPHI's logs only |
| 09:14 to 12:05 | icarus and svc_hermes move between the three computers: Remote Desktop, the Finance share, PsExec, a remote service, PowerShell remoting, a remote scheduled task, WMI and DCOM | both ends' event logs, icarus's registry and Excel's jump list |
| 10:40 | a local account `prometheus` is made on WS-ICARUS and put in Administrators | the SAM hive (the account, its creation, the group's members); the command history |
| 10:48 | a Run key and a Startup shortcut start an encoded PowerShell command at logon | icarus's NTUSER.DAT; the shortcut, which records no times |
| 10:49 | a transcribed PowerShell session: `whoami /priv`, the local administrators, `Invoke-Command` to SRV-DELPHI, the encoded command | the transcript (each command at its own time), the command history, Defender's MPLog |
| 10:51 | PowerShell downloads and runs a script in memory, which starts `upd.exe` from Temp | script blocks in the PowerShell log, which was cleared at 12:14: the old records are recovered from its unused space; the file table, where `upd.exe`'s creation time was set back to 2019 (`$STANDARD_INFORMATION` earlier than `$FILE_NAME`), and the change journal, which recorded it created at 10:51 and its times changed a second later |
| 10:51 to 13:00 | `upd.exe` sends about 50 MB out | SRUM's hourly records on WS-ICARUS: the bytes `upd.exe` sent and received, under icarus's account. SRUM does not record where the data went. The same database has Chrome's downloads, both runs of `procdump64.exe` (the second wrote 6 MiB: the dump), PowerShell fetching `upd.exe`, and the laptop on the office Wi-Fi from 08:29. Its times are WS-ICARUS's clock, on the hour |
| 11:05 | a service `svcupd` is installed on SRV-DELPHI, running from `C:\Windows\Temp` | System 7045 and SRV-DELPHI's SYSTEM hive |
| 11:20 | svc_hermes makes the task `Cleanup` on DC-OLYMPUS | Security 4698 and the task's definition file |
| 11:52 to 11:58 | a Kingston USB stick is plugged in to WS-ICARUS; `procdump64.exe` runs again and writes `LSASS.DMP` to it | SYSTEM's USB records, prefetch (the stick's volume and the dump file), typed paths, shellbags (`E:\tools` opened in Explorer) |
| 12:02 | icarus deletes `procdump64.exe` | the Recycle Bin |
| 12:20 to 12:24 | the same stick on SRV-DELPHI; `svcupd.exe` runs from it | SRV-DELPHI's SYSTEM hive, Amcache and prefetch (the same volume serial) |
| 21 November | the stick, found at WS-ICARUS, is imaged | `USB-stick/KINGSTON-DT3.E01`: the image's stored hash, which Atropos checks; its FAT volume, with `svcupd.exe` (copied on in October, so created after it was modified) and the deleted dump, whose first letter FAT has lost and whose clusters still hold its header; the `tools` folder's modified time, 12:23:10, when the dump was deleted on SRV-DELPHI. FAT records local time with no zone: the dump's times are WS-ICARUS's clock, three minutes fast |

WS-ICARUS's SECURITY hive gives its audit policy (process creation audited) and its domain; its SOFTWARE hive the networks the laptop joined (the office, and an airport's Wi-Fi two days before).

## What to look at

- **Timeline.** Every event of the three computers on one UTC timeline. Try `host:WS-ICARUS`, `source:prefetch`, `type:"event-logged (recovered)"`, `procdump`, or the *Execution* and *Account* chips. Select an event for its detail: the Defender detection, a prefetch run with its volumes, Excel's shortcut to the share.
- **Connections.** 17 connections between the hosts: each Remote Desktop session with its length, the shares, the programs started remotely, and the same USB stick and the same file seen on two computers. Without WS-ICARUS's stated clock difference its connections pair only as "possible"; with it, the two ends agree to within seconds. The graph and the lanes show the same.
- **Analysis.** 21 things out of place in nine kinds: the Defender detection, encoded and hidden PowerShell, an LSASS dump, a download run in memory, a service and a task running from `C:\Windows\Temp`, `upd.exe` running from icarus's Temp folder (only SRUM shows it running), tools intruders use (`procdump64.exe` among them, with the change journal as one of its sources: a journal record names no folder, and Atropos finds it in the same computer's file table), a download Chrome judged dangerous, a program from the internet that then ran (the zone mark in the file table, the run in prefetch), and the encoded command found in the text of the history file, the transcript and the undated shortcut. Under *Contradictions about file times*, one: `upd.exe`, created in 2019 according to the file table and on 20 November according to the change journal.
- **Images.** The stick's image, verified against its stored hash. Browse its FAT volume: `svcupd.exe`, and the deleted `LSASS.DMP`, listed as `_SASS.DMP` because FAT drops the first letter of a deleted name. The `tools` folder's modified time, 12:23:10, is when the dump was deleted on SRV-DELPHI. Tick `svcupd.exe` and add it to the timeline to hash it.
- **Evidence.** Every file with its hashes, how it was identified, and the notes of its parse (the PowerShell log's recovered records, the shortcut kept as text).
- **Details.** The three hosts as `build.sh` described them, beside what the evidence says (each SYSTEM hive's computer name, zone and address).
- **Report.** The case as one HTML page.
