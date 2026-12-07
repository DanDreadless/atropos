<p align="center">
  <img src="docs/images/atropos-logo.png" alt="Atropos: forensic timeline tool" width="860">
</p>

# Atropos

A forensic timeline tool for Windows investigations. Give it the artefacts of a case (event logs, registry hives, prefetch, the `$MFT`, browser profiles, shortcuts, disk images and more) and it keeps an untouched, hashed copy of each, works out what each file is from its contents, reads it, and puts every dated thing it finds on one searchable UTC timeline. It then pairs the two ends of connections between computers, and points out things that look out of place.

One binary, one case folder, a web interface on your own machine. No services, no database server, nothing sent anywhere.

**Full documentation: [vault1337.com/atropos.html](https://vault1337.com/atropos.html)**: every screen, the search syntax, hosts and clocks, what each artefact gives and how far to trust it, the command line, and the security model.

**Status: preview (0.3.0).** Everything here works and is tested, against public sample artefacts, public disk images and a small amount of real data rather than casework. [CHANGELOG.md](CHANGELOG.md) lists what is in this release and what has not been verified yet. [docs/COMPARISON.md](docs/COMPARISON.md) records how its output compares, record by record, with established tools (Eric Zimmerman's, Plaso, The Sleuth Kit, regipy and others), what that found and fixed, and what has not been compared yet.

## Install

Download the archive for your system from the [releases page](https://github.com/DanDreadless/atropos/releases): Windows, Linux or macOS, Intel/AMD (`amd64`) or ARM (`arm64`). Each holds the single `atropos` binary and the licence texts. Check it against `SHA256SUMS` from the same page:

```sh
sha256sum -c SHA256SUMS --ignore-missing     # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
```

On Windows, `Get-FileHash atropos-0.3.0-windows-amd64.zip` prints the hash to compare. The binaries are not signed, so Windows SmartScreen and macOS Gatekeeper may warn the first time; on macOS, `xattr -d com.apple.quarantine atropos` after unpacking.

Or build it with Go (1.26 or later):

```sh
go install github.com/DanDreadless/atropos@latest
```

or from a clone of this repository:

```sh
git clone https://github.com/DanDreadless/atropos.git
cd atropos
go build -o atropos .          # atropos.exe on Windows
```

## Try it on the demo case

The quickest way to see what Atropos does. `demo/` holds made-up evidence from three computers of a made-up company, telling one story: a user downloads a credential-dumping tool, a backdoor account appears, encoded PowerShell is set to run at logon, an attacker moves between the workstation, the file server and the domain controller, a USB stick carries a tool from one machine to another, and logs are cleared. Nothing in it comes from a real machine, person or network.

From a clone of the repository:

```sh
bash demo/build.sh                     # Windows: powershell -ExecutionPolicy Bypass -File demo\build.ps1
go run . serve --case demo-case        # or ./atropos serve --case demo-case
```

Open the address `serve` prints (it ends in `?token=…`; that part signs your browser in). Then try:

1. **Timeline.** All 425 events of the three computers and the USB stick, in UTC. Drag across the chart to zoom into 20 November. Type `procdump` in the search box, or click the **execution** chip under *Evidence of*, then click a row to see everything read from it.
2. **Search.** `host:WS-ICARUS category:execution`, `source:prefetch`, `type:"event-logged (recovered)"` (PowerShell records recovered from a cleared log), `tag:anomaly` after step 4.
3. **Connections.** The Remote Desktop sessions, file shares and programs started remotely between the hosts, drawn as a graph and as lanes in time, plus the same USB stick and the same file on two computers.
4. **Analysis.** Twenty-one things out of place: a Defender detection, encoded PowerShell, an LSASS dump, a program from the internet that ran, `upd.exe` running from Temp (shown by SRUM, which also records it sending about 50 MB), a service and a task running from `C:\Windows\Temp`. Below them, the file whose creation time was set back to 2019, caught by the change journal. Press **Tag these as anomalies** and search `tag:anomaly`.
5. **Images.** The seized USB stick, as an EnCase image whose stored hash checks out. Browse its FAT volume: `svcupd.exe`, and the deleted `LSASS.DMP`, listed as `_SASS.DMP` because FAT drops the first letter of a deleted name. The `tools` folder's modified time, 12:23:10, is when the dump was deleted on SRV-DELPHI.
6. **Details** and **Case report.** The hosts as the build script described them, and the whole case as one HTML report.

[demo/README.md](demo/README.md) tells the story minute by minute and says which artefact shows each step.

## Your own case

```sh
atropos serve --case ./case1
```

A case is a folder; it is created if it does not exist. Open the address it prints, describe each computer on the **Details** tab (its name and time zone), then drop files or whole folders onto the page and say which computer they came from. Add each computer's artefacts together, with its `SYSTEM` hive if you have it: Atropos reads the computer's name and time zone from it. Archives are unpacked; disk images are browsed on the **Images** tab, where one button copies out the standard Windows, Linux or macOS artefacts.

The same from the command line:

```sh
atropos ingest  --case ./case1 --host WS-1 --detail time_zone=Europe/London PATH...   # add files or folders
atropos analyse --case ./case1                                # things out of place, file-time contradictions, connections
atropos export  --case ./case1 --format csv --query "category:execution" -o out.csv   # also jsonl, timesketch, bodyfile
atropos report  --case ./case1 --format html -o report.html
atropos verify  --case ./case1                                # re-hash everything and check the audit chain
atropos verify  --case ./case1 --images                       # ...and read each E01 image again against its stored hash
```

On Windows, `ingest` also takes each file's alternate data streams (such as `Zone.Identifier`, which records where a download came from); files dropped on the page cannot carry them.

## What to expect

- **Evidence is never changed.** Originals are only read; each is stored once in the case under its SHA-256, read-only. Events, notes and the audit log are append-only, and `verify` proves it.
- **Every time is UTC**, and says how its zone was established. Times that had to be assumed are marked.
- **Nothing leaves your machine.** The interface listens only on `127.0.0.1` and needs the token `serve` prints.
- **Evidence is treated as hostile.** Each file is read in a separate worker process with a time limit.
- **Memory images are out of scope**: use Volatility, and bring what it finds here as a log.

## Develop

```sh
bash scripts/fetch-testdata.sh                  # public sample artefacts into testdata/ (not committed)
go vet ./... && go test ./... -timeout 300s
bash scripts/uicheck/run.sh                     # drives the interface in headless Edge or Chrome; needs Node
bash scripts/build.sh                           # release archives for Windows, Linux and macOS into dist/ (needs Python 3)
```

Third-party licences: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
