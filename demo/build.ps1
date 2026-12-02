# Builds the demo case from demo\evidence (see demo\README.md).
#
#   powershell -ExecutionPolicy Bypass -File demo\build.ps1 [-Case DIR] [-Atropos .\atropos.exe]
#
# Without -Atropos it runs "go run .". Then: atropos serve --case demo-case,
# and open the address it prints.
param([string]$Case = "demo-case", [string]$Atropos = "")
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
if (Test-Path $Case) { throw "$Case exists; give another folder or remove it first" }
function Invoke-Ingest([string[]]$Rest) {
    $common = @("ingest", "--case", $Case, "--examiner", "demo") + $Rest
    if ($Atropos) { & $Atropos @common } else { & go run . @common }
    if ($LASTEXITCODE -ne 0) { throw "ingest failed" }
}
Invoke-Ingest @("--host", "WS-ICARUS", "--detail", "time_zone=UTC", "--detail", "clock_offset=3 minutes ahead",
    "--detail", "ip_addresses=10.1.1.20", "--detail", "other_names=WS-ICARUS.olympus.example", "demo\evidence\WS-ICARUS")
Invoke-Ingest @("--host", "SRV-DELPHI", "--detail", "time_zone=UTC", "--detail", "ip_addresses=10.1.1.50",
    "--detail", "other_names=SRV-DELPHI.olympus.example", "demo\evidence\SRV-DELPHI")
Invoke-Ingest @("--host", "DC-OLYMPUS", "--detail", "time_zone=UTC", "--detail", "ip_addresses=10.1.1.10",
    "--detail", "other_names=DC-OLYMPUS.olympus.example", "demo\evidence\DC-OLYMPUS")
# The stick belongs to no computer. FAT records local time with no zone, and
# both computers that wrote to it ran on UTC.
Invoke-Ingest @("--not-from-host", "Kingston DataTraveler 3.0 USB stick, found at WS-ICARUS and imaged",
    "--local-zone", "UTC", "demo\evidence\USB-stick")
Write-Host ""
Write-Host "Built $Case. Open it with: atropos serve --case $Case"
