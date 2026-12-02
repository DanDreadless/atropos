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
Invoke-Ingest @("--host", "WS-ALICE", "--detail", "time_zone=UTC", "--detail", "clock_offset=3 minutes ahead",
    "--detail", "ip_addresses=10.1.1.20", "--detail", "other_names=WS-ALICE.corp.example", "demo\evidence\WS-ALICE")
Invoke-Ingest @("--host", "SRV-FILE01", "--detail", "time_zone=UTC", "--detail", "ip_addresses=10.1.1.50",
    "--detail", "other_names=SRV-FILE01.corp.example", "demo\evidence\SRV-FILE01")
Invoke-Ingest @("--host", "DC01", "--detail", "time_zone=UTC", "--detail", "ip_addresses=10.1.1.10",
    "--detail", "other_names=DC01.corp.example", "demo\evidence\DC01")
Write-Host ""
Write-Host "Built $Case. Open it with: atropos serve --case $Case"
