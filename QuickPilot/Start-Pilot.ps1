#requires -Version 2.0
param([switch]$TestOnly)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

function Get-BootstrapHash([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    $hash = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-','') }
    finally { $stream.Close(); $hash.Clear() }
}

function Assert-PilotPath([string]$Path) {
    $item = $Path
    while ($item) {
        if ([IO.File]::GetAttributes($item) -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Use a directly extracted kit on a local drive. Linked or cloud paths are unsupported.'
        }
        $item = [IO.Path]::GetDirectoryName($item)
    }
}

try {
    $app = Split-Path -Parent $MyInvocation.MyCommand.Path
    $kit = Split-Path -Parent $app
    if ($kit -notmatch '^[A-Za-z]:\\' -or $kit.Length -gt 135) { throw 'Extract the USB-Pilot folder near the root of the USB drive.' }
    $disk = New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($kit))
    if (@('Fixed','Removable') -notcontains [string]$disk.DriveType) { throw 'Use a writable local USB drive.' }
    $list = Join-Path $app 'files.csv'
    Assert-PilotPath $list
    $digest = '@@APP_DIGEST@@'
    if ((Get-BootstrapHash $list) -ne $digest) { throw 'Pilot inventory mismatch. Use a fresh verified copy.' }
    $files = @(Get-Content -LiteralPath $list -Encoding UTF8 | ConvertFrom-Csv)
    if ($files.Count -ne 21) { throw 'Incomplete pilot inventory.' }
    foreach ($file in $files) {
        if ($file.Path -cnotmatch '\A(?:src\\)?[a-zA-Z0-9]+\.ps(?:m)?1\z') { throw 'Unexpected pilot file path.' }
        $path = Join-Path $app $file.Path
        Assert-PilotPath $path
        if ((Get-BootstrapHash $path) -ne $file.SHA256) { throw ('Kit file mismatch. Replace the kit. Check ' + $file.Path) }
    }
    Import-Module (Join-Path $app 'src\LabIntegrity.psm1') -Force
    . (Join-Path $app 'Identity.ps1')
    . (Join-Path $app 'Report.ps1')
    . (Join-Path $app 'Pilot.ps1')
    $outcome = Invoke-QuickPilot -Kit $kit -KitHash $digest -TestOnly:$TestOnly
    if ($outcome) {
        if ($TestOnly -and $outcome.SampleCounts) { Write-Host $outcome.SampleCounts }
        if (!$TestOnly -and $outcome.LiveSummary) { Write-Host $outcome.LiveSummary }
        if ($outcome.Incomplete) {
            if ($outcome.Status -like 'Review needed*') { Write-Host $outcome.Status -ForegroundColor Yellow }
            else { Write-Host $outcome.Status -ForegroundColor Red }
            if ($TestOnly) { Write-Host 'STOP. Do not run START-PILOT.cmd. Keep the sample report.' -ForegroundColor Red }
        } else { Write-Host $outcome.Status -ForegroundColor Green }
        Write-Host 'To open the report, press Windows+E and select the USB drive.'
        Write-Host 'Follow the folders below and double-click PILOT-RESULT (the .html ending may be hidden).'
        Write-Host ('Open this file in the Results folder: ' + $outcome.Report)
        if ($outcome.Manifest) { Write-Host ('Retain the case manifest SHA-256 separately: ' + $outcome.Manifest) }
        if ($outcome.Incomplete) { exit 2 }
    }
    exit 0
} catch {
    Write-Host ('Pilot stopped. ' + $_.Exception.Message) -ForegroundColor Red
    exit 1
}
