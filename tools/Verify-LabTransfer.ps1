#requires -Version 5.1
<#
Run on the Hyper-V lab host immediately after extraction. The manifest lists
relative paths, byte lengths, and SHA-256 digests for the transfer payload.
Enumerate actual files before comparing so manifest entries never select
paths to read. The outer ZIP digest must be checked separately.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$manifest = Join-Path $root 'manifest-sha256.csv'
$rows = @(Import-Csv -LiteralPath $manifest -Encoding UTF8)
if ($rows.Count -eq 0) { throw 'Transfer manifest is empty.' }
$expected = @{}
foreach ($row in $rows) {
    if (!$row.Path -or $row.Bytes -notmatch '^\d+$' -or $row.SHA256 -notmatch '^[0-9a-fA-F]{64}$') {
        throw "Invalid manifest row for '$($row.Path)'."
    }
    if ($expected.ContainsKey($row.Path)) { throw "Duplicate manifest path '$($row.Path)'." }
    $expected.Add($row.Path, $row)
}
$files = @(Get-ChildItem -LiteralPath $root -Force -File -Recurse | Where-Object { $_.FullName -ne $manifest })
foreach ($file in $files) {
    $relative = $file.FullName.Substring($root.Length + 1)
    $row = $expected[$relative]
    if (!$row) { throw "Unlisted file '$relative'." }
    if ($file.Length -ne [long]$row.Bytes -or (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne $row.SHA256) {
        throw "Length or SHA-256 mismatch for '$relative'."
    }
    $expected.Remove($relative)
}
if ($expected.Count) { throw ('Missing files: ' + ($expected.Keys -join ', ')) }
Write-Output ("Verified {0} transfer files against manifest-sha256.csv." -f $files.Count)
