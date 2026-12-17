#requires -Version 5.1
<#
Host-side check for the six-guest validation ledger. Use a trusted, unchanged
docs\VM_RESULTS_TEMPLATE.csv and a separate working copy for the results.
This checks recorded claims only. Artifact paths are never opened or executed.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ResultsPath,
    [switch]$RequireComplete
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$template = Join-Path (Split-Path $PSScriptRoot -Parent) 'docs\VM_RESULTS_TEMPLATE.csv'
$columns = @('GuestID','TargetOS','TargetUI','Scenario','ExpectedOutcome',
    'WindowsObservationVerdict','CollectorVerdict','ObservedOutcome','ArtifactPath','IssueOrBlocker',
    'ActualOSBuild','ActualUI','PowerShellAndCLR','OperatorAndPrivilege','CheckpointID',
    'HostUTCBefore','HostUTCAfter','GuestUTCTimeAndZoneBeforeAfter','SourceOrChannel',
    'ProviderEventVersionRecordIDs','SourceOrMediaSHA256','EvidenceSHA256','ManifestSHA256','FixtureOriginAndBuild')

# Unlike Import-Csv, this built-in parser exposes excess and missing cells.
Add-Type -AssemblyName Microsoft.VisualBasic
function Read-MatrixRows([string]$Path) {
    if ($Path -match '^[\\/]{2}|::') { throw 'Use a local CSV copy.' }
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if ($full -notmatch '^[A-Za-z]:\\' -or [IO.DriveInfo]::new($full.Substring(0,1)).DriveType -eq 'Network') {
        throw 'Use a local CSV copy.'
    }
    $parser = [Microsoft.VisualBasic.FileIO.TextFieldParser]::new($full,[Text.UTF8Encoding]::new($false,$true))
    try {
        $parser.SetDelimiters(',')
        $parser.TrimWhiteSpace = $false
        $header = $parser.ReadFields()
        if (!$header -or $header.Length -ne $columns.Length) { throw 'Incorrect matrix header width.' }
        for ($i=0; $i -lt $columns.Length; $i++) {
            if (!$columns[$i].Equals($header[$i])) { throw 'Incorrect matrix header names or order.' }
        }
        while (!$parser.EndOfData) {
            $line = $parser.LineNumber
            $fields = $parser.ReadFields()
            if ($fields.Length -ne $columns.Length) { throw "Wrong matrix column count at line $line." }
            $record = @{Line=$line}
            for ($i=0; $i -lt $columns.Length; $i++) { $record[$columns[$i]] = $fields[$i] }
            $record
        }
    } finally { $parser.Dispose() }
}

function Test-RecordedValue([string]$Text) {
    $value = $Text.Trim()
    return ($value -match '[\p{L}\p{N}]' -and
        $value -notmatch '^(?:n/?a|none|null|pending|unknown|pass|fail|blocked|fill in|placeholder|tbd|tbc|todo|<.*>|\[.*\])$')
}

function Read-HostTimestamp([string]$Value,[long]$Line) {
    $stamp = [DateTimeOffset]::MinValue
    if ($Value -cnotmatch '\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,7})?Z\z' -or
        ![DateTimeOffset]::TryParse($Value,[Globalization.CultureInfo]::InvariantCulture,'None',[ref]$stamp)) {
        throw "Use ISO UTC timestamps ending in Z at line $Line."
    }
    $stamp
}

function Assert-PassDetails($Row) {
    $line = $Row.Line
    foreach ($field in @('ObservedOutcome','ArtifactPath','OperatorAndPrivilege','CheckpointID')) {
        if (!(Test-RecordedValue $Row[$field])) { throw "Pass requires a recorded $field at line $line." }
    }
    if (!$Row.TargetUI.Equals($Row.ActualUI)) { throw "ActualUI differs from the target at line $line." }
    # The runbook uses the numeric OS version and PSVersion / CLRVersion.
    $build = $Row.ActualOSBuild
    $shell = $Row.PowerShellAndCLR
    if ($Row.GuestID.StartsWith('W7-')) {
        $validOS = $build -cmatch '\A6\.1\.7601(?:\.[0-9]+)?\z'
        $validShell = $shell -cmatch '\A2\.0(?:\.[0-9]+){0,2} */ *2\.0(?:\.[0-9]+){0,2}\z'
    } else {
        $validOS = $build -cmatch '\A10\.0\.([1-9][0-9]{4})(?:\.[0-9]+)?\z'
        if ($validOS) {
            $number = [int]$Matches[1]
            if ($Row.GuestID.StartsWith('W10-')) { $validOS = $number -ge 10240 -and $number -lt 22000 }
            else { $validOS = $number -ge 22000 }
        }
        # Accept the installed Windows PowerShell 5.0 or 5.1 on Windows 10.
        # Windows 11 still requires 5.1. Neither modern guest accepts 2.0.
        $validShell = $shell -cmatch '\A5\.1(?:\.[0-9]+){0,2} */ *4\.0(?:\.[0-9]+){0,2}\z'
        if ($Row.GuestID.StartsWith('W10-') -and !$validShell) {
            $validShell = $shell -cmatch '\A5\.0(?:\.[0-9]+){0,2} */ *4\.0(?:\.[0-9]+){0,2}\z'
        }
    }
    if (!$validOS) { throw "Unexpected ActualOSBuild for this target at line $line." }
    if (!$validShell) { throw "Unexpected PowerShellAndCLR for this target at line $line." }
    $before = Read-HostTimestamp $Row.HostUTCBefore $line
    $after = Read-HostTimestamp $Row.HostUTCAfter $line
    if ($before -gt $after) { throw "Reversed host timestamps at line $line." }
    $hasHash = $false
    foreach ($field in @('SourceOrMediaSHA256','EvidenceSHA256','ManifestSHA256')) {
        if (!$Row[$field]) { continue }
        if ($Row[$field] -cnotmatch '\A[0-9a-fA-F]{64}\z' -or $Row[$field] -eq ('0'*64)) {
            throw "Invalid $field at line $line."
        }
        $hasHash = $true
    }
    if (!$hasHash) { throw "Pass requires a source, evidence or manifest SHA-256 at line $line." }
}

$guests = @('W7-EN','W7-ZH','W10-EN','W10-ZH','W11-EN','W11-ZH')
$scenarios = @{}
$expected = @{}
foreach ($row in (Read-MatrixRows $template)) {
    if ($guests -cnotcontains $row.GuestID -or !$row.Scenario.Trim() -or !$row.ExpectedOutcome.Trim()) {
        throw 'Invalid guest or scenario in the reference template.'
    }
    $expected.Add(($row.GuestID+'|'+$row.Scenario),$row)
    $scenarios[$row.Scenario] = $true
}
if (!$scenarios.Count -or $expected.Count -ne ($guests.Count * $scenarios.Count)) {
    throw 'Reference template does not cover all scenarios on all six guests.'
}
$summary = [ordered]@{
    Guests=$guests.Count; ScenariosPerGuest=$scenarios.Count; Rows=$expected.Count
    WindowsPending=0; WindowsBlocked=0; WindowsFail=0; WindowsPass=0
    CollectorPending=0; CollectorBlocked=0; CollectorFail=0; CollectorPass=0
    BothPass=0; AllPassRecorded=$false
}
$remaining = $expected.Clone()
foreach ($row in (Read-MatrixRows $ResultsPath)) {
    $key = $row.GuestID+'|'+$row.Scenario
    $line = $row.Line
    if (!$expected.ContainsKey($key)) { throw "Unexpected guest or scenario at line $line." }
    if (!$remaining.ContainsKey($key)) { throw "Duplicate guest and scenario at line $line." }
    $remaining.Remove($key)
    foreach ($column in $columns[0..4]) {
        if (!$expected[$key][$column].Equals($row[$column])) { throw "Changed $column at line $line." }
    }
    $windows = $row.WindowsObservationVerdict
    $collector = $row.CollectorVerdict
    foreach ($verdict in @($windows,$collector)) {
        if ($verdict -cnotmatch '\A(Pending|Blocked|Fail|Pass)\z') { throw "Unknown or absent verdict at line $line." }
        if ($verdict -in @('Blocked','Fail') -and !(Test-RecordedValue $row.IssueOrBlocker)) {
            throw "Fail or Blocked requires IssueOrBlocker at line $line."
        }
    }
    if ($windows -eq 'Pass' -or $collector -eq 'Pass') { Assert-PassDetails $row }
    $summary['Windows'+$windows]++
    $summary['Collector'+$collector]++
    if ($windows -eq 'Pass' -and $collector -eq 'Pass') { $summary.BothPass++ }
}
if ($remaining.Count) { throw "Missing $($remaining.Count) guest/scenario rows." }
$summary.AllPassRecorded = $summary.BothPass -eq $summary.Rows
[PSCustomObject]$summary
if ($RequireComplete -and !$summary.AllPassRecorded) { throw 'Incomplete ledger. Both recorded verdicts must pass on every row.' }
