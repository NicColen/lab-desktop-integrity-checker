#requires -Version 5.1
# Host-side only. All verdicts below are fictional, including the positive run.
[CmdletBinding()]
param()
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$check = Join-Path $root 'tools\Test-ValidationMatrix.ps1'
$template = Join-Path $root 'docs\VM_RESULTS_TEMPLATE.csv'
$original = (Get-FileHash -LiteralPath $template).Hash
$output = Join-Path $root ('test-results\synthetic-matrix-'+[Guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($output)
$path = Join-Path $output 'fictional[ledger].csv'
$script:checks = 0
function Confirm-MatrixCheck($Condition,$Message) {
    if (!$Condition) { throw "FAILED $Message" }
    $script:checks++
}
function Assert-Rejected($Reason,[switch]$Strict) {
    $errorText = ''
    try { $null = & $check -ResultsPath $path -RequireComplete:$Strict }
    catch { $errorText = $_.Exception.Message }
    Confirm-MatrixCheck ($errorText -match $Reason) "Expected $Reason, received '$errorText'"
}
function Write-FictionalRows($Data) {
    $Data | Export-Csv -LiteralPath $path -Encoding UTF8 -NoTypeInformation
}
$rows = @(Import-Csv -LiteralPath $template -Encoding UTF8)
$empty = & $check -ResultsPath $template
Confirm-MatrixCheck ($empty.Rows -eq $rows.Count -and $empty.Guests -eq 6 -and
    $empty.WindowsPending -eq $rows.Count -and $empty.CollectorPending -eq $rows.Count -and
    !$empty.AllPassRecorded) 'blank template remains pending'
Write-FictionalRows $rows
Assert-Rejected 'Incomplete ledger' -Strict
$rows[0].WindowsObservationVerdict = 'Blocked'
Write-FictionalRows $rows
Assert-Rejected 'IssueOrBlocker'
$rows[0].IssueOrBlocker = 'Synthetic setup intentionally unavailable'
$rows[1].CollectorVerdict = 'Fail'
$rows[1].IssueOrBlocker = 'Synthetic collector error'
Write-FictionalRows $rows
$partial = & $check -ResultsPath $path
Confirm-MatrixCheck ($partial.WindowsBlocked -eq 1 -and $partial.CollectorFail -eq 1 -and
    $partial.WindowsPending -eq ($rows.Count-1) -and $partial.CollectorPending -eq ($rows.Count-1) -and
    !$partial.AllPassRecorded) 'independent verdict counts'
$rows[0].CollectorVerdict = 'Pass'
Write-FictionalRows $rows
Assert-Rejected 'ObservedOutcome'

# No referenced file is required or opened by the structural audit.
foreach ($row in $rows) {
    $row.WindowsObservationVerdict = 'Pass'
    $row.CollectorVerdict = 'Pass'
    $row.ObservedOutcome = 'Fictional, generated test only' + [Environment]::NewLine + [char]0x6d4b + [char]0x8bd5
    $row.ArtifactPath = 'synthetic\fictional, report.txt'
    $row.IssueOrBlocker = ''
    $row.ActualUI = $row.TargetUI
    $row.ActualOSBuild = '10.0.26100.1'
    $row.PowerShellAndCLR = '5.1.26100.1 / 4.0.30319.42000'
    if ($row.GuestID.StartsWith('W7-')) {
        $row.ActualOSBuild = '6.1.7601.1'
        $row.PowerShellAndCLR = '2.0 / 2.0.50727.0'
    } elseif ($row.GuestID.StartsWith('W10-')) { $row.ActualOSBuild = '10.0.19045.1' }
    $row.OperatorAndPrivilege = 'Fictional reviewer, standard account'
    $row.CheckpointID = 'Synthetic-1'
    $row.HostUTCBefore = '2026-12-01T01:01:01.0000000Z'
    $row.HostUTCAfter = '2026-12-01T01:02:01Z'
    $row.SourceOrMediaSHA256 = $original
}
Write-FictionalRows $rows
$complete = & $check -ResultsPath $path -RequireComplete
Confirm-MatrixCheck ($complete.AllPassRecorded -and $complete.BothPass -eq $rows.Count) 'fictional fully populated ledger'
$rows[0].CollectorVerdict = 'Pending'
Write-FictionalRows $rows
Assert-Rejected 'Incomplete ledger' -Strict
$rows[0].CollectorVerdict = 'Pass'
foreach ($fault in @(
    @('WindowsObservationVerdict','Approved','verdict'),
    @('CollectorVerdict','','verdict'),
    @('ArtifactPath','TBD','ArtifactPath'),
    @('OperatorAndPrivilege','  ','OperatorAndPrivilege'),
    @('CheckpointID','<fill in>','CheckpointID'),
    @('ActualUI','wrong','ActualUI'),
    @('ActualOSBuild','10.0.19045.1','ActualOSBuild'),
    @('PowerShellAndCLR','5.1 / 4.0','PowerShellAndCLR'),
    @('SourceOrMediaSHA256','','SHA-256'),
    @('EvidenceSHA256','123','EvidenceSHA256'),
    @('ManifestSHA256',('0'*64),'ManifestSHA256'),
    @('HostUTCBefore','2026-02-30T00:00:00Z','timestamps'),
    @('HostUTCAfter','2026-12-01T01:00:00Z','Reversed'),
    @('TargetUI','invalid','TargetUI'),
    @('ExpectedOutcome','Changed','ExpectedOutcome'),
    @('GuestID','W9-XX','Unexpected')
)) {
    $field = $fault[0]
    $old = $rows[0].$field
    $rows[0].$field = $fault[1]
    Write-FictionalRows $rows
    Assert-Rejected $fault[2]
    $rows[0].$field = $old
}
$modern = @($rows | Where-Object { $_.GuestID -eq 'W11-EN' })[0]
$modern.PowerShellAndCLR = '2.0 / 2.0.50727.0'
Write-FictionalRows $rows
Assert-Rejected 'PowerShellAndCLR'
$modern.PowerShellAndCLR = '5.0 / 4.0'
Write-FictionalRows $rows
Assert-Rejected 'PowerShellAndCLR'
$modern.PowerShellAndCLR = '5.1 / 4.0'
$win10 = @($rows | Where-Object { $_.GuestID -eq 'W10-EN' })[0]
$win10.PowerShellAndCLR = '2.0 / 2.0.50727.0'
Write-FictionalRows $rows
Assert-Rejected 'PowerShellAndCLR'
$win10.PowerShellAndCLR = '5.0.10240.16384 / 4.0.30319.42000'
Write-FictionalRows $rows
$legacy = & $check -ResultsPath $path -RequireComplete
Confirm-MatrixCheck ($legacy.AllPassRecorded) 'installed Windows PowerShell 5.0 accepted on a Win10 guest'
Write-FictionalRows ($rows + $rows[0])
Assert-Rejected 'Duplicate'
Write-FictionalRows $rows[1..($rows.Count-1)]
Assert-Rejected 'Missing'
[IO.File]::AppendAllText($path,('"malformed","short"' + [Environment]::NewLine))
Assert-Rejected 'column count'
Confirm-MatrixCheck ($original -ceq (Get-FileHash -LiteralPath $template).Hash) 'template unchanged'
"Passed $script:checks synthetic matrix checks. No native guest results were recorded."
