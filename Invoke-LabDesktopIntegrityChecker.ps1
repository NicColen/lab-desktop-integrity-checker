#requires -Version 2.0
[CmdletBinding(DefaultParameterSetName='Collect')]
param(
    [Parameter(Mandatory=$true,ParameterSetName='Collect')][string]$OutputDirectory,
    [Parameter(ParameterSetName='Collect')][string[]]$ArchiveRoot,
    [Parameter(ParameterSetName='Collect')][string[]]$Channels,
    [Parameter(ParameterSetName='Collect')][switch]$OfflineOnly,
    [Parameter(ParameterSetName='Collect')][string[]]$ArchiveFile,
    [Parameter(ParameterSetName='Collect')][switch]$SkipAutomaticArchives,
    [Parameter(ParameterSetName='Collect')][switch]$PreviewOnly,
    [Parameter(ParameterSetName='Collect')][string]$ExpectedMapSHA256,
    [Parameter(ParameterSetName='Collect')][string]$ExpectedFileScopeSHA256,
    [Parameter(Mandatory=$true,ParameterSetName='Guided')][switch]$Guided,
    [switch]$IncludeProcessCreation,
    [switch]$IncludeScriptMetadata,
    [string]$FileReviewPaths,
    [string]$CompanyITAdminSid,
    [string]$CompanyITAdminMap
)
$ErrorActionPreference = 'Stop'
$kitRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Import-Module (Join-Path $kitRoot 'src\LabIntegrity.psm1') -Force

# An IT-prepared kit pins one policy. Never fall back from an unknown
# desktop to a global SID or allow an operator to replace the kit map.
$mapFile = Join-Path $kitRoot 'CompanyITAdmins.csv'
$sidFile = Join-Path $kitRoot 'CompanyITAdmin.sid'
$hasSidFile = Test-Path -LiteralPath $sidFile -ErrorAction Stop
if (Test-Path -LiteralPath $mapFile -ErrorAction Stop) {
    if ($PSBoundParameters.ContainsKey('CompanyITAdminMap')) {
        throw 'This kit already contains CompanyITAdmins.csv. Remove the alternate map argument.'
    }
    $CompanyITAdminMap = $mapFile
    $PSBoundParameters['CompanyITAdminMap'] = $mapFile
}
if ($CompanyITAdminMap -and ($CompanyITAdminSid -or $hasSidFile)) {
    throw 'Conflicting desktop map and single IT SID. Keep only the desktop map for local accounts.'
}
if ($hasSidFile) {
    $pinnedSid = [IO.File]::ReadAllText($sidFile).Trim()
    if (!$pinnedSid -or ($CompanyITAdminSid -and $CompanyITAdminSid -cne $pinnedSid)) {
        throw 'The kit SID is empty or conflicts with the supplied SID. Check CompanyITAdmin.sid.'
    }
    $CompanyITAdminSid = $pinnedSid
    $PSBoundParameters['CompanyITAdminSid'] = $pinnedSid
}
$scopeFile = Join-Path $kitRoot 'FileReviewPaths.csv'
if (Test-Path -LiteralPath $scopeFile -ErrorAction Stop) {
    if ($PSBoundParameters.ContainsKey('FileReviewPaths')) {
        throw 'This kit already contains FileReviewPaths.csv. Remove the alternate path list argument.'
    }
    $FileReviewPaths = $scopeFile
    $PSBoundParameters['FileReviewPaths'] = $scopeFile
}
if (!$Guided) {
    Invoke-LabCollection @PSBoundParameters
    return
}

Write-Host 'Lab Desktop Integrity Checker | Authorized lab records only'
if (!$CompanyITAdminMap) {
    throw 'Guided collection requires CompanyITAdmins.csv. Use the template and verified local IT SIDs.'
}
$selection = @{CompanyITAdminMap=$CompanyITAdminMap; SkipAutomaticArchives=$true}
if ($PSBoundParameters.ContainsKey('FileReviewPaths')) { $selection.FileReviewPaths = $FileReviewPaths }
Write-Host '1  One approved saved EVTX file'
Write-Host '2  Selected full channels on this lab-only desktop'
$mode = Read-Host 'Choose 1 or 2. Press Enter to cancel'
if ($mode -eq '1') {
    $selection.OfflineOnly = $true
    $selection.ArchiveFile = (Read-Host 'Full path of the saved EVTX file').Trim().Trim('"')
    if (!$selection.ArchiveFile) { return }
} elseif ($mode -eq '2') {
    $choices = @{'1'='Security'; '2'='System'; '3'='Microsoft-Windows-Time-Service/Operational'; '4'='Application';
        '5'='Microsoft-Windows-Windows Defender/Operational'; '6'='Microsoft-Windows-PowerShell/Operational'}
    Write-Host '1 Security     2 System     3 Time-Service Operational'
    Write-Host '4 Application  5 Defender Operational   6 PowerShell Operational (requires explicit authorization)'
    $numbers = Read-Host 'Channel numbers separated by commas'
    if (!$numbers) { return }
    $selection.Channels = @()
    foreach ($number in $numbers.Split(',')) {
        $channel = $choices[$number.Trim()]
        if (!$channel) { throw 'Invalid channel selection.' }
        if ($selection.Channels -notcontains $channel) { $selection.Channels += $channel }
    }
} else { return }
$selection.OutputDirectory = (Read-Host 'Full path of a NEW case folder, for example E:\Cases\Pilot001').Trim().Trim('"')
if (!$selection.OutputDirectory) { return }
if (!$IncludeProcessCreation -and ($mode -eq '1' -or $selection.Channels -contains 'Security')) {
    $IncludeProcessCreation = (Read-Host 'Type PROCESS to review high-volume process creation. Enter skips it') -ceq 'PROCESS'
}
if (!$IncludeScriptMetadata -and ($mode -eq '1' -or $selection.Channels -contains $choices['6'])) {
    $IncludeScriptMetadata = (Read-Host 'Only if authorized, type SCRIPT for script metadata. Full logs may contain script text. Enter skips this check') -ceq 'SCRIPT'
    if (!$IncludeScriptMetadata -and $mode -eq '2') {
        Write-Host 'PowerShell export cancelled. Reselect channels without PowerShell to continue.'
        return
    }
}
$selection.IncludeProcessCreation = [bool]$IncludeProcessCreation
$selection.IncludeScriptMetadata = [bool]$IncludeScriptMetadata
$preview = Invoke-LabCollection @selection -PreviewOnly
$preview | Format-List ITPolicyMode,ITMapEntries,ITMapSHA256,FileScopeEntries,FileScopeSHA256,IncludeProcessCreation,IncludeScriptMetadata,OutputDirectory,FileSystem,AvailableBytes,KnownInputBytes,UnknownSizes,Elevated,ExecutionPolicy,DestinationWriteAccess | Out-Host
$preview.Sources | Format-List Kind,Source,Path,Enabled,EstimatedBytes,Status,Error | Out-Host
foreach ($warning in $preview.Warnings) { Write-Warning $warning }
if ($mode -eq '1' -and $preview.Sources[0].Status -ne 'MetadataOnly') {
    throw 'Check the saved file path and permissions before continuing.'
}
if ((Read-Host 'Type COLLECT to preserve the listed sources and create the review') -cne 'COLLECT') { return }
$selection.ExpectedMapSHA256 = $preview.ITMapSHA256
if ($preview.FileScopeSHA256) { $selection.ExpectedFileScopeSHA256 = $preview.FileScopeSHA256 }
$result = Invoke-LabCollection @selection
Write-Host ('Review report: ' + (Join-Path $result.OutputDirectory 'report.html'))
Write-Host ('Restricted management summary: ' + (Join-Path $result.OutputDirectory 'management-summary.html'))
Write-Host ('Observation groups: ' + $result.Review.ObservationGroups + '  Possible session links: ' + $result.Review.SessionLinks)
Write-Host ('Retain this manifest SHA-256 separately: ' + $result.ManifestSHA256)
Write-Host ('Events: ' + $result.CandidateEvents + '  Coverage flags: ' + $result.Review.CoverageFlags)
Write-Host ('Events without a usable desktop mapping: ' + $result.Review.MappingGaps)
Write-Host ('File candidates: ' + $result.Review.FileCandidates + '  Device candidates: ' + $result.Review.DeviceCandidates)
Write-Host ('Software, control and reliability candidates: ' + $result.Review.ActivityCandidates)
$result.Coverage | Format-List Source,Status,Records,Matches,FileReviewStatus,FileReviewIssue,ProcessCreationSkipped,ScriptMetadataSkipped,Error | Out-Host
