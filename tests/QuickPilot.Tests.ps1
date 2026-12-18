#requires -Version 5.1
# Development host only. Stub every account, computer and Windows log access.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$repo = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $repo 'src\LabIntegrity.psm1') -Force
. (Join-Path $repo 'QuickPilot\Identity.ps1')
. (Join-Path $repo 'QuickPilot\Pilot.ps1')
. (Join-Path $repo 'QuickPilot\Report.ps1')
$kit = Join-Path $env:TEMP ('Pilot ' + [guid]::NewGuid().ToString('N').Substring(0,8))
$null = New-Item -ItemType Directory -Path $kit
$passed = 0
function Confirm-Check($Condition,$Message) {
    if (!$Condition) { throw "Failed $Message" }
    $script:passed++
    Write-Output ('PASS ' + $Message)
}
function Confirm-Rejection([scriptblock]$Action,[string]$Message) {
    $rejected = $false
    try { $null = & $Action } catch { $rejected = $_.Exception.Message -like $Message }
    Confirm-Check $rejected $Message
}
# Pin the two fixed invocations. Do not pass caller arguments or allow a
# second PowerShell command, persistent settings or fallback on policy failure.
foreach ($launcher in @('START-PILOT.cmd','TEST-ONLY.cmd')) {
    $lines = [IO.File]::ReadAllLines((Join-Path $repo ('QuickPilot\' + $launcher)))
    $modules = [array]::IndexOf($lines,'set "PSModulePath=%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules"')
    $local = [array]::IndexOf($lines,'setlocal')
    $entry = '"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0app\Start-Pilot.ps1"'
    if ($launcher -eq 'TEST-ONLY.cmd') { $entry += ' -TestOnly' }
    $commands = @($lines | Where-Object { $_ -match 'powershell\.exe|ExecutionPolicy|PSExecutionPolicyPreference' })
    Confirm-Check ($commands.Count -eq 1 -and $commands[0] -ceq $entry) ($launcher + ' requests the temporary policy only for its fixed pilot mode')
    Confirm-Check ($local -ge 0 -and $local -lt $modules -and $modules -lt [array]::IndexOf($lines,$entry)) ($launcher + ' isolates the Windows PowerShell module path in the local session')
}
$script:admin = 'IT&' + [char]0x6D4B + [char]0x8BD5
$script:sid = 'S-1-5-21-11-22-33-1001'
$script:computer = 'SAMPLE-PC'
$script:lookups = 0
$script:mode = 'ok'
function Get-PilotLocalUser([string]$Name) {
    $script:lookups++
    $id = $script:sid
    if ($script:mode -eq 'changed' -and $script:lookups -gt 1) { $id = 'S-1-5-21-11-22-33-1901' }
    if ($script:mode -eq 'builtin') { $id = 'S-1-5-21-11-22-33-500' }
    if ($script:mode -eq 'different') { $Name = 'Administrator' }
    [pscustomobject]@{Name=$Name;Sid=$id;Disabled=($script:mode -eq 'disabled');IsAdministrator=($script:mode -ne 'ordinary')}
}
function Get-PilotComputerName { $script:computer }
function Read-Host([string]$Prompt) { $script:answers.Dequeue() }
function Invoke-Trial($Selection,$Consent) {
    $script:answers = New-Object Collections.Queue
    foreach ($a in @($script:admin,$Selection,$Consent)) { $script:answers.Enqueue($a) }
    $script:lookups = 0
    Invoke-QuickPilot -Kit $kit -KitHash ('a' * 64)
}

$module = Get-Module LabIntegrity
& $module {
    $script:exports = @()
    $script:examples = @()
    function script:Get-DefaultArchiveRoot { throw 'Unexpected archive discovery' }
    function script:Get-ChannelConfiguration($Channel) {
        if ($Channel -eq 'Application') { throw (New-Object IO.FileNotFoundException 'fictional missing metadata') }
        $cfg = [pscustomobject]@{IsEnabled=$false;LogFilePath='X:\fictional.evtx';MaximumSizeInBytes=2048;LogMode='Circular'}
        $cfg | Add-Member ScriptMethod Dispose {}
        $cfg
    }
    function script:Export-ChannelEvidence($Channel,$Destination) {
        $script:exports += $Channel
        if ($Channel -eq 'Application') { throw (New-Object UnauthorizedAccessException 'fictional denial') }
        [IO.File]::WriteAllText($Destination,$Channel)
    }
    $script:nativeReader = (Get-Command New-EvidenceReader).ScriptBlock
    function script:New-EvidenceReader($Path) {
        # Keep the real missing-file probe, mock only the exported fixture files.
        if (![IO.File]::Exists($Path)) { return & $script:nativeReader $Path }
        if ([IO.File]::ReadAllText($Path) -eq 'Microsoft-Windows-Time-Service/Operational') { throw 'Synthetic reader failed before the first record' }
        $records = New-Object Collections.Queue
        if ([IO.File]::ReadAllText($Path) -eq 'Security') {
            foreach ($xml in $script:examples) { $records.Enqueue($xml) }
        }
        $reader = [pscustomobject]@{Records=$records}
        $reader | Add-Member ScriptMethod ReadEvent {
            if (!$this.Records.Count) { return $null }
            $record = [pscustomobject]@{Xml=$this.Records.Dequeue()}
            $record | Add-Member ScriptMethod ToXml { $this.Xml }
            $record | Add-Member ScriptMethod Dispose {}
            $record
        }
        $reader | Add-Member ScriptMethod Dispose {}
        $reader
    }
}
foreach ($name in @('PC\IT','IT@company','*','S-1-5-21-1-2-3-1001',' IT')) {
    Confirm-Rejection { Get-PilotIdentity $name } 'Enter just*'
}
Confirm-Check ($lookups -eq 0) 'rejected syntax never reaches the account API'
$script:mode = 'builtin'
Confirm-Rejection { Get-PilotIdentity $admin } 'Use the separately*'
$script:mode = 'disabled'
Confirm-Rejection { Get-PilotIdentity $admin } 'An enabled*'
$script:mode = 'ordinary'
Confirm-Rejection { Get-PilotIdentity $admin } 'The designated*'
$script:mode = 'different'
Confirm-Rejection { Get-PilotIdentity $admin } 'Could not confirm*'
$script:mode = 'ok'
Confirm-Rejection { Invoke-Trial '0,3' 'COLLECT' } 'Select numbers*'
Confirm-Rejection { Invoke-Trial '1,1' 'COLLECT' } 'Choose each*'
$cancelled = Invoke-Trial '1, 2' 'collect'
Confirm-Check (!$cancelled -and $lookups -eq 1) 'cancelled before recheck'
$script:mode = 'changed'
Confirm-Rejection { Invoke-Trial '1' 'COLLECT' } 'The designated account or computer changed*'
Confirm-Check (!(Test-Path -LiteralPath (Join-Path $kit 'Results')) -and !(& $module { $script:exports.Count })) 'all cancelled or rejected requests leave no reports or exports'
$script:mode = 'ok'
$script:lookups = 0
$sample = Invoke-QuickPilot -TestOnly -Kit $kit -KitHash ('a'*64)
Confirm-Check (!$sample.Incomplete -and $sample.Status -eq 'Sample test passed' -and $lookups -eq 0 -and !(& $module { $script:exports.Count })) 'sample uses XML only'
Confirm-Check ($sample.SampleCounts -ceq 'Fictional records: Company IT 1 / Other account 1 (expected 1 each)') 'verified sample displays both counts without opening HTML'
Confirm-Check ([IO.File]::ReadAllText($sample.Report).Contains('Policy ' + (Get-ExecutionPolicy) + ' &middot;')) 'sample report shows the effective PowerShell policy'
$sampleRoot = Split-Path -Parent $sample.Report
$casePath = Join-Path $sampleRoot 'Case'
$sampleRows = @(Import-Csv -LiteralPath (Join-Path $casePath 'events.csv'))
Confirm-Check ($sampleRows.Count -eq 2 -and $sampleRows[0].ActorClass -ceq 'CompanyIT' -and
    $sampleRows[1].ActorClass -ceq 'OtherAccount' -and $sampleRows[0].ActivityObject -ceq '' -and
    $sampleRows[0].EventId -eq '1102') 'sample produces both sparse 1102 rows with distinct subjects'
foreach ($table in 'activity.csv','clock.csv','timezone.csv','file-device.csv','correlations.csv') {
    Confirm-Check ([IO.File]::ReadAllLines((Join-Path $casePath $table)).Length -eq 1) ('sample writes just the header in '+$table)
}
Confirm-Check ([IO.File]::ReadAllText($sample.Report).Contains('V0.6.5-dev') -and
    [IO.File]::ReadAllText((Join-Path $casePath 'report.html')).Contains('V0.6.5-dev')) 'pilot and detailed report identify the revised collector'
Confirm-Check ([IO.File]::ReadAllText($sample.Report).Contains('EVTX reader check: <b>Ready</b>')) 'sample exercises the file reader without opening real logs'
& {
    function Get-LabEventReaderStatus { 'RuntimeUnavailable' }
    Confirm-Rejection { Invoke-Trial '1' 'COLLECT' } 'Windows event reader unavailable*'
    $noReader = Invoke-QuickPilot -TestOnly -Kit $kit -KitHash ('a'*64)
    $page = [IO.File]::ReadAllText($noReader.Report)
    Confirm-Check ($noReader.Incomplete -and $page.Contains('RuntimeUnavailable') -and $page.Contains('Other account <b>1') -and
        !$page.Contains('Sample test passed') -and !$lookups -and !(& $module { $script:exports.Count })) 'reader failure blocks live before lookup and prevents false sample pass despite working XML'
}
& {
    function New-PilotSample($Run) {
        foreach ($rid in 1001,1002) {
            $path = Join-Path $Run ('sample-'+$rid+'.xml')
            [IO.File]::WriteAllText($path,'<private-test-content>')
            $path
        }
    }
    $badSample = Invoke-QuickPilot -TestOnly -Kit $kit -KitHash ('a'*64)
    Confirm-Check (!$badSample.SampleCounts) 'a wholly unreadable sample withholds subject counts'
    $page = [IO.File]::ReadAllText($badSample.Report)
    Confirm-Check ($badSample.Incomplete -and $page -match 'LabIntegrity\.psm1 line [1-9][0-9]*' -and
        !$page.Contains('private-test-content') -and !$page.Contains('Sample test passed')) 'both broken samples give a safe location and never pass'
}
$examples = @(1001,1002 | ForEach-Object { [IO.File]::ReadAllText((Join-Path $sampleRoot ('sample-'+$_.ToString()+'.xml'))) })
& $module { param($Xml) $script:examples = $Xml } $examples
$trial = Invoke-Trial '' 'COLLECT'
Confirm-Check (!$trial.SampleCounts) 'live output never labels real subjects as fictional'
Confirm-Check (!$sample.LiveSummary -and $trial.LiveSummary.Contains('Security | Matches | Records 2 | Candidates 2') -and
    $trial.LiveSummary.Contains('Subjects | Company IT 1 | Other account 1')) 'live summary gives the source counts and subjects in the console'
$html = [IO.File]::ReadAllText($trial.Report)
$run = Split-Path -Parent $trial.Report
Confirm-Check (!$trial.Incomplete -and $lookups -eq 2 -and (& $module { $script:exports -join ',' }) -ceq 'Security') 'default exports Security alone exactly once after recheck'
Confirm-Check ($html.Contains('IT&amp;' + $admin.Substring(3)) -and $html.Contains('Company IT <b>1') -and $html.Contains('Other account <b>1')) 'Unicode name escaped and exact SID comparisons separate'
$map = Join-Path $run 'CompanyITAdmins.csv'
Confirm-Check ([IO.File]::ReadAllText($map).Trim().EndsWith('SAMPLE-PC,' + $sid)) 'fresh per-computer map'
$meta = Import-Clixml -LiteralPath (Join-Path $run 'Case\run.clixml')
Confirm-Check ($meta.ITPolicyMode -eq 'PerDesktop' -and $meta.ITMapSHA256 -eq (Get-Sha256 $map) -and $meta.SkipAutomaticArchives) 'pinned map and no archive discovery'
Confirm-Check ($trial.Manifest -eq (Get-Sha256 (Join-Path $run 'Case\manifest-sha256.csv')) -and !(Test-Path -LiteralPath (Join-Path $run 'Case\PILOT-RESULT.html'))) 'report outside unchanged case'
$check = [pscustomobject]@{ManifestSHA256=$trial.Manifest;Coverage=@(Import-Csv -LiteralPath (Join-Path $run 'Case\coverage.csv'))}
Confirm-Check (!(Test-PilotFiles $run $check ('0'*64))) 'reject a mismatched map digest'
$check.Coverage[0].EvidenceSHA256 = '0'*64
Confirm-Check (!(Test-PilotFiles $run $check $meta.ITMapSHA256)) 'reject a mismatched export digest'
$check.Coverage = @(Import-Csv -LiteralPath (Join-Path $run 'Case\coverage.csv'))
$check.ManifestSHA256 = '0'*64
Confirm-Check (!(Test-PilotFiles $run $check $meta.ITMapSHA256)) 'reject a mismatched case manifest'
$partial = Invoke-Trial '2,3' 'COLLECT'
$html = [IO.File]::ReadAllText($partial.Report)
Confirm-Check ($partial.Incomplete -and $html.Contains('Unavailable') -and $html.Contains('AccessFailure') -and $html.Contains('Disabled') -and $html.Contains('Empty') -and
    $partial.Status -like 'Incomplete*' -and $partial.LiveSummary.Contains('Account totals withheld')) 'disabled history attempted, empty separated from access and metadata failure'
$empty = Invoke-Trial '2' 'COLLECT'
Confirm-Check ($empty.Incomplete -and $empty.Status -like 'Review needed*' -and $empty.LiveSummary.Contains('No readable records') -and
    [IO.File]::ReadAllText($empty.Report).Contains('No readable records')) 'successful empty export warns in console and HTML'
$failedRead = Invoke-Trial '4' 'COLLECT'
Confirm-Check ($failedRead.Incomplete -and $failedRead.Status -like 'Incomplete*' -and $failedRead.LiveSummary.Contains('ReadFailure') -and
    $failedRead.LiveSummary.Contains('No records could be interpreted') -and $failedRead.LiveSummary.Contains('Account totals withheld') -and
    ![IO.File]::ReadAllText($failedRead.Report).Contains('verified export was empty')) 'an acquired export which fails at the first read never looks empty'
function Set-PilotRecords([string[]]$Rows) {
    & $module { param($Xml) $script:examples = $Xml } $Rows
}
$loss = $examples[0].Replace('<EventID>1102','<EventID>1101') -replace '<UserData>.*</UserData>', '<UserData><AuditEventsDropped xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog"><Reason>0</Reason></AuditEventsDropped></UserData>'
Set-PilotRecords @($loss,$loss.Replace('1001','1002'))
$warning = Invoke-Trial '1' 'COLLECT'
$warningPath = Join-Path (Split-Path -Parent $warning.Report) 'Case'
$warningReview = @(Import-Csv -LiteralPath (Join-Path $warningPath 'review.csv'))
Confirm-Check ($warning.Incomplete -and $warning.Status -like 'Review needed*' -and $warning.LiveSummary.Contains('Event 1101 notices 2') -and
    $warning.LiveSummary.Contains('Records 2 | Candidates 2') -and [IO.File]::ReadAllText($warning.Report).Contains('Audit loss')) 'audit loss warns even when every record was read'
Confirm-Check (@($warningReview | Where-Object { $_.ItemType -eq 'Event' -and $_.ActorClass -eq 'Unknown' -and !$_.SubjectUserSid -and $_.ReviewFlag -eq 'Priority review' }).Count -eq 2 -and
    @($warningReview | Where-Object { $_.SourceStatus -eq 'AuditLoss' }).Count -eq 1) 'two verified notices yield two unattributed candidates and one source limitation'
foreach ($pageName in 'report.html','management-summary.html') {
    Confirm-Check ([IO.File]::ReadAllText((Join-Path $warningPath $pageName)).Contains('Audit loss')) ('coverage warning appears in ' + $pageName)
}
$mixed = Invoke-Trial '1,2' 'COLLECT'
Confirm-Check ($mixed.Status -like 'Review needed*' -and $mixed.LiveSummary.Contains('Audit loss') -and
    $mixed.LiveSummary.Contains('No readable records')) 'independent sources retain both warnings'
Set-PilotRecords @($loss.Replace('<Reason>0</Reason>',''))
$uncertain = Invoke-Trial '1' 'COLLECT'
Confirm-Check ($uncertain.Status -like 'Incomplete*' -and $uncertain.LiveSummary.Contains('UnsupportedSchema') -and
    !$uncertain.LiveSummary.Contains('Audit loss')) 'malformed notice is not promoted to a confirmed audit gap'
Set-PilotRecords @($loss.Replace('Microsoft-Windows-Eventlog','Unrelated'))
$none = Invoke-Trial '1' 'COLLECT'
Confirm-Check (!$none.Incomplete -and $none.LiveSummary.Contains('NoMatches | Records 1 | Candidates 0') -and
    !$none.LiveSummary.Contains('No readable records')) 'nonempty log with no matches remains distinct from empty'
$target = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/>' +
    '<EventID>4624</EventID><Version>0</Version><TimeCreated SystemTime="2025-01-01T00:00:00Z"/><EventRecordID>100</EventRecordID><Channel>Security</Channel><Computer>SAMPLE-PC</Computer></System>' +
    '<EventData><Data Name="SubjectUserSid">S-1-5-18</Data><Data Name="SubjectUserName">SYSTEM</Data><Data Name="SubjectDomainName">LAB</Data><Data Name="SubjectLogonId">0x3e7</Data>' +
    '<Data Name="TargetUserSid">S-1-5-21-11-22-33-1001</Data><Data Name="TargetUserName">SAMPLE</Data><Data Name="TargetDomainName">LAB</Data><Data Name="TargetLogonId">0x82</Data><Data Name="LogonType">2</Data></EventData></Event>'
Set-PilotRecords @($target)
$roles = Invoke-Trial '1' 'COLLECT'
foreach ($text in @($roles.LiveSummary,[IO.File]::ReadAllText($roles.Report))) {
    Confirm-Check ($text.Contains('No comparable subject SID') -and $text.Contains('Targets | Company IT 1 | Other account 0') -and
        $text.Contains('Group members | Company IT 0 | Other account 0') -and !$text.Contains('SID comparison not exercised')) 'target match is visible despite a SYSTEM requester'
}
Set-PilotRecords $examples
$script:computer = 'SAMPLE-PC.example'
$unmapped = Invoke-Trial '1' 'COLLECT'
$html = [IO.File]::ReadAllText($unmapped.Report)
Confirm-Check ($unmapped.Incomplete -and $html.Contains('different computer name') -and $html.Contains('Company IT <b>0')) 'no implicit short-name alias'
$script:computer = 'SAMPLE-PC'
& $module { $script:examples = @($script:examples[0].Replace('<Version>0','<Version>9')) }
$schema = Invoke-Trial '1' 'COLLECT'
Confirm-Check ($schema.Incomplete -and [IO.File]::ReadAllText($schema.Report).Contains('UnsupportedSchema')) 'unsupported schema flagged'
# Inject a verification error without touching even the synthetic case.
function Test-PilotFiles { return $false }
$unverifiedSample = Invoke-QuickPilot -TestOnly -Kit $kit -KitHash ('a'*64)
Confirm-Check ($unverifiedSample.Incomplete -and !$unverifiedSample.SampleCounts) 'unverified sample withholds console counts'
$failed = Invoke-Trial '1' 'COLLECT'
$html = [IO.File]::ReadAllText($failed.Report)
Confirm-Check ($failed.Incomplete -and !$failed.LiveSummary -and $html.Contains('Attribution withheld') -and !$html.Contains('href=')) 'unverified case withholds counts and report links'
# Simulate the reported kind of error, without reading a host account or log.
function Invoke-LabCollection {
    param([switch]$PreviewOnly)
    if ($PreviewOnly) { return }
    throw 'Fictional private error details about PSObject'
}
Confirm-Rejection { Invoke-QuickPilot -TestOnly -Kit $kit -KitHash ('a'*64) } 'Incomplete pilot while collecting and reading evidence*'
$diagnostics = @(Get-ChildItem -LiteralPath $kit -Recurse -File -Filter 'INCOMPLETE.txt')
Confirm-Check ($diagnostics.Count -eq 1) 'one diagnostic for a failed run'
$diagnostic = [IO.File]::ReadAllText($diagnostics[0].FullName)
Confirm-Check ($diagnostic.Contains('PowerShell ' + $PSVersionTable.PSVersion) -and $diagnostic -match 'QuickPilot\.Tests\.ps1 line [1-9][0-9]*' -and
    !$diagnostic.Contains($repo) -and !$diagnostic.Contains('Fictional private')) 'failed sample records runtime and script position without paths or error text'
Write-Output ("Passed $passed pilot checks. Fictional output in " + $kit)
