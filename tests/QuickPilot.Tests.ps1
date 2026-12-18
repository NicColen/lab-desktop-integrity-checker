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
    function script:New-EvidenceReader($Path) {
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
Confirm-Check ([IO.File]::ReadAllText($sample.Report).Contains('V0.6.1-dev') -and
    [IO.File]::ReadAllText((Join-Path $casePath 'report.html')).Contains('V0.6.1-dev')) 'pilot and detailed report identify the revised collector'
$examples = @(1001,1002 | ForEach-Object { [IO.File]::ReadAllText((Join-Path $sampleRoot ('sample-'+$_.ToString()+'.xml'))) })
& $module { param($Xml) $script:examples = $Xml } $examples
$trial = Invoke-Trial '' 'COLLECT'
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
Confirm-Check ($partial.Incomplete -and $html.Contains('Unavailable') -and $html.Contains('AccessFailure') -and $html.Contains('Disabled') -and $html.Contains('NoMatches') -and $html.Contains('SID comparison not exercised')) 'disabled history attempted, empty separated from access and metadata failure'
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
$failed = Invoke-Trial '1' 'COLLECT'
$html = [IO.File]::ReadAllText($failed.Report)
Confirm-Check ($failed.Incomplete -and $html.Contains('Attribution withheld') -and !$html.Contains('href=')) 'unverified case withholds counts and report links'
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
