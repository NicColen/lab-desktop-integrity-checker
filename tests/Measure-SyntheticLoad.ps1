# Test-only stress check. No live sources, desktop configuration or policy changes.
param([ValidateRange(1,100000)][int]$Records=2000,[switch]$ProcessEvents)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
$root = Split-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) -Parent
$module = Import-Module (Join-Path $root 'src\LabIntegrity.psm1') -Force -PassThru
$base = Join-Path $root ('test-results\load-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $base
$inputPath = Join-Path $base 'generated.evtx'
[IO.File]::WriteAllText($inputPath,'Synthetic performance case with mock reader')
$out = Join-Path $base 'case'
$id='4672'
$details='<Data Name="PrivilegeList">SeBackupPrivilege</Data>'
if ($ProcessEvents) {
    $id='4688'
    $details='<Data Name="NewProcessId">0x25</Data><Data Name="NewProcessName">C:\Lab\Test.exe</Data><Data Name="TokenElevationType">%%1936</Data><Data Name="ProcessId">0x41</Data>'
}
$xml='<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>'+$id+'</EventID><Version>0</Version><TimeCreated SystemTime="2025-01-01T00:00:00Z"/><EventRecordID>NUMBER</EventRecordID><Channel>Security</Channel><Computer>LAB-A</Computer></System>' +
    '<EventData><Data Name="SubjectUserSid">S-1-5-21-11-22-33-1101</Data><Data Name="SubjectUserName">Example</Data><Data Name="SubjectDomainName">LAB-A</Data><Data Name="SubjectLogonId">0x17</Data>'+$details+'</EventData></Event>'
& $module {
    param($Size,$Example)
    $script:LoadSize=$Size
    $script:LoadXml=$Example
    function script:New-EvidenceReader($Path) {
        $mock=New-Object PSObject -Property @{Limit=$script:LoadSize;Index=0;Xml=$script:LoadXml}
        $mock | Add-Member ScriptMethod ReadEvent {
            if ($this.Index -ge $this.Limit) { return $null }
            $this.Index++
            return $this
        }
        $mock | Add-Member ScriptMethod ToXml { return $this.Xml.Replace('NUMBER',[string]$this.Index) }
        $mock | Add-Member ScriptMethod Dispose { }
        return $mock
    }
} $Records $xml
$options=@{ArchiveFile=$inputPath;OfflineOnly=$true;OutputDirectory=$out;CompanyITAdminSid='S-1-5-21-11-22-33-1101'}
if ($ProcessEvents) { $options.IncludeProcessCreation=$true }
$timer=[Diagnostics.Stopwatch]::StartNew()
try { $result=Invoke-LabCollection @options }
finally { Remove-Module $module }
$timer.Stop()
$peak=[Diagnostics.Process]::GetCurrentProcess().PeakWorkingSet64
$status=$result.Coverage[0]
if ($status.Status -ne 'Matches' -or $result.CandidateEvents -ne $Records -or $result.Review.ActorCounts.CompanyIT -ne $Records) {
    throw ('Synthetic load failed: ' + $status.Status + ' ' + $status.Error)
}
$bytes=0
foreach ($file in [IO.Directory]::GetFiles($out,'*',[IO.SearchOption]::AllDirectories)) { $bytes += (Get-Item -LiteralPath $file -Force).Length }
foreach ($name in @('events.csv','review.csv','observations.csv')) {
    $count=(Import-Csv (Join-Path $out $name) | Measure-Object).Count
    if ($count -ne $Records) { throw ('Wrong row count: ' + $name) }
}
if ($result.Review.ObservationGroups -ne $Records -or $result.Review.SessionLinks -ne 0 -or
    [regex]::Matches([IO.File]::ReadAllText((Join-Path $out 'management-summary.html')),'\bR[0-9]{6,10}\b').Count -ne $Records) {
    throw 'Large synthetic review did not reconcile.'
}
$version=(Import-Clixml (Join-Path $out 'run.clixml')).Version
"Version $version / event $id / $Records records / $($timer.ElapsedMilliseconds) ms / peak working set $peak bytes / case $bytes bytes / $out"
