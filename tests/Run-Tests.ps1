$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$root = Split-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) -Parent
Import-Module (Join-Path $root 'src\LabIntegrity.psm1') -Force
$testRoot = Join-Path $root ('test-results\run-'+[Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $testRoot -Force
$script:passed = 0
function Assert($Condition,$Message) { if (-not $Condition) { throw ('FAIL: '+$Message) }; $script:passed++; Write-Output ('PASS: '+$Message) }
# Windows 7 sample regression. Exercise sparse rows and tables without
# records under strict mode, independently of the host's foreach semantics.
$legacyDir = Join-Path $testRoot 'legacy'
$null = New-Item -ItemType Directory -Path $legacyDir
& (Get-Module LabIntegrity) {
    param($Folder)
    $cols = @('Only','Absent','Number','Flag','Blank','Formula')
    $row = New-Row @{Only='quoted "text"';Number=0;Flag=$false;Blank=$null;Formula='=3+2'}
    Write-TableCsv @($row) (Join-Path $Folder 'sparse.csv') $cols
    Write-TableCsv $null (Join-Path $Folder 'empty.csv') $cols
} $legacyDir
$sparse = Import-Csv (Join-Path $legacyDir 'sparse.csv')
Assert ($sparse.Only -ceq 'quoted "text"' -and $sparse.Absent -ceq '' -and $sparse.Blank -ceq '' -and
    $sparse.Number -ceq '0' -and $sparse.Flag -ceq 'False' -and $sparse.Formula -ceq "'=3+2") 'strict sparse rows preserve zero, false, quoting and formula protection'
Assert ([IO.File]::ReadAllLines((Join-Path $legacyDir 'empty.csv')).Length -eq 1) 'a null table produces a header with no invented records'
$legacyLookups = @(Get-ChildItem -LiteralPath (Join-Path $root 'src') -Filter '*.ps*1' | Where-Object {
    [IO.File]::ReadAllText($_.FullName) -match '(?i)\.PSObject\b'
})
Assert ($legacyLookups.Count -eq 0) 'collector and reports avoid the intrinsic property lookup seen in the Windows 7 failure'
# The Windows 7 PS2 sample failed on a one-node XPathNodeList even though
# the same input passed on the newer host. Check all parser assignments.
$unsafeNodeAccess = @()
foreach ($sourceFile in (Get-ChildItem -LiteralPath (Join-Path $root 'src') -Filter '*.ps*1')) {
    $code = [IO.File]::ReadAllText($sourceFile.FullName)
    foreach ($assignment in [regex]::Matches($code,'(?i)(\$\w+)\s*=\s*\$[\w.()]+\.SelectNodes\(')) {
        if ($code -match ([regex]::Escape($assignment.Groups[1].Value) + '\s*\[')) {
            $unsafeNodeAccess += $sourceFile.Name
        }
    }
}
Assert (!$unsafeNodeAccess.Count) ('XML node lists avoid bracket access on Windows PowerShell 2 ' + ($unsafeNodeAccess -join ', '))
$runtimeText = [IO.File]::ReadAllText((Join-Path $root 'src\LabIntegrity.psm1'))
Assert ($runtimeText -notmatch '\[System\.Diagnostics\.Eventing\.Reader\.') 'no unconditional event reader type literal in error handling or offline XML'
Assert ((Get-LabEventReaderStatus) -ceq 'Ready') 'installed reader reaches the native missing-file check without opening a log'
$bindingFailure = & (Get-Module LabIntegrity) {
    function New-EvidenceReader($Path) { throw (New-Object MissingMethodException 'No matching reader constructor') }
    Get-LabEventReaderStatus
}
Assert ($bindingFailure -ceq 'RuntimeUnavailable') 'constructor failure cannot pass the reader check'
$accessFailure = & (Get-Module LabIntegrity) {
    function New-EvidenceReader($Path) { throw (New-Object UnauthorizedAccessException 'Access denied') }
    Get-LabEventReaderStatus
}
Assert ($accessFailure -ceq 'RuntimeUnavailable') 'access denied cannot masquerade as a successful probe'
Assert (!$runtimeText.Contains('EventLogQuery')) 'full-file reading avoids the query constructor that failed in revision 5'
$missingLog = & (Get-Module LabIntegrity) {
    $api = Get-LabEventApi
    $type = $api.EventLogReader.Assembly.GetType('System.Diagnostics.Eventing.Reader.EventLogNotFoundException',$true)
    [Activator]::CreateInstance($type)
}
try { throw (New-Object System.Exception('wrapped',$missingLog)) } catch { $missingStatus = Get-FailureStatus $_ }
Assert ($missingStatus -ceq 'Unavailable') 'wrapped event log not found is still a missing source'
function Event($Provider,$Id,$Version,$Payload) {
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="'+$Provider+'"/><EventID>'+$Id+'</EventID><Version>'+$Version+'</Version><TimeCreated SystemTime="2025-01-01T00:00:00Z"/><EventRecordID>7</EventRecordID><Channel>Security</Channel><Computer>LAB-SYNTHETIC</Computer></System>'+$Payload+'</Event>'
}
$clockSubject = '<Data Name="SubjectUserSid">S-1-5-19</Data><Data Name="SubjectUserName">&#x6D4B;&#x8BD5;</Data><Data Name="SubjectDomainName">LAB</Data><Data Name="SubjectLogonId">0x17</Data>'
$clockProcess = '<Data Name="ProcessId">0x34</Data><Data Name="ProcessName">C:\Lab\Clock.exe</Data>'
$oldTime = '<Data Name="PreviousTime">2025-01-02T00:00:00.123456700Z</Data>'
$newTime = '<Data Name="NewTime">2025-01-01T00:00:00Z</Data>'
$clock = Event 'Microsoft-Windows-Security-Auditing' 4616 1 ('<EventData>' + $clockSubject + $clockProcess + $oldTime + $newTime + '</EventData>')
$parsed = Convert-EventXml $clock
Assert ($parsed.Category -eq 'Clock' -and $parsed.Schema -eq 'DocumentedFields' -and $parsed.SubjectUserName.Length -eq 2 -and $parsed.PreviousTime -ceq '2025-01-02T00:00:00.123456700Z' -and !$parsed.PayloadIssue) '4616 preserves fractional time and Chinese account in a complete version 1 payload'
$clockV0 = Event 'Microsoft-Windows-Security-Auditing' 4616 0 ('<EventData>' + $clockSubject + $oldTime + $newTime + '</EventData>')
Assert ((Convert-EventXml $clockV0).Schema -eq 'DocumentedFields') '4616 version 0 has no process fields'
$clearSubject = '<SubjectUserSid>S-1-5-19</SubjectUserSid><SubjectUserName>LAB</SubjectUserName><SubjectDomainName>LABDOMAIN</SubjectDomainName><SubjectLogonId>0x17</SubjectLogonId>'
$cleared = Event 'Microsoft-Windows-Eventlog' 1102 0 ('<UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">' + $clearSubject + '</LogFileCleared></UserData>')
$parsed = Convert-EventXml $cleared
Assert ($parsed.Category -eq 'LogIntegrity' -and $parsed.SubjectUserName -eq 'LAB' -and $parsed.Schema -eq 'DocumentedFields' -and !$parsed.PayloadIssue) '1102 Eventlog provider and complete namespaced UserData'
Assert ($parsed.Computer -ceq 'LAB-SYNTHETIC') '1102 reads exactly one scalar Computer from the XML node list'
$nestedComputer = $cleared.Replace('<Computer>LAB-SYNTHETIC</Computer>','<Computer><Alias>LAB-SYNTHETIC</Alias></Computer>')
Assert ((Convert-EventXml $nestedComputer).Computer -ceq '') 'nested Computer cannot supply the desktop identity'

$incompleteClock = $clock.Replace($oldTime,'<Data Name="PreviousTime"/>').Replace($newTime,'<Data Name="NewTime">   </Data>')
$incompleteClear = $cleared.Replace($clearSubject,'')
$partialActor = $cleared.Replace('<SubjectUserSid>S-1-5-19</SubjectUserSid>', '<SubjectUserSid>  </SubjectUserSid>')
$parsed = Convert-EventXml $partialActor
Assert ($parsed.Schema -eq 'UnsupportedSchema' -and $parsed.PayloadIssue -match 'SubjectUserSid' -and $parsed.SubjectUserName -ceq 'LAB') '1102 flags a blank subject field and preserves available subject text'
$missingTime = Convert-EventXml ($clock.Replace($newTime,''))
Assert ($missingTime.Schema -eq 'UnsupportedSchema' -and $missingTime.PayloadIssue -match 'NewTime' -and $missingTime.PreviousTime -ceq '2025-01-02T00:00:00.123456700Z') '4616 flags a missing timestamp and preserves its supplied counterpart'
$malformedTime = Convert-EventXml ($clock.Replace('2025-01-01T00:00:00Z','2025-02-30T00:00:00Z'))
Assert ($malformedTime.Schema -eq 'UnsupportedSchema' -and $malformedTime.PayloadIssue -match 'NewTime') '4616 flags an invalid calendar date'
$badOffset = Convert-EventXml ($clock.Replace('2025-01-01T00:00:00Z','2025-01-01T00:00:00+50:01'))
Assert ($badOffset.Schema -eq 'UnsupportedSchema' -and $badOffset.Category -eq 'Clock' -and $badOffset.PayloadIssue -match 'NewTime') 'out-of-range timestamp offset leaves the event available for review'
$noProcess = Convert-EventXml ($clock.Replace($clockProcess,''))
Assert ($noProcess.Schema -eq 'UnsupportedSchema' -and $noProcess.PayloadIssue -match 'ProcessId' -and $noProcess.PayloadIssue -match 'ProcessName') '4616 version 1 identifies missing process fields'
$mixed = $incompleteClear.Replace('<UserData>',('<EventData>' + $clockSubject + '</EventData><UserData>'))
$parsed = Convert-EventXml $mixed
Assert ($parsed.Schema -eq 'UnsupportedSchema' -and $parsed.PayloadIssue -match 'SubjectUserName' -and !$parsed.SubjectUserName) 'EventData cannot complete an empty 1102 clearance payload'
$foreignName = $cleared.Replace('<SubjectUserName>LAB','<SubjectUserName xmlns="urn:other">LAB')
$parsed = Convert-EventXml $foreignName
Assert ($parsed.Schema -eq 'UnsupportedSchema' -and !$parsed.SubjectUserName -and $parsed.PayloadIssue -match 'SubjectUserName') '1102 ignores a subject name in the wrong namespace'
Assert ((Convert-EventXml (Event 'Microsoft-Windows-Security-Auditing' 1102 0 '<EventData/>')).Category -eq 'Unrelated') 'same ID with wrong provider is unrelated'
Assert ((Convert-EventXml (Event 'Microsoft-Windows-Security-Auditing' 4616 99 '<EventData/>')).Schema -eq 'UnsupportedSchema') 'unknown clock version is unsupported'
Assert ((Convert-EventXml (Event 'Microsoft-Windows-Kernel-General' 22 0 '<EventData/>')).Schema -eq 'BuildValidationRequired') 'time-zone event remains unvalidated'
$registry = Event 'Microsoft-Windows-Security-Auditing' 4657 0 '<EventData><Data Name="ObjectName">\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\TimeZoneInformation</Data></EventData>'
Assert ((Convert-EventXml $registry).Category -eq 'TimeZoneRegistryCandidate') 'registry control-set path candidate'
$rejected = $false
try { Convert-EventXml '<!DOCTYPE Event [<!ENTITY x SYSTEM "file:///does-not-exist">]><Event>&x;</Event>' | Out-Null } catch { $rejected=$true }
Assert $rejected 'DTD and external entity rejected'
$inputRoot = Join-Path $testRoot 'inputs'; $null = New-Item -ItemType Directory -Path $inputRoot
$clockPath = Join-Path $inputRoot 'clock.xml'; [IO.File]::WriteAllText($clockPath,$clock)
$clearPath = Join-Path $inputRoot 'clear.xml'; [IO.File]::WriteAllText($clearPath,$cleared)
$unrelatedPath = Join-Path $inputRoot 'unrelated.xml'; [IO.File]::WriteAllText($unrelatedPath,(Event 'Unrelated' 4616 0 '<EventData/>'))
$unknownPath = Join-Path $inputRoot 'unknown.xml'; [IO.File]::WriteAllText($unknownPath,(Event 'Microsoft-Windows-Kernel-General' 24 5 '<EventData/>'))
$invalidPath = Join-Path $inputRoot 'invalid.xml'; [IO.File]::WriteAllText($invalidPath,'<broken>')
$incompleteClockPath = Join-Path $inputRoot 'incomplete-4616.xml'
$incompleteClearPath = Join-Path $inputRoot 'incomplete-1102.xml'
[IO.File]::WriteAllText($incompleteClockPath,$incompleteClock)
[IO.File]::WriteAllText($incompleteClearPath,$incompleteClear)
$badEvtx = Join-Path $inputRoot 'broken.evtx'; [IO.File]::WriteAllText($badEvtx,'Not a real EVTX')
[IO.File]::SetAttributes($badEvtx, ([IO.File]::GetAttributes($badEvtx) -bor [IO.FileAttributes]::Hidden))
$before = Get-Sha256 $clockPath
$out = Join-Path $testRoot 'collection'
$result = Invoke-LabCollection -OutputDirectory $out -OfflineOnly -ArchiveRoot @($inputRoot,(Join-Path $testRoot 'missing')) -XmlFixture @($clockPath,$clearPath,$unrelatedPath,$unknownPath,$invalidPath,$incompleteClockPath,$incompleteClearPath,(Join-Path $inputRoot 'missing.xml'))
$coverage = @(Import-Csv (Join-Path $out 'coverage.csv'))
Assert (@($coverage | Where-Object { $_.Source -eq $clockPath -and $_.Status -eq 'Matches' }).Count -eq 1) 'full collection reports matches'
Assert (@($coverage | Where-Object { $_.Source -eq $unrelatedPath -and $_.Status -eq 'NoMatches' }).Count -eq 1) 'no matches is explicit'
Assert (@($coverage | Where-Object { $_.Status -eq 'Unavailable' }).Count -eq 2) 'missing file and discovery directory are unavailable'
Assert (@($coverage | Where-Object { $_.Source -eq $unknownPath -and $_.Status -eq 'UnsupportedSchema' }).Count -eq 1) 'unvalidated candidate is not no matches'
Assert (@($coverage | Where-Object { $_.Source -eq $invalidPath -and $_.Status -eq 'Partial' }).Count -eq 1) 'malformed XML is partial'
$parseError = @($coverage | Where-Object { $_.Source -eq $invalidPath })[0].Error
Assert ($parseError -match 'LabIntegrity\.psm1 line [1-9][0-9]*' -and $parseError -notmatch 'broken' -and !$parseError.Contains($root)) 'XML failure identifies the script line without disclosing XML or paths'
Assert (@($coverage | Where-Object { $_.Source -eq $badEvtx -and $_.Status -eq 'ReadFailure' -and $_.EvidenceSHA256 }).Count -eq 1) 'corrupt EVTX retained and hashed before native reader failure'
Assert ((Get-Sha256 $clockPath) -eq $before) 'source unchanged'
$events = @(Import-Csv (Join-Path $out 'events.csv'))
foreach ($path in @($incompleteClockPath,$incompleteClearPath)) {
    $sourceRows = @($coverage | Where-Object { $_.Source -eq $path })
    $candidates = @($events | Where-Object { $_.Source -eq $path })
    Assert ($sourceRows.Count -eq 1 -and $sourceRows[0].Status -eq 'UnsupportedSchema' -and $sourceRows[0].Unsupported -eq '1' -and $sourceRows[0].Matches -eq '1' -and $sourceRows[0].ParseFailures -eq '0') ('incomplete payload retained and counted in coverage for ' + [IO.Path]::GetFileName($path))
    Assert ($candidates.Count -eq 1 -and $candidates[0].Schema -eq 'UnsupportedSchema' -and $candidates[0].PayloadIssue -and (Get-Sha256 $path) -eq $candidates[0].EvidenceSHA256) 'flagged candidate is linked to its original evidence bytes'
}
$clockRow = @($events | Where-Object { $_.Source -eq $incompleteClockPath })[0]
$clearRow = @($events | Where-Object { $_.Source -eq $incompleteClearPath })[0]
Assert ($clockRow.Category -eq 'Clock' -and $clockRow.PayloadIssue -match 'PreviousTime' -and $clockRow.PayloadIssue -match 'NewTime') '4616 reports empty and whitespace time values by name'
Assert ($clearRow.Category -eq 'LogIntegrity' -and $clearRow.PayloadIssue -match 'SubjectUserSid' -and $clearRow.PayloadIssue -match 'SubjectUserName' -and $clearRow.PayloadIssue -match 'SubjectDomainName' -and $clearRow.PayloadIssue -match 'SubjectLogonId') '1102 reports the missing fields of an empty LogFileCleared payload'
$manifest = @(Import-Csv (Join-Path $out 'manifest-sha256.csv'))
$copied = @($coverage | Where-Object { $_.Source -eq $badEvtx })[0]
$hiddenRelative = $copied.Evidence.Substring($out.Length + 1)
$hiddenRows = @($manifest | Where-Object { $_.Path -eq $hiddenRelative })
Assert (([IO.File]::GetAttributes($copied.Evidence) -band [IO.FileAttributes]::Hidden) -and $hiddenRows.Count -eq 1 -and $hiddenRows[0].SHA256 -eq (Get-Sha256 $badEvtx) -and [long]$hiddenRows[0].Bytes -eq $copied.SourceBytes) 'manifest includes hidden EVTX copy once with original size and SHA-256 despite read failure'
$actualPaths = @([IO.Directory]::GetFiles($out,'*',[IO.SearchOption]::AllDirectories) | ForEach-Object { $_.Substring($out.Length + 1) } | Where-Object { $_ -ne 'manifest-sha256.csv' })
$listedPaths = @($manifest | ForEach-Object { $_.Path })
Assert (@(Compare-Object $actualPaths $listedPaths).Count -eq 0) 'manifest paths exactly match independent enumeration including hidden files'
foreach ($entry in $manifest) { Assert ((Get-Sha256 (Join-Path $out $entry.Path)) -eq $entry.SHA256) ('manifest verifies '+$entry.Path) }
$blocked = $false; try { Invoke-LabCollection -OutputDirectory $out -OfflineOnly | Out-Null } catch { $blocked=$true }
Assert $blocked 'existing output rejected'
$blocked = $false; try { Invoke-LabCollection -OutputDirectory (Join-Path $inputRoot 'nested') -ArchiveRoot $inputRoot -OfflineOnly | Out-Null } catch { $blocked=$true }
Assert $blocked 'overlapping output rejected'
$err = $null; try { throw (New-Object UnauthorizedAccessException 'synthetic denied') } catch { $err=$_ }
Assert ((Get-FailureStatus $err) -eq 'AccessFailure') 'typed access failure independent of localized text'
$html = [IO.File]::ReadAllText((Join-Path $out 'report.html'))
Assert ($html -match 'UnsupportedSchema' -and $html -match 'No matches does not prove') 'HTML exposes limitations and coverage'
Assert ($html.Contains($clockRow.PayloadIssue) -and $html.Contains($clearRow.PayloadIssue)) 'HTML report includes both field-level diagnostics'
# Simulate an unavailable assembly. Only the previously generated invalid file
# and synthetic XML are supplied. No channel or account is queried.
& (Get-Module LabIntegrity) {
    function script:Get-LabEventApi { throw (New-Object System.TypeLoadException 'synthetic missing reader') }
}
Assert ((Get-LabEventReaderStatus) -ceq 'RuntimeUnavailable') 'missing reader detected without masking the error'
$noApiPreview = Invoke-LabCollection -OutputDirectory (Join-Path $testRoot 'preview-missing') -Channels @('System') -SkipAutomaticArchives -PreviewOnly
Assert ($noApiPreview.Sources[0].Status -ceq 'RuntimeUnavailable') 'missing reader during simulated channel preview stays distinct from missing history'
$noApi = Invoke-LabCollection -OutputDirectory (Join-Path $testRoot 'no-reader') -OfflineOnly -ArchiveFile $badEvtx -XmlFixture $clearPath
$notRead = @($noApi.Coverage | Where-Object { $_.Source -eq $badEvtx })[0]
Assert ($notRead.Status -ceq 'RuntimeUnavailable' -and !$notRead.Records -and $notRead.IntegrityStatus -eq 'Verified' -and
    $notRead.EvidenceSHA256 -eq (Get-Sha256 $badEvtx) -and $notRead.EvidenceHashAfterRead -eq $notRead.EvidenceSHA256) 'unavailable reader preserves an acquired EVTX with verified hashes and separate coverage'
Assert (@($noApi.Coverage | Where-Object { $_.Source -eq $clearPath -and $_.Status -eq 'Matches' }).Count -eq 1) '1102 XML remains readable without the native reader'
Import-Module (Join-Path $root 'src\LabIntegrity.psm1') -Force
# Fault injection exercises a read failure after one record without host log access.
$module = Get-Module LabIntegrity
& $module {
    param($TestXml)
    $script:TestXml = $TestXml
    function script:New-EvidenceReader($Path) {
        $reader = New-Object PSObject -Property @{Index=0;Xml=$script:TestXml}
        $reader | Add-Member ScriptMethod ReadEvent {
            if ($this.Index -gt 0) { throw 'Synthetic midstream read failure' }
            $this.Index++
            $record = New-Object PSObject -Property @{Xml=$this.Xml}
            $record | Add-Member ScriptMethod ToXml { return $this.Xml }
            $record | Add-Member ScriptMethod Dispose { }
            return $record
        }
        $reader | Add-Member ScriptMethod Dispose { }
        return $reader
    }
} $clock
$partialOut = Join-Path $testRoot 'partial'
$null = Invoke-LabCollection -OutputDirectory $partialOut -OfflineOnly -ArchiveRoot $inputRoot
$partial = @(Import-Csv (Join-Path $partialOut 'coverage.csv') | Where-Object { $_.Kind -eq 'File' })
Assert ($partial.Count -eq 1 -and $partial[0].Status -eq 'Partial' -and $partial[0].Records -eq '1' -and $partial[0].Matches -eq '1') 'midstream read failure preserves earlier findings and reports partial'
Assert ((Import-Csv (Join-Path $partialOut 'events.csv')).EventId -eq '4616') 'partial report retains parsed event'
Import-Module (Join-Path $root 'src\LabIntegrity.psm1') -Force

# Compatibility regressions: literal bracket paths and PowerShell location vs process cwd.
$originalLocation = Get-Location
try {
    Set-Location -LiteralPath $testRoot
    $null = Invoke-LabCollection -OutputDirectory 'relative[case]' -OfflineOnly -XmlFixture @('inputs\clock.xml')
} finally { Set-Location -LiteralPath $originalLocation.Path }
$relativeOut = Join-Path $testRoot 'relative[case]'
Assert ([IO.File]::Exists((Join-Path $relativeOut 'manifest-sha256.csv'))) 'relative output follows PowerShell location and brackets remain literal'
foreach ($checkpointFile in @('run-start.clixml','run.clixml')) {
    $checkpointPath = [Management.Automation.WildcardPattern]::Escape((Join-Path $relativeOut $checkpointFile))
    Assert ((Import-Clixml -Path $checkpointPath).Version -eq '0.6.5-dev') ("Version 0.6.5-dev in " + $checkpointFile + ' at literal bracket path')
}
$matchDoc = New-Object Xml.XmlDocument
$matchDoc.Load((Join-Path $relativeOut 'evidence\00001-matches.xml'))
Assert ($matchDoc.DocumentElement.ChildNodes.Count -eq 1) 'matched XML is a well-formed event container'
$declaration = Join-Path $inputRoot 'declaration.xml'
[IO.File]::WriteAllText($declaration,('<?xml version="1.0" encoding="utf-8"?>'+$clock))
$declarationOut = Join-Path $testRoot 'declaration'
$null = Invoke-LabCollection -OutputDirectory $declarationOut -OfflineOnly -XmlFixture $declaration
$matchDoc.Load((Join-Path $declarationOut 'evidence\00001-matches.xml'))
Assert ($matchDoc.DocumentElement.ChildNodes.Count -eq 1) 'XML declaration does not corrupt derived matches XML'
$duplicates = $clock.Replace($oldTime,($oldTime + $oldTime))
Assert ((Convert-EventXml $duplicates).Schema -eq 'UnsupportedSchema') 'duplicate named fields are not accepted as documented schema'

# Mutate only a synthetic source on its second hash call (after byte copy).
$module = Get-Module LabIntegrity
& $module {
    param($Target)
    $script:MutationTarget=$Target; $script:MutationCount=0
    function script:Get-Sha256($Path) {
        if ($Path -eq $script:MutationTarget) {
            $script:MutationCount++
            if ($script:MutationCount -eq 2) { [IO.File]::AppendAllText($Path,'<!--synthetic mutation-->') }
        }
        $s=[IO.File]::OpenRead($Path); $h=[Security.Cryptography.SHA256]::Create()
        try { ([BitConverter]::ToString($h.ComputeHash($s))).Replace('-','').ToLowerInvariant() } finally { $s.Close(); $h.Clear() }
    }
} $declaration
$mutationOut=Join-Path $testRoot 'mutation'
$null=Invoke-LabCollection -OutputDirectory $mutationOut -OfflineOnly -XmlFixture $declaration
$mutationRow=Import-Csv (Join-Path $mutationOut 'coverage.csv')
Assert ($mutationRow.Status -eq 'IntegrityFailure' -and $mutationRow.IntegrityStatus -eq 'Mismatch' -and $mutationRow.Records -eq '0') 'source mutation blocks parsing and reports integrity failure'
Assert ([IO.File]::Exists($mutationRow.Evidence) -and $mutationRow.EvidenceSHA256) 'unverified copied evidence remains preserved and hashed'
Import-Module (Join-Path $root 'src\LabIntegrity.psm1') -Force

# Evidence tampering/disappearance while a mocked reader returns candidate records.
$module=Get-Module LabIntegrity
& $module {
    param($Xml)
    $script:ReaderXml=$Xml; $script:ReadAction='Tamper'
    function script:New-EvidenceReader($Path) {
        $r=New-Object PSObject -Property @{Index=0;Xml=$script:ReaderXml;Path=$Path;Action=$script:ReadAction}
        $r | Add-Member ScriptMethod ReadEvent {
            if ($this.Index -gt 0) {
                if ($this.Action -eq 'Tamper') { [IO.File]::AppendAllText($this.Path,'synthetic tampering') }
                else { [IO.File]::Delete($this.Path) }
                return $null
            }
            $this.Index++
            $record=New-Object PSObject -Property @{Xml=$this.Xml}
            $record | Add-Member ScriptMethod ToXml { return $this.Xml }
            $record | Add-Member ScriptMethod Dispose { }
            return $record
        }
        $r | Add-Member ScriptMethod Dispose { }
        return $r
    }
} $clock
foreach ($action in @('Tamper','Disappear')) {
    & $module { param($Action) $script:ReadAction=$Action } $action
    $changedOut=Join-Path $testRoot $action
    $null=Invoke-LabCollection -OutputDirectory $changedOut -OfflineOnly -ArchiveRoot $inputRoot
    $changedRow=@(Import-Csv (Join-Path $changedOut 'coverage.csv') | Where-Object { $_.Kind -eq 'File' })[0]
    $changedEvent=Import-Csv (Join-Path $changedOut 'events.csv')
    Assert ($changedRow.Status -eq 'IntegrityFailure' -and $changedEvent.EvidenceIntegrity -eq 'Mismatch') ('evidence '+$action+' during read invalidates integrity of retained findings')
    Assert ($changedEvent.ActorClass -eq 'Unknown' -and $changedEvent.ReviewFlag -eq 'Verify evidence') 'invalidated evidence prevents actor assignment'
    Assert ($changedEvent.GroupingStatus -eq 'Not eligible' -and !$changedEvent.LogonReviewId -and
        [IO.File]::ReadAllText((Join-Path $changedOut 'management-summary.html')).Contains('Attribution withheld')) 'integrity failure withholds grouping, links and management attribution'
}
Import-Module (Join-Path $root 'src\LabIntegrity.psm1') -Force

# Fully mocked disabled channel: no host channel/configuration/archives are accessed.
$module=Get-Module LabIntegrity
& $module {
    param($LabRoot)
    $script:LabRoot=$LabRoot; $script:ExportFail=$false; $script:ExportCalled=$false
    function script:Get-DefaultArchiveRoot { return $script:LabRoot }
    function script:Get-ChannelConfiguration($Channel) {
        $cfg=New-Object PSObject -Property @{IsEnabled=$false;LogFilePath=(Join-Path $script:LabRoot 'synthetic.evtx');MaximumSizeInBytes=1024;LogMode='Circular'}
        $cfg | Add-Member ScriptMethod Dispose { }
        return $cfg
    }
    function script:Export-ChannelEvidence($Channel,$Destination) {
        $script:ExportCalled=$true; [IO.File]::WriteAllText($Destination,'synthetic export placeholder')
        if ($script:ExportFail) { throw 'Synthetic export failure after partial file creation' }
    }
    function script:New-EvidenceReader($Path) {
        $r=New-Object PSObject
        $r | Add-Member ScriptMethod ReadEvent { return $null }
        $r | Add-Member ScriptMethod Dispose { }
        return $r
    }
} $testRoot
$disabledOut=Join-Path $testRoot 'disabled'
$null=Invoke-LabCollection -OutputDirectory $disabledOut -Channels 'Synthetic-Disabled'
$disabledRow=@(Import-Csv (Join-Path $disabledOut 'coverage.csv') | Where-Object { $_.Kind -eq 'Channel' })[0]
Assert ($disabledRow.Status -eq 'Empty' -and $disabledRow.AcquisitionStatus -eq 'Acquired' -and $disabledRow.IntegrityStatus -eq 'Verified' -and
    $disabledRow.Records -eq '0' -and (& $module { $script:ExportCalled })) 'disabled channel still reaches export and reader, successful empty source is distinct from a nonempty no-match source'
$emptyReview = @(Import-Csv (Join-Path $disabledOut 'review.csv') | Where-Object { $_.SourceStatus -eq 'Empty' })
Assert ($emptyReview.Count -eq 1 -and $emptyReview[0].ItemType -eq 'Coverage' -and $emptyReview[0].EvidenceSHA256 -eq $disabledRow.EvidenceSHA256) 'empty warning references verified evidence'
foreach ($report in 'report.html','management-summary.html') {
    Assert ([IO.File]::ReadAllText((Join-Path $disabledOut $report)).Contains('No readable records')) ('empty source warning in ' + $report)
}
& $module { $script:ExportFail=$true }
$failedExportOut=Join-Path $testRoot 'failed-export'
$null=Invoke-LabCollection -OutputDirectory $failedExportOut -Channels 'Synthetic-Disabled'
$failedExportRow=@(Import-Csv (Join-Path $failedExportOut 'coverage.csv') | Where-Object { $_.Kind -eq 'Channel' })[0]
Assert ($failedExportRow.Status -eq 'ReadFailure' -and $failedExportRow.AcquisitionStatus -eq 'NotAcquired' -and $failedExportRow.IntegrityStatus -eq 'NotVerified' -and $failedExportRow.EvidenceSHA256) 'failed partial export remains hashed but not verified (mocked)'
Import-Module (Join-Path $root 'src\LabIntegrity.psm1') -Force

# Nonterminating write errors must terminate collection, retaining acquisition checkpoints.
$module=Get-Module LabIntegrity
& $module {
    function script:Write-TableCsv($Rows,$Path,$Columns) { Write-Error 'Synthetic report write failure' }
}
$failedReportOut=Join-Path $testRoot 'failed-report'; $failed=$false
try { $null=Invoke-LabCollection -OutputDirectory $failedReportOut -OfflineOnly -XmlFixture $clockPath } catch { $failed=$true }
Assert ($failed -and -not [IO.File]::Exists((Join-Path $failedReportOut 'manifest-sha256.csv'))) 'report write failure terminates instead of returning apparent success'
$checkpoint=Import-Clixml (Join-Path $failedReportOut 'evidence\00001-end.clixml')
Assert ($checkpoint.Source -eq $clockPath -and $checkpoint.EvidenceSHA256 -and [IO.File]::Exists((Join-Path $failedReportOut 'run-start.clixml'))) 'provenance checkpoints survive report failure'
Import-Module (Join-Path $root 'src\LabIntegrity.psm1') -Force

# Junction aliases must not bypass overlap checks or silently reduce coverage.
$junction=Join-Path $testRoot 'input-junction'
$junctionOutput = & cmd.exe /d /c mklink /J $junction $inputRoot 2>&1
if ($LASTEXITCODE -ne 0) { throw ('Cannot create synthetic junction: '+($junctionOutput -join ' ')) }
$blocked=$false
try { $null=Invoke-LabCollection -OutputDirectory (Join-Path $junction 'aliased-output') -ArchiveRoot $inputRoot -OfflineOnly } catch { $blocked=$true }
Assert ($blocked -and -not [IO.Directory]::Exists((Join-Path $inputRoot 'aliased-output'))) 'junction output alias rejected before evidence writes'
$junctionOut=Join-Path $root ('test-results\junction-'+[Guid]::NewGuid().ToString('N'))
$null=Invoke-LabCollection -OutputDirectory $junctionOut -OfflineOnly -ArchiveRoot $testRoot
Assert (@(Import-Csv (Join-Path $junctionOut 'coverage.csv') | Where-Object { $_.Source -eq $junction -and $_.Status -eq 'SkippedReparsePoint' }).Count -eq 1) 'skipped junction is explicitly recorded in discovery coverage'
$moduleText=[IO.File]::ReadAllText((Join-Path $root 'src\LabIntegrity.psm1'))
Assert ($moduleText -notmatch '(?im)(Export-Csv|Export-Clixml|Out-File)\s+-LiteralPath' -and $moduleText -notmatch '\$ex\.HResult') 'targeted legacy cmdlet and CLR compatibility regressions absent'
$testScripts = Join-Path $root 'tests'
. (Join-Path $testScripts 'SourceSelection.Tests.ps1')
. (Join-Path $testScripts 'AuditEvents.Tests.ps1')
. (Join-Path $testScripts 'Review.Tests.ps1')
. (Join-Path $testScripts 'AccountEvents.Tests.ps1')
. (Join-Path $testScripts 'SessionEvents.Tests.ps1')
. (Join-Path $testScripts 'DesktopPolicy.Tests.ps1')
Import-Module (Join-Path $root 'src\LabIntegrity.psm1') -Force
. (Join-Path $testScripts 'FileScope.Tests.ps1')
. (Join-Path $testScripts 'FileEvents.Tests.ps1')
. (Join-Path $testScripts 'DeviceEvents.Tests.ps1')
. (Join-Path $testScripts 'FileReview.Tests.ps1')
Import-Module (Join-Path $root 'src\LabIntegrity.psm1') -Force
. (Join-Path $testScripts 'AutomationEvents.Tests.ps1')
. (Join-Path $testScripts 'ControlEvents.Tests.ps1')
. (Join-Path $testScripts 'ReliabilityEvents.Tests.ps1')
. (Join-Path $testScripts 'SoftwareEvents.Tests.ps1')
. (Join-Path $testScripts 'ActivityReview.Tests.ps1')
. (Join-Path $testScripts 'Associations.Tests.ps1')
Import-Module (Join-Path $root 'src\LabIntegrity.psm1') -Force
. (Join-Path $testScripts 'ManagementSummary.Tests.ps1')
. (Join-Path $testScripts 'ReviewNotes.Tests.ps1')
Write-Output ('Passed '+$script:passed+' assertions. Artifacts: '+$testRoot)
