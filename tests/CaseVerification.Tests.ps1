#requires -Version 5.1
# Standalone host-side tests. Faults are created only in disposable test
# copies. The verifier is a separate script and does not use the module.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
$root=Split-Path -Parent $PSScriptRoot
$verify=Join-Path $root 'tools\Test-LabCase.ps1'
$base=Join-Path $root ('test-results\case-check-'+[guid]::NewGuid().ToString('N').Substring(0,8))
$null=[IO.Directory]::CreateDirectory($base)
$script:passed=0
function Confirm-CaseCheck($Value,$Description) {
    if (!$Value) { throw "FAILED $Description" }
    $script:passed++
}
function Confirm-Rejection($Folder,$Digest,$Expected) {
    $message=''
    try { $null=& $verify -CaseDirectory $Folder -ManifestSHA256 $Digest }
    catch { $message=$_.Exception.Message }
    Confirm-CaseCheck ($message -match $Expected) "Expected $Expected, received $message"
}

$clock='<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4616</EventID><Version>0</Version><TimeCreated SystemTime="2024-01-01T12:00:00Z"/><EventRecordID>17</EventRecordID><Channel>Security</Channel><Computer>LAB-SYNTHETIC</Computer></System><EventData>' +
    '<Data Name="SubjectUserSid">S-1-5-21-11-22-33-1234</Data><Data Name="SubjectUserName">&#x6D4B;&#x8BD5;</Data><Data Name="SubjectDomainName">LAB</Data><Data Name="SubjectLogonId">0x17</Data>' +
    '<Data Name="PreviousTime">2024-01-01T12:01:00Z</Data><Data Name="NewTime">2024-01-01T12:00:00Z</Data></EventData></Event>'
$inputs=foreach ($name in 'one','two','other','missing') {
    $path=Join-Path $base ($name+'.xml')
    if ($name -eq 'other') { [IO.File]::WriteAllText($path,$clock.Replace('>4616<','>9999<')) }
    elseif ($name -ne 'missing') { [IO.File]::WriteAllText($path,$clock) }
    $path
}
[IO.File]::SetAttributes($inputs[0],[IO.FileAttributes]::Hidden)
$original=Join-Path $base 'sealed'
$collector=Import-Module (Join-Path $root 'src\LabIntegrity.psm1') -Force -PassThru
try {
    $result=Invoke-LabCollection -OfflineOnly -XmlFixture $inputs -OutputDirectory $original
    # Use only mock EVTX readers. One file opens but has no records. The
    # other two test multiple notices per source and a simultaneous read gap.
    $notice='<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Eventlog"/><EventID>1101</EventID><Version>0</Version><TimeCreated SystemTime="2024-01-01T12:00:00Z"/><EventRecordID>18</EventRecordID><Channel>Security</Channel><Computer>LAB-SYNTHETIC</Computer></System>' +
        '<UserData><AuditEventsDropped xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog"><Reason>0</Reason></AuditEventsDropped></UserData></Event>'
    $paths=foreach ($name in 'empty','loss','partial') {
        $path=Join-Path $base ($name+'.evtx')
        [IO.File]::WriteAllText($path,$name)
        $path
    }
    & $collector {
        param($Notice)
        $script:NoticeXml=$Notice
        function script:New-EvidenceReader($Path) {
            $queue=[Collections.Queue]::new()
            switch ([IO.File]::ReadAllText($Path)) {
                'empty' { }
                'loss' { $queue.Enqueue($script:NoticeXml); $queue.Enqueue($script:NoticeXml.Replace('>18<','>19<')) }
                'partial' { $queue.Enqueue($script:NoticeXml); $queue.Enqueue('<broken>') }
                default { throw 'Unexpected synthetic input' }
            }
            $reader=[pscustomobject]@{Records=$queue}
            $reader | Add-Member ScriptMethod ReadEvent {
                if (!$this.Records.Count) { return $null }
                $record=[pscustomobject]@{Xml=$this.Records.Dequeue()}
                $record | Add-Member ScriptMethod ToXml { $this.Xml }
                $record | Add-Member ScriptMethod Dispose {}
                $record
            }
            $reader | Add-Member ScriptMethod Dispose {}
            $reader
        }
    } $notice
    $warnings=Join-Path $base 'warnings'
    $warningResult=Invoke-LabCollection -OfflineOnly -ArchiveFile $paths -OutputDirectory $warnings
}
finally { Remove-Module $collector }
$warningCheck=& $verify -CaseDirectory $warnings -ManifestSHA256 $warningResult.ManifestSHA256
Confirm-CaseCheck ($warningCheck.EmptySources -eq 1 -and !$warningCheck.NoMatchesSources) 'empty source separate from a nonempty read without matches'
Confirm-CaseCheck ($warningCheck.AuditLossEvents -eq 3 -and $warningCheck.CandidateEvents -eq 3 -and
    $warningCheck.CoverageFlags -eq 4) 'three notices on two sources give two loss flags alongside Empty and Partial'
$digest=$result.ManifestSHA256
$positive=& $verify -CaseDirectory $original -ManifestSHA256 $digest
Confirm-CaseCheck ($positive.CandidateEvents -eq 2 -and $positive.ObservationGroups -eq 1 -and $positive.SessionLinks -eq 0) 'duplicates preserved'
Confirm-CaseCheck ($positive.NoMatchesSources -eq 1 -and $positive.CoverageFlags -eq 1 -and $positive.UnverifiedSources -eq 1) 'a valid manifest can contain a coverage failure'
Confirm-CaseCheck ($positive.CaseReference -ceq $result.CaseReference -and $positive.VerifiedFiles -gt 0) 'case identity'
Confirm-Rejection $original ('0'*64) 'independent digest'

$warningFaults=@('false-no-matches','empty-gap','audit-gap','audit-provider','audit-count','audit-aggregate','empty-aggregate')
foreach ($fault in @('moved','hidden','missing','report','link','duplicate','reference','unlisted','checkpoint','mixed-version','no-matches','group','actor-sid','schema') + $warningFaults) {
    $folder=Join-Path $base ('copy['+$fault+']')
    $null=[IO.Directory]::CreateDirectory($folder)
    $fixture=if ($warningFaults -contains $fault) { $warnings } else { $original }
    foreach ($file in [IO.Directory]::GetFiles($fixture,'*',[IO.SearchOption]::AllDirectories)) {
        $relative=$file.Substring($fixture.Length+1)
        if ($fault -eq 'missing' -and $relative -eq 'evidence\00001.xml') { continue }
        $destination=[IO.Path]::Combine($folder,$relative)
        $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destination))
        [IO.File]::Copy($file,$destination)
    }
    $manifest=Join-Path $folder 'manifest-sha256.csv'
    switch ($fault) {
        'moved' {
            $copy=& $verify -CaseDirectory $folder -ManifestSHA256 $digest
            Confirm-CaseCheck ($copy.VerifiedFiles -eq $positive.VerifiedFiles) 'moved case at a literal bracket path'
        }
        'hidden' {
            $extra=Join-Path $folder 'hidden.txt'
            [IO.File]::WriteAllText($extra,'synthetic')
            [IO.File]::SetAttributes($extra,[IO.FileAttributes]::Hidden)
            Confirm-Rejection $folder $digest 'File count'
        }
        'missing' { Confirm-Rejection $folder $digest 'File count' }
        'report' {
            [IO.File]::AppendAllText((Join-Path $folder 'report.html'),'corruption')
            Confirm-Rejection $folder $digest 'length or SHA-256 mismatch'
        }
        'link' {
            $junction=Join-Path $folder 'alias'
            $info=& cmd.exe /d /c mklink /J $junction $original 2>&1
            if ($LASTEXITCODE) {throw "Cannot create synthetic junction $info"}
            Confirm-Rejection $folder $digest 'Redirected paths'
            Confirm-Rejection $junction $digest 'Redirected paths'
        }
        'duplicate' {
            $lines=[IO.File]::ReadAllLines($manifest)
            [IO.File]::AppendAllText($manifest,$lines[1]+[Environment]::NewLine)
            Confirm-Rejection $folder (Get-FileHash -LiteralPath $manifest).Hash 'duplicate manifest'
        }
        'unlisted' {
            $content=[IO.File]::ReadAllText($manifest).Replace('"review.csv"','"..\review.csv"')
            [IO.File]::WriteAllText($manifest,$content)
            Confirm-Rejection $folder (Get-FileHash -LiteralPath $manifest).Hash 'Unlisted file'
        }
        default {
            # Simulate an internally inconsistent producer with a fresh manifest.
            # Rehash only the derived test output in the new, fictional copy.
            switch ($fault) {
                'reference' { $fileName='management-summary.html'; $old='R000001'; $new='R999999'; $errorText='report reference' }
                'checkpoint' { $fileName='run.clixml'; $old='>Collected<'; $new='>Started<'; $errorText='checkpoint' }
                'mixed-version' { $fileName='run.clixml'; $old='>0.6.5-dev<'; $new='>0.6.4-dev<'; $errorText='checkpoints disagree' }
                'no-matches' { $fileName='coverage.csv'; $old='"Matches","ByteCopy"'; $new='"NoMatches","ByteCopy"'; $errorText='NoMatches claim' }
                'group' { $fileName='observations.csv'; $old='R000002'; $new='R000001'; $errorText='group member' }
                'actor-sid' { $fileName='events.csv'; $old='"S-1-5-21-11-22-33-1234"'; $new='"S-1-5-21-11-22-33-1235"'; $errorText='disagree on SubjectUserSid' }
                'schema' { $fileName='events.csv'; $old='"DocumentedFields"'; $new='"UnsupportedSchema"'; $errorText='disagree on Schema' }
                'false-no-matches' { $fileName='coverage.csv'; $old='"Empty","ByteCopy"'; $new='"NoMatches","ByteCopy"'; $errorText='NoMatches claim' }
                'empty-gap' { $fileName='review.csv'; $old='"Empty"'; $new='"NoMatches"'; $errorText='Empty coverage warning' }
                'audit-gap' { $fileName='review.csv'; $old='"AuditLoss"'; $new='"Partial"'; $errorText='Audit loss coverage warning' }
                'audit-provider' { $fileName='review.csv'; $old='"Microsoft-Windows-Eventlog"'; $new='"Other"'; $errorText='Invalid audit loss event' }
                'audit-count' { $fileName='coverage.csv'; $old='"2","2","Disabled"'; $new='"2","1","Disabled"'; $errorText='Audit loss event count mismatch' }
                'audit-aggregate' { $fileName='run.clixml'; $old='N="AuditLossEvents">3<'; $new='N="AuditLossEvents">2<'; $errorText='totals disagree on AuditLossEvents' }
                'empty-aggregate' { $fileName='run.clixml'; $old='N="EmptySources">1<'; $new='N="EmptySources">0<'; $errorText='totals disagree on EmptySources' }
            }
            $filePath=Join-Path $folder $fileName
            $text=[IO.File]::ReadAllText($filePath)
            if (!$text.Contains($old)) {throw 'Unexpected test fixture'}
            [IO.File]::WriteAllText($filePath,$text.Replace($old,$new),[Text.UTF8Encoding]::new($true))
            $rows=@(Import-Csv -LiteralPath $manifest)
            foreach ($entry in $rows) {
                if ($entry.Path -eq $fileName) {
                    $entry.SHA256=(Get-FileHash -LiteralPath $filePath).Hash
                    $entry.Bytes=[IO.FileInfo]::new($filePath).Length
                }
            }
            $rows | Export-Csv -LiteralPath $manifest -NoTypeInformation -Encoding UTF8
            Confirm-Rejection $folder (Get-FileHash -LiteralPath $manifest).Hash $errorText
        }
    }
}
$after=& $verify -CaseDirectory $original -ManifestSHA256 $digest
Confirm-CaseCheck ($after.VerifiedFiles -eq $positive.VerifiedFiles) 'original case unchanged'
"Passed $script:passed synthetic case verification checks."
