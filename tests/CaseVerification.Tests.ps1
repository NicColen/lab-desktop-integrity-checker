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
try { $result=Invoke-LabCollection -OfflineOnly -XmlFixture $inputs -OutputDirectory $original }
finally { Remove-Module $collector }
$digest=$result.ManifestSHA256
$positive=& $verify -CaseDirectory $original -ManifestSHA256 $digest
Confirm-CaseCheck ($positive.CandidateEvents -eq 2 -and $positive.ObservationGroups -eq 1 -and $positive.SessionLinks -eq 0) 'duplicates preserved'
Confirm-CaseCheck ($positive.NoMatchesSources -eq 1 -and $positive.CoverageFlags -eq 1 -and $positive.UnverifiedSources -eq 1) 'a valid manifest can contain a coverage failure'
Confirm-CaseCheck ($positive.CaseReference -ceq $result.CaseReference -and $positive.VerifiedFiles -gt 0) 'case identity'
Confirm-Rejection $original ('0'*64) 'independent digest'

foreach ($fault in 'moved','hidden','missing','report','link','duplicate','reference','unlisted','checkpoint','mixed-version','no-matches','group') {
    $folder=Join-Path $base ('copy['+$fault+']')
    $null=[IO.Directory]::CreateDirectory($folder)
    foreach ($file in [IO.Directory]::GetFiles($original,'*',[IO.SearchOption]::AllDirectories)) {
        $relative=$file.Substring($original.Length+1)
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
                'mixed-version' { $fileName='run.clixml'; $old='>0.6.1-dev<'; $new='>0.6.0-dev<'; $errorText='checkpoints disagree' }
                'no-matches' { $fileName='coverage.csv'; $old='"Matches","ByteCopy"'; $new='"NoMatches","ByteCopy"'; $errorText='NoMatches claim' }
                'group' { $fileName='observations.csv'; $old='R000002'; $new='R000001'; $errorText='group member' }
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
