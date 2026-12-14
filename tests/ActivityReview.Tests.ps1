& {
    $stage = Join-Path $testRoot 'activity-kit'
    $null = New-Item -ItemType Directory -Path $stage
    $map = Join-Path $stage 'CompanyITAdmins.csv'
    $paths = Join-Path $stage 'FileReviewPaths.csv'
    $a = 'S-1-5-21-11-22-33-1101'
    $b = 'S-1-5-21-44-55-66-1101'
    [IO.File]::WriteAllLines($map,[string[]]@('Computer,CompanyITAdminSid',('LAB-SYNTHETIC,'+$a),('LAB-B,'+$b)))
    [IO.File]::WriteAllLines($paths,[string[]]@('Computer,Root','LAB-SYNTHETIC,D:\Approved'))
    $power = New-SoftwareExample 'Microsoft-Windows-Kernel-Power' 41 10 System '<Data Name="BugcheckCode">0</Data>'
    $app = New-SoftwareExample 'Application Error' 1000 0 Application '<Data Name="AppName">Lab.exe</Data><Data Name="ExceptionCode">c0000005</Data>'
    $untrusted = $autoServiceXml.Replace('</System>','<Version>0</Version></System>')
    $examples = @(
        $autoProcessXml
        $autoProcessXml.Replace('LAB-SYNTHETIC','LAB-B')
        $autoServiceXml
        $scmXml
        $autoTaskXml.Replace($a,$b)
        $regXml
        $regPathXml
        $controlFirewallXml
        $controlDefenderXml
        $controlActionXml
        $controlSettingXml
        $updateOk
        $updateFail
        $msiXml
        $blockXml
        $power
        $app
        $untrusted
        $regPathXml.Replace('LAB-SYNTHETIC','LAB-B')
        $regPathXml.Replace('D:\Approved\Output','D:\ApprovedOther\private-marker')
    )
    $inputs = @()
    for ($i=0; $i -lt $examples.Count; $i++) {
        $inputPath = Join-Path $stage ('sample-' + $i + '.xml')
        [IO.File]::WriteAllText($inputPath,$examples[$i])
        $inputs += $inputPath
    }
    $out = Join-Path $testRoot 'activity-review'
    $opts = @{OfflineOnly=$true;CompanyITAdminMap=$map;FileReviewPaths=$paths;IncludeScriptMetadata=$true;IncludeProcessCreation=$true}
    $preview = Invoke-LabCollection @opts -OutputDirectory $out -XmlFixture $inputs -PreviewOnly
    Assert ($preview.IncludeScriptMetadata -and $preview.IncludeProcessCreation -and $preview.Sources.Count -eq 20 -and
        ![IO.Directory]::Exists($out)) 'activity options preview without reading events or writing cases'
    $case = Invoke-LabCollection @opts -OutputDirectory $out -XmlFixture $inputs
    $items = @(Import-Csv (Join-Path $out 'activity.csv'))
    $review = @(Import-Csv (Join-Path $out 'review.csv'))
    $raw = @(Import-Csv (Join-Path $out 'events.csv'))
    $coverage = @(Import-Csv (Join-Path $out 'coverage.csv'))
    $run = Import-Clixml (Join-Path $out 'run.clixml')
    $start = Import-Clixml (Join-Path $out 'run-start.clixml')
    $readCounts = $run.Review.ChannelRecordCounts
    Assert ($readCounts.SecurityRecords -eq 10 -and $readCounts.ApplicationRecords -eq 2 -and
        $readCounts.SystemRecords -eq 4 -and $readCounts.DefenderRecords -eq 3 -and $readCounts.PowerShellRecords -eq 1) 'channel totals distinguish records read from events selected'
    Assert ($items.Count -eq 18 -and $raw.Count -eq 18 -and $case.CandidateEvents -eq 18 -and $case.Review.ActivityCandidates -eq 18 -and
        $case.Review.ActivityCounts.ProcessCreation -eq 2 -and $case.Review.ActivityCounts.Defender -eq 3 -and
        $case.Review.ActivityCounts.RegistryChange -eq 2 -and $review.Count -eq $case.Review.ReviewItems) 'activity, review and evidence totals reconcile across five channels'
    Assert ($run.IncludeScriptMetadata -and $run.IncludeProcessCreation -and $start.IncludeProcessCreation -and
        $start.IncludeScriptMetadata -and $run.ToolSHA256['SoftwareEvents.ps1'] -eq (Get-Sha256 (Join-Path $root 'src\SoftwareEvents.ps1')) -and
        $start.ToolSHA256['ControlEvents.ps1'] -eq (Get-Sha256 (Join-Path $root 'src\ControlEvents.ps1'))) 'activity choices and parser hashes recorded at both checkpoints'
    Assert ($items[0].SubjectRole -eq 'Process creator' -and $items[0].ActorClass -eq 'CompanyIT' -and
        $items[0].TargetSidComparison -eq 'Different SID' -and $items[1].ActorClass -eq 'OtherAccount' -and
        $items[1].TargetSidComparison -eq 'Matches IT SID' -and $items[1].CompanyITAdminSid -eq $b) '4688 target token never replaces the creator or the local desktop comparator'
    Assert ($items[2].ActorClass -eq 'CompanyIT' -and $items[2].ReviewFlag -eq 'Priority review' -and
        $items[3].ActorClass -eq 'Unknown' -and $items[3].ActivityObject.StartsWith("'=") -and
        $items[3].ReviewFlag -eq 'Priority review') 'Security service installation and SCM context keep independent actor confidence and formula protection'
    Assert ($items[4].ActorClass -eq 'OtherAccount' -and $items[4].ReviewFlag -eq 'Priority review' -and
        $items[4].ActivityObject -eq '\Lab\Analyse') 'other-account task edits receive priority review'
    Assert ($items[5].ActorClass -eq 'CompanyIT' -and $items[6].ActivityOutcome -match 'New data references approved scope' -and
        $coverage[18].Status -eq 'NoMatches' -and $coverage[19].Status -eq 'NoMatches') 'startup and folder references use the exact host and approved root'
    Assert (@($items[7..16] | Where-Object { $_.ActorClass -ne 'Unknown' -or $_.SubjectUserSid }).Count -eq 0 -and
        $items[7].ReviewFlag -eq 'Priority review' -and $items[9].ActivityOutcome -match 'Allow' -and
        $items[15].ReviewFlag -eq 'Check test continuity') 'publisher, service context and Defender user text cannot confer IT status'
    Assert ($items[13].ActivityObject -ceq ('Lab "Tool", ' + [char]0x6D4B + [char]0x8BD5) -and
        $items[17].Schema -eq 'UnsupportedSchema' -and !$items[17].ActivityDetail -and $items[17].ActorClass -eq 'Unknown') 'quoted Chinese MSI display survives CSV and malformed service attribution is withheld'
    Assert (@($raw | Where-Object { $_.PayloadXml -or $_.PayloadHandling -ne 'PreservedSourceOnly' -or !$_.EvidenceSHA256 }).Count -eq 0 -and
        ($coverage | Measure-Object -Property SourceOnlyPayloads -Sum).Sum -eq 18 -and
        ($coverage | Measure-Object -Property ActivityMatches -Sum).Sum -eq 18) 'full payload restriction and activity counts are explicit on every retained record'
    $mismatch = $false
    foreach ($source in $coverage) {
        if ($source.IntegrityStatus -ne 'Verified' -or (Get-Sha256 $source.Source) -ne (Get-Sha256 $source.Evidence)) { $mismatch = $true }
    }
    Assert (!$mismatch -and [IO.File]::ReadAllText($coverage[14].Evidence).Contains('SCRIPT-SECRET')) 'all original synthetic evidence is preserved byte-for-byte, including restricted data'
    $leak = @()
    foreach ($path in [IO.Directory]::GetFiles($out,'*',[IO.SearchOption]::AllDirectories)) {
        if ([IO.Path]::GetFileName($path) -match '^\d+\.xml$') { continue }
        if ([IO.File]::ReadAllText($path) -match 'private-marker|PROCESS-SECRET|SERVICE-SECRET|TASK-SECRET|SCRIPT-SECRET|REGISTRY-SECRET') { $leak += $path }
    }
    Assert (!$leak.Count) ('sensitive markers stay out of reports, metadata and matched XML ' + ($leak -join ' '))
    $html = [IO.File]::ReadAllText((Join-Path $out 'report.html'))
    Assert ($html.Contains('18 candidates') -and $html.Contains('Process creator') -and
        $html.Contains('&lt;monitor&gt;') -and !$html.Contains('<monitor>') -and
        $html.Contains('0x800F0922') -and $html.Contains('Fragment 2 of 3')) 'escaped HTML presents counts, identity role, recorded outcome and selected script metadata'
    $off = Join-Path $testRoot 'activity-disabled'
    $without = Invoke-LabCollection -OfflineOnly -XmlFixture @($inputs[0],$inputs[14]) -OutputDirectory $off -CompanyITAdminMap $map
    $omitted = @(Import-Csv (Join-Path $off 'review.csv'))
    Assert (!$without.CandidateEvents -and $without.Review.ProcessCreationSkipped -eq 1 -and $without.Review.ScriptMetadataSkipped -eq 1 -and
        $omitted.Count -eq 2 -and $omitted[0].SourceStatus -eq 'ExcludedBySelection' -and !$omitted[0].SubjectUserSid) 'default process and script exclusions appear separately from missing records'
    $privateXml = Join-Path $stage 'malformed.xml'
    [IO.File]::WriteAllText($privateXml,'<Event><SCRIPT-SECRET></Event>')
    $broken = Invoke-LabCollection @opts -XmlFixture $privateXml -OutputDirectory (Join-Path $testRoot 'activity-parse-error')
    Assert ($broken.Coverage[0].Status -eq 'Partial' -and $broken.Coverage[0].ParseFailures -eq 1 -and
        $broken.Coverage[0].Error -match 'position 1' -and $broken.Coverage[0].Error -notmatch 'SCRIPT-SECRET') 'malformed XML reports the reader position without echoing the private payload'
    $blocked = Join-Path $testRoot 'activity-blocked'
    $rejected = $false
    try { $null = Invoke-LabCollection -Channels 'Microsoft-Windows-PowerShell/Operational' -OutputDirectory $blocked -PreviewOnly -SkipAutomaticArchives }
    catch { $rejected = $_.Exception.Message -match 'IncludeScriptMetadata' }
    Assert ($rejected -and ![IO.Directory]::Exists($blocked)) 'explicit script channel requires opt-in before metadata lookup or collection'
    $launcherName = 'Invoke-LabDesktopIntegrityChecker.ps1'
    Copy-Item -LiteralPath (Join-Path $root $launcherName) -Destination $stage
    Copy-Item -LiteralPath (Join-Path $root 'Start-Integrity-Check.cmd') -Destination $stage
    Copy-Item -LiteralPath (Join-Path $root 'src') -Destination $stage -Recurse
    $launcher = Join-Path $stage $launcherName
    $file = Join-Path $stage 'sample.evtx'
    [IO.File]::WriteAllText($file,'Synthetic placeholder for preview only')
    $planned = & $launcher -PreviewOnly -OutputDirectory $blocked -ArchiveFile $file -IncludeProcessCreation -IncludeScriptMetadata
    Assert ($planned.IncludeProcessCreation -and $planned.IncludeScriptMetadata -and $planned.ITMapEntries -eq 2 -and
        $planned.FileScopeEntries -eq 1 -and $planned.OfflineOnly -and !$planned.AutomaticArchives) 'portable kit preview carries optional checks without expanding source selection'
}
