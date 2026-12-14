# All accounts, records and source paths below are synthetic.
& {
    $it = 'S-1-5-21-10-20-30-1008'
    $other = 'S-1-5-21-10-20-31-1008'
    $builtIn = 'S-1-5-21-10-20-30-500'
    $itClock = $clock.Replace('S-1-5-19',$it)
    $itClear = $cleared.Replace('S-1-5-19',$it)
    $sidNode = '<Data Name="SubjectUserSid">' + $it + '</Data>'
    $registrySubject = $clockSubject.Replace('S-1-5-19',$it)
    $examples = @{
        '01-clock' = $itClock
        '02-clear' = $itClear
        '03-policy' = $policyEvent
        '04-registry' = $registry.Replace('<EventData>',('<EventData>' + $registrySubject))
        '05-other' = $itClock.Replace($it,$other)
        '06-builtin' = $itClock.Replace($it,$builtIn)
        '07-service' = $clock
        '08-context' = Event 'Microsoft-Windows-Kernel-General' 22 0 ('<EventData>' + $registrySubject + '</EventData>')
        '09-target' = $itClock.Replace('SubjectUserSid','TargetUserSid')
        '10-ambiguous' = $itClock.Replace($sidNode,($sidNode + $sidNode))
        '11-unsupported' = $itClear.Replace('<Version>0','<Version>99')
        '12-incomplete' = $itClock.Replace($oldTime,'')
        '13-wrong-channel' = $itClock.Replace('<Channel>Security','<Channel>System')
        '14-conflicting' = $itClear.Replace('<UserData>','<EventData/><UserData>')
        '15-bad-sid' = $itClock.Replace($it,($it + 'x'))
        '16-renamed' = $itClock.Replace('&#x6D4B;&#x8BD5;','=A1&lt;script&gt;bad&lt;/script&gt;')
        '17-actorless' = Event 'Microsoft-Windows-Eventlog' 1104 0 ('<UserData><FileIsFull xmlns="' + $logNamespace + '"/></UserData>')
    }
    $inputDir = Join-Path $testRoot 'review-input'
    $null = New-Item -ItemType Directory -Path $inputDir
    $paths = foreach ($key in ($examples.Keys | Sort-Object)) {
        $path = Join-Path $inputDir ($key + '.xml')
        [IO.File]::WriteAllText($path,$examples[$key])
        $path
    }
    $reviewDir = Join-Path $testRoot 'account-review'
    $case = Invoke-LabCollection -OfflineOnly -XmlFixture $paths -OutputDirectory $reviewDir -CompanyITAdminSid $it
    $all = @(Import-Csv (Join-Path $reviewDir 'review.csv'))
    $items = @($all | Where-Object { $_.ItemType -eq 'Event' })
    $detail = @(Import-Csv (Join-Path $reviewDir 'events.csv'))
    $summary = $case.Review
    Assert ($items.Count -eq $examples.Count -and $detail.Count -eq $items.Count -and $all.Count -eq $summary.ReviewItems) 'review includes every event once and separately identifies coverage flags'
    Assert ($summary.ActorCounts.CompanyIT -eq 5 -and $summary.ActorCounts.OtherAccount -eq 2 -and
        $summary.ActorCounts.SystemOrService -eq 1 -and $summary.ActorCounts.Unknown -eq 9) 'actor totals reconcile including ambiguous, service and unresolved records'
    Assert (@($all | Where-Object { $_.ItemType -eq 'Coverage' }).Count -eq $summary.CoverageFlags -and $summary.CoverageFlags -gt 0) 'review includes schema coverage exceptions'
    Assert (@($items | Where-Object { !$_.ReviewFlag -or !$_.ReviewReason -or !$_.EvidenceFile -or !$_.EvidenceSHA256 -or $_.CompanyITAdminSid -cne $it }).Count -eq 0) 'all events including company IT have reasons, evidence references and comparator'
    Assert ($items[0].ActorClass -eq 'CompanyIT' -and $items[0].SubjectUserSid -eq $it -and $items[0].SubjectDomainName -eq 'LAB' -and $items[0].SubjectLogonId -eq '0x17') 'complete clock subject SID matches the sole configured account'
    Assert ($items[1].ActorClass -eq 'CompanyIT' -and $items[1].ReviewFlag -eq 'Priority review' -and $items[1].SubjectPath -eq 'UserData/LogFileCleared') 'IT log clear remains visible and prioritized using namespaced UserData'
    Assert ($items[2].ActorClass -eq 'CompanyIT' -and $items[2].ReviewFlag -eq 'Priority review') '4719 actor is matched and flagged for review'
    Assert ($items[3].ActorClass -eq 'CompanyIT' -and $items[3].Schema -eq 'BuildValidationRequired') '4657 actor and time-zone interpretation have separate status'
    Assert ($items[4].SubjectUserName -eq $items[0].SubjectUserName -and $items[4].ActorClass -eq 'OtherAccount') 'same account name and RID from a different authority receive no exemption'
    Assert ($items[5].ActorClass -eq 'OtherAccount' -and $items[5].ReviewReason -match 'Built-in Administrator') 'renamed built-in Administrator remains a different account'
    Assert ($items[6].ActorClass -eq 'SystemOrService') 'Windows service SID has a separate review class'
    foreach ($index in @(7,8,9,10,11,12,13,14,16)) {
        Assert ($items[$index].ActorClass -eq 'Unknown') ('withhold attribution for ' + [IO.Path]::GetFileName($items[$index].Source))
    }
    $report = [IO.File]::ReadAllText((Join-Path $reviewDir 'report.html'))
    Assert ($items[15].ActorClass -eq 'CompanyIT' -and $items[15].SubjectUserName.StartsWith("'=") -and
        !$report.Contains('<script>bad') -and $report.Contains('&lt;script&gt;bad') -and $report.Contains($it)) 'same SID after rename matches, with CSV formula protection and HTML escaping'
    Assert ($report.Contains('Other account') -and $report.Contains('Priority review') -and $report.Contains('Events for review (17)')) 'HTML shows flags and review totals'
    $incompleteRegistry = $registry.Replace('<EventData>',('<EventData>' + $sidNode))
    $duplicatePath = $examples['04-registry'].Replace('</EventData>','<Data Name="ObjectName">Other</Data></EventData>')
    foreach ($xml in @($incompleteRegistry,$duplicatePath)) {
        $record = Convert-EventXml $xml
        Assert ($record.Category -eq 'TimeZoneRegistryCandidate' -and $record.Schema -eq 'UnsupportedSchema' -and $record.PayloadIssue) 'retain a malformed registry candidate without an eligible IT match'
    }
    foreach ($name in @('run-start.clixml','run.clixml')) {
        $provenance = Import-Clixml (Join-Path $reviewDir $name)
        Assert ($provenance.CompanyITAdminSid -ceq $it -and $provenance.ActorPolicy -and $provenance.ToolSHA256['Review.ps1'] -eq (Get-Sha256 (Join-Path $root 'src\Review.ps1'))) ('policy and helper hash retained in ' + $name)
    }
    $noPolicy = Join-Path $testRoot 'no-comparator'
    $null = Invoke-LabCollection -OfflineOnly -XmlFixture $paths[0] -OutputDirectory $noPolicy
    Assert ((Import-Csv (Join-Path $noPolicy 'events.csv')).ActorClass -eq 'NotConfigured' -and
        [IO.File]::ReadAllText((Join-Path $noPolicy 'report.html')).Contains('SID not configured')) 'an omitted comparator never assumes a company account'
    $invalidDest = Join-Path $testRoot 'rejected-sid'
    foreach ($invalid in @('LAB\Administrator','S-1-5-18','S-1-5-32-544',$builtIn,($it+','+$other),($it+'*'),'S-1-5-21-1-2-3-4294967296')) {
        $failed = $false
        try { $null = Invoke-LabCollection -OfflineOnly -OutputDirectory $invalidDest -CompanyITAdminSid $invalid }
        catch { $failed = $_.Exception.Message -match 'company IT user SID' }
        Assert ($failed -and ![IO.Directory]::Exists($invalidDest)) ('reject invalid IT designation before creating output: ' + $invalid)
    }
    $empty = Join-Path $testRoot 'no-sources'
    $null = Invoke-LabCollection -OutputDirectory $empty -OfflineOnly -CompanyITAdminSid $it
    Assert ((Import-Csv (Join-Path $empty 'review.csv')).SourceStatus -eq 'NoSources') 'no inputs is a reviewable coverage gap'

    # Simulate an IT-prepared portable kit, with no access to real channels.
    $kit = Join-Path $testRoot 'portable kit'
    $null = New-Item -ItemType Directory -Path $kit
    Copy-Item -LiteralPath (Join-Path $root 'src') -Destination $kit -Recurse
    $scriptName = 'Invoke-LabDesktopIntegrityChecker.ps1'
    Copy-Item -LiteralPath (Join-Path $root $scriptName) -Destination $kit
    $launch = Join-Path $kit $scriptName
    $pin = Join-Path $kit 'CompanyITAdmin.sid'
    [IO.File]::WriteAllText($pin,$it)
    $preview = & $launch -OfflineOnly -OutputDirectory $invalidDest -ArchiveFile $badEvtx -PreviewOnly
    Assert ($preview.CompanyITAdminSid -eq $it -and $preview.Sources.Count -eq 1 -and ![IO.Directory]::Exists($invalidDest)) 'normal USB entry point honors the pinned SID and previews a single file'
    $rejected = $false
    try { $null = & $launch -OfflineOnly -OutputDirectory $invalidDest -CompanyITAdminSid $other }
    catch { $rejected = $_.Exception.Message -match 'conflicts' }
    Assert ($rejected -and ![IO.Directory]::Exists($invalidDest)) 'a different operator-supplied SID cannot override the kit setting'
}
