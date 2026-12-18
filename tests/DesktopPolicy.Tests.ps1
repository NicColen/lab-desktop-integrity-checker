& {
    $folder = Join-Path $testRoot 'local-admin-kit'
    $null = New-Item -ItemType Directory -Path $folder
    $map = Join-Path $folder 'CompanyITAdmins.csv'
    $header = 'Computer,CompanyITAdminSid'
    $sidA = 'S-1-5-21-11-22-33-1001'
    $sidB = 'S-1-5-21-44-55-66-1001'
    $mapText = @($header,('LAB-A,' + $sidA),('"LAB-B.example.test","' + $sidB + '"')) -join [Environment]::NewLine
    [IO.File]::WriteAllText($map,$mapText,[Text.Encoding]::UTF8)
    $mapHash = Get-Sha256 $map
    $archive = Join-Path $folder 'LAB-A.evtx'
    [IO.File]::WriteAllText($archive,'Synthetic archive with a mocked multi-computer reader')
    $output = Join-Path $testRoot 'desktop-review'
    $preview = Invoke-LabCollection -ArchiveFile $archive -OutputDirectory $output -CompanyITAdminMap $map -PreviewOnly
    Assert ($preview.ITPolicyMode -eq 'PerDesktop' -and $preview.ITMapEntries -eq 2 -and
        $preview.ITMapSHA256 -eq $mapHash -and ![IO.Directory]::Exists($output)) 'preview hashes exact UTF-8 map bytes and creates no case'

    $eventA = $clock.Replace('S-1-5-19',$sidA).Replace('LAB-SYNTHETIC','lab-a')
    $eventB = $eventA.Replace('lab-a','LAB-B.example.test')
    foreach ($fragment in @('<Version>1</Version>','<EventID>4616</EventID>','<Channel>Security</Channel>')) {
        $nested = $fragment -replace '>([^<]+)<','><x>$1</x><'
        $malformed = Convert-EventXml ($eventA.Replace($fragment,$nested))
        Assert ($malformed.Schema -eq 'UnsupportedSchema' -and $malformed.PayloadIssue) ('reject nested event envelope value ' + $fragment)
    }
    $network = '<EventData>' + $privilegeSubject + '<Data Name="TargetUserSid">' + $sidB +
        '</Data><Data Name="TargetUserName">LocalIT</Data><Data Name="TargetDomainName">LAB-B</Data>' +
        '<Data Name="TargetLogonId">0x80</Data><Data Name="LogonType">10</Data>' +
        '<Data Name="IpAddress">192.0.2.5</Data></EventData>'
    $failed = $network.Replace('<Data Name="TargetLogonId">0x80</Data>','<Data Name="Status">0xc000006d</Data><Data Name="SubStatus">0x0</Data>')
    $group = $groupPayload.Replace('S-1-5-19',$sidA)
    $records = @(
        $eventA
        $eventB
        $eventB.Replace($sidA,$sidB)
        $eventB.Replace('LAB-B.example.test','LAB-B')
        $eventA.Replace('<Computer>lab-a</Computer>','')
        $eventA.Replace('</Computer>','</Computer><Computer>lab-a</Computer>')
        $eventA.Replace('lab-a','lab-a.example.test')
        (Event $accountProvider 4732 0 $group).Replace('LAB-SYNTHETIC','LAB-A')
        (Event $accountProvider 4624 2 $network).Replace('LAB-SYNTHETIC','LAB-B.example.test')
        (Event $accountProvider 4625 0 $failed).Replace('LAB-SYNTHETIC','LAB-B.example.test')
        (Event $accountProvider 4672 0 $privilegeData).Replace('LAB-SYNTHETIC','UNLISTED')
        (Event $accountProvider 4720 0 $accountPayload.Replace('S-1-5-21-10-20-30-1015',$sidA)).Replace('LAB-SYNTHETIC','LAB-A')
        $eventA.Replace('lab-a','<nested>lab-a</nested>')
    )
    # The earlier portable-kit test loaded a second copy with the same name.
    $module = Import-Module (Join-Path $root 'src\LabIntegrity.psm1') -Force -PassThru
    & $module {
        param($Records)
        $script:DesktopRecords = $Records
        function script:New-EvidenceReader($Path) {
            $reader = New-Object PSObject -Property @{Rows=$script:DesktopRecords; Index=0}
            $reader | Add-Member ScriptMethod ReadEvent {
                if ($this.Index -ge $this.Rows.Count) { return $null }
                $item = New-Object PSObject -Property @{Xml=$this.Rows[$this.Index]}
                $this.Index++
                $item | Add-Member ScriptMethod ToXml { return $this.Xml }
                $item | Add-Member ScriptMethod Dispose { }
                return $item
            }
            $reader | Add-Member ScriptMethod Dispose { }
            return $reader
        }
    } $records
    try {
        $result = Invoke-LabCollection -ArchiveFile $archive -OutputDirectory $output -CompanyITAdminMap $map -ExpectedMapSHA256 $mapHash
    } finally { Import-Module (Join-Path $root 'src\LabIntegrity.psm1') -Force }
    $items = @(Import-Csv (Join-Path $output 'review.csv') | Where-Object { $_.ItemType -eq 'Event' })
    Assert ($items.Count -eq $records.Count -and $result.Review.ActorCounts.CompanyIT -eq 2 -and
        $result.Review.MappingGaps -eq 6) 'one mixed-computer archive reconciles exact IT matches and all mapping gaps'
    Assert ($items[0].ActorClass -eq 'CompanyIT' -and $items[0].CompanyITAdminSid -eq $sidA) 'desktop names compare case-insensitively'
    Assert ($items[1].ActorClass -eq 'OtherAccount' -and $items[1].CompanyITAdminSid -eq $sidB) 'same local name and RID on another desktop cannot grant a match'
    Assert ($items[2].ActorClass -eq 'CompanyIT' -and $items[2].CompanyITAdminSid -eq $sidB) 'full event computer name selects its own locally provisioned SID'
    foreach ($i in @(3,4,5,6,12)) {
        Assert (!$items[$i].CompanyITAdminSid -and $items[$i].ActorClass -eq 'NotConfigured' -and
            $items[$i].ReviewFlag -eq 'Check desktop mapping') ('no inferred match when record computer is missing, ambiguous or different, record ' + $i)
    }
    Assert ($items[7].ActorClass -eq 'OtherAccount' -and $items[7].MemberSidComparison -eq 'Matches IT SID' -and
        $items[7].ReviewFlag -eq 'Priority review') 'membership of company IT in Administrators cannot identify the actor'
    Assert ($items[8].ActorClass -eq 'SystemOrService' -and $items[8].ReviewFlag -eq 'Review remote access' -and $items[8].TargetSidComparison -eq 'Matches IT SID' -and
        $items[8].ClientAddress -eq '192.0.2.5') 'remote session account is compared separately from the requesting service'
    Assert ($items[9].ActorClass -eq 'SystemOrService' -and $items[9].ReviewFlag -eq 'Review failed sign-in' -and $items[9].TargetRole -eq 'Attempted account' -and
        !$items[9].TargetLogonId) 'failed IT logon never becomes a successful sign-in or a subject match'
    Assert ($items[10].ITMappingStatus -eq 'Unmapped' -and $items[10].SubjectRole -eq 'Privilege recipient') 'unlisted desktop is surfaced even for Windows services'
    Assert ($items[11].TargetSidComparison -eq 'Matches IT SID' -and $items[11].ActorClass -eq 'OtherAccount') 'affected account remains separate from person making the change'
    Assert ($result.Review.RelatedCounts.MemberIT -eq 1 -and $result.Review.RelatedCounts.TargetIT -eq 3 -and
        $result.Review.ActorCounts.CompanyIT -eq 2) 'target and group member comparisons never inflate subject counts'
    $html = [IO.File]::ReadAllText((Join-Path $output 'report.html'))
    Assert ($html.Contains($mapHash) -and $html.Contains('Events without a usable desktop mapping: 6') -and
        $html.Contains('Matches IT SID') -and $html.Contains('New session account')) 'review report includes policy digest, unresolved counts and related accounts'
    foreach ($file in @('run-start.clixml','run.clixml')) {
        $meta = Import-Clixml (Join-Path $output $file)
        Assert ($meta.ITPolicyMode -eq 'PerDesktop' -and $meta.ITMapSHA256 -eq $mapHash -and
            $meta.ITMapEntries -eq 2) ('desktop policy recorded in ' + $file)
    }

    $rejectedOut = Join-Path $testRoot 'invalid-desktop-policy'
    $badMaps = @(
        @('duplicate name',$header,('LAB-A,'+$sidA),('lab-a,'+$sidB)),
        @('reused local SID',$header,('LAB-A,'+$sidA),('LAB-B,'+$sidA)),
        @('missing SID',$header,'LAB-A,'),
        @('wildcard',$header,('*,'+$sidA)),
        @('built-in administrator',$header,'LAB-A,S-1-5-21-11-22-33-500'),
        @('extra column',$header,('LAB-A,'+$sidA+',extra')),
        @('wrong header','CompanyITAdminSid,Computer',($sidA+',LAB-A')),
        @('empty roster',$header)
    )
    foreach ($example in $badMaps) {
        [IO.File]::WriteAllLines($map,[string[]]$example[1..($example.Count-1)])
        $blocked = $false
        try { $null = Invoke-LabCollection -OfflineOnly -CompanyITAdminMap $map -OutputDirectory $rejectedOut }
        catch { $blocked = $true }
        Assert ($blocked -and ![IO.Directory]::Exists($rejectedOut)) ('invalid desktop policy rejected before collection: ' + $example[0])
    }
    [IO.File]::WriteAllText($map,$mapText.Replace($sidA,'S-1-5-21-11-22-33-1789'))
    $blocked = $false
    try { $null = Invoke-LabCollection -OfflineOnly -CompanyITAdminMap $map -OutputDirectory $rejectedOut -ExpectedMapSHA256 $mapHash }
    catch { $blocked = $_.Exception.Message -match 'changed after preview' }
    Assert ($blocked -and ![IO.Directory]::Exists($rejectedOut)) 'changed map after preview is rejected before any case writes'
    $launcherName = 'Invoke-LabDesktopIntegrityChecker.ps1'
    Copy-Item -LiteralPath (Join-Path $root $launcherName) -Destination $folder
    Copy-Item -LiteralPath (Join-Path $root 'src') -Destination $folder -Recurse
    $launcher = Join-Path $folder $launcherName
    $preview = & $launcher -PreviewOnly -ArchiveFile $archive -OutputDirectory $rejectedOut
    Assert ($preview.ITMapEntries -eq 2 -and $preview.ITMapSHA256 -eq (Get-Sha256 $map)) 'kit launcher automatically selects its own desktop map'
    $blocked = $false
    try { $null = & $launcher -ExpectedMapSHA256 $mapHash -ArchiveFile $archive -OutputDirectory $rejectedOut }
    catch { $blocked = $_.Exception.Message -match 'changed after preview' }
    Assert ($blocked -and ![IO.Directory]::Exists($rejectedOut)) 'manual collection rejects a changed kit map when the preview digest is supplied'
    $blocked = $false
    try { $null = & $launcher -CompanyITAdminSid $sidA -ArchiveFile $archive -OutputDirectory $rejectedOut }
    catch { $blocked = $_.Exception.Message -match 'Conflicting' }
    Assert ($blocked -and ![IO.Directory]::Exists($rejectedOut)) 'single SID cannot override company desktop map'
    [IO.File]::WriteAllText((Join-Path $folder 'CompanyITAdmin.sid'),$sidA)
    $blocked = $false
    try { $null = & $launcher -ArchiveFile $archive -OutputDirectory $rejectedOut }
    catch { $blocked = $_.Exception.Message -match 'Conflicting' }
    Assert ($blocked -and ![IO.Directory]::Exists($rejectedOut)) 'two competing kit policy files cannot assign an IT match'
}
