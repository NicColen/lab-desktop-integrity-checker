# Each "archive" is an ordered set of generated XML lines, read only by
# this replacement reader. No operating system event source is queried.
& {
    $kit = Join-Path $testRoot 'association-inputs'
    $null = [IO.Directory]::CreateDirectory($kit)
    $sid = 'S-1-5-21-11-22-33-1101'
    $other = 'S-1-5-21-44-55-66-1101'
    $map = Join-Path $kit 'map.csv'
    $scope = Join-Path $kit 'scope.csv'
    [IO.File]::WriteAllLines($map,@('Computer,CompanyITAdminSid',('LAB-SYNTHETIC,'+$sid),('LAB-B,'+$other)))
    [IO.File]::WriteAllLines($scope,@('Computer,Root','LAB-SYNTHETIC,D:\Lab','LAB-B,D:\Lab'))
    $options = @{CompanyITAdminMap=$map;FileReviewPaths=$scope;IncludeScriptMetadata=$true;OfflineOnly=$true}
    $target = $fileAuditActor.Replace('Subject','Target').Replace('0x555','0x0555')
    $kind = '<Data Name="LogonType">10</Data>'
    $start = Event $fileAuditProvider 4624 2 ('<EventData>' + $clockSubject + $target + $kind + '</EventData>')
    $end = Event $fileAuditProvider 4634 0 ('<EventData>' + $target + $kind + '</EventData>')
    $unrelated = Event $fileAuditProvider 9999 0 '<EventData/>'
    $use = $fileAuditUse
    $rights = Event $fileAuditProvider 4672 0 ('<EventData>' + $fileAuditActor + '<Data Name="PrivilegeList">SeBackupPrivilege</Data></EventData>')
    function New-SequenceArchive($Name,$Items,[int]$First=1) {
        $path = Join-Path $kit ($Name+'.evtx')
        $records = foreach ($xml in $Items) {
            $xml.Replace('<EventRecordID>7</EventRecordID>',('<EventRecordID>' + $First + '</EventRecordID>'))
            $First++
        }
        [IO.File]::WriteAllLines($path,[string[]]@($records))
        return $path
    }
    $module = Import-Module (Join-Path $root 'src\LabIntegrity.psm1') -Force -PassThru
    & $module {
        function script:New-EvidenceReader($Path) {
            $mock = New-Object PSObject -Property @{Lines=[IO.File]::ReadAllLines($Path);Index=0}
            $mock | Add-Member ScriptMethod ReadEvent {
                if ($this.Index -ge $this.Lines.Length) { return $null }
                if ($this.Lines[$this.Index] -eq 'READ_FAILURE') { throw 'Synthetic reader interruption' }
                $this.Index++
                return $this
            }
            $mock | Add-Member ScriptMethod ToXml { return $this.Lines[$this.Index - 1] }
            $mock | Add-Member ScriptMethod Dispose { }
            return $mock
        }
    }
    $archive = New-SequenceArchive 'full' @($start,$unrelated,$use,$fileAuditPermission,$rights,$end,$use)
    $overlap = New-SequenceArchive 'overlap' @($use,$fileAuditPermission) 3
    $secondPC = New-SequenceArchive 'other-pc' @($start.Replace('LAB-SYNTHETIC','LAB-B'),$unrelated.Replace('LAB-SYNTHETIC','LAB-B'),$use.Replace('LAB-SYNTHETIC','LAB-B'))
    $case = Join-Path $testRoot 'associations'
    $result = Invoke-LabCollection @options -ArchiveFile @($archive,$overlap,$secondPC) -OutputDirectory $case
    $rows = @(Import-Csv (Join-Path $case 'review.csv'))
    $events = @(Import-Csv (Join-Path $case 'events.csv'))
    $links = @(Import-Csv (Join-Path $case 'correlations.csv'))
    $groups = @(Import-Csv (Join-Path $case 'observations.csv'))
    $page = [IO.File]::ReadAllText((Join-Path $case 'report.html'))
    $management = [IO.File]::ReadAllText((Join-Path $case 'management-summary.html'))
    Assert ($result.CandidateEvents -eq 10 -and $rows.Count -eq 10 -and $events.Count -eq 10 -and
        $groups.Count -eq 8 -and $result.Review.ObservationGroups -eq 8 -and $result.Review.DuplicateCopies -eq 2) 'derived observations retain every source event and original actor count'
    Assert ($groups[1].ReviewIds -ceq 'R000002 R000007' -and $groups[1].References -ceq 'R000002=00001.evtx#3 R000007=00002.evtx#1' -and
        $rows[1].GroupId -eq $rows[6].GroupId -and $rows[1].EvidenceSHA256 -ne $rows[6].EvidenceSHA256) 'overlap includes all review IDs and positions in distinct preserved exports'
    Assert ($rows[0].ActorClass -eq 'SystemOrService' -and $rows[0].TargetSidComparison -eq 'Matches IT SID' -and
        $rows[1].ActorClass -eq 'CompanyIT' -and $rows[1].LogonReviewId -ceq 'R000001') 'successful session target provides context without turning its requester into IT'
    Assert ($links.Count -eq 5 -and $result.Review.SessionLinks -eq 5 -and $rows[2].PriorPathReviewId -ceq 'R000002' -and
        $rows[2].ObjectName.Contains([char]0x6570) -and $rows[3].LogonReviewId -eq 'R000001' -and
        $rows[4].LogonReviewId -eq 'R000001' -and !$rows[5].LogonReviewId) 'same-path Unicode references, privileges and closing record link only until session end'
    Assert (!$rows[6].LogonReviewId -and !$rows[7].PriorPathReviewId -and $rows[9].LogonReviewId -ceq 'R000009' -and
        $rows[9].ActorClass -eq 'OtherAccount' -and $rows[9].GroupId -ne $rows[1].GroupId) 'same IDs and account names never transfer context or IT status across exports or desktops'
    Assert ($page.Contains('href="#R000002"') -and $page.Contains('id="R000007"') -and $page.Contains('2 matching copies') -and
        $management.Contains('Presentation groups 8') -and $management.Contains('R000002 R000007') -and !$management.Contains('LAB-SYNTHETIC')) 'both reports retain group references without revealing the desktop in management output'
    $run = Import-Clixml (Join-Path $case 'run.clixml')
    Assert ($run.CaseReference -cmatch '\AC-[0-9a-f]{32}\z' -and $run.CaseReference -ceq $result.CaseReference -and
        $rows[0].CaseReference -ceq $result.CaseReference -and $page.Contains($run.CaseReference) -and
        $management.Contains($run.CaseReference)) 'a random case reference ties the detached summary to the detailed review and run'
    Assert ($result.ManifestSHA256 -ceq (Get-Sha256 (Join-Path $case 'manifest-sha256.csv')) -and
        $run.Review.SessionLinks -eq 5 -and $run.AssociationPolicy.SessionRecords -eq 4096 -and
        $run.ToolSHA256['Associations.ps1'] -eq (Get-Sha256 (Join-Path $root 'src\Associations.ps1'))) 'review policy, counts and helper digest recorded and case manifest digest returned separately'
    foreach ($file in @('observations.csv','correlations.csv','management-summary.html')) {
        $entry = @(Import-Csv (Join-Path $case 'manifest-sha256.csv') | Where-Object { $_.Path -ceq $file })
        Assert ($entry.Count -eq 1 -and $entry[0].SHA256 -ceq (Get-Sha256 (Join-Path $case $file))) ('sealed derivative ' + $file)
    }
    $breaks = @(
        @('boot',(Event $fileAuditProvider 4608 0 '<EventData/>')),
        @('shutdown',(Event $fileAuditProvider 4609 0 '<EventData/>')),
        @('clock',$clock),
        @('clear',$cleared),
        @('audit-loss',(Event 'Microsoft-Windows-Eventlog' 1101 0 '<UserData><AuditEventsDropped xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog"><Reason>0</Reason></AuditEventsDropped></UserData>')),
        @('rollback',$unrelated.Replace('2025-01-01','2024-12-31')),
        @('channel',$unrelated.Replace('>Security<','>System<')),
        @('host',$unrelated.Replace('LAB-SYNTHETIC','LAB-B')),
        @('gap',$unrelated.Replace('>7<','>18<')),
        @('invalid-position',$unrelated.Replace('</System>','<EventRecordID>7</EventRecordID></System>')),
        @('unsupported',$start.Replace('<Version>2','<Version>9')),
        @('reused',$start.Replace($sid,$other)),
        @('conflict',$rights.Replace($sid,$other)),
        @('malformed','<invalid>'),
        @('mismatched-logoff',$end.Replace('>10<','>3<').Replace($fileAuditProvider,$fileAuditProvider.ToLowerInvariant()))
    )
    $paths = foreach ($example in $breaks) {
        New-SequenceArchive $example[0] @($start,$example[1],$use)
    }
    $paths += New-SequenceArchive 'late' @($start,$use.Replace('00:00:00Z','00:30:01Z'))
    $paths += New-SequenceArchive 'unverified-read' @($start,$use,'READ_FAILURE')
    $paths += New-SequenceArchive 'zero-id' @($start.Replace('0x0555','0x0'),$use.Replace('0x555','0x0'))
    $paths += New-SequenceArchive 'missing-sid' @($start,$use.Replace($sid,'S-1-5-18'))
    $paths += New-SequenceArchive 'wrong-id' @($start,$use.Replace('0x555','0x17'))
    $boundaryCase = Join-Path $testRoot 'association-boundaries'
    $result = Invoke-LabCollection @options -ArchiveFile $paths -OutputDirectory $boundaryCase
    $files = @(Import-Csv (Join-Path $boundaryCase 'file-device.csv'))
    Assert ($result.Review.SessionLinks -eq 0 -and $files.Count -eq $paths.Count -and
        @(Import-Csv (Join-Path $boundaryCase 'correlations.csv')).Count -eq 0) 'conflicting evidence leaves no possible sessions in boundary fixtures'
    foreach ($row in $files) {
        Assert (!$row.LogonReviewId -and !$row.PriorPathReviewId -and $row.CorrelationStatus) ('no inferred link in ' + [IO.Path]::GetFileName($row.Source))
    }
    $rollback = @($files | Where-Object { [IO.Path]::GetFileName($_.Source) -eq 'rollback.evtx' })
    $lateFailure = @($files | Where-Object { [IO.Path]::GetFileName($_.Source) -eq 'unverified-read.evtx' })
    Assert ($rollback.Count -eq 1 -and $rollback[0].SequenceReason -eq 'Recorded time moved backwards' -and
        $lateFailure.Count -eq 1 -and $lateFailure[0].SourceStatus -eq 'Partial' -and $lateFailure[0].GroupingStatus -eq 'Not eligible') 'rollback survives filtering and a late reader failure cancels already observed links and grouping'
    $filtered = New-SequenceArchive 'filtered' @($start,$use.Replace($sid,$other).Replace('D:\Lab\', 'D:\FilteredPrivate\'),$rights)
    $filteredCase = Join-Path $testRoot 'association-exclusions'
    $result = Invoke-LabCollection @options -ArchiveFile $filtered -OutputDirectory $filteredCase
    $remaining = @(Import-Csv (Join-Path $filteredCase 'review.csv'))
    Assert ($remaining.Count -eq 2 -and $remaining[1].SequenceReason -eq 'Activity excluded from review' -and
        $result.Review.SessionLinks -eq 0 -and $result.CaseReference -cne $run.CaseReference -and
        ![IO.File]::ReadAllText((Join-Path $filteredCase 'report.html')).Contains('FilteredPrivate')) 'a filtered file audit blocks a false session link without revealing its path'

    $fixtures = @(
        (New-SequenceArchive 'same-script-a' @($blockXml))
        (New-SequenceArchive 'same-script-b' @($blockXml))
        (New-SequenceArchive 'different-private-text' @($blockXml.Replace('SCRIPT-SECRET','DIFFERENT-SECRET')))
        (New-SequenceArchive 'repeated-id' @($rights,$rights.Replace('>7<','>21<')) 21)
        (New-SequenceArchive 'repeated-copy' @($rights) 21)
        (New-SequenceArchive 'old-epoch' @($clock) 31)
        (New-SequenceArchive 'later-epoch' @($clock.Replace('2025-01-01T','2026-01-01T')) 31)
        (New-SequenceArchive 'invalid-xml-order' @($rights.Replace('</System>','<TimeCreated SystemTime="2025-01-01T00:00:00Z"/></System>')) 50)
    )
    $collisions = Join-Path $testRoot 'grouping-conflicts'
    $result = Invoke-LabCollection @options -ArchiveFile $fixtures -OutputDirectory $collisions
    $distinct = @(Import-Csv (Join-Path $collisions 'observations.csv'))
    Assert ($result.CandidateEvents -eq 9 -and $distinct.Count -eq 9 -and
        @($distinct | Where-Object { $_.GroupingStatus -eq 'Repeated or conflicting position' }).Count -eq 8 -and
        $distinct[8].GroupingStatus -eq 'Not eligible') 'changed private payload, same-source repeats, reused record IDs and ambiguous order cannot collapse evidence'
    foreach ($name in @('observations.csv','correlations.csv','report.html','management-summary.html','review.csv','events.csv')) {
        Assert ([IO.File]::ReadAllText((Join-Path $collisions $name)) -notmatch 'SCRIPT-SECRET|DIFFERENT-SECRET') ('private script fields do not escape through ' + $name)
    }
}
