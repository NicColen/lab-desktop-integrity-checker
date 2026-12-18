# Generated EVTX stand-ins use a mock reader for ordered, multi-record checks.
& {
    $kit = Join-Path $testRoot 'file-kit'
    $null = New-Item -ItemType Directory -Path $kit
    $admin = 'S-1-5-21-11-22-33-1101'
    $second = 'S-1-5-21-44-55-66-1101'
    $map = Join-Path $kit 'CompanyITAdmins.csv'
    $config = Join-Path $kit 'FileReviewPaths.csv'
    $paths = "Computer,Root`r`nLAB-SYNTHETIC,D:\Lab`r`nLAB-B,D:\Lab"
    [IO.File]::WriteAllText($config,$paths)
    [IO.File]::WriteAllText($map,("Computer,CompanyITAdminSid`r`nLAB-SYNTHETIC," + $admin + "`r`nLAB-B," + $second))
    $archive = Join-Path $kit 'generated.evtx'
    [IO.File]::WriteAllText($archive,'Generated archive placeholder, use synthetic mock reader only')
    $caseDir = Join-Path $testRoot 'file-device-review'
    $options = @{CompanyITAdminMap=$map; FileReviewPaths=$config; ArchiveFile=$archive}
    $preview = Invoke-LabCollection @options -OutputDirectory $caseDir -PreviewOnly
    $digest = Get-Sha256 $config
    Assert ($preview.FileScopeEntries -eq 2 -and $preview.FileScopeSHA256 -ceq $digest -and
        ![IO.Directory]::Exists($caseDir)) 'file policy preview hashes the desktop and folder list before any case writes'
    $options.ExpectedFileScopeSHA256 = $digest
    $options.ExpectedMapSHA256 = $preview.ITMapSHA256
    $deleteRight = $fileAuditUse.Replace('0x6','0x10002').Replace('</System>',$fileAuditSuccess)
    $deleteObject = $fileAuditDelete.Replace('</System>',$fileAuditSuccess)
    $outside = $fileAuditUse.Replace('D:\Lab\', 'D:\Lab-other\outside-marker-')
    $unmapped = $fileAuditUse.Replace('LAB-SYNTHETIC','LAB-C').Replace('D:\Lab\', 'D:\Lab\unknown-pc-')
    $ambiguous = $fileAuditUse.Replace('</EventData>','<Data Name="ObjectName">D:\Elsewhere\wrong-marker</Data></EventData>')
    $records = @(
        $deviceXml
        $fileAuditRequest.Replace('</System>',$fileAuditDenied)
        $fileAuditUse.Replace('LAB-SYNTHETIC','LAB-B')
        $deleteRight
        $deleteObject
        $fileAuditPermission
        $outside
        $unmapped
        $ambiguous
        $fileAuditUse.Replace('>File<','>Key<')
        $fileAuditUse.Replace('0x6','0x1').Replace($admin,'S-1-5-18')
        $fileAuditUse.Replace('<Version>1','<Version>8')
        $deviceXml.Replace('S-1-5-18',$admin).Replace('USBSTOR\Disk','=device')
        $fileAuditDelete
        $fileAuditUse.Replace('D:\Lab\', 'D:\Lab\..\untrusted-marker\')
        $fileAuditUse.Replace('>File<','>-<')
        $fileAuditUse.Replace('D:\Lab\', 'D:\Lab\batch[4]&amp;test\')
    )
    function Set-SyntheticRecordNumber([string]$Xml,[int]$Number) {
        $Xml.Replace('<EventRecordID>7</EventRecordID>',('<EventRecordID>' + $Number + '</EventRecordID>'))
    }
    for ($i = 0; $i -lt $records.Count; $i++) {
        $records[$i] = Set-SyntheticRecordNumber $records[$i] ($i+1)
    }
    $module = Import-Module (Join-Path $root 'src\LabIntegrity.psm1') -Force -PassThru
    & $module {
        param($Records)
        $script:FileTestRecords = $Records
        function script:New-EvidenceReader($Path) {
            $reader = New-Object PSObject -Property @{Rows=$script:FileTestRecords; Index=0}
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
        $result = Invoke-LabCollection @options -OutputDirectory $caseDir
        $cov = $result.Coverage[0]
        Assert ($cov.Records -eq $records.Count -and $cov.SecurityRecords -eq 17 -and $cov.ParseFailures -eq 0 -and
            $cov.Matches -eq 10 -and $cov.FileMatches -eq 8 -and $cov.DeviceMatches -eq 2 -and $cov.Status -eq 'UnsupportedSchema') ('scoped multi-event case reconciles file, device and unsupported rows ' + $cov.Error)
        Assert ($cov.FileReviewStatus -eq 'Partial' -and $cov.FileOutsideScope -eq 1 -and $cov.FilePathUnusable -eq 3 -and
            $cov.FileComputerUnmapped -eq 1 -and $cov.UnlinkedDeletes -eq 1 -and $cov.IntegrityStatus -eq 'Verified') 'coverage distinguishes exclusion, absent computer, unsafe paths and unnamed object deletions'
        $rows = @(Import-Csv (Join-Path $caseDir 'file-device.csv'))
        $review = @(Import-Csv (Join-Path $caseDir 'review.csv'))
        Assert ($rows.Count -eq 10 -and $review.Count -eq 12 -and $result.Review.CoverageFlags -eq 2 -and
            $result.Review.FileCandidates -eq 8 -and $result.Review.DeviceCandidates -eq 2 -and
            $review[11].ReviewReason -match 'Unnamed object') 'focused review reconciles with separate general schema and file coverage flags'
        Assert ($rows[0].ActorClass -eq 'SystemOrService' -and $rows[0].ReviewFlag -eq 'Check device inventory' -and
            $rows[0].DeviceClassHint -match 'USB storage' -and !$rows[0].ObjectName -and !$rows[0].AccessMask) 'device registration is separate from the account opening a file'
        Assert ($rows[1].ActorClass -eq 'CompanyIT' -and $rows[1].AuditOutcome -eq 'Failure' -and
            $rows[1].ReviewFlag -eq 'Check failed request' -and !$rows[1].DeviceId) 'a failed request by specified IT remains flagged without associating hardware'
        Assert ($rows[2].ActorClass -eq 'OtherAccount' -and $rows[2].CompanyITAdminSid -eq $second -and
            $rows[2].ReviewFlag -eq 'Review file changes' -and $rows[2].ApprovedRoot -eq 'D:\Lab') 'same local SID on the other computer is a different account for file operations'
        Assert ($rows[3].ReviewFlag -eq 'Check DELETE access' -and $rows[3].ReviewReason -match 'rename' -and
            $rows[4].PathBasis -eq 'CandidateFrom4663' -and $rows[4].RelatedRecordId -eq '4' -and
            $rows[4].CandidateObjectName -ceq $rows[3].ObjectName -and !$rows[4].ObjectName -and
            $rows[4].ReviewFlag -eq 'Priority review') 'an unnamed deletion has only a separately labeled candidate from the matching earlier 4663'
        Assert ($rows[5].EventId -eq '4670' -and $rows[5].ActorClass -eq 'CompanyIT' -and
            $rows[5].ReviewFlag -eq 'Priority review' -and $rows[6].ActorClass -eq 'SystemOrService' -and
            $rows[6].AccessRights -eq 'ReadData/ListDirectory') 'permission changes by IT and service reads are visible'
        Assert ($rows[7].Schema -eq 'UnsupportedSchema' -and $rows[7].ActorClass -eq 'Unknown' -and
            !$rows[7].AccessRights -and $rows[7].ObjectName) 'a scoped unsupported schema stays visible without inferring rights or attribution'
        Assert ($rows[8].ActorClass -eq 'CompanyIT' -and $rows[8].DeviceId.StartsWith("'=") -and
            $rows[8].ReviewFlag -eq 'Check device inventory') 'registration by IT is reviewed and device strings are formula-protected'
        $html = [IO.File]::ReadAllText((Join-Path $caseDir 'report.html'))
        Assert ($html.Contains($digest) -and $html.Contains('Possible path from record 4') -and
            $html.Contains('batch[4]&amp;test') -and $html.Contains('&lt;disk&gt;') -and !$html.Contains('<disk>') -and
            $html.Contains('8 file candidates') -and $html.Contains('2 device candidates')) 'HTML presents the approved scope digest, separate event counts, possible path and escaped data'
        foreach ($name in @('report.html','file-device.csv','review.csv','events.csv','evidence\00001-matches.xml')) {
            $content = [IO.File]::ReadAllText((Join-Path $caseDir $name))
            Assert ($content -notmatch 'outside-marker|unknown-pc|wrong-marker|untrusted-marker') ('unapproved paths absent from ' + $name)
        }
        foreach ($name in @('run-start.clixml','run.clixml')) {
            $run = Import-Clixml (Join-Path $caseDir $name)
            Assert ($run.FileScopeEntries -eq 2 -and $run.FileScopeSHA256 -ceq $digest -and
                $run.ToolSHA256['FileReview.ps1'] -ceq (Get-Sha256 (Join-Path $root 'src\FileReview.ps1'))) ('scope and review hash recorded in ' + $name)
        }
        $disabledDir = Join-Path $testRoot 'file-disabled'
        $disabled = Invoke-LabCollection -ArchiveFile $archive -CompanyITAdminMap $map -OutputDirectory $disabledDir
        Assert ($disabled.CandidateEvents -eq 2 -and $disabled.Coverage[0].FileReviewStatus -eq 'Disabled' -and
            $disabled.Coverage[0].FileReviewSkipped -gt 0 -and $disabled.Review.CoverageFlags -eq 1 -and
            ![IO.File]::ReadAllText((Join-Path $disabledDir 'events.csv')).Contains('D:\Lab\')) 'missing scope disables file review without hiding devices or exposing paths'
        $close = Event $fileAuditProvider 4658 0 ('<EventData>' + $fileAuditCommon + '</EventData>')
        $middle = Event $fileAuditProvider 9999 0 '<EventData/>'
        $secondName = $deleteRight.Replace('.txt','.bak')
        $tests = @(
            @('no DELETE right',$fileAuditUse,$deleteObject),
            @('request only',$fileAuditRequest.Replace('0x6','0x10000'),$deleteObject),
            @('different computer',$deleteRight,$deleteObject.Replace('LAB-SYNTHETIC','LAB-B')),
            @('different SID',$deleteRight,$deleteObject.Replace($admin,$second)),
            @('different logon',$deleteRight,$deleteObject.Replace('0x555','0x123')),
            @('different process ID',$deleteRight,$deleteObject.Replace('0xabc','0xdef')),
            @('different image',$deleteRight,$deleteObject.Replace('Lab.exe','Other.exe')),
            @('different handle',$deleteRight,$deleteObject.Replace('0x234','0x235')),
            @('zero handle',$deleteRight.Replace('0x234','0x0'),$deleteObject.Replace('0x234','0x0')),
            @('different task',$deleteRight,$deleteObject.Replace('12800','8888')),
            @('too late',$deleteRight,$deleteObject.Replace('00:00:00Z','00:00:06Z')),
            @('clock reversed',$deleteRight.Replace('00:00:00Z','00:00:01Z'),$deleteObject),
            @('duplicate time',$deleteRight,$deleteObject.Replace('</System>','<TimeCreated SystemTime="2025-01-01T00:00:00Z"/></System>')),
            @('two candidate names',$deleteRight,$secondName,$deleteObject),
            @('repeated conflicting name',$deleteRight,$secondName,$secondName,$deleteObject),
            @('first name outside approved folders',$deleteRight.Replace('D:\Lab','D:\Elsewhere'),$secondName,$deleteObject),
            @('duplicate middle record ID',$deleteRight,$middle.Replace('</System>','<EventRecordID>88</EventRecordID></System>'),$deleteObject),
            @('duplicate middle time',$deleteRight,$middle.Replace('</System>','<TimeCreated SystemTime="2025-02-01T00:00:00Z"/></System>'),$deleteObject),
            @('ambiguous middle event ID',$deleteRight,$middle.Replace('</System>','<EventID>4658</EventID></System>'),$deleteObject),
            @('other approved object activity',$deleteRight,$fileAuditPermission,$deleteObject),
            @('out-of-scope reuse',$deleteRight,$outside,$deleteObject),
            @('unreadable XML',$deleteRight,'<Invalid>',$deleteObject),
            @('handle closed',$deleteRight,$close,$deleteObject),
            @('clock changed',$deleteRight,$clock,$deleteObject),
            @('audit loss',$deleteRight,(Event 'Microsoft-Windows-Eventlog' 1101 0 '<UserData><AuditEventsDropped xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog"><Reason>0</Reason></AuditEventsDropped></UserData>'),$deleteObject),
            @('log cleared',$deleteRight,$cleared,$deleteObject)
        )
        $check = {
            param($Sequence,$Policy)
            $state = @{Pending=$null}
            $counter = New-Row @{SecurityRecords=0;FileComputerUnmapped=0;FileOutsideScope=0;Unsupported=0;FilePathUnusable=0;UnlinkedDeletes=0;FileMatches=0}
            foreach ($xml in $Sequence) {
                $parsed = Convert-EventXml $xml
                $selected = Test-ReviewRecord $state $parsed $counter $Policy
            }
            return ($selected -and $parsed.EventId -eq '4660')
        }
        $policy = & $module { param($Path) Read-FileScope $Path '' } $config
        $seq = New-Object Collections.ArrayList
        foreach ($test in $tests) {
            $pair = @()
            for ($j = 1; $j -lt $test.Count; $j++) {
                $pair += Set-SyntheticRecordNumber $test[$j] $j
                [void]$seq.Add($pair[$j-1])
            }
            if ($test[0] -ne 'unreadable XML') {
                Assert (!(& $module $check $pair $policy)) ('withhold deletion path after ' + $test[0])
            }
        }
        $right = Set-SyntheticRecordNumber $deleteRight 1
        $after = Set-SyntheticRecordNumber $deleteObject 3
        Assert (!(& $module $check @($right,$after) $policy)) 'noncontiguous record IDs prevent an inferred deletion path'
        $two = Set-SyntheticRecordNumber $middle 2
        Assert (& $module $check @($right,$two,$after) $policy) 'unrelated Security record within the time and record bound does not erase context'
        $distant = @($right)
        for ($i=2; $i -lt 34; $i++) { $distant += Set-SyntheticRecordNumber $middle $i }
        $distant += Set-SyntheticRecordNumber $deleteObject 34
        Assert (!(& $module $check $distant $policy)) 'distant record rejected even when the source clock is static'
        & $module { param($Rows) $script:FileTestRecords = $Rows } $seq
        $boundaries = Join-Path $testRoot 'file-boundaries'
        $rejected = Invoke-LabCollection @options -OutputDirectory $boundaries
        Assert ($rejected.Coverage[0].AuditLossEvents -eq 1 -and $rejected.Review.AuditLossEvents -eq 1 -and
            @(Import-Csv (Join-Path $boundaries 'review.csv') | Where-Object { $_.SourceStatus -eq 'AuditLoss' }).Count -eq 1) 'verified partial source retains a separate audit-loss warning'
        Assert ($rejected.Coverage[0].ParseFailures -eq 1 -and $rejected.Coverage[0].UnlinkedDeletes -eq $tests.Count -and
            $rejected.Coverage[0].Status -eq 'Partial' -and
            !(Import-Csv (Join-Path $boundaries 'review.csv') | Where-Object { $_.EventId -eq '4660' })) 'partial read and all conflicting contexts leave deletion paths unresolved'
        & $module { param($Rows) $script:FileTestRecords = $Rows } @($outside)
        $excluded = Invoke-LabCollection @options -OutputDirectory (Join-Path $testRoot 'file-excluded')
        Assert ($excluded.Coverage[0].FileReviewStatus -eq 'NoScopedMatches' -and $excluded.Coverage[0].Status -eq 'NoMatches' -and
            $excluded.Coverage[0].FileOutsideScope -eq 1 -and $excluded.Review.CoverageFlags -eq 0) 'readable out-of-scope file activity is distinct from unassessable activity'
        & $module { param($Rows) $script:FileTestRecords = $Rows } @($middle.Replace('Security</Channel>','System</Channel>'))
        $otherLog = Invoke-LabCollection @options -OutputDirectory (Join-Path $testRoot 'file-no-security')
        Assert ($otherLog.Coverage[0].FileReviewStatus -eq 'NoSecurityRecords' -and $otherLog.Review.CoverageFlags -eq 1) 'report warns when a configured file review has no Security records'
    } finally { Import-Module (Join-Path $root 'src\LabIntegrity.psm1') -Force }

    $sideA = Join-Path $kit 'one.xml'
    $sideB = Join-Path $kit 'two.xml'
    [IO.File]::WriteAllText($sideA,$right)
    [IO.File]::WriteAllText($sideB,(Set-SyntheticRecordNumber $deleteObject 2))
    $cross = Invoke-LabCollection -OfflineOnly -XmlFixture @($sideA,$sideB) -FileReviewPaths $config -CompanyITAdminMap $map -OutputDirectory (Join-Path $testRoot 'file-split')
    Assert ($cross.CandidateEvents -eq 1 -and $cross.Coverage[1].UnlinkedDeletes -eq 1) 'adjacent IDs in separate evidence files cannot supply a path'

    $scriptName = 'Invoke-LabDesktopIntegrityChecker.ps1'
    Copy-Item -LiteralPath (Join-Path $root $scriptName) -Destination $kit
    Copy-Item -LiteralPath (Join-Path $root 'src') -Destination $kit -Recurse
    $launcher = Join-Path $kit $scriptName
    $refused = Join-Path $testRoot 'file-policy-refused'
    $kitPreview = & $launcher -ArchiveFile $archive -OutputDirectory $refused -PreviewOnly
    Assert ($kitPreview.FileScopeSHA256 -eq $digest -and $kitPreview.ITMapSHA256 -eq (Get-Sha256 $map)) 'staged kit selects both approved configurations'
    $failed = $false
    try { $null = & $launcher -ArchiveFile $archive -OutputDirectory $refused -FileReviewPaths $config }
    catch { $failed = $_.Exception.Message -match 'already contains' }
    Assert ($failed -and ![IO.Directory]::Exists($refused)) 'kit folder scope cannot be overridden'
    [IO.File]::WriteAllText($config,$paths.Replace('D:\Lab','D:\Other'))
    $failed = $false
    try { $null = & $launcher -ArchiveFile $archive -OutputDirectory $refused -ExpectedFileScopeSHA256 $digest }
    catch { $failed = $_.Exception.Message -match 'changed after preview' }
    Assert ($failed -and ![IO.Directory]::Exists($refused)) 'changed scope blocks collection before a case exists'
    [IO.File]::WriteAllText($config,$paths)
}
