function ConvertTo-PilotHtml($Text) { [Security.SecurityElement]::Escape([string]$Text) }

# Compare files from the two actual case directories. Never open paths from CSV.
function Test-PilotFiles($Run,$Result,$MapHash) {
    $casePath = Join-Path $Run 'Case'
    $evidence = Join-Path $casePath 'evidence'
    $manifest = Join-Path $casePath 'manifest-sha256.csv'
    $map = Join-Path $Run 'CompanyITAdmins.csv'
    foreach ($path in @($Run,$casePath,$evidence,$manifest,$map)) {
        if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) { return $false }
    }
    if ((Get-Sha256 $manifest) -ne $Result.ManifestSHA256 -or (Get-Sha256 $map) -ne $MapHash) { return $false }
    $expected = @{}
    foreach ($item in (Get-Content -LiteralPath $manifest -Encoding UTF8 | ConvertFrom-Csv)) {
        $expected.Add($item.Path,$item)
    }
    foreach ($file in @('run.clixml','run-start.clixml','report.html','management-summary.html','review.csv','coverage.csv')) {
        if (!$expected.ContainsKey($file)) { return $false }
    }
    foreach ($source in $Result.Coverage) {
        if ($source.Kind -eq 'Metadata' -or !$source.EvidenceSHA256) { continue }
        $name = 'evidence\' + [IO.Path]::GetFileName($source.Evidence)
        if (!$expected.ContainsKey($name) -or $expected[$name].SHA256 -ne $source.EvidenceSHA256) { return $false }
    }
    foreach ($dir in @($casePath,$evidence)) {
        foreach ($file in [IO.Directory]::GetFileSystemEntries($dir)) {
            if ($file -ceq $manifest -or $file -ceq $evidence) { continue }
            $name = $file.Substring($casePath.Length+1)
            if ([IO.File]::GetAttributes($file) -band [IO.FileAttributes]::ReparsePoint) { return $false }
            if (!$expected.ContainsKey($name) -or $expected[$name].Path -cne $name -or
                (New-Object IO.FileInfo($file)).Length -ne [long]$expected[$name].Bytes -or
                (Get-Sha256 $file) -ne $expected[$name].SHA256) { return $false }
            $expected.Remove($name)
        }
    }
    return ($expected.Count -eq 0 -and (Get-Sha256 $manifest) -eq $Result.ManifestSHA256)
}

function Write-PilotReport {
    param($Run,$Computer,$Account,$Preview,$Result,$MapHash,$KitHash,$ReaderStatus,[switch]$TestOnly)
    $review = $Result.Review
    $counts = $review.ActorCounts
    $title = 'Spare desktop pilot'
    $scope = 'Full selected live logs only. No automatic archives, scoped file audits, process creation or script metadata review.'
    $kind = 'Channel'
    $method = 'LogicalChannelExport'
    if ($TestOnly) {
        $title = 'Sample only - fictional records'
        $scope = 'Offline XML test. No real account lookup, channel access or EVTX export was tested.'
        $kind = 'SyntheticXml'
        $method = 'ByteCopy'
    }
    try { $verified = Test-PilotFiles $Run $Result $MapHash } catch { $verified = $false }
    $incomplete = !$verified -or $review.MappingGaps -gt 0 -or $Preview.Sources.Count -ne $Result.Sources -or $ReaderStatus -cne 'Ready'
    $showCounts = $verified -and $Preview.Sources.Count -eq $Result.Sources
    $emptyHistory = $false
    $auditLoss = $false
    $liveLines = @()
    $diagnostics = '<p>EVTX reader check: <b>' + (ConvertTo-PilotHtml $ReaderStatus) + '</b> &middot; CLR ' + [Environment]::Version + '</p>'
    if ($ReaderStatus -cne 'Ready') {
        $diagnostics += '<p>The EVTX reader check failed. Stop before live collection.</p>'
    }
    $rows = ''
    foreach ($item in $Preview.Sources) {
        $source = $item.Source
        $label = $source
        if ($TestOnly) { $label = [IO.Path]::GetFileName($source) }
        $meta = $item.Status
        if ($null -ne $item.Enabled) {
            if ($item.Enabled) { $meta = 'Enabled' } else { $meta = 'Disabled' }
        }
        if ($item.Status -ne 'MetadataOnly') { $incomplete = $true }
        $matching = @($Result.Coverage | Where-Object { $_.Kind -eq $kind -and $_.Source -ceq $source })
        $rows += '<tr><th>' + (ConvertTo-PilotHtml $label) + '</th><td>' + (ConvertTo-PilotHtml $meta) + '</td>'
        if ($matching.Count -ne 1) {
            $incomplete = $true
            $showCounts = $false
            $liveLines += ($label + ' | Missing or duplicate result')
            $rows += '<td colspan="5">Missing or duplicate result</td></tr>'
            continue
        }
        $row = $matching[0]
        if ($TestOnly -and $verified -and $row.ParseFailures) {
            $detail = $label + ' - ' + $row.Error
            Write-Host $detail
            $diagnostics += '<p>' + (ConvertTo-PilotHtml $detail) + '</p>'
        }
        # A valid case inventory can include a failed acquisition or a changed
        # export. Withhold its counts and any totals that could include them.
        $sourceVerified = ($verified -and $row.AcquisitionMethod -eq $method -and $row.AcquisitionStatus -eq 'Acquired' -and
            $row.IntegrityStatus -eq 'Verified' -and $row.EvidenceSHA256 -and $row.EvidenceSHA256 -eq $row.EvidenceHashAfterRead)
        $records = '-'
        $candidates = '-'
        $line = $label + ' | ' + $row.Status
        if (!$sourceVerified) {
            $showCounts = $false
            $incomplete = $true
            $line += ' | Counts withheld'
        } else {
            $records = $row.Records
            $candidates = $row.Matches
            $line += ' | Records ' + $records + ' | Candidates ' + $candidates
            if ($row.Status -eq 'Empty' -and $records -eq 0 -and !$row.ParseFailures -and !$row.Unsupported) {
                $emptyHistory = $true
                $warning = 'No readable records in ' + $label + '. The verified export was empty. Check what history was retained.'
                $diagnostics += '<p class="issue">' + (ConvertTo-PilotHtml $warning) + '</p>'
                $line += [Environment]::NewLine + $warning
            } elseif (!$records -or $row.ParseFailures -eq $records) {
                $incomplete = $true
                $showCounts = $false
                $warning = 'No records could be interpreted in ' + $label + '. The read or parsing failed. Retain the verified export for another review.'
                $diagnostics += '<p class="issue">' + (ConvertTo-PilotHtml $warning) + '</p>'
                $line += [Environment]::NewLine + $warning
            } elseif (@('Matches','NoMatches') -notcontains $row.Status -or $row.Unsupported -or $row.ParseFailures) {
                $incomplete = $true
            }
            if ($row.AuditLossEvents -gt 0) {
                $auditLoss = $true
                $warning = 'Audit loss in ' + $label + ' | Event 1101 notices ' + $row.AuditLossEvents +
                    '. Windows reported dropped audit events. The number lost and cause are unknown.'
                $diagnostics += '<p class="issue">' + (ConvertTo-PilotHtml $warning) + '</p>'
                $line += [Environment]::NewLine + $warning
            }
        }
        $liveLines += $line
        foreach ($value in @($row.AcquisitionStatus,$row.IntegrityStatus,$records,$candidates,$row.Status)) {
            $rows += '<td>' + (ConvertTo-PilotHtml $value) + '</td>'
        }
        $rows += '</tr>'
    }
    foreach ($metaRow in $Result.Coverage) {
        if ($metaRow.Kind -ne 'Metadata') { continue }
        $incomplete = $true
        $liveLines += ($metaRow.Source + ' | Metadata issue | ' + $metaRow.Status)
        $rows += '<tr><th>' + (ConvertTo-PilotHtml $metaRow.Source) + '</th><td colspan="6">Metadata issue during collection &middot; ' + (ConvertTo-PilotHtml $metaRow.Status) + '</td></tr>'
    }
    $status = 'Selected exports and file checks completed'
    $coverageNote = ''
    $summary = '<p>Account totals withheld. Check source and file verification before assessing the records.</p>'
    if ($verified) {
        $coverageNote = ' Coverage flags including scope exclusions &middot; ' + $review.CoverageFlags + '.'
        $liveLines += ('Coverage flags including scope exclusions | ' + $review.CoverageFlags)
    }
    if ($showCounts) {
        $summary = '<h3>Recorded subjects</h3><p>Company IT <b>' + $counts.CompanyIT + '</b> &nbsp; Other account <b>' + $counts.OtherAccount +
            '</b> &nbsp; System or service <b>' + $counts.SystemOrService + '</b> &nbsp; Unknown <b>' + $counts.Unknown +
            '</b> &nbsp; No comparator <b>' + $counts.NotConfigured + '</b></p>'
        $liveLines += ('Subjects | Company IT ' + $counts.CompanyIT + ' | Other account ' + $counts.OtherAccount +
            ' | System or service ' + $counts.SystemOrService + ' | Unknown ' + $counts.Unknown + ' | No comparator ' + $counts.NotConfigured)
        $roles = 'A recorded subject can be a requester or privilege recipient. Check the role before inferring who acted.'
        $summary += '<p>' + $roles + '</p>'
        $liveLines += $roles
        if ($counts.CompanyIT + $counts.OtherAccount -eq 0) {
            $noSubject = 'No comparable subject SID was available. Target and member comparisons are separate.'
            $summary += '<p><b>' + $noSubject + '</b></p>'
            $liveLines += $noSubject
        }
        if ($review.MappingGaps) {
            $gap = 'Missing or different computer name on ' + $review.MappingGaps + ' candidate(s). Verify the recorded computer before attribution.'
            $summary += '<p>' + $gap + '</p>'
            $liveLines += $gap
        }
        $related = $review.RelatedCounts
        $targets = 'Targets | Company IT ' + $related.TargetIT + ' | Other account ' + $related.TargetOther + ' | Unresolved ' + $related.TargetUnresolved
        $members = 'Group members | Company IT ' + $related.MemberIT + ' | Other account ' + $related.MemberOther + ' | Unresolved ' + $related.MemberUnresolved
        $notice = 'Sign-in targets, affected accounts and group members can appear in the same records as subjects. Do not add the totals or infer an initiator from a target.'
        $summary += '<h3>Related accounts</h3><p>' + $targets + '<br>' + $members + '</p><p>' + $notice + '</p>'
        $liveLines += @($targets,$members,$notice)
    } else { $liveLines += 'Account totals withheld. Check source and file verification.' }
    if ($TestOnly) {
        $status = 'Sample test passed'
        $summary += '<p>Expected one IT subject and one other subject.</p>'
        if ($counts.CompanyIT -ne 1 -or $counts.OtherAccount -ne 1 -or $Result.CandidateEvents -ne 2) { $incomplete = $true }
    }
    $links = '<a href="Case/report.html">Detailed review</a> &nbsp; <a href="Case/management-summary.html">Summary</a> &nbsp; <a href="Case/coverage.csv">Coverage CSV</a>'
    $style = 'ok'
    if ($incomplete) { $status = 'Incomplete - review the checks below'; $style = 'issue' }
    elseif ($emptyHistory -or $auditLoss) {
        # The file read completed, but the retained history is insufficient.
        $incomplete = $true
        $style = 'issue'
        if ($emptyHistory -and $auditLoss) { $status = 'Review needed - empty history and historical audit gap' }
        elseif ($emptyHistory) { $status = 'Review needed - no readable history in one or more exports' }
        else { $status = 'Review needed - records read, historical audit gap reported' }
    }
    if (!$verified) {
        $status = 'Verification failed - preserve this run and investigate'
        $summary = '<p>Attribution withheld. The saved files or account map could not be verified.</p>'
        $links = ''
    }
    $path = Join-Path $Run 'PILOT-RESULT.html'
    $html = @"
<!doctype html><html lang="en"><head><meta charset="utf-8"><title>$title</title>
<style>body{font:16px/1.5 Segoe UI,Arial,sans-serif;color:#183047;margin:4% auto;padding:0 3%;max-width:1000px}h1{margin:0}h2{font-size:20px;margin-top:28px}.ok,.issue{font-size:19px;padding:14px;background:#e4f4f0;border-left:5px solid #087568}.issue{background:#fff1dc;border-color:#ac530b}table{border-collapse:collapse;width:100%;font-size:14px}td,th{padding:9px 6px;border-bottom:1px solid #cdd6de;text-align:left;word-wrap:break-word}thead{background:#edf3f9}a{color:#005994}code{word-break:break-all}small{color:#495a6b}</style></head>
<body><small>LAB DESKTOP INTEGRITY CHECKER &middot; V0.6.5-dev &middot; USB pilot revision 7 &middot; RESTRICTED</small>
<h1>$title</h1><p class="$style">$status</p><p>$scope</p>$diagnostics
<h2>1 &nbsp; Designated local account</h2>
<p>$(ConvertTo-PilotHtml $Computer) &nbsp; / &nbsp; $(ConvertTo-PilotHtml $Account.Name) &nbsp; / &nbsp; <code>$(ConvertTo-PilotHtml $Account.Sid)</code></p>
<h2>2 &nbsp; Evidence and reading</h2>
<table><thead><tr><th>Source</th><th>Preview</th><th>Saved</th><th>Read hash</th><th>Records</th><th>Candidates</th><th>Result</th></tr></thead><tbody>$rows</tbody></table>
<p>Case files and per-run map verified against SHA-256 &middot; <b>$verified</b>.$coverageNote</p>
<h2>3 &nbsp; Account comparisons</h2>$summary
<p>No matches cannot establish that nothing changed. A SID match does not establish approval. Check other accounts and unknown subjects against authorized work.</p>
<p>$links</p><h2>Keep a separate reference</h2>
<small>Case $(ConvertTo-PilotHtml $Result.CaseReference) &middot; Manifest SHA-256 <code>$($Result.ManifestSHA256)</code><br>
Map SHA-256 <code>$MapHash</code><br>Application inventory SHA-256 <code>$KitHash</code><br>
$(ConvertTo-PilotHtml ([Environment]::OSVersion.VersionString)) &middot; UI $(ConvertTo-PilotHtml ([Globalization.CultureInfo]::CurrentUICulture.Name)) &middot; Windows PowerShell $($PSVersionTable.PSVersion) ($([IntPtr]::Size * 8)-bit) &middot; Policy $(ConvertTo-PilotHtml $Preview.ExecutionPolicy) &middot; Elevated $(ConvertTo-PilotHtml $Preview.Elevated) &middot; $(ConvertTo-PilotHtml $Preview.FileSystem) &middot; Free at preview $($Preview.AvailableBytes) bytes</small></body></html>
"@
    Write-NewPilotFile $path ([Text.Encoding]::UTF8.GetBytes($html))
    $sampleCounts = ''
    $liveSummary = ''
    if ($TestOnly -and $verified -and $showCounts) {
        $sampleCounts = 'Fictional records: Company IT ' + $counts.CompanyIT + ' / Other account ' + $counts.OtherAccount + ' (expected 1 each)'
    }
    if (!$TestOnly -and $verified) { $liveSummary = $liveLines -join [Environment]::NewLine }
    New-Object PSObject -Property @{Report=$path; Status=$status; Incomplete=$incomplete; Manifest=$Result.ManifestSHA256; SampleCounts=$sampleCounts; LiveSummary=$liveSummary}
}
