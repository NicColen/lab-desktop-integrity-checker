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
    param($Run,$Computer,$Account,$Preview,$Result,$MapHash,$KitHash,[switch]$TestOnly)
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
    $incomplete = !$verified -or $review.MappingGaps -gt 0 -or $Preview.Sources.Count -ne $Result.Sources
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
            $rows += '<td colspan="5">Missing or duplicate result</td></tr>'
            continue
        }
        $row = $matching[0]
        if ($row.AcquisitionMethod -ne $method -or $row.AcquisitionStatus -ne 'Acquired' -or
            $row.IntegrityStatus -ne 'Verified' -or !$row.EvidenceSHA256 -or $row.EvidenceSHA256 -ne $row.EvidenceHashAfterRead -or
            @('Matches','NoMatches') -notcontains $row.Status -or $row.Unsupported -or $row.ParseFailures) { $incomplete = $true }
        foreach ($value in @($row.AcquisitionStatus,$row.IntegrityStatus,$row.Records,$row.Matches,$row.Status)) {
            $rows += '<td>' + (ConvertTo-PilotHtml $value) + '</td>'
        }
        $rows += '</tr>'
    }
    foreach ($metaRow in $Result.Coverage) {
        if ($metaRow.Kind -ne 'Metadata') { continue }
        $incomplete = $true
        $rows += '<tr><th>' + (ConvertTo-PilotHtml $metaRow.Source) + '</th><td colspan="6">Metadata issue during collection &middot; ' + (ConvertTo-PilotHtml $metaRow.Status) + '</td></tr>'
    }
    $status = 'Selected exports and file checks completed'
    $summary = '<p>Company IT <b>' + $counts.CompanyIT + '</b> &nbsp; Other account <b>' + $counts.OtherAccount +
        '</b> &nbsp; System or service <b>' + $counts.SystemOrService + '</b> &nbsp; Unknown <b>' + $counts.Unknown +
        '</b> &nbsp; No comparator <b>' + $counts.NotConfigured + '</b></p>'
    if ($counts.CompanyIT + $counts.OtherAccount -eq 0) { $summary += '<p>SID comparison not exercised. No comparable subject was available.</p>' }
    if ($review.MappingGaps) { $summary += '<p>Missing or different computer name on ' + $review.MappingGaps + ' candidate(s). Verify the recorded computer before attribution.</p>' }
    if ($TestOnly) {
        $status = 'Sample test passed'
        $summary += '<p>Expected one IT subject and one other subject.</p>'
        if ($counts.CompanyIT -ne 1 -or $counts.OtherAccount -ne 1 -or $Result.CandidateEvents -ne 2) { $incomplete = $true }
    }
    $links = '<a href="Case/report.html">Detailed review</a> &nbsp; <a href="Case/management-summary.html">Summary</a> &nbsp; <a href="Case/coverage.csv">Coverage CSV</a>'
    $style = 'ok'
    if ($incomplete) { $status = 'Incomplete - review the checks below'; $style = 'issue' }
    if (!$verified) {
        $status = 'Verification failed - preserve this run and investigate'
        $summary = '<p>Attribution withheld. The saved files or account map could not be verified.</p>'
        $links = ''
    }
    $path = Join-Path $Run 'PILOT-RESULT.html'
    $html = @"
<!doctype html><html lang="en"><head><meta charset="utf-8"><title>$title</title>
<style>body{font:16px/1.5 Segoe UI,Arial,sans-serif;color:#183047;margin:4% auto;padding:0 3%;max-width:1000px}h1{margin:0}h2{font-size:20px;margin-top:28px}.ok,.issue{font-size:19px;padding:14px;background:#e4f4f0;border-left:5px solid #087568}.issue{background:#fff1dc;border-color:#ac530b}table{border-collapse:collapse;width:100%;font-size:14px}td,th{padding:9px 6px;border-bottom:1px solid #cdd6de;text-align:left;word-wrap:break-word}thead{background:#edf3f9}a{color:#005994}code{word-break:break-all}small{color:#495a6b}</style></head>
<body><small>LAB DESKTOP INTEGRITY CHECKER &middot; V0.6.1-dev &middot; USB pilot revision 3 &middot; RESTRICTED</small>
<h1>$title</h1><p class="$style">$status</p><p>$scope</p>
<h2>1 &nbsp; Designated local account</h2>
<p>$(ConvertTo-PilotHtml $Computer) &nbsp; / &nbsp; $(ConvertTo-PilotHtml $Account.Name) &nbsp; / &nbsp; <code>$(ConvertTo-PilotHtml $Account.Sid)</code></p>
<h2>2 &nbsp; Evidence and reading</h2>
<table><thead><tr><th>Source</th><th>Preview</th><th>Saved</th><th>Read hash</th><th>Records</th><th>Candidates</th><th>Result</th></tr></thead><tbody>$rows</tbody></table>
<p>Case files and per-run map verified against SHA-256 &middot; <b>$verified</b>. Coverage flags including scope exclusions &middot; $($review.CoverageFlags).</p>
<h2>3 &nbsp; Review subjects</h2>$summary
<p>No matches cannot establish that nothing changed. A SID match does not establish approval. Check other accounts and unknown subjects against authorized work.</p>
<p>$links</p><h2>Keep a separate reference</h2>
<small>Case $(ConvertTo-PilotHtml $Result.CaseReference) &middot; Manifest SHA-256 <code>$($Result.ManifestSHA256)</code><br>
Map SHA-256 <code>$MapHash</code><br>Application inventory SHA-256 <code>$KitHash</code><br>
$(ConvertTo-PilotHtml ([Environment]::OSVersion.VersionString)) &middot; UI $(ConvertTo-PilotHtml ([Globalization.CultureInfo]::CurrentUICulture.Name)) &middot; Windows PowerShell $($PSVersionTable.PSVersion) ($([IntPtr]::Size * 8)-bit) &middot; Policy $(ConvertTo-PilotHtml $Preview.ExecutionPolicy) &middot; Elevated $(ConvertTo-PilotHtml $Preview.Elevated) &middot; $(ConvertTo-PilotHtml $Preview.FileSystem) &middot; Free at preview $($Preview.AvailableBytes) bytes</small></body></html>
"@
    Write-NewPilotFile $path ([Text.Encoding]::UTF8.GetBytes($html))
    New-Object PSObject -Property @{Report=$path; Status=$status; Incomplete=$incomplete; Manifest=$Result.ManifestSHA256}
}
