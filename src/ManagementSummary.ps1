# A separate disclosure boundary. Never reuse the analyst's HTML, Summary,
# ReviewReason, raw event values or exception text, even after HTML escaping.
# The only variable text we emit is validated case-local references and counts.
function Write-ManagementSummary($Groups,$Review,$Coverage,$OutputDirectory,$Scope,$ReviewOptions) {
    if ($ReviewOptions.CaseReference -cnotmatch '\AC-[0-9a-f]{32}\z') { throw 'Invalid case reference.' }
    $subjects = @{
        CompanyIT='Company IT match'; OtherAccount='Other account'
        SystemOrService='System or service'; Unknown='Unresolved subject'
        NotConfigured='No IT comparison'
    }
    $mapping = @{
        Mapped='Desktop map'; Unmapped='Desktop missing from map'
        InvalidComputer='Desktop uncertain'; NotConfigured='No IT map'
        SingleAccount='Single comparator, check desktop'
    }
    $roles = @{
        Privileges='Privilege recipient'; Logon='Requester'; ProcessCreation='Creator'
        DeviceRecognition='Registering account'
    }
    $targets = @{
        'Matches IT SID'='IT match'; 'Different SID'='Other account'
        'Not configured'='No IT comparison'; Unresolved='Unresolved'
    }
    $gaps = @{
        AccessFailure='Access denied. Identify which retained history could not be checked.'
        Unavailable='Source unavailable. Check whether another approved copy exists.'
        RuntimeUnavailable='The Windows event reader could not load. Review a preserved copy on a compatible system.'
        ReadFailure='Read failed. Check readability before relying on the selection.'
        Empty='No readable records. A verified source opened successfully but was empty. Check retained history elsewhere.'
        AuditLoss='Audit loss. Windows reported dropped audit events. Check independent records for the period.'
        Partial='Partial review. Determine how much of the relevant period can be assessed.'
        IntegrityFailure='Evidence integrity failed. Withhold attribution and verify the source independently.'
        UnsupportedSchema='Unsupported or build-dependent records. Confirm their meaning on the original Windows build.'
        NoSources='No sources selected or discovered. The test period cannot be assessed.'
        NoSecurityRecords='No Security records read. Check whether audit history was retained.'
        ExcludedBySelection='Optional activity omitted. Ask whether the missing context affects this review.'
        SkippedReparsePoint='A linked folder was skipped. Confirm the approved input scope.'
        Disabled='File review disabled. File activity cannot be assessed.'
        Unverified='File evidence unverified. Check integrity before use.'
        Unreadable='File review unavailable. Check the source.'
    }
    # Each pair supplies an observation and a question for the quality reviewer.
    # Use category together with event ID for material distinctions within a rule.
    $topics = @{
        Clock=@('Clock change','Could synchronization or maintenance explain a discrepancy in test timing? Compare an independent clock.')
        ClockCandidate=@('Possible clock change','Could automatic synchronization explain a change in the recorded test sequence?')
        TimeServiceContext=@('Time service activity','Did routine synchronization affect timing? Check an independent record.')
        TimeZoneCandidate=@('Possible time-zone update','Did the displayed test time shift? Check routine adjustments and the Windows build.')
        TimeZoneRegistryCandidate=@('Time-zone setting candidate','Did approved maintenance affect how local test times appear?')
        TimeZoneContext=@('Time-zone context','Can an independent timestamp confirm how the desktop displayed test times?')
        AuditPolicy=@('Audit policy change','Did an approved policy update reduce the history available for the test?')
        LogIntegrity=@('Logging interruption or backup','Did a restart, capacity limit or scheduled backup leave a gap?')
        'LogIntegrity/1101'=@('Possible audit history gap','Could missing records affect this review? Check other approved sources before drawing conclusions.')
        'LogIntegrity/1102'=@('Security log clear','Was this approved maintenance? Can a retained copy cover the test interval?')
        'LogIntegrity/104'=@('Possible log clear','Can routine maintenance and a retained copy account for the missing history?')
        'LogIntegrity/1104'=@('Security log full','Did a capacity limit interrupt recording? Check coverage for the test period.')
        'LogIntegrity/1108'=@('Logging error','Did a service error leave any part of the test unrecorded?')
        AccountChange=@('Account administration','Did scheduled account maintenance affect access to test data?')
        'AccountChange/4724'=@('Password reset attempt','Was support scheduled? Check the outcome and subsequent access.')
        LocalGroup=@('Local group membership change','Did an approved role change alter access to test data?')
        Privileges=@('Privileges assigned at sign-in','Was this normal service access? Assignment alone does not establish use.')
        Logon=@('Sign-in','Does the session fit the test schedule or approved support window?')
        'Logon/4625'=@('Failed sign-in','Could a typing error or outdated service credential explain the attempt?')
        Session=@('Session activity','Does routine locking, handover or remote support explain the session history?')
        FileAudit=@('File access','Could routine acquisition, export or renaming explain the access? Verify the test output independently.')
        'FileAudit/4656'=@('File access request','Did normal software request these rights? Check whether the rights were used.')
        'FileAudit/4660'=@('Object deletion with possible file link','Was this routine cleanup? Confirm the possible path and whether test data is missing.')
        'FileAudit/4670'=@('File permissions change','Did approved maintenance change who could alter test results?')
        DeviceRecognition=@('Device recognition','Was this an instrument or the review drive? Recognition alone cannot establish a transfer.')
        ProcessCreation=@('Process creation','Did approved test software or scheduled automation start the process?')
        ServiceInstall=@('Service installation','Was this scheduled maintenance? Check the validated software configuration.')
        ScheduledTask=@('Scheduled task change','Could routine automation have affected the test or its output?')
        RegistryChange=@('Configuration change','Did an approved update alter startup or where results were saved?')
        ScriptMetadata=@('Script activity','Does approved automation account for this record? Check any effect on test outputs.')
        Installer=@('Software maintenance','Did an installation or repair affect the validated test environment?')
        WindowsUpdate=@('Windows update','Could scheduled updates have interrupted the test? Check the outcome.')
        'WindowsUpdate/20'=@('Update failure','Did a failed routine update affect test continuity or leave required updates pending?')
        Defender=@('Security control activity','Was this a routine change? Check whether protection or test files were affected.')
        'Defender/1116'=@('Security detection','Could this be a false alarm? Confirm the response and any effect on test files.')
        'Defender/1117'=@('Security response','Did a protective action interrupt testing? Confirm the outcome independently.')
        Firewall=@('Firewall rule change','Was network access changed for approved instrument support?')
        PowerHistory=@('Restart or shutdown activity','Did maintenance or power loss interrupt the test? Verify completion against instrument records.')
        StorageHealth=@('Storage warning','Could a storage fault have interrupted saving? Check the completeness of results.')
        DriverHealth=@('Driver warning','Was the instrument available after normal startup? Check for gaps in readings.')
        ApplicationFailure=@('Application failure report','Did a software fault interrupt acquisition or export? Check the final output.')
    }
    $hasSynthetic = $false
    $noMatches = 0
    $securityRead = $false
    foreach ($source in $Coverage) {
        if ($source.Kind -eq 'SyntheticXml') { $hasSynthetic = $true }
        if ($source.Status -eq 'NoMatches') { $noMatches++ }
        if ((Get-Member -InputObject $source -MemberType NoteProperty -Name SecurityRecords) -and $source.SecurityRecords) { $securityRead = $true }
    }

    $limitations = @{}
    $flagCount = 0
    $eventsById = @{}
    foreach ($item in $Review) {
        if ($item.ReviewId -cnotmatch '\AR[0-9]{6,10}\z') { throw 'Invalid review reference.' }
        if ($item.ItemType -eq 'Event') { $eventsById.Add($item.ReviewId,$true); continue }
        $flagCount++
        $label = $gaps[$item.SourceStatus]
        if (!$label) { $label = 'Coverage uncertain. Ask the analyst to review the source.' }
        if (!$limitations.ContainsKey($label)) { $limitations[$label] = New-Object Collections.ArrayList }
        [void]$limitations[$label].Add($item.ReviewId)
    }

    # Roll up only identical management wording. Each distinct group keeps its
    # own visible references, even when several have the same review question.
    $lines = @{}
    $order = New-Object Collections.ArrayList
    $groupCount = 0
    $eventCount = $eventsById.Count
    foreach ($group in $Groups) {
        if ($group.GroupId -cnotmatch '\AG[0-9]{6,10}\z') { throw 'Invalid group reference.' }
        $groupCount++
        $event = $group.First
        $topic = $topics[$event.Category + '/' + $event.EventId]
        if ($event.ReviewFlag -eq 'Review remote access') {
            $topic = @('Remote sign-in','Was remote instrument support approved? Check the test interval and support records.')
        } elseif ($event.ReviewFlag -eq 'Check DELETE access') {
            $topic = @('Delete right used','Could a rename explain this access? Confirm whether any test data is missing.')
        } elseif ($event.ReviewFlag -eq 'Review file changes') {
            $topic = @('File modification rights used','Did a normal export or correction explain this access? Verify the final result independently.')
        }
        if (!$topic) { $topic = $topics[$event.Category] }
        if (!$topic) { $topic = @('Other candidate','Could routine maintenance explain this record? Check the original evidence.') }
        $subject = $subjects[$event.ActorClass]
        if (!$subject) { $subject = 'Unresolved subject' }
        $notes = $mapping[$event.ITMappingStatus]
        if (!$notes) { $notes = 'Check desktop mapping' }
        if ($roles.ContainsKey($event.Category)) { $subject = $roles[$event.Category] + ' &middot; ' + $subject }
        if ($event.TargetSidComparison -and $targets.ContainsKey($event.TargetSidComparison)) {
            $notes += '<br>Target &middot; ' + $targets[$event.TargetSidComparison]
        }
        if ($event.MemberSidComparison -and $targets.ContainsKey($event.MemberSidComparison)) {
            $notes += '<br>Member &middot; ' + $targets[$event.MemberSidComparison]
        }
        $title = $topic[0]
        if ($event.ReviewFlag -eq 'Priority review') { $title += '<br><em>Priority review</em>' }
        if ($event.Schema -eq 'BuildValidationRequired') { $title += '<br><em>Check Windows build</em>' }
        elseif ($event.Schema -ne 'DocumentedFields') { $title += '<br><em>Unsupported fields</em>' }
        $ids = New-Object Collections.ArrayList
        $partial = $false
        $verified = $true
        foreach ($member in $group.Members) {
            if ($member.ReviewId -cnotmatch '\AR[0-9]{6,10}\z' -or !$eventsById.ContainsKey($member.ReviewId)) {
                throw 'Invalid or repeated event reference.'
            }
            $eventsById.Remove($member.ReviewId)
            [void]$ids.Add($member.ReviewId)
            if ($member.SourceStatus -eq 'Partial') { $partial = $true }
            if ($member.EvidenceIntegrity -ne 'Verified') { $verified = $false }
        }
        if ($partial) { $title += '<br><em>Partial source</em>' }
        if (!$verified) {
            $title += '<br><em>Integrity unverified</em>'
            $subject = 'Attribution withheld'
            $notes = 'Verify evidence first'
        }
        $key = '<td><strong>' + $title + '</strong></td><td>' + $subject + '<small>' + $notes + '</small></td><td>' + $topic[1] + '</td>'
        if (!$lines.ContainsKey($key)) {
            $lines[$key] = New-Object Collections.ArrayList
            [void]$order.Add($key)
        }
        [void]$lines[$key].Add('<b>' + $group.GroupId + '</b> ' + ($ids -join ' '))
    }
    if ($eventsById.Count) { throw 'Event missing from management summary.' }

    $checks = @()
    if ($Scope) { $checks += 'File review limited to approved folders' } else { $checks += 'File review off' }
    if ($ReviewOptions.IncludeProcessCreation) { $checks += 'Process review selected' } else { $checks += 'Process review off' }
    if ($ReviewOptions.IncludeScriptMetadata) { $checks += 'Script metadata selected' } else { $checks += 'Script metadata off' }
    $path = Join-Path $OutputDirectory 'management-summary.html'
    $stream = New-Object IO.FileStream($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    $writer = $null
    try {
        $writer = New-Object IO.StreamWriter($stream,(New-Object Text.UTF8Encoding($true)))
        $writer.WriteLine(@'
<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Lab integrity | Management review</title>
<style>
body{max-width:74em;margin:2em auto;padding:0 1em;color:#163345;font:15px/1.5 "Segoe UI",Arial,sans-serif}
h1,h2{line-height:1.2;margin:.6em 0}h2{font-size:1.25em;margin-top:1.6em}
header{color:#176258;font-weight:bold;letter-spacing:.08em}em{color:#8a360c;font-style:normal;font-weight:bold}
.total{padding:.8em 1em;background:#e8f4f1;border-left:.3em solid #176258}small{display:block;color:#465e6b;font-size:.9em}
table{width:100%;border-collapse:collapse;font-size:14px;text-align:left}td,th{padding:.6em;vertical-align:top;border-bottom:1px solid #cedcdd}
th{background:#163345;color:white}tr:nth-child(even){background:#f2f7f7}.ids{width:26%;font:13px/1.5 Consolas,monospace;word-wrap:break-word}
@media print{body{margin:0;padding:0}body,table{font-size:10pt}tr{page-break-inside:avoid}th{color:black;background:white}}
</style></head><body>
<header>LAB DESKTOP INTEGRITY &nbsp; / &nbsp; RESTRICTED</header>
<h1>Management review</h1>
'@)
        $writer.WriteLine('<p>Case <code>' + $ReviewOptions.CaseReference + '</code></p>')
        if ($hasSynthetic) { $writer.WriteLine('<p><em>Includes synthetic test data. Do not use this summary for operational decisions.</em></p>') }
        $writer.WriteLine('<p class="total"><strong>Candidate records ' + $eventCount + ' &middot; Presentation groups ' + $groupCount + ' &middot; Coverage flags ' + $flagCount + '</strong></p>')
        $writer.WriteLine('<p>Check whether any observation affected the test before accepting its results. Compare the test record with approved maintenance and independent timing. Desktop clocks can change. These records alone cannot establish responsibility, intent or approval.</p>')
        $writer.WriteLine('<h2>Coverage and limits</h2><p>' + ($checks -join ' &middot; ') + '</p>')
        $writer.WriteLine('<p>Sources read with no matches &middot; ' + $noMatches + '. Changes may have occurred even when no matches were found. Check source selection, prior auditing and retention for the test period.</p>')
        if (!$securityRead) { $writer.WriteLine('<p><em>No Security records read. Access and file auditing may be unavailable.</em></p>') }
        if ($flagCount) {
            $writer.WriteLine('<table><thead><tr><th>Review before relying on the results</th><th>Review references</th></tr></thead><tbody>')
            foreach ($label in @($limitations.Keys | Sort-Object)) {
                $writer.WriteLine('<tr><td>' + $label + '</td><td class="ids">' + ($limitations[$label] -join ' ') + '</td></tr>')
            }
            $writer.WriteLine('</tbody></table>')
        }
        $writer.WriteLine('<h2>Observations for human review</h2>')
        if ($groupCount) {
            $writer.WriteLine('<p>Each IT match applies only to the role shown. A subject may be a requester or a privilege recipient. Target and member comparisons concern the account affected by the event. They do not establish who initiated the action. Confirm approval even for IT matches. Check authorization for other accounts and resolve unknowns.</p>')
            $writer.WriteLine('<table><thead><tr><th>Candidate</th><th>Recorded subject</th><th>Question for quality review</th><th>Group and original references</th></tr></thead><tbody>')
            # Keep a high-volume rule from burying the other questions. Place
            # longer reference lists after the decision table, still in full.
            $index = New-Object Collections.ArrayList
            foreach ($key in $order) {
                if ($lines[$key].Count -gt 6) {
                    [void]$index.Add($key)
                    $references = $lines[$key].Count.ToString() + ' groups<br>See list ' + $index.Count
                } else { $references = $lines[$key] -join '<br>' }
                $writer.WriteLine('<tr>' + $key + '<td class="ids">' + $references + '</td></tr>')
            }
            $writer.WriteLine('</tbody></table>')
        } else { $writer.WriteLine('<p>No candidate records to display. Check coverage before drawing conclusions.</p>') }
        $writer.WriteLine('<p>References apply only to this case. Ask the authorized analyst to locate each R reference in review.csv. Each G reference groups equivalent copies for display. Similar questions can share a row without implying that the records describe the same action.</p>')
        if ($groupCount -and $index.Count) {
            $writer.WriteLine('<h2>Full reference lists</h2>')
            for ($i=0; $i -lt $index.Count; $i++) {
                $writer.WriteLine('<h3>List ' + ($i+1) + '</h3><p>' + ($lines[$index[$i]] -join ' &middot; ') + '</p>')
            }
        }
        $writer.WriteLine('</body></html>')
    } finally { if ($writer) { $writer.Close() } else { $stream.Close() } }
}
