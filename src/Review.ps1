# Match the recorded subject offline. Never translate names, inspect group
# memberships, or substitute the collection operator for a missing subject.
function Test-LabAccountSid([string]$Sid) {
    if ($Sid -cnotmatch '\AS-1-5-21-(?:[1-9][0-9]{0,9}-){3}[1-9][0-9]{0,9}\z') { return $false }
    foreach ($part in $Sid.Split('-')[4..7]) {
        if ([long]$part -gt [uint32]::MaxValue) { return $false }
    }
    return $true
}

function Assert-CompanyITAdminSid([string]$Sid) {
    # Legacy calls can collect without a comparator. The report calls this out.
    if (!$Sid) { return }
    if (!(Test-LabAccountSid $Sid) -or [long]$Sid.Split('-')[7] -lt 1000) {
        throw 'Specify one verified company IT user SID (S-1-5-21-A-B-C-RID, RID 1000 or higher). Names, built-in accounts and lists are invalid.'
    }
}

# Normalize only fields defined for the specific event. A session or modified
# account is never a substitute for the initiating subject.
$script:IdentityColumns = @('SubjectRole','TargetRole','TargetDomainName','TargetUserName','TargetSid',
    'TargetLogonId','MemberSid','MemberName','PrivilegeList','LogonType','SessionId','SessionName',
    'ClientName','ClientAddress','Status','SubStatus')
function Set-IdentityDetails($Values,$Fields) {
    foreach ($key in $script:IdentityColumns) { $Values[$key] = '' }
    if ($Values.SubjectPath) { $Values.SubjectRole = 'Recorded subject' }
    if ($Values.Schema -ne 'DocumentedFields') { return }
    $copy = @()
    switch ($Values.Category) {
        'ProcessCreation' {
            $Values.SubjectRole = 'Process creator'
            if ($Values.Version -eq '2' -and $Fields['TargetUserSid'] -ne 'S-1-0-0') {
                $Values.TargetRole = 'Process target account'
                $Values.TargetSid = [string]$Fields['TargetUserSid']
                $copy = @('TargetUserName','TargetDomainName','TargetLogonId')
            }
        }
        'AccountChange' {
            $Values.TargetRole = 'Affected account'
            $copy = @('TargetDomainName','TargetUserName','TargetSid')
        }
        'LocalGroup' {
            $Values.TargetRole = 'Affected group'
            $copy = @('TargetDomainName','TargetUserName','TargetSid','MemberSid','MemberName')
        }
        'Privileges' {
            $Values.SubjectRole = 'Privilege recipient'
            $copy = @('PrivilegeList')
        }
        'Logon' {
            $Values.SubjectRole = 'Logon requester'
            $Values.TargetRole = 'New session account'
            $Values.TargetSid = [string]$Fields['TargetUserSid']
            $Values.ClientAddress = [string]$Fields['IpAddress']
            $Values.ClientName = [string]$Fields['WorkstationName']
            $copy = @('TargetDomainName','TargetUserName','LogonType')
            if ($Values.EventId -eq '4625') {
                $Values.TargetRole = 'Attempted account'
                $copy += @('Status','SubStatus')
            } else { $copy += 'TargetLogonId' }
        }
        'Session' {
            $Values.TargetRole = 'Session account'
            if (@('4778','4779') -contains $Values.EventId) {
                $Values.TargetUserName = [string]$Fields['AccountName']
                $Values.TargetDomainName = [string]$Fields['AccountDomain']
                $Values.TargetLogonId = [string]$Fields['LogonID']
                $copy = @('SessionName','ClientName','ClientAddress')
            } else {
                $Values.TargetSid = [string]$Fields['TargetUserSid']
                $copy = @('TargetUserName','TargetDomainName','TargetLogonId')
                if ($Values.EventId -eq '4634') { $copy += 'LogonType' }
                if (@('4800','4801') -contains $Values.EventId) { $copy += 'SessionId' }
            }
        }
    }
    foreach ($key in $copy) { $Values[$key] = [string]$Fields[$key] }
}

function Get-RelatedSidComparison($Sid,$CompanyITAdminSid,$Integrity) {
    if (!$Sid -or $Sid -eq 'S-1-0-0' -or $Integrity -ne 'Verified') { return 'Unresolved' }
    if (!$CompanyITAdminSid) { return 'Not configured' }
    if ($Sid -ceq $CompanyITAdminSid) { return 'Matches IT SID' }
    return 'Different SID'
}

function Set-EventReview($EventRow, $SourceRow, [string]$CompanyITAdminSid, $DesktopPolicy) {
    $mapping = 'NotConfigured'
    if ($CompanyITAdminSid) { $mapping = 'SingleAccount' }
    if ($null -ne $DesktopPolicy) {
        $CompanyITAdminSid = ''
        $mapping = 'Unmapped'
        if (!(Test-EventComputerName $EventRow.Computer)) {
            $mapping = 'InvalidComputer'
        } elseif ($DesktopPolicy.ByComputer.ContainsKey($EventRow.Computer)) {
            $CompanyITAdminSid = $DesktopPolicy.ByComputer[$EventRow.Computer]
            $mapping = 'Mapped'
        }
    }
    $sid = $EventRow.SubjectUserSid
    $class = 'Unknown'
    $reason = 'No supported actor field for this event.'
    if ($SourceRow.IntegrityStatus -ne 'Verified') {
        $reason = 'Evidence integrity failed or could not be verified. Attribution withheld.'
    } elseif ($EventRow.Schema -eq 'UnsupportedSchema') {
        $reason = 'Incomplete or unsupported event. Attribution withheld.'
    } elseif ($EventRow.SubjectPath) {
        if (@('S-1-5-18','S-1-5-19','S-1-5-20') -ccontains $sid) {
            $class = 'SystemOrService'
            $reason = 'Windows system or service identity. Check the initiating process.'
        } elseif (!(Test-LabAccountSid $sid)) {
            $reason = 'Missing, invalid or unsupported subject SID.'
        } elseif (!$CompanyITAdminSid) {
            $class = 'NotConfigured'
            $reason = 'Company IT SID not supplied. Compare the recorded subject manually.'
        } elseif ($sid -ceq $CompanyITAdminSid) {
            $class = 'CompanyIT'
            $reason = 'Exact company IT SID match. Verify the work was approved.'
        } else {
            $class = 'OtherAccount'
            $reason = 'Subject SID differs from company IT. Verify authorization.'
            if ($sid.EndsWith('-500')) { $reason = 'Built-in Administrator. Verify authorization separately.' }
        }
    }

    if ($EventRow.SubjectRole -eq 'Privilege recipient') {
        $reason += ' This is the privilege recipient. Use of the privileges is unconfirmed.'
    }
    if ($EventRow.SubjectRole -eq 'Logon requester') {
        $reason += ' Compare the separate logon account below.'
    }
    $flag = 'Review'
    if ($class -eq 'OtherAccount') { $flag = 'Check authorization' }
    if ($class -eq 'Unknown' -or $class -eq 'NotConfigured') { $flag = 'Resolve actor' }
    if ($EventRow.Category -eq 'Logon' -and $EventRow.Schema -eq 'DocumentedFields') {
        if ($EventRow.EventId -eq '4625') { $flag = 'Review failed sign-in' }
        elseif (@('10','12') -contains $EventRow.LogonType) { $flag = 'Review remote access' }
    }
    if ($EventRow.IsActivity -and $EventRow.Schema -ne 'UnsupportedSchema') {
        switch ($EventRow.Category) {
            'ProcessCreation' { $reason += ' Verify the creator and compare the process with approved test software.' }
            'ServiceInstall' { $flag = 'Priority review'; $reason += ' A configured service identity cannot identify the installer. Check the maintenance record.' }
            'ScheduledTask' { $flag = 'Priority review'; $reason += ' Verify the task change and its schedule against approved automation.' }
            'RegistryChange' { $flag = 'Priority review'; $reason += ' Compare the prior and new data in the restricted record with approved settings.' }
            'ScriptMetadata' { $flag = 'Review script metadata'; $reason += ' Verify the script block against expected automation.' }
            'Installer' { $flag = 'Check maintenance'; $reason += ' Verify the product and status against the software inventory.' }
            'WindowsUpdate' { $flag = 'Check maintenance'; $reason += ' Check the recorded update outcome for potential disruption.' }
            'Defender' { $flag = 'Priority review'; $reason += ' Check detections, actions and policy changes separately. Verify any remediation.' }
            'Firewall' { $flag = 'Priority review'; $reason += ' Confirm the affected profile and approved access rules.' }
            default { $flag = 'Check test continuity'; $reason += ' Compare with interruptions, equipment faults and maintenance during the test.' }
        }
    }
    if ($EventRow.Category -eq 'DeviceRecognition' -and $EventRow.Schema -eq 'DocumentedFields') {
        $flag = 'Check device inventory'
        $reason += ' Verify the device against instrument, dongle and review USB records. The registering account cannot identify who handled it.'
    }
    if ($EventRow.Category -eq 'FileAudit' -and $EventRow.Schema -eq 'DocumentedFields') {
        switch ($EventRow.EventId) {
            '4656' {
                if ($EventRow.AuditOutcome -eq 'Failure') { $flag = 'Check failed request' }
                $reason += ' Check whether a later record shows any use of the requested rights.'
            }
            '4663' {
                if ([Convert]::ToInt32($EventRow.AccessMask.Substring(2),16) -band 0x10000) {
                    $flag = 'Check DELETE access'
                    $reason += ' This right can also be used during a rename.'
                } elseif ($EventRow.AccessRights -match 'Write|Append|Delete|OWNER|GENERIC_ALL') {
                    $flag = 'Review file changes'
                }
                $reason += ' Compare with the expected test workflow. Rights alone cannot establish a copy or a change in measured values.'
            }
            '4660' {
                $flag = 'Priority review'
                $reason += ' The possible path comes from a preceding 4663. Verify both records and rule out handle reuse.'
            }
            '4670' {
                $flag = 'Priority review'
                $reason += ' Compare the prior and new security descriptors with approved permission changes.'
            }
        }
    }
    if (@('Unmapped','InvalidComputer') -contains $mapping) {
        $flag = 'Check desktop mapping'
        $reason += ' Check the recorded computer against the verified local IT map.'
    }
    if ($EventRow.Category -eq 'LogIntegrity' -and $EventRow.EventId -ceq '1101' -and
        $EventRow.Schema -eq 'DocumentedFields' -and $SourceRow.IntegrityStatus -eq 'Verified') {
        $reason = 'Audit history may be incomplete. Check other retained sources for this period. This notice identifies neither a person nor the number of events lost.'
    }
    if ($EventRow.Category -eq 'AuditPolicy' -or ($EventRow.Category -eq 'LogIntegrity' -and @('1101','1102','104','1104','1108') -contains $EventRow.EventId) -or
        ($EventRow.Category -eq 'LocalGroup' -and $EventRow.TargetSid -eq 'S-1-5-32-544')) {
        $flag = 'Priority review'
    }
    if ($SourceRow.IntegrityStatus -ne 'Verified') { $flag = 'Verify evidence' }
    $targetComparison = ''
    $memberComparison = ''
    if ($EventRow.TargetRole -and $EventRow.Category -ne 'LocalGroup') {
        $targetComparison = Get-RelatedSidComparison $EventRow.TargetSid $CompanyITAdminSid $SourceRow.IntegrityStatus
    }
    if ($EventRow.MemberSid) {
        $memberComparison = Get-RelatedSidComparison $EventRow.MemberSid $CompanyITAdminSid $SourceRow.IntegrityStatus
    }
    $EventRow | Add-Member NoteProperty TargetSidComparison $targetComparison
    $EventRow | Add-Member NoteProperty MemberSidComparison $memberComparison
    $EventRow | Add-Member NoteProperty ITMappingStatus $mapping
    $EventRow | Add-Member NoteProperty ActorClass $class
    $EventRow | Add-Member NoteProperty CompanyITAdminSid $CompanyITAdminSid
    $EventRow | Add-Member NoteProperty ReviewFlag $flag
    $EventRow | Add-Member NoteProperty ReviewReason $reason
    $EventRow | Add-Member NoteProperty SourceStatus $SourceRow.Status
    $EventRow | Add-Member NoteProperty EvidenceFile ([IO.Path]::GetFileName($SourceRow.Evidence))
}

function Write-ReviewReport($Events, $Coverage, $OutputDirectory, [string]$CompanyITAdminSid, $DesktopPolicy, $Scope, $ReviewOptions, $Presentation) {
    $counts = @{CompanyIT=0; OtherAccount=0; SystemOrService=0; Unknown=0; NotConfigured=0}
    $related = @{TargetIT=0; TargetOther=0; TargetUnresolved=0; MemberIT=0; MemberOther=0; MemberUnresolved=0}
    $lossNotices = 0
    $emptySources = 0
    $mappingGaps = 0
    $review = New-Object Collections.ArrayList
    $fileDevice = New-Object Collections.ArrayList
    $activities = New-Object Collections.ArrayList
    $activityCounts = @{}
    $channelCounts = @{SecurityRecords=0;SystemRecords=0;ApplicationRecords=0;DefenderRecords=0;PowerShellRecords=0}
    $processSkipped = 0
    $scriptSkipped = 0
    $files = 0
    $devices = 0
    foreach ($entry in $Events) {
        if ($entry.Category -eq 'FileAudit') { $files++; [void]$fileDevice.Add($entry) }
        if ($entry.Category -eq 'DeviceRecognition') { $devices++; [void]$fileDevice.Add($entry) }
        if ($entry.IsActivity) {
            [void]$activities.Add($entry)
            if (!$activityCounts.ContainsKey($entry.Category)) { $activityCounts[$entry.Category] = 0 }
            $activityCounts[$entry.Category]++
        }
        $counts[$entry.ActorClass]++
        # One record can describe a subject, an affected account and a member.
        # Keep these roles independent of the subject-based actor totals.
        foreach ($role in @('Target','Member')) {
            $field = $role + 'SidComparison'
            $comparison = $entry.$field
            if (!$comparison) { continue }
            $bucket = 'Unresolved'
            if ($comparison -ceq 'Matches IT SID') { $bucket = 'IT' }
            elseif ($comparison -ceq 'Different SID') { $bucket = 'Other' }
            $related[$role + $bucket]++
        }
        if (@('Unmapped','InvalidComputer') -contains $entry.ITMappingStatus) { $mappingGaps++ }
        $entry | Add-Member NoteProperty ItemType 'Event'
        $entry | Add-Member NoteProperty CaseReference $ReviewOptions.CaseReference
        $null = $review.Add($entry)
    }
    # A coverage problem is a review item even when the source yielded no events.
    $gaps = @($Coverage | Where-Object { @('Discovered','Matches','NoMatches') -notcontains $_.Status })
    $hasSecurity = $false
    foreach ($source in $Coverage) {
        if (!(Get-Member -InputObject $source -MemberType NoteProperty -Name FileReviewStatus)) { continue }
        if ($source.Status -ceq 'Empty') { $emptySources++ }
        if ($source.AuditLossEvents -gt 0 -and $source.IntegrityStatus -ceq 'Verified') {
            $lossNotices += $source.AuditLossEvents
            $gaps += New-Row @{
                Kind='Security audit history'; Source=$source.Source; Status='AuditLoss'
                Error=('Windows reported dropped audit events. Verified event 1101 notices in this copy: ' + $source.AuditLossEvents + '. The amount of missing history is unknown.')
                Evidence=$source.Evidence; EvidenceSHA256=$source.EvidenceSHA256; IntegrityStatus=$source.IntegrityStatus
            }
        }
        if ($source.SecurityRecords) { $hasSecurity = $true }
        foreach ($field in @('SecurityRecords') + $script:ActivityChannelColumns) { $channelCounts[$field] += $source.$field }
        $processSkipped += $source.ProcessCreationSkipped
        $scriptSkipped += $source.ScriptMetadataSkipped
        if ($source.ProcessCreationSkipped -or $source.ScriptMetadataSkipped) {
            $gaps += New-Row @{
                Kind='Optional activity checks'; Source=$source.Source; Status='ExcludedBySelection'
                Error=('Metadata review omitted for ' + $source.ProcessCreationSkipped + ' process and ' + $source.ScriptMetadataSkipped + ' script records.')
                Evidence=$source.Evidence; EvidenceSHA256=$source.EvidenceSHA256; IntegrityStatus=$source.IntegrityStatus
            }
        }
        if ($source.FileReviewIssue) {
            $gaps += New-Row @{
                Kind='File review'; Source=$source.Source; Status=$source.FileReviewStatus
                Error=$source.FileReviewIssue; Evidence=$source.Evidence
                EvidenceSHA256=$source.EvidenceSHA256; IntegrityStatus=$source.IntegrityStatus
            }
        }
    }
    if ($Scope -and !$hasSecurity) {
        $gaps += New-Row @{Kind='File and device review';Source='Input selection';Status='NoSecurityRecords'
            Error='No Security records were read. Check the selection and availability of retained audit history.'}
    }
    foreach ($gap in $gaps) {
        $explanation = $gap.Error
        if ($gap.Status -eq 'Empty') {
            $explanation = 'No readable records. The verified export or saved file opened successfully but contained no records. Check retained history and other approved copies.'
        }
        if (!$explanation -and $gap.Status -eq 'UnsupportedSchema') {
            $explanation = 'Check the event diagnostics and validate the schema on this Windows build.'
        }
        $item = New-Row @{
            ReviewId=('R{0:D6}' -f ($review.Count+1))
            CaseReference=$ReviewOptions.CaseReference
            ItemType='Coverage'; ReviewFlag='Check coverage'; ActorClass='NotApplicable'
            Summary=($gap.Kind + ' - ' + $gap.Status); Source=$gap.Source; SourceStatus=$gap.Status
            ReviewReason=$explanation; CompanyITAdminSid=$CompanyITAdminSid
        }
        if (Get-Member -InputObject $gap -MemberType NoteProperty -Name Evidence) {
            $item | Add-Member NoteProperty EvidenceFile ([IO.Path]::GetFileName($gap.Evidence))
            $item | Add-Member NoteProperty EvidenceIntegrity $gap.IntegrityStatus
            $item | Add-Member NoteProperty EvidenceSHA256 $gap.EvidenceSHA256
        }
        $null = $review.Add($item)
    }
    $columns = @('ItemType','ReviewFlag','Summary','ActorClass','ReviewReason','CompanyITAdminSid',
        'SubjectDomainName','SubjectUserName','SubjectUserSid','SubjectLogonId','SubjectPath',
        'Computer','RecordedTime','Channel','Provider','EventId','Version','RecordId','Category',
        'PreviousTime','NewTime','Schema','PayloadIssue','Source','SourceStatus',
        'EvidenceFile','EvidenceSHA256','EvidenceIntegrity')
    $columns += $script:IdentityColumns + @('ITMappingStatus','TargetSidComparison','MemberSidComparison')
    $columns += $script:FileColumns + $script:FileLinkColumns + $script:DeviceColumns
    $columns += $script:ActivityColumns + $script:AssociationColumns + @('CaseReference')
    Write-TableCsv $review (Join-Path $OutputDirectory 'review.csv') $columns
    Write-AssociationTables $Presentation $OutputDirectory
    Write-ManagementSummary $Presentation.Groups $review $Coverage $OutputDirectory $Scope $ReviewOptions
    $activityColumns = @('Computer','RecordedTime','Channel','Provider','EventId','Version','RecordId','Category',
        'Summary','ReviewFlag','ReviewReason','ActorClass','SubjectRole','SubjectUserSid','SubjectDomainName',
        'SubjectUserName','SubjectLogonId','ITMappingStatus','CompanyITAdminSid','TargetRole','TargetSid',
        'TargetSidComparison') + $script:ActivityColumns +
        @('Schema','PayloadIssue','Source','SourceStatus','EvidenceFile','EvidenceIntegrity','EvidenceSHA256')
    Write-TableCsv $activities (Join-Path $OutputDirectory 'activity.csv') ($activityColumns + $script:AssociationColumns)
    # Keep the two kinds of evidence together in source order. A drive letter,
    # registration SID or nearby timestamp cannot link a path to a device.
    $mediaColumns = @('Computer','RecordedTime','RecordId','EventId','Category','Summary','ReviewFlag',
        'ReviewReason','ActorClass','SubjectRole','SubjectUserSid','SubjectDomainName','SubjectUserName',
        'SubjectLogonId','ITMappingStatus','CompanyITAdminSid') + $script:FileColumns + $script:FileLinkColumns +
        $script:DeviceColumns + @('Schema','PayloadIssue','Source','SourceStatus','EvidenceFile','EvidenceIntegrity','EvidenceSHA256')
    Write-TableCsv $fileDevice (Join-Path $OutputDirectory 'file-device.csv') ($mediaColumns + $script:AssociationColumns)

    $html = New-Object Text.StringBuilder
    [void]$html.AppendLine(@'
<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Lab Desktop Integrity Checker</title>
<style>
body{margin:2em;color:#192f3d;background:white;font:15px/1.5 "Segoe UI",Arial,sans-serif}
h1,h2{line-height:1.2}h2{margin-top:1.6em}p{max-width:85em}
table{border-collapse:collapse;width:100%;font-size:14px;text-align:left}
th{background:#16354a;color:white}th,td{padding:.6em;border:1px solid #cdd8de;vertical-align:top;overflow-wrap:anywhere;word-wrap:break-word}
tr:nth-child(even){background:#f2f6f8}.attention{color:#963700;font-weight:bold}
small{display:block;font-size:13px;color:#3a5567}.count{display:inline-block;margin:0 .8em .5em 0;padding:.6em 1em;background:#eaf0f4;border-left:4px solid #21617a}
.count strong{display:block;font-size:22px}.events{table-layout:fixed}
a{color:#135476}tr:target{outline:3px solid #b76400}code{overflow-wrap:anywhere}
@media print{body{margin:0}tr{break-inside:avoid}th{color:black;background:white}}
</style></head><body>
'@)
    [void]$html.AppendLine('<h1>Lab Desktop Integrity Checker V' + $script:CollectorVersion + '</h1>')
    [void]$html.AppendLine('<p>Case <code>' + $ReviewOptions.CaseReference + '</code></p>')
    [void]$html.AppendLine('<p><a href="#observations">Observations</a> &middot; <a href="#events">All events</a> &middot; <a href="#coverage">Coverage</a> &middot; <a href="management-summary.html">Restricted management summary</a></p>')
    if ($null -ne $DesktopPolicy) {
        [void]$html.AppendLine('<p>Local IT account map &middot; ' + $DesktopPolicy.ByComputer.Count + ' desktops &middot; SHA-256 <code>' + $DesktopPolicy.SHA256 + '</code></p>')
        if ($mappingGaps) {
            [void]$html.AppendLine('<p class="attention">Events without a usable desktop mapping: ' + $mappingGaps + '. Check the recorded computer names before attributing these events.</p>')
        }
    } elseif ($CompanyITAdminSid) {
        [void]$html.AppendLine('<p>Designated company IT SID <strong>' + $CompanyITAdminSid + '</strong></p>')
    } else {
        [void]$html.AppendLine('<p class="attention">Company IT SID not configured. No account has been matched to IT.</p>')
    }
    if ($lossNotices) {
        [void]$html.AppendLine('<p class="attention"><strong>Audit loss &middot; Security 1101</strong> &middot; ' + $lossNotices + ' notices in verified copies. Windows reported dropped audit events. The number lost and cause are unknown. Check independent history for the period.</p>')
    }
    if ($emptySources) {
        [void]$html.AppendLine('<p class="attention"><strong>No readable records</strong> &middot; ' + $emptySources + ' sources opened successfully but were empty. See coverage for the affected sources.</p>')
    }
    [void]$html.AppendLine('<h2>Recorded subjects</h2><p>Counts refer to the recorded subject. A subject can be a logon requester or privilege recipient. Affected accounts, group members and session accounts are shown separately. Verify authorization and identity for every item. No matches does not prove no changes. Timestamps are untrusted. Time-zone candidates require build validation. SyntheticXml is test data.</p>')
    $labels = @{
        CompanyIT='Company IT'; OtherAccount='Other account'; SystemOrService='System or service'
        Unknown='Unresolved actor'; NotConfigured='IT SID missing'
    }
    foreach ($class in @('CompanyIT','OtherAccount','SystemOrService','Unknown','NotConfigured')) {
        [void]$html.AppendLine('<div class="count">' + $labels[$class] + '<strong>' + $counts[$class] + '</strong></div>')
    }
    [void]$html.AppendLine('<div class="count">Coverage flags<strong>' + $gaps.Count + '</strong></div>')
    [void]$html.AppendLine('<h2>Related accounts</h2><p>Targets are session or affected accounts. Group members are the accounts added or removed. A record may appear in more than one role. These comparisons do not identify who initiated an action.</p>')
    [void]$html.AppendLine('<table><thead><tr><th>Role</th><th>Company IT</th><th>Other account</th><th>Unresolved or no comparator</th></tr></thead><tbody>')
    [void]$html.AppendLine('<tr><td>Targets</td><td>' + $related.TargetIT + '</td><td>' + $related.TargetOther + '</td><td>' + $related.TargetUnresolved + '</td></tr>')
    [void]$html.AppendLine('<tr><td>Group members</td><td>' + $related.MemberIT + '</td><td>' + $related.MemberOther + '</td><td>' + $related.MemberUnresolved + '</td></tr></tbody></table>')
    [void]$html.AppendLine('<h2>Software, controls and reliability</h2>')
    [void]$html.AppendLine('<p>Records read by channel &middot; Security ' + $channelCounts.SecurityRecords + ' &middot; System ' + $channelCounts.SystemRecords + ' &middot; Application ' + $channelCounts.ApplicationRecords + ' &middot; Defender ' + $channelCounts.DefenderRecords + ' &middot; PowerShell ' + $channelCounts.PowerShellRecords + '. Zero records means no usable history was read for that channel.</p>')
    [void]$html.AppendLine('<p><strong>' + $activities.Count + ' candidates</strong> in activity.csv. Process creation enabled &middot; ' + $ReviewOptions.IncludeProcessCreation + ' (' + $processSkipped + ' skipped). Script metadata enabled &middot; ' + $ReviewOptions.IncludeScriptMetadata + ' (' + $scriptSkipped + ' skipped).</p>')
    foreach ($category in @($activityCounts.Keys | Sort-Object)) {
        [void]$html.AppendLine('<div class="count">' + $category + '<strong>' + $activityCounts[$category] + '</strong></div>')
    }
    [void]$html.AppendLine('<p>Check source selection and prior audit coverage. These records alone cannot establish intent, cause or impact on a test. Full activity payloads remain in the restricted source.</p>')
    [void]$html.AppendLine('<h2>Files and external devices</h2>')
    if ($Scope) {
        [void]$html.AppendLine('<p>Approved folders &middot; ' + $Scope.Count + ' &middot; SHA-256 <code>' + $Scope.SHA256 + '</code></p>')
    } else {
        [void]$html.AppendLine('<p class="attention">File review disabled. No approved folder list was supplied.</p>')
    }
    if (!$hasSecurity) { [void]$html.AppendLine('<p class="attention">No Security records were read. File and device activity cannot be assessed.</p>') }
    [void]$html.AppendLine('<p><strong>' + $files + ' file candidates &middot; ' + $devices + ' device candidates</strong> in file-device.csv. Check the recorded computer and evidence source. File auditing may be absent. Device recognition cannot establish a transfer, drive assignment or user. Windows 7 lacks the 6416 check.</p>')
    $htmlPath = Join-Path $OutputDirectory 'report.html'
    $stream = New-Object IO.FileStream($htmlPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    $writer = $null
    try {
        $writer = New-Object IO.StreamWriter($stream,(New-Object Text.UTF8Encoding($true)))
        [void]$html.AppendLine('<h2 id="observations">Observations and possible links</h2>')
        [void]$html.AppendLine('<p><strong>' + $Presentation.Groups.Count + ' observations</strong> from ' + $Events.Count + ' event rows. See observations.csv for every group and its original references. Identical XML across exports can appear together here. Totals above count every original.</p>')
        [void]$html.AppendLine('<p><strong>' + $Presentation.Links.Count + ' possible session links</strong> in correlations.csv. Links require a prior 4624 with the same account SID and logon ID in one uninterrupted Security sequence. A repeated path requires the same recorded name. Verify session boundaries, clock readings and approvals separately. These links cannot establish who acted.</p>')
        foreach ($group in $Presentation.Groups) {
            if ($group.Members.Count -lt 2) { continue }
            [void]$html.Append('<p id="' + $group.GroupId + '"><strong>' + $group.GroupId + '</strong> &middot; ' + $group.Members.Count + ' matching copies &middot; ' + [Security.SecurityElement]::Escape($group.First.Summary))
            foreach ($copy in $group.Members) {
                [void]$html.Append(' <a href="#' + $copy.ReviewId + '">' + $copy.ReviewId + '</a>')
            }
            [void]$html.AppendLine('</p>')
        }
        [void]$html.AppendLine('<h2 id="events">Events for review (' + $Events.Count + ')</h2>')
        if ($Events.Count) {
            [void]$html.AppendLine('<table class="events"><thead><tr><th>Flag and reason</th><th>Recorded subject</th><th>Observation and related accounts</th><th>Source and evidence</th></tr></thead><tbody>')
            foreach ($entry in $Events) {
                if ($html.Length -gt 131072) {
                    $writer.Write($html.ToString())
                    $html.Length = 0
                }
                # Only fixed markup is emitted. Preserve every field verbatim in the evidence.
                $cell = @{}
                $fields = Get-LabRowFields $entry
                foreach ($name in $columns) {
                    $cell[$name] = [Security.SecurityElement]::Escape([string]$fields[$name])
                }
                $style = ''
                if ($entry.ReviewFlag -ne 'Review') { $style = ' class="attention"' }
                [void]$html.Append('<tr id="' + $cell.ReviewId + '"><td><strong>' + $cell.ReviewId + '</strong> &middot; ' + $cell.GroupId + '<small>' + $cell.GroupingStatus + '</small><strong' + $style + '>' + $cell.ReviewFlag + '</strong><br>' + $cell.ReviewReason)
                if ($cell.LogonReviewId) {
                    [void]$html.Append('<small>Possible session from <a href="#' + $cell.LogonReviewId + '">' + $cell.LogonReviewId + '</a></small>')
                } else { [void]$html.Append('<small>' + $cell.CorrelationStatus + '</small>') }
                if ($cell.PriorPathReviewId) {
                    [void]$html.Append('<small>Same recorded path as <a href="#' + $cell.PriorPathReviewId + '">' + $cell.PriorPathReviewId + '</a></small>')
                }
                [void]$html.Append('</td>')
                [void]$html.Append('<td><strong>' + $labels[$entry.ActorClass] + '</strong>')
                if ($cell.SubjectRole) { [void]$html.Append('<small>' + $cell.SubjectRole + '</small>') }
                if ($cell.SubjectUserName) {
                    [void]$html.Append('<br>' + $cell.SubjectDomainName + '\' + $cell.SubjectUserName)
                }
                [void]$html.Append('<small>' + $cell.SubjectUserSid + '</small>')
                if ($cell.SubjectLogonId) { [void]$html.Append('<small>Logon ID ' + $cell.SubjectLogonId + '</small>') }
                if ($null -ne $DesktopPolicy) {
                    [void]$html.Append('<small>IT map &middot; ' + $cell.ITMappingStatus + '<br>' + $cell.CompanyITAdminSid + '</small>')
                }
                [void]$html.Append('</td>')
                [void]$html.Append('<td><strong>' + $cell.Summary + '</strong><br>' + $cell.RecordedTime)
                if ($cell.ActivityObject) { [void]$html.Append('<br>' + $cell.ActivityObject) }
                if ($cell.ActivityDetail) { [void]$html.Append('<small>' + $cell.ActivityDetail + '</small>') }
                if ($cell.ActivityOutcome) { [void]$html.Append('<small>' + $cell.ActivityOutcome + '</small>') }
                if ($cell.PayloadHandling -eq 'PreservedSourceOnly') { [void]$html.Append('<small>Full XML in restricted source only</small>') }
                if ($cell.PreviousTime -or $cell.NewTime) {
                    [void]$html.Append('<br>' + $cell.PreviousTime + ' &#8594; ' + $cell.NewTime)
                }
                if ($cell.TargetRole) {
                    [void]$html.Append('<br><strong>' + $cell.TargetRole + '</strong> ' + $cell.TargetDomainName + '\' + $cell.TargetUserName)
                    [void]$html.Append('<small>' + $cell.TargetSid + ' ' + $cell.TargetSidComparison + '</small>')
                }
                if ($cell.MemberSid) {
                    [void]$html.Append('<br>Member ' + $cell.MemberName + '<small>' + $cell.MemberSid + ' ' + $cell.MemberSidComparison + '</small>')
                }
                if ($cell.TargetLogonId) { [void]$html.Append('<small>Related logon ID ' + $cell.TargetLogonId + '</small>') }
                if ($cell.SessionName -or $cell.SessionId) { [void]$html.Append('<small>Session ' + $cell.SessionName + ' ' + $cell.SessionId + '</small>') }
                if ($cell.ClientName -or $cell.ClientAddress) { [void]$html.Append('<small>Client ' + $cell.ClientName + ' ' + $cell.ClientAddress + '</small>') }
                if ($cell.PrivilegeList) { [void]$html.Append('<small>Assigned ' + $cell.PrivilegeList + '</small>') }
                if ($cell.ObjectName) { [void]$html.Append('<br>' + $cell.ObjectName) }
                if ($cell.CandidateObjectName) {
                    [void]$html.Append('<br><strong>Possible path from record ' + $cell.RelatedRecordId + '</strong><br>' + $cell.CandidateObjectName)
                }
                if ($cell.AccessRights) { [void]$html.Append('<small>' + $cell.AccessMask + ' &middot; ' + $cell.AccessRights + '</small>') }
                if ($cell.ProcessName) {
                    [void]$html.Append('<small>' + $cell.ProcessName + ' &middot; PID ' + $cell.ProcessId + ' &middot; handle ' + $cell.HandleId + '</small>')
                }
                if ($cell.DeviceClassHint) {
                    [void]$html.Append('<br>' + $cell.DeviceClassHint + '<br>' + $cell.DeviceDescription + '<small>' + $cell.DeviceId + '</small>')
                    [void]$html.Append('<small>' + $cell.ClassName + ' ' + $cell.ClassId + '</small>')
                }
                [void]$html.Append('<small>' + $cell.Schema + ' ' + $cell.PayloadIssue + '</small></td>')
                [void]$html.Append('<td>' + $cell.Computer + ' / ' + $cell.Channel + '<br>' + $cell.Provider + ' ' + $cell.EventId + ' v' + $cell.Version + ' / record ' + $cell.RecordId)
                [void]$html.AppendLine('<small>' + $cell.Source + ' / ' + $cell.SourceStatus + '<br>' + $cell.EvidenceFile + ' / ' + $cell.EvidenceIntegrity + '<br>Reader position ' + $cell.EvidencePosition + ' &middot; ' + $cell.SequenceReason + ' ' + $cell.SequenceStart + '<br>' + $cell.EvidenceSHA256 + '</small></td></tr>')
            }
            [void]$html.AppendLine('</tbody></table>')
        } else {
            [void]$html.AppendLine('<p>No candidate events. Check source coverage before drawing conclusions.</p>')
        }
        [void]$html.AppendLine('<h2 id="coverage">Coverage</h2>')
        if ($gaps.Count) {
            [void]$html.AppendLine('<p class="attention">Review gaps in retained history, collection failures and other limitations below and in review.csv.</p>')
            for ($i=$Events.Count; $i -lt $review.Count; $i++) {
                $gap = $review[$i]
                [void]$html.AppendLine('<p id="' + $gap.ReviewId + '"><strong>' + $gap.ReviewId + '</strong> &middot; ' + [Security.SecurityElement]::Escape($gap.Summary + ' / ' + $gap.Source + ' / ' + $gap.ReviewReason) + '</p>')
            }
        }
        if ($Coverage.Count) {
            $table = $Coverage | Select-Object Source,Kind,Status,AcquisitionStatus,IntegrityStatus,Records,Matches,AuditLossEvents,Unsupported,FileReviewStatus,FileReviewIssue,Error | ConvertTo-Html -Fragment
            [void]$html.AppendLine(($table -join [Environment]::NewLine))
        } else {
            [void]$html.AppendLine('<p class="attention">No sources selected.</p>')
        }
        [void]$html.AppendLine('</body></html>')
        $writer.WriteLine($html.ToString())
    } finally { if ($writer) { $writer.Close() } else { $stream.Close() } }
    New-Row @{ActorCounts=$counts; RelatedCounts=$related; AuditLossEvents=$lossNotices; EmptySources=$emptySources; CoverageFlags=$gaps.Count; MappingGaps=$mappingGaps; ReviewItems=$review.Count; FileCandidates=$files; DeviceCandidates=$devices;
        ObservationGroups=$Presentation.Groups.Count; DuplicateCopies=($Events.Count-$Presentation.Groups.Count); SessionLinks=$Presentation.Links.Count
        ActivityCandidates=$activities.Count; ActivityCounts=$activityCounts; ChannelRecordCounts=$channelCounts; ProcessCreationSkipped=$processSkipped; ScriptMetadataSkipped=$scriptSkipped}
}
