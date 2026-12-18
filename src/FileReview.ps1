# The file rules operate only on copied event records. No ObjectName or
# ProcessName from a record is passed to any filesystem API.
$script:FileLinkColumns = @('ApprovedRoot','PathBasis','CandidateObjectName','RelatedRecordId')

function Test-DeletionContext($State,$EventRow) {
    # A 4660 carries no path. Only consider the last relevant 4663 within
    # one uninterrupted stretch of the same Security source, in reader order.
    # The five-second and 32-record limits are conservative review heuristics.
    $prior = $State.Pending
    if ($null -eq $prior -or !$EventRow.OrderUnambiguous -or $EventRow.Channel -cne 'Security' -or
        ![string]::Equals($prior.Computer,$EventRow.Computer,[StringComparison]::OrdinalIgnoreCase) -or
        $EventRow.RecordId -cnotmatch '\A[1-9][0-9]{0,17}\z' -or
        [long]$EventRow.RecordId -ne ($State.LastId + 1) -or
        ([long]$EventRow.RecordId - [long]$prior.RecordId) -gt 32 -or
        !(Test-AuditTime $EventRow.RecordedTime)) { return $false }
    $time = [Xml.XmlConvert]::ToDateTimeOffset($EventRow.RecordedTime)
    if ($time -lt $State.LastTime -or ($time - $State.StartTime).TotalSeconds -gt 5) { return $false }
    $State.LastTime = $time
    $State.LastId = [long]$EventRow.RecordId
    return $true
}

function Test-ReviewRecord($State,$EventRow,$CoverageRow,$Scope) {
    if ($EventRow.Channel -ceq 'Security') { $CoverageRow.SecurityRecords++ }
    if ($EventRow.Category -eq 'DeviceRecognition') { $CoverageRow.DeviceMatches++ }
    if ($null -ne $State.Pending) {
        # Break the chain on handle close/reuse, log disruption, restart,
        # clock changes, other object activity or a missing record.
        if (@('4658','4690','4608','4609','4616','1100','1101','1102','1108','4689','4634') -contains $EventRow.EventId -or
            !(Test-DeletionContext $State $EventRow)) { $State.Pending = $null }
    }
    if ($EventRow.Category -ne 'FileAudit') { return ($EventRow.Category -ne 'Unrelated') }

    $prior = $State.Pending
    $State.Pending = $null
    if ($EventRow.EventId -ne '4660' -and $EventRow.ObjectType.Trim() -and
        $EventRow.ObjectType.Trim() -ne '-' -and $EventRow.ObjectType -cne 'File') {
        # Registry, process and kernel object audits share these event IDs.
        return $false
    }
    if ($null -eq $Scope) { $CoverageRow.FileReviewSkipped++; return $false }
    if (!$Scope.ByComputer.ContainsKey($EventRow.Computer)) {
        $CoverageRow.FileComputerUnmapped++
        return $false
    }

    $basis = 'Recorded'
    $candidate = ''
    $related = ''
    if ($EventRow.EventId -eq '4660') {
        if ($null -eq $prior -or !$State.Eligible -or $EventRow.Schema -ne 'DocumentedFields' -or
            $prior.SubjectUserSid -cne $EventRow.SubjectUserSid -or
            $prior.SubjectLogonId -ne $EventRow.SubjectLogonId -or
            ($prior.AuditTask -and $EventRow.AuditTask -and $prior.AuditTask -ne $EventRow.AuditTask) -or
            $prior.ProcessId -ne $EventRow.ProcessId -or $prior.HandleId -ne $EventRow.HandleId -or
            ![string]::Equals($prior.ProcessName,$EventRow.ProcessName,[StringComparison]::OrdinalIgnoreCase)) {
            $CoverageRow.UnlinkedDeletes++
            if ($EventRow.Schema -eq 'UnsupportedSchema') { $CoverageRow.Unsupported++ }
            return $false
        }
        $basis = 'CandidateFrom4663'
        $candidate = $prior.ObjectName
        $related = $prior.RecordId
        $root = $prior.ApprovedRoot
    } else {
        if ($EventRow.EventId -eq '4663' -and $EventRow.Schema -eq 'DocumentedFields' -and $EventRow.OrderUnambiguous -and
            ([Convert]::ToInt32($EventRow.AccessMask.Substring(2),16) -band 0x10000) -and
            $EventRow.HandleId -notmatch '^0x0+$' -and $EventRow.ProcessId -notmatch '^0x0+$' -and
            $EventRow.SubjectLogonId -notmatch '^0x0+$' -and
            $EventRow.RecordId -cmatch '\A[1-9][0-9]{0,17}\z' -and (Test-AuditTime $EventRow.RecordedTime)) {
            # Competing names for the same still-open handle make the link
            # ambiguous, even when only one of them is in the approved scope.
            $State.Conflicting = ($null -ne $prior -and $prior.ProcessId -eq $EventRow.ProcessId -and
                $prior.HandleId -eq $EventRow.HandleId -and ($State.Conflicting -or
                ![string]::Equals($prior.ObjectName,$EventRow.ObjectName,[StringComparison]::Ordinal)))
            $State.Pending = $EventRow
            $State.Eligible = $false
            $State.LastId = [long]$EventRow.RecordId
            $State.StartTime = [Xml.XmlConvert]::ToDateTimeOffset($EventRow.RecordedTime)
            $State.LastTime = $State.StartTime
        }
        if ($EventRow.ObjectType -cne 'File' -or !(Test-ScopedLocalPath $EventRow.ObjectName)) {
            $CoverageRow.FilePathUnusable++
            if ($EventRow.Schema -eq 'UnsupportedSchema') { $CoverageRow.Unsupported++ }
            return $false
        }
        $root = Find-FileRoot $Scope $EventRow.Computer $EventRow.ObjectName
        if (!$root) { $CoverageRow.FileOutsideScope++; return $false }
        if ($null -ne $State.Pending) { $State.Eligible = !$State.Conflicting }
    }
    $EventRow | Add-Member NoteProperty ApprovedRoot $root
    $EventRow | Add-Member NoteProperty PathBasis $basis
    $EventRow | Add-Member NoteProperty CandidateObjectName $candidate
    $EventRow | Add-Member NoteProperty RelatedRecordId $related
    $CoverageRow.FileMatches++
    return $true
}

function Complete-FileReview($Row,$Scope) {
    # These are scope outcomes, independent of EVTX acquisition and integrity.
    $issues = @()
    if (!$Scope) {
        $Row.FileReviewStatus = 'Disabled'
        if ($Row.FileReviewSkipped) { $issues += ('No approved path list. Object audits skipped: ' + $Row.FileReviewSkipped) }
    } else {
        if ($Row.FileComputerUnmapped) { $issues += ('No folder policy for the recorded computer: ' + $Row.FileComputerUnmapped) }
        if ($Row.FilePathUnusable) { $issues += ('Missing, ambiguous or unsupported path or object type: ' + $Row.FilePathUnusable) }
        if ($Row.UnlinkedDeletes) { $issues += ('Unnamed object deletions without a reliable path link: ' + $Row.UnlinkedDeletes) }
        if ($Row.IntegrityStatus -ne 'Verified' -or $Row.AcquisitionStatus -ne 'Acquired') { $Row.FileReviewStatus = 'Unverified' }
        elseif ($issues.Count -or $Row.Status -eq 'Partial') { $Row.FileReviewStatus = 'Partial' }
        elseif (!$Row.Records -and $Row.Status -ne 'Empty') { $Row.FileReviewStatus = 'Unreadable' }
        elseif (!$Row.SecurityRecords) { $Row.FileReviewStatus = 'NoSecurityRecords' }
        elseif ($Row.FileMatches) { $Row.FileReviewStatus = 'Candidates' }
        else { $Row.FileReviewStatus = 'NoScopedMatches' }
    }
    $Row.FileReviewIssue = $issues -join '. '
}
