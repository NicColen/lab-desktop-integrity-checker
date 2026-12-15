# The source copy and its reader order remain authoritative. Only the derived
# views use associations. Nothing here changes the subject, flag or IT mapping.
$script:AssociationColumns = @('ReviewId','EvidencePosition','GroupId','GroupingStatus',
    'SequenceStart','SequenceReason','CorrelationStatus','LogonReviewId','PriorPathReviewId')
$script:AssociationPolicy = @{
    SessionRecords=4096; SessionSeconds=1800
    Scope='One contiguous Security sequence, exact account SID and nonzero logon ID'
    Grouping='Identical complete XML across distinct verified sources. Presentation only.'
}

function Update-RecordSequence($State,$Row,$Position) {
    # Inspect even discarded records. A gap, rollback or mixed channel hidden
    # by report filters must not silently connect two different sessions.
    $State.Valid = ($Row.OrderUnambiguous -and (Test-EventComputerName $Row.Computer) -and
        $Row.Channel -cmatch '\A[A-Za-z0-9 /_-]{1,256}\z' -and $Row.Channel.Trim() -and
        $Row.RecordId -cmatch '\A[1-9][0-9]{0,17}\z' -and (Test-AuditTime $Row.RecordedTime))
    if (!$State.Valid) {
        $State.Start = 0
        $State.Reason = 'Missing or ambiguous position'
        return
    }
    $time = [Xml.XmlConvert]::ToDateTimeOffset($Row.RecordedTime)
    $reason = ''
    if ($Row.Channel -cne 'Security') { $reason = 'Outside Security' }
    elseif (@('4608','4609','4616','1100','1101','1102','1104','1108') -contains $Row.EventId) {
        $reason = 'Clock, boot or log boundary'
    } elseif ($Row.Category -eq 'Unrelated' -and @('4624','4634','4647') -contains $Row.EventId) {
        $reason = 'Unrecognized session envelope'
    } elseif (@('UnsupportedSchema','BuildValidationRequired') -contains $Row.Schema) {
        $reason = 'Unvalidated event'
    } elseif (!$State.Start) { $reason = $State.Reason }
    elseif (![string]::Equals($State.Computer,$Row.Computer,[StringComparison]::OrdinalIgnoreCase)) {
        $reason = 'Computer changed'
    } elseif ([long]$Row.RecordId -ne ($State.LastId + 1)) { $reason = 'Record gap or reset' }
    elseif ($time -lt $State.Time) { $reason = 'Recorded time moved backwards' }
    if ($reason) {
        $State.Start = $Position
        $State.Reason = $reason
    }
    $State.Time = $time
    $State.LastId = [long]$Row.RecordId
    $State.Computer = $Row.Computer
}

function Set-RecordTrace($Row,[string]$Xml,$Sequence,$Position,$Number) {
    $Row.ReviewId = 'R{0:D6}' -f $Number
    $Row.EvidencePosition = $Position
    $Row.SequenceReason = $Sequence.Reason
    $Row.Trace = @{Valid=$Sequence.Valid;Slot=$null}
    if (!$Sequence.Valid) { return }
    $Row.SequenceStart = $Sequence.Start
    $Row.Trace.Time = $Sequence.Time
    # Use the complete original string, including redacted activity fields.
    # This temporary digest is never written to a report or the run record.
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $Row.Trace.Digest = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Xml))) }
    finally { $sha.Clear() }
}

function Set-SessionLinks($Events) {
    $current = ''
    $sessions = @{}
    $links = New-Object Collections.ArrayList
    foreach ($item in $Events) {
        $block = $item.EvidenceFile + '/' + $item.SequenceStart
        if ($block -ne $current) { $sessions = @{}; $current = $block }
        $item.CorrelationStatus = 'Outside session rules'
        if (!$item.Trace.Eligible) {
            $item.CorrelationStatus = 'Insufficient record or source verification'
            $sessions = @{}
            continue
        }
        if ($item.Channel -cne 'Security' -or $item.Provider -ne 'Microsoft-Windows-Security-Auditing') { continue }
        $anchor = $item.EventId -ceq '4624'
        $closing = @('4634','4647') -contains $item.EventId
        if ($anchor -or $closing -or @('4800','4801') -contains $item.EventId) {
            $sid = $item.TargetSid
            $id = $item.TargetLogonId
        } elseif (@('AccountChange','LocalGroup','Privileges','FileAudit','AuditPolicy',
                    'RegistryChange','ProcessCreation','ScheduledTask','ServiceInstall') -contains $item.Category) {
            $sid = $item.SubjectUserSid
            $id = $item.SubjectLogonId
        } else { continue }
        if ($id -notmatch '\A0x[0-9a-f]{1,16}\z' -or $id -match '\A0x0+\z') {
            $item.CorrelationStatus = 'No usable logon ID'
            continue
        }
        $key = $id.Substring(2).TrimStart('0').ToUpperInvariant()
        if (!(Test-LabAccountSid $sid)) {
            $item.CorrelationStatus = 'No supported account SID'
            if ($anchor -or $closing -or $sessions.ContainsKey($key)) { $sessions[$key] = $null }
            continue
        }
        if ($anchor) {
            if ($sessions.ContainsKey($key)) {
                $sessions[$key] = $null
                $item.CorrelationStatus = 'Reused or conflicting logon ID'
            } else {
                $sessions[$key] = @{Row=$item;Paths=(New-Object Collections.Hashtable ([StringComparer]::Ordinal))}
                $item.CorrelationStatus = 'Possible session start'
            }
            continue
        }
        $session = $sessions[$key]
        $item.CorrelationStatus = 'No matching session start in sequence'
        if ($closing) { $sessions[$key] = $null }
        if (!$session) { continue }
        $start = $session.Row
        if ($item.EventId -eq '4634' -and $item.LogonType -ne $start.LogonType) {
            $item.CorrelationStatus = 'Conflicting logon type'
            continue
        }
        if ($sid -cne $start.TargetSid) {
            $sessions[$key] = $null
            $item.CorrelationStatus = 'Conflicting SID for logon ID'
            continue
        }
        $elapsed = ($item.Trace.Time - $start.Trace.Time).TotalSeconds
        if ($elapsed -lt 0 -or $elapsed -gt $script:AssociationPolicy.SessionSeconds -or
            ($item.EvidencePosition - $start.EvidencePosition) -gt $script:AssociationPolicy.SessionRecords) {
            $sessions[$key] = $null
            $item.CorrelationStatus = 'Outside review window'
            continue
        }
        $item.LogonReviewId = $start.ReviewId
        $item.CorrelationStatus = 'Possible session context'
        if ($item.Category -eq 'FileAudit' -and $item.PathBasis -eq 'Recorded' -and $item.ObjectName) {
            # No inferred 4660 names, device associations or filesystem lookups.
            if ($session.Paths.ContainsKey($item.ObjectName)) {
                $item.PriorPathReviewId = $session.Paths[$item.ObjectName]
            }
            $session.Paths[$item.ObjectName] = $item.ReviewId
        }
        [void]$links.Add($item)
    }
    return ,$links
}

function New-ReviewPresentation($Events) {
    # A reused position or changed XML disqualifies the entire collision
    # set, including earlier rows. Consider every member before grouping.
    $positions = New-Object Collections.Hashtable ([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $Events) {
        $trace = $item.Trace
        $trace.Eligible = ($trace.Valid -and $item.EvidenceIntegrity -eq 'Verified' -and
            @('Matches','UnsupportedSchema') -contains $item.SourceStatus -and $item.Schema -eq 'DocumentedFields')
        # Even an unsupported record can expose an ambiguous position.
        if (!$trace.Valid) { continue }
        $key = $item.Computer + '|' + $item.Channel + '|' + $item.RecordId + '|' + [IO.Path]::GetExtension($item.EvidenceFile)
        $slot = $positions[$key]
        if (!$slot) {
            $slot = @{Digest=$trace.Digest;Last='';Conflict=$false;Group=$null}
            $positions[$key] = $slot
        }
        # Events are appended in source order. The same evidence file
        # cannot reappear after a different one.
        if ($slot.Last -eq $item.EvidenceFile -or $slot.Digest -cne $trace.Digest) { $slot.Conflict = $true }
        $slot.Last = $item.EvidenceFile
        if (!$trace.Eligible) { continue }
        # 4660 has a source-specific possible path. Never merge that inference.
        if ($item.Category -eq 'FileAudit' -and $item.EventId -eq '4660') { continue }
        $trace.Slot = $slot
    }
    $links = Set-SessionLinks $Events
    $groups = New-Object Collections.ArrayList
    foreach ($item in $Events) {
        $slot = $item.Trace.Slot
        $status = 'Not eligible'
        if ($slot) {
            $status = 'Single'
            if ($slot.Conflict) { $status = 'Repeated or conflicting position'; $slot = $null }
        }
        if ($slot -and $slot.Group) {
            $group = $slot.Group
            $status = 'Identical XML'
            $group.First.GroupingStatus = $status
        } else {
            $group = New-Row @{GroupId=('G{0:D6}' -f ($groups.Count+1));First=$item;Members=(New-Object Collections.ArrayList)}
            [void]$groups.Add($group)
            if ($slot) { $slot.Group = $group }
        }
        $item.GroupId = $group.GroupId
        $item.GroupingStatus = $status
        [void]$group.Members.Add($item)
        $item.Trace = $null
    }
    New-Row @{Groups=$groups;Links=$links}
}

function Write-AssociationTables($Presentation,$OutputDirectory) {
    # Each reference can be followed in review.csv. Source-specific links
    # belong to members only, even for events with byte-identical XML.
    $observations = foreach ($group in $Presentation.Groups) {
        $row = $group.First
        $ids = foreach ($copy in $group.Members) { $copy.ReviewId }
        $references = foreach ($copy in $group.Members) {
            $copy.ReviewId + '=' + $copy.EvidenceFile + '#' + $copy.EvidencePosition
        }
        New-Row @{
            GroupId=$group.GroupId; Copies=$group.Members.Count; ReviewIds=($ids -join ' ')
            References=($references -join ' '); GroupingStatus=$row.GroupingStatus
            Summary=$row.Summary; ReviewFlag=$row.ReviewFlag; ActorClass=$row.ActorClass
            ITMappingStatus=$row.ITMappingStatus; SubjectRole=$row.SubjectRole
            Channel=$row.Channel; Computer=$row.Computer; Provider=$row.Provider; EventId=$row.EventId
            Version=$row.Version; RecordId=$row.RecordId; RecordedTime=$row.RecordedTime; Schema=$row.Schema
        }
    }
    Write-TableCsv $observations (Join-Path $OutputDirectory 'observations.csv') @(
        'GroupId','Copies','ReviewIds','References','GroupingStatus','Summary','ReviewFlag','ActorClass',
        'ITMappingStatus','SubjectRole','Computer','RecordedTime','Channel','Provider','EventId','Version','RecordId','Schema')
    Write-TableCsv $Presentation.Links (Join-Path $OutputDirectory 'correlations.csv') @(
        'ReviewId','LogonReviewId','PriorPathReviewId','CorrelationStatus','SequenceStart','SequenceReason',
        'Computer','Channel','RecordId','RecordedTime','EventId','Summary','ActorClass','SubjectRole','SubjectUserSid',
        'SubjectLogonId','TargetRole','TargetSid','TargetLogonId','ObjectName','EvidenceFile','EvidencePosition','EvidenceSHA256')
}
