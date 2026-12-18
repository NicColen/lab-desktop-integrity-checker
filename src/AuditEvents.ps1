# Security event version 0. Eventlog payloads report log health without an actor.
function Get-AuditIntegrityEvent($Provider, $Id, $Version, $Doc, $Ns) {
    $policy = $Provider -eq 'Microsoft-Windows-Security-Auditing' -and $Id -eq '4719'
    if (-not $policy -and ($Provider -ne 'Microsoft-Windows-Eventlog' -or @('1100','1101','1104','1105','1108') -notcontains $Id)) {
        return $null
    }
    if ($Id -eq '1101' -and $Provider -cne 'Microsoft-Windows-Eventlog') { return $null }

    $channels = $Doc.SelectNodes('/e:Event/e:System/e:Channel', $Ns)
    if ($channels.Count -eq 1) {
        $channel = $channels.Item(0).get_InnerText()
        if ($channel -and ($channel -ne 'Security' -or ($Id -eq '1101' -and $channel -cne 'Security'))) { return $null }
    }

    $category = 'LogIntegrity'
    $required = @()
    switch ($Id) {
        '4719' {
            $category = 'AuditPolicy'
            $summary = 'System audit policy change'
            $container = 'e:EventData'
            $required = @('SubjectUserSid','SubjectUserName','SubjectDomainName','SubjectLogonId',
                          'CategoryId','SubcategoryId','SubcategoryGuid','AuditPolicyChanges')
        }
        '1100' {
            $summary = 'Windows Event Log service shutdown'
            $container = 'e:UserData/c:ServiceShutdown'
        }
        '1101' {
            $summary = 'Audit-loss notice'
            $container = 'e:UserData/c:AuditEventsDropped'
            $required = @('Reason')
        }
        '1104' {
            $summary = 'Security log full'
            $container = 'e:UserData/c:FileIsFull'
        }
        '1105' {
            $summary = 'Automatic Security log backup'
            $container = 'e:UserData/c:AutoBackup'
            $required = @('Channel','BackupPath')
        }
        '1108' {
            $summary = 'Event logging service processing error'
            $container = 'e:UserData/c:EventProcessingFailure'
            $required = @('ErrorCode','EventID','PublisherID')
        }
    }
    $result = New-Row @{
        Category = $category
        Summary = $summary + ' candidate'
        Schema = 'UnsupportedSchema'
        PayloadIssue = ''
        SubjectUserSid = ''
        SubjectUserName = ''
        SubjectDomainName = ''
        SubjectLogonId = ''
    }
    if ($Version -cne '0') {
        $result.PayloadIssue = 'Missing or unsupported event version'
        return $result
    }
    if ($channels.Count -ne 1 -or $channels.Item(0).get_InnerText() -ne 'Security') {
        $result.PayloadIssue = 'Missing or ambiguous Security channel'
        return $result
    }
    $containers = $Doc.SelectNodes('/e:Event/e:EventData | /e:Event/e:UserData', $Ns)
    $payload = $Doc.SelectNodes('/e:Event/' + $container, $Ns)
    if ($containers.Count -ne 1 -or $payload.Count -ne 1) {
        $result.PayloadIssue = 'Expected one ' + $container + ' element'
        return $result
    }
    if ($Id -eq '1101') {
        # Do not promote a first matching node from an ambiguous envelope to
        # a confirmed loss warning. The caller dispatches on the first System.
        $system = $Doc.SelectSingleNode('/e:Event/e:System', $Ns)
        if ($Doc.SelectNodes('/e:Event/e:System', $Ns).Count -ne 1 -or
            $system.SelectNodes('e:Provider', $Ns).Count -ne 1 -or
            $system.SelectNodes('e:EventID', $Ns).Count -ne 1 -or
            $system.SelectNodes('e:Version', $Ns).Count -ne 1 -or
            $system.SelectSingleNode('e:Provider/* | e:EventID/* | e:Version/* | e:Channel/*', $Ns)) {
            $result.PayloadIssue = 'Ambiguous Security 1101 envelope'
            return $result
        }
        if ($Doc.SelectNodes('/e:Event/e:UserData/*', $Ns).Count -ne 1 -or
            $payload.Item(0).SelectNodes('*').Count -ne 1) {
            $result.PayloadIssue = 'Expected only AuditEventsDropped and one Reason field'
            return $result
        }
    }

    $fields = @{}
    $issues = @()
    foreach ($name in $required) {
        $path = 'c:' + $name
        if ($policy) { $path = "e:Data[@Name='$name']" }
        if ($name -eq 'ErrorCode') { $path = 'c:Error' }
        $nodes = $payload.Item(0).SelectNodes($path, $Ns)
        $value = ''
        if ($nodes.Count -eq 1 -and -not $nodes.Item(0).SelectSingleNode('*')) {
            $value = [string]$nodes.Item(0).get_InnerText()
            if ($name -eq 'ErrorCode') { $value = $nodes.Item(0).GetAttribute('Code') }
        }
        if (-not $value.Trim()) {
            $issues += 'Missing, duplicate or unusable ' + $name
        } else {
            $fields[$name] = $value
        }
    }
    if ($issues.Count) {
        $result.PayloadIssue = $issues -join '. '
        return $result
    }

    if ($policy) {
        # Keep the original resource tokens until their meanings are validated by build.
        if ($fields.AuditPolicyChanges -notmatch '^\s*%%[0-9]+(\s*,\s*%%[0-9]+)*\s*$') {
            $result.PayloadIssue = 'Unrecognized AuditPolicyChanges format'
            return $result
        }
        if ($fields.SubcategoryGuid -notmatch '^\{[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}$') {
            $result.PayloadIssue = 'Invalid SubcategoryGuid'
            return $result
        }
        $summary += ' for ' + $fields.SubcategoryGuid + ' (change codes ' + $fields.AuditPolicyChanges + ')'
        $result.SubjectUserSid = $fields.SubjectUserSid
        $result.SubjectUserName = $fields.SubjectUserName
        $result.SubjectDomainName = $fields.SubjectDomainName
        $result.SubjectLogonId = $fields.SubjectLogonId
    } elseif ($Id -eq '1101') {
        if ($fields.Reason -cnotmatch '\A[0-9]+\z') {
            $result.PayloadIssue = 'Invalid AuditEventsDropped Reason code'
            return $result
        }
        # Reason is a code. It gives neither a count of missing events nor an actor.
        $summary = 'Windows reported dropped audit events (reason code ' + $fields.Reason + '). Audit history may be incomplete.'
    } elseif ($Id -eq '1105' -and $fields.Channel -ne 'Security') {
        $result.PayloadIssue = 'Unexpected AutoBackup channel'
        return $result
    } elseif ($Id -eq '1108') {
        if ($fields.ErrorCode -notmatch '^[0-9]+$' -or $fields.EventID -notmatch '^[0-9]+$') {
            $result.PayloadIssue = 'Invalid ErrorCode or EventID'
            return $result
        }
        $summary += ' for ' + $fields.PublisherID + ' event ' + $fields.EventID + ' (error ' + $fields.ErrorCode + ')'
    }
    $result.Schema = 'DocumentedFields'
    $result.Summary = $summary
    return $result
}
