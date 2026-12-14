# Security event version 0. Eventlog payloads report log health without an actor.
function Get-AuditIntegrityEvent($Provider, $Id, $Version, $Doc, $Ns) {
    $policy = $Provider -eq 'Microsoft-Windows-Security-Auditing' -and $Id -eq '4719'
    if (-not $policy -and ($Provider -ne 'Microsoft-Windows-Eventlog' -or @('1100','1104','1105','1108') -notcontains $Id)) {
        return $null
    }

    $channels = $Doc.SelectNodes('/e:Event/e:System/e:Channel', $Ns)
    if ($channels.Count -eq 1 -and $channels[0].InnerText -and $channels[0].InnerText -ne 'Security') {
        return $null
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
    if ($channels.Count -ne 1 -or $channels[0].InnerText -ne 'Security') {
        $result.PayloadIssue = 'Missing or ambiguous Security channel'
        return $result
    }
    $containers = $Doc.SelectNodes('/e:Event/e:EventData | /e:Event/e:UserData', $Ns)
    $payload = $Doc.SelectNodes('/e:Event/' + $container, $Ns)
    if ($containers.Count -ne 1 -or $payload.Count -ne 1) {
        $result.PayloadIssue = 'Expected one ' + $container + ' element'
        return $result
    }

    $fields = @{}
    $issues = @()
    foreach ($name in $required) {
        $path = 'c:' + $name
        if ($policy) { $path = "e:Data[@Name='$name']" }
        if ($name -eq 'ErrorCode') { $path = 'c:Error' }
        $nodes = $payload[0].SelectNodes($path, $Ns)
        $value = ''
        if ($nodes.Count -eq 1 -and -not $nodes[0].SelectSingleNode('*')) {
            $value = [string]$nodes[0].InnerText
            if ($name -eq 'ErrorCode') { $value = $nodes[0].GetAttribute('Code') }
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
