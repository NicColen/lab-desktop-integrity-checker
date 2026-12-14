# Security 4624 documents the complete logon type table. Type 3 is network
# access, while type 10 is a remote interactive session.
$script:LogonTypeNames = @{
    '0'='System'; '2'='Interactive'; '3'='Network'; '4'='Batch'; '5'='Service'
    '7'='Unlock'; '8'='Network cleartext'; '9'='New credentials'
    '10'='Remote interactive'; '11'='Cached interactive'
    '12'='Cached remote interactive'; '13'='Cached unlock'
}

function Get-SessionEvent($Id, $Version, $Fields, $System, $Ns) {
    $category = 'Session'
    $request = $Id -eq '4624' -or $Id -eq '4625'
    if ($request) { $category = 'Logon' }
    $summary = switch ($Id) {
        '4624' { 'Logon succeeded' }
        '4625' { 'Logon attempt failed' }
        '4634' { 'Logon session ended' }
        '4647' { 'User initiated logoff' }
        '4778' { 'Session reconnected' }
        '4779' { 'Session disconnected' }
        '4800' { 'Workstation locked' }
        '4801' { 'Workstation unlocked' }
    }
    $result = New-Row @{
        Category=$category; Summary=($summary + ' candidate')
        Schema='UnsupportedSchema'; PayloadIssue=''; SubjectPath=''
    }
    if ($Version -cne '0' -and !($Id -eq '4624' -and @('1','2') -ccontains $Version)) {
        $result.PayloadIssue = 'Missing or unsupported event version'
        return $result
    }

    $issues = @()
    # These event IDs have fixed outcomes. Check any supplied audit flags.
    $outcome = Get-AuditKeywordOutcome $System $Ns
    $expected = 'Success'
    if ($Id -eq '4625') { $expected = 'Failure' }
    if ($outcome -ne 'Missing' -and $outcome -ne $expected) {
        $issues += 'Invalid or conflicting audit Keywords'
    }

    $required = @('TargetUserSid','TargetUserName','TargetDomainName')
    if ($Id -eq '4778' -or $Id -eq '4779') {
        # These records have a name and session identifier, but no account SID.
        $required = @('AccountName','AccountDomain','LogonID','SessionName')
    } elseif ($Id -eq '4625') {
        $required += @('Status','SubStatus')
    } else {
        $required += 'TargetLogonId'
    }
    if ($request) {
        $required += @('SubjectUserSid','SubjectLogonId')
        # A NULL SID can legitimately have no accompanying identity text.
        if ($Fields['SubjectUserSid'] -cne 'S-1-0-0') {
            $required += @('SubjectUserName','SubjectDomainName')
        }
    }
    if ($Id -eq '4800' -or $Id -eq '4801') { $required += 'SessionId' }
    foreach ($name in $required) {
        $value = [string]$Fields[$name]
        if (!$value.Trim()) {
            # Failed logons can supply an empty domain for the attempted account.
            if ($Id -eq '4625' -and $name -eq 'TargetDomainName' -and $null -ne $Fields[$name]) { continue }
            $issues += 'Missing or unusable ' + $name
        } elseif ($name -match 'LogonId$' -and $value -notmatch '\A0x[0-9a-f]{1,16}\z') {
            $issues += 'Invalid ' + $name
        } elseif ($name -match 'UserSid$') {
            $sid = $value -as [System.Security.Principal.SecurityIdentifier]
            if ($null -eq $sid -or $sid.Value -cne $value -or
                ($name -eq 'TargetUserSid' -and $value -eq 'S-1-0-0' -and $Id -ne '4625')) {
                $issues += 'Invalid ' + $name
            }
        } elseif ($name -eq 'SessionId' -and ($value -notmatch '\A[0-9]{1,10}\z' -or [long]$value -gt [uint32]::MaxValue)) {
            $issues += 'Invalid SessionId'
        } elseif ($name -match 'Status$' -and $value -notmatch '\A0x[0-9a-f]{1,8}\z') {
            $issues += 'Invalid ' + $name
        }
    }
    if ($request -or $Id -eq '4634') {
        $type = [string]$Fields['LogonType']
        if (!$script:LogonTypeNames.ContainsKey($type)) {
            $issues += 'Missing or unrecognized LogonType'
        } else {
            $summary += ' - ' + $script:LogonTypeNames[$type] + ' (' + $type + ')'
        }
    }
    if ($issues.Count) {
        $result.PayloadIssue = $issues -join '. '
        return $result
    }
    if ($Id -eq '4625') { $summary += ' - status ' + $Fields['Status'] + ', substatus ' + $Fields['SubStatus'] }
    if ($request) { $result.SubjectPath = 'EventData' }
    $result.Schema = 'DocumentedFields'
    $result.Summary = $summary
    return $result
}
