# The caller supplies named EventData from a Security-Auditing event. Group
# members and account targets must never fill in a missing subject.
function Get-AccountEvent($Id, $Version, $Fields, $System, $Ns) {
    $category = 'AccountChange'
    $required = @('SubjectUserSid','SubjectUserName','SubjectDomainName','SubjectLogonId')
    switch ($Id) {
        '4720' { $summary = 'User account created' }
        '4722' { $summary = 'Account enabled' }
        '4724' { $summary = 'Password reset attempt (outcome unknown)' }
        '4725' { $summary = 'Account disabled' }
        '4726' { $summary = 'User account deleted' }
        '4732' {
            $summary = 'Member added to'
            $category = 'LocalGroup'
        }
        '4733' {
            $summary = 'Member removed from'
            $category = 'LocalGroup'
        }
        '4672' {
            $summary = 'Special privileges assigned at logon. Use is unconfirmed.'
            $category = 'Privileges'
        }
        default { return $null }
    }
    if ($Version -cne '0') {
        return New-Row @{
            Category = $category
            Summary = 'Security event ' + $Id + ' candidate'
            Schema = 'UnsupportedSchema'
            PayloadIssue = 'Missing or unsupported event version'
        }
    }

    if ($category -eq 'Privileges') {
        $required += 'PrivilegeList'
    } else {
        $required += @('TargetUserName','TargetDomainName','TargetSid')
    }
    if ($category -eq 'LocalGroup') {
        $required += @('MemberSid','MemberName')
        if ($Fields['TargetSid'] -ceq 'S-1-5-32-544') {
            $summary += ' built-in Administrators group'
        } else {
            $summary += ' local security group'
        }
    }

    $issues = @()
    foreach ($name in $required) {
        $value = [string]$Fields[$name]
        # Windows commonly records "-" for a local member's distinguished name.
        if (-not $value.Trim() -or ($value.Trim() -eq '-' -and $name -ne 'MemberName')) {
            $issues += 'Missing or unusable ' + $name
        } elseif ($name -like '*Sid') {
            # Parse only. Service and group SIDs are valid here. Never resolve a name.
            $sid = $value -as [System.Security.Principal.SecurityIdentifier]
            if ($null -eq $sid -or $sid.Value -cne $value -or $value -eq 'S-1-0-0') {
                $issues += 'Invalid ' + $name
            }
        } elseif ($name -eq 'SubjectLogonId' -and $value -notmatch '\A0x[0-9a-f]{1,16}\z') {
            $issues += 'Invalid SubjectLogonId'
        }
    }

    # Only 4724 can be a failure audit among these events.
    $outcome = Get-AuditKeywordOutcome $System $Ns
    if ($outcome -eq 'Invalid' -or ($outcome -eq 'Failure' -and $Id -ne '4724')) {
        $issues += 'Invalid or conflicting audit outcome in Keywords'
    } elseif ($Id -eq '4724' -and $outcome -eq 'Failure') {
        $summary = 'Password reset attempt (audit failure)'
    } elseif ($Id -eq '4724' -and $outcome -eq 'Success') {
        $summary = 'Password reset attempt (audit success)'
    }
    $schema = 'DocumentedFields'
    if ($issues.Count) {
        $schema = 'UnsupportedSchema'
        $summary = 'Unverified candidate - ' + $summary
    }
    New-Row @{
        Category = $category
        Summary = $summary
        Schema = $schema
        PayloadIssue = $issues -join '. '
    }
}
