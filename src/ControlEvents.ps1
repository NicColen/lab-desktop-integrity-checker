# The firewall rule records have no initiating subject. Defender detection
# and remediation users and the provider's execution SID are not that subject.
function Get-ControlEvent($Id,$Version,$Fields,$System,$Ns,$Provider,$Channel) {
    if ($Provider -ceq 'Microsoft-Windows-Security-Auditing' -and $Channel -ceq 'Security' -and
        @('4946','4947','4948') -ccontains $Id) {
        $category = 'Firewall'
        $required = @('ProfileChanged','RuleId','RuleName')
    } elseif ($Provider -ceq 'Microsoft-Windows-Windows Defender' -and
        $Channel -ceq 'Microsoft-Windows-Windows Defender/Operational' -and
        @('1116','1117','5007') -ccontains $Id) {
        $category = 'Defender'
        if ($Id -eq '5007') {
            $required = @('Old Value','New Value')
        } else {
            $required = @('Threat ID','Threat Name')
            if ($Id -eq '1117') { $required += @('Action ID','Action Name','Error Code') }
        }
    } else { return $null }

    $result = New-Row @{
        Category=$category; Schema='UnsupportedSchema'; Summary=($category + ' event ' + $Id + ' candidate')
        PayloadIssue=''; SubjectPath=''; ActivityObject=''; ActivityDetail=''; ActivityOutcome=''
    }
    if ($Version -cne '0') {
        $result.PayloadIssue = 'Missing or unsupported event version'
        return $result
    }
    $issues = @()
    foreach ($name in $required) {
        $value = [string]$Fields[$name]
        if (!$value.Trim() -or $value.Trim() -eq '-') {
            $issues += 'Missing or unusable ' + $name
        } elseif (@('Action ID','Threat ID') -contains $name -and $value -cnotmatch '\A[0-9]{1,20}\z') {
            $issues += 'Invalid ' + $name
        } elseif ($name -eq 'Error Code' -and $value -notmatch '\A(?:0x[0-9a-f]{1,8}|-?[0-9]{1,10})\z') {
            $issues += 'Invalid Error Code'
        }
    }
    if ($category -eq 'Firewall') {
        $outcome = Get-AuditKeywordOutcome $System $Ns
        if ($outcome -ne 'Missing' -and $outcome -ne 'Success') {
            $issues += 'Invalid or conflicting audit Keywords'
        }
    }
    if ($issues.Count) {
        $result.PayloadIssue = $issues -join '. '
        return $result
    }

    $result.Schema = 'DocumentedFields'
    if ($category -eq 'Firewall') {
        $action = switch ($Id) {
            '4946' { 'added' }
            '4947' { 'modified' }
            '4948' { 'deleted' }
        }
        $result.Summary = 'Windows Firewall rule ' + $action
        $result.ActivityOutcome = 'Rule ' + $action + '. Effective access requires review.'
        # Rule IDs are Unicode strings and rule names can contain paths.
        # Display only canonical GUIDs and known profiles. Localized or
        # free-form labels remain in the evidence without affecting detection.
        $result.ActivityObject = 'Firewall rule ID in restricted evidence'
        $guid = $Fields['RuleId'] -as [Guid]
        if ($null -ne $guid -and $guid -ne [Guid]::Empty -and
            ($Fields['RuleId'] -eq $guid.ToString('B') -or $Fields['RuleId'] -eq $guid.ToString('D'))) {
            $result.ActivityObject = 'Rule ' + $guid.ToString('B')
        }
        $profiles = $Fields['ProfileChanged']
        $result.ActivityDetail = 'Check the profile and rule name in restricted evidence.'
        if ($profiles -cmatch '\A(?:All|(?:Domain|Private|Public)(?:, ?(?:Domain|Private|Public)){0,2})\z') {
            $result.ActivityDetail = 'Profiles ' + $profiles
        }
    } elseif ($Id -eq '5007') {
        $result.Summary = 'Defender configuration changed'
        $result.ActivityObject = 'Defender settings'
        $result.ActivityDetail = 'Compare old and new values in restricted evidence.'
        $result.ActivityOutcome = 'Verify expected maintenance and policy changes.'
    } else {
        $result.ActivityObject = 'Threat ID ' + $Fields['Threat ID']
        $details = @()
        if ($Fields['Severity ID'] -cmatch '\A[0-9]{1,5}\z') { $details += 'Severity ID ' + $Fields['Severity ID'] }
        $guid = $Fields['Detection ID'] -as [Guid]
        if ($null -ne $guid -and $guid -ne [Guid]::Empty) { $details += 'Detection ' + $guid.ToString('B') }
        $result.ActivityDetail = $details -join '. '
        if ($Id -eq '1116') {
            $result.Summary = 'Defender threat detection'
            $result.ActivityOutcome = 'Detection only. Check for subsequent action.'
        } else {
            $result.Summary = 'Defender action recorded'
            # The action and a zero error code do not establish remediation.
            # These labels are display-only. Never infer status from language.
            $action = 'Action ID ' + $Fields['Action ID']
            $label = $Fields['Action Name']
            if (@('Clean','Quarantine','Remove','Allow','User defined','No action','None','Block') -ccontains $label) {
                $action += ' (' + $label + ')'
            }
            $result.ActivityOutcome = $action + '. Error code ' + $Fields['Error Code'] + '. Remediation unconfirmed.'
        }
    }
    return $result
}
