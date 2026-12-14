# Service image fields can include arbitrary command arguments. Return only
# an explicit executable token, without expanding variables or probing paths.
function Get-SafeServiceImage([string]$Value) {
    if ($Value -match '\A[ \t]*"([^"]+)"(?:[ \t]|\z)') {
        $image = $matches[1]
    } elseif ($Value -match '\A[ \t]*([^\s"]+)(?:[ \t]|\z)') {
        $image = $matches[1]
    } else { return '' }
    if ($image -notmatch '\A(?:[a-z]:\\|%[a-z0-9_()]+%\\|\\SystemRoot\\|\\\\[\p{L}\p{Nd}._-]+\\)[^\p{Cc}<>:"/|?*]+\.(?:exe|sys|com)\z' -or
        $image -match '\.(?:exe|sys|com)\s') {
        return ''
    }
    return $image
}

# Only the recorded subject requested the operation. The new process's
# target token, a configured service account and task principals are distinct.
function Get-AutomationEvent($Id,$Version,$Fields,$System,$Ns) {
    $category = 'ScheduledTask'
    $versions = @('0','1')
    switch ($Id) {
        '4688' { $category = 'ProcessCreation'; $summary = 'Process created'; $versions += '2' }
        '4697' { $category = 'ServiceInstall'; $summary = 'Service installed' }
        '4698' { $summary = 'Scheduled task created' }
        '4699' { $summary = 'Scheduled task deleted' }
        '4700' { $summary = 'Scheduled task enabled' }
        '4701' { $summary = 'Scheduled task disabled' }
        '4702' { $summary = 'Scheduled task updated' }
        default { return $null }
    }
    $result = New-Row @{
        Category=$category; Summary=('Security event ' + $Id + ' candidate')
        Schema='UnsupportedSchema'; PayloadIssue=''; SubjectPath=''
        ActivityObject=''; ActivityDetail=''; ActivityOutcome=''
    }
    if ($versions -cnotcontains $Version) {
        $result.PayloadIssue = 'Missing or unsupported event version'
        return $result
    }

    $required = @('SubjectUserSid','SubjectUserName','SubjectDomainName','SubjectLogonId')
    $issues = @()
    $outcome = Get-AuditKeywordOutcome $System $Ns
    if ($outcome -ne 'Missing' -and $outcome -ne 'Success') {
        $issues += 'Invalid or conflicting audit Keywords'
    }
    if ($category -eq 'ProcessCreation') {
        $required += @('NewProcessId','NewProcessName','TokenElevationType','ProcessId')
        # Withhold apparent arguments or nested command syntax when a
        # malformed record supplies them inside process image fields.
        foreach ($name in @('NewProcessName','ParentProcessName')) {
            if ($Fields[$name] -match '[\p{Cc}"<>|?*/]|\.(?:exe|com|scr)\s') { $issues += 'Invalid ' + $name }
        }
        # CommandLine can be empty or absent. Never read or reproduce it.
        if ($Version -ceq '2') {
            $required += @('TargetUserSid','TargetLogonId','MandatoryLabel')
            if ($Fields['TargetUserSid'] -cne 'S-1-0-0') {
                $required += @('TargetUserName','TargetDomainName')
            }
            if ($Fields.ContainsKey('ParentProcessName') -and $null -eq $Fields['ParentProcessName']) {
                $issues += 'Invalid ParentProcessName'
            }
        } elseif ($Fields.ContainsKey('TargetUserSid') -or $Fields.ContainsKey('ParentProcessName') -or $Fields.ContainsKey('MandatoryLabel')) {
            $issues += 'Unexpected version 2 process fields'
        }
    } elseif ($category -eq 'ServiceInstall') {
        $required += @('ServiceName','ServiceFileName','ServiceType','ServiceStartType')
        # Driver services need not have a configured service account.
        $driver = $Fields['ServiceType'] -match '\A0x0*[128]\z'
        if (!$driver) { $required += 'ServiceAccount' }
    } else {
        $required += 'TaskName'
        # Task definitions are opaque text in the event, never parsed or run.
        if ($Id -eq '4702') { $required += 'TaskContentNew' }
        else { $required += 'TaskContent' }
    }
    if ($category -ne 'ProcessCreation' -and $Version -ceq '1') {
        # The local Windows 11 provider template for 4697 v1 has the same
        # three client process fields as the v1 task events. Only the task
        # templates also include RPC locality and FQDN.
        $required += @('ClientProcessStartKey','ClientProcessId','ParentProcessId')
        if ($category -eq 'ScheduledTask') {
            $required += 'RpcCallClientLocality'
            # An empty or placeholder FQDN carries no reliable host identity.
            if ($null -eq $Fields['FQDN']) { $issues += 'Missing or invalid FQDN' }
        }
    }

    foreach ($name in $required) {
        $value = [string]$Fields[$name]
        if (!$value.Trim() -or $value.Trim() -eq '-') {
            $issues += 'Missing or unusable ' + $name
        } elseif ($name -eq 'SubjectUserSid' -or $name -eq 'TargetUserSid') {
            $sid = $value -as [System.Security.Principal.SecurityIdentifier]
            if ($null -eq $sid -or $sid.Value -cne $value -or
                ($name -eq 'SubjectUserSid' -and $value -eq 'S-1-0-0')) {
                $issues += 'Invalid ' + $name
            }
        } elseif (@('SubjectLogonId','TargetLogonId','NewProcessId','ProcessId') -contains $name) {
            if ($value -notmatch '\A0x[0-9a-f]{1,16}\z') { $issues += 'Invalid ' + $name }
        } elseif ($name -eq 'MandatoryLabel' -and $value -cnotmatch '\AS-1-16-[0-9]{1,10}\z') {
            $issues += 'Invalid MandatoryLabel'
        } elseif ($name -eq 'TokenElevationType' -and $value -cnotmatch '\A%%193[678]\z') {
            $issues += 'Invalid TokenElevationType'
        } elseif ($name -eq 'ServiceType' -and $value -notmatch '\A0x[0-9a-f]{1,8}\z') {
            $issues += 'Invalid ServiceType'
        } elseif ($name -eq 'ServiceStartType' -and $value -notmatch '\A(?:0x0*)?[0-4]\z') {
            $issues += 'Invalid ServiceStartType'
        } elseif ($name -eq 'TaskName' -and $value -cnotmatch '\A\\[^\p{Cc}]+\z') {
            $issues += 'Invalid TaskName'
        } elseif ($name -eq 'ClientProcessStartKey') {
            if ($value -cnotmatch '\A[0-9]{1,20}\z' -or $null -eq ($value -as [uint64])) {
                $issues += 'Invalid ClientProcessStartKey'
            }
        } elseif (@('ClientProcessId','ParentProcessId','RpcCallClientLocality') -contains $name) {
            if ($value -cnotmatch '\A[0-9]{1,10}\z' -or [long]$value -gt [uint32]::MaxValue) {
                $issues += 'Invalid ' + $name
            }
        }
    }
    if ($issues.Count) {
        $result.PayloadIssue = $issues -join '. '
        return $result
    }

    $result.SubjectPath = 'EventData'
    $result.Schema = 'DocumentedFields'
    $result.Summary = $summary
    $result.ActivityOutcome = 'Success audit'
    if ($outcome -eq 'Missing') { $result.ActivityOutcome = 'Audit keywords absent' }
    if ($category -eq 'ProcessCreation') {
        $result.ActivityObject = [string]$Fields['NewProcessName']
        $detail = 'PID ' + $Fields['NewProcessId'] + '. Creator PID ' + $Fields['ProcessId']
        if ($Version -ceq '2' -and $Fields['ParentProcessName'] -and $Fields['ParentProcessName'] -ne '-') {
            $detail += '. Creator image ' + $Fields['ParentProcessName']
        }
    } elseif ($category -eq 'ServiceInstall') {
        $result.ActivityObject = [string]$Fields['ServiceName']
        $image = Get-SafeServiceImage $Fields['ServiceFileName']
        $detail = 'Image withheld'
        if ($image) { $detail = 'Image ' + $image }
        $detail += '. Type ' + $Fields['ServiceType'] + '. Start type ' + $Fields['ServiceStartType']
        if (!$driver) { $detail += '. Configured service account ' + $Fields['ServiceAccount'] }
    } else {
        $result.ActivityObject = [string]$Fields['TaskName']
        $detail = 'Task execution unconfirmed'
    }
    if ($category -ne 'ProcessCreation' -and $Version -ceq '1') {
        $detail += '. Client PID ' + $Fields['ClientProcessId'] + '. Parent PID ' + $Fields['ParentProcessId']
    }
    $result.ActivityDetail = $detail
    return $result
}
