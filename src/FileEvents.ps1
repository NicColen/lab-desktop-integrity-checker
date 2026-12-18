# Security 4656/4663, 4660 and 4670 share IDs with other object audits.
# ObjectName is recorded text for scope comparison. Never resolve it on disk.
$script:FileColumns = @('ObjectType','ObjectName','HandleId','AccessMask','AccessRights',
    'ProcessId','ProcessName','AuditOutcome','AuditTask')

# A file and a directory share the same object type and mask. Keep both
# meanings visible. Use signed 32-bit bits to avoid an overflowing PS2 cast.
$script:FileAccessBits = @(
    @(0x1,'ReadData/ListDirectory'), @(0x2,'WriteData/AddFile'),
    @(0x4,'AppendData/AddSubdirectory'), @(0x8,'ReadEA'), @(0x10,'WriteEA'),
    @(0x20,'Execute/Traverse'), @(0x40,'DeleteChild'), @(0x80,'ReadAttributes'),
    @(0x100,'WriteAttributes'), @(0x10000,'DELETE'), @(0x20000,'READ_CONTROL'),
    @(0x40000,'WRITE_DAC'), @(0x80000,'WRITE_OWNER'), @(0x100000,'SYNCHRONIZE'),
    @(0x1000000,'ACCESS_SYSTEM_SECURITY'), @(0x2000000,'MAXIMUM_ALLOWED'),
    @(0x10000000,'GENERIC_ALL'), @(0x20000000,'GENERIC_EXECUTE'),
    @(0x40000000,'GENERIC_WRITE'), @([int]::MinValue,'GENERIC_READ')
)
function Get-FileAccessRights([string]$Mask) {
    $remaining = [Convert]::ToInt32($Mask.Substring(2),16)
    if (!$remaining) { return 'No access bits set' }
    $rights = @()
    foreach ($bit in $script:FileAccessBits) {
        if ($remaining -band $bit[0]) {
            $rights += $bit[1]
            $remaining = $remaining -bxor $bit[0]
            if (!$remaining) { break }
        }
    }
    if ($remaining) { $rights += ('Unknown bits 0x{0:X}' -f $remaining) }
    return $rights -join ', '
}

function Get-FileAuditEvent($Id,$Version,$Fields,$System,$Ns) {
    $result = New-Row @{
        Category='FileAudit'; Schema='UnsupportedSchema'; PayloadIssue=''
        Summary=('Security event ' + $Id + ' object audit candidate')
        AuditOutcome='Unknown'; AuditTask=''
    }
    $hasMask = @('4656','4663') -contains $Id
    if (!$hasMask -and $Id -ne '4660' -and $Id -ne '4670') { return $null }
    if ($Version -cne '0' -and !($hasMask -and $Version -ceq '1')) {
        $result.PayloadIssue = 'Missing or unsupported event version'
        return $result
    }

    $issues = @()
    $required = @('SubjectUserSid','SubjectUserName','SubjectDomainName','SubjectLogonId',
        'HandleId','ProcessId','ProcessName')
    if ($Id -eq '4660') {
        # This schema has neither a name nor a type, even for file deletions.
        if ($Fields.ContainsKey('ObjectName') -or $Fields.ContainsKey('ObjectType')) {
            $issues += 'Unexpected ObjectName or ObjectType on unnamed deletion'
        }
    } else {
        $required += @('ObjectType','ObjectName')
        if ($hasMask) { $required += 'AccessMask' }
        else { $required += @('OldSd','NewSd') }
    }
    foreach ($name in $required) {
        $value = [string]$Fields[$name]
        if (!$value.Trim() -or $value.Trim() -eq '-') {
            $issues += 'Missing or unusable ' + $name
        } elseif ($name -eq 'SubjectUserSid') {
            $sid = $value -as [System.Security.Principal.SecurityIdentifier]
            if ($null -eq $sid -or $sid.Value -cne $value -or $value -eq 'S-1-0-0') {
                $issues += 'Invalid SubjectUserSid'
            }
        } elseif (@('SubjectLogonId','ProcessId','HandleId') -contains $name) {
            if ($value -notmatch '\A0x[0-9a-f]{1,16}\z') { $issues += 'Invalid ' + $name }
        } elseif ($name -eq 'ObjectType' -and $value -cne 'File') {
            $issues += 'ObjectType is outside file auditing'
        } elseif ($name -eq 'AccessMask' -and ($value -notmatch '\A0x[0-9a-f]{1,8}\z' -or
            ($Id -eq '4663' -and $value -match '\A0x0+\z'))) {
            # A zero mask gives no supported right to identify as used.
            $issues += 'Invalid or unusable AccessMask'
        }
    }

    # Preserve a supplied Task as metadata. The ID alone cannot identify
    # removable storage or attribute a read or write to a specific device.
    $tasks = $System.SelectNodes('e:Task',$Ns)
    if ($tasks.Count) {
        if ($tasks.Count -ne 1 -or $tasks.Item(0).SelectSingleNode('*') -or
            $tasks.Item(0).get_InnerText() -notmatch '\A[0-9]{1,5}\z' -or [int]$tasks.Item(0).get_InnerText() -gt 65535) {
            $issues += 'Invalid or ambiguous Task'
        } else { $result.AuditTask = $tasks.Item(0).get_InnerText() }
    }
    $outcome = Get-AuditKeywordOutcome $System $Ns
    if ($outcome -eq 'Invalid' -or ($outcome -eq 'Failure' -and $Id -ne '4656')) {
        $issues += 'Invalid or conflicting audit Keywords'
    } elseif ($outcome -eq 'Success' -or $outcome -eq 'Failure') {
        $result.AuditOutcome = $outcome
    }
    if ($issues.Count) {
        $result.PayloadIssue = $issues -join '. '
        return $result
    }
    $result.Schema = 'DocumentedFields'
    switch ($Id) {
        '4656' {
            $result.Summary = 'File handle requested (outcome unknown)'
            if ($outcome -eq 'Success') { $result.Summary = 'File handle request succeeded. Rights use unconfirmed.' }
            if ($outcome -eq 'Failure') { $result.Summary = 'File handle request failed' }
        }
        '4663' { $result.Summary = 'File access rights used' }
        '4660' { $result.Summary = 'Object deleted. Windows omitted its name and type.' }
        '4670' { $result.Summary = 'File permissions changed' }
    }
    return $result
}

function Set-FileAuditDetails($Values,$Fields,$FileEvent) {
    foreach ($key in $script:FileColumns) { $Values[$key] = '' }
    if ($Values.Category -ne 'FileAudit') { return }
    # Retain an unambiguous path for filtering even if another field failed.
    # A missing or duplicate name stays blank. Never fill it from the process.
    if ($Values.EventId -ne '4660') {
        $Values.ObjectName = [string]$Fields['ObjectName']
        $Values.ObjectType = [string]$Fields['ObjectType']
    }
    if ($Values.Schema -ne 'DocumentedFields') {
        $Values.Summary = 'Security event ' + $Values.EventId + ' object audit candidate'
        return
    }
    foreach ($key in @('HandleId','ProcessId','ProcessName')) { $Values[$key] = [string]$Fields[$key] }
    $Values.AuditTask = $FileEvent.AuditTask
    $Values.AuditOutcome = $FileEvent.AuditOutcome
    if (@('4656','4663') -contains $Values.EventId) {
        $Values.AccessMask = [string]$Fields['AccessMask']
        $Values.AccessRights = Get-FileAccessRights $Values.AccessMask
    }
}
