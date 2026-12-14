# Security 6416 describes device registration. A user of the device cannot
# be inferred from the registration subject or a nearby logon.
$script:DeviceBaseFields = @('ClassId','VendorIds','CompatibleIds','LocationInformation')
$script:DeviceV1Fields = @('DeviceId','DeviceDescription','ClassName')
$script:DeviceColumns = $script:DeviceBaseFields + $script:DeviceV1Fields + @('DeviceClassHint')

function Get-DeviceEvent($Id,$Version,$Fields,$System,$Ns) {
    if ($Id -ne '6416') { return $null }
    $issues = @()
    if (@('0','1') -cnotcontains $Version) {
        $issues += 'Missing or unsupported event version'
    } else {
        $required = @('SubjectUserSid','SubjectUserName','SubjectDomainName','SubjectLogonId') + $script:DeviceBaseFields
        if ($Version -ceq '1') {
            $required += $script:DeviceV1Fields
        } else {
            foreach ($name in $script:DeviceV1Fields) {
                if ($Fields.ContainsKey($name)) { $issues += 'Unexpected version 1 field ' + $name }
            }
        }
        foreach ($name in $required) {
            $value = [string]$Fields[$name]
            # A present but empty list or location carries no identifying information.
            $optionalValue = @('VendorIds','CompatibleIds','LocationInformation') -contains $name
            if ($null -eq $Fields[$name] -or (!$optionalValue -and (!$value.Trim() -or $value.Trim() -eq '-'))) {
                $issues += 'Missing or unusable ' + $name
            } elseif ($name -eq 'SubjectUserSid') {
                $sid = $value -as [System.Security.Principal.SecurityIdentifier]
                if ($null -eq $sid -or $sid.Value -cne $value -or $value -eq 'S-1-0-0') {
                    $issues += 'Invalid SubjectUserSid'
                }
            } elseif ($name -eq 'SubjectLogonId' -and $value -notmatch '\A0x[0-9a-f]{1,16}\z') {
                $issues += 'Invalid SubjectLogonId'
            } elseif ($name -eq 'ClassId') {
                $guid = $value -as [Guid]
                if ($null -eq $guid -or $guid -eq [Guid]::Empty -or
                    ($value -ne $guid.ToString('B') -and $value -ne $guid.ToString('D'))) {
                    $issues += 'Invalid ClassId'
                }
            }
        }
        if (@('Failure','Invalid') -contains (Get-AuditKeywordOutcome $System $Ns)) {
            $issues += 'Invalid or conflicting audit outcome in Keywords'
        }
    }
    $schema = 'DocumentedFields'
    $summary = 'External device recognized. File transfer is unconfirmed.'
    if ($issues.Count) {
        $schema = 'UnsupportedSchema'
        $summary = 'Unverified device recognition candidate'
    }
    New-Row @{Category='DeviceRecognition'; Summary=$summary; Schema=$schema; PayloadIssue=($issues -join '. ')}
}

function Set-DeviceDetails($Values,$Fields) {
    foreach ($name in $script:DeviceColumns) { $Values[$name] = '' }
    if ($Values.Category -ne 'DeviceRecognition') { return }
    if ($Values.Schema -ne 'DocumentedFields') {
        # The envelope check can invalidate an otherwise complete payload.
        $Values.Summary = 'Unverified device recognition candidate'
        return
    }
    $Values.SubjectRole = 'Device registration account'
    $copy = $script:DeviceBaseFields
    if ($Values.Version -ceq '1') { $copy += $script:DeviceV1Fields }
    foreach ($name in $copy) { $Values[$name] = [string]$Fields[$name] }

    # Class GUIDs avoid relying on localized descriptions. Disk drives can
    # be fixed, and a USB peripheral need not be a storage device.
    $Values.DeviceClassHint = switch ($Values.ClassId.Trim('{}')) {
        '4d36e967-e325-11ce-bfc1-08002be10318' { 'Disk drive' }
        '4d36e978-e325-11ce-bfc1-08002be10318' { 'Serial or parallel port' }
        '745a17a0-74d3-11d0-b6fe-00a0c90f57da' { 'Human interface device' }
        'eec5ad98-8080-425f-922a-dabf3de3f69a' { 'Windows portable device' }
        '88bae032-5a81-49f0-bc3d-a4ff138216d6' { 'USB device' }
        default { 'Other device class' }
    }
    if ($Values.DeviceId -match '\AUSBSTOR\\\S' -or
        $Values.VendorIds -match '(?:\A|\s)USBSTOR\\\S' -or $Values.CompatibleIds -match '(?:\A|\s)USBSTOR\\\S') {
        $Values.DeviceClassHint += ' (USB storage identifier)'
    }
}
