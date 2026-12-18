# V0.5 exports only selected fields. The complete original XML remains in the
# acquired source, including command arguments, script text and value data.
$script:ActivityColumns = @('ActivityObject','ActivityDetail','ActivityOutcome','PayloadHandling')
$script:StartupKeyPattern = '\A\\REGISTRY\\(?:MACHINE|USER\\S-1-[0-9-]+)\\SOFTWARE\\(?:WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\Run(?:Once)?\z'
$script:ActivityChannelColumns = @('SystemRecords','ApplicationRecords','DefenderRecords','PowerShellRecords')
$script:ActivityIds = @{}
foreach ($code in @('4688','4697','4698','4699','4700','4701','4702','7045','1033','1034','1035','11707','11708','11724',
        '19','20','4104','4657','4946','4947','4948','1116','1117','5007','1074','41','6008','1000','1001','7','11',
        '51','55','98','129','153','157','219')) { $script:ActivityIds[$code] = $true }

function Get-SoftwareEvent($Id,$Version,$Fields,$System,$Ns,$Provider,$Channel,$Scope,$Computer,$StartupSeen) {
    $result = New-Row @{
        Category=''; Summary=''; Schema='DocumentedFields'; PayloadIssue=''; SubjectPath=''
        ActivityObject=''; ActivityDetail=''; ActivityOutcome=''
    }
    $required = @()
    $issues = @()
    $versions = @('0')
    $startup = $false
    $fromRoot = ''
    $toRoot = ''
    if ($Provider -ceq 'Service Control Manager' -and $Channel -ceq 'System' -and $Id -eq '7045') {
        $result.Category = 'ServiceInstall'
        $result.Summary = 'Service installation candidate'
        $result.Schema = 'BuildValidationRequired'
        $required = @('ServiceName','ImagePath','ServiceType','StartType')
    } elseif ($Provider -ceq 'MsiInstaller' -and $Channel -ceq 'Application' -and
        @('1033','1034','1035','11707','11708','11724') -contains $Id) {
        $result.Category = 'Installer'
        $result.Schema = 'BuildValidationRequired'
        $result.Summary = switch ($Id) {
            '1033' { 'Windows Installer installation record' }
            '1034' { 'Windows Installer removal record' }
            '1035' { 'Windows Installer reconfiguration record' }
            '11707' { 'Windows Installer installation success candidate' }
            '11708' { 'Windows Installer installation failure candidate' }
            '11724' { 'Windows Installer removal success candidate' }
        }
    } elseif ($Provider -ceq 'Microsoft-Windows-WindowsUpdateClient' -and $Channel -ceq 'System' -and
        @('19','20') -contains $Id) {
        $result.Category = 'WindowsUpdate'
        $result.Summary = 'Windows Update installation record'
        $versions += '1'
        $required = @('updateTitle','updateGuid','updateRevisionNumber')
        if ($Version -ceq '1') { $required += 'serviceGuid' }
        if ($Id -eq '20') { $required += 'errorCode' }
    } elseif ($Provider -ceq 'Microsoft-Windows-PowerShell' -and
        $Channel -ceq 'Microsoft-Windows-PowerShell/Operational' -and $Id -eq '4104') {
        $result.Category = 'ScriptMetadata'
        $result.Summary = 'PowerShell script block recorded'
        $versions = @('1')
        $required = @('MessageNumber','MessageTotal','ScriptBlockId','ScriptBlockText')
    } elseif ($Provider -ceq 'Microsoft-Windows-Security-Auditing' -and $Channel -ceq 'Security' -and $Id -eq '4657') {
        $key = [string]$Fields['ObjectName']
        $startup = $StartupSeen
        # A direct reference to an approved folder is a lead. Do not interpret
        # arbitrary command strings, environment variables or registry blobs.
        if ($Scope -and $key -match '\A\\REGISTRY\\(?:MACHINE|USER)\\') {
            $fromRoot = Find-FileRoot $Scope $Computer $Fields['OldValue']
            $toRoot = Find-FileRoot $Scope $Computer $Fields['NewValue']
        }
        if (!$startup -and !$fromRoot -and !$toRoot) { return $null }
        if ($Fields['ProcessName'] -match '[\p{Cc}"<>|?*/]|\.(?:exe|com|scr)\s') { $issues += 'Invalid registry process image' }
        $result.Category = 'RegistryChange'
        $result.Summary = 'Registry value referencing an approved folder'
        if ($startup) { $result.Summary = 'Startup registry value change' }
        $required = @('ObjectName','ObjectValueName','OperationType','ProcessName','ProcessId','HandleId',
            'SubjectUserSid','SubjectUserName','SubjectDomainName','SubjectLogonId')
    } else { return $null }

    if ($versions -cnotcontains $Version) { $issues += 'Missing or unsupported event version' }
    foreach ($name in $required) {
        $value = [string]$Fields[$name]
        if (!$value.Trim() -or $value.Trim() -eq '-') { $issues += ('Missing or unusable ' + $name) }
        elseif (@('ScriptBlockId','updateGuid','serviceGuid') -contains $name) {
            $guid = $value -as [Guid]
            if (!$guid -or $guid -eq [Guid]::Empty -or
                ($value -ne $guid.ToString('B') -and $value -ne $guid.ToString('D'))) { $issues += ('Invalid ' + $name) }
        } elseif (@('MessageNumber','MessageTotal','updateRevisionNumber') -contains $name) {
            if ($value -cnotmatch '\A[0-9]{1,10}\z' -or [long]$value -gt [uint32]::MaxValue) { $issues += ('Invalid ' + $name) }
        } elseif (@('ProcessId','SubjectLogonId','HandleId') -contains $name -and $value -notmatch '\A0x[0-9a-f]{1,16}\z') {
            $issues += ('Invalid ' + $name)
        } elseif ($name -eq 'SubjectUserSid') {
            $sid = $value -as [Security.Principal.SecurityIdentifier]
            if (!$sid -or $sid.Value -cne $value -or $value -eq 'S-1-0-0') { $issues += 'Invalid subject SID' }
        } elseif ($name -eq 'errorCode' -and $value -notmatch '\A(?:0x[0-9a-f]{1,8}|[0-9]{1,10})\z') {
            $issues += 'Invalid update error code'
        }
    }
    if (!$issues.Count) {
        switch ($result.Category) {
            'ServiceInstall' {
                $result.ActivityObject = $Fields['ServiceName']
                $image = Get-SafeServiceImage $Fields['ImagePath']
                if (!$image) { $image = 'Image withheld' }
                $account = [string]$Fields['AccountName']
                if (!$account.Trim()) { $account = 'Unavailable' }
                $result.ActivityDetail = $image + ' | service account ' + $account
                $result.ActivityOutcome = 'Check Security 4697 for the installer account'
            }
            'Installer' {
                $items = $System.get_OwnerDocument().SelectNodes('/e:Event/e:EventData/e:Data',$Ns)
                if (!$items.Count -or $items.Item(0).SelectSingleNode('*') -or !$items.Item(0).get_InnerText().Trim()) {
                    $issues += 'Missing Installer insertion data'
                } elseif ($Id -like '103?') {
                    # These are documented insertion positions. Other MSI
                    # messages are localized and can contain private arguments.
                    if ($items.Count -lt 4 -or $items.Count -gt 5 -or
                        $System.get_OwnerDocument().SelectSingleNode('/e:Event/e:EventData/e:Data[@Name or *]',$Ns) -or
                        !$items.Item(1).get_InnerText().Trim() -or $items.Item(2).get_InnerText() -notmatch '\A[0-9]{1,5}\z' -or
                        $items.Item(3).get_InnerText() -notmatch '\A[0-9]{1,10}\z') { $issues += 'Unexpected Installer insertion data' }
                    else {
                        $result.ActivityObject = $items.Item(0).get_InnerText()
                        $result.ActivityDetail = 'Product version ' + $items.Item(1).get_InnerText()
                        $result.ActivityOutcome = 'Recorded status ' + $items.Item(3).get_InnerText()
                    }
                } else { $result.ActivityDetail = 'Check product details in the preserved record' }
            }
            'WindowsUpdate' {
                $result.ActivityObject = $Fields['updateTitle']
                $result.ActivityDetail = 'Update ' + $Fields['updateGuid'] + ' | revision ' + $Fields['updateRevisionNumber']
                $result.ActivityOutcome = 'Installation success recorded'
                if ($Id -eq '20') { $result.ActivityOutcome = 'Installation failure recorded | ' + $Fields['errorCode'] }
            }
            'ScriptMetadata' {
                if ([long]$Fields['MessageNumber'] -lt 1 -or [long]$Fields['MessageNumber'] -gt [long]$Fields['MessageTotal']) {
                    $issues += 'Invalid script fragment sequence'
                } else {
                    $result.ActivityObject = 'Block ' + $Fields['ScriptBlockId']
                    $result.ActivityDetail = 'Fragment ' + $Fields['MessageNumber'] + ' of ' + $Fields['MessageTotal']
                    $result.ActivityOutcome = 'Script text withheld. Execution outcome unknown.'
                }
            }
            'RegistryChange' {
                foreach ($field in @('OldValue','NewValue','OldValueType','NewValueType')) {
                    if ($null -eq $Fields[$field]) { $issues += ('Missing ' + $field) }
                }
                if (@('Failure','Invalid','Unknown') -contains (Get-AuditKeywordOutcome $System $Ns)) { $issues += 'Conflicting audit outcome' }
                if ($Fields['OperationType'] -notmatch '\A%%[0-9]{1,6}\z') { $issues += 'Unrecognized operation code' }
                $result.SubjectPath = 'EventData'
                $result.ActivityObject = $key + ' | ' + $Fields['ObjectValueName']
                $result.ActivityDetail = $Fields['ProcessName'] + ' | PID ' + $Fields['ProcessId']
                $result.ActivityOutcome = 'Operation ' + $Fields['OperationType'] + '. Check restricted value data.'
                if ($fromRoot) { $result.ActivityOutcome += ' Previous data references approved scope.' }
                if ($toRoot) { $result.ActivityOutcome += ' New data references approved scope.' }
            }
        }
    }
    if ($issues.Count) {
        $result.Schema = 'UnsupportedSchema'
        $result.PayloadIssue = $issues -join '. '
    }
    return $result
}
