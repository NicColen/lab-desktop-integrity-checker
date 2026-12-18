# Reliability records are context. A publisher SID, a display name in a
# shutdown request or a process owner cannot identify a human initiator.
# Payload layouts vary across classic and manifest-based event providers.
function Get-ReliabilityEvent($Id,$Version,$Fields,$System,$Ns,$Provider,$Channel) {
    $category = ''
    $summary = ''
    $versions = @('0')
    $object = ''
    $detail = ''
    $outcome = ''
    if ($Channel -ceq 'System') {
        if ($Provider -eq 'User32' -and $Id -eq '1074') {
            $category = 'PowerHistory'
            $summary = 'Shutdown or restart requested'
            $outcome = 'Completion unconfirmed'
        } elseif ($Provider -eq 'Microsoft-Windows-Kernel-Power' -and $Id -eq '41') {
            $category = 'PowerHistory'
            $summary = 'Startup after an unclean shutdown'
            $versions = @('1','2','3','4','5','6','7','8','9','10')
            $outcome = 'Cause unresolved'
        } elseif ($Provider -eq 'EventLog' -and $Id -eq '6008') {
            $category = 'PowerHistory'
            $summary = 'Previous shutdown reported as unexpected'
            $outcome = 'Cause unresolved'
        } elseif ($Provider -eq 'Microsoft-Windows-WER-SystemErrorReporting' -and $Id -eq '1001') {
            $category = 'PowerHistory'
            $versions = @('0','1')
            $summary = 'Windows reported a bug check after restart'
        } elseif ($Provider -eq 'Microsoft-Windows-Kernel-PnP' -and $Id -eq '219') {
            $category = 'DriverHealth'
            $summary = 'Driver load warning'
            $outcome = 'Check for a later successful device start'
        } elseif ($Provider -eq 'disk' -and @('7','11','51','153','157') -contains $Id) {
            $category = 'StorageHealth'
            $summary = switch ($Id) {
                '7'   { 'Disk media error candidate' }
                '11'  { 'Disk controller error candidate' }
                '51'  { 'Disk input or output warning' }
                '153' { 'Disk operation retried' }
                '157' { 'Unexpected disk removal reported' }
            }
        } elseif (@('Ntfs','Microsoft-Windows-Ntfs') -contains $Provider -and @('55','98') -contains $Id) {
            $category = 'StorageHealth'
            $summary = 'NTFS volume warning or error'
            $versions = @('0','1')
        } elseif ($Id -eq '129' -and
            @('storahci','stornvme','storvsc','iaStorA','iaStorAV','iaStorAVC','iaStorAC') -contains $Provider) {
            $category = 'StorageHealth'
            $summary = 'Storage adapter reset candidate'
        }
    } elseif ($Channel -ceq 'Application') {
        if ($Provider -eq 'Application Error' -and $Id -eq '1000') {
            $category = 'ApplicationFailure'
            $summary = 'Application crash reported'
        } elseif ($Provider -eq 'Windows Error Reporting' -and $Id -eq '1001') {
            $category = 'ApplicationFailure'
            $summary = 'Windows error report recorded'
            $outcome = 'Check for a corresponding application or system failure'
        }
    }
    if (!$category) { return $null }

    $issues = @()
    if ($versions -cnotcontains $Version) { $issues += 'Missing or unsupported event version' }
    $levels = $System.SelectNodes('e:Level',$Ns)
    $level = ''
    if ($levels.Count -eq 1 -and !$levels.Item(0).SelectSingleNode('*')) { $level = $levels.Item(0).get_InnerText() }
    if ($category -eq 'StorageHealth' -or $category -eq 'DriverHealth') {
        # NTFS 98 also has informational variants, including healthy volumes.
        if (@('4','5') -contains $level) { return $null }
        if (@('1','2','3') -notcontains $level) { $issues += 'Missing or invalid warning or error level' }
        $detail = 'Recorded level ' + $level
        $object = $Provider
        if ($category -eq 'StorageHealth') { $outcome = 'Impact on test files unconfirmed' }
    } elseif ($levels.Count -and $level -cnotmatch '\A[0-5]\z') {
        $issues += 'Invalid or ambiguous level'
    }
    $doc = $System.get_OwnerDocument()
    $nodes = $doc.SelectNodes('/e:Event/e:EventData/e:Data',$Ns)
    if ($doc.SelectNodes('/e:Event/e:EventData',$Ns).Count -ne 1 -or
        $doc.SelectSingleNode('/e:Event/e:UserData | /e:Event/e:EventData/e:Data/*',$Ns) -or !$nodes.Count) {
        $issues += 'Missing, nested or ambiguous reliability payload'
    }
    foreach ($key in $Fields.Keys) {
        if ($null -eq $Fields[$key]) { $issues += 'Ambiguous named field'; break }
    }
    if (!$issues.Count) {
        if ($Id -eq '1074') {
            # Never interpret localized type/reason strings or expose comments,
            # the user name or a command line. Preserve only the numeric reason.
            $reason = [string]$Fields['param4']
            if ($reason -notmatch '\A0x[0-9a-f]{1,8}\z' -or
                !([string]$Fields['param1']).Trim() -or !([string]$Fields['param5']).Trim()) {
                $issues += 'Missing process, type or valid shutdown reason code'
            } else {
                $detail = 'Reason code ' + $reason
                if ([Convert]::ToInt32($reason.Substring(2),16) -band [int]::MinValue) {
                    $detail += ' (planned flag set)'
                }
            }
        } elseif ($Id -eq '41') {
            $code = [string]$Fields['BugcheckCode']
            if ($code -cnotmatch '\A[0-9]{1,10}\z' -or [long]$code -gt [uint32]::MaxValue) {
                $issues += 'Missing or invalid decimal BugcheckCode'
            } else {
                $detail = 'Bug check code ' + $code + ' (decimal)'
            }
        } elseif ($Id -eq '6008') {
            # The original shutdown time and date are locale-dependent strings.
            if ($nodes.Count -lt 2 -or $nodes.Item(0).GetAttribute('Name') -or $nodes.Item(1).GetAttribute('Name') -or
                !$nodes.Item(0).get_InnerText().Trim() -or !$nodes.Item(1).get_InnerText().Trim()) {
                $issues += 'Missing positional shutdown time or date'
            } else { $detail = 'Review the original local time and date in the preserved event' }
        } elseif ($Id -eq '1000') {
            # Older records may use positional data. Accept only an image
            # basename and an exception code, never a full path or dump text.
            $image = [string]$Fields['AppName']
            $exception = [string]$Fields['ExceptionCode']
            if (!$Fields.Count -and $nodes.Count -ge 7) {
                $image = $nodes.Item(0).get_InnerText()
                $exception = $nodes.Item(6).get_InnerText()
            }
            if (($levels.Count -and $level -ne '2') -or !$image.Trim() -or
                $exception -notmatch '\A(?:0x)?[0-9a-f]{8}\z') {
                $issues += 'Unrecognized application error fields or level'
            } else {
                if ($image -match '\A[\p{L}\p{Nd} _().-]{1,140}\.(exe|com)\z') { $object = $image }
                $detail = 'Exception code ' + $exception
            }
        } elseif ($Id -eq '1001' -and $Channel -ceq 'Application') {
            $kind = [string]$Fields['EventName']
            if (!$Fields.Count -and $nodes.Count -ge 3) { $kind = $nodes.Item(2).get_InnerText() }
            if (!$kind.Trim()) { $issues += 'Missing Windows error report type' }
            elseif (@('APPCRASH','BEX','BEX64','AppHangB1','MoAppCrash','BlueScreen','LiveKernelEvent') -contains $kind) {
                $detail = 'Report type ' + $kind
            }
        } elseif ($Id -eq '1001') {
            $code = [string]$Fields['param1']
            if ($Version -ceq '1' -and ($null -eq $Fields['param2'] -or $null -eq $Fields['param3'])) {
                $issues += 'Incomplete version 1 bug check data'
            }
            if ($code -match '\A(0x[0-9a-f]{1,8})(?:\s|\z)') { $detail = 'Bug check code ' + $matches[1] }
            else { $issues += 'Unrecognized bug check code' }
        } elseif ($Id -eq '219') {
            $driver = [string]$Fields['FailureName']
            if ($driver -match '\A\\Driver\\[a-z0-9_.-]{1,120}\z') { $object = $driver }
            if (!([string]$Fields['DriverName']).Trim() -and !$driver.Trim()) {
                $issues += 'Missing driver context'
            }
        } else {
            $hasContext = $false
            foreach ($node in $nodes) { if ($node.get_InnerText().Trim()) { $hasContext = $true; break } }
            if (!$hasContext) { $issues += 'Empty storage context' }
        }
    }
    $schema = 'BuildValidationRequired'
    $issue = 'Confirm the reliability event layout on the source Windows build.'
    if ($issues.Count) {
        $schema = 'UnsupportedSchema'
        $issue = $issues -join '. '
        $summary = 'Unverified reliability event ' + $Id
        $object = ''; $detail = ''; $outcome = ''
    }
    New-Row @{
        Category=$category; Summary=$summary; Schema=$schema; PayloadIssue=$issue; SubjectPath=''
        ActivityObject=$object; ActivityDetail=$detail; ActivityOutcome=$outcome
    }
}
