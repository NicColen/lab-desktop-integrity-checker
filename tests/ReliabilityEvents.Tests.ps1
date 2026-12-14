# Synthetic reliability events. No actual logs or target system paths are used.
& {
    function New-ReliabilityXml($Provider,$Id,$Version,$Channel,$Data,[string]$Level='') {
        $xml = Event $Provider $Id $Version ('<EventData>' + $Data + '</EventData>')
        $xml = $xml.Replace('<Channel>Security</Channel>',('<Channel>' + $Channel + '</Channel>'))
        if ($Level) { $xml = $xml.Replace('</System>',('<Level>' + $Level + '</Level></System>')) }
        return $xml
    }
    $shutdown = '<Data Name="param1">C:\Lab\private.exe /privateCommand</Data>' +
        '<Data Name="param4">0x80020003</Data><Data Name="param5">&#x91CD;&#x542F;</Data>' +
        '<Data Name="param6">privateComment</Data><Data Name="param7">LAB\privateUser</Data>'
    $shutdownXml = New-ReliabilityXml 'User32' 1074 0 System $shutdown 4
    $subject = '<Data Name="SubjectUserSid">S-1-5-21-11-22-33-1101</Data>'
    $injected = $shutdownXml.Replace('</EventData>',($subject + '</EventData>')).Replace('</System>','<Security UserID="S-1-5-21-11-22-33-1101"/></System>')
    $row = Convert-EventXml $injected
    Assert ($row.Category -eq 'PowerHistory' -and $row.Schema -eq 'BuildValidationRequired' -and
        $row.ActivityDetail -match 'planned flag set' -and $row.ActivityOutcome -match 'unconfirmed' -and
        !$row.SubjectPath -and !$row.SubjectUserSid -and !$row.SubjectUserName -and
        ($row.ActivityDetail + $row.ActivityObject + $row.ActivityOutcome + $row.Summary) -notmatch 'private') '1074 local language and display names cannot assign an actor or establish completion'
    $row = Convert-EventXml $shutdownXml.Replace('0x80020003','0x500ff')
    Assert ($row.ActivityDetail -match '0x500ff' -and $row.ActivityDetail -notmatch 'planned') '1074 without a planned bit remains a restart or shutdown request'
    $power = New-ReliabilityXml 'Microsoft-Windows-Kernel-Power' 41 10 System '<Data Name="BugcheckCode">0</Data>' 1
    $row = Convert-EventXml $power
    Assert ($row.Category -eq 'PowerHistory' -and $row.ActivityDetail -match '0 \(decimal\)' -and
        $row.ActivityOutcome -eq 'Cause unresolved') 'power event 41 cannot identify who or what caused the interruption'
    $classic = New-ReliabilityXml EventLog 6008 0 System '<Data>01:44:33</Data><Data>2026&#x5e74;1&#x6708;2&#x65e5;</Data>' 2
    $row = Convert-EventXml $classic
    Assert ($row.Schema -eq 'BuildValidationRequired' -and $row.ActivityDetail -notmatch '01:44:33' -and
        $row.Summary -match 'unexpected') '6008 does not parse a localized event payload as the recorded UTC time'
    $crash = New-ReliabilityXml 'Application Error' 1000 0 Application '<Data Name="AppName">Lab.exe</Data><Data Name="ExceptionCode">c0000005</Data><Data Name="AppPath">privatePath</Data>' 2
    $row = Convert-EventXml $crash
    Assert ($row.Category -eq 'ApplicationFailure' -and $row.ActivityObject -eq 'Lab.exe' -and
        $row.ActivityDetail -match 'c0000005' -and $row.ActivityDetail -notmatch 'private') '1000 application crash keeps image basename and exception code'
    $legacy = New-ReliabilityXml 'Application Error' 1000 0 Application '<Data>C:\private\Lab.exe</Data><Data>v</Data><Data>t</Data><Data>m</Data><Data>v</Data><Data>t</Data><Data>80000003</Data>' 2
    $row = Convert-EventXml $legacy
    Assert (!$row.ActivityObject -and $row.ActivityDetail -match '80000003') 'legacy positional crash fields never expose full application paths'
    $wer = New-ReliabilityXml 'Windows Error Reporting' 1001 0 Application '<Data Name="EventName">APPCRASH</Data><Data Name="AttachedFiles">privateDump</Data>' 4
    $row = Convert-EventXml $wer
    Assert ($row.Category -eq 'ApplicationFailure' -and $row.ActivityDetail -match 'APPCRASH' -and
        $row.ActivityDetail -notmatch 'private' -and $row.ActivityOutcome -match 'corresponding') 'application 1001 is a report requiring corroboration'
    $bug = New-ReliabilityXml 'Microsoft-Windows-WER-SystemErrorReporting' 1001 0 System '<Data Name="param1">0x00000124 (privateParameters)</Data><Data Name="param2">privateDump</Data>' 2
    $row = Convert-EventXml $bug
    Assert ($row.Category -eq 'PowerHistory' -and $row.ActivityDetail -match '0x00000124' -and
        $row.ActivityDetail -notmatch 'private') 'system 1001 is separate and omits bug check parameters and dump locations'
    $bugV1 = $bug.Replace('<Version>0','<Version>1')
    $row = Convert-EventXml $bugV1.Replace('</EventData>','<Data Name="param3">privateReport</Data></EventData>')
    Assert ($row.Schema -eq 'BuildValidationRequired' -and $row.ActivityDetail -match '0x00000124' -and
        $row.ActivityDetail -notmatch 'private' -and (Convert-EventXml $bugV1).Schema -eq 'UnsupportedSchema') 'system 1001 version 1 needs all three parameters and withholds report text'
    $driver = New-ReliabilityXml 'Microsoft-Windows-Kernel-PnP' 219 0 System '<Data Name="FailureName">\Driver\WUDFRd</Data><Data Name="DriverName">privateInstance</Data>' 3
    $row = Convert-EventXml $driver
    Assert ($row.Category -eq 'DriverHealth' -and $row.ActivityObject -eq '\Driver\WUDFRd' -and
        $row.ActivityOutcome -match 'later successful') '219 driver warning can be transient and never exposes a device instance'
    foreach ($pair in @(@('disk',7),@('disk',11),@('Disk',51),@('disk',153),@('disk',157),
            @('storahci',129),@('stornvme',129),@('Ntfs',55),@('Microsoft-Windows-Ntfs',98))) {
        $storage = New-ReliabilityXml $pair[0] $pair[1] 0 System '<Data>privateVolume</Data>' 3
        $row = Convert-EventXml $storage
        Assert ($row.Category -eq 'StorageHealth' -and $row.Schema -eq 'BuildValidationRequired' -and
            $row.ActivityObject -eq $pair[0] -and $row.ActivityDetail -notmatch 'private' -and
            $row.ActivityOutcome -match 'unconfirmed') ('storage health candidate ' + $pair[0] + ' ' + $pair[1])
    }
    foreach ($bad in @(
        $shutdownXml.Replace('<Version>0','<Version>99')
        $shutdownXml.Replace('0x80020003','invalid')
        $power.Replace('BugcheckCode','Other')
        $power.Replace('<Version>10','<Version>0')
        $power.Replace('>0</Data>','>4294967296</Data>')
        $power.Replace('</EventData>','<Data Name="BugcheckCode">1</Data></EventData>')
        $classic.Replace('<Data>01:44:33</Data>','')
        $crash.Replace('c0000005','privateText')
        $driver.Replace('<Level>3</Level>','')
        $storage.Replace('privateVolume','')
        $storage.Replace('</System>','<Level>3</Level></System>')
    )) {
        $row = Convert-EventXml $bad
        Assert ($row.Schema -eq 'UnsupportedSchema' -and $row.PayloadIssue -and !$row.SubjectPath -and
            !$row.ActivityObject -and !$row.ActivityDetail) ('malformed reliability candidate withheld for ' + $row.EventId)
    }
    foreach ($wrong in @(
        $storage.Replace('<Level>3','<Level>4')
        $power.Replace('Microsoft-Windows-Kernel-Power','Other')
        $driver.Replace('Microsoft-Windows-Kernel-PnP','Other')
        $wer.Replace('>Application<','>System<')
        $bug.Replace('>System<','>Application<')
        $shutdownXml.Replace('>System<','>Security<')
        (New-ReliabilityXml 'disk' 129 0 System '<Data>unrelated</Data>' 3)
    )) {
        Assert ((Convert-EventXml $wrong).Category -eq 'Unrelated') 'ignore healthy NTFS or unrelated provider, channel and ID combinations'
    }
}
