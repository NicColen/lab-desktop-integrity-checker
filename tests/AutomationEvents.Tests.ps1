# Synthetic records only. The marker strings must stay outside display fields.
$autoProvider = 'Microsoft-Windows-Security-Auditing'
$autoSubject = '<Data Name="SubjectUserSid">S-1-5-21-11-22-33-1101</Data>' +
    '<Data Name="SubjectUserName">&#x5B9E;&#x9A8C;</Data><Data Name="SubjectDomainName">LAB-SYNTHETIC</Data>' +
    '<Data Name="SubjectLogonId">0x321</Data>'
$autoSuccess = '<Keywords>0x8020000000000000</Keywords></System>'
$autoProcess = '<Data Name="NewProcessId">0x122</Data><Data Name="NewProcessName">D:\Test Kit\Runner.exe</Data>' +
    '<Data Name="TokenElevationType">%%1938</Data><Data Name="ProcessId">0x234</Data>'
$autoCmd = '<Data Name="CommandLine">PROCESS-SECRET</Data>'
$autoTarget = '<Data Name="TargetUserSid">S-1-5-21-44-55-66-1101</Data><Data Name="TargetUserName">Other</Data>' +
    '<Data Name="TargetDomainName">LAB</Data><Data Name="TargetLogonId">0x15</Data>' +
    '<Data Name="MandatoryLabel">S-1-16-8192</Data><Data Name="ParentProcessName">C:\Lab\Shell.exe</Data>'
$autoProcessXml = (Event $autoProvider 4688 2 ('<EventData>' + $autoSubject + $autoProcess + $autoCmd + $autoTarget + '</EventData>')).Replace('</System>',$autoSuccess)
foreach ($autoVersion in @('0','1','2')) {
    $autoPayload = $autoSubject + $autoProcess
    if ($autoVersion -ne '0') { $autoPayload += $autoCmd }
    if ($autoVersion -eq '2') { $autoPayload += $autoTarget }
    $autoXml = Event $autoProvider 4688 $autoVersion ('<EventData>' + $autoPayload + '</EventData>')
    $autoRow = Convert-EventXml $autoXml
    Assert ($autoRow.Category -eq 'ProcessCreation' -and $autoRow.Schema -eq 'DocumentedFields' -and
        $autoRow.ActivityObject -ceq 'D:\Test Kit\Runner.exe' -and $autoRow.ActivityDetail -match 'PID 0x122' -and
        $autoRow.ActivityDetail -match 'Creator PID 0x234' -and $autoRow.SubjectUserSid -ceq 'S-1-5-21-11-22-33-1101' -and
        $autoRow.ActivityDetail -notmatch 'SECRET') ('4688 v' + $autoVersion + ' records the creator and image while withholding command arguments')
}
$autoRow = Convert-EventXml $autoProcessXml
Assert ($autoRow.ActivityDetail.Contains('C:\Lab\Shell.exe') -and $autoRow.ActivityOutcome -eq 'Success audit' -and
    $autoRow.SubjectUserName.Length -eq 2 -and $autoRow.SubjectLogonId -eq '0x321') '4688 v2 keeps the creating process and Chinese creator separate from target token'
$autoNullTarget = $autoProcessXml.Replace('S-1-5-21-44-55-66-1101','S-1-0-0').Replace('>Other<','>-<').Replace('>LAB<','>-<').Replace('0x15','0x0').Replace($autoCmd,'<Data Name="CommandLine"/>')
Assert ((Convert-EventXml $autoNullTarget).Schema -eq 'DocumentedFields') '4688 v2 can have a null target SID and no command line'
Assert ((Convert-EventXml $autoProcessXml.Replace($autoSubject,'')).Schema -eq 'UnsupportedSchema') '4688 target token cannot replace a missing creator'

$autoImage = '&quot;C:\Program Files\Lab\Monitor.exe&quot; --value SERVICE-SECRET'
$autoService = '<Data Name="ServiceName">Monitor</Data><Data Name="ServiceFileName">' + $autoImage +
    '</Data><Data Name="ServiceType">0x10</Data><Data Name="ServiceStartType">2</Data>' +
    '<Data Name="ServiceAccount">LAB\RunAs</Data>'
$autoServiceXml = (Event $autoProvider 4697 0 ('<EventData>' + $autoSubject + $autoService + '</EventData>')).Replace('</System>',$autoSuccess)
$autoRow = Convert-EventXml $autoServiceXml
Assert ($autoRow.Category -eq 'ServiceInstall' -and $autoRow.Schema -eq 'DocumentedFields' -and
    $autoRow.ActivityObject -eq 'Monitor' -and $autoRow.ActivityDetail.Contains('C:\Program Files\Lab\Monitor.exe') -and
    $autoRow.ActivityDetail.Contains('Configured service account LAB\RunAs') -and
    $autoRow.SubjectUserSid -ceq 'S-1-5-21-11-22-33-1101' -and $autoRow.ActivityDetail -notmatch 'SECRET|--value') '4697 displays the image and configured account without service arguments'
$autoRow = Convert-EventXml $autoServiceXml.Replace($autoSubject,'')
Assert ($autoRow.Schema -eq 'UnsupportedSchema' -and !$autoRow.SubjectUserSid -and !$autoRow.SubjectPath) 'a configured service account cannot replace the installer subject'
$autoRow = Convert-EventXml $autoServiceXml.Replace($autoImage,'C:\Program Files\Lab\Monitor.exe --value SERVICE-SECRET')
Assert ($autoRow.ActivityDetail.Contains('Image withheld') -and $autoRow.ActivityDetail -notmatch 'Program|SECRET|Monitor.exe') 'ambiguous unquoted service image with spaces is withheld'
$autoRow = Convert-EventXml $autoServiceXml.Replace($autoImage,'&quot;C:\Lab\Monitor.exe --value SERVICE-SECRET.exe&quot;')
Assert ($autoRow.ActivityDetail.Contains('Image withheld') -and $autoRow.ActivityDetail -notmatch 'SECRET') 'a quoted command with an embedded executable boundary is withheld'
$autoRow = Convert-EventXml $autoServiceXml.Replace($autoImage,'%windir%\System32\service.exe -k SERVICE-SECRET')
Assert ($autoRow.ActivityDetail.Contains('%windir%\System32\service.exe') -and $autoRow.ActivityDetail -notmatch 'SECRET|-k') 'a simple service executable token stays unexpanded and arguments are omitted'
$autoDriver = $autoServiceXml.Replace($autoImage,'\SystemRoot\system32\drivers\lab.sys').Replace('0x10','0x1').Replace('<Data Name="ServiceAccount">LAB\RunAs</Data>','')
$autoRow = Convert-EventXml $autoDriver
Assert ($autoRow.Schema -eq 'DocumentedFields' -and $autoRow.ActivityDetail.Contains('drivers\lab.sys') -and
    $autoRow.ActivityDetail -notmatch 'Configured service account') '4697 driver may lack a service account'

$autoClient = '<Data Name="ClientProcessStartKey">5066549580796854</Data><Data Name="ClientProcessId">3932</Data>' +
    '<Data Name="ParentProcessId">5304</Data>'
$autoServiceV1Xml = (Event $autoProvider 4697 1 ('<EventData>' + $autoSubject + $autoService + $autoClient + '</EventData>')).Replace('</System>',$autoSuccess)
$autoRow = Convert-EventXml $autoServiceV1Xml
Assert ($autoRow.Category -eq 'ServiceInstall' -and $autoRow.Schema -eq 'DocumentedFields' -and
    $autoRow.ActivityObject -eq 'Monitor' -and $autoRow.ActivityDetail.Contains('Client PID 3932. Parent PID 5304') -and
    $autoRow.SubjectUserSid -ceq 'S-1-5-21-11-22-33-1101' -and $autoRow.ActivityDetail -notmatch 'SECRET|--value' -and
    !$autoRow.PayloadXml) '4697 v1 uses the installed provider template with client and parent IDs and no task-specific RPC fields'

$autoTaskName = '<Data Name="TaskName">\Lab\Analyse</Data>'
$autoTaskV1 = $autoClient + '<Data Name="RpcCallClientLocality">0</Data><Data Name="FQDN">LabClient</Data>'
$autoVerbs = @{'4698'='created';'4699'='deleted';'4700'='enabled';'4701'='disabled';'4702'='updated'}
foreach ($autoId in @('4698','4699','4700','4701','4702')) {
    $autoContentField = 'TaskContent'
    if ($autoId -eq '4702') { $autoContentField = 'TaskContentNew' }
    $autoContent = '<Data Name="' + $autoContentField + '">&lt;Task&gt;TASK-SECRET&lt;/Task&gt;</Data>'
    foreach ($autoVersion in @('0','1')) {
        $autoPayload = $autoSubject + $autoTaskName + $autoContent
        if ($autoVersion -eq '1') { $autoPayload += $autoTaskV1 }
        $autoXml = (Event $autoProvider $autoId $autoVersion ('<EventData>' + $autoPayload + '</EventData>')).Replace('</System>',$autoSuccess)
        if ($autoId -eq '4698' -and $autoVersion -eq '1') { $autoTaskXml = $autoXml }
        $autoRow = Convert-EventXml $autoXml
        Assert ($autoRow.Category -eq 'ScheduledTask' -and $autoRow.Schema -eq 'DocumentedFields' -and
            $autoRow.ActivityObject -ceq '\Lab\Analyse' -and $autoRow.Summary.Contains($autoVerbs[$autoId]) -and
            $autoRow.ActivityDetail -notmatch 'SECRET' -and $autoRow.SubjectPath -eq 'EventData' -and
            ($autoVersion -eq '0' -or $autoRow.ActivityDetail.Contains('Client PID 3932. Parent PID 5304'))) ($autoId + ' v' + $autoVersion + ' identifies the task operation and withholds task content')
    }
}
foreach ($autoBad in @(
    $autoProcessXml.Replace('0x122','122'),
    $autoProcessXml.Replace('Runner.exe','Runner.exe --value PROCESS-SECRET'),
    $autoProcessXml.Replace('Shell.exe','Shell.exe --value PROCESS-SECRET'),
    $autoProcessXml.Replace('%%1938','invalid'),
    $autoProcessXml.Replace('S-1-16-8192','-'),
    $autoProcessXml.Replace('S-1-5-21-44-55-66-1101','invalid'),
    $autoServiceXml.Replace('0x10','text'),
    $autoServiceXml.Replace('LAB\RunAs','-'),
    $autoServiceXml.Replace('>2</Data>','>77</Data>'),
    $autoServiceXml.Replace('0x8020','0x8010'),
    $autoServiceV1Xml.Replace('ClientProcessStartKey','OtherKey'),
    $autoServiceV1Xml.Replace('3932','-1'),
    $autoServiceV1Xml.Replace('5304','4294967296'),
    $autoServiceV1Xml.Replace($autoSubject,''),
    $autoTaskXml.Replace('S-1-5-21-11-22-33-1101','S-1-0-0'),
    $autoTaskXml.Replace('0x321','-'),
    $autoTaskXml.Replace($autoTaskV1,''),
    $autoTaskXml.Replace('3932','4294967296'),
    $autoTaskXml.Replace('5066549580796854','18446744073709551616'),
    $autoTaskXml.Replace($autoTaskName,($autoTaskName+$autoTaskName)),
    $autoTaskXml.Replace('TaskContent','TaskContentNew'),
    $autoXml.Replace('TaskContentNew','TaskContent')
)) {
    $autoRow = Convert-EventXml $autoBad
    Assert ($autoRow.Schema -eq 'UnsupportedSchema' -and $autoRow.PayloadIssue -and
        !$autoRow.ActivityObject -and !$autoRow.ActivityDetail) ('reject incomplete automation event ' + $autoRow.EventId)
}
foreach ($autoInput in @($autoProcessXml,$autoServiceXml,$autoTaskXml)) {
    Assert ((Convert-EventXml $autoInput.Replace($autoProvider,'OtherProvider')).Category -eq 'Unrelated') 'automation rules require the Security-Auditing provider'
    Assert ((Convert-EventXml $autoInput.Replace('Security</Channel>','Application</Channel>')).Category -eq 'Unrelated') 'automation rules require the Security channel'
    $autoRow = Convert-EventXml ($autoInput -replace '<Version>[012]</Version>','<Version>8</Version>')
    Assert ($autoRow.Schema -eq 'UnsupportedSchema' -and !$autoRow.SubjectPath -and
        !$autoRow.ActivityDetail) 'unsupported automation event version withholds identity and interpretation'
}
