# Only generated XML. No contact with Windows logs, scripts or installed services.
function New-SoftwareExample($Provider,$Id,$Version,$Channel,$Data) {
    $xml = Event $Provider $Id $Version ('<EventData>' + $Data + '</EventData>')
    $xml.Replace('<Channel>Security</Channel>',('<Channel>' + $Channel + '</Channel>'))
}
$scmData = '<Data Name="ServiceName">=Lab &amp; &lt;monitor&gt;</Data><Data Name="ImagePath">' + $autoImage +
    '</Data><Data Name="ServiceType">user mode service</Data><Data Name="StartType">auto start</Data><Data Name="AccountName">LAB\RunAs</Data>'
$scmXml = New-SoftwareExample 'Service Control Manager' 7045 0 'System' ($scmData + $autoSubject)
$sw = Convert-EventXml $scmXml
Assert ($sw.Category -eq 'ServiceInstall' -and $sw.Schema -eq 'BuildValidationRequired' -and !$sw.SubjectUserSid -and
    $sw.ActivityDetail.Contains('C:\Program Files\Lab\Monitor.exe') -and $sw.ActivityDetail.Contains('LAB\RunAs') -and
    $sw.ActivityDetail -notmatch 'SECRET') '7045 keeps service identity separate from actor and strips arguments'
$msiData = '<Data>Lab &quot;Tool&quot;, &#x6D4B;&#x8BD5;</Data><Data>5.0</Data><Data>1033</Data><Data>1603</Data><Data>private-marker</Data>'
foreach ($id in @('1033','1034','1035')) {
    $msiXml = New-SoftwareExample 'MsiInstaller' $id 0 Application $msiData
    $sw = Convert-EventXml $msiXml
    Assert ($sw.Schema -eq 'BuildValidationRequired' -and $sw.ActivityObject.StartsWith('Lab "Tool", ') -and
        $sw.ActivityOutcome -eq 'Recorded status 1603' -and !$sw.SubjectPath) ('MSI status comes from positional fields for ' + $id)
}
foreach ($id in @('11707','11708','11724')) {
    $sw = Convert-EventXml (New-SoftwareExample 'MsiInstaller' $id 0 Application '<Data>private-marker</Data>')
    Assert ($sw.Category -eq 'Installer' -and $sw.Schema -eq 'BuildValidationRequired' -and !$sw.ActivityObject -and
        $sw.ActivityDetail -notmatch 'private-marker') ('Installer message text is not a normalized field for ' + $id)
}
$updateData = '<Data Name="updateTitle">&#x66F4;&#x65B0; KB123456</Data><Data Name="updateGuid">' + $controlGuid +
    '</Data><Data Name="updateRevisionNumber">2</Data>'
$updateService = '<Data Name="serviceGuid">{A2345678-1234-1234-1234-123456789012}</Data>'
$updateError = '<Data Name="errorCode">0x800F0922</Data>'
foreach ($version in @('0','1')) {
    $updateFields=$updateData
    if ($version -eq '1') { $updateFields += $updateService }
    $updateOk = New-SoftwareExample 'Microsoft-Windows-WindowsUpdateClient' 19 $version System $updateFields
    $updateFail = New-SoftwareExample 'Microsoft-Windows-WindowsUpdateClient' 20 $version System ($updateError+$updateFields)
    $sw = Convert-EventXml $updateOk
    Assert ($sw.Category -eq 'WindowsUpdate' -and $sw.Schema -eq 'DocumentedFields' -and
        $sw.ActivityObject.EndsWith('KB123456') -and $sw.ActivityDetail.Contains($controlGuid) -and
        $sw.ActivityOutcome -match 'success') ('Windows Update title, GUID and revision version ' + $version)
    $sw = Convert-EventXml $updateFail
    Assert ($sw.Schema -eq 'DocumentedFields' -and $sw.ActivityOutcome -match 'failure recorded.*0x800F0922') ('update error preserved for version ' + $version)
}
$blockData = '<Data Name="MessageNumber">2</Data><Data Name="MessageTotal">3</Data><Data Name="ScriptBlockText">SCRIPT-SECRET</Data>' +
    '<Data Name="ScriptBlockId">' + $controlGuid + '</Data><Data Name="Path">private-marker.ps1</Data>'
$blockXml = New-SoftwareExample 'Microsoft-Windows-PowerShell' 4104 1 'Microsoft-Windows-PowerShell/Operational' ($blockData+$autoSubject)
$sw=Convert-EventXml $blockXml
Assert ($sw.Category -eq 'ScriptMetadata' -and $sw.ActivityObject.Contains($controlGuid) -and $sw.ActivityDetail -eq 'Fragment 2 of 3' -and
    !$sw.SubjectUserSid -and !$sw.PayloadXml) '4104 parser exposes only fragment metadata and cannot borrow an actor'
$regKey = '\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
$regValues = '<Data Name="ObjectName">' + $regKey + '</Data><Data Name="ObjectValueName">Lab Startup</Data>' +
    '<Data Name="OperationType">%%1905</Data><Data Name="HandleId">0x77</Data><Data Name="ProcessId">0x56</Data>' +
    '<Data Name="ProcessName">C:\Lab\Settings.exe</Data><Data Name="OldValueType">%%1873</Data><Data Name="OldValue">REGISTRY-SECRET</Data>' +
    '<Data Name="NewValueType">%%1873</Data><Data Name="NewValue">D:\Approved\Output</Data>'
$regXml = New-SoftwareExample $autoProvider 4657 0 Security ($autoSubject+$regValues)
$regPathXml = $regXml.Replace($regKey,'\REGISTRY\MACHINE\SOFTWARE\Example\Instrument')
$sw = Convert-EventXml $regXml
Assert ($sw.Category -eq 'RegistryChange' -and $sw.ActivityObject.Contains('Lab Startup') -and
    $sw.ActivityDetail.Contains('Settings.exe') -and $sw.SubjectUserSid -ceq 'S-1-5-21-11-22-33-1101' -and !$sw.PayloadXml) '4657 selects startup registry changes and limits setting details to the source'
Assert ((Convert-EventXml $regXml.Replace('RunOnce','RunOnceBackup')).Category -eq 'Unrelated' -and
    (Convert-EventXml $regPathXml).Category -eq 'Unrelated') 'no broad collection of other registry events without an approved path reference'
Assert ((Convert-EventXml $regXml.Replace('MACHINE\SOFTWARE','USER\S-1-5-21-11-22-33-1101\SOFTWARE\WOW6432Node')).Category -eq 'RegistryChange') 'per-user startup key recognizes the alternate registry view'
foreach ($bad in @(
    $blockXml.Replace('>2<','>4<'), $blockXml.Replace('>3<','>0<'), $blockXml.Replace('ScriptBlockText','Unknown'),
    $scmXml.Replace('ImagePath','Missing'),$msiXml.Replace('<Data>1603','<Data>invalid'),
    $updateOk.Replace($updateService,''), $updateFail.Replace($updateError,''), $updateOk.Replace($controlGuid,'wrong'),
    $regXml.Replace('NewValueType','Missing'),$regXml.Replace('SubjectUserSid','TargetUserSid'),
    $regXml.Replace('Settings.exe','Settings.exe --password private-marker'),
    $regXml.Replace('</EventData>','<Data Name="ObjectName">Other</Data></EventData>'),
    $autoProcessXml.Replace('</System>','<TimeCreated SystemTime="2025-02-01T00:00:00Z"/></System>'),
    $autoProcessXml.Replace('2025-01-01T00:00:00Z','2025-13-01T00:00:00Z'),
    $autoTaskXml.Replace('<EventRecordID>7','<EventRecordID>18446744073709551616'),
    $autoServiceXml.Replace('</System>','<EventRecordID>42</EventRecordID></System>'),
    $regXml.Replace('0x321','-'), $regXml.Replace('%%1905','bad'),$regXml.Replace('</EventData>','</EventData><UserData/>'),
    $autoProcessXml.Replace('</System>','<Channel>Security</Channel></System>'),
    $autoTaskXml.Replace('</EventData>',($autoSubject+'</EventData>'))
)) {
    $sw=Convert-EventXml $bad
    Assert ($sw.Schema -eq 'UnsupportedSchema' -and $sw.PayloadIssue -and !$sw.SubjectPath -and
        !$sw.ActivityObject -and !$sw.ActivityDetail -and !$sw.ActivityOutcome -and !$sw.PayloadXml) ('malformed activity withholds interpretation and subject for ' + $sw.EventId)
}
foreach ($sample in @($scmXml,$msiXml,$updateOk,$blockXml,$regXml)) {
    $sw = Convert-EventXml $sample
    Assert ($sw.PayloadHandling -eq 'PreservedSourceOnly' -and !$sw.PayloadXml) ('raw data limited to source for ' + $sw.EventId)
    Assert ((Convert-EventXml ($sample -replace '<Channel>[^<]*','<Channel>Wrong')).Category -eq 'Unrelated' -and
        (Convert-EventXml ($sample -replace '<Provider Name="[^"]+"','<Provider Name="Wrong"')).Category -eq 'Unrelated') ('provider and channel required for ' + $sw.EventId)
    Assert ((Convert-EventXml ($sample -replace '<Version>[01]','<Version>8')).Schema -eq 'UnsupportedSchema') ('unsupported software event version for ' + $sw.EventId)
}
