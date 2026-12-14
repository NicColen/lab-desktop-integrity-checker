# Only generated XML. The subject of a recognition event can be SYSTEM even
# when another person handled the hardware. Device fields cannot name an actor.
$deviceProvider = 'Microsoft-Windows-Security-Auditing'
$deviceSubject = '<Data Name="SubjectUserSid">S-1-5-18</Data><Data Name="SubjectUserName">LAB-SYNTHETIC$</Data>' +
    '<Data Name="SubjectDomainName">LAB</Data><Data Name="SubjectLogonId">0x3e7</Data>'
$deviceClass = '{4D36E967-E325-11CE-BFC1-08002BE10318}'
$deviceShared = '<Data Name="ClassId">' + $deviceClass + '</Data><Data Name="VendorIds">SCSI\DiskTest</Data>' +
    '<Data Name="CompatibleIds">SCSI\Disk SCSI\RAW</Data><Data Name="LocationInformation">-</Data>'
$deviceInstance = '<Data Name="DeviceId">USBSTOR\Disk&amp;Ven_Lab\0001</Data>'
$deviceNew = $deviceInstance + '<Data Name="DeviceDescription">&#x6D4B;&#x8BD5; &lt;disk&gt;</Data>' +
    '<Data Name="ClassName">DiskDrive</Data>'
$deviceV0Xml = Event $deviceProvider 6416 0 ('<EventData>' + $deviceSubject + $deviceShared + '</EventData>')
$deviceXml = Event $deviceProvider 6416 1 ('<EventData>' + $deviceSubject + $deviceShared + $deviceNew + '</EventData>')
$deviceXml = $deviceXml.Replace('</System>','<Keywords>0x8020000000000000</Keywords></System>')
$deviceRow = Convert-EventXml $deviceXml
Assert ($deviceRow.Schema -eq 'DocumentedFields' -and $deviceRow.Category -eq 'DeviceRecognition' -and
    $deviceRow.SubjectUserSid -ceq 'S-1-5-18' -and $deviceRow.SubjectRole -ceq 'Device registration account' -and
    $deviceRow.Summary -match 'transfer is unconfirmed') '6416 distinguishes device registration from transfer and identifies the registration subject'
Assert ($deviceRow.DeviceId -ceq 'USBSTOR\Disk&Ven_Lab\0001' -and $deviceRow.ClassName -ceq 'DiskDrive' -and
    $deviceRow.DeviceDescription -ceq ([string][char]0x6D4B + [char]0x8BD5 + ' <disk>') -and
    $deviceRow.DeviceClassHint -eq 'Disk drive (USB storage identifier)') '6416 v1 preserves escaped and Chinese device text and identifies the USBSTOR prefix'
$deviceRow = Convert-EventXml $deviceV0Xml
Assert ($deviceRow.Schema -eq 'DocumentedFields' -and $deviceRow.ClassId -ceq $deviceClass -and
    $deviceRow.VendorIds -ceq 'SCSI\DiskTest' -and $deviceRow.CompatibleIds -ceq 'SCSI\Disk SCSI\RAW' -and
    $deviceRow.LocationInformation -eq '-' -and $deviceRow.DeviceClassHint -eq 'Disk drive' -and
    !$deviceRow.DeviceId -and !$deviceRow.DeviceDescription -and !$deviceRow.ClassName) '6416 v0 retains class and hardware fields without inventing an instance or removable status'
$devicePort = $deviceXml.Replace($deviceClass,'{4d36e978-e325-11ce-bfc1-08002be10318}').Replace('DiskDrive','Ports')
$devicePort = $devicePort.Replace('USBSTOR\Disk&amp;Ven_Lab\0001','USB\VID_1234&amp;PID_ABCD\0001').Replace('SCSI\DiskTest','NOTUSBSTOR\Disk')
$deviceRow = Convert-EventXml ($devicePort.Replace('SCSI\Disk SCSI\RAW',''))
Assert ($deviceRow.Schema -eq 'DocumentedFields' -and $deviceRow.DeviceClassHint -eq 'Serial or parallel port') 'a USB port device and a lookalike hardware string do not establish a storage device'
$deviceRow = Convert-EventXml ($deviceV0Xml.Replace('SCSI\Disk SCSI\RAW','OTHER&#xA;USBSTOR\RAW'))
Assert ($deviceRow.DeviceClassHint -match 'USB storage identifier') '6416 v0 can record USB storage identifiers among compatibility IDs'
$deviceRow = Convert-EventXml ($deviceXml.Replace('S-1-5-18','S-1-5-21-10-20-30-1002'))
Assert ($deviceRow.SubjectUserSid -ceq 'S-1-5-21-10-20-30-1002') '6416 retains an individual registration account for separate per-desktop review'
Assert ((Convert-EventXml ($deviceXml.Replace($deviceProvider,'Other'))).Category -eq 'Unrelated') '6416 requires the Security-Auditing provider'
Assert ((Convert-EventXml ($deviceXml.Replace('>Security<','>System<'))).Category -eq 'Unrelated') '6416 rejects a different channel'

$deviceInvalid = @{
    'future'=$deviceXml.Replace('<Version>1','<Version>99')
    'mismatched version'=$deviceXml.Replace('<Version>1','<Version>0')
    'missing subject'=$deviceXml.Replace($deviceSubject,'')
    'subject alias'=$deviceXml.Replace('S-1-5-18','SY')
    'invalid logon'=$deviceXml.Replace('0x3e7','bad')
    'invalid class'=$deviceXml.Replace($deviceClass,'DiskDrive')
    'ambiguous envelope'=$deviceXml.Replace('</System>','<Version>1</Version></System>')
    'missing field'=$deviceXml.Replace($deviceInstance,'')
    'duplicate field'=$deviceXml.Replace($deviceInstance,($deviceInstance + $deviceInstance))
    'nested field'=$deviceXml.Replace('SCSI\DiskTest','<Nested>USBSTOR\Disk</Nested>')
    'failed audit'=$deviceXml.Replace('0x8020000000000000','0x8010000000000000')
}
foreach ($deviceIssue in $deviceInvalid.Keys) {
    $deviceRow = Convert-EventXml $deviceInvalid[$deviceIssue]
    Assert ($deviceRow.Category -eq 'DeviceRecognition' -and $deviceRow.Schema -eq 'UnsupportedSchema' -and
        $deviceRow.PayloadIssue -and $deviceRow.PayloadXml -and $deviceRow.Summary -match 'candidate' -and
        !$deviceRow.DeviceId -and !$deviceRow.DeviceClassHint) ('6416 keeps unverified XML and withholds device details for ' + $deviceIssue)
}
