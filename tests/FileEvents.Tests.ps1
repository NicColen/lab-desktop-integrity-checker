# Synthetic Security XML only. All paths and identities are fictional.
$fileAuditProvider = 'Microsoft-Windows-Security-Auditing'
$fileAuditActor = '<Data Name="SubjectUserSid">S-1-5-21-11-22-33-1101</Data>' +
    '<Data Name="SubjectUserName">&#x5B9E;&#x9A8C;</Data><Data Name="SubjectDomainName">LAB</Data>' +
    '<Data Name="SubjectLogonId">0x555</Data>'
$fileAuditCommon = $fileAuditActor + '<Data Name="ObjectServer">Security</Data>' +
    '<Data Name="HandleId">0x234</Data><Data Name="ProcessId">0xabc</Data>' +
    '<Data Name="ProcessName">C:\Test\Lab.exe</Data>'
$fileAuditObject = '<Data Name="ObjectType">File</Data><Data Name="ObjectName">D:\Lab\&#x6570;&#x636E;.txt</Data>'
$fileAuditNamed = $fileAuditCommon + $fileAuditObject
$fileAuditAccess = '<EventData>' + $fileAuditNamed + '<Data Name="AccessMask">0x6</Data></EventData>'
$fileAuditSuccess = '<Task>12800</Task><Keywords>0x8020000000000000</Keywords></System>'
$fileAuditDenied = '<Task>12800</Task><Keywords>0x8010000000000000</Keywords></System>'

foreach ($fileAuditVersion in @('0','1')) {
    $fileAuditRequest = Event $fileAuditProvider 4656 $fileAuditVersion $fileAuditAccess
    $fileAuditRecord = Convert-EventXml ($fileAuditRequest.Replace('</System>',$fileAuditSuccess))
    Assert ($fileAuditRecord.Category -eq 'FileAudit' -and $fileAuditRecord.Schema -eq 'DocumentedFields' -and
        $fileAuditRecord.AuditTask -eq '12800' -and $fileAuditRecord.AuditOutcome -eq 'Success' -and
        $fileAuditRecord.Summary -match 'request succeeded' -and $fileAuditRecord.Summary -match 'use unconfirmed') ('4656 v' + $fileAuditVersion + ' successful request keeps use unconfirmed')
    $fileAuditRecord = Convert-EventXml ($fileAuditRequest.Replace('</System>',$fileAuditDenied).Replace('0x234','0x0'))
    Assert ($fileAuditRecord.HandleId -eq '0x0' -and $fileAuditRecord.AuditOutcome -eq 'Failure' -and
        $fileAuditRecord.Summary -match 'request failed') ('4656 v' + $fileAuditVersion + ' allows an unavailable handle on a failed request')

    $fileAuditUse = Event $fileAuditProvider 4663 $fileAuditVersion $fileAuditAccess
    $fileAuditRecord = Convert-EventXml ($fileAuditUse.Replace('</System>',$fileAuditSuccess))
    Assert ($fileAuditRecord.Schema -eq 'DocumentedFields' -and $fileAuditRecord.Summary -match 'rights used' -and
        $fileAuditRecord.ObjectType -eq 'File' -and $fileAuditRecord.ObjectName -ceq ('D:\Lab\' + [char]0x6570 + [char]0x636E + '.txt') -and
        $fileAuditRecord.ProcessId -eq '0xabc' -and $fileAuditRecord.ProcessName -eq 'C:\Test\Lab.exe' -and
        $fileAuditRecord.HandleId -eq '0x234' -and $fileAuditRecord.SubjectUserSid -eq 'S-1-5-21-11-22-33-1101' -and
        $fileAuditRecord.SubjectLogonId -eq '0x555' -and $fileAuditRecord.SubjectUserName.Length -eq 2 -and
        $fileAuditRecord.AccessMask -eq '0x6' -and $fileAuditRecord.AccessRights -eq 'WriteData/AddFile, AppendData/AddSubdirectory') ('4663 v' + $fileAuditVersion + ' records the process, subject, Chinese path and combined file or directory rights')
}
$fileAuditRecord = Convert-EventXml $fileAuditRequest
Assert ($fileAuditRecord.AuditOutcome -eq 'Unknown' -and $fileAuditRecord.Summary -match 'outcome unknown') '4656 without Keywords cannot substantiate request success'
$fileAuditRecord = Convert-EventXml ($fileAuditUse.Replace('0x6','0x80010241'))
Assert ($fileAuditRecord.AccessRights -eq 'ReadData/ListDirectory, DeleteChild, DELETE, GENERIC_READ, Unknown bits 0x200' -and
    $fileAuditRecord.Summary -notmatch 'deleted|copied') 'high-order mask and residual bits survive decoding and DELETE alone never establishes deletion'
$fileAuditRecord = Convert-EventXml ($fileAuditRequest.Replace('0x6','0x0'))
Assert ($fileAuditRecord.AccessRights -eq 'No access bits set') 'an empty access mask cannot imply specific file rights'

$fileAuditDelete = Event $fileAuditProvider 4660 0 ('<EventData>' + $fileAuditCommon + '</EventData>')
$fileAuditRecord = Convert-EventXml $fileAuditDelete
Assert ($fileAuditRecord.Schema -eq 'DocumentedFields' -and $fileAuditRecord.Summary -match 'Object deleted' -and
    !$fileAuditRecord.ObjectName -and !$fileAuditRecord.ObjectType -and !$fileAuditRecord.AccessMask -and
    $fileAuditRecord.HandleId -eq '0x234') '4660 is unnamed and may refer to a different kind of object'
$fileAuditRecord = Convert-EventXml ($fileAuditDelete.Replace('</EventData>',($fileAuditObject + '</EventData>')))
Assert ($fileAuditRecord.Schema -eq 'UnsupportedSchema' -and !$fileAuditRecord.ObjectName -and
    !$fileAuditRecord.ObjectType) '4660 rejects unexpected name and type fields'

$fileAuditOld = '<Data Name="OldSd">D:(A;;FR;;;SY)</Data>'
$fileAuditNew = '<Data Name="NewSd">D:(A;;FA;;;SY)</Data>'
$fileAuditPermission = Event $fileAuditProvider 4670 0 ('<EventData>' + $fileAuditNamed + $fileAuditOld + $fileAuditNew + '</EventData>')
$fileAuditRecord = Convert-EventXml $fileAuditPermission
Assert ($fileAuditRecord.Schema -eq 'DocumentedFields' -and $fileAuditRecord.Summary -eq 'File permissions changed' -and
    $fileAuditRecord.PayloadXml.Contains($fileAuditOld) -and $fileAuditRecord.PayloadXml.Contains($fileAuditNew) -and
    !$fileAuditRecord.AccessMask -and !$fileAuditRecord.AccessRights) '4670 keeps both descriptors in source XML'
foreach ($fileAuditMissing in @($fileAuditOld,$fileAuditNew)) {
    $fileAuditRecord = Convert-EventXml ($fileAuditPermission.Replace($fileAuditMissing,''))
    Assert ($fileAuditRecord.Schema -eq 'UnsupportedSchema' -and $fileAuditRecord.PayloadIssue -match 'OldSd|NewSd') '4670 flags a missing security descriptor'
}
foreach ($fileAuditXml in @($fileAuditRequest,$fileAuditUse,$fileAuditDelete,$fileAuditPermission)) {
    $fileAuditRecord = Convert-EventXml ($fileAuditXml.Replace($fileAuditProvider,'Unexpected'))
    Assert ($fileAuditRecord.Category -eq 'Unrelated') 'an object audit ID requires the Security-Auditing provider'
    $fileAuditRecord = Convert-EventXml ($fileAuditXml -replace '<Version>[01]</Version>','<Version>9</Version>')
    Assert ($fileAuditRecord.Schema -eq 'UnsupportedSchema' -and !$fileAuditRecord.SubjectUserSid -and
        !$fileAuditRecord.AccessRights) 'unknown object audit version withholds interpreted rights and actor'
}
foreach ($fileAuditProblem in @(
    $fileAuditUse.Replace('0x6','0x100000000'), $fileAuditUse.Replace('0x6','0xZ'), $fileAuditUse.Replace('0x6','0x0000'),
    $fileAuditUse.Replace('0xabc','abc'), $fileAuditUse.Replace('0x234','0xZZ'),
    $fileAuditUse.Replace('0x555','-'), $fileAuditUse.Replace('S-1-5-21-11-22-33-1101','S-1-0-0'),
    $fileAuditUse.Replace('</System>',$fileAuditDenied), $fileAuditUse.Replace('</System>','<Task>1</Task><Task>1</Task></System>'),
    $fileAuditRequest.Replace('</System>','<Keywords>0x8030000000000000</Keywords></System>'),
    $fileAuditPermission.Replace('<Version>0','<Version>1')
)) {
    $fileAuditRecord = Convert-EventXml $fileAuditProblem
    Assert ($fileAuditRecord.Schema -eq 'UnsupportedSchema' -and $fileAuditRecord.PayloadIssue -and
        !$fileAuditRecord.AccessRights -and $fileAuditRecord.ObjectName) ('incomplete or ambiguous event preserves the path for scope filtering ' + $fileAuditRecord.PayloadIssue)
}
$fileAuditRecord = Convert-EventXml ($fileAuditUse.Replace('</EventData>','<Data Name="ObjectName">D:\Lab\Other.txt</Data></EventData>'))
Assert ($fileAuditRecord.Schema -eq 'UnsupportedSchema' -and !$fileAuditRecord.ObjectName) 'duplicate object path cannot supply an approved name'
$fileAuditRecord = Convert-EventXml ($fileAuditUse.Replace('>File<','>Key<'))
Assert (!$fileAuditRecord.AccessRights -and $fileAuditRecord.Schema -ne 'DocumentedFields') 'a registry key cannot acquire file mask semantics'
