# Synthetic Security records. Every 4719 subject must come from its own EventData.
$policySid = '<Data Name="SubjectUserSid">S-1-5-21-10-20-30-1008</Data>'
$policyGuid = '{0CCE9223-69AE-11D9-BED3-505054503030}'
$policyData = '<EventData>' + $policySid +
    '<Data Name="SubjectUserName">&#x6D4B;&#x8BD5;</Data><Data Name="SubjectDomainName">LAB</Data>' +
    '<Data Name="SubjectLogonId">0x717</Data><Data Name="CategoryId">%%8274</Data>' +
    '<Data Name="SubcategoryId">%%12807</Data><Data Name="SubcategoryGuid">' + $policyGuid +
    '</Data><Data Name="AuditPolicyChanges">%%8448, %%8450</Data></EventData>'
$policyEvent = Event 'Microsoft-Windows-Security-Auditing' 4719 0 $policyData
$policyRecord = Convert-EventXml $policyEvent
Assert ($policyRecord.Category -eq 'AuditPolicy' -and $policyRecord.Schema -eq 'DocumentedFields' -and
    $policyRecord.SubjectUserSid -eq 'S-1-5-21-10-20-30-1008' -and $policyRecord.SubjectUserName.Length -eq 2 -and
    $policyRecord.SubjectDomainName -eq 'LAB' -and $policyRecord.SubjectLogonId -eq '0x717') '4719 identifies the subject from a complete Security policy payload'
Assert ($policyRecord.Summary.Contains($policyGuid) -and $policyRecord.Summary.Contains('%%8448, %%8450')) '4719 summary preserves the subcategory GUID and change codes'
Assert ((Convert-EventXml ($policyEvent.Replace('Microsoft-Windows-Security-Auditing','Microsoft-Windows-Eventlog'))).Category -eq 'Unrelated') '4719 requires Security-Auditing'
Assert ((Convert-EventXml ($policyEvent.Replace('<Channel>Security','<Channel>System'))).Category -eq 'Unrelated') '4719 in a different channel is unrelated'

$invalidPolicies = @{
    'target only' = $policyEvent.Replace('SubjectUserSid','TargetUserSid')
    'duplicate actor' = $policyEvent.Replace($policySid,($policySid + $policySid))
    'nested actor' = $policyEvent.Replace($policySid,'<Data Name="SubjectUserSid"><x>S-1-5-21-10-20-30-1008</x></Data>')
    'extra container' = $policyEvent.Replace('</EventData>','</EventData><EventData/>')
    'unknown version' = $policyEvent.Replace('<Version>0','<Version>2')
    'missing change codes' = $policyEvent.Replace('%%8448, %%8450',' ')
    'invalid subcategory' = $policyEvent.Replace($policyGuid,'?')
}
foreach ($scenario in $invalidPolicies.Keys) {
    $policyRecord = Convert-EventXml $invalidPolicies[$scenario]
    Assert ($policyRecord.Category -eq 'AuditPolicy' -and $policyRecord.Schema -eq 'UnsupportedSchema' -and
        $policyRecord.PayloadIssue -and !$policyRecord.SubjectUserSid) ('4719 keeps an unverified candidate without assigning an actor for ' + $scenario)
}

$logNamespace = 'http://manifests.microsoft.com/win/2004/08/windows/eventlog'
$healthPayloads = @{
    '1100' = '<ServiceShutdown/>'
    '1101' = '<AuditEventsDropped><Reason>0</Reason></AuditEventsDropped>'
    '1104' = '<FileIsFull/>'
    '1105' = '<AutoBackup><Channel>Security</Channel><BackupPath>C:\Lab\Archive.evtx</BackupPath></AutoBackup>'
    '1108' = '<EventProcessingFailure><Error Code="15005"/><EventID>0</EventID><PublisherID>Example</PublisherID></EventProcessingFailure>'
}
foreach ($healthId in $healthPayloads.Keys) {
    $healthData = '<UserData>' + ($healthPayloads[$healthId] -replace '^<(\w+)', ('<$1 xmlns="' + $logNamespace + '"')) + '</UserData>'
    $healthEvent = Event 'Microsoft-Windows-Eventlog' $healthId 0 $healthData
    $healthRecord = Convert-EventXml ($healthEvent.Replace('</System>','<Security UserID="S-1-5-21-10-20-30-1008"/></System>'))
    Assert ($healthRecord.Category -eq 'LogIntegrity' -and $healthRecord.Schema -eq 'DocumentedFields' -and
        $healthRecord.Summary -and !$healthRecord.SubjectUserSid -and !$healthRecord.SubjectUserName) ($healthId + ' log health event ignores System security context')
    $foreignRecord = Convert-EventXml ($healthEvent.Replace($logNamespace,'urn:other'))
    Assert ($foreignRecord.Schema -eq 'UnsupportedSchema' -and $foreignRecord.PayloadIssue) ($healthId + ' requires the Eventlog UserData namespace')
}

$lossData = '<UserData><AuditEventsDropped xmlns="' + $logNamespace + '"><Reason>0</Reason></AuditEventsDropped></UserData>'
$lossEvent = Event 'Microsoft-Windows-Eventlog' 1101 0 $lossData
$lossRecord = Convert-EventXml $lossEvent
Assert ($lossRecord.Summary -match 'dropped audit events' -and $lossRecord.Summary -match 'reason code 0' -and
    $lossRecord.Summary -match 'may be incomplete' -and !$lossRecord.SubjectPath -and !$lossRecord.PayloadIssue) '1101 treats zero as a reason code and warns about incomplete audit history'
$prefixedLoss = '<UserData><x:AuditEventsDropped xmlns:x="' + $logNamespace + '"><x:Reason>12</x:Reason></x:AuditEventsDropped></UserData>'
$lossRecord = Convert-EventXml ($lossEvent.Replace($lossData,$prefixedLoss))
Assert ($lossRecord.Schema -eq 'DocumentedFields' -and $lossRecord.Summary -match 'reason code 12') '1101 matches the XML namespace regardless of prefix and preserves the reason code'
Assert ((Convert-EventXml ($lossEvent.Replace('Microsoft-Windows-Eventlog','Microsoft-Windows-Security-Auditing'))).Category -eq 'Unrelated') '1101 requires the Eventlog provider'
Assert ((Convert-EventXml ($lossEvent.Replace('<Channel>Security','<Channel>System'))).Category -eq 'Unrelated') '1101 in another channel is unrelated'

$invalidLoss = @{
    'missing version' = $lossEvent.Replace('<Version>0</Version>','')
    'unknown version' = $lossEvent.Replace('<Version>0','<Version>1')
    'missing channel' = $lossEvent.Replace('<Channel>Security</Channel>','')
    'duplicate system' = $lossEvent.Replace('</System>','</System><System/>')
    'duplicate provider' = $lossEvent.Replace('<EventID>','<Provider Name="Other"/><EventID>')
    'duplicate event ID' = $lossEvent.Replace('</EventID>','</EventID><EventID>1102</EventID>')
    'duplicate version' = $lossEvent.Replace('</Version>','</Version><Version>1</Version>')
    'duplicate channel' = $lossEvent.Replace('</Channel>','</Channel><Channel>System</Channel>')
    'nested channel' = $lossEvent.Replace('>Security<','><name>Security</name><')
    'conflicting payload' = $lossEvent.Replace('</UserData>',('</UserData><EventData>' + $policySid + '</EventData>'))
    'duplicate payload' = $lossEvent.Replace($lossData,($lossData + $lossData))
    'extra marker' = $lossEvent.Replace('</UserData>','<Other/></UserData>')
    'missing Reason' = $lossEvent.Replace('<Reason>0</Reason>','')
    'wrong Reason namespace' = $lossEvent.Replace('<Reason>','<Reason xmlns="urn:other">')
    'empty Reason' = $lossEvent.Replace('<Reason>0</Reason>','<Reason/>')
    'duplicate Reason' = $lossEvent.Replace('</Reason>','</Reason><Reason>1</Reason>')
    'nested Reason' = $lossEvent.Replace('<Reason>0','<Reason><value>0</value>')
    'nonnumeric Reason' = $lossEvent.Replace('<Reason>0','<Reason>abc')
    'negative Reason' = $lossEvent.Replace('<Reason>0','<Reason>-1')
}
foreach ($scenario in $invalidLoss.Keys) {
    $lossRecord = Convert-EventXml $invalidLoss[$scenario]
    Assert ($lossRecord.Category -eq 'LogIntegrity' -and $lossRecord.Schema -eq 'UnsupportedSchema' -and
        $lossRecord.PayloadIssue -and !$lossRecord.SubjectUserSid -and !$lossRecord.SubjectPath -and
        $lossRecord.Summary -notmatch 'Windows reported') ('1101 retains an unverified candidate for ' + $scenario)
}

$invalidBackup = '<UserData><AutoBackup xmlns="' + $logNamespace + '"><Channel>Security</Channel></AutoBackup></UserData>'
$healthRecord = Convert-EventXml (Event 'Microsoft-Windows-Eventlog' 1105 0 $invalidBackup)
Assert ($healthRecord.Schema -eq 'UnsupportedSchema' -and $healthRecord.PayloadIssue -match 'BackupPath') '1105 flags a missing backup path'
$invalidFailure = '<UserData><EventProcessingFailure xmlns="' + $logNamespace + '"><Error/><EventID>0</EventID><PublisherID>Example</PublisherID></EventProcessingFailure></UserData>'
$healthRecord = Convert-EventXml (Event 'Microsoft-Windows-Eventlog' 1108 0 $invalidFailure)
Assert ($healthRecord.Schema -eq 'UnsupportedSchema' -and $healthRecord.PayloadIssue -match 'ErrorCode') '1108 flags an empty processing error'
$invalidShutdown = '<UserData><ServiceShutdown xmlns="' + $logNamespace + '"/><ServiceShutdown xmlns="' + $logNamespace + '"/></UserData>'
$healthRecord = Convert-EventXml (Event 'Microsoft-Windows-Eventlog' 1100 0 $invalidShutdown)
Assert ($healthRecord.Schema -eq 'UnsupportedSchema' -and $healthRecord.PayloadIssue -match 'ServiceShutdown') '1100 flags duplicate shutdown markers'
