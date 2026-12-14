# The member and target accounts deliberately differ from the initiating subject.
$accountProvider = 'Microsoft-Windows-Security-Auditing'
$accountActor = '<Data Name="SubjectUserSid">S-1-5-21-10-20-30-1077</Data>' +
    '<Data Name="SubjectUserName">Operator</Data><Data Name="SubjectDomainName">LAB</Data>' +
    '<Data Name="SubjectLogonId">0x3ef</Data>'
$accountTarget = '<Data Name="TargetUserName">TestUser</Data><Data Name="TargetDomainName">LAB</Data>' +
    '<Data Name="TargetSid">S-1-5-21-10-20-30-1015</Data>'
$accountPayload = '<EventData>' + $accountActor + $accountTarget + '</EventData>'
$accountActions = @{'4720'='created'; '4722'='enabled'; '4725'='disabled'; '4726'='deleted'}
foreach ($accountId in $accountActions.Keys) {
    $accountRecord = Convert-EventXml (Event $accountProvider $accountId 0 $accountPayload)
    Assert ($accountRecord.Category -eq 'AccountChange' -and $accountRecord.Schema -eq 'DocumentedFields' -and
        $accountRecord.Summary -match $accountActions[$accountId] -and $accountRecord.SubjectUserSid -eq 'S-1-5-21-10-20-30-1077' -and
        $accountRecord.TargetSid -eq 'S-1-5-21-10-20-30-1015') ($accountId + ' keeps the subject distinct from the target')
}
$accountWrongProvider = Convert-EventXml (Event 'Microsoft-Windows-Eventlog' 4720 0 $accountPayload)
Assert ($accountWrongProvider.Category -eq 'Unrelated') '4720 requires Security-Auditing'
$accountFuture = Convert-EventXml (Event $accountProvider 4720 7 $accountPayload)
Assert ($accountFuture.Category -eq 'AccountChange' -and $accountFuture.Schema -eq 'UnsupportedSchema') 'unknown account schema stays visible'
$accountNoActor = Convert-EventXml (Event $accountProvider 4722 0 ($accountPayload.Replace($accountActor,'')))
Assert ($accountNoActor.Schema -eq 'UnsupportedSchema' -and $accountNoActor.PayloadIssue -match 'SubjectUserSid' -and
    !$accountNoActor.SubjectUserSid) 'a target SID cannot stand in for a missing subject'
$accountBadTarget = Convert-EventXml (Event $accountProvider 4726 0 ($accountPayload.Replace('S-1-5-21-10-20-30-1015','SY')))
Assert ($accountBadTarget.Schema -eq 'UnsupportedSchema' -and $accountBadTarget.PayloadIssue -match 'TargetSid') 'a SID alias cannot replace a recorded target SID'
$accountCreated = Event $accountProvider 4720 0 $accountPayload
$accountConflict = Convert-EventXml ($accountCreated.Replace('</System>','<Keywords>0x8010000000000000</Keywords></System>'))
Assert ($accountConflict.Schema -eq 'UnsupportedSchema' -and $accountConflict.PayloadIssue -match 'Keywords') '4720 cannot describe a failure audit as confirmed account creation'

$resetXml = Event $accountProvider 4724 0 $accountPayload
$resetMissing = Convert-EventXml $resetXml
Assert ($resetMissing.Summary -match 'attempt' -and $resetMissing.Summary -match 'outcome unknown') '4724 alone gives no password reset outcome'
$resetOutcomes = @{'0x8020000000000000'='audit success'; '0x8010000000000000'='audit failure'; '0x8000000000000000'='outcome unknown'}
foreach ($resetBits in $resetOutcomes.Keys) {
    $resetRecord = Convert-EventXml ($resetXml.Replace('</System>',('<Keywords>' + $resetBits + '</Keywords></System>')))
    Assert ($resetRecord.Schema -eq 'DocumentedFields' -and $resetRecord.Summary -match 'attempt' -and
        $resetRecord.Summary -match $resetOutcomes[$resetBits]) ('4724 honors audit outcome bits ' + $resetBits)
}
foreach ($badKeywords in @('<Keywords>0x8030000000000000</Keywords>','<Keywords>invalid</Keywords>','<Keywords>0x1</Keywords><Keywords>0x2</Keywords>')) {
    $resetRecord = Convert-EventXml ($resetXml.Replace('</System>',($badKeywords + '</System>')))
    Assert ($resetRecord.Schema -eq 'UnsupportedSchema' -and $resetRecord.PayloadIssue -match 'Keywords' -and
        $resetRecord.Summary -match 'outcome unknown') ('ambiguous password reset outcome for ' + $badKeywords)
}

$groupData = '<Data Name="TargetUserName">&#x7BA1;&#x7406;&#x5458;</Data><Data Name="TargetDomainName">BUILTIN</Data>' +
    '<Data Name="TargetSid">S-1-5-32-544</Data><Data Name="MemberName">-</Data><Data Name="MemberSid">S-1-5-19</Data>'
$groupPayload = '<EventData>' + $accountActor + $groupData + '</EventData>'
$groupActions = @{'4732'='added'; '4733'='removed'}
foreach ($groupId in $groupActions.Keys) {
    $groupEvent = Convert-EventXml (Event $accountProvider $groupId 0 $groupPayload)
    Assert ($groupEvent.Category -eq 'LocalGroup' -and $groupEvent.Schema -eq 'DocumentedFields' -and
        $groupEvent.Summary -match $groupActions[$groupId] -and $groupEvent.Summary -match 'Administrators' -and
        $groupEvent.SubjectUserSid -eq 'S-1-5-21-10-20-30-1077' -and $groupEvent.MemberSid -eq 'S-1-5-19') ($groupId + ' identifies the localized Administrators group by SID and permits a dash for MemberName')
}
$groupLookalike = $groupPayload.Replace('S-1-5-32-544','S-1-5-21-10-20-30-1011').Replace('&#x7BA1;&#x7406;&#x5458;','Administrators')
$groupEvent = Convert-EventXml (Event $accountProvider 4732 0 $groupLookalike)
Assert ($groupEvent.Schema -eq 'DocumentedFields' -and $groupEvent.Summary -notmatch 'Administrators') 'a lookalike group name never implies the built-in group'
$groupIncomplete = Convert-EventXml (Event $accountProvider 4733 0 ($groupPayload.Replace('S-1-5-19','')))
Assert ($groupIncomplete.Schema -eq 'UnsupportedSchema' -and $groupIncomplete.PayloadIssue -match 'MemberSid') 'local group changes require the member SID'

$privilegeSubject = $accountActor.Replace('S-1-5-21-10-20-30-1077','S-1-5-18').Replace('Operator','SYSTEM')
$privilegeData = '<EventData>' + $privilegeSubject + '<Data Name="PrivilegeList">SeBackupPrivilege SeRestorePrivilege</Data></EventData>'
$privilegeEvent = Convert-EventXml (Event $accountProvider 4672 0 $privilegeData)
Assert ($privilegeEvent.Category -eq 'Privileges' -and $privilegeEvent.Schema -eq 'DocumentedFields' -and
    $privilegeEvent.SubjectUserSid -eq 'S-1-5-18' -and $privilegeEvent.PrivilegeList -match 'SeBackupPrivilege' -and
    $privilegeEvent.Summary -match 'assigned' -and $privilegeEvent.Summary -match 'unconfirmed') '4672 is privilege assignment to a logon including SYSTEM'
$privilegeMissing = Convert-EventXml (Event $accountProvider 4672 0 ($privilegeData.Replace('SeBackupPrivilege SeRestorePrivilege','-')))
Assert ($privilegeMissing.Schema -eq 'UnsupportedSchema' -and $privilegeMissing.PayloadIssue -match 'PrivilegeList') '4672 flags a missing list of assigned privileges'
