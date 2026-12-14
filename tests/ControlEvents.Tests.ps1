# Fictional event strings only. Surprise account fields and execution SIDs
# must never become subjects of these control events.
$controlProvider = 'Microsoft-Windows-Security-Auditing'
$controlDefender = 'Microsoft-Windows-Windows Defender'
$controlChannel = $controlDefender + '/Operational'
$controlHidden = '<Data Name="SubjectUserSid">S-1-5-21-11-22-33-1101</Data>'
$controlExecution = '<Security UserID="S-1-5-21-11-22-33-1101"/></System>'
$controlGuid = '{12345678-1234-1234-1234-123456789012}'
$controlProfile = '<Data Name="ProfileChanged">Domain, Private</Data>'
$controlRuleId = '<Data Name="RuleId">' + $controlGuid + '</Data>'
$controlRuleName = '<Data Name="RuleName">C:\Lab\private-marker.exe</Data>'
$controlRule = '<EventData>' + $controlProfile + $controlRuleId + $controlRuleName + $controlHidden + '</EventData>'
$controlFirewallXml = (Event $controlProvider 4946 0 $controlRule).Replace('</System>',$controlExecution)
$controlThreatId = '<Data Name="Threat ID">1234567</Data>'
$controlThreat = '<Data Name="Threat Name">Test:Example/Marker</Data>' + $controlThreatId +
    '<Data Name="Severity ID">3</Data><Data Name="Detection ID">' + $controlGuid + '</Data>' +
    '<Data Name="Detection User">LAB\private-marker</Data><Data Name="Path">D:\Lab\private-marker.txt</Data>' +
    '<Data Name="Remediation User">LAB\private-marker</Data><Data Name="Process Name">C:\private-marker.exe</Data>'
$controlActionId = '<Data Name="Action ID">6</Data>'
$controlAction = $controlActionId + '<Data Name="Action Name">Allow</Data><Data Name="Error Code">0x00000000</Data>'
$controlDefenderXml = Event $controlDefender 1116 0 ('<EventData>' + $controlThreat + $controlAction + $controlHidden + '</EventData>')
$controlDefenderXml = $controlDefenderXml.Replace('>Security<',('>' + $controlChannel + '<')).Replace('</System>',$controlExecution)
$controlActionXml = $controlDefenderXml.Replace('>1116<','>1117<')
$controlPrevious = '<Data Name="Old Value">private-marker=0</Data>'
$controlSetting = '<EventData>' + $controlPrevious + '<Data Name="New Value">private-marker=1</Data></EventData>'
$controlSettingXml = (Event $controlDefender 5007 0 $controlSetting).Replace('>Security<',('>' + $controlChannel + '<'))

foreach ($controlCase in @(@('4946','added'),@('4947','modified'),@('4948','deleted'))) {
    $controlRow = Convert-EventXml ($controlFirewallXml.Replace('4946',$controlCase[0]))
    Assert ($controlRow.Category -eq 'Firewall' -and $controlRow.Schema -eq 'DocumentedFields' -and
        $controlRow.Summary -match $controlCase[1] -and $controlRow.ActivityObject.Contains($controlGuid) -and
        $controlRow.ActivityDetail -match 'Domain, Private' -and $controlRow.ActivityOutcome -match $controlCase[1] -and
        !$controlRow.SubjectUserSid -and !$controlRow.SubjectPath) ('firewall rule ' + $controlCase[1] + ' has no supported subject')
}
$controlRow = Convert-EventXml ($controlFirewallXml.Replace('Domain, Private','&#x516C;&#x7528;').Replace($controlGuid,'private-marker'))
Assert ($controlRow.Schema -eq 'DocumentedFields' -and $controlRow.ActivityObject -notmatch 'private-marker' -and
    $controlRow.ActivityDetail -match 'evidence') 'firewall rule permits localized profiles and non-GUID IDs without printing free text'
$controlRow = Convert-EventXml $controlDefenderXml
Assert ($controlRow.Category -eq 'Defender' -and $controlRow.Schema -eq 'DocumentedFields' -and
    $controlRow.Summary -match 'detection' -and $controlRow.ActivityObject -match '1234567' -and
    $controlRow.ActivityDetail.Contains($controlGuid) -and $controlRow.ActivityDetail -match 'Severity ID 3' -and
    $controlRow.ActivityOutcome -match 'Detection only' -and $controlRow.ActivityOutcome -notmatch 'Allow' -and
    !$controlRow.SubjectUserSid -and !$controlRow.SubjectPath) '1116 retains detection identifiers without inferring action or identity'
$controlRow = Convert-EventXml $controlActionXml
Assert ($controlRow.Category -eq 'Defender' -and $controlRow.Schema -eq 'DocumentedFields' -and
    $controlRow.ActivityOutcome -match 'Allow' -and $controlRow.ActivityOutcome -match '0x00000000' -and
    $controlRow.ActivityOutcome -match 'unconfirmed' -and !$controlRow.SubjectUserSid) '1117 Allow with zero error does not imply remediation'
$controlRow = Convert-EventXml ($controlActionXml.Replace('>Allow<','>&#x5141;&#x8BB8;<').Replace('0x00000000','0x80070005'))
Assert ($controlRow.Schema -eq 'DocumentedFields' -and $controlRow.ActivityOutcome -match 'Action ID 6' -and
    $controlRow.ActivityOutcome -match '0x80070005') '1117 preserves a nonzero error and action code with a Chinese label'
$controlRow = Convert-EventXml $controlSettingXml
Assert ($controlRow.Schema -eq 'DocumentedFields' -and $controlRow.Summary -match 'configuration changed' -and
    $controlRow.ActivityDetail -match 'restricted evidence' -and !$controlRow.SubjectPath) '5007 reports the configuration change without raw settings or an assumed subject'

foreach ($controlXml in @($controlFirewallXml,$controlDefenderXml,$controlActionXml,$controlSettingXml,
    $controlActionXml.Replace('>Allow<','>private-marker<'))) {
    $controlRow = Convert-EventXml $controlXml
    $controlDisplay = @($controlRow.Summary,$controlRow.ActivityObject,$controlRow.ActivityDetail,$controlRow.ActivityOutcome,$controlRow.PayloadIssue) -join ' '
    Assert ($controlDisplay -notmatch 'private-marker') ('restricted control details are withheld for ' + $controlRow.EventId)
    $controlOther = $controlXml.Replace($controlProvider,'Other').Replace($controlDefender,'Other')
    Assert ((Convert-EventXml $controlOther).Category -eq 'Unrelated') ('control event requires the correct provider for ' + $controlRow.EventId)
    $controlOther = $controlXml.Replace('>Security<','>System<').Replace($controlChannel,'Application')
    Assert ((Convert-EventXml $controlOther).Category -eq 'Unrelated') ('control event requires the correct channel for ' + $controlRow.EventId)
    $controlFuture = Convert-EventXml ($controlXml.Replace('<Version>0','<Version>9'))
    Assert ($controlFuture.Schema -eq 'UnsupportedSchema' -and $controlFuture.PayloadIssue -and
        !$controlFuture.SubjectPath -and !$controlFuture.ActivityOutcome) ('unsupported control version is retained without interpreting ' + $controlRow.EventId)
}
$controlInvalid = @{
    'missing firewall rule ID'=$controlFirewallXml.Replace($controlRuleId,'')
    'nested rule name'=$controlFirewallXml.Replace('private-marker','<Inner>private-marker</Inner>')
    'blank firewall profile'=$controlFirewallXml.Replace('Domain, Private','  ')
    'duplicate rule ID'=$controlFirewallXml.Replace($controlRuleId,($controlRuleId + $controlRuleId))
    'failure audit'=$controlFirewallXml.Replace('</System>','<Keywords>0x8010000000000000</Keywords></System>')
    'missing audit flag'=$controlFirewallXml.Replace('</System>','<Keywords>0x0</Keywords></System>')
    'missing threat'=$controlDefenderXml.Replace($controlThreatId,'')
    'unsafe threat ID'=$controlDefenderXml.Replace('>1234567<','>private-marker<')
    'missing action ID'=$controlActionXml.Replace($controlActionId,'')
    'blank action name'=$controlActionXml.Replace('>Allow<','>-<')
    'unsafe action ID'=$controlActionXml.Replace('>6<','>private-marker<')
    'unsafe error code'=$controlActionXml.Replace('0x00000000','private-marker')
    'missing prior setting'=$controlSettingXml.Replace($controlPrevious,'')
    'ambiguous prior setting'=$controlSettingXml.Replace($controlPrevious,($controlPrevious + $controlPrevious))
}
foreach ($controlIssue in $controlInvalid.Keys) {
    $controlRow = Convert-EventXml $controlInvalid[$controlIssue]
    Assert ($controlRow.Schema -eq 'UnsupportedSchema' -and $controlRow.PayloadIssue -and
        $controlRow.PayloadIssue -notmatch 'private-marker' -and !$controlRow.SubjectUserSid -and
        !$controlRow.ActivityObject -and !$controlRow.ActivityOutcome) ('malformed protective control withheld for ' + $controlIssue)
}
