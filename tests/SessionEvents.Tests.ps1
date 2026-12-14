# The requester, successful session and failed logon target are different roles.
& {
    $provider = 'Microsoft-Windows-Security-Auditing'
    $requester = '<Data Name="SubjectUserSid">S-1-5-18</Data><Data Name="SubjectUserName">SYSTEM</Data><Data Name="SubjectDomainName">LAB</Data><Data Name="SubjectLogonId">0x3e7</Data>'
    $target = '<Data Name="TargetUserSid">S-1-5-21-31-32-33-1400</Data><Data Name="TargetUserName">&#x6D4B;&#x8BD5;</Data><Data Name="TargetDomainName">LAB</Data>'
    $session = $target + '<Data Name="TargetLogonId">0x82</Data>'
    $type = '<Data Name="LogonType">10</Data>'
    $success = '<EventData>' + $requester + $session + $type + '</EventData>'
    foreach ($version in 0,1,2) {
        $parsed = Convert-EventXml (Event $provider 4624 $version $success)
        Assert ($parsed.Category -eq 'Logon' -and $parsed.Schema -eq 'DocumentedFields' -and
            $parsed.Summary -match 'succeeded.*Remote interactive \(10\)' -and $parsed.SubjectUserSid -eq 'S-1-5-18' -and
            $parsed.TargetSid -eq 'S-1-5-21-31-32-33-1400' -and $parsed.TargetLogonId -eq '0x82' -and
            $parsed.TargetUserName.Length -eq 2) ('4624 v' + $version + ' distinguishes requesting SYSTEM from the new remote session')
    }
    $anonymous = '<Data Name="SubjectUserSid">S-1-0-0</Data><Data Name="SubjectLogonId">0x0</Data>'
    $parsed = Convert-EventXml (Event $provider 4624 2 ($success.Replace($requester,$anonymous).Replace('>10<','>3<')))
    Assert ($parsed.Schema -eq 'DocumentedFields' -and $parsed.SubjectUserSid -eq 'S-1-0-0' -and $parsed.Summary -match 'Network \(3\)') '4624 permits a NULL requester without treating the network account as the actor'
    $failure = '<EventData>' + $requester + $target.Replace('S-1-5-21-31-32-33-1400','S-1-0-0') + $type + '<Data Name="Status">0xc000006d</Data><Data Name="SubStatus">0x0</Data></EventData>'
    $xml = (Event $provider 4625 0 $failure).Replace('</System>', '<Keywords>0x8010000000000000</Keywords></System>')
    $parsed = Convert-EventXml $xml
    Assert ($parsed.Schema -eq 'DocumentedFields' -and $parsed.Summary -match 'attempt failed.*0xc000006d' -and
        $parsed.SubjectUserSid -eq 'S-1-5-18' -and !$parsed.TargetLogonId -and $parsed.TargetRole -eq 'Attempted account') '4625 retains a failed attempt without requiring a new session ID'
    Assert ((Convert-EventXml ($xml.Replace('0x8010','0x8020'))).Schema -eq 'UnsupportedSchema') '4625 flags contradictory audit success keywords'
    Assert ((Convert-EventXml ($xml.Replace('0xc000006d',''))).PayloadIssue -match 'Status') '4625 flags incomplete failure details'
    Assert ((Convert-EventXml (Event $provider 4624 3 $success)).Schema -eq 'UnsupportedSchema') 'future 4624 version is retained for review'
    Assert ((Convert-EventXml (Event $provider 4624 2 ($success.Replace('>10<','>999<')))).PayloadIssue -match 'LogonType') 'unrecognized logon types remain unclassified'
    $connection = '<Data Name="AccountName">Operator</Data><Data Name="AccountDomain">LAB</Data><Data Name="LogonID">0x82</Data><Data Name="SessionName">Console</Data><Data Name="ClientName">Unknown</Data><Data Name="ClientAddress">LOCAL</Data>'
    $lock = $session + '<Data Name="SessionId">3</Data>'
    foreach ($case in @(
        @(4634,($session + $type),'session ended'),
        @(4647,$session,'initiated logoff'),
        @(4778,$connection,'reconnected'),
        @(4779,$connection,'disconnected'),
        @(4800,$lock,'workstation locked'),
        @(4801,$lock,'workstation unlocked')
    )) {
        $parsed = Convert-EventXml (Event $provider $case[0] 0 ('<EventData>' + $case[1] + '</EventData>'))
        Assert ($parsed.Category -eq 'Session' -and $parsed.Schema -eq 'DocumentedFields' -and $parsed.Summary -match $case[2] -and
            $parsed.TargetLogonId -eq '0x82' -and !$parsed.SubjectPath -and !$parsed.SubjectUserSid) ($case[0].ToString() + ' preserves session context without inferring an actor')
    }
    $injected = '<EventData>' + $connection + $requester + $session + '</EventData>'
    $parsed = Convert-EventXml (Event $provider 4779 0 $injected)
    Assert (!$parsed.TargetSid -and !$parsed.SubjectUserSid -and $parsed.TargetUserName -eq 'Operator' -and $parsed.ClientAddress -eq 'LOCAL') '4779 ignores unrelated SID fields and retains the documented account and client'
    $badId = '<EventData>' + $connection.Replace('LogonID','LogonId') + '</EventData>'
    Assert ((Convert-EventXml (Event $provider 4778 0 $badId)).PayloadIssue -cmatch 'LogonID') '4778 requires the exact XML field LogonID'
    Assert ((Convert-EventXml (Event $provider 4801 0 ('<EventData>' + $session + '</EventData>'))).PayloadIssue -match 'SessionId') '4801 identifies a missing session ID'
}
