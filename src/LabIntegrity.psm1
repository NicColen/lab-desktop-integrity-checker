#requires -Version 2.0
# Runtime deliberately avoids PowerShell 3+ syntax and external modules.
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$script:CollectorVersion = '0.6.5-dev'
$script:ActorPolicy = 'Compare supported subject SIDs. Keep session and affected accounts separate. Human review required.'

$script:ModuleDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $script:ModuleDirectory 'SourceSelection.ps1')
. (Join-Path $script:ModuleDirectory 'AuditEvents.ps1')
. (Join-Path $script:ModuleDirectory 'Review.ps1')
. (Join-Path $script:ModuleDirectory 'DesktopPolicy.ps1')
. (Join-Path $script:ModuleDirectory 'AccountEvents.ps1')
. (Join-Path $script:ModuleDirectory 'SessionEvents.ps1')
. (Join-Path $script:ModuleDirectory 'FileScope.ps1')
. (Join-Path $script:ModuleDirectory 'FileEvents.ps1')
. (Join-Path $script:ModuleDirectory 'DeviceEvents.ps1')
. (Join-Path $script:ModuleDirectory 'FileReview.ps1')
. (Join-Path $script:ModuleDirectory 'AutomationEvents.ps1')
. (Join-Path $script:ModuleDirectory 'SoftwareEvents.ps1')
. (Join-Path $script:ModuleDirectory 'ControlEvents.ps1')
. (Join-Path $script:ModuleDirectory 'ReliabilityEvents.ps1')
. (Join-Path $script:ModuleDirectory 'Associations.ps1')
. (Join-Path $script:ModuleDirectory 'ManagementSummary.ps1')
. (Join-Path $script:ModuleDirectory 'ReviewNotes.ps1')

function New-Row($Values) { New-Object PSObject -Property $Values }
function Get-LabRowFields($Row) {
    # The collector builds rows from note properties. Use named data fields
    # only, without depending on the intrinsic wrapper under strict mode.
    if ($null -eq $Row) { throw 'Unexpected null report row.' }
    $fields = @{}
    foreach ($member in (Get-Member -InputObject $Row -MemberType NoteProperty -ErrorAction Stop)) {
        $name = $member.Name
        $fields[$name] = $Row.$name
    }
    if (!$fields.Count) { throw 'Report row has no data fields.' }
    return $fields
}
function Test-RedirectingLink($Path) {
    if (([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) -eq 0) { return $false }
    # Cloud placeholders also have ReparsePoint: reject only name-surrogate tags.
    if (-not ('LabIntegrity.NativePath' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace LabIntegrity {
 public static class NativePath {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
  public struct FindData {
   public uint Attributes;
   public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
   public uint SizeHigh, SizeLow, Reserved0, Reserved1;
   [MarshalAs(UnmanagedType.ByValTStr, SizeConst=260)] public string Name;
   [MarshalAs(UnmanagedType.ByValTStr, SizeConst=14)] public string Alternate;
  }
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern IntPtr FindFirstFile(string path, out FindData data);
  [DllImport("kernel32.dll")] static extern bool FindClose(IntPtr handle);
  public static bool Redirects(string path) {
   FindData data;
   IntPtr handle=FindFirstFile(path, out data);
   if (handle==new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error());
   try { return (data.Reserved0 & 0x20000000U)!=0; }
   finally { FindClose(handle); }
  }
 }
}
'@ -ErrorAction Stop
    }
    [LabIntegrity.NativePath]::Redirects($Path.TrimEnd('\'))
}
function Assert-NoRedirectingAncestors($Path) {
    $current = $Path
    while ($current) {
        if (Test-Path -LiteralPath $current) {
            if (Test-RedirectingLink $current) { throw ('Redirecting reparse path is not allowed: '+$current) }
        }
        $current = Split-Path -Path $current -Parent
    }
}
function Get-Sha256($Path) {
    $stream = [IO.File]::OpenRead($Path)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','').ToLowerInvariant() }
    finally { $stream.Close(); $sha.Clear() }
}
# Record all code contributing to the run, including separately loaded helpers.
$script:ToolSHA256 = @{}
foreach ($file in @('LabIntegrity.psm1','SourceSelection.ps1','AuditEvents.ps1','Review.ps1','DesktopPolicy.ps1','AccountEvents.ps1','SessionEvents.ps1',
        'FileScope.ps1','FileEvents.ps1','DeviceEvents.ps1','FileReview.ps1',
        'AutomationEvents.ps1','SoftwareEvents.ps1','ControlEvents.ps1','ReliabilityEvents.ps1',
        'Associations.ps1','ManagementSummary.ps1','ReviewNotes.ps1')) {
    $script:ToolSHA256[$file] = Get-Sha256 (Join-Path $script:ModuleDirectory $file)
}
$launcher = Join-Path (Split-Path -Parent $script:ModuleDirectory) 'Invoke-LabDesktopIntegrityChecker.ps1'
if ([IO.File]::Exists($launcher)) {
    $script:ToolSHA256['Invoke-LabDesktopIntegrityChecker.ps1'] = Get-Sha256 $launcher
}
function Get-FullFileSystemPath($Path) {
    $provider = $null; $drive = $null
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path,[ref]$provider,[ref]$drive)
    if ($provider.Name -ne 'FileSystem') { throw 'Only filesystem paths are supported' }
    [IO.Path]::GetFullPath($full)
}
function Write-Provenance($Value,$Path) {
    # Reserve the exact literal file first: legacy -Path resolves escaped existing paths.
    $reservation = New-Object IO.FileStream($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    $reservation.Close()
    $Value | Export-Clixml -Path ([Management.Automation.WildcardPattern]::Escape($Path)) -Depth 8 -ErrorAction Stop
}
# Windows PowerShell 2 can start with System.Core absent from the loaded
# assemblies. Resolve the installed framework by identity, never a USB DLL.
# Resolving types alone does not create a session or access any logs.
function Get-LabEventApi {
    $version = '4.0.0.0'
    if ([Environment]::Version.Major -eq 2) { $version = '3.5.0.0' }
    try {
        $core = [Reflection.Assembly]::Load("System.Core, Version=$version, Culture=neutral, PublicKeyToken=b77a5c561934e089")
        $api = @{}
        foreach ($name in @('EventLogConfiguration','EventLogSession','EventLogReader','PathType')) {
            $api[$name] = $core.GetType(('System.Diagnostics.Eventing.Reader.' + $name),$true)
        }
        return $api
    } catch {
        throw (New-Object System.TypeLoadException 'Windows event reader unavailable in the installed .NET Framework.')
    }
}
function Get-LabEventReaderStatus {
    # Type resolution alone missed the PS2 constructor failure. Exercise the
    # actual file reader without opening a channel or creating a probe file.
    $probe = [IO.Path]::Combine([Environment]::SystemDirectory,('LDIC-' + [Guid]::NewGuid().ToString('N') + '.evtx'))
    try {
        $reader = New-EvidenceReader $probe
    } catch {
        $ex = $_.Exception
        while ($ex) {
            if ($ex.GetType().FullName -ceq 'System.Diagnostics.Eventing.Reader.EventLogNotFoundException') {
                return 'Ready'
            }
            $ex = $ex.InnerException
        }
        return 'RuntimeUnavailable'
    }
    if ($reader) { $reader.Dispose() }
    return 'RuntimeUnavailable'
}
function Get-ChannelConfiguration($Channel) {
    $api = Get-LabEventApi
    [Activator]::CreateInstance($api.EventLogConfiguration, [object[]]@($Channel))
}
function Get-DefaultArchiveRoot { Join-Path $env:SystemRoot 'System32\winevt\Logs' }
function Export-ChannelEvidence($Channel,$Destination) {
    $api = Get-LabEventApi
    $session = [Activator]::CreateInstance($api.EventLogSession)
    try { $session.ExportLog($Channel,[Enum]::Parse($api.PathType,'LogName'),'*',$Destination) } finally { $session.Dispose() }
}
function New-EvidenceReader([string]$Path) {
    $api = Get-LabEventApi
    # A full export needs no query filter. Use PowerShell's constructor binder
    # and the installed framework's exact type, including on CLR 2 / System.Core 3.5.
    $fileMode = [Enum]::Parse($api.PathType,'FilePath')
    New-Object -TypeName $api.EventLogReader.AssemblyQualifiedName -ArgumentList $Path,$fileMode -ErrorAction Stop
}
function Read-SafeXml($Text,[xml]$Document) {
    # Fill the caller's document directly. Avoid returning XML through the
    # legacy pipeline or depending on the XML adapter for write-only setters.
    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.ProhibitDtd = $true
    $settings.set_XmlResolver($null)
    $Document.set_XmlResolver($null)
    $sr = New-Object IO.StringReader($Text)
    try {
        $reader = [System.Xml.XmlReader]::Create($sr,$settings)
        try { $Document.Load($reader) } finally { $reader.Close() }
    } finally { $sr.Close() }
}
function Test-AuditTime([string]$Value) {
    # XmlConvert also accepts bare dates and times. Require a timestamp with a zone.
    if ($Value -cnotmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$') { return $false }
    try {
        [void][Xml.XmlConvert]::ToDateTimeOffset($Value)
        return $true
    } catch [FormatException] {
        return $false
    } catch [ArgumentException] {
        # A well-shaped offset can still exceed the DateTimeOffset range.
        return $false
    }
}
# Windows PowerShell 2 cannot reliably index XmlNodeList with brackets.
# Use its Item method after checking the count throughout the parsers.
function Get-AuditKeywordOutcome($System,$Ns) {
    $keywords = $System.SelectNodes('e:Keywords',$Ns)
    if (!$keywords.Count) { return 'Missing' }
    if ($keywords.Count -ne 1 -or $keywords.Item(0).SelectSingleNode('*') -or
        $keywords.Item(0).get_InnerText() -notmatch '\A0x[0-9a-f]{1,16}\z') { return 'Invalid' }
    $bits = [Convert]::ToInt64($keywords.Item(0).get_InnerText().Substring(2),16)
    # StandardEventKeywords masks. Offline XML needs no event reader assembly.
    $success = $bits -band [long]9007199254740992
    $failure = $bits -band [long]4503599627370496
    if ($success -and $failure) { return 'Invalid' }
    if ($success) { return 'Success' }
    if ($failure) { return 'Failure' }
    return 'Unknown'
}

function Convert-EventXml($Text,[bool]$CheckOrder=$true,$ReviewOptions=$null) {
    $doc = New-Object System.Xml.XmlDocument
    Read-SafeXml $Text $doc
    $ns = New-Object System.Xml.XmlNamespaceManager($doc.get_NameTable())
    $ns.AddNamespace('e','http://schemas.microsoft.com/win/2004/08/events/event')
    $s = $doc.SelectSingleNode('/e:Event/e:System',$ns)
    if ($null -eq $s) { throw 'Unsupported event envelope' }
    $providerNode = $s.SelectSingleNode('e:Provider',$ns)
    $idNode = $s.SelectSingleNode('e:EventID',$ns)
    if ($null -eq $providerNode -or $null -eq $idNode) { throw 'Missing provider or EventID' }
    $provider = $providerNode.GetAttribute('Name'); $id = $idNode.get_InnerText()
    $channelName = ''
    $channelNode = $s.SelectSingleNode('e:Channel',$ns)
    if ($channelNode) { $channelName = $channelNode.get_InnerText() }
    $recordComputer = ''
    $computerNodes = $doc.SelectNodes('/e:Event/e:System/e:Computer',$ns)
    if ($computerNodes.Count -eq 1 -and !$computerNodes.Item(0).SelectSingleNode('*')) {
        $recordComputer = $computerNodes.Item(0).get_InnerText()
    }
    $activity = $null
    $recordId = ''
    $recordTime = ''
    $idValue = $s.SelectSingleNode('e:EventRecordID',$ns)
    if ($idValue) { $recordId = $idValue.get_InnerText() }
    $timeValue = $s.SelectSingleNode('e:TimeCreated',$ns)
    if ($timeValue) { $recordTime = $timeValue.GetAttribute('SystemTime') }
    $skipped = ''
    $folderScope = $null
    if ($null -ne $ReviewOptions) {
        $folderScope = $ReviewOptions.Scope
        if ($provider -ceq 'Microsoft-Windows-Security-Auditing' -and $channelName -ceq 'Security' -and
            $id -eq '4688' -and !$ReviewOptions.IncludeProcessCreation) { $skipped = 'ProcessCreation' }
        if ($provider -ceq 'Microsoft-Windows-PowerShell' -and $channelName -ceq 'Microsoft-Windows-PowerShell/Operational' -and
            $id -eq '4104' -and !$ReviewOptions.IncludeScriptMetadata) { $skipped = 'ScriptMetadata' }
    }
    $ns.AddNamespace('c','http://manifests.microsoft.com/win/2004/08/windows/eventlog')
    $isSecurityAudit = $provider -eq 'Microsoft-Windows-Security-Auditing'
    $isClockAudit = $isSecurityAudit -and $id -eq '4616'
    $isRegistryAudit = $isSecurityAudit -and $id -eq '4657'
    $accountEvent = $isSecurityAudit -and @('4720','4722','4724','4725','4726','4732','4733','4672') -contains $id
    $sessionEvent = $isSecurityAudit -and @('4624','4625','4634','4647','4778','4779','4800','4801') -contains $id
    $fileEvent = $isSecurityAudit -and @('4656','4663','4660','4670') -contains $id
    $deviceEvent = $isSecurityAudit -and $id -eq '6416'
    $isClearAudit = $provider -eq 'Microsoft-Windows-Eventlog' -and $id -eq '1102'
    $eventDataPath = '/e:Event/e:EventData'
    $clearancePath = '/e:Event/e:UserData/c:LogFileCleared'
    $fieldPath = "$eventDataPath/e:Data | $clearancePath/c:*"
    if ($isSecurityAudit) { $payloadPath = $eventDataPath; $fieldPath = "$payloadPath/e:Data" }
    if ($isClearAudit) { $payloadPath = $clearancePath; $fieldPath = "$payloadPath/c:*" }
    $fields = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $ambiguousFields = $false
    $timeZonePathSeen = $false
    $startupSeen = $false
    $dataNodes = @()
    if (!$skipped) { $dataNodes = $doc.SelectNodes($fieldPath,$ns) }
    foreach ($n in $dataNodes) {
        $name = $n.get_LocalName()
        if ($n.get_NamespaceURI() -ceq $s.get_NamespaceURI()) { $name = $n.GetAttribute('Name') }
        if (-not $name) { continue }
        if ($isRegistryAudit -and $name -ceq 'ObjectName') {
            if ($n.get_InnerText() -match '\\Control\\TimeZoneInformation(?:\\|$)') { $timeZonePathSeen = $true }
            if ($n.get_InnerText() -match $script:StartupKeyPattern) { $startupSeen = $true }
        }
        if ($fields.ContainsKey($name)) {
            $ambiguousFields = $true
            $fields[$name] = $null
        } elseif ($n.SelectSingleNode('*')) {
            # Nested markup cannot supply a scalar field by concatenating its descendants.
            $fields[$name] = $null
        } else {
            $fields[$name] = $n.get_InnerText()
        }
    }
    $version = ''; $v = $s.SelectSingleNode('e:Version',$ns); if ($v) { $version = $v.get_InnerText() }
    $category = 'Unrelated'; $schema = 'NotApplicable'; $old = ''; $new = ''
    $requiredFields = @()
    $summary = ''
    $subjectPath = ''
    $auditEvent = $null
    $issues = @()
    $securityRule = $accountEvent -or $sessionEvent -or $fileEvent -or $deviceEvent
    if ($securityRule) {
        $eventChannel = $s.SelectSingleNode('e:Channel',$ns)
        if ($null -eq $eventChannel -or $eventChannel.get_InnerText() -ceq 'Security') {
            if ($accountEvent) {
                $identityEvent = Get-AccountEvent $id $version $fields $s $ns
            } elseif ($fileEvent) {
                $identityEvent = Get-FileAuditEvent $id $version $fields $s $ns
            } elseif ($deviceEvent) {
                $identityEvent = Get-DeviceEvent $id $version $fields $s $ns
            } else {
                $identityEvent = Get-SessionEvent $id $version $fields $s $ns
                $subjectPath = $identityEvent.SubjectPath
            }
            if (!$sessionEvent -and $identityEvent.Schema -eq 'DocumentedFields') { $subjectPath = 'EventData' }
            $category = $identityEvent.Category
            $summary = $identityEvent.Summary
            $schema = $identityEvent.Schema
            if ($identityEvent.PayloadIssue) { $issues += $identityEvent.PayloadIssue }
        }
    } elseif ($isClockAudit) {
        $category = 'Clock'; $schema = 'UnsupportedSchema'
        $summary = 'System clock change'
        if (@('0','1') -contains $version) {
            $subjectPath = 'EventData'
            $requiredFields = @('PreviousTime','NewTime','SubjectUserSid','SubjectUserName','SubjectDomainName','SubjectLogonId')
            if ($version -eq '1') { $requiredFields += @('ProcessId','ProcessName') }
            $old = [string]$fields['PreviousTime']
            $new = [string]$fields['NewTime']
        }
    } elseif ($provider -eq 'Microsoft-Windows-Kernel-General' -and $id -eq '1') {
        $category = 'ClockCandidate'; $schema = 'BuildValidationRequired'
        $summary = 'Kernel clock change candidate'
        if ($fields.ContainsKey('OldTime')) { $old = $fields['OldTime'] }; if ($fields.ContainsKey('NewTime')) { $new = $fields['NewTime'] }
    } elseif ($provider -eq 'Microsoft-Windows-Kernel-General' -and @('22','24') -contains $id) {
        $category = 'TimeZoneCandidate'; $schema = 'BuildValidationRequired'
        $summary = 'Time-zone update candidate'
    } elseif ($provider -eq 'Microsoft-Windows-Eventlog' -and @('1102','104') -contains $id) {
        $category = 'LogIntegrity'; $schema = 'BuildValidationRequired'
        $summary = 'Event log clear candidate'
        if ($isClearAudit) {
            $summary = 'Security audit log cleared'
            $schema = 'UnsupportedSchema'
            if ($version -eq '0') {
                $subjectPath = 'UserData/LogFileCleared'
                $requiredFields = @('SubjectUserSid','SubjectUserName','SubjectDomainName','SubjectLogonId')
            }
        }
    } elseif ($provider -eq 'Microsoft-Windows-Time-Service') {
        $category = 'TimeServiceContext'; $schema = 'BuildValidationRequired'
        $summary = 'Windows time service activity'
    } elseif ($provider -eq 'EventLog' -and $id -eq '6013') {
        $category = 'TimeZoneContext'; $schema = 'BuildValidationRequired'
        $summary = 'System uptime and time-zone context'
    } elseif ($timeZonePathSeen) {
        $category = 'TimeZoneRegistryCandidate'; $schema = 'BuildValidationRequired'
        $summary = 'Time-zone registry value change candidate'
        if ($version -eq '0') {
            $subjectPath = 'EventData'
            $requiredFields = @('ObjectName','SubjectUserSid','SubjectUserName','SubjectDomainName','SubjectLogonId')
        }
    } elseif (@('4719','1100','1101','1104','1105','1108') -contains $id) {
        $auditEvent = Get-AuditIntegrityEvent $provider $id $version $doc $ns
        if ($null -ne $auditEvent) {
            $category = $auditEvent.Category
            $summary = $auditEvent.Summary
            $schema = $auditEvent.Schema
            if ($auditEvent.PayloadIssue) { $issues += $auditEvent.PayloadIssue }
            if ($category -eq 'AuditPolicy' -and $schema -eq 'DocumentedFields') { $subjectPath = 'EventData' }
        }
    } elseif (!$skipped -and $script:ActivityIds.ContainsKey($id)) {
        if (@('4688','4697','4698','4699','4700','4701','4702') -contains $id) {
            if ($provider -ceq 'Microsoft-Windows-Security-Auditing' -and $channelName -ceq 'Security') {
                $activity = Get-AutomationEvent $id $version $fields $s $ns
            }
        } elseif (@('4946','4947','4948','1116','1117','5007') -contains $id) {
            $activity = Get-ControlEvent $id $version $fields $s $ns $provider $channelName
        } elseif (@('7045','1033','1034','1035','11707','11708','11724','19','20','4104','4657') -contains $id) {
            $activity = Get-SoftwareEvent $id $version $fields $s $ns $provider $channelName $folderScope $recordComputer $startupSeen
        } else {
            $activity = Get-ReliabilityEvent $id $version $fields $s $ns $provider $channelName
        }
        if ($null -ne $activity) {
            $category = $activity.Category
            $schema = $activity.Schema
            $summary = $activity.Summary
            $subjectPath = $activity.SubjectPath
            if ($activity.PayloadIssue) { $issues += $activity.PayloadIssue }
            if ($s.SelectNodes('e:EventRecordID',$ns).Count -ne 1 -or $s.SelectSingleNode('e:EventRecordID/*',$ns) -or
                $recordId -cnotmatch '\A[0-9]{1,20}\z' -or $null -eq ($recordId -as [uint64])) {
                $recordId = ''
                $schema = 'UnsupportedSchema'
                $issues += 'Missing, invalid or ambiguous record ID'
            }
            if ($s.SelectNodes('e:TimeCreated',$ns).Count -ne 1 -or $s.SelectSingleNode('e:TimeCreated/*',$ns) -or
                !(Test-AuditTime $recordTime)) {
                $recordTime = ''
                $schema = 'UnsupportedSchema'
                $issues += 'Missing, invalid or ambiguous recorded time'
            }
            if ($doc.SelectNodes('/e:Event/e:System',$ns).Count -ne 1 -or
                $doc.SelectNodes('/e:Event/e:EventData',$ns).Count -ne 1 -or
                $doc.SelectSingleNode('/e:Event/e:UserData | /e:Event/e:EventData/e:Data/*',$ns) -or
                $s.SelectSingleNode('e:Channel/* | e:Provider/* | e:EventID/* | e:Version/*',$ns) -or
                $s.SelectNodes('e:Channel',$ns).Count -ne 1 -or $s.SelectNodes('e:Provider',$ns).Count -ne 1 -or
                $s.SelectNodes('e:EventID',$ns).Count -ne 1 -or $s.SelectNodes('e:Version',$ns).Count -ne 1) {
                $schema = 'UnsupportedSchema'
                $issues += 'Unexpected or ambiguous activity envelope'
            }
        }
    }
    if ($requiredFields.Count) {
        if ($doc.SelectNodes($payloadPath,$ns).Count -ne 1) {
            $issues += "Expected one $payloadPath element"
        }
        foreach ($name in $requiredFields) {
            $value = ([string]$fields[$name]).Trim()
            if (-not $value) {
                $issues += "Missing or unusable $name"
            } elseif (@('PreviousTime','NewTime') -contains $name -and -not (Test-AuditTime $value)) {
                $issues += "Invalid timestamp in $name"
            }
        }
        if ($issues.Count) { $schema = 'UnsupportedSchema' }
        elseif (!$isRegistryAudit) { $schema = 'DocumentedFields' }
    }
    if ($ambiguousFields -and $category -ne 'Unrelated' -and $null -eq $auditEvent) {
        $schema = 'UnsupportedSchema'; $old = ''; $new = ''
        $issues += 'Duplicate payload field'
    }
    $values = @{Provider=$provider;EventId=$id;Version=$version;Category=$category;Schema=$schema;PayloadIssue=($issues -join '. ');PreviousTime=$old;NewTime=$new;RecordId='';RecordedTime='';Channel=$channelName;Computer=$recordComputer;SubjectUserName='';PayloadXml='';PayloadHandling='';SkippedRule=$skipped}
    # An unsupported activity can have an empty object name and still counts.
    $values.IsActivity = ($null -ne $activity)
    if ($null -ne $activity -or $isRegistryAudit) {
        $values.PayloadHandling = 'PreservedSourceOnly'
    } elseif ($category -ne 'Unrelated') {
        $values.PayloadXml = $doc.get_DocumentElement().get_OuterXml()
        $values.PayloadHandling = 'MatchedXml'
    }
    if ($null -ne $activity) {
        if ($schema -eq 'UnsupportedSchema') {
            $subjectPath = ''
            $summary = 'Unverified ' + $category + ' event ' + $id
            $values.ActivityObject = ''
            $values.ActivityDetail = ''
            $values.ActivityOutcome = ''
        } else {
            $values.ActivityObject = $activity.ActivityObject
            $values.ActivityDetail = $activity.ActivityDetail
            $values.ActivityOutcome = $activity.ActivityOutcome
        }
    }
    $values.RecordId = $recordId
    $values.RecordedTime = $recordTime
    $values.Summary = $summary
    $values.SubjectPath = $subjectPath
    foreach ($key in @('SubjectUserName','SubjectUserSid','SubjectDomainName','SubjectLogonId')) {
        $values[$key] = ''
        if ($null -ne $auditEvent) {
            $values[$key] = [string]$auditEvent.$key
        } elseif ($subjectPath) {
            $values[$key] = [string]$fields[$key]
        }
    }
    if ($null -eq $activity -and ($subjectPath -or $securityRule) -and $category -ne 'Unrelated' -and
        ($values.Channel -cne 'Security' -or $doc.SelectNodes('/e:Event/e:System',$ns).Count -ne 1 -or
        $doc.SelectNodes('/e:Event/e:EventData | /e:Event/e:UserData',$ns).Count -ne 1 -or
        $s.SelectSingleNode('e:Channel/* | e:Provider/* | e:EventID/* | e:Version/*',$ns) -or
        $s.SelectNodes('e:Channel',$ns).Count -ne 1 -or $s.SelectNodes('e:Provider',$ns).Count -ne 1 -or
        $s.SelectNodes('e:EventID',$ns).Count -ne 1 -or $s.SelectNodes('e:Version',$ns).Count -ne 1)) {
        $values.Schema = 'UnsupportedSchema'
        $values.PayloadIssue = ($issues + 'Unexpected or ambiguous Security event envelope') -join '. '
    }
    if ($category -ne 'Unrelated') { Set-IdentityDetails $values $fields }
    if ($category -eq 'DeviceRecognition') { Set-DeviceDetails $values $fields }
    if ($category -eq 'FileAudit') {
        Set-FileAuditDetails $values $fields $identityEvent
        # Never infer a path via an ambiguous envelope or conflicting payload.
        if ($doc.SelectNodes('/e:Event/e:System',$ns).Count -ne 1 -or
            $doc.SelectNodes('/e:Event/e:EventData | /e:Event/e:UserData',$ns).Count -ne 1) {
            $values.ObjectName = ''
        }
    }
    # Intervening records can break source continuity even when filtered out.
    if ($CheckOrder -or $category -eq 'FileAudit') {
        $values.OrderUnambiguous = ($doc.SelectNodes('/e:Event/e:System',$ns).Count -eq 1 -and
            $s.SelectNodes('e:TimeCreated',$ns).Count -eq 1 -and $s.SelectNodes('e:EventRecordID',$ns).Count -eq 1 -and
            $s.SelectNodes('e:Channel',$ns).Count -eq 1 -and $s.SelectNodes('e:EventID',$ns).Count -eq 1 -and
            $s.SelectNodes('e:Provider',$ns).Count -eq 1 -and $id -cmatch '\A[0-9]+\z' -and
            !$s.SelectSingleNode('e:EventRecordID/* | e:TimeCreated/* | e:EventID/* | e:Channel/* | e:Provider/*',$ns))
    }
    if ($null -ne $ReviewOptions -and $category -ne 'Unrelated') {
        foreach ($column in $script:AssociationColumns) { $values[$column] = '' }
        $values.Trace = $null
    }
    New-Row $values
}
function Get-XmlFailureLocation($Failure) {
    # Include only known diagnostic codes and this project's script names.
    # Messages, source lines and arbitrary error IDs can contain event data.
    $detail = $Failure.Exception.GetType().Name
    $id = ([string]$Failure.FullyQualifiedErrorId).Split(',')[0]
    if (@('TypeNotFound','MethodNotFound','PropertyNotFoundStrict','PropertyAssignmentException',
        'MethodCountCouldNotFindBest','CannotFindAppropriateCtor','InvokeMethodOnNull',
        'CannotIndex','VariableIsUndefined','CannotConvertArgument','ParameterBindingFailed') -ccontains $id) {
        $detail += ' / ' + $id
    }
    $info = $Failure.InvocationInfo
    if ($info -and $info.ScriptName -and $info.ScriptLineNumber -gt 0) {
        $leaf = [IO.Path]::GetFileName($info.ScriptName)
        if ($leaf -cmatch '\A(?:LabIntegrity\.psm1|[A-Za-z]+\.ps1)\z') {
            $detail += ' / ' + $leaf + ' line ' + $info.ScriptLineNumber
        }
    }
    return $detail
}
function Get-FailureStatus($ErrorRecord) {
    $ex = $ErrorRecord.Exception
    while ($ex) {
        if ($ex -is [UnauthorizedAccessException] -or $ex -is [Security.SecurityException]) { return 'AccessFailure' }
        if ($ex -is [IO.FileNotFoundException] -or $ex -is [IO.DirectoryNotFoundException]) { return 'Unavailable' }
        if ($ex -is [System.Management.Automation.ItemNotFoundException] -or $ex -is [System.Management.Automation.DriveNotFoundException]) { return 'Unavailable' }
        # The diagnostic path must work even when System.Core could not load.
        if ($ex.GetType().FullName -ceq 'System.Diagnostics.Eventing.Reader.EventLogNotFoundException') { return 'Unavailable' }
        if ($ex -is [System.TypeLoadException]) { return 'RuntimeUnavailable' }
        if ($ex -is [ComponentModel.Win32Exception] -and $ex.NativeErrorCode -eq 5) { return 'AccessFailure' }
        # Exception.HResult is not a public getter on .NET 3.5.
        $code = [Runtime.InteropServices.Marshal]::GetHRForException($ex) -band 65535
        if ($code -eq 5) { return 'AccessFailure' }
        $ex = $ex.InnerException
    }
    return 'ReadFailure'
}
function Write-TableCsv($Rows,$Path,$Columns) {
    # Write one quoted row at a time instead of duplicating every PSObject
    # and keeping the entire CSV in memory. Never evaluate field contents.
    $stream = New-Object IO.FileStream($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    $writer = $null
    try {
        $writer = New-Object IO.StreamWriter($stream,(New-Object Text.UTF8Encoding($true)))
        $writer.WriteLine('"' + ($Columns -join '","') + '"')
        # PowerShell 2 can enter foreach once for a null collection.
        if ($null -eq $Rows) { return }
        $cells = New-Object 'string[]' $Columns.Count
        foreach ($row in $Rows) {
            $fields = Get-LabRowFields $row
            for ($i=0; $i -lt $Columns.Count; $i++) {
                $value = [string]$fields[$Columns[$i]]
                if ($value -match '^\s*[=+@-]') { $value = "'" + $value }
                $cells[$i] = $value.Replace('"','""')
            }
            $writer.WriteLine('"' + ($cells -join '","') + '"')
        }
    } finally { if ($writer) { $writer.Close() } else { $stream.Close() } }
}
function Invoke-LabCollection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$OutputDirectory,
        [string[]]$ArchiveRoot=@(),
        [string[]]$Channels=@('Security','System','Microsoft-Windows-Time-Service/Operational'),
        [switch]$OfflineOnly,
        [string[]]$XmlFixture=@(),
        [string[]]$ArchiveFile=@(),
        [switch]$SkipAutomaticArchives,
        [switch]$PreviewOnly,
        [switch]$IncludeProcessCreation,
        [switch]$IncludeScriptMetadata,
        [string]$CompanyITAdminSid,
        [string]$CompanyITAdminMap,
        [string]$ExpectedMapSHA256,
        [string]$FileReviewPaths,
        [string]$ExpectedFileScopeSHA256
    )
    $ErrorActionPreference = 'Stop'
    Assert-CompanyITAdminSid $CompanyITAdminSid
    $desktopPolicy = $null
    $policyMode = 'NotConfigured'
    $mapHash = ''
    $mapCount = 0
    if ($CompanyITAdminSid) { $policyMode = 'SingleAccount' }
    if ($PSBoundParameters.ContainsKey('CompanyITAdminMap')) {
        if ($CompanyITAdminSid -or !$CompanyITAdminMap.Trim()) {
            throw 'Supply a desktop IT map or one company IT SID. They cannot be combined.'
        }
        $desktopPolicy = Read-DesktopPolicy $CompanyITAdminMap $ExpectedMapSHA256
        $policyMode = 'PerDesktop'
        $mapHash = $desktopPolicy.SHA256
        $mapCount = $desktopPolicy.ByComputer.Count
    } elseif ($ExpectedMapSHA256) { throw 'An expected map digest requires an IT map.' }
    $scope = $null
    $scopeHash = ''
    $scopeCount = 0
    if ($PSBoundParameters.ContainsKey('FileReviewPaths')) {
        if (!$FileReviewPaths.Trim()) { throw 'FileReviewPaths requires an approved path list.' }
        $scope = Read-FileScope $FileReviewPaths $ExpectedFileScopeSHA256
        $scopeHash = $scope.SHA256
        $scopeCount = $scope.Count
    } elseif ($ExpectedFileScopeSHA256) { throw 'An expected file scope digest requires a file path list.' }
    $reviewOptions = @{Scope=$scope;IncludeProcessCreation=[bool]$IncludeProcessCreation;IncludeScriptMetadata=[bool]$IncludeScriptMetadata;
        CaseReference=('C-' + [Guid]::NewGuid().ToString('N'))}
    # Selecting individual files alone must not add live logs or sibling archives.
    if ($PSBoundParameters.ContainsKey('ArchiveFile')) {
        if (!$ArchiveFile) { throw 'ArchiveFile requires at least one EVTX file.' }
        if (!$PSBoundParameters.ContainsKey('Channels')) { $OfflineOnly = $true }
        $SkipAutomaticArchives = $true
    }
    if ($PSBoundParameters.ContainsKey('ArchiveRoot') -and !$ArchiveRoot) { throw 'ArchiveRoot requires at least one directory.' }
    if (!$Channels -or $OfflineOnly) {
        $OfflineOnly = $true
        $Channels = @()
    }
    foreach ($channel in $Channels) {
        if (!$channel.Trim()) { throw 'Channel names must contain text.' }
        if ($channel.Trim() -eq 'Microsoft-Windows-PowerShell/Operational' -and !$IncludeScriptMetadata) {
            throw 'PowerShell Operational needs explicit -IncludeScriptMetadata authorization. Its full export can contain sensitive script text.'
        }
    }
    $out = (Get-FullFileSystemPath $OutputDirectory).TrimEnd('\')
    $ArchiveRoot = @($ArchiveRoot | ForEach-Object {
        if (-not ([string]$_).Trim()) { throw 'ArchiveRoot must name a directory.' }
        Get-FullFileSystemPath $_
    })
    $ArchiveFile = @($ArchiveFile | ForEach-Object {
        $filePath = Get-FullFileSystemPath $_
        $relativePath = $filePath.Substring([IO.Path]::GetPathRoot($filePath).Length)
        if ([IO.Path]::GetExtension($filePath) -ne '.evtx' -or $relativePath -match '[:*?]') {
            throw 'ArchiveFile requires a literal EVTX file path.'
        }
        $filePath
    })
    $XmlFixture = @($XmlFixture | ForEach-Object { Get-FullFileSystemPath $_ })
    Assert-NoRedirectingAncestors $out
    if (Test-Path -LiteralPath $out) { throw 'Output directory must not already exist' }
    # Reject overlapping inputs before creating output; no output may become evidence.
    foreach ($root in @($ArchiveRoot)+@($ArchiveFile)+@($XmlFixture)) {
        Assert-NoRedirectingAncestors $root
        $full = $root.TrimEnd('\')
        if ($out -eq $full -or $out.StartsWith($full+'\',[StringComparison]::OrdinalIgnoreCase) -or $full.StartsWith($out.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Input and output paths must not overlap' }
    }
    $automaticArchives = -not ($OfflineOnly -or $SkipAutomaticArchives)
    $started = [DateTime]::UtcNow.ToString('o')
    $evidence = Join-Path $out 'evidence'
    if (-not $PreviewOnly) {
        $null = New-Item -ItemType Directory -Path $out -ErrorAction Stop
        $null = New-Item -ItemType Directory -Path $evidence
        $startRecord = New-Row @{
            Tool='Lab Desktop Integrity Checker'; Version=$script:CollectorVersion; CaseReference=$reviewOptions.CaseReference
            ModuleSHA256=(Get-Sha256 $MyInvocation.MyCommand.Module.Path)
            ToolSHA256=$script:ToolSHA256; ActorPolicy=$script:ActorPolicy
            AssociationPolicy=$script:AssociationPolicy
            ITPolicyMode=$policyMode; ITMapSHA256=$mapHash; ITMapEntries=$mapCount
            FileScopeSHA256=$scopeHash; FileScopeEntries=$scopeCount
            IncludeProcessCreation=[bool]$IncludeProcessCreation; IncludeScriptMetadata=[bool]$IncludeScriptMetadata
            State='Started'; StartedUtc=$started; OS=[Environment]::OSVersion.VersionString
            PowerShell=$PSVersionTable.PSVersion.ToString(); OutputDirectory=$out
            ArchiveRoots=$ArchiveRoot; ArchiveFiles=$ArchiveFile; Channels=$Channels
            OfflineOnly=[bool]$OfflineOnly; SkipAutomaticArchives=[bool]$SkipAutomaticArchives
            SyntheticXml=$XmlFixture; CompanyITAdminSid=$CompanyITAdminSid
        }
        Write-Provenance $startRecord (Join-Path $out 'run-start.clixml')
    }
    $coverage = New-Object Collections.ArrayList; $sources = New-Object Collections.ArrayList
    $seen = @{}
    $roots = New-Object Collections.ArrayList
    foreach ($r in $ArchiveRoot) { $null = $roots.Add((New-Row @{Path=$r;Recurse=$true;Filter='*.evtx'})) }
    if ($automaticArchives) {
        $null = $roots.Add((New-Row @{Path=(Get-DefaultArchiveRoot);Recurse=$false;Filter='Archive-*.evtx'}))
    }
    if (-not $OfflineOnly) {
        foreach ($channel in $Channels) {
            $channelSource = New-Row @{Kind='Channel';Source=$channel;Path='';Enabled=$null;Status='MetadataOnly';Error=''}
            $null = $sources.Add($channelSource)
            try {
                $cfg = Get-ChannelConfiguration $channel
                try {
                    $meta = New-Row @{Channel=$channel;Enabled=$cfg.IsEnabled;LogFilePath=$cfg.LogFilePath;MaximumSize=$cfg.MaximumSizeInBytes;LogMode=[string]$cfg.LogMode}
                    if (-not $PreviewOnly) {
                        Write-Provenance $meta (Join-Path $evidence ('channel-'+$sources.Count+'.clixml'))
                    }
                    $path = [Environment]::ExpandEnvironmentVariables($cfg.LogFilePath)
                    $channelSource.Enabled = $cfg.IsEnabled
                    $channelSource.Path = $path
                    if ($automaticArchives -and $path) {
                        $null = $roots.Add((New-Row @{Path=(Split-Path $path -Parent);Recurse=$false;Filter='Archive-*.evtx'}))
                    }
                } finally { $cfg.Dispose() }
            } catch {
                $channelSource.Status = Get-FailureStatus $_
                $channelSource.Error = $_.ToString()
                $null = $coverage.Add((New-Row @{Kind='Metadata';Source=$channel;Status=$channelSource.Status;Error=$channelSource.Error}))
            }
        }
    }
    foreach ($archive in $ArchiveFile) {
        if (-not $seen.ContainsKey($archive)) {
            $seen[$archive] = $true
            $null = $sources.Add((New-Row @{Kind='File';Source=$archive}))
        }
    }
    $searched = @{}
    foreach ($root in $roots) {
        $key = [IO.Path]::GetFullPath($root.Path)+'|'+$root.Recurse+'|'+$root.Filter
        if ($searched.ContainsKey($key)) { continue }; $searched[$key]=$true
        $queue = New-Object Collections.Queue; $queue.Enqueue($root.Path)
        while ($queue.Count) {
            $dir = [string]$queue.Dequeue()
            try {
                $item = Get-Item -LiteralPath $dir -Force -ErrorAction Stop
                if (-not $item.PSIsContainer) { throw 'Archive root must be a directory' }
                if (Test-RedirectingLink $item.FullName) { throw 'Redirecting reparse directories are not followed' }
                $items = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop)
                $found = 0
                foreach ($f in $items) {
                    if ($f.PSIsContainer) {
                        if ($root.Recurse) {
                            if (-not (Test-RedirectingLink $f.FullName)) { $queue.Enqueue($f.FullName) }
                            else { $null = $coverage.Add((New-Row @{Kind='Discovery';Source=$f.FullName;Status='SkippedReparsePoint';Error='Reparse directory was not traversed'})) }
                        }
                        continue
                    }
                    if ($f.Name -notlike $root.Filter) { continue }; $found++
                    if (-not $seen.ContainsKey($f.FullName)) { $seen[$f.FullName]=$true; $null = $sources.Add((New-Row @{Kind='File';Source=$f.FullName})) }
                }
                $null = $coverage.Add((New-Row @{Kind='Discovery';Source=$dir;Status='Discovered';Error=('EVTX files found: '+$found)}))
            } catch { $null = $coverage.Add((New-Row @{Kind='Discovery';Source=$dir;Status=(Get-FailureStatus $_);Error=$_.ToString()})) }
        }
    }
    foreach ($fixture in $XmlFixture) { $null = $sources.Add((New-Row @{Kind='SyntheticXml';Source=[IO.Path]::GetFullPath($fixture)})) }
    if ($PreviewOnly) {
        $previewOptions = @{
            Sources=$sources; Coverage=$coverage; OutputDirectory=$out
            ArchiveRoots=$ArchiveRoot; ArchiveFiles=$ArchiveFile
            OfflineOnly=[bool]$OfflineOnly; AutomaticArchives=$automaticArchives
            CompanyITAdminSid=$CompanyITAdminSid
        }
        $preview = New-CollectionPreview @previewOptions
        $preview | Add-Member NoteProperty ITPolicyMode $policyMode
        $preview | Add-Member NoteProperty ITMapSHA256 $mapHash
        $preview | Add-Member NoteProperty ITMapEntries $mapCount
        $preview | Add-Member NoteProperty FileScopeSHA256 $scopeHash
        $preview | Add-Member NoteProperty FileScopeEntries $scopeCount
        $preview | Add-Member NoteProperty IncludeProcessCreation ([bool]$IncludeProcessCreation)
        $preview | Add-Member NoteProperty IncludeScriptMetadata ([bool]$IncludeScriptMetadata)
        if ($IncludeProcessCreation) { [void]$preview.Warnings.Add('Process creation can produce large reports. Check available memory and storage.') }
        if ($IncludeScriptMetadata) { [void]$preview.Warnings.Add('Script metadata enabled. The complete source can contain private script text.') }
        if (!$scope) {
            [void]$preview.Warnings.Add('File review is disabled. Supply approved folders in FileReviewPaths.csv to include audited file operations.')
        } else {
            [void]$preview.Warnings.Add('File review filters reported events only. Full preserved logs may contain other activity. Use authorized lab sources only.')
        }
        return $preview
    }
    if (!$sources.Count) {
        $null = $coverage.Add((New-Row @{Kind='Selection';Source='Input selection';Status='NoSources';Error='No files or channels were selected or discovered.'}))
    }
    $events = New-Object Collections.ArrayList
    $index = 0
    foreach ($source in $sources) {
        $index++; $extension = '.evtx'; if ($source.Kind -eq 'SyntheticXml') { $extension = '.xml' }
        $dest = Join-Path $evidence (('{0:D5}' -f $index)+$extension)
        $method = 'ByteCopy'; if ($source.Kind -eq 'Channel') { $method = 'LogicalChannelExport' }
        $row = New-Row @{Kind=$source.Kind;Source=$source.Source;AcquisitionMethod=$method;AcquisitionStatus='NotAcquired';IntegrityStatus='NotVerified';SourceBytes='';SourceLastWriteTimeUtc='';Status='Pending';Evidence=$dest;SourceHashBefore='';SourceHashAfter='';EvidenceSHA256='';EvidenceHashAfterRead='';Records=0;Matches=0;Unsupported=0;ParseFailures=0;FirstRecordId='';FirstRecordedTime='';LastRecordId='';LastRecordedTime='';StartedUtc=[DateTime]::UtcNow.ToString('o');FinishedUtc='';Error=''}
        $fileState = @{Pending=$null}
        $sequence = @{Start=0;Reason='Start of source'}
        foreach ($key in $script:ActivityChannelColumns + @('SecurityRecords','AuditLossEvents','FileMatches','DeviceMatches','FileReviewSkipped','FileComputerUnmapped',
                'FileOutsideScope','FilePathUnusable','UnlinkedDeletes','ActivityMatches','ProcessCreationSkipped','ScriptMetadataSkipped','SourceOnlyPayloads')) {
            $row | Add-Member NoteProperty $key 0
        }
        $row | Add-Member NoteProperty FileReviewStatus 'Pending'
        $row | Add-Member NoteProperty FileReviewIssue ''
        $null = $coverage.Add($row); $reader = $null; $writer = $null
        $sourceEvents = New-Object Collections.ArrayList
        Write-Provenance $row (Join-Path $evidence (('{0:D5}' -f $index)+'-start.clixml'))
        try {
            if ($source.Kind -eq 'Channel') {
                Export-ChannelEvidence $source.Source $dest
            } else {
                $info = Get-Item -LiteralPath $source.Source -Force -ErrorAction Stop
                Assert-NoRedirectingAncestors $source.Source
                $row.SourceBytes = $info.Length; $row.SourceLastWriteTimeUtc = $info.LastWriteTimeUtc.ToString('o')
                $row.SourceHashBefore = Get-Sha256 $source.Source
                [IO.File]::Copy($source.Source,$dest,$false)
                $row.SourceHashAfter = Get-Sha256 $source.Source
            }
            $row.EvidenceSHA256 = Get-Sha256 $dest
            if ($source.Kind -ne 'Channel' -and ($row.SourceHashBefore -ne $row.SourceHashAfter -or $row.SourceHashBefore -ne $row.EvidenceSHA256)) { $row.IntegrityStatus='Mismatch'; throw 'Source changed or evidence hash mismatch; retained copy is not verified' }
            $row.AcquisitionStatus='Acquired'; $row.IntegrityStatus='Verified'
            $writer = New-Object IO.StreamWriter((Join-Path $evidence (('{0:D5}' -f $index)+'-matches.xml')),$false,(New-Object Text.UTF8Encoding($true)))
            $writer.WriteLine('<Events>')
            if ($source.Kind -ne 'SyntheticXml') {
                $reader = New-EvidenceReader $dest
            }
            $fixtureDone = $false
            while ($true) {
                $record = $null
                if ($source.Kind -eq 'SyntheticXml') {
                    if ($fixtureDone) { break }; $fixtureDone=$true; $row.Records++; $xml = [IO.File]::ReadAllText($dest)
                } else {
                    $record = $reader.ReadEvent(); if ($null -eq $record) { break }
                    $row.Records++
                    try { $xml = $record.ToXml() } finally { $record.Dispose() }
                }
                try { $parsed = Convert-EventXml $xml $true $reviewOptions }
                catch {
                    $fileState.Pending = $null
                    $sequence.Start = 0
                    $sequence.Reason = 'Parse failure'
                    $row.ParseFailures++
                    # XML error messages can echo parts of restricted text.
                    if ($row.ParseFailures -le 5) { $row.Error += ' XML parse error at source position ' + $row.Records + ' (' + (Get-XmlFailureLocation $_) + ').' }
                    continue
                }
                if ($parsed.SkippedRule -eq 'ProcessCreation') { $row.ProcessCreationSkipped++ }
                if ($parsed.SkippedRule -eq 'ScriptMetadata') { $row.ScriptMetadataSkipped++ }
                switch -CaseSensitive ($parsed.Channel) {
                    'System' { $row.SystemRecords++ }
                    'Application' { $row.ApplicationRecords++ }
                    'Microsoft-Windows-Windows Defender/Operational' { $row.DefenderRecords++ }
                    'Microsoft-Windows-PowerShell/Operational' { $row.PowerShellRecords++ }
                }
                if (-not $row.FirstRecordId) { $row.FirstRecordId=$parsed.RecordId; $row.FirstRecordedTime=$parsed.RecordedTime }
                $row.LastRecordId=$parsed.RecordId; $row.LastRecordedTime=$parsed.RecordedTime
                Update-RecordSequence $sequence $parsed $row.Records
                if (Test-ReviewRecord $fileState $parsed $row $scope) {
                    Set-RecordTrace $parsed $xml $sequence $row.Records ($events.Count+1)
                    $row.Matches++
                    # Count validated notices in this copy. Windows does not
                    # say how many records were lost in each notice.
                    if ($parsed.Category -eq 'LogIntegrity' -and $parsed.EventId -ceq '1101' -and $parsed.Schema -eq 'DocumentedFields') {
                        $row.AuditLossEvents++
                    }
                    if (@('UnsupportedSchema','BuildValidationRequired') -contains $parsed.Schema) { $row.Unsupported++ }
                    if ($parsed.PayloadHandling -eq 'PreservedSourceOnly') { $row.SourceOnlyPayloads++ }
                    else { $writer.WriteLine($parsed.PayloadXml) }
                    if ($parsed.IsActivity) { $row.ActivityMatches++ }
                    $parsed | Add-Member NoteProperty Source $source.Source
                    $parsed | Add-Member NoteProperty EvidenceSHA256 $row.EvidenceSHA256
                    $parsed | Add-Member NoteProperty EvidenceIntegrity 'Verified'
                    $null = $events.Add($parsed)
                    $null = $sourceEvents.Add($parsed)
                } elseif ($parsed.Category -eq 'FileAudit' -or $parsed.SkippedRule -eq 'ProcessCreation') {
                    # A withheld subject may contradict the current logon ID.
                    # Do not extract more fields or retain an out-of-scope path.
                    $sequence.Start = 0
                    $sequence.Reason = 'Activity excluded from review'
                }
            }
            if (!$row.Records) { $row.Status='Empty' }
            elseif ($row.ParseFailures) { $row.Status='Partial' }
            elseif ($row.Unsupported) { $row.Status='UnsupportedSchema' }
            elseif ($row.Matches) { $row.Status='Matches' } else { $row.Status='NoMatches' }
        } catch {
            if ($row.IntegrityStatus -eq 'Mismatch') { $row.Status='IntegrityFailure' }
            elseif ($row.Records) { $row.Status='Partial' } else { $row.Status=Get-FailureStatus $_ }
            $row.Error += $_.ToString()
        } finally {
            try { if ($reader) { $reader.Dispose() } } catch { if ($row.Status -ne 'IntegrityFailure') { $row.Status='Partial' }; $row.Error += ' Reader close: '+$_.ToString() }
            try { if ($writer) { try { $writer.WriteLine('</Events>'); $writer.Flush() } finally { $writer.Close() } } } catch { if ($row.Status -ne 'IntegrityFailure') { $row.Status='Partial' }; $row.Error += ' XML close: '+$_.ToString() }
            # Even failed acquisition can leave a partial file worth retaining and hashing.
            if ([IO.File]::Exists($dest)) {
                try {
                    $row.EvidenceHashAfterRead = Get-Sha256 $dest
                    if (-not $row.EvidenceSHA256) { $row.EvidenceSHA256=$row.EvidenceHashAfterRead }
                    elseif ($row.EvidenceSHA256 -ne $row.EvidenceHashAfterRead) { $row.Status='IntegrityFailure'; $row.IntegrityStatus='Mismatch'; $row.Error += ' Evidence changed during read.' }
                } catch { if ($row.Status -ne 'IntegrityFailure') { $row.Status='Partial' }; $row.IntegrityStatus='NotVerified'; $row.Error += ' Final evidence hash: '+$_.ToString() }
            } elseif ($row.AcquisitionStatus -eq 'Acquired') {
                $row.Status='IntegrityFailure'; $row.IntegrityStatus='Mismatch'; $row.Error += ' Acquired evidence disappeared during read.'
            }
            Complete-FileReview $row $scope
            foreach ($eventRow in $sourceEvents) {
                $eventRow.EvidenceIntegrity = $row.IntegrityStatus
                Set-EventReview $eventRow $row $CompanyITAdminSid $desktopPolicy
            }
            $row.FinishedUtc=[DateTime]::UtcNow.ToString('o')
            Write-Provenance $row (Join-Path $evidence (('{0:D5}' -f $index)+'-end.clixml'))
        }
    }
    $columns = @('Source','Kind','Status','AcquisitionMethod','AcquisitionStatus','IntegrityStatus','SourceBytes','SourceLastWriteTimeUtc','Evidence','EvidenceSHA256','EvidenceHashAfterRead','SourceHashBefore','SourceHashAfter','Records','Matches','Unsupported','ParseFailures','FirstRecordId','FirstRecordedTime','LastRecordId','LastRecordedTime','StartedUtc','FinishedUtc','Error')
    $columns += @('SecurityRecords','AuditLossEvents','FileReviewStatus','FileMatches','DeviceMatches','FileReviewSkipped','FileComputerUnmapped',
        'FileOutsideScope','FilePathUnusable','UnlinkedDeletes','FileReviewIssue')
    $columns += $script:ActivityChannelColumns + @('ActivityMatches','ProcessCreationSkipped','ScriptMetadataSkipped','SourceOnlyPayloads')
    Write-TableCsv $coverage (Join-Path $out 'coverage.csv') $columns
    $eventColumns = @('Source','EvidenceSHA256','EvidenceIntegrity','Provider','EventId','Version','Category','Schema','RecordId','RecordedTime','Channel','Computer','PreviousTime','NewTime','SubjectUserName','PayloadXml','PayloadIssue')
    $eventColumns += @('SubjectDomainName','SubjectUserSid','SubjectLogonId','SubjectPath',
        'ActorClass','CompanyITAdminSid','ReviewFlag','ReviewReason','Summary','SourceStatus','EvidenceFile')
    $eventColumns += $script:IdentityColumns + @('ITMappingStatus','TargetSidComparison','MemberSidComparison')
    $eventColumns += $script:FileColumns + $script:FileLinkColumns + $script:DeviceColumns
    $presentation = New-ReviewPresentation $events
    $eventColumns += $script:ActivityColumns + $script:AssociationColumns
    Write-TableCsv $events (Join-Path $out 'events.csv') $eventColumns
    Write-TableCsv @($events | Where-Object { $_.Category -like 'Clock*' }) (Join-Path $out 'clock.csv') $eventColumns
    Write-TableCsv @($events | Where-Object { $_.Category -like 'TimeZone*' }) (Join-Path $out 'timezone.csv') $eventColumns
    Write-Provenance $coverage (Join-Path $out 'coverage.clixml')
    $review = Write-ReviewReport $events $coverage $out $CompanyITAdminSid $desktopPolicy $scope $reviewOptions $presentation
    $run = $startRecord
    $run.State = 'Collected'
    $run | Add-Member NoteProperty FinishedUtc ([DateTime]::UtcNow.ToString('o'))
    $run | Add-Member NoteProperty Culture ([Globalization.CultureInfo]::CurrentCulture.Name)
    $run | Add-Member NoteProperty Computer $env:COMPUTERNAME
    $run | Add-Member NoteProperty Review $review
    $run | Add-Member NoteProperty TimestampCaution 'Collector and event times use an untrusted system clock. Record order is source-local. NoMatches does not prove no changes.'
    Write-Provenance $run (Join-Path $out 'run.clixml')
    $hashes = @(Get-ChildItem -LiteralPath $out -Recurse -Force -ErrorAction Stop | Where-Object { -not $_.PSIsContainer } | ForEach-Object { New-Row @{Path=$_.FullName.Substring($out.Length+1);SHA256=(Get-Sha256 $_.FullName);Bytes=$_.Length} })
    Write-TableCsv $hashes (Join-Path $out 'manifest-sha256.csv') @('Path','SHA256','Bytes')
    New-Row @{OutputDirectory=$out;Sources=$sources.Count;CandidateEvents=$events.Count;Coverage=$coverage;Review=$review;
        CaseReference=$reviewOptions.CaseReference;ManifestSHA256=(Get-Sha256 (Join-Path $out 'manifest-sha256.csv'))}
}
Export-ModuleMember -Function Invoke-LabCollection,Convert-EventXml,Get-Sha256,Get-FailureStatus,Get-LabEventReaderStatus,Add-LabReviewNote
