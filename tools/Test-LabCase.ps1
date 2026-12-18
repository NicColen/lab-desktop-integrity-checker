#requires -Version 5.1
# Independent host check for a local, quiescent copy of a V0.6 case.
# Only paths enumerated on disk may be opened. Never import the collector,
# execute case content, deserialize CLIXML objects or follow event paths.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$CaseDirectory,
    [Parameter(Mandatory=$true)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ManifestSHA256
)
Set-StrictMode -Version 2
$ErrorActionPreference='Stop'

function Assert-LocalEntry([string]$Path) {
    if (([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) -eq 0) { return }
    # Cloud file placeholders can carry the reparse attribute too. Reject
    # name-surrogate tags (including junctions and symbolic links) before descent.
    if (!('LdicVerifier.PathTags' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace LdicVerifier {
 public static class PathTags {
  [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
  struct FindData {
   public uint Attributes;
   public System.Runtime.InteropServices.ComTypes.FILETIME Created,Accessed,Written;
   public uint SizeHigh,SizeLow,ReparseTag,Reserved;
   [MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)] public string Name;
   [MarshalAs(UnmanagedType.ByValTStr,SizeConst=14)] public string ShortName;
  }
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
  static extern IntPtr FindFirstFile(string path, out FindData data);
  [DllImport("kernel32.dll")] static extern bool FindClose(IntPtr handle);
  public static bool Redirects(string path) {
   FindData data;
   IntPtr handle=FindFirstFile(path,out data);
   if(handle==new IntPtr(-1)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
   try { return (data.ReparseTag & 0x20000000U)!=0; }
   finally { FindClose(handle); }
  }
 }
}
'@
    }
    if ([LdicVerifier.PathTags]::Redirects($Path)) { throw 'Redirected paths are not allowed.' }
}

function Read-RunMetadata([string]$Path,[string]$State) {
    $settings=New-Object Xml.XmlReaderSettings
    $settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver=$null
    $stream=[IO.File]::OpenRead($Path)
    try {
        $reader=[Xml.XmlReader]::Create($stream,$settings)
        try {
            $doc=New-Object Xml.XmlDocument
            $doc.XmlResolver=$null
            $doc.Load($reader)
        } finally { $reader.Close() }
    } finally { $stream.Close() }
    $ns=New-Object Xml.XmlNamespaceManager($doc.NameTable)
    $ns.AddNamespace('p','http://schemas.microsoft.com/powershell/2004/04')
    $fields=@{}
    foreach ($node in $doc.SelectNodes('/p:Objs/p:Obj/p:MS/p:S | /p:Objs/p:Obj/p:MS/p:Obj[@N="Review"]/p:MS/p:I32',$ns)) {
        $fields.Add($node.GetAttribute('N'),$node.InnerText)
    }
    if ($fields.Tool -cne 'Lab Desktop Integrity Checker' -or $fields.Version -cnotin @('0.6.0-dev','0.6.1-dev','0.6.2-dev','0.6.3-dev','0.6.4-dev','0.6.5-dev') -or
        $fields.State -cne $State -or $fields.CaseReference -cnotmatch '\AC-[0-9a-f]{32}\z') {
        throw 'Unrecognized or unfinished V0.6 run checkpoint.'
    }
    return $fields
}

if ($CaseDirectory -match '^[\\/]{2}|::') { throw 'Use a local case copy.' }
$root=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CaseDirectory).TrimEnd('\')
if ($root -notmatch '\A[a-z]:\\[^:*?]+\z' -or
    [IO.DriveInfo]::new($root.Substring(0,1)).DriveType.ToString() -notin @('Fixed','Removable')) {
    throw 'Choose a local case folder below the drive root.'
}
$here=$root.Substring(0,3)
foreach ($name in $root.Substring(3).Split('\')) {
    $here=[IO.Path]::Combine($here,$name)
    Assert-LocalEntry $here
}
$files=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase)
$pending=[Collections.Stack]::new()
$pending.Push($root)
while ($pending.Count) {
    foreach ($path in [IO.Directory]::GetFileSystemEntries($pending.Pop())) {
        Assert-LocalEntry $path
        if ([IO.Directory]::Exists($path)) { $pending.Push($path); continue }
        $files.Add($path.Substring($root.Length+1),$path)
    }
}
$manifest=$files['manifest-sha256.csv']
if (!$manifest -or (Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash -ne $ManifestSHA256) {
    throw 'Missing manifest or SHA-256 mismatch against the independent digest.'
}
$listed=[Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($row in (Import-Csv -LiteralPath $manifest -Encoding UTF8)) {
    if (!$row.Path -or $row.Path -eq 'manifest-sha256.csv' -or $row.Bytes -cnotmatch '\A[0-9]+\z' -or
        $row.SHA256 -cnotmatch '\A[0-9a-fA-F]{64}\z' -or $listed.ContainsKey($row.Path)) {
        throw 'Invalid or duplicate manifest entry.'
    }
    $listed.Add($row.Path,$row)
}
if ($listed.Count -ne $files.Count-1) { throw 'File count differs from the manifest.' }
foreach ($key in $files.Keys) {
    if ($key -ceq 'manifest-sha256.csv') { continue }
    $row=$listed[$key]
    if (!$row -or $row.Path -cne $key -or [IO.FileInfo]::new($files[$key]).Length -ne [long]$row.Bytes -or
        (Get-FileHash -LiteralPath $files[$key] -Algorithm SHA256).Hash -ne $row.SHA256) {
        throw 'Unlisted file, missing entry, length or SHA-256 mismatch.'
    }
}
foreach ($name in @('run-start.clixml','run.clixml','coverage.csv','coverage.clixml','review.csv','events.csv',
        'observations.csv','correlations.csv','report.html','management-summary.html','activity.csv','file-device.csv','clock.csv','timezone.csv')) {
    if (!$listed.ContainsKey($name)) { throw "Missing required case output $name" }
}
$begin=Read-RunMetadata $files['run-start.clixml'] 'Started'
$run=Read-RunMetadata $files['run.clixml'] 'Collected'
foreach ($field in 'CaseReference','StartedUtc','Version','ModuleSHA256','ITPolicyMode','ITMapSHA256','PowerShell','OS') {
    if ($begin[$field] -cne $run[$field]) { throw "Case checkpoints disagree on $field." }
}
# Earlier kits could label an empty read NoMatches and did not count 1101.
$r7 = $run.Version -ceq '0.6.5-dev'

# A failed acquisition can still be perfectly preserved in transit. Check
# evidence claims separately, and report scope limitations even on success.
$sources=@{}
$unverified=0
$noMatches=0
$emptySources=$null
$auditLossEvents=$null
if ($r7) { $emptySources=0; $auditLossEvents=0 }
$verifiedRecords=0
foreach ($source in (Import-Csv -LiteralPath $files['coverage.csv'] -Encoding UTF8)) {
    if (!$source.Evidence) {
        if ($r7 -and $source.Status -in 'Matches','NoMatches','Empty') { throw 'Missing evidence for a completed read.' }
        continue
    }
    $leaf=[IO.Path]::GetFileName($source.Evidence)
    if ($leaf -cnotmatch '\A[0-9]{5,}\.(evtx|xml)\z' -or $source.Matches -notmatch '\A[0-9]+\z' -or
        $source.Records -notmatch '\A[0-9]+\z' -or [long]$source.Matches -gt [long]$source.Records) { throw 'Invalid source coverage.' }
    $sources.Add($leaf,@{Row=$source;Count=0;LossCount=0;LossFlags=0;EmptyFlags=0;Positions=@{}})
    if ($r7) {
        foreach ($field in 'ParseFailures','Unsupported','AuditLossEvents') {
            if ($source.$field -cnotmatch '\A[0-9]+\z') { throw "Invalid source count for $field." }
        }
        if ($source.Status -eq 'Empty') {
            if ($source.IntegrityStatus -cne 'Verified' -or [long]$source.Records -or [long]$source.Matches -or
                [long]$source.ParseFailures -or [long]$source.Unsupported -or [long]$source.AuditLossEvents) {
                throw 'Inconsistent Empty claim.'
            }
            $emptySources++
        }
        if ($source.Status -eq 'Matches' -and ($source.IntegrityStatus -cne 'Verified' -or
            ![long]$source.Matches -or [long]$source.ParseFailures -or [long]$source.Unsupported)) {
            throw 'Inconsistent Matches claim.'
        }
    }
    if ($source.Status -eq 'NoMatches') {
        if ($source.IntegrityStatus -ne 'Verified' -or [int]$source.Matches -ne 0 -or
            [int]$source.ParseFailures -or [int]$source.Unsupported -or
            ($r7 -and ![long]$source.Records)) { throw 'Inconsistent NoMatches claim.' }
        $noMatches++
    }
    if ($source.IntegrityStatus -ne 'Verified') { $unverified++; continue }
    $entry=$listed['evidence\'+$leaf]
    if (!$entry -or $source.AcquisitionStatus -ne 'Acquired' -or $entry.SHA256 -ne $source.EvidenceSHA256 -or
        $entry.SHA256 -ne $source.EvidenceHashAfterRead -or
        ($source.AcquisitionMethod -eq 'ByteCopy' -and ($entry.SHA256 -ne $source.SourceHashBefore -or
        $entry.SHA256 -ne $source.SourceHashAfter -or $entry.Bytes -ne $source.SourceBytes))) {
        throw 'Verified evidence claim disagrees with the copied bytes.'
    }
    $verifiedRecords+=[long]$source.Records
}
foreach ($key in $listed.Keys) {
    if ($key -match '\Aevidence\\([0-9]{5,}\.(evtx|xml))\z' -and !$sources.ContainsKey($Matches[1])) {
        throw 'Preserved source has no corresponding coverage row.'
    }
}
$review=@{}
$events=@{}
$flags=0
$expectedLinks=@{}
Import-Csv -LiteralPath $files['review.csv'] -Encoding UTF8 | ForEach-Object {
    $id=$_.ReviewId
    if ($id -cnotmatch '\AR[0-9]{6,10}\z' -or $_.CaseReference -cne $run.CaseReference) { throw 'Review reference mismatch.' }
    $review.Add($id,$true)
    if ($_.ItemType -ceq 'Coverage') {
        $flags++
        if ($r7 -and $_.SourceStatus -cin 'Empty','AuditLoss') {
            $source=$sources[$_.EvidenceFile]
            if (!$source -or $_.Source -cne $source.Row.Source -or $_.EvidenceIntegrity -cne 'Verified' -or
                $source.Row.IntegrityStatus -cne 'Verified' -or $_.EvidenceSHA256 -ne $source.Row.EvidenceSHA256) {
                throw 'Coverage warning disagrees with source evidence.'
            }
            if ($_.SourceStatus -ceq 'Empty') { $source.EmptyFlags++ } else { $source.LossFlags++ }
        }
    }
    elseif ($_.ItemType -ceq 'Event') {
        $source=$sources[$_.EvidenceFile]
        if (!$source -or $_.EvidenceSHA256 -ne $source.Row.EvidenceSHA256 -or $_.EvidenceIntegrity -ne $source.Row.IntegrityStatus -or
            $_.SourceStatus -ne $source.Row.Status -or $_.EvidencePosition -notmatch '\A[1-9][0-9]*\z' -or
            [long]$_.EvidencePosition -gt [long]$source.Row.Records -or $_.GroupId -cnotmatch '\AG[0-9]{6,10}\z') {
            throw 'Review event disagrees with source coverage.'
        }
        if ($source.Positions.ContainsKey($_.EvidencePosition)) { throw 'Duplicate candidate position in source.' }
        $source.Positions.Add($_.EvidencePosition,$true)
        if ($r7 -and $_.EventId -ceq '1101' -and $_.Schema -ceq 'DocumentedFields') {
            if ($_.Provider -cne 'Microsoft-Windows-Eventlog' -or $_.Channel -cne 'Security' -or
                $_.Version -cne '0' -or $_.Category -cne 'LogIntegrity' -or $_.ActorClass -cne 'Unknown' -or
                $_.SubjectPath -or $_.SubjectUserSid -or $_.TargetSid -or $_.MemberSid) {
                throw 'Invalid audit loss event or attribution.'
            }
            $source.LossCount++
        }
        $source.Count++
        $events.Add($id,$_)
        if ($_.LogonReviewId) { $expectedLinks.Add($id,$true) }
    } else { throw 'Unknown review item.' }
}
foreach ($source in $sources.Values) {
    if ($source.Count -ne [int]$source.Row.Matches) {throw 'Source candidate count mismatch.'}
    if (!$r7) { continue }
    if ($source.EmptyFlags -ne [int]($source.Row.Status -ceq 'Empty')) { throw 'Empty coverage warning mismatch.' }
    if ($source.LossCount -ne [long]$source.Row.AuditLossEvents) { throw 'Audit loss event count mismatch.' }
    # One warning per affected verified source, even if it also has a read gap.
    $verifiedLoss = $source.Row.IntegrityStatus -ceq 'Verified' -and $source.LossCount -gt 0
    if ($source.LossFlags -ne [int]$verifiedLoss) { throw 'Audit loss coverage warning mismatch.' }
    if ($verifiedLoss) { $auditLossEvents+=$source.LossCount }
}
$unmatched=$events.Clone()
Import-Csv -LiteralPath $files['events.csv'] -Encoding UTF8 | ForEach-Object {
    $original=$unmatched[$_.ReviewId]
    if (!$original) { throw 'Unexpected or duplicate event reference.' }
    foreach ($column in @('GroupId','EvidenceFile','EvidencePosition','EvidenceSHA256','EvidenceIntegrity','SourceStatus',
        'Computer','Channel','RecordId','RecordedTime','EventId','Provider','Version','Category','Schema',
        'ActorClass','ITMappingStatus','CompanyITAdminSid','SubjectPath','SubjectRole','SubjectUserSid',
        'TargetRole','TargetSid','TargetSidComparison','MemberSid','MemberSidComparison','LogonReviewId','PriorPathReviewId')) {
        if (![string]::Equals($original.$column,$_.$column,[StringComparison]::Ordinal)) { throw "Event and review disagree on $column" }
    }
    $unmatched.Remove($_.ReviewId)
}
if ($unmatched.Count) { throw 'Missing event reference.' }
$unmatched=$events.Clone()
$groups=@{}
Import-Csv -LiteralPath $files['observations.csv'] -Encoding UTF8 | ForEach-Object {
    $groups.Add($_.GroupId,$true)
    $members=$_.ReviewIds.Split(' ')
    if ($members.Length -ne [int]$_.Copies) {throw 'Group size mismatch.'}
    $refs=foreach ($id in $members) {
        $item=$unmatched[$id]
        if (!$item -or $item.GroupId -cne $_.GroupId) { throw 'Missing, duplicate or conflicting group member.' }
        $unmatched.Remove($id)
        $id+'='+$item.EvidenceFile+'#'+$item.EvidencePosition
    }
    if (($refs -join ' ') -cne $_.References) {throw 'Observation evidence positions disagree.'}
}
if ($unmatched.Count) {throw 'Ungrouped original records.'}
$linkCount=$expectedLinks.Count
Import-Csv -LiteralPath $files['correlations.csv'] -Encoding UTF8 | ForEach-Object {
    $item=$events[$_.ReviewId]
    $anchor=$events[$_.LogonReviewId]
    if (!$expectedLinks.ContainsKey($_.ReviewId) -or !$anchor -or $anchor.EventId -ne '4624' -or
        $item.EvidenceFile -cne $_.EvidenceFile -or $item.EvidenceSHA256 -ne $_.EvidenceSHA256 -or
        $item.EvidenceIntegrity -ne 'Verified' -or $item.SourceStatus -eq 'Partial' -or
        $item.LogonReviewId -cne $_.LogonReviewId -or $item.PriorPathReviewId -cne $_.PriorPathReviewId -or
        $item.EvidenceFile -ne $anchor.EvidenceFile -or $item.Computer -ne $anchor.Computer -or
        $item.SequenceStart -ne $anchor.SequenceStart -or [int]$item.EvidencePosition -le [int]$anchor.EvidencePosition) {
        throw 'Invalid session reference.'
    }
    if ($item.PriorPathReviewId) {
        $prior=$events[$item.PriorPathReviewId]
        if (!$prior -or $prior.LogonReviewId -cne $item.LogonReviewId -or $prior.PathBasis -ne 'Recorded' -or
            $item.PathBasis -ne 'Recorded' -or [int]$prior.EvidencePosition -ge [int]$item.EvidencePosition -or
            ![string]::Equals($prior.ObjectName,$item.ObjectName,[StringComparison]::Ordinal)) {
            throw 'Invalid previous path reference.'
        }
    }
    $expectedLinks.Remove($_.ReviewId)
}
if ($expectedLinks.Count) {throw 'Missing session reference.'}
foreach ($file in 'report.html','management-summary.html') {
    $page=[IO.File]::ReadAllText($files[$file])
    if (!$page.Contains('<code>'+$run.CaseReference+'</code>')) {throw 'Wrong case in report.'}
    $pattern=if ($file -eq 'report.html') {' id="(R[0-9]{6,10})"'} else {'\b(R[0-9]{6,10})\b'}
    $remaining=$review.Clone()
    foreach ($match in [regex]::Matches($page,$pattern)) {
        $id=$match.Groups[1].Value
        if (!$remaining.ContainsKey($id)) {throw 'Unexpected report reference.'}
        $remaining.Remove($id)
    }
    if ($remaining.Count) {throw 'Missing report reference.'}
}
$totals=@{ReviewItems=$review.Count;ObservationGroups=$groups.Count;CoverageFlags=$flags;SessionLinks=$linkCount;DuplicateCopies=($events.Count-$groups.Count)}
if ($r7) {
    $totals.EmptySources=$emptySources
    $totals.AuditLossEvents=$auditLossEvents
}
foreach ($key in $totals.Keys) {
    if ($run[$key] -cne [string]$totals[$key]) { throw "Run totals disagree on $key" }
}
if ((Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash -ne $ManifestSHA256) { throw 'Manifest changed during verification.' }
[pscustomobject]@{
    CaseReference=$run.CaseReference; Version=$run.Version; ManifestSHA256=$ManifestSHA256
    VerifiedFiles=$listed.Count; Sources=$sources.Count; UnverifiedSources=$unverified
    RecordsInVerifiedCopies=$verifiedRecords; NoMatchesSources=$noMatches; CoverageFlags=$flags
    EmptySources=$emptySources; AuditLossEvents=$auditLossEvents
    CandidateEvents=$events.Count; ObservationGroups=$groups.Count; SessionLinks=$linkCount
    Result='Inventory, bytes and report references agree. Assess coverage and original evidence separately.'
}
