# Only examine files enumerated inside the case. Never follow a path supplied
# by a manifest row, an event, or a note. The two CSVs are held open read-only
# through verification and lookup so those bytes cannot be edited in between.
function Get-VerifiedReviewItem($CasePath,$Digest,$ReviewId) {
    $manifest = [IO.Path]::Combine($CasePath,'manifest-sha256.csv')
    $review = [IO.Path]::Combine($CasePath,'review.csv')
    foreach ($file in @($manifest,$review)) {
        if (Test-RedirectingLink $file) { throw 'A case file is redirected.' }
    }
    $manifestLock = [IO.File]::OpenRead($manifest)
    $reviewLock = $null
    try {
        if ((Get-Sha256 $manifest) -ne $Digest) { throw 'Manifest SHA-256 differs from the reference digest.' }
        $reviewLock = [IO.File]::OpenRead($review)
        $expected = New-Object Collections.Hashtable ([StringComparer]::OrdinalIgnoreCase)
        Import-Csv -Path ([Management.Automation.WildcardPattern]::Escape($manifest)) | ForEach-Object {
            if (!$_.Path -or $_.Bytes -cnotmatch '\A[0-9]+\z' -or $_.SHA256 -cnotmatch '\A[0-9a-fA-F]{64}\z') {
                throw 'Invalid manifest row.'
            }
            if ($expected.ContainsKey($_.Path)) { throw 'Duplicate manifest path.' }
            $expected.Add($_.Path,$_)
        }
        foreach ($name in @('run-start.clixml','run.clixml','review.csv','coverage.csv')) {
            if (!$expected.ContainsKey($name)) { throw 'The manifest lacks required case files.' }
        }
        $reviewHash = $expected['review.csv'].SHA256
        $folders = New-Object Collections.Stack
        $folders.Push($CasePath)
        while ($folders.Count) {
            foreach ($path in [IO.Directory]::GetFileSystemEntries($folders.Pop())) {
                if (Test-RedirectingLink $path) { throw 'A case entry is redirected.' }
                if ([IO.Directory]::Exists($path)) { $folders.Push($path); continue }
                $relative = $path.Substring($CasePath.Length+1)
                if ($relative -ceq 'manifest-sha256.csv') { continue }
                $entry = $expected[$relative]
                if (!$entry -or $entry.Path -cne $relative) { throw 'Case contains an unlisted file.' }
                $fileInfo = New-Object IO.FileInfo($path)
                if ($fileInfo.Length -ne [long]$entry.Bytes -or (Get-Sha256 $path) -ne $entry.SHA256) {
                    throw 'Case file length or SHA-256 mismatch.'
                }
                $expected.Remove($relative)
            }
        }
        if ($expected.Count) { throw 'Case files listed in the manifest are missing.' }
        $items = @(Import-Csv -Path ([Management.Automation.WildcardPattern]::Escape($review)) |
            Where-Object { $_.ReviewId -ceq $ReviewId })
        if ($items.Count -ne 1 -or @('Event','Coverage') -cnotcontains $items[0].ItemType) {
            throw 'ReviewId must select exactly one event or coverage item in review.csv.'
        }
        if ($items[0].CaseReference -cnotmatch '\AC-[0-9a-f]{32}\z') { throw 'Invalid case reference.' }
        New-Row @{ReviewSHA256=$reviewHash; ItemType=$items[0].ItemType; CaseReference=$items[0].CaseReference}
    } finally {
        if ($reviewLock) { $reviewLock.Close() }
        $manifestLock.Close()
    }
}

# Each note belongs to one original review item in one verified case. It is
# independent of the collector, derived groups, and previous reviewer decisions.
function Add-LabReviewNote {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$CaseDirectory,
        [Parameter(Mandatory=$true)][string]$ManifestSHA256,
        [Parameter(Mandatory=$true)][string]$ReviewId,
        [Parameter(Mandatory=$true)][string]$Reviewer,
        [Parameter(Mandatory=$true)][ValidateSet('Open','Reviewed','Escalated')][string]$Decision,
        [Parameter(Mandatory=$true)][string]$Note,
        [string]$FollowUp=''
    )
    $ErrorActionPreference = 'Stop'
    if (!$Reviewer.Trim() -or !$Note.Trim()) { throw 'Supply a reviewer and a note.' }
    if ($ManifestSHA256 -cnotmatch '\A[0-9a-fA-F]{64}\z') { throw 'Supply the independently retained manifest SHA-256.' }
    if ($ReviewId -cnotmatch '\AR[0-9]{6,10}\z') { throw 'Use a review.csv item ID such as R000001.' }
    if (!$CaseDirectory.Trim() -or $CaseDirectory -match '^[\\/]{2}|::') { throw 'Specify a local case directory.' }
    $casePath = (Get-FullFileSystemPath $CaseDirectory).TrimEnd('\')
    if ($casePath -notmatch '\A[a-z]:\\[^:*?]+\z') { throw 'Specify a local case directory below a drive root.' }
    $drive = New-Object IO.DriveInfo($casePath.Substring(0,1))
    if (@('Fixed','Removable') -notcontains $drive.DriveType.ToString()) { throw 'Notes require local storage.' }
    Assert-NoRedirectingAncestors $casePath
    $parent = [IO.Directory]::GetParent($casePath)
    # A copy nested inside another case must never receive a sibling folder.
    for ($dir=$parent; $null -ne $dir; $dir=$dir.Parent) {
        foreach ($marker in @('run-start.clixml','run.clixml','review.csv')) {
            if (Test-Path -LiteralPath ([IO.Path]::Combine($dir.FullName,$marker))) {
                throw 'Move the case copy outside the enclosing case before writing notes.'
            }
        }
    }
    $digest = $ManifestSHA256.ToLowerInvariant()
    $item = Get-VerifiedReviewItem $casePath $digest $ReviewId
    $folder = [IO.Path]::Combine($parent.FullName,('LDIC-notes-' + $digest.Substring(0,16)))
    if (Test-Path -LiteralPath $folder) {
        if (Test-RedirectingLink $folder) { throw 'The notes directory is redirected.' }
        foreach ($existing in [IO.Directory]::GetFileSystemEntries($folder)) {
            if ([IO.Path]::GetFileName($existing) -cnotmatch '\AR[0-9]{6,10}-[0-9a-f]{32}\.xml(?:\.partial)?\z' -or
                [IO.Directory]::Exists($existing) -or (Test-RedirectingLink $existing)) {
                throw 'The notes directory contains an unexpected entry.'
            }
        }
    }

    $noteId = [Guid]::NewGuid().ToString('N')
    $fields = @{
        NoteId=$noteId; CaseReference=$item.CaseReference; ManifestSHA256=$digest; ReviewSHA256=$item.ReviewSHA256
        ReviewId=$ReviewId; ItemType=$item.ItemType; Reviewer=$Reviewer
        RecordedUtc=[DateTime]::UtcNow.ToString('o'); Decision=$Decision; Note=$Note; FollowUp=$FollowUp
    }
    # Serialize first. XML text nodes preserve multiline notes and quote markup.
    $settings = New-Object Xml.XmlWriterSettings
    $settings.Indent = $true
    $settings.NewLineHandling = [Xml.NewLineHandling]::Entitize
    $buffer = New-Object IO.MemoryStream
    try {
        $xml = [Xml.XmlWriter]::Create($buffer,$settings)
        try {
            $xml.WriteStartElement('LabReviewNote')
            foreach ($field in @('NoteId','CaseReference','ManifestSHA256','ReviewSHA256','ReviewId','ItemType','RecordedUtc',
                    'Reviewer','Decision','Note','FollowUp')) {
                $xml.WriteElementString($field,$fields[$field])
            }
            $xml.WriteEndElement()
        } finally { $xml.Close() }
        $bytes = $buffer.ToArray()
    } finally { $buffer.Close() }

    # Never replace a prior note. An interrupted write remains visibly partial.
    $null = [IO.Directory]::CreateDirectory($folder)
    if (Test-RedirectingLink $folder) { throw 'The notes directory is redirected.' }
    $path = [IO.Path]::Combine($folder,($ReviewId + '-' + $noteId + '.xml'))
    $partial = $path + '.partial'
    $stream = New-Object IO.FileStream($partial,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Close() }
    [IO.File]::Move($partial,$path)
    New-Row @{NotePath=$path; NoteSHA256=(Get-Sha256 $path); ReviewId=$ReviewId; ManifestSHA256=$digest}
}
