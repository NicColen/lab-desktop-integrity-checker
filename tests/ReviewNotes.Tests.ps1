& {
    # A literal bracket path and both kinds of review item exercise the offline
    # reviewer workflow through the exported command, without any live records.
    $homeDir = Join-Path $testRoot 'reviewer'
    $casePath = Join-Path $homeDir 'copy[1]'
    $null = [IO.Directory]::CreateDirectory($homeDir)
    $null = Invoke-LabCollection -OfflineOnly -OutputDirectory $casePath -XmlFixture @($clockPath,$incompleteClockPath)
    $manifest = Join-Path $casePath 'manifest-sha256.csv'
    $digest = Get-Sha256 $manifest
    $folderName = 'LDIC-notes-' + $digest.Substring(0,16)
    $folder = Join-Path $homeDir $folderName
    $review = Join-Path $casePath 'review.csv'
    $rows = @(Import-Csv -Path ([Management.Automation.WildcardPattern]::Escape($review)))
    $eventId = @($rows | Where-Object { $_.ItemType -eq 'Event' })[0].ReviewId
    $gapId = @($rows | Where-Object { $_.ItemType -eq 'Coverage' })[0].ReviewId
    $snapshot = @{}
    foreach ($file in [IO.Directory]::GetFiles($casePath,'*',[IO.SearchOption]::AllDirectories)) {
        $snapshot[$file] = Get-Sha256 $file
    }
    $noteText = '=1+1 <Decision>Reviewed</Decision> & ' + [char]0x6d4b + [char]0x8bd5 + [Environment]::NewLine + 'Second line'
    $options = @{
        CaseDirectory=$casePath; ManifestSHA256=$digest.ToUpperInvariant(); ReviewId=$eventId
        Reviewer='QA & QA'; Decision='Open'; Note=$noteText; FollowUp='Was this maintenance approved?'
    }
    function Assert-NoteRefused($Changes,$Pattern,$Description) {
        $argsCopy = $options.Clone()
        foreach ($name in $Changes.Keys) { $argsCopy[$name] = $Changes[$name] }
        $blocked = $false
        try { $null = Add-LabReviewNote @argsCopy } catch { $blocked = $_.Exception.Message -match $Pattern }
        Assert $blocked $Description
    }
    Assert-NoteRefused @{ManifestSHA256=('0'*64)} 'reference digest' 'notes require the independently retained digest'
    Assert-NoteRefused @{ReviewId='R987654'} 'exactly one' 'notes reject an absent review reference'
    Assert-NoteRefused @{ReviewId='..\R000001'} 'item ID' 'notes reject a reference containing a path'
    Assert-NoteRefused @{Reviewer='  '} 'reviewer' 'notes reject unnamed reviewers'
    Assert-NoteRefused @{Note='  '} 'supply' 'notes reject an empty explanation'
    Assert-NoteRefused @{Decision='Invalid'} '.' 'notes reject an unrecognized review decision'
    Assert (![IO.Directory]::Exists($folder)) 'invalid notes leave no output directory'
    $first = Add-LabReviewNote @options
    $doc = New-Object Xml.XmlDocument
    $doc.Load($first.NotePath)
    $entry = $doc.DocumentElement
    Assert ([IO.Path]::GetDirectoryName($first.NotePath) -ceq $folder -and $entry.ReviewId -ceq $eventId -and
        $entry.ItemType -ceq 'Event' -and $entry.CaseReference -ceq $rows[0].CaseReference -and $entry.ManifestSHA256 -ceq $digest -and
        $entry.ReviewSHA256 -ceq (Get-Sha256 $review)) 'a separate sibling note binds to the case digest and original review item'
    Assert ($entry.Note -ceq $noteText -and $entry.Reviewer -ceq $options.Reviewer -and $entry.Decision -ceq 'Open' -and
        $entry.FollowUp -ceq $options.FollowUp) 'notes preserve Chinese text, newlines and unresolved questions while escaping markup'
    $options.Decision = 'Reviewed'
    $options.Note = 'Second opinion'
    $options.Remove('FollowUp')
    $second = Add-LabReviewNote @options
    $options.ReviewId = $gapId
    $options.Decision = 'Escalated'
    $third = Add-LabReviewNote @options
    $doc.Load($third.NotePath)
    Assert ($doc.DocumentElement.ItemType -ceq 'Coverage' -and $doc.DocumentElement.ReviewId -ceq $gapId -and
        $doc.DocumentElement.Decision -ceq 'Escalated') 'notes can address a coverage gap separately'
    Assert ($first.NotePath -ne $second.NotePath -and [IO.Directory]::GetFiles($folder).Length -eq 3 -and
        (Get-Sha256 $first.NotePath) -ceq $first.NoteSHA256 -and (Get-Sha256 $second.NotePath) -ceq $second.NoteSHA256) 'a later decision never overwrites the first note or its open question'

    # Build disposable copies with simulated storage faults. Never change the
    # original case, the input fixtures or any retained evidence.
    $fixtures = Join-Path $homeDir 'invalid-copies'
    $null = [IO.Directory]::CreateDirectory($fixtures)
    foreach ($fault in @('report','missing','extra')) {
        $copy = Join-Path $fixtures $fault
        $null = [IO.Directory]::CreateDirectory($copy)
        foreach ($file in $snapshot.Keys) {
            $relative = $file.Substring($casePath.Length+1)
            if ($fault -eq 'missing' -and $relative -eq 'evidence\00001.xml') { continue }
            $destination = Join-Path $copy $relative
            $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destination))
            if ($fault -eq 'report' -and $relative -eq 'review.csv') {
                [IO.File]::WriteAllText($destination,'Damaged review')
            } else { [IO.File]::Copy($file,$destination) }
        }
        if ($fault -eq 'extra') {
            $hidden = Join-Path $copy 'extra.txt'
            [IO.File]::WriteAllText($hidden,'Synthetic')
            [IO.File]::SetAttributes($hidden,[IO.FileAttributes]::Hidden)
        }
        Assert-NoteRefused @{CaseDirectory=$copy} 'mismatch|unlisted|missing' ('notes reject a damaged case copy with fault ' + $fault)
    }
    Assert (![IO.Directory]::Exists((Join-Path $fixtures $folderName))) 'failed case verification never creates notes'
    $nested = Join-Path $homeDir 'nested'
    $null = [IO.Directory]::CreateDirectory($nested)
    $nestedCopy = Join-Path $nested 'copy'
    Copy-Item -LiteralPath $casePath -Destination $nestedCopy -Recurse
    $target = Join-Path $homeDir 'empty-target'
    $null = [IO.Directory]::CreateDirectory($target)
    $link = Join-Path $nested $folderName
    $linkOutput = & cmd.exe /d /c mklink /J $link $target 2>&1
    if ($LASTEXITCODE -ne 0) { throw ('Cannot create test junction: ' + ($linkOutput -join ' ')) }
    Assert-NoteRefused @{CaseDirectory=$nestedCopy} 'redirected' 'notes reject a redirected sibling folder'
    Assert ([IO.Directory]::GetFileSystemEntries($target).Length -eq 0) 'a junction cannot redirect reviewer text into another directory'
    [IO.File]::WriteAllText((Join-Path $nested 'run-start.clixml'),'Simulated outer case')
    Assert-NoteRefused @{CaseDirectory=$nestedCopy} 'enclosing case' 'notes never write inside an enclosing case'
    $changed = @([IO.Directory]::GetFiles($casePath,'*',[IO.SearchOption]::AllDirectories) |
        Where-Object { !$snapshot.ContainsKey($_) -or $snapshot[$_] -cne (Get-Sha256 $_) })
    Assert (!$changed.Count -and [IO.Directory]::GetFiles($casePath,'*',[IO.SearchOption]::AllDirectories).Length -eq $snapshot.Count -and
        (Get-Sha256 $manifest) -ceq $digest) 'all original evidence, outputs and manifest bytes remain unchanged'
}
