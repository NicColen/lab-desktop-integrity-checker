# Synthetic selection, read-only preview and explicit archive regression checks.
& {
    $fixtureDir = Join-Path $testRoot 'source-selection'
    $null = New-Item -ItemType Directory -Path $fixtureDir
    $selected = Join-Path $fixtureDir 'sample[1].EVTX'
    $sibling = Join-Path $fixtureDir 'Archive-OtherChannel.evtx'
    $missing = Join-Path $fixtureDir 'missing.evtx'
    $dest = Join-Path $testRoot 'selected-case'
    [IO.File]::WriteAllText($selected,'synthetic')
    [IO.File]::WriteAllText($sibling,'other synthetic')
    $sid = 'S-1-5-21-1001-1002-1003-1400'
    $module = Get-Module LabIntegrity
    & $module {
        param($Dir)
        $script:SelectionDir = $Dir
        $script:Operations = New-Object Collections.ArrayList
        function script:Get-DefaultArchiveRoot {
            $null = $script:Operations.Add('Root')
            return $script:SelectionDir
        }
        function script:Get-ChannelConfiguration($Channel) {
            $null = $script:Operations.Add('Channel')
            $cfg = New-Object PSObject -Property @{
                IsEnabled=$false; LogFilePath=(Join-Path $script:SelectionDir 'live.evtx')
                MaximumSizeInBytes=1024; LogMode='Circular'
            }
            $cfg | Add-Member ScriptMethod Dispose { }
            return $cfg
        }
        function script:Export-ChannelEvidence($Channel,$Destination) {
            $null = $script:Operations.Add('Export')
            [IO.File]::WriteAllText($Destination,'mock export')
        }
        function script:New-EvidenceReader($Path) {
            $null = $script:Operations.Add('Read')
            $reader = New-Object PSObject
            $reader | Add-Member ScriptMethod ReadEvent { return $null }
            $reader | Add-Member ScriptMethod Dispose { }
            return $reader
        }
    } $fixtureDir
    try {
        $preview = Invoke-LabCollection -PreviewOnly -OutputDirectory $dest -OfflineOnly -ArchiveFile @($selected,$selected,$missing) -CompanyITAdminSid $sid
        Assert ($preview.PreviewOnly -and $preview.Sources.Count -eq 2 -and $preview.Sources[0].Path -eq $selected -and $preview.Sources[1].Status -eq 'Unavailable') 'explicit file preview deduplicates, treats brackets literally and exposes missing input'
        Assert ($preview.KnownInputBytes -eq 9 -and $preview.UnknownSizes -eq 1 -and $preview.CompanyITAdminSid -eq $sid -and $preview.DestinationWriteAccess -eq 'Untested') 'preview separates known bytes and unknown sizes and records review settings'
        Assert ((& $module { $script:Operations.Count }) -eq 0 -and !(Test-Path -LiteralPath $dest)) 'offline preview creates no output and performs no live discovery, export or event read'
        $rejected = $false
        try { $null = Invoke-LabCollection -PreviewOnly -OutputDirectory $dest -ArchiveFile @() }
        catch { $rejected = $true }
        Assert ($rejected -and (& $module { $script:Operations.Count }) -eq 0) 'empty file selection cannot fall back to default live collection'
        $preview = Invoke-LabCollection -PreviewOnly -OutputDirectory $dest -ArchiveFile $selected
        Assert ($preview.OfflineOnly -and $preview.Sources.Count -eq 1 -and (& $module { $script:Operations.Count }) -eq 0) 'individual file selection defaults to offline without automatic archives'
        $preview = Invoke-LabCollection -PreviewOnly -OutputDirectory $dest -Channels @() -ArchiveFile $selected
        Assert ($preview.OfflineOnly -and !$preview.AutomaticArchives -and (& $module { $script:Operations.Count }) -eq 0) 'empty channel list cannot trigger automatic discovery'

        $preview = Invoke-LabCollection -PreviewOnly -OutputDirectory $dest -Channels 'Mock-Disabled' -SkipAutomaticArchives
        Assert (!$preview.AutomaticArchives -and $preview.Sources.Count -eq 1 -and $preview.Sources[0].Enabled -eq $false -and $preview.UnknownSizes -eq 1) 'channel-only preview retains a disabled channel with unknown export size'
        Assert ((& $module { $script:Operations -join ',' }) -eq 'Channel' -and !(Test-Path -LiteralPath $dest)) 'channel-only preview skips default and configured archive discovery and performs no export or write'
        $preview = Invoke-LabCollection -PreviewOnly -OutputDirectory $dest -Channels 'Mock-Disabled'
        Assert ($preview.AutomaticArchives -and $preview.Sources.Count -eq 2 -and $preview.Sources[1].Source -eq $sibling) 'preview exposes automatic archives from other channels when enabled'
        $preview = Invoke-LabCollection -PreviewOnly -OutputDirectory $dest -OfflineOnly -ArchiveFile $selected -ArchiveRoot $fixtureDir
        Assert ($preview.Sources.Count -eq 2 -and $preview.KnownInputBytes -eq 24) 'file and recursive selection share one deduplicated source list'

        $null = Invoke-LabCollection -OutputDirectory $dest -Channels 'Mock-Disabled' -SkipAutomaticArchives -ArchiveFile @($selected,$selected,$missing) -CompanyITAdminSid $sid
        $selectedRows = @(Import-Csv (Join-Path $dest 'coverage.csv'))
        Assert ($selectedRows.Count -eq 3 -and $selectedRows[0].Kind -eq 'Channel' -and $selectedRows[1].Source -eq $selected -and $selectedRows[2].Status -eq 'Unavailable') 'collection honors exact file and channel selections, including failures, without sweeping siblings'
        Assert ($selectedRows[1].EvidenceSHA256 -eq (Get-Sha256 $selected) -and $selectedRows[1].IntegrityStatus -eq 'Verified') 'explicit EVTX follows the normal evidence verification path'
        $record = Import-Clixml (Join-Path $dest 'run-start.clixml')
        Assert ($record.SkipAutomaticArchives -and $record.ArchiveFiles[0] -eq $selected -and $record.CompanyITAdminSid -eq $sid) 'start provenance retains source controls and the configured company SID'

        $invalidOut = Join-Path $testRoot 'invalid-selection'
        $rejected = $false
        try { $null = Invoke-LabCollection -OutputDirectory $invalidOut -OfflineOnly -ArchiveFile (Join-Path $fixtureDir 'document.txt') }
        catch { $rejected = $true }
        Assert ($rejected -and !(Test-Path -LiteralPath $invalidOut)) 'non-EVTX file selection is rejected before case creation'
        $rejected = $false
        try { $null = Invoke-LabCollection -OutputDirectory $invalidOut -OfflineOnly -ArchiveRoot '  ' }
        catch { $rejected = $true }
        Assert ($rejected -and !(Test-Path -LiteralPath $invalidOut)) 'blank archive roots cannot broaden discovery to the current directory'
        $rejected = $false
        try { $null = Invoke-LabCollection -OutputDirectory $invalidOut -OfflineOnly -ArchiveFile (Join-Path $invalidOut 'input.evtx') }
        catch { $rejected = $true }
        Assert ($rejected -and !(Test-Path -LiteralPath $invalidOut)) 'new output cannot contain an explicit archive input'
    } finally {
        Import-Module (Join-Path $root 'src\LabIntegrity.psm1') -Force
    }
}
