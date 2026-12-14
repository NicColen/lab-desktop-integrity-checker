# Preview the same source list the collector would acquire. Read metadata only.
function New-CollectionPreview {
    param($Sources, $Coverage, $OutputDirectory, $ArchiveRoots, $ArchiveFiles,
          $OfflineOnly, $AutomaticArchives, $CompanyITAdminSid)
    $warnings = New-Object Collections.ArrayList
    $rows = New-Object Collections.ArrayList
    $channels = @()
    [long]$knownBytes = 0
    $unknown = 0
    $largest = 0
    foreach ($source in $Sources) {
        $row = New-Row @{
            Kind=$source.Kind; Source=$source.Source; Path=$source.Source
            EstimatedBytes=$null; Enabled=$null; Status='MetadataOnly'; Error=''
        }
        if ($source.Kind -eq 'Channel') {
            $channels += $source.Source
            $row.Path = $source.Path
            $row.Enabled = $source.Enabled
            $row.Status = $source.Status
            $row.Error = $source.Error
            # The live backing file may differ substantially from a logical export.
            $unknown++
        } else {
            try {
                Assert-NoRedirectingAncestors $row.Path
                $item = Get-Item -LiteralPath $row.Path -Force -ErrorAction Stop
                if ($item.PSIsContainer) { throw 'The selected file is a directory.' }
                $row.EstimatedBytes = $item.Length
                $knownBytes += $item.Length
                if ($item.Length -gt $largest) { $largest = $item.Length }
            } catch {
                $row.Status = Get-FailureStatus $_
                $row.Error = $_.ToString()
                $unknown++
            }
        }
        $null = $rows.Add($row)
    }

    $fileSystem = ''
    $available = $null
    $writeAccess = 'Untested'
    try {
        $drive = New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($OutputDirectory))
        $available = $drive.AvailableFreeSpace
        $fileSystem = $drive.DriveFormat
        if ($drive.DriveType -eq [IO.DriveType]::CDRom) { $writeAccess = 'ReadOnly' }
    } catch {
        $null = $warnings.Add('Destination capacity unavailable. ' + $_.Exception.Message)
    }
    if ($null -ne $available -and $knownBytes -ge $available) {
        $null = $warnings.Add('Insufficient space for the known input files and reports.')
    }
    if ($fileSystem -eq 'FAT32' -and $largest -ge 4GB) {
        $null = $warnings.Add('FAT32 cannot hold at least one selected file.')
    }
    if ($writeAccess -eq 'ReadOnly') { $null = $warnings.Add('The selected drive is read-only.') }
    $elevated = $null
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $principal = New-Object Security.Principal.WindowsPrincipal $identity
            $elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        } finally { $identity.Dispose() }
    } catch { $null = $warnings.Add('Unable to determine token privileges. ' + $_.Exception.Message) }
    if ($channels.Count -gt 0 -and !$elevated) {
        $null = $warnings.Add('Some channels may require additional privileges.')
    }
    $policy = 'Unknown'
    try { $policy = [string](Get-ExecutionPolicy -ErrorAction Stop) }
    catch { $null = $warnings.Add('Execution policy unavailable. ' + $_.Exception.Message) }

    if (!$rows.Count) { $null = $warnings.Add('No source files or channels selected or discovered.') }
    if ($AutomaticArchives) {
        $null = $warnings.Add('Automatic archive discovery includes other channels in shared log folders.')
    }
    if (@($Coverage | Where-Object { $_.Status -ne 'Discovered' }).Count -gt 0 -or
        @($rows | Where-Object { $_.Status -ne 'MetadataOnly' }).Count -gt 0) {
        $null = $warnings.Add('Review incomplete discovery or metadata in Sources and Coverage.')
    }
    $null = $warnings.Add('Preview checks metadata only. Allow extra room for live exports, unknown sizes and reports. Read and write access remain untested.')
    New-Row @{
        PreviewOnly=$true; OutputDirectory=$OutputDirectory; CompanyITAdminSid=$CompanyITAdminSid
        OfflineOnly=$OfflineOnly; AutomaticArchives=$AutomaticArchives; Channels=$channels
        ArchiveRoots=$ArchiveRoots; ArchiveFiles=$ArchiveFiles; Sources=$rows; Coverage=$Coverage
        KnownInputBytes=$knownBytes; UnknownSizes=$unknown; FileSystem=$fileSystem
        AvailableBytes=$available; DestinationWriteAccess=$writeAccess; Elevated=$elevated
        ExecutionPolicy=$policy; Warnings=$warnings
    }
}
