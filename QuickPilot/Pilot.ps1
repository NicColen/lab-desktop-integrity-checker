# Confirm one exact identity and a finite selection. No site maps or archive defaults.
function Get-PilotChannels([string]$Selection) {
    $options = @('Security','System','Application','Microsoft-Windows-Time-Service/Operational')
    if ($Selection -notmatch '\A[1-4](?:\s*,\s*[1-4])*\z') { throw 'Select numbers 1 to 4, separated by commas.' }
    $channels = @()
    foreach ($number in $Selection.Split(',')) {
        $value = $options[([int]$number - 1)]
        if ($channels -contains $value) { throw 'Choose each log only once.' }
        $channels += $value
    }
    $channels
}

function Write-NewPilotFile([string]$Path, [byte[]]$Bytes) {
    $stream = New-Object IO.FileStream($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $stream.Write($Bytes,0,$Bytes.Length) } finally { $stream.Close() }
}

function New-PilotSample([string]$Run) {
    # Input for OfflineOnly. Never open Windows logs or query actual users in sample mode.
    foreach ($rid in @(1001,1002)) {
        $xml = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>' +
            '<Provider Name="Microsoft-Windows-Eventlog"/><EventID>1102</EventID><Version>0</Version>' +
            '<TimeCreated SystemTime="2025-01-01T00:00:00Z"/><EventRecordID>' + $rid +
            '</EventRecordID><Channel>Security</Channel><Computer>SAMPLE-PC</Computer></System>' +
            '<UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">' +
            '<SubjectUserSid>S-1-5-21-11-22-33-' + $rid + '</SubjectUserSid><SubjectUserName>Sample' + $rid +
            '</SubjectUserName><SubjectDomainName>SAMPLE-PC</SubjectDomainName><SubjectLogonId>0x17</SubjectLogonId>' +
            '</LogFileCleared></UserData></Event>'
        $file = Join-Path $Run ('sample-' + $rid + '.xml')
        Write-NewPilotFile $file ([Text.Encoding]::UTF8.GetBytes($xml))
        $file
    }
}

function Invoke-QuickPilot {
    param([string]$Kit, [string]$KitHash, [switch]$TestOnly)
    $parent = Join-Path $Kit 'Results'
    $kind = 'LIVE'
    if ($TestOnly) { $kind = 'TEST' }
    Write-Host ('USB pilot revision 7 / V0.6.5-dev / Windows PowerShell ' + $PSVersionTable.PSVersion + ' / ' + ([IntPtr]::Size * 8) + '-bit')
    $readerStatus = Get-LabEventReaderStatus
    Write-Host ('EVTX reader check: ' + $readerStatus + ' / CLR ' + [Environment]::Version)
    if (!$TestOnly -and $readerStatus -cne 'Ready') {
        throw 'Windows event reader unavailable. No account or log was opened. Run TEST-ONLY.cmd and keep its report for review.'
    }
    $run = Join-Path $parent ($kind + '-' + [guid]::NewGuid().ToString('N'))
    $casePath = Join-Path $run 'Case'
    $map = Join-Path $run 'CompanyITAdmins.csv'
    $options = @{OutputDirectory=$casePath; SkipAutomaticArchives=$true}
    if ($TestOnly) {
        Write-Host 'SAMPLE ONLY. Compiling the local helper, then testing two fictional records.'
        Initialize-PilotIdentityApi
        $user = New-Object PSObject -Property @{Name='Sample1001';Sid='S-1-5-21-11-22-33-1001'}
        $computer = 'SAMPLE-PC'
        $options.OfflineOnly = $true
    } else {
        Write-Host 'Use only an approved spare with no employee data and protected media.'
        $name = Read-Host 'Designated local IT administrator account name only (no password, blank cancels)'
        if (!$name) { Write-Host 'Cancelled.'; return }
        $user = Get-PilotIdentity -Name $name
        $computer = Get-PilotComputerName
        Write-Host '1 Security    2 System    3 Application    4 Time Service Operational'
        $selection = Read-Host 'Select logs (e.g. 1,2). Press Enter for Security only'
        if ($selection -ceq '') { $selection = '1' }
        $options.Channels = @(Get-PilotChannels $selection)
        if (!$options.Channels.Count) { throw 'Select at least one channel.' }
    }
    if (!$computer -or $computer.Length -gt 253 -or $computer -cnotmatch '\A[\p{L}\p{Nd}_-]+(?:\.[\p{L}\p{Nd}_-]+)*\z') {
        throw 'Cannot safely map this computer name. Verify the event computer name manually.'
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes("Computer,CompanyITAdminSid" + [Environment]::NewLine +
        $computer + ',' + $user.Sid + [Environment]::NewLine)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $mapHash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','') }
    finally { $sha.Clear() }
    if (!$TestOnly) {
        $preview = Invoke-LabCollection @options -PreviewOnly
        Write-Host ('Desktop: ' + $computer + '    Designated account: ' + $user.Name)
        Write-Host ('Exact local SID: ' + $user.Sid)
        foreach ($item in $preview.Sources) {
            $state = $item.Status
            if ($null -ne $item.Enabled) {
                if ($item.Enabled) { $state = 'enabled' } else { $state = 'disabled, will try retained history' }
            }
            Write-Host ('  ' + $item.Source + ' - ' + $state)
        }
        Write-Host ('Destination: ' + $run)
        Write-Host ('File system: ' + $preview.FileSystem + '    Free bytes: ' + $preview.AvailableBytes + '    Elevated: ' + $preview.Elevated)
        if (!$preview.Elevated) { Write-Host 'Access can fail. If required, cancel and use Run as administrator with approval.' }
        if ($preview.FileSystem -eq 'FAT32') { Write-Host 'FAT32 limits a single export to under 4 GiB.' }
        Write-Host 'Full selected logs can contain sensitive data. Export sizes are unknown. No archives.'
        Write-Host 'Confirm this is the company-designated account, the approved data scope and the correct drive.'
        $answer = Read-Host 'Type COLLECT to export. Anything else cancels'
        if ($answer -cne 'COLLECT') { Write-Host 'Cancelled. No output created.'; return }
        $again = Get-PilotIdentity -Name $name
        if ($again.Sid -cne $user.Sid -or $again.Name -cne $user.Name -or (Get-PilotComputerName) -cne $computer) {
            throw 'The designated account or computer changed. Restart the pilot.'
        }
    }

    if (![IO.Directory]::Exists($parent)) { $null = New-Item -ItemType Directory -Path $parent }
    if ([IO.File]::GetAttributes($parent) -band [IO.FileAttributes]::ReparsePoint) { throw 'Use a plain Results folder on the same drive.' }
    $null = New-Item -ItemType Directory -Path $run
    Write-Host ('Saving to ' + $run)
    $stage = 'writing the per-run map'
    try {
        Write-NewPilotFile $map $bytes
        $options.CompanyITAdminMap = $map
        $options.ExpectedMapSHA256 = $mapHash
        if ($TestOnly) {
            $options.XmlFixture = @(New-PilotSample $run)
            $preview = Invoke-LabCollection @options -PreviewOnly
        }
        $stage = 'collecting and reading evidence'
        $result = Invoke-LabCollection @options
        $stage = 'checking the saved files and writing the report'
        $details = @{
            Run=$run; Computer=$computer; Account=$user; Preview=$preview; Result=$result
            MapHash=$mapHash; KitHash=$KitHash; TestOnly=$TestOnly; ReaderStatus=$readerStatus
        }
        Write-PilotReport @details
    } catch {
        $failure = $_
        $message = 'Incomplete pilot while ' + $stage + '. Retain any partial files. Do not rely on this run.'
        # Keep the location and runtime, without source lines, paths or evidence text.
        $location = 'Unknown'
        if ($failure.InvocationInfo) {
            $leaf = [IO.Path]::GetFileName($failure.InvocationInfo.ScriptName)
            if ($leaf -match '\A[A-Za-z0-9-]+(?:\.Tests)?\.psm?1\z') {
                $location = $leaf + ' line ' + $failure.InvocationInfo.ScriptLineNumber
            }
        }
        $details = @($message, ('USB pilot revision 7 / V0.6.5-dev / ' + $kind),
            ('Windows ' + [Environment]::OSVersion.Version + ' / PowerShell ' + $PSVersionTable.PSVersion +
                ' / CLR ' + [Environment]::Version + ' / ' + ([IntPtr]::Size * 8) + '-bit'),
            ($location + ' / ' + $failure.Exception.GetType().Name)) -join [Environment]::NewLine
        try { Write-NewPilotFile (Join-Path $run 'INCOMPLETE.txt') ([Text.Encoding]::UTF8.GetBytes($details)) } catch { }
        throw ($details + [Environment]::NewLine + $failure.Exception.Message)
    }
}
