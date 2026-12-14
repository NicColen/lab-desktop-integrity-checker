# These are names from the source computer. Never resolve them on the collector.
function Test-ScopedLocalPath([string]$Path) {
    # Square brackets are ordinary filename characters. Matching is ordinal.
    if ($Path -cnotmatch '\A[A-Za-z]:\\.' -or
        $Path.Substring(3) -match '[\p{Cc}<>:"/|?*]') { return $false }
    if ($Path.EndsWith('\')) { $Path = $Path.Substring(0,$Path.Length-1) }
    foreach ($part in $Path.Substring(3).Split('\')) {
        # Reject empty components, dot segments, Win32 aliases and reserved devices.
        if (!$part -or $part -match '[.\s]\z' -or
            $part -match '\A(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9\u00b9\u00b2\u00b3]) *(?:\.|\z)') {
            return $false
        }
    }
    return $true
}

function Read-FileScope([string]$Path, [string]$ExpectedSHA256) {
    $full = Get-FullFileSystemPath $Path
    if ($full -cnotmatch '\A[A-Za-z]:\\') { throw 'Use a local file scope CSV.' }
    Assert-NoRedirectingAncestors $full
    $bytes = [IO.File]::ReadAllBytes($full)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $digest = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant() }
    finally { $sha.Clear() }
    if ($ExpectedSHA256 -and ![string]::Equals($digest,$ExpectedSHA256,[StringComparison]::OrdinalIgnoreCase)) {
        throw 'The file scope changed after preview. Verify the file and preview again.'
    }
    $utf8 = New-Object Text.UTF8Encoding($false,$true)
    $text = $utf8.GetString($bytes)
    if ($text.Length -and $text[0] -eq [char]0xfeff) { $text = $text.Substring(1) }
    $lines = $text -split '\r\n|\n|\r'
    if ($lines[0] -cnotmatch '\A(?:"Computer"|Computer),(?:"Root"|Root)\z') {
        throw 'The file scope header must be Computer,Root.'
    }
    $byComputer = New-Object Collections.Hashtable ([StringComparer]::OrdinalIgnoreCase)
    $count = 0
    for ($i = 1; $i -lt $lines.Count; $i++) {
        if (!$lines[$i]) { continue }
        # No field can contain a literal quote or newline. Only quoted roots
        # can contain commas. Whitespace in a path must never be trimmed.
        if ($lines[$i] -cnotmatch '\A("[^"]*"|[^",]*),("[^"]*"|[^",]*)\z') {
            throw ('Expected two file scope columns on line ' + ($i+1))
        }
        $computer = $matches[1].Trim('"')
        $folder = $matches[2].Trim('"')
        if (!(Test-EventComputerName $computer) -or !(Test-ScopedLocalPath $folder)) {
            throw ('Invalid computer or local folder on file scope line ' + ($i+1))
        }
        $folder = $folder.TrimEnd('\')
        if (!$byComputer.ContainsKey($computer)) {
            $byComputer.Add($computer,(New-Object Collections.ArrayList))
        }
        foreach ($prior in $byComputer[$computer]) {
            if ([string]::Equals($prior,$folder,[StringComparison]::OrdinalIgnoreCase)) {
                throw ('Duplicate folder for this computer on file scope line ' + ($i+1))
            }
        }
        [void]$byComputer[$computer].Add($folder)
        $count++
    }
    if (!$count) { throw 'The file scope has no approved folders.' }
    New-Row @{Path=$full; SHA256=$digest; Count=$count; ByComputer=$byComputer}
}

function Find-FileRoot($Scope, [string]$Computer, [string]$ObjectName) {
    if (!$Scope -or !$Scope.ByComputer.ContainsKey($Computer) -or !(Test-ScopedLocalPath $ObjectName)) {
        return ''
    }
    $best = ''
    foreach ($folder in $Scope.ByComputer[$Computer]) {
        if ($folder.Length -gt $best.Length -and
            $ObjectName.StartsWith($folder,[StringComparison]::OrdinalIgnoreCase) -and
            ($ObjectName.Length -eq $folder.Length -or $ObjectName[$folder.Length] -eq '\')) {
            $best = $folder
        }
    }
    return $best
}
