# Resolve each record against the computer that wrote it. Comparisons are
# ordinal, case-insensitive and offline. A short name is never expanded.
function Test-EventComputerName([string]$Name) {
    return ($Name.Length -le 253 -and $Name -cmatch '\A[\p{L}\p{Nd}_-]+(?:\.[\p{L}\p{Nd}_-]+)*\z')
}

function Read-DesktopPolicy([string]$Path, [string]$ExpectedSHA256) {
    $full = Get-FullFileSystemPath $Path
    Assert-NoRedirectingAncestors $full
    # Hash the exact bytes parsed, even if the file is replaced later.
    $bytes = [IO.File]::ReadAllBytes($full)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $digest = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant() }
    finally { $sha.Clear() }
    if ($ExpectedSHA256 -and $digest -ne $ExpectedSHA256) {
        throw 'The desktop IT map changed after preview. Verify the file and preview again.'
    }
    $utf8 = New-Object Text.UTF8Encoding($false,$true)
    $lines = $utf8.GetString($bytes).TrimStart([char]0xfeff) -split '\r\n|\n|\r'
    $byComputer = New-Object Collections.Hashtable ([StringComparer]::OrdinalIgnoreCase)
    $usedSids = @{}
    # Only two scalar fields are permitted. CSV imports that silently discard
    # extra columns or duplicate headers could misidentify a computer.
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        if ($i -gt 0 -and !$line.Trim()) { continue }
        $parts = $line.Split(',')
        if ($parts.Count -ne 2) { throw ('Expected two IT map columns on line ' + ($i+1)) }
        for ($j = 0; $j -lt 2; $j++) {
            $field = $parts[$j].Trim()
            if ($field -cmatch '\A"([^"]*)"\z') { $field = $matches[1] }
            $parts[$j] = $field
        }
        if (!$i) {
            if ($parts[0] -cne 'Computer' -or $parts[1] -cne 'CompanyITAdminSid') {
                throw 'The IT map header must be Computer,CompanyITAdminSid.'
            }
            continue
        }
        $computer = $parts[0]
        $sid = $parts[1]
        if (!(Test-EventComputerName $computer) -or !$sid) { throw ('Invalid computer or empty IT SID on line ' + ($i+1)) }
        Assert-CompanyITAdminSid $sid
        if ($byComputer.ContainsKey($computer)) { throw ('Duplicate computer in the IT map on line ' + ($i+1)) }
        if ($usedSids.ContainsKey($sid)) { throw ('Local IT SID repeated for multiple computers on line ' + ($i+1)) }
        $byComputer.Add($computer,$sid)
        $usedSids.Add($sid,$true)
    }
    if (!$byComputer.Count) { throw 'The desktop IT map has no configured computers.' }
    New-Row @{Path=$full; SHA256=$digest; ByComputer=$byComputer}
}
