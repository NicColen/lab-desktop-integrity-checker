#requires -Version 5.1
# Build on the development host. Git and the packaging assemblies stay here.
[CmdletBinding()]
param(
    [ValidatePattern('\A[A-Za-z0-9][A-Za-z0-9._-]{0,75}\z')]
    [string]$Name = ('LDIC-USB-Pilot-' + [Guid]::NewGuid().ToString('N'))
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
$pilot = Join-Path $root 'QuickPilot'
$zipPath = Join-Path $dist ($Name + '.zip')
if ($Name -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)' -or
    (Test-Path -LiteralPath $zipPath) -or (Test-Path -LiteralPath ($zipPath + '.sha256'))) {
    throw 'Choose a new, unused archive name.'
}

# Use the reviewed V0.6 tree plus eight pinned compatibility updates
# for V0.6.5-dev. Never take expected hashes from the working copy.
$commit = '3e77dacd71cc2d210005d45b69b131fa91796dfc'
$tree = @(git -C $root ls-tree -r $commit -- src)
if ($LASTEXITCODE -or $tree.Count -ne 18) { throw 'Cannot establish the V0.6 collector file list.' }
$blobs = [ordered]@{}
foreach ($line in $tree) {
    if ($line -cnotmatch '\A100644 blob ([a-f0-9]{40})\tsrc/([A-Za-z]+\.ps(?:m)?1)\z') {
        throw 'Unexpected collector tree entry.'
    }
    $blobs.Add(('src\' + $Matches[2]), $Matches[1])
}
$blobs['src\LabIntegrity.psm1'] = '220e8bb9559c4bdb0dd8a33c3bf73280ebf61795'
$blobs['src\AuditEvents.ps1'] = 'ea69a21993fb820fe55f40524ce34f4bf4474985'
$blobs['src\FileReview.ps1'] = '406ff4e6d261b3c0602f5e8fee75a80768f16126'
$blobs['src\FileEvents.ps1'] = '6b5679a9d79fb85cdd4a4ef535de36624dbaab48'
$blobs['src\ReliabilityEvents.ps1'] = '9031f7f21bc8ecdfc2f2487a5e82edc14bac93a5'
$blobs['src\SoftwareEvents.ps1'] = '3e895a07a96031b317df64a43d2cefe799bb22f5'
$blobs['src\Review.ps1'] = '7ca372d718f6b1a3b460ce50851212d3dd8ef91c'
$blobs['src\ManagementSummary.ps1'] = '26c4b6be5da819f4101e4412d7873a68b70b54fa'
$helpers = @('Identity.ps1','Pilot.ps1','Report.ps1')
$inputs = [ordered]@{}
foreach ($file in @('START-PILOT.cmd','TEST-ONLY.cmd','READ-ME.txt')) {
    $inputs[$file] = Join-Path $pilot $file
}
foreach ($file in $helpers) { $inputs["app\$file"] = Join-Path $pilot $file }
foreach ($file in $blobs.Keys) { $inputs["app\$file"] = Join-Path $root $file }

$encoding = [Text.UTF8Encoding]::new($true,$true)
$template = [IO.File]::ReadAllText((Join-Path $pilot 'Start-Pilot.ps1'),$encoding)
$token = '@@APP_DIGEST@@'
if ([regex]::Matches($template,$token).Count -ne 1) { throw 'Expected one app digest placeholder.' }
$stage = Join-Path $dist ('stage-' + [Guid]::NewGuid().ToString('N'))
$folder = 'USB-Pilot-R7'
$kit = Join-Path $stage $folder
$app = Join-Path $kit 'app'
$null = New-Item -ItemType Directory -Path (Join-Path $app 'src')
$expected = [ordered]@{}
foreach ($relative in $inputs.Keys) {
    $source = $inputs[$relative]
    $expected[$relative] = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    [IO.File]::Copy($source,(Join-Path $kit $relative),$false)
}
$sources = @($blobs.Keys | ForEach-Object { Join-Path $app $_ })
$actual = @(git -C $root hash-object --no-filters -- $sources)
if ($LASTEXITCODE -or ($actual -join ',') -cne ($blobs.Values -join ',')) {
    throw 'The staged collector differs from the reviewed V0.6.5-dev files.'
}

$rows = foreach ($relative in $helpers + @($blobs.Keys)) {
    [pscustomobject]@{
        Path = $relative
        Bytes = (Get-Item -LiteralPath (Join-Path $app $relative) -Force).Length
        SHA256 = $expected["app\$relative"]
    }
}
$manifest = Join-Path $app 'files.csv'
$rows | Export-Csv -LiteralPath $manifest -NoTypeInformation -Encoding UTF8 -NoClobber
$digest = (Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash
$expected['app\files.csv'] = $digest
$entryPoint = Join-Path $app 'Start-Pilot.ps1'
[IO.File]::WriteAllText($entryPoint,$template.Replace($token,$digest),$encoding)
$expected['app\Start-Pilot.ps1'] = (Get-FileHash -LiteralPath $entryPoint -Algorithm SHA256).Hash

# Reopen the archive and compare each entry with its original input digest.
# Only publish the ZIP and sidecar after the entire allowlist has verified.
$draft = Join-Path $stage ($Name + '.zip')
$zip = [IO.Compression.ZipFile]::Open($draft,[IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($relative in $expected.Keys) {
        $path = Join-Path $kit $relative
        $member = $folder + '/' + $relative.Replace('\','/')
        $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$path,$member)
    }
} finally { $zip.Dispose() }
$zip = [IO.Compression.ZipFile]::OpenRead($draft)
try {
    if ($zip.Entries.Count -ne $expected.Count) { throw 'Unexpected ZIP entry count.' }
    foreach ($relative in $expected.Keys) {
        $entry = $zip.GetEntry($folder + '/' + $relative.Replace('\','/'))
        if (!$entry) { throw "Missing ZIP entry $relative" }
        $stream = $entry.Open()
        try { $hash = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash }
        finally { $stream.Dispose() }
        if ($hash -cne $expected[$relative]) { throw "ZIP content mismatch for $relative" }
    }
} finally { $zip.Dispose() }
$sha256 = (Get-FileHash -LiteralPath $draft -Algorithm SHA256).Hash
[IO.File]::WriteAllText(($draft + '.sha256'),("$sha256  $Name.zip" + [Environment]::NewLine),[Text.Encoding]::ASCII)
[IO.File]::Move($draft,$zipPath)
[IO.File]::Move(($draft + '.sha256'),($zipPath + '.sha256'))
[pscustomobject]@{ ZipPath=$zipPath; SHA256=$sha256; KitPath=$kit }
