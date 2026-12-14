& {
    # The portable-kit checks can leave another copy of this module loaded.
    $sourceModule = Join-Path $root 'src\LabIntegrity.psm1'
    $module = Get-Module LabIntegrity | Where-Object { $_.Path -eq $sourceModule }
    $scopeFile = Join-Path $testRoot 'synthetic-file-scope.csv'
    $header = 'Computer,Root'
    $chinese = [string][char]0x6D4B + [char]0x8BD5
    $csv = @(
        '"Computer","Root"'
        '"LAB-A","D:\Lab\Raw, Issued"'
        'LAB-A,d:\Lab\'
        ('Lab-B.test,Z:\' + $chinese + ' data')
        'LAB-C,Z:\Batch[12]'
    ) -join [Environment]::NewLine
    [IO.File]::WriteAllText($scopeFile,$csv,[Text.Encoding]::UTF8)
    $hash = Get-Sha256 $scopeFile
    $scope = & $module { param($File,$Hash) Read-FileScope $File $Hash } $scopeFile $hash.ToUpperInvariant()
    Assert ($scope.Count -eq 4 -and $scope.ByComputer['lab-a'].Count -eq 2 -and $scope.Path -ceq $scopeFile -and
        $scope.SHA256 -ceq $hash) 'file scope hashes the exact UTF-8 bytes and counts all folders'
    $lookup = { param($Policy,$Computer,$Name) Find-FileRoot $Policy $Computer $Name }
    Assert ((& $module $lookup $scope 'lab-a' 'D:\LAB\raw, issued\run.csv') -ceq 'D:\Lab\Raw, Issued') 'longest exact folder wins across case with quoted comma'
    Assert ((& $module $lookup $scope 'LAB-A' 'D:\LAB') -ceq 'd:\Lab') 'directory itself is in scope with or without its trailing separator'
    Assert ((& $module $lookup $scope 'LAB-A' 'D:\Lab\Raw, Issued-old\file.txt') -ceq 'd:\Lab') 'a lookalike subdirectory matches only an approved parent'
    Assert ((& $module $lookup $scope 'LAB-B.TEST' ('Z:\' + $chinese + ' Data\test.txt')) -ceq ('Z:\' + $chinese + ' data')) 'Unicode scope and event paths compare offline'
    Assert ((& $module $lookup $scope 'LAB-C' 'Z:\Batch[12]\run[1].txt') -ceq 'Z:\Batch[12]' -and
        (& $module $lookup $scope 'LAB-C' 'Z:\Batch1\run1.txt') -ceq '') 'square brackets in approved folders and recorded filenames are literal'
    Assert ((& $module $lookup $scope 'LAB-A' 'D:\Lab2\run.csv') -ceq '' -and
        (& $module $lookup $scope 'LAB-A.test' 'D:\Lab\run.csv') -ceq '' -and
        (& $module $lookup $scope 'Lab-B.test' 'D:\Lab\run.csv') -ceq '' -and
        (& $module $lookup $null 'LAB-A' 'D:\Lab\run.csv') -ceq '') 'scope needs a configured exact computer, folder and path boundary'

    $read = { param($File) Read-FileScope $File }
    $unsafe = @(
        'D:\','D:Lab','D:/Lab','\\server\share\Lab','\\?\D:\Lab','\Device\Volume1\Lab',
        'D:\Lab\..\Other','D:\Lab\.\entry','D:\Lab\\dir','D:\Lab\folder\\','D:\Lab\*.csv',
        'D:\Lab\run?.csv','D:\Lab\a:b','D:\Lab\dir.\a','D:\Lab\dir \a','D:\Lab\dir ',
        'D:\Lab\NUL.txt','D:\Lab\COM1\foo','D:\Lab\Lpt2 .txt',("D:\Lab\dir" + [char]1)
    )
    foreach ($name in $unsafe) {
        [IO.File]::WriteAllText($scopeFile,($header + [Environment]::NewLine + 'LAB-A,' + $name))
        $blocked = $false
        try { $null = & $module $read $scopeFile } catch { $blocked = $_.Exception.Message -match 'Invalid computer or local folder' }
        Assert ($blocked -and (& $module $lookup $scope 'LAB-A' $name) -ceq '') ('unsafe folder rejected in scope and record #' + [array]::IndexOf($unsafe,$name))
    }
    foreach ($invalid in @(
        @('Root,Computer','D:\Lab,LAB-A'),
        @($header),
        @($header,'LAB-*,D:\Lab'),
        @($header,'LAB-A,D:\Lab','lab-a,d:\LAB\'),
        @($header,'LAB-A,D:\Lab,Extra'),
        @($header,'LAB-A,"D:\Lab,Extra'),
        @($header,',D:\Lab')
    )) {
        [IO.File]::WriteAllLines($scopeFile,[string[]]$invalid)
        $blocked = $false
        try { $null = & $module $read $scopeFile } catch { $blocked = $true }
        Assert $blocked ('reject invalid scope CSV ' + ($invalid -join ' / '))
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes($header + [Environment]::NewLine + 'LAB-A,D:\Lab')
    [IO.File]::WriteAllBytes($scopeFile,([byte[]]($bytes + 0xff)))
    $blocked = $false
    try { $null = & $module $read $scopeFile } catch { $blocked = $true }
    Assert $blocked 'malformed UTF-8 scope is rejected'
    [IO.File]::WriteAllBytes($scopeFile,$bytes)
    $blocked = $false
    try { $null = & $module { param($File,$Hash) Read-FileScope $File $Hash } $scopeFile $hash }
    catch { $blocked = $_.Exception.Message -match 'changed after preview' }
    Assert $blocked 'changed scope bytes do not match an earlier preview'
}
