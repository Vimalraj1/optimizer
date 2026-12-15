param([string]$OutputDirectory = (Join-Path $env:TEMP ('OptimizerSecurityTests-' + [Guid]::NewGuid().ToString('N'))))
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$framework = Join-Path $env:WINDIR 'Microsoft.NET/Framework64/v4.0.30319'
$compiler = Join-Path $framework 'csc.exe'
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$exe = Join-Path $OutputDirectory 'SecurityRegressionTests.exe'
# The helper code is C# 5-compatible; the full GUI requires modern MSBuild/Roslyn.
# Compile from the same production files, with no NuGet/test framework dependency.
& $compiler /nologo /warnaserror+ /langversion:5 "/out:$exe" "/reference:$(Join-Path $framework 'System.Net.Http.dll')" `
    (Join-Path $repo 'Optimizer/SecureDownload.cs') `
    (Join-Path $repo 'Optimizer/InstallerTrust.cs') `
    (Join-Path $PSScriptRoot 'SecurityRegressionTests.cs')
if ($LASTEXITCODE -ne 0) { throw 'Security test compilation failed.' }
# Git for Windows provides an embedded Authenticode signature (unlike catalog-signed system EXEs).
& $exe (Join-Path $OutputDirectory 'fixtures') (Get-Command git.exe).Source
if ($LASTEXITCODE -ne 0) { throw 'Security regression tests failed.' }
