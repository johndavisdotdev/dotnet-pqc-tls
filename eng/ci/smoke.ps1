<#
.SYNOPSIS
    Smoke test of the packages in artifacts/packages, as a user would consume them on this machine: installs the two
    .NET tools from them and runs them, then builds and runs eng/smoke (PqcHttpServer + PqcHttpClient), which drives
    every native library and, through the installed pqsqi-curl, HTTP/3 against its own server.

    Runs under Windows PowerShell 5.1 and PowerShell 7 (Linux containers, macOS, Windows).

.PARAMETER Version
    The package version to test. Defaults to $env:PQC_VERSION.
#>
param(
    [string] $Version = $env:PQC_VERSION
)

$ErrorActionPreference = 'Stop'
if (-not $Version) { throw 'No version: pass -Version or set PQC_VERSION.' }

$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$packages = Join-Path $root 'artifacts/packages'
$work = Join-Path $root 'artifacts/smoke'
$tools = Join-Path $work 'tools'
$onWindows = $env:OS -eq 'Windows_NT'
$exe = if ($onWindows) { '.exe' } else { '' }

# Call after each native command: $ErrorActionPreference does not cover their exit codes in Windows PowerShell.
function Assert-ExitCode([string] $What) {
    if ($LASTEXITCODE -ne 0) { throw "$What exited with $LASTEXITCODE" }
}

if ($env:PQC_INSTALL_DOTNET) {
    # A Buildkite hosted Windows agent: install the SDK global.json names, for this job only.
    Write-Host '--- :dotnet: .NET SDK'
    $dotnetRoot = Join-Path $env:USERPROFILE '.dotnet'
    $installer = Join-Path $env:TEMP 'dotnet-install.ps1'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -UseBasicParsing https://dot.net/v1/dotnet-install.ps1 -OutFile $installer
    & $installer -JsonFile (Join-Path $root 'global.json') -InstallDir $dotnetRoot
    $env:DOTNET_ROOT = $dotnetRoot
    $env:PATH = "$dotnetRoot;$env:PATH"
}
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'

if (Test-Path $work) { Remove-Item -Recurse -Force $work }
New-Item -ItemType Directory -Force -Path $tools | Out-Null
dotnet --info; Assert-ExitCode 'dotnet --info'

Write-Host "--- :package: dotnet tool install PqcCrypto.Cli, PqcCurl $Version"
foreach ($tool in 'PqcCrypto.Cli', 'PqcCurl') {
    dotnet tool install $tool --version $Version --tool-path $tools --add-source $packages
    Assert-ExitCode "dotnet tool install $tool"
}

Write-Host '--- :lock: pqc: a SQIsign root CA'
$env:SMOKE_PASSWORD = 'smoke-test-only'
$rootPem = Join-Path $work 'root.pem'
$pqc = Join-Path $tools "pqc$exe"
& $pqc root -a SQIsign-I -s 'CN=Smoke Tool Root' --days 1 --pfx (Join-Path $work 'root.pfx') --password env:SMOKE_PASSWORD --cert $rootPem
Assert-ExitCode 'pqc root'
& $pqc show $rootPem
Assert-ExitCode 'pqc show'

Write-Host "+++ :dotnet: eng/smoke with PqcHttpServer and PqcHttpClient $Version"
$env:PQSQI_CURL = Join-Path $tools "pqsqi-curl$exe"
dotnet run --project (Join-Path $root 'eng/smoke/Smoke.csproj') --configuration Release "-p:PqcVersion=$Version"
Assert-ExitCode 'eng/smoke'
