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

# Point the tools' launchers at the SDK on PATH. A machine-wide DOTNET_ROOT can name an older .NET: the hosted macOS
# image sets it to Homebrew's, which the apphost would use instead and then fail for want of the .NET 11 runtime.
$sdkLine = @(dotnet --list-sdks | Where-Object { $_ -match '\[(.+)\]$' })[-1]
if (-not $sdkLine) { throw 'dotnet --list-sdks listed no SDK.' }
$null = $sdkLine -match '\[(.+)\]$'
$env:DOTNET_ROOT = Split-Path -Parent $Matches[1]
foreach ($name in 'DOTNET_ROOT_X64', 'DOTNET_ROOT_ARM64', 'DOTNET_ROOT_X86') {
    Remove-Item -ErrorAction SilentlyContinue "env:$name"
}
Write-Host "DOTNET_ROOT=$env:DOTNET_ROOT"

# The command a tool installed into $tools: its shim, or failing that its apphost in the tool store (with a warning,
# since a missing shim is a packaging bug users would hit).
function Resolve-Tool([string] $Command) {
    foreach ($candidate in "$Command$exe", "$Command.cmd", $Command) {
        $path = Join-Path $tools $candidate
        if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    }
    Write-Host "Contents of ${tools}:"
    Get-ChildItem -LiteralPath $tools -Recurse -Depth 8 -ErrorAction SilentlyContinue |
        ForEach-Object { Write-Host "  $($_.FullName.Substring($tools.Length))" }
    $apphost = Get-ChildItem -LiteralPath (Join-Path $tools '.store') -Recurse -File -Filter "$Command$exe" -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $apphost) { throw "No $Command in $tools" }
    Write-Host "^^^ +++"
    Write-Warning "No shim for $Command in $tools; using $($apphost.FullName)"
    return $apphost.FullName
}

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
$pqc = Resolve-Tool pqc
& $pqc root -a SQIsign-I -s 'CN=Smoke Tool Root' --days 1 --pfx (Join-Path $work 'root.pfx') --password env:SMOKE_PASSWORD --cert $rootPem
Assert-ExitCode 'pqc root'
& $pqc show $rootPem
Assert-ExitCode 'pqc show'

Write-Host "+++ :dotnet: eng/smoke with PqcHttpServer and PqcHttpClient $Version"
$env:PQSQI_CURL = Resolve-Tool pqsqi-curl
dotnet run --project (Join-Path $root 'eng/smoke/Smoke.csproj') --configuration Release "-p:PqcVersion=$Version"
Assert-ExitCode 'eng/smoke'
