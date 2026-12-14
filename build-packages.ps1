#Requires -Version 7.3
<#
.SYNOPSIS
    Builds the dotnet-pqc-tls native libraries for every platform, packs the NuGet packages, and optionally publishes
    them in dependency order.

.DESCRIPTION
    1. Native: linux-x64, linux-arm64 and win-x64 are cross-compiled in the Docker image eng/Packaging/Dockerfile;
       osx-x64 and osx-arm64 are built on this machine, which must then be a Mac with Rust, CMake and Xcode's
       command-line tools. Output: artifacts/package-native/<rid>/. The Docker image also writes each package's
       THIRD-PARTY-NOTICES.txt (cargo-about for the Rust crates), to artifacts/package-native/notices/.
    2. Pack: dotnet pack, with the native libraries at runtimes/<rid>/native/ (eng/Packaging/NuGetPackage.targets).
       Output: artifacts/packages/.
    3. Publish (only with -Publish): dotnet nuget push, one package at a time in dependency order, waiting on
       nuget.org until each package is available before pushing the packages that depend on it.

    Packages, in dependency (and publish) order:
      PqcCrypto.SQISign    pqcsqisign_* libraries
      PqcCrypto.QRUOV      pqcqruov_* libraries          -> PqcCrypto.SQISign
      PqcCrypto            pqcmlkem library              -> PqcCrypto.SQISign, PqcCrypto.QRUOV
      PqcTls.Native        pqctls library                -> PqcCrypto.SQISign, PqcCrypto.QRUOV
      PqcHttpClient                                      -> PqcTls.Native, PqcCrypto
      PqcHttpServer                                      -> PqcTls.Native, PqcCrypto
    and the two .NET tools, which bundle what they use (eng/Packaging/DotnetTool.targets). Each is a pointer package
    plus one package per runtime identifier, e.g. PqcCurl.linux-x64; the per-RID packages are pushed first:
      PqcCrypto.Cli        the pqc command
      PqcCurl              the pqsqi-curl command

.EXAMPLE
    ./build-packages.ps1 -Version 0.1.0
    Builds every platform's native libraries and packs; publishes nothing.

.EXAMPLE
    $env:NUGET_API_KEY = '...'; ./build-packages.ps1 -Version 0.1.0 -SkipNative -Publish
    Packs from the native libraries already in artifacts/package-native and publishes to nuget.org.

.EXAMPLE
    ./build-packages.ps1 -Version 0.1.0 -SkipNative -SkipPack -Publish
    Publishes the packages already in artifacts/packages (CI packs and publishes in separate steps).

.EXAMPLE
    ./build-packages.ps1 -Version 0.1.0 -RuntimeIdentifiers osx-x64,osx-arm64 -SkipDockerNative -SkipPack
    Builds only the macOS native libraries (a Mac without Docker; CI builds the rest elsewhere).

.EXAMPLE
    ./build-packages.ps1 -Version 0.1.0-ci.42 -RuntimeIdentifiers linux-x64,linux-arm64,win-x64
    On a non-Mac machine: builds and packs without the macOS libraries.
#>
[CmdletBinding()]
param(
    # Package version (SemVer 2.0), e.g. 1.2.0 or 1.2.0-preview.1.
    [Parameter(Mandatory)]
    [ValidatePattern('^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$')]
    [string] $Version,

    # Runtime identifiers to build and pack (a list, or one comma-separated string for pwsh -File). Packages contain
    # native libraries for exactly these.
    [string[]] $RuntimeIdentifiers = @('linux-x64', 'linux-arm64', 'win-x64', 'osx-x64', 'osx-arm64'),

    [string] $Configuration = 'Release',

    # Use the native libraries already in artifacts/package-native instead of building them.
    [switch] $SkipNative,

    # Do not run the Docker half of the native build (linux-*, win-x64 and the notices); build only the macOS RIDs.
    [switch] $SkipDockerNative,

    # Build the native libraries only. With -Publish: publish the packages already in artifacts/packages.
    [switch] $SkipPack,

    # Push the packages after packing.
    [switch] $Publish,

    # Package source to push to.
    [string] $Source = 'https://api.nuget.org/v3/index.json',

    # API key for -Source. Defaults to $env:NUGET_API_KEY.
    [string] $ApiKey = $env:NUGET_API_KEY,

    # Do not wait for each package to become available on nuget.org before pushing the next one.
    [switch] $NoWaitForIndex,

    [int] $IndexTimeoutMinutes = 30,

    # Tag for the native build image.
    [string] $DockerImage = 'pqc-native-build',

    # Oldest macOS the macOS libraries run on.
    [string] $MacOSDeploymentTarget = '12.0'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-StrictMode -Version Latest

$Root = $PSScriptRoot
$NativeDir = Join-Path $Root 'artifacts/package-native'
$PackageDir = Join-Path $Root 'artifacts/packages'
$MacWorkDir = Join-Path $Root 'artifacts/obj/package-native'

# Dependency order: each package only depends on packages above it.
$Packages = @(
    @{ Id = 'PqcCrypto.SQISign'; Project = 'Crypto/PqcCrypto.SQISign/PqcCrypto.SQISign.csproj' }
    @{ Id = 'PqcCrypto.QRUOV';   Project = 'Crypto/PqcCrypto.QRUOV/PqcCrypto.QRUOV.csproj' }
    @{ Id = 'PqcCrypto';         Project = 'Crypto/PqcCrypto/PqcCrypto.csproj' }
    @{ Id = 'PqcTls.Native';     Project = 'Http/PqcTls.Native/PqcTls.Native.csproj' }
    @{ Id = 'PqcHttpClient';     Project = 'Http/PqcHttpClient/PqcHttpClient.csproj' }
    @{ Id = 'PqcHttpServer';     Project = 'Http/PqcHttpServer/PqcHttpServer.csproj' }
    @{ Id = 'PqcCrypto.Cli';     Project = 'Crypto/PqcCrypto.Cli/PqcCrypto.Cli.csproj'; Tool = $true }
    @{ Id = 'PqcCurl';           Project = 'PqcCurl/PqcCurl.csproj'; Tool = $true }
)

$DockerRids = @('linux-x64', 'linux-arm64', 'win-x64')
$MacRids = @('osx-x64', 'osx-arm64')

function Write-Step([string] $Message) {
    Write-Host "`n==> $Message" -ForegroundColor Cyan
}

function Assert-Command([string] $Name, [string] $Why) {
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "'$Name' was not found on PATH; it is needed to $Why."
    }
}

# ------------------------------------------------------------------------------------------------ native libraries

function Build-DockerNative([string[]] $Rids) {
    Assert-Command docker 'build the Linux and Windows native libraries'
    $context = Join-Path $Root 'eng/Packaging'

    Write-Step "Building the native build image ($DockerImage)"
    docker build --platform linux/amd64 --tag $DockerImage $context

    # 'notices' (the third-party notices of every package) runs every time, also for a macOS-only build.
    $Rids = @($Rids) + 'notices'
    Write-Step "Building in Docker: $($Rids -join ', ')"
    New-Item -ItemType Directory -Force -Path $NativeDir | Out-Null
    $runArgs = @(
        'run', '--rm', '--platform', 'linux/amd64'
        '--volume', "${Root}:/src:ro"
        '--volume', "${NativeDir}:/out"
        # Named volumes: the Cargo registry and the build trees persist between runs, for incremental builds.
        # Remove them with: docker volume rm pqc-native-build-work pqc-native-cargo-registry
        '--volume', 'pqc-native-build-work:/work'
        '--volume', 'pqc-native-cargo-registry:/usr/local/cargo/registry'
    )
    if (-not $IsWindows) {
        $runArgs += @('--env', "HOST_UID=$(id -u)", '--env', "HOST_GID=$(id -g)")
    }
    docker @runArgs $DockerImage @Rids
}

function Build-MacNative([string] $Rid) {
    if (-not $IsMacOS) {
        throw "$Rid can only be built on macOS. Run this script on a Mac, copy a Mac's artifacts/package-native/$Rid here and pass -SkipNative, or leave $Rid out of -RuntimeIdentifiers."
    }
    Assert-Command cargo 'build the macOS Rust libraries'
    Assert-Command rustup 'add the macOS Rust targets'
    Assert-Command cmake 'build the macOS C libraries'

    $arch, $rustTarget = switch ($Rid) {
        'osx-arm64' { 'arm64', 'aarch64-apple-darwin' }
        'osx-x64'   { 'x86_64', 'x86_64-apple-darwin' }
    }
    $dest = Join-Path $NativeDir $Rid
    Remove-Item -Recurse -Force $dest -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $dest | Out-Null

    Write-Step "${Rid}: rustup target $rustTarget"
    rustup target add $rustTarget

    $previousDeploymentTarget = $env:MACOSX_DEPLOYMENT_TARGET
    $env:MACOSX_DEPLOYMENT_TARGET = $MacOSDeploymentTarget
    try {
        # Same packages as native/mlkem/MLKem.cargoproj and native/tls_shim/TlsShim.cargoproj.
        foreach ($crate in @(
                @{ Dir = 'mlkem';    Package = 'mlkem_shim'; Library = 'pqcmlkem' }
                @{ Dir = 'tls_shim'; Package = 'tls_shim';   Library = 'pqctls' })) {
            Write-Step "${Rid}: cargo $($crate.Package)"
            cargo build `
                --manifest-path (Join-Path $Root "native/$($crate.Dir)/Cargo.toml") `
                --target-dir (Join-Path $MacWorkDir 'cargo') `
                --target $rustTarget --profile release --locked -p $crate.Package --lib
            Copy-Item (Join-Path $MacWorkDir "cargo/$rustTarget/release/lib$($crate.Library).dylib") $dest
        }

        # Same defines as native/the-sqisign/TheSQISign.cmakeproj and native/qruov/QRUOV.cmakeproj. CMAKE_SYSTEM_NAME
        # and CMAKE_SYSTEM_PROCESSOR are set so the-sqisign selects its code path for the target, not the host, CPU.
        $cmakeCommon = @(
            '-DCMAKE_BUILD_TYPE=Release'
            '-DCMAKE_SYSTEM_NAME=Darwin'
            "-DCMAKE_SYSTEM_PROCESSOR=$arch"
            "-DCMAKE_OSX_ARCHITECTURES=$arch"
            "-DCMAKE_OSX_DEPLOYMENT_TARGET=$MacOSDeploymentTarget"
        )
        Write-Step "${Rid}: cmake SQIsign"
        $build = Join-Path $MacWorkDir "cmake/$Rid/sqisign"
        cmake -S (Join-Path $Root 'Crypto/PqcCrypto.SQISign/native') -B $build @cmakeCommon `
            "-DSQISIGN_SOURCE_DIR=$(Join-Path $Root 'native/the-sqisign')" `
            '-DSQISIGN_BUILD_TYPE=ref' `
            "-DPQC_SQISIGN_OUTPUT_DIR=$dest"
        cmake --build $build --parallel

        Write-Step "${Rid}: cmake QR-UOV"
        $build = Join-Path $MacWorkDir "cmake/$Rid/qruov"
        cmake -S (Join-Path $Root 'Crypto/PqcCrypto.QRUOV/native') -B $build @cmakeCommon `
            "-DQRUOV_SOURCE_DIR=$(Join-Path $Root 'native/qruov')" `
            '-DQRUOV_IMPLEMENTATION=opt' `
            "-DPQC_QRUOV_OUTPUT_DIR=$dest"
        cmake --build $build --parallel
    }
    finally {
        $env:MACOSX_DEPLOYMENT_TARGET = $previousDeploymentTarget
    }

    Write-Step "${Rid}: architectures"
    foreach ($file in Get-ChildItem $dest -Filter '*.dylib') {
        $archs = (lipo -archs $file.FullName).Trim()
        Write-Host "  $($file.Name): $archs"
        if ($archs -ne $arch) {
            throw "$($file.Name) is built for '$archs', not $arch."
        }
    }
}

# ------------------------------------------------------------------------------------------------ pack

function Invoke-Pack {
    Assert-Command dotnet 'pack the packages'
    Write-Step "Packing $Version for $($RuntimeIdentifiers -join ', ')"
    Remove-Item -Recurse -Force $PackageDir -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $PackageDir | Out-Null

    foreach ($package in $Packages) {
        Write-Step "dotnet pack $($package.Id)"
        dotnet pack (Join-Path $Root $package.Project) `
            --configuration $Configuration `
            --output $PackageDir `
            "-p:Version=$Version" `
            '-p:PqcPrebuiltNative=true' `
            "-p:PqcPackageRuntimeIdentifiers=$($RuntimeIdentifiers -join '%3B')" `
            "-p:PqcNativePackageDirectory=$NativeDir/"
    }

    Write-Step 'Package contents (native libraries)'
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    foreach ($package in $Packages) {
        foreach ($file in Get-PackageFiles $package) {
            $zip = [System.IO.Compression.ZipFile]::OpenRead($file)
            try {
                $native = @($zip.Entries | Where-Object FullName -Match '^(runtimes/[^/]+/native/|tools/[^/]+/[^/]+/(lib)?pqc(mlkem|tls|sqisign_\w+|qruov_\w+)\.(so|dylib|dll)$)')
                Write-Host ("  {0,-45} {1,3} native libraries" -f (Split-Path $file -Leaf), $native.Count)
            }
            finally {
                $zip.Dispose()
            }
        }
    }
}

function Get-PackageFile([string] $Id) {
    $file = Join-Path $PackageDir "$Id.$Version.nupkg"
    if (-not (Test-Path $file)) {
        throw "Package not found: $file"
    }
    $file
}

# A library's package; for a tool, its per-RID packages and then the pointer package that names them.
function Get-PackageFiles($Package) {
    if ($Package['Tool']) {
        foreach ($rid in $RuntimeIdentifiers) {
            Get-PackageFile "$($Package.Id).$rid"
        }
    }
    Get-PackageFile $Package.Id
}

# ------------------------------------------------------------------------------------------------ publish

function Wait-ForNuGetOrg([string] $Id) {
    # The flat container lists a version once nuget.org has validated the package and it can be restored.
    $url = "https://api.nuget.org/v3-flatcontainer/$($Id.ToLowerInvariant())/index.json"
    $want = ($Version -split '\+')[0].ToLowerInvariant()
    $deadline = (Get-Date).AddMinutes($IndexTimeoutMinutes)
    Write-Host "  waiting for $Id $Version to become available on nuget.org" -NoNewline
    while ($true) {
        try {
            $versions = (Invoke-RestMethod -Uri $url -Headers @{ 'Cache-Control' = 'no-cache' }).versions
            if ($versions -contains $want) {
                Write-Host ' available.'
                return
            }
        }
        catch {
            # 404 until the first version of a new package id is available.
        }
        if ((Get-Date) -gt $deadline) {
            Write-Host ''
            throw "$Id $Version is not available on nuget.org after $IndexTimeoutMinutes minutes; packages depending on it were not pushed. Re-run with -SkipNative -Publish once it is (pushes skip existing versions)."
        }
        Write-Host '.' -NoNewline
        Start-Sleep -Seconds 30
    }
}

function Invoke-Publish {
    if ([string]::IsNullOrEmpty($ApiKey)) {
        throw 'No API key: pass -ApiKey or set $env:NUGET_API_KEY.'
    }
    $isNuGetOrg = $Source -match '^https://api\.nuget\.org/'

    for ($i = 0; $i -lt $Packages.Count; $i++) {
        $package = $Packages[$i]
        $next = if ($i + 1 -lt $Packages.Count) { $Packages[$i + 1] } else { $null }
        foreach ($file in Get-PackageFiles $package) {
            Write-Step "Pushing $(Split-Path $file -Leaf) to $Source"
            # Pushes the .snupkg next to it as well. --skip-duplicate makes a re-run after a partial publish safe.
            dotnet nuget push $file --source $Source --api-key $ApiKey --skip-duplicate
            if ($LASTEXITCODE -ne 0) { throw "dotnet nuget push $(Split-Path $file -Leaf) exited with $LASTEXITCODE" }
        }
        # Libraries: wait before pushing what depends on them. Tools depend on no package, so need no wait.
        if ($isNuGetOrg -and -not $NoWaitForIndex -and $next -and -not $next['Tool']) {
            Wait-ForNuGetOrg $package.Id
        }
    }
}

# ------------------------------------------------------------------------------------------------ main

$defaultRids = @('linux-x64', 'linux-arm64', 'win-x64', 'osx-x64', 'osx-arm64')
$RuntimeIdentifiers = @($RuntimeIdentifiers -split ',' | ForEach-Object Trim | Where-Object { $_ } | Select-Object -Unique)
foreach ($rid in $RuntimeIdentifiers) {
    if ($rid -notin $defaultRids) {
        throw "Unsupported runtime identifier '$rid'. Supported: $($defaultRids -join ', ')."
    }
}


$missingRids = @($defaultRids | Where-Object { $_ -notin $RuntimeIdentifiers })
if ($Publish -and $missingRids) {
    Write-Warning "Publishing packages without native libraries for: $($missingRids -join ', '). Consumers on those platforms will fail at run time."
}

if (-not $SkipNative) {
    $dockerSet = @($RuntimeIdentifiers | Where-Object { $_ -in $DockerRids })
    $macSet = @($RuntimeIdentifiers | Where-Object { $_ -in $MacRids })
    # Fail before the long Docker build if the macOS half cannot run here.
    if ($macSet -and -not $IsMacOS) {
        throw "$($macSet -join ', ') can only be built on macOS. Leave them out of -RuntimeIdentifiers, or build them on a Mac and pass -SkipNative."
    }
    if ($SkipDockerNative) {
        if ($dockerSet) {
            throw "-SkipDockerNative cannot build $($dockerSet -join ', '); leave them out of -RuntimeIdentifiers."
        }
    }
    else {
        Build-DockerNative $dockerSet
    }
    foreach ($rid in $macSet) {
        Build-MacNative $rid
    }
}

if (-not $SkipPack) {
    Invoke-Pack
}

if ($Publish) {
    Invoke-Publish
}

Write-Step 'Done'
if (Test-Path $PackageDir) {
    Get-ChildItem $PackageDir | ForEach-Object { Write-Host "  $($_.FullName)" }
}
