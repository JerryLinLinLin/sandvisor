<#
.SYNOPSIS
    Builds and packages all Sandvisor Native AOT binaries into a single standalone Sandvisor-Setup-<version>-<runtime>.exe installer.

.DESCRIPTION
    Publishes Sandvisor.App, Sandvisor.Service, Sandvisor.GuestAgent, sandvisor, and Sandvisor.ShellExt
    as Native AOT binaries for the target RuntimeIdentifier (default: win-x64) with unified SemVer and PE
    version metadata, stages sparse MSIX visual assets and SHA-256 verifies bundled vendor runtimes
    (WinFsp MSI, HevSocks5Tunnel, and Wintun) via a local cache under artifacts/vendor-cache, generates a
    SHA-256 verification manifest embedded into Sandvisor.Setup, packs all staged files plus
    Sandvisor-Setup.exe into a deterministic single-block solid LZMA2 archive (payload.svlz), links the
    zero-CRT C17 SFX bootstrapper at artifacts/installer/Sandvisor-Setup-<version>-<runtime>.exe, and
    emits artifacts/installer/SHA256SUMS.txt.

.PARAMETER Configuration
    MSBuild configuration (default: Release).

.PARAMETER Runtime
    Target RuntimeIdentifier (default: win-x64).

.PARAMETER Version
    Override installer version (supports SemVer like 1.0.0, 1.0.1, 1.0.0-beta.1, or v1.0.0; defaults to <Version> in Directory.Build.props).

.PARAMETER OutputDir
    Output directory for the final Sandvisor-Setup-<version>-<runtime>.exe and SHA256SUMS.txt (default: artifacts/installer).

.PARAMETER KeepWorkDir
    Keep intermediate staging/publish artifacts under artifacts/installer-work for inspection.

.PARAMETER StageOnly
    Publish payload binaries and stage bundled vendor runtimes into artifacts/installer-work/payload without building Sandvisor.Setup or linking the SFX installer.

.PARAMETER BuildSetupOnly
    Validate staged artifacts/installer-work/payload, generate setup-stage/manifest.sha256, publish manifest-bound Sandvisor-Setup.exe into artifacts/installer-work/setup-stage, verify Avalonia native DLL parity, and exit before SFX packing (used by CI signing).

.PARAMETER PackOnly
    Pack an already-staged artifacts/installer-work/payload directory (building Sandvisor-Setup.exe unless -UseStagedSetup is set) into payload.svlz, link the SFX installer, and emit SHA256SUMS.txt.

.PARAMETER UseStagedSetup
    Valid only with -PackOnly. Reuses the pre-built (and CI-signed) artifacts/installer-work/setup-stage/Sandvisor-Setup.exe and verifies exact manifest.sha256 parity against artifacts/installer-work/payload before packing payload.svlz.

.PARAMETER StageSupportOnly
    Stage bundled vendor runtimes and visual assets into an already-assembled artifacts/installer-work/payload directory without wiping existing payload binaries, validate full payload completeness, and exit before packing.

.PARAMETER Projects
    Optional subset of payload projects to publish when -StageOnly is specified (App, Service, GuestAgent, Cli, ShellExt).

.PARAMETER SkipHookBuild
    Skip building Sandvisor.Hook (x64 & x86) and reuse pre-built DLLs from src/Sandvisor.Hook/out/Release.

.PARAMETER SkipHookStaging
    Skip both building and copying Sandvisor.Hook DLLs (only valid with -StageOnly).

.PARAMETER SkipVendorStaging
    Skip staging bundled vendor runtimes (only valid with -StageOnly).

.PARAMETER SkipAssetsStaging
    Skip staging visual Assets PNGs (only valid with -StageOnly).

.PARAMETER SkipHookGen
    Pass -SkipHookGen to Build-Hook.ps1 when building native hook DLLs.
#>
[CmdletBinding()]
param(
    [string]$Configuration = 'Release',
    [string]$Runtime = 'win-x64',
    [string]$Version = '',
    [string]$OutputDir = '',
    [switch]$KeepWorkDir,
    [switch]$StageOnly,
    [switch]$BuildSetupOnly,
    [switch]$PackOnly,
    [switch]$UseStagedSetup,
    [switch]$StageSupportOnly,
    [ValidateSet('App', 'Service', 'GuestAgent', 'Cli', 'ShellExt')]
    [string[]]$Projects = @(),
    [switch]$SkipHookBuild,
    [switch]$SkipHookStaging,
    [switch]$SkipVendorStaging,
    [switch]$SkipAssetsStaging,
    [switch]$SkipHookGen
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$activeModes = @(@($StageOnly, $BuildSetupOnly, $PackOnly, $StageSupportOnly) | Where-Object { $_ })
if ($activeModes.Count -gt 1) {
    throw 'Parameters -StageOnly, -BuildSetupOnly, -PackOnly, and -StageSupportOnly are mutually exclusive.'
}

if ($UseStagedSetup -and -not $PackOnly) {
    throw 'Parameter -UseStagedSetup is only valid with -PackOnly.'
}

if ($Projects.Count -gt 0 -and -not $StageOnly) {
    throw 'Parameter -Projects is only valid with -StageOnly.'
}

if (($SkipHookStaging -or $SkipVendorStaging -or $SkipAssetsStaging) -and -not $StageOnly) {
    throw 'Parameters -SkipHookStaging, -SkipVendorStaging, and -SkipAssetsStaging are only valid with -StageOnly.'
}

if ($SkipHookBuild -and ($SkipHookStaging -or $StageSupportOnly -or $BuildSetupOnly -or $PackOnly)) {
    throw 'Parameter -SkipHookBuild cannot be combined with -SkipHookStaging, -StageSupportOnly, -BuildSetupOnly, or -PackOnly.'
}

Add-Type -AssemblyName System.IO.Compression.FileSystem

$repoRoot = (Resolve-Path -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath '..')).Path
$directoryBuildPropsPath = Join-Path -Path $repoRoot -ChildPath 'Directory.Build.props'

if ([string]::IsNullOrWhiteSpace($Version)) {
    if (Test-Path -LiteralPath $directoryBuildPropsPath) {
        [xml]$propsXml = Get-Content -LiteralPath $directoryBuildPropsPath -Raw
        $parsedVersion = [string]$propsXml.Project.PropertyGroup.Version
        if (-not [string]::IsNullOrWhiteSpace($parsedVersion)) {
            $Version = $parsedVersion.Trim()
        }
    }

    if ([string]::IsNullOrWhiteSpace($Version)) {
        $Version = '1.0.0'
    }
}

$Version = $Version.Trim() -replace '^[vV]', ''
$semverPattern = '^(?<major>\d+)\.(?<minor>\d+)\.(?<patch>\d+)(?:\.(?<revision>\d+))?(?:-(?<prerelease>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+(?<build>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$'
if ($Version -notmatch $semverPattern) {
    throw "Invalid Version '$Version'. Expected SemVer format such as '1.0.0', '1.0.1', or '1.0.0-beta.1' (optional leading 'v')."
}

$majorPart = [int]$Matches['major']
$minorPart = [int]$Matches['minor']
$patchPart = [int]$Matches['patch']
$revisionPart = if ($Matches.ContainsKey('revision') -and -not [string]::IsNullOrEmpty($Matches['revision'])) {
    [int]$Matches['revision']
}
else {
    0
}

foreach ($part in @($majorPart, $minorPart, $patchPart, $revisionPart)) {
    if ($part -lt 0 -or $part -gt 65534) {
        throw "Version numeric segment '$part' in '$Version' exceeds PE AssemblyVersion/FileVersion range (0..65534)."
    }
}

$numericVersion = "$majorPart.$minorPart.$patchPart.$revisionPart"

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path -Path $repoRoot -ChildPath 'artifacts\installer'
}
else {
    $OutputDir = [System.IO.Path]::GetFullPath($OutputDir, (Get-Location).ProviderPath)
}

# Ensure Visual Studio Installer (vswhere.exe) is discoverable by .NET Native AOT linker
$programFilesX86 = ${env:ProgramFiles(x86)}
if ([string]::IsNullOrWhiteSpace($programFilesX86)) {
    $programFilesX86 = [System.Environment]::GetFolderPath([System.Environment+SpecialFolder]::ProgramFilesX86)
}
if (-not [string]::IsNullOrWhiteSpace($programFilesX86)) {
    $vsInstallerDir = Join-Path -Path $programFilesX86 -ChildPath 'Microsoft Visual Studio\Installer'
    if ((Test-Path -LiteralPath $vsInstallerDir) -and ($env:PATH -notlike "*$vsInstallerDir*")) {
        $env:PATH = "$vsInstallerDir;$env:PATH"
    }
}

$workRoot = Join-Path -Path $repoRoot -ChildPath 'artifacts\installer-work'
$vendorCacheDir = Join-Path -Path $repoRoot -ChildPath 'artifacts\vendor-cache'
$publishRoot = Join-Path -Path $workRoot -ChildPath 'publish'
$payloadDir = Join-Path -Path $workRoot -ChildPath 'payload'
$payloadSvlzPath = Join-Path -Path $workRoot -ChildPath 'payload.svlz'
$setupPublishDir = Join-Path -Path $workRoot -ChildPath 'setup-publish'
$setupStageDir = Join-Path -Path $workRoot -ChildPath 'setup-stage'
$stagedManifestPath = Join-Path -Path $setupStageDir -ChildPath 'manifest.sha256'
$stagedSetupExePath = Join-Path -Path $setupStageDir -ChildPath 'Sandvisor-Setup.exe'

if ($BuildSetupOnly) {
    if (-not (Test-Path -LiteralPath $payloadDir -PathType Container)) {
        throw "Staged payload directory not found at '$payloadDir'. Run with -StageOnly / -StageSupportOnly first."
    }

    foreach ($stalePath in @($setupPublishDir, $setupStageDir)) {
        if (Test-Path -LiteralPath $stalePath) {
            Remove-Item -LiteralPath $stalePath -Recurse -Force
        }
    }
}
elseif ($PackOnly) {
    if (-not (Test-Path -LiteralPath $payloadDir -PathType Container)) {
        throw "Staged payload directory not found at '$payloadDir'. Run with -StageOnly first."
    }

    if ($UseStagedSetup) {
        if (-not (Test-Path -LiteralPath $stagedSetupExePath -PathType Leaf)) {
            throw "Staged Sandvisor-Setup.exe not found at '$stagedSetupExePath'. Run with -BuildSetupOnly first."
        }
        if (-not (Test-Path -LiteralPath $stagedManifestPath -PathType Leaf)) {
            throw "Staged manifest.sha256 not found at '$stagedManifestPath'. Run with -BuildSetupOnly first."
        }
        if (Test-Path -LiteralPath $payloadSvlzPath) {
            Remove-Item -LiteralPath $payloadSvlzPath -Force
        }
    }
    else {
        foreach ($stalePath in @($payloadSvlzPath, $setupPublishDir, $setupStageDir)) {
            if (Test-Path -LiteralPath $stalePath) {
                Remove-Item -LiteralPath $stalePath -Recurse -Force
            }
        }
    }
}
elseif ($StageSupportOnly) {
    if (-not (Test-Path -LiteralPath $payloadDir -PathType Container)) {
        throw "Staged payload directory not found at '$payloadDir'. Assemble staged binaries before running -StageSupportOnly."
    }
}
else {
    if (Test-Path -LiteralPath $workRoot) {
        Remove-Item -LiteralPath $workRoot -Recurse -Force
    }

    New-Item -ItemType Directory -Path $publishRoot -Force | Out-Null
    New-Item -ItemType Directory -Path $payloadDir -Force | Out-Null
}

New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

function Test-FileSha256 {
    param(
        [Parameter(Mandatory)]
        [string]$Path,
        [Parameter(Mandatory)]
        [string]$ExpectedSha256
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $false
    }

    $actualHash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    return $actualHash -eq $ExpectedSha256.ToLowerInvariant()
}

function Invoke-VerifiedDownload {
    param(
        [Parameter(Mandatory)]
        [string]$Url,
        [Parameter(Mandatory)]
        [string]$DestinationPath,
        [Parameter(Mandatory)]
        [string]$ExpectedSha256
    )

    $destDir = Split-Path -Path $DestinationPath -Parent
    New-Item -ItemType Directory -Path $destDir -Force | Out-Null

    $tempPath = Join-Path -Path $destDir -ChildPath ("$([System.IO.Path]::GetFileName($DestinationPath)).$([Guid]::NewGuid().ToString('N')).tmp")
    $previousProgressPreference = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'

    try {
        $maxAttempts = 3
        $lastError = $null

        for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
            try {
                if (Test-Path -LiteralPath $tempPath) {
                    Remove-Item -LiteralPath $tempPath -Force
                }

                Write-Host "    Downloading $Url (attempt $attempt/$maxAttempts)..."
                Invoke-WebRequest -Uri $Url -OutFile $tempPath -UseBasicParsing
                $lastError = $null
                break
            }
            catch {
                $lastError = $_
                if ($attempt -lt $maxAttempts) {
                    Start-Sleep -Seconds (2 * $attempt)
                }
            }
        }

        if ($null -ne $lastError) {
            throw "Failed to download '$Url' after $maxAttempts attempts: $($lastError.Exception.Message)"
        }

        $actualHash = (Get-FileHash -LiteralPath $tempPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $ExpectedSha256.ToLowerInvariant()) {
            throw "SHA-256 verification failed for downloaded file '$Url'. Expected '$($ExpectedSha256.ToLowerInvariant())', got '$actualHash'."
        }

        Move-Item -LiteralPath $tempPath -Destination $DestinationPath -Force
    }
    finally {
        $ProgressPreference = $previousProgressPreference
        if (Test-Path -LiteralPath $tempPath) {
            Remove-Item -LiteralPath $tempPath -Force
        }
    }
}

function Expand-VerifiedZipEntry {
    param(
        [Parameter(Mandatory)]
        [string]$ZipPath,
        [Parameter(Mandatory)]
        [string]$EntryFileName,
        [Parameter(Mandatory)]
        [string]$DestinationPath,
        [Parameter(Mandatory)]
        [string]$ExpectedSha256
    )

    $destDir = Split-Path -Path $DestinationPath -Parent
    New-Item -ItemType Directory -Path $destDir -Force | Out-Null

    $tempPath = Join-Path -Path $destDir -ChildPath ("$EntryFileName.$([Guid]::NewGuid().ToString('N')).tmp")
    $archive = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)

    try {
        $matchingEntries = @(
            $archive.Entries | Where-Object {
                -not [string]::IsNullOrEmpty($_.Name) -and
                $_.Name.Equals($EntryFileName, [System.StringComparison]::OrdinalIgnoreCase)
            }
        )

        if ($matchingEntries.Count -eq 0) {
            throw "Archive '$ZipPath' does not contain expected entry '$EntryFileName'."
        }

        if ($matchingEntries.Count -gt 1) {
            throw "Archive '$ZipPath' contains multiple entries named '$EntryFileName'."
        }

        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($matchingEntries[0], $tempPath, $true)
        $actualHash = (Get-FileHash -LiteralPath $tempPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $ExpectedSha256.ToLowerInvariant()) {
            throw "SHA-256 verification failed for extracted entry '$EntryFileName' from '$ZipPath'. Expected '$($ExpectedSha256.ToLowerInvariant())', got '$actualHash'."
        }

        Move-Item -LiteralPath $tempPath -Destination $DestinationPath -Force
    }
    finally {
        $archive.Dispose()
        if (Test-Path -LiteralPath $tempPath) {
            Remove-Item -LiteralPath $tempPath -Force
        }
    }
}

function Stage-BundledVendorFiles {
    param(
        [Parameter(Mandatory)]
        [string]$TargetRuntime,
        [Parameter(Mandatory)]
        [string]$VendorCacheDir,
        [Parameter(Mandatory)]
        [string]$DestinationPayloadDir
    )

    if (-not $TargetRuntime.Equals('win-x64', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Unsupported Runtime '$TargetRuntime' for bundled VPN tunnel runtimes (hev-socks5-tunnel.exe and wintun.dll). Only 'win-x64' is supported."
    }

    New-Item -ItemType Directory -Path $VendorCacheDir -Force | Out-Null
    Write-Host '==> Staging and verifying bundled vendor runtimes...' -ForegroundColor Cyan

    # WinFsp v2.2 MSI (offline Windows guest base-image provisioning)
    $winFspFileName = 'winfsp-2.2.26323.msi'
    $winFspUrl = 'https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi'
    $winFspSha256 = '36ce01f9eedbbe6842b7fb4bedc79d7d4f71983e8aceb6877b46a07b331c7e19'
    $cachedWinFspPath = Join-Path -Path $VendorCacheDir -ChildPath $winFspFileName
    $programDataWinFspPath = 'C:\ProgramData\Sandvisor\cache\winfsp-2.2.26323.msi'

    if (Test-FileSha256 -Path $cachedWinFspPath -ExpectedSha256 $winFspSha256) {
        Write-Host "    Using cached $winFspFileName (SHA-256 verified)."
    }
    elseif (Test-FileSha256 -Path $programDataWinFspPath -ExpectedSha256 $winFspSha256) {
        Write-Host "    Copying verified $winFspFileName from $programDataWinFspPath to vendor cache..."
        $tempWinFspPath = Join-Path -Path $VendorCacheDir -ChildPath ("$winFspFileName.$([Guid]::NewGuid().ToString('N')).tmp")
        try {
            Copy-Item -LiteralPath $programDataWinFspPath -Destination $tempWinFspPath -Force
            if (-not (Test-FileSha256 -Path $tempWinFspPath -ExpectedSha256 $winFspSha256)) {
                throw "SHA-256 verification failed after copying '$programDataWinFspPath'."
            }

            Move-Item -LiteralPath $tempWinFspPath -Destination $cachedWinFspPath -Force
        }
        finally {
            if (Test-Path -LiteralPath $tempWinFspPath) {
                Remove-Item -LiteralPath $tempWinFspPath -Force
            }
        }
    }
    else {
        Invoke-VerifiedDownload -Url $winFspUrl -DestinationPath $cachedWinFspPath -ExpectedSha256 $winFspSha256
    }

    Copy-Item -LiteralPath $cachedWinFspPath -Destination (Join-Path -Path $DestinationPayloadDir -ChildPath $winFspFileName) -Force

    # HevSocks5Tunnel v2.21.0 + signed Wintun v0.14.1 (win-x64 VPN-tunnel guest runtimes)
    $tunnelZipFileName = 'hev-socks5-tunnel-win-x64-2.21.0.zip'
    $tunnelZipUrl = 'https://github.com/heiher/hev-socks5-tunnel/releases/download/2.21.0/hev-socks5-tunnel-win-x64.zip'
    $tunnelZipSha256 = 'cd29efd53b03948e234bf94cd111e11e3504156e6b1f8c5d575c15dfbbc5bf5e'

    $tunnelExeFileName = 'hev-socks5-tunnel.exe'
    $tunnelExeSha256 = 'e4f3bdbde1bb7449c31b0c84894bc2c494482b3284a99c021479dbfcf5806578'

    $wintunFileName = 'wintun.dll'
    $wintunSha256 = 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'

    $cachedTunnelExePath = Join-Path -Path $VendorCacheDir -ChildPath $tunnelExeFileName
    $cachedWintunPath = Join-Path -Path $VendorCacheDir -ChildPath $wintunFileName
    $cachedTunnelZipPath = Join-Path -Path $VendorCacheDir -ChildPath $tunnelZipFileName

    $hasValidTunnelExe = Test-FileSha256 -Path $cachedTunnelExePath -ExpectedSha256 $tunnelExeSha256
    $hasValidWintun = Test-FileSha256 -Path $cachedWintunPath -ExpectedSha256 $wintunSha256

    if ($hasValidTunnelExe -and $hasValidWintun) {
        Write-Host "    Using cached $tunnelExeFileName and $wintunFileName (SHA-256 verified)."
    }
    else {
        if (-not (Test-FileSha256 -Path $cachedTunnelZipPath -ExpectedSha256 $tunnelZipSha256)) {
            Invoke-VerifiedDownload -Url $tunnelZipUrl -DestinationPath $cachedTunnelZipPath -ExpectedSha256 $tunnelZipSha256
        }
        else {
            Write-Host "    Using cached $tunnelZipFileName (SHA-256 verified)."
        }

        if (-not $hasValidTunnelExe) {
            Expand-VerifiedZipEntry `
                -ZipPath $cachedTunnelZipPath `
                -EntryFileName $tunnelExeFileName `
                -DestinationPath $cachedTunnelExePath `
                -ExpectedSha256 $tunnelExeSha256
        }

        if (-not $hasValidWintun) {
            Expand-VerifiedZipEntry `
                -ZipPath $cachedTunnelZipPath `
                -EntryFileName $wintunFileName `
                -DestinationPath $cachedWintunPath `
                -ExpectedSha256 $wintunSha256
        }
    }

    Copy-Item -LiteralPath $cachedTunnelExePath -Destination (Join-Path -Path $DestinationPayloadDir -ChildPath $tunnelExeFileName) -Force
    Copy-Item -LiteralPath $cachedWintunPath -Destination (Join-Path -Path $DestinationPayloadDir -ChildPath $wintunFileName) -Force

    # 7-Zip 26.07 library (password-protected artifact archives)
    & (Join-Path -Path $PSScriptRoot -ChildPath 'Get-SevenZip.ps1')
    Copy-Item -LiteralPath (Join-Path -Path $VendorCacheDir -ChildPath '7z.dll') -Destination (Join-Path -Path $DestinationPayloadDir -ChildPath '7z.dll') -Force
}

if (-not $PackOnly -and -not $BuildSetupOnly) {
    if (-not $SkipVendorStaging) {
        Stage-BundledVendorFiles `
            -TargetRuntime $Runtime `
            -VendorCacheDir $vendorCacheDir `
            -DestinationPayloadDir $payloadDir
    }

    if (-not $StageSupportOnly -and -not $SkipHookStaging) {
        $hookBuildScript = Join-Path -Path $repoRoot -ChildPath 'src\Sandvisor.Hook\scripts\Build-Hook.ps1'
        if (-not $SkipHookBuild) {
            if (-not (Test-Path -LiteralPath $hookBuildScript -PathType Leaf)) {
                throw "Hook build script not found: '$hookBuildScript'"
            }

            Write-Host '==> Building Sandvisor.Hook native DLLs (x64 & x86, Release)...' -ForegroundColor Cyan
            $hookArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $hookBuildScript, '-Configuration', 'Release')
            if ($SkipHookGen) {
                $hookArgs += '-SkipHookGen'
            }
            & pwsh @hookArgs
            if ($LASTEXITCODE -ne 0) {
                throw "Build-Hook.ps1 failed with exit code $LASTEXITCODE."
            }
        }
        else {
            Write-Host '==> Reusing pre-built Sandvisor.Hook native DLLs (-SkipHookBuild)...' -ForegroundColor Cyan
        }

        $hookOutDir = Join-Path -Path $repoRoot -ChildPath 'src\Sandvisor.Hook\out\Release'
        foreach ($hookDll in @('Sandvisor.Hook.x64.dll', 'Sandvisor.Hook.x86.dll')) {
            $hookDllSource = Join-Path -Path $hookOutDir -ChildPath $hookDll
            if (-not (Test-Path -LiteralPath $hookDllSource -PathType Leaf)) {
                throw "Required native hook DLL '$hookDll' not found at '$hookDllSource'."
            }

            Copy-Item -LiteralPath $hookDllSource -Destination (Join-Path -Path $payloadDir -ChildPath $hookDll) -Force
        }
    }
}

function Invoke-DotNetPublish {
    param(
        [Parameter(Mandatory)]
        [string]$ProjectRelativePath,
        [Parameter(Mandatory)]
        [string]$DestinationDir,
        [string[]]$ExtraArgs = @()
    )

    $projectFullPath = Join-Path -Path $repoRoot -ChildPath $ProjectRelativePath
    if (-not (Test-Path -LiteralPath $projectFullPath)) {
        throw "Project file not found: '$projectFullPath'"
    }

    Write-Host "==> Publishing $ProjectRelativePath ($Configuration / $Runtime)..." -ForegroundColor Cyan

    $dotnetArgs = @(
        'publish',
        $projectFullPath,
        '-c', $Configuration,
        '-r', $Runtime,
        '-o', $DestinationDir,
        "-p:Version=$Version",
        "-p:AssemblyVersion=$numericVersion",
        "-p:FileVersion=$numericVersion",
        "-p:InformationalVersion=$Version",
        '--nologo'
    ) + $ExtraArgs

    & dotnet @dotnetArgs
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet publish failed for '$ProjectRelativePath' with exit code $LASTEXITCODE."
    }
}

$allPayloadProjects = @(
    @{ Name = 'App';        Path = 'src\Sandvisor.App\Sandvisor.App.csproj';               Extra = @();                     DestSubDir = '';         RequiredFiles = @('Sandvisor.App.exe', 'e_sqlite3.dll') },
    @{ Name = 'Service';    Path = 'src\Sandvisor.Service\Sandvisor.Service.csproj';       Extra = @();                     DestSubDir = '';         RequiredFiles = @('Sandvisor.Service.exe', 'e_sqlite3.dll') },
    @{ Name = 'GuestAgent'; Path = 'src\Sandvisor.GuestAgent\Sandvisor.GuestAgent.csproj'; Extra = @();                     DestSubDir = '';         RequiredFiles = @('Sandvisor.GuestAgent.exe') },
    @{ Name = 'Cli';        Path = 'src\Sandvisor.Cli\Sandvisor.Cli.csproj';               Extra = @();                     DestSubDir = '';         RequiredFiles = @('sandvisor.exe') },
    @{ Name = 'ShellExt';   Path = 'src\Sandvisor.ShellExt\Sandvisor.ShellExt.csproj';     Extra = @('-p:NativeLib=Shared'); DestSubDir = 'ShellExt'; RequiredFiles = @('ShellExt\Sandvisor.ShellExt.dll') }
)

$selectedPayloadProjects = if ($Projects.Count -gt 0) {
    $requestedSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $Projects) {
        [void]$requestedSet.Add($p)
    }
    @($allPayloadProjects | Where-Object { $requestedSet.Contains($_.Name) })
}
else {
    $allPayloadProjects
}

if (-not $PackOnly -and -not $BuildSetupOnly) {
    if (-not $StageSupportOnly) {
        $excludedExtensions = @('.pdb', '.lib', '.exp', '.xml', '.obj', '.map')

        foreach ($proj in $selectedPayloadProjects) {
            $stageDir = Join-Path -Path $publishRoot -ChildPath $proj.Name
            Invoke-DotNetPublish -ProjectRelativePath $proj.Path -DestinationDir $stageDir -ExtraArgs $proj.Extra

            $destDir = if ([string]::IsNullOrWhiteSpace($proj.DestSubDir)) {
                $payloadDir
            }
            else {
                Join-Path -Path $payloadDir -ChildPath $proj.DestSubDir
            }
            New-Item -ItemType Directory -Path $destDir -Force | Out-Null

            Get-ChildItem -LiteralPath $stageDir -File | ForEach-Object {
                $ext = $_.Extension.ToLowerInvariant()
                if ($excludedExtensions -contains $ext) {
                    return
                }

                $destFile = Join-Path -Path $destDir -ChildPath $_.Name
                Copy-Item -LiteralPath $_.FullName -Destination $destFile -Force
            }
        }
    }

    if (-not $SkipAssetsStaging) {
        # Stage visual assets for Windows 11 unpackaged toast notifications (Assets\Square44x44Logo.png)
        $shellExtAssetsSourceDir = Join-Path -Path $repoRoot -ChildPath 'src\Sandvisor.ShellExt\Package\Assets'
        $shellExtAssetsDestDir = Join-Path -Path $payloadDir -ChildPath 'Assets'
        New-Item -ItemType Directory -Path $shellExtAssetsDestDir -Force | Out-Null

        foreach ($assetFile in @('StoreLogo.png', 'Square150x150Logo.png', 'Square44x44Logo.png')) {
            $sourceAssetPath = Join-Path -Path $shellExtAssetsSourceDir -ChildPath $assetFile
            if (-not (Test-Path -LiteralPath $sourceAssetPath -PathType Leaf)) {
                throw "Required ShellExt MSIX visual asset '$assetFile' not found at '$sourceAssetPath'."
            }

            Copy-Item -LiteralPath $sourceAssetPath -Destination (Join-Path -Path $shellExtAssetsDestDir -ChildPath $assetFile) -Force
        }
    }
}

# Verify all expected Sandvisor Native AOT binaries, SQLite native engine, visual assets, and bundled vendor runtimes are present
$fullRequiredBinaries = @(
    'Sandvisor.App.exe',
    'Sandvisor.Service.exe',
    'Sandvisor.GuestAgent.exe',
    'Sandvisor.Hook.x64.dll',
    'Sandvisor.Hook.x86.dll',
    'sandvisor.exe',
    'ShellExt\Sandvisor.ShellExt.dll',
    'Assets\StoreLogo.png',
    'Assets\Square150x150Logo.png',
    'Assets\Square44x44Logo.png',
    'e_sqlite3.dll',
    'winfsp-2.2.26323.msi',
    'hev-socks5-tunnel.exe',
    'wintun.dll',
    '7z.dll'
)

$isSubsetStage = $StageOnly -and ($Projects.Count -gt 0 -or $SkipHookStaging -or $SkipVendorStaging -or $SkipAssetsStaging)
if ($isSubsetStage) {
    $expectedSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $requiredBinaries = New-Object System.Collections.Generic.List[string]
    foreach ($proj in $selectedPayloadProjects) {
        foreach ($reqFile in $proj.RequiredFiles) {
            if ($expectedSet.Add($reqFile)) {
                $requiredBinaries.Add($reqFile)
            }
        }
    }
    if (-not $SkipHookStaging) {
        foreach ($hookFile in @('Sandvisor.Hook.x64.dll', 'Sandvisor.Hook.x86.dll')) {
            if ($expectedSet.Add($hookFile)) { $requiredBinaries.Add($hookFile) }
        }
    }
    if (-not $SkipAssetsStaging) {
        foreach ($assetRel in @('Assets\StoreLogo.png', 'Assets\Square150x150Logo.png', 'Assets\Square44x44Logo.png')) {
            if ($expectedSet.Add($assetRel)) { $requiredBinaries.Add($assetRel) }
        }
    }
    if (-not $SkipVendorStaging) {
        foreach ($vendorRel in @('winfsp-2.2.26323.msi', 'hev-socks5-tunnel.exe', 'wintun.dll', '7z.dll')) {
            if ($expectedSet.Add($vendorRel)) { $requiredBinaries.Add($vendorRel) }
        }
    }
}
else {
    $requiredBinaries = $fullRequiredBinaries
}

foreach ($binary in $requiredBinaries) {
    $expectedPath = Join-Path -Path $payloadDir -ChildPath $binary
    if (-not (Test-Path -LiteralPath $expectedPath -PathType Leaf)) {
        throw "Required payload binary '$binary' is missing from staging directory '$payloadDir'."
    }
}

if ($StageOnly -or $StageSupportOnly) {
    $stagedCount = @(Get-ChildItem -LiteralPath $payloadDir -File -Recurse -Force).Count
    Write-Host ''
    $modeLabel = if ($StageSupportOnly) { 'Sandvisor support payload staged and full payload verified.' } else { 'Sandvisor payload staged successfully.' }
    Write-Host $modeLabel -ForegroundColor Green
    Write-Host "  Payload : $payloadDir ($stagedCount files)"
    Write-Host "  Version : $Version (PE $numericVersion)"
    return
}

# Guard against stray stage-manifest.sha256 or manifest.sha256 files inside payload directory
$strayManifests = @(
    Get-ChildItem -LiteralPath $payloadDir -File -Recurse -Force |
        Where-Object {
            $_.Name.Equals('stage-manifest.sha256', [System.StringComparison]::OrdinalIgnoreCase) -or
            $_.Name.Equals('manifest.sha256', [System.StringComparison]::OrdinalIgnoreCase)
        }
)
if ($strayManifests.Count -gt 0) {
    $strayList = ($strayManifests | ForEach-Object { [System.IO.Path]::GetRelativePath($payloadDir, $_.FullName) }) -join ', '
    throw "Refusing to package payload containing stray manifest file(s): $strayList"
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if ($PackOnly -and $UseStagedSetup) {
    # Fail closed: verify staged payload matches setup-stage/manifest.sha256 with exact set equality (zero missing or extra files).
    Write-Host '==> Verifying staged payload integrity against setup-stage/manifest.sha256...' -ForegroundColor Cyan
    $expectedHashes = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($rawLine in [System.IO.File]::ReadAllLines($stagedManifestPath)) {
        $trimmed = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed)) {
            continue
        }
        $splitIdx = $trimmed.IndexOf(' ')
        if ($splitIdx -ne 64) {
            throw "Malformed line in '$stagedManifestPath': '$trimmed'"
        }
        $expectedHash = $trimmed.Substring(0, 64).ToLowerInvariant()
        $relPath = $trimmed.Substring($splitIdx).Trim().Replace('\', '/')
        if (-not $expectedHashes.TryAdd($relPath, $expectedHash)) {
            throw "Duplicate path '$relPath' in '$stagedManifestPath'."
        }
    }

    if ($expectedHashes.Count -eq 0) {
        throw "Staged manifest '$stagedManifestPath' is empty."
    }

    $actualFiles = @(Get-ChildItem -LiteralPath $payloadDir -File -Recurse -Force)
    $seenCount = 0
    foreach ($file in $actualFiles) {
        $relPath = [System.IO.Path]::GetRelativePath($payloadDir, $file.FullName).Replace('\', '/')
        if (-not $expectedHashes.ContainsKey($relPath)) {
            throw "Unlisted stray file '$relPath' detected in '$payloadDir' when using -UseStagedSetup."
        }
        $actualHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHashes[$relPath]) {
            throw "SHA-256 mismatch for staged payload file '$relPath' (expected $($expectedHashes[$relPath]), got $actualHash)."
        }
        $seenCount++
    }

    if ($seenCount -ne $expectedHashes.Count) {
        throw "Staged payload file count mismatch against '$stagedManifestPath' (expected $($expectedHashes.Count), found $seenCount)."
    }

    Write-Host "    Verified exact manifest parity across $seenCount staged payload files."
}
else {
    New-Item -ItemType Directory -Path $setupStageDir -Force | Out-Null

    # Generate deterministic SHA-256 verification manifest in setup-stage\ (embedded strictly inside Sandvisor-Setup.exe, never packed on disk into SVPK).
    Write-Host '==> Generating SHA-256 payload manifest...' -ForegroundColor Cyan
    $manifestLines = New-Object System.Collections.Generic.List[string]
    $payloadFiles = @(Get-ChildItem -LiteralPath $payloadDir -File -Recurse -Force | Sort-Object -Property { [System.IO.Path]::GetRelativePath($payloadDir, $_.FullName).Replace('\', '/').ToLowerInvariant() })

    foreach ($file in $payloadFiles) {
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $relativePath = [System.IO.Path]::GetRelativePath($payloadDir, $file.FullName).Replace('\', '/')
        $manifestLines.Add("$hash  $relativePath")
    }

    [System.IO.File]::WriteAllText($stagedManifestPath, ($manifestLines -join "`n") + "`n", $utf8NoBom)

    # Publish Native AOT Sandvisor.Setup with embedded manifest.sha256 (~22 MB payload-free setup/uninstaller).
    Invoke-DotNetPublish `
        -ProjectRelativePath 'src\Sandvisor.Setup\Sandvisor.Setup.csproj' `
        -DestinationDir $setupPublishDir `
        -ExtraArgs @("-p:PayloadManifestPath=$stagedManifestPath")

    $builtSetupExe = Join-Path -Path $setupPublishDir -ChildPath 'Sandvisor.Setup.exe'
    if (-not (Test-Path -LiteralPath $builtSetupExe -PathType Leaf)) {
        throw "Expected compiled Setup executable at '$builtSetupExe'."
    }

    # Verify exact SHA-256 parity of the 3 shared Avalonia native libraries between Sandvisor.Setup and payload/ (from Sandvisor.App).
    foreach ($avaloniaDll in @('libSkiaSharp.dll', 'libHarfBuzzSharp.dll', 'av_libglesv2.dll')) {
        $setupDll = Join-Path -Path $setupPublishDir -ChildPath $avaloniaDll
        $payloadDll = Join-Path -Path $payloadDir -ChildPath $avaloniaDll
        if (-not (Test-Path -LiteralPath $setupDll -PathType Leaf)) {
            throw "Expected Avalonia native library '$avaloniaDll' missing from '$setupPublishDir'."
        }
        if (-not (Test-Path -LiteralPath $payloadDll -PathType Leaf)) {
            throw "Expected Avalonia native library '$avaloniaDll' missing from '$payloadDir'."
        }
        $setupDllHash = (Get-FileHash -LiteralPath $setupDll -Algorithm SHA256).Hash.ToLowerInvariant()
        $payloadDllHash = (Get-FileHash -LiteralPath $payloadDll -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($setupDllHash -ne $payloadDllHash) {
            throw "Avalonia native library SHA-256 drift detected for '$avaloniaDll': Setup=$setupDllHash vs App=$payloadDllHash."
        }
    }

    Copy-Item -LiteralPath $builtSetupExe -Destination $stagedSetupExePath -Force

    if ($BuildSetupOnly) {
        $setupSizeMb = [Math]::Round((Get-Item -LiteralPath $stagedSetupExePath).Length / 1MB, 2)
        Write-Host ''
        Write-Host 'Sandvisor-Setup.exe built and staged successfully (-BuildSetupOnly).' -ForegroundColor Green
        Write-Host "  Setup   : $stagedSetupExePath ($setupSizeMb MB)"
        Write-Host "  Manifest: $stagedManifestPath ($($payloadFiles.Count) entries)"
        Write-Host "  Version : $Version (PE $numericVersion)"
        return
    }
}

# Build zero-CRT SFX bootstrapper objects and host LZMA2 solid packer (sv_sfx_pack.exe).
$sfxBuildScript = Join-Path -Path $repoRoot -ChildPath 'src\Sandvisor.Sfx\scripts\Build-Sfx.ps1'
if (-not (Test-Path -LiteralPath $sfxBuildScript -PathType Leaf)) {
    throw "SFX build script not found: '$sfxBuildScript'"
}

Write-Host '==> Building Sandvisor.Sfx bootstrapper & solid LZMA2 packer...' -ForegroundColor Cyan
& pwsh -NoProfile -ExecutionPolicy Bypass -File $sfxBuildScript -Configuration $Configuration
if ($LASTEXITCODE -ne 0) {
    throw "Build-Sfx.ps1 failed with exit code $LASTEXITCODE."
}

$sfxPackerExe = Join-Path -Path $repoRoot -ChildPath "src\Sandvisor.Sfx\out\$Configuration\sv_sfx_pack.exe"
if (-not (Test-Path -LiteralPath $sfxPackerExe -PathType Leaf)) {
    throw "Expected SFX packer executable missing at '$sfxPackerExe'."
}

Write-Host '==> Packing deterministic solid LZMA2 archive (payload.svlz)...' -ForegroundColor Cyan
& $sfxPackerExe --payload-dir $payloadDir --setup-exe $stagedSetupExePath --output $payloadSvlzPath
if ($LASTEXITCODE -ne 0) {
    throw "sv_sfx_pack.exe failed with exit code $LASTEXITCODE."
}

$payloadSvlzSizeMb = [Math]::Round((Get-Item -LiteralPath $payloadSvlzPath).Length / 1MB, 2)
Write-Host "    Solid LZMA2 archive ready: $payloadSvlzSizeMb MB compressed."

$finalSetupFileName = "Sandvisor-Setup-$Version-$Runtime.exe"
$finalSetupExe = Join-Path -Path $OutputDir -ChildPath $finalSetupFileName
$peProductVersion = $Version
$plusIdx = $peProductVersion.IndexOf('+')
if ($plusIdx -ge 0) {
    $peProductVersion = $peProductVersion.Substring(0, $plusIdx)
}

Write-Host "==> Linking zero-CRT SFX installer '$finalSetupFileName'..." -ForegroundColor Cyan
& pwsh -NoProfile -ExecutionPolicy Bypass -File $sfxBuildScript `
    -Configuration $Configuration `
    -LinkInstaller `
    -PayloadSvlzPath $payloadSvlzPath `
    -Version $peProductVersion `
    -NumericVersion $numericVersion `
    -OutputPath $finalSetupExe
if ($LASTEXITCODE -ne 0) {
    throw "Build-Sfx.ps1 -LinkInstaller failed with exit code $LASTEXITCODE."
}

if (-not $KeepWorkDir) {
    Remove-Item -LiteralPath $workRoot -Recurse -Force
}

$finalItem = Get-Item -LiteralPath $finalSetupExe
$finalHash = (Get-FileHash -LiteralPath $finalSetupExe -Algorithm SHA256).Hash.ToLowerInvariant()
$finalSizeMb = [Math]::Round($finalItem.Length / 1MB, 2)

$sha256SumsPath = Join-Path -Path $OutputDir -ChildPath 'SHA256SUMS.txt'
[System.IO.File]::WriteAllText($sha256SumsPath, "$finalHash  $finalSetupFileName`n", $utf8NoBom)

Write-Host ''
Write-Host 'Sandvisor installer built successfully.' -ForegroundColor Green
Write-Host "  Output  : $($finalItem.FullName)"
Write-Host "  Checksums: $sha256SumsPath"
Write-Host "  Version : $Version (PE $numericVersion)"
Write-Host "  Size    : $finalSizeMb MB"
Write-Host "  SHA-256 : $finalHash"
