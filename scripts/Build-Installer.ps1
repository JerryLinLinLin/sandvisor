<#
.SYNOPSIS
    Builds and packages all Sandvisor Native AOT binaries into a single standalone Sandvisor-Setup-<version>-<runtime>.exe installer.

.DESCRIPTION
    Publishes Sandvisor.App, Sandvisor.Service, Sandvisor.GuestAgent, sandvisor-cli, and Sandvisor.ShellExt
    as Native AOT binaries for the target RuntimeIdentifier (default: win-x64) with unified SemVer and PE
    version metadata, generates a SHA-256 verification manifest, compresses them into payload.zip, embeds
    payload.zip into Sandvisor.Setup, and produces a standalone Native AOT executable at
    artifacts/installer/Sandvisor-Setup-<version>-<runtime>.exe alongside artifacts/installer/SHA256SUMS.txt.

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
#>
[CmdletBinding()]
param(
    [string]$Configuration = 'Release',
    [string]$Runtime = 'win-x64',
    [string]$Version = '',
    [string]$OutputDir = '',
    [switch]$KeepWorkDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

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
$publishRoot = Join-Path -Path $workRoot -ChildPath 'publish'
$payloadDir = Join-Path -Path $workRoot -ChildPath 'payload'
$payloadZipPath = Join-Path -Path $workRoot -ChildPath 'payload.zip'
$setupPublishDir = Join-Path -Path $workRoot -ChildPath 'setup-publish'

if (Test-Path -LiteralPath $workRoot) {
    Remove-Item -LiteralPath $workRoot -Recurse -Force
}

New-Item -ItemType Directory -Path $publishRoot -Force | Out-Null
New-Item -ItemType Directory -Path $payloadDir -Force | Out-Null
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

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

$payloadProjects = @(
    @{ Name = 'App';        Path = 'src\Sandvisor.App\Sandvisor.App.csproj';               Extra = @() },
    @{ Name = 'Service';    Path = 'src\Sandvisor.Service\Sandvisor.Service.csproj';       Extra = @() },
    @{ Name = 'GuestAgent'; Path = 'src\Sandvisor.GuestAgent\Sandvisor.GuestAgent.csproj'; Extra = @() },
    @{ Name = 'Cli';        Path = 'src\Sandvisor.Cli\Sandvisor.Cli.csproj';               Extra = @() },
    @{ Name = 'ShellExt';   Path = 'src\Sandvisor.ShellExt\Sandvisor.ShellExt.csproj';     Extra = @('-p:NativeLib=Shared') }
)

$excludedExtensions = @('.pdb', '.lib', '.exp', '.xml', '.obj', '.map')

foreach ($proj in $payloadProjects) {
    $stageDir = Join-Path -Path $publishRoot -ChildPath $proj.Name
    Invoke-DotNetPublish -ProjectRelativePath $proj.Path -DestinationDir $stageDir -ExtraArgs $proj.Extra

    Get-ChildItem -LiteralPath $stageDir -File | ForEach-Object {
        $ext = $_.Extension.ToLowerInvariant()
        if ($excludedExtensions -contains $ext) {
            return
        }

        $destFile = Join-Path -Path $payloadDir -ChildPath $_.Name
        Copy-Item -LiteralPath $_.FullName -Destination $destFile -Force
    }
}

# Verify all 5 core Sandvisor Native AOT binaries and required SQLite native engine are present in the staged payload
$requiredBinaries = @(
    'Sandvisor.App.exe',
    'Sandvisor.Service.exe',
    'Sandvisor.GuestAgent.exe',
    'sandvisor-cli.exe',
    'Sandvisor.ShellExt.dll',
    'e_sqlite3.dll'
)

foreach ($binary in $requiredBinaries) {
    $expectedPath = Join-Path -Path $payloadDir -ChildPath $binary
    if (-not (Test-Path -LiteralPath $expectedPath)) {
        throw "Required payload binary '$binary' is missing from staging directory '$payloadDir'."
    }
}

# Generate SHA-256 verification manifest inside payload directory
Write-Host '==> Generating SHA-256 payload manifest...' -ForegroundColor Cyan
$manifestLines = New-Object System.Collections.Generic.List[string]
$payloadFiles = @(Get-ChildItem -LiteralPath $payloadDir -File -Recurse | Sort-Object -Property FullName)

foreach ($file in $payloadFiles) {
    $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $relativePath = [System.IO.Path]::GetRelativePath($payloadDir, $file.FullName).Replace('\', '/')
    $manifestLines.Add("$hash  $relativePath")
}

$manifestPath = Join-Path -Path $payloadDir -ChildPath 'manifest.sha256'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($manifestPath, ($manifestLines -join "`n") + "`n", $utf8NoBom)

# Compress payload directory into payload.zip (SmallestSize)
Write-Host '==> Packing compressed payload.zip...' -ForegroundColor Cyan
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $payloadDir,
    $payloadZipPath,
    [System.IO.Compression.CompressionLevel]::SmallestSize,
    $false
)

$payloadZipSizeMb = [Math]::Round((Get-Item -LiteralPath $payloadZipPath).Length / 1MB, 2)
Write-Host "    Payload archive ready: $($payloadFiles.Count) files, $payloadZipSizeMb MB compressed."

# Publish final standalone Native AOT Sandvisor.Setup with embedded payload.zip
Invoke-DotNetPublish `
    -ProjectRelativePath 'src\Sandvisor.Setup\Sandvisor.Setup.csproj' `
    -DestinationDir $setupPublishDir `
    -ExtraArgs @("-p:PayloadZipPath=$payloadZipPath")

$builtSetupExe = Join-Path -Path $setupPublishDir -ChildPath 'Sandvisor.Setup.exe'
if (-not (Test-Path -LiteralPath $builtSetupExe)) {
    throw "Expected compiled installer executable at '$builtSetupExe'."
}

$finalSetupFileName = "Sandvisor-Setup-$Version-$Runtime.exe"
$finalSetupExe = Join-Path -Path $OutputDir -ChildPath $finalSetupFileName
Copy-Item -LiteralPath $builtSetupExe -Destination $finalSetupExe -Force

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
