<#
.SYNOPSIS
    Synchronizes Sandvisor's curated Software Store v2 catalog (manifest.json + 64x64 PNG icons)
    against Microsoft's official WinGet source2.msix index and CDN merged manifests for publishing
    to gh-pages, while preserving legacy catalog/v1/manifest.json compatibility for older clients.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutputDir,

    [string]$IconsDir = "",

    [string]$SourceMsixUrl = "https://cdn.winget.microsoft.com/cache/source2.msix",

    [string]$PreviousManifestPath = "",

    [string]$LegacyV1ManifestPath = "",

    [string]$LegacyV1IconsDir = "",

    [string]$PythonExecutable = "",

    [ValidateRange(0, 100)]
    [int]$MaxMissingPackages = 0,

    [switch]$RefreshIcons
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$OutputDir = (Resolve-Path -LiteralPath $OutputDir).Path
$iconsOutDir = Join-Path $OutputDir "icons"
New-Item -ItemType Directory -Force -Path $iconsOutDir | Out-Null

if (-not [string]::IsNullOrWhiteSpace($IconsDir) -and (Test-Path -LiteralPath $IconsDir)) {
    $IconsDir = (Resolve-Path -LiteralPath $IconsDir).Path
    if (-not [string]::Equals($IconsDir, $iconsOutDir, [System.StringComparison]::OrdinalIgnoreCase)) {
        Get-ChildItem -LiteralPath $IconsDir -Filter "*.png" -File | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $iconsOutDir $_.Name) -Force
        }
    }
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$defaultsFile = Join-Path $repoRoot "src\Sandvisor.Core\Software\CuratedSoftwareCatalogDefaults.cs"
if (-not (Test-Path -LiteralPath $defaultsFile)) {
    throw "Could not locate CuratedSoftwareCatalogDefaults.cs at '$defaultsFile'."
}

$pythonHelper = Join-Path $PSScriptRoot "sync_catalog_assets.py"
if (-not (Test-Path -LiteralPath $pythonHelper)) {
    throw "Could not locate sync_catalog_assets.py at '$pythonHelper'."
}

$pythonExe = ""
$pythonCandidates = @()
if (-not [string]::IsNullOrWhiteSpace($PythonExecutable)) {
    $pythonCandidates += $PythonExecutable
}
else {
    # Prefer `python` before `python3` on Windows so we avoid Microsoft Store app-execution stubs
    # and match `python -m pip install Pillow` in CI.
    foreach ($name in @("python", "python3")) {
        foreach ($cmd in (Get-Command $name -CommandType Application -All -ErrorAction SilentlyContinue)) {
            if ($cmd.Source -and ($cmd.Source -notmatch "\\Microsoft\\WindowsApps\\")) {
                $pythonCandidates += $cmd.Source
            }
        }
    }
}

foreach ($candidate in ($pythonCandidates | Select-Object -Unique)) {
    & $candidate -c "import PIL" 2>$null
    if ($LASTEXITCODE -eq 0) {
        $pythonExe = $candidate
        break
    }
}

if ([string]::IsNullOrWhiteSpace($pythonExe)) {
    throw "Python 3 with Pillow (PIL) is required to synchronize the Software Store v2 catalog."
}

$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("sv-catalog-sync-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null

try {
    # 1. Download and Authenticode-verify Microsoft's official WinGet source2.msix index.
    $msixPath = Join-Path $tempDir "source2.msix"
    Write-Host "Downloading official WinGet index from $SourceMsixUrl ..."
    Invoke-WebRequest -Uri $SourceMsixUrl -OutFile $msixPath -UseBasicParsing -TimeoutSec 120

    if ($IsWindows -or $env:OS -eq "Windows_NT") {
        $sig = Get-AuthenticodeSignature -FilePath $msixPath
        $cert = $sig.SignerCertificate
        $subject = if ($null -ne $cert) { $cert.Subject } else { "" }
        $issuer = if ($null -ne $cert) { $cert.Issuer } else { "" }
        $hasMicrosoftOrg = $subject -match "(?:^|,\s*)O=Microsoft Corporation(?:,|$)"
        $hasMicrosoftCn = $subject -match "(?:^|,\s*)CN=Microsoft\b"
        $hasMicrosoftIssuer = $issuer -match "(?:^|,\s*)O=Microsoft Corporation(?:,|$)"
        if ($sig.Status -ne "Valid" -or -not ($hasMicrosoftOrg -and $hasMicrosoftCn -and $hasMicrosoftIssuer)) {
            throw "source2.msix failed Microsoft Authenticode signature verification (status=$($sig.Status), subject='$subject', issuer='$issuer')."
        }
    }

    $indexDbPath = Join-Path $tempDir "index.db"
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($msixPath)
    try {
        $entry = $zip.Entries | Where-Object { $_.FullName -ieq "Public/index.db" -or $_.FullName -ieq "index.db" } | Select-Object -First 1
        if ($null -eq $entry) {
            throw "Public/index.db was not found inside source2.msix."
        }
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $indexDbPath, $true)
    }
    finally {
        $zip.Dispose()
    }

    # 2. Export canonical curated catalog defaults from Sandvisor.Core (single source of truth).
    $exportProjDir = Join-Path $tempDir "export"
    New-Item -ItemType Directory -Force -Path $exportProjDir | Out-Null
    $coreProjPath = Join-Path $repoRoot "src\Sandvisor.Core\Sandvisor.Core.csproj"
    $exportCsproj = @"
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0-windows</TargetFramework>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="$coreProjPath" />
  </ItemGroup>
</Project>
"@
    $exportProgram = @'
using System.Text;
using System.Text.Json;
using Sandvisor.Core.Models;
using Sandvisor.Core.Software;

Console.OutputEncoding = Encoding.UTF8;
var manifest = CuratedSoftwareCatalogDefaults.CreateFallbackManifest();
Console.WriteLine(JsonSerializer.Serialize(manifest, SandvisorCatalogJsonContext.Default.SoftwareCatalogManifest));
'@
    Set-Content -LiteralPath (Join-Path $exportProjDir "ExportCatalog.csproj") -Value $exportCsproj -Encoding UTF8
    Set-Content -LiteralPath (Join-Path $exportProjDir "Program.cs") -Value $exportProgram -Encoding UTF8

    & dotnet build (Join-Path $exportProjDir "ExportCatalog.csproj") -c Release --nologo --verbosity quiet
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to build ExportCatalog helper from Sandvisor.Core."
    }

    $exportExe = Join-Path $exportProjDir "bin\Release\net10.0-windows\ExportCatalog.exe"
    if (-not (Test-Path -LiteralPath $exportExe)) {
        throw "ExportCatalog executable not found at '$exportExe'."
    }

    $baseManifestPath = Join-Path $tempDir "base-manifest.json"
    $baseManifestJson = & $exportExe
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to export built-in catalog defaults from Sandvisor.Core."
    }
    [System.IO.File]::WriteAllText($baseManifestPath, ($baseManifestJson -join "`n"), [System.Text.UTF8Encoding]::new($false))

    # 3. Verify WinGet IDs, fetch official WinGet ShortDescriptions & metadata, harvest icons, and write v2 manifest.
    $pyArgs = @(
        $pythonHelper,
        "--index-db", $indexDbPath,
        "--base-manifest", $baseManifestPath,
        "--output-dir", $OutputDir,
        "--max-missing", $MaxMissingPackages.ToString()
    )
    if (-not [string]::IsNullOrWhiteSpace($PreviousManifestPath) -and (Test-Path -LiteralPath $PreviousManifestPath)) {
        $pyArgs += @("--previous-manifest", (Resolve-Path -LiteralPath $PreviousManifestPath).Path)
    }
    if (-not [string]::IsNullOrWhiteSpace($LegacyV1ManifestPath) -and (Test-Path -LiteralPath $LegacyV1ManifestPath)) {
        $pyArgs += @("--legacy-v1-manifest", (Resolve-Path -LiteralPath $LegacyV1ManifestPath).Path)
    }
    if (-not [string]::IsNullOrWhiteSpace($LegacyV1IconsDir) -and (Test-Path -LiteralPath $LegacyV1IconsDir)) {
        $pyArgs += @("--legacy-v1-icons-dir", (Resolve-Path -LiteralPath $LegacyV1IconsDir).Path)
    }
    if ($RefreshIcons) {
        $pyArgs += "--refresh-icons"
    }

    & $pythonExe @pyArgs
    if ($LASTEXITCODE -ne 0) {
        throw "sync_catalog_assets.py failed with exit code $LASTEXITCODE."
    }
}
finally {
    if (Test-Path -LiteralPath $tempDir) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
