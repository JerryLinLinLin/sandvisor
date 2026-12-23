<#
.SYNOPSIS
    Synchronizes Sandvisor's curated Software Store catalog (manifest.json + 64x64 PNG icons)
    against Microsoft's official WinGet source2.msix index for publishing to gh-pages.

.DESCRIPTION
    Downloads Microsoft's official WinGet package index (https://cdn.winget.microsoft.com/cache/source2.msix),
    verifies its Authenticode signature on Windows when available, queries the latest version for each
    curated package ID, computes SHA-256 digests for any icons present in -IconsDir, and writes
    catalog/v1/manifest.json into -OutputDir without committing proprietary third-party icons into
    the Apache-2.0 main source branch.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutputDir,

    [string]$IconsDir = "",

    [string]$SourceMsixUrl = "https://cdn.winget.microsoft.com/cache/source2.msix",

    [string]$PreviousManifestPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Get-OptionalProp {
    param(
        [Parameter(Mandatory = $false)] $Object,
        [Parameter(Mandatory = $true)] [string]$Name
    )
    if ($null -eq $Object) {
        return $null
    }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) {
        return $null
    }
    return $prop.Value
}

function Test-ValidIconPng {
    param(
        [Parameter(Mandatory = $true)] [string]$Path,
        [int]$MaxBytes = 65536,
        [int]$MaxDimension = 128
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        return $false
    }
    $info = [System.IO.FileInfo]::new($Path)
    if ($info.Length -lt 33 -or $info.Length -gt $MaxBytes) {
        return $false
    }
    $header = [byte[]]::new(24)
    $fs = [System.IO.File]::OpenRead($Path)
    try {
        $read = $fs.Read($header, 0, 24)
        if ($read -ne 24) {
            return $false
        }
    }
    finally {
        $fs.Dispose()
    }
    $sig = [byte[]](0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
    for ($i = 0; $i -lt 8; $i++) {
        if ($header[$i] -ne $sig[$i]) {
            return $false
        }
    }
    $ihdrLen = ([int]$header[8] -shl 24) -bor ([int]$header[9] -shl 16) -bor ([int]$header[10] -shl 8) -bor [int]$header[11]
    if ($ihdrLen -ne 13 -or $header[12] -ne 0x49 -or $header[13] -ne 0x48 -or $header[14] -ne 0x44 -or $header[15] -ne 0x52) {
        return $false
    }
    $width = ([int]$header[16] -shl 24) -bor ([int]$header[17] -shl 16) -bor ([int]$header[18] -shl 8) -bor [int]$header[19]
    $height = ([int]$header[20] -shl 24) -bor ([int]$header[21] -shl 16) -bor ([int]$header[22] -shl 8) -bor [int]$header[23]
    return ($width -ge 1 -and $width -le $MaxDimension -and $height -ge 1 -and $height -le $MaxDimension)
}

function Get-IconLightBackdropMap {
    param(
        [Parameter(Mandatory = $true)] [string]$IconsDirectory,
        [Parameter(Mandatory = $false)] $PythonCmd
    )
    $map = @{}
    if ($null -eq $PythonCmd -or -not (Test-Path -LiteralPath $IconsDirectory)) {
        return $map
    }
    $pyCode = @'
import json, os, struct, sys, zlib

def paeth(a, b, c):
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    return b if pb <= pc else c

def analyze_png(path):
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 33 or data[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    pos = 8
    width = height = bit_depth = color_type = 0
    idat = bytearray()
    while pos + 12 <= len(data):
        length = struct.unpack(">I", data[pos:pos+4])[0]
        ctype = data[pos+4:pos+8]
        chunk = data[pos+8:pos+8+length]
        pos += 12 + length
        if ctype == b"IHDR" and length == 13:
            width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack(">IIBBBBB", chunk)
            if bit_depth != 8 or color_type not in (2, 6) or comp != 0 or filt != 0 or interlace != 0:
                return None
        elif ctype == b"IDAT":
            idat.extend(chunk)
        elif ctype == b"IEND":
            break
    if width <= 0 or height <= 0 or width > 128 or height > 128:
        return None
    bpp = 4 if color_type == 6 else 3
    stride = width * bpp
    raw = zlib.decompress(bytes(idat))
    if len(raw) < height * (stride + 1):
        return None
    prev = bytearray(stride)
    lum_sum = 0.0
    opaque = 0
    idx = 0
    for _ in range(height):
        ftype = raw[idx]
        idx += 1
        row = bytearray(raw[idx:idx+stride])
        idx += stride
        if ftype == 1:
            for i in range(bpp, stride):
                row[i] = (row[i] + row[i - bpp]) & 0xFF
        elif ftype == 2:
            for i in range(stride):
                row[i] = (row[i] + prev[i]) & 0xFF
        elif ftype == 3:
            for i in range(stride):
                a = row[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + ((a + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                a = row[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + paeth(a, b, c)) & 0xFF
        elif ftype != 0:
            return None
        prev = row
        for x in range(0, stride, bpp):
            r = row[x] / 255.0
            g = row[x + 1] / 255.0
            b = row[x + 2] / 255.0
            a = row[x + 3] if bpp == 4 else 255
            if a < 64:
                continue
            lum_sum += (0.2126 * r) + (0.7152 * g) + (0.0722 * b)
            opaque += 1
    if opaque == 0:
        return False
    return (lum_sum / opaque) < 0.24

root = sys.argv[1]
out = {}
for name in os.listdir(root):
    if not name.lower().endswith(".png"):
        continue
    full = os.path.join(root, name)
    if not os.path.isfile(full):
        continue
    try:
        res = analyze_png(full)
        if res is not None:
            out[os.path.splitext(name)[0].lower()] = res
    except Exception:
        pass
print(json.dumps(out))
'@
    $pyTemp = Join-Path ([System.IO.Path]::GetTempPath()) ("sv-icon-lum-" + [Guid]::NewGuid().ToString("N") + ".py")
    try {
        Set-Content -LiteralPath $pyTemp -Value $pyCode -Encoding UTF8
        $raw = & $PythonCmd.Source $pyTemp $IconsDirectory
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($raw)) {
            $parsed = ($raw -join "`n") | ConvertFrom-Json -AsHashtable
            foreach ($k in $parsed.Keys) {
                $map[$k] = [bool]$parsed[$k]
            }
        }
    }
    catch {
        Write-Warning "Skipped PNG luminance analysis: $_"
    }
    finally {
        Remove-Item -LiteralPath $pyTemp -Force -ErrorAction SilentlyContinue
    }
    return $map
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$OutputDir = (Resolve-Path -LiteralPath $OutputDir).Path
$iconsOutDir = Join-Path $OutputDir "icons"
New-Item -ItemType Directory -Force -Path $iconsOutDir | Out-Null
if (-not [string]::IsNullOrWhiteSpace($IconsDir) -and (Test-Path -LiteralPath $IconsDir)) {
    $IconsDir = (Resolve-Path -LiteralPath $IconsDir).Path
}
if (-not [string]::IsNullOrWhiteSpace($PreviousManifestPath) -and (Test-Path -LiteralPath $PreviousManifestPath)) {
    $PreviousManifestPath = (Resolve-Path -LiteralPath $PreviousManifestPath).Path
}

# Load existing manifest if provided so existing icon hashes and latest versions are preserved across runs.
$previousAppsById = @{}
$previousBootstrapAssets = @()
if (-not [string]::IsNullOrWhiteSpace($PreviousManifestPath) -and (Test-Path -LiteralPath $PreviousManifestPath)) {
    try {
        $prevJson = Get-Content -LiteralPath $PreviousManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $prevEntries = Get-OptionalProp -Object $prevJson -Name "entries"
        if ($prevEntries) {
            foreach ($app in $prevEntries) {
                $prevWingetId = Get-OptionalProp -Object $app -Name "wingetId"
                if ($prevWingetId) {
                    $previousAppsById[$prevWingetId.ToLowerInvariant()] = $app
                }
            }
        }
        $prevBootstrap = Get-OptionalProp -Object $prevJson -Name "winGetBootstrapAssets"
        if ($prevBootstrap) {
            $previousBootstrapAssets = @($prevBootstrap)
        }
    }
    catch {
        Write-Warning "Could not read previous manifest at '$PreviousManifestPath': $_"
    }
}

# Build Sandvisor.Core helper tool or parse CuratedSoftwareCatalogDefaults via dotnet script/inline check:
# Maintain the canonical 32 curated package IDs + metadata in sync with CuratedSoftwareCatalogDefaults.cs.
$repoRoot = Split-Path -Parent $PSScriptRoot
$defaultsFile = Join-Path $repoRoot "src\Sandvisor.Core\Software\CuratedSoftwareCatalogDefaults.cs"
if (-not (Test-Path -LiteralPath $defaultsFile)) {
    throw "Could not locate CuratedSoftwareCatalogDefaults.cs at '$defaultsFile'."
}

# Extract latest versions from Microsoft's official source2.msix SQLite index using Python 3 (built-in sqlite3).
$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("sv-catalog-sync-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null
$latestVersions = @{}
$pythonCmd = Get-Command python3 -ErrorAction SilentlyContinue
if ($null -eq $pythonCmd) {
    $pythonCmd = Get-Command python -ErrorAction SilentlyContinue
}

try {
    $msixPath = Join-Path $tempDir "source2.msix"
    Write-Host "Downloading official WinGet index from $SourceMsixUrl ..."
    Invoke-WebRequest -Uri $SourceMsixUrl -OutFile $msixPath -UseBasicParsing -TimeoutSec 120

    if ($IsWindows -or $env:OS -eq "Windows_NT") {
        $sig = Get-AuthenticodeSignature -FilePath $msixPath
        if ($sig.Status -ne "Valid" -or ($sig.SignerCertificate.Subject -notmatch "Microsoft Corporation")) {
            throw "source2.msix failed Microsoft Authenticode signature verification (status=$($sig.Status))."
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

    # Export versions via python3 sqlite3 (available on both GitHub ubuntu-latest and windows-latest runners).
    $pyScript = @'
import json, sqlite3, sys
db_path = sys.argv[1]
con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
cur = con.cursor()
tables = {r[0].lower() for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'")}
versions = {}
if "packages" in tables:
    cols = {r[1].lower() for r in cur.execute("PRAGMA table_info(packages)")}
    ver_col = "latest_version" if "latest_version" in cols else ("version" if "version" in cols else None)
    if ver_col:
        for pkg_id, ver in cur.execute(f"SELECT id, {ver_col} FROM packages WHERE id IS NOT NULL AND {ver_col} IS NOT NULL"):
            versions[pkg_id.lower()] = str(ver).strip()
elif {"manifest", "ids", "versions"}.issubset(tables):
    for pkg_id, ver in cur.execute("SELECT i.id, v.version FROM manifest m JOIN ids i ON i.rowid = m.id JOIN versions v ON v.rowid = m.version"):
        k = pkg_id.lower()
        versions[k] = str(ver).strip()
con.close()
print(json.dumps(versions))
'@
    $pyPath = Join-Path $tempDir "read_versions.py"
    Set-Content -LiteralPath $pyPath -Value $pyScript -Encoding UTF8
    if ($null -ne $pythonCmd) {
        $rawVersions = & $pythonCmd.Source $pyPath $indexDbPath
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($rawVersions)) {
            $parsed = $rawVersions | ConvertFrom-Json -AsHashtable
            foreach ($k in $parsed.Keys) {
                $latestVersions[$k] = $parsed[$k]
            }
            Write-Host "Loaded $($latestVersions.Count) package versions from official WinGet index."
        }
    }
    else {
        Write-Warning "python3/python not found; retaining previous package versions."
    }
}
finally {
    if (Test-Path -LiteralPath $tempDir) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# Copy any supplied PNG icons (<= 64 KB, 1..128 px) into $iconsOutDir, then hash all valid PNGs in $iconsOutDir.
if (-not [string]::IsNullOrWhiteSpace($IconsDir) -and (Test-Path -LiteralPath $IconsDir)) {
    if (-not [string]::Equals($IconsDir, $iconsOutDir, [System.StringComparison]::OrdinalIgnoreCase)) {
        Get-ChildItem -LiteralPath $IconsDir -Filter "*.png" -File | ForEach-Object {
            if (-not (Test-ValidIconPng -Path $_.FullName)) {
                Write-Warning "Skipping invalid or oversized PNG icon: $($_.Name)"
                return
            }
            $destPath = Join-Path $iconsOutDir $_.Name
            Copy-Item -LiteralPath $_.FullName -Destination $destPath -Force
        }
    }
}

$iconHashes = @{}
if (Test-Path -LiteralPath $iconsOutDir) {
    Get-ChildItem -LiteralPath $iconsOutDir -Filter "*.png" -File | ForEach-Object {
        if (-not (Test-ValidIconPng -Path $_.FullName)) {
            Write-Warning "Skipping invalid or oversized PNG icon in output directory: $($_.Name)"
            return
        }
        $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $key = [System.IO.Path]::GetFileNameWithoutExtension($_.Name).ToLowerInvariant()
        $iconHashes[$key] = $hash
    }
}
$iconLightBackdrop = Get-IconLightBackdropMap -IconsDirectory $iconsOutDir -PythonCmd $pythonCmd

# Build manifest via dotnet test/reflection-free export from Sandvisor.Core offline defaults so metadata stays single-source-of-truth.
$exportProjDir = Join-Path ([System.IO.Path]::GetTempPath()) ("sv-catalog-export-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $exportProjDir | Out-Null

try {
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
using System.Text.Json;
using Sandvisor.Core.Models;
using Sandvisor.Core.Software;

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

    $baseManifestJson = & $exportExe
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to export built-in catalog defaults from Sandvisor.Core."
    }

    $manifestObj = ($baseManifestJson -join "`n") | ConvertFrom-Json
    $manifestObj.updatedAtUtc = [DateTimeOffset]::UtcNow.ToString("O")

    foreach ($app in $manifestObj.entries) {
        $idKey = $app.wingetId.ToLowerInvariant()
        $iconKey = $app.iconKey.ToLowerInvariant()

        $prevApp = if ($previousAppsById.ContainsKey($idKey)) { $previousAppsById[$idKey] } else { $null }
        $prevLatestVersion = Get-OptionalProp -Object $prevApp -Name "latestVersion"

        if ($latestVersions.ContainsKey($idKey)) {
            $app | Add-Member -NotePropertyName "latestVersion" -NotePropertyValue $latestVersions[$idKey] -Force
        }
        elseif ($prevLatestVersion) {
            $app | Add-Member -NotePropertyName "latestVersion" -NotePropertyValue $prevLatestVersion -Force
        }

        if ($iconHashes.ContainsKey($iconKey)) {
            $app | Add-Member -NotePropertyName "iconSha256" -NotePropertyValue $iconHashes[$iconKey] -Force
            if ($iconLightBackdrop.ContainsKey($iconKey)) {
                $app | Add-Member -NotePropertyName "needsLightBackdrop" -NotePropertyValue ([bool]$iconLightBackdrop[$iconKey]) -Force
            }
        }
        else {
            if ($app.PSObject.Properties["iconSha256"]) {
                $app.PSObject.Properties.Remove("iconSha256")
            }
        }
    }

    if ($previousBootstrapAssets.Count -gt 0) {
        $manifestObj | Add-Member -NotePropertyName "winGetBootstrapAssets" -NotePropertyValue $previousBootstrapAssets -Force
    }

    $manifestPath = Join-Path $OutputDir "manifest.json"
    $finalJson = ($manifestObj | ConvertTo-Json -Depth 10) -replace "`r`n", "`n"
    [System.IO.File]::WriteAllText($manifestPath, $finalJson, [System.Text.UTF8Encoding]::new($false))

    $noticePath = Join-Path $OutputDir "NOTICE.txt"
    $noticeText = @(
        "Sandvisor Curated Software Store Catalog - Third-Party Trademark Notice"
        ""
        "Application icons under catalog/v1/icons/ are trademarks and copyrighted assets of"
        "their respective owners. They are hosted solely to identify official WinGet packages"
        "inside Sandvisor's Template Software Store and are excluded from Sandvisor's"
        "Apache-2.0 source tree."
        ""
        "Rightsholders requesting removal or replacement of any icon may open an issue at:"
        "https://github.com/JerryLinLinLin/sandvisor/issues"
        ""
    ) -join "`n"
    [System.IO.File]::WriteAllText($noticePath, $noticeText, [System.Text.UTF8Encoding]::new($false))

    Write-Host "Wrote curated catalog manifest to $manifestPath ($($manifestObj.entries.Count) apps, $($iconHashes.Count) verified icons)."
}
finally {
    if (Test-Path -LiteralPath $exportProjDir) {
        Remove-Item -LiteralPath $exportProjDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
