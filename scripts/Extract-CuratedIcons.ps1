<#
.SYNOPSIS
    Maintainer-only local Windows tool to extract, sanitize, and canonicalize 64x64 RGBA PNG icons
    for Sandvisor's curated Software Store catalog without ever executing third-party installers.

.DESCRIPTION
    Combines three strictly non-executing icon sources into canonical 64x64 32-bit RGBA PNG files
    (containing strictly IHDR, single IDAT, and IEND chunks with all metadata stripped):
      1. -ManualIconsDir: maintainer-supplied <iconKey>.png or <iconKey>.ico files (re-encoded).
      2. -ImportFromTemplateIcons: imports guest-extracted <iconKey>.png files from a local Sandvisor
         template icon directory (e.g., C:\ProgramData\Sandvisor\cache\template-icons\<templateId>) for
         Burn/stub installers such as Chrome, VS Code, or WeChat.
      3. -DownloadMissing: downloads remaining curated packages via `winget download`, statically
         unpacks archives/MSIs/NSIS/Inno containers using local 7z / lessmsi / innoextract / Expand-Archive
         (NEVER executing downloaded installers), and extracts 64x64 icons from embedded PE resources
         using Win32 PrivateExtractIconsW.

    NEVER run this script in GitHub Actions or any CI environment that shares caches or tokens with
    release signing pipelines. After running locally, publish icons + manifest via Sync-SoftwareCatalog.ps1
    to gh-pages/catalog/v1/.

.EXAMPLE
    pwsh -File .\scripts\Extract-CuratedIcons.ps1 `
        -OutputIconsDir .\artifacts\curated-icons `
        -ImportFromTemplateIcons "C:\ProgramData\Sandvisor\cache\template-icons\<templateId>" `
        -DownloadMissing
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutputIconsDir,

    [string]$ImportFromTemplateIcons = "",

    [string]$ManualIconsDir = "",

    [string[]]$WingetIds = @(),

    [switch]$DownloadMissing,

    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not ($IsWindows -or $env:OS -eq "Windows_NT")) {
    throw "Extract-CuratedIcons.ps1 must run locally on Windows (requires Win32 PrivateExtractIconsW / WIC)."
}

if ($env:GITHUB_ACTIONS -eq "true" -or $env:CI -eq "true") {
    throw "Refusing to run third-party icon extraction inside CI. Run locally on a maintainer workstation and publish canonical PNGs via Sync-SoftwareCatalog.ps1."
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$coreProjPath = Join-Path $repoRoot "src\Sandvisor.Core\Sandvisor.Core.csproj"
if (-not (Test-Path -LiteralPath $coreProjPath)) {
    throw "Could not locate Sandvisor.Core.csproj at '$coreProjPath'."
}

New-Item -ItemType Directory -Force -Path $OutputIconsDir | Out-Null
$resolvedOutputDir = (Resolve-Path -LiteralPath $OutputIconsDir).Path
if (-not [string]::IsNullOrWhiteSpace($ImportFromTemplateIcons) -and (Test-Path -LiteralPath $ImportFromTemplateIcons)) {
    $ImportFromTemplateIcons = (Resolve-Path -LiteralPath $ImportFromTemplateIcons).Path
}
if (-not [string]::IsNullOrWhiteSpace($ManualIconsDir) -and (Test-Path -LiteralPath $ManualIconsDir)) {
    $ManualIconsDir = (Resolve-Path -LiteralPath $ManualIconsDir).Path
}

$workDir = Join-Path ([System.IO.Path]::GetTempPath()) ("sv-icon-extract-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $workDir | Out-Null

# Build a temporary net10.0-windows helper tool that:
#  - exports CuratedSoftwareCatalogDefaults directly from Sandvisor.Core (single source of truth),
#  - extracts 64x64 RGBA icons from PE/ICO files via Win32 PrivateExtractIconsW + GDI GetDIBits,
#  - decodes/resizes arbitrary PNG/ICO files via WPF WIC BitmapFrame to canonical 64x64 RGBA pixels,
#  - writes strictly canonical PNG bytes (IHDR + IDAT + IEND only, <= 64 KB) + luminance flag.
$helperDir = Join-Path $workDir "IconTool"
New-Item -ItemType Directory -Force -Path $helperDir | Out-Null

$helperCsproj = @"
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0-windows</TargetFramework>
    <UseWPF>true</UseWPF>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
    <AllowUnsafeBlocks>true</AllowUnsafeBlocks>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="$coreProjPath" />
  </ItemGroup>
</Project>
"@

$helperProgram = @'
using System.Buffers.Binary;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Sandvisor.Core.Models;
using Sandvisor.Core.Software;

static class Program
{
    private const int TargetSize = 64;
    private const int MaxOutputBytes = 64 * 1024;
    private const double DarkBackdropLuminanceThreshold = 0.24;
    private const uint BiRgb = 0u;
    private const uint DibRgbColors = 0u;
    private static readonly uint[] s_crcTable = BuildCrc32Table();

    [StructLayout(LayoutKind.Sequential)]
    private struct IconInfo
    {
        public int FIcon;
        public uint XHotspot;
        public uint YHotspot;
        public nint HbmMask;
        public nint HbmColor;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct GdiBitmap
    {
        public int BmType;
        public int BmWidth;
        public int BmHeight;
        public int BmWidthBytes;
        public ushort BmPlanes;
        public ushort BmBitsPixel;
        public nint BmBits;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BitmapInfoHeader
    {
        public uint BiSize;
        public int BiWidth;
        public int BiHeight;
        public ushort BiPlanes;
        public ushort BiBitCount;
        public uint BiCompression;
        public uint BiSizeImage;
        public int BiXPelsPerMeter;
        public int BiYPelsPerMeter;
        public uint BiClrUsed;
        public uint BiClrImportant;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct BitmapInfo
    {
        public BitmapInfoHeader Header;
        public fixed uint Colors[3];
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern unsafe uint PrivateExtractIconsW(
        string lpszFile,
        int nIconIndex,
        int cxIcon,
        int cyIcon,
        nint* phicon,
        uint* piconid,
        uint nIcons,
        uint flags);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetIconInfo(nint hIcon, out IconInfo piconinfo);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(nint hIcon);

    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern int GetObjectW(nint hObject, int cbBuffer, out GdiBitmap lpvObject);

    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern nint CreateCompatibleDC(nint hdc);

    [DllImport("gdi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeleteDC(nint hdc);

    [DllImport("gdi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeleteObject(nint hObject);

    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern unsafe int GetDIBits(
        nint hdc,
        nint hbm,
        uint start,
        uint cLines,
        byte* lpvBits,
        BitmapInfo* lpbmi,
        uint usage);

    [STAThread]
    static int Main(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("Usage: IconTool export | canonicalize <inFile> <outPng> | extract-pe <peFile> <outPng>");
            return 2;
        }

        string cmd = args[0].ToLowerInvariant();
        if (cmd == "export")
        {
            SoftwareCatalogManifest manifest = CuratedSoftwareCatalogDefaults.CreateFallbackManifest();
            Console.WriteLine(JsonSerializer.Serialize(manifest, SandvisorCatalogJsonContext.Default.SoftwareCatalogManifest));
            return 0;
        }

        if (cmd == "canonicalize" && args.Length == 3)
        {
            return CanonicalizeImageFile(args[1], args[2]) ? 0 : 1;
        }

        if (cmd == "extract-pe" && args.Length == 3)
        {
            return ExtractPeIcon(args[1], args[2]) ? 0 : 1;
        }

        Console.Error.WriteLine($"Unknown arguments: {string.Join(' ', args)}");
        return 2;
    }

    private static bool CanonicalizeImageFile(string inputPath, string outputPng)
    {
        try
        {
            byte[] raw = File.ReadAllBytes(inputPath);
            using var ms = new MemoryStream(raw, writable: false);
            BitmapDecoder decoder = BitmapDecoder.Create(ms, BitmapCreateOptions.PreservePixelFormat, BitmapCacheOption.OnLoad);
            if (decoder.Frames.Count == 0)
            {
                return false;
            }

            // Pick highest-resolution frame (important for multi-size .ico files).
            BitmapFrame best = decoder.Frames[0];
            for (int i = 1; i < decoder.Frames.Count; i++)
            {
                BitmapFrame candidate = decoder.Frames[i];
                if ((candidate.PixelWidth * candidate.PixelHeight) > (best.PixelWidth * best.PixelHeight))
                {
                    best = candidate;
                }
            }

            byte[] bgra64 = ResizeTo64x64Bgra(best);
            return WriteCanonicalPng(bgra64, TargetSize, TargetSize, outputPng);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"canonicalize failed for '{inputPath}': {ex.Message}");
            return false;
        }
    }

    private static unsafe bool ExtractPeIcon(string pePath, string outputPng)
    {
        nint hIcon = nint.Zero;
        uint iconId = 0;
        uint extracted = PrivateExtractIconsW(pePath, 0, TargetSize, TargetSize, &hIcon, &iconId, 1, 0);
        if (extracted == 0 || hIcon == nint.Zero)
        {
            return false;
        }

        try
        {
            if (!GetIconInfo(hIcon, out IconInfo info))
            {
                return false;
            }

            try
            {
                if (info.HbmColor == nint.Zero)
                {
                    return false;
                }

                if (GetObjectW(info.HbmColor, Marshal.SizeOf<GdiBitmap>(), out GdiBitmap bm) == 0
                    || bm.BmWidth <= 0
                    || bm.BmHeight <= 0
                    || bm.BmWidth > 256
                    || bm.BmHeight > 256)
                {
                    return false;
                }

                int w = bm.BmWidth;
                int h = bm.BmHeight;
                byte[] pixels = new byte[w * h * 4];
                nint hdc = CreateCompatibleDC(nint.Zero);
                if (hdc == nint.Zero)
                {
                    return false;
                }

                try
                {
                    var bmi = new BitmapInfo();
                    bmi.Header.BiSize = (uint)Marshal.SizeOf<BitmapInfoHeader>();
                    bmi.Header.BiWidth = w;
                    bmi.Header.BiHeight = -h; // top-down
                    bmi.Header.BiPlanes = 1;
                    bmi.Header.BiBitCount = 32;
                    bmi.Header.BiCompression = BiRgb;

                    fixed (byte* pPixels = pixels)
                    {
                        if (GetDIBits(hdc, info.HbmColor, 0, (uint)h, pPixels, &bmi, DibRgbColors) == 0)
                        {
                            return false;
                        }
                    }

                    // If color alpha channel is entirely zero, synthesize alpha from AND mask.
                    bool hasAlpha = false;
                    for (int i = 3; i < pixels.Length; i += 4)
                    {
                        if (pixels[i] != 0)
                        {
                            hasAlpha = true;
                            break;
                        }
                    }

                    if (!hasAlpha && info.HbmMask != nint.Zero)
                    {
                        byte[] maskPixels = new byte[w * h * 4];
                        fixed (byte* pMask = maskPixels)
                        {
                            if (GetDIBits(hdc, info.HbmMask, 0, (uint)h, pMask, &bmi, DibRgbColors) != 0)
                            {
                                for (int i = 0; i < pixels.Length; i += 4)
                                {
                                    pixels[i + 3] = maskPixels[i] == 0 ? (byte)255 : (byte)0;
                                }
                            }
                        }
                    }
                }
                finally
                {
                    DeleteDC(hdc);
                }

                if (w != TargetSize || h != TargetSize)
                {
                    BitmapSource src = BitmapSource.Create(w, h, 96, 96, PixelFormats.Bgra32, null, pixels, w * 4);
                    pixels = ResizeTo64x64Bgra(src);
                }

                return WriteCanonicalPng(pixels, TargetSize, TargetSize, outputPng);
            }
            finally
            {
                if (info.HbmColor != nint.Zero) DeleteObject(info.HbmColor);
                if (info.HbmMask != nint.Zero) DeleteObject(info.HbmMask);
            }
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    private static byte[] ResizeTo64x64Bgra(BitmapSource source)
    {
        var formatted = new FormatConvertedBitmap(source, PixelFormats.Bgra32, null, 0);
        var dv = new DrawingVisual();
        RenderOptions.SetBitmapScalingMode(dv, BitmapScalingMode.HighQuality);
        using (DrawingContext dc = dv.RenderOpen())
        {
            double scale = Math.Min((double)TargetSize / formatted.PixelWidth, (double)TargetSize / formatted.PixelHeight);
            double drawW = formatted.PixelWidth * scale;
            double drawH = formatted.PixelHeight * scale;
            double x = (TargetSize - drawW) / 2.0;
            double y = (TargetSize - drawH) / 2.0;
            dc.DrawImage(formatted, new Rect(x, y, drawW, drawH));
        }

        var rtb = new RenderTargetBitmap(TargetSize, TargetSize, 96, 96, PixelFormats.Pbgra32);
        rtb.Render(dv);
        var unpremul = new FormatConvertedBitmap(rtb, PixelFormats.Bgra32, null, 0);
        byte[] bgra = new byte[TargetSize * TargetSize * 4];
        unpremul.CopyPixels(bgra, TargetSize * 4, 0);
        return bgra;
    }

    private static bool WriteCanonicalPng(byte[] bgraPixels, int width, int height, string outputPath)
    {
        int opaqueCount = 0;
        double lumSum = 0;
        for (int i = 0; i + 3 < bgraPixels.Length; i += 4)
        {
            if (bgraPixels[i + 3] >= 64)
            {
                opaqueCount++;
                lumSum += (0.2126 * (bgraPixels[i + 2] / 255.0))
                        + (0.7152 * (bgraPixels[i + 1] / 255.0))
                        + (0.0722 * (bgraPixels[i] / 255.0));
            }
        }

        if (opaqueCount == 0)
        {
            return false;
        }

        bool needsLightBackdrop = (lumSum / opaqueCount) < DarkBackdropLuminanceThreshold;
        byte[] pngBytes = EncodeCanonicalRgbaPng(bgraPixels, width, height);
        if (pngBytes.Length == 0 || pngBytes.Length > MaxOutputBytes)
        {
            return false;
        }

        File.WriteAllBytes(outputPath, pngBytes);
        string sha = Convert.ToHexStringLower(SHA256.HashData(pngBytes));
        Console.WriteLine($"{sha}|{needsLightBackdrop.ToString().ToLowerInvariant()}|{pngBytes.Length}");
        return true;
    }

    private static byte[] EncodeCanonicalRgbaPng(byte[] bgraPixels, int width, int height)
    {
        int stride = width * 4;
        byte[] raw = new byte[height * (stride + 1)];
        for (int y = 0; y < height; y++)
        {
            int dstRow = y * (stride + 1);
            raw[dstRow] = 0; // Filter type 0 (None)
            int srcRow = y * stride;
            for (int x = 0; x < width; x++)
            {
                int s = srcRow + (x * 4);
                int d = dstRow + 1 + (x * 4);
                raw[d] = bgraPixels[s + 2];     // R
                raw[d + 1] = bgraPixels[s + 1]; // G
                raw[d + 2] = bgraPixels[s];     // B
                raw[d + 3] = bgraPixels[s + 3]; // A
            }
        }

        byte[] compressed;
        using (var compMs = new MemoryStream())
        {
            using (var zlib = new ZLibStream(compMs, CompressionLevel.SmallestSize, leaveOpen: true))
            {
                zlib.Write(raw, 0, raw.Length);
            }
            compressed = compMs.ToArray();
        }

        using var png = new MemoryStream();
        png.Write([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);

        Span<byte> ihdr = stackalloc byte[13];
        BinaryPrimitives.WriteInt32BigEndian(ihdr[0..4], width);
        BinaryPrimitives.WriteInt32BigEndian(ihdr[4..8], height);
        ihdr[8] = 8;  // 8-bit depth
        ihdr[9] = 6;  // RGBA
        ihdr[10] = 0; // deflate
        ihdr[11] = 0; // adaptive filter
        ihdr[12] = 0; // no interlace
        WriteChunk(png, "IHDR"u8, ihdr);
        WriteChunk(png, "IDAT"u8, compressed);
        WriteChunk(png, "IEND"u8, []);
        return png.ToArray();
    }

    private static void WriteChunk(Stream output, ReadOnlySpan<byte> type, ReadOnlySpan<byte> data)
    {
        Span<byte> lenBytes = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(lenBytes, data.Length);
        output.Write(lenBytes);
        output.Write(type);
        output.Write(data);
        uint crc = ComputeCrc32(type, data);
        Span<byte> crcBytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(crcBytes, crc);
        output.Write(crcBytes);
    }

    private static uint ComputeCrc32(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        uint crc = 0xFFFFFFFFu;
        for (int i = 0; i < a.Length; i++) crc = s_crcTable[(crc ^ a[i]) & 0xFF] ^ (crc >> 8);
        for (int i = 0; i < b.Length; i++) crc = s_crcTable[(crc ^ b[i]) & 0xFF] ^ (crc >> 8);
        return crc ^ 0xFFFFFFFFu;
    }

    private static uint[] BuildCrc32Table()
    {
        uint[] table = new uint[256];
        for (uint n = 0; n < 256; n++)
        {
            uint c = n;
            for (int k = 0; k < 8; k++)
            {
                c = (c & 1) != 0 ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            }
            table[n] = c;
        }
        return table;
    }
}
'@

function Expand-InstallerStatically {
    param(
        [Parameter(Mandatory = $true)] [string]$ArchiveFile,
        [Parameter(Mandatory = $true)] [string]$DestDir,
        [string]$SevenZipPath,
        [string]$LessMsiPath,
        [string]$InnoExtractPath
    )
    New-Item -ItemType Directory -Force -Path $DestDir | Out-Null
    $ext = [System.IO.Path]::GetExtension($ArchiveFile).ToLowerInvariant()

    if ($ext -eq ".zip" -or $ext -eq ".msix" -or $ext -eq ".msixbundle" -or $ext -eq ".appx") {
        try {
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            [System.IO.Compression.ZipFile]::ExtractToDirectory($ArchiveFile, $DestDir, $true)
            return $true
        }
        catch {
            # Fall through to 7z if available.
        }
    }

    if ($ext -eq ".msi" -and -not [string]::IsNullOrWhiteSpace($LessMsiPath)) {
        & $LessMsiPath x $ArchiveFile ($DestDir + "\") *> $null
        if ($LASTEXITCODE -eq 0) {
            return $true
        }
    }

    if ($ext -eq ".exe" -and -not [string]::IsNullOrWhiteSpace($InnoExtractPath)) {
        & $InnoExtractPath --silent --extract --output-dir $DestDir $ArchiveFile *> $null
        if ($LASTEXITCODE -eq 0) {
            return $true
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($SevenZipPath)) {
        & $SevenZipPath x -y "-o$DestDir" $ArchiveFile *> $null
        if ($LASTEXITCODE -eq 0) {
            return $true
        }
    }

    return $false
}

function Select-BestCandidateBinary {
    param(
        [Parameter(Mandatory = $true)] [string]$SearchRoot,
        [Parameter(Mandatory = $true)] [string]$DisplayName,
        [Parameter(Mandatory = $true)] [string]$WingetId
    )
    $tokens = @()
    foreach ($raw in @($DisplayName, ($WingetId -split '\.'))) {
        foreach ($piece in ($raw -split '[^A-Za-z0-9]+')) {
            if ($piece.Length -ge 3) {
                $tokens += $piece.ToLowerInvariant()
            }
        }
    }

    $candidates = @(Get-ChildItem -LiteralPath $SearchRoot -Recurse -File -Include "*.exe", "*.ico" -ErrorAction SilentlyContinue |
        Where-Object {
            $n = $_.Name.ToLowerInvariant()
            $n -notmatch '^(unins|uninstall|setup|install|updater|crash|helper|elevat|vc_redist|redist)'
        })

    if ($candidates.Count -eq 0) {
        return @()
    }

    return @($candidates | Sort-Object -Descending -Property @{
        Expression = {
            $base = [System.IO.Path]::GetFileNameWithoutExtension($_.Name).ToLowerInvariant()
            $score = 0
            if ($_.Extension -ieq ".exe") { $score += 10 }
            foreach ($tok in $tokens) {
                if ($base -eq $tok) { $score += 50 }
                elseif ($base.Contains($tok)) { $score += 20 }
            }
            return $score
        }
    }, @{
        Expression = { $_.Length }
    } | Select-Object -First 8)
}

try {
    Set-Content -LiteralPath (Join-Path $helperDir "IconTool.csproj") -Value $helperCsproj -Encoding UTF8
    Set-Content -LiteralPath (Join-Path $helperDir "Program.cs") -Value $helperProgram -Encoding UTF8

    Write-Host "Building local Win32 icon canonicalizer helper..."
    & dotnet build (Join-Path $helperDir "IconTool.csproj") -c Release --nologo --verbosity quiet
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to build temporary IconTool helper."
    }

    $toolExe = Join-Path $helperDir "bin\Release\net10.0-windows\IconTool.exe"
    if (-not (Test-Path -LiteralPath $toolExe)) {
        throw "IconTool.exe not found at '$toolExe'."
    }

    $manifestJson = (& $toolExe export) -join "`n"
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($manifestJson)) {
        throw "Failed to export curated entries from Sandvisor.Core."
    }

    $manifest = $manifestJson | ConvertFrom-Json
    $entries = @($manifest.entries)
    if ($WingetIds.Count -gt 0) {
        $wanted = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($id in $WingetIds) { [void]$wanted.Add($id.Trim()) }
        $entries = @($entries | Where-Object { $wanted.Contains($_.wingetId) })
    }

    $sevenZipCmd = Get-Command 7z -ErrorAction SilentlyContinue
    $sevenZip = if ($null -ne $sevenZipCmd) { $sevenZipCmd.Source } else { "" }
    if ([string]::IsNullOrWhiteSpace($sevenZip) -and (Test-Path -LiteralPath "C:\Program Files\7-Zip\7z.exe")) {
        $sevenZip = "C:\Program Files\7-Zip\7z.exe"
    }
    $lessMsiCmd = Get-Command lessmsi -ErrorAction SilentlyContinue
    $lessMsi = if ($null -ne $lessMsiCmd) { $lessMsiCmd.Source } else { "" }
    $innoExtractCmd = Get-Command innoextract -ErrorAction SilentlyContinue
    $innoExtract = if ($null -ne $innoExtractCmd) { $innoExtractCmd.Source } else { "" }
    $wingetCmd = Get-Command winget -ErrorAction SilentlyContinue
    $wingetExe = if ($null -ne $wingetCmd) { $wingetCmd.Source } else { "" }

    $results = [System.Collections.Generic.List[object]]::new()

    foreach ($entry in $entries) {
        $iconKey = $entry.iconKey.ToLowerInvariant()
        $outPng = Join-Path $resolvedOutputDir "$iconKey.png"

        if (-not $Force -and (Test-Path -LiteralPath $outPng)) {
            $existingSha = (Get-FileHash -LiteralPath $outPng -Algorithm SHA256).Hash.ToLowerInvariant()
            $results.Add([PSCustomObject]@{
                WingetId           = $entry.wingetId
                IconKey            = $iconKey
                Status             = "Existing"
                Source             = "OutputIconsDir"
                NeedsLightBackdrop = [bool]$entry.needsLightBackdrop
                Sha256             = $existingSha
            })
            continue
        }

        $acquired = $false
        $sourceLabel = ""
        $metaLine = ""

        # 1. Manual maintainer icons directory (always canonicalized to 64x64 RGBA PNG).
        if (-not $acquired -and -not [string]::IsNullOrWhiteSpace($ManualIconsDir) -and (Test-Path -LiteralPath $ManualIconsDir)) {
            foreach ($ext in @(".png", ".ico")) {
                $manualFile = Join-Path $ManualIconsDir "$iconKey$ext"
                if (Test-Path -LiteralPath $manualFile) {
                    $metaLine = (& $toolExe canonicalize $manualFile $outPng) | Select-Object -Last 1
                    if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $outPng)) {
                        $acquired = $true
                        $sourceLabel = "Manual($ext)"
                        break
                    }
                }
            }
        }

        # 2. Import from local Sandvisor template guest-extracted software-icons directory (dogfooding).
        if (-not $acquired -and -not [string]::IsNullOrWhiteSpace($ImportFromTemplateIcons) -and (Test-Path -LiteralPath $ImportFromTemplateIcons)) {
            $templateFile = Join-Path $ImportFromTemplateIcons "$iconKey.png"
            if (Test-Path -LiteralPath $templateFile) {
                $metaLine = (& $toolExe canonicalize $templateFile $outPng) | Select-Object -Last 1
                if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $outPng)) {
                    $acquired = $true
                    $sourceLabel = "TemplateImport"
                }
            }
        }

        # 3. Optional static download + unpack via `winget download` (ZERO installer execution).
        if (-not $acquired -and $DownloadMissing) {
            if ([string]::IsNullOrWhiteSpace($wingetExe)) {
                throw "-DownloadMissing requires winget.exe on PATH."
            }

            $pkgDir = Join-Path $workDir ("dl-" + $iconKey)
            $unpackDir = Join-Path $workDir ("unpack-" + $iconKey)
            New-Item -ItemType Directory -Force -Path $pkgDir | Out-Null

            Write-Host "Downloading $($entry.wingetId) statically via winget download..."
            & $wingetExe download `
                --id $entry.wingetId `
                --exact `
                --source winget `
                --accept-source-agreements `
                --accept-package-agreements `
                --skip-dependencies `
                --download-directory $pkgDir *> $null

            $downloadedFiles = @(Get-ChildItem -LiteralPath $pkgDir -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Extension -notin @(".yaml", ".yml", ".json", ".txt") })

            foreach ($dl in $downloadedFiles) {
                if (Expand-InstallerStatically -ArchiveFile $dl.FullName -DestDir $unpackDir -SevenZipPath $sevenZip -LessMsiPath $lessMsi -InnoExtractPath $innoExtract) {
                    $candidates = Select-BestCandidateBinary -SearchRoot $unpackDir -DisplayName $entry.displayName -WingetId $entry.wingetId
                    foreach ($cand in $candidates) {
                        $cmd = if ($cand.Extension -ieq ".ico") { "canonicalize" } else { "extract-pe" }
                        $metaLine = (& $toolExe $cmd $cand.FullName $outPng) | Select-Object -Last 1
                        if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $outPng)) {
                            $acquired = $true
                            $sourceLabel = "StaticUnpack($($cand.Name))"
                            break
                        }
                    }
                }

                # Also check portable single-file .exe downloads directly without executing them.
                if (-not $acquired -and $dl.Extension -ieq ".exe") {
                    $metaLine = (& $toolExe extract-pe $dl.FullName $outPng) | Select-Object -Last 1
                    if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $outPng)) {
                        $acquired = $true
                        $sourceLabel = "StaticPE($($dl.Name))"
                    }
                }

                if ($acquired) {
                    break
                }
            }
        }

        if ($acquired) {
            $parts = if (-not [string]::IsNullOrWhiteSpace($metaLine)) { $metaLine -split '\|' } else { @() }
            $sha = if ($parts.Count -ge 1 -and $parts[0] -match '^[0-9a-f]{64}$') { $parts[0] } else { (Get-FileHash -LiteralPath $outPng -Algorithm SHA256).Hash.ToLowerInvariant() }
            $light = if ($parts.Count -ge 2 -and ($parts[1] -eq 'true' -or $parts[1] -eq 'false')) { [bool]::Parse($parts[1]) } else { [bool]$entry.needsLightBackdrop }
            $results.Add([PSCustomObject]@{
                WingetId           = $entry.wingetId
                IconKey            = $iconKey
                Status             = "Extracted"
                Source             = $sourceLabel
                NeedsLightBackdrop = $light
                Sha256             = $sha
            })
        }
        else {
            $results.Add([PSCustomObject]@{
                WingetId           = $entry.wingetId
                IconKey            = $iconKey
                Status             = "Missing"
                Source             = "Use -ImportFromTemplateIcons or -ManualIconsDir"
                NeedsLightBackdrop = [bool]$entry.needsLightBackdrop
                Sha256             = ""
            })
        }
    }

    Write-Host ""
    Write-Host "Curated Icon Extraction Summary ($resolvedOutputDir):"
    $results | Format-Table -AutoSize WingetId, IconKey, Status, Source, NeedsLightBackdrop

    $missing = @($results | Where-Object { $_.Status -eq "Missing" })
    Write-Host "Ready: $($results.Count - $missing.Count) / $($results.Count) curated icons."
    if ($missing.Count -gt 0) {
        Write-Host "Tip: Install remaining stub/Burn apps inside a Sandvisor template once, then re-run with -ImportFromTemplateIcons `"C:\ProgramData\Sandvisor\cache\template-icons\<templateId>`"."
    }
}
finally {
    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
