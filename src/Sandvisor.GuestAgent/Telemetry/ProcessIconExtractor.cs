using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Native AOT, zero-dependency Windows executable icon extractor that reads embedded PE/Shell icons
/// via Win32 User32/Shell32/GDI32 and encodes 32-bit RGBA bitmaps directly to compact PNG Base64 strings.
/// </summary>
public static partial class ProcessIconExtractor
{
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
    private struct Bitmap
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

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct ShFileInfoW
    {
        public nint HIcon;
        public int IIcon;
        public uint DwAttributes;
        public fixed ushort SzDisplayName[260];
        public fixed ushort SzTypeName[80];
    }

    private const int MaxCacheEntries = 512;
    private const int TargetIconSize = 24;
    private const int MaxSupportedIconDimension = 256;
    private const int MaxSoftwareIconPngBytes = 16 * 1024;
    private const double DarkBackdropLuminanceThreshold = 0.24;
    private const uint ShgfiIcon = 0x00000100u;
    private const uint ShgfiSmallIcon = 0x00000001u;
    private const uint BiRgb = 0u;
    private const uint DibRgbColors = 0u;

    private static readonly ConcurrentDictionary<string, string?> s_iconCache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly uint[] s_crc32Table = BuildCrc32Table();

    static ProcessIconExtractor()
    {
        VerifyNativeStructSizes();
    }

    private static bool ComputeNeedsLightBackdrop(ReadOnlySpan<byte> bgraPixels)
    {
        double luminanceSum = 0;
        int opaqueCount = 0;
        for (int i = 0; i + 3 < bgraPixels.Length; i += 4)
        {
            byte alpha = bgraPixels[i + 3];
            if (alpha < 64)
            {
                continue;
            }

            double r = bgraPixels[i + 2] / 255.0;
            double g = bgraPixels[i + 1] / 255.0;
            double b = bgraPixels[i] / 255.0;
            luminanceSum += (0.2126 * r) + (0.7152 * g) + (0.0722 * b);
            opaqueCount++;
        }

        if (opaqueCount == 0)
        {
            return false;
        }

        return (luminanceSum / opaqueCount) < DarkBackdropLuminanceThreshold;
    }

    private static ReadOnlySpan<byte> PngSignature => [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];

    public static string? TryExtractIconPngBase64(string? normalizedImagePath)
    {
        if (string.IsNullOrWhiteSpace(normalizedImagePath))
        {
            return null;
        }

        string trimmedPath = normalizedImagePath.Trim();
        if (s_iconCache.TryGetValue(trimmedPath, out string? cached))
        {
            return cached;
        }

        string? extracted = ExtractIconPngBase64Core(
            trimmedPath,
            iconIndex: 0,
            targetSize: TargetIconSize,
            allowShellFallback: true,
            maxPngBytes: 0,
            out _);
        if (s_iconCache.Count < MaxCacheEntries)
        {
            _ = s_iconCache.TryAdd(trimmedPath, extracted);
        }

        return extracted;
    }

    /// <summary>
    /// Extracts an embedded icon at the specified Win32 <paramref name="iconIndex"/> (supporting both
    /// zero-based indices and negative resource IDs such as <c>-101</c>) directly via <c>PrivateExtractIconsW</c>
    /// without invoking Shell <c>IExtractIcon</c> COM extensions, and computes whether the icon requires a light
    /// optical backdrop on Dark themes.
    /// </summary>
    public static string? TryExtractSoftwareIconPngBase64(
        string? filePath,
        int iconIndex,
        int targetSize,
        out bool needsLightBackdrop)
    {
        needsLightBackdrop = false;
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return null;
        }

        int clampedSize = Math.Clamp(targetSize, 16, 64);
        return ExtractIconPngBase64Core(
            filePath.Trim(),
            iconIndex,
            clampedSize,
            allowShellFallback: false,
            maxPngBytes: MaxSoftwareIconPngBytes,
            out needsLightBackdrop);
    }

    private static string? ExtractIconPngBase64Core(
        string path,
        int iconIndex,
        int targetSize,
        bool allowShellFallback,
        int maxPngBytes,
        out bool needsLightBackdrop)
    {
        needsLightBackdrop = false;
        try
        {
            if (!File.Exists(path))
            {
                return null;
            }

            nint hIcon = TryAcquireIconHandle(path, iconIndex, targetSize, allowShellFallback);
            if (hIcon == nint.Zero)
            {
                return null;
            }

            try
            {
                return ExtractIconPixelsToPngBase64(hIcon, maxPngBytes, out needsLightBackdrop);
            }
            finally
            {
                _ = DestroyIcon(hIcon);
            }
        }
        catch (Win32Exception)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
        catch (SecurityException)
        {
            return null;
        }
        catch (ArgumentException)
        {
            return null;
        }
        catch (NotSupportedException)
        {
            return null;
        }
        catch (ExternalException)
        {
            return null;
        }
    }

    private static unsafe nint TryAcquireIconHandle(
        string path,
        int iconIndex,
        int targetSize,
        bool allowShellFallback)
    {
        nint hIcon = nint.Zero;
        uint iconId = 0u;
        uint extracted = PrivateExtractIconsW(
            path,
            iconIndex: iconIndex,
            cxIcon: targetSize,
            cyIcon: targetSize,
            icons: &hIcon,
            iconIds: &iconId,
            iconCount: 1u,
            flags: 0u);

        if (extracted > 0u && extracted != uint.MaxValue && hIcon != nint.Zero)
        {
            return hIcon;
        }

        if (hIcon != nint.Zero)
        {
            _ = DestroyIcon(hIcon);
            hIcon = nint.Zero;
        }

        // If a non-zero resource ID/index failed, retry index 0 via PrivateExtractIconsW before giving up.
        if (iconIndex != 0)
        {
            extracted = PrivateExtractIconsW(
                path,
                iconIndex: 0,
                cxIcon: targetSize,
                cyIcon: targetSize,
                icons: &hIcon,
                iconIds: &iconId,
                iconCount: 1u,
                flags: 0u);
            if (extracted > 0u && extracted != uint.MaxValue && hIcon != nint.Zero)
            {
                return hIcon;
            }

            if (hIcon != nint.Zero)
            {
                _ = DestroyIcon(hIcon);
            }
        }

        if (!allowShellFallback)
        {
            return nint.Zero;
        }

        ShFileInfoW shfi = default;
        nuint infoResult = SHGetFileInfoW(
            path,
            fileAttributes: 0u,
            fileInfo: ref shfi,
            fileInfoBytes: (uint)sizeof(ShFileInfoW),
            flags: ShgfiIcon | ShgfiSmallIcon);

        if (infoResult != 0 && shfi.HIcon != nint.Zero)
        {
            return shfi.HIcon;
        }

        if (shfi.HIcon != nint.Zero)
        {
            _ = DestroyIcon(shfi.HIcon);
        }

        return nint.Zero;
    }

    private static unsafe string? ExtractIconPixelsToPngBase64(
        nint hIcon,
        int maxPngBytes,
        out bool needsLightBackdrop)
    {
        needsLightBackdrop = false;
        if (!GetIconInfo(hIcon, out IconInfo iconInfo))
        {
            return null;
        }

        try
        {
            // Skip monochrome-only icons cleanly.
            if (iconInfo.HbmColor == nint.Zero)
            {
                return null;
            }

            Bitmap colorBitmap = default;
            if (GetObjectW(iconInfo.HbmColor, sizeof(Bitmap), &colorBitmap) == 0)
            {
                return null;
            }

            int width = colorBitmap.BmWidth;
            int height = colorBitmap.BmHeight;
            if (width <= 0
                || height <= 0
                || width > MaxSupportedIconDimension
                || height > MaxSupportedIconDimension)
            {
                return null;
            }

            nint hdc = GetDC(nint.Zero);
            if (hdc == nint.Zero)
            {
                return null;
            }

            try
            {
                BitmapInfo colorInfo = default;
                colorInfo.Header.BiSize = (uint)sizeof(BitmapInfoHeader);
                colorInfo.Header.BiWidth = width;
                colorInfo.Header.BiHeight = -height;
                colorInfo.Header.BiPlanes = 1;
                colorInfo.Header.BiBitCount = 32;
                colorInfo.Header.BiCompression = BiRgb;

                var bgraPixels = new byte[width * height * 4];
                int copiedLines;
                fixed (byte* pixelPtr = bgraPixels)
                {
                    copiedLines = GetDIBits(
                        hdc,
                        iconInfo.HbmColor,
                        start: 0u,
                        lines: (uint)height,
                        bits: pixelPtr,
                        bitmapInfo: ref colorInfo,
                        usage: DibRgbColors);
                }

                if (copiedLines != height)
                {
                    return null;
                }

                bool allAlphaZero = true;
                for (int i = 3; i < bgraPixels.Length; i += 4)
                {
                    if (bgraPixels[i] != 0)
                    {
                        allAlphaZero = false;
                        break;
                    }
                }

                if (allAlphaZero)
                {
                    if (iconInfo.HbmMask == nint.Zero
                        || !TryApplyLegacyIconMask(hdc, iconInfo.HbmMask, width, height, bgraPixels))
                    {
                        return null;
                    }
                }

                needsLightBackdrop = ComputeNeedsLightBackdrop(bgraPixels);
                byte[] pngBytes = EncodeBgraToPng(bgraPixels, width, height);
                if (maxPngBytes > 0 && pngBytes.Length > maxPngBytes)
                {
                    return null;
                }

                return Convert.ToBase64String(pngBytes);
            }
            finally
            {
                _ = ReleaseDC(nint.Zero, hdc);
            }
        }
        finally
        {
            if (iconInfo.HbmColor != nint.Zero)
            {
                _ = DeleteObject(iconInfo.HbmColor);
            }

            if (iconInfo.HbmMask != nint.Zero)
            {
                _ = DeleteObject(iconInfo.HbmMask);
            }
        }
    }

    private static unsafe bool TryApplyLegacyIconMask(
        nint hdc,
        nint hbmMask,
        int width,
        int height,
        byte[] bgraPixels)
    {
        Bitmap maskBitmap = default;
        if (GetObjectW(hbmMask, sizeof(Bitmap), &maskBitmap) == 0
            || maskBitmap.BmWidth != width
            || maskBitmap.BmHeight != height)
        {
            return false;
        }

        BitmapInfo maskInfo = default;
        maskInfo.Header.BiSize = (uint)sizeof(BitmapInfoHeader);
        maskInfo.Header.BiWidth = width;
        maskInfo.Header.BiHeight = -height;
        maskInfo.Header.BiPlanes = 1;
        maskInfo.Header.BiBitCount = 32;
        maskInfo.Header.BiCompression = BiRgb;

        var maskPixels = new byte[bgraPixels.Length];
        int copiedLines;
        fixed (byte* maskPtr = maskPixels)
        {
            copiedLines = GetDIBits(
                hdc,
                hbmMask,
                start: 0u,
                lines: (uint)height,
                bits: maskPtr,
                bitmapInfo: ref maskInfo,
                usage: DibRgbColors);
        }

        if (copiedLines != height)
        {
            return false;
        }

        bool hasAnyOpaquePixel = false;
        for (int i = 0; i < bgraPixels.Length; i += 4)
        {
            if ((maskPixels[i] | maskPixels[i + 1] | maskPixels[i + 2]) == 0)
            {
                bgraPixels[i + 3] = 255;
                hasAnyOpaquePixel = true;
            }
            else
            {
                bgraPixels[i] = 0;
                bgraPixels[i + 1] = 0;
                bgraPixels[i + 2] = 0;
                bgraPixels[i + 3] = 0;
            }
        }

        return hasAnyOpaquePixel;
    }

    private static byte[] EncodeBgraToPng(ReadOnlySpan<byte> bgraPixels, int width, int height)
    {
        int srcStride = width * 4;
        int rawScanlineStride = 1 + srcStride;
        var rawScanlines = new byte[height * rawScanlineStride];

        for (int y = 0; y < height; y++)
        {
            int srcRowOffset = y * srcStride;
            int dstRowOffset = y * rawScanlineStride;
            rawScanlines[dstRowOffset] = 0; // PNG filter type 0 (None)

            for (int x = 0; x < width; x++)
            {
                int srcPixel = srcRowOffset + (x * 4);
                int dstPixel = dstRowOffset + 1 + (x * 4);
                rawScanlines[dstPixel] = bgraPixels[srcPixel + 2];     // R
                rawScanlines[dstPixel + 1] = bgraPixels[srcPixel + 1]; // G
                rawScanlines[dstPixel + 2] = bgraPixels[srcPixel];     // B
                rawScanlines[dstPixel + 3] = bgraPixels[srcPixel + 3]; // A
            }
        }

        using var compressedStream = new MemoryStream(capacity: (rawScanlines.Length / 2) + 64);
        using (var zlib = new ZLibStream(compressedStream, CompressionLevel.Optimal, leaveOpen: true))
        {
            zlib.Write(rawScanlines);
        }

        ReadOnlySpan<byte> compressedData = compressedStream.TryGetBuffer(out ArraySegment<byte> buffer)
            ? buffer.AsSpan()
            : compressedStream.ToArray().AsSpan();

        Span<byte> ihdr = stackalloc byte[13];
        BinaryPrimitives.WriteInt32BigEndian(ihdr[0..4], width);
        BinaryPrimitives.WriteInt32BigEndian(ihdr[4..8], height);
        ihdr[8] = 8; // Bit depth: 8 bits per channel
        ihdr[9] = 6; // Color type: Truecolor with alpha (RGBA)
        ihdr[10] = 0; // Compression method: DEFLATE
        ihdr[11] = 0; // Filter method: adaptive
        ihdr[12] = 0; // Interlace method: none

        var pngBytes = new byte[PngSignature.Length + 25 + (12 + compressedData.Length) + 12];
        PngSignature.CopyTo(pngBytes);

        int offset = PngSignature.Length;
        offset += WritePngChunk(pngBytes.AsSpan(offset), "IHDR"u8, ihdr);
        offset += WritePngChunk(pngBytes.AsSpan(offset), "IDAT"u8, compressedData);
        _ = WritePngChunk(pngBytes.AsSpan(offset), "IEND"u8, ReadOnlySpan<byte>.Empty);

        return pngBytes;
    }

    private static int WritePngChunk(Span<byte> destination, ReadOnlySpan<byte> chunkType, ReadOnlySpan<byte> data)
    {
        BinaryPrimitives.WriteUInt32BigEndian(destination, (uint)data.Length);
        chunkType.CopyTo(destination.Slice(4, 4));
        if (!data.IsEmpty)
        {
            data.CopyTo(destination.Slice(8, data.Length));
        }

        uint crc = ComputeCrc32(chunkType, data);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(8 + data.Length, 4), crc);
        return 12 + data.Length;
    }

    private static uint ComputeCrc32(ReadOnlySpan<byte> chunkType, ReadOnlySpan<byte> data)
    {
        uint crc = 0xFFFFFFFFu;
        for (int i = 0; i < chunkType.Length; i++)
        {
            crc = s_crc32Table[(crc ^ chunkType[i]) & 0xFFu] ^ (crc >> 8);
        }

        for (int i = 0; i < data.Length; i++)
        {
            crc = s_crc32Table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
        }

        return crc ^ 0xFFFFFFFFu;
    }

    private static uint[] BuildCrc32Table()
    {
        var table = new uint[256];
        for (int i = 0; i < 256; i++)
        {
            uint crc = (uint)i;
            for (int bit = 0; bit < 8; bit++)
            {
                crc = (crc & 1u) != 0u
                    ? (crc >> 1) ^ 0xEDB88320u
                    : crc >> 1;
            }

            table[i] = crc;
        }

        return table;
    }

    private static unsafe void VerifyNativeStructSizes()
    {
        if (sizeof(BitmapInfoHeader) != 40)
        {
            throw new InvalidOperationException($"BitmapInfoHeader size mismatch: {sizeof(BitmapInfoHeader)} != 40.");
        }

        if (sizeof(nint) == 8)
        {
            if (sizeof(IconInfo) != 32)
            {
                throw new InvalidOperationException($"IconInfo size mismatch: {sizeof(IconInfo)} != 32.");
            }

            if (sizeof(Bitmap) != 32)
            {
                throw new InvalidOperationException($"Bitmap size mismatch: {sizeof(Bitmap)} != 32.");
            }

            if (sizeof(ShFileInfoW) != 696)
            {
                throw new InvalidOperationException($"ShFileInfoW size mismatch: {sizeof(ShFileInfoW)} != 696.");
            }
        }
    }

    [LibraryImport("user32.dll", EntryPoint = "PrivateExtractIconsW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial uint PrivateExtractIconsW(
        string fileName,
        int iconIndex,
        int cxIcon,
        int cyIcon,
        nint* icons,
        uint* iconIds,
        uint iconCount,
        uint flags);

    [LibraryImport("user32.dll", EntryPoint = "DestroyIcon")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyIcon(nint hIcon);

    [LibraryImport("user32.dll", EntryPoint = "GetIconInfo")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetIconInfo(nint hIcon, out IconInfo iconInfo);

    [LibraryImport("user32.dll", EntryPoint = "GetDC")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetDC(nint windowHandle);

    [LibraryImport("user32.dll", EntryPoint = "ReleaseDC")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int ReleaseDC(nint windowHandle, nint deviceContext);

    [LibraryImport("shell32.dll", EntryPoint = "SHGetFileInfoW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial nuint SHGetFileInfoW(
        string path,
        uint fileAttributes,
        ref ShFileInfoW fileInfo,
        uint fileInfoBytes,
        uint flags);

    [LibraryImport("gdi32.dll", EntryPoint = "GetObjectW")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int GetObjectW(nint gdiObject, int byteCount, void* buffer);

    [LibraryImport("gdi32.dll", EntryPoint = "GetDIBits")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int GetDIBits(
        nint hdc,
        nint bitmapHandle,
        uint start,
        uint lines,
        void* bits,
        ref BitmapInfo bitmapInfo,
        uint usage);

    [LibraryImport("gdi32.dll", EntryPoint = "DeleteObject")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeleteObject(nint gdiObject);
}
