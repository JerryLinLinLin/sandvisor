using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security;
using Avalonia;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Microsoft.Win32.SafeHandles;

namespace Sandvisor.App.Services;

/// <summary>
/// Bounded Native AOT Windows Shell icon extractor and cache that resolves the exact icon
/// displayed by Windows Explorer for the current user (embedded executable icons, shortcut
/// icons, per-user file associations, custom folders, and drive icons) directly into
/// Avalonia <see cref="Bitmap"/> instances.
/// </summary>
public sealed partial class HostShellIconCache : IDisposable
{
    private sealed class SafeIconHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeIconHandle(nint existingHandle)
            : base(ownsHandle: true)
        {
            SetHandle(existingHandle);
        }

        protected override bool ReleaseHandle()
        {
            return DestroyIcon(handle);
        }
    }

    private sealed class SafeGdiObjectHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeGdiObjectHandle(nint existingHandle)
            : base(ownsHandle: true)
        {
            SetHandle(existingHandle);
        }

        protected override bool ReleaseHandle()
        {
            return DeleteObject(handle);
        }
    }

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

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct ShFileInfoW
    {
        public nint HIcon;
        public int IIcon;
        public uint DwAttributes;
        public fixed ushort SzDisplayName[260];
        public fixed ushort SzTypeName[80];
    }

    private const int MaxEntries = 256;
    private const int MaxSupportedIconDimension = 256;
    private const uint ShgfiIcon = 0x00000100u;
    private const uint ShgfiLargeIcon = 0x00000000u;
    private const uint BiRgb = 0u;
    private const uint DibRgbColors = 0u;
    private const uint CoinitApartmentThreaded = 0x2u;
    private const int SOk = 0;
    private const int SFalse = 1;

    private readonly Lock _disposeGate = new();
    private readonly ConcurrentDictionary<string, Bitmap?> _bitmapsByKey = new(StringComparer.OrdinalIgnoreCase);
    private bool _disposed;

    static HostShellIconCache()
    {
        VerifyNativeStructSizes();
    }

    public int Count => _bitmapsByKey.Count;

    public Bitmap? TryGetOrExtract(string? hostPath, bool isDirectory)
    {
        if (Volatile.Read(ref _disposed) || string.IsNullOrWhiteSpace(hostPath))
        {
            return null;
        }

        string trimmedPath = hostPath.Trim().Trim('"');
        if (!IsSafeLocalDrivePath(trimmedPath))
        {
            return null;
        }

        if (!TryBuildCacheKey(trimmedPath, isDirectory, out string? cacheKey, out string? normalizedFullPath))
        {
            return null;
        }

        if (_bitmapsByKey.TryGetValue(cacheKey, out Bitmap? cached))
        {
            return cached;
        }

        if (_bitmapsByKey.Count >= MaxEntries)
        {
            return null;
        }

        Bitmap? extracted = TryExtractShellBitmap(normalizedFullPath);
        if (extracted is null)
        {
            return null;
        }

        lock (_disposeGate)
        {
            if (_disposed)
            {
                extracted.Dispose();
                return null;
            }

            if (_bitmapsByKey.TryGetValue(cacheKey, out Bitmap? raced))
            {
                extracted.Dispose();
                return raced;
            }

            if (_bitmapsByKey.Count >= MaxEntries)
            {
                extracted.Dispose();
                return null;
            }

            _bitmapsByKey[cacheKey] = extracted;
            return extracted;
        }
    }

    public void Dispose()
    {
        List<Bitmap> toDispose = [];
        lock (_disposeGate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            foreach (KeyValuePair<string, Bitmap?> pair in _bitmapsByKey)
            {
                if (_bitmapsByKey.TryRemove(pair.Key, out Bitmap? bitmap) && bitmap is not null)
                {
                    toDispose.Add(bitmap);
                }
            }
        }

        for (int i = 0; i < toDispose.Count; i++)
        {
            toDispose[i].Dispose();
        }
    }

    internal static bool IsSafeLocalDrivePath(string path)
    {
        if (path.Length < 3)
        {
            return false;
        }

        if (path.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return false;
        }

        return char.IsAsciiLetter(path[0])
            && path[1] == ':'
            && (path[2] == '\\' || path[2] == '/');
    }

    private static bool TryBuildCacheKey(
        string path,
        bool isDirectory,
        [NotNullWhen(true)] out string? cacheKey,
        [NotNullWhen(true)] out string? normalizedFullPath)
    {
        cacheKey = null;
        normalizedFullPath = null;

        try
        {
            if (isDirectory)
            {
                if (!Directory.Exists(path))
                {
                    return false;
                }

                string fullDir = Path.GetFullPath(path);
                normalizedFullPath = fullDir;
                cacheKey = IsDriveRootPath(fullDir) || HasCustomDirectoryIconHint(fullDir)
                    ? $"dir:{fullDir}"
                    : "dir:<standard>";
                return true;
            }

            if (!File.Exists(path))
            {
                return false;
            }

            string fullFile = Path.GetFullPath(path);
            normalizedFullPath = fullFile;
            string extension = Path.GetExtension(fullFile);
            if (HasPerFileUniqueIconExtension(extension))
            {
                long ticks = File.GetLastWriteTimeUtc(fullFile).Ticks;
                cacheKey = $"file:{fullFile}|{ticks}";
                return true;
            }

            cacheKey = $"ext:{extension.ToLowerInvariant()}";
            return true;
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (SecurityException)
        {
            return false;
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (NotSupportedException)
        {
            return false;
        }
    }

    internal static bool IsDriveRootPath(string fullPath)
    {
        string trimmed = fullPath.TrimEnd('\\', '/');
        return trimmed.Length == 2 && char.IsAsciiLetter(trimmed[0]) && trimmed[1] == ':';
    }

    private static bool HasCustomDirectoryIconHint(string fullDir)
    {
        try
        {
            FileAttributes attributes = File.GetAttributes(fullDir);
            if ((attributes & (FileAttributes.ReadOnly | FileAttributes.System)) != 0)
            {
                return true;
            }

            return File.Exists(Path.Combine(fullDir, "desktop.ini"));
        }
        catch (IOException)
        {
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return true;
        }
        catch (ArgumentException)
        {
            return true;
        }
    }

    private static bool HasPerFileUniqueIconExtension(string extension)
    {
        if (string.IsNullOrEmpty(extension))
        {
            return true;
        }

        return extension.Equals(".exe", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".ico", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".lnk", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".url", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".scr", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".cpl", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".cur", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".ani", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".dll", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".msi", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".appx", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".msix", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".msc", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".pif", StringComparison.OrdinalIgnoreCase);
    }

    private static unsafe Bitmap? TryExtractShellBitmap(string path)
    {
        int coInitHr = CoInitializeEx(nint.Zero, CoinitApartmentThreaded);
        bool shouldUninitialize = coInitHr is SOk or SFalse;

        try
        {
            ShFileInfoW shfi = default;
            nuint infoResult = SHGetFileInfoW(
                path,
                fileAttributes: 0u,
                fileInfo: ref shfi,
                fileInfoBytes: (uint)sizeof(ShFileInfoW),
                flags: ShgfiIcon | ShgfiLargeIcon);

            if (infoResult == 0 || shfi.HIcon == nint.Zero)
            {
                if (shfi.HIcon != nint.Zero)
                {
                    _ = DestroyIcon(shfi.HIcon);
                }

                return null;
            }

            using var iconHandle = new SafeIconHandle(shfi.HIcon);
            return ConvertIconToBitmap(iconHandle);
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
        catch (InvalidOperationException)
        {
            return null;
        }
        finally
        {
            if (shouldUninitialize)
            {
                CoUninitialize();
            }
        }
    }

    private static unsafe Bitmap? ConvertIconToBitmap(SafeIconHandle iconHandle)
    {
        if (!GetIconInfo(iconHandle.DangerousGetHandle(), out IconInfo iconInfo))
        {
            return null;
        }

        using SafeGdiObjectHandle? colorHandle = iconInfo.HbmColor != nint.Zero
            ? new SafeGdiObjectHandle(iconInfo.HbmColor)
            : null;
        using SafeGdiObjectHandle? maskHandle = iconInfo.HbmMask != nint.Zero
            ? new SafeGdiObjectHandle(iconInfo.HbmMask)
            : null;

        if (colorHandle is null)
        {
            return null;
        }

        GdiBitmap colorBitmap = default;
        if (GetObjectW(colorHandle.DangerousGetHandle(), sizeof(GdiBitmap), &colorBitmap) == 0)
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
                    colorHandle.DangerousGetHandle(),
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
                if (maskHandle is null
                    || !TryApplyLegacyIconMask(hdc, maskHandle.DangerousGetHandle(), width, height, bgraPixels))
                {
                    return null;
                }
            }

            if (Application.Current is null)
            {
                return null;
            }

            fixed (byte* pixelPtr = bgraPixels)
            {
                return new Bitmap(
                    PixelFormat.Bgra8888,
                    AlphaFormat.Unpremul,
                    (nint)pixelPtr,
                    new PixelSize(width, height),
                    new Vector(96, 96),
                    width * 4);
            }
        }
        finally
        {
            _ = ReleaseDC(nint.Zero, hdc);
        }
    }

    private static unsafe bool TryApplyLegacyIconMask(
        nint hdc,
        nint hbmMask,
        int width,
        int height,
        byte[] bgraPixels)
    {
        GdiBitmap maskBitmap = default;
        if (GetObjectW(hbmMask, sizeof(GdiBitmap), &maskBitmap) == 0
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

            if (sizeof(GdiBitmap) != 32)
            {
                throw new InvalidOperationException($"GdiBitmap size mismatch: {sizeof(GdiBitmap)} != 32.");
            }

            if (sizeof(ShFileInfoW) != 696)
            {
                throw new InvalidOperationException($"ShFileInfoW size mismatch: {sizeof(ShFileInfoW)} != 696.");
            }
        }
    }

    [LibraryImport("ole32.dll", EntryPoint = "CoInitializeEx")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int CoInitializeEx(nint reserved, uint coInit);

    [LibraryImport("ole32.dll", EntryPoint = "CoUninitialize")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void CoUninitialize();

    [LibraryImport("shell32.dll", EntryPoint = "SHGetFileInfoW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial nuint SHGetFileInfoW(
        string path,
        uint fileAttributes,
        ref ShFileInfoW fileInfo,
        uint fileInfoBytes,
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
