using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security;
using Sandvisor.Core.Protocols;

namespace Sandvisor.Core.Interop;

/// <summary>
/// Extracts authentic Windows File Explorer icons in the interactive user's session using
/// <c>IShellItemImageFactory::GetImage(SIIGBF_ICONONLY)</c> (for existing local files, folders,
/// shortcuts, and executables) with fallback to <c>SHGetFileInfoW(SHGFI_SYSICONINDEX | SHGFI_USEFILEATTRIBUTES)</c>
/// + <c>SHGetImageList(SHIL_EXTRALARGE)</c> (for moved/deleted files or UNC paths) and
/// <c>SHGetStockIconInfo(SIID_DESKTOPPC)</c> for desktop-only sessions.
/// </summary>
/// <remarks>
/// Must be called strictly from the non-elevated interactive desktop process (<c>Sandvisor.App</c>),
/// never from <c>LocalSystem</c> <c>Sandvisor.Service</c>, so icons match the user's Explorer
/// file associations (<c>HKCU</c>) and never execute third-party Shell extensions as <c>SYSTEM</c>.
/// </remarks>
public static partial class HostShellIconExtractor
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Win32Size
    {
        public int Cx;
        public int Cy;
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

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct ShStockIconInfo
    {
        public uint CbSize;
        public nint HIcon;
        public int ISysImageIndex;
        public int IIcon;
        public fixed ushort SzPath[260];
    }

    private const int DefaultIconPixelSize = 96;
    private const int MaxSupportedIconDimension = PngHeaderValidator.MaxIconDimension;

    private const uint CoInitApartmentThreaded = 0x2u;
    private const uint CoInitDisableOle1Dde = 0x4u;
    private const int SOk = 0;
    private const int SFalse = 1;
    private const int RpcEChangedMode = unchecked((int)0x80010106);

    private const uint SiigbfIconOnly = 0x00000004u;

    private const uint FileAttributeDirectory = 0x00000010u;
    private const uint FileAttributeNormal = 0x00000080u;
    private const uint ShgfiUseFileAttributes = 0x00000010u;
    private const uint ShgfiSysIconIndex = 0x00004000u;
    private const uint ShgfiIcon = 0x00000100u;
    private const uint ShgfiLargeIcon = 0x00000000u;

    private const int ShilExtraLarge = 2; // 48 logical px (48@100%, 72@150%, 96@200% DPI)
    private const uint IldTransparent = 0x00000001u;

    private const uint SiidDesktopPc = 94u;
    private const uint ShgsiSysIconIndex = 0x00004000u;
    private const uint ShgsiIcon = 0x00000100u;
    private const uint ShgsiLargeIcon = 0x00000000u;

    private const uint BiRgb = 0u;
    private const uint DibRgbColors = 0u;

    private static readonly Guid s_iidIShellItemImageFactory = new("BCC18B79-BA16-442F-80C4-8A59C30C463B");
    private static readonly Guid s_iidIImageList = new("46EB5926-582E-4017-9FDF-E8998DAA0950");

    static HostShellIconExtractor()
    {
        VerifyNativeStructSizes();
    }

    /// <summary>
    /// Extracts the real Windows Explorer icon for <paramref name="hostPath"/> (file, folder,
    /// shortcut, or executable). Safe to call from any thread; automatically ensures STA COM
    /// initialization when invoked outside an STA thread.
    /// </summary>
    public static byte[]? TryExtractIconPng(
        string? hostPath,
        bool isDirectory,
        int targetPixelSize = DefaultIconPixelSize)
    {
        if (string.IsNullOrWhiteSpace(hostPath))
        {
            return null;
        }

        string trimmedPath = hostPath.Trim().Trim('"');
        int clampedSize = Math.Clamp(targetPixelSize, 32, MaxSupportedIconDimension);
        return RunInSta(() => ExtractPathIconOnSta(trimmedPath, isDirectory, clampedSize));
    }

    /// <summary>
    /// Extracts the host Windows Explorer stock Desktop PC icon for desktop-only sandboxes that
    /// were not launched with a specific host file or folder.
    /// </summary>
    public static byte[]? TryExtractDesktopIconPng()
    {
        return RunInSta(ExtractDesktopStockIconOnSta);
    }

    /// <summary>
    /// Performs extraction directly on the caller's thread, assuming COM STA has already been
    /// initialized (for example on a dedicated background STA worker thread).
    /// </summary>
    public static byte[]? TryExtractIconPngOnCurrentStaThread(
        string? hostPath,
        bool isDirectory,
        int targetPixelSize = DefaultIconPixelSize)
    {
        if (string.IsNullOrWhiteSpace(hostPath))
        {
            return ExtractDesktopStockIconOnSta();
        }

        string trimmedPath = hostPath.Trim().Trim('"');
        int clampedSize = Math.Clamp(targetPixelSize, 32, MaxSupportedIconDimension);
        return ExtractPathIconOnSta(trimmedPath, isDirectory, clampedSize);
    }

    internal static bool IsSafeLocalDrivePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        if (path.Length >= 3
            && char.IsAsciiLetter(path[0])
            && path[1] == ':'
            && (path[2] == '\\' || path[2] == '/'))
        {
            return true;
        }

        if (path.Length >= 7
            && path.StartsWith(@"\\?\", StringComparison.Ordinal)
            && char.IsAsciiLetter(path[4])
            && path[5] == ':'
            && path[6] == '\\')
        {
            return true;
        }

        return false;
    }

    private static byte[]? RunInSta(Func<byte[]?> action)
    {
        if (Thread.CurrentThread.GetApartmentState() == ApartmentState.STA)
        {
            int hr = CoInitializeEx(nint.Zero, CoInitApartmentThreaded | CoInitDisableOle1Dde);
            bool shouldUninit = hr is SOk or SFalse;
            try
            {
                return action();
            }
            finally
            {
                if (shouldUninit)
                {
                    CoUninitialize();
                }
            }
        }

        byte[]? result = null;
        var staThread = new Thread(() =>
        {
            int hr = CoInitializeEx(nint.Zero, CoInitApartmentThreaded | CoInitDisableOle1Dde);
            bool shouldUninit = hr is SOk or SFalse;
            try
            {
                if (hr != RpcEChangedMode)
                {
                    result = action();
                }
            }
            finally
            {
                if (shouldUninit)
                {
                    CoUninitialize();
                }
            }
        })
        {
            IsBackground = true,
            Name = "Sandvisor.HostShellIconSta",
        };
        staThread.SetApartmentState(ApartmentState.STA);
        staThread.Start();
        staThread.Join();
        return result;
    }

    private static byte[]? ExtractPathIconOnSta(string path, bool isDirectory, int pixelSize)
    {
        try
        {
            bool existsOnLocalDisk = false;
            if (IsSafeLocalDrivePath(path))
            {
                if (Directory.Exists(path))
                {
                    existsOnLocalDisk = true;
                    isDirectory = true;
                }
                else if (File.Exists(path))
                {
                    existsOnLocalDisk = true;
                    isDirectory = false;
                }
            }

            if (existsOnLocalDisk)
            {
                byte[]? shellItemIcon = TryExtractViaShellItemImageFactory(path, pixelSize);
                if (shellItemIcon is not null)
                {
                    return shellItemIcon;
                }

                byte[]? liveSystemListIcon = TryExtractViaSystemImageList(
                    path,
                    isDirectory,
                    useFileAttributesOnly: false);
                if (liveSystemListIcon is not null)
                {
                    return liveSystemListIcon;
                }
            }

            // File moved/deleted, UNC/device path, or live item lookup unavailable: resolve the exact
            // host Explorer file-type or folder icon without touching disk or network.
            string lookupName = ExtractFileAttributesLookupName(path, isDirectory);
            return TryExtractViaSystemImageList(lookupName, isDirectory, useFileAttributesOnly: true);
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

    private static unsafe byte[]? TryExtractViaShellItemImageFactory(string path, int pixelSize)
    {
        Guid iid = s_iidIShellItemImageFactory;
        int hr = SHCreateItemFromParsingName(path, nint.Zero, in iid, out nint factoryPtr);
        if (hr < 0 || factoryPtr == nint.Zero)
        {
            return null;
        }

        try
        {
            // IShellItemImageFactory inherits IUnknown (slots 0..2); GetImage is vtable slot 3.
            nint* vtable = *(nint**)factoryPtr;
            var getImage = (delegate* unmanaged[Stdcall]<nint, Win32Size, uint, nint*, int>)vtable[3];

            nint hBitmap = nint.Zero;
            var requestedSize = new Win32Size { Cx = pixelSize, Cy = pixelSize };
            int imageHr = getImage(factoryPtr, requestedSize, SiigbfIconOnly, &hBitmap);
            if (imageHr < 0 || hBitmap == nint.Zero)
            {
                return null;
            }

            try
            {
                return ExtractHBitmapToPng(hBitmap);
            }
            finally
            {
                _ = DeleteObject(hBitmap);
            }
        }
        finally
        {
            ReleaseComPointer(factoryPtr);
        }
    }

    private static unsafe byte[]? TryExtractViaSystemImageList(
        string path,
        bool isDirectory,
        bool useFileAttributesOnly)
    {
        uint attributes = isDirectory ? FileAttributeDirectory : FileAttributeNormal;
        uint flags = ShgfiSysIconIndex | (useFileAttributesOnly ? ShgfiUseFileAttributes : 0u);

        ShFileInfoW shfi = default;
        nuint infoResult = SHGetFileInfoW(
            path,
            attributes,
            ref shfi,
            (uint)sizeof(ShFileInfoW),
            flags);

        if (infoResult != 0 && shfi.IIcon >= 0)
        {
            byte[]? extraLarge = TryExtractFromSystemImageListIndex(shfi.IIcon);
            if (extraLarge is not null)
            {
                return extraLarge;
            }
        }

        // Fallback to direct SHGFI_ICON | SHGFI_LARGEICON if SHGetImageList is unavailable.
        shfi = default;
        uint directFlags = ShgfiIcon | ShgfiLargeIcon | (useFileAttributesOnly ? ShgfiUseFileAttributes : 0u);
        infoResult = SHGetFileInfoW(
            path,
            attributes,
            ref shfi,
            (uint)sizeof(ShFileInfoW),
            directFlags);

        if (infoResult == 0 || shfi.HIcon == nint.Zero)
        {
            return null;
        }

        try
        {
            return ExtractHIconToPng(shfi.HIcon);
        }
        finally
        {
            _ = DestroyIcon(shfi.HIcon);
        }
    }

    private static unsafe byte[]? ExtractDesktopStockIconOnSta()
    {
        try
        {
            ShStockIconInfo stockInfo = default;
            stockInfo.CbSize = (uint)sizeof(ShStockIconInfo);
            int hr = SHGetStockIconInfo(SiidDesktopPc, ShgsiSysIconIndex, ref stockInfo);
            if (hr >= 0 && stockInfo.ISysImageIndex >= 0)
            {
                byte[]? extraLarge = TryExtractFromSystemImageListIndex(stockInfo.ISysImageIndex);
                if (extraLarge is not null)
                {
                    return extraLarge;
                }
            }

            stockInfo = default;
            stockInfo.CbSize = (uint)sizeof(ShStockIconInfo);
            hr = SHGetStockIconInfo(SiidDesktopPc, ShgsiIcon | ShgsiLargeIcon, ref stockInfo);
            if (hr < 0 || stockInfo.HIcon == nint.Zero)
            {
                return null;
            }

            try
            {
                return ExtractHIconToPng(stockInfo.HIcon);
            }
            finally
            {
                _ = DestroyIcon(stockInfo.HIcon);
            }
        }
        catch (Win32Exception)
        {
            return null;
        }
        catch (ExternalException)
        {
            return null;
        }
    }

    private static byte[]? TryExtractFromSystemImageListIndex(int sysIconIndex)
    {
        Guid iid = s_iidIImageList;
        int hr = SHGetImageList(ShilExtraLarge, in iid, out nint imageListPtr);
        if (hr < 0 || imageListPtr == nint.Zero)
        {
            return null;
        }

        try
        {
            nint hIcon = ImageList_GetIcon(imageListPtr, sysIconIndex, IldTransparent);
            if (hIcon == nint.Zero)
            {
                return null;
            }

            try
            {
                return ExtractHIconToPng(hIcon);
            }
            finally
            {
                _ = DestroyIcon(hIcon);
            }
        }
        finally
        {
            ReleaseComPointer(imageListPtr);
        }
    }

    private static unsafe byte[]? ExtractHBitmapToPng(nint hBitmap)
    {
        Bitmap bmp = default;
        if (GetObjectW(hBitmap, sizeof(Bitmap), &bmp) == 0)
        {
            return null;
        }

        int width = bmp.BmWidth;
        int height = Math.Abs(bmp.BmHeight);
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
            BitmapInfo bmi = default;
            bmi.Header.BiSize = (uint)sizeof(BitmapInfoHeader);
            bmi.Header.BiWidth = width;
            bmi.Header.BiHeight = -height; // Top-down DIB
            bmi.Header.BiPlanes = 1;
            bmi.Header.BiBitCount = 32;
            bmi.Header.BiCompression = BiRgb;

            var bgraPixels = new byte[width * height * 4];
            int copiedLines;
            fixed (byte* pixelPtr = bgraPixels)
            {
                copiedLines = GetDIBits(
                    hdc,
                    hBitmap,
                    start: 0u,
                    lines: (uint)height,
                    bits: pixelPtr,
                    bitmapInfo: ref bmi,
                    usage: DibRgbColors);
            }

            if (copiedLines != height)
            {
                return null;
            }

            bool hasAnyNonZeroAlpha = false;
            for (int i = 3; i < bgraPixels.Length; i += 4)
            {
                if (bgraPixels[i] != 0)
                {
                    hasAnyNonZeroAlpha = true;
                    break;
                }
            }

            if (!hasAnyNonZeroAlpha)
            {
                // Legacy 32-bit RGB bitmap without alpha channel: let system image list HICON path
                // supply the proper transparency mask instead of producing an opaque black box.
                return null;
            }

            PngIconEncoder.UnpremultiplyBgraInPlaceIfNeeded(bgraPixels);
            byte[] pngBytes = PngIconEncoder.EncodeStraightBgraToPng(bgraPixels, width, height);
            return pngBytes.Length <= PngHeaderValidator.MaxIconBytes ? pngBytes : null;
        }
        finally
        {
            _ = ReleaseDC(nint.Zero, hdc);
        }
    }

    private static unsafe byte[]? ExtractHIconToPng(nint hIcon)
    {
        if (!GetIconInfo(hIcon, out IconInfo iconInfo))
        {
            return null;
        }

        try
        {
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
            int height = Math.Abs(colorBitmap.BmHeight);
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

                byte[] pngBytes = PngIconEncoder.EncodeStraightBgraToPng(bgraPixels, width, height);
                return pngBytes.Length <= PngHeaderValidator.MaxIconBytes ? pngBytes : null;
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
            || Math.Abs(maskBitmap.BmHeight) != height)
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

    private static string ExtractFileAttributesLookupName(string path, bool isDirectory)
    {
        if (isDirectory)
        {
            return "folder";
        }

        string trimmed = path.TrimEnd('\\', '/');
        int lastSep = trimmed.LastIndexOfAny(['\\', '/']);
        string leaf = lastSep >= 0 ? trimmed[(lastSep + 1)..] : trimmed;
        return string.IsNullOrWhiteSpace(leaf) || leaf.Contains(':') ? "file" : leaf;
    }

    private static unsafe void ReleaseComPointer(nint comPtr)
    {
        if (comPtr == nint.Zero)
        {
            return;
        }

        nint* vtable = *(nint**)comPtr;
        var release = (delegate* unmanaged[Stdcall]<nint, uint>)vtable[2];
        _ = release(comPtr);
    }

    private static unsafe void VerifyNativeStructSizes()
    {
        if (sizeof(Win32Size) != 8)
        {
            throw new InvalidOperationException($"Win32Size size mismatch: {sizeof(Win32Size)} != 8.");
        }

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

            if (sizeof(ShStockIconInfo) != 544)
            {
                throw new InvalidOperationException($"ShStockIconInfo size mismatch: {sizeof(ShStockIconInfo)} != 544.");
            }
        }
    }

    [LibraryImport("ole32.dll", EntryPoint = "CoInitializeEx")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int CoInitializeEx(nint reserved, uint coInit);

    [LibraryImport("ole32.dll", EntryPoint = "CoUninitialize")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void CoUninitialize();

    [LibraryImport("shell32.dll", EntryPoint = "SHCreateItemFromParsingName", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int SHCreateItemFromParsingName(
        string pszPath,
        nint pbc,
        in Guid riid,
        out nint ppv);

    [LibraryImport("shell32.dll", EntryPoint = "SHGetFileInfoW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial nuint SHGetFileInfoW(
        string path,
        uint fileAttributes,
        ref ShFileInfoW fileInfo,
        uint fileInfoBytes,
        uint flags);

    [LibraryImport("shell32.dll", EntryPoint = "SHGetImageList")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int SHGetImageList(
        int iImageList,
        in Guid riid,
        out nint ppvObj);

    [LibraryImport("shell32.dll", EntryPoint = "SHGetStockIconInfo")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int SHGetStockIconInfo(
        uint siid,
        uint flags,
        ref ShStockIconInfo psii);

    [LibraryImport("comctl32.dll", EntryPoint = "ImageList_GetIcon")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint ImageList_GetIcon(
        nint himl,
        int i,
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
