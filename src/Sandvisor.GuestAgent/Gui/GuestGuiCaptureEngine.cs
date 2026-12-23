using System.Globalization;
using System.Runtime.InteropServices;
using Sandvisor.Core.Models;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Graphics.Gdi;
using Windows.Win32.Graphics.Imaging;
using Windows.Win32.Storage.Xps;
using Windows.Win32.System.Com;
using Windows.Win32.System.Com.StructuredStorage;
using Windows.Win32.System.Variant;
using Windows.Win32.UI.WindowsAndMessaging;

namespace Sandvisor.GuestAgent.Gui;

internal sealed record GuiCaptureResult(
    GuiScreenshotInfo Screenshot,
    IReadOnlyList<string> Warnings);

internal static unsafe partial class GuestGuiCaptureEngine
{
    private const uint BiRgb = 0u;
    private const uint PwRenderFullContent = 2u;
    private const uint SrcCopyCaptureBlt = (uint)(ROP_CODE.SRCCOPY | ROP_CODE.CAPTUREBLT);
    private const int DefaultJpegQuality = 85;

    // Compact 5x7 uppercase/digit bitmap font for Set-of-Marks (SoM) labels (zero OS font dependency).
    private static readonly Dictionary<char, byte[]> s_font5x7 = new()
    {
        ['0'] = [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        ['1'] = [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        ['2'] = [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        ['3'] = [0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E],
        ['4'] = [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        ['5'] = [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        ['6'] = [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        ['7'] = [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        ['8'] = [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        ['9'] = [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        ['E'] = [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        ['e'] = [0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E],
    };

    public static GuiCaptureResult Capture(
        GuiCommandRequest request,
        IReadOnlyList<GuiElementNode>? annotationElements = null)
    {
        var warnings = new List<string>();
        GuiRect virtualScreen = GuestGuiWindowManager.GetVirtualScreenRect();

        byte[] bgra;
        int srcWidth;
        int srcHeight;
        int originX;
        int originY;
        double dpiScale;
        string captureMethod;
        GuiRect captureRect;

        if (request.Hwnd is long rawHwnd && rawHwnd != 0)
        {
            nint hwnd = (nint)rawHwnd;
            if (!GuestGuiWindowManager.IsValidWindow(hwnd))
            {
                throw new InvalidOperationException($"Window handle 0x{rawHwnd:X} is no longer valid.");
            }

            if (PInvoke.IsIconic(new HWND(hwnd)))
            {
                throw new InvalidOperationException($"Window 0x{rawHwnd:X} is minimized; restore it before capturing.");
            }

            dpiScale = GuestGuiWindowManager.GetDpiScale(hwnd);
            (bgra, srcWidth, srcHeight, originX, originY, captureMethod) = CaptureWindowWithPopups(hwnd, virtualScreen, warnings);
            captureRect = new GuiRect(originX, originY, srcWidth, srcHeight);
        }
        else if (request.Rect is GuiRect explicitRect)
        {
            dpiScale = GuestGuiWindowManager.GetDpiScale();
            GuiRect clamped = ClampRectToBounds(explicitRect, virtualScreen);
            if (clamped.Width <= 0 || clamped.Height <= 0)
            {
                throw new ArgumentException("Capture region does not intersect the virtual screen.");
            }

            bgra = CaptureScreenRegionBitBlt(clamped.X, clamped.Y, clamped.Width, clamped.Height);
            srcWidth = clamped.Width;
            srcHeight = clamped.Height;
            originX = clamped.X;
            originY = clamped.Y;
            captureMethod = "bitblt-region";
            captureRect = clamped;
        }
        else if (request.WindowUnion)
        {
            dpiScale = GuestGuiWindowManager.GetDpiScale();
            IReadOnlyList<GuiWindowInfo> visible = GuestGuiWindowManager.EnumerateWindows(includeAll: false);
            var rects = new List<GuiRect>(visible.Count);
            for (int i = 0; i < visible.Count; i++)
            {
                if (!visible[i].Minimized)
                {
                    rects.Add(visible[i].Rect);
                }
            }

            GuiRect target = GuestGuiGeometry.ComputeWindowUnionRect(rects, virtualScreen) ?? virtualScreen;
            bgra = CaptureScreenRegionBitBlt(target.X, target.Y, target.Width, target.Height);
            srcWidth = target.Width;
            srcHeight = target.Height;
            originX = target.X;
            originY = target.Y;
            captureMethod = "bitblt-window-union";
            captureRect = target;
        }
        else
        {
            dpiScale = GuestGuiWindowManager.GetDpiScale();
            bgra = CaptureScreenRegionBitBlt(virtualScreen.X, virtualScreen.Y, virtualScreen.Width, virtualScreen.Height);
            srcWidth = virtualScreen.Width;
            srcHeight = virtualScreen.Height;
            originX = virtualScreen.X;
            originY = virtualScreen.Y;
            captureMethod = "bitblt-desktop";
            captureRect = virtualScreen;
        }

        if (request.Annotate && annotationElements is { Count: > 0 })
        {
            DrawSetOfMarksAnnotations(bgra, srcWidth, srcHeight, originX, originY, annotationElements);
        }

        string requestedFormat = string.Equals(request.ImageFormat, GuiImageFormats.Jpeg, StringComparison.OrdinalIgnoreCase)
            ? GuiImageFormats.Jpeg
            : GuiImageFormats.Png;
        int jpegQuality = Math.Clamp(request.JpegQuality ?? DefaultJpegQuality, 30, 100);
        int requestedMaxWidth = request.MaxWidth ?? GuestGuiGeometry.DefaultMaxImageWidth;

        (byte[] encodedBytes, int outWidth, int outHeight, string effectiveFormat) = EncodeWithinBudget(
            bgra,
            srcWidth,
            srcHeight,
            requestedMaxWidth,
            requestedFormat,
            jpegQuality,
            warnings);

        var info = new GuiScreenshotInfo(
            Format: effectiveFormat,
            ImageWidth: outWidth,
            ImageHeight: outHeight,
            SourceWidth: srcWidth,
            SourceHeight: srcHeight,
            OriginX: originX,
            OriginY: originY,
            DpiScale: dpiScale,
            ByteLength: encodedBytes.Length,
            DataBase64: Convert.ToBase64String(encodedBytes),
            CaptureMethod: captureMethod,
            CaptureRect: captureRect);

        return new GuiCaptureResult(info, warnings);
    }

    internal static bool IsMostlyBlackBgra(ReadOnlySpan<byte> bgra)
    {
        if (bgra.Length < 16)
        {
            return true;
        }

        int pixelCount = bgra.Length / 4;
        int stride = Math.Max(1, pixelCount / 1024);
        int sampled = 0;
        int nonBlack = 0;

        for (int p = 0; p < pixelCount; p += stride)
        {
            int idx = p * 4;
            sampled++;
            if (bgra[idx] > 4 || bgra[idx + 1] > 4 || bgra[idx + 2] > 4)
            {
                nonBlack++;
                if (nonBlack >= 4)
                {
                    return false;
                }
            }
        }

        return sampled > 0 && nonBlack < 4;
    }

    internal static byte[] EncodeBgraWithWic(
        ReadOnlySpan<byte> bgra,
        int sourceWidth,
        int sourceHeight,
        int targetWidth,
        int targetHeight,
        bool asJpeg,
        int jpegQuality)
    {
        if (sourceWidth <= 0 || sourceHeight <= 0 || targetWidth <= 0 || targetHeight <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(sourceWidth), "Image dimensions must be positive.");
        }

        int expectedLen = checked(sourceWidth * sourceHeight * 4);
        if (bgra.Length < expectedLen)
        {
            throw new ArgumentException("BGRA pixel buffer is smaller than width * height * 4.", nameof(bgra));
        }

        bool comInitHere = false;
        HRESULT coHr = PInvoke.CoInitializeEx(null, COINIT.COINIT_APARTMENTTHREADED);
        if (coHr.Succeeded)
        {
            comInitHere = true;
        }

        IWICImagingFactory* factory = null;
        IWICBitmap* bitmap = null;
        IWICBitmapScaler* scaler = null;
        IWICStream* wicStream = null;
        IWICBitmapEncoder* encoder = null;
        IWICBitmapFrameEncode* frame = null;
        IPropertyBag2* propBag = null;
        IStream* memStream = null;

        try
        {
            Guid clsidFactory = PInvoke.CLSID_WICImagingFactory;
            Guid iidFactory = IWICImagingFactory.IID_Guid;
            HRESULT hr = PInvoke.CoCreateInstance(
                &clsidFactory,
                null,
                CLSCTX.CLSCTX_INPROC_SERVER,
                &iidFactory,
                (void**)&factory);
            hr.ThrowOnFailure();

            Guid pixelFormatBgra = PInvoke.GUID_WICPixelFormat32bppBGRA;
            fixed (byte* pixelPtr = bgra)
            {
                factory->CreateBitmapFromMemory(
                    (uint)sourceWidth,
                    (uint)sourceHeight,
                    &pixelFormatBgra,
                    (uint)(sourceWidth * 4),
                    (uint)expectedLen,
                    pixelPtr,
                    &bitmap);
            }

            IWICBitmapSource* source = (IWICBitmapSource*)bitmap;
            if (targetWidth != sourceWidth || targetHeight != sourceHeight)
            {
                factory->CreateBitmapScaler(&scaler);
                scaler->Initialize(
                    source,
                    (uint)targetWidth,
                    (uint)targetHeight,
                    WICBitmapInterpolationMode.WICBitmapInterpolationModeFant);
                source = (IWICBitmapSource*)scaler;
            }

            int streamHr = CreateStreamOnHGlobal(nint.Zero, fDeleteOnRelease: true, out nint rawMemStream);
            Marshal.ThrowExceptionForHR(streamHr);
            memStream = (IStream*)rawMemStream;

            Guid containerFormat = asJpeg ? PInvoke.GUID_ContainerFormatJpeg : PInvoke.GUID_ContainerFormatPng;
            encoder = factory->CreateEncoder(&containerFormat, null);
            encoder->Initialize(memStream, WICBitmapEncoderCacheOption.WICBitmapEncoderNoCache);
            encoder->CreateNewFrame(&frame, &propBag);

            if (asJpeg && propBag is not null)
            {
                fixed (char* qualityName = "ImageQuality")
                {
                    PROPBAG2 propOption = default;
                    propOption.pstrName = new PWSTR(qualityName);
                    VARIANT propVal = default;
                    propVal.Anonymous.Anonymous.vt = VARENUM.VT_R4;
                    propVal.Anonymous.Anonymous.Anonymous.fltVal = Math.Clamp(jpegQuality / 100.0f, 0.3f, 1.0f);
                    propBag->Write(1, &propOption, &propVal);
                }
            }

            frame->Initialize(propBag);
            frame->SetSize((uint)targetWidth, (uint)targetHeight);

            Guid outFormat = asJpeg ? PInvoke.GUID_WICPixelFormat24bppBGR : PInvoke.GUID_WICPixelFormat32bppBGRA;
            frame->SetPixelFormat(&outFormat);
            frame->WriteSource(source, null);
            frame->Commit();
            encoder->Commit();

            STATSTG stat = default;
            memStream->Stat(&stat, (uint)STATFLAG.STATFLAG_NONAME);
            const ulong MaxIntermediateEncodedBytes = 64UL * 1024 * 1024;
            if (stat.cbSize == 0 || stat.cbSize > MaxIntermediateEncodedBytes)
            {
                throw new InvalidOperationException($"Encoded image stream length {stat.cbSize} is out of bounds.");
            }

            ulong newPos = 0;
            memStream->Seek(0, SeekOrigin.Begin, &newPos);

            byte[] output = new byte[(int)stat.cbSize];
            uint totalRead = 0;
            fixed (byte* outPtr = output)
            {
                while (totalRead < output.Length)
                {
                    uint chunkRead = 0;
                    HRESULT readHr = memStream->Read(outPtr + totalRead, (uint)(output.Length - totalRead), &chunkRead);
                    readHr.ThrowOnFailure();
                    if (chunkRead == 0)
                    {
                        break;
                    }

                    totalRead += chunkRead;
                }
            }

            if (totalRead != output.Length)
            {
                throw new InvalidOperationException(
                    $"WIC image stream truncated: read {totalRead} of {output.Length} bytes.");
            }

            return output;
        }
        finally
        {
            if (propBag is not null)
            {
                _ = propBag->Release();
            }

            if (frame is not null)
            {
                _ = frame->Release();
            }

            if (encoder is not null)
            {
                _ = encoder->Release();
            }

            if (wicStream is not null)
            {
                _ = wicStream->Release();
            }

            if (memStream is not null)
            {
                _ = memStream->Release();
            }

            if (scaler is not null)
            {
                _ = scaler->Release();
            }

            if (bitmap is not null)
            {
                _ = bitmap->Release();
            }

            if (factory is not null)
            {
                _ = factory->Release();
            }

            if (comInitHere)
            {
                PInvoke.CoUninitialize();
            }
        }
    }

    private static (byte[] Bgra, int Width, int Height, int OriginX, int OriginY, string Method) CaptureWindowWithPopups(
        nint hwnd,
        GuiRect virtualScreen,
        List<string> warnings)
    {
        GuiRect mainBounds = GuestGuiWindowManager.GetWindowBounds(hwnd);
        if (mainBounds.Width <= 0 || mainBounds.Height <= 0)
        {
            throw new InvalidOperationException($"Window 0x{hwnd.ToInt64():X} has empty bounds.");
        }

        IReadOnlyList<GuiWindowInfo> popups = GuestGuiWindowManager.FindOwnedAndSamePidPopups(hwnd);
        var rects = new List<GuiRect>(1 + popups.Count) { mainBounds };
        for (int i = 0; i < popups.Count; i++)
        {
            rects.Add(popups[i].Rect);
        }

        GuiRect union = GuestGuiGeometry.ComputeWindowUnionRect(rects, virtualScreen) ?? mainBounds;

        // Try PrintWindow on the main window first (works even when occluded for Win32/Chromium/Electron/WPF).
        bool printed = TryCaptureSingleWindowPrintWindow(hwnd, out byte[] mainBgra, out int mainW, out int mainH, out GuiRect rawWinRect);
        bool mainBlack = !printed || IsMostlyBlackBgra(mainBgra);

        if (!mainBlack && popups.Count == 0)
        {
            // Crop PrintWindow's full window rect to DWM extended frame bounds if strictly inside.
            (byte[] cropped, int cw, int ch, int cx, int cy) = CropToFrameBounds(mainBgra, mainW, mainH, rawWinRect, mainBounds);
            return (cropped, cw, ch, cx, cy, "printwindow");
        }

        if (!mainBlack && popups.Count > 0)
        {
            // Composite main window + owned/same-PID popups in Z-order onto union canvas.
            byte[] canvas = new byte[checked(union.Width * union.Height * 4)];
            (byte[] croppedMain, int cmw, int cmh, int cmx, int cmy) = CropToFrameBounds(mainBgra, mainW, mainH, rawWinRect, mainBounds);
            BlitBgra(canvas, union.Width, union.Height, union.X, union.Y, croppedMain, cmw, cmh, cmx, cmy);

            // Popups come topmost-first from EnumWindows; draw bottom-to-top.
            for (int i = popups.Count - 1; i >= 0; i--)
            {
                GuiWindowInfo popup = popups[i];
                if (TryCaptureSingleWindowPrintWindow((nint)popup.Hwnd, out byte[] popBgra, out int pw, out int ph, out GuiRect popRaw)
                    && !IsMostlyBlackBgra(popBgra))
                {
                    BlitBgra(canvas, union.Width, union.Height, union.X, union.Y, popBgra, pw, ph, popRaw.X, popRaw.Y);
                }
                else
                {
                    GuiRect clampedPop = ClampRectToBounds(popup.Rect, virtualScreen);
                    if (clampedPop.Width > 0 && clampedPop.Height > 0)
                    {
                        byte[] fallbackPop = CaptureScreenRegionBitBlt(clampedPop.X, clampedPop.Y, clampedPop.Width, clampedPop.Height);
                        BlitBgra(canvas, union.Width, union.Height, union.X, union.Y, fallbackPop, clampedPop.Width, clampedPop.Height, clampedPop.X, clampedPop.Y);
                    }
                }
            }

            return (canvas, union.Width, union.Height, union.X, union.Y, "printwindow-composited");
        }

        // DirectComposition / WinUI3 / UWP surface returned black via PrintWindow:
        // bring window to front so screen-region BitBlt(SRCCOPY | CAPTUREBLT) captures the live DWM composition cleanly.
        bool broughtFront = GuestGuiWindowManager.TryBringWindowToForeground(hwnd);
        if (!broughtFront)
        {
            warnings.Add("PrintWindow returned a blank DirectComposition surface and foreground activation was blocked; screen-region capture may include overlapping windows.");
        }
        else
        {
            Thread.Sleep(40);
        }

        GuiRect clampedUnion = ClampRectToBounds(union, virtualScreen);
        if (clampedUnion.Width <= 0 || clampedUnion.Height <= 0)
        {
            throw new InvalidOperationException($"Window 0x{hwnd.ToInt64():X} is off-screen and cannot be captured via BitBlt fallback.");
        }

        byte[] fallbackBgra = CaptureScreenRegionBitBlt(clampedUnion.X, clampedUnion.Y, clampedUnion.Width, clampedUnion.Height);
        return (fallbackBgra, clampedUnion.Width, clampedUnion.Height, clampedUnion.X, clampedUnion.Y, "bitblt-fallback");
    }

    private static bool TryCaptureSingleWindowPrintWindow(
        nint hwnd,
        out byte[] bgra,
        out int width,
        out int height,
        out GuiRect rawRect)
    {
        bgra = [];
        width = 0;
        height = 0;
        rawRect = default;

        var nativeHwnd = new HWND(hwnd);
        if (GuestGuiWindowManager.IsHungWindow(hwnd))
        {
            return false;
        }

        if (!PInvoke.GetWindowRect(nativeHwnd, out RECT r))
        {
            return false;
        }

        int w = r.right - r.left;
        int h = r.bottom - r.top;
        if (w <= 0 || h <= 0 || w > GuestGuiGeometry.MaxScreenshotDimension || h > GuestGuiGeometry.MaxScreenshotDimension)
        {
            return false;
        }

        rawRect = new GuiRect(r.left, r.top, w, h);

        HDC screenDc = PInvoke.GetDC(HWND.Null);
        if (screenDc.IsNull)
        {
            return false;
        }

        HDC memDc = default;
        HBITMAP hBitmap = default;
        HGDIOBJ oldObj = default;
        try
        {
            memDc = PInvoke.CreateCompatibleDC(screenDc);
            if (memDc.IsNull)
            {
                return false;
            }

            BITMAPINFO bmi = default;
            bmi.bmiHeader.biSize = (uint)sizeof(BITMAPINFOHEADER);
            bmi.bmiHeader.biWidth = w;
            bmi.bmiHeader.biHeight = -h; // Top-down DIB.
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BiRgb;

            void* bits = null;
            hBitmap = PInvoke.CreateDIBSection(memDc, &bmi, DIB_USAGE.DIB_RGB_COLORS, &bits, HANDLE.Null, 0);
            if (hBitmap.IsNull || bits is null)
            {
                return false;
            }

            oldObj = PInvoke.SelectObject(memDc, new HGDIOBJ(hBitmap.Value));
            BOOL ok = PInvoke.PrintWindow(nativeHwnd, memDc, (PRINT_WINDOW_FLAGS)PwRenderFullContent);
            if (!ok)
            {
                return false;
            }

            int byteLen = checked(w * h * 4);
            bgra = new byte[byteLen];
            Marshal.Copy((nint)bits, bgra, 0, byteLen);
            ForceOpaqueAlpha(bgra);
            width = w;
            height = h;
            return true;
        }
        finally
        {
            if (!oldObj.IsNull && !memDc.IsNull)
            {
                _ = PInvoke.SelectObject(memDc, oldObj);
            }

            if (!hBitmap.IsNull)
            {
                _ = PInvoke.DeleteObject(new HGDIOBJ(hBitmap.Value));
            }

            if (!memDc.IsNull)
            {
                _ = PInvoke.DeleteDC(memDc);
            }

            _ = PInvoke.ReleaseDC(HWND.Null, screenDc);
        }
    }

    private static byte[] CaptureScreenRegionBitBlt(int x, int y, int width, int height)
    {
        if (width <= 0 || height <= 0 || width > GuestGuiGeometry.MaxScreenshotDimension || height > GuestGuiGeometry.MaxScreenshotDimension)
        {
            throw new ArgumentOutOfRangeException(nameof(width), $"Capture dimensions {width}x{height} are outside allowed bounds.");
        }

        HDC screenDc = PInvoke.GetDC(HWND.Null);
        if (screenDc.IsNull)
        {
            throw new InvalidOperationException("Failed to acquire screen device context for BitBlt.");
        }

        HDC memDc = default;
        HBITMAP hBitmap = default;
        HGDIOBJ oldObj = default;
        try
        {
            memDc = PInvoke.CreateCompatibleDC(screenDc);
            if (memDc.IsNull)
            {
                throw new InvalidOperationException("CreateCompatibleDC failed.");
            }

            BITMAPINFO bmi = default;
            bmi.bmiHeader.biSize = (uint)sizeof(BITMAPINFOHEADER);
            bmi.bmiHeader.biWidth = width;
            bmi.bmiHeader.biHeight = -height; // Top-down DIB.
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BiRgb;

            void* bits = null;
            hBitmap = PInvoke.CreateDIBSection(memDc, &bmi, DIB_USAGE.DIB_RGB_COLORS, &bits, HANDLE.Null, 0);
            if (hBitmap.IsNull || bits is null)
            {
                throw new InvalidOperationException("CreateDIBSection failed.");
            }

            oldObj = PInvoke.SelectObject(memDc, new HGDIOBJ(hBitmap.Value));
            if (!PInvoke.BitBlt(memDc, 0, 0, width, height, screenDc, x, y, (ROP_CODE)SrcCopyCaptureBlt))
            {
                int err = Marshal.GetLastPInvokeError();
                throw new InvalidOperationException($"BitBlt(SRCCOPY|CAPTUREBLT) failed with Win32 error {err}.");
            }

            int byteLen = checked(width * height * 4);
            byte[] bgra = new byte[byteLen];
            Marshal.Copy((nint)bits, bgra, 0, byteLen);
            ForceOpaqueAlpha(bgra);
            return bgra;
        }
        finally
        {
            if (!oldObj.IsNull && !memDc.IsNull)
            {
                _ = PInvoke.SelectObject(memDc, oldObj);
            }

            if (!hBitmap.IsNull)
            {
                _ = PInvoke.DeleteObject(new HGDIOBJ(hBitmap.Value));
            }

            if (!memDc.IsNull)
            {
                _ = PInvoke.DeleteDC(memDc);
            }

            _ = PInvoke.ReleaseDC(HWND.Null, screenDc);
        }
    }

    private static (byte[] Bytes, int OutWidth, int OutHeight, string EffectiveFormat) EncodeWithinBudget(
        byte[] bgra,
        int srcWidth,
        int srcHeight,
        int requestedMaxWidth,
        string requestedFormat,
        int jpegQuality,
        List<string> warnings)
    {
        bool asJpeg = string.Equals(requestedFormat, GuiImageFormats.Jpeg, StringComparison.OrdinalIgnoreCase);
        (int targetW, int targetH) = GuestGuiGeometry.ComputeScaledDimensions(srcWidth, srcHeight, requestedMaxWidth);
        byte[] encoded = EncodeBgraWithWic(bgra, srcWidth, srcHeight, targetW, targetH, asJpeg, jpegQuality);

        if (encoded.Length <= GuestGuiGeometry.MaxRawScreenshotBytes)
        {
            return (encoded, targetW, targetH, requestedFormat);
        }

        // Fall back to JPEG(q=85) if PNG exceeded 8 MiB raw budget.
        if (!asJpeg)
        {
            byte[] jpegFallback = EncodeBgraWithWic(bgra, srcWidth, srcHeight, targetW, targetH, asJpeg: true, jpegQuality: 85);
            if (jpegFallback.Length <= GuestGuiGeometry.MaxRawScreenshotBytes)
            {
                warnings.Add(string.Create(
                    CultureInfo.InvariantCulture,
                    $"PNG screenshot exceeded {GuestGuiGeometry.MaxRawScreenshotBytes / (1024 * 1024)} MiB budget ({encoded.Length} bytes); encoded as JPEG instead."));
                return (jpegFallback, targetW, targetH, GuiImageFormats.Jpeg);
            }

            encoded = jpegFallback;
            asJpeg = true;
            requestedFormat = GuiImageFormats.Jpeg;
        }

        // Progressively scale down until safely within budget.
        int fallbackMaxW = Math.Min(targetW, 1280);
        while (encoded.Length > GuestGuiGeometry.MaxRawScreenshotBytes && fallbackMaxW >= 480)
        {
            fallbackMaxW = (fallbackMaxW * 3) / 4;
            (targetW, targetH) = GuestGuiGeometry.ComputeScaledDimensions(srcWidth, srcHeight, fallbackMaxW);
            encoded = EncodeBgraWithWic(bgra, srcWidth, srcHeight, targetW, targetH, asJpeg: true, jpegQuality: 80);
        }

        if (encoded.Length > GuestGuiGeometry.MaxRawScreenshotBytes)
        {
            throw new InvalidOperationException($"Screenshot remains larger than {GuestGuiGeometry.MaxRawScreenshotBytes} bytes after downscaling.");
        }

        warnings.Add(string.Create(
            CultureInfo.InvariantCulture,
            $"Screenshot was downscaled to {targetW}x{targetH} JPEG to fit the {GuestGuiGeometry.MaxRawScreenshotBytes / (1024 * 1024)} MiB transport budget."));
        return (encoded, targetW, targetH, GuiImageFormats.Jpeg);
    }

    private static (byte[] Pixels, int Width, int Height, int OriginX, int OriginY) CropToFrameBounds(
        byte[] bgra,
        int width,
        int height,
        GuiRect rawRect,
        GuiRect frameBounds)
    {
        int offsetX = frameBounds.X - rawRect.X;
        int offsetY = frameBounds.Y - rawRect.Y;
        if (offsetX < 0 || offsetY < 0
            || offsetX + frameBounds.Width > width
            || offsetY + frameBounds.Height > height
            || (offsetX == 0 && offsetY == 0 && frameBounds.Width == width && frameBounds.Height == height))
        {
            return (bgra, width, height, rawRect.X, rawRect.Y);
        }

        byte[] cropped = new byte[checked(frameBounds.Width * frameBounds.Height * 4)];
        int srcStride = width * 4;
        int dstStride = frameBounds.Width * 4;
        for (int row = 0; row < frameBounds.Height; row++)
        {
            Buffer.BlockCopy(
                bgra,
                (offsetY + row) * srcStride + (offsetX * 4),
                cropped,
                row * dstStride,
                dstStride);
        }

        return (cropped, frameBounds.Width, frameBounds.Height, frameBounds.X, frameBounds.Y);
    }

    private static void BlitBgra(
        byte[] dst,
        int dstWidth,
        int dstHeight,
        int dstOriginX,
        int dstOriginY,
        byte[] src,
        int srcWidth,
        int srcHeight,
        int srcOriginX,
        int srcOriginY)
    {
        int startX = srcOriginX - dstOriginX;
        int startY = srcOriginY - dstOriginY;

        int clipLeft = Math.Max(0, startX);
        int clipTop = Math.Max(0, startY);
        int clipRight = Math.Min(dstWidth, startX + srcWidth);
        int clipBottom = Math.Min(dstHeight, startY + srcHeight);
        if (clipRight <= clipLeft || clipBottom <= clipTop)
        {
            return;
        }

        int copyBytes = (clipRight - clipLeft) * 4;
        int srcOffsetX = (clipLeft - startX) * 4;
        for (int y = clipTop; y < clipBottom; y++)
        {
            int srcY = y - startY;
            Buffer.BlockCopy(
                src,
                srcY * srcWidth * 4 + srcOffsetX,
                dst,
                y * dstWidth * 4 + (clipLeft * 4),
                copyBytes);
        }
    }

    private static GuiRect ClampRectToBounds(GuiRect rect, GuiRect bounds)
    {
        if (rect.Width <= 0 || rect.Height <= 0 || bounds.Width <= 0 || bounds.Height <= 0)
        {
            return default;
        }

        long boundsLeft = bounds.X;
        long boundsTop = bounds.Y;
        long boundsRight = (long)bounds.X + bounds.Width;
        long boundsBottom = (long)bounds.Y + bounds.Height;

        long left = Math.Clamp((long)rect.X, boundsLeft, boundsRight);
        long top = Math.Clamp((long)rect.Y, boundsTop, boundsBottom);
        long right = Math.Clamp((long)rect.X + rect.Width, boundsLeft, boundsRight);
        long bottom = Math.Clamp((long)rect.Y + rect.Height, boundsTop, boundsBottom);
        return new GuiRect((int)left, (int)top, (int)Math.Max(0L, right - left), (int)Math.Max(0L, bottom - top));
    }

    private static void ForceOpaqueAlpha(byte[] bgra)
    {
        for (int i = 3; i < bgra.Length; i += 4)
        {
            bgra[i] = 255;
        }
    }

    internal static void DrawSetOfMarksAnnotations(
        byte[] bgra,
        int width,
        int height,
        int originX,
        int originY,
        IReadOnlyList<GuiElementNode> elements)
    {
        for (int i = 0; i < elements.Count; i++)
        {
            DrawNodeRecursive(bgra, width, height, originX, originY, elements[i]);
        }
    }

    private static void DrawNodeRecursive(
        byte[] bgra,
        int width,
        int height,
        int originX,
        int originY,
        GuiElementNode node)
    {
        if (!string.IsNullOrWhiteSpace(node.Ref) && node.Rect.Width >= 4 && node.Rect.Height >= 4)
        {
            int x1 = node.Rect.X - originX;
            int y1 = node.Rect.Y - originY;
            int x2 = x1 + node.Rect.Width - 1;
            int y2 = y1 + node.Rect.Height - 1;

            if (x2 >= 0 && y2 >= 0 && x1 < width && y1 < height)
            {
                // High-contrast orange/red box border (BGRA: B=32, G=96, R=245, A=255).
                DrawRectOutline(bgra, width, height, x1, y1, x2, y2, 32, 96, 245);
                DrawLabelTag(bgra, width, height, Math.Max(0, x1), Math.Max(0, y1), node.Ref);
            }
        }

        if (node.Children is not null)
        {
            for (int i = 0; i < node.Children.Count; i++)
            {
                DrawNodeRecursive(bgra, width, height, originX, originY, node.Children[i]);
            }
        }
    }

    private static void DrawRectOutline(byte[] bgra, int width, int height, int x1, int y1, int x2, int y2, byte b, byte g, byte r)
    {
        int cx1 = Math.Clamp(x1, 0, width - 1);
        int cy1 = Math.Clamp(y1, 0, height - 1);
        int cx2 = Math.Clamp(x2, 0, width - 1);
        int cy2 = Math.Clamp(y2, 0, height - 1);

        for (int x = cx1; x <= cx2; x++)
        {
            SetPixel(bgra, width, height, x, cy1, b, g, r);
            SetPixel(bgra, width, height, x, cy2, b, g, r);
        }

        for (int y = cy1; y <= cy2; y++)
        {
            SetPixel(bgra, width, height, cx1, y, b, g, r);
            SetPixel(bgra, width, height, cx2, y, b, g, r);
        }
    }

    private static void DrawLabelTag(byte[] bgra, int width, int height, int x, int y, string label)
    {
        const int glyphW = 6;
        const int glyphH = 7;
        int tagW = Math.Min(width - x, label.Length * glyphW + 4);
        int tagH = Math.Min(height - y, glyphH + 4);
        if (tagW <= 2 || tagH <= 2)
        {
            return;
        }

        for (int py = y; py < y + tagH; py++)
        {
            for (int px = x; px < x + tagW; px++)
            {
                SetPixel(bgra, width, height, px, py, 20, 70, 225);
            }
        }

        int cursorX = x + 2;
        int cursorY = y + 2;
        for (int i = 0; i < label.Length; i++)
        {
            if (s_font5x7.TryGetValue(label[i], out byte[]? rows))
            {
                for (int r = 0; r < rows.Length; r++)
                {
                    byte bits = rows[r];
                    for (int c = 0; c < 5; c++)
                    {
                        if ((bits & (1 << (4 - c))) != 0)
                        {
                            SetPixel(bgra, width, height, cursorX + c, cursorY + r, 255, 255, 255);
                        }
                    }
                }
            }

            cursorX += glyphW;
        }
    }

    private static void SetPixel(byte[] bgra, int width, int height, int x, int y, byte b, byte g, byte r)
    {
        if (x < 0 || y < 0 || x >= width || y >= height)
        {
            return;
        }

        int idx = (y * width + x) * 4;
        bgra[idx] = b;
        bgra[idx + 1] = g;
        bgra[idx + 2] = r;
        bgra[idx + 3] = 255;
    }

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int CreateStreamOnHGlobal(
        nint hGlobal,
        [MarshalAs(UnmanagedType.Bool)] bool fDeleteOnRelease,
        out nint ppstm);
}
