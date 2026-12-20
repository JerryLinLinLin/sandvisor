using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Sandvisor.App.Services;
using Sandvisor.Core.Localization;

namespace Sandvisor.App.Tray;

/// <summary>
/// Pure Win32 + DWM floating tooltip window matching Sandvisor's <c>ToolTip</c> design tokens
/// (<c>TooltipBgBrush</c>, <c>TooltipBorderBrush</c>, <c>TooltipFgBrush</c>). Uses
/// <c>WS_EX_NOACTIVATE | WS_EX_TRANSPARENT</c> so tooltips never steal focus or block pointer hits,
/// including when explaining disabled action buttons inside the tray hover flyout.
/// </summary>
internal sealed partial class Win32TrayTooltip : IDisposable
{
    private const uint WsPopup = 0x80000000;
    private const uint WsExTopmost = 0x00000008;
    private const uint WsExTransparent = 0x00000020;
    private const uint WsExToolWindow = 0x00000080;
    private const uint WsExNoActivate = 0x08000000;

    private const uint WmPaint = 0x000F;
    private const uint WmEraseBkgnd = 0x0014;
    private const uint WmMouseActivate = 0x0021;
    private const nint MaNoActivate = 3;

    private const uint SwpNoActivate = 0x0010;
    private const uint SwpShowWindow = 0x0040;
    private const int SwHide = 0;
    private const uint MonitorDefaultToNearest = 0x00000002;

    private const int DwmwaWindowCornerPreference = 33;
    private const int DwmwaBorderColor = 34;
    private const int DwmwcpRoundSmall = 3;

    private const int TransparentBkMode = 1;
    private const uint DtCalcRect = 0x00000400;
    private const uint DtWordBreak = 0x00000010;
    private const uint DtLeft = 0x00000000;
    private const uint DtNoPrefix = 0x00000800;
    private const int ClearTypeQuality = 5;
    private const int FwNormal = 400;

    private static readonly string s_windowClassName = "SandvisorWin32TrayTooltip";
    private static readonly ConcurrentDictionary<nint, Win32TrayTooltip> s_instances = new();
    private static int s_classRegistered;

    private nint _hwnd;
    private string _text = string.Empty;
    private bool _isDarkMode;
    private uint _dpi = 96;
    private int _widthPx;
    private int _heightPx;
    private int _padXPx;
    private int _padYPx;
    private bool _isVisible;
    private bool _disposed;

    public bool IsVisible => _isVisible;

    public void ShowForAnchor(
        string text,
        int anchorCenterX,
        int anchorTopY,
        int anchorBottomY,
        bool isDarkMode,
        uint dpi)
    {
        if (_disposed || string.IsNullOrWhiteSpace(text))
        {
            Hide();
            return;
        }

        EnsureWindowCreated();
        if (_hwnd == nint.Zero)
        {
            return;
        }

        _text = text.Trim();
        _isDarkMode = isDarkMode;
        _dpi = dpi >= 96 ? dpi : 96;
        double scale = _dpi / 96.0;
        _padXPx = ScalePx(9, scale);
        _padYPx = ScalePx(5, scale);

        ApplyDwmChrome();
        MeasureText(scale, out int textWidth, out int textHeight);
        _widthPx = textWidth + (_padXPx * 2);
        _heightPx = textHeight + (_padYPx * 2);

        int gapPx = ScalePx(6, scale);
        int posX = anchorCenterX - (_widthPx / 2);
        int posY = anchorTopY - _heightPx - gapPx;

        var pt = new Win32Point { X = anchorCenterX, Y = anchorTopY };
        nint hMonitor = MonitorFromPoint(pt, MonitorDefaultToNearest);
        if (hMonitor != nint.Zero)
        {
            var info = new MonitorInfo { Size = (uint)Marshal.SizeOf<MonitorInfo>() };
            if (GetMonitorInfoW(hMonitor, ref info))
            {
                Win32Rect work = info.WorkArea;
                if (posY < work.Top + gapPx)
                {
                    posY = anchorBottomY + gapPx;
                }

                int minX = work.Left + gapPx;
                int maxX = work.Right - _widthPx - gapPx;
                posX = maxX >= minX ? Math.Clamp(posX, minX, maxX) : work.Left;

                int minY = work.Top + gapPx;
                int maxY = work.Bottom - _heightPx - gapPx;
                posY = maxY >= minY ? Math.Clamp(posY, minY, maxY) : work.Top;
            }
        }

        _ = SetWindowPos(
            _hwnd,
            new nint(-1), // HWND_TOPMOST
            posX,
            posY,
            _widthPx,
            _heightPx,
            SwpNoActivate | SwpShowWindow);
        _isVisible = true;
        _ = InvalidateRect(_hwnd, nint.Zero, erase: false);
    }

    public void Hide()
    {
        if (_hwnd != nint.Zero && _isVisible)
        {
            _isVisible = false;
            _ = ShowWindow(_hwnd, SwHide);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _isVisible = false;

        if (_hwnd != nint.Zero)
        {
            s_instances.TryRemove(_hwnd, out _);
            _ = DestroyWindow(_hwnd);
            _hwnd = nint.Zero;
        }
    }

    private void EnsureWindowCreated()
    {
        if (_hwnd != nint.Zero)
        {
            return;
        }

        EnsureWindowClassRegistered();
        nint hInstance = GetModuleHandleW(null);
        _hwnd = CreateWindowExW(
            WsExTopmost | WsExToolWindow | WsExNoActivate | WsExTransparent,
            s_windowClassName,
            string.Empty,
            WsPopup,
            0,
            0,
            120,
            28,
            nint.Zero,
            nint.Zero,
            hInstance,
            nint.Zero);

        if (_hwnd != nint.Zero)
        {
            s_instances[_hwnd] = this;
        }
    }

    private unsafe void ApplyDwmChrome()
    {
        int cornerPref = DwmwcpRoundSmall;
        _ = DwmSetWindowAttribute(_hwnd, DwmwaWindowCornerPreference, &cornerPref, sizeof(int));

        // Exact SandvisorTheme TooltipBorderBrush (COLORREF = 0x00BBGGRR).
        uint borderColorRef = _isDarkMode
            ? MakeColorRef(0x3C, 0x3F, 0x49)
            : MakeColorRef(0xD5, 0xDC, 0xE6);
        _ = DwmSetWindowAttribute(_hwnd, DwmwaBorderColor, &borderColorRef, sizeof(uint));
    }

    private void MeasureText(double scale, out int width, out int height)
    {
        int maxTextWidth = ScalePx(236, scale);
        width = ScalePx(48, scale);
        height = ScalePx(16, scale);

        nint hdc = GetDC(_hwnd);
        if (hdc == nint.Zero)
        {
            return;
        }

        nint font = CreateTooltipFont();
        nint oldFont = font != nint.Zero ? SelectObject(hdc, font) : nint.Zero;
        try
        {
            var rect = new Win32Rect { Left = 0, Top = 0, Right = maxTextWidth, Bottom = 0 };
            _ = DrawTextW(hdc, _text, _text.Length, ref rect, DtCalcRect | DtWordBreak | DtLeft | DtNoPrefix);
            width = Math.Clamp(rect.Right - rect.Left + ScalePx(2, scale), ScalePx(24, scale), maxTextWidth);
            height = Math.Max(ScalePx(15, scale), rect.Bottom - rect.Top);
        }
        finally
        {
            if (oldFont != nint.Zero)
            {
                _ = SelectObject(hdc, oldFont);
            }

            if (font != nint.Zero)
            {
                _ = DeleteObject(font);
            }

            _ = ReleaseDC(_hwnd, hdc);
        }
    }

    private nint CreateTooltipFont()
    {
        int heightPx = -Math.Max(10, (int)Math.Round(12.0 * _dpi / 96.0));
        string faceName = ResolveFontFaceForLocale(SandvisorLocalizer.EffectiveLanguage);
        return CreateFontW(
            heightPx,
            0,
            0,
            0,
            FwNormal,
            0,
            0,
            0,
            1, // DEFAULT_CHARSET
            0,
            0,
            ClearTypeQuality,
            0,
            faceName);
    }

    private void OnPaint()
    {
        nint hdc = BeginPaint(_hwnd, out PaintStruct ps);
        if (hdc == nint.Zero)
        {
            return;
        }

        try
        {
            // Exact SandvisorTheme TooltipBgBrush & TooltipFgBrush.
            uint bgColor = _isDarkMode
                ? MakeColorRef(0x26, 0x28, 0x2E)
                : MakeColorRef(0xFF, 0xFF, 0xFF);
            uint fgColor = _isDarkMode
                ? MakeColorRef(0xF3, 0xF4, 0xF6)
                : MakeColorRef(0x11, 0x18, 0x27);

            nint bgBrush = CreateSolidBrush(bgColor);
            if (bgBrush != nint.Zero)
            {
                try
                {
                    var fullRect = new Win32Rect { Left = 0, Top = 0, Right = _widthPx, Bottom = _heightPx };
                    _ = FillRect(hdc, in fullRect, bgBrush);
                }
                finally
                {
                    _ = DeleteObject(bgBrush);
                }
            }

            nint font = CreateTooltipFont();
            nint oldFont = font != nint.Zero ? SelectObject(hdc, font) : nint.Zero;
            int prevBkMode = SetBkMode(hdc, TransparentBkMode);
            try
            {
                var textRect = new Win32Rect
                {
                    Left = _padXPx,
                    Top = _padYPx,
                    Right = Math.Max(_padXPx, _widthPx - _padXPx),
                    Bottom = Math.Max(_padYPx, _heightPx - _padYPx),
                };
                _ = SetTextColor(hdc, fgColor);
                _ = DrawTextW(hdc, _text, _text.Length, ref textRect, DtWordBreak | DtLeft | DtNoPrefix);
            }
            finally
            {
                _ = SetBkMode(hdc, prevBkMode);
                if (oldFont != nint.Zero)
                {
                    _ = SelectObject(hdc, oldFont);
                }

                if (font != nint.Zero)
                {
                    _ = DeleteObject(font);
                }
            }
        }
        finally
        {
            _ = EndPaint(_hwnd, in ps);
        }
    }

    private static string ResolveFontFaceForLocale(string? languageCode)
    {
        if (string.Equals(languageCode, SandvisorLocalizer.TraditionalChineseLanguageCode, StringComparison.OrdinalIgnoreCase))
        {
            return "Microsoft JhengHei UI";
        }

        if (string.Equals(languageCode, SandvisorLocalizer.JapaneseLanguageCode, StringComparison.OrdinalIgnoreCase))
        {
            return "Yu Gothic UI";
        }

        if (string.Equals(languageCode, SandvisorLocalizer.SimplifiedChineseLanguageCode, StringComparison.OrdinalIgnoreCase))
        {
            return "Microsoft YaHei UI";
        }

        return "Segoe UI";
    }

    private static int ScalePx(int logicalPx, double scale) => Math.Max(1, (int)Math.Round(logicalPx * scale));

    private static uint MakeColorRef(byte r, byte g, byte b) => (uint)(r | (g << 8) | (b << 16));

    private static void EnsureWindowClassRegistered()
    {
        if (Interlocked.Exchange(ref s_classRegistered, 1) != 0)
        {
            return;
        }

        unsafe
        {
            fixed (char* classNamePtr = s_windowClassName)
            {
                var wc = new WndClassExW
                {
                    Size = (uint)sizeof(WndClassExW),
                    WndProc = &TooltipWndProc,
                    Instance = GetModuleHandleW(null),
                    ClassName = classNamePtr,
                };
                _ = RegisterClassExW(in wc);
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint TooltipWndProc(nint hwnd, uint msg, nuint wParam, nint lParam)
    {
        try
        {
            if (s_instances.TryGetValue(hwnd, out Win32TrayTooltip? tooltip) && !tooltip._disposed)
            {
                switch (msg)
                {
                    case WmEraseBkgnd:
                        return new nint(1);

                    case WmPaint:
                        tooltip.OnPaint();
                        return nint.Zero;

                    case WmMouseActivate:
                        return MaNoActivate;
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("TrayTooltip", $"Tooltip WndProc error: {ex.Message}");
        }

        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Win32Point
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Win32Rect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MonitorInfo
    {
        public uint Size;
        public Win32Rect Monitor;
        public Win32Rect WorkArea;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct PaintStruct
    {
        public nint Hdc;
        public int Erase;
        public Win32Rect PaintRect;
        public int Restore;
        public int IncUpdate;
        public fixed byte Reserved[32];
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct WndClassExW
    {
        public uint Size;
        public uint Style;
        public delegate* unmanaged[Stdcall]<nint, uint, nuint, nint, nint> WndProc;
        public int ClassExtra;
        public int WindowExtra;
        public nint Instance;
        public nint Icon;
        public nint Cursor;
        public nint Background;
        public char* MenuName;
        public char* ClassName;
        public nint IconSmall;
    }

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial ushort RegisterClassExW(in WndClassExW lpwcx);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint CreateWindowExW(
        uint dwExStyle,
        string lpClassName,
        string lpWindowName,
        uint dwStyle,
        int x,
        int y,
        int nWidth,
        int nHeight,
        nint hWndParent,
        nint hMenu,
        nint hInstance,
        nint lpParam);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyWindow(nint hWnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint DefWindowProcW(nint hWnd, uint msg, nuint wParam, nint lParam);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ShowWindow(nint hWnd, int nCmdShow);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetWindowPos(
        nint hWnd,
        nint hWndInsertAfter,
        int x,
        int y,
        int cx,
        int cy,
        uint uFlags);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool InvalidateRect(nint hWnd, nint lpRect, [MarshalAs(UnmanagedType.Bool)] bool erase);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint BeginPaint(nint hWnd, out PaintStruct lpPaint);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EndPaint(nint hWnd, in PaintStruct lpPaint);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetDC(nint hWnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int ReleaseDC(nint hWnd, nint hDc);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int FillRect(nint hDc, in Win32Rect lprc, nint hbr);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int DrawTextW(
        nint hDc,
        string lpchText,
        int cchText,
        ref Win32Rect lprc,
        uint format);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint MonitorFromPoint(Win32Point pt, uint dwFlags);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetMonitorInfoW(nint hMonitor, ref MonitorInfo lpmi);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint CreateSolidBrush(uint color);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint SelectObject(nint hDc, nint h);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeleteObject(nint ho);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int SetBkMode(nint hDc, int mode);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint SetTextColor(nint hDc, uint color);

    [LibraryImport("gdi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint CreateFontW(
        int cHeight,
        int cWidth,
        int cEscapement,
        int cOrientation,
        int cWeight,
        uint bItalic,
        uint bUnderline,
        uint bStrikeOut,
        uint iCharSet,
        uint iOutPrecision,
        uint iClipPrecision,
        uint iQuality,
        uint iPitchAndFamily,
        string pszFaceName);

    [LibraryImport("dwmapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int DwmSetWindowAttribute(
        nint hwnd,
        int dwAttribute,
        void* pvAttribute,
        int cbAttribute);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetModuleHandleW(string? lpModuleName);
}
