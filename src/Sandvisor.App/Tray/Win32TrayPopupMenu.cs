using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Localization;

namespace Sandvisor.App.Tray;

/// <summary>
/// Pure Win32 + DWM + GDI Windows 11 rounded right-click tray popup menu with automatic
/// Light/Dark theme parity, ClearType localized typography, per-monitor DPI scaling, and
/// zero Avalonia/Skia/GPU dependencies.
/// </summary>
internal sealed partial class Win32TrayPopupMenu : IDisposable
{
    private const uint WsPopup = 0x80000000;
    private const uint WsExTopmost = 0x00000008;
    private const uint WsExToolWindow = 0x00000080;

    private const uint WmPaint = 0x000F;
    private const uint WmEraseBkgnd = 0x0014;
    private const uint WmActivate = 0x0006;
    private const uint WmKeyDown = 0x0100;
    private const uint WmMouseMove = 0x0200;
    private const uint WmLButtonUp = 0x0202;
    private const uint WmMouseLeave = 0x02A3;

    private const uint WaInactive = 0;
    private const uint VkEscape = 0x1B;
    private const uint VkReturn = 0x0D;
    private const uint VkUp = 0x26;
    private const uint VkDown = 0x28;

    private const uint TmeLeave = 0x00000002;
    private const uint MonitorDefaultToNearest = 0x00000002;
    private const uint SwpNoActivate = 0x0010;
    private const uint SwpShowWindow = 0x0040;
    private const int SwHide = 0;
    private const int SwShow = 5;

    private const int DwmwaWindowCornerPreference = 33;
    private const int DwmwaBorderColor = 34;
    private const int DwmwcpRound = 2;

    private const int TransparentBkMode = 1;
    private const uint DtSingleLine = 0x00000020;
    private const uint DtVCenter = 0x00000004;
    private const uint DtLeft = 0x00000000;
    private const uint DtNoPrefix = 0x00000800;
    private const int ClearTypeQuality = 5;
    private const int FwNormal = 400;
    private const int FwMedium = 500;
    private const int PsNull = 5;
    private const int IdcArrow = 32512;

    private const int ItemUpdateIndex = 0;
    private const int ItemOpenIndex = 1;
    private const int ItemExitIndex = 2;
    private const int MdtEffectiveDpi = 0;

    private static readonly string s_windowClassName = "SandvisorWin32TrayPopupMenu";
    private static readonly ConcurrentDictionary<nint, Win32TrayPopupMenu> s_instances = new();
    private static int s_classRegistered;

    private nint _hwnd;
    private int _hoveredIndex = -1;
    private int _widthPx;
    private int _heightPx;
    private int _paddingPx;
    private int _itemHeightPx;
    private int _dividerSlotPx;
    private int _itemRadiusPx;
    private int _itemTextPadXPx;
    private uint _dpi = 96;
    private bool _trackingMouseLeave;
    private bool _isVisible;
    private bool _isDarkMode;
    private string _updateLabel = string.Empty;
    private string _openLabel = "Open Sandvisor";
    private string _exitLabel = "Exit";
    private bool _showingReadyUpdate;
    private volatile string? _readyUpdateVersion;
    private volatile string _themePreference = "system";
    private bool _disposed;

    public event Action? UpdateRequested;

    public event Action? OpenRequested;

    public event Action? ExitRequested;

    public bool IsVisible => _isVisible;

    public void SetReadyUpdateVersion(string? version)
    {
        _readyUpdateVersion = string.IsNullOrWhiteSpace(version) ? null : version.Trim();
    }

    public void SetThemePreference(string? uiTheme)
    {
        _themePreference = string.IsNullOrWhiteSpace(uiTheme) ? "system" : uiTheme.Trim().ToLowerInvariant();
    }

    public void ShowAt(int screenX, int screenY)
    {
        if (_disposed)
        {
            return;
        }

        EnsureWindowCreated();
        if (_hwnd == nint.Zero)
        {
            return;
        }

        string? readyVersion = _readyUpdateVersion;
        _showingReadyUpdate = !string.IsNullOrWhiteSpace(readyVersion);
        _updateLabel = _showingReadyUpdate
            ? AppStrings.Format("Tray.RestartToUpdateFormat", $"v{readyVersion}")
            : string.Empty;
        _openLabel = AppStrings.Get("Tray.OpenApp");
        _exitLabel = AppStrings.Get("Tray.ExitApp");
        _isDarkMode = ResolveEffectiveDarkMode(_themePreference);
        _hoveredIndex = -1;
        _trackingMouseLeave = false;

        ApplyDwmChrome();

        _dpi = ResolveTargetMonitorDpi(screenX, screenY);
        ComputeLayoutAndPosition(screenX, screenY, out int posX, out int posY);

        _ = SetWindowPos(
            _hwnd,
            new nint(-1), // HWND_TOPMOST
            posX,
            posY,
            _widthPx,
            _heightPx,
            SwpShowWindow);
        _isVisible = true;
        _ = ShowWindow(_hwnd, SwShow);
        _ = SetForegroundWindow(_hwnd);
        _ = InvalidateRect(_hwnd, nint.Zero, erase: true);
    }

    public void HideMenu()
    {
        if (_hwnd != nint.Zero && _isVisible)
        {
            _isVisible = false;
            _hoveredIndex = -1;
            _trackingMouseLeave = false;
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
            WsExTopmost | WsExToolWindow,
            s_windowClassName,
            string.Empty,
            WsPopup,
            0,
            0,
            180,
            88,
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
        int cornerPref = DwmwcpRound;
        _ = DwmSetWindowAttribute(_hwnd, DwmwaWindowCornerPreference, &cornerPref, sizeof(int));

        // Exact SandvisorTheme LineStrongBrush border color (COLORREF is 0x00BBGGRR).
        uint borderColorRef = _isDarkMode
            ? MakeColorRef(0x3A, 0x3D, 0x46)
            : MakeColorRef(0xCF, 0xD5, 0xE0);
        _ = DwmSetWindowAttribute(_hwnd, DwmwaBorderColor, &borderColorRef, sizeof(uint));
    }

    private void ComputeLayoutAndPosition(int anchorX, int anchorY, out int posX, out int posY)
    {
        double scale = _dpi / 96.0;
        _paddingPx = ScalePx(5, scale);
        _itemHeightPx = ScalePx(32, scale);
        _dividerSlotPx = ScalePx(7, scale);
        _itemRadiusPx = ScalePx(6, scale);
        _itemTextPadXPx = ScalePx(12, scale);

        int minWidth = ScalePx(168, scale);
        int textWidth = Math.Max(MeasureTextWidth(_openLabel), MeasureTextWidth(_exitLabel));
        if (_showingReadyUpdate)
        {
            textWidth = Math.Max(textWidth, MeasureTextWidth(_updateLabel));
        }

        int desiredWidth = Math.Max(minWidth, textWidth + (_paddingPx * 2) + (_itemTextPadXPx * 2) + ScalePx(12, scale));
        int itemCount = _showingReadyUpdate ? 3 : 2;
        _widthPx = desiredWidth;
        _heightPx = (_paddingPx * 2) + (_itemHeightPx * itemCount) + _dividerSlotPx;

        int gapPx = ScalePx(6, scale);
        posX = anchorX - (_widthPx / 2);
        posY = anchorY - _heightPx - gapPx;

        var pt = new Win32Point { X = anchorX, Y = anchorY };
        nint hMonitor = MonitorFromPoint(pt, MonitorDefaultToNearest);
        if (hMonitor != nint.Zero)
        {
            var info = new MonitorInfo { Size = (uint)Marshal.SizeOf<MonitorInfo>() };
            if (GetMonitorInfoW(hMonitor, ref info))
            {
                Win32Rect work = info.WorkArea;
                if (posY < work.Top)
                {
                    posY = anchorY + gapPx;
                }

                int maxX = Math.Max(work.Left, work.Right - _widthPx);
                int maxY = Math.Max(work.Top, work.Bottom - _heightPx);
                posX = Math.Clamp(posX, work.Left, maxX);
                posY = Math.Clamp(posY, work.Top, maxY);
            }
        }
    }

    private int MeasureTextWidth(string text)
    {
        if (_hwnd == nint.Zero || string.IsNullOrEmpty(text))
        {
            return 0;
        }

        nint hdc = GetDC(_hwnd);
        if (hdc == nint.Zero)
        {
            return 0;
        }

        nint font = CreateMenuFont(FwMedium);
        nint oldFont = font != nint.Zero ? SelectObject(hdc, font) : nint.Zero;
        try
        {
            return GetTextExtentPoint32W(hdc, text, text.Length, out Win32Size size)
                ? size.Width
                : 0;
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

    private nint CreateMenuFont(int weight)
    {
        int heightPx = -Math.Max(11, (int)Math.Round(13.0 * _dpi / 96.0));
        string faceName = ResolveFontFaceForLocale(SandvisorLocalizer.EffectiveLanguage);
        return CreateFontW(
            heightPx,
            0,
            0,
            0,
            weight,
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
            uint bgColor = _isDarkMode
                ? MakeColorRef(0x22, 0x24, 0x28) // ToastBgBrush Dark
                : MakeColorRef(0xFF, 0xFF, 0xFF); // ToastBgBrush Light
            uint dividerColor = _isDarkMode
                ? MakeColorRef(0x2A, 0x2C, 0x32) // LineBrush Dark
                : MakeColorRef(0xE5, 0xE8, 0xEE); // LineBrush Light
            uint textColor = _isDarkMode
                ? MakeColorRef(0xF3, 0xF4, 0xF6) // InkBrush Dark
                : MakeColorRef(0x11, 0x18, 0x27); // InkBrush Light
            uint hoverBgColor = _isDarkMode
                ? MakeColorRef(0x2E, 0x31, 0x38)
                : MakeColorRef(0xEC, 0xEF, 0xF4); // HoverBgBrush Light
            uint dangerTextColor = _isDarkMode
                ? MakeColorRef(0xF8, 0x71, 0x71) // DangerBrush Dark
                : MakeColorRef(0xDC, 0x26, 0x26); // DangerBrush Light
            uint dangerHoverBgColor = _isDarkMode
                ? MakeColorRef(0x3B, 0x1E, 0x22)
                : MakeColorRef(0xFE, 0xF2, 0xF2);
            uint accentTextColor = _isDarkMode
                ? MakeColorRef(0x4B, 0x9E, 0xFF) // AccentTextBrush Dark
                : MakeColorRef(0x00, 0x66, 0xCC); // AccentTextBrush Light
            uint accentSoftBgColor = _isDarkMode
                ? MakeColorRef(0x1A, 0x26, 0x36) // AccentSoftBrush Dark
                : MakeColorRef(0xED, 0xF5, 0xFD); // AccentSoftBrush Light
            uint accentHoverBgColor = _isDarkMode
                ? MakeColorRef(0x1C, 0x2A, 0x3B) // ActiveBgBrush Dark
                : MakeColorRef(0xE8, 0xF2, 0xFC); // ActiveBgBrush Light

            var fullRect = new Win32Rect { Left = 0, Top = 0, Right = _widthPx, Bottom = _heightPx };
            FillSolidRect(hdc, in fullRect, bgColor);

            nint font = CreateMenuFont(FwNormal);
            nint mediumFont = CreateMenuFont(FwMedium);
            nint oldFont = font != nint.Zero ? SelectObject(hdc, font) : nint.Zero;
            int prevBkMode = SetBkMode(hdc, TransparentBkMode);

            try
            {
                if (_showingReadyUpdate)
                {
                    Win32Rect updateRect = GetItemRect(ItemUpdateIndex);
                    FillRoundedRect(
                        hdc,
                        in updateRect,
                        _itemRadiusPx,
                        _hoveredIndex == ItemUpdateIndex ? accentHoverBgColor : accentSoftBgColor);

                    if (mediumFont != nint.Zero)
                    {
                        _ = SelectObject(hdc, mediumFont);
                    }

                    DrawItemText(hdc, in updateRect, _updateLabel, accentTextColor);

                    if (font != nint.Zero)
                    {
                        _ = SelectObject(hdc, font);
                    }
                }

                // Open Sandvisor
                Win32Rect openRect = GetItemRect(ItemOpenIndex);
                if (_hoveredIndex == ItemOpenIndex)
                {
                    FillRoundedRect(hdc, in openRect, _itemRadiusPx, hoverBgColor);
                }

                DrawItemText(hdc, in openRect, _openLabel, textColor);

                // Divider hairline
                int rowsAboveDivider = _showingReadyUpdate ? 2 : 1;
                int dividerY = _paddingPx + (_itemHeightPx * rowsAboveDivider) + (_dividerSlotPx / 2);
                int dividerInset = _paddingPx + ScalePx(4, _dpi / 96.0);
                var dividerRect = new Win32Rect
                {
                    Left = dividerInset,
                    Top = dividerY,
                    Right = _widthPx - dividerInset,
                    Bottom = dividerY + Math.Max(1, ScalePx(1, _dpi / 96.0)),
                };
                FillSolidRect(hdc, in dividerRect, dividerColor);

                // Exit (Danger hover)
                Win32Rect exitRect = GetItemRect(ItemExitIndex);
                bool exitHovered = _hoveredIndex == ItemExitIndex;
                if (exitHovered)
                {
                    FillRoundedRect(hdc, in exitRect, _itemRadiusPx, dangerHoverBgColor);
                }

                DrawItemText(hdc, in exitRect, _exitLabel, exitHovered ? dangerTextColor : textColor);
            }
            finally
            {
                _ = SetBkMode(hdc, prevBkMode);
                if (oldFont != nint.Zero)
                {
                    _ = SelectObject(hdc, oldFont);
                }

                if (mediumFont != nint.Zero)
                {
                    _ = DeleteObject(mediumFont);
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

    private void DrawItemText(nint hdc, in Win32Rect itemRect, string text, uint colorRef)
    {
        var textRect = new Win32Rect
        {
            Left = itemRect.Left + _itemTextPadXPx,
            Top = itemRect.Top,
            Right = itemRect.Right - _itemTextPadXPx,
            Bottom = itemRect.Bottom,
        };
        _ = SetTextColor(hdc, colorRef);
        _ = DrawTextW(hdc, text, text.Length, ref textRect, DtSingleLine | DtVCenter | DtLeft | DtNoPrefix);
    }

    private static void FillSolidRect(nint hdc, in Win32Rect rect, uint colorRef)
    {
        nint brush = CreateSolidBrush(colorRef);
        if (brush == nint.Zero)
        {
            return;
        }

        try
        {
            _ = FillRect(hdc, in rect, brush);
        }
        finally
        {
            _ = DeleteObject(brush);
        }
    }

    private static void FillRoundedRect(nint hdc, in Win32Rect rect, int radius, uint colorRef)
    {
        nint brush = CreateSolidBrush(colorRef);
        nint pen = CreatePen(PsNull, 0, 0);
        nint oldBrush = brush != nint.Zero ? SelectObject(hdc, brush) : nint.Zero;
        nint oldPen = pen != nint.Zero ? SelectObject(hdc, pen) : nint.Zero;
        try
        {
            int diameter = radius * 2;
            _ = RoundRect(hdc, rect.Left, rect.Top, rect.Right + 1, rect.Bottom + 1, diameter, diameter);
        }
        finally
        {
            if (oldPen != nint.Zero)
            {
                _ = SelectObject(hdc, oldPen);
            }

            if (oldBrush != nint.Zero)
            {
                _ = SelectObject(hdc, oldBrush);
            }

            if (pen != nint.Zero)
            {
                _ = DeleteObject(pen);
            }

            if (brush != nint.Zero)
            {
                _ = DeleteObject(brush);
            }
        }
    }

    private Win32Rect GetItemRect(int index)
    {
        bool hasUpdate = _showingReadyUpdate;
        int top = index switch
        {
            ItemUpdateIndex => _paddingPx,
            ItemOpenIndex => hasUpdate ? _paddingPx + _itemHeightPx : _paddingPx,
            _ => _paddingPx + (_itemHeightPx * (hasUpdate ? 2 : 1)) + _dividerSlotPx,
        };
        return new Win32Rect
        {
            Left = _paddingPx,
            Top = top,
            Right = _widthPx - _paddingPx,
            Bottom = top + _itemHeightPx,
        };
    }

    private int HitTestItem(int x, int y)
    {
        if (_showingReadyUpdate && ContainsPoint(GetItemRect(ItemUpdateIndex), x, y))
        {
            return ItemUpdateIndex;
        }

        if (ContainsPoint(GetItemRect(ItemOpenIndex), x, y))
        {
            return ItemOpenIndex;
        }

        if (ContainsPoint(GetItemRect(ItemExitIndex), x, y))
        {
            return ItemExitIndex;
        }

        return -1;
    }

    private static bool ContainsPoint(in Win32Rect rect, int x, int y)
    {
        return x >= rect.Left && x < rect.Right && y >= rect.Top && y < rect.Bottom;
    }

    private void InvokeItem(int index)
    {
        bool wasShowingUpdate = _showingReadyUpdate;
        HideMenu();
        if (index == ItemUpdateIndex && wasShowingUpdate)
        {
            UpdateRequested?.Invoke();
        }
        else if (index == ItemOpenIndex)
        {
            OpenRequested?.Invoke();
        }
        else if (index == ItemExitIndex)
        {
            ExitRequested?.Invoke();
        }
    }

    private int StepHoveredIndex(bool moveDown)
    {
        int[] validIndices = _showingReadyUpdate
            ? [ItemUpdateIndex, ItemOpenIndex, ItemExitIndex]
            : [ItemOpenIndex, ItemExitIndex];

        int currentPos = Array.IndexOf(validIndices, _hoveredIndex);
        if (currentPos < 0)
        {
            return moveDown ? validIndices[0] : validIndices[^1];
        }

        int nextPos = moveDown
            ? (currentPos + 1) % validIndices.Length
            : (currentPos - 1 + validIndices.Length) % validIndices.Length;
        return validIndices[nextPos];
    }

    private static bool ResolveEffectiveDarkMode(string themePreference)
    {
        if (string.Equals(themePreference, "dark", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (string.Equals(themePreference, "light", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                writable: false);
            object? value = key?.GetValue("AppsUseLightTheme");
            if (value is int intVal)
            {
                return intVal == 0;
            }
        }
        catch (System.Security.SecurityException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
        catch (IOException)
        {
        }

        return false;
    }

    private uint ResolveTargetMonitorDpi(int screenX, int screenY)
    {
        var pt = new Win32Point { X = screenX, Y = screenY };
        nint hMonitor = MonitorFromPoint(pt, MonitorDefaultToNearest);
        if (hMonitor != nint.Zero
            && GetDpiForMonitor(hMonitor, MdtEffectiveDpi, out uint dpiX, out _) == 0
            && dpiX >= 96)
        {
            return dpiX;
        }

        uint windowDpi = _hwnd != nint.Zero ? GetDpiForWindow(_hwnd) : 96;
        return windowDpi >= 96 ? windowDpi : 96;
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
                    WndProc = &PopupWndProc,
                    Instance = GetModuleHandleW(null),
                    Cursor = LoadCursorW(nint.Zero, new nint(IdcArrow)),
                    ClassName = classNamePtr,
                };
                _ = RegisterClassExW(in wc);
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint PopupWndProc(nint hwnd, uint msg, nuint wParam, nint lParam)
    {
        try
        {
            if (s_instances.TryGetValue(hwnd, out Win32TrayPopupMenu? menu) && !menu._disposed)
            {
                switch (msg)
                {
                    case WmEraseBkgnd:
                        return new nint(1);

                    case WmPaint:
                        menu.OnPaint();
                        return nint.Zero;

                    case WmMouseMove:
                    {
                        if (!menu._trackingMouseLeave)
                        {
                            var tme = new TrackMouseEventStruct
                            {
                                Size = (uint)Marshal.SizeOf<TrackMouseEventStruct>(),
                                Flags = TmeLeave,
                                HwndTrack = hwnd,
                            };
                            menu._trackingMouseLeave = TrackMouseEvent(ref tme);
                        }

                        int x = unchecked((short)(lParam & 0xFFFF));
                        int y = unchecked((short)((lParam >> 16) & 0xFFFF));
                        int hit = menu.HitTestItem(x, y);
                        if (hit != menu._hoveredIndex)
                        {
                            menu._hoveredIndex = hit;
                            _ = InvalidateRect(hwnd, nint.Zero, erase: false);
                        }

                        return nint.Zero;
                    }

                    case WmMouseLeave:
                        menu._trackingMouseLeave = false;
                        if (menu._hoveredIndex != -1)
                        {
                            menu._hoveredIndex = -1;
                            _ = InvalidateRect(hwnd, nint.Zero, erase: false);
                        }

                        return nint.Zero;

                    case WmLButtonUp:
                    {
                        int x = unchecked((short)(lParam & 0xFFFF));
                        int y = unchecked((short)((lParam >> 16) & 0xFFFF));
                        int hit = menu.HitTestItem(x, y);
                        if (hit >= 0)
                        {
                            menu.InvokeItem(hit);
                        }
                        else
                        {
                            menu.HideMenu();
                        }

                        return nint.Zero;
                    }

                    case WmActivate:
                        if ((wParam & 0xFFFF) == WaInactive)
                        {
                            menu.HideMenu();
                        }

                        return nint.Zero;

                    case WmKeyDown:
                    {
                        uint vk = (uint)(wParam & 0xFFFF);
                        if (vk == VkEscape)
                        {
                            menu.HideMenu();
                            return nint.Zero;
                        }

                        if (vk is VkUp or VkDown)
                        {
                            menu._hoveredIndex = menu.StepHoveredIndex(moveDown: vk == VkDown);
                            _ = InvalidateRect(hwnd, nint.Zero, erase: false);
                            return nint.Zero;
                        }

                        if (vk == VkReturn && menu._hoveredIndex >= 0)
                        {
                            menu.InvokeItem(menu._hoveredIndex);
                            return nint.Zero;
                        }

                        break;
                    }
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Error("TrayMenu", "Unhandled exception in Win32 tray popup WndProc.", ex);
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
    private struct Win32Size
    {
        public int Width;
        public int Height;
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
        public Win32Rect MonitorArea;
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
    private struct TrackMouseEventStruct
    {
        public uint Size;
        public uint Flags;
        public nint HwndTrack;
        public uint HoverTime;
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
    private static partial bool SetForegroundWindow(nint hWnd);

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
    private static partial int ReleaseDC(nint hWnd, nint hDC);

    [LibraryImport("shcore.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetDpiForMonitor(
        nint hmonitor,
        int dpiType,
        out uint dpiX,
        out uint dpiY);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetDpiForWindow(nint hwnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint MonitorFromPoint(Win32Point pt, uint dwFlags);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetMonitorInfoW(nint hMonitor, ref MonitorInfo lpmi);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint LoadCursorW(nint hInstance, nint lpCursorName);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TrackMouseEvent(ref TrackMouseEventStruct lpEventTrack);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int FillRect(nint hDC, in Win32Rect lprc, nint hbr);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int DrawTextW(
        nint hdc,
        string lpchText,
        int cchText,
        ref Win32Rect lprc,
        uint format);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint CreateSolidBrush(uint color);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint CreatePen(int iStyle, int cWidth, uint color);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint SelectObject(nint hdc, nint h);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeleteObject(nint ho);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool RoundRect(
        nint hdc,
        int left,
        int top,
        int right,
        int bottom,
        int width,
        int height);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int SetBkMode(nint hdc, int mode);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint SetTextColor(nint hdc, uint color);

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

    [LibraryImport("gdi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTextExtentPoint32W(
        nint hdc,
        string lpString,
        int c,
        out Win32Size psizl);
}
