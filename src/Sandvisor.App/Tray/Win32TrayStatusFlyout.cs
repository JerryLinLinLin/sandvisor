using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Tray;

/// <summary>
/// Pure Win32 + DWM + GDI+ Scheme A system tray status and quick-action flyout
/// (<c>320px</c> logical width, zero Avalonia/Skia/GPU dependencies).
/// Supports hybrid Windows 11 triggering (non-activating hover dwell with cursor-bridge grace period
/// plus focus-managed pinned left-click toggle), per-monitor DPI scaling, automatic Light/Dark
/// Sandvisor theme parity, hover-revealed per-sandbox Lucide outline actions, and styled tooltips.
/// </summary>
internal sealed partial class Win32TrayStatusFlyout : IDisposable
{
    private const uint WsPopup = 0x80000000;
    private const uint WsExTopmost = 0x00000008;
    private const uint WsExToolWindow = 0x00000080;
    private const uint WsExNoActivate = 0x08000000;

    private const uint WmPaint = 0x000F;
    private const uint WmEraseBkgnd = 0x0014;
    private const uint WmActivate = 0x0006;
    private const uint WmMouseActivate = 0x0021;
    private const uint WmSetCursor = 0x0020;
    private const uint WmKeyDown = 0x0100;
    private const uint WmTimer = 0x0113;
    private const uint WmMouseMove = 0x0200;
    private const uint WmLButtonDown = 0x0201;
    private const uint WmLButtonUp = 0x0202;
    private const uint WmMouseWheel = 0x020A;
    private const uint WmMouseLeave = 0x02A3;

    private const uint WaInactive = 0;
    private const nint MaNoActivate = 3;
    private const int GwlExStyle = -20;
    private const uint VkEscape = 0x1B;
    private const uint TmeLeave = 0x00000002;
    private const uint MonitorDefaultToNearest = 0x00000002;
    private const uint SwpNoActivate = 0x0010;
    private const uint SwpShowWindow = 0x0040;
    private const uint SwpNoMove = 0x0002;
    private const uint SwpNoSize = 0x0001;
    private const uint SwpNoZOrder = 0x0004;
    private const uint SwpFrameChanged = 0x0020;
    private const int SwHide = 0;
    private const int SwShow = 5;
    private const int SwShowNoActivate = 4;

    private const int DwmwaWindowCornerPreference = 33;
    private const int DwmwaBorderColor = 34;
    private const int DwmwcpRound = 2;

    private const int TransparentBkMode = 1;
    private const uint DtSingleLine = 0x00000020;
    private const uint DtVCenter = 0x00000004;
    private const uint DtLeft = 0x00000000;
    private const uint DtCenter = 0x00000001;
    private const uint DtRight = 0x00000002;
    private const uint DtNoPrefix = 0x00000800;
    private const uint DtEndEllipsis = 0x00008000;
    private const int ClearTypeQuality = 5;
    private const int FwNormal = 400;
    private const int FwMedium = 500;
    private const int FwSemiBold = 600;
    private const int IdcArrow = 32512;
    private const int IdcHand = 32649;
    private const int MdtEffectiveDpi = 0;
    private const uint SrcCopy = 0x00CC0020;
    private const uint DibRgbColors = 0;
    private const int BiRgb = 0;

    private const nuint TimerIdHoverLeave = 1;
    private const nuint TimerIdTooltip = 2;
    private const nuint TimerIdSpinner = 3;

    private const uint HoverPollIntervalMs = 60;
    private const long HoverLeaveGraceMs = 360;
    private const uint TooltipDelayMs = 260;
    private const uint SpinnerIntervalMs = 33;

    private const int LogicalWidth = 320;
    private const int MaxVisibleSandboxRows = 6;

    private static readonly string s_windowClassName = "SandvisorWin32TrayStatusFlyout";
    private static readonly ConcurrentDictionary<nint, Win32TrayStatusFlyout> s_instances = new();
    private static int s_classRegistered;

    private readonly Win32TrayTooltip _tooltip = new();

    private nint _hwnd;
    private nint _arrowCursor;
    private nint _handCursor;
    private TrayFlyoutSnapshot _snapshot = TrayFlyoutSnapshot.CreateInitial();
    private volatile string _themePreference = "system";
    private bool _isDarkMode;
    private uint _dpi = 96;
    private volatile bool _isVisible;
    private volatile bool _isPinned;
    private bool _trackingMouseLeave;
    private bool _pointerInside;
    private long _leftHoverZoneTickMs;
    private long _lastDeactivatedOnIconTickMs;
    private int _scrollOffsetRows;
    private int _hoveredRowIndex = -1;
    private int _hoveredZoneIndex = -1;
    private int _pressedZoneIndex = -1;
    private int _tooltipZoneIndex = -1;
    private float _spinnerAngleDeg;
    private bool _spinnerTimerActive;
    private Win32Rect _anchorIconRect;
    private Win32Rect _windowScreenRect;
    private FlyoutLayout _layout = FlyoutLayout.Empty;
    private bool _disposed;

    public event Action<bool>? VisibilityChanged;

    public event Action? UpdateRequested;

    public event Action? OpenAppRequested;

    public event Action? QuickLaunchRequested;

    public event Action? ExitRequested;

    public event Action<string, TraySandboxActionKind>? SandboxActionRequested;

    public bool IsVisible => _isVisible;

    public bool IsPinned => _isVisible && _isPinned;

    public bool IsHoverOpen => _isVisible && !_isPinned;

    public bool WasJustDismissedByTrayClick(long thresholdMs = 320)
    {
        long dismissedAt = _lastDeactivatedOnIconTickMs;
        if (dismissedAt == 0)
        {
            return false;
        }

        _lastDeactivatedOnIconTickMs = 0;
        return Environment.TickCount64 - dismissedAt <= thresholdMs;
    }

    public void SetThemePreference(string? uiTheme)
    {
        _themePreference = string.IsNullOrWhiteSpace(uiTheme) ? "system" : uiTheme.Trim().ToLowerInvariant();
    }

    public void UpdateSnapshot(TrayFlyoutSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        _snapshot = snapshot;

        if (!_isVisible || _hwnd == nint.Zero || _disposed)
        {
            return;
        }

        _isDarkMode = ResolveEffectiveDarkMode(_themePreference);
        ApplyDwmChrome();
        ClampScrollOffset();
        RecomputeLayoutAndResize();
        SyncSpinnerTimer();
        InvalidateSurface();
    }

    public void ShowHover(int iconLeft, int iconTop, int iconRight, int iconBottom)
    {
        ShowInternal(iconLeft, iconTop, iconRight, iconBottom, pinned: false);
    }

    public void ShowPinned(int iconLeft, int iconTop, int iconRight, int iconBottom)
    {
        ShowInternal(iconLeft, iconTop, iconRight, iconBottom, pinned: true);
    }

    public void PromoteToPinned()
    {
        if (!_isVisible || _hwnd == nint.Zero || _disposed || _isPinned)
        {
            return;
        }

        _isPinned = true;
        _leftHoverZoneTickMs = 0;
        _ = KillTimer(_hwnd, TimerIdHoverLeave);
        SetNoActivateStyle(enableNoActivate: false);
        _ = SetForegroundWindow(_hwnd);
    }

    public void HideFlyout()
    {
        if (_hwnd == nint.Zero || !_isVisible)
        {
            return;
        }

        _isVisible = false;
        _isPinned = false;
        _trackingMouseLeave = false;
        _pointerInside = false;
        _leftHoverZoneTickMs = 0;
        _hoveredRowIndex = -1;
        _hoveredZoneIndex = -1;
        _pressedZoneIndex = -1;
        _tooltipZoneIndex = -1;

        _ = KillTimer(_hwnd, TimerIdHoverLeave);
        _ = KillTimer(_hwnd, TimerIdTooltip);
        StopSpinnerTimer();
        _tooltip.Hide();

        _ = ShowWindow(_hwnd, SwHide);
        VisibilityChanged?.Invoke(false);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _isVisible = false;
        _isPinned = false;

        _tooltip.Dispose();

        if (_hwnd != nint.Zero)
        {
            _ = KillTimer(_hwnd, TimerIdHoverLeave);
            _ = KillTimer(_hwnd, TimerIdTooltip);
            _ = KillTimer(_hwnd, TimerIdSpinner);
            s_instances.TryRemove(_hwnd, out _);
            _ = DestroyWindow(_hwnd);
            _hwnd = nint.Zero;
        }
    }

    /// <summary>
    /// Renders a snapshot directly through the exact Win32 GDI/GDI+ production paint pipeline into a
    /// top-down 32bpp BGRA pixel buffer for headless automated layout/pixel verification and visual proof.
    /// </summary>
    internal static byte[] RenderSnapshotToBgra(
        TrayFlyoutSnapshot snapshot,
        bool isDarkMode,
        uint dpi,
        int simulatedHoverRowIndex,
        int simulatedHoverActionOffset,
        out int widthPx,
        out int heightPx,
        out IReadOnlyList<HitZoneSnapshot> hitZones)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        uint effectiveDpi = dpi >= 96 ? dpi : 96;
        using var offscreen = new Win32TrayStatusFlyout
        {
            _snapshot = snapshot,
            _isDarkMode = isDarkMode,
            _dpi = effectiveDpi,
            _hoveredRowIndex = simulatedHoverRowIndex,
            _spinnerAngleDeg = 45f,
        };

        FlyoutLayout layout = offscreen.BuildLayout(measureDc: nint.Zero);
        offscreen._layout = layout;

        if (simulatedHoverRowIndex >= 0 && simulatedHoverActionOffset >= 0)
        {
            int seenAction = 0;
            for (int i = 0; i < layout.HitZones.Count; i++)
            {
                HitZone zone = layout.HitZones[i];
                if (zone.Kind == HitZoneKind.SandboxAction && zone.RowIndex == simulatedHoverRowIndex)
                {
                    if (seenAction == simulatedHoverActionOffset)
                    {
                        offscreen._hoveredZoneIndex = i;
                        break;
                    }

                    seenAction++;
                }
            }
        }

        widthPx = layout.WidthPx;
        heightPx = layout.HeightPx;

        var exportedZones = new List<HitZoneSnapshot>(layout.HitZones.Count);
        for (int i = 0; i < layout.HitZones.Count; i++)
        {
            HitZone z = layout.HitZones[i];
            exportedZones.Add(new HitZoneSnapshot(
                z.Kind.ToString(),
                z.SandboxId,
                z.ActionKind,
                z.Enabled,
                z.Tooltip,
                z.Rect.Left,
                z.Rect.Top,
                z.Rect.Right,
                z.Rect.Bottom));
        }

        hitZones = exportedZones;
        return offscreen.RenderOffscreenBgra(layout.WidthPx, layout.HeightPx, includeOuterBorder: true);
    }

    internal readonly record struct HitZoneSnapshot(
        string Kind,
        string? SandboxId,
        TraySandboxActionKind ActionKind,
        bool Enabled,
        string? Tooltip,
        int Left,
        int Top,
        int Right,
        int Bottom);

    private void ShowInternal(int iconLeft, int iconTop, int iconRight, int iconBottom, bool pinned)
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

        _anchorIconRect = new Win32Rect
        {
            Left = iconLeft,
            Top = iconTop,
            Right = Math.Max(iconLeft + 1, iconRight),
            Bottom = Math.Max(iconTop + 1, iconBottom),
        };

        int anchorCenterX = (_anchorIconRect.Left + _anchorIconRect.Right) / 2;
        int anchorCenterY = (_anchorIconRect.Top + _anchorIconRect.Bottom) / 2;

        _dpi = ResolveTargetMonitorDpi(anchorCenterX, anchorCenterY);
        _isDarkMode = ResolveEffectiveDarkMode(_themePreference);
        _isPinned = pinned;
        _hoveredRowIndex = -1;
        _hoveredZoneIndex = -1;
        _pressedZoneIndex = -1;
        _tooltipZoneIndex = -1;
        _scrollOffsetRows = 0;
        _trackingMouseLeave = false;
        _pointerInside = false;
        _leftHoverZoneTickMs = 0;
        _tooltip.Hide();

        ApplyDwmChrome();
        SetNoActivateStyle(enableNoActivate: !pinned);

        _layout = BuildLayout(measureDc: nint.Zero);
        ComputeWindowPosition(_layout.WidthPx, _layout.HeightPx, out int posX, out int posY);
        _windowScreenRect = new Win32Rect
        {
            Left = posX,
            Top = posY,
            Right = posX + _layout.WidthPx,
            Bottom = posY + _layout.HeightPx,
        };

        bool wasVisible = _isVisible;
        uint swpFlags = pinned ? SwpShowWindow : (SwpNoActivate | SwpShowWindow);
        _ = SetWindowPos(
            _hwnd,
            new nint(-1), // HWND_TOPMOST
            posX,
            posY,
            _layout.WidthPx,
            _layout.HeightPx,
            swpFlags);

        _isVisible = true;
        _ = ShowWindow(_hwnd, pinned ? SwShow : SwShowNoActivate);
        if (pinned)
        {
            _ = KillTimer(_hwnd, TimerIdHoverLeave);
            _ = SetForegroundWindow(_hwnd);
        }
        else
        {
            _ = SetTimer(_hwnd, TimerIdHoverLeave, HoverPollIntervalMs, nint.Zero);
        }

        SyncSpinnerTimer();
        InvalidateSurface();

        if (!wasVisible)
        {
            VisibilityChanged?.Invoke(true);
        }
    }

    private void RecomputeLayoutAndResize()
    {
        if (_hwnd == nint.Zero || !_isVisible)
        {
            return;
        }

        FlyoutLayout next = BuildLayout(measureDc: nint.Zero);
        bool sizeChanged = next.WidthPx != _layout.WidthPx || next.HeightPx != _layout.HeightPx;
        _layout = next;

        if (_hoveredRowIndex >= _snapshot.RunningSandboxes.Count)
        {
            _hoveredRowIndex = -1;
        }

        // Invalidate index-based hit tracking across layout rebuilds so tooltips and press state never go stale.
        _hoveredZoneIndex = -1;
        _pressedZoneIndex = -1;
        _tooltipZoneIndex = -1;
        _ = KillTimer(_hwnd, TimerIdTooltip);
        _tooltip.Hide();

        if (sizeChanged)
        {
            ComputeWindowPosition(_layout.WidthPx, _layout.HeightPx, out int posX, out int posY);
            _windowScreenRect = new Win32Rect
            {
                Left = posX,
                Top = posY,
                Right = posX + _layout.WidthPx,
                Bottom = posY + _layout.HeightPx,
            };

            _ = SetWindowPos(
                _hwnd,
                new nint(-1),
                posX,
                posY,
                _layout.WidthPx,
                _layout.HeightPx,
                SwpNoActivate);
        }

        if (_pointerInside && GetCursorPos(out Win32Point screenPt))
        {
            UpdateHoverFromClientPoint(screenPt.X - _windowScreenRect.Left, screenPt.Y - _windowScreenRect.Top);
        }
    }

    private void ComputeWindowPosition(int widthPx, int heightPx, out int posX, out int posY)
    {
        double scale = _dpi / 96.0;
        int gapPx = ScalePx(8, scale);
        int anchorCenterX = (_anchorIconRect.Left + _anchorIconRect.Right) / 2;
        int anchorCenterY = (_anchorIconRect.Top + _anchorIconRect.Bottom) / 2;

        posX = anchorCenterX - (widthPx / 2);
        posY = _anchorIconRect.Top - heightPx - gapPx;

        var pt = new Win32Point { X = anchorCenterX, Y = anchorCenterY };
        nint hMonitor = MonitorFromPoint(pt, MonitorDefaultToNearest);
        if (hMonitor != nint.Zero)
        {
            var info = new MonitorInfo { Size = (uint)Marshal.SizeOf<MonitorInfo>() };
            if (GetMonitorInfoW(hMonitor, ref info))
            {
                Win32Rect work = info.WorkArea;
                // Anchor directly above bottom taskbar work area when icon sits in taskbar strip.
                if (_anchorIconRect.Top >= work.Bottom - ScalePx(4, scale))
                {
                    posY = work.Bottom - heightPx - gapPx;
                }
                else if (posY < work.Top + gapPx)
                {
                    posY = _anchorIconRect.Bottom + gapPx;
                }

                int minX = work.Left + gapPx;
                int maxX = work.Right - widthPx - gapPx;
                posX = maxX >= minX ? Math.Clamp(posX, minX, maxX) : work.Left;

                int minY = work.Top + gapPx;
                int maxY = work.Bottom - heightPx - gapPx;
                posY = maxY >= minY ? Math.Clamp(posY, minY, maxY) : work.Top;
            }
        }
    }

    private void EnsureWindowCreated()
    {
        if (_hwnd != nint.Zero)
        {
            return;
        }

        EnsureWindowClassRegistered();
        _arrowCursor = LoadCursorW(nint.Zero, new nint(IdcArrow));
        _handCursor = LoadCursorW(nint.Zero, new nint(IdcHand));

        nint hInstance = GetModuleHandleW(null);
        _hwnd = CreateWindowExW(
            WsExTopmost | WsExToolWindow | WsExNoActivate,
            s_windowClassName,
            string.Empty,
            WsPopup,
            0,
            0,
            LogicalWidth,
            180,
            nint.Zero,
            nint.Zero,
            hInstance,
            nint.Zero);

        if (_hwnd != nint.Zero)
        {
            s_instances[_hwnd] = this;
        }
    }

    private void SetNoActivateStyle(bool enableNoActivate)
    {
        if (_hwnd == nint.Zero)
        {
            return;
        }

        nint exStyle = GetWindowLongPtrW(_hwnd, GwlExStyle);
        nint updated = enableNoActivate
            ? exStyle | (nint)WsExNoActivate
            : exStyle & ~(nint)WsExNoActivate;
        if (updated != exStyle)
        {
            _ = SetWindowLongPtrW(_hwnd, GwlExStyle, updated);
            _ = SetWindowPos(_hwnd, nint.Zero, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoZOrder | SwpNoActivate | SwpFrameChanged);
        }
    }

    private unsafe void ApplyDwmChrome()
    {
        if (_hwnd == nint.Zero)
        {
            return;
        }

        int cornerPref = DwmwcpRound;
        _ = DwmSetWindowAttribute(_hwnd, DwmwaWindowCornerPreference, &cornerPref, sizeof(int));

        // Exact SandvisorTheme LineStrongBrush border color (COLORREF = 0x00BBGGRR).
        uint borderColorRef = _isDarkMode
            ? MakeColorRef(0x3A, 0x3D, 0x46)
            : MakeColorRef(0xCF, 0xD5, 0xE0);
        _ = DwmSetWindowAttribute(_hwnd, DwmwaBorderColor, &borderColorRef, sizeof(uint));
    }

    private void InvalidateSurface()
    {
        if (_hwnd != nint.Zero && _isVisible)
        {
            _ = InvalidateRect(_hwnd, nint.Zero, erase: false);
        }
    }

    private void SyncSpinnerTimer()
    {
        if (_hwnd == nint.Zero)
        {
            return;
        }

        bool needsSpinner = _isVisible && HasAnyBusySpinner();
        if (needsSpinner && !_spinnerTimerActive)
        {
            _spinnerTimerActive = true;
            _ = SetTimer(_hwnd, TimerIdSpinner, SpinnerIntervalMs, nint.Zero);
        }
        else if (!needsSpinner && _spinnerTimerActive)
        {
            StopSpinnerTimer();
        }
    }

    private void StopSpinnerTimer()
    {
        if (_spinnerTimerActive && _hwnd != nint.Zero)
        {
            _spinnerTimerActive = false;
            _ = KillTimer(_hwnd, TimerIdSpinner);
        }
    }

    private bool HasAnyBusySpinner()
    {
        if (_snapshot.IsLaunchingNewSandbox
            || (_snapshot.IsServiceConnected
                && _snapshot.RunningSandboxes.Count == 0
                && _snapshot.QuickLaunchStatus == TrayQuickLaunchStatus.Preparing))
        {
            return true;
        }

        IReadOnlyList<TrayFlyoutSandboxItem> list = _snapshot.RunningSandboxes;
        for (int i = 0; i < list.Count; i++)
        {
            if (list[i].IsBusy)
            {
                return true;
            }
        }

        return false;
    }

    private void ClampScrollOffset()
    {
        int maxOffset = Math.Max(0, _snapshot.RunningSandboxes.Count - MaxVisibleSandboxRows);
        _scrollOffsetRows = Math.Clamp(_scrollOffsetRows, 0, maxOffset);
    }

    // ---------- Layout Computation (Single Source of Truth for Paint & Hit-Testing) ----------

    private FlyoutLayout BuildLayout(nint measureDc)
    {
        double scale = _dpi / 96.0;
        int widthPx = ScalePx(LogicalWidth, scale);
        int headerHeightPx = ScalePx(40, scale);
        int footerHeightPx = ScalePx(40, scale);
        int hairlinePx = Math.Max(1, ScalePx(1, scale));

        int y = headerHeightPx;
        var hitZones = new List<HitZone>(24);

        // Optional Update Ready banner
        Win32Rect updateRect = default;
        bool hasUpdateBanner = !string.IsNullOrWhiteSpace(_snapshot.ReadyUpdateVersion);
        if (hasUpdateBanner)
        {
            int insetX = ScalePx(8, scale);
            int topGap = ScalePx(8, scale);
            int bannerH = ScalePx(32, scale);
            updateRect = new Win32Rect
            {
                Left = insetX,
                Top = y + topGap,
                Right = widthPx - insetX,
                Bottom = y + topGap + bannerH,
            };
            hitZones.Add(new HitZone(
                HitZoneKind.UpdateBanner,
                updateRect,
                RowIndex: -1,
                SandboxId: null,
                ActionKind: default,
                Enabled: true,
                Tooltip: null));
            y = updateRect.Bottom;
        }

        // Body section: Offline, Idle, or Running Sandboxes list
        int bodyTopPx = y;
        var rowLayouts = new List<SandboxRowLayout>();
        Win32Rect idleLaunchRect = default;
        bool showIdleLaunchButton = false;

        if (!_snapshot.IsServiceConnected)
        {
            y += ScalePx(108, scale);
        }
        else if (_snapshot.RunningSandboxes.Count == 0)
        {
            showIdleLaunchButton = _snapshot.CanQuickLaunchNew;
            int idleHeight = showIdleLaunchButton ? ScalePx(144, scale) : ScalePx(106, scale);
            if (showIdleLaunchButton)
            {
                string btnLabel = AppStrings.Get("Tray.QuickLaunchButton");
                int labelWidth = MeasureTextWidth(measureDc, btnLabel, 12.0, FwMedium, isMono: false);
                int iconSize = ScalePx(13, scale);
                int gap = ScalePx(5, scale);
                int padX = ScalePx(10, scale);
                int btnW = Math.Min(widthPx - ScalePx(32, scale), labelWidth + iconSize + gap + (padX * 2));
                int btnH = ScalePx(26, scale);
                int btnLeft = (widthPx - btnW) / 2;
                int btnTop = bodyTopPx + ScalePx(102, scale);
                idleLaunchRect = new Win32Rect
                {
                    Left = btnLeft,
                    Top = btnTop,
                    Right = btnLeft + btnW,
                    Bottom = btnTop + btnH,
                };
                hitZones.Add(new HitZone(
                    HitZoneKind.IdleQuickLaunch,
                    idleLaunchRect,
                    RowIndex: -1,
                    SandboxId: null,
                    ActionKind: default,
                    Enabled: !_snapshot.IsLaunchingNewSandbox,
                    Tooltip: AppStrings.Get("Tray.QuickLaunchTooltip")));
            }

            y += idleHeight;
        }
        else
        {
            ClampScrollOffset();
            int padPx = ScalePx(6, scale);
            int rowHeightPx = ScalePx(44, scale);
            int rowGapPx = ScalePx(2, scale);
            int visibleCount = Math.Min(_snapshot.RunningSandboxes.Count - _scrollOffsetRows, MaxVisibleSandboxRows);
            bool hasScroll = _snapshot.RunningSandboxes.Count > MaxVisibleSandboxRows;
            int rightReserveForScroll = hasScroll ? ScalePx(5, scale) : 0;

            int rowY = bodyTopPx + padPx;
            for (int v = 0; v < visibleCount; v++)
            {
                int itemIndex = _scrollOffsetRows + v;
                TrayFlyoutSandboxItem item = _snapshot.RunningSandboxes[itemIndex];
                var rowRect = new Win32Rect
                {
                    Left = padPx,
                    Top = rowY,
                    Right = widthPx - padPx - rightReserveForScroll,
                    Bottom = rowY + rowHeightPx,
                };

                bool isRowHovered = !item.IsBusy && _hoveredRowIndex == itemIndex;
                var actionButtons = new List<ActionButtonLayout>(4);
                int rightSlotWidth = 0;

                if (!item.IsBusy)
                {
                    if (isRowHovered)
                    {
                        int btnSize = ScalePx(28, scale);
                        int btnGap = ScalePx(2, scale);
                        int btnTop = rowRect.Top + ((rowHeightPx - btnSize) / 2);

                        // Build Scheme A hover buttons left-to-right: [OpenWindow] ([Moon] [Refresh]) [Stop/Power]
                        var specs = new List<(TraySandboxActionKind Kind, TrayVectorIcon Icon, bool Enabled, bool IsDanger, bool EmphasizeDanger, string Tooltip)>(4)
                        {
                            (
                                TraySandboxActionKind.OpenNewWindow,
                                TrayVectorIcon.AppWindow,
                                item.CanOpenNewWindow,
                                false,
                                false,
                                item.IsAgentUnresponsive
                                    ? AppStrings.Get("Agent.UnavailableControlTooltip")
                                    : AppStrings.Get("Tray.OpenNewWindowTooltip")),
                        };

                        if (item.ShowPauseAndRestart)
                        {
                            specs.Add((
                                TraySandboxActionKind.Hibernate,
                                TrayVectorIcon.Moon,
                                item.CanHibernate,
                                false,
                                false,
                                ResolveHibernateTooltip(item)));
                            specs.Add((
                                TraySandboxActionKind.Restart,
                                TrayVectorIcon.Refresh,
                                item.CanRestart,
                                false,
                                false,
                                AppStrings.Get("Tray.RestartSandboxTooltip")));
                        }

                        specs.Add((
                            TraySandboxActionKind.Stop,
                            item.IsAgentUnresponsive ? TrayVectorIcon.Power : TrayVectorIcon.Stop,
                            item.CanStop,
                            true,
                            item.IsAgentUnresponsive,
                            ResolveStopTooltip(item)));

                        int totalBtnsW = (specs.Count * btnSize) + (Math.Max(0, specs.Count - 1) * btnGap);
                        int btnX = rowRect.Right - ScalePx(6, scale) - totalBtnsW;
                        rightSlotWidth = totalBtnsW + ScalePx(12, scale);

                        for (int b = 0; b < specs.Count; b++)
                        {
                            var spec = specs[b];
                            var bRect = new Win32Rect
                            {
                                Left = btnX,
                                Top = btnTop,
                                Right = btnX + btnSize,
                                Bottom = btnTop + btnSize,
                            };
                            actionButtons.Add(new ActionButtonLayout(
                                spec.Kind,
                                spec.Icon,
                                bRect,
                                spec.Enabled,
                                spec.IsDanger,
                                spec.EmphasizeDanger,
                                spec.Tooltip));
                            hitZones.Add(new HitZone(
                                HitZoneKind.SandboxAction,
                                bRect,
                                RowIndex: itemIndex,
                                SandboxId: item.SandboxId,
                                ActionKind: spec.Kind,
                                Enabled: spec.Enabled,
                                Tooltip: spec.Tooltip));
                            btnX += btnSize + btnGap;
                        }
                    }
                    else
                    {
                        // Calm default right metadata: [Network icon]  [AppWindow icon + N]
                        string countStr = item.ActiveWindowCount.ToString(CultureInfo.InvariantCulture);
                        int countW = MeasureTextWidth(measureDc, countStr, 11.5, FwNormal, isMono: true);
                        int winIconSize = ScalePx(13, scale);
                        int netIconSize = ScalePx(13, scale);
                        int countGap = ScalePx(4, scale);
                        int groupGap = ScalePx(10, scale);
                        int rightPad = ScalePx(10, scale);
                        int winGroupW = winIconSize + countGap + countW;

                        int winRight = rowRect.Right - rightPad;
                        int winLeft = winRight - winGroupW;
                        int netRight = winLeft - groupGap;
                        int netLeft = netRight - netIconSize;
                        rightSlotWidth = (rowRect.Right - netLeft) + ScalePx(8, scale);

                        var winRect = new Win32Rect
                        {
                            Left = winLeft - ScalePx(2, scale),
                            Top = rowRect.Top + ScalePx(8, scale),
                            Right = winRight + ScalePx(2, scale),
                            Bottom = rowRect.Bottom - ScalePx(8, scale),
                        };
                        var netRect = new Win32Rect
                        {
                            Left = netLeft - ScalePx(3, scale),
                            Top = rowRect.Top + ScalePx(8, scale),
                            Right = netRight + ScalePx(3, scale),
                            Bottom = rowRect.Bottom - ScalePx(8, scale),
                        };
                        hitZones.Add(new HitZone(
                            HitZoneKind.MetaBadge,
                            winRect,
                            RowIndex: itemIndex,
                            SandboxId: item.SandboxId,
                            ActionKind: default,
                            Enabled: true,
                            Tooltip: AppStrings.Format("Tray.WindowCountTooltipFormat", item.ActiveWindowCount)));
                        hitZones.Add(new HitZone(
                            HitZoneKind.MetaBadge,
                            netRect,
                            RowIndex: itemIndex,
                            SandboxId: item.SandboxId,
                            ActionKind: default,
                            Enabled: true,
                            Tooltip: AppStrings.Format("Tray.NetworkTooltipFormat", ResolveNetworkLabel(item.NetworkMode))));
                    }
                }

                // Status dot / spinner tooltip zone
                int dotLeft = rowRect.Left + ScalePx(8, scale);
                int dotSize = ScalePx(15, scale);
                int dotTop = rowRect.Top + ((rowHeightPx - dotSize) / 2);
                var dotRect = new Win32Rect
                {
                    Left = dotLeft,
                    Top = dotTop,
                    Right = dotLeft + dotSize,
                    Bottom = dotTop + dotSize,
                };

                // Row badge tooltips (Hourglass / Unplug) — clicking still opens sandbox detail.
                if (!item.IsBusy)
                {
                    int badgeCountForHit = (item.IsEphemeral ? 1 : 0) + (item.IsAgentUnresponsive ? 1 : 0);
                    if (badgeCountForHit > 0)
                    {
                        int modeIconSize = ScalePx(12, scale);
                        int nameLeft = dotRect.Right + ScalePx(7, scale);
                        int nameMaxRight = rowRect.Right - rightSlotWidth;
                        int badgesReserve = (badgeCountForHit * (modeIconSize + ScalePx(5, scale))) + ScalePx(2, scale);
                        int maxNameWidth = Math.Max(ScalePx(36, scale), nameMaxRight - nameLeft - badgesReserve);
                        int measuredNameW = Math.Min(
                            maxNameWidth,
                            MeasureTextWidth(measureDc, item.Name, 13.0, FwMedium, isMono: false));
                        int badgeX = nameLeft + measuredNameW + ScalePx(5, scale);
                        int badgeY = rowRect.Top + ((rowHeightPx - modeIconSize) / 2);

                        if (item.IsEphemeral && badgeX + modeIconSize <= nameMaxRight)
                        {
                            var bRect = new Win32Rect
                            {
                                Left = badgeX - ScalePx(2, scale),
                                Top = badgeY - ScalePx(4, scale),
                                Right = badgeX + modeIconSize + ScalePx(2, scale),
                                Bottom = badgeY + modeIconSize + ScalePx(4, scale),
                            };
                            hitZones.Add(new HitZone(
                                HitZoneKind.SandboxRow,
                                bRect,
                                RowIndex: itemIndex,
                                SandboxId: item.SandboxId,
                                ActionKind: TraySandboxActionKind.OpenDetail,
                                Enabled: true,
                                Tooltip: AppStrings.Get("Sandboxes.TempBadgeTooltip")));
                            badgeX += modeIconSize + ScalePx(5, scale);
                        }

                        if (item.IsAgentUnresponsive && badgeX + modeIconSize <= nameMaxRight)
                        {
                            var bRect = new Win32Rect
                            {
                                Left = badgeX - ScalePx(2, scale),
                                Top = badgeY - ScalePx(4, scale),
                                Right = badgeX + modeIconSize + ScalePx(2, scale),
                                Bottom = badgeY + modeIconSize + ScalePx(4, scale),
                            };
                            hitZones.Add(new HitZone(
                                HitZoneKind.SandboxRow,
                                bRect,
                                RowIndex: itemIndex,
                                SandboxId: item.SandboxId,
                                ActionKind: TraySandboxActionKind.OpenDetail,
                                Enabled: true,
                                Tooltip: AppStrings.Get("Agent.UnresponsiveRowTooltip")));
                        }
                    }
                }

                // Row click target (added AFTER action buttons & badges so they take hit priority)
                hitZones.Add(new HitZone(
                    HitZoneKind.SandboxRow,
                    rowRect,
                    RowIndex: itemIndex,
                    SandboxId: item.SandboxId,
                    ActionKind: TraySandboxActionKind.OpenDetail,
                    Enabled: true,
                    Tooltip: null));

                rowLayouts.Add(new SandboxRowLayout(
                    itemIndex,
                    item,
                    rowRect,
                    dotRect,
                    rightSlotWidth,
                    isRowHovered,
                    actionButtons));

                rowY += rowHeightPx + (v + 1 < visibleCount ? rowGapPx : 0);
            }

            y = rowY + padPx;
        }

        // Footer section (40px)
        int footerTopPx = y;
        int footerPadX = ScalePx(6, scale);
        int footerBtnH = ScalePx(28, scale);
        int footerBtnTop = footerTopPx + ((footerHeightPx - footerBtnH) / 2);

        string openLabel = AppStrings.Get("Tray.OpenApp");
        int openTextW = MeasureTextWidth(measureDc, openLabel, 12.0, FwMedium, isMono: false);
        int openBtnW = Math.Min(
            widthPx - ScalePx(84, scale),
            ScalePx(10, scale) + ScalePx(14, scale) + ScalePx(6, scale) + openTextW + ScalePx(10, scale));
        var openAppRect = new Win32Rect
        {
            Left = footerPadX,
            Top = footerBtnTop,
            Right = footerPadX + openBtnW,
            Bottom = footerBtnTop + footerBtnH,
        };

        int iconBtnSize = ScalePx(28, scale);
        int iconBtnGap = ScalePx(2, scale);
        var exitRect = new Win32Rect
        {
            Left = widthPx - footerPadX - iconBtnSize,
            Top = footerBtnTop,
            Right = widthPx - footerPadX,
            Bottom = footerBtnTop + iconBtnSize,
        };
        var footerQuickLaunchRect = new Win32Rect
        {
            Left = exitRect.Left - iconBtnGap - iconBtnSize,
            Top = footerBtnTop,
            Right = exitRect.Left - iconBtnGap,
            Bottom = footerBtnTop + iconBtnSize,
        };

        hitZones.Add(new HitZone(
            HitZoneKind.FooterOpenApp,
            openAppRect,
            RowIndex: -1,
            SandboxId: null,
            ActionKind: default,
            Enabled: true,
            Tooltip: null));
        hitZones.Add(new HitZone(
            HitZoneKind.FooterQuickLaunch,
            footerQuickLaunchRect,
            RowIndex: -1,
            SandboxId: null,
            ActionKind: default,
            Enabled: _snapshot.IsServiceConnected && !_snapshot.IsLaunchingNewSandbox,
            Tooltip: AppStrings.Get("Tray.QuickLaunchTooltip")));
        hitZones.Add(new HitZone(
            HitZoneKind.FooterExit,
            exitRect,
            RowIndex: -1,
            SandboxId: null,
            ActionKind: default,
            Enabled: true,
            Tooltip: AppStrings.Get("Tray.ExitApp")));

        int totalHeightPx = footerTopPx + footerHeightPx;
        return new FlyoutLayout(
            widthPx,
            totalHeightPx,
            headerHeightPx,
            hairlinePx,
            hasUpdateBanner,
            updateRect,
            bodyTopPx,
            footerTopPx,
            showIdleLaunchButton,
            idleLaunchRect,
            openAppRect,
            footerQuickLaunchRect,
            exitRect,
            rowLayouts,
            hitZones);
    }

    // ---------- Double-Buffered Paint Engine (Zero Flicker) ----------

    private void OnPaint()
    {
        nint hdc = BeginPaint(_hwnd, out PaintStruct ps);
        if (hdc == nint.Zero)
        {
            return;
        }

        try
        {
            if (_layout.WidthPx <= 0 || _layout.HeightPx <= 0)
            {
                _layout = BuildLayout(hdc);
            }

            int width = _layout.WidthPx;
            int height = _layout.HeightPx;

            nint memDc = CreateCompatibleDC(hdc);
            if (memDc == nint.Zero)
            {
                PaintSurface(hdc, width, height, includeOuterBorder: false);
                return;
            }

            nint dib = CreateTopDownDibSection(memDc, width, height, out _);
            if (dib == nint.Zero)
            {
                _ = DeleteDC(memDc);
                PaintSurface(hdc, width, height, includeOuterBorder: false);
                return;
            }

            nint oldBitmap = SelectObject(memDc, dib);
            try
            {
                PaintSurface(memDc, width, height, includeOuterBorder: false);
                _ = BitBlt(hdc, 0, 0, width, height, memDc, 0, 0, SrcCopy);
            }
            finally
            {
                _ = SelectObject(memDc, oldBitmap);
                _ = DeleteObject(dib);
                _ = DeleteDC(memDc);
            }
        }
        finally
        {
            _ = EndPaint(_hwnd, in ps);
        }
    }

    private byte[] RenderOffscreenBgra(int width, int height, bool includeOuterBorder)
    {
        nint screenDc = GetDC(nint.Zero);
        nint memDc = CreateCompatibleDC(screenDc);
        if (screenDc != nint.Zero)
        {
            _ = ReleaseDC(nint.Zero, screenDc);
        }

        if (memDc == nint.Zero)
        {
            return [];
        }

        nint dib = CreateTopDownDibSection(memDc, width, height, out nint bitsPtr);
        if (dib == nint.Zero || bitsPtr == nint.Zero)
        {
            _ = DeleteDC(memDc);
            return [];
        }

        nint oldBitmap = SelectObject(memDc, dib);
        try
        {
            PaintSurface(memDc, width, height, includeOuterBorder);
            int byteCount = checked(width * height * 4);
            byte[] buffer = new byte[byteCount];
            Marshal.Copy(bitsPtr, buffer, 0, byteCount);

            // GDI DrawTextW clears alpha bytes on opaque DIB pixels; restore 0xFF alpha for PNG export.
            for (int i = 3; i < buffer.Length; i += 4)
            {
                buffer[i] = 0xFF;
            }

            return buffer;
        }
        finally
        {
            _ = SelectObject(memDc, oldBitmap);
            _ = DeleteObject(dib);
            _ = DeleteDC(memDc);
        }
    }

    private void PaintSurface(nint hdc, int width, int height, bool includeOuterBorder)
    {
        FlyoutPalette pal = FlyoutPalette.ForTheme(_isDarkMode);
        double scale = _dpi / 96.0;

        // 1. Background fill
        var fullRect = new Win32Rect { Left = 0, Top = 0, Right = width, Bottom = height };
        FillSolidRect(hdc, in fullRect, pal.BgRef);

        // 2. Header
        PaintHeader(hdc, pal, scale);

        // 3. Optional Update Ready Banner
        if (_layout.HasUpdateBanner)
        {
            PaintUpdateBanner(hdc, pal, scale);
        }

        // 4. Body
        if (!_snapshot.IsServiceConnected)
        {
            PaintOfflineBody(hdc, pal, scale);
        }
        else if (_snapshot.RunningSandboxes.Count == 0)
        {
            PaintIdleBody(hdc, pal, scale);
        }
        else
        {
            PaintSandboxRows(hdc, pal, scale);
        }

        // 5. Footer
        PaintFooter(hdc, pal, scale);

        // 6. Optional crisp 1px outer frame when exported off-screen (on-screen DWM draws the border).
        if (includeOuterBorder)
        {
            nint gfx = Win32GdiPlusVectorRenderer.CreateGraphicsFromHdc(hdc);
            if (gfx != nint.Zero)
            {
                try
                {
                    Win32GdiPlusVectorRenderer.DrawRoundedRect(
                        gfx,
                        0f,
                        0f,
                        width,
                        height,
                        0f,
                        pal.LineStrongArgb,
                        Math.Max(1f, (float)scale));
                }
                finally
                {
                    Win32GdiPlusVectorRenderer.DeleteGraphics(gfx);
                }
            }
        }
    }

    private void PaintHeader(nint hdc, in FlyoutPalette pal, double scale)
    {
        int headerH = _layout.HeaderHeightPx;
        int padX = ScalePx(14, scale);
        int logoSize = ScalePx(17, scale);
        int logoTop = (headerH - logoSize) / 2;

        // Right-side concise status text & indicator
        ResolveHeaderStatus(out string statusText, out uint dotArgb, out bool showSpinner);
        int statusTextW = MeasureTextWidth(hdc, statusText, 11.5, FwNormal, isMono: false);
        int statusRight = _layout.WidthPx - padX;
        int statusTextLeft = statusRight - statusTextW;
        int indicatorSize = showSpinner ? ScalePx(12, scale) : ScalePx(7, scale);
        int indicatorCenterX = statusTextLeft - ScalePx(6, scale) - (indicatorSize / 2);
        int indicatorCenterY = headerH / 2;

        // Vector drawing: BrandLogo + status dot/spinner
        nint gfx = Win32GdiPlusVectorRenderer.CreateGraphicsFromHdc(hdc);
        if (gfx != nint.Zero)
        {
            try
            {
                Win32GdiPlusVectorRenderer.DrawBrandLogo(gfx, padX, logoTop, logoSize, pal.AccentArgb);
                if (showSpinner)
                {
                    Win32GdiPlusVectorRenderer.DrawSpinnerArc(
                        gfx,
                        indicatorCenterX,
                        indicatorCenterY,
                        indicatorSize,
                        Math.Max(1.5f, (float)(1.6 * scale)),
                        _spinnerAngleDeg,
                        pal.LineStrongArgb,
                        pal.AccentTextArgb);
                }
                else
                {
                    Win32GdiPlusVectorRenderer.FillCircle(gfx, indicatorCenterX, indicatorCenterY, indicatorSize, dotArgb);
                }
            }
            finally
            {
                Win32GdiPlusVectorRenderer.DeleteGraphics(gfx);
            }
        }

        // Brand title & status text
        int titleLeft = padX + logoSize + ScalePx(8, scale);
        var titleRect = new Win32Rect
        {
            Left = titleLeft,
            Top = 0,
            Right = Math.Max(titleLeft, indicatorCenterX - indicatorSize),
            Bottom = headerH,
        };
        DrawStyledText(hdc, "Sandvisor", in titleRect, 13.0, FwSemiBold, pal.InkRef, DtLeft | DtEndEllipsis, isMono: false);

        var statusRect = new Win32Rect
        {
            Left = statusTextLeft,
            Top = 0,
            Right = statusRight,
            Bottom = headerH,
        };
        DrawStyledText(hdc, statusText, in statusRect, 11.5, FwNormal, pal.InkSecondaryRef, DtRight, isMono: false);

        // Header bottom hairline
        var hairline = new Win32Rect
        {
            Left = 0,
            Top = headerH - _layout.HairlinePx,
            Right = _layout.WidthPx,
            Bottom = headerH,
        };
        FillSolidRect(hdc, in hairline, pal.LineRef);
    }

    private void PaintUpdateBanner(nint hdc, in FlyoutPalette pal, double scale)
    {
        Win32Rect rect = _layout.UpdateBannerRect;
        bool hovered = IsZoneHovered(HitZoneKind.UpdateBanner);
        float radius = (float)(7.0 * scale);
        int iconSize = ScalePx(14, scale);
        int iconY = rect.Top + ((rect.Bottom - rect.Top - iconSize) / 2);

        nint gfx = Win32GdiPlusVectorRenderer.CreateGraphicsFromHdc(hdc);
        if (gfx != nint.Zero)
        {
            try
            {
                Win32GdiPlusVectorRenderer.FillRoundedRect(
                    gfx,
                    rect.Left,
                    rect.Top,
                    rect.Right - rect.Left,
                    rect.Bottom - rect.Top,
                    radius,
                    hovered ? pal.ActiveBgArgb : pal.AccentSoftArgb);
                Win32GdiPlusVectorRenderer.DrawRoundedRect(
                    gfx,
                    rect.Left,
                    rect.Top,
                    rect.Right - rect.Left,
                    rect.Bottom - rect.Top,
                    radius,
                    pal.AccentBorderArgb,
                    Math.Max(1f, (float)scale));

                Win32GdiPlusVectorRenderer.DrawIcon(
                    gfx,
                    TrayVectorIcon.CircleArrowUp,
                    rect.Left + ScalePx(10, scale),
                    iconY,
                    iconSize,
                    pal.AccentTextArgb,
                    strokeThickness: 1.75f);
                Win32GdiPlusVectorRenderer.DrawIcon(
                    gfx,
                    TrayVectorIcon.ChevronRight,
                    rect.Right - ScalePx(10, scale) - iconSize,
                    iconY,
                    iconSize,
                    pal.AccentTextArgb);
            }
            finally
            {
                Win32GdiPlusVectorRenderer.DeleteGraphics(gfx);
            }
        }

        string label = AppStrings.Format("Tray.RestartToUpdateFormat", $"v{_snapshot.ReadyUpdateVersion}");
        var textRect = new Win32Rect
        {
            Left = rect.Left + ScalePx(10, scale) + iconSize + ScalePx(8, scale),
            Top = rect.Top,
            Right = rect.Right - ScalePx(10, scale) - iconSize - ScalePx(6, scale),
            Bottom = rect.Bottom,
        };
        DrawStyledText(hdc, label, in textRect, 12.5, FwMedium, pal.AccentTextRef, DtLeft | DtEndEllipsis, isMono: false);
    }

    private void PaintOfflineBody(nint hdc, in FlyoutPalette pal, double scale)
    {
        int top = _layout.BodyTopPx;
        int boxSize = ScalePx(32, scale);
        int boxLeft = (_layout.WidthPx - boxSize) / 2;
        int boxTop = top + ScalePx(18, scale);
        int iconSize = ScalePx(16, scale);

        nint gfx = Win32GdiPlusVectorRenderer.CreateGraphicsFromHdc(hdc);
        if (gfx != nint.Zero)
        {
            try
            {
                Win32GdiPlusVectorRenderer.FillRoundedRect(gfx, boxLeft, boxTop, boxSize, boxSize, (float)(8.0 * scale), pal.SubtleBgArgb);
                Win32GdiPlusVectorRenderer.DrawRoundedRect(gfx, boxLeft, boxTop, boxSize, boxSize, (float)(8.0 * scale), pal.LineArgb, Math.Max(1f, (float)scale));
                Win32GdiPlusVectorRenderer.DrawIcon(
                    gfx,
                    TrayVectorIcon.Unplug,
                    boxLeft + ((boxSize - iconSize) / 2f),
                    boxTop + ((boxSize - iconSize) / 2f),
                    iconSize,
                    pal.DangerArgb,
                    strokeThickness: 1.75f);
            }
            finally
            {
                Win32GdiPlusVectorRenderer.DeleteGraphics(gfx);
            }
        }

        var titleRect = new Win32Rect
        {
            Left = ScalePx(16, scale),
            Top = boxTop + boxSize + ScalePx(8, scale),
            Right = _layout.WidthPx - ScalePx(16, scale),
            Bottom = boxTop + boxSize + ScalePx(26, scale),
        };
        DrawStyledText(hdc, AppStrings.Get("Standby.Offline"), in titleRect, 12.5, FwMedium, pal.InkRef, DtCenter | DtEndEllipsis, isMono: false);

        var subRect = new Win32Rect
        {
            Left = ScalePx(16, scale),
            Top = titleRect.Bottom + ScalePx(2, scale),
            Right = _layout.WidthPx - ScalePx(16, scale),
            Bottom = titleRect.Bottom + ScalePx(20, scale),
        };
        DrawStyledText(hdc, AppStrings.Get("Tray.OfflineHint"), in subRect, 11.5, FwNormal, pal.InkMutedRef, DtCenter | DtEndEllipsis, isMono: false);
    }

    private void PaintIdleBody(nint hdc, in FlyoutPalette pal, double scale)
    {
        int top = _layout.BodyTopPx;
        int boxSize = ScalePx(32, scale);
        int boxLeft = (_layout.WidthPx - boxSize) / 2;
        int boxTop = top + ScalePx(16, scale);
        int iconSize = ScalePx(16, scale);

        nint gfx = Win32GdiPlusVectorRenderer.CreateGraphicsFromHdc(hdc);
        if (gfx != nint.Zero)
        {
            try
            {
                Win32GdiPlusVectorRenderer.FillRoundedRect(gfx, boxLeft, boxTop, boxSize, boxSize, (float)(8.0 * scale), pal.SubtleBgArgb);
                Win32GdiPlusVectorRenderer.DrawRoundedRect(gfx, boxLeft, boxTop, boxSize, boxSize, (float)(8.0 * scale), pal.LineArgb, Math.Max(1f, (float)scale));
                Win32GdiPlusVectorRenderer.DrawIcon(
                    gfx,
                    TrayVectorIcon.Box,
                    boxLeft + ((boxSize - iconSize) / 2f),
                    boxTop + ((boxSize - iconSize) / 2f),
                    iconSize,
                    pal.InkMutedArgb);

                if (_layout.ShowIdleLaunchButton)
                {
                    Win32Rect btn = _layout.IdleLaunchButtonRect;
                    bool hovered = IsZoneHovered(HitZoneKind.IdleQuickLaunch);
                    bool disabled = _snapshot.IsLaunchingNewSandbox;
                    float radius = (float)(6.0 * scale);
                    Win32GdiPlusVectorRenderer.FillRoundedRect(
                        gfx,
                        btn.Left,
                        btn.Top,
                        btn.Right - btn.Left,
                        btn.Bottom - btn.Top,
                        radius,
                        hovered && !disabled ? pal.ActiveBgArgb : pal.AccentSoftArgb);
                    Win32GdiPlusVectorRenderer.DrawRoundedRect(
                        gfx,
                        btn.Left,
                        btn.Top,
                        btn.Right - btn.Left,
                        btn.Bottom - btn.Top,
                        radius,
                        pal.AccentBorderArgb,
                        Math.Max(1f, (float)scale));

                    int plusSize = ScalePx(13, scale);
                    int plusX = btn.Left + ScalePx(10, scale);
                    int plusY = btn.Top + ((btn.Bottom - btn.Top - plusSize) / 2);
                    Win32GdiPlusVectorRenderer.DrawIcon(
                        gfx,
                        TrayVectorIcon.Plus,
                        plusX,
                        plusY,
                        plusSize,
                        disabled ? pal.InkMutedArgb : pal.AccentTextArgb,
                        strokeThickness: 1.85f);
                }
            }
            finally
            {
                Win32GdiPlusVectorRenderer.DeleteGraphics(gfx);
            }
        }

        var titleRect = new Win32Rect
        {
            Left = ScalePx(16, scale),
            Top = boxTop + boxSize + ScalePx(8, scale),
            Right = _layout.WidthPx - ScalePx(16, scale),
            Bottom = boxTop + boxSize + ScalePx(25, scale),
        };
        DrawStyledText(hdc, AppStrings.Get("Tray.IdleTitle"), in titleRect, 12.5, FwMedium, pal.InkRef, DtCenter | DtEndEllipsis, isMono: false);

        string subtitle = _snapshot.QuickLaunchStatus == TrayQuickLaunchStatus.Ready
            ? AppStrings.Get("Tray.IdleReadySubtitle")
            : AppStrings.Get("Tray.IdleConnectedSubtitle");
        var subRect = new Win32Rect
        {
            Left = ScalePx(16, scale),
            Top = titleRect.Bottom + ScalePx(2, scale),
            Right = _layout.WidthPx - ScalePx(16, scale),
            Bottom = titleRect.Bottom + ScalePx(19, scale),
        };
        DrawStyledText(hdc, subtitle, in subRect, 11.5, FwNormal, pal.InkMutedRef, DtCenter | DtEndEllipsis, isMono: false);

        if (_layout.ShowIdleLaunchButton)
        {
            Win32Rect btn = _layout.IdleLaunchButtonRect;
            int plusSize = ScalePx(13, scale);
            var btnTextRect = new Win32Rect
            {
                Left = btn.Left + ScalePx(10, scale) + plusSize + ScalePx(5, scale),
                Top = btn.Top,
                Right = btn.Right - ScalePx(10, scale),
                Bottom = btn.Bottom,
            };
            DrawStyledText(
                hdc,
                AppStrings.Get("Tray.QuickLaunchButton"),
                in btnTextRect,
                12.0,
                FwMedium,
                _snapshot.IsLaunchingNewSandbox ? pal.InkMutedRef : pal.AccentTextRef,
                DtLeft | DtEndEllipsis,
                isMono: false);
        }
    }

    private void PaintSandboxRows(nint hdc, in FlyoutPalette pal, double scale)
    {
        float rowRadius = (float)(7.0 * scale);
        float btnRadius = (float)(6.0 * scale);
        int modeIconSize = ScalePx(12, scale);
        int actionIconSize = ScalePx(14, scale);
        int netIconSize = ScalePx(13, scale);
        int winIconSize = ScalePx(13, scale);

        nint gfx = Win32GdiPlusVectorRenderer.CreateGraphicsFromHdc(hdc);
        try
        {
            for (int i = 0; i < _layout.Rows.Count; i++)
            {
                SandboxRowLayout row = _layout.Rows[i];
                TrayFlyoutSandboxItem item = row.Item;
                Win32Rect r = row.RowRect;

                // Row hover background
                if (row.IsHovered && !item.IsBusy && gfx != nint.Zero)
                {
                    Win32GdiPlusVectorRenderer.FillRoundedRect(
                        gfx,
                        r.Left,
                        r.Top,
                        r.Right - r.Left,
                        r.Bottom - r.Top,
                        rowRadius,
                        pal.HoverBgArgb);
                }

                // Left status indicator (spinner / amber / green dot)
                if (gfx != nint.Zero)
                {
                    float dotCx = (row.DotRect.Left + row.DotRect.Right) * 0.5f;
                    float dotCy = (row.DotRect.Top + row.DotRect.Bottom) * 0.5f;
                    if (item.IsBusy)
                    {
                        Win32GdiPlusVectorRenderer.DrawSpinnerArc(
                            gfx,
                            dotCx,
                            dotCy,
                            (float)(13.0 * scale),
                            Math.Max(1.5f, (float)(1.7 * scale)),
                            _spinnerAngleDeg,
                            pal.LineStrongArgb,
                            pal.AccentTextArgb);
                    }
                    else
                    {
                        uint dotColor = item.IsAgentUnresponsive ? pal.DotWarnArgb : pal.DotOnArgb;
                        Win32GdiPlusVectorRenderer.FillCircle(gfx, dotCx, dotCy, (float)(7.0 * scale), dotColor);
                    }
                }

                // Compute available space for name + quiet badges
                int nameLeft = row.DotRect.Right + ScalePx(7, scale);
                int nameMaxRight = r.Right - row.RightSlotWidth;
                int badgeCount = (item.IsEphemeral ? 1 : 0) + (item.IsAgentUnresponsive ? 1 : 0);
                int badgesReserve = badgeCount > 0
                    ? (badgeCount * (modeIconSize + ScalePx(5, scale))) + ScalePx(2, scale)
                    : 0;
                int maxNameWidth = Math.Max(ScalePx(36, scale), nameMaxRight - nameLeft - badgesReserve);
                int measuredNameW = Math.Min(
                    maxNameWidth,
                    MeasureTextWidth(hdc, item.Name, 13.0, FwMedium, isMono: false));

                if (item.IsBusy)
                {
                    var nameRect = new Win32Rect
                    {
                        Left = nameLeft,
                        Top = r.Top + ScalePx(4, scale),
                        Right = Math.Max(nameLeft, r.Right - ScalePx(10, scale)),
                        Bottom = r.Top + ScalePx(22, scale),
                    };
                    DrawStyledText(hdc, item.Name, in nameRect, 13.0, FwMedium, pal.InkDimmedRef, DtLeft | DtEndEllipsis, isMono: false);

                    var busyRect = new Win32Rect
                    {
                        Left = nameLeft,
                        Top = r.Top + ScalePx(23, scale),
                        Right = Math.Max(nameLeft, r.Right - ScalePx(10, scale)),
                        Bottom = r.Bottom - ScalePx(3, scale),
                    };
                    DrawStyledText(hdc, ResolveBusyStatusText(item), in busyRect, 11.5, FwMedium, pal.AccentTextRef, DtLeft | DtEndEllipsis, isMono: false);
                    continue;
                }

                var normalNameRect = new Win32Rect
                {
                    Left = nameLeft,
                    Top = r.Top,
                    Right = nameLeft + maxNameWidth,
                    Bottom = r.Bottom,
                };
                DrawStyledText(hdc, item.Name, in normalNameRect, 13.0, FwMedium, pal.InkRef, DtLeft | DtEndEllipsis, isMono: false);

                // Quiet mode badges right beside name (Hourglass / Unplug)
                if (gfx != nint.Zero && badgeCount > 0)
                {
                    int badgeX = nameLeft + measuredNameW + ScalePx(5, scale);
                    int badgeY = r.Top + ((r.Bottom - r.Top - modeIconSize) / 2);
                    if (item.IsEphemeral && badgeX + modeIconSize <= nameMaxRight)
                    {
                        Win32GdiPlusVectorRenderer.DrawIcon(
                            gfx,
                            TrayVectorIcon.Hourglass,
                            badgeX,
                            badgeY,
                            modeIconSize,
                            pal.InkMutedArgb);
                        badgeX += modeIconSize + ScalePx(5, scale);
                    }

                    if (item.IsAgentUnresponsive && badgeX + modeIconSize <= nameMaxRight)
                    {
                        Win32GdiPlusVectorRenderer.DrawIcon(
                            gfx,
                            TrayVectorIcon.Unplug,
                            badgeX,
                            badgeY,
                            modeIconSize,
                            pal.DotWarnArgb,
                            strokeThickness: 1.75f);
                    }
                }

                // Right slot: Scheme A hover action icons OR calm default metadata
                if (row.IsHovered)
                {
                    for (int b = 0; b < row.ActionButtons.Count; b++)
                    {
                        ActionButtonLayout btn = row.ActionButtons[b];
                        bool btnHovered = IsActionButtonHovered(row.RowIndex, btn.ActionKind);
                        bool btnPressed = IsActionButtonPressed(row.RowIndex, btn.ActionKind);

                        uint bgArgb = 0;
                        uint fgArgb = pal.InkSecondaryArgb;
                        if (!btn.Enabled)
                        {
                            fgArgb = pal.InkDisabledArgb;
                        }
                        else if (btn.IsDanger)
                        {
                            if (btnHovered || btnPressed)
                            {
                                bgArgb = pal.DangerSoftArgb;
                                fgArgb = pal.DangerArgb;
                            }
                            else if (btn.EmphasizeDanger)
                            {
                                fgArgb = pal.DangerArgb;
                            }
                        }
                        else if (btnPressed)
                        {
                            bgArgb = pal.PressedBgArgb;
                            fgArgb = pal.InkArgb;
                        }
                        else if (btnHovered)
                        {
                            bgArgb = pal.ButtonHoverOnRowArgb;
                            fgArgb = pal.InkArgb;
                        }

                        if (gfx != nint.Zero)
                        {
                            if (bgArgb != 0)
                            {
                                Win32GdiPlusVectorRenderer.FillRoundedRect(
                                    gfx,
                                    btn.Rect.Left,
                                    btn.Rect.Top,
                                    btn.Rect.Right - btn.Rect.Left,
                                    btn.Rect.Bottom - btn.Rect.Top,
                                    btnRadius,
                                    bgArgb);
                            }

                            float iconX = btn.Rect.Left + ((btn.Rect.Right - btn.Rect.Left - actionIconSize) * 0.5f);
                            float iconY = btn.Rect.Top + ((btn.Rect.Bottom - btn.Rect.Top - actionIconSize) * 0.5f);
                            Win32GdiPlusVectorRenderer.DrawIcon(gfx, btn.Icon, iconX, iconY, actionIconSize, fgArgb);
                        }
                    }
                }
                else
                {
                    string countStr = item.ActiveWindowCount.ToString(CultureInfo.InvariantCulture);
                    int countW = MeasureTextWidth(hdc, countStr, 11.5, FwNormal, isMono: true);
                    int rightPad = ScalePx(10, scale);
                    int countRight = r.Right - rightPad;
                    int countLeft = countRight - countW;
                    int winIconLeft = countLeft - ScalePx(4, scale) - winIconSize;
                    int netIconLeft = winIconLeft - ScalePx(10, scale) - netIconSize;

                    if (gfx != nint.Zero)
                    {
                        Win32GdiPlusVectorRenderer.DrawIcon(
                            gfx,
                            ResolveNetworkIcon(item.NetworkMode),
                            netIconLeft,
                            r.Top + ((r.Bottom - r.Top - netIconSize) * 0.5f),
                            netIconSize,
                            pal.InkMutedArgb);
                        Win32GdiPlusVectorRenderer.DrawIcon(
                            gfx,
                            TrayVectorIcon.AppWindow,
                            winIconLeft,
                            r.Top + ((r.Bottom - r.Top - winIconSize) * 0.5f),
                            winIconSize,
                            pal.InkMutedArgb);
                    }

                    var countRect = new Win32Rect
                    {
                        Left = countLeft,
                        Top = r.Top,
                        Right = countRight + ScalePx(1, scale),
                        Bottom = r.Bottom,
                    };
                    DrawStyledText(hdc, countStr, in countRect, 11.5, FwNormal, pal.InkMutedRef, DtLeft, isMono: true);
                }
            }

            // Subtle scroll thumb if > 6 running sandboxes
            int totalRows = _snapshot.RunningSandboxes.Count;
            if (totalRows > MaxVisibleSandboxRows && gfx != nint.Zero)
            {
                int trackTop = _layout.BodyTopPx + ScalePx(8, scale);
                int trackBottom = _layout.FooterTopPx - ScalePx(8, scale);
                int trackH = Math.Max(ScalePx(16, scale), trackBottom - trackTop);
                int thumbH = Math.Max(ScalePx(20, scale), (int)Math.Round(trackH * (MaxVisibleSandboxRows / (double)totalRows)));
                int maxOffset = totalRows - MaxVisibleSandboxRows;
                int thumbY = trackTop + (maxOffset > 0 ? (int)Math.Round((trackH - thumbH) * (_scrollOffsetRows / (double)maxOffset)) : 0);
                int thumbW = Math.Max(2, ScalePx(3, scale));
                int thumbX = _layout.WidthPx - ScalePx(5, scale);
                Win32GdiPlusVectorRenderer.FillRoundedRect(gfx, thumbX, thumbY, thumbW, thumbH, thumbW * 0.5f, pal.LineStrongArgb);
            }
        }
        finally
        {
            Win32GdiPlusVectorRenderer.DeleteGraphics(gfx);
        }
    }

    private void PaintFooter(nint hdc, in FlyoutPalette pal, double scale)
    {
        int footerTop = _layout.FooterTopPx;
        var hairline = new Win32Rect
        {
            Left = 0,
            Top = footerTop,
            Right = _layout.WidthPx,
            Bottom = footerTop + _layout.HairlinePx,
        };
        FillSolidRect(hdc, in hairline, pal.LineRef);

        float radius = (float)(6.0 * scale);
        bool openHovered = IsZoneHovered(HitZoneKind.FooterOpenApp);
        bool quickHovered = IsZoneHovered(HitZoneKind.FooterQuickLaunch);
        bool exitHovered = IsZoneHovered(HitZoneKind.FooterExit);
        bool quickEnabled = _snapshot.IsServiceConnected && !_snapshot.IsLaunchingNewSandbox;

        Win32Rect openRect = _layout.FooterOpenAppRect;
        Win32Rect quickRect = _layout.FooterQuickLaunchRect;
        Win32Rect exitRect = _layout.FooterExitRect;

        int openIconSize = ScalePx(13, scale);
        int plusIconSize = ScalePx(15, scale);
        int exitIconSize = ScalePx(14, scale);

        nint gfx = Win32GdiPlusVectorRenderer.CreateGraphicsFromHdc(hdc);
        if (gfx != nint.Zero)
        {
            try
            {
                if (openHovered)
                {
                    Win32GdiPlusVectorRenderer.FillRoundedRect(
                        gfx,
                        openRect.Left,
                        openRect.Top,
                        openRect.Right - openRect.Left,
                        openRect.Bottom - openRect.Top,
                        radius,
                        pal.HoverBgArgb);
                }

                Win32GdiPlusVectorRenderer.DrawIcon(
                    gfx,
                    TrayVectorIcon.ExternalLink,
                    openRect.Left + ScalePx(9, scale),
                    openRect.Top + ((openRect.Bottom - openRect.Top - openIconSize) * 0.5f),
                    openIconSize,
                    openHovered ? pal.InkArgb : pal.InkSecondaryArgb);

                if (quickHovered && quickEnabled)
                {
                    Win32GdiPlusVectorRenderer.FillRoundedRect(
                        gfx,
                        quickRect.Left,
                        quickRect.Top,
                        quickRect.Right - quickRect.Left,
                        quickRect.Bottom - quickRect.Top,
                        radius,
                        pal.HoverBgArgb);
                }

                Win32GdiPlusVectorRenderer.DrawIcon(
                    gfx,
                    TrayVectorIcon.Plus,
                    quickRect.Left + ((quickRect.Right - quickRect.Left - plusIconSize) * 0.5f),
                    quickRect.Top + ((quickRect.Bottom - quickRect.Top - plusIconSize) * 0.5f),
                    plusIconSize,
                    !quickEnabled ? pal.InkDisabledArgb : (quickHovered ? pal.InkArgb : pal.InkSecondaryArgb));

                if (exitHovered)
                {
                    Win32GdiPlusVectorRenderer.FillRoundedRect(
                        gfx,
                        exitRect.Left,
                        exitRect.Top,
                        exitRect.Right - exitRect.Left,
                        exitRect.Bottom - exitRect.Top,
                        radius,
                        pal.DangerSoftArgb);
                }

                Win32GdiPlusVectorRenderer.DrawIcon(
                    gfx,
                    TrayVectorIcon.Power,
                    exitRect.Left + ((exitRect.Right - exitRect.Left - exitIconSize) * 0.5f),
                    exitRect.Top + ((exitRect.Bottom - exitRect.Top - exitIconSize) * 0.5f),
                    exitIconSize,
                    exitHovered ? pal.DangerArgb : pal.InkSecondaryArgb);
            }
            finally
            {
                Win32GdiPlusVectorRenderer.DeleteGraphics(gfx);
            }
        }

        var openTextRect = new Win32Rect
        {
            Left = openRect.Left + ScalePx(9, scale) + openIconSize + ScalePx(6, scale),
            Top = openRect.Top,
            Right = openRect.Right - ScalePx(6, scale),
            Bottom = openRect.Bottom,
        };
        DrawStyledText(
            hdc,
            AppStrings.Get("Tray.OpenApp"),
            in openTextRect,
            12.0,
            FwMedium,
            openHovered ? pal.InkRef : pal.InkSecondaryRef,
            DtLeft | DtEndEllipsis,
            isMono: false);
    }

    // ---------- Pointer, Hover-Bridge, Tooltip & Action Dispatch ----------

    private void UpdateHoverFromClientPoint(int x, int y)
    {
        int nextRowIndex = FindRowIndexAt(x, y);
        bool rowChanged = nextRowIndex != _hoveredRowIndex;
        if (rowChanged)
        {
            _hoveredRowIndex = nextRowIndex;
            _hoveredZoneIndex = -1;
            _pressedZoneIndex = -1;
            _layout = BuildLayout(measureDc: nint.Zero);
        }

        int nextZoneIndex = FindHitZoneIndexAt(x, y);
        bool zoneChanged = rowChanged || nextZoneIndex != _hoveredZoneIndex;
        if (zoneChanged)
        {
            _hoveredZoneIndex = nextZoneIndex;
            ScheduleOrHideTooltip(nextZoneIndex);
        }

        if (rowChanged || zoneChanged)
        {
            InvalidateSurface();
        }
    }

    private void ScheduleOrHideTooltip(int zoneIndex)
    {
        if (_hwnd == nint.Zero)
        {
            return;
        }

        _ = KillTimer(_hwnd, TimerIdTooltip);

        if (zoneIndex < 0 || zoneIndex >= _layout.HitZones.Count)
        {
            _tooltipZoneIndex = -1;
            _tooltip.Hide();
            return;
        }

        HitZone zone = _layout.HitZones[zoneIndex];
        if (string.IsNullOrWhiteSpace(zone.Tooltip))
        {
            _tooltipZoneIndex = -1;
            _tooltip.Hide();
            return;
        }

        _tooltipZoneIndex = zoneIndex;
        if (_tooltip.IsVisible)
        {
            ShowActiveTooltip();
        }
        else
        {
            _ = SetTimer(_hwnd, TimerIdTooltip, TooltipDelayMs, nint.Zero);
        }
    }

    private void ShowActiveTooltip()
    {
        if (!_isVisible || _tooltipZoneIndex < 0 || _tooltipZoneIndex >= _layout.HitZones.Count)
        {
            _tooltip.Hide();
            return;
        }

        HitZone zone = _layout.HitZones[_tooltipZoneIndex];
        if (string.IsNullOrWhiteSpace(zone.Tooltip))
        {
            _tooltip.Hide();
            return;
        }

        int centerX = _windowScreenRect.Left + ((zone.Rect.Left + zone.Rect.Right) / 2);
        int topY = _windowScreenRect.Top + zone.Rect.Top;
        int bottomY = _windowScreenRect.Top + zone.Rect.Bottom;
        _tooltip.ShowForAnchor(zone.Tooltip, centerX, topY, bottomY, _isDarkMode, _dpi);
    }

    private void OnHoverLeaveTimerTick()
    {
        if (!_isVisible || _isPinned)
        {
            if (_hwnd != nint.Zero)
            {
                _ = KillTimer(_hwnd, TimerIdHoverLeave);
            }

            return;
        }

        if (!GetCursorPos(out Win32Point cursor))
        {
            return;
        }

        if (IsCursorInsideHoverBridge(cursor.X, cursor.Y))
        {
            _leftHoverZoneTickMs = 0;
            return;
        }

        long now = Environment.TickCount64;
        if (_leftHoverZoneTickMs == 0)
        {
            _leftHoverZoneTickMs = now;
            return;
        }

        if (now - _leftHoverZoneTickMs >= HoverLeaveGraceMs)
        {
            HideFlyout();
        }
    }

    private bool IsPointInsideAnchorIcon(int screenX, int screenY)
    {
        double scale = _dpi / 96.0;
        int pad = ScalePx(6, scale);
        return screenX >= _anchorIconRect.Left - pad
            && screenX <= _anchorIconRect.Right + pad
            && screenY >= _anchorIconRect.Top - pad
            && screenY <= _anchorIconRect.Bottom + pad;
    }

    private bool IsCursorInsideHoverBridge(int screenX, int screenY)
    {
        double scale = _dpi / 96.0;
        int flyoutPad = ScalePx(4, scale);
        int iconPad = ScalePx(6, scale);

        if (screenX >= _windowScreenRect.Left - flyoutPad
            && screenX <= _windowScreenRect.Right + flyoutPad
            && screenY >= _windowScreenRect.Top - flyoutPad
            && screenY <= _windowScreenRect.Bottom + flyoutPad)
        {
            return true;
        }

        if (screenX >= _anchorIconRect.Left - iconPad
            && screenX <= _anchorIconRect.Right + iconPad
            && screenY >= _anchorIconRect.Top - iconPad
            && screenY <= _anchorIconRect.Bottom + iconPad)
        {
            return true;
        }

        // Smooth vertical corridor connecting the tray icon rect and flyout bottom edge.
        int bridgeLeft = Math.Min(_anchorIconRect.Left, _windowScreenRect.Left) - iconPad;
        int bridgeRight = Math.Max(_anchorIconRect.Right, _windowScreenRect.Right) + iconPad;
        int bridgeTop = Math.Min(_windowScreenRect.Bottom, _anchorIconRect.Bottom);
        int bridgeBottom = Math.Max(_windowScreenRect.Top, _anchorIconRect.Top);
        if (bridgeTop <= bridgeBottom)
        {
            return screenX >= bridgeLeft
                && screenX <= bridgeRight
                && screenY >= bridgeTop
                && screenY <= bridgeBottom;
        }

        return false;
    }

    private void InvokeZone(HitZone zone)
    {
        if (!zone.Enabled)
        {
            return;
        }

        _tooltip.Hide();
        switch (zone.Kind)
        {
            case HitZoneKind.UpdateBanner:
                HideFlyout();
                UpdateRequested?.Invoke();
                break;

            case HitZoneKind.IdleQuickLaunch:
            case HitZoneKind.FooterQuickLaunch:
                QuickLaunchRequested?.Invoke();
                break;

            case HitZoneKind.FooterOpenApp:
                HideFlyout();
                OpenAppRequested?.Invoke();
                break;

            case HitZoneKind.FooterExit:
                HideFlyout();
                ExitRequested?.Invoke();
                break;

            case HitZoneKind.SandboxRow when !string.IsNullOrWhiteSpace(zone.SandboxId):
                HideFlyout();
                SandboxActionRequested?.Invoke(zone.SandboxId, TraySandboxActionKind.OpenDetail);
                break;

            case HitZoneKind.SandboxAction when !string.IsNullOrWhiteSpace(zone.SandboxId):
                SandboxActionRequested?.Invoke(zone.SandboxId, zone.ActionKind);
                break;
        }
    }

    private int FindRowIndexAt(int x, int y)
    {
        for (int i = 0; i < _layout.Rows.Count; i++)
        {
            if (ContainsPoint(_layout.Rows[i].RowRect, x, y))
            {
                return _layout.Rows[i].RowIndex;
            }
        }

        return -1;
    }

    private int FindHitZoneIndexAt(int x, int y)
    {
        for (int i = 0; i < _layout.HitZones.Count; i++)
        {
            if (ContainsPoint(_layout.HitZones[i].Rect, x, y))
            {
                return i;
            }
        }

        return -1;
    }

    private bool IsZoneHovered(HitZoneKind kind)
    {
        return _hoveredZoneIndex >= 0
            && _hoveredZoneIndex < _layout.HitZones.Count
            && _layout.HitZones[_hoveredZoneIndex].Kind == kind;
    }

    private bool IsActionButtonHovered(int rowIndex, TraySandboxActionKind actionKind)
    {
        if (_hoveredZoneIndex < 0 || _hoveredZoneIndex >= _layout.HitZones.Count)
        {
            return false;
        }

        HitZone z = _layout.HitZones[_hoveredZoneIndex];
        return z.Kind == HitZoneKind.SandboxAction && z.RowIndex == rowIndex && z.ActionKind == actionKind;
    }

    private bool IsActionButtonPressed(int rowIndex, TraySandboxActionKind actionKind)
    {
        if (_pressedZoneIndex < 0 || _pressedZoneIndex >= _layout.HitZones.Count)
        {
            return false;
        }

        HitZone z = _layout.HitZones[_pressedZoneIndex];
        return z.Kind == HitZoneKind.SandboxAction && z.RowIndex == rowIndex && z.ActionKind == actionKind;
    }

    private bool IsInteractiveHoverCursor()
    {
        if (_hoveredZoneIndex < 0 || _hoveredZoneIndex >= _layout.HitZones.Count)
        {
            return false;
        }

        HitZone z = _layout.HitZones[_hoveredZoneIndex];
        return z.Enabled && z.Kind != HitZoneKind.MetaBadge;
    }

    // ---------- Copy & Semantic Mapping Helpers ----------

    private void ResolveHeaderStatus(out string text, out uint dotArgb, out bool showSpinner)
    {
        FlyoutPalette pal = FlyoutPalette.ForTheme(_isDarkMode);
        showSpinner = false;

        if (!_snapshot.IsServiceConnected)
        {
            text = AppStrings.Get("Standby.Offline");
            dotArgb = pal.DangerArgb;
            return;
        }

        if (_snapshot.IsLaunchingNewSandbox)
        {
            text = AppStrings.Get("Tray.StatusLaunchingNew");
            dotArgb = pal.AccentTextArgb;
            showSpinner = true;
            return;
        }

        if (_snapshot.RunningSandboxes.Count > 0)
        {
            text = AppStrings.Format("Tray.RunningCountFormat", _snapshot.RunningSandboxes.Count);
            dotArgb = pal.DotOnArgb;
            return;
        }

        switch (_snapshot.QuickLaunchStatus)
        {
            case TrayQuickLaunchStatus.Ready:
                text = AppStrings.Get("Tray.QuickLaunchReady");
                dotArgb = pal.DotOnArgb;
                return;

            case TrayQuickLaunchStatus.Preparing:
                text = AppStrings.Get("Tray.QuickLaunchPreparing");
                dotArgb = pal.AccentTextArgb;
                showSpinner = true;
                return;

            default:
                text = AppStrings.Get("Standby.StandingBy");
                dotArgb = pal.DotOffArgb;
                return;
        }
    }

    private static string ResolveBusyStatusText(TrayFlyoutSandboxItem item)
    {
        return item.LocalBusyKind switch
        {
            TraySandboxBusyKind.OpeningWindow => AppStrings.Get("Tray.StatusOpeningWindow"),
            TraySandboxBusyKind.SavingState => AppStrings.Get("Sandboxes.StatusSavingState"),
            TraySandboxBusyKind.Restarting => AppStrings.Get("Tray.StatusRestarting"),
            TraySandboxBusyKind.Stopping => item.IsEphemeral
                ? AppStrings.Get("Sandboxes.StatusCleaning")
                : AppStrings.Get("Sandboxes.StatusStopping"),
            _ when item.State == SandboxInstanceState.Starting => AppStrings.Get("Sandboxes.StatusStarting"),
            _ when item.State == SandboxInstanceState.Draining => item.IsEphemeral
                ? AppStrings.Get("Sandboxes.StatusCleaning")
                : AppStrings.Get("Sandboxes.StatusStopping"),
            _ => AppStrings.Get("Sandboxes.StatusStarting"),
        };
    }

    private static string ResolveHibernateTooltip(TrayFlyoutSandboxItem item)
    {
        if (item.IsAgentUnresponsive)
        {
            return AppStrings.Get("Agent.UnavailableControlTooltip");
        }

        if (!item.CanSaveState)
        {
            if (item.HasGpuPv)
            {
                return AppStrings.Get("Sandboxes.HibernateUnavailableGpuTooltip");
            }

            if (item.HasPendingHardwareRestart)
            {
                return AppStrings.Get("Sandboxes.HibernateUnavailablePendingRestartTooltip");
            }

            if (item.HasPlan9Device)
            {
                return AppStrings.Get("Sandboxes.HibernateUnavailableSharesTooltip");
            }

            return AppStrings.Get("Sandboxes.HibernateUnavailableTooltip");
        }

        return AppStrings.Get("Sandboxes.HibernateTooltip");
    }

    private static string ResolveStopTooltip(TrayFlyoutSandboxItem item)
    {
        if (item.IsAgentUnresponsive)
        {
            return AppStrings.Get("Agent.ForceStopTooltip");
        }

        return item.IsEphemeral
            ? AppStrings.Get("Tray.StopAndCleanTooltip")
            : AppStrings.Get("Tray.StopSandboxTooltip");
    }

    private static TrayVectorIcon ResolveNetworkIcon(NetworkIsolationMode mode) => mode switch
    {
        NetworkIsolationMode.AirGapped => TrayVectorIcon.Ban,
        NetworkIsolationMode.InternetOnly => TrayVectorIcon.Globe,
        NetworkIsolationMode.VpnTunnel => TrayVectorIcon.Shield,
        _ => TrayVectorIcon.Network,
    };

    private static string ResolveNetworkLabel(NetworkIsolationMode mode) => mode switch
    {
        NetworkIsolationMode.AirGapped => AppStrings.Get("Network.ModeAirGappedShort"),
        NetworkIsolationMode.InternetOnly => AppStrings.Get("Network.ModeInternetOnlyShort"),
        NetworkIsolationMode.StandardNat => AppStrings.Get("Network.ModeStandardNatShort"),
        NetworkIsolationMode.Transparent => AppStrings.Get("Network.ModeTransparentShort"),
        NetworkIsolationMode.VpnTunnel => AppStrings.Get("Network.ModeVpnTunnelShort"),
        _ => AppStrings.Get("Network.ModeInternetOnlyShort"),
    };

    // ---------- GDI Text & Measurement Utilities ----------

    private int MeasureTextWidth(nint existingDc, string text, double ptSize, int weight, bool isMono)
    {
        if (string.IsNullOrEmpty(text))
        {
            return 0;
        }

        bool ownsDc = existingDc == nint.Zero;
        nint hdc = ownsDc ? GetDC(_hwnd) : existingDc;
        if (hdc == nint.Zero)
        {
            return (int)Math.Ceiling(text.Length * ptSize * 0.65 * (_dpi / 96.0));
        }

        nint font = CreateUiFont(ptSize, weight, isMono);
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

            if (ownsDc)
            {
                _ = ReleaseDC(_hwnd, hdc);
            }
        }
    }

    private void DrawStyledText(
        nint hdc,
        string text,
        in Win32Rect rect,
        double logicalPxSize,
        int weight,
        uint colorRef,
        uint alignFlags,
        bool isMono)
    {
        if (string.IsNullOrEmpty(text) || rect.Right <= rect.Left || rect.Bottom <= rect.Top)
        {
            return;
        }

        nint font = CreateUiFont(logicalPxSize, weight, isMono);
        nint oldFont = font != nint.Zero ? SelectObject(hdc, font) : nint.Zero;
        int prevBk = SetBkMode(hdc, TransparentBkMode);
        try
        {
            Win32Rect drawRect = rect;
            _ = SetTextColor(hdc, colorRef);
            _ = DrawTextW(
                hdc,
                text,
                text.Length,
                ref drawRect,
                DtSingleLine | DtVCenter | DtNoPrefix | alignFlags);
        }
        finally
        {
            _ = SetBkMode(hdc, prevBk);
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

    private nint CreateUiFont(double logicalPxSize, int weight, bool isMono)
    {
        int heightPx = -Math.Max(10, (int)Math.Round(logicalPxSize * _dpi / 96.0));
        string faceName = isMono
            ? "Cascadia Mono"
            : ResolveFontFaceForLocale(SandvisorLocalizer.EffectiveLanguage);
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

    private static nint CreateTopDownDibSection(nint hdc, int width, int height, out nint bitsPtr)
    {
        var bmi = new BitmapInfo
        {
            Header = new BitmapInfoHeader
            {
                Size = (uint)Marshal.SizeOf<BitmapInfoHeader>(),
                Width = width,
                Height = -height, // Top-down DIB
                Planes = 1,
                BitCount = 32,
                Compression = BiRgb,
            },
        };
        return CreateDIBSection(hdc, in bmi, DibRgbColors, out bitsPtr, nint.Zero, 0);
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

    private static bool ContainsPoint(in Win32Rect rect, int x, int y) =>
        x >= rect.Left && x < rect.Right && y >= rect.Top && y < rect.Bottom;

    private static int ScalePx(int logicalPx, double scale) => Math.Max(1, (int)Math.Round(logicalPx * scale));

    private static uint MakeColorRef(byte r, byte g, byte b) => (uint)(r | (g << 8) | (b << 16));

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

    // ---------- Win32 Window Procedure ----------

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
                    WndProc = &FlyoutWndProc,
                    Instance = GetModuleHandleW(null),
                    Cursor = LoadCursorW(nint.Zero, new nint(IdcArrow)),
                    ClassName = classNamePtr,
                };
                _ = RegisterClassExW(in wc);
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint FlyoutWndProc(nint hwnd, uint msg, nuint wParam, nint lParam)
    {
        try
        {
            if (s_instances.TryGetValue(hwnd, out Win32TrayStatusFlyout? flyout) && !flyout._disposed)
            {
                switch (msg)
                {
                    case WmEraseBkgnd:
                        return new nint(1);

                    case WmPaint:
                        flyout.OnPaint();
                        return nint.Zero;

                    case WmMouseActivate:
                        if (!flyout._isPinned)
                        {
                            return MaNoActivate;
                        }

                        break;

                    case WmSetCursor:
                        if (((uint)lParam & 0xFFFF) == 1) // HTCLIENT
                        {
                            nint cursor = flyout.IsInteractiveHoverCursor()
                                ? flyout._handCursor
                                : flyout._arrowCursor;
                            if (cursor != nint.Zero)
                            {
                                _ = SetCursor(cursor);
                                return new nint(1);
                            }
                        }

                        break;

                    case WmMouseMove:
                    {
                        flyout._pointerInside = true;
                        flyout._leftHoverZoneTickMs = 0;
                        if (!flyout._trackingMouseLeave)
                        {
                            var tme = new TrackMouseEventStruct
                            {
                                Size = (uint)Marshal.SizeOf<TrackMouseEventStruct>(),
                                Flags = TmeLeave,
                                HwndTrack = hwnd,
                            };
                            flyout._trackingMouseLeave = TrackMouseEvent(ref tme);
                        }

                        int x = unchecked((short)(lParam & 0xFFFF));
                        int y = unchecked((short)((lParam >> 16) & 0xFFFF));
                        flyout.UpdateHoverFromClientPoint(x, y);
                        return nint.Zero;
                    }

                    case WmMouseLeave:
                        flyout._trackingMouseLeave = false;
                        flyout._pointerInside = false;
                        flyout._pressedZoneIndex = -1;
                        flyout._tooltipZoneIndex = -1;
                        _ = KillTimer(hwnd, TimerIdTooltip);
                        flyout._tooltip.Hide();
                        if (flyout._hoveredRowIndex != -1 || flyout._hoveredZoneIndex != -1)
                        {
                            flyout._hoveredRowIndex = -1;
                            flyout._hoveredZoneIndex = -1;
                            flyout._layout = flyout.BuildLayout(measureDc: nint.Zero);
                            flyout.InvalidateSurface();
                        }

                        return nint.Zero;

                    case WmLButtonDown:
                    {
                        int x = unchecked((short)(lParam & 0xFFFF));
                        int y = unchecked((short)((lParam >> 16) & 0xFFFF));
                        flyout.UpdateHoverFromClientPoint(x, y);
                        flyout._pressedZoneIndex = flyout._hoveredZoneIndex;
                        flyout._tooltip.Hide();
                        flyout.InvalidateSurface();
                        return nint.Zero;
                    }

                    case WmLButtonUp:
                    {
                        int x = unchecked((short)(lParam & 0xFFFF));
                        int y = unchecked((short)((lParam >> 16) & 0xFFFF));
                        int pressed = flyout._pressedZoneIndex;
                        flyout._pressedZoneIndex = -1;
                        flyout.UpdateHoverFromClientPoint(x, y);
                        int hit = flyout._hoveredZoneIndex;
                        flyout.InvalidateSurface();

                        if (hit >= 0
                            && hit == pressed
                            && hit < flyout._layout.HitZones.Count)
                        {
                            flyout.InvokeZone(flyout._layout.HitZones[hit]);
                        }

                        return nint.Zero;
                    }

                    case WmMouseWheel:
                    {
                        if (flyout._snapshot.RunningSandboxes.Count > MaxVisibleSandboxRows)
                        {
                            short wheelDelta = unchecked((short)((wParam >> 16) & 0xFFFF));
                            int deltaRows = wheelDelta > 0 ? -1 : 1;
                            int nextOffset = Math.Clamp(
                                flyout._scrollOffsetRows + deltaRows,
                                0,
                                flyout._snapshot.RunningSandboxes.Count - MaxVisibleSandboxRows);
                            if (nextOffset != flyout._scrollOffsetRows)
                            {
                                flyout._scrollOffsetRows = nextOffset;
                                flyout._hoveredRowIndex = -1;
                                flyout._hoveredZoneIndex = -1;
                                flyout._pressedZoneIndex = -1;
                                flyout._tooltipZoneIndex = -1;
                                _ = KillTimer(hwnd, TimerIdTooltip);
                                flyout._tooltip.Hide();
                                flyout._layout = flyout.BuildLayout(measureDc: nint.Zero);
                                if (GetCursorPos(out Win32Point pt))
                                {
                                    flyout.UpdateHoverFromClientPoint(
                                        pt.X - flyout._windowScreenRect.Left,
                                        pt.Y - flyout._windowScreenRect.Top);
                                }

                                flyout.InvalidateSurface();
                            }
                        }

                        return nint.Zero;
                    }

                    case WmTimer:
                    {
                        if (wParam == TimerIdHoverLeave)
                        {
                            flyout.OnHoverLeaveTimerTick();
                        }
                        else if (wParam == TimerIdTooltip)
                        {
                            _ = KillTimer(hwnd, TimerIdTooltip);
                            flyout.ShowActiveTooltip();
                        }
                        else if (wParam == TimerIdSpinner)
                        {
                            if (!flyout._isVisible || !flyout.HasAnyBusySpinner())
                            {
                                flyout.StopSpinnerTimer();
                            }
                            else
                            {
                                flyout._spinnerAngleDeg = (flyout._spinnerAngleDeg + 14f) % 360f;
                                flyout.InvalidateSurface();
                            }
                        }

                        return nint.Zero;
                    }

                    case WmActivate:
                        if ((wParam & 0xFFFF) == WaInactive && flyout._isPinned)
                        {
                            if (GetCursorPos(out Win32Point cursor) && flyout.IsPointInsideAnchorIcon(cursor.X, cursor.Y))
                            {
                                flyout._lastDeactivatedOnIconTickMs = Environment.TickCount64;
                            }
                            else
                            {
                                flyout._lastDeactivatedOnIconTickMs = 0;
                            }

                            flyout.HideFlyout();
                        }

                        return nint.Zero;

                    case WmKeyDown:
                        if ((uint)(wParam & 0xFFFF) == VkEscape)
                        {
                            flyout.HideFlyout();
                            return nint.Zero;
                        }

                        break;
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Error("TrayFlyout", "Unhandled exception in Win32 tray flyout WndProc.", ex);
        }

        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    // ---------- Internal Layout & Theme Records ----------

    private enum HitZoneKind
    {
        UpdateBanner,
        IdleQuickLaunch,
        SandboxAction,
        MetaBadge,
        SandboxRow,
        FooterOpenApp,
        FooterQuickLaunch,
        FooterExit,
    }

    private readonly record struct HitZone(
        HitZoneKind Kind,
        Win32Rect Rect,
        int RowIndex,
        string? SandboxId,
        TraySandboxActionKind ActionKind,
        bool Enabled,
        string? Tooltip);

    private readonly record struct ActionButtonLayout(
        TraySandboxActionKind ActionKind,
        TrayVectorIcon Icon,
        Win32Rect Rect,
        bool Enabled,
        bool IsDanger,
        bool EmphasizeDanger,
        string Tooltip);

    private sealed record SandboxRowLayout(
        int RowIndex,
        TrayFlyoutSandboxItem Item,
        Win32Rect RowRect,
        Win32Rect DotRect,
        int RightSlotWidth,
        bool IsHovered,
        IReadOnlyList<ActionButtonLayout> ActionButtons);

    private sealed record FlyoutLayout(
        int WidthPx,
        int HeightPx,
        int HeaderHeightPx,
        int HairlinePx,
        bool HasUpdateBanner,
        Win32Rect UpdateBannerRect,
        int BodyTopPx,
        int FooterTopPx,
        bool ShowIdleLaunchButton,
        Win32Rect IdleLaunchButtonRect,
        Win32Rect FooterOpenAppRect,
        Win32Rect FooterQuickLaunchRect,
        Win32Rect FooterExitRect,
        IReadOnlyList<SandboxRowLayout> Rows,
        IReadOnlyList<HitZone> HitZones)
    {
        public static FlyoutLayout Empty { get; } = new(
            0,
            0,
            0,
            1,
            false,
            default,
            0,
            0,
            false,
            default,
            default,
            default,
            default,
            [],
            []);
    }

    private readonly record struct FlyoutPalette(
        uint BgRef,
        uint SubtleBgArgb,
        uint HoverBgArgb,
        uint ButtonHoverOnRowArgb,
        uint PressedBgArgb,
        uint ActiveBgArgb,
        uint LineRef,
        uint LineArgb,
        uint LineStrongArgb,
        uint InkRef,
        uint InkArgb,
        uint InkDimmedRef,
        uint InkSecondaryRef,
        uint InkSecondaryArgb,
        uint InkMutedRef,
        uint InkMutedArgb,
        uint InkDisabledArgb,
        uint AccentArgb,
        uint AccentTextRef,
        uint AccentTextArgb,
        uint AccentSoftArgb,
        uint AccentBorderArgb,
        uint DotOnArgb,
        uint DotOffArgb,
        uint DotWarnArgb,
        uint DangerArgb,
        uint DangerSoftArgb)
    {
        public static FlyoutPalette ForTheme(bool isDark)
        {
            if (isDark)
            {
                return new FlyoutPalette(
                    BgRef: MakeColorRef(0x25, 0x28, 0x30),
                    SubtleBgArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x1E, 0x20, 0x26),
                    HoverBgArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x2E, 0x32, 0x3C),
                    ButtonHoverOnRowArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x38, 0x3D, 0x49),
                    PressedBgArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x41, 0x46, 0x54),
                    ActiveBgArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x1C, 0x2A, 0x3B),
                    LineRef: MakeColorRef(0x30, 0x33, 0x3C),
                    LineArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x30, 0x33, 0x3C),
                    LineStrongArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x3A, 0x3D, 0x46),
                    InkRef: MakeColorRef(0xF3, 0xF4, 0xF6),
                    InkArgb: Win32GdiPlusVectorRenderer.MakeRgb(0xF3, 0xF4, 0xF6),
                    InkDimmedRef: MakeColorRef(0x98, 0x9E, 0xAB),
                    InkSecondaryRef: MakeColorRef(0xA1, 0xA7, 0xB3),
                    InkSecondaryArgb: Win32GdiPlusVectorRenderer.MakeRgb(0xA1, 0xA7, 0xB3),
                    InkMutedRef: MakeColorRef(0x7B, 0x82, 0x91),
                    InkMutedArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x7B, 0x82, 0x91),
                    InkDisabledArgb: Win32GdiPlusVectorRenderer.MakeArgb(0x5C, 0xA1, 0xA7, 0xB3),
                    AccentArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x0A, 0x6C, 0xD6),
                    AccentTextRef: MakeColorRef(0x4B, 0x9E, 0xFF),
                    AccentTextArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x4B, 0x9E, 0xFF),
                    AccentSoftArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x1A, 0x26, 0x36),
                    AccentBorderArgb: Win32GdiPlusVectorRenderer.MakeArgb(0x7A, 0x4B, 0x9E, 0xFF),
                    DotOnArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x22, 0xC5, 0x5E),
                    DotOffArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x5F, 0x66, 0x73),
                    DotWarnArgb: Win32GdiPlusVectorRenderer.MakeRgb(0xF5, 0x9E, 0x0B),
                    DangerArgb: Win32GdiPlusVectorRenderer.MakeRgb(0xEF, 0x44, 0x44),
                    DangerSoftArgb: Win32GdiPlusVectorRenderer.MakeArgb(0x2E, 0xEF, 0x44, 0x44));
            }

            return new FlyoutPalette(
                BgRef: MakeColorRef(0xFF, 0xFF, 0xFF),
                SubtleBgArgb: Win32GdiPlusVectorRenderer.MakeRgb(0xF6, 0xF7, 0xFA),
                HoverBgArgb: Win32GdiPlusVectorRenderer.MakeRgb(0xEC, 0xEF, 0xF4),
                ButtonHoverOnRowArgb: Win32GdiPlusVectorRenderer.MakeRgb(0xE0, 0xE5, 0xEE),
                PressedBgArgb: Win32GdiPlusVectorRenderer.MakeRgb(0xD5, 0xDC, 0xE7),
                ActiveBgArgb: Win32GdiPlusVectorRenderer.MakeRgb(0xE8, 0xF2, 0xFC),
                LineRef: MakeColorRef(0xE5, 0xE8, 0xEE),
                LineArgb: Win32GdiPlusVectorRenderer.MakeRgb(0xE5, 0xE8, 0xEE),
                LineStrongArgb: Win32GdiPlusVectorRenderer.MakeRgb(0xCF, 0xD5, 0xE0),
                InkRef: MakeColorRef(0x11, 0x18, 0x27),
                InkArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x11, 0x18, 0x27),
                InkDimmedRef: MakeColorRef(0x78, 0x82, 0x94),
                InkSecondaryRef: MakeColorRef(0x52, 0x5E, 0x70),
                InkSecondaryArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x52, 0x5E, 0x70),
                InkMutedRef: MakeColorRef(0x85, 0x90, 0xA2),
                InkMutedArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x85, 0x90, 0xA2),
                InkDisabledArgb: Win32GdiPlusVectorRenderer.MakeArgb(0x5C, 0x52, 0x5E, 0x70),
                AccentArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x00, 0x66, 0xCC),
                AccentTextRef: MakeColorRef(0x00, 0x66, 0xCC),
                AccentTextArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x00, 0x66, 0xCC),
                AccentSoftArgb: Win32GdiPlusVectorRenderer.MakeRgb(0xED, 0xF5, 0xFD),
                AccentBorderArgb: Win32GdiPlusVectorRenderer.MakeArgb(0x57, 0x00, 0x66, 0xCC),
                DotOnArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x16, 0xA3, 0x4A),
                DotOffArgb: Win32GdiPlusVectorRenderer.MakeRgb(0x9C, 0xA6, 0xB5),
                DotWarnArgb: Win32GdiPlusVectorRenderer.MakeRgb(0xD9, 0x77, 0x06),
                DangerArgb: Win32GdiPlusVectorRenderer.MakeRgb(0xDC, 0x26, 0x26),
                DangerSoftArgb: Win32GdiPlusVectorRenderer.MakeArgb(0x18, 0xDC, 0x26, 0x26));
        }
    }

    // ---------- Win32 Interop Structs & Declarations ----------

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
        public Win32Rect Monitor;
        public Win32Rect WorkArea;
        public uint Flags;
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

    [StructLayout(LayoutKind.Sequential)]
    private struct BitmapInfoHeader
    {
        public uint Size;
        public int Width;
        public int Height;
        public ushort Planes;
        public ushort BitCount;
        public int Compression;
        public uint SizeImage;
        public int XPelsPerMeter;
        public int YPelsPerMeter;
        public uint ClrUsed;
        public uint ClrImportant;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BitmapInfo
    {
        public BitmapInfoHeader Header;
        public uint Color0;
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
    private static partial nint GetWindowLongPtrW(nint hWnd, int nIndex);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint SetWindowLongPtrW(nint hWnd, int nIndex, nint dwNewLong);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ShowWindow(nint hWnd, int nCmdShow);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetForegroundWindow(nint hWnd);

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
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TrackMouseEvent(ref TrackMouseEventStruct lpEventTrack);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetCursorPos(out Win32Point lpPoint);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nuint SetTimer(nint hWnd, nuint nIDEvent, uint uElapse, nint lpTimerFunc);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool KillTimer(nint hWnd, nuint uIDEvent);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint LoadCursorW(nint hInstance, nint lpCursorName);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint SetCursor(nint hCursor);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint MonitorFromPoint(Win32Point pt, uint dwFlags);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetMonitorInfoW(nint hMonitor, ref MonitorInfo lpmi);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetDpiForWindow(nint hwnd);

    [LibraryImport("shcore.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetDpiForMonitor(nint hmonitor, int dpiType, out uint dpiX, out uint dpiY);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint CreateCompatibleDC(nint hdc);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeleteDC(nint hdc);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint CreateDIBSection(
        nint hdc,
        in BitmapInfo pbmi,
        uint usage,
        out nint ppvBits,
        nint hSection,
        uint offset);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool BitBlt(
        nint hdcDest,
        int x,
        int y,
        int cx,
        int cy,
        nint hdcSrc,
        int x1,
        int y1,
        uint rop);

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

    [LibraryImport("gdi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTextExtentPoint32W(nint hDc, string lpString, int c, out Win32Size lpSize);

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
