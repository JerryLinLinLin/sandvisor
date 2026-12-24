using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Localization;

namespace Sandvisor.App.Rail;

/// <summary>
/// Tracks top-level RAIL application window HWNDs and renders a click-through,
/// non-topmost, DPI-scaled visual isolation border and sandbox label around each
/// tracked window (F-14). Uses DWM extended frame bounds so the frame hugs the exact
/// visible Windows 11 window edge with zero invisible shadow gap, and inserts each
/// overlay directly above its target in normal Z-order so foreground host windows
/// naturally cover background sandbox borders.
/// </summary>
public sealed partial class SandboxBorderManager : IDisposable
{
    private const uint EventSystemForeground = 0x0003;
    private const uint EventObjectCreate = 0x8000;
    private const uint EventObjectDestroy = 0x8001;
    private const uint EventObjectShow = 0x8002;
    private const uint EventObjectHide = 0x8003;
    private const uint EventObjectReorder = 0x8004;
    private const uint EventObjectLocationChange = 0x800B;
    private const uint EventObjectNameChange = 0x800C;
    private const uint EventObjectCloaked = 0x8017;
    private const uint EventObjectUncloaked = 0x8018;
    private const uint WineventOutOfContext = 0x0000;
    private const string RailWindowClassName = "RAIL_WINDOW";

    private const uint WsPopup = 0x80000000;
    private const uint WsExTopmost = 0x00000008;
    private const uint WsExTransparent = 0x00000020;
    private const uint WsExToolWindow = 0x00000080;
    private const uint WsExLayered = 0x00080000;
    private const uint WsExNoActivate = 0x08000000;

    private static readonly nint s_hwndTopmost = new(-1);
    private static readonly nint s_hwndNoTopmost = new(-2);

    private const uint LwaColorKey = 0x00000001;
    private const uint SwpNoSize = 0x0001;
    private const uint SwpNoMove = 0x0002;
    private const uint SwpNoActivate = 0x0010;
    private const uint SwpShowWindow = 0x0040;
    private const int SwHide = 0;
    private const uint GwHwndPrev = 3;
    private const int GwlExStyle = -20;
    private const uint DwmwaExtendedFrameBounds = 9;
    private const uint DwmwaCloaked = 14;
    private const uint MonitorDefaultToNearest = 2;
    private const int SmXVirtualScreen = 76;
    private const int SmYVirtualScreen = 77;
    private const int SmCxVirtualScreen = 78;
    private const int SmCyVirtualScreen = 79;

    // Logical DIP thresholds:
    // - Render the colored perimeter border on every visible RAIL window >= 24x24 DIP (except
    //   tiny <= 48x48 DIP WS_EX_NOACTIVATE tooltips) so guest apps cannot spoof unbordered
    //   dialogs, banners, or toolbars regardless of window title, style, or off-screen origin.
    // - Render the opaque sandbox label badge and count the window toward app-launch readiness
    //   when it is either >= 240x120 DIP OR an activatable window strip >= 32 DIP tall, keeping
    //   narrow WS_EX_NOACTIVATE context menus readable and preventing popups from falsely
    //   tripping launch-readiness waits.
    private const int MinBorderLogicalDip = 24;
    private const int MaxTooltipExemptionLogicalDip = 48;
    private const int MinBadgeLogicalWidthDip = 240;
    private const int MinBadgeLogicalHeightDip = 120;
    private const int MinActivatableStripHeightDip = 32;
    private const int HiddenCreateCoordinate = -32000;
    internal const int MaxTrackedWindowsPerSession = 512;
    internal const int MaxActiveOverlaysPerSession = 128;

    private const int BaseBorderWidth = 3;
    private const int BaseBadgeHeight = 20;
    private const uint TransparentKeyColorRef = 0x00FF00FF; // Magenta chroma key
    private const uint DtBadgeFlags = 0x00000825u; // DT_SINGLELINE | DT_VCENTER | DT_CENTER | DT_NOPREFIX

    private static readonly nint s_desktopHwnd = GetDesktopWindow();
    private static readonly ConcurrentDictionary<nint, SandboxBorderManager> s_instancesByOverlay = new();
    private static readonly ConcurrentDictionary<nint, TrackedWindowState> s_trackedWindows = new();
    private static readonly ConcurrentDictionary<nint, TrackedWindowState> s_trackedByOverlay = new();
    private static readonly ConcurrentDictionary<nint, byte> s_shellIconWindows = new();
    private static readonly string s_windowClassName = "SandvisorBorderOverlayClass";
    private static int s_classRegistered;
    private static AutoDiscoveryBinding? s_processAutoDiscovery;

    private readonly RollingDiagnosticLogger? _diagnosticLogger;
    private readonly ConcurrentDictionary<nint, TrackedWindowState> _ownedWindows = new();
    private readonly ConcurrentDictionary<nint, string> _loggedEvaluationReasons = new();
    private int _activeOverlayCount;

    internal int ActiveOverlayCount => Volatile.Read(ref _activeOverlayCount);
    private int _overlayCapWarningLogged;
    private nint _foregroundEventHook;
    private nint _reorderEventHook;
    private nint _objectEventHook;
    private nint _cloakEventHook;
    private bool _disposed;

    public event Action<string, int>? VisibleWindowCountChanged;

    public SandboxBorderManager(RollingDiagnosticLogger? diagnosticLogger = null)
    {
        _diagnosticLogger = diagnosticLogger;
        EnsureWindowClassRegistered(_diagnosticLogger);
        unsafe
        {
            // Scope foreground tracking strictly to EventSystemForeground so host focus switches update Z-order,
            // and scope window create/move/show/hide/rename/destroy tracking to the current process hosting mstscax RAIL HWNDs.
            _foregroundEventHook = SetWinEventHook(
                EventSystemForeground,
                EventSystemForeground,
                nint.Zero,
                &OnWinEventCallback,
                0,
                0,
                WineventOutOfContext);

            // Top-level Z-order transitions (including WS_EX_TOPMOST promotion/demotion with SWP_NOACTIVATE)
            // emit EVENT_OBJECT_REORDER against the desktop window owned by csrss.exe, so listen globally
            // and filter to desktop-level reorders only.
            _reorderEventHook = SetWinEventHook(
                EventObjectReorder,
                EventObjectReorder,
                nint.Zero,
                &OnWinEventCallback,
                0,
                0,
                WineventOutOfContext);

            _objectEventHook = SetWinEventHook(
                EventObjectCreate,
                EventObjectNameChange,
                nint.Zero,
                &OnWinEventCallback,
                (uint)Environment.ProcessId,
                0,
                WineventOutOfContext);

            _cloakEventHook = SetWinEventHook(
                EventObjectCloaked,
                EventObjectUncloaked,
                nint.Zero,
                &OnWinEventCallback,
                (uint)Environment.ProcessId,
                0,
                WineventOutOfContext);
        }

        if (_foregroundEventHook == nint.Zero)
        {
            _diagnosticLogger?.Warning("RailBorder", "SetWinEventHook(EventSystemForeground) returned null; Z-order border refresh may be degraded.");
        }

        if (_objectEventHook == nint.Zero)
        {
            _diagnosticLogger?.Warning("RailBorder", "SetWinEventHook(EventObjectCreate..EventObjectNameChange) returned null; border event tracking may be degraded.");
        }

        if (_cloakEventHook == nint.Zero)
        {
            _diagnosticLogger?.Warning("RailBorder", "SetWinEventHook(EventObjectCloaked..EventObjectUncloaked) returned null; DWM uncloak tracking may be degraded.");
        }
    }

    /// <summary>
    /// Enables automatic border attachment for every top-level <c>RAIL_WINDOW</c> created inside
    /// the current dedicated RAIL worker process so isolation borders work reliably even when
    /// <c>IMsTscAxEvents::OnRemoteWindowDisplayed</c> is not emitted by <c>mstscax</c>.
    /// </summary>
    public void SetProcessRailAutoDiscovery(string sandboxId, string sandboxLabel, string accentColorHex)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        Volatile.Write(
            ref s_processAutoDiscovery,
            new AutoDiscoveryBinding(this, sandboxId, sandboxLabel, accentColorHex));
        ScanProcessRailWindows();
    }

    public void ClearProcessRailAutoDiscovery(string sandboxId)
    {
        AutoDiscoveryBinding? current = Volatile.Read(ref s_processAutoDiscovery);
        if (current is not null
            && ReferenceEquals(current.Owner, this)
            && string.Equals(current.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
        {
            Interlocked.CompareExchange(ref s_processAutoDiscovery, null, current);
        }
    }

    public void ScanProcessRailWindows()
    {
        if (_disposed)
        {
            return;
        }

        AutoDiscoveryBinding? auto = Volatile.Read(ref s_processAutoDiscovery);
        if (auto is null || !ReferenceEquals(auto.Owner, this))
        {
            return;
        }

        unsafe
        {
            _ = EnumWindows(&OnEnumProcessRailWindow, nint.Zero);
        }
    }

    public void DetachAllForSandbox(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        foreach (KeyValuePair<nint, TrackedWindowState> pair in _ownedWindows.ToArray())
        {
            if (string.Equals(pair.Value.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                DetachBorder(pair.Key);
            }
        }
    }

    public void MarkShellIconWindow(nint hwnd)
    {
        if (hwnd == nint.Zero)
        {
            return;
        }

        s_shellIconWindows[hwnd] = 0;
        if (IsExemptShellIconWindow(hwnd))
        {
            DetachBorder(hwnd);
        }
    }

    public void UnmarkShellIconWindow(nint hwnd)
    {
        if (hwnd != nint.Zero)
        {
            s_shellIconWindows.TryRemove(hwnd, out _);
        }
    }

    public static bool IsIgnoredHelperWindow(nint hwnd)
    {
        if (hwnd == nint.Zero
            || s_instancesByOverlay.ContainsKey(hwnd)
            || !IsWindow(hwnd))
        {
            return true;
        }

        // Only protocol-authenticated RDP shell-icon HWNDs (remoteAppShellIconDisplayed) may be
        // exempted, and NEVER if the window is actually visible at >= 24x24 DIP on screen.
        return IsExemptShellIconWindow(hwnd);
    }

    private static bool IsExemptShellIconWindow(nint hwnd)
    {
        if (!s_shellIconWindows.ContainsKey(hwnd))
        {
            return false;
        }

        if (!IsWindowVisible(hwnd) || IsIconic(hwnd) || !TryGetVisibleWindowBounds(hwnd, out Rect rect))
        {
            return true;
        }

        GetVirtualDesktopBounds(out int virtualLeft, out int virtualTop, out int virtualRight, out int virtualBottom);
        int clippedLeft = Math.Max(rect.Left, virtualLeft);
        int clippedTop = Math.Max(rect.Top, virtualTop);
        int clippedRight = Math.Min(rect.Right, virtualRight);
        int clippedBottom = Math.Min(rect.Bottom, virtualBottom);
        if (clippedRight <= clippedLeft || clippedBottom <= clippedTop)
        {
            return true;
        }

        uint dpi = GetDpiForWindow(hwnd);
        double scale = (dpi > 0 ? dpi : 96u) / 96.0;
        double visibleW = (clippedRight - clippedLeft) / scale;
        double visibleH = (clippedBottom - clippedTop) / scale;
        return visibleW < MinBorderLogicalDip || visibleH < MinBorderLogicalDip;
    }

    public static bool IsTrackableAppWindow(nint hwnd)
    {
        return TryGetTrackableAppWindowBounds(hwnd, out _, out _, out _, out _, out _);
    }

    private static void GetVirtualDesktopBounds(
        out int virtualLeft,
        out int virtualTop,
        out int virtualRight,
        out int virtualBottom)
    {
        virtualLeft = GetSystemMetrics(SmXVirtualScreen);
        virtualTop = GetSystemMetrics(SmYVirtualScreen);
        int virtualWidth = GetSystemMetrics(SmCxVirtualScreen);
        int virtualHeight = GetSystemMetrics(SmCyVirtualScreen);

        virtualRight = virtualWidth > 0 ? virtualLeft + virtualWidth : int.MaxValue;
        virtualBottom = virtualHeight > 0 ? virtualTop + virtualHeight : int.MaxValue;
    }

    private static bool TryGetTrackableAppWindowBounds(
        nint hwnd,
        out Rect overlayRect,
        out bool showBadgeAndCount,
        out uint dpi,
        out string rejectionReason,
        out uint exStyle)
    {
        overlayRect = default;
        showBadgeAndCount = false;
        dpi = 96u;
        exStyle = 0;

        if (hwnd == nint.Zero)
        {
            rejectionReason = "ZeroHwnd";
            return false;
        }

        if (s_instancesByOverlay.ContainsKey(hwnd))
        {
            rejectionReason = "OwnOverlayHwnd";
            return false;
        }

        if (!IsWindow(hwnd))
        {
            rejectionReason = "NotWindow";
            return false;
        }

        if (!IsWindowVisible(hwnd))
        {
            rejectionReason = "NotVisible";
            return false;
        }

        if (IsIconic(hwnd))
        {
            rejectionReason = "Minimized";
            return false;
        }

        if (DwmGetWindowAttributeInt(hwnd, DwmwaCloaked, out int cloaked, sizeof(int)) == 0 && cloaked != 0)
        {
            rejectionReason = string.Create(CultureInfo.InvariantCulture, $"DwmCloaked({cloaked})");
            return false;
        }

        if (!TryGetVisibleWindowBounds(hwnd, out Rect rawRect))
        {
            rejectionReason = "NoVisibleBounds";
            return false;
        }

        exStyle = unchecked((uint)GetWindowLongW(hwnd, GwlExStyle));
        uint windowDpi = GetDpiForWindow(hwnd);
        dpi = windowDpi > 0 ? windowDpi : 96u;

        GetVirtualDesktopBounds(out int virtualLeft, out int virtualTop, out int virtualRight, out int virtualBottom);

        if (!EvaluateBorderPolicy(
                exStyle,
                rawRect.Left,
                rawRect.Top,
                rawRect.Right,
                rawRect.Bottom,
                virtualLeft,
                virtualTop,
                virtualRight,
                virtualBottom,
                dpi,
                out overlayRect,
                out showBadgeAndCount,
                out rejectionReason))
        {
            return false;
        }

        return true;
    }

    public static bool EvaluateTrackableAppWindow(
        string? title,
        uint exStyle,
        int left,
        int top,
        int right,
        int bottom,
        int virtualLeft = 0,
        int virtualTop = 0,
        int virtualRight = int.MaxValue,
        int virtualBottom = int.MaxValue,
        uint dpi = 96)
    {
        _ = title;
        return EvaluateBorderPolicy(
            exStyle,
            left,
            top,
            right,
            bottom,
            virtualLeft,
            virtualTop,
            virtualRight,
            virtualBottom,
            dpi,
            out _,
            out _,
            out _);
    }

    internal static bool EvaluateBorderPolicy(
        uint exStyle,
        int left,
        int top,
        int right,
        int bottom,
        int virtualLeft,
        int virtualTop,
        int virtualRight,
        int virtualBottom,
        uint dpi,
        out Rect clippedOverlayRect,
        out bool showBadgeAndCount,
        out string rejectionReason)
    {
        showBadgeAndCount = false;
        clippedOverlayRect = default;

        if (right <= left || bottom <= top)
        {
            rejectionReason = string.Create(CultureInfo.InvariantCulture, $"EmptyBounds({right - left}x{bottom - top})");
            return false;
        }

        if (right <= virtualLeft || bottom <= virtualTop || left >= virtualRight || top >= virtualBottom)
        {
            rejectionReason = "OutsideVirtualDesktop";
            return false;
        }

        int clippedLeft = Math.Max(left, virtualLeft);
        int clippedTop = Math.Max(top, virtualTop);
        int clippedRight = Math.Min(right, virtualRight);
        int clippedBottom = Math.Min(bottom, virtualBottom);

        int clippedWidth = clippedRight - clippedLeft;
        int clippedHeight = clippedBottom - clippedTop;
        double scale = (dpi > 0 ? dpi : 96u) / 96.0;
        double visibleWidthDip = clippedWidth / scale;
        double visibleHeightDip = clippedHeight / scale;

        if (visibleWidthDip < MinBorderLogicalDip || visibleHeightDip < MinBorderLogicalDip)
        {
            rejectionReason = string.Create(
                CultureInfo.InvariantCulture,
                $"BelowMinSize({clippedWidth}x{clippedHeight}px/{visibleWidthDip:F0}x{visibleHeightDip:F0}dip)");
            return false;
        }

        bool isNoActivate = (exStyle & WsExNoActivate) != 0;
        if (isNoActivate
            && visibleWidthDip <= MaxTooltipExemptionLogicalDip
            && visibleHeightDip <= MaxTooltipExemptionLogicalDip)
        {
            rejectionReason = string.Create(
                CultureInfo.InvariantCulture,
                $"TinyNoActivateTooltip({visibleWidthDip:F0}x{visibleHeightDip:F0}dip)");
            return false;
        }

        clippedOverlayRect = new Rect
        {
            Left = clippedLeft,
            Top = clippedTop,
            Right = clippedRight,
            Bottom = clippedBottom,
        };

        showBadgeAndCount = (visibleWidthDip >= MinBadgeLogicalWidthDip && visibleHeightDip >= MinBadgeLogicalHeightDip)
            || (!isNoActivate && visibleHeightDip >= MinActivatableStripHeightDip);
        rejectionReason = string.Empty;
        return true;
    }

    internal static bool IsWindowHandleValid(nint hwnd) => hwnd != nint.Zero && IsWindow(hwnd);

    public void AttachBorder(nint targetHwnd, string sandboxId, string sandboxLabel, string accentColorHex)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (IsIgnoredHelperWindow(targetHwnd))
        {
            LogWindowEvaluationOnce(targetHwnd, "IgnoredHelperOnAttach", sandboxId);
            return;
        }

        uint colorRef = ParseHexToColorRef(accentColorHex);
        if (_ownedWindows.TryGetValue(targetHwnd, out TrackedWindowState? existing))
        {
            existing.Label = sandboxLabel;
            existing.AccentColorRef = colorRef;
            SyncOverlayGeometry(existing);
            return;
        }

        if (_ownedWindows.Count >= MaxTrackedWindowsPerSession && !TryEvictNonVisibleTrackedWindow())
        {
            return;
        }

        // Track lazily without allocating a native Win32 overlay HWND until the target window is
        // actually visible and trackable in SyncOverlayGeometry, preventing hidden/0x0 guest
        // windows from exhausting the host process USER handle quota.
        var state = new TrackedWindowState(this, targetHwnd, sandboxId, sandboxLabel, colorRef);
        _ownedWindows[targetHwnd] = state;
        s_trackedWindows[targetHwnd] = state;

        SyncOverlayGeometry(state);
    }

    private bool TryEvictNonVisibleTrackedWindow()
    {
        nint nonBorderedCandidate = nint.Zero;
        foreach (KeyValuePair<nint, TrackedWindowState> entry in _ownedWindows)
        {
            if (!IsWindow(entry.Key))
            {
                DetachBorder(entry.Key);
                return true;
            }

            if (nonBorderedCandidate == nint.Zero && entry.Value.OverlayHwnd == nint.Zero)
            {
                nonBorderedCandidate = entry.Key;
            }
        }

        if (nonBorderedCandidate != nint.Zero)
        {
            DetachBorder(nonBorderedCandidate);
            return true;
        }

        return false;
    }

    private bool TryEnsureOverlayWindow(TrackedWindowState state)
    {
        if (state.OverlayHwnd != nint.Zero)
        {
            return true;
        }

        if (_disposed)
        {
            return false;
        }

        if (Volatile.Read(ref _activeOverlayCount) >= MaxActiveOverlaysPerSession)
        {
            if (Interlocked.Exchange(ref _overlayCapWarningLogged, 1) == 0)
            {
                _diagnosticLogger?.Warning(
                    "RailBorder",
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Active border overlay cap ({MaxActiveOverlaysPerSession}) reached for sandbox='{state.SandboxId}'; skipping extra overlays."));
            }

            return false;
        }

        // Deliberately omit WS_EX_TOPMOST and WS_VISIBLE and create offscreen at (-32000, -32000, 1, 1)
        // so the overlay stays hidden until positioned over the verified trackable window bounds.
        nint overlayHwnd = CreateWindowExW(
            WsExLayered | WsExTransparent | WsExToolWindow | WsExNoActivate,
            s_windowClassName,
            string.Empty,
            WsPopup,
            HiddenCreateCoordinate,
            HiddenCreateCoordinate,
            1,
            1,
            nint.Zero,
            nint.Zero,
            GetModuleHandleW(null),
            nint.Zero);

        if (overlayHwnd == nint.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            _diagnosticLogger?.Warning(
                "RailBorder",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"CreateWindowExW failed for border overlay targeting hwnd=0x{state.TargetHwnd:X} sandbox='{state.SandboxId}' win32Error={err}."));
            return false;
        }

        SetLayeredWindowAttributes(overlayHwnd, TransparentKeyColorRef, 255, LwaColorKey);

        state.OverlayHwnd = overlayHwnd;
        s_trackedByOverlay[overlayHwnd] = state;
        s_instancesByOverlay[overlayHwnd] = this;
        Interlocked.Increment(ref _activeOverlayCount);

        if (_diagnosticLogger?.IsEnabled(DiagnosticLogSeverity.Debug) == true)
        {
            _diagnosticLogger.Debug(
                "RailBorder",
                DescribeWindow("AttachBorder", state.TargetHwnd, state.SandboxId, "CreatedOverlay", overlayHwnd));
        }

        return true;
    }

    private void DestroyOverlay(TrackedWindowState state)
    {
        nint overlayHwnd = state.OverlayHwnd;
        if (overlayHwnd == nint.Zero)
        {
            return;
        }

        state.OverlayHwnd = nint.Zero;
        state.HasGeometry = false;
        state.LastIsTopmost = false;
        state.LastInsertAfter = nint.Zero;
        state.LastPaintedWidth = 0;
        state.LastPaintedHeight = 0;

        s_trackedByOverlay.TryRemove(overlayHwnd, out _);
        if (s_instancesByOverlay.TryRemove(overlayHwnd, out _))
        {
            Interlocked.Decrement(ref _activeOverlayCount);
        }

        if (IsWindow(overlayHwnd))
        {
            DestroyWindow(overlayHwnd);
        }
    }

    public void RefreshWindow(nint targetHwnd)
    {
        if (_disposed || targetHwnd == nint.Zero)
        {
            return;
        }

        if (_ownedWindows.TryGetValue(targetHwnd, out TrackedWindowState? state))
        {
            SyncOverlayGeometry(state);
        }
    }

    public void DetachBorder(nint targetHwnd)
    {
        _loggedEvaluationReasons.TryRemove(targetHwnd, out _);
        if (_ownedWindows.TryRemove(targetHwnd, out TrackedWindowState? state))
        {
            bool wasCounted = state.IsOverlayVisible && state.CountsAsAppWindow;
            nint prevOverlay = state.OverlayHwnd;
            state.IsOverlayVisible = false;
            state.CountsAsAppWindow = false;
            s_trackedWindows.TryRemove(KeyValuePair.Create(targetHwnd, state));
            DestroyOverlay(state);

            _diagnosticLogger?.Debug(
                "RailBorder",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"DetachBorder hwnd=0x{targetHwnd:X} overlay=0x{prevOverlay:X} sandbox='{state.SandboxId}' wasCounted={wasCounted}."));

            if (wasCounted)
            {
                NotifyVisibleWindowCountChanged(state.SandboxId);
            }
        }
    }

    public void UpdateAccentColor(string sandboxId, string newAccentColorHex, string? newLabel = null)
    {
        AutoDiscoveryBinding? currentAuto = Volatile.Read(ref s_processAutoDiscovery);
        if (currentAuto is not null
            && ReferenceEquals(currentAuto.Owner, this)
            && string.Equals(currentAuto.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
        {
            Volatile.Write(
                ref s_processAutoDiscovery,
                new AutoDiscoveryBinding(
                    this,
                    sandboxId,
                    string.IsNullOrWhiteSpace(newLabel) ? currentAuto.Label : newLabel,
                    newAccentColorHex));
        }

        uint colorRef = ParseHexToColorRef(newAccentColorHex);
        foreach (TrackedWindowState state in _ownedWindows.Values)
        {
            if (string.Equals(state.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                string updatedLabel = string.IsNullOrWhiteSpace(newLabel) ? state.Label : newLabel;
                bool appearanceChanged = state.AccentColorRef != colorRef
                    || !string.Equals(state.Label, updatedLabel, StringComparison.Ordinal);

                state.AccentColorRef = colorRef;
                state.Label = updatedLabel;

                if (appearanceChanged && state.IsOverlayVisible && state.OverlayHwnd != nint.Zero)
                {
                    InvalidateRect(state.OverlayHwnd, nint.Zero, true);
                }
            }
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        AutoDiscoveryBinding? currentAuto = Volatile.Read(ref s_processAutoDiscovery);
        if (currentAuto is not null && ReferenceEquals(currentAuto.Owner, this))
        {
            Interlocked.CompareExchange(ref s_processAutoDiscovery, null, currentAuto);
        }

        if (_foregroundEventHook != nint.Zero)
        {
            UnhookWinEvent(_foregroundEventHook);
            _foregroundEventHook = nint.Zero;
        }

        if (_reorderEventHook != nint.Zero)
        {
            UnhookWinEvent(_reorderEventHook);
            _reorderEventHook = nint.Zero;
        }

        if (_objectEventHook != nint.Zero)
        {
            UnhookWinEvent(_objectEventHook);
            _objectEventHook = nint.Zero;
        }

        if (_cloakEventHook != nint.Zero)
        {
            UnhookWinEvent(_cloakEventHook);
            _cloakEventHook = nint.Zero;
        }

        foreach (nint hwnd in _ownedWindows.Keys.ToArray())
        {
            DetachBorder(hwnd);
        }

        s_shellIconWindows.Clear();
        _loggedEvaluationReasons.Clear();
    }

    internal static uint ParseHexToColorRef(string hex)
    {
        ReadOnlySpan<char> span = hex.AsSpan().Trim();
        if (span.StartsWith("#"))
        {
            span = span[1..];
        }

        if (span.Length == 6
            && byte.TryParse(span[0..2], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out byte r)
            && byte.TryParse(span[2..4], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out byte g)
            && byte.TryParse(span[4..6], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out byte b))
        {
            return (uint)(r | (g << 8) | (b << 16));
        }

        // Default Apple Pro Blue #0066CC -> COLORREF 0x00CC6600
        return 0x00CC6600;
    }

    private static unsafe string ReadWindowClassName(nint hwnd)
    {
        char* classBuffer = stackalloc char[64];
        int length = GetClassNameW(hwnd, classBuffer, 64);
        return length > 0 ? new string(classBuffer, 0, length) : string.Empty;
    }

    private void LogWindowEvaluationOnce(nint hwnd, string reason, string sandboxId, nint overlayHwnd = 0)
    {
        if (_diagnosticLogger is null || !_diagnosticLogger.IsEnabled(DiagnosticLogSeverity.Debug))
        {
            return;
        }

        if (_loggedEvaluationReasons.TryGetValue(hwnd, out string? previousReason)
            && string.Equals(previousReason, reason, StringComparison.Ordinal))
        {
            return;
        }

        if (_loggedEvaluationReasons.Count > 256)
        {
            _loggedEvaluationReasons.Clear();
        }

        _loggedEvaluationReasons[hwnd] = reason;
        _diagnosticLogger.Debug("RailBorder", DescribeWindow("Evaluate", hwnd, sandboxId, reason, overlayHwnd));
    }

    private static string DescribeWindow(
        string action,
        nint hwnd,
        string sandboxId,
        string reason,
        nint overlayHwnd = 0,
        Rect? overrideRect = null,
        string? overrideTitle = null,
        uint? overrideExStyle = null)
    {
        string className = IsWindow(hwnd) ? ReadWindowClassName(hwnd) : "<not-window>";
        string title = overrideTitle ?? (IsWindow(hwnd) ? ReadWindowTitle(hwnd) : string.Empty);
        uint exStyle = overrideExStyle ?? (IsWindow(hwnd) ? unchecked((uint)GetWindowLongW(hwnd, GwlExStyle)) : 0u);
        Rect rect = default;
        if (overrideRect.HasValue)
        {
            rect = overrideRect.Value;
        }
        else if (IsWindow(hwnd))
        {
            _ = TryGetVisibleWindowBounds(hwnd, out rect);
        }

        return string.Create(
            CultureInfo.InvariantCulture,
            $"{action} hwnd=0x{hwnd:X} overlay=0x{overlayHwnd:X} sandbox='{sandboxId}' class='{className}' title='{title}' exStyle=0x{exStyle:X8} bounds=({rect.Left},{rect.Top})-({rect.Right},{rect.Bottom}) [{rect.Right - rect.Left}x{rect.Bottom - rect.Top}] reason={reason}");
    }

    private static unsafe string ReadWindowTitle(nint hwnd)
    {
        char* buffer = stackalloc char[256];
        int length = GetWindowTextW(hwnd, buffer, 256);
        return length > 0 ? new string(buffer, 0, length) : string.Empty;
    }

    internal static string ResolveFontFaceForLocale(string? languageCode)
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

    private static bool TryGetVisibleWindowBounds(nint targetHwnd, out Rect rect)
    {
        int hr = DwmGetWindowAttribute(
            targetHwnd,
            DwmwaExtendedFrameBounds,
            out rect,
            (uint)Marshal.SizeOf<Rect>());

        if (hr == 0 && rect.Right > rect.Left && rect.Bottom > rect.Top)
        {
            return true;
        }

        return GetWindowRect(targetHwnd, out rect);
    }

    private static nint ResolveZOrderAnchor(nint targetHwnd, nint overlayHwnd, bool targetIsTopmost)
    {
        // Position the overlay immediately behind the window directly above targetHwnd,
        // respecting the Win32 topmost / non-topmost Z-order band boundary.
        nint prevHwnd = GetWindow(targetHwnd, GwHwndPrev);
        while (prevHwnd == overlayHwnd && prevHwnd != nint.Zero)
        {
            prevHwnd = GetWindow(prevHwnd, GwHwndPrev);
        }

        if (targetIsTopmost)
        {
            return prevHwnd == nint.Zero ? s_hwndTopmost : prevHwnd;
        }

        if (prevHwnd == nint.Zero
            || (unchecked((uint)GetWindowLongW(prevHwnd, GwlExStyle)) & WsExTopmost) != 0)
        {
            // HWND_TOP (nint.Zero) places a non-topmost overlay at the very top of the non-topmost
            // band directly above targetHwnd (whereas HWND_NOTOPMOST is a Win32 no-op on windows
            // that are already non-topmost).
            return nint.Zero;
        }

        return prevHwnd;
    }

    internal bool TryGetOverlayHandle(nint targetHwnd, out nint overlayHwnd)
    {
        if (_ownedWindows.TryGetValue(targetHwnd, out TrackedWindowState? tracked) && tracked.OverlayHwnd != nint.Zero)
        {
            overlayHwnd = tracked.OverlayHwnd;
            return true;
        }

        overlayHwnd = nint.Zero;
        return false;
    }

    public int GetVisibleWindowCount(string sandboxId)
    {
        int count = 0;
        foreach (TrackedWindowState state in _ownedWindows.Values)
        {
            if (state.IsOverlayVisible
                && state.CountsAsAppWindow
                && string.Equals(state.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                count++;
            }
        }

        return count;
    }

    private void NotifyVisibleWindowCountChanged(string sandboxId)
    {
        VisibleWindowCountChanged?.Invoke(sandboxId, GetVisibleWindowCount(sandboxId));
    }

    private static void SetOverlayVisibility(TrackedWindowState state, bool isVisible, bool countsAsAppWindow)
    {
        bool wasCounted = state.IsOverlayVisible && state.CountsAsAppWindow;
        bool nowCounted = isVisible && countsAsAppWindow;
        bool visibilityChanged = state.IsOverlayVisible != isVisible;

        state.IsOverlayVisible = isVisible;
        state.CountsAsAppWindow = isVisible && countsAsAppWindow;

        if (!visibilityChanged && wasCounted == nowCounted)
        {
            return;
        }

        SandboxBorderManager owner = state.Owner;
        if (visibilityChanged && !isVisible && owner._diagnosticLogger?.IsEnabled(DiagnosticLogSeverity.Debug) == true)
        {
            owner._diagnosticLogger.Debug(
                "RailBorder",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"OverlayHidden hwnd=0x{state.TargetHwnd:X} overlay=0x{state.OverlayHwnd:X} sandbox='{state.SandboxId}'."));
        }

        if (wasCounted != nowCounted)
        {
            owner.NotifyVisibleWindowCountChanged(state.SandboxId);
        }
    }

    private static Rect ResolveNearestMonitorIntersection(Rect overlayRect)
    {
        nint hMonitor = MonitorFromRect(in overlayRect, MonitorDefaultToNearest);
        if (hMonitor != nint.Zero)
        {
            var info = new MonitorInfo { Size = (uint)Marshal.SizeOf<MonitorInfo>() };
            if (GetMonitorInfoW(hMonitor, ref info))
            {
                int left = Math.Max(overlayRect.Left, info.Monitor.Left);
                int top = Math.Max(overlayRect.Top, info.Monitor.Top);
                int right = Math.Min(overlayRect.Right, info.Monitor.Right);
                int bottom = Math.Min(overlayRect.Bottom, info.Monitor.Bottom);
                if (right > left && bottom > top)
                {
                    return new Rect
                    {
                        Left = left,
                        Top = top,
                        Right = right,
                        Bottom = bottom,
                    };
                }
            }
        }

        return overlayRect;
    }

    private static void SyncOverlayGeometry(TrackedWindowState state)
    {
        SandboxBorderManager owner = state.Owner;
        if (!IsWindow(state.TargetHwnd))
        {
            owner.DetachBorder(state.TargetHwnd);
            return;
        }

        if (!TryGetTrackableAppWindowBounds(
                state.TargetHwnd,
                out Rect overlayRect,
                out bool showBadgeAndCount,
                out uint dpi,
                out string rejectionReason,
                out uint exStyle))
        {
            owner.LogWindowEvaluationOnce(state.TargetHwnd, rejectionReason, state.SandboxId, state.OverlayHwnd);
            if (state.IsOverlayVisible)
            {
                SetOverlayVisibility(state, isVisible: false, countsAsAppWindow: false);
            }

            if (state.OverlayHwnd != nint.Zero)
            {
                owner.DestroyOverlay(state);
            }

            return;
        }

        if (!owner.TryEnsureOverlayWindow(state))
        {
            return;
        }

        int width = overlayRect.Right - overlayRect.Left;
        int height = overlayRect.Bottom - overlayRect.Top;

        bool targetIsTopmost = (exStyle & WsExTopmost) != 0;
        bool overlayIsTopmost = (unchecked((uint)GetWindowLongW(state.OverlayHwnd, GwlExStyle)) & WsExTopmost) != 0;
        nint insertAfter = ResolveZOrderAnchor(state.TargetHwnd, state.OverlayHwnd, targetIsTopmost);

        bool wasVisible = state.IsOverlayVisible && state.HasGeometry;
        bool rectChanged = !wasVisible
            || overlayRect.Left != state.LastRect.Left
            || overlayRect.Top != state.LastRect.Top
            || overlayRect.Right != state.LastRect.Right
            || overlayRect.Bottom != state.LastRect.Bottom;
        bool topmostChanged = !wasVisible
            || targetIsTopmost != state.LastIsTopmost
            || overlayIsTopmost != targetIsTopmost;
        bool overlayDirectlyAboveTarget = GetWindow(state.TargetHwnd, GwHwndPrev) == state.OverlayHwnd;
        bool zOrderChanged = !wasVisible
            || !overlayDirectlyAboveTarget
            || insertAfter != state.LastInsertAfter
            || topmostChanged;

        if (rectChanged || zOrderChanged)
        {
            uint flags = SwpNoActivate;
            if (!wasVisible)
            {
                flags |= SwpShowWindow;
            }

            if (!rectChanged)
            {
                flags |= SwpNoMove | SwpNoSize;
            }

            // Execute exact Win32 Z-order band transitions so a guest WS_EX_TOPMOST window can
            // never bury its isolation border in the non-topmost band, and demoting back to
            // non-topmost never leaves the overlay floating above normal host windows.
            if (targetIsTopmost && !overlayIsTopmost && insertAfter != s_hwndTopmost)
            {
                SetWindowPos(
                    state.OverlayHwnd,
                    s_hwndTopmost,
                    0,
                    0,
                    0,
                    0,
                    SwpNoMove | SwpNoSize | SwpNoActivate);
            }
            else if (!targetIsTopmost && overlayIsTopmost)
            {
                SetWindowPos(
                    state.OverlayHwnd,
                    s_hwndNoTopmost,
                    0,
                    0,
                    0,
                    0,
                    SwpNoMove | SwpNoSize | SwpNoActivate);
            }

            SetWindowPos(
                state.OverlayHwnd,
                insertAfter,
                overlayRect.Left,
                overlayRect.Top,
                width,
                height,
                flags);

            state.LastRect = overlayRect;
            state.LastInsertAfter = insertAfter;
            state.LastIsTopmost = targetIsTopmost;
            state.HasGeometry = true;
        }

        double scale = dpi / 96.0;
        int borderWidth = Math.Max(2, (int)Math.Round(BaseBorderWidth * scale));
        Rect badgeAnchorRect = ResolveNearestMonitorIntersection(overlayRect);
        int badgeClientX = Math.Clamp(
            (badgeAnchorRect.Left - overlayRect.Left) + borderWidth,
            borderWidth,
            Math.Max(borderWidth, width - borderWidth));
        int badgeClientY = Math.Clamp(
            (badgeAnchorRect.Top - overlayRect.Top) + borderWidth,
            borderWidth,
            Math.Max(borderWidth, height - borderWidth));

        state.ShowBadge = showBadgeAndCount;
        state.BadgeClientX = badgeClientX;
        state.BadgeClientY = badgeClientY;

        bool needsRepaint = !wasVisible
            || width != state.LastPaintedWidth
            || height != state.LastPaintedHeight
            || state.AccentColorRef != state.LastPaintedColorRef
            || !string.Equals(state.Label, state.LastPaintedLabel, StringComparison.Ordinal)
            || state.ShowBadge != state.LastPaintedShowBadge
            || state.BadgeClientX != state.LastPaintedBadgeX
            || state.BadgeClientY != state.LastPaintedBadgeY;

        if (needsRepaint)
        {
            InvalidateRect(state.OverlayHwnd, nint.Zero, true);
        }

        if (!wasVisible)
        {
            owner._loggedEvaluationReasons.TryRemove(state.TargetHwnd, out _);
            if (owner._diagnosticLogger?.IsEnabled(DiagnosticLogSeverity.Debug) == true)
            {
                owner._diagnosticLogger.Debug(
                    "RailBorder",
                    DescribeWindow(
                        "OverlayShown",
                        state.TargetHwnd,
                        state.SandboxId,
                        showBadgeAndCount ? "Trackable" : "BorderOnlyPopup",
                        state.OverlayHwnd,
                        overlayRect,
                        overrideTitle: null,
                        overrideExStyle: exStyle));
            }
        }

        SetOverlayVisibility(state, isVisible: true, countsAsAppWindow: showBadgeAndCount);
    }

    private static void EnsureWindowClassRegistered(RollingDiagnosticLogger? diagnosticLogger)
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
                    WndProc = &OverlayWndProc,
                    Instance = GetModuleHandleW(null),
                    ClassName = classNamePtr,
                };
                ushort atom = RegisterClassExW(in wc);
                if (atom == 0)
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err != 1410)
                    {
                        diagnosticLogger?.Warning(
                            "RailBorder",
                            string.Create(CultureInfo.InvariantCulture, $"RegisterClassExW('{s_windowClassName}') failed with win32Error={err}."));
                    }
                }
            }
        }
    }

    private static unsafe bool IsProcessRailWindow(nint hwnd)
    {
        if (hwnd == nint.Zero || !IsWindow(hwnd))
        {
            return false;
        }

        _ = GetWindowThreadProcessId(hwnd, out uint pid);
        if (pid != (uint)Environment.ProcessId)
        {
            return false;
        }

        char* classBuffer = stackalloc char[64];
        int length = GetClassNameW(hwnd, classBuffer, 64);
        if (length <= 0)
        {
            return false;
        }

        return new ReadOnlySpan<char>(classBuffer, length)
            .Equals(RailWindowClassName, StringComparison.OrdinalIgnoreCase);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int OnEnumProcessRailWindow(nint hwnd, nint lParam)
    {
        AutoDiscoveryBinding? auto = Volatile.Read(ref s_processAutoDiscovery);
        if (auto is null || auto.Owner._disposed)
        {
            return 0;
        }

        if (!s_trackedWindows.ContainsKey(hwnd) && IsProcessRailWindow(hwnd))
        {
            if (IsIgnoredHelperWindow(hwnd))
            {
                auto.Owner.LogWindowEvaluationOnce(hwnd, "IgnoredHelperOnEnum", auto.SandboxId);
            }
            else
            {
                auto.Owner.AttachBorder(hwnd, auto.SandboxId, auto.Label, auto.AccentColorHex);
            }
        }

        return 1;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static void OnWinEventCallback(
        nint hWinEventHook,
        uint eventType,
        nint hwnd,
        int idObject,
        int idChild,
        uint dwEventThread,
        uint dwmsEventTime)
    {
        if (eventType == EventSystemForeground
            || (eventType == EventObjectReorder && (hwnd == nint.Zero || hwnd == s_desktopHwnd)))
        {
            if (s_trackedWindows.IsEmpty)
            {
                return;
            }

            foreach (TrackedWindowState tracked in s_trackedWindows.Values)
            {
                if (tracked.OverlayHwnd != nint.Zero)
                {
                    SyncOverlayGeometry(tracked);
                }
            }

            return;
        }

        if (idObject != 0 || hwnd == nint.Zero)
        {
            return;
        }

        if (eventType == EventObjectDestroy)
        {
            // Always evict shell-icon marks on destroy, even for untracked HWNDs, so Windows HWND
            // handle recycling can never inherit a stale exemption.
            s_shellIconWindows.TryRemove(hwnd, out _);
        }

        if (!s_trackedWindows.TryGetValue(hwnd, out TrackedWindowState? state))
        {
            if (eventType is EventObjectCreate
                or EventObjectShow
                or EventObjectReorder
                or EventObjectLocationChange
                or EventObjectNameChange
                or EventObjectUncloaked)
            {
                AutoDiscoveryBinding? auto = Volatile.Read(ref s_processAutoDiscovery);
                if (auto is not null
                    && !auto.Owner._disposed
                    && IsProcessRailWindow(hwnd))
                {
                    if (IsIgnoredHelperWindow(hwnd))
                    {
                        auto.Owner.LogWindowEvaluationOnce(hwnd, "IgnoredHelperOnWinEvent", auto.SandboxId);
                    }
                    else
                    {
                        auto.Owner.AttachBorder(hwnd, auto.SandboxId, auto.Label, auto.AccentColorHex);
                    }
                }
            }

            return;
        }

        if (eventType == EventObjectDestroy)
        {
            state.Owner.DetachBorder(hwnd);
            return;
        }

        if (eventType is EventObjectLocationChange
            or EventObjectShow
            or EventObjectHide
            or EventObjectReorder
            or EventObjectNameChange
            or EventObjectCloaked
            or EventObjectUncloaked)
        {
            SyncOverlayGeometry(state);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint OverlayWndProc(nint hwnd, uint msg, nuint wParam, nint lParam)
    {
        const uint wmPaint = 0x000F;
        if (msg == wmPaint)
        {
            PaintOverlay(hwnd);
            return nint.Zero;
        }

        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    private static void PaintOverlay(nint overlayHwnd)
    {
        nint hdc = BeginPaint(overlayHwnd, out PaintStruct ps);
        try
        {
            if (!GetClientRect(overlayHwnd, out Rect client))
            {
                return;
            }

            nint keyBrush = CreateSolidBrush(TransparentKeyColorRef);
            try
            {
                FillRect(hdc, in client, keyBrush);
            }
            finally
            {
                DeleteObject(keyBrush);
            }

            if (!s_trackedByOverlay.TryGetValue(overlayHwnd, out TrackedWindowState? state))
            {
                return;
            }

            uint dpi = GetDpiForWindow(state.TargetHwnd);
            if (dpi == 0)
            {
                dpi = 96;
            }

            double scale = dpi / 96.0;
            int borderWidth = Math.Max(2, (int)Math.Round(BaseBorderWidth * scale));
            int badgeHeight = Math.Max(18, (int)Math.Round(BaseBadgeHeight * scale));
            int fontHeight = -Math.Max(11, (int)Math.Round(12.0 * scale));
            int badgePaddingX = Math.Max(10, (int)Math.Round(12.0 * scale));

            nint accentBrush = CreateSolidBrush(state.AccentColorRef);
            string fontFace = ResolveFontFaceForLocale(SandvisorLocalizer.EffectiveLanguage);
            nint font = CreateFontW(
                fontHeight,
                0,
                0,
                0,
                600, // FW_SEMIBOLD
                0,
                0,
                0,
                1, // DEFAULT_CHARSET
                0,
                0,
                5, // CLEARTYPE_QUALITY
                0,
                fontFace);
            nint previousFont = font != nint.Zero ? SelectObject(hdc, font) : nint.Zero;

            try
            {
                var top = new Rect { Left = 0, Top = 0, Right = client.Right, Bottom = borderWidth };
                var bottom = new Rect { Left = 0, Top = Math.Max(0, client.Bottom - borderWidth), Right = client.Right, Bottom = client.Bottom };
                var left = new Rect { Left = 0, Top = 0, Right = borderWidth, Bottom = client.Bottom };
                var right = new Rect { Left = Math.Max(0, client.Right - borderWidth), Top = 0, Right = client.Right, Bottom = client.Bottom };
                FillRect(hdc, in top, accentBrush);
                FillRect(hdc, in bottom, accentBrush);
                FillRect(hdc, in left, accentBrush);
                FillRect(hdc, in right, accentBrush);

                if (state.ShowBadge)
                {
                    string badgeText = $" {state.Label} ";
                    int measuredWidth = GetTextExtentPoint32W(hdc, badgeText, badgeText.Length, out Size textSize)
                        ? textSize.Cx + badgePaddingX
                        : Math.Max(100, badgeText.Length * 10 + badgePaddingX);

                    int badgeLeft = Math.Clamp(state.BadgeClientX, borderWidth, Math.Max(borderWidth, client.Right - borderWidth));
                    int badgeTop = Math.Clamp(state.BadgeClientY, borderWidth, Math.Max(borderWidth, client.Bottom - borderWidth));
                    int maxBadgeWidth = Math.Max(0, client.Right - borderWidth - badgeLeft);
                    int badgeWidth = Math.Min(maxBadgeWidth, measuredWidth);
                    int badgeBottom = Math.Min(client.Bottom - borderWidth, badgeTop + badgeHeight);
                    if (badgeWidth > 0 && badgeBottom > badgeTop)
                    {
                        var badgeRect = new Rect
                        {
                            Left = badgeLeft,
                            Top = badgeTop,
                            Right = badgeLeft + badgeWidth,
                            Bottom = badgeBottom,
                        };
                        FillRect(hdc, in badgeRect, accentBrush);

                        _ = SetBkMode(hdc, 1); // TRANSPARENT
                        _ = SetTextColor(hdc, 0x00FFFFFF);
                        _ = DrawTextW(hdc, badgeText, badgeText.Length, ref badgeRect, DtBadgeFlags);
                    }
                }

                state.LastPaintedWidth = client.Right;
                state.LastPaintedHeight = client.Bottom;
                state.LastPaintedLabel = state.Label;
                state.LastPaintedColorRef = state.AccentColorRef;
                state.LastPaintedShowBadge = state.ShowBadge;
                state.LastPaintedBadgeX = state.BadgeClientX;
                state.LastPaintedBadgeY = state.BadgeClientY;
            }
            finally
            {
                if (previousFont != nint.Zero)
                {
                    _ = SelectObject(hdc, previousFont);
                }

                if (font != nint.Zero)
                {
                    DeleteObject(font);
                }

                DeleteObject(accentBrush);
            }
        }
        finally
        {
            EndPaint(overlayHwnd, in ps);
        }
    }

    private sealed record AutoDiscoveryBinding(
        SandboxBorderManager Owner,
        string SandboxId,
        string Label,
        string AccentColorHex);

    private sealed class TrackedWindowState(
        SandboxBorderManager owner,
        nint targetHwnd,
        string sandboxId,
        string label,
        uint accentColorRef)
    {
        public SandboxBorderManager Owner { get; } = owner;
        public nint TargetHwnd { get; } = targetHwnd;
        public nint OverlayHwnd { get; set; }
        public string SandboxId { get; } = sandboxId;
        public string Label { get; set; } = label;
        public uint AccentColorRef { get; set; } = accentColorRef;
        public bool IsOverlayVisible { get; set; }
        public bool CountsAsAppWindow { get; set; }
        public bool ShowBadge { get; set; }
        public bool HasGeometry { get; set; }
        public bool LastIsTopmost { get; set; }
        public Rect LastRect { get; set; }
        public nint LastInsertAfter { get; set; }
        public int BadgeClientX { get; set; }
        public int BadgeClientY { get; set; }
        public int LastPaintedWidth { get; set; }
        public int LastPaintedHeight { get; set; }
        public string? LastPaintedLabel { get; set; }
        public uint LastPaintedColorRef { get; set; }
        public bool LastPaintedShowBadge { get; set; }
        public int LastPaintedBadgeX { get; set; }
        public int LastPaintedBadgeY { get; set; }
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Rect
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
        public Rect Monitor;
        public Rect Work;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Size
    {
        public int Cx;
        public int Cy;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct PaintStruct
    {
        public nint Hdc;
        public int Erase;
        public Rect PaintRect;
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

    [LibraryImport("dwmapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int DwmGetWindowAttribute(
        nint hwnd,
        uint dwAttribute,
        out Rect pvAttribute,
        uint cbAttribute);

    [LibraryImport("dwmapi.dll", EntryPoint = "DwmGetWindowAttribute")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int DwmGetWindowAttributeInt(
        nint hwnd,
        uint dwAttribute,
        out int pvAttribute,
        uint cbAttribute);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetDesktopWindow();

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetSystemMetrics(int nIndex);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetWindowLongW(nint hWnd, int nIndex);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int GetWindowTextW(nint hWnd, char* lpString, int nMaxCount);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int GetClassNameW(nint hWnd, char* lpClassName, int nMaxCount);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetWindowThreadProcessId(nint hWnd, out uint lpdwProcessId);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool EnumWindows(
        delegate* unmanaged[Stdcall]<nint, nint, int> lpEnumFunc,
        nint lParam);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial nint SetWinEventHook(
        uint eventMin,
        uint eventMax,
        nint hmodWinEventProc,
        delegate* unmanaged[Stdcall]<nint, uint, nint, int, int, uint, uint, void> lpfnWinEventProc,
        uint idProcess,
        uint idThread,
        uint dwFlags);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UnhookWinEvent(nint hWinEventHook);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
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

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial ushort RegisterClassExW(in WndClassExW lpwcx);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint DefWindowProcW(nint hWnd, uint msg, nuint wParam, nint lParam);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyWindow(nint hWnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindow(nint hWnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindowVisible(nint hWnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsIconic(nint hWnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetWindow(nint hWnd, uint uCmd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetDpiForWindow(nint hwnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetWindowRect(nint hWnd, out Rect lpRect);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetClientRect(nint hWnd, out Rect lpRect);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetWindowPos(nint hWnd, nint hWndInsertAfter, int x, int y, int cx, int cy, uint uFlags);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ShowWindow(nint hWnd, int nCmdShow);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetLayeredWindowAttributes(nint hWnd, uint crKey, byte bAlpha, uint dwFlags);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool InvalidateRect(nint hWnd, nint lpRect, [MarshalAs(UnmanagedType.Bool)] bool bErase);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint BeginPaint(nint hWnd, out PaintStruct lpPaint);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EndPaint(nint hWnd, in PaintStruct lpPaint);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int FillRect(nint hDC, in Rect lprc, nint hbr);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int DrawTextW(nint hdc, string lpchText, int cchText, ref Rect lprc, uint format);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint CreateSolidBrush(uint color);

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

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint SelectObject(nint hdc, nint h);

    [LibraryImport("gdi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTextExtentPoint32W(nint hdc, string lpString, int c, out Size psizl);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeleteObject(nint ho);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int SetBkMode(nint hdc, int mode);

    [LibraryImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint SetTextColor(nint hdc, uint color);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetModuleHandleW(string? lpModuleName);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint MonitorFromRect(in Rect lprc, uint dwFlags);

    [LibraryImport("user32.dll", EntryPoint = "GetMonitorInfoW")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetMonitorInfoW(nint hMonitor, ref MonitorInfo lpmi);
}
