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
    private const uint EventObjectLocationChange = 0x800B;
    private const uint EventObjectNameChange = 0x800C;
    private const uint EventObjectCloaked = 0x8017;
    private const uint EventObjectUncloaked = 0x8018;
    private const uint WineventOutOfContext = 0x0000;
    private const string RailWindowClassName = "RAIL_WINDOW";

    private const uint WsPopup = 0x80000000;
    private const uint WsExTransparent = 0x00000020;
    private const uint WsExToolWindow = 0x00000080;
    private const uint WsExLayered = 0x00080000;
    private const uint WsExNoActivate = 0x08000000;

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
    private const int SmXVirtualScreen = 76;
    private const int SmYVirtualScreen = 77;
    private const int SmCxVirtualScreen = 78;
    private const int SmCyVirtualScreen = 79;

    private const int MinWindowWidth = 100;
    private const int MinWindowHeight = 60;
    private const int MinToolWindowWidth = 160;
    private const int MinToolWindowHeight = 90;
    private const int MinUntitledToolWindowWidth = 300;
    private const int MinUntitledToolWindowHeight = 180;
    private const int OffscreenCoordinateThreshold = -30000;
    private const int HiddenCreateCoordinate = -32000;

    private const int BaseBorderWidth = 3;
    private const int BaseBadgeHeight = 20;
    private const uint TransparentKeyColorRef = 0x00FF00FF; // Magenta chroma key
    private const uint DtBadgeFlags = 0x00000825u; // DT_SINGLELINE | DT_VCENTER | DT_CENTER | DT_NOPREFIX
    private const uint LoadLibraryAsDatafile = 0x00000002u;
    private const uint LoadLibraryAsImageResource = 0x00000020u;
    private const uint LoadLibrarySearchSystem32 = 0x00000800u;
    private const uint MstscaxRemoteWindowTitleResourceId = 13550u;

    internal readonly record struct RemoteTitlePattern(
        string Prefix,
        string Suffix,
        string UntitledMarker);

    private static readonly RemoteTitlePattern s_englishRemoteTitlePattern = new(
        Prefix: string.Empty,
        Suffix: " (Remote)",
        UntitledMarker: "(Remote)");

    private static readonly RemoteTitlePattern[] s_remoteTitlePatterns = LoadRemoteTitlePatterns();

    private static readonly string[] s_ignoredWindowTitles =
    [
        "Rdptray",
        "Program Manager",
        "RAIL_TRAYICON",
        "Default IME",
        "MSCTFIME UI",
    ];

    private static readonly string[] s_ignoredLogonHelperPaths =
    [
        "tzsync.exe",
        @"C:\Windows\System32\tzsync.exe",
        "OOBEFodSetup.exe",
        @"C:\Windows\System32\OOBEFodSetup.exe",
        "rgnupdt.exe",
        @"C:\Windows\System32\rgnupdt.exe",
    ];

    private static readonly ConcurrentDictionary<nint, SandboxBorderManager> s_instancesByOverlay = new();
    private static readonly ConcurrentDictionary<nint, TrackedWindowState> s_trackedWindows = new();
    private static readonly ConcurrentDictionary<nint, TrackedWindowState> s_trackedByOverlay = new();
    private static readonly string s_windowClassName = "SandvisorBorderOverlayClass";
    private static int s_classRegistered;
    private static AutoDiscoveryBinding? s_processAutoDiscovery;

    private readonly RollingDiagnosticLogger? _diagnosticLogger;
    private readonly ConcurrentDictionary<nint, TrackedWindowState> _ownedWindows = new();
    private readonly ConcurrentDictionary<nint, string> _loggedEvaluationReasons = new();
    private nint _foregroundEventHook;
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

    public static bool IsIgnoredHelperWindow(nint hwnd)
    {
        if (hwnd == nint.Zero
            || s_instancesByOverlay.ContainsKey(hwnd)
            || !IsWindow(hwnd))
        {
            return true;
        }

        return IsIgnoredHelperWindowTitle(ReadWindowTitle(hwnd));
    }

    public static bool IsTrackableAppWindow(nint hwnd)
    {
        return TryGetTrackableAppWindowBounds(hwnd, out _, out _, out _, out _);
    }

    private static bool TryGetTrackableAppWindowBounds(
        nint hwnd,
        out Rect rect,
        out string rejectionReason,
        out string windowTitle,
        out uint exStyle)
    {
        rect = default;
        windowTitle = string.Empty;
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

        if (!TryGetVisibleWindowBounds(hwnd, out rect))
        {
            rejectionReason = "NoVisibleBounds";
            return false;
        }

        windowTitle = ReadWindowTitle(hwnd);
        exStyle = unchecked((uint)GetWindowLongW(hwnd, GwlExStyle));

        int virtualLeft = GetSystemMetrics(SmXVirtualScreen);
        int virtualTop = GetSystemMetrics(SmYVirtualScreen);
        int virtualWidth = GetSystemMetrics(SmCxVirtualScreen);
        int virtualHeight = GetSystemMetrics(SmCyVirtualScreen);

        int virtualRight = virtualWidth > 0 ? virtualLeft + virtualWidth : int.MaxValue;
        int virtualBottom = virtualHeight > 0 ? virtualTop + virtualHeight : int.MaxValue;

        return EvaluateTrackableAppWindowWithReason(
            windowTitle,
            exStyle,
            rect.Left,
            rect.Top,
            rect.Right,
            rect.Bottom,
            virtualLeft,
            virtualTop,
            virtualRight,
            virtualBottom,
            s_remoteTitlePatterns,
            out rejectionReason);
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
        int virtualBottom = int.MaxValue)
    {
        return EvaluateTrackableAppWindowWithReason(
            title,
            exStyle,
            left,
            top,
            right,
            bottom,
            virtualLeft,
            virtualTop,
            virtualRight,
            virtualBottom,
            s_remoteTitlePatterns,
            out _);
    }

    internal static bool EvaluateTrackableAppWindow(
        string? title,
        uint exStyle,
        int left,
        int top,
        int right,
        int bottom,
        ReadOnlySpan<RemoteTitlePattern> remoteTitlePatterns,
        int virtualLeft = 0,
        int virtualTop = 0,
        int virtualRight = int.MaxValue,
        int virtualBottom = int.MaxValue)
    {
        return EvaluateTrackableAppWindowWithReason(
            title,
            exStyle,
            left,
            top,
            right,
            bottom,
            virtualLeft,
            virtualTop,
            virtualRight,
            virtualBottom,
            remoteTitlePatterns,
            out _);
    }

    private static bool EvaluateTrackableAppWindowWithReason(
        string? title,
        uint exStyle,
        int left,
        int top,
        int right,
        int bottom,
        int virtualLeft,
        int virtualTop,
        int virtualRight,
        int virtualBottom,
        ReadOnlySpan<RemoteTitlePattern> remoteTitlePatterns,
        out string rejectionReason)
    {
        if (IsIgnoredHelperWindowTitle(title, remoteTitlePatterns))
        {
            rejectionReason = "IgnoredHelperTitle";
            return false;
        }

        int width = right - left;
        int height = bottom - top;
        if (width < MinWindowWidth || height < MinWindowHeight)
        {
            rejectionReason = string.Create(CultureInfo.InvariantCulture, $"BelowMinSize({width}x{height})");
            return false;
        }

        if (right <= virtualLeft || bottom <= virtualTop || left >= virtualRight || top >= virtualBottom)
        {
            rejectionReason = "OutsideVirtualDesktop";
            return false;
        }

        if (left <= OffscreenCoordinateThreshold || top <= OffscreenCoordinateThreshold)
        {
            rejectionReason = string.Create(CultureInfo.InvariantCulture, $"OffscreenOrigin({left},{top})");
            return false;
        }

        string trimmedTitle = title?.Trim() ?? string.Empty;
        bool hasMeaningfulTitle = trimmedTitle.Length > 0
            && !IsUntitledRemoteTitle(trimmedTitle, remoteTitlePatterns);

        if ((exStyle & WsExToolWindow) != 0)
        {
            int requiredWidth = hasMeaningfulTitle ? MinToolWindowWidth : MinUntitledToolWindowWidth;
            int requiredHeight = hasMeaningfulTitle ? MinToolWindowHeight : MinUntitledToolWindowHeight;
            if (width < requiredWidth || height < requiredHeight)
            {
                rejectionReason = string.Create(CultureInfo.InvariantCulture, $"UntrackedToolWindow({width}x{height},titleLen={trimmedTitle.Length})");
                return false;
            }
        }
        else if (!hasMeaningfulTitle && (width < MinToolWindowWidth || height < MinToolWindowHeight))
        {
            rejectionReason = string.Create(CultureInfo.InvariantCulture, $"UntitledSmallWindow({width}x{height})");
            return false;
        }

        rejectionReason = string.Empty;
        return true;
    }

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

        // Deliberately omit WS_EX_TOPMOST and WS_VISIBLE and create offscreen at (-32000, -32000, 1, 1)
        // so the overlay stays hidden until mstscax finishes showing/positioning a real app window.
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
                    $"CreateWindowExW failed for border overlay targeting hwnd=0x{targetHwnd:X} sandbox='{sandboxId}' win32Error={err}."));
            return;
        }

        SetLayeredWindowAttributes(overlayHwnd, TransparentKeyColorRef, 255, LwaColorKey);

        var state = new TrackedWindowState(targetHwnd, overlayHwnd, sandboxId, sandboxLabel, colorRef);
        _ownedWindows[targetHwnd] = state;
        s_trackedWindows[targetHwnd] = state;
        s_trackedByOverlay[overlayHwnd] = state;
        s_instancesByOverlay[overlayHwnd] = this;

        if (_diagnosticLogger?.IsEnabled(DiagnosticLogSeverity.Debug) == true)
        {
            _diagnosticLogger.Debug(
                "RailBorder",
                DescribeWindow("AttachBorder", targetHwnd, sandboxId, "CreatedOverlay", overlayHwnd));
        }

        SyncOverlayGeometry(state);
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
            bool wasVisible = state.IsOverlayVisible;
            state.IsOverlayVisible = false;
            state.HasGeometry = false;
            s_trackedWindows.TryRemove(targetHwnd, out _);
            s_trackedByOverlay.TryRemove(state.OverlayHwnd, out _);
            s_instancesByOverlay.TryRemove(state.OverlayHwnd, out _);
            if (state.OverlayHwnd != nint.Zero && IsWindow(state.OverlayHwnd))
            {
                DestroyWindow(state.OverlayHwnd);
            }

            _diagnosticLogger?.Debug(
                "RailBorder",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"DetachBorder hwnd=0x{targetHwnd:X} overlay=0x{state.OverlayHwnd:X} sandbox='{state.SandboxId}' wasVisible={wasVisible}."));

            if (wasVisible)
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

                if (appearanceChanged && state.IsOverlayVisible)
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

    internal static bool IsIgnoredHelperWindowTitle(string? title) =>
        IsIgnoredHelperWindowTitle(title, s_remoteTitlePatterns);

    internal static bool IsIgnoredHelperWindowTitle(
        string? title,
        ReadOnlySpan<RemoteTitlePattern> remoteTitlePatterns)
    {
        if (string.IsNullOrWhiteSpace(title))
        {
            return false;
        }

        // Strip only the host-localized mstscax.dll ID 13550 ("%s (Remote)") wrapper before matching
        // exact shell/logon helper titles so arbitrary guest windows cannot suppress security borders
        // by embedding helper substrings or truncated "..." suffixes inside their title.
        ReadOnlySpan<char> baseTitle = StripRemoteTitleWrapper(title.AsSpan().Trim(), remoteTitlePatterns);

        for (int i = 0; i < s_ignoredWindowTitles.Length; i++)
        {
            if (baseTitle.Equals(s_ignoredWindowTitles[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        for (int i = 0; i < s_ignoredLogonHelperPaths.Length; i++)
        {
            if (baseTitle.Equals(s_ignoredLogonHelperPaths[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool TryParseRemoteTitleTemplate(string? template, out RemoteTitlePattern pattern)
    {
        pattern = default;
        if (string.IsNullOrWhiteSpace(template))
        {
            return false;
        }

        int placeholderIndex = template.IndexOf("%s", StringComparison.Ordinal);
        if (placeholderIndex < 0)
        {
            return false;
        }

        string prefix = template[..placeholderIndex];
        string suffix = template[(placeholderIndex + 2)..];
        string untitledMarker = string.Concat(prefix, suffix).Trim();
        if (string.IsNullOrEmpty(untitledMarker))
        {
            return false;
        }

        pattern = new RemoteTitlePattern(prefix, suffix, untitledMarker);
        return true;
    }

    private static ReadOnlySpan<char> StripRemoteTitleWrapper(
        ReadOnlySpan<char> trimmed,
        ReadOnlySpan<RemoteTitlePattern> patterns)
    {
        for (int i = 0; i < patterns.Length; i++)
        {
            RemoteTitlePattern pattern = patterns[i];
            int wrapperLength = pattern.Prefix.Length + pattern.Suffix.Length;
            if (wrapperLength == 0 || trimmed.Length <= wrapperLength)
            {
                continue;
            }

            if ((pattern.Prefix.Length == 0 || trimmed.StartsWith(pattern.Prefix, StringComparison.OrdinalIgnoreCase))
                && (pattern.Suffix.Length == 0 || trimmed.EndsWith(pattern.Suffix, StringComparison.OrdinalIgnoreCase)))
            {
                return trimmed[pattern.Prefix.Length..^pattern.Suffix.Length].Trim();
            }
        }

        return trimmed;
    }

    private static bool IsUntitledRemoteTitle(
        ReadOnlySpan<char> trimmedTitle,
        ReadOnlySpan<RemoteTitlePattern> patterns)
    {
        for (int i = 0; i < patterns.Length; i++)
        {
            if (trimmedTitle.Equals(patterns[i].UntitledMarker, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static unsafe RemoteTitlePattern[] LoadRemoteTitlePatterns()
    {
        if (!OperatingSystem.IsWindows())
        {
            return [s_englishRemoteTitlePattern];
        }

        nint moduleHandle = LoadLibraryExW(
            "mstscax.dll",
            nint.Zero,
            LoadLibraryAsDatafile | LoadLibraryAsImageResource | LoadLibrarySearchSystem32);

        if (moduleHandle == nint.Zero)
        {
            return [s_englishRemoteTitlePattern];
        }

        try
        {
            char* buffer = stackalloc char[128];
            int length = LoadStringW(moduleHandle, MstscaxRemoteWindowTitleResourceId, buffer, 128);
            if (length > 0)
            {
                string template = new(buffer, 0, length);
                if (TryParseRemoteTitleTemplate(template, out RemoteTitlePattern localizedPattern)
                    && !localizedPattern.Equals(s_englishRemoteTitlePattern))
                {
                    return [localizedPattern, s_englishRemoteTitlePattern];
                }
            }
        }
        finally
        {
            _ = FreeLibrary(moduleHandle);
        }

        return [s_englishRemoteTitlePattern];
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

    private static nint ResolveZOrderAnchor(nint targetHwnd, nint overlayHwnd)
    {
        // Position the overlay immediately behind the window directly above targetHwnd,
        // so the overlay sits right on top of targetHwnd without ever floating over host windows in front.
        nint prevHwnd = GetWindow(targetHwnd, GwHwndPrev);
        while (prevHwnd == overlayHwnd && prevHwnd != nint.Zero)
        {
            prevHwnd = GetWindow(prevHwnd, GwHwndPrev);
        }

        return prevHwnd; // nint.Zero == HWND_TOP when targetHwnd is the topmost non-topmost window
    }

    public int GetVisibleWindowCount(string sandboxId)
    {
        int count = 0;
        foreach (TrackedWindowState state in _ownedWindows.Values)
        {
            if (state.IsOverlayVisible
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

    private static void SetOverlayVisibility(TrackedWindowState state, bool isVisible)
    {
        if (state.IsOverlayVisible == isVisible)
        {
            return;
        }

        state.IsOverlayVisible = isVisible;
        if (s_instancesByOverlay.TryGetValue(state.OverlayHwnd, out SandboxBorderManager? owner))
        {
            if (!isVisible && owner._diagnosticLogger?.IsEnabled(DiagnosticLogSeverity.Debug) == true)
            {
                owner._diagnosticLogger.Debug(
                    "RailBorder",
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"OverlayHidden hwnd=0x{state.TargetHwnd:X} overlay=0x{state.OverlayHwnd:X} sandbox='{state.SandboxId}'."));
            }

            owner.NotifyVisibleWindowCountChanged(state.SandboxId);
        }
    }

    private static void SyncOverlayGeometry(TrackedWindowState state)
    {
        _ = s_instancesByOverlay.TryGetValue(state.OverlayHwnd, out SandboxBorderManager? owner);
        if (!IsWindow(state.TargetHwnd))
        {
            owner?.DetachBorder(state.TargetHwnd);
            return;
        }

        if (!TryGetTrackableAppWindowBounds(
                state.TargetHwnd,
                out Rect rect,
                out string rejectionReason,
                out string title,
                out uint exStyle))
        {
            owner?.LogWindowEvaluationOnce(state.TargetHwnd, rejectionReason, state.SandboxId, state.OverlayHwnd);
            if (state.IsOverlayVisible)
            {
                ShowWindow(state.OverlayHwnd, SwHide);
                state.HasGeometry = false;
                SetOverlayVisibility(state, isVisible: false);
            }

            return;
        }

        int width = rect.Right - rect.Left;
        int height = rect.Bottom - rect.Top;
        if (width < MinWindowWidth || height < MinWindowHeight)
        {
            owner?.LogWindowEvaluationOnce(state.TargetHwnd, $"BelowMinSize({width}x{height})", state.SandboxId, state.OverlayHwnd);
            if (state.IsOverlayVisible)
            {
                ShowWindow(state.OverlayHwnd, SwHide);
                state.HasGeometry = false;
                SetOverlayVisibility(state, isVisible: false);
            }

            return;
        }

        nint insertAfter = ResolveZOrderAnchor(state.TargetHwnd, state.OverlayHwnd);
        bool wasVisible = state.IsOverlayVisible && state.HasGeometry;
        bool rectChanged = !wasVisible
            || rect.Left != state.LastRect.Left
            || rect.Top != state.LastRect.Top
            || rect.Right != state.LastRect.Right
            || rect.Bottom != state.LastRect.Bottom;
        bool zOrderChanged = !wasVisible || insertAfter != state.LastInsertAfter;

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

            SetWindowPos(
                state.OverlayHwnd,
                insertAfter,
                rect.Left,
                rect.Top,
                width,
                height,
                flags);

            state.LastRect = rect;
            state.LastInsertAfter = insertAfter;
            state.HasGeometry = true;
        }

        bool needsRepaint = !wasVisible
            || width != state.LastPaintedWidth
            || height != state.LastPaintedHeight
            || state.AccentColorRef != state.LastPaintedColorRef
            || !string.Equals(state.Label, state.LastPaintedLabel, StringComparison.Ordinal);

        if (needsRepaint)
        {
            InvalidateRect(state.OverlayHwnd, nint.Zero, true);
        }

        if (!wasVisible && owner is not null)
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
                        "Trackable",
                        state.OverlayHwnd,
                        rect,
                        title,
                        exStyle));
            }
        }

        SetOverlayVisibility(state, isVisible: true);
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
        if (eventType == EventSystemForeground)
        {
            if (s_trackedWindows.IsEmpty)
            {
                return;
            }

            foreach (TrackedWindowState tracked in s_trackedWindows.Values)
            {
                SyncOverlayGeometry(tracked);
            }

            return;
        }

        if (idObject != 0 || hwnd == nint.Zero)
        {
            return;
        }

        if (!s_trackedWindows.TryGetValue(hwnd, out TrackedWindowState? state))
        {
            if (eventType is EventObjectCreate
                or EventObjectShow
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
            if (s_instancesByOverlay.TryGetValue(state.OverlayHwnd, out SandboxBorderManager? owner))
            {
                owner.DetachBorder(hwnd);
            }

            return;
        }

        if (eventType is EventObjectLocationChange
            or EventObjectShow
            or EventObjectHide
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

                string badgeText = $" {state.Label} ";
                int measuredWidth = GetTextExtentPoint32W(hdc, badgeText, badgeText.Length, out Size textSize)
                    ? textSize.Cx + badgePaddingX
                    : Math.Max(100, badgeText.Length * 10 + badgePaddingX);

                int maxBadgeWidth = Math.Max(0, client.Right - borderWidth * 2);
                int badgeWidth = Math.Min(maxBadgeWidth, measuredWidth);
                if (badgeWidth > 0)
                {
                    var badgeRect = new Rect
                    {
                        Left = borderWidth,
                        Top = borderWidth,
                        Right = borderWidth + badgeWidth,
                        Bottom = borderWidth + badgeHeight,
                    };
                    FillRect(hdc, in badgeRect, accentBrush);

                    _ = SetBkMode(hdc, 1); // TRANSPARENT
                    _ = SetTextColor(hdc, 0x00FFFFFF);
                    _ = DrawTextW(hdc, badgeText, badgeText.Length, ref badgeRect, DtBadgeFlags);
                }

                state.LastPaintedWidth = client.Right;
                state.LastPaintedHeight = client.Bottom;
                state.LastPaintedLabel = state.Label;
                state.LastPaintedColorRef = state.AccentColorRef;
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
        nint targetHwnd,
        nint overlayHwnd,
        string sandboxId,
        string label,
        uint accentColorRef)
    {
        public nint TargetHwnd { get; } = targetHwnd;
        public nint OverlayHwnd { get; } = overlayHwnd;
        public string SandboxId { get; } = sandboxId;
        public string Label { get; set; } = label;
        public uint AccentColorRef { get; set; } = accentColorRef;
        public bool IsOverlayVisible { get; set; }
        public bool HasGeometry { get; set; }
        public Rect LastRect { get; set; }
        public nint LastInsertAfter { get; set; }
        public int LastPaintedWidth { get; set; }
        public int LastPaintedHeight { get; set; }
        public string? LastPaintedLabel { get; set; }
        public uint LastPaintedColorRef { get; set; }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Rect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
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

    [LibraryImport("kernel32.dll", EntryPoint = "LoadLibraryExW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint LoadLibraryExW(string lpLibFileName, nint hFile, uint dwFlags);

    [LibraryImport("kernel32.dll", EntryPoint = "FreeLibrary", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool FreeLibrary(nint hLibModule);

    [LibraryImport("user32.dll", EntryPoint = "LoadStringW")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int LoadStringW(
        nint hInstance,
        uint uID,
        char* lpBuffer,
        int cchBufferMax);
}
