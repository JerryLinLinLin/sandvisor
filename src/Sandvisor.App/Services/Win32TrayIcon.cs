using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Sandvisor.App.Services;

/// <summary>
/// Native AOT-safe Win32 system tray notification icon powered directly by
/// <c>Shell_NotifyIconW</c> and a hidden Win32 message window so Sandvisor can present
/// a crisp rounded Avalonia popup menu instead of legacy Win32 square chrome.
/// Automatically restores the tray icon if Windows Explorer restarts (<c>TaskbarCreated</c>).
/// </summary>
public sealed partial class Win32TrayIcon : IDisposable
{
    private const uint WmApp = 0x8000;
    private const uint WmTrayCallback = WmApp + 1;
    private const uint WmInvokeAction = WmApp + 2;
    private const uint WmEndSession = 0x0016;
    private const uint WmTimer = 0x0113;
    private const uint WmMouseMove = 0x0200;
    private const uint WmLButtonDown = 0x0201;
    private const uint WmLButtonUp = 0x0202;
    private const uint WmLButtonDblClk = 0x0203;
    private const uint WmRButtonDown = 0x0204;
    private const uint WmRButtonUp = 0x0205;
    private const uint WmMButtonDown = 0x0207;
    private const uint WmContextMenu = 0x007B;
    private const uint NinSelect = 0x0400;
    private const uint NinKeySelect = 0x0401;
    private const uint NinPopupOpen = 0x0406;

    private const uint SpiGetMouseHoverWidth = 0x0062;
    private const uint SpiGetMouseHoverHeight = 0x0064;
    private const uint SpiGetMouseHoverTime = 0x0066;

    private const uint NimAdd = 0x00000000;
    private const uint NimModify = 0x00000001;
    private const uint NimDelete = 0x00000002;
    private const uint NimSetVersion = 0x00000004;
    private const uint NotifyIconVersion4 = 4;

    private const uint NifMessage = 0x00000001;
    private const uint NifIcon = 0x00000002;
    private const uint NifTip = 0x00000004;

    private const nuint TimerIdHoverDwell = 1;
    private const nuint TimerIdCursorExitWatch = 2;
    private const uint HoverPollIntervalMs = 50;
    internal const long MinimumHoverDwellThresholdMs = 1000;
    internal const long MaximumHoverDwellThresholdMs = 10_000;
    private const uint DefaultHoverBoxPx = 4;
    private const uint MinimumHoverBoxPx = 2;
    private const uint MaximumHoverBoxPx = 24;

    private const uint ImageIcon = 1;
    private const uint LrDefaultColor = 0x00000000;
    private const uint LrLoadFromFile = 0x00000010;

    private const int SmCxSmIcon = 49;
    private const int SmCySmIcon = 50;
    private const uint TrayIconId = 1;
    private const nint ApplicationIconResourceId = 32512;

    private static readonly string s_windowClassName = "SandvisorTrayMessageWindow";
    private static readonly ConcurrentDictionary<nint, Win32TrayIcon> s_instances = new();
    private static int s_classRegistered;
    private static uint s_taskbarCreatedMessage;

    private readonly ConcurrentQueue<Action> _postedActions = new();
    private readonly HoverDwellTracker _hoverDwell = new();
    private Func<bool>? _shouldSuppressHover;
    private nint _hwnd;
    private nint _iconHandle;
    private string _tooltipText;
    private bool _iconAdded;
    private bool _waitForCursorExitBeforeHover;
    private bool _suppressNextLeftButtonUp;
    private long _lastDoubleClickTickMs;
    private long _lastLeftClickTickMs;
    private long _lastRightClickTickMs;
    private bool _disposed;

    public event Action? LeftClicked;

    public event Action<int, int, int, int>? LeftClickedWithAnchor;

    public event Action? LeftDoubleClicked;

    public event Action<int, int, int, int>? Hovered;

    public event Action<int, int>? RightClicked;

    public event Action? SessionEnding;

    public event Action? SystemResumed;

    internal nint WindowHandle => _hwnd;

    internal void SetHoverSuppression(Func<bool>? shouldSuppressHover)
    {
        _shouldSuppressHover = shouldSuppressHover;
    }

    internal void SuppressHoverUntilCursorExitsIcon()
    {
        if (_disposed || _hwnd == nint.Zero)
        {
            return;
        }

        CancelHoverDwell();
        _waitForCursorExitBeforeHover = true;
        _ = SetTimer(_hwnd, TimerIdCursorExitWatch, HoverPollIntervalMs, nint.Zero);
    }

    internal bool TryGetIconRect(out int left, out int top, out int right, out int bottom)
    {
        if (TryGetActualIconRect(out left, out top, out right, out bottom))
        {
            return true;
        }

        if (GetCursorPos(out Win32Point pt))
        {
            left = pt.X - 12;
            top = pt.Y - 12;
            right = pt.X + 12;
            bottom = pt.Y + 12;
            return true;
        }

        left = 0;
        top = 0;
        right = 0;
        bottom = 0;
        return false;
    }

    private bool TryGetActualIconRect(out int left, out int top, out int right, out int bottom)
    {
        if (!_disposed && _hwnd != nint.Zero && _iconAdded)
        {
            var identifier = new NotifyIconIdentifier
            {
                CbSize = (uint)Marshal.SizeOf<NotifyIconIdentifier>(),
                Hwnd = _hwnd,
                UId = TrayIconId,
            };

            if (ShellNotifyIconGetRect(in identifier, out Win32Rect rect) == 0
                && rect.Right > rect.Left
                && rect.Bottom > rect.Top)
            {
                left = rect.Left;
                top = rect.Top;
                right = rect.Right;
                bottom = rect.Bottom;
                return true;
            }
        }

        left = 0;
        top = 0;
        right = 0;
        bottom = 0;
        return false;
    }

    internal bool PostToTrayThread(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);

        nint hwnd = _hwnd;
        if (_disposed || hwnd == nint.Zero)
        {
            return false;
        }

        _postedActions.Enqueue(action);
        return PostMessageW(hwnd, WmInvokeAction, nuint.Zero, nint.Zero);
    }

    public Win32TrayIcon(string tooltipText, Func<Stream>? iconStreamFactory = null)
    {
        _tooltipText = string.IsNullOrWhiteSpace(tooltipText) ? "Sandvisor" : tooltipText;

        EnsureWindowClassRegistered();
        s_taskbarCreatedMessage = RegisterWindowMessageW("TaskbarCreated");

        nint hInstance = GetModuleHandleW(null);
        // Use a hidden unshown top-level window (parent = 0, not HWND_MESSAGE) so Windows
        // delivers top-level broadcast TaskbarCreated messages when Explorer restarts.
        _hwnd = CreateWindowExW(
            0,
            s_windowClassName,
            string.Empty,
            0,
            0,
            0,
            0,
            0,
            nint.Zero,
            nint.Zero,
            hInstance,
            nint.Zero);

        if (_hwnd == nint.Zero)
        {
            return;
        }

        _iconHandle = LoadTrayIcon(hInstance, iconStreamFactory);
        s_instances[_hwnd] = this;
        AddIcon();
    }

    public void UpdateTooltip(string tooltipText)
    {
        if (_disposed || _hwnd == nint.Zero)
        {
            return;
        }

        _tooltipText = string.IsNullOrWhiteSpace(tooltipText) ? "Sandvisor" : tooltipText;
        if (!_iconAdded)
        {
            return;
        }

        NotifyIconDataW data = BuildNotifyIconData(NifTip);
        _ = ShellNotifyIconW(NimModify, ref data);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _hoverDwell.Reset();
        _waitForCursorExitBeforeHover = false;

        if (_hwnd != nint.Zero)
        {
            _ = KillTimer(_hwnd, TimerIdHoverDwell);
            _ = KillTimer(_hwnd, TimerIdCursorExitWatch);

            if (_iconAdded)
            {
                NotifyIconDataW data = BuildNotifyIconData(0);
                _ = ShellNotifyIconW(NimDelete, ref data);
                _iconAdded = false;
            }

            s_instances.TryRemove(_hwnd, out _);
            _ = DestroyWindow(_hwnd);
            _hwnd = nint.Zero;
        }

        if (_iconHandle != nint.Zero)
        {
            _ = DestroyIcon(_iconHandle);
            _iconHandle = nint.Zero;
        }
    }

    internal static void TrySetForegroundWindow(nint hwnd)
    {
        if (hwnd != nint.Zero)
        {
            _ = SetForegroundWindow(hwnd);
        }
    }

    internal static HoverDwellPolicy QuerySystemHoverDwellPolicy()
    {
        uint hoverTimeMs = SystemParametersInfoW(SpiGetMouseHoverTime, 0, out uint rawTimeMs, 0)
            ? rawTimeMs
            : 0u;
        uint hoverWidthPx = SystemParametersInfoW(SpiGetMouseHoverWidth, 0, out uint rawWidthPx, 0)
            ? rawWidthPx
            : 0u;
        uint hoverHeightPx = SystemParametersInfoW(SpiGetMouseHoverHeight, 0, out uint rawHeightPx, 0)
            ? rawHeightPx
            : 0u;

        return HoverDwellPolicy.FromSystemParameters(hoverTimeMs, hoverWidthPx, hoverHeightPx);
    }

    private void AddIcon()
    {
        if (_disposed || _hwnd == nint.Zero)
        {
            return;
        }

        uint flags = NifMessage | NifTip;
        if (_iconHandle != nint.Zero)
        {
            flags |= NifIcon;
        }

        NotifyIconDataW data = BuildNotifyIconData(flags);
        _iconAdded = ShellNotifyIconW(NimAdd, ref data);
        if (_iconAdded)
        {
            // Opt into NOTIFYICON_VERSION_4 without NIF_SHOWTIP so Windows suppresses the duplicate
            // standard tooltip while keeping szTip available for accessibility and taskbar settings.
            NotifyIconDataW versionData = BuildNotifyIconData(0);
            versionData.TimeoutOrVersion = NotifyIconVersion4;
            _ = ShellNotifyIconW(NimSetVersion, ref versionData);
        }
    }

    private void BeginOrContinueHoverDwell()
    {
        if (_disposed || _hwnd == nint.Zero || _waitForCursorExitBeforeHover)
        {
            return;
        }

        if (_shouldSuppressHover?.Invoke() == true)
        {
            CancelHoverDwell();
            return;
        }

        if (!TryGetCursorOverTrayIcon(out _, out _, out _, out _, out int cursorX, out int cursorY))
        {
            CancelHoverDwell();
            return;
        }

        long now = Environment.TickCount64;
        if (_hoverDwell.IsArmed)
        {
            _hoverDwell.TrackPointer(cursorX, cursorY, now);
            return;
        }

        HoverDwellPolicy policy = QuerySystemHoverDwellPolicy();
        _hoverDwell.Arm(cursorX, cursorY, now, policy);
        _ = SetTimer(_hwnd, TimerIdHoverDwell, HoverPollIntervalMs, nint.Zero);
    }

    private void CancelHoverDwell()
    {
        if (_hoverDwell.IsArmed)
        {
            _hoverDwell.Reset();
            if (_hwnd != nint.Zero)
            {
                _ = KillTimer(_hwnd, TimerIdHoverDwell);
            }
        }
    }

    private void OnHoverDwellTimerTick()
    {
        if (_disposed || !_hoverDwell.IsArmed || _waitForCursorExitBeforeHover || _shouldSuppressHover?.Invoke() == true)
        {
            CancelHoverDwell();
            return;
        }

        if (!TryGetCursorOverTrayIcon(out int left, out int top, out int right, out int bottom, out int cursorX, out int cursorY))
        {
            CancelHoverDwell();
            return;
        }

        if (_hoverDwell.EvaluateTick(cursorX, cursorY, Environment.TickCount64))
        {
            CancelHoverDwell();
            Hovered?.Invoke(left, top, right, bottom);
        }
    }

    private void OnCursorExitWatchTick()
    {
        if (_disposed || !_waitForCursorExitBeforeHover)
        {
            if (_hwnd != nint.Zero)
            {
                _ = KillTimer(_hwnd, TimerIdCursorExitWatch);
            }

            return;
        }

        if (!TryGetCursorOverTrayIcon(out _, out _, out _, out _, out _, out _))
        {
            _waitForCursorExitBeforeHover = false;
            if (_hwnd != nint.Zero)
            {
                _ = KillTimer(_hwnd, TimerIdCursorExitWatch);
            }
        }
    }

    private bool TryGetCursorOverTrayIcon(
        out int left,
        out int top,
        out int right,
        out int bottom,
        out int cursorX,
        out int cursorY)
    {
        if (!TryGetActualIconRect(out left, out top, out right, out bottom) || !GetCursorPos(out Win32Point pt))
        {
            cursorX = 0;
            cursorY = 0;
            return false;
        }

        cursorX = pt.X;
        cursorY = pt.Y;
        return pt.X >= left
            && pt.X <= right
            && pt.Y >= top
            && pt.Y <= bottom;
    }

    private unsafe NotifyIconDataW BuildNotifyIconData(uint flags)
    {
        var data = new NotifyIconDataW
        {
            CbSize = (uint)sizeof(NotifyIconDataW),
            Hwnd = _hwnd,
            Id = TrayIconId,
            Flags = flags,
            CallbackMessage = WmTrayCallback,
            Icon = _iconHandle,
        };

        if ((flags & NifTip) != 0 && !string.IsNullOrEmpty(_tooltipText))
        {
            int copyLen = Math.Min(_tooltipText.Length, 127);
            for (int i = 0; i < copyLen; i++)
            {
                data.Tip[i] = _tooltipText[i];
            }

            data.Tip[copyLen] = '\0';
        }

        return data;
    }

    private static nint LoadTrayIcon(nint hInstance, Func<Stream>? iconStreamFactory)
    {
        int cx = GetSystemMetrics(SmCxSmIcon);
        int cy = GetSystemMetrics(SmCySmIcon);
        if (cx <= 0)
        {
            cx = 16;
        }

        if (cy <= 0)
        {
            cy = 16;
        }

        string? processFileName = Path.GetFileName(Environment.ProcessPath);
        if (string.Equals(processFileName, "Sandvisor.App.exe", StringComparison.OrdinalIgnoreCase))
        {
            nint fromExe = LoadImageByIdW(hInstance, ApplicationIconResourceId, ImageIcon, cx, cy, LrDefaultColor);
            if (fromExe != nint.Zero)
            {
                return fromExe;
            }
        }

        if (iconStreamFactory is not null)
        {
            string tempIconPath = Path.Combine(Path.GetTempPath(), $"sandvisor-tray-{Guid.NewGuid():N}.ico");
            try
            {
                using (Stream iconStream = iconStreamFactory())
                using (FileStream fileStream = File.Create(tempIconPath))
                {
                    iconStream.CopyTo(fileStream);
                }

                nint fromFile = LoadImageByPathW(nint.Zero, tempIconPath, ImageIcon, cx, cy, LrLoadFromFile);
                if (fromFile != nint.Zero)
                {
                    return fromFile;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
            }
            finally
            {
                try
                {
                    if (File.Exists(tempIconPath))
                    {
                        File.Delete(tempIconPath);
                    }
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }

        return LoadImageByIdW(hInstance, ApplicationIconResourceId, ImageIcon, cx, cy, LrDefaultColor);
    }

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
                    WndProc = &TrayWndProc,
                    Instance = GetModuleHandleW(null),
                    ClassName = classNamePtr,
                };
                _ = RegisterClassExW(in wc);
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint TrayWndProc(nint hwnd, uint msg, nuint wParam, nint lParam)
    {
        try
        {
            if (s_instances.TryGetValue(hwnd, out Win32TrayIcon? instance) && !instance._disposed)
            {
                if (msg == WmTrayCallback)
                {
                    uint mouseMsg = unchecked((uint)(lParam & 0xFFFF));
                    if (mouseMsg is WmMouseMove or NinPopupOpen)
                    {
                        instance.BeginOrContinueHoverDwell();
                        return nint.Zero;
                    }

                    if (mouseMsg is WmLButtonDown or WmRButtonDown or WmMButtonDown)
                    {
                        instance.CancelHoverDwell();
                        return nint.Zero;
                    }

                    if (mouseMsg == WmLButtonDblClk)
                    {
                        long now = Environment.TickCount64;
                        instance.SuppressHoverUntilCursorExitsIcon();
                        instance._suppressNextLeftButtonUp = true;
                        instance._lastDoubleClickTickMs = now;
                        instance._lastLeftClickTickMs = now;
                        instance.LeftDoubleClicked?.Invoke();
                        return nint.Zero;
                    }

                    if (mouseMsg is WmLButtonUp or NinKeySelect or NinSelect)
                    {
                        long now = Environment.TickCount64;
                        if (mouseMsg == WmLButtonUp && instance._suppressNextLeftButtonUp)
                        {
                            instance._suppressNextLeftButtonUp = false;
                            if (now - instance._lastDoubleClickTickMs < 600)
                            {
                                instance._lastLeftClickTickMs = now;
                                return nint.Zero;
                            }
                        }

                        if (mouseMsg == NinSelect && now - instance._lastLeftClickTickMs < 140)
                        {
                            return nint.Zero;
                        }

                        instance._suppressNextLeftButtonUp = false;
                        instance._lastLeftClickTickMs = now;
                        instance.CancelHoverDwell();
                        if (instance.TryGetIconRect(out int left, out int top, out int right, out int bottom))
                        {
                            instance.LeftClickedWithAnchor?.Invoke(left, top, right, bottom);
                        }

                        instance.LeftClicked?.Invoke();
                        return nint.Zero;
                    }

                    if (mouseMsg is WmRButtonUp or WmContextMenu)
                    {
                        long now = Environment.TickCount64;
                        if (now - instance._lastRightClickTickMs < 120)
                        {
                            return nint.Zero;
                        }

                        instance._lastRightClickTickMs = now;
                        instance.SuppressHoverUntilCursorExitsIcon();
                        if (GetCursorPos(out Win32Point cursor))
                        {
                            instance.RightClicked?.Invoke(cursor.X, cursor.Y);
                        }

                        return nint.Zero;
                    }
                }
                else if (msg == WmTimer)
                {
                    if (wParam == TimerIdHoverDwell)
                    {
                        instance.OnHoverDwellTimerTick();
                    }
                    else if (wParam == TimerIdCursorExitWatch)
                    {
                        instance.OnCursorExitWatchTick();
                    }

                    return nint.Zero;
                }
                else if (msg == WmInvokeAction)
                {
                    while (!instance._disposed && instance._postedActions.TryDequeue(out Action? action))
                    {
                        try
                        {
                            action();
                        }
                        catch (Exception ex) when (ex is not OutOfMemoryException)
                        {
                            AppDiagnostics.Error("Tray", "Unhandled exception in posted tray action.", ex);
                        }
                    }

                    return nint.Zero;
                }
                else if (msg == WmEndSession && wParam != nuint.Zero)
                {
                    instance.SessionEnding?.Invoke();
                    return nint.Zero;
                }
                else if (msg == 0x0218u && (uint)wParam == 0x0012u) // WM_POWERBROADCAST / PBT_APMRESUMEAUTOMATIC
                {
                    instance.SystemResumed?.Invoke();
                    return new nint(1);
                }
                else if (s_taskbarCreatedMessage != 0 && msg == s_taskbarCreatedMessage)
                {
                    instance.AddIcon();
                    return nint.Zero;
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Error("Tray", "Unhandled exception in Win32 tray icon WndProc.", ex);
        }

        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    internal readonly record struct HoverDwellPolicy(long ThresholdMs, int MaxDeltaX, int MaxDeltaY)
    {
        public static HoverDwellPolicy FromSystemParameters(
            uint systemHoverTimeMs,
            uint systemHoverWidthPx,
            uint systemHoverHeightPx)
        {
            long thresholdMs = Math.Clamp(
                (long)systemHoverTimeMs,
                MinimumHoverDwellThresholdMs,
                MaximumHoverDwellThresholdMs);

            int maxDeltaX = NormalizeHoverHalfExtent(systemHoverWidthPx);
            int maxDeltaY = NormalizeHoverHalfExtent(systemHoverHeightPx);
            return new HoverDwellPolicy(thresholdMs, maxDeltaX, maxDeltaY);
        }

        private static int NormalizeHoverHalfExtent(uint boxPx)
        {
            if (boxPx == 0)
            {
                return (int)(DefaultHoverBoxPx / 2);
            }

            int clampedBoxPx = (int)Math.Clamp(boxPx, MinimumHoverBoxPx, MaximumHoverBoxPx);
            return clampedBoxPx / 2;
        }
    }

    internal sealed class HoverDwellTracker
    {
        private bool _armed;
        private long _dwellStartedTickMs;
        private int _anchorCursorX;
        private int _anchorCursorY;
        private HoverDwellPolicy _policy;

        public bool IsArmed => _armed;

        public void Arm(int cursorX, int cursorY, long nowTickMs, HoverDwellPolicy policy)
        {
            _armed = true;
            _dwellStartedTickMs = nowTickMs;
            _anchorCursorX = cursorX;
            _anchorCursorY = cursorY;
            _policy = policy;
        }

        public void TrackPointer(int cursorX, int cursorY, long nowTickMs)
        {
            if (!_armed)
            {
                return;
            }

            _ = UpdateStationaryAnchor(cursorX, cursorY, nowTickMs);
        }

        public bool EvaluateTick(int cursorX, int cursorY, long nowTickMs)
        {
            if (!_armed)
            {
                return false;
            }

            if (UpdateStationaryAnchor(cursorX, cursorY, nowTickMs))
            {
                return false;
            }

            return nowTickMs - _dwellStartedTickMs >= _policy.ThresholdMs;
        }

        public void Reset()
        {
            _armed = false;
            _dwellStartedTickMs = 0;
            _anchorCursorX = 0;
            _anchorCursorY = 0;
            _policy = default;
        }

        private bool UpdateStationaryAnchor(int cursorX, int cursorY, long nowTickMs)
        {
            long deltaX = Math.Abs((long)cursorX - _anchorCursorX);
            long deltaY = Math.Abs((long)cursorY - _anchorCursorY);
            if (deltaX > _policy.MaxDeltaX || deltaY > _policy.MaxDeltaY)
            {
                _anchorCursorX = cursorX;
                _anchorCursorY = cursorY;
                _dwellStartedTickMs = nowTickMs;
                return true;
            }

            return false;
        }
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
    private struct NotifyIconIdentifier
    {
        public uint CbSize;
        public nint Hwnd;
        public uint UId;
        public Guid GuidItem;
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
    private unsafe struct NotifyIconDataW
    {
        public uint CbSize;
        public nint Hwnd;
        public uint Id;
        public uint Flags;
        public uint CallbackMessage;
        public nint Icon;
        public fixed char Tip[128];
        public uint State;
        public uint StateMask;
        public fixed char Info[256];
        public uint TimeoutOrVersion;
        public fixed char InfoTitle[64];
        public uint InfoFlags;
        public Guid GuidItem;
        public nint BalloonIcon;
    }

    [LibraryImport("shell32.dll", EntryPoint = "Shell_NotifyIconW")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ShellNotifyIconW(uint dwMessage, ref NotifyIconDataW lpData);

    [LibraryImport("shell32.dll", EntryPoint = "Shell_NotifyIconGetRect")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int ShellNotifyIconGetRect(in NotifyIconIdentifier identifier, out Win32Rect iconLocation);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nuint SetTimer(nint hWnd, nuint nIDEvent, uint uElapse, nint lpTimerFunc);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool KillTimer(nint hWnd, nuint uIDEvent);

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

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint RegisterWindowMessageW(string lpString);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetCursorPos(out Win32Point lpPoint);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool PostMessageW(nint hWnd, uint msg, nuint wParam, nint lParam);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetForegroundWindow(nint hWnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetSystemMetrics(int nIndex);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SystemParametersInfoW(
        uint uiAction,
        uint uiParam,
        out uint pvParam,
        uint fWinIni);

    [LibraryImport("user32.dll", EntryPoint = "LoadImageW")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint LoadImageByIdW(nint hInst, nint name, uint type, int cx, int cy, uint fuLoad);

    [LibraryImport("user32.dll", EntryPoint = "LoadImageW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint LoadImageByPathW(nint hInst, string name, uint type, int cx, int cy, uint fuLoad);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyIcon(nint hIcon);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetModuleHandleW(string? lpModuleName);
}
