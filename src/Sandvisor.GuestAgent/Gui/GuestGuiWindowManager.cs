using System.Diagnostics;
using System.Runtime.InteropServices;
using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Services;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Graphics.Dwm;
using Windows.Win32.System.StationsAndDesktops;
using Windows.Win32.UI.HiDpi;
using Windows.Win32.UI.WindowsAndMessaging;

namespace Sandvisor.GuestAgent.Gui;

internal static unsafe class GuestGuiWindowManager
{
    private const uint WsExToolWindow = 0x00000080u;
    private const uint WsExNoActivate = 0x08000000u;
    private const uint WsPopup = 0x80000000u;
    private const uint WsCaption = 0x00C00000u;
    private const uint DesktopReadObjects = 0x0001u;
    private const uint UoiName = 2u;
    private const uint WmClose = 0x0010u;
    private const uint AsfwAny = 0xFFFFFFFFu;
    private const uint SmtoAbortIfHung = 0x0002u;

    private static readonly HashSet<string> s_strictPopupClassNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "#32768",
        "ComboLBox",
        "Xaml_WindowedPopupClass",
        "DropDown",
        "MozillaDropShadowWindowClass",
    };

    private static readonly HashSet<string> s_ignoredNoiseClasses = new(StringComparer.OrdinalIgnoreCase)
    {
        "Progman",
        "WorkerW",
        "Shell_TrayWnd",
        "Shell_SecondaryTrayWnd",
        "DummyDWMListenerWindow",
        "EdgeUiInputTopWndClass",
        "Shell_InputSwitchTopLevelWindow",
        "NativeHWNDHost",
        "RAIL_TRAYICON",
        "IME",
        "MSCTFIME UI",
        "CicLoaderWndClass",
        "SysShadow",
        "ForegroundStaging",
        "TsWindow_GeneralWindowClass",
        "StartAndCortanaFocusHoldingTank",
        "XamlExplorerHostIslandWindow",
    };

    private const string RemoteAppMarkerTitle = "RemoteApp Marker Window";

    internal static bool IsIgnoredNonAppWindow(string? processName, string? className, string? title = null)
    {
        if (GuestInteractiveWindowMonitor.IsIgnoredShellProcessName(processName))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(className) && s_ignoredNoiseClasses.Contains(className))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(title)
            && string.Equals(title.Trim(), RemoteAppMarkerTitle, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    private static bool IsChromiumWidgetClass(string className)
    {
        return className.Equals("Chrome_WidgetWin_1", StringComparison.OrdinalIgnoreCase)
            || className.Equals("Chrome_WidgetWin_2", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsChromiumPopupWindow(nint hwnd, string title)
    {
        var nativeHwnd = new HWND(hwnd);
        uint exStyle = unchecked((uint)PInvoke.GetWindowLong(nativeHwnd, WINDOW_LONG_PTR_INDEX.GWL_EXSTYLE));
        if ((exStyle & (WsExNoActivate | WsExToolWindow)) != 0)
        {
            return true;
        }

        uint style = unchecked((uint)PInvoke.GetWindowLong(nativeHwnd, WINDOW_LONG_PTR_INDEX.GWL_STYLE));
        return (style & WsPopup) != 0 && (style & WsCaption) == 0 && string.IsNullOrEmpty(title);
    }

    public static bool EnsurePerMonitorV2DpiAwareness()
    {
        return PInvoke.SetProcessDpiAwarenessContext(
            DPI_AWARENESS_CONTEXT.DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }

    public static bool CheckInputDesktopIsDefault(out string desktopName)
    {
        desktopName = "Unknown";
        HDESK hDesk = PInvoke.OpenInputDesktop(0, false, (DESKTOP_ACCESS_FLAGS)DesktopReadObjects);
        if (hDesk.IsNull)
        {
            return false;
        }

        try
        {
            char* nameBuf = stackalloc char[128];
            uint needed = 0;
            if (PInvoke.GetUserObjectInformation(
                new HANDLE(hDesk.Value),
                USER_OBJECT_INFORMATION_INDEX.UOI_NAME,
                nameBuf,
                128u * sizeof(char),
                &needed))
            {
                desktopName = new string(nameBuf);
                return desktopName.Equals("Default", StringComparison.OrdinalIgnoreCase);
            }

            return false;
        }
        finally
        {
            _ = PInvoke.CloseDesktop(hDesk);
        }
    }

    public static GuiRect GetVirtualScreenRect()
    {
        int x = PInvoke.GetSystemMetrics(SYSTEM_METRICS_INDEX.SM_XVIRTUALSCREEN);
        int y = PInvoke.GetSystemMetrics(SYSTEM_METRICS_INDEX.SM_YVIRTUALSCREEN);
        int width = PInvoke.GetSystemMetrics(SYSTEM_METRICS_INDEX.SM_CXVIRTUALSCREEN);
        int height = PInvoke.GetSystemMetrics(SYSTEM_METRICS_INDEX.SM_CYVIRTUALSCREEN);

        if (width <= 0 || height <= 0)
        {
            x = 0;
            y = 0;
            width = Math.Max(1, PInvoke.GetSystemMetrics(SYSTEM_METRICS_INDEX.SM_CXSCREEN));
            height = Math.Max(1, PInvoke.GetSystemMetrics(SYSTEM_METRICS_INDEX.SM_CYSCREEN));
        }

        return new GuiRect(x, y, width, height);
    }

    public static double GetDpiScale(nint hwnd = 0)
    {
        uint dpi = hwnd != nint.Zero
            ? PInvoke.GetDpiForWindow(new HWND(hwnd))
            : PInvoke.GetDpiForSystem();
        if (dpi == 0)
        {
            dpi = 96;
        }

        return Math.Round(dpi / 96.0, 2);
    }

    public static GuiRect GetWindowBounds(nint hwnd)
    {
        var nativeHwnd = new HWND(hwnd);
        RECT dwmRect = default;
        HRESULT hr = PInvoke.DwmGetWindowAttribute(
            nativeHwnd,
            DWMWINDOWATTRIBUTE.DWMWA_EXTENDED_FRAME_BOUNDS,
            &dwmRect,
            (uint)sizeof(RECT));

        if (hr.Succeeded && dwmRect.right > dwmRect.left && dwmRect.bottom > dwmRect.top)
        {
            return new GuiRect(
                dwmRect.left,
                dwmRect.top,
                dwmRect.right - dwmRect.left,
                dwmRect.bottom - dwmRect.top);
        }

        if (PInvoke.GetWindowRect(nativeHwnd, out RECT winRect))
        {
            return new GuiRect(
                winRect.left,
                winRect.top,
                Math.Max(0, winRect.right - winRect.left),
                Math.Max(0, winRect.bottom - winRect.top));
        }

        return new GuiRect(0, 0, 0, 0);
    }

    public static bool IsWindowCloaked(nint hwnd)
    {
        uint cloaked = 0;
        HRESULT hr = PInvoke.DwmGetWindowAttribute(
            new HWND(hwnd),
            DWMWINDOWATTRIBUTE.DWMWA_CLOAKED,
            &cloaked,
            sizeof(uint));
        return hr.Succeeded && cloaked != 0;
    }

    public static bool IsValidWindow(nint hwnd)
    {
        return hwnd != nint.Zero && PInvoke.IsWindow(new HWND(hwnd));
    }

    public static bool IsHungWindow(nint hwnd)
    {
        return hwnd != nint.Zero && PInvoke.IsHungAppWindow(new HWND(hwnd));
    }

    public static string GetWindowTitle(nint hwnd)
    {
        var nativeHwnd = new HWND(hwnd);
        int length = PInvoke.GetWindowTextLength(nativeHwnd);
        if (length <= 0)
        {
            return string.Empty;
        }

        int cap = Math.Min(length, 512);
        char[] buffer = new char[cap + 1];
        fixed (char* ptr = buffer)
        {
            int written = PInvoke.GetWindowText(nativeHwnd, new PWSTR(ptr), buffer.Length);
            return written > 0 ? new string(buffer, 0, written) : string.Empty;
        }
    }

    public static string GetWindowClassName(nint hwnd)
    {
        char* buffer = stackalloc char[256];
        int written = PInvoke.GetClassName(new HWND(hwnd), new PWSTR(buffer), 256);
        return written > 0 ? new string(buffer, 0, written) : string.Empty;
    }

    public static int GetWindowPid(nint hwnd)
    {
        uint pid = 0;
        _ = PInvoke.GetWindowThreadProcessId(new HWND(hwnd), &pid);
        return (int)pid;
    }

    public static IReadOnlyList<GuiWindowInfo> EnumerateWindows(bool includeAll)
    {
        var results = new List<GuiWindowInfo>();
        var pidNameCache = new Dictionary<int, string>();
        nint foreground = (nint)PInvoke.GetForegroundWindow().Value;
        int selfPid = Environment.ProcessId;
        int zIndex = 0;

        GCHandle stateHandle = GCHandle.Alloc((results, pidNameCache, foreground, selfPid, includeAll, new int[1]));
        try
        {
            _ = PInvoke.EnumWindows(&EnumWindowsCallback, new LPARAM(GCHandle.ToIntPtr(stateHandle)));
        }
        finally
        {
            stateHandle.Free();
        }

        _ = zIndex;
        return results;
    }

    public static GuiWindowInfo? GetForegroundWindowInfo()
    {
        nint fg = (nint)PInvoke.GetForegroundWindow().Value;
        if (fg == nint.Zero || !PInvoke.IsWindow(new HWND(fg)))
        {
            return null;
        }

        var nativeFg = new HWND(fg);
        int pid = GetWindowPid(fg);
        if (pid == Environment.ProcessId)
        {
            return null;
        }

        bool isMinimized = PInvoke.IsIconic(nativeFg);
        if (!PInvoke.IsWindowVisible(nativeFg) && !isMinimized)
        {
            return null;
        }

        if (!isMinimized)
        {
            if (IsWindowCloaked(fg))
            {
                return null;
            }

            GuiRect fgBounds = GetWindowBounds(fg);
            if (fgBounds.Width <= 0 || fgBounds.Height <= 0)
            {
                return null;
            }
        }

        var pidCache = new Dictionary<int, string>();
        string className = GetWindowClassName(fg);
        string processName = ResolveProcessName(pid, pidCache);
        string title = GetWindowTitle(fg);
        if (IsIgnoredNonAppWindow(processName, className, title))
        {
            return null;
        }

        return BuildWindowInfo(
            fg,
            fg,
            0,
            pidCache,
            pid,
            processName,
            title,
            className,
            knownMinimized: isMinimized);
    }

    public static bool IsRawForegroundIgnoredShellOrRailMarker()
    {
        nint fg = (nint)PInvoke.GetForegroundWindow().Value;
        if (fg == nint.Zero || !PInvoke.IsWindow(new HWND(fg)))
        {
            return true;
        }

        var nativeFg = new HWND(fg);
        int pid = GetWindowPid(fg);
        if (pid == Environment.ProcessId)
        {
            return true;
        }

        bool isMinimized = PInvoke.IsIconic(nativeFg);
        if (!PInvoke.IsWindowVisible(nativeFg) && !isMinimized)
        {
            return true;
        }

        if (!isMinimized)
        {
            if (IsWindowCloaked(fg))
            {
                return true;
            }

            GuiRect fgBounds = GetWindowBounds(fg);
            if (fgBounds.Width <= 0 || fgBounds.Height <= 0)
            {
                return true;
            }
        }

        var pidCache = new Dictionary<int, string>();
        string className = GetWindowClassName(fg);
        string processName = ResolveProcessName(pid, pidCache);
        string title = GetWindowTitle(fg);
        return IsIgnoredNonAppWindow(processName, className, title);
    }

    public static nint ResolveTopmostVisibleAppWindowHandle()
    {
        IReadOnlyList<GuiWindowInfo> visible = EnumerateWindows(includeAll: false);
        for (int i = 0; i < visible.Count; i++)
        {
            if (!visible[i].Minimized && visible[i].Hwnd != 0)
            {
                return (nint)visible[i].Hwnd;
            }
        }

        return visible.Count > 0 && visible[0].Hwnd != 0 ? (nint)visible[0].Hwnd : nint.Zero;
    }

    public static IReadOnlyList<GuiWindowInfo> FindOwnedAndSamePidPopups(nint mainHwnd)
    {
        if (mainHwnd == nint.Zero || !PInvoke.IsWindow(new HWND(mainHwnd)))
        {
            return [];
        }

        int mainPid = GetWindowPid(mainHwnd);
        IReadOnlyList<GuiWindowInfo> all = EnumerateWindows(includeAll: true);
        int mainZ = int.MaxValue;
        for (int i = 0; i < all.Count; i++)
        {
            if (all[i].Hwnd == mainHwnd.ToInt64())
            {
                mainZ = all[i].ZIndex;
                break;
            }
        }

        var popups = new List<GuiWindowInfo>();
        for (int i = 0; i < all.Count; i++)
        {
            GuiWindowInfo candidate = all[i];
            if (candidate.Hwnd == mainHwnd.ToInt64() || candidate.Minimized)
            {
                continue;
            }

            if (candidate.Rect.Width <= 0 || candidate.Rect.Height <= 0)
            {
                continue;
            }

            bool isOwned = candidate.OwnerHwnd == mainHwnd.ToInt64();
            bool isPopupClass = s_strictPopupClassNames.Contains(candidate.ClassName)
                || (IsChromiumWidgetClass(candidate.ClassName) && IsChromiumPopupWindow((nint)candidate.Hwnd, candidate.Title));
            bool isAboveSamePid = candidate.Pid == mainPid && candidate.ZIndex < mainZ;

            if (isOwned || (isAboveSamePid && (isPopupClass || candidate.ClassName.Equals("#32770", StringComparison.OrdinalIgnoreCase))))
            {
                popups.Add(candidate);
            }
            else if (candidate.ClassName.Equals("#32768", StringComparison.OrdinalIgnoreCase) && candidate.ZIndex < mainZ)
            {
                // Win32 system context menus sometimes belong to an auxiliary thread/process above the window.
                popups.Add(candidate);
            }
        }

        return popups;
    }

    public static bool TryBringWindowToForeground(nint hwnd)
    {
        if (hwnd == nint.Zero || !PInvoke.IsWindow(new HWND(hwnd)))
        {
            return false;
        }

        var nativeHwnd = new HWND(hwnd);

        // Non-activatable popup/menu windows (e.g., #32768, ComboLBox, Xaml_WindowedPopupClass, WS_EX_NOACTIVATE,
        // or owned/tool Chromium popup menus) cannot become GetForegroundWindow() and calling SetForegroundWindow on
        // them can dismiss the popup. Top-level Chrome_WidgetWin_1/2 windows must still take normal foreground focus.
        uint exStyle = unchecked((uint)PInvoke.GetWindowLong(nativeHwnd, WINDOW_LONG_PTR_INDEX.GWL_EXSTYLE));
        nint owner = (nint)PInvoke.GetWindow(nativeHwnd, GET_WINDOW_CMD.GW_OWNER).Value;
        string className = GetWindowClassName(hwnd);
        bool isNonActivatablePopup = (exStyle & WsExNoActivate) != 0
            || s_strictPopupClassNames.Contains(className)
            || (IsChromiumWidgetClass(className) && ((exStyle & WsExToolWindow) != 0 || owner != nint.Zero));
        if (isNonActivatablePopup)
        {
            nint currentFg = (nint)PInvoke.GetForegroundWindow().Value;
            if (currentFg != nint.Zero)
            {
                if (currentFg == hwnd || currentFg == owner || GetWindowPid(currentFg) == GetWindowPid(hwnd))
                {
                    return true;
                }
            }

            if (owner != nint.Zero && PInvoke.IsWindow(new HWND(owner)))
            {
                return TryBringWindowToForeground(owner);
            }

            return PInvoke.IsWindowVisible(nativeHwnd);
        }

        if (PInvoke.IsIconic(nativeHwnd))
        {
            _ = PInvoke.ShowWindowAsync(nativeHwnd, SHOW_WINDOW_CMD.SW_RESTORE);
        }

        if ((nint)PInvoke.GetForegroundWindow().Value == hwnd)
        {
            return true;
        }

        _ = PInvoke.AllowSetForegroundWindow(AsfwAny);
        _ = PInvoke.SetForegroundWindow(nativeHwnd);
        if ((nint)PInvoke.GetForegroundWindow().Value == hwnd)
        {
            return true;
        }

        HWND currentFgHwnd = PInvoke.GetForegroundWindow();
        bool currentFgHung = !currentFgHwnd.IsNull && PInvoke.IsHungAppWindow(currentFgHwnd);
        uint currentFgThread = currentFgHwnd.IsNull || currentFgHung
            ? 0
            : PInvoke.GetWindowThreadProcessId(currentFgHwnd, null);
        bool targetHung = PInvoke.IsHungAppWindow(nativeHwnd);
        uint targetThread = targetHung
            ? 0
            : PInvoke.GetWindowThreadProcessId(nativeHwnd, null);
        uint thisThread = PInvoke.GetCurrentThreadId();

        bool attachedFg = false;
        bool attachedTarget = false;
        try
        {
            if (currentFgThread != 0 && currentFgThread != thisThread)
            {
                attachedFg = PInvoke.AttachThreadInput(thisThread, currentFgThread, true);
            }

            if (targetThread != 0 && targetThread != thisThread && targetThread != currentFgThread)
            {
                attachedTarget = PInvoke.AttachThreadInput(thisThread, targetThread, true);
            }

            _ = PInvoke.SetForegroundWindow(nativeHwnd);
            _ = PInvoke.SetWindowPos(
                nativeHwnd,
                new HWND((void*)0),
                0,
                0,
                0,
                0,
                SET_WINDOW_POS_FLAGS.SWP_NOMOVE | SET_WINDOW_POS_FLAGS.SWP_NOSIZE);
        }
        finally
        {
            if (attachedTarget)
            {
                _ = PInvoke.AttachThreadInput(thisThread, targetThread, false);
            }

            if (attachedFg)
            {
                _ = PInvoke.AttachThreadInput(thisThread, currentFgThread, false);
            }
        }

        // Wait briefly for DWM/window thread to complete foreground activation.
        for (int attempt = 0; attempt < 5; attempt++)
        {
            if ((nint)PInvoke.GetForegroundWindow().Value == hwnd)
            {
                return true;
            }

            Thread.Sleep(25);
        }

        return (nint)PInvoke.GetForegroundWindow().Value == hwnd;
    }

    public static (bool Success, string? ErrorCode, string? ErrorMessage) ExecuteWindowOperation(
        GuiCommandRequest request)
    {
        if (request.Hwnd is null || request.Hwnd.Value == 0)
        {
            return (false, IpcErrorCodes.InvalidArgument, "Option '--hwnd' is required for window operations.");
        }

        nint hwnd = (nint)request.Hwnd.Value;
        var nativeHwnd = new HWND(hwnd);
        if (!PInvoke.IsWindow(nativeHwnd))
        {
            return (false, IpcErrorCodes.NotFound, $"Window handle 0x{request.Hwnd.Value:X} does not exist.");
        }

        string op = request.WindowOperation?.Trim().ToLowerInvariant() ?? string.Empty;
        switch (op)
        {
            case GuiWindowOperations.Focus:
            {
                bool focused = TryBringWindowToForeground(hwnd);
                return focused
                    ? (true, null, null)
                    : (false, IpcErrorCodes.FocusFailed, $"Could not bring window 0x{request.Hwnd.Value:X} to foreground.");
            }
            case GuiWindowOperations.Minimize:
                _ = PInvoke.ShowWindowAsync(nativeHwnd, SHOW_WINDOW_CMD.SW_MINIMIZE);
                return (true, null, null);
            case GuiWindowOperations.Maximize:
                _ = PInvoke.ShowWindowAsync(nativeHwnd, SHOW_WINDOW_CMD.SW_MAXIMIZE);
                return (true, null, null);
            case GuiWindowOperations.Restore:
                _ = PInvoke.ShowWindowAsync(nativeHwnd, SHOW_WINDOW_CMD.SW_RESTORE);
                return (true, null, null);
            case GuiWindowOperations.Close:
            {
                if (!PInvoke.PostMessage(nativeHwnd, WmClose, default, default))
                {
                    int err = Marshal.GetLastPInvokeError();
                    string code = err == 5 ? IpcErrorCodes.AccessDenied : IpcErrorCodes.PreconditionFailed;
                    return (false, code, $"Failed to post WM_CLOSE to window 0x{request.Hwnd.Value:X} (Win32 error {err}).");
                }

                return (true, null, null);
            }
            case GuiWindowOperations.Move:
            {
                if (request.X is null || request.Y is null)
                {
                    return (false, IpcErrorCodes.InvalidArgument, "Window 'move' requires '--x' and '--y'.");
                }

                if (PInvoke.IsIconic(nativeHwnd))
                {
                    _ = PInvoke.ShowWindowAsync(nativeHwnd, SHOW_WINDOW_CMD.SW_RESTORE);
                }

                bool moved = PInvoke.SetWindowPos(
                    nativeHwnd,
                    default,
                    request.X.Value,
                    request.Y.Value,
                    0,
                    0,
                    SET_WINDOW_POS_FLAGS.SWP_NOSIZE | SET_WINDOW_POS_FLAGS.SWP_NOZORDER | SET_WINDOW_POS_FLAGS.SWP_NOACTIVATE);
                return moved
                    ? (true, null, null)
                    : (false, IpcErrorCodes.PreconditionFailed, $"Failed to move window 0x{request.Hwnd.Value:X}.");
            }
            case GuiWindowOperations.Resize:
            {
                if (request.Width is null || request.Height is null || request.Width.Value <= 0 || request.Height.Value <= 0)
                {
                    return (false, IpcErrorCodes.InvalidArgument, "Window 'resize' requires positive '--width' and '--height'.");
                }

                if (PInvoke.IsIconic(nativeHwnd))
                {
                    _ = PInvoke.ShowWindowAsync(nativeHwnd, SHOW_WINDOW_CMD.SW_RESTORE);
                }

                int targetX = request.X ?? 0;
                int targetY = request.Y ?? 0;
                if (request.X is null || request.Y is null)
                {
                    if (PInvoke.GetWindowRect(nativeHwnd, out RECT rawRect))
                    {
                        targetX = request.X ?? rawRect.left;
                        targetY = request.Y ?? rawRect.top;
                    }
                }
                SET_WINDOW_POS_FLAGS flags = SET_WINDOW_POS_FLAGS.SWP_NOZORDER | SET_WINDOW_POS_FLAGS.SWP_NOACTIVATE;
                if (request.X is null && request.Y is null)
                {
                    flags |= SET_WINDOW_POS_FLAGS.SWP_NOMOVE;
                }

                bool resized = PInvoke.SetWindowPos(
                    nativeHwnd,
                    default,
                    targetX,
                    targetY,
                    request.Width.Value,
                    request.Height.Value,
                    flags);
                return resized
                    ? (true, null, null)
                    : (false, IpcErrorCodes.PreconditionFailed, $"Failed to resize window 0x{request.Hwnd.Value:X}.");
            }
            default:
                return (false, IpcErrorCodes.InvalidArgument, $"Unsupported window operation '{request.WindowOperation}'.");
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvStdcall)])]
    private static BOOL EnumWindowsCallback(HWND hwnd, LPARAM lParam)
    {
        GCHandle handle = GCHandle.FromIntPtr(lParam.Value);
        if (handle.Target is not (List<GuiWindowInfo> results, Dictionary<int, string> pidCache, nint foreground, int selfPid, bool includeAll, int[] counter))
        {
            return false;
        }

        if (!PInvoke.IsWindowVisible(hwnd))
        {
            return true;
        }

        nint hwndInt = (nint)hwnd.Value;
        int pid = GetWindowPid(hwndInt);
        if (pid == selfPid)
        {
            return true;
        }

        bool isMinimized = PInvoke.IsIconic(hwnd);
        if (!isMinimized && IsWindowCloaked(hwndInt))
        {
            return true;
        }

        string className = GetWindowClassName(hwndInt);
        string processName = ResolveProcessName(pid, pidCache);
        string title = GetWindowTitle(hwndInt);
        if (IsIgnoredNonAppWindow(processName, className, title))
        {
            return true;
        }

        GuiRect rect = GetWindowBounds(hwndInt);
        uint exStyle = unchecked((uint)PInvoke.GetWindowLong(hwnd, WINDOW_LONG_PTR_INDEX.GWL_EXSTYLE));

        if (!includeAll)
        {
            bool isDialog = className.Equals("#32770", StringComparison.OrdinalIgnoreCase);
            if (!isMinimized && (rect.Width < 30 || rect.Height < 20) && !isDialog)
            {
                return true;
            }

            if ((exStyle & WsExToolWindow) != 0 && (exStyle & WsExNoActivate) != 0 && !isDialog)
            {
                return true;
            }

            bool isKnownPopup = s_strictPopupClassNames.Contains(className)
                || (IsChromiumWidgetClass(className) && IsChromiumPopupWindow(hwndInt, title));
            if (string.IsNullOrWhiteSpace(title) && !isDialog && !isKnownPopup)
            {
                return true;
            }
        }

        int z = counter[0]++;
        results.Add(BuildWindowInfo(hwndInt, foreground, z, pidCache, pid, processName, title, className, rect, isMinimized));
        return true;
    }

    private static GuiWindowInfo BuildWindowInfo(
        nint hwnd,
        nint foreground,
        int zIndex,
        Dictionary<int, string> pidCache,
        int? knownPid = null,
        string? knownProcessName = null,
        string? knownTitle = null,
        string? knownClassName = null,
        GuiRect? knownRect = null,
        bool? knownMinimized = null)
    {
        int pid = knownPid ?? GetWindowPid(hwnd);
        string processName = knownProcessName ?? ResolveProcessName(pid, pidCache);
        string title = knownTitle ?? GetWindowTitle(hwnd);
        string className = knownClassName ?? GetWindowClassName(hwnd);
        GuiRect rect = knownRect ?? GetWindowBounds(hwnd);
        bool minimized = knownMinimized ?? PInvoke.IsIconic(new HWND(hwnd));
        HWND owner = PInvoke.GetWindow(new HWND(hwnd), GET_WINDOW_CMD.GW_OWNER);

        return new GuiWindowInfo(
            Hwnd: hwnd.ToInt64(),
            Pid: pid,
            ProcessName: processName,
            Title: title.Length > 256 ? title[..256] : title,
            ClassName: className,
            Rect: rect,
            Minimized: minimized,
            Foreground: hwnd == foreground,
            ZIndex: zIndex,
            OwnerHwnd: ((nint)owner.Value).ToInt64());
    }

    private static string ResolveProcessName(int pid, Dictionary<int, string> cache)
    {
        if (pid <= 0)
        {
            return string.Empty;
        }

        if (cache.TryGetValue(pid, out string? cached))
        {
            return cached;
        }

        string name = TryResolveProcessFileNameLimited(pid) ?? string.Empty;
        if (name.Length == 0)
        {
            try
            {
                using Process proc = Process.GetProcessById(pid);
                name = proc.ProcessName + ".exe";
            }
            catch (ArgumentException)
            {
            }
            catch (InvalidOperationException)
            {
            }
            catch (System.ComponentModel.Win32Exception)
            {
            }
        }

        cache[pid] = name;
        return name;
    }

    private static string? TryResolveProcessFileNameLimited(int pid)
    {
        using Sandvisor.Core.Interop.SafeKernelHandle procHandle = GuestSystemNative.OpenProcess(
            GuestSystemNative.ProcessQueryLimitedInformation,
            inheritHandle: false,
            (uint)pid);
        if (procHandle.IsInvalid)
        {
            return null;
        }

        char* buffer = stackalloc char[512];
        uint size = 512;
        if (!GuestSystemNative.QueryFullProcessImageNameW(procHandle, 0u, buffer, ref size) || size == 0)
        {
            return null;
        }

        string fullPath = new(buffer, 0, (int)size);
        string fileName = Path.GetFileName(fullPath);
        return string.IsNullOrWhiteSpace(fileName) ? null : fileName;
    }
}
