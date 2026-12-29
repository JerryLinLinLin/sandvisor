using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Enumerates visible (including minimized-to-taskbar) top-level user application windows inside
/// the guest interactive session so ephemeral and persistent sandboxes stay alive for shell-handed
/// Explorer folder windows (<c>CabinetWClass</c>), MSIX/UWP/DCOM-activated apps (Notepad, Photos,
/// Edge), UAC prompts, "Open With" dialogs, and secondary apps launched from inside the sandbox.
/// </summary>
internal static partial class GuestInteractiveWindowMonitor
{
    private const uint WsExToolWindow = 0x00000080u;
    private const uint WsExNoActivate = 0x08000000u;
    private const int GwlExStyle = -20;
    private const uint DwmwaCloaked = 14u;
    private const uint ProcessQueryLimitedInformation = 0x1000u;
    private const int MinVisibleWindowWidth = 60;
    private const int MinVisibleWindowHeight = 40;

    private static readonly string? s_currentProcessFileName = ResolveCurrentProcessFileName();

    private static readonly HashSet<string> s_ignoredShellProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "SearchHost.exe",
        "SearchApp.exe",
        "StartMenuExperienceHost.exe",
        "ShellExperienceHost.exe",
        "ShellHost.exe",
        "ShellAppRuntime.exe",
        "LockApp.exe",
        "TextInputHost.exe",
        "Widgets.exe",
        "rdpclip.exe",
        "rdpshell.exe",
        "rdpinit.exe",
        "rdptray.exe",
        "tzsync.exe",
        "dwm.exe",
        "sihost.exe",
        "ctfmon.exe",
    };

    private static string? ResolveCurrentProcessFileName()
    {
        string? processPath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(processPath))
        {
            return null;
        }

        string fileName = Path.GetFileName(processPath);
        return string.IsNullOrWhiteSpace(fileName) ? null : fileName;
    }

    internal static bool IsIgnoredShellProcessName(string? processFileName) =>
        !string.IsNullOrWhiteSpace(processFileName)
        && (s_ignoredShellProcesses.Contains(processFileName)
            || (!string.IsNullOrWhiteSpace(s_currentProcessFileName)
                && string.Equals(processFileName, s_currentProcessFileName, StringComparison.OrdinalIgnoreCase)));

    private static readonly HashSet<string> s_ignoredShellWindowClasses = new(StringComparer.OrdinalIgnoreCase)
    {
        "Progman",
        "WorkerW",
        "Shell_TrayWnd",
        "Shell_SecondaryTrayWnd",
        "NotifyIconOverflowWindow",
        "TopLevelWindowForOverflowXamlIsland",
        "XamlExplorerHostIslandWindow",
        "ApplicationManager_DesktopShellWindow",
        "ForegroundStaging",
        "TaskListThumbnailWnd",
        "DummyDWMListenerWindow",
        "EdgeUiInputTopWndClass",
        "Shell_InputSwitchTopLevelWindow",
        "NativeHWNDHost",
        "RAIL_TRAYICON",
        "IME",
        "MSCTFIME UI",
        "CicLoaderWndClass",
        "MsoSplash",
        "tooltips_class32",
        "SysShadow",
        "Xaml_WindowedPopupClass",
    };

    private static readonly HashSet<string> s_ignoredShellTitles = new(StringComparer.OrdinalIgnoreCase)
    {
        "Program Manager",
        "Rdptray",
        "Default IME",
        "MSCTFIME UI",
        "Windows Input Experience",
        "Windows Shell Experience Host",
        "Start",
        "Search",
    };

    private static readonly HashSet<string>.AlternateLookup<ReadOnlySpan<char>> s_ignoredShellWindowClassesLookup =
        s_ignoredShellWindowClasses.GetAlternateLookup<ReadOnlySpan<char>>();

    private static readonly HashSet<string>.AlternateLookup<ReadOnlySpan<char>> s_ignoredShellTitlesLookup =
        s_ignoredShellTitles.GetAlternateLookup<ReadOnlySpan<char>>();

    private static readonly int s_currentProcessId = Environment.ProcessId;

    [ThreadStatic]
    private static Dictionary<uint, string?>? t_pidFileNameCache;

    public static unsafe int CountActiveUserWindows()
    {
        Dictionary<uint, string?> pidCache = t_pidFileNameCache ??= new Dictionary<uint, string?>();
        pidCache.Clear();

        int count = 0;
        try
        {
            _ = EnumWindows(&OnEnumWindow, (nint)(&count));
            return count;
        }
        finally
        {
            pidCache.Clear();
        }
    }

    internal static bool EvaluateUserApplicationWindow(
        string? className,
        string? title,
        string? processFileName,
        uint exStyle,
        bool isVisible,
        bool isMinimized,
        bool isCloaked,
        int width,
        int height,
        int currentProcessId,
        int windowProcessId)
    {
        if (!isVisible)
        {
            return false;
        }

        if (windowProcessId > 0 && windowProcessId == currentProcessId)
        {
            return false;
        }

        string trimmedClass = className?.Trim() ?? string.Empty;
        string trimmedTitle = title?.Trim() ?? string.Empty;
        string trimmedProc = processFileName?.Trim() ?? string.Empty;

        if (!string.IsNullOrEmpty(trimmedProc) && IsIgnoredShellProcessName(trimmedProc))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(trimmedClass) && s_ignoredShellWindowClasses.Contains(trimmedClass))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(trimmedTitle) && s_ignoredShellTitles.Contains(trimmedTitle))
        {
            return false;
        }

        // Non-interactive floating overlays/tooltips should not keep a sandbox alive.
        if ((exStyle & WsExToolWindow) != 0 && (exStyle & WsExNoActivate) != 0)
        {
            return false;
        }

        // Ignore desktop-shell CoreWindows not owned by a real UWP/MSIX user app.
        if (string.Equals(trimmedClass, "Windows.UI.Core.CoreWindow", StringComparison.OrdinalIgnoreCase)
            && string.IsNullOrEmpty(trimmedTitle))
        {
            return false;
        }

        // Explorer owns both shell chrome/hidden helpers and real folder windows/file dialogs.
        // Check the allowlist BEFORE the minimized check so a minimized hidden explorer shell
        // helper can never falsely keep a sandbox alive.
        if (string.Equals(trimmedProc, "explorer.exe", StringComparison.OrdinalIgnoreCase))
        {
            bool isAllowedExplorerWindow =
                string.Equals(trimmedClass, "CabinetWClass", StringComparison.OrdinalIgnoreCase)
                || string.Equals(trimmedClass, "ExploreWClass", StringComparison.OrdinalIgnoreCase)
                || string.Equals(trimmedClass, "#32770", StringComparison.OrdinalIgnoreCase)
                || string.Equals(trimmedClass, "OperationStatusWindow", StringComparison.OrdinalIgnoreCase);

            if (!isAllowedExplorerWindow)
            {
                return false;
            }
        }

        // Minimized-to-taskbar user windows sit at (-32000, -32000) and may report cloaked/small bounds;
        // they represent live user applications and must keep the sandbox alive.
        if (isMinimized)
        {
            return true;
        }

        if (isCloaked)
        {
            return false;
        }

        if (width < MinVisibleWindowWidth || height < MinVisibleWindowHeight)
        {
            return false;
        }

        return true;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe int OnEnumWindow(nint hwnd, nint lParam)
    {
        if (IsUserApplicationWindow(hwnd))
        {
            (*(int*)lParam)++;
        }

        return 1;
    }

    private static unsafe bool IsUserApplicationWindow(nint hwnd)
    {
        if (hwnd == nint.Zero || !IsWindowVisible(hwnd))
        {
            return false;
        }

        _ = GetWindowThreadProcessId(hwnd, out uint rawPid);
        int windowPid = unchecked((int)rawPid);
        if (windowPid > 0 && windowPid == s_currentProcessId)
        {
            return false;
        }

        uint exStyle = unchecked((uint)GetWindowLongW(hwnd, GwlExStyle));
        if ((exStyle & WsExToolWindow) != 0 && (exStyle & WsExNoActivate) != 0)
        {
            return false;
        }

        bool isMinimized = IsIconic(hwnd);
        if (!isMinimized)
        {
            if (!GetWindowRect(hwnd, out Rect rect))
            {
                return false;
            }

            int width = rect.Right - rect.Left;
            int height = rect.Bottom - rect.Top;
            if (width < MinVisibleWindowWidth || height < MinVisibleWindowHeight)
            {
                return false;
            }
        }

        char* classBuf = stackalloc char[128];
        int classLen = GetClassNameW(hwnd, classBuf, 128);
        ReadOnlySpan<char> classSpan = classLen > 0
            ? new ReadOnlySpan<char>(classBuf, classLen).Trim()
            : ReadOnlySpan<char>.Empty;

        if (!classSpan.IsEmpty && s_ignoredShellWindowClassesLookup.Contains(classSpan))
        {
            return false;
        }

        string? processFileName = TryGetCachedProcessFileName(rawPid);
        if (!string.IsNullOrEmpty(processFileName))
        {
            if (IsIgnoredShellProcessName(processFileName))
            {
                return false;
            }

            if (string.Equals(processFileName, "explorer.exe", StringComparison.OrdinalIgnoreCase))
            {
                bool isAllowedExplorerWindow =
                    classSpan.Equals("CabinetWClass", StringComparison.OrdinalIgnoreCase)
                    || classSpan.Equals("ExploreWClass", StringComparison.OrdinalIgnoreCase)
                    || classSpan.Equals("#32770", StringComparison.OrdinalIgnoreCase)
                    || classSpan.Equals("OperationStatusWindow", StringComparison.OrdinalIgnoreCase);

                if (!isAllowedExplorerWindow)
                {
                    return false;
                }
            }
        }

        char* titleBuf = stackalloc char[256];
        int titleLen = GetWindowTextW(hwnd, titleBuf, 256);
        ReadOnlySpan<char> titleSpan = titleLen > 0
            ? new ReadOnlySpan<char>(titleBuf, titleLen).Trim()
            : ReadOnlySpan<char>.Empty;

        if (!titleSpan.IsEmpty && s_ignoredShellTitlesLookup.Contains(titleSpan))
        {
            return false;
        }

        if (classSpan.Equals("Windows.UI.Core.CoreWindow", StringComparison.OrdinalIgnoreCase)
            && titleSpan.IsEmpty)
        {
            return false;
        }

        if (isMinimized)
        {
            return true;
        }

        if (DwmGetWindowAttributeInt(hwnd, DwmwaCloaked, out int cloaked, sizeof(int)) == 0 && cloaked != 0)
        {
            return false;
        }

        return true;
    }

    private static string? TryGetCachedProcessFileName(uint pid)
    {
        if (pid == 0)
        {
            return null;
        }

        Dictionary<uint, string?>? cache = t_pidFileNameCache;
        if (cache is not null && cache.TryGetValue(pid, out string? cached))
        {
            return cached;
        }

        string? resolved = TryReadProcessFileName(pid);
        cache?[pid] = resolved;
        return resolved;
    }

    private static unsafe string? TryReadProcessFileName(uint pid)
    {
        if (pid == 0)
        {
            return null;
        }

        nint processHandle = OpenProcess(ProcessQueryLimitedInformation, inheritHandle: false, pid);
        if (processHandle == nint.Zero)
        {
            return null;
        }

        try
        {
            const uint bufferChars = 512;
            char* pathBuf = stackalloc char[(int)bufferChars];
            uint size = bufferChars;
            if (!QueryFullProcessImageNameW(processHandle, 0u, pathBuf, ref size) || size == 0)
            {
                return null;
            }

            string fullPath = new(pathBuf, 0, (int)size);
            return Path.GetFileName(fullPath);
        }
        finally
        {
            _ = CloseHandle(processHandle);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Rect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool EnumWindows(
        delegate* unmanaged[Stdcall]<nint, nint, int> lpEnumFunc,
        nint lParam);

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
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetWindowRect(nint hWnd, out Rect lpRect);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetWindowThreadProcessId(nint hWnd, out uint lpdwProcessId);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetWindowLongW(nint hWnd, int nIndex);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int GetClassNameW(nint hWnd, char* lpClassName, int nMaxCount);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int GetWindowTextW(nint hWnd, char* lpString, int nMaxCount);

    [LibraryImport("dwmapi.dll", EntryPoint = "DwmGetWindowAttribute")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int DwmGetWindowAttributeInt(
        nint hwnd,
        uint dwAttribute,
        out int pvAttribute,
        uint cbAttribute);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandle,
        uint dwProcessId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool QueryFullProcessImageNameW(
        nint hProcess,
        uint dwFlags,
        char* lpExeName,
        ref uint lpdwSize);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint hObject);
}
