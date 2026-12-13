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
    private const uint WmLButtonUp = 0x0202;
    private const uint WmRButtonUp = 0x0205;
    private const uint WmContextMenu = 0x007B;

    private const uint NimAdd = 0x00000000;
    private const uint NimModify = 0x00000001;
    private const uint NimDelete = 0x00000002;

    private const uint NifMessage = 0x00000001;
    private const uint NifIcon = 0x00000002;
    private const uint NifTip = 0x00000004;
    private const uint NifInfo = 0x00000010;

    private const uint NiifInfo = 0x00000001;
    private const uint NiifWarning = 0x00000002;
    private const uint NiifError = 0x00000003;
    private const uint NiifUser = 0x00000004;
    private const uint NiifNoSound = 0x00000010;
    private const uint NiifLargeIcon = 0x00000020;
    private const uint NiifRespectQuietTime = 0x00000080;

    private const uint NinBalloonUserClick = 0x0405;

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
    private nint _hwnd;
    private nint _iconHandle;
    private string _tooltipText;
    private bool _iconAdded;
    private bool _disposed;

    public event Action? LeftClicked;

    public event Action<int, int>? RightClicked;

    public event Action? NotificationClicked;

    public event Action? SessionEnding;

    internal nint WindowHandle => _hwnd;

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

    public unsafe void ShowNotification(
        string title,
        string message,
        NativeNotificationSeverity severity = NativeNotificationSeverity.Info)
    {
        if (_disposed || _hwnd == nint.Zero || !_iconAdded)
        {
            return;
        }

        string safeTitle = title ?? string.Empty;
        string safeMessage = string.IsNullOrEmpty(message) ? safeTitle : message;
        if (string.IsNullOrEmpty(safeMessage))
        {
            return;
        }

        NotifyIconDataW data = BuildNotifyIconData(NifInfo);

        int titleLen = Math.Min(safeTitle.Length, 63);
        for (int i = 0; i < titleLen; i++)
        {
            data.InfoTitle[i] = safeTitle[i];
        }

        data.InfoTitle[titleLen] = '\0';

        int messageLen = Math.Min(safeMessage.Length, 255);
        for (int i = 0; i < messageLen; i++)
        {
            data.Info[i] = safeMessage[i];
        }

        data.Info[messageLen] = '\0';

        uint iconFlag = severity switch
        {
            NativeNotificationSeverity.Warning => NiifWarning,
            NativeNotificationSeverity.Error => NiifError,
            _ => _iconHandle != nint.Zero ? (NiifUser | NiifLargeIcon) : NiifInfo,
        };
        data.InfoFlags = iconFlag | NiifNoSound | NiifRespectQuietTime;
        if ((iconFlag & NiifUser) != 0)
        {
            data.BalloonIcon = _iconHandle;
        }

        _ = ShellNotifyIconW(NimModify, ref data);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;

        if (_hwnd != nint.Zero)
        {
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
                    if (mouseMsg == WmLButtonUp)
                    {
                        instance.LeftClicked?.Invoke();
                        return nint.Zero;
                    }

                    if (mouseMsg is WmRButtonUp or WmContextMenu)
                    {
                        if (GetCursorPos(out Win32Point cursor))
                        {
                            instance.RightClicked?.Invoke(cursor.X, cursor.Y);
                        }

                        return nint.Zero;
                    }

                    if (mouseMsg == NinBalloonUserClick)
                    {
                        instance.NotificationClicked?.Invoke();
                        return nint.Zero;
                    }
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

    [StructLayout(LayoutKind.Sequential)]
    private struct Win32Point
    {
        public int X;
        public int Y;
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
