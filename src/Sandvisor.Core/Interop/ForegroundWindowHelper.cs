using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Sandvisor.Core.Interop;

/// <summary>
/// Native AOT-safe Win32 helpers for relaying foreground-window activation rights across
/// multi-process boundaries (Shell extension -> single-instance forwarder -> tray daemon -> UI process)
/// and restoring/activating top-level windows cleanly under Windows foreground-lock rules.
/// </summary>
public static partial class ForegroundWindowHelper
{
    public const uint AllowAnyProcessId = 0xFFFFFFFFu;

    private const int ErrorInvalidParameter = 87;
    private const int SwRestore = 9;

    public static bool TryGetNamedPipeServerProcessId(SafePipeHandle? pipeHandle, out int processId)
    {
        processId = 0;
        if (pipeHandle is null || pipeHandle.IsInvalid || pipeHandle.IsClosed)
        {
            return false;
        }

        try
        {
            if (!Kernel32.GetNamedPipeServerProcessId(pipeHandle, out uint rawProcessId)
                || rawProcessId == 0
                || rawProcessId > int.MaxValue)
            {
                return false;
            }

            processId = (int)rawProcessId;
            return true;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
    }

    public static bool TryAllowSetForegroundWindow(int processId)
    {
        return TryAllowSetForegroundWindow(processId, out _);
    }

    public static bool TryAllowSetForegroundWindow(int processId, out int win32Error)
    {
        if (processId <= 0)
        {
            win32Error = ErrorInvalidParameter;
            return false;
        }

        if (User32.AllowSetForegroundWindow((uint)processId))
        {
            win32Error = 0;
            return true;
        }

        win32Error = Marshal.GetLastPInvokeError();
        return false;
    }

    public static bool TryAllowAnySetForegroundWindow()
    {
        return User32.AllowSetForegroundWindow(AllowAnyProcessId);
    }

    public static bool TryAllowSetForegroundWindowForPipeServer(SafePipeHandle? pipeHandle)
    {
        if (!TryGetNamedPipeServerProcessId(pipeHandle, out int serverProcessId))
        {
            return false;
        }

        if (TryAllowSetForegroundWindow(serverProcessId, out int win32Error))
        {
            return true;
        }

        // During cold start, the connected pipe server can briefly accept a client before creating its
        // first Win32 window (win32k returns ERROR_INVALID_PARAMETER when the target has no GUI state yet).
        if (win32Error == ErrorInvalidParameter)
        {
            return TryAllowAnySetForegroundWindow();
        }

        return false;
    }

    public static bool TryBringWindowToForeground(nint windowHandle)
    {
        if (windowHandle == nint.Zero || !User32.IsWindow(windowHandle))
        {
            return false;
        }

        if (User32.IsIconic(windowHandle))
        {
            _ = User32.ShowWindow(windowHandle, SwRestore);
        }

        _ = User32.BringWindowToTop(windowHandle);
        return User32.SetForegroundWindow(windowHandle);
    }

    private static partial class Kernel32
    {
        [LibraryImport("kernel32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool GetNamedPipeServerProcessId(
            SafePipeHandle pipe,
            out uint serverProcessId);
    }

    private static partial class User32
    {
        [LibraryImport("user32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool AllowSetForegroundWindow(uint dwProcessId);

        [LibraryImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool IsWindow(nint hWnd);

        [LibraryImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool IsIconic(nint hWnd);

        [LibraryImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool ShowWindow(nint hWnd, int nCmdShow);

        [LibraryImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool BringWindowToTop(nint hWnd);

        [LibraryImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool SetForegroundWindow(nint hWnd);
    }
}
