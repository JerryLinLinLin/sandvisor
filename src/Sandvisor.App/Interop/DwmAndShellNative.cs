using System.Runtime.InteropServices;

namespace Sandvisor.App.Interop;

/// <summary>
/// Shared zero-Avalonia <c>kernel32.dll</c>, <c>dwmapi.dll</c>, <c>shcore.dll</c>, and <c>ole32.dll</c>
/// P/Invoke imports used across RAIL, Tray, and Services.
/// </summary>
internal static partial class DwmAndShellNative
{
    private const string Kernel32Dll = "kernel32.dll";
    private const string DwmapiDll = "dwmapi.dll";
    private const string ShcoreDll = "shcore.dll";
    private const string Ole32Dll = "ole32.dll";

    [LibraryImport(Kernel32Dll, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint GetModuleHandleW(string? lpModuleName);

    [LibraryImport(DwmapiDll)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int DwmSetWindowAttribute(
        nint hwnd,
        int dwAttribute,
        in int pvAttribute,
        int cbAttribute);

    [LibraryImport(DwmapiDll)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial int DwmSetWindowAttribute(
        nint hwnd,
        int dwAttribute,
        void* pvAttribute,
        int cbAttribute);

    [LibraryImport(ShcoreDll)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int GetDpiForMonitor(
        nint hmonitor,
        int dpiType,
        out uint dpiX,
        out uint dpiY);

    [LibraryImport(Ole32Dll)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int CoInitializeEx(nint reserved, uint coInit);

    [LibraryImport(Ole32Dll)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial void CoUninitialize();
}
