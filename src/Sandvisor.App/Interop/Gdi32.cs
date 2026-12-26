using System.Runtime.InteropServices;

namespace Sandvisor.App.Interop;

/// <summary>
/// Shared zero-Avalonia <c>gdi32.dll</c> P/Invoke imports used across RAIL, Tray, and Services.
/// </summary>
internal static partial class Gdi32
{
    private const string Gdi32Dll = "gdi32.dll";

    [LibraryImport(Gdi32Dll, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint CreateFontW(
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

    [LibraryImport(Gdi32Dll)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint CreateSolidBrush(uint color);

    [LibraryImport(Gdi32Dll)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool DeleteObject(nint ho);

    [LibraryImport(Gdi32Dll, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetTextExtentPoint32W(
        nint hdc,
        string lpString,
        int c,
        out Win32Size psizl);

    [LibraryImport(Gdi32Dll)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint SelectObject(nint hdc, nint h);

    [LibraryImport(Gdi32Dll)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int SetBkMode(nint hdc, int mode);

    [LibraryImport(Gdi32Dll)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint SetTextColor(nint hdc, uint color);
}
