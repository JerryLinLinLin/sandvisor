using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;

namespace Sandvisor.Setup.Interop;

internal static partial class Ole32
{
    public const uint COINIT_APARTMENTTHREADED = 0x2;
    public const uint CLSCTX_INPROC_SERVER = 0x1;

    public const int S_OK = 0;
    public const int S_FALSE = 1;
    public const int RPC_E_CHANGED_MODE = unchecked((int)0x80010106);

    public static readonly Guid CLSID_ShellLink = new("00021401-0000-0000-C000-000000000046");
    public static readonly Guid IID_IShellLinkW = new("000214F9-0000-0000-C000-000000000046");

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial int CoInitializeEx(nint pvReserved, uint dwCoInit);

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial void CoUninitialize();

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial int CoCreateInstance(
        in Guid rclsid,
        nint pUnkOuter,
        uint dwClsContext,
        in Guid riid,
        out nint ppv);
}

[GeneratedComInterface]
[Guid("0000010c-0000-0000-C000-000000000046")]
internal partial interface IPersist
{
    [PreserveSig]
    int GetClassID(out Guid pClassID);
}

[GeneratedComInterface(StringMarshalling = StringMarshalling.Utf16)]
[Guid("0000010b-0000-0000-C000-000000000046")]
internal partial interface IPersistFile : IPersist
{
    [PreserveSig]
    int IsDirty();

    [PreserveSig]
    int Load(string pszFileName, uint dwMode);

    [PreserveSig]
    int Save(string? pszFileName, int fRemember);

    [PreserveSig]
    int SaveCompleted(string pszFileName);

    [PreserveSig]
    int GetCurFile(out nint ppszFileName);
}

[GeneratedComInterface(StringMarshalling = StringMarshalling.Utf16)]
[Guid("000214F9-0000-0000-C000-000000000046")]
internal partial interface IShellLinkW
{
    [PreserveSig]
    int GetPath(nint pszFile, int cch, nint pfd, uint fFlags);

    [PreserveSig]
    int GetIDList(out nint ppidl);

    [PreserveSig]
    int SetIDList(nint pidl);

    [PreserveSig]
    int GetDescription(nint pszName, int cch);

    [PreserveSig]
    int SetDescription(string pszName);

    [PreserveSig]
    int GetWorkingDirectory(nint pszDir, int cch);

    [PreserveSig]
    int SetWorkingDirectory(string pszDir);

    [PreserveSig]
    int GetArguments(nint pszArgs, int cch);

    [PreserveSig]
    int SetArguments(string pszArgs);

    [PreserveSig]
    int GetHotkey(out ushort pwHotkey);

    [PreserveSig]
    int SetHotkey(ushort wHotkey);

    [PreserveSig]
    int GetShowCmd(out int piShowCmd);

    [PreserveSig]
    int SetShowCmd(int iShowCmd);

    [PreserveSig]
    int GetIconLocation(nint pszIconPath, int cch, out int piIcon);

    [PreserveSig]
    int SetIconLocation(string pszIconPath, int iIcon);

    [PreserveSig]
    int SetRelativePath(string pszPathRel, uint dwReserved);

    [PreserveSig]
    int Resolve(nint hwnd, uint fFlags);

    [PreserveSig]
    int SetPath(string pszFile);
}
