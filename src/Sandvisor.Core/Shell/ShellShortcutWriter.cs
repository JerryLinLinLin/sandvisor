using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;

namespace Sandvisor.Core.Shell;

public sealed record ShellShortcutInfo(
    string TargetPath,
    string? Arguments,
    string? WorkingDirectory,
    string? Description,
    string? IconLocation,
    int IconIndex);

/// <summary>
/// Strict Native AOT Windows Shell Link (.lnk) reader and writer using source-generated COM
/// (<see cref="StrategyBasedComWrappers"/> + <see cref="GeneratedComInterfaceAttribute"/>).
/// Shared across Sandvisor.Setup, Sandvisor.App, and Sandvisor.GuestAgent.
/// </summary>
public static partial class ShellShortcutWriter
{
    private const uint CoinitApartmentThreaded = 0x2;
    private const uint ClsctxInprocServer = 0x1;
    private const uint StgmRead = 0x0;
    private const uint SlgpRawPath = 0x4;

    private const int SOk = 0;
    private const int SFalse = 1;
    private const int RpcEChangedMode = unchecked((int)0x80010106);

    private const ushort VtLpwstr = 31;
    private const ushort VtClsid = 72;

    private static readonly Guid s_clsidShellLink = new("00021401-0000-0000-C000-000000000046");
    private static readonly Guid s_iidIShellLinkW = new("000214F9-0000-0000-C000-000000000046");

    private static readonly PropertyKey s_pkeyAppUserModelId = new()
    {
        FormatId = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"),
        PropertyId = 5,
    };

    private static readonly PropertyKey s_pkeyAppUserModelToastActivatorClsid = new()
    {
        FormatId = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"),
        PropertyId = 26,
    };

    private static readonly StrategyBasedComWrappers s_comWrappers = new();

    public static void CreateShortcut(
        string shortcutPath,
        string targetPath,
        string? arguments = null,
        string? workingDirectory = null,
        string? description = null,
        string? iconLocation = null,
        int iconIndex = 0,
        string? appUserModelId = null,
        Guid? toastActivatorClsid = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(shortcutPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(targetPath);

        string? parentDir = Path.GetDirectoryName(shortcutPath);
        if (!string.IsNullOrWhiteSpace(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        int initHr = CoInitializeEx(nint.Zero, CoinitApartmentThreaded);
        bool shouldUninitialize = initHr is SOk or SFalse;
        if (!shouldUninitialize && initHr != RpcEChangedMode)
        {
            Marshal.ThrowExceptionForHR(initHr);
        }

        nint shellLinkPtr = nint.Zero;
        ComObject? wrappedComObject = null;
        try
        {
            int createHr = CoCreateInstance(
                in s_clsidShellLink,
                nint.Zero,
                ClsctxInprocServer,
                in s_iidIShellLinkW,
                out shellLinkPtr);

            if (createHr < 0 || shellLinkPtr == nint.Zero)
            {
                Marshal.ThrowExceptionForHR(createHr);
            }

            object comObject = s_comWrappers.GetOrCreateObjectForComInstance(
                shellLinkPtr,
                CreateObjectFlags.UniqueInstance);
            wrappedComObject = comObject as ComObject;

            var shellLink = (IShellLinkW)comObject;
            ThrowIfFailed(shellLink.SetPath(targetPath));

            if (!string.IsNullOrWhiteSpace(arguments))
            {
                ThrowIfFailed(shellLink.SetArguments(arguments));
            }

            if (!string.IsNullOrWhiteSpace(workingDirectory))
            {
                ThrowIfFailed(shellLink.SetWorkingDirectory(workingDirectory));
            }

            if (!string.IsNullOrWhiteSpace(description))
            {
                ThrowIfFailed(shellLink.SetDescription(description));
            }

            if (!string.IsNullOrWhiteSpace(iconLocation))
            {
                ThrowIfFailed(shellLink.SetIconLocation(iconLocation, iconIndex));
            }

            if (!string.IsNullOrWhiteSpace(appUserModelId) || toastActivatorClsid.HasValue)
            {
                ApplyToastProperties((IPropertyStore)comObject, appUserModelId, toastActivatorClsid);
            }

            var persistFile = (IPersistFile)comObject;
            ThrowIfFailed(persistFile.Save(shortcutPath, 1));
        }
        finally
        {
            wrappedComObject?.FinalRelease();

            if (shellLinkPtr != nint.Zero)
            {
                Marshal.Release(shellLinkPtr);
            }

            if (shouldUninitialize)
            {
                CoUninitialize();
            }
        }
    }

    public static unsafe bool TryReadShortcut(string shortcutPath, out ShellShortcutInfo? info)
    {
        info = null;
        if (string.IsNullOrWhiteSpace(shortcutPath) || !File.Exists(shortcutPath))
        {
            return false;
        }

        int initHr = CoInitializeEx(nint.Zero, CoinitApartmentThreaded);
        bool shouldUninitialize = initHr is SOk or SFalse;
        if (!shouldUninitialize && initHr != RpcEChangedMode)
        {
            return false;
        }

        nint shellLinkPtr = nint.Zero;
        ComObject? wrappedComObject = null;
        try
        {
            int createHr = CoCreateInstance(
                in s_clsidShellLink,
                nint.Zero,
                ClsctxInprocServer,
                in s_iidIShellLinkW,
                out shellLinkPtr);

            if (createHr < 0 || shellLinkPtr == nint.Zero)
            {
                return false;
            }

            object comObject = s_comWrappers.GetOrCreateObjectForComInstance(
                shellLinkPtr,
                CreateObjectFlags.UniqueInstance);
            wrappedComObject = comObject as ComObject;

            var persistFile = (IPersistFile)comObject;
            if (persistFile.Load(shortcutPath, StgmRead) < 0)
            {
                return false;
            }

            var shellLink = (IShellLinkW)comObject;
            const int MaxChars = 1024;
            char[] buffer = new char[MaxChars];

            string targetPath = ReadWideBuffer(buffer, (ptr, len) => shellLink.GetPath(ptr, len, nint.Zero, SlgpRawPath));
            if (string.IsNullOrWhiteSpace(targetPath))
            {
                targetPath = ReadWideBuffer(buffer, (ptr, len) => shellLink.GetPath(ptr, len, nint.Zero, 0));
            }

            string arguments = ReadWideBuffer(buffer, (ptr, len) => shellLink.GetArguments(ptr, len));
            string workingDir = ReadWideBuffer(buffer, (ptr, len) => shellLink.GetWorkingDirectory(ptr, len));
            string description = ReadWideBuffer(buffer, (ptr, len) => shellLink.GetDescription(ptr, len));

            int iconIndex = 0;
            string iconLocation = ReadWideBuffer(buffer, (ptr, len) => shellLink.GetIconLocation(ptr, len, out iconIndex));

            info = new ShellShortcutInfo(
                TargetPath: targetPath,
                Arguments: string.IsNullOrWhiteSpace(arguments) ? null : arguments,
                WorkingDirectory: string.IsNullOrWhiteSpace(workingDir) ? null : workingDir,
                Description: string.IsNullOrWhiteSpace(description) ? null : description,
                IconLocation: string.IsNullOrWhiteSpace(iconLocation) ? null : iconLocation,
                IconIndex: iconIndex);
            return true;
        }
        catch (Exception ex) when (ex is COMException or InvalidCastException or IOException or UnauthorizedAccessException)
        {
            return false;
        }
        finally
        {
            wrappedComObject?.FinalRelease();

            if (shellLinkPtr != nint.Zero)
            {
                Marshal.Release(shellLinkPtr);
            }

            if (shouldUninitialize)
            {
                CoUninitialize();
            }
        }
    }

    private static unsafe string ReadWideBuffer(char[] buffer, Func<nint, int, int> reader)
    {
        Array.Clear(buffer, 0, buffer.Length);
        fixed (char* ptr = buffer)
        {
            int hr = reader((nint)ptr, buffer.Length);
            if (hr < 0)
            {
                return string.Empty;
            }

            int nullIndex = Array.IndexOf(buffer, '\0');
            int length = nullIndex >= 0 ? nullIndex : buffer.Length;
            return length > 0 ? new string(buffer, 0, length).Trim() : string.Empty;
        }
    }

    private static unsafe void ApplyToastProperties(
        IPropertyStore propertyStore,
        string? appUserModelId,
        Guid? toastActivatorClsid)
    {
        if (!string.IsNullOrWhiteSpace(appUserModelId))
        {
            fixed (char* appIdPtr = appUserModelId)
            {
                var appIdVariant = new PropVariant
                {
                    VariantType = VtLpwstr,
                    PointerValue = (nint)appIdPtr,
                };
                ThrowIfFailed(propertyStore.SetValue(in s_pkeyAppUserModelId, in appIdVariant));
            }
        }

        if (toastActivatorClsid.HasValue)
        {
            Guid clsid = toastActivatorClsid.Value;
            var clsidVariant = new PropVariant
            {
                VariantType = VtClsid,
                PointerValue = (nint)(&clsid),
            };
            ThrowIfFailed(propertyStore.SetValue(in s_pkeyAppUserModelToastActivatorClsid, in clsidVariant));
        }

        ThrowIfFailed(propertyStore.Commit());
    }

    private static void ThrowIfFailed(int hr)
    {
        if (hr < 0)
        {
            Marshal.ThrowExceptionForHR(hr);
        }
    }

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int CoInitializeEx(nint pvReserved, uint dwCoInit);

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void CoUninitialize();

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int CoCreateInstance(
        in Guid rclsid,
        nint pUnkOuter,
        uint dwClsContext,
        in Guid riid,
        out nint ppv);

    [StructLayout(LayoutKind.Sequential)]
    internal struct PropertyKey
    {
        public Guid FormatId;
        public uint PropertyId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct PropVariant
    {
        public ushort VariantType;
        public ushort Reserved1;
        public ushort Reserved2;
        public ushort Reserved3;
        public nint PointerValue;
        public nint Padding;
    }

    [GeneratedComInterface]
    [Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99")]
    internal partial interface IPropertyStore
    {
        [PreserveSig]
        int GetCount(out uint cProps);

        [PreserveSig]
        int GetAt(uint iProp, out PropertyKey pkey);

        [PreserveSig]
        int GetValue(in PropertyKey key, out PropVariant pv);

        [PreserveSig]
        int SetValue(in PropertyKey key, in PropVariant propvar);

        [PreserveSig]
        int Commit();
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
}
