using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;

[assembly: DisableRuntimeMarshalling]

namespace Sandvisor.ShellExt;

[SuppressMessage(
    "Naming",
    "CA1707:Identifiers should not contain underscores",
    Justification = "Matches exact Win32 SDK shobjidl_core.h SIGDN enum member names.")]
[SuppressMessage(
    "Naming",
    "CA1712:Do not prefix enum values with type name",
    Justification = "Matches exact Win32 SDK shobjidl_core.h SIGDN enum member names.")]
public enum SIGDN : uint
{
    SIGDN_NORMALDISPLAY = 0x00000000,
    SIGDN_PARENTRELATIVEPARSING = 0x80018001,
    SIGDN_DESKTOPABSOLUTEPARSING = 0x80028000,
    SIGDN_PARENTRELATIVEEDITING = 0x80031001,
    SIGDN_DESKTOPABSOLUTEEDITING = 0x8004C000,
    SIGDN_FILESYSPATH = 0x80058000,
    SIGDN_URL = 0x80068000,
    SIGDN_PARENTRELATIVEFORADDRESSBAR = 0x8007C001,
    SIGDN_PARENTRELATIVE = 0x80080001,
    SIGDN_PARENTRELATIVEFORUI = 0x80094001,
}

[Flags]
[SuppressMessage(
    "Naming",
    "CA1707:Identifiers should not contain underscores",
    Justification = "Matches exact Win32 SDK shobjidl_core.h EXPCMDSTATE enum member names.")]
public enum EXPCMDSTATE : uint
{
    ECS_ENABLED = 0x00000000,
    ECS_DISABLED = 0x00000001,
    ECS_HIDDEN = 0x00000002,
    ECS_CHECKBOX = 0x00000004,
    ECS_CHECKED = 0x00000008,
    ECS_RADIOCHECK = 0x00000010,
}

[Flags]
[SuppressMessage(
    "Naming",
    "CA1707:Identifiers should not contain underscores",
    Justification = "Matches exact Win32 SDK shobjidl_core.h EXPCMDFLAGS enum member names.")]
public enum EXPCMDFLAGS : uint
{
    ECF_DEFAULT = 0x00000000,
    ECF_HASSUBCOMMANDS = 0x00000001,
    ECF_HASSPLITBUTTON = 0x00000002,
    ECF_HIDELABEL = 0x00000004,
    ECF_ISSEPARATOR = 0x00000008,
    ECF_HASLUASHIELD = 0x00000010,
    ECF_SEPARATORBEFORE = 0x00000020,
    ECF_SEPARATORAFTER = 0x00000040,
    ECF_ISDROPDOWN = 0x00000080,
    ECF_TOGGLEABLE = 0x00000100,
    ECF_AUTOMENUICONS = 0x00000200,
}

internal static class ShellAttributes
{
    internal const uint SiAttribFlagsAnd = 0x00000001;
    internal const uint SiAttribFlagsOr = 0x00000002;
    internal const uint SiAttribFlagsAppCompat = 0x00000003;

    internal const uint SfgaoStream = 0x00400000;
    internal const uint SfgaoFolder = 0x20000000;
    internal const uint SfgaoFileSystem = 0x40000000;
}

internal static class HResult
{
    internal const int Ok = 0x00000000;
    internal const int False = 0x00000001;
    internal const int NotImplemented = unchecked((int)0x80004001);
    internal const int NoInterface = unchecked((int)0x80004002);
    internal const int Pointer = unchecked((int)0x80004003);
    internal const int Fail = unchecked((int)0x80004005);
    internal const int OutOfMemory = unchecked((int)0x8007000E);
    internal const int InvalidArg = unchecked((int)0x80070057);
    internal const int FileNotFound = unchecked((int)0x80070002);
    internal const int ClassNoAggregation = unchecked((int)0x80040110);
    internal const int ClassNotAvailable = unchecked((int)0x80040111);

    internal static int FromWin32(int win32Error)
    {
        if (win32Error <= 0)
        {
            return win32Error == 0 ? Ok : win32Error;
        }

        return unchecked((int)(0x80070000u | (uint)(win32Error & 0xFFFF)));
    }
}

[GeneratedComInterface]
[Guid("00000001-0000-0000-C000-000000000046")]
public partial interface IClassFactory
{
    [PreserveSig]
    int CreateInstance(nint pUnkOuter, in Guid riid, out nint ppvObject);

    [PreserveSig]
    int LockServer(int fLock);
}

[GeneratedComInterface(StringMarshalling = StringMarshalling.Utf16)]
[Guid("43826d1e-e718-42ee-bc55-a1e261c37bfe")]
public partial interface IShellItem
{
    [PreserveSig]
    int BindToHandler(nint pbc, in Guid bhid, in Guid riid, out nint ppv);

    [PreserveSig]
    int GetParent(out IShellItem? ppsi);

    [PreserveSig]
    int GetDisplayName(SIGDN sigdnName, out string? ppszName);

    [PreserveSig]
    int GetAttributes(uint sfgaoMask, out uint psfgaoAttribs);

    [PreserveSig]
    int Compare(IShellItem psi, uint hint, out int piOrder);
}

[GeneratedComInterface]
[Guid("b63ea76d-1f85-456f-a19c-48159efa858b")]
public partial interface IShellItemArray
{
    [PreserveSig]
    int BindToHandler(nint pbc, in Guid bhid, in Guid riid, out nint ppvOut);

    [PreserveSig]
    int GetPropertyStore(uint flags, in Guid riid, out nint ppv);

    [PreserveSig]
    int GetPropertyDescriptionList(nint keyType, in Guid riid, out nint ppv);

    [PreserveSig]
    int GetAttributes(uint attribFlags, uint sfgaoMask, out uint psfgaoAttribs);

    [PreserveSig]
    int GetCount(out uint pdwNumItems);

    [PreserveSig]
    int GetItemAt(uint dwIndex, out IShellItem? ppsi);

    [PreserveSig]
    int EnumItems(out nint ppenumShellItems);
}

[GeneratedComInterface(StringMarshalling = StringMarshalling.Utf16)]
[Guid("a08ce4d0-fa25-44ab-b57c-c7b1c323e0b9")]
public partial interface IExplorerCommand
{
    [PreserveSig]
    int GetTitle(IShellItemArray? psiItemArray, out string? ppszName);

    [PreserveSig]
    int GetIcon(IShellItemArray? psiItemArray, out string? ppszIcon);

    [PreserveSig]
    int GetToolTip(IShellItemArray? psiItemArray, out string? ppszInfotip);

    [PreserveSig]
    int GetCanonicalName(out Guid pguidCommandName);

    [PreserveSig]
    int GetState(IShellItemArray? psiItemArray, int fOkToBeSlow, out EXPCMDSTATE pCmdState);

    [PreserveSig]
    int Invoke(IShellItemArray? psiItemArray, nint pbc);

    [PreserveSig]
    int GetFlags(out EXPCMDFLAGS pFlags);

    [PreserveSig]
    int EnumSubCommands(out IEnumExplorerCommand? ppEnum);
}

[GeneratedComInterface]
[Guid("a88826f8-186f-4987-aade-ea0cef8fbfe8")]
public unsafe partial interface IEnumExplorerCommand
{
    [PreserveSig]
    [SuppressMessage(
        "Naming",
        "CA1716:Identifiers should not match keywords",
        Justification = "Matches exact Win32 COM IEnumExplorerCommand::Next method name.")]
    int Next(uint celt, nint* pUICommand, uint* pceltFetched);

    [PreserveSig]
    int Skip(uint celt);

    [PreserveSig]
    int Reset();

    [PreserveSig]
    int Clone(out IEnumExplorerCommand? ppenum);
}

[GeneratedComInterface]
[Guid("FC4801A3-2BA9-11CF-A229-00AA003D7352")]
public partial interface IObjectWithSite
{
    [PreserveSig]
    int SetSite(nint pUnkSite);

    [PreserveSig]
    int GetSite(in Guid riid, out nint ppvSite);
}

[GeneratedComInterface]
[Guid("6d5140c1-7436-11ce-8034-00aa006009fa")]
public partial interface IShellServiceProvider
{
    [PreserveSig]
    int QueryService(in Guid guidService, in Guid riid, out nint ppvObject);
}

[GeneratedComInterface]
[Guid("00000114-0000-0000-C000-000000000046")]
public partial interface IOleWindow
{
    [PreserveSig]
    int GetWindow(out nint phwnd);

    [PreserveSig]
    int ContextSensitiveHelp(int fEnterMode);
}

[GeneratedComInterface]
[Guid("000214E2-0000-0000-C000-000000000046")]
public partial interface IShellBrowser : IOleWindow
{
    [PreserveSig]
    int InsertMenusSB(nint hmenuShared, nint lpMenuWidths);

    [PreserveSig]
    int SetMenuSB(nint hmenuShared, nint holemenuRes, nint hwndActiveObject);

    [PreserveSig]
    int RemoveMenusSB(nint hmenuShared);

    [PreserveSig]
    int SetStatusTextSB(nint pszStatusText);

    [PreserveSig]
    int EnableModelessSB(int fEnable);

    [PreserveSig]
    int TranslateAcceleratorSB(nint pmsg, ushort wID);

    [PreserveSig]
    int BrowseObject(nint pidl, uint wFlags);

    [PreserveSig]
    int GetViewStateStream(uint grfMode, out nint ppStrm);

    [PreserveSig]
    int GetControlWindow(uint id, out nint phwnd);

    [PreserveSig]
    int SendControlMsg(uint id, uint uMsg, nuint wParam, nint lParam, out nint pret);

    [PreserveSig]
    int QueryActiveShellView(out nint ppshv);

    [PreserveSig]
    int OnViewWindowActive(nint pshv);

    [PreserveSig]
    int SetToolbarItems(nint lpButtons, uint nButtons, uint uFlags);
}

[GeneratedComInterface]
[Guid("cde725b0-ccc9-4519-917e-325d72fab4ce")]
public partial interface IFolderView
{
    [PreserveSig]
    int GetCurrentViewMode(out uint pViewMode);

    [PreserveSig]
    int SetCurrentViewMode(uint viewMode);

    [PreserveSig]
    int GetFolder(in Guid riid, out nint ppv);

    [PreserveSig]
    int Item(int iItemIndex, out nint ppidl);

    [PreserveSig]
    int ItemCount(uint uFlags, out int pcItems);

    [PreserveSig]
    int Items(uint uFlags, in Guid riid, out nint ppv);

    [PreserveSig]
    int GetSelectionMarkedItem(out int piItem);

    [PreserveSig]
    int GetFocusedItem(out int piItem);

    [PreserveSig]
    int GetItemPosition(nint pidl, nint ppt);

    [PreserveSig]
    int GetSpacing(nint ppt);

    [PreserveSig]
    int GetDefaultSpacing(nint ppt);

    [PreserveSig]
    int GetAutoArrange();

    [PreserveSig]
    int SelectItem(int iItem, uint dwFlags);

    [PreserveSig]
    int SelectAndPositionItems(uint cidl, nint apidl, nint apt, uint dwFlags);
}

[GeneratedComInterface]
[Guid("0000010c-0000-0000-C000-000000000046")]
public partial interface IPersist
{
    [PreserveSig]
    int GetClassID(out Guid pClassID);
}

[GeneratedComInterface]
[Guid("000214EA-0000-0000-C000-000000000046")]
public partial interface IPersistFolder : IPersist
{
    [PreserveSig]
    int Initialize(nint pidl);
}

[GeneratedComInterface]
[Guid("1AC3D9F0-175C-11d1-95BE-00609797EA4F")]
public partial interface IPersistFolder2 : IPersistFolder
{
    [PreserveSig]
    int GetCurFolder(out nint ppidl);
}
