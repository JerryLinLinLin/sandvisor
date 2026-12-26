using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Sandvisor.Core.Interop;

internal enum TokenInformationClass
{
    TokenUser = 1,
    TokenGroups = 2,
    TokenSessionId = 12,
    TokenElevation = 20,
}

internal enum SecurityImpersonationLevel
{
    SecurityAnonymous = 0,
    SecurityIdentification = 1,
    SecurityImpersonation = 2,
    SecurityDelegation = 3,
}

internal enum TokenType
{
    TokenPrimary = 1,
    TokenImpersonation = 2,
}

[StructLayout(LayoutKind.Sequential)]
internal struct SID_AND_ATTRIBUTES
{
    public nint Sid;
    public uint Attributes;
}

[StructLayout(LayoutKind.Sequential)]
internal struct TOKEN_USER
{
    public SID_AND_ATTRIBUTES User;
}

[StructLayout(LayoutKind.Sequential)]
internal struct TOKEN_GROUPS_HEADER
{
    public uint GroupCount;
    public SID_AND_ATTRIBUTES FirstGroup;
}

[StructLayout(LayoutKind.Sequential)]
internal struct TOKEN_ELEVATION
{
    public uint TokenIsElevated;
}

[StructLayout(LayoutKind.Sequential)]
internal struct LUID
{
    public uint LowPart;
    public int HighPart;
}

[StructLayout(LayoutKind.Sequential)]
internal struct LUID_AND_ATTRIBUTES
{
    public LUID Luid;
    public uint Attributes;
}

[StructLayout(LayoutKind.Sequential)]
internal struct TOKEN_PRIVILEGES
{
    public uint PrivilegeCount;
    public LUID_AND_ATTRIBUTES Privileges;
}

internal static partial class Advapi32
{
    internal const uint TokenAssignPrimary = 0x0001u;
    internal const uint TokenDuplicate = 0x0002u;
    internal const uint TokenImpersonate = 0x0004u;
    internal const uint TokenQuery = 0x0008u;
    internal const uint TokenAdjustPrivileges = 0x0020u;
    internal const uint CallerPrimaryTokenAccess = TokenAssignPrimary | TokenDuplicate | TokenImpersonate | TokenQuery;
    internal const uint SeGroupEnabled = 0x00000004u;
    internal const uint SeGroupUseForDenyOnly = 0x00000010u;
    internal const uint SePrivilegeDisabled = 0x00000000u;
    internal const uint SePrivilegeEnabled = 0x00000002u;
    internal const uint DisableMaxPrivilege = 0x00000001u;

    internal const uint SeFileObject = 1u;
    internal const uint SeKernelObject = 6u;
    internal const uint OwnerSecurityInformation = 0x00000001u;

    private const string Advapi32Dll = "advapi32.dll";
    private const string Shell32Dll = "shell32.dll";

    [LibraryImport(Advapi32Dll, EntryPoint = "CreateRestrictedToken", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CreateRestrictedToken(
        nint existingTokenHandle,
        uint flags,
        uint disableSidCount,
        nint sidsToDisable,
        uint deletePrivilegeCount,
        nint privilegesToDelete,
        uint restrictedSidCount,
        nint sidsToRestrict,
        out SafeKernelHandle newTokenHandle);

    [LibraryImport(Advapi32Dll, EntryPoint = "OpenProcessToken", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool OpenProcessToken(
        SafeKernelHandle processHandle,
        uint desiredAccess,
        out SafeKernelHandle tokenHandle);

    [LibraryImport(Advapi32Dll, EntryPoint = "OpenProcessToken", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool OpenProcessTokenRaw(
        nint processHandle,
        uint desiredAccess,
        out SafeKernelHandle tokenHandle);

    [LibraryImport(Advapi32Dll, EntryPoint = "LookupPrivilegeValueW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool LookupPrivilegeValueW(
        string? lpSystemName,
        string lpName,
        out LUID lpLuid);

    [LibraryImport(Advapi32Dll, EntryPoint = "AdjustTokenPrivileges", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool AdjustTokenPrivileges(
        SafeKernelHandle tokenHandle,
        [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
        in TOKEN_PRIVILEGES newState,
        uint bufferLength,
        TOKEN_PRIVILEGES* previousState,
        uint* returnLength);

    [LibraryImport(Advapi32Dll, EntryPoint = "GetTokenInformation", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool GetTokenInformation(
        SafeKernelHandle tokenHandle,
        TokenInformationClass tokenInformationClass,
        void* tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);

    [LibraryImport(Advapi32Dll, EntryPoint = "ConvertSidToStringSidW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ConvertSidToStringSidW(
        nint sid,
        out nint stringSid);

    [LibraryImport(Advapi32Dll, EntryPoint = "EqualSid", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool EqualSid(
        nint pSid1,
        nint pSid2);

    [LibraryImport(Advapi32Dll, EntryPoint = "OpenThreadToken", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool OpenThreadToken(
        nint threadHandle,
        uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool openAsSelf,
        out SafeKernelHandle tokenHandle);

    [LibraryImport(Advapi32Dll, EntryPoint = "DuplicateTokenEx", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool DuplicateTokenEx(
        SafeKernelHandle existingToken,
        uint desiredAccess,
        nint tokenAttributes,
        SecurityImpersonationLevel impersonationLevel,
        TokenType tokenType,
        out SafeKernelHandle newToken);

    [LibraryImport(Advapi32Dll, EntryPoint = "ImpersonateLoggedOnUser", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ImpersonateLoggedOnUser(SafeKernelHandle hToken);

    [LibraryImport(Advapi32Dll, EntryPoint = "RevertToSelf", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool RevertToSelf();

    [LibraryImport(Advapi32Dll, EntryPoint = "GetSecurityInfo")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetSecurityInfo(
        SafeFileHandle handle,
        uint objectType,
        uint securityInfo,
        out nint ppsidOwner,
        out nint ppsidGroup,
        out nint ppDacl,
        out nint ppSacl,
        out nint ppSecurityDescriptor);

    [LibraryImport(Advapi32Dll, EntryPoint = "GetSecurityInfo")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetSecurityInfoPipe(
        SafePipeHandle handle,
        uint objectType,
        uint securityInfo,
        out nint ppsidOwner,
        out nint ppsidGroup,
        out nint ppDacl,
        out nint ppSacl,
        out nint ppSecurityDescriptor);

    [LibraryImport(Advapi32Dll, EntryPoint = "SetSecurityInfo")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint SetSecurityInfo(
        SafeFileHandle handle,
        int objectType,
        uint securityInfo,
        nint psidOwner,
        nint psidGroup,
        nint pDacl,
        nint pSacl);

    [LibraryImport(Shell32Dll, EntryPoint = "SHGetKnownFolderPath")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int SHGetKnownFolderPath(
        ref Guid rfid,
        uint dwFlags,
        SafeKernelHandle hToken,
        out nint ppszPath);
}
