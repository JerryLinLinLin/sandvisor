using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;

namespace Sandvisor.GuestAgent.Services;

internal sealed class SafeFindVolumeHandle : SafeHandleMinusOneIsInvalid
{
    public SafeFindVolumeHandle()
        : base(ownsHandle: true)
    {
    }

    protected override bool ReleaseHandle()
    {
        return GuestSystemNative.FindVolumeClose(handle);
    }
}

internal sealed class SafeScHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public SafeScHandle()
        : base(ownsHandle: true)
    {
    }

    protected override bool ReleaseHandle()
    {
        return GuestSystemNative.CloseServiceHandle(handle);
    }
}

internal static unsafe partial class GuestSystemNative
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct ShellExecuteInfoW
    {
        public uint Size;
        public uint Mask;
        public nint WindowHandle;
        public char* Verb;
        public char* File;
        public char* Parameters;
        public char* Directory;
        public int Show;
        public nint InstApp;
        public nint IdList;
        public nint ClassName;
        public nint KeyClass;
        public uint HotKey;
        public nint IconOrMonitor;
        public nint ProcessHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct LuidAndAttributes
    {
        public Luid Luid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct TokenPrivileges
    {
        public uint PrivilegeCount;
        public LuidAndAttributes Privilege;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct StartupInfoW
    {
        public uint Cb;
        public nint Reserved;
        public nint Desktop;
        public nint Title;
        public uint X;
        public uint Y;
        public uint XSize;
        public uint YSize;
        public uint XCountChars;
        public uint YCountChars;
        public uint FillAttribute;
        public uint Flags;
        public ushort ShowWindow;
        public ushort CbReserved2;
        public nint Reserved2;
        public nint StdInput;
        public nint StdOutput;
        public nint StdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct StartupInfoExW
    {
        public StartupInfoW StartupInfo;
        public nint AttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ProcessInformation
    {
        public nint ProcessHandle;
        public nint ThreadHandle;
        public uint ProcessId;
        public uint ThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct UnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public nint Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct ProcessEntry32W
    {
        public uint DwSize;
        public uint CntUsage;
        public uint Th32ProcessId;
        public nuint Th32DefaultHeapId;
        public uint Th32ModuleId;
        public uint CntThreads;
        public uint Th32ParentProcessId;
        public int PcPriClassBase;
        public uint DwFlags;
        public fixed char SzExeFile[260];
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NativeFileTime
    {
        public uint DwLowDateTime;
        public uint DwHighDateTime;

        public readonly long ToInt64() =>
            ((long)DwHighDateTime << 32) | DwLowDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct SecurityAttributes
    {
        public uint Length;
        public nint SecurityDescriptor;
        public int InheritHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ProfileInfoW
    {
        public uint Size;
        public uint Flags;
        public char* UserName;
        public char* ProfilePath;
        public char* DefaultPath;
        public char* ServerName;
        public char* PolicyPath;
        public nint ProfileHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct TokenElevation
    {
        public uint TokenIsElevated;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct TokenLinkedToken
    {
        public nint LinkedToken;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public NativeFileTime CreationTime;
        public NativeFileTime LastAccessTime;
        public NativeFileTime LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct FileAttributeTagInfo
    {
        public uint FileAttributes;
        public uint ReparseTag;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct FileRenameInfoLayout
    {
        public uint ReplaceIfExists;
        public nint RootDirectory;
        public uint FileNameLength;
        public char FirstChar;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ServiceStatus
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct QueryServiceConfigW
    {
        public uint ServiceType;
        public uint StartType;
        public uint ErrorControl;
        public nint BinaryPathName;
        public nint LoadOrderGroup;
        public uint TagId;
        public nint Dependencies;
        public nint ServiceStartName;
        public nint DisplayName;
    }

    internal const uint CreateSuspended = 0x00000004u;
    internal const uint CreateNewConsole = 0x00000010u;
    internal const uint CreateUnicodeEnvironment = 0x00000400u;
    internal const uint ExtendedStartupInfoPresent = 0x00080000u;
    internal const uint CreateBreakawayFromJob = 0x01000000u;
    internal const uint CreateNoWindow = 0x08000000u;
    internal const uint StartfUseShowWindow = 0x00000001u;
    internal const uint StartfUseStdHandles = 0x00000100u;
    internal const ushort SwHide = 0;
    internal const nuint ProcThreadAttributeParentProcess = 0x00020000u;
    internal const nuint ProcThreadAttributeHandleList = 0x00020002u;

    internal const uint Logon32LogonInteractive = 2u;
    internal const uint Logon32ProviderDefault = 0u;
    internal const uint PiNoUi = 0x00000001u;
    internal const int TokenPrivilegesClass = 3;
    internal const int TokenSessionIdClass = 12;
    internal const int TokenElevationTypeClass = 18;
    internal const int TokenLinkedTokenClass = 19;
    internal const int TokenElevationClass = 20;
    internal const int TokenUIAccessClass = 26;
    internal const uint TokenElevationTypeDefault = 1u;
    internal const uint TokenElevationTypeFull = 2u;
    internal const uint TokenElevationTypeLimited = 3u;
    internal const uint TokenAssignPrimary = 0x0001u;
    internal const uint TokenDuplicate = 0x0002u;
    internal const uint TokenQuery = 0x0008u;
    internal const uint TokenAdjustPrivileges = 0x0020u;
    internal const uint TokenAdjustDefault = 0x0080u;
    internal const uint TokenAdjustSessionId = 0x0100u;
    internal const uint SePrivilegeEnabled = 0x00000002u;
    internal const uint SePrivilegeRemoved = 0x00000004u;
    internal const uint MaximumAllowed = 0x02000000u;
    internal const int SecurityImpersonation = 2;
    internal const int TokenPrimary = 1;

    internal const uint PipeAccessInbound = 0x00000001u;
    internal const uint PipeAccessOutbound = 0x00000002u;
    internal const uint FileFlagFirstPipeInstance = 0x00080000u;
    internal const uint FileFlagOverlapped = 0x40000000u;
    internal const uint PipeTypeByte = 0x00000000u;
    internal const uint PipeReadmodeByte = 0x00000000u;
    internal const uint PipeWait = 0x00000000u;
    internal const uint PipeRejectRemoteClients = 0x00000008u;
    internal const uint HandleFlagInherit = 0x00000001u;

    internal const uint GenericRead = 0x80000000u;
    internal const uint FileReadAttributes = 0x00000080u;
    internal const uint CreateNew = 1u;
    internal const uint CreateAlways = 2u;
    internal const uint FileAttributeDirectory = 0x00000010u;
    internal const uint FileAttributeNormal = 0x00000080u;
    internal const uint FileAttributeReparsePoint = 0x00000400u;
    internal const uint FileAttributeOffline = 0x00001000u;
    internal const uint FileAttributeRecallOnOpen = 0x00040000u;
    internal const uint FileAttributeRecallOnDataAccess = 0x00400000u;
    internal const uint FileFlagOpenNoRecall = 0x00100000u;
    internal const uint FileFlagOpenReparsePoint = 0x00200000u;
    internal const uint FileTypeDisk = 0x0001u;
    internal const uint VolumeNameDos = 0x00000000u;
    internal const int FileRenameInfoClass = 3;
    internal const int FileDispositionInfoClass = 4;
    internal const int FileAttributeTagInfoClass = 9;
    internal const uint DeleteAccess = 0x00010000u;
    internal const uint ReadControl = 0x00020000u;
    internal const uint WriteDac = 0x00040000u;
    internal const uint SeFileObject = 1u;
    internal const uint DaclSecurityInformation = 0x00000004u;
    internal const uint ReparseTagNameSurrogateBit = 0x20000000u;
    internal const uint IoReparseTagDedup = 0x80000013u;
    internal const uint IoReparseTagWof = 0x80000017u;
    internal const uint IoReparseTagCloudMask = 0xFFFF0FFFu;
    internal const uint IoReparseTagCloudBase = 0x9000001Au;

    internal const int ErrorFileNotFound = 2;
    internal const int ErrorPathNotFound = 3;
    internal const int ErrorAccessDenied = 5;
    internal const int ErrorFileExists = 80;
    internal const int ErrorCantAccessFile = 1920;
    internal const int ErrorAlreadyExists = 183;
    internal const int ErrorLogonFailure = 1326;
    internal const int ErrorAccountRestriction = 1327;
    internal const uint WaitObject0 = 0x00000000u;
    internal const uint WaitTimeout = 0x00000102u;

    internal const uint ProcessTerminate = 0x0001u;
    internal const uint ProcessVmRead = 0x0010u;
    internal const uint ProcessDupHandle = 0x0040u;
    internal const uint ProcessCreateProcess = 0x0080u;
    internal const uint ProcessQueryInformation = 0x0400u;
    internal const uint ProcessQueryLimitedInformation = 0x1000u;
    internal const uint Synchronize = 0x00100000u;
    internal const uint StillActiveExitCode = 259u;
    internal const uint Th32csSnapProcess = 0x00000002u;

    internal const int ErrorInsufficientBuffer = 122;

    internal const uint MiniDumpWithFullMemory = 0x00000002u;
    internal const uint MiniDumpIgnoreInaccessibleMemory = 0x00020000u;

    internal const uint GenericWrite = 0x40000000u;
    internal const uint FileWriteData = 0x00000002u;
    internal const uint FileShareRead = 0x00000001u;
    internal const uint FileShareWrite = 0x00000002u;
    internal const uint FileShareDelete = 0x00000004u;
    internal const uint OpenExisting = 3u;
    internal const uint FileFlagBackupSemantics = 0x02000000u;

    internal const int ErrorMoreData = 234;
    internal const int ObjectNameInformation = 1;
    internal const int ProcessCommandLineInformation = 60;
    internal const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);
    internal const int StatusBufferOverflow = unchecked((int)0x80000005);
    internal const int StatusBufferTooSmall = unchecked((int)0xC0000023);
    internal const uint AssocFNoTruncate = 0x00000020u;
    internal const uint AssocFInitIgnoreUnknown = 0x00000400u;
    internal const int AssocStrCommand = 1;
    internal const int AssocStrExecutable = 2;
    internal const int AssocStrDdeCommand = 7;
    internal const int AssocStrDdeIfExec = 8;
    internal const int AssocStrDelegateExecute = 18;
    internal const int EPointer = unchecked((int)0x80004003);

    internal const uint MoveFileReplaceExisting = 0x00000001u;
    internal const uint MoveFileCopyAllowed = 0x00000002u;

    internal const uint SidTypeUser = 1u;
    internal const int ErrorNoneMapped = 1332;
    internal const int HResultAlreadyExists = unchecked((int)0x800700B7);
    internal const int HResultServiceNotActive = unchecked((int)0x80070426);
    internal const int HResultRpcUnknownInterface = unchecked((int)0x800706B5);
    internal const int HResultRpcServerUnavailable = unchecked((int)0x800706BA);
    internal const int HResultRpcServerTooBusy = unchecked((int)0x800706BB);
    internal const int HResultEptNotRegistered = unchecked((int)0x800706D9);
    internal const uint SddlRevision1 = 1u;
    internal const uint RegOptionVolatile = 0x00000001u;
    internal const uint RegBinary = 3u;
    internal const uint KeyQueryValue = 0x0001u;
    internal const uint KeySetValue = 0x0002u;
    internal const uint KeyWow6464Key = 0x0100u;
    internal const int ErrorSharingViolation = 32;

    internal const uint ScManagerConnect = 0x0001u;
    internal const uint ServiceQueryConfig = 0x0001u;
    internal const uint ServiceChangeConfig = 0x0002u;
    internal const uint ServiceQueryStatus = 0x0004u;
    internal const uint ServiceStop = 0x0020u;
    internal const uint ServiceNoChange = 0xFFFFFFFFu;
    internal const uint ServiceDemandStart = 0x00000003u;
    internal const uint ServiceDisabled = 0x00000004u;
    internal const uint ServiceControlStop = 0x00000001u;
    internal const uint ServiceStartPending = 0x00000002u;
    internal const uint ServiceRunning = 0x00000004u;

    internal static readonly nint s_hkeyLocalMachine = new(unchecked((int)0x80000002));
    internal static readonly nint s_hkeyUsers = new(unchecked((int)0x80000003));

    static GuestSystemNative()
    {
        if (sizeof(nint) == 8 && sizeof(ProcessEntry32W) != 568)
        {
            throw new InvalidOperationException($"ProcessEntry32W size mismatch: {sizeof(ProcessEntry32W)} != 568.");
        }

        if (sizeof(nint) == 8 && sizeof(SecurityAttributes) != 24)
        {
            throw new InvalidOperationException($"SecurityAttributes size mismatch: {sizeof(SecurityAttributes)} != 24.");
        }

        if (sizeof(nint) == 8 && sizeof(ProfileInfoW) != 56)
        {
            throw new InvalidOperationException($"ProfileInfoW size mismatch: {sizeof(ProfileInfoW)} != 56.");
        }

        if (sizeof(ServiceStatus) != 28)
        {
            throw new InvalidOperationException($"ServiceStatus size mismatch: {sizeof(ServiceStatus)} != 28.");
        }

        if (sizeof(nint) == 8 && sizeof(QueryServiceConfigW) != 64)
        {
            throw new InvalidOperationException($"QueryServiceConfigW size mismatch: {sizeof(QueryServiceConfigW)} != 64.");
        }
    }

    [LibraryImport("shell32.dll", EntryPoint = "ShellExecuteExW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ShellExecuteExW(ref ShellExecuteInfoW executeInfo);

    [LibraryImport("kernel32.dll", EntryPoint = "GetProcessId", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetProcessId(SafeKernelHandle processHandle);

    [LibraryImport("kernel32.dll", EntryPoint = "ProcessIdToSessionId", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ProcessIdToSessionId(uint processId, out uint sessionId);

    [LibraryImport("kernel32.dll", EntryPoint = "GetCurrentProcess")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint GetCurrentProcess();

    [LibraryImport("kernel32.dll", EntryPoint = "OpenProcess", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeKernelHandle OpenProcess(
        uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandle,
        uint processId);

    [LibraryImport("kernel32.dll", EntryPoint = "GetExitCodeProcess", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetExitCodeProcess(
        SafeKernelHandle processHandle,
        out uint exitCode);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool QueryFullProcessImageNameW(
        SafeKernelHandle processHandle,
        uint flags,
        char* exeName,
        ref uint size);

    [LibraryImport("kernel32.dll", EntryPoint = "GetProcessTimes", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetProcessTimes(
        SafeKernelHandle processHandle,
        out NativeFileTime creationTime,
        out NativeFileTime exitTime,
        out NativeFileTime kernelTime,
        out NativeFileTime userTime);

    [LibraryImport("kernel32.dll", EntryPoint = "CreateToolhelp32Snapshot", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeKernelHandle CreateToolhelp32Snapshot(
        uint flags,
        uint processId);

    [LibraryImport("kernel32.dll", EntryPoint = "Process32FirstW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool Process32FirstW(
        SafeKernelHandle snapshotHandle,
        ref ProcessEntry32W processEntry);

    [LibraryImport("kernel32.dll", EntryPoint = "Process32NextW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool Process32NextW(
        SafeKernelHandle snapshotHandle,
        ref ProcessEntry32W processEntry);

    [LibraryImport("kernel32.dll", EntryPoint = "InitializeProcThreadAttributeList", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool InitializeProcThreadAttributeList(
        nint attributeList,
        uint attributeCount,
        uint flags,
        ref nuint size);

    [LibraryImport("kernel32.dll", EntryPoint = "UpdateProcThreadAttribute", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool UpdateProcThreadAttribute(
        nint attributeList,
        uint flags,
        nuint attribute,
        void* value,
        nuint size,
        void* previousValue,
        nuint* returnSize);

    [LibraryImport("kernel32.dll", EntryPoint = "DeleteProcThreadAttributeList")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial void DeleteProcThreadAttributeList(nint attributeList);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "CreateProcessW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CreateProcessW(
        string? applicationName,
        char* commandLine,
        nint processAttributes,
        nint threadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandles,
        uint creationFlags,
        nint environment,
        string? currentDirectory,
        ref StartupInfoW startupInfo,
        out ProcessInformation processInformation);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "CreateProcessW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CreateProcessExW(
        string? applicationName,
        char* commandLine,
        nint processAttributes,
        nint threadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandles,
        uint creationFlags,
        nint environment,
        string? currentDirectory,
        ref StartupInfoExW startupInfo,
        out ProcessInformation processInformation);

    [LibraryImport("kernel32.dll", EntryPoint = "ResumeThread", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint ResumeThread(SafeKernelHandle threadHandle);

    [LibraryImport("kernel32.dll", EntryPoint = "TerminateProcess", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool TerminateProcess(SafeKernelHandle processHandle, uint exitCode);

    [LibraryImport("kernel32.dll", EntryPoint = "WaitForSingleObject", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint WaitForSingleObject(SafeKernelHandle handle, uint milliseconds);

    [LibraryImport("kernel32.dll", EntryPoint = "CloseHandle", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CloseHandle(nint handle);

    [LibraryImport("kernel32.dll", EntryPoint = "SetHandleInformation", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool SetHandleInformation(
        SafeFileHandle objectHandle,
        uint mask,
        uint flags);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "CreateNamedPipeW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafePipeHandle CreateNamedPipeW(
        string name,
        uint openMode,
        uint pipeMode,
        uint maxInstances,
        uint outBufferSize,
        uint inBufferSize,
        uint defaultTimeOut,
        SecurityAttributes* securityAttributes);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "CreateFileW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeFileHandle CreateFileSafeHandleW(
        string fileName,
        uint desiredAccess,
        uint shareMode,
        SecurityAttributes* securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        nint templateFile);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "CreateDirectoryW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CreateDirectoryW(
        string pathName,
        nint securityAttributes);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFileType", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetFileType(SafeFileHandle fileHandle);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFileInformationByHandle", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetFileInformationByHandle(
        SafeFileHandle fileHandle,
        out ByHandleFileInformation fileInformation);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetFileInformationByHandleEx(
        SafeFileHandle fileHandle,
        int fileInformationClass,
        void* fileInformation,
        uint bufferSize);

    [LibraryImport("kernel32.dll", EntryPoint = "SetFileInformationByHandle", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool SetFileInformationByHandle(
        SafeFileHandle fileHandle,
        int fileInformationClass,
        void* fileInformation,
        uint bufferSize);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetFinalPathNameByHandleW(
        SafeFileHandle fileHandle,
        char* filePath,
        uint filePathLength,
        uint flags);

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "LogonUserW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool LogonUserW(
        string username,
        string? domain,
        string password,
        uint logonType,
        uint logonProvider,
        out SafeKernelHandle tokenHandle);

    [LibraryImport("advapi32.dll", EntryPoint = "GetTokenInformation", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetTokenInformation(
        SafeKernelHandle tokenHandle,
        int tokenInformationClass,
        void* tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);

    [LibraryImport("advapi32.dll", EntryPoint = "SetTokenInformation", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool SetTokenInformation(
        SafeKernelHandle tokenHandle,
        int tokenInformationClass,
        void* tokenInformation,
        uint tokenInformationLength);

    [LibraryImport("advapi32.dll", EntryPoint = "DuplicateTokenEx", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool DuplicateTokenEx(
        SafeKernelHandle existingToken,
        uint desiredAccess,
        nint tokenAttributes,
        int impersonationLevel,
        int tokenType,
        out SafeKernelHandle newToken);

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "CreateProcessAsUserW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CreateProcessAsUserW(
        SafeKernelHandle tokenHandle,
        string? applicationName,
        char* commandLine,
        nint processAttributes,
        nint threadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandles,
        uint creationFlags,
        nint environment,
        string? currentDirectory,
        ref StartupInfoW startupInfo,
        out ProcessInformation processInformation);

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "CreateProcessAsUserW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CreateProcessAsUserExW(
        SafeKernelHandle tokenHandle,
        string? applicationName,
        char* commandLine,
        nint processAttributes,
        nint threadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandles,
        uint creationFlags,
        nint environment,
        string? currentDirectory,
        ref StartupInfoExW startupInfo,
        out ProcessInformation processInformation);

    [LibraryImport("userenv.dll", EntryPoint = "LoadUserProfileW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool LoadUserProfileW(
        SafeKernelHandle tokenHandle,
        ref ProfileInfoW profileInfo);

    [LibraryImport("userenv.dll", EntryPoint = "UnloadUserProfile", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool UnloadUserProfile(
        SafeKernelHandle tokenHandle,
        nint profileHandle);

    [LibraryImport("userenv.dll", EntryPoint = "CreateEnvironmentBlock", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CreateEnvironmentBlock(
        out nint environment,
        SafeKernelHandle tokenHandle,
        [MarshalAs(UnmanagedType.Bool)] bool inherit);

    [LibraryImport("userenv.dll", EntryPoint = "DestroyEnvironmentBlock", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool DestroyEnvironmentBlock(nint environment);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "CreateFileW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeKernelHandle CreateFileW(
        string fileName,
        uint desiredAccess,
        uint shareMode,
        nint securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        nint templateFile);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "SetFileShortNameW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool SetFileShortNameW(SafeKernelHandle fileHandle, string shortName);

    [LibraryImport("kernel32.dll", EntryPoint = "FlushFileBuffers", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool FlushFileBuffers(SafeKernelHandle fileHandle);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "MoveFileExW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool MoveFileExW(
        string existingFileName,
        string newFileName,
        uint flags);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "QueryDosDeviceW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint QueryDosDeviceW(
        string? deviceName,
        char* targetPath,
        uint maxChars);

    [LibraryImport("advapi32.dll", EntryPoint = "GetSecurityInfo")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetSecurityInfo(
        SafeFileHandle handle,
        uint objectType,
        uint securityInfo,
        nint ppsidOwner,
        nint ppsidGroup,
        nint ppDacl,
        nint ppSacl,
        out nint ppSecurityDescriptor);

    [LibraryImport("advapi32.dll", EntryPoint = "GetSecurityDescriptorLength")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetSecurityDescriptorLength(nint securityDescriptor);

    [LibraryImport("advapi32.dll", EntryPoint = "SetSecurityInfo")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint SetSecurityInfo(
        SafeFileHandle handle,
        uint objectType,
        uint securityInfo,
        nint psidOwner,
        nint psidGroup,
        void* pDacl,
        nint pSacl);

    [LibraryImport("kernel32.dll", EntryPoint = "LocalFree", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint LocalFree(nint memoryHandle);

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "LookupAccountNameW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool LookupAccountNameW(
        string? systemName,
        string accountName,
        void* sid,
        ref uint sidByteLength,
        char* referencedDomainName,
        ref uint referencedDomainNameCharLength,
        out uint sidNameUse);

    [LibraryImport("advapi32.dll", EntryPoint = "ConvertSidToStringSidW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ConvertSidToStringSidW(
        void* sid,
        out nint stringSid);

    [LibraryImport(
        "userenv.dll",
        EntryPoint = "CreateProfile",
        StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int CreateProfile(
        string userSid,
        string userName,
        char* profilePath,
        uint profilePathCharLength);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenProcessToken", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool OpenProcessToken(
        nint processHandle,
        uint desiredAccess,
        out SafeKernelHandle tokenHandle);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenProcessToken", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool OpenProcessToken(
        SafeKernelHandle processHandle,
        uint desiredAccess,
        out SafeKernelHandle tokenHandle);

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "LookupPrivilegeValueW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool LookupPrivilegeValueW(
        string? systemName,
        string privilegeName,
        out Luid luid);

    [LibraryImport("advapi32.dll", EntryPoint = "AdjustTokenPrivileges", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool AdjustTokenPrivileges(
        SafeKernelHandle tokenHandle,
        [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
        TokenPrivileges* newState,
        uint bufferLength,
        TokenPrivileges* previousState,
        uint* returnLength);

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "InitiateSystemShutdownExW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool InitiateSystemShutdownExW(
        string? machineName,
        string? message,
        uint timeoutSeconds,
        [MarshalAs(UnmanagedType.Bool)] bool forceAppsClosed,
        [MarshalAs(UnmanagedType.Bool)] bool rebootAfterShutdown,
        uint reason);

    [LibraryImport("advapi32.dll", EntryPoint = "RegFlushKey")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int RegFlushKey(nint keyHandle);

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string stringSecurityDescriptor,
        uint stringSdRevision,
        out nint securityDescriptor,
        out uint securityDescriptorSize);

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "RegCreateKeyExW",
        StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int RegCreateKeyExW(
        nint hKey,
        string lpSubKey,
        uint reserved,
        string? lpClass,
        uint dwOptions,
        uint samDesired,
        SecurityAttributes* lpSecurityAttributes,
        out nint phkResult,
        out uint lpdwDisposition);

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "RegOpenKeyExW",
        StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int RegOpenKeyExW(
        nint hKey,
        string lpSubKey,
        uint ulOptions,
        uint samDesired,
        out nint phkResult);

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "RegSetValueExW",
        StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int RegSetValueExW(
        nint hKey,
        string lpValueName,
        uint reserved,
        uint dwType,
        byte* lpData,
        uint cbData);

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "RegQueryValueExW",
        StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int RegQueryValueExW(
        nint hKey,
        string lpValueName,
        nint reserved,
        out uint lpType,
        byte* lpData,
        ref uint lpcbData);

    [LibraryImport("advapi32.dll", EntryPoint = "RegCloseKey")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int RegCloseKey(nint hKey);

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "RegLoadKeyW",
        StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int RegLoadKeyW(nint hKey, string lpSubKey, string lpFile);

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "RegUnLoadKeyW",
        StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int RegUnLoadKeyW(nint hKey, string lpSubKey);

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "OpenSCManagerW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeScHandle OpenSCManagerW(
        string? machineName,
        string? databaseName,
        uint desiredAccess);

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "OpenServiceW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeScHandle OpenServiceW(
        SafeScHandle scManager,
        string serviceName,
        uint desiredAccess);

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "ChangeServiceConfigW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ChangeServiceConfigW(
        SafeScHandle service,
        uint serviceType,
        uint startType,
        uint errorControl,
        string? binaryPathName,
        string? loadOrderGroup,
        nint tagId,
        string? dependencies,
        string? serviceStartName,
        string? password,
        string? displayName);

    [LibraryImport("advapi32.dll", EntryPoint = "QueryServiceConfigW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool QueryServiceConfig(
        SafeScHandle service,
        void* serviceConfig,
        uint bufSize,
        out uint bytesNeeded);

    [LibraryImport("advapi32.dll", EntryPoint = "QueryServiceStatus", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool QueryServiceStatus(
        SafeScHandle service,
        out ServiceStatus serviceStatus);

    [LibraryImport("advapi32.dll", EntryPoint = "ControlService", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ControlService(
        SafeScHandle service,
        uint control,
        out ServiceStatus serviceStatus);

    [LibraryImport("advapi32.dll", EntryPoint = "CloseServiceHandle", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CloseServiceHandle(nint scObject);

    [LibraryImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool DnsFlushResolverCache();

    [LibraryImport("dbghelp.dll", EntryPoint = "MiniDumpWriteDump", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool MiniDumpWriteDump(
        SafeKernelHandle processHandle,
        uint processId,
        SafeFileHandle fileHandle,
        uint dumpType,
        nint exceptionParam,
        nint userStreamParam,
        nint callbackParam);

    [LibraryImport("kernel32.dll", EntryPoint = "FindFirstVolumeW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeFindVolumeHandle FindFirstVolumeW(
        char* volumeName,
        uint bufferLength);

    [LibraryImport("kernel32.dll", EntryPoint = "FindNextVolumeW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool FindNextVolumeW(
        SafeFindVolumeHandle findVolume,
        char* volumeName,
        uint bufferLength);

    [LibraryImport("kernel32.dll", EntryPoint = "FindVolumeClose", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool FindVolumeClose(nint findVolume);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "GetVolumePathNamesForVolumeNameW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetVolumePathNamesForVolumeNameW(
        string volumeName,
        char* volumePathNames,
        uint bufferLength,
        out uint returnLength);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "GetVolumeNameForVolumeMountPointW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetVolumeNameForVolumeMountPointW(
        string volumeMountPoint,
        char* volumeName,
        uint bufferLength);

    [LibraryImport("ntdll.dll", EntryPoint = "NtQueryObject")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtQueryObject(
        SafeKernelHandle handle,
        int objectInformationClass,
        void* objectInformation,
        uint objectInformationLength,
        out uint returnLength);

    [LibraryImport("ntdll.dll", EntryPoint = "NtQueryInformationProcess")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtQueryInformationProcess(
        SafeKernelHandle processHandle,
        int processInformationClass,
        void* processInformation,
        uint processInformationLength,
        out uint returnLength);

    [LibraryImport(
        "shlwapi.dll",
        EntryPoint = "AssocQueryStringW",
        StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int AssocQueryStringW(
        uint flags,
        int str,
        string assoc,
        string? extra,
        char* pszOut,
        ref uint pcchOut);

    internal static string? TryQueryProcessCommandLine(int processId)
    {
        if (processId <= 0)
        {
            return null;
        }

        using SafeKernelHandle handle = OpenProcess(
            ProcessQueryLimitedInformation,
            inheritHandle: false,
            (uint)processId);

        if (handle.IsInvalid)
        {
            return null;
        }

        return QueryKernelUnicodeString(handle, isObjectName: false);
    }

    internal static DateTimeOffset? TryGetProcessCreationTimeUtc(int processId)
    {
        if (processId <= 0)
        {
            return null;
        }

        using SafeKernelHandle handle = OpenProcess(
            ProcessQueryLimitedInformation,
            inheritHandle: false,
            (uint)processId);

        return handle.IsInvalid ? null : TryGetProcessCreationTimeUtc(handle);
    }

    internal static DateTimeOffset? TryGetProcessCreationTimeUtc(SafeKernelHandle handle)
    {
        ArgumentNullException.ThrowIfNull(handle);

        if (!GetProcessTimes(handle, out NativeFileTime creationTime, out _, out _, out _))
        {
            return null;
        }

        long fileTime = creationTime.ToInt64();
        return fileTime > 0 ? DateTimeOffset.FromFileTime(fileTime).ToUniversalTime() : null;
    }

    internal static string? TryQueryObjectName(SafeKernelHandle handle)
    {
        if (handle is null || handle.IsInvalid || handle.IsClosed)
        {
            return null;
        }

        return QueryKernelUnicodeString(handle, isObjectName: true);
    }

    internal static string? TryQueryFirstDosDeviceTarget(string dosDeviceName)
    {
        if (string.IsNullOrWhiteSpace(dosDeviceName))
        {
            return null;
        }

        const uint MaxTargetChars = 512;
        char* buffer = stackalloc char[(int)MaxTargetChars];
        uint written = QueryDosDeviceW(dosDeviceName, buffer, MaxTargetChars);
        if (written == 0)
        {
            return null;
        }

        int firstLength = 0;
        while (firstLength < (int)written && buffer[firstLength] != '\0')
        {
            firstLength++;
        }

        return firstLength > 0 ? new string(buffer, 0, firstLength).TrimEnd('\\') : null;
    }

    internal static string? TryResolveAssociatedExecutable(string extension)
    {
        if (string.IsNullOrWhiteSpace(extension))
        {
            return null;
        }

        string normalizedExtension = extension.Trim();
        if (!normalizedExtension.StartsWith('.'))
        {
            return null;
        }

        return QueryAssocString(normalizedExtension, AssocStrExecutable, "open", AssocFNoTruncate)
            ?? QueryAssocString(normalizedExtension, AssocStrExecutable, verb: null, AssocFNoTruncate);
    }

    internal static bool TryResolveAssociatedOpenCommand(
        string extension,
        out string executablePath,
        out string commandTemplate)
    {
        executablePath = string.Empty;
        commandTemplate = string.Empty;

        if (string.IsNullOrWhiteSpace(extension))
        {
            return false;
        }

        string normalizedExtension = extension.Trim();
        if (!normalizedExtension.StartsWith('.'))
        {
            return false;
        }

        const uint Flags = AssocFNoTruncate | AssocFInitIgnoreUnknown;
        string? verb = "open";
        string? rawCommand = QueryAssocString(normalizedExtension, AssocStrCommand, verb, Flags);
        if (string.IsNullOrWhiteSpace(rawCommand))
        {
            verb = null;
            rawCommand = QueryAssocString(normalizedExtension, AssocStrCommand, verb: null, Flags);
            if (string.IsNullOrWhiteSpace(rawCommand))
            {
                return false;
            }
        }

        // Skip DelegateExecute (MSIX/UWP/COM handlers such as Windows 11 Store Notepad or Photos)
        // and DDE handlers so ShellExecuteExW preserves full shell activation semantics; ETW-driven
        // live-process injection handles those processes immediately after activation.
        if (!string.IsNullOrWhiteSpace(QueryAssocString(normalizedExtension, AssocStrDelegateExecute, verb, Flags))
            || !string.IsNullOrWhiteSpace(QueryAssocString(normalizedExtension, AssocStrDdeCommand, verb, Flags))
            || !string.IsNullOrWhiteSpace(QueryAssocString(normalizedExtension, AssocStrDdeIfExec, verb, Flags)))
        {
            return false;
        }

        string? rawExecutable = QueryAssocString(normalizedExtension, AssocStrExecutable, verb, Flags);
        if (string.IsNullOrWhiteSpace(rawExecutable))
        {
            return false;
        }

        string expandedExecutable = Environment.ExpandEnvironmentVariables(rawExecutable.Trim()).Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(expandedExecutable)
            || !expandedExecutable.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string exeFileName = Path.GetFileName(expandedExecutable);
        if (string.Equals(exeFileName, "OpenWith.exe", StringComparison.OrdinalIgnoreCase)
            || !File.Exists(expandedExecutable))
        {
            return false;
        }

        executablePath = expandedExecutable;
        commandTemplate = rawCommand.Trim();
        return true;
    }

    private static string? QueryAssocString(string extension, int assocStr, string? verb, uint flags)
    {
        const uint StackChars = 512;
        const uint MaxAssocChars = 32768;
        char* stackBuffer = stackalloc char[(int)StackChars];
        uint charCount = StackChars;

        int hr = AssocQueryStringW(
            flags,
            assocStr,
            extension,
            verb,
            stackBuffer,
            ref charCount);

        if (hr == 0)
        {
            return ReadNullTerminatedString(stackBuffer, (int)Math.Min(charCount, StackChars));
        }

        if ((hr == EPointer || charCount > StackChars) && charCount > 0 && charCount <= MaxAssocChars)
        {
            uint heapChars = Math.Max(charCount, StackChars * 2u);
            char* heapBuffer = (char*)NativeMemory.Alloc(heapChars, (nuint)sizeof(char));
            try
            {
                uint queryChars = heapChars;
                hr = AssocQueryStringW(
                    flags,
                    assocStr,
                    extension,
                    verb,
                    heapBuffer,
                    ref queryChars);

                if (hr == 0)
                {
                    return ReadNullTerminatedString(heapBuffer, (int)Math.Min(queryChars, heapChars));
                }
            }
            finally
            {
                NativeMemory.Free(heapBuffer);
            }
        }

        return null;
    }

    internal static bool TryQueryServiceStartType(string serviceName, out uint startType)
    {
        startType = ServiceNoChange;
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(serviceName))
        {
            return false;
        }

        using SafeScHandle scManager = OpenSCManagerW(
            machineName: null,
            databaseName: null,
            ScManagerConnect);
        if (scManager.IsInvalid)
        {
            return false;
        }

        using SafeScHandle serviceHandle = OpenServiceW(
            scManager,
            serviceName,
            ServiceQueryConfig);
        if (serviceHandle.IsInvalid)
        {
            return false;
        }

        const uint StackBytes = 1024u;
        const uint MaxConfigBytes = 65536u;
        byte* stackBuffer = stackalloc byte[(int)StackBytes];
        if (QueryServiceConfig(serviceHandle, stackBuffer, StackBytes, out uint bytesNeeded))
        {
            startType = ((QueryServiceConfigW*)stackBuffer)->StartType;
            return true;
        }

        if (Marshal.GetLastWin32Error() != ErrorInsufficientBuffer
            || bytesNeeded < (uint)sizeof(QueryServiceConfigW)
            || bytesNeeded > MaxConfigBytes)
        {
            return false;
        }

        byte* heapBuffer = (byte*)NativeMemory.Alloc(bytesNeeded);
        try
        {
            if (QueryServiceConfig(serviceHandle, heapBuffer, bytesNeeded, out _))
            {
                startType = ((QueryServiceConfigW*)heapBuffer)->StartType;
                return true;
            }
        }
        finally
        {
            NativeMemory.Free(heapBuffer);
        }

        return false;
    }

    private static string? QueryKernelUnicodeString(SafeKernelHandle handle, bool isObjectName)
    {
        const uint MaxBufferBytes = 262144u;
        const uint InitialBytes = 1024u;
        byte* stackBuffer = stackalloc byte[(int)InitialBytes];

        int status = InvokeUnicodeQuery(handle, isObjectName, stackBuffer, InitialBytes, out uint requiredBytes);
        if (status >= 0)
        {
            return ExtractUnicodeStringFromBuffer(stackBuffer, InitialBytes);
        }

        if (!IsBufferTooSmallNtStatus(status))
        {
            return null;
        }

        uint currentBytes = Math.Max(InitialBytes * 2u, requiredBytes);
        for (int attempt = 0; attempt < 2 && currentBytes <= MaxBufferBytes; attempt++)
        {
            byte* heapBuffer = (byte*)NativeMemory.Alloc(currentBytes);
            try
            {
                status = InvokeUnicodeQuery(handle, isObjectName, heapBuffer, currentBytes, out requiredBytes);
                if (status >= 0)
                {
                    return ExtractUnicodeStringFromBuffer(heapBuffer, currentBytes);
                }

                if (!IsBufferTooSmallNtStatus(status))
                {
                    return null;
                }

                currentBytes = Math.Max(currentBytes * 2u, requiredBytes);
            }
            finally
            {
                NativeMemory.Free(heapBuffer);
            }
        }

        return null;
    }

    private static int InvokeUnicodeQuery(
        SafeKernelHandle handle,
        bool isObjectName,
        void* buffer,
        uint bufferBytes,
        out uint requiredBytes) =>
        isObjectName
            ? NtQueryObject(handle, ObjectNameInformation, buffer, bufferBytes, out requiredBytes)
            : NtQueryInformationProcess(handle, ProcessCommandLineInformation, buffer, bufferBytes, out requiredBytes);

    private static bool IsBufferTooSmallNtStatus(int status) =>
        status is StatusInfoLengthMismatch or StatusBufferOverflow or StatusBufferTooSmall;

    private static string? ExtractUnicodeStringFromBuffer(byte* buffer, uint bufferBytes)
    {
        if (buffer is null || bufferBytes < (uint)sizeof(UnicodeString))
        {
            return null;
        }

        UnicodeString* unicode = (UnicodeString*)buffer;
        if (unicode->Length == 0 || unicode->Buffer == nint.Zero)
        {
            return null;
        }

        nuint bufferStart = (nuint)buffer;
        nuint bufferEnd = bufferStart + bufferBytes;
        nuint stringStart = (nuint)unicode->Buffer;
        if (stringStart < bufferStart || stringStart >= bufferEnd || unicode->Length > bufferEnd - stringStart)
        {
            return null;
        }

        int charCount = unicode->Length / sizeof(char);
        return charCount > 0 ? new string((char*)unicode->Buffer, 0, charCount) : null;
    }

    private static string? ReadNullTerminatedString(char* buffer, int maxChars)
    {
        if (buffer is null || maxChars <= 0)
        {
            return null;
        }

        int length = 0;
        while (length < maxChars && buffer[length] != '\0')
        {
            length++;
        }

        if (length == 0)
        {
            return null;
        }

        string value = new(buffer, 0, length);
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }
}
