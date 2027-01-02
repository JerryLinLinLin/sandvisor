using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Sandvisor.Core.Interop;

[StructLayout(LayoutKind.Sequential)]
internal struct FILETIME
{
    public uint dwLowDateTime;
    public uint dwHighDateTime;
}

[StructLayout(LayoutKind.Sequential)]
internal struct BY_HANDLE_FILE_INFORMATION
{
    public uint dwFileAttributes;
    public FILETIME ftCreationTime;
    public FILETIME ftLastAccessTime;
    public FILETIME ftLastWriteTime;
    public uint dwVolumeSerialNumber;
    public uint nFileSizeHigh;
    public uint nFileSizeLow;
    public uint nNumberOfLinks;
    public uint nFileIndexHigh;
    public uint nFileIndexLow;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FILE_ATTRIBUTE_TAG_INFO
{
    public uint FileAttributes;
    public uint ReparseTag;
}

[StructLayout(LayoutKind.Sequential)]
internal struct IO_STATUS_BLOCK
{
    public nint StatusOrPointer;
    public nuint Information;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct UNICODE_STRING
{
    public ushort Length;
    public ushort MaximumLength;
    public char* Buffer;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FILE_PIPE_LOCAL_INFORMATION
{
    public uint NamedPipeType;
    public uint NamedPipeConfiguration;
    public uint MaximumInstances;
    public uint CurrentInstances;
    public uint InboundQuota;
    public uint ReadDataAvailable;
    public uint OutboundQuota;
    public uint WriteQuotaAvailable;
    public uint NamedPipeState;
    public uint NamedPipeEnd;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FILE_RENAME_INFO_LAYOUT
{
    public uint ReplaceIfExists;
    public nint RootDirectory;
    public uint FileNameLength;
    public char FirstChar;
}

internal static partial class Kernel32
{
    internal const uint ProcessQueryLimitedInformation = 0x1000u;

    internal const uint GenericRead = 0x80000000u;
    internal const uint GenericWrite = 0x40000000u;
    internal const uint DeleteAccess = 0x00010000u;
    internal const uint Synchronize = 0x00100000u;
    internal const uint FileListDirectory = 0x00000001u;
    internal const uint FileAddFile = 0x00000002u;
    internal const uint FileAddSubdirectory = 0x00000004u;
    internal const uint FileReadAttributes = 0x00000080u;
    internal const uint FileShareRead = 0x00000001u;
    internal const uint FileShareWrite = 0x00000002u;
    internal const uint FileShareDelete = 0x00000004u;
    internal const uint CreateNew = 1u;
    internal const uint OpenExisting = 3u;
    internal const uint FileAttributeDirectory = 0x00000010u;
    internal const uint FileAttributeNormal = 0x00000080u;
    internal const uint FileAttributeReparsePoint = 0x00000400u;
    internal const uint FileFlagOpenReparsePoint = 0x00200000u;
    internal const uint FileFlagBackupSemantics = 0x02000000u;
    internal const uint FileFlagDeleteOnClose = 0x04000000u;
    internal const uint FileFlagOverlapped = 0x40000000u;
    internal const uint FileTypeDisk = 0x0001u;
    internal const uint VolumeNameDos = 0x00000000u;
    internal const int ComputerNameDnsFullyQualified = 3;
    internal const int FileRenameInfoClass = 3;
    internal const int FileDispositionInfoClass = 4;
    internal const int FileAttributeTagInfoClass = 9;
    internal const uint ReparseTagNameSurrogateBit = 0x20000000u;
    internal const uint IoReparseTagDedup = 0x80000013u;
    internal const uint IoReparseTagWof = 0x80000017u;
    internal const uint IoReparseTagCloudMask = 0xFFFF0FFFu;
    internal const uint IoReparseTagCloudBase = 0x9000001Au;

    internal const int ErrorFileNotFound = 2;
    internal const int ErrorPathNotFound = 3;
    internal const int ErrorAccessDenied = 5;
    internal const int ErrorFileExists = 80;
    internal const int ErrorInsufficientBuffer = 122;
    internal const int ErrorAlreadyExists = 183;

    internal const uint FilePipeLocalInformationClass = 24u;
    internal const uint FilePipeConnectedState = 3u;

    private const string Kernel32Dll = "kernel32.dll";
    private const string NtdllDll = "ntdll.dll";

    [LibraryImport(Kernel32Dll, EntryPoint = "CloseHandle", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CloseHandle(nint hObject);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetNamedPipeClientProcessId", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetNamedPipeClientProcessId(
        SafePipeHandle pipe,
        out uint clientProcessId);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetNamedPipeServerProcessId", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetNamedPipeServerProcessId(
        SafePipeHandle pipe,
        out uint serverProcessId);

    [LibraryImport(Kernel32Dll, EntryPoint = "OpenProcess", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeKernelHandle OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwProcessId);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetCurrentProcess")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint GetCurrentProcess();

    [LibraryImport(Kernel32Dll, EntryPoint = "GetCurrentThread")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint GetCurrentThread();

    [LibraryImport(Kernel32Dll, EntryPoint = "LocalFree", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint LocalFree(nint hMem);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetProcessTimes", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetProcessTimes(
        SafeKernelHandle hProcess,
        out FILETIME lpCreationTime,
        out FILETIME lpExitTime,
        out FILETIME lpKernelTime,
        out FILETIME lpUserTime);

    [LibraryImport(Kernel32Dll, EntryPoint = "QueryFullProcessImageNameW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool QueryFullProcessImageNameW(
        SafeKernelHandle hProcess,
        uint dwFlags,
        char* lpExeName,
        ref uint lpdwSize);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetComputerNameExW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool GetComputerNameExW(
        int nameType,
        char* lpBuffer,
        ref uint nSize);

    [LibraryImport(Kernel32Dll, EntryPoint = "CreateFileW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [LibraryImport(Kernel32Dll, EntryPoint = "CreateFileW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeKernelHandle CreateDeviceHandleW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [LibraryImport(Kernel32Dll, EntryPoint = "CreateDirectoryW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CreateDirectoryW(
        string lpPathName,
        nint lpSecurityAttributes);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetFileType", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetFileType(SafeFileHandle hFile);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetFileInformationByHandle", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetFileInformationByHandle(
        SafeFileHandle hFile,
        out BY_HANDLE_FILE_INFORMATION lpFileInformation);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetFileInformationByHandleEx", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool GetFileInformationByHandleEx(
        SafeFileHandle hFile,
        int fileInformationClass,
        void* lpFileInformation,
        uint dwBufferSize);

    [LibraryImport(Kernel32Dll, EntryPoint = "SetFileInformationByHandle", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool SetFileInformationByHandle(
        SafeFileHandle hFile,
        int fileInformationClass,
        void* lpFileInformation,
        uint dwBufferSize);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetFinalPathNameByHandleW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial uint GetFinalPathNameByHandleW(
        SafeFileHandle hFile,
        char* lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    [LibraryImport(Kernel32Dll, EntryPoint = "DeviceIoControl", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool DeviceIoControl(
        SafeKernelHandle hDevice,
        uint dwIoControlCode,
        void* lpInBuffer,
        uint nInBufferSize,
        void* lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        nint lpOverlapped);

    [LibraryImport(Kernel32Dll, EntryPoint = "DeviceIoControl", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        void* lpInBuffer,
        uint nInBufferSize,
        void* lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        nint lpOverlapped);

    [LibraryImport(Kernel32Dll, EntryPoint = "FlushFileBuffers", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool FlushFileBuffers(SafeKernelHandle hFile);

    [LibraryImport(Kernel32Dll, EntryPoint = "GetDiskFreeSpaceExW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetDiskFreeSpaceExW(
        string? lpDirectoryName,
        out ulong lpFreeBytesAvailableToCaller,
        out ulong lpTotalNumberOfBytes,
        out ulong lpTotalNumberOfFreeBytes);

    [LibraryImport(NtdllDll, EntryPoint = "NtQueryInformationFile")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial int NtQueryInformationFile(
        nint fileHandle,
        out IO_STATUS_BLOCK ioStatusBlock,
        void* fileInformation,
        uint length,
        uint fileInformationClass);

    [LibraryImport(NtdllDll, EntryPoint = "NtQueryDirectoryFile")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial int NtQueryDirectoryFile(
        SafeFileHandle fileHandle,
        nint eventHandle,
        nint apcRoutine,
        nint apcContext,
        out IO_STATUS_BLOCK ioStatusBlock,
        void* fileInformation,
        uint length,
        uint fileInformationClass,
        byte returnSingleEntry,
        UNICODE_STRING* fileName,
        byte restartScan);

    [LibraryImport(NtdllDll, EntryPoint = "RtlNtStatusToDosError")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint RtlNtStatusToDosError(int status);
}
