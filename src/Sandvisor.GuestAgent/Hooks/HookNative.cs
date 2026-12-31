using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;

namespace Sandvisor.GuestAgent.Hooks;

internal sealed class SafeMappedSectionViewHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public SafeMappedSectionViewHandle()
        : base(ownsHandle: true)
    {
    }

    public SafeMappedSectionViewHandle(nint baseAddress, bool ownsHandle = true)
        : base(ownsHandle)
    {
        SetHandle(baseAddress);
    }

    protected override bool ReleaseHandle()
    {
        return HookNative.NtUnmapViewOfSection(HookNative.CurrentProcessPseudoHandle, handle) >= 0;
    }
}

internal sealed class HookKernelWaitHandle : WaitHandle
{
    private readonly SafeKernelHandle _kernelHandle;
    private int _refAdded;

    public HookKernelWaitHandle(SafeKernelHandle kernelHandle)
    {
        ArgumentNullException.ThrowIfNull(kernelHandle);
        _kernelHandle = kernelHandle;
        bool added = false;
        _kernelHandle.DangerousAddRef(ref added);
        if (added)
        {
            Volatile.Write(ref _refAdded, 1);
        }

        SafeWaitHandle = new SafeWaitHandle(_kernelHandle.DangerousGetHandle(), ownsHandle: false);
    }

    protected override void Dispose(bool explicitDisposing)
    {
        base.Dispose(explicitDisposing);
        if (Interlocked.Exchange(ref _refAdded, 0) != 0)
        {
            _kernelHandle.DangerousRelease();
        }
    }
}

internal static unsafe partial class HookNative
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct ObjectAttributes
    {
        public uint Length;
        public nint RootDirectory;
        public nint ObjectName;
        public uint Attributes;
        public nint SecurityDescriptor;
        public nint SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ClientId
    {
        public nint UniqueProcess;
        public nint UniqueThread;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct CfgCallTargetInfo
    {
        public nuint Offset;
        public nuint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct MemoryBasicInformation
    {
        public nint BaseAddress;
        public nint AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public ushort Reserved0;
        public nuint RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
        public uint Reserved1;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ThreadEntry32
    {
        public uint Size;
        public uint Usage;
        public uint ThreadId;
        public uint OwnerProcessId;
        public int BasePriority;
        public int DeltaPriority;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ProcessBasicInformation
    {
        public int ExitStatus;
        public nint PebBaseAddress;
        public nuint AffinityMask;
        public int BasePriority;
        public nuint UniqueProcessId;
        public nuint InheritedFromUniqueProcessId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ThreadBasicInformation
    {
        public int ExitStatus;
        public nint TebBaseAddress;
        public ClientId ClientId;
        public nuint AffinityMask;
        public int Priority;
        public int BasePriority;
    }

    [StructLayout(LayoutKind.Explicit, Size = 56)]
    internal struct PublicObjectBasicInformation
    {
        [FieldOffset(0)] public uint Attributes;
        [FieldOffset(4)] public uint GrantedAccess;
        [FieldOffset(8)] public uint HandleCount;
        [FieldOffset(12)] public uint PointerCount;
    }

    [StructLayout(LayoutKind.Explicit, Size = 128)]
    internal struct ProcessTelemetryIdInformation
    {
        [FieldOffset(0)] public uint HeaderSize;
        [FieldOffset(4)] public uint ProcessId;
        [FieldOffset(8)] public ulong ProcessStartKey;
        [FieldOffset(16)] public ulong CreateTime;
    }

    [StructLayout(LayoutKind.Explicit, Size = 64)]
    internal struct ImageDosHeader
    {
        [FieldOffset(0)] public ushort Magic;
        [FieldOffset(60)] public int LfaNew;
    }

    [StructLayout(LayoutKind.Explicit, Size = 40)]
    internal struct ImageExportDirectory
    {
        [FieldOffset(20)] public uint NumberOfFunctions;
        [FieldOffset(24)] public uint NumberOfNames;
        [FieldOffset(28)] public uint AddressOfFunctions;
        [FieldOffset(32)] public uint AddressOfNames;
        [FieldOffset(36)] public uint AddressOfNameOrdinals;
    }

    internal static readonly nint CurrentProcessPseudoHandle = new(-1);
    internal static readonly nint InvalidHandleValue = new(-1);

    internal const uint SectionAllAccess = 0x000F001Fu;
    internal const uint SectionMapWrite = 0x0002u;
    internal const uint SectionMapRead = 0x0004u;
    internal const uint SecCommit = 0x08000000u;
    internal const uint SecImage = 0x01000000u;
    internal const uint SecImageNoExecute = 0x11000000u;

    internal const uint ViewUnmap = 2u;

    internal const uint MemCommit = 0x00001000u;
    internal const uint MemReserve = 0x00002000u;
    internal const uint MemRelease = 0x00008000u;
    internal const uint MemImage = 0x01000000u;

    internal const uint PageNoAccess = 0x01u;
    internal const uint PageReadOnly = 0x02u;
    internal const uint PageReadWrite = 0x04u;
    internal const uint PageExecuteRead = 0x20u;
    internal const uint PageGuard = 0x100u;

    internal const uint FileMapRead = 0x0004u;
    internal const uint GenericRead = 0x80000000u;
    internal const uint FileShareRead = 0x00000001u;
    internal const uint OpenExisting = 3u;
    internal const uint FileAttributeNormal = 0x00000080u;

    internal const uint EventModifyState = 0x0002u;
    internal const uint Synchronize = 0x00100000u;

    internal const uint ProcessAllAccess = 0x001FFFFFu;
    internal const uint ProcessCreateThread = 0x0002u;
    internal const uint ProcessVmRead = 0x0010u;
    internal const uint ProcessVmWrite = 0x0020u;
    internal const uint ProcessDupHandle = 0x0040u;
    internal const uint ProcessSetInformation = 0x0200u;
    internal const uint ProcessQueryLimitedInformation = 0x1000u;
    internal const uint ThreadAllAccess = 0x001FFFFFu;
    internal const uint ThreadSuspendResume = 0x0002u;
    internal const uint ThreadSetContext = 0x0010u;
    internal const uint ThreadQueryLimitedInformation = 0x0800u;

    internal const uint DuplicateCloseSource = 0x00000001u;
    internal const uint DuplicateSameAccess = 0x00000002u;

    internal const uint TokenQuery = 0x0008u;
    internal const int TokenIsAppContainerClass = 29;

    internal const int ObjectBasicInformationClass = 0;
    internal const int ProcessBasicInformationClass = 0;
    internal const int ProcessDynamicCodePolicy = 2;
    internal const int ProcessSignaturePolicy = 8;
    internal const int ProcessWow64InformationClass = 26;
    internal const int ProcessProtectionInformationClass = 61;
    internal const int ProcessTelemetryIdInformationClass = 64;
    internal const int ThreadBasicInformationClass = 0;
    internal const int ThreadSuspendCountInformationClass = 35;

    internal const nuint CfgCallTargetValid = 0x00000001u;

    internal const ushort ImageFileMachineUnknown = 0x0000;
    internal const ushort ImageDosSignature = 0x5A4D;
    internal const uint ImageNtSignature = 0x00004550u;
    internal const ushort ImageNtOptionalHdr32Magic = 0x010B;
    internal const ushort ImageNtOptionalHdr64Magic = 0x020B;

    internal const uint Th32csSnapThread = 0x00000004u;

    internal const uint WaitObject0 = 0x00000000u;
    internal const uint WaitTimeout = 0x00000102u;
    internal const uint StillActiveExitCode = 259u;

    internal const int ErrorDynamicCodeBlocked = 1655;
    internal const int StatusBufferOverflow = unchecked((int)0x80000005);
    internal const int StatusAccessDenied = unchecked((int)0xC0000022);
    internal const int StatusDynamicCodeBlocked = unchecked((int)0xC0000604);

    static HookNative()
    {
        if (sizeof(nint) == 8)
        {
            if (sizeof(ObjectAttributes) != 48)
            {
                throw new InvalidOperationException($"ObjectAttributes size mismatch: {sizeof(ObjectAttributes)}.");
            }

            if (sizeof(MemoryBasicInformation) != 48)
            {
                throw new InvalidOperationException($"MemoryBasicInformation size mismatch: {sizeof(MemoryBasicInformation)}.");
            }

            if (sizeof(CfgCallTargetInfo) != 16)
            {
                throw new InvalidOperationException($"CfgCallTargetInfo size mismatch: {sizeof(CfgCallTargetInfo)}.");
            }

            if (sizeof(ProcessBasicInformation) != 48)
            {
                throw new InvalidOperationException($"ProcessBasicInformation size mismatch: {sizeof(ProcessBasicInformation)}.");
            }

            if (sizeof(ThreadBasicInformation) != 48)
            {
                throw new InvalidOperationException($"ThreadBasicInformation size mismatch: {sizeof(ThreadBasicInformation)}.");
            }
        }
    }

    // ---------- ntdll.dll ----------

    [LibraryImport("ntdll.dll", EntryPoint = "NtCreateSection")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtCreateSection(
        out nint sectionHandle,
        uint desiredAccess,
        nint objectAttributes,
        ref long maximumSize,
        uint sectionPageProtection,
        uint allocationAttributes,
        nint fileHandle);

    [LibraryImport("ntdll.dll", EntryPoint = "NtMapViewOfSection")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtMapViewOfSection(
        nint sectionHandle,
        nint processHandle,
        ref nint baseAddress,
        nuint zeroBits,
        nuint commitSize,
        nint sectionOffset,
        ref nuint viewSize,
        uint inheritDisposition,
        uint allocationType,
        uint win32Protect);

    [LibraryImport("ntdll.dll", EntryPoint = "NtUnmapViewOfSection")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtUnmapViewOfSection(
        nint processHandle,
        nint baseAddress);

    [LibraryImport("ntdll.dll", EntryPoint = "NtQueueApcThread")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtQueueApcThread(
        nint threadHandle,
        nint apcRoutine,
        nint apcArg1,
        nint apcArg2,
        nint apcArg3);

    [LibraryImport("ntdll.dll", EntryPoint = "NtCreateThreadEx")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtCreateThreadEx(
        out nint threadHandle,
        uint desiredAccess,
        nint objectAttributes,
        nint processHandle,
        nint startRoutine,
        nint argument,
        uint createFlags,
        nuint zeroBits,
        nuint stackSize,
        nuint maximumStackSize,
        nint attributeList);

    [LibraryImport("ntdll.dll", EntryPoint = "RtlQueueApcWow64Thread")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int RtlQueueApcWow64Thread(
        nint threadHandle,
        nint apcRoutine,
        nint apcArg1,
        nint apcArg2,
        nint apcArg3);

    [LibraryImport("ntdll.dll", EntryPoint = "NtQueryInformationProcess")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtQueryInformationProcess(
        nint processHandle,
        int processInformationClass,
        void* processInformation,
        uint processInformationLength,
        out uint returnLength);

    [LibraryImport("ntdll.dll", EntryPoint = "NtAllocateVirtualMemory")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtAllocateVirtualMemory(
        nint processHandle,
        ref nint baseAddress,
        nuint zeroBits,
        ref nuint regionSize,
        uint allocationType,
        uint protect);

    [LibraryImport("ntdll.dll", EntryPoint = "NtProtectVirtualMemory")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtProtectVirtualMemory(
        nint processHandle,
        ref nint baseAddress,
        ref nuint regionSize,
        uint newProtect,
        out uint oldProtect);

    [LibraryImport("ntdll.dll", EntryPoint = "NtWriteVirtualMemory")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtWriteVirtualMemory(
        nint processHandle,
        nint baseAddress,
        void* buffer,
        nuint numberOfBytesToWrite,
        out nuint numberOfBytesWritten);

    [LibraryImport("ntdll.dll", EntryPoint = "NtReadVirtualMemory")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtReadVirtualMemory(
        nint processHandle,
        nint baseAddress,
        void* buffer,
        nuint numberOfBytesToRead,
        out nuint numberOfBytesRead);

    [LibraryImport("ntdll.dll", EntryPoint = "NtQueryInformationThread")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtQueryInformationThread(
        nint threadHandle,
        int threadInformationClass,
        void* threadInformation,
        uint threadInformationLength,
        out uint returnLength);

    [LibraryImport("ntdll.dll", EntryPoint = "NtFreeVirtualMemory")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtFreeVirtualMemory(
        nint processHandle,
        ref nint baseAddress,
        ref nuint regionSize,
        uint freeType);

    [LibraryImport("ntdll.dll", EntryPoint = "NtFlushInstructionCache")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtFlushInstructionCache(
        nint processHandle,
        nint baseAddress,
        nuint length);

    [LibraryImport("ntdll.dll", EntryPoint = "NtOpenProcess")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtOpenProcess(
        out nint processHandle,
        uint desiredAccess,
        ref ObjectAttributes objectAttributes,
        ref ClientId clientId);

    [LibraryImport("ntdll.dll", EntryPoint = "NtOpenThread")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtOpenThread(
        out nint threadHandle,
        uint desiredAccess,
        ref ObjectAttributes objectAttributes,
        ref ClientId clientId);

    [LibraryImport("ntdll.dll", EntryPoint = "NtQueryObject")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtQueryObject(
        nint handle,
        int objectInformationClass,
        void* objectInformation,
        uint objectInformationLength,
        out uint returnLength);

    [LibraryImport("ntdll.dll", EntryPoint = "NtClose")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int NtClose(nint handle);

    // ---------- kernel32.dll ----------

    [LibraryImport("kernel32.dll", EntryPoint = "GetProcessTimes", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetProcessTimes(
        nint processHandle,
        out long creationTime,
        out long exitTime,
        out long kernelTime,
        out long userTime);

    [LibraryImport("kernel32.dll", EntryPoint = "DuplicateHandle", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool DuplicateHandle(
        nint sourceProcessHandle,
        nint sourceHandle,
        nint targetProcessHandle,
        out nint targetHandle,
        uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandle,
        uint options);

    [LibraryImport("kernel32.dll", EntryPoint = "GetProcessMitigationPolicy", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetProcessMitigationPolicy(
        nint processHandle,
        int mitigationPolicy,
        void* buffer,
        nuint length);

    [LibraryImport("kernel32.dll", EntryPoint = "IsWow64Process2", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool IsWow64Process2(
        nint processHandle,
        out ushort processMachine,
        out ushort nativeMachine);

    [LibraryImport("kernel32.dll", EntryPoint = "IsWow64Process", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool IsWow64Process(
        nint processHandle,
        [MarshalAs(UnmanagedType.Bool)] out bool wow64Process);

    [LibraryImport("kernel32.dll", EntryPoint = "GetExitCodeProcess", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetExitCodeProcess(
        nint processHandle,
        out uint exitCode);

    [LibraryImport("kernel32.dll", EntryPoint = "GetProcessId", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetProcessId(nint processHandle);

    [LibraryImport("kernel32.dll", EntryPoint = "GetThreadId", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetThreadId(nint threadHandle);

    [LibraryImport("kernel32.dll", EntryPoint = "GetProcessIdOfThread", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetProcessIdOfThread(nint threadHandle);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool QueryFullProcessImageNameW(
        nint processHandle,
        uint flags,
        char* exeName,
        ref uint size);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "CreateEventW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint CreateEventW(
        nint eventAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool manualReset,
        [MarshalAs(UnmanagedType.Bool)] bool initialState,
        string? name);

    [LibraryImport("kernel32.dll", EntryPoint = "SetEvent", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool SetEvent(nint eventHandle);

    [LibraryImport("kernel32.dll", EntryPoint = "WaitForSingleObject", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint WaitForSingleObject(
        nint handle,
        uint milliseconds);

    [LibraryImport("kernel32.dll", EntryPoint = "OpenProcessToken", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool OpenProcessToken(
        nint processHandle,
        uint desiredAccess,
        out nint tokenHandle);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "GetModuleHandleW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint GetModuleHandleW(string moduleName);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "GetProcAddress",
        StringMarshalling = StringMarshalling.Utf8,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint GetProcAddress(nint moduleHandle, string procName);

    [LibraryImport("kernel32.dll", EntryPoint = "GetSystemWow64DirectoryW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetSystemWow64DirectoryW(char* buffer, uint size);

    [LibraryImport("kernel32.dll", EntryPoint = "VirtualQueryEx", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nuint VirtualQueryEx(
        nint processHandle,
        nint address,
        out MemoryBasicInformation buffer,
        nuint length);

    [LibraryImport("kernel32.dll", EntryPoint = "K32GetMappedFileNameW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint K32GetMappedFileNameW(
        nint processHandle,
        nint address,
        char* filename,
        uint size);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "CreateFileW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint CreateFileW(
        string fileName,
        uint desiredAccess,
        uint shareMode,
        nint securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        nint templateFile);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "CreateFileMappingW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint CreateFileMappingW(
        nint fileHandle,
        nint fileMappingAttributes,
        uint protect,
        uint maximumSizeHigh,
        uint maximumSizeLow,
        string? name);

    [LibraryImport("kernel32.dll", EntryPoint = "MapViewOfFile", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint MapViewOfFile(
        nint fileMappingObject,
        uint desiredAccess,
        uint fileOffsetHigh,
        uint fileOffsetLow,
        nuint numberOfBytesToMap);

    [LibraryImport("kernel32.dll", EntryPoint = "UnmapViewOfFile", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool UnmapViewOfFile(nint baseAddress);

    [LibraryImport("kernel32.dll", EntryPoint = "CreateToolhelp32Snapshot", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeKernelHandle CreateToolhelp32Snapshot(uint flags, uint processId);

    [LibraryImport("kernel32.dll", EntryPoint = "Thread32First", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool Thread32First(SafeKernelHandle snapshot, ref ThreadEntry32 threadEntry);

    [LibraryImport("kernel32.dll", EntryPoint = "Thread32Next", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool Thread32Next(SafeKernelHandle snapshot, ref ThreadEntry32 threadEntry);

    // ---------- kernelbase.dll ----------

    [LibraryImport("kernelbase.dll", EntryPoint = "SetProcessValidCallTargets", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool SetProcessValidCallTargets(
        nint processHandle,
        nint virtualAddress,
        nuint regionSize,
        uint numberOfOffsets,
        CfgCallTargetInfo* offsetInformation);

    // ---------- advapi32.dll ----------

    [LibraryImport("advapi32.dll", EntryPoint = "GetTokenInformation", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetTokenInformation(
        nint tokenHandle,
        int tokenInformationClass,
        void* tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);
}
