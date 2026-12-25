using System.Globalization;
using System.Runtime.InteropServices;
using Sandvisor.Core.Models;

namespace Sandvisor.GuestAgent.Hooks;

internal static class HookAbiConstants
{
    public const uint HookAbiVersion = 1u;
    public const uint ControlPageMagic = 0x53564350u; // 'SVCP'
    public const uint DataRingMagic = 0x53564452u; // 'SVDR'
    public const uint BootstrapMagic = 0x53564253u; // 'SVBS'

    public const int ControlPageSizeBytes = 4096;
    public const int DataRingHeaderSizeBytes = 4096;
    public const int DefaultRingCapacityBytes = 1048576; // 1 MiB (power of 2)
    public const int MaxRecordBytes = 2048;
    public const int MaxArgBytes = 512;
    public const int MaxMemoryPayloadChunkBytes = 32768;
    public const int MaxMemoryPayloadRecordBytes = 36864;
    public const int MaxMemorySnapshotsPerProcess = 4;
    public const int BootstrapMaxPathChars = 260;
    public const int ChildInjectTimeoutMs = 1500;

    public const uint CategoryMaskAll = 0x7FFFFFFFu;

    public const uint ControlFlagNone = 0u;
    public const uint ControlFlagEnableUser32Hook = 0x0001u;
    public const uint BootstrapFlagNone = 0u;

    public const ushort EventFlagNone = 0x0000;
    public const ushort EventFlagAntiRdpProbe = 0x0001;
    public const ushort EventFlagRootDeviceProbe = 0x0002;
    public const ushort EventFlagUnhookSuspicious = 0x0004;
    public const ushort EventFlagChildCreatedSuspended = 0x0008;
    public const ushort EventFlagChildInjectTimedOut = 0x0010;
    public const ushort EventFlagBadPointerRecovered = 0x0020;
    public const ushort EventFlagTruncated = 0x0040;
    public const ushort EventFlagTlsSecretCaptured = 0x0080;
    public const ushort EventFlagMemoryPayloadExtracted = 0x0100;
}

internal enum SvApiCategory : ushort
{
    Lifecycle = 0,
    Process = 1,
    File = 2,
    Registry = 3,
    Memory = 4,
    CryptoTls = 5,
    Network = 6,
    Script = 7,
    AntiEvasion = 8,
    Unhook = 9,
    ComWmi = 10,
    Input = 11,
    Service = 12,
}

internal enum SvApiId : uint
{
    // Lifecycle (0x0000)
    HookInitialized = 0x0001u,
    HookDegraded = 0x0002u,

    // Process & Thread (0x0100)
    NtCreateUserProcess = 0x0101u,
    CreateProcessInternalW = 0x0102u,
    NtOpenProcess = 0x0103u,
    NtTerminateProcess = 0x0104u,
    NtSetContextThread = 0x0105u,
    RtlWow64SetThreadContext = 0x0106u,
    NtQueueApcThread = 0x0107u,
    NtQueueApcThreadEx = 0x0108u,
    NtResumeThread = 0x0109u,
    NtCreateThreadEx = 0x010Au,
    NtSuspendThread = 0x010Bu,
    NtDuplicateObject = 0x010Cu,
    NtAdjustPrivilegesToken = 0x010Du,
    TpAllocWork = 0x010Eu,
    TpPostWork = 0x010Fu,
    TpAllocTimer = 0x0110u,
    TpAllocWait = 0x0111u,
    WriteProcessMemory = 0x0112u,
    VirtualAllocEx = 0x0113u,
    CreateRemoteThread = 0x0114u,
    CreateRemoteThreadEx = 0x0115u,
    CreateToolhelp32Snapshot = 0x0116u,
    OpenProcessToken = 0x0117u,
    LookupPrivilegeValueW = 0x0118u,

    // File, Pipe, Mutant & Shell (0x0200)
    NtCreateFile = 0x0201u,
    NtOpenFile = 0x0202u,
    NtSetInformationFile = 0x0203u,
    NtDeleteFile = 0x0204u,
    NtDeviceIoControlFile = 0x0205u,
    NtCreateNamedPipeFile = 0x0206u,
    NtCreateMutant = 0x0207u,
    NtOpenMutant = 0x0208u,
    DeleteFileW = 0x0209u,
    MoveFileWithProgressW = 0x020Au,
    CopyFileExW = 0x020Bu,
    SetFileAttributesW = 0x020Cu,
    CreatePipe = 0x020Du,
    LoadLibraryExW = 0x020Eu,
    GetModuleHandleW = 0x020Fu,
    GetProcAddress = 0x0210u,
    ShellExecuteExW = 0x0211u,
    UrlDownloadToFileW = 0x0212u,
    ShGetSpecialFolderPathW = 0x0213u,

    // Registry (0x0300)
    NtCreateKey = 0x0301u,
    NtOpenKey = 0x0302u,
    NtOpenKeyEx = 0x0303u,
    NtSetValueKey = 0x0304u,
    NtDeleteValueKey = 0x0305u,
    NtDeleteKey = 0x0306u,
    RegOpenKeyExW = 0x0307u,
    RegSetValueExW = 0x0308u,

    // Memory, Sections & Loader (0x0400)
    NtAllocateVirtualMemory = 0x0401u,
    NtAllocateVirtualMemoryEx = 0x0402u,
    NtWriteVirtualMemory = 0x0403u,
    NtReadVirtualMemory = 0x0404u,
    NtProtectVirtualMemory = 0x0405u,
    NtMapViewOfSection = 0x0406u,
    NtUnmapViewOfSection = 0x0407u,
    NtCreateSection = 0x0408u,
    NtOpenSection = 0x0409u,
    LdrLoadDll = 0x040Au,
    LdrGetProcedureAddress = 0x040Bu,

    // Crypto & TLS (0x0500)
    BCryptHashData = 0x0501u,
    BCryptKeyDerivation = 0x0502u,
    BCryptDeriveKey = 0x0503u,
    BCryptEncrypt = 0x0504u,
    BCryptDecrypt = 0x0505u,
    BCryptGenerateSymmetricKey = 0x0506u,
    SslEncryptPacket = 0x0507u,
    SslDecryptPacket = 0x0508u,
    NCryptOpenKey = 0x0509u,
    NCryptDecrypt = 0x050Au,
    CryptEncrypt = 0x050Bu,
    CryptDecrypt = 0x050Cu,
    CryptUnprotectData = 0x050Du,
    CryptProtectData = 0x050Eu,
    CryptAcquireContextW = 0x050Fu,
    CryptHashData = 0x0510u,
    CryptImportKey = 0x0511u,
    CertOpenSystemStoreW = 0x0512u,
    CertAddEncodedCertificateToStore = 0x0513u,
    OpenSslWrite = 0x0514u,
    OpenSslRead = 0x0515u,
    OpenSslWriteEx = 0x0516u,
    OpenSslReadEx = 0x0517u,
    OpenSslConnect = 0x0518u,
    OpenSslSetSni = 0x0519u,
    OpenSslEvpEncryptUpdate = 0x051Au,
    OpenSslEvpDecryptUpdate = 0x051Bu,
    NssPrWrite = 0x051Cu,
    NssPrRead = 0x051Du,
    NssPrSend = 0x051Eu,
    NssPrRecv = 0x051Fu,
    NssSslImportFd = 0x0520u,
    NssPk11Encrypt = 0x0521u,
    NssPk11Decrypt = 0x0522u,

    // Network & DNS (0x0600)
    WinHttpConnect = 0x0601u,
    WinHttpOpenRequest = 0x0602u,
    WinHttpSendRequest = 0x0603u,
    WinHttpReadData = 0x0604u,
    InternetConnectW = 0x0605u,
    HttpOpenRequestW = 0x0606u,
    HttpSendRequestW = 0x0607u,
    InternetOpenUrlW = 0x0608u,
    InternetReadFile = 0x0609u,
    HttpQueryInfoW = 0x060Au,
    WsaConnect = 0x060Bu,
    WsaSend = 0x060Cu,
    WsaRecv = 0x060Du,
    SocketConnect = 0x060Eu,
    SocketSend = 0x060Fu,
    SocketRecv = 0x0610u,
    GetAddrInfoA = 0x0611u,
    GetAddrInfoW = 0x0612u,
    DnsQueryW = 0x0613u,
    DnsQueryEx = 0x0614u,
    WNetAddConnection2W = 0x0615u,

    // Script, JIT & Decompression (0x0700)
    AmsiScanBuffer = 0x0701u,
    AmsiScanString = 0x0702u,
    ClrJitCompileMethod = 0x0703u,
    RtlDecompressBuffer = 0x0704u,
    RtlDecompressBufferEx = 0x0705u,

    // Anti-Evasion & Reverse Monitoring (0x0800)
    NtQuerySystemInformation = 0x0801u,
    NtQueryInformationProcess = 0x0802u,
    NtSetInformationThread = 0x0803u,
    NtDelayExecution = 0x0804u,
    GetSystemFirmwareTable = 0x0805u,
    IsDebuggerPresent = 0x0806u,
    CheckRemoteDebuggerPresent = 0x0807u,
    OutputDebugStringW = 0x0808u,
    GetEnvironmentVariableW = 0x0809u,
    GetVolumeInformationW = 0x080Au,
    GetDiskFreeSpaceExW = 0x080Bu,
    GetSystemInfo = 0x080Cu,
    GlobalMemoryStatusEx = 0x080Du,
    GetSystemMetrics = 0x080Eu,
    EnumDisplayDevicesW = 0x080Fu,
    GetLastInputInfo = 0x0810u,
    GetCursorPos = 0x0811u,
    FindWindowW = 0x0812u,
    GetForegroundWindow = 0x0813u,
    WtsQuerySessionInformationW = 0x0814u,
    GetAdaptersAddresses = 0x0815u,

    // Unhook & Tamper Detection (0x0900)
    UnhookAttempt = 0x0901u,
    UnhookIntegrityViolation = 0x0902u,
    NtOpenSectionKnownDlls = 0x0903u,
    EtwEventWritePatched = 0x0904u,

    // COM, WMI & Credential Dump (0x0A00)
    CoCreateInstance = 0x0A01u,
    MiniDumpWriteDump = 0x0A02u,
    NetUserAdd = 0x0A03u,
    NetLocalGroupAddMembers = 0x0A04u,

    // Input, Clipboard & Screen Capture (0x0B00)
    SetWindowsHookExW = 0x0B01u,
    GetAsyncKeyState = 0x0B02u,
    GetClipboardData = 0x0B03u,
    SetClipboardData = 0x0B04u,
    BitBlt = 0x0B05u,

    // Service, ETW Control & Privilege/Logon (0x0C00)
    OpenSCManagerW = 0x0C01u,
    OpenServiceW = 0x0C02u,
    CreateServiceW = 0x0C03u,
    ChangeServiceConfigW = 0x0C04u,
    StartServiceW = 0x0C05u,
    DeleteService = 0x0C06u,
    ControlTraceW = 0x0C07u,
    StopTraceW = 0x0C08u,
    CredEnumerateW = 0x0C09u,
    ImpersonateLoggedOnUser = 0x0C0Au,
    CreateProcessWithLogonW = 0x0C0Bu,
    CreateProcessAsUserW = 0x0C0Cu,
}

internal enum SvCallerTrustTier : uint
{
    SystemUi = 0u,
    App = 1u,
    UnbackedExec = 2u,
}

internal enum SvRecordKind : ushort
{
    PadWrap = 1,
    ApiEvent = 2,
    MemoryPayload = 3,
    SecuritySignal = 4,
}

internal enum SvMemoryPayloadReason : uint
{
    RwToRxUnpack = 1u,
    RemotePeWrite = 2u,
    HollowedImage = 3u,
}

internal enum SvSignalSeverity : ushort
{
    Info = 1,
    Low = 2,
    Medium = 3,
    High = 4,
    Critical = 5,
}

internal enum SvSignalCode : uint
{
    AntiRdpProbe = 1u,
    AntiVmRootDevice = 2u,
    AntiVmFirmware = 3u,
    AntiDebugHideThread = 4u,
    AntiDebugQuery = 5u,
    EvasiveLongSleep = 6u,
    UnhookProtectText = 7u,
    KnownDllsNtdllOpen = 8u,
    HookTamperedOrUnhooked = 9u,
    EtwEventWritePatched = 10u,
    RemotePeInjection = 11u,
    RwToRxUnpack = 12u,
    RogueRootCertInstall = 13u,
    CredentialDump = 14u,
    EtwSessionTamper = 15u,
    ComWmiLateralOrExec = 16u,
    ScreenCapture = 17u,
    KeyloggerOrHook = 18u,
    AntiVmAdapterProbe = 19u,
    ProcessHollowing = 20u,
}

[StructLayout(LayoutKind.Explicit, Size = HookAbiConstants.ControlPageSizeBytes)]
internal struct SvControlPage
{
    [FieldOffset(0)] public uint Magic;
    [FieldOffset(4)] public uint Version;
    [FieldOffset(8)] public uint TargetPid;
    [FieldOffset(12)] public uint Flags;
    [FieldOffset(16)] public ulong ProcessStartKey;
    [FieldOffset(24)] public ulong ReadCursor;
    [FieldOffset(32)] public uint KillSwitch;
    [FieldOffset(36)] public uint EnabledCategoriesMask;
    [FieldOffset(40)] public uint LastInjectAckSeq;
    [FieldOffset(44)] public uint Reserved0;
}

[StructLayout(LayoutKind.Explicit, Size = HookAbiConstants.DataRingHeaderSizeBytes)]
internal struct SvDataRingHeader
{
    // Cache line 0: immutable metadata.
    [FieldOffset(0)] public uint Magic;
    [FieldOffset(4)] public uint Version;
    [FieldOffset(8)] public uint RingCapacity;
    [FieldOffset(12)] public uint TargetArch;

    // Cache line 1 (offset 64): producer MPSC hot counters.
    [FieldOffset(64)] public ulong WriteReserve;
    [FieldOffset(72)] public ulong CommittedSeq;
    [FieldOffset(80)] public ulong DroppedEvents;
    [FieldOffset(88)] public uint UnhookDetectedCount;
    [FieldOffset(92)] public int InitStatus;
    [FieldOffset(96)] public uint HooksInstalledCount;
    [FieldOffset(100)] public uint Reserved1;

    // Cache line 2 (offset 128): serialized ChildInjectSlot.
    [FieldOffset(128)] public uint ChildLock;
    [FieldOffset(132)] public uint ChildRequestSeq;
    [FieldOffset(136)] public uint ChildPid;
    [FieldOffset(140)] public uint ChildTid;
    [FieldOffset(144)] public uint ChildIsWow64;
    [FieldOffset(148)] public uint ChildFlags;
    [FieldOffset(152)] public ulong ChildProcessHandle;
    [FieldOffset(160)] public ulong ChildThreadHandle;
}

[StructLayout(LayoutKind.Explicit, Size = 24)]
internal struct SvRingRecordHeader
{
    [FieldOffset(0)] public uint TotalSize;
    [FieldOffset(4)] public ushort RecordKind;
    [FieldOffset(6)] public ushort HeaderFlags;
    [FieldOffset(8)] public ulong Sequence;
    [FieldOffset(16)] public ulong CommitPos;
}

[StructLayout(LayoutKind.Explicit, Size = 48)]
internal struct SvApiEventRecord
{
    [FieldOffset(0)] public ulong TimestampFileTime;
    [FieldOffset(8)] public uint Tid;
    [FieldOffset(12)] public uint ApiId;
    [FieldOffset(16)] public ushort Category;
    [FieldOffset(18)] public ushort EventFlags;
    [FieldOffset(20)] public int NtStatusOrRet;
    [FieldOffset(24)] public uint CallerTrustTier;
    [FieldOffset(28)] public uint CallerRva;
    [FieldOffset(32)] public ushort Arg1Len;
    [FieldOffset(34)] public ushort Arg2Len;
    [FieldOffset(36)] public ushort DetailLen;
    [FieldOffset(38)] public ushort Reserved;
    [FieldOffset(40)] public ulong AuxValue;
}

[StructLayout(LayoutKind.Explicit, Size = 48)]
internal struct SvMemoryPayloadRecord
{
    [FieldOffset(0)] public ulong TimestampFileTime;
    [FieldOffset(8)] public uint Tid;
    [FieldOffset(12)] public uint Reason;
    [FieldOffset(16)] public ulong BaseAddress;
    [FieldOffset(24)] public ulong RegionSize;
    [FieldOffset(32)] public uint CapturedBytes;
    [FieldOffset(36)] public uint TargetPid;
    [FieldOffset(40)] public uint CallerTrustTier;
    [FieldOffset(44)] public uint CallerRva;
}

[StructLayout(LayoutKind.Explicit, Size = 40)]
internal struct SvSecuritySignalRecord
{
    [FieldOffset(0)] public ulong TimestampFileTime;
    [FieldOffset(8)] public uint Tid;
    [FieldOffset(12)] public uint SignalCodeId;
    [FieldOffset(16)] public ushort Severity;
    [FieldOffset(18)] public ushort Score;
    [FieldOffset(20)] public uint CallerTrustTier;
    [FieldOffset(24)] public uint CallerRva;
    [FieldOffset(28)] public ushort DetailLen;
    [FieldOffset(30)] public ushort Reserved;
    [FieldOffset(32)] public ulong AuxValue;
}

[StructLayout(LayoutKind.Explicit, Size = 640)]
internal unsafe struct SvBootstrapBlock
{
    [FieldOffset(0)] public uint Magic;
    [FieldOffset(4)] public uint Version;
    [FieldOffset(8)] public uint StructSize;
    [FieldOffset(12)] public uint InitFlags;
    [FieldOffset(16)] public ulong ControlSectionHandle;
    [FieldOffset(24)] public ulong DataSectionHandle;
    [FieldOffset(32)] public ulong DataReadyEventHandle;
    [FieldOffset(40)] public ulong InjectAckEventHandle;
    [FieldOffset(48)] public ulong FnLdrLoadDll;
    [FieldOffset(56)] public ulong FnLdrGetProcedureAddress;
    [FieldOffset(64)] public ulong OutModuleBase;
    [FieldOffset(72)] public int OutStatus;
    [FieldOffset(76)] public uint DllPathLengthBytes;
    [FieldOffset(80)] public fixed byte InitExportName[32];
    [FieldOffset(112)] public fixed ushort DllPathBuf[HookAbiConstants.BootstrapMaxPathChars];
    [FieldOffset(632)] public uint ReservedTail;
}

internal static unsafe class HookAbiMetadata
{
    static HookAbiMetadata()
    {
        VerifyStructLayouts();
    }

    public static void VerifyStructLayouts()
    {
        if (sizeof(SvControlPage) != HookAbiConstants.ControlPageSizeBytes)
        {
            throw new InvalidOperationException($"SvControlPage size mismatch: {sizeof(SvControlPage)}.");
        }

        if (sizeof(SvDataRingHeader) != HookAbiConstants.DataRingHeaderSizeBytes)
        {
            throw new InvalidOperationException($"SvDataRingHeader size mismatch: {sizeof(SvDataRingHeader)}.");
        }

        if (sizeof(SvRingRecordHeader) != 24)
        {
            throw new InvalidOperationException($"SvRingRecordHeader size mismatch: {sizeof(SvRingRecordHeader)}.");
        }

        if (sizeof(SvApiEventRecord) != 48)
        {
            throw new InvalidOperationException($"SvApiEventRecord size mismatch: {sizeof(SvApiEventRecord)}.");
        }

        if (sizeof(SvMemoryPayloadRecord) != 48)
        {
            throw new InvalidOperationException($"SvMemoryPayloadRecord size mismatch: {sizeof(SvMemoryPayloadRecord)}.");
        }

        if (sizeof(SvSecuritySignalRecord) != 40)
        {
            throw new InvalidOperationException($"SvSecuritySignalRecord size mismatch: {sizeof(SvSecuritySignalRecord)}.");
        }

        if (sizeof(SvBootstrapBlock) != 640)
        {
            throw new InvalidOperationException($"SvBootstrapBlock size mismatch: {sizeof(SvBootstrapBlock)}.");
        }

        SvControlPage ctrl = default;
        if ((byte*)&ctrl.ReadCursor - (byte*)&ctrl != 24
            || (byte*)&ctrl.KillSwitch - (byte*)&ctrl != 32
            || (byte*)&ctrl.LastInjectAckSeq - (byte*)&ctrl != 40)
        {
            throw new InvalidOperationException("SvControlPage field offset mismatch.");
        }

        SvDataRingHeader hdr = default;
        if ((byte*)&hdr.WriteReserve - (byte*)&hdr != 64
            || (byte*)&hdr.ChildLock - (byte*)&hdr != 128
            || (byte*)&hdr.ChildProcessHandle - (byte*)&hdr != 152)
        {
            throw new InvalidOperationException("SvDataRingHeader field offset mismatch.");
        }

        SvBootstrapBlock blk = default;
        if ((byte*)&blk.ControlSectionHandle - (byte*)&blk != 16
            || (byte*)&blk.FnLdrLoadDll - (byte*)&blk != 48
            || (byte*)&blk.OutModuleBase - (byte*)&blk != 64
            || blk.InitExportName - (byte*)&blk != 80
            || (byte*)blk.DllPathBuf - (byte*)&blk != 112)
        {
            throw new InvalidOperationException("SvBootstrapBlock field offset mismatch.");
        }
    }

    public static string FormatCategory(SvApiCategory category)
    {
        return category switch
        {
            SvApiCategory.Lifecycle => "Lifecycle",
            SvApiCategory.Process => "Process",
            SvApiCategory.File => "File",
            SvApiCategory.Registry => "Registry",
            SvApiCategory.Memory => "Memory",
            SvApiCategory.CryptoTls => "CryptoTls",
            SvApiCategory.Network => "Network",
            SvApiCategory.Script => "Script",
            SvApiCategory.AntiEvasion => "AntiEvasion",
            SvApiCategory.Unhook => "Integrity",
            SvApiCategory.ComWmi => "ComWmi",
            SvApiCategory.Input => "Input",
            SvApiCategory.Service => "Service",
            _ => "Lifecycle",
        };
    }

    public static TelemetrySignalSeverity MapSignalSeverity(SvSignalSeverity severity)
    {
        return severity switch
        {
            SvSignalSeverity.Info => TelemetrySignalSeverity.Info,
            SvSignalSeverity.Low => TelemetrySignalSeverity.Low,
            SvSignalSeverity.Medium => TelemetrySignalSeverity.Medium,
            SvSignalSeverity.High => TelemetrySignalSeverity.High,
            SvSignalSeverity.Critical => TelemetrySignalSeverity.Critical,
            _ => TelemetrySignalSeverity.Info,
        };
    }

    public static (string Tag, string DisplayName) FormatMemoryPayloadReason(SvMemoryPayloadReason reason)
    {
        return reason switch
        {
            SvMemoryPayloadReason.RwToRxUnpack => ("rw2rx", "RW-to-RX Unpack"),
            SvMemoryPayloadReason.RemotePeWrite => ("remotepe", "Remote PE Write"),
            SvMemoryPayloadReason.HollowedImage => ("hollowed", "Process Hollowing Image"),
            _ => ("memcap", "Memory Payload"),
        };
    }

    public static (string ApiName, string ModuleName) ResolveApiMetadata(SvApiId apiId)
    {
        return apiId switch
        {
            // Lifecycle
            SvApiId.HookInitialized => ("HookInitialized", "Sandvisor.Hook"),
            SvApiId.HookDegraded => ("HookDegraded", "Sandvisor.Hook"),

            // Process & Thread
            SvApiId.NtCreateUserProcess => ("NtCreateUserProcess", "ntdll.dll"),
            SvApiId.CreateProcessInternalW => ("CreateProcessInternalW", "kernelbase.dll"),
            SvApiId.NtOpenProcess => ("NtOpenProcess", "ntdll.dll"),
            SvApiId.NtTerminateProcess => ("NtTerminateProcess", "ntdll.dll"),
            SvApiId.NtSetContextThread => ("NtSetContextThread", "ntdll.dll"),
            SvApiId.RtlWow64SetThreadContext => ("RtlWow64SetThreadContext", "ntdll.dll"),
            SvApiId.NtQueueApcThread => ("NtQueueApcThread", "ntdll.dll"),
            SvApiId.NtQueueApcThreadEx => ("NtQueueApcThreadEx", "ntdll.dll"),
            SvApiId.NtResumeThread => ("NtResumeThread", "ntdll.dll"),
            SvApiId.NtCreateThreadEx => ("NtCreateThreadEx", "ntdll.dll"),
            SvApiId.NtSuspendThread => ("NtSuspendThread", "ntdll.dll"),
            SvApiId.NtDuplicateObject => ("NtDuplicateObject", "ntdll.dll"),
            SvApiId.NtAdjustPrivilegesToken => ("NtAdjustPrivilegesToken", "ntdll.dll"),
            SvApiId.TpAllocWork => ("TpAllocWork", "ntdll.dll"),
            SvApiId.TpPostWork => ("TpPostWork", "ntdll.dll"),
            SvApiId.TpAllocTimer => ("TpAllocTimer", "ntdll.dll"),
            SvApiId.TpAllocWait => ("TpAllocWait", "ntdll.dll"),
            SvApiId.WriteProcessMemory => ("WriteProcessMemory", "kernel32.dll"),
            SvApiId.VirtualAllocEx => ("VirtualAllocEx", "kernel32.dll"),
            SvApiId.CreateRemoteThread => ("CreateRemoteThread", "kernel32.dll"),
            SvApiId.CreateRemoteThreadEx => ("CreateRemoteThreadEx", "kernel32.dll"),
            SvApiId.CreateToolhelp32Snapshot => ("CreateToolhelp32Snapshot", "kernel32.dll"),
            SvApiId.OpenProcessToken => ("OpenProcessToken", "advapi32.dll"),
            SvApiId.LookupPrivilegeValueW => ("LookupPrivilegeValueW", "advapi32.dll"),

            // File, Pipe, Mutant & Shell
            SvApiId.NtCreateFile => ("NtCreateFile", "ntdll.dll"),
            SvApiId.NtOpenFile => ("NtOpenFile", "ntdll.dll"),
            SvApiId.NtSetInformationFile => ("NtSetInformationFile", "ntdll.dll"),
            SvApiId.NtDeleteFile => ("NtDeleteFile", "ntdll.dll"),
            SvApiId.NtDeviceIoControlFile => ("NtDeviceIoControlFile", "ntdll.dll"),
            SvApiId.NtCreateNamedPipeFile => ("NtCreateNamedPipeFile", "ntdll.dll"),
            SvApiId.NtCreateMutant => ("NtCreateMutant", "ntdll.dll"),
            SvApiId.NtOpenMutant => ("NtOpenMutant", "ntdll.dll"),
            SvApiId.DeleteFileW => ("DeleteFileW", "kernel32.dll"),
            SvApiId.MoveFileWithProgressW => ("MoveFileWithProgressW", "kernel32.dll"),
            SvApiId.CopyFileExW => ("CopyFileExW", "kernel32.dll"),
            SvApiId.SetFileAttributesW => ("SetFileAttributesW", "kernel32.dll"),
            SvApiId.CreatePipe => ("CreatePipe", "kernel32.dll"),
            SvApiId.LoadLibraryExW => ("LoadLibraryExW", "kernelbase.dll"),
            SvApiId.GetModuleHandleW => ("GetModuleHandleW", "kernel32.dll"),
            SvApiId.GetProcAddress => ("GetProcAddress", "kernel32.dll"),
            SvApiId.ShellExecuteExW => ("ShellExecuteExW", "shell32.dll"),
            SvApiId.UrlDownloadToFileW => ("URLDownloadToFileW", "urlmon.dll"),
            SvApiId.ShGetSpecialFolderPathW => ("SHGetSpecialFolderPathW", "shell32.dll"),

            // Registry
            SvApiId.NtCreateKey => ("NtCreateKey", "ntdll.dll"),
            SvApiId.NtOpenKey => ("NtOpenKey", "ntdll.dll"),
            SvApiId.NtOpenKeyEx => ("NtOpenKeyEx", "ntdll.dll"),
            SvApiId.NtSetValueKey => ("NtSetValueKey", "ntdll.dll"),
            SvApiId.NtDeleteValueKey => ("NtDeleteValueKey", "ntdll.dll"),
            SvApiId.NtDeleteKey => ("NtDeleteKey", "ntdll.dll"),
            SvApiId.RegOpenKeyExW => ("RegOpenKeyExW", "advapi32.dll"),
            SvApiId.RegSetValueExW => ("RegSetValueExW", "advapi32.dll"),

            // Memory, Sections & Loader
            SvApiId.NtAllocateVirtualMemory => ("NtAllocateVirtualMemory", "ntdll.dll"),
            SvApiId.NtAllocateVirtualMemoryEx => ("NtAllocateVirtualMemoryEx", "ntdll.dll"),
            SvApiId.NtWriteVirtualMemory => ("NtWriteVirtualMemory", "ntdll.dll"),
            SvApiId.NtReadVirtualMemory => ("NtReadVirtualMemory", "ntdll.dll"),
            SvApiId.NtProtectVirtualMemory => ("NtProtectVirtualMemory", "ntdll.dll"),
            SvApiId.NtMapViewOfSection => ("NtMapViewOfSection", "ntdll.dll"),
            SvApiId.NtUnmapViewOfSection => ("NtUnmapViewOfSection", "ntdll.dll"),
            SvApiId.NtCreateSection => ("NtCreateSection", "ntdll.dll"),
            SvApiId.NtOpenSection => ("NtOpenSection", "ntdll.dll"),
            SvApiId.LdrLoadDll => ("LdrLoadDll", "ntdll.dll"),
            SvApiId.LdrGetProcedureAddress => ("LdrGetProcedureAddress", "ntdll.dll"),

            // Crypto & TLS
            SvApiId.BCryptHashData => ("BCryptHashData", "bcrypt.dll"),
            SvApiId.BCryptKeyDerivation => ("BCryptKeyDerivation", "bcrypt.dll"),
            SvApiId.BCryptDeriveKey => ("BCryptDeriveKey", "bcrypt.dll"),
            SvApiId.BCryptEncrypt => ("BCryptEncrypt", "bcrypt.dll"),
            SvApiId.BCryptDecrypt => ("BCryptDecrypt", "bcrypt.dll"),
            SvApiId.BCryptGenerateSymmetricKey => ("BCryptGenerateSymmetricKey", "bcrypt.dll"),
            SvApiId.SslEncryptPacket => ("SslEncryptPacket", "ncrypt.dll"),
            SvApiId.SslDecryptPacket => ("SslDecryptPacket", "ncrypt.dll"),
            SvApiId.NCryptOpenKey => ("NCryptOpenKey", "ncrypt.dll"),
            SvApiId.NCryptDecrypt => ("NCryptDecrypt", "ncrypt.dll"),
            SvApiId.CryptEncrypt => ("CryptEncrypt", "advapi32.dll"),
            SvApiId.CryptDecrypt => ("CryptDecrypt", "advapi32.dll"),
            SvApiId.CryptUnprotectData => ("CryptUnprotectData", "crypt32.dll"),
            SvApiId.CryptProtectData => ("CryptProtectData", "crypt32.dll"),
            SvApiId.CryptAcquireContextW => ("CryptAcquireContextW", "advapi32.dll"),
            SvApiId.CryptHashData => ("CryptHashData", "advapi32.dll"),
            SvApiId.CryptImportKey => ("CryptImportKey", "advapi32.dll"),
            SvApiId.CertOpenSystemStoreW => ("CertOpenSystemStoreW", "crypt32.dll"),
            SvApiId.CertAddEncodedCertificateToStore => ("CertAddEncodedCertificateToStore", "crypt32.dll"),
            SvApiId.OpenSslWrite => ("SSL_write", "libssl"),
            SvApiId.OpenSslRead => ("SSL_read", "libssl"),
            SvApiId.OpenSslWriteEx => ("SSL_write_ex", "libssl"),
            SvApiId.OpenSslReadEx => ("SSL_read_ex", "libssl"),
            SvApiId.OpenSslConnect => ("SSL_connect", "libssl"),
            SvApiId.OpenSslSetSni => ("SSL_set_tlsext_host_name", "libssl"),
            SvApiId.OpenSslEvpEncryptUpdate => ("EVP_EncryptUpdate", "libcrypto"),
            SvApiId.OpenSslEvpDecryptUpdate => ("EVP_DecryptUpdate", "libcrypto"),
            SvApiId.NssPrWrite => ("PR_Write", "nspr4.dll"),
            SvApiId.NssPrRead => ("PR_Read", "nspr4.dll"),
            SvApiId.NssPrSend => ("PR_Send", "nspr4.dll"),
            SvApiId.NssPrRecv => ("PR_Recv", "nspr4.dll"),
            SvApiId.NssSslImportFd => ("SSL_ImportFD", "ssl3.dll"),
            SvApiId.NssPk11Encrypt => ("PK11_Encrypt", "nss3.dll"),
            SvApiId.NssPk11Decrypt => ("PK11_Decrypt", "nss3.dll"),

            // Network & DNS
            SvApiId.WinHttpConnect => ("WinHttpConnect", "winhttp.dll"),
            SvApiId.WinHttpOpenRequest => ("WinHttpOpenRequest", "winhttp.dll"),
            SvApiId.WinHttpSendRequest => ("WinHttpSendRequest", "winhttp.dll"),
            SvApiId.WinHttpReadData => ("WinHttpReadData", "winhttp.dll"),
            SvApiId.InternetConnectW => ("InternetConnectW", "wininet.dll"),
            SvApiId.HttpOpenRequestW => ("HttpOpenRequestW", "wininet.dll"),
            SvApiId.HttpSendRequestW => ("HttpSendRequestW", "wininet.dll"),
            SvApiId.InternetOpenUrlW => ("InternetOpenUrlW", "wininet.dll"),
            SvApiId.InternetReadFile => ("InternetReadFile", "wininet.dll"),
            SvApiId.HttpQueryInfoW => ("HttpQueryInfoW", "wininet.dll"),
            SvApiId.WsaConnect => ("WSAConnect", "ws2_32.dll"),
            SvApiId.WsaSend => ("WSASend", "ws2_32.dll"),
            SvApiId.WsaRecv => ("WSARecv", "ws2_32.dll"),
            SvApiId.SocketConnect => ("connect", "ws2_32.dll"),
            SvApiId.SocketSend => ("send", "ws2_32.dll"),
            SvApiId.SocketRecv => ("recv", "ws2_32.dll"),
            SvApiId.GetAddrInfoA => ("getaddrinfo", "ws2_32.dll"),
            SvApiId.GetAddrInfoW => ("GetAddrInfoW", "ws2_32.dll"),
            SvApiId.DnsQueryW => ("DnsQuery_W", "dnsapi.dll"),
            SvApiId.DnsQueryEx => ("DnsQueryEx", "dnsapi.dll"),
            SvApiId.WNetAddConnection2W => ("WNetAddConnection2W", "mpr.dll"),

            // Script, JIT & Decompression
            SvApiId.AmsiScanBuffer => ("AmsiScanBuffer", "amsi.dll"),
            SvApiId.AmsiScanString => ("AmsiScanString", "amsi.dll"),
            SvApiId.ClrJitCompileMethod => ("compileMethod", "clrjit.dll"),
            SvApiId.RtlDecompressBuffer => ("RtlDecompressBuffer", "ntdll.dll"),
            SvApiId.RtlDecompressBufferEx => ("RtlDecompressBufferEx", "ntdll.dll"),

            // Anti-Evasion & Reverse Monitoring
            SvApiId.NtQuerySystemInformation => ("NtQuerySystemInformation", "ntdll.dll"),
            SvApiId.NtQueryInformationProcess => ("NtQueryInformationProcess", "ntdll.dll"),
            SvApiId.NtSetInformationThread => ("NtSetInformationThread", "ntdll.dll"),
            SvApiId.NtDelayExecution => ("NtDelayExecution", "ntdll.dll"),
            SvApiId.GetSystemFirmwareTable => ("GetSystemFirmwareTable", "kernel32.dll"),
            SvApiId.IsDebuggerPresent => ("IsDebuggerPresent", "kernel32.dll"),
            SvApiId.CheckRemoteDebuggerPresent => ("CheckRemoteDebuggerPresent", "kernel32.dll"),
            SvApiId.OutputDebugStringW => ("OutputDebugStringW", "kernel32.dll"),
            SvApiId.GetEnvironmentVariableW => ("GetEnvironmentVariableW", "kernel32.dll"),
            SvApiId.GetVolumeInformationW => ("GetVolumeInformationW", "kernel32.dll"),
            SvApiId.GetDiskFreeSpaceExW => ("GetDiskFreeSpaceExW", "kernel32.dll"),
            SvApiId.GetSystemInfo => ("GetSystemInfo", "kernel32.dll"),
            SvApiId.GlobalMemoryStatusEx => ("GlobalMemoryStatusEx", "kernel32.dll"),
            SvApiId.GetSystemMetrics => ("GetSystemMetrics", "user32.dll"),
            SvApiId.EnumDisplayDevicesW => ("EnumDisplayDevicesW", "user32.dll"),
            SvApiId.GetLastInputInfo => ("GetLastInputInfo", "user32.dll"),
            SvApiId.GetCursorPos => ("GetCursorPos", "user32.dll"),
            SvApiId.FindWindowW => ("FindWindowW", "user32.dll"),
            SvApiId.GetForegroundWindow => ("GetForegroundWindow", "user32.dll"),
            SvApiId.WtsQuerySessionInformationW => ("WTSQuerySessionInformationW", "wtsapi32.dll"),
            SvApiId.GetAdaptersAddresses => ("GetAdaptersAddresses", "iphlpapi.dll"),

            // Unhook & Tamper Detection
            SvApiId.UnhookAttempt => ("UnhookAttempt", "ntdll.dll"),
            SvApiId.UnhookIntegrityViolation => ("UnhookIntegrityViolation", "ntdll.dll"),
            SvApiId.NtOpenSectionKnownDlls => ("NtOpenSection", "ntdll.dll"),
            SvApiId.EtwEventWritePatched => ("EtwEventWrite", "ntdll.dll"),

            // COM, WMI & Credential Dump
            SvApiId.CoCreateInstance => ("CoCreateInstance", "combase.dll"),
            SvApiId.MiniDumpWriteDump => ("MiniDumpWriteDump", "dbghelp.dll"),
            SvApiId.NetUserAdd => ("NetUserAdd", "netapi32.dll"),
            SvApiId.NetLocalGroupAddMembers => ("NetLocalGroupAddMembers", "netapi32.dll"),

            // Input, Clipboard & Screen Capture
            SvApiId.SetWindowsHookExW => ("SetWindowsHookExW", "user32.dll"),
            SvApiId.GetAsyncKeyState => ("GetAsyncKeyState", "user32.dll"),
            SvApiId.GetClipboardData => ("GetClipboardData", "user32.dll"),
            SvApiId.SetClipboardData => ("SetClipboardData", "user32.dll"),
            SvApiId.BitBlt => ("BitBlt", "gdi32.dll"),

            // Service, ETW Control & Privilege/Logon
            SvApiId.OpenSCManagerW => ("OpenSCManagerW", "advapi32.dll"),
            SvApiId.OpenServiceW => ("OpenServiceW", "advapi32.dll"),
            SvApiId.CreateServiceW => ("CreateServiceW", "advapi32.dll"),
            SvApiId.ChangeServiceConfigW => ("ChangeServiceConfigW", "advapi32.dll"),
            SvApiId.StartServiceW => ("StartServiceW", "advapi32.dll"),
            SvApiId.DeleteService => ("DeleteService", "advapi32.dll"),
            SvApiId.ControlTraceW => ("ControlTraceW", "advapi32.dll"),
            SvApiId.StopTraceW => ("StopTraceW", "advapi32.dll"),
            SvApiId.CredEnumerateW => ("CredEnumerateW", "advapi32.dll"),
            SvApiId.ImpersonateLoggedOnUser => ("ImpersonateLoggedOnUser", "advapi32.dll"),
            SvApiId.CreateProcessWithLogonW => ("CreateProcessWithLogonW", "advapi32.dll"),
            SvApiId.CreateProcessAsUserW => ("CreateProcessAsUserW", "advapi32.dll"),

            _ => (string.Create(CultureInfo.InvariantCulture, $"Api_0x{(uint)apiId:X4}"), "unknown"),
        };
    }

    public static (string SignalCode, string Category, string DefaultSummary) ResolveSignalMetadata(
        SvSignalCode signalCode)
    {
        return signalCode switch
        {
            SvSignalCode.AntiRdpProbe => (
                "AntiRdpProbe",
                "AntiEvasion",
                "Detected RDP or remote-session anti-analysis probe."),
            SvSignalCode.AntiVmRootDevice => (
                "AntiVmRootDevice",
                "AntiEvasion",
                "Detected anti-VM device or guest artifact probe."),
            SvSignalCode.AntiVmFirmware => (
                "AntiVmFirmware",
                "AntiEvasion",
                "Detected SMBIOS or ACPI firmware table anti-VM query."),
            SvSignalCode.AntiDebugHideThread => (
                "AntiDebugHideThread",
                "AntiEvasion",
                "Detected ThreadHideFromDebugger anti-debugging call."),
            SvSignalCode.AntiDebugQuery => (
                "AntiDebugQuery",
                "AntiEvasion",
                "Detected debugger presence check."),
            SvSignalCode.EvasiveLongSleep => (
                "EvasiveLongSleep",
                "AntiEvasion",
                "Detected prolonged evasive sleep delay."),
            SvSignalCode.UnhookProtectText => (
                "UnhookProtectText",
                "Integrity",
                "Detected writable protection change on a system DLL code section."),
            SvSignalCode.KnownDllsNtdllOpen => (
                "KnownDllsNtdllOpen",
                "Integrity",
                "Detected KnownDlls ntdll.dll section open for potential unhooking."),
            SvSignalCode.HookTamperedOrUnhooked => (
                "HookTamperedOrUnhooked",
                "Integrity",
                "Detected inline API hook tampering or unhooking."),
            SvSignalCode.EtwEventWritePatched => (
                "EtwEventWritePatched",
                "Integrity",
                "Detected in-memory patching of ntdll!EtwEventWrite."),
            SvSignalCode.RemotePeInjection => (
                "RemotePeInjection",
                "Memory",
                "Detected remote PE image write into another process."),
            SvSignalCode.RwToRxUnpack => (
                "RwToRxUnpack",
                "Memory",
                "Detected RW-to-RX memory unpacking transition."),
            SvSignalCode.RogueRootCertInstall => (
                "RogueRootCertInstall",
                "CryptoTls",
                "Detected certificate installation into a Windows certificate store."),
            SvSignalCode.CredentialDump => (
                "CredentialDump",
                "Process",
                "Detected credential enumeration or process memory dump attempt."),
            SvSignalCode.EtwSessionTamper => (
                "EtwSessionTamper",
                "Integrity",
                "Detected attempt to stop or modify an ETW trace session."),
            SvSignalCode.ComWmiLateralOrExec => (
                "ComWmiLateralOrExec",
                "ComWmi",
                "Detected suspicious COM or WMI execution attempt."),
            SvSignalCode.ScreenCapture => (
                "ScreenCapture",
                "Input",
                "Detected screen capture via BitBlt."),
            SvSignalCode.KeyloggerOrHook => (
                "KeyloggerOrHook",
                "Input",
                "Detected global keyboard or mouse hook installation."),
            SvSignalCode.AntiVmAdapterProbe => (
                "AntiVmAdapterProbe",
                "AntiEvasion",
                "Detected network adapter enumeration anti-VM probe."),
            SvSignalCode.ProcessHollowing => (
                "ProcessHollowing",
                "Process",
                "Detected process hollowing sequence."),
            _ => (
                string.Create(CultureInfo.InvariantCulture, $"HookSignal_{(uint)signalCode}"),
                "Integrity",
                "Detected user-mode API hook security signal."),
        };
    }
}
