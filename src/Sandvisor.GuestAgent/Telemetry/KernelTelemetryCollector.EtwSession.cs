using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;

namespace Sandvisor.GuestAgent.Services;

public sealed partial class KernelTelemetryCollector
{
    private enum EtwSessionKind : byte
    {
        Critical = 0,
        SysProc = 1,
        Bulk = 2,
        Watchdog = 3,
    }

    private sealed class EtwCallbackContext(
        KernelTelemetryCollector collector,
        EtwUnmanagedRingBuffer ring,
        EtwSessionKind kind)
    {
        public KernelTelemetryCollector Collector { get; } = collector;

        public EtwUnmanagedRingBuffer Ring { get; } = ring;

        public EtwSessionKind Kind { get; } = kind;
    }

    private const uint ErrorSuccess = 0u;
    private const uint ErrorAccessDenied = 5u;
    private const uint ErrorAlreadyExists = 183u;
    private const ulong InvalidProcessTraceHandle = ulong.MaxValue;

    private const uint WnodeFlagTracedGuid = 0x00020000u;
    // SystemTime (2) uses KeQuerySystemTime directly so ETW event timestamps stay aligned with live
    // guest UTC across Hyper-V Warm Standby pauses and time-sync jumps (unlike QPC = 1, which stays
    // anchored to the pre-pause session start offset).
    private const uint WnodeClientContextSystemTime = 2u;
    private const uint EventTraceRealTimeMode = 0x00000100u;
    private const uint EventTraceSystemLoggerMode = 0x02000000u;
    private const uint EventTraceIndependentSessionMode = 0x08000000u;
    private const uint EventTraceControlQuery = 0u;
    private const uint EventTraceControlStop = 1u;
    private const uint EventControlCodeEnableProvider = 1u;
    private const byte TraceLevelInformation = 4;
    private const byte TraceLevelVerbose = 5;
    private const uint ProcessTraceModeRealTime = 0x00000100u;
    private const uint ProcessTraceModeEventRecord = 0x10000000u;
    private const ushort EventHeaderFlag32BitHeader = 0x0020;

    private const uint EnableTraceParametersVersion2 = 2u;
    private const uint EventEnablePropertyProcessStartKey = 0x00000080u;
    private const ushort EventHeaderExtTypeProcessStartKey = 0x000D;
    private const uint EventFilterTypeEventId = 0x80000200u;

    private const int ThreadPriorityTimeCritical = 15;
    private const int CriticalRingCapacityBytes = 4 * 1024 * 1024;
    private const int SysProcRingCapacityBytes = 4 * 1024 * 1024;
    private const int BulkRingCapacityBytes = 16 * 1024 * 1024;
    private const int BulkRingMaxPayloadBytes = 65_535;
    private const int WatchdogRingCapacityBytes = 256 * 1024;

    private const ulong KeywordKernelProcess = 0x10ul | 0x20ul; // Process + Thread
    private const ulong KeywordKernelFileIo = 0x20ul;
    private const ulong KeywordKernelFileCreate = 0x80ul;
    private const ulong KeywordKernelFileRead = 0x100ul;
    private const ulong KeywordKernelFile =
        0x10ul
        | KeywordKernelFileIo
        | KeywordKernelFileCreate
        | KeywordKernelFileRead
        | 0x200ul
        | 0x400ul
        | 0x800ul
        | 0x1000ul;
    private const ulong KeywordKernelRegistry = 0x1ul | 0x4ul | 0x100ul | 0x200ul | 0x1000ul | 0x2000ul | 0x4000ul;
    private const ulong KeywordKernelNetwork = 0x10ul | 0x20ul;
    private const ulong KeywordDnsClientAll = 0ul;
    private const ulong KeywordWmiActivityAll = 0ul;
    private const ulong KeywordServicesTracked = 0x00010000ul | 0x00100000ul | 0x00200000ul | 0x00400000ul;
    private const ulong KeywordTaskSchedulerAll = 0ul;
    private const ulong KeywordShellCoreExec = 0x04010000ul;
    private const ulong KeywordAppModelRuntimeProcess = 0x1ul;
    private const ulong KeywordAuditApiCallsAll = 0ul;
    private const ulong KeywordSystemProcessGeneral = 0x1ul;
    private const ulong KeywordSystemProcessLoader = 0x1000ul; // SYSTEM_PROCESS_KW_LOADER
    private const ulong KeywordSystemProcessCombined = KeywordSystemProcessGeneral | KeywordSystemProcessLoader;
    private const ulong KeywordEventTracingWatchdog = 0x10ul | 0x20ul; // ETW_KEYWORD_SESSION | ETW_KEYWORD_PROVIDER
    // User-Mode Runtime ETW (NOT Kernel ETW): Microsoft-Windows-DotNETRuntime LoaderKeyword (0x8).
    private const ulong KeywordDotNetRuntimeLoader = 0x8ul;
    private const ulong KeywordPowerShellAll = 0ul;
    private const ulong KeywordAmsiAll = 0ul;
    private const ulong KeywordBitsClientAll = 0ul;
    // Microsoft-Windows-TCPIP: bit 0x8 (TcpBindEndpointComplete EID 1008) | bit 0x400000000 (TcpConnectTcbFailedRoute/Failure EID 1021/1034).
    private const ulong KeywordTcpipBindAndConnectFail = 0x0000_0004_0000_0008ul;

    private const uint RegCreatedNewKeyDisposition = 1u;
    private const uint MemCommitState = 0x1000u;
    private const uint PageNoAccessProtect = 0x01u;
    private const uint PageGuardProtect = 0x100u;
    private const int PebProcessParametersOffset64 = 0x20;
    private const int ProcessParametersEnvironmentOffset64 = 0x80;
    private const int MaxProcessEnvironmentInspectBytes = 65536;

    private static readonly Guid s_kernelProcessProviderId = new("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716");
    private static readonly Guid s_kernelFileProviderId = new("EDD08927-9CC4-4E65-B970-C2560FB5C289");
    private static readonly Guid s_kernelRegistryProviderId = new("70EB4F03-C1DE-4F73-A051-33D13D5413BD");
    private static readonly Guid s_kernelNetworkProviderId = new("7DD42A49-5329-4832-8DFD-43D979153A88");
    private static readonly Guid s_dnsClientProviderId = new("1C95126E-7EEA-49A9-A3FE-A378B03DDB4D");
    private static readonly Guid s_wmiActivityProviderId = new("1418EF04-B0B4-4623-BF7E-D74AB47BBDAA");
    private static readonly Guid s_servicesProviderId = new("0063715B-EEDA-4007-9429-AD526F62696E");
    private static readonly Guid s_taskSchedulerProviderId = new("DE7B24EA-73C8-4A09-985D-5BDADCFA9017");
    private static readonly Guid s_shellCoreProviderId = new("30336ED4-E327-447C-9DE0-51B652C86108");
    private static readonly Guid s_appModelRuntimeProviderId = new("F1EF270A-0D32-4352-BA52-DBAB41E1D859");
    private static readonly Guid s_kernelAuditApiCallsProviderId = new("E02A841C-75A3-4FA7-AFC8-AE09CF9B7F23");
    private static readonly Guid s_systemProcessProviderId = new("151F55DC-467D-471F-83B5-5F889D46FF66");
    private static readonly Guid s_classicProcessGuid = new("3D6FA8D0-FE05-11D0-9DDA-00C04FD7BA7C");
    private static readonly Guid s_classicImageLoadGuid = new("2CB15D1D-5FC1-11D2-ABE1-00A0C911F518");
    private static readonly Guid s_kernelEventTracingProviderId = new("B675EC37-BDB6-4648-BC92-F3FDC74D3CA2");
    // User-Mode Runtime ETW (NOT Kernel ETW): Microsoft-Windows-DotNETRuntime (verified on Win11 26H2).
    private static readonly Guid s_dotNetRuntimeProviderId = new("E13C0D23-CCBC-4E12-931B-D9CC2EEE27E4");
    private static readonly Guid s_powerShellProviderId = new("A0C1853B-5C40-4B15-8766-3CF1C58F985A");
    private static readonly Guid s_powerShellCoreProviderId = new("F90714A8-5509-434A-BF6D-B1624C8A19A2");
    private static readonly Guid s_amsiProviderId = new("2A576B87-09A7-520E-C21A-4942F0271D67");
    private static readonly Guid s_bitsClientProviderId = new("EF1CC15B-46C1-414E-BB95-E76B077BD51E");
    private static readonly Guid s_tcpipProviderId = new("2F07E2EE-15DB-40F1-90EF-9D7BA282188A");

    private static ReadOnlySpan<ushort> KernelProcessEventIds => [1, 2, 3];
    private static ReadOnlySpan<ushort> KernelFileEventIds => [10, 11, 12, 14, 15, 16, 26, 27, 28, 30];
    private static ReadOnlySpan<ushort> KernelFileShedEventIds => [10, 11, 14, 16, 26, 27, 28, 30];
    private static ReadOnlySpan<ushort> KernelRegistryEventIds => [1, 2, 3, 5, 6, 13, 15];
    // Strictly omit 4-byte EID 17 (TCPv4 Reconnect) — only Connect (12/28), Accept (15/31), and UDP Send (42/58).
    private static ReadOnlySpan<ushort> KernelNetworkEventIds => [12, 15, 28, 31, 42, 58];
    private static ReadOnlySpan<ushort> DnsClientEventIds => [3006, 3008, 3020];
    private static ReadOnlySpan<ushort> WmiActivityEventIds => [11, 22, 23, 5857, 5858, 5859, 5860, 5861];
    private static ReadOnlySpan<ushort> ServicesEventIds => [105, 200, 201, 202, 203, 204, 205];
    private static ReadOnlySpan<ushort> TaskSchedulerEventIds => [106, 129, 140, 141, 200];
    private static ReadOnlySpan<ushort> ShellCoreEventIds => [9707, 9708, 9709, 9710];
    private static ReadOnlySpan<ushort> AppModelRuntimeEventIds => [1];
    private static ReadOnlySpan<ushort> KernelAuditApiCallsEventIds => [1, 2, 3, 4, 5, 6];
    private static ReadOnlySpan<ushort> KernelEventTracingEventIds => [11, 12, 15, 17];
    // User-Mode Runtime ETW (NOT Kernel ETW): ModuleLoad (152) only (153 is ModuleUnload).
    private static ReadOnlySpan<ushort> DotNetRuntimeEventIds => [152];
    private static ReadOnlySpan<ushort> PowerShellEventIds => [4104];
    private static ReadOnlySpan<ushort> AmsiEventIds => [1101];
    private static ReadOnlySpan<ushort> BitsClientEventIds => [3, 4, 6, 59, 60, 16403];
    private static ReadOnlySpan<ushort> TcpipEventIds => [1008, 1021, 1034];

    private EtwUnmanagedRingBuffer? _criticalRing;
    private EtwUnmanagedRingBuffer? _sysProcRing;
    private EtwUnmanagedRingBuffer? _bulkRing;
    private EtwUnmanagedRingBuffer? _watchdogRing;

    private ulong _criticalConsumerHandle = InvalidProcessTraceHandle;
    private ulong _sysProcConsumerHandle = InvalidProcessTraceHandle;
    private ulong _bulkConsumerHandle = InvalidProcessTraceHandle;
    private ulong _watchdogConsumerHandle = InvalidProcessTraceHandle;

    private Thread? _criticalConsumerThread;
    private Thread? _sysProcConsumerThread;
    private Thread? _bulkConsumerThread;
    private Thread? _watchdogConsumerThread;

    private void EnsureUnmanagedRingsAllocatedLocked()
    {
        _criticalRing ??= new EtwUnmanagedRingBuffer(CriticalRingCapacityBytes);
        _sysProcRing ??= new EtwUnmanagedRingBuffer(SysProcRingCapacityBytes);
        _bulkRing ??= new EtwUnmanagedRingBuffer(BulkRingCapacityBytes, BulkRingMaxPayloadBytes);
        _watchdogRing ??= new EtwUnmanagedRingBuffer(WatchdogRingCapacityBytes);
    }

    private void ResetUnmanagedRingsWhenStoppedLocked()
    {
        // Only safe when all ETW producer threads and the Correlator thread are completely stopped.
        if (IsCorrelatorActive
            || _criticalConsumerThread?.IsAlive == true
            || _sysProcConsumerThread?.IsAlive == true
            || _bulkConsumerThread?.IsAlive == true
            || _watchdogConsumerThread?.IsAlive == true)
        {
            return;
        }

        _criticalRing?.Reset();
        _sysProcRing?.Reset();
        _bulkRing?.Reset();
        _watchdogRing?.Reset();
    }

    private void DisposeUnmanagedRingsLocked()
    {
        bool correlatorAlive = IsCorrelatorActive || _correlatorThread?.IsAlive == true;
        if (!correlatorAlive && _criticalConsumerThread?.IsAlive != true)
        {
            _criticalRing?.Dispose();
            _criticalRing = null;
        }

        if (!correlatorAlive && _sysProcConsumerThread?.IsAlive != true)
        {
            _sysProcRing?.Dispose();
            _sysProcRing = null;
        }

        if (!correlatorAlive && _bulkConsumerThread?.IsAlive != true)
        {
            _bulkRing?.Dispose();
            _bulkRing = null;
        }

        if (!correlatorAlive && _watchdogConsumerThread?.IsAlive != true)
        {
            _watchdogRing?.Dispose();
            _watchdogRing = null;
        }
    }

    private unsafe bool StartEtwSessionCore()
    {
        Volatile.Write(ref _stoppingEtw, 0);
        Volatile.Write(ref _bulkSheddingActive, 0);
        _bulkHighWaterSinceTimestamp = 0;

        // Stop any stale sessions left over from a prior abnormal termination.
        StopTraceSessionBestEffort(0ul, _sessionName);
        StopTraceSessionBestEffort(0ul, _sysProcSessionName);
        StopTraceSessionBestEffort(0ul, _bulkSessionName);
        StopTraceSessionBestEffort(0ul, _watchdogSessionName);
        ResetSingleThreadEtwCaches();
        ResetUnmanagedRingsWhenStoppedLocked();

        // Start Critical session first; if insufficient privileges, fail cleanly without allocating unmanaged rings.
        if (!StartCriticalSessionLocked())
        {
            return false;
        }

        // Start the single dedicated Correlator thread before opening secondary sessions.
        StartCorrelatorThread();

        // Best-effort secondary sessions: SysProc (kernel CommandLine), Bulk (File+Registry), Watchdog (ETW tamper).
        _ = StartSysProcSessionLocked();
        _ = StartBulkSessionLocked();
        _ = StartWatchdogSessionLocked();

        if (_logger is not null)
        {
            KernelTelemetryLog.EtwStarted(_logger, _sessionName);
        }

        return true;
    }

    private unsafe bool StartCriticalSessionLocked()
    {
        uint status = StartTraceSession(
            _sessionName,
            bufferSizeKb: 64u,
            minBuffers: 16u,
            maxBuffers: 64u,
            logFileMode: EventTraceRealTimeMode | EventTraceIndependentSessionMode,
            out ulong sessionHandle);
        if (status == ErrorAlreadyExists)
        {
            StopTraceSessionBestEffort(0ul, _sessionName);
            status = StartTraceSession(
                _sessionName,
                bufferSizeKb: 64u,
                minBuffers: 16u,
                maxBuffers: 64u,
                logFileMode: EventTraceRealTimeMode | EventTraceIndependentSessionMode,
                out sessionHandle);
        }

        if (status != ErrorSuccess)
        {
            if (_logger is not null)
            {
                if (status == ErrorAccessDenied)
                {
                    KernelTelemetryLog.EtwUnavailableInsufficientPrivileges(_logger, _sessionName);
                }
                else
                {
                    KernelTelemetryLog.EtwStartFailed(_logger, _sessionName, status);
                }
            }

            return false;
        }

        Volatile.Write(ref _sessionHandle, sessionHandle);
        EnsureUnmanagedRingsAllocatedLocked();
        EnableCriticalSessionProviders(sessionHandle);

        if (!OpenAndStartConsumerThread(
            _sessionName,
            _criticalRing!,
            EtwSessionKind.Critical,
            "SysTraceCritical",
            ThreadPriority.Highest,
            setTimeCritical: true,
            ref _criticalConsumerHandle,
            ref _criticalConsumerThread))
        {
            ulong toStop = Interlocked.Exchange(ref _sessionHandle, 0ul);
            if (toStop != 0ul)
            {
                StopTraceSessionBestEffort(toStop, _sessionName);
            }

            return false;
        }

        Volatile.Write(ref _etwActive, 1);
        return true;
    }

    private void EnableCriticalSessionProviders(ulong sessionHandle)
    {
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_kernelProcessProviderId,
            KeywordKernelProcess,
            KernelProcessEventIds,
            optionalProvider: false);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_kernelNetworkProviderId,
            KeywordKernelNetwork,
            KernelNetworkEventIds,
            optionalProvider: false,
            enableProperty: EventEnablePropertyProcessStartKey);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_dnsClientProviderId,
            KeywordDnsClientAll,
            DnsClientEventIds,
            optionalProvider: false,
            enableProperty: EventEnablePropertyProcessStartKey);

        // Low-volume public ETW breakaway, WMI query, and Tier A audit providers degrade gracefully on stripped SKUs.
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_wmiActivityProviderId,
            KeywordWmiActivityAll,
            WmiActivityEventIds,
            optionalProvider: true);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_servicesProviderId,
            KeywordServicesTracked,
            ServicesEventIds,
            optionalProvider: true);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_taskSchedulerProviderId,
            KeywordTaskSchedulerAll,
            TaskSchedulerEventIds,
            optionalProvider: true);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_shellCoreProviderId,
            KeywordShellCoreExec,
            ShellCoreEventIds,
            optionalProvider: true);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_appModelRuntimeProviderId,
            KeywordAppModelRuntimeProcess,
            AppModelRuntimeEventIds,
            optionalProvider: true);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_kernelAuditApiCallsProviderId,
            KeywordAuditApiCallsAll,
            KernelAuditApiCallsEventIds,
            optionalProvider: true,
            enableProperty: EventEnablePropertyProcessStartKey);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_bitsClientProviderId,
            KeywordBitsClientAll,
            BitsClientEventIds,
            optionalProvider: true);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_tcpipProviderId,
            KeywordTcpipBindAndConnectFail,
            TcpipEventIds,
            optionalProvider: true,
            enableProperty: EventEnablePropertyProcessStartKey);

        // User-Mode Runtime ETW (NOT Kernel ETW): Microsoft-Windows-DotNETRuntime LoaderKeyword (0x8)
        // at Informational level (4), filtered to ModuleLoad (152) to correlate in-memory .NET
        // assembly loads without ModuleUnload (153) or high-volume JIT/GC noise.
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_dotNetRuntimeProviderId,
            KeywordDotNetRuntimeLoader,
            DotNetRuntimeEventIds,
            optionalProvider: true,
            level: TraceLevelInformation,
            enableProperty: EventEnablePropertyProcessStartKey);
    }

    private unsafe bool StartSysProcSessionLocked()
    {
        uint mode = EventTraceRealTimeMode | EventTraceSystemLoggerMode | EventTraceIndependentSessionMode;
        uint status = StartTraceSession(
            _sysProcSessionName,
            bufferSizeKb: 64u,
            minBuffers: 8u,
            maxBuffers: 32u,
            logFileMode: mode,
            out ulong sessionHandle);
        if (status == ErrorAlreadyExists)
        {
            StopTraceSessionBestEffort(0ul, _sysProcSessionName);
            status = StartTraceSession(
                _sysProcSessionName,
                bufferSizeKb: 64u,
                minBuffers: 8u,
                maxBuffers: 32u,
                logFileMode: mode,
                out sessionHandle);
        }

        if (status != ErrorSuccess)
        {
            Volatile.Write(ref _sysProcActive, 0);
            if (_logger is not null)
            {
                KernelTelemetryLog.EtwOptionalProviderSkipped(_logger, s_systemProcessProviderId, status);
            }

            return false;
        }

        Volatile.Write(ref _sysProcSessionHandle, sessionHandle);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_systemProcessProviderId,
            KeywordSystemProcessCombined,
            ReadOnlySpan<ushort>.Empty,
            optionalProvider: true);

        if (!OpenAndStartConsumerThread(
            _sysProcSessionName,
            _sysProcRing!,
            EtwSessionKind.SysProc,
            "SysTraceSysProc",
            ThreadPriority.Highest,
            setTimeCritical: true,
            ref _sysProcConsumerHandle,
            ref _sysProcConsumerThread))
        {
            ulong toStop = Interlocked.Exchange(ref _sysProcSessionHandle, 0ul);
            if (toStop != 0ul)
            {
                StopTraceSessionBestEffort(toStop, _sysProcSessionName);
            }

            Volatile.Write(ref _sysProcActive, 0);
            return false;
        }

        Volatile.Write(ref _sysProcActive, 1);
        return true;
    }

    private unsafe bool StartBulkSessionLocked()
    {
        uint mode = EventTraceRealTimeMode | EventTraceIndependentSessionMode;
        uint status = StartTraceSession(
            _bulkSessionName,
            bufferSizeKb: 256u,
            minBuffers: 32u,
            maxBuffers: 128u,
            logFileMode: mode,
            out ulong sessionHandle);
        if (status == ErrorAlreadyExists)
        {
            StopTraceSessionBestEffort(0ul, _bulkSessionName);
            status = StartTraceSession(
                _bulkSessionName,
                bufferSizeKb: 256u,
                minBuffers: 32u,
                maxBuffers: 128u,
                logFileMode: mode,
                out sessionHandle);
        }

        if (status != ErrorSuccess)
        {
            if (_logger is not null)
            {
                KernelTelemetryLog.EtwStartFailed(_logger, _bulkSessionName, status);
            }

            return false;
        }

        Volatile.Write(ref _bulkSessionHandle, sessionHandle);
        EnableBulkSessionProviders(sessionHandle);

        if (!OpenAndStartConsumerThread(
            _bulkSessionName,
            _bulkRing!,
            EtwSessionKind.Bulk,
            "SysTraceBulk",
            ThreadPriority.AboveNormal,
            setTimeCritical: false,
            ref _bulkConsumerHandle,
            ref _bulkConsumerThread))
        {
            ulong toStop = Interlocked.Exchange(ref _bulkSessionHandle, 0ul);
            if (toStop != 0ul)
            {
                StopTraceSessionBestEffort(toStop, _bulkSessionName);
            }

            return false;
        }

        return true;
    }

    private void EnableBulkFileProvider(ulong sessionHandle, bool shedding)
    {
        ulong fileKeywords = shedding
            ? (KeywordKernelFile & ~(KeywordKernelFileCreate | KeywordKernelFileRead))
            : KeywordKernelFile;
        ReadOnlySpan<ushort> eventIds = shedding ? KernelFileShedEventIds : KernelFileEventIds;
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_kernelFileProviderId,
            fileKeywords,
            eventIds,
            optionalProvider: false,
            level: TraceLevelInformation,
            enableProperty: EventEnablePropertyProcessStartKey);
    }

    private void EnableBulkSessionProviders(ulong sessionHandle)
    {
        EnableBulkFileProvider(sessionHandle, Volatile.Read(ref _bulkSheddingActive) != 0);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_kernelRegistryProviderId,
            KeywordKernelRegistry,
            KernelRegistryEventIds,
            optionalProvider: false,
            enableProperty: EventEnablePropertyProcessStartKey);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_powerShellProviderId,
            KeywordPowerShellAll,
            PowerShellEventIds,
            optionalProvider: true,
            level: TraceLevelVerbose,
            enableProperty: EventEnablePropertyProcessStartKey);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_powerShellCoreProviderId,
            KeywordPowerShellAll,
            PowerShellEventIds,
            optionalProvider: true,
            level: TraceLevelVerbose,
            enableProperty: EventEnablePropertyProcessStartKey);
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_amsiProviderId,
            KeywordAmsiAll,
            AmsiEventIds,
            optionalProvider: true,
            level: TraceLevelInformation,
            enableProperty: EventEnablePropertyProcessStartKey);
    }

    private unsafe bool StartWatchdogSessionLocked()
    {
        uint mode = EventTraceRealTimeMode | EventTraceIndependentSessionMode;
        uint status = StartTraceSession(
            _watchdogSessionName,
            bufferSizeKb: 16u,
            minBuffers: 4u,
            maxBuffers: 8u,
            logFileMode: mode,
            out ulong sessionHandle);
        if (status == ErrorAlreadyExists)
        {
            StopTraceSessionBestEffort(0ul, _watchdogSessionName);
            status = StartTraceSession(
                _watchdogSessionName,
                bufferSizeKb: 16u,
                minBuffers: 4u,
                maxBuffers: 8u,
                logFileMode: mode,
                out sessionHandle);
        }

        if (status != ErrorSuccess)
        {
            if (_logger is not null)
            {
                KernelTelemetryLog.EtwOptionalProviderSkipped(_logger, s_kernelEventTracingProviderId, status);
            }

            return false;
        }

        Volatile.Write(ref _watchdogSessionHandle, sessionHandle);
        // MUST use TRACE_LEVEL_VERBOSE (5) with ETW_KEYWORD_SESSION | ETW_KEYWORD_PROVIDER (0x10 | 0x20).
        EnableProviderWithEventFilterBestEffort(
            sessionHandle,
            s_kernelEventTracingProviderId,
            KeywordEventTracingWatchdog,
            KernelEventTracingEventIds,
            optionalProvider: true,
            level: TraceLevelVerbose);

        if (!OpenAndStartConsumerThread(
            _watchdogSessionName,
            _watchdogRing!,
            EtwSessionKind.Watchdog,
            "SysTraceWatchdog",
            ThreadPriority.AboveNormal,
            setTimeCritical: false,
            ref _watchdogConsumerHandle,
            ref _watchdogConsumerThread))
        {
            ulong toStop = Interlocked.Exchange(ref _watchdogSessionHandle, 0ul);
            if (toStop != 0ul)
            {
                StopTraceSessionBestEffort(toStop, _watchdogSessionName);
            }

            return false;
        }

        return true;
    }

    private unsafe bool OpenAndStartConsumerThread(
        string sessionName,
        EtwUnmanagedRingBuffer ring,
        EtwSessionKind kind,
        string threadName,
        ThreadPriority threadPriority,
        bool setTimeCritical,
        ref ulong consumerHandleSlot,
        ref Thread? consumerThreadSlot)
    {
        var callbackContext = new EtwCallbackContext(this, ring, kind);
        GCHandle contextHandle = GCHandle.Alloc(callbackContext, GCHandleType.Normal);
        ulong consumerHandle = InvalidProcessTraceHandle;
        bool threadStarted = false;

        try
        {
            fixed (char* sessionNamePtr = sessionName)
            {
                EtwNative.EventTraceLogfileW logfile = default;
                logfile.LoggerName = sessionNamePtr;
                // Deliberately omit PROCESS_TRACE_MODE_RAW_TIMESTAMP so ProcessTrace converts QPC to UTC FILETIME.
                logfile.ProcessTraceMode = ProcessTraceModeRealTime | ProcessTraceModeEventRecord;
                logfile.BufferCallback = &OnBufferCallback;
                logfile.EventRecordCallback = &OnEventRecordCallback;
                logfile.Context = GCHandle.ToIntPtr(contextHandle);

                consumerHandle = EtwNative.OpenTraceW(ref logfile);
            }

            if (consumerHandle == InvalidProcessTraceHandle)
            {
                int openError = Marshal.GetLastPInvokeError();
                if (_logger is not null)
                {
                    KernelTelemetryLog.EtwOpenTraceFailed(_logger, sessionName, (uint)openError);
                }

                return false;
            }

            Volatile.Write(ref consumerHandleSlot, consumerHandle);

            ulong capturedHandle = consumerHandle;
            var consumerThread = new Thread(() => RunProcessTraceLoop(capturedHandle, kind, contextHandle, setTimeCritical))
            {
                IsBackground = true,
                Name = threadName,
                Priority = threadPriority,
            };
            consumerThreadSlot = consumerThread;
            consumerThread.Start();
            threadStarted = true;
            return true;
        }
        finally
        {
            if (!threadStarted)
            {
                consumerThreadSlot = null;
                if (consumerHandle != InvalidProcessTraceHandle)
                {
                    ulong toClose = Interlocked.Exchange(ref consumerHandleSlot, InvalidProcessTraceHandle);
                    if (toClose != InvalidProcessTraceHandle)
                    {
                        _ = EtwNative.CloseTrace(toClose);
                    }
                }

                if (contextHandle.IsAllocated)
                {
                    contextHandle.Free();
                }
            }
        }
    }

    private void StopEtwSessionCore()
    {
        Volatile.Write(ref _stoppingEtw, 1);
        Volatile.Write(ref _etwActive, 0);
        Volatile.Write(ref _sysProcActive, 0);
        Volatile.Write(ref _bulkSheddingActive, 0);

        try
        {
            _ = StopSessionHandleAndConsumer(ref _watchdogSessionHandle, _watchdogSessionName, ref _watchdogConsumerHandle, ref _watchdogConsumerThread);
            _ = StopSessionHandleAndConsumer(ref _bulkSessionHandle, _bulkSessionName, ref _bulkConsumerHandle, ref _bulkConsumerThread);
            _ = StopSessionHandleAndConsumer(ref _sysProcSessionHandle, _sysProcSessionName, ref _sysProcConsumerHandle, ref _sysProcConsumerThread);
            _ = StopSessionHandleAndConsumer(ref _sessionHandle, _sessionName, ref _criticalConsumerHandle, ref _criticalConsumerThread);

            StopCorrelatorThread();
            ResetSingleThreadEtwCaches();
            FlushHeldAgentOpens();
            ForgetAgentOpens();
        }
        finally
        {
            Volatile.Write(ref _stoppingEtw, 0);
        }
    }

    private static bool StopSessionHandleAndConsumer(
        ref ulong sessionHandleSlot,
        string sessionName,
        ref ulong consumerHandleSlot,
        ref Thread? consumerThreadSlot)
    {
        ulong sessionHandle = Interlocked.Exchange(ref sessionHandleSlot, 0ul);
        if (sessionHandle != 0ul)
        {
            StopTraceSessionBestEffort(sessionHandle, sessionName);
        }

        ulong consumerHandle = Interlocked.Exchange(ref consumerHandleSlot, InvalidProcessTraceHandle);
        if (consumerHandle != InvalidProcessTraceHandle)
        {
            _ = EtwNative.CloseTrace(consumerHandle);
        }

        Thread? thread = consumerThreadSlot;
        if (thread is not null && thread.IsAlive && thread != Thread.CurrentThread)
        {
            if (!thread.Join(TimeSpan.FromSeconds(3)))
            {
                return false;
            }
        }

        consumerThreadSlot = null;
        return true;
    }

    private void RecoverTamperedEtwSessionBestEffort(string sessionName, Guid disabledProviderId)
    {
        if (Volatile.Read(ref _disposed) != 0 || !IsTelemetryEnabled)
        {
            return;
        }

        lock (_etwLifecycleLock)
        {
            if (Volatile.Read(ref _disposed) != 0 || !IsTelemetryEnabled || !_started)
            {
                return;
            }

            if (string.Equals(sessionName, _sessionName, StringComparison.OrdinalIgnoreCase))
            {
                LoseTrackOfAllHandles();
            }

            if (disabledProviderId != Guid.Empty)
            {
                if (string.Equals(sessionName, _sessionName, StringComparison.OrdinalIgnoreCase))
                {
                    ulong handle = Volatile.Read(ref _sessionHandle);
                    if (handle != 0ul)
                    {
                        EnableCriticalSessionProviders(handle);
                    }
                }
                else if (string.Equals(sessionName, _bulkSessionName, StringComparison.OrdinalIgnoreCase))
                {
                    ulong handle = Volatile.Read(ref _bulkSessionHandle);
                    if (handle != 0ul)
                    {
                        EnableBulkSessionProviders(handle);
                    }
                }
                else if (string.Equals(sessionName, _sysProcSessionName, StringComparison.OrdinalIgnoreCase))
                {
                    ulong handle = Volatile.Read(ref _sysProcSessionHandle);
                    if (handle != 0ul)
                    {
                        EnableProviderWithEventFilterBestEffort(
                            handle,
                            s_systemProcessProviderId,
                            KeywordSystemProcessCombined,
                            ReadOnlySpan<ushort>.Empty,
                            optionalProvider: true);
                    }
                }

                return;
            }

            // Never reset any SPSC ring during live watchdog recovery: the Correlator and sibling
            // session producer threads remain active. Only restart a session after its prior producer
            // thread has exited cleanly so each ring maintains a strict single producer.
            if (string.Equals(sessionName, _sessionName, StringComparison.OrdinalIgnoreCase))
            {
                if (StopSessionHandleAndConsumer(ref _sessionHandle, _sessionName, ref _criticalConsumerHandle, ref _criticalConsumerThread))
                {
                    _ = StartCriticalSessionLocked();
                }
            }
            else if (string.Equals(sessionName, _bulkSessionName, StringComparison.OrdinalIgnoreCase))
            {
                if (StopSessionHandleAndConsumer(ref _bulkSessionHandle, _bulkSessionName, ref _bulkConsumerHandle, ref _bulkConsumerThread))
                {
                    _ = StartBulkSessionLocked();
                }
            }
            else if (string.Equals(sessionName, _sysProcSessionName, StringComparison.OrdinalIgnoreCase))
            {
                if (StopSessionHandleAndConsumer(ref _sysProcSessionHandle, _sysProcSessionName, ref _sysProcConsumerHandle, ref _sysProcConsumerThread))
                {
                    _ = StartSysProcSessionLocked();
                }
            }
            else if (string.Equals(sessionName, _watchdogSessionName, StringComparison.OrdinalIgnoreCase))
            {
                if (StopSessionHandleAndConsumer(ref _watchdogSessionHandle, _watchdogSessionName, ref _watchdogConsumerHandle, ref _watchdogConsumerThread))
                {
                    _ = StartWatchdogSessionLocked();
                }
            }
        }
    }

    private void ResetSingleThreadEtwCaches()
    {
        _fileObjects.Clear();
        _fileKeys.Clear();
        _registryKeyObjects.Clear();
        lock (_stateLock)
        {
            _recentFileWriteTicks.Clear();
        }
    }

    private unsafe void RunProcessTraceLoop(
        ulong consumerHandle,
        EtwSessionKind kind,
        GCHandle contextHandle,
        bool setTimeCritical)
    {
        if (setTimeCritical)
        {
            _ = EtwNative.SetThreadPriority(EtwNative.GetCurrentThread(), ThreadPriorityTimeCritical);
        }

        try
        {
            ulong handle = consumerHandle;
            _ = EtwNative.ProcessTrace(&handle, 1u, null, null);
        }
        finally
        {
            switch (kind)
            {
                case EtwSessionKind.Critical:
                    if (Interlocked.CompareExchange(ref _criticalConsumerHandle, InvalidProcessTraceHandle, consumerHandle) == consumerHandle)
                    {
                        Volatile.Write(ref _etwActive, 0);
                        _ = EtwNative.CloseTrace(consumerHandle);
                    }

                    break;
                case EtwSessionKind.SysProc:
                    if (Interlocked.CompareExchange(ref _sysProcConsumerHandle, InvalidProcessTraceHandle, consumerHandle) == consumerHandle)
                    {
                        Volatile.Write(ref _sysProcActive, 0);
                        _ = EtwNative.CloseTrace(consumerHandle);
                    }

                    break;
                case EtwSessionKind.Bulk:
                    if (Interlocked.CompareExchange(ref _bulkConsumerHandle, InvalidProcessTraceHandle, consumerHandle) == consumerHandle)
                    {
                        _ = EtwNative.CloseTrace(consumerHandle);
                    }

                    break;
                case EtwSessionKind.Watchdog:
                    if (Interlocked.CompareExchange(ref _watchdogConsumerHandle, InvalidProcessTraceHandle, consumerHandle) == consumerHandle)
                    {
                        _ = EtwNative.CloseTrace(consumerHandle);
                    }

                    break;
            }

            if (contextHandle.IsAllocated)
            {
                contextHandle.Free();
            }
        }
    }

    private static unsafe uint StartTraceSession(
        string sessionName,
        uint bufferSizeKb,
        uint minBuffers,
        uint maxBuffers,
        uint logFileMode,
        out ulong sessionHandle)
    {
        uint propsSize = (uint)sizeof(EtwNative.EventTraceProperties);
        uint extraBytes = Math.Max(2048u, (uint)((sessionName.Length + 1) * sizeof(char) * 2));
        uint totalBytes = propsSize + extraBytes;

        byte* buffer = (byte*)NativeMemory.AllocZeroed(totalBytes);
        try
        {
            EtwNative.EventTraceProperties* props = (EtwNative.EventTraceProperties*)buffer;
            props->Wnode.BufferSize = totalBytes;
            props->Wnode.Flags = WnodeFlagTracedGuid;
            props->Wnode.ClientContext = WnodeClientContextSystemTime;
            props->BufferSize = bufferSizeKb;
            props->MinimumBuffers = minBuffers;
            props->MaximumBuffers = maxBuffers;
            props->LogFileMode = logFileMode;
            props->FlushTimer = 1u;
            props->LoggerNameOffset = propsSize;

            return EtwNative.StartTraceW(out sessionHandle, sessionName, buffer);
        }
        finally
        {
            NativeMemory.Free(buffer);
        }
    }

    private unsafe void EnableProviderWithEventFilterBestEffort(
        ulong sessionHandle,
        Guid providerId,
        ulong matchAnyKeyword,
        ReadOnlySpan<ushort> eventIds,
        bool optionalProvider,
        byte level = TraceLevelInformation,
        uint enableProperty = 0u)
    {
        uint status;
        if (!eventIds.IsEmpty)
        {
            int filterSize = 4 + (eventIds.Length * sizeof(ushort));
            byte* filterBuffer = stackalloc byte[filterSize];
            filterBuffer[0] = 1; // FilterIn = TRUE
            filterBuffer[1] = 0; // Reserved
            BinaryPrimitives.WriteUInt16LittleEndian(
                new Span<byte>(filterBuffer + 2, sizeof(ushort)),
                checked((ushort)eventIds.Length));

            for (int i = 0; i < eventIds.Length; i++)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(
                    new Span<byte>(filterBuffer + 4 + (i * sizeof(ushort)), sizeof(ushort)),
                    eventIds[i]);
            }

            var filterDescriptor = new EtwNative.EventFilterDescriptor
            {
                Ptr = (ulong)(nuint)filterBuffer,
                Size = (uint)filterSize,
                Type = EventFilterTypeEventId,
            };

            var enableParams = new EtwNative.EnableTraceParameters
            {
                Version = EnableTraceParametersVersion2,
                EnableProperty = enableProperty,
                ControlFlags = 0u,
                SourceId = Guid.Empty,
                EnableFilterDesc = (nint)(&filterDescriptor),
                FilterDescCount = 1u,
            };

            status = EtwNative.EnableTraceEx2(
                sessionHandle,
                in providerId,
                EventControlCodeEnableProvider,
                level,
                matchAnyKeyword,
                matchAllKeyword: 0ul,
                timeout: 0u,
                enableParameters: &enableParams);
        }
        else if (enableProperty != 0u)
        {
            var enableParams = new EtwNative.EnableTraceParameters
            {
                Version = EnableTraceParametersVersion2,
                EnableProperty = enableProperty,
                ControlFlags = 0u,
                SourceId = Guid.Empty,
                EnableFilterDesc = nint.Zero,
                FilterDescCount = 0u,
            };

            status = EtwNative.EnableTraceEx2(
                sessionHandle,
                in providerId,
                EventControlCodeEnableProvider,
                level,
                matchAnyKeyword,
                matchAllKeyword: 0ul,
                timeout: 0u,
                enableParameters: &enableParams);
        }
        else
        {
            status = EtwNative.EnableTraceEx2(
                sessionHandle,
                in providerId,
                EventControlCodeEnableProvider,
                level,
                matchAnyKeyword,
                matchAllKeyword: 0ul,
                timeout: 0u,
                enableParameters: null);
        }

        if (status != ErrorSuccess && _logger is not null)
        {
            if (optionalProvider)
            {
                KernelTelemetryLog.EtwOptionalProviderSkipped(_logger, providerId, status);
            }
            else
            {
                KernelTelemetryLog.EtwProviderEnableFailed(_logger, providerId, status);
            }
        }
    }

    private unsafe void QueryAndRecordSessionHealth(
        ulong handle,
        string sessionName,
        long ringDropped,
        long hookRingDropped,
        bool bulkSheddingActive,
        DateTimeOffset timestampUtc)
    {
        if (handle == 0ul)
        {
            return;
        }

        uint propsSize = (uint)sizeof(EtwNative.EventTraceProperties);
        uint extraBytes = Math.Max(2048u, (uint)((sessionName.Length + 1) * sizeof(char) * 2));
        uint totalBytes = propsSize + extraBytes;

        byte* buffer = (byte*)NativeMemory.AllocZeroed(totalBytes);
        try
        {
            EtwNative.EventTraceProperties* props = (EtwNative.EventTraceProperties*)buffer;
            props->Wnode.BufferSize = totalBytes;
            props->LoggerNameOffset = propsSize;

            uint status = EtwNative.ControlTraceW(handle, sessionName, buffer, EventTraceControlQuery);
            if (status != ErrorSuccess)
            {
                return;
            }

            string detail = string.Equals(sessionName, _sessionName, StringComparison.Ordinal)
                ? string.Create(
                    CultureInfo.InvariantCulture,
                    $"Buffers={props->NumberOfBuffers}, Free={props->FreeBuffers}, Written={props->BuffersWritten}, NetObs={Interlocked.Read(ref _totalKernelNetworkEventsObserved)}")
                : string.Create(
                    CultureInfo.InvariantCulture,
                    $"Buffers={props->NumberOfBuffers}, Free={props->FreeBuffers}, Written={props->BuffersWritten}");

            RecordHealthMetric(new TelemetryHealthMetric(
                TimestampUtc: timestampUtc,
                SessionName: sessionName,
                EventsLost: props->EventsLost,
                RealTimeBuffersLost: props->RealTimeBuffersLost,
                RingDropped: ringDropped,
                HookRingDropped: hookRingDropped,
                BulkSheddingActive: bulkSheddingActive,
                Detail: detail));
        }
        finally
        {
            NativeMemory.Free(buffer);
        }
    }

    public unsafe string BuildDiagnosticSummary()
    {
        bool enabled = IsTelemetryEnabled;
        ulong handle = Volatile.Read(ref _sessionHandle);
        if (handle == 0ul)
        {
            return string.Create(
                CultureInfo.InvariantCulture,
                $"Enabled={enabled}, Session='{_sessionName}', Active=false, TrackShellChildren={TrackInteractiveShellChildren}");
        }

        uint propsSize = (uint)sizeof(EtwNative.EventTraceProperties);
        uint extraBytes = Math.Max(2048u, (uint)((_sessionName.Length + 1) * sizeof(char) * 2));
        uint totalBytes = propsSize + extraBytes;

        byte* buffer = (byte*)NativeMemory.AllocZeroed(totalBytes);
        try
        {
            EtwNative.EventTraceProperties* props = (EtwNative.EventTraceProperties*)buffer;
            props->Wnode.BufferSize = totalBytes;
            props->LoggerNameOffset = propsSize;

            uint status = EtwNative.ControlTraceW(handle, _sessionName, buffer, EventTraceControlQuery);
            if (status != ErrorSuccess)
            {
                return string.Create(
                    CultureInfo.InvariantCulture,
                    $"Enabled={enabled}, Session='{_sessionName}', Active=true, QueryStatus={status}");
            }

            return string.Create(
                CultureInfo.InvariantCulture,
                $"Enabled={enabled}, Session='{_sessionName}', Active=true, SysProc={IsSysProcSessionActive}, BulkShed={IsBulkSheddingActive}, Buffers={props->NumberOfBuffers}, FreeBuffers={props->FreeBuffers}, BuffersWritten={props->BuffersWritten}, EventsLost={props->EventsLost}, RealTimeBuffersLost={props->RealTimeBuffersLost}, RingDrop(C/S/B)={_criticalRing?.DroppedCount ?? 0}/{_sysProcRing?.DroppedCount ?? 0}/{_bulkRing?.DroppedCount ?? 0}");
        }
        finally
        {
            NativeMemory.Free(buffer);
        }
    }

    private static unsafe void StopTraceSessionBestEffort(ulong sessionHandle, string sessionName)
    {
        uint propsSize = (uint)sizeof(EtwNative.EventTraceProperties);
        uint extraBytes = Math.Max(2048u, (uint)((sessionName.Length + 1) * sizeof(char) * 2));
        uint totalBytes = propsSize + extraBytes;

        byte* buffer = (byte*)NativeMemory.AllocZeroed(totalBytes);
        try
        {
            EtwNative.EventTraceProperties* props = (EtwNative.EventTraceProperties*)buffer;
            props->Wnode.BufferSize = totalBytes;
            props->LoggerNameOffset = propsSize;

            _ = EtwNative.ControlTraceW(sessionHandle, sessionName, buffer, EventTraceControlStop);
        }
        finally
        {
            NativeMemory.Free(buffer);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private unsafe ulong ExtractProcessStartKey(EtwNative.EventRecord* record)
    {
        if (record->ExtendedDataCount > 0 && record->ExtendedData != nint.Zero)
        {
            EtwNative.EventHeaderExtendedDataItem* items = (EtwNative.EventHeaderExtendedDataItem*)record->ExtendedData;
            int count = record->ExtendedDataCount;
            for (int i = 0; i < count; i++)
            {
                if (items[i].ExtType == EventHeaderExtTypeProcessStartKey
                    && items[i].DataSize >= sizeof(ulong)
                    && items[i].DataPtr != 0ul)
                {
                    ulong key = *(ulong*)(nuint)items[i].DataPtr;
                    ulong prefix = key & 0xFFFF_0000_0000_0000UL;
                    if (prefix != 0ul && Volatile.Read(ref _bootProcessStartKeyPrefix) == 0L)
                    {
                        _ = Interlocked.CompareExchange(
                            ref _bootProcessStartKeyPrefix,
                            unchecked((long)prefix),
                            0L);
                    }

                    return key;
                }
            }
        }

        return 0ul;
    }

    private ulong NormalizeKernelProcessStartKey(ulong rawKeyOrSeq)
    {
        if (rawKeyOrSeq == 0ul || (rawKeyOrSeq & 0xFFFF_0000_0000_0000UL) != 0ul)
        {
            return rawKeyOrSeq;
        }

        long cached = Volatile.Read(ref _bootProcessStartKeyPrefix);
        if (cached == 0L)
        {
            ulong selfKey = Hooks.ApiHookInjector.TryQueryCurrentProcessStartKey();
            ulong selfPrefix = selfKey & 0xFFFF_0000_0000_0000UL;
            if (selfPrefix != 0ul)
            {
                _ = Interlocked.CompareExchange(
                    ref _bootProcessStartKeyPrefix,
                    unchecked((long)selfPrefix),
                    0L);
                cached = unchecked((long)selfPrefix);
            }
        }

        return cached != 0L ? (unchecked((ulong)cached) | rawKeyOrSeq) : rawKeyOrSeq;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe uint OnBufferCallback(nint logfilePtr)
    {
        if (logfilePtr == nint.Zero)
        {
            return 0u;
        }

        EtwNative.EventTraceLogfileW* logfile = (EtwNative.EventTraceLogfileW*)logfilePtr;
        if (logfile->Context == nint.Zero)
        {
            return 0u;
        }

        GCHandle handle = GCHandle.FromIntPtr(logfile->Context);
        if (!handle.IsAllocated || handle.Target is not EtwCallbackContext context)
        {
            return 0u;
        }

        KernelTelemetryCollector collector = context.Collector;
        // Edge-wakeup Correlator once per ETW buffer (amortized <1 ns per event).
        collector.WakeCorrelator();

        return Volatile.Read(ref collector._disposed) == 0
            && Volatile.Read(ref collector._telemetryEnabled) != 0
            ? 1u
            : 0u;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe void OnEventRecordCallback(EtwNative.EventRecord* record)
    {
        if (record is null || record->UserContext == nint.Zero)
        {
            return;
        }

        GCHandle handle = GCHandle.FromIntPtr(record->UserContext);
        if (!handle.IsAllocated || handle.Target is not EtwCallbackContext context)
        {
            return;
        }

        KernelTelemetryCollector collector = context.Collector;
        if (Volatile.Read(ref collector._disposed) != 0
            || Volatile.Read(ref collector._telemetryEnabled) == 0)
        {
            return;
        }

        uint rawPid = record->EventHeader.ProcessId;
        int rawPidInt = unchecked((int)rawPid);
        ushort eventId = record->EventHeader.EventDescriptor.Id;
        byte version = record->EventHeader.EventDescriptor.Version;
        byte opcode = record->EventHeader.EventDescriptor.Opcode;
        byte pointerSize = (record->EventHeader.Flags & EventHeaderFlag32BitHeader) != 0 ? (byte)4 : (byte)8;

        // Zero-allocation ~15 ns L1/L2 PID bitmap + excluded-PID pre-filter inside Bulk callback
        // rejects untracked OS chatter and excluded infra helpers (e.g. Defender PowerShell sync).
        if (context.Kind == EtwSessionKind.Bulk && !collector.IsBulkEventWanted(rawPidInt))
        {
            return;
        }

        // Classic MOF Image_Load on SysProc session: accept Opcode 10 (Load) ONLY for tracked PIDs
        // or kernel-space driver loads (rawPid <= 4 && ImageBase >= 0xFFFF800000000000).
        if (context.Kind == EtwSessionKind.SysProc
            && record->EventHeader.ProviderId == s_classicImageLoadGuid)
        {
            if (opcode != 10
                || !ShouldAcceptClassicImageLoadInCallback(collector, rawPid, pointerSize, record->UserData, record->UserDataLength))
            {
                return;
            }
        }

        // User-Mode Runtime ETW (NOT Kernel ETW): pre-filter untracked processes in ~15 ns
        // so unrelated OS .NET module loads never contend for Critical ring slots.
        if (context.Kind == EtwSessionKind.Critical
            && record->EventHeader.ProviderId == s_dotNetRuntimeProviderId
            && (collector.IsExcludedProcessId(rawPidInt)
                || !collector._trackedPidBitmap.Contains(rawPidInt)))
        {
            return;
        }

        // Microsoft-Windows-TCPIP EID 1008 (TcpBind) fires synchronously in the binding process;
        // EID 1021/1034 fire in kernel/DPC context and MUST be filtered by payload ProcessId in Correlator.
        if (context.Kind == EtwSessionKind.Critical
            && eventId == 1008
            && record->EventHeader.ProviderId == s_tcpipProviderId
            && (collector.IsExcludedProcessId(rawPidInt)
                || !collector._trackedPidBitmap.Contains(rawPidInt)))
        {
            return;
        }

        bool wakeCorrelatorImmediately = context.Kind == EtwSessionKind.Watchdog;

        // Eliminate cross-session Bulk ETW child-process blindness during the 1s Critical flush window:
        // speculatively pre-set the child PID bit in _trackedPidBitmap inside the Critical ProcessStart
        // callback (zero allocations, zero locks) and wake the Correlator right after enqueueing.
        if (context.Kind == EtwSessionKind.Critical
            && eventId == 1
            && record->EventHeader.ProviderId == s_kernelProcessProviderId)
        {
            wakeCorrelatorImmediately = TryPreTrackChildProcessInCallback(
                collector,
                rawPid,
                version,
                record->UserData,
                record->UserDataLength);
        }

        ulong processStartKey = collector.ExtractProcessStartKey(record);

        _ = context.Ring.TryEnqueue(
            in record->EventHeader.ProviderId,
            eventId,
            version,
            opcode,
            pointerSize,
            flags: 0,
            rawPid,
            record->EventHeader.TimeStamp,
            processStartKey,
            record->UserData,
            record->UserDataLength);

        if (wakeCorrelatorImmediately)
        {
            collector.WakeCorrelator();
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static unsafe bool ShouldAcceptClassicImageLoadInCallback(
        KernelTelemetryCollector collector,
        uint rawHeaderPid,
        byte pointerSize,
        byte* userData,
        ushort userDataLength)
    {
        // _WMI_IMAGELOAD_INFORMATION prefix: ImageBase(ptr), ImageSize(ptr), ProcessId(uint32)
        int minLen = (pointerSize * 2) + sizeof(uint);
        if (userData is null || userDataLength < minLen)
        {
            return false;
        }

        var prefix = new ReadOnlySpan<byte>(userData, minLen);
        ulong imageBase = pointerSize == 8
            ? BinaryPrimitives.ReadUInt64LittleEndian(prefix)
            : BinaryPrimitives.ReadUInt32LittleEndian(prefix);
        uint payloadPid = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(pointerSize * 2, sizeof(uint)));

        if ((rawHeaderPid <= 4u || payloadPid <= 4u)
            && pointerSize == 8
            && imageBase >= 0xFFFF_8000_0000_0000ul)
        {
            return true;
        }

        int effectivePid = payloadPid != 0u ? unchecked((int)payloadPid) : unchecked((int)rawHeaderPid);
        return effectivePid > 4
            && !collector.IsExcludedProcessId(effectivePid)
            && collector._trackedPidBitmap.Contains(effectivePid);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static unsafe bool TryPreTrackChildProcessInCallback(
        KernelTelemetryCollector collector,
        uint headerPid,
        byte version,
        byte* userData,
        ushort userDataLength)
    {
        // Microsoft-Windows-Kernel-Process EventId 1 (ProcessStart) layout (matches HandleKernelProcessEvent):
        //   v0..v2: ProcessID(4) + CreateTime(8) + ParentProcessID(4)                          -> offset 12 (len >= 16)
        //   v3..v4: ProcessID(4) + ProcessSequenceNumber(8) + CreateTime(8) + ParentProcessID(4) -> offset 20 (len >= 24)
        int parentPidOffset = version >= 3 ? 20 : 12;
        int minLength = parentPidOffset + sizeof(uint);
        if (userData is null || userDataLength < minLength)
        {
            return false;
        }

        var payload = new ReadOnlySpan<byte>(userData, minLength);
        uint childPid = BinaryPrimitives.ReadUInt32LittleEndian(payload);
        int childPidInt = unchecked((int)childPid);
        if (childPidInt <= 4
            || childPidInt == collector._currentProcessId
            || collector.IsExcludedProcessId(childPidInt))
        {
            return false;
        }

        uint parentPid = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(parentPidOffset, sizeof(uint)));
        int parentPidInt = unchecked((int)parentPid);
        int headerPidInt = unchecked((int)headerPid);

        if ((parentPidInt > 4 && collector._trackedPidBitmap.Contains(parentPidInt))
            || (headerPidInt > 4 && collector._trackedPidBitmap.Contains(headerPidInt))
            || Volatile.Read(ref collector._trackInteractiveShellChildren) != 0)
        {
            collector._trackedPidBitmap.Set(childPidInt);
            return true;
        }

        return false;
    }

    private void DispatchCorrelatedEtwRecord(in EtwRingRecordHeader header, ReadOnlySpan<byte> payload)
    {
        Guid providerId = header.ProviderId;
        ushort eventId = header.EventId;
        byte version = header.Version;
        int headerPid = unchecked((int)header.ProcessId);
        int pointerSize = header.PointerSize == 4 ? 4 : 8;
        long rawTimestamp = header.TimeStamp;

        if (providerId == s_kernelProcessProviderId)
        {
            HandleKernelProcessEvent(eventId, version, headerPid, payload, rawTimestamp);
        }
        else if (providerId == s_kernelFileProviderId)
        {
            HandleKernelFileEvent(eventId, version, headerPid, header.ProcessStartKey, pointerSize, payload, rawTimestamp);
        }
        else if (providerId == s_kernelRegistryProviderId)
        {
            HandleKernelRegistryEvent(eventId, headerPid, header.ProcessStartKey, pointerSize, payload, rawTimestamp);
        }
        else if (providerId == s_kernelNetworkProviderId)
        {
            HandleKernelNetworkEvent(eventId, headerPid, header.ProcessStartKey, payload, rawTimestamp);
        }
        else if (providerId == s_dnsClientProviderId)
        {
            HandleDnsClientEvent(eventId, version, headerPid, header.ProcessStartKey, payload, rawTimestamp);
        }
        else if (providerId == s_wmiActivityProviderId)
        {
            HandleWmiActivityEvent(eventId, headerPid, payload, rawTimestamp);
        }
        else if (providerId == s_servicesProviderId)
        {
            HandleServicesEvent(eventId, headerPid, payload, rawTimestamp);
        }
        else if (providerId == s_taskSchedulerProviderId)
        {
            HandleTaskSchedulerEvent(eventId, version, headerPid, payload, rawTimestamp);
        }
        else if (providerId == s_shellCoreProviderId)
        {
            HandleShellCoreEvent(eventId, headerPid, payload);
        }
        else if (providerId == s_appModelRuntimeProviderId)
        {
            HandleAppModelRuntimeEvent(eventId, payload);
        }
        else if (providerId == s_kernelAuditApiCallsProviderId)
        {
            HandleAuditApiCallsEvent(eventId, version, pointerSize, headerPid, header.ProcessStartKey, payload, rawTimestamp);
        }
        else if (providerId == s_dotNetRuntimeProviderId)
        {
            // User-Mode Runtime ETW (NOT Kernel ETW): correlate in-memory .NET module loads.
            HandleDotNetRuntimeEvent(eventId, headerPid, header.ProcessStartKey, payload, rawTimestamp);
        }
        else if (providerId == s_powerShellProviderId)
        {
            HandlePowerShellScriptBlockEvent(isCore: false, eventId, headerPid, header.ProcessStartKey, payload, rawTimestamp);
        }
        else if (providerId == s_powerShellCoreProviderId)
        {
            HandlePowerShellScriptBlockEvent(isCore: true, eventId, headerPid, header.ProcessStartKey, payload, rawTimestamp);
        }
        else if (providerId == s_amsiProviderId)
        {
            HandleAmsiEvent(eventId, headerPid, header.ProcessStartKey, pointerSize, payload, rawTimestamp);
        }
        else if (providerId == s_bitsClientProviderId)
        {
            HandleBitsClientEvent(eventId, version, headerPid, payload, rawTimestamp);
        }
        else if (providerId == s_tcpipProviderId)
        {
            HandleTcpipEvent(eventId, version, headerPid, header.ProcessStartKey, pointerSize, payload, rawTimestamp);
        }
    }

    private void HandleKernelProcessEvent(
        ushort eventId,
        byte version,
        int headerPid,
        ReadOnlySpan<byte> payload,
        long rawTimestamp)
    {
        var reader = new EtwPayloadReader(payload);
        if (eventId == 1)
        {
            // Microsoft-Windows-Kernel-Process ProcessStart (versions 0..4)
            if (!reader.TryReadUInt32(out uint rawPid))
            {
                return;
            }

            int processId = unchecked((int)rawPid);
            try
            {
                ulong processStartKey = 0ul;
                ulong parentProcessStartKey = 0ul;
                uint rawParentPid;
                uint rawSessionId;

                if (version >= 3)
                {
                    // ProcessSequenceNumber (8) + CreateTime (8)
                    if (!reader.TryReadUInt64(out processStartKey)
                        || !reader.TrySkip(8)
                        || !reader.TryReadUInt32(out rawParentPid))
                    {
                        return;
                    }

                    // ParentProcessSequenceNumber (8) + SessionID (4) + Flags (4) + ElevationType (4) + IsElevated (4) + MandatoryLabel (SID)
                    if (!reader.TryReadUInt64(out parentProcessStartKey)
                        || !reader.TryReadUInt32(out rawSessionId)
                        || !reader.TrySkip(12)
                        || !reader.TrySkipSid())
                    {
                        return;
                    }
                }
                else
                {
                    // CreateTime (8)
                    if (!reader.TrySkip(8) || !reader.TryReadUInt32(out rawParentPid))
                    {
                        return;
                    }

                    // SessionID (4) + optional Flags (4 for version >= 1)
                    if (!reader.TryReadUInt32(out rawSessionId))
                    {
                        return;
                    }

                    if (version >= 1 && !reader.TrySkip(4))
                    {
                        return;
                    }
                }

                _ = reader.TryReadUnicodeString(out string imageName);
                string? packageFullName = null;
                if (version >= 2 && reader.TrySkip(8))
                {
                    _ = reader.TryReadUnicodeString(out packageFullName);
                }

                int parentProcessId = unchecked((int)rawParentPid);
                int sessionId = unchecked((int)rawSessionId);
                int creatorProcessId = headerPid > 0 ? headerPid : 0;

                processStartKey = NormalizeKernelProcessStartKey(processStartKey);
                parentProcessStartKey = NormalizeKernelProcessStartKey(parentProcessStartKey);

                RecordEtwProcessStart(
                    processId,
                    parentProcessId,
                    imageName,
                    packageFullName,
                    sessionId,
                    processStartKey,
                    parentProcessStartKey,
                    creatorProcessId,
                    rawTimestamp);

                if (processId > 4
                    && !IsExcludedProcessId(processId)
                    && _trackedPidSet.ContainsKey(processId))
                {
                    InspectTrackedProcessDotNetEtwTamper(
                        processId,
                        processStartKey,
                        imageName,
                        rawTimestamp);
                }
            }
            finally
            {
                ClearSpeculativeTrackedBitIfUntracked(processId);
            }
        }
        else if (eventId == 2)
        {
            // Microsoft-Windows-Kernel-Process ProcessStop (versions 0..2)
            if (!reader.TryReadUInt32(out uint rawPid))
            {
                return;
            }

            ulong processStartKey = 0ul;
            if (version >= 2 && !reader.TryReadUInt64(out processStartKey))
            {
                return;
            }

            processStartKey = NormalizeKernelProcessStartKey(processStartKey);

            // CreateTime (8) + ExitTime (8)
            int? exitCode = null;
            if (reader.TrySkip(16) && reader.TryReadUInt32(out uint rawExitCode))
            {
                exitCode = unchecked((int)rawExitCode);
            }

            RecordProcessStop(
                unchecked((int)rawPid),
                exitCode,
                ConvertFileTimeTimestamp(rawTimestamp),
                processStartKey);
        }
        else if (eventId == 3)
        {
            // Microsoft-Windows-Kernel-Process ThreadStart (versions 0..1)
            if (!reader.TryReadUInt32(out uint rawTargetPid))
            {
                return;
            }

            HandleRemoteThreadStart(headerPid, unchecked((int)rawTargetPid));
        }
    }

    private void ClearSpeculativeTrackedBitIfUntracked(int processId)
    {
        if (processId <= 4
            || _trackedPidSet.ContainsKey(processId)
            || !_trackedPidBitmap.Contains(processId))
        {
            return;
        }

        lock (_stateLock)
        {
            if (!_trackedPidSet.ContainsKey(processId))
            {
                _trackedPidBitmap.Clear(processId);
            }
        }
    }

    internal void HandleKernelFileEvent(
        ushort eventId,
        byte version,
        int headerPid,
        ulong processStartKey,
        int pointerSize,
        ReadOnlySpan<byte> payload,
        long rawTimestamp)
    {
        var reader = new EtwPayloadReader(payload);

        switch (eventId)
        {
            case 10: // NameCreate: FileKey (ptr) + FileName (UnicodeString)
                if (!reader.TryReadPointer(pointerSize, out ulong nameCreateKey))
                {
                    return;
                }

                _fileKeys.Remove(nameCreateKey);
                if (reader.TryReadUnicodeString(out string createdKeyName)
                    && !string.IsNullOrWhiteSpace(createdKeyName)
                    && !ShouldFilterRawDevicePrefix(createdKeyName))
                {
                    CacheFilePath(_fileKeys, nameCreateKey, createdKeyName);
                }

                break;

            case 11: // NameDelete: FileKey (ptr)
                if (reader.TryReadPointer(pointerSize, out ulong nameDeleteKey))
                {
                    _fileKeys.Remove(nameDeleteKey);
                }

                break;

            case 12: // Create
            case 30: // CreateNewFile
            {
                // v0: Irp(ptr), ThreadId(ptr), FileObject(ptr), CreateOptions(4), CreateAttributes(4), ShareAccess(4), FileName
                // v1: Irp(ptr), FileObject(ptr), IssuingThreadId(4), CreateOptions(4), CreateAttributes(4), ShareAccess(4), FileName
                if (!reader.TrySkip(pointerSize))
                {
                    return;
                }

                ulong fileObject;
                if (version == 0)
                {
                    if (!reader.TrySkip(pointerSize) || !reader.TryReadPointer(pointerSize, out fileObject))
                    {
                        return;
                    }
                }
                else
                {
                    if (!reader.TryReadPointer(pointerSize, out fileObject) || !reader.TrySkip(4))
                    {
                        return;
                    }
                }

                _fileObjects.Remove(fileObject);
                if (!reader.TryReadUInt32(out uint createOptions)
                    || !reader.TrySkip(8) // CreateAttributes + ShareAccess
                    || !reader.TryReadUnicodeString(out string rawFileName)
                    || string.IsNullOrWhiteSpace(rawFileName))
                {
                    return;
                }

                // CRITICAL ORDERING (B4): Evaluate Tier A reverse-monitoring probes and non-allowlisted
                // named pipe accesses BEFORE s_noisyDevicePrefixes, isDirectory, and FILE_OPEN filters!
                bool isTrackedPid = headerPid > 0 && !IsExcludedProcessId(headerPid) && _trackedPidSet.ContainsKey(headerPid);
                if (isTrackedPid)
                {
                    InspectTierAFileProbe(headerPid, processStartKey, rawFileName, rawTimestamp, createOptions, eventId);
                    InspectTrackedNamedPipeAccess(headerPid, processStartKey, rawFileName, createOptions, eventId, rawTimestamp);
                }

                bool isNoisyPrefix = ShouldFilterRawDevicePrefix(rawFileName);
                if (!isNoisyPrefix)
                {
                    CacheFilePath(_fileObjects, fileObject, rawFileName);
                }

                if (isNoisyPrefix || !MayBeTrackedBulkSource(headerPid))
                {
                    return;
                }

                bool isDirectory = (createOptions & 0x00000001u) != 0;
                if (isDirectory)
                {
                    return;
                }

                string? action = null;
                uint disposition = (createOptions >> 24) & 0xFFu;
                if (eventId == 30)
                {
                    action = "Created";
                }
                else
                {
                    if (disposition == 2u) // FILE_CREATE
                    {
                        action = "Created";
                    }
                    else if (disposition is 0u or 4u or 5u) // FILE_SUPERSEDE / FILE_OVERWRITE / FILE_OVERWRITE_IF
                    {
                        action = "Modified";
                    }
                }

                string normalizedPath = NormalizeDevicePath(rawFileName);
                CacheFilePath(_fileObjects, fileObject, normalizedPath);

                // Tier-1 non-shedding allowlist for shadow-copy credential hives & NTDS reads:
                // capture FILE_OPEN (1) / FILE_OPEN_IF (3) even when Bulk Read keyword is shed.
                if (action is null && disposition is 1u or 3u && IsTier1SensitiveCredentialReadPath(normalizedPath))
                {
                    action = FileReadAction;
                }

                if (action is null)
                {
                    return;
                }

                if (ShouldFilterNoisyFilePath(normalizedPath))
                {
                    return;
                }

                RecordFileEvent(
                    action,
                    normalizedPath,
                    headerPid,
                    sizeBytes: 0,
                    ConvertFileTimeTimestamp(rawTimestamp),
                    coalesce: true,
                    headerStartKey: processStartKey);

                break;
            }

            case 14: // Close (FILE_OBJECT address can be recycled immediately after close; FileKey may remain shared).
            {
                if (reader.TrySkip(version == 0 ? 2 * pointerSize : pointerSize)
                    && reader.TryReadPointer(pointerSize, out ulong closedObject))
                {
                    _fileObjects.Remove(closedObject);
                }

                break;
            }

            case 15: // Read
            case 16: // Write
            {
                if (!MayBeTrackedBulkSource(headerPid))
                {
                    return;
                }

                // v0: ByteOffset(8), Irp(ptr), ThreadId(ptr), FileObject(ptr), FileKey(ptr), IOSize(4), IOFlags(4)
                // v1: ByteOffset(8), Irp(ptr), FileObject(ptr), FileKey(ptr), IssuingThreadId(4), IOSize(4), IOFlags(4), ExtraFlags(4)
                if (!reader.TrySkip(8 + pointerSize))
                {
                    return;
                }

                if (version == 0 && !reader.TrySkip(pointerSize))
                {
                    return;
                }

                if (!reader.TryReadPointer(pointerSize, out ulong ioFileObject)
                    || !reader.TryReadPointer(pointerSize, out ulong ioFileKey))
                {
                    return;
                }

                if (version >= 1 && !reader.TrySkip(4))
                {
                    return;
                }

                if (!reader.TryReadUInt32(out uint ioSize) || ioSize == 0u)
                {
                    return;
                }

                bool fromObjectCache = _fileObjects.TryGetValue(ioFileObject, out string? resolvedPath);
                bool fromKeyCache = !fromObjectCache && _fileKeys.TryGetValue(ioFileKey, out resolvedPath);
                if ((!fromObjectCache && !fromKeyCache) || string.IsNullOrWhiteSpace(resolvedPath))
                {
                    return;
                }

                if (resolvedPath.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)
                    || resolvedPath.StartsWith(@"\??\", StringComparison.Ordinal))
                {
                    resolvedPath = NormalizeDevicePath(resolvedPath);
                    if (fromObjectCache)
                    {
                        _fileObjects.Set(ioFileObject, resolvedPath);
                    }
                    else
                    {
                        _fileKeys.Set(ioFileKey, resolvedPath);
                    }
                }

                if (eventId == 16 && IsTrackedBulkSource(headerPid, processStartKey))
                {
                    InspectTierAFileProbe(headerPid, processStartKey, resolvedPath, rawTimestamp, createOptions: 0u, eventId: eventId, isMutation: true);
                }

                if (ShouldFilterNoisyFilePath(resolvedPath))
                {
                    return;
                }

                string action = eventId == 15 ? FileReadAction : "Modified";
                RecordFileEvent(
                    action,
                    resolvedPath,
                    headerPid,
                    ioSize,
                    ConvertFileTimeTimestamp(rawTimestamp),
                    coalesce: true,
                    headerStartKey: processStartKey);

                break;
            }

            case 26: // DeletePath
            case 27: // RenamePath
            case 28: // SetLinkPath: a further name for an existing file, which keeps the names it has
            {
                // v0: Irp(ptr), ThreadId(ptr), FileObject(ptr), FileKey(ptr), ExtraInformation(ptr), InfoClass(4), FilePath
                // v1: Irp(ptr), FileObject(ptr), FileKey(ptr), ExtraInformation(ptr), IssuingThreadId(4), InfoClass(4), FilePath
                if (!reader.TrySkip(pointerSize))
                {
                    return;
                }

                if (version == 0 && !reader.TrySkip(pointerSize))
                {
                    return;
                }

                if (!reader.TryReadPointer(pointerSize, out ulong fileObject)
                    || !reader.TryReadPointer(pointerSize, out ulong fileKey)
                    || !reader.TrySkip(pointerSize))
                {
                    return;
                }

                int skipTail = version >= 1 ? 8 : 4;
                if (!reader.TrySkip(skipTail))
                {
                    return;
                }

                bool isDelete = eventId == 26;
                bool isRename = eventId == 27;
                string? previous = null;
                if (isDelete || isRename)
                {
                    // Retire stale cached paths even when the rename/delete was issued by an untracked actor.
                    previous = _fileObjects.TryGetValue(fileObject, out string? byObject)
                        ? byObject
                        : (_fileKeys.TryGetValue(fileKey, out string? byKey) ? byKey : null);
                    _fileObjects.Remove(fileObject);
                    _fileKeys.Remove(fileKey);
                }

                if (!MayBeTrackedBulkSource(headerPid))
                {
                    return;
                }

                _ = reader.TryReadUnicodeString(out string rawPath);
                if (string.IsNullOrWhiteSpace(rawPath))
                {
                    if (!isDelete || string.IsNullOrWhiteSpace(previous))
                    {
                        // A cached source path alone cannot establish a rename or link destination.
                        return;
                    }

                    rawPath = previous;
                }

                if (ShouldFilterRawDevicePrefix(rawPath))
                {
                    return;
                }

                string resolvedPath = NormalizeDevicePath(rawPath);
                string? oldPath = null;
                if (isRename)
                {
                    CacheFilePath(_fileObjects, fileObject, resolvedPath);
                    CacheFilePath(_fileKeys, fileKey, resolvedPath);
                    if (!string.IsNullOrWhiteSpace(previous))
                    {
                        string prior = NormalizeDevicePath(previous);
                        if (!ShouldFilterNoisyFilePath(prior)
                            && !string.Equals(prior, resolvedPath, StringComparison.OrdinalIgnoreCase))
                        {
                            oldPath = prior;
                        }
                    }
                }

                bool isAttributed = IsTrackedBulkSource(headerPid, processStartKey);
                if (isAttributed && !string.IsNullOrWhiteSpace(resolvedPath))
                {
                    InspectTierAFileProbe(headerPid, processStartKey, resolvedPath, rawTimestamp, createOptions: 0u, eventId: eventId, isMutation: true);
                }

                if (isAttributed && !string.IsNullOrWhiteSpace(oldPath))
                {
                    InspectTierAFileProbe(headerPid, processStartKey, oldPath, rawTimestamp, createOptions: 0u, eventId: eventId, isMutation: true);
                }

                if (!string.IsNullOrWhiteSpace(resolvedPath) && !ShouldFilterNoisyFilePath(resolvedPath, isDelete))
                {
                    string action = isDelete ? "Deleted" : isRename ? "Renamed" : "Created";
                    RecordFileEvent(
                        action,
                        resolvedPath,
                        headerPid,
                        sizeBytes: 0,
                        ConvertFileTimeTimestamp(rawTimestamp),
                        oldPath: oldPath,
                        headerStartKey: processStartKey);
                }

                break;
            }
        }
    }

    internal void HandleKernelRegistryEvent(
        ushort eventId,
        int headerPid,
        ulong processStartKey,
        int pointerSize,
        ReadOnlySpan<byte> payload,
        long rawTimestamp)
    {
        var reader = new EtwPayloadReader(payload);

        switch (eventId)
        {
            case 1: // CreateKey
            case 2: // OpenKey
            {
                if (!reader.TryReadPointer(pointerSize, out ulong baseObject)
                    || !reader.TryReadPointer(pointerSize, out ulong keyObject)
                    || !reader.TryReadUInt32(out uint status)
                    || !reader.TryReadUInt32(out uint disposition))
                {
                    return;
                }

                _ = reader.TryReadUnicodeString(out string baseName);
                _ = reader.TryReadUnicodeString(out string relativeName);

                string fullKeyPath = CombineRegistryKeyPath(baseObject, baseName, relativeName);

                // Evaluate Tier A reverse-monitoring probes BEFORE rejecting non-zero status
                // (e.g. STATUS_OBJECT_NAME_NOT_FOUND on VBoxGuest/VMware/SbieDrv or ACCESS_DENIED on agent service key).
                // A program that has ended still counts for what it created, as for every other change.
                bool isNewKey = eventId == 1 && status == 0 && disposition == RegCreatedNewKeyDisposition;
                bool isInspected = eventId == 1
                    ? MayBeTrackedBulkSource(headerPid) && IsTrackedBulkSource(headerPid, processStartKey)
                    : headerPid > 0 && !IsExcludedProcessId(headerPid) && _trackedPidSet.ContainsKey(headerPid);
                if (isInspected && !string.IsNullOrEmpty(fullKeyPath))
                {
                    InspectTierARegistryProbe(
                        headerPid, processStartKey, fullKeyPath, status, rawTimestamp, eventId: eventId, isNewKey: isNewKey);
                }

                if (status != 0)
                {
                    return;
                }

                if (keyObject != 0 && !string.IsNullOrEmpty(fullKeyPath))
                {
                    _registryKeyObjects.Set(keyObject, fullKeyPath);
                }

                if (isNewKey
                    && MayBeTrackedBulkSource(headerPid)
                    && !string.IsNullOrEmpty(fullKeyPath))
                {
                    RecordRegistryEvent(
                        "CreateKey",
                        fullKeyPath,
                        valueName: null,
                        valueData: null,
                        headerPid,
                        ConvertFileTimeTimestamp(rawTimestamp),
                        headerStartKey: processStartKey);
                }

                break;
            }

            case 3: // DeleteKey
            {
                if (!reader.TryReadPointer(pointerSize, out ulong keyObject)
                    || !reader.TryReadUInt32(out uint status))
                {
                    return;
                }

                bool isAttributed = MayBeTrackedBulkSource(headerPid) && IsTrackedBulkSource(headerPid, processStartKey);
                if (status != 0)
                {
                    if (isAttributed)
                    {
                        _ = reader.TryReadUnicodeString(out string failedKeyName);
                        string failedResolvedKey = ResolveRegistryKeyPath(keyObject, failedKeyName);
                        if (!string.IsNullOrEmpty(failedResolvedKey))
                        {
                            InspectTierARegistryProbe(headerPid, processStartKey, failedResolvedKey, status, rawTimestamp, eventId: 3, isMutation: true);
                        }
                    }

                    return;
                }

                if (!MayBeTrackedBulkSource(headerPid))
                {
                    _registryKeyObjects.Remove(keyObject);
                    return;
                }

                _ = reader.TryReadUnicodeString(out string keyName);
                string resolvedKey = ResolveRegistryKeyPath(keyObject, keyName);
                _registryKeyObjects.Remove(keyObject);

                if (!string.IsNullOrEmpty(resolvedKey))
                {
                    if (isAttributed)
                    {
                        InspectTierARegistryProbe(headerPid, processStartKey, resolvedKey, status, rawTimestamp, eventId: 3, isMutation: true);
                    }

                    RecordRegistryEvent(
                        "DeleteKey",
                        resolvedKey,
                        valueName: null,
                        valueData: null,
                        headerPid,
                        ConvertFileTimeTimestamp(rawTimestamp),
                        headerStartKey: processStartKey);
                }

                break;
            }

            case 5: // SetValueKey
            {
                if (!MayBeTrackedBulkSource(headerPid))
                {
                    return;
                }

                bool isAttributed = IsTrackedBulkSource(headerPid, processStartKey);
                if (!reader.TryReadPointer(pointerSize, out ulong keyObject)
                    || !reader.TryReadUInt32(out uint status))
                {
                    return;
                }

                if (status != 0)
                {
                    string failedKeyName = reader.TryReadUInt32(out _)
                        && reader.TryReadUInt32(out _)
                        && reader.TryReadUnicodeString(out string parsedFailedKey)
                        ? parsedFailedKey
                        : string.Empty;
                    string failedResolvedKey = ResolveRegistryKeyPath(keyObject, failedKeyName);
                    if (isAttributed && !string.IsNullOrEmpty(failedResolvedKey))
                    {
                        InspectTierARegistryProbe(headerPid, processStartKey, failedResolvedKey, status, rawTimestamp, eventId: 5, isMutation: true);
                    }

                    return;
                }

                if (!reader.TryReadUInt32(out uint valueType)
                    || !reader.TryReadUInt32(out uint dataSize))
                {
                    return;
                }

                _ = reader.TryReadUnicodeString(out string keyName);
                _ = reader.TryReadUnicodeString(out string valueName);

                string resolvedKey = ResolveRegistryKeyPath(keyObject, keyName);
                if (!string.IsNullOrEmpty(resolvedKey))
                {
                    string? valueData = null;
                    if (isAttributed)
                    {
                        InspectTierARegistryProbe(headerPid, processStartKey, resolvedKey, status, rawTimestamp, eventId: 5, isMutation: true);
                        if (ShouldReadWrittenRegistryValue(resolvedKey, valueName))
                        {
                            valueData = ReadWrittenRegistryValue(resolvedKey, valueName, valueType, dataSize);
                        }
                    }

                    RecordRegistryEvent(
                        "SetValue",
                        resolvedKey,
                        valueName,
                        valueData,
                        headerPid,
                        ConvertFileTimeTimestamp(rawTimestamp),
                        headerStartKey: processStartKey,
                        dataSizeBytes: dataSize);
                }

                break;
            }

            case 6: // DeleteValueKey
            {
                if (!MayBeTrackedBulkSource(headerPid))
                {
                    return;
                }

                bool isAttributed = IsTrackedBulkSource(headerPid, processStartKey);
                if (!reader.TryReadPointer(pointerSize, out ulong keyObject)
                    || !reader.TryReadUInt32(out uint status))
                {
                    return;
                }

                if (status != 0)
                {
                    _ = reader.TryReadUnicodeString(out string failedKeyName);
                    string failedResolvedKey = ResolveRegistryKeyPath(keyObject, failedKeyName);
                    if (isAttributed && !string.IsNullOrEmpty(failedResolvedKey))
                    {
                        InspectTierARegistryProbe(headerPid, processStartKey, failedResolvedKey, status, rawTimestamp, eventId: 6, isMutation: true);
                    }

                    return;
                }

                _ = reader.TryReadUnicodeString(out string keyName);
                _ = reader.TryReadUnicodeString(out string valueName);

                string resolvedKey = ResolveRegistryKeyPath(keyObject, keyName);
                if (!string.IsNullOrEmpty(resolvedKey))
                {
                    if (isAttributed)
                    {
                        InspectTierARegistryProbe(headerPid, processStartKey, resolvedKey, status, rawTimestamp, eventId: 6, isMutation: true);
                    }

                    RecordRegistryEvent(
                        "DeleteValue",
                        resolvedKey,
                        valueName,
                        valueData: null,
                        headerPid,
                        ConvertFileTimeTimestamp(rawTimestamp),
                        headerStartKey: processStartKey);
                }

                break;
            }

            case 15: // SetSecurityKey: KeyObject (ptr), Status (4), KeyName
            {
                if (MayBeTrackedBulkSource(headerPid)
                    && IsTrackedBulkSource(headerPid, processStartKey)
                    && reader.TryReadPointer(pointerSize, out ulong keyObject)
                    && reader.TryReadUInt32(out uint status))
                {
                    _ = reader.TryReadUnicodeString(out string keyName);
                    InspectTierARegistryProbe(
                        headerPid,
                        processStartKey,
                        ResolveRegistryKeyPath(keyObject, keyName),
                        status,
                        rawTimestamp,
                        eventId: 15,
                        isMutation: true);
                }

                break;
            }

            case 13: // CloseKey
                if (reader.TryReadPointer(pointerSize, out ulong closedKeyObject))
                {
                    _registryKeyObjects.Remove(closedKeyObject);
                }

                break;
        }
    }

    internal void HandleKernelNetworkEvent(
        ushort eventId,
        int headerPid,
        ulong headerStartKey,
        ReadOnlySpan<byte> payload,
        long rawTimestamp)
    {
        bool isIpv6;
        bool isAccept = false;
        string protocol;
        switch (eventId)
        {
            case 12: // TCP IPv4 Connect
                isIpv6 = false;
                protocol = "TCP";
                break;
            case 15: // TCP IPv4 Accept
                isIpv6 = false;
                isAccept = true;
                protocol = "TCP";
                break;
            case 28: // TCP IPv6 Connect
                isIpv6 = true;
                protocol = "TCP";
                break;
            case 31: // TCP IPv6 Accept
                isIpv6 = true;
                isAccept = true;
                protocol = "TCP";
                break;
            case 42: // UDP IPv4 Send
                isIpv6 = false;
                protocol = "UDP";
                break;
            case 58: // UDP IPv6 Send
                isIpv6 = true;
                protocol = "UDP";
                break;
            default:
                return;
        }

        var reader = new EtwPayloadReader(payload);
        if (!reader.TryReadUInt32(out uint payloadPid)
            || !reader.TryReadUInt32(out uint sizeBytes))
        {
            return;
        }

        int effectivePid = payloadPid > 0 ? unchecked((int)payloadPid) : headerPid;
        if (effectivePid > 0)
        {
            _ = Interlocked.Increment(ref _totalKernelNetworkEventsObserved);
        }

        if (effectivePid <= 0 || IsExcludedProcessId(effectivePid) || !_trackedPidSet.ContainsKey(effectivePid))
        {
            return;
        }

        int addressLength = isIpv6 ? 16 : 4;
        if (!reader.TryReadBytes(addressLength, out ReadOnlySpan<byte> destAddrBytes)
            || !reader.TrySkip(addressLength) // saddr
            || !reader.TryReadUInt16(out ushort rawDestPort))
        {
            return;
        }

        ushort destPort = BinaryPrimitives.ReverseEndianness(rawDestPort);
        ushort sourcePort = reader.TryReadUInt16(out ushort rawSourcePort)
            ? BinaryPrimitives.ReverseEndianness(rawSourcePort)
            : (ushort)0;
        var remoteIp = new IPAddress(destAddrBytes);
        if (remoteIp.IsIPv4MappedToIPv6)
        {
            remoteIp = remoteIp.MapToIPv4();
        }

        RecordNetworkEvent(
            protocol,
            remoteIp.ToString(),
            destPort,
            effectivePid,
            sizeBytes,
            ConvertFileTimeTimestamp(rawTimestamp),
            headerStartKey: effectivePid == headerPid ? headerStartKey : 0ul,
            sourcePort: sourcePort,
            outcome: isAccept ? "Accept" : null);
    }

    internal void HandleDnsClientEvent(
        ushort eventId,
        byte version,
        int headerPid,
        ulong headerStartKey,
        ReadOnlySpan<byte> payload,
        long rawTimestamp)
    {
        var reader = new EtwPayloadReader(payload);
        DateTimeOffset timestamp = ConvertFileTimeTimestamp(rawTimestamp);

        if (eventId == 3006)
        {
            // QueryName(str), QueryType(4), QueryOptions(8), ServerList(str), IsNetworkQuery(4), ...
            if (!reader.TryReadUnicodeString(out string queryName)
                || !reader.TryReadUInt32(out uint queryType)
                || !reader.TrySkip(8))
            {
                return;
            }

            _ = reader.TryReadUnicodeString(out string serverList);
            _ = reader.TryReadUInt32(out uint isNetworkQuery);

            string cleanDomain = queryName.Trim().TrimEnd('.');
            if (cleanDomain.Length == 0)
            {
                return;
            }

            if (headerPid > 4
                && !IsExcludedProcessId(headerPid)
                && (_trackedPidSet.ContainsKey(headerPid) || _trackedPidBitmap.Contains(headerPid)))
            {
                RecordStructuredEtwEvent(
                    TelemetryStructuredEtwKind.DnsQuery,
                    headerPid,
                    headerStartKey,
                    processName: null,
                    action: "Query",
                    target: cleanDomain,
                    detail: string.IsNullOrWhiteSpace(serverList) ? null : TruncatePreview(serverList),
                    timestamp,
                    extra: string.Create(CultureInfo.InvariantCulture, $"Type={queryType}, NetQuery={isNetworkQuery}"),
                    flags: 0u,
                    auxPort: (ushort)Math.Min(queryType, ushort.MaxValue));
            }

            return;
        }

        if (eventId == 3008)
        {
            // QueryName(str), QueryType(4), QueryOptions(8), QueryStatus(4), QueryResults(str)
            if (!reader.TryReadUnicodeString(out string queryName)
                || !reader.TryReadUInt32(out uint queryType)
                || !reader.TrySkip(8)
                || !reader.TryReadUInt32(out uint queryStatus)
                || !reader.TryReadUnicodeString(out string queryResults))
            {
                return;
            }

            _ = Interlocked.Increment(ref _totalKernelNetworkEventsObserved);
            RecordDnsResolution(queryName, queryResults);

            string cleanDomain = queryName.Trim().TrimEnd('.');
            if (cleanDomain.Length > 0
                && headerPid > 4
                && !IsExcludedProcessId(headerPid)
                && (_trackedPidSet.ContainsKey(headerPid) || _trackedPidBitmap.Contains(headerPid)))
            {
                RecordStructuredEtwEvent(
                    TelemetryStructuredEtwKind.DnsQuery,
                    headerPid,
                    headerStartKey,
                    processName: null,
                    action: "QueryCompleted",
                    target: cleanDomain,
                    detail: string.IsNullOrWhiteSpace(queryResults) ? null : TruncatePreview(queryResults),
                    timestamp,
                    extra: string.Create(CultureInfo.InvariantCulture, $"Type={queryType}, Status={queryStatus}"),
                    flags: queryStatus,
                    auxPort: (ushort)Math.Min(queryType, ushort.MaxValue));
            }
        }
        else if (eventId == 3020)
        {
            // v0: QueryName(str), QueryType(4), NetworkIndex(4), InterfaceIndex(4), Status(4), QueryResults(str)
            // v1+: ..., ClientPID(4)
            if (!reader.TryReadUnicodeString(out string queryName)
                || !reader.TryReadUInt32(out uint queryType)
                || !reader.TrySkip(8)
                || !reader.TryReadUInt32(out uint queryStatus)
                || !reader.TryReadUnicodeString(out string queryResults))
            {
                return;
            }

            uint rawClientPid = 0u;
            if (version >= 1)
            {
                _ = reader.TryReadUInt32(out rawClientPid);
            }

            _ = Interlocked.Increment(ref _totalKernelNetworkEventsObserved);
            RecordDnsResolution(queryName, queryResults);

            int effectivePid = rawClientPid > 4u ? unchecked((int)rawClientPid) : headerPid;
            string cleanDomain = queryName.Trim().TrimEnd('.');
            if (cleanDomain.Length > 0
                && effectivePid > 4
                && !IsExcludedProcessId(effectivePid)
                && (_trackedPidSet.ContainsKey(effectivePid) || _trackedPidBitmap.Contains(effectivePid)))
            {
                RecordStructuredEtwEvent(
                    TelemetryStructuredEtwKind.DnsQuery,
                    effectivePid,
                    effectivePid == headerPid ? headerStartKey : 0ul,
                    processName: null,
                    action: "CacheResponse",
                    target: cleanDomain,
                    detail: string.IsNullOrWhiteSpace(queryResults) ? null : TruncatePreview(queryResults),
                    timestamp,
                    extra: string.Create(CultureInfo.InvariantCulture, $"Type={queryType}, Status={queryStatus}"),
                    flags: queryStatus,
                    auxPort: (ushort)Math.Min(queryType, ushort.MaxValue));
            }
        }
    }

    internal void HandleWmiActivityEvent(ushort eventId, int headerPid, ReadOnlySpan<byte> payload, long rawTimestamp)
    {
        DateTimeOffset timestamp = ConvertFileTimeTimestamp(rawTimestamp);
        var reader = new EtwPayloadReader(payload);

        switch (eventId)
        {
            case 11:
            {
                // Event 11 (IWbemServices::ExecQuery):
                // CorrelationId(str), GroupOperationId(4), OperationId(4), Operation(str),
                // ClientMachine(str), ClientMachineFQDN(str), User(str), ClientProcessId(4),
                // ClientProcessCreationTime(8), NamespaceName(str), IsLocal(4)
                // MUST filter by payload ClientProcessId, NEVER EventHeader.ProcessId (svchost.exe)!
                if (!reader.TryReadUnicodeString(out _)
                    || !reader.TrySkip(8)
                    || !reader.TryReadUnicodeString(out string operation)
                    || !reader.TryReadUnicodeString(out _)
                    || !reader.TryReadUnicodeString(out _)
                    || !reader.TryReadUnicodeString(out string user)
                    || !reader.TryReadUInt32(out uint rawQueryClientPid))
                {
                    return;
                }

                string namespaceName = string.Empty;
                uint isLocal = 1u;
                if (reader.TrySkip(8))
                {
                    _ = reader.TryReadUnicodeString(out namespaceName);
                    _ = reader.TryReadUInt32(out isLocal);
                }

                int clientPid = unchecked((int)rawQueryClientPid);
                InspectTierAWmiQuery(clientPid, operation, rawTimestamp);
                InspectBroadenedWmiQuery(clientPid, namespaceName, operation, user, isLocal, timestamp);
                return;
            }

            case 22:
            {
                // Event 22 (IWbemServices::ExecMethod):
                // CorrelationId(str), GroupOperationId(4), OperationId(4), ClassName(str), MethodName(str),
                // ImplementationClass(str), ClientMachine(str), ClientMachineFQDN(str), User(str),
                // ClientProcessId(4), ClientProcessCreationTime(8), NamespaceName(str), IsLocal(4)
                if (!reader.TryReadUnicodeString(out _)
                    || !reader.TrySkip(8)
                    || !reader.TryReadUnicodeString(out string className)
                    || !reader.TryReadUnicodeString(out string methodName)
                    || !reader.TryReadUnicodeString(out string implClass)
                    || !reader.TryReadUnicodeString(out _)
                    || !reader.TryReadUnicodeString(out _)
                    || !reader.TryReadUnicodeString(out string user)
                    || !reader.TryReadUInt32(out uint rawClientPid))
                {
                    return;
                }

                string namespaceName = string.Empty;
                uint isLocal = 1u;
                if (reader.TrySkip(8))
                {
                    _ = reader.TryReadUnicodeString(out namespaceName);
                    _ = reader.TryReadUInt32(out isLocal);
                }

                int clientPid = unchecked((int)rawClientPid);
                if (clientPid > 4
                    && !IsExcludedProcessId(clientPid)
                    && (_trackedPidSet.ContainsKey(clientPid) || _trackedPidBitmap.Contains(clientPid)))
                {
                    string target = string.IsNullOrWhiteSpace(methodName)
                        ? className
                        : string.Concat(className, ".", methodName);
                    RecordStructuredEtwEvent(
                        TelemetryStructuredEtwKind.WmiExec,
                        clientPid,
                        headerStartKey: 0ul,
                        processName: null,
                        action: "ExecMethod",
                        target: TruncatePreview(target),
                        detail: string.IsNullOrWhiteSpace(namespaceName) ? null : TruncatePreview(namespaceName),
                        timestamp,
                        extra: string.IsNullOrWhiteSpace(implClass) ? (string.IsNullOrWhiteSpace(user) ? null : TruncatePreview(user)) : TruncatePreview(implClass),
                        flags: isLocal);
                }

                return;
            }

            case 23:
            {
                // Event 23: CorrelationId(str), GroupOperationId(4), OperationId(4), Commandline(str),
                //           CreatedProcessId(4), CreatedProcessCreationTime(8), ClientMachine(str),
                //           ClientMachineFQDN(str), User(str), ClientProcessId(4),
                //           ClientProcessCreationTime(8), IsLocal(4)
                if (!reader.TryReadUnicodeString(out _)
                    || !reader.TrySkip(8)
                    || !reader.TryReadUnicodeString(out string commandLine)
                    || !reader.TryReadUInt32(out uint rawCreatedPid)
                    || !reader.TrySkip(8)
                    || !reader.TryReadUnicodeString(out string clientMachine)
                    || !reader.TryReadUnicodeString(out _)
                    || !reader.TryReadUnicodeString(out string user)
                    || !reader.TryReadUInt32(out uint rawClientPid))
                {
                    return;
                }

                uint isLocal = 1u;
                if (reader.TrySkip(8))
                {
                    _ = reader.TryReadUInt32(out isLocal);
                }

                int clientPid = unchecked((int)rawClientPid);
                int createdPid = unchecked((int)rawCreatedPid);
                RecordWmiCreatedProcess(clientPid, createdPid, commandLine);

                if ((clientPid > 4
                        && !IsExcludedProcessId(clientPid)
                        && (_trackedPidSet.ContainsKey(clientPid) || _trackedPidBitmap.Contains(clientPid)))
                    || (createdPid > 4
                        && !IsExcludedProcessId(createdPid)
                        && _trackedPidSet.ContainsKey(createdPid)))
                {
                    RecordStructuredEtwEvent(
                        TelemetryStructuredEtwKind.WmiExec,
                        clientPid > 4 ? clientPid : headerPid,
                        headerStartKey: 0ul,
                        processName: null,
                        action: "ProcessCreate",
                        target: TruncatePreview(commandLine),
                        detail: string.IsNullOrWhiteSpace(clientMachine) ? null : TruncatePreview(clientMachine),
                        timestamp,
                        extra: string.IsNullOrWhiteSpace(user) ? null : TruncatePreview(user),
                        targetProcessId: createdPid,
                        targetProcessStartKey: createdPid > 4 ? ResolveActiveStartKey(createdPid) : 0ul,
                        flags: isLocal,
                        wakeImmediately: true);
                }

                return;
            }

            case 5857:
            {
                // ProviderName(str), Code(4), HostProcess(str), ProcessID(4), ProviderPath(str)
                if (!reader.TryReadUnicodeString(out string providerName)
                    || !reader.TryReadUInt32(out uint code)
                    || !reader.TryReadUnicodeString(out string hostProcess)
                    || !reader.TryReadUInt32(out uint rawProviderPid)
                    || !reader.TryReadUnicodeString(out string providerPath))
                {
                    return;
                }

                int providerPid = unchecked((int)rawProviderPid);
                bool nonSystemProvider = !string.IsNullOrWhiteSpace(providerPath)
                    && !IsUnderAnchoredWindowsSystemDirectory(providerPath);
                bool tracked = providerPid > 4
                    && !IsExcludedProcessId(providerPid)
                    && (_trackedPidSet.ContainsKey(providerPid) || _trackedPidBitmap.Contains(providerPid));
                if (tracked || nonSystemProvider)
                {
                    RecordStructuredEtwEvent(
                        TelemetryStructuredEtwKind.WmiExec,
                        providerPid > 4 ? providerPid : headerPid,
                        headerStartKey: 0ul,
                        processName: string.IsNullOrWhiteSpace(hostProcess) ? null : Path.GetFileName(hostProcess.Trim()),
                        action: "ProviderStart",
                        target: TruncatePreview(providerName),
                        detail: string.IsNullOrWhiteSpace(providerPath) ? null : TruncatePreview(providerPath),
                        timestamp,
                        extra: string.IsNullOrWhiteSpace(hostProcess) ? null : TruncatePreview(hostProcess),
                        targetProcessId: providerPid,
                        flags: code);
                }

                return;
            }

            case 5858:
            {
                // Id(str), ClientMachine(str), User(str), ClientProcessId(4), Component(str), Operation(str), ResultCode(4), PossibleCause(str)
                if (!reader.TryReadUnicodeString(out _)
                    || !reader.TryReadUnicodeString(out _)
                    || !reader.TryReadUnicodeString(out string user)
                    || !reader.TryReadUInt32(out uint rawClientPid)
                    || !reader.TryReadUnicodeString(out string component)
                    || !reader.TryReadUnicodeString(out string operation)
                    || !reader.TryReadUInt32(out uint resultCode))
                {
                    return;
                }

                _ = reader.TryReadUnicodeString(out string possibleCause);
                int clientPid = unchecked((int)rawClientPid);
                if (clientPid > 4
                    && !IsExcludedProcessId(clientPid)
                    && (_trackedPidSet.ContainsKey(clientPid) || _trackedPidBitmap.Contains(clientPid)))
                {
                    RecordStructuredEtwEvent(
                        TelemetryStructuredEtwKind.WmiQuery,
                        clientPid,
                        headerStartKey: 0ul,
                        processName: null,
                        action: "OperationError",
                        target: string.IsNullOrWhiteSpace(component) ? null : TruncatePreview(component),
                        detail: string.IsNullOrWhiteSpace(operation) ? null : TruncatePreview(operation),
                        timestamp,
                        extra: string.IsNullOrWhiteSpace(possibleCause) ? (string.IsNullOrWhiteSpace(user) ? null : TruncatePreview(user)) : TruncatePreview(possibleCause),
                        flags: resultCode);
                }

                return;
            }

            case 5859:
            {
                // NamespaceName(str), Query(str), User(str), processid(4), providerName(str), queryid(4), PossibleCause(str)
                if (!reader.TryReadUnicodeString(out string namespaceName)
                    || !reader.TryReadUnicodeString(out string query)
                    || !reader.TryReadUnicodeString(out _)
                    || !reader.TryReadUInt32(out uint rawClientPid)
                    || !reader.TryReadUnicodeString(out string providerName)
                    || !reader.TryReadUInt32(out uint queryId))
                {
                    return;
                }

                int clientPid = unchecked((int)rawClientPid);
                bool isSubscriptionNs = namespaceName.Contains("subscription", StringComparison.OrdinalIgnoreCase);
                bool tracked = clientPid > 4
                    && !IsExcludedProcessId(clientPid)
                    && (_trackedPidSet.ContainsKey(clientPid) || _trackedPidBitmap.Contains(clientPid));
                if (tracked || isSubscriptionNs)
                {
                    RecordStructuredEtwEvent(
                        TelemetryStructuredEtwKind.WmiSubscription,
                        clientPid > 4 ? clientPid : headerPid,
                        headerStartKey: 0ul,
                        processName: null,
                        action: "EventFilter",
                        target: TruncatePreview(namespaceName),
                        detail: TruncatePreview(query),
                        timestamp,
                        extra: string.IsNullOrWhiteSpace(providerName) ? null : TruncatePreview(providerName),
                        flags: queryId,
                        wakeImmediately: isSubscriptionNs);
                }

                return;
            }

            case 5860:
            {
                // NamespaceName(str), Query(str), User(str), processid(4), MachineName(str), PossibleCause(str)
                if (!reader.TryReadUnicodeString(out string namespaceName)
                    || !reader.TryReadUnicodeString(out string query)
                    || !reader.TryReadUnicodeString(out string user)
                    || !reader.TryReadUInt32(out uint rawClientPid))
                {
                    return;
                }

                int clientPid = unchecked((int)rawClientPid);
                if (clientPid > 4
                    && !IsExcludedProcessId(clientPid)
                    && (_trackedPidSet.ContainsKey(clientPid) || _trackedPidBitmap.Contains(clientPid)))
                {
                    RecordStructuredEtwEvent(
                        TelemetryStructuredEtwKind.WmiSubscription,
                        clientPid,
                        headerStartKey: 0ul,
                        processName: null,
                        action: "TempSubscription",
                        target: TruncatePreview(namespaceName),
                        detail: TruncatePreview(query),
                        timestamp,
                        extra: string.IsNullOrWhiteSpace(user) ? null : TruncatePreview(user));
                }

                return;
            }

            case 5861:
            {
                // Permanent WMI Event Consumer persistence (FilterToConsumerBinding):
                // Namespace(str), ESS(str), CONSUMER(str), PossibleCause(str)
                // UNCONDITIONALLY emit without PID gating (emitted by WmiPrvSE / svchost).
                if (!reader.TryReadUnicodeString(out string namespaceName)
                    || !reader.TryReadUnicodeString(out string ess)
                    || !reader.TryReadUnicodeString(out string consumer))
                {
                    return;
                }

                _ = reader.TryReadUnicodeString(out string possibleCause);
                string target = string.IsNullOrWhiteSpace(ess)
                    ? namespaceName
                    : string.Concat(namespaceName, "::", ess);
                RecordStructuredEtwEvent(
                    TelemetryStructuredEtwKind.WmiSubscription,
                    headerPid,
                    headerStartKey: 0ul,
                    processName: ResolveProcessName(headerPid),
                    action: "PermanentSubscription",
                    target: TruncatePreview(target),
                    detail: TruncatePreview(consumer),
                    timestamp,
                    extra: string.IsNullOrWhiteSpace(possibleCause) ? null : TruncatePreview(possibleCause),
                    wakeImmediately: true);
                return;
            }
        }
    }

    internal void HandleServicesEvent(ushort eventId, int headerPid, ReadOnlySpan<byte> payload, long rawTimestamp)
    {
        var reader = new EtwPayloadReader(payload);
        DateTimeOffset timestamp = ConvertFileTimeTimestamp(rawTimestamp);
        if (eventId == 105)
        {
            // Event 105: ExecutionPhase(4), CurrentState(4), StartType(4), PID(4), ServiceName(str), ImageName(str)
            if (!reader.TrySkip(4)
                || !reader.TryReadUInt32(out uint currentState)
                || !reader.TryReadUInt32(out uint startType)
                || !reader.TryReadUInt32(out uint rawServicePid)
                || !reader.TryReadUnicodeString(out string serviceName))
            {
                return;
            }

            _ = reader.TryReadUnicodeString(out string imageName);
            int servicePid = unchecked((int)rawServicePid);
            HandleServiceStarted(servicePid, serviceName, imageName);

            bool shouldEmit = (servicePid > 4 && !IsExcludedProcessId(servicePid) && _trackedPidSet.ContainsKey(servicePid))
                || startType is 0u or 1u;
            if (!shouldEmit && !string.IsNullOrWhiteSpace(serviceName))
            {
                string trimmedSvc = serviceName.Trim();
                lock (_stateLock)
                {
                    shouldEmit = _trackedServiceClients.ContainsKey(trimmedSvc)
                        || _seededWatchedServiceNames.Contains(trimmedSvc);
                }
            }

            if (shouldEmit)
            {
                RecordStructuredEtwEvent(
                    TelemetryStructuredEtwKind.ServiceEvent,
                    servicePid > 4 ? servicePid : headerPid,
                    headerStartKey: 0ul,
                    processName: null,
                    action: "ServiceStart",
                    target: serviceName.Trim(),
                    detail: string.IsNullOrWhiteSpace(imageName) ? null : TruncatePreview(imageName.Trim()),
                    timestamp,
                    extra: string.Create(CultureInfo.InvariantCulture, $"State={currentState}"),
                    targetProcessId: servicePid,
                    targetProcessStartKey: servicePid > 4 ? ResolveActiveStartKey(servicePid) : 0ul,
                    flags: startType);
            }

            return;
        }

        string? clientServiceName = null;
        string? detail = null;
        string? extra = null;
        string action = "ServiceEvent";
        uint eventFlags = 0u;
        ulong clientStartKey = 0ul;
        uint rawClientPid = 0u;

        switch (eventId)
        {
            case 200:
                // ServiceName(str), DisplayName(str), ControlCode(4), ClientProcessStartKey(8), ClientProcessId(4)
                if (!reader.TryReadUnicodeString(out clientServiceName)
                    || !reader.TryReadUnicodeString(out string displayName)
                    || !reader.TryReadUInt32(out uint controlCode)
                    || !reader.TryReadUInt64(out clientStartKey)
                    || !reader.TryReadUInt32(out rawClientPid))
                {
                    return;
                }

                action = "ServiceControl";
                detail = string.IsNullOrWhiteSpace(displayName) ? null : TruncatePreview(displayName);
                eventFlags = controlCode;
                break;

            case 201:
                // ServiceName(str), NewStartType(4), ClientProcessStartKey(8), ClientProcessId(4)
                if (!reader.TryReadUnicodeString(out clientServiceName)
                    || !reader.TryReadUInt32(out uint newStartType)
                    || !reader.TryReadUInt64(out clientStartKey)
                    || !reader.TryReadUInt32(out rawClientPid))
                {
                    return;
                }

                action = "ServiceStartTypeChanged";
                detail = string.Create(CultureInfo.InvariantCulture, $"NewStartType={newStartType}");
                eventFlags = newStartType;
                break;

            case 202:
            case 203:
            case 204:
                // ServiceName(str), NewValueName/ServiceHostName(str), ClientProcessStartKey(8), ClientProcessId(4)
                if (!reader.TryReadUnicodeString(out clientServiceName)
                    || !reader.TryReadUnicodeString(out string changedVal)
                    || !reader.TryReadUInt64(out clientStartKey)
                    || !reader.TryReadUInt32(out rawClientPid))
                {
                    return;
                }

                action = eventId switch
                {
                    202 => "ServiceImagePathChanged",
                    203 => "ServiceConfigChanged",
                    _ => "ServiceHostChanged",
                };
                detail = string.IsNullOrWhiteSpace(changedVal) ? null : TruncatePreview(changedVal);
                break;

            case 205:
                // ServiceName(str), LoadOrderGroup(str), SvchostGroup(str), 3*Boolean(12), ClientProcessStartKey(8), ClientProcessId(4)
                if (!reader.TryReadUnicodeString(out clientServiceName)
                    || !reader.TryReadUnicodeString(out string loadOrderGroup)
                    || !reader.TryReadUnicodeString(out string svchostGroup)
                    || !reader.TrySkip(12)
                    || !reader.TryReadUInt64(out clientStartKey)
                    || !reader.TryReadUInt32(out rawClientPid))
                {
                    return;
                }

                action = "ServiceCreated";
                detail = string.IsNullOrWhiteSpace(loadOrderGroup) ? null : TruncatePreview(loadOrderGroup);
                extra = string.IsNullOrWhiteSpace(svchostGroup) ? null : TruncatePreview(svchostGroup);
                break;
        }

        int clientPid = rawClientPid > 0 ? unchecked((int)rawClientPid) : headerPid;
        if (!string.IsNullOrWhiteSpace(clientServiceName) && clientPid > 4)
        {
            ulong normalizedStartKey = NormalizeKernelProcessStartKey(clientStartKey);
            RecordServiceClientAttribution(clientServiceName, clientPid, normalizedStartKey, timestamp);

            bool clientTracked = !IsExcludedProcessId(clientPid)
                && (_trackedPidSet.ContainsKey(clientPid) || _trackedPidBitmap.Contains(clientPid));
            if (!clientTracked)
            {
                lock (_stateLock)
                {
                    clientTracked = IsTrackedParentLocked(clientPid, normalizedStartKey);
                }
            }

            if (clientTracked)
            {
                RecordStructuredEtwEvent(
                    TelemetryStructuredEtwKind.ServiceEvent,
                    clientPid,
                    normalizedStartKey,
                    processName: null,
                    action: action,
                    target: clientServiceName.Trim(),
                    detail: detail,
                    timestamp,
                    extra: extra,
                    flags: eventFlags,
                    wakeImmediately: eventId is 202 or 205);
            }
        }
    }

    internal void HandleTaskSchedulerEvent(
        ushort eventId,
        byte version,
        int headerPid,
        ReadOnlySpan<byte> payload,
        long rawTimestamp)
    {
        var reader = new EtwPayloadReader(payload);
        DateTimeOffset timestamp = ConvertFileTimeTimestamp(rawTimestamp);
        switch (eventId)
        {
            case 106: // TaskRegistered: TaskName(str), UserContext(str)
            case 140: // TaskUpdated: TaskName(str), UserName(str)
            {
                if (!reader.TryReadUnicodeString(out string registeredTaskName)
                    || string.IsNullOrWhiteSpace(registeredTaskName))
                {
                    return;
                }

                _ = reader.TryReadUnicodeString(out string userContext);
                RecordScheduledTaskRegisteredOrUpdated(registeredTaskName, headerPid);

                string normalizedTask = NormalizeScheduledTaskName(registeredTaskName);
                bool nonWindowsTask = !normalizedTask.StartsWith(@"Microsoft\Windows\", StringComparison.OrdinalIgnoreCase);
                int attributedPid = ResolveTaskAttributionPid(normalizedTask, headerPid);
                bool callerTracked = attributedPid > 4
                    && !IsExcludedProcessId(attributedPid)
                    && (_trackedPidSet.ContainsKey(attributedPid) || _trackedPidBitmap.Contains(attributedPid));

                if (nonWindowsTask || callerTracked)
                {
                    RecordStructuredEtwEvent(
                        TelemetryStructuredEtwKind.TaskEvent,
                        attributedPid > 4 ? attributedPid : headerPid,
                        headerStartKey: 0ul,
                        processName: null,
                        action: eventId == 106 ? "TaskRegistered" : "TaskUpdated",
                        target: normalizedTask,
                        detail: string.IsNullOrWhiteSpace(userContext) ? null : TruncatePreview(userContext),
                        timestamp,
                        wakeImmediately: nonWindowsTask);
                }

                break;
            }

            case 141: // TaskDeleted: TaskName(str), UserName(str)
            {
                if (!reader.TryReadUnicodeString(out string deletedTaskName)
                    || string.IsNullOrWhiteSpace(deletedTaskName))
                {
                    return;
                }

                _ = reader.TryReadUnicodeString(out string userName);
                string normalizedTask = NormalizeScheduledTaskName(deletedTaskName);
                bool nonWindowsTask = !normalizedTask.StartsWith(@"Microsoft\Windows\", StringComparison.OrdinalIgnoreCase);
                int attributedPid = ResolveTaskAttributionPid(normalizedTask, headerPid);
                bool callerTracked = attributedPid > 4
                    && !IsExcludedProcessId(attributedPid)
                    && (_trackedPidSet.ContainsKey(attributedPid) || _trackedPidBitmap.Contains(attributedPid));

                if (nonWindowsTask || callerTracked)
                {
                    RecordStructuredEtwEvent(
                        TelemetryStructuredEtwKind.TaskEvent,
                        attributedPid > 4 ? attributedPid : headerPid,
                        headerStartKey: 0ul,
                        processName: null,
                        action: "TaskDeleted",
                        target: normalizedTask,
                        detail: string.IsNullOrWhiteSpace(userName) ? null : TruncatePreview(userName),
                        timestamp);
                }

                break;
            }

            case 129: // CreatedTaskProcess: TaskName(str), Path(str), ProcessID(4), Priority(4)
            {
                if (!reader.TryReadUnicodeString(out string startedTaskName)
                    || !reader.TryReadUnicodeString(out string actionPath)
                    || !reader.TryReadUInt32(out uint rawTaskPid))
                {
                    return;
                }

                int taskPid = unchecked((int)rawTaskPid);
                HandleScheduledTaskProcessStarted(startedTaskName, actionPath, taskPid);

                string normalizedTask = NormalizeScheduledTaskName(startedTaskName);
                bool nonWindowsTask = !normalizedTask.StartsWith(@"Microsoft\Windows\", StringComparison.OrdinalIgnoreCase);
                bool taskTracked = taskPid > 4 && !IsExcludedProcessId(taskPid) && _trackedPidSet.ContainsKey(taskPid);
                if (nonWindowsTask || taskTracked)
                {
                    int creatorPid = ResolveTaskAttributionPid(normalizedTask, headerPid);
                    RecordStructuredEtwEvent(
                        TelemetryStructuredEtwKind.TaskEvent,
                        creatorPid > 4 ? creatorPid : taskPid,
                        headerStartKey: 0ul,
                        processName: null,
                        action: "TaskProcessCreated",
                        target: normalizedTask,
                        detail: string.IsNullOrWhiteSpace(actionPath) ? null : TruncatePreview(actionPath),
                        timestamp,
                        targetProcessId: taskPid,
                        targetProcessStartKey: taskPid > 4 ? ResolveActiveStartKey(taskPid) : 0ul);
                }

                break;
            }

            case 200: // ActionStarted: TaskName(str), ActionName(str), TaskInstanceId(16), [EnginePID(4) in v1+]
            {
                if (!reader.TryReadUnicodeString(out string actionTaskName)
                    || !reader.TryReadUnicodeString(out string actionExe)
                    || !reader.TrySkip(16))
                {
                    return;
                }

                uint rawEnginePid = 0u;
                if (version >= 1)
                {
                    _ = reader.TryReadUInt32(out rawEnginePid);
                }

                string normalizedTask = NormalizeScheduledTaskName(actionTaskName);
                if (string.IsNullOrEmpty(normalizedTask))
                {
                    return;
                }

                bool nonWindowsTask = !normalizedTask.StartsWith(@"Microsoft\Windows\", StringComparison.OrdinalIgnoreCase);
                int creatorPid = ResolveTaskAttributionPid(normalizedTask, headerPid);
                bool isTrackedTask;
                lock (_stateLock)
                {
                    isTrackedTask = _trackedScheduledTasks.ContainsKey(normalizedTask)
                        || _seededWatchedScheduledTaskNames.Contains(normalizedTask);
                }

                if (nonWindowsTask || isTrackedTask)
                {
                    int enginePid = unchecked((int)rawEnginePid);
                    RecordStructuredEtwEvent(
                        TelemetryStructuredEtwKind.TaskEvent,
                        creatorPid > 4 ? creatorPid : (enginePid > 4 ? enginePid : headerPid),
                        headerStartKey: 0ul,
                        processName: null,
                        action: "ActionStarted",
                        target: normalizedTask,
                        detail: string.IsNullOrWhiteSpace(actionExe) ? null : TruncatePreview(actionExe),
                        timestamp,
                        targetProcessId: enginePid > 4 ? enginePid : 0);
                }

                break;
            }
        }
    }

    private int ResolveTaskAttributionPid(string normalizedTaskName, int headerPid)
    {
        lock (_stateLock)
        {
            if (_trackedScheduledTasks.TryGetValue(normalizedTaskName, out ScheduledTaskAttribution attribution)
                && attribution.CreatorProcessId > 4)
            {
                return attribution.CreatorProcessId;
            }

            if (headerPid > 4 && !IsExcludedProcessId(headerPid) && IsTrackedParentLocked(headerPid, parentStartKey: 0))
            {
                return headerPid;
            }

            if (_recentSchtasksCreatorPid > 4
                && _recentSchtasksTimestamp != 0
                && Stopwatch.GetElapsedTime(_recentSchtasksTimestamp) <= TimeSpan.FromSeconds(10)
                && !normalizedTaskName.StartsWith(@"Microsoft\Windows\", StringComparison.OrdinalIgnoreCase))
            {
                return _recentSchtasksCreatorPid;
            }
        }

        return headerPid;
    }

    private void HandleShellCoreEvent(ushort eventId, int headerPid, ReadOnlySpan<byte> payload)
    {
        var reader = new EtwPayloadReader(payload);
        if (eventId is 9707 or 9709)
        {
            if (reader.TryReadUnicodeString(out string command) && !string.IsNullOrWhiteSpace(command))
            {
                HandleShellCoreCommand(headerPid, targetPid: 0, command);
            }
        }
        else if (eventId is 9708 or 9710)
        {
            if (reader.TryReadUInt32(out uint rawPid) && reader.TryReadUnicodeString(out string command))
            {
                HandleShellCoreCommand(headerPid, unchecked((int)rawPid), command);
            }
        }
    }

    private void HandleAppModelRuntimeEvent(ushort eventId, ReadOnlySpan<byte> payload)
    {
        if (eventId != 1)
        {
            return;
        }

        // Event 1: ProcessID(4), CreateTime(8), ParentProcessID(4), PackageFullName(str), ImageName(str), PackageRelativeApplicationId(str)
        var reader = new EtwPayloadReader(payload);
        if (!reader.TryReadUInt32(out uint rawPid)
            || !reader.TrySkip(8)
            || !reader.TryReadUInt32(out uint rawParentPid)
            || !reader.TryReadUnicodeString(out string packageFullName))
        {
            return;
        }

        _ = reader.TryReadUnicodeString(out string imageName);
        _ = reader.TryReadUnicodeString(out string praid);

        HandleAppModelProcessStart(
            unchecked((int)rawPid),
            unchecked((int)rawParentPid),
            packageFullName,
            imageName,
            praid);
    }

    /// <summary>
    /// Parses User-Mode Runtime ETW (NOT Kernel ETW) events from
    /// <c>Microsoft-Windows-DotNETRuntime</c> (<c>{E13C0D23-CCBC-4E12-931B-D9CC2EEE27E4}</c>):
    /// <c>ModuleLoad</c> (152).
    /// </summary>
    internal void HandleDotNetRuntimeEvent(
        ushort eventId,
        int headerPid,
        ulong processStartKey,
        ReadOnlySpan<byte> payload,
        long rawTimestamp)
    {
        if (eventId != 152
            || headerPid <= 4
            || IsExcludedProcessId(headerPid)
            || !_trackedPidSet.ContainsKey(headerPid))
        {
            return;
        }

        // Verified TDH manifest layout across v0/v1/v2 on Win11 26H2:
        // ModuleID (8) + AssemblyID (8) + ModuleFlags (4) + Reserved1 (4) + ModuleILPath (UnicodeString).
        var reader = new EtwPayloadReader(payload);
        if (!reader.TryReadUInt64(out ulong moduleId)
            || !reader.TryReadUInt64(out ulong assemblyId)
            || !reader.TryReadUInt32(out uint moduleFlags)
            || !reader.TryReadUInt32(out _))
        {
            return;
        }

        _ = reader.TryReadUnicodeString(out string moduleIlPath);

        // Disk-backed modules carry a full path containing '\'; fileless Assembly.Load(byte[])
        // modules report an empty path or bare module name with no directory separator.
        if (!string.IsNullOrWhiteSpace(moduleIlPath) && moduleIlPath.Contains('\\'))
        {
            return;
        }

        string trimmedPath = moduleIlPath.Trim();
        if (string.Equals(
                trimmedPath,
                "Anonymously Hosted DynamicMethods Assembly",
                StringComparison.OrdinalIgnoreCase)
            || string.Equals(
                trimmedPath,
                "RefEmit_InMemoryManifestModule",
                StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        string displayPath = string.IsNullOrEmpty(trimmedPath) ? "<in-memory>" : trimmedPath;
        DateTimeOffset timestamp = ConvertFileTimeTimestamp(rawTimestamp);
        string? processName = ResolveProcessName(headerPid);
        ulong effectiveStartKey = processStartKey != 0ul
            ? processStartKey
            : ResolveActiveStartKey(headerPid);

        const string ApiName = "DotNetModuleLoad";
        string argsSummary = string.Create(
            CultureInfo.InvariantCulture,
            $"moduleId=0x{moduleId:X}, assemblyId=0x{assemblyId:X}, flags=0x{moduleFlags:X}, ilPath={displayPath}");

        RecordApiEvent(new TelemetryApiEvent(
            Sequence: 0,
            TimestampUtc: timestamp,
            ApiId: 0u,
            Category: "Script",
            ApiName: ApiName,
            ModuleName: "Microsoft-Windows-DotNETRuntime",
            ArgumentsSummary: argsSummary,
            ReturnStatus: "0x00000000",
            ProcessName: processName,
            ProcessId: headerPid,
            ThreadId: 0,
            ProcessStartKey: effectiveStartKey,
            CallerTrustTier: 1u,
            CallerModule: "UserModeDotNETRuntimeETW",
            Flags: 0u,
            Detail: "User-Mode .NET Runtime ETW in-memory module load",
            Source: TelemetrySource.LiveKernel));

        EmitTierASignal(
            headerPid,
            effectiveStartKey,
            processName,
            signalCode: "DotNetInMemoryAssembly",
            category: "Script",
            severity: TelemetrySignalSeverity.High,
            score: 82,
            summary: "Tracked process loaded an in-memory .NET module without a disk path (User-Mode DotNETRuntime ETW).",
            detail: string.Create(
                CultureInfo.InvariantCulture,
                $"EventId={eventId}, ModuleID=0x{moduleId:X}, AssemblyID=0x{assemblyId:X}, ModuleFlags=0x{moduleFlags:X}, ModuleILPath={displayPath}"),
            timestamp,
            isUrgent: false);
    }

    private void InspectTrackedProcessDotNetEtwTamper(
        int processId,
        ulong processStartKey,
        string? imageName,
        long rawTimestamp)
    {
        DateTimeOffset timestamp = ConvertFileTimeTimestamp(rawTimestamp);
        if (TryDetectDotNetEtwTamperInProcessEnvironment(processId, out string? matchedEnvEntry)
            && !string.IsNullOrEmpty(matchedEnvEntry))
        {
            EmitDotNetEtwTamperedSignal(
                processId,
                processStartKey,
                imageName,
                detail: string.Concat("ProcessEnvironment=", matchedEnvEntry),
                timestamp);
        }
    }

    private static unsafe bool TryDetectDotNetEtwTamperInProcessEnvironment(
        int processId,
        out string? matchedEntry)
    {
        matchedEntry = null;
        if (sizeof(nint) != 8 || processId <= 4)
        {
            return false;
        }

        using SafeKernelHandle processHandle = GuestSystemNative.OpenProcess(
            GuestSystemNative.ProcessQueryLimitedInformation | GuestSystemNative.ProcessVmRead,
            inheritHandle: false,
            (uint)processId);
        if (processHandle.IsInvalid)
        {
            return false;
        }

        EtwNative.ProcessBasicInformation pbi = default;
        int ntStatus = GuestSystemNative.NtQueryInformationProcess(
            processHandle,
            0,
            &pbi,
            (uint)sizeof(EtwNative.ProcessBasicInformation),
            out _);
        if (ntStatus < 0 || pbi.PebBaseAddress == nint.Zero)
        {
            return false;
        }

        nint processParametersPtr = nint.Zero;
        if (!EtwNative.ReadProcessMemory(
            processHandle,
            pbi.PebBaseAddress + PebProcessParametersOffset64,
            &processParametersPtr,
            (nuint)sizeof(nint),
            out nuint ppBytesRead)
            || ppBytesRead != (nuint)sizeof(nint)
            || processParametersPtr == nint.Zero)
        {
            return false;
        }

        nint envPtr = nint.Zero;
        if (!EtwNative.ReadProcessMemory(
            processHandle,
            processParametersPtr + ProcessParametersEnvironmentOffset64,
            &envPtr,
            (nuint)sizeof(nint),
            out nuint envPtrRead)
            || envPtrRead != (nuint)sizeof(nint)
            || envPtr == nint.Zero)
        {
            return false;
        }

        EtwNative.MemoryBasicInformation mbi = default;
        nuint queryLen = EtwNative.VirtualQueryEx(
            processHandle,
            envPtr,
            out mbi,
            (nuint)sizeof(EtwNative.MemoryBasicInformation));
        if (queryLen == 0u
            || mbi.State != MemCommitState
            || (mbi.Protect & PageGuardProtect) != 0u
            || (mbi.Protect & 0xFFu) == PageNoAccessProtect)
        {
            return false;
        }

        nuint envAddr = (nuint)envPtr;
        nuint regionBase = (nuint)mbi.BaseAddress;
        nuint regionEnd = regionBase + mbi.RegionSize;
        if (envAddr < regionBase || envAddr >= regionEnd)
        {
            return false;
        }

        int bytesToRead = (int)Math.Min(regionEnd - envAddr, (nuint)MaxProcessEnvironmentInspectBytes);
        if (bytesToRead < sizeof(char) * 4)
        {
            return false;
        }

        byte* buffer = (byte*)NativeMemory.Alloc((nuint)bytesToRead);
        try
        {
            if (!EtwNative.ReadProcessMemory(
                processHandle,
                envPtr,
                buffer,
                (nuint)bytesToRead,
                out nuint actualRead)
                || actualRead < sizeof(char) * 4)
            {
                return false;
            }

            int alignedBytes = (int)(actualRead & ~(nuint)1u);
            ReadOnlySpan<char> envChars = MemoryMarshal.Cast<byte, char>(
                new ReadOnlySpan<byte>(buffer, alignedBytes));
            return TryFindDotNetEtwTamperInEnvironmentBlock(envChars, out matchedEntry);
        }
        finally
        {
            NativeMemory.Free(buffer);
        }
    }

    private static unsafe void VerifyEtwNativeStructSizes()
    {
        if (sizeof(EtwNative.WnodeHeader) != 48)
        {
            throw new InvalidOperationException($"WnodeHeader size mismatch: {sizeof(EtwNative.WnodeHeader)} != 48.");
        }

        if (sizeof(EtwNative.EventDescriptor) != 16)
        {
            throw new InvalidOperationException($"EventDescriptor size mismatch: {sizeof(EtwNative.EventDescriptor)} != 16.");
        }

        if (sizeof(EtwNative.EventHeader) != 80)
        {
            throw new InvalidOperationException($"EventHeader size mismatch: {sizeof(EtwNative.EventHeader)} != 80.");
        }

        if (sizeof(EtwNative.TimeZoneInformation) != 172)
        {
            throw new InvalidOperationException($"TimeZoneInformation size mismatch: {sizeof(EtwNative.TimeZoneInformation)} != 172.");
        }

        if (sizeof(EtwNative.EventFilterDescriptor) != 16)
        {
            throw new InvalidOperationException($"EventFilterDescriptor size mismatch: {sizeof(EtwNative.EventFilterDescriptor)} != 16.");
        }

        if (sizeof(EtwNative.EventHeaderExtendedDataItem) != 16)
        {
            throw new InvalidOperationException($"EventHeaderExtendedDataItem size mismatch: {sizeof(EtwNative.EventHeaderExtendedDataItem)} != 16.");
        }

        if (sizeof(nint) == 8)
        {
            if (sizeof(EtwNative.EnableTraceParameters) != 48)
            {
                throw new InvalidOperationException($"EnableTraceParameters size mismatch: {sizeof(EtwNative.EnableTraceParameters)} != 48.");
            }

            if (sizeof(EtwNative.EventTraceProperties) != 120)
            {
                throw new InvalidOperationException($"EventTraceProperties size mismatch: {sizeof(EtwNative.EventTraceProperties)} != 120.");
            }

            if (sizeof(EtwNative.EventRecord) != 112)
            {
                throw new InvalidOperationException($"EventRecord size mismatch: {sizeof(EtwNative.EventRecord)} != 112.");
            }

            if (sizeof(EtwNative.EventTrace) != 88)
            {
                throw new InvalidOperationException($"EventTrace size mismatch: {sizeof(EtwNative.EventTrace)} != 88.");
            }

            if (sizeof(EtwNative.TraceLogfileHeader) != 280)
            {
                throw new InvalidOperationException($"TraceLogfileHeader size mismatch: {sizeof(EtwNative.TraceLogfileHeader)} != 280.");
            }

            if (sizeof(EtwNative.EventTraceLogfileW) != 448)
            {
                throw new InvalidOperationException($"EventTraceLogfileW size mismatch: {sizeof(EtwNative.EventTraceLogfileW)} != 448.");
            }

            if (sizeof(EtwNative.ProcessBasicInformation) != 48)
            {
                throw new InvalidOperationException($"ProcessBasicInformation size mismatch: {sizeof(EtwNative.ProcessBasicInformation)} != 48.");
            }

            if (sizeof(EtwNative.MemoryBasicInformation) != 48)
            {
                throw new InvalidOperationException($"MemoryBasicInformation size mismatch: {sizeof(EtwNative.MemoryBasicInformation)} != 48.");
            }
        }
    }

    private ref struct EtwPayloadReader
    {
        private readonly ReadOnlySpan<byte> _data;
        private int _offset;

        public EtwPayloadReader(ReadOnlySpan<byte> data)
        {
            _data = data;
            _offset = 0;
        }

        public readonly int Remaining => _data.Length - _offset;

        public bool TrySkip(int byteCount)
        {
            if (byteCount < 0 || Remaining < byteCount)
            {
                return false;
            }

            _offset += byteCount;
            return true;
        }

        public bool TryReadByte(out byte value)
        {
            if (Remaining < 1)
            {
                value = 0;
                return false;
            }

            value = _data[_offset];
            _offset++;
            return true;
        }

        public bool TryReadUInt16(out ushort value)
        {
            if (Remaining < sizeof(ushort))
            {
                value = 0;
                return false;
            }

            value = BinaryPrimitives.ReadUInt16LittleEndian(_data.Slice(_offset, sizeof(ushort)));
            _offset += sizeof(ushort);
            return true;
        }

        public bool TryReadInt32(out int value)
        {
            if (Remaining < sizeof(int))
            {
                value = 0;
                return false;
            }

            value = BinaryPrimitives.ReadInt32LittleEndian(_data.Slice(_offset, sizeof(int)));
            _offset += sizeof(int);
            return true;
        }

        public bool TryReadUInt32(out uint value)
        {
            if (Remaining < sizeof(uint))
            {
                value = 0;
                return false;
            }

            value = BinaryPrimitives.ReadUInt32LittleEndian(_data.Slice(_offset, sizeof(uint)));
            _offset += sizeof(uint);
            return true;
        }

        public bool TryReadUInt64(out ulong value)
        {
            if (Remaining < sizeof(ulong))
            {
                value = 0;
                return false;
            }

            value = BinaryPrimitives.ReadUInt64LittleEndian(_data.Slice(_offset, sizeof(ulong)));
            _offset += sizeof(ulong);
            return true;
        }

        public bool TryReadPointer(int pointerSize, out ulong value)
        {
            if (pointerSize == 4)
            {
                if (!TryReadUInt32(out uint raw32))
                {
                    value = 0;
                    return false;
                }

                value = raw32;
                return true;
            }

            return TryReadUInt64(out value);
        }

        public bool TryReadBytes(int count, out ReadOnlySpan<byte> slice)
        {
            if (count < 0 || Remaining < count)
            {
                slice = ReadOnlySpan<byte>.Empty;
                return false;
            }

            slice = _data.Slice(_offset, count);
            _offset += count;
            return true;
        }

        public bool TrySkipSid()
        {
            if (Remaining >= 8 && _data[_offset] == 1)
            {
                byte subAuthorityCount = _data[_offset + 1];
                int sidBytes = 8 + (subAuthorityCount * 4);
                if (subAuthorityCount <= 15 && Remaining >= sidBytes)
                {
                    _offset += sidBytes;
                    return true;
                }
            }

            if (Remaining >= 4 && BinaryPrimitives.ReadUInt32LittleEndian(_data.Slice(_offset, 4)) == 0)
            {
                _offset += 4;
                return true;
            }

            return false;
        }

        public bool TryReadGuid(out Guid value)
        {
            if (Remaining < 16)
            {
                value = Guid.Empty;
                return false;
            }

            value = new Guid(_data.Slice(_offset, 16));
            _offset += 16;
            return true;
        }

        public bool TrySkipWbemSid(int pointerSize)
        {
            if (Remaining >= 4 && BinaryPrimitives.ReadUInt32LittleEndian(_data.Slice(_offset, 4)) == 0u)
            {
                _offset += 4;
                return true;
            }

            int tokenUserPrefix = pointerSize * 2;
            if (Remaining >= tokenUserPrefix + 8
                && _data[_offset + tokenUserPrefix] == 1)
            {
                byte subAuth = _data[_offset + tokenUserPrefix + 1];
                int sidBytes = 8 + (subAuth * 4);
                if (subAuth <= 15 && Remaining >= tokenUserPrefix + sidBytes)
                {
                    _offset += tokenUserPrefix + sidBytes;
                    return true;
                }
            }

            return TrySkipSid();
        }

        public bool TryReadAnsiString(out string value)
        {
            if (Remaining < 1)
            {
                value = string.Empty;
                return false;
            }

            int start = _offset;
            int terminator = _data[start..].IndexOf((byte)0);
            if (terminator >= 0)
            {
                value = terminator > 0
                    ? Encoding.ASCII.GetString(_data.Slice(start, terminator))
                    : string.Empty;
                _offset = start + terminator + 1;
                return true;
            }

            value = Encoding.ASCII.GetString(_data[start..]);
            _offset = _data.Length;
            return true;
        }

        public bool TryReadUnicodeString(out string value)
        {
            if (Remaining < sizeof(char))
            {
                value = string.Empty;
                return false;
            }

            int start = _offset;
            int cursor = start;
            while (cursor + 1 < _data.Length)
            {
                if (_data[cursor] == 0 && _data[cursor + 1] == 0)
                {
                    int byteLength = cursor - start;
                    value = byteLength > 0
                        ? new string(MemoryMarshal.Cast<byte, char>(_data.Slice(start, byteLength)))
                        : string.Empty;
                    _offset = cursor + sizeof(char);
                    return true;
                }

                cursor += sizeof(char);
            }

            int remainingAligned = (_data.Length - start) & ~1;
            value = remainingAligned > 0
                ? new string(MemoryMarshal.Cast<byte, char>(_data.Slice(start, remainingAligned)))
                : string.Empty;
            _offset = _data.Length;
            return true;
        }
    }
}

internal static unsafe partial class EtwNative
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct EventFilterDescriptor
    {
        public ulong Ptr;
        public uint Size;
        public uint Type;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EnableTraceParameters
    {
        public uint Version;
        public uint EnableProperty;
        public uint ControlFlags;
        public Guid SourceId;
        public nint EnableFilterDesc;
        public uint FilterDescCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct WnodeHeader
    {
        public uint BufferSize;
        public uint ProviderId;
        public ulong HistoricalContext;
        public long TimeStamp;
        public Guid Guid;
        public uint ClientContext;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventTraceProperties
    {
        public WnodeHeader Wnode;
        public uint BufferSize;
        public uint MinimumBuffers;
        public uint MaximumBuffers;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint FlushTimer;
        public uint EnableFlags;
        public int AgeLimit;
        public uint NumberOfBuffers;
        public uint FreeBuffers;
        public uint EventsLost;
        public uint BuffersWritten;
        public uint LogBuffersLost;
        public uint RealTimeBuffersLost;
        public nint LoggerThreadId;
        public uint LogFileNameOffset;
        public uint LoggerNameOffset;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventDescriptor
    {
        public ushort Id;
        public byte Version;
        public byte Channel;
        public byte Level;
        public byte Opcode;
        public ushort Task;
        public ulong Keyword;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventHeader
    {
        public ushort Size;
        public ushort HeaderType;
        public ushort Flags;
        public ushort EventProperty;
        public uint ThreadId;
        public uint ProcessId;
        public long TimeStamp;
        public Guid ProviderId;
        public EventDescriptor EventDescriptor;
        public ulong ProcessorTime;
        public Guid ActivityId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EtwBufferContext
    {
        public ushort ProcessorIndex;
        public ushort LoggerId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventHeaderExtendedDataItem
    {
        public ushort Reserved1;
        public ushort ExtType;
        public ushort Linkage;
        public ushort DataSize;
        public ulong DataPtr;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventRecord
    {
        public EventHeader EventHeader;
        public EtwBufferContext BufferContext;
        public ushort ExtendedDataCount;
        public ushort UserDataLength;
        public nint ExtendedData;
        public byte* UserData;
        public nint UserContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventTraceHeader
    {
        public ushort Size;
        public ushort FieldTypeFlags;
        public uint Version;
        public uint ThreadId;
        public uint ProcessId;
        public long TimeStamp;
        public Guid Guid;
        public ulong ProcessorTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventTrace
    {
        public EventTraceHeader Header;
        public uint InstanceId;
        public uint ParentInstanceId;
        public Guid ParentGuid;
        public nint MofData;
        public uint MofLength;
        public uint ClientContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct SystemTime
    {
        public ushort Year;
        public ushort Month;
        public ushort DayOfWeek;
        public ushort Day;
        public ushort Hour;
        public ushort Minute;
        public ushort Second;
        public ushort Milliseconds;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct TimeZoneInformation
    {
        public int Bias;
        public fixed char StandardName[32];
        public SystemTime StandardDate;
        public int StandardBias;
        public fixed char DaylightName[32];
        public SystemTime DaylightDate;
        public int DaylightBias;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct TraceLogfileHeader
    {
        public uint BufferSize;
        public uint Version;
        public uint ProviderVersion;
        public uint NumberOfProcessors;
        public long EndTime;
        public uint TimerResolution;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint BuffersWritten;
        public Guid LogInstanceGuid;
        public nint LoggerName;
        public nint LogFileName;
        public TimeZoneInformation TimeZone;
        public long BootTime;
        public long PerfFreq;
        public long StartTime;
        public uint ReservedFlags;
        public uint BuffersLost;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct EventTraceLogfileW
    {
        public char* LogFileName;
        public char* LoggerName;
        public long CurrentTime;
        public uint BuffersRead;
        public uint ProcessTraceMode;
        public EventTrace CurrentEvent;
        public TraceLogfileHeader LogfileHeader;
        public delegate* unmanaged[Stdcall]<nint, uint> BufferCallback;
        public uint BufferSize;
        public uint Filled;
        public uint EventsLost;
        public delegate* unmanaged[Stdcall]<EventRecord*, void> EventRecordCallback;
        public uint IsKernelTrace;
        public nint Context;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ProcessBasicInformation
    {
        public nint ExitStatus;
        public nint PebBaseAddress;
        public nuint AffinityMask;
        public nint BasePriority;
        public nuint UniqueProcessId;
        public nuint InheritedFromUniqueProcessId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct MemoryBasicInformation
    {
        public nint BaseAddress;
        public nint AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public ushort ReservedPadding;
        public nuint RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
        public uint TrailingPadding;
    }

    [LibraryImport("advapi32.dll", EntryPoint = "StartTraceW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint StartTraceW(
        out ulong traceHandle,
        string instanceName,
        void* properties);

    [LibraryImport("advapi32.dll", EntryPoint = "ControlTraceW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint ControlTraceW(
        ulong traceHandle,
        string? instanceName,
        void* properties,
        uint controlCode);

    [LibraryImport("advapi32.dll", EntryPoint = "EnableTraceEx2")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint EnableTraceEx2(
        ulong traceHandle,
        in Guid providerId,
        uint controlCode,
        byte level,
        ulong matchAnyKeyword,
        ulong matchAllKeyword,
        uint timeout,
        void* enableParameters);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenTraceW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial ulong OpenTraceW(ref EventTraceLogfileW logfile);

    [LibraryImport("advapi32.dll", EntryPoint = "ProcessTrace")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint ProcessTrace(
        ulong* handleArray,
        uint handleCount,
        long* startTime,
        long* endTime);

    [LibraryImport("advapi32.dll", EntryPoint = "CloseTrace")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint CloseTrace(ulong traceHandle);

    [LibraryImport("kernel32.dll", EntryPoint = "GetCurrentThread")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint GetCurrentThread();

    [LibraryImport("kernel32.dll", EntryPoint = "SetThreadPriority")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool SetThreadPriority(nint threadHandle, int priority);

    [LibraryImport("kernel32.dll", EntryPoint = "ReadProcessMemory", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ReadProcessMemory(
        SafeKernelHandle processHandle,
        nint baseAddress,
        void* buffer,
        nuint size,
        out nuint numberOfBytesRead);

    [LibraryImport("kernel32.dll", EntryPoint = "VirtualQueryEx", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nuint VirtualQueryEx(
        SafeKernelHandle processHandle,
        nint address,
        out MemoryBasicInformation buffer,
        nuint length);
}
