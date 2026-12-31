using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.GuestAgent.Hooks;

namespace Sandvisor.GuestAgent.Services;

public sealed partial class KernelTelemetryCollector
{
    private readonly record struct PendingSysProcCommandLine(
        string CommandLine,
        DateTimeOffset EventTimestampUtc,
        long ReceivedTimestamp);

    private readonly record struct PendingProcessCmdJoin(
        ulong InstanceKey,
        ulong ProcessStartKey,
        string ImageName,
        bool WasTracked,
        DateTimeOffset StartedAtUtc,
        long ReceivedTimestamp);

    private readonly record struct SignalDedupeKey(ulong ProcessInstanceKey, string SignalCode, uint OriginKind = 0u)
        : IEquatable<SignalDedupeKey>
    {
        public bool Equals(SignalDedupeKey other) =>
            ProcessInstanceKey == other.ProcessInstanceKey
            && OriginKind == other.OriginKind
            && string.Equals(SignalCode, other.SignalCode, StringComparison.OrdinalIgnoreCase);

        public override int GetHashCode() => HashCode.Combine(
            ProcessInstanceKey, OriginKind, StringComparer.OrdinalIgnoreCase.GetHashCode(SignalCode));
    }

    private readonly record struct SignalCategoryKey(ulong ProcessInstanceKey, string Category) : IEquatable<SignalCategoryKey>
    {
        public bool Equals(SignalCategoryKey other) =>
            ProcessInstanceKey == other.ProcessInstanceKey
            && string.Equals(Category, other.Category, StringComparison.OrdinalIgnoreCase);

        public override int GetHashCode() =>
            HashCode.Combine(ProcessInstanceKey, StringComparer.OrdinalIgnoreCase.GetHashCode(Category));
    }

    private readonly record struct CpuTimeSample(
        long CreationFileTime,
        long KernelTicks,
        long UserTicks,
        long SampleTimestamp);

    private sealed class PowerShellBlockAssembly(
        int processId,
        ulong processStartKey,
        bool isCore,
        string scriptBlockId,
        string? path,
        int messageTotal,
        DateTimeOffset firstTimestampUtc,
        long createdTimestamp)
    {
        public int ProcessId { get; } = processId;

        public ulong ProcessStartKey { get; } = processStartKey;

        public bool IsCore { get; } = isCore;

        public string ScriptBlockId { get; } = scriptBlockId;

        public string? Path { get; } = path;

        public string?[] Parts { get; } = new string?[messageTotal];

        public int ReceivedCount { get; set; }

        public int TotalChars { get; set; }

        public DateTimeOffset FirstTimestampUtc { get; } = firstTimestampUtc;

        public long CreatedTimestamp { get; } = createdTimestamp;
    }

    private readonly record struct BitsJobAttribution(
        int ClientPid,
        ulong ClientStartKey,
        string? JobTitle,
        bool IsTracked,
        long Timestamp);

    private readonly record struct ProcessAccessThrottleKey(
        int CallerPid,
        int TargetPid,
        uint DesiredAccess);

    private readonly record struct PipeAccessThrottleKey(
        int ProcessId,
        string PipeName) : IEquatable<PipeAccessThrottleKey>
    {
        public bool Equals(PipeAccessThrottleKey other) =>
            ProcessId == other.ProcessId
            && string.Equals(PipeName, other.PipeName, StringComparison.OrdinalIgnoreCase);

        public override int GetHashCode() =>
            HashCode.Combine(ProcessId, StringComparer.OrdinalIgnoreCase.GetHashCode(PipeName));
    }

    private readonly record struct ModuleSigDedupeKey(
        ulong ProcessInstanceKey,
        string NormalizedPath) : IEquatable<ModuleSigDedupeKey>
    {
        public bool Equals(ModuleSigDedupeKey other) =>
            ProcessInstanceKey == other.ProcessInstanceKey
            && string.Equals(NormalizedPath, other.NormalizedPath, StringComparison.OrdinalIgnoreCase);

        public override int GetHashCode() =>
            HashCode.Combine(ProcessInstanceKey, StringComparer.OrdinalIgnoreCase.GetHashCode(NormalizedPath));
    }

    private readonly record struct ScriptBlobDedupeKey(
        TelemetryScriptBlobKind Kind,
        string ContentHashHex) : IEquatable<ScriptBlobDedupeKey>
    {
        public bool Equals(ScriptBlobDedupeKey other) =>
            Kind == other.Kind
            && string.Equals(ContentHashHex, other.ContentHashHex, StringComparison.OrdinalIgnoreCase);

        public override int GetHashCode() =>
            HashCode.Combine(Kind, StringComparer.OrdinalIgnoreCase.GetHashCode(ContentHashHex));
    }

    private const int MaxSecuritySignalQueueEntries = 4_000;
    private const int MaxHealthMetricQueueEntries = 512;
    private const int MaxPendingMemoryArtifactChunks = 512;
    private const long MaxPendingMemoryArtifactBytes = 32L * 1024 * 1024;
    private const int MaxPendingJoinEntries = 4_096;
    private const int MaxSignalDedupeEntries = 8_192;

    // So many different callers or targets of one signal are reported for a process, for each kind of them.
    private const int MaxSignalOriginsPerKind = 4;
    private const int MaxCpuSampledProcessesPerSweep = 256;
    private const int MaxPendingProcessCpuDeltas = 512;
    private const int ProbingCategoryScoreCap = 40;
    private const int StreamFlushBatchSizeThreshold = 1_000;
    private const int CorrelatorDrainSlicePerRing = 256;
    private int _correlatorResetGeneration;
    private int _correlatorObservedResetGeneration;
    private const double BulkSheddingHighWaterRatio = 0.85;
    private const uint StatusObjectNameNotFound = 0xC0000034u;
    private const uint StatusAccessDeniedNt = 0xC0000022u;

    private static readonly SearchValues<char> s_powerShellQuotesAndEscape =
        SearchValues.Create("'\"`\u2018\u2019\u201A\u201B\u201C\u201D\u201E");

    // Invasive / destructive Process access masks (never exempted for bulk process sweeps).
    internal const uint ProcessInvasiveTamperAccessMask =
        0x0001u // PROCESS_TERMINATE
        | 0x0002u // PROCESS_CREATE_THREAD
        | 0x0004u // PROCESS_SET_SESSIONID
        | 0x0008u // PROCESS_VM_OPERATION
        | 0x0020u // PROCESS_VM_WRITE
        | 0x0040u // PROCESS_DUP_HANDLE
        | 0x0080u // PROCESS_CREATE_PROCESS
        | 0x0100u // PROCESS_SET_QUOTA
        | 0x0200u // PROCESS_SET_INFORMATION
        | 0x0800u // PROCESS_SUSPEND_RESUME
        | 0x00010000u // DELETE
        | 0x00040000u // WRITE_DAC
        | 0x00080000u // WRITE_OWNER
        | 0x01000000u // ACCESS_SYSTEM_SECURITY
        | 0x02000000u // MAXIMUM_ALLOWED
        | 0x10000000u // GENERIC_ALL
        | 0x40000000u; // GENERIC_WRITE

    // Cross-process audit access mask (retains PROCESS_VM_READ for LSASS / credential dump tracking).
    private const uint ProcessAuditRecordAccessMask =
        ProcessInvasiveTamperAccessMask
        | 0x0010u; // PROCESS_VM_READ

    private const uint ProcessVmReadAccessBit = 0x0010u;
    private const int BulkProcessSweepDistinctThreshold = 10;
    private const int BulkServiceKeySweepDistinctThreshold = 15;
    private const int MaxSweepTrackedCallers = 128;
    private const int MaxSweepDistinctKeysPerCaller = 24;
    private static readonly long s_sweepWindowTicks = TimeSpan.FromSeconds(10).Ticks;

    private sealed class RollingDistinctSweepWindow
    {
        public long WindowStartTicks;
        public readonly HashSet<long> Keys = [];
    }

    private readonly Lock _sweepTrackerLock = new();
    private readonly Dictionary<long, RollingDistinctSweepWindow> _processOpenSweeps = [];
    private readonly Dictionary<long, RollingDistinctSweepWindow> _serviceKeySweeps = [];

    // Per caller and exact rights, and only from kernel events.
    private readonly Dictionary<long, RollingDistinctSweepWindow> _handleScans = [];

    internal void RecordCallerProcessEnumTarget(int callerPid, int targetPid, long timestampTicks)
    {
        if (callerPid <= 4 || targetPid <= 4 || targetPid == callerPid || IsProtectedInfraPid(targetPid))
        {
            return;
        }

        RecordSweepKey(_processOpenSweeps, callerPid, targetPid, timestampTicks);
    }

    internal bool IsCallerDoingBulkProcessSweep(int callerPid, long nowTicks) =>
        IsCallerOverSweepThreshold(_processOpenSweeps, callerPid, nowTicks, BulkProcessSweepDistinctThreshold);

    /// <summary>
    /// Counts the processes a caller asked for the right to copy their handles, and for no other dangerous right.
    /// </summary>
    private void RecordHandleScanTarget(int callerPid, int targetPid, uint desiredAccess, uint status, long timestampTicks)
    {
        if (targetPid > 4
            && targetPid != callerPid
            && (desiredAccess & ProcessInvasiveTamperAccessMask) == ProcessDuplicateHandleAccessBit
            && status is 0u or StatusAccessDeniedNt)
        {
            RecordSweepKey(_handleScans, GetHandleScanKey(callerPid, desiredAccess), targetPid, timestampTicks);
        }
    }

    private bool IsCallerScanningForHandles(int callerPid, uint desiredAccess, long nowTicks) =>
        IsCallerOverSweepThreshold(
            _handleScans, GetHandleScanKey(callerPid, desiredAccess), nowTicks, BulkProcessSweepDistinctThreshold);

    private static long GetHandleScanKey(int callerPid, uint desiredAccess) => ((long)desiredAccess << 32) | (uint)callerPid;

    private void RecordCallerServiceKeyEnum(int callerPid, string rawKeyPath, string? agentServiceName, long timestampTicks)
    {
        if (callerPid <= 4 || string.IsNullOrWhiteSpace(rawKeyPath))
        {
            return;
        }

        const string ServicesMarker = @"\Services\";
        int idx = rawKeyPath.IndexOf(ServicesMarker, StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
        {
            return;
        }

        ReadOnlySpan<char> tail = rawKeyPath.AsSpan(idx + ServicesMarker.Length);
        int slash = tail.IndexOf('\\');
        ReadOnlySpan<char> serviceSubKey = slash >= 0 ? tail[..slash] : tail;
        if (serviceSubKey.IsEmpty)
        {
            return;
        }

        if (!string.IsNullOrEmpty(agentServiceName)
            && serviceSubKey.Equals(agentServiceName.AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        long hash = ComputeCaseInsensitiveKeyHash(serviceSubKey);
        RecordSweepKey(_serviceKeySweeps, callerPid, hash, timestampTicks);
    }

    private bool IsCallerDoingBulkServiceKeySweep(int callerPid, long nowTicks) =>
        IsCallerOverSweepThreshold(_serviceKeySweeps, callerPid, nowTicks, BulkServiceKeySweepDistinctThreshold);

    private void EvictProcessSweepTrackers(int callerPid)
    {
        if (callerPid <= 4)
        {
            return;
        }

        lock (_sweepTrackerLock)
        {
            _ = _processOpenSweeps.Remove(callerPid);
            _ = _serviceKeySweeps.Remove(callerPid);
            foreach (long key in _handleScans.Keys)
            {
                if (unchecked((int)key) == callerPid)
                {
                    _ = _handleScans.Remove(key);
                }
            }
        }
    }

    private void RecordSweepKey(
        Dictionary<long, RollingDistinctSweepWindow> map,
        long caller,
        long key,
        long timestampTicks)
    {
        long now = timestampTicks > 0 ? timestampTicks : DateTimeOffset.UtcNow.UtcTicks;
        lock (_sweepTrackerLock)
        {
            if (!map.TryGetValue(caller, out RollingDistinctSweepWindow? window))
            {
                if (map.Count >= MaxSweepTrackedCallers)
                {
                    map.Clear();
                }

                window = new RollingDistinctSweepWindow { WindowStartTicks = now };
                map[caller] = window;
            }
            else if (now - window.WindowStartTicks > s_sweepWindowTicks)
            {
                window.WindowStartTicks = now;
                window.Keys.Clear();
            }
            else if (now < window.WindowStartTicks)
            {
                // Cross-stream ETW (Critical/Bulk) vs HookRing timestamps routinely arrive slightly
                // out of order by 10-200 ms. Keep the active window when within the rolling span;
                // only reset on a genuine clock jump exceeding s_sweepWindowTicks.
                if (window.WindowStartTicks - now > s_sweepWindowTicks)
                {
                    window.WindowStartTicks = now;
                    window.Keys.Clear();
                }
                else
                {
                    window.WindowStartTicks = now;
                }
            }

            if (window.Keys.Count < MaxSweepDistinctKeysPerCaller)
            {
                _ = window.Keys.Add(key);
            }
        }
    }

    private bool IsCallerOverSweepThreshold(
        Dictionary<long, RollingDistinctSweepWindow> map,
        long caller,
        long nowTicks,
        int threshold)
    {
        long now = nowTicks > 0 ? nowTicks : DateTimeOffset.UtcNow.UtcTicks;
        lock (_sweepTrackerLock)
        {
            if (!map.TryGetValue(caller, out RollingDistinctSweepWindow? window))
            {
                return false;
            }

            if (now - window.WindowStartTicks > s_sweepWindowTicks)
            {
                window.Keys.Clear();
                return false;
            }

            if (now < window.WindowStartTicks && window.WindowStartTicks - now > s_sweepWindowTicks)
            {
                return false;
            }

            return window.Keys.Count >= threshold;
        }
    }

    private static long ComputeCaseInsensitiveKeyHash(ReadOnlySpan<char> text)
    {
        ulong hash = 14695981039346656037ul;
        for (int i = 0; i < text.Length; i++)
        {
            char c = char.ToUpperInvariant(text[i]);
            hash ^= c;
            hash *= 1099511628211ul;
        }

        return unchecked((long)hash);
    }

    private const uint ThreadDangerousAccessMask =
        0x0001u // THREAD_TERMINATE
        | 0x0002u // THREAD_SUSPEND_RESUME
        | 0x0008u // THREAD_GET_CONTEXT
        | 0x0010u // THREAD_SET_CONTEXT
        | 0x0020u // THREAD_SET_INFORMATION
        | 0x0100u; // THREAD_IMPERSONATE

    private const int MaxPowerShellAssemblyChars = 64 * 1024;
    private const int MaxPowerShellAssemblyParts = 64;
    private const int MaxPendingPowerShellAssemblies = 128;
    private const int MaxSeenScriptBlobHashes = 2048;
    private const int MaxBitsJobAttributions = 512;
    private const int MaxEnqueuedModuleSigKeys = 4096;
    private const int ScriptBlobHeadTailBudgetBytes = 16 * 1024;

    private static readonly TimeSpan s_sysProcJoinWindow = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan s_powerShellAssemblyExpiry = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan s_healthQueryInterval = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan s_cpuSampleInterval = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_bulkSheddingSustainWindow = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan s_bulkSheddingDuration = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan s_watchdogRecoveryCooldown = TimeSpan.FromSeconds(3);

    private static readonly HashSet<string> s_securityTargetProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "lsass.exe",
        "MsMpEng.exe",
        "MpDefenderCoreService.exe",
        "SecurityHealthService.exe",
        "NisSrv.exe",
        "SgrmBroker.exe",
        "csrss.exe",
        "winlogon.exe",
        "services.exe",
    };

    private static readonly HashSet<string> s_sensitiveWatchedDllStems = new(StringComparer.OrdinalIgnoreCase)
    {
        "amsi",
        "clr",
        "coreclr",
        "mscoree",
        "System.Management.Automation",
        "System.Management.Automation.ni",
        "dbghelp",
        "dbgcore",
        "comsvcs",
        "samlib",
        "vaultcli",
        "vssapi",
        "rstrtmgr",
        "opencl",
        "nvcuda",
        "wbemprox",
        "fastprox",
        "vbscript",
        "jscript",
        "chakra",
        "mshtml",
        "wldp",
        "vbe7",
        "vbeui",
        "wshom",
        "taskschd",
    };

    private static readonly string[] s_wmiBroadQueryMarkers =
    [
        "MSAcpi_ThermalZoneTemperature",
        "Win32_Fan",
        "Win32_BIOS",
        "Win32_ComputerSystem",
        "Win32_BaseBoard",
        "Win32_DiskDrive",
        "Win32_VideoController",
        "Win32_NetworkAdapter",
        "Win32_OperatingSystem",
        "AntiVirusProduct",
        "AntiSpywareProduct",
        "FirewallProduct",
        "SecurityCenter",
        "Win32_ShadowCopy",
        "Win32_Process",
        "Win32_Service",
        "CIM_DataFile",
        "Win32_StartupCommand",
        "Win32_ScheduledJob",
        "Win32_LoggedOnUser",
        "Win32_UserAccount",
        "Win32_Group",
        "Win32_Share",
        "Win32_Product",
        "MSFT_MpPreference",
        "MSFT_MpComputerStatus",
        "__EventFilter",
        "__EventConsumer",
        "CommandLineEventConsumer",
        "ActiveScriptEventConsumer",
        "__FilterToConsumerBinding",
    ];

    private static readonly string[] s_highSignalNamedPipePatterns =
    [
        "msagent_",
        "MSSE-",
        "postex_",
        "status_",
        "mojo.5688.8052.",
        "psexec",
        "paexec",
        "remcom",
        "csexec",
        "svcctl",
        "atsvc",
        "efsrpc",
        "lsarpc",
        "samr",
        "spoolss",
        "winreg",
        "netlogon",
        "srvsvc",
        "wkssvc",
        "ntsvcs",
        "eventlog",
        "lsass",
        "ProtectedPrefix",
        "VBox",
        "Sbie",
        "Sandboxie",
    ];

    private static readonly string[] s_noisyNamedPipePrefixes =
    [
        "mojo.",
        "chrome.",
        "msedge.",
        "crashpad_",
        "edge_",
        "electron.",
        "vscode-",
        "dotnet-diagnostic-",
        "ClrEtw",
        @"LOCAL\mojo.",
        @"LOCAL\chrome.",
        @"LOCAL\msedge.",
        @"LOCAL\crashpad_",
        @"Sessions\",
        @"winsock2\CatalogChangeListener-",
        @"PIPE_EVENTROOT\",
        "FontCache",
        @"TerminalServer\",
        @"uv\",
    ];

    private static readonly HashSet<string> s_noisyNamedPipeExactNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "LSM_API_service",
        "TermSrv_API_service",
        "Ctx_WinStation_API_service",
        "tapsrv",
        "Audiosrv",
        "AudioEndpointBuilder",
        "trkwks",
        "HydraLsPipe",
        "W32TIME_ALT",
        "plugplay",
        "MsFteWds",
        "DAV RPC SERVICE",
        "DserNamePipe",
        "MsMpComm",
        "ThemeApiPort",
        "WinSta0",
        "MsCtfMonitor",
        "UxSms",
        "ShellExperience",
        "SearchTextHarvester",
        "AppInfo",
        "senssvc",
        "SCardSvr",
        "browser",
        "SQM",
        "DiagTrack",
        "WerSvc",
        "WSearch",
        "CoreMessagingRegistrar",
        "PsmApp",
    };

    private static readonly string s_anchoredWindowsDirPrefix = BuildAnchoredDirectoryPrefix(
        Environment.GetFolderPath(Environment.SpecialFolder.Windows),
        @"C:\Windows\");

    private static readonly string s_anchoredSystem32Prefix = string.Concat(s_anchoredWindowsDirPrefix, @"System32\");
    private static readonly string s_anchoredSysWow64Prefix = string.Concat(s_anchoredWindowsDirPrefix, @"SysWOW64\");
    private static readonly string s_anchoredWinSxSPrefix = string.Concat(s_anchoredWindowsDirPrefix, @"WinSxS\");

    private static readonly string[] s_anchoredBuiltinPowerShellModulePrefixes = BuildAnchoredPowerShellModulePrefixes();

    private static string BuildAnchoredDirectoryPrefix(string? envDir, string fallback)
    {
        string raw = string.IsNullOrWhiteSpace(envDir) ? fallback : envDir.Trim();
        raw = raw.Replace('/', '\\').TrimEnd('\\');
        return raw.Length == 0 ? fallback : string.Concat(raw, @"\");
    }

    private static string[] BuildAnchoredPowerShellModulePrefixes()
    {
        string winDir = BuildAnchoredDirectoryPrefix(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            @"C:\Windows\");
        string pf64 = BuildAnchoredDirectoryPrefix(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            @"C:\Program Files\");
        string pf86 = BuildAnchoredDirectoryPrefix(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            @"C:\Program Files (x86)\");

        return
        [
            string.Concat(winDir, @"System32\WindowsPowerShell\v1.0\Modules\"),
            string.Concat(winDir, @"SysWOW64\WindowsPowerShell\v1.0\Modules\"),
            string.Concat(pf64, @"WindowsPowerShell\Modules\"),
            string.Concat(pf86, @"WindowsPowerShell\Modules\"),
            string.Concat(pf64, @"PowerShell\"),
            string.Concat(pf86, @"PowerShell\"),
        ];
    }

    private static bool TryNormalizeAnchoredLocalPath(string? rawPath, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return false;
        }

        string path = rawPath.Trim().Trim('"').Replace('/', '\\');
        while (path.StartsWith(@"\\?\", StringComparison.Ordinal)
            || path.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            path = path[4..];
        }

        if (path.Length < 4
            || !char.IsAsciiLetter(path[0])
            || path[1] != ':'
            || path[2] != '\\'
            || HasNameEndingInDotOrSpace(path))
        {
            return false;
        }

        // Reject dot-dot traversal segments so "C:\Windows\System32\..\..\Temp\evil.dll"
        // can never match an anchored OS directory check.
        if (path.Contains(@"\..\", StringComparison.Ordinal)
            || path.EndsWith(@"\..", StringComparison.Ordinal)
            || path.Contains(@"\.\", StringComparison.Ordinal))
        {
            try
            {
                path = Path.GetFullPath(path);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                return false;
            }
        }

        normalized = path;
        return true;
    }

    internal static bool IsUnderAnchoredWindowsSystemDirectory(string? rawPath)
    {
        if (!TryNormalizeAnchoredLocalPath(rawPath, out string path))
        {
            return false;
        }

        return path.StartsWith(s_anchoredSystem32Prefix, StringComparison.OrdinalIgnoreCase)
            || path.StartsWith(s_anchoredSysWow64Prefix, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsUnderAnchoredOsModuleDirectory(string? rawPath)
    {
        if (!TryNormalizeAnchoredLocalPath(rawPath, out string path))
        {
            return false;
        }

        return path.StartsWith(s_anchoredSystem32Prefix, StringComparison.OrdinalIgnoreCase)
            || path.StartsWith(s_anchoredSysWow64Prefix, StringComparison.OrdinalIgnoreCase)
            || path.StartsWith(s_anchoredWinSxSPrefix, StringComparison.OrdinalIgnoreCase);
    }

    private static readonly string[] s_foreignVmPipePrefixes =
    [
        @"\Device\NamedPipe\VBox",
        @"\Device\NamedPipe\Sbie",
        @"\Device\NamedPipe\Sandboxie",
    ];

    private static readonly string[] s_foreignVmDriverFileSuffixes =
    [
        @"\VBoxMouse.sys",
        @"\VBoxGuest.sys",
        @"\VBoxSF.sys",
        @"\VBoxVideo.sys",
        @"\VBoxWddm.sys",
        @"\VBoxNetLwf.sys",
        @"\vmhgfs.sys",
        @"\vmmouse.sys",
        @"\vmci.sys",
        @"\SbieDrv.sys",
        @"\prl_fs.sys",
        @"\prl_mouse.sys",
    ];

    private static readonly string[] s_foreignVmRegistryMarkers =
    [
        "VBoxGuest",
        "VBoxService",
        "VBoxSF",
        "VBoxMouse",
        "VMware Tools",
        "SbieDrv",
        "SbieSvc",
        @"ACPI\DSDT\VBOX__",
        @"ACPI\FADT\VBOX__",
        @"ACPI\RSDT\VBOX__",
    ];

    private static readonly string[] s_wmiAntiVmQueryMarkers =
    [
        "MSAcpi_ThermalZoneTemperature",
        "Win32_Fan",
        "Win32_BIOS",
        "Win32_ComputerSystem",
    ];

    private static readonly string[] s_reconCommandMarkers =
    [
        "qwinsta",
        "query session",
        "wmic bios",
        "wmic computersystem",
    ];

    private readonly AtomicPidBitmap _trackedPidBitmap = new();
    private readonly AutoResetEvent _correlatorWakeEvent = new(initialState: false);
    private readonly SemaphoreSlim _streamWakeup = new(0, 1);
    private readonly SemaphoreSlim _urgentStreamWakeup = new(0, 1);
    private readonly Lock _cpuSamplerLock = new();
    private readonly Lock _imageSigWorkerLock = new();
    private readonly HashSet<ulong> _enqueuedImageSigKeys = [];

    // Programs that the agent knew before the event about their start. They are checked a second time when it arrives,
    // because a program that hides in another one replaces the image only after creating it.
    private readonly HashSet<ulong> _keysKnownBeforeStart = [];
    private GuestImageSignatureWorker? _imageSignatureWorker;
    private int _imageSigSubscribed;

    private readonly RingDeque<TelemetryApiEvent> _apiEvents = new(MaxEventsPerCategory);
    private readonly RingDeque<TelemetrySecuritySignal> _securitySignals = new(MaxSecuritySignalQueueEntries);
    private readonly Queue<TelemetryHealthMetric> _healthMetrics = new();
    private readonly Queue<TelemetryMemoryArtifactChunk> _pendingMemoryArtifactChunks = new();
    private readonly RingDeque<TelemetryProcessCpuDelta> _pendingProcessCpuDeltas = new(MaxPendingProcessCpuDeltas);
    private readonly Dictionary<ulong, CpuTimeSample> _lastCpuSamples = [];
    private readonly Dictionary<SignalDedupeKey, List<HookSignalOrigin>> _hookSignalDedupe = [];

    // Correlator-owned single-threaded join & reverse-monitoring tables (never touched from ETW callbacks).
    private readonly Dictionary<int, PendingSysProcCommandLine> _pendingSysProcCommandLines = [];
    private readonly Dictionary<int, PendingProcessCmdJoin> _pendingProcessCmdJoins = [];
    private readonly HashSet<SignalDedupeKey> _emittedSignals = [];
    private readonly Dictionary<SignalCategoryKey, int> _categoryScores = [];
    private readonly ConcurrentDictionary<int, byte> _protectedInfraPids = new();
    private readonly HashSet<ModuleSigDedupeKey> _enqueuedModuleSigKeys = [];
    private readonly TwoGenerationCache<PipeAccessThrottleKey, long> _recentPipeAccessTicks = new(2048);
    private readonly TwoGenerationCache<ProcessAccessThrottleKey, long> _recentProcessAccessTicks = new(2048);
    private readonly Dictionary<(int ProcessId, string ScriptBlockId), PowerShellBlockAssembly> _pendingPowerShellBlocks = [];
    private readonly HashSet<ScriptBlobDedupeKey> _seenScriptBlobHashes = [];
    private readonly Dictionary<Guid, BitsJobAttribution> _bitsJobAttributions = [];

    private string _agentServiceName = SandvisorConstants.GuestAgentServiceName;
    private string _railTrackerPipeName = SandvisorConstants.GuestRailTrackerPipeName;
    private string? _agentDirectory;
    private string? _agentDirectoryTail;
    private string? _guestVpnDirectory;
    private string? _guestVpnDirectoryTail;
    private string? _winFspInstallDirectory;
    private string? _winFspInstallDirectoryTail;
    private string? _hookStagingDirectory;
    private string? _hookStagingDirectoryTail;

    private Thread? _correlatorThread;
    private int _correlatorStopRequested;
    private int _correlatorRunning;
    private int _correlatorWakePending;
    private int _urgentStreamPending;
    private int _osShutdownDyingGaspPending;
    private int _pendingStreamEventsCount;
    private int _pendingMemoryArtifactChunkCount;
    private long _pendingMemoryArtifactBytes;
    private int _apiHookingEnabled;
    private int _killSwitchActive;
    private int _bulkSheddingActive;
    private int _bulkSheddingToggleInProgress;
    private int _streamBackpressureCount;
    private long _signalSequence;
    private long _lastPolledSignalSequence;
    private long _hookRingDropped;
    private long _totalKernelNetworkEventsObserved;
    private long _bootProcessStartKeyPrefix;
    private long _bulkHighWaterSinceTimestamp;
    private long _bulkSheddingUntilTimestamp;
    private long _lastHealthQueryTimestamp;
    private long _lastCpuSampleTimestamp;
    private long _lastJoinPruneTimestamp;
    private long _lastWatchdogRecoveryTimestamp;
    private long _fileReadDroppedTotal;
    private long _fileMutationDroppedTotal;
    private long _registryDroppedTotal;
    private long _networkDroppedTotal;
    private long _apiDroppedTotal;
    private long _apiShedTotal;
    private long _signalDroppedTotal;
    private DropCounterWatermark _sentDropWatermark;
    private DropCounterWatermark _ackedDropWatermark;

    public event Action<bool>? KillSwitchChanged;

    public bool IsApiHookingEnabled => Volatile.Read(ref _apiHookingEnabled) != 0;

    public bool IsKillSwitchActive => Volatile.Read(ref _killSwitchActive) != 0;

    public bool IsBulkSheddingActive => Volatile.Read(ref _bulkSheddingActive) != 0;

    internal bool IsStreamBackpressured => Volatile.Read(ref _streamBackpressureCount) > 0;

    internal bool HasUrgentStreamEvents => Volatile.Read(ref _urgentStreamPending) != 0;

    internal bool HasPendingMemoryArtifactChunks => Volatile.Read(ref _pendingMemoryArtifactChunkCount) > 0;

    internal bool HasPendingImageSignatures => (_imageSignatureWorker?.PendingCompletedCount ?? 0) > 0;

    internal GuestImageSignatureWorker? ImageSignatureWorker => Volatile.Read(ref _imageSignatureWorker);

    internal bool IsCorrelatorActive => Volatile.Read(ref _correlatorRunning) != 0;

    internal long HookRingDroppedCount => Volatile.Read(ref _hookRingDropped);

    internal long TotalKernelNetworkEventsObserved => Interlocked.Read(ref _totalKernelNetworkEventsObserved);

    private static readonly string s_windowsSystemAppsPrefix = BuildWindowsSubdirPrefix("SystemApps");
    private static readonly string s_windowsImmersiveControlPanelPrefix =
        BuildWindowsSubdirPrefix("ImmersiveControlPanel");
    private static readonly string s_programFilesWindowsAppsMicrosoftPrefix =
        BuildProgramFilesWindowsAppsMicrosoftPrefix();

    private static string BuildWindowsSubdirPrefix(string relativeSubdir)
    {
        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(winDir))
        {
            winDir = @"C:\Windows";
        }

        return Path.Combine(winDir.TrimEnd('\\'), relativeSubdir) + @"\";
    }

    private static string BuildProgramFilesWindowsAppsMicrosoftPrefix()
    {
        string pfDir = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (string.IsNullOrWhiteSpace(pfDir))
        {
            pfDir = @"C:\Program Files";
        }

        return Path.Combine(pfDir.TrimEnd('\\'), "WindowsApps", "Microsoft.");
    }

    /// <summary>
    /// Clears pre-claim warm-standby telemetry queues and signals so background OS activity from
    /// standby pre-boot never leaks into a newly claimed sandbox session.
    /// </summary>
    public void ResetBufferedTelemetryForNewSession()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        lock (_stateLock)
        {
            _fileEvents.Clear();
            _fileReadEvents.Clear();
            _registryEvents.Clear();
            _networkEvents.Clear();
            _apiEvents.Clear();
            _structuredEtwEvents.Clear();
            _scriptBlobs.Clear();
            _securitySignals.Clear();
            _healthMetrics.Clear();
            _pendingMemoryArtifactChunks.Clear();
            _pendingProcessCpuDeltas.Clear();
            _recentFileWriteTicks.Clear();
            _hookSignalDedupe.Clear();
            _emittedSignals.Clear();
            _categoryScores.Clear();
            _untrackedStartedServices.Clear();
            _untrackedStartedTasks.Clear();
            _enqueuedImageSigKeys.Clear();
            _keysKnownBeforeStart.Clear();
            _enqueuedModuleSigKeys.Clear();
            // Defer clearing the 5 Correlator-thread-owned dictionaries/caches to the Correlator loop
            // via generation counter so concurrent reset calls never race with Correlator reads/iteration.
            Interlocked.Increment(ref _correlatorResetGeneration);
            _lastPolledSignalSequence = _signalSequence;
            _fileReadDroppedTotal = 0L;
            _fileMutationDroppedTotal = 0L;
            _registryDroppedTotal = 0L;
            _networkDroppedTotal = 0L;
            _apiDroppedTotal = 0L;
            _apiShedTotal = 0L;
            _signalDroppedTotal = 0L;
            _sentDropWatermark = default;
            _ackedDropWatermark = default;
            Volatile.Write(ref _pendingStreamEventsCount, 0);
            Volatile.Write(ref _urgentStreamPending, 0);
            Volatile.Write(ref _osShutdownDyingGaspPending, 0);
            Volatile.Write(ref _pendingMemoryArtifactChunkCount, 0);
            Volatile.Write(ref _pendingMemoryArtifactBytes, 0L);
            Interlocked.Exchange(ref _totalKernelNetworkEventsObserved, 0L);

            if (_trackedPids.Count == 0 && _processesByInstanceKey.Count > 0)
            {
                _processesByInstanceKey.Clear();
                _activeInstanceKeyByPid.Clear();
                _activeStartKeyByPid.Clear();
                _cachedSortedProcesses = [];
                _processesDirty = true;
                _processRevision++;
            }
        }

        lock (_cpuSamplerLock)
        {
            _lastCpuSamples.Clear();
        }

        ForgetAgentOpens();
        Volatile.Read(ref _imageSignatureWorker)?.ResetForNewSession();
    }

    private bool IsImmutableWindowsShellAppProcess(int pid)
    {
        string? imagePath = TryQueryLiveProcessImagePath(pid);
        if (string.IsNullOrWhiteSpace(imagePath))
        {
            return false;
        }

        string normalized = imagePath.Trim();
        if (normalized.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            normalized = normalized[4..];
        }

        return normalized.StartsWith(s_windowsSystemAppsPrefix, StringComparison.OrdinalIgnoreCase)
            || normalized.StartsWith(s_windowsImmersiveControlPanelPrefix, StringComparison.OrdinalIgnoreCase);
    }

    private bool IsImmutableMicrosoftWindowsAppProcess(int pid)
    {
        string? imagePath = TryQueryLiveProcessImagePath(pid);
        if (string.IsNullOrWhiteSpace(imagePath))
        {
            return false;
        }

        string normalized = imagePath.Trim();
        if (normalized.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            normalized = normalized[4..];
        }

        return normalized.StartsWith(s_programFilesWindowsAppsMicrosoftPrefix, StringComparison.OrdinalIgnoreCase);
    }

    public void ConfigureReverseMonitoringIdentity(
        string? serviceName,
        string? railTrackerPipeName,
        string? agentDirectory,
        string? guestVpnDirectory = null,
        string? winFspInstallDirectory = null)
    {
        if (!string.IsNullOrWhiteSpace(serviceName))
        {
            Volatile.Write(ref _agentServiceName, serviceName.Trim());
        }

        if (!string.IsNullOrWhiteSpace(railTrackerPipeName))
        {
            Volatile.Write(ref _railTrackerPipeName, railTrackerPipeName.Trim());
        }

        if (!string.IsNullOrWhiteSpace(agentDirectory))
        {
            SetAgentDirectory(agentDirectory);
        }

        if (!string.IsNullOrWhiteSpace(guestVpnDirectory))
        {
            SetMonitoredDirectory(guestVpnDirectory, ref _guestVpnDirectory, ref _guestVpnDirectoryTail);
        }

        if (!string.IsNullOrWhiteSpace(winFspInstallDirectory))
        {
            SetMonitoredDirectory(winFspInstallDirectory, ref _winFspInstallDirectory, ref _winFspInstallDirectoryTail);
        }
    }

    public void SetHookStagingDirectory(string? hookStagingDirectory)
    {
        if (!string.IsNullOrWhiteSpace(hookStagingDirectory))
        {
            SetMonitoredDirectory(hookStagingDirectory, ref _hookStagingDirectory, ref _hookStagingDirectoryTail);
        }
    }

    private bool IsUnderHookStagingDirectory(string normalizedPath)
    {
        string? hookDir = Volatile.Read(ref _hookStagingDirectory);
        if (string.IsNullOrEmpty(hookDir) || normalizedPath.Length < hookDir.Length)
        {
            return false;
        }

        if (!normalizedPath.StartsWith(hookDir, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return normalizedPath.Length == hookDir.Length || normalizedPath[hookDir.Length] == '\\';
    }

    private void SetAgentDirectory(string rawDirectory)
    {
        SetMonitoredDirectory(rawDirectory, ref _agentDirectory, ref _agentDirectoryTail);
        EnsureImageSignatureSubscription();
    }

    private void EnsureImageSignatureSubscription()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _imageSigSubscribed, 1, 0) == 0)
        {
            TrackedProcessPromoted += OnTrackedProcessPromotedForImageSignature;
        }
    }

    private GuestImageSignatureWorker? GetOrCreateImageSignatureWorker()
    {
        if (Volatile.Read(ref _disposed) != 0 || !IsTelemetryEnabled || Volatile.Read(ref _stoppingEtw) != 0)
        {
            return null;
        }

        GuestImageSignatureWorker? existing = Volatile.Read(ref _imageSignatureWorker);
        if (existing is not null)
        {
            return existing;
        }

        lock (_imageSigWorkerLock)
        {
            if (Volatile.Read(ref _disposed) != 0 || !IsTelemetryEnabled || Volatile.Read(ref _stoppingEtw) != 0)
            {
                return null;
            }

            existing = _imageSignatureWorker;
            if (existing is not null)
            {
                return existing;
            }

            var created = new GuestImageSignatureWorker(SignalStreamWakeup);
            Volatile.Write(ref _imageSignatureWorker, created);
            return created;
        }
    }

    private void OnTrackedProcessPromotedForImageSignature(int processId, ulong processStartKey)
    {
        if (Volatile.Read(ref _disposed) != 0 || !IsTelemetryEnabled || processId <= 4)
        {
            return;
        }

        string? imagePath = null;
        DateTimeOffset startedAtUtc = DateTimeOffset.UtcNow;
        ulong effectiveStartKey = processStartKey;

        lock (_stateLock)
        {
            ulong instanceKey = processStartKey != 0ul
                ? processStartKey
                : (_activeInstanceKeyByPid.TryGetValue(processId, out ulong activeKey)
                    ? activeKey
                    : GetSyntheticInstanceKey(processId));

            if (!_processesByInstanceKey.TryGetValue(instanceKey, out TelemetryProcessRecord? rec))
            {
                return;
            }

            if (string.IsNullOrWhiteSpace(rec.ImagePath))
            {
                return;
            }

            if (_enqueuedImageSigKeys.Count >= MaxTrackedProcesses * 2)
            {
                _enqueuedImageSigKeys.Clear();
            }

            if (!_enqueuedImageSigKeys.Add(instanceKey))
            {
                return;
            }

            if (effectiveStartKey == 0ul && rec.ProcessStartKey != 0ul)
            {
                effectiveStartKey = rec.ProcessStartKey;
            }

            imagePath = rec.ImagePath;
            startedAtUtc = rec.StartedAtUtc;
        }

        if (!string.IsNullOrWhiteSpace(imagePath))
        {
            _ = GetOrCreateImageSignatureWorker()?.Enqueue(processId, effectiveStartKey, imagePath, startedAtUtc);
        }
    }

    internal void EnqueueImageSignatureInspectionForTesting(
        int processId,
        ulong processStartKey,
        string imagePath,
        DateTimeOffset startedAtUtc)
    {
        _ = GetOrCreateImageSignatureWorker()?.Enqueue(processId, processStartKey, imagePath, startedAtUtc);
    }

    private void SetMonitoredDirectory(string rawDirectory, ref string? targetDir, ref string? targetTail)
    {
        string normalized = NormalizeWatchPath(rawDirectory).TrimEnd('\\');
        if (normalized.Length <= 3)
        {
            return;
        }

        string? tail = normalized.Length > 2 && normalized[1] == ':'
            ? normalized[2..]
            : normalized;
        Volatile.Write(ref targetTail, string.IsNullOrEmpty(tail) ? null : tail);
        Volatile.Write(ref targetDir, normalized);
    }

    private static bool MayMatchMonitoredDirectoryTail(
        ReadOnlySpan<char> rawSpan,
        string? configuredDir,
        string? dirTail)
    {
        if (string.IsNullOrEmpty(configuredDir))
        {
            return false;
        }

        return string.IsNullOrEmpty(dirTail)
            || rawSpan.Contains(dirTail.AsSpan(), StringComparison.OrdinalIgnoreCase);
    }

    public void SetProtectedInfraPid(int pid)
    {
        if (pid <= 4 || pid == _currentProcessId || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _protectedInfraPids[pid] = 0;
    }

    public void ClearProtectedInfraPid(int pid)
    {
        if (pid <= 0)
        {
            return;
        }

        _ = _protectedInfraPids.TryRemove(pid, out _);
    }

    internal bool IsProtectedInfraPid(int pid) =>
        pid == _currentProcessId || (pid > 4 && _protectedInfraPids.ContainsKey(pid));

    public void SetApiHookingEnabled(bool enabled)
    {
        Volatile.Write(ref _apiHookingEnabled, enabled ? 1 : 0);
    }

    public void ApplyStreamControlUpdate(bool telemetryEnabled, bool apiHookingEnabled, bool killSwitchActive)
    {
        SetTelemetryEnabled(telemetryEnabled);
        SetApiHookingEnabled(apiHookingEnabled);

        int nextKillSwitch = killSwitchActive ? 1 : 0;
        int prevKillSwitch = Interlocked.Exchange(ref _killSwitchActive, nextKillSwitch);
        if (prevKillSwitch != nextKillSwitch)
        {
            KillSwitchChanged?.Invoke(killSwitchActive);
        }
    }

    public void ApplyStreamAckFlags(bool killSwitchActive)
    {
        if (!killSwitchActive)
        {
            return;
        }

        if (Interlocked.Exchange(ref _killSwitchActive, 1) == 0)
        {
            KillSwitchChanged?.Invoke(true);
        }
    }

    public void RecordHookRingDropped(long droppedDelta)
    {
        if (droppedDelta > 0)
        {
            _ = Interlocked.Add(ref _hookRingDropped, droppedDelta);
        }
    }

    internal void AdjustStreamBackpressureCount(int delta)
    {
        while (true)
        {
            int current = Volatile.Read(ref _streamBackpressureCount);
            int next = Math.Max(0, current + delta);
            if (Interlocked.CompareExchange(ref _streamBackpressureCount, next, current) == current)
            {
                return;
            }
        }
    }

    internal void RollbackUnackedDropWatermark()
    {
        lock (_stateLock)
        {
            _sentDropWatermark = _ackedDropWatermark;
        }
    }

    private bool ShouldShedTier2Locked<T>(RingDeque<T> ring) =>
        IsStreamBackpressured || ((long)ring.Count * 100L >= (long)ring.MaxCapacity * Tier2HighWaterPercent);

    private bool HasPendingDropDeltaLocked() =>
        _fileReadDroppedTotal != _sentDropWatermark.FileReadDropped
        || _fileMutationDroppedTotal != _sentDropWatermark.FileMutationDropped
        || _registryDroppedTotal != _sentDropWatermark.RegistryDropped
        || _networkDroppedTotal != _sentDropWatermark.NetworkDropped
        || _apiDroppedTotal != _sentDropWatermark.ApiDropped
        || _signalDroppedTotal != _sentDropWatermark.SignalDropped
        || _apiShedTotal != _sentDropWatermark.ApiShed;

    private bool HasPendingCriticalDropDeltaLocked() =>
        _signalDroppedTotal != _sentDropWatermark.SignalDropped;

    private TelemetryCategoryDropDelta? TakePendingDropDeltaLocked(out DropCounterWatermark newSentWatermark)
    {
        long dFileRead = _fileReadDroppedTotal - _sentDropWatermark.FileReadDropped;
        long dFileMutation = _fileMutationDroppedTotal - _sentDropWatermark.FileMutationDropped;
        long dRegistry = _registryDroppedTotal - _sentDropWatermark.RegistryDropped;
        long dNetwork = _networkDroppedTotal - _sentDropWatermark.NetworkDropped;
        long dApi = _apiDroppedTotal - _sentDropWatermark.ApiDropped;
        long dSignal = _signalDroppedTotal - _sentDropWatermark.SignalDropped;
        long dApiShed = _apiShedTotal - _sentDropWatermark.ApiShed;

        if ((dFileRead | dFileMutation | dRegistry | dNetwork | dApi | dSignal | dApiShed) == 0L)
        {
            newSentWatermark = _sentDropWatermark;
            return null;
        }

        newSentWatermark = new DropCounterWatermark(
            _fileReadDroppedTotal,
            _fileMutationDroppedTotal,
            _registryDroppedTotal,
            _networkDroppedTotal,
            _apiDroppedTotal,
            _signalDroppedTotal,
            _apiShedTotal);
        _sentDropWatermark = newSentWatermark;

        return new TelemetryCategoryDropDelta(
            FileReadDropped: dFileRead,
            FileMutationDropped: dFileMutation,
            RegistryDropped: dRegistry,
            NetworkDropped: dNetwork,
            ApiDropped: dApi,
            SignalDropped: dSignal,
            ApiShed: dApiShed);
    }

    private List<TelemetryProcessCpuDelta>? DrainPendingProcessCpuDeltasLocked()
    {
        if (_pendingProcessCpuDeltas.Count == 0)
        {
            return null;
        }

        int count = Math.Min(_pendingProcessCpuDeltas.Count, TelemetryStreamProtocol.MaxProcessesPerBatch);
        var deltas = new List<TelemetryProcessCpuDelta>(count);
        for (int i = 0; i < count; i++)
        {
            deltas.Add(_pendingProcessCpuDeltas.Dequeue());
        }

        return deltas;
    }

    public void RecordApiEvent(TelemetryApiEvent apiEvent)
    {
        ArgumentNullException.ThrowIfNull(apiEvent);

        if (!IsTelemetryEnabled || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        if (apiEvent.ProcessId > 0 && IsExcludedProcessId(apiEvent.ProcessId))
        {
            return;
        }

        bool mayDecline = ApiEventShedPolicy.MayDecline(apiEvent, _apiShedProcesses);
        int pending = 0;
        lock (_stateLock)
        {
            // Pre-sequence Tier 2 admission shedding: reject ApiEvents that no host consumer needs strictly
            // BEFORE assigning a global _sequence number so shedding never creates sequence gaps.
            if (mayDecline && ShouldShedTier2Locked(_apiEvents) && !_processListings.Takes(apiEvent, Environment.TickCount64))
            {
                _apiShedTotal++;
                return;
            }

            long seq = ++_sequence;
            TelemetryApiEvent sequenced = apiEvent with { Sequence = seq };
            bool evicted = _apiEvents.EnqueueEvicting(sequenced);
            if (evicted)
            {
                _apiDroppedTotal++;
            }
            else
            {
                pending = Interlocked.Increment(ref _pendingStreamEventsCount);
            }
        }

        if (pending >= StreamFlushBatchSizeThreshold)
        {
            SignalBulkStreamWakeup();
        }
    }

    public void RecordSecuritySignal(TelemetrySecuritySignal signal, bool isUrgent = false) =>
        RecordSecuritySignal(signal, isUrgent, origin: default);

    internal void RecordSecuritySignal(TelemetrySecuritySignal signal, bool isUrgent, HookSignalOrigin origin)
    {
        ArgumentNullException.ThrowIfNull(signal);

        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        bool triggerUrgent = isUrgent || signal.Severity == TelemetrySignalSeverity.Critical;
        (uint originKind, origin) = SortOrigin(signal.ProcessId, origin);

        lock (_stateLock)
        {
            // Deduplicate repetitive per-process hook signals (e.g., tight anti-VM/unhook loops or
            // third-party security hooks) so a single noisy signal never floods the signal cap or
            // evicts distinct signals from GetSummary()'s top-100.
            if (signal.Source == TelemetrySource.UserApiHook
                && !string.IsNullOrWhiteSpace(signal.SignalCode))
            {
                ulong instanceKey = signal.ProcessStartKey != 0
                    ? signal.ProcessStartKey
                    : (signal.ProcessId > 0 ? GetSyntheticInstanceKey(signal.ProcessId) : 0ul);
                if (instanceKey != 0)
                {
                    if (_hookSignalDedupe.Count >= MaxSignalDedupeEntries)
                    {
                        _hookSignalDedupe.Clear();
                    }

                    ref List<HookSignalOrigin>? origins = ref CollectionsMarshal.GetValueRefOrAddDefault(
                        _hookSignalDedupe, new SignalDedupeKey(instanceKey, signal.SignalCode, originKind), out _);
                    origins ??= [];
                    if (origins.Count >= MaxSignalOriginsPerKind || origins.Contains(origin))
                    {
                        return;
                    }

                    origins.Add(origin);
                }
            }

            // Tier 0: SecuritySignals are NEVER pre-sequence shed; track only hard-cap eviction.
            long sigSeq = ++_signalSequence;
            TelemetrySecuritySignal sequenced = signal with { Sequence = sigSeq };
            if (_securitySignals.EnqueueEvicting(sequenced))
            {
                _signalDroppedTotal++;
            }
        }

        if (triggerUrgent)
        {
            Volatile.Write(ref _urgentStreamPending, 1);
            SignalStreamWakeup();
        }
    }

    /// <summary>
    /// Sorts the origins of a signal by what the host can explain as harmless. Each kind has places of its own, so
    /// however many processes a browser starts, it cannot use up the place of a call that changes another program.
    /// For the copies of itself that a program starts, only the calling code counts. Otherwise the first few would
    /// use up all places, and a library that was loaded into the browser could hollow the next one unseen.
    /// </summary>
    private (uint Kind, HookSignalOrigin Place) SortOrigin(int processId, HookSignalOrigin origin)
    {
        const uint OtherTarget = 0x100u;
        const uint OwnCopy = 0x200u;
        if (origin == default)
        {
            return (0u, origin);
        }

        uint callerTier = Math.Min(origin.CallerTier, (uint)SvCallerTrustTier.UnbackedExec);
        return origin.TargetPid > 0 && IsStartedCopy(processId, origin.TargetPid)
            ? (callerTier | OwnCopy, origin with { TargetPid = 0 })
            : (callerTier | OtherTarget, origin);
    }

    public void RecordHealthMetric(TelemetryHealthMetric metric)
    {
        ArgumentNullException.ThrowIfNull(metric);

        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        NoteLostKernelEvents(metric);
        lock (_stateLock)
        {
            _healthMetrics.Enqueue(metric);
            while (_healthMetrics.Count > MaxHealthMetricQueueEntries)
            {
                _ = _healthMetrics.Dequeue();
            }
        }
    }

    internal void EnqueueMemoryArtifact(
        string artifactId,
        int processId,
        ulong processStartKey,
        string? processName,
        ulong baseAddress,
        uint reason,
        string sha256Hex,
        byte[] artifactBytes,
        DateTimeOffset timestampUtc)
    {
        if (Volatile.Read(ref _disposed) != 0
            || !IsTelemetryEnabled
            || string.IsNullOrWhiteSpace(artifactId)
            || string.IsNullOrWhiteSpace(sha256Hex)
            || artifactBytes is null
            || artifactBytes.Length <= 0
            || artifactBytes.Length > TelemetryStreamProtocol.MaxMemoryArtifactTotalBytes)
        {
            return;
        }

        int totalLen = artifactBytes.Length;
        int chunkSize = TelemetryStreamProtocol.MaxMemoryArtifactChunkBytes;
        int chunkCount = (totalLen + chunkSize - 1) / chunkSize;

        bool queued = false;
        lock (_stateLock)
        {
            if (_pendingMemoryArtifactChunks.Count + chunkCount <= MaxPendingMemoryArtifactChunks
                && _pendingMemoryArtifactBytes + totalLen <= MaxPendingMemoryArtifactBytes)
            {
                for (int offset = 0; offset < totalLen; offset += chunkSize)
                {
                    int len = Math.Min(chunkSize, totalLen - offset);
                    byte[] slice = new byte[len];
                    Buffer.BlockCopy(artifactBytes, offset, slice, 0, len);
                    _pendingMemoryArtifactChunks.Enqueue(new TelemetryMemoryArtifactChunk(
                        ArtifactId: artifactId,
                        ProcessId: processId,
                        ProcessStartKey: processStartKey,
                        BaseAddress: baseAddress,
                        Reason: reason,
                        Sha256Hex: sha256Hex,
                        TotalLength: totalLen,
                        ChunkOffset: offset,
                        ChunkBytes: slice,
                        ProcessName: processName,
                        TimestampUtc: timestampUtc));
                }

                _pendingMemoryArtifactBytes += totalLen;
                Volatile.Write(ref _pendingMemoryArtifactChunkCount, _pendingMemoryArtifactChunks.Count);
                queued = true;
            }
        }

        if (queued)
        {
            SignalBulkStreamWakeup();
        }
    }

    internal bool TryDequeueMemoryArtifactChunk(out TelemetryMemoryArtifactChunk? chunk)
    {
        lock (_stateLock)
        {
            if (_pendingMemoryArtifactChunks.TryDequeue(out TelemetryMemoryArtifactChunk? next))
            {
                _pendingMemoryArtifactBytes = Math.Max(0L, _pendingMemoryArtifactBytes - next.ChunkBytes.Length);
                Volatile.Write(ref _pendingMemoryArtifactChunkCount, _pendingMemoryArtifactChunks.Count);
                chunk = next;
                return true;
            }

            Volatile.Write(ref _pendingMemoryArtifactChunkCount, 0);
            chunk = null;
            return false;
        }
    }

    public void RequestOsShutdownDyingGasp()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        FlushHeldAgentOpens();
        Volatile.Write(ref _osShutdownDyingGaspPending, 1);
        Volatile.Write(ref _urgentStreamPending, 1);
        SignalStreamWakeup();
    }

    internal async Task WaitForStreamDataAsync(
        TimeSpan timeout,
        bool criticalOnly,
        CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _urgentStreamPending) != 0
            || Volatile.Read(ref _osShutdownDyingGaspPending) != 0)
        {
            return;
        }

        if (!criticalOnly
            && (Volatile.Read(ref _pendingStreamEventsCount) >= StreamFlushBatchSizeThreshold
                || Volatile.Read(ref _pendingMemoryArtifactChunkCount) > 0
                || HasPendingImageSignatures))
        {
            return;
        }

        try
        {
            SemaphoreSlim gate = criticalOnly ? _urgentStreamWakeup : _streamWakeup;
            _ = await gate.WaitAsync(timeout, cancellationToken).ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            // Collector disposed during stream shutdown.
        }
    }

    internal bool TryBuildStreamBatch(
        long afterEventSequence,
        long afterSignalSequence,
        long? afterProcessRevision,
        bool criticalOnly,
        string? agentInstanceId,
        int maxEventsPerFrame,
        out GuestTelemetryBatch? batch,
        out TelemetryStreamBatchFlags flags,
        out long nextEventSequence,
        out long nextSignalSequence,
        out long? nextProcessRevision,
        out DropCounterWatermark nextDropWatermark)
    {
        batch = null;
        flags = TelemetryStreamBatchFlags.None;
        nextEventSequence = afterEventSequence;
        nextSignalSequence = afterSignalSequence;
        nextProcessRevision = afterProcessRevision;
        nextDropWatermark = default;

        int perCategoryCap = Math.Clamp(maxEventsPerFrame, 64, MaxDrainEventsPerCategory);
        ExtractPendingProcessIconsBestEffort();

        lock (_stateLock)
        {
            nextDropWatermark = _sentDropWatermark;
            EnsureSortedProcessesLocked();

            bool omitUnchangedProcesses = afterProcessRevision.HasValue
                && afterProcessRevision.Value == _processRevision;
            IReadOnlyList<TelemetryProcessRecord> processesToSend = omitUnchangedProcesses
                ? []
                : _cachedSortedProcesses;
            nextProcessRevision = _processRevision;

            List<TelemetrySecuritySignal>? signalsToSend = null;
            bool hasCriticalSignal = false;
            long highestSignalSeq = afterSignalSequence;
            if (_securitySignals.Count > 0)
            {
                int signalStart = _securitySignals.UpperBoundBySequence(afterSignalSequence, static s => s.Sequence);
                int availableSignals = _securitySignals.Count - signalStart;
                if (availableSignals > 0)
                {
                    int takeCount = Math.Min(availableSignals, TelemetryStreamProtocol.MaxSignalsPerBatch);
                    signalsToSend = new List<TelemetrySecuritySignal>(takeCount);
                    for (int i = 0; i < takeCount; i++)
                    {
                        TelemetrySecuritySignal sig = _securitySignals[signalStart + i];
                        signalsToSend.Add(sig);
                        if (sig.Sequence > highestSignalSeq)
                        {
                            highestSignalSeq = sig.Sequence;
                        }

                        if (sig.Severity == TelemetrySignalSeverity.Critical)
                        {
                            hasCriticalSignal = true;
                        }
                    }
                }
            }

            List<TelemetryHealthMetric>? healthToSend = null;
            if (!criticalOnly && _healthMetrics.Count > 0)
            {
                healthToSend = new List<TelemetryHealthMetric>(Math.Min(_healthMetrics.Count, TelemetryStreamProtocol.MaxHealthMetricsPerBatch));
                while (_healthMetrics.Count > 0 && healthToSend.Count < TelemetryStreamProtocol.MaxHealthMetricsPerBatch)
                {
                    healthToSend.Add(_healthMetrics.Dequeue());
                }
            }

            bool osShutdownDyingGasp = Volatile.Read(ref _osShutdownDyingGaspPending) != 0;

            if (criticalOnly)
            {
                // A reserved critical credit must not publish a later process launch ahead of its
                // queued file events. Keep the normal page's process snapshot pending.
                if (afterEventSequence < _sequence)
                {
                    processesToSend = [];
                    nextProcessRevision = afterProcessRevision;
                    if (!omitUnchangedProcesses)
                    {
                        HoldHookSuffix(ref signalsToSend, afterSignalSequence, ref highestSignalSeq);
                    }
                }

                bool hasCriticalContent = (signalsToSend is { Count: > 0 })
                    || processesToSend.Count > 0
                    || osShutdownDyingGasp
                    || HasPendingCriticalDropDeltaLocked();
                if (!hasCriticalContent)
                {
                    Volatile.Write(ref _urgentStreamPending, 0);
                    return false;
                }

                if (osShutdownDyingGasp)
                {
                    flags = TelemetryStreamBatchFlags.ContainsCriticalEvents
                        | TelemetryStreamBatchFlags.DyingGasp
                        | TelemetryStreamBatchFlags.OsShutdownPending;
                    Volatile.Write(ref _osShutdownDyingGaspPending, 0);
                    Volatile.Write(ref _urgentStreamPending, 0);
                }
                else if (hasCriticalSignal || Volatile.Read(ref _urgentStreamPending) != 0)
                {
                    flags = TelemetryStreamBatchFlags.ContainsCriticalEvents | TelemetryStreamBatchFlags.DyingGasp;
                    Volatile.Write(ref _urgentStreamPending, 0);
                }
                else
                {
                    flags = TelemetryStreamBatchFlags.ContainsCriticalEvents;
                }

                // Zero-lag in-band drop telemetry: piggyback CategoryDropDelta even on criticalOnly batches.
                TelemetryCategoryDropDelta? criticalDropDelta = TakePendingDropDeltaLocked(out nextDropWatermark);
                nextSignalSequence = highestSignalSeq;
                batch = new GuestTelemetryBatch(
                    LastSequence: afterEventSequence,
                    Processes: processesToSend,
                    Files: [],
                    Registry: [],
                    Network: [],
                    ProcessIconsBase64: null,
                    AgentInstanceId: string.IsNullOrWhiteSpace(agentInstanceId) ? null : agentInstanceId.Trim(),
                    ProcessRevision: nextProcessRevision,
                    ApiEvents: null,
                    SecuritySignals: signalsToSend,
                    HealthMetrics: null,
                    CategoryDropDelta: criticalDropDelta,
                    ProcessCpuDeltas: null);
                return true;
            }

            long pageWatermark = _sequence;
            pageWatermark = ComputeRegistryPageWatermarkLocked(afterEventSequence, perCategoryCap, pageWatermark);
            pageWatermark = ComputeCategoryPageWatermark(_networkEvents, static e => e.Sequence, afterEventSequence, perCategoryCap, pageWatermark);
            pageWatermark = ComputeCategoryPageWatermark(_apiEvents, static e => e.Sequence, afterEventSequence, perCategoryCap, pageWatermark);
            pageWatermark = ComputeCategoryPageWatermark(
                _structuredEtwEvents,
                static e => e.Sequence,
                afterEventSequence,
                Math.Min(perCategoryCap, TelemetryStreamProtocol.MaxStructuredEtwEventsPerBatch),
                pageWatermark);
            pageWatermark = ComputeScriptBlobPageWatermarkLocked(afterEventSequence, pageWatermark);

            List<TelemetryFileEvent> files = ReadFilePageLocked(afterEventSequence, perCategoryCap, ref pageWatermark);
            List<TelemetryRegistryEvent> registry = SliceRingRange(_registryEvents, static e => e.Sequence, afterEventSequence, pageWatermark);
            List<TelemetryNetworkEvent> network = SliceRingRange(_networkEvents, static e => e.Sequence, afterEventSequence, pageWatermark);
            List<TelemetryApiEvent>? apiEvents = SliceRingRangeOrNull(_apiEvents, static e => e.Sequence, afterEventSequence, pageWatermark);
            List<TelemetryStructuredEtwEvent>? structuredEtwEvents = SliceRingRangeOrNull(_structuredEtwEvents, static e => e.Sequence, afterEventSequence, pageWatermark);
            List<TelemetryScriptBlobEvent>? scriptBlobs = SliceRingRangeOrNull(_scriptBlobs, static e => e.Sequence, afterEventSequence, pageWatermark);

            nextProcessRevision = LimitProcessPageLocked(
                pageWatermark,
                files,
                registry,
                network,
                apiEvents,
                structuredEtwEvents,
                scriptBlobs,
                ref processesToSend);
            if (!nextProcessRevision.HasValue)
            {
                HoldHookSuffix(ref signalsToSend, afterSignalSequence, ref highestSignalSeq);
            }

            List<TelemetryProcessCpuDelta>? cpuDeltas = DrainPendingProcessCpuDeltasLocked();
            Dictionary<string, string>? iconsToSend = CollectUnsentIconsLocked();
            bool hasPendingDrops = HasPendingDropDeltaLocked();

            // Compute DyingGasp state BEFORE draining Tag 7 so image signatures and PKCS#7 blobs
            // are strictly excluded from BOTH criticalOnly AND !criticalOnly DyingGasp frames.
            bool isDyingGasp = osShutdownDyingGasp
                || hasCriticalSignal
                || Volatile.Read(ref _urgentStreamPending) != 0;

            List<GuestProcessImageSignatureEvent>? imageSignaturesToSend = null;
            if (!isDyingGasp)
            {
                GuestImageSignatureWorker? sigWorker = Volatile.Read(ref _imageSignatureWorker);
                if (sigWorker is { PendingCompletedCount: > 0 })
                {
                    imageSignaturesToSend = sigWorker.DrainCompletedBatch(
                        TelemetryStreamProtocol.MaxImageSignaturesPerBatch,
                        TelemetryStreamProtocol.MaxImageSignatureCertBytesPerBatch);
                }
            }

            bool hasAnyPayload = processesToSend.Count > 0
                || files.Count > 0
                || registry.Count > 0
                || network.Count > 0
                || (apiEvents is { Count: > 0 })
                || (structuredEtwEvents is { Count: > 0 })
                || (scriptBlobs is { Count: > 0 })
                || (signalsToSend is { Count: > 0 })
                || (healthToSend is { Count: > 0 })
                || (iconsToSend is { Count: > 0 })
                || (cpuDeltas is { Count: > 0 })
                || (imageSignaturesToSend is { Count: > 0 })
                || hasPendingDrops
                || osShutdownDyingGasp;

            if (!hasAnyPayload)
            {
                if (pageWatermark == _sequence)
                {
                    Volatile.Write(ref _pendingStreamEventsCount, 0);
                }

                return false;
            }

            if (osShutdownDyingGasp)
            {
                flags = TelemetryStreamBatchFlags.ContainsCriticalEvents
                    | TelemetryStreamBatchFlags.DyingGasp
                    | TelemetryStreamBatchFlags.OsShutdownPending;
                Volatile.Write(ref _osShutdownDyingGaspPending, 0);
                Volatile.Write(ref _urgentStreamPending, 0);
            }
            else if (isDyingGasp)
            {
                flags = TelemetryStreamBatchFlags.ContainsCriticalEvents | TelemetryStreamBatchFlags.DyingGasp;
                Volatile.Write(ref _urgentStreamPending, 0);
            }
            else if (processesToSend.Count > 0 || (signalsToSend is { Count: > 0 }))
            {
                flags = TelemetryStreamBatchFlags.ContainsCriticalEvents;
            }

            if (pageWatermark == _sequence)
            {
                Volatile.Write(ref _pendingStreamEventsCount, 0);
            }
            else
            {
                int drainedEventCount = files.Count
                    + registry.Count
                    + network.Count
                    + (apiEvents?.Count ?? 0)
                    + (structuredEtwEvents?.Count ?? 0)
                    + (scriptBlobs?.Count ?? 0);
                int remainingPending = Interlocked.Add(ref _pendingStreamEventsCount, -drainedEventCount);
                if (remainingPending < 0)
                {
                    Volatile.Write(ref _pendingStreamEventsCount, 0);
                }
            }

            TelemetryCategoryDropDelta? dropDelta = TakePendingDropDeltaLocked(out nextDropWatermark);
            nextEventSequence = pageWatermark;
            nextSignalSequence = highestSignalSeq;
            batch = new GuestTelemetryBatch(
                LastSequence: pageWatermark,
                Processes: processesToSend,
                Files: files,
                Registry: registry,
                Network: network,
                ProcessIconsBase64: iconsToSend,
                AgentInstanceId: string.IsNullOrWhiteSpace(agentInstanceId) ? null : agentInstanceId.Trim(),
                ProcessRevision: nextProcessRevision,
                ApiEvents: apiEvents,
                SecuritySignals: signalsToSend,
                HealthMetrics: healthToSend,
                CategoryDropDelta: dropDelta,
                ProcessCpuDeltas: cpuDeltas,
                ProcessImageSignatures: imageSignaturesToSend,
                StructuredEtwEvents: structuredEtwEvents,
                ScriptBlobs: scriptBlobs);
            return true;
        }
    }

    internal void AcknowledgeStreamEvents(
        long ackedEventSequence,
        long ackedSignalSequence,
        DropCounterWatermark? ackedDropWatermark = null)
    {
        lock (_stateLock)
        {
            if (ackedEventSequence > 0)
            {
                TrimRingUpToSequence(_fileEvents, static e => e.Sequence, ackedEventSequence);
                TrimRingUpToSequence(_fileReadEvents, static e => e.Sequence, ackedEventSequence);
                TrimRingUpToSequence(_registryEvents, static e => e.Sequence, ackedEventSequence);
                TrimRingUpToSequence(_networkEvents, static e => e.Sequence, ackedEventSequence);
                TrimRingUpToSequence(_apiEvents, static e => e.Sequence, ackedEventSequence);
                TrimRingUpToSequence(_structuredEtwEvents, static e => e.Sequence, ackedEventSequence);
                TrimRingUpToSequence(_scriptBlobs, static e => e.Sequence, ackedEventSequence);
            }

            if (ackedSignalSequence > 0)
            {
                TrimRingUpToSequence(_securitySignals, static s => s.Sequence, ackedSignalSequence);
            }

            if (ackedDropWatermark is DropCounterWatermark wm)
            {
                _ackedDropWatermark = new DropCounterWatermark(
                    FileReadDropped: Math.Min(_sentDropWatermark.FileReadDropped, Math.Max(_ackedDropWatermark.FileReadDropped, wm.FileReadDropped)),
                    FileMutationDropped: Math.Min(_sentDropWatermark.FileMutationDropped, Math.Max(_ackedDropWatermark.FileMutationDropped, wm.FileMutationDropped)),
                    RegistryDropped: Math.Min(_sentDropWatermark.RegistryDropped, Math.Max(_ackedDropWatermark.RegistryDropped, wm.RegistryDropped)),
                    NetworkDropped: Math.Min(_sentDropWatermark.NetworkDropped, Math.Max(_ackedDropWatermark.NetworkDropped, wm.NetworkDropped)),
                    ApiDropped: Math.Min(_sentDropWatermark.ApiDropped, Math.Max(_ackedDropWatermark.ApiDropped, wm.ApiDropped)),
                    SignalDropped: Math.Min(_sentDropWatermark.SignalDropped, Math.Max(_ackedDropWatermark.SignalDropped, wm.SignalDropped)),
                    ApiShed: Math.Min(_sentDropWatermark.ApiShed, Math.Max(_ackedDropWatermark.ApiShed, wm.ApiShed)));
            }
            else
            {
                _ackedDropWatermark = _sentDropWatermark;
            }
        }
    }

    private void WakeCorrelator()
    {
        if (Interlocked.Exchange(ref _correlatorWakePending, 1) == 0)
        {
            try
            {
                _ = _correlatorWakeEvent.Set();
            }
            catch (ObjectDisposedException)
            {
                // Collector already disposed.
            }
        }
    }

    internal void SignalStreamWakeup()
    {
        ReleaseWakeupSemaphore(_streamWakeup);
        ReleaseWakeupSemaphore(_urgentStreamWakeup);
    }

    private void SignalBulkStreamWakeup()
    {
        ReleaseWakeupSemaphore(_streamWakeup);
    }

    private static void ReleaseWakeupSemaphore(SemaphoreSlim semaphore)
    {
        try
        {
            _ = semaphore.Release();
        }
        catch (SemaphoreFullException)
        {
            // Already signaled.
        }
        catch (ObjectDisposedException)
        {
            // Collector already disposed.
        }
    }

    private void AddTrackedPid(int pid)
    {
        _trackedPidSet[pid] = 0;
        _trackedPidBitmap.Set(pid);
    }

    private void RemoveTrackedPid(int pid)
    {
        _ = _trackedPidSet.TryRemove(pid, out _);
        _trackedPidBitmap.Clear(pid);
    }

    private void StartCorrelatorThread()
    {
        EnsureImageSignatureSubscription();
        _ = GetOrCreateImageSignatureWorker();

        Volatile.Write(ref _correlatorStopRequested, 0);
        Volatile.Write(ref _correlatorRunning, 1);

        var thread = new Thread(RunCorrelatorLoop)
        {
            IsBackground = true,
            Name = "SysTraceCorrelator",
            Priority = ThreadPriority.AboveNormal,
        };
        _correlatorThread = thread;
        thread.Start();
    }

    private void StopCorrelatorThread()
    {
        Volatile.Write(ref _correlatorStopRequested, 1);
        WakeCorrelator();

        Thread? thread = _correlatorThread;
        bool correlatorJoined = true;
        if (thread is not null && thread.IsAlive && thread != Thread.CurrentThread)
        {
            correlatorJoined = thread.Join(TimeSpan.FromSeconds(3));
        }

        if (Interlocked.Exchange(ref _imageSigSubscribed, 0) != 0)
        {
            TrackedProcessPromoted -= OnTrackedProcessPromotedForImageSignature;
        }

        GuestImageSignatureWorker? workerToDispose;
        lock (_imageSigWorkerLock)
        {
            workerToDispose = _imageSignatureWorker;
            _imageSignatureWorker = null;
        }

        workerToDispose?.Dispose();

        if (!correlatorJoined)
        {
            return;
        }

        _correlatorThread = null;
        Volatile.Write(ref _correlatorRunning, 0);
        _pendingSysProcCommandLines.Clear();
        _pendingProcessCmdJoins.Clear();
    }

    private void RunCorrelatorLoop()
    {
        try
        {
            long now = Stopwatch.GetTimestamp();
            _lastHealthQueryTimestamp = now;
            _lastCpuSampleTimestamp = now;
            _lastJoinPruneTimestamp = now;

            while (Volatile.Read(ref _correlatorStopRequested) == 0
                && Volatile.Read(ref _disposed) == 0)
            {
                Volatile.Write(ref _correlatorWakePending, 0);

                int resetGen = Volatile.Read(ref _correlatorResetGeneration);
                if (resetGen != _correlatorObservedResetGeneration)
                {
                    _correlatorObservedResetGeneration = resetGen;
                    _recentPipeAccessTicks.Clear();
                    _recentProcessAccessTicks.Clear();
                    _pendingPowerShellBlocks.Clear();
                    _seenScriptBlobHashes.Clear();
                    _bitsJobAttributions.Clear();
                }

                bool processedAny = DrainAllRingsPrioritized();
                try
                {
                    RunCorrelatorPeriodicMaintenance();
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    // Never allow a transient maintenance error to terminate the dedicated Correlator thread.
                }

                if (!processedAny)
                {
                    if (_watchdogRing?.HasData == true
                        || _criticalRing?.HasData == true
                        || _sysProcRing?.HasData == true
                        || _bulkRing?.HasData == true)
                    {
                        continue;
                    }

                    if (Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _correlatorStopRequested) != 0)
                    {
                        break;
                    }

                    try
                    {
                        _ = _correlatorWakeEvent.WaitOne(150);
                    }
                    catch (ObjectDisposedException)
                    {
                        break;
                    }
                }
            }

            // Final best-effort drain on clean stop so buffered Critical/Watchdog events are not dropped.
            _ = DrainAllRingsPrioritized();
        }
        finally
        {
            Volatile.Write(ref _correlatorRunning, 0);
        }
    }

    private bool DrainAllRingsPrioritized()
    {
        bool any = false;

        // Strict priority: Watchdog > Critical > SysProc > Bulk.
        if (_watchdogRing is not null)
        {
            any |= DrainRingSlice(_watchdogRing, CorrelatorDrainSlicePerRing, isSysProc: false, isWatchdog: true);
        }

        if (_criticalRing is not null)
        {
            any |= DrainRingSlice(_criticalRing, CorrelatorDrainSlicePerRing, isSysProc: false, isWatchdog: false);
        }

        if (_sysProcRing is not null)
        {
            any |= DrainRingSlice(_sysProcRing, CorrelatorDrainSlicePerRing, isSysProc: true, isWatchdog: false);
        }

        if (_bulkRing is not null)
        {
            any |= DrainRingSlice(_bulkRing, CorrelatorDrainSlicePerRing, isSysProc: false, isWatchdog: false);
        }

        return any;
    }

    private bool DrainRingSlice(
        EtwUnmanagedRingBuffer ring,
        int maxRecords,
        bool isSysProc,
        bool isWatchdog)
    {
        int processed = 0;
        while (processed < maxRecords
            && Volatile.Read(ref _disposed) == 0
            && ring.TryPeek(out EtwRingRecordHeader header, out ReadOnlySpan<byte> payload, out int advanceBytes))
        {
            try
            {
                if (isWatchdog)
                {
                    HandleWatchdogEvent(in header, payload);
                }
                else if (isSysProc)
                {
                    HandleSysProcEvent(in header, payload);
                }
                else
                {
                    DispatchCorrelatedEtwRecord(in header, payload);
                }
            }
            catch (Exception)
            {
                // Isolate malformed ETW payloads so the Correlator thread never crashes.
            }
            finally
            {
                ring.Advance(advanceBytes);
            }

            processed++;
        }

        return processed > 0;
    }

    private void RunCorrelatorPeriodicMaintenance()
    {
        long now = Stopwatch.GetTimestamp();

        // 1. Prune exited tracked processes OUTSIDE _stateLock (eliminating OpenProcess under lock!).
        PruneExitedTrackedProcessesLockFree();

        // 2. Adaptive Bulk Shedding (>85% ring full for >2s -> disable Kernel-File 0x80 for 10s).
        EvaluateAdaptiveBulkShedding(now);

        // 3. Expire stale 2-second SysProc <-> Kernel-Process join entries, excluded infra PID TTLs,
        //    and incomplete multi-part PowerShell ScriptBlock reassembly buffers.
        if (Stopwatch.GetElapsedTime(_lastJoinPruneTimestamp) >= s_sysProcJoinWindow)
        {
            _lastJoinPruneTimestamp = now;
            PruneExpiredCommandLineJoins();
            PruneExpiredExcludedInfraPids();
            PruneExpiredPowerShellBlocks();
        }

        // 4. Periodic 2-second ControlTraceW(QUERY) health metrics.
        if (Stopwatch.GetElapsedTime(_lastHealthQueryTimestamp) >= s_healthQueryInterval)
        {
            _lastHealthQueryTimestamp = now;
            CollectSessionHealthMetrics();
        }

        // 5. Periodic 5-second GetProcessTimes CPU delta sampler over _aliveTrackedPids (OUTSIDE _stateLock).
        if (Stopwatch.GetElapsedTime(_lastCpuSampleTimestamp) >= s_cpuSampleInterval)
        {
            _lastCpuSampleTimestamp = now;
            _ = SampleTrackedProcessCpuDeltasLockFree();
        }
    }

    internal int SampleTrackedProcessCpuDeltasLockFree()
    {
        if (Volatile.Read(ref _disposed) != 0 || !IsTelemetryEnabled)
        {
            return 0;
        }

        List<(int Pid, ulong StartKey, ulong SampleKey)>? aliveSnapshot = null;
        lock (_stateLock)
        {
            if (_aliveTrackedPids.Count > 0)
            {
                int cap = Math.Min(_aliveTrackedPids.Count, MaxCpuSampledProcessesPerSweep);
                aliveSnapshot = new List<(int Pid, ulong StartKey, ulong SampleKey)>(cap);
                foreach (int pid in _aliveTrackedPids)
                {
                    if (pid <= 4 || IsExcludedProcessId(pid))
                    {
                        continue;
                    }

                    ulong startKey = _activeStartKeyByPid.TryGetValue(pid, out ulong activeKey)
                        ? activeKey
                        : 0ul;
                    ulong sampleKey = startKey != 0ul ? startKey : GetSyntheticInstanceKey(pid);
                    aliveSnapshot.Add((pid, startKey, sampleKey));
                    if (aliveSnapshot.Count >= MaxCpuSampledProcessesPerSweep)
                    {
                        break;
                    }
                }
            }
        }

        if (aliveSnapshot is null || aliveSnapshot.Count == 0)
        {
            lock (_cpuSamplerLock)
            {
                _lastCpuSamples.Clear();
            }

            return 0;
        }

        int processorCount = Math.Max(1, Environment.ProcessorCount);
        List<TelemetryProcessCpuDelta>? emitted = null;

        lock (_cpuSamplerLock)
        {
            HashSet<ulong>? seenKeys = _lastCpuSamples.Count > 0
                ? new HashSet<ulong>(aliveSnapshot.Count)
                : null;

            for (int i = 0; i < aliveSnapshot.Count; i++)
            {
                (int pid, ulong startKey, ulong sampleKey) = aliveSnapshot[i];
                seenKeys?.Add(sampleKey);

                if (!TryQueryProcessTimes(pid, out long creationFileTime, out long kernelTicks, out long userTicks))
                {
                    _ = _lastCpuSamples.Remove(sampleKey);
                    continue;
                }

                long nowStamp = Stopwatch.GetTimestamp();
                if (_lastCpuSamples.TryGetValue(sampleKey, out CpuTimeSample previous)
                    && previous.CreationFileTime == creationFileTime)
                {
                    TimeSpan elapsed = Stopwatch.GetElapsedTime(previous.SampleTimestamp, nowStamp);
                    long windowTicks = elapsed.Ticks;
                    long kernelDelta = kernelTicks - previous.KernelTicks;
                    long userDelta = userTicks - previous.UserTicks;
                    long totalDelta = kernelDelta + userDelta;

                    if (windowTicks > 0 && kernelDelta >= 0 && userDelta >= 0 && totalDelta > 0)
                    {
                        double cpuPercent = ((double)totalDelta / ((double)windowTicks * processorCount)) * 100.0;
                        if (double.IsFinite(cpuPercent) && cpuPercent > 0.0)
                        {
                            cpuPercent = Math.Clamp(cpuPercent, 0.0, 100.0);
                            int sampleWindowMs = (int)Math.Clamp(Math.Round(elapsed.TotalMilliseconds), 1.0, int.MaxValue);
                            emitted ??= new List<TelemetryProcessCpuDelta>(aliveSnapshot.Count);
                            emitted.Add(new TelemetryProcessCpuDelta(
                                ProcessId: pid,
                                ProcessStartKey: startKey,
                                CpuPercent: cpuPercent,
                                KernelTicksDelta: kernelDelta,
                                UserTicksDelta: userDelta,
                                SampleWindowMs: sampleWindowMs));
                        }
                    }
                }

                _lastCpuSamples[sampleKey] = new CpuTimeSample(
                    creationFileTime,
                    kernelTicks,
                    userTicks,
                    nowStamp);
            }

            if (seenKeys is not null && _lastCpuSamples.Count > seenKeys.Count)
            {
                List<ulong>? staleKeys = null;
                foreach (ulong existingKey in _lastCpuSamples.Keys)
                {
                    if (!seenKeys.Contains(existingKey))
                    {
                        staleKeys ??= [];
                        staleKeys.Add(existingKey);
                    }
                }

                if (staleKeys is not null)
                {
                    for (int i = 0; i < staleKeys.Count; i++)
                    {
                        _ = _lastCpuSamples.Remove(staleKeys[i]);
                    }
                }
            }
        }

        if (emitted is null || emitted.Count == 0)
        {
            return 0;
        }

        lock (_stateLock)
        {
            for (int i = 0; i < emitted.Count; i++)
            {
                _pendingProcessCpuDeltas.Enqueue(emitted[i]);
            }
        }

        SignalBulkStreamWakeup();
        return emitted.Count;
    }

    private static bool TryQueryProcessTimes(
        int pid,
        out long creationFileTime,
        out long kernelTicks,
        out long userTicks)
    {
        creationFileTime = 0;
        kernelTicks = 0;
        userTicks = 0;
        if (pid <= 4)
        {
            return false;
        }

        using SafeKernelHandle handle = GuestSystemNative.OpenProcess(
            GuestSystemNative.ProcessQueryLimitedInformation,
            inheritHandle: false,
            (uint)pid);
        if (handle.IsInvalid)
        {
            return false;
        }

        if (!GuestSystemNative.GetProcessTimes(
            handle,
            out GuestSystemNative.NativeFileTime creationTime,
            out _,
            out GuestSystemNative.NativeFileTime kernelTime,
            out GuestSystemNative.NativeFileTime userTime))
        {
            return false;
        }

        creationFileTime = creationTime.ToInt64();
        kernelTicks = kernelTime.ToInt64();
        userTicks = userTime.ToInt64();
        return true;
    }

    private void EvaluateAdaptiveBulkShedding(long nowTimestamp)
    {
        EtwUnmanagedRingBuffer? bulkRing = _bulkRing;
        ulong bulkSessionHandle = Volatile.Read(ref _bulkSessionHandle);
        if (bulkRing is null || bulkSessionHandle == 0ul)
        {
            return;
        }

        bool sheddingActive = Volatile.Read(ref _bulkSheddingActive) != 0;
        if (!sheddingActive)
        {
            if (bulkRing.FillRatio > BulkSheddingHighWaterRatio)
            {
                if (_bulkHighWaterSinceTimestamp == 0)
                {
                    _bulkHighWaterSinceTimestamp = nowTimestamp;
                }
                else if (Stopwatch.GetElapsedTime(_bulkHighWaterSinceTimestamp) >= s_bulkSheddingSustainWindow)
                {
                    ActivateBulkShedding(bulkSessionHandle, nowTimestamp);
                }
            }
            else
            {
                _bulkHighWaterSinceTimestamp = 0;
            }
        }
        else if (Stopwatch.GetElapsedTime(_bulkSheddingUntilTimestamp) >= s_bulkSheddingDuration)
        {
            RestoreBulkShedding(bulkSessionHandle);
        }
    }

    private void ActivateBulkShedding(ulong bulkSessionHandle, long nowTimestamp)
    {
        Volatile.Write(ref _bulkSheddingToggleInProgress, 1);
        try
        {
            EnableBulkFileProvider(bulkSessionHandle, shedding: true);
            Volatile.Write(ref _bulkSheddingActive, 1);
            _bulkSheddingUntilTimestamp = nowTimestamp;
            _bulkHighWaterSinceTimestamp = 0;

            RecordHealthMetric(new TelemetryHealthMetric(
                TimestampUtc: DateTimeOffset.UtcNow,
                SessionName: _bulkSessionName,
                EventsLost: 0,
                RealTimeBuffersLost: 0,
                RingDropped: _bulkRing?.DroppedCount ?? 0,
                HookRingDropped: Volatile.Read(ref _hookRingDropped),
                BulkSheddingActive: true,
                Detail: "Adaptive bulk shedding enabled: disabled Kernel-File Create (0x80) and Read (0x100) for 10s."));
        }
        finally
        {
            Volatile.Write(ref _bulkSheddingToggleInProgress, 0);
        }
    }

    private void RestoreBulkShedding(ulong bulkSessionHandle)
    {
        Volatile.Write(ref _bulkSheddingToggleInProgress, 1);
        try
        {
            EnableBulkFileProvider(bulkSessionHandle, shedding: false);
            Volatile.Write(ref _bulkSheddingActive, 0);
            _bulkHighWaterSinceTimestamp = 0;

            RecordHealthMetric(new TelemetryHealthMetric(
                TimestampUtc: DateTimeOffset.UtcNow,
                SessionName: _bulkSessionName,
                EventsLost: 0,
                RealTimeBuffersLost: 0,
                RingDropped: _bulkRing?.DroppedCount ?? 0,
                HookRingDropped: Volatile.Read(ref _hookRingDropped),
                BulkSheddingActive: false,
                Detail: "Adaptive bulk shedding restored: re-enabled Kernel-File Create (0x80) and Read (0x100)."));
        }
        finally
        {
            Volatile.Write(ref _bulkSheddingToggleInProgress, 0);
        }
    }

    private void CollectSessionHealthMetrics()
    {
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        long hookDropped = Volatile.Read(ref _hookRingDropped);
        bool bulkShedding = Volatile.Read(ref _bulkSheddingActive) != 0;

        QueryAndRecordSessionHealth(
            Volatile.Read(ref _sessionHandle),
            _sessionName,
            _criticalRing?.DroppedCount ?? 0,
            hookDropped,
            bulkSheddingActive: false,
            nowUtc);

        QueryAndRecordSessionHealth(
            Volatile.Read(ref _sysProcSessionHandle),
            _sysProcSessionName,
            _sysProcRing?.DroppedCount ?? 0,
            hookRingDropped: 0,
            bulkSheddingActive: false,
            nowUtc);

        QueryAndRecordSessionHealth(
            Volatile.Read(ref _bulkSessionHandle),
            _bulkSessionName,
            _bulkRing?.DroppedCount ?? 0,
            hookRingDropped: 0,
            bulkSheddingActive: bulkShedding,
            nowUtc);
    }

    private void HandleSysProcEvent(in EtwRingRecordHeader header, ReadOnlySpan<byte> payload)
    {
        if (header.ProviderId == s_classicImageLoadGuid && header.Opcode == 10)
        {
            HandleClassicImageLoadEvent(in header, payload);
            return;
        }

        // Classic SystemProcessProvider Process_V4_TypeGroup1: Opcode 1 = Start, 3 = DCStart.
        if (header.ProviderId != s_classicProcessGuid || header.Opcode is not (1 or 3))
        {
            return;
        }

        int pointerSize = header.PointerSize == 4 ? 4 : 8;
        var reader = new EtwPayloadReader(payload);

        // UniqueProcessKey (ptr) + ProcessId (4) + ParentId (4) + SessionId (4) + ExitStatus (4) + DirectoryTableBase (ptr)
        if (!reader.TrySkip(pointerSize)
            || !reader.TryReadUInt32(out uint rawPid)
            || !reader.TrySkip(12 + pointerSize))
        {
            return;
        }

        // Version >= 4 adds Flags (4 bytes) before UserSID.
        if (header.Version >= 4 && !reader.TrySkip(4))
        {
            return;
        }

        if (!reader.TrySkipWbemSid(pointerSize))
        {
            return;
        }

        // ImageFileName is ANSI null-terminated; CommandLine is UTF-16 null-terminated.
        if (!reader.TryReadAnsiString(out string imageFileName)
            || !reader.TryReadUnicodeString(out string commandLine))
        {
            return;
        }

        int pid = unchecked((int)rawPid);
        if (pid <= 4 || IsExcludedProcessId(pid) || string.IsNullOrWhiteSpace(commandLine))
        {
            return;
        }

        string trimmedCmd = commandLine.Trim();
        DateTimeOffset eventTime = ConvertFileTimeTimestamp(header.TimeStamp);
        CorrelateSysProcCommandLine(pid, imageFileName, trimmedCmd, eventTime);
    }

    private void CorrelateSysProcCommandLine(
        int processId,
        string imageFileName,
        string commandLine,
        DateTimeOffset eventTimeUtc)
    {
        long nowStamp = Stopwatch.GetTimestamp();

        if (_pendingProcessCmdJoins.TryGetValue(processId, out PendingProcessCmdJoin pending)
            && Stopwatch.GetElapsedTime(pending.ReceivedTimestamp) <= s_sysProcJoinWindow
            && Math.Abs((eventTimeUtc - pending.StartedAtUtc).TotalSeconds) <= s_sysProcJoinWindow.TotalSeconds)
        {
            _ = _pendingProcessCmdJoins.Remove(processId);

            bool shouldPromoteWatched = false;
            string? untrackedImagePath = null;
            string? untrackedPackage = null;
            int untrackedParentPid = 0;
            int untrackedCreatorPid = 0;
            string? untrackedCreationMethod = null;
            ulong untrackedStartKey = 0ul;
            ulong untrackedParentStartKey = 0ul;
            DateTimeOffset untrackedStartedAt = eventTimeUtc;

            lock (_stateLock)
            {
                if (pending.WasTracked
                    && _processesByInstanceKey.TryGetValue(pending.InstanceKey, out TelemetryProcessRecord? existing))
                {
                    if (string.IsNullOrWhiteSpace(existing.CommandLine))
                    {
                        _processesByInstanceKey[pending.InstanceKey] = existing with { CommandLine = commandLine };
                        _processesDirty = true;
                        TryRecordSchtasksCommandLineLocked(processId, existing.ImageName, commandLine);
                    }
                }
                else if (_knownUntrackedMetadata.TryGetValue(processId, out UntrackedProcessSnapshot? snap))
                {
                    UntrackedProcessSnapshot updated = snap with { CommandLine = commandLine };
                    _knownUntrackedMetadata[processId] = updated;
                    _ = _packageByPid.TryGetValue(processId, out untrackedPackage);

                    if (MatchesWatchedLaunchTargetLocked(
                        updated.ImagePath ?? string.Empty,
                        updated.ImageName,
                        commandLine,
                        untrackedPackage))
                    {
                        shouldPromoteWatched = true;
                        untrackedImagePath = updated.ImagePath;
                        untrackedParentPid = updated.ParentProcessId;
                        untrackedCreatorPid = updated.CreatorProcessId;
                        untrackedCreationMethod = updated.CreationMethod;
                        untrackedStartKey = updated.ProcessStartKey;
                        untrackedParentStartKey = updated.ParentProcessStartKey;
                        untrackedStartedAt = updated.StartedAtUtc;
                    }
                }
            }

            if (pending.WasTracked)
            {
                InspectTierACommandLine(
                    processId,
                    pending.ProcessStartKey,
                    pending.ImageName,
                    commandLine,
                    eventTimeUtc);
            }
            else if (shouldPromoteWatched)
            {
                _ = RecordProcessStartCore(
                    processId,
                    untrackedParentPid,
                    untrackedImagePath,
                    commandLine,
                    untrackedStartedAt,
                    untrackedPackage,
                    untrackedStartKey,
                    untrackedParentStartKey,
                    untrackedCreatorPid,
                    untrackedCreationMethod,
                    out _,
                    out _);
                InspectTierACommandLine(
                    processId,
                    untrackedStartKey,
                    imageFileName,
                    commandLine,
                    eventTimeUtc);
            }

            return;
        }

        // SysProc arrived before Kernel-Process ProcessStart: stash for up to 2 seconds.
        if (_pendingSysProcCommandLines.Count >= MaxPendingJoinEntries)
        {
            PruneExpiredCommandLineJoins();
            if (_pendingSysProcCommandLines.Count >= MaxPendingJoinEntries)
            {
                _pendingSysProcCommandLines.Clear();
            }
        }

        _pendingSysProcCommandLines[processId] = new PendingSysProcCommandLine(
            commandLine,
            eventTimeUtc,
            nowStamp);
    }

    private string? TryConsumeJoinedSysProcCommandLine(int processId, DateTimeOffset processStartUtc)
    {
        if (_pendingSysProcCommandLines.Remove(processId, out PendingSysProcCommandLine joined)
            && Stopwatch.GetElapsedTime(joined.ReceivedTimestamp) <= s_sysProcJoinWindow
            && Math.Abs((processStartUtc - joined.EventTimestampUtc).TotalSeconds) <= s_sysProcJoinWindow.TotalSeconds)
        {
            return joined.CommandLine;
        }

        return null;
    }

    private void RegisterPendingProcessCommandLineJoin(
        int processId,
        ulong instanceKey,
        ulong processStartKey,
        string imageName,
        bool wasTracked,
        DateTimeOffset startedAtUtc)
    {
        if (_pendingProcessCmdJoins.Count >= MaxPendingJoinEntries)
        {
            PruneExpiredCommandLineJoins();
            if (_pendingProcessCmdJoins.Count >= MaxPendingJoinEntries)
            {
                _pendingProcessCmdJoins.Clear();
            }
        }

        _pendingProcessCmdJoins[processId] = new PendingProcessCmdJoin(
            instanceKey,
            processStartKey,
            imageName,
            wasTracked,
            startedAtUtc,
            Stopwatch.GetTimestamp());
    }

    private void PruneExpiredCommandLineJoins()
    {
        if (_pendingSysProcCommandLines.Count > 0)
        {
            List<int>? expired = null;
            foreach (KeyValuePair<int, PendingSysProcCommandLine> entry in _pendingSysProcCommandLines)
            {
                if (Stopwatch.GetElapsedTime(entry.Value.ReceivedTimestamp) > s_sysProcJoinWindow)
                {
                    expired ??= [];
                    expired.Add(entry.Key);
                }
            }

            if (expired is not null)
            {
                for (int i = 0; i < expired.Count; i++)
                {
                    _ = _pendingSysProcCommandLines.Remove(expired[i]);
                }
            }
        }

        if (_pendingProcessCmdJoins.Count > 0)
        {
            List<int>? expired = null;
            foreach (KeyValuePair<int, PendingProcessCmdJoin> entry in _pendingProcessCmdJoins)
            {
                if (Stopwatch.GetElapsedTime(entry.Value.ReceivedTimestamp) > s_sysProcJoinWindow)
                {
                    expired ??= [];
                    expired.Add(entry.Key);
                }
            }

            if (expired is not null)
            {
                for (int i = 0; i < expired.Count; i++)
                {
                    _ = _pendingProcessCmdJoins.Remove(expired[i]);
                }
            }
        }
    }

    // ---------- MOF Image_Load v3, Audit-API-Calls, NamedPipe, PowerShell, AMSI, BITS, TCPIP ----------

    internal void HandleClassicImageLoadEvent(in EtwRingRecordHeader header, ReadOnlySpan<byte> payload)
    {
        // _WMI_IMAGELOAD_INFORMATION (Image_Load v2/v3):
        // ImageBase(ptr), ImageSize(ptr), ProcessId(4), ImageChecksum(4), TimeDateStamp(4),
        // [v3: SignatureLevel(1), SignatureType(1), Reserved0(2) | v2: Reserved0(4)],
        // DefaultBase(ptr), Reserved1..4(16), FileName(UnicodeString)
        int pointerSize = header.PointerSize == 4 ? 4 : 8;
        var reader = new EtwPayloadReader(payload);
        if (!reader.TryReadPointer(pointerSize, out ulong imageBase)
            || !reader.TryReadPointer(pointerSize, out ulong imageSize)
            || !reader.TryReadUInt32(out uint rawPid)
            || !reader.TryReadUInt32(out uint imageChecksum)
            || !reader.TryReadUInt32(out uint timeDateStamp))
        {
            return;
        }

        byte signatureLevel = 0;
        byte signatureType = 0;
        if (header.Version >= 3)
        {
            if (!reader.TryReadByte(out signatureLevel)
                || !reader.TryReadByte(out signatureType)
                || !reader.TrySkip(2))
            {
                return;
            }
        }
        else if (!reader.TrySkip(4))
        {
            return;
        }

        if (!reader.TrySkip(pointerSize + 16)
            || !reader.TryReadUnicodeString(out string rawFileName)
            || string.IsNullOrWhiteSpace(rawFileName))
        {
            return;
        }

        int pid = unchecked((int)rawPid);
        bool isKernelDriver = (pid <= 4 || unchecked((int)header.ProcessId) <= 4)
            && pointerSize == 8
            && imageBase >= 0xFFFF_8000_0000_0000ul;

        if (!isKernelDriver)
        {
            if (pid <= 4)
            {
                pid = unchecked((int)header.ProcessId);
            }

            if (pid <= 4
                || IsExcludedProcessId(pid)
                || (!_trackedPidSet.ContainsKey(pid) && !_trackedPidBitmap.Contains(pid)))
            {
                return;
            }
        }

        string normalizedPath = NormalizeDevicePath(rawFileName);
        if (string.IsNullOrWhiteSpace(normalizedPath) || IsUnderHookStagingDirectory(normalizedPath))
        {
            return;
        }

        string fileName = Path.GetFileName(normalizedPath);
        if (string.IsNullOrEmpty(fileName))
        {
            return;
        }

        string stem = Path.GetFileNameWithoutExtension(fileName);
        bool isUnderWindowsSystemDir = IsUnderAnchoredWindowsSystemDirectory(normalizedPath);
        bool isSensitiveWatchedDll = !isKernelDriver && s_sensitiveWatchedDllStems.Contains(stem);

        // Skip OS-verified Microsoft/Windows signed DLLs under System32/SysWOW64 EXCEPT the ~25 sensitive watched DLLs.
        if (!isKernelDriver && signatureLevel >= 8 && isUnderWindowsSystemDir && !isSensitiveWatchedDll)
        {
            return;
        }

        // Skip inbox Windows-signed kernel drivers (SignatureLevel >= 12) under System32\drivers to avoid OS boot chatter.
        if (isKernelDriver && signatureLevel >= 12 && isUnderWindowsSystemDir)
        {
            return;
        }

        DateTimeOffset timestamp = ConvertFileTimeTimestamp(header.TimeStamp);
        ulong processStartKey = 0ul;
        bool isMainProcessExe = false;
        if (!isKernelDriver)
        {
            lock (_stateLock)
            {
                if (_activeInstanceKeyByPid.TryGetValue(pid, out ulong instKey)
                    && _processesByInstanceKey.TryGetValue(instKey, out TelemetryProcessRecord? procRec))
                {
                    processStartKey = procRec.ProcessStartKey;
                    if (!string.IsNullOrWhiteSpace(procRec.ImagePath)
                        && string.Equals(procRec.ImagePath, normalizedPath, StringComparison.OrdinalIgnoreCase))
                    {
                        isMainProcessExe = true;
                    }
                }
            }
        }

        if (isMainProcessExe)
        {
            return;
        }

        RecordStructuredEtwEvent(
            TelemetryStructuredEtwKind.ModuleLoad,
            isKernelDriver ? 4 : pid,
            processStartKey,
            isKernelDriver ? "System" : ResolveProcessName(pid),
            action: isKernelDriver ? "KernelDriverLoad" : "ModuleLoad",
            target: normalizedPath,
            detail: string.Create(
                CultureInfo.InvariantCulture,
                $"Base=0x{imageBase:X}, Size=0x{imageSize:X}, Timestamp=0x{timeDateStamp:X8}"),
            timestamp,
            extra: isSensitiveWatchedDll ? "watched_dll" : (isKernelDriver ? "kernel_driver" : null),
            flags: imageChecksum,
            signatureLevel: signatureLevel,
            signatureType: signatureType,
            wakeImmediately: isKernelDriver);

        // Enqueue non-OS SignatureLevel 0/1 DLLs & non-Windows .sys kernel drivers into GuestImageSignatureWorker
        // with ImageKind = LoadedModule / KernelDriver for Tag 12 static hints + Host Authenticode verification.
        bool isOsModuleDir = IsUnderAnchoredOsModuleDirectory(normalizedPath);
        bool isSysDriver = isKernelDriver || fileName.EndsWith(".sys", StringComparison.OrdinalIgnoreCase);
        bool shouldInspectSignature = isSysDriver
            ? (signatureLevel < 12 || !isUnderWindowsSystemDir)
            : (signatureLevel is 0 or 1 && !isOsModuleDir);

        if (shouldInspectSignature && IsTelemetryEnabled && Volatile.Read(ref _stoppingEtw) == 0)
        {
            ulong dedupeProcKey = isKernelDriver
                ? 0ul
                : (processStartKey != 0ul ? processStartKey : GetSyntheticInstanceKey(pid));
            bool shouldEnqueue;
            lock (_stateLock)
            {
                if (_enqueuedModuleSigKeys.Count >= MaxEnqueuedModuleSigKeys)
                {
                    _enqueuedModuleSigKeys.Clear();
                }

                shouldEnqueue = _enqueuedModuleSigKeys.Add(new ModuleSigDedupeKey(dedupeProcKey, normalizedPath));
            }

            if (shouldEnqueue)
            {
                _ = GetOrCreateImageSignatureWorker()?.Enqueue(
                    isKernelDriver ? 4 : pid,
                    processStartKey,
                    normalizedPath,
                    timestamp,
                    isSysDriver ? GuestImageKind.KernelDriver : GuestImageKind.LoadedModule);
            }
        }
    }

    internal void HandleAuditApiCallsEvent(
        ushort eventId,
        byte version,
        int pointerSize,
        int callerPid,
        ulong callerStartKey,
        ReadOnlySpan<byte> payload,
        long rawTimestamp)
    {
        if (callerPid == _currentProcessId || IsExcludedProcessId(callerPid))
        {
            return;
        }

        var reader = new EtwPayloadReader(payload);
        DateTimeOffset timestamp = ConvertFileTimeTimestamp(rawTimestamp);
        string? callerName = callerPid > 4 ? ResolveProcessName(callerPid) : (callerPid == 4 ? "System" : null);
        bool callerIsTracked = callerPid > 4
            && (_trackedPidSet.ContainsKey(callerPid) || _trackedPidBitmap.Contains(callerPid));

        switch (eventId)
        {
            case 1: // PsSetLoadImageNotifyRoutine: NotifyRoutineAddress(ptr), ReturnCode(4)
            {
                if (!reader.TryReadPointer(pointerSize, out ulong notifyRoutineAddr)
                    || !reader.TryReadUInt32(out uint returnCode))
                {
                    return;
                }

                RecordStructuredEtwEvent(
                    TelemetryStructuredEtwKind.LoadImageNotify,
                    callerPid,
                    callerStartKey,
                    callerName,
                    action: "PsSetLoadImageNotifyRoutine",
                    target: string.Create(CultureInfo.InvariantCulture, $"0x{notifyRoutineAddr:X}"),
                    detail: string.Create(CultureInfo.InvariantCulture, $"ReturnCode=0x{returnCode:X8}"),
                    timestamp,
                    flags: returnCode,
                    wakeImmediately: true);
                break;
            }

            case 2: // TerminateProcess: TargetProcessId(4), ReturnCode(4), [v1: TargetProcessStartKey(8), TargetProcessCreationTime(8)]
            {
                if (callerPid <= 4 || !reader.TryReadUInt32(out uint rawTargetPid))
                {
                    return;
                }

                int targetPid = unchecked((int)rawTargetPid);
                _ = reader.TryReadUInt32(out uint returnCode);
                ulong targetStartKey = 0ul;
                if (version >= 1 && reader.TryReadUInt64(out ulong rawTargetStartKey))
                {
                    targetStartKey = NormalizeKernelProcessStartKey(rawTargetStartKey);
                }

                bool targetsProtectedInfra = IsProtectedInfraPid(targetPid);
                if (targetsProtectedInfra)
                {
                    bool targetsGuestAgent = targetPid == _currentProcessId;
                    EmitTierASignal(
                        callerPid,
                        callerStartKey,
                        callerName,
                        signalCode: "AgentTerminateProcessAttempt",
                        category: "AgentTamper",
                        severity: TelemetrySignalSeverity.Critical,
                        score: 100,
                        summary: targetsGuestAgent
                            ? "Tracked process attempted TerminateProcess against GuestAgent."
                            : "Tracked process attempted TerminateProcess against protected guest infrastructure process.",
                        detail: string.Create(
                            CultureInfo.InvariantCulture,
                            $"TargetPid={targetPid}, ReturnCode=0x{returnCode:X8}"),
                        timestamp,
                        isUrgent: true);
                }

                if (callerIsTracked && callerPid != targetPid && targetPid > 4)
                {
                    string? targetName = ResolveProcessName(targetPid);
                    string? targetTag = ClassifyProcessAccessTargetTag(targetPid, targetName);
                    RecordStructuredEtwEvent(
                        TelemetryStructuredEtwKind.ProcessTerminate,
                        callerPid,
                        callerStartKey,
                        callerName,
                        action: "TerminateProcess",
                        target: targetName ?? string.Create(CultureInfo.InvariantCulture, $"pid-{targetPid}"),
                        detail: string.Create(CultureInfo.InvariantCulture, $"ReturnCode=0x{returnCode:X8}"),
                        timestamp,
                        extra: targetTag,
                        targetProcessId: targetPid,
                        targetProcessStartKey: targetStartKey != 0ul ? targetStartKey : ResolveActiveStartKey(targetPid),
                        flags: returnCode,
                        wakeImmediately: targetTag is not null);
                }

                break;
            }

            case 3: // CreateSymbolicLinkObject: LinkSourceName(str), LinkTargetName(str), DesiredAccess(4), ReturnCode(4)
            {
                if (!callerIsTracked
                    || !reader.TryReadUnicodeString(out string linkSourceName)
                    || !reader.TryReadUnicodeString(out string linkTargetName)
                    || !reader.TryReadUInt32(out uint desiredAccess)
                    || !reader.TryReadUInt32(out uint returnCode))
                {
                    return;
                }

                RecordStructuredEtwEvent(
                    TelemetryStructuredEtwKind.SymbolicLink,
                    callerPid,
                    callerStartKey,
                    callerName,
                    action: "CreateSymbolicLinkObject",
                    target: TruncatePreview(linkSourceName),
                    detail: TruncatePreview(linkTargetName),
                    timestamp,
                    extra: string.Create(CultureInfo.InvariantCulture, $"ReturnCode=0x{returnCode:X8}"),
                    flags: desiredAccess);
                break;
            }

            case 4: // SetContextThread: ReturnCode(4)
            {
                if (!callerIsTracked || !reader.TryReadUInt32(out uint returnCode))
                {
                    return;
                }

                RecordStructuredEtwEvent(
                    TelemetryStructuredEtwKind.ThreadContext,
                    callerPid,
                    callerStartKey,
                    callerName,
                    action: "SetContextThread",
                    target: callerName,
                    detail: string.Create(CultureInfo.InvariantCulture, $"ReturnCode=0x{returnCode:X8}"),
                    timestamp,
                    flags: returnCode);
                break;
            }

            case 5: // OpenProcess: TargetProcessId(4), DesiredAccess(4), ReturnCode(4)
            {
                if (callerPid <= 4
                    || !TryReadPassedId(ref reader, out int targetPid)
                    || !reader.TryReadUInt32(out uint desiredAccess)
                    || !reader.TryReadUInt32(out uint returnCode))
                {
                    return;
                }

                bool hasAuditMask = (desiredAccess & ProcessAuditRecordAccessMask) != 0u;

                if (!IsProtectedInfraPid(targetPid))
                {
                    RecordCallerProcessEnumTarget(callerPid, targetPid, timestamp.UtcTicks);
                    RecordHandleScanTarget(callerPid, targetPid, desiredAccess, returnCode, timestamp.UtcTicks);
                    NoteHandleToProcess(callerPid, callerName, targetPid, returnCode);
                }
                else if (IsUntrustedAgentCaller(callerPid, callerName))
                {
                    InspectAgentOpen(new AgentOpenRequest(
                        new AgentCaller(callerPid, callerStartKey, callerName, timestamp, TelemetrySource.LiveKernel),
                        targetPid,
                        TargetThreadId: null,
                        desiredAccess,
                        returnCode));
                }

                // For tracked callers, lift IsProtectedInfraPid gate on cross-process dangerous OpenProcess masks
                // (e.g., LSASS credential dumping, process hollowing/injection, security tool tampering).
                if (callerIsTracked && callerPid != targetPid && targetPid > 4 && hasAuditMask)
                {
                    string? targetName = ResolveProcessName(targetPid);
                    string? targetTag = ClassifyProcessAccessTargetTag(targetPid, targetName);
                    if (targetTag is null && !ShouldEmitThrottledProcessAccess(callerPid, targetPid, desiredAccess, timestamp.UtcTicks))
                    {
                        return;
                    }

                    RecordStructuredEtwEvent(
                        TelemetryStructuredEtwKind.ProcessAccess,
                        callerPid,
                        callerStartKey,
                        callerName,
                        action: "OpenProcess",
                        target: targetName ?? string.Create(CultureInfo.InvariantCulture, $"pid-{targetPid}"),
                        detail: string.Create(
                            CultureInfo.InvariantCulture,
                            $"DesiredAccess=0x{desiredAccess:X8}, ReturnCode=0x{returnCode:X8}"),
                        timestamp,
                        extra: targetTag,
                        targetProcessId: targetPid,
                        targetProcessStartKey: ResolveActiveStartKey(targetPid),
                        flags: desiredAccess,
                        wakeImmediately: targetTag is not null);
                }

                break;
            }

            case 6: // OpenThread: TargetProcessId(4), TargetThreadId(4), DesiredAccess(4), ReturnCode(4)
            {
                if (callerPid <= 4
                    || !TryReadPassedId(ref reader, out int targetPid)
                    || !TryReadPassedId(ref reader, out int targetThreadId)
                    || !reader.TryReadUInt32(out uint desiredAccess)
                    || !reader.TryReadUInt32(out uint returnCode))
                {
                    return;
                }

                bool hasDangerousMask = (desiredAccess & ThreadDangerousAccessMask) != 0u;

                if (!IsProtectedInfraPid(targetPid))
                {
                    RecordCallerProcessEnumTarget(callerPid, targetPid, timestamp.UtcTicks);
                    NoteHandleToProcess(callerPid, callerName, targetPid, returnCode);
                }
                else if (IsUntrustedAgentCaller(callerPid, callerName))
                {
                    InspectAgentOpen(new AgentOpenRequest(
                        new AgentCaller(callerPid, callerStartKey, callerName, timestamp, TelemetrySource.LiveKernel),
                        targetPid,
                        targetThreadId,
                        desiredAccess,
                        returnCode));
                }

                if (callerIsTracked && callerPid != targetPid && targetPid > 4 && hasDangerousMask)
                {
                    string? targetName = ResolveProcessName(targetPid);
                    string? targetTag = ClassifyProcessAccessTargetTag(targetPid, targetName);
                    if (targetTag is null && !ShouldEmitThrottledProcessAccess(callerPid, targetPid, desiredAccess, timestamp.UtcTicks))
                    {
                        return;
                    }

                    RecordStructuredEtwEvent(
                        TelemetryStructuredEtwKind.ProcessAccess,
                        callerPid,
                        callerStartKey,
                        callerName,
                        action: "OpenThread",
                        target: targetName ?? string.Create(CultureInfo.InvariantCulture, $"pid-{targetPid}"),
                        detail: string.Create(
                            CultureInfo.InvariantCulture,
                            $"TargetTid={targetThreadId}, DesiredAccess=0x{desiredAccess:X8}, ReturnCode=0x{returnCode:X8}"),
                        timestamp,
                        extra: targetTag,
                        targetProcessId: targetPid,
                        targetProcessStartKey: ResolveActiveStartKey(targetPid),
                        flags: desiredAccess,
                        wakeImmediately: targetTag is not null);
                }

                break;
            }
        }
    }

    /// <summary>Reads the ID of a process or thread as the caller passed it to Windows.</summary>
    private static bool TryReadPassedId(ref EtwPayloadReader reader, out int id)
    {
        bool isRead = reader.TryReadUInt32(out uint passed);
        id = unchecked((int)PassedId.Round(passed));
        return isRead;
    }

    private string? ClassifyProcessAccessTargetTag(int targetPid, string? targetName)
    {
        if (!string.IsNullOrWhiteSpace(targetName))
        {
            string trimmed = targetName.Trim();
            if (string.Equals(trimmed, "lsass.exe", StringComparison.OrdinalIgnoreCase))
            {
                return "lsass";
            }

            if (s_securityTargetProcessNames.Contains(trimmed))
            {
                return "security_target";
            }
        }

        return IsProtectedInfraPid(targetPid) ? "protected_infra" : null;
    }

    private bool ShouldEmitThrottledProcessAccess(int callerPid, int targetPid, uint desiredAccess, long utcTicks)
    {
        var key = new ProcessAccessThrottleKey(callerPid, targetPid, desiredAccess);
        if (_recentProcessAccessTicks.TryGetValue(key, out long lastTicks)
            && utcTicks - lastTicks < TimeSpan.TicksPerSecond * 2)
        {
            return false;
        }

        _recentProcessAccessTicks.Set(key, utcTicks);
        return true;
    }

    internal void InspectTrackedNamedPipeAccess(
        int processId,
        ulong processStartKey,
        string rawFileName,
        uint createOptions,
        ushort eventId,
        long rawTimestamp)
    {
        const string PipePrefix = @"\Device\NamedPipe\";
        if (string.IsNullOrWhiteSpace(rawFileName)
            || !rawFileName.StartsWith(PipePrefix, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        string pipeName = rawFileName[PipePrefix.Length..].TrimEnd('\\');
        if (string.IsNullOrEmpty(pipeName))
        {
            return;
        }

        string railPipe = Volatile.Read(ref _railTrackerPipeName);
        if (!string.IsNullOrEmpty(railPipe)
            && string.Equals(pipeName, railPipe, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        bool isHighSignal = false;
        for (int i = 0; i < s_highSignalNamedPipePatterns.Length; i++)
        {
            if (pipeName.Contains(s_highSignalNamedPipePatterns[i], StringComparison.OrdinalIgnoreCase))
            {
                isHighSignal = true;
                break;
            }
        }

        if (!isHighSignal)
        {
            if (s_noisyNamedPipeExactNames.Contains(pipeName))
            {
                return;
            }

            for (int i = 0; i < s_noisyNamedPipePrefixes.Length; i++)
            {
                if (pipeName.StartsWith(s_noisyNamedPipePrefixes[i], StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
            }
        }

        DateTimeOffset timestamp = ConvertFileTimeTimestamp(rawTimestamp);
        var throttleKey = new PipeAccessThrottleKey(processId, pipeName);
        if (!isHighSignal
            && _recentPipeAccessTicks.TryGetValue(throttleKey, out long lastTicks)
            && timestamp.UtcTicks - lastTicks < TimeSpan.TicksPerSecond * 5)
        {
            return;
        }

        _recentPipeAccessTicks.Set(throttleKey, timestamp.UtcTicks);

        uint disposition = (createOptions >> 24) & 0xFFu;
        bool isCreate = eventId == 30 || disposition is 2u or 3u or 5u;

        RecordStructuredEtwEvent(
            TelemetryStructuredEtwKind.NamedPipe,
            processId,
            processStartKey,
            processName: null,
            action: isCreate ? "CreatePipe" : "OpenPipe",
            target: TruncatePreview(pipeName),
            detail: TruncatePreview(rawFileName),
            timestamp,
            extra: isHighSignal ? "high_signal" : null,
            flags: createOptions);
    }

    private void InspectBroadenedWmiQuery(
        int clientPid,
        string? namespaceName,
        string operation,
        string? user,
        uint isLocal,
        DateTimeOffset timestampUtc)
    {
        if (clientPid <= 4
            || IsExcludedProcessId(clientPid)
            || (!_trackedPidSet.ContainsKey(clientPid) && !_trackedPidBitmap.Contains(clientPid))
            || string.IsNullOrWhiteSpace(operation))
        {
            return;
        }

        bool interesting = false;
        for (int i = 0; i < s_wmiBroadQueryMarkers.Length; i++)
        {
            if (operation.Contains(s_wmiBroadQueryMarkers[i], StringComparison.OrdinalIgnoreCase))
            {
                interesting = true;
                break;
            }
        }

        if (!interesting
            && !string.IsNullOrWhiteSpace(namespaceName)
            && (namespaceName.Contains("SecurityCenter", StringComparison.OrdinalIgnoreCase)
                || namespaceName.Contains("subscription", StringComparison.OrdinalIgnoreCase)
                || namespaceName.Contains("Defender", StringComparison.OrdinalIgnoreCase)))
        {
            interesting = true;
        }

        if (!interesting)
        {
            return;
        }

        RecordStructuredEtwEvent(
            TelemetryStructuredEtwKind.WmiQuery,
            clientPid,
            headerStartKey: 0ul,
            processName: null,
            action: "ExecQuery",
            target: string.IsNullOrWhiteSpace(namespaceName) ? @"root\cimv2" : TruncatePreview(namespaceName),
            detail: TruncatePreview(operation),
            timestampUtc,
            extra: string.IsNullOrWhiteSpace(user) ? null : TruncatePreview(user),
            flags: isLocal);
    }

    internal void HandlePowerShellScriptBlockEvent(
        bool isCore,
        ushort eventId,
        int headerPid,
        ulong headerStartKey,
        ReadOnlySpan<byte> payload,
        long rawTimestamp)
    {
        if (eventId != 4104
            || headerPid <= 4
            || IsExcludedProcessId(headerPid)
            || (!IsTrackedBulkSource(headerPid, headerStartKey) && !_trackedPidBitmap.Contains(headerPid)))
        {
            return;
        }

        // PowerShell / PowerShellCore EID 4104 v1:
        // MessageNumber(Int32), MessageTotal(Int32), ScriptBlockText(str), ScriptBlockId(str), Path(str)
        var reader = new EtwPayloadReader(payload);
        if (!reader.TryReadInt32(out int messageNumber)
            || !reader.TryReadInt32(out int messageTotal)
            || !reader.TryReadUnicodeString(out string scriptBlockText)
            || !reader.TryReadUnicodeString(out string scriptBlockId))
        {
            return;
        }

        _ = reader.TryReadUnicodeString(out string scriptPath);
        if (IsBuiltinPowerShellModulePath(scriptPath))
        {
            return;
        }

        DateTimeOffset timestamp = ConvertFileTimeTimestamp(rawTimestamp);
        if (messageTotal <= 1 || messageNumber < 1 || messageNumber > MaxPowerShellAssemblyParts)
        {
            EmitNormalizedScriptBlob(
                isCore ? TelemetryScriptBlobKind.PowerShellCoreScriptBlock : TelemetryScriptBlobKind.PowerShellScriptBlock,
                headerPid,
                headerStartKey,
                scriptBlockId,
                scriptPath,
                scriptBlockText,
                isWhole: messageTotal <= 1,
                timestamp);
            return;
        }

        int boundedTotal = Math.Min(messageTotal, MaxPowerShellAssemblyParts);
        var key = (headerPid, string.IsNullOrWhiteSpace(scriptBlockId) ? "default" : scriptBlockId.Trim());
        if (!_pendingPowerShellBlocks.TryGetValue(key, out PowerShellBlockAssembly? assembly))
        {
            if (_pendingPowerShellBlocks.Count >= MaxPendingPowerShellAssemblies)
            {
                PruneExpiredPowerShellBlocks(forceFlushOldest: true);
            }

            assembly = new PowerShellBlockAssembly(
                headerPid,
                headerStartKey,
                isCore,
                key.Item2,
                string.IsNullOrWhiteSpace(scriptPath) ? null : scriptPath.Trim(),
                boundedTotal,
                timestamp,
                Stopwatch.GetTimestamp());
            _pendingPowerShellBlocks[key] = assembly;
        }

        int slot = messageNumber - 1;
        if (slot >= 0 && slot < assembly.Parts.Length && assembly.Parts[slot] is null)
        {
            int remainingChars = MaxPowerShellAssemblyChars - assembly.TotalChars;
            if (remainingChars > 0)
            {
                string fragment = scriptBlockText.Length <= remainingChars
                    ? scriptBlockText
                    : scriptBlockText[..remainingChars];
                assembly.Parts[slot] = fragment;
                assembly.TotalChars += fragment.Length;
            }
            else
            {
                assembly.Parts[slot] = string.Empty;
            }

            assembly.ReceivedCount++;
        }

        if (assembly.ReceivedCount >= assembly.Parts.Length || assembly.TotalChars >= MaxPowerShellAssemblyChars)
        {
            _ = _pendingPowerShellBlocks.Remove(key);
            FlushPowerShellAssembly(assembly);
        }
    }

    private void FlushPowerShellAssembly(PowerShellBlockAssembly assembly)
    {
        var sb = new StringBuilder(Math.Min(assembly.TotalChars, MaxPowerShellAssemblyChars));
        bool isWhole = true;
        for (int i = 0; i < assembly.Parts.Length; i++)
        {
            if (!string.IsNullOrEmpty(assembly.Parts[i]))
            {
                isWhole &= i == 0 || assembly.Parts[i - 1] is not null;
                sb.Append(assembly.Parts[i]);
            }
        }

        if (sb.Length == 0)
        {
            return;
        }

        EmitNormalizedScriptBlob(
            assembly.IsCore ? TelemetryScriptBlobKind.PowerShellCoreScriptBlock : TelemetryScriptBlobKind.PowerShellScriptBlock,
            assembly.ProcessId,
            assembly.ProcessStartKey,
            assembly.ScriptBlockId,
            assembly.Path,
            sb.ToString(),
            isWhole,
            assembly.FirstTimestampUtc);
    }

    private void PruneExpiredPowerShellBlocks(bool forceFlushOldest = false)
    {
        if (_pendingPowerShellBlocks.Count == 0)
        {
            return;
        }

        List<(int ProcessId, string ScriptBlockId)>? expired = null;
        (int ProcessId, string ScriptBlockId) oldestKey = default;
        long oldestStamp = long.MaxValue;

        foreach (KeyValuePair<(int ProcessId, string ScriptBlockId), PowerShellBlockAssembly> entry in _pendingPowerShellBlocks)
        {
            if (entry.Value.CreatedTimestamp < oldestStamp)
            {
                oldestStamp = entry.Value.CreatedTimestamp;
                oldestKey = entry.Key;
            }

            if (Stopwatch.GetElapsedTime(entry.Value.CreatedTimestamp) >= s_powerShellAssemblyExpiry)
            {
                expired ??= [];
                expired.Add(entry.Key);
            }
        }

        if (expired is not null)
        {
            for (int i = 0; i < expired.Count; i++)
            {
                if (_pendingPowerShellBlocks.Remove(expired[i], out PowerShellBlockAssembly? stale))
                {
                    FlushPowerShellAssembly(stale);
                }
            }
        }

        if (forceFlushOldest
            && _pendingPowerShellBlocks.Count >= MaxPendingPowerShellAssemblies
            && _pendingPowerShellBlocks.Remove(oldestKey, out PowerShellBlockAssembly? evicted))
        {
            FlushPowerShellAssembly(evicted);
        }
    }

    private static bool IsBuiltinPowerShellModulePath(string? rawPath)
    {
        if (!TryNormalizeAnchoredLocalPath(rawPath, out string path))
        {
            return false;
        }

        for (int i = 0; i < s_anchoredBuiltinPowerShellModulePrefixes.Length; i++)
        {
            if (path.StartsWith(s_anchoredBuiltinPowerShellModulePrefixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal void HandleAmsiEvent(
        ushort eventId,
        int headerPid,
        ulong headerStartKey,
        int pointerSize,
        ReadOnlySpan<byte> payload,
        long rawTimestamp)
    {
        if (eventId != 1101
            || headerPid <= 4
            || IsExcludedProcessId(headerPid)
            || (!IsTrackedBulkSource(headerPid, headerStartKey) && !_trackedPidBitmap.Contains(headerPid)))
        {
            return;
        }

        // Microsoft-Antimalware-Scan-Interface EID 1101 v0/v1:
        // session(ptr), scanStatus(UInt8), scanResult(UInt32), appname(str), contentname(str),
        // contentsize(UInt32), originalsize(UInt32), content(Binary[contentsize]), hash(Binary[32]), ...
        var reader = new EtwPayloadReader(payload);
        if (!reader.TrySkip(pointerSize)
            || !reader.TryReadByte(out _)
            || !reader.TryReadUInt32(out _)
            || !reader.TryReadUnicodeString(out string appName)
            || !reader.TryReadUnicodeString(out string contentName)
            || !reader.TryReadUInt32(out uint contentSize)
            || !reader.TryReadUInt32(out uint originalSize))
        {
            return;
        }

        int availableBytes = (int)Math.Min(contentSize, (uint)reader.Remaining);
        if (availableBytes <= 0 || !reader.TryReadBytes(availableBytes, out ReadOnlySpan<byte> contentBytes))
        {
            return;
        }

        string contentHashHex;
        if (availableBytes == contentSize && reader.TryReadBytes(32, out ReadOnlySpan<byte> etwHash))
        {
            contentHashHex = Convert.ToHexStringLower(etwHash);
        }
        else
        {
            Span<byte> computed = stackalloc byte[32];
            _ = SHA256.HashData(contentBytes, computed);
            contentHashHex = Convert.ToHexStringLower(computed);
        }

        if (_seenScriptBlobHashes.Count >= MaxSeenScriptBlobHashes)
        {
            _seenScriptBlobHashes.Clear();
        }

        if (!_seenScriptBlobHashes.Add(new ScriptBlobDedupeKey(TelemetryScriptBlobKind.AmsiBuffer, contentHashHex)))
        {
            return;
        }

        string decodedText = DecodeAmsiContentBuffer(contentBytes, originalSize, contentHashHex, appName);
        if (string.IsNullOrWhiteSpace(decodedText))
        {
            return;
        }

        bool isPowerShellAmsi = string.IsNullOrWhiteSpace(appName)
            || appName.Contains("PowerShell", StringComparison.OrdinalIgnoreCase);
        string compacted = CompactScriptCommentsAndWhitespace(decodedText, stripPowerShellComments: isPowerShellAmsi);
        if (compacted.Length == 0)
        {
            return;
        }

        string sliced = SliceHeadTailUtf8(
            compacted,
            TelemetryStreamProtocol.MaxScriptBlobUtf8Bytes,
            out bool truncated);

        RecordScriptBlobEvent(
            TelemetryScriptBlobKind.AmsiBuffer,
            headerPid,
            headerStartKey,
            processName: null,
            scriptId: string.IsNullOrWhiteSpace(contentName) ? null : TruncatePreview(contentName.Trim()),
            contentHashHex: contentHashHex,
            pathOrAppName: string.IsNullOrWhiteSpace(appName) ? null : TruncatePreview(appName.Trim()),
            content: sliced,
            isTruncated: truncated || availableBytes < originalSize,
            timestampUtc: ConvertFileTimeTimestamp(rawTimestamp));
    }

    private void EmitNormalizedScriptBlob(
        TelemetryScriptBlobKind kind,
        int processId,
        ulong headerStartKey,
        string? scriptId,
        string? path,
        string rawContent,
        bool isWhole,
        DateTimeOffset timestampUtc)
    {
        if (string.IsNullOrWhiteSpace(rawContent))
        {
            return;
        }

        // Without the text before it nobody can tell whether a # is part of a string.
        string compacted = CompactScriptCommentsAndWhitespace(rawContent, stripPowerShellComments: isWhole);
        if (compacted.Length == 0)
        {
            return;
        }

        byte[] utf8 = Encoding.UTF8.GetBytes(compacted);
        string hashHex = Convert.ToHexStringLower(SHA256.HashData(utf8));

        if (_seenScriptBlobHashes.Count >= MaxSeenScriptBlobHashes)
        {
            _seenScriptBlobHashes.Clear();
        }

        if (!_seenScriptBlobHashes.Add(new ScriptBlobDedupeKey(kind, hashHex)))
        {
            return;
        }

        string sliced = SliceHeadTailUtf8(
            compacted,
            TelemetryStreamProtocol.MaxScriptBlobUtf8Bytes,
            out bool isTruncated);

        RecordScriptBlobEvent(
            kind,
            processId,
            headerStartKey,
            processName: null,
            scriptId: string.IsNullOrWhiteSpace(scriptId) ? null : TruncatePreview(scriptId.Trim()),
            contentHashHex: hashHex,
            pathOrAppName: string.IsNullOrWhiteSpace(path) ? null : TruncatePreview(path.Trim()),
            content: sliced,
            isTruncated: isTruncated,
            timestampUtc: timestampUtc);
    }

    private static string DecodeAmsiContentBuffer(
        ReadOnlySpan<byte> contentBytes,
        uint originalSize,
        string hashHex,
        string? appName)
    {
        if (contentBytes.Length >= 2 && contentBytes[0] == (byte)'M' && contentBytes[1] == (byte)'Z')
        {
            return string.Create(
                CultureInfo.InvariantCulture,
                $"[AMSI_PE_BUFFER] App={appName}, OriginalSize={originalSize}, Sha256={hashHex}");
        }

        // UTF-16LE BOM check first.
        if (contentBytes.Length >= 2 && contentBytes[0] == 0xFF && contentBytes[1] == 0xFE && (contentBytes.Length & 1) == 0)
        {
            return Encoding.Unicode.GetString(contentBytes[2..]).TrimEnd('\0');
        }

        // PowerShell, VBScript, JScript, and Office VBA pass UTF-16LE buffers to AmsiScanString.
        // Inspect multi-window samples (head + middle + tail) rather than only the first 128 bytes so
        // a 40-char non-ASCII BMP prefix cannot trick UTF-16LE detection into corrupting ASCII payload
        // into NUL-interleaved UTF-8. Valid UTF-8 text never contains embedded NUL bytes.
        if (contentBytes.Length >= 4 && (contentBytes.Length & 1) == 0)
        {
            int totalPairs = 0;
            int oddZeros = 0;
            int evenZeros = 0;
            CountUtf16ZeroBytesWindow(contentBytes, 0, Math.Min(contentBytes.Length, 2048), ref totalPairs, ref oddZeros, ref evenZeros);
            if (contentBytes.Length > 2048)
            {
                int midStart = ((contentBytes.Length / 2) - 1024) & ~1;
                if (midStart >= 2048)
                {
                    CountUtf16ZeroBytesWindow(contentBytes, midStart, Math.Min(2048, contentBytes.Length - midStart), ref totalPairs, ref oddZeros, ref evenZeros);
                }

                int tailStart = Math.Max(2048, (contentBytes.Length - 2048) & ~1);
                CountUtf16ZeroBytesWindow(contentBytes, tailStart, contentBytes.Length - tailStart, ref totalPairs, ref oddZeros, ref evenZeros);
            }

            bool isKnownUtf16ScriptHost = !string.IsNullOrWhiteSpace(appName)
                && (appName.Contains("PowerShell", StringComparison.OrdinalIgnoreCase)
                    || appName.Contains("VBScript", StringComparison.OrdinalIgnoreCase)
                    || appName.Contains("JScript", StringComparison.OrdinalIgnoreCase)
                    || appName.Contains("Office", StringComparison.OrdinalIgnoreCase)
                    || appName.Contains("VBA", StringComparison.OrdinalIgnoreCase));

            bool looksUtf16Le = (oddZeros > 0 && evenZeros == 0)
                || (totalPairs > 0 && oddZeros * 10 >= totalPairs * 4 && oddZeros > evenZeros * 2)
                || (isKnownUtf16ScriptHost && oddZeros >= 2 && oddZeros > evenZeros * 2);

            if (looksUtf16Le)
            {
                return Encoding.Unicode.GetString(contentBytes).TrimEnd('\0');
            }
        }

        return Encoding.UTF8.GetString(contentBytes).TrimEnd('\0');
    }

    private static void CountUtf16ZeroBytesWindow(
        ReadOnlySpan<byte> bytes,
        int offset,
        int length,
        ref int totalPairs,
        ref int oddZeros,
        ref int evenZeros)
    {
        int end = Math.Min(bytes.Length, offset + (length & ~1));
        for (int i = offset; i + 1 < end; i += 2)
        {
            totalPairs++;
            if (bytes[i] == 0)
            {
                evenZeros++;
            }

            if (bytes[i + 1] == 0)
            {
                oddZeros++;
            }
        }
    }

    internal static string CompactScriptCommentsAndWhitespace(string raw, bool stripPowerShellComments = true)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string cleaned = stripPowerShellComments
            ? StripPowerShellCommentsLexical(raw)
            : StripNullCharsOnly(raw);

        var sb = new StringBuilder(Math.Min(cleaned.Length, 65_536));
        int pos = 0;
        int len = cleaned.Length;

        while (pos < len)
        {
            int lineEnd = cleaned.AsSpan(pos).IndexOfAny('\r', '\n');
            lineEnd = lineEnd >= 0 ? pos + lineEnd : -1;
            int sliceEnd = lineEnd >= 0 ? lineEnd : len;
            ReadOnlySpan<char> line = cleaned.AsSpan(pos, sliceEnd - pos).Trim();
            pos = lineEnd >= 0 ? lineEnd + 1 : len;

            if (line.IsEmpty)
            {
                continue;
            }

            if (sb.Length > 0)
            {
                sb.Append('\n');
            }

            bool prevSpace = false;
            for (int i = 0; i < line.Length; i++)
            {
                char c = line[i];
                if (c == '\0')
                {
                    continue;
                }

                if (c is ' ' or '\t')
                {
                    if (!prevSpace)
                    {
                        sb.Append(' ');
                        prevSpace = true;
                    }
                }
                else
                {
                    sb.Append(c);
                    prevSpace = false;
                }
            }
        }

        return sb.ToString();
    }

    private static string StripNullCharsOnly(string input)
    {
        if (input.IndexOf('\0') < 0)
        {
            return input;
        }

        var sb = new StringBuilder(input.Length);
        for (int i = 0; i < input.Length; i++)
        {
            if (input[i] != '\0')
            {
                sb.Append(input[i]);
            }
        }

        return sb.ToString();
    }

    /// <summary>
    /// Single-pass PowerShell-aware lexer that strips <c>&lt;# ... #&gt;</c> block comments and
    /// <c># ...</c> single-line/inline comments strictly outside single-quoted strings,
    /// double-quoted strings, and here-strings (<c>@'...'@</c>, <c>@"..."@</c>), while handling
    /// PowerShell Unicode smart-quote delimiters, unquoted backtick escapes, token-boundary comment
    /// rules, and <c>$(...)</c> subexpressions inside double-quoted strings, which are kept as they are.
    /// </summary>
    /// <remarks>
    /// Whether a <c>#</c> starts a comment can depend on how PowerShell parses the whole statement: it does in
    /// <c>$a#b</c>, but not in <c>echo $a#b</c>. Where that is unclear the text is kept, because code that is cut out
    /// here is never looked at.
    /// </remarks>
    internal static string StripPowerShellCommentsLexical(string input)
    {
        static bool IsSingleQuoteChar(char ch) =>
            ch is '\'' or '\u2018' or '\u2019' or '\u201A' or '\u201B';

        static bool IsDoubleQuoteChar(char ch) =>
            ch is '"' or '\u201C' or '\u201D' or '\u201E';

        // A new token starts after these in every context.
        static bool IsTokenBoundary(char prev) =>
            prev is '\0' or ';' or '{' or '(' or '|' or '&' or ',' || char.IsWhiteSpace(prev);

        static bool IsLineEnd(char ch) => ch is '\r' or '\n';

        // Whether it matters for the text that follows if this line is a comment or not.
        static bool HasMeaningBeyondComment(ReadOnlySpan<char> line) =>
            line.ContainsAny(s_powerShellQuotesAndEscape)
            || line.Contains("${", StringComparison.Ordinal)
            || line.Contains("$(", StringComparison.Ordinal)
            || line.Contains("<#", StringComparison.Ordinal);

        if (!input.Contains('#') || MayHaveVerbatimArguments(input))
        {
            return input;
        }

        var sb = new StringBuilder(input.Length);
        int i = 0;
        int len = input.Length;
        bool inSingleQuote = false;
        bool inDoubleQuote = false;
        bool inSingleHereString = false;
        bool inDoubleHereString = false;
        bool atLineStart = true;
        char prevCodeChar = '\0';
        int plainSubexpressionEnd = 0;

        while (i < len)
        {
            char c = input[i];
            if (c == '\0')
            {
                i++;
                continue;
            }

            if (inSingleHereString)
            {
                if (atLineStart && IsSingleQuoteChar(c) && i + 1 < len && input[i + 1] == '@')
                {
                    sb.Append(c).Append('@');
                    i += 2;
                    inSingleHereString = false;
                    atLineStart = false;
                    prevCodeChar = '@';
                    continue;
                }

                sb.Append(c);
                atLineStart = IsLineEnd(c);
                i++;
                continue;
            }

            if (!inSingleQuote && c == '$' && i + 1 < len && input[i + 1] is '$' or '{')
            {
                // $$ is a variable of its own, and the name in ${...} can contain anything, quotes and # included.
                int nameEnd = input[i + 1] == '$' ? i + 1 : FindBracedNameEnd(input, i + 2);
                if (nameEnd < 0)
                {
                    sb.Append(input, i, len - i);
                    break;
                }

                sb.Append(input, i, nameEnd - i + 1);
                i = nameEnd + 1;
                atLineStart = false;
                prevCodeChar = '$';
                continue;
            }

            if (inDoubleHereString)
            {
                if (atLineStart && IsDoubleQuoteChar(c) && i + 1 < len && input[i + 1] == '@')
                {
                    sb.Append(c).Append('@');
                    i += 2;
                    inDoubleHereString = false;
                    atLineStart = false;
                    prevCodeChar = '@';
                    continue;
                }

                if (c == '`' && i + 1 < len)
                {
                    sb.Append(c);
                    char escaped = input[i + 1];
                    if (escaped != '\0')
                    {
                        sb.Append(escaped);
                    }

                    // An escaped line end belongs to the string, so "@ after it does not end the string.
                    atLineStart = false;
                    i += 2;
                    continue;
                }

                if (c == '$' && i + 1 < len && input[i + 1] == '(')
                {
                    int end = FindSubexpressionEnd(input, i + 2);
                    if (end < 0)
                    {
                        sb.Append(input, i, len - i);
                        break;
                    }

                    sb.Append(input, i, end - i + 1);
                    i = end + 1;
                    atLineStart = false;
                    continue;
                }

                sb.Append(c);
                atLineStart = IsLineEnd(c);
                i++;
                continue;
            }

            if (inSingleQuote)
            {
                sb.Append(c);
                if (IsSingleQuoteChar(c))
                {
                    if (i + 1 < len && IsSingleQuoteChar(input[i + 1]))
                    {
                        sb.Append(input[i + 1]);
                        i += 2;
                        atLineStart = false;
                        continue;
                    }

                    inSingleQuote = false;
                    prevCodeChar = c;
                }

                atLineStart = IsLineEnd(c);
                i++;
                continue;
            }

            if (inDoubleQuote)
            {
                if (c == '`' && i + 1 < len)
                {
                    sb.Append(c);
                    char escaped = input[i + 1];
                    if (escaped != '\0')
                    {
                        sb.Append(escaped);
                    }

                    // An escaped line end belongs to the string, so "@ after it does not end the string.
                    atLineStart = false;
                    i += 2;
                    continue;
                }

                if (c == '$' && i + 1 < len && input[i + 1] == '(')
                {
                    int end = FindSubexpressionEnd(input, i + 2);
                    if (end < 0)
                    {
                        sb.Append(input, i, len - i);
                        break;
                    }

                    sb.Append(input, i, end - i + 1);
                    i = end + 1;
                    atLineStart = false;
                    continue;
                }

                sb.Append(c);
                if (IsDoubleQuoteChar(c))
                {
                    if (i + 1 < len && IsDoubleQuoteChar(input[i + 1]))
                    {
                        sb.Append(input[i + 1]);
                        i += 2;
                        atLineStart = false;
                        continue;
                    }

                    inDoubleQuote = false;
                    prevCodeChar = c;
                }

                atLineStart = IsLineEnd(c);
                i++;
                continue;
            }

            // Inside a word $(...) can also be plain text, in which a # or a quote has no meaning.
            if (c == '$'
                && i + 1 < len
                && input[i + 1] == '('
                && i >= plainSubexpressionEnd
                && !IsTokenBoundary(prevCodeChar))
            {
                plainSubexpressionEnd = FindSubexpressionEnd(input, i + 2);
                if (plainSubexpressionEnd < 0
                    || input.AsSpan(i, plainSubexpressionEnd - i).Contains('#')
                    || input.AsSpan(i, plainSubexpressionEnd - i).ContainsAny(s_powerShellQuotesAndEscape))
                {
                    sb.Append(input, i, len - i);
                    break;
                }
            }

            // Unquoted backtick escape (e.g. Write-Output `" or Write-Output `') must NOT open a string.
            if (c == '`' && i + 1 < len)
            {
                char escaped = input[i + 1];
                if (!IsTokenBoundary(prevCodeChar) && (IsSingleQuoteChar(escaped) || IsDoubleQuoteChar(escaped)))
                {
                    // Depending on the kind of word, the quote opens a string after all, as in -x`"a".
                    sb.Append(input, i, len - i);
                    break;
                }

                sb.Append(c);
                if (escaped != '\0')
                {
                    sb.Append(escaped);
                }

                // What was escaped is part of a word, so a # after it may be as well.
                atLineStart = false;
                prevCodeChar = c;
                i += 2;
                continue;
            }

            // Here-string start: @' or @" (including Unicode smart quotes) followed by optional spaces/tabs and a newline.
            if (c == '@' && i + 1 < len && (IsSingleQuoteChar(input[i + 1]) || IsDoubleQuoteChar(input[i + 1])))
            {
                char quote = input[i + 1];
                int look = i + 2;
                while (look < len && char.IsWhiteSpace(input[look]) && !IsLineEnd(input[look]))
                {
                    look++;
                }

                if (look < len && IsLineEnd(input[look]))
                {
                    if (!IsTokenBoundary(prevCodeChar))
                    {
                        // Inside a word this would be a normal string.
                        sb.Append(input, i, len - i);
                        break;
                    }

                    sb.Append(input, i, look - i + 1);
                    i = look + 1;
                    if (IsSingleQuoteChar(quote))
                    {
                        inSingleHereString = true;
                    }
                    else
                    {
                        inDoubleHereString = true;
                    }

                    atLineStart = true;
                    prevCodeChar = '\n';
                    continue;
                }
            }

            if (IsSingleQuoteChar(c))
            {
                inSingleQuote = true;
                sb.Append(c);
                atLineStart = false;
                prevCodeChar = c;
                i++;
                continue;
            }

            if (IsDoubleQuoteChar(c))
            {
                inDoubleQuote = true;
                sb.Append(c);
                atLineStart = false;
                prevCodeChar = c;
                i++;
                continue;
            }

            if (c == '<' && i + 1 < len && input[i + 1] == '#')
            {
                int closeIdx = input.IndexOf("#>", i + 2, StringComparison.Ordinal);
                if (closeIdx < 0 || !IsTokenBoundary(prevCodeChar))
                {
                    // Unfinished, or possibly just a part of a word.
                    sb.Append(input, i, len - i);
                    break;
                }

                sb.Append(' ');
                i = closeIdx + 2;
                atLineStart = false;
                prevCodeChar = ' ';
                continue;
            }

            // Comments are cut up to the end of the line, so that nobody can fill a record with them.
            if (c == '#')
            {
                int lineEnd = input.AsSpan(i).IndexOfAny('\r', '\n');
                lineEnd = lineEnd < 0 ? len : i + lineEnd;
                if (!IsTokenBoundary(prevCodeChar))
                {
                    if (HasMeaningBeyondComment(input.AsSpan(i, lineEnd - i)))
                    {
                        sb.Append(input, i, len - i);
                        break;
                    }

                    sb.Append(input, i, lineEnd - i);
                }

                i = lineEnd;
                atLineStart = false;
                continue;
            }

            sb.Append(c);
            atLineStart = IsLineEnd(c);
            prevCodeChar = c;
            i++;
        }

        return sb.ToString();

        // After --% PowerShell takes the rest of the line as it is, and quotes or backticks within the mark do not matter.
        static bool MayHaveVerbatimArguments(string text)
        {
            int dashes = 0;
            foreach (char ch in text)
            {
                if (ch == '%' && dashes >= 2)
                {
                    return true;
                }

                if (ch == '-')
                {
                    dashes++;
                }
                else if (!s_powerShellQuotesAndEscape.Contains(ch))
                {
                    dashes = 0;
                }
            }

            return false;
        }

        // PowerShell looks for the end of $(...) before it reads what is inside, so quotes and comments do not matter.
        static int FindSubexpressionEnd(string text, int start)
        {
            int depth = 1;
            for (int index = start; index < text.Length; index++)
            {
                if (text[index] == '(')
                {
                    depth++;
                }
                else if (text[index] == ')' && --depth == 0)
                {
                    return index;
                }
            }

            return -1;
        }

        static int FindBracedNameEnd(string text, int start)
        {
            for (int index = start; index < text.Length; index++)
            {
                if (text[index] == '`')
                {
                    index++;
                }
                else if (text[index] == '}')
                {
                    return index;
                }
            }

            return -1;
        }
    }

    internal static string SliceHeadTailUtf8(string text, int maxUtf8Bytes, out bool isTruncated)
    {
        int totalBytes = Encoding.UTF8.GetByteCount(text);
        if (totalBytes <= maxUtf8Bytes)
        {
            isTruncated = false;
            return text;
        }

        isTruncated = true;
        const string Marker = "\n...[TRUNCATED]...\n";
        int markerBytes = Encoding.UTF8.GetByteCount(Marker);
        int available = Math.Max(64, maxUtf8Bytes - markerBytes);
        int headBudget = Math.Min(ScriptBlobHeadTailBudgetBytes, available / 2);
        int tailBudget = Math.Min(ScriptBlobHeadTailBudgetBytes, available - headBudget);

        int headChars = CountCharsWithinUtf8BudgetFromStart(text, headBudget);
        int tailStart = FindCharStartWithinUtf8BudgetFromEnd(text, tailBudget);
        if (tailStart <= headChars)
        {
            return text[..headChars];
        }

        return string.Concat(text.AsSpan(0, headChars), Marker, text.AsSpan(tailStart));
    }

    private static int CountCharsWithinUtf8BudgetFromStart(string text, int byteBudget)
    {
        int bytes = 0;
        int i = 0;
        while (i < text.Length)
        {
            char c = text[i];
            int charCount = (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1])) ? 2 : 1;
            int stepBytes = Encoding.UTF8.GetByteCount(text.AsSpan(i, charCount));
            if (bytes + stepBytes > byteBudget)
            {
                break;
            }

            bytes += stepBytes;
            i += charCount;
        }

        return i;
    }

    private static int FindCharStartWithinUtf8BudgetFromEnd(string text, int byteBudget)
    {
        int bytes = 0;
        int i = text.Length;
        while (i > 0)
        {
            int start = i - 1;
            if (char.IsLowSurrogate(text[start]) && start > 0 && char.IsHighSurrogate(text[start - 1]))
            {
                start--;
            }

            int stepBytes = Encoding.UTF8.GetByteCount(text.AsSpan(start, i - start));
            if (bytes + stepBytes > byteBudget)
            {
                break;
            }

            bytes += stepBytes;
            i = start;
        }

        return i;
    }

    internal void HandleBitsClientEvent(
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
            case 3: // JobCreated: v1: jobTitle, jobId, jobOwner; v2: + processPath, processId; v3: + ClientProcessStartKey
            {
                if (version < 1
                    || !reader.TryReadUnicodeString(out string jobTitle)
                    || !reader.TryReadGuid(out Guid jobId)
                    || !reader.TryReadUnicodeString(out _))
                {
                    return;
                }

                int clientPid = 0;
                ulong clientStartKey = 0ul;
                if (version >= 2)
                {
                    _ = reader.TryReadUnicodeString(out _); // processPath
                    if (reader.TryReadUInt32(out uint rawClientPid))
                    {
                        clientPid = unchecked((int)rawClientPid);
                    }
                }

                if (version >= 3 && reader.TryReadUInt64(out ulong rawClientStartKey))
                {
                    clientStartKey = NormalizeKernelProcessStartKey(rawClientStartKey);
                }

                bool isTracked = IsTrackedOrRecentlyExitedClient(clientPid, clientStartKey);
                if (_bitsJobAttributions.Count >= MaxBitsJobAttributions)
                {
                    _bitsJobAttributions.Clear();
                }

                _bitsJobAttributions[jobId] = new BitsJobAttribution(
                    clientPid,
                    clientStartKey,
                    string.IsNullOrWhiteSpace(jobTitle) ? null : TruncatePreview(jobTitle),
                    isTracked,
                    Stopwatch.GetTimestamp());
                break;
            }

            case 16403: // User, jobTitle, jobId, jobOwner, fileCount, RemoteName, LocalName, processId, ClientProcessStartKey
            {
                if (!reader.TryReadUnicodeString(out _)
                    || !reader.TryReadUnicodeString(out string jobTitle)
                    || !reader.TryReadGuid(out Guid jobId)
                    || !reader.TryReadUnicodeString(out _)
                    || !reader.TryReadUInt64(out ulong fileCount)
                    || !reader.TryReadUnicodeString(out string remoteName)
                    || !reader.TryReadUnicodeString(out string localName)
                    || !reader.TryReadUInt32(out uint rawClientPid)
                    || !reader.TryReadUInt64(out ulong rawClientStartKey))
                {
                    return;
                }

                int clientPid = unchecked((int)rawClientPid);
                ulong clientStartKey = NormalizeKernelProcessStartKey(rawClientStartKey);
                bool hasAttr = _bitsJobAttributions.TryGetValue(jobId, out BitsJobAttribution attr);
                if (clientPid <= 4 && hasAttr)
                {
                    clientPid = attr.ClientPid;
                }

                if (clientStartKey == 0ul && hasAttr)
                {
                    clientStartKey = attr.ClientStartKey;
                }

                bool isTracked = (hasAttr && attr.IsTracked) || IsTrackedOrRecentlyExitedClient(clientPid, clientStartKey);
                if (!isTracked)
                {
                    return;
                }

                RecordStructuredEtwEvent(
                    TelemetryStructuredEtwKind.BitsTransfer,
                    clientPid > 4 ? clientPid : headerPid,
                    clientStartKey,
                    processName: clientPid > 4 ? ResolveProcessName(clientPid) : null,
                    action: "FileTransfer",
                    target: TruncatePreview(remoteName),
                    detail: TruncatePreview(localName),
                    timestamp,
                    extra: string.IsNullOrWhiteSpace(jobTitle) ? attr.JobTitle : TruncatePreview(jobTitle),
                    flags: (uint)Math.Min(fileCount, uint.MaxValue),
                    wakeImmediately: true);
                break;
            }

            case 6: // JobNotifyCmdLine (SetNotifyCmdLine): jobId, jobOwner, program, parameters
            {
                if (!reader.TryReadGuid(out Guid jobId)
                    || !reader.TryReadUnicodeString(out string jobOwner)
                    || !reader.TryReadUnicodeString(out string program)
                    || !reader.TryReadUnicodeString(out string parameters))
                {
                    return;
                }

                bool hasAttr = _bitsJobAttributions.TryGetValue(jobId, out BitsJobAttribution attr);
                bool hasActiveWorkload;
                lock (_stateLock)
                {
                    hasActiveWorkload = _aliveTrackedPids.Count > 0 || _trackedPids.Count > 0 || _processesByInstanceKey.Count > 0;
                }

                if ((hasAttr && attr.IsTracked) || (hasActiveWorkload && !string.IsNullOrWhiteSpace(program)))
                {
                    int clientPid = hasAttr && attr.ClientPid > 4 ? attr.ClientPid : headerPid;
                    RecordStructuredEtwEvent(
                        TelemetryStructuredEtwKind.BitsNotify,
                        clientPid,
                        hasAttr ? attr.ClientStartKey : 0ul,
                        processName: clientPid > 4 ? ResolveProcessName(clientPid) : null,
                        action: "NotifyCmdLine",
                        target: TruncatePreview(program),
                        detail: string.IsNullOrWhiteSpace(parameters) ? null : TruncatePreview(parameters),
                        timestamp,
                        extra: string.IsNullOrWhiteSpace(jobOwner) ? null : TruncatePreview(jobOwner),
                        wakeImmediately: true);
                }

                break;
            }

            case 59: // TransferStarted: transferId(GUID), name(str), Id(GUID), url(str), peer(str), fileTime(8), fileLength(8), bytesTotal(8), bytesTransferred(8)
            case 60: // TransferStopped: transferId(GUID), name(str), Id(GUID), url(str), peer(str), hr(4), fileTime(8), fileLength(8), bytesTotal(8), bytesTransferred(8)
            {
                if (!reader.TrySkip(16) // transferId
                    || !reader.TryReadUnicodeString(out string transferName)
                    || !reader.TryReadGuid(out Guid jobId)
                    || !reader.TryReadUnicodeString(out string url)
                    || !reader.TryReadUnicodeString(out _))
                {
                    return;
                }

                uint hr = 0u;
                if (eventId == 60 && !reader.TryReadUInt32(out hr))
                {
                    return;
                }

                ulong bytesTotal = 0ul;
                ulong bytesTransferred = 0ul;
                if (reader.TrySkip(16)) // fileTime + fileLength
                {
                    _ = reader.TryReadUInt64(out bytesTotal);
                    _ = reader.TryReadUInt64(out bytesTransferred);
                }

                if (!_bitsJobAttributions.TryGetValue(jobId, out BitsJobAttribution attr) || !attr.IsTracked)
                {
                    return;
                }

                RecordStructuredEtwEvent(
                    TelemetryStructuredEtwKind.BitsTransfer,
                    attr.ClientPid > 4 ? attr.ClientPid : headerPid,
                    attr.ClientStartKey,
                    processName: attr.ClientPid > 4 ? ResolveProcessName(attr.ClientPid) : null,
                    action: eventId == 59 ? "TransferStarted" : "TransferStopped",
                    target: TruncatePreview(url),
                    detail: string.IsNullOrWhiteSpace(transferName) ? null : TruncatePreview(transferName),
                    timestamp,
                    extra: string.Create(CultureInfo.InvariantCulture, $"Bytes={bytesTransferred}/{bytesTotal}"),
                    flags: hr);
                break;
            }

            case 4: // JobCompleted: User(str), jobTitle(str), jobId(GUID), jobOwner(str), fileCount(8)
            {
                if (!reader.TryReadUnicodeString(out _)
                    || !reader.TryReadUnicodeString(out string jobTitle)
                    || !reader.TryReadGuid(out Guid jobId)
                    || !reader.TryReadUnicodeString(out string jobOwner)
                    || !reader.TryReadUInt64(out ulong fileCount))
                {
                    return;
                }

                if (_bitsJobAttributions.Remove(jobId, out BitsJobAttribution attr) && attr.IsTracked)
                {
                    RecordStructuredEtwEvent(
                        TelemetryStructuredEtwKind.BitsTransfer,
                        attr.ClientPid > 4 ? attr.ClientPid : headerPid,
                        attr.ClientStartKey,
                        processName: attr.ClientPid > 4 ? ResolveProcessName(attr.ClientPid) : null,
                        action: "JobCompleted",
                        target: string.IsNullOrWhiteSpace(jobTitle) ? attr.JobTitle : TruncatePreview(jobTitle),
                        detail: string.IsNullOrWhiteSpace(jobOwner) ? null : TruncatePreview(jobOwner),
                        timestamp,
                        flags: (uint)Math.Min(fileCount, uint.MaxValue));
                }

                break;
            }
        }
    }

    private bool IsTrackedOrRecentlyExitedClient(int clientPid, ulong clientStartKey)
    {
        if (clientPid <= 4 || IsExcludedProcessId(clientPid))
        {
            return false;
        }

        if (_trackedPidSet.ContainsKey(clientPid) || _trackedPidBitmap.Contains(clientPid))
        {
            return true;
        }

        lock (_stateLock)
        {
            return IsTrackedParentLocked(clientPid, clientStartKey);
        }
    }

    internal void HandleTcpipEvent(
        ushort eventId,
        byte version,
        int headerPid,
        ulong headerStartKey,
        int pointerSize,
        ReadOnlySpan<byte> payload,
        long rawTimestamp)
    {
        var reader = new EtwPayloadReader(payload);
        DateTimeOffset timestamp = ConvertFileTimeTimestamp(rawTimestamp);

        if (eventId == 1008)
        {
            // TcpBindEndpointComplete:
            // v0: LocalAddressLength(4), LocalAddress(bin), Status(4)
            // v1: Endpoint(ptr), LocalAddressLength(4), LocalAddress(bin), Status(4)
            if (headerPid <= 4
                || IsExcludedProcessId(headerPid)
                || (!_trackedPidSet.ContainsKey(headerPid) && !_trackedPidBitmap.Contains(headerPid)))
            {
                return;
            }

            if (version >= 1 && !reader.TrySkip(pointerSize))
            {
                return;
            }

            if (!reader.TryReadUInt32(out uint localAddrLen)
                || localAddrLen > 128u
                || !reader.TryReadBytes((int)localAddrLen, out ReadOnlySpan<byte> localAddrBytes)
                || !reader.TryReadUInt32(out uint status))
            {
                return;
            }

            if (!TryParseSockAddr(localAddrBytes, out string localIp, out ushort localPort) || localPort == 0)
            {
                return;
            }

            RecordStructuredEtwEvent(
                TelemetryStructuredEtwKind.TcpBind,
                headerPid,
                headerStartKey,
                processName: null,
                action: "TcpBind",
                target: localIp,
                detail: string.Create(CultureInfo.InvariantCulture, $"Port={localPort}, Status=0x{status:X8}"),
                timestamp,
                flags: status,
                auxPort: localPort);
            return;
        }

        if (eventId is 1021 or 1034)
        {
            // TcpConnectTcbFailedRoute (1021) / TcpConnectTcbFailure (1034):
            // LocalAddressLength(4), LocalAddress(bin), RemoteAddressLength(4), RemoteAddress(bin),
            // Status(4), ProcessId(4), Compartment(4), Tcb(ptr), [v1: ProcessStartKey(8)]
            if (!reader.TryReadUInt32(out uint localAddrLen)
                || localAddrLen > 128u
                || !reader.TryReadBytes((int)localAddrLen, out ReadOnlySpan<byte> localAddrBytes)
                || !reader.TryReadUInt32(out uint remoteAddrLen)
                || remoteAddrLen > 128u
                || !reader.TryReadBytes((int)remoteAddrLen, out ReadOnlySpan<byte> remoteAddrBytes)
                || !reader.TryReadUInt32(out uint status)
                || !reader.TryReadUInt32(out uint rawPayloadPid))
            {
                return;
            }

            ulong payloadStartKey = 0ul;
            if (version >= 1 && reader.TrySkip(4 + pointerSize) && reader.TryReadUInt64(out ulong rawStartKey))
            {
                payloadStartKey = NormalizeKernelProcessStartKey(rawStartKey);
            }

            // Strictly filter EID 1034 by payload ProcessId (fires in kernel/DPC context).
            int effectivePid = eventId == 1034
                ? unchecked((int)rawPayloadPid)
                : (rawPayloadPid > 4u ? unchecked((int)rawPayloadPid) : headerPid);
            if (effectivePid <= 4
                || IsExcludedProcessId(effectivePid)
                || (!_trackedPidSet.ContainsKey(effectivePid) && !_trackedPidBitmap.Contains(effectivePid)))
            {
                return;
            }

            _ = TryParseSockAddr(localAddrBytes, out _, out ushort localPort);
            if (!TryParseSockAddr(remoteAddrBytes, out string remoteIp, out ushort remotePort))
            {
                return;
            }

            _ = _dnsCache.TryGetValue(remoteIp, out string? domainName);
            ulong effectiveStartKey = payloadStartKey != 0ul
                ? payloadStartKey
                : (effectivePid == headerPid ? headerStartKey : 0ul);

            RecordStructuredEtwEvent(
                TelemetryStructuredEtwKind.TcpConnectFail,
                effectivePid,
                effectiveStartKey,
                processName: null,
                action: eventId == 1021 ? "ConnectRouteFailed" : "ConnectFailed",
                target: remoteIp,
                detail: string.Create(
                    CultureInfo.InvariantCulture,
                    $"RemotePort={remotePort}, LocalPort={localPort}, Status=0x{status:X8}"),
                timestamp,
                extra: domainName,
                flags: status,
                auxPort: remotePort);
        }
    }

    internal static bool TryParseSockAddr(ReadOnlySpan<byte> sockAddr, out string ipAddress, out ushort port)
    {
        ipAddress = string.Empty;
        port = 0;
        if (sockAddr.Length < 8)
        {
            return false;
        }

        ushort family = BinaryPrimitives.ReadUInt16LittleEndian(sockAddr[..2]);
        if (family == 2 && sockAddr.Length >= 8) // AF_INET
        {
            port = BinaryPrimitives.ReadUInt16BigEndian(sockAddr.Slice(2, 2));
            ipAddress = new IPAddress(sockAddr.Slice(4, 4)).ToString();
            return true;
        }

        if (family == 23 && sockAddr.Length >= 24) // AF_INET6
        {
            port = BinaryPrimitives.ReadUInt16BigEndian(sockAddr.Slice(2, 2));
            var ip = new IPAddress(sockAddr.Slice(8, 16));
            if (ip.IsIPv4MappedToIPv6)
            {
                ip = ip.MapToIPv4();
            }

            ipAddress = ip.ToString();
            return true;
        }

        return false;
    }

    private void HandleWatchdogEvent(in EtwRingRecordHeader header, ReadOnlySpan<byte> payload)
    {
        if (header.ProviderId != s_kernelEventTracingProviderId)
        {
            return;
        }

        int actorPid = unchecked((int)header.ProcessId);
        if (actorPid == _currentProcessId || Volatile.Read(ref _stoppingEtw) != 0)
        {
            return;
        }

        var reader = new EtwPayloadReader(payload);
        DateTimeOffset timestamp = ConvertFileTimeTimestamp(header.TimeStamp);
        string? actorName = actorPid > 4 ? ResolveProcessName(actorPid) : null;

        switch (header.EventId)
        {
            case 11: // Session stopped
            case 12: // Session modified
            case 17: // Session security descriptor modified
            {
                // SessionGuid (16) + LoggerMode (4) + SessionName (UnicodeString)
                if (!reader.TrySkip(20) || !reader.TryReadUnicodeString(out string sessionName))
                {
                    return;
                }

                if (!IsOwnedEtwSessionName(sessionName))
                {
                    return;
                }

                string code = header.EventId == 11
                    ? "EtwSessionStoppedExternally"
                    : "EtwProviderSilentlyBlinded";
                string summary = header.EventId == 11
                    ? $"ETW session '{sessionName}' was stopped externally."
                    : $"ETW session '{sessionName}' configuration or security descriptor was modified externally.";

                EmitTierASignal(
                    actorPid,
                    header.ProcessStartKey,
                    actorName,
                    signalCode: code,
                    category: "EtwTamper",
                    severity: TelemetrySignalSeverity.Critical,
                    score: 100,
                    summary: summary,
                    detail: string.Create(
                        CultureInfo.InvariantCulture,
                        $"EventId={header.EventId}, Session={sessionName}, ActorPid={actorPid}"),
                    timestamp,
                    isUrgent: true);

                TryScheduleWatchdogSelfRecovery(sessionName, disabledProviderId: Guid.Empty);
                break;
            }

            case 15: // Provider disabled from session
            {
                // ProviderName (Guid: 16) + SessionName (UnicodeString)
                if (!reader.TryReadGuid(out Guid disabledProviderId)
                    || !reader.TryReadUnicodeString(out string sessionName))
                {
                    return;
                }

                if (!IsOwnedEtwSessionName(sessionName))
                {
                    return;
                }

                if (disabledProviderId == s_kernelFileProviderId
                    && string.Equals(sessionName, _bulkSessionName, StringComparison.OrdinalIgnoreCase)
                    && Volatile.Read(ref _bulkSheddingToggleInProgress) != 0)
                {
                    return;
                }

                EmitTierASignal(
                    actorPid,
                    header.ProcessStartKey,
                    actorName,
                    signalCode: "EtwProviderSilentlyBlinded",
                    category: "EtwTamper",
                    severity: TelemetrySignalSeverity.Critical,
                    score: 100,
                    summary: $"ETW provider {disabledProviderId:D} was disabled from session '{sessionName}'.",
                    detail: string.Create(
                        CultureInfo.InvariantCulture,
                        $"Provider={disabledProviderId:D}, Session={sessionName}, ActorPid={actorPid}"),
                    timestamp,
                    isUrgent: true);

                TryScheduleWatchdogSelfRecovery(sessionName, disabledProviderId);
                break;
            }
        }
    }

    private void TryScheduleWatchdogSelfRecovery(string sessionName, Guid disabledProviderId)
    {
        if (Volatile.Read(ref _disposed) != 0 || !IsTelemetryEnabled)
        {
            return;
        }

        long now = Stopwatch.GetTimestamp();
        long lastRecovery = Volatile.Read(ref _lastWatchdogRecoveryTimestamp);
        if (lastRecovery != 0 && Stopwatch.GetElapsedTime(lastRecovery) < s_watchdogRecoveryCooldown)
        {
            return;
        }

        Volatile.Write(ref _lastWatchdogRecoveryTimestamp, now);
        _ = Task.Run(() => RecoverTamperedEtwSessionBestEffort(sessionName, disabledProviderId));
    }

    /// <summary>One of the agent's own tracing sessions, or one that Windows security components rely on.</summary>
    internal bool IsProtectedEtwSessionName(string? sessionName)
    {
        if (string.IsNullOrWhiteSpace(sessionName))
        {
            return false;
        }

        string trimmed = sessionName.Trim();
        return IsOwnedEtwSessionName(trimmed)
            || trimmed.StartsWith("EventLog-", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("Defender", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("Sysmon", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "NT Kernel Logger", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "Circular Kernel Context Logger", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "Microsoft-Windows-Threat-Intelligence", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "DiagLog", StringComparison.OrdinalIgnoreCase);
    }

    internal bool IsOwnedEtwSessionName(string? sessionName)
    {
        if (string.IsNullOrWhiteSpace(sessionName))
        {
            return false;
        }

        string trimmed = sessionName.Trim();
        return string.Equals(trimmed, _sessionName, StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, _sysProcSessionName, StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, _bulkSessionName, StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, _watchdogSessionName, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Tier A file/pipe probe check that MUST run BEFORE noisy device prefix, directory,
    /// and FILE_OPEN (disposition == 1) filters so pipe enumeration and VM-artifact probes are captured.
    /// </summary>
    internal void InspectTierAFileProbe(
        int processId,
        ulong processStartKey,
        string rawFileName,
        long rawTimestamp,
        uint createOptions = 0u,
        ushort eventId = 12,
        bool isMutation = false)
    {
        if (string.IsNullOrWhiteSpace(rawFileName))
        {
            return;
        }

        ReadOnlySpan<char> rawSpan = rawFileName.AsSpan().Trim();
        DateTimeOffset timestamp = ConvertFileTimeTimestamp(rawTimestamp);
        string? processName = ResolveBulkSourceName(processId, processStartKey);

        // 1. Direct probe against randomized GuestRailTrackerPipeName or GuestAgentDirectory.
        string railPipe = Volatile.Read(ref _railTrackerPipeName);
        if (!string.IsNullOrEmpty(railPipe)
            && rawSpan.StartsWith(@"\Device\NamedPipe\".AsSpan(), StringComparison.OrdinalIgnoreCase)
            && rawSpan[18..].TrimEnd('\\').Equals(railPipe.AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            EmitTierASignal(
                processId,
                processStartKey,
                processName,
                signalCode: "AgentPipeOrPathProbed",
                category: "AgentTamper",
                severity: TelemetrySignalSeverity.Critical,
                score: 95,
                summary: "Tracked process probed GuestAgent RAIL tracker named pipe.",
                detail: rawFileName,
                timestamp,
                isUrgent: true);
            return;
        }

        string? agentDir = Volatile.Read(ref _agentDirectory);
        string? guestVpnDir = Volatile.Read(ref _guestVpnDirectory);
        string? winFspDir = Volatile.Read(ref _winFspInstallDirectory);
        if (!string.IsNullOrEmpty(agentDir)
            || !string.IsNullOrEmpty(guestVpnDir)
            || !string.IsNullOrEmpty(winFspDir))
        {
            // Zero-allocation fast-path guard: skip NormalizeDevicePath for the >99.9% of file
            // events whose NT/DOS path does not contain any monitored infrastructure directory tail.
            bool mayMatchMonitoredDir = rawSpan.IndexOf('/') >= 0
                || MayMatchMonitoredDirectoryTail(rawSpan, agentDir, Volatile.Read(ref _agentDirectoryTail))
                || MayMatchMonitoredDirectoryTail(rawSpan, guestVpnDir, Volatile.Read(ref _guestVpnDirectoryTail))
                || MayMatchMonitoredDirectoryTail(rawSpan, winFspDir, Volatile.Read(ref _winFspInstallDirectoryTail));
            if (mayMatchMonitoredDir)
            {
                string normalizedCandidate = NormalizeDevicePath(rawFileName);
                // Only pure FILE_OPEN (1) without FILE_DELETE_ON_CLOSE (0x1000) or FILE_DIRECTORY_FILE (0x0001)
                // targeting an .exe binary during a bulk process sweep may be suppressed; FILE_SUPERSEDE (0),
                // writes, deletes, renames, directory listings, and CreateNewFile ALWAYS fire unconditionally.
                uint disposition = (createOptions >> 24) & 0xFFu;
                bool isBenignExeMetadataSweep = !isMutation
                    && eventId == 12
                    && disposition == 1u
                    && (createOptions & 0x00001001u) == 0u
                    && normalizedCandidate.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                    && IsCallerDoingBulkProcessSweep(processId, timestamp.UtcTicks);

                if (!string.IsNullOrEmpty(agentDir) && IsSameOrUnderDirectory(normalizedCandidate, agentDir))
                {
                    if (isBenignExeMetadataSweep)
                    {
                        return;
                    }

                    // When ShellExecuteExW launches a first-party MSIX App Execution Alias (such as
                    // Windows 11 Store Notepad) from RailProcessLauncher, Windows AppModel inspects
                    // the launching parent executable path itself. Suppress only that exact read by
                    // an immutable TrustedInstaller-owned WindowsApps\Microsoft.* process.
                    string? currentExePath = Environment.ProcessPath;
                    if (!isMutation
                        && !string.IsNullOrWhiteSpace(currentExePath)
                        && string.Equals(normalizedCandidate, currentExePath, StringComparison.OrdinalIgnoreCase)
                        && IsImmutableMicrosoftWindowsAppProcess(processId))
                    {
                        return;
                    }

                    EmitTierASignal(
                        processId,
                        processStartKey,
                        processName,
                        signalCode: "AgentPipeOrPathProbed",
                        category: "AgentTamper",
                        severity: TelemetrySignalSeverity.Critical,
                        score: 95,
                        summary: isMutation
                            ? "Tracked process attempted to modify or delete GuestAgent installation files."
                            : "Tracked process probed GuestAgent installation directory.",
                        detail: normalizedCandidate,
                        timestamp,
                        isUrgent: true);
                    return;
                }

                if (!string.IsNullOrEmpty(guestVpnDir) && IsSameOrUnderDirectory(normalizedCandidate, guestVpnDir))
                {
                    if (isBenignExeMetadataSweep)
                    {
                        return;
                    }

                    EmitTierASignal(
                        processId,
                        processStartKey,
                        processName,
                        signalCode: "AgentPipeOrPathProbed",
                        category: "AgentTamper",
                        severity: TelemetrySignalSeverity.Critical,
                        score: 95,
                        summary: isMutation
                            ? "Tracked process attempted to modify or delete guest VPN tunnel files."
                            : "Tracked process probed guest VPN tunnel runtime directory.",
                        detail: normalizedCandidate,
                        timestamp,
                        isUrgent: true);
                    return;
                }

                if (!string.IsNullOrEmpty(winFspDir) && IsSameOrUnderDirectory(normalizedCandidate, winFspDir))
                {
                    if (isBenignExeMetadataSweep)
                    {
                        return;
                    }

                    EmitTierASignal(
                        processId,
                        processStartKey,
                        processName,
                        signalCode: "AgentPipeOrPathProbed",
                        category: "AgentTamper",
                        severity: TelemetrySignalSeverity.High,
                        score: 85,
                        summary: isMutation
                            ? "Tracked process attempted to modify or delete WinFsp runtime files."
                            : "Tracked process probed WinFsp runtime installation directory.",
                        detail: normalizedCandidate,
                        timestamp,
                        isUrgent: true);
                    return;
                }
            }
        }

        if (isMutation)
        {
            return;
        }

        // 2. NamedPipe root enumeration (\Device\NamedPipe or \Device\NamedPipe\).
        if (rawSpan.Equals(@"\Device\NamedPipe".AsSpan(), StringComparison.OrdinalIgnoreCase)
            || rawSpan.Equals(@"\Device\NamedPipe\".AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            EmitTierASignal(
                processId,
                processStartKey,
                processName,
                signalCode: "NamedPipeDirectoryEnumerated",
                category: "PipeProbe",
                severity: TelemetrySignalSeverity.Medium,
                score: 35,
                summary: "Tracked process enumerated the NamedPipe device directory.",
                detail: rawFileName,
                timestamp,
                isUrgent: false);
            return;
        }

        // 3. Foreign VM/sandbox named pipe or volume driver file probes (VBox*, Sbie*, vmhgfs.sys, etc.).
        for (int i = 0; i < s_foreignVmPipePrefixes.Length; i++)
        {
            if (rawSpan.StartsWith(s_foreignVmPipePrefixes[i].AsSpan(), StringComparison.OrdinalIgnoreCase))
            {
                EmitTierASignal(
                    processId,
                    processStartKey,
                    processName,
                    signalCode: "ForeignVmArtifactProbed",
                    category: "VmFileProbe",
                    severity: TelemetrySignalSeverity.High,
                    score: 45,
                    summary: "Tracked process probed a foreign VM/sandbox named pipe.",
                    detail: rawFileName,
                    timestamp,
                    isUrgent: false);
                return;
            }
        }

        for (int i = 0; i < s_foreignVmDriverFileSuffixes.Length; i++)
        {
            if (rawSpan.EndsWith(s_foreignVmDriverFileSuffixes[i].AsSpan(), StringComparison.OrdinalIgnoreCase))
            {
                EmitTierASignal(
                    processId,
                    processStartKey,
                    processName,
                    signalCode: "ForeignVmArtifactProbed",
                    category: "VmFileProbe",
                    severity: TelemetrySignalSeverity.High,
                    score: 45,
                    summary: "Tracked process probed a foreign VM/sandbox driver file.",
                    detail: rawFileName,
                    timestamp,
                    isUrgent: false);
                return;
            }
        }

        // Catch any VBox*.sys driver probe generically as well.
        int lastSlash = rawSpan.LastIndexOf('\\');
        ReadOnlySpan<char> leafName = lastSlash >= 0 ? rawSpan[(lastSlash + 1)..] : rawSpan;
        if (leafName.StartsWith("VBox".AsSpan(), StringComparison.OrdinalIgnoreCase)
            && leafName.EndsWith(".sys".AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            EmitTierASignal(
                processId,
                processStartKey,
                processName,
                signalCode: "ForeignVmArtifactProbed",
                category: "VmFileProbe",
                severity: TelemetrySignalSeverity.High,
                score: 45,
                summary: "Tracked process probed a foreign VM/sandbox driver file.",
                detail: rawFileName,
                timestamp,
                isUrgent: false);
        }
    }

    internal void InspectTierARegistryProbe(
        int processId,
        ulong processStartKey,
        string rawKeyPath,
        uint ntStatus,
        long rawTimestamp,
        ushort eventId = 2,
        bool isMutation = false,
        bool isNewKey = false)
    {
        if (string.IsNullOrWhiteSpace(rawKeyPath))
        {
            return;
        }

        DateTimeOffset timestamp = ConvertFileTimeTimestamp(rawTimestamp);
        string? processName = ResolveBulkSourceName(processId, processStartKey);
        string agentService = Volatile.Read(ref _agentServiceName);

        if (!isMutation && eventId == 2)
        {
            RecordCallerServiceKeyEnum(processId, rawKeyPath, agentService, timestamp.UtcTicks);
        }

        // 1. Access to GuestAgent service key or WMI\Autologger (ETW persistence/tamper target).
        bool touchesAgentService = !string.IsNullOrEmpty(agentService)
            && rawKeyPath.Contains(@"\Services\", StringComparison.OrdinalIgnoreCase)
            && rawKeyPath.Contains(agentService, StringComparison.OrdinalIgnoreCase);
        bool touchesAutologger = rawKeyPath.Contains(AutologgerKeyPart, StringComparison.OrdinalIgnoreCase);
        if (touchesAutologger && !touchesAgentService)
        {
            string? entry = GetActiveAutologgerEntry(rawKeyPath);
            if (isNewKey)
            {
                RememberAddedAutologger(entry);
            }

            if (OnlyAddsToAutologgers(entry, isMutation))
            {
                if (eventId == 2)
                {
                    var visitor = new AgentCaller(processId, processStartKey, processName, timestamp, TelemetrySource.LiveKernel);
                    ReportAgentKeyObserved(visitor, AutologgerReadCategory, rawKeyPath, ntStatus);
                }

                return;
            }
        }

        if (touchesAgentService || touchesAutologger)
        {
            // Changing anything here is tampering, and so is asking for the right to. The event does not show the
            // rights, so an open waits for the API hook to say that it was only for reading, also when it was
            // refused: a list of all services runs into the agent's protected subkeys. One that found no key gives
            // the caller nothing. Windows looks for a \Performance subkey below every service when a program lists
            // performance counters.
            bool isPerformanceKey = touchesAgentService
                && !touchesAutologger
                && MatchesRegistrySubkeySegment(rawKeyPath, string.Concat(@"\Services\", agentService, @"\Performance"));
            var caller = new AgentCaller(processId, processStartKey, processName, timestamp, TelemetrySource.LiveKernel);
            if (isMutation || eventId != 2)
            {
                ReportAgentKeyTamper(caller, touchesAgentService, isMutation, rawKeyPath, ntStatus);
                return;
            }

            bool isRefused = ntStatus == StatusAccessDeniedNt;
            string observedCategory = isPerformanceKey ? "PerfCounter"
                : touchesAutologger ? AutologgerReadCategory
                : IsCallerDoingBulkServiceKeySweep(processId, timestamp.UtcTicks) ? "Enumeration"
                : AgentAccessCategory;
            if ((ntStatus == 0u && observedCategory is AutologgerReadCategory or AgentAccessCategory)
                || (isRefused && !isPerformanceKey))
            {
                HoldAgentOpen(
                    new AgentOpenRequest(caller, TargetPid: 0, TargetThreadId: null, DesiredAccess: 0u, ntStatus)
                    {
                        KeyPath = rawKeyPath,
                        KeyCategory = observedCategory,
                    },
                    givesHandleCopyRight: false);
                return;
            }

            ReportAgentKeyObserved(caller, observedCategory, rawKeyPath, ntStatus);
        }

        if (!isMutation && eventId == 2 && ntStatus is 0u or StatusAccessDeniedNt)
        {
            // Uses up the hook record of this open, so that it cannot explain another key with the same last part.
            _ = Volatile.Read(ref _hookEvidence)?.TryConfirmKeyRead(processId, processStartKey, rawKeyPath, timestamp);
        }

        if (isMutation || touchesAgentService || touchesAutologger)
        {
            return;
        }

        // 2. Direct probes on Hyper-V guest parameters or WinFsp installation registry keys
        //    (checked outside StatusObjectNameNotFound because these keys exist in a Hyper-V / WinFsp guest).
        //    Deliberately excludes \Enum\VMBUS to avoid PnP/WMI noise.
        if (MatchesRegistrySubkeySegment(rawKeyPath, @"\Microsoft\Virtual Machine\Guest\Parameters"))
        {
            EmitTierASignal(
                processId,
                processStartKey,
                processName,
                signalCode: "HyperVGuestParametersProbed",
                category: "HyperVRegistryProbe",
                severity: TelemetrySignalSeverity.Medium,
                score: 70,
                summary: "Tracked process queried Hyper-V Guest Parameters registry key.",
                detail: string.Create(
                    CultureInfo.InvariantCulture,
                    $"Key={NormalizeRegistryPath(rawKeyPath)}, Status=0x{ntStatus:X8}"),
                timestamp,
                isUrgent: false);
            return;
        }

        if (MatchesRegistrySubkeySegment(rawKeyPath, @"\SOFTWARE\WinFsp")
            || MatchesRegistrySubkeySegment(rawKeyPath, @"\SOFTWARE\WOW6432Node\WinFsp"))
        {
            EmitTierASignal(
                processId,
                processStartKey,
                processName,
                signalCode: "WinFspRegistryProbed",
                category: "WinFspRegistryProbe",
                severity: TelemetrySignalSeverity.Medium,
                score: 65,
                summary: "Tracked process queried WinFsp installation registry key.",
                detail: string.Create(
                    CultureInfo.InvariantCulture,
                    $"Key={NormalizeRegistryPath(rawKeyPath)}, Status=0x{ntStatus:X8}"),
                timestamp,
                isUrgent: false);
            return;
        }

        // 3. STATUS_OBJECT_NAME_NOT_FOUND probe on foreign VM/sandbox registry keys.
        if (ntStatus == StatusObjectNameNotFound)
        {
            for (int i = 0; i < s_foreignVmRegistryMarkers.Length; i++)
            {
                if (rawKeyPath.Contains(s_foreignVmRegistryMarkers[i], StringComparison.OrdinalIgnoreCase))
                {
                    EmitTierASignal(
                        processId,
                        processStartKey,
                        processName,
                        signalCode: "ForeignVmRegistryProbed",
                        category: "VmRegistryProbe",
                        severity: TelemetrySignalSeverity.High,
                        score: 45,
                        summary: "Tracked process probed a missing foreign VM/sandbox registry key.",
                        detail: NormalizeRegistryPath(rawKeyPath),
                        timestamp,
                        isUrgent: false);
                    return;
                }
            }
        }
    }

    private static bool IsSameOrUnderDirectory(string candidatePath, string directoryPath)
    {
        return candidatePath.StartsWith(directoryPath, StringComparison.OrdinalIgnoreCase)
            && (candidatePath.Length == directoryPath.Length || candidatePath[directoryPath.Length] == '\\');
    }

    private static bool MatchesRegistrySubkeySegment(string rawKeyPath, string subkeyMarker)
    {
        int index = rawKeyPath.IndexOf(subkeyMarker, StringComparison.OrdinalIgnoreCase);
        if (index < 0)
        {
            return false;
        }

        int afterIndex = index + subkeyMarker.Length;
        return afterIndex == rawKeyPath.Length || rawKeyPath[afterIndex] == '\\';
    }

    internal void InspectTierAWmiQuery(
        int clientPid,
        string operation,
        long rawTimestamp)
    {
        if (clientPid <= 4
            || IsExcludedProcessId(clientPid)
            || !_trackedPidSet.ContainsKey(clientPid)
            || string.IsNullOrWhiteSpace(operation))
        {
            return;
        }

        for (int i = 0; i < s_wmiAntiVmQueryMarkers.Length; i++)
        {
            if (operation.Contains(s_wmiAntiVmQueryMarkers[i], StringComparison.OrdinalIgnoreCase))
            {
                ulong startKey = ResolveActiveStartKey(clientPid);
                EmitTierASignal(
                    clientPid,
                    startKey,
                    ResolveProcessName(clientPid),
                    signalCode: "WmiAntiVmQuery",
                    category: "WmiRecon",
                    severity: TelemetrySignalSeverity.Medium,
                    score: 35,
                    summary: "Tracked process issued an anti-VM WMI query.",
                    detail: operation.Length > 512 ? operation[..512] : operation,
                    ConvertFileTimeTimestamp(rawTimestamp),
                    isUrgent: false);
                return;
            }
        }
    }

    internal void InspectTierACommandLine(
        int processId,
        ulong processStartKey,
        string? imageName,
        string? commandLine,
        DateTimeOffset timestampUtc)
    {
        if (processId <= 4
            || IsExcludedProcessId(processId)
            || string.IsNullOrWhiteSpace(commandLine))
        {
            return;
        }

        InspectDotNetEtwTamperCommandLine(
            processId,
            processStartKey,
            imageName,
            commandLine,
            timestampUtc);

        if (TamperCommandLine.IsTampering(imageName, commandLine, Volatile.Read(ref _agentServiceName)))
        {
            EmitTierASignal(
                processId,
                processStartKey,
                imageName ?? ResolveProcessName(processId),
                signalCode: "TamperCommandExecuted",
                category: "AgentTamper",
                severity: TelemetrySignalSeverity.Critical,
                score: 90,
                summary: "Tracked process executed a telemetry or service tampering command.",
                detail: commandLine.Length > 512 ? commandLine[..512] : commandLine,
                timestampUtc,
                isUrgent: true);
            return;
        }

        for (int i = 0; i < s_reconCommandMarkers.Length; i++)
        {
            if (commandLine.Contains(s_reconCommandMarkers[i], StringComparison.OrdinalIgnoreCase))
            {
                EmitTierASignal(
                    processId,
                    processStartKey,
                    imageName ?? ResolveProcessName(processId),
                    signalCode: "ReconCommandExecuted",
                    category: "CommandLineRecon",
                    severity: TelemetrySignalSeverity.Medium,
                    score: 35,
                    summary: "Tracked process executed an environment or session reconnaissance command.",
                    detail: commandLine.Length > 512 ? commandLine[..512] : commandLine,
                    timestampUtc,
                    isUrgent: false);
                return;
            }
        }
    }

    private void EmitTierASignal(
        int processId,
        ulong processStartKey,
        string? processName,
        string signalCode,
        string category,
        TelemetrySignalSeverity severity,
        int score,
        string summary,
        string? detail,
        DateTimeOffset timestampUtc,
        bool isUrgent,
        TelemetrySource source = TelemetrySource.LiveKernel,
        bool dedupePerCategory = false)
    {
        ulong effectiveKey = processStartKey != 0
            ? processStartKey
            : (processId > 0 ? ResolveActiveStartKeyOrSynthetic(processId) : 0ul);

        int effectiveScore = score;
        lock (_stateLock)
        {
            if (_emittedSignals.Count >= MaxSignalDedupeEntries)
            {
                _emittedSignals.Clear();
                _categoryScores.Clear();
            }

            var dedupeKey = new SignalDedupeKey(
                effectiveKey,
                dedupePerCategory ? string.Concat(signalCode, "/", category) : signalCode);
            if (!_emittedSignals.Add(dedupeKey))
            {
                return;
            }

            // Enforce per-category score cap of 40 points on probing/recon categories to eliminate spam loops,
            // while allowing direct Critical tamper attacks and preserving the first High signal's score.
            // An open of the agent that may still turn out to be an attack is not a probe and has to be seen.
            if (severity < TelemetrySignalSeverity.Critical && signalCode != AgentOpenedDuringScanCode)
            {
                var catKey = new SignalCategoryKey(effectiveKey, category);
                _ = _categoryScores.TryGetValue(catKey, out int currentCatScore);
                if (currentCatScore >= ProbingCategoryScoreCap)
                {
                    return;
                }

                if (currentCatScore > 0)
                {
                    int remaining = ProbingCategoryScoreCap - currentCatScore;
                    effectiveScore = Math.Min(score, remaining);
                    if (effectiveScore <= 0)
                    {
                        return;
                    }
                }

                _categoryScores[catKey] = currentCatScore + effectiveScore;
            }
        }

        RecordSecuritySignal(
            new TelemetrySecuritySignal(
                Sequence: 0,
                TimestampUtc: timestampUtc,
                SignalCode: signalCode,
                Category: category,
                Severity: severity,
                TrustLevel: TelemetryTrustLevel.GuestReported,
                Score: effectiveScore,
                Summary: summary,
                Detail: detail,
                ProcessName: processName,
                ProcessId: processId,
                ProcessStartKey: processStartKey,
                Source: source),
            isUrgent: isUrgent);
    }

    private ulong ResolveActiveStartKey(int processId)
    {
        lock (_stateLock)
        {
            return _activeStartKeyByPid.TryGetValue(processId, out ulong key) ? key : 0ul;
        }
    }

    private ulong ResolveActiveStartKeyOrSynthetic(int processId)
    {
        ulong key = ResolveActiveStartKey(processId);
        return key != 0 ? key : GetSyntheticInstanceKey(processId);
    }

    private void ExtractPendingProcessIconsBestEffort()
    {
        List<string>? pathsToExtract = null;
        lock (_stateLock)
        {
            if (_pendingIconPaths.Count > 0
                && _iconPngByPath.Count < MaxIconCacheEntries
                && _attemptedIconPaths.Count < MaxAttemptedIconPaths)
            {
                foreach (string imagePath in _pendingIconPaths)
                {
                    if (_attemptedIconPaths.Contains(imagePath))
                    {
                        continue;
                    }

                    pathsToExtract ??= new List<string>(MaxIconExtractionsPerDrain);
                    pathsToExtract.Add(imagePath);
                    if (pathsToExtract.Count >= MaxIconExtractionsPerDrain
                        || _attemptedIconPaths.Count + pathsToExtract.Count >= MaxAttemptedIconPaths)
                    {
                        break;
                    }
                }

                if (pathsToExtract is not null)
                {
                    for (int i = 0; i < pathsToExtract.Count; i++)
                    {
                        _ = _pendingIconPaths.Remove(pathsToExtract[i]);
                    }
                }
                else
                {
                    _pendingIconPaths.Clear();
                }
            }
        }

        if (pathsToExtract is null)
        {
            return;
        }

        var extractedIcons = new List<(string Path, string? PngBase64)>(pathsToExtract.Count);
        for (int i = 0; i < pathsToExtract.Count; i++)
        {
            string path = pathsToExtract[i];
            string? pngBase64 = ProcessIconExtractor.TryExtractIconPngBase64(path);
            extractedIcons.Add((path, pngBase64));
        }

        lock (_stateLock)
        {
            for (int i = 0; i < extractedIcons.Count; i++)
            {
                (string path, string? pngBase64) = extractedIcons[i];
                if (_attemptedIconPaths.Count < MaxAttemptedIconPaths)
                {
                    _ = _attemptedIconPaths.Add(path);
                }

                if (!string.IsNullOrEmpty(pngBase64) && _iconPngByPath.Count < MaxIconCacheEntries)
                {
                    _ = _iconPngByPath.TryAdd(path, pngBase64);
                }
            }
        }
    }

    private void EnsureSortedProcessesLocked()
    {
        if (!_processesDirty)
        {
            return;
        }

        var sorted = new TelemetryProcessRecord[_processesByInstanceKey.Count];
        int index = 0;
        foreach (TelemetryProcessRecord record in _processesByInstanceKey.Values)
        {
            sorted[index++] = record;
        }

        Array.Sort(sorted, CompareProcessRecordOrder);
        _cachedSortedProcesses = sorted;
        _processesDirty = false;
        if (_processRevision > 0 || sorted.Length > 0)
        {
            _processRevision++;
        }
    }

    private Dictionary<string, string>? CollectUnsentIconsLocked()
    {
        if (_iconPngByPath.Count == 0)
        {
            return null;
        }

        Dictionary<string, string>? iconsToSend = null;
        foreach (KeyValuePair<string, string> entry in _iconPngByPath)
        {
            if (iconsToSend is { Count: >= MaxDrainIconsPerBatch })
            {
                break;
            }

            if (_sentIconPaths.Add(entry.Key))
            {
                iconsToSend ??= new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                iconsToSend[entry.Key] = entry.Value;
            }
        }

        return iconsToSend is { Count: > 0 } ? iconsToSend : null;
    }

    /// <summary>
    /// Prunes expired exited-parent grace entries and dead tracked PIDs WITHOUT holding
    /// <see cref="_stateLock"/> across Win32 <c>OpenProcess</c>/<c>GetExitCodeProcess</c> calls.
    /// </summary>
    private void PruneExitedTrackedProcessesLockFree()
    {
        bool etwActive = IsEtwSessionActive;
        long lastPrune = Volatile.Read(ref _lastPruneTimestamp);
        if (etwActive && lastPrune != 0 && Stopwatch.GetElapsedTime(lastPrune) < s_etwPruneRateLimit)
        {
            return;
        }

        Volatile.Write(ref _lastPruneTimestamp, Stopwatch.GetTimestamp());

        List<int>? aliveSnapshot = null;
        lock (_stateLock)
        {
            PruneExpiredExitedParentsLocked();
            if (_aliveTrackedPids.Count > 0)
            {
                aliveSnapshot = new List<int>(_aliveTrackedPids.Count);
                foreach (int pid in _aliveTrackedPids)
                {
                    aliveSnapshot.Add(pid);
                }
            }
        }

        if (aliveSnapshot is null)
        {
            return;
        }

        List<int>? exited = null;
        for (int i = 0; i < aliveSnapshot.Count; i++)
        {
            int pid = aliveSnapshot[i];
            if (!IsProcessAlive(pid))
            {
                exited ??= [];
                exited.Add(pid);
            }
        }

        if (exited is null)
        {
            return;
        }

        bool signaledZero = false;
        DateTimeOffset now = DateTimeOffset.UtcNow;
        lock (_stateLock)
        {
            for (int i = 0; i < exited.Count; i++)
            {
                int pid = exited[i];
                if (!_aliveTrackedPids.Remove(pid))
                {
                    continue;
                }

                ulong startKey = _activeStartKeyByPid.GetValueOrDefault(pid);
                RecordRecentlyExitedTrackedParentLocked(pid, startKey, endedAtUtc: now);
                bool wasHeadless = _headlessExecTrackedPids.Remove(pid);
                _ = _trackedPids.Remove(pid);
                RemoveTrackedPid(pid);
                _ = _explorerPids.Remove(pid);
                _ = _packageByPid.Remove(pid);
                _ = _processNameCache.TryRemove(pid, out _);

                ulong instKey = _activeInstanceKeyByPid.Remove(pid, out ulong activeKey)
                    ? activeKey
                    : GetSyntheticInstanceKey(pid);
                _ = _activeStartKeyByPid.Remove(pid);
                if (wasHeadless)
                {
                    _recentlyExitedHeadlessExecPids.Add(pid);
                }

                MarkStoppedPidLocked(pid);

                if (_processesByInstanceKey.TryGetValue(instKey, out TelemetryProcessRecord? existing) && existing.IsAlive)
                {
                    _processesByInstanceKey[instKey] = existing with
                    {
                        IsAlive = false,
                        ExitedAtUtc = existing.ExitedAtUtc ?? now,
                    };
                    _processesDirty = true;
                }
            }

            if (_aliveTrackedPids.Count == 0 || CountNonExecAliveTrackedPidsLocked() == 0)
            {
                signaledZero = true;
            }
        }

        if (signaledZero)
        {
            SignalActiveTrackedZero();
        }
    }
}
