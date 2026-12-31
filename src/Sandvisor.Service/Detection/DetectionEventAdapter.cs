using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Text;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Orchestration;

namespace Sandvisor.Service.Detection;

internal sealed record HookCoincidenceSignal(
    string RuleId,
    string GroupKey,
    string Title,
    string Detail,
    TelemetrySignalSeverity Severity,
    int ProcessId,
    ulong ProcessStartKey,
    string? LeadActor,
    string ExecutionTreeGroup,
    DateTimeOffset TimestampUtc,
    IReadOnlyList<string> AttckIds,
    IReadOnlyList<string> MaliciousAxes,
    bool IsStrong);

internal sealed record ProcessTreeResolution(
    string ExecutionTreeGroup,
    bool IsCrossProcess,
    string? LeadActor,
    string? InstanceKey,
    ulong ResolvedStartKey);

/// <summary>
/// Translates guest telemetry batches, authoritative host feeds (VPN/WFP/Audit/MemoryUnmapper),
/// and offline VHDX/Registry hive diffs into validated <see cref="OpenEvent"/> streams for
/// <see cref="AstaRuleBatchEvaluator"/>. Tracks <c>ExecutionTreeGroup</c> (rooted at the first
/// non-shell/non-browser payload process with <c>CreatorProcessId</c> bridging for WMI/SCM/Task
/// breakaways), maintains the 500 ms cross-batch <c>HookCoincidence</c> ring (up to 64 signals/slice),
/// and extracts strictly sanitized whitelisted API arguments (<c>opencl.dll</c>/<c>nvcuda.dll</c>,
/// <c>stratum_jsonrpc</c>, <c>smb_admin_share</c>, <c>FSCTL_DELETE_USN_JOURNAL</c>, <c>lsass_target</c>,
/// <c>callerTrustTier</c>).
/// </summary>
internal sealed class DetectionEventAdapter
{
    public const string HostAuditGroup = "HOST_AUDIT";
    public const int MaxExecutionTreeDepth = 6;
    public const int MaxCoincidenceSignalsPerSlice = 64;

    private const int MaxTrackedProcesses = 4_096;
    private const int ProcessEvictionBatchSize = 512;
    private const int MaxDroppedExecutableAttributionEntries = 512;
    private static readonly TimeSpan s_droppedExecutableAttributionWindow = TimeSpan.FromMinutes(10);
    private const int MaxHookCoincidenceRingEntries = 256;
    private const int MaxGuestNetworkAttributionEntries = 512;
    private const int MaxPendingHostNetworkEntries = 256;
    private const int MaxTaintedContainers = 256;
    private const int MaxUnbackedSpawnedChildren = 256;
    private const int MaxWfpBlockedWindowEntries = 512;
    private const int WfpBurstEventThreshold = 10;
    private const int WfpBurstDistinctEndpointThreshold = 5;
    private const int WfpLanBreachAttemptThreshold = 5;
    private const long WfpExfilBytesThreshold = 65_536L;
    private const int MaxFieldChars = 16_384;

    // PROCESS_VM_READ, MAXIMUM_ALLOWED, GENERIC_ALL, and GENERIC_READ
    private const uint ProcessReadAccessMask = 0x0010u | 0x0200_0000u | 0x1000_0000u | 0x8000_0000u;

    // PROCESS_DUP_HANDLE. A program that gets it on LSASS can copy the handles LSASS holds, but a refused request
    // for it is no attempt to read memory.
    private const uint ProcessDuplicateHandleAccess = 0x0040u;

    // TOKEN_DUPLICATE, TOKEN_IMPERSONATE, MAXIMUM_ALLOWED, and GENERIC_ALL
    private const uint TokenTakeoverAccessMask = 0x0002u | 0x0004u | 0x0200_0000u | 0x1000_0000u;
    private const string AccessDeniedCode = "0xC0000022";
    private const string LsassDeniedTag = "lsass_read_denied";
    private const string LsassDeniedScanTag = "lsass_read_denied_scan";
    private const int MaxApiPathChars = 512;

    // Privileges in the hook's enabledPrivs mask, where bit n stands for privilege LUID n.
    private const uint TcbPrivilegeMask = 1u << 7;
    private const uint LoadDriverPrivilegeMask = 1u << 10;
    private const uint BackupPrivilegeMask = 1u << 17;
    private const uint RestorePrivilegeMask = 1u << 18;
    private const uint DebugPrivilegeMask = 1u << 20;
    private const uint HighValueAdministratorPrivilegeMask =
        LoadDriverPrivilegeMask | BackupPrivilegeMask | RestorePrivilegeMask | DebugPrivilegeMask;
    private const uint HighValuePrivilegeMask = TcbPrivilegeMask | HighValueAdministratorPrivilegeMask;

    private const uint ApiEventFlagHwbpContext = 0x0800u;
    private const double HostNetworkAttributionWindowMs = 3_000.0;
    private static readonly TimeSpan s_hookCoincidenceWindow = TimeSpan.FromMilliseconds(500);
    private static readonly TimeSpan s_wfpBurstWindow = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan s_wfpSignalCooldown = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan s_etwTaintedChildWindow = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan s_unbackedChildAttributionWindow = TimeSpan.FromSeconds(15);

    private sealed class TrackedProcessNode
    {
        public required int ProcessId { get; init; }

        public required ulong ProcessStartKey { get; init; }

        public required string ImageName { get; set; }

        public string? ImagePath { get; set; }

        public required DateTimeOffset StartedAtUtc { get; init; }

        public required string ExecutionTreeGroup { get; set; }

        public required int Depth { get; set; }

        /// <summary>Whether only the parent that the process names is known, and not yet who created it.</summary>
        public bool IsStartPending { get; set; }

        public required bool IsShellOrBrowserContainer { get; init; }

        public required string InstanceKey { get; init; }

        public bool IsAlive { get; set; }

        public (int Pid, ulong Key)? ParentKey { get; set; }

        public int ChildCount { get; set; }

        public long InsertionOrder { get; init; }
    }

    private readonly record struct WfpBlockedObservation(
        DateTimeOffset TimestampUtc,
        string Endpoint,
        ushort Port,
        bool IsPrivateIp,
        long BytesSent);

    private readonly record struct GuestNetworkAttributionEntry(
        long ArrivalMonoTicks,
        DateTimeOffset TimestampUtc,
        string Protocol,
        string DstIp,
        ushort DstPort,
        ushort SrcPort,
        int ProcessId,
        ulong ProcessStartKey,
        string? ProcessName,
        string ExecutionTreeGroup);

    private readonly record struct PendingHostNetworkEntry(
        long ArrivalMonoTicks,
        TelemetryNetworkEvent NetworkEvent);

    private readonly record struct TaintedContainerEdge(
        string InjectorClusterId,
        DateTimeOffset TaintedAtUtc,
        bool FromApiHook);

    private readonly record struct HookRingObservation(
        DateTimeOffset TimestampUtc,
        int ProcessId,
        ulong ProcessStartKey,
        int TargetPid,
        string ApiName,
        string Category,
        uint CallerTrustTier,
        HookCoincidenceTrait Traits);

    [Flags]
    private enum HookCoincidenceTrait
    {
        None = 0,
        RemoteMemoryWrite = 1 << 0,
        ThreadOrApcStart = 1 << 1,
    }

    private static readonly HashSet<string> s_shellOrBrowserContainers = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "conhost.exe",
        "windowsterminal.exe",
        "openconsole.exe",
        "svchost.exe",
        "services.exe",
        "wininit.exe",
        "winlogon.exe",
        "sihost.exe",
        "taskhostw.exe",
        "runtimebroker.exe",
        "wmiprvse.exe",
        "dllhost.exe",
        "mmc.exe",
        "taskeng.exe",
        "sysdisp.exe",
        "sandvisor.guestagent.exe",
        "userinit.exe",
        "msedge.exe",
        "chrome.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
        "vivaldi.exe",
        "iexplore.exe",
    };

    private static readonly string[] s_stratumIndicators =
    [
        "stratum+tcp://",
        "stratum+ssl://",
        "stratum2+tcp://",
        "stratum2+ssl://",
        "mining.subscribe",
        "mining.authorize",
        "mining.submit",
        "mining.notify",
        "mining.set_difficulty",
    ];

    private static readonly HashSet<string> s_goShellCmdExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe",
        "cmd",
        "powershell.exe",
        "powershell",
        "pwsh.exe",
        "pwsh",
        "wmic.exe",
        "wmic",
        "certutil.exe",
        "certutil",
        "mshta.exe",
        "mshta",
    };

    private static readonly HashSet<string> s_edgeCanonicalBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "msedge.exe",
        "msedgewebview2.exe",
        "elevation_service.exe",
        "identity_helper.exe",
        "MicrosoftEdgeUpdate.exe",
        "msedge_proxy.exe",
        "pwahelper.exe",
        "ie_to_edge_stub.exe",
        "cookie_exporter.exe",
    };

    private static readonly string[] s_edgeCanonicalRoots =
    [
        @"C:\Program Files (x86)\Microsoft\Edge\",
        @"C:\Program Files\Microsoft\Edge\",
        @"C:\Program Files (x86)\Microsoft\EdgeWebView\",
        @"C:\Program Files\Microsoft\EdgeWebView\",
        @"C:\Program Files (x86)\Microsoft\EdgeCore\",
        @"C:\Program Files\Microsoft\EdgeCore\",
        @"C:\Program Files (x86)\Microsoft\EdgeUpdate\",
        @"C:\Program Files\Microsoft\EdgeUpdate\",
        @"C:\Program Files (x86)\Microsoft\Edge Beta\",
        @"C:\Program Files (x86)\Microsoft\Edge Dev\",
        @"C:\Program Files (x86)\Microsoft\Edge SxS\",
    ];

    private static readonly HashSet<string> s_chromeCanonicalBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome.exe",
        "elevation_service.exe",
        "GoogleUpdate.exe",
        "GoogleCrashHandler.exe",
        "GoogleCrashHandler64.exe",
        "chrome_proxy.exe",
        "chrmstp.exe",
        "updater.exe",
    };

    private static readonly string[] s_chromeCanonicalRoots =
    [
        @"C:\Program Files\Google\Chrome\",
        @"C:\Program Files (x86)\Google\Chrome\",
        @"C:\Program Files\Google\Update\",
        @"C:\Program Files (x86)\Google\Update\",
        @"C:\Program Files\Google\GoogleUpdater\",
        @"C:\Program Files (x86)\Google\GoogleUpdater\",
    ];

    private static readonly HashSet<string> s_braveCanonicalBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "brave.exe",
        "elevation_service.exe",
        "BraveUpdate.exe",
        "BraveCrashHandler.exe",
        "BraveCrashHandler64.exe",
        "chrmstp.exe",
    };

    private static readonly string[] s_braveCanonicalRoots =
    [
        @"C:\Program Files\BraveSoftware\",
        @"C:\Program Files (x86)\BraveSoftware\",
    ];

    private static readonly HashSet<string> s_operaCanonicalBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "opera.exe",
        "opera_autoupdate.exe",
        "opera_crashreporter.exe",
        "assistant.exe",
    };

    private static readonly string[] s_operaCanonicalRoots =
    [
        @"C:\Program Files\Opera\",
        @"C:\Program Files (x86)\Opera\",
    ];

    private static readonly HashSet<string> s_firefoxCanonicalBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "firefox.exe",
        "updater.exe",
        "maintenanceservice.exe",
        "crashreporter.exe",
    };

    private static readonly string[] s_firefoxCanonicalRoots =
    [
        @"C:\Program Files\Mozilla Firefox\",
        @"C:\Program Files (x86)\Mozilla Firefox\",
        @"C:\Program Files\Mozilla Maintenance Service\",
        @"C:\Program Files (x86)\Mozilla Maintenance Service\",
    ];

    private static readonly HashSet<string> s_vivaldiCanonicalBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "vivaldi.exe",
        "elevation_service.exe",
        "update_notifier.exe",
    };

    private static readonly string[] s_vivaldiCanonicalRoots =
    [
        @"C:\Program Files\Vivaldi\",
        @"C:\Program Files (x86)\Vivaldi\",
    ];

    /// <summary>
    /// Profile folder of one browser, the binaries that may read it, the machine-wide install folders those
    /// binaries run from, and the per-user install folders where a host-verified signature is also required.
    /// </summary>
    private sealed record BrowserStoreOwner(
        string StoreMarker,
        HashSet<string> Binaries,
        string[] MachineInstallRoots,
        string[] UserInstallMarkers)
    {
        public bool IsInstallFolder(string normalizedImagePath, bool canBeUserInstall) =>
            StartsWithAnyPrefix(normalizedImagePath, MachineInstallRoots)
            || (canBeUserInstall
                && Array.Exists(UserInstallMarkers, marker => normalizedImagePath.Contains(marker, StringComparison.OrdinalIgnoreCase)));
    }

    private static readonly BrowserStoreOwner[] s_browserStoreOwners =
    [
        new(
            @"\Microsoft\Edge\",
            s_edgeCanonicalBinaries,
            s_edgeCanonicalRoots,
            [@"\AppData\Local\Microsoft\Edge\", @"\AppData\Local\Microsoft\EdgeWebView\", @"\AppData\Local\Microsoft\EdgeCore\"]),
        new(@"\Google\Chrome\", s_chromeCanonicalBinaries, s_chromeCanonicalRoots, [@"\AppData\Local\Google\Chrome\"]),
        new(@"\BraveSoftware\", s_braveCanonicalBinaries, s_braveCanonicalRoots, [@"\AppData\Local\BraveSoftware\"]),
        new(@"\Opera Software\", s_operaCanonicalBinaries, s_operaCanonicalRoots, [@"\AppData\Local\Programs\Opera\"]),
        new(@"\Vivaldi\", s_vivaldiCanonicalBinaries, s_vivaldiCanonicalRoots, [@"\AppData\Local\Vivaldi\Application\"]),
        new(@"\Mozilla\Firefox\", s_firefoxCanonicalBinaries, s_firefoxCanonicalRoots, []),
    ];

    // A hook can stamp its first call a few milliseconds before the kernel stamps the process start.
    private static readonly TimeSpan s_processStartClockTolerance = TimeSpan.FromMilliseconds(100);

    private static readonly HashSet<string> s_trustedVaultHelperBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "git-credential-manager.exe",
        "git-credential-wincred.exe",
        "git.exe",
        "OneDrive.exe",
        "Teams.exe",
        "ms-teams.exe",
        "Code.exe",
        "WINWORD.EXE",
        "EXCEL.EXE",
        "POWERPNT.EXE",
        "OUTLOOK.EXE",
        "dotnet.exe",
        "winget.exe",
        "msedgewebview2.exe",
        "identity_helper.exe",
        "RuntimeBroker.exe",
        "svchost.exe",
    };

    private static readonly string[] s_defaultPlan9SharePrefixes =
    [
        @"C:\Shared\",
        @"\\tsclient\",
    ];

    private sealed record SessionHealthWatermark(
        ulong EventsLost,
        ulong RealTimeBuffersLost,
        ulong RingDropped,
        ulong HookRingDropped);

    private readonly record struct DroppedExecutableAttribution(
        string ExecutionTreeGroup,
        int Depth,
        DateTimeOffset WrittenAtUtc);

    private static readonly HashSet<string> s_executableAttributionExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe",
        ".dll",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".js",
        ".msi",
        ".scr",
        ".com",
    };

    private static readonly HashSet<string> s_excludedDropAttributionProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "7z.exe",
        "7zFM.exe",
        "7zg.exe",
        "WinRAR.exe",
        "rar.exe",
        "tar.exe",
        "winget.exe",
    };

    private static readonly HashSet<string> s_knownDohResolverIps = new(StringComparer.OrdinalIgnoreCase)
    {
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.9",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
        "2001:4860:4860::8888",
        "2001:4860:4860::8844",
        "2620:fe::fe",
    };

    private static readonly HashSet<string> s_knownDohResolverDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "dns.google",
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "dns.quad9.net",
        "doh.opendns.com",
        "dns.adguard.com",
    };

    private static readonly string[] s_scriptZone2CommandTokens =
    [
        "powershell",
        "pwsh",
        "cmd.exe",
        "mshta",
        "rundll32",
        "regsvr32",
        "certutil",
        "bitsadmin",
        "schtasks",
        "vssadmin",
        "bcdedit",
        "wbadmin",
        "wevtutil",
        "netsh",
        "wmic",
        "sc.exe",
        "reg.exe",
        "curl",
    ];

    private static readonly string[] s_scriptZone2ApiTokens =
    [
        "DownloadString",
        "DownloadData",
        "DownloadFile",
        "Invoke-WebRequest",
        "Invoke-RestMethod",
        "Invoke-Expression",
        "Net.WebClient",
        "Start-BitsTransfer",
        "AmsiScanBuffer",
        "AmsiUtils",
        "amsiInitFailed",
        "EtwEventWrite",
        "PSEtwLogProvider",
        "FromBase64String",
        "DeflateStream",
        "GZipStream",
        "VirtualAlloc",
        "VirtualProtect",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "QueueUserAPC",
        "GetDelegateForFunctionPointer",
        "Reflection.Assembly",
        "Add-Type",
        "MiniDumpWriteDump",
        "CredEnumerate",
        "GetAsyncKeyState",
        "SetWindowsHookEx",
        "Get-Clipboard",
        "Add-MpPreference",
        "Set-MpPreference",
        "Register-ScheduledTask",
        "CommandLineEventConsumer",
        "ActiveScriptEventConsumer",
        "WScript.Shell",
        "ADODB.Stream",
        "MSXML2.XMLHTTP",
        "ActiveXObject",
        "DirectorySearcher",
        "Compress-Archive",
    ];

    private readonly Func<long> _timestampProvider;
    private readonly Dictionary<(int Pid, ulong Key), TrackedProcessNode> _processesByKey = [];
    private readonly Dictionary<int, TrackedProcessNode> _latestByPid = [];

    // Programs that a record from before their start can still be on its way for.
    private readonly Dictionary<(int Pid, ulong Key), (long ArrivedAt, OpenEvent Start)> _recentStarts = [];
    private readonly Dictionary<string, DroppedExecutableAttribution> _droppedExecTrees =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<int> _lsassPids = [];
    private readonly ProcessScanTracker _processScans = new();
    private Func<int, ulong, string?, bool>? _isVerifiedLocalAppDataBrowser;
    private Func<int, ulong, bool>? _isProcessConfirmedUntrustedOrMixedTrust;
    private Func<int, ulong, ProcessTrustSnapshot?>? _findProcessTrust;
    private Action<int, ulong, int, ulong, bool>? _recordInjection;
    private Func<string?, bool>? _canIdentityBeOpen;
    private readonly Queue<HookRingObservation> _hookCoincidenceRing = new();
    private readonly HashSet<(int Pid, ulong Key, string RuleId)> _coincidenceDedupe = [];
    private readonly Queue<WfpBlockedObservation> _wfpBlockedWindow = new();
    private readonly Queue<GuestNetworkAttributionEntry> _guestNetworkAttributionRing = new();
    private readonly List<PendingHostNetworkEntry> _pendingHostNetworkRing = [];
    private readonly Dictionary<(int Pid, ulong StartKey), TaintedContainerEdge> _taintedContainers = [];
    private readonly Dictionary<int, (string ClusterId, DateTimeOffset RecordedAtUtc)> _unbackedSpawnedChildClusters = [];
    private const int MaxHealthWatermarkSessions = 64;
    private const int MaxHealthSessionNameChars = 128;
    private const string OverflowHealthSessionKey = "__overflow__";

    private readonly Dictionary<string, SessionHealthWatermark> _healthWatermarks = new(StringComparer.OrdinalIgnoreCase);
    private ulong _hookRingDroppedWatermark;
    private readonly List<string> _plan9SharePrefixes =
    [
        @"C:\Shared\",
        @"\\tsclient\",
    ];

    private int _bootSeq;
    private long _nextEventSequence;
    private long _nextInsertionOrder;
    private int _coincidenceCountInCurrentSlice;
    private DateTimeOffset? _lastWfpBurstSignalUtc;
    private DateTimeOffset? _lastWfpBreachSignalUtc;
    private bool _guestAgentDiskTamperSignalEmitted;
    private readonly HashSet<string> _mutatedModuleMetadataPaths = new(StringComparer.OrdinalIgnoreCase);
    private const int MaxMutatedModuleMetadataPaths = 1024;

    public DetectionEventAdapter(int bootSeq = 1, Func<long>? timestampProvider = null)
    {
        _bootSeq = Math.Max(1, bootSeq);
        _timestampProvider = timestampProvider ?? Stopwatch.GetTimestamp;
    }

    public int BootSeq => _bootSeq;

    public bool HasPendingHostNetworkAttribution => _pendingHostNetworkRing.Count > 0;

    public void AttachVerifiedLocalAppDataBrowserChecker(Func<int, ulong, string?, bool>? checker) =>
        _isVerifiedLocalAppDataBrowser = checker;

    public void AttachProcessUntrustedChecker(Func<int, ulong, bool>? checker) =>
        _isProcessConfirmedUntrustedOrMixedTrust = checker;

    public void AttachProcessTrustLookup(Func<int, ulong, ProcessTrustSnapshot?>? lookup) =>
        _findProcessTrust = lookup;

    /// <summary>
    /// Receives the source and the target of every observed change to another process, and whether the source can
    /// run its own code there with it. A plain write does not do that.
    /// </summary>
    public void AttachInjectionRecorder(Action<int, ulong, int, ulong, bool>? recorder) =>
        _recordInjection = recorder;

    /// <summary>
    /// Tells for a program name whether findings about such a program can be waiting for its signature. What it
    /// does with its own data then also gets the reading for an impostor.
    /// </summary>
    public void AttachOpenIdentityChecker(Func<string?, bool>? checker) =>
        _canIdentityBeOpen = checker;

    public string? TryGetTrackedProcessImagePath(int processId, ulong processStartKey) =>
        FindTrackedProcess(processId, processStartKey)?.ImagePath;

    public (int Pid, ulong Key)? TryGetTrackedParent(int processId, ulong processStartKey) =>
        FindTrackedProcess(processId, processStartKey)?.ParentKey;

    public static string ResolveMappedHostSignalCode(string? signalCode) => MapHostSignalCode(signalCode);

    public void RegisterPlan9SharePrefix(string prefix)
    {
        string normalized = NormalizePlan9SharePrefix(prefix);
        if (normalized.Length == 0)
        {
            return;
        }

        for (int i = 0; i < _plan9SharePrefixes.Count; i++)
        {
            if (string.Equals(_plan9SharePrefixes[i], normalized, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
        }

        _plan9SharePrefixes.Add(normalized);
    }

    public void SyncPlan9SharePrefixes(IEnumerable<string>? prefixes)
    {
        _plan9SharePrefixes.Clear();
        _plan9SharePrefixes.AddRange(s_defaultPlan9SharePrefixes);
        if (prefixes is null)
        {
            return;
        }

        foreach (string prefix in prefixes)
        {
            RegisterPlan9SharePrefix(prefix);
        }
    }

    private static string NormalizePlan9SharePrefix(string? rawPrefix)
    {
        if (string.IsNullOrWhiteSpace(rawPrefix))
        {
            return string.Empty;
        }

        string trimmed = rawPrefix.Trim().Replace('/', '\\');
        if (trimmed.Length == 1 && char.IsAsciiLetter(trimmed[0]))
        {
            return $"{char.ToUpperInvariant(trimmed[0])}:\\";
        }

        if (trimmed.Length == 2 && char.IsAsciiLetter(trimmed[0]) && trimmed[1] == ':')
        {
            return $"{char.ToUpperInvariant(trimmed[0])}:\\";
        }

        return trimmed.EndsWith('\\') ? trimmed : trimmed + "\\";
    }

    public void MarkGuestAgentDiskTamperEmitted() => _guestAgentDiskTamperSignalEmitted = true;

    public void ResetForBoot(int bootSeq)
    {
        _bootSeq = Math.Max(1, bootSeq);
        _processesByKey.Clear();
        _latestByPid.Clear();
        _recentStarts.Clear();
        _droppedExecTrees.Clear();
        _lsassPids.Clear();
        _processScans.Clear();
        _hookCoincidenceRing.Clear();
        _coincidenceDedupe.Clear();
        _wfpBlockedWindow.Clear();
        _guestNetworkAttributionRing.Clear();
        _pendingHostNetworkRing.Clear();
        _taintedContainers.Clear();
        _unbackedSpawnedChildClusters.Clear();
        _healthWatermarks.Clear();
        _hookRingDroppedWatermark = 0UL;
        _nextEventSequence = 0;
        _nextInsertionOrder = 0;
        _coincidenceCountInCurrentSlice = 0;
        _lastWfpBurstSignalUtc = null;
        _lastWfpBreachSignalUtc = null;
        _guestAgentDiskTamperSignalEmitted = false;
    }

    public void ResetSliceCoincidenceBudget()
    {
        _coincidenceCountInCurrentSlice = 0;
        _coincidenceDedupe.Clear();
    }

    public void SeedProcessFromDb(TelemetryProcessRecord process)
    {
        ArgumentNullException.ThrowIfNull(process);
        _ = TrackProcess(process, out _, out _);
    }

    public EventCategoryMask ComputePreBatchGapMask(GuestTelemetryBatch batch)
    {
        ArgumentNullException.ThrowIfNull(batch);

        EventCategoryMask mask = EventCategoryMask.None;
        TelemetryCategoryDropDelta? drops = batch.CategoryDropDelta;
        if (drops is not null)
        {
            if (drops.FileReadDropped > 0)
            {
                mask |= EventCategoryMask.FileRead;
            }

            if (drops.FileMutationDropped > 0)
            {
                mask |= EventCategoryMask.FileMutation;
            }

            if (drops.RegistryDropped > 0)
            {
                mask |= EventCategoryMask.Registry;
            }

            if (drops.NetworkDropped > 0)
            {
                mask |= EventCategoryMask.Network;
            }

            if (drops.ApiDropped > 0)
            {
                mask |= EventCategoryMask.ApiCall;
            }

            if (drops.SignalDropped > 0)
            {
                mask |= EventCategoryMask.ApiSignal;
            }
        }

        if (batch.HealthMetrics is { Count: > 0 } health)
        {
            for (int i = 0; i < health.Count; i++)
            {
                TelemetryHealthMetric metric = health[i];
                string rawSessionName = string.IsNullOrWhiteSpace(metric.SessionName)
                    ? "__default__"
                    : metric.SessionName.Trim();
                if (rawSessionName.Length > MaxHealthSessionNameChars)
                {
                    rawSessionName = rawSessionName[..MaxHealthSessionNameChars];
                }

                string watermarkKey = _healthWatermarks.ContainsKey(rawSessionName)
                    || _healthWatermarks.Count < MaxHealthWatermarkSessions
                    ? rawSessionName
                    : OverflowHealthSessionKey;
                _healthWatermarks.TryGetValue(watermarkKey, out SessionHealthWatermark? prev);

                ulong curEventsLost = metric.EventsLost > 0 ? (ulong)metric.EventsLost : 0UL;
                ulong curBuffersLost = metric.RealTimeBuffersLost > 0 ? (ulong)metric.RealTimeBuffersLost : 0UL;
                ulong curRingDropped = metric.RingDropped > 0 ? (ulong)metric.RingDropped : 0UL;
                ulong curHookDropped = metric.HookRingDropped > 0 ? (ulong)metric.HookRingDropped : 0UL;

                ulong deltaEventsLost = ComputeMonotonicDelta(curEventsLost, prev?.EventsLost ?? 0UL);
                ulong deltaBuffersLost = ComputeMonotonicDelta(curBuffersLost, prev?.RealTimeBuffersLost ?? 0UL);
                ulong deltaRingDropped = ComputeMonotonicDelta(curRingDropped, prev?.RingDropped ?? 0UL);
                // HookRingDropped is guest-wide (may be reported on primary or bulk transition notices):
                // track monotonically with a single guest-wide high-water mark so bulk-shedding notices
                // never double-count or regress watermarks.
                ulong deltaHookDropped = ComputeMonotonicDelta(curHookDropped, _hookRingDroppedWatermark);
                _hookRingDroppedWatermark = Math.Max(_hookRingDroppedWatermark, curHookDropped);

                _healthWatermarks[watermarkKey] = new SessionHealthWatermark(
                    Math.Max(prev?.EventsLost ?? 0UL, curEventsLost),
                    Math.Max(prev?.RealTimeBuffersLost ?? 0UL, curBuffersLost),
                    Math.Max(prev?.RingDropped ?? 0UL, curRingDropped),
                    Math.Max(prev?.HookRingDropped ?? 0UL, curHookDropped));

                if (deltaHookDropped > 0UL)
                {
                    mask |= EventCategoryMask.ApiCall | EventCategoryMask.ApiSignal;
                }

                if (deltaEventsLost > 0UL || deltaBuffersLost > 0UL || deltaRingDropped > 0UL)
                {
                    // Classify by known GuestEnvironmentLayout session suffixes rather than brittle "Crit" substring
                    // matching (the 5 randomized primary session prefixes SysDiagTrace/PerfMonSess/EvtKernelLog/
                    // DevTraceSess/DispPerfTrace carry no suffix and host Critical Kernel-Process/Network/DNS/WMI).
                    if (rawSessionName.EndsWith("_Bulk", StringComparison.OrdinalIgnoreCase)
                        || rawSessionName.Contains("Bulk", StringComparison.OrdinalIgnoreCase))
                    {
                        // _Bulk hosts both Kernel-File (Create/Write/Rename/Delete) and Kernel-Registry, not only FileRead.
                        mask |= EventCategoryMask.FileMutation | EventCategoryMask.Registry | EventCategoryMask.FileRead;
                    }
                    else if (rawSessionName.EndsWith("_SysProc", StringComparison.OrdinalIgnoreCase))
                    {
                        mask |= EventCategoryMask.Process;
                    }
                    else if (rawSessionName.EndsWith("_Watchdog", StringComparison.OrdinalIgnoreCase)
                        || rawSessionName.Contains("Watchdog", StringComparison.OrdinalIgnoreCase))
                    {
                        mask |= EventCategoryMask.Process | EventCategoryMask.Network;
                    }
                    else
                    {
                        // Unsuffixed primary randomized session (or explicit Critical session):
                        // hosts Kernel-Process, Kernel-Network, DNS, WMI, Services, TaskScheduler, AuditApiCalls.
                        mask |= EventCategoryMask.Process | EventCategoryMask.Network;
                    }
                }
            }
        }

        return mask;
    }

    /// <summary>Keeps what is known of a recent start by now. Returns whether it was not in the table yet.</summary>
    private bool RememberStart((int, ulong) key, OpenEvent start, bool isRecent)
    {
        bool isKnown = _recentStarts.TryGetValue(key, out (long ArrivedAt, OpenEvent) known);
        if (!isKnown && !isRecent)
        {
            return false;
        }

        if (!isKnown && _recentStarts.Count >= MaxTrackedProcesses)
        {
            _ = _recentStarts.Remove(_recentStarts.MinBy(static recent => recent.Value.ArrivedAt).Key);
        }

        _recentStarts[key] = (isKnown ? known.ArrivedAt : _timestampProvider(), start with
        {
            IsStartConfirmation = false,
            HasOtherCreator = false,
            IsRepeatedStart = true,
        });
        return !isKnown;
    }

    // The host's own clock decides, because a program in the sandbox can put any time on its records.
    private void ForgetOldStarts()
    {
        long now = _timestampProvider();
        foreach (((int, ulong) key, (long arrivedAt, _)) in _recentStarts)
        {
            if (Stopwatch.GetElapsedTime(arrivedAt, now) > OpenEvent.MaxDelay)
            {
                _ = _recentStarts.Remove(key);
            }
        }
    }

    /// <summary>
    /// How many operations come before the point from which none is older than this time.
    /// </summary>
    /// <param name="oldestFrom">For each operation, the time of the oldest one from there on, so it never falls.</param>
    private static int CountUntilNoneIsOlder(long[] oldestFrom, long ticks)
    {
        int low = 0;
        int high = oldestFrom.Length;
        while (low < high)
        {
            int middle = (low + high) / 2;
            if (oldestFrom[middle] < ticks)
            {
                low = middle + 1;
            }
            else
            {
                high = middle;
            }
        }

        return low;
    }

    private static ulong ComputeMonotonicDelta(ulong current, ulong previous) =>
        current > previous ? current - previous : 0UL;

    public void AdaptGuestBatch(
        GuestTelemetryBatch batch,
        List<OpenEvent> outputEvents,
        List<HookCoincidenceSignal> outputCoincidences)
    {
        ArgumentNullException.ThrowIfNull(batch);
        ArgumentNullException.ThrowIfNull(outputEvents);
        ArgumentNullException.ThrowIfNull(outputCoincidences);

        DateTimeOffset latestGuestTimestamp = default;
        static void TrackLatestTimestamp(ref DateTimeOffset latest, DateTimeOffset candidate)
        {
            if (candidate != default && candidate > latest)
            {
                latest = candidate;
            }
        }

        // 1. Seed tracked process lineage first so execution trees and start keys exist for all events
        //    in this batch, while buffering process.start OpenEvents to merge by timestamp with file/op
        //    events (preventing same-batch drop-and-execute activityGraph rules from seeing process.start
        //    before the preceding file.write!).
        IReadOnlyList<TelemetryFileEvent>? files = batch.Files is { Count: > 0 } ? batch.Files : null;
        IReadOnlyList<TelemetryRegistryEvent>? registry = batch.Registry is { Count: > 0 } ? batch.Registry : null;
        IReadOnlyList<TelemetryNetworkEvent>? network = batch.Network is { Count: > 0 } ? batch.Network : null;
        IReadOnlyList<TelemetryApiEvent>? apiEvents = batch.ApiEvents is { Count: > 0 } ? batch.ApiEvents : null;
        IReadOnlyList<TelemetrySecuritySignal>? signals = batch.SecuritySignals is { Count: > 0 } ? batch.SecuritySignals : null;
        IReadOnlyList<TelemetryStructuredEtwEvent>? structuredEtw = batch.StructuredEtwEvents is { Count: > 0 }
            ? batch.StructuredEtwEvents
            : null;
        IReadOnlyList<TelemetryScriptBlobEvent>? scriptBlobs = batch.ScriptBlobs is { Count: > 0 }
            ? batch.ScriptBlobs
            : null;

        RecordProcessMemoryOpens(apiEvents, structuredEtw);

        if (files is not null && scriptBlobs is not null)
        {
            for (int i = 0; i < files.Count; i++)
            {
                TelemetryFileEvent f = files[i];
                string? evName = MapFileActionToEventName(f.Action);
                if (evName is "file.create" or "file.write" or "file.rename")
                {
                    if (!string.IsNullOrWhiteSpace(f.Path))
                    {
                        RecordMutatedModuleMetadataPath(SanitizeField(f.Path, MaxFieldChars));
                    }

                    if (!string.IsNullOrWhiteSpace(f.OldPath))
                    {
                        RecordMutatedModuleMetadataPath(SanitizeField(f.OldPath, MaxFieldChars));
                    }
                }
            }
        }

        // Pre-seed dropped-executable writes by already-tracked writers (Files + BITS FileTransfer)
        // so same-batch breakaway launches inherit the dropper's immutable ExecutionTreeGroup at creation time.
        if (batch.Processes is { Count: > 0 })
        {
            if (files is not null)
            {
                for (int i = 0; i < files.Count; i++)
                {
                    TelemetryFileEvent f = files[i];
                    string? evName = MapFileActionToEventName(f.Action);
                    if (evName is "file.create" or "file.write" or "file.rename"
                        && f.ProcessId > 0
                        && !string.IsNullOrWhiteSpace(f.Path))
                    {
                        string sanitizedPath = SanitizeField(f.Path, MaxFieldChars);
                        RecordDroppedExecutableWrite(
                            sanitizedPath,
                            f.ProcessId,
                            ResolveEventStartKey(f.ProcessId, f.ProcessStartKey),
                            NormalizeTimestamp(f.TimestampUtc));
                        RecordMutatedModuleMetadataPath(sanitizedPath);
                        if (!string.IsNullOrWhiteSpace(f.OldPath))
                        {
                            RecordMutatedModuleMetadataPath(SanitizeField(f.OldPath, MaxFieldChars));
                        }
                    }
                }
            }

            if (structuredEtw is not null)
            {
                for (int i = 0; i < structuredEtw.Count; i++)
                {
                    TelemetryStructuredEtwEvent etw = structuredEtw[i];
                    if (etw.Kind == TelemetryStructuredEtwKind.BitsTransfer
                        && etw.ProcessId > 0
                        && !string.IsNullOrWhiteSpace(etw.Detail)
                        && (string.IsNullOrWhiteSpace(etw.Action)
                            || string.Equals(etw.Action, "FileTransfer", StringComparison.OrdinalIgnoreCase)))
                    {
                        RecordDroppedExecutableWrite(
                            SanitizeField(etw.Detail, MaxFieldChars),
                            etw.ProcessId,
                            ResolveEventStartKey(etw.ProcessId, etw.ProcessStartKey),
                            NormalizeTimestamp(etw.TimestampUtc));
                    }
                }
            }

            // Pre-seed unbacked process-spawn attributions from same-batch API hooks so newly
            // created children of tainted containers inherit the injector cluster at TrackProcess time.
            if (apiEvents is not null)
            {
                for (int i = 0; i < apiEvents.Count; i++)
                {
                    TrackUnbackedSpawnedChildPrePass(apiEvents[i]);
                }
            }
        }

        List<(long TimestampTicks, int Order, OpenEvent Event)>? orderedProcs = null;
        var newStarts = new HashSet<(int Pid, ulong Key)>();
        var confirmations = new HashSet<(int Pid, ulong Key)>();
        if (batch.Processes is { Count: > 0 } processes)
        {
            orderedProcs = new List<(long TimestampTicks, int Order, OpenEvent Event)>(processes.Count);
            for (int i = 0; i < processes.Count; i++)
            {
                TelemetryProcessRecord proc = processes[i];
                if (proc.ProcessId <= 0)
                {
                    continue;
                }

                long newestKnown = _nextInsertionOrder;
                TrackedProcessNode node = TrackProcess(proc, out bool isStartConfirmed, out bool hasOtherCreator);
                if (isStartConfirmed)
                {
                    _ = confirmations.Add((node.ProcessId, node.ProcessStartKey));
                }
                else if (node.InsertionOrder > newestKnown)
                {
                    _ = newStarts.Add((node.ProcessId, node.ProcessStartKey));
                }

                TrackLatestTimestamp(ref latestGuestTimestamp, proc.StartedAtUtc);
                if (proc.ExitedAtUtc.HasValue)
                {
                    TrackLatestTimestamp(ref latestGuestTimestamp, proc.ExitedAtUtc.Value);
                }

                OpenEvent? procEvent = BuildProcessStartEvent(proc, node);
                if (procEvent is not null)
                {
                    orderedProcs.Add((procEvent.TimestampUtc.UtcTicks, i, procEvent with
                    {
                        IsStartPending = proc.IsStartPending,
                        IsStartConfirmation = isStartConfirmed,
                        HasOtherCreator = hasOtherCreator,
                    }));
                }
            }

            if (orderedProcs.Count > 1)
            {
                orderedProcs.Sort(static (a, b) =>
                {
                    int cmp = a.TimestampTicks.CompareTo(b.TimestampTicks);
                    return cmp != 0 ? cmp : a.Order.CompareTo(b.Order);
                });
            }
        }

        // 2-6. Interleave process.start, sequenced guest event streams (Files, Registry, Network,
        // ApiEvents, Tag 10 StructuredEtwEvents, Tag 11 ScriptBlobs), and SecuritySignals (api.signal)
        // by timestamp so same-batch drop->exec and signal->follow-up chains preserve causal order
        // while maintaining single-stream sequence order.

        int activeStreamCount = (files is not null ? 1 : 0)
            + (registry is not null ? 1 : 0)
            + (network is not null ? 1 : 0)
            + (apiEvents is not null ? 1 : 0)
            + (structuredEtw is not null ? 1 : 0)
            + (scriptBlobs is not null ? 1 : 0);

        List<(long Sequence, long TimestampTicks, byte CategoryOrder, int Index)>? orderedOps = null;
        if (activeStreamCount > 0)
        {
            int totalSequenced = (files?.Count ?? 0)
                + (registry?.Count ?? 0)
                + (network?.Count ?? 0)
                + (apiEvents?.Count ?? 0)
                + (structuredEtw?.Count ?? 0)
                + (scriptBlobs?.Count ?? 0);
            orderedOps = new List<(long Sequence, long TimestampTicks, byte CategoryOrder, int Index)>(totalSequenced);

            if (files is not null)
            {
                for (int i = 0; i < files.Count; i++)
                {
                    TelemetryFileEvent item = files[i];
                    TrackLatestTimestamp(ref latestGuestTimestamp, item.TimestampUtc);
                    orderedOps.Add((item.Sequence, NormalizeTimestamp(item.TimestampUtc).UtcTicks, 0, i));
                }
            }

            if (registry is not null)
            {
                for (int i = 0; i < registry.Count; i++)
                {
                    TelemetryRegistryEvent item = registry[i];
                    TrackLatestTimestamp(ref latestGuestTimestamp, item.TimestampUtc);
                    orderedOps.Add((item.Sequence, NormalizeTimestamp(item.TimestampUtc).UtcTicks, 1, i));
                }
            }

            if (network is not null)
            {
                for (int i = 0; i < network.Count; i++)
                {
                    TelemetryNetworkEvent item = network[i];
                    TrackLatestTimestamp(ref latestGuestTimestamp, item.TimestampUtc);
                    orderedOps.Add((item.Sequence, NormalizeTimestamp(item.TimestampUtc).UtcTicks, 2, i));
                }
            }

            if (apiEvents is not null)
            {
                for (int i = 0; i < apiEvents.Count; i++)
                {
                    TelemetryApiEvent item = apiEvents[i];
                    TrackLatestTimestamp(ref latestGuestTimestamp, item.TimestampUtc);
                    orderedOps.Add((item.Sequence, NormalizeTimestamp(item.TimestampUtc).UtcTicks, 3, i));
                }
            }

            if (structuredEtw is not null)
            {
                for (int i = 0; i < structuredEtw.Count; i++)
                {
                    TelemetryStructuredEtwEvent item = structuredEtw[i];
                    TrackLatestTimestamp(ref latestGuestTimestamp, item.TimestampUtc);
                    orderedOps.Add((item.Sequence, NormalizeTimestamp(item.TimestampUtc).UtcTicks, 4, i));
                }
            }

            if (scriptBlobs is not null)
            {
                for (int i = 0; i < scriptBlobs.Count; i++)
                {
                    TelemetryScriptBlobEvent item = scriptBlobs[i];
                    TrackLatestTimestamp(ref latestGuestTimestamp, item.TimestampUtc);
                    orderedOps.Add((item.Sequence, NormalizeTimestamp(item.TimestampUtc).UtcTicks, 5, i));
                }
            }

            if (activeStreamCount > 1)
            {
                orderedOps.Sort(static (a, b) =>
                {
                    int cmp = a.Sequence.CompareTo(b.Sequence);
                    if (cmp != 0)
                    {
                        return cmp;
                    }

                    cmp = a.TimestampTicks.CompareTo(b.TimestampTicks);
                    if (cmp != 0)
                    {
                        return cmp;
                    }

                    cmp = a.CategoryOrder.CompareTo(b.CategoryOrder);
                    return cmp != 0 ? cmp : a.Index.CompareTo(b.Index);
                });
            }
        }

        List<(long TimestampTicks, long Sequence, int Index)>? orderedSignals = null;
        if (signals is not null)
        {
            orderedSignals = new List<(long TimestampTicks, long Sequence, int Index)>(signals.Count);
            for (int i = 0; i < signals.Count; i++)
            {
                TelemetrySecuritySignal item = signals[i];
                TrackLatestTimestamp(ref latestGuestTimestamp, item.TimestampUtc);
                orderedSignals.Add((NormalizeTimestamp(item.TimestampUtc).UtcTicks, item.Sequence, i));
            }

            if (orderedSignals.Count > 1)
            {
                orderedSignals.Sort(static (a, b) =>
                {
                    int cmp = a.TimestampTicks.CompareTo(b.TimestampTicks);
                    if (cmp != 0)
                    {
                        return cmp;
                    }

                    cmp = a.Sequence.CompareTo(b.Sequence);
                    return cmp != 0 ? cmp : a.Index.CompareTo(b.Index);
                });
            }
        }

        void EmitOperationEntry((long Sequence, long TimestampTicks, byte CategoryOrder, int Index) entry)
        {
            switch (entry.CategoryOrder)
            {
                case 0:
                    if (BuildGuestFileEvent(files![entry.Index]) is { } fileEv)
                    {
                        outputEvents.Add(fileEv);
                    }

                    break;

                case 1:
                    if (BuildGuestRegistryEvent(registry![entry.Index]) is { } regEv)
                    {
                        outputEvents.Add(regEv);
                    }

                    break;

                case 2:
                    TelemetryNetworkEvent netItem = network![entry.Index];
                    if (BuildNetworkEvent(netItem, forceHostVerified: false) is { } netEv)
                    {
                        outputEvents.Add(netEv);
                    }

                    RecordGuestNetworkAttribution(netItem);
                    break;

                case 3:
                    TelemetryApiEvent api = apiEvents![entry.Index];
                    if (BuildApiCallEvent(api) is { } apiEv)
                    {
                        outputEvents.Add(apiEv);
                    }

                    EvaluateHookCoincidence(api, outputCoincidences);
                    break;

                case 4:
                    TelemetryStructuredEtwEvent etwItem = structuredEtw![entry.Index];
                    if (BuildStructuredEtwEvent(etwItem) is { } etwEv)
                    {
                        outputEvents.Add(etwEv);
                    }

                    break;

                case 5:
                    if (BuildScriptBlobEvent(scriptBlobs![entry.Index]) is { } scriptEv)
                    {
                        outputEvents.Add(scriptEv);
                    }

                    break;
            }
        }

        int procIndex = 0;
        int procCount = orderedProcs?.Count ?? 0;
        int opIndex = 0;
        int opCount = orderedOps?.Count ?? 0;

        // Kernel sessions deliver separately, so a program is often known before the write of its own file. The rules look
        // at its start again after the last operation from before it.
        var oldestFrom = new long[opCount];
        for (int i = opCount - 1; i >= 0; i--)
        {
            oldestFrom[i] = Math.Min(orderedOps![i].TimestampTicks, i + 1 < opCount ? oldestFrom[i + 1] : long.MaxValue);
        }

        var repeats = new PriorityQueue<(int Pid, ulong Key), (int AfterOperation, long Ticks)>();
        ForgetOldStarts();
        foreach (((int, ulong) key, (_, OpenEvent start)) in _recentStarts)
        {
            RepeatAfterOlderOperations(key, start);
        }

        void RepeatAfterOlderOperations((int, ulong) key, OpenEvent start)
        {
            long ticks = start.TimestampUtc.UtcTicks;
            int last = CountUntilNoneIsOlder(oldestFrom, ticks) - 1;
            if (last >= opIndex)
            {
                repeats.Enqueue(key, (last, ticks));
            }
        }

        int sigIndex = 0;
        int sigCount = orderedSignals?.Count ?? 0;

        while (procIndex < procCount || opIndex < opCount || sigIndex < sigCount)
        {
            long procTicks = procIndex < procCount ? orderedProcs![procIndex].TimestampTicks : long.MaxValue;
            long sigTicks = sigIndex < sigCount ? orderedSignals![sigIndex].TimestampTicks : long.MaxValue;
            long opTicks = opIndex < opCount ? orderedOps![opIndex].TimestampTicks : long.MaxValue;

            // Tie-break order on identical timestamp: process.start <= api.signal <= sequenced ops.
            if (procTicks <= sigTicks && procTicks <= opTicks)
            {
                OpenEvent start = orderedProcs![procIndex].Event;
                outputEvents.Add(start);
                (int, ulong) key = (start.ProcessId, start.ProcessStartKey);

                // The guest sends its whole list again and again, so a start that is only known longer does not count.
                bool isRecent = confirmations.Remove(key) || newStarts.Contains(key);
                if (RememberStart(key, start, isRecent))
                {
                    RepeatAfterOlderOperations(key, start);
                }

                procIndex++;
            }
            else if (sigTicks <= opTicks)
            {
                if (BuildSecuritySignalEvent(signals![orderedSignals![sigIndex].Index], forceHostVerified: false) is { } sigEv)
                {
                    outputEvents.Add(sigEv);
                }

                sigIndex++;
            }
            else
            {
                EmitOperationEntry(orderedOps![opIndex]);
                while (repeats.TryPeek(out (int Pid, ulong Key) due, out (int AfterOperation, long) position)
                    && position.AfterOperation == opIndex)
                {
                    _ = repeats.Dequeue();

                    // A confirmation that comes next is a later look itself, and knows the creator.
                    if (!confirmations.Contains(due) && _recentStarts.TryGetValue(due, out (long, OpenEvent Start) recent))
                    {
                        outputEvents.Add(recent.Start);
                    }
                }

                opIndex++;
            }
        }

        // 7. Periodic process CPU deltas aligned to the guest batch's own clock (resistant to host/guest clock skew).
        if (batch.ProcessCpuDeltas is { Count: > 0 } cpuDeltas)
        {
            DateTimeOffset cpuTimestamp = latestGuestTimestamp != default
                ? latestGuestTimestamp
                : DateTimeOffset.UtcNow;
            for (int i = 0; i < cpuDeltas.Count; i++)
            {
                OpenEvent? ev = BuildProcessCpuEvent(cpuDeltas[i], cpuTimestamp);
                if (ev is not null)
                {
                    outputEvents.Add(ev);
                }
            }
        }

        // 8. Resolve any pending host network events (bidirectional +-3,000 ms attribution) after
        //    all guest network events in this batch have populated the 512-entry attribution ring.
        if (_pendingHostNetworkRing.Count > 0)
        {
            ResolveOrExpirePendingHostNetworkEvents(flushAll: false, outputEvents);
        }
    }

    public void AdaptHostEvents(
        IReadOnlyList<TelemetryNetworkEvent>? hostNetworkEvents,
        IReadOnlyList<TelemetrySecuritySignal>? hostSecuritySignals,
        List<OpenEvent> outputEvents,
        bool deferUnattributedHostEvents = false)
    {
        ArgumentNullException.ThrowIfNull(outputEvents);

        if (_pendingHostNetworkRing.Count > 0)
        {
            ResolveOrExpirePendingHostNetworkEvents(flushAll: false, outputEvents);
        }

        bool explicitWfpBurstPresent = false;
        bool explicitWfpBreachPresent = false;
        if (hostSecuritySignals is { Count: > 0 })
        {
            for (int i = 0; i < hostSecuritySignals.Count; i++)
            {
                string mapped = MapHostSignalCode(hostSecuritySignals[i].SignalCode);
                if (string.Equals(mapped, "WfpBlockedBurst", StringComparison.Ordinal))
                {
                    explicitWfpBurstPresent = true;
                }
                else if (string.Equals(mapped, "WfpIsolationBreachAttempt", StringComparison.Ordinal))
                {
                    explicitWfpBreachPresent = true;
                }
            }
        }

        if (hostNetworkEvents is { Count: > 0 })
        {
            long arrivalMonoTicks = _timestampProvider();
            for (int i = 0; i < hostNetworkEvents.Count; i++)
            {
                TelemetryNetworkEvent netEvent = hostNetworkEvents[i];
                if (TryAttributeHostNetworkToGuest(
                    netEvent,
                    arrivalMonoTicks,
                    out GuestNetworkAttributionEntry match,
                    out bool ambiguousMultiTree))
                {
                    if (BuildAttributedNetworkEvent(netEvent, match) is { } attributedEv)
                    {
                        outputEvents.Add(attributedEv);
                    }
                }
                else if (ambiguousMultiTree)
                {
                    // Guest DID report matching flows across multiple execution trees; keep HOST_AUDIT
                    // without marking unattributedByGuest=true (prevents CDN multi-tree false positives).
                    if (BuildNetworkEvent(netEvent, forceHostVerified: true, unattributedByGuest: false) is { } ambiguousEv)
                    {
                        outputEvents.Add(ambiguousEv);
                    }
                }
                else if (deferUnattributedHostEvents
                    && IsEligibleForUnattributedEgressFlag(netEvent))
                {
                    if (_pendingHostNetworkRing.Count >= MaxPendingHostNetworkEntries)
                    {
                        PendingHostNetworkEntry evicted = _pendingHostNetworkRing[0];
                        _pendingHostNetworkRing.RemoveAt(0);
                        if (BuildNetworkEvent(
                            evicted.NetworkEvent,
                            forceHostVerified: true,
                            unattributedByGuest: IsEligibleForUnattributedEgressFlag(evicted.NetworkEvent)) is { } evictedEv)
                        {
                            outputEvents.Add(evictedEv);
                        }
                    }

                    _pendingHostNetworkRing.Add(new PendingHostNetworkEntry(arrivalMonoTicks, netEvent));
                }
                else
                {
                    // Do not flag blocked WFP drops, bytes_update summaries, private/IMDS IPs, or
                    // non-deferred stop/save-state flushes as guest-hidden unattributed egress.
                    bool markUnattributed = !deferUnattributedHostEvents
                        ? false
                        : IsEligibleForUnattributedEgressFlag(netEvent);
                    if (BuildNetworkEvent(netEvent, forceHostVerified: true, unattributedByGuest: markUnattributed) is { } unattributedEv)
                    {
                        outputEvents.Add(unattributedEv);
                    }
                }

                if (netEvent.IsBlocked)
                {
                    TrackWfpBlockedNetworkEvent(
                        netEvent,
                        explicitWfpBurstPresent,
                        explicitWfpBreachPresent,
                        outputEvents);
                }
            }
        }

        if (hostSecuritySignals is { Count: > 0 })
        {
            for (int i = 0; i < hostSecuritySignals.Count; i++)
            {
                OpenEvent? ev = BuildSecuritySignalEvent(hostSecuritySignals[i], forceHostVerified: true);
                if (ev is not null)
                {
                    outputEvents.Add(ev);
                }
            }
        }
    }

    public int DrainExpiredPendingHostNetworkEvents(bool flushAll, List<OpenEvent> outputEvents)
    {
        ArgumentNullException.ThrowIfNull(outputEvents);
        if (_pendingHostNetworkRing.Count == 0)
        {
            return 0;
        }

        int before = outputEvents.Count;
        ResolveOrExpirePendingHostNetworkEvents(flushAll, outputEvents);
        return outputEvents.Count - before;
    }

    public void AdaptOfflineDiff(
        OfflineDiffResult diff,
        DateTimeOffset scannedAtUtc,
        List<OpenEvent> outputEvents)
    {
        ArgumentNullException.ThrowIfNull(diff);
        ArgumentNullException.ThrowIfNull(outputEvents);

        if (diff.GuestAgentBinaryTampered && !_guestAgentDiskTamperSignalEmitted)
        {
            _guestAgentDiskTamperSignalEmitted = true;
            var fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["signal"] = "GuestAgentDiskTampered",
                ["category"] = "Tamper",
                ["severity"] = "Critical",
                ["source"] = "DiskDiff",
            };
            if (!string.IsNullOrWhiteSpace(diff.GuestAgentBinaryTamperDetail))
            {
                fields["summary"] = SanitizeField(diff.GuestAgentBinaryTamperDetail, 512);
            }

            outputEvents.Add(new OpenEvent(
                Event: "host.signal",
                Sequence: 0,
                TimestampUtc: scannedAtUtc,
                ProcessId: 0,
                ProcessStartKey: 0,
                Fields: fields)
            {
                TrustLevel = EventTrustLevel.HostVerified,
            });
        }

        if (diff.GuestAgentServiceTampered)
        {
            var fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["signal"] = "GuestAgentServiceTampered",
                ["category"] = "Tamper",
                ["severity"] = "Critical",
                ["source"] = "DiskDiff",
            };
            if (!string.IsNullOrWhiteSpace(diff.GuestAgentServiceTamperDetail))
            {
                fields["summary"] = SanitizeField(diff.GuestAgentServiceTamperDetail, 512);
            }

            outputEvents.Add(new OpenEvent(
                Event: "host.signal",
                Sequence: 0,
                TimestampUtc: scannedAtUtc,
                ProcessId: 0,
                ProcessStartKey: 0,
                Fields: fields)
            {
                TrustLevel = EventTrustLevel.HostVerified,
            });
        }

        for (int i = 0; i < diff.Files.Count; i++)
        {
            TelemetryFileEvent file = diff.Files[i];
            if (string.IsNullOrWhiteSpace(file.Path))
            {
                continue;
            }

            string cleanPath = SanitizeField(file.Path, MaxFieldChars);
            if (cleanPath.Length == 0)
            {
                continue;
            }

            var fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["path"] = cleanPath,
                ["action"] = string.IsNullOrWhiteSpace(file.Action) ? "Modified" : SanitizeField(file.Action, 64),
                ["sizeBytes"] = Math.Max(0L, file.SizeBytes).ToString(CultureInfo.InvariantCulture),
                ["isExtractable"] = file.CanExtract ? "true" : "false",
                ["documentHeaderLost"] = diff.IsDocumentHeaderLost(file.Path) ? "true" : "false",
                ["isPeHeader"] = diff.IsPeHeader(file.Path) ? "true" : "false",
                ["isSystemVersionDowngrade"] = diff.IsSystemVersionDowngrade(file.Path) ? "true" : "false",
                ["source"] = "DiskDiff",
            };

            if (diff.TryGetFileDiff(file.Path, out OfflineDiskFileDiff? fileDiff)
                && fileDiff is not null
                && !string.IsNullOrWhiteSpace(fileDiff.ActiveFileVersion))
            {
                fields["fileVersion"] = SanitizeField(fileDiff.ActiveFileVersion, 64);
            }

            if (!string.IsNullOrWhiteSpace(file.Sha256))
            {
                fields["sha256"] = SanitizeField(file.Sha256, 128);
            }

            if (diff.TryGetFileEntropy(file.Path, out double entropy) && double.IsFinite(entropy))
            {
                fields["entropy"] = entropy.ToString("F2", CultureInfo.InvariantCulture);
            }

            if (diff.TryGetOfflineFileSignature(file.Path, out OfflineDiskSignatureSnapshot? signature)
                && signature is not null)
            {
                string sigStatus = string.IsNullOrWhiteSpace(signature.SignatureStatus)
                    ? "Unverified"
                    : SanitizeField(signature.SignatureStatus, 64);
                fields["signatureStatus"] = sigStatus;
                if (!string.Equals(sigStatus, "SkippedBudget", StringComparison.OrdinalIgnoreCase))
                {
                    fields["signatureValid"] = signature.SignatureValid ? "true" : "false";
                }

                if (!string.IsNullOrWhiteSpace(signature.Signer))
                {
                    fields["signer"] = SanitizeField(signature.Signer, 256);
                }
            }
            else
            {
                fields["signatureStatus"] = "Unverified";
            }

            outputEvents.Add(new OpenEvent(
                Event: "disk.file",
                Sequence: 0,
                TimestampUtc: scannedAtUtc,
                ProcessId: 0,
                ProcessStartKey: 0,
                Fields: fields)
            {
                TrustLevel = EventTrustLevel.HostVerified,
            });
        }

        if (diff.RegistryChanges is { Count: > 0 } regChanges)
        {
            for (int i = 0; i < regChanges.Count; i++)
            {
                OfflineRegistryDiffEntry entry = regChanges[i];
                string normalizedKey = NormalizeRegistryKeyPath(entry.KeyPath);
                if (normalizedKey.Length == 0)
                {
                    continue;
                }

                var fields = new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["key"] = SanitizeField(normalizedKey, MaxFieldChars),
                    ["action"] = string.IsNullOrWhiteSpace(entry.Action) ? "Modified" : SanitizeField(entry.Action, 64),
                    ["isPersistence"] = entry.IsPersistence ? "true" : "false",
                    ["source"] = "DiskDiff",
                };

                if (!string.IsNullOrWhiteSpace(entry.ValueName))
                {
                    fields["value"] = SanitizeField(entry.ValueName, 512);
                }

                if (entry.CurrentValue is not null)
                {
                    fields["data"] = SanitizeField(entry.CurrentValue, 4_096);
                }

                outputEvents.Add(new OpenEvent(
                    Event: "disk.registry",
                    Sequence: 0,
                    TimestampUtc: scannedAtUtc,
                    ProcessId: 0,
                    ProcessStartKey: 0,
                    Fields: fields)
                {
                    TrustLevel = EventTrustLevel.HostVerified,
                });
            }
        }
    }

    public ProcessTreeResolution ResolveTreeGroup(
        int processId,
        ulong processStartKey,
        EventTrustLevel trustLevel,
        IReadOnlyList<ulong>? multiProcessKeys = null,
        bool isSuspiciousOrMalicious = false,
        bool isUnbackedApiCaller = false,
        DateTimeOffset eventTimestampUtc = default)
    {
        if (trustLevel == EventTrustLevel.HostVerified && processId <= 0)
        {
            return new ProcessTreeResolution(
                ExecutionTreeGroup: HostAuditGroup,
                IsCrossProcess: false,
                LeadActor: null,
                InstanceKey: null,
                ResolvedStartKey: 0);
        }

        TrackedProcessNode? node = FindTrackedProcess(processId, processStartKey);
        bool hasMultipleActors = CountDistinctNonZeroKeys(multiProcessKeys) >= 2;

        if (node is not null)
        {
            string effectiveGroup = node.ExecutionTreeGroup;
            bool isCrossProcess = hasMultipleActors || (node.Depth is > 0 and <= MaxExecutionTreeDepth);

            // Mode-split container post-injection taint routing (never reroutes Info / benign-profiles):
            // - API-Hook mode: routes CallerTrustTier >= 2 events on tainted containers to InjectorClusterId.
            // - ETW-Only mode: routes post-injection Suspicious/Malicious findings on tainted containers to InjectorClusterId.
            if (isSuspiciousOrMalicious
                && node.IsShellOrBrowserContainer
                && TryGetTaintedContainerEdge(node.ProcessId, node.ProcessStartKey, out TaintedContainerEdge edge))
            {
                if (edge.FromApiHook)
                {
                    if (isUnbackedApiCaller)
                    {
                        effectiveGroup = edge.InjectorClusterId;
                        isCrossProcess = true;
                    }
                }
                else if (eventTimestampUtc == default || eventTimestampUtc >= edge.TaintedAtUtc)
                {
                    effectiveGroup = edge.InjectorClusterId;
                    isCrossProcess = true;
                }
            }

            return new ProcessTreeResolution(
                ExecutionTreeGroup: effectiveGroup,
                IsCrossProcess: isCrossProcess,
                LeadActor: node.ImageName,
                InstanceKey: node.InstanceKey,
                ResolvedStartKey: node.ProcessStartKey);
        }

        if (processId <= 0)
        {
            return new ProcessTreeResolution(
                ExecutionTreeGroup: HostAuditGroup,
                IsCrossProcess: hasMultipleActors,
                LeadActor: null,
                InstanceKey: null,
                ResolvedStartKey: 0);
        }

        ulong fallbackKey = SanitizeStartKey(processStartKey, processId, 0);
        string fallbackGroup = string.Create(CultureInfo.InvariantCulture, $"tree:{_bootSeq}:pid{processId}");
        return new ProcessTreeResolution(
            ExecutionTreeGroup: fallbackGroup,
            IsCrossProcess: hasMultipleActors,
            LeadActor: null,
            InstanceKey: null,
            ResolvedStartKey: fallbackKey);
    }

    /// <param name="proc">The process as the guest reports it.</param>
    /// <param name="isStartConfirmed">Whether the kernel now confirms a start that was reported before.</param>
    /// <param name="hasOtherCreator">Whether that moved it to the process tree of another program.</param>
    private TrackedProcessNode TrackProcess(TelemetryProcessRecord proc, out bool isStartConfirmed, out bool hasOtherCreator)
    {
        isStartConfirmed = false;
        hasOtherCreator = false;
        int pid = Math.Max(1, proc.ProcessId);
        DateTimeOffset started = proc.StartedAtUtc == default ? DateTimeOffset.UtcNow : proc.StartedAtUtc.ToUniversalTime();
        ulong startKey = SanitizeStartKey(proc.ProcessStartKey, pid, started.UtcTicks);
        string imageName = ExtractImageName(proc.ImageName, proc.ImagePath, pid);
        bool isAlive = proc.IsAlive && !proc.ExitedAtUtc.HasValue;

        if (string.Equals(imageName, "lsass.exe", StringComparison.OrdinalIgnoreCase))
        {
            _lsassPids.Add(pid);
        }
        else if (!imageName.StartsWith("pid-", StringComparison.OrdinalIgnoreCase))
        {
            _lsassPids.Remove(pid);
        }

        if (_processesByKey.TryGetValue((pid, startKey), out TrackedProcessNode? existing))
        {
            if (!string.IsNullOrWhiteSpace(imageName) && !imageName.StartsWith("pid-", StringComparison.OrdinalIgnoreCase))
            {
                existing.ImageName = imageName;
            }

            if (!string.IsNullOrWhiteSpace(proc.ImagePath))
            {
                existing.ImagePath = proc.ImagePath;
            }

            existing.IsAlive = isAlive;
            _latestByPid[pid] = existing;
            if (existing.IsStartPending && !proc.IsStartPending)
            {
                existing.IsStartPending = false;
                isStartConfirmed = true;
                string namedGroup = existing.ExecutionTreeGroup;
                AttachToConfirmedParent(existing, proc);
                hasOtherCreator = existing.ExecutionTreeGroup != namedGroup;
            }

            return existing;
        }

        // Bound memory on pathological fork storms by evicting oldest exited/leaf entries instead of clearing all state.
        if (_processesByKey.Count >= MaxTrackedProcesses)
        {
            EvictOldestProcessNodes();
        }

        (TrackedProcessNode? parentNode, TrackedProcessNode? creatorNode) = FindParentAndCreator(proc);

        // If a real kernel ProcessStartKey arrives for an already-tracked synthetic pre-ETW snapshot
        // of the same PID, inherit its ExecutionTreeGroup so findings never duplicate across two trees.
        TrackedProcessNode? syntheticPredecessor = null;
        if (proc.ProcessStartKey > 0
            && _latestByPid.TryGetValue(pid, out TrackedProcessNode? priorForPid)
            && IsSyntheticStartKey(priorForPid.ProcessStartKey)
            && (priorForPid.ImageName.StartsWith("pid-", StringComparison.OrdinalIgnoreCase)
                || string.Equals(priorForPid.ImageName, imageName, StringComparison.OrdinalIgnoreCase))
            && Math.Abs((started - priorForPid.StartedAtUtc).TotalSeconds) <= 5.0)
        {
            syntheticPredecessor = priorForPid;
        }

        // Only split into a new ExecutionTreeGroup when the parent is a root-level (depth 0)
        // shell/browser container so payload -> cmd/powershell -> child remains in payload's tree.
        TrackedProcessNode? attachedParent = null;
        string treeGroup;
        int depth;
        if (syntheticPredecessor is not null)
        {
            treeGroup = syntheticPredecessor.ExecutionTreeGroup;
            depth = syntheticPredecessor.Depth;
            if (syntheticPredecessor.ParentKey is { } priorParentKey
                && _processesByKey.TryGetValue(priorParentKey, out TrackedProcessNode? priorParentNode))
            {
                attachedParent = priorParentNode;
            }
        }
        else if (TryResolveUnbackedSpawnedChildCluster(pid, started, out string? unbackedCluster)
            && !string.IsNullOrEmpty(unbackedCluster))
        {
            // API-Hook mode: unbacked child launched by a tainted container routes directly to the injector cluster.
            attachedParent = parentNode ?? creatorNode;
            treeGroup = unbackedCluster;
            depth = Math.Min(MaxExecutionTreeDepth, (attachedParent?.Depth ?? 0) + 1);
        }
        else if (TryResolveEtwTaintedContainerChild(parentNode, creatorNode, imageName, proc.ImagePath, started, out string? etwTaintedCluster, out TrackedProcessNode? taintedParent)
            && !string.IsNullOrEmpty(etwTaintedCluster))
        {
            // ETW-Only mode: <= 10s LOLBin or user-writable child launched from a tainted container routes to InjectorClusterId.
            attachedParent = taintedParent;
            treeGroup = etwTaintedCluster;
            depth = Math.Min(MaxExecutionTreeDepth, (taintedParent?.Depth ?? 0) + 1);
        }
        else
        {
            attachedParent = SelectTreeParent(proc, parentNode, creatorNode);
            if (attachedParent is not null)
            {
                treeGroup = attachedParent.ExecutionTreeGroup;
                depth = Math.Min(MaxExecutionTreeDepth, attachedParent.Depth + 1);
            }
            else if (TryResolveDroppedExecutableTree(proc.ImagePath, started, out DroppedExecutableAttribution dropped))
            {
                // Creation-time dropped-file attribution.
                treeGroup = dropped.ExecutionTreeGroup;
                depth = Math.Min(MaxExecutionTreeDepth, dropped.Depth + 1);
            }
            else
            {
                treeGroup = string.Create(CultureInfo.InvariantCulture, $"tree:{_bootSeq}:{startKey:x}");
                depth = 0;
            }
        }

        // Only treat browser filenames as depth-0 container splitters when backed by a canonical
        // browser install root or verified LocalAppData browser (prevents %TEMP%\chrome.exe from
        // splitting every spawned child into isolated depth-0 trees).
        bool isContainer = IsTrustedContainerProcess(imageName, proc.ImagePath, pid, startKey);
        string instanceKey = proc.ProcessStartKey > 0
            ? string.Create(CultureInfo.InvariantCulture, $"b:{_bootSeq}:k:{proc.ProcessStartKey}")
            : string.Create(CultureInfo.InvariantCulture, $"b:{_bootSeq}:p:{pid}:{started.UtcTicks}");

        (int Pid, ulong Key)? parentKey = attachedParent is not null
            ? (attachedParent.ProcessId, attachedParent.ProcessStartKey)
            : null;
        if (attachedParent is not null)
        {
            attachedParent.ChildCount++;
        }

        var node = new TrackedProcessNode
        {
            ProcessId = pid,
            ProcessStartKey = startKey,
            ImageName = imageName,
            ImagePath = proc.ImagePath,
            StartedAtUtc = started,
            ExecutionTreeGroup = treeGroup,
            Depth = depth,
            IsShellOrBrowserContainer = isContainer,
            InstanceKey = instanceKey,
            IsAlive = isAlive,
            IsStartPending = proc.IsStartPending,
            ParentKey = parentKey,
            InsertionOrder = ++_nextInsertionOrder,
        };

        _processesByKey[(pid, startKey)] = node;
        _latestByPid[pid] = node;
        return node;
    }

    private (TrackedProcessNode? Parent, TrackedProcessNode? Creator) FindParentAndCreator(TelemetryProcessRecord proc) =>
        (proc.ParentProcessId > 0 ? FindTrackedProcess(proc.ParentProcessId, proc.ParentProcessStartKey) : null,
            proc.CreatorProcessId > 0 && proc.CreatorProcessId != proc.ParentProcessId
                ? FindTrackedProcess(proc.CreatorProcessId, 0)
                : null);

    /// <summary>
    /// The process whose tree a new one belongs to. The creator goes first where it is not the parent that the process
    /// names, so that a forged parent cannot take a program out of the tree of the one that started it.
    /// </summary>
    private static TrackedProcessNode? SelectTreeParent(
        TelemetryProcessRecord proc, TrackedProcessNode? parent, TrackedProcessNode? creator)
    {
        TrackedProcessNode? usableCreator = creator is not null && !ShouldSplitNewTreeFromParent(creator) ? creator : null;
        TrackedProcessNode? usableParent = parent is not null && !ShouldSplitNewTreeFromParent(parent) ? parent : null;
        return proc.CreatorProcessId > 4 ? usableCreator ?? usableParent : usableParent ?? usableCreator;
    }

    /// <summary>
    /// Moves a process, with everything it started, to the tree of the program that really created it. Until the
    /// kernel confirmed the start, only the parent that the process names was known.
    /// </summary>
    private void AttachToConfirmedParent(TrackedProcessNode node, TelemetryProcessRecord proc)
    {
        (TrackedProcessNode? parent, TrackedProcessNode? creator) = FindParentAndCreator(proc);
        if (SelectTreeParent(proc, parent, creator) is not { } confirmed
            || confirmed == node
            || node.ParentKey == (confirmed.ProcessId, confirmed.ProcessStartKey))
        {
            return;
        }

        string oldGroup = node.ExecutionTreeGroup;
        TrackedProcessNode? oldParent = node.ParentKey is { } oldKey ? _processesByKey.GetValueOrDefault(oldKey) : null;
        if (oldParent is null ? node.Depth > 0 : oldParent.ExecutionTreeGroup != oldGroup)
        {
            // Something stronger than the parent put it there: a program that injected into the parent or wrote its file.
            return;
        }

        if (oldParent is not null)
        {
            oldParent.ChildCount = Math.Max(0, oldParent.ChildCount - 1);
        }

        confirmed.ChildCount++;
        node.ParentKey = (confirmed.ProcessId, confirmed.ProcessStartKey);
        var seen = new HashSet<TrackedProcessNode> { confirmed, node };
        var moved = new Queue<(TrackedProcessNode Node, int Depth)>([(node, confirmed.Depth + 1)]);
        while (moved.TryDequeue(out (TrackedProcessNode Node, int Depth) next))
        {
            next.Node.ExecutionTreeGroup = confirmed.ExecutionTreeGroup;
            next.Node.Depth = Math.Min(MaxExecutionTreeDepth, next.Depth);
            (int, ulong) key = (next.Node.ProcessId, next.Node.ProcessStartKey);
            foreach (TrackedProcessNode child in _processesByKey.Values)
            {
                if (child.ParentKey == key && child.ExecutionTreeGroup == oldGroup && seen.Add(child))
                {
                    moved.Enqueue((child, next.Depth + 1));
                }
            }
        }
    }

    private static bool ShouldSplitNewTreeFromParent(TrackedProcessNode parent) =>
        parent.IsShellOrBrowserContainer && parent.Depth == 0;

    private bool IsTrustedContainerProcess(string imageName, string? imagePath, int pid, ulong startKey)
    {
        if (!s_shellOrBrowserContainers.Contains(imageName))
        {
            return false;
        }

        // OS shells (explorer.exe, svchost.exe, services.exe, etc.) count when they run from a folder that ships them,
        // or while their path is unknown. Programs can write to other folders below C:\Windows, such as Temp.
        bool isBrowserName = s_edgeCanonicalBinaries.Contains(imageName)
            || s_chromeCanonicalBinaries.Contains(imageName)
            || s_braveCanonicalBinaries.Contains(imageName)
            || s_operaCanonicalBinaries.Contains(imageName)
            || s_firefoxCanonicalBinaries.Contains(imageName);

        if (!isBrowserName)
        {
            if (string.IsNullOrWhiteSpace(imagePath))
            {
                return true;
            }

            return ProcessTrustTable.IsInShippedProgramFolder(TrustDampingPolicy.NormalizePath(imagePath));
        }

        if (string.IsNullOrWhiteSpace(imagePath))
        {
            return false;
        }

        if (_isProcessConfirmedUntrustedOrMixedTrust?.Invoke(pid, startKey) == true)
        {
            return false;
        }

        string norm = imagePath.Trim().Replace('/', '\\');
        return StartsWithAnyPrefix(norm, s_edgeCanonicalRoots)
            || StartsWithAnyPrefix(norm, s_chromeCanonicalRoots)
            || StartsWithAnyPrefix(norm, s_braveCanonicalRoots)
            || StartsWithAnyPrefix(norm, s_operaCanonicalRoots)
            || StartsWithAnyPrefix(norm, s_firefoxCanonicalRoots)
            || (_isVerifiedLocalAppDataBrowser?.Invoke(pid, startKey, norm) ?? false);
    }

    private void EvictOldestProcessNodes()
    {
        int toEvict = Math.Min(ProcessEvictionBatchSize, _processesByKey.Count);
        if (toEvict <= 0)
        {
            return;
        }

        var candidates = new List<((int Pid, ulong Key) Id, TrackedProcessNode Node, int Priority)>(_processesByKey.Count);
        foreach (KeyValuePair<(int Pid, ulong Key), TrackedProcessNode> pair in _processesByKey)
        {
            TrackedProcessNode node = pair.Value;
            int priority;
            if (string.Equals(node.ImageName, "lsass.exe", StringComparison.OrdinalIgnoreCase))
            {
                priority = 4;
            }
            else if (!node.IsAlive && node.ChildCount <= 0)
            {
                priority = 0;
            }
            else if (!node.IsAlive)
            {
                priority = 1;
            }
            else if (node.ChildCount <= 0)
            {
                priority = 2;
            }
            else
            {
                priority = 3;
            }

            candidates.Add((pair.Key, node, priority));
        }

        candidates.Sort(static (left, right) =>
        {
            int cmp = left.Priority.CompareTo(right.Priority);
            if (cmp != 0)
            {
                return cmp;
            }

            cmp = left.Node.StartedAtUtc.CompareTo(right.Node.StartedAtUtc);
            return cmp != 0 ? cmp : left.Node.InsertionOrder.CompareTo(right.Node.InsertionOrder);
        });

        for (int i = 0; i < toEvict && i < candidates.Count; i++)
        {
            (int Pid, ulong Key) id = candidates[i].Id;
            TrackedProcessNode node = candidates[i].Node;
            if (_processesByKey.Remove(id))
            {
                if (_latestByPid.TryGetValue(id.Pid, out TrackedProcessNode? latest)
                    && ReferenceEquals(latest, node))
                {
                    _latestByPid.Remove(id.Pid);
                }

                if (node.ParentKey is { } parentKey
                    && _processesByKey.TryGetValue(parentKey, out TrackedProcessNode? parent))
                {
                    parent.ChildCount = Math.Max(0, parent.ChildCount - 1);
                }
            }
        }
    }

    private OpenEvent? BuildProcessStartEvent(TelemetryProcessRecord proc, TrackedProcessNode node)
    {
        var fields = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["process"] = SanitizeField(node.ImageName, 260),
        };

        if (!string.IsNullOrWhiteSpace(proc.ImagePath))
        {
            fields["imagePath"] = SanitizeField(proc.ImagePath, MaxFieldChars);
            fields["removableVolume"] = IsNonSystemRemovableVolumePath(proc.ImagePath) ? "true" : "false";
        }

        if (!string.IsNullOrWhiteSpace(proc.CommandLine))
        {
            fields["commandLine"] = SanitizeField(proc.CommandLine, MaxFieldChars);
        }

        if (!string.IsNullOrWhiteSpace(proc.CreationMethod))
        {
            fields["creationMethod"] = SanitizeField(proc.CreationMethod, 64);
        }

        int parentPid = Math.Max(0, proc.ParentProcessId);
        ulong parentKey = parentPid > 0
            ? ResolveParentStartKey(parentPid, proc.ParentProcessStartKey)
            : 0UL;
        TrackedProcessNode? parentNode = parentPid > 0 ? FindTrackedProcess(parentPid, parentKey) : null;

        // When kernel ETW CreatorProcessId identifies a different tracked non-system creator
        // (e.g. PPID spoofing via PROC_THREAD_ATTRIBUTE_PARENT_PROCESS or WMI breakaway),
        // prefer the unspoofable creator for parentProcess/parentImagePath and OpenEvent linkage.
        if (proc.CreatorProcessId > 4 && proc.CreatorProcessId != proc.ParentProcessId)
        {
            TrackedProcessNode? creatorNode = FindTrackedProcess(proc.CreatorProcessId, 0UL);
            if (creatorNode is not null)
            {
                parentPid = creatorNode.ProcessId;
                parentKey = creatorNode.ProcessStartKey;
                parentNode = creatorNode;
            }
        }

        if (parentNode is not null)
        {
            if (!string.IsNullOrWhiteSpace(parentNode.ImageName))
            {
                fields["parentProcess"] = SanitizeField(parentNode.ImageName, 260);
            }

            if (!string.IsNullOrWhiteSpace(parentNode.ImagePath))
            {
                fields["parentImagePath"] = SanitizeField(parentNode.ImagePath, MaxFieldChars);
            }
        }

        long? exitTicks = null;
        if (proc.ExitedAtUtc.HasValue)
        {
            long candidate = proc.ExitedAtUtc.Value.ToUniversalTime().UtcTicks;
            if (candidate >= node.StartedAtUtc.UtcTicks)
            {
                exitTicks = candidate;
            }
        }

        return new OpenEvent(
            Event: "process.start",
            Sequence: 0,
            TimestampUtc: node.StartedAtUtc,
            ProcessId: node.ProcessId,
            ProcessStartKey: node.ProcessStartKey,
            Fields: fields)
        {
            ParentProcessId = parentPid,
            ParentProcessStartKey = parentKey,
            ProcessExitTicks = exitTicks,
            TrustLevel = EventTrustLevel.GuestReported,
        };
    }

    private OpenEvent? BuildGuestFileEvent(TelemetryFileEvent ev)
    {
        string? eventName = MapFileActionToEventName(ev.Action);
        if (eventName is null || string.IsNullOrWhiteSpace(ev.Path))
        {
            return null;
        }

        string cleanPath = SanitizeField(ev.Path, MaxFieldChars);
        if (cleanPath.Length == 0)
        {
            return null;
        }

        DateTimeOffset ts = NormalizeTimestamp(ev.TimestampUtc);
        int pid = Math.Max(0, ev.ProcessId);
        ulong startKey = ResolveEventStartKey(pid, ev.ProcessStartKey);
        if (pid > 0 && startKey == 0UL)
        {
            startKey = SanitizeStartKey(0, pid, ts.UtcTicks);
        }

        string? procName = ResolveProcessName(ev.ProcessName, pid, startKey);

        var fields = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["path"] = cleanPath,
            ["isPlan9Share"] = IsPlan9SharePath(cleanPath) ? "true" : "false",
        };

        if (!string.IsNullOrWhiteSpace(procName))
        {
            fields["process"] = SanitizeField(procName, 260);
        }

        bool isOwnStoreRead = eventName == "file.read"
            && ResolveBrowserStoreOwnership(pid, startKey, cleanPath, procName) == BrowserStoreOwnership.Owner;
        if (eventName == "file.read")
        {
            fields["isOwningBrowser"] = isOwnStoreRead ? "true" : "false";
        }

        if (eventName is "file.create" or "file.write" or "file.rename" && pid > 0)
        {
            RecordDroppedExecutableWrite(cleanPath, pid, startKey, NormalizeTimestamp(ev.TimestampUtc));
            RecordMutatedModuleMetadataPath(cleanPath);
            if (!string.IsNullOrWhiteSpace(ev.OldPath))
            {
                RecordMutatedModuleMetadataPath(SanitizeField(ev.OldPath, MaxFieldChars));
            }
        }

        if (eventName == "file.rename" && !string.IsNullOrWhiteSpace(ev.OldPath))
        {
            string cleanOld = SanitizeField(ev.OldPath, MaxFieldChars);
            if (cleanOld.Length > 0)
            {
                fields["oldPath"] = cleanOld;
            }
        }

        if (eventName == "file.write" || ev.SizeBytes > 0)
        {
            fields["sizeBytes"] = Math.Max(0L, ev.SizeBytes).ToString(CultureInfo.InvariantCulture);
        }

        if (!string.IsNullOrWhiteSpace(ev.Sha256))
        {
            fields["sha256"] = SanitizeField(ev.Sha256, 128);
        }

        var item = new OpenEvent(
            Event: eventName,
            Sequence: ++_nextEventSequence,
            TimestampUtc: NormalizeTimestamp(ev.TimestampUtc),
            ProcessId: pid,
            ProcessStartKey: startKey,
            Fields: fields)
        {
            TrustLevel = EventTrustLevel.GuestReported,
        };
        return isOwnStoreRead && CanIdentityBeOpen(pid, startKey)
            ? AddImpostorReading(item, new Dictionary<string, string>(StringComparer.Ordinal) { ["isOwningBrowser"] = "false" })
            : item;
    }

    private bool CanIdentityBeOpen(int pid, ulong startKey) =>
        _canIdentityBeOpen?.Invoke(FindTrackedProcess(pid, startKey)?.ImageName) == true;

    private static OpenEvent AddImpostorReading(OpenEvent item, Dictionary<string, string> changedFields)
    {
        var fields = new Dictionary<string, string>(item.Fields, StringComparer.Ordinal);
        foreach ((string field, string value) in changedFields)
        {
            fields[field] = value;
        }

        return item with { IfImpostor = item with { Fields = fields } };
    }

    private OpenEvent? BuildGuestRegistryEvent(TelemetryRegistryEvent ev)
    {
        string? eventName = MapRegistryActionToEventName(ev.Action);
        if (eventName is null || string.IsNullOrWhiteSpace(ev.KeyPath))
        {
            return null;
        }

        string normalizedKey = NormalizeRegistryKeyPath(ev.KeyPath);
        if (normalizedKey.Length == 0)
        {
            return null;
        }

        DateTimeOffset ts = NormalizeTimestamp(ev.TimestampUtc);
        int pid = Math.Max(0, ev.ProcessId);
        ulong startKey = ResolveEventStartKey(pid, ev.ProcessStartKey);
        if (pid > 0 && startKey == 0UL)
        {
            startKey = SanitizeStartKey(0, pid, ts.UtcTicks);
        }

        string? procName = ResolveProcessName(ev.ProcessName, pid, startKey);

        var fields = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["key"] = SanitizeField(normalizedKey, MaxFieldChars),
        };

        if (!string.IsNullOrWhiteSpace(procName))
        {
            fields["process"] = SanitizeField(procName, 260);
        }

        if (eventName is "registry.set" or "registry.delete")
        {
            fields["value"] = !string.IsNullOrWhiteSpace(ev.ValueName)
                ? SanitizeField(ev.ValueName, 1_024)
                : string.Empty;
        }

        if (eventName == "registry.set" && ev.ValueData is not null)
        {
            fields["data"] = SanitizeField(ev.ValueData, 4_096);
        }

        if (eventName == "registry.set")
        {
            if (ev.DataSizeBytes > 0)
            {
                fields["dataSizeBytes"] = ev.DataSizeBytes.ToString(CultureInfo.InvariantCulture);
            }

            if (ev.IsPersistence)
            {
                fields["isPersistence"] = "true";
            }

            if (TryExtractClsidToken(normalizedKey, out string? clsid) && !string.IsNullOrEmpty(clsid))
            {
                fields["clsid"] = clsid;
            }
        }

        return new OpenEvent(
            Event: eventName,
            Sequence: ++_nextEventSequence,
            TimestampUtc: NormalizeTimestamp(ev.TimestampUtc),
            ProcessId: pid,
            ProcessStartKey: startKey,
            Fields: fields)
        {
            TrustLevel = EventTrustLevel.GuestReported,
        };
    }

    private OpenEvent? BuildNetworkEvent(
        TelemetryNetworkEvent ev,
        bool forceHostVerified,
        int attributedPid = 0,
        ulong attributedStartKey = 0,
        string? attributedProcessName = null,
        bool? unattributedByGuest = null)
    {
        bool isHostVerified = forceHostVerified;
        TelemetrySource effectiveSource = isHostVerified
            ? ev.Source
            : ClampGuestSource(ev.Source);

        string endpoint = SanitizeField(ev.RemoteEndpoint, 512);
        string protocol = string.IsNullOrWhiteSpace(ev.Protocol)
            ? "TCP"
            : SanitizeField(ev.Protocol, 32).ToUpperInvariant();

        DateTimeOffset ts = NormalizeTimestamp(ev.TimestampUtc);
        int pid = isHostVerified ? Math.Max(0, attributedPid) : Math.Max(0, ev.ProcessId);
        ulong startKey = isHostVerified
            ? (pid > 0 ? ResolveEventStartKey(pid, attributedStartKey) : 0UL)
            : ResolveEventStartKey(pid, ev.ProcessStartKey);
        if (pid > 0 && startKey == 0UL)
        {
            startKey = SanitizeStartKey(0, pid, ts.UtcTicks);
        }

        string? procName = isHostVerified
            ? (pid > 0 ? ResolveProcessName(attributedProcessName, pid, startKey) : null)
            : ResolveProcessName(ev.ProcessName, pid, startKey);

        string? cleanDomain = string.IsNullOrWhiteSpace(ev.DomainName)
            ? null
            : SanitizeField(ev.DomainName, 512);
        bool isPrivateIp = IsPrivateRfc1918Ip(endpoint);
        bool isRawIp = IsRawPublicIp(endpoint, cleanDomain);
        bool isKnownDoh = IsKnownDohResolver(endpoint, cleanDomain, ev.RemotePort);

        var fields = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["protocol"] = protocol,
            ["endpoint"] = endpoint,
            ["domain"] = cleanDomain ?? string.Empty,
            ["process"] = !string.IsNullOrWhiteSpace(procName) ? SanitizeField(procName, 260) : string.Empty,
            ["port"] = ev.RemotePort.ToString(CultureInfo.InvariantCulture),
            ["blocked"] = ev.IsBlocked ? "true" : "false",
            ["isPrivateIp"] = isPrivateIp ? "true" : "false",
            ["isRawIp"] = isRawIp ? "true" : "false",
            ["isKnownDohResolver"] = isKnownDoh ? "true" : "false",
            ["source"] = effectiveSource.ToString(),
        };

        if (ev.SourcePort > 0)
        {
            fields["sourcePort"] = ev.SourcePort.ToString(CultureInfo.InvariantCulture);
        }

        if (ev.DnsQueryType > 0)
        {
            fields["dnsQueryType"] = ev.DnsQueryType.ToString(CultureInfo.InvariantCulture);
        }

        if (ev.DnsStatus != 0 || ev.DnsQueryType > 0)
        {
            fields["dnsStatus"] = ev.DnsStatus.ToString(CultureInfo.InvariantCulture);
        }

        if (!string.IsNullOrWhiteSpace(ev.Outcome))
        {
            fields["outcome"] = SanitizeField(ev.Outcome, 64);
        }

        if (ev.BytesSent > 0)
        {
            fields["bytesSent"] = ev.BytesSent.ToString(CultureInfo.InvariantCulture);
        }

        if (!string.IsNullOrWhiteSpace(procName))
        {
            fields["process"] = SanitizeField(procName, 260);
        }

        if (isHostVerified && unattributedByGuest.HasValue)
        {
            fields["unattributedByGuest"] = unattributedByGuest.Value ? "true" : "false";
        }

        return new OpenEvent(
            Event: "network.observe",
            Sequence: isHostVerified ? 0 : ++_nextEventSequence,
            TimestampUtc: NormalizeTimestamp(ev.TimestampUtc),
            ProcessId: pid,
            ProcessStartKey: startKey,
            Fields: fields)
        {
            TrustLevel = isHostVerified ? EventTrustLevel.HostVerified : EventTrustLevel.GuestReported,
        };
    }

    private OpenEvent? BuildApiCallEvent(TelemetryApiEvent api)
    {
        if (api.ProcessId <= 0)
        {
            return null;
        }

        string apiToken = SanitizeApiIdentifier(api.ApiName);
        if (apiToken.Length == 0)
        {
            return null;
        }

        // Defense-in-depth for GetAsyncKeyState: ignore UI mouse buttons and modifier/lock keys
        // (matching native C17 sv_hooks_evasion_unhook.c filter) so desktop apps/scalers polling
        // shift/ctrl/alt/mouse never feed keylogger burst rules.
        uint? parsedAsyncKeyVkey = null;
        if (string.Equals(apiToken, "GetAsyncKeyState", StringComparison.Ordinal))
        {
            string? rawVkey = ExtractNamedArgValue(api.ArgumentsSummary ?? string.Empty, "vkey=")
                ?? ExtractNamedArgValue(api.Detail ?? string.Empty, "vkey=");
            if (TryParseUintToken(rawVkey, out uint vkeyVal))
            {
                if (IsBenignUiMouseOrModifierVkey(vkeyVal))
                {
                    return null;
                }

                parsedAsyncKeyVkey = vkeyVal & 0xFFu;
            }
        }

        int pid = api.ProcessId;
        ulong startKey = ResolveEventStartKey(pid, api.ProcessStartKey);
        if (startKey == 0)
        {
            startKey = SanitizeStartKey(0, pid, NormalizeTimestamp(api.TimestampUtc).UtcTicks);
        }

        string trust = MapCallerTrustTier(api.CallerTrustTier);
        string outcome = MapReturnStatusOutcome(apiToken, api.ReturnStatus);
        int resolvedTargetPid = api.TargetProcessId > 0 ? api.TargetProcessId : 0;
        if (resolvedTargetPid <= 0 && !IsSelfTargetedApiCall(api))
        {
            _ = TryExtractTargetPidFromApi(api, out resolvedTargetPid);
        }

        bool isRemote = !IsSelfTargetedApiCall(api)
            && resolvedTargetPid > 0
            && resolvedTargetPid != pid;

        var fields = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["api"] = apiToken,
            ["trust"] = trust,
            ["outcome"] = outcome,
            ["isRemote"] = isRemote ? "true" : "false",
        };

        string categoryToken = SanitizeApiIdentifier(api.Category);
        if (categoryToken.Length > 0)
        {
            fields["category"] = categoryToken;
        }

        string? procName = ResolveProcessName(api.ProcessName, pid, startKey);
        string safeProc = SanitizeApiIdentifier(procName);
        if (safeProc.Length > 0)
        {
            fields["process"] = safeProc;
        }

        DateTimeOffset timestamp = NormalizeTimestamp(api.TimestampUtc);

        // API-Hook container taint propagation: record cross-process injection targeting a container
        // and unbacked process spawns originating from an already-tainted container.
        // Never taint on OS SystemUi (CallerTrustTier == 0) internal process creation writes.
        if (isRemote && api.CallerTrustTier >= 1u && IsRemoteInjectionApi(apiToken, api))
        {
            RecordTaintedContainerEdge(
                injectorPid: pid,
                injectorStartKey: startKey,
                targetPid: resolvedTargetPid,
                targetStartKey: 0UL,
                timestampUtc: timestamp,
                fromApiHook: true);
            if (outcome != "failure")
            {
                bool takesControl = apiToken is not ("NtWriteVirtualMemory" or "WriteProcessMemory");
                _recordInjection?.Invoke(pid, GetKernelStartKey(startKey), resolvedTargetPid, 0ul, takesControl);
            }
        }

        if (parsedAsyncKeyVkey.HasValue)
        {
            fields["operation"] = string.Create(CultureInfo.InvariantCulture, $"vk_0x{parsedAsyncKeyVkey.Value:X2}");
        }

        TrackUnbackedSpawnedChildPrePass(api);

        ExtractWhitelistedApiArguments(api, apiToken, outcome, fields, out Dictionary<string, string>? impostorFields);
        EnsureAllApiFieldsValid(fields);

        var item = new OpenEvent(
            Event: "api.call",
            Sequence: ++_nextEventSequence,
            TimestampUtc: timestamp,
            ProcessId: pid,
            ProcessStartKey: startKey,
            Fields: fields)
        {
            TargetProcessId = isRemote ? resolvedTargetPid : 0,
            IsCallerInModule = trust != "other",
            TrustLevel = EventTrustLevel.GuestReported,
        };
        if (impostorFields is null)
        {
            return item;
        }

        EnsureAllApiFieldsValid(impostorFields);
        return AddImpostorReading(item, impostorFields);
    }

    /// <summary>
    /// The hook reports the process that was changed in the upper half of the signal's extra value. The guest's
    /// comparison of a process with its program file uses the hollowing signal without that value, so a proven
    /// difference never gets a target here.
    /// </summary>
    private static int GetChangedProcessId(TelemetrySecuritySignal signal) =>
        TryExtractNamedValue(signal.Detail ?? string.Empty, "aux=0x", out string? aux)
        && ulong.TryParse(aux!.TrimEnd(')'), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ulong value)
        && value >> 32 is > 4 and <= int.MaxValue
            ? (int)(value >> 32)
            : 0;

    private OpenEvent? BuildSecuritySignalEvent(TelemetrySecuritySignal signal, bool forceHostVerified)
    {
        bool isHostVerified = forceHostVerified;

        DateTimeOffset timestamp = NormalizeTimestamp(signal.TimestampUtc);

        if (isHostVerified)
        {
            string mappedSignal = MapHostSignalCode(signal.SignalCode);
            if (mappedSignal.Length == 0)
            {
                return null;
            }

            var fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["signal"] = mappedSignal,
                ["severity"] = signal.Severity.ToString(),
                ["source"] = signal.Source.ToString(),
            };

            if (!string.IsNullOrWhiteSpace(signal.Category))
            {
                fields["category"] = SanitizeField(signal.Category, 64);
            }

            if (!string.IsNullOrWhiteSpace(signal.Summary))
            {
                fields["summary"] = SanitizeField(signal.Summary, 512);
            }

            if (!string.IsNullOrWhiteSpace(signal.Detail))
            {
                fields["reason"] = SanitizeField(signal.Detail, 512);
                if (TryExtractNamedValue(signal.Detail, "structuralFlags=", out string? structFlags)
                    && !string.IsNullOrWhiteSpace(structFlags))
                {
                    fields["structuralFlags"] = SanitizeField(structFlags, 256);
                }

                if ((TryExtractNamedValue(signal.Detail, "staticCapabilities=", out string? staticCaps)
                        || TryExtractNamedValue(signal.Detail, "caps=", out staticCaps))
                    && !string.IsNullOrWhiteSpace(staticCaps))
                {
                    fields["staticCapabilities"] = SanitizeField(staticCaps, 256);
                }
            }

            if (mappedSignal is "HostUnmappedPeDetected"
                or "MemoryPayloadStaticAnalysis"
                or "ShellcodeStaticPrimitives"
                or "MemoryAmsiScriptAnalysis")
            {
                _ = fields.TryAdd("structuralFlags", "None");
            }

            if (string.Equals(mappedSignal, "GuestAgentDiskTampered", StringComparison.Ordinal))
            {
                _guestAgentDiskTamperSignalEmitted = true;
            }
            else if (string.Equals(mappedSignal, "WfpBlockedBurst", StringComparison.Ordinal))
            {
                _lastWfpBurstSignalUtc = timestamp;
            }
            else if (string.Equals(mappedSignal, "WfpIsolationBreachAttempt", StringComparison.Ordinal))
            {
                _lastWfpBreachSignalUtc = timestamp;
            }

            return new OpenEvent(
                Event: "host.signal",
                Sequence: 0,
                TimestampUtc: timestamp,
                ProcessId: 0,
                ProcessStartKey: 0,
                Fields: fields)
            {
                TrustLevel = EventTrustLevel.HostVerified,
            };
        }

        // Guest-reported security signals (both UserApiHook AND LiveKernel Tier-A signals).
        string apiToken = SanitizeApiIdentifier(signal.SignalCode);
        if (apiToken.Length == 0)
        {
            return null;
        }

        string categoryToken = SanitizeApiIdentifier(signal.Category);
        int pid = signal.ProcessId;
        if (pid <= 0)
        {
            bool allowSystemEtwTamper = string.Equals(categoryToken, "EtwTamper", StringComparison.Ordinal)
                || string.Equals(apiToken, "EtwSessionStoppedExternally", StringComparison.Ordinal)
                || string.Equals(apiToken, "EtwProviderSilentlyBlinded", StringComparison.Ordinal);
            if (!allowSystemEtwTamper)
            {
                return null;
            }

            // Preserve unattributed kernel/system ETW watchdog tamper signals using PID 4 (System)
            // so OpenRuleSession accepts api.signal and matches SV.Hook.Integrity.WatchdogEtwTamper.
            pid = 4;
        }

        ulong startKey = ResolveEventStartKey(pid, signal.ProcessStartKey);
        if (startKey == 0)
        {
            startKey = SanitizeStartKey(0, pid, timestamp.UtcTicks);
        }

        var guestFields = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["api"] = apiToken,
        };

        if (categoryToken.Length > 0)
        {
            guestFields["category"] = categoryToken;
        }

        string processToken = SanitizeApiIdentifier(ResolveProcessName(signal.ProcessName, pid, startKey));
        if (processToken.Length > 0)
        {
            guestFields["process"] = processToken;
        }

        uint? callerTier = TryExtractNamedValue(signal.Detail ?? string.Empty, "trustTier=", out string? rawTier)
            && TryParseUintToken(rawTier, out uint tier)
                ? tier
                : null;

        // These writes run code without any further step: a whole program, a waiting thread's return address, or a
        // function pointer that Windows calls during startup.
        if (apiToken is "RemotePeInjection" or "WaitingThreadHijacking" or "EarlyCascadeInjection"
            && callerTier >= 1u)
        {
            _recordInjection?.Invoke(pid, GetKernelStartKey(startKey), GetChangedProcessId(signal), 0ul, true);
        }

        return new OpenEvent(
            Event: "api.signal",
            Sequence: ++_nextEventSequence,
            TimestampUtc: timestamp,
            ProcessId: pid,
            ProcessStartKey: startKey,
            Fields: guestFields)
        {
            TargetProcessId = apiToken is "ProcessHollowing" ? GetChangedProcessId(signal) : 0,
            IsCallerInModule = callerTier is { } known && MapCallerTrustTier(known) != "other",
            TrustLevel = EventTrustLevel.GuestReported,
        };
    }

    private static TelemetrySource ClampGuestSource(TelemetrySource source) =>
        source == TelemetrySource.UserApiHook
            ? TelemetrySource.UserApiHook
            : TelemetrySource.LiveKernel;

    private OpenEvent? BuildProcessCpuEvent(TelemetryProcessCpuDelta delta, DateTimeOffset timestamp)
    {
        if (delta.ProcessId <= 0 || !double.IsFinite(delta.CpuPercent) || delta.CpuPercent < 0.0)
        {
            return null;
        }

        int pid = delta.ProcessId;
        ulong startKey = ResolveEventStartKey(pid, delta.ProcessStartKey);
        if (startKey == 0)
        {
            startKey = SanitizeStartKey(0, pid, timestamp.UtcTicks);
        }

        var fields = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["cpuPercent"] = Math.Round(delta.CpuPercent, 1, MidpointRounding.AwayFromZero)
                .ToString("F1", CultureInfo.InvariantCulture),
            ["userMs"] = Math.Max(0L, delta.UserTicksDelta / TimeSpan.TicksPerMillisecond)
                .ToString(CultureInfo.InvariantCulture),
            ["kernelMs"] = Math.Max(0L, delta.KernelTicksDelta / TimeSpan.TicksPerMillisecond)
                .ToString(CultureInfo.InvariantCulture),
            ["sampleMs"] = Math.Max(1, delta.SampleWindowMs).ToString(CultureInfo.InvariantCulture),
        };

        TrackedProcessNode? node = FindTrackedProcess(pid, startKey);
        if (node is not null)
        {
            fields["process"] = SanitizeField(node.ImageName, 260);
            if (!string.IsNullOrWhiteSpace(node.ImagePath))
            {
                fields["imagePath"] = SanitizeField(node.ImagePath, MaxFieldChars);
            }
        }

        return new OpenEvent(
            Event: "process.cpu",
            Sequence: 0,
            TimestampUtc: NormalizeTimestamp(timestamp),
            ProcessId: pid,
            ProcessStartKey: startKey,
            Fields: fields)
        {
            TrustLevel = EventTrustLevel.GuestReported,
        };
    }

    private void EvaluateHookCoincidence(
        TelemetryApiEvent api,
        List<HookCoincidenceSignal> outputCoincidences)
    {
        if (api.ProcessId <= 0)
        {
            return;
        }

        DateTimeOffset ts = NormalizeTimestamp(api.TimestampUtc);
        PruneExpiredHookRing(ts);

        HookCoincidenceTrait trait = ClassifyApiCoincidenceTrait(api, out int targetPid);
        if (trait == HookCoincidenceTrait.None || targetPid <= 0 || targetPid == api.ProcessId)
        {
            return;
        }

        ulong startKey = ResolveEventStartKey(api.ProcessId, api.ProcessStartKey);
        var current = new HookRingObservation(
            ts,
            api.ProcessId,
            startKey,
            targetPid,
            api.ApiName,
            api.Category,
            api.CallerTrustTier,
            trait);

        if (_coincidenceCountInCurrentSlice < MaxCoincidenceSignalsPerSlice)
        {
            HookCoincidenceTrait fastPeerTraits = HookCoincidenceTrait.None;
            foreach (HookRingObservation prior in _hookCoincidenceRing)
            {
                if (prior.ProcessId == current.ProcessId
                    && prior.TargetPid == current.TargetPid
                    && (prior.ProcessStartKey == 0 || current.ProcessStartKey == 0 || prior.ProcessStartKey == current.ProcessStartKey)
                    && (ts - prior.TimestampUtc) <= s_hookCoincidenceWindow)
                {
                    fastPeerTraits |= prior.Traits;
                }
            }

            HookCoincidenceTrait combinedFast = fastPeerTraits | trait;
            if ((combinedFast & (HookCoincidenceTrait.RemoteMemoryWrite | HookCoincidenceTrait.ThreadOrApcStart))
                == (HookCoincidenceTrait.RemoteMemoryWrite | HookCoincidenceTrait.ThreadOrApcStart))
            {
                RecordTaintedContainerEdge(
                    injectorPid: current.ProcessId,
                    injectorStartKey: current.ProcessStartKey,
                    targetPid: current.TargetPid,
                    targetStartKey: 0UL,
                    timestampUtc: ts,
                    fromApiHook: true);

                EmitCoincidenceIfNew(
                    "HookCoincidence.RemoteInjectionPair",
                    "HookCoincidence.Injection",
                    "Memory written and code run in another process within 500 ms",
                    "Within 500 ms, a program both wrote to another process's memory and ran code there through a remote thread, an APC, or a thread context.",
                    TelemetrySignalSeverity.High,
                    current,
                    ["T1055"],
                    ["loader"],
                    isStrong: true,
                    outputCoincidences);
            }
        }

        if (_hookCoincidenceRing.Count >= MaxHookCoincidenceRingEntries)
        {
            _ = _hookCoincidenceRing.Dequeue();
        }

        _hookCoincidenceRing.Enqueue(current);
    }

    private void EmitCoincidenceIfNew(
        string ruleId,
        string groupKey,
        string title,
        string detail,
        TelemetrySignalSeverity severity,
        HookRingObservation obs,
        IReadOnlyList<string> attckIds,
        IReadOnlyList<string> maliciousAxes,
        bool isStrong,
        List<HookCoincidenceSignal> output)
    {
        if (_coincidenceCountInCurrentSlice >= MaxCoincidenceSignalsPerSlice)
        {
            return;
        }

        if (!_coincidenceDedupe.Add((obs.ProcessId, obs.ProcessStartKey, ruleId)))
        {
            return;
        }

        ProcessTreeResolution tree = ResolveTreeGroup(obs.ProcessId, obs.ProcessStartKey, EventTrustLevel.GuestReported);
        _coincidenceCountInCurrentSlice++;
        output.Add(new HookCoincidenceSignal(
            RuleId: ruleId,
            GroupKey: groupKey,
            Title: title,
            Detail: detail,
            Severity: severity,
            ProcessId: obs.ProcessId,
            ProcessStartKey: obs.ProcessStartKey,
            LeadActor: tree.LeadActor,
            ExecutionTreeGroup: tree.ExecutionTreeGroup,
            TimestampUtc: obs.TimestampUtc,
            AttckIds: attckIds,
            MaliciousAxes: maliciousAxes,
            IsStrong: isStrong));
    }

    private void PruneExpiredHookRing(DateTimeOffset now)
    {
        while (_hookCoincidenceRing.Count > 0)
        {
            HookRingObservation oldest = _hookCoincidenceRing.Peek();
            if ((now - oldest.TimestampUtc) > s_hookCoincidenceWindow)
            {
                _ = _hookCoincidenceRing.Dequeue();
            }
            else
            {
                break;
            }
        }
    }

    /// <summary>
    /// Whether the Windows library for WMI made this call. It turns on every privilege that an administrator has
    /// before each query. Any library can have its name, so a process that loaded one from outside the system folders
    /// of Windows is not believed until that one is checked.
    /// </summary>
    private bool IsWmiClientLibraryCall(TelemetryApiEvent api) =>
        api.CallerModule?.StartsWith(ProcessTrustTable.WmiClientLibraryName + "+", StringComparison.OrdinalIgnoreCase) == true
        && _findProcessTrust?.Invoke(api.ProcessId, api.ProcessStartKey)
            is { ForeignModuleCheck: ProcessTrustTable.ModuleCheck.Passed };

    /// <summary>
    /// Whether PowerShell itself made this call. It turns on the debug privilege at every start with administrator
    /// rights, before it runs any script, so this says nothing about the script. PowerShell 7 can be installed in any
    /// folder, and its program names pwsh.dll as its original file.
    /// </summary>
    private bool IsPowerShell(TelemetryApiEvent api) =>
        _findProcessTrust?.Invoke(api.ProcessId, api.ProcessStartKey) is { IsInjectedByOther: false } process
        && (IsShippedPowerShell(process.ImagePath)
            || (process is { SignatureValid: true, TrustTier: ImageSignatureTrustTier.MicrosoftApp }
                && "pwsh.dll".Equals(process.OriginalFileName, StringComparison.OrdinalIgnoreCase)
                && "pwsh.exe".Equals(Path.GetFileName(process.ImagePath), StringComparison.OrdinalIgnoreCase)));

    private static bool IsShippedPowerShell(string? imagePath) =>
        TrustDampingPolicy.NormalizePath(imagePath)
            is @"C:\WINDOWS\SYSTEM32\WINDOWSPOWERSHELL\V1.0\POWERSHELL.EXE"
            or @"C:\WINDOWS\SYSWOW64\WINDOWSPOWERSHELL\V1.0\POWERSHELL.EXE";

    private static bool IsSelfTargetedApiCall(TelemetryApiEvent api)
    {
        // Authoritative structured TargetProcessId takes precedence over text heuristics so
        // attacker-controlled parameters (e.g. param=0xFFFFFFFFFFFFFFFF or ASCII previews)
        // can never force isRemote="false" on a known remote target PID.
        if (api.TargetProcessId > 0)
        {
            return api.TargetProcessId == api.ProcessId;
        }

        if (TryExtractTargetPidFromApi(api, out int targetPid) && targetPid > 0)
        {
            return targetPid == api.ProcessId;
        }

        string summary = api.ArgumentsSummary ?? string.Empty;
        string detail = api.Detail ?? string.Empty;
        return ContainsAnchoredSelfPseudoHandle(summary) || ContainsAnchoredSelfPseudoHandle(detail);
    }

    private static bool ContainsAnchoredSelfPseudoHandle(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        return text.Contains("target=0xFFFFFFFFFFFFFFFF", StringComparison.OrdinalIgnoreCase)
            || text.Contains("target=0xFFFFFFFFFFFFFFFE", StringComparison.OrdinalIgnoreCase)
            || text.Contains("handle=0xFFFFFFFFFFFFFFFF", StringComparison.OrdinalIgnoreCase)
            || text.Contains("handle=0xFFFFFFFFFFFFFFFE", StringComparison.OrdinalIgnoreCase)
            || text.Contains("processHandle=0xFFFFFFFFFFFFFFFF", StringComparison.OrdinalIgnoreCase)
            || text.Contains("threadHandle=0xFFFFFFFFFFFFFFFE", StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryExtractTargetPidFromApi(TelemetryApiEvent api, out int targetPid)
    {
        if (api.TargetProcessId > 0)
        {
            targetPid = api.TargetProcessId;
            return true;
        }

        string summary = api.ArgumentsSummary ?? string.Empty;
        if (TryExtractTargetPid(summary, out targetPid))
        {
            return true;
        }

        string detail = api.Detail ?? string.Empty;
        return TryExtractTargetPid(detail, out targetPid);
    }

    private static HookCoincidenceTrait ClassifyApiCoincidenceTrait(TelemetryApiEvent api, out int targetPid)
    {
        targetPid = 0;
        string? apiName = api.ApiName;
        if (string.IsNullOrWhiteSpace(apiName)
            || IsSelfTargetedApiCall(api)
            || !TryExtractTargetPidFromApi(api, out targetPid)
            || targetPid <= 0
            || targetPid == api.ProcessId)
        {
            targetPid = 0;
            return HookCoincidenceTrait.None;
        }

        return apiName switch
        {
            "NtWriteVirtualMemory" or "WriteProcessMemory" => HookCoincidenceTrait.RemoteMemoryWrite,
            "NtMapViewOfSection" or "NtMapViewOfSectionEx" =>
                IsExecutableSectionProtection(api) ? HookCoincidenceTrait.RemoteMemoryWrite : HookCoincidenceTrait.None,
            // Exclude bare NtResumeThread because Windows CreateProcessInternalW routinely invokes
            // NtWriteVirtualMemory + NtResumeThread on every normal child process creation.
            "CreateRemoteThread" or "CreateRemoteThreadEx" or "NtCreateThreadEx"
                or "NtQueueApcThread" or "NtQueueApcThreadEx" or "NtQueueApcThreadEx2"
                or "NtSetContextThread" or "RtlWow64SetThreadContext" => HookCoincidenceTrait.ThreadOrApcStart,
            _ => HookCoincidenceTrait.None,
        };
    }

    private static bool IsExecutableSectionProtection(TelemetryApiEvent api)
    {
        return HasExecutableProtectionToken(api.ArgumentsSummary)
            || HasExecutableProtectionToken(api.Detail);
    }

    private static bool HasExecutableProtectionToken(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        if (text.Contains("PAGE_EXECUTE", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return TryParseNamedHexUint(text, "protect=", out uint protect)
            && (protect & 0xF0u) != 0u;
    }

    /// <summary>
    /// Notes which processes were opened for reading, before any event of the batch is tagged. Windows also refuses
    /// many opens of an ordinary process list, so those count. Any other failure does not show that the process exists.
    /// </summary>
    private void RecordProcessMemoryOpens(
        IReadOnlyList<TelemetryApiEvent>? apiEvents,
        IReadOnlyList<TelemetryStructuredEtwEvent>? structuredEtw)
    {
        for (int i = 0; i < (apiEvents?.Count ?? 0); i++)
        {
            TelemetryApiEvent api = apiEvents![i];
            if (string.Equals(api.ApiName, "NtOpenProcess", StringComparison.Ordinal)
                && (IsAccessDeniedStatus(api.ReturnStatus) || MapReturnStatusOutcome(api.ApiName, api.ReturnStatus) == "success")
                && ProcessScanTracker.TryParseAccess(api.ArgumentsSummary, out uint access)
                && TryExtractTargetPidFromApi(api, out int targetPid))
            {
                _processScans.Record(api.ProcessId, targetPid, access, NormalizeTimestamp(api.TimestampUtc));
            }
        }

        for (int i = 0; i < (structuredEtw?.Count ?? 0); i++)
        {
            TelemetryStructuredEtwEvent etw = structuredEtw![i];
            if (IsOpenProcess(etw)
                && (HasReturnCode(etw.Detail, "0x00000000") || HasReturnCode(etw.Detail, AccessDeniedCode)))
            {
                _processScans.Record(etw.ProcessId, etw.TargetProcessId, etw.Flags, NormalizeTimestamp(etw.TimestampUtc));
            }
        }

        _processScans.RemoveExpired();
    }

    private static bool IsOpenProcess(TelemetryStructuredEtwEvent etw) =>
        etw.Kind == TelemetryStructuredEtwKind.ProcessAccess
        && !string.Equals(etw.Action, "OpenThread", StringComparison.OrdinalIgnoreCase);

    private static bool IsDeniedLsassMemoryOpen(TelemetryStructuredEtwEvent etw, string? targetProcess, string detail) =>
        IsOpenProcess(etw)
        && (etw.Flags & ProcessReadAccessMask) != 0u
        && string.Equals(targetProcess, "lsass.exe", StringComparison.OrdinalIgnoreCase)
        && HasReturnCode(detail, AccessDeniedCode);

    private static bool HasReturnCode(string? detail, string code) =>
        detail?.Contains("ReturnCode=" + code, StringComparison.OrdinalIgnoreCase) == true;

    /// <summary>Whether a refused open of LSASS was part of a list of the processes outside the caller's own tree.</summary>
    private bool IsPartOfProcessList(int callerPid, ulong callerStartKey, int targetPid, uint access, DateTimeOffset timestamp)
    {
        string? callerTree = FindTrackedProcess(callerPid, callerStartKey)?.ExecutionTreeGroup;
        return _processScans.IsScan(
            callerPid,
            targetPid,
            access,
            timestamp,
            otherPid => callerTree is not null
                && string.Equals(FindTrackedProcess(otherPid, startKey: 0UL)?.ExecutionTreeGroup, callerTree, StringComparison.Ordinal));
    }

    private static bool HasProcessAccess(TelemetryApiEvent api, uint accessMask)
    {
        return HasProcessAccessToken(api.ArgumentsSummary, accessMask)
            || HasProcessAccessToken(api.Detail, accessMask);
    }

    private static bool HasProcessAccessToken(string? text, uint accessMask)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        if (text.Contains("PROCESS_VM_READ", StringComparison.OrdinalIgnoreCase)
            || text.Contains("PROCESS_ALL_ACCESS", StringComparison.OrdinalIgnoreCase)
            || ((accessMask & ProcessDuplicateHandleAccess) != 0u
                && text.Contains("PROCESS_DUP_HANDLE", StringComparison.OrdinalIgnoreCase))
            || text.Contains("GENERIC_ALL", StringComparison.OrdinalIgnoreCase)
            || text.Contains("GENERIC_READ", StringComparison.OrdinalIgnoreCase)
            || text.Contains("MAXIMUM_ALLOWED", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (TryParseNamedHexUint(text, "access=", out uint mask) && (mask & accessMask) != 0u)
        {
            return true;
        }

        // Handle composite bitmask strings such as "access=PROCESS_QUERY_INFORMATION|0x10000000".
        int accessIdx = text.IndexOf("access=", StringComparison.OrdinalIgnoreCase);
        if (accessIdx >= 0)
        {
            int pos = accessIdx + "access=".Length;
            while (pos < text.Length && !char.IsWhiteSpace(text[pos]) && text[pos] != ',' && text[pos] != ';')
            {
                if (pos + 2 < text.Length && text[pos] == '0' && text[pos + 1] is 'x' or 'X')
                {
                    int hexStart = pos + 2;
                    int hexEnd = hexStart;
                    while (hexEnd < text.Length && char.IsAsciiHexDigit(text[hexEnd]))
                    {
                        hexEnd++;
                    }

                    if (hexEnd > hexStart
                        && uint.TryParse(text.AsSpan(hexStart, hexEnd - hexStart), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out uint partMask)
                        && (partMask & accessMask) != 0u)
                    {
                        return true;
                    }

                    pos = hexEnd;
                    continue;
                }

                pos++;
            }
        }

        return false;
    }

    private static bool IsAccessDeniedStatus(string? returnStatus)
    {
        if (string.IsNullOrWhiteSpace(returnStatus))
        {
            return false;
        }

        string trimmed = returnStatus.Trim();
        return trimmed.Equals(AccessDeniedCode, StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("STATUS_ACCESS_DENIED", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("ERROR_ACCESS_DENIED", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("5", StringComparison.Ordinal);
    }

    private static bool TryParseNamedHexUint(string text, string marker, out uint value)
    {
        value = 0u;
        int idx = text.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
        {
            return false;
        }

        int start = idx + marker.Length;
        if (start + 2 < text.Length && text[start] == '0' && text[start + 1] is 'x' or 'X')
        {
            start += 2;
        }
        else
        {
            return false;
        }

        int end = start;
        while (end < text.Length && Uri.IsHexDigit(text[end]))
        {
            end++;
        }

        return end > start
            && uint.TryParse(text.AsSpan(start, end - start), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);
    }

    private void TrackWfpBlockedNetworkEvent(
        TelemetryNetworkEvent ev,
        bool explicitWfpBurstPresent,
        bool explicitWfpBreachPresent,
        List<OpenEvent> outputEvents)
    {
        DateTimeOffset ts = NormalizeTimestamp(ev.TimestampUtc);
        string endpoint = SanitizeField(ev.RemoteEndpoint, 512);
        bool isPrivateIp = IsPrivateRfc1918Ip(endpoint);
        bool isLinkLocalMetadata = string.Equals(endpoint, "169.254.169.254", StringComparison.Ordinal);

        while (_wfpBlockedWindow.Count > 0)
        {
            WfpBlockedObservation oldest = _wfpBlockedWindow.Peek();
            if ((ts - oldest.TimestampUtc) > s_wfpBurstWindow || oldest.TimestampUtc > ts)
            {
                _ = _wfpBlockedWindow.Dequeue();
            }
            else
            {
                break;
            }
        }

        if (_wfpBlockedWindow.Count >= MaxWfpBlockedWindowEntries)
        {
            _ = _wfpBlockedWindow.Dequeue();
        }

        _wfpBlockedWindow.Enqueue(new WfpBlockedObservation(
            ts,
            endpoint,
            ev.RemotePort,
            isPrivateIp,
            Math.Max(0L, ev.BytesSent)));

        var distinctPrivateIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var distinctEndpoints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (WfpBlockedObservation obs in _wfpBlockedWindow)
        {
            if (obs.Endpoint.Length > 0)
            {
                distinctEndpoints.Add(obs.Endpoint);
                if (obs.IsPrivateIp)
                {
                    distinctPrivateIps.Add(obs.Endpoint);
                }
            }
        }

        bool isBreachAttempt = ev.BytesSent >= WfpExfilBytesThreshold
            || isLinkLocalMetadata
            || distinctPrivateIps.Count >= WfpLanBreachAttemptThreshold;
        if (isBreachAttempt
            && !explicitWfpBreachPresent
            && (!_lastWfpBreachSignalUtc.HasValue || (ts - _lastWfpBreachSignalUtc.Value) >= s_wfpSignalCooldown))
        {
            _lastWfpBreachSignalUtc = ts;
            outputEvents.Add(BuildSyntheticWfpHostSignal(
                signalCode: "WfpIsolationBreachAttempt",
                severity: "Critical",
                summary: "Host WFP intercepted a blocked isolation breach or covert exfiltration attempt",
                endpoint: endpoint,
                port: ev.RemotePort,
                timestampUtc: ts));
        }

        bool isBlockedBurst = _wfpBlockedWindow.Count >= WfpBurstEventThreshold
            || distinctEndpoints.Count >= WfpBurstDistinctEndpointThreshold;
        if (isBlockedBurst
            && !explicitWfpBurstPresent
            && (!_lastWfpBurstSignalUtc.HasValue || (ts - _lastWfpBurstSignalUtc.Value) >= s_wfpSignalCooldown))
        {
            _lastWfpBurstSignalUtc = ts;
            outputEvents.Add(BuildSyntheticWfpHostSignal(
                signalCode: "WfpBlockedBurst",
                severity: "High",
                summary: "Host WFP intercepted a burst of blocked outbound connections",
                endpoint: endpoint,
                port: ev.RemotePort,
                timestampUtc: ts));
        }
    }

    private static OpenEvent BuildSyntheticWfpHostSignal(
        string signalCode,
        string severity,
        string summary,
        string endpoint,
        ushort port,
        DateTimeOffset timestampUtc)
    {
        var fields = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["signal"] = signalCode,
            ["category"] = "Network",
            ["severity"] = severity,
            ["source"] = nameof(TelemetrySource.HostNetwork),
            ["blocked"] = "true",
            ["summary"] = summary,
        };

        if (!string.IsNullOrEmpty(endpoint))
        {
            fields["endpoint"] = endpoint;
        }

        if (port > 0)
        {
            fields["port"] = port.ToString(CultureInfo.InvariantCulture);
        }

        return new OpenEvent(
            Event: "host.signal",
            Sequence: 0,
            TimestampUtc: timestampUtc,
            ProcessId: 0,
            ProcessStartKey: 0,
            Fields: fields)
        {
            TrustLevel = EventTrustLevel.HostVerified,
        };
    }

    private void ExtractWhitelistedApiArguments(
        TelemetryApiEvent api,
        string apiToken,
        string outcome,
        Dictionary<string, string> fields,
        out Dictionary<string, string>? impostorFields)
    {
        impostorFields = null;
        string summary = api.ArgumentsSummary ?? string.Empty;
        string detail = api.Detail ?? string.Empty;

        // 1. Module loads: expose ONLY safe whitelisted DLL leaf names from arguments (never api.ModuleName,
        //    which is the hook's declaring module such as ntdll.dll/kernelbase.dll).
        if (apiToken is "LdrLoadDll" or "LoadLibraryExW" or "LoadLibraryW" or "LoadLibraryA")
        {
            string? modLeaf = ExtractLoadedModuleLeafName(summary) ?? ExtractLoadedModuleLeafName(detail);
            if (!string.IsNullOrEmpty(modLeaf))
            {
                string safeMod = SanitizeApiIdentifier(modLeaf);
                if (safeMod.Length > 0)
                {
                    fields["module"] = safeMod;
                }
            }
        }

        // 2. Socket send: Stratum JSON-RPC boolean feature tag (never forwards raw payload strings!).
        if (apiToken is "send" or "WSASend")
        {
            if (ContainsStratumSignature(summary) || ContainsStratumSignature(detail))
            {
                fields["tag"] = "stratum_jsonrpc";
            }
        }

        // 3. SMB admin share mounts / copies (prefer SMB admin shares over local \\?\ device paths).
        if (apiToken is "WNetAddConnection2W" or "CopyFileExW" or "CopyFile2")
        {
            string? uncPath = SelectBestUncSharePath(ExtractUncSharePath(summary), ExtractUncSharePath(detail));
            if (!string.IsNullOrEmpty(uncPath))
            {
                fields["path"] = SanitizeField(uncPath, MaxApiPathChars);
                if (IsSmbAdminSharePath(uncPath))
                {
                    fields["tag"] = "smb_admin_share";
                }
            }
        }

        // 4. NtFsControlFile / NtDeviceIoControlFile USN journal deletion and raw volume lock/dismount IOCTLs.
        if (apiToken is "NtFsControlFile" or "NtDeviceIoControlFile")
        {
            if (summary.Contains("FSCTL_DELETE_USN_JOURNAL", StringComparison.OrdinalIgnoreCase)
                || detail.Contains("FSCTL_DELETE_USN_JOURNAL", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("0x000900f8", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("0x900f8", StringComparison.OrdinalIgnoreCase))
            {
                fields["ioctl"] = "FSCTL_DELETE_USN_JOURNAL";
                fields["tag"] = "delete_usn_journal";
            }
            else if (summary.Contains("FSCTL_LOCK_VOLUME", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("0x00090018", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("0x90018", StringComparison.OrdinalIgnoreCase))
            {
                fields["ioctl"] = "FSCTL_LOCK_VOLUME";
                fields["tag"] = "volume_lock";
            }
            else if (summary.Contains("FSCTL_DISMOUNT_VOLUME", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("0x00090020", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("0x90020", StringComparison.OrdinalIgnoreCase))
            {
                fields["ioctl"] = "FSCTL_DISMOUNT_VOLUME";
                fields["tag"] = "volume_dismount";
            }
            else if (summary.Contains("FSCTL_ALLOW_EXTENDED_DASD_IO", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("IOCTL_DISK_SET_DRIVE_LAYOUT", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("0x00090083", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("0x90083", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("0x0007C010", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("0x7C010", StringComparison.OrdinalIgnoreCase))
            {
                fields["ioctl"] = "RAW_DISK_WRITE";
                fields["tag"] = "raw_disk_write";
            }
            else if (summary.Contains("FSCTL_PIPE_IMPERSONATE", StringComparison.OrdinalIgnoreCase)
                || detail.Contains("FSCTL_PIPE_IMPERSONATE", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("0x0011001C", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("0x11001C", StringComparison.OrdinalIgnoreCase))
            {
                fields["ioctl"] = "FSCTL_PIPE_IMPERSONATE";
                fields["tag"] = "pipe_impersonate";
            }
        }

        // 5. LSASS target tag for credential dump primitives (text OR tracked lsass.exe targetPid).
        //    For NtOpenProcess, require memory-read/all/dup access. Windows refuses that access while LSA
        //    protection is on, so a refused open is an attempt and gets its own tag.
        if (apiToken is "NtOpenProcess" or "NtReadVirtualMemory" or "MiniDumpWriteDump")
        {
            bool isLsassTarget = summary.Contains("lsass", StringComparison.OrdinalIgnoreCase)
                || detail.Contains("lsass", StringComparison.OrdinalIgnoreCase)
                || (TryExtractTargetPid(summary, out int summaryTargetPid) && _lsassPids.Contains(summaryTargetPid))
                || (TryExtractTargetPid(detail, out int detailTargetPid) && _lsassPids.Contains(detailTargetPid));
            if (isLsassTarget)
            {
                if (apiToken != "NtOpenProcess")
                {
                    fields["tag"] = "lsass_target";
                }
                else if (IsAccessDeniedStatus(api.ReturnStatus))
                {
                    if (HasProcessAccess(api, ProcessReadAccessMask))
                    {
                        fields["tag"] = ProcessScanTracker.TryParseAccess(summary, out uint access)
                            && TryExtractTargetPidFromApi(api, out int lsassPid)
                            && IsPartOfProcessList(
                                api.ProcessId, api.ProcessStartKey, lsassPid, access, NormalizeTimestamp(api.TimestampUtc))
                                ? LsassDeniedScanTag
                                : LsassDeniedTag;
                    }
                }
                else if (!string.Equals(outcome, "failure", StringComparison.Ordinal)
                    && HasProcessAccess(api, ProcessReadAccessMask | ProcessDuplicateHandleAccess))
                {
                    fields["tag"] = "lsass_target";
                }
            }
        }

        // 6. AMSI patch memory protection change on NtProtectVirtualMemory (strictly targeting amsi.dll).
        if (apiToken == "NtProtectVirtualMemory")
        {
            bool referencesAmsi = summary.Contains("amsi.dll", StringComparison.OrdinalIgnoreCase)
                || detail.Contains("amsi.dll", StringComparison.OrdinalIgnoreCase);
            if (referencesAmsi)
            {
                fields["module"] = "amsi.dll";
                fields["tag"] = "amsi_patch";
            }
        }

        // 6b. Remote MEM_IMAGE unmap indicator for Process Hollowing (excludes Chromium Mojo MEM_MAPPED unmaps).
        if (apiToken is "NtUnmapViewOfSection" or "NtUnmapViewOfSectionEx")
        {
            if (summary.Contains("isImage=true", StringComparison.OrdinalIgnoreCase)
                || detail.Contains("isImage=true", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("isImage=1", StringComparison.OrdinalIgnoreCase))
            {
                fields["tag"] = "unmap_remote_image";
            }
        }

        // 6c. Executable section mapping tag for remote NtMapViewOfSection(Ex) (excludes benign RW shared IPC).
        if (apiToken is "NtMapViewOfSection" or "NtMapViewOfSectionEx")
        {
            if (summary.Contains("EXECUTE", StringComparison.OrdinalIgnoreCase)
                || detail.Contains("EXECUTE", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("PAGE_EXECUTE", StringComparison.OrdinalIgnoreCase))
            {
                fields["tag"] = "exec_section_map";
            }
        }

        // 7. Socket connect endpoints, ports, and private IP flag for LAN scan detection.
        if (apiToken is "WSAConnect" or "connect" or "WinHttpConnect" or "InternetConnectW" or "InternetConnectA")
        {
            bool isPrivateIp = false;
            ushort resolvedPort = api.AuxPort;
            if (TryExtractIpEndpointAndPort(summary, out string? ip, out ushort port)
                || TryExtractIpEndpointAndPort(detail, out ip, out port))
            {
                if (!string.IsNullOrEmpty(ip))
                {
                    fields["endpoint"] = SanitizeField(ip, MaxApiPathChars);
                    isPrivateIp = IsPrivateRfc1918Ip(ip);
                }

                if (port > 0)
                {
                    resolvedPort = port;
                }
            }

            if (apiToken is "WinHttpConnect" or "InternetConnectW" or "InternetConnectA")
            {
                string? rawServer = ExtractNamedArgValue(summary, "server=")
                    ?? ExtractNamedArgValue(detail, "server=")
                    ?? ExtractFirstPositionalNonKvArg(summary);
                if (resolvedPort == 0
                    && (TryParseNamedUshort(summary, "port=", out ushort namedPort)
                        || TryParseNamedUshort(detail, "port=", out namedPort)))
                {
                    resolvedPort = namedPort;
                }

                if (!string.IsNullOrWhiteSpace(rawServer))
                {
                    if (IPAddress.TryParse(rawServer.Trim('[', ']'), out IPAddress? parsedIp))
                    {
                        string ipText = (parsedIp.IsIPv4MappedToIPv6 ? parsedIp.MapToIPv4() : parsedIp).ToString();
                        fields["endpoint"] = SanitizeField(ipText, MaxApiPathChars);
                        isPrivateIp = IsPrivateRfc1918Ip(ipText);
                        fields["isRawIp"] = IsRawPublicIp(ipText, null) ? "true" : "false";
                        if (IsKnownDohResolver(ipText, null, resolvedPort))
                        {
                            fields["isKnownDohResolver"] = "true";
                        }
                    }
                    else
                    {
                        string safeDomain = SanitizeApiIdentifier(rawServer);
                        if (safeDomain.Length > 0)
                        {
                            fields["domain"] = safeDomain;
                            if (IsKnownDohResolver(null, safeDomain, resolvedPort))
                            {
                                fields["isKnownDohResolver"] = "true";
                            }
                        }
                    }
                }
            }

            if (resolvedPort > 0)
            {
                fields["port"] = resolvedPort.ToString(CultureInfo.InvariantCulture);
            }

            fields["isPrivateIp"] = isPrivateIp ? "true" : "false";
        }

        // 8. Browser credential store file opens via NtCreateFile/NtOpenFile from non-owning processes.
        //    Correlating on the same real-time hook ring eliminates cross-stream ETW Bulk flush ordering races.
        if (apiToken is "NtCreateFile" or "NtOpenFile")
        {
            string? openedPath = ExtractNtCreateFileWindowsPath(summary) ?? ExtractNtCreateFileWindowsPath(detail);
            if (!string.IsNullOrEmpty(openedPath) && IsBrowserCredentialStorePath(openedPath))
            {
                bool isOwner = ResolveBrowserStoreOwnership(api.ProcessId, api.ProcessStartKey, openedPath, api.ProcessName) == BrowserStoreOwnership.Owner;
                if (!isOwner || CanIdentityBeOpen(api.ProcessId, api.ProcessStartKey))
                {
                    Dictionary<string, string> target = isOwner ? impostorFields = new(StringComparer.Ordinal) : fields;
                    target["path"] = SanitizeField(openedPath, MaxApiPathChars);
                    target["tag"] = "browser_cred_open";
                }
            }
        }

        // 9. Go os/exec.(*Cmd).Start: expose target path and tag shell/LOLBin command launches.
        if (apiToken == "GoExecCmdStart")
        {
            string? goPath = ExtractGoExecPath(summary) ?? ExtractGoExecPath(detail);
            if (!string.IsNullOrEmpty(goPath))
            {
                fields["path"] = SanitizeField(goPath, MaxApiPathChars);
                string leaf = ExtractPathLeaf(goPath);
                if (s_goShellCmdExecutables.Contains(leaf))
                {
                    fields["tag"] = "shell_cmd";
                }
            }
        }

        // 10. Windows Credential Manager / Vault enumeration by non-browser / non-Git credential helpers.
        if (apiToken is "CredEnumerateW" or "CredReadW" or "VaultEnumerateItems" or "VaultGetItem" or "CredReadDomainCredentialsW")
        {
            bool isExcluded = IsExcludedCredentialVaultCaller(api.ProcessId, api.ProcessStartKey);
            if (!isExcluded || CanIdentityBeOpen(api.ProcessId, api.ProcessStartKey))
            {
                Dictionary<string, string> target = isExcluded ? impostorFields = new(StringComparer.Ordinal) : fields;
                target["tag"] = "cred_vault_access";
            }
        }

        // 11. Named pipes (NtCreateNamedPipeFile / CreateNamedPipeW / ConnectNamedPipe / CallNamedPipeW).
        if (apiToken is "NtCreateNamedPipeFile" or "CreateNamedPipeW" or "ConnectNamedPipe" or "CallNamedPipeW")
        {
            string? rawPipe = ExtractNamedArgValue(summary, "pipeName=")
                ?? ExtractNamedArgValue(summary, "name=")
                ?? ExtractNamedArgValue(detail, "pipeName=")
                ?? ExtractFirstPositionalNonKvArg(summary);
            string safePipe = SanitizePipeNameToken(rawPipe);
            if (safePipe.Length > 0)
            {
                fields["pipeName"] = safePipe;
            }
        }

        // 12. Kernel driver loads / unloads (NtLoadDriver / NtUnloadDriver).
        if (apiToken is "NtLoadDriver" or "NtUnloadDriver")
        {
            string? rawDriver = ExtractNamedArgValue(summary, "driverServiceName=")
                ?? ExtractNamedArgValue(summary, "driver=")
                ?? ExtractNamedArgValue(detail, "driverServiceName=");
            if (!string.IsNullOrWhiteSpace(rawDriver))
            {
                string safeDriver = SanitizeApiIdentifier(ExtractPathLeaf(rawDriver));
                if (safeDriver.Length > 0)
                {
                    fields["driverName"] = safeDriver;
                }
            }
        }

        // 13. HTTP verbs, URLs, and download destinations (WinHttp / WinINet / URLDownloadToFileA/W).
        if (apiToken is "WinHttpOpenRequest" or "HttpOpenRequestW" or "HttpOpenRequestA")
        {
            TrySplitLegacyTwoArgs(summary, out string? posVerb, out string? posObj);
            string? rawVerb = ExtractNamedArgValue(summary, "verb=") ?? ExtractNamedArgValue(detail, "verb=") ?? posVerb;
            string safeVerb = SanitizeApiIdentifier(rawVerb);
            if (safeVerb.Length > 0)
            {
                fields["httpVerb"] = safeVerb.ToUpperInvariant();
            }

            string? rawObj = ExtractNamedArgValue(summary, "object=") ?? ExtractNamedArgValue(detail, "object=") ?? posObj;
            if (!string.IsNullOrWhiteSpace(rawObj))
            {
                string cleanObj = SanitizeField(rawObj, MaxApiPathChars);
                if (cleanObj.Length > 0)
                {
                    fields["remoteUrl"] = cleanObj;
                }
            }
        }
        else if (apiToken is "InternetOpenUrlW" or "InternetOpenUrlA" or "URLDownloadToFileW" or "URLDownloadToFileA")
        {
            TrySplitLegacyTwoArgs(summary, out string? posUrl, out string? posFile);
            string? rawUrl = ExtractNamedArgValue(summary, "url=") ?? ExtractNamedArgValue(detail, "url=") ?? posUrl;
            if (!string.IsNullOrWhiteSpace(rawUrl))
            {
                string cleanUrl = SanitizeField(rawUrl, MaxApiPathChars);
                if (cleanUrl.Length > 0)
                {
                    fields["remoteUrl"] = cleanUrl;
                    PopulateHostFieldsFromUrl(cleanUrl, fields);
                }
            }

            string? rawFile = ExtractNamedArgValue(summary, "file=")
                ?? ExtractNamedArgValue(summary, "path=")
                ?? ExtractNamedArgValue(detail, "file=")
                ?? posFile;
            if (!string.IsNullOrWhiteSpace(rawFile))
            {
                string cleanFile = SanitizeField(rawFile, MaxApiPathChars);
                if (cleanFile.Length > 0)
                {
                    fields["path"] = cleanFile;
                    fields["localPath"] = cleanFile;
                }
            }
        }

        // 14. DNS query domains (DnsQuery_W/A/Ex, GetAddrInfoW/ExW).
        if (apiToken is "DnsQuery_W" or "DnsQuery_A" or "DnsQueryEx" or "GetAddrInfoW" or "GetAddrInfoExW")
        {
            string? rawHost = ExtractNamedArgValue(summary, "name=")
                ?? ExtractNamedArgValue(summary, "host=")
                ?? ExtractNamedArgValue(detail, "name=")
                ?? ExtractNamedArgValue(detail, "host=")
                ?? ExtractFirstPositionalNonKvArg(summary);
            if (!string.IsNullOrWhiteSpace(rawHost))
            {
                string safeDomain = SanitizeApiIdentifier(rawHost);
                if (safeDomain.Length > 0)
                {
                    fields["domain"] = safeDomain;
                }
            }
        }

        // 15. Windows Service creation / modification (CreateServiceW/A, ChangeServiceConfigW/A).
        if (apiToken is "CreateServiceW" or "CreateServiceA" or "ChangeServiceConfigW" or "ChangeServiceConfigA")
        {
            TrySplitLegacyTwoArgs(summary, out string? posArg1, out string? posArg2);
            bool isChangeConfig = apiToken is "ChangeServiceConfigW" or "ChangeServiceConfigA";
            string? rawSvc = ExtractNamedArgValue(summary, "service=")
                ?? ExtractNamedArgValue(detail, "service=")
                ?? (!isChangeConfig ? posArg1 : null);
            string safeSvc = SanitizeApiIdentifier(rawSvc);
            if (safeSvc.Length > 0)
            {
                fields["serviceName"] = safeSvc;
            }

            string? rawBin = ExtractNamedArgValue(summary, "binaryPath=")
                ?? ExtractNamedArgValue(detail, "binaryPath=")
                ?? (isChangeConfig ? posArg1 : posArg2);
            if (!string.IsNullOrWhiteSpace(rawBin))
            {
                string cleanBin = SanitizeField(rawBin, MaxApiPathChars);
                if (cleanBin.Length > 0)
                {
                    fields["path"] = cleanBin;
                }
            }
        }

        // 16. Input hook types and global vs thread-local scope (SetWindowsHookExW/A).
        if (apiToken is "SetWindowsHookExW" or "SetWindowsHookExA")
        {
            string? rawHook = ExtractNamedArgValue(summary, "hookType=") ?? ExtractNamedArgValue(detail, "hookType=");
            string safeHook = NormalizeWindowsHookTypeToken(rawHook);
            if (safeHook.Length > 0)
            {
                fields["hookType"] = safeHook;
            }

            string? rawThreadId = ExtractNamedArgValue(summary, "threadId=") ?? ExtractNamedArgValue(detail, "threadId=");
            if (TryParseUintToken(rawThreadId, out uint hookThreadId))
            {
                fields["isGlobal"] = hookThreadId == 0u ? "true" : "false";
            }
            else if (safeHook is "WH_KEYBOARD_LL" or "WH_MOUSE_LL")
            {
                fields["isGlobal"] = "true";
            }
            else
            {
                fields["isGlobal"] = "false";
            }
        }

        // 17. Token privilege enablement (NtAdjustPrivilegesToken / LookupPrivilegeValueW).
        if (apiToken is "NtAdjustPrivilegesToken" or "LookupPrivilegeValueW")
        {
            string? rawPriv = ExtractNamedArgValue(summary, "firstLuid=")
                ?? ExtractNamedArgValue(summary, "name=")
                ?? ExtractNamedArgValue(summary, "privilege=")
                ?? ExtractNamedArgValue(detail, "firstLuid=")
                ?? ExtractNamedArgValue(detail, "name=")
                ?? (apiToken == "LookupPrivilegeValueW" ? ExtractFirstPositionalNonKvArg(summary) : null);
            string safePriv = NormalizePrivilegeLuidOrName(rawPriv);
            if (safePriv.Length > 0)
            {
                fields["privilegeName"] = safePriv;
            }

            if (apiToken == "NtAdjustPrivilegesToken")
            {
                string? rawDisableAll = ExtractNamedArgValue(summary, "disableAll=") ?? ExtractNamedArgValue(detail, "disableAll=");
                bool isDisableAll = string.Equals(rawDisableAll, "true", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(rawDisableAll, "1", StringComparison.Ordinal);
                string? rawAttrs = ExtractNamedArgValue(summary, "firstAttrs=") ?? ExtractNamedArgValue(detail, "firstAttrs=");
                bool hasEnableAttr = TryParseUintToken(rawAttrs, out uint privAttrs) && (privAttrs & 0x2u) != 0u;
                bool isExactSuccess = IsExactStatusSuccess(api.ReturnStatus);
                string? rawEnabledPrivs = ExtractNamedArgValue(summary, "enabledPrivs=") ?? ExtractNamedArgValue(detail, "enabledPrivs=");
                if (TryParseUintToken(rawEnabledPrivs, out uint enabledPrivs))
                {
                    uint highValuePrivs = enabledPrivs & HighValuePrivilegeMask;
                    if (!isDisableAll && isExactSuccess && highValuePrivs != 0u)
                    {
                        // Elevated tools and the Git for Windows shell turn on the debug privilege as routine, and
                        // backup tools turn on the backup and restore privileges together, so each of these gets a
                        // weak tag. The driver and operating system privileges, or debug together with backup or
                        // restore, keep the heavy tag.
                        uint privilegedCore = highValuePrivs & (TcbPrivilegeMask | LoadDriverPrivilegeMask);
                        bool isForWmi = highValuePrivs == HighValueAdministratorPrivilegeMask && IsWmiClientLibraryCall(api);
                        string? tag = isForWmi ? "debug_priv_mixed"
                            : (highValuePrivs & ~(BackupPrivilegeMask | RestorePrivilegeMask)) == 0u ? "backup_priv"
                            : highValuePrivs != DebugPrivilegeMask ? "priv_enabled"
                            : enabledPrivs != DebugPrivilegeMask ? "debug_priv_mixed"
                            : IsPowerShell(api) ? null
                            : "debug_priv_only";
                        if (tag is not null)
                        {
                            fields["tag"] = tag;
                        }

                        int namedLuid = BitOperations.TrailingZeroCount(privilegedCore != 0u ? privilegedCore : highValuePrivs);
                        fields["privilegeName"] = NormalizePrivilegeLuidOrName(namedLuid.ToString(CultureInfo.InvariantCulture));
                    }
                }
                else if (!isDisableAll && isExactSuccess && hasEnableAttr)
                {
                    // An older hook reports only the first privilege of the request.
                    fields["tag"] = "priv_enabled";
                }
            }
        }

        // 18. File attributes and file deletions (SetFileAttributesW, DeleteFileW, NtDeleteFile).
        if (apiToken == "SetFileAttributesW")
        {
            string? rawPath = ExtractNamedArgValue(summary, "path=")
                ?? ExtractNamedArgValue(detail, "path=")
                ?? ExtractFirstPositionalNonKvArg(summary);
            if (!string.IsNullOrWhiteSpace(rawPath))
            {
                string cleanPath = SanitizeField(rawPath, MaxApiPathChars);
                if (cleanPath.Length > 0)
                {
                    fields["path"] = cleanPath;
                }
            }

            string? rawAttrs = ExtractNamedArgValue(summary, "attrs=") ?? ExtractNamedArgValue(detail, "attrs=");
            string safeAttrs = NormalizeFileAttributesToken(rawAttrs);
            if (safeAttrs.Length > 0)
            {
                fields["fileAttributes"] = safeAttrs;
            }
        }
        else if (apiToken is "DeleteFileW" or "NtDeleteFile")
        {
            string? rawPath = ExtractNtCreateFileWindowsPath(summary)
                ?? ExtractNamedArgValue(summary, "path=")
                ?? ExtractNamedArgValue(detail, "path=");
            if (!string.IsNullOrWhiteSpace(rawPath))
            {
                string cleanPath = SanitizeField(rawPath, MaxApiPathChars);
                if (cleanPath.Length > 0)
                {
                    fields["path"] = cleanPath;
                }
            }
        }

        // 19. COM CLSIDs & elevation / DCOM lateral monikers (CoCreateInstance / CoCreateInstanceEx / CoGetObject).
        if (apiToken is "CoCreateInstance" or "CoCreateInstanceEx" or "CoGetObject")
        {
            string? rawClsid = ExtractNamedArgValue(summary, "clsid=")
                ?? ExtractNamedArgValue(detail, "clsid=");
            string? rawMoniker = ExtractNamedArgValue(summary, "moniker=")
                ?? ExtractNamedArgValue(detail, "moniker=");
            if (TryExtractClsidToken(rawClsid ?? rawMoniker ?? summary, out string? clsid)
                && !string.IsNullOrEmpty(clsid))
            {
                fields["clsid"] = clsid;
            }

            string? rawTag = ExtractNamedArgValue(summary, "tag=") ?? ExtractNamedArgValue(detail, "tag=");
            string safeTag = SanitizeApiIdentifier(rawTag);
            if (safeTag.Length > 0)
            {
                fields["tag"] = safeTag;
            }
            else if (!string.IsNullOrWhiteSpace(rawMoniker)
                && rawMoniker.Contains("Elevation:", StringComparison.OrdinalIgnoreCase))
            {
                fields["tag"] = "com_elevation_moniker";
            }
            else if (apiToken == "CoCreateInstanceEx")
            {
                string? rawRemoteServer = ExtractNamedArgValue(summary, "server=") ?? ExtractNamedArgValue(detail, "server=");
                if (!string.IsNullOrWhiteSpace(rawRemoteServer)
                    && !string.Equals(rawRemoteServer, "null", StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(rawRemoteServer, "localhost", StringComparison.OrdinalIgnoreCase))
                {
                    fields["tag"] = "dcom_lateral_exec";
                }
            }
        }

        // 20. In-process WMI query & method execution (WbemExecQuery / WbemExecMethod).
        //     query= is always the final TLV field in WbemExecQuery; slice to end so multi-column
        //     WQL queries containing ", " (e.g. SELECT Name, DisplayName FROM ...) are never truncated.
        if (apiToken is "WbemExecQuery" or "WbemExecMethod")
        {
            string? rawQuery = ExtractTailNamedArgValue(summary, "query=")
                ?? ExtractNamedArgValue(summary, "objectPath=")
                ?? ExtractTailNamedArgValue(detail, "query=");
            if (!string.IsNullOrWhiteSpace(rawQuery))
            {
                string cleanQuery = SanitizeField(rawQuery, MaxApiPathChars);
                if (cleanQuery.Length > 0)
                {
                    fields["wmiQuery"] = cleanQuery;
                }

                string wmiClass = SanitizeApiIdentifier(ExtractWmiClassName(rawQuery));
                if (wmiClass.Length > 0)
                {
                    fields["wmiClass"] = wmiClass;
                }
            }
        }

        // 21. Vectored Exception Handler registration trust (RtlAddVectoredExceptionHandler)
        //     and hardware-breakpoint debug register writes (NtSetContextThread / RtlWow64SetThreadContext).
        if (apiToken is "NtSetContextThread" or "RtlWow64SetThreadContext"
            && (api.Flags & ApiEventFlagHwbpContext) != 0u)
        {
            fields["tag"] = "hwbp_dr_set";
        }

        if (apiToken == "RtlAddVectoredExceptionHandler")
        {
            string? rawHandlerTrust = ExtractNamedArgValue(summary, "handlerTrust=")
                ?? ExtractNamedArgValue(detail, "handlerTrust=");
            string? rawHandlerModule = ExtractNamedArgValue(summary, "handlerModule=")
                ?? ExtractNamedArgValue(detail, "handlerModule=");
            string safeHandlerModule = SanitizeApiIdentifier(ExtractPathLeaf(rawHandlerModule ?? string.Empty));
            if (safeHandlerModule.Length > 0)
            {
                fields["module"] = safeHandlerModule;
            }

            if (!string.IsNullOrWhiteSpace(rawHandlerTrust))
            {
                string trustToken = NormalizeHandlerTrustToken(rawHandlerTrust);
                if (trustToken.Length > 0)
                {
                    fields["flags"] = "veh_" + trustToken;
                    if (string.Equals(trustToken, "other", StringComparison.Ordinal))
                    {
                        fields["tag"] = "veh_unbacked_handler";
                    }
                }
            }
        }

        // 22. Token duplication, impersonation, and token-based process creation.
        if (apiToken is "NtDuplicateToken" or "DuplicateTokenEx")
        {
            string? rawTokenType = ExtractNamedArgValue(summary, "tokenType=") ?? ExtractNamedArgValue(detail, "tokenType=");
            string safeOp = SanitizeApiIdentifier(rawTokenType);
            fields["operation"] = safeOp.Length > 0 ? safeOp : "token_duplicate";
            bool isHighRiskDup = string.Equals(safeOp, "TokenPrimary", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("access=0x2000000", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("access=0x02000000", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("access=0xF01FF", StringComparison.OrdinalIgnoreCase);
            fields["tag"] = isHighRiskDup ? "token_duplicate_primary" : "token_duplicate";
        }
        else if (apiToken == "OpenProcessToken")
        {
            // Only access that lets the caller copy or assume the token counts. Process lists just query it, and an
            // elevated installer borrows the token of the desktop shell to do something with fewer rights.
            if (TryExtractTargetPidFromApi(api, out int tokenOwnerPid)
                && tokenOwnerPid != api.ProcessId
                && TryParseNamedHexUint(summary, "access=", out uint tokenAccess)
                && (tokenAccess & TokenTakeoverAccessMask) != 0u
                && !IsDesktopShell(tokenOwnerPid))
            {
                fields["tag"] = "token_open_other";
            }
        }
        else if (apiToken is "SetThreadToken" or "ImpersonateLoggedOnUser")
        {
            fields["operation"] = apiToken == "SetThreadToken" ? "set_thread_token" : "impersonate_logged_on_user";

            // .NET and the Windows management library put a copy of the program's own token on a thread to switch on
            // privileges for a moment. The hook marks a token that gives the thread nothing the process lacks. The mark
            // only counts in the arguments, because the detail can hold the name of a library.
            if (ExtractNamedArgValue(summary, "sameLogon=") != "true")
            {
                fields["tag"] = "token_impersonate";
            }
        }
        else if (apiToken == "CreateProcessWithTokenW")
        {
            fields["operation"] = "create_process_with_token";
            fields["tag"] = "token_spawn";
            string? rawApp = ExtractNamedArgValue(summary, "app=") ?? ExtractNamedArgValue(detail, "app=");
            if (!string.IsNullOrWhiteSpace(rawApp))
            {
                string cleanApp = SanitizeField(rawApp, MaxApiPathChars);
                if (cleanApp.Length > 0)
                {
                    fields["path"] = cleanApp;
                }
            }
        }

        // 23. Direct SAM/SECURITY/LSA Secrets registry hive opens via NtOpenKey/RegOpenKeyExW.
        if (apiToken is "NtOpenKey" or "NtOpenKeyEx" or "RegOpenKeyExW")
        {
            string? rawKey = ExtractNamedArgValue(summary, "keyPath=")
                ?? ExtractNamedArgValue(summary, "subKey=")
                ?? summary;
            if (IsSamOrSecurityHiveKeyPath(rawKey))
            {
                fields["tag"] = "sam_security_hive";
            }
            else if (rawKey.Trim().Trim('"').Equals("SAM", StringComparison.OrdinalIgnoreCase))
            {
                // The hook reports only the subkey, so this may be HKLM\SAM or a key of the same name elsewhere.
                fields["tag"] = "sam_key";
            }
        }

        // 23b. ETW session tamper control (ControlTraceW STOP/UPDATE or StopTraceW on protected sessions).
        if (apiToken is "ControlTraceW" or "StopTraceW")
        {
            string? rawInstance = ExtractNamedArgValue(summary, "instance=")
                ?? ExtractNamedArgValue(detail, "instance=")
                ?? ExtractFirstPositionalNonKvArg(summary);
            uint controlCode = apiToken == "StopTraceW" ? 1u : 0u;
            string? rawControl = ExtractNamedArgValue(summary, "controlCode=") ?? ExtractNamedArgValue(detail, "controlCode=");
            if (TryParseUintToken(rawControl, out uint parsedCode))
            {
                controlCode = parsedCode;
            }

            if (controlCode is 1u or 2u && IsProtectedEtwSessionName(rawInstance))
            {
                fields["tag"] = "protected_etw_stop";
            }
        }

        // 24. Screen capture detection on BitBlt (SRCCOPY = 0x00CC0020 and desktop-scale >= 320x200).
        if (apiToken == "BitBlt")
        {
            if (summary.Contains("0x00CC0020", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("0xCC0020", StringComparison.OrdinalIgnoreCase)
                || summary.Contains("SRCCOPY", StringComparison.OrdinalIgnoreCase))
            {
                string? rawW = ExtractNamedArgValue(summary, "width=") ?? ExtractNamedArgValue(detail, "width=");
                string? rawH = ExtractNamedArgValue(summary, "height=") ?? ExtractNamedArgValue(detail, "height=");
                uint w = 0u;
                uint h = 0u;
                bool hasDimensions = TryParseUintToken(rawW, out w) && TryParseUintToken(rawH, out h);
                if (!hasDimensions || (w >= 320u && h >= 200u))
                {
                    fields["tag"] = "screen_capture";
                }
            }
        }

        // 25. AMSI buffer/string hook content tags.
        //     script= is always the final TLV field; slice to end so multi-statement scripts
        //     containing "; " or ", " are never truncated before content-tag classification.
        if (apiToken is "AmsiScanBuffer" or "AmsiScanString")
        {
            string? scriptContent = ExtractTailNamedArgValue(summary, "script=") ?? summary;
            string tags = ComputeScriptContentTags(scriptContent);
            if (tags.Length > 0)
            {
                fields["contentTags"] = tags;
            }
        }
    }

    private static string? ExtractTailNamedArgValue(string text, string keyEquals)
    {
        if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(keyEquals))
        {
            return null;
        }

        int idx = text.IndexOf(keyEquals, StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
        {
            return null;
        }

        int start = idx + keyEquals.Length;
        if (start >= text.Length)
        {
            return null;
        }

        string tail = text[start..].Trim();
        return tail.Length > 0 ? tail : null;
    }

    private static string? ExtractFirstPositionalNonKvArg(string summary)
    {
        if (string.IsNullOrWhiteSpace(summary))
        {
            return null;
        }

        int comma = summary.IndexOf(", ", StringComparison.Ordinal);
        string first = (comma > 0 ? summary[..comma] : summary).Trim();
        if (first.Length == 0)
        {
            return null;
        }

        int eq = first.IndexOf('=');
        if (eq > 0 && eq < 24 && !first.Contains("://", StringComparison.Ordinal) && !first.Contains('\\'))
        {
            bool looksLikeKey = true;
            for (int i = 0; i < eq; i++)
            {
                if (!char.IsAsciiLetterOrDigit(first[i]) && first[i] != '_')
                {
                    looksLikeKey = false;
                    break;
                }
            }

            if (looksLikeKey)
            {
                return null;
            }
        }

        return first;
    }

    private static void TrySplitLegacyTwoArgs(string summary, out string? first, out string? second)
    {
        first = null;
        second = null;
        if (string.IsNullOrWhiteSpace(summary))
        {
            return;
        }

        string? candidateFirst = ExtractFirstPositionalNonKvArg(summary);
        if (candidateFirst is null)
        {
            return;
        }

        first = candidateFirst;
        int comma = summary.IndexOf(", ", StringComparison.Ordinal);
        if (comma > 0 && comma + 2 < summary.Length)
        {
            string rest = summary[(comma + 2)..].Trim();
            if (rest.Length > 0 && !rest.StartsWith("attrs=", StringComparison.OrdinalIgnoreCase))
            {
                second = rest;
            }
        }
    }

    private static string? ExtractGoExecPath(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        int marker = text.IndexOf("path=", StringComparison.OrdinalIgnoreCase);
        string raw;
        if (marker >= 0)
        {
            int start = marker + 5;
            if (start >= text.Length)
            {
                return null;
            }

            int end = text.IndexOf(", ", start, StringComparison.Ordinal);
            raw = (end > start ? text[start..end] : text[start..]).Trim().Trim('"');
        }
        else
        {
            int end = text.IndexOf(", ", StringComparison.Ordinal);
            raw = (end > 0 ? text[..end] : text).Trim().Trim('"');
            if (raw.Contains('=', StringComparison.Ordinal))
            {
                return null;
            }
        }

        return raw.Length > 0 ? raw : null;
    }

    private static string ExtractPathLeaf(string path)
    {
        int slash = path.LastIndexOfAny(['\\', '/']);
        return slash >= 0 && slash + 1 < path.Length ? path[(slash + 1)..] : path;
    }

    private static string? ExtractNtCreateFileWindowsPath(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string raw;
        int marker = text.IndexOf("path=", StringComparison.OrdinalIgnoreCase);
        if (marker >= 0)
        {
            int start = marker + 5;
            if (start >= text.Length)
            {
                return null;
            }

            int end = text.IndexOf(", ", start, StringComparison.Ordinal);
            raw = (end > start ? text[start..end] : text[start..]).Trim();
        }
        else
        {
            int end = text.IndexOf(", ", StringComparison.Ordinal);
            raw = (end > 0 ? text[..end] : text).Trim();
        }

        if (raw.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            raw = raw[4..];
        }
        else if (raw.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            raw = raw[4..];
        }

        return raw.Length >= 3 && char.IsAsciiLetter(raw[0]) && raw[1] == ':' && raw[2] == '\\'
            ? raw
            : null;
    }

    private static string StripDefaultDataStreamSuffix(string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return path;
        }

        if (path.EndsWith("::$DATA", StringComparison.OrdinalIgnoreCase) && path.Length > 7)
        {
            return path[..^7];
        }

        if (path.EndsWith(":$DATA", StringComparison.OrdinalIgnoreCase) && path.Length > 6)
        {
            return path[..^6];
        }

        return path;
    }

    private static bool IsBrowserCredentialStorePath(string path)
    {
        string canonical = StripDefaultDataStreamSuffix(path);
        bool isBrowserDir = canonical.Contains(@"\Google\Chrome\User Data\", StringComparison.OrdinalIgnoreCase)
            || canonical.Contains(@"\Microsoft\Edge\User Data\", StringComparison.OrdinalIgnoreCase)
            || canonical.Contains(@"\BraveSoftware\Brave-Browser\User Data\", StringComparison.OrdinalIgnoreCase)
            || canonical.Contains(@"\Opera Software\", StringComparison.OrdinalIgnoreCase)
            || canonical.Contains(@"\Mozilla\Firefox\Profiles\", StringComparison.OrdinalIgnoreCase);
        if (!isBrowserDir)
        {
            return false;
        }

        string leaf = Path.GetFileName(canonical);
        return leaf.Equals("Login Data", StringComparison.OrdinalIgnoreCase)
            || leaf.Equals("Local State", StringComparison.OrdinalIgnoreCase)
            || leaf.Equals("Cookies", StringComparison.OrdinalIgnoreCase)
            || leaf.Equals("logins.json", StringComparison.OrdinalIgnoreCase)
            || leaf.Equals("key4.db", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Decides whether a process is the browser that owns the profile store at <paramref name="path"/>.
    /// <paramref name="reportedProcessName"/> is a guest claim and can only rule a process out.
    /// Pass <paramref name="observedAtUtc"/> when re-checking an earlier event, so that a browser which
    /// later reuses the same process ID never vouches for the process that made the access.
    /// </summary>
    internal BrowserStoreOwnership ResolveBrowserStoreOwnership(
        int pid,
        ulong startKey,
        string path,
        string? reportedProcessName,
        DateTimeOffset? observedAtUtc = null)
    {
        if (_isProcessConfirmedUntrustedOrMixedTrust?.Invoke(pid, startKey) == true)
        {
            return BrowserStoreOwnership.NotOwner;
        }

        BrowserStoreOwner? owner = FindStoreOwner(path);
        if (owner is null || pid <= 0)
        {
            return BrowserStoreOwnership.NotOwner;
        }

        TrackedProcessNode? node = FindTrackedProcess(pid, startKey);
        bool hasKernelStartKey = startKey is > 0 and <= long.MaxValue && !IsSyntheticStartKey(startKey);
        if (node is not null
            && hasKernelStartKey
            && node.ProcessStartKey != startKey
            && !IsSyntheticStartKey(node.ProcessStartKey))
        {
            // The lookup fell back to an earlier process that had the same process ID.
            node = null;
        }

        string? imagePath = node?.ImagePath;
        if (string.IsNullOrWhiteSpace(imagePath))
        {
            return string.IsNullOrWhiteSpace(reportedProcessName)
                || reportedProcessName.StartsWith("pid-", StringComparison.OrdinalIgnoreCase)
                || owner.Binaries.Contains(Path.GetFileName(reportedProcessName.Trim()))
                    ? BrowserStoreOwnership.Unknown
                    : BrowserStoreOwnership.NotOwner;
        }

        if (observedAtUtc is { } observedAt
            && !hasKernelStartKey
            && node!.StartedAtUtc > observedAt + s_processStartClockTolerance)
        {
            return BrowserStoreOwnership.NotOwner;
        }

        string normalizedImage = imagePath.Trim().Replace('/', '\\');
        if (!owner.Binaries.Contains(Path.GetFileName(normalizedImage)))
        {
            return BrowserStoreOwnership.NotOwner;
        }

        if (StartsWithAnyPrefix(normalizedImage, owner.MachineInstallRoots))
        {
            return BrowserStoreOwnership.Owner;
        }

        for (int i = 0; i < owner.UserInstallMarkers.Length; i++)
        {
            if (!normalizedImage.Contains(owner.UserInstallMarkers[i], StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (_isVerifiedLocalAppDataBrowser?.Invoke(pid, startKey, normalizedImage) == true)
            {
                return BrowserStoreOwnership.Owner;
            }

            return _findProcessTrust?.Invoke(pid, startKey) is { IsVerdictPending: true }
                ? BrowserStoreOwnership.Unknown
                : BrowserStoreOwnership.NotOwner;
        }

        return BrowserStoreOwnership.NotOwner;
    }

    private static BrowserStoreOwner? FindStoreOwner(string path) =>
        Array.Find(s_browserStoreOwners, owner => path.Contains(owner.StoreMarker, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Whether a browser runs from a folder other than the one its installer uses. Anyone can copy a genuine
    /// browser somewhere else and put their own library next to it. A per-user install also needs a verified
    /// signature, and counts as one until that check is done. Programs that are not browsers return
    /// <see langword="false"/>.
    /// </summary>
    /// <remarks>
    /// Known limit: a portable browser never counts as installed, so it is reported like any other program that
    /// reads a browser's passwords.
    /// </remarks>
    internal static bool IsBrowserOutsideInstallFolder(ProcessTrustSnapshot process)
    {
        string imagePath = (process.ImagePath ?? string.Empty).Trim().Replace('/', '\\');
        string imageName = Path.GetFileName(imagePath);
        bool canBeUserInstall = process.IsVerifiedLocalAppDataBrowser || process.IsVerdictPending;
        BrowserStoreOwner[] candidates = Array.FindAll(s_browserStoreOwners, owner => owner.Binaries.Contains(imageName));
        return candidates.Length > 0
            && !Array.Exists(candidates, owner => owner.IsInstallFolder(imagePath, canBeUserInstall));
    }

    /// <summary>
    /// Whether a folder belongs to the browser that <paramref name="imagePath"/> is the program of: the folder of
    /// that program or one above it, but still within the browser's install folder.
    /// </summary>
    internal static bool IsFolderOfBrowserInstall(string folder, string imagePath)
    {
        string imageName = Path.GetFileName(imagePath);
        return imagePath.StartsWith(folder, StringComparison.OrdinalIgnoreCase)
            && Array.Exists(
                s_browserStoreOwners,
                owner => owner.Binaries.Contains(imageName) && owner.IsInstallFolder(folder, canBeUserInstall: true));
    }

    private void RecordDroppedExecutableWrite(string path, int pid, ulong startKey, DateTimeOffset timestampUtc)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        string ext = Path.GetExtension(path);
        if (ext.Length == 0 || !s_executableAttributionExtensions.Contains(ext))
        {
            return;
        }

        string normalized = path.Trim().Replace('/', '\\');
        if (normalized.StartsWith(@"C:\Windows\System32\", StringComparison.OrdinalIgnoreCase)
            || normalized.StartsWith(@"C:\Windows\SysWOW64\", StringComparison.OrdinalIgnoreCase)
            || normalized.StartsWith(@"C:\Windows\WinSxS\", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        TrackedProcessNode? writer = FindTrackedProcess(pid, startKey);
        if (writer is null
            || (writer.IsShellOrBrowserContainer && writer.Depth == 0)
            || s_excludedDropAttributionProcesses.Contains(writer.ImageName))
        {
            return;
        }

        if (_droppedExecTrees.Count >= MaxDroppedExecutableAttributionEntries
            && !_droppedExecTrees.ContainsKey(normalized))
        {
            _droppedExecTrees.Clear();
        }

        _droppedExecTrees[normalized] = new DroppedExecutableAttribution(
            writer.ExecutionTreeGroup,
            writer.Depth,
            timestampUtc);
    }

    private bool TryResolveDroppedExecutableTree(
        string? imagePath,
        DateTimeOffset startedAtUtc,
        out DroppedExecutableAttribution attribution)
    {
        attribution = default;
        if (string.IsNullOrWhiteSpace(imagePath) || _droppedExecTrees.Count == 0)
        {
            return false;
        }

        string normalized = imagePath.Trim().Replace('/', '\\');
        if (!_droppedExecTrees.TryGetValue(normalized, out DroppedExecutableAttribution candidate))
        {
            return false;
        }

        TimeSpan age = startedAtUtc - candidate.WrittenAtUtc;
        if (age < TimeSpan.FromSeconds(-5) || age > s_droppedExecutableAttributionWindow)
        {
            return false;
        }

        attribution = candidate;
        return true;
    }

    private bool IsExcludedCredentialVaultCaller(int pid, ulong startKey)
    {
        TrackedProcessNode? node = FindTrackedProcess(pid, startKey);
        string? imagePath = node?.ImagePath;
        if (string.IsNullOrWhiteSpace(imagePath))
        {
            return false;
        }

        string normalizedImage = imagePath.Trim().Replace('/', '\\');
        string leaf = Path.GetFileName(normalizedImage);
        if (string.IsNullOrWhiteSpace(leaf))
        {
            return false;
        }

        if ((s_edgeCanonicalBinaries.Contains(leaf)
                && (StartsWithAnyPrefix(normalizedImage, s_edgeCanonicalRoots)
                    || ((normalizedImage.Contains(@"\AppData\Local\Microsoft\Edge\", StringComparison.OrdinalIgnoreCase)
                            || normalizedImage.Contains(@"\AppData\Local\Microsoft\EdgeWebView\", StringComparison.OrdinalIgnoreCase)
                            || normalizedImage.Contains(@"\AppData\Local\Microsoft\EdgeCore\", StringComparison.OrdinalIgnoreCase))
                        && (_isVerifiedLocalAppDataBrowser?.Invoke(pid, startKey, normalizedImage) ?? false))))
            || (s_chromeCanonicalBinaries.Contains(leaf)
                && (StartsWithAnyPrefix(normalizedImage, s_chromeCanonicalRoots)
                    || (normalizedImage.Contains(@"\AppData\Local\Google\Chrome\", StringComparison.OrdinalIgnoreCase)
                        && (_isVerifiedLocalAppDataBrowser?.Invoke(pid, startKey, normalizedImage) ?? false))))
            || (s_braveCanonicalBinaries.Contains(leaf)
                && (StartsWithAnyPrefix(normalizedImage, s_braveCanonicalRoots)
                    || (normalizedImage.Contains(@"\AppData\Local\BraveSoftware\", StringComparison.OrdinalIgnoreCase)
                        && (_isVerifiedLocalAppDataBrowser?.Invoke(pid, startKey, normalizedImage) ?? false))))
            || (s_vivaldiCanonicalBinaries.Contains(leaf)
                && (StartsWithAnyPrefix(normalizedImage, s_vivaldiCanonicalRoots)
                    || (normalizedImage.Contains(@"\AppData\Local\Vivaldi\Application\", StringComparison.OrdinalIgnoreCase)
                        && (_isVerifiedLocalAppDataBrowser?.Invoke(pid, startKey, normalizedImage) ?? false))))
            || (s_operaCanonicalBinaries.Contains(leaf)
                && (StartsWithAnyPrefix(normalizedImage, s_operaCanonicalRoots)
                    || (normalizedImage.Contains(@"\AppData\Local\Programs\Opera\", StringComparison.OrdinalIgnoreCase)
                        && (_isVerifiedLocalAppDataBrowser?.Invoke(pid, startKey, normalizedImage) ?? false))))
            || (s_firefoxCanonicalBinaries.Contains(leaf) && StartsWithAnyPrefix(normalizedImage, s_firefoxCanonicalRoots)))
        {
            return _isProcessConfirmedUntrustedOrMixedTrust?.Invoke(pid, startKey) != true;
        }

        if (s_trustedVaultHelperBinaries.Contains(leaf)
            && (normalizedImage.StartsWith(@"C:\Program Files\", StringComparison.OrdinalIgnoreCase)
                || normalizedImage.StartsWith(@"C:\Program Files (x86)\", StringComparison.OrdinalIgnoreCase)
                || normalizedImage.StartsWith(@"C:\Windows\System32\", StringComparison.OrdinalIgnoreCase)
                || ((normalizedImage.Contains(@"\AppData\Local\Microsoft\OneDrive\", StringComparison.OrdinalIgnoreCase)
                        || normalizedImage.Contains(@"\AppData\Local\Programs\Microsoft VS Code\", StringComparison.OrdinalIgnoreCase)
                        || normalizedImage.Contains(@"\AppData\Local\Microsoft\WindowsApps\", StringComparison.OrdinalIgnoreCase))
                    && (_isVerifiedLocalAppDataBrowser?.Invoke(pid, startKey, normalizedImage) ?? false))))
        {
            return _isProcessConfirmedUntrustedOrMixedTrust?.Invoke(pid, startKey) != true;
        }

        return false;
    }

    private static bool StartsWithAnyPrefix(string path, string[] prefixes)
    {
        for (int i = 0; i < prefixes.Length; i++)
        {
            if (path.StartsWith(prefixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string MapHostSignalCode(string? signalCode)
    {
        if (string.IsNullOrWhiteSpace(signalCode))
        {
            return string.Empty;
        }

        string trimmed = signalCode.Trim();
        return trimmed switch
        {
            "TelemetryMismatchTampering" => "HostNetworkMismatch",
            "GuestAgentBinaryTamperedOnDisk" => "GuestAgentDiskTampered",
            "GuestAgentAuthTamper" => "GuestAgentBinaryModified",
            "GuestAgentKilledOrUnresponsive" or "GuestAgentKillLoop" => "GuestAgentHeartbeatLost",
            _ => SanitizeField(trimmed, 96),
        };
    }

    private static string MapCallerTrustTier(uint callerTrustTier) =>
        callerTrustTier switch
        {
            0u => "system",
            1u => "app",
            >= 2u => "other",
        };

    private static string MapReturnStatusOutcome(string apiName, string? returnStatus)
    {
        if (string.IsNullOrWhiteSpace(returnStatus))
        {
            return "unknown";
        }

        string trimmed = returnStatus.Trim();
        if (apiName.StartsWith("Nt", StringComparison.Ordinal)
            || apiName.StartsWith("Zw", StringComparison.Ordinal)
            || apiName.StartsWith("Ldr", StringComparison.Ordinal)
            || apiName.StartsWith("BCrypt", StringComparison.Ordinal)
            || apiName.StartsWith("NCrypt", StringComparison.Ordinal))
        {
            if (trimmed is "0" or "0x0" or "0x00000000")
            {
                return "success";
            }

            if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                && uint.TryParse(trimmed.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out uint code))
            {
                return code >= 0x8000_0000u ? "failure" : "success";
            }
        }

        return "unknown";
    }

    private static string? MapFileActionToEventName(string? action)
    {
        if (string.IsNullOrWhiteSpace(action))
        {
            return null;
        }

        return action.Trim().ToLowerInvariant() switch
        {
            "created" or "create" => "file.create",
            "modified" or "write" or "written" or "memorycapture" => "file.write",
            "deleted" or "delete" => "file.delete",
            "renamed" or "rename" => "file.rename",
            "read" => "file.read",
            _ => null,
        };
    }

    private static string? MapRegistryActionToEventName(string? action)
    {
        if (string.IsNullOrWhiteSpace(action))
        {
            return null;
        }

        return action.Trim().ToLowerInvariant() switch
        {
            "setvalue" or "set" or "modified" or "added" => "registry.set",
            "deletevalue" or "deleted" or "delete" => "registry.delete",
            "createkey" => "registry.createKey",
            "deletekey" => "registry.deleteKey",
            _ => null,
        };
    }

    private static string NormalizeRegistryKeyPath(string? rawKey)
    {
        if (string.IsNullOrWhiteSpace(rawKey))
        {
            return string.Empty;
        }

        // Preserve forward slashes inside registry subkey names (e.g. WINEVT\Channels\Microsoft-Windows-Sysmon/Operational).
        string key = rawKey.Trim();
        if (key.StartsWith(@"HKEY_LOCAL_MACHINE\", StringComparison.OrdinalIgnoreCase))
        {
            key = @"HKLM\" + key[@"HKEY_LOCAL_MACHINE\".Length..];
        }
        else if (key.StartsWith(@"HKEY_CURRENT_USER\", StringComparison.OrdinalIgnoreCase))
        {
            key = @"HKCU\" + key[@"HKEY_CURRENT_USER\".Length..];
        }
        else if (key.StartsWith(@"HKEY_USERS\", StringComparison.OrdinalIgnoreCase))
        {
            key = @"HKU\" + key[@"HKEY_USERS\".Length..];
        }
        else if (key.StartsWith(@"HKEY_CLASSES_ROOT\", StringComparison.OrdinalIgnoreCase))
        {
            key = @"HKCR\" + key[@"HKEY_CLASSES_ROOT\".Length..];
        }
        else if (key.StartsWith(@"\REGISTRY\MACHINE\", StringComparison.OrdinalIgnoreCase))
        {
            key = @"HKLM\" + key[@"\REGISTRY\MACHINE\".Length..];
        }
        else if (key.StartsWith(@"\REGISTRY\USER\", StringComparison.OrdinalIgnoreCase))
        {
            string afterUser = key[@"\REGISTRY\USER\".Length..];
            int slash = afterUser.IndexOf('\\');
            if (slash > 0 && afterUser.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase))
            {
                ReadOnlySpan<char> sidSegment = afterUser.AsSpan(0, slash);
                string rest = afterUser[(slash + 1)..];
                key = sidSegment.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase)
                    ? @"HKCU\Software\Classes\" + rest
                    : @"HKCU\" + rest;
            }
            else
            {
                key = @"HKU\" + afterUser;
            }
        }

        return CanonicalizeControlSetPath(key);
    }

    private static string CanonicalizeControlSetPath(string key)
    {
        const string prefix = @"HKLM\SYSTEM\ControlSet";
        if (key.Length >= prefix.Length + 3
            && key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            && char.IsAsciiDigit(key[prefix.Length])
            && char.IsAsciiDigit(key[prefix.Length + 1])
            && char.IsAsciiDigit(key[prefix.Length + 2]))
        {
            int suffixStart = prefix.Length + 3;
            if (suffixStart == key.Length || key[suffixStart] == '\\')
            {
                return @"HKLM\SYSTEM\CurrentControlSet" + key[suffixStart..];
            }
        }

        return key;
    }

    private bool IsPlan9SharePath(string path)
    {
        for (int i = 0; i < _plan9SharePrefixes.Count; i++)
        {
            if (path.StartsWith(_plan9SharePrefixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private TrackedProcessNode? FindTrackedProcess(int pid, ulong startKey)
    {
        if (pid <= 0)
        {
            return null;
        }

        if (startKey is > 0 and <= long.MaxValue
            && _processesByKey.TryGetValue((pid, startKey), out TrackedProcessNode? exact))
        {
            return exact;
        }

        return _latestByPid.GetValueOrDefault(pid);
    }

    private bool IsDesktopShell(int pid) =>
        FindTrackedProcess(pid, startKey: 0UL) is { IsAlive: true, ImagePath: { } imagePath }
        && imagePath.Trim().Replace('/', '\\').Equals(@"C:\Windows\explorer.exe", StringComparison.OrdinalIgnoreCase);

    private ulong ResolveEventStartKey(int pid, ulong rawStartKey)
    {
        if (rawStartKey is > 0 and <= long.MaxValue)
        {
            return rawStartKey;
        }

        if (pid > 0 && _latestByPid.TryGetValue(pid, out TrackedProcessNode? node))
        {
            return node.ProcessStartKey;
        }

        return 0UL;
    }

    private ulong ResolveParentStartKey(int parentPid, ulong rawParentKey)
    {
        if (rawParentKey is > 0 and <= long.MaxValue)
        {
            return rawParentKey;
        }

        if (_latestByPid.TryGetValue(parentPid, out TrackedProcessNode? parent))
        {
            return parent.ProcessStartKey;
        }

        return 0UL;
    }

    private string? ResolveProcessName(string? explicitName, int pid, ulong startKey)
    {
        if (!string.IsNullOrWhiteSpace(explicitName))
        {
            return explicitName.Trim();
        }

        TrackedProcessNode? node = FindTrackedProcess(pid, startKey);
        return node?.ImageName;
    }

    internal static bool IsSyntheticStartKey(ulong key) =>
        (key & 0xF000_0000_0000_0000UL) == 0x2000_0000_0000_0000UL;

    private static ulong GetKernelStartKey(ulong key) => IsSyntheticStartKey(key) ? 0ul : key;

    private static ulong SanitizeStartKey(ulong rawKey, int pid, long ticks)
    {
        if (rawKey is > 0 and <= long.MaxValue)
        {
            return rawKey;
        }

        ulong synthetic = (0x2000_0000_0000_0000UL
            | ((ulong)(uint)Math.Max(1, pid) << 24)
            | ((ulong)ticks & 0xFF_FFFFUL))
            & 0x7FFF_FFFF_FFFF_FFFFUL;
        return synthetic == 0 ? 1UL : synthetic;
    }

    private static string ExtractImageName(string? imageName, string? imagePath, int pid)
    {
        if (!string.IsNullOrWhiteSpace(imageName))
        {
            return Path.GetFileName(imageName.Trim());
        }

        if (!string.IsNullOrWhiteSpace(imagePath))
        {
            string leaf = Path.GetFileName(imagePath.Trim());
            if (!string.IsNullOrWhiteSpace(leaf))
            {
                return leaf;
            }
        }

        return string.Create(CultureInfo.InvariantCulture, $"pid-{pid}");
    }

    private static int CountDistinctNonZeroKeys(IReadOnlyList<ulong>? keys)
    {
        if (keys is null or { Count: < 2 })
        {
            return keys is { Count: 1 } && keys[0] != 0 ? 1 : 0;
        }

        ulong first = 0;
        int count = 0;
        for (int i = 0; i < keys.Count; i++)
        {
            ulong key = keys[i];
            if (key == 0)
            {
                continue;
            }

            if (count == 0)
            {
                first = key;
                count = 1;
            }
            else if (key != first)
            {
                return 2;
            }
        }

        return count;
    }

    private static bool ContainsStratumSignature(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        for (int i = 0; i < s_stratumIndicators.Length; i++)
        {
            if (text.Contains(s_stratumIndicators[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string? ExtractLoadedModuleLeafName(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string? dllLeaf = ExtractDllLeafName(text);
        if (!string.IsNullOrEmpty(dllLeaf))
        {
            return dllLeaf;
        }

        if (ContainsDelimitedModuleStem(text, "opencl"))
        {
            return "opencl.dll";
        }

        if (ContainsDelimitedModuleStem(text, "nvcuda"))
        {
            return "nvcuda.dll";
        }

        return null;
    }

    private static bool ContainsDelimitedModuleStem(string text, string stem)
    {
        int searchFrom = 0;
        while (searchFrom <= text.Length - stem.Length)
        {
            int idx = text.IndexOf(stem, searchFrom, StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                return false;
            }

            bool leftBoundary = idx == 0 || !IsModuleIdentifierChar(text[idx - 1]);
            int afterIdx = idx + stem.Length;
            bool rightBoundary = afterIdx >= text.Length || !IsModuleIdentifierChar(text[afterIdx]);
            if (leftBoundary && rightBoundary)
            {
                return true;
            }

            searchFrom = idx + 1;
        }

        return false;
    }

    private static bool IsModuleIdentifierChar(char c) =>
        char.IsAsciiLetterOrDigit(c) || c is '_' or '-';

    private static string? ExtractDllLeafName(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        int dllIdx = text.IndexOf(".dll", StringComparison.OrdinalIgnoreCase);
        if (dllIdx < 0)
        {
            return null;
        }

        int end = dllIdx + 4;
        int start = dllIdx;
        while (start > 0)
        {
            char c = text[start - 1];
            if (char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.')
            {
                start--;
            }
            else
            {
                break;
            }
        }

        return end > start ? text[start..end] : null;
    }

    private static bool TryExtractTargetPid(string text, out int pid)
    {
        pid = 0;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        ReadOnlySpan<char> span = text.AsSpan();
        return TryExtractPidAfterMarker(span, "targetPid=", out pid)
            || TryExtractPidAfterMarker(span, "pid=", out pid);
    }

    private static bool TryExtractPidAfterMarker(ReadOnlySpan<char> span, ReadOnlySpan<char> marker, out int pid)
    {
        pid = 0;
        int searchFrom = 0;
        while (searchFrom < span.Length)
        {
            int rel = span[searchFrom..].IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (rel < 0)
            {
                return false;
            }

            int idx = searchFrom + rel;
            bool leftBoundary = idx == 0 || !char.IsAsciiLetterOrDigit(span[idx - 1]);
            int valueStart = idx + marker.Length;
            if (leftBoundary && valueStart < span.Length)
            {
                if (valueStart + 2 < span.Length
                    && span[valueStart] == '0'
                    && span[valueStart + 1] is 'x' or 'X')
                {
                    int hexStart = valueStart + 2;
                    int hexEnd = hexStart;
                    while (hexEnd < span.Length && Uri.IsHexDigit(span[hexEnd]))
                    {
                        hexEnd++;
                    }

                    if (hexEnd > hexStart
                        && int.TryParse(span[hexStart..hexEnd], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int hexPid)
                        && hexPid > 0)
                    {
                        pid = hexPid;
                        return true;
                    }
                }
                else
                {
                    int decEnd = valueStart;
                    while (decEnd < span.Length && char.IsAsciiDigit(span[decEnd]))
                    {
                        decEnd++;
                    }

                    if (decEnd > valueStart
                        && int.TryParse(span[valueStart..decEnd], NumberStyles.Integer, CultureInfo.InvariantCulture, out int decPid)
                        && decPid > 0)
                    {
                        pid = decPid;
                        return true;
                    }
                }
            }

            searchFrom = idx + marker.Length;
        }

        return false;
    }

    private static bool IsSmbAdminSharePath(string path) =>
        path.Contains(@"\ADMIN$", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\C$", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\IPC$", StringComparison.OrdinalIgnoreCase);

    private static string? SelectBestUncSharePath(string? first, string? second)
    {
        if (string.IsNullOrEmpty(first))
        {
            return second;
        }

        if (string.IsNullOrEmpty(second))
        {
            return first;
        }

        if (IsSmbAdminSharePath(first))
        {
            return first;
        }

        if (IsSmbAdminSharePath(second))
        {
            return second;
        }

        return first;
    }

    private static string? ExtractUncSharePath(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string? bestFallback = null;
        int searchFrom = 0;

        while (searchFrom <= text.Length - 2)
        {
            int uncStart = text.IndexOf(@"\\", searchFrom, StringComparison.Ordinal);
            if (uncStart < 0)
            {
                break;
            }

            int end = uncStart + 2;
            while (end < text.Length && end - uncStart < MaxApiPathChars)
            {
                char c = text[end];
                if (c is '"' or '\'' or ',' or ';' or ')' or ']' or '\r' or '\n' or '\0')
                {
                    break;
                }

                if (c == ' ' && IsStartOfNextArgumentToken(text, end + 1))
                {
                    break;
                }

                end++;
            }

            searchFrom = Math.Max(uncStart + 2, end);
            if (end <= uncStart + 3)
            {
                continue;
            }

            string candidate = text[uncStart..end].Trim();
            if (candidate.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
            {
                candidate = @"\\" + candidate[@"\\?\UNC\".Length..];
            }
            else if (candidate.StartsWith(@"\\?\", StringComparison.Ordinal)
                || candidate.StartsWith(@"\\.\", StringComparison.Ordinal))
            {
                // Skip local Win32 device namespace prefixes (e.g., \\?\C:\...) in favor of real SMB shares.
                continue;
            }

            int shareSeparator = candidate.IndexOf('\\', 2);
            if (shareSeparator <= 2 || shareSeparator >= candidate.Length - 1)
            {
                continue;
            }

            if (IsSmbAdminSharePath(candidate))
            {
                return candidate;
            }

            bestFallback ??= candidate;
        }

        return bestFallback;
    }

    private static bool IsStartOfNextArgumentToken(string text, int index)
    {
        if (index >= text.Length)
        {
            return false;
        }

        if (index + 1 < text.Length && text[index] == '\\' && text[index + 1] == '\\')
        {
            return true;
        }

        int i = index;
        while (i < text.Length && i - index < 32 && (char.IsAsciiLetterOrDigit(text[i]) || text[i] == '_'))
        {
            i++;
        }

        return i > index && i < text.Length && text[i] == '=';
    }

    private static bool TryExtractIpEndpointAndPort(string text, out string? ip, out ushort port)
    {
        ip = null;
        port = 0;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        // Scan tokens like "192.168.1.5:445", "[::ffff:192.168.1.5]:445", or "addr=10.0.0.2 port=445".
        // Preserve '[' and ']' so bracketed IPv6 endpoints parse intact via IPEndPoint.TryParse.
        string[] tokens = text.Split([' ', ',', ';', '(', ')', '\'', '"', '\t'], StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < tokens.Length; i++)
        {
            string token = tokens[i];
            int eq = token.IndexOf('=', StringComparison.Ordinal);
            string value = eq >= 0 && eq + 1 < token.Length ? token[(eq + 1)..] : token;

            if (token.StartsWith("port=", StringComparison.OrdinalIgnoreCase))
            {
                if (port == 0
                    && ushort.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out ushort keyPort))
                {
                    port = keyPort;
                }

                continue;
            }

            // Require an IPv4 dot or IPv6 colon so .NET POSIX inet_aton integer/hex parsing
            // never fabricates bogus IPv4 addresses from bare ports ("445") or socket handles ("0x120").
            if (!value.Contains('.', StringComparison.Ordinal) && !value.Contains(':', StringComparison.Ordinal))
            {
                continue;
            }

            if (IPEndPoint.TryParse(value, out IPEndPoint? parsedEndPoint))
            {
                IPAddress normalizedIp = parsedEndPoint.Address.IsIPv4MappedToIPv6
                    ? parsedEndPoint.Address.MapToIPv4()
                    : parsedEndPoint.Address;
                if (ip is null || parsedEndPoint.Port > 0)
                {
                    ip = normalizedIp.ToString();
                }

                if (parsedEndPoint.Port is > 0 and <= ushort.MaxValue)
                {
                    port = (ushort)parsedEndPoint.Port;
                    return true;
                }

                continue;
            }

            string trimmedIp = value.Length >= 2 && value[0] == '[' && value[^1] == ']'
                ? value[1..^1]
                : value;
            if (ip is null && IPAddress.TryParse(trimmedIp, out IPAddress? onlyIp))
            {
                IPAddress normalizedIp = onlyIp.IsIPv4MappedToIPv6 ? onlyIp.MapToIPv4() : onlyIp;
                ip = normalizedIp.ToString();
            }
        }

        return !string.IsNullOrEmpty(ip);
    }

    private static bool IsPrivateRfc1918Ip(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint) || !IPAddress.TryParse(endpoint.Trim('[', ']'), out IPAddress? ip))
        {
            return false;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (IPAddress.IsLoopback(ip)
                || ip.Equals(IPAddress.IPv6Any)
                || ip.IsIPv6LinkLocal
                || ip.IsIPv6SiteLocal
                || ip.IsIPv6Multicast)
            {
                return true;
            }

            Span<byte> b6 = stackalloc byte[16];
            if (ip.TryWriteBytes(b6, out _))
            {
                // IPv6 Unique Local Address (fc00::/7)
                if ((b6[0] & 0xFE) == 0xFC)
                {
                    return true;
                }
            }

            return false;
        }

        if (ip.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        Span<byte> b = stackalloc byte[4];
        if (!ip.TryWriteBytes(b, out _))
        {
            return false;
        }

        // Preserve cloud IMDS 169.254.169.254 as non-private so IMDS probes are never masked.
        if (b[0] == 169 && b[1] == 254 && b[2] == 169 && b[3] == 254)
        {
            return false;
        }

        return b[0] == 10
            || b[0] == 127
            || b[0] == 0
            || (b[0] == 100 && b[1] is >= 64 and <= 127)
            || (b[0] == 169 && b[1] == 254)
            || (b[0] == 172 && b[1] is >= 16 and <= 31)
            || (b[0] == 192 && b[1] == 168)
            || b[0] >= 224;
    }

    private static string SanitizeApiIdentifier(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string trimmed = raw.Trim();
        int maxLen = Math.Min(trimmed.Length, 96);
        Span<char> buf = stackalloc char[maxLen];
        int written = 0;

        for (int i = 0; i < trimmed.Length && written < maxLen; i++)
        {
            char c = trimmed[i];
            if (char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-')
            {
                if (written == 0 && c is '.' or '-')
                {
                    continue;
                }

                buf[written++] = c;
            }
        }

        return written > 0 ? new string(buf[..written]) : string.Empty;
    }

    private static string SanitizeField(string? raw, int maxChars)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string trimmed = raw.Trim();
        int limit = Math.Min(trimmed.Length, maxChars);
        if (trimmed.AsSpan(0, limit).IndexOf('\0') < 0)
        {
            return limit == trimmed.Length ? trimmed : trimmed[..limit];
        }

        char[] clean = new char[limit];
        int written = 0;
        for (int i = 0; i < limit; i++)
        {
            char c = trimmed[i];
            if (c != '\0')
            {
                clean[written++] = c;
            }
        }

        return written > 0 ? new string(clean, 0, written) : string.Empty;
    }

    private OpenEvent? BuildStructuredEtwEvent(TelemetryStructuredEtwEvent ev)
    {
        DateTimeOffset ts = NormalizeTimestamp(ev.TimestampUtc);
        int pid = Math.Max(0, ev.ProcessId);
        ulong startKey = ResolveEventStartKey(pid, ev.ProcessStartKey);
        if (pid > 0 && startKey == 0UL)
        {
            startKey = SanitizeStartKey(0, pid, ts.UtcTicks);
        }

        string? procName = ResolveProcessName(ev.ProcessName, pid, startKey);
        string cleanTarget = SanitizeField(ev.Target, MaxFieldChars);
        string cleanDetail = SanitizeField(ev.Detail, MaxFieldChars);
        string cleanExtra = SanitizeField(ev.Extra, 2_048);
        string cleanAction = SanitizeField(ev.Action, 128);

        string eventName;
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(procName))
        {
            fields["process"] = SanitizeField(procName, 260);
        }

        switch (ev.Kind)
        {
            case TelemetryStructuredEtwKind.DnsQuery:
            {
                eventName = "dns.query";
                if (cleanTarget.Length > 0)
                {
                    fields["domain"] = SanitizeField(cleanTarget, 512);
                }

                if (ev.AuxPort > 0)
                {
                    fields["dnsQueryType"] = ev.AuxPort.ToString(CultureInfo.InvariantCulture);
                }

                bool hasStatus = ev.Flags != 0u
                    || string.Equals(cleanAction, "QueryCompleted", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(cleanAction, "CacheResponse", StringComparison.OrdinalIgnoreCase);
                if (hasStatus)
                {
                    fields["dnsStatus"] = ev.Flags.ToString(CultureInfo.InvariantCulture);
                    fields["outcome"] = ev.Flags == 9003u
                        ? "nxdomain"
                        : (ev.Flags == 0u ? "success" : "failure");
                }
                else
                {
                    fields["outcome"] = "query";
                }

                string? resolvedIp = TryExtractFirstIpToken(cleanDetail);
                if (!string.IsNullOrEmpty(resolvedIp))
                {
                    fields["endpoint"] = resolvedIp;
                    fields["isRawIp"] = IsRawPublicIp(resolvedIp, cleanTarget) ? "true" : "false";
                }

                bool isDoh = IsKnownDohResolver(resolvedIp, cleanTarget, 443);
                fields["isKnownDohResolver"] = isDoh ? "true" : "false";
                fields["source"] = nameof(TelemetrySource.LiveKernel);
                break;
            }

            case TelemetryStructuredEtwKind.WmiQuery:
            {
                eventName = "wmi.query";
                if (cleanAction.Length > 0)
                {
                    fields["action"] = cleanAction;
                }

                if (cleanTarget.Length > 0)
                {
                    fields["namespace"] = cleanTarget;
                    fields["target"] = cleanTarget;
                }

                if (cleanDetail.Length > 0)
                {
                    fields["wmiQuery"] = cleanDetail;
                    fields["detail"] = cleanDetail;
                }

                string wmiClass = ExtractWmiClassName(cleanDetail);
                if (wmiClass.Length == 0 && cleanTarget.Length > 0)
                {
                    wmiClass = ExtractWmiClassName(cleanTarget);
                }

                if (wmiClass.Length > 0)
                {
                    fields["wmiClass"] = wmiClass;
                }
                else if (cleanDetail.Length > 0)
                {
                    fields["wmiClass"] = SanitizeField(cleanDetail, 256);
                }

                break;
            }

            case TelemetryStructuredEtwKind.WmiExec:
            {
                eventName = "wmi.exec";
                if (string.Equals(cleanAction, "ProcessCreate", StringComparison.OrdinalIgnoreCase))
                {
                    fields["wmiClass"] = "Win32_Process";
                    fields["action"] = "ProcessCreate";
                    if (cleanTarget.Length > 0)
                    {
                        fields["commandLine"] = cleanTarget;
                        fields["target"] = cleanTarget;
                    }

                    if (cleanDetail.Length > 0)
                    {
                        fields["detail"] = cleanDetail;
                    }
                }
                else if (string.Equals(cleanAction, "ExecMethod", StringComparison.OrdinalIgnoreCase))
                {
                    string methodClass = cleanTarget;
                    string effectiveAction = "ExecMethod";
                    int sep = cleanTarget.IndexOf("::", StringComparison.Ordinal);
                    int sepLen = 2;
                    if (sep <= 0)
                    {
                        sep = cleanTarget.IndexOf('.');
                        sepLen = 1;
                    }

                    if (sep > 0 && sep + sepLen < cleanTarget.Length)
                    {
                        methodClass = cleanTarget[..sep].Trim();
                        string methodName = cleanTarget[(sep + sepLen)..].Trim();
                        if (methodName.Length > 0)
                        {
                            effectiveAction = "ExecMethod:" + methodName;
                        }
                    }

                    fields["action"] = effectiveAction;
                    if (methodClass.Length > 0)
                    {
                        fields["wmiClass"] = SanitizeField(methodClass, 256);
                    }

                    if (cleanTarget.Length > 0)
                    {
                        fields["target"] = cleanTarget;
                    }

                    if (cleanDetail.Length > 0)
                    {
                        fields["namespace"] = cleanDetail;
                        fields["detail"] = cleanDetail;
                    }
                }
                else
                {
                    if (cleanAction.Length > 0)
                    {
                        fields["action"] = cleanAction;
                    }

                    if (cleanTarget.Length > 0)
                    {
                        fields["wmiClass"] = SanitizeField(cleanTarget, 256);
                        fields["target"] = cleanTarget;
                    }

                    if (cleanDetail.Length > 0)
                    {
                        fields["detail"] = cleanDetail;
                    }
                }

                if (ev.TargetProcessId > 0)
                {
                    string? targetProc = ResolveProcessName(null, ev.TargetProcessId, ev.TargetProcessStartKey);
                    if (!string.IsNullOrWhiteSpace(targetProc))
                    {
                        fields["targetProcess"] = SanitizeField(targetProc, 260);
                    }
                }

                break;
            }

            case TelemetryStructuredEtwKind.WmiSubscription:
            {
                eventName = "wmi.subscription";
                if (cleanAction.Length > 0)
                {
                    fields["action"] = cleanAction;
                }

                string combinedWmiText = string.Concat(cleanTarget, " ", cleanDetail, " ", cleanExtra);
                string subClass = ClassifyWmiSubscriptionClass(cleanAction, combinedWmiText);
                if (subClass.Length > 0)
                {
                    fields["wmiClass"] = subClass;
                }

                if (cleanTarget.Length > 0)
                {
                    fields["target"] = cleanTarget;
                    if (cleanTarget.Contains('\\', StringComparison.Ordinal))
                    {
                        fields["namespace"] = cleanTarget;
                    }
                    else
                    {
                        fields["name"] = SanitizeField(cleanTarget, 256);
                    }
                }

                if (cleanDetail.Length > 0)
                {
                    fields["detail"] = cleanDetail;
                    fields["wmiQuery"] = cleanDetail;
                    fields["commandLine"] = cleanDetail;
                }

                if (IsInboxWindowsScmEventLogSubscription(cleanAction, cleanTarget, cleanDetail, cleanExtra, subClass))
                {
                    fields["tag"] = "wmi_inbox_scm_eventlog";
                }

                break;
            }

            case TelemetryStructuredEtwKind.NamedPipe:
            {
                eventName = "object.create";
                fields["kind"] = "NamedPipe";
                if (cleanTarget.Length > 0)
                {
                    fields["name"] = cleanTarget;
                    fields["pipeName"] = cleanTarget;
                }

                if (cleanAction.Length > 0)
                {
                    fields["action"] = cleanAction;
                }

                if (cleanDetail.Length > 0)
                {
                    fields["path"] = cleanDetail;
                }

                break;
            }

            case TelemetryStructuredEtwKind.SymbolicLink:
            {
                eventName = "object.create";
                fields["kind"] = "SymbolicLink";
                if (cleanTarget.Length > 0)
                {
                    fields["name"] = cleanTarget;
                }

                if (cleanDetail.Length > 0)
                {
                    fields["path"] = cleanDetail;
                }

                fields["action"] = cleanAction.Length > 0 ? cleanAction : "CreateSymbolicLinkObject";
                if (ev.Flags != 0u)
                {
                    fields["accessMask"] = string.Create(CultureInfo.InvariantCulture, $"0x{ev.Flags:X8}");
                }

                break;
            }

            case TelemetryStructuredEtwKind.ModuleLoad:
            {
                if (cleanTarget.Length == 0)
                {
                    return null;
                }

                eventName = "module.load";
                fields["path"] = cleanTarget;
                string modLeaf = ExtractPathLeaf(cleanTarget);
                if (modLeaf.Length > 0)
                {
                    fields["module"] = SanitizeField(modLeaf, 260);
                    if (string.Equals(cleanAction, "KernelDriverLoad", StringComparison.OrdinalIgnoreCase)
                        || modLeaf.EndsWith(".sys", StringComparison.OrdinalIgnoreCase))
                    {
                        fields["driverName"] = SanitizeField(modLeaf, 260);
                    }
                }

                if (ev.SignatureLevel > 0)
                {
                    fields["signatureLevel"] = ev.SignatureLevel.ToString(CultureInfo.InvariantCulture);
                    if (ev.SignatureLevel == 1)
                    {
                        fields["signatureValid"] = "false";
                        fields["signatureStatus"] = "Unsigned";
                    }
                    else
                    {
                        fields["signatureValid"] = "true";
                        fields["signatureStatus"] = "Signed";
                    }
                }

                if (ev.SignatureType > 0)
                {
                    fields["signatureType"] = ev.SignatureType.ToString(CultureInfo.InvariantCulture);
                }

                if (IsNonSystemRemovableVolumePath(cleanTarget))
                {
                    fields["removableVolume"] = "true";
                }
                else
                {
                    fields["removableVolume"] = "false";
                }

                fields["isSystemVersionDowngrade"] = "false";

                break;
            }

            case TelemetryStructuredEtwKind.LoadImageNotify:
            {
                eventName = "module.load";
                fields["module"] = "PsSetLoadImageNotifyRoutine";
                fields["driverName"] = "PsSetLoadImageNotifyRoutine";
                if (cleanTarget.Length > 0)
                {
                    fields["path"] = cleanTarget;
                }

                break;
            }

            case TelemetryStructuredEtwKind.TaskEvent:
            {
                eventName = "task.event";
                string normTaskAction = cleanAction switch
                {
                    "TaskRegistered" => "Register",
                    "TaskUpdated" => "Update",
                    "TaskDeleted" => "Delete",
                    "TaskProcessCreated" => "Create",
                    _ => cleanAction.Length > 0 ? cleanAction : "Register",
                };
                fields["action"] = normTaskAction;
                if (cleanTarget.Length > 0)
                {
                    fields["taskName"] = SanitizeField(cleanTarget, 512);
                    fields["target"] = cleanTarget;
                }

                if (cleanDetail.Length > 0)
                {
                    fields["detail"] = cleanDetail;
                    if (string.Equals(cleanAction, "TaskProcessCreated", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(cleanAction, "ActionStarted", StringComparison.OrdinalIgnoreCase)
                        || cleanDetail.Contains('\\', StringComparison.Ordinal)
                        || cleanDetail.Contains(".exe", StringComparison.OrdinalIgnoreCase))
                    {
                        fields["path"] = cleanDetail;
                        fields["commandLine"] = cleanDetail;
                    }
                    else
                    {
                        fields["user"] = SanitizeField(cleanDetail, 256);
                    }
                }

                if (cleanExtra.Length > 0 && !fields.ContainsKey("commandLine"))
                {
                    fields["commandLine"] = cleanExtra;
                    fields["path"] = cleanExtra;
                }

                break;
            }

            case TelemetryStructuredEtwKind.ServiceEvent:
            {
                eventName = "service.event";
                string normSvcAction = cleanAction switch
                {
                    "ServiceCreated" => "Create",
                    "ServiceImagePathChanged" or "ServiceConfigChanged" or "ServiceStartTypeChanged" or "ServiceHostChanged" => "Modify",
                    "ServiceStart" => "Start",
                    "ServiceControl" => "Control",
                    _ => cleanAction.Length > 0 ? cleanAction : "Modify",
                };
                fields["action"] = normSvcAction;
                if (cleanTarget.Length > 0)
                {
                    fields["serviceName"] = SanitizeField(cleanTarget, 256);
                    fields["target"] = cleanTarget;
                }

                if (cleanDetail.Length > 0)
                {
                    fields["detail"] = cleanDetail;
                    if (string.Equals(cleanAction, "ServiceImagePathChanged", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(cleanAction, "ServiceStart", StringComparison.OrdinalIgnoreCase)
                        || cleanDetail.Contains('\\', StringComparison.Ordinal)
                        || cleanDetail.Contains(".exe", StringComparison.OrdinalIgnoreCase)
                        || cleanDetail.Contains(".sys", StringComparison.OrdinalIgnoreCase)
                        || cleanDetail.Contains("powershell", StringComparison.OrdinalIgnoreCase)
                        || cleanDetail.Contains("cmd.exe", StringComparison.OrdinalIgnoreCase))
                    {
                        fields["imagePath"] = cleanDetail;
                        fields["path"] = cleanDetail;
                        fields["commandLine"] = cleanDetail;
                    }
                }

                if (cleanDetail.Contains(".sys", StringComparison.OrdinalIgnoreCase)
                    || cleanExtra.Contains("Driver", StringComparison.OrdinalIgnoreCase)
                    || cleanDetail.Contains("Driver", StringComparison.OrdinalIgnoreCase))
                {
                    fields["serviceType"] = "Driver";
                    if (cleanTarget.Length > 0)
                    {
                        fields["driverName"] = SanitizeField(cleanTarget, 256);
                    }
                }

                if (ev.Flags > 0u)
                {
                    fields["startType"] = ev.Flags.ToString(CultureInfo.InvariantCulture);
                }

                break;
            }

            case TelemetryStructuredEtwKind.ProcessAccess:
            case TelemetryStructuredEtwKind.ProcessTerminate:
            {
                eventName = "process.access";
                fields["action"] = cleanAction.Length > 0
                    ? cleanAction
                    : (ev.Kind == TelemetryStructuredEtwKind.ProcessTerminate ? "TerminateProcess" : "OpenProcess");

                string? resolvedTargetProc = ev.TargetProcessId > 0
                    ? ResolveProcessName(cleanTarget.Length > 0 ? cleanTarget : null, ev.TargetProcessId, ev.TargetProcessStartKey)
                    : (cleanTarget.Length > 0 ? cleanTarget : null);
                if (!string.IsNullOrWhiteSpace(resolvedTargetProc))
                {
                    fields["targetProcess"] = SanitizeField(resolvedTargetProc, 260);
                }

                if (ev.Kind == TelemetryStructuredEtwKind.ProcessAccess)
                {
                    bool isThreadAccess = string.Equals(fields["action"], "OpenThread", StringComparison.OrdinalIgnoreCase);
                    fields["accessMask"] = isThreadAccess
                        ? FormatThreadAccessMask(ev.Flags)
                        : FormatProcessAccessMask(ev.Flags);
                    if (cleanDetail.Contains("ReturnCode=0x00000000", StringComparison.OrdinalIgnoreCase))
                    {
                        fields["outcome"] = "success";
                    }
                    else if (cleanDetail.Contains("ReturnCode=0x", StringComparison.OrdinalIgnoreCase))
                    {
                        fields["outcome"] = "failure";
                    }

                    // ETW-Only mode container taint: OpenProcess (VM_WRITE/CREATE_THREAD/ALL_ACCESS)
                    // or OpenThread (SUSPEND_RESUME/SET_CONTEXT/ALL_ACCESS) targeting another cluster.
                    bool hasInjectionAccess = isThreadAccess
                        ? ((ev.Flags & (0x0002u | 0x0010u)) != 0u || (ev.Flags & 0x001FFFFFu) == 0x001FFFFFu)
                        : ((ev.Flags & (0x0002u | 0x0020u)) != 0u || (ev.Flags & 0x001F0FFFu) == 0x001F0FFFu);
                    if (ev.TargetProcessId > 4
                        && ev.TargetProcessId != pid
                        && hasInjectionAccess)
                    {
                        RecordTaintedContainerEdge(
                            injectorPid: pid,
                            injectorStartKey: startKey,
                            targetPid: ev.TargetProcessId,
                            targetStartKey: ev.TargetProcessStartKey,
                            timestampUtc: ts,
                            fromApiHook: false);
                    }
                }
                else
                {
                    fields["outcome"] = ev.Flags == 0u ? "success" : "failure";
                    fields["flags"] = string.Create(CultureInfo.InvariantCulture, $"0x{ev.Flags:X8}");
                }

                if (cleanDetail.Length > 0)
                {
                    fields["detail"] = cleanDetail;
                }

                if (IsDeniedLsassMemoryOpen(ev, resolvedTargetProc, cleanDetail))
                {
                    fields["tag"] = IsPartOfProcessList(pid, startKey, ev.TargetProcessId, ev.Flags, ts)
                        ? LsassDeniedScanTag
                        : LsassDeniedTag;
                }
                else if (cleanExtra.Length > 0)
                {
                    fields["tag"] = SanitizeApiIdentifier(cleanExtra);
                }

                break;
            }

            case TelemetryStructuredEtwKind.ThreadContext:
            {
                eventName = "thread.context";
                fields["action"] = cleanAction.Length > 0 ? cleanAction : "SetContextThread";
                string? targetProc = ev.TargetProcessId > 0
                    ? ResolveProcessName(cleanTarget.Length > 0 ? cleanTarget : null, ev.TargetProcessId, ev.TargetProcessStartKey)
                    : (cleanTarget.Length > 0 ? cleanTarget : null);
                if (!string.IsNullOrWhiteSpace(targetProc))
                {
                    fields["targetProcess"] = SanitizeField(targetProc, 260);
                }

                if (cleanDetail.Length > 0)
                {
                    fields["detail"] = cleanDetail;
                }

                fields["outcome"] = ev.Flags == 0u ? "success" : "failure";

                if (ev.TargetProcessId > 4 && ev.TargetProcessId != pid)
                {
                    RecordTaintedContainerEdge(
                        injectorPid: pid,
                        injectorStartKey: startKey,
                        targetPid: ev.TargetProcessId,
                        targetStartKey: ev.TargetProcessStartKey,
                        timestampUtc: ts,
                        fromApiHook: false);
                    if (ev.Flags == 0u)
                    {
                        _recordInjection?.Invoke(
                            pid,
                            GetKernelStartKey(startKey),
                            ev.TargetProcessId,
                            GetKernelStartKey(ev.TargetProcessStartKey),
                            true);
                    }
                }

                break;
            }

            case TelemetryStructuredEtwKind.BitsTransfer:
            case TelemetryStructuredEtwKind.BitsNotify:
            {
                eventName = "bits.event";
                fields["action"] = cleanAction.Length > 0
                    ? cleanAction
                    : (ev.Kind == TelemetryStructuredEtwKind.BitsNotify ? "NotifyCmdLine" : "FileTransfer");

                if (ev.Kind == TelemetryStructuredEtwKind.BitsNotify)
                {
                    if (cleanTarget.Length > 0)
                    {
                        fields["target"] = cleanTarget;
                        fields["commandLine"] = cleanDetail.Length > 0
                            ? SanitizeField(string.Concat(cleanTarget, " ", cleanDetail), MaxFieldChars)
                            : cleanTarget;
                    }

                    if (cleanDetail.Length > 0)
                    {
                        fields["detail"] = cleanDetail;
                    }
                }
                else if (string.Equals(cleanAction, "FileTransfer", StringComparison.OrdinalIgnoreCase)
                    || cleanAction.Length == 0)
                {
                    if (cleanTarget.Length > 0)
                    {
                        fields["remoteUrl"] = cleanTarget;
                        fields["target"] = cleanTarget;
                        PopulateDomainFromUrlIfPresent(cleanTarget, fields);
                    }

                    if (cleanDetail.Length > 0)
                    {
                        fields["localPath"] = cleanDetail;
                        fields["detail"] = cleanDetail;
                        if (pid > 0)
                        {
                            RecordDroppedExecutableWrite(cleanDetail, pid, startKey, ts);
                        }
                    }

                    if (cleanExtra.Length > 0)
                    {
                        fields["jobName"] = SanitizeField(cleanExtra, 256);
                    }
                }
                else if (string.Equals(cleanAction, "TransferStarted", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(cleanAction, "TransferStopped", StringComparison.OrdinalIgnoreCase))
                {
                    if (cleanTarget.Length > 0)
                    {
                        fields["remoteUrl"] = cleanTarget;
                        fields["target"] = cleanTarget;
                        PopulateDomainFromUrlIfPresent(cleanTarget, fields);
                    }

                    if (cleanDetail.Length > 0)
                    {
                        fields["jobName"] = SanitizeField(cleanDetail, 256);
                    }

                    if (cleanExtra.Length > 0)
                    {
                        fields["detail"] = cleanExtra;
                    }
                }
                else
                {
                    if (cleanTarget.Length > 0)
                    {
                        fields["jobName"] = SanitizeField(cleanTarget, 256);
                        fields["target"] = cleanTarget;
                    }

                    if (cleanDetail.Length > 0)
                    {
                        fields["detail"] = cleanDetail;
                    }
                }

                break;
            }

            case TelemetryStructuredEtwKind.TcpBind:
            {
                eventName = "network.observe";
                fields["protocol"] = "TCP";
                fields["endpoint"] = cleanTarget;
                fields["port"] = ev.AuxPort.ToString(CultureInfo.InvariantCulture);
                if (ev.AuxPort > 0)
                {
                    fields["sourcePort"] = ev.AuxPort.ToString(CultureInfo.InvariantCulture);
                }

                fields["direction"] = "Listen";
                fields["blocked"] = "false";
                fields["isPrivateIp"] = IsPrivateRfc1918Ip(cleanTarget) ? "true" : "false";
                fields["outcome"] = ev.Flags == 0u ? "bind" : "bind_failed";
                fields["source"] = nameof(TelemetrySource.LiveKernel);
                fields["tag"] = "tcp_bind";
                break;
            }

            case TelemetryStructuredEtwKind.TcpConnectFail:
            {
                eventName = "network.observe";
                fields["protocol"] = "TCP";
                fields["endpoint"] = cleanTarget;
                fields["port"] = ev.AuxPort.ToString(CultureInfo.InvariantCulture);
                if (TryParseNamedUshort(cleanDetail, "LocalPort=", out ushort localPort) && localPort > 0)
                {
                    fields["sourcePort"] = localPort.ToString(CultureInfo.InvariantCulture);
                }
                else
                {
                    localPort = 0;
                }

                if (cleanExtra.Length > 0)
                {
                    fields["domain"] = SanitizeField(cleanExtra, 512);
                }

                fields["direction"] = "Outbound";
                fields["blocked"] = "false";
                fields["isPrivateIp"] = IsPrivateRfc1918Ip(cleanTarget) ? "true" : "false";
                fields["isRawIp"] = IsRawPublicIp(cleanTarget, cleanExtra) ? "true" : "false";
                fields["isKnownDohResolver"] = IsKnownDohResolver(cleanTarget, cleanExtra, ev.AuxPort) ? "true" : "false";
                fields["outcome"] = "connect_failed";
                fields["source"] = nameof(TelemetrySource.LiveKernel);
                fields["tag"] = "connect_failed";

                if (pid > 0 && cleanTarget.Length > 0)
                {
                    RecordGuestNetworkAttributionTuple("TCP", cleanTarget, ev.AuxPort, localPort, pid, startKey, procName, ev.TimestampUtc);
                }

                break;
            }

            default:
                return null;
        }

        return new OpenEvent(
            Event: eventName,
            Sequence: ++_nextEventSequence,
            TimestampUtc: ts,
            ProcessId: pid,
            ProcessStartKey: startKey,
            Fields: fields)
        {
            TrustLevel = EventTrustLevel.GuestReported,
        };
    }

    private OpenEvent? BuildScriptBlobEvent(TelemetryScriptBlobEvent blob)
    {
        if (string.IsNullOrWhiteSpace(blob.Content))
        {
            return null;
        }

        DateTimeOffset ts = NormalizeTimestamp(blob.TimestampUtc);
        int pid = Math.Max(0, blob.ProcessId);
        ulong startKey = ResolveEventStartKey(pid, blob.ProcessStartKey);
        if (pid > 0 && startKey == 0UL)
        {
            startKey = SanitizeStartKey(0, pid, ts.UtcTicks);
        }

        string? procName = ResolveProcessName(blob.ProcessName, pid, startKey);
        string scriptKind = blob.Kind switch
        {
            TelemetryScriptBlobKind.PowerShellScriptBlock => "powershell",
            TelemetryScriptBlobKind.PowerShellCoreScriptBlock => "pwsh",
            TelemetryScriptBlobKind.AmsiBuffer => "amsi",
            _ => "script",
        };
        string interpreter = blob.Kind switch
        {
            TelemetryScriptBlobKind.PowerShellScriptBlock => "powershell.exe",
            TelemetryScriptBlobKind.PowerShellCoreScriptBlock => "pwsh.exe",
            _ => !string.IsNullOrWhiteSpace(procName) ? procName : "amsi",
        };

        string cleanContent = SanitizeField(blob.Content, 32_768);
        if (cleanContent.Length == 0)
        {
            return null;
        }

        string contentTags = ComputeScriptContentTags(cleanContent);
        if (IsUnmodifiedWindowsBuiltInPowerShellModuleMetadata(blob, cleanContent, contentTags))
        {
            return null;
        }
        var fields = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["scriptKind"] = scriptKind,
            ["interpreter"] = SanitizeField(interpreter, 260),
            ["content"] = cleanContent,
            ["dataSizeBytes"] = Encoding.UTF8.GetByteCount(cleanContent).ToString(CultureInfo.InvariantCulture),
        };

        if (contentTags.Length > 0)
        {
            fields["contentTags"] = contentTags;
        }

        if (!string.IsNullOrWhiteSpace(blob.PathOrAppName))
        {
            fields["path"] = SanitizeField(blob.PathOrAppName, MaxFieldChars);
        }

        if (!string.IsNullOrWhiteSpace(procName))
        {
            fields["process"] = SanitizeField(procName, 260);
        }

        string? firstUrl = ExtractFirstHttpUrl(cleanContent);
        if (!string.IsNullOrEmpty(firstUrl))
        {
            fields["remoteUrl"] = SanitizeField(firstUrl, 512);
        }

        return new OpenEvent(
            Event: "script.observe",
            Sequence: ++_nextEventSequence,
            TimestampUtc: ts,
            ProcessId: pid,
            ProcessStartKey: startKey,
            Fields: fields)
        {
            TrustLevel = EventTrustLevel.GuestReported,
        };
    }

    private void RecordMutatedModuleMetadataPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || _mutatedModuleMetadataPaths.Count >= MaxMutatedModuleMetadataPaths)
        {
            return;
        }

        string normalized = path.Trim().Replace('/', '\\');
        if (IsWindowsBuiltInPowerShellModuleMetadataPath(normalized))
        {
            _mutatedModuleMetadataPaths.Add(normalized);
        }
    }

    private bool IsUnmodifiedWindowsBuiltInPowerShellModuleMetadata(
        TelemetryScriptBlobEvent blob,
        string cleanContent,
        string contentTags)
    {
        if (blob.Kind != TelemetryScriptBlobKind.AmsiBuffer)
        {
            return false;
        }

        string? candidatePath = IsWindowsBuiltInPowerShellModuleMetadataPath(blob.ScriptId)
            ? blob.ScriptId
            : (IsWindowsBuiltInPowerShellModuleMetadataPath(blob.PathOrAppName) ? blob.PathOrAppName : null);
        if (candidatePath is null)
        {
            return false;
        }

        string normalized = candidatePath.Trim().Replace('/', '\\');
        if (_mutatedModuleMetadataPaths.Contains(normalized))
        {
            return false;
        }

        string trimmed = cleanContent.TrimStart();
        if (normalized.EndsWith(".psd1", StringComparison.OrdinalIgnoreCase))
        {
            // Only benign declarative module manifests may be suppressed; any non-manifest tag
            // (download_cradle, amsi_bypass, etw_bypass, obfuscation, credential_dump, reflective_load, shellcode_alloc,
            // wmi_task_persistence, embedded_pe, etc.) or active command invocation is ALWAYS scanned.
            if (!OnlyManifestBenignableTags(contentTags)
                || ContainsActiveScriptAttackIndicator(cleanContent)
                || !StartsWithDeclarativePsd1Header(trimmed))
            {
                return false;
            }

            return cleanContent.Contains("ModuleVersion", StringComparison.OrdinalIgnoreCase)
                || cleanContent.Contains("GUID", StringComparison.OrdinalIgnoreCase)
                || cleanContent.Contains("CmdletsToExport", StringComparison.OrdinalIgnoreCase)
                || cleanContent.Contains("FunctionsToExport", StringComparison.OrdinalIgnoreCase)
                || cleanContent.Contains("RootModule", StringComparison.OrdinalIgnoreCase);
        }

        // For .cdxml / .ps1xml: must be leading XML markup with zero detected threat tags and no <ScriptBlock>.
        return trimmed.StartsWith('<')
            && contentTags.Length == 0
            && !ContainsActiveScriptAttackIndicator(cleanContent)
            && !cleanContent.Contains("<ScriptBlock", StringComparison.OrdinalIgnoreCase);
    }

    private static bool OnlyManifestBenignableTags(string contentTags)
    {
        if (string.IsNullOrEmpty(contentTags))
        {
            return true;
        }

        ReadOnlySpan<char> remaining = contentTags.AsSpan();
        while (!remaining.IsEmpty)
        {
            int sep = remaining.IndexOf(',');
            ReadOnlySpan<char> token = (sep >= 0 ? remaining[..sep] : remaining).Trim();
            if (!token.IsEmpty
                && !token.Equals("security_tamper", StringComparison.Ordinal))
            {
                return false;
            }

            if (sep < 0)
            {
                break;
            }

            remaining = remaining[(sep + 1)..];
        }

        return true;
    }

    private static bool StartsWithDeclarativePsd1Header(string trimmed)
    {
        // Allow optional leading '#' comment lines before '@{', but reject any code statement before '@{'.
        int pos = 0;
        while (pos < trimmed.Length)
        {
            while (pos < trimmed.Length && char.IsWhiteSpace(trimmed[pos]))
            {
                pos++;
            }

            if (pos >= trimmed.Length)
            {
                return false;
            }

            if (trimmed[pos] == '#')
            {
                int nl = trimmed.IndexOf('\n', pos);
                if (nl < 0)
                {
                    return false;
                }

                pos = nl + 1;
                continue;
            }

            return trimmed.AsSpan(pos).StartsWith("@{", StringComparison.Ordinal);
        }

        return false;
    }

    private static bool ContainsActiveScriptAttackIndicator(string content) =>
        content.Contains('|')
        || content.Contains("New-Object", StringComparison.OrdinalIgnoreCase)
        || content.Contains("Net.WebClient", StringComparison.OrdinalIgnoreCase)
        || content.Contains("DownloadString", StringComparison.OrdinalIgnoreCase)
        || content.Contains("DownloadData", StringComparison.OrdinalIgnoreCase)
        || content.Contains("DownloadFile", StringComparison.OrdinalIgnoreCase)
        || content.Contains("FromBase64String", StringComparison.OrdinalIgnoreCase)
        || content.Contains("AmsiUtils", StringComparison.OrdinalIgnoreCase)
        || content.Contains("AmsiScanBuffer", StringComparison.OrdinalIgnoreCase)
        || content.Contains("VirtualAlloc", StringComparison.OrdinalIgnoreCase)
        || content.Contains("scriptblock::Create", StringComparison.OrdinalIgnoreCase)
        || content.Contains("Add-MpPreference -", StringComparison.OrdinalIgnoreCase)
        || content.Contains("Set-MpPreference -", StringComparison.OrdinalIgnoreCase)
        || content.Contains("Invoke-WebRequest -", StringComparison.OrdinalIgnoreCase)
        || content.Contains("Invoke-RestMethod -", StringComparison.OrdinalIgnoreCase)
        || content.Contains("Invoke-Expression ", StringComparison.OrdinalIgnoreCase)
        || content.Contains("Invoke-Expression(", StringComparison.OrdinalIgnoreCase)
        || content.Contains("IEX ", StringComparison.OrdinalIgnoreCase)
        || content.Contains("IEX(", StringComparison.OrdinalIgnoreCase)
        || content.Contains("Start-Process ", StringComparison.OrdinalIgnoreCase)
        || content.Contains("wevtutil", StringComparison.OrdinalIgnoreCase)
        || content.Contains("netsh ", StringComparison.OrdinalIgnoreCase)
        || content.Contains("Clear-EventLog", StringComparison.OrdinalIgnoreCase)
        || content.Contains("Remove-EventLog", StringComparison.OrdinalIgnoreCase)
        || content.Contains("-ExclusionPath", StringComparison.OrdinalIgnoreCase)
        || content.Contains("DisableRealtimeMonitoring", StringComparison.OrdinalIgnoreCase)
        || content.Contains("DisableBehaviorMonitoring", StringComparison.OrdinalIgnoreCase)
        || content.Contains("DisableIOAVProtection", StringComparison.OrdinalIgnoreCase)
        || content.Contains("Invoke-Mimikatz", StringComparison.OrdinalIgnoreCase)
        || content.Contains("MiniDumpWriteDump", StringComparison.OrdinalIgnoreCase)
        || content.Contains(" -EncodedCommand", StringComparison.OrdinalIgnoreCase)
        || content.Contains(" -enc ", StringComparison.OrdinalIgnoreCase);

    private static bool IsWindowsBuiltInPowerShellModuleMetadataPath(string? rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return false;
        }

        string normalizedPath = rawPath.Trim().Replace('/', '\\');
        if (normalizedPath.Length < 40
            || normalizedPath.Contains("..", StringComparison.Ordinal)
            || !char.IsAsciiLetter(normalizedPath[0])
            || normalizedPath[1] != ':')
        {
            return false;
        }

        // Only static module metadata files (.psd1 / .cdxml / .ps1xml) — NEVER executable .psm1/.ps1 code.
        bool isMetadataExt = normalizedPath.EndsWith(".psd1", StringComparison.OrdinalIgnoreCase)
            || normalizedPath.EndsWith(".cdxml", StringComparison.OrdinalIgnoreCase)
            || normalizedPath.EndsWith(".ps1xml", StringComparison.OrdinalIgnoreCase);
        if (!isMetadataExt)
        {
            return false;
        }

        ReadOnlySpan<char> afterDrive = normalizedPath.AsSpan(2);
        return afterDrive.StartsWith(@"\Windows\System32\WindowsPowerShell\v1.0\Modules\", StringComparison.OrdinalIgnoreCase)
            || afterDrive.StartsWith(@"\Windows\SysWOW64\WindowsPowerShell\v1.0\Modules\", StringComparison.OrdinalIgnoreCase)
            || afterDrive.StartsWith(@"\Program Files\WindowsPowerShell\Modules\", StringComparison.OrdinalIgnoreCase)
            || afterDrive.StartsWith(@"\Program Files (x86)\WindowsPowerShell\Modules\", StringComparison.OrdinalIgnoreCase);
    }

    internal static string ComputeScriptContentTags(string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return string.Empty;
        }

        var tags = new List<string>(12);

        static void AddTag(List<string> list, string tag)
        {
            if (!list.Contains(tag, StringComparer.Ordinal))
            {
                list.Add(tag);
            }
        }

        static bool ContainsAny(string text, params ReadOnlySpan<string> needles)
        {
            for (int i = 0; i < needles.Length; i++)
            {
                if (text.Contains(needles[i], StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        // 1. Download cradles. A manifest that only lists the names of these commands runs none of them.
        bool hasDownloader = ContainsAny(
            content,
            "DownloadString", "DownloadData", "DownloadFile", "Invoke-WebRequest", "Invoke-RestMethod",
            "Net.WebClient", "Start-BitsTransfer", "MSXML2.XMLHTTP", "WinHttp.WinHttpRequest", "URLDownloadToFile");
        bool hasExec = ContainsAsciiWord(content, "IEX")
            || ContainsAny(
                content,
                "Invoke-Expression", "Start-Process", "scriptblock::Create",
                "ADODB.Stream", "WScript.Shell", "Shell.Application", "eval(", "Execute(");
        if (hasDownloader && hasExec && !PowerShellDataFile.IsDataOnly(content))
        {
            AddTag(tags, "download_cradle");
        }

        // 2. AMSI & ETW bypass
        if (ContainsAny(content, "AmsiScanBuffer", "AmsiUtils", "amsiInitFailed", "amsiContext", "AmsiOpenSession"))
        {
            AddTag(tags, "amsi_bypass");
        }

        if (ContainsAny(content, "EtwEventWrite", "cachedGroupPolicySettings", "NtTraceEvent")
            || (content.Contains("PSEtwLogProvider", StringComparison.OrdinalIgnoreCase)
                && content.Contains("m_enabled", StringComparison.OrdinalIgnoreCase)))
        {
            AddTag(tags, "etw_bypass");
        }

        // 3. Obfuscation
        if (ContainsAny(content, "FromBase64String", "-bxor", "DeflateStream", "GZipStream", "MemoryStream", "[char[]]", "String.fromCharCode", "-encodedcommand"))
        {
            AddTag(tags, "obfuscation");
        }

        // 4. Credential / vault harvest
        if (ContainsAny(content, "Invoke-Mimikatz", "Invoke-Kerberoast", "MiniDumpWriteDump", "Out-Minidump", "sekurlsa", "lsadump", "Get-VaultCredential", "CredEnumerate", "Login Data", "Local State", "comsvcs"))
        {
            AddTag(tags, "credential_dump");
        }

        // 5. Defender / firewall / eventlog tamper
        if (ContainsAny(content, "Add-MpPreference", "Set-MpPreference", "DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableIOAVProtection", "netsh advfirewall", "Set-NetFirewallProfile", "Clear-EventLog", "wevtutil", "Remove-EventLog"))
        {
            AddTag(tags, "security_tamper");
        }

        // 6. WMI / task persistence
        if (ContainsAny(content, "New-ScheduledTask", "Register-ScheduledTask", "schtasks", "CommandLineEventConsumer", "ActiveScriptEventConsumer", "__EventFilter", "FilterToConsumerBinding", @"CurrentVersion\Run"))
        {
            AddTag(tags, "wmi_task_persistence");
        }

        // 7. Reflection / Add-Type & shellcode allocation
        bool hasShellcodeAllocApi = ContainsAny(
            content,
            "VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread",
            "QueueUserAPC", "RtlMoveMemory", "NtAllocateVirtualMemory");
        if (ContainsAny(content, "Reflection.Assembly]::Load", "Assembly]::LoadWithPartialName")
            || (content.Contains("GetDelegateForFunctionPointer", StringComparison.OrdinalIgnoreCase)
                && (hasShellcodeAllocApi || ContainsAny(content, "Marshal]::Copy", "Marshal.Copy")))
            || (content.Contains("Add-Type", StringComparison.OrdinalIgnoreCase) && hasShellcodeAllocApi))
        {
            AddTag(tags, "reflective_load");
        }

        if (hasShellcodeAllocApi)
        {
            AddTag(tags, "shellcode_alloc");
        }

        // 8. Screen / key / clipboard capture
        if (ContainsAny(content, "GetAsyncKeyState", "SetWindowsHookEx", "CopyFromScreen", "BitBlt", "Get-Clipboard", "GetClipboardData"))
        {
            AddTag(tags, "screen_key_clipboard_capture");
        }

        // 9. ADSI / SPN recon
        if (ContainsAny(content, "DirectorySearcher", "LDAP://", "ADSI", "System.DirectoryServices", "Get-ADUser", "Get-ADComputer", "servicePrincipalName", "SetSPN"))
        {
            AddTag(tags, "adsi_spn_recon");
        }

        // 10. Embedded PE
        if (ContainsAny(content, "TVqQAAM", "TVpQAAI", "4d5a9000", "0x4d,0x5a", "0x4D, 0x5A"))
        {
            AddTag(tags, "embedded_pe");
        }

        // 11. Archive staging
        if (ContainsAny(content, "Compress-Archive", "ZipFile]::CreateFromDirectory", "makecab", "7z.exe", "tar -"))
        {
            AddTag(tags, "archive_staging");
        }

        if (tags.Count == 0)
        {
            return string.Empty;
        }

        string joined = string.Join(',', tags);
        return joined.Length <= 256 ? joined : joined[..256];
    }

    /// <summary>
    /// Extracts bounded structured non-comment tokens (URLs, sensitive API/cmdlet tokens,
    /// and command tokens) from script content for Zone 2 <c>ACTIVITY</c> <c>scripts</c> context.
    /// </summary>
    public static IReadOnlyList<string> ExtractScriptZone2Tokens(string? content, int maxTokens = 8)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return [];
        }

        string stripped = StripScriptComments(content);
        if (stripped.Length == 0)
        {
            return [];
        }

        int cap = Math.Clamp(maxTokens, 1, 16);
        var tokens = new List<string>(cap);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddToken(string token)
        {
            if (tokens.Count < cap && token.Length > 0 && seen.Add(token))
            {
                tokens.Add(token);
            }
        }

        // 1. Extract up to 3 URLs first (highest investigative signal).
        int searchFrom = 0;
        int urlsAdded = 0;
        while (searchFrom < stripped.Length && urlsAdded < 3 && tokens.Count < cap)
        {
            int httpIdx = stripped.IndexOf("http://", searchFrom, StringComparison.OrdinalIgnoreCase);
            int httpsIdx = stripped.IndexOf("https://", searchFrom, StringComparison.OrdinalIgnoreCase);
            int urlIdx;
            if (httpIdx >= 0 && httpsIdx >= 0)
            {
                urlIdx = Math.Min(httpIdx, httpsIdx);
            }
            else
            {
                urlIdx = Math.Max(httpIdx, httpsIdx);
            }

            if (urlIdx < 0)
            {
                break;
            }

            // Extract full URL up to 2048 chars before truncation so Zone 2 secret redaction
            // sees complete tokens/credentials straddling character 120.
            int end = urlIdx;
            while (end < stripped.Length && end - urlIdx < 2048)
            {
                char c = stripped[end];
                if (char.IsWhiteSpace(c) || c is '"' or '\'' or ')' or ']' or '}' or '>' or '<' or ';' or ',' or '`')
                {
                    break;
                }

                end++;
            }

            if (end > urlIdx + 10)
            {
                AddToken("url:" + stripped[urlIdx..end]);
                urlsAdded++;
            }

            searchFrom = Math.Max(urlIdx + 8, end);
        }

        // 2. Extract structured API / cmdlet tokens.
        for (int i = 0; i < s_scriptZone2ApiTokens.Length && tokens.Count < cap; i++)
        {
            string api = s_scriptZone2ApiTokens[i];
            if (stripped.Contains(api, StringComparison.OrdinalIgnoreCase))
            {
                AddToken("api:" + api);
            }
        }

        // 3. Extract LOLBin / command tokens.
        for (int i = 0; i < s_scriptZone2CommandTokens.Length && tokens.Count < cap; i++)
        {
            string cmd = s_scriptZone2CommandTokens[i];
            if (ContainsDelimitedToken(stripped, cmd))
            {
                AddToken("cmd:" + cmd);
            }
        }

        return tokens;
    }

    private static string StripScriptComments(string raw)
    {
        int limit = Math.Min(raw.Length, 16_384);
        var sb = new StringBuilder(limit);
        bool inPsBlockComment = false;
        bool inCBlockComment = false;
        bool lineStart = true;

        for (int i = 0; i < limit; i++)
        {
            char c = raw[i];
            if (inPsBlockComment)
            {
                if (c == '#' && i + 1 < limit && raw[i + 1] == '>')
                {
                    inPsBlockComment = false;
                    i++;
                }

                continue;
            }

            if (inCBlockComment)
            {
                if (c == '*' && i + 1 < limit && raw[i + 1] == '/')
                {
                    inCBlockComment = false;
                    i++;
                }

                continue;
            }

            if (c == '<' && i + 1 < limit && raw[i + 1] == '#'
                && raw.IndexOf("#>", i + 2, StringComparison.Ordinal) >= 0)
            {
                inPsBlockComment = true;
                i++;
                continue;
            }

            if (c == '/' && i + 1 < limit && raw[i + 1] == '*'
                && raw.IndexOf("*/", i + 2, StringComparison.Ordinal) >= 0)
            {
                inCBlockComment = true;
                i++;
                continue;
            }

            if (lineStart && (c == '#' || c == '\''
                || (c == '/' && i + 1 < limit && raw[i + 1] == '/')
                || (i + 3 < limit && raw.AsSpan(i, 4).Equals("REM ", StringComparison.OrdinalIgnoreCase))))
            {
                while (i < limit && raw[i] != '\n')
                {
                    i++;
                }

                sb.Append('\n');
                lineStart = true;
                continue;
            }

            if (c == '\n')
            {
                sb.Append('\n');
                lineStart = true;
                continue;
            }

            if (c is not (' ' or '\t' or '\r'))
            {
                lineStart = false;
            }

            sb.Append(c);
        }

        return sb.ToString();
    }

    private static bool ContainsDelimitedToken(string text, string token)
    {
        int searchFrom = 0;
        while (searchFrom <= text.Length - token.Length)
        {
            int idx = text.IndexOf(token, searchFrom, StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                return false;
            }

            bool leftOk = idx == 0 || !char.IsAsciiLetterOrDigit(text[idx - 1]);
            int after = idx + token.Length;
            bool rightOk = after >= text.Length || !char.IsAsciiLetterOrDigit(text[after]);
            if (leftOk && rightOk)
            {
                return true;
            }

            searchFrom = idx + 1;
        }

        return false;
    }

    private void RecordGuestNetworkAttribution(TelemetryNetworkEvent ev)
    {
        if (ev.ProcessId <= 0 || string.IsNullOrWhiteSpace(ev.RemoteEndpoint))
        {
            return;
        }

        ulong startKey = ResolveEventStartKey(ev.ProcessId, ev.ProcessStartKey);
        string? procName = ResolveProcessName(ev.ProcessName, ev.ProcessId, startKey);
        string proto = string.IsNullOrWhiteSpace(ev.Protocol) ? "TCP" : ev.Protocol.Trim().ToUpperInvariant();
        RecordGuestNetworkAttributionTuple(
            proto,
            ev.RemoteEndpoint,
            ev.RemotePort,
            ev.SourcePort,
            ev.ProcessId,
            startKey,
            procName,
            ev.TimestampUtc);
    }

    private void RecordGuestNetworkAttributionTuple(
        string protocol,
        string dstIp,
        ushort dstPort,
        ushort srcPort,
        int pid,
        ulong startKey,
        string? procName,
        DateTimeOffset timestampUtc)
    {
        string normalizedIp = NormalizeAttributionIp(dstIp);
        if (normalizedIp.Length == 0 || pid <= 0)
        {
            return;
        }

        long nowMonoTicks = _timestampProvider();
        PruneExpiredGuestNetworkRing(nowMonoTicks);

        ProcessTreeResolution tree = ResolveTreeGroup(pid, startKey, EventTrustLevel.GuestReported);
        if (_guestNetworkAttributionRing.Count >= MaxGuestNetworkAttributionEntries)
        {
            _ = _guestNetworkAttributionRing.Dequeue();
        }

        _guestNetworkAttributionRing.Enqueue(new GuestNetworkAttributionEntry(
            ArrivalMonoTicks: nowMonoTicks,
            TimestampUtc: timestampUtc,
            Protocol: protocol,
            DstIp: normalizedIp,
            DstPort: dstPort,
            SrcPort: srcPort,
            ProcessId: pid,
            ProcessStartKey: tree.ResolvedStartKey,
            ProcessName: procName ?? tree.LeadActor,
            ExecutionTreeGroup: tree.ExecutionTreeGroup));
    }

    private void PruneExpiredGuestNetworkRing(long nowMonoTicks)
    {
        while (_guestNetworkAttributionRing.Count > 0)
        {
            GuestNetworkAttributionEntry oldest = _guestNetworkAttributionRing.Peek();
            double elapsedMs = Stopwatch.GetElapsedTime(oldest.ArrivalMonoTicks, nowMonoTicks).TotalMilliseconds;
            if (elapsedMs > HostNetworkAttributionWindowMs * 2.0)
            {
                _ = _guestNetworkAttributionRing.Dequeue();
            }
            else
            {
                break;
            }
        }
    }

    private bool TryAttributeHostNetworkToGuest(
        TelemetryNetworkEvent hostEvent,
        long hostArrivalMonoTicks,
        out GuestNetworkAttributionEntry match,
        out bool ambiguousMultiTree)
    {
        match = default;
        ambiguousMultiTree = false;

        if (_guestNetworkAttributionRing.Count == 0)
        {
            return false;
        }

        string normalizedIp = NormalizeAttributionIp(hostEvent.RemoteEndpoint);
        if (normalizedIp.Length == 0)
        {
            return false;
        }

        string proto = string.IsNullOrWhiteSpace(hostEvent.Protocol)
            ? "TCP"
            : hostEvent.Protocol.Trim().ToUpperInvariant();
        bool requireSourcePort = hostEvent.IsBlocked && hostEvent.SourcePort > 0;

        string? uniqueTreeGroup = null;
        GuestNetworkAttributionEntry candidate = default;
        double bestDeltaMs = double.MaxValue;

        foreach (GuestNetworkAttributionEntry entry in _guestNetworkAttributionRing)
        {
            double deltaMs = Math.Abs(Stopwatch.GetElapsedTime(entry.ArrivalMonoTicks, hostArrivalMonoTicks).TotalMilliseconds);
            if (deltaMs > HostNetworkAttributionWindowMs)
            {
                continue;
            }

            if (entry.DstPort != hostEvent.RemotePort
                || !string.Equals(entry.Protocol, proto, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(entry.DstIp, normalizedIp, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (requireSourcePort && entry.SrcPort > 0 && entry.SrcPort != hostEvent.SourcePort)
            {
                continue;
            }

            if (uniqueTreeGroup is null)
            {
                uniqueTreeGroup = entry.ExecutionTreeGroup;
                candidate = entry;
                bestDeltaMs = deltaMs;
            }
            else if (!string.Equals(uniqueTreeGroup, entry.ExecutionTreeGroup, StringComparison.Ordinal))
            {
                // Ambiguous match across multiple execution trees -> retain HOST_AUDIT without
                // marking unattributedByGuest=true since guest DID report matching traffic.
                ambiguousMultiTree = true;
                return false;
            }
            else if (deltaMs < bestDeltaMs)
            {
                candidate = entry;
                bestDeltaMs = deltaMs;
            }
        }

        if (uniqueTreeGroup is null || candidate.ProcessId <= 0)
        {
            return false;
        }

        match = candidate;
        return true;
    }

    // The host and guest clocks can differ by seconds or more. Rules order a process's records by time,
    // so a host record takes its place on the guest clock, next to the guest record it was matched with.
    private OpenEvent? BuildAttributedNetworkEvent(TelemetryNetworkEvent hostEvent, in GuestNetworkAttributionEntry match) =>
        BuildNetworkEvent(
            hostEvent with { TimestampUtc = match.TimestampUtc },
            forceHostVerified: true,
            attributedPid: match.ProcessId,
            attributedStartKey: match.ProcessStartKey,
            attributedProcessName: match.ProcessName,
            unattributedByGuest: false);

    private bool IsNonSystemRemovableVolumePath(string path) =>
        path.Length >= 3
        && char.IsAsciiLetter(path[0])
        && char.ToUpperInvariant(path[0]) != 'C'
        && path[1] == ':'
        && path[2] == '\\'
        && !IsPlan9SharePath(path);

    private static bool IsEligibleForUnattributedEgressFlag(TelemetryNetworkEvent ev) =>
        !ev.IsBlocked
        && !string.Equals(ev.Outcome, "bytes_update", StringComparison.OrdinalIgnoreCase)
        && !IsPrivateRfc1918Ip(ev.RemoteEndpoint)
        && !TelemetryContextRedactor.IsCloudMetadataEndpoint(ev.RemoteEndpoint);

    private void ResolveOrExpirePendingHostNetworkEvents(bool flushAll, List<OpenEvent> outputEvents)
    {
        if (_pendingHostNetworkRing.Count == 0)
        {
            return;
        }

        long nowMonoTicks = _timestampProvider();
        int writeIdx = 0;
        for (int i = 0; i < _pendingHostNetworkRing.Count; i++)
        {
            PendingHostNetworkEntry pending = _pendingHostNetworkRing[i];
            if (TryAttributeHostNetworkToGuest(
                pending.NetworkEvent,
                pending.ArrivalMonoTicks,
                out GuestNetworkAttributionEntry match,
                out bool ambiguousMultiTree))
            {
                if (BuildAttributedNetworkEvent(pending.NetworkEvent, match) is { } attributedEv)
                {
                    outputEvents.Add(attributedEv);
                }

                continue;
            }

            if (ambiguousMultiTree)
            {
                if (BuildNetworkEvent(pending.NetworkEvent, forceHostVerified: true, unattributedByGuest: false) is { } ambiguousEv)
                {
                    outputEvents.Add(ambiguousEv);
                }

                continue;
            }

            double ageMs = Stopwatch.GetElapsedTime(pending.ArrivalMonoTicks, nowMonoTicks).TotalMilliseconds;
            if (flushAll || ageMs > HostNetworkAttributionWindowMs)
            {
                // On stop/save-state force-flush (flushAll == true), guest batches may not have
                // arrived within 3s; only mark unattributedByGuest=true on genuine 3s timeout expiry.
                bool markUnattributed = !flushAll && IsEligibleForUnattributedEgressFlag(pending.NetworkEvent);
                if (BuildNetworkEvent(pending.NetworkEvent, forceHostVerified: true, unattributedByGuest: markUnattributed) is { } expiredEv)
                {
                    outputEvents.Add(expiredEv);
                }

                continue;
            }

            _pendingHostNetworkRing[writeIdx++] = pending;
        }

        if (writeIdx < _pendingHostNetworkRing.Count)
        {
            _pendingHostNetworkRing.RemoveRange(writeIdx, _pendingHostNetworkRing.Count - writeIdx);
        }
    }

    private static string NormalizeAttributionIp(string? rawEndpoint)
    {
        if (string.IsNullOrWhiteSpace(rawEndpoint))
        {
            return string.Empty;
        }

        string trimmed = rawEndpoint.Trim().Trim('[', ']');
        if (IPAddress.TryParse(trimmed, out IPAddress? ip))
        {
            return (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString();
        }

        return trimmed;
    }

    private void RecordTaintedContainerEdge(
        int injectorPid,
        ulong injectorStartKey,
        int targetPid,
        ulong targetStartKey,
        DateTimeOffset timestampUtc,
        bool fromApiHook)
    {
        if (injectorPid <= 0 || targetPid <= 4 || injectorPid == targetPid)
        {
            return;
        }

        TrackedProcessNode? injector = FindTrackedProcess(injectorPid, injectorStartKey);
        TrackedProcessNode? target = FindTrackedProcess(targetPid, targetStartKey);
        if (injector is null || target is null || !target.IsShellOrBrowserContainer)
        {
            return;
        }

        if (string.Equals(injector.ExecutionTreeGroup, target.ExecutionTreeGroup, StringComparison.Ordinal))
        {
            return;
        }

        (int Pid, ulong StartKey) targetKey = (target.ProcessId, target.ProcessStartKey);
        if (_taintedContainers.TryGetValue(targetKey, out TaintedContainerEdge existing)
            && existing.FromApiHook
            && !fromApiHook)
        {
            // Preserve stronger API-Hook taint edge over coarser ETW-Only edge.
            return;
        }

        if (_taintedContainers.Count >= MaxTaintedContainers && !_taintedContainers.ContainsKey(targetKey))
        {
            _taintedContainers.Clear();
        }

        _taintedContainers[targetKey] = new TaintedContainerEdge(
            InjectorClusterId: injector.ExecutionTreeGroup,
            TaintedAtUtc: timestampUtc,
            FromApiHook: fromApiHook);
    }

    private bool TryGetTaintedContainerEdge(int pid, ulong startKey, out TaintedContainerEdge edge)
    {
        if (startKey != 0UL && _taintedContainers.TryGetValue((pid, startKey), out edge))
        {
            return true;
        }

        if (_latestByPid.TryGetValue(pid, out TrackedProcessNode? latest)
            && _taintedContainers.TryGetValue((latest.ProcessId, latest.ProcessStartKey), out edge))
        {
            return true;
        }

        edge = default;
        return false;
    }

    private void TrackUnbackedSpawnedChildPrePass(TelemetryApiEvent api)
    {
        if (api.CallerTrustTier < 2u || api.ProcessId <= 0 || api.TargetProcessId <= 4)
        {
            return;
        }

        string apiName = api.ApiName ?? string.Empty;
        if (apiName is not ("NtCreateUserProcess" or "CreateProcessInternalW" or "CreateProcessW" or "CreateProcessA" or "ShellExecuteExW"))
        {
            return;
        }

        ulong callerStartKey = ResolveEventStartKey(api.ProcessId, api.ProcessStartKey);
        if (!TryGetTaintedContainerEdge(api.ProcessId, callerStartKey, out TaintedContainerEdge edge)
            || !edge.FromApiHook)
        {
            return;
        }

        if (_unbackedSpawnedChildClusters.Count >= MaxUnbackedSpawnedChildren
            && !_unbackedSpawnedChildClusters.ContainsKey(api.TargetProcessId))
        {
            _unbackedSpawnedChildClusters.Clear();
        }

        _unbackedSpawnedChildClusters[api.TargetProcessId] = (edge.InjectorClusterId, NormalizeTimestamp(api.TimestampUtc));
    }

    private bool TryResolveUnbackedSpawnedChildCluster(
        int pid,
        DateTimeOffset startedAtUtc,
        out string? clusterId)
    {
        clusterId = null;
        if (!_unbackedSpawnedChildClusters.TryGetValue(pid, out (string ClusterId, DateTimeOffset RecordedAtUtc) entry))
        {
            return false;
        }

        _ = _unbackedSpawnedChildClusters.Remove(pid);
        TimeSpan delta = startedAtUtc - entry.RecordedAtUtc;
        if (delta < TimeSpan.FromSeconds(-5) || delta > s_unbackedChildAttributionWindow)
        {
            return false;
        }

        clusterId = entry.ClusterId;
        return true;
    }

    private bool TryResolveEtwTaintedContainerChild(
        TrackedProcessNode? parentNode,
        TrackedProcessNode? creatorNode,
        string imageName,
        string? imagePath,
        DateTimeOffset startedAtUtc,
        out string? injectorClusterId,
        out TrackedProcessNode? taintedParent)
    {
        injectorClusterId = null;
        taintedParent = null;

        bool TryCandidate(TrackedProcessNode? candidate, out string? cluster, out TrackedProcessNode? matched)
        {
            cluster = null;
            matched = null;
            if (candidate is null || !candidate.IsShellOrBrowserContainer)
            {
                return false;
            }

            if (!TryGetTaintedContainerEdge(candidate.ProcessId, candidate.ProcessStartKey, out TaintedContainerEdge edge)
                || edge.FromApiHook)
            {
                return false;
            }

            TimeSpan age = startedAtUtc - edge.TaintedAtUtc;
            if (age < TimeSpan.FromSeconds(-2) || age > s_etwTaintedChildWindow)
            {
                return false;
            }

            cluster = edge.InjectorClusterId;
            matched = candidate;
            return true;
        }

        if (!TrustDampingPolicy.IsLolBin(imageName) && !IsUserWritablePath(imagePath))
        {
            return false;
        }

        if (TryCandidate(parentNode, out injectorClusterId, out taintedParent))
        {
            return true;
        }

        return TryCandidate(creatorNode, out injectorClusterId, out taintedParent);
    }

    private static bool IsRemoteInjectionApi(string apiToken, TelemetryApiEvent api) =>
        apiToken switch
        {
            "NtWriteVirtualMemory" or "WriteProcessMemory"
                or "CreateRemoteThread" or "CreateRemoteThreadEx"
                or "NtCreateThreadEx" or "NtQueueApcThread" or "NtQueueApcThreadEx" or "NtQueueApcThreadEx2"
                or "NtSetContextThread" or "RtlWow64SetThreadContext" => true,
            "NtMapViewOfSection" or "NtMapViewOfSectionEx" => IsExecutableSectionProtection(api),
            _ => false,
        };

    private static bool IsUserWritablePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string norm = path.Trim().Replace('/', '\\');
        return norm.StartsWith(@"C:\Users\", StringComparison.OrdinalIgnoreCase)
            || norm.StartsWith(@"C:\ProgramData\", StringComparison.OrdinalIgnoreCase)
            || norm.StartsWith(@"C:\Windows\Temp\", StringComparison.OrdinalIgnoreCase)
            || norm.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase)
            || norm.StartsWith(@"C:\Shared\", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsRawPublicIp(string? endpoint, string? domainName)
    {
        if (!string.IsNullOrWhiteSpace(domainName) || string.IsNullOrWhiteSpace(endpoint))
        {
            return false;
        }

        string candidate = endpoint.Trim().Trim('[', ']');
        if (!IPAddress.TryParse(candidate, out IPAddress? ip))
        {
            return false;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.Any.Equals(ip) || IPAddress.IPv6Any.Equals(ip))
        {
            return false;
        }

        return !TelemetryContextRedactor.IsPrivateOrLinkLocalEndpoint(ip.ToString());
    }

    private static bool IsKnownDohResolver(string? endpoint, string? domainName, ushort remotePort)
    {
        if (remotePort is not (443 or 853))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(endpoint))
        {
            string normalizedIp = NormalizeAttributionIp(endpoint);
            if (s_knownDohResolverIps.Contains(normalizedIp))
            {
                return true;
            }
        }

        if (!string.IsNullOrWhiteSpace(domainName))
        {
            string cleanDomain = domainName.Trim().TrimEnd('.');
            if (s_knownDohResolverDomains.Contains(cleanDomain))
            {
                return true;
            }
        }

        return false;
    }

    private static string FormatThreadAccessMask(uint mask)
    {
        var sb = new StringBuilder(96);
        sb.AppendFormat(CultureInfo.InvariantCulture, "0x{0:X}", mask);
        if ((mask & 0x001FFFFFu) == 0x001FFFFFu || (mask & 0x10000000u) != 0u)
        {
            sb.Append("|THREAD_ALL_ACCESS");
        }

        if ((mask & 0x0002u) != 0u)
        {
            sb.Append("|THREAD_SUSPEND_RESUME");
        }

        if ((mask & 0x0008u) != 0u)
        {
            sb.Append("|THREAD_GET_CONTEXT");
        }

        if ((mask & 0x0010u) != 0u)
        {
            sb.Append("|THREAD_SET_CONTEXT");
        }

        if ((mask & 0x0020u) != 0u)
        {
            sb.Append("|THREAD_SET_INFORMATION");
        }

        if ((mask & 0x0040u) != 0u)
        {
            sb.Append("|THREAD_QUERY_INFORMATION");
        }

        if ((mask & 0x0100u) != 0u)
        {
            sb.Append("|THREAD_IMPERSONATE");
        }

        if ((mask & 0x0200u) != 0u)
        {
            sb.Append("|THREAD_DIRECT_IMPERSONATION");
        }

        if ((mask & 0x0001u) != 0u)
        {
            sb.Append("|THREAD_TERMINATE");
        }

        return sb.ToString();
    }

    private static bool TryParseUintToken(string? raw, out uint value)
    {
        value = 0u;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string trimmed = raw.Trim();
        if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return uint.TryParse(trimmed.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);
        }

        return uint.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
    }

    private static bool IsExactStatusSuccess(string? returnStatus)
    {
        if (string.IsNullOrWhiteSpace(returnStatus))
        {
            return false;
        }

        string trimmed = returnStatus.Trim();
        if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return uint.TryParse(trimmed.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out uint code)
                && code == 0u;
        }

        return uint.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out uint decCode)
            && decCode == 0u;
    }

    private static bool IsSamOrSecurityHiveKeyPath(string? rawKey)
    {
        if (string.IsNullOrWhiteSpace(rawKey))
        {
            return false;
        }

        string norm = rawKey.Trim().Trim('"').Replace('/', '\\');
        static bool StartsWithAnchoredRoot(string value, string root) =>
            value.StartsWith(root, StringComparison.OrdinalIgnoreCase)
            && (value.Length == root.Length || value[root.Length] == '\\');

        return StartsWithAnchoredRoot(norm, @"\REGISTRY\MACHINE\SAM")
            || StartsWithAnchoredRoot(norm, @"\REGISTRY\MACHINE\SECURITY")
            || StartsWithAnchoredRoot(norm, @"HKLM\SAM")
            || StartsWithAnchoredRoot(norm, @"HKLM\SECURITY")
            || StartsWithAnchoredRoot(norm, @"HKEY_LOCAL_MACHINE\SAM")
            || StartsWithAnchoredRoot(norm, @"HKEY_LOCAL_MACHINE\SECURITY")
            || StartsWithAnchoredRoot(norm, @"SECURITY\Policy\Secrets")
            || StartsWithAnchoredRoot(norm, @"SAM\SAM");
    }

    private static bool IsProtectedEtwSessionName(string? rawSessionName)
    {
        if (string.IsNullOrWhiteSpace(rawSessionName))
        {
            return false;
        }

        string trimmed = rawSessionName.Trim().Trim('"');
        return string.Equals(trimmed, "EventLog-Security", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "EventLog-System", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "EventLog-Application", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "NT Kernel Logger", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "Circular Kernel Context Logger", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "Microsoft-Windows-Threat-Intelligence", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "DiagLog", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("Defender", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("Sandvisor", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("SysDiagTrace", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("PerfMonSess", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("EvtKernelLog", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("DevTraceSess", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("DispPerfTrace", StringComparison.OrdinalIgnoreCase);
    }

    private static bool ContainsAsciiWord(string text, string word)
    {
        int idx = 0;
        while ((idx = text.IndexOf(word, idx, StringComparison.OrdinalIgnoreCase)) >= 0)
        {
            bool leftOk = idx == 0 || (!char.IsAsciiLetterOrDigit(text[idx - 1]) && text[idx - 1] != '_');
            int end = idx + word.Length;
            bool rightOk = end >= text.Length || (!char.IsAsciiLetterOrDigit(text[end]) && text[end] != '_');
            if (leftOk && rightOk)
            {
                return true;
            }

            idx = end;
        }

        return false;
    }

    private static string FormatProcessAccessMask(uint mask)
    {
        var sb = new StringBuilder(96);
        sb.AppendFormat(CultureInfo.InvariantCulture, "0x{0:X}", mask);
        if ((mask & 0x001F0FFFu) == 0x001F0FFFu || (mask & 0x10000000u) != 0u)
        {
            sb.Append("|PROCESS_ALL_ACCESS");
        }

        if ((mask & 0x0010u) != 0u)
        {
            sb.Append("|PROCESS_VM_READ");
        }

        if ((mask & 0x0020u) != 0u)
        {
            sb.Append("|PROCESS_VM_WRITE");
        }

        if ((mask & 0x0008u) != 0u)
        {
            sb.Append("|PROCESS_VM_OPERATION");
        }

        if ((mask & 0x0002u) != 0u)
        {
            sb.Append("|PROCESS_CREATE_THREAD");
        }

        if ((mask & 0x0040u) != 0u)
        {
            sb.Append("|PROCESS_DUP_HANDLE");
        }

        if ((mask & 0x0001u) != 0u)
        {
            sb.Append("|PROCESS_TERMINATE");
        }

        return sb.ToString();
    }

    private static string ExtractWmiClassName(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return string.Empty;
        }

        int fromIdx = text.IndexOf(" FROM ", StringComparison.OrdinalIgnoreCase);
        if (fromIdx >= 0)
        {
            int start = fromIdx + 6;
            while (start < text.Length && char.IsWhiteSpace(text[start]))
            {
                start++;
            }

            int end = start;
            while (end < text.Length && (char.IsAsciiLetterOrDigit(text[end]) || text[end] == '_'))
            {
                end++;
            }

            if (end > start)
            {
                return text[start..end];
            }
        }

        int colonIdx = text.IndexOf("::", StringComparison.Ordinal);
        if (colonIdx > 0)
        {
            int start = colonIdx;
            while (start > 0 && (char.IsAsciiLetterOrDigit(text[start - 1]) || text[start - 1] == '_'))
            {
                start--;
            }

            if (colonIdx > start)
            {
                return text[start..colonIdx];
            }
        }

        int dotIdx = text.IndexOf('.', StringComparison.Ordinal);
        if (dotIdx > 0)
        {
            string prefix = text[..dotIdx].Trim();
            if (prefix.Length > 0 && prefix.All(static c => char.IsAsciiLetterOrDigit(c) || c == '_'))
            {
                return prefix;
            }
        }

        string trimmed = text.Trim();
        if (trimmed.Length is > 0 and <= 96
            && trimmed.All(static c => char.IsAsciiLetterOrDigit(c) || c == '_'))
        {
            return trimmed;
        }

        return string.Empty;
    }

    private static bool IsBenignUiMouseOrModifierVkey(uint vkey)
    {
        uint code = vkey & 0xFFu;
        if (code is >= 0x01u and <= 0x06u)
        {
            return true;
        }

        if (code is >= 0x10u and <= 0x14u)
        {
            return true;
        }

        if (code is 0x5Bu or 0x5Cu or 0x90u or 0x91u)
        {
            return true;
        }

        return code is >= 0xA0u and <= 0xA5u;
    }

    private static bool IsInboxWindowsScmEventLogSubscription(
        string action,
        string target,
        string detail,
        string extra,
        string wmiClass)
    {
        if (wmiClass.Contains("CommandLineEventConsumer", StringComparison.OrdinalIgnoreCase)
            || wmiClass.Contains("ActiveScriptEventConsumer", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string combined = string.Concat(target, " ", detail, " ", extra);
        if (combined.Contains("CommandLineEventConsumer", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("ActiveScriptEventConsumer", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string ns = target;
        int sep = ns.IndexOf("::", StringComparison.Ordinal);
        if (sep >= 0)
        {
            ns = ns[..sep];
        }

        string normNs = ns.Trim().Replace('/', '\\');
        while (normNs.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            normNs = normNs[4..];
        }

        if (!string.Equals(normNs, @"root\cimv2", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string trimmedDetail = detail.Trim();
        if (string.Equals(action, "EventFilter", StringComparison.OrdinalIgnoreCase)
            || string.Equals(action, "TempSubscription", StringComparison.OrdinalIgnoreCase))
        {
            string collapsed = CollapseAsciiWhitespace(trimmedDetail);
            return string.Equals(collapsed, "SELECT * FROM MSFT_SCMEventLogEvent", StringComparison.OrdinalIgnoreCase);
        }

        if (string.Equals(action, "PermanentSubscription", StringComparison.OrdinalIgnoreCase))
        {
            return string.Equals(
                trimmedDetail,
                "NTEventLogEventConsumer=\"SCM Event Log Consumer\"",
                StringComparison.OrdinalIgnoreCase)
                || string.Equals(
                    trimmedDetail,
                    "NTEventLogEventConsumer.Name=\"SCM Event Log Consumer\"",
                    StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private static string CollapseAsciiWhitespace(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(input.Length);
        bool prevSpace = false;
        for (int i = 0; i < input.Length; i++)
        {
            char c = input[i];
            if (char.IsWhiteSpace(c))
            {
                if (!prevSpace && sb.Length > 0)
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

        if (sb.Length > 0 && sb[^1] == ' ')
        {
            sb.Length--;
        }

        return sb.ToString();
    }

    private static string ClassifyWmiSubscriptionClass(string action, string combinedText)
    {
        var classes = new List<string>(3);
        if (string.Equals(action, "EventFilter", StringComparison.OrdinalIgnoreCase)
            || string.Equals(action, "TempSubscription", StringComparison.OrdinalIgnoreCase)
            || combinedText.Contains("__EventFilter", StringComparison.OrdinalIgnoreCase))
        {
            classes.Add("__EventFilter");
        }

        if (combinedText.Contains("CommandLineEventConsumer", StringComparison.OrdinalIgnoreCase))
        {
            classes.Add("CommandLineEventConsumer");
        }

        if (combinedText.Contains("ActiveScriptEventConsumer", StringComparison.OrdinalIgnoreCase))
        {
            classes.Add("ActiveScriptEventConsumer");
        }

        if (string.Equals(action, "PermanentSubscription", StringComparison.OrdinalIgnoreCase)
            || combinedText.Contains("FilterToConsumerBinding", StringComparison.OrdinalIgnoreCase))
        {
            classes.Add("FilterToConsumerBinding");
        }

        return classes.Count > 0 ? string.Join(',', classes) : string.Empty;
    }

    private static string? TryExtractFirstIpToken(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string[] parts = text.Split([';', ',', ' ', '\t', '|'], StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < parts.Length; i++)
        {
            string token = parts[i].Trim();
            if (token.StartsWith("type:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (IPAddress.TryParse(token, out IPAddress? ip))
            {
                return (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString();
            }
        }

        return null;
    }

    private static string? ExtractFirstHttpUrl(string text)
    {
        int httpIdx = text.IndexOf("http://", StringComparison.OrdinalIgnoreCase);
        int httpsIdx = text.IndexOf("https://", StringComparison.OrdinalIgnoreCase);
        int start;
        if (httpIdx >= 0 && httpsIdx >= 0)
        {
            start = Math.Min(httpIdx, httpsIdx);
        }
        else
        {
            start = Math.Max(httpIdx, httpsIdx);
        }

        if (start < 0)
        {
            return null;
        }

        int end = start;
        while (end < text.Length && end - start < 512)
        {
            char c = text[end];
            if (char.IsWhiteSpace(c) || c is '"' or '\'' or ')' or ']' or '}' or '>' or '<' or ';' or ',' or '`')
            {
                break;
            }

            end++;
        }

        return end > start + 8 ? text[start..end] : null;
    }

    private static void PopulateDomainFromUrlIfPresent(string rawUrl, Dictionary<string, string> fields)
    {
        if (Uri.TryCreate(rawUrl, UriKind.Absolute, out Uri? uri)
            && !string.IsNullOrWhiteSpace(uri.Host))
        {
            fields["domain"] = SanitizeField(uri.Host, 255);
        }
    }

    private static void PopulateHostFieldsFromUrl(string rawUrl, Dictionary<string, string> fields)
    {
        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out Uri? uri) || string.IsNullOrWhiteSpace(uri.Host))
        {
            return;
        }

        ushort port = uri.Port is > 0 and <= ushort.MaxValue ? (ushort)uri.Port : (ushort)0;
        if (port > 0)
        {
            fields["port"] = port.ToString(CultureInfo.InvariantCulture);
        }

        string host = uri.Host.Trim('[', ']');
        if (IPAddress.TryParse(host, out IPAddress? ip))
        {
            string ipText = (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString();
            fields["endpoint"] = SanitizeField(ipText, MaxApiPathChars);
            fields["isPrivateIp"] = IsPrivateRfc1918Ip(ipText) ? "true" : "false";
            fields["isRawIp"] = IsRawPublicIp(ipText, null) ? "true" : "false";
            if (IsKnownDohResolver(ipText, null, port))
            {
                fields["isKnownDohResolver"] = "true";
            }
        }
        else
        {
            string safeDomain = SanitizeApiIdentifier(host);
            if (safeDomain.Length > 0)
            {
                fields["domain"] = safeDomain;
                if (IsKnownDohResolver(null, safeDomain, port))
                {
                    fields["isKnownDohResolver"] = "true";
                }
            }
        }
    }

    private static string? ExtractNamedArgValue(string text, string marker)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        int searchFrom = 0;
        while (searchFrom < text.Length)
        {
            int idx = text.IndexOf(marker, searchFrom, StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                return null;
            }

            bool leftBoundary = idx == 0 || !char.IsAsciiLetterOrDigit(text[idx - 1]);
            if (leftBoundary)
            {
                int start = idx + marker.Length;
                if (start >= text.Length)
                {
                    return null;
                }

                bool quoted = text[start] == '"';
                if (quoted)
                {
                    start++;
                    int endQuote = text.IndexOf('"', start);
                    return endQuote > start ? text[start..endQuote].Trim() : text[start..].Trim();
                }

                int end = text.IndexOf(", ", start, StringComparison.Ordinal);
                int semi = text.IndexOf("; ", start, StringComparison.Ordinal);
                if (semi >= 0 && (end < 0 || semi < end))
                {
                    end = semi;
                }

                string raw = (end > start ? text[start..end] : text[start..]).Trim().Trim('"');
                return raw.Length > 0 ? raw : null;
            }

            searchFrom = idx + marker.Length;
        }

        return null;
    }

    private static bool TryExtractNamedValue(string text, string marker, out string? value)
    {
        value = ExtractNamedArgValue(text, marker);
        return !string.IsNullOrEmpty(value);
    }

    private static bool TryParseNamedUshort(string text, string marker, out ushort value)
    {
        value = 0;
        string? raw = ExtractNamedArgValue(text, marker);
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        int end = 0;
        while (end < raw.Length && char.IsAsciiDigit(raw[end]))
        {
            end++;
        }

        return end > 0 && ushort.TryParse(raw.AsSpan(0, end), NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
    }

    private static string SanitizePipeNameToken(string? rawPipe)
    {
        if (string.IsNullOrWhiteSpace(rawPipe))
        {
            return string.Empty;
        }

        string trimmed = rawPipe.Trim().Trim('"');
        int pipeIdx = trimmed.LastIndexOf(@"\pipe\", StringComparison.OrdinalIgnoreCase);
        if (pipeIdx >= 0)
        {
            trimmed = trimmed[(pipeIdx + 6)..];
        }
        else
        {
            int devIdx = trimmed.LastIndexOf(@"\NamedPipe\", StringComparison.OrdinalIgnoreCase);
            if (devIdx >= 0)
            {
                trimmed = trimmed[(devIdx + 11)..];
            }
            else
            {
                trimmed = ExtractPathLeaf(trimmed);
            }
        }

        return SanitizeApiIdentifier(trimmed);
    }

    private static string NormalizeWindowsHookTypeToken(string? rawHook)
    {
        if (string.IsNullOrWhiteSpace(rawHook))
        {
            return string.Empty;
        }

        string trimmed = rawHook.Trim();
        if (int.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out int numeric))
        {
            return numeric switch
            {
                0 => "WH_JOURNALRECORD",
                1 => "WH_JOURNALPLAYBACK",
                2 => "WH_KEYBOARD",
                3 => "WH_GETMESSAGE",
                4 => "WH_CALLWNDPROC",
                5 => "WH_CBT",
                7 => "WH_MOUSE",
                10 => "WH_SHELL",
                13 => "WH_KEYBOARD_LL",
                14 => "WH_MOUSE_LL",
                -1 => "WH_MSGFILTER",
                _ => SanitizeApiIdentifier("WH_" + numeric.ToString(CultureInfo.InvariantCulture)),
            };
        }

        return SanitizeApiIdentifier(trimmed);
    }

    private static string NormalizePrivilegeLuidOrName(string? rawPriv)
    {
        if (string.IsNullOrWhiteSpace(rawPriv))
        {
            return string.Empty;
        }

        string trimmed = rawPriv.Trim();
        if (uint.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out uint luid)
            || (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                && uint.TryParse(trimmed.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out luid)))
        {
            return luid switch
            {
                3u => "SeAssignPrimaryTokenPrivilege",
                5u => "SeIncreaseQuotaPrivilege",
                7u => "SeTcbPrivilege",
                9u => "SeTakeOwnershipPrivilege",
                10u => "SeLoadDriverPrivilege",
                17u => "SeBackupPrivilege",
                18u => "SeRestorePrivilege",
                19u => "SeShutdownPrivilege",
                20u => "SeDebugPrivilege",
                22u => "SeSystemEnvironmentPrivilege",
                29u => "SeImpersonatePrivilege",
                _ => string.Create(CultureInfo.InvariantCulture, $"LUID_{luid}"),
            };
        }

        return SanitizeApiIdentifier(trimmed);
    }

    private static string NormalizeFileAttributesToken(string? rawAttrs)
    {
        if (string.IsNullOrWhiteSpace(rawAttrs))
        {
            return string.Empty;
        }

        string trimmed = rawAttrs.Trim();
        uint numeric = 0u;
        bool parsed = uint.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out numeric)
            || (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                && uint.TryParse(trimmed.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out numeric));
        if (parsed)
        {
            var flags = new List<string>(4);
            if ((numeric & 0x01u) != 0u)
            {
                flags.Add("FILE_ATTRIBUTE_READONLY");
            }

            if ((numeric & 0x02u) != 0u)
            {
                flags.Add("FILE_ATTRIBUTE_HIDDEN");
            }

            if ((numeric & 0x04u) != 0u)
            {
                flags.Add("FILE_ATTRIBUTE_SYSTEM");
            }

            if ((numeric & 0x80u) != 0u)
            {
                flags.Add("FILE_ATTRIBUTE_NORMAL");
            }

            if (flags.Count == 0)
            {
                flags.Add(string.Create(CultureInfo.InvariantCulture, $"0x{numeric:X}"));
            }

            return string.Join('|', flags);
        }

        return SanitizeApiFlagField(trimmed);
    }

    private static string NormalizeHandlerTrustToken(string rawTrust)
    {
        string trimmed = rawTrust.Trim();
        if (uint.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out uint tier))
        {
            return MapCallerTrustTier(tier);
        }

        if (trimmed.Contains("unbacked", StringComparison.OrdinalIgnoreCase)
            || trimmed.Contains("other", StringComparison.OrdinalIgnoreCase))
        {
            return "other";
        }

        if (trimmed.Contains("system", StringComparison.OrdinalIgnoreCase))
        {
            return "system";
        }

        if (trimmed.Contains("app", StringComparison.OrdinalIgnoreCase))
        {
            return "app";
        }

        return SanitizeApiIdentifier(trimmed);
    }

    private static bool TryExtractClsidToken(string? text, out string? clsid)
    {
        clsid = null;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        int open = text.IndexOf('{');
        if (open >= 0)
        {
            int close = text.IndexOf('}', open + 1);
            if (close > open + 30 && close - open <= 40)
            {
                string candidate = text[open..(close + 1)];
                if (Guid.TryParse(candidate, out Guid parsed))
                {
                    clsid = parsed.ToString("B").ToUpperInvariant();
                    return true;
                }
            }
        }

        if (Guid.TryParse(text.Trim(), out Guid bare))
        {
            clsid = bare.ToString("B").ToUpperInvariant();
            return true;
        }

        return false;
    }

    private static string SanitizeApiFlagField(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string trimmed = raw.Trim();
        int maxLen = Math.Min(trimmed.Length, 96);
        Span<char> buf = stackalloc char[maxLen];
        int written = 0;

        for (int i = 0; i < trimmed.Length && written < maxLen; i++)
        {
            char c = trimmed[i];
            if (char.IsAsciiLetterOrDigit(c) || c is '_' or '|' or '.' or '-')
            {
                buf[written++] = c;
            }
        }

        return written > 0 ? new string(buf[..written]) : string.Empty;
    }

    private static void EnsureAllApiFieldsValid(Dictionary<string, string> fields)
    {
        List<string>? toRemove = null;
        foreach (KeyValuePair<string, string> pair in fields)
        {
            if (!IsApiFieldValueValidForMatcher(pair.Key, pair.Value))
            {
                toRemove ??= [];
                toRemove.Add(pair.Key);
            }
        }

        if (toRemove is not null)
        {
            for (int i = 0; i < toRemove.Count; i++)
            {
                _ = fields.Remove(toRemove[i]);
            }
        }
    }

    private static bool IsApiFieldValueValidForMatcher(string field, string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        return field switch
        {
            "outcome" => value is "success" or "failure" or "unknown",
            "trust" => value is "system" or "app" or "other" or "unknown",
            "isRemote" or "isPrivateIp" or "isRawIp" or "isKnownDohResolver" or "isPeHeader" =>
                value is "true" or "false",
            "path" or "endpoint" or "localPath" or "remoteUrl" or "pipeName" or "wmiQuery" =>
                value.Length <= 512 && !value.Contains('\0'),
            "domain" => value.Length <= 255
                && value.All(static c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_'),
            "port" or "sourcePort" => value.Length <= 5 && value.All(char.IsAsciiDigit),
            "dataSizeBytes" => value.Length <= 20 && value.All(char.IsAsciiDigit),
            "clsid" => value.Length <= 64
                && value.All(static c => char.IsAsciiHexDigit(c) || c is '{' or '}' or '-'),
            "accessMask" or "fileAttributes" or "flags" => value.Length <= 96
                && value.All(static c => char.IsAsciiLetterOrDigit(c) || c is '_' or '|' or '.' or '-'),
            "contentTags" => value.Length <= 256
                && value.All(static c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-' or ',' or ':'),
            _ => value.Length <= 96
                && value[0] is not ('.' or '-')
                && value.All(static c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-'),
        };
    }

    private static DateTimeOffset NormalizeTimestamp(DateTimeOffset raw) =>
        raw == default ? DateTimeOffset.UtcNow : raw.ToUniversalTime();
}
