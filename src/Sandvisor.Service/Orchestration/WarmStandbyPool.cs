using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Diagnostics;

namespace Sandvisor.Service.Orchestration;

public sealed class ActiveVmHandle
{
    public ActiveVmHandle(
        string computeSystemId,
        Guid runtimeVmId,
        SafeHcsSystemHandle systemHandle,
        string templateId,
        string templateName,
        string baseImageId,
        string guestUsername,
        string protectedPasswordBase64,
        string ephemeralVhdxPath,
        string vmgsPath,
        HcnEndpointAllocation? networkEndpoint,
        NetworkIsolationMode networkMode,
        HcsPlan9Share? seedPlan9Share,
        DateTimeOffset bootedAtUtc,
        bool guestAgentReady,
        string? templateVhdxPath = null,
        GpuMode gpuMode = GpuMode.Disabled,
        bool hasGpuPv = false,
        int processorCount = 4,
        int memoryLimitMb = 4096,
        bool vpnTunnelPrewarmed = false,
        string? gpuDriverCacheHash = null,
        string? gpuDriverDiffVhdxPath = null,
        IReadOnlyList<HostGpuDeviceInfo>? targetHostGpus = null,
        byte[]? guestSessionKey = null,
        string? guestAgentInstanceId = null,
        bool guestAgentUpToDate = false,
        bool? configuredClipboardRestricted = null,
        string? guestUserProfilePath = null,
        string? primedByUserSid = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(computeSystemId);
        ArgumentNullException.ThrowIfNull(systemHandle);
        ArgumentException.ThrowIfNullOrWhiteSpace(templateId);
        ArgumentException.ThrowIfNullOrWhiteSpace(templateName);
        ArgumentException.ThrowIfNullOrWhiteSpace(baseImageId);
        ArgumentException.ThrowIfNullOrWhiteSpace(guestUsername);
        ArgumentException.ThrowIfNullOrWhiteSpace(ephemeralVhdxPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(vmgsPath);

        ComputeSystemId = computeSystemId;
        RuntimeVmId = runtimeVmId;
        SystemHandle = systemHandle;
        TemplateId = templateId;
        _templateName = templateName;
        TemplateVhdxPath = templateVhdxPath ?? string.Empty;
        BaseImageId = baseImageId;
        GuestUsername = guestUsername;
        ProtectedPasswordBase64 = protectedPasswordBase64 ?? string.Empty;
        EphemeralVhdxPath = ephemeralVhdxPath;
        VmgsPath = vmgsPath;
        NetworkEndpoint = networkEndpoint;
        NetworkMode = networkMode;
        SeedPlan9Share = seedPlan9Share;
        BootedAtUtc = bootedAtUtc;
        GuestAgentReady = guestAgentReady;
        GpuMode = gpuMode;
        HasGpuPv = hasGpuPv;
        ProcessorCount = processorCount;
        MemoryLimitMb = memoryLimitMb;
        VpnTunnelPrewarmed = vpnTunnelPrewarmed;
        GpuDriverCacheHash = gpuDriverCacheHash;
        GpuDriverDiffVhdxPath = gpuDriverDiffVhdxPath;
        TargetHostGpus = targetHostGpus is { Count: > 0 } ? [.. targetHostGpus] : [];
        GuestSessionKey = guestSessionKey;
        GuestAgentInstanceId = string.IsNullOrWhiteSpace(guestAgentInstanceId) ? null : guestAgentInstanceId.Trim();
        GuestAgentUpToDate = guestAgentUpToDate;
        ConfiguredClipboardRestricted = configuredClipboardRestricted;
        GuestUserProfilePath = string.IsNullOrWhiteSpace(guestUserProfilePath) ? null : guestUserProfilePath.Trim();
        _primedByUserSid = string.IsNullOrWhiteSpace(primedByUserSid) ? null : primedByUserSid.Trim();
    }

    private string _templateName;
    private string? _primedByUserSid;

    public string ComputeSystemId { get; }

    public Guid RuntimeVmId { get; }

    public SafeHcsSystemHandle SystemHandle { get; }

    public string TemplateId { get; }

    public string TemplateName
    {
        get => Volatile.Read(ref _templateName);
        internal set
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(value);
            Volatile.Write(ref _templateName, value.Trim());
        }
    }

    public string TemplateVhdxPath { get; }

    public string BaseImageId { get; }

    public string GuestUsername { get; }

    public string ProtectedPasswordBase64 { get; }

    public string EphemeralVhdxPath { get; }

    public string VmgsPath { get; }

    public HcnEndpointAllocation? NetworkEndpoint { get; }

    public NetworkIsolationMode NetworkMode { get; }

    public HcsPlan9Share? SeedPlan9Share { get; }

    public DateTimeOffset BootedAtUtc { get; }

    public bool GuestAgentReady { get; }

    public GpuMode GpuMode { get; }

    public bool HasGpuPv { get; }

    public int ProcessorCount { get; }

    public int MemoryLimitMb { get; }

    public bool VpnTunnelPrewarmed { get; }

    public string? GpuDriverCacheHash { get; }

    public string? GpuDriverDiffVhdxPath { get; }

    public IReadOnlyList<HostGpuDeviceInfo> TargetHostGpus { get; }

    public byte[]? GuestSessionKey { get; }

    public string? GuestAgentInstanceId { get; }

    public bool GuestAgentUpToDate { get; }

    public bool? ConfiguredClipboardRestricted { get; }

    public string? GuestUserProfilePath { get; }

    public string? PrimedByUserSid
    {
        get => Volatile.Read(ref _primedByUserSid);
        internal set => Volatile.Write(ref _primedByUserSid, string.IsNullOrWhiteSpace(value) ? null : value.Trim());
    }
}

public sealed partial class WarmStandbyPool : IAsyncDisposable
{
    internal sealed record ReplenishBootContext(
        SoftwareTemplateRecord Template,
        BaseImageRecord BaseImage,
        NetworkIsolationMode NetworkMode,
        GpuMode GpuMode,
        int ProcessorCount,
        int MemoryLimitMb,
        long Generation);

    internal readonly struct StandbyReservation
    {
        internal StandbyReservation(
            StandbyEntry? readyEntry,
            InFlightReplenish? adoptedReplenish,
            AdoptionRequest? adoptionRequest)
        {
            ReadyEntry = readyEntry;
            AdoptedReplenish = adoptedReplenish;
            AdoptionRequest = adoptionRequest;
        }

        internal StandbyEntry? ReadyEntry { get; }

        internal InFlightReplenish? AdoptedReplenish { get; }

        internal AdoptionRequest? AdoptionRequest { get; }

        internal bool HasReservation => ReadyEntry is not null || AdoptionRequest is not null;
    }

    private readonly record struct StandbyPrimeOutcome(string? PrimedByUserSid, bool TaintedVm);

    internal readonly record struct AdoptedVmHandoff(ActiveVmHandle Handle, bool IsPaused);

    internal sealed class StandbyEntry
    {
        public StandbyEntry(ActiveVmHandle handle, CancellationTokenSource monitorCts)
        {
            Handle = handle;
            MonitorCts = monitorCts;
        }

        public ActiveVmHandle Handle { get; }

        public CancellationTokenSource MonitorCts { get; }

        public Task? MonitorTask { get; set; }
    }

    internal sealed class AdoptionRequest
    {
        public AdoptionRequest(
            string templateId,
            NetworkIsolationMode networkMode,
            GpuMode gpuMode,
            int? processorCount,
            int? memoryLimitMb,
            string? expectedGpuDriverCacheHash,
            string? callerSid = null)
        {
            TemplateId = templateId;
            NetworkMode = networkMode;
            GpuMode = gpuMode;
            ProcessorCount = processorCount;
            MemoryLimitMb = memoryLimitMb;
            ExpectedGpuDriverCacheHash = expectedGpuDriverCacheHash;
            CallerSid = string.IsNullOrWhiteSpace(callerSid) ? null : callerSid.Trim();
            Completion = new TaskCompletionSource<AdoptedVmHandoff?>(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        public string TemplateId { get; }

        public NetworkIsolationMode NetworkMode { get; }

        public GpuMode GpuMode { get; }

        public int? ProcessorCount { get; }

        public int? MemoryLimitMb { get; }

        public string? ExpectedGpuDriverCacheHash { get; }

        public string? CallerSid { get; }

        public TaskCompletionSource<AdoptedVmHandoff?> Completion { get; }
    }

    internal sealed class InFlightReplenish
    {
        private static readonly object s_closedAdopter = new();

        private object? _adopter;
        private string? _primingUserSid;
        private int _deferredForSystemSleep;

        public InFlightReplenish(
            long generation,
            string templateId,
            string templateVhdxPath,
            NetworkIsolationMode networkMode,
            GpuMode gpuMode,
            string? gpuDriverCacheHash,
            int processorCount,
            int memoryLimitMb,
            CancellationTokenSource cts)
        {
            Generation = generation;
            TemplateId = templateId;
            TemplateVhdxPath = templateVhdxPath;
            NetworkMode = networkMode;
            GpuMode = gpuMode;
            GpuDriverCacheHash = gpuDriverCacheHash;
            ProcessorCount = processorCount;
            MemoryLimitMb = memoryLimitMb;
            Cts = cts;
        }

        public long Generation { get; }

        public string TemplateId { get; }

        public string TemplateVhdxPath { get; }

        public NetworkIsolationMode NetworkMode { get; }

        public GpuMode GpuMode { get; }

        public string? GpuDriverCacheHash { get; }

        public int ProcessorCount { get; }

        public int MemoryLimitMb { get; }

        public CancellationTokenSource Cts { get; }

        public Task? Task { get; set; }

        public bool HasAdopter => Volatile.Read(ref _adopter) is AdoptionRequest;

        public string? PrimingUserSid
        {
            get => Volatile.Read(ref _primingUserSid);
            set => Volatile.Write(ref _primingUserSid, string.IsNullOrWhiteSpace(value) ? null : value.Trim());
        }

        public bool IsDeferredForSystemSleep => Volatile.Read(ref _deferredForSystemSleep) != 0;

        public void MarkDeferredForSystemSleep() => Volatile.Write(ref _deferredForSystemSleep, 1);

        public bool TryAttachAdopter(AdoptionRequest request) =>
            Interlocked.CompareExchange(ref _adopter, request, null) is null;

        public bool TryDetachAdopter(AdoptionRequest request) =>
            ReferenceEquals(Interlocked.CompareExchange(ref _adopter, null, request), request);

        public AdoptionRequest? PeekAdopter() => Volatile.Read(ref _adopter) as AdoptionRequest;

        public AdoptionRequest? CloseAndTakeAdopter() =>
            Interlocked.Exchange(ref _adopter, s_closedAdopter) as AdoptionRequest;
    }

    private sealed class ForegroundColdBootLease(WarmStandbyPool pool) : IDisposable
    {
        private int _released;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0)
            {
                pool.EndForegroundColdBoot();
            }
        }
    }

    internal const long MinHostMemoryBytesForStandbySessionPrime = 12L * 1024 * 1024 * 1024;
    private const int StandbyMemoryLimitMb = 4096;
    private const int StandbyMaxProcessors = 4;
    private const int MaxStatusErrorLength = 240;
    private const int MaxObservedInteractiveUsers = 64;
    private const int StandbySessionPrimeTimeoutMs = 20_000;
    // Allow userinit.exe -> rdpinit.exe -> rdpshell.exe enough time after OnLoginCompleted (ID=21)
    // to finish RAIL virtual-channel initialization before disconnecting. Disconnecting too early
    // (~1s) hits rdpinit before StartRdpShell completes, causing rdpinit to log off the session.
    private const int StandbySessionPrimePostLoginSettleMs = 5_000;
    private const string SeedDirectoryName = "standby-seed";
    private const string SeedShareName = "standby-seed";
    private const string SeedShareAccessName = "LocalSeed";

    private static readonly TimeSpan s_guestReadyTimeout = TimeSpan.FromSeconds(90);
    private static readonly TimeSpan s_standbyRdpReadyTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan s_standbyBootSettleDelay = TimeSpan.FromMilliseconds(2500);
    private static readonly TimeSpan s_standbyPostPrimeAdopterSettleFloor = TimeSpan.FromMilliseconds(250);
    private static readonly TimeSpan s_standbyPostPrimeDisconnectSettleDelay = TimeSpan.FromMilliseconds(1000);
    private static readonly TimeSpan s_standbyBootSettleSlice = TimeSpan.FromMilliseconds(250);
    private static readonly TimeSpan s_liveMemoryQueryTtl = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan s_observerProbeCooldown = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan s_shutdownTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan s_defaultPostClaimCooldown = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan s_defaultPostResumeReconcileDelay = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_defaultGpuDriverHashCacheTtl = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan[] s_defaultRetryBackoffDelays =
    [
        TimeSpan.FromSeconds(5),
        TimeSpan.FromSeconds(15),
        TimeSpan.FromSeconds(45),
    ];

    private readonly SandvisorConfigStore _configStore;
    private readonly HcsComputeManager _hcsComputeManager;
    private readonly HcnNetworkManager _hcnNetworkManager;
    private readonly VhdxManager _vhdxManager;
    private readonly GpuDriverCacheManager _gpuDriverCacheManager;
    private readonly GuestControlClient _guestControlClient;
    private readonly ILogger<WarmStandbyPool> _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Lock _retryLock = new();
    private readonly Lock _gpuHashCacheLock = new();
    private readonly CancellationTokenSource _poolCts = new();
    private readonly ConcurrentDictionary<string, byte> _observedInteractiveUserSids =
        new(StringComparer.OrdinalIgnoreCase);
    private Func<bool> _isHostEnvironmentReady;
    private Func<bool> _isSystemSuspended;
    private ActivityLogStore? _activityLog;
    private GuestSessionPrimer? _sessionPrimer;

    private StandbyEntry? _standby;
    private InFlightReplenish? _inFlightReplenish;
    private CancellationTokenSource? _retryCts;
    private CancellationTokenSource? _deferredReconcileCts;
    private volatile bool _lastKnownEnabled;
    private volatile bool _lastKnownTargetEligible = true;
    private string? _reconciledSettingsUserSid;
    private int _observerReconcileQueued;
    private long _lastObserverProbeTimestamp;
    private long _replenishGeneration;
    private int _isPreparing;
    private int _activeForegroundColdBoots;
    private long _postClaimCooldownUntilTimestamp;
    private int _consecutiveFailures;
    private string? _lastError;
    private string? _lastFailedTemplateId;
    private int _estimatedMemoryMb;
    private long _lastMemoryQueryTimestamp;
    private GpuMode _cachedGpuHashMode;
    private string? _cachedGpuDriverHash;
    private long _cachedGpuHashTimestamp;
    private int _disposed;

    public WarmStandbyPool(
        SandvisorConfigStore configStore,
        HcsComputeManager hcsComputeManager,
        HcnNetworkManager hcnNetworkManager,
        VhdxManager vhdxManager,
        ILogger<WarmStandbyPool>? logger = null,
        Func<bool>? isHostEnvironmentReady = null)
    {
        ArgumentNullException.ThrowIfNull(configStore);
        ArgumentNullException.ThrowIfNull(hcsComputeManager);
        ArgumentNullException.ThrowIfNull(hcnNetworkManager);
        ArgumentNullException.ThrowIfNull(vhdxManager);

        _configStore = configStore;
        _hcsComputeManager = hcsComputeManager;
        _hcnNetworkManager = hcnNetworkManager;
        _vhdxManager = vhdxManager;
        _gpuDriverCacheManager = new GpuDriverCacheManager(
            configStore.CacheDirectory,
            vhdxManager,
            new LoggerDiagnosticSinkAdapter(logger ?? NullLogger<WarmStandbyPool>.Instance));
        _logger = logger ?? NullLogger<WarmStandbyPool>.Instance;
        _guestControlClient = new GuestControlClient(_logger);
        _isHostEnvironmentReady = isHostEnvironmentReady ?? (static () => true);
        _isSystemSuspended = static () => false;
    }

    internal TimeSpan[] RetryBackoffDelays { get; set; } = s_defaultRetryBackoffDelays;

    internal TimeSpan PostClaimCooldown { get; set; } = s_defaultPostClaimCooldown;

    internal TimeSpan PostResumeReconcileDelay { get; set; } = s_defaultPostResumeReconcileDelay;

    internal TimeSpan GpuDriverHashCacheTtl { get; set; } = s_defaultGpuDriverHashCacheTtl;

    internal Func<ReplenishBootContext, CancellationToken, Task<ActiveVmHandle>>? CustomReplenishBootAsync { get; set; }

    internal Func<ActiveVmHandle, CancellationToken, Task>? CustomPauseVmAsync { get; set; }

    internal Func<ActiveVmHandle, CancellationToken, Task>? CustomResumeVmAsync { get; set; }

    internal Func<ActiveVmHandle, Task>? CustomTeardownVmAsync { get; set; }

    internal Func<GpuMode, string?>? CustomGpuDriverHashResolver { get; set; }

    internal Func<long>? TotalHostMemoryBytesOverride { get; set; }

    internal Func<ActiveVmHandle, string, CancellationToken, Task<bool>>? CustomStandbySessionPrimeAsync { get; set; }

    internal Func<string?>? ActiveSettingsUserSidOverride { get; set; }

    public IDisposable BeginForegroundColdBoot()
    {
        Interlocked.Increment(ref _activeForegroundColdBoots);
        return new ForegroundColdBootLease(this);
    }

    /// <summary>
    /// Refreshes the post-launch replenish cooldown after a foreground launch commits so
    /// background Warm Standby replenishment does not contend with client RAIL logon and first paint.
    /// </summary>
    public void RefreshPostLaunchCooldown()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        ArmPostClaimCooldown();
        if (Volatile.Read(ref _standby) is null
            && Volatile.Read(ref _isPreparing) == 0
            && Volatile.Read(ref _activeForegroundColdBoots) == 0
            && _lastKnownEnabled
            && _lastKnownTargetEligible
            && !IsSystemSuspended())
        {
            ScheduleDeferredReconcileForPostClaim();
        }
    }

    internal void AttachSessionPrimer(GuestSessionPrimer sessionPrimer)
    {
        ArgumentNullException.ThrowIfNull(sessionPrimer);
        Volatile.Write(ref _sessionPrimer, sessionPrimer);
    }

    internal void ObserveInteractiveUserSid(string? userSid)
    {
        if (string.IsNullOrWhiteSpace(userSid))
        {
            return;
        }

        string trimmed = userSid.Trim();
        if (ProcessTokenHelper.IsSystemAccountSid(trimmed))
        {
            return;
        }

        if (_observedInteractiveUserSids.ContainsKey(trimmed)
            || _observedInteractiveUserSids.Count < MaxObservedInteractiveUsers)
        {
            _observedInteractiveUserSids[trimmed] = 0;
        }

        // Fast steady-state path: avoid WTS queries once standby is already reconciled for this user.
        string? reconciledSid = Volatile.Read(ref _reconciledSettingsUserSid);
        if (string.Equals(trimmed, reconciledSid, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (!_lastKnownEnabled
            || !IsHostEnvironmentReady()
            || IsSystemSuspended())
        {
            return;
        }

        if (Volatile.Read(ref _standby) is null
            && Volatile.Read(ref _isPreparing) == 0
            && _lastKnownTargetEligible
            && Volatile.Read(ref _lastError) is null)
        {
            return;
        }

        // Throttle synchronous WTS/LSA probes when a background/disconnected user polls IPC
        // while another interactive user owns the active desktop session.
        if (ActiveSettingsUserSidOverride is null && !TryAcquireObserverProbeSlot())
        {
            return;
        }

        string? activeUserSid = ResolveActiveUserSidForObservation(reconciledSid);
        if (!string.IsNullOrWhiteSpace(activeUserSid)
            && !string.Equals(activeUserSid, reconciledSid, StringComparison.OrdinalIgnoreCase))
        {
            ScheduleObserverBackgroundReconcile();
        }
    }

    private bool TryAcquireObserverProbeSlot()
    {
        long nowTs = Stopwatch.GetTimestamp();
        long prevTs = Volatile.Read(ref _lastObserverProbeTimestamp);
        if (prevTs != 0 && Stopwatch.GetElapsedTime(prevTs, nowTs) < s_observerProbeCooldown)
        {
            return false;
        }

        return Interlocked.CompareExchange(ref _lastObserverProbeTimestamp, nowTs, prevTs) == prevTs;
    }

    internal bool NeedsTargetReconcileForSettings(
        SandvisorStateDocument state,
        SandvisorGlobalSettings desiredSettings)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(desiredSettings);

        bool desiredEligible = IsStandbyConfigurationEligible(desiredSettings);
        StandbyEntry? current = Volatile.Read(ref _standby);
        InFlightReplenish? inFlight = Volatile.Read(ref _inFlightReplenish);
        bool hasActiveInFlight = inFlight is { Task: { IsCompleted: false } };

        if (!desiredEligible)
        {
            return current is not null
                || hasActiveInFlight
                || Volatile.Read(ref _isPreparing) != 0
                || _lastKnownTargetEligible;
        }

        if (!_lastKnownTargetEligible)
        {
            return true;
        }

        (SoftwareTemplateRecord? desiredTemplate, BaseImageRecord? desiredBaseImage) = ResolveDefaultStandbyTarget(
            state,
            desiredSettings);
        if (desiredTemplate is null || desiredBaseImage is null)
        {
            return current is not null || hasActiveInFlight;
        }

        int desiredCpu = Math.Clamp(desiredSettings.DefaultProcessorCount, 1, Environment.ProcessorCount);
        int desiredMemoryMb = Math.Clamp(desiredSettings.DefaultMemoryLimitMb, 1024, 65536);

        if (current is not null)
        {
            ActiveVmHandle handle = current.Handle;
            if (!string.Equals(handle.TemplateId, desiredTemplate.Id, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(handle.TemplateVhdxPath, desiredTemplate.VhdxPath, StringComparison.OrdinalIgnoreCase)
                || handle.NetworkMode != desiredSettings.DefaultNetworkMode
                || handle.GpuMode != desiredSettings.DefaultGpuMode
                || handle.ProcessorCount != desiredCpu
                || handle.MemoryLimitMb != desiredMemoryMb)
            {
                return true;
            }
        }

        if (hasActiveInFlight && inFlight is not null)
        {
            if (!string.Equals(inFlight.TemplateId, desiredTemplate.Id, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(inFlight.TemplateVhdxPath, desiredTemplate.VhdxPath, StringComparison.OrdinalIgnoreCase)
                || inFlight.NetworkMode != desiredSettings.DefaultNetworkMode
                || inFlight.GpuMode != desiredSettings.DefaultGpuMode
                || inFlight.ProcessorCount != desiredCpu
                || inFlight.MemoryLimitMb != desiredMemoryMb)
            {
                return true;
            }
        }

        return false;
    }

    internal static bool IsStandbyConfigurationEligible(SandvisorGlobalSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        if (settings.DefaultGpuMode is not (GpuMode.Disabled or GpuMode.Default))
        {
            return false;
        }

        if (settings.DefaultNetworkMode is NetworkIsolationMode.AirGapped
            or NetworkIsolationMode.InternetOnly
            or NetworkIsolationMode.VpnTunnel)
        {
            return true;
        }

        if (settings.DefaultNetworkMode == NetworkIsolationMode.StandardNat)
        {
            bool hasCustomRules = settings.DefaultCustomNetworkProfile is { Mode: NetworkIsolationMode.StandardNat } custom
                && ((custom.WhitelistRules is { Count: > 0 })
                    || (custom.PortMappings is { Count: > 0 }));
            return !hasCustomRules;
        }

        return false;
    }

    internal bool MatchesActiveStandbySettingsUser(SandvisorStateDocument state, string? callerSid)
    {
        ArgumentNullException.ThrowIfNull(state);

        if (string.IsNullOrWhiteSpace(callerSid) || ProcessTokenHelper.IsSystemAccountSid(callerSid))
        {
            return false;
        }

        string? activeUserSid = ResolveStandbySettingsUserSid(state, additionalCandidateSid: callerSid);
        return !string.IsNullOrWhiteSpace(activeUserSid)
            && string.Equals(activeUserSid, callerSid.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    internal bool IsEligibleForStandbySessionPrime()
    {
        long totalBytes = TotalHostMemoryBytesOverride is not null
            ? TotalHostMemoryBytesOverride()
            : GC.GetGCMemoryInfo().TotalAvailableMemoryBytes;
        return totalBytes >= MinHostMemoryBytesForStandbySessionPrime;
    }

    public void AttachActivityLog(ActivityLogStore activityLog)
    {
        _activityLog = activityLog;
    }

    public void AttachHostReadinessGuard(Func<bool> isHostEnvironmentReady)
    {
        ArgumentNullException.ThrowIfNull(isHostEnvironmentReady);
        Volatile.Write(ref _isHostEnvironmentReady, isHostEnvironmentReady);
    }

    public void AttachSystemPowerGuard(Func<bool> isSystemSuspended)
    {
        ArgumentNullException.ThrowIfNull(isSystemSuspended);
        Volatile.Write(ref _isSystemSuspended, isSystemSuspended);
    }

    public void NotifySystemPowerStateChanged(bool isSuspended)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        if (isSuspended)
        {
            CancelPendingRetry();
            CancelPendingDeferredReconcile();
            ScheduleSleepCancelForInFlightReplenish();
            return;
        }

        CancelPendingRetry();
        ScheduleDeferredReconcile(PostResumeReconcileDelay, requireLastKnownEnabled: false);
    }

    private bool IsHostEnvironmentReady()
    {
        return Volatile.Read(ref _isHostEnvironmentReady)();
    }

    private bool IsSystemSuspended()
    {
        return Volatile.Read(ref _isSystemSuspended)();
    }

    public bool NeedsRecovery()
    {
        return Volatile.Read(ref _disposed) == 0
            && IsHostEnvironmentReady()
            && !IsSystemSuspended()
            && _lastKnownEnabled
            && _lastKnownTargetEligible
            && Volatile.Read(ref _standby) is null
            && Volatile.Read(ref _isPreparing) == 0
            && Volatile.Read(ref _activeForegroundColdBoots) == 0
            && !IsPostClaimCooldownActive(out _);
    }

    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        if (!IsHostEnvironmentReady())
        {
            return Task.CompletedTask;
        }

        return ReconcileAsync(cancellationToken);
    }

    public Task ReconcileAsync(CancellationToken cancellationToken = default)
    {
        if (!IsHostEnvironmentReady() && Volatile.Read(ref _standby) is null && Volatile.Read(ref _isPreparing) == 0)
        {
            return Task.CompletedTask;
        }

        return ReconcileCoreAsync(fromAutomaticRetry: false, cancellationToken);
    }

    private async Task ReconcileCoreAsync(
        bool fromAutomaticRetry,
        CancellationToken cancellationToken,
        Action? onGateAcquired = null)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        // Pre-warm the GPU DriverStore closure hash cache BEFORE acquiring _gate so
        // concurrent TryClaimStandbyAsync / InvalidateTemplateAsync callers never stall on disk walks.
        // Skip the disk walk when the host is suspended and there is no live standby VM to validate.
        GpuMode? preComputedGpuMode = null;
        string? preComputedGpuHash = null;
        if (IsHostEnvironmentReady() && (!IsSystemSuspended() || Volatile.Read(ref _standby) is not null))
        {
            SandvisorStateDocument preState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandvisorGlobalSettings preEffective = preState.GetEffectiveSettingsForUser(
                ResolveStandbySettingsUserSid(preState));
            if (preState.Settings.EnableWarmStandby
                && IsStandbyConfigurationEligible(preEffective)
                && preEffective.DefaultGpuMode != GpuMode.Disabled)
            {
                preComputedGpuMode = preEffective.DefaultGpuMode;
                preComputedGpuHash = GetCachedDesiredGpuDriverHash(preEffective.DefaultGpuMode);
            }
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            onGateAcquired?.Invoke();

            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            CancelPendingRetry();
            if (!IsHostEnvironmentReady())
            {
                Volatile.Write(ref _reconciledSettingsUserSid, null);
                _lastKnownTargetEligible = true;
                ClearPostClaimCooldown();
                CancelPendingDeferredReconcile();
                await CancelReplenishUnlockedAsync().ConfigureAwait(false);
                await TeardownCurrentStandbyUnlockedAsync().ConfigureAwait(false);
                Volatile.Write(ref _lastError, null);
                Volatile.Write(ref _lastFailedTemplateId, null);
                Interlocked.Exchange(ref _consecutiveFailures, 0);
                return;
            }

            if (!fromAutomaticRetry)
            {
                Interlocked.Exchange(ref _consecutiveFailures, 0);
            }

            bool isSystemSuspended = IsSystemSuspended();
            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            string? activeSettingsUserSid = ResolveStandbySettingsUserSid(state);
            Volatile.Write(ref _reconciledSettingsUserSid, activeSettingsUserSid);

            // EnableWarmStandby is strictly a machine-wide admin setting; launch target defaults
            // follow the active interactive desktop user's effective overrides when present.
            bool warmStandbyEnabled = state.Settings.EnableWarmStandby;
            SandvisorGlobalSettings effectiveSettings = state.GetEffectiveSettingsForUser(activeSettingsUserSid);
            bool targetEligible = IsStandbyConfigurationEligible(effectiveSettings);
            _lastKnownEnabled = warmStandbyEnabled;
            _lastKnownTargetEligible = targetEligible;

            (SoftwareTemplateRecord? template, BaseImageRecord? baseImage) = ResolveDefaultStandbyTarget(
                state,
                effectiveSettings);
            NetworkIsolationMode desiredNetwork = effectiveSettings.DefaultNetworkMode;
            GpuMode desiredGpuMode = effectiveSettings.DefaultGpuMode;
            bool skipGpuHashWhileSuspended = isSystemSuspended
                && _standby is null
                && _inFlightReplenish is not { Task: { IsCompleted: false } };
            string? desiredGpuDriverCacheHash = !warmStandbyEnabled
                || !targetEligible
                || desiredGpuMode == GpuMode.Disabled
                || skipGpuHashWhileSuspended
                ? null
                : preComputedGpuMode == desiredGpuMode
                    ? preComputedGpuHash
                    : GetCachedDesiredGpuDriverHash(desiredGpuMode);
            int desiredProcessorCount = Math.Clamp(effectiveSettings.DefaultProcessorCount, 1, Environment.ProcessorCount);
            int desiredMemoryLimitMb = Math.Clamp(effectiveSettings.DefaultMemoryLimitMb, 1024, 65536);

            if (!warmStandbyEnabled || !targetEligible || template is null || baseImage is null)
            {
                if (!warmStandbyEnabled || template is null || baseImage is null)
                {
                    ClearPostClaimCooldown();
                }

                CancelPendingDeferredReconcile();
                await CancelReplenishUnlockedAsync().ConfigureAwait(false);
                await TeardownCurrentStandbyUnlockedAsync().ConfigureAwait(false);
                Volatile.Write(ref _lastError, null);
                Volatile.Write(ref _lastFailedTemplateId, null);
                Interlocked.Exchange(ref _consecutiveFailures, 0);
                CleanupOutdatedStandbyDisksUnlocked(state);
                return;
            }

            string? activePrimeTargetSid = ResolveEffectivePrimeTargetUserSid(activeSettingsUserSid);

            // Cancel any in-flight replenish whose template, disk path, network, GPU, driver hash, CPU,
            // memory, or priming-user target became stale mid-boot, or any non-adopted background
            // replenish if the host has entered sleep/Modern Standby.
            if (_inFlightReplenish is { Task: { IsCompleted: false } } inFlight)
            {
                if (inFlight.IsDeferredForSystemSleep)
                {
                    await CancelReplenishUnlockedAsync().ConfigureAwait(false);
                }
                else if (isSystemSuspended && !inFlight.HasAdopter)
                {
                    inFlight.MarkDeferredForSystemSleep();
                    LogStandbyDeferredForSleep(_logger, inFlight.TemplateId);
                    await CancelReplenishUnlockedAsync().ConfigureAwait(false);
                }
                else
                {
                    bool replenishMatchesPrimeUser = inFlight.HasAdopter
                        || string.IsNullOrWhiteSpace(inFlight.PrimingUserSid)
                        || string.IsNullOrWhiteSpace(activePrimeTargetSid)
                        || string.Equals(
                            inFlight.PrimingUserSid,
                            activePrimeTargetSid,
                            StringComparison.OrdinalIgnoreCase);

                    bool replenishMatchesTarget = replenishMatchesPrimeUser
                        && string.Equals(
                            inFlight.TemplateId,
                            template.Id,
                            StringComparison.OrdinalIgnoreCase)
                        && string.Equals(
                            inFlight.TemplateVhdxPath,
                            template.VhdxPath,
                            StringComparison.OrdinalIgnoreCase)
                        && inFlight.NetworkMode == desiredNetwork
                        && inFlight.GpuMode == desiredGpuMode
                        && string.Equals(
                            inFlight.GpuDriverCacheHash,
                            desiredGpuDriverCacheHash,
                            StringComparison.OrdinalIgnoreCase)
                        && inFlight.ProcessorCount == desiredProcessorCount
                        && inFlight.MemoryLimitMb == desiredMemoryLimitMb;

                    if (!replenishMatchesTarget)
                    {
                        await CancelReplenishUnlockedAsync().ConfigureAwait(false);
                    }
                }
            }

            if (_standby is not null)
            {
                bool primedUserStillActive = true;
                if (!string.IsNullOrWhiteSpace(_standby.Handle.PrimedByUserSid))
                {
                    if (!string.IsNullOrWhiteSpace(activePrimeTargetSid)
                        && !string.Equals(
                            activePrimeTargetSid,
                            _standby.Handle.PrimedByUserSid,
                            StringComparison.OrdinalIgnoreCase))
                    {
                        primedUserStillActive = false;
                    }
                }

                bool matchesTarget = primedUserStillActive
                    && string.Equals(
                        _standby.Handle.TemplateId,
                        template.Id,
                        StringComparison.OrdinalIgnoreCase)
                    && string.Equals(
                        _standby.Handle.TemplateVhdxPath,
                        template.VhdxPath,
                        StringComparison.OrdinalIgnoreCase)
                    && _standby.Handle.NetworkMode == desiredNetwork
                    && _standby.Handle.GpuMode == desiredGpuMode
                    && string.Equals(
                        _standby.Handle.GpuDriverCacheHash,
                        desiredGpuDriverCacheHash,
                        StringComparison.OrdinalIgnoreCase)
                    && _standby.Handle.ProcessorCount == desiredProcessorCount
                    && _standby.Handle.MemoryLimitMb == desiredMemoryLimitMb
                    && !_standby.Handle.SystemHandle.IsClosed
                    && !_standby.Handle.SystemHandle.IsInvalid;

                if (matchesTarget)
                {
                    Volatile.Write(ref _lastError, null);
                    Volatile.Write(ref _lastFailedTemplateId, null);
                    Interlocked.Exchange(ref _consecutiveFailures, 0);
                    CleanupOutdatedStandbyDisksUnlocked(state);
                    return;
                }

                await CancelReplenishUnlockedAsync().ConfigureAwait(false);
                await TeardownCurrentStandbyUnlockedAsync().ConfigureAwait(false);
            }

            CleanupOutdatedStandbyDisksUnlocked(state);

            // If the prior replenish already finished teardown and cleared _isPreparing, await its
            // final state-machine transition so this reconcile never skips scheduling due to a micro-race.
            if (_inFlightReplenish is { Task: { IsCompleted: false } finishingTask } && Volatile.Read(ref _isPreparing) == 0)
            {
                try
                {
                    await finishingTask.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // Expected if the finishing replenish was canceled.
                }
            }

            if (_inFlightReplenish is not { Task: { IsCompleted: false } })
            {
                if (isSystemSuspended || IsSystemSuspended() || Volatile.Read(ref _activeForegroundColdBoots) > 0)
                {
                    return;
                }

                if (IsPostClaimCooldownActive(out TimeSpan remainingCooldown))
                {
                    ScheduleDeferredReconcile(remainingCooldown);
                    return;
                }

                CancelPendingDeferredReconcile();
                ScheduleReplenishUnlocked(
                    template,
                    baseImage,
                    desiredNetwork,
                    desiredGpuMode,
                    desiredGpuDriverCacheHash,
                    desiredProcessorCount,
                    desiredMemoryLimitMb);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task InvalidateTemplateAsync(string templateId, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(templateId);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            bool matchesReplenishing = _inFlightReplenish is { Task: { IsCompleted: false } } inFlight
                && string.Equals(inFlight.TemplateId, templateId, StringComparison.OrdinalIgnoreCase);
            bool matchesStandby = _standby is not null
                && string.Equals(_standby.Handle.TemplateId, templateId, StringComparison.OrdinalIgnoreCase);
            bool matchesLastFailed = string.Equals(
                Volatile.Read(ref _lastFailedTemplateId),
                templateId,
                StringComparison.OrdinalIgnoreCase);

            if (matchesReplenishing || matchesStandby || matchesLastFailed)
            {
                CancelPendingRetry();
            }

            if (matchesReplenishing)
            {
                await CancelReplenishUnlockedAsync().ConfigureAwait(false);
            }

            if (matchesReplenishing || matchesStandby || matchesLastFailed)
            {
                Volatile.Write(ref _lastError, null);
                Volatile.Write(ref _lastFailedTemplateId, null);
                Interlocked.Exchange(ref _consecutiveFailures, 0);
            }

            if (matchesStandby && _standby is not null)
            {
                string invalidatedVmId = _standby.Handle.ComputeSystemId;
                NetworkIsolationMode invalidatedNetwork = _standby.Handle.NetworkMode;
                LogStandbyInvalidated(_logger, invalidatedVmId, templateId);
                await TeardownCurrentStandbyUnlockedAsync().ConfigureAwait(false);
                _activityLog?.RecordDebug(
                    ActivityCategory.Standby,
                    $"Invalidated warm standby ({templateId})",
                    null,
                    templateId,
                    diagnosticTrace: string.Create(
                        CultureInfo.InvariantCulture,
                        $"vmId={invalidatedVmId}\ntemplateId={templateId}\nnetwork={invalidatedNetwork}\nreason=TemplateInvalidated"));
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<ActiveVmHandle?> TryClaimStandbyAsync(
        string templateId,
        NetworkIsolationMode networkMode,
        GpuMode gpuMode = GpuMode.Disabled,
        int? processorCount = null,
        int? memoryLimitMb = null,
        string? callerSid = null,
        CancellationToken cancellationToken = default)
    {
        StandbyReservation reservation = await TryReserveStandbyAsync(
            templateId,
            networkMode,
            gpuMode,
            processorCount,
            memoryLimitMb,
            callerSid,
            cancellationToken).ConfigureAwait(false);

        if (!reservation.HasReservation)
        {
            return null;
        }

        return await CompleteReservationAsync(reservation, cancellationToken).ConfigureAwait(false);
    }

    internal async Task<StandbyReservation> TryReserveStandbyAsync(
        string templateId,
        NetworkIsolationMode networkMode,
        GpuMode gpuMode = GpuMode.Disabled,
        int? processorCount = null,
        int? memoryLimitMb = null,
        string? callerSid = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(templateId);

        if (!IsHostEnvironmentReady())
        {
            return default;
        }

        // Only resolve GPU DriverStore hash when GPU is requested AND a standby or in-flight replenish exists.
        string? expectedGpuDriverCacheHash = gpuMode != GpuMode.Disabled
            && (Volatile.Read(ref _standby) is not null || Volatile.Read(ref _isPreparing) != 0)
            ? GetCachedDesiredGpuDriverHash(gpuMode)
            : null;

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return default;
            }

            if (_standby is not null)
            {
                ActiveVmHandle candidate = _standby.Handle;
                if (gpuMode != GpuMode.Disabled
                    && expectedGpuDriverCacheHash is null
                    && candidate.GpuMode == gpuMode
                    && string.Equals(candidate.TemplateId, templateId, StringComparison.OrdinalIgnoreCase))
                {
                    expectedGpuDriverCacheHash = GetCachedDesiredGpuDriverHash(gpuMode);
                }

                bool isCompatible = IsStandbyConfigurationMatch(
                        candidate,
                        templateId,
                        networkMode,
                        gpuMode,
                        processorCount,
                        memoryLimitMb,
                        expectedGpuDriverCacheHash,
                        callerSid)
                    && !candidate.SystemHandle.IsClosed
                    && !candidate.SystemHandle.IsInvalid;

                if (isCompatible)
                {
                    StandbyEntry claimedEntry = _standby;
                    _standby = null;
                    Volatile.Write(ref _estimatedMemoryMb, 0);
                    Volatile.Write(ref _lastMemoryQueryTimestamp, 0);
                    CancelPendingRetry();
                    ArmPostClaimCooldown();
                    return new StandbyReservation(claimedEntry, adoptedReplenish: null, adoptionRequest: null);
                }

                // If a different user now holds the active console desktop while _standby is primed
                // for a previous user, schedule a post-cooldown reconcile to replace the stale standby
                // without delaying this caller's immediate cold boot.
                if (!string.IsNullOrWhiteSpace(candidate.PrimedByUserSid)
                    && !string.IsNullOrWhiteSpace(callerSid)
                    && !string.Equals(candidate.PrimedByUserSid, callerSid, StringComparison.OrdinalIgnoreCase))
                {
                    ScheduleDeferredReconcile(PostClaimCooldown);
                }

                LogStandbyClaimMismatch(
                    _logger,
                    candidate.ComputeSystemId,
                    candidate.TemplateId,
                    templateId,
                    candidate.NetworkMode,
                    networkMode,
                    candidate.GpuMode,
                    gpuMode);
                return default;
            }

            // Standby is still pre-booting: adopt the in-flight VM when configuration matches and no other
            // foreground launch has already claimed it, eliminating duplicate competing Windows cold boots.
            if (_inFlightReplenish is { Task: { IsCompleted: false } } inFlight
                && Volatile.Read(ref _isPreparing) != 0)
            {
                if (gpuMode != GpuMode.Disabled
                    && expectedGpuDriverCacheHash is null
                    && inFlight.GpuMode == gpuMode
                    && string.Equals(inFlight.TemplateId, templateId, StringComparison.OrdinalIgnoreCase))
                {
                    expectedGpuDriverCacheHash = GetCachedDesiredGpuDriverHash(gpuMode);
                }

                if (IsInFlightConfigurationMatch(
                    inFlight,
                    templateId,
                    networkMode,
                    gpuMode,
                    processorCount,
                    memoryLimitMb,
                    expectedGpuDriverCacheHash,
                    callerSid))
                {
                    var adoptionRequest = new AdoptionRequest(
                        templateId,
                        networkMode,
                        gpuMode,
                        processorCount,
                        memoryLimitMb,
                        expectedGpuDriverCacheHash,
                        callerSid);
                    if (inFlight.TryAttachAdopter(adoptionRequest))
                    {
                        // Dekker Side B: re-read PrimingUserSid AFTER TryAttachAdopter's full-fence
                        // CompareExchange so a concurrent Tier 3 standby prime for a different user
                        // cannot race into the same in-flight VM as this adopter.
                        string? postAttachPrimingSid = inFlight.PrimingUserSid;
                        if (!string.IsNullOrWhiteSpace(postAttachPrimingSid)
                            && !string.Equals(postAttachPrimingSid, callerSid, StringComparison.OrdinalIgnoreCase))
                        {
                            _ = inFlight.TryDetachAdopter(adoptionRequest);
                            return default;
                        }

                        CancelPendingRetry();
                        return new StandbyReservation(readyEntry: null, inFlight, adoptionRequest);
                    }
                }
            }

            // Do NOT spawn a competing background replenish on a claim miss — the caller is about to
            // cold-boot in the foreground and will replenish once its cold-boot lease completes.
            return default;
        }
        finally
        {
            _gate.Release();
        }
    }

    internal async Task<ActiveVmHandle?> CompleteReservationAsync(
        StandbyReservation reservation,
        CancellationToken cancellationToken = default)
    {
        if (reservation.ReadyEntry is { } claimedEntry)
        {
            try
            {
                await DetachMonitorAsync(claimedEntry).ConfigureAwait(false);

                bool resumed = await TryResumeOrTeardownClaimedHandleAsync(
                    claimedEntry.Handle,
                    cancellationToken).ConfigureAwait(false);
                if (!resumed)
                {
                    return null;
                }

                RecordStandbyClaimedTelemetry(claimedEntry.Handle, adoptedInFlight: false);
                return claimedEntry.Handle;
            }
            finally
            {
                ScheduleDeferredReconcileForPostClaim();
            }
        }

        if (reservation.AdoptionRequest is { } request && reservation.AdoptedReplenish is { } inFlight)
        {
            AdoptedVmHandoff? handoff;
            try
            {
                handoff = await request.Completion.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                // Detach without canceling the in-flight replenish so the almost-ready VM still parks in _standby
                // (unless the host is now suspended, in which case defer the orphaned background boot cleanly).
                if (!inFlight.TryDetachAdopter(request))
                {
                    // Replenish already closed/claimed the adopter slot right as the caller canceled: never leak the VM.
                    AdoptedVmHandoff? orphaned = await request.Completion.Task.ConfigureAwait(false);
                    if (orphaned is { Handle: { } orphanedHandle })
                    {
                        await TeardownClaimedHandleAsync(orphanedHandle).ConfigureAwait(false);
                        ScheduleDeferredReconcileForPostClaim();
                    }
                }
                else if (IsSystemSuspended())
                {
                    ScheduleSleepCancelForInFlightReplenish();
                }

                throw;
            }

            if (!handoff.HasValue)
            {
                return null;
            }

            try
            {
                ActiveVmHandle adoptedHandle = handoff.Value.Handle;
                if (handoff.Value.IsPaused)
                {
                    bool resumed = await TryResumeOrTeardownClaimedHandleAsync(
                        adoptedHandle,
                        cancellationToken).ConfigureAwait(false);
                    if (!resumed)
                    {
                        return null;
                    }
                }

                RecordStandbyClaimedTelemetry(adoptedHandle, adoptedInFlight: true);
                return adoptedHandle;
            }
            finally
            {
                ScheduleDeferredReconcileForPostClaim();
            }
        }

        return null;
    }

    internal async Task TeardownClaimedHandleAsync(ActiveVmHandle handle)
    {
        ArgumentNullException.ThrowIfNull(handle);

        if (CustomTeardownVmAsync is { } customTeardown)
        {
            await customTeardown(handle).ConfigureAwait(false);
            return;
        }

        await TeardownVmResourcesAsync(
            handle.SystemHandle,
            handle.ComputeSystemId,
            handle.NetworkEndpoint,
            handle.EphemeralVhdxPath,
            handle.VmgsPath,
            handle.GpuDriverDiffVhdxPath).ConfigureAwait(false);
    }

    private async Task<bool> TryResumeOrTeardownClaimedHandleAsync(
        ActiveVmHandle handle,
        CancellationToken cancellationToken)
    {
        try
        {
            if (CustomResumeVmAsync is { } customResume)
            {
                await customResume(handle, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                await _hcsComputeManager
                    .ResumeVmAsync(handle.SystemHandle, cancellationToken)
                    .ConfigureAwait(false);
            }

            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogStandbyResumeFailed(_logger, handle.ComputeSystemId, ex);
            await TeardownClaimedHandleAsync(handle).ConfigureAwait(false);

            if (ex is OperationCanceledException && cancellationToken.IsCancellationRequested)
            {
                throw;
            }

            return false;
        }
    }

    private void RecordStandbyClaimedTelemetry(ActiveVmHandle handle, bool adoptedInFlight)
    {
        LogStandbyClaimed(_logger, handle.ComputeSystemId, handle.TemplateId);
        _activityLog?.Record(
            ActivityCategory.Standby,
            ActivitySeverity.Info,
            SandvisorLocalizer.Format("Activity.StandbyClaimed", handle.TemplateName),
            SandvisorLocalizer.Get("Activity.StandbyClaimedDetail"),
            handle.TemplateId,
            titleKey: "Activity.StandbyClaimed",
            titleArgs: [handle.TemplateName],
            detailKey: "Activity.StandbyClaimedDetail",
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"vmId={handle.ComputeSystemId}\nruntimeVmId={handle.RuntimeVmId:D}\ntemplateId={handle.TemplateId}\nnetwork={handle.NetworkMode}\nvpnPrewarmed={handle.VpnTunnelPrewarmed}\ngpu={handle.GpuMode}\nhasGpuPv={handle.HasGpuPv}\ncpu={handle.ProcessorCount}\nmemoryLimitMb={handle.MemoryLimitMb}\nadoptedInFlight={adoptedInFlight}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(handle.EphemeralVhdxPath)}"));
    }

    private static bool IsInFlightConfigurationMatch(
        InFlightReplenish inFlight,
        string templateId,
        NetworkIsolationMode networkMode,
        GpuMode gpuMode,
        int? processorCount,
        int? memoryLimitMb,
        string? expectedGpuDriverCacheHash,
        string? callerSid = null)
    {
        bool networkCompatible = inFlight.NetworkMode == networkMode
            || (inFlight.NetworkMode == NetworkIsolationMode.AirGapped
                && networkMode == NetworkIsolationMode.VpnTunnel);

        if (!string.Equals(inFlight.TemplateId, templateId, StringComparison.OrdinalIgnoreCase)
            || !networkCompatible
            || inFlight.GpuMode != gpuMode)
        {
            return false;
        }

        if (gpuMode != GpuMode.Disabled
            && !string.Equals(
                inFlight.GpuDriverCacheHash,
                expectedGpuDriverCacheHash,
                StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (processorCount.HasValue && inFlight.ProcessorCount != processorCount.Value)
        {
            return false;
        }

        if (memoryLimitMb.HasValue && inFlight.MemoryLimitMb != memoryLimitMb.Value)
        {
            return false;
        }

        string? primingUserSid = inFlight.PrimingUserSid;
        if (!string.IsNullOrWhiteSpace(primingUserSid)
            && !string.Equals(primingUserSid, callerSid, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return true;
    }

    internal static bool IsStandbyConfigurationMatch(
        ActiveVmHandle candidate,
        string templateId,
        NetworkIsolationMode networkMode,
        GpuMode gpuMode,
        int? processorCount = null,
        int? memoryLimitMb = null,
        string? expectedGpuDriverCacheHash = null,
        string? callerSid = null)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentException.ThrowIfNullOrWhiteSpace(templateId);

        bool networkCompatible = candidate.VpnTunnelPrewarmed
            ? candidate.NetworkMode == NetworkIsolationMode.VpnTunnel
                && networkMode == NetworkIsolationMode.VpnTunnel
                && candidate.NetworkEndpoint is null
            : candidate.NetworkMode == networkMode
                || (candidate.NetworkMode == NetworkIsolationMode.AirGapped
                    && networkMode == NetworkIsolationMode.VpnTunnel
                    && candidate.NetworkEndpoint is null);

        if (!string.Equals(candidate.TemplateId, templateId, StringComparison.OrdinalIgnoreCase)
            || !networkCompatible
            || candidate.GpuMode != gpuMode)
        {
            return false;
        }

        if (gpuMode != GpuMode.Disabled
            && !string.Equals(
                candidate.GpuDriverCacheHash,
                expectedGpuDriverCacheHash,
                StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (processorCount.HasValue && candidate.ProcessorCount != processorCount.Value)
        {
            return false;
        }

        if (memoryLimitMb.HasValue && candidate.MemoryLimitMb != memoryLimitMb.Value)
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(candidate.PrimedByUserSid)
            && !string.Equals(candidate.PrimedByUserSid, callerSid, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return true;
    }

    private string? GetCachedDesiredGpuDriverHash(GpuMode gpuMode)
    {
        if (gpuMode == GpuMode.Disabled)
        {
            return null;
        }

        TimeSpan ttl = GpuDriverHashCacheTtl;
        if (ttl > TimeSpan.Zero)
        {
            lock (_gpuHashCacheLock)
            {
                if (_cachedGpuHashTimestamp != 0
                    && _cachedGpuHashMode == gpuMode
                    && Stopwatch.GetElapsedTime(_cachedGpuHashTimestamp) < ttl)
                {
                    return _cachedGpuDriverHash;
                }
            }
        }

        string? computed = CustomGpuDriverHashResolver is { } customResolver
            ? customResolver(gpuMode)
            : ComputeDesiredGpuDriverHash(gpuMode);

        if (ttl > TimeSpan.Zero)
        {
            lock (_gpuHashCacheLock)
            {
                _cachedGpuHashMode = gpuMode;
                _cachedGpuDriverHash = computed;
                _cachedGpuHashTimestamp = Stopwatch.GetTimestamp();
            }
        }

        return computed;
    }

    private static string? ComputeDesiredGpuDriverHash(GpuMode gpuMode)
    {
        if (gpuMode == GpuMode.Disabled)
        {
            return null;
        }

        IReadOnlyList<HostGpuDeviceInfo> hostGpus = GpuDiscovery.EnumeratePartitionableGpus();
        IReadOnlyList<HostGpuDeviceInfo> targetGpus = HcsComputeManager.ResolveTargetHostGpus(
            new GpuSettings(gpuMode),
            hostGpus);
        if (targetGpus.Count == 0)
        {
            return null;
        }

        return GpuDriverCacheManager.ComputeDriverClosureHash(targetGpus, out _, out _, out _);
    }

    public void UpdateTemplateName(string templateId, string newTemplateName)
    {
        if (string.IsNullOrWhiteSpace(templateId) || string.IsNullOrWhiteSpace(newTemplateName))
        {
            return;
        }

        StandbyEntry? current = Volatile.Read(ref _standby);
        if (current is not null
            && string.Equals(current.Handle.TemplateId, templateId.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            current.Handle.TemplateName = newTemplateName.Trim();
        }
    }

    public WarmStandbyStatus GetStatus()
    {
        bool enabled = _lastKnownEnabled;
        StandbyEntry? current = Volatile.Read(ref _standby);
        bool ready = current is not null
            && !current.Handle.SystemHandle.IsClosed
            && !current.Handle.SystemHandle.IsInvalid;

        if (ready)
        {
            return new WarmStandbyStatus(
                Enabled: enabled,
                Ready: true,
                TemplateId: current!.Handle.TemplateId,
                TemplateName: current!.Handle.TemplateName,
                ComputeSystemId: current!.Handle.ComputeSystemId,
                EstimatedMemoryMb: Volatile.Read(ref _estimatedMemoryMb),
                IsPreparing: false,
                LastError: null);
        }

        bool isPreparing = enabled && Volatile.Read(ref _isPreparing) != 0;
        string? lastError = enabled && !isPreparing ? Volatile.Read(ref _lastError) : null;

        return new WarmStandbyStatus(
            Enabled: enabled,
            Ready: false,
            TemplateId: null,
            TemplateName: null,
            ComputeSystemId: null,
            EstimatedMemoryMb: 0,
            IsPreparing: isPreparing,
            LastError: lastError);
    }

    public async Task<WarmStandbyStatus> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return new WarmStandbyStatus(
                Enabled: false,
                Ready: false,
                TemplateId: null,
                TemplateName: null,
                ComputeSystemId: null,
                EstimatedMemoryMb: 0,
                IsPreparing: false,
                LastError: null);
        }

        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        bool enabled = state.Settings.EnableWarmStandby;

        StandbyEntry? current = Volatile.Read(ref _standby);
        if (current is null || current.Handle.SystemHandle.IsClosed || current.Handle.SystemHandle.IsInvalid)
        {
            bool isPreparing = enabled && Volatile.Read(ref _isPreparing) != 0;
            string? lastError = enabled && !isPreparing ? Volatile.Read(ref _lastError) : null;

            return new WarmStandbyStatus(
                Enabled: enabled,
                Ready: false,
                TemplateId: null,
                TemplateName: null,
                ComputeSystemId: null,
                EstimatedMemoryMb: 0,
                IsPreparing: isPreparing,
                LastError: lastError);
        }

        long lastQueryTs = Volatile.Read(ref _lastMemoryQueryTimestamp);
        if (lastQueryTs == 0 || Stopwatch.GetElapsedTime(lastQueryTs) >= s_liveMemoryQueryTtl)
        {
            int? liveMemoryMb = await TryQueryLiveMemoryMbAsync(
                current.Handle.SystemHandle,
                cancellationToken).ConfigureAwait(false);

            if (liveMemoryMb.HasValue)
            {
                Volatile.Write(ref _estimatedMemoryMb, liveMemoryMb.Value);
            }

            Volatile.Write(ref _lastMemoryQueryTimestamp, Stopwatch.GetTimestamp());
        }

        string effectiveTemplateName = current.Handle.TemplateName;
        for (int i = 0; i < state.Templates.Count; i++)
        {
            if (string.Equals(state.Templates[i].Id, current.Handle.TemplateId, StringComparison.OrdinalIgnoreCase)
                && !string.IsNullOrWhiteSpace(state.Templates[i].Name))
            {
                effectiveTemplateName = state.Templates[i].Name;
                break;
            }
        }

        return new WarmStandbyStatus(
            Enabled: enabled,
            Ready: true,
            TemplateId: current.Handle.TemplateId,
            TemplateName: effectiveTemplateName,
            ComputeSystemId: current.Handle.ComputeSystemId,
            EstimatedMemoryMb: Volatile.Read(ref _estimatedMemoryMb),
            IsPreparing: false,
            LastError: null);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        CancelPendingRetry();
        CancelPendingDeferredReconcile();
        await _poolCts.CancelAsync().ConfigureAwait(false);

        await _gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            CancelPendingRetry();
            CancelPendingDeferredReconcile();
            await CancelReplenishUnlockedAsync().ConfigureAwait(false);
            await TeardownCurrentStandbyUnlockedAsync().ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }

        _poolCts.Dispose();
        _gate.Dispose();
    }

    private void EndForegroundColdBoot()
    {
        int remaining = Interlocked.Decrement(ref _activeForegroundColdBoots);
        if (remaining < 0)
        {
            Interlocked.Exchange(ref _activeForegroundColdBoots, 0);
            remaining = 0;
        }

        if (remaining == 0
            && Volatile.Read(ref _disposed) == 0
            && !IsSystemSuspended()
            && _lastKnownEnabled
            && _lastKnownTargetEligible
            && Volatile.Read(ref _standby) is null
            && Volatile.Read(ref _isPreparing) == 0)
        {
            TimeSpan delay = IsPostClaimCooldownActive(out TimeSpan cooldownRemaining)
                ? cooldownRemaining
                : TimeSpan.Zero;
            ScheduleDeferredReconcile(delay);
        }
    }

    private void ArmPostClaimCooldown()
    {
        TimeSpan cooldown = PostClaimCooldown;
        if (cooldown <= TimeSpan.Zero)
        {
            Volatile.Write(ref _postClaimCooldownUntilTimestamp, 0);
            return;
        }

        long deltaTicks = (long)Math.Ceiling(cooldown.TotalSeconds * Stopwatch.Frequency);
        long untilTs = Stopwatch.GetTimestamp() + Math.Max(1L, deltaTicks);
        Volatile.Write(ref _postClaimCooldownUntilTimestamp, untilTs);
    }

    private void ClearPostClaimCooldown()
    {
        Volatile.Write(ref _postClaimCooldownUntilTimestamp, 0);
    }

    private bool IsPostClaimCooldownActive(out TimeSpan remaining)
    {
        long untilTs = Volatile.Read(ref _postClaimCooldownUntilTimestamp);
        if (untilTs == 0)
        {
            remaining = TimeSpan.Zero;
            return false;
        }

        long nowTs = Stopwatch.GetTimestamp();
        if (nowTs >= untilTs)
        {
            remaining = TimeSpan.Zero;
            return false;
        }

        remaining = Stopwatch.GetElapsedTime(nowTs, untilTs);
        return remaining > TimeSpan.Zero;
    }

    private void ScheduleDeferredReconcileForPostClaim()
    {
        if (Volatile.Read(ref _disposed) != 0
            || IsSystemSuspended()
            || !_lastKnownEnabled)
        {
            return;
        }

        TimeSpan delay = IsPostClaimCooldownActive(out TimeSpan remaining)
            ? remaining
            : TimeSpan.Zero;
        ScheduleDeferredReconcile(delay);
    }

    private void ScheduleDeferredReconcile(TimeSpan delay, bool requireLastKnownEnabled = true)
    {
        if (Volatile.Read(ref _disposed) != 0
            || IsSystemSuspended()
            || (requireLastKnownEnabled && !_lastKnownEnabled))
        {
            return;
        }

        if (delay <= TimeSpan.Zero)
        {
            ScheduleBackgroundReconcile(requireLastKnownEnabled);
            return;
        }

        CancellationTokenSource? previousCts = null;
        CancellationToken deferredToken;
        CancellationToken poolToken;

        lock (_retryLock)
        {
            if (Volatile.Read(ref _disposed) != 0
                || _poolCts.IsCancellationRequested
                || IsSystemSuspended())
            {
                return;
            }

            poolToken = _poolCts.Token;
            previousCts = _deferredReconcileCts;
            var nextCts = CancellationTokenSource.CreateLinkedTokenSource(poolToken);
            _deferredReconcileCts = nextCts;
            deferredToken = nextCts.Token;
        }

        DisposeCancellationSourceBestEffort(previousCts);

        _ = Task.Run(
            async () =>
            {
                try
                {
                    await Task.Delay(delay, deferredToken).ConfigureAwait(false);
                    if (Volatile.Read(ref _disposed) != 0
                        || deferredToken.IsCancellationRequested
                        || IsSystemSuspended())
                    {
                        return;
                    }

                    await ReconcileAsync(poolToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // Expected when superseded by a newer reconcile, sleep, disable, or pool disposal.
                }
                catch (ObjectDisposedException)
                {
                    // Pool disposed concurrently.
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    LogReplenishFailed(_logger, ex);
                }
            },
            CancellationToken.None);
    }

    private void CancelPendingDeferredReconcile()
    {
        CancellationTokenSource? deferredCts;
        lock (_retryLock)
        {
            deferredCts = _deferredReconcileCts;
            _deferredReconcileCts = null;
        }

        DisposeCancellationSourceBestEffort(deferredCts);
    }

    private bool TryGetPoolToken(out CancellationToken poolToken)
    {
        lock (_retryLock)
        {
            if (Volatile.Read(ref _disposed) != 0 || _poolCts.IsCancellationRequested)
            {
                poolToken = default;
                return false;
            }

            poolToken = _poolCts.Token;
            return true;
        }
    }

    private void ScheduleSleepCancelForInFlightReplenish()
    {
        if (!TryGetPoolToken(out CancellationToken poolToken))
        {
            return;
        }

        _ = Task.Run(
            async () =>
            {
                try
                {
                    await _gate.WaitAsync(poolToken).ConfigureAwait(false);
                    try
                    {
                        if (Volatile.Read(ref _disposed) != 0 || !IsSystemSuspended())
                        {
                            return;
                        }

                        if (_inFlightReplenish is { Task: { IsCompleted: false } } inFlight && !inFlight.HasAdopter)
                        {
                            inFlight.MarkDeferredForSystemSleep();
                            LogStandbyDeferredForSleep(_logger, inFlight.TemplateId);
                            await CancelReplenishUnlockedAsync().ConfigureAwait(false);
                        }
                    }
                    finally
                    {
                        _gate.Release();
                    }
                }
                catch (OperationCanceledException)
                {
                    // Expected during pool shutdown.
                }
                catch (ObjectDisposedException)
                {
                    // Pool disposed concurrently.
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    LogReplenishFailed(_logger, ex);
                }
            },
            CancellationToken.None);
    }

    private static void DisposeCancellationSourceBestEffort(CancellationTokenSource? cts)
    {
        if (cts is null)
        {
            return;
        }

        try
        {
            cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Already disposed concurrently.
        }
        finally
        {
            cts.Dispose();
        }
    }

    private void ScheduleObserverBackgroundReconcile()
    {
        if (Volatile.Read(ref _disposed) != 0
            || IsSystemSuspended()
            || !_lastKnownEnabled
            || !TryGetPoolToken(out CancellationToken poolToken))
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _observerReconcileQueued, 1, 0) != 0)
        {
            return;
        }

        int released = 0;
        void ReleaseQueueFlag()
        {
            if (Interlocked.Exchange(ref released, 1) == 0)
            {
                Interlocked.Exchange(ref _observerReconcileQueued, 0);
            }
        }

        _ = Task.Run(
            async () =>
            {
                try
                {
                    if (Volatile.Read(ref _disposed) != 0 || IsSystemSuspended())
                    {
                        return;
                    }

                    await ReconcileCoreAsync(
                        fromAutomaticRetry: false,
                        poolToken,
                        onGateAcquired: ReleaseQueueFlag).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // Expected during pool shutdown or reconfiguration.
                }
                catch (ObjectDisposedException)
                {
                    // Pool disposed concurrently.
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    LogReplenishFailed(_logger, ex);
                }
                finally
                {
                    ReleaseQueueFlag();
                }
            },
            CancellationToken.None);
    }

    private void ScheduleBackgroundReconcile(bool requireLastKnownEnabled = true)
    {
        if (Volatile.Read(ref _disposed) != 0
            || IsSystemSuspended()
            || (requireLastKnownEnabled && !_lastKnownEnabled)
            || !TryGetPoolToken(out CancellationToken poolToken))
        {
            return;
        }

        _ = Task.Run(
            async () =>
            {
                try
                {
                    if (Volatile.Read(ref _disposed) != 0 || IsSystemSuspended())
                    {
                        return;
                    }

                    await ReconcileAsync(poolToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // Expected during pool shutdown or reconfiguration.
                }
                catch (ObjectDisposedException)
                {
                    // Pool disposed concurrently.
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    LogReplenishFailed(_logger, ex);
                }
            },
            CancellationToken.None);
    }

    private void ScheduleReplenishUnlocked(
        SoftwareTemplateRecord template,
        BaseImageRecord baseImage,
        NetworkIsolationMode networkMode,
        GpuMode gpuMode,
        string? gpuDriverCacheHash,
        int processorCount,
        int memoryLimitMb)
    {
        var replenishCts = CancellationTokenSource.CreateLinkedTokenSource(_poolCts.Token);
        long generation = Interlocked.Increment(ref _replenishGeneration);
        var inFlight = new InFlightReplenish(
            generation,
            template.Id,
            template.VhdxPath,
            networkMode,
            gpuMode,
            gpuDriverCacheHash,
            processorCount,
            memoryLimitMb,
            replenishCts);
        _inFlightReplenish = inFlight;
        Volatile.Write(ref _isPreparing, 1);
        Volatile.Write(ref _lastError, null);
        Volatile.Write(ref _lastFailedTemplateId, null);
        CancellationToken replenishToken = replenishCts.Token;

        inFlight.Task = Task.Run(
            () => ReplenishCoreAsync(inFlight, template, baseImage, networkMode, gpuMode, processorCount, memoryLimitMb, generation, replenishToken),
            CancellationToken.None);
    }

    private bool ShouldYieldToForegroundColdBoot(InFlightReplenish inFlight)
    {
        return Volatile.Read(ref _activeForegroundColdBoots) > 0 && !inFlight.HasAdopter;
    }

    private async Task ReplenishCoreAsync(
        InFlightReplenish inFlight,
        SoftwareTemplateRecord template,
        BaseImageRecord baseImage,
        NetworkIsolationMode networkMode,
        GpuMode gpuMode,
        int processorCount,
        int memoryLimitMb,
        long generation,
        CancellationToken cancellationToken)
    {
        Guid vmGuid = Guid.NewGuid();
        string computeSystemId = vmGuid.ToString("D");
        string ephemeralVhdxPath = Path.Combine(
            _configStore.EphemeralDirectory,
            $"standby-{vmGuid.ToString("N")}.vhdx");
        string vmgsPath = Path.Combine(
            _configStore.EphemeralDirectory,
            $"standby-{vmGuid.ToString("N")}.vmgs");

        HcnEndpointAllocation? endpoint = null;
        SafeHcsSystemHandle? systemHandle = null;
        Guid runtimeVmId = Guid.Empty;
        string? gpuDriverDiffVhdxPath = null;
        ActiveVmHandle? preparedHandle = null;
        bool committedToPool = false;
        bool yieldedToForeground = false;
        bool rescheduleForActiveUserSwitch = false;
        bool ownsCtsDisposal = false;
        Exception? replenishFailure = null;
        long standbyOpId = 0;
        string networkKey = ActivityLogStore.GetNetworkKey(networkMode);
        string localizedNetwork = SandvisorLocalizer.Get(networkKey);

        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (IsSystemSuspended() && !inFlight.HasAdopter)
            {
                inFlight.MarkDeferredForSystemSleep();
                return;
            }

            if (ShouldYieldToForegroundColdBoot(inFlight))
            {
                yieldedToForeground = true;
                return;
            }

            LogStandbyBootStarting(_logger, computeSystemId, template.Id, networkMode, gpuMode);
            standbyOpId = _activityLog?.StartOperation(
                ActivityCategory.Standby,
                SandvisorLocalizer.Format("Activity.StandbyPrebooting", template.Name),
                SandvisorLocalizer.Format("Activity.StandbyPrebootingDetail", localizedNetwork),
                template.Id,
                titleKey: "Activity.StandbyPrebooting",
                titleArgs: [template.Name],
                detailKey: "Activity.StandbyPrebootingDetail",
                detailArgs: [networkKey],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"vmId={computeSystemId}\ntemplateId={template.Id}\nmode=WarmStandby\nnetwork={networkMode}\ngpu={gpuMode}\ncpu={processorCount}\nmemoryMb={memoryLimitMb}")) ?? 0;

            bool hasGpuDriversReady = false;
            bool vpnTunnelPrewarmed = false;
            int initialMemoryMb = 0;
            HcsSystemProperties? properties = null;

            if (CustomReplenishBootAsync is { } customBoot)
            {
                if (ShouldYieldToForegroundColdBoot(inFlight))
                {
                    yieldedToForeground = true;
                    return;
                }

                preparedHandle = await customBoot(
                    new ReplenishBootContext(
                        template,
                        baseImage,
                        networkMode,
                        gpuMode,
                        processorCount,
                        memoryLimitMb,
                        generation),
                    cancellationToken).ConfigureAwait(false);
                computeSystemId = preparedHandle.ComputeSystemId;
                runtimeVmId = preparedHandle.RuntimeVmId;
                systemHandle = preparedHandle.SystemHandle;
                endpoint = preparedHandle.NetworkEndpoint;
                ephemeralVhdxPath = preparedHandle.EphemeralVhdxPath;
                vmgsPath = preparedHandle.VmgsPath;
                gpuDriverDiffVhdxPath = preparedHandle.GpuDriverDiffVhdxPath;
                hasGpuDriversReady = preparedHandle.HasGpuPv;
                vpnTunnelPrewarmed = preparedHandle.VpnTunnelPrewarmed;

                // Optional test seam for exercising Tier 3 standby session priming state transitions
                // (RAM gate, cross-user SID binding, tainted-VM discard, and adopter Dekker barrier) without Hyper-V.
                if (CustomStandbySessionPrimeAsync is { } customPrime
                    && string.IsNullOrWhiteSpace(preparedHandle.PrimedByUserSid))
                {
                    SandvisorStateDocument customState = await _configStore
                        .GetStateAsync(cancellationToken)
                        .ConfigureAwait(false);
                    string? customPrimeTargetSid = ResolveEffectivePrimeTargetUserSid(
                        ResolveStandbySettingsUserSid(customState));
                    ActiveVmHandle handleForPrime = preparedHandle;
                    StandbyPrimeOutcome customOutcome = await TryRunStandbySessionPrimeWithBarrierAsync(
                        inFlight,
                        targetUserSid: customPrimeTargetSid,
                        computeSystemId: computeSystemId,
                        templateId: template.Id,
                        executePrimeAsync: async (sid, ct) =>
                        {
                            bool primed = await customPrime(handleForPrime, sid, ct).ConfigureAwait(false);
                            return new StandalonePrimeResult(
                                Primed: primed,
                                PrimedByUserSid: primed ? sid : null,
                                ExposedToUser: true);
                        },
                        cancellationToken: cancellationToken).ConfigureAwait(false);
                    if (customOutcome.TaintedVm)
                    {
                        throw new InvalidOperationException(
                            $"Warm standby VM '{computeSystemId}' was discarded after a post-exposure session prime failure.");
                    }

                    if (!string.IsNullOrWhiteSpace(customOutcome.PrimedByUserSid))
                    {
                        preparedHandle.PrimedByUserSid = customOutcome.PrimedByUserSid;
                    }
                }
            }
            else
            {
                _configStore.EnsureDirectoryStructure();
                string seedDirectory = Path.Combine(_configStore.CacheDirectory, SeedDirectoryName);
                Directory.CreateDirectory(seedDirectory);

                _vhdxManager.CreateDifferencingVhdx(ephemeralVhdxPath, template.VhdxPath);
                HostEnvironmentService.TryGrantParentVhdxAndAncestorsAccess(_vhdxManager, template.VhdxPath, _logger);

                var networkConfig = new NetworkProfileConfig(networkMode);
                if (networkMode is not (NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel))
                {
                    endpoint = await _hcnNetworkManager
                        .CreateEndpointAsync($"standby-{vmGuid.ToString("N")[..8]}", networkConfig, cancellationToken)
                        .ConfigureAwait(false);
                }

                // Attach a lightweight read-only seed share on Plan 9 port 50001 so HCS initializes
                // the Plan 9 device at boot and accepts runtime AddPlan9ShareRuntimeAsync upon claim.
                var seedShare = new HcsPlan9Share(
                    Name: SeedShareName,
                    AccessName: SeedShareAccessName,
                    Path: seedDirectory,
                    Port: SandvisorConstants.Plan9Port,
                    Flags: (int)(HcsPlan9ShareFlags.ReadOnly | HcsPlan9ShareFlags.AllowSubPaths));

                IReadOnlyList<HostGpuDeviceInfo>? hostGpus = gpuMode != GpuMode.Disabled
                    ? GpuDiscovery.EnumeratePartitionableGpus()
                    : null;
                var requestedGpu = new GpuSettings(gpuMode);
                (GpuSettings effectiveGpu, IReadOnlyList<HostGpuDeviceInfo>? effectiveHostGpus, bool gpuRequested) =
                    SandboxRuntimeCoordinator.ResolveEffectiveGpuSettings(requestedGpu, hostGpus);

                GpuDriverCacheArtifact? gpuDriverCache = null;
                if (gpuRequested && effectiveHostGpus is { Count: > 0 })
                {
                    try
                    {
                        gpuDriverCache = await _gpuDriverCacheManager
                            .EnsureDriverCacheVhdxAsync(effectiveHostGpus, cancellationToken)
                            .ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogStandbyDriverStorePrepFailed(_logger, computeSystemId, "cache-build", ex.Message);
                        throw;
                    }
                }

                hasGpuDriversReady = gpuDriverCache is not null;
                if (gpuDriverCache is not null)
                {
                    gpuDriverDiffVhdxPath = _gpuDriverCacheManager.CreateSessionAttachmentVhdx(
                        gpuDriverCache.VhdxPath,
                        _configStore.EphemeralDirectory,
                        vmGuid);
                    HostEnvironmentService.TryGrantParentVhdxAndAncestorsAccess(_vhdxManager, gpuDriverCache.VhdxPath, _logger);
                }

                if (gpuMode != GpuMode.Disabled && !hasGpuDriversReady)
                {
                    if (gpuRequested)
                    {
                        throw new InvalidOperationException(
                            $"Warm standby VM '{computeSystemId}' could not build GPU driver cache for host GPU.");
                    }

                    effectiveGpu = new GpuSettings(GpuMode.Disabled);
                    effectiveHostGpus = null;
                    LogStandbyGpuDegraded(_logger, computeSystemId, gpuMode);
                }

                if (ShouldYieldToForegroundColdBoot(inFlight))
                {
                    yieldedToForeground = true;
                    return;
                }

                SandboxProfile standbyProfile = BuildStandbyProfile(
                    template.Id,
                    ephemeralVhdxPath,
                    networkConfig,
                    processorCount,
                    memoryLimitMb,
                    effectiveGpu.Mode) with
                {
                    Gpu = effectiveGpu,
                };

                // Option C: Attach a per-VM read-only differencing VHDX (backed by cache\gpu-drivers-<hash>.vhdx)
                // on SCSI LUN 1 at boot and run PrepareGpuDrivers before PauseVmAsync, while deferring
                // UpdateGpuRuntimeAsync until claim so the paused standby VM holds 0 VRAM and 0 host vGPU partitions.
                systemHandle = await _hcsComputeManager.CreateAndStartVmAsync(
                    computeSystemId: computeSystemId,
                    profile: standbyProfile,
                    vhdxPath: ephemeralVhdxPath,
                    vmgsPath: vmgsPath,
                    guestOwnerSid: null,
                    endpointId: endpoint?.EndpointId,
                    plan9Shares: [seedShare],
                    gpuDriverCacheVhdxPath: gpuDriverDiffVhdxPath,
                    restoreSaveStatePath: null,
                    templateSystemId: null,
                    cancellationToken: cancellationToken).ConfigureAwait(false);

                properties = await _hcsComputeManager
                    .QueryPropertiesAsync(systemHandle, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);

                runtimeVmId = properties.RuntimeId != Guid.Empty ? properties.RuntimeId : vmGuid;
                byte[]? standbySessionKey = null;

                using var exitMonitorCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                Task<string?> vmExitTask = _hcsComputeManager.WaitForExitAsync(
                    systemHandle,
                    computeSystemId: null,
                    cancellationToken: exitMonitorCts.Token);

                bool guestReady;
                try
                {
                    guestReady = await _guestControlClient
                        .WaitForGuestAgentReadyAsync(runtimeVmId, s_guestReadyTimeout, vmExitTask, cancellationToken)
                        .ConfigureAwait(false);
                }
                finally
                {
                    await exitMonitorCts.CancelAsync().ConfigureAwait(false);
                    try
                    {
                        _ = await vmExitTask.ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        // Expected when canceling the exit monitor after GuestAgent readiness completes.
                    }
                    catch (HcsOperationException)
                    {
                        // Standby VM may have already exited.
                    }
                }

                cancellationToken.ThrowIfCancellationRequested();
                if (!guestReady)
                {
                    throw new InvalidOperationException(
                        $"Warm standby VM '{computeSystemId}' failed to reach SandvisorGuestAgent readiness before exit or timeout.");
                }

                // Bootstrap K_vm before guest hot-upgrade so newer GuestAgents enforcing a strict
                // pre-bootstrap allowlist authenticate ReceiveFile/UpgradeAgent; legacy pre-bootstrap
                // GuestAgents return null here and get bootstrapped right after upgrading below.
                standbySessionKey = await _guestControlClient
                    .TryBootstrapSessionKeyAsync(runtimeVmId, cancellationToken)
                    .ConfigureAwait(false);

                // Silently bring older template GuestAgents up to the expected version in the background before pausing standby.
                GuestAgentUpgradeResult upgradeResult = await _guestControlClient
                    .TryEnsureGuestAgentUpToDateAsync(
                        runtimeVmId,
                        template,
                        baseImage,
                        _activityLog,
                        template.Id,
                        _logger,
                        ownerSid: null,
                        cancellationToken: cancellationToken)
                    .ConfigureAwait(false);

                string? guestAgentInstanceId = upgradeResult.AgentInstanceId;
                string? guestUserProfilePath = upgradeResult.GuestUserProfilePath;
                bool guestAgentUpToDate = upgradeResult.UpToDate;
                if (!guestAgentUpToDate)
                {
                    GuestAgentIdentity fallbackIdentity = await _guestControlClient
                        .PingIdentityAsync(runtimeVmId, cancellationToken)
                        .ConfigureAwait(false);

                    if (!fallbackIdentity.Ready)
                    {
                        throw new InvalidOperationException(
                            $"Warm standby VM '{computeSystemId}' lost SandvisorGuestAgent responsiveness after upgrade attempt.");
                    }

                    guestAgentInstanceId = fallbackIdentity.AgentInstanceId ?? guestAgentInstanceId;
                    guestUserProfilePath = !string.IsNullOrWhiteSpace(fallbackIdentity.GuestUserProfilePath)
                        ? fallbackIdentity.GuestUserProfilePath
                        : guestUserProfilePath;
                    guestAgentUpToDate = await _guestControlClient
                        .IsIdentityUpToDateAsync(fallbackIdentity, cancellationToken)
                        .ConfigureAwait(false);
                }

                // If the pre-upgrade GuestAgent predated K_vm bootstrap, bootstrap now that the
                // updated agent is running so subsequent Control/VPN/RDP channels authenticate mutually.
                standbySessionKey ??= await _guestControlClient
                    .TryBootstrapSessionKeyAsync(runtimeVmId, cancellationToken)
                    .ConfigureAwait(false);

                // Prepare native kernel NTFS HostDriverStore + CopyToVm files before pausing standby.
                // Actual GPU-PV attachment (UpdateGpuRuntimeAsync) runs after ResumeVmAsync upon claim.
                if (hasGpuDriversReady && gpuDriverCache is not null)
                {
                    if (!guestAgentUpToDate)
                    {
                        LogStandbyDriverStorePrepFailed(
                            _logger,
                            computeSystemId,
                            gpuDriverCache.Hash,
                            "GuestAgent did not upgrade to a version supporting PrepareGpuDrivers.");
                        throw new InvalidOperationException(
                            $"Warm standby VM '{computeSystemId}' cannot prepare GPU drivers because GuestAgent is outdated.");
                    }

                    GuestControlResponse prepResp = await _guestControlClient
                        .PrepareGpuDriversAsync(runtimeVmId, gpuDriverCache.Hash, cancellationToken)
                        .ConfigureAwait(false);

                    if (!prepResp.Success)
                    {
                        string reason = prepResp.ErrorMessage ?? "Unknown GuestAgent error.";
                        LogStandbyDriverStorePrepFailed(_logger, computeSystemId, gpuDriverCache.Hash, reason);
                        throw new InvalidOperationException(
                            $"Warm standby VM '{computeSystemId}' failed PrepareGpuDrivers: {reason}");
                    }
                }

                // Configure GuestAgent telemetry, debug logging, and clipboard policy aligned to the
                // active user's effective DefaultClipboardMode BEFORE optional Tier 3 RAIL priming
                // so rdpclip.exe starts with the right SCClipLevel policy and default claims skip RPC.
                SandvisorStateDocument currentState = await _configStore
                    .GetStateAsync(cancellationToken)
                    .ConfigureAwait(false);
                string? settingsUserSid = ResolveStandbySettingsUserSid(currentState);
                SandvisorGlobalSettings currentSettings = currentState.GetEffectiveSettingsForUser(settingsUserSid);
                _ = await _guestControlClient.ConfigureTelemetryAsync(
                    runtimeVmId,
                    telemetryEnabled: currentSettings.EnableBehaviorMonitoring,
                    trackInteractiveShellChildren: false,
                    watchLaunchPaths: null,
                    debugLoggingEnabled: DiagnosticLogPaths.IsDebugLogLevel(currentSettings.LogLevel),
                    cancellationToken: cancellationToken).ConfigureAwait(false);

                bool standbyClipboardRestricted = currentSettings.DefaultClipboardMode == ClipboardMode.HostToGuestOnly;
                bool clipboardConfigured = await _guestControlClient
                    .ConfigureClipboardPolicyAsync(
                        runtimeVmId,
                        restrictGuestToHostClipboard: standbyClipboardRestricted,
                        cancellationToken)
                    .ConfigureAwait(false);
                bool? configuredClipboardRestricted = clipboardConfigured ? standbyClipboardRestricted : null;

                // Pre-warm guest Wintun adapter, routes, and DNS for VpnTunnel standby VMs before pausing.
                // No HostVpnTunnelBridge is started during standby, keeping the guest 100% kill-switched
                // while eliminating Wintun driver/netsh startup latency on claim.
                if (networkMode == NetworkIsolationMode.VpnTunnel)
                {
                    try
                    {
                        await _guestControlClient
                            .EnsureVpnRuntimeDeployedAsync(runtimeVmId, template, baseImage, cancellationToken)
                            .ConfigureAwait(false);

                        vpnTunnelPrewarmed = await _guestControlClient
                            .ConfigureVpnTunnelAsync(
                                runtimeVmId,
                                enabled: true,
                                SandvisorConstants.GuestVpnMtu,
                                template,
                                baseImage,
                                cancellationToken)
                            .ConfigureAwait(false);

                        if (vpnTunnelPrewarmed)
                        {
                            LogStandbyVpnPrewarmed(_logger, computeSystemId, template.Id);
                        }
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogStandbyVpnPrewarmFailed(_logger, computeSystemId, template.Id, ex);
                        vpnTunnelPrewarmed = false;
                    }
                }

                string guestUsername = GuestEnvironmentLayout.ResolveGuestUsername(template, baseImage);
                string protectedPassword = GuestEnvironmentLayout.ResolveProtectedPasswordBase64(template, baseImage);
                string? primedByUserSid = null;

                // Tier 2.3: Wait for guest TermService TCP 3389 listener readiness (bailing immediately
                // if an adopter attaches or an older GuestAgent does not support RdpListenerReady).
                bool rdpListenerReady = await _guestControlClient.WaitForRdpListenerReadyAsync(
                    runtimeVmId,
                    s_standbyRdpReadyTimeout,
                    shouldAbort: () => inFlight.HasAdopter,
                    cancellationToken).ConfigureAwait(false);

                // Tier 3: Pre-warm a headless WTSDisconnected RAIL Session 1 inside the standby VM on
                // >= 12 GiB hosts when an authenticated Sandvisor desktop user is active, so claiming
                // the standby reconnects to a live rdpinit.exe session in ~2s instead of 9-11s.
                // Re-resolve the active desktop user right before priming (after VPN pre-warm & RDP wait)
                // so a Fast User Switch mid-boot never primes the previous user's session.
                GuestSessionPrimer? primer = Volatile.Read(ref _sessionPrimer);
                if (standbySessionKey is not null && rdpListenerReady && primer is not null)
                {
                    SandvisorStateDocument prePrimeState = await _configStore
                        .GetStateAsync(cancellationToken)
                        .ConfigureAwait(false);
                    string? freshPrimeUserSid = ResolveEffectivePrimeTargetUserSid(
                        ResolveStandbySettingsUserSid(prePrimeState));
                    StandbyPrimeOutcome primeOutcome = await TryRunStandbySessionPrimeWithBarrierAsync(
                        inFlight,
                        targetUserSid: freshPrimeUserSid,
                        computeSystemId: computeSystemId,
                        templateId: template.Id,
                        executePrimeAsync: async (sid, ct) =>
                        {
                            StandalonePrimeResult primeResult = await primer.TryPrimeStandaloneVmAsync(
                                sandboxId: $"standby-{template.Id}",
                                runtimeVmId: runtimeVmId,
                                guestControl: _guestControlClient,
                                sessionKey: standbySessionKey,
                                guestUsername: guestUsername,
                                protectedPasswordBase64: protectedPassword,
                                targetCaller: null,
                                allowedUserSids: [sid],
                                useRailMode: true,
                                postLoginSettleMs: StandbySessionPrimePostLoginSettleMs,
                                timeoutMs: StandbySessionPrimeTimeoutMs,
                                cancellationToken: ct).ConfigureAwait(false);

                            if (primeResult.Primed && !string.IsNullOrWhiteSpace(primeResult.PrimedByUserSid))
                            {
                                LogStandbySessionPrimed(_logger, computeSystemId, template.Id);
                            }

                            return primeResult;
                        },
                        cancellationToken: cancellationToken).ConfigureAwait(false);

                    if (primeOutcome.TaintedVm)
                    {
                        throw new InvalidOperationException(
                            $"Warm standby VM '{computeSystemId}' was discarded after a post-exposure session prime failure.");
                    }

                    primedByUserSid = primeOutcome.PrimedByUserSid;
                }

                // Tier 2.3 fallback: when Tier 3 priming did not run, allow Windows boot services
                // (TermService, AppReadiness, UserMgrSvc) 2.5s to finish settling before PauseVm.
                // When Tier 3 priming succeeded, ALWAYS allow a short non-abortable 250ms settle floor
                // so rdpinit.exe finishes processing WTS_SESSION_REMOTE_DISCONNECT even if an adopter
                // attaches immediately, then settle the remainder up to 1.0s before PauseVm.
                if (primedByUserSid is not null)
                {
                    await WaitPostPrimeDisconnectSettleAsync(
                        inFlight,
                        s_standbyPostPrimeAdopterSettleFloor,
                        s_standbyPostPrimeDisconnectSettleDelay,
                        cancellationToken).ConfigureAwait(false);
                }
                else if (!inFlight.HasAdopter)
                {
                    await WaitStandbyBootSettleAsync(inFlight, s_standbyBootSettleDelay, cancellationToken).ConfigureAwait(false);
                }

                preparedHandle = new ActiveVmHandle(
                    computeSystemId: computeSystemId,
                    runtimeVmId: runtimeVmId,
                    systemHandle: systemHandle,
                    templateId: template.Id,
                    templateName: template.Name,
                    baseImageId: baseImage.Id,
                    guestUsername: guestUsername,
                    protectedPasswordBase64: protectedPassword,
                    ephemeralVhdxPath: ephemeralVhdxPath,
                    vmgsPath: vmgsPath,
                    networkEndpoint: endpoint,
                    networkMode: networkMode,
                    seedPlan9Share: seedShare,
                    bootedAtUtc: DateTimeOffset.UtcNow,
                    guestAgentReady: true,
                    templateVhdxPath: template.VhdxPath,
                    gpuMode: gpuMode,
                    hasGpuPv: hasGpuDriversReady,
                    processorCount: standbyProfile.Resources.ProcessorCount,
                    memoryLimitMb: standbyProfile.Resources.MemoryLimitMb,
                    vpnTunnelPrewarmed: vpnTunnelPrewarmed,
                    gpuDriverCacheHash: hasGpuDriversReady ? gpuDriverCache?.Hash : null,
                    gpuDriverDiffVhdxPath: hasGpuDriversReady ? gpuDriverDiffVhdxPath : null,
                    targetHostGpus: hasGpuDriversReady ? effectiveHostGpus : null,
                    guestSessionKey: standbySessionKey,
                    guestAgentInstanceId: guestAgentInstanceId,
                    guestAgentUpToDate: guestAgentUpToDate,
                    configuredClipboardRestricted: configuredClipboardRestricted,
                    guestUserProfilePath: guestUserProfilePath,
                    primedByUserSid: primedByUserSid);
            }

            // If a matching foreground launch adopted this in-flight boot, hand off directly
            // BEFORE pausing so we avoid an unnecessary PauseVmAsync -> ResumeVmAsync round-trip.
            if (inFlight.HasAdopter)
            {
                (bool handedOffDirect, bool claimedCtsOwnership) = await TryHandoffToAdopterAsync(
                    inFlight,
                    preparedHandle,
                    isPaused: false,
                    generation,
                    vmGuid,
                    cancellationToken).ConfigureAwait(false);
                if (claimedCtsOwnership)
                {
                    ownsCtsDisposal = true;
                }

                if (handedOffDirect)
                {
                    committedToPool = true;
                    CompleteStandbyOperationSuccess(
                        standbyOpId,
                        template,
                        computeSystemId,
                        runtimeVmId,
                        networkMode,
                        networkKey,
                        localizedNetwork,
                        vpnTunnelPrewarmed,
                        gpuMode,
                        hasGpuDriversReady,
                        initialMemoryMb,
                        ephemeralVhdxPath);
                    return;
                }
            }

            // Pause immediately once GuestAgent is ready so the idle standby VM consumes 0% CPU,
            // 0 network, and 0 background disk growth while waiting to be claimed.
            if (CustomPauseVmAsync is { } customPause)
            {
                await customPause(preparedHandle, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                await _hcsComputeManager
                    .PauseVmAsync(systemHandle!, suspensionLevel: "Suspend", reason: null, cancellationToken)
                    .ConfigureAwait(false);

                int? postPauseMemoryMb = await TryQueryLiveMemoryMbAsync(systemHandle!, cancellationToken)
                    .ConfigureAwait(false);
                initialMemoryMb = postPauseMemoryMb ?? ExtractMemoryMb(properties?.Memory);
            }

            bool handedOffAfterPause = false;
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (Volatile.Read(ref _disposed) != 0
                    || cancellationToken.IsCancellationRequested
                    || Volatile.Read(ref _replenishGeneration) != generation
                    || !_lastKnownEnabled
                    || !_lastKnownTargetEligible
                    || _standby is not null)
                {
                    return;
                }

                // Release the pre-warm client key atomically under _gate BEFORE exposing _standby
                // or handing off to an adopter, so RegisterVmSessionKey can never race with finally cleanup.
                UnregisterPrewarmSessionKeys(runtimeVmId, vmGuid);

                // Re-check adopter in case a matching foreground launch attached during PauseVmAsync.
                (bool handedOff, bool claimedCtsOwnershipAfterPause) = TryHandoffToAdopterUnlocked(
                    inFlight,
                    preparedHandle,
                    isPaused: true);
                if (claimedCtsOwnershipAfterPause)
                {
                    ownsCtsDisposal = true;
                }

                if (handedOff)
                {
                    committedToPool = true;
                    handedOffAfterPause = true;
                }
                else
                {
                    // Close the in-flight adopter slot before parking in _standby so no late adopter can attach.
                    inFlight.CloseAndTakeAdopter()?.Completion.TrySetResult(null);

                    // Guard against Fast User Switching mid-prime or after a previous-user adopter detached:
                    // never park a VM primed for a different user when _reconciledSettingsUserSid already
                    // advanced to the new active desktop user (which would otherwise leave an unclaimable standby).
                    string? latestReconciledUserSid = Volatile.Read(ref _reconciledSettingsUserSid);
                    if (!string.IsNullOrWhiteSpace(preparedHandle.PrimedByUserSid)
                        && !string.IsNullOrWhiteSpace(latestReconciledUserSid)
                        && !string.Equals(
                            preparedHandle.PrimedByUserSid,
                            latestReconciledUserSid,
                            StringComparison.OrdinalIgnoreCase))
                    {
                        rescheduleForActiveUserSwitch = true;
                        return;
                    }

                    var monitorCts = CancellationTokenSource.CreateLinkedTokenSource(_poolCts.Token);
                    var entry = new StandbyEntry(preparedHandle, monitorCts);
                    _standby = entry;
                    if (ReferenceEquals(Interlocked.CompareExchange(ref _inFlightReplenish, null, inFlight), inFlight))
                    {
                        ownsCtsDisposal = true;
                    }

                    Volatile.Write(ref _isPreparing, 0);
                    Volatile.Write(ref _lastError, null);
                    Volatile.Write(ref _lastFailedTemplateId, null);
                    Interlocked.Exchange(ref _consecutiveFailures, 0);
                    Volatile.Write(ref _estimatedMemoryMb, initialMemoryMb);
                    Volatile.Write(ref _lastMemoryQueryTimestamp, Stopwatch.GetTimestamp());
                    if (CustomReplenishBootAsync is null)
                    {
                        entry.MonitorTask = Task.Run(() => MonitorStandbyEntryAsync(entry), CancellationToken.None);
                    }

                    committedToPool = true;
                }
            }
            finally
            {
                _gate.Release();
            }

            if (!handedOffAfterPause)
            {
                LogStandbyReady(_logger, computeSystemId, template.Id, initialMemoryMb, guestAgentReady: true);
            }

            CompleteStandbyOperationSuccess(
                standbyOpId,
                template,
                computeSystemId,
                runtimeVmId,
                networkMode,
                networkKey,
                localizedNetwork,
                vpnTunnelPrewarmed,
                gpuMode,
                hasGpuDriversReady,
                initialMemoryMb,
                ephemeralVhdxPath);
        }
        catch (OperationCanceledException)
        {
            if (standbyOpId != 0)
            {
                string cancelStatus = inFlight.IsDeferredForSystemSleep
                    ? "DeferredForSystemSleep"
                    : "Canceled";
                _activityLog?.CompleteOperation(
                    standbyOpId,
                    ActivitySeverity.Info,
                    SandvisorLocalizer.Format("Activity.StandbyCanceled", template.Name),
                    titleKey: "Activity.StandbyCanceled",
                    titleArgs: [template.Name],
                    diagnosticTrace: string.Create(
                        CultureInfo.InvariantCulture,
                        $"vmId={computeSystemId}\ntemplateId={template.Id}\nmode=WarmStandby\nnetwork={networkMode}\nstatus={cancelStatus}"));
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            replenishFailure = ex;
            LogReplenishFailed(_logger, ex);
            _activityLog?.CompleteOperation(
                standbyOpId,
                ActivitySeverity.Warning,
                SandvisorLocalizer.Format("Activity.StandbyFailed", template.Name),
                ex.Message,
                titleKey: "Activity.StandbyFailed",
                titleArgs: [template.Name],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"vmId={computeSystemId}\ntemplateId={template.Id}\nmode=WarmStandby\nnetwork={networkMode}\nerror={ex.GetType().Name}: {ex.Message}"));
        }
        finally
        {
            // Atomically seal the adopter slot before teardown so no late caller can attach and hang.
            inFlight.CloseAndTakeAdopter()?.Completion.TrySetResult(null);

            if ((yieldedToForeground || rescheduleForActiveUserSwitch) && standbyOpId != 0)
            {
                string cancelStatus = yieldedToForeground
                    ? "DeferredToForegroundColdBoot"
                    : "ActiveUserSwitched";
                _activityLog?.CompleteOperation(
                    standbyOpId,
                    ActivitySeverity.Info,
                    SandvisorLocalizer.Format("Activity.StandbyCanceled", template.Name),
                    titleKey: "Activity.StandbyCanceled",
                    titleArgs: [template.Name],
                    diagnosticTrace: string.Create(
                        CultureInfo.InvariantCulture,
                        $"vmId={computeSystemId}\ntemplateId={template.Id}\nmode=WarmStandby\nnetwork={networkMode}\nstatus={cancelStatus}"));
            }

            // Complete VM/endpoint/VHDX teardown BEFORE clearing _isPreparing or arming bounded retry,
            // so retries and sandbox-exit recovery never collide with an in-progress teardown task.
            if (!committedToPool)
            {
                UnregisterPrewarmSessionKeys(runtimeVmId, vmGuid);

                if (preparedHandle is not null && CustomTeardownVmAsync is { } customTeardown)
                {
                    await customTeardown(preparedHandle).ConfigureAwait(false);
                }
                else
                {
                    await TeardownVmResourcesAsync(
                        systemHandle,
                        computeSystemId,
                        endpoint,
                        ephemeralVhdxPath,
                        vmgsPath,
                        gpuDriverDiffVhdxPath).ConfigureAwait(false);
                }
            }

            // Committed paths already updated _isPreparing, _inFlightReplenish, and error state atomically
            // under _gate; only uncommitted exits update generation state here, and clear _inFlightReplenish
            // AFTER all state writes finish so ReconcileCoreAsync cannot spawn gen (N+1) mid-update.
            if (!committedToPool && Volatile.Read(ref _replenishGeneration) == generation)
            {
                if (replenishFailure is not null)
                {
                    Volatile.Write(ref _lastFailedTemplateId, template.Id);
                    Volatile.Write(ref _lastError, FormatConciseStandbyError(replenishFailure));
                    int failureCount = Interlocked.Increment(ref _consecutiveFailures);
                    Interlocked.Exchange(ref _isPreparing, 0);
                    if (ReferenceEquals(Interlocked.CompareExchange(ref _inFlightReplenish, null, inFlight), inFlight))
                    {
                        ownsCtsDisposal = true;
                    }

                    ScheduleBoundedRetryIfEligible(generation, failureCount);
                }
                else
                {
                    // Full memory fence (StoreLoad) required for Dekker handoff with EndForegroundColdBoot.
                    Interlocked.Exchange(ref _isPreparing, 0);
                    if (ReferenceEquals(Interlocked.CompareExchange(ref _inFlightReplenish, null, inFlight), inFlight))
                    {
                        ownsCtsDisposal = true;
                    }

                    // If this replenish yielded while a foreground cold boot was active, and that cold boot
                    // already completed while we were tearing down (_isPreparing was still 1 so EndForegroundColdBoot
                    // did not schedule reconcile), re-arm replenishment now so the pool never wedges empty.
                    if (yieldedToForeground
                        && Volatile.Read(ref _activeForegroundColdBoots) == 0
                        && Volatile.Read(ref _standby) is null)
                    {
                        ScheduleDeferredReconcileForPostClaim();
                    }
                    else if (inFlight.IsDeferredForSystemSleep
                        && !IsSystemSuspended()
                        && Volatile.Read(ref _standby) is null)
                    {
                        // Dekker handoff: if this replenish self-deferred during a brief sleep flap that
                        // already resumed before _inFlightReplenish cleared, re-arm reconciliation now so
                        // the pool never wedges empty while awake.
                        ScheduleDeferredReconcile(PostResumeReconcileDelay, requireLastKnownEnabled: false);
                    }
                    else if (rescheduleForActiveUserSwitch
                        && !IsSystemSuspended()
                        && Volatile.Read(ref _standby) is null)
                    {
                        // Re-arm replenishment for the newly active desktop user after tearing down
                        // the previous user's primed VM cleanly.
                        ScheduleBackgroundReconcile();
                    }
                }
            }
            else if (ReferenceEquals(Interlocked.CompareExchange(ref _inFlightReplenish, null, inFlight), inFlight))
            {
                ownsCtsDisposal = true;
            }

            if (ownsCtsDisposal)
            {
                inFlight.Cts.Dispose();
            }
        }
    }

    private async Task<(bool HandedOff, bool ClaimedCtsOwnership)> TryHandoffToAdopterAsync(
        InFlightReplenish inFlight,
        ActiveVmHandle preparedHandle,
        bool isPaused,
        long generation,
        Guid vmGuid,
        CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref _disposed) != 0
                || cancellationToken.IsCancellationRequested
                || Volatile.Read(ref _replenishGeneration) != generation
                || !_lastKnownEnabled
                || !_lastKnownTargetEligible
                || _standby is not null)
            {
                return (false, false);
            }

            AdoptionRequest? peeked = inFlight.PeekAdopter();
            if (peeked is null)
            {
                return (false, false);
            }

            bool compatible = IsStandbyConfigurationMatch(
                preparedHandle,
                peeked.TemplateId,
                peeked.NetworkMode,
                peeked.GpuMode,
                peeked.ProcessorCount,
                peeked.MemoryLimitMb,
                peeked.ExpectedGpuDriverCacheHash,
                peeked.CallerSid);

            if (!compatible)
            {
                // Wake the mismatched adopter immediately (e.g., GPU degraded mid-boot) so it falls back to cold boot,
                // while allowing this replenish to continue pausing and parking into _standby if still eligible.
                if (inFlight.TryDetachAdopter(peeked))
                {
                    peeked.Completion.TrySetResult(null);
                }

                return (false, false);
            }

            UnregisterPrewarmSessionKeys(preparedHandle.RuntimeVmId, vmGuid);
            return TryHandoffToAdopterUnlocked(inFlight, preparedHandle, isPaused);
        }
        finally
        {
            _gate.Release();
        }
    }

    private (bool HandedOff, bool ClaimedCtsOwnership) TryHandoffToAdopterUnlocked(
        InFlightReplenish inFlight,
        ActiveVmHandle preparedHandle,
        bool isPaused)
    {
        AdoptionRequest? peeked = inFlight.PeekAdopter();
        if (peeked is null)
        {
            return (false, false);
        }

        bool compatible = IsStandbyConfigurationMatch(
            preparedHandle,
            peeked.TemplateId,
            peeked.NetworkMode,
            peeked.GpuMode,
            peeked.ProcessorCount,
            peeked.MemoryLimitMb,
            peeked.ExpectedGpuDriverCacheHash,
            peeked.CallerSid);

        if (!compatible)
        {
            if (inFlight.TryDetachAdopter(peeked))
            {
                peeked.Completion.TrySetResult(null);
            }

            return (false, false);
        }

        AdoptionRequest? adopter = inFlight.CloseAndTakeAdopter();
        if (adopter is null)
        {
            return (false, false);
        }

        bool claimedCtsOwnership = ReferenceEquals(
            Interlocked.CompareExchange(ref _inFlightReplenish, null, inFlight),
            inFlight);
        Volatile.Write(ref _isPreparing, 0);
        Volatile.Write(ref _lastError, null);
        Volatile.Write(ref _lastFailedTemplateId, null);
        Interlocked.Exchange(ref _consecutiveFailures, 0);
        ArmPostClaimCooldown();
        adopter.Completion.TrySetResult(new AdoptedVmHandoff(preparedHandle, isPaused));
        return (true, claimedCtsOwnership);
    }

    private string? ResolveStandbySettingsUserSid(
        SandvisorStateDocument? state,
        string? additionalCandidateSid = null)
    {
        if (ActiveSettingsUserSidOverride is { } overrideResolver)
        {
            string? overridden = overrideResolver();
            return !string.IsNullOrWhiteSpace(overridden) && !ProcessTokenHelper.IsSystemAccountSid(overridden)
                ? overridden.Trim()
                : null;
        }

        GuestSessionPrimer? primer = Volatile.Read(ref _sessionPrimer);
        if (primer is null)
        {
            return null;
        }

        var candidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string sid in _observedInteractiveUserSids.Keys)
        {
            if (!ProcessTokenHelper.IsSystemAccountSid(sid))
            {
                candidates.Add(sid);
            }
        }

        if (state?.UserSettings is { Count: > 0 } userSettings)
        {
            foreach (string sid in userSettings.Keys)
            {
                if (!string.IsNullOrWhiteSpace(sid) && !ProcessTokenHelper.IsSystemAccountSid(sid))
                {
                    candidates.Add(sid.Trim());
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(additionalCandidateSid)
            && !ProcessTokenHelper.IsSystemAccountSid(additionalCandidateSid))
        {
            candidates.Add(additionalCandidateSid.Trim());
        }

        return candidates.Count > 0
            ? primer.TryResolveActiveAllowedUserSid(candidates)
            : null;
    }

    private string? ResolveActiveUserSidForObservation(string? reconciledSid)
    {
        if (ActiveSettingsUserSidOverride is { } overrideResolver)
        {
            string? overridden = overrideResolver();
            return !string.IsNullOrWhiteSpace(overridden) && !ProcessTokenHelper.IsSystemAccountSid(overridden)
                ? overridden.Trim()
                : null;
        }

        GuestSessionPrimer? primer = Volatile.Read(ref _sessionPrimer);
        if (primer is null)
        {
            return null;
        }

        var candidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string sid in _observedInteractiveUserSids.Keys)
        {
            if (!ProcessTokenHelper.IsSystemAccountSid(sid))
            {
                candidates.Add(sid);
            }
        }

        if (!string.IsNullOrWhiteSpace(reconciledSid) && !ProcessTokenHelper.IsSystemAccountSid(reconciledSid))
        {
            candidates.Add(reconciledSid.Trim());
        }

        return candidates.Count > 0
            ? primer.TryResolveActiveAllowedUserSid(candidates)
            : null;
    }

    private string? ResolveEffectivePrimeTargetUserSid(string? resolvedSettingsUserSid)
    {
        if (!string.IsNullOrWhiteSpace(resolvedSettingsUserSid))
        {
            return _observedInteractiveUserSids.ContainsKey(resolvedSettingsUserSid)
                ? resolvedSettingsUserSid
                : null;
        }

        if (ActiveSettingsUserSidOverride is not null || Volatile.Read(ref _sessionPrimer) is not null)
        {
            return null;
        }

        return ResolveStandbyPrimeTargetUserSid();
    }

    private string? ResolveStandbyPrimeTargetUserSid()
    {
        if (_observedInteractiveUserSids.IsEmpty)
        {
            return null;
        }

        GuestSessionPrimer? primer = Volatile.Read(ref _sessionPrimer);
        if (primer is not null)
        {
            string[] observedSids = [.. _observedInteractiveUserSids.Keys];
            return primer.TryResolveActiveAllowedUserSid(observedSids);
        }

        if (CustomStandbySessionPrimeAsync is not null)
        {
            foreach (string sid in _observedInteractiveUserSids.Keys)
            {
                return sid;
            }
        }

        return null;
    }

    private async Task<StandbyPrimeOutcome> TryRunStandbySessionPrimeWithBarrierAsync(
        InFlightReplenish inFlight,
        string? targetUserSid,
        string computeSystemId,
        string templateId,
        Func<string, CancellationToken, Task<StandalonePrimeResult>> executePrimeAsync,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(targetUserSid)
            || !IsEligibleForStandbySessionPrime()
            || inFlight.HasAdopter
            || IsSystemSuspended())
        {
            return default;
        }

        string trimmedSid = targetUserSid.Trim();
        inFlight.PrimingUserSid = trimmedSid;
        Interlocked.MemoryBarrier();
        if (inFlight.HasAdopter)
        {
            inFlight.PrimingUserSid = null;
            return default;
        }

        try
        {
            StandalonePrimeResult primeResult = await executePrimeAsync(trimmedSid, cancellationToken).ConfigureAwait(false);
            if (primeResult.Primed && !string.IsNullOrWhiteSpace(primeResult.PrimedByUserSid))
            {
                return new StandbyPrimeOutcome(primeResult.PrimedByUserSid.Trim(), TaintedVm: false);
            }

            if (primeResult.ExposedToUser)
            {
                // Fail closed: the VM's RDP tunnel was exposed to trimmedSid during a failed or timed-out
                // prime attempt. Keep PrimingUserSid pinned until finally closes the adopter slot so no
                // cross-user caller can claim or adopt this VM while it is being torn down.
                LogStandbySessionPrimeTainted(_logger, computeSystemId, templateId);
                return new StandbyPrimeOutcome(PrimedByUserSid: null, TaintedVm: true);
            }

            inFlight.PrimingUserSid = null;
            return default;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // ReplenishCoreAsync is aborting and will tear down the VM; keep PrimingUserSid pinned
            // until finally seals the adopter slot so no cross-user adopter can slip in during teardown.
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Conservatively treat unexpected exceptions during prime as tainted so a potentially
            // user-exposed VM is never cleared back to an unprimed cross-user pool entry.
            LogStandbySessionPrimeSkipped(_logger, computeSystemId, templateId, ex.Message);
            return new StandbyPrimeOutcome(PrimedByUserSid: null, TaintedVm: true);
        }
    }

    internal static async Task WaitPostPrimeDisconnectSettleAsync(
        InFlightReplenish inFlight,
        TimeSpan nonAbortableFloor,
        TimeSpan totalSettleDelay,
        CancellationToken cancellationToken)
    {
        if (nonAbortableFloor > TimeSpan.Zero)
        {
            await Task.Delay(nonAbortableFloor, cancellationToken).ConfigureAwait(false);
        }

        TimeSpan remaining = totalSettleDelay - nonAbortableFloor;
        if (remaining > TimeSpan.Zero && !inFlight.HasAdopter)
        {
            await WaitStandbyBootSettleAsync(inFlight, remaining, cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task WaitStandbyBootSettleAsync(
        InFlightReplenish inFlight,
        TimeSpan settleDelay,
        CancellationToken cancellationToken)
    {
        long startedAt = Stopwatch.GetTimestamp();
        while (Stopwatch.GetElapsedTime(startedAt) < settleDelay)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (inFlight.HasAdopter)
            {
                return;
            }

            TimeSpan remaining = settleDelay - Stopwatch.GetElapsedTime(startedAt);
            if (remaining <= TimeSpan.Zero)
            {
                return;
            }

            TimeSpan slice = remaining < s_standbyBootSettleSlice ? remaining : s_standbyBootSettleSlice;
            await Task.Delay(slice, cancellationToken).ConfigureAwait(false);
        }
    }

    private void UnregisterPrewarmSessionKeys(Guid runtimeVmId, Guid vmGuid)
    {
        if (runtimeVmId != Guid.Empty)
        {
            _guestControlClient.UnregisterVmSessionKey(runtimeVmId);
        }

        if (vmGuid != Guid.Empty && vmGuid != runtimeVmId)
        {
            _guestControlClient.UnregisterVmSessionKey(vmGuid);
        }
    }

    private void CompleteStandbyOperationSuccess(
        long standbyOpId,
        SoftwareTemplateRecord template,
        string computeSystemId,
        Guid runtimeVmId,
        NetworkIsolationMode networkMode,
        string networkKey,
        string localizedNetwork,
        bool vpnTunnelPrewarmed,
        GpuMode gpuMode,
        bool hasGpuDriversReady,
        int initialMemoryMb,
        string ephemeralVhdxPath)
    {
        _activityLog?.CompleteOperation(
            standbyOpId,
            ActivitySeverity.Success,
            SandvisorLocalizer.Format("Activity.StandbyReady", template.Name),
            SandvisorLocalizer.Format("Activity.StandbyReadyDetail", localizedNetwork),
            titleKey: "Activity.StandbyReady",
            titleArgs: [template.Name],
            detailKey: "Activity.StandbyReadyDetail",
            detailArgs: [networkKey],
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"vmId={computeSystemId}\nruntimeVmId={runtimeVmId:D}\ntemplateId={template.Id}\nmode=WarmStandby\nnetwork={networkMode}\nvpnPrewarmed={vpnTunnelPrewarmed}\ngpu={gpuMode}\nhasGpuPv={hasGpuDriversReady}\nmemoryMb={initialMemoryMb}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(ephemeralVhdxPath)}"));
    }

    private async Task MonitorStandbyEntryAsync(StandbyEntry entry)
    {
        CancellationToken token = entry.MonitorCts.Token;

        if (token.IsCancellationRequested || entry.Handle.SystemHandle.IsClosed || entry.Handle.SystemHandle.IsInvalid)
        {
            return;
        }

        try
        {
            // Pure event-driven HCS exit notification: zero periodic polling wakeups while the standby VM is paused.
            string? exitEventData = await _hcsComputeManager
                .WaitForExitAsync(entry.Handle.SystemHandle, computeSystemId: null, cancellationToken: token)
                .ConfigureAwait(false);

            if (!token.IsCancellationRequested)
            {
                await HandleUnexpectedStandbyExitAsync(entry, exitEventData, token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Expected when the standby entry is claimed, invalidated, or disposed.
        }
        catch (HcsOperationException ex) when (ex.HResult is ComputeCore.HcsErrorSystemAlreadyStopped
            or ComputeCore.HcsErrorTerminated
            or ComputeCore.HcsErrorSystemNotFound)
        {
            if (!token.IsCancellationRequested)
            {
                await HandleUnexpectedStandbyExitAsync(entry, ex.Message, token).ConfigureAwait(false);
            }
        }
        catch (ObjectDisposedException)
        {
            // Handle closed concurrently during teardown.
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogStandbyMonitorError(_logger, entry.Handle.ComputeSystemId, ex);
        }
    }

    private async Task HandleUnexpectedStandbyExitAsync(
        StandbyEntry exitedEntry,
        string? exitEventData,
        CancellationToken cancellationToken)
    {
        bool shouldReplenish = false;

        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        try
        {
            if (!ReferenceEquals(_standby, exitedEntry))
            {
                return;
            }

            string exitSummary = string.IsNullOrWhiteSpace(exitEventData)
                ? "none"
                : DiagnosticExceptionFormatter.TruncateSingleLine(exitEventData, 1024);
            LogStandbyUnexpectedExit(_logger, exitedEntry.Handle.ComputeSystemId, exitSummary);
            _standby = null;
            Volatile.Write(ref _estimatedMemoryMb, 0);
            Volatile.Write(ref _lastMemoryQueryTimestamp, 0);
            shouldReplenish = Volatile.Read(ref _disposed) == 0 && _lastKnownEnabled;
        }
        finally
        {
            _gate.Release();
        }

        await TeardownVmResourcesAsync(
            exitedEntry.Handle.SystemHandle,
            exitedEntry.Handle.ComputeSystemId,
            exitedEntry.Handle.NetworkEndpoint,
            exitedEntry.Handle.EphemeralVhdxPath,
            exitedEntry.Handle.VmgsPath,
            exitedEntry.Handle.GpuDriverDiffVhdxPath).ConfigureAwait(false);

        exitedEntry.MonitorCts.Dispose();

        if (shouldReplenish)
        {
            ScheduleBackgroundReconcile();
        }
    }

    private async Task CancelReplenishUnlockedAsync()
    {
        Interlocked.Increment(ref _replenishGeneration);
        Volatile.Write(ref _isPreparing, 0);

        InFlightReplenish? inFlight = Interlocked.Exchange(ref _inFlightReplenish, null);
        if (inFlight is null)
        {
            return;
        }

        // Atomically close the adopter slot and wake any waiting adopter immediately without waiting for teardown.
        inFlight.CloseAndTakeAdopter()?.Completion.TrySetResult(null);

        await inFlight.Cts.CancelAsync().ConfigureAwait(false);

        if (inFlight.Task is { } task)
        {
            try
            {
                await task.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected on cancel.
            }
        }

        inFlight.Cts.Dispose();
    }

    private void CancelPendingRetry()
    {
        CancellationTokenSource? retryCts;
        lock (_retryLock)
        {
            retryCts = _retryCts;
            _retryCts = null;
        }

        if (retryCts is not null)
        {
            try
            {
                retryCts.Cancel();
            }
            catch (ObjectDisposedException)
            {
                // Already disposed concurrently.
            }
            finally
            {
                retryCts.Dispose();
            }
        }
    }

    private void ScheduleBoundedRetryIfEligible(long failedGeneration, int failureCount)
    {
        if (Volatile.Read(ref _disposed) != 0
            || IsSystemSuspended()
            || !_lastKnownEnabled)
        {
            return;
        }

        TimeSpan[] delays = RetryBackoffDelays;
        if (delays is null || delays.Length == 0 || failureCount <= 0 || failureCount > delays.Length)
        {
            return;
        }

        TimeSpan delay = delays[failureCount - 1];
        CancellationTokenSource? previousCts = null;
        CancellationToken retryToken;
        CancellationToken poolToken;

        lock (_retryLock)
        {
            if (Volatile.Read(ref _disposed) != 0
                || _poolCts.IsCancellationRequested
                || IsSystemSuspended()
                || Volatile.Read(ref _replenishGeneration) != failedGeneration)
            {
                return;
            }

            poolToken = _poolCts.Token;
            previousCts = _retryCts;
            var nextCts = CancellationTokenSource.CreateLinkedTokenSource(poolToken);
            _retryCts = nextCts;
            retryToken = nextCts.Token;
        }

        DisposeCancellationSourceBestEffort(previousCts);

        _ = Task.Run(
            async () =>
            {
                try
                {
                    if (delay > TimeSpan.Zero)
                    {
                        await Task.Delay(delay, retryToken).ConfigureAwait(false);
                    }

                    if (Volatile.Read(ref _disposed) != 0
                        || retryToken.IsCancellationRequested
                        || IsSystemSuspended()
                        || Volatile.Read(ref _replenishGeneration) != failedGeneration)
                    {
                        return;
                    }

                    await ReconcileCoreAsync(fromAutomaticRetry: true, poolToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // Expected when canceled by newer reconcile, sleep, disable, or pool disposal.
                }
                catch (ObjectDisposedException)
                {
                    // Pool disposed concurrently.
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    LogReplenishFailed(_logger, ex);
                }
            },
            CancellationToken.None);
    }

    private static string FormatConciseStandbyError(Exception ex)
    {
        string raw = string.IsNullOrWhiteSpace(ex.Message) ? ex.GetType().Name : ex.Message;
        string singleLine = raw
            .Replace('\r', ' ')
            .Replace('\n', ' ')
            .Trim();

        if (singleLine.Length <= MaxStatusErrorLength)
        {
            return singleLine;
        }

        return string.Concat(singleLine.AsSpan(0, MaxStatusErrorLength - 1), "…");
    }

    private async Task TeardownCurrentStandbyUnlockedAsync()
    {
        StandbyEntry? entry = _standby;
        if (entry is null)
        {
            return;
        }

        _standby = null;
        Volatile.Write(ref _estimatedMemoryMb, 0);
        Volatile.Write(ref _lastMemoryQueryTimestamp, 0);

        await DetachMonitorAsync(entry).ConfigureAwait(false);
        await TeardownClaimedHandleAsync(entry.Handle).ConfigureAwait(false);
    }

    private static async Task DetachMonitorAsync(StandbyEntry entry)
    {
        await entry.MonitorCts.CancelAsync().ConfigureAwait(false);
        if (entry.MonitorTask is not null)
        {
            try
            {
                await entry.MonitorTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected when detaching monitor.
            }
        }

        entry.MonitorCts.Dispose();
    }

    private async Task TeardownVmResourcesAsync(
        SafeHcsSystemHandle? systemHandle,
        string computeSystemId,
        HcnEndpointAllocation? endpoint,
        string ephemeralVhdxPath,
        string vmgsPath,
        string? gpuDriverDiffVhdxPath = null)
    {
        if (systemHandle is not null)
        {
            try
            {
                if (!systemHandle.IsClosed && !systemHandle.IsInvalid)
                {
                    using var timeoutCts = new CancellationTokenSource(s_shutdownTimeout);
                    await _hcsComputeManager
                        .TerminateVmAsync(systemHandle, computeSystemId, timeoutCts.Token)
                        .ConfigureAwait(false);
                }
            }
            catch (HcsOperationException ex) when (ex.HResult is ComputeCore.HcsErrorSystemAlreadyStopped
                or ComputeCore.HcsErrorTerminated
                or ComputeCore.HcsErrorSystemNotFound)
            {
                // Expected if VM already stopped.
            }
            catch (HcsOperationException ex)
            {
                LogStandbyTeardownWarning(_logger, computeSystemId, "HcsTerminate", ex);
            }
            catch (OperationCanceledException ex)
            {
                LogStandbyTeardownWarning(_logger, computeSystemId, "HcsTerminateTimeout", ex);
            }
            finally
            {
                systemHandle.Dispose();
            }
        }

        if (endpoint is not null && endpoint.EndpointId != Guid.Empty)
        {
            try
            {
                await _hcnNetworkManager
                    .DeleteEndpointAsync(endpoint.EndpointId, CancellationToken.None)
                    .ConfigureAwait(false);
            }
            catch (HcnOperationException ex)
            {
                LogStandbyTeardownWarning(_logger, computeSystemId, "HcnDeleteEndpoint", ex);
            }
            catch (ObjectDisposedException)
            {
                // Network manager already disposed during shutdown.
            }
        }

        HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, ephemeralVhdxPath, _logger);
        HostEnvironmentService.TryDeleteFileBestEffort(vmgsPath, _logger);
        if (!string.IsNullOrWhiteSpace(gpuDriverDiffVhdxPath))
        {
            HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, gpuDriverDiffVhdxPath, _logger);
        }
    }

    private async Task<int?> TryQueryLiveMemoryMbAsync(
        SafeHcsSystemHandle systemHandle,
        CancellationToken cancellationToken)
    {
        try
        {
            HcsSystemProperties properties = await _hcsComputeManager
                .QueryPropertiesAsync(systemHandle, cancellationToken: cancellationToken)
                .ConfigureAwait(false);

            return ExtractMemoryMb(properties.Memory);
        }
        catch (HcsOperationException)
        {
            return null;
        }
        catch (ObjectDisposedException)
        {
            return null;
        }
    }

    internal static SandboxProfile BuildStandbyProfile(
        string templateId,
        string vhdxPath,
        NetworkProfileConfig networkConfig,
        int processorCount,
        int memoryLimitMb,
        GpuMode gpuMode = GpuMode.Disabled)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        int clampedProcessors = Math.Clamp(processorCount > 0 ? processorCount : StandbyMaxProcessors, 1, Environment.ProcessorCount);
        int clampedMemoryMb = Math.Clamp(memoryLimitMb > 0 ? memoryLimitMb : StandbyMemoryLimitMb, 1024, 65536);

        return new SandboxProfile(
            Id: $"standby-{templateId}",
            Name: "Warm Standby",
            TemplateId: templateId,
            LifecycleMode: LifecycleMode.Ephemeral,
            ActiveVhdxPath: vhdxPath,
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(
                ProcessorCount: clampedProcessors,
                MemoryLimitMb: clampedMemoryMb,
                AllowMemoryOvercommit: true,
                EnableColdDiscardHint: true),
            Gpu: new GpuSettings(gpuMode),
            Network: networkConfig,
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0071E3",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);
    }

    private void CleanupOutdatedStandbyDisksUnlocked(SandvisorStateDocument state)
    {
        if (!Directory.Exists(_configStore.EphemeralDirectory))
        {
            return;
        }

        var outdatedParentPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var compatibleTemplatePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < state.Templates.Count; i++)
        {
            SoftwareTemplateRecord template = state.Templates[i];
            if (string.IsNullOrWhiteSpace(template.VhdxPath))
            {
                continue;
            }

            string fullPath = Path.GetFullPath(template.VhdxPath);
            if (GuestEnvironmentCompatibility.IsTemplateOutdated(state, template))
            {
                outdatedParentPaths.Add(fullPath);
            }
            else
            {
                compatibleTemplatePaths.Add(fullPath);
            }
        }

        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            BaseImageRecord baseImage = state.BaseImages[i];
            if (GuestEnvironmentCompatibility.IsBaseImageOutdated(baseImage)
                && !string.IsNullOrWhiteSpace(baseImage.VhdxPath))
            {
                outdatedParentPaths.Add(Path.GetFullPath(baseImage.VhdxPath));
            }
        }

        string? activeStandbyVhdx = _standby is not null && !string.IsNullOrWhiteSpace(_standby.Handle.EphemeralVhdxPath)
            ? Path.GetFullPath(_standby.Handle.EphemeralVhdxPath)
            : null;

        try
        {
            foreach (string vhdxFile in Directory.EnumerateFiles(_configStore.EphemeralDirectory, "standby*.vhdx"))
            {
                string fullVhdxPath = Path.GetFullPath(vhdxFile);
                if (activeStandbyVhdx is not null
                    && string.Equals(activeStandbyVhdx, fullVhdxPath, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (!IsStandbyDiskOutdatedOrOrphaned(fullVhdxPath, outdatedParentPaths, compatibleTemplatePaths))
                {
                    continue;
                }

                LogOutdatedStandbyDiskRemoved(_logger, fullVhdxPath);
                HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, fullVhdxPath, _logger);
                HostEnvironmentService.TryDeleteFileBestEffort(Path.ChangeExtension(fullVhdxPath, ".vmgs"), _logger);
            }
        }
        catch (IOException)
        {
            // Best-effort cleanup of stale standby disks.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort cleanup of stale standby disks.
        }
    }

    private bool IsStandbyDiskOutdatedOrOrphaned(
        string fullVhdxPath,
        HashSet<string> outdatedParentPaths,
        HashSet<string> compatibleTemplatePaths)
    {
        const int MaxHops = 8;
        string current = fullVhdxPath;
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { current };

        for (int hop = 0; hop < MaxHops; hop++)
        {
            string? parentPath;
            try
            {
                parentPath = _vhdxManager.GetParentPath(current);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or Win32Exception)
            {
                return false;
            }

            if (string.IsNullOrWhiteSpace(parentPath))
            {
                return false;
            }

            string fullParentPath = Path.GetFullPath(parentPath);
            if (outdatedParentPaths.Contains(fullParentPath))
            {
                return true;
            }

            if (!File.Exists(fullParentPath))
            {
                return !compatibleTemplatePaths.Contains(fullParentPath);
            }

            if (!visited.Add(fullParentPath))
            {
                return false;
            }

            current = fullParentPath;
        }

        return false;
    }

    internal static (SoftwareTemplateRecord? Template, BaseImageRecord? BaseImage) ResolveDefaultStandbyTarget(
        SandvisorStateDocument state,
        SandvisorGlobalSettings? effectiveSettings = null)
    {
        IReadOnlyList<SoftwareTemplateRecord> compatibleTemplates =
            GuestEnvironmentCompatibility.GetCompatibleSealedTemplates(state);
        if (compatibleTemplates.Count == 0)
        {
            return (null, null);
        }

        SoftwareTemplateRecord? selected = null;
        string? defaultTemplateId = (effectiveSettings ?? state.Settings).DefaultTemplateId;

        if (!string.IsNullOrWhiteSpace(defaultTemplateId))
        {
            for (int i = 0; i < compatibleTemplates.Count; i++)
            {
                SoftwareTemplateRecord candidate = compatibleTemplates[i];
                if (string.Equals(candidate.Id, defaultTemplateId, StringComparison.OrdinalIgnoreCase)
                    && File.Exists(candidate.VhdxPath))
                {
                    selected = candidate;
                    break;
                }
            }
        }

        if (selected is null)
        {
            for (int i = 0; i < compatibleTemplates.Count; i++)
            {
                SoftwareTemplateRecord candidate = compatibleTemplates[i];
                if (File.Exists(candidate.VhdxPath))
                {
                    selected = candidate;
                    break;
                }
            }
        }

        if (selected is null)
        {
            return (null, null);
        }

        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            BaseImageRecord baseImage = state.BaseImages[i];
            if (string.Equals(baseImage.Id, selected.BaseImageId, StringComparison.OrdinalIgnoreCase)
                && !GuestEnvironmentCompatibility.IsBaseImageOutdated(baseImage))
            {
                return (selected, baseImage);
            }
        }

        return (null, null);
    }

    private static int ExtractMemoryMb(HcsMemoryStats? stats)
    {
        if (stats is null)
        {
            return 0;
        }

        ulong bytes = stats.MemoryUsagePrivateWorkingSetBytes
            ?? stats.MemoryUsageCommitBytes
            ?? 0UL;

        if (bytes == 0UL)
        {
            return 0;
        }

        return (int)Math.Clamp(bytes / (1024UL * 1024UL), 1UL, (ulong)int.MaxValue);
    }

    [LoggerMessage(
        EventId = 1001,
        Level = LogLevel.Information,
        Message = "Pre-booting warm standby VM {ComputeSystemId} for template {TemplateId} (network={NetworkMode}, gpu={GpuMode}).")]
    private static partial void LogStandbyBootStarting(
        ILogger logger,
        string computeSystemId,
        string templateId,
        NetworkIsolationMode networkMode,
        GpuMode gpuMode);

    [LoggerMessage(
        EventId = 1002,
        Level = LogLevel.Information,
        Message = "Warm standby VM {ComputeSystemId} ready for template {TemplateId} (memory={MemoryMb} MB, guestAgentReady={GuestAgentReady}).")]
    private static partial void LogStandbyReady(
        ILogger logger,
        string computeSystemId,
        string templateId,
        int memoryMb,
        bool guestAgentReady);

    [LoggerMessage(
        EventId = 1003,
        Level = LogLevel.Information,
        Message = "Claimed warm standby VM {ComputeSystemId} for template {TemplateId}; scheduling replenishment.")]
    private static partial void LogStandbyClaimed(
        ILogger logger,
        string computeSystemId,
        string templateId);

    [LoggerMessage(
        EventId = 1004,
        Level = LogLevel.Warning,
        Message = "Warm standby VM {ComputeSystemId} exited unexpectedly while idle (exitData={ExitData}); cleaning up and replenishing.")]
    private static partial void LogStandbyUnexpectedExit(
        ILogger logger,
        string computeSystemId,
        string exitData);

    [LoggerMessage(
        EventId = 1005,
        Level = LogLevel.Warning,
        Message = "Warm standby pool replenishment failed.")]
    private static partial void LogReplenishFailed(ILogger logger, Exception exception);

    [LoggerMessage(
        EventId = 1006,
        Level = LogLevel.Warning,
        Message = "Failed to resume paused warm standby VM {ComputeSystemId}; falling back to cold boot.")]
    private static partial void LogStandbyResumeFailed(ILogger logger, string computeSystemId, Exception exception);

    [LoggerMessage(
        EventId = 1007,
        Level = LogLevel.Warning,
        Message = "No partitionable host GPUs found for warm standby VM {ComputeSystemId} (requested={RequestedGpuMode}); pre-booting without GPU-PV.")]
    private static partial void LogStandbyGpuDegraded(
        ILogger logger,
        string computeSystemId,
        GpuMode requestedGpuMode);

    [LoggerMessage(
        EventId = 1008,
        Level = LogLevel.Warning,
        Message = "Failed to prepare GPU driver cache (hash={DriverHash}) inside warm standby VM {ComputeSystemId}: {ErrorMessage}. Degrading standby to software rendering.")]
    private static partial void LogStandbyDriverStorePrepFailed(
        ILogger logger,
        string computeSystemId,
        string driverHash,
        string errorMessage);

    [LoggerMessage(
        EventId = 1009,
        Level = LogLevel.Debug,
        Message = "Invalidated warm standby VM {ComputeSystemId} for template {TemplateId}.")]
    private static partial void LogStandbyInvalidated(
        ILogger logger,
        string computeSystemId,
        string templateId);

    [LoggerMessage(
        EventId = 1010,
        Level = LogLevel.Debug,
        Message = "Warm standby VM {ComputeSystemId} skipped due to config mismatch (standby={StandbyTemplateId}/{StandbyNetwork}/{StandbyGpu}, requested={RequestedTemplateId}/{RequestedNetwork}/{RequestedGpu}).")]
    private static partial void LogStandbyClaimMismatch(
        ILogger logger,
        string computeSystemId,
        string standbyTemplateId,
        string requestedTemplateId,
        NetworkIsolationMode standbyNetwork,
        NetworkIsolationMode requestedNetwork,
        GpuMode standbyGpu,
        GpuMode requestedGpu);

    [LoggerMessage(
        EventId = 1011,
        Level = LogLevel.Warning,
        Message = "Standby monitor poll failed for VM {ComputeSystemId}.")]
    private static partial void LogStandbyMonitorError(
        ILogger logger,
        string computeSystemId,
        Exception exception);

    [LoggerMessage(
        EventId = 1012,
        Level = LogLevel.Warning,
        Message = "Warm standby teardown step '{Step}' failed for VM {ComputeSystemId}.")]
    private static partial void LogStandbyTeardownWarning(
        ILogger logger,
        string computeSystemId,
        string step,
        Exception exception);

    [LoggerMessage(
        EventId = 1014,
        Level = LogLevel.Information,
        Message = "Removed stale warm standby disk '{StandbyVhdxPath}' whose parent template is outdated or removed.")]
    private static partial void LogOutdatedStandbyDiskRemoved(
        ILogger logger,
        string standbyVhdxPath);

    [LoggerMessage(
        EventId = 1015,
        Level = LogLevel.Debug,
        Message = "Pre-warmed guest VPN tunnel inside warm standby VM {ComputeSystemId} for template {TemplateId}.")]
    private static partial void LogStandbyVpnPrewarmed(
        ILogger logger,
        string computeSystemId,
        string templateId);

    [LoggerMessage(
        EventId = 1016,
        Level = LogLevel.Warning,
        Message = "Failed to pre-warm guest VPN tunnel inside warm standby VM {ComputeSystemId} for template {TemplateId}; VPN setup will run on sandbox claim.")]
    private static partial void LogStandbyVpnPrewarmFailed(
        ILogger logger,
        string computeSystemId,
        string templateId,
        Exception exception);

    [LoggerMessage(
        EventId = 1017,
        Level = LogLevel.Information,
        Message = "Deferring in-flight warm standby pre-boot for template {TemplateId} because the host entered sleep or Modern Standby.")]
    private static partial void LogStandbyDeferredForSleep(ILogger logger, string templateId);

    [LoggerMessage(
        EventId = 1018,
        Level = LogLevel.Information,
        Message = "Pre-warmed disconnected RAIL session inside warm standby VM {ComputeSystemId} for template {TemplateId}.")]
    private static partial void LogStandbySessionPrimed(ILogger logger, string computeSystemId, string templateId);

    [LoggerMessage(
        EventId = 1019,
        Level = LogLevel.Warning,
        Message = "Skipped warm standby RAIL session priming for VM {ComputeSystemId} (template={TemplateId}): {Reason}.")]
    private static partial void LogStandbySessionPrimeSkipped(
        ILogger logger,
        string computeSystemId,
        string templateId,
        string reason);

    [LoggerMessage(
        EventId = 1020,
        Level = LogLevel.Warning,
        Message = "Discarding warm standby VM {ComputeSystemId} (template={TemplateId}) after failed post-exposure RAIL session priming to preserve cross-user isolation.")]
    private static partial void LogStandbySessionPrimeTainted(
        ILogger logger,
        string computeSystemId,
        string templateId);
}
