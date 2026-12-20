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
        byte[]? guestSessionKey = null)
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
        TemplateName = templateName;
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
    }

    public string ComputeSystemId { get; }

    public Guid RuntimeVmId { get; }

    public SafeHcsSystemHandle SystemHandle { get; }

    public string TemplateId { get; }

    public string TemplateName { get; }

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
}

public sealed partial class WarmStandbyPool : IAsyncDisposable
{
    private sealed class StandbyEntry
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

    private const int StandbyMemoryLimitMb = 4096;
    private const int StandbyMaxProcessors = 4;
    private const int MaxStatusErrorLength = 240;
    private const string SeedDirectoryName = "standby-seed";
    private const string SeedShareName = "standby-seed";
    private const string SeedShareAccessName = "LocalSeed";

    private static readonly TimeSpan s_guestReadyTimeout = TimeSpan.FromSeconds(90);
    private static readonly TimeSpan s_liveMemoryQueryTtl = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan s_shutdownTimeout = TimeSpan.FromSeconds(10);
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
    private readonly CancellationTokenSource _poolCts = new();
    private Func<bool> _isHostEnvironmentReady;
    private ActivityLogStore? _activityLog;

    private StandbyEntry? _standby;
    private CancellationTokenSource? _replenishCts;
    private CancellationTokenSource? _retryCts;
    private Task? _replenishTask;
    private string? _replenishingTemplateId;
    private string? _replenishingTemplateVhdxPath;
    private NetworkIsolationMode? _replenishingNetworkMode;
    private GpuMode? _replenishingGpuMode;
    private string? _replenishingGpuDriverCacheHash;
    private int? _replenishingProcessorCount;
    private int? _replenishingMemoryLimitMb;
    private volatile bool _lastKnownEnabled;
    private long _replenishGeneration;
    private int _isPreparing;
    private int _consecutiveFailures;
    private string? _lastError;
    private string? _lastFailedTemplateId;
    private int _estimatedMemoryMb;
    private long _lastMemoryQueryTimestamp;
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
    }

    internal TimeSpan[] RetryBackoffDelays { get; set; } = s_defaultRetryBackoffDelays;

    public void AttachActivityLog(ActivityLogStore activityLog)
    {
        _activityLog = activityLog;
    }

    public void AttachHostReadinessGuard(Func<bool> isHostEnvironmentReady)
    {
        ArgumentNullException.ThrowIfNull(isHostEnvironmentReady);
        Volatile.Write(ref _isHostEnvironmentReady, isHostEnvironmentReady);
    }

    private bool IsHostEnvironmentReady()
    {
        return Volatile.Read(ref _isHostEnvironmentReady)();
    }

    public bool NeedsRecovery()
    {
        return Volatile.Read(ref _disposed) == 0
            && IsHostEnvironmentReady()
            && _lastKnownEnabled
            && Volatile.Read(ref _standby) is null
            && Volatile.Read(ref _isPreparing) == 0;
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

    private async Task ReconcileCoreAsync(bool fromAutomaticRetry, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            CancelPendingRetry();
            if (!IsHostEnvironmentReady())
            {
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

            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            _lastKnownEnabled = state.Settings.EnableWarmStandby;
            (SoftwareTemplateRecord? template, BaseImageRecord? baseImage) = ResolveDefaultStandbyTarget(state);
            NetworkIsolationMode desiredNetwork = state.Settings.DefaultNetworkMode;
            GpuMode desiredGpuMode = state.Settings.DefaultGpuMode;
            string? desiredGpuDriverCacheHash = ComputeDesiredGpuDriverHash(desiredGpuMode);
            int desiredProcessorCount = Math.Clamp(state.Settings.DefaultProcessorCount, 1, Environment.ProcessorCount);
            int desiredMemoryLimitMb = Math.Clamp(state.Settings.DefaultMemoryLimitMb, 1024, 65536);

            if (!state.Settings.EnableWarmStandby || template is null || baseImage is null)
            {
                await CancelReplenishUnlockedAsync().ConfigureAwait(false);
                await TeardownCurrentStandbyUnlockedAsync().ConfigureAwait(false);
                Volatile.Write(ref _lastError, null);
                Volatile.Write(ref _lastFailedTemplateId, null);
                Interlocked.Exchange(ref _consecutiveFailures, 0);
                CleanupOutdatedStandbyDisksUnlocked(state);
                return;
            }

            // Cancel any in-flight replenish whose template, disk path, network, GPU, driver hash, CPU, or memory config became stale mid-boot.
            if (_replenishTask is not null && !_replenishTask.IsCompleted)
            {
                bool replenishMatchesTarget = string.Equals(
                        _replenishingTemplateId,
                        template.Id,
                        StringComparison.OrdinalIgnoreCase)
                    && string.Equals(
                        _replenishingTemplateVhdxPath,
                        template.VhdxPath,
                        StringComparison.OrdinalIgnoreCase)
                    && _replenishingNetworkMode == desiredNetwork
                    && _replenishingGpuMode == desiredGpuMode
                    && string.Equals(
                        _replenishingGpuDriverCacheHash,
                        desiredGpuDriverCacheHash,
                        StringComparison.OrdinalIgnoreCase)
                    && _replenishingProcessorCount == desiredProcessorCount
                    && _replenishingMemoryLimitMb == desiredMemoryLimitMb;

                if (!replenishMatchesTarget)
                {
                    await CancelReplenishUnlockedAsync().ConfigureAwait(false);
                }
            }

            if (_standby is not null)
            {
                bool matchesTarget = string.Equals(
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
            if (_replenishTask is not null && !_replenishTask.IsCompleted && Volatile.Read(ref _isPreparing) == 0)
            {
                try
                {
                    await _replenishTask.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // Expected if the finishing replenish was canceled.
                }
            }

            if (_replenishTask is null || _replenishTask.IsCompleted)
            {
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

            bool matchesReplenishing = _replenishTask is not null
                && !_replenishTask.IsCompleted
                && string.Equals(_replenishingTemplateId, templateId, StringComparison.OrdinalIgnoreCase);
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
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(templateId);

        if (!IsHostEnvironmentReady())
        {
            return null;
        }

        string? expectedGpuDriverCacheHash = ComputeDesiredGpuDriverHash(gpuMode);
        StandbyEntry? claimedEntry = null;
        bool triggerReplenish = false;

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return null;
            }

            if (_standby is null)
            {
                triggerReplenish = _lastKnownEnabled && (_replenishTask is null || _replenishTask.IsCompleted);
                if (triggerReplenish)
                {
                    CancelPendingRetry();
                }
            }
            else
            {
                ActiveVmHandle candidate = _standby.Handle;
                bool isCompatible = IsStandbyConfigurationMatch(
                        candidate,
                        templateId,
                        networkMode,
                        gpuMode,
                        processorCount,
                        memoryLimitMb,
                        expectedGpuDriverCacheHash)
                    && !candidate.SystemHandle.IsClosed
                    && !candidate.SystemHandle.IsInvalid;

                if (isCompatible)
                {
                    claimedEntry = _standby;
                    _standby = null;
                    Volatile.Write(ref _estimatedMemoryMb, 0);
                    Volatile.Write(ref _lastMemoryQueryTimestamp, 0);
                    CancelPendingRetry();
                    triggerReplenish = true;
                }
                else
                {
                    LogStandbyClaimMismatch(
                        _logger,
                        candidate.ComputeSystemId,
                        candidate.TemplateId,
                        templateId,
                        candidate.NetworkMode,
                        networkMode,
                        candidate.GpuMode,
                        gpuMode);
                }
            }
        }
        finally
        {
            _gate.Release();
        }

        if (claimedEntry is null)
        {
            if (triggerReplenish)
            {
                ScheduleBackgroundReconcile();
            }

            return null;
        }

        await DetachMonitorAsync(claimedEntry).ConfigureAwait(false);

        try
        {
            await _hcsComputeManager
                .ResumeVmAsync(claimedEntry.Handle.SystemHandle, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogStandbyResumeFailed(_logger, claimedEntry.Handle.ComputeSystemId, ex);
            await TeardownVmResourcesAsync(
                claimedEntry.Handle.SystemHandle,
                claimedEntry.Handle.ComputeSystemId,
                claimedEntry.Handle.NetworkEndpoint,
                claimedEntry.Handle.EphemeralVhdxPath,
                claimedEntry.Handle.VmgsPath,
                claimedEntry.Handle.GpuDriverDiffVhdxPath).ConfigureAwait(false);

            if (triggerReplenish)
            {
                ScheduleBackgroundReconcile();
            }

            if (ex is OperationCanceledException && cancellationToken.IsCancellationRequested)
            {
                throw;
            }

            return null;
        }

        LogStandbyClaimed(_logger, claimedEntry.Handle.ComputeSystemId, claimedEntry.Handle.TemplateId);
        _activityLog?.Record(
            ActivityCategory.Standby,
            ActivitySeverity.Info,
            SandvisorLocalizer.Format("Activity.StandbyClaimed", claimedEntry.Handle.TemplateName),
            SandvisorLocalizer.Get("Activity.StandbyClaimedDetail"),
            claimedEntry.Handle.TemplateId,
            titleKey: "Activity.StandbyClaimed",
            titleArgs: [claimedEntry.Handle.TemplateName],
            detailKey: "Activity.StandbyClaimedDetail",
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"vmId={claimedEntry.Handle.ComputeSystemId}\nruntimeVmId={claimedEntry.Handle.RuntimeVmId:D}\ntemplateId={claimedEntry.Handle.TemplateId}\nnetwork={claimedEntry.Handle.NetworkMode}\nvpnPrewarmed={claimedEntry.Handle.VpnTunnelPrewarmed}\ngpu={claimedEntry.Handle.GpuMode}\nhasGpuPv={claimedEntry.Handle.HasGpuPv}\ncpu={claimedEntry.Handle.ProcessorCount}\nmemoryLimitMb={claimedEntry.Handle.MemoryLimitMb}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(claimedEntry.Handle.EphemeralVhdxPath)}"));

        if (triggerReplenish)
        {
            ScheduleBackgroundReconcile();
        }

        return claimedEntry.Handle;
    }

    internal static bool IsStandbyConfigurationMatch(
        ActiveVmHandle candidate,
        string templateId,
        NetworkIsolationMode networkMode,
        GpuMode gpuMode,
        int? processorCount = null,
        int? memoryLimitMb = null,
        string? expectedGpuDriverCacheHash = null)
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

        return true;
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

        return new WarmStandbyStatus(
            Enabled: enabled,
            Ready: true,
            TemplateId: current.Handle.TemplateId,
            TemplateName: current.Handle.TemplateName,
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
        await _poolCts.CancelAsync().ConfigureAwait(false);

        await _gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            CancelPendingRetry();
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

    private void ScheduleBackgroundReconcile()
    {
        if (Volatile.Read(ref _disposed) != 0 || _poolCts.IsCancellationRequested)
        {
            return;
        }

        _ = Task.Run(
            async () =>
            {
                try
                {
                    await ReconcileAsync(_poolCts.Token).ConfigureAwait(false);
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
        _replenishCts?.Dispose();
        _replenishCts = CancellationTokenSource.CreateLinkedTokenSource(_poolCts.Token);
        _replenishingTemplateId = template.Id;
        _replenishingTemplateVhdxPath = template.VhdxPath;
        _replenishingNetworkMode = networkMode;
        _replenishingGpuMode = gpuMode;
        _replenishingGpuDriverCacheHash = gpuDriverCacheHash;
        _replenishingProcessorCount = processorCount;
        _replenishingMemoryLimitMb = memoryLimitMb;
        long generation = Interlocked.Increment(ref _replenishGeneration);
        Volatile.Write(ref _isPreparing, 1);
        Volatile.Write(ref _lastError, null);
        Volatile.Write(ref _lastFailedTemplateId, null);
        CancellationToken replenishToken = _replenishCts.Token;

        _replenishTask = Task.Run(
            () => ReplenishCoreAsync(template, baseImage, networkMode, gpuMode, processorCount, memoryLimitMb, generation, replenishToken),
            CancellationToken.None);
    }

    private async Task ReplenishCoreAsync(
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
        bool committedToPool = false;
        Exception? replenishFailure = null;
        long standbyOpId = 0;
        string networkKey = ActivityLogStore.GetNetworkKey(networkMode);
        string localizedNetwork = SandvisorLocalizer.Get(networkKey);

        try
        {
            cancellationToken.ThrowIfCancellationRequested();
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

            _configStore.EnsureDirectoryStructure();
            string seedDirectory = Path.Combine(_configStore.CacheDirectory, SeedDirectoryName);
            Directory.CreateDirectory(seedDirectory);

            _vhdxManager.CreateDifferencingVhdx(ephemeralVhdxPath, template.VhdxPath);
            TryGrantParentChainAccess(template.VhdxPath);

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

            bool hasGpuDriversReady = gpuDriverCache is not null;
            if (gpuDriverCache is not null)
            {
                gpuDriverDiffVhdxPath = _gpuDriverCacheManager.CreateSessionAttachmentVhdx(
                    gpuDriverCache.VhdxPath,
                    _configStore.EphemeralDirectory,
                    vmGuid);
                TryGrantParentChainAccess(gpuDriverCache.VhdxPath);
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

            HcsSystemProperties properties = await _hcsComputeManager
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

            if (!guestReady)
            {
                throw new InvalidOperationException(
                    $"Warm standby VM '{computeSystemId}' failed to reach SandvisorGuestAgent readiness before exit or timeout.");
            }

            // Silently bring older template GuestAgents up to the expected version in the background before pausing standby.
            GuestAgentUpgradeResult upgradeResult = await _guestControlClient
                .TryEnsureGuestAgentUpToDateAsync(
                    runtimeVmId,
                    template,
                    baseImage,
                    _activityLog,
                    template.Id,
                    _logger,
                    cancellationToken)
                .ConfigureAwait(false);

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

                guestAgentUpToDate = await _guestControlClient
                    .IsIdentityUpToDateAsync(fallbackIdentity, cancellationToken)
                    .ConfigureAwait(false);
            }

            // Bootstrap a per-boot 256-bit K_vm while the standby VM is still pre-userland so
            // subsequent Control/VPN/RDP HvSocket channels authenticate mutually with zero launch latency.
            standbySessionKey = await _guestControlClient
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

            // Configure GuestAgent telemetry and debug logging state before pausing standby (best-effort, non-fatal).
            SandvisorGlobalSettings currentSettings = await _configStore
                .GetSettingsAsync(cancellationToken)
                .ConfigureAwait(false);
            _ = await _guestControlClient.ConfigureTelemetryAsync(
                runtimeVmId,
                telemetryEnabled: currentSettings.EnableBehaviorMonitoring,
                trackInteractiveShellChildren: false,
                watchLaunchPaths: null,
                debugLoggingEnabled: DiagnosticLogPaths.IsDebugLogLevel(currentSettings.LogLevel),
                cancellationToken: cancellationToken).ConfigureAwait(false);

            // Pre-warm guest Wintun adapter, routes, and DNS for VpnTunnel standby VMs before pausing.
            // No HostVpnTunnelBridge is started during standby, keeping the guest 100% kill-switched
            // while eliminating Wintun driver/netsh startup latency on claim.
            bool vpnTunnelPrewarmed = false;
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

            // Pause immediately once GuestAgent is ready so the idle standby VM consumes 0% CPU,
            // 0 network, and 0 background disk growth while waiting to be claimed.
            await _hcsComputeManager
                .PauseVmAsync(systemHandle, suspensionLevel: "Suspend", reason: null, cancellationToken)
                .ConfigureAwait(false);

            int? postPauseMemoryMb = await TryQueryLiveMemoryMbAsync(systemHandle, cancellationToken)
                .ConfigureAwait(false);
            int initialMemoryMb = postPauseMemoryMb ?? ExtractMemoryMb(properties.Memory);

            var activeHandle = new ActiveVmHandle(
                computeSystemId: computeSystemId,
                runtimeVmId: runtimeVmId,
                systemHandle: systemHandle,
                templateId: template.Id,
                templateName: template.Name,
                baseImageId: baseImage.Id,
                guestUsername: BaseImageBuilder.ResolveGuestUsername(template, baseImage),
                protectedPasswordBase64: BaseImageBuilder.ResolveProtectedPasswordBase64(template, baseImage),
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
                guestSessionKey: standbySessionKey);

            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (Volatile.Read(ref _disposed) != 0
                    || cancellationToken.IsCancellationRequested
                    || Volatile.Read(ref _replenishGeneration) != generation
                    || !_lastKnownEnabled
                    || _standby is not null)
                {
                    return;
                }

                // Release the pre-warm client key atomically under _gate BEFORE exposing _standby,
                // so a concurrent TryClaimStandbyAsync + RegisterVmSessionKey can never race with finally cleanup.
                if (runtimeVmId != Guid.Empty)
                {
                    _guestControlClient.UnregisterVmSessionKey(runtimeVmId);
                }

                if (vmGuid != Guid.Empty && vmGuid != runtimeVmId)
                {
                    _guestControlClient.UnregisterVmSessionKey(vmGuid);
                }

                var monitorCts = CancellationTokenSource.CreateLinkedTokenSource(_poolCts.Token);
                var entry = new StandbyEntry(activeHandle, monitorCts);
                _standby = entry;
                Volatile.Write(ref _isPreparing, 0);
                Volatile.Write(ref _lastError, null);
                Volatile.Write(ref _lastFailedTemplateId, null);
                Interlocked.Exchange(ref _consecutiveFailures, 0);
                Volatile.Write(ref _estimatedMemoryMb, initialMemoryMb);
                Volatile.Write(ref _lastMemoryQueryTimestamp, Stopwatch.GetTimestamp());
                entry.MonitorTask = Task.Run(() => MonitorStandbyEntryAsync(entry), CancellationToken.None);
                committedToPool = true;
            }
            finally
            {
                _gate.Release();
            }

            LogStandbyReady(_logger, computeSystemId, template.Id, initialMemoryMb, guestAgentReady: true);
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
        catch (OperationCanceledException)
        {
            _activityLog?.CompleteOperation(
                standbyOpId,
                ActivitySeverity.Info,
                SandvisorLocalizer.Format("Activity.StandbyCanceled", template.Name),
                titleKey: "Activity.StandbyCanceled",
                titleArgs: [template.Name],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"vmId={computeSystemId}\ntemplateId={template.Id}\nmode=WarmStandby\nnetwork={networkMode}\nstatus=Canceled"));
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
            // Complete VM/endpoint/VHDX teardown BEFORE clearing _isPreparing or arming bounded retry,
            // so retries and sandbox-exit recovery never collide with an in-progress teardown task.
            if (!committedToPool)
            {
                if (runtimeVmId != Guid.Empty)
                {
                    _guestControlClient.UnregisterVmSessionKey(runtimeVmId);
                }

                if (vmGuid != Guid.Empty && vmGuid != runtimeVmId)
                {
                    _guestControlClient.UnregisterVmSessionKey(vmGuid);
                }

                await TeardownVmResourcesAsync(
                    systemHandle,
                    computeSystemId,
                    endpoint,
                    ephemeralVhdxPath,
                    vmgsPath,
                    gpuDriverDiffVhdxPath).ConfigureAwait(false);
            }

            if (Volatile.Read(ref _replenishGeneration) == generation)
            {
                if (replenishFailure is not null)
                {
                    Volatile.Write(ref _lastFailedTemplateId, template.Id);
                    Volatile.Write(ref _lastError, FormatConciseStandbyError(replenishFailure));
                    Volatile.Write(ref _isPreparing, 0);
                    int failureCount = Interlocked.Increment(ref _consecutiveFailures);
                    ScheduleBoundedRetryIfEligible(generation, failureCount);
                }
                else
                {
                    Volatile.Write(ref _isPreparing, 0);
                }
            }
        }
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

        CancellationTokenSource? cts = _replenishCts;
        Task? task = _replenishTask;
        _replenishCts = null;
        _replenishTask = null;
        _replenishingTemplateId = null;
        _replenishingTemplateVhdxPath = null;
        _replenishingNetworkMode = null;
        _replenishingGpuMode = null;
        _replenishingGpuDriverCacheHash = null;
        _replenishingProcessorCount = null;
        _replenishingMemoryLimitMb = null;

        if (cts is not null)
        {
            await cts.CancelAsync().ConfigureAwait(false);
        }

        if (task is not null)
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

        cts?.Dispose();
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
            || _poolCts.IsCancellationRequested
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

        lock (_retryLock)
        {
            if (Volatile.Read(ref _disposed) != 0
                || _poolCts.IsCancellationRequested
                || Volatile.Read(ref _replenishGeneration) != failedGeneration)
            {
                return;
            }

            previousCts = _retryCts;
            var nextCts = CancellationTokenSource.CreateLinkedTokenSource(_poolCts.Token);
            _retryCts = nextCts;
            retryToken = nextCts.Token;
        }

        if (previousCts is not null)
        {
            try
            {
                previousCts.Cancel();
            }
            catch (ObjectDisposedException)
            {
                // Already disposed concurrently.
            }
            finally
            {
                previousCts.Dispose();
            }
        }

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
                        || Volatile.Read(ref _replenishGeneration) != failedGeneration)
                    {
                        return;
                    }

                    await ReconcileCoreAsync(fromAutomaticRetry: true, _poolCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // Expected when canceled by newer reconcile, disable, or pool disposal.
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
        await TeardownVmResourcesAsync(
            entry.Handle.SystemHandle,
            entry.Handle.ComputeSystemId,
            entry.Handle.NetworkEndpoint,
            entry.Handle.EphemeralVhdxPath,
            entry.Handle.VmgsPath,
            entry.Handle.GpuDriverDiffVhdxPath).ConfigureAwait(false);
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

    private void TryGrantParentChainAccess(string parentVhdxPath)
    {
        try
        {
            IReadOnlyList<string> chain = _vhdxManager.ResolveParentChain(parentVhdxPath);
            for (int i = 0; i < chain.Count; i++)
            {
                ComputeCore.GrantVmGroupAccess(chain[i]);
            }
        }
        catch (HcsOperationException ex)
        {
            LogStandbyParentAclWarning(_logger, parentVhdxPath, ex);
        }
        catch (IOException ex)
        {
            LogStandbyParentAclWarning(_logger, parentVhdxPath, ex);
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
        SandvisorStateDocument state)
    {
        IReadOnlyList<SoftwareTemplateRecord> compatibleTemplates =
            GuestEnvironmentCompatibility.GetCompatibleSealedTemplates(state);
        if (compatibleTemplates.Count == 0)
        {
            return (null, null);
        }

        SoftwareTemplateRecord? selected = null;

        if (!string.IsNullOrWhiteSpace(state.Settings.DefaultTemplateId))
        {
            for (int i = 0; i < compatibleTemplates.Count; i++)
            {
                SoftwareTemplateRecord candidate = compatibleTemplates[i];
                if (string.Equals(candidate.Id, state.Settings.DefaultTemplateId, StringComparison.OrdinalIgnoreCase)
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
        EventId = 1013,
        Level = LogLevel.Warning,
        Message = "Failed to sync VM group ACL on warm standby parent chain '{ParentVhdxPath}'.")]
    private static partial void LogStandbyParentAclWarning(
        ILogger logger,
        string parentVhdxPath,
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
}
