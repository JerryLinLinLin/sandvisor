using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Software;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Diagnostics;
using Sandvisor.Service.Networking;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxRuntimeCoordinator
{
    private sealed class SandboxAdmissionException(string message) : InvalidOperationException(message);

    private sealed class AppNotFoundInSandboxException(string message) : InvalidOperationException(message);

    private readonly record struct VmAdmissionEntry(
        string OwnerSid,
        long NonOvercommitMemoryMb,
        bool CountsTowardNonAdminConcurrencyLimit,
        string? LeftoverSandboxName = null);

    /// <summary>
    /// A virtual machine that did not end when its sandbox stopped.
    /// </summary>
    internal readonly record struct LeftoverVm(
        string SandboxId,
        string SandboxName,
        string ComputeSystemId,
        string VhdxPath,
        string? GpuDriverDiffVhdxPath,
        bool IsTemplateMaintenance,
        string? OwnerSid)
    {
        public static LeftoverVm FromSession(ActiveSandboxSession session) => new(
            session.SandboxId,
            session.Name,
            session.ComputeSystemId,
            session.VhdxPath,
            session.GpuDriverDiffVhdxPath,
            session.IsTemplateMaintenance,
            session.OwnerSid);
    }

    internal const int DefaultAgentUnresponsiveFailureThreshold = 7;

    internal const int MaxConcurrentRunningSandboxesPerNonAdminUser = 8;

    internal const int MaxDynamicSessionPlan9Mounts = 64;

    internal const int MaxVirtualPlan9FileMounts = 256;

    private const long HostMemoryReserveForNonOvercommitMb = 2048;

    private const string MaintenanceBorderAccentHex = "#FF9F0A";

    private const int MaxRetainedGuestLogFiles = 16;

    private const int MaxRetainedGuestLogsPerSandbox = 2;

    internal const string ForensicHoldDirectoryName = "ForensicHold";

    internal const int MaxForensicHoldEntries = 5;

    internal const long MaxForensicHoldTotalBytes = 20L * 1024 * 1024 * 1024;

    private const long NetworkMismatchMinHostEvents = 3;

    private const long NetworkMismatchMinHostUserDomainEvents = 2;

    private const ulong NetworkMismatchMinHcnEgressBytes = 65_536UL;

    private static readonly TimeSpan s_guestBootReadyTimeout = TimeSpan.FromSeconds(120);

    private static readonly TimeSpan s_processPollInterval = TimeSpan.FromMilliseconds(1500);

    private static readonly TimeSpan s_networkAuditCheckInterval = TimeSpan.FromSeconds(10);

    private static readonly TimeSpan s_networkAuditBootGracePeriod = TimeSpan.FromSeconds(15);

    private static readonly TimeSpan s_guestShutdownCommandTimeout = TimeSpan.FromSeconds(5);

    private static readonly TimeSpan s_gracefulShutdownTimeout = TimeSpan.FromSeconds(15);

    private static readonly TimeSpan s_vmResourceReleaseTimeout = TimeSpan.FromSeconds(15);

    private static readonly TimeSpan s_templateUnlockWaitTimeout = TimeSpan.FromSeconds(5);

    private static readonly TimeSpan s_templateUnlockPollInterval = TimeSpan.FromMilliseconds(200);

    private static readonly TimeSpan s_leftoverDiskMaxPollInterval = TimeSpan.FromSeconds(30);

    private static readonly TimeSpan s_guestDiagnosticsPullTimeout = TimeSpan.FromSeconds(3);

    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private static readonly HashSet<string> s_allowedLoopbackRailExecutables = new(
        ["Sandvisor.App.exe"],
        StringComparer.OrdinalIgnoreCase);

    private readonly string? _serviceImagePath;

    private readonly string? _serviceSignerThumbprint;

    private readonly bool _selfSignatureVerificationFailed;

    internal string? ServiceImagePath => _serviceImagePath;

    internal string? ServiceSignerThumbprint => _serviceSignerThumbprint;

    internal bool SelfSignatureVerificationFailed => _selfSignatureVerificationFailed;

    private readonly SandvisorConfigStore _configStore;

    private readonly HcsComputeManager _hcsComputeManager;

    private readonly HcnNetworkManager _hcnNetworkManager;

    private readonly VhdxManager _vhdxManager;

    private readonly GpuDriverCacheManager _gpuDriverCacheManager;

    private readonly VhdxOfflineDiffer _vhdxOfflineDiffer;

    private readonly TemplateDiskScan _templateDiskScan;

    private readonly WarmStandbyPool _warmStandbyPool;

    private readonly GuestControlClient _guestControlClient;
    private readonly SessionVpnManager _vpnManager;
    private readonly ILogger _logger;

    private readonly ActivityLogStore? _activityLog;

    private readonly TimeSpan _processPollInterval;

    private readonly TimeSpan _templateUnlockWaitTimeout;

    private readonly int _agentUnresponsiveFailureThreshold;

    private readonly Func<Guid, CancellationToken, Task<GuestActiveProcessProbeResult>> _probeActiveProcessesAsync;

    private readonly Func<ActiveSandboxSession, CancellationToken, Task<bool>>? _isHcsVmRunningOverrideAsync;

    private readonly Func<ActiveSandboxSession, CancellationToken, Task<string?>>? _waitForVmExitAsync;

    private readonly Func<CallerIdentityInfo, bool>? _isEffectiveAdmin;

    private Func<ActiveSandboxSession, CancellationToken, Task>? _pollTelemetryAsync;

    private Func<string, Guid, string, string?, CancellationToken, Task>? _runTelemetryStreamAsync;

    private Action<string, TelemetryNetworkEvent>? _recordHostNetworkEvent;

    private Action<string, TelemetrySecuritySignal>? _recordHostSecuritySignal;

    private Func<string, long>? _getMaxGuestNetworkSequence;

    private Func<string, long, long>? _countGuestNetworkEventsAfterSequence;

    private Func<string, long>? _getMaxHealthMetricId;

    private Func<string, long, long>? _getLatestGuestKernelNetworkObservedCount;

    private Func<string, Dictionary<string, CopiedInBaselineEntry>?>? _tryGetCopiedInBaselineFiles;

    private Func<string, IReadOnlyList<TelemetryFileEvent>, int>? _countUnreportedOfflineFiles;

    private Func<string, IReadOnlyList<OfflineRegistryDiffEntry>, int>? _countUnreportedOfflineRegistryPersistence;

    private Func<string, PersistentTelemetryWatchSeed?>? _tryGetPersistentWatchlistSeed;

    private Action<string>? _onSandboxTelemetryCleanup;

    private Action<TelemetryArchiveMetadata>? _onSandboxTelemetryArchive;

    private Action<string>? _onSandboxStopped;

    private Action<string>? _onSandboxRebooting;

    private Action<string, string?>? _onAgentRestarted;

    private Action<string, string?, string?, IReadOnlyList<CopiedInBaselineFile>>? _onCopiedInFilesRecorded;

    private Action? _onBackgroundDiskMutation;

    private Func<string, bool>? _hasActiveSoftwareJobForTemplate;

    private bool _defaultBehaviorMonitoringEnabled = true;

    private bool _defaultApiHookingEnabled;

    private int _debugLoggingEnabled;

    private int _activeCopyCount;

    private readonly ConcurrentDictionary<string, ActiveSandboxSession> _runningSessions =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentDictionary<string, TrackedCopyOperation> _activeCopyOperations =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly KeyedAsyncLock _sandboxLocks = new();

    private readonly KeyedAsyncLock _templateLocks = new();

    private readonly ConcurrentDictionary<string, int> _inFlightEphemeralLaunchesByTemplate =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly Lock _vmAdmissionLock = new();

    private readonly Dictionary<string, VmAdmissionEntry> _vmAdmissionLedger =
        new(StringComparer.OrdinalIgnoreCase);

    internal Func<long>? TotalHostMemoryMbOverride { get; set; }

    internal int ActiveSandboxLockEntryCount => _sandboxLocks.ActiveEntryCount;

    internal int ActiveTemplateLockEntryCount => _templateLocks.ActiveEntryCount;

    internal int ActiveVmAdmissionCount
    {
        get
        {
            lock (_vmAdmissionLock)
            {
                return _vmAdmissionLedger.Count;
            }
        }
    }

    internal GuestControlClient GuestControlClient => _guestControlClient;

    public SandboxRuntimeCoordinator(
        SandvisorConfigStore configStore,
        HcsComputeManager hcsComputeManager,
        HcnNetworkManager hcnNetworkManager,
        VhdxManager vhdxManager,
        WarmStandbyPool warmStandbyPool,
        GuestControlClient guestControlClient,
        ILogger logger,
        TimeSpan? processPollInterval = null,
        TimeSpan? templateUnlockWaitTimeout = null,
        Func<Guid, CancellationToken, Task<GuestControlResponse?>>? probeActiveProcessesAsync = null,
        ActivityLogStore? activityLog = null,
        Func<ActiveSandboxSession, CancellationToken, Task<string?>>? waitForVmExitAsync = null,
        Func<string?, string?, ResolvedHostVpnAdapter?>? vpnAdapterResolver = null,
        int agentUnresponsiveFailureThreshold = DefaultAgentUnresponsiveFailureThreshold,
        Func<CallerIdentityInfo, bool>? isEffectiveAdmin = null,
        Func<Guid, CancellationToken, Task<GuestActiveProcessProbeResult>>? typedProbeActiveProcessesAsync = null,
        Func<ActiveSandboxSession, CancellationToken, Task<bool>>? isHcsVmRunningAsync = null,
        GpuDriverCacheManager? gpuDriverCacheManager = null,
        VhdxOfflineDiffer? vhdxOfflineDiffer = null,
        TemplateDiskScan? templateDiskScan = null)
    {
        _configStore = configStore;
        _hcsComputeManager = hcsComputeManager;
        _hcnNetworkManager = hcnNetworkManager;
        _vhdxManager = vhdxManager;
        _gpuDriverCacheManager = gpuDriverCacheManager ?? new GpuDriverCacheManager(
            configStore.CacheDirectory,
            vhdxManager,
            new LoggerDiagnosticSinkAdapter(logger));
        _vhdxOfflineDiffer = vhdxOfflineDiffer ?? new VhdxOfflineDiffer();
        _templateDiskScan = templateDiskScan ?? TemplateSoftwareDiskScanner.ScanAsync;
        _warmStandbyPool = warmStandbyPool;
        _guestControlClient = guestControlClient;
        _logger = logger;
        _activityLog = activityLog;
        _processPollInterval = processPollInterval ?? s_processPollInterval;
        _templateUnlockWaitTimeout = templateUnlockWaitTimeout ?? s_templateUnlockWaitTimeout;
        _agentUnresponsiveFailureThreshold = Math.Max(1, agentUnresponsiveFailureThreshold);
        _probeActiveProcessesAsync = typedProbeActiveProcessesAsync
            ?? (probeActiveProcessesAsync is not null
                ? WrapLegacyProbeDelegate(probeActiveProcessesAsync)
                : _guestControlClient.ProbeActiveProcessesAsync);
        _isHcsVmRunningOverrideAsync = isHcsVmRunningAsync;
        _waitForVmExitAsync = waitForVmExitAsync;
        _isEffectiveAdmin = isEffectiveAdmin;
        _vpnManager = new SessionVpnManager(
            configStore,
            guestControlClient,
            vpnAdapterResolver ?? HostVpnAdapterDiscovery.ResolveAdapterBinding,
            OnHostVpnNetworkEvent,
            activityLog,
            logger);
        _serviceImagePath = Environment.ProcessPath;
        (_serviceSignerThumbprint, _selfSignatureVerificationFailed) =
            ServiceSelfIdentity.ResolveServiceSigner(_serviceImagePath);
    }

    public string? CurrentLaunchPhase =>
        Volatile.Read(ref _activeCopyCount) > 0
            ? "Copying"
            : _vpnManager.HasActiveSetup
                ? "ConfiguringVpn"
                : null;

    internal void AttachTelemetryPoller(Func<ActiveSandboxSession, CancellationToken, Task> pollTelemetryAsync)
    {
        ArgumentNullException.ThrowIfNull(pollTelemetryAsync);
        _pollTelemetryAsync = pollTelemetryAsync;
    }

    internal void AttachTelemetryStreamRunner(
        Func<string, Guid, string, string?, CancellationToken, Task> runTelemetryStreamAsync)
    {
        ArgumentNullException.ThrowIfNull(runTelemetryStreamAsync);
        _runTelemetryStreamAsync = runTelemetryStreamAsync;
    }

    internal void AttachHostTelemetrySinks(
        Action<string, TelemetryNetworkEvent> recordHostNetworkEvent,
        Action<string, TelemetrySecuritySignal> recordHostSecuritySignal)
    {
        ArgumentNullException.ThrowIfNull(recordHostNetworkEvent);
        ArgumentNullException.ThrowIfNull(recordHostSecuritySignal);
        _recordHostNetworkEvent = recordHostNetworkEvent;
        _recordHostSecuritySignal = recordHostSecuritySignal;
    }

    internal void AttachTelemetryAuditReaders(
        Func<string, long> getMaxGuestNetworkSequence,
        Func<string, long, long> countGuestNetworkEventsAfterSequence,
        Func<string, long> getMaxHealthMetricId,
        Func<string, long, long> getLatestGuestKernelNetworkObservedCount,
        Func<string, Dictionary<string, CopiedInBaselineEntry>?> tryGetCopiedInBaselineFiles,
        Func<string, IReadOnlyList<TelemetryFileEvent>, int> countUnreportedOfflineFiles,
        Func<string, PersistentTelemetryWatchSeed?>? tryGetPersistentWatchlistSeed = null,
        Func<string, IReadOnlyList<OfflineRegistryDiffEntry>, int>? countUnreportedOfflineRegistryPersistence = null)
    {
        ArgumentNullException.ThrowIfNull(getMaxGuestNetworkSequence);
        ArgumentNullException.ThrowIfNull(countGuestNetworkEventsAfterSequence);
        ArgumentNullException.ThrowIfNull(getMaxHealthMetricId);
        ArgumentNullException.ThrowIfNull(getLatestGuestKernelNetworkObservedCount);
        ArgumentNullException.ThrowIfNull(tryGetCopiedInBaselineFiles);
        ArgumentNullException.ThrowIfNull(countUnreportedOfflineFiles);
        _getMaxGuestNetworkSequence = getMaxGuestNetworkSequence;
        _countGuestNetworkEventsAfterSequence = countGuestNetworkEventsAfterSequence;
        _getMaxHealthMetricId = getMaxHealthMetricId;
        _getLatestGuestKernelNetworkObservedCount = getLatestGuestKernelNetworkObservedCount;
        _tryGetCopiedInBaselineFiles = tryGetCopiedInBaselineFiles;
        _countUnreportedOfflineFiles = countUnreportedOfflineFiles;
        _tryGetPersistentWatchlistSeed = tryGetPersistentWatchlistSeed;
        _countUnreportedOfflineRegistryPersistence = countUnreportedOfflineRegistryPersistence;
    }

    internal void AttachTelemetryCleanup(Action<string> cleanupSandboxTelemetry)
    {
        ArgumentNullException.ThrowIfNull(cleanupSandboxTelemetry);
        _onSandboxTelemetryCleanup = cleanupSandboxTelemetry;
    }

    internal void AttachTelemetryArchive(Action<TelemetryArchiveMetadata> archiveSandboxTelemetry)
    {
        ArgumentNullException.ThrowIfNull(archiveSandboxTelemetry);
        _onSandboxTelemetryArchive = archiveSandboxTelemetry;
    }

    internal void AttachSoftwareJobGuard(Func<string, bool> hasActiveSoftwareJobForTemplate)
    {
        ArgumentNullException.ThrowIfNull(hasActiveSoftwareJobForTemplate);
        _hasActiveSoftwareJobForTemplate = hasActiveSoftwareJobForTemplate;
    }

    internal void AttachTelemetrySessionLifecycleHooks(
        Action<string> onSandboxStopped,
        Action<string, string?> onAgentRestarted,
        Action<string>? onSandboxRebooting = null)
    {
        ArgumentNullException.ThrowIfNull(onSandboxStopped);
        ArgumentNullException.ThrowIfNull(onAgentRestarted);
        _onSandboxStopped = onSandboxStopped;
        _onAgentRestarted = onAgentRestarted;
        _onSandboxRebooting = onSandboxRebooting;
    }

    internal void AttachBackgroundDiskMutationHook(Action onBackgroundDiskMutation)
    {
        ArgumentNullException.ThrowIfNull(onBackgroundDiskMutation);
        _onBackgroundDiskMutation = onBackgroundDiskMutation;
    }

    internal void AttachTelemetryCopiedInFilesHook(
        Action<string, string?, string?, IReadOnlyList<CopiedInBaselineFile>> onCopiedInFilesRecorded)
    {
        ArgumentNullException.ThrowIfNull(onCopiedInFilesRecorded);
        _onCopiedInFilesRecorded = onCopiedInFilesRecorded;
    }

    public async Task<IpcResponse> HandleUnmountSessionShareAsync(
        string requestId,
        string? sandboxId,
        string? shareId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || string.IsNullOrWhiteSpace(shareId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedSandboxId = sandboxId.Trim();
        string trimmedShareId = shareId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedSandboxId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedSandboxId);
        }

        using IDisposable sandboxLock = await AcquireSandboxLockAsync(trimmedSandboxId, cancellationToken)
            .ConfigureAwait(false);
        {
            if (!_runningSessions.TryGetValue(trimmedSandboxId, out ActiveSandboxSession? session))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", trimmedSandboxId),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (!IsAuthorizedForSession(caller, session))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            if (session.State == SandboxInstanceState.Restarting)
            {
                return ServiceRequestHelpers.SandboxRestartingResponse(requestId, session.Name);
            }

            if (session.AgentHealth != GuestAgentHealth.Healthy)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            await session.SessionLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                string? unmountedHostPath = null;

                // 1. Check transient HCS Plan 9 folder mounts.
                IReadOnlyList<ActivePlan9Mount> extraMounts = session.GetExtraPlan9MountsSnapshot();
                ActivePlan9Mount? matchedFolderMount = null;
                for (int i = 0; i < extraMounts.Count; i++)
                {
                    if (string.Equals(extraMounts[i].RuleId, trimmedShareId, StringComparison.OrdinalIgnoreCase)
                        || string.Equals(extraMounts[i].Share.Name, trimmedShareId, StringComparison.OrdinalIgnoreCase))
                    {
                        matchedFolderMount = extraMounts[i];
                        break;
                    }
                }

                if (matchedFolderMount is not null)
                {
                    try
                    {
                        await _guestControlClient
                            .UnmountPlan9ShareAsync(session.RuntimeVmId, matchedFolderMount.GuestMountPoint, cancellationToken)
                            .ConfigureAwait(false);
                    }
                    catch (InvalidOperationException)
                    {
                        // Guest share may already have been unmounted; continue cleaning up host HCS share.
                    }

                    await _hcsComputeManager.RemovePlan9ShareRuntimeAsync(
                        session.SystemHandle,
                        matchedFolderMount.Share,
                        session.ComputeSystemId,
                        cancellationToken).ConfigureAwait(false);
                    _ = session.RemoveExtraPlan9Mount(trimmedShareId);
                    unmountedHostPath = matchedFolderMount.ConfiguredHostPath ?? matchedFolderMount.HostPath;
                }
                else
                {
                    // 2. Check transient T2 virtual read-only file mounts.
                    IReadOnlyList<ActiveVirtualPlan9Mount> virtualMounts = session.GetVirtualPlan9MountsSnapshot();
                    ActiveVirtualPlan9Mount? matchedVirtual = null;
                    for (int i = 0; i < virtualMounts.Count; i++)
                    {
                        if (!virtualMounts[i].IsProfileRule
                            && string.Equals(virtualMounts[i].ShareId, trimmedShareId, StringComparison.OrdinalIgnoreCase))
                        {
                            matchedVirtual = virtualMounts[i];
                            break;
                        }
                    }

                    if (matchedVirtual is null)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SessionShareNotFound", trimmedShareId, session.Name));
                    }

                    await UnmountVirtualPlan9EntryOnSessionAsync(session, matchedVirtual, cancellationToken)
                        .ConfigureAwait(false);
                    unmountedHostPath = matchedVirtual.ConfiguredHostPath ?? matchedVirtual.HostPath;
                }

                string itemLabel = Path.GetFileName(Path.TrimEndingDirectorySeparator(unmountedHostPath ?? trimmedShareId));
                if (string.IsNullOrWhiteSpace(itemLabel))
                {
                    itemLabel = unmountedHostPath ?? trimmedShareId;
                }

                _activityLog?.Record(
                    ActivityCategory.Sandbox,
                    ActivitySeverity.Info,
                    SandvisorLocalizer.Format("Activity.SessionShareUnmounted", itemLabel, session.Name),
                    unmountedHostPath,
                    session.SandboxId,
                    titleKey: "Activity.SessionShareUnmounted",
                    titleArgs: [itemLabel, session.Name],
                    ownerSid: session.IsTemplateMaintenance ? null : session.OwnerSid);

                return new IpcResponse(
                    RequestId: requestId,
                    Success: true,
                    LaunchedSandbox: session.ToRunningInfo());
            }
            finally
            {
                session.SessionLock.Release();
            }
        }
    }

    internal bool DefaultBehaviorMonitoringEnabled => Volatile.Read(ref _defaultBehaviorMonitoringEnabled);

    internal bool DefaultApiHookingEnabled => Volatile.Read(ref _defaultApiHookingEnabled);

    internal bool IsDebugLoggingEnabled => Volatile.Read(ref _debugLoggingEnabled) != 0;

    internal void SetDefaultBehaviorMonitoringEnabled(bool enabled)
    {
        Volatile.Write(ref _defaultBehaviorMonitoringEnabled, enabled);
    }

    internal void SetDefaultApiHookingEnabled(bool enabled)
    {
        Volatile.Write(ref _defaultApiHookingEnabled, enabled);
    }

    internal void SetDebugLoggingEnabled(bool enabled)
    {
        Volatile.Write(ref _debugLoggingEnabled, enabled ? 1 : 0);
    }

    public async Task SyncRunningSessionsDebugLoggingAsync(
        bool debugEnabled,
        CancellationToken cancellationToken = default)
    {
        foreach (ActiveSandboxSession session in _runningSessions.Values)
        {
            if (session.IsTemplateMaintenance
                || session.State == SandboxInstanceState.Restarting
                || session.RuntimeVmId == Guid.Empty
                || session.AgentHealth != GuestAgentHealth.Healthy)
            {
                continue;
            }

            _ = await _guestControlClient.ConfigureTelemetryAsync(
                session.RuntimeVmId,
                telemetryEnabled: null,
                trackInteractiveShellChildren: null,
                watchLaunchPaths: null,
                debugLoggingEnabled: debugEnabled,
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task TryCollectAndPersistRunningGuestDiagnosticsAsync(
        CancellationToken cancellationToken = default)
    {
        foreach (ActiveSandboxSession session in _runningSessions.Values)
        {
            if (session.State == SandboxInstanceState.Restarting
                || session.RuntimeVmId == Guid.Empty
                || session.AgentHealth != GuestAgentHealth.Healthy)
            {
                continue;
            }

            await TryCollectAndPersistGuestDiagnosticsAsync(
                session.SandboxId,
                session.RuntimeVmId,
                forcePersist: true,
                reason: "export",
                cancellationToken).ConfigureAwait(false);
        }
    }

    internal async Task TryCollectAndPersistGuestDiagnosticsAsync(
        string sandboxId,
        Guid runtimeVmId,
        bool forcePersist,
        string reason,
        CancellationToken cancellationToken = default)
    {
        if (runtimeVmId == Guid.Empty || string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        string? diagnosticsLog;
        try
        {
            diagnosticsLog = await _guestControlClient.TryGetDiagnosticsAsync(
                runtimeVmId,
                s_guestDiagnosticsPullTimeout,
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogGuestDiagnosticsPullError(_logger, sandboxId, runtimeVmId, reason, ex);
            return;
        }

        if (string.IsNullOrWhiteSpace(diagnosticsLog))
        {
            return;
        }

        bool hasWarningsOrErrors = ContainsWarningOrErrorTag(diagnosticsLog);
        if (!forcePersist && !IsDebugLoggingEnabled && !hasWarningsOrErrors)
        {
            return;
        }

        string logsDir = DiagnosticLogPaths.GetServiceLogsDirectory(_configStore.DataRootPath);
        string safeToken = DiagnosticLogPaths.SanitizeFileToken(sandboxId, "sandbox");
        string stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss-fff", CultureInfo.InvariantCulture);
        string targetPath = Path.Combine(logsDir, $"guest-{safeToken}-{stamp}.log");

        var content = new StringBuilder(diagnosticsLog.Length + 256);
        content.AppendLine(string.Create(
            CultureInfo.InvariantCulture,
            $"# Sandvisor Guest Diagnostics | CapturedAtUtc={DateTimeOffset.UtcNow:O} | SandboxId={sandboxId} | RuntimeVmId={runtimeVmId:D} | Reason={reason}"));
        content.AppendLine(diagnosticsLog);

        try
        {
            Directory.CreateDirectory(logsDir);
            await File.WriteAllTextAsync(targetPath, content.ToString(), s_utf8NoBom, cancellationToken)
                .ConfigureAwait(false);
            PruneExactGuestSandboxLogs(logsDir, safeToken, MaxRetainedGuestLogsPerSandbox);
            RollingDiagnosticLogger.PrunePrefixFiles(logsDir, "guest", MaxRetainedGuestLogFiles);
            LogGuestDiagnosticsPersisted(_logger, sandboxId, reason, targetPath, content.Length);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogGuestDiagnosticsPersistFailed(_logger, sandboxId, targetPath, ex);
        }
    }

    internal static void PruneExactGuestSandboxLogs(string logsDir, string safeToken, int maxFilesToKeep)
    {
        if (string.IsNullOrWhiteSpace(logsDir)
            || string.IsNullOrWhiteSpace(safeToken)
            || maxFilesToKeep <= 0
            || !Directory.Exists(logsDir))
        {
            return;
        }

        string exactPrefix = $"guest-{safeToken}-";
        try
        {
            string[] files = Directory.GetFiles(logsDir, $"{exactPrefix}*.log", SearchOption.TopDirectoryOnly);
            var matched = new List<(string Path, DateTime LastWriteUtc)>(files.Length);
            for (int i = 0; i < files.Length; i++)
            {
                string fileName = Path.GetFileName(files[i]);
                if (!IsExactTimestampedGuestLogFileName(fileName, exactPrefix))
                {
                    continue;
                }

                try
                {
                    matched.Add((files[i], File.GetLastWriteTimeUtc(files[i])));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }

            if (matched.Count <= maxFilesToKeep)
            {
                return;
            }

            matched.Sort(static (left, right) => right.LastWriteUtc.CompareTo(left.LastWriteUtc));
            for (int i = maxFilesToKeep; i < matched.Count; i++)
            {
                try
                {
                    File.Delete(matched[i].Path);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static bool IsExactTimestampedGuestLogFileName(string fileName, string exactPrefix)
    {
        // Format: guest-<safeToken>-yyyyMMdd-HHmmss-fff.log (timestamp suffix is 19 chars + ".log" = 23 chars).
        const int TimestampLength = 19;
        const string Extension = ".log";
        if (fileName.Length != exactPrefix.Length + TimestampLength + Extension.Length
            || !fileName.StartsWith(exactPrefix, StringComparison.OrdinalIgnoreCase)
            || !fileName.EndsWith(Extension, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        ReadOnlySpan<char> stamp = fileName.AsSpan(exactPrefix.Length, TimestampLength);
        return stamp[8] == '-'
            && stamp[15] == '-'
            && IsAllAsciiDigits(stamp[..8])
            && IsAllAsciiDigits(stamp.Slice(9, 6))
            && IsAllAsciiDigits(stamp.Slice(16, 3));
    }

    private static bool IsAllAsciiDigits(ReadOnlySpan<char> span)
    {
        for (int i = 0; i < span.Length; i++)
        {
            if (!char.IsAsciiDigit(span[i]))
            {
                return false;
            }
        }

        return true;
    }

    private static bool ContainsWarningOrErrorTag(string diagnosticsLog)
    {
        return diagnosticsLog.Contains("[WRN]", StringComparison.Ordinal)
            || diagnosticsLog.Contains("[ERR]", StringComparison.Ordinal)
            || diagnosticsLog.Contains("[CRT]", StringComparison.Ordinal);
    }

    public async Task SetRunningSessionTelemetryEnabledAsync(
        ActiveSandboxSession session,
        bool enabled,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (session.State == SandboxInstanceState.Restarting)
        {
            throw new InvalidOperationException(
                SandvisorLocalizer.Format("ServiceErr.SandboxRestarting", session.Name));
        }

        if (session.AgentHealth != GuestAgentHealth.Healthy)
        {
            throw new InvalidOperationException(
                SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name));
        }

        session.IsTelemetryEnabled = enabled;
        bool? nextApiHooking = enabled ? null : false;
        if (!enabled)
        {
            session.IsApiHookingEnabled = false;
        }

        if (session.IsTemplateMaintenance || session.RuntimeVmId == Guid.Empty)
        {
            return;
        }

        _ = await _guestControlClient.ConfigureTelemetryAsync(
            session.RuntimeVmId,
            telemetryEnabled: enabled,
            trackInteractiveShellChildren: null,
            watchLaunchPaths: null,
            enableApiHooking: nextApiHooking,
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task<bool> SetRunningSessionApiHookingEnabledAsync(
        ActiveSandboxSession session,
        bool enabled,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (session.State == SandboxInstanceState.Restarting)
        {
            throw new InvalidOperationException(
                SandvisorLocalizer.Format("ServiceErr.SandboxRestarting", session.Name));
        }

        if (session.AgentHealth != GuestAgentHealth.Healthy)
        {
            throw new InvalidOperationException(
                SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name));
        }

        if (session.IsTemplateMaintenance)
        {
            session.IsApiHookingEnabled = false;
            return false;
        }

        bool effectiveEnabled = enabled && session.IsTelemetryEnabled;
        if (session.RuntimeVmId == Guid.Empty)
        {
            session.IsApiHookingEnabled = effectiveEnabled;
            return true;
        }

        if (effectiveEnabled && !session.IsGuestAgentUpToDate)
        {
            LogHookBinaryDeploySkippedOutdatedAgent(_logger, session.SandboxId, "live-toggle");
            session.IsApiHookingEnabled = false;
            return false;
        }

        if (effectiveEnabled)
        {
            string hookStagingDirectory = await ResolveOrAssignHookStagingDirectoryForSessionAsync(
                session,
                cancellationToken).ConfigureAwait(false);
            await _guestControlClient.DeployHookBinariesBestEffortAsync(
                    session.RuntimeVmId,
                    session.SandboxId,
                    hookStagingDirectory,
                    cancellationToken)
                .ConfigureAwait(false);
        }

        bool configured = await _guestControlClient.ConfigureTelemetryAsync(
            session.RuntimeVmId,
            telemetryEnabled: null,
            trackInteractiveShellChildren: null,
            watchLaunchPaths: null,
            enableApiHooking: effectiveEnabled,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (configured)
        {
            session.IsApiHookingEnabled = effectiveEnabled;
        }

        return configured;
    }

    public Task<IDisposable> AcquireSandboxLockAsync(string sandboxId, CancellationToken cancellationToken = default)
    {
        return _sandboxLocks.AcquireAsync(sandboxId, cancellationToken);
    }

    public Task<IDisposable> AcquireTemplateLockAsync(string templateId, CancellationToken cancellationToken = default)
    {
        return _templateLocks.AcquireAsync(templateId, cancellationToken);
    }

    public Task<IDisposable> AcquireSandboxLocksAsync(
        IEnumerable<string> sandboxIds,
        CancellationToken cancellationToken = default)
    {
        return _sandboxLocks.AcquireAllAsync(sandboxIds, cancellationToken);
    }

    public Task<IDisposable> AcquireTemplateLocksAsync(
        IEnumerable<string> templateIds,
        CancellationToken cancellationToken = default)
    {
        return _templateLocks.AcquireAllAsync(templateIds, cancellationToken);
    }

    private long GetTotalHostPhysicalMemoryMb()
    {
        if (TotalHostMemoryMbOverride is not null)
        {
            return Math.Max(0, TotalHostMemoryMbOverride());
        }

        long totalBytes = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes;
        return totalBytes > 0 ? totalBytes / (1024L * 1024L) : 0;
    }

    internal bool CanReserveVmAdmission(
        string ownerSid,
        bool isAdminCaller,
        bool isTemplateMaintenance,
        ResourceQuotaSettings resources,
        out string? rejectionMessage)
    {
        rejectionMessage = null;
        if (isTemplateMaintenance)
        {
            return true;
        }

        long requestedNonOvercommitMb = resources.AllowMemoryOvercommit
            ? 0
            : Math.Clamp(resources.MemoryLimitMb, SandboxStorageCoordinator.MinSandboxMemoryMb, SandboxStorageCoordinator.MaxSandboxMemoryMb);

        lock (_vmAdmissionLock)
        {
            return CanReserveVmAdmissionLocked(ownerSid, isAdminCaller, requestedNonOvercommitMb, out rejectionMessage);
        }
    }

    internal bool TryReserveVmAdmission(
        string sandboxId,
        string ownerSid,
        bool isAdminCaller,
        bool isTemplateMaintenance,
        ResourceQuotaSettings resources,
        out string? rejectionMessage)
    {
        rejectionMessage = null;
        if (isTemplateMaintenance)
        {
            return true;
        }

        long requestedNonOvercommitMb = resources.AllowMemoryOvercommit
            ? 0
            : Math.Clamp(resources.MemoryLimitMb, SandboxStorageCoordinator.MinSandboxMemoryMb, SandboxStorageCoordinator.MaxSandboxMemoryMb);

        lock (_vmAdmissionLock)
        {
            if (_vmAdmissionLedger.TryGetValue(sandboxId, out VmAdmissionEntry existing)
                && existing.LeftoverSandboxName is { } name)
            {
                rejectionMessage = SandvisorLocalizer.Format("ServiceErr.SandboxStillUsesMemory", name);
                return false;
            }

            if (!CanReserveVmAdmissionLocked(ownerSid, isAdminCaller, requestedNonOvercommitMb, out rejectionMessage))
            {
                return false;
            }

            _vmAdmissionLedger[sandboxId] = new VmAdmissionEntry(
                OwnerSid: ownerSid,
                NonOvercommitMemoryMb: requestedNonOvercommitMb,
                CountsTowardNonAdminConcurrencyLimit: !isAdminCaller);
            return true;
        }
    }

    private bool CanReserveVmAdmissionLocked(
        string ownerSid,
        bool isAdminCaller,
        long requestedNonOvercommitMb,
        out string? rejectionMessage)
    {
        rejectionMessage = null;
        if (!isAdminCaller)
        {
            int callerActiveCount = 0;
            foreach (VmAdmissionEntry entry in _vmAdmissionLedger.Values)
            {
                if (entry.CountsTowardNonAdminConcurrencyLimit
                    && string.Equals(entry.OwnerSid, ownerSid, StringComparison.OrdinalIgnoreCase))
                {
                    callerActiveCount++;
                }
            }

            if (callerActiveCount >= MaxConcurrentRunningSandboxesPerNonAdminUser)
            {
                rejectionMessage = string.Create(
                    CultureInfo.InvariantCulture,
                    $"Maximum concurrent running sandbox limit ({MaxConcurrentRunningSandboxesPerNonAdminUser}) reached for this user.");
                return false;
            }
        }

        if (requestedNonOvercommitMb > 0)
        {
            long totalHostPhysicalMb = GetTotalHostPhysicalMemoryMb();
            long maxNonOvercommitBudgetMb = Math.Max(0, totalHostPhysicalMb - HostMemoryReserveForNonOvercommitMb);
            long activeNonOvercommitMb = 0;
            foreach (VmAdmissionEntry entry in _vmAdmissionLedger.Values)
            {
                activeNonOvercommitMb += entry.NonOvercommitMemoryMb;
            }

            if (totalHostPhysicalMb > 0 && activeNonOvercommitMb + requestedNonOvercommitMb > maxNonOvercommitBudgetMb)
            {
                rejectionMessage = string.Create(
                    CultureInfo.InvariantCulture,
                    $"Insufficient host memory reserve for non-overcommitted sandbox ({requestedNonOvercommitMb} MB requested; {activeNonOvercommitMb} MB committed; {maxNonOvercommitBudgetMb} MB budget).");
                return false;
            }
        }

        return true;
    }

    internal bool TryUpdateVmAdmission(
        string sandboxId,
        bool isTemplateMaintenance,
        ResourceQuotaSettings newResources,
        out string? rejectionMessage)
    {
        rejectionMessage = null;
        if (isTemplateMaintenance || string.IsNullOrWhiteSpace(sandboxId))
        {
            return true;
        }

        long requestedNonOvercommitMb = newResources.AllowMemoryOvercommit
            ? 0
            : Math.Clamp(newResources.MemoryLimitMb, SandboxStorageCoordinator.MinSandboxMemoryMb, SandboxStorageCoordinator.MaxSandboxMemoryMb);

        lock (_vmAdmissionLock)
        {
            if (!_vmAdmissionLedger.TryGetValue(sandboxId, out VmAdmissionEntry existing))
            {
                return true;
            }

            if (requestedNonOvercommitMb > 0)
            {
                long totalHostPhysicalMb = GetTotalHostPhysicalMemoryMb();
                long maxNonOvercommitBudgetMb = Math.Max(0, totalHostPhysicalMb - HostMemoryReserveForNonOvercommitMb);
                long otherNonOvercommitMb = 0;
                foreach (KeyValuePair<string, VmAdmissionEntry> kvp in _vmAdmissionLedger)
                {
                    if (!string.Equals(kvp.Key, sandboxId, StringComparison.OrdinalIgnoreCase))
                    {
                        otherNonOvercommitMb += kvp.Value.NonOvercommitMemoryMb;
                    }
                }

                if (totalHostPhysicalMb > 0 && otherNonOvercommitMb + requestedNonOvercommitMb > maxNonOvercommitBudgetMb)
                {
                    rejectionMessage = string.Create(
                        CultureInfo.InvariantCulture,
                        $"Insufficient host memory reserve for non-overcommitted sandbox ({requestedNonOvercommitMb} MB requested; {otherNonOvercommitMb} MB committed; {maxNonOvercommitBudgetMb} MB budget).");
                    return false;
                }
            }

            _vmAdmissionLedger[sandboxId] = existing with { NonOvercommitMemoryMb = requestedNonOvercommitMb };
            return true;
        }
    }

    /// <summary>
    /// Keeps the memory of a sandbox reserved, and the sandbox from starting, while its last virtual machine still
    /// runs. A start would find the disk in use, and take a saved state that it cannot restore for a broken one.
    /// </summary>
    internal void HoldVmAdmissionForLeftoverVm(string sandboxId, string sandboxName)
    {
        lock (_vmAdmissionLock)
        {
            if (_vmAdmissionLedger.TryGetValue(sandboxId, out VmAdmissionEntry existing))
            {
                _vmAdmissionLedger[sandboxId] = existing with { LeftoverSandboxName = sandboxName };
            }
        }
    }

    internal void ReleaseVmAdmission(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        lock (_vmAdmissionLock)
        {
            _vmAdmissionLedger.Remove(sandboxId);
        }
    }

    public static string GetMaintenanceSandboxId(string templateId)
    {
        return $"maint-{templateId}";
    }

    public bool IsRunning(string sandboxId)
    {
        return _runningSessions.ContainsKey(sandboxId);
    }

    public bool TryGetRunningSession(string sandboxId, out ActiveSandboxSession? session)
    {
        return _runningSessions.TryGetValue(sandboxId, out session);
    }

    public bool IsTemplateInMaintenance(string templateId)
    {
        return _runningSessions.ContainsKey(GetMaintenanceSandboxId(templateId));
    }

    public IReadOnlyList<string> GetDependentSandboxNames(SandvisorStateDocument state, string templateId)
    {
        var names = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            SandboxProfile sandbox = state.Sandboxes[i];
            if (string.Equals(sandbox.TemplateId, templateId, StringComparison.OrdinalIgnoreCase)
                && seen.Add(sandbox.Name))
            {
                names.Add(sandbox.Name);
            }
        }

        foreach (ActiveSandboxSession session in _runningSessions.Values)
        {
            if (session.IsTemplateMaintenance
                && string.Equals(session.MaintenanceTemplateId, templateId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (string.Equals(session.TemplateId, templateId, StringComparison.OrdinalIgnoreCase)
                && seen.Add(session.Name))
            {
                names.Add(session.Name);
            }
        }

        if (_inFlightEphemeralLaunchesByTemplate.TryGetValue(templateId, out int inFlightCount) && inFlightCount > 0)
        {
            names.Add("Launching Sandbox");
        }

        return names;
    }

    public IReadOnlyList<string> GetRunningDependentSessionNames(IReadOnlyCollection<string> templateIds)
    {
        ArgumentNullException.ThrowIfNull(templateIds);
        if (templateIds.Count == 0)
        {
            return [];
        }

        HashSet<string> targetSet = templateIds as HashSet<string>
            ?? new HashSet<string>(templateIds, StringComparer.OrdinalIgnoreCase);

        var names = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (ActiveSandboxSession session in _runningSessions.Values)
        {
            bool matchesTemplate = !string.IsNullOrWhiteSpace(session.TemplateId)
                && targetSet.Contains(session.TemplateId);
            bool matchesMaintenance = session.IsTemplateMaintenance
                && !string.IsNullOrWhiteSpace(session.MaintenanceTemplateId)
                && targetSet.Contains(session.MaintenanceTemplateId);

            if ((matchesTemplate || matchesMaintenance) && seen.Add(session.Name))
            {
                names.Add(session.Name);
            }
        }

        foreach (string tid in targetSet)
        {
            if (_inFlightEphemeralLaunchesByTemplate.TryGetValue(tid, out int inFlightCount) && inFlightCount > 0)
            {
                names.Add("Launching Sandbox");
                break;
            }
        }

        return names;
    }

    public IReadOnlyList<RunningSandboxInfo> GetRunningSandboxesSnapshot()
    {
        var results = new List<RunningSandboxInfo>(_runningSessions.Count);
        foreach (ActiveSandboxSession session in _runningSessions.Values)
        {
            results.Add(session.ToRunningInfo());
        }

        return results;
    }

    public IReadOnlyList<RunningSandboxInfo> GetRunningSandboxesSnapshotForCaller(
        CallerIdentityInfo caller,
        bool isAdmin,
        out bool hasOtherUsersRunning)
    {
        return GetRunningSandboxesSnapshotForCaller(caller, isAdmin, out hasOtherUsersRunning, out _);
    }

    public IReadOnlyList<RunningSandboxInfo> GetRunningSandboxesSnapshotForCaller(
        CallerIdentityInfo caller,
        bool isAdmin,
        out bool hasOtherUsersRunning,
        out bool hasActiveTemplateMaintenance)
    {
        return GetRunningSandboxesSnapshotForCaller(
            caller,
            isAdmin,
            out hasOtherUsersRunning,
            out hasActiveTemplateMaintenance,
            out _);
    }

    public IReadOnlyList<RunningSandboxInfo> GetRunningSandboxesSnapshotForCaller(
        CallerIdentityInfo caller,
        bool isAdmin,
        out bool hasOtherUsersRunning,
        out bool hasActiveTemplateMaintenance,
        out bool hasRestartingTemplateMaintenance,
        IReadOnlyList<SandboxAppEntry>? savedApps = null)
    {
        ArgumentNullException.ThrowIfNull(caller);

        hasOtherUsersRunning = false;
        hasActiveTemplateMaintenance = false;
        hasRestartingTemplateMaintenance = false;
        Dictionary<string, string> savedIdsByAutoId = SandboxAppIdentity.MapAutoIdsToSavedApps(savedApps, caller.Sid);
        var results = new List<RunningSandboxInfo>(_runningSessions.Count);
        foreach (ActiveSandboxSession session in _runningSessions.Values)
        {
            if (session.IsTemplateMaintenance)
            {
                hasActiveTemplateMaintenance = true;
                if (session.State == SandboxInstanceState.Restarting)
                {
                    hasRestartingTemplateMaintenance = true;
                }

                if (isAdmin)
                {
                    results.Add(session.ToRunningInfo());
                }

                continue;
            }

            bool ownedByCaller = HostEnvironmentService.IsOwnedByCaller(session.OwnerSid, caller.Sid);
            if (!ownedByCaller)
            {
                hasOtherUsersRunning = true;
            }

            if (ownedByCaller)
            {
                results.Add(SandboxAppIdentity.WithSavedAppIds(session.ToRunningInfo(), savedIdsByAutoId));
            }
            else if (isAdmin)
            {
                // An auto ID is the same for every Windows user. Without the IDs, this sandbox cannot count as a running
                // instance of the administrator's own app.
                results.Add(session.ToRunningInfo() with { LaunchedAppId = null, ActiveAppIds = null });
            }
        }

        return results;
    }

    /// <summary>
    /// Templates whose editor VM is running. Callers without admin access cannot see these sessions themselves.
    /// </summary>
    public IReadOnlyList<string> GetEditingTemplateIds() =>
    [
        .. _runningSessions.Values
            .Where(static session => session.IsTemplateMaintenance)
            .Select(static session => session.MaintenanceTemplateId)
            .OfType<string>(),
    ];

    internal async Task<HcsPlan9Share> AddUserPlan9ShareWithCallerLockAsync(
        SafeHcsSystemHandle systemHandle,
        string computeSystemId,
        HcsPlan9Share share,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken,
        Action<string, SafeKernelHandle, string?>? onRestrictedTokenRetained = null)
    {
        ArgumentNullException.ThrowIfNull(systemHandle);
        ArgumentException.ThrowIfNullOrWhiteSpace(computeSystemId);
        ArgumentNullException.ThrowIfNull(share);
        ArgumentNullException.ThrowIfNull(caller);

        bool isReadOnly = (share.Flags & (int)HcsPlan9ShareFlags.ReadOnly) != 0;

        (SafeFileHandle lockedDirHandle, string finalPath) = SafeHostFileAccess.OpenDirectoryHandleLockedNoReparseAsCaller(
            caller,
            share.Path,
            requireWriteAccess: !isReadOnly);

        using (lockedDirHandle)
        {
            string? callerProfile = ProcessTokenHelper.TryResolveCallerUserProfileDirectory(caller);
            HostPathPolicyEvaluation policy = HostPathMappingPolicy.Evaluate(
                finalPath,
                isFile: false,
                isReadOnly ? FileDeliveryMode.MapReadOnly : FileDeliveryMode.MapReadWrite,
                dataRootPath: _configStore.DataRootPath,
                callerUserProfilePath: callerProfile);
            if (policy.IsBlocked)
            {
                throw new UnauthorizedAccessException(
                    policy.Message ?? SandvisorLocalizer.Format("ServiceErr.PathBlockedSystem", finalPath));
            }

            if (!ProcessTokenHelper.TryOpenVerifiedCallerPrimaryToken(caller, out SafeKernelHandle callerToken)
                || callerToken.IsInvalid)
            {
                callerToken.Dispose();
                throw new UnauthorizedAccessException(
                    "Unable to verify caller identity token for host folder sharing.");
            }

            HcsPlan9Share lockedShare = share with { Path = finalPath };
            using (callerToken)
            {
                if (!ProcessTokenHelper.TryCreatePrivilegeStrippedPlan9Token(
                        callerToken,
                        out SafeKernelHandle restrictedPlan9Token)
                    || restrictedPlan9Token.IsInvalid)
                {
                    restrictedPlan9Token.Dispose();
                    throw new UnauthorizedAccessException(
                        "Unable to create privilege-stripped caller identity token for host folder sharing.");
                }

                bool tokenRetainedByCaller = false;
                try
                {
                    await _hcsComputeManager.AddPlan9ShareRuntimeAsync(
                        systemHandle,
                        lockedShare,
                        computeSystemId,
                        identityToken: restrictedPlan9Token.DangerousGetHandle(),
                        cancellationToken: cancellationToken).ConfigureAwait(false);

                    if (onRestrictedTokenRetained is not null && !string.IsNullOrWhiteSpace(caller.Sid))
                    {
                        tokenRetainedByCaller = true;
                        onRestrictedTokenRetained(caller.Sid, restrictedPlan9Token, callerProfile);
                    }
                }
                finally
                {
                    if (!tokenRetainedByCaller)
                    {
                        restrictedPlan9Token.Dispose();
                    }
                }
            }

            return lockedShare;
        }
    }

    internal static void TryCachePlan9AuthorizerTokenBestEffort(
        ActiveSandboxSession session,
        CallerIdentityInfo caller)
    {
        if (string.IsNullOrWhiteSpace(caller.Sid)
            || session.TryGetPlan9AuthorizerToken(caller.Sid, out _))
        {
            return;
        }

        if (!ProcessTokenHelper.TryOpenVerifiedCallerPrimaryToken(caller, out SafeKernelHandle callerToken)
            || callerToken.IsInvalid)
        {
            callerToken.Dispose();
            return;
        }

        using (callerToken)
        {
            if (!ProcessTokenHelper.TryCreatePrivilegeStrippedPlan9Token(
                    callerToken,
                    out SafeKernelHandle restrictedToken)
                || restrictedToken.IsInvalid)
            {
                restrictedToken.Dispose();
                return;
            }

            string? callerProfile = ProcessTokenHelper.TryResolveCallerUserProfileDirectory(caller);
            session.CachePlan9AuthorizerToken(caller.Sid, restrictedToken, callerProfile);
        }
    }

    internal VirtualReadOnlyPlan9Server EnsureVirtualPlan9ServerStarted(ActiveSandboxSession session)
    {
        VirtualReadOnlyPlan9Server? existing = session.VirtualPlan9Server;
        if (existing is not null)
        {
            return existing;
        }

        Guid vmGuid = session.RuntimeVmId;
        var server = new VirtualReadOnlyPlan9Server(
            vmGuid,
            () => _guestControlClient.TryGetVmSessionKey(vmGuid),
            _logger);
        server.Start();
        session.VirtualPlan9Server = server;
        return server;
    }

    internal async Task<ActiveVirtualPlan9Mount> MountVirtualPlan9FileOnSessionAsync(
        ActiveSandboxSession session,
        string shareId,
        string shareAccessName,
        string virtualFileName,
        string hostFilePath,
        string guestMountPoint,
        bool isProfileRule,
        bool shareAlreadyMountedInGuest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (session.GetVirtualPlan9MountsSnapshot().Count >= MaxVirtualPlan9FileMounts)
        {
            throw new InvalidOperationException(string.Create(
                CultureInfo.InvariantCulture,
                $"Maximum read-only mapped file limit ({MaxVirtualPlan9FileMounts}) reached for sandbox '{session.Name}'."));
        }

        if (!_guestControlClient.HasVmSessionKey(session.RuntimeVmId))
        {
            _ = await _guestControlClient
                .TryBootstrapSessionKeyAsync(session.RuntimeVmId, cancellationToken)
                .ConfigureAwait(false);
        }

        if (!_guestControlClient.HasVmSessionKey(session.RuntimeVmId))
        {
            throw new InvalidOperationException(
                "GuestAgent does not have an active authenticated session key required for read-only file mapping.");
        }

        (SafeFileHandle pinnedHandle, string finalPath, long length, DateTime lastWriteUtc, DateTime creationUtc, DateTime lastAccessUtc) =
            SafeHostFileAccess.OpenPinnedReadOnlyFileHandleNoReparseAsCaller(caller, hostFilePath);

        VirtualReadOnlyPlan9Server server;
        bool handleOwnershipTransferred = false;
        try
        {
            string? callerProfile = ProcessTokenHelper.TryResolveCallerUserProfileDirectory(caller);
            HostPathPolicyEvaluation policy = HostPathMappingPolicy.Evaluate(
                finalPath,
                isFile: true,
                FileDeliveryMode.MapReadOnly,
                dataRootPath: _configStore.DataRootPath,
                callerUserProfilePath: callerProfile);
            if (policy.IsBlocked)
            {
                throw new UnauthorizedAccessException(
                    policy.Message ?? SandvisorLocalizer.Format("ServiceErr.PathBlockedSystem", finalPath));
            }

            server = EnsureVirtualPlan9ServerStarted(session);
            server.AddOrAppendFile(
                shareAccessName,
                shareId,
                virtualFileName,
                finalPath,
                pinnedHandle,
                length,
                creationUtc,
                lastWriteUtc,
                lastAccessUtc);
            handleOwnershipTransferred = true;
        }
        finally
        {
            if (!handleOwnershipTransferred)
            {
                pinnedHandle.Dispose();
            }
        }

        try
        {
            if (!shareAlreadyMountedInGuest)
            {
                await _guestControlClient.MountPlan9ShareAsync(
                    session.RuntimeVmId,
                    shareAccessName,
                    guestMountPoint,
                    readOnly: true,
                    SandvisorConstants.VirtualPlan9Port,
                    useVirtualPlan9Auth: true,
                    cancellationToken: cancellationToken).ConfigureAwait(false);
            }
        }
        catch
        {
            _ = server.RemoveEntry(shareAccessName, shareId, out _);
            if (session.GetVirtualPlan9MountsSnapshot().Count == 0 && server.ShareCount == 0)
            {
                await DisposeVirtualPlan9ServerBestEffortAsync(session).ConfigureAwait(false);
            }

            throw;
        }

        var mount = new ActiveVirtualPlan9Mount(
            ShareId: shareId,
            ShareAccessName: shareAccessName,
            VirtualFileName: virtualFileName,
            HostPath: finalPath,
            GuestMountPoint: guestMountPoint,
            IsProfileRule: isProfileRule,
            MountedAtUtc: DateTimeOffset.UtcNow,
            ConfiguredHostPath: hostFilePath);
        session.AddVirtualPlan9Mount(mount);
        return mount;
    }

    internal async Task UnmountVirtualPlan9EntryOnSessionAsync(
        ActiveSandboxSession session,
        ActiveVirtualPlan9Mount mount,
        CancellationToken cancellationToken)
    {
        bool shareIsNowEmpty = true;
        VirtualReadOnlyPlan9Server? server = session.VirtualPlan9Server;
        if (server is not null)
        {
            _ = server.RemoveEntry(mount.ShareAccessName, mount.ShareId, out shareIsNowEmpty);
        }

        if (shareIsNowEmpty && session.RuntimeVmId != Guid.Empty)
        {
            try
            {
                await _guestControlClient
                    .UnmountPlan9ShareAsync(session.RuntimeVmId, mount.GuestMountPoint, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (InvalidOperationException)
            {
                // Share may already be unmounted in guest.
            }

            if (session.TryGetAggregatedMappedFilesMount(out string aggShare, out _)
                && string.Equals(aggShare, mount.ShareAccessName, StringComparison.OrdinalIgnoreCase))
            {
                session.SetAggregatedMappedFilesMount(null, null);
            }
        }

        _ = session.RemoveVirtualPlan9Mount(mount.ShareId);

        if (session.GetVirtualPlan9MountsSnapshot().Count == 0)
        {
            await DisposeVirtualPlan9ServerBestEffortAsync(session).ConfigureAwait(false);
        }
    }

    internal static async Task DisposeVirtualPlan9ServerBestEffortAsync(ActiveSandboxSession session)
    {
        VirtualReadOnlyPlan9Server? server = session.VirtualPlan9Server;
        session.VirtualPlan9Server = null;
        if (server is not null)
        {
            try
            {
                await server.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // Best-effort cleanup so VM termination and endpoint teardown always run.
            }
        }
    }

    public void SyncRunningSessionsBackgroundFocusPolicy(SandvisorStateDocument state)
    {
        ArgumentNullException.ThrowIfNull(state);

        foreach (ActiveSandboxSession session in _runningSessions.Values)
        {
            if (session.IsTemplateMaintenance)
            {
                continue;
            }

            bool keepInBackground = state
                .GetEffectiveSettingsForUser(session.RdpAuthorizedUserSid)
                .KeepSandboxWindowsInBackground;
            session.SetAlwaysKeepInBackground(keepInBackground);
        }
    }

    private static async Task DisposeRdpTunnelBestEffortAsync(ActiveSandboxSession session)
    {
        try
        {
            session.DisposeFocusGateSection();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Best-effort cleanup so RDP tunnel and VM teardown always run.
        }

        try
        {
            await session.RdpTunnel.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Best-effort cleanup so VM termination and endpoint teardown always run.
        }
    }

    private async Task StopWatcherBestEffortAsync(ActiveSandboxSession session, bool calledFromWatcher)
    {
        try
        {
            await StopWatcherAsync(session, calledFromWatcher).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Best-effort watcher teardown so VM termination and endpoint teardown always run.
        }
    }

    private HcsPlan9Share EnsureColdBootPlan9SeedShare()
    {
        string seedDir = Path.Combine(_configStore.CacheDirectory, "plan9-seed");
        Directory.CreateDirectory(seedDir);
        return new HcsPlan9Share(
            Name: "coldboot-seed",
            AccessName: "LocalSeed",
            Path: seedDir,
            Port: SandvisorConstants.Plan9Port,
            Flags: (int)(HcsPlan9ShareFlags.ReadOnly | HcsPlan9ShareFlags.AllowSubPaths));
    }

    private bool IsEffectiveAdmin(CallerIdentityInfo caller)
    {
        return caller.IsElevatedAdmin || (_isEffectiveAdmin is not null && _isEffectiveAdmin(caller));
    }

    private bool IsAuthorizedForSandbox(CallerIdentityInfo caller, string? ownerSid)
    {
        return HostEnvironmentService.IsCallerAuthorizedForResource(caller, ownerSid, IsEffectiveAdmin(caller));
    }

    private bool IsAuthorizedForSession(CallerIdentityInfo caller, ActiveSandboxSession session)
    {
        return HostEnvironmentService.IsCallerAuthorizedForSession(caller, session, IsEffectiveAdmin(caller));
    }

    internal bool IsAuthorizedForSessionInternal(CallerIdentityInfo caller, ActiveSandboxSession session) =>
        IsAuthorizedForSession(caller, session);

    internal bool IsEffectiveAdminInternal(CallerIdentityInfo caller) =>
        IsEffectiveAdmin(caller);

    public void RegisterRunningSessionInternal(ActiveSandboxSession session)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (!_runningSessions.TryAdd(session.SandboxId, session))
        {
            throw new InvalidOperationException($"Sandbox '{session.SandboxId}' is already registered.");
        }
    }

    internal void StartSessionWatcherInternal(ActiveSandboxSession session)
    {
        ArgumentNullException.ThrowIfNull(session);
        session.WatcherTask = Task.Run(() => WatchSessionLifecycleAsync(session), CancellationToken.None);
    }

    public async Task StopSandboxLockedAsync(
        string sandboxId,
        CallerIdentityInfo? caller,
        CancellationToken cancellationToken,
        bool calledFromWatcher = false,
        bool reconcileWarmStandby = true,
        bool sealMaintenanceTemplate = true,
        Func<ActiveSandboxSession, CancellationToken, Task>? beforeStoppedTelemetryFinalizationAsync = null)
    {
        if (!_runningSessions.TryGetValue(sandboxId, out ActiveSandboxSession? session))
        {
            return;
        }

        if (caller is not null)
        {
            HostEnvironmentService.EnforceCallerAuthorizedForSession(caller, session, IsEffectiveAdmin(caller));
        }

        bool shouldReconcileWarmStandby = await TeardownRunningSessionLockedCoreAsync(
            session,
            calledFromWatcher: calledFromWatcher,
            collectDiagnosticsOnTeardown: true,
            captureEmergencyVmrs: true,
            vmAlreadyExited: false,
            reconcileWarmStandby: reconcileWarmStandby,
            sealMaintenanceTemplate: sealMaintenanceTemplate,
            notifyBackgroundDiskMutation: false,
            lockWaitToken: cancellationToken,
            beforeStoppedTelemetryFinalizationAsync: beforeStoppedTelemetryFinalizationAsync).ConfigureAwait(false);

        if (shouldReconcileWarmStandby)
        {
            try
            {
                await _warmStandbyPool.ReconcileAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // Best-effort replenishment after maintenance stops; next timer or launch retries.
                LogMaintenanceReconcileWarning(_logger, sandboxId, ex);
            }
        }
    }

    /// <summary>
    /// Ending the VM without a guest shutdown drops writes that the guest still caches. The disk scan that follows
    /// would then miss files that an app wrote last.
    /// </summary>
    private async Task TryFlushGuestBeforeDiskScanAsync(ActiveSandboxSession session)
    {
        if (session.RuntimeVmId == Guid.Empty || session.AgentHealth != GuestAgentHealth.Healthy)
        {
            return;
        }

        try
        {
            _ = await _guestControlClient
                .TryFlushVolumesAsync(session.RuntimeVmId, TimeSpan.FromSeconds(2), CancellationToken.None)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // The VM still has to end.
            LogShutdownCleanupError(_logger, session.SandboxId, ex);
        }
    }

    private async Task<bool> TeardownRunningSessionLockedCoreAsync(
        ActiveSandboxSession session,
        bool calledFromWatcher,
        bool collectDiagnosticsOnTeardown,
        bool captureEmergencyVmrs,
        bool vmAlreadyExited,
        bool reconcileWarmStandby,
        bool sealMaintenanceTemplate,
        bool notifyBackgroundDiskMutation,
        CancellationToken lockWaitToken,
        Func<ActiveSandboxSession, CancellationToken, Task>? beforeStoppedTelemetryFinalizationAsync = null)
    {
        bool removed = false;
        await session.SessionLock.WaitAsync(lockWaitToken).ConfigureAwait(false);
        try
        {
            if (!_runningSessions.TryRemove(session.SandboxId, out _))
            {
                return false;
            }

            removed = true;
            session.State = SandboxInstanceState.Draining;
            session.CancelExecLifetime();

            string? forensicHoldDir = null;
            string? emergencyVmrsPath = null;
            bool isVmLeftOver = false;
            if (!session.HasReleasedOldRuntimeHandles)
            {
                await StopWatcherBestEffortAsync(session, calledFromWatcher).ConfigureAwait(false);
                await DisposeVirtualPlan9ServerBestEffortAsync(session).ConfigureAwait(false);
                await SessionVpnManager.DisposeBridgeBestEffortAsync(session).ConfigureAwait(false);
                await DisposeRdpTunnelBestEffortAsync(session).ConfigureAwait(false);

                if (collectDiagnosticsOnTeardown
                    && session.RuntimeVmId != Guid.Empty
                    && session.AgentHealth == GuestAgentHealth.Healthy)
                {
                    try
                    {
                        await TryCollectAndPersistGuestDiagnosticsAsync(
                            session.SandboxId,
                            session.RuntimeVmId,
                            forcePersist: false,
                            reason: "teardown",
                            CancellationToken.None).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogShutdownCleanupError(_logger, session.SandboxId, ex);
                    }
                }

                if (captureEmergencyVmrs && session.IsForensicHoldActive && !session.IsTemplateMaintenance)
                {
                    (forensicHoldDir, emergencyVmrsPath) = await TryCaptureEmergencyForensicVmrsBestEffortAsync(session)
                        .ConfigureAwait(false);
                }

                try
                {
                    if (vmAlreadyExited)
                    {
                        try
                        {
                            if (!session.SystemHandle.IsClosed && !session.SystemHandle.IsInvalid)
                            {
                                await _hcsComputeManager
                                    .TerminateVmAsync(session.SystemHandle, session.ComputeSystemId, CancellationToken.None)
                                    .ConfigureAwait(false);
                            }
                        }
                        catch (HcsOperationException ex) when (ex.HResult != ComputeCore.HcsErrorOperationTimeout)
                        {
                            // VM already exited.
                        }
                    }
                    else
                    {
                        bool gracefulGuestShutdown = session.LifecycleMode != LifecycleMode.Ephemeral
                            && session.AgentHealth == GuestAgentHealth.Healthy
                            && !session.IsForensicHoldActive;
                        if (!gracefulGuestShutdown && beforeStoppedTelemetryFinalizationAsync is not null)
                        {
                            await TryFlushGuestBeforeDiskScanAsync(session).ConfigureAwait(false);
                        }

                        await ShutdownOrTerminateVmAsync(
                            session.SystemHandle,
                            session.ComputeSystemId,
                            session.RuntimeVmId,
                            gracefulGuestShutdown: gracefulGuestShutdown).ConfigureAwait(false);
                        LogVmEnded(_logger, session.ComputeSystemId, session.SandboxId);
                    }
                }
                catch (HcsOperationException ex)
                {
                    isVmLeftOver = true;
                    LogVmDidNotEnd(_logger, session.ComputeSystemId, session.SandboxId, ex);
                }
                finally
                {
                    if (!isVmLeftOver)
                    {
                        ReleaseVmAdmission(session.SandboxId);
                    }

                    _guestControlClient.UnregisterVmSessionKey(session.RuntimeVmId);
                    await CloseVmHandleAsync(session.SystemHandle, session.SandboxId).ConfigureAwait(false);

                    if (!string.IsNullOrWhiteSpace(session.GpuDriverDiffVhdxPath))
                    {
                        HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, session.GpuDriverDiffVhdxPath, _logger);
                    }

                    if (session.NetworkEndpoint is not null)
                    {
                        await DeleteEndpointBestEffortAsync(session.NetworkEndpoint.EndpointId).ConfigureAwait(false);
                    }
                }
            }
            else
            {
                // A restart of Windows in the sandbox has already tried to end the machine.
                isVmLeftOver = session.IsOldVmLeftOver && HostEnvironmentService.IsFileInUse(session.VhdxPath);
                if (!isVmLeftOver)
                {
                    ReleaseVmAdmission(session.SandboxId);
                }
            }

            bool shouldReconcileWarmStandby = false;
            if (session.LifecycleMode == LifecycleMode.Ephemeral)
            {
                if (session.IsForensicHoldActive)
                {
                    await CompleteForensicHoldTeardownBestEffortAsync(
                        session,
                        preserveEphemeralArtifacts: !isVmLeftOver,
                        existingHoldDir: forensicHoldDir,
                        emergencyVmrsPath: emergencyVmrsPath).ConfigureAwait(false);
                    InvokeTelemetryArchiveBestEffort(session);
                }
                else
                {
                    if (beforeStoppedTelemetryFinalizationAsync is not null)
                    {
                        await beforeStoppedTelemetryFinalizationAsync(session, CancellationToken.None).ConfigureAwait(false);
                    }

                    if (!isVmLeftOver)
                    {
                        DeleteEphemeralDisks(session);
                    }

                    if (_onSandboxTelemetryArchive is not null)
                    {
                        InvokeTelemetryArchiveBestEffort(session);
                    }
                    else
                    {
                        InvokeTelemetryCleanupBestEffort(session.SandboxId);
                    }
                }
            }
            else if (session.IsTemplateMaintenance)
            {
                bool blockedBySoftwareJob = !string.IsNullOrWhiteSpace(session.MaintenanceTemplateId)
                    && _hasActiveSoftwareJobForTemplate?.Invoke(session.MaintenanceTemplateId) == true;
                if (sealMaintenanceTemplate && !blockedBySoftwareJob && !isVmLeftOver)
                {
                    await SealMaintenanceTemplateBestEffortAsync(session).ConfigureAwait(false);
                }

                shouldReconcileWarmStandby = !blockedBySoftwareJob
                    && reconcileWarmStandby
                    && HostEnvironmentService.IsRunningElevated();
            }
            else
            {
                if (session.IsForensicHoldActive)
                {
                    await CompleteForensicHoldTeardownBestEffortAsync(
                        session,
                        preserveEphemeralArtifacts: false,
                        existingHoldDir: forensicHoldDir,
                        emergencyVmrsPath: emergencyVmrsPath).ConfigureAwait(false);
                }
                else
                {
                    if (beforeStoppedTelemetryFinalizationAsync is not null)
                    {
                        await beforeStoppedTelemetryFinalizationAsync(session, CancellationToken.None).ConfigureAwait(false);
                    }

                    await InvokeTelemetrySandboxStoppedBestEffortAsync(session.SandboxId).ConfigureAwait(false);
                }

                await TryTouchSandboxLastUsedAsync(session.SandboxId).ConfigureAwait(false);
            }

            if (!shouldReconcileWarmStandby
                && reconcileWarmStandby
                && HostEnvironmentService.IsRunningElevated()
                && _warmStandbyPool.NeedsRecovery())
            {
                shouldReconcileWarmStandby = true;
            }

            session.State = SandboxInstanceState.Stopped;
            if (notifyBackgroundDiskMutation)
            {
                _onBackgroundDiskMutation?.Invoke();
            }

            if (isVmLeftOver)
            {
                FollowLeftoverVm(
                    LeftoverVm.FromSession(session),
                    async () =>
                    {
                        if (session.LifecycleMode != LifecycleMode.Ephemeral)
                        {
                            return;
                        }

                        if (session.IsForensicHoldActive)
                        {
                            await PreserveForensicHoldArtifactsBestEffortAsync(session, forensicHoldDir, emergencyVmrsPath)
                                .ConfigureAwait(false);
                        }
                        else
                        {
                            DeleteEphemeralDisks(session);
                        }
                    });
                throw new InvalidOperationException(
                    SandvisorLocalizer.Format("ServiceErr.SandboxStillUsesMemory", session.Name));
            }

            LogSandboxStopped(_logger, session.SandboxId, session.LifecycleMode);
            RecordSandboxStoppedActivity(session);
            return shouldReconcileWarmStandby;
        }
        finally
        {
            session.SessionLock.Release();
            if (removed)
            {
                session.CancelExecLifetime();
                session.DisposePlan9AuthorizerTokens();
                session.WatcherCts.Dispose();
                session.SessionLock.Dispose();
            }
        }
    }

    /// <summary>
    /// Reports a virtual machine that did not end, and keeps its sandbox from starting again until it has. After that,
    /// <paramref name="cleanUpAsync"/> does what the machine was in the way of.
    /// </summary>
    internal void FollowLeftoverVm(LeftoverVm vm, Func<Task>? cleanUpAsync = null)
    {
        HoldVmAdmissionForLeftoverVm(vm.SandboxId, vm.SandboxName);
        RecordSandboxStopFailedActivity(vm);
        _ = Task.Run(
            async () =>
            {
                try
                {
                    await _hcsComputeManager.WaitForLeftoverVmAsync(vm.ComputeSystemId).ConfigureAwait(false);

                    // The disk of a template can be in use for a good reason: other sandboxes start from it.
                    if (!vm.IsTemplateMaintenance)
                    {
                        await WaitUntilDiskIsReleasedAsync(vm).ConfigureAwait(false);
                    }

                    LogVmEnded(_logger, vm.ComputeSystemId, vm.SandboxId);

                    if (!string.IsNullOrWhiteSpace(vm.GpuDriverDiffVhdxPath))
                    {
                        HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, vm.GpuDriverDiffVhdxPath, _logger);
                    }

                    if (cleanUpAsync is not null)
                    {
                        await cleanUpAsync().ConfigureAwait(false);
                    }
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    LogShutdownCleanupError(_logger, vm.SandboxId, ex);
                }
                finally
                {
                    ReleaseVmAdmission(vm.SandboxId);
                }
            },
            CancellationToken.None);
    }

    /// <summary>
    /// Waits for as long as the disk of a virtual machine is in use. Windows usually lets go of it at once. But its
    /// process can hang for good after Windows has stopped listing the machine, and only a restart of the PC ends it.
    /// </summary>
    private async Task WaitUntilDiskIsReleasedAsync(LeftoverVm vm)
    {
        bool isReported = false;
        TimeSpan delay = s_templateUnlockPollInterval;
        while (HostEnvironmentService.IsFileInUse(vm.VhdxPath))
        {
            if (!isReported && delay > s_templateUnlockWaitTimeout)
            {
                isReported = true;
                LogLeftoverVmHoldsDisk(_logger, vm.ComputeSystemId, vm.SandboxId, vm.VhdxPath);
            }

            await Task.Delay(delay).ConfigureAwait(false);
            delay = delay * 2 < s_leftoverDiskMaxPollInterval ? delay * 2 : s_leftoverDiskMaxPollInterval;
        }
    }

    private void DeleteEphemeralDisks(ActiveSandboxSession session)
    {
        HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, session.VhdxPath, _logger);
        HostEnvironmentService.TryDeleteFileBestEffort(session.VmgsPath, _logger);
    }

    /// <summary>
    /// Closes the handle without letting Windows hold up the rest of the teardown.
    /// </summary>
    private async Task CloseVmHandleAsync(SafeHcsSystemHandle systemHandle, string sandboxId)
    {
        try
        {
            await Task.Run(systemHandle.Dispose).WaitAsync(s_vmResourceReleaseTimeout).ConfigureAwait(false);
        }
        catch (TimeoutException ex)
        {
            LogShutdownCleanupError(_logger, sandboxId, ex);
        }
    }

    /// <summary>
    /// Stops every sandbox. Each stop waits for its sandbox lock, so this also waits for requests that are starting,
    /// stopping, or saving a sandbox.
    /// </summary>
    /// <param name="skipSoftwareJobs">Leaves out the templates that a software job is still working in.</param>
    public async Task StopAllSessionsBestEffortAsync(bool skipSoftwareJobs = false)
    {
        var sandboxIds = new HashSet<string>(_sandboxLocks.GetActiveKeys(), StringComparer.OrdinalIgnoreCase);
        sandboxIds.UnionWith(_runningSessions.Keys);

        var stopTasks = new List<Task>(sandboxIds.Count);
        foreach (string sandboxId in sandboxIds)
        {
            if (skipSoftwareJobs
                && _runningSessions.TryGetValue(sandboxId, out ActiveSandboxSession? session)
                && !string.IsNullOrWhiteSpace(session.MaintenanceTemplateId)
                && _hasActiveSoftwareJobForTemplate?.Invoke(session.MaintenanceTemplateId) == true)
            {
                continue;
            }

            stopTasks.Add(StopSandboxBestEffortAsync(
                sandboxId,
                reconcileWarmStandby: false,
                sealMaintenanceTemplate: false));
        }

        await Task.WhenAll(stopTasks).ConfigureAwait(false);
    }

    internal async Task StopSandboxBestEffortAsync(
        string sandboxId,
        bool calledFromWatcher = false,
        bool reconcileWarmStandby = true,
        bool sealMaintenanceTemplate = true,
        CancellationToken cancellationToken = default)
    {
        using IDisposable sandboxLock = await AcquireSandboxLockWithRebootDrainAsync(
            sandboxId,
            caller: null,
            cancellationToken).ConfigureAwait(false);
        try
        {
            await StopSandboxLockedAsync(
                sandboxId,
                caller: null,
                CancellationToken.None,
                calledFromWatcher,
                reconcileWarmStandby,
                sealMaintenanceTemplate).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogShutdownCleanupError(_logger, sandboxId, ex);
        }
    }

    /// <summary>
    /// Fails when the disk of a sandbox is still in use, before a step that would cost its saved state. The virtual
    /// machine that saved the state can outlast it, also a restart of the service.
    /// </summary>
    internal async Task EnsureSandboxDiskIsFreeAsync(SandboxProfile profile, CancellationToken cancellationToken)
    {
        if (File.Exists(profile.ActiveVhdxPath))
        {
            await WaitForExclusiveVhdxAccessAsync(
                profile.ActiveVhdxPath,
                profile.Name,
                cancellationToken,
                messageKey: "ServiceErr.SandboxDiskInUse").ConfigureAwait(false);
        }
    }

    internal async Task WaitForExclusiveVhdxAccessAsync(
        string vhdxPath,
        string templateName,
        CancellationToken cancellationToken,
        string messageKey = "ServiceErr.TemplateDiskLocked")
    {
        DateTimeOffset deadline = DateTimeOffset.UtcNow + _templateUnlockWaitTimeout;
        IOException? lastSharingError = null;

        while (true)
        {
            try
            {
                using var probe = new FileStream(
                    vhdxPath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.None);
                return;
            }
            catch (IOException ex)
            {
                lastSharingError = ex;
            }

            if (DateTimeOffset.UtcNow >= deadline)
            {
                break;
            }

            await Task.Delay(s_templateUnlockPollInterval, cancellationToken).ConfigureAwait(false);
        }

        string activeVmDetail = string.Empty;
        if (HostEnvironmentService.IsRunningElevated())
        {
            try
            {
                IReadOnlyList<HcsComputeSystemSummary> runningVms = await _hcsComputeManager
                    .EnumerateSandvisorVmsAsync(cancellationToken)
                    .ConfigureAwait(false);
                if (runningVms.Count > 0)
                {
                    var vmDescriptions = new List<string>(runningVms.Count);
                    for (int i = 0; i < runningVms.Count; i++)
                    {
                        HcsComputeSystemSummary vm = runningVms[i];
                        vmDescriptions.Add($"{vm.Id} ({vm.State ?? "Unknown"})");
                    }

                    activeVmDetail = $" Active Sandvisor compute systems detected: {string.Join(", ", vmDescriptions)}.";
                }
            }
            catch (HcsOperationException ex)
            {
                // Ignore secondary enumeration failures while reporting the VHDX lock error.
                LogVhdxLockEnumerationFailed(_logger, vhdxPath, ex);
            }
        }

        string baseMessage = SandvisorLocalizer.Format(messageKey, templateName);
        LogVhdxExclusiveAccessTimedOut(_logger, vhdxPath, templateName, activeVmDetail);
        throw new IOException(
            string.IsNullOrEmpty(activeVmDetail) ? baseMessage : $"{baseMessage}{activeVmDetail}",
            lastSharingError);
    }

    private bool IsAuthorizedRdpTunnelPeerProcess(int peerPid)
    {
        if (peerPid <= 0 || string.IsNullOrWhiteSpace(_serviceImagePath))
        {
            return false;
        }

        if (!AdminSessionLeaseManager.IsSandvisorServiceBinary(_serviceImagePath))
        {
            return false;
        }

        CallerIdentityInfo peer;
        try
        {
            peer = ProcessTokenHelper.InspectProcessIdentity(peerPid);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(peer.ProcessImagePath))
        {
            return false;
        }

        if (_selfSignatureVerificationFailed)
        {
            return false;
        }

        if (!string.IsNullOrEmpty(_serviceSignerThumbprint))
        {
            (bool allowed, _) = AuthenticodeVerifier.EvaluateClientAccess(
                peer.ProcessImagePath,
                _serviceImagePath,
                _serviceSignerThumbprint,
                s_allowedLoopbackRailExecutables,
                selfSignatureVerificationFailed: _selfSignatureVerificationFailed);
            return allowed;
        }

        // Unsigned local development build: require the peer executable to be Sandvisor.App.exe
        // located either in the exact same directory as Sandvisor.Service.exe or in a sibling
        // src\Sandvisor.App\bin\ output tree sharing the exact same repository root prefix.
        try
        {
            string fullPeer = Path.GetFullPath(peer.ProcessImagePath);
            string fullService = Path.GetFullPath(_serviceImagePath);
            string peerFileName = Path.GetFileName(fullPeer);
            if (!s_allowedLoopbackRailExecutables.Contains(peerFileName))
            {
                return false;
            }

            string? peerDir = Path.GetDirectoryName(fullPeer);
            string? serviceDir = Path.GetDirectoryName(fullService);
            if (string.IsNullOrEmpty(peerDir) || string.IsNullOrEmpty(serviceDir))
            {
                return false;
            }

            if (string.Equals(peerDir, serviceDir, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            return ServiceSelfIdentity.TryExtractDevBuildRepoRoot(serviceDir, "Sandvisor.Service", out string serviceRepoRoot)
                && ServiceSelfIdentity.TryExtractDevBuildRepoRoot(peerDir, "Sandvisor.App", out string peerRepoRoot)
                && string.Equals(serviceRepoRoot, peerRepoRoot, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    private async Task ShutdownOrTerminateVmAsync(
        SafeHcsSystemHandle systemHandle,
        string computeSystemId,
        Guid runtimeVmId,
        bool gracefulGuestShutdown = true)
    {
        try
        {
            await ShutdownOrTerminateVmCoreAsync(
                systemHandle,
                computeSystemId,
                runtimeVmId,
                gracefulGuestShutdown).ConfigureAwait(false);
        }
        finally
        {
            _guestControlClient.UnregisterVmSessionKey(runtimeVmId);
        }
    }

    private async Task ShutdownOrTerminateVmCoreAsync(
        SafeHcsSystemHandle systemHandle,
        string computeSystemId,
        Guid runtimeVmId,
        bool gracefulGuestShutdown)
    {
        if (systemHandle.IsClosed || systemHandle.IsInvalid)
        {
            return;
        }

        if (!gracefulGuestShutdown)
        {
            // Ephemeral sandboxes discard their temporary differencing VHDX immediately on stop,
            // so terminating directly releases host vmmem RAM in sub-second time without waiting
            // for a disposable guest OS ACPI shutdown.
            await _hcsComputeManager
                .TerminateVmAsync(systemHandle, computeSystemId, CancellationToken.None)
                .ConfigureAwait(false);
            return;
        }

        // Flush/unmount WinFsp Plan 9 shares and initiate a clean Windows ACPI shutdown inside the guest.
        // We must wait for the guest VM to actually power off before falling back to HCS shutdown/terminate,
        // otherwise HcsTerminateComputeSystem pulls the virtual power plug before NTFS flushes dirty pages.
        bool guestShutdownInitiated = false;
        if (runtimeVmId != Guid.Empty)
        {
            guestShutdownInitiated = await _guestControlClient
                .TryShutdownGuestAsync(runtimeVmId, s_guestShutdownCommandTimeout, CancellationToken.None)
                .ConfigureAwait(false);
        }

        if (guestShutdownInitiated)
        {
            try
            {
                using var exitCts = new CancellationTokenSource(s_gracefulShutdownTimeout);
                _ = await _hcsComputeManager
                    .WaitForExitAsync(systemHandle, computeSystemId, exitCts.Token)
                    .ConfigureAwait(false);
                return;
            }
            catch (OperationCanceledException)
            {
                LogGracefulShutdownTimeout(_logger, computeSystemId);
            }
            catch (HcsOperationException ex) when (ex.HResult is ComputeCore.HcsErrorSystemAlreadyStopped
                or ComputeCore.HcsErrorTerminated
                or ComputeCore.HcsErrorSystemNotFound)
            {
                return;
            }
            catch (HcsOperationException ex)
            {
                LogGracefulShutdownFallback(_logger, computeSystemId, ex);
            }
        }
        else
        {
            try
            {
                using var shutdownCts = new CancellationTokenSource(s_gracefulShutdownTimeout);
                await _hcsComputeManager
                    .ShutdownVmAsync(systemHandle, computeSystemId, shutdownCts.Token)
                    .ConfigureAwait(false);
                return;
            }
            catch (OperationCanceledException)
            {
                LogGracefulShutdownTimeout(_logger, computeSystemId);
            }
            catch (HcsOperationException ex)
            {
                LogGracefulShutdownFallback(_logger, computeSystemId, ex);
            }
        }

        await _hcsComputeManager
            .TerminateVmAsync(systemHandle, computeSystemId, CancellationToken.None)
            .ConfigureAwait(false);
    }

    private static async Task StopWatcherAsync(ActiveSandboxSession session, bool calledFromWatcher)
    {
        await session.WatcherCts.CancelAsync().ConfigureAwait(false);

        if (!calledFromWatcher)
        {
            Task? watcherTask = session.WatcherTask;
            if (watcherTask is not null)
            {
                try
                {
                    await watcherTask.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // Expected on cancel.
                }
            }
        }

        // Read and await TelemetryStreamTask AFTER WatcherTask completes so a late-started stream
        // supervisor is always awaited before teardown deletes ephemeral VHDX / SQLite DB files.
        Task? streamTask = session.TelemetryStreamTask;
        if (streamTask is not null)
        {
            try
            {
                await streamTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected on cancel.
            }
        }
    }

    internal static string? CombineWarningMessages(string? existingWarning, string? additionalWarning)
    {
        if (string.IsNullOrWhiteSpace(additionalWarning))
        {
            return existingWarning;
        }

        if (string.IsNullOrWhiteSpace(existingWarning))
        {
            return additionalWarning;
        }

        return string.Concat(existingWarning.TrimEnd(), " ", additionalWarning.TrimStart());
    }

    internal async Task<string> ResolveOrAssignHookStagingDirectoryAsync(
        SandboxProfile profile,
        ActiveSandboxSession? session,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(profile);

        if (profile.LifecycleMode == LifecycleMode.Persistent)
        {
            if (!string.IsNullOrWhiteSpace(profile.HookStagingDirectory))
            {
                string existingDir = profile.HookStagingDirectory.Trim();
                session?.HookStagingDirectory = existingDir;
                return existingDir;
            }

            if (session is not null && !string.IsNullOrWhiteSpace(session.HookStagingDirectory))
            {
                return session.HookStagingDirectory;
            }

            string generated = GuestEnvironmentLayoutGenerator.GenerateHookStagingDirectory();
            string resolved = generated;
            try
            {
                SandboxProfile updated = await _configStore
                    .UpdateSandboxAsync(
                        profile.Id,
                        p => string.IsNullOrWhiteSpace(p.HookStagingDirectory)
                            ? p with { HookStagingDirectory = generated }
                            : p,
                        cancellationToken)
                    .ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(updated.HookStagingDirectory))
                {
                    resolved = updated.HookStagingDirectory.Trim();
                }
            }
            catch (KeyNotFoundException)
            {
                // Sandbox profile may have been deleted concurrently or is transient.
            }

            session?.HookStagingDirectory = resolved;
            return resolved;
        }

        if (session is not null && !string.IsNullOrWhiteSpace(session.HookStagingDirectory))
        {
            return session.HookStagingDirectory;
        }

        string ephemeralDir = !string.IsNullOrWhiteSpace(profile.HookStagingDirectory)
            ? profile.HookStagingDirectory.Trim()
            : GuestEnvironmentLayoutGenerator.GenerateHookStagingDirectory();
        session?.HookStagingDirectory = ephemeralDir;
        return ephemeralDir;
    }

    private async Task<string> ResolveOrAssignHookStagingDirectoryForSessionAsync(
        ActiveSandboxSession session,
        CancellationToken cancellationToken)
    {
        if (!string.IsNullOrWhiteSpace(session.HookStagingDirectory))
        {
            return session.HookStagingDirectory;
        }

        if (session.LifecycleMode == LifecycleMode.Persistent)
        {
            SandboxProfile? persistedProfile = await _configStore
                .GetSandboxAsync(session.SandboxId, cancellationToken)
                .ConfigureAwait(false);
            if (persistedProfile is not null)
            {
                return await ResolveOrAssignHookStagingDirectoryAsync(
                    persistedProfile,
                    session,
                    cancellationToken).ConfigureAwait(false);
            }
        }

        string generated = GuestEnvironmentLayoutGenerator.GenerateHookStagingDirectory();
        session.HookStagingDirectory = generated;
        return generated;
    }

    private async Task TryTouchSandboxLastUsedAsync(string sandboxId)
    {
        try
        {
            await _configStore.UpdateSandboxAsync(
                sandboxId,
                p => p with { LastUsedAtUtc = DateTimeOffset.UtcNow },
                CancellationToken.None).ConfigureAwait(false);
        }
        catch (KeyNotFoundException)
        {
            // Sandbox profile may have been deleted concurrently.
        }
        catch (ObjectDisposedException)
        {
            // Store already disposed during shutdown.
        }
        catch (IOException ex)
        {
            LogShutdownCleanupError(_logger, sandboxId, ex);
        }
    }

    private async Task DeleteEndpointBestEffortAsync(Guid endpointId)
    {
        try
        {
            await _hcnNetworkManager
                .DeleteEndpointAsync(endpointId, CancellationToken.None)
                .WaitAsync(s_vmResourceReleaseTimeout)
                .ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            // Network manager already disposed.
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Best-effort HCN/WFP endpoint cleanup so teardown never aborts remaining cleanup steps.
            LogEndpointDeleteWarning(_logger, endpointId, ex);
        }
    }
}
