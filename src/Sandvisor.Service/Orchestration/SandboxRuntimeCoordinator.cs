using System.Buffers;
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
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Diagnostics;
using Sandvisor.Service.Networking;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxRuntimeCoordinator
{
    internal sealed record PlannedShareMount(
        string? RuleId,
        HcsPlan9Share Share,
        string GuestMountPoint,
        bool ReadOnly,
        bool AddAtRuntime,
        bool IsExtraShare,
        string? ConfiguredHostPath = null);

    internal sealed record PlannedSingleCopyFile(
        string HostFilePath,
        string GuestDestinationPath,
        bool HasExplicitGuestPath = false);

    internal sealed record PlannedDirectoryCopy(
        string HostDirectoryPath,
        string GuestDestinationRoot,
        bool HasExplicitGuestPath = false);

    internal sealed record PlannedVirtualFileMount(
        string ShareId,
        string ShareAccessName,
        string VirtualFileName,
        string HostFilePath,
        string GuestMountPoint,
        bool IsProfileRule,
        string? ConfiguredHostPath = null);

    internal sealed record ResolvedTargetItem(
        string HostPath,
        bool IsDirectory,
        FileDeliveryMode EffectiveMode);

    internal sealed class TrackedCopyOperation
    {
        private readonly Lock _lock = new();
        private string _sandboxId;
        private int _filesCompleted;
        private int _totalFiles;
        private long _bytesCopied;
        private long _totalBytes;
        private bool _isTransferActive;
        private bool _hasProgress;
        private bool _isCompleted;
        private bool _isCanceled;
        private string? _errorMessage;

        public TrackedCopyOperation(
            string operationId,
            string sandboxId,
            string ownerSid,
            string targetName,
            CancellationTokenSource cts)
        {
            OperationId = operationId;
            _sandboxId = sandboxId;
            OwnerSid = ownerSid;
            TargetName = targetName;
            Cts = cts;
        }

        public string OperationId { get; }

        public string SandboxId
        {
            get
            {
                lock (_lock)
                {
                    return _sandboxId;
                }
            }
            set
            {
                lock (_lock)
                {
                    _sandboxId = value;
                }
            }
        }

        public string OwnerSid { get; }

        public string TargetName { get; }

        public CancellationTokenSource Cts { get; }

        public void BeginTransfer()
        {
            lock (_lock)
            {
                _hasProgress = false;
                _isTransferActive = true;
            }
        }

        public void EndTransfer()
        {
            lock (_lock)
            {
                _isTransferActive = false;
                _hasProgress = false;
            }
        }

        public void UpdateProgress(int filesCompleted, int totalFiles, long bytesCopied, long totalBytes)
        {
            lock (_lock)
            {
                _filesCompleted = filesCompleted;
                _totalFiles = totalFiles;
                _bytesCopied = bytesCopied;
                _totalBytes = totalBytes;
                _hasProgress = true;
            }
        }

        public void MarkCanceled()
        {
            lock (_lock)
            {
                _isCanceled = true;
                _isTransferActive = false;
            }
        }

        public void MarkCompleted(string? errorMessage = null)
        {
            lock (_lock)
            {
                _isCompleted = true;
                _isTransferActive = false;
                _errorMessage = errorMessage;
            }
        }

        public bool TryGetActiveInfo(out CopyProgressInfo? info)
        {
            lock (_lock)
            {
                if (!_isTransferActive || !_hasProgress || _isCompleted || _isCanceled)
                {
                    info = null;
                    return false;
                }

                info = new CopyProgressInfo(
                    OperationId: OperationId,
                    SandboxId: _sandboxId,
                    TargetName: TargetName,
                    FilesCompleted: _filesCompleted,
                    TotalFiles: _totalFiles,
                    BytesCopied: _bytesCopied,
                    TotalBytes: _totalBytes,
                    IsCompleted: _isCompleted,
                    IsCanceled: _isCanceled,
                    ErrorMessage: _errorMessage);
                return true;
            }
        }
    }

    private struct TrackedCopyTransferScope : IDisposable
    {
        private SandboxRuntimeCoordinator? _coordinator;
        private TrackedCopyOperation? _operation;

        public TrackedCopyTransferScope(SandboxRuntimeCoordinator coordinator, TrackedCopyOperation? operation)
        {
            _coordinator = coordinator;
            _operation = operation;
            Interlocked.Increment(ref coordinator._activeCopyCount);
            operation?.BeginTransfer();
        }

        public void Dispose()
        {
            SandboxRuntimeCoordinator? coordinator = Interlocked.Exchange(ref _coordinator, null);
            if (coordinator is null)
            {
                return;
            }

            TrackedCopyOperation? operation = Interlocked.Exchange(ref _operation, null);
            operation?.EndTransfer();
            Interlocked.Decrement(ref coordinator._activeCopyCount);
        }
    }

    private sealed class SandboxAdmissionException(string message) : InvalidOperationException(message);

    private readonly record struct VmAdmissionEntry(
        string OwnerSid,
        long NonOvercommitMemoryMb,
        bool CountsTowardNonAdminConcurrencyLimit);

    private readonly record struct VpnAvailabilityWarningResult(
        string Message,
        string ResourceKey,
        IReadOnlyList<string>? ResourceArgs);

    internal const int DefaultAgentUnresponsiveFailureThreshold = 7;
    internal const int MaxConcurrentRunningSandboxesPerNonAdminUser = 8;
    internal const int MaxLaunchTargets = 64;
    internal const int MaxDynamicSessionPlan9Mounts = 64;
    internal const int MaxVirtualPlan9FileMounts = 256;
    private const long HostMemoryReserveForNonOvercommitMb = 2048;

    private const string MaintenanceBorderAccentHex = "#FF9F0A";
    private const string ExplorerExecutablePath = @"C:\Windows\explorer.exe";
    private const string DefaultExplorerWorkingDirectory = @"C:\Users";
    internal const string AggregatedMappedFilesShareAccessName = "vmap-files";
    internal const string AggregatedMappedFilesFolderName = "Mapped Files";
    private const string VpnNotConfiguredWarningKey = "ServiceWarn.VpnNotConfiguredBlocked";
    private const string VpnUnavailableWarningKey = "ServiceWarn.VpnUnavailableBlocked";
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
    private static readonly TimeSpan s_templateUnlockWaitTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_templateUnlockPollInterval = TimeSpan.FromMilliseconds(200);
    private static readonly TimeSpan s_guestDiagnosticsPullTimeout = TimeSpan.FromSeconds(3);
    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly SearchValues<char> s_invalidGuestUsernameChars =
        SearchValues.Create(Path.GetInvalidFileNameChars());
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
    private readonly WarmStandbyPool _warmStandbyPool;
    private readonly GuestControlClient _guestControlClient;
    private readonly ILogger _logger;
    private readonly ActivityLogStore? _activityLog;
    private readonly TimeSpan _processPollInterval;
    private readonly TimeSpan _templateUnlockWaitTimeout;
    private readonly int _agentUnresponsiveFailureThreshold;
    private readonly Func<Guid, CancellationToken, Task<GuestActiveProcessProbeResult>> _probeActiveProcessesAsync;
    private readonly Func<ActiveSandboxSession, CancellationToken, Task<bool>>? _isHcsVmRunningOverrideAsync;
    private readonly Func<ActiveSandboxSession, CancellationToken, Task<string?>>? _waitForVmExitAsync;
    private readonly Func<string?, string?, ResolvedHostVpnAdapter?> _vpnAdapterResolver;
    private readonly Func<CallerIdentityInfo, bool>? _isEffectiveAdmin;
    private Func<ActiveSandboxSession, CancellationToken, Task>? _pollTelemetryAsync;
    private Func<string, Guid, string, string?, CancellationToken, Task>? _runTelemetryStreamAsync;
    private Action<string, TelemetryNetworkEvent>? _recordHostNetworkEvent;
    private Action<string, TelemetrySecuritySignal>? _recordHostSecuritySignal;
    private Func<string, long>? _getMaxGuestNetworkSequence;
    private Func<string, long, long>? _countGuestNetworkEventsAfterSequence;
    private Func<string, Dictionary<string, CopiedInBaselineEntry>?>? _tryGetCopiedInBaselineFiles;
    private Func<string, IReadOnlyList<TelemetryFileEvent>, int>? _countUnreportedOfflineFiles;
    private Func<string, PersistentTelemetryWatchSeed?>? _tryGetPersistentWatchlistSeed;
    private Action<string>? _onSandboxTelemetryCleanup;
    private Action<string>? _onSandboxStopped;
    private Action<string, string?>? _onAgentRestarted;
    private Action<string, string?, string?, IReadOnlyList<CopiedInBaselineFile>>? _onCopiedInFilesRecorded;
    private Action? _onBackgroundDiskMutation;
    private Func<string, bool>? _hasActiveSoftwareJobForTemplate;
    private bool _defaultBehaviorMonitoringEnabled = true;
    private bool _defaultApiHookingEnabled;
    private int _debugLoggingEnabled;
    private int _activeCopyCount;
    private int _activeVpnSetupCount;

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
        Func<ActiveSandboxSession, CancellationToken, Task<bool>>? isHcsVmRunningAsync = null)
    {
        _configStore = configStore;
        _hcsComputeManager = hcsComputeManager;
        _hcnNetworkManager = hcnNetworkManager;
        _vhdxManager = vhdxManager;
        _gpuDriverCacheManager = new GpuDriverCacheManager(
            configStore.CacheDirectory,
            vhdxManager,
            new LoggerDiagnosticSinkAdapter(logger));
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
        _vpnAdapterResolver = vpnAdapterResolver ?? HostVpnAdapterDiscovery.ResolveAdapterBinding;
        _isEffectiveAdmin = isEffectiveAdmin;
        _serviceImagePath = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(_serviceImagePath)
            && AdminSessionLeaseManager.IsSandvisorServiceBinary(_serviceImagePath))
        {
            BinarySignatureState selfState = AuthenticodeVerifier.GetBinarySignatureState(
                _serviceImagePath,
                out string? selfThumbprint);
            if (selfState == BinarySignatureState.VerifiedSigned)
            {
                _serviceSignerThumbprint = selfThumbprint;
            }
            else if (selfState == BinarySignatureState.VerificationError)
            {
                _selfSignatureVerificationFailed = true;
            }
        }
    }

    public string? CurrentLaunchPhase =>
        Volatile.Read(ref _activeCopyCount) > 0
            ? "Copying"
            : Volatile.Read(ref _activeVpnSetupCount) > 0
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
        Func<string, Dictionary<string, CopiedInBaselineEntry>?> tryGetCopiedInBaselineFiles,
        Func<string, IReadOnlyList<TelemetryFileEvent>, int> countUnreportedOfflineFiles,
        Func<string, PersistentTelemetryWatchSeed?>? tryGetPersistentWatchlistSeed = null)
    {
        ArgumentNullException.ThrowIfNull(getMaxGuestNetworkSequence);
        ArgumentNullException.ThrowIfNull(countGuestNetworkEventsAfterSequence);
        ArgumentNullException.ThrowIfNull(tryGetCopiedInBaselineFiles);
        ArgumentNullException.ThrowIfNull(countUnreportedOfflineFiles);
        _getMaxGuestNetworkSequence = getMaxGuestNetworkSequence;
        _countGuestNetworkEventsAfterSequence = countGuestNetworkEventsAfterSequence;
        _tryGetCopiedInBaselineFiles = tryGetCopiedInBaselineFiles;
        _countUnreportedOfflineFiles = countUnreportedOfflineFiles;
        _tryGetPersistentWatchlistSeed = tryGetPersistentWatchlistSeed;
    }

    internal void AttachTelemetryCleanup(Action<string> cleanupSandboxTelemetry)
    {
        ArgumentNullException.ThrowIfNull(cleanupSandboxTelemetry);
        _onSandboxTelemetryCleanup = cleanupSandboxTelemetry;
    }

    internal void AttachSoftwareJobGuard(Func<string, bool> hasActiveSoftwareJobForTemplate)
    {
        ArgumentNullException.ThrowIfNull(hasActiveSoftwareJobForTemplate);
        _hasActiveSoftwareJobForTemplate = hasActiveSoftwareJobForTemplate;
    }

    internal void AttachTelemetrySessionLifecycleHooks(
        Action<string> onSandboxStopped,
        Action<string, string?> onAgentRestarted)
    {
        ArgumentNullException.ThrowIfNull(onSandboxStopped);
        ArgumentNullException.ThrowIfNull(onAgentRestarted);
        _onSandboxStopped = onSandboxStopped;
        _onAgentRestarted = onAgentRestarted;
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

    public IReadOnlyList<CopyProgressInfo>? GetActiveCopyOperationsForCaller(
        CallerIdentityInfo caller,
        bool isAdmin)
    {
        if (_activeCopyOperations.IsEmpty)
        {
            return null;
        }

        List<CopyProgressInfo>? results = null;
        foreach (TrackedCopyOperation op in _activeCopyOperations.Values)
        {
            if ((isAdmin || HostEnvironmentService.IsOwnedByCaller(op.OwnerSid, caller.Sid))
                && op.TryGetActiveInfo(out CopyProgressInfo? activeInfo)
                && activeInfo is not null)
            {
                results ??= [];
                results.Add(activeInfo);
            }
        }

        return results;
    }

    public Task<IpcResponse> HandleCancelLaunchOperationAsync(
        string requestId,
        string? operationId,
        CallerIdentityInfo caller)
    {
        if (string.IsNullOrWhiteSpace(operationId))
        {
            return Task.FromResult(new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload")));
        }

        string trimmedId = operationId.Trim();
        TrackedCopyOperation? op = null;
        string scopedKey = BuildOperationTrackingKey(caller.Sid, trimmedId);
        if (!_activeCopyOperations.TryGetValue(scopedKey, out op))
        {
            if (IsEffectiveAdmin(caller))
            {
                foreach (TrackedCopyOperation candidate in _activeCopyOperations.Values)
                {
                    if (string.Equals(candidate.OperationId, trimmedId, StringComparison.OrdinalIgnoreCase))
                    {
                        op = candidate;
                        break;
                    }
                }
            }

            if (op is null)
            {
                return Task.FromResult(new IpcResponse(requestId, Success: true));
            }
        }

        if (!IsAuthorizedForSandbox(caller, op.OwnerSid))
        {
            return Task.FromResult(ElevationRequiredResponse(requestId));
        }

        op.MarkCanceled();
        try
        {
            op.Cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Operation already finished and cleaned up its CTS.
        }

        return Task.FromResult(new IpcResponse(requestId, Success: true));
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
            return InvalidResourceIdResponse(requestId, trimmedSandboxId);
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
                return ElevationRequiredResponse(requestId);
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
            if (session.RuntimeVmId == Guid.Empty || session.AgentHealth != GuestAgentHealth.Healthy)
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
            await DeployHookBinariesBestEffortAsync(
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
        ArgumentNullException.ThrowIfNull(caller);

        hasOtherUsersRunning = false;
        hasActiveTemplateMaintenance = false;
        var results = new List<RunningSandboxInfo>(_runningSessions.Count);
        foreach (ActiveSandboxSession session in _runningSessions.Values)
        {
            if (session.IsTemplateMaintenance)
            {
                hasActiveTemplateMaintenance = true;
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

            if (isAdmin || ownedByCaller)
            {
                results.Add(session.ToRunningInfo());
            }
        }

        return results;
    }

    internal async Task<HcsPlan9Share> AddUserPlan9ShareWithCallerLockAsync(
        SafeHcsSystemHandle systemHandle,
        string computeSystemId,
        HcsPlan9Share share,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(systemHandle);
        ArgumentException.ThrowIfNullOrWhiteSpace(computeSystemId);
        ArgumentNullException.ThrowIfNull(share);
        ArgumentNullException.ThrowIfNull(caller);

        bool isReadOnly = (share.Flags & (int)HcsPlan9ShareFlags.ReadOnly) != 0;

        (SafeFileHandle lockedDirHandle, string finalPath) = PipeSecurityHelper.OpenDirectoryHandleLockedNoReparseAsCaller(
            caller,
            share.Path,
            requireWriteAccess: !isReadOnly);

        using (lockedDirHandle)
        {
            string? callerProfile = PipeSecurityHelper.TryResolveCallerUserProfileDirectory(caller);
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

            if (!PipeSecurityHelper.TryOpenVerifiedCallerPrimaryToken(caller, out SafeKernelHandle callerToken)
                || callerToken.IsInvalid)
            {
                callerToken.Dispose();
                throw new UnauthorizedAccessException(
                    "Unable to verify caller identity token for host folder sharing.");
            }

            HcsPlan9Share lockedShare = share with { Path = finalPath };
            using (callerToken)
            {
                if (!PipeSecurityHelper.TryCreatePrivilegeStrippedPlan9Token(
                        callerToken,
                        out SafeKernelHandle restrictedPlan9Token)
                    || restrictedPlan9Token.IsInvalid)
                {
                    restrictedPlan9Token.Dispose();
                    throw new UnauthorizedAccessException(
                        "Unable to create privilege-stripped caller identity token for host folder sharing.");
                }

                using (restrictedPlan9Token)
                {
                    await _hcsComputeManager.AddPlan9ShareRuntimeAsync(
                        systemHandle,
                        lockedShare,
                        computeSystemId,
                        identityToken: restrictedPlan9Token.DangerousGetHandle(),
                        cancellationToken: cancellationToken).ConfigureAwait(false);
                }
            }

            return lockedShare;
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
            PipeSecurityHelper.OpenPinnedReadOnlyFileHandleNoReparseAsCaller(caller, hostFilePath);

        VirtualReadOnlyPlan9Server server;
        bool handleOwnershipTransferred = false;
        try
        {
            string? callerProfile = PipeSecurityHelper.TryResolveCallerUserProfileDirectory(caller);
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

    private static async Task DisposeRdpTunnelBestEffortAsync(ActiveSandboxSession session)
    {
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

    private static IpcResponse ElevationRequiredResponse(string requestId)
    {
        return new IpcResponse(
            RequestId: requestId,
            Success: false,
            ErrorMessage: SandvisorLocalizer.Get("ServiceErr.ElevationRequired"),
            ErrorCode: IpcErrorCodes.ElevationRequired);
    }

    private static IpcResponse InvalidResourceIdResponse(string requestId, string id)
    {
        return new IpcResponse(
            RequestId: requestId,
            Success: false,
            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.InvalidResourceId", id),
            ErrorCode: IpcErrorCodes.AccessDenied);
    }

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

    public static string ResolveGuestMountPoint(SharedFolderRule rule, HcsPlan9Share share)
    {
        return string.IsNullOrWhiteSpace(rule.GuestMountPath)
            ? $@"{SandvisorConstants.DefaultGuestSharesRoot}\{share.AccessName}"
            : rule.GuestMountPath.Trim();
    }

    public async Task<IpcResponse> HandleStartTemplateMaintenanceAsync(
        string requestId,
        string? templateId,
        string? installerPath,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(templateId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedTemplateId = templateId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedTemplateId))
        {
            return InvalidResourceIdResponse(requestId, trimmedTemplateId);
        }

        string? normalizedInstallerPath = null;
        if (!string.IsNullOrWhiteSpace(installerPath))
        {
            try
            {
                string fullInstallerPath = PipeSecurityHelper.ValidateCallerHostPathSyntax(installerPath.Trim().Trim('"'));
                bool installerExists = PipeSecurityHelper.RunAsCaller(
                    caller,
                    () => File.Exists(fullInstallerPath) || Directory.Exists(fullInstallerPath));
                if (!installerExists)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TargetNotFound", fullInstallerPath));
                }

                normalizedInstallerPath = Path.TrimEndingDirectorySeparator(fullInstallerPath);
            }
            catch (Exception ex) when (ex is ArgumentException or UnauthorizedAccessException)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.AccessDenied);
            }
        }

        string maintenanceSandboxId = GetMaintenanceSandboxId(trimmedTemplateId);
        const int MaxPrimeWaitRetries = 3;

        for (int attempt = 0; ; attempt++)
        {
            (IpcResponse? response, ActiveSandboxSession? sessionToAwaitPrime) =
                await TryStartTemplateMaintenanceUnderLocksAsync(
                    requestId,
                    trimmedTemplateId,
                    maintenanceSandboxId,
                    normalizedInstallerPath,
                    caller,
                    allowPrimeDeferral: attempt < MaxPrimeWaitRetries,
                    cancellationToken).ConfigureAwait(false);

            if (response is not null)
            {
                return response;
            }

            if (sessionToAwaitPrime is not null)
            {
                await sessionToAwaitPrime.RdpPrimeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
                sessionToAwaitPrime.RdpPrimeGate.Release();
                continue;
            }

            throw new InvalidOperationException("Unexpected null response from template maintenance startup.");
        }
    }

    private async Task<(IpcResponse? Response, ActiveSandboxSession? SessionToAwaitPrime)>
        TryStartTemplateMaintenanceUnderLocksAsync(
            string requestId,
            string trimmedTemplateId,
            string maintenanceSandboxId,
            string? normalizedInstallerPath,
            CallerIdentityInfo caller,
            bool allowPrimeDeferral,
            CancellationToken cancellationToken)
    {
        using IDisposable templateLock = await AcquireTemplateLockAsync(trimmedTemplateId, cancellationToken)
            .ConfigureAwait(false);
        using IDisposable sandboxLock = await AcquireSandboxLockAsync(maintenanceSandboxId, cancellationToken)
            .ConfigureAwait(false);
        {
            {
                SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                SoftwareTemplateRecord? template = FindTemplate(state, trimmedTemplateId);
                if (template is null)
                {
                    return (new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", trimmedTemplateId),
                        ErrorCode: IpcErrorCodes.NotFound), null);
                }

                BaseImageRecord? baseImage = FindBaseImage(state, template.BaseImageId);
                if (baseImage is null)
                {
                    return (new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format(
                            "ServiceErr.TemplateBaseImageNotFound",
                            template.BaseImageId,
                            template.Name),
                        ErrorCode: IpcErrorCodes.NotFound), null);
                }

                if (GuestEnvironmentCompatibility.IsTemplateOutdated(state, template))
                {
                    return (new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateOutdated", template.Name),
                        ErrorCode: IpcErrorCodes.PreconditionFailed), null);
                }

                if (_runningSessions.TryGetValue(maintenanceSandboxId, out ActiveSandboxSession? existingMaint))
                {
                    if (!existingMaint.IsTemplateMaintenance)
                    {
                        return (InvalidResourceIdResponse(requestId, maintenanceSandboxId), null);
                    }

                    if (!IsAuthorizedForSession(caller, existingMaint))
                    {
                        return (ElevationRequiredResponse(requestId), null);
                    }

                    // Release templateLock and sandboxLock BEFORE awaiting RdpPrimeGate so
                    // CleanupExitedSessionAsync / StopSandbox cannot deadlock waiting for sandboxLock.
                    if (allowPrimeDeferral && existingMaint.RdpPrimeGate.CurrentCount == 0)
                    {
                        return (null, existingMaint);
                    }

                    if (caller.ProcessId > 0
                        && !AdminSessionLeaseManager.IsSandvisorServiceBinary(_serviceImagePath))
                    {
                        existingMaint.RdpTunnel.AllowProcessId(caller.ProcessId);
                    }

                    string? existingMaintVpnWarning = EvaluateAndLogVpnAvailabilityWarning(
                        existingMaint.SandboxId,
                        existingMaint.Name,
                        existingMaint.EffectiveNetwork,
                        ownerSid: null);

                    return (new IpcResponse(
                        RequestId: requestId,
                        Success: true,
                        LaunchedSandbox: existingMaint.ToRunningInfo(),
                        Template: template,
                        WarningMessage: existingMaintVpnWarning), null);
                }

                if (_hasActiveSoftwareJobForTemplate?.Invoke(template.Id) == true)
                {
                    return (new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", template.Name),
                        ErrorCode: IpcErrorCodes.Conflict), null);
                }

                if (string.IsNullOrWhiteSpace(template.VhdxPath)
                    || !ResourceIdValidator.IsPathWithinDirectory(template.VhdxPath, _configStore.DataRootPath)
                    || !File.Exists(template.VhdxPath))
                {
                    return (new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateDiskMissing", template.VhdxPath)), null);
                }

                IReadOnlyList<string> dependents = GetDependentSandboxNames(state, template.Id);
                if (dependents.Count > 0)
                {
                    return (new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format(
                            "ServiceErr.TemplateDependentSandboxes",
                            template.Name,
                            string.Join(", ", dependents))), null);
                }

                long maintOpId = _activityLog?.StartOperation(
                    ActivityCategory.Template,
                    SandvisorLocalizer.Format("Activity.MaintenanceStarting", template.Name),
                    SandvisorLocalizer.Get("Activity.MaintenanceStartingDetail"),
                    template.Id,
                    titleKey: "Activity.MaintenanceStarting",
                    titleArgs: [template.Name],
                    detailKey: "Activity.MaintenanceStartingDetail",
                    diagnosticTrace: string.Create(
                        CultureInfo.InvariantCulture,
                        $"templateId={template.Id}\nbaseImageId={template.BaseImageId}\nmode=Maintenance\nwasSealed={template.IsSealedReadOnly}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(template.VhdxPath)}\nvhdx={template.VhdxPath}")) ?? 0;

                bool wasSealedReadOnly = template.IsSealedReadOnly;
                bool persistedUnsealed = false;
                bool unlockedDisk = false;

                try
                {
                    // Persist IsSealedReadOnly = false BEFORE invalidating warm standby so concurrent
                    // WarmStandbyPool.ReconcileAsync calls cannot immediately re-boot a standby VM on this template.
                    if (wasSealedReadOnly)
                    {
                        template = template with
                        {
                            IsSealedReadOnly = false,
                            UpdatedAtUtc = DateTimeOffset.UtcNow,
                        };
                        await _configStore.UpsertTemplateAsync(template, cancellationToken).ConfigureAwait(false);
                        persistedUnsealed = true;
                    }

                    // Invalidate warm standby BEFORE releasing the read-only lock on the template VHDX.
                    await _warmStandbyPool.InvalidateTemplateAsync(template.Id, cancellationToken).ConfigureAwait(false);

                    // Wait for Hyper-V vmwp.exe to finish releasing any read-only parent lock after standby termination.
                    await WaitForExclusiveVhdxAccessAsync(template.VhdxPath, template.Name, cancellationToken)
                        .ConfigureAwait(false);

                    _vhdxManager.SetReadOnlyLock(template.VhdxPath, readOnly: false);
                    unlockedDisk = true;

                    DateTimeOffset now = DateTimeOffset.UtcNow;
                    NetworkProfileConfig maintenanceNetwork = ResolveTemplateMaintenanceNetwork(state.Settings);
                    var maintenanceProfile = new SandboxProfile(
                        Id: maintenanceSandboxId,
                        Name: $"{template.Name} (Editor)",
                        TemplateId: template.Id,
                        LifecycleMode: LifecycleMode.Persistent,
                        ActiveVhdxPath: template.VhdxPath,
                        SavedStateFilePath: null,
                        Resources: new ResourceQuotaSettings(
                            ProcessorCount: Math.Clamp(state.Settings.TemplateProcessorCount, 1, Environment.ProcessorCount),
                            MemoryLimitMb: Math.Clamp(state.Settings.TemplateMemoryLimitMb, 2048, 65536),
                            AllowMemoryOvercommit: true,
                            EnableColdDiscardHint: true),
                        Gpu: new GpuSettings(GpuMode.Disabled),
                        Network: maintenanceNetwork,
                        Redirection: new DeviceRedirectionSettings(
                            Clipboard: state.Settings.TemplateClipboardMode,
                            RedirectAudioOutput: true),
                        SharedFolders: [],
                        Snapshots: [],
                        BorderAccentHex: MaintenanceBorderAccentHex,
                        PinnedOnHome: false,
                        CreatedAtUtc: now,
                        LastUsedAtUtc: now);

                    IReadOnlyList<string> maintenanceTargets = string.IsNullOrWhiteSpace(normalizedInstallerPath)
                        ? []
                        : [normalizedInstallerPath];
                    SandvisorGlobalSettings maintCallerSettings = state.GetEffectiveSettingsForUser(caller.Sid);
                    string guestDropFolder = ResolveGuestDropFolder(
                        maintCallerSettings.DefaultDropLocation,
                        BaseImageBuilder.ResolveGuestUsername(template, baseImage));

                    (ActiveSandboxSession session, GuestLaunchDescriptor launchDescriptor, _) = await BootNewSessionAsync(
                        profile: maintenanceProfile,
                        template: template,
                        baseImage: baseImage,
                        targetPaths: maintenanceTargets,
                        arguments: null,
                        guestDropFolder: guestDropFolder,
                        caller: caller,
                        isTemplateMaintenance: true,
                        maintenanceTemplateId: template.Id,
                        standbyVm: null,
                        defaultBehaviorMonitoring: false,
                        stopOnReset: true,
                        cancellationToken: cancellationToken).ConfigureAwait(false);

                    _activityLog?.CompleteOperation(
                        maintOpId,
                        ActivitySeverity.Success,
                        SandvisorLocalizer.Format("Activity.MaintenanceReady", template.Name),
                        SandvisorLocalizer.Get("Activity.MaintenanceReadyDetail"),
                        titleKey: "Activity.MaintenanceReady",
                        titleArgs: [template.Name],
                        detailKey: "Activity.MaintenanceReadyDetail",
                        diagnosticTrace: string.Create(
                            CultureInfo.InvariantCulture,
                            $"vmId={session.ComputeSystemId}\nruntimeVmId={session.RuntimeVmId:D}\ntemplateId={template.Id}\nmode=Maintenance\nnetwork={session.EffectiveNetwork.Mode}\nrdpPort={session.RdpTunnel.LocalPort}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(template.VhdxPath)}\nvhdx={template.VhdxPath}"));

                    string? maintenanceVpnWarning = EvaluateAndLogVpnAvailabilityWarning(
                        session.SandboxId,
                        session.Name,
                        session.EffectiveNetwork,
                        ownerSid: null);

                    return (new IpcResponse(
                        RequestId: requestId,
                        Success: true,
                        LaunchedSandbox: session.ToRunningInfo(launchDescriptor),
                        Template: template,
                        WarningMessage: maintenanceVpnWarning), null);
                }
                catch (Exception ex)
                {
                    LogTemplateMaintenanceFailed(_logger, template.Id, template.Name, ex);
                    _activityLog?.CompleteOperation(
                        maintOpId,
                        ActivitySeverity.Error,
                        SandvisorLocalizer.Format("Activity.MaintenanceFailed", template.Name),
                        ex.Message,
                        titleKey: "Activity.MaintenanceFailed",
                        titleArgs: [template.Name],
                        diagnosticTrace: string.Create(
                            CultureInfo.InvariantCulture,
                            $"templateId={template.Id}\nmode=Maintenance\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(template.VhdxPath)}\nvhdx={template.VhdxPath}\nerror={ex.GetType().Name}: {ex.Message}"));

                    if (wasSealedReadOnly)
                    {
                        if (unlockedDisk && File.Exists(template.VhdxPath))
                        {
                            _vhdxManager.SetReadOnlyLock(template.VhdxPath, readOnly: true);
                        }

                        if (persistedUnsealed)
                        {
                            await _configStore.UpsertTemplateAsync(
                                template with { IsSealedReadOnly = true, UpdatedAtUtc = DateTimeOffset.UtcNow },
                                CancellationToken.None).ConfigureAwait(false);
                        }

                        if (HostEnvironmentService.IsRunningElevated())
                        {
                            await _warmStandbyPool.ReconcileAsync(CancellationToken.None).ConfigureAwait(false);
                        }
                    }

                    throw;
                }
            }
        }
    }

    internal async Task<ActiveSandboxSession> EnsureTemplateMaintenanceSessionForSoftwareJobAsync(
        string templateId,
        CallerIdentityInfo caller,
        bool temporaryAllowInternet,
        bool restartMaintenanceForNetwork,
        CancellationToken cancellationToken)
    {
        string trimmedTemplateId = templateId.Trim();
        string maintenanceSandboxId = GetMaintenanceSandboxId(trimmedTemplateId);
        using IDisposable templateLock = await AcquireTemplateLockAsync(trimmedTemplateId, cancellationToken)
            .ConfigureAwait(false);
        using IDisposable sandboxLock = await AcquireSandboxLockAsync(maintenanceSandboxId, cancellationToken)
            .ConfigureAwait(false);
        {
            {
                SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                SoftwareTemplateRecord template = FindTemplate(state, trimmedTemplateId)
                    ?? throw new InvalidOperationException(SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", trimmedTemplateId));

                BaseImageRecord baseImage = FindBaseImage(state, template.BaseImageId)
                    ?? throw new InvalidOperationException(SandvisorLocalizer.Format(
                        "ServiceErr.TemplateBaseImageNotFound",
                        template.BaseImageId,
                        template.Name));

                if (_runningSessions.TryGetValue(maintenanceSandboxId, out ActiveSandboxSession? existingMaint))
                {
                    bool needsNetworkRestart = existingMaint.EffectiveNetwork.Mode == NetworkIsolationMode.AirGapped
                        && temporaryAllowInternet;
                    if (!needsNetworkRestart)
                    {
                        return existingMaint;
                    }

                    if (!restartMaintenanceForNetwork)
                    {
                        throw new InvalidOperationException(SandvisorLocalizer.Get("ServiceErr.MaintenanceAirGappedRestartRequired"));
                    }

                    await StopSandboxLockedAsync(
                        maintenanceSandboxId,
                        caller,
                        cancellationToken,
                        reconcileWarmStandby: false,
                        sealMaintenanceTemplate: false).ConfigureAwait(false);
                }

                return await BootHeadlessMaintenanceLockedAsync(
                    state,
                    template,
                    baseImage,
                    maintenanceSandboxId,
                    caller,
                    temporaryAllowInternet,
                    cancellationToken).ConfigureAwait(false);
            }
        }
    }

    internal async Task<ActiveSandboxSession> BounceTemplateMaintenanceSessionAsync(
        string templateId,
        CallerIdentityInfo caller,
        bool temporaryAllowInternet,
        CancellationToken cancellationToken)
    {
        string trimmedTemplateId = templateId.Trim();
        string maintenanceSandboxId = GetMaintenanceSandboxId(trimmedTemplateId);
        using IDisposable templateLock = await AcquireTemplateLockAsync(trimmedTemplateId, cancellationToken)
            .ConfigureAwait(false);
        using IDisposable sandboxLock = await AcquireSandboxLockAsync(maintenanceSandboxId, cancellationToken)
            .ConfigureAwait(false);
        {
            {
                if (_runningSessions.ContainsKey(maintenanceSandboxId))
                {
                    await StopSandboxLockedAsync(
                        maintenanceSandboxId,
                        caller,
                        cancellationToken,
                        reconcileWarmStandby: false,
                        sealMaintenanceTemplate: false).ConfigureAwait(false);
                }

                SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                SoftwareTemplateRecord template = FindTemplate(state, trimmedTemplateId)
                    ?? throw new InvalidOperationException(SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", trimmedTemplateId));

                BaseImageRecord baseImage = FindBaseImage(state, template.BaseImageId)
                    ?? throw new InvalidOperationException(SandvisorLocalizer.Format(
                        "ServiceErr.TemplateBaseImageNotFound",
                        template.BaseImageId,
                        template.Name));

                return await BootHeadlessMaintenanceLockedAsync(
                    state,
                    template,
                    baseImage,
                    maintenanceSandboxId,
                    caller,
                    temporaryAllowInternet,
                    cancellationToken).ConfigureAwait(false);
            }
        }
    }

    internal async Task<SoftwareTemplateRecord?> StopMaintenanceAndSealTemplateAsync(
        string templateId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        string trimmedTemplateId = templateId.Trim();
        string maintenanceSandboxId = GetMaintenanceSandboxId(trimmedTemplateId);
        using IDisposable templateLock = await AcquireTemplateLockAsync(trimmedTemplateId, cancellationToken)
            .ConfigureAwait(false);
        using IDisposable sandboxLock = await AcquireSandboxLockAsync(maintenanceSandboxId, cancellationToken)
            .ConfigureAwait(false);
        {
            {
                SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                SoftwareTemplateRecord? template = FindTemplate(state, trimmedTemplateId);
                if (template is null)
                {
                    return null;
                }

                bool stoppedMaintenance = false;
                if (_runningSessions.ContainsKey(maintenanceSandboxId))
                {
                    await StopSandboxLockedAsync(
                        maintenanceSandboxId,
                        caller,
                        cancellationToken,
                        reconcileWarmStandby: false,
                        sealMaintenanceTemplate: false).ConfigureAwait(false);
                    stoppedMaintenance = true;
                }

                if (string.IsNullOrWhiteSpace(template.VhdxPath)
                    || !ResourceIdValidator.IsPathWithinDirectory(template.VhdxPath, _configStore.DataRootPath)
                    || !File.Exists(template.VhdxPath))
                {
                    return null;
                }

                SoftwareTemplateRecord sealedTemplate = await FinalizeTemplateDiskLockedAsync(
                    template,
                    forceCompactCheck: stoppedMaintenance,
                    cancellationToken).ConfigureAwait(false);

                SandvisorStateDocument postSealState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                SoftwareTemplateRecord? currentDefault = !string.IsNullOrWhiteSpace(postSealState.Settings.DefaultTemplateId)
                    ? FindTemplate(postSealState, postSealState.Settings.DefaultTemplateId)
                    : null;
                if (currentDefault is null || GuestEnvironmentCompatibility.IsTemplateOutdated(postSealState, currentDefault))
                {
                    await _configStore.UpdateSettingsAsync(
                        postSealState.Settings with { DefaultTemplateId = sealedTemplate.Id },
                        cancellationToken).ConfigureAwait(false);
                }

                if (HostEnvironmentService.IsRunningElevated())
                {
                    await _warmStandbyPool.ReconcileAsync(cancellationToken).ConfigureAwait(false);
                }

                return sealedTemplate;
            }
        }
    }

    private async Task<ActiveSandboxSession> BootHeadlessMaintenanceLockedAsync(
        SandvisorStateDocument state,
        SoftwareTemplateRecord template,
        BaseImageRecord baseImage,
        string maintenanceSandboxId,
        CallerIdentityInfo caller,
        bool temporaryAllowInternet,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(template.VhdxPath)
            || !ResourceIdValidator.IsPathWithinDirectory(template.VhdxPath, _configStore.DataRootPath)
            || !File.Exists(template.VhdxPath))
        {
            throw new FileNotFoundException(
                SandvisorLocalizer.Format("ServiceErr.TemplateDiskMissing", template.VhdxPath ?? string.Empty),
                template.VhdxPath);
        }

        IReadOnlyList<string> dependents = GetDependentSandboxNames(state, template.Id);
        if (dependents.Count > 0)
        {
            throw new InvalidOperationException(SandvisorLocalizer.Format(
                "ServiceErr.TemplateDependentSandboxes",
                template.Name,
                string.Join(", ", dependents)));
        }

        bool wasSealedReadOnly = template.IsSealedReadOnly;
        bool persistedUnsealed = false;
        bool unlockedDisk = false;

        try
        {
            if (wasSealedReadOnly)
            {
                template = template with
                {
                    IsSealedReadOnly = false,
                    UpdatedAtUtc = DateTimeOffset.UtcNow,
                };
                await _configStore.UpsertTemplateAsync(template, cancellationToken).ConfigureAwait(false);
                persistedUnsealed = true;
            }

            await _warmStandbyPool.InvalidateTemplateAsync(template.Id, cancellationToken).ConfigureAwait(false);
            await WaitForExclusiveVhdxAccessAsync(template.VhdxPath, template.Name, cancellationToken).ConfigureAwait(false);
            _vhdxManager.SetReadOnlyLock(template.VhdxPath, readOnly: false);
            unlockedDisk = true;

            DateTimeOffset now = DateTimeOffset.UtcNow;
            NetworkProfileConfig maintenanceNetwork = ResolveTemplateMaintenanceNetwork(state.Settings);
            if (temporaryAllowInternet && maintenanceNetwork.Mode == NetworkIsolationMode.AirGapped)
            {
                maintenanceNetwork = new NetworkProfileConfig(Mode: NetworkIsolationMode.InternetOnly);
            }

            var maintenanceProfile = new SandboxProfile(
                Id: maintenanceSandboxId,
                Name: $"{template.Name} (Editor)",
                TemplateId: template.Id,
                LifecycleMode: LifecycleMode.Persistent,
                ActiveVhdxPath: template.VhdxPath,
                SavedStateFilePath: null,
                Resources: new ResourceQuotaSettings(
                    ProcessorCount: Math.Clamp(state.Settings.TemplateProcessorCount, 1, Environment.ProcessorCount),
                    MemoryLimitMb: Math.Clamp(state.Settings.TemplateMemoryLimitMb, 2048, 65536),
                    AllowMemoryOvercommit: true,
                    EnableColdDiscardHint: true),
                Gpu: new GpuSettings(GpuMode.Disabled),
                Network: maintenanceNetwork,
                Redirection: new DeviceRedirectionSettings(
                    Clipboard: state.Settings.TemplateClipboardMode,
                    RedirectAudioOutput: true),
                SharedFolders: [],
                Snapshots: [],
                BorderAccentHex: MaintenanceBorderAccentHex,
                PinnedOnHome: false,
                CreatedAtUtc: now,
                LastUsedAtUtc: now);

            string guestDropFolder = ResolveGuestDropFolder(
                state.Settings.DefaultDropLocation,
                BaseImageBuilder.ResolveGuestUsername(template, baseImage));

            (ActiveSandboxSession session, _, _) = await BootNewSessionAsync(
                profile: maintenanceProfile,
                template: template,
                baseImage: baseImage,
                targetPaths: [],
                arguments: null,
                guestDropFolder: guestDropFolder,
                caller: caller,
                isTemplateMaintenance: true,
                maintenanceTemplateId: template.Id,
                standbyVm: null,
                defaultBehaviorMonitoring: false,
                stopOnReset: true,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            return session;
        }
        catch
        {
            if (wasSealedReadOnly)
            {
                if (unlockedDisk && File.Exists(template.VhdxPath))
                {
                    _vhdxManager.SetReadOnlyLock(template.VhdxPath, readOnly: true);
                }

                if (persistedUnsealed)
                {
                    await _configStore.UpsertTemplateAsync(
                        template with { IsSealedReadOnly = true, UpdatedAtUtc = DateTimeOffset.UtcNow },
                        CancellationToken.None).ConfigureAwait(false);
                }

                if (HostEnvironmentService.IsRunningElevated())
                {
                    await _warmStandbyPool.ReconcileAsync(CancellationToken.None).ConfigureAwait(false);
                }
            }

            throw;
        }
    }

    public async Task<IpcResponse> HandleLaunchSandboxAsync(
        string requestId,
        LaunchSandboxRequest? launchRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (launchRequest is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        if (!string.IsNullOrWhiteSpace(launchRequest.SandboxId)
            && !ResourceIdValidator.IsValidId(launchRequest.SandboxId.Trim()))
        {
            return InvalidResourceIdResponse(requestId, launchRequest.SandboxId.Trim());
        }

        if (!string.IsNullOrWhiteSpace(launchRequest.TemplateId)
            && !ResourceIdValidator.IsValidId(launchRequest.TemplateId.Trim()))
        {
            return InvalidResourceIdResponse(requestId, launchRequest.TemplateId.Trim());
        }

        if (launchRequest.CustomNetworkProfile is not null
            && !WfpIsolationManager.TryValidateNetworkProfile(launchRequest.CustomNetworkProfile, out string? launchNetworkError))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: launchNetworkError ?? "Invalid network profile configuration.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        List<(string Path, FileDeliveryMode RequestedMode)> requestedTargets;
        try
        {
            requestedTargets = CollectRequestedTargets(launchRequest);
        }
        catch (ArgumentOutOfRangeException ex)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }
        catch (ArgumentException ex)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        string? callerUserProfile = PipeSecurityHelper.TryResolveCallerUserProfileDirectory(caller);
        List<ResolvedTargetItem> resolvedTargets = new(requestedTargets.Count);
        List<string> normalizedTargetPaths = new(requestedTargets.Count);

        for (int i = 0; i < requestedTargets.Count; i++)
        {
            (string targetPath, FileDeliveryMode requestedMode) = requestedTargets[i];
            bool isFile;
            bool isDirectory;
            try
            {
                (isFile, isDirectory) = PipeSecurityHelper.RunAsCaller(
                    caller,
                    () => (File.Exists(targetPath), Directory.Exists(targetPath)));
            }
            catch (UnauthorizedAccessException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.AccessDenied);
            }

            if (!isFile && !isDirectory)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TargetNotFound", targetPath),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            FileDeliveryMode effectiveMode = HostPathMappingPolicy.ResolveEffectiveMode(requestedMode, isFile: !isDirectory);
            HostPathPolicyEvaluation policy = HostPathMappingPolicy.Evaluate(
                targetPath,
                isFile: !isDirectory,
                effectiveMode,
                dataRootPath: _configStore.DataRootPath,
                callerUserProfilePath: callerUserProfile);
            if (policy.IsBlocked)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: policy.Message ?? SandvisorLocalizer.Format("ServiceErr.PathBlockedSystem", targetPath),
                    ErrorCode: policy.ErrorCode ?? IpcErrorCodes.SensitivePathBlocked);
            }

            if (!launchRequest.ForceHostInstalledRun)
            {
                PathAnalysisResult analysis = PathSafetyAnalyzer.Analyze(targetPath);
                if (analysis.RequiresHostInstallWarning)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: analysis.WarningMessage
                            ?? "Target executable resides in a host installation directory.");
                }
            }

            resolvedTargets.Add(new ResolvedTargetItem(targetPath, isDirectory, effectiveMode));
            normalizedTargetPaths.Add(targetPath);
        }

        using var operationCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        string? operationTrackingKey = null;
        TrackedCopyOperation? trackedCopyOp = null;
        if (HasAnyCopyTarget(resolvedTargets))
        {
            string targetLabel = resolvedTargets.Count == 1
                ? Path.GetFileName(Path.TrimEndingDirectorySeparator(resolvedTargets[0].HostPath))
                : string.Create(CultureInfo.InvariantCulture, $"{resolvedTargets.Count} items");
            if (string.IsNullOrWhiteSpace(targetLabel))
            {
                targetLabel = resolvedTargets[0].HostPath;
            }

            (operationTrackingKey, trackedCopyOp) = RegisterTrackedCopyOperation(
                requestedOperationId: launchRequest.OperationId,
                sandboxId: launchRequest.SandboxId?.Trim() ?? string.Empty,
                ownerSid: caller.Sid,
                targetName: targetLabel,
                cts: operationCts);
        }

        // Existing sandbox path: serialize with lock order templateLock -> sandboxLock.
        IpcResponse response;
        try
        {
            if (!string.IsNullOrWhiteSpace(launchRequest.SandboxId))
            {
                string targetSandboxId = launchRequest.SandboxId.Trim();
                response = await LaunchExistingSandboxAsync(
                    requestId,
                    launchRequest with { SandboxId = targetSandboxId },
                    targetSandboxId,
                    resolvedTargets,
                    normalizedTargetPaths,
                    trackedCopyOp,
                    caller,
                    operationCts.Token).ConfigureAwait(false);
            }
            else
            {
                response = await LaunchNewSandboxAsync(
                    requestId,
                    launchRequest,
                    resolvedTargets,
                    normalizedTargetPaths,
                    trackedCopyOp,
                    caller,
                    operationCts.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (operationCts.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            trackedCopyOp?.MarkCanceled();
            string sandboxLabel = launchRequest.SandboxId?.Trim() ?? "sandbox";
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.CopyCanceled", sandboxLabel),
                ErrorCode: IpcErrorCodes.OperationCanceled);
        }
        finally
        {
            if (trackedCopyOp is not null && operationTrackingKey is not null)
            {
                CompleteAndUnregisterTrackedCopyOperation(operationTrackingKey, trackedCopyOp);
            }
        }

        if (response is { Success: true, LaunchedSandbox: RunningSandboxInfo launched })
        {
            string launchedOwnerSid = _runningSessions.TryGetValue(launched.SandboxId, out ActiveSandboxSession? launchedSession)
                && !string.IsNullOrWhiteSpace(launchedSession.OwnerSid)
                ? launchedSession.OwnerSid
                : caller.Sid;
            string? vpnWarning = EvaluateAndLogVpnAvailabilityWarning(
                launched.SandboxId,
                launched.Name,
                launched.EffectiveNetwork,
                ownerSid: launchedOwnerSid);
            if (!string.IsNullOrWhiteSpace(vpnWarning))
            {
                response = response with
                {
                    WarningMessage = CombineWarningMessages(response.WarningMessage, vpnWarning),
                };
            }
        }

        return response;
    }

    public async Task<IpcResponse> HandleStopSandboxAsync(
        string requestId,
        string? sandboxId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return InvalidResourceIdResponse(requestId, trimmedId);
        }

        using IDisposable sandboxLock = await AcquireSandboxLockAsync(trimmedId, cancellationToken)
            .ConfigureAwait(false);
        {
            if (_runningSessions.TryGetValue(trimmedId, out ActiveSandboxSession? runningSession))
            {
                if (!IsAuthorizedForSession(caller, runningSession))
                {
                    return ElevationRequiredResponse(requestId);
                }

                if (runningSession.IsTemplateMaintenance
                    && !string.IsNullOrWhiteSpace(runningSession.MaintenanceTemplateId)
                    && _hasActiveSoftwareJobForTemplate?.Invoke(runningSession.MaintenanceTemplateId) == true)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", runningSession.Name),
                        ErrorCode: IpcErrorCodes.Conflict);
                }
            }

            if (runningSession is null)
            {
                SandboxProfile? persisted = await _configStore.GetSandboxAsync(trimmedId, cancellationToken).ConfigureAwait(false);
                if (persisted is not null && !IsAuthorizedForSandbox(caller, persisted.OwnerSid))
                {
                    return ElevationRequiredResponse(requestId);
                }
            }

            await StopSandboxLockedAsync(trimmedId, caller, cancellationToken).ConfigureAwait(false);
            return new IpcResponse(requestId, Success: true);
        }
    }

    public async Task<IpcResponse> HandleRestartSandboxAsync(
        string requestId,
        string? sandboxId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return InvalidResourceIdResponse(requestId, trimmedId);
        }

        // Maintain global lock order: templateLock BEFORE sandboxLock.
        for (int attempt = 0; attempt < 3; attempt++)
        {
            SandvisorStateDocument peekState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? peekProfile = FindSandbox(peekState, trimmedId);
            string? lockedTemplateId = peekProfile is not null && !string.IsNullOrWhiteSpace(peekProfile.TemplateId)
                ? peekProfile.TemplateId
                : null;

            IDisposable? templateLock = lockedTemplateId is not null
                ? await AcquireTemplateLockAsync(lockedTemplateId, cancellationToken).ConfigureAwait(false)
                : null;
            try
            {
                using IDisposable sandboxLock = await AcquireSandboxLockAsync(trimmedId, cancellationToken)
                    .ConfigureAwait(false);
                {
                    if (_runningSessions.TryGetValue(trimmedId, out ActiveSandboxSession? runningSession))
                    {
                        if (!IsAuthorizedForSession(caller, runningSession))
                        {
                            return ElevationRequiredResponse(requestId);
                        }

                        if (runningSession.IsTemplateMaintenance)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxCannotRestartMaintenance"),
                                ErrorCode: IpcErrorCodes.PreconditionFailed);
                        }

                        if (runningSession.LifecycleMode == LifecycleMode.Ephemeral)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxCannotRestartEphemeral"),
                                ErrorCode: IpcErrorCodes.PreconditionFailed);
                        }
                    }

                    SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                    SandboxProfile? profile = FindSandbox(state, trimmedId);
                    if (profile is null)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                            ErrorCode: IpcErrorCodes.NotFound);
                    }

                    if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
                    {
                        return ElevationRequiredResponse(requestId);
                    }

                    if (!string.Equals(profile.TemplateId, lockedTemplateId, StringComparison.OrdinalIgnoreCase)
                        && !string.IsNullOrWhiteSpace(profile.TemplateId))
                    {
                        continue;
                    }

                    if (profile.LifecycleMode != LifecycleMode.Persistent)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxPersistentOnly"),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    SoftwareTemplateRecord? template = FindTemplate(state, profile.TemplateId);
                    if (template is null)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", profile.TemplateId),
                            ErrorCode: IpcErrorCodes.NotFound);
                    }

                    BaseImageRecord? baseImage = FindBaseImage(state, template.BaseImageId);
                    if (baseImage is null)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageNotFound", template.BaseImageId),
                            ErrorCode: IpcErrorCodes.NotFound);
                    }

                    if (GuestEnvironmentCompatibility.IsSandboxOutdated(state, profile))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxOutdated", profile.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if (IsTemplateInMaintenance(template.Id))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateInMaintenance", template.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if (_hasActiveSoftwareJobForTemplate?.Invoke(template.Id) == true)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", template.Name),
                            ErrorCode: IpcErrorCodes.Conflict);
                    }

                    if (runningSession is not null)
                    {
                        await StopSandboxLockedAsync(trimmedId, caller, cancellationToken).ConfigureAwait(false);
                    }

                    if (string.IsNullOrWhiteSpace(profile.ActiveVhdxPath)
                        || !ResourceIdValidator.IsPathWithinDirectory(profile.ActiveVhdxPath, _configStore.DataRootPath)
                        || !File.Exists(profile.ActiveVhdxPath))
                    {
                        try
                        {
                            GuestControlClient.EnsureHostFreeSpaceReserve(
                                _configStore.DataRootPath,
                                GuestControlClient.MinHostFreeDiskReserveBytes);
                        }
                        catch (IOException ex)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: ex.Message,
                                ErrorCode: IpcErrorCodes.PreconditionFailed);
                        }

                        string activePath = Path.Combine(_configStore.SandboxesDirectory, profile.Id, "active.vhdx");
                        _vhdxManager.CreateDifferencingVhdx(activePath, template.VhdxPath);
                        profile = await _configStore.UpdateSandboxAsync(
                            profile.Id,
                            p => p with { ActiveVhdxPath = activePath },
                            cancellationToken).ConfigureAwait(false);
                    }

                    profile = await _configStore.UpdateSandboxAsync(
                        profile.Id,
                        p => p with { LastUsedAtUtc = DateTimeOffset.UtcNow },
                        cancellationToken).ConfigureAwait(false);

                    // Release templateLock before long VM boot so other sandboxes on this template are not blocked.
                    if (templateLock is not null)
                    {
                        templateLock.Dispose();
                        templateLock = null;
                    }

                    SandvisorGlobalSettings restartCallerSettings = state.GetEffectiveSettingsForUser(caller.Sid);
                    string guestDropFolder = ResolveGuestDropFolder(
                        restartCallerSettings.DefaultDropLocation,
                        BaseImageBuilder.ResolveGuestUsername(template, baseImage));

                    ActiveSandboxSession restartedSession;
                    GuestLaunchDescriptor launchDescriptor;
                    string? restartGpuWarning;
                    try
                    {
                        (restartedSession, launchDescriptor, restartGpuWarning) = await BootNewSessionAsync(
                            profile: profile,
                            template: template,
                            baseImage: baseImage,
                            targetPaths: [],
                            arguments: null,
                            guestDropFolder: guestDropFolder,
                            caller: caller,
                            isTemplateMaintenance: false,
                            maintenanceTemplateId: null,
                            standbyVm: null,
                            defaultBehaviorMonitoring: state.Settings.EnableBehaviorMonitoring,
                            defaultApiHooking: state.Settings.EnableApiHooking,
                            cancellationToken: cancellationToken).ConfigureAwait(false);
                    }
                    catch (SandboxAdmissionException ex)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: ex.Message,
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    string? restartVpnWarning = EvaluateAndLogVpnAvailabilityWarning(
                        restartedSession.SandboxId,
                        restartedSession.Name,
                        restartedSession.EffectiveNetwork,
                        ownerSid: restartedSession.OwnerSid);

                    SandvisorStateDocument updatedState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                    SandboxProfile latestProfile = updatedState.Sandboxes.FirstOrDefault(
                        s => string.Equals(s.Id, profile.Id, StringComparison.OrdinalIgnoreCase)) ?? profile;
                    return new IpcResponse(
                        RequestId: requestId,
                        Success: true,
                        State: updatedState,
                        LaunchedSandbox: restartedSession.ToRunningInfo(launchDescriptor),
                        Sandbox: latestProfile,
                        WarningMessage: CombineWarningMessages(restartGpuWarning, restartVpnWarning));
                }
            }
            finally
            {
                templateLock?.Dispose();
            }
        }

        return new IpcResponse(
            requestId,
            Success: false,
            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId));
    }

    public async Task<IpcResponse> HandleSaveSandboxStateAsync(
        string requestId,
        string? sandboxId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return InvalidResourceIdResponse(requestId, trimmedId);
        }

        using IDisposable sandboxLock = await AcquireSandboxLockAsync(trimmedId, cancellationToken)
            .ConfigureAwait(false);
        {
            if (!_runningSessions.TryGetValue(trimmedId, out ActiveSandboxSession? session))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", trimmedId),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (!IsAuthorizedForSession(caller, session))
            {
                return ElevationRequiredResponse(requestId);
            }

            if (session.AgentHealth != GuestAgentHealth.Healthy)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (session.LifecycleMode != LifecycleMode.Persistent || session.IsTemplateMaintenance)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxPersistentOnly"),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? profile = FindSandbox(state, trimmedId);
            if (profile is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            if (GuestEnvironmentCompatibility.IsSandboxOutdated(state, profile))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxOutdated", profile.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (profile.LifecycleMode != LifecycleMode.Persistent)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxPersistentOnly"),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            IReadOnlyList<HcsPlan9Share> extraShares = session.GetExtraPlan9SharesSnapshot();
            if (session.HasGpuPv || profile.Gpu.Mode != GpuMode.Disabled)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxCannotSaveStateGpu"));
            }

            if (session.HasPendingHardwareRestart)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxCannotSaveStatePendingRestart"));
            }

            if (!session.CanSaveVmState
                || session.HasPlan9Device
                || !HcsComputeManager.CanSaveVmState(
                    profile,
                    extraShares,
                    hasActiveVirtualPlan9Mounts: session.GetVirtualPlan9MountsSnapshot().Count > 0))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxCannotSaveStatePlan9"));
            }

            long requiredSaveSpaceBytes =
                ((long)Math.Clamp(
                    profile.Resources.MemoryLimitMb,
                    SandboxStorageCoordinator.MinSandboxMemoryMb,
                    SandboxStorageCoordinator.MaxSandboxMemoryMb) * 1024L * 1024L)
                + GuestControlClient.MinHostFreeDiskReserveBytes;
            try
            {
                GuestControlClient.EnsureHostFreeSpaceReserve(_configStore.DataRootPath, requiredSaveSpaceBytes);
            }
            catch (IOException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            bool removed = false;
            bool teardownStarted = false;
            string saveStateFilePath = Path.Combine(_configStore.SandboxesDirectory, profile.Id, "saved-state.vmrs");

            await session.SessionLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (!_runningSessions.ContainsKey(trimmedId))
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", trimmedId));
                }

                // Re-check under SessionLock in case a temporary T2 file mount was attached concurrently.
                if (!session.CanSaveVmState
                    || session.HasPlan9Device
                    || session.GetVirtualPlan9MountsSnapshot().Count > 0)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxCannotSaveStatePlan9"));
                }

                if (session.AgentHealth != GuestAgentHealth.Healthy)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name));
                }

                teardownStarted = true;
                session.State = SandboxInstanceState.Draining;
                session.CancelExecLifetime();
                await StopWatcherBestEffortAsync(session, calledFromWatcher: false).ConfigureAwait(false);
                await DisposeVpnTunnelBridgeBestEffortAsync(session).ConfigureAwait(false);
                if (session.EffectiveNetwork.Mode == NetworkIsolationMode.VpnTunnel
                    && session.RuntimeVmId != Guid.Empty)
                {
                    await TryDisableGuestVpnTunnelBestEffortAsync(session.RuntimeVmId).ConfigureAwait(false);
                }

                if (session.RuntimeVmId != Guid.Empty)
                {
                    _ = await _guestControlClient
                        .TryPrepareGuestForSaveStateAsync(session.RuntimeVmId, TimeSpan.FromSeconds(2), cancellationToken)
                        .ConfigureAwait(false);
                    _ = await _guestControlClient
                        .TryFlushVolumesAsync(session.RuntimeVmId, TimeSpan.FromSeconds(2), cancellationToken)
                        .ConfigureAwait(false);
                }

                await DisposeRdpTunnelBestEffortAsync(session).ConfigureAwait(false);

                // Delete any stale .vmrs and sibling .key files before saving new state.
                HostEnvironmentService.TryDeleteSavedStateBestEffort(saveStateFilePath, _logger);

                byte[]? savedSessionKey = _guestControlClient.TryGetVmSessionKey(session.RuntimeVmId);

                await _hcsComputeManager.SaveVmStateAsync(
                    session.SystemHandle,
                    session.ComputeSystemId,
                    saveStateFilePath,
                    profile,
                    cancellationToken).ConfigureAwait(false);

                HostEnvironmentService.SaveProtectedSavedStateKeyBestEffort(saveStateFilePath, savedSessionKey, _logger);
                _guestControlClient.UnregisterVmSessionKey(session.RuntimeVmId);

                session.SystemHandle.Dispose();

                if (session.NetworkEndpoint is not null)
                {
                    await DeleteEndpointBestEffortAsync(session.NetworkEndpoint.EndpointId).ConfigureAwait(false);
                }

                session.State = SandboxInstanceState.SavedState;
                removed = _runningSessions.TryRemove(trimmedId, out _);
                ReleaseVmAdmission(trimmedId);

                SandboxProfile updatedProfile = await _configStore.UpdateSandboxAsync(
                    profile.Id,
                    p => p with
                    {
                        SavedStateFilePath = saveStateFilePath,
                        LastUsedAtUtc = DateTimeOffset.UtcNow,
                    },
                    cancellationToken).ConfigureAwait(false);

                SandvisorStateDocument updatedState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                return new IpcResponse(
                    RequestId: requestId,
                    Success: true,
                    State: updatedState,
                    Sandbox: updatedProfile);
            }
            catch (Exception ex)
            {
                LogSaveStateFailed(_logger, trimmedId, saveStateFilePath, ex);
                // Avoid leaving a dead Draining zombie session after watcher/tunnel teardown or VM pause.
                if (teardownStarted && !removed)
                {
                    removed = _runningSessions.TryRemove(trimmedId, out _);
                    HostEnvironmentService.TryDeleteSavedStateBestEffort(saveStateFilePath, _logger);
                    await DisposeVirtualPlan9ServerBestEffortAsync(session).ConfigureAwait(false);
                    await DisposeVpnTunnelBridgeBestEffortAsync(session).ConfigureAwait(false);
                    await DisposeRdpTunnelBestEffortAsync(session).ConfigureAwait(false);

                    try
                    {
                        await ShutdownOrTerminateVmAsync(
                            session.SystemHandle,
                            session.ComputeSystemId,
                            session.RuntimeVmId,
                            gracefulGuestShutdown: false).ConfigureAwait(false);
                    }
                    finally
                    {
                        ReleaseVmAdmission(session.SandboxId);
                        _guestControlClient.UnregisterVmSessionKey(session.RuntimeVmId);
                        session.SystemHandle.Dispose();

                        if (!string.IsNullOrWhiteSpace(session.GpuDriverDiffVhdxPath))
                        {
                            HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, session.GpuDriverDiffVhdxPath, _logger);
                        }

                        if (session.NetworkEndpoint is not null)
                        {
                            await DeleteEndpointBestEffortAsync(session.NetworkEndpoint.EndpointId).ConfigureAwait(false);
                        }
                    }

                    if (session.LifecycleMode == LifecycleMode.Persistent && !session.IsTemplateMaintenance)
                    {
                        InvokeTelemetrySandboxStoppedBestEffort(session.SandboxId);
                    }

                    session.State = SandboxInstanceState.Faulted;
                }

                throw;
            }
            finally
            {
                session.SessionLock.Release();
                if (removed)
                {
                    ReleaseVmAdmission(trimmedId);
                    session.CancelExecLifetime();
                    session.WatcherCts.Dispose();
                    session.SessionLock.Dispose();
                }
            }
        }
    }

    public async Task StopSandboxLockedAsync(
        string sandboxId,
        CallerIdentityInfo? caller,
        CancellationToken cancellationToken,
        bool calledFromWatcher = false,
        bool reconcileWarmStandby = true,
        bool sealMaintenanceTemplate = true)
    {
        if (!_runningSessions.TryGetValue(sandboxId, out ActiveSandboxSession? session))
        {
            return;
        }

        if (caller is not null)
        {
            HostEnvironmentService.EnforceCallerAuthorizedForSession(caller, session, IsEffectiveAdmin(caller));
        }

        bool removed = false;
        bool shouldReconcileWarmStandby = false;
        await session.SessionLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!_runningSessions.TryRemove(sandboxId, out _))
            {
                return;
            }

            removed = true;
            session.State = SandboxInstanceState.Draining;
            session.CancelExecLifetime();
            await StopWatcherBestEffortAsync(session, calledFromWatcher).ConfigureAwait(false);
            await DisposeVirtualPlan9ServerBestEffortAsync(session).ConfigureAwait(false);
            await DisposeVpnTunnelBridgeBestEffortAsync(session).ConfigureAwait(false);
            await DisposeRdpTunnelBestEffortAsync(session).ConfigureAwait(false);

            if (session.RuntimeVmId != Guid.Empty && session.AgentHealth == GuestAgentHealth.Healthy)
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
                    LogShutdownCleanupError(_logger, sandboxId, ex);
                }
            }

            string? forensicHoldDir = null;
            string? emergencyVmrsPath = null;
            if (session.IsForensicHoldActive && !session.IsTemplateMaintenance)
            {
                (forensicHoldDir, emergencyVmrsPath) = await TryCaptureEmergencyForensicVmrsBestEffortAsync(session)
                    .ConfigureAwait(false);
            }

            try
            {
                bool gracefulGuestShutdown = session.LifecycleMode != LifecycleMode.Ephemeral
                    && session.AgentHealth == GuestAgentHealth.Healthy
                    && !session.IsForensicHoldActive;
                await ShutdownOrTerminateVmAsync(
                    session.SystemHandle,
                    session.ComputeSystemId,
                    session.RuntimeVmId,
                    gracefulGuestShutdown: gracefulGuestShutdown).ConfigureAwait(false);
            }
            finally
            {
                ReleaseVmAdmission(session.SandboxId);
                _guestControlClient.UnregisterVmSessionKey(session.RuntimeVmId);
                session.SystemHandle.Dispose();

                if (!string.IsNullOrWhiteSpace(session.GpuDriverDiffVhdxPath))
                {
                    HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, session.GpuDriverDiffVhdxPath, _logger);
                }

                if (session.NetworkEndpoint is not null)
                {
                    await DeleteEndpointBestEffortAsync(session.NetworkEndpoint.EndpointId).ConfigureAwait(false);
                }
            }

            if (session.LifecycleMode == LifecycleMode.Ephemeral)
            {
                if (session.IsForensicHoldActive)
                {
                    await CompleteForensicHoldTeardownBestEffortAsync(
                        session,
                        preserveEphemeralArtifacts: true,
                        existingHoldDir: forensicHoldDir,
                        emergencyVmrsPath: emergencyVmrsPath).ConfigureAwait(false);
                }
                else
                {
                    HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, session.VhdxPath);
                    HostEnvironmentService.TryDeleteFileBestEffort(session.VmgsPath);
                    InvokeTelemetryCleanupBestEffort(session.SandboxId);
                }
            }
            else if (session.IsTemplateMaintenance)
            {
                bool blockedBySoftwareJob = !string.IsNullOrWhiteSpace(session.MaintenanceTemplateId)
                    && _hasActiveSoftwareJobForTemplate?.Invoke(session.MaintenanceTemplateId) == true;
                if (sealMaintenanceTemplate && !blockedBySoftwareJob)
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
                    InvokeTelemetrySandboxStoppedBestEffort(session.SandboxId);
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
            LogSandboxStopped(_logger, session.SandboxId, session.LifecycleMode);
            RecordSandboxStoppedActivity(session);
        }
        finally
        {
            session.SessionLock.Release();
            if (removed)
            {
                session.WatcherCts.Dispose();
                session.SessionLock.Dispose();
            }
        }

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

    internal async Task<SoftwareTemplateRecord> FinalizeTemplateDiskLockedAsync(
        SoftwareTemplateRecord template,
        bool forceCompactCheck,
        CancellationToken cancellationToken)
    {
        if (!File.Exists(template.VhdxPath))
        {
            throw new FileNotFoundException(
                SandvisorLocalizer.Format("ServiceErr.TemplateDiskMissing", template.VhdxPath),
                template.VhdxPath);
        }

        SandvisorStateDocument preSealState = await _configStore
            .GetStateAsync(cancellationToken)
            .ConfigureAwait(false);

        if (forceCompactCheck || !template.IsSealedReadOnly)
        {
            await WaitForExclusiveVhdxAccessAsync(template.VhdxPath, template.Name, cancellationToken)
                .ConfigureAwait(false);

            // Reclaim deleted installer temporary blocks offline before locking the template read-only.
            bool safeToCompact = GetDependentSandboxNames(preSealState, template.Id).Count == 0;
            if (HostEnvironmentService.IsRunningElevated() && safeToCompact)
            {
                _vhdxManager.SetReadOnlyLock(template.VhdxPath, readOnly: false);
                _ = await _vhdxManager
                    .CompactOfflineAsync(template.VhdxPath, cancellationToken)
                    .ConfigureAwait(false);
            }
        }

        _vhdxManager.SetReadOnlyLock(template.VhdxPath, readOnly: true);
        HostEnvironmentService.TryGrantVmGroupAccess(template.VhdxPath);

        SoftwareTemplateRecord sealedTemplate = template with
        {
            IsSealedReadOnly = true,
            UpdatedAtUtc = DateTimeOffset.UtcNow,
        };

        await _configStore.UpsertTemplateAsync(sealedTemplate, cancellationToken).ConfigureAwait(false);
        return sealedTemplate;
    }

    private async Task SealMaintenanceTemplateBestEffortAsync(ActiveSandboxSession session)
    {
        try
        {
            if (!string.IsNullOrWhiteSpace(session.MaintenanceTemplateId))
            {
                SoftwareTemplateRecord? template = await _configStore
                    .GetTemplateAsync(session.MaintenanceTemplateId, CancellationToken.None)
                    .ConfigureAwait(false);
                if (template is not null)
                {
                    _ = await FinalizeTemplateDiskLockedAsync(
                        template,
                        forceCompactCheck: true,
                        CancellationToken.None).ConfigureAwait(false);
                    return;
                }
            }

            if (File.Exists(session.VhdxPath))
            {
                await WaitForExclusiveVhdxAccessAsync(session.VhdxPath, session.Name, CancellationToken.None)
                    .ConfigureAwait(false);
                _vhdxManager.SetReadOnlyLock(session.VhdxPath, readOnly: true);
                HostEnvironmentService.TryGrantVmGroupAccess(session.VhdxPath);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Keep shutdown resilient; SealTemplate IPC can still retry explicitly.
            LogMaintenanceSealBestEffortFailed(_logger, session.MaintenanceTemplateId ?? session.SandboxId, ex);
        }
    }

    public async Task StopAllSessionsBestEffortAsync()
    {
        string[] activeIds = [.. _runningSessions.Keys];
        if (activeIds.Length == 0)
        {
            return;
        }

        Task[] stopTasks = new Task[activeIds.Length];
        for (int i = 0; i < activeIds.Length; i++)
        {
            string sandboxId = activeIds[i];
            stopTasks[i] = StopSandboxBestEffortAsync(
                sandboxId,
                reconcileWarmStandby: false,
                sealMaintenanceTemplate: false);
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
        using IDisposable sandboxLock = await AcquireSandboxLockAsync(sandboxId, cancellationToken)
            .ConfigureAwait(false);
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

    internal async Task WaitForExclusiveVhdxAccessAsync(
        string vhdxPath,
        string templateName,
        CancellationToken cancellationToken)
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

        string baseMessage = SandvisorLocalizer.Format("ServiceErr.TemplateDiskLocked", templateName);
        LogVhdxExclusiveAccessTimedOut(_logger, vhdxPath, templateName, activeVmDetail);
        throw new IOException(
            string.IsNullOrEmpty(activeVmDetail) ? baseMessage : $"{baseMessage}{activeVmDetail}",
            lastSharingError);
    }

    private async Task<IpcResponse> LaunchExistingSandboxAsync(
        string requestId,
        LaunchSandboxRequest launchRequest,
        string targetSandboxId,
        IReadOnlyList<ResolvedTargetItem> resolvedTargets,
        IReadOnlyList<string> normalizedTargetPaths,
        TrackedCopyOperation? trackedCopyOp,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        bool needsHcsPlan9 = HasAnyDirectoryMapTarget(resolvedTargets);

        // Fast path: reuse an already-running session without acquiring templateLock.
        if (_runningSessions.ContainsKey(targetSandboxId))
        {
            using IDisposable fastSandboxLock = await AcquireSandboxLockAsync(targetSandboxId, cancellationToken)
                .ConfigureAwait(false);
            {
                if (_runningSessions.TryGetValue(targetSandboxId, out ActiveSandboxSession? existingSession))
                {
                    if (!IsAuthorizedForSession(caller, existingSession))
                    {
                        return ElevationRequiredResponse(requestId);
                    }

                    SandvisorStateDocument fastState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                    SandboxProfile? fastPersisted = FindSandbox(fastState, targetSandboxId);
                    if (fastPersisted is not null
                        && GuestEnvironmentCompatibility.IsSandboxOutdated(fastState, fastPersisted))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxOutdated", fastPersisted.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if (HasConflictingNetworkOverrideForRunningSession(existingSession, launchRequest, fastState.GetEffectiveSettingsForUser(caller.Sid), out string? conflictError))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: conflictError,
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if (needsHcsPlan9 && !existingSession.HasPlan9Device)
                    {
                        if (existingSession.LifecycleMode != LifecycleMode.Persistent || existingSession.IsTemplateMaintenance)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxCannotRestartEphemeral"),
                                ErrorCode: IpcErrorCodes.PreconditionFailed);
                        }

                        if (!launchRequest.RestartForPlan9IfNeeded)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.Plan9RestartRequired", existingSession.Name),
                                ErrorCode: IpcErrorCodes.Plan9RestartRequired);
                        }

                        // Stop the running session under fastSandboxLock, then release fastSandboxLock
                        // before falling through to templateLock -> sandboxLock cold boot.
                        await StopSandboxLockedAsync(targetSandboxId, caller, cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        RunningSandboxInfo reused = await LaunchInsideExistingSessionAsync(
                            existingSession,
                            resolvedTargets,
                            normalizedTargetPaths,
                            launchRequest.Arguments,
                            trackedCopyOp,
                            caller,
                            cancellationToken).ConfigureAwait(false);

                        return new IpcResponse(
                            RequestId: requestId,
                            Success: true,
                            LaunchedSandbox: reused);
                    }
                }
            }
        }

        // Maintain global lock order: templateLock BEFORE sandboxLock.
        for (int attempt = 0; attempt < 3; attempt++)
        {
            SandvisorStateDocument peekState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? peekProfile = FindSandbox(peekState, targetSandboxId);
            string? lockedTemplateId = peekProfile is not null && !string.IsNullOrWhiteSpace(peekProfile.TemplateId)
                ? peekProfile.TemplateId
                : null;

            IDisposable? templateLock = lockedTemplateId is not null
                ? await AcquireTemplateLockAsync(lockedTemplateId, cancellationToken).ConfigureAwait(false)
                : null;
            try
            {
                using IDisposable sandboxLock = await AcquireSandboxLockAsync(targetSandboxId, cancellationToken)
                    .ConfigureAwait(false);
                {
                    if (_runningSessions.TryGetValue(targetSandboxId, out ActiveSandboxSession? existingSession))
                    {
                        if (!IsAuthorizedForSession(caller, existingSession))
                        {
                            return ElevationRequiredResponse(requestId);
                        }

                        if (launchRequest.NetworkOverride.HasValue || launchRequest.CustomNetworkProfile is not null)
                        {
                            SandvisorStateDocument runningNetState = await _configStore
                                .GetStateAsync(cancellationToken)
                                .ConfigureAwait(false);
                            if (HasConflictingNetworkOverrideForRunningSession(
                                existingSession,
                                launchRequest,
                                runningNetState.GetEffectiveSettingsForUser(caller.Sid),
                                out string? lockedConflictError))
                            {
                                return new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: lockedConflictError,
                                    ErrorCode: IpcErrorCodes.PreconditionFailed);
                            }
                        }

                        if (needsHcsPlan9 && !existingSession.HasPlan9Device)
                        {
                            if (existingSession.LifecycleMode != LifecycleMode.Persistent || existingSession.IsTemplateMaintenance)
                            {
                                return new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxCannotRestartEphemeral"),
                                    ErrorCode: IpcErrorCodes.PreconditionFailed);
                            }

                            if (!launchRequest.RestartForPlan9IfNeeded)
                            {
                                return new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.Plan9RestartRequired", existingSession.Name),
                                    ErrorCode: IpcErrorCodes.Plan9RestartRequired);
                            }

                            await StopSandboxLockedAsync(targetSandboxId, caller, cancellationToken).ConfigureAwait(false);
                        }
                        else
                        {
                            if (templateLock is not null)
                            {
                                templateLock.Dispose();
                                templateLock = null;
                            }

                            RunningSandboxInfo reused = await LaunchInsideExistingSessionAsync(
                                existingSession,
                                resolvedTargets,
                                normalizedTargetPaths,
                                launchRequest.Arguments,
                                trackedCopyOp,
                                caller,
                                cancellationToken).ConfigureAwait(false);

                            return new IpcResponse(
                                RequestId: requestId,
                                Success: true,
                                LaunchedSandbox: reused);
                        }
                    }

                    SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                    SandboxProfile? persisted = FindSandbox(state, targetSandboxId);
                    if (persisted is null)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", targetSandboxId),
                            ErrorCode: IpcErrorCodes.NotFound);
                    }

                    if (!IsAuthorizedForSandbox(caller, persisted.OwnerSid))
                    {
                        return ElevationRequiredResponse(requestId);
                    }

                    if (!string.Equals(persisted.TemplateId, lockedTemplateId, StringComparison.OrdinalIgnoreCase)
                        && !string.IsNullOrWhiteSpace(persisted.TemplateId))
                    {
                        continue;
                    }

                    SoftwareTemplateRecord? template = FindTemplate(state, persisted.TemplateId);
                    if (template is null)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", persisted.TemplateId),
                            ErrorCode: IpcErrorCodes.NotFound);
                    }

                    BaseImageRecord? baseImage = FindBaseImage(state, template.BaseImageId);
                    if (baseImage is null)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageNotFound", template.BaseImageId),
                            ErrorCode: IpcErrorCodes.NotFound);
                    }

                    if (GuestEnvironmentCompatibility.IsSandboxOutdated(state, persisted))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxOutdated", persisted.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if (IsTemplateInMaintenance(template.Id))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateInMaintenance", template.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if (_hasActiveSoftwareJobForTemplate?.Invoke(template.Id) == true)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", template.Name),
                            ErrorCode: IpcErrorCodes.Conflict);
                    }

                    if (string.IsNullOrWhiteSpace(persisted.ActiveVhdxPath)
                        || !ResourceIdValidator.IsPathWithinDirectory(persisted.ActiveVhdxPath, _configStore.DataRootPath)
                        || !File.Exists(persisted.ActiveVhdxPath))
                    {
                        try
                        {
                            GuestControlClient.EnsureHostFreeSpaceReserve(
                                _configStore.DataRootPath,
                                GuestControlClient.MinHostFreeDiskReserveBytes);
                        }
                        catch (IOException ex)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: ex.Message,
                                ErrorCode: IpcErrorCodes.PreconditionFailed);
                        }

                        string activePath = Path.Combine(_configStore.SandboxesDirectory, persisted.Id, "active.vhdx");
                        _vhdxManager.CreateDifferencingVhdx(activePath, template.VhdxPath);
                        persisted = await _configStore.UpdateSandboxAsync(
                            persisted.Id,
                            p => p with { ActiveVhdxPath = activePath },
                            cancellationToken).ConfigureAwait(false);
                    }

                    SandboxProfile effectiveProfile = (launchRequest.CustomNetworkProfile is not null || launchRequest.NetworkOverride.HasValue)
                        ? persisted with
                        {
                            Network = ResolveExistingSandboxNetworkOverride(persisted.Network, launchRequest, state.GetEffectiveSettingsForUser(caller.Sid)),
                        }
                        : persisted;

                    if (launchRequest.ApiHookingOverride.HasValue)
                    {
                        bool effectiveMonitoring = effectiveProfile.EnableBehaviorMonitoring
                            ?? state.Settings.EnableBehaviorMonitoring;
                        effectiveProfile = effectiveProfile with
                        {
                            EnableApiHooking = effectiveMonitoring && launchRequest.ApiHookingOverride.Value,
                        };
                    }

                    bool allowSavedStateRestore = SandboxStorageCoordinator.AreNetworkConfigsEqual(
                        persisted.Network,
                        effectiveProfile.Network);

                    bool hasValidSavedState = allowSavedStateRestore
                        && persisted.LifecycleMode == LifecycleMode.Persistent
                        && !string.IsNullOrWhiteSpace(persisted.SavedStateFilePath)
                        && File.Exists(persisted.SavedStateFilePath)
                        && effectiveProfile.Gpu.Mode == GpuMode.Disabled
                        && HcsComputeManager.CanSaveVmState(effectiveProfile);

                    if (hasValidSavedState && needsHcsPlan9)
                    {
                        if (!launchRequest.RestartForPlan9IfNeeded)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SavedStateBlocksPlan9", persisted.Name),
                                ErrorCode: IpcErrorCodes.SavedStateBlocksPlan9);
                        }

                        allowSavedStateRestore = false;
                    }

                    (string? launchTargetPath, bool? launchTargetIsDirectory) = ResolvePrimaryLaunchTarget(
                        resolvedTargets,
                        normalizedTargetPaths,
                        persisted.LaunchTargetPath,
                        persisted.LaunchTargetIsDirectory);

                    await _configStore.UpdateSandboxAsync(
                        persisted.Id,
                        p => p with
                        {
                            LastUsedAtUtc = DateTimeOffset.UtcNow,
                            LaunchTargetPath = string.IsNullOrWhiteSpace(p.LaunchTargetPath)
                                ? launchTargetPath
                                : p.LaunchTargetPath,
                            LaunchTargetIsDirectory = string.IsNullOrWhiteSpace(p.LaunchTargetPath)
                                ? launchTargetIsDirectory
                                : p.LaunchTargetIsDirectory,
                        },
                        cancellationToken).ConfigureAwait(false);

                    if (string.IsNullOrWhiteSpace(effectiveProfile.LaunchTargetPath) && launchTargetPath is not null)
                    {
                        effectiveProfile = effectiveProfile with
                        {
                            LaunchTargetPath = launchTargetPath,
                            LaunchTargetIsDirectory = launchTargetIsDirectory,
                        };
                    }

                    // Release templateLock before VM boot while retaining sandboxLock.
                    if (templateLock is not null)
                    {
                        templateLock.Dispose();
                        templateLock = null;
                    }

                    SandvisorGlobalSettings existingCallerSettings = state.GetEffectiveSettingsForUser(caller.Sid);
                    string guestDropFolder = ResolveGuestDropFolder(
                        existingCallerSettings.DefaultDropLocation,
                        BaseImageBuilder.ResolveGuestUsername(template, baseImage));

                    return await BootNewSessionWithActivityAsync(
                        requestId: requestId,
                        effectiveProfile: effectiveProfile,
                        template: template,
                        baseImage: baseImage,
                        resolvedTargets: resolvedTargets,
                        normalizedTargetPaths: normalizedTargetPaths,
                        arguments: launchRequest.Arguments,
                        guestDropFolder: guestDropFolder,
                        trackedCopyOp: trackedCopyOp,
                        caller: caller,
                        claimedStandby: null,
                        defaultBehaviorMonitoring: state.Settings.EnableBehaviorMonitoring,
                        defaultApiHooking: state.Settings.EnableBehaviorMonitoring && state.Settings.EnableApiHooking,
                        allowSavedStateRestore: allowSavedStateRestore,
                        cancellationToken: cancellationToken).ConfigureAwait(false);
                }
            }
            finally
            {
                templateLock?.Dispose();
            }
        }

        return new IpcResponse(
            requestId,
            Success: false,
            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", targetSandboxId));
    }

    private async Task<IpcResponse> LaunchNewSandboxAsync(
        string requestId,
        LaunchSandboxRequest launchRequest,
        IReadOnlyList<ResolvedTargetItem> resolvedTargets,
        IReadOnlyList<string> normalizedTargetPaths,
        TrackedCopyOperation? trackedCopyOp,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        SandboxProfile? effectiveProfile = null;
        SoftwareTemplateRecord? resolvedTemplate = null;
        BaseImageRecord? baseImage = null;
        string? guestDropFolder = null;
        ActiveVmHandle? claimedStandby = null;
        IDisposable? newSandboxLock = null;
        string? trackedEphemeralTemplateId = null;
        bool defaultBehaviorMonitoring = Volatile.Read(ref _defaultBehaviorMonitoringEnabled);
        bool defaultApiHooking = Volatile.Read(ref _defaultApiHookingEnabled);
        bool allowStandbyAttempt = true;

        try
        {
            for (int attempt = 0; attempt < 4; attempt++)
            {
                SandvisorStateDocument peekState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                SoftwareTemplateRecord? peekTemplate = ResolveTemplate(peekState, launchRequest.TemplateId, caller.Sid);
                if (peekTemplate is null)
                {
                    bool hasExplicitTemplate = !string.IsNullOrWhiteSpace(launchRequest.TemplateId);
                    string errorMessage = hasExplicitTemplate
                        ? SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", launchRequest.TemplateId!)
                        : SandvisorLocalizer.Get("ServiceErr.NoCompatibleTemplate");
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: errorMessage,
                        ErrorCode: hasExplicitTemplate ? IpcErrorCodes.NotFound : IpcErrorCodes.PreconditionFailed);
                }

                WarmStandbyPool.StandbyReservation pendingReservation = default;
                using (await AcquireTemplateLockAsync(peekTemplate.Id, cancellationToken).ConfigureAwait(false))
                {
                    SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                    SoftwareTemplateRecord? template = FindTemplate(state, peekTemplate.Id);
                    if (template is null)
                    {
                        continue;
                    }

                    resolvedTemplate = template;
                    baseImage = FindBaseImage(state, template.BaseImageId);
                    if (baseImage is null)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageNotFound", template.BaseImageId),
                            ErrorCode: IpcErrorCodes.NotFound);
                    }

                    if (GuestEnvironmentCompatibility.IsTemplateOutdated(state, template))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateOutdated", template.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if (IsTemplateInMaintenance(template.Id))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateInMaintenance", template.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if (_hasActiveSoftwareJobForTemplate?.Invoke(template.Id) == true)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", template.Name),
                            ErrorCode: IpcErrorCodes.Conflict);
                    }

                    if (!template.IsSealedReadOnly)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFinalized", template.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    SandvisorGlobalSettings callerSettings = state.GetEffectiveSettingsForUser(caller.Sid);
                    guestDropFolder = ResolveGuestDropFolder(
                        callerSettings.DefaultDropLocation,
                        BaseImageBuilder.ResolveGuestUsername(template, baseImage));
                    bool effectiveBehaviorMonitoring = launchRequest.BehaviorMonitoringOverride
                        ?? state.Settings.EnableBehaviorMonitoring;
                    defaultBehaviorMonitoring = effectiveBehaviorMonitoring;
                    bool effectiveApiHooking = effectiveBehaviorMonitoring
                        && (launchRequest.ApiHookingOverride ?? state.Settings.EnableApiHooking);
                    defaultApiHooking = effectiveApiHooking;
                    ClipboardMode effectiveClipboard = launchRequest.ClipboardOverride
                        ?? callerSettings.DefaultClipboardMode;
                    GpuMode effectiveGpuMode = launchRequest.GpuModeOverride
                        ?? callerSettings.DefaultGpuMode;
                    string? effectiveGpuDevicePath = effectiveGpuMode == GpuMode.SpecificDevice
                        && !string.IsNullOrWhiteSpace(launchRequest.GpuDeviceInterfacePathOverride)
                        ? launchRequest.GpuDeviceInterfacePathOverride.Trim()
                        : null;
                    var effectiveGpuSettings = new GpuSettings(effectiveGpuMode, effectiveGpuDevicePath);

                    if (launchRequest.LifecycleMode == LifecycleMode.Persistent)
                    {
                        var candidatePersistentResources = new ResourceQuotaSettings(
                            ProcessorCount: Math.Clamp(callerSettings.DefaultProcessorCount, 1, Environment.ProcessorCount),
                            MemoryLimitMb: Math.Clamp(callerSettings.DefaultMemoryLimitMb, 1024, 65536),
                            AllowMemoryOvercommit: true,
                            EnableColdDiscardHint: true);
                        if (!CanReserveVmAdmission(
                            caller.Sid,
                            IsEffectiveAdmin(caller),
                            isTemplateMaintenance: false,
                            candidatePersistentResources,
                            out string? persistentAdmissionError))
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: persistentAdmissionError ?? "Sandbox launch rejected by host resource admission policy.",
                                ErrorCode: IpcErrorCodes.PreconditionFailed);
                        }

                        if (!IsEffectiveAdmin(caller))
                        {
                            int callerSandboxCount = 0;
                            for (int i = 0; i < state.Sandboxes.Count; i++)
                            {
                                if (string.Equals(state.Sandboxes[i].OwnerSid, caller.Sid, StringComparison.OrdinalIgnoreCase))
                                {
                                    callerSandboxCount++;
                                }
                            }

                            if (callerSandboxCount >= SandboxStorageCoordinator.MaxSandboxesPerNonAdminUser)
                            {
                                return new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: string.Create(
                                        CultureInfo.InvariantCulture,
                                        $"Maximum sandbox profile limit ({SandboxStorageCoordinator.MaxSandboxesPerNonAdminUser}) reached for this user."),
                                    ErrorCode: IpcErrorCodes.PreconditionFailed);
                            }
                        }

                        try
                        {
                            GuestControlClient.EnsureHostFreeSpaceReserve(
                                _configStore.DataRootPath,
                                GuestControlClient.MinHostFreeDiskReserveBytes);
                        }
                        catch (IOException ex)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: ex.Message,
                                ErrorCode: IpcErrorCodes.PreconditionFailed);
                        }

                        // Acquire sandboxLock BEFORE persisting the new sandbox profile and BEFORE releasing
                        // templateLock (preserving strict global lock order: templateLock -> sandboxLock)
                        // so concurrent DeleteSandbox / Compact / Launch cannot race the new disk mid-boot.
                        string newSandboxId = $"sbx-{Guid.NewGuid().ToString("N")[..12]}";
                        newSandboxLock = await AcquireSandboxLockAsync(newSandboxId, cancellationToken)
                            .ConfigureAwait(false);

                        SandboxProfile persisted = await CreateAutoPersistentSandboxAsync(
                            newSandboxId,
                            state,
                            template,
                            normalizedTargetPaths,
                            resolvedTargets,
                            launchRequest.NetworkOverride,
                            launchRequest.CustomNetworkProfile,
                            effectiveClipboard,
                            effectiveBehaviorMonitoring,
                            effectiveApiHooking,
                            effectiveGpuSettings,
                            caller.Sid,
                            cancellationToken).ConfigureAwait(false);

                        effectiveProfile = launchRequest.CustomNetworkProfile is not null
                            ? persisted with { Network = launchRequest.CustomNetworkProfile }
                            : launchRequest.NetworkOverride.HasValue
                                ? persisted with
                                {
                                    Network = ApplyNetworkModeOverride(persisted.Network, launchRequest.NetworkOverride.Value, callerSettings),
                                }
                                : persisted;

                        await _configStore.UpdateSandboxAsync(
                            persisted.Id,
                            p => p with { LastUsedAtUtc = DateTimeOffset.UtcNow },
                            cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        NetworkProfileConfig effectiveNetworkConfig = ResolveEffectiveLaunchNetworkConfig(
                            launchRequest,
                            callerSettings);
                        NetworkIsolationMode effectiveNetworkMode = effectiveNetworkConfig.Mode;
                        int desiredProcessorCount = Math.Clamp(callerSettings.DefaultProcessorCount, 1, Environment.ProcessorCount);
                        int desiredMemoryLimitMb = Math.Clamp(callerSettings.DefaultMemoryLimitMb, 1024, 65536);

                        var candidateEphemeralResources = new ResourceQuotaSettings(
                            ProcessorCount: desiredProcessorCount,
                            MemoryLimitMb: desiredMemoryLimitMb,
                            AllowMemoryOvercommit: true,
                            EnableColdDiscardHint: true);
                        if (!CanReserveVmAdmission(
                            caller.Sid,
                            IsEffectiveAdmin(caller),
                            isTemplateMaintenance: false,
                            candidateEphemeralResources,
                            out string? ephemeralAdmissionError))
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: ephemeralAdmissionError ?? "Sandbox launch rejected by host resource admission policy.",
                                ErrorCode: IpcErrorCodes.PreconditionFailed);
                        }

                        bool networkSupportsStandby = effectiveNetworkMode is NetworkIsolationMode.AirGapped
                            or NetworkIsolationMode.InternetOnly
                            or NetworkIsolationMode.VpnTunnel
                            || (effectiveNetworkMode == NetworkIsolationMode.StandardNat
                                && (effectiveNetworkConfig.WhitelistRules is null || effectiveNetworkConfig.WhitelistRules.Count == 0)
                                && (effectiveNetworkConfig.PortMappings is null || effectiveNetworkConfig.PortMappings.Count == 0));

                        bool canUseStandby = allowStandbyAttempt
                            && networkSupportsStandby
                            && effectiveGpuMode != GpuMode.SpecificDevice
                            && string.IsNullOrWhiteSpace(effectiveGpuDevicePath);

                        // Feature F-06: Atomically reserve a ready Warm Standby VM or adopt an in-flight
                        // replenish under templateLock, then complete Resume/Adoption AFTER releasing templateLock
                        // so concurrent operations on the same template are never stalled across VM boot.
                        pendingReservation = canUseStandby
                            ? await _warmStandbyPool
                                .TryReserveStandbyAsync(
                                    template.Id,
                                    effectiveNetworkMode,
                                    effectiveGpuMode,
                                    desiredProcessorCount,
                                    desiredMemoryLimitMb,
                                    callerSid: caller.Sid,
                                    cancellationToken: cancellationToken)
                                .ConfigureAwait(false)
                            : default;

                        string ephemeralSandboxId = $"eph-{Guid.NewGuid().ToString("N")[..10]}";
                        string ephemeralVhdxPath = Path.Combine(_configStore.EphemeralDirectory, $"{ephemeralSandboxId}.vhdx");

                        if (!pendingReservation.HasReservation)
                        {
                            try
                            {
                                GuestControlClient.EnsureHostFreeSpaceReserve(
                                    _configStore.DataRootPath,
                                    GuestControlClient.MinHostFreeDiskReserveBytes);
                            }
                            catch (IOException ex)
                            {
                                return new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: ex.Message,
                                    ErrorCode: IpcErrorCodes.PreconditionFailed);
                            }

                            _vhdxManager.CreateDifferencingVhdx(ephemeralVhdxPath, template.VhdxPath);
                            _inFlightEphemeralLaunchesByTemplate.AddOrUpdate(template.Id, 1, static (_, c) => c + 1);
                            trackedEphemeralTemplateId = template.Id;
                        }

                        (string? ephemeralLaunchTargetPath, bool? ephemeralLaunchTargetIsDirectory) =
                            ResolvePrimaryLaunchTarget(resolvedTargets, normalizedTargetPaths, null, null);
                        DateTimeOffset now = DateTimeOffset.UtcNow;
                        effectiveProfile = new SandboxProfile(
                            Id: ephemeralSandboxId,
                            Name: DeriveDisplayName(normalizedTargetPaths, template.Name),
                            TemplateId: template.Id,
                            LifecycleMode: LifecycleMode.Ephemeral,
                            ActiveVhdxPath: ephemeralVhdxPath,
                            SavedStateFilePath: null,
                            Resources: new ResourceQuotaSettings(
                                ProcessorCount: desiredProcessorCount,
                                MemoryLimitMb: desiredMemoryLimitMb,
                                AllowMemoryOvercommit: true,
                                EnableColdDiscardHint: true),
                            Gpu: effectiveGpuSettings,
                            Network: effectiveNetworkConfig,
                            Redirection: new DeviceRedirectionSettings(Clipboard: effectiveClipboard),
                            SharedFolders: [],
                            Snapshots: [],
                            BorderAccentHex: callerSettings.DefaultBorderAccentHex,
                            PinnedOnHome: false,
                            CreatedAtUtc: now,
                            LastUsedAtUtc: now,
                            EnableBehaviorMonitoring: effectiveBehaviorMonitoring,
                            OwnerSid: caller.Sid,
                            LaunchTargetPath: ephemeralLaunchTargetPath,
                            LaunchTargetIsDirectory: ephemeralLaunchTargetIsDirectory,
                            EnableApiHooking: effectiveApiHooking);
                    }

                    if (!pendingReservation.HasReservation)
                    {
                        break;
                    }
                }

                if (pendingReservation.HasReservation)
                {
                    ActiveVmHandle? resolvedHandle = await _warmStandbyPool
                        .CompleteReservationAsync(pendingReservation, cancellationToken)
                        .ConfigureAwait(false);

                    if (resolvedHandle is null)
                    {
                        // Standby resume failed or in-flight adoption fell back (e.g., GPU degraded or invalidated):
                        // re-acquire templateLock on the next iteration and cold-boot cleanly.
                        allowStandbyAttempt = false;
                        effectiveProfile = null;
                        resolvedTemplate = null;
                        baseImage = null;
                        guestDropFolder = null;
                        continue;
                    }

                    // Re-verify the template remained sealed and not in maintenance across the unlocked wait.
                    IpcResponse? validationError = null;
                    try
                    {
                        using (await AcquireTemplateLockAsync(peekTemplate.Id, cancellationToken).ConfigureAwait(false))
                        {
                            SandvisorStateDocument recheckState = await _configStore
                                .GetStateAsync(cancellationToken)
                                .ConfigureAwait(false);
                            SoftwareTemplateRecord? recheckedTemplate = FindTemplate(recheckState, peekTemplate.Id);
                            BaseImageRecord? recheckedBase = recheckedTemplate is not null
                                ? FindBaseImage(recheckState, recheckedTemplate.BaseImageId)
                                : null;

                            if (recheckedTemplate is null)
                            {
                                validationError = new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", peekTemplate.Id),
                                    ErrorCode: IpcErrorCodes.NotFound);
                            }
                            else if (recheckedBase is null)
                            {
                                validationError = new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageNotFound", recheckedTemplate.BaseImageId),
                                    ErrorCode: IpcErrorCodes.NotFound);
                            }
                            else if (GuestEnvironmentCompatibility.IsTemplateOutdated(recheckState, recheckedTemplate))
                            {
                                validationError = new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateOutdated", recheckedTemplate.Name),
                                    ErrorCode: IpcErrorCodes.PreconditionFailed);
                            }
                            else if (IsTemplateInMaintenance(recheckedTemplate.Id))
                            {
                                validationError = new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateInMaintenance", recheckedTemplate.Name),
                                    ErrorCode: IpcErrorCodes.PreconditionFailed);
                            }
                            else if (_hasActiveSoftwareJobForTemplate?.Invoke(recheckedTemplate.Id) == true)
                            {
                                validationError = new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", recheckedTemplate.Name),
                                    ErrorCode: IpcErrorCodes.Conflict);
                            }
                            else if (!recheckedTemplate.IsSealedReadOnly)
                            {
                                validationError = new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFinalized", recheckedTemplate.Name),
                                    ErrorCode: IpcErrorCodes.PreconditionFailed);
                            }
                            else
                            {
                                resolvedTemplate = recheckedTemplate;
                                baseImage = recheckedBase;
                                claimedStandby = resolvedHandle;
                                _inFlightEphemeralLaunchesByTemplate.AddOrUpdate(recheckedTemplate.Id, 1, static (_, c) => c + 1);
                                trackedEphemeralTemplateId = recheckedTemplate.Id;
                                effectiveProfile = effectiveProfile! with
                                {
                                    ActiveVhdxPath = resolvedHandle.EphemeralVhdxPath,
                                };
                            }
                        }
                    }
                    catch
                    {
                        await _warmStandbyPool.TeardownClaimedHandleAsync(resolvedHandle).ConfigureAwait(false);
                        throw;
                    }

                    if (validationError is not null)
                    {
                        await _warmStandbyPool.TeardownClaimedHandleAsync(resolvedHandle).ConfigureAwait(false);
                        return validationError;
                    }

                    break;
                }
            }

            if (effectiveProfile is null || resolvedTemplate is null || baseImage is null || guestDropFolder is null)
            {
                bool hasExplicitTemplate = !string.IsNullOrWhiteSpace(launchRequest.TemplateId);
                string errorMessage = hasExplicitTemplate
                    ? SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", launchRequest.TemplateId!)
                    : SandvisorLocalizer.Get("ServiceErr.NoCompatibleTemplate");
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: errorMessage,
                    ErrorCode: hasExplicitTemplate ? IpcErrorCodes.NotFound : IpcErrorCodes.PreconditionFailed);
            }

            if (trackedCopyOp is not null)
            {
                trackedCopyOp.SandboxId = effectiveProfile.Id;
            }

            return await BootNewSessionWithActivityAsync(
                requestId: requestId,
                effectiveProfile: effectiveProfile,
                template: resolvedTemplate,
                baseImage: baseImage,
                resolvedTargets: resolvedTargets,
                normalizedTargetPaths: normalizedTargetPaths,
                arguments: launchRequest.Arguments,
                guestDropFolder: guestDropFolder,
                trackedCopyOp: trackedCopyOp,
                caller: caller,
                claimedStandby: claimedStandby,
                defaultBehaviorMonitoring: defaultBehaviorMonitoring,
                defaultApiHooking: defaultApiHooking,
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (trackedEphemeralTemplateId is not null)
            {
                _inFlightEphemeralLaunchesByTemplate.AddOrUpdate(
                    trackedEphemeralTemplateId,
                    0,
                    static (_, c) => Math.Max(0, c - 1));
            }

            newSandboxLock?.Dispose();
        }
    }

    private async Task<IpcResponse> BootNewSessionWithActivityAsync(
        string requestId,
        SandboxProfile effectiveProfile,
        SoftwareTemplateRecord template,
        BaseImageRecord baseImage,
        IReadOnlyList<ResolvedTargetItem> resolvedTargets,
        IReadOnlyList<string> normalizedTargetPaths,
        string? arguments,
        string guestDropFolder,
        TrackedCopyOperation? trackedCopyOp,
        CallerIdentityInfo caller,
        ActiveVmHandle? claimedStandby,
        bool defaultBehaviorMonitoring,
        bool defaultApiHooking = false,
        bool allowSavedStateRestore = true,
        CancellationToken cancellationToken = default)
    {
        string lifecycleKey = ActivityLogStore.GetLifecycleKey(effectiveProfile.LifecycleMode);
        string networkKey = ActivityLogStore.GetNetworkKey(effectiveProfile.Network.Mode);
        string localizedLifecycle = SandvisorLocalizer.Get(lifecycleKey);
        string localizedNetwork = SandvisorLocalizer.Get(networkKey);

        string startDetailKey = claimedStandby is not null
            ? "Activity.SandboxStartingWarm"
            : "Activity.SandboxStartingCold";
        IReadOnlyList<string> startDetailArgs = claimedStandby is not null
            ? [networkKey]
            : [lifecycleKey, networkKey];
        string startDetail = claimedStandby is not null
            ? SandvisorLocalizer.Format("Activity.SandboxStartingWarm", localizedNetwork)
            : SandvisorLocalizer.Format("Activity.SandboxStartingCold", localizedLifecycle, localizedNetwork);

        string bootPath = claimedStandby is not null ? "WarmStandby" : "ColdBoot";
        string? sandboxOwnerSid = !string.IsNullOrWhiteSpace(effectiveProfile.OwnerSid)
            ? effectiveProfile.OwnerSid
            : caller.Sid;
        long launchOpId = _activityLog?.StartOperation(
            ActivityCategory.Sandbox,
            SandvisorLocalizer.Format("Activity.SandboxStarting", effectiveProfile.Name),
            startDetail,
            effectiveProfile.Id,
            titleKey: "Activity.SandboxStarting",
            titleArgs: [effectiveProfile.Name],
            detailKey: startDetailKey,
            detailArgs: startDetailArgs,
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"sandboxId={effectiveProfile.Id}\ntemplateId={effectiveProfile.TemplateId}\nmode={effectiveProfile.LifecycleMode}\nnetwork={effectiveProfile.Network.Mode}\nbootPath={bootPath}\ncpu={effectiveProfile.Resources.ProcessorCount}\nmemoryMb={effectiveProfile.Resources.MemoryLimitMb}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(effectiveProfile.ActiveVhdxPath)}"),
            ownerSid: sandboxOwnerSid) ?? 0;

        try
        {
            (ActiveSandboxSession launchedSession, GuestLaunchDescriptor launchDescriptor, string? gpuWarning) = await BootNewSessionAsync(
                profile: effectiveProfile,
                template: template,
                baseImage: baseImage,
                targetPaths: normalizedTargetPaths,
                arguments: arguments,
                guestDropFolder: guestDropFolder,
                caller: caller,
                isTemplateMaintenance: false,
                maintenanceTemplateId: null,
                standbyVm: claimedStandby,
                defaultBehaviorMonitoring: defaultBehaviorMonitoring,
                defaultApiHooking: defaultApiHooking,
                allowSavedStateRestore: allowSavedStateRestore,
                resolvedTargets: resolvedTargets,
                trackedCopyOp: trackedCopyOp,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            string runningLifecycleKey = ActivityLogStore.GetLifecycleKey(launchedSession.LifecycleMode);
            string runningNetworkKey = ActivityLogStore.GetNetworkKey(launchedSession.EffectiveNetwork.Mode);
            _activityLog?.CompleteOperation(
                launchOpId,
                ActivitySeverity.Success,
                SandvisorLocalizer.Format("Activity.SandboxRunning", launchedSession.Name),
                SandvisorLocalizer.Format(
                    "Activity.SandboxRunningDetail",
                    SandvisorLocalizer.Get(runningLifecycleKey),
                    SandvisorLocalizer.Get(runningNetworkKey)),
                titleKey: "Activity.SandboxRunning",
                titleArgs: [launchedSession.Name],
                detailKey: "Activity.SandboxRunningDetail",
                detailArgs: [runningLifecycleKey, runningNetworkKey],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"vmId={launchedSession.ComputeSystemId}\nruntimeVmId={launchedSession.RuntimeVmId:D}\nsandboxId={launchedSession.SandboxId}\ntemplateId={launchedSession.TemplateId}\nmode={launchedSession.LifecycleMode}\nnetwork={launchedSession.EffectiveNetwork.Mode}\nbootPath={bootPath}\ngpu={launchedSession.HasGpuPv}\nrdpPort={launchedSession.RdpTunnel.LocalPort}\nplan9={launchedSession.HasPlan9Device}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(launchedSession.VhdxPath)}"));

            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                LaunchedSandbox: launchedSession.ToRunningInfo(launchDescriptor),
                WarningMessage: gpuWarning);
        }
        catch (SandboxAdmissionException ex)
        {
            LogSandboxLaunchFailed(_logger, effectiveProfile.Id, effectiveProfile.Name, bootPath, ex);
            _activityLog?.CompleteOperation(
                launchOpId,
                ActivitySeverity.Error,
                SandvisorLocalizer.Format("Activity.SandboxStartFailed", effectiveProfile.Name),
                ex.Message,
                titleKey: "Activity.SandboxStartFailed",
                titleArgs: [effectiveProfile.Name],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"sandboxId={effectiveProfile.Id}\ntemplateId={effectiveProfile.TemplateId}\nmode={effectiveProfile.LifecycleMode}\nnetwork={effectiveProfile.Network.Mode}\nbootPath={bootPath}\nerror=SandboxAdmissionException: {ex.Message}"));
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }
        catch (Exception ex)
        {
            LogSandboxLaunchFailed(_logger, effectiveProfile.Id, effectiveProfile.Name, bootPath, ex);
            _activityLog?.CompleteOperation(
                launchOpId,
                ActivitySeverity.Error,
                SandvisorLocalizer.Format("Activity.SandboxStartFailed", effectiveProfile.Name),
                ex.Message,
                titleKey: "Activity.SandboxStartFailed",
                titleArgs: [effectiveProfile.Name],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"sandboxId={effectiveProfile.Id}\ntemplateId={effectiveProfile.TemplateId}\nmode={effectiveProfile.LifecycleMode}\nnetwork={effectiveProfile.Network.Mode}\nbootPath={bootPath}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(effectiveProfile.ActiveVhdxPath)}\nvhdx={effectiveProfile.ActiveVhdxPath}\nerror={ex.GetType().Name}: {ex.Message}"));
            throw;
        }
    }

    private async Task<(ActiveSandboxSession Session, GuestLaunchDescriptor LaunchDescriptor, string? WarningMessage)> BootNewSessionAsync(
        SandboxProfile profile,
        SoftwareTemplateRecord template,
        BaseImageRecord baseImage,
        IReadOnlyList<string> targetPaths,
        string? arguments,
        string guestDropFolder,
        CallerIdentityInfo caller,
        bool isTemplateMaintenance,
        string? maintenanceTemplateId,
        ActiveVmHandle? standbyVm,
        bool? defaultBehaviorMonitoring = null,
        bool? defaultApiHooking = null,
        bool allowSavedStateRestore = true,
        IReadOnlyList<ResolvedTargetItem>? resolvedTargets = null,
        TrackedCopyOperation? trackedCopyOp = null,
        bool stopOnReset = false,
        CancellationToken cancellationToken = default)
    {
        bool fromStandby = standbyVm is not null;
        IReadOnlyList<HostGpuDeviceInfo>? discoveredHostGpus = !fromStandby && profile.Gpu.Mode != GpuMode.Disabled
            ? GpuDiscovery.EnumeratePartitionableGpus()
            : null;
        (GpuSettings effectiveGpu, IReadOnlyList<HostGpuDeviceInfo>? effectiveHostGpus, bool gpuRequested) = fromStandby
            ? (standbyVm!.HasGpuPv ? profile.Gpu : new GpuSettings(GpuMode.Disabled), standbyVm!.HasGpuPv ? standbyVm.TargetHostGpus : null, standbyVm!.HasGpuPv)
            : ResolveEffectiveGpuSettings(profile.Gpu, discoveredHostGpus);
        SandboxProfile effectiveProfile = ReferenceEquals(effectiveGpu, profile.Gpu)
            ? profile
            : profile with { Gpu = effectiveGpu };
        string? gpuWarningMessage = null;

        if (!fromStandby && profile.Gpu.Mode != GpuMode.Disabled && !gpuRequested)
        {
            LogColdBootGpuDegraded(_logger, profile.Id, profile.Gpu.Mode);
        }

        bool restoringSavedState = allowSavedStateRestore
            && !fromStandby
            && profile.LifecycleMode == LifecycleMode.Persistent
            && !string.IsNullOrWhiteSpace(profile.SavedStateFilePath)
            && File.Exists(profile.SavedStateFilePath)
            && profile.Gpu.Mode == GpuMode.Disabled
            && HcsComputeManager.CanSaveVmState(effectiveProfile);

        Guid vmGuid = fromStandby ? standbyVm!.RuntimeVmId : Guid.NewGuid();
        string computeSystemId = fromStandby ? standbyVm!.ComputeSystemId : vmGuid.ToString("D");
        string vhdxPath = fromStandby ? standbyVm!.EphemeralVhdxPath : profile.ActiveVhdxPath;
        string vmgsPath = fromStandby
            ? standbyVm!.VmgsPath
            : Path.ChangeExtension(vhdxPath, ".vmgs");

        HcnEndpointAllocation? endpoint = fromStandby ? standbyVm!.NetworkEndpoint : null;
        SafeHcsSystemHandle? systemHandle = fromStandby ? standbyVm!.SystemHandle : null;
        string? gpuDriverDiffVhdxPath = fromStandby ? standbyVm!.GpuDriverDiffVhdxPath : null;
        LoopbackHvSocketTunnel? rdpTunnel = null;
        HostVpnTunnelBridge? vpnTunnelBridge = null;
        VirtualReadOnlyPlan9Server? virtualPlan9Server = null;
        long bootStartTimestamp = Stopwatch.GetTimestamp();
        double gpuBringUpMs = 0;
        double fileCopyMs = 0;
        bool guestAgentReached = fromStandby && standbyVm!.GuestAgentReady;
        bool committed = false;
        bool admissionReserved = false;
        using IDisposable foregroundColdBootLease = _warmStandbyPool.BeginForegroundColdBoot();

        try
        {
            string admissionOwnerSid = !string.IsNullOrWhiteSpace(profile.OwnerSid) ? profile.OwnerSid : caller.Sid;
            if (!TryReserveVmAdmission(
                    profile.Id,
                    admissionOwnerSid,
                    IsEffectiveAdmin(caller),
                    isTemplateMaintenance,
                    profile.Resources,
                    out string? admissionError))
            {
                throw new SandboxAdmissionException(
                    admissionError ?? "Sandbox launch rejected by host resource admission policy.");
            }

            admissionReserved = true;

            List<PlannedShareMount> plannedMounts = [];
            List<PlannedSingleCopyFile> plannedCopies = [];
            List<PlannedDirectoryCopy> plannedDirectoryCopies = [];
            List<PlannedVirtualFileMount> plannedVirtualMounts = [];
            GuestLaunchDescriptor launchDescriptor = PlanDeliveryAndLaunch(
                profile: profile,
                targetPaths: targetPaths,
                arguments: arguments,
                guestDropFolder: guestDropFolder,
                fromStandby: fromStandby,
                restoringSavedState: restoringSavedState,
                plannedMounts: plannedMounts,
                plannedCopies: plannedCopies,
                plannedDirectoryCopies: plannedDirectoryCopies,
                plannedVirtualMounts: plannedVirtualMounts,
                resolvedTargets: resolvedTargets,
                caller: caller);

            // Defensively clear any stale .vmrs file when skipping saved-state restore (e.g., GPU or network changed),
            // running AFTER PlanDeliveryAndLaunch so rejected directory drops never discard a valid saved state.
            if (!fromStandby
                && !restoringSavedState
                && profile.LifecycleMode == LifecycleMode.Persistent
                && !string.IsNullOrWhiteSpace(profile.SavedStateFilePath))
            {
                HostEnvironmentService.TryDeleteSavedStateBestEffort(profile.SavedStateFilePath, _logger);
                try
                {
                    await _configStore.UpdateSandboxAsync(
                        profile.Id,
                        p => p with { SavedStateFilePath = null },
                        cancellationToken).ConfigureAwait(false);
                }
                catch (KeyNotFoundException)
                {
                    // Sandbox profile may have been deleted concurrently.
                }

                profile = profile with { SavedStateFilePath = null };
                effectiveProfile = effectiveProfile with { SavedStateFilePath = null };
            }

            GpuDriverCacheArtifact? gpuDriverCache = null;
            if (!fromStandby && gpuRequested && effectiveHostGpus is { Count: > 0 })
            {
                try
                {
                    gpuDriverCache = await _gpuDriverCacheManager
                        .EnsureDriverCacheVhdxAsync(effectiveHostGpus, cancellationToken)
                        .ConfigureAwait(false);

                    if (gpuDriverCache is not null)
                    {
                        gpuDriverDiffVhdxPath = _gpuDriverCacheManager.CreateSessionAttachmentVhdx(
                            gpuDriverCache.VhdxPath,
                            _configStore.EphemeralDirectory,
                            vmGuid);
                        HostEnvironmentService.TryGrantParentVhdxAndAncestorsAccess(_vhdxManager, gpuDriverCache.VhdxPath, _logger);
                    }
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    LogGpuCacheBuildFailed(_logger, profile.Id, ex);
                    if (!string.IsNullOrWhiteSpace(gpuDriverDiffVhdxPath))
                    {
                        HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, gpuDriverDiffVhdxPath, _logger);
                        gpuDriverDiffVhdxPath = null;
                    }

                    gpuDriverCache = null;
                }

                if (gpuDriverCache is null)
                {
                    gpuRequested = false;
                    effectiveGpu = new GpuSettings(GpuMode.Disabled);
                    effectiveHostGpus = null;
                    effectiveProfile = profile with { Gpu = effectiveGpu };
                    gpuWarningMessage = SandvisorLocalizer.Get("ServiceWarn.GpuFallbackSoftware");
                    LogColdBootGpuDegraded(_logger, profile.Id, profile.Gpu.Mode);
                }
            }

            LogSandboxBootPlan(
                _logger,
                profile.Id,
                computeSystemId,
                fromStandby,
                restoringSavedState,
                profile.Network.Mode,
                effectiveGpu.Mode,
                gpuRequested,
                plannedMounts.Count,
                plannedCopies.Count);

            if (fromStandby)
            {
                if (standbyVm!.GuestSessionKey is not null)
                {
                    _guestControlClient.RegisterVmSessionKey(vmGuid, standbyVm.GuestSessionKey);
                }

                for (int i = 0; i < plannedMounts.Count; i++)
                {
                    HcsPlan9Share lockedShare = await AddUserPlan9ShareWithCallerLockAsync(
                        systemHandle!,
                        computeSystemId,
                        plannedMounts[i].Share,
                        caller,
                        cancellationToken).ConfigureAwait(false);
                    plannedMounts[i] = plannedMounts[i] with { Share = lockedShare };
                }
            }
            else
            {
                HostEnvironmentService.TryGrantParentChainAccess(_vhdxManager, vhdxPath);

                if (profile.Network.Mode is not (NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel))
                {
                    endpoint = await _hcnNetworkManager
                        .CreateEndpointAsync(profile.Id, profile.Network, cancellationToken)
                        .ConfigureAwait(false);
                }

                // Attach user-supplied Plan 9 shares at runtime with caller token + locked directory handle
                // so Windows HCS enforces UseShareRootIdentity. When any user Plan 9 mount is planned on cold boot,
                // attach a read-only seed share at VM creation so the virtual Plan 9 device exists without exposing
                // user paths under SYSTEM identity; when no Plan 9 shares are planned, Devices.Plan9 stays null so
                // CanSaveVmState remains true.
                SandboxProfile bootProfile = effectiveProfile with { SharedFolders = [] };
                IReadOnlyList<HcsPlan9Share>? bootSeedShares = plannedMounts.Count > 0
                    ? [EnsureColdBootPlan9SeedShare()]
                    : null;

                if (restoringSavedState)
                {
                    string staleSavedStatePath = profile.SavedStateFilePath!;
                    try
                    {
                        systemHandle = await _hcsComputeManager.CreateAndStartVmAsync(
                            computeSystemId: computeSystemId,
                            profile: bootProfile,
                            vhdxPath: vhdxPath,
                            vmgsPath: vmgsPath,
                            guestOwnerSid: caller.Sid,
                            endpointId: endpoint?.EndpointId,
                            plan9Shares: bootSeedShares,
                            gpuDriverCacheVhdxPath: null,
                            restoreSaveStatePath: staleSavedStatePath,
                            templateSystemId: null,
                            stopOnReset: stopOnReset,
                            cancellationToken: cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception restoreEx) when (restoreEx is not OutOfMemoryException
                        && !(restoreEx is OperationCanceledException && cancellationToken.IsCancellationRequested))
                    {
                        LogSavedStateRestoreFallback(_logger, profile.Id, computeSystemId, staleSavedStatePath, restoreEx);

                        if (systemHandle is not null)
                        {
                            try
                            {
                                if (!systemHandle.IsClosed && !systemHandle.IsInvalid)
                                {
                                    await _hcsComputeManager
                                        .TerminateVmAsync(systemHandle, computeSystemId, CancellationToken.None)
                                        .ConfigureAwait(false);
                                }
                            }
                            catch (HcsOperationException)
                            {
                                // Best-effort cleanup of partial VM handle from failed restore.
                            }
                            finally
                            {
                                systemHandle.Dispose();
                                systemHandle = null;
                            }
                        }

                        if (endpoint is not null)
                        {
                            await DeleteEndpointBestEffortAsync(endpoint.EndpointId).ConfigureAwait(false);
                            endpoint = null;
                        }

                        HostEnvironmentService.TryDeleteSavedStateBestEffort(staleSavedStatePath, _logger);
                        try
                        {
                            await _configStore.UpdateSandboxAsync(
                                profile.Id,
                                p => p with { SavedStateFilePath = null },
                                cancellationToken).ConfigureAwait(false);
                        }
                        catch (KeyNotFoundException)
                        {
                            // Sandbox profile may have been deleted concurrently.
                        }

                        _activityLog?.Record(
                            ActivityCategory.Sandbox,
                            ActivitySeverity.Warning,
                            SandvisorLocalizer.Format("Activity.SavedStateRestoreFallback", profile.Name),
                            SandvisorLocalizer.Get("Activity.SavedStateRestoreFallbackDetail"),
                            profile.Id,
                            titleKey: "Activity.SavedStateRestoreFallback",
                            titleArgs: [profile.Name],
                            detailKey: "Activity.SavedStateRestoreFallbackDetail",
                            diagnosticTrace: string.Create(
                                CultureInfo.InvariantCulture,
                                $"sandboxId={profile.Id}\nfailedVmId={computeSystemId}\nsavedStatePath={staleSavedStatePath}\nerror={restoreEx.GetType().Name}: {restoreEx.Message}"),
                            ownerSid: !string.IsNullOrWhiteSpace(profile.OwnerSid) ? profile.OwnerSid : caller.Sid);

                        restoringSavedState = false;
                        profile = profile with { SavedStateFilePath = null };
                        effectiveProfile = effectiveProfile with { SavedStateFilePath = null };
                        bootProfile = effectiveProfile with { SharedFolders = [] };

                        vmGuid = Guid.NewGuid();
                        computeSystemId = vmGuid.ToString("D");

                        if (profile.Network.Mode is not (NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel))
                        {
                            endpoint = await _hcnNetworkManager
                                .CreateEndpointAsync(profile.Id, profile.Network, cancellationToken)
                                .ConfigureAwait(false);
                        }

                        systemHandle = await _hcsComputeManager.CreateAndStartVmAsync(
                            computeSystemId: computeSystemId,
                            profile: bootProfile,
                            vhdxPath: vhdxPath,
                            vmgsPath: vmgsPath,
                            guestOwnerSid: caller.Sid,
                            endpointId: endpoint?.EndpointId,
                            plan9Shares: bootSeedShares,
                            gpuDriverCacheVhdxPath: gpuDriverDiffVhdxPath,
                            restoreSaveStatePath: null,
                            templateSystemId: null,
                            stopOnReset: stopOnReset,
                            cancellationToken: cancellationToken).ConfigureAwait(false);
                    }
                }
                else
                {
                    systemHandle = await _hcsComputeManager.CreateAndStartVmAsync(
                        computeSystemId: computeSystemId,
                        profile: bootProfile,
                        vhdxPath: vhdxPath,
                        vmgsPath: vmgsPath,
                        guestOwnerSid: caller.Sid,
                        endpointId: endpoint?.EndpointId,
                        plan9Shares: bootSeedShares,
                        gpuDriverCacheVhdxPath: gpuDriverDiffVhdxPath,
                        restoreSaveStatePath: null,
                        templateSystemId: null,
                        stopOnReset: stopOnReset,
                        cancellationToken: cancellationToken).ConfigureAwait(false);
                }

                for (int i = 0; i < plannedMounts.Count; i++)
                {
                    HcsPlan9Share lockedShare = await AddUserPlan9ShareWithCallerLockAsync(
                        systemHandle,
                        computeSystemId,
                        plannedMounts[i].Share,
                        caller,
                        cancellationToken).ConfigureAwait(false);
                    plannedMounts[i] = plannedMounts[i] with { Share = lockedShare };
                }

                HcsSystemProperties props = await _hcsComputeManager
                    .QueryPropertiesAsync(systemHandle, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
                if (props.RuntimeId != Guid.Empty)
                {
                    vmGuid = props.RuntimeId;
                }

                if (restoringSavedState && !string.IsNullOrWhiteSpace(profile.SavedStateFilePath))
                {
                    byte[]? restoredSessionKey = HostEnvironmentService.TryLoadProtectedSavedStateKey(
                        profile.SavedStateFilePath);
                    if (restoredSessionKey is not null)
                    {
                        _guestControlClient.RegisterVmSessionKey(vmGuid, restoredSessionKey);
                    }

                    HostEnvironmentService.TryDeleteSavedStateBestEffort(profile.SavedStateFilePath, _logger);
                    await _configStore.UpdateSandboxAsync(
                        profile.Id,
                        p => p with { SavedStateFilePath = null },
                        cancellationToken).ConfigureAwait(false);
                }
            }

            // Start host loopback-to-HvSocket RDP RAIL tunnel restricted to caller SID plus
            // verified Sandvisor.App.exe worker (--rail-worker), and mutually authenticated to
            // GuestRdpBridge with K_vm. Only allow raw caller.ProcessId in non-service test harnesses.
            int[]? allowedPids = caller.ProcessId > 0
                && !AdminSessionLeaseManager.IsSandvisorServiceBinary(_serviceImagePath)
                ? [caller.ProcessId]
                : null;
            Guid capturedVmGuid = vmGuid;
            rdpTunnel = LoopbackHvSocketTunnel.CreateForHvSocket(
                vmGuid,
                SandvisorConstants.RdpTunnelServiceId,
                allowedProcessIds: allowedPids,
                authorizedUserSid: caller.Sid,
                allowSameUserSid: false,
                peerProcessValidator: IsAuthorizedRdpTunnelPeerProcess,
                sessionKeyProvider: () => _guestControlClient.TryGetVmSessionKey(capturedVmGuid),
                authChannel: HvSocketAuthChannel.Rdp,
                diagnosticSink: new LoggerDiagnosticSinkAdapter(_logger));
            _ = rdpTunnel.Start();

            if (!fromStandby || !standbyVm!.GuestAgentReady)
            {
                using var bootExitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                Task<string?> bootExitTask = _hcsComputeManager.WaitForExitAsync(
                    systemHandle!,
                    computeSystemId: null,
                    cancellationToken: bootExitCts.Token);

                bool ready;
                try
                {
                    ready = await _guestControlClient
                        .WaitForGuestAgentReadyAsync(vmGuid, s_guestBootReadyTimeout, bootExitTask, cancellationToken)
                        .ConfigureAwait(false);
                }
                finally
                {
                    await bootExitCts.CancelAsync().ConfigureAwait(false);
                    try
                    {
                        _ = await bootExitTask.ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        // Expected after GuestAgent becomes ready.
                    }
                    catch (HcsOperationException)
                    {
                        // VM may have already exited.
                    }
                }

                if (!ready)
                {
                    throw new TimeoutException(
                        $"Timed out waiting for Sandvisor.GuestAgent inside VM '{vmGuid}' to respond over HvSocket.");
                }

                guestAgentReached = true;
            }

            // Auto-upgrade older GuestAgent binaries over HvSocket before mounting Plan 9 shares.
            // Claimed warm standby VMs already verified/upgraded GuestAgent during pre-boot.
            string? initialAgentInstanceId;
            string? reportedGuestUserProfilePath;
            bool guestAgentUpToDate;
            bool supportsTelemetryStream = false;
            if (fromStandby
                && standbyVm!.GuestAgentUpToDate
                && !string.IsNullOrWhiteSpace(standbyVm.GuestAgentInstanceId))
            {
                initialAgentInstanceId = standbyVm.GuestAgentInstanceId;
                reportedGuestUserProfilePath = standbyVm.GuestUserProfilePath;
                guestAgentUpToDate = true;
                GuestAgentIdentity standbyIdentity = await _guestControlClient
                    .PingIdentityAsync(vmGuid, cancellationToken)
                    .ConfigureAwait(false);
                if (standbyIdentity.Ready)
                {
                    supportsTelemetryStream = standbyIdentity.SupportsTelemetryStream;
                }
            }
            else
            {
                string? upgradeActivityOwnerSid = isTemplateMaintenance
                    ? null
                    : (!string.IsNullOrWhiteSpace(profile.OwnerSid) ? profile.OwnerSid : caller.Sid);
                GuestAgentUpgradeResult upgradeResult = await _guestControlClient
                    .TryEnsureGuestAgentUpToDateAsync(
                        vmGuid,
                        template,
                        baseImage,
                        _activityLog,
                        profile.Id,
                        _logger,
                        ownerSid: upgradeActivityOwnerSid,
                        cancellationToken: cancellationToken)
                    .ConfigureAwait(false);

                initialAgentInstanceId = upgradeResult.AgentInstanceId;
                reportedGuestUserProfilePath = upgradeResult.GuestUserProfilePath;
                guestAgentUpToDate = upgradeResult.UpToDate;
                supportsTelemetryStream = upgradeResult.SupportsTelemetryStream;
                if (!guestAgentUpToDate)
                {
                    GuestAgentIdentity fallbackIdentity = await _guestControlClient
                        .PingIdentityAsync(vmGuid, cancellationToken)
                        .ConfigureAwait(false);

                    if (!fallbackIdentity.Ready)
                    {
                        throw new InvalidOperationException(
                            $"Sandbox '{profile.Name}' (VM '{computeSystemId}') lost SandvisorGuestAgent responsiveness after an incomplete guest helper upgrade attempt.");
                    }

                    initialAgentInstanceId = fallbackIdentity.AgentInstanceId ?? initialAgentInstanceId;
                    reportedGuestUserProfilePath = !string.IsNullOrWhiteSpace(fallbackIdentity.GuestUserProfilePath)
                        ? fallbackIdentity.GuestUserProfilePath
                        : reportedGuestUserProfilePath;
                    supportsTelemetryStream = fallbackIdentity.SupportsTelemetryStream;
                    guestAgentUpToDate = await _guestControlClient
                        .IsIdentityUpToDateAsync(fallbackIdentity, cancellationToken)
                        .ConfigureAwait(false);

                    if (!guestAgentUpToDate)
                    {
                        LogGuestAgentUpgradeIncomplete(_logger, profile.Id, vmGuid, GuestControlClient.ExpectedGuestAgentVersion);
                        _activityLog?.Record(
                            ActivityCategory.System,
                            ActivitySeverity.Warning,
                            $"Guest helper update skipped ({profile.Name})",
                            $"Continuing with existing guest helper (target v{GuestControlClient.ExpectedGuestAgentVersion}).",
                            profile.Id,
                            diagnosticTrace: string.Create(
                                CultureInfo.InvariantCulture,
                                $"sandboxId={profile.Id}\nruntimeVmId={vmGuid:D}\ntemplateId={template.Id}\nbaseImageId={baseImage.Id}\nexpectedVersion={GuestControlClient.ExpectedGuestAgentVersion}"),
                            ownerSid: upgradeActivityOwnerSid);
                    }
                }
            }

            // Rebase drop-folder deliveries when an existing persistent sandbox or edited template
            // already has a disambiguated Windows profile root (for example C:\Users\admin.DESKTOP-XXXX).
            string resolvedGuestUsername = BaseImageBuilder.ResolveGuestUsername(template, baseImage);
            string? validatedGuestUserProfilePath = TryValidateGuestUserProfilePath(
                reportedGuestUserProfilePath,
                resolvedGuestUsername);
            if (!string.IsNullOrWhiteSpace(reportedGuestUserProfilePath) && validatedGuestUserProfilePath is null)
            {
                LogRejectedGuestProfilePath(_logger, profile.Id, vmGuid, reportedGuestUserProfilePath);
            }
            else if (!string.IsNullOrWhiteSpace(validatedGuestUserProfilePath))
            {
                string defaultProfileRoot = $@"C:\Users\{NormalizeGuestUsername(resolvedGuestUsername)}";
                if (!string.Equals(validatedGuestUserProfilePath, defaultProfileRoot, StringComparison.OrdinalIgnoreCase))
                {
                    string rebasedDropFolder = TryRebasePathUnderPrefix(
                        guestDropFolder,
                        defaultProfileRoot,
                        validatedGuestUserProfilePath);
                    if (!string.Equals(rebasedDropFolder, guestDropFolder, StringComparison.OrdinalIgnoreCase))
                    {
                        launchDescriptor = RebasePlannedDeliveryAndLaunch(
                            guestDropFolder,
                            rebasedDropFolder,
                            plannedMounts,
                            plannedCopies,
                            plannedDirectoryCopies,
                            plannedVirtualMounts,
                            launchDescriptor);
                        guestDropFolder = rebasedDropFolder;
                    }
                }
            }

            // Bootstrap a per-boot 256-bit K_vm before mounting shares, launching user processes,
            // starting VPN, or returning the RDP tunnel port to Sandvisor.App.
            if (!_guestControlClient.HasVmSessionKey(vmGuid))
            {
                _ = await _guestControlClient
                    .TryBootstrapSessionKeyAsync(vmGuid, cancellationToken)
                    .ConfigureAwait(false);
            }

            // Prepare native kernel NTFS HostDriverStore + CopyToVm files before hot-plugging GPU-PV,
            // and before enabling ETW telemetry or returning LaunchedSandbox for RDP RAIL logon.
            bool hasGpuPv = false;
            if (gpuRequested)
            {
                long gpuPhaseStart = Stopwatch.GetTimestamp();
                HcsGpuConfiguration? gpuConfiguration = HcsComputeManager.BuildGpuConfiguration(
                    effectiveProfile.Gpu,
                    effectiveHostGpus);
                string? expectedDriverHash = fromStandby ? standbyVm!.GpuDriverCacheHash : gpuDriverCache?.Hash;

                if (!guestAgentUpToDate || gpuConfiguration is null || string.IsNullOrWhiteSpace(expectedDriverHash))
                {
                    gpuWarningMessage = CombineWarningMessages(
                        gpuWarningMessage,
                        SandvisorLocalizer.Get("ServiceWarn.GpuFallbackSoftware"));
                    LogColdBootGpuDegraded(_logger, profile.Id, profile.Gpu.Mode);
                }
                else
                {
                    try
                    {
                        bool driversPrepared = fromStandby && standbyVm!.HasGpuPv;
                        if (!driversPrepared)
                        {
                            GuestControlResponse prepResp = await _guestControlClient
                                .PrepareGpuDriversAsync(vmGuid, expectedDriverHash, cancellationToken)
                                .ConfigureAwait(false);

                            if (!prepResp.Success)
                            {
                                throw new InvalidOperationException(
                                    prepResp.ErrorMessage ?? "GuestAgent failed to mount GPU driver cache volume.");
                            }
                        }

                        await _hcsComputeManager.UpdateGpuRuntimeAsync(
                            systemHandle!,
                            gpuConfiguration,
                            computeSystemId,
                            cancellationToken).ConfigureAwait(false);
                        hasGpuPv = true;

                        GuestControlResponse verifyResp = await _guestControlClient
                            .VerifyGpuReadyAsync(vmGuid, cancellationToken)
                            .ConfigureAwait(false);
                        if (verifyResp.Success && verifyResp.GpuReady == true)
                        {
                            LogGpuPvVerified(_logger, profile.Id, computeSystemId, verifyResp.GpuStatusDetail ?? "OK");
                        }
                        else
                        {
                            LogGpuPvVerifyIncomplete(
                                _logger,
                                profile.Id,
                                computeSystemId,
                                verifyResp.GpuStatusDetail ?? verifyResp.ErrorMessage ?? "vrd.inf not ready");
                        }
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogGpuBringUpDegraded(_logger, profile.Id, computeSystemId, ex);
                        gpuWarningMessage = CombineWarningMessages(
                            gpuWarningMessage,
                            SandvisorLocalizer.Get("ServiceWarn.GpuFallbackSoftware"));
                        _activityLog?.Record(
                            ActivityCategory.Sandbox,
                            ActivitySeverity.Warning,
                            SandvisorLocalizer.Format("Activity.GpuDegraded", profile.Name),
                            SandvisorLocalizer.Get("ServiceWarn.GpuFallbackSoftware"),
                            profile.Id,
                            titleKey: "Activity.GpuDegraded",
                            titleArgs: [profile.Name],
                            detailKey: "ServiceWarn.GpuFallbackSoftware",
                            diagnosticTrace: string.Create(
                                CultureInfo.InvariantCulture,
                                $"sandboxId={profile.Id}\nvmId={computeSystemId}\nerror={ex.GetType().Name}: {ex.Message}"),
                            ownerSid: !string.IsNullOrWhiteSpace(profile.OwnerSid) ? profile.OwnerSid : caller.Sid);
                    }
                }

                gpuBringUpMs = Stopwatch.GetElapsedTime(gpuPhaseStart).TotalMilliseconds;
            }
            else if (!fromStandby
                && profile.LifecycleMode == LifecycleMode.Persistent
                && guestAgentUpToDate)
            {
                try
                {
                    _ = await _guestControlClient
                        .CleanupGpuDriversAsync(vmGuid, cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    LogGpuCleanupBestEffortWarning(_logger, profile.Id, ex);
                }
            }

            // Mount user/incoming Plan 9 shares inside guest via GuestAgent + WinFsp.
            List<ActivePlan9Mount> activeProfileMounts = [];
            List<HcsPlan9Share> trackedExtraShares = [];
            for (int i = 0; i < plannedMounts.Count; i++)
            {
                PlannedShareMount mount = plannedMounts[i];
                await _guestControlClient.MountPlan9ShareAsync(
                    vmGuid,
                    mount.Share.AccessName,
                    mount.GuestMountPoint,
                    mount.ReadOnly,
                    mount.Share.Port,
                    cancellationToken: cancellationToken).ConfigureAwait(false);

                if (mount.IsExtraShare)
                {
                    trackedExtraShares.Add(mount.Share);
                }
                else
                {
                    activeProfileMounts.Add(new ActivePlan9Mount(
                        RuleId: mount.RuleId ?? mount.Share.Name,
                        HostPath: mount.Share.Path,
                        GuestMountPoint: mount.GuestMountPoint,
                        ReadOnly: mount.ReadOnly,
                        Share: mount.Share,
                        ConfiguredHostPath: mount.ConfiguredHostPath ?? mount.Share.Path,
                        MountedAtUtc: DateTimeOffset.UtcNow));
                }
            }

            // Mount T2 authenticated virtual read-only single/multi-file shares.
            List<ActiveVirtualPlan9Mount> activeVirtualMounts = [];
            string? aggregatedShareName = null;
            string? aggregatedGuestMountPoint = null;
            if (plannedVirtualMounts.Count > 0)
            {
                if (!_guestControlClient.HasVmSessionKey(vmGuid))
                {
                    throw new InvalidOperationException(
                        "GuestAgent does not have an active authenticated session key required for read-only file mapping.");
                }

                Guid virtualVmGuid = vmGuid;
                virtualPlan9Server = new VirtualReadOnlyPlan9Server(
                    virtualVmGuid,
                    () => _guestControlClient.TryGetVmSessionKey(virtualVmGuid),
                    _logger);
                virtualPlan9Server.Start();

                string? callerProfileForVirtual = PipeSecurityHelper.TryResolveCallerUserProfileDirectory(caller);
                var mountedVirtualShares = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                for (int i = 0; i < plannedVirtualMounts.Count; i++)
                {
                    PlannedVirtualFileMount vmMount = plannedVirtualMounts[i];
                    (SafeFileHandle pinnedHandle, string finalPath, long len, DateTime writeUtc, DateTime createUtc, DateTime accessUtc) =
                        PipeSecurityHelper.OpenPinnedReadOnlyFileHandleNoReparseAsCaller(caller, vmMount.HostFilePath);

                    bool handleOwnershipTransferred = false;
                    try
                    {
                        HostPathPolicyEvaluation virtualPolicy = HostPathMappingPolicy.Evaluate(
                            finalPath,
                            isFile: true,
                            FileDeliveryMode.MapReadOnly,
                            dataRootPath: _configStore.DataRootPath,
                            callerUserProfilePath: callerProfileForVirtual);
                        if (virtualPolicy.IsBlocked)
                        {
                            throw new UnauthorizedAccessException(
                                virtualPolicy.Message ?? SandvisorLocalizer.Format("ServiceErr.PathBlockedSystem", finalPath));
                        }

                        virtualPlan9Server.AddOrAppendFile(
                            vmMount.ShareAccessName,
                            vmMount.ShareId,
                            vmMount.VirtualFileName,
                            finalPath,
                            pinnedHandle,
                            len,
                            createUtc,
                            writeUtc,
                            accessUtc);
                        handleOwnershipTransferred = true;
                    }
                    finally
                    {
                        if (!handleOwnershipTransferred)
                        {
                            pinnedHandle.Dispose();
                        }
                    }

                    if (mountedVirtualShares.Add(vmMount.ShareAccessName))
                    {
                        await _guestControlClient.MountPlan9ShareAsync(
                            vmGuid,
                            vmMount.ShareAccessName,
                            vmMount.GuestMountPoint,
                            readOnly: true,
                            SandvisorConstants.VirtualPlan9Port,
                            useVirtualPlan9Auth: true,
                            cancellationToken: cancellationToken).ConfigureAwait(false);
                    }

                    if (!vmMount.IsProfileRule
                        && string.Equals(vmMount.ShareAccessName, AggregatedMappedFilesShareAccessName, StringComparison.OrdinalIgnoreCase))
                    {
                        aggregatedShareName = vmMount.ShareAccessName;
                        aggregatedGuestMountPoint = vmMount.GuestMountPoint;
                    }

                    activeVirtualMounts.Add(new ActiveVirtualPlan9Mount(
                        ShareId: vmMount.ShareId,
                        ShareAccessName: vmMount.ShareAccessName,
                        VirtualFileName: vmMount.VirtualFileName,
                        HostPath: finalPath,
                        GuestMountPoint: vmMount.GuestMountPoint,
                        IsProfileRule: vmMount.IsProfileRule,
                        MountedAtUtc: DateTimeOffset.UtcNow,
                        ConfiguredHostPath: vmMount.ConfiguredHostPath ?? vmMount.HostFilePath));
                }
            }

            // Configure GuestAgent lineage-scoped ETW telemetry, opt-in API hooking, and debug logging before file copy + VPN setup.
            bool fallbackMonitoring = defaultBehaviorMonitoring ?? Volatile.Read(ref _defaultBehaviorMonitoringEnabled);
            bool initialTelemetryEnabled = !isTemplateMaintenance && (profile.EnableBehaviorMonitoring ?? fallbackMonitoring);
            bool fallbackApiHooking = defaultApiHooking ?? Volatile.Read(ref _defaultApiHookingEnabled);
            bool initialApiHookingEnabled = !isTemplateMaintenance
                && initialTelemetryEnabled
                && (profile.EnableApiHooking ?? fallbackApiHooking);
            bool trackInteractiveShellChildren = !isTemplateMaintenance
                && (profile.LifecycleMode == LifecycleMode.Persistent
                    || ShouldTrackInteractiveShellChildren(targetPaths, launchDescriptor));
            List<string>? watchPaths = isTemplateMaintenance
                ? null
                : BuildWatchLaunchPaths(
                    launchDescriptor,
                    plannedCopies,
                    plannedMounts,
                    guestDropFolder,
                    plannedDirectoryCopies,
                    plannedVirtualMounts);

            string? hookStagingDirectory = string.IsNullOrWhiteSpace(profile.HookStagingDirectory)
                ? null
                : profile.HookStagingDirectory.Trim();

            IReadOnlyList<string>? watchPersistentPaths = null;
            IReadOnlyList<string>? watchServiceNames = null;
            IReadOnlyList<string>? watchScheduledTaskNames = null;
            if (!isTemplateMaintenance && profile.LifecycleMode == LifecycleMode.Persistent)
            {
                PersistentTelemetryWatchSeed? seed = _tryGetPersistentWatchlistSeed?.Invoke(profile.Id);
                if (seed is not null)
                {
                    if (seed.WatchLaunchPaths.Count > 0)
                    {
                        watchPersistentPaths = seed.WatchLaunchPaths;
                    }

                    if (seed.WatchServiceNames.Count > 0)
                    {
                        watchServiceNames = seed.WatchServiceNames;
                    }

                    if (seed.WatchScheduledTaskNames.Count > 0)
                    {
                        watchScheduledTaskNames = seed.WatchScheduledTaskNames;
                    }
                }
            }
            if (initialApiHookingEnabled)
            {
                if (!guestAgentUpToDate)
                {
                    LogHookBinaryDeploySkippedOutdatedAgent(_logger, profile.Id, "startup");
                    initialApiHookingEnabled = false;
                }
                else
                {
                    hookStagingDirectory = await ResolveOrAssignHookStagingDirectoryAsync(
                        profile,
                        session: null,
                        cancellationToken).ConfigureAwait(false);
                    if (profile.LifecycleMode == LifecycleMode.Persistent
                        && !string.Equals(profile.HookStagingDirectory, hookStagingDirectory, StringComparison.Ordinal))
                    {
                        profile = profile with { HookStagingDirectory = hookStagingDirectory };
                    }

                    await DeployHookBinariesBestEffortAsync(
                            vmGuid,
                            profile.Id,
                            hookStagingDirectory,
                            cancellationToken)
                        .ConfigureAwait(false);
                }
            }

            _ = await _guestControlClient.ConfigureTelemetryAsync(
                vmGuid,
                telemetryEnabled: initialTelemetryEnabled,
                trackInteractiveShellChildren: trackInteractiveShellChildren,
                watchLaunchPaths: watchPaths is { Count: > 0 } ? watchPaths : null,
                debugLoggingEnabled: IsDebugLoggingEnabled,
                enableApiHooking: initialApiHookingEnabled,
                watchServiceNames: watchServiceNames,
                watchScheduledTaskNames: watchScheduledTaskNames,
                watchPersistentPaths: watchPersistentPaths,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            // Enforce guest-side native Windows 11 SCClipLevel policy for HostToGuestOnly clipboard isolation.
            // Claimed warm standby VMs already applied the active user's DefaultClipboardMode during pre-boot,
            // so skip this RPC whenever standby's configured state already matches the launch's policy; always
            // apply on cold boots and Persistent sandboxes so edited templates remain consistent.
            bool restrictGuestToHostClipboard = effectiveProfile.Redirection.Clipboard == ClipboardMode.HostToGuestOnly;
            if (!(fromStandby && standbyVm!.ConfiguredClipboardRestricted == restrictGuestToHostClipboard))
            {
                bool clipboardConfigured = await _guestControlClient.ConfigureClipboardPolicyAsync(
                    vmGuid,
                    restrictGuestToHostClipboard: restrictGuestToHostClipboard,
                    cancellationToken).ConfigureAwait(false);
                if (!clipboardConfigured && restrictGuestToHostClipboard)
                {
                    LogGuestClipboardPolicyWarning(_logger, profile.Id, vmGuid);
                }
            }

            string? callerProfileForCopy = PipeSecurityHelper.TryResolveCallerUserProfileDirectory(caller);
            List<CopiedInBaselineFile> copiedBaselineFiles = [];

            async Task DeliverPlannedCopiesAsync(CancellationToken phaseToken)
            {
                long copyPhaseStart = Stopwatch.GetTimestamp();
                try
                {
                    await DeliverCopyBatchAsync(
                        runtimeVmId: vmGuid,
                        sandboxDisplayName: profile.Name,
                        looseCopies: plannedCopies,
                        directoryCopies: plannedDirectoryCopies,
                        caller: caller,
                        callerUserProfilePath: callerProfileForCopy,
                        copiedBaselineFiles: copiedBaselineFiles,
                        trackedCopyOp: trackedCopyOp,
                        onDestinationDelivered: null,
                        cancellationToken: phaseToken).ConfigureAwait(false);
                }
                finally
                {
                    fileCopyMs = Stopwatch.GetElapsedTime(copyPhaseStart).TotalMilliseconds;
                }
            }

            async Task<HostVpnTunnelBridge> ConfigureAndStartVpnAsync(CancellationToken phaseToken)
            {
                bool vpnPrewarmed = fromStandby && standbyVm!.VpnTunnelPrewarmed;
                Interlocked.Increment(ref _activeVpnSetupCount);
                try
                {
                    if (!vpnPrewarmed)
                    {
                        await _guestControlClient
                            .EnsureVpnRuntimeDeployedAsync(vmGuid, template, baseImage, phaseToken)
                            .ConfigureAwait(false);
                    }

                    _ = await _guestControlClient
                        .ConfigureVpnTunnelAsync(
                            vmGuid,
                            enabled: true,
                            SandvisorConstants.GuestVpnMtu,
                            template,
                            baseImage,
                            phaseToken)
                        .ConfigureAwait(false);

                    phaseToken.ThrowIfCancellationRequested();

                    Guid vpnVmGuid = vmGuid;
                    string vpnSandboxId = profile.Id;
                    var bridge = new HostVpnTunnelBridge(
                        runtimeVmId: vmGuid,
                        vpnAdapterId: profile.Network.VpnAdapterId,
                        vpnAdapterName: profile.Network.VpnAdapterName,
                        logger: _logger,
                        sessionKeyProvider: () => _guestControlClient.TryGetVmSessionKey(vpnVmGuid),
                        onHostNetworkEvent: ev => OnHostVpnNetworkEvent(vpnSandboxId, ev));
                    try
                    {
                        bridge.Start();
                        return bridge;
                    }
                    catch
                    {
                        await bridge.DisposeAsync().ConfigureAwait(false);
                        throw;
                    }
                }
                finally
                {
                    Interlocked.Decrement(ref _activeVpnSetupCount);
                }
            }

            bool hasCopies = plannedCopies.Count > 0 || plannedDirectoryCopies.Count > 0;
            bool useVpnTunnel = profile.Network.Mode == NetworkIsolationMode.VpnTunnel;
            if (hasCopies && useVpnTunnel)
            {
                // Run single-copy file transfers and VPN tunnel configuration in parallel over independent HvSocket connections.
                using var parallelPhaseCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

                async Task RunCopiesAsync()
                {
                    try
                    {
                        await DeliverPlannedCopiesAsync(parallelPhaseCts.Token).ConfigureAwait(false);
                    }
                    catch
                    {
                        await parallelPhaseCts.CancelAsync().ConfigureAwait(false);
                        throw;
                    }
                }

                async Task<HostVpnTunnelBridge> RunVpnAsync()
                {
                    try
                    {
                        return await ConfigureAndStartVpnAsync(parallelPhaseCts.Token).ConfigureAwait(false);
                    }
                    catch
                    {
                        await parallelPhaseCts.CancelAsync().ConfigureAwait(false);
                        throw;
                    }
                }

                Task copyTask = RunCopiesAsync();
                Task<HostVpnTunnelBridge> vpnTask = RunVpnAsync();
                try
                {
                    await Task.WhenAll(copyTask, vpnTask).ConfigureAwait(false);
                    vpnTunnelBridge = await vpnTask.ConfigureAwait(false);
                }
                finally
                {
                    if (vpnTunnelBridge is null && vpnTask.IsCompletedSuccessfully)
                    {
                        vpnTunnelBridge = await vpnTask.ConfigureAwait(false);
                    }
                }
            }
            else if (hasCopies)
            {
                await DeliverPlannedCopiesAsync(cancellationToken).ConfigureAwait(false);
            }
            else if (useVpnTunnel)
            {
                vpnTunnelBridge = await ConfigureAndStartVpnAsync(cancellationToken).ConfigureAwait(false);
            }

            if (copiedBaselineFiles.Count > 0 && !isTemplateMaintenance)
            {
                string ownerSidForTelemetry = !string.IsNullOrWhiteSpace(profile.OwnerSid) ? profile.OwnerSid : caller.Sid;
                InvokeTelemetryCopiedInFilesBestEffort(profile.Id, profile.Name, ownerSidForTelemetry, copiedBaselineFiles);
            }

            // P0-1: Interactive GUI apps are NOT spawned in Session 0!
            // Instead, return LaunchCommand on RunningSandboxInfo so Sandvisor.App launches them
            // inside the interactive RDP RAIL session via ITSRemoteProgram3.ServerStartProgram ->
            // <randomized guest agent> --rail-exec ...
            bool hasPlan9Device = fromStandby || plannedMounts.Count > 0;
            bool canSaveVmState = !isTemplateMaintenance
                && profile.LifecycleMode == LifecycleMode.Persistent
                && !hasPlan9Device
                && !hasGpuPv
                && profile.Gpu.Mode == GpuMode.Disabled
                && HcsComputeManager.CanSaveVmState(profile, trackedExtraShares, hasActiveVirtualPlan9Mounts: false);

            (string? sessionLaunchTargetPath, bool? sessionLaunchTargetIsDirectory) = ResolvePrimaryLaunchTarget(
                resolvedTargets,
                targetPaths,
                effectiveProfile.LaunchTargetPath,
                effectiveProfile.LaunchTargetIsDirectory);

            var session = new ActiveSandboxSession(
                sandboxId: profile.Id,
                computeSystemId: computeSystemId,
                runtimeVmId: vmGuid,
                name: profile.Name,
                templateId: profile.TemplateId,
                lifecycleMode: profile.LifecycleMode,
                vhdxPath: vhdxPath,
                vmgsPath: vmgsPath,
                systemHandle: systemHandle!,
                rdpTunnel: rdpTunnel,
                networkEndpoint: endpoint,
                effectiveNetwork: profile.Network,
                borderAccentHex: profile.BorderAccentHex,
                guestUsername: resolvedGuestUsername,
                protectedPasswordBase64: BaseImageBuilder.ResolveProtectedPasswordBase64(template, baseImage),
                ownerSid: !string.IsNullOrWhiteSpace(profile.OwnerSid) ? profile.OwnerSid : caller.Sid,
                isTemplateMaintenance: isTemplateMaintenance,
                maintenanceTemplateId: maintenanceTemplateId,
                hasPlan9Device: hasPlan9Device,
                canSaveVmState: canSaveVmState,
                initialProfileMounts: activeProfileMounts,
                initialExtraShares: trackedExtraShares,
                initialState: isTemplateMaintenance
                    ? SandboxInstanceState.Maintenance
                    : SandboxInstanceState.Running,
                startedAtUtc: DateTimeOffset.UtcNow,
                initialLaunchCommand: launchDescriptor,
                guestAgentExecutablePath: BaseImageBuilder.ResolveGuestAgentExecutablePath(template, baseImage),
                hasGpuPv: hasGpuPv,
                initialTelemetryEnabled: initialTelemetryEnabled,
                vpnTunnelBridge: vpnTunnelBridge,
                guestRailTrackerPipeName: BaseImageBuilder.ResolveGuestRailTrackerPipeName(template, baseImage),
                baseImage: baseImage,
                template: template,
                gpuDriverDiffVhdxPath: gpuDriverDiffVhdxPath,
                guestUserProfilePath: validatedGuestUserProfilePath,
                effectiveRedirection: effectiveProfile.Redirection,
                launchTargetPath: sessionLaunchTargetPath,
                launchTargetIsDirectory: sessionLaunchTargetIsDirectory,
                initialApiHookingEnabled: initialApiHookingEnabled,
                supportsTelemetryStream: supportsTelemetryStream,
                isResumingSavedState: restoringSavedState);

            session.LastKnownAgentInstanceId = initialAgentInstanceId;
            session.TrackInteractiveShellChildren = trackInteractiveShellChildren;
            session.VirtualPlan9Server = virtualPlan9Server;
            session.IsGuestAgentUpToDate = guestAgentUpToDate;
            session.HookStagingDirectory = hookStagingDirectory;
            if (!isTemplateMaintenance)
            {
                session.BaselineGuestNetworkSequence = _getMaxGuestNetworkSequence?.Invoke(profile.Id) ?? 0L;
            }
            if (!string.IsNullOrWhiteSpace(aggregatedShareName) && !string.IsNullOrWhiteSpace(aggregatedGuestMountPoint))
            {
                session.SetAggregatedMappedFilesMount(aggregatedShareName, aggregatedGuestMountPoint);
            }

            for (int i = 0; i < activeVirtualMounts.Count; i++)
            {
                session.AddVirtualPlan9Mount(activeVirtualMounts[i]);
            }

            if (watchPaths is { Count: > 0 })
            {
                session.RecordWatchLaunchPaths(watchPaths);
            }

            if (watchServiceNames is { Count: > 0 }
                || watchScheduledTaskNames is { Count: > 0 }
                || watchPersistentPaths is { Count: > 0 })
            {
                session.RecordWatchPersistenceTargets(watchServiceNames, watchScheduledTaskNames, watchPersistentPaths);
            }

            if (!_runningSessions.TryAdd(profile.Id, session))
            {
                throw new InvalidOperationException($"Sandbox '{profile.Id}' is already running.");
            }

            for (int i = 0; i < plannedMounts.Count; i++)
            {
                if (plannedMounts[i].IsExtraShare)
                {
                    PlannedShareMount extraMount = plannedMounts[i];
                    session.RecordExtraPlan9Mount(new ActivePlan9Mount(
                        RuleId: extraMount.RuleId ?? extraMount.Share.Name,
                        HostPath: extraMount.Share.Path,
                        GuestMountPoint: extraMount.GuestMountPoint,
                        ReadOnly: extraMount.ReadOnly,
                        Share: extraMount.Share,
                        ConfiguredHostPath: extraMount.ConfiguredHostPath ?? extraMount.Share.Path,
                        MountedAtUtc: DateTimeOffset.UtcNow));
                }
            }

            for (int i = 0; i < plannedCopies.Count; i++)
            {
                session.RecordDeliveredDropPath(plannedCopies[i].GuestDestinationPath);
            }

            for (int i = 0; i < plannedDirectoryCopies.Count; i++)
            {
                session.RecordDeliveredDropPath(plannedDirectoryCopies[i].GuestDestinationRoot);
            }

            session.WatcherTask = Task.Run(() => WatchSessionLifecycleAsync(session), CancellationToken.None);
            committed = true;

            if (!isTemplateMaintenance)
            {
                // Refresh cooldown AFTER launch commits (before foregroundColdBootLease disposes) so
                // background Warm Standby replenishment never contends with client RAIL logon and first paint.
                _warmStandbyPool.RefreshPostLaunchCooldown();
            }

            double totalServiceMs = Stopwatch.GetElapsedTime(bootStartTimestamp).TotalMilliseconds;
            bool standbySessionPrimed = fromStandby && !string.IsNullOrWhiteSpace(standbyVm!.PrimedByUserSid);
            LogSandboxStarted(
                _logger,
                session.SandboxId,
                session.ComputeSystemId,
                session.LifecycleMode,
                fromStandby,
                session.RdpTunnel.LocalPort);
            if (_logger.IsEnabled(LogLevel.Information))
            {
                long totalServiceRoundedMs = (long)Math.Round(totalServiceMs);
                long gpuRoundedMs = (long)Math.Round(gpuBringUpMs);
                long copyRoundedMs = (long)Math.Round(fileCopyMs);
                LogSandboxStartupTiming(
                    _logger,
                    session.SandboxId,
                    fromStandby,
                    standbySessionPrimed,
                    totalServiceRoundedMs,
                    gpuRoundedMs,
                    copyRoundedMs);
            }

            return (session, launchDescriptor, gpuWarningMessage);
        }
        finally
        {
            if (!committed)
            {
                if (guestAgentReached
                    && vmGuid != Guid.Empty
                    && systemHandle is not null
                    && !systemHandle.IsClosed
                    && !systemHandle.IsInvalid)
                {
                    try
                    {
                        await TryCollectAndPersistGuestDiagnosticsAsync(
                            profile.Id,
                            vmGuid,
                            forcePersist: true,
                            reason: "launch-failure",
                            CancellationToken.None).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogShutdownCleanupError(_logger, profile.Id, ex);
                    }
                }

                if (virtualPlan9Server is not null)
                {
                    try
                    {
                        await virtualPlan9Server.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogShutdownCleanupError(_logger, profile.Id, ex);
                    }
                }

                if (vpnTunnelBridge is not null)
                {
                    try
                    {
                        await vpnTunnelBridge.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogShutdownCleanupError(_logger, profile.Id, ex);
                    }
                }

                if (rdpTunnel is not null)
                {
                    try
                    {
                        await rdpTunnel.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogShutdownCleanupError(_logger, profile.Id, ex);
                    }
                }

                _guestControlClient.UnregisterVmSessionKey(vmGuid);

                if (systemHandle is not null)
                {
                    try
                    {
                        if (!systemHandle.IsClosed && !systemHandle.IsInvalid)
                        {
                            await _hcsComputeManager
                                .TerminateVmAsync(systemHandle, computeSystemId, CancellationToken.None)
                                .ConfigureAwait(false);
                        }
                    }
                    catch (HcsOperationException ex)
                    {
                        // Best-effort rollback of failed launch.
                        LogLaunchRollbackTerminateWarning(_logger, profile.Id, computeSystemId, ex);
                    }
                    finally
                    {
                        systemHandle.Dispose();
                    }
                }

                if (admissionReserved)
                {
                    ReleaseVmAdmission(profile.Id);
                }

                if (endpoint is not null)
                {
                    await DeleteEndpointBestEffortAsync(endpoint.EndpointId).ConfigureAwait(false);
                }

                if (profile.LifecycleMode == LifecycleMode.Ephemeral)
                {
                    HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, vhdxPath, _logger);
                    HostEnvironmentService.TryDeleteFileBestEffort(vmgsPath, _logger);
                }

                if (!string.IsNullOrWhiteSpace(gpuDriverDiffVhdxPath))
                {
                    HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, gpuDriverDiffVhdxPath, _logger);
                }
            }
        }
    }

    private async Task<RunningSandboxInfo> LaunchInsideExistingSessionAsync(
        ActiveSandboxSession session,
        IReadOnlyList<ResolvedTargetItem> resolvedTargets,
        IReadOnlyList<string> targetPaths,
        string? arguments,
        TrackedCopyOperation? trackedCopyOp,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        HostEnvironmentService.EnforceCallerAuthorizedForSession(caller, session, IsEffectiveAdmin(caller));

        await session.SessionLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (session.State is not (SandboxInstanceState.Running or SandboxInstanceState.Maintenance))
            {
                throw new InvalidOperationException(
                    $"Sandbox '{session.SandboxId}' is in state '{session.State}' and cannot accept new launches.");
            }

            if (session.AgentHealth != GuestAgentHealth.Healthy)
            {
                throw new InvalidOperationException(
                    SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name));
            }

            if (caller.ProcessId > 0
                && !AdminSessionLeaseManager.IsSandvisorServiceBinary(_serviceImagePath))
            {
                session.RdpTunnel.AllowProcessId(caller.ProcessId);
            }

            if (trackedCopyOp is not null)
            {
                trackedCopyOp.SandboxId = session.SandboxId;
            }

            List<string> newWatchPaths = [];
            var seenWatchPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<CopiedInBaselineFile> copiedBaselineFiles = [];
            string? callerProfile = PipeSecurityHelper.TryResolveCallerUserProfileDirectory(caller);

            GuestLaunchDescriptor launchDescriptor;
            if (resolvedTargets.Count > 0)
            {
                SandvisorStateDocument currentState = await _configStore
                    .GetStateAsync(cancellationToken)
                    .ConfigureAwait(false);
                SandvisorGlobalSettings settings = currentState.GetEffectiveSettingsForUser(caller.Sid);
                string guestDropFolder = ResolveGuestDropFolder(
                    settings.DefaultDropLocation,
                    session.GuestUsername,
                    session.GuestUserProfilePath);
                HashSet<string> usedEntryNames = CreateSeededDropEntryNames(
                    session.GetOccupiedGuestMountPointsSnapshot(),
                    session.GetDeliveredDropPathsSnapshot(),
                    guestDropFolder);

                if (resolvedTargets.Count == 1)
                {
                    ResolvedTargetItem item = resolvedTargets[0];
                    if (!item.IsDirectory && item.EffectiveMode == FileDeliveryMode.Copy)
                    {
                        string uniqueFileName = AllocateUniqueDropEntryName(
                            item.HostPath,
                            isDirectory: false,
                            usedEntryNames);
                        string destination = Path.Combine(guestDropFolder, uniqueFileName);
                        await DeliverCopyBatchAsync(
                            runtimeVmId: session.RuntimeVmId,
                            sandboxDisplayName: session.Name,
                            looseCopies: [new PlannedSingleCopyFile(item.HostPath, destination)],
                            directoryCopies: [],
                            caller: caller,
                            callerUserProfilePath: callerProfile,
                            copiedBaselineFiles: copiedBaselineFiles,
                            trackedCopyOp: trackedCopyOp,
                            onDestinationDelivered: deliveredPath =>
                            {
                                session.RecordDeliveredDropPath(deliveredPath);
                                TryAddWatchPath(newWatchPaths, seenWatchPaths, deliveredPath);
                            },
                            cancellationToken: cancellationToken).ConfigureAwait(false);

                        launchDescriptor = BuildGuestLaunchDescriptor(
                            item.HostPath,
                            isDirectory: false,
                            guestDropFolder,
                            arguments,
                            guestFileNameOverride: uniqueFileName);
                    }
                    else if (!item.IsDirectory && item.EffectiveMode == FileDeliveryMode.MapReadOnly)
                    {
                        string shortId = Guid.NewGuid().ToString("N")[..8];
                        string shareId = $"vmap-{shortId}";
                        string shareAccessName = $"vfile-{shortId}";
                        string virtualFileName = Path.GetFileName(item.HostPath);
                        string guestMountPoint = $@"{SandvisorConstants.DefaultGuestSharesRoot}\Mapped\{shortId}";

                        _ = await MountVirtualPlan9FileOnSessionAsync(
                            session,
                            shareId,
                            shareAccessName,
                            virtualFileName,
                            item.HostPath,
                            guestMountPoint,
                            isProfileRule: false,
                            shareAlreadyMountedInGuest: false,
                            caller,
                            cancellationToken).ConfigureAwait(false);

                        TryAddWatchPath(newWatchPaths, seenWatchPaths, guestMountPoint);
                        launchDescriptor = BuildGuestLaunchDescriptor(
                            item.HostPath,
                            isDirectory: false,
                            guestMountPoint,
                            arguments,
                            guestFileNameOverride: virtualFileName);
                    }
                    else if (item.IsDirectory && item.EffectiveMode == FileDeliveryMode.Copy)
                    {
                        string uniqueFolderName = AllocateUniqueDropEntryName(
                            item.HostPath,
                            isDirectory: true,
                            usedEntryNames);
                        string destRoot = Path.Combine(guestDropFolder, uniqueFolderName);
                        await DeliverCopyBatchAsync(
                            runtimeVmId: session.RuntimeVmId,
                            sandboxDisplayName: session.Name,
                            looseCopies: [],
                            directoryCopies: [new PlannedDirectoryCopy(item.HostPath, destRoot)],
                            caller: caller,
                            callerUserProfilePath: callerProfile,
                            copiedBaselineFiles: copiedBaselineFiles,
                            trackedCopyOp: trackedCopyOp,
                            onDestinationDelivered: deliveredPath =>
                            {
                                session.RecordDeliveredDropPath(deliveredPath);
                                TryAddWatchPath(newWatchPaths, seenWatchPaths, deliveredPath);
                            },
                            cancellationToken: cancellationToken).ConfigureAwait(false);

                        launchDescriptor = CreateFolderExplorerLaunchDescriptor(destRoot);
                    }
                    else if (item.IsDirectory && item.EffectiveMode is FileDeliveryMode.MapReadOnly or FileDeliveryMode.MapReadWrite)
                    {
                        if (!session.HasPlan9Device)
                        {
                            throw new InvalidOperationException(
                                SandvisorLocalizer.Format("ServiceErr.Plan9RestartRequired", session.Name));
                        }

                        bool isReadOnly = item.EffectiveMode == FileDeliveryMode.MapReadOnly;
                        if (TryFindMatchingDynamicFolderMount(session, item.HostPath, isReadOnly, out ActivePlan9Mount? existingFolderMount))
                        {
                            launchDescriptor = BuildGuestLaunchDescriptor(
                                item.HostPath,
                                isDirectory: true,
                                existingFolderMount!.GuestMountPoint,
                                arguments);
                        }
                        else
                        {
                            if (session.GetExtraPlan9MountsSnapshot().Count >= MaxDynamicSessionPlan9Mounts)
                            {
                                throw new InvalidOperationException(string.Create(
                                    CultureInfo.InvariantCulture,
                                    $"Maximum dynamic folder share limit ({MaxDynamicSessionPlan9Mounts}) reached for sandbox '{session.Name}'."));
                            }

                            string uniqueFolderName = AllocateUniqueDropEntryName(
                                item.HostPath,
                                isDirectory: true,
                                usedEntryNames);
                            string mountPoint = Path.Combine(guestDropFolder, uniqueFolderName);
                            int mountIndex = session.AllocateDynamicMountIndex();
                            string accessName = string.Create(CultureInfo.InvariantCulture, $"Incoming{mountIndex}");
                            HcsPlan9ShareFlags shareFlags = isReadOnly
                                ? HcsPlan9ShareFlags.ReadOnly | HcsPlan9ShareFlags.AllowSubPaths
                                : HcsPlan9ShareFlags.AllowSubPaths;

                            var share = new HcsPlan9Share(
                                Name: $"incoming-{Guid.NewGuid().ToString("N")[..8]}",
                                AccessName: accessName,
                                Path: item.HostPath,
                                Port: SandvisorConstants.Plan9Port,
                                Flags: (int)shareFlags);

                            HcsPlan9Share lockedShare = await AddUserPlan9ShareWithCallerLockAsync(
                                session.SystemHandle,
                                session.ComputeSystemId,
                                share,
                                caller,
                                cancellationToken).ConfigureAwait(false);
                            session.RecordExtraPlan9Share(lockedShare);

                            try
                            {
                                await _guestControlClient.MountPlan9ShareAsync(
                                    session.RuntimeVmId,
                                    lockedShare.AccessName,
                                    mountPoint,
                                    readOnly: isReadOnly,
                                    SandvisorConstants.Plan9Port,
                                    cancellationToken: cancellationToken).ConfigureAwait(false);
                            }
                            catch
                            {
                                session.RemoveExtraPlan9Share(lockedShare.Name);
                                try
                                {
                                    await _hcsComputeManager.RemovePlan9ShareRuntimeAsync(
                                        session.SystemHandle,
                                        lockedShare,
                                        session.ComputeSystemId,
                                        CancellationToken.None).ConfigureAwait(false);
                                }
                                catch
                                {
                                    // Best-effort rollback of unmounted HCS share.
                                }

                                throw;
                            }
                            session.RecordExtraPlan9Mount(new ActivePlan9Mount(
                                RuleId: lockedShare.Name,
                                HostPath: lockedShare.Path,
                                GuestMountPoint: mountPoint,
                                ReadOnly: isReadOnly,
                                Share: lockedShare,
                                ConfiguredHostPath: item.HostPath,
                                MountedAtUtc: DateTimeOffset.UtcNow));
                            TryAddWatchPath(newWatchPaths, seenWatchPaths, mountPoint);

                            launchDescriptor = BuildGuestLaunchDescriptor(item.HostPath, isDirectory: true, mountPoint, arguments);
                        }
                    }
                    else
                    {
                        throw new InvalidOperationException(
                            SandvisorLocalizer.Get("ServiceErr.SingleFileReadWriteUnsupported"));
                    }
                }
                else
                {
                    if (!session.HasPlan9Device && HasAnyDirectoryMapTarget(resolvedTargets))
                    {
                        throw new InvalidOperationException(
                            SandvisorLocalizer.Format("ServiceErr.Plan9RestartRequired", session.Name));
                    }

                    List<PlannedSingleCopyFile> runningLooseCopies = [];
                    List<PlannedDirectoryCopy> runningDirectoryCopies = [];

                    for (int i = 0; i < resolvedTargets.Count; i++)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        ResolvedTargetItem item = resolvedTargets[i];

                        if (item.IsDirectory && item.EffectiveMode is FileDeliveryMode.MapReadOnly or FileDeliveryMode.MapReadWrite)
                        {
                            bool isReadOnly = item.EffectiveMode == FileDeliveryMode.MapReadOnly;
                            if (TryFindMatchingDynamicFolderMount(session, item.HostPath, isReadOnly, out _))
                            {
                                continue;
                            }

                            if (session.GetExtraPlan9MountsSnapshot().Count >= MaxDynamicSessionPlan9Mounts)
                            {
                                throw new InvalidOperationException(string.Create(
                                    CultureInfo.InvariantCulture,
                                    $"Maximum dynamic folder share limit ({MaxDynamicSessionPlan9Mounts}) reached for sandbox '{session.Name}'."));
                            }

                            string uniqueFolderName = AllocateUniqueDropEntryName(
                                item.HostPath,
                                isDirectory: true,
                                usedEntryNames);
                            string mountPoint = Path.Combine(guestDropFolder, uniqueFolderName);
                            int mountIndex = session.AllocateDynamicMountIndex();
                            string accessName = string.Create(CultureInfo.InvariantCulture, $"DropDir{mountIndex}");
                            HcsPlan9ShareFlags shareFlags = isReadOnly
                                ? HcsPlan9ShareFlags.ReadOnly | HcsPlan9ShareFlags.AllowSubPaths
                                : HcsPlan9ShareFlags.AllowSubPaths;

                            var share = new HcsPlan9Share(
                                Name: $"drop-{Guid.NewGuid().ToString("N")[..8]}",
                                AccessName: accessName,
                                Path: item.HostPath,
                                Port: SandvisorConstants.Plan9Port,
                                Flags: (int)shareFlags);

                            HcsPlan9Share lockedShare = await AddUserPlan9ShareWithCallerLockAsync(
                                session.SystemHandle,
                                session.ComputeSystemId,
                                share,
                                caller,
                                cancellationToken).ConfigureAwait(false);
                            session.RecordExtraPlan9Share(lockedShare);

                            try
                            {
                                await _guestControlClient.MountPlan9ShareAsync(
                                    session.RuntimeVmId,
                                    lockedShare.AccessName,
                                    mountPoint,
                                    readOnly: isReadOnly,
                                    SandvisorConstants.Plan9Port,
                                    cancellationToken: cancellationToken).ConfigureAwait(false);
                            }
                            catch
                            {
                                session.RemoveExtraPlan9Share(lockedShare.Name);
                                try
                                {
                                    await _hcsComputeManager.RemovePlan9ShareRuntimeAsync(
                                        session.SystemHandle,
                                        lockedShare,
                                        session.ComputeSystemId,
                                        CancellationToken.None).ConfigureAwait(false);
                                }
                                catch
                                {
                                    // Best-effort rollback of unmounted HCS share.
                                }

                                throw;
                            }
                            session.RecordExtraPlan9Mount(new ActivePlan9Mount(
                                RuleId: lockedShare.Name,
                                HostPath: lockedShare.Path,
                                GuestMountPoint: mountPoint,
                                ReadOnly: isReadOnly,
                                Share: lockedShare,
                                ConfiguredHostPath: item.HostPath,
                                MountedAtUtc: DateTimeOffset.UtcNow));
                            TryAddWatchPath(newWatchPaths, seenWatchPaths, mountPoint);
                        }
                        else if (item.IsDirectory && item.EffectiveMode == FileDeliveryMode.Copy)
                        {
                            string uniqueFolderName = AllocateUniqueDropEntryName(
                                item.HostPath,
                                isDirectory: true,
                                usedEntryNames);
                            string destRoot = Path.Combine(guestDropFolder, uniqueFolderName);
                            runningDirectoryCopies.Add(new PlannedDirectoryCopy(item.HostPath, destRoot));
                        }
                        else if (!item.IsDirectory && item.EffectiveMode == FileDeliveryMode.MapReadOnly)
                        {
                            bool alreadyMounted = session.TryGetAggregatedMappedFilesMount(
                                out string aggShareName,
                                out string aggMountPoint);
                            if (!alreadyMounted)
                            {
                                aggShareName = AggregatedMappedFilesShareAccessName;
                                string uniqueAggFolder = AllocateUniqueDropEntryName(
                                    AggregatedMappedFilesFolderName,
                                    isDirectory: true,
                                    usedEntryNames);
                                aggMountPoint = Path.Combine(guestDropFolder, uniqueAggFolder);
                            }

                            HashSet<string> usedVirtualNames = session.VirtualPlan9Server?.GetEntryNamesSnapshot(aggShareName)
                                ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                            string uniqueVirtualFile = AllocateUniqueDropEntryName(
                                item.HostPath,
                                isDirectory: false,
                                usedVirtualNames);
                            string shareId = $"vmap-{Guid.NewGuid().ToString("N")[..8]}";

                            _ = await MountVirtualPlan9FileOnSessionAsync(
                                session,
                                shareId,
                                aggShareName,
                                uniqueVirtualFile,
                                item.HostPath,
                                aggMountPoint,
                                isProfileRule: false,
                                shareAlreadyMountedInGuest: alreadyMounted,
                                caller,
                                cancellationToken).ConfigureAwait(false);

                            if (!alreadyMounted)
                            {
                                session.SetAggregatedMappedFilesMount(aggShareName, aggMountPoint);
                            }

                            TryAddWatchPath(newWatchPaths, seenWatchPaths, aggMountPoint);
                        }
                        else
                        {
                            string uniqueFileName = AllocateUniqueDropEntryName(
                                item.HostPath,
                                isDirectory: false,
                                usedEntryNames);
                            string destination = Path.Combine(guestDropFolder, uniqueFileName);
                            runningLooseCopies.Add(new PlannedSingleCopyFile(item.HostPath, destination));
                        }
                    }

                    if (runningLooseCopies.Count > 0 || runningDirectoryCopies.Count > 0)
                    {
                        await DeliverCopyBatchAsync(
                            runtimeVmId: session.RuntimeVmId,
                            sandboxDisplayName: session.Name,
                            looseCopies: runningLooseCopies,
                            directoryCopies: runningDirectoryCopies,
                            caller: caller,
                            callerUserProfilePath: callerProfile,
                            copiedBaselineFiles: copiedBaselineFiles,
                            trackedCopyOp: trackedCopyOp,
                            onDestinationDelivered: deliveredPath =>
                            {
                                session.RecordDeliveredDropPath(deliveredPath);
                                TryAddWatchPath(newWatchPaths, seenWatchPaths, deliveredPath);
                            },
                            cancellationToken: cancellationToken).ConfigureAwait(false);
                    }

                    launchDescriptor = CreateFolderExplorerLaunchDescriptor(guestDropFolder);
                }
            }
            else
            {
                launchDescriptor = CreateDefaultExplorerLaunchDescriptor();
            }

            if (copiedBaselineFiles.Count > 0 && !session.IsTemplateMaintenance)
            {
                InvokeTelemetryCopiedInFilesBestEffort(
                    session.SandboxId,
                    session.Name,
                    session.OwnerSid,
                    copiedBaselineFiles);
            }

            if (!session.IsTemplateMaintenance)
            {
                TryAddWatchPath(newWatchPaths, seenWatchPaths, launchDescriptor.ExecutablePath, excludeExplorer: true);
                TryAddWatchPath(newWatchPaths, seenWatchPaths, launchDescriptor.FilePath);

                bool trackInteractiveShellChildren = session.TrackInteractiveShellChildren
                    || ShouldTrackInteractiveShellChildren(targetPaths, launchDescriptor);
                session.TrackInteractiveShellChildren = trackInteractiveShellChildren;
                if (newWatchPaths.Count > 0)
                {
                    session.RecordWatchLaunchPaths(newWatchPaths);
                }

                _ = await _guestControlClient.ConfigureTelemetryAsync(
                    session.RuntimeVmId,
                    telemetryEnabled: null,
                    trackInteractiveShellChildren: trackInteractiveShellChildren,
                    watchLaunchPaths: newWatchPaths.Count > 0 ? newWatchPaths : null,
                    cancellationToken: cancellationToken).ConfigureAwait(false);
            }

            session.LastLaunchCommand = launchDescriptor;

            (string? reusedLaunchPath, bool? reusedLaunchIsDirectory) = ResolvePrimaryLaunchTarget(
                resolvedTargets,
                targetPaths,
                session.LaunchTargetPath,
                session.LaunchTargetIsDirectory);
            if (reusedLaunchPath is not null)
            {
                session.TrySetLaunchTargetIfUnset(reusedLaunchPath, reusedLaunchIsDirectory == true);
            }

            if (session.LifecycleMode == LifecycleMode.Persistent && !session.IsTemplateMaintenance)
            {
                await _configStore.UpdateSandboxAsync(
                    session.SandboxId,
                    p => p with
                    {
                        LastUsedAtUtc = DateTimeOffset.UtcNow,
                        LaunchTargetPath = string.IsNullOrWhiteSpace(p.LaunchTargetPath)
                            ? reusedLaunchPath
                            : p.LaunchTargetPath,
                        LaunchTargetIsDirectory = string.IsNullOrWhiteSpace(p.LaunchTargetPath)
                            ? reusedLaunchIsDirectory
                            : p.LaunchTargetIsDirectory,
                    },
                    cancellationToken).ConfigureAwait(false);
            }

            _activityLog?.RecordDebug(
                ActivityCategory.Sandbox,
                $"Reused running sandbox {session.Name}",
                string.Create(CultureInfo.InvariantCulture, $"{targetPaths.Count} target(s)"),
                session.SandboxId,
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"vmId={session.ComputeSystemId}\nsandboxId={session.SandboxId}\ntemplateId={session.TemplateId}\nmode={session.LifecycleMode}\nnetwork={session.EffectiveNetwork.Mode}\ntargetCount={targetPaths.Count}\nplan9={session.HasPlan9Device}"),
                ownerSid: session.IsTemplateMaintenance ? null : session.OwnerSid);

            LogSessionReused(_logger, session.SandboxId, session.ComputeSystemId, targetPaths.Count);
            return session.ToRunningInfo(launchDescriptor);
        }
        finally
        {
            session.SessionLock.Release();
        }
    }

    private async Task WatchSessionLifecycleAsync(ActiveSandboxSession session)
    {
        CancellationToken watcherToken = session.WatcherCts.Token;
        using var vmExitCts = CancellationTokenSource.CreateLinkedTokenSource(watcherToken);
        Task<string?> vmExitTask = CreateVmExitMonitorTask(session, vmExitCts.Token);

        async Task ReleaseVmExitCallbackAsync()
        {
            await vmExitCts.CancelAsync().ConfigureAwait(false);
            try
            {
                _ = await vmExitTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected when releasing the HCS exit callback before initiating shutdown.
            }
            catch (HcsOperationException)
            {
                // VM may have already exited.
            }
        }

        try
        {
            if (session.IsTemplateMaintenance)
            {
                // Template maintenance runs a full desktop RDP session (not RAIL process tracking).
                // Stay alive until the maintenance VM actually exits so guest-initiated shutdown
                // automatically re-seals the template and replenishes warm standby.
                string? exitEventData = await vmExitTask.ConfigureAwait(false);
                session.CancelExecLifetime();
                if (!watcherToken.IsCancellationRequested)
                {
                    RecordExternalVmExit(session, exitEventData);
                    await CleanupExitedSessionAsync(session, watcherToken).ConfigureAwait(false);
                }

                return;
            }

            string? lastTelemetryPollErrorKey = null;
            long lastNetworkAuditTimestamp = Stopwatch.GetTimestamp();

            if (!watcherToken.IsCancellationRequested
                && session.SupportsTelemetryStream
                && _runTelemetryStreamAsync is not null
                && session.RuntimeVmId != Guid.Empty)
            {
                session.TelemetryStreamTask = Task.Run(
                    () => SuperviseTelemetryStreamAsync(session, watcherToken),
                    CancellationToken.None);
            }

            while (!watcherToken.IsCancellationRequested)
            {
                Task delayTask = Task.Delay(_processPollInterval, watcherToken);
                Task completed = await Task.WhenAny(vmExitTask, delayTask).ConfigureAwait(false);

                if (completed == vmExitTask)
                {
                    session.CancelExecLifetime();
                    if (!watcherToken.IsCancellationRequested)
                    {
                        string? exitEventData = await vmExitTask.ConfigureAwait(false);
                        RecordExternalVmExit(session, exitEventData);
                        await CleanupExitedSessionAsync(session, watcherToken).ConfigureAwait(false);
                    }

                    return;
                }

                if (watcherToken.IsCancellationRequested)
                {
                    return;
                }

                try
                {
                    GuestActiveProcessProbeResult probe = await _probeActiveProcessesAsync(session.RuntimeVmId, watcherToken)
                        .ConfigureAwait(false);

                    // Check #2 (periodic): Cross-check Host-observed network telemetry (VPN/WFP/HCN) against guest reports.
                    if (Stopwatch.GetElapsedTime(lastNetworkAuditTimestamp) >= s_networkAuditCheckInterval
                        || (session.AgentHealth != GuestAgentHealth.Healthy && session.HostNetworkObservedCount > 0))
                    {
                        lastNetworkAuditTimestamp = Stopwatch.GetTimestamp();
                        await EvaluateHostNetworkMismatchAuditAsync(session, watcherToken).ConfigureAwait(false);
                    }

                    if (probe.FailureKind == GuestProbeFailureKind.Sva1MacMismatch)
                    {
                        _ = session.IncrementConsecutiveProbeFailures();
                        _ = session.IncrementConsecutiveTamperProbes();
                        HandleTamperDetected(
                            session,
                            signalCode: "GuestAgentAuthTamper",
                            summary: "GuestAgent HvSocket SVA1 authentication mismatch detected",
                            detail: probe.Detail ?? "SVA1 MAC verification failed while VM remained active.",
                            score: 100);
                        continue;
                    }

                    GuestControlResponse? status = probe.Response;
                    bool validInstanceId = probe.FailureKind == GuestProbeFailureKind.None
                        && status is { Success: true }
                        && GuestControlClient.TryNormalizeAgentInstanceId(status.AgentInstanceId, out _);

                    if (probe.FailureKind != GuestProbeFailureKind.None || status is not { Success: true } || !validInstanceId)
                    {
                        int failures = session.IncrementConsecutiveProbeFailures();
                        int tamperProbes = session.IncrementConsecutiveTamperProbes();
                        if (failures >= _agentUnresponsiveFailureThreshold)
                        {
                            bool vmConfirmedRunning = await IsHcsVmConfirmedRunningAsync(session, watcherToken)
                                .ConfigureAwait(false);
                            if (vmConfirmedRunning)
                            {
                                HandleTamperDetected(
                                    session,
                                    signalCode: "GuestAgentKilledOrUnresponsive",
                                    summary: "GuestAgent unresponsive while VM remains running",
                                    detail: string.Create(
                                        CultureInfo.InvariantCulture,
                                        $"FailureKind={probe.FailureKind}, consecutiveFailures={failures}, tamperProbes={tamperProbes}, detail={probe.Detail ?? "(none)"}"),
                                    score: 95);
                            }
                            else if (session.AgentHealth == GuestAgentHealth.Healthy)
                            {
                                session.AgentHealth = GuestAgentHealth.Unresponsive;
                                LogGuestAgentUnresponsive(_logger, session.SandboxId, session.ComputeSystemId, failures);
                                _activityLog?.Record(
                                    ActivityCategory.Sandbox,
                                    ActivitySeverity.Warning,
                                    SandvisorLocalizer.Format("Activity.GuestAgentUnresponsive", session.Name),
                                    SandvisorLocalizer.Get("Activity.GuestAgentUnresponsiveDetail"),
                                    session.SandboxId,
                                    titleKey: "Activity.GuestAgentUnresponsive",
                                    titleArgs: [session.Name],
                                    detailKey: "Activity.GuestAgentUnresponsiveDetail",
                                    diagnosticTrace: string.Create(
                                        CultureInfo.InvariantCulture,
                                        $"vmId={session.ComputeSystemId}\nruntimeVmId={session.RuntimeVmId:D}\nsandboxId={session.SandboxId}\nconsecutiveProbeFailures={failures}\nthreshold={_agentUnresponsiveFailureThreshold}\nfailureKind={probe.FailureKind}"),
                                    ownerSid: session.IsTemplateMaintenance ? null : session.OwnerSid);
                            }
                        }

                        continue;
                    }

                    session.ConsecutiveProbeFailures = 0;
                    session.ConsecutiveTamperProbes = 0;

                    _ = GuestControlClient.TryNormalizeAgentInstanceId(status.AgentInstanceId, out string? incomingInstanceId);
                    bool agentRestarted = false;
                    bool restartThrottled = false;
                    if (incomingInstanceId is not null)
                    {
                        string? previousInstanceId = session.LastKnownAgentInstanceId;
                        if (string.IsNullOrWhiteSpace(previousInstanceId))
                        {
                            session.LastKnownAgentInstanceId = incomingInstanceId;
                        }
                        else if (!string.Equals(previousInstanceId, incomingInstanceId, StringComparison.Ordinal))
                        {
                            if (session.TryConsumeAgentRestartBudget(incomingInstanceId))
                            {
                                agentRestarted = true;
                                session.LastKnownAgentInstanceId = incomingInstanceId;
                            }
                            else
                            {
                                restartThrottled = true;
                            }
                        }
                    }

                    if (agentRestarted)
                    {
                        if (session.AgentHealth != GuestAgentHealth.Tampered)
                        {
                            session.AgentHealth = GuestAgentHealth.Healthy;
                        }

                        await ResyncRecoveredGuestAgentAsync(session, incomingInstanceId!, watcherToken)
                            .ConfigureAwait(false);
                    }
                    else if (restartThrottled)
                    {
                        LogGuestAgentRestartThrottled(_logger, session.SandboxId, session.ComputeSystemId, incomingInstanceId!);
                        HandleTamperDetected(
                            session,
                            signalCode: "GuestAgentKillLoop",
                            summary: "GuestAgent rapid restart kill-loop detected",
                            detail: string.Create(
                                CultureInfo.InvariantCulture,
                                $"AgentInstanceId churn exceeded restart rate budget (candidate={incomingInstanceId ?? "(none)"})."),
                            score: 95);
                    }
                    else if (session.AgentHealth == GuestAgentHealth.Unresponsive)
                    {
                        session.AgentHealth = GuestAgentHealth.Healthy;
                        LogGuestAgentRecovered(
                            _logger,
                            session.SandboxId,
                            session.ComputeSystemId,
                            restarted: false,
                            incomingInstanceId ?? string.Empty);
                        RecordGuestAgentRecoveredActivity(session, restarted: false, incomingInstanceId);
                    }

                    if (_pollTelemetryAsync is not null
                        && session.IsTelemetryEnabled
                        && !session.IsTelemetryStreamActive
                        && session.RuntimeVmId != Guid.Empty
                        && !watcherToken.IsCancellationRequested)
                    {
                        try
                        {
                            await _pollTelemetryAsync(session, watcherToken).ConfigureAwait(false);
                            lastTelemetryPollErrorKey = null;
                        }
                        catch (OperationCanceledException) when (watcherToken.IsCancellationRequested)
                        {
                            return;
                        }
                        catch (Exception ex) when (ex is not OutOfMemoryException)
                        {
                            // Telemetry polling is best-effort and never interrupts lifecycle monitoring.
                            string errorKey = $"{ex.GetType().Name}:{ex.Message}";
                            if (!string.Equals(lastTelemetryPollErrorKey, errorKey, StringComparison.Ordinal))
                            {
                                lastTelemetryPollErrorKey = errorKey;
                                LogTelemetryPollWarning(_logger, session.SandboxId, ex);
                            }
                        }
                    }

                    if (status.ActiveProcessCount.HasValue)
                    {
                        session.ActiveProcessCount = status.ActiveProcessCount.Value;
                        if (status.ActiveProcessCount.Value > 0)
                        {
                            session.HasLaunchedTargetProcess = true;
                        }
                    }

                    if (status.ActiveExecCount.HasValue)
                    {
                        session.ActiveExecCount = status.ActiveExecCount.Value;
                    }

                    if (status.ProcessTreeExited == true)
                    {
                        // Zero-trust rule: NEVER trust ProcessTreeExited == true when GuestAgent health
                        // is degraded/tampered or a forensic hold is active, so a hostile guest cannot
                        // self-trigger ephemeral VHDX and telemetry deletion.
                        if (session.AgentHealth != GuestAgentHealth.Healthy || session.IsForensicHoldActive)
                        {
                            LogUntrustedProcessTreeExitIgnored(
                                _logger,
                                session.SandboxId,
                                session.AgentHealth,
                                session.IsForensicHoldActive);
                            continue;
                        }

                        session.HasLaunchedTargetProcess = true;
                        LogProcessTreeExited(_logger, session.SandboxId, session.LifecycleMode);
                        string detailKey = session.LifecycleMode == LifecycleMode.Ephemeral
                            ? "Activity.SandboxAutoCleaning"
                            : "Activity.SandboxGracefulSave";
                        _activityLog?.Record(
                            ActivityCategory.Sandbox,
                            ActivitySeverity.Info,
                            SandvisorLocalizer.Format("Activity.SandboxAppsClosed", session.Name),
                            SandvisorLocalizer.Get(detailKey),
                            session.SandboxId,
                            titleKey: "Activity.SandboxAppsClosed",
                            titleArgs: [session.Name],
                            detailKey: detailKey,
                            diagnosticTrace: string.Create(
                                CultureInfo.InvariantCulture,
                                $"vmId={session.ComputeSystemId}\nsandboxId={session.SandboxId}\ntemplateId={session.TemplateId}\nmode={session.LifecycleMode}"),
                            ownerSid: session.IsTemplateMaintenance ? null : session.OwnerSid);

                        // Unregister HCS exit callback #1 BEFORE StopSandboxBestEffortAsync initiates graceful shutdown
                        // (which registers callback #2), preventing ClearComputeSystemCallback from clobbering callback #2.
                        await ReleaseVmExitCallbackAsync().ConfigureAwait(false);

                        await StopSandboxBestEffortAsync(
                            session.SandboxId,
                            calledFromWatcher: true,
                            cancellationToken: watcherToken).ConfigureAwait(false);
                        return;
                    }
                }
                catch (OperationCanceledException) when (watcherToken.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    LogWatcherIterationWarning(_logger, session.SandboxId, session.ComputeSystemId, ex);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Expected when sandbox is explicitly stopped, restarted, or saved.
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogWatcherError(_logger, session.SandboxId, ex);
        }
        finally
        {
            if (!vmExitTask.IsCompleted)
            {
                await ReleaseVmExitCallbackAsync().ConfigureAwait(false);
            }
        }
    }

    private Task<string?> CreateVmExitMonitorTask(ActiveSandboxSession session, CancellationToken exitToken)
    {
        if (_waitForVmExitAsync is not null)
        {
            return _waitForVmExitAsync(session, exitToken);
        }

        if (session.SystemHandle.IsInvalid || session.SystemHandle.IsClosed)
        {
            return WaitUntilCanceledAsync(exitToken);
        }

        return _hcsComputeManager.WaitForExitAsync(
            session.SystemHandle,
            computeSystemId: null,
            cancellationToken: exitToken);
    }

    private static async Task<string?> WaitUntilCanceledAsync(CancellationToken cancellationToken)
    {
        await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
        return null;
    }

    private void RecordSandboxStoppedActivity(ActiveSandboxSession session)
    {
        if (_activityLog is null)
        {
            return;
        }

        string titleKey = session.IsTemplateMaintenance
            ? "Activity.MaintenanceStopped"
            : "Activity.SandboxStopped";
        string detailKey = session.LifecycleMode == LifecycleMode.Ephemeral
            ? "Activity.SandboxStoppedEphemeral"
            : "Activity.SandboxStoppedPersistent";

        _activityLog.Record(
            session.IsTemplateMaintenance ? ActivityCategory.Template : ActivityCategory.Sandbox,
            ActivitySeverity.Info,
            SandvisorLocalizer.Format(titleKey, session.Name),
            SandvisorLocalizer.Get(detailKey),
            session.SandboxId,
            titleKey: titleKey,
            titleArgs: [session.Name],
            detailKey: detailKey,
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"vmId={session.ComputeSystemId}\nsandboxId={session.SandboxId}\ntemplateId={session.TemplateId}\nmode={(session.IsTemplateMaintenance ? "Maintenance" : session.LifecycleMode.ToString())}\nnetwork={session.EffectiveNetwork.Mode}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(session.VhdxPath)}"),
            ownerSid: session.IsTemplateMaintenance ? null : session.OwnerSid);
    }

    private static bool TryFindMatchingDynamicFolderMount(
        ActiveSandboxSession session,
        string hostPath,
        bool isReadOnly,
        out ActivePlan9Mount? matchedMount)
    {
        string normalizedTarget = Path.TrimEndingDirectorySeparator(Path.GetFullPath(hostPath));
        IReadOnlyList<ActivePlan9Mount> existingMounts = session.GetExtraPlan9MountsSnapshot();
        for (int i = 0; i < existingMounts.Count; i++)
        {
            ActivePlan9Mount candidate = existingMounts[i];
            if (candidate.ReadOnly != isReadOnly)
            {
                continue;
            }

            string candidateRawPath = candidate.ConfiguredHostPath ?? candidate.HostPath;
            if (string.IsNullOrWhiteSpace(candidateRawPath))
            {
                continue;
            }

            string normalizedCandidate;
            try
            {
                normalizedCandidate = Path.TrimEndingDirectorySeparator(Path.GetFullPath(candidateRawPath));
            }
            catch (ArgumentException)
            {
                continue;
            }

            if (string.Equals(normalizedCandidate, normalizedTarget, StringComparison.OrdinalIgnoreCase))
            {
                matchedMount = candidate;
                return true;
            }
        }

        matchedMount = null;
        return false;
    }

    internal async Task CleanupExitedSessionAsync(
        ActiveSandboxSession session,
        CancellationToken watcherToken)
    {
        using IDisposable sandboxLock = await AcquireSandboxLockAsync(session.SandboxId, watcherToken)
            .ConfigureAwait(false);
        {
            bool removed = false;
            await session.SessionLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            try
            {
                if (!_runningSessions.TryRemove(session.SandboxId, out _))
                {
                    return;
                }

                removed = true;
                session.State = SandboxInstanceState.Draining;
                session.CancelExecLifetime();
                await StopWatcherBestEffortAsync(session, calledFromWatcher: true).ConfigureAwait(false);
                await DisposeVirtualPlan9ServerBestEffortAsync(session).ConfigureAwait(false);
                await DisposeVpnTunnelBridgeBestEffortAsync(session).ConfigureAwait(false);
                await DisposeRdpTunnelBestEffortAsync(session).ConfigureAwait(false);

                try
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
                    catch (HcsOperationException)
                    {
                        // VM already exited.
                    }
                }
                finally
                {
                    ReleaseVmAdmission(session.SandboxId);
                    _guestControlClient.UnregisterVmSessionKey(session.RuntimeVmId);
                    session.SystemHandle.Dispose();

                    if (!string.IsNullOrWhiteSpace(session.GpuDriverDiffVhdxPath))
                    {
                        HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, session.GpuDriverDiffVhdxPath, _logger);
                    }

                    if (session.NetworkEndpoint is not null)
                    {
                        await DeleteEndpointBestEffortAsync(session.NetworkEndpoint.EndpointId).ConfigureAwait(false);
                    }
                }

                bool shouldReconcileWarmStandby = false;
                if (session.LifecycleMode == LifecycleMode.Ephemeral)
                {
                    if (session.IsForensicHoldActive)
                    {
                        await CompleteForensicHoldTeardownBestEffortAsync(
                            session,
                            preserveEphemeralArtifacts: true,
                            existingHoldDir: null,
                            emergencyVmrsPath: null).ConfigureAwait(false);
                    }
                    else
                    {
                        HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, session.VhdxPath);
                        HostEnvironmentService.TryDeleteFileBestEffort(session.VmgsPath);
                        InvokeTelemetryCleanupBestEffort(session.SandboxId);
                    }
                }
                else if (session.IsTemplateMaintenance)
                {
                    bool blockedBySoftwareJob = !string.IsNullOrWhiteSpace(session.MaintenanceTemplateId)
                        && _hasActiveSoftwareJobForTemplate?.Invoke(session.MaintenanceTemplateId) == true;
                    if (!blockedBySoftwareJob)
                    {
                        await SealMaintenanceTemplateBestEffortAsync(session).ConfigureAwait(false);
                        shouldReconcileWarmStandby = HostEnvironmentService.IsRunningElevated();
                    }
                }
                else
                {
                    if (session.IsForensicHoldActive)
                    {
                        await CompleteForensicHoldTeardownBestEffortAsync(
                            session,
                            preserveEphemeralArtifacts: false,
                            existingHoldDir: null,
                            emergencyVmrsPath: null).ConfigureAwait(false);
                    }
                    else
                    {
                        InvokeTelemetrySandboxStoppedBestEffort(session.SandboxId);
                    }

                    await TryTouchSandboxLastUsedAsync(session.SandboxId).ConfigureAwait(false);
                }

                if (!shouldReconcileWarmStandby
                    && HostEnvironmentService.IsRunningElevated()
                    && _warmStandbyPool.NeedsRecovery())
                {
                    shouldReconcileWarmStandby = true;
                }

                session.State = SandboxInstanceState.Stopped;
                _onBackgroundDiskMutation?.Invoke();
                LogSandboxStopped(_logger, session.SandboxId, session.LifecycleMode);
                RecordSandboxStoppedActivity(session);

                if (shouldReconcileWarmStandby)
                {
                    _ = Task.Run(
                        async () =>
                        {
                            try
                            {
                                await _warmStandbyPool.ReconcileAsync(CancellationToken.None).ConfigureAwait(false);
                            }
                            catch (Exception ex) when (ex is not OutOfMemoryException)
                            {
                                LogMaintenanceReconcileWarning(_logger, session.SandboxId, ex);
                            }
                        },
                        CancellationToken.None);
                }
            }
            finally
            {
                session.SessionLock.Release();
                if (removed)
                {
                    session.CancelExecLifetime();
                    session.WatcherCts.Dispose();
                    session.SessionLock.Dispose();
                }
            }
        }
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
            peer = PipeSecurityHelper.InspectProcessIdentity(peerPid);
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

            return TryExtractDevBuildRepoRoot(serviceDir, "Sandvisor.Service", out string serviceRepoRoot)
                && TryExtractDevBuildRepoRoot(peerDir, "Sandvisor.App", out string peerRepoRoot)
                && string.Equals(serviceRepoRoot, peerRepoRoot, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    private static bool TryExtractDevBuildRepoRoot(
        string binaryDirectory,
        string projectName,
        out string repoRoot)
    {
        repoRoot = string.Empty;
        string marker = $@"\src\{projectName}\bin\";
        int index = binaryDirectory.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (index <= 0)
        {
            return false;
        }

        repoRoot = binaryDirectory[..index];
        return true;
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
            try
            {
                await _hcsComputeManager
                    .TerminateVmAsync(systemHandle, computeSystemId, CancellationToken.None)
                    .ConfigureAwait(false);
            }
            catch (HcsOperationException)
            {
                // VM already terminated.
            }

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
            catch (HcsOperationException ex) when (ex.HResult is ComputeCore.HcsErrorSystemAlreadyStopped or ComputeCore.HcsErrorTerminated)
            {
                return;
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

        try
        {
            await _hcsComputeManager
                .TerminateVmAsync(systemHandle, computeSystemId, CancellationToken.None)
                .ConfigureAwait(false);
        }
        catch (HcsOperationException)
        {
            // VM already terminated.
        }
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

    private static bool HasConflictingNetworkOverrideForRunningSession(
        ActiveSandboxSession runningSession,
        LaunchSandboxRequest launchRequest,
        SandvisorGlobalSettings settings,
        out string? errorMessage)
    {
        errorMessage = null;
        if (!launchRequest.NetworkOverride.HasValue && launchRequest.CustomNetworkProfile is null)
        {
            return false;
        }

        if (launchRequest.CustomNetworkProfile is null
            && launchRequest.NetworkOverride == runningSession.EffectiveNetwork.Mode)
        {
            return false;
        }

        NetworkProfileConfig requestedNetwork = ResolveExistingSandboxNetworkOverride(
            runningSession.EffectiveNetwork,
            launchRequest,
            settings);
        if (SandboxStorageCoordinator.AreNetworkConfigsEqual(runningSession.EffectiveNetwork, requestedNetwork))
        {
            return false;
        }

        errorMessage = string.Create(
            CultureInfo.InvariantCulture,
            $"Sandbox '{runningSession.Name}' is already running with network mode '{runningSession.EffectiveNetwork.Mode}' and cannot apply conflicting network override '{requestedNetwork.Mode}' during launch. Use 'network set' for compatible live network changes or stop the sandbox first.");
        return true;
    }

    private static NetworkProfileConfig ResolveExistingSandboxNetworkOverride(
        NetworkProfileConfig baseNetwork,
        LaunchSandboxRequest launchRequest,
        SandvisorGlobalSettings settings)
    {
        if (launchRequest.CustomNetworkProfile is not null)
        {
            NetworkProfileConfig custom = launchRequest.CustomNetworkProfile;
            return custom with
            {
                ExternalAdapterName = string.IsNullOrWhiteSpace(custom.ExternalAdapterName)
                    ? baseNetwork.ExternalAdapterName
                    : custom.ExternalAdapterName,
                WhitelistRules = custom.WhitelistRules ?? baseNetwork.WhitelistRules,
                PortMappings = custom.PortMappings ?? baseNetwork.PortMappings,
                VpnAdapterId = string.IsNullOrWhiteSpace(custom.VpnAdapterId)
                    ? baseNetwork.VpnAdapterId
                    : custom.VpnAdapterId,
                VpnAdapterName = string.IsNullOrWhiteSpace(custom.VpnAdapterName)
                    ? baseNetwork.VpnAdapterName
                    : custom.VpnAdapterName,
            };
        }

        if (launchRequest.NetworkOverride.HasValue)
        {
            return ApplyNetworkModeOverride(baseNetwork, launchRequest.NetworkOverride.Value, settings);
        }

        return baseNetwork;
    }

    private async Task<SandboxProfile> CreateAutoPersistentSandboxAsync(
        string sandboxId,
        SandvisorStateDocument state,
        SoftwareTemplateRecord template,
        IReadOnlyList<string> targetPaths,
        IReadOnlyList<ResolvedTargetItem>? resolvedTargets,
        NetworkIsolationMode? networkOverride,
        NetworkProfileConfig? customNetworkProfile,
        ClipboardMode effectiveClipboard,
        bool effectiveBehaviorMonitoring,
        bool effectiveApiHooking,
        GpuSettings effectiveGpuSettings,
        string ownerSid,
        CancellationToken cancellationToken)
    {
        string activeVhdxPath = Path.Combine(_configStore.SandboxesDirectory, sandboxId, "active.vhdx");
        _vhdxManager.CreateDifferencingVhdx(activeVhdxPath, template.VhdxPath);

        (string? launchTargetPath, bool? launchTargetIsDirectory) = ResolvePrimaryLaunchTarget(
            resolvedTargets,
            targetPaths,
            null,
            null);
        SandvisorGlobalSettings ownerSettings = state.GetEffectiveSettingsForUser(ownerSid);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var profile = new SandboxProfile(
            Id: sandboxId,
            Name: DeriveDisplayName(targetPaths, template.Name),
            TemplateId: template.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: activeVhdxPath,
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(
                ProcessorCount: Math.Clamp(ownerSettings.DefaultProcessorCount, 1, Environment.ProcessorCount),
                MemoryLimitMb: Math.Clamp(ownerSettings.DefaultMemoryLimitMb, 1024, 65536),
                AllowMemoryOvercommit: true,
                EnableColdDiscardHint: true),
            Gpu: effectiveGpuSettings,
            Network: customNetworkProfile ?? ResolveDefaultNetworkConfig(networkOverride, ownerSettings),
            Redirection: new DeviceRedirectionSettings(Clipboard: effectiveClipboard),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: ownerSettings.DefaultBorderAccentHex,
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now,
            EnableBehaviorMonitoring: effectiveBehaviorMonitoring,
            OwnerSid: ownerSid,
            LaunchTargetPath: launchTargetPath,
            LaunchTargetIsDirectory: launchTargetIsDirectory,
            EnableApiHooking: effectiveApiHooking);

        return await _configStore.UpsertSandboxAsync(profile, cancellationToken).ConfigureAwait(false);
    }

    private static (string? Path, bool? IsDirectory) ResolvePrimaryLaunchTarget(
        IReadOnlyList<ResolvedTargetItem>? resolvedTargets,
        IReadOnlyList<string> targetPaths,
        string? existingPath,
        bool? existingIsDirectory)
    {
        if (!string.IsNullOrWhiteSpace(existingPath))
        {
            return (existingPath.Trim(), existingIsDirectory);
        }

        if (resolvedTargets is { Count: > 0 } && !string.IsNullOrWhiteSpace(resolvedTargets[0].HostPath))
        {
            return (resolvedTargets[0].HostPath.Trim(), resolvedTargets[0].IsDirectory);
        }

        if (targetPaths.Count > 0 && !string.IsNullOrWhiteSpace(targetPaths[0]))
        {
            string candidate = targetPaths[0].Trim();
            return (candidate, Directory.Exists(candidate));
        }

        return (null, null);
    }

    internal static GuestLaunchDescriptor PlanDeliveryAndLaunch(
        SandboxProfile profile,
        IReadOnlyList<string> targetPaths,
        string? arguments,
        string guestDropFolder,
        bool fromStandby,
        bool restoringSavedState,
        List<PlannedShareMount> plannedMounts,
        List<PlannedSingleCopyFile> plannedCopies,
        CallerIdentityInfo? caller = null)
    {
        return PlanDeliveryAndLaunch(
            profile,
            targetPaths,
            arguments,
            guestDropFolder,
            fromStandby,
            restoringSavedState,
            plannedMounts,
            plannedCopies,
            plannedDirectoryCopies: null,
            plannedVirtualMounts: null,
            resolvedTargets: null,
            caller: caller);
    }

    internal static GuestLaunchDescriptor PlanDeliveryAndLaunch(
        SandboxProfile profile,
        IReadOnlyList<string> targetPaths,
        string? arguments,
        string guestDropFolder,
        bool fromStandby,
        bool restoringSavedState,
        List<PlannedShareMount> plannedMounts,
        List<PlannedSingleCopyFile> plannedCopies,
        List<PlannedDirectoryCopy>? plannedDirectoryCopies,
        List<PlannedVirtualFileMount>? plannedVirtualMounts,
        IReadOnlyList<ResolvedTargetItem>? resolvedTargets = null,
        CallerIdentityInfo? caller = null)
    {
        _ = fromStandby;
        string effectiveDropFolder = string.IsNullOrWhiteSpace(guestDropFolder)
            ? ResolveGuestDropFolder(defaultDropLocation: null)
            : guestDropFolder.Trim();

        bool DirectoryExistsForCaller(string path) =>
            caller is not null
                ? PipeSecurityHelper.RunAsCaller(caller, () => Directory.Exists(path))
                : Directory.Exists(path);

        bool FileExistsForCaller(string path) =>
            caller is not null
                ? PipeSecurityHelper.RunAsCaller(caller, () => File.Exists(path))
                : File.Exists(path);

        if (profile.SharedFolders is { Count: > 0 })
        {
            for (int i = 0; i < profile.SharedFolders.Count; i++)
            {
                SharedFolderRule rule = profile.SharedFolders[i];
                if (string.IsNullOrWhiteSpace(rule.HostPath))
                {
                    continue;
                }

                if (rule.UseSingleCopy)
                {
                    if (plannedDirectoryCopies is not null && DirectoryExistsForCaller(rule.HostPath))
                    {
                        bool hasExplicitGuestPath = !string.IsNullOrWhiteSpace(rule.GuestMountPath);
                        string destRoot = hasExplicitGuestPath
                            ? rule.GuestMountPath!.Trim()
                            : Path.Combine(effectiveDropFolder, Path.GetFileName(Path.TrimEndingDirectorySeparator(rule.HostPath)));
                        plannedDirectoryCopies.Add(new PlannedDirectoryCopy(rule.HostPath, destRoot, hasExplicitGuestPath));
                    }
                    else
                    {
                        CollectSingleCopyFiles(rule, effectiveDropFolder, plannedCopies, caller);
                    }
                }
                else if (rule.IsFile)
                {
                    if (plannedVirtualMounts is not null && FileExistsForCaller(rule.HostPath))
                    {
                        string shareId = string.IsNullOrWhiteSpace(rule.Id) ? $"vprof-{Guid.NewGuid().ToString("N")[..8]}" : rule.Id;
                        string accessName = $"vprof-{Guid.NewGuid().ToString("N")[..8]}";
                        string fileName = Path.GetFileName(rule.HostPath);
                        string mountPoint = ResolveVirtualFileProfileMountPoint(rule, accessName);
                        plannedVirtualMounts.Add(new PlannedVirtualFileMount(
                            ShareId: shareId,
                            ShareAccessName: accessName,
                            VirtualFileName: fileName,
                            HostFilePath: rule.HostPath,
                            GuestMountPoint: mountPoint,
                            IsProfileRule: true,
                            ConfiguredHostPath: rule.HostPath));
                    }
                }
                else if (DirectoryExistsForCaller(rule.HostPath))
                {
                    HcsPlan9Share share = HcsComputeManager.CreatePlan9Share(rule, SandvisorConstants.Plan9Port);
                    string mountPoint = ResolveGuestMountPoint(rule, share);

                    plannedMounts.Add(new PlannedShareMount(
                        RuleId: rule.Id,
                        Share: share,
                        GuestMountPoint: mountPoint,
                        ReadOnly: rule.ReadOnly,
                        AddAtRuntime: true,
                        IsExtraShare: false,
                        ConfiguredHostPath: rule.HostPath));
                }
            }
        }

        IReadOnlyList<ResolvedTargetItem> effectiveTargets;
        if (resolvedTargets is not null)
        {
            effectiveTargets = resolvedTargets;
        }
        else if (targetPaths.Count == 0)
        {
            effectiveTargets = [];
        }
        else
        {
            var synthesized = new List<ResolvedTargetItem>(targetPaths.Count);
            for (int i = 0; i < targetPaths.Count; i++)
            {
                bool isDir = DirectoryExistsForCaller(targetPaths[i]);
                synthesized.Add(new ResolvedTargetItem(
                    targetPaths[i],
                    isDir,
                    HostPathMappingPolicy.ResolveEffectiveMode(FileDeliveryMode.Auto, isFile: !isDir)));
            }

            effectiveTargets = synthesized;
        }

        if (effectiveTargets.Count == 0)
        {
            // Always populate a visible interactive window launch command (Explorer) when TargetPath is null.
            return CreateDefaultExplorerLaunchDescriptor();
        }

        HashSet<string> usedEntryNames = CreateSeededDropEntryNames(
            plannedMounts,
            plannedCopies,
            effectiveDropFolder,
            plannedDirectoryCopies,
            plannedVirtualMounts);

        if (effectiveTargets.Count == 1)
        {
            ResolvedTargetItem item = effectiveTargets[0];

            if (!item.IsDirectory && item.EffectiveMode == FileDeliveryMode.Copy)
            {
                string uniqueFileName = AllocateUniqueDropEntryName(
                    item.HostPath,
                    isDirectory: false,
                    usedEntryNames);
                string guestDestination = Path.Combine(effectiveDropFolder, uniqueFileName);
                plannedCopies.Add(new PlannedSingleCopyFile(item.HostPath, guestDestination));
                return BuildGuestLaunchDescriptor(
                    item.HostPath,
                    isDirectory: false,
                    effectiveDropFolder,
                    arguments,
                    guestFileNameOverride: uniqueFileName);
            }

            if (!item.IsDirectory && item.EffectiveMode == FileDeliveryMode.MapReadOnly)
            {
                string shortId = Guid.NewGuid().ToString("N")[..8];
                string shareId = $"vmap-{shortId}";
                string shareAccessName = $"vfile-{shortId}";
                string fileName = Path.GetFileName(item.HostPath);
                string guestMountPoint = $@"{SandvisorConstants.DefaultGuestSharesRoot}\Mapped\{shortId}";

                plannedVirtualMounts?.Add(new PlannedVirtualFileMount(
                    ShareId: shareId,
                    ShareAccessName: shareAccessName,
                    VirtualFileName: fileName,
                    HostFilePath: item.HostPath,
                    GuestMountPoint: guestMountPoint,
                    IsProfileRule: false,
                    ConfiguredHostPath: item.HostPath));

                return BuildGuestLaunchDescriptor(
                    item.HostPath,
                    isDirectory: false,
                    guestMountPoint,
                    arguments,
                    guestFileNameOverride: fileName);
            }

            if (item.IsDirectory && item.EffectiveMode == FileDeliveryMode.Copy)
            {
                string uniqueFolderName = AllocateUniqueDropEntryName(
                    item.HostPath,
                    isDirectory: true,
                    usedEntryNames);
                string guestDestRoot = Path.Combine(effectiveDropFolder, uniqueFolderName);
                plannedDirectoryCopies?.Add(new PlannedDirectoryCopy(item.HostPath, guestDestRoot));
                return CreateFolderExplorerLaunchDescriptor(guestDestRoot);
            }

            if (restoringSavedState)
            {
                throw new InvalidOperationException(
                    SandvisorLocalizer.Get("ServiceErr.SandboxCannotRestoreDirectory"));
            }

            bool isReadOnly = item.EffectiveMode == FileDeliveryMode.MapReadOnly;
            string uniqueMappedFolder = AllocateUniqueDropEntryName(
                item.HostPath,
                isDirectory: true,
                usedEntryNames);
            string guestMountPointDir = Path.Combine(effectiveDropFolder, uniqueMappedFolder);
            HcsPlan9ShareFlags incomingFlags = isReadOnly
                ? HcsPlan9ShareFlags.ReadOnly | HcsPlan9ShareFlags.AllowSubPaths
                : HcsPlan9ShareFlags.AllowSubPaths;

            var incomingShare = new HcsPlan9Share(
                Name: "incoming",
                AccessName: "Incoming",
                Path: item.HostPath,
                Port: SandvisorConstants.Plan9Port,
                Flags: (int)incomingFlags);

            plannedMounts.Add(new PlannedShareMount(
                RuleId: null,
                Share: incomingShare,
                GuestMountPoint: guestMountPointDir,
                ReadOnly: isReadOnly,
                AddAtRuntime: true,
                IsExtraShare: true,
                ConfiguredHostPath: item.HostPath));

            return BuildGuestLaunchDescriptor(item.HostPath, isDirectory: true, guestMountPointDir, arguments);
        }

        int batchShareIndex = 0;
        string? aggregatedMountPoint = null;
        HashSet<string>? usedVirtualMappedNames = null;

        for (int i = 0; i < effectiveTargets.Count; i++)
        {
            ResolvedTargetItem item = effectiveTargets[i];

            if (item.IsDirectory && item.EffectiveMode is FileDeliveryMode.MapReadOnly or FileDeliveryMode.MapReadWrite)
            {
                if (restoringSavedState)
                {
                    throw new InvalidOperationException(
                        SandvisorLocalizer.Get("ServiceErr.SandboxCannotRestoreDirectory"));
                }

                bool isReadOnly = item.EffectiveMode == FileDeliveryMode.MapReadOnly;
                string uniqueFolderName = AllocateUniqueDropEntryName(
                    item.HostPath,
                    isDirectory: true,
                    usedEntryNames);
                string guestMountPoint = Path.Combine(effectiveDropFolder, uniqueFolderName);
                batchShareIndex++;
                HcsPlan9ShareFlags shareFlags = isReadOnly
                    ? HcsPlan9ShareFlags.ReadOnly | HcsPlan9ShareFlags.AllowSubPaths
                    : HcsPlan9ShareFlags.AllowSubPaths;

                var batchShare = new HcsPlan9Share(
                    Name: string.Create(CultureInfo.InvariantCulture, $"drop-{batchShareIndex}"),
                    AccessName: string.Create(CultureInfo.InvariantCulture, $"DropDir{batchShareIndex}"),
                    Path: item.HostPath,
                    Port: SandvisorConstants.Plan9Port,
                    Flags: (int)shareFlags);

                plannedMounts.Add(new PlannedShareMount(
                    RuleId: null,
                    Share: batchShare,
                    GuestMountPoint: guestMountPoint,
                    ReadOnly: isReadOnly,
                    AddAtRuntime: true,
                    IsExtraShare: true,
                    ConfiguredHostPath: item.HostPath));
            }
            else if (item.IsDirectory && item.EffectiveMode == FileDeliveryMode.Copy)
            {
                string uniqueFolderName = AllocateUniqueDropEntryName(
                    item.HostPath,
                    isDirectory: true,
                    usedEntryNames);
                string guestDestRoot = Path.Combine(effectiveDropFolder, uniqueFolderName);
                plannedDirectoryCopies?.Add(new PlannedDirectoryCopy(item.HostPath, guestDestRoot));
            }
            else if (!item.IsDirectory && item.EffectiveMode == FileDeliveryMode.MapReadOnly)
            {
                if (aggregatedMountPoint is null)
                {
                    string uniqueAggFolder = AllocateUniqueDropEntryName(
                        AggregatedMappedFilesFolderName,
                        isDirectory: true,
                        usedEntryNames);
                    aggregatedMountPoint = Path.Combine(effectiveDropFolder, uniqueAggFolder);
                    usedVirtualMappedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                }

                string uniqueVirtualFile = AllocateUniqueDropEntryName(
                    item.HostPath,
                    isDirectory: false,
                    usedVirtualMappedNames!);
                string shareId = $"vmap-{Guid.NewGuid().ToString("N")[..8]}";
                plannedVirtualMounts?.Add(new PlannedVirtualFileMount(
                    ShareId: shareId,
                    ShareAccessName: AggregatedMappedFilesShareAccessName,
                    VirtualFileName: uniqueVirtualFile,
                    HostFilePath: item.HostPath,
                    GuestMountPoint: aggregatedMountPoint,
                    IsProfileRule: false,
                    ConfiguredHostPath: item.HostPath));
            }
            else
            {
                string uniqueFileName = AllocateUniqueDropEntryName(
                    item.HostPath,
                    isDirectory: false,
                    usedEntryNames);
                string guestDestination = Path.Combine(effectiveDropFolder, uniqueFileName);
                plannedCopies.Add(new PlannedSingleCopyFile(item.HostPath, guestDestination));
            }
        }

        return CreateFolderExplorerLaunchDescriptor(effectiveDropFolder);
    }

    internal static string ResolveVirtualFileProfileMountPoint(SharedFolderRule rule, string fallbackAccessName)
    {
        if (!string.IsNullOrWhiteSpace(rule.GuestMountPath))
        {
            return rule.GuestMountPath.Trim();
        }

        return $@"{SandvisorConstants.DefaultGuestSharesRoot}\{fallbackAccessName}";
    }

    private static string SanitizeShortId(string raw)
    {
        var sb = new StringBuilder(Math.Min(16, raw.Length));
        for (int i = 0; i < raw.Length && sb.Length < 12; i++)
        {
            if (char.IsAsciiLetterOrDigit(raw[i]))
            {
                sb.Append(char.ToLowerInvariant(raw[i]));
            }
        }

        return sb.Length > 0 ? sb.ToString() : Guid.NewGuid().ToString("N")[..8];
    }

    internal static string? EvaluateVpnAvailabilityWarning(
        NetworkProfileConfig? network,
        Func<string?, string?, ResolvedHostVpnAdapter?>? adapterResolver = null)
    {
        return EvaluateVpnAvailabilityWarningDetails(network, adapterResolver)?.Message;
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

    internal string? EvaluateAndLogVpnAvailabilityWarning(
        string sandboxId,
        string sandboxName,
        NetworkProfileConfig? network,
        ActivityLogStore? activityLogOverride = null,
        string? ownerSid = null)
    {
        if (network is null
            || EvaluateVpnAvailabilityWarningDetails(network, _vpnAdapterResolver) is not VpnAvailabilityWarningResult warning)
        {
            return null;
        }

        string displaySandboxName = string.IsNullOrWhiteSpace(sandboxName) ? sandboxId : sandboxName.Trim();
        LogVpnAvailabilityWarning(_logger, sandboxId, displaySandboxName, warning.Message);

        ActivityLogStore? activityLog = activityLogOverride ?? _activityLog;
        activityLog?.Record(
            ActivityCategory.Network,
            ActivitySeverity.Warning,
            warning.Message,
            displaySandboxName,
            sandboxId,
            titleKey: warning.ResourceKey,
            titleArgs: warning.ResourceArgs,
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"sandboxId={sandboxId}\nnetwork={network.Mode}\nvpnAdapterId={network.VpnAdapterId ?? "(none)"}\nvpnAdapterName={network.VpnAdapterName ?? "(none)"}"),
            ownerSid: ownerSid);

        return warning.Message;
    }

    private static VpnAvailabilityWarningResult? EvaluateVpnAvailabilityWarningDetails(
        NetworkProfileConfig? network,
        Func<string?, string?, ResolvedHostVpnAdapter?>? adapterResolver)
    {
        if (network is null || network.Mode != NetworkIsolationMode.VpnTunnel)
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(network.VpnAdapterId)
            && string.IsNullOrWhiteSpace(network.VpnAdapterName))
        {
            return new VpnAvailabilityWarningResult(
                Message: SandvisorLocalizer.Get(VpnNotConfiguredWarningKey),
                ResourceKey: VpnNotConfiguredWarningKey,
                ResourceArgs: null);
        }

        Func<string?, string?, ResolvedHostVpnAdapter?> resolver =
            adapterResolver ?? HostVpnAdapterDiscovery.ResolveAdapterBinding;
        ResolvedHostVpnAdapter? resolved = resolver(network.VpnAdapterId, network.VpnAdapterName);
        if (resolved is { IsUp: true })
        {
            return null;
        }

        string? resolvedName = resolved?.Name;
        string displayName = !string.IsNullOrWhiteSpace(network.VpnAdapterName)
            ? network.VpnAdapterName.Trim()
            : !string.IsNullOrWhiteSpace(resolvedName)
                ? resolvedName.Trim()
                : network.VpnAdapterId!.Trim();

        return new VpnAvailabilityWarningResult(
            Message: SandvisorLocalizer.Format(VpnUnavailableWarningKey, displayName),
            ResourceKey: VpnUnavailableWarningKey,
            ResourceArgs: [displayName]);
    }

    internal static NetworkProfileConfig ResolveTemplateMaintenanceNetwork(SandvisorGlobalSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        return settings.TemplateNetworkMode is NetworkIsolationMode.StandardNat or NetworkIsolationMode.Transparent or NetworkIsolationMode.VpnTunnel
            && settings.TemplateCustomNetworkProfile is not null
            && settings.TemplateCustomNetworkProfile.Mode == settings.TemplateNetworkMode
            ? settings.TemplateCustomNetworkProfile
            : new NetworkProfileConfig(settings.TemplateNetworkMode);
    }

    private static NetworkProfileConfig ResolveEffectiveLaunchNetworkConfig(
        LaunchSandboxRequest launchRequest,
        SandvisorGlobalSettings settings)
    {
        if (launchRequest.CustomNetworkProfile is not null)
        {
            return launchRequest.CustomNetworkProfile;
        }

        return ResolveDefaultNetworkConfig(launchRequest.NetworkOverride, settings);
    }

    private static NetworkProfileConfig ResolveDefaultNetworkConfig(
        NetworkIsolationMode? modeOverride,
        SandvisorGlobalSettings settings)
    {
        NetworkIsolationMode mode = modeOverride ?? settings.DefaultNetworkMode;
        if (settings.DefaultCustomNetworkProfile is not null && settings.DefaultCustomNetworkProfile.Mode == mode)
        {
            return settings.DefaultCustomNetworkProfile;
        }

        return new NetworkProfileConfig(mode);
    }

    private static NetworkProfileConfig ApplyNetworkModeOverride(
        NetworkProfileConfig existing,
        NetworkIsolationMode modeOverride,
        SandvisorGlobalSettings settings)
    {
        NetworkProfileConfig updated = existing with { Mode = modeOverride };
        if (modeOverride == NetworkIsolationMode.VpnTunnel
            && string.IsNullOrWhiteSpace(updated.VpnAdapterId)
            && string.IsNullOrWhiteSpace(updated.VpnAdapterName)
            && settings.DefaultCustomNetworkProfile?.Mode == NetworkIsolationMode.VpnTunnel)
        {
            updated = updated with
            {
                VpnAdapterId = settings.DefaultCustomNetworkProfile.VpnAdapterId,
                VpnAdapterName = settings.DefaultCustomNetworkProfile.VpnAdapterName,
            };
        }

        return updated;
    }

    private static async Task DisposeVpnTunnelBridgeBestEffortAsync(ActiveSandboxSession session)
    {
        HostVpnTunnelBridge? bridge = session.VpnTunnelBridge;
        session.VpnTunnelBridge = null;
        if (bridge is not null)
        {
            try
            {
                await bridge.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // Best-effort cleanup so VM termination and endpoint teardown always run.
            }
        }
    }

    private async Task TryDisableGuestVpnTunnelBestEffortAsync(Guid runtimeVmId)
    {
        if (runtimeVmId == Guid.Empty)
        {
            return;
        }

        try
        {
            _ = await _guestControlClient
                .ConfigureVpnTunnelAsync(runtimeVmId, enabled: false, cancellationToken: CancellationToken.None)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is InvalidOperationException or TimeoutException or SocketException or IOException)
        {
            // Best-effort guest VPN tunnel shutdown.
        }
    }

    internal static (GpuSettings EffectiveGpu, IReadOnlyList<HostGpuDeviceInfo>? HostGpus, bool HasGpuPv) ResolveEffectiveGpuSettings(
        GpuSettings requestedGpu,
        IReadOnlyList<HostGpuDeviceInfo>? hostGpus)
    {
        ArgumentNullException.ThrowIfNull(requestedGpu);

        if (requestedGpu.Mode == GpuMode.Disabled)
        {
            return (requestedGpu, null, false);
        }

        // Hardware boundary: when no matching partitionable host GPU is available (CPU-only host,
        // nested VM, or unplugged SpecificDevice), degrade cleanly to software rendering.
        if (hostGpus is null or { Count: 0 })
        {
            return (new GpuSettings(GpuMode.Disabled), null, false);
        }

        IReadOnlyList<HostGpuDeviceInfo> targetGpus = HcsComputeManager.ResolveTargetHostGpus(requestedGpu, hostGpus);
        if (targetGpus.Count == 0 || HcsComputeManager.BuildGpuConfiguration(requestedGpu, targetGpus) is null)
        {
            return (new GpuSettings(GpuMode.Disabled), null, false);
        }

        return (requestedGpu, targetGpus, true);
    }

    internal static bool ShouldTrackInteractiveShellChildren(
        IReadOnlyList<string> targetPaths,
        GuestLaunchDescriptor launchDescriptor)
    {
        ArgumentNullException.ThrowIfNull(launchDescriptor);

        // Empty-target interactive user sandboxes open Explorer so users can launch apps from Desktop/Start Menu.
        if (targetPaths.Count == 0)
        {
            return string.IsNullOrWhiteSpace(launchDescriptor.ExecutablePath)
                || IsExplorerExecutablePath(launchDescriptor.ExecutablePath);
        }

        // Multiple targets open the guest drop folder in Explorer so the user can launch items inside.
        if (targetPaths.Count > 1)
        {
            return true;
        }

        string singleTarget = targetPaths[0];
        if (Directory.Exists(singleTarget))
        {
            return true;
        }

        // Explicit Explorer folder launch (including synthetic paths without host directory existence).
        if (!string.IsNullOrWhiteSpace(launchDescriptor.ExecutablePath)
            && IsExplorerExecutablePath(launchDescriptor.ExecutablePath)
            && !string.IsNullOrWhiteSpace(launchDescriptor.Arguments))
        {
            return true;
        }

        string pathForExtension = !string.IsNullOrWhiteSpace(launchDescriptor.ExecutablePath)
            ? launchDescriptor.ExecutablePath
            : !string.IsNullOrWhiteSpace(launchDescriptor.FilePath)
                ? launchDescriptor.FilePath
                : singleTarget;

        return !IsDirectExecutableExtension(Path.GetExtension(pathForExtension));
    }

    private static bool IsDirectExecutableExtension(string? extension)
    {
        if (string.IsNullOrWhiteSpace(extension))
        {
            return false;
        }

        return string.Equals(extension, ".exe", StringComparison.OrdinalIgnoreCase)
            || string.Equals(extension, ".com", StringComparison.OrdinalIgnoreCase)
            || string.Equals(extension, ".scr", StringComparison.OrdinalIgnoreCase)
            || string.Equals(extension, ".msi", StringComparison.OrdinalIgnoreCase)
            || string.Equals(extension, ".bat", StringComparison.OrdinalIgnoreCase)
            || string.Equals(extension, ".cmd", StringComparison.OrdinalIgnoreCase)
            || string.Equals(extension, ".ps1", StringComparison.OrdinalIgnoreCase);
    }

    internal static List<string> BuildWatchLaunchPaths(
        GuestLaunchDescriptor launchDescriptor,
        IReadOnlyList<PlannedSingleCopyFile> plannedCopies,
        IReadOnlyList<PlannedShareMount> plannedMounts,
        string? guestDropFolder = null,
        IReadOnlyList<PlannedDirectoryCopy>? plannedDirectoryCopies = null,
        IReadOnlyList<PlannedVirtualFileMount>? plannedVirtualMounts = null)
    {
        List<string> watchPaths = [];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        TryAddWatchPath(watchPaths, seen, launchDescriptor.ExecutablePath, excludeExplorer: true);
        TryAddWatchPath(watchPaths, seen, launchDescriptor.FilePath);

        for (int i = 0; i < plannedCopies.Count; i++)
        {
            TryAddWatchPath(watchPaths, seen, plannedCopies[i].GuestDestinationPath);
        }

        if (plannedDirectoryCopies is { Count: > 0 })
        {
            // Register ONLY the root destination folder for copied directories to stay well within MaxWatchedPaths = 512.
            for (int i = 0; i < plannedDirectoryCopies.Count; i++)
            {
                TryAddWatchPath(watchPaths, seen, plannedDirectoryCopies[i].GuestDestinationRoot);
            }
        }

        for (int i = 0; i < plannedMounts.Count; i++)
        {
            TryAddWatchPath(watchPaths, seen, plannedMounts[i].GuestMountPoint);
        }

        if (plannedVirtualMounts is { Count: > 0 })
        {
            for (int i = 0; i < plannedVirtualMounts.Count; i++)
            {
                TryAddWatchPath(watchPaths, seen, plannedVirtualMounts[i].GuestMountPoint);
            }
        }

        TryAddWatchPath(watchPaths, seen, guestDropFolder);

        return watchPaths;
    }

    private static void TryAddWatchPath(
        List<string> paths,
        HashSet<string> seen,
        string? rawPath,
        bool excludeExplorer = false)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return;
        }

        string cleaned = rawPath.Trim().Trim('"');
        if (cleaned.Length == 0)
        {
            return;
        }

        if (excludeExplorer && IsExplorerExecutablePath(cleaned))
        {
            return;
        }

        if (seen.Add(cleaned))
        {
            paths.Add(cleaned);
        }
    }

    private static bool IsExplorerExecutablePath(string path)
    {
        if (string.Equals(path, ExplorerExecutablePath, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string fileName = Path.GetFileName(path);
        return string.Equals(fileName, "explorer.exe", StringComparison.OrdinalIgnoreCase);
    }

    private static GuestLaunchDescriptor CreateDefaultExplorerLaunchDescriptor()
    {
        return new GuestLaunchDescriptor(
            ExecutablePath: ExplorerExecutablePath,
            FilePath: null,
            WorkingDirectory: DefaultExplorerWorkingDirectory,
            Arguments: null);
    }

    private static GuestLaunchDescriptor CreateFolderExplorerLaunchDescriptor(string guestFolderPath)
    {
        return new GuestLaunchDescriptor(
            ExecutablePath: ExplorerExecutablePath,
            FilePath: null,
            WorkingDirectory: guestFolderPath,
            Arguments: $"\"{guestFolderPath}\"");
    }

    private static string BuildOperationTrackingKey(string ownerSid, string operationId)
    {
        return $"{ownerSid}|{operationId}";
    }

    private static string NormalizeClientOperationId(string? rawOperationId)
    {
        if (string.IsNullOrWhiteSpace(rawOperationId))
        {
            return $"op-{Guid.NewGuid():N}";
        }

        string trimmed = rawOperationId.Trim();
        if (trimmed.Length > 64)
        {
            return $"op-{Guid.NewGuid():N}";
        }

        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_'))
            {
                return $"op-{Guid.NewGuid():N}";
            }
        }

        return trimmed;
    }

    internal static string ResolveGuestDropFolder(
        string? defaultDropLocation,
        string? guestUsername = null,
        string? guestUserProfilePath = null)
    {
        string effectiveUser = NormalizeGuestUsername(guestUsername);
        string? validatedProfileRoot = TryValidateGuestUserProfilePath(guestUserProfilePath, effectiveUser);
        string profileRoot = validatedProfileRoot ?? $@"C:\Users\{effectiveUser}";

        return string.Equals(defaultDropLocation?.Trim(), "downloads", StringComparison.OrdinalIgnoreCase)
            ? $@"{profileRoot}\Downloads"
            : $@"{profileRoot}\Desktop";
    }

    internal static string? TryValidateGuestUserProfilePath(string? rawProfilePath, string? guestUsername)
    {
        if (string.IsNullOrWhiteSpace(rawProfilePath))
        {
            return null;
        }

        const int MaxWin32PathChars = 260;
        const string UsersPrefix = @"Users\";

        for (int i = 0; i < rawProfilePath.Length; i++)
        {
            char ch = rawProfilePath[i];
            if (char.IsControl(ch) || ch is '"' or '/' or '*' or '?' or '<' or '>' or '|' or ';')
            {
                return null;
            }
        }

        string trimmed = rawProfilePath.Trim();
        if (trimmed.EndsWith('\\'))
        {
            trimmed = trimmed.TrimEnd('\\');
        }

        if (trimmed.Length < 3 + UsersPrefix.Length + 1
            || trimmed.Length > MaxWin32PathChars
            || !char.IsAsciiLetter(trimmed[0])
            || trimmed[1] != ':'
            || trimmed[2] != '\\')
        {
            return null;
        }

        // Reject NTFS Alternate Data Streams or additional colons past the drive prefix.
        if (trimmed.IndexOf(':', 2) >= 0)
        {
            return null;
        }

        ReadOnlySpan<char> afterDrive = trimmed.AsSpan(3);
        if (!afterDrive.StartsWith(UsersPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        ReadOnlySpan<char> folderSegment = afterDrive[UsersPrefix.Length..];
        if (folderSegment.IsEmpty
            || folderSegment.Contains('\\')
            || folderSegment.ContainsAny(s_invalidGuestUsernameChars)
            || folderSegment[0] is ' ' or '.'
            || folderSegment[^1] is ' ' or '.'
            || folderSegment.Equals("Public", StringComparison.OrdinalIgnoreCase)
            || folderSegment.Equals("Default", StringComparison.OrdinalIgnoreCase)
            || folderSegment.Equals("Default User", StringComparison.OrdinalIgnoreCase)
            || folderSegment.Equals("All Users", StringComparison.OrdinalIgnoreCase)
            || folderSegment.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string effectiveUser = NormalizeGuestUsername(guestUsername);
        if (!folderSegment.Equals(effectiveUser, StringComparison.OrdinalIgnoreCase))
        {
            if (folderSegment.Length <= effectiveUser.Length + 1
                || !folderSegment.StartsWith(effectiveUser, StringComparison.OrdinalIgnoreCase)
                || folderSegment[effectiveUser.Length] != '.')
            {
                return null;
            }

            ReadOnlySpan<char> suffix = folderSegment[(effectiveUser.Length + 1)..];
            if (suffix.IsEmpty || suffix[0] == '.' || suffix[^1] == '.')
            {
                return null;
            }

            for (int i = 0; i < suffix.Length; i++)
            {
                char ch = suffix[i];
                if (!char.IsAsciiLetterOrDigit(ch) && ch is not ('-' or '_' or '.'))
                {
                    return null;
                }

                if (ch == '.' && i + 1 < suffix.Length && suffix[i + 1] == '.')
                {
                    return null;
                }
            }
        }

        return trimmed;
    }

    internal static GuestLaunchDescriptor RebasePlannedDeliveryAndLaunch(
        string oldDropFolder,
        string newDropFolder,
        List<PlannedShareMount> plannedMounts,
        List<PlannedSingleCopyFile> plannedCopies,
        List<PlannedDirectoryCopy> plannedDirectoryCopies,
        List<PlannedVirtualFileMount> plannedVirtualMounts,
        GuestLaunchDescriptor launchDescriptor)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(oldDropFolder);
        ArgumentException.ThrowIfNullOrWhiteSpace(newDropFolder);
        ArgumentNullException.ThrowIfNull(plannedMounts);
        ArgumentNullException.ThrowIfNull(plannedCopies);
        ArgumentNullException.ThrowIfNull(plannedDirectoryCopies);
        ArgumentNullException.ThrowIfNull(plannedVirtualMounts);
        ArgumentNullException.ThrowIfNull(launchDescriptor);

        for (int i = 0; i < plannedMounts.Count; i++)
        {
            if (!plannedMounts[i].IsExtraShare)
            {
                continue;
            }

            string rebased = TryRebasePathUnderPrefix(plannedMounts[i].GuestMountPoint, oldDropFolder, newDropFolder);
            if (!string.Equals(rebased, plannedMounts[i].GuestMountPoint, StringComparison.Ordinal))
            {
                plannedMounts[i] = plannedMounts[i] with { GuestMountPoint = rebased };
            }
        }

        for (int i = 0; i < plannedCopies.Count; i++)
        {
            if (plannedCopies[i].HasExplicitGuestPath)
            {
                continue;
            }

            string rebased = TryRebasePathUnderPrefix(plannedCopies[i].GuestDestinationPath, oldDropFolder, newDropFolder);
            if (!string.Equals(rebased, plannedCopies[i].GuestDestinationPath, StringComparison.Ordinal))
            {
                plannedCopies[i] = plannedCopies[i] with { GuestDestinationPath = rebased };
            }
        }

        for (int i = 0; i < plannedDirectoryCopies.Count; i++)
        {
            if (plannedDirectoryCopies[i].HasExplicitGuestPath)
            {
                continue;
            }

            string rebased = TryRebasePathUnderPrefix(plannedDirectoryCopies[i].GuestDestinationRoot, oldDropFolder, newDropFolder);
            if (!string.Equals(rebased, plannedDirectoryCopies[i].GuestDestinationRoot, StringComparison.Ordinal))
            {
                plannedDirectoryCopies[i] = plannedDirectoryCopies[i] with { GuestDestinationRoot = rebased };
            }
        }

        for (int i = 0; i < plannedVirtualMounts.Count; i++)
        {
            if (plannedVirtualMounts[i].IsProfileRule)
            {
                continue;
            }

            string rebased = TryRebasePathUnderPrefix(plannedVirtualMounts[i].GuestMountPoint, oldDropFolder, newDropFolder);
            if (!string.Equals(rebased, plannedVirtualMounts[i].GuestMountPoint, StringComparison.Ordinal))
            {
                plannedVirtualMounts[i] = plannedVirtualMounts[i] with { GuestMountPoint = rebased };
            }
        }

        string? rebasedExecutable = string.IsNullOrWhiteSpace(launchDescriptor.ExecutablePath)
            ? launchDescriptor.ExecutablePath
            : TryRebasePathUnderPrefix(launchDescriptor.ExecutablePath, oldDropFolder, newDropFolder);
        string? rebasedFilePath = string.IsNullOrWhiteSpace(launchDescriptor.FilePath)
            ? launchDescriptor.FilePath
            : TryRebasePathUnderPrefix(launchDescriptor.FilePath, oldDropFolder, newDropFolder);
        string? rebasedWorkingDir = string.IsNullOrWhiteSpace(launchDescriptor.WorkingDirectory)
            ? launchDescriptor.WorkingDirectory
            : TryRebasePathUnderPrefix(launchDescriptor.WorkingDirectory, oldDropFolder, newDropFolder);
        string? rebasedArguments = launchDescriptor.Arguments;

        if (!string.IsNullOrWhiteSpace(launchDescriptor.ExecutablePath)
            && IsExplorerExecutablePath(launchDescriptor.ExecutablePath)
            && !string.IsNullOrWhiteSpace(launchDescriptor.WorkingDirectory)
            && !string.IsNullOrWhiteSpace(rebasedWorkingDir)
            && !string.Equals(rebasedWorkingDir, launchDescriptor.WorkingDirectory, StringComparison.Ordinal)
            && string.Equals(launchDescriptor.Arguments, $"\"{launchDescriptor.WorkingDirectory}\"", StringComparison.OrdinalIgnoreCase))
        {
            rebasedArguments = $"\"{rebasedWorkingDir}\"";
        }

        return launchDescriptor with
        {
            ExecutablePath = rebasedExecutable,
            FilePath = rebasedFilePath,
            WorkingDirectory = rebasedWorkingDir,
            Arguments = rebasedArguments,
        };
    }

    private static string NormalizeGuestUsername(string? guestUsername)
    {
        string trimmedUser = guestUsername?.Trim() ?? string.Empty;
        return trimmedUser.Length > 0
            && !trimmedUser.AsSpan().ContainsAny(s_invalidGuestUsernameChars)
            && trimmedUser is not ("." or "..")
            ? trimmedUser
            : SandvisorConstants.DefaultGuestUsername;
    }

    private static string TryRebasePathUnderPrefix(string candidatePath, string oldPrefix, string newPrefix)
    {
        if (string.IsNullOrWhiteSpace(candidatePath))
        {
            return candidatePath;
        }

        string normalizedOld = Path.TrimEndingDirectorySeparator(oldPrefix.Trim());
        string normalizedNew = Path.TrimEndingDirectorySeparator(newPrefix.Trim());
        string trimmedCandidate = candidatePath.Trim();
        string trimmedCandidateNoSlash = Path.TrimEndingDirectorySeparator(trimmedCandidate);

        if (string.Equals(trimmedCandidateNoSlash, normalizedOld, StringComparison.OrdinalIgnoreCase))
        {
            return normalizedNew;
        }

        if (trimmedCandidate.Length > normalizedOld.Length
            && trimmedCandidate.StartsWith(normalizedOld, StringComparison.OrdinalIgnoreCase)
            && trimmedCandidate[normalizedOld.Length] == '\\')
        {
            return string.Concat(normalizedNew, trimmedCandidate.AsSpan(normalizedOld.Length));
        }

        return candidatePath;
    }

    internal static string AllocateUniqueDropEntryName(
        string hostPath,
        bool isDirectory,
        HashSet<string> usedNames)
    {
        string trimmed = Path.TrimEndingDirectorySeparator(hostPath);
        string leaf = Path.GetFileName(trimmed);
        if (string.IsNullOrWhiteSpace(leaf))
        {
            leaf = trimmed.Length > 0 && char.IsLetter(trimmed[0])
                ? $"Drive_{char.ToUpperInvariant(trimmed[0])}"
                : (isDirectory ? "Folder" : "File");
        }

        if (usedNames.Add(leaf))
        {
            return leaf;
        }

        string stem;
        string extension;
        if (isDirectory)
        {
            stem = leaf;
            extension = string.Empty;
        }
        else
        {
            stem = Path.GetFileNameWithoutExtension(leaf);
            extension = Path.GetExtension(leaf);
            if (string.IsNullOrEmpty(stem))
            {
                stem = leaf;
                extension = string.Empty;
            }
        }

        for (int suffix = 2; ; suffix++)
        {
            string candidate = string.Create(CultureInfo.InvariantCulture, $"{stem} ({suffix}){extension}");
            if (usedNames.Add(candidate))
            {
                return candidate;
            }
        }
    }

    private static List<(string Path, FileDeliveryMode RequestedMode)> CollectRequestedTargets(LaunchSandboxRequest launchRequest)
    {
        List<(string Path, FileDeliveryMode RequestedMode)> results = [];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAddEntry(string? rawPath, FileDeliveryMode mode)
        {
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                return;
            }

            string cleaned = rawPath.Trim().Trim('"');
            if (string.IsNullOrWhiteSpace(cleaned))
            {
                return;
            }

            string normalized = Path.TrimEndingDirectorySeparator(PipeSecurityHelper.ValidateCallerHostPathSyntax(cleaned));
            if (seen.Add(normalized))
            {
                if (results.Count >= MaxLaunchTargets)
                {
                    throw new ArgumentOutOfRangeException(
                        nameof(launchRequest),
                        string.Create(
                            CultureInfo.InvariantCulture,
                            $"At most {MaxLaunchTargets} launch targets are supported per request."));
                }

                results.Add((normalized, mode));
            }
        }

        if (launchRequest.TargetEntries is { Count: > 0 })
        {
            if (launchRequest.TargetEntries.Count > MaxLaunchTargets * 4)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(launchRequest),
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"At most {MaxLaunchTargets} launch targets are supported per request."));
            }

            for (int i = 0; i < launchRequest.TargetEntries.Count; i++)
            {
                TargetDeliveryEntry entry = launchRequest.TargetEntries[i];
                if (entry is not null)
                {
                    TryAddEntry(entry.HostPath, entry.DeliveryMode);
                }
            }

            return results;
        }

        TryAddEntry(launchRequest.TargetPath, launchRequest.DeliveryMode);

        if (launchRequest.AdditionalTargetPaths is { Count: > 0 })
        {
            if (launchRequest.AdditionalTargetPaths.Count > MaxLaunchTargets * 4)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(launchRequest),
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"At most {MaxLaunchTargets} launch targets are supported per request."));
            }

            for (int i = 0; i < launchRequest.AdditionalTargetPaths.Count; i++)
            {
                TryAddEntry(launchRequest.AdditionalTargetPaths[i], launchRequest.DeliveryMode);
            }
        }

        return results;
    }

    private static bool HasAnyDirectoryMapTarget(IReadOnlyList<ResolvedTargetItem> targets)
    {
        for (int i = 0; i < targets.Count; i++)
        {
            if (targets[i].IsDirectory
                && targets[i].EffectiveMode is FileDeliveryMode.MapReadOnly or FileDeliveryMode.MapReadWrite)
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasAnyCopyTarget(List<ResolvedTargetItem> targets)
    {
        for (int i = 0; i < targets.Count; i++)
        {
            if (targets[i].EffectiveMode == FileDeliveryMode.Copy)
            {
                return true;
            }
        }

        return false;
    }

    internal (string TrackingKey, TrackedCopyOperation Operation) RegisterTrackedCopyOperation(
        string? requestedOperationId,
        string sandboxId,
        string ownerSid,
        string targetName,
        CancellationTokenSource cts)
    {
        string operationId = NormalizeClientOperationId(requestedOperationId);
        string trackingKey = BuildOperationTrackingKey(ownerSid, operationId);
        var operation = new TrackedCopyOperation(
            operationId: operationId,
            sandboxId: sandboxId,
            ownerSid: ownerSid,
            targetName: targetName,
            cts: cts);

        if (!_activeCopyOperations.TryAdd(trackingKey, operation))
        {
            operationId = $"op-{Guid.NewGuid():N}";
            trackingKey = BuildOperationTrackingKey(ownerSid, operationId);
            operation = new TrackedCopyOperation(
                operationId: operationId,
                sandboxId: sandboxId,
                ownerSid: ownerSid,
                targetName: targetName,
                cts: cts);
            _activeCopyOperations.TryAdd(trackingKey, operation);
        }

        return (trackingKey, operation);
    }

    internal void CompleteAndUnregisterTrackedCopyOperation(string trackingKey, TrackedCopyOperation operation)
    {
        operation.MarkCompleted();
        _activeCopyOperations.TryRemove(new KeyValuePair<string, TrackedCopyOperation>(trackingKey, operation));
    }

    private TrackedCopyTransferScope BeginTrackedCopyTransfer(TrackedCopyOperation? trackedCopyOp) =>
        new(this, trackedCopyOp);

    internal async Task DeliverCopyBatchAsync(
        Guid runtimeVmId,
        string sandboxDisplayName,
        IReadOnlyList<PlannedSingleCopyFile> looseCopies,
        IReadOnlyList<PlannedDirectoryCopy> directoryCopies,
        CallerIdentityInfo caller,
        string? callerUserProfilePath,
        List<CopiedInBaselineFile> copiedBaselineFiles,
        TrackedCopyOperation? trackedCopyOp,
        Action<string>? onDestinationDelivered,
        CancellationToken cancellationToken)
    {
        if (looseCopies.Count == 0 && directoryCopies.Count == 0)
        {
            return;
        }

        using TrackedCopyTransferScope _ = BeginTrackedCopyTransfer(trackedCopyOp);

        int completedFiles = 0;
        long copiedBytes = 0;

        if (looseCopies.Count > 0)
        {
            int totalLooseFiles = looseCopies.Count;
            long[]? estimatedSizes = null;
            long knownLooseTotalBytes = 0;

            if (trackedCopyOp is not null)
            {
                (estimatedSizes, knownLooseTotalBytes) = EstimateLooseFileSizesAsCaller(looseCopies, caller);
                trackedCopyOp.UpdateProgress(0, totalLooseFiles, 0, knownLooseTotalBytes);
            }

            for (int i = 0; i < looseCopies.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();

                PlannedSingleCopyFile copy = looseCopies[i];
                long estimatedSize = estimatedSizes is not null ? estimatedSizes[i] : 0;
                long actualWrittenBytes = estimatedSize;
                int filesDoneBeforeCurrent = completedFiles;
                long bytesDoneBeforeCurrent = copiedBytes;

                await _guestControlClient.SendFileAsync(
                    runtimeVmId,
                    copy.HostFilePath,
                    copy.GuestDestinationPath,
                    caller: caller,
                    dataRootPath: _configStore.DataRootPath,
                    onFileCopied: baseline =>
                    {
                        copiedBaselineFiles.Add(baseline);
                        actualWrittenBytes = baseline.SizeBytes;
                    },
                    onProgress: trackedCopyOp is null
                        ? null
                        : (fileBytesCopied, fileTotalBytes) =>
                        {
                            long currentBytesCopied = bytesDoneBeforeCurrent + fileBytesCopied;
                            long currentTotalBytes = Math.Max(
                                knownLooseTotalBytes - estimatedSize + fileTotalBytes,
                                currentBytesCopied);
                            trackedCopyOp.UpdateProgress(
                                filesDoneBeforeCurrent,
                                totalLooseFiles,
                                currentBytesCopied,
                                currentTotalBytes);
                        },
                    cancellationToken: cancellationToken).ConfigureAwait(false);

                completedFiles++;
                copiedBytes = bytesDoneBeforeCurrent + actualWrittenBytes;
                knownLooseTotalBytes = Math.Max(
                    knownLooseTotalBytes - estimatedSize + actualWrittenBytes,
                    copiedBytes);
                trackedCopyOp?.UpdateProgress(
                    completedFiles,
                    totalLooseFiles,
                    copiedBytes,
                    knownLooseTotalBytes);
                onDestinationDelivered?.Invoke(copy.GuestDestinationPath);
            }
        }

        for (int i = 0; i < directoryCopies.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            PlannedDirectoryCopy dirCopy = directoryCopies[i];
            int filesDoneBeforeDir = completedFiles;
            long bytesDoneBeforeDir = copiedBytes;
            int dirFilesDone = 0;
            long dirBytesDone = 0;

            await _guestControlClient.SendDirectoryAsync(
                runtimeVmId,
                dirCopy.HostDirectoryPath,
                dirCopy.GuestDestinationRoot,
                sandboxDisplayName,
                caller,
                dataRootPath: _configStore.DataRootPath,
                callerUserProfilePath: callerUserProfilePath,
                onProgress: (filesDone, filesTotal, bytesDone, bytesTotal) =>
                {
                    dirFilesDone = filesDone;
                    dirBytesDone = bytesDone;
                    trackedCopyOp?.UpdateProgress(
                        filesDoneBeforeDir + filesDone,
                        filesDoneBeforeDir + filesTotal,
                        bytesDoneBeforeDir + bytesDone,
                        bytesDoneBeforeDir + bytesTotal);
                },
                onFileCopied: baseline => copiedBaselineFiles.Add(baseline),
                cancellationToken: cancellationToken).ConfigureAwait(false);

            completedFiles = filesDoneBeforeDir + dirFilesDone;
            copiedBytes = bytesDoneBeforeDir + dirBytesDone;
            onDestinationDelivered?.Invoke(dirCopy.GuestDestinationRoot);
        }
    }

    private static (long[] Sizes, long TotalBytes) EstimateLooseFileSizesAsCaller(
        IReadOnlyList<PlannedSingleCopyFile> looseCopies,
        CallerIdentityInfo caller)
    {
        long[] sizes = new long[looseCopies.Count];
        long totalBytes = PipeSecurityHelper.RunAsCaller(caller, () =>
        {
            long sum = 0;
            for (int i = 0; i < looseCopies.Count; i++)
            {
                try
                {
                    var info = new FileInfo(looseCopies[i].HostFilePath);
                    if (info.Exists && !info.Attributes.HasFlag(FileAttributes.ReparsePoint))
                    {
                        long len = Math.Max(0, info.Length);
                        sizes[i] = len;
                        sum += len;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException or ArgumentException)
                {
                    // Best-effort progress estimate only; SendFileAsync enforces pinned non-reparse open and policy.
                }
            }

            return sum;
        });

        return (sizes, totalBytes);
    }

    private async Task ResyncRecoveredGuestAgentAsync(
        ActiveSandboxSession session,
        string newAgentInstanceId,
        CancellationToken cancellationToken)
    {
        // 1. Reset telemetry cursor and mark prior-instance alive processes exited.
        InvokeTelemetryAgentRestartedBestEffort(session.SandboxId, newAgentInstanceId);

        if (session.RuntimeVmId != Guid.Empty)
        {
            // 2. Re-apply hook deployment, telemetry configuration, and watched launch paths.
            if (!session.IsTemplateMaintenance)
            {
                bool effectiveApiHooking = session.IsTelemetryEnabled && session.IsApiHookingEnabled;
                if (effectiveApiHooking)
                {
                    if (!session.IsGuestAgentUpToDate)
                    {
                        LogHookBinaryDeploySkippedOutdatedAgent(_logger, session.SandboxId, "resync");
                        effectiveApiHooking = false;
                    }
                    else
                    {
                        string hookStagingDirectory = await ResolveOrAssignHookStagingDirectoryForSessionAsync(
                            session,
                            cancellationToken).ConfigureAwait(false);
                        await DeployHookBinariesBestEffortAsync(
                                session.RuntimeVmId,
                                session.SandboxId,
                                hookStagingDirectory,
                                cancellationToken)
                            .ConfigureAwait(false);
                    }
                }

                IReadOnlyList<string> watchPaths = session.GetWatchLaunchPathsSnapshot();
                IReadOnlyList<string> watchPersistentPaths = session.GetWatchPersistentPathsSnapshot();
                IReadOnlyList<string> watchServiceNames = session.GetWatchServiceNamesSnapshot();
                IReadOnlyList<string> watchScheduledTaskNames = session.GetWatchScheduledTaskNamesSnapshot();
                _ = await _guestControlClient.ConfigureTelemetryAsync(
                    session.RuntimeVmId,
                    telemetryEnabled: session.IsTelemetryEnabled,
                    trackInteractiveShellChildren: session.TrackInteractiveShellChildren,
                    watchLaunchPaths: watchPaths.Count > 0 ? watchPaths : null,
                    debugLoggingEnabled: IsDebugLoggingEnabled,
                    enableApiHooking: effectiveApiHooking,
                    watchServiceNames: watchServiceNames.Count > 0 ? watchServiceNames : null,
                    watchScheduledTaskNames: watchScheduledTaskNames.Count > 0 ? watchScheduledTaskNames : null,
                    watchPersistentPaths: watchPersistentPaths.Count > 0 ? watchPersistentPaths : null,
                    cancellationToken: cancellationToken).ConfigureAwait(false);
            }

            // 3. Re-mount Plan 9 shares inside the guest (host HCS shares remain attached).
            await RemountPlan9SharesBestEffortAsync(session, cancellationToken).ConfigureAwait(false);

            // 4. Re-configure guest VPN tunnel and restart HostVpnTunnelBridge if active.
            if (session.EffectiveNetwork.Mode == NetworkIsolationMode.VpnTunnel)
            {
                await ResyncVpnTunnelBestEffortAsync(session, cancellationToken).ConfigureAwait(false);
            }
        }

        // 5. Log recovery and record activity entry.
        LogGuestAgentRecovered(_logger, session.SandboxId, session.ComputeSystemId, restarted: true, newAgentInstanceId);
        RecordGuestAgentRecoveredActivity(session, restarted: true, newAgentInstanceId);
    }

    private async Task RemountPlan9SharesBestEffortAsync(
        ActiveSandboxSession session,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<ActivePlan9Mount> profileMounts = session.GetProfilePlan9MountsSnapshot();
        for (int i = 0; i < profileMounts.Count; i++)
        {
            await TryMountPlan9ShareDuringResyncAsync(session, profileMounts[i], cancellationToken).ConfigureAwait(false);
        }

        IReadOnlyList<ActivePlan9Mount> extraMounts = session.GetExtraPlan9MountsSnapshot();
        var mountedAccessNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < extraMounts.Count; i++)
        {
            mountedAccessNames.Add(extraMounts[i].Share.AccessName);
            await TryMountPlan9ShareDuringResyncAsync(session, extraMounts[i], cancellationToken).ConfigureAwait(false);
        }

        IReadOnlyList<HcsPlan9Share> extraShares = session.GetExtraPlan9SharesSnapshot();
        for (int i = 0; i < extraShares.Count; i++)
        {
            HcsPlan9Share share = extraShares[i];
            if (!mountedAccessNames.Add(share.AccessName))
            {
                continue;
            }

            bool isReadOnly = (share.Flags & (int)HcsPlan9ShareFlags.ReadOnly) != 0;
            string fallbackMountPoint = $@"{SandvisorConstants.DefaultGuestSharesRoot}\{share.AccessName}";
            var fallbackMount = new ActivePlan9Mount(
                RuleId: share.Name,
                HostPath: share.Path,
                GuestMountPoint: fallbackMountPoint,
                ReadOnly: isReadOnly,
                Share: share);
            await TryMountPlan9ShareDuringResyncAsync(session, fallbackMount, cancellationToken).ConfigureAwait(false);
        }

        // Re-mount T2 authenticated virtual read-only file shares (profile and session mounts).
        IReadOnlyList<ActiveVirtualPlan9Mount> virtualMounts = session.GetVirtualPlan9MountsSnapshot();
        var remountedVirtualShares = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < virtualMounts.Count; i++)
        {
            ActiveVirtualPlan9Mount vmMount = virtualMounts[i];
            if (!remountedVirtualShares.Add(vmMount.ShareAccessName))
            {
                continue;
            }

            try
            {
                await _guestControlClient.MountPlan9ShareAsync(
                    session.RuntimeVmId,
                    vmMount.ShareAccessName,
                    vmMount.GuestMountPoint,
                    readOnly: true,
                    SandvisorConstants.VirtualPlan9Port,
                    useVirtualPlan9Auth: true,
                    cancellationToken: cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                LogGuestAgentResyncMountWarning(
                    _logger,
                    session.SandboxId,
                    vmMount.ShareAccessName,
                    vmMount.GuestMountPoint,
                    ex);
            }
        }
    }

    private async Task TryMountPlan9ShareDuringResyncAsync(
        ActiveSandboxSession session,
        ActivePlan9Mount mount,
        CancellationToken cancellationToken)
    {
        try
        {
            await _guestControlClient.MountPlan9ShareAsync(
                session.RuntimeVmId,
                mount.Share.AccessName,
                mount.GuestMountPoint,
                mount.ReadOnly,
                mount.Share.Port,
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogGuestAgentResyncMountWarning(
                _logger,
                session.SandboxId,
                mount.Share.AccessName,
                mount.GuestMountPoint,
                ex);
        }
    }

    private async Task ResyncVpnTunnelBestEffortAsync(
        ActiveSandboxSession session,
        CancellationToken cancellationToken)
    {
        await session.SessionLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (session.State is not (SandboxInstanceState.Running or SandboxInstanceState.Maintenance))
            {
                return;
            }

            NetworkProfileConfig effectiveNetwork = session.EffectiveNetwork;
            if (effectiveNetwork.Mode != NetworkIsolationMode.VpnTunnel)
            {
                return;
            }

            await DisposeVpnTunnelBridgeBestEffortAsync(session).ConfigureAwait(false);

            HostVpnTunnelBridge? newBridge = null;
            try
            {
                _ = await _guestControlClient.ConfigureVpnTunnelAsync(
                    session.RuntimeVmId,
                    enabled: true,
                    SandvisorConstants.GuestVpnMtu,
                    session.Template,
                    session.BaseImage,
                    cancellationToken).ConfigureAwait(false);

                Guid resyncVmGuid = session.RuntimeVmId;
                string resyncSandboxId = session.SandboxId;
                newBridge = new HostVpnTunnelBridge(
                    runtimeVmId: session.RuntimeVmId,
                    vpnAdapterId: effectiveNetwork.VpnAdapterId,
                    vpnAdapterName: effectiveNetwork.VpnAdapterName,
                    logger: _logger,
                    sessionKeyProvider: () => _guestControlClient.TryGetVmSessionKey(resyncVmGuid),
                    onHostNetworkEvent: ev => OnHostVpnNetworkEvent(resyncSandboxId, ev));
                newBridge.Start();
                session.VpnTunnelBridge = newBridge;
                newBridge = null;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                if (newBridge is not null)
                {
                    await newBridge.DisposeAsync().ConfigureAwait(false);
                }

                throw;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                if (newBridge is not null)
                {
                    await newBridge.DisposeAsync().ConfigureAwait(false);
                }

                LogGuestAgentResyncVpnWarning(_logger, session.SandboxId, session.ComputeSystemId, ex);
            }
        }
        finally
        {
            session.SessionLock.Release();
        }
    }

    private static Func<Guid, CancellationToken, Task<GuestActiveProcessProbeResult>> WrapLegacyProbeDelegate(
        Func<Guid, CancellationToken, Task<GuestControlResponse?>> legacyProbe)
    {
        return async (vmId, ct) =>
        {
            GuestControlResponse? response = await legacyProbe(vmId, ct).ConfigureAwait(false);
            if (response is null)
            {
                return new GuestActiveProcessProbeResult(null, GuestProbeFailureKind.TimeoutOrFrozen, "Legacy probe returned null.");
            }

            if (!response.Success || !GuestControlClient.TryNormalizeAgentInstanceId(response.AgentInstanceId, out _))
            {
                return new GuestActiveProcessProbeResult(response, GuestProbeFailureKind.ProtocolError, response.ErrorMessage);
            }

            return new GuestActiveProcessProbeResult(response, GuestProbeFailureKind.None);
        };
    }

    private async Task SuperviseTelemetryStreamAsync(
        ActiveSandboxSession session,
        CancellationToken watcherToken)
    {
        Func<string, Guid, string, string?, CancellationToken, Task>? streamRunner = _runTelemetryStreamAsync;
        if (streamRunner is null)
        {
            return;
        }

        int consecutiveFailures = 0;
        while (!watcherToken.IsCancellationRequested)
        {
            if (!session.IsTelemetryEnabled || session.RuntimeVmId == Guid.Empty)
            {
                session.IsTelemetryStreamActive = false;
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(1), watcherToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                continue;
            }

            long attemptStart = Stopwatch.GetTimestamp();
            try
            {
                session.IsTelemetryStreamActive = true;
                await streamRunner(
                    session.SandboxId,
                    session.RuntimeVmId,
                    session.Name,
                    session.OwnerSid,
                    watcherToken).ConfigureAwait(false);
                consecutiveFailures = Stopwatch.GetElapsedTime(attemptStart) >= TimeSpan.FromSeconds(3)
                    ? 0
                    : consecutiveFailures + 1;
            }
            catch (OperationCanceledException) when (watcherToken.IsCancellationRequested)
            {
                break;
            }
            catch (UnauthorizedAccessException ex)
            {
                consecutiveFailures++;
                HandleTamperDetected(
                    session,
                    signalCode: "GuestAgentAuthTamper",
                    summary: "Telemetry stream HvSocket SVA1 authentication mismatch detected",
                    detail: ex.Message,
                    score: 100);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                consecutiveFailures++;
                LogTelemetryStreamReconnect(_logger, session.SandboxId, consecutiveFailures, ex.Message);
            }
            finally
            {
                session.IsTelemetryStreamActive = false;
            }

            if (watcherToken.IsCancellationRequested)
            {
                break;
            }

            int delayMs = consecutiveFailures switch
            {
                <= 0 => 500,
                1 => 750,
                2 => 1500,
                3 => 3000,
                _ => 5000,
            };

            try
            {
                await Task.Delay(delayMs, watcherToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private static readonly (string Arch, string FileName)[] s_hookBinaryTargets =
    [
        ("x64", SandvisorConstants.HookX64DllFileName),
        ("x86", SandvisorConstants.HookX86DllFileName),
    ];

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

    internal async Task DeployHookBinariesBestEffortAsync(
        Guid runtimeVmId,
        string sandboxId,
        string? hookStagingDirectory,
        CancellationToken cancellationToken)
    {
        if (runtimeVmId == Guid.Empty)
        {
            return;
        }

        string resolvedStagingDir = string.IsNullOrWhiteSpace(hookStagingDirectory)
            ? GuestEnvironmentLayoutGenerator.GenerateHookStagingDirectory()
            : hookStagingDirectory.Trim();
        (string x64FileName, string x86FileName) =
            GuestEnvironmentLayoutGenerator.DeriveHookFileNames(resolvedStagingDir);

        for (int i = 0; i < s_hookBinaryTargets.Length; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            (string arch, string fileName) = s_hookBinaryTargets[i];
            string stagedFileName = string.Equals(arch, "x64", StringComparison.Ordinal)
                ? x64FileName
                : x86FileName;

            string? hostDllPath = TryLocateHostHookBinary(fileName);
            if (string.IsNullOrWhiteSpace(hostDllPath))
            {
                continue;
            }

            try
            {
                string fullPath = Path.GetFullPath(hostDllPath);
                if (!_guestControlClient.VerifyHostBinaryPublisherForHook(fullPath, fileName))
                {
                    continue;
                }

                byte[] rawBytes = await File.ReadAllBytesAsync(fullPath, cancellationToken).ConfigureAwait(false);
                byte[] strippedBytes = PeAuthenticodeStripper.StripAndPatchExportNameToBytes(
                    rawBytes,
                    stagedFileName);
                string strippedSha256 = Convert.ToHexStringLower(SHA256.HashData(strippedBytes));

                bool deployed = await _guestControlClient
                    .DeployHookBinaryAsync(
                        runtimeVmId,
                        arch,
                        strippedBytes,
                        strippedSha256,
                        hookStagingDirectory: resolvedStagingDir,
                        hookStagedFileName: stagedFileName,
                        cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
                if (deployed)
                {
                    LogHookBinaryDeployed(_logger, sandboxId, arch, strippedBytes.Length, strippedSha256);
                }
                else
                {
                    LogHookBinaryDeploySkipped(_logger, sandboxId, arch, "GuestAgent rejected or does not support DeployHookBinaries.");
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                LogHookBinaryDeploySkipped(_logger, sandboxId, arch, ex.Message);
            }
        }
    }

    private string? TryLocateHostHookBinary(string fileName)
    {
        string primaryCandidate = Path.Combine(_guestControlClient.HostBinaryDirectory, fileName);
        if (File.Exists(primaryCandidate))
        {
            return primaryCandidate;
        }

        // In unsigned local development builds, also probe src/Sandvisor.Hook/out/Release.
        if (!string.IsNullOrEmpty(_serviceSignerThumbprint) || _selfSignatureVerificationFailed)
        {
            return null;
        }

        string? current = _guestControlClient.HostBinaryDirectory;
        for (int depth = 0; depth < 8 && !string.IsNullOrWhiteSpace(current); depth++)
        {
            string directDevCandidate = Path.Combine(current, "src", "Sandvisor.Hook", "out", "Release", fileName);
            if (File.Exists(directDevCandidate))
            {
                return directDevCandidate;
            }

            string archSubdir = fileName.Contains("x86", StringComparison.OrdinalIgnoreCase) ? "x86" : "x64";
            string archDevCandidate = Path.Combine(current, "src", "Sandvisor.Hook", "out", "Release", archSubdir, fileName);
            if (File.Exists(archDevCandidate))
            {
                return archDevCandidate;
            }

            current = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(current));
        }

        return null;
    }

    internal void OnHostVpnNetworkEvent(string sandboxId, TelemetryNetworkEvent ev)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || ev is null)
        {
            return;
        }

        InvokeHostNetworkEventSinkBestEffort(sandboxId, ev);

        if (!IsOsNoiseNetworkEvent(ev)
            && _runningSessions.TryGetValue(sandboxId, out ActiveSandboxSession? session))
        {
            _ = session.IncrementHostNetworkObservedCount();
            if (!string.IsNullOrWhiteSpace(ev.DomainName))
            {
                _ = session.IncrementHostUserDomainNetworkObservedCount();
            }
        }
    }

    internal void OnHostWfpBlockedPacket(Guid endpointId, TelemetryNetworkEvent ev)
    {
        if (endpointId == Guid.Empty || ev is null)
        {
            return;
        }

        ActiveSandboxSession? matchedSession = null;
        foreach (ActiveSandboxSession candidate in _runningSessions.Values)
        {
            if (candidate.NetworkEndpoint?.EndpointId == endpointId)
            {
                matchedSession = candidate;
                break;
            }
        }

        if (matchedSession is null)
        {
            return;
        }

        InvokeHostNetworkEventSinkBestEffort(matchedSession.SandboxId, ev);
        if (!IsOsNoiseNetworkEvent(ev))
        {
            _ = matchedSession.IncrementHostNetworkObservedCount();
        }
    }

    private async Task<bool> IsHcsVmConfirmedRunningAsync(
        ActiveSandboxSession session,
        CancellationToken cancellationToken)
    {
        if (_isHcsVmRunningOverrideAsync is not null)
        {
            return await _isHcsVmRunningOverrideAsync(session, cancellationToken).ConfigureAwait(false);
        }

        if (session.SystemHandle.IsInvalid || session.SystemHandle.IsClosed)
        {
            return false;
        }

        try
        {
            HcsSystemProperties props = await _hcsComputeManager
                .QueryPropertiesAsync(session.SystemHandle, propertyTypes: null, cancellationToken)
                .ConfigureAwait(false);
            return string.Equals(props.State, "Running", StringComparison.OrdinalIgnoreCase);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return false;
        }
    }

    private async Task EvaluateHostNetworkMismatchAuditAsync(
        ActiveSandboxSession session,
        CancellationToken cancellationToken)
    {
        if (!session.IsTelemetryEnabled || session.IsTemplateMaintenance)
        {
            return;
        }

        ulong hcnEgressDeltaBytes = 0;
        if (session.NetworkEndpoint is not null && session.NetworkEndpoint.EndpointId != Guid.Empty)
        {
            HcnEndpointTrafficStats? stats = await _hcnNetworkManager
                .TryQueryEndpointTrafficStatsAsync(session.NetworkEndpoint.EndpointId, cancellationToken)
                .ConfigureAwait(false);
            if (stats is not null)
            {
                hcnEgressDeltaBytes = session.ComputeHcnEgressDeltaBytes(stats.BytesSent);
            }
        }

        long hostObserved = session.HostNetworkObservedCount;
        long hostUserDomainObserved = session.HostUserDomainNetworkObservedCount;

        if (session.AgentHealth != GuestAgentHealth.Healthy)
        {
            bool hasHostObservedTraffic = hostObserved >= NetworkMismatchMinHostEvents
                || hostUserDomainObserved >= NetworkMismatchMinHostUserDomainEvents
                || hcnEgressDeltaBytes >= NetworkMismatchMinHcnEgressBytes;

            if (!hasHostObservedTraffic)
            {
                _ = session.RecordNetworkMismatchObservation(isMismatch: false);
                return;
            }

            if (session.TryMarkNetworkMismatchSignalEmitted())
            {
                HandleTamperDetected(
                    session,
                    signalCode: "TelemetryMismatchTampering",
                    summary: "Host observed network egress while GuestAgent is unhealthy",
                    detail: string.Create(
                        CultureInfo.InvariantCulture,
                        $"HostObservedEvents={hostObserved}, HostUserDomainEvents={hostUserDomainObserved}, HcnEgressDeltaBytes={hcnEgressDeltaBytes}, AgentHealth={session.AgentHealth}."),
                    score: 100);
            }

            return;
        }

        // Never falsely flag a healthy sandbox for Windows OS background HCN bytes or WFP drops.
        // Only trigger for a healthy sandbox when HostVpnTunnelBridge observes non-OS user domain
        // traffic (>= 2 events) after boot grace while guest-reported network_events after this
        // boot's baseline sequence remain 0.
        if (hostUserDomainObserved < NetworkMismatchMinHostUserDomainEvents)
        {
            _ = session.RecordNetworkMismatchObservation(isMismatch: false);
            return;
        }

        if ((DateTimeOffset.UtcNow - session.StartedAtUtc) < s_networkAuditBootGracePeriod)
        {
            return;
        }

        long baselineSequence = session.BaselineGuestNetworkSequence;
        long guestReportedCount = _countGuestNetworkEventsAfterSequence?.Invoke(session.SandboxId, baselineSequence) ?? 0L;
        session.GuestNetworkReportedCount = guestReportedCount;

        if (guestReportedCount == 0)
        {
            int consecutiveMismatches = session.RecordNetworkMismatchObservation(isMismatch: true);
            if (consecutiveMismatches >= 2 && session.TryMarkNetworkMismatchSignalEmitted())
            {
                HandleTamperDetected(
                    session,
                    signalCode: "TelemetryMismatchTampering",
                    summary: "Host observed user domain network traffic unreported by GuestAgent ETW",
                    detail: string.Create(
                        CultureInfo.InvariantCulture,
                        $"HostUserDomainEvents={hostUserDomainObserved}, HostObservedEvents={hostObserved}, BaselineGuestNetworkSeq={baselineSequence}, GuestReportedNetworkEventsAfterBaseline=0."),
                    score: 100);
            }
        }
        else
        {
            _ = session.RecordNetworkMismatchObservation(isMismatch: false);
        }
    }

    private void HandleTamperDetected(
        ActiveSandboxSession session,
        string signalCode,
        string summary,
        string detail,
        int score)
    {
        bool newlyTampered = session.AgentHealth != GuestAgentHealth.Tampered;
        session.AgentHealth = GuestAgentHealth.Tampered;
        bool newlyHeld = session.TryActivateForensicHold(detail);

        InvokeHostSecuritySignalSinkBestEffort(
            session.SandboxId,
            new TelemetrySecuritySignal(
                Sequence: 0,
                TimestampUtc: DateTimeOffset.UtcNow,
                SignalCode: signalCode,
                Category: "Tamper",
                Severity: TelemetrySignalSeverity.Critical,
                TrustLevel: TelemetryTrustLevel.HostVerified,
                Score: Math.Clamp(score, 0, 100),
                Summary: summary,
                Detail: detail,
                ProcessName: null,
                ProcessId: 0,
                ProcessStartKey: 0,
                Source: TelemetrySource.HostAudit));

        if (newlyTampered)
        {
            LogHostTamperDetected(_logger, session.SandboxId, session.ComputeSystemId, signalCode, detail);
            _activityLog?.Record(
                ActivityCategory.Sandbox,
                ActivitySeverity.Error,
                SandvisorLocalizer.Format("Activity.ApiHookTamperDetected", session.Name),
                SandvisorLocalizer.Format("Activity.ApiHookTamperDetectedDetail", detail),
                session.SandboxId,
                titleKey: "Activity.ApiHookTamperDetected",
                titleArgs: [session.Name],
                detailKey: "Activity.ApiHookTamperDetectedDetail",
                detailArgs: [detail],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"vmId={session.ComputeSystemId}\nruntimeVmId={session.RuntimeVmId:D}\nsandboxId={session.SandboxId}\nsignalCode={signalCode}\ndetail={detail}"),
                ownerSid: session.IsTemplateMaintenance ? null : session.OwnerSid);
        }

        if (newlyHeld)
        {
            LogForensicHoldActivated(_logger, session.SandboxId, session.Name, detail);
            _activityLog?.Record(
                ActivityCategory.Sandbox,
                ActivitySeverity.Warning,
                SandvisorLocalizer.Format("Activity.ForensicHoldTriggered", session.Name),
                SandvisorLocalizer.Get("Activity.ForensicHoldTriggeredDetail"),
                session.SandboxId,
                titleKey: "Activity.ForensicHoldTriggered",
                titleArgs: [session.Name],
                detailKey: "Activity.ForensicHoldTriggeredDetail",
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"vmId={session.ComputeSystemId}\nsandboxId={session.SandboxId}\nreason={detail}"),
                ownerSid: session.IsTemplateMaintenance ? null : session.OwnerSid);
        }
    }

    private async Task<(string? HoldDir, string? EmergencyVmrsPath)> TryCaptureEmergencyForensicVmrsBestEffortAsync(
        ActiveSandboxSession session)
    {
        if (!session.CanSaveVmState
            || !HostEnvironmentService.IsRunningElevated()
            || session.SystemHandle.IsInvalid
            || session.SystemHandle.IsClosed
            || !session.TryMarkEmergencyVmrsCaptured())
        {
            return (null, null);
        }

        try
        {
            GuestControlClient.EnsureHostFreeSpaceReserve(
                _configStore.DataRootPath,
                GuestControlClient.MinHostFreeDiskReserveBytes);

            string holdDir = CreateForensicHoldDirectory(session.SandboxId);
            string vmrsPath = Path.Combine(holdDir, "emergency.vmrs");
            await _hcsComputeManager
                .SaveVmStateAsync(
                    session.SystemHandle,
                    session.ComputeSystemId,
                    vmrsPath,
                    profile: null,
                    CancellationToken.None)
                .ConfigureAwait(false);
            LogEmergencyVmrsCaptured(_logger, session.SandboxId, vmrsPath);
            return (holdDir, vmrsPath);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogForensicHoldOperationWarning(_logger, session.SandboxId, "emergency-vmrs-capture", ex);
            return (null, null);
        }
    }

    private async Task CompleteForensicHoldTeardownBestEffortAsync(
        ActiveSandboxSession session,
        bool preserveEphemeralArtifacts,
        string? existingHoldDir,
        string? emergencyVmrsPath)
    {
        // Flush/close SQLite first so offline queries and preservation copies see clean state.
        InvokeTelemetrySandboxStoppedBestEffort(session.SandboxId);

        // Run best-effort offline VHDX + pure-C# REGF dirty-hive + GuestAgent binary SHA-256 verification.
        if (!string.IsNullOrWhiteSpace(session.VhdxPath)
            && File.Exists(session.VhdxPath)
            && HostEnvironmentService.IsRunningElevated())
        {
            await RunPostExitForensicOfflineAuditBestEffortAsync(session).ConfigureAwait(false);
            // Re-flush SQLite after emitting any post-exit HostVerified Critical signals.
            InvokeTelemetrySandboxStoppedBestEffort(session.SandboxId);
        }

        if (!preserveEphemeralArtifacts)
        {
            return;
        }

        try
        {
            string holdDir = !string.IsNullOrWhiteSpace(existingHoldDir) && Directory.Exists(existingHoldDir)
                ? existingHoldDir
                : CreateForensicHoldDirectory(session.SandboxId);

            if (!string.IsNullOrWhiteSpace(session.VhdxPath) && File.Exists(session.VhdxPath))
            {
                string destVhdx = Path.Combine(holdDir, Path.GetFileName(session.VhdxPath));
                File.Move(session.VhdxPath, destVhdx, overwrite: true);
            }

            if (!string.IsNullOrWhiteSpace(session.VmgsPath) && File.Exists(session.VmgsPath))
            {
                string destVmgs = Path.Combine(holdDir, Path.GetFileName(session.VmgsPath));
                File.Move(session.VmgsPath, destVmgs, overwrite: true);
            }

            string telemetryDbPath = SandboxTelemetryDatabase.GetDatabasePath(_configStore.DataRootPath, session.SandboxId);
            if (File.Exists(telemetryDbPath))
            {
                string destDb = Path.Combine(holdDir, Path.GetFileName(telemetryDbPath));
                File.Copy(telemetryDbPath, destDb, overwrite: true);
            }

            string manifestPath = Path.Combine(holdDir, "forensic-hold.txt");
            string manifest = string.Create(
                CultureInfo.InvariantCulture,
                $"SandboxId={session.SandboxId}\nSandboxName={session.Name}\nCapturedAtUtc={DateTimeOffset.UtcNow:O}\nReason={session.ForensicHoldReason ?? "Tamper detected"}\nEmergencyVmrs={emergencyVmrsPath ?? "(none)"}\n");
            await File.WriteAllTextAsync(manifestPath, manifest, s_utf8NoBom, CancellationToken.None)
                .ConfigureAwait(false);

            EnforceForensicHoldQuota(Path.Combine(_configStore.DataRootPath, ForensicHoldDirectoryName));
            LogForensicHoldPreserved(_logger, session.SandboxId, holdDir);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogForensicHoldOperationWarning(_logger, session.SandboxId, "preserve-artifacts", ex);
        }
    }

    private async Task RunPostExitForensicOfflineAuditBestEffortAsync(ActiveSandboxSession session)
    {
        try
        {
            string? expectedAgentSha256 = await _guestControlClient
                .TryGetExpectedHostAgentSha256Async(CancellationToken.None)
                .ConfigureAwait(false);
            string guestAgentServiceName = BaseImageBuilder.ResolveGuestAgentServiceName(session.Template, session.BaseImage);
            string? hookStagingDirectory = session.HookStagingDirectory;
            if (string.IsNullOrWhiteSpace(hookStagingDirectory)
                && session.LifecycleMode == LifecycleMode.Persistent)
            {
                SandboxProfile? persistedProfile = await _configStore
                    .GetSandboxAsync(session.SandboxId, CancellationToken.None)
                    .ConfigureAwait(false);
                hookStagingDirectory = persistedProfile?.HookStagingDirectory;
            }

            IReadOnlyList<string> exclusionPrefixes =
                GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(
                    session.Template,
                    session.BaseImage,
                    hookStagingDirectory);
            Dictionary<string, CopiedInBaselineEntry>? copiedInBaselineFiles =
                _tryGetCopiedInBaselineFiles?.Invoke(session.SandboxId);

            var differ = new VhdxOfflineDiffer();
            OfflineDiffResult diff = await differ.ScanVhdxDiffAsync(
                activeVhdxPath: session.VhdxPath,
                templateVhdxPath: session.Template?.VhdxPath,
                createdAfterUtc: session.StartedAtUtc,
                additionalExcludedPrefixes: exclusionPrefixes,
                copiedInBaselineFiles: copiedInBaselineFiles,
                guestAgentExecutablePath: session.GuestAgentExecutablePath,
                expectedGuestAgentSha256: expectedAgentSha256,
                guestAgentServiceName: guestAgentServiceName,
                includeRegistryDiff: true,
                cancellationToken: CancellationToken.None).ConfigureAwait(false);

            if (diff.GuestAgentBinaryTampered)
            {
                InvokeHostSecuritySignalSinkBestEffort(
                    session.SandboxId,
                    new TelemetrySecuritySignal(
                        Sequence: 0,
                        TimestampUtc: DateTimeOffset.UtcNow,
                        SignalCode: "GuestAgentBinaryTamperedOnDisk",
                        Category: "Tamper",
                        Severity: TelemetrySignalSeverity.Critical,
                        TrustLevel: TelemetryTrustLevel.HostVerified,
                        Score: 100,
                        Summary: "GuestAgent executable tampered or missing on offline sandbox disk",
                        Detail: diff.GuestAgentBinaryTamperDetail,
                        ProcessName: null,
                        ProcessId: 0,
                        ProcessStartKey: 0,
                        Source: TelemetrySource.HostAudit));
            }

            bool hasPersistenceChanges = diff.GuestAgentServiceTampered
                || (diff.RegistryChanges is { Count: > 0 }
                    && diff.RegistryChanges.Any(static e => e.IsPersistence && e.Action is "Added" or "Modified" or "Deleted"));
            if (hasPersistenceChanges)
            {
                int changeCount = diff.RegistryChanges?.Count ?? 0;
                string detail = diff.GuestAgentServiceTampered
                    ? (diff.GuestAgentServiceTamperDetail ?? "GuestAgent service tampered in offline SYSTEM hive.")
                    : string.Create(
                        CultureInfo.InvariantCulture,
                        $"Detected {changeCount} offline registry persistence change(s) in guest hives (first: {diff.RegistryChanges![0].Action} {diff.RegistryChanges[0].KeyPath}\\{diff.RegistryChanges[0].ValueName ?? "(Key)"}).");

                InvokeHostSecuritySignalSinkBestEffort(
                    session.SandboxId,
                    new TelemetrySecuritySignal(
                        Sequence: 0,
                        TimestampUtc: DateTimeOffset.UtcNow,
                        SignalCode: "OfflinePersistenceMismatch",
                        Category: "Persistence",
                        Severity: TelemetrySignalSeverity.Critical,
                        TrustLevel: TelemetryTrustLevel.HostVerified,
                        Score: 95,
                        Summary: "Offline registry hive audit detected hidden persistence or agent service tampering",
                        Detail: detail,
                        ProcessName: null,
                        ProcessId: 0,
                        ProcessStartKey: 0,
                        Source: TelemetrySource.HostAudit));
            }

            if (diff.Files.Count > 0)
            {
                int unreportedCount = _countUnreportedOfflineFiles?.Invoke(session.SandboxId, diff.Files)
                    ?? diff.Files.Count;
                if (unreportedCount > 0)
                {
                    InvokeHostSecuritySignalSinkBestEffort(
                        session.SandboxId,
                        new TelemetrySecuritySignal(
                            Sequence: 0,
                            TimestampUtc: DateTimeOffset.UtcNow,
                            SignalCode: "SilentArtifactMismatchTampering",
                            Category: "Tamper",
                            Severity: TelemetrySignalSeverity.Critical,
                            TrustLevel: TelemetryTrustLevel.HostVerified,
                            Score: 95,
                            Summary: "Offline VHDX diff detected disk artifacts never reported by GuestAgent telemetry",
                            Detail: string.Create(
                                CultureInfo.InvariantCulture,
                                $"Offline diff found {unreportedCount} unreported file(s) out of {diff.Files.Count} disk change(s) (sample: {diff.Files[0].Path})."),
                            ProcessName: null,
                            ProcessId: 0,
                            ProcessStartKey: 0,
                            Source: TelemetrySource.HostAudit));
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogForensicHoldOperationWarning(_logger, session.SandboxId, "offline-forensic-audit", ex);
        }
    }

    internal string CreateForensicHoldDirectory(string sandboxId)
    {
        string forensicRoot = Path.Combine(_configStore.DataRootPath, ForensicHoldDirectoryName);
        _ = DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
            forensicRoot,
            quarantineUntrustedExisting: false,
            takeOwnershipIfExistingRealDirectory: false);
        Directory.CreateDirectory(forensicRoot);

        EnforceForensicHoldQuota(forensicRoot, reserveSlotForIncoming: true);

        string safeId = DiagnosticLogPaths.SanitizeFileToken(sandboxId, "sandbox");
        string stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss-fff", CultureInfo.InvariantCulture);
        string holdDir = Path.Combine(forensicRoot, $"{safeId}-{stamp}");
        Directory.CreateDirectory(holdDir);
        return holdDir;
    }

    internal static void EnforceForensicHoldQuota(string forensicRoot, bool reserveSlotForIncoming = false)
    {
        if (string.IsNullOrWhiteSpace(forensicRoot) || !Directory.Exists(forensicRoot))
        {
            return;
        }

        int maxAllowedCount = reserveSlotForIncoming ? Math.Max(0, MaxForensicHoldEntries - 1) : MaxForensicHoldEntries;
        try
        {
            var entries = new List<(string DirPath, DateTime CreatedUtc, long SizeBytes)>();
            long totalBytes = 0;

            foreach (string dir in Directory.EnumerateDirectories(forensicRoot))
            {
                if (DirectoryAclHelper.IsDirectoryReparsePoint(dir))
                {
                    continue;
                }

                long dirBytes = ComputeDirectorySizeSafe(dir);
                DateTime createdUtc = Directory.GetCreationTimeUtc(dir);
                entries.Add((dir, createdUtc, dirBytes));
                totalBytes += dirBytes;
            }

            if (entries.Count <= maxAllowedCount && totalBytes <= MaxForensicHoldTotalBytes)
            {
                return;
            }

            // Oldest first eviction.
            entries.Sort(static (left, right) => left.CreatedUtc.CompareTo(right.CreatedUtc));

            int remaining = entries.Count;
            for (int i = 0; i < entries.Count; i++)
            {
                if (remaining <= maxAllowedCount && totalBytes <= MaxForensicHoldTotalBytes)
                {
                    break;
                }

                try
                {
                    Directory.Delete(entries[i].DirPath, recursive: true);
                    totalBytes = Math.Max(0L, totalBytes - entries[i].SizeBytes);
                    remaining--;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Skip locked hold directory; retry on next quota pass.
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best-effort forensic hold quota enforcement.
        }
    }

    private static long ComputeDirectorySizeSafe(string dirPath)
    {
        long total = 0;
        try
        {
            var options = new EnumerationOptions
            {
                AttributesToSkip = FileAttributes.ReparsePoint,
                IgnoreInaccessible = true,
                RecurseSubdirectories = true,
            };
            foreach (string file in Directory.EnumerateFiles(dirPath, "*", options))
            {
                try
                {
                    var fi = new FileInfo(file);
                    if ((fi.Attributes & FileAttributes.ReparsePoint) == 0)
                    {
                        total += Math.Max(0L, fi.Length);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }

        return total;
    }

    internal static bool IsOsNoiseNetworkEvent(TelemetryNetworkEvent ev)
    {
        if (ev.RemotePort is 67 or 68 or 123 or 5353 or 5355)
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(ev.RemoteEndpoint))
        {
            string ep = ev.RemoteEndpoint.Trim();
            if (ep.Equals("255.255.255.255", StringComparison.Ordinal)
                || ep.StartsWith("127.", StringComparison.Ordinal)
                || ep.Equals("::1", StringComparison.Ordinal)
                || ep.StartsWith("224.", StringComparison.Ordinal)
                || ep.StartsWith("239.", StringComparison.Ordinal)
                || ep.StartsWith("ff", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        if (!string.IsNullOrWhiteSpace(ev.DomainName))
        {
            string domain = ev.DomainName.Trim().TrimEnd('.');
            if (domain.Equals("www.msftconnecttest.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("msftconnecttest.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("dns.msftncsi.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("www.msftncsi.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("time.windows.com", StringComparison.OrdinalIgnoreCase)
                || domain.EndsWith(".windowsupdate.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("windowsupdate.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("ctldl.windowsupdate.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("wpad", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private void InvokeHostNetworkEventSinkBestEffort(string sandboxId, TelemetryNetworkEvent ev)
    {
        try
        {
            _recordHostNetworkEvent?.Invoke(sandboxId, ev);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, sandboxId, "host-network-event", ex);
        }
    }

    private void InvokeHostSecuritySignalSinkBestEffort(string sandboxId, TelemetrySecuritySignal signal)
    {
        try
        {
            _recordHostSecuritySignal?.Invoke(sandboxId, signal);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, sandboxId, "host-security-signal", ex);
        }
    }

    private void RecordGuestAgentRecoveredActivity(
        ActiveSandboxSession session,
        bool restarted,
        string? agentInstanceId)
    {
        _activityLog?.Record(
            ActivityCategory.Sandbox,
            ActivitySeverity.Info,
            SandvisorLocalizer.Format("Activity.GuestAgentRecovered", session.Name),
            SandvisorLocalizer.Get("Activity.GuestAgentRecoveredDetail"),
            session.SandboxId,
            titleKey: "Activity.GuestAgentRecovered",
            titleArgs: [session.Name],
            detailKey: "Activity.GuestAgentRecoveredDetail",
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"vmId={session.ComputeSystemId}\nruntimeVmId={session.RuntimeVmId:D}\nsandboxId={session.SandboxId}\nrestarted={restarted}\nagentInstanceId={agentInstanceId ?? "(none)"}"),
            ownerSid: session.IsTemplateMaintenance ? null : session.OwnerSid);
    }

    private void InvokeTelemetryCleanupBestEffort(string sandboxId)
    {
        try
        {
            _onSandboxTelemetryCleanup?.Invoke(sandboxId);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            // Best-effort cleanup of ephemeral telemetry database on teardown.
            LogTelemetryCleanupWarning(_logger, sandboxId, ex);
        }
    }

    private void InvokeTelemetrySandboxStoppedBestEffort(string sandboxId)
    {
        try
        {
            _onSandboxStopped?.Invoke(sandboxId);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, sandboxId, "stopped", ex);
        }
    }

    private void InvokeTelemetryAgentRestartedBestEffort(string sandboxId, string? newAgentInstanceId)
    {
        try
        {
            _onAgentRestarted?.Invoke(sandboxId, newAgentInstanceId);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, sandboxId, "agent-restarted", ex);
        }
    }

    private void InvokeTelemetryCopiedInFilesBestEffort(
        string sandboxId,
        string? sandboxName,
        string? ownerSid,
        IReadOnlyList<CopiedInBaselineFile> files)
    {
        try
        {
            _onCopiedInFilesRecorded?.Invoke(sandboxId, sandboxName, ownerSid, files);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, sandboxId, "copied-in-files", ex);
        }
    }

    private static HashSet<string> CreateSeededDropEntryNames(
        List<PlannedShareMount> plannedMounts,
        List<PlannedSingleCopyFile> plannedCopies,
        string guestDropFolder,
        List<PlannedDirectoryCopy>? plannedDirectoryCopies = null,
        List<PlannedVirtualFileMount>? plannedVirtualMounts = null)
    {
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string normalizedDropFolder = Path.TrimEndingDirectorySeparator(guestDropFolder.Trim());

        for (int i = 0; i < plannedMounts.Count; i++)
        {
            TryAddMatchingLeafName(plannedMounts[i].GuestMountPoint, normalizedDropFolder, used);
        }

        for (int i = 0; i < plannedCopies.Count; i++)
        {
            TryAddMatchingLeafName(plannedCopies[i].GuestDestinationPath, normalizedDropFolder, used);
        }

        if (plannedDirectoryCopies is { Count: > 0 })
        {
            for (int i = 0; i < plannedDirectoryCopies.Count; i++)
            {
                TryAddMatchingLeafName(plannedDirectoryCopies[i].GuestDestinationRoot, normalizedDropFolder, used);
            }
        }

        if (plannedVirtualMounts is { Count: > 0 })
        {
            for (int i = 0; i < plannedVirtualMounts.Count; i++)
            {
                TryAddMatchingLeafName(plannedVirtualMounts[i].GuestMountPoint, normalizedDropFolder, used);
            }
        }

        return used;
    }

    private static HashSet<string> CreateSeededDropEntryNames(
        IReadOnlyList<string> occupiedMountPoints,
        IReadOnlyList<string> deliveredDropPaths,
        string guestDropFolder)
    {
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string normalizedDropFolder = Path.TrimEndingDirectorySeparator(guestDropFolder.Trim());

        AddMatchingLeafNames(occupiedMountPoints, normalizedDropFolder, used);
        AddMatchingLeafNames(deliveredDropPaths, normalizedDropFolder, used);

        return used;
    }

    private static void AddMatchingLeafNames(
        IReadOnlyList<string> guestPaths,
        string normalizedDropFolder,
        HashSet<string> used)
    {
        for (int i = 0; i < guestPaths.Count; i++)
        {
            TryAddMatchingLeafName(guestPaths[i], normalizedDropFolder, used);
        }
    }

    private static void TryAddMatchingLeafName(
        string guestPath,
        string normalizedDropFolder,
        HashSet<string> used)
    {
        if (string.IsNullOrWhiteSpace(guestPath))
        {
            return;
        }

        string entryPath = Path.TrimEndingDirectorySeparator(guestPath.Trim());
        string? parentDir = Path.GetDirectoryName(entryPath);
        if (!string.IsNullOrWhiteSpace(parentDir)
            && string.Equals(
                Path.TrimEndingDirectorySeparator(parentDir),
                normalizedDropFolder,
                StringComparison.OrdinalIgnoreCase))
        {
            string leaf = Path.GetFileName(entryPath);
            if (!string.IsNullOrWhiteSpace(leaf))
            {
                used.Add(leaf);
            }
        }
    }

    private static GuestLaunchDescriptor BuildGuestLaunchDescriptor(
        string hostTargetPath,
        bool isDirectory,
        string guestRootFolder,
        string? arguments,
        string? guestFileNameOverride = null)
    {
        if (isDirectory)
        {
            return new GuestLaunchDescriptor(
                ExecutablePath: ExplorerExecutablePath,
                FilePath: null,
                WorkingDirectory: guestRootFolder,
                Arguments: $"\"{guestRootFolder}\"");
        }

        string fileName = !string.IsNullOrWhiteSpace(guestFileNameOverride)
            ? guestFileNameOverride
            : Path.GetFileName(hostTargetPath);
        string guestTargetPath = Path.Combine(guestRootFolder, fileName);
        string extension = Path.GetExtension(fileName);

        bool isDirectExecutable = string.Equals(extension, ".exe", StringComparison.OrdinalIgnoreCase)
            || string.Equals(extension, ".com", StringComparison.OrdinalIgnoreCase);

        if (isDirectExecutable)
        {
            return new GuestLaunchDescriptor(
                ExecutablePath: guestTargetPath,
                FilePath: null,
                WorkingDirectory: guestRootFolder,
                Arguments: arguments);
        }

        return new GuestLaunchDescriptor(
            ExecutablePath: null,
            FilePath: guestTargetPath,
            WorkingDirectory: guestRootFolder,
            Arguments: arguments);
    }

    private static void CollectSingleCopyFiles(
        SharedFolderRule rule,
        string defaultDropFolder,
        List<PlannedSingleCopyFile> plannedCopies,
        CallerIdentityInfo? caller = null)
    {
        bool hasExplicitGuestPath = !string.IsNullOrWhiteSpace(rule.GuestMountPath);
        string destinationBase = hasExplicitGuestPath
            ? rule.GuestMountPath!.Trim()
            : defaultDropFolder;

        string validatedHostPath = caller is not null
            ? PipeSecurityHelper.ValidateCallerHostPathSyntax(rule.HostPath)
            : Path.GetFullPath(rule.HostPath);

        void Collect()
        {
            if (File.Exists(validatedHostPath))
            {
                string fileName = Path.GetFileName(validatedHostPath);
                plannedCopies.Add(new PlannedSingleCopyFile(
                    validatedHostPath,
                    Path.Combine(destinationBase, fileName),
                    hasExplicitGuestPath));
                return;
            }

            if (!Directory.Exists(validatedHostPath))
            {
                return;
            }

            foreach (string file in Directory.EnumerateFiles(validatedHostPath, "*", SearchOption.AllDirectories))
            {
                string relative = Path.GetRelativePath(validatedHostPath, file);
                plannedCopies.Add(new PlannedSingleCopyFile(
                    file,
                    Path.Combine(destinationBase, relative),
                    hasExplicitGuestPath));
            }
        }

        if (caller is not null)
        {
            PipeSecurityHelper.RunAsCaller(caller, Collect);
        }
        else
        {
            Collect();
        }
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
    }

    private async Task DeleteEndpointBestEffortAsync(Guid endpointId)
    {
        try
        {
            await _hcnNetworkManager
                .DeleteEndpointAsync(endpointId, CancellationToken.None)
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

    private static BaseImageRecord? FindBaseImage(SandvisorStateDocument state, string baseImageId)
    {
        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            if (string.Equals(state.BaseImages[i].Id, baseImageId, StringComparison.OrdinalIgnoreCase))
            {
                return state.BaseImages[i];
            }
        }

        return null;
    }

    private static SoftwareTemplateRecord? FindTemplate(SandvisorStateDocument state, string templateId)
    {
        for (int i = 0; i < state.Templates.Count; i++)
        {
            if (string.Equals(state.Templates[i].Id, templateId, StringComparison.OrdinalIgnoreCase))
            {
                return state.Templates[i];
            }
        }

        return null;
    }

    private static SoftwareTemplateRecord? ResolveTemplate(
        SandvisorStateDocument state,
        string? requestedTemplateId,
        string? callerSid = null)
    {
        if (!string.IsNullOrWhiteSpace(requestedTemplateId))
        {
            return FindTemplate(state, requestedTemplateId);
        }

        IReadOnlyList<SoftwareTemplateRecord> compatibleSealed =
            GuestEnvironmentCompatibility.GetCompatibleSealedTemplates(state);
        if (compatibleSealed.Count == 0)
        {
            return null;
        }

        SandvisorGlobalSettings effectiveSettings = state.GetEffectiveSettingsForUser(callerSid);
        if (!string.IsNullOrWhiteSpace(effectiveSettings.DefaultTemplateId))
        {
            for (int i = 0; i < compatibleSealed.Count; i++)
            {
                if (string.Equals(
                    compatibleSealed[i].Id,
                    effectiveSettings.DefaultTemplateId,
                    StringComparison.OrdinalIgnoreCase))
                {
                    return compatibleSealed[i];
                }
            }
        }

        return compatibleSealed[0];
    }

    private static SandboxProfile? FindSandbox(SandvisorStateDocument state, string sandboxId)
    {
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            if (string.Equals(state.Sandboxes[i].Id, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return state.Sandboxes[i];
            }
        }

        return null;
    }

    internal static string DeriveDisplayName(IReadOnlyList<string> targetPaths, string fallbackTemplateName)
    {
        if (targetPaths.Count == 0)
        {
            return fallbackTemplateName;
        }

        string trimmed = Path.TrimEndingDirectorySeparator(targetPaths[0]);
        string leaf = Path.GetFileName(trimmed);
        if (string.IsNullOrWhiteSpace(leaf))
        {
            return targetPaths.Count > 1
                ? string.Create(CultureInfo.InvariantCulture, $"{fallbackTemplateName} (+{targetPaths.Count - 1})")
                : fallbackTemplateName;
        }

        return targetPaths.Count > 1
            ? string.Create(CultureInfo.InvariantCulture, $"{leaf} (+{targetPaths.Count - 1})")
            : leaf;
    }

    [LoggerMessage(
        EventId = 2008,
        Level = LogLevel.Information,
        Message = "Sandbox {SandboxId} started (vm={ComputeSystemId}, mode={LifecycleMode}, fromStandby={FromStandby}, rdpPort={LocalPort}).")]
    private static partial void LogSandboxStarted(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        LifecycleMode lifecycleMode,
        bool fromStandby,
        int localPort);

    [LoggerMessage(
        EventId = 2009,
        Level = LogLevel.Information,
        Message = "Sandbox {SandboxId} stopped (mode={LifecycleMode}).")]
    private static partial void LogSandboxStopped(ILogger logger, string sandboxId, LifecycleMode lifecycleMode);

    [LoggerMessage(
        EventId = 2010,
        Level = LogLevel.Information,
        Message = "Guest process tree exited in sandbox {SandboxId} (mode={LifecycleMode}); initiating automatic teardown.")]
    private static partial void LogProcessTreeExited(ILogger logger, string sandboxId, LifecycleMode lifecycleMode);

    private void RecordExternalVmExit(ActiveSandboxSession session, string? exitEventData)
    {
        string summary = string.IsNullOrWhiteSpace(exitEventData)
            ? "none"
            : DiagnosticExceptionFormatter.TruncateSingleLine(exitEventData, 1024);

        bool looksAbnormal = !string.IsNullOrWhiteSpace(exitEventData)
            && (exitEventData.Contains("Error", StringComparison.OrdinalIgnoreCase)
                || exitEventData.Contains("Crash", StringComparison.OrdinalIgnoreCase)
                || exitEventData.Contains("Fault", StringComparison.OrdinalIgnoreCase)
                || exitEventData.Contains("Unexpected", StringComparison.OrdinalIgnoreCase));

        if (looksAbnormal)
        {
            LogVmExitedExternallyAbnormal(_logger, session.SandboxId, session.ComputeSystemId, summary);
        }
        else
        {
            LogVmExitedExternally(_logger, session.SandboxId, session.ComputeSystemId, summary);
        }
    }

    [LoggerMessage(
        EventId = 2011,
        Level = LogLevel.Information,
        Message = "Sandbox {SandboxId} VM {ComputeSystemId} exited externally (exitData={ExitData}); cleaning up resources.")]
    private static partial void LogVmExitedExternally(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        string exitData);

    [LoggerMessage(
        EventId = 2049,
        Level = LogLevel.Warning,
        Message = "Sandbox {SandboxId} VM {ComputeSystemId} exited externally with abnormal HCS payload (exitData={ExitData}); cleaning up resources.")]
    private static partial void LogVmExitedExternallyAbnormal(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        string exitData);

    [LoggerMessage(
        EventId = 2012,
        Level = LogLevel.Warning,
        Message = "Graceful shutdown timed out for VM {ComputeSystemId}; terminating compute system.")]
    private static partial void LogGracefulShutdownTimeout(ILogger logger, string computeSystemId);

    [LoggerMessage(
        EventId = 2013,
        Level = LogLevel.Warning,
        Message = "Graceful shutdown failed for VM {ComputeSystemId}; falling back to terminate.")]
    private static partial void LogGracefulShutdownFallback(ILogger logger, string computeSystemId, Exception exception);

    [LoggerMessage(
        EventId = 2014,
        Level = LogLevel.Warning,
        Message = "Lifecycle watcher for sandbox {SandboxId} encountered an error.")]
    private static partial void LogWatcherError(ILogger logger, string sandboxId, Exception exception);

    [LoggerMessage(
        EventId = 2015,
        Level = LogLevel.Warning,
        Message = "Error stopping sandbox {SandboxId} during service shutdown.")]
    private static partial void LogShutdownCleanupError(ILogger logger, string sandboxId, Exception exception);

    [LoggerMessage(
        EventId = 2021,
        Level = LogLevel.Warning,
        Message = "GuestAgent upgrade check did not complete for sandbox {SandboxId} (vm={RuntimeVmId}, target=v{ExpectedVersion}); continuing with existing agent.")]
    private static partial void LogGuestAgentUpgradeIncomplete(
        ILogger logger,
        string sandboxId,
        Guid runtimeVmId,
        string expectedVersion);

    [LoggerMessage(
        EventId = 2022,
        Level = LogLevel.Warning,
        Message = "No partitionable host GPUs found for sandbox {SandboxId} (requested={RequestedGpuMode}); degrading to software rendering without GPU-PV.")]
    private static partial void LogColdBootGpuDegraded(
        ILogger logger,
        string sandboxId,
        GpuMode requestedGpuMode);

    [LoggerMessage(
        EventId = 2040,
        Level = LogLevel.Warning,
        Message = "Failed to build shared read-only GPU driver cache VHDX for sandbox {SandboxId}; degrading to software rendering.")]
    private static partial void LogGpuCacheBuildFailed(
        ILogger logger,
        string sandboxId,
        Exception exception);

    [LoggerMessage(
        EventId = 2041,
        Level = LogLevel.Information,
        Message = "GPU-PV verified inside sandbox {SandboxId} (vm={ComputeSystemId}): {Detail}.")]
    private static partial void LogGpuPvVerified(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        string detail);

    [LoggerMessage(
        EventId = 2042,
        Level = LogLevel.Warning,
        Message = "GPU-PV verification did not confirm ready vrd.inf inside sandbox {SandboxId} (vm={ComputeSystemId}): {Detail}.")]
    private static partial void LogGpuPvVerifyIncomplete(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        string detail);

    [LoggerMessage(
        EventId = 2043,
        Level = LogLevel.Warning,
        Message = "GPU-PV runtime bring-up failed for sandbox {SandboxId} (vm={ComputeSystemId}); continuing with software rendering.")]
    private static partial void LogGpuBringUpDegraded(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        Exception exception);

    [LoggerMessage(
        EventId = 2044,
        Level = LogLevel.Debug,
        Message = "Best-effort dangling HostDriverStore cleanup skipped for GPU-OFF sandbox {SandboxId}.")]
    private static partial void LogGpuCleanupBestEffortWarning(
        ILogger logger,
        string sandboxId,
        Exception exception);

    [LoggerMessage(
        EventId = 2023,
        Level = LogLevel.Warning,
        Message = "Saved-state restore failed for sandbox {SandboxId} (vm={ComputeSystemId}, path={SavedStatePath}); clearing stale saved state and retrying cold boot.")]
    private static partial void LogSavedStateRestoreFallback(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        string savedStatePath,
        Exception exception);

    [LoggerMessage(
        EventId = 2024,
        Level = LogLevel.Debug,
        Message = "Booting sandbox {SandboxId} (vm={ComputeSystemId}, fromStandby={FromStandby}, restoreSavedState={RestoreSavedState}, network={NetworkMode}, gpu={EffectiveGpuMode}, hasGpuPv={HasGpuPv}, plan9Mounts={MountCount}, copies={CopyCount}).")]
    private static partial void LogSandboxBootPlan(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        bool fromStandby,
        bool restoreSavedState,
        NetworkIsolationMode networkMode,
        GpuMode effectiveGpuMode,
        bool hasGpuPv,
        int mountCount,
        int copyCount);

    [LoggerMessage(
        EventId = 2025,
        Level = LogLevel.Error,
        Message = "Sandbox launch failed for {SandboxId} ('{SandboxName}', bootPath={BootPath}).")]
    private static partial void LogSandboxLaunchFailed(
        ILogger logger,
        string sandboxId,
        string sandboxName,
        string bootPath,
        Exception exception);

    [LoggerMessage(
        EventId = 2026,
        Level = LogLevel.Error,
        Message = "Template maintenance failed for template {TemplateId} ('{TemplateName}').")]
    private static partial void LogTemplateMaintenanceFailed(
        ILogger logger,
        string templateId,
        string templateName,
        Exception exception);

    [LoggerMessage(
        EventId = 2027,
        Level = LogLevel.Error,
        Message = "Saving VM state failed for sandbox {SandboxId} (path='{SaveStatePath}').")]
    private static partial void LogSaveStateFailed(
        ILogger logger,
        string sandboxId,
        string saveStatePath,
        Exception exception);

    [LoggerMessage(
        EventId = 2028,
        Level = LogLevel.Warning,
        Message = "Failed to terminate VM {ComputeSystemId} during launch rollback for sandbox {SandboxId}.")]
    private static partial void LogLaunchRollbackTerminateWarning(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        Exception exception);

    [LoggerMessage(
        EventId = 2029,
        Level = LogLevel.Warning,
        Message = "Warm standby reconciliation after maintenance teardown for '{SandboxId}' failed.")]
    private static partial void LogMaintenanceReconcileWarning(
        ILogger logger,
        string sandboxId,
        Exception exception);

    [LoggerMessage(
        EventId = 2030,
        Level = LogLevel.Warning,
        Message = "Best-effort template sealing failed after maintenance stop for '{TemplateId}'.")]
    private static partial void LogMaintenanceSealBestEffortFailed(
        ILogger logger,
        string templateId,
        Exception exception);

    [LoggerMessage(
        EventId = 2031,
        Level = LogLevel.Warning,
        Message = "Timed out waiting for exclusive VHDX access on '{VhdxPath}' (template='{TemplateName}').{ActiveVmDetail}")]
    private static partial void LogVhdxExclusiveAccessTimedOut(
        ILogger logger,
        string vhdxPath,
        string templateName,
        string activeVmDetail);

    [LoggerMessage(
        EventId = 2032,
        Level = LogLevel.Debug,
        Message = "Failed to enumerate active HCS compute systems while diagnosing lock on '{VhdxPath}'.")]
    private static partial void LogVhdxLockEnumerationFailed(
        ILogger logger,
        string vhdxPath,
        Exception exception);

    [LoggerMessage(
        EventId = 2033,
        Level = LogLevel.Debug,
        Message = "Reused running sandbox {SandboxId} (vm={ComputeSystemId}) for {TargetCount} target(s).")]
    private static partial void LogSessionReused(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        int targetCount);

    [LoggerMessage(
        EventId = 2034,
        Level = LogLevel.Warning,
        Message = "Telemetry poll for running sandbox {SandboxId} failed.")]
    private static partial void LogTelemetryPollWarning(
        ILogger logger,
        string sandboxId,
        Exception exception);

    [LoggerMessage(
        EventId = 2035,
        Level = LogLevel.Warning,
        Message = "Ephemeral telemetry cleanup failed for sandbox {SandboxId}.")]
    private static partial void LogTelemetryCleanupWarning(
        ILogger logger,
        string sandboxId,
        Exception exception);

    [LoggerMessage(
        EventId = 2036,
        Level = LogLevel.Warning,
        Message = "Best-effort HCN endpoint deletion failed for endpoint {EndpointId}.")]
    private static partial void LogEndpointDeleteWarning(
        ILogger logger,
        Guid endpointId,
        Exception exception);

    [LoggerMessage(
        EventId = 2037,
        Level = LogLevel.Debug,
        Message = "Persisted GuestAgent diagnostics for sandbox {SandboxId} (reason={Reason}, path='{LogPath}', chars={CharCount}).")]
    private static partial void LogGuestDiagnosticsPersisted(
        ILogger logger,
        string sandboxId,
        string reason,
        string logPath,
        int charCount);

    [LoggerMessage(
        EventId = 2038,
        Level = LogLevel.Warning,
        Message = "Failed to pull GuestAgent diagnostics for sandbox {SandboxId} (vm={RuntimeVmId}, reason={Reason}).")]
    private static partial void LogGuestDiagnosticsPullError(
        ILogger logger,
        string sandboxId,
        Guid runtimeVmId,
        string reason,
        Exception exception);

    [LoggerMessage(
        EventId = 2039,
        Level = LogLevel.Warning,
        Message = "Failed to persist GuestAgent diagnostics for sandbox {SandboxId} to '{LogPath}'.")]
    private static partial void LogGuestDiagnosticsPersistFailed(
        ILogger logger,
        string sandboxId,
        string logPath,
        Exception exception);

    [LoggerMessage(
        EventId = 2040,
        Level = LogLevel.Warning,
        Message = "Sandbox {SandboxId} ('{SandboxName}') VPN tunnel unavailable: {WarningMessage}")]
    private static partial void LogVpnAvailabilityWarning(
        ILogger logger,
        string sandboxId,
        string sandboxName,
        string warningMessage);

    [LoggerMessage(
        EventId = 2041,
        Level = LogLevel.Warning,
        Message = "GuestAgent inside sandbox {SandboxId} (vm={ComputeSystemId}) became unresponsive after {ConsecutiveFailures} consecutive probe failure(s).")]
    private static partial void LogGuestAgentUnresponsive(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        int consecutiveFailures);

    [LoggerMessage(
        EventId = 2042,
        Level = LogLevel.Information,
        Message = "GuestAgent inside sandbox {SandboxId} (vm={ComputeSystemId}) recovered (restarted={Restarted}, instanceId={AgentInstanceId}).")]
    private static partial void LogGuestAgentRecovered(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        bool restarted,
        string agentInstanceId);

    [LoggerMessage(
        EventId = 2043,
        Level = LogLevel.Warning,
        Message = "Failed to re-mount Plan 9 share '{AccessName}' at '{MountPoint}' during GuestAgent recovery for sandbox {SandboxId}.")]
    private static partial void LogGuestAgentResyncMountWarning(
        ILogger logger,
        string sandboxId,
        string accessName,
        string mountPoint,
        Exception exception);

    [LoggerMessage(
        EventId = 2044,
        Level = LogLevel.Warning,
        Message = "Failed to restore VPN tunnel during GuestAgent recovery for sandbox {SandboxId} (vm={ComputeSystemId}).")]
    private static partial void LogGuestAgentResyncVpnWarning(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        Exception exception);

    [LoggerMessage(
        EventId = 2045,
        Level = LogLevel.Warning,
        Message = "Telemetry lifecycle hook '{HookName}' failed for sandbox {SandboxId}.")]
    private static partial void LogTelemetryLifecycleHookWarning(
        ILogger logger,
        string sandboxId,
        string hookName,
        Exception exception);

    [LoggerMessage(
        EventId = 2046,
        Level = LogLevel.Warning,
        Message = "Ignoring invalid guest-reported user profile path '{ProfilePath}' for sandbox {SandboxId} (vm={RuntimeVmId}).")]
    private static partial void LogRejectedGuestProfilePath(
        ILogger logger,
        string sandboxId,
        Guid runtimeVmId,
        string profilePath);

    [LoggerMessage(
        EventId = 2047,
        Level = LogLevel.Warning,
        Message = "Guest-side defense-in-depth clipboard policy (SCClipLevel) failed to apply for sandbox {SandboxId} (vm={RuntimeVmId}); relying on host ManualClipboardSyncEnabled enforcement.")]
    private static partial void LogGuestClipboardPolicyWarning(
        ILogger logger,
        string sandboxId,
        Guid runtimeVmId);

    [LoggerMessage(
        EventId = 2048,
        Level = LogLevel.Warning,
        Message = "GuestAgent restart resync throttled for sandbox {SandboxId} (vm={ComputeSystemId}, candidateInstanceId={CandidateInstanceId}); marking agent unresponsive until stabilized or rate window resets.")]
    private static partial void LogGuestAgentRestartThrottled(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        string candidateInstanceId);

    [LoggerMessage(
        EventId = 2049,
        Level = LogLevel.Warning,
        Message = "Unhandled error during sandbox {SandboxId} (vm={ComputeSystemId}) lifecycle watcher iteration; continuing monitoring.")]
    private static partial void LogWatcherIterationWarning(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        Exception exception);

    [LoggerMessage(
        EventId = 2050,
        Level = LogLevel.Information,
        Message = "Sandbox startup timing {SandboxId}: fromStandby={FromStandby}, standbySessionPrimed={StandbySessionPrimed}, totalServiceMs={TotalServiceMs}, gpuMs={GpuMs}, copyMs={CopyMs}.")]
    private static partial void LogSandboxStartupTiming(
        ILogger logger,
        string sandboxId,
        bool fromStandby,
        bool standbySessionPrimed,
        long totalServiceMs,
        long gpuMs,
        long copyMs);

    [LoggerMessage(
        EventId = 2051,
        Level = LogLevel.Error,
        Message = "HostVerified tamper signal '{SignalCode}' triggered for sandbox {SandboxId} (vm={ComputeSystemId}): {Detail}")]
    private static partial void LogHostTamperDetected(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        string signalCode,
        string detail);

    [LoggerMessage(
        EventId = 2052,
        Level = LogLevel.Warning,
        Message = "Forensic hold activated for sandbox {SandboxId} ('{SandboxName}'): {Reason}")]
    private static partial void LogForensicHoldActivated(
        ILogger logger,
        string sandboxId,
        string sandboxName,
        string reason);

    [LoggerMessage(
        EventId = 2053,
        Level = LogLevel.Warning,
        Message = "Ignored untrusted ProcessTreeExited signal from sandbox {SandboxId} (agentHealth={AgentHealth}, forensicHold={ForensicHold}).")]
    private static partial void LogUntrustedProcessTreeExitIgnored(
        ILogger logger,
        string sandboxId,
        GuestAgentHealth agentHealth,
        bool forensicHold);

    [LoggerMessage(
        EventId = 2054,
        Level = LogLevel.Debug,
        Message = "Telemetry push stream disconnected for sandbox {SandboxId} (attempt={Attempt}); reconnecting: {Reason}")]
    private static partial void LogTelemetryStreamReconnect(
        ILogger logger,
        string sandboxId,
        int attempt,
        string reason);

    [LoggerMessage(
        EventId = 2055,
        Level = LogLevel.Information,
        Message = "Deployed stripped hook binary ({Architecture}, {ByteCount} bytes, sha256={Sha256}) into sandbox {SandboxId}.")]
    private static partial void LogHookBinaryDeployed(
        ILogger logger,
        string sandboxId,
        string architecture,
        int byteCount,
        string sha256);

    [LoggerMessage(
        EventId = 2056,
        Level = LogLevel.Debug,
        Message = "Skipped hook binary deployment ({Architecture}) for sandbox {SandboxId}: {Reason}")]
    private static partial void LogHookBinaryDeploySkipped(
        ILogger logger,
        string sandboxId,
        string architecture,
        string reason);

    [LoggerMessage(
        EventId = 2057,
        Level = LogLevel.Information,
        Message = "Preserved forensic hold artifacts for sandbox {SandboxId} at '{HoldDirectory}'.")]
    private static partial void LogForensicHoldPreserved(
        ILogger logger,
        string sandboxId,
        string holdDirectory);

    [LoggerMessage(
        EventId = 2058,
        Level = LogLevel.Information,
        Message = "Captured emergency forensic saved-state (.vmrs) for sandbox {SandboxId} at '{VmrsPath}'.")]
    private static partial void LogEmergencyVmrsCaptured(
        ILogger logger,
        string sandboxId,
        string vmrsPath);

    [LoggerMessage(
        EventId = 2059,
        Level = LogLevel.Warning,
        Message = "Forensic hold step '{Step}' failed for sandbox {SandboxId}.")]
    private static partial void LogForensicHoldOperationWarning(
        ILogger logger,
        string sandboxId,
        string step,
        Exception exception);

    [LoggerMessage(
        EventId = 2060,
        Level = LogLevel.Warning,
        Message = "Skipped API hook binary deployment during {Phase} for sandbox {SandboxId} because GuestAgent is outdated and has not been hot-updated.")]
    private static partial void LogHookBinaryDeploySkippedOutdatedAgent(
        ILogger logger,
        string sandboxId,
        string phase);
}
