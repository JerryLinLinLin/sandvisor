using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Diagnostics;
using Sandvisor.Service.Networking;

namespace Sandvisor.Service.Orchestration;

public sealed partial class SandboxOrchestrator : IAsyncDisposable
{
    private readonly record struct CachedFileSize(long? SizeBytes, long CapturedAtTimestamp, bool IsImmutableSnapshot);

    private const string DiagnosticsDirectoryName = "diagnostics";

    private const string RedactedSecretPlaceholder = "[REDACTED]";

    private const int MaxDiagnosticLogFiles = 24;

    private const long MaxDiagnosticLogFileBytes = 5L * 1024 * 1024;

    private const int DiagnosticCopyBufferSizeBytes = 65536;

    private const int MaxCachedVhdxSizeEntries = 1024;

    private static readonly TimeSpan s_gpuCacheTtl = TimeSpan.FromMinutes(10);

    private static readonly TimeSpan s_leftoverDiskRetryDelay = TimeSpan.FromMinutes(2);

    private static readonly TimeSpan s_runningVhdxSizeCacheTtl = TimeSpan.FromSeconds(15);

    private static readonly TimeSpan s_stoppedVhdxSizeCacheTtl = TimeSpan.FromSeconds(60);

    private static readonly TimeSpan s_immutableVhdxSizeCacheTtl = TimeSpan.FromMinutes(10);

    private static readonly DiagnosticLogPrefixQuota[] s_serviceLogQuotas =
    [
        new("service", 6),
        new("setup", 4),
        new("guest", 10),
    ];

    private readonly SandvisorConfigStore _configStore;

    private readonly HcsComputeManager _hcsComputeManager;

    private readonly HcnNetworkManager _hcnNetworkManager;

    private readonly VhdxManager _vhdxManager;

    private readonly WarmStandbyPool _warmStandbyPool;

    private readonly GuestControlClient _guestControlClient;

    private readonly ActivityLogStore _activityLog = new();

    private readonly AdminSessionLeaseManager _adminLeases;

    private readonly TemplateProvisioningService _templateProvisioningService;

    private readonly BaseImageProvisioningService _provisioningService;

    private readonly SandboxRuntimeCoordinator _runtimeCoordinator;

    private readonly SandboxStorageCoordinator _storageCoordinator;

    private readonly ModelProtocolClients _modelProtocolClients;

    private readonly ServiceHostProxyResolver _hostProxyResolver;

    private readonly ModelVaultStore _modelVaultStore;

    private readonly RulePackManager _rulePackManager;

    private readonly NeroReportEngine _neroReportEngine;

    private readonly SandboxTelemetryCoordinator _telemetryCoordinator;

    private readonly SandboxExecCoordinator _execCoordinator;

    private readonly SandboxGuiCoordinator _guiCoordinator;

    private readonly UpdateStagingCoordinator _updateStagingCoordinator;

    private readonly TemplateSoftwareIconStore _templateIconStore;

    private readonly GuestSessionPrimer _sessionPrimer;

    private readonly TemplateSoftwareJobCoordinator _softwareJobCoordinator;

    private readonly IHostPrerequisiteProbe? _prerequisiteProbe;

    private readonly SystemPowerMonitor? _injectedPowerMonitor;

    private readonly HostPrerequisiteRemediationService _remediationService;

    private readonly ILogger<SandboxOrchestrator> _logger;

    private readonly Action<bool>? _onDebugLogLevelChanged;

    private readonly Action? _onBeforeDiagnosticsExport;

    private readonly bool _ownsDependencies;

    private readonly CancellationTokenSource _orchestratorCts = new();

    private readonly Lock _gpuCacheLock = new();

    private readonly Lock _hostReadinessLock = new();

    private readonly ConcurrentDictionary<string, CachedFileSize> _vhdxSizeCache =
        new(StringComparer.OrdinalIgnoreCase);

    private Task _legacyCaptureConversionTask = Task.CompletedTask;

    private HostPrerequisiteReport? _hostPrerequisites;

    private SystemPowerMonitor? _powerMonitor;

    private IReadOnlyList<HostGpuDeviceInfo>? _cachedHostGpus;

    private long _gpuCacheExpiresAtMs;

    private long _vhdxSizeCacheEpoch;

    private int _hostVirtualizationInitialized;

    private int _disposed;

    public SandboxOrchestrator(
        SandvisorConfigStore configStore,
        HcsComputeManager hcsComputeManager,
        HcnNetworkManager hcnNetworkManager,
        VhdxManager vhdxManager,
        BaseImageBuilder baseImageBuilder,
        WarmStandbyPool warmStandbyPool,
        ILogger<SandboxOrchestrator>? logger = null,
        bool ownsDependencies = false,
        Action<bool>? onDebugLogLevelChanged = null,
        Action? onBeforeDiagnosticsExport = null)
        : this(
            configStore,
            hcsComputeManager,
            hcnNetworkManager,
            vhdxManager,
            baseImageBuilder,
            warmStandbyPool,
            logger,
            ownsDependencies,
            onDebugLogLevelChanged,
            onBeforeDiagnosticsExport,
            templateProvisioningHook: null,
            adminSessionLeaseManager: null,
            hostPrerequisiteProbe: null,
            hostRemediationExecutor: null,
            systemPowerMonitor: null,
            guestControlClient: null,
            templateSoftwareExecutionDriver: null,
            gpuDriverCacheManager: null,
            modelProtocolClients: null,
            systemProxyReaderOverride: null,
            templateDiskScan: null)
    {
    }

    internal SandboxOrchestrator(
        SandvisorConfigStore configStore,
        HcsComputeManager hcsComputeManager,
        HcnNetworkManager hcnNetworkManager,
        VhdxManager vhdxManager,
        BaseImageBuilder baseImageBuilder,
        WarmStandbyPool warmStandbyPool,
        TemplateProvisioningHook? templateProvisioningHook,
        ILogger<SandboxOrchestrator>? logger = null,
        bool ownsDependencies = false,
        Action<bool>? onDebugLogLevelChanged = null,
        AdminSessionLeaseManager? adminSessionLeaseManager = null,
        Action? onBeforeDiagnosticsExport = null,
        IHostPrerequisiteProbe? hostPrerequisiteProbe = null,
        IHostRemediationExecutor? hostRemediationExecutor = null,
        SystemPowerMonitor? systemPowerMonitor = null,
        GuestControlClient? guestControlClient = null,
        ITemplateSoftwareExecutionDriver? templateSoftwareExecutionDriver = null,
        GpuDriverCacheManager? gpuDriverCacheManager = null,
        ModelProtocolClients? modelProtocolClients = null,
        Func<string?, WindowsSystemProxyConfig>? systemProxyReaderOverride = null,
        TemplateDiskScan? templateDiskScan = null)
        : this(
            configStore,
            hcsComputeManager,
            hcnNetworkManager,
            vhdxManager,
            baseImageBuilder,
            warmStandbyPool,
            logger,
            ownsDependencies,
            onDebugLogLevelChanged,
            onBeforeDiagnosticsExport,
            templateProvisioningHook,
            adminSessionLeaseManager,
            hostPrerequisiteProbe,
            hostRemediationExecutor,
            systemPowerMonitor,
            guestControlClient,
            templateSoftwareExecutionDriver,
            gpuDriverCacheManager,
            modelProtocolClients,
            systemProxyReaderOverride,
            templateDiskScan)
    {
    }

    private SandboxOrchestrator(
        SandvisorConfigStore configStore,
        HcsComputeManager hcsComputeManager,
        HcnNetworkManager hcnNetworkManager,
        VhdxManager vhdxManager,
        BaseImageBuilder baseImageBuilder,
        WarmStandbyPool warmStandbyPool,
        ILogger<SandboxOrchestrator>? logger,
        bool ownsDependencies,
        Action<bool>? onDebugLogLevelChanged,
        Action? onBeforeDiagnosticsExport,
        TemplateProvisioningHook? templateProvisioningHook,
        AdminSessionLeaseManager? adminSessionLeaseManager,
        IHostPrerequisiteProbe? hostPrerequisiteProbe,
        IHostRemediationExecutor? hostRemediationExecutor,
        SystemPowerMonitor? systemPowerMonitor,
        GuestControlClient? guestControlClient,
        ITemplateSoftwareExecutionDriver? templateSoftwareExecutionDriver,
        GpuDriverCacheManager? gpuDriverCacheManager,
        ModelProtocolClients? modelProtocolClients,
        Func<string?, WindowsSystemProxyConfig>? systemProxyReaderOverride,
        TemplateDiskScan? templateDiskScan)
    {
        ArgumentNullException.ThrowIfNull(configStore);
        ArgumentNullException.ThrowIfNull(hcsComputeManager);
        ArgumentNullException.ThrowIfNull(hcnNetworkManager);
        ArgumentNullException.ThrowIfNull(vhdxManager);
        ArgumentNullException.ThrowIfNull(baseImageBuilder);
        ArgumentNullException.ThrowIfNull(warmStandbyPool);

        _configStore = configStore;
        _hcsComputeManager = hcsComputeManager;
        _hcnNetworkManager = hcnNetworkManager;
        _vhdxManager = vhdxManager;
        _warmStandbyPool = warmStandbyPool;
        _prerequisiteProbe = hostPrerequisiteProbe;
        _injectedPowerMonitor = systemPowerMonitor;
        _logger = logger ?? NullLogger<SandboxOrchestrator>.Instance;
        _onDebugLogLevelChanged = onDebugLogLevelChanged;
        _onBeforeDiagnosticsExport = onBeforeDiagnosticsExport;
        _ownsDependencies = ownsDependencies;
        _adminLeases = adminSessionLeaseManager ?? new AdminSessionLeaseManager();

        _guestControlClient = guestControlClient ?? new GuestControlClient(_logger);
        _warmStandbyPool.AttachActivityLog(_activityLog);
        _warmStandbyPool.AttachHostReadinessGuard(() => IsHostEnvironmentReady);
        _remediationService = new HostPrerequisiteRemediationService(
            _configStore.DataRootPath,
            _activityLog,
            _logger,
            _prerequisiteProbe,
            hostRemediationExecutor,
            OnHostPrerequisiteReportUpdatedAsync);
        _hostProxyResolver = new ServiceHostProxyResolver(_configStore, _logger, systemProxyReaderOverride);
        _templateProvisioningService = new TemplateProvisioningService(
            _configStore,
            _vhdxManager,
            baseImageBuilder,
            _hcsComputeManager,
            _guestControlClient,
            _logger,
            _orchestratorCts.Token,
            _activityLog,
            templateProvisioningHook,
            onTemplateSealed: OnManualTemplateSealed,
            hostProxyResolver: _hostProxyResolver);
        _provisioningService = new BaseImageProvisioningService(
            _configStore,
            _vhdxManager,
            baseImageBuilder,
            _logger,
            _orchestratorCts.Token,
            _activityLog);
        var offlineDiffer = new VhdxOfflineDiffer();
        _runtimeCoordinator = new SandboxRuntimeCoordinator(
            _configStore,
            _hcsComputeManager,
            _hcnNetworkManager,
            _vhdxManager,
            _warmStandbyPool,
            _guestControlClient,
            _logger,
            activityLog: _activityLog,
            isEffectiveAdmin: c => _adminLeases.IsEffectiveAdmin(c, touchLease: false),
            gpuDriverCacheManager: gpuDriverCacheManager,
            vhdxOfflineDiffer: offlineDiffer,
            templateDiskScan: templateDiskScan);
        _storageCoordinator = new SandboxStorageCoordinator(
            _configStore,
            _vhdxManager,
            _warmStandbyPool,
            _runtimeCoordinator,
            _templateProvisioningService,
            _activityLog,
            _logger,
            isEffectiveAdmin: c => _adminLeases.IsEffectiveAdmin(c, touchLease: false));
        _modelProtocolClients = modelProtocolClients ?? new ModelProtocolClients();
        _modelVaultStore = new ModelVaultStore(
            _configStore.DataRootPath,
            _modelProtocolClients,
            _logger,
            hostProxyResolver: _hostProxyResolver);
        _hostProxyResolver.AttachModelVaultStore(_modelVaultStore);
        _rulePackManager = new RulePackManager(_configStore.DataRootPath, _logger);
        _neroReportEngine = new NeroReportEngine(_modelProtocolClients);
        _telemetryCoordinator = new SandboxTelemetryCoordinator(
            _configStore,
            _guestControlClient,
            _runtimeCoordinator,
            offlineDiffer,
            _activityLog,
            logger: _logger,
            isEffectiveAdmin: c => _adminLeases.IsEffectiveAdmin(c, touchLease: false),
            rulePackManager: _rulePackManager,
            modelVaultStore: _modelVaultStore,
            modelProtocolClients: _modelProtocolClients,
            neroReportEngine: _neroReportEngine,
            hostProxyResolver: _hostProxyResolver);
        _runtimeCoordinator.AttachTelemetryPoller(_telemetryCoordinator.PollRunningSessionAsync);
        _runtimeCoordinator.AttachTelemetryStreamRunner(_telemetryCoordinator.RunTelemetryStreamSessionAsync);
        _runtimeCoordinator.AttachHostTelemetrySinks(
            _telemetryCoordinator.RecordHostNetworkEvent,
            _telemetryCoordinator.RecordHostSecuritySignal);
        _runtimeCoordinator.AttachTelemetryCleanup(_telemetryCoordinator.DeleteSandboxTelemetry);
        _runtimeCoordinator.AttachTelemetryArchive(_telemetryCoordinator.ArchiveSandboxTelemetry);
        _runtimeCoordinator.AttachTelemetrySessionLifecycleHooks(
            _telemetryCoordinator.MarkSandboxStopped,
            _telemetryCoordinator.NotifyAgentRestarted,
            _telemetryCoordinator.MarkSandboxRebooting);
        _runtimeCoordinator.AttachDetectionLifecycleHooks(
            _telemetryCoordinator.RecordForensicHold,
            _telemetryCoordinator.MarkSandboxStoppedAsync,
            _telemetryCoordinator.CompleteForensicOfflineAuditAsync,
            _telemetryCoordinator.FinalizeForensicHoldWithoutOfflineAuditAsync,
            _telemetryCoordinator.FlushDetectionStateForSaveState);
        _runtimeCoordinator.AttachTelemetryCopiedInFilesHook(_telemetryCoordinator.RecordCopiedInFiles);
        _runtimeCoordinator.AttachTelemetryPreVerifiedLaunchFilesHook(_telemetryCoordinator.RecordPreVerifiedLaunchFiles);
        _runtimeCoordinator.AttachOfflineDiskSignatureInspector(_telemetryCoordinator.InspectOfflineDiskFileSignature);
        _runtimeCoordinator.AttachBackgroundDiskMutationHook(InvalidateVhdxSizeCache);
        _storageCoordinator.AttachTelemetryCleanup(_telemetryCoordinator.DeleteSandboxTelemetry);
        _storageCoordinator.AttachTelemetryArchive(_telemetryCoordinator.ArchiveSandboxTelemetry);
        _storageCoordinator.AttachTelemetryRename(_telemetryCoordinator.UpdateSandboxName);
        _execCoordinator = new SandboxExecCoordinator(
            _configStore,
            _guestControlClient,
            _runtimeCoordinator,
            _telemetryCoordinator,
            _logger,
            isEffectiveAdmin: c => _adminLeases.IsEffectiveAdmin(c, touchLease: false));
        _guiCoordinator = new SandboxGuiCoordinator(
            _configStore,
            _guestControlClient,
            _runtimeCoordinator,
            _logger,
            isEffectiveAdmin: c => _adminLeases.IsEffectiveAdmin(c, touchLease: false));
        _updateStagingCoordinator = new UpdateStagingCoordinator(_configStore.DataRootPath, _logger);
        _templateIconStore = new TemplateSoftwareIconStore(_configStore.CacheDirectory, _logger);
        _sessionPrimer = new GuestSessionPrimer(_runtimeCoordinator, _guestControlClient, _logger);
        _templateProvisioningService.AttachSessionPrimer(_sessionPrimer);
        _warmStandbyPool.AttachSessionPrimer(_sessionPrimer);
        _softwareJobCoordinator = new TemplateSoftwareJobCoordinator(
            _configStore,
            _runtimeCoordinator,
            _guestControlClient,
            _templateIconStore,
            _activityLog,
            _logger,
            _orchestratorCts.Token,
            templateSoftwareExecutionDriver,
            _sessionPrimer);
        _runtimeCoordinator.AttachSoftwareJobGuard(_softwareJobCoordinator.HasActiveJobForTemplate);
        _storageCoordinator.AttachTemplateSoftwareHooks(
            _templateIconStore,
            _softwareJobCoordinator.HasActiveJobForTemplate,
            (tpl, sess, ct) => _softwareJobCoordinator.ScanAndPersistTemplateInventoryBestEffortAsync(tpl, sess, null, ct));
    }

    internal ActivityLogStore ActivityLog => _activityLog;

    internal SandboxTelemetryCoordinator TelemetryCoordinator => _telemetryCoordinator;

    internal ModelVaultStore ModelVaultStore => _modelVaultStore;

    internal RulePackManager RulePackManager => _rulePackManager;

    internal SandboxRuntimeCoordinator RuntimeCoordinator => _runtimeCoordinator;

    internal AdminSessionLeaseManager AdminLeases => _adminLeases;

    public bool IsHostEnvironmentReady => GetCurrentHostPrerequisitesSnapshot()?.IsRuntimeReady ?? true;

    public bool IsHostOsSupported => GetCurrentHostPrerequisitesSnapshot()?.IsOsSupported ?? true;

    public bool IsHostRebootPending => GetCurrentHostPrerequisitesSnapshot()?.IsRebootPending ?? false;

    public bool IsHostRemediationInProgress => _remediationService.IsRemediationInProgress;

    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        _ = DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
            _configStore.DataRootPath,
            quarantineUntrustedExisting: false,
            takeOwnershipIfExistingRealDirectory: false);
        _configStore.EnsureDirectoryStructure();
        await TryBackfillInstallOwnerSidAsync(cancellationToken).ConfigureAwait(false);

        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        SandvisorLocalizer.SetLanguage(state.Settings.UiLanguage);
        bool isDebug = DiagnosticLogPaths.IsDebugLogLevel(state.Settings.LogLevel);
        _activityLog.IsDebugEnabled = isDebug;
        _activityLog.AttachPersistentDatabase(
            _configStore.ActivityDirectory,
            state.Settings.MaxActivityStorageMb,
            _logger);
        _onDebugLogLevelChanged?.Invoke(isDebug);
        _runtimeCoordinator.SetDebugLoggingEnabled(isDebug);
        _runtimeCoordinator.SetDefaultBehaviorMonitoringEnabled(state.Settings.EnableBehaviorMonitoring);
        _runtimeCoordinator.SetDefaultApiHookingEnabled(
            state.Settings.EnableBehaviorMonitoring && state.Settings.EnableApiHooking);
        _telemetryCoordinator.SetMaxTelemetryStorageMb(state.Settings.MaxTelemetryStorageMb);
        _telemetryCoordinator.SetMaxRetainedEphemeralTelemetryCount(
            state.Settings.MaxRetainedEphemeralTelemetryCount,
            enforceQuota: false);

        // Expire any stale boot-session reboot marker left over from a previous OS boot before evaluating prerequisites.
        _ = HostPrerequisiteEvaluator.HasActiveRebootPendingMarker(
            _configStore.DataRootPath,
            _prerequisiteProbe,
            deleteIfExpired: true);

        HostPrerequisiteReport prerequisiteReport = HostPrerequisiteEvaluator.Evaluate(
            _configStore.DataRootPath,
            probe: _prerequisiteProbe);
        lock (_hostReadinessLock)
        {
            _hostPrerequisites = prerequisiteReport;
        }

        if (prerequisiteReport.IsRuntimeReady)
        {
            HostPrerequisiteEvaluator.ClearRebootPendingMarkerBestEffort(_configStore.DataRootPath);
        }

        bool isElevated = HostEnvironmentService.IsRunningElevated();
        if (isElevated && prerequisiteReport.IsRuntimeReady)
        {
            HostEnvironmentService.EnsureHostVirtualizationPrerequisites(_logger);
            Volatile.Write(ref _hostVirtualizationInitialized, 1);

            // Crash-recovery orphan reconciliation BEFORE enabling power-resume reconciliation or launching warm standby VMs.
            await HostEnvironmentService.CleanupOrphanedResourcesAsync(
                _hcsComputeManager,
                _hcnNetworkManager,
                _vhdxManager,
                _configStore,
                _logger,
                cancellationToken).ConfigureAwait(false);

            // Listed before the service creates new ones.
            string[] leftoverDisks = ListLeftoverDisks();
            if (leftoverDisks.Length > 0)
            {
                _ = DeleteLeftoverDisksAsync(leftoverDisks, s_leftoverDiskRetryDelay, _orchestratorCts.Token);
            }

            _telemetryCoordinator.ReconcileUnclosedEphemeralDatabasesOnStartup();

            _ = _hcnNetworkManager.TryStartWfpNetEventAudit(_runtimeCoordinator.OnHostWfpBlockedPacket);

            InitializeSystemPowerMonitor();

            if (state.Settings.EnableWarmStandby)
            {
                await _warmStandbyPool.StartAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        else
        {
            if (isElevated || _injectedPowerMonitor is not null)
            {
                InitializeSystemPowerMonitor();
            }

            if (!prerequisiteReport.IsRuntimeReady)
            {
                LogDegradedModeStartup(
                    _logger,
                    prerequisiteReport.FailedRuntimeRequiredCount,
                    prerequisiteReport.IsRebootPending,
                    prerequisiteReport.IsOsSupported);
            }
            else
            {
                LogNonElevatedStartup(_logger);
            }

            _telemetryCoordinator.ReconcileUnclosedEphemeralDatabasesOnStartup();
        }

        LogOrchestratorInitialized(_logger, _configStore.DataRootPath, state.Sandboxes.Count, state.Templates.Count);
        string templateCount = state.Templates.Count.ToString(CultureInfo.InvariantCulture);
        string sandboxCount = state.Sandboxes.Count.ToString(CultureInfo.InvariantCulture);
        string readyTrace = string.Create(
            CultureInfo.InvariantCulture,
            $"dataRoot={_configStore.DataRootPath}\nelevated={isElevated}\nhostReady={prerequisiteReport.IsRuntimeReady}\nhostRebootPending={prerequisiteReport.IsRebootPending}\nhostOsSupported={prerequisiteReport.IsOsSupported}\nlogLevel={state.Settings.LogLevel}\nwarmStandby={state.Settings.EnableWarmStandby}\nbaseImages={state.BaseImages.Count}\ntemplates={state.Templates.Count}\nsandboxes={state.Sandboxes.Count}");
        if (prerequisiteReport.IsRuntimeReady)
        {
            _activityLog.Record(
                ActivityCategory.System,
                ActivitySeverity.Success,
                SandvisorLocalizer.Get("Activity.ServiceReady"),
                SandvisorLocalizer.Format("Activity.ServiceReadyDetail", templateCount, sandboxCount),
                titleKey: "Activity.ServiceReady",
                detailKey: "Activity.ServiceReadyDetail",
                detailArgs: [templateCount, sandboxCount],
                diagnosticTrace: readyTrace,
                isPublicSystemEvent: true);
        }
        else
        {
            _activityLog.Record(
                ActivityCategory.System,
                ActivitySeverity.Warning,
                SandvisorLocalizer.Get("Activity.ServiceDegradedMode"),
                SandvisorLocalizer.Get("Activity.ServiceDegradedModeDetail"),
                titleKey: "Activity.ServiceDegradedMode",
                detailKey: "Activity.ServiceDegradedModeDetail",
                diagnosticTrace: readyTrace,
                isPublicSystemEvent: true);
        }

        _updateStagingCoordinator.RecordVersionTransitionAndScheduleCleanup(_activityLog, _orchestratorCts.Token);
        _legacyCaptureConversionTask = Task.Run(
            () => _telemetryCoordinator.ConvertLegacyMemoryCapturesAsync(_orchestratorCts.Token),
            CancellationToken.None);
    }

    private string[] ListLeftoverDisks()
    {
        try
        {
            return Directory.Exists(_configStore.EphemeralDirectory)
                ? Directory.GetFiles(_configStore.EphemeralDirectory, "*.vhdx")
                : [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogLeftoverDiskCheckFailed(_logger, ex);
            return [];
        }
    }

    /// <summary>
    /// Tries once more to delete temporary disks that were in use when the service started. Windows normally needs a
    /// moment to let go of them. When it still has not, only a restart of the PC helps, and the user has to know.
    /// </summary>
    internal async Task DeleteLeftoverDisksAsync(
        string[] diskPaths,
        TimeSpan delay,
        CancellationToken cancellationToken)
    {
        try
        {
            await Task.Delay(delay, cancellationToken).ConfigureAwait(false);

            int inUseCount = 0;
            foreach (string diskPath in diskPaths)
            {
                cancellationToken.ThrowIfCancellationRequested();
                HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, diskPath, _logger);
                HostEnvironmentService.TryDeleteFileBestEffort(Path.ChangeExtension(diskPath, ".vmgs"), _logger);
                if (HostEnvironmentService.IsFileInUse(diskPath))
                {
                    inUseCount++;
                }
            }

            cancellationToken.ThrowIfCancellationRequested();
            if (inUseCount > 0)
            {
                _activityLog.Record(
                    ActivityCategory.System,
                    ActivitySeverity.Warning,
                    SandvisorLocalizer.Get("Activity.LeftoverSandboxFiles"),
                    SandvisorLocalizer.Get("Activity.LeftoverSandboxFilesDetail"),
                    titleKey: "Activity.LeftoverSandboxFiles",
                    detailKey: "Activity.LeftoverSandboxFilesDetail",
                    diagnosticTrace: string.Create(CultureInfo.InvariantCulture, $"disksInUse={inUseCount}"),
                    isPublicSystemEvent: true);
            }
        }
        catch (OperationCanceledException)
        {
            // The service stops. The next start looks again.
        }
    }

    public async Task<IpcResponse> HandleRequestAsync(
        IpcRequest request,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(caller);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        string requestId = TruncateIngressIdentifier(request.RequestId) ?? Guid.NewGuid().ToString("N");
        string command = TruncateIngressIdentifier(request.Command) ?? string.Empty;

        if (caller.SessionId > 0 && !string.IsNullOrWhiteSpace(caller.Sid))
        {
            _warmStandbyPool.ObserveInteractiveUserSid(caller.Sid);
        }

        using IDisposable langScope = SandvisorLocalizer.BeginScope(request.ClientLanguage);
        using IDisposable reqScope = RollingFileLoggerProvider.BeginRequestScope(requestId);
        try
        {
            string normalizedCommand = command.ToUpperInvariant();
            if (string.Equals(normalizedCommand, "GRANTADMINSESSION", StringComparison.Ordinal))
            {
                return await HandleGrantAdminSessionAsync(
                    requestId,
                    caller,
                    request.TargetProcessId,
                    cancellationToken).ConfigureAwait(false);
            }

            if (string.Equals(normalizedCommand, "REVOKEADMINSESSION", StringComparison.Ordinal))
            {
                return HandleRevokeAdminSession(requestId, caller, request.TargetProcessId);
            }

            bool isPassivePollCommand = IsPassiveReadOnlyCommand(command);
            bool isNonLeaseTouchingCommand = isPassivePollCommand
                || string.Equals(normalizedCommand, "RECORDCLIENTACTIVITY", StringComparison.Ordinal);
            bool isAdmin = _adminLeases.IsEffectiveAdmin(caller, touchLease: !isNonLeaseTouchingCommand);

            if (!IsHostEnvironmentReady && IsVirtualizationRequiredCommand(normalizedCommand))
            {
                return HostEnvironmentNotReadyResponse(requestId);
            }

            IpcResponse response = normalizedCommand switch
            {
                "GETSTATUS" or "GETSTATE" =>
                    await HandleGetStatusAsync(requestId, caller, isAdmin, cancellationToken).ConfigureAwait(false),
                "GETHOSTPREREQUISITES" =>
                    await HandleGetHostPrerequisitesAsync(requestId, cancellationToken).ConfigureAwait(false),
                "GETHOSTREMEDIATIONPROGRESS" =>
                    HandleGetHostRemediationProgress(requestId),
                "REMEDIATEHOSTPREREQUISITES" => isAdmin
                    ? HandleRemediateHostPrerequisites(requestId, request.RemediationActions)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "REQUESTSYSTEMRESTART" => isAdmin
                    ? HandleRequestSystemRestart(requestId)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "UPDATESETTINGS" =>
                    await HandleUpdateSettingsAsync(requestId, request.Settings, caller, isAdmin, cancellationToken).ConfigureAwait(false),
                "INSPECTISO" => isAdmin
                    ? await _provisioningService.HandleInspectIsoAsync(requestId, request.Path, caller, cancellationToken).ConfigureAwait(false)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "BUILDBASEIMAGE" => isAdmin
                    ? await _provisioningService.HandleBuildBaseImageAsync(requestId, request.BuildBaseImage, caller, cancellationToken).ConfigureAwait(false)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "GETBUILDPROGRESS" =>
                    await _provisioningService.HandleGetBuildProgressAsync(requestId, cancellationToken).ConfigureAwait(false),
                "DELETEBASEIMAGE" => isAdmin
                    ? await _storageCoordinator.HandleDeleteBaseImageAsync(requestId, request.BaseImageId, cancellationToken).ConfigureAwait(false)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "RENAMEBASEIMAGE" => isAdmin
                    ? await _storageCoordinator.HandleRenameBaseImageAsync(requestId, request.BaseImageId, request.Name, cancellationToken).ConfigureAwait(false)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "CREATETEMPLATE" => isAdmin
                    ? await _templateProvisioningService.HandleCreateTemplateAsync(requestId, request.CreateTemplate, cancellationToken, caller).ConfigureAwait(false)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "GETTEMPLATEBUILDPROGRESS" =>
                    await _templateProvisioningService.HandleGetTemplateBuildProgressAsync(requestId, cancellationToken).ConfigureAwait(false),
                "CANCELTEMPLATEBUILD" => isAdmin
                    ? await _templateProvisioningService.HandleCancelTemplateBuildAsync(requestId, cancellationToken).ConfigureAwait(false)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "CLONETEMPLATE" => isAdmin
                    ? await _storageCoordinator.HandleCloneTemplateAsync(requestId, request.TemplateId, request.Name, cancellationToken).ConfigureAwait(false)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "RENAMETEMPLATE" => isAdmin
                    ? await _storageCoordinator.HandleRenameTemplateAsync(requestId, request.TemplateId, request.Name, cancellationToken).ConfigureAwait(false)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "STARTTEMPLATEMAINTENANCE" => isAdmin
                    ? await _runtimeCoordinator.HandleStartTemplateMaintenanceAsync(requestId, request.TemplateId, request.Path, caller, cancellationToken).ConfigureAwait(false)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "SEALTEMPLATE" => isAdmin
                    ? await _storageCoordinator.HandleSealTemplateAsync(requestId, request.TemplateId, caller, cancellationToken).ConfigureAwait(false)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "DELETETEMPLATE" => isAdmin
                    ? await _storageCoordinator.HandleDeleteTemplateAsync(requestId, request.TemplateId, caller, cancellationToken).ConfigureAwait(false)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "STARTTEMPLATESOFTWAREJOB" => isAdmin
                    ? await _softwareJobCoordinator.HandleStartJobAsync(requestId, request.StartTemplateSoftwareJob, caller, cancellationToken).ConfigureAwait(false)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "GETTEMPLATESOFTWAREJOBPROGRESS" =>
                    _softwareJobCoordinator.HandleGetJobProgress(requestId, request.TemplateId, caller, isAdmin),
                "MODIFYTEMPLATESOFTWAREJOB" => isAdmin
                    ? _softwareJobCoordinator.HandleModifyJob(requestId, request.ModifyTemplateSoftwareJob)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "GETTEMPLATESOFTWAREICONS" =>
                    _softwareJobCoordinator.HandleGetTemplateSoftwareIcons(requestId, request.TemplateId),
                "REFRESHTEMPLATESOFTWAREINVENTORY" => isAdmin
                    ? await _softwareJobCoordinator.HandleRefreshTemplateInventoryAsync(requestId, request.TemplateId, caller, cancellationToken).ConfigureAwait(false)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "UPSERTSANDBOX" =>
                    await _storageCoordinator.HandleUpsertSandboxAsync(requestId, request.Profile, caller, cancellationToken).ConfigureAwait(false),
                "RENAMESANDBOX" =>
                    await _storageCoordinator.HandleRenameSandboxAsync(requestId, request.SandboxId, request.Name, caller, cancellationToken).ConfigureAwait(false),
                "DELETESANDBOX" =>
                    await _storageCoordinator.HandleDeleteSandboxAsync(requestId, request.SandboxId, caller, cancellationToken, keepTelemetry: request.KeepTelemetry == true).ConfigureAwait(false),
                "UPSERTSANDBOXAPP" =>
                    await _storageCoordinator.HandleUpsertSandboxAppAsync(requestId, request.AppEntry, caller, cancellationToken).ConfigureAwait(false),
                "DELETESANDBOXAPP" =>
                    await _storageCoordinator.HandleDeleteSandboxAppAsync(requestId, request.AppId, caller, cancellationToken).ConfigureAwait(false),
                "LAUNCHSANDBOX" =>
                    await _runtimeCoordinator.HandleLaunchSandboxAsync(requestId, request.Launch, caller, cancellationToken).ConfigureAwait(false),
                "STOPSANDBOX" =>
                    await _runtimeCoordinator.HandleStopSandboxAsync(requestId, request.SandboxId, caller, cancellationToken).ConfigureAwait(false),
                "RESTARTSANDBOX" =>
                    await _runtimeCoordinator.HandleRestartSandboxAsync(
                        requestId,
                        request.SandboxId,
                        caller,
                        cancellationToken,
                        startInBackground: request.StartInBackground == true).ConfigureAwait(false),
                "SAVESANDBOXSTATE" =>
                    await _runtimeCoordinator.HandleSaveSandboxStateAsync(requestId, request.SandboxId, caller, cancellationToken).ConfigureAwait(false),
                "CREATESNAPSHOT" =>
                    await _storageCoordinator.HandleCreateSnapshotAsync(requestId, request.SandboxId, request.Name, caller, cancellationToken).ConfigureAwait(false),
                "ROLLBACKSNAPSHOT" =>
                    await _storageCoordinator.HandleRollbackSnapshotAsync(requestId, request.SandboxId, request.SnapshotId, caller, cancellationToken).ConfigureAwait(false),
                "DELETESNAPSHOT" =>
                    await _storageCoordinator.HandleDeleteSnapshotAsync(requestId, request.SandboxId, request.SnapshotId, caller, cancellationToken).ConfigureAwait(false),
                "COMPACTSANDBOXDISK" =>
                    await _storageCoordinator.HandleCompactSandboxDiskAsync(requestId, request.SandboxId, caller, cancellationToken).ConfigureAwait(false),
                "UPDATENETWORKACL" =>
                    await _runtimeCoordinator.HandleUpdateNetworkAclAsync(requestId, request.UpdateNetworkAcl, caller, cancellationToken).ConfigureAwait(false),
                "ENUMERATEHOSTADAPTERS" =>
                    HandleEnumerateHostAdapters(requestId),
                "ENUMERATEHOSTVPNADAPTERS" =>
                    HandleEnumerateHostVpnAdapters(requestId),
                "GETACTIVITYLOG" =>
                    HandleGetActivityLog(requestId, request, caller, isAdmin),
                "CLEARACTIVITYLOG" => isAdmin
                    ? HandleClearActivityLog(requestId)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "RECORDCLIENTACTIVITY" =>
                    HandleRecordClientActivity(requestId, request.RecordClientActivity, caller),
                "EXPORTDIAGNOSTICS" => isAdmin
                    ? await HandleExportDiagnosticsAsync(requestId, request.Path, caller, cancellationToken).ConfigureAwait(false)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "GETSANDBOXTELEMETRY" =>
                    await _telemetryCoordinator.HandleGetSandboxTelemetryAsync(requestId, request.SandboxId, request.AfterSequence, caller, cancellationToken).ConfigureAwait(false),
                "GETSANDBOXTELEMETRYSUMMARY" =>
                    await _telemetryCoordinator.HandleGetSandboxTelemetrySummaryAsync(requestId, request.SandboxId, caller, cancellationToken, request.IfNoneMatchEtag).ConfigureAwait(false),
                "GETSANDBOXRUNTIMEMETRICS" =>
                    await _runtimeCoordinator.HandleGetSandboxRuntimeMetricsAsync(
                        requestId,
                        request.SandboxId,
                        caller,
                        isAdmin,
                        TryReadCachedFileSizeBestEffort,
                        cancellationToken).ConfigureAwait(false),
                "GETTELEMETRYOVERVIEW" =>
                    await _telemetryCoordinator.HandleGetTelemetryOverviewAsync(requestId, caller, cancellationToken, request.IfNoneMatchEtag).ConfigureAwait(false),
                "QUERYSANDBOXTELEMETRYPAGE" =>
                    await _telemetryCoordinator.HandleQuerySandboxTelemetryPageAsync(requestId, request.TelemetryPageQuery, caller, cancellationToken).ConfigureAwait(false),
                "QUERYUNIFIEDBEHAVIORPAGE" =>
                    await _telemetryCoordinator.HandleQueryUnifiedBehaviorPageAsync(requestId, request.UnifiedBehaviorPageQuery, caller, cancellationToken).ConfigureAwait(false),
                "GETUNIFIEDBEHAVIOREVIDENCE" =>
                    await _telemetryCoordinator.HandleGetUnifiedBehaviorEvidenceAsync(requestId, request.UnifiedBehaviorEvidenceQuery, caller, cancellationToken).ConfigureAwait(false),
                "GETPROCESSICONS" =>
                    await _telemetryCoordinator.HandleGetProcessIconsAsync(requestId, request.ProcessIcons, caller, cancellationToken).ConfigureAwait(false),
                "QUERYSANDBOXTIMELINE" =>
                    await _telemetryCoordinator.HandleQuerySandboxTimelineAsync(requestId, request.SandboxTimeline, caller, cancellationToken).ConfigureAwait(false),
                "GETDETECTIONANALYSIS" =>
                    await _telemetryCoordinator.HandleGetDetectionAnalysisAsync(requestId, request.DetectionAnalysis, caller, cancellationToken).ConfigureAwait(false),
                "GETDETECTIONREPORT" =>
                    await _telemetryCoordinator.HandleGetDetectionReportAsync(requestId, request.DetectionReport, caller, cancellationToken).ConfigureAwait(false),
                "GENERATEREPORT" =>
                    await _telemetryCoordinator.HandleGenerateReportAsync(requestId, request.DetectionReport, caller, cancellationToken).ConfigureAwait(false),
                "LISTRULEPACKS" =>
                    _telemetryCoordinator.HandleListRulePacks(requestId, request.ClientLanguage),
                "GETRULEPACKPREVIEW" =>
                    _telemetryCoordinator.HandleGetRulePackPreview(requestId, request.RulePackPreview),
                "TOGGLERULEPACK" => isAdmin
                    ? _rulePackManager.HandleToggleRulePack(requestId, request.ToggleRulePack)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "IMPORTCUSTOMRULEPACK" => isAdmin
                    ? _rulePackManager.HandleImportCustomRulePack(requestId, request.ImportCustomRulePack, caller)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "DELETECUSTOMRULEPACK" => isAdmin
                    ? _rulePackManager.HandleDeleteCustomRulePack(requestId, request.DeleteCustomRulePack)
                    : ServiceRequestHelpers.ElevationRequiredResponse(requestId),
                "LISTMODELPROFILES" =>
                    await HandleListModelProfilesAsync(requestId, caller, cancellationToken).ConfigureAwait(false),
                "SAVEMODELPROFILE" =>
                    _modelVaultStore.HandleSaveModelProfile(requestId, request.SaveModelProfile, caller, isAdmin),
                "DELETEMODELPROFILE" =>
                    _modelVaultStore.HandleDeleteModelProfile(requestId, request.DeleteModelProfile, caller),
                "TESTMODELCONNECTION" =>
                    await HandleTestModelConnectionAsync(requestId, request.TestModelConnection, caller, isAdmin, cancellationToken).ConfigureAwait(false),
                "GETUSERAIPREFERENCES" =>
                    await HandleGetUserAiPreferencesAsync(requestId, caller, cancellationToken).ConfigureAwait(false),
                "SAVEUSERAIPREFERENCES" =>
                    await HandleSaveUserAiPreferencesAsync(requestId, request.SaveUserAiPreferences, caller, isAdmin, cancellationToken).ConfigureAwait(false),
                "RUNOFFLINEDISKSCAN" =>
                    await _telemetryCoordinator.HandleRunOfflineDiskScanAsync(requestId, request.SandboxId, caller, cancellationToken).ConfigureAwait(false),
                "ENDSANDBOXANALYSIS" =>
                    await _runtimeCoordinator.HandleEndSandboxAnalysisAsync(
                        requestId,
                        request.SandboxId,
                        caller,
                        _telemetryCoordinator.RunOfflineDiskScanForTeardownSessionAsync,
                        (reqId, sbxId, c, ct) => _telemetryCoordinator.HandleRunOfflineDiskScanAsync(reqId, sbxId, c, ct),
                        (reqId, sbxId, c, ct) => _telemetryCoordinator.HandleGetSandboxTelemetrySummaryAsync(reqId, sbxId, c, ct),
                        cancellationToken).ConfigureAwait(false),
                "EXTRACTARTIFACTS" =>
                    await _telemetryCoordinator.HandleExtractArtifactsAsync(requestId, request.ExtractArtifacts, caller, cancellationToken).ConfigureAwait(false),
                "DUMPPROCESSMEMORY" =>
                    await _telemetryCoordinator.HandleDumpProcessMemoryAsync(requestId, request.DumpProcessMemory, caller, cancellationToken).ConfigureAwait(false),
                "DELETESANDBOXTELEMETRY" =>
                    await _telemetryCoordinator.HandleDeleteSandboxTelemetryAsync(requestId, request.DeleteTelemetry, caller, cancellationToken).ConfigureAwait(false),
                "RENAMESANDBOXTELEMETRY" =>
                    await _telemetryCoordinator.HandleRenameSandboxTelemetryAsync(requestId, request.RenameTelemetry, caller, cancellationToken).ConfigureAwait(false),
                "EXPORTBEHAVIORREPORT" =>
                    await _telemetryCoordinator.HandleExportBehaviorReportAsync(requestId, request.ExportBehaviorReport, caller, cancellationToken).ConfigureAwait(false),
                "STAGEVERIFIEDUPDATEPACKAGE" =>
                    await _updateStagingCoordinator.HandleStageVerifiedUpdatePackageAsync(requestId, request.StageUpdatePackage, caller, cancellationToken).ConfigureAwait(false),
                "CANCELLAUNCHOPERATION" =>
                    await _runtimeCoordinator.HandleCancelLaunchOperationAsync(requestId, request.OperationId, caller).ConfigureAwait(false),
                "UNMOUNTSESSIONSHARE" =>
                    await _runtimeCoordinator.HandleUnmountSessionShareAsync(requestId, request.SandboxId, request.ShareId, caller, cancellationToken).ConfigureAwait(false),
                "EXECJOBCONTROL" =>
                    await _execCoordinator.HandleExecJobControlAsync(requestId, request.ExecJobControl, caller, cancellationToken).ConfigureAwait(false),
                "COPYSANDBOXFILES" =>
                    await _execCoordinator.HandleCopySandboxFilesAsync(requestId, request.CopySandboxFiles, caller, cancellationToken).ConfigureAwait(false),
                "GUICOMMAND" =>
                    await _guiCoordinator.HandleGuiCommandAsync(requestId, request.GuiCommand, caller, cancellationToken).ConfigureAwait(false),
                _ => new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.UnsupportedCommand", command)),
            };

            if (!isNonLeaseTouchingCommand && response.Success)
            {
                InvalidateVhdxSizeCache();
            }

            return SanitizeResponseForCaller(response, caller, isAdmin);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (TimeoutException ex)
        {
            LogRequestFailed(_logger, command, requestId, ex);
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.Timeout);
        }
        catch (UnauthorizedAccessException ex)
        {
            LogRequestFailed(_logger, command, requestId, ex);
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.AccessDenied);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogRequestFailed(_logger, command, requestId, ex);
            _activityLog.Record(
                ActivityCategory.System,
                ActivitySeverity.Error,
                SandvisorLocalizer.Format("Activity.CommandFailed", command),
                ex.Message,
                titleKey: "Activity.CommandFailed",
                titleArgs: [command],
                diagnosticTrace: $"cmd={command}\nrequestId={requestId}\nerror={ex.GetType().Name}: {ex.Message}",
                ownerSid: caller.Sid);
            return new IpcResponse(requestId, Success: false, ErrorMessage: ex.Message);
        }
    }

    public async Task HandleStreamingRequestAsync(
        IpcRequest request,
        Stream clientPipe,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(clientPipe);
        ArgumentNullException.ThrowIfNull(caller);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        string requestId = TruncateIngressIdentifier(request.RequestId) ?? Guid.NewGuid().ToString("N");
        string command = TruncateIngressIdentifier(request.Command) ?? string.Empty;

        if (caller.SessionId > 0 && !string.IsNullOrWhiteSpace(caller.Sid))
        {
            _warmStandbyPool.ObserveInteractiveUserSid(caller.Sid);
        }

        using IDisposable langScope = SandvisorLocalizer.BeginScope(request.ClientLanguage);
        using IDisposable reqScope = RollingFileLoggerProvider.BeginRequestScope(requestId);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(_orchestratorCts.Token, cancellationToken);

        _ = _adminLeases.IsEffectiveAdmin(caller, touchLease: true);

        if (!IsHostEnvironmentReady)
        {
            await IpcFraming.SendAsync(
                clientPipe,
                HostEnvironmentNotReadyResponse(requestId),
                SandvisorIpcJsonContext.Default.IpcResponse,
                linkedCts.Token).ConfigureAwait(false);
            return;
        }

        if (string.Equals(command, IpcCommandNames.ExecCommand, StringComparison.OrdinalIgnoreCase))
        {
            await _execCoordinator
                .HandleExecStreamAsync(requestId, request, clientPipe, caller, linkedCts.Token)
                .ConfigureAwait(false);
            return;
        }

        await IpcFraming.SendAsync(
            clientPipe,
            new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.UnsupportedCommand", command)),
            SandvisorIpcJsonContext.Default.IpcResponse,
            linkedCts.Token).ConfigureAwait(false);
    }

    public IReadOnlyList<RunningSandboxInfo> GetRunningSandboxesSnapshot()
    {
        return _runtimeCoordinator.GetRunningSandboxesSnapshot();
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _orchestratorCts.CancelAsync().ConfigureAwait(false);
        _hcnNetworkManager.StopWfpNetEventAudit();
        DisposeSystemPowerMonitor();

        // These run side by side: the time for a stop is limited, and one that hangs must not use up that of the others.
        // A software job ends before its virtual machine, so that it can leave the template in order.
        Task sandboxes = _runtimeCoordinator.StopAllSessionsBestEffortAsync(skipSoftwareJobs: true);
        await Task.WhenAll(
            _remediationService.DisposeAsync().AsTask(),
            _provisioningService.DisposeAsync().AsTask(),
            _templateProvisioningService.DisposeAsync().AsTask(),
            _softwareJobCoordinator.DisposeAsync().AsTask()).ConfigureAwait(false);
        await _runtimeCoordinator.StopAllSessionsBestEffortAsync().ConfigureAwait(false);
        await sandboxes.ConfigureAwait(false);
        await _warmStandbyPool.DisposeAsync().ConfigureAwait(false);
        await _legacyCaptureConversionTask.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        _telemetryCoordinator.Dispose();
        _hostProxyResolver.Dispose();
        _updateStagingCoordinator.Dispose();
        _activityLog.Dispose();

        if (_ownsDependencies)
        {
            _hcnNetworkManager.Dispose();
            _configStore.Dispose();
        }

        _orchestratorCts.Dispose();
    }

    internal void RegisterRunningSessionForTesting(ActiveSandboxSession session)
    {
        _runtimeCoordinator.RegisterRunningSessionInternal(session);
    }

    private void InitializeSystemPowerMonitor()
    {
        if (_powerMonitor is not null)
        {
            return;
        }

        bool createdLocally = false;
        SystemPowerMonitor? monitor = _injectedPowerMonitor;
        if (monitor is null && _prerequisiteProbe is null)
        {
            monitor = new SystemPowerMonitor(new LoggerDiagnosticSinkAdapter(_logger));
            createdLocally = true;
        }

        if (monitor is null)
        {
            return;
        }

        // Subscribe BEFORE Start() enables event dispatch so no transition between Start() and
        // handler registration can be dropped. Start() suppresses spurious initial notifications.
        _powerMonitor = monitor;
        _warmStandbyPool.AttachSystemPowerGuard(() => monitor.IsSystemSuspended);
        monitor.PowerStateChanged += OnHostPowerStateChanged;

        if (createdLocally)
        {
            try
            {
                monitor.Start();
            }
            catch
            {
                DisposeSystemPowerMonitor();
                throw;
            }
        }

        LogSystemPowerMonitorReady(_logger, monitor.IsModernStandbyPlatform, monitor.IsSystemSuspended);
    }

    private void DisposeSystemPowerMonitor()
    {
        SystemPowerMonitor? monitor = Interlocked.Exchange(ref _powerMonitor, null);
        if (monitor is null)
        {
            return;
        }

        monitor.PowerStateChanged -= OnHostPowerStateChanged;
        if (!ReferenceEquals(monitor, _injectedPowerMonitor))
        {
            monitor.Dispose();
        }
    }

    private void OnHostPowerStateChanged(bool isSuspended)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        if (isSuspended)
        {
            LogHostEnteredPowerSuspend(_logger);
        }
        else
        {
            LogHostResumedFromPowerSuspend(_logger);
        }

        _warmStandbyPool.NotifySystemPowerStateChanged(isSuspended);
    }

    private void OnManualTemplateSealed(SoftwareTemplateRecord template)
    {
        InvalidateVhdxSizeCache();
        if (Volatile.Read(ref _disposed) != 0 || !HostEnvironmentService.IsRunningElevated())
        {
            return;
        }

        CancellationToken token = _orchestratorCts.Token;
        _ = Task.Run(
            async () =>
            {
                try
                {
                    await _warmStandbyPool.ReconcileAsync(token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    // Expected during service shutdown.
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    LogTemplateSealedReconcileWarning(_logger, template.Id, ex);
                }
            },
            CancellationToken.None);
    }

    private async Task<IpcResponse> HandleGrantAdminSessionAsync(
        string requestId,
        CallerIdentityInfo caller,
        int? targetProcessId,
        CancellationToken cancellationToken)
    {
        AdminLeaseGrantResult result = _adminLeases.GrantLease(caller, targetProcessId ?? 0);
        if (!result.Success)
        {
            return new IpcResponse(
                RequestId: requestId,
                Success: false,
                ErrorMessage: result.ErrorMessage ?? SandvisorLocalizer.Get("ServiceErr.AccessDenied"),
                ErrorCode: result.ErrorCode ?? IpcErrorCodes.AccessDenied);
        }

        if (!string.IsNullOrWhiteSpace(result.TargetUserSid))
        {
            await TryBackfillLegacySandboxesOnLeaseGrantAsync(result.TargetUserSid, cancellationToken)
                .ConfigureAwait(false);
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            HasAdminAccess: true);
    }

    private async Task TryBackfillLegacySandboxesOnLeaseGrantAsync(
        string targetUserSid,
        CancellationToken cancellationToken)
    {
        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        bool hasUnownedSandbox = false;
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            if (string.IsNullOrWhiteSpace(state.Sandboxes[i].OwnerSid))
            {
                hasUnownedSandbox = true;
                break;
            }
        }

        if (!hasUnownedSandbox)
        {
            return;
        }

        int backfilledCount = await _configStore
            .BackfillMissingSandboxOwnersAsync(targetUserSid, cancellationToken)
            .ConfigureAwait(false);
        if (backfilledCount > 0)
        {
            LogInstallOwnerBackfilled(_logger, targetUserSid, backfilledCount);
        }
    }

    private IpcResponse HandleRevokeAdminSession(
        string requestId,
        CallerIdentityInfo caller,
        int? targetProcessId)
    {
        if (!_adminLeases.RevokeLease(caller, targetProcessId))
        {
            return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            HasAdminAccess: _adminLeases.IsEffectiveAdmin(caller, touchLease: false));
    }

    private IpcResponse HandleGetActivityLog(
        string requestId,
        IpcRequest request,
        CallerIdentityInfo caller,
        bool isAdmin)
    {
        bool hasAfterId = request.AfterActivityId.HasValue;
        bool hasAfterRevision = request.AfterActivityRevision.HasValue;
        bool hasBeforeCursor = request.BeforeActivityId.HasValue || request.BeforeActivityTimestampUtcMs.HasValue;

        int cursorModeCount = (hasAfterId ? 1 : 0) + (hasAfterRevision ? 1 : 0) + (hasBeforeCursor ? 1 : 0);
        if (cursorModeCount > 1)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: "Activity query cursors (AfterActivityId, AfterActivityRevision, BeforeActivityId) are mutually exclusive.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (request.BeforeActivityTimestampUtcMs.HasValue && !request.BeforeActivityId.HasValue)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: "BeforeActivityTimestampUtcMs requires BeforeActivityId.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (request.AfterActivityId is < 0)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: "AfterActivityId must be greater than or equal to 0.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (request.AfterActivityRevision is < 0)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: "AfterActivityRevision must be greater than or equal to 0.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (request.BeforeActivityId is <= 0)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: "BeforeActivityId must be greater than 0.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (request.BeforeActivityTimestampUtcMs is < 0)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: "BeforeActivityTimestampUtcMs must be greater than or equal to 0.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        ActivityQueryResult result = _activityLog.Query(new ActivityQueryParameters(
            AfterActivityId: request.AfterActivityId,
            AfterRevision: request.AfterActivityRevision,
            BeforeTimestampUtcMs: request.BeforeActivityTimestampUtcMs,
            BeforeActivityId: request.BeforeActivityId,
            Limit: request.ActivityLimit,
            Filter: request.ActivityFilter,
            CategoryFilter: request.ActivityCategoryFilter,
            SeverityFilter: request.ActivitySeverityFilter,
            FilterCallerSid: isAdmin ? null : (caller.Sid ?? string.Empty)));

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            ActivityEntries: result.Entries,
            HasMoreActivityEntries: result.HasMore,
            LatestActivityRevision: result.LatestRevision,
            ActivityResetRequired: result.ResetRequired);
    }

    private IpcResponse HandleRecordClientActivity(
        string requestId,
        RecordClientActivityRequest? payload,
        CallerIdentityInfo caller)
    {
        if (!_activityLog.TryRecordClientActivity(
            payload,
            caller.Sid,
            out ActivityLogEntry? createdEntry,
            out string? errorCode,
            out string? errorMessage))
        {
            return new IpcResponse(
                RequestId: requestId,
                Success: false,
                ErrorMessage: errorMessage ?? "Invalid client activity payload.",
                ErrorCode: errorCode ?? IpcErrorCodes.InvalidArgument);
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            ActivityEntry: createdEntry);
    }

    private IpcResponse HandleClearActivityLog(string requestId)
    {
        long latestRevision = _activityLog.ClearCompleted(out _);
        ActivityQueryResult remaining = _activityLog.Query(new ActivityQueryParameters(
            Limit: ActivityLogDatabase.DefaultPageSize,
            Filter: ActivityFilterMode.All));

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            ActivityEntries: remaining.Entries,
            HasMoreActivityEntries: false,
            LatestActivityRevision: Math.Max(latestRevision, remaining.LatestRevision));
    }

    private async Task<IpcResponse> HandleListModelProfilesAsync(
        string requestId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        await _hostProxyResolver.EnsureLegacyProxyMigratedAsync(caller.Sid, cancellationToken).ConfigureAwait(false);
        return _modelVaultStore.HandleListModelProfiles(requestId, caller);
    }

    private async Task<IpcResponse> HandleGetUserAiPreferencesAsync(
        string requestId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        await _hostProxyResolver.EnsureLegacyProxyMigratedAsync(caller.Sid, cancellationToken).ConfigureAwait(false);
        return _modelVaultStore.HandleGetUserAiPreferences(requestId, caller);
    }

    private async Task<IpcResponse> HandleSaveUserAiPreferencesAsync(
        string requestId,
        SaveUserAiPreferencesRequest? request,
        CallerIdentityInfo caller,
        bool isAdmin,
        CancellationToken cancellationToken)
    {
        await _hostProxyResolver.EnsureLegacyProxyMigratedAsync(caller.Sid, cancellationToken).ConfigureAwait(false);
        return _modelVaultStore.HandleSaveUserAiPreferences(requestId, request, caller, isAdmin);
    }

    private async Task<IpcResponse> HandleTestModelConnectionAsync(
        string requestId,
        TestModelConnectionRequest? request,
        CallerIdentityInfo caller,
        bool isAdmin,
        CancellationToken cancellationToken)
    {
        await _hostProxyResolver.EnsureLegacyProxyMigratedAsync(caller.Sid, cancellationToken).ConfigureAwait(false);
        return await _modelVaultStore
            .HandleTestModelConnectionAsync(requestId, request, caller, isAdmin, cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task<IpcResponse> HandleGetStatusAsync(
        string requestId,
        CallerIdentityInfo caller,
        bool isAdmin,
        CancellationToken cancellationToken)
    {
        await _hostProxyResolver.EnsureLegacyProxyMigratedAsync(caller.Sid, cancellationToken).ConfigureAwait(false);
        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyList<RunningSandboxInfo> running = _runtimeCoordinator.GetRunningSandboxesSnapshotForCaller(
            caller,
            isAdmin,
            out bool hasOtherUsersRunning,
            out bool hasActiveTemplateMaintenance,
            out bool hasRestartingTemplateMaintenance,
            state.Apps);

        bool hasOtherUsersPersisted = false;
        if (!isAdmin)
        {
            for (int i = 0; i < state.Sandboxes.Count; i++)
            {
                if (!HostEnvironmentService.IsOwnedByCaller(state.Sandboxes[i].OwnerSid, caller.Sid))
                {
                    hasOtherUsersPersisted = true;
                    break;
                }
            }
        }

        bool hasOtherUsersResources = !isAdmin && (hasOtherUsersPersisted || hasOtherUsersRunning);
        WarmStandbyStatus standby = await _warmStandbyPool.GetStatusAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyList<HostGpuDeviceInfo> hostGpus = GetCachedHostGpus();
        BuildProgressInfo? buildProgress = _provisioningService.GetLatestProgress();
        BuildProgressInfo? templateBuildProgress = _templateProvisioningService.GetLatestProgress();
        HostPrerequisiteReport? hostPrerequisites = GetCurrentHostPrerequisitesSnapshot();
        HostRemediationProgress? remediationProgress = _remediationService.GetLatestProgress();

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            State: state,
            RunningSandboxes: running,
            StandbyStatus: standby,
            HostGpus: hostGpus,
            BuildProgress: buildProgress,
            TemplateBuildProgress: templateBuildProgress,
            ActiveLaunchPhase: _runtimeCoordinator.CurrentLaunchPhase,
            HasAdminAccess: isAdmin,
            HasOtherUsersResources: hasOtherUsersResources,
            HasOtherUsersRunningSandboxes: hasOtherUsersRunning,
            HasActiveTemplateMaintenance: hasActiveTemplateMaintenance,
            HasRestartingTemplateMaintenance: hasRestartingTemplateMaintenance,
            ActiveCopyOperations: _runtimeCoordinator.GetActiveCopyOperationsForCaller(caller, isAdmin),
            IsHostEnvironmentReady: hostPrerequisites?.IsRuntimeReady ?? true,
            IsHostOsSupported: hostPrerequisites?.IsOsSupported ?? true,
            IsHostRebootPending: hostPrerequisites?.IsRebootPending ?? false,
            IsHostRemediationInProgress: _remediationService.IsRemediationInProgress,
            HostPrerequisites: hostPrerequisites,
            HostRemediationProgress: remediationProgress,
            ServiceVersion: HostDiagnosticsSnapshot.GetInformationalVersion(typeof(SandboxOrchestrator).Assembly),
            TemplateSoftwareJob: _softwareJobCoordinator.GetJobSnapshotForCaller(caller, isAdmin),
            EditingTemplateIds: _runtimeCoordinator.GetEditingTemplateIds());
    }

    private async Task<IpcResponse> HandleGetHostPrerequisitesAsync(
        string requestId,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        HostPrerequisiteReport refreshed = HostPrerequisiteEvaluator.Evaluate(
            _configStore.DataRootPath,
            probe: _prerequisiteProbe);
        await OnHostPrerequisiteReportUpdatedAsync(refreshed, triggerHotRecovery: false)
            .ConfigureAwait(false);

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            IsHostEnvironmentReady: refreshed.IsRuntimeReady,
            IsHostOsSupported: refreshed.IsOsSupported,
            IsHostRebootPending: refreshed.IsRebootPending,
            IsHostRemediationInProgress: _remediationService.IsRemediationInProgress,
            HostPrerequisites: refreshed,
            HostRemediationProgress: _remediationService.GetLatestProgress());
    }

    private IpcResponse HandleGetHostRemediationProgress(string requestId)
    {
        HostPrerequisiteReport? report = GetCurrentHostPrerequisitesSnapshot();
        HostRemediationProgress? progress = _remediationService.GetLatestProgress();
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            IsHostEnvironmentReady: report?.IsRuntimeReady ?? true,
            IsHostOsSupported: report?.IsOsSupported ?? true,
            IsHostRebootPending: report?.IsRebootPending ?? false,
            IsHostRemediationInProgress: _remediationService.IsRemediationInProgress,
            HostPrerequisites: report,
            HostRemediationProgress: progress);
    }

    private IpcResponse HandleRemediateHostPrerequisites(
        string requestId,
        HostRemediationActions? requestedActions)
    {
        HostRemediationStartResult result = _remediationService.StartRemediation(requestedActions);
        HostPrerequisiteReport? report = GetCurrentHostPrerequisitesSnapshot();
        return new IpcResponse(
            RequestId: requestId,
            Success: result.Started,
            ErrorMessage: result.ErrorMessage,
            IsHostEnvironmentReady: report?.IsRuntimeReady ?? true,
            IsHostOsSupported: report?.IsOsSupported ?? true,
            IsHostRebootPending: report?.IsRebootPending ?? false,
            IsHostRemediationInProgress: _remediationService.IsRemediationInProgress,
            HostPrerequisites: report,
            HostRemediationProgress: result.Progress);
    }

    private IpcResponse HandleRequestSystemRestart(string requestId)
    {
        HostPrerequisiteReport refreshed = HostPrerequisiteEvaluator.Evaluate(
            _configStore.DataRootPath,
            probe: _prerequisiteProbe);
        lock (_hostReadinessLock)
        {
            _hostPrerequisites = refreshed;
        }

        HostRestartResult result = _remediationService.RequestSystemRestart(refreshed.IsRebootPending);
        return new IpcResponse(
            RequestId: requestId,
            Success: result.Succeeded,
            ErrorMessage: result.ErrorMessage,
            IsHostEnvironmentReady: refreshed.IsRuntimeReady,
            IsHostOsSupported: refreshed.IsOsSupported,
            IsHostRebootPending: refreshed.IsRebootPending,
            IsHostRemediationInProgress: _remediationService.IsRemediationInProgress,
            HostPrerequisites: refreshed);
    }

    private async Task OnHostPrerequisiteReportUpdatedAsync(
        HostPrerequisiteReport updatedReport,
        bool triggerHotRecovery)
    {
        bool wasReady;
        lock (_hostReadinessLock)
        {
            wasReady = _hostPrerequisites?.IsRuntimeReady ?? false;
            _hostPrerequisites = updatedReport;
        }

        if (!updatedReport.IsRuntimeReady)
        {
            return;
        }

        HostPrerequisiteEvaluator.ClearRebootPendingMarkerBestEffort(_configStore.DataRootPath);

        if (!triggerHotRecovery && wasReady)
        {
            return;
        }

        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        if (HostEnvironmentService.IsRunningElevated()
            && Interlocked.Exchange(ref _hostVirtualizationInitialized, 1) == 0)
        {
            HostEnvironmentService.EnsureHostVirtualizationPrerequisites(_logger);
        }

        if (HostEnvironmentService.IsRunningElevated())
        {
            try
            {
                SandvisorStateDocument state = await _configStore
                    .GetStateAsync(_orchestratorCts.Token)
                    .ConfigureAwait(false);
                if (state.Settings.EnableWarmStandby)
                {
                    await _warmStandbyPool.ReconcileAsync(_orchestratorCts.Token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                LogHotRecoveryReconcileWarning(_logger, ex);
            }
        }
    }

    private HostPrerequisiteReport? GetCurrentHostPrerequisitesSnapshot()
    {
        lock (_hostReadinessLock)
        {
            return _hostPrerequisites;
        }
    }

    private IReadOnlyList<HostGpuDeviceInfo> GetCachedHostGpus()
    {
        long nowMs = Environment.TickCount64;
        lock (_gpuCacheLock)
        {
            if (_cachedHostGpus is not null && nowMs < _gpuCacheExpiresAtMs)
            {
                return _cachedHostGpus;
            }
        }

        IReadOnlyList<HostGpuDeviceInfo> discovered;
        try
        {
            discovered = GpuDiscovery.EnumeratePartitionableGpus();
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            discovered = [];
        }

        long expiresAtMs = Environment.TickCount64 + (long)s_gpuCacheTtl.TotalMilliseconds;
        lock (_gpuCacheLock)
        {
            _cachedHostGpus = discovered;
            _gpuCacheExpiresAtMs = expiresAtMs;
            return discovered;
        }
    }

    private async Task<IpcResponse> HandleUpdateSettingsAsync(
        string requestId,
        SandvisorGlobalSettings? settings,
        CallerIdentityInfo caller,
        bool isAdmin,
        CancellationToken cancellationToken)
    {
        if (settings is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        if (!SandvisorStateNormalizer.TryValidateSettings(
                settings,
                out SandvisorGlobalSettings sanitizedSettings,
                out string? validationError))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: validationError ?? "Invalid settings payload.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        await _hostProxyResolver.EnsureLegacyProxyMigratedAsync(caller.Sid, cancellationToken).ConfigureAwait(false);
        SandvisorStateDocument currentState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        SandvisorGlobalSettings previousUserSettings = currentState.GetEffectiveSettingsForUser(caller.Sid);

        // Enforce server-authoritative host proxy privilege rules (never trust client AllowPrivateLanHostProxy).
        bool hasNonDefaultHostProxy = sanitizedSettings.HostProxyMode != HostProxyMode.System
            || !string.IsNullOrWhiteSpace(sanitizedSettings.HostCustomProxyUrl);
        if (hasNonDefaultHostProxy && string.IsNullOrWhiteSpace(caller.Sid))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.AccessDenied"),
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        bool effectiveAllowPrivateLanHostProxy = false;
        if (!string.IsNullOrWhiteSpace(sanitizedSettings.HostCustomProxyUrl))
        {
            if (!HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
                sanitizedSettings.HostCustomProxyUrl,
                allowPrivateLanProxy: true,
                out Uri? parsedCustomProxy,
                out _,
                out string? proxyError)
                || parsedCustomProxy is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: proxyError ?? "Invalid host custom proxy URL.",
                    ErrorCode: IpcErrorCodes.InvalidArgument);
            }

            string canonicalCustomProxy = HostProxyPolicy.NormalizeForStorage(parsedCustomProxy);
            bool proxyUrlUnchanged = HostProxyPolicy.AreSameProxyUrl(
                previousUserSettings.HostCustomProxyUrl,
                canonicalCustomProxy);
            bool requiresAdminAuth = HostProxyPolicy.RequiresAdminAuthorization(parsedCustomProxy);
            bool isLiteralPrivateLan = HostProxyPolicy.IsLiteralPrivateLanProxy(parsedCustomProxy);
            bool canAuthorizePrivateLan = isAdmin
                || (proxyUrlUnchanged && previousUserSettings.AllowPrivateLanHostProxy);

            // Preserve unchanged legacy/non-admin hostname proxies with AllowPrivateLanHostProxy = false
            // across unrelated Settings edits (while requiring elevation for literal private-LAN IPs or
            // any newly set/changed private-LAN/hostname proxy).
            if (requiresAdminAuth && !canAuthorizePrivateLan && (isLiteralPrivateLan || !proxyUrlUnchanged))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            effectiveAllowPrivateLanHostProxy = requiresAdminAuth && canAuthorizePrivateLan;
            sanitizedSettings = sanitizedSettings with
            {
                HostCustomProxyUrl = canonicalCustomProxy,
                AllowPrivateLanHostProxy = effectiveAllowPrivateLanHostProxy,
            };
        }
        else
        {
            sanitizedSettings = sanitizedSettings with
            {
                HostCustomProxyUrl = null,
                AllowPrivateLanHostProxy = false,
            };
        }

        if (!isAdmin)
        {
            if (HasAdminSettingChanged(currentState.Settings, sanitizedSettings))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            if (string.IsNullOrWhiteSpace(caller.Sid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            SandvisorGlobalSettings updatedUserSettings = await _configStore
                .UpdateUserSettingsAsync(caller.Sid, sanitizedSettings, cancellationToken)
                .ConfigureAwait(false);

            SandvisorStateDocument userState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            _runtimeCoordinator.SyncRunningSessionsBackgroundFocusPolicy(userState);
            if ((HasStandbyTargetSettingChanged(previousUserSettings, updatedUserSettings)
                    || _warmStandbyPool.NeedsTargetReconcileForSettings(userState, updatedUserSettings))
                && userState.Settings.EnableWarmStandby
                && (HostEnvironmentService.IsRunningElevated() || _warmStandbyPool.CustomReplenishBootAsync is not null)
                && _warmStandbyPool.MatchesActiveStandbySettingsUser(userState, caller.Sid))
            {
                await _warmStandbyPool.ReconcileAsync(cancellationToken).ConfigureAwait(false);
            }

            WarmStandbyStatus userStandby = await _warmStandbyPool.GetStatusAsync(cancellationToken).ConfigureAwait(false);

            _activityLog.RecordDebug(
                ActivityCategory.System,
                "User preferences updated",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"ToastPosition={updatedUserSettings.ToastPosition}, Animations={updatedUserSettings.EnableAnimations}, UiLanguage={updatedUserSettings.UiLanguage}, UiTheme={updatedUserSettings.UiTheme}"),
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"scope=User\ntoastPosition={updatedUserSettings.ToastPosition}\nenableAnimations={updatedUserSettings.EnableAnimations}\ndefaultGpu={updatedUserSettings.DefaultGpuMode}\ndefaultNetwork={updatedUserSettings.DefaultNetworkMode}\ndefaultLifecycle={updatedUserSettings.DefaultLifecycleMode}\nuiLanguage={updatedUserSettings.UiLanguage}\nuiTheme={updatedUserSettings.UiTheme}"),
                ownerSid: caller.Sid);

            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                State: userState,
                StandbyStatus: userStandby);
        }

        // Validate DataRootPath server-side strictly AFTER confirming admin privilege and ONLY when
        // DataRootPath is actually changing (preserving legacy data roots and non-admin ElevationRequired errors).
        string currentDataRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(currentState.Settings.DataRootPath));
        string rawIncomingRoot = (settings.DataRootPath ?? string.Empty).Trim().Trim('"').Trim();
        bool dataRootChanged = !string.Equals(
            currentDataRoot,
            Path.TrimEndingDirectorySeparator(rawIncomingRoot.Replace('/', '\\')),
            StringComparison.OrdinalIgnoreCase);
        if (dataRootChanged)
        {
            if (!HostPathMappingPolicy.TryValidateDataRootPath(
                    settings.DataRootPath,
                    out string validatedDataRoot,
                    out string dataRootError,
                    out bool isPolicyBlock))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: dataRootError,
                    ErrorCode: isPolicyBlock ? IpcErrorCodes.SensitivePathBlocked : IpcErrorCodes.InvalidArgument);
            }

            sanitizedSettings = sanitizedSettings with { DataRootPath = validatedDataRoot };
        }
        else
        {
            sanitizedSettings = sanitizedSettings with { DataRootPath = currentDataRoot };
        }

        SandvisorGlobalSettings updated = await _configStore
            .UpdateAdminSettingsAsync(caller.Sid, sanitizedSettings, cancellationToken)
            .ConfigureAwait(false);

        SandvisorLocalizer.SetLanguage(updated.UiLanguage);
        bool isDebug = DiagnosticLogPaths.IsDebugLogLevel(updated.LogLevel);
        _activityLog.IsDebugEnabled = isDebug;
        _onDebugLogLevelChanged?.Invoke(isDebug);
        _runtimeCoordinator.SetDebugLoggingEnabled(isDebug);
        _runtimeCoordinator.SetDefaultBehaviorMonitoringEnabled(updated.EnableBehaviorMonitoring);
        _runtimeCoordinator.SetDefaultApiHookingEnabled(
            updated.EnableBehaviorMonitoring && updated.EnableApiHooking);
        _telemetryCoordinator.SetMaxTelemetryStorageMb(updated.MaxTelemetryStorageMb);
        _telemetryCoordinator.SetMaxRetainedEphemeralTelemetryCount(updated.MaxRetainedEphemeralTelemetryCount);
        _activityLog.SetMaxStorageMb(updated.MaxActivityStorageMb);
        await _runtimeCoordinator.SyncRunningSessionsDebugLoggingAsync(isDebug, cancellationToken).ConfigureAwait(false);

        LogSettingsUpdated(
            _logger,
            updated.LogLevel,
            isDebug,
            updated.EnableWarmStandby,
            updated.EnableBehaviorMonitoring,
            updated.MaxTelemetryStorageMb,
            updated.MaxActivityStorageMb);

        if (HostEnvironmentService.IsRunningElevated()
            || !updated.EnableWarmStandby
            || _warmStandbyPool.CustomReplenishBootAsync is not null)
        {
            await _warmStandbyPool.ReconcileAsync(cancellationToken).ConfigureAwait(false);
        }

        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        _runtimeCoordinator.SyncRunningSessionsBackgroundFocusPolicy(state);
        WarmStandbyStatus standby = await _warmStandbyPool.GetStatusAsync(cancellationToken).ConfigureAwait(false);

        _activityLog.RecordDebug(
            ActivityCategory.System,
            "Settings updated",
            string.Create(
                CultureInfo.InvariantCulture,
                $"LogLevel={updated.LogLevel}, ToastPosition={updated.ToastPosition}, Animations={updated.EnableAnimations}, BehaviorMonitoring={updated.EnableBehaviorMonitoring}, MaxTelemetryMb={updated.MaxTelemetryStorageMb}, MaxActivityMb={updated.MaxActivityStorageMb}"),
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"scope=Machine\nlogLevel={updated.LogLevel}\ntoastPosition={updated.ToastPosition}\nenableAnimations={updated.EnableAnimations}\nenableBehaviorMonitoring={updated.EnableBehaviorMonitoring}\nmaxTelemetryStorageMb={updated.MaxTelemetryStorageMb}\nmaxActivityStorageMb={updated.MaxActivityStorageMb}\nwarmStandby={updated.EnableWarmStandby}\ndefaultGpu={updated.DefaultGpuMode}\ndefaultNetwork={updated.DefaultNetworkMode}\ndefaultLifecycle={updated.DefaultLifecycleMode}\nuiLanguage={updated.UiLanguage}\nuiTheme={updated.UiTheme}"),
            ownerSid: caller.Sid);

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            State: state,
            StandbyStatus: standby);
    }

    private static bool IsPassiveReadOnlyCommand(string? command)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return false;
        }

        return command.Trim().ToUpperInvariant() switch
        {
            "GETSTATUS"
            or "GETSTATE"
            or "GETHOSTPREREQUISITES"
            or "GETHOSTREMEDIATIONPROGRESS"
            or "GETACTIVITYLOG"
            or "GETBUILDPROGRESS"
            or "GETTEMPLATEBUILDPROGRESS"
            or "GETTEMPLATESOFTWAREJOBPROGRESS"
            or "GETTEMPLATESOFTWAREICONS"
            or "GETSANDBOXTELEMETRY"
            or "GETSANDBOXTELEMETRYSUMMARY"
            or "GETSANDBOXRUNTIMEMETRICS"
            or "GETTELEMETRYOVERVIEW"
            or "QUERYSANDBOXTELEMETRYPAGE"
            or "QUERYUNIFIEDBEHAVIORPAGE"
            or "GETUNIFIEDBEHAVIOREVIDENCE"
            or "GETPROCESSICONS"
            or "QUERYSANDBOXTIMELINE"
            or "GETDETECTIONANALYSIS"
            or "GETDETECTIONREPORT"
            or "LISTRULEPACKS"
            or "GETRULEPACKPREVIEW"
            or "LISTMODELPROFILES"
            or "GETUSERAIPREFERENCES"
            or "ENUMERATEHOSTADAPTERS"
            or "ENUMERATEHOSTVPNADAPTERS" => true,
            _ => false,
        };
    }

    private static bool IsVirtualizationRequiredCommand(string normalizedCommand)
    {
        return normalizedCommand switch
        {
            "INSPECTISO"
            or "BUILDBASEIMAGE"
            or "CREATETEMPLATE"
            or "CLONETEMPLATE"
            or "STARTTEMPLATEMAINTENANCE"
            or "SEALTEMPLATE"
            or "STARTTEMPLATESOFTWAREJOB"
            or "MODIFYTEMPLATESOFTWAREJOB"
            or "REFRESHTEMPLATESOFTWAREINVENTORY"
            or "UPSERTSANDBOX"
            or "LAUNCHSANDBOX"
            or "RESTARTSANDBOX"
            or "SAVESANDBOXSTATE"
            or "CREATESNAPSHOT"
            or "ROLLBACKSNAPSHOT"
            or "COMPACTSANDBOXDISK"
            or "UPDATENETWORKACL"
            or "RUNOFFLINEDISKSCAN"
            or "ENDSANDBOXANALYSIS"
            or "EXTRACTARTIFACTS"
            or "DUMPPROCESSMEMORY"
            or "EXECCOMMAND"
            or "EXECJOBCONTROL"
            or "COPYSANDBOXFILES"
            or "GUICOMMAND" => true,
            _ => false,
        };
    }

    private IpcResponse HostEnvironmentNotReadyResponse(string requestId)
    {
        HostPrerequisiteReport? report = GetCurrentHostPrerequisitesSnapshot();
        return new IpcResponse(
            RequestId: requestId,
            Success: false,
            ErrorMessage: SandvisorLocalizer.Get("ServiceErr.HostEnvironmentNotReady"),
            ErrorCode: IpcErrorCodes.HostEnvironmentNotReady,
            IsHostEnvironmentReady: false,
            IsHostOsSupported: report?.IsOsSupported ?? true,
            IsHostRebootPending: report?.IsRebootPending ?? false,
            IsHostRemediationInProgress: _remediationService.IsRemediationInProgress,
            HostPrerequisites: report);
    }

    private async Task TryBackfillInstallOwnerSidAsync(CancellationToken cancellationToken)
    {
        string sidFilePath = Path.Combine(_configStore.DataRootPath, SandvisorConstants.InstallOwnerSidFileName);
        if (!File.Exists(sidFilePath))
        {
            return;
        }

        try
        {
            string rawSid = (await File.ReadAllTextAsync(sidFilePath, cancellationToken).ConfigureAwait(false)).Trim();
            if (string.IsNullOrWhiteSpace(rawSid))
            {
                HostEnvironmentService.TryDeleteFileBestEffort(sidFilePath, _logger);
                return;
            }

            var parsedSid = new SecurityIdentifier(rawSid);
            int backfilledCount = await _configStore
                .BackfillMissingSandboxOwnersAsync(parsedSid.Value, cancellationToken)
                .ConfigureAwait(false);
            if (backfilledCount > 0)
            {
                LogInstallOwnerBackfilled(_logger, parsedSid.Value, backfilledCount);
            }

            HostEnvironmentService.TryDeleteFileBestEffort(sidFilePath, _logger);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            LogInstallOwnerBackfillWarning(_logger, sidFilePath, ex);
        }
    }

    internal static bool HasStandbyTargetSettingChanged(
        SandvisorGlobalSettings previous,
        SandvisorGlobalSettings updated)
    {
        ArgumentNullException.ThrowIfNull(previous);
        ArgumentNullException.ThrowIfNull(updated);

        return previous.DefaultNetworkMode != updated.DefaultNetworkMode
            || previous.DefaultGpuMode != updated.DefaultGpuMode
            || !string.Equals(
                previous.DefaultTemplateId?.Trim() ?? string.Empty,
                updated.DefaultTemplateId?.Trim() ?? string.Empty,
                StringComparison.OrdinalIgnoreCase)
            || previous.DefaultProcessorCount != updated.DefaultProcessorCount
            || previous.DefaultMemoryLimitMb != updated.DefaultMemoryLimitMb
            || WarmStandbyPool.IsStandbyConfigurationEligible(previous)
                != WarmStandbyPool.IsStandbyConfigurationEligible(updated);
    }

    internal static bool HasAdminSettingChanged(
        SandvisorGlobalSettings current,
        SandvisorGlobalSettings incoming)
    {
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(incoming);

        if (!string.Equals(
            NormalizeDirectoryForCompare(current.DataRootPath),
            NormalizeDirectoryForCompare(incoming.DataRootPath),
            StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return current.EnableWarmStandby != incoming.EnableWarmStandby
            || !string.Equals(
                current.LogLevel?.Trim() ?? string.Empty,
                incoming.LogLevel?.Trim() ?? string.Empty,
                StringComparison.OrdinalIgnoreCase)
            || current.MaxTelemetryStorageMb != incoming.MaxTelemetryStorageMb
            || current.MaxRetainedEphemeralTelemetryCount != incoming.MaxRetainedEphemeralTelemetryCount
            || current.MaxActivityStorageMb != incoming.MaxActivityStorageMb
            || current.EnableBehaviorMonitoring != incoming.EnableBehaviorMonitoring
            || current.EnableApiHooking != incoming.EnableApiHooking
            || current.TemplateProcessorCount != incoming.TemplateProcessorCount
            || current.TemplateMemoryLimitMb != incoming.TemplateMemoryLimitMb
            || current.TemplateNetworkMode != incoming.TemplateNetworkMode
            || current.TemplateClipboardMode != incoming.TemplateClipboardMode
            || current.TemplateTrimBackgroundServices != incoming.TemplateTrimBackgroundServices
            || current.TemplateDisableSmartAppControl != incoming.TemplateDisableSmartAppControl
            || !string.Equals(
                current.TemplateGuestUsername,
                incoming.TemplateGuestUsername,
                StringComparison.Ordinal)
            || !SandboxRuntimeCoordinator.AreNetworkConfigsEqual(
                current.TemplateCustomNetworkProfile,
                incoming.TemplateCustomNetworkProfile);
    }

    private static string NormalizeDirectoryForCompare(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        string trimmed = path.Trim();
        try
        {
            return Path.TrimEndingDirectorySeparator(Path.GetFullPath(trimmed));
        }
        catch (ArgumentException)
        {
            return trimmed;
        }
        catch (NotSupportedException)
        {
            return trimmed;
        }
        catch (PathTooLongException)
        {
            return trimmed;
        }
    }

    private IpcResponse SanitizeResponseForCaller(
        IpcResponse response,
        CallerIdentityInfo caller,
        bool isAdmin)
    {
        SandvisorStateDocument? sanitizedState = response.State is not null
            ? FilterAndSanitizeStateForCaller(response.State, caller, isAdmin)
            : null;
        BaseImageRecord? sanitizedBaseImage = response.BaseImage is not null && !string.IsNullOrEmpty(response.BaseImage.ProtectedPasswordBase64)
            ? response.BaseImage with { ProtectedPasswordBase64 = string.Empty }
            : response.BaseImage;
        SoftwareTemplateRecord? sanitizedTemplate = response.Template is not null
            ? SanitizeTemplateForCaller(response.Template)
            : null;
        SandboxProfile? sanitizedSandbox = response.Sandbox is not null
            ? PopulateSandboxDiskSizes(response.Sandbox)
            : null;
        SnapshotRecord? sanitizedSnapshot = response.Snapshot is not null
            ? PopulateSnapshotDiskSize(response.Snapshot)
            : null;

        if (ReferenceEquals(sanitizedState, response.State)
            && ReferenceEquals(sanitizedBaseImage, response.BaseImage)
            && ReferenceEquals(sanitizedTemplate, response.Template)
            && ReferenceEquals(sanitizedSandbox, response.Sandbox)
            && ReferenceEquals(sanitizedSnapshot, response.Snapshot))
        {
            return response;
        }

        return response with
        {
            State = sanitizedState,
            BaseImage = sanitizedBaseImage,
            Template = sanitizedTemplate,
            Sandbox = sanitizedSandbox,
            Snapshot = sanitizedSnapshot,
        };
    }

    private SandvisorStateDocument FilterAndSanitizeStateForCaller(
        SandvisorStateDocument state,
        CallerIdentityInfo caller,
        bool isAdmin)
    {
        List<BaseImageRecord> sanitizedBaseImages = new(state.BaseImages.Count);
        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            BaseImageRecord image = state.BaseImages[i];
            sanitizedBaseImages.Add(string.IsNullOrEmpty(image.ProtectedPasswordBase64)
                ? image
                : image with { ProtectedPasswordBase64 = string.Empty });
        }

        List<SoftwareTemplateRecord> sanitizedTemplates = new(state.Templates.Count);
        for (int i = 0; i < state.Templates.Count; i++)
        {
            sanitizedTemplates.Add(SanitizeTemplateForCaller(state.Templates[i]));
        }

        IReadOnlyList<SandboxProfile> rawVisibleSandboxes = isAdmin
            ? state.Sandboxes
            : FilterSandboxesListForCaller(state.Sandboxes, caller);

        List<SandboxProfile> sizedSandboxes = new(rawVisibleSandboxes.Count);
        for (int i = 0; i < rawVisibleSandboxes.Count; i++)
        {
            sizedSandboxes.Add(PopulateSandboxDiskSizes(rawVisibleSandboxes[i]));
        }

        SandvisorGlobalSettings effectiveSettings = state.GetEffectiveSettingsForUser(caller.Sid);
        if (!isAdmin && !string.IsNullOrWhiteSpace(effectiveSettings.HomeSelectedSandboxId))
        {
            bool canSeeSelected = false;
            for (int i = 0; i < sizedSandboxes.Count; i++)
            {
                if (string.Equals(
                    sizedSandboxes[i].Id,
                    effectiveSettings.HomeSelectedSandboxId,
                    StringComparison.OrdinalIgnoreCase))
                {
                    canSeeSelected = true;
                    break;
                }
            }

            if (!canSeeSelected)
            {
                effectiveSettings = effectiveSettings with { HomeSelectedSandboxId = null };
            }
        }

        IReadOnlyList<SandboxAppEntry>? callerApps = FilterAppsListForCaller(state.Apps, caller);

        return state with
        {
            Settings = effectiveSettings,
            BaseImages = sanitizedBaseImages,
            Templates = sanitizedTemplates,
            Sandboxes = sizedSandboxes,
            UserSettings = null,
            Apps = callerApps,
        };
    }

    private static List<SandboxAppEntry> FilterAppsListForCaller(
        IReadOnlyList<SandboxAppEntry>? apps,
        CallerIdentityInfo caller)
    {
        if (apps is null || apps.Count == 0)
        {
            return [];
        }

        string callerSid = caller.Sid?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(callerSid))
        {
            return [];
        }

        var visible = new List<SandboxAppEntry>(apps.Count);
        for (int i = 0; i < apps.Count; i++)
        {
            SandboxAppEntry app = apps[i];
            if (HostEnvironmentService.IsOwnedByCaller(app.OwnerSid, callerSid))
            {
                visible.Add(app);
            }
        }

        return visible;
    }

    private static string? TruncateIngressIdentifier(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string trimmed = raw.Trim();
        return trimmed.Length <= 64 ? trimmed : trimmed[..64];
    }

    private SoftwareTemplateRecord SanitizeTemplateForCaller(SoftwareTemplateRecord template)
    {
        bool isImmutable = template.IsSealedReadOnly && !_runtimeCoordinator.IsTemplateInMaintenance(template.Id);
        TimeSpan ttl = isImmutable ? s_immutableVhdxSizeCacheTtl : s_runningVhdxSizeCacheTtl;
        long? fileSizeBytes = TryReadCachedFileSizeBestEffort(template.VhdxPath, ttl, isImmutable);
        if (string.IsNullOrEmpty(template.ProtectedPasswordBase64)
            && template.SoftwareDiskSnapshot is null
            && template.FileSizeBytes == fileSizeBytes)
        {
            return template;
        }

        return template with
        {
            ProtectedPasswordBase64 = null,
            SoftwareDiskSnapshot = null,
            FileSizeBytes = fileSizeBytes,
        };
    }

    private SandboxProfile PopulateSandboxDiskSizes(SandboxProfile sandbox)
    {
        bool isStopped = !_runtimeCoordinator.IsRunning(sandbox.Id);
        TimeSpan ttl = isStopped ? s_stoppedVhdxSizeCacheTtl : s_runningVhdxSizeCacheTtl;
        long? activeFileSizeBytes = TryReadCachedFileSizeBestEffort(sandbox.ActiveVhdxPath, ttl, isImmutableSnapshot: isStopped);
        long? savedStateFileSizeBytes = !string.IsNullOrWhiteSpace(sandbox.SavedStateFilePath)
            ? TryReadCachedFileSizeBestEffort(sandbox.SavedStateFilePath, s_immutableVhdxSizeCacheTtl, isImmutableSnapshot: true)
            : null;
        IReadOnlyList<SnapshotRecord> snapshots = sandbox.Snapshots;
        List<SnapshotRecord>? updatedSnapshots = null;

        for (int i = 0; i < snapshots.Count; i++)
        {
            SnapshotRecord sizedSnap = PopulateSnapshotDiskSize(snapshots[i]);
            if (!ReferenceEquals(sizedSnap, snapshots[i]))
            {
                updatedSnapshots ??= [.. snapshots];
                updatedSnapshots[i] = sizedSnap;
            }
        }

        if (sandbox.FileSizeBytes == activeFileSizeBytes
            && sandbox.SavedStateFileSizeBytes == savedStateFileSizeBytes
            && updatedSnapshots is null)
        {
            return sandbox;
        }

        return sandbox with
        {
            FileSizeBytes = activeFileSizeBytes,
            SavedStateFileSizeBytes = savedStateFileSizeBytes,
            Snapshots = updatedSnapshots ?? snapshots,
        };
    }

    private SnapshotRecord PopulateSnapshotDiskSize(SnapshotRecord snapshot)
    {
        long? fileSizeBytes = TryReadCachedFileSizeBestEffort(snapshot.FrozenVhdxPath, s_immutableVhdxSizeCacheTtl, isImmutableSnapshot: true);
        return snapshot.FileSizeBytes == fileSizeBytes
            ? snapshot
            : snapshot with { FileSizeBytes = fileSizeBytes };
    }

    private void InvalidateVhdxSizeCache()
    {
        Interlocked.Increment(ref _vhdxSizeCacheEpoch);
        _vhdxSizeCache.Clear();
    }

    private long? TryReadCachedFileSizeBestEffort(string? filePath, TimeSpan ttl, bool isImmutableSnapshot)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return null;
        }

        long nowTs = Stopwatch.GetTimestamp();
        if (_vhdxSizeCache.TryGetValue(filePath, out CachedFileSize cached)
            && (!isImmutableSnapshot || cached.IsImmutableSnapshot)
            && Stopwatch.GetElapsedTime(cached.CapturedAtTimestamp, nowTs) < ttl)
        {
            return cached.SizeBytes;
        }

        long capturedEpoch = Volatile.Read(ref _vhdxSizeCacheEpoch);
        long bytes = HostEnvironmentService.TryGetFileSizeBytes(filePath);
        long? resolved = bytes >= 0 ? bytes : null;

        if (Volatile.Read(ref _vhdxSizeCacheEpoch) == capturedEpoch)
        {
            if (_vhdxSizeCache.Count >= MaxCachedVhdxSizeEntries)
            {
                _vhdxSizeCache.Clear();
            }

            _vhdxSizeCache[filePath] = new CachedFileSize(resolved, nowTs, isImmutableSnapshot);
        }

        return resolved;
    }

    private static List<SandboxProfile> FilterSandboxesListForCaller(
        IReadOnlyList<SandboxProfile> sandboxes,
        CallerIdentityInfo caller)
    {
        List<SandboxProfile> owned = [];
        for (int i = 0; i < sandboxes.Count; i++)
        {
            if (HostEnvironmentService.IsOwnedByCaller(sandboxes[i].OwnerSid, caller.Sid))
            {
                owned.Add(sandboxes[i]);
            }
        }

        return owned;
    }

    private static IpcResponse HandleEnumerateHostAdapters(string requestId)
    {
        IReadOnlyList<string> adapters = HostEnvironmentService.EnumerateHostPhysicalAdapters();
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            HostNetworkAdapters: adapters);
    }

    private static IpcResponse HandleEnumerateHostVpnAdapters(string requestId)
    {
        IReadOnlyList<HostVpnAdapterInfo> adapters = HostVpnAdapterDiscovery.EnumerateHostVpnAdapters();
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            HostVpnAdapters: adapters);
    }

    [LoggerMessage(
        EventId = 2001,
        Level = LogLevel.Information,
        Message = "Sandvisor orchestrator initialized (dataRoot={DataRoot}, sandboxes={SandboxCount}, templates={TemplateCount}).")]
    private static partial void LogOrchestratorInitialized(
        ILogger logger,
        string dataRoot,
        int sandboxCount,
        int templateCount);

    [LoggerMessage(
        EventId = 2002,
        Level = LogLevel.Information,
        Message = "Sandvisor orchestrator started without elevation; skipping VMMS certificate, HvSocket HKLM registration, orphan VM cleanup, and warm standby auto-start.")]
    private static partial void LogNonElevatedStartup(ILogger logger);

    [LoggerMessage(
        EventId = 2005,
        Level = LogLevel.Error,
        Message = "IPC command '{Command}' (requestId={RequestId}) failed.")]
    private static partial void LogRequestFailed(ILogger logger, string command, string requestId, Exception exception);

    [LoggerMessage(
        EventId = 2040,
        Level = LogLevel.Debug,
        Message = "Updated global settings (logLevel={LogLevel}, debugEnabled={DebugEnabled}, warmStandby={WarmStandby}, behaviorMonitoring={BehaviorMonitoring}, maxTelemetryMb={MaxTelemetryMb}, maxActivityMb={MaxActivityMb}).")]
    private static partial void LogSettingsUpdated(
        ILogger logger,
        string logLevel,
        bool debugEnabled,
        bool warmStandby,
        bool behaviorMonitoring,
        int maxTelemetryMb,
        int maxActivityMb);

    [LoggerMessage(
        EventId = 2072,
        Level = LogLevel.Warning,
        Message = "Checking the temporary disks of earlier sandboxes failed.")]
    private static partial void LogLeftoverDiskCheckFailed(ILogger logger, Exception exception);

    [LoggerMessage(
        EventId = 2044,
        Level = LogLevel.Warning,
        Message = "Warm standby reconciliation after sealing template '{TemplateId}' failed.")]
    private static partial void LogTemplateSealedReconcileWarning(
        ILogger logger,
        string templateId,
        Exception exception);

    [LoggerMessage(
        EventId = 2045,
        Level = LogLevel.Information,
        Message = "Backfilled missing sandbox owner SID '{OwnerSid}' on {Count} legacy sandbox profile(s).")]
    private static partial void LogInstallOwnerBackfilled(
        ILogger logger,
        string ownerSid,
        int count);

    [LoggerMessage(
        EventId = 2046,
        Level = LogLevel.Warning,
        Message = "Failed to process install owner SID file '{SidFilePath}' during startup backfill.")]
    private static partial void LogInstallOwnerBackfillWarning(
        ILogger logger,
        string sidFilePath,
        Exception exception);

    [LoggerMessage(
        EventId = 2047,
        Level = LogLevel.Warning,
        Message = "Sandvisor orchestrator started in degraded mode (runtimeIssues={RuntimeIssueCount}, rebootPending={RebootPending}, osSupported={OsSupported}); skipping HCS/HCN initialization and warm standby.")]
    private static partial void LogDegradedModeStartup(
        ILogger logger,
        int runtimeIssueCount,
        bool rebootPending,
        bool osSupported);

    [LoggerMessage(
        EventId = 2048,
        Level = LogLevel.Warning,
        Message = "Warm standby reconciliation after host environment hot recovery failed.")]
    private static partial void LogHotRecoveryReconcileWarning(ILogger logger, Exception exception);

    [LoggerMessage(
        EventId = 2049,
        Level = LogLevel.Information,
        Message = "Host power monitor initialized (modernStandby={ModernStandby}, initiallySuspended={InitiallySuspended}).")]
    private static partial void LogSystemPowerMonitorReady(
        ILogger logger,
        bool modernStandby,
        bool initiallySuspended);

    [LoggerMessage(
        EventId = 2050,
        Level = LogLevel.Information,
        Message = "Host entered sleep or Modern Standby; pausing warm standby replenishment until resume.")]
    private static partial void LogHostEnteredPowerSuspend(ILogger logger);

    [LoggerMessage(
        EventId = 2051,
        Level = LogLevel.Information,
        Message = "Host resumed from sleep or Modern Standby; scheduling warm standby reconciliation.")]
    private static partial void LogHostResumedFromPowerSuspend(ILogger logger);
}
