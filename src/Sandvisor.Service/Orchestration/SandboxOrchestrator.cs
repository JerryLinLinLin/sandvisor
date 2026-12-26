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
            templateSoftwareExecutionDriver: null)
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
        ITemplateSoftwareExecutionDriver? templateSoftwareExecutionDriver = null)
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
            templateSoftwareExecutionDriver)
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
        ITemplateSoftwareExecutionDriver? templateSoftwareExecutionDriver)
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
            onTemplateSealed: OnManualTemplateSealed);
        _provisioningService = new BaseImageProvisioningService(
            _configStore,
            _vhdxManager,
            baseImageBuilder,
            _logger,
            _orchestratorCts.Token,
            _activityLog);
        _runtimeCoordinator = new SandboxRuntimeCoordinator(
            _configStore,
            _hcsComputeManager,
            _hcnNetworkManager,
            _vhdxManager,
            _warmStandbyPool,
            _guestControlClient,
            _logger,
            activityLog: _activityLog,
            isEffectiveAdmin: c => _adminLeases.IsEffectiveAdmin(c, touchLease: false));
        _storageCoordinator = new SandboxStorageCoordinator(
            _configStore,
            _vhdxManager,
            _hcsComputeManager,
            _hcnNetworkManager,
            _warmStandbyPool,
            _guestControlClient,
            _runtimeCoordinator,
            _templateProvisioningService,
            _activityLog,
            _logger,
            isEffectiveAdmin: c => _adminLeases.IsEffectiveAdmin(c, touchLease: false));
        _telemetryCoordinator = new SandboxTelemetryCoordinator(
            _configStore,
            _guestControlClient,
            _runtimeCoordinator,
            new VhdxOfflineDiffer(),
            _activityLog,
            logger: _logger,
            isEffectiveAdmin: c => _adminLeases.IsEffectiveAdmin(c, touchLease: false));
        _runtimeCoordinator.AttachTelemetryPoller(_telemetryCoordinator.PollRunningSessionAsync);
        _runtimeCoordinator.AttachTelemetryStreamRunner(_telemetryCoordinator.RunTelemetryStreamSessionAsync);
        _runtimeCoordinator.AttachHostTelemetrySinks(
            _telemetryCoordinator.RecordHostNetworkEvent,
            _telemetryCoordinator.RecordHostSecuritySignal);
        _runtimeCoordinator.AttachTelemetryCleanup(_telemetryCoordinator.DeleteSandboxTelemetry);
        _runtimeCoordinator.AttachTelemetrySessionLifecycleHooks(
            _telemetryCoordinator.MarkSandboxStopped,
            _telemetryCoordinator.NotifyAgentRestarted);
        _runtimeCoordinator.AttachTelemetryCopiedInFilesHook(_telemetryCoordinator.RecordCopiedInFiles);
        _runtimeCoordinator.AttachBackgroundDiskMutationHook(InvalidateVhdxSizeCache);
        _storageCoordinator.AttachTelemetryCleanup(_telemetryCoordinator.DeleteSandboxTelemetry);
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
        _runtimeCoordinator.SetDefaultApiHookingEnabled(state.Settings.EnableApiHooking);
        _telemetryCoordinator.SetMaxTelemetryStorageMb(state.Settings.MaxTelemetryStorageMb);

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
                    : ElevationRequiredResponse(requestId),
                "REQUESTSYSTEMRESTART" => isAdmin
                    ? HandleRequestSystemRestart(requestId)
                    : ElevationRequiredResponse(requestId),
                "UPDATESETTINGS" =>
                    await HandleUpdateSettingsAsync(requestId, request.Settings, caller, isAdmin, cancellationToken).ConfigureAwait(false),
                "INSPECTISO" => isAdmin
                    ? await _provisioningService.HandleInspectIsoAsync(requestId, request.Path, caller, cancellationToken).ConfigureAwait(false)
                    : ElevationRequiredResponse(requestId),
                "BUILDBASEIMAGE" => isAdmin
                    ? await _provisioningService.HandleBuildBaseImageAsync(requestId, request.BuildBaseImage, caller, cancellationToken).ConfigureAwait(false)
                    : ElevationRequiredResponse(requestId),
                "GETBUILDPROGRESS" =>
                    await _provisioningService.HandleGetBuildProgressAsync(requestId, cancellationToken).ConfigureAwait(false),
                "DELETEBASEIMAGE" => isAdmin
                    ? await _storageCoordinator.HandleDeleteBaseImageAsync(requestId, request.BaseImageId, cancellationToken).ConfigureAwait(false)
                    : ElevationRequiredResponse(requestId),
                "RENAMEBASEIMAGE" => isAdmin
                    ? await _storageCoordinator.HandleRenameBaseImageAsync(requestId, request.BaseImageId, request.Name, cancellationToken).ConfigureAwait(false)
                    : ElevationRequiredResponse(requestId),
                "CREATETEMPLATE" => isAdmin
                    ? await _templateProvisioningService.HandleCreateTemplateAsync(requestId, request.CreateTemplate, cancellationToken, caller).ConfigureAwait(false)
                    : ElevationRequiredResponse(requestId),
                "GETTEMPLATEBUILDPROGRESS" =>
                    await _templateProvisioningService.HandleGetTemplateBuildProgressAsync(requestId, cancellationToken).ConfigureAwait(false),
                "CANCELTEMPLATEBUILD" => isAdmin
                    ? await _templateProvisioningService.HandleCancelTemplateBuildAsync(requestId, cancellationToken).ConfigureAwait(false)
                    : ElevationRequiredResponse(requestId),
                "CLONETEMPLATE" => isAdmin
                    ? await _storageCoordinator.HandleCloneTemplateAsync(requestId, request.TemplateId, request.Name, cancellationToken).ConfigureAwait(false)
                    : ElevationRequiredResponse(requestId),
                "RENAMETEMPLATE" => isAdmin
                    ? await _storageCoordinator.HandleRenameTemplateAsync(requestId, request.TemplateId, request.Name, cancellationToken).ConfigureAwait(false)
                    : ElevationRequiredResponse(requestId),
                "STARTTEMPLATEMAINTENANCE" => isAdmin
                    ? await _runtimeCoordinator.HandleStartTemplateMaintenanceAsync(requestId, request.TemplateId, request.Path, caller, cancellationToken).ConfigureAwait(false)
                    : ElevationRequiredResponse(requestId),
                "SEALTEMPLATE" => isAdmin
                    ? await _storageCoordinator.HandleSealTemplateAsync(requestId, request.TemplateId, caller, cancellationToken).ConfigureAwait(false)
                    : ElevationRequiredResponse(requestId),
                "DELETETEMPLATE" => isAdmin
                    ? await _storageCoordinator.HandleDeleteTemplateAsync(requestId, request.TemplateId, caller, cancellationToken).ConfigureAwait(false)
                    : ElevationRequiredResponse(requestId),
                "STARTTEMPLATESOFTWAREJOB" => isAdmin
                    ? await _softwareJobCoordinator.HandleStartJobAsync(requestId, request.StartTemplateSoftwareJob, caller, cancellationToken).ConfigureAwait(false)
                    : ElevationRequiredResponse(requestId),
                "GETTEMPLATESOFTWAREJOBPROGRESS" =>
                    _softwareJobCoordinator.HandleGetJobProgress(requestId, request.TemplateId, caller, isAdmin),
                "MODIFYTEMPLATESOFTWAREJOB" => isAdmin
                    ? _softwareJobCoordinator.HandleModifyJob(requestId, request.ModifyTemplateSoftwareJob)
                    : ElevationRequiredResponse(requestId),
                "GETTEMPLATESOFTWAREICONS" =>
                    _softwareJobCoordinator.HandleGetTemplateSoftwareIcons(requestId, request.TemplateId),
                "REFRESHTEMPLATESOFTWAREINVENTORY" => isAdmin
                    ? await _softwareJobCoordinator.HandleRefreshTemplateInventoryAsync(requestId, request.TemplateId, caller, cancellationToken).ConfigureAwait(false)
                    : ElevationRequiredResponse(requestId),
                "UPSERTSANDBOX" =>
                    await HandleUpsertSandboxWithDefaultsAsync(requestId, request.Profile, caller, cancellationToken).ConfigureAwait(false),
                "RENAMESANDBOX" =>
                    await _storageCoordinator.HandleRenameSandboxAsync(requestId, request.SandboxId, request.Name, caller, cancellationToken).ConfigureAwait(false),
                "DELETESANDBOX" =>
                    await _storageCoordinator.HandleDeleteSandboxAsync(requestId, request.SandboxId, caller, cancellationToken).ConfigureAwait(false),
                "LAUNCHSANDBOX" =>
                    await _runtimeCoordinator.HandleLaunchSandboxAsync(requestId, request.Launch, caller, cancellationToken).ConfigureAwait(false),
                "STOPSANDBOX" =>
                    await _runtimeCoordinator.HandleStopSandboxAsync(requestId, request.SandboxId, caller, cancellationToken).ConfigureAwait(false),
                "RESTARTSANDBOX" =>
                    await _runtimeCoordinator.HandleRestartSandboxAsync(requestId, request.SandboxId, caller, cancellationToken).ConfigureAwait(false),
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
                    await _storageCoordinator.HandleUpdateNetworkAclAsync(requestId, request.UpdateNetworkAcl, caller, cancellationToken).ConfigureAwait(false),
                "ENUMERATEHOSTADAPTERS" =>
                    HandleEnumerateHostAdapters(requestId),
                "ENUMERATEHOSTVPNADAPTERS" =>
                    HandleEnumerateHostVpnAdapters(requestId),
                "GETACTIVITYLOG" =>
                    HandleGetActivityLog(requestId, request, caller, isAdmin),
                "CLEARACTIVITYLOG" => isAdmin
                    ? HandleClearActivityLog(requestId)
                    : ElevationRequiredResponse(requestId),
                "RECORDCLIENTACTIVITY" =>
                    HandleRecordClientActivity(requestId, request.RecordClientActivity, caller),
                "EXPORTDIAGNOSTICS" => isAdmin
                    ? await HandleExportDiagnosticsAsync(requestId, request.Path, caller, cancellationToken).ConfigureAwait(false)
                    : ElevationRequiredResponse(requestId),
                "GETSANDBOXTELEMETRY" =>
                    await _telemetryCoordinator.HandleGetSandboxTelemetryAsync(requestId, request.SandboxId, request.AfterSequence, caller, cancellationToken).ConfigureAwait(false),
                "GETSANDBOXTELEMETRYSUMMARY" =>
                    await _telemetryCoordinator.HandleGetSandboxTelemetrySummaryAsync(requestId, request.SandboxId, caller, cancellationToken).ConfigureAwait(false),
                "QUERYSANDBOXTELEMETRYPAGE" =>
                    await _telemetryCoordinator.HandleQuerySandboxTelemetryPageAsync(requestId, request.TelemetryPageQuery, caller, cancellationToken).ConfigureAwait(false),
                "RUNOFFLINEDISKSCAN" =>
                    await _telemetryCoordinator.HandleRunOfflineDiskScanAsync(requestId, request.SandboxId, caller, cancellationToken).ConfigureAwait(false),
                "EXTRACTARTIFACTS" =>
                    await _telemetryCoordinator.HandleExtractArtifactsAsync(requestId, request.ExtractArtifacts, caller, cancellationToken).ConfigureAwait(false),
                "DUMPPROCESSMEMORY" =>
                    await _telemetryCoordinator.HandleDumpProcessMemoryAsync(requestId, request.DumpProcessMemory, caller, cancellationToken).ConfigureAwait(false),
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
        await _remediationService.DisposeAsync().ConfigureAwait(false);
        await _provisioningService.DisposeAsync().ConfigureAwait(false);
        await _templateProvisioningService.DisposeAsync().ConfigureAwait(false);
        await _softwareJobCoordinator.DisposeAsync().ConfigureAwait(false);
        await _runtimeCoordinator.StopAllSessionsBestEffortAsync().ConfigureAwait(false);
        await _warmStandbyPool.DisposeAsync().ConfigureAwait(false);
        _telemetryCoordinator.Dispose();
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
            return ElevationRequiredResponse(requestId);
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

    private async Task<IpcResponse> HandleGetStatusAsync(
        string requestId,
        CallerIdentityInfo caller,
        bool isAdmin,
        CancellationToken cancellationToken)
    {
        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyList<RunningSandboxInfo> running = _runtimeCoordinator.GetRunningSandboxesSnapshotForCaller(
            caller,
            isAdmin,
            out bool hasOtherUsersRunning,
            out bool hasActiveTemplateMaintenance);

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
            ActiveCopyOperations: _runtimeCoordinator.GetActiveCopyOperationsForCaller(caller, isAdmin),
            IsHostEnvironmentReady: hostPrerequisites?.IsRuntimeReady ?? true,
            IsHostOsSupported: hostPrerequisites?.IsOsSupported ?? true,
            IsHostRebootPending: hostPrerequisites?.IsRebootPending ?? false,
            IsHostRemediationInProgress: _remediationService.IsRemediationInProgress,
            HostPrerequisites: hostPrerequisites,
            HostRemediationProgress: remediationProgress,
            ServiceVersion: HostDiagnosticsSnapshot.GetInformationalVersion(typeof(SandboxOrchestrator).Assembly),
            TemplateSoftwareJob: _softwareJobCoordinator.GetJobSnapshotForCaller(caller, isAdmin));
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

        if (!SandvisorConfigStore.TryValidateSettings(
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

        SandvisorStateDocument currentState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);

        if (!isAdmin)
        {
            if (HasAdminSettingChanged(currentState.Settings, sanitizedSettings))
            {
                return ElevationRequiredResponse(requestId);
            }

            if (string.IsNullOrWhiteSpace(caller.Sid))
            {
                return ElevationRequiredResponse(requestId);
            }

            SandvisorGlobalSettings previousUserSettings = currentState.GetEffectiveSettingsForUser(caller.Sid);
            SandvisorGlobalSettings updatedUserSettings = await _configStore
                .UpdateUserSettingsAsync(caller.Sid, sanitizedSettings, cancellationToken)
                .ConfigureAwait(false);

            SandvisorStateDocument userState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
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
        _runtimeCoordinator.SetDefaultApiHookingEnabled(updated.EnableApiHooking);
        _telemetryCoordinator.SetMaxTelemetryStorageMb(updated.MaxTelemetryStorageMb);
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

    private async Task<IpcResponse> HandleExportDiagnosticsAsync(
        string requestId,
        string? requestedPath,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        string outputZipPath;
        bool writeAsCaller;
        try
        {
            (outputZipPath, writeAsCaller) = ResolveDiagnosticsOutputPath(
                _configStore.DataRootPath,
                requestedPath,
                caller);
        }
        catch (Exception ex) when (ex is ArgumentException or UnauthorizedAccessException)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyList<RunningSandboxInfo> runningSandboxes = _runtimeCoordinator.GetRunningSandboxesSnapshotForCaller(
            caller,
            isAdmin: true,
            out _);
        WarmStandbyStatus standbyStatus = await _warmStandbyPool.GetStatusAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyList<ActivityLogEntry> activityEntries = _activityLog.GetRecentForDiagnostics(
            maxEntries: 2_000,
            out long totalActivityEntryCount,
            out long activityDatabaseSizeBytes);
        SandvisorStateDocument redactedState = CreateRedactedStateDocument(state);

        // Best-effort snapshot of live GuestAgent diagnostics for every running sandbox before zipping logs/.
        await _runtimeCoordinator
            .TryCollectAndPersistRunningGuestDiagnosticsAsync(cancellationToken)
            .ConfigureAwait(false);

        _onBeforeDiagnosticsExport?.Invoke();

        var redactor = new DiagnosticRedactor();
        string environmentSummary = await BuildEnvironmentSummaryAsync(
            state,
            runningSandboxes,
            standbyStatus,
            activityEntries.Count,
            totalActivityEntryCount,
            activityDatabaseSizeBytes,
            cancellationToken).ConfigureAwait(false);
        string eventLogSummary = await WindowsEventLogCollector
            .CollectSummaryAsync(cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        int exportedLogFiles = 0;
        string stagingDir = DirectoryAclHelper.CreateSecureAdminTempDirectory("sandvisor-diag");
        string stagedZipPath = Path.Combine(stagingDir, "diagnostics.zip");
        try
        {
            await using (var zipFileStream = new FileStream(
                stagedZipPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: DiagnosticCopyBufferSizeBytes))
            using (var archive = new ZipArchive(
                zipFileStream,
                ZipArchiveMode.Create,
                leaveOpen: false,
                entryNameEncoding: Encoding.UTF8))
            {
                await redactor.WriteRedactedTextEntryAsync(
                    archive,
                    "environment.txt",
                    environmentSummary,
                    cancellationToken).ConfigureAwait(false);

                string redactedStateJson = JsonSerializer.Serialize(
                    redactedState,
                    SandvisorStateJsonContext.Default.SandvisorStateDocument);
                await redactor.WriteRedactedTextEntryAsync(
                    archive,
                    "state-redacted.json",
                    redactedStateJson,
                    cancellationToken).ConfigureAwait(false);

                await redactor.WriteRedactedTextEntryAsync(
                    archive,
                    "activity-timeline.txt",
                    BuildActivityTimelineText(activityEntries),
                    cancellationToken).ConfigureAwait(false);

                string timelineJson = JsonSerializer.Serialize(
                    activityEntries,
                    SandvisorStateJsonContext.Default.IReadOnlyListActivityLogEntry);
                await redactor.WriteRedactedTextEntryAsync(
                    archive,
                    "activity-timeline.json",
                    timelineJson,
                    cancellationToken).ConfigureAwait(false);

                await redactor.WriteRedactedTextEntryAsync(
                    archive,
                    "event-logs.txt",
                    eventLogSummary,
                    cancellationToken).ConfigureAwait(false);

                exportedLogFiles = await AppendRecentLogFilesAsync(archive, redactor, cancellationToken)
                    .ConfigureAwait(false);

                await DiagnosticRedactor.EnsureRedactionNoticeEntryAsync(archive, cancellationToken)
                    .ConfigureAwait(false);
            }

            try
            {
                if (writeAsCaller)
                {
                    await using FileStream destinationStream = PipeSecurityHelper.OpenFileStreamAsCaller(
                        caller,
                        outputZipPath,
                        FileMode.Create,
                        FileAccess.Write,
                        FileShare.None,
                        bufferSize: DiagnosticCopyBufferSizeBytes,
                        options: FileOptions.Asynchronous,
                        createParentDirectory: true);

                    await using var stagedReadStream = new FileStream(
                        stagedZipPath,
                        FileMode.Open,
                        FileAccess.Read,
                        FileShare.Read,
                        bufferSize: DiagnosticCopyBufferSizeBytes,
                        FileOptions.Asynchronous | FileOptions.SequentialScan);

                    await stagedReadStream
                        .CopyToAsync(destinationStream, DiagnosticCopyBufferSizeBytes, cancellationToken)
                        .ConfigureAwait(false);
                    await destinationStream.FlushAsync(cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    string? parentDirectory = Path.GetDirectoryName(outputZipPath);
                    if (!string.IsNullOrWhiteSpace(parentDirectory))
                    {
                        Directory.CreateDirectory(parentDirectory);
                    }

                    File.Move(stagedZipPath, outputZipPath, overwrite: true);
                }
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
        finally
        {
            HostEnvironmentService.TryDeleteDirectoryBestEffort(stagingDir, _logger);
        }

        LogDiagnosticsExported(_logger, outputZipPath, exportedLogFiles, runningSandboxes.Count);

        _activityLog.RecordDebug(
            ActivityCategory.System,
            "Diagnostic bundle exported",
            Path.GetFileName(outputZipPath),
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"bundlePath={outputZipPath}\nbundleSize={HostEnvironmentService.FormatFileSizeForTrace(outputZipPath)}\nactivityEntries={activityEntries.Count}\nrunningSandboxes={runningSandboxes.Count}"),
            ownerSid: caller.Sid);

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            DiagnosticBundlePath: outputZipPath,
            DiagnosticRedactionKey: redactor.KeyBase64);
    }

    private async Task<string> BuildEnvironmentSummaryAsync(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> runningSandboxes,
        WarmStandbyStatus standbyStatus,
        int exportedActivityEntryCount,
        long totalActivityEntryCount,
        long activityDatabaseSizeBytes,
        CancellationToken cancellationToken)
    {
        string sandvisorVersion = HostDiagnosticsSnapshot.GetInformationalVersion(typeof(SandboxOrchestrator).Assembly);
        GCMemoryInfo gcMemory = GC.GetGCMemoryInfo();
        long totalRamBytes = gcMemory.TotalAvailableMemoryBytes;
        double totalRamGb = totalRamBytes / (1024.0 * 1024.0 * 1024.0);
        bool isElevated = HostEnvironmentService.IsRunningElevated();

        var sb = new StringBuilder(2048);
        sb.AppendLine("Sandvisor Diagnostic Environment Summary");
        sb.AppendLine("========================================");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ExportedAtUtc: {DateTimeOffset.UtcNow:O}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"SandvisorVersion: {sandvisorVersion}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"OSVersion: {Environment.OSVersion}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"OSDetail: {HostDiagnosticsSnapshot.ReadWindowsOsSummary()}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"OSDescription: {RuntimeInformation.OSDescription}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"OSArchitecture: {RuntimeInformation.OSArchitecture}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ProcessorCount: {Environment.ProcessorCount}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"TotalAvailableMemoryBytes: {totalRamBytes} ({totalRamGb:F2} GB)"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"IsElevated: {isElevated}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"DataRootPath: {_configStore.DataRootPath}"));
        sb.AppendLine();
        sb.AppendLine("Host Services");
        sb.AppendLine("-------------");
        sb.AppendLine(HostDiagnosticsSnapshot.FormatHostServicesSummary());
        sb.AppendLine();
        sb.AppendLine("Disk Space");
        sb.AppendLine("----------");
        sb.AppendLine(HostDiagnosticsSnapshot.FormatDriveSpaceSummary([Environment.SystemDirectory, _configStore.DataRootPath]));
        sb.AppendLine();
        sb.AppendLine("Settings");
        sb.AppendLine("--------");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"LogLevel: {state.Settings.LogLevel} (DebugActive={_activityLog.IsDebugEnabled})"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ToastPosition: {state.Settings.ToastPosition}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"EnableAnimations: {state.Settings.EnableAnimations}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"UiLanguage: {state.Settings.UiLanguage}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"UiTheme: {state.Settings.UiTheme}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"DefaultLifecycleMode: {state.Settings.DefaultLifecycleMode}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"DefaultNetworkMode: {state.Settings.DefaultNetworkMode}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"DefaultGpuMode: {state.Settings.DefaultGpuMode}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"DefaultDropLocation: {state.Settings.DefaultDropLocation}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"EnableBehaviorMonitoring: {state.Settings.EnableBehaviorMonitoring}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"EnableApiHooking: {state.Settings.EnableApiHooking}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"MaxTelemetryStorageMb: {state.Settings.MaxTelemetryStorageMb}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"MaxActivityStorageMb: {state.Settings.MaxActivityStorageMb}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ModernContextMenuInstalled: {state.Settings.ModernContextMenuInstalled}"));
        sb.AppendLine();
        sb.AppendLine("Runtime State");
        sb.AppendLine("-------------");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"BaseImageCount: {state.BaseImages.Count}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"TemplateCount: {state.Templates.Count}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"SandboxProfileCount: {state.Sandboxes.Count}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"RunningSandboxCount: {runningSandboxes.Count}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ActivityEntryCount: {totalActivityEntryCount} (Exported={exportedActivityEntryCount}, DbBytes={activityDatabaseSizeBytes})"));
        sb.AppendLine(string.Create(
            CultureInfo.InvariantCulture,
            $"WarmStandby: Enabled={standbyStatus.Enabled}, Ready={standbyStatus.Ready}, TemplateId={standbyStatus.TemplateId ?? "none"}, TemplateName={standbyStatus.TemplateName ?? "none"}, ComputeSystemId={standbyStatus.ComputeSystemId ?? "none"}, EstimatedMemoryMb={standbyStatus.EstimatedMemoryMb}"));

        AppendHostPrerequisitesSummary(sb);
        AppendGpuAndCacheSummary(sb);
        AppendStagedUpdatesSummary(sb);

        if (isElevated)
        {
            await AppendVirtualizationStateSummaryAsync(sb, cancellationToken).ConfigureAwait(false);
        }

        if (runningSandboxes.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("Running Sandboxes");
            sb.AppendLine("-----------------");
            for (int i = 0; i < runningSandboxes.Count; i++)
            {
                RunningSandboxInfo info = runningSandboxes[i];
                sb.AppendLine(string.Create(
                    CultureInfo.InvariantCulture,
                    $"- {info.SandboxId} | vmId={info.ComputeSystemId} | state={info.State} | agentHealth={info.AgentHealth} | mode={info.LifecycleMode} | network={info.NetworkMode} | hasGpuPv={info.HasGpuPv} | templateId={info.TemplateId ?? "none"} | rdpPort={info.LocalRdpTunnelPort} | canSaveState={info.CanSaveState}"));
            }
        }

        return sb.ToString();
    }

    private void AppendGpuAndCacheSummary(StringBuilder sb)
    {
        sb.AppendLine();
        sb.AppendLine("Host GPUs & Driver Cache");
        sb.AppendLine("------------------------");
        try
        {
            IReadOnlyList<HostGpuDeviceInfo> gpus = GetCachedHostGpusBestEffort();
            if (gpus.Count == 0)
            {
                sb.AppendLine("(no partitionable GPUs detected)");
            }
            else
            {
                for (int i = 0; i < gpus.Count; i++)
                {
                    HostGpuDeviceInfo gpu = gpus[i];
                    int folderCount = gpu.DriverStoreFolderPaths?.Count
                        ?? (string.IsNullOrWhiteSpace(gpu.DriverStoreFolderPath) ? 0 : 1);
                    sb.AppendLine(string.Create(
                        CultureInfo.InvariantCulture,
                        $"- {gpu.Name} | instanceId={gpu.DeviceInstanceId ?? "none"} | driverFolders={folderCount}"));
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"(GPU enumeration unavailable: {ex.GetType().Name}: {ex.Message})");
        }

        try
        {
            if (Directory.Exists(_configStore.CacheDirectory))
            {
                string[] cacheFiles = Directory.GetFiles(
                    _configStore.CacheDirectory,
                    $"{GpuDriverCacheManager.CacheFilePrefix}*.vhdx",
                    SearchOption.TopDirectoryOnly);
                sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"CachedGpuDriverVhdxCount: {cacheFiles.Length}"));
                for (int i = 0; i < cacheFiles.Length && i < 8; i++)
                {
                    var fi = new FileInfo(cacheFiles[i]);
                    sb.AppendLine(string.Create(
                        CultureInfo.InvariantCulture,
                        $"  - {fi.Name} ({fi.Length / (1024.0 * 1024.0):F1} MB, utc={fi.LastWriteTimeUtc:O})"));
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"(GPU cache scan failed: {ex.Message})");
        }
    }

    private IReadOnlyList<HostGpuDeviceInfo> GetCachedHostGpusBestEffort()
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

        lock (_gpuCacheLock)
        {
            _cachedHostGpus = discovered;
            _gpuCacheExpiresAtMs = Environment.TickCount64 + (long)s_gpuCacheTtl.TotalMilliseconds;
        }

        return discovered;
    }

    private static void AppendStagedUpdatesSummary(StringBuilder sb)
    {
        sb.AppendLine();
        sb.AppendLine("Staged Updates");
        sb.AppendLine("--------------");
        string stagingRoot = SandvisorConstants.DefaultUpdatesStagingRoot;
        try
        {
            if (!Directory.Exists(stagingRoot))
            {
                sb.AppendLine("(no staged updates directory)");
                return;
            }

            string[] dirs = Directory.GetDirectories(stagingRoot);
            sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"StagingRoot: {stagingRoot} (subdirectories={dirs.Length})"));
            for (int i = 0; i < dirs.Length && i < 8; i++)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"  - {Path.GetFileName(dirs[i])}");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"(staged updates scan unavailable: {ex.Message})");
        }
    }

    private void AppendHostPrerequisitesSummary(StringBuilder sb)
    {
        sb.AppendLine();
        sb.AppendLine("Host Prerequisites");
        sb.AppendLine("------------------");
        HostPrerequisiteReport? report = GetCurrentHostPrerequisitesSnapshot();
        if (report is null)
        {
            sb.AppendLine("(not evaluated)");
            return;
        }

        sb.AppendLine(string.Create(
            CultureInfo.InvariantCulture,
            $"IsRuntimeReady: {report.IsRuntimeReady}, IsOsSupported: {report.IsOsSupported}, IsRebootPending: {report.IsRebootPending}, CanAutoRemediate: {report.CanAutoRemediate}, OS: {report.OsDisplayName ?? "unknown"} (Build {report.OsBuildNumber})"));
        for (int i = 0; i < report.Items.Count; i++)
        {
            HostPrerequisiteItem item = report.Items[i];
            sb.AppendLine(string.Create(
                CultureInfo.InvariantCulture,
                $"- {item.Id}: {item.Status} ({item.Severity}, {item.Reason}, remediation={item.RemediationKind})"));
        }
    }

    private async Task AppendVirtualizationStateSummaryAsync(StringBuilder sb, CancellationToken cancellationToken)
    {
        sb.AppendLine();
        sb.AppendLine("Active HCS Sandvisor VMs");
        sb.AppendLine("------------------------");
        if (!IsHostEnvironmentReady)
        {
            sb.AppendLine("(skipped - host virtualization environment is not ready)");
            sb.AppendLine();
            sb.AppendLine("Host HCN Networks");
            sb.AppendLine("-----------------");
            sb.AppendLine("(skipped - host virtualization environment is not ready)");
            return;
        }

        try
        {
            IReadOnlyList<HcsComputeSystemSummary> vms = await _hcsComputeManager
                .EnumerateSandvisorVmsAsync(cancellationToken)
                .ConfigureAwait(false);
            if (vms.Count == 0)
            {
                sb.AppendLine("(none)");
            }
            else
            {
                for (int i = 0; i < vms.Count && i < 20; i++)
                {
                    HcsComputeSystemSummary vm = vms[i];
                    sb.AppendLine(string.Create(
                        CultureInfo.InvariantCulture,
                        $"- {vm.Id} | state={vm.State} | runtimeId={vm.RuntimeId:D}"));
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"(HCS enumeration unavailable: {ex.Message})");
        }

        sb.AppendLine();
        sb.AppendLine("Host HCN Networks");
        sb.AppendLine("-----------------");
        IReadOnlyList<string> networks = _hcnNetworkManager.EnumerateNetworkSummariesBestEffort();
        if (networks.Count == 0)
        {
            sb.AppendLine("(none)");
        }
        else
        {
            for (int i = 0; i < networks.Count && i < 20; i++)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"- {networks[i]}");
            }
        }
    }

    private async Task<int> AppendRecentLogFilesAsync(
        ZipArchive archive,
        DiagnosticRedactor redactor,
        CancellationToken cancellationToken)
    {
        string logsDirectory = DiagnosticLogPaths.GetServiceLogsDirectory(_configStore.DataRootPath);
        string defaultLogsDirectory = DiagnosticLogPaths.GetServiceLogsDirectory(SandvisorConstants.DefaultDataRoot);
        bool scanDefaultSetupLogs = !string.Equals(
            NormalizeDirectoryForCompare(logsDirectory),
            NormalizeDirectoryForCompare(defaultLogsDirectory),
            StringComparison.OrdinalIgnoreCase);

        var candidates = new List<DiagnosticLogFileCandidate>();
        var entryNameByPath = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        if (Directory.Exists(logsDirectory))
        {
            try
            {
                var enumerationOptions = new EnumerationOptions
                {
                    RecurseSubdirectories = true,
                    IgnoreInaccessible = true,
                };

                foreach (string filePath in Directory.EnumerateFiles(logsDirectory, "*", enumerationOptions))
                {
                    string extension = Path.GetExtension(filePath);
                    if (!string.Equals(extension, ".log", StringComparison.OrdinalIgnoreCase)
                        && !string.Equals(extension, ".txt", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    if (HostDiagnosticsSnapshot.IsFileReparsePoint(filePath))
                    {
                        continue;
                    }

                    try
                    {
                        DateTime lastWriteUtc = File.GetLastWriteTimeUtc(filePath);
                        candidates.Add(new DiagnosticLogFileCandidate(filePath, lastWriteUtc));
                        string relativePath = Path.GetRelativePath(logsDirectory, filePath).Replace('\\', '/');
                        entryNameByPath[filePath] = $"logs/{relativePath}";
                    }
                    catch (IOException)
                    {
                    }
                    catch (UnauthorizedAccessException)
                    {
                    }
                }
            }
            catch (IOException ex)
            {
                LogDiagnosticsLogScanWarning(_logger, logsDirectory, ex);
            }
            catch (UnauthorizedAccessException ex)
            {
                LogDiagnosticsLogScanWarning(_logger, logsDirectory, ex);
            }
        }

        // Sandvisor.Setup always writes to C:\ProgramData\Sandvisor\logs\setup*.log even when DataRootPath is customized.
        if (scanDefaultSetupLogs && Directory.Exists(defaultLogsDirectory) && !DirectoryAclHelper.IsDirectoryReparsePoint(defaultLogsDirectory))
        {
            try
            {
                foreach (string setupPath in Directory.EnumerateFiles(defaultLogsDirectory, "setup*.log", SearchOption.TopDirectoryOnly))
                {
                    if (HostDiagnosticsSnapshot.IsFileReparsePoint(setupPath))
                    {
                        continue;
                    }

                    try
                    {
                        DateTime lastWriteUtc = File.GetLastWriteTimeUtc(setupPath);
                        candidates.Add(new DiagnosticLogFileCandidate(setupPath, lastWriteUtc));
                        entryNameByPath[setupPath] = $"logs/setup-default/{Path.GetFileName(setupPath)}";
                    }
                    catch (IOException)
                    {
                    }
                    catch (UnauthorizedAccessException)
                    {
                    }
                }
            }
            catch (IOException ex)
            {
                LogDiagnosticsLogScanWarning(_logger, defaultLogsDirectory, ex);
            }
            catch (UnauthorizedAccessException ex)
            {
                LogDiagnosticsLogScanWarning(_logger, defaultLogsDirectory, ex);
            }
        }

        if (candidates.Count == 0)
        {
            return 0;
        }

        List<DiagnosticLogFileCandidate> selected = HostDiagnosticsSnapshot.SelectLogsWithPrefixQuotas(
            candidates,
            s_serviceLogQuotas,
            MaxDiagnosticLogFiles);

        int copiedFiles = 0;
        for (int i = 0; i < selected.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string sourcePath = selected[i].FullPath;
            string entryName = entryNameByPath[sourcePath];

            try
            {
                await using var sourceStream = new FileStream(
                    sourcePath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete,
                    bufferSize: DiagnosticCopyBufferSizeBytes,
                    FileOptions.Asynchronous | FileOptions.SequentialScan);

                ZipArchiveEntry entry = archive.CreateEntry(entryName, CompressionLevel.Optimal);
                await using Stream entryStream = entry.Open();
                await redactor.CopyRedactedLogTailAsync(
                    sourceStream,
                    entryStream,
                    MaxDiagnosticLogFileBytes,
                    cancellationToken).ConfigureAwait(false);

                copiedFiles++;
            }
            catch (IOException ex)
            {
                LogDiagnosticsLogFileSkipped(_logger, sourcePath, ex);
            }
            catch (UnauthorizedAccessException ex)
            {
                LogDiagnosticsLogFileSkipped(_logger, sourcePath, ex);
            }
        }

        return copiedFiles;
    }

    private static (string OutputPath, bool WriteAsCaller) ResolveDiagnosticsOutputPath(
        string dataRootPath,
        string? requestedPath,
        CallerIdentityInfo caller)
    {
        string defaultFileName = string.Create(
            CultureInfo.InvariantCulture,
            $"Sandvisor-Diagnostics-{DateTime.Now:yyyyMMdd-HHmmss}.zip");

        if (string.IsNullOrWhiteSpace(requestedPath))
        {
            if (caller.IsElevatedAdmin)
            {
                return (Path.Combine(dataRootPath, DiagnosticsDirectoryName, defaultFileName), WriteAsCaller: false);
            }

            string callerDir = HostEnvironmentService.ResolveCallerDefaultExportDirectory(caller);
            return (Path.Combine(callerDir, defaultFileName), WriteAsCaller: true);
        }

        string cleaned = requestedPath.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(cleaned))
        {
            if (caller.IsElevatedAdmin)
            {
                return (Path.Combine(dataRootPath, DiagnosticsDirectoryName, defaultFileName), WriteAsCaller: false);
            }

            string callerDir = HostEnvironmentService.ResolveCallerDefaultExportDirectory(caller);
            return (Path.Combine(callerDir, defaultFileName), WriteAsCaller: true);
        }

        string fullPath = PipeSecurityHelper.ValidateCallerHostPathSyntax(cleaned);
        bool endsWithSeparator = cleaned.EndsWith(Path.DirectorySeparatorChar)
            || cleaned.EndsWith(Path.AltDirectorySeparatorChar);
        bool lacksZipExtension = !string.Equals(
            Path.GetExtension(fullPath),
            ".zip",
            StringComparison.OrdinalIgnoreCase);
        bool isExistingDirectory = PipeSecurityHelper.RunAsCaller(caller, () => Directory.Exists(fullPath));

        string resolvedPath = isExistingDirectory || endsWithSeparator || lacksZipExtension
            ? Path.Combine(fullPath, defaultFileName)
            : fullPath;

        return (resolvedPath, WriteAsCaller: true);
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
            or "QUERYSANDBOXTELEMETRYPAGE"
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
            || current.MaxActivityStorageMb != incoming.MaxActivityStorageMb
            || current.EnableBehaviorMonitoring != incoming.EnableBehaviorMonitoring
            || current.EnableApiHooking != incoming.EnableApiHooking
            || current.TemplateProcessorCount != incoming.TemplateProcessorCount
            || current.TemplateMemoryLimitMb != incoming.TemplateMemoryLimitMb
            || current.TemplateNetworkMode != incoming.TemplateNetworkMode
            || current.TemplateClipboardMode != incoming.TemplateClipboardMode
            || !SandboxStorageCoordinator.AreNetworkConfigsEqual(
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

    private async Task<IpcResponse> HandleUpsertSandboxWithDefaultsAsync(
        string requestId,
        SandboxProfile? profile,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (profile is not null && !profile.EnableApiHooking.HasValue)
        {
            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? existing = null;
            if (!string.IsNullOrWhiteSpace(profile.Id))
            {
                string trimmedId = profile.Id.Trim();
                for (int i = 0; i < state.Sandboxes.Count; i++)
                {
                    if (string.Equals(state.Sandboxes[i].Id, trimmedId, StringComparison.OrdinalIgnoreCase))
                    {
                        existing = state.Sandboxes[i];
                        break;
                    }
                }
            }

            bool resolvedApiHooking = existing?.EnableApiHooking ?? state.Settings.EnableApiHooking;
            profile = profile with { EnableApiHooking = resolvedApiHooking };
        }

        return await _storageCoordinator
            .HandleUpsertSandboxAsync(requestId, profile, caller, cancellationToken)
            .ConfigureAwait(false);
    }

    private static IpcResponse ElevationRequiredResponse(string requestId)
    {
        return new IpcResponse(
            RequestId: requestId,
            Success: false,
            ErrorMessage: SandvisorLocalizer.Get("ServiceErr.ElevationRequired"),
            ErrorCode: IpcErrorCodes.ElevationRequired);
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

        return state with
        {
            Settings = effectiveSettings,
            BaseImages = sanitizedBaseImages,
            Templates = sanitizedTemplates,
            Sandboxes = sizedSandboxes,
            UserSettings = null,
        };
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
            && template.FileSizeBytes == fileSizeBytes)
        {
            return template;
        }

        return template with
        {
            ProtectedPasswordBase64 = null,
            FileSizeBytes = fileSizeBytes,
        };
    }

    private SandboxProfile PopulateSandboxDiskSizes(SandboxProfile sandbox)
    {
        bool isStopped = !_runtimeCoordinator.IsRunning(sandbox.Id);
        TimeSpan ttl = isStopped ? s_stoppedVhdxSizeCacheTtl : s_runningVhdxSizeCacheTtl;
        long? activeFileSizeBytes = TryReadCachedFileSizeBestEffort(sandbox.ActiveVhdxPath, ttl, isImmutableSnapshot: isStopped);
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

        if (sandbox.FileSizeBytes == activeFileSizeBytes && updatedSnapshots is null)
        {
            return sandbox;
        }

        return sandbox with
        {
            FileSizeBytes = activeFileSizeBytes,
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

    private static SandvisorStateDocument CreateRedactedStateDocument(SandvisorStateDocument state)
    {
        List<BaseImageRecord> redactedBaseImages = new(state.BaseImages.Count);
        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            redactedBaseImages.Add(state.BaseImages[i] with
            {
                ProtectedPasswordBase64 = RedactedSecretPlaceholder,
            });
        }

        List<SoftwareTemplateRecord> redactedTemplates = new(state.Templates.Count);
        for (int i = 0; i < state.Templates.Count; i++)
        {
            SoftwareTemplateRecord template = state.Templates[i];
            redactedTemplates.Add(string.IsNullOrEmpty(template.ProtectedPasswordBase64)
                ? template
                : template with { ProtectedPasswordBase64 = RedactedSecretPlaceholder });
        }

        return state with
        {
            BaseImages = redactedBaseImages,
            Templates = redactedTemplates,
            UserSettings = null,
        };
    }

    private static string BuildActivityTimelineText(IReadOnlyList<ActivityLogEntry> entries)
    {
        var sb = new StringBuilder(entries.Count * 160 + 128);
        sb.AppendLine("Sandvisor Activity Timeline");
        sb.AppendLine("===========================");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"EntryCount: {entries.Count}"));
        sb.AppendLine();

        for (int i = 0; i < entries.Count; i++)
        {
            ActivityLogEntry entry = entries[i];
            sb.AppendLine(string.Create(
                CultureInfo.InvariantCulture,
                $"[{entry.TimestampUtc:O}] #{entry.Id} [{entry.Severity}] [{entry.Category}] target={entry.TargetId ?? "-"} inProgress={entry.IsInProgress}"));
            sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"  Title: {entry.Title}"));

            if (!string.IsNullOrWhiteSpace(entry.Detail))
            {
                sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"  Detail: {entry.Detail}"));
            }

            if (!string.IsNullOrWhiteSpace(entry.DiagnosticTrace))
            {
                sb.AppendLine("  DiagnosticTrace:");
                string[] traceLines = entry.DiagnosticTrace.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
                for (int lineIndex = 0; lineIndex < traceLines.Length; lineIndex++)
                {
                    sb.Append("    ");
                    sb.AppendLine(traceLines[lineIndex]);
                }
            }

            sb.AppendLine();
        }

        return sb.ToString();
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
        EventId = 2041,
        Level = LogLevel.Debug,
        Message = "Exported diagnostics bundle '{BundlePath}' (logFiles={LogFileCount}, runningSandboxes={RunningSandboxCount}).")]
    private static partial void LogDiagnosticsExported(
        ILogger logger,
        string bundlePath,
        int logFileCount,
        int runningSandboxCount);

    [LoggerMessage(
        EventId = 2042,
        Level = LogLevel.Warning,
        Message = "Failed to enumerate logs directory '{LogsDirectory}' while exporting diagnostics.")]
    private static partial void LogDiagnosticsLogScanWarning(
        ILogger logger,
        string logsDirectory,
        Exception exception);

    [LoggerMessage(
        EventId = 2043,
        Level = LogLevel.Warning,
        Message = "Skipped unreadable log file '{LogFilePath}' while exporting diagnostics.")]
    private static partial void LogDiagnosticsLogFileSkipped(
        ILogger logger,
        string logFilePath,
        Exception exception);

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
