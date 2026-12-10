using System.Globalization;
using System.IO.Compression;
using System.Runtime.InteropServices;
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
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;

namespace Sandvisor.Service.Orchestration;

public sealed partial class SandboxOrchestrator : IAsyncDisposable
{
    private readonly record struct LogFileCandidate(string FullPath, DateTime LastWriteUtc);

    private const string DiagnosticsDirectoryName = "diagnostics";
    private const string RedactedSecretPlaceholder = "[REDACTED]";
    private const int MaxDiagnosticLogFiles = 24;
    private const long MaxDiagnosticLogFileBytes = 5L * 1024 * 1024;
    private const int DiagnosticCopyBufferSizeBytes = 65536;

    private static readonly TimeSpan s_gpuCacheTtl = TimeSpan.FromSeconds(60);
    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly SandvisorConfigStore _configStore;
    private readonly HcsComputeManager _hcsComputeManager;
    private readonly HcnNetworkManager _hcnNetworkManager;
    private readonly VhdxManager _vhdxManager;
    private readonly WarmStandbyPool _warmStandbyPool;
    private readonly GuestControlClient _guestControlClient;
    private readonly ActivityLogStore _activityLog = new();
    private readonly TemplateProvisioningService _templateProvisioningService;
    private readonly BaseImageProvisioningService _provisioningService;
    private readonly SandboxRuntimeCoordinator _runtimeCoordinator;
    private readonly SandboxStorageCoordinator _storageCoordinator;
    private readonly SandboxTelemetryCoordinator _telemetryCoordinator;
    private readonly ILogger<SandboxOrchestrator> _logger;
    private readonly Action<bool>? _onDebugLogLevelChanged;
    private readonly bool _ownsDependencies;
    private readonly CancellationTokenSource _orchestratorCts = new();
    private readonly Lock _gpuCacheLock = new();

    private IReadOnlyList<HostGpuDeviceInfo>? _cachedHostGpus;
    private long _gpuCacheExpiresAtMs;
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
        Action<bool>? onDebugLogLevelChanged = null)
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
            templateProvisioningHook: null)
    {
    }

    internal SandboxOrchestrator(
        SandvisorConfigStore configStore,
        HcsComputeManager hcsComputeManager,
        HcnNetworkManager hcnNetworkManager,
        VhdxManager vhdxManager,
        BaseImageBuilder baseImageBuilder,
        WarmStandbyPool warmStandbyPool,
        TemplateProvisioningHook templateProvisioningHook,
        ILogger<SandboxOrchestrator>? logger = null,
        bool ownsDependencies = false,
        Action<bool>? onDebugLogLevelChanged = null)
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
            templateProvisioningHook ?? throw new ArgumentNullException(nameof(templateProvisioningHook)))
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
        TemplateProvisioningHook? templateProvisioningHook)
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
        _logger = logger ?? NullLogger<SandboxOrchestrator>.Instance;
        _onDebugLogLevelChanged = onDebugLogLevelChanged;
        _ownsDependencies = ownsDependencies;

        _guestControlClient = new GuestControlClient(_logger);
        _warmStandbyPool.AttachActivityLog(_activityLog);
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
            _templateProvisioningService,
            _warmStandbyPool,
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
            activityLog: _activityLog);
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
            _logger);
        _telemetryCoordinator = new SandboxTelemetryCoordinator(
            _configStore,
            _guestControlClient,
            _runtimeCoordinator,
            new VhdxOfflineDiffer(),
            _activityLog,
            logger: _logger);
        _runtimeCoordinator.AttachTelemetryPoller(_telemetryCoordinator.PollRunningSessionAsync);
        _runtimeCoordinator.AttachTelemetryCleanup(_telemetryCoordinator.DeleteSandboxTelemetry);
        _runtimeCoordinator.AttachTelemetrySessionLifecycleHooks(
            _telemetryCoordinator.MarkSandboxStopped,
            _telemetryCoordinator.NotifyAgentRestarted);
        _storageCoordinator.AttachTelemetryCleanup(_telemetryCoordinator.DeleteSandboxTelemetry);
    }

    internal ActivityLogStore ActivityLog => _activityLog;

    internal SandboxTelemetryCoordinator TelemetryCoordinator => _telemetryCoordinator;

    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        _configStore.EnsureDirectoryStructure();
        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        SandvisorLocalizer.SetLanguage(state.Settings.UiLanguage);
        bool isDebug = DiagnosticLogPaths.IsDebugLogLevel(state.Settings.LogLevel);
        _activityLog.IsDebugEnabled = isDebug;
        _onDebugLogLevelChanged?.Invoke(isDebug);
        _runtimeCoordinator.SetDebugLoggingEnabled(isDebug);
        _runtimeCoordinator.SetDefaultBehaviorMonitoringEnabled(state.Settings.EnableBehaviorMonitoring);
        _telemetryCoordinator.SetMaxTelemetryStorageMb(state.Settings.MaxTelemetryStorageMb);

        bool isElevated = HostEnvironmentService.IsRunningElevated();
        if (isElevated)
        {
            HostEnvironmentService.EnsureHostVirtualizationPrerequisites(_logger);

            // Crash-recovery orphan reconciliation BEFORE launching warm standby VMs.
            await HostEnvironmentService.CleanupOrphanedResourcesAsync(
                _hcsComputeManager,
                _hcnNetworkManager,
                _vhdxManager,
                _configStore,
                _logger,
                cancellationToken).ConfigureAwait(false);

            if (state.Settings.EnableWarmStandby)
            {
                await _warmStandbyPool.StartAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        else
        {
            LogNonElevatedStartup(_logger);
        }

        LogOrchestratorInitialized(_logger, _configStore.DataRootPath, state.Sandboxes.Count, state.Templates.Count);
        string templateCount = state.Templates.Count.ToString(CultureInfo.InvariantCulture);
        string sandboxCount = state.Sandboxes.Count.ToString(CultureInfo.InvariantCulture);
        string readyTrace = string.Create(
            CultureInfo.InvariantCulture,
            $"dataRoot={_configStore.DataRootPath}\nelevated={isElevated}\nlogLevel={state.Settings.LogLevel}\nwarmStandby={state.Settings.EnableWarmStandby}\nbaseImages={state.BaseImages.Count}\ntemplates={state.Templates.Count}\nsandboxes={state.Sandboxes.Count}");
        _activityLog.Record(
            ActivityCategory.System,
            ActivitySeverity.Success,
            SandvisorLocalizer.Get("Activity.ServiceReady"),
            SandvisorLocalizer.Format("Activity.ServiceReadyDetail", templateCount, sandboxCount),
            titleKey: "Activity.ServiceReady",
            detailKey: "Activity.ServiceReadyDetail",
            detailArgs: [templateCount, sandboxCount],
            diagnosticTrace: readyTrace);
    }

    public async Task<IpcResponse> HandleRequestAsync(
        IpcRequest request,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(caller);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        string requestId = string.IsNullOrWhiteSpace(request.RequestId)
            ? Guid.NewGuid().ToString("N")
            : request.RequestId;

        string command = request.Command?.Trim() ?? string.Empty;

        using IDisposable langScope = SandvisorLocalizer.BeginScope(request.ClientLanguage);
        try
        {
            return command.ToUpperInvariant() switch
            {
                "GETSTATUS" or "GETSTATE" =>
                    await HandleGetStatusAsync(requestId, cancellationToken).ConfigureAwait(false),
                "UPDATESETTINGS" =>
                    await HandleUpdateSettingsAsync(requestId, request.Settings, cancellationToken).ConfigureAwait(false),
                "INSPECTISO" =>
                    await _provisioningService.HandleInspectIsoAsync(requestId, request.Path, cancellationToken).ConfigureAwait(false),
                "BUILDBASEIMAGE" =>
                    await _provisioningService.HandleBuildBaseImageAsync(requestId, request.BuildBaseImage, cancellationToken).ConfigureAwait(false),
                "GETBUILDPROGRESS" =>
                    await _provisioningService.HandleGetBuildProgressAsync(requestId, cancellationToken).ConfigureAwait(false),
                "DELETEBASEIMAGE" =>
                    await _storageCoordinator.HandleDeleteBaseImageAsync(requestId, request.BaseImageId, cancellationToken).ConfigureAwait(false),
                "CREATETEMPLATE" =>
                    await _templateProvisioningService.HandleCreateTemplateAsync(requestId, request.CreateTemplate, cancellationToken).ConfigureAwait(false),
                "GETTEMPLATEBUILDPROGRESS" =>
                    await _templateProvisioningService.HandleGetTemplateBuildProgressAsync(requestId, cancellationToken).ConfigureAwait(false),
                "CANCELTEMPLATEBUILD" =>
                    await _templateProvisioningService.HandleCancelTemplateBuildAsync(requestId, cancellationToken).ConfigureAwait(false),
                "CLONETEMPLATE" =>
                    await _storageCoordinator.HandleCloneTemplateAsync(requestId, request.TemplateId, request.Name, cancellationToken).ConfigureAwait(false),
                "STARTTEMPLATEMAINTENANCE" =>
                    await _runtimeCoordinator.HandleStartTemplateMaintenanceAsync(requestId, request.TemplateId, request.Path, caller, cancellationToken).ConfigureAwait(false),
                "SEALTEMPLATE" =>
                    await _storageCoordinator.HandleSealTemplateAsync(requestId, request.TemplateId, caller, cancellationToken).ConfigureAwait(false),
                "DELETETEMPLATE" =>
                    await _storageCoordinator.HandleDeleteTemplateAsync(requestId, request.TemplateId, caller, cancellationToken).ConfigureAwait(false),
                "UPSERTSANDBOX" =>
                    await _storageCoordinator.HandleUpsertSandboxAsync(requestId, request.Profile, caller, cancellationToken).ConfigureAwait(false),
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
                    await _storageCoordinator.HandleCreateSnapshotAsync(requestId, request.SandboxId, request.Name, cancellationToken).ConfigureAwait(false),
                "ROLLBACKSNAPSHOT" =>
                    await _storageCoordinator.HandleRollbackSnapshotAsync(requestId, request.SandboxId, request.SnapshotId, cancellationToken).ConfigureAwait(false),
                "DELETESNAPSHOT" =>
                    await _storageCoordinator.HandleDeleteSnapshotAsync(requestId, request.SandboxId, request.SnapshotId, cancellationToken).ConfigureAwait(false),
                "COMPACTSANDBOXDISK" =>
                    await _storageCoordinator.HandleCompactSandboxDiskAsync(requestId, request.SandboxId, cancellationToken).ConfigureAwait(false),
                "UPDATENETWORKACL" =>
                    await _storageCoordinator.HandleUpdateNetworkAclAsync(requestId, request.UpdateNetworkAcl, caller, cancellationToken).ConfigureAwait(false),
                "ENUMERATEHOSTADAPTERS" =>
                    HandleEnumerateHostAdapters(requestId),
                "ENUMERATEHOSTVPNADAPTERS" =>
                    HandleEnumerateHostVpnAdapters(requestId),
                "GETACTIVITYLOG" =>
                    new IpcResponse(
                        RequestId: requestId,
                        Success: true,
                        ActivityEntries: _activityLog.GetSnapshot(request.AfterActivityId)),
                "CLEARACTIVITYLOG" =>
                    HandleClearActivityLog(requestId),
                "EXPORTDIAGNOSTICS" =>
                    await HandleExportDiagnosticsAsync(requestId, request.Path, cancellationToken).ConfigureAwait(false),
                "GETSANDBOXTELEMETRY" =>
                    await _telemetryCoordinator.HandleGetSandboxTelemetryAsync(requestId, request.SandboxId, request.AfterSequence, caller, cancellationToken).ConfigureAwait(false),
                "GETSANDBOXTELEMETRYSUMMARY" =>
                    await _telemetryCoordinator.HandleGetSandboxTelemetrySummaryAsync(requestId, request.SandboxId, caller, cancellationToken).ConfigureAwait(false),
                "QUERYSANDBOXTELEMETRYPAGE" =>
                    await _telemetryCoordinator.HandleQuerySandboxTelemetryPageAsync(requestId, request.TelemetryPageQuery, caller, cancellationToken).ConfigureAwait(false),
                "RUNOFFLINEDISKSCAN" =>
                    await _telemetryCoordinator.HandleRunOfflineDiskScanAsync(requestId, request.SandboxId, cancellationToken).ConfigureAwait(false),
                "EXTRACTARTIFACTS" =>
                    await _telemetryCoordinator.HandleExtractArtifactsAsync(requestId, request.ExtractArtifacts, caller, cancellationToken).ConfigureAwait(false),
                "DUMPPROCESSMEMORY" =>
                    await _telemetryCoordinator.HandleDumpProcessMemoryAsync(requestId, request.DumpProcessMemory, caller, cancellationToken).ConfigureAwait(false),
                _ => new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.UnsupportedCommand", request.Command ?? string.Empty)),
            };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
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
                diagnosticTrace: $"cmd={command}\nrequestId={requestId}\nerror={ex.GetType().Name}: {ex.Message}");
            return new IpcResponse(requestId, Success: false, ErrorMessage: ex.Message);
        }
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
        await _provisioningService.DisposeAsync().ConfigureAwait(false);
        await _templateProvisioningService.DisposeAsync().ConfigureAwait(false);
        await _runtimeCoordinator.StopAllSessionsBestEffortAsync().ConfigureAwait(false);
        await _warmStandbyPool.DisposeAsync().ConfigureAwait(false);
        _telemetryCoordinator.Dispose();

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

    private void OnManualTemplateSealed(SoftwareTemplateRecord template)
    {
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

    private IpcResponse HandleClearActivityLog(string requestId)
    {
        _activityLog.ClearCompleted();
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            ActivityEntries: _activityLog.GetSnapshot());
    }

    private async Task<IpcResponse> HandleGetStatusAsync(string requestId, CancellationToken cancellationToken)
    {
        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyList<RunningSandboxInfo> running = _runtimeCoordinator.GetRunningSandboxesSnapshot();
        WarmStandbyStatus standby = await _warmStandbyPool.GetStatusAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyList<HostGpuDeviceInfo> hostGpus = GetCachedHostGpus();
        BuildProgressInfo? buildProgress = _provisioningService.GetLatestProgress();
        BuildProgressInfo? templateBuildProgress = _templateProvisioningService.GetLatestProgress();

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            State: state,
            RunningSandboxes: running,
            StandbyStatus: standby,
            HostGpus: hostGpus,
            BuildProgress: buildProgress,
            TemplateBuildProgress: templateBuildProgress,
            ActiveLaunchPhase: _runtimeCoordinator.CurrentLaunchPhase);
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

        IReadOnlyList<HostGpuDeviceInfo> discovered = GpuDiscovery.EnumeratePartitionableGpus();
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
        CancellationToken cancellationToken)
    {
        if (settings is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        SandvisorGlobalSettings updated = await _configStore
            .UpdateSettingsAsync(settings, cancellationToken)
            .ConfigureAwait(false);

        SandvisorLocalizer.SetLanguage(updated.UiLanguage);
        bool isDebug = DiagnosticLogPaths.IsDebugLogLevel(updated.LogLevel);
        _activityLog.IsDebugEnabled = isDebug;
        _onDebugLogLevelChanged?.Invoke(isDebug);
        _runtimeCoordinator.SetDebugLoggingEnabled(isDebug);
        _runtimeCoordinator.SetDefaultBehaviorMonitoringEnabled(updated.EnableBehaviorMonitoring);
        _telemetryCoordinator.SetMaxTelemetryStorageMb(updated.MaxTelemetryStorageMb);
        await _runtimeCoordinator.SyncRunningSessionsDebugLoggingAsync(isDebug, cancellationToken).ConfigureAwait(false);

        LogSettingsUpdated(
            _logger,
            updated.LogLevel,
            isDebug,
            updated.EnableWarmStandby,
            updated.EnableBehaviorMonitoring,
            updated.MaxTelemetryStorageMb);

        if (HostEnvironmentService.IsRunningElevated() || !updated.EnableWarmStandby)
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
                $"LogLevel={updated.LogLevel}, ToastPosition={updated.ToastPosition}, Animations={updated.EnableAnimations}, BehaviorMonitoring={updated.EnableBehaviorMonitoring}, MaxTelemetryMb={updated.MaxTelemetryStorageMb}"),
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"logLevel={updated.LogLevel}\ntoastPosition={updated.ToastPosition}\nenableAnimations={updated.EnableAnimations}\nenableBehaviorMonitoring={updated.EnableBehaviorMonitoring}\nmaxTelemetryStorageMb={updated.MaxTelemetryStorageMb}\nwarmStandby={updated.EnableWarmStandby}\ndefaultGpu={updated.DefaultGpuMode}\ndefaultNetwork={updated.DefaultNetworkMode}\ndefaultLifecycle={updated.DefaultLifecycleMode}\nuiLanguage={updated.UiLanguage}\nuiTheme={updated.UiTheme}"));

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            State: state,
            StandbyStatus: standby);
    }

    private async Task<IpcResponse> HandleExportDiagnosticsAsync(
        string requestId,
        string? requestedPath,
        CancellationToken cancellationToken)
    {
        string outputZipPath = ResolveDiagnosticsOutputPath(_configStore.DataRootPath, requestedPath);
        string? parentDirectory = Path.GetDirectoryName(outputZipPath);
        if (!string.IsNullOrWhiteSpace(parentDirectory))
        {
            Directory.CreateDirectory(parentDirectory);
        }

        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyList<RunningSandboxInfo> runningSandboxes = _runtimeCoordinator.GetRunningSandboxesSnapshot();
        WarmStandbyStatus standbyStatus = await _warmStandbyPool.GetStatusAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyList<ActivityLogEntry> activityEntries = _activityLog.GetSnapshot();
        SandvisorStateDocument redactedState = CreateRedactedStateDocument(state);

        // Best-effort snapshot of live GuestAgent diagnostics for every running sandbox before zipping logs/.
        await _runtimeCoordinator
            .TryCollectAndPersistRunningGuestDiagnosticsAsync(cancellationToken)
            .ConfigureAwait(false);

        int exportedLogFiles = 0;
        string tempZipPath = outputZipPath + string.Create(CultureInfo.InvariantCulture, $".{Guid.NewGuid():N}.tmp");
        try
        {
            await using (var zipFileStream = new FileStream(
                tempZipPath,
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
                await WriteTextZipEntryAsync(
                    archive,
                    "environment.txt",
                    BuildEnvironmentSummary(state, runningSandboxes, standbyStatus, activityEntries.Count),
                    cancellationToken).ConfigureAwait(false);

                ZipArchiveEntry stateEntry = archive.CreateEntry("state-redacted.json", CompressionLevel.Optimal);
                await using (Stream stateStream = stateEntry.Open())
                {
                    await JsonSerializer.SerializeAsync(
                        stateStream,
                        redactedState,
                        SandvisorStateJsonContext.Default.SandvisorStateDocument,
                        cancellationToken).ConfigureAwait(false);
                }

                await WriteTextZipEntryAsync(
                    archive,
                    "activity-timeline.txt",
                    BuildActivityTimelineText(activityEntries),
                    cancellationToken).ConfigureAwait(false);

                ZipArchiveEntry timelineJsonEntry = archive.CreateEntry("activity-timeline.json", CompressionLevel.Optimal);
                await using (Stream timelineJsonStream = timelineJsonEntry.Open())
                {
                    await JsonSerializer.SerializeAsync(
                        timelineJsonStream,
                        activityEntries,
                        SandvisorStateJsonContext.Default.IReadOnlyListActivityLogEntry,
                        cancellationToken).ConfigureAwait(false);
                }

                exportedLogFiles = await AppendRecentLogFilesAsync(archive, cancellationToken).ConfigureAwait(false);
            }

            File.Move(tempZipPath, outputZipPath, overwrite: true);
        }
        catch
        {
            HostEnvironmentService.TryDeleteFileBestEffort(tempZipPath, _logger);
            throw;
        }

        LogDiagnosticsExported(_logger, outputZipPath, exportedLogFiles, runningSandboxes.Count);

        _activityLog.RecordDebug(
            ActivityCategory.System,
            "Diagnostic bundle exported",
            Path.GetFileName(outputZipPath),
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"bundlePath={outputZipPath}\nbundleSize={HostEnvironmentService.FormatFileSizeForTrace(outputZipPath)}\nactivityEntries={activityEntries.Count}\nrunningSandboxes={runningSandboxes.Count}"));

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            DiagnosticBundlePath: outputZipPath);
    }

    private string BuildEnvironmentSummary(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> runningSandboxes,
        WarmStandbyStatus standbyStatus,
        int activityEntryCount)
    {
        Version? assemblyVersion = typeof(SandboxOrchestrator).Assembly.GetName().Version;
        GCMemoryInfo gcMemory = GC.GetGCMemoryInfo();
        long totalRamBytes = gcMemory.TotalAvailableMemoryBytes;
        double totalRamGb = totalRamBytes / (1024.0 * 1024.0 * 1024.0);
        bool isElevated = HostEnvironmentService.IsRunningElevated();

        var sb = new StringBuilder(1024);
        sb.AppendLine("Sandvisor Diagnostic Environment Summary");
        sb.AppendLine("========================================");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ExportedAtUtc: {DateTimeOffset.UtcNow:O}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"SandvisorVersion: {assemblyVersion?.ToString() ?? "unknown"}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"OSVersion: {Environment.OSVersion}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"OSDescription: {RuntimeInformation.OSDescription}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"OSArchitecture: {RuntimeInformation.OSArchitecture}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ProcessorCount: {Environment.ProcessorCount}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"TotalAvailableMemoryBytes: {totalRamBytes} ({totalRamGb:F2} GB)"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"IsElevated: {isElevated}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"DataRootPath: {_configStore.DataRootPath}"));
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
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"MaxTelemetryStorageMb: {state.Settings.MaxTelemetryStorageMb}"));
        sb.AppendLine();
        sb.AppendLine("Runtime State");
        sb.AppendLine("-------------");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"BaseImageCount: {state.BaseImages.Count}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"TemplateCount: {state.Templates.Count}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"SandboxProfileCount: {state.Sandboxes.Count}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"RunningSandboxCount: {runningSandboxes.Count}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ActivityEntryCount: {activityEntryCount}"));
        sb.AppendLine(string.Create(
            CultureInfo.InvariantCulture,
            $"WarmStandby: Enabled={standbyStatus.Enabled}, Ready={standbyStatus.Ready}, TemplateId={standbyStatus.TemplateId ?? "none"}, TemplateName={standbyStatus.TemplateName ?? "none"}, ComputeSystemId={standbyStatus.ComputeSystemId ?? "none"}, EstimatedMemoryMb={standbyStatus.EstimatedMemoryMb}"));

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
                    $"- {info.SandboxId} | vmId={info.ComputeSystemId} | state={info.State} | agentHealth={info.AgentHealth} | mode={info.LifecycleMode} | network={info.NetworkMode} | templateId={info.TemplateId ?? "none"} | rdpPort={info.LocalRdpTunnelPort} | canSaveState={info.CanSaveState}"));
            }
        }

        return sb.ToString();
    }

    private async Task<int> AppendRecentLogFilesAsync(ZipArchive archive, CancellationToken cancellationToken)
    {
        string logsDirectory = DiagnosticLogPaths.GetServiceLogsDirectory(_configStore.DataRootPath);
        if (!Directory.Exists(logsDirectory))
        {
            return 0;
        }

        List<LogFileCandidate> candidates = [];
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

                try
                {
                    DateTime lastWriteUtc = File.GetLastWriteTimeUtc(filePath);
                    candidates.Add(new LogFileCandidate(filePath, lastWriteUtc));
                }
                catch (IOException)
                {
                    // Skip files that disappeared or cannot be queried during enumeration.
                }
                catch (UnauthorizedAccessException)
                {
                    // Skip inaccessible log files.
                }
            }
        }
        catch (IOException ex)
        {
            LogDiagnosticsLogScanWarning(_logger, logsDirectory, ex);
            return 0;
        }
        catch (UnauthorizedAccessException ex)
        {
            LogDiagnosticsLogScanWarning(_logger, logsDirectory, ex);
            return 0;
        }

        candidates.Sort(static (left, right) => right.LastWriteUtc.CompareTo(left.LastWriteUtc));

        int fileLimit = Math.Min(candidates.Count, MaxDiagnosticLogFiles);
        byte[] copyBuffer = new byte[DiagnosticCopyBufferSizeBytes];
        int copiedFiles = 0;

        for (int i = 0; i < fileLimit; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string sourcePath = candidates[i].FullPath;
            string relativePath = Path.GetRelativePath(logsDirectory, sourcePath).Replace('\\', '/');
            string entryName = $"logs/{relativePath}";

            try
            {
                await using var sourceStream = new FileStream(
                    sourcePath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete,
                    bufferSize: DiagnosticCopyBufferSizeBytes,
                    FileOptions.Asynchronous | FileOptions.SequentialScan);

                long fileLength = sourceStream.Length;
                long remainingToCopy = Math.Min(fileLength, MaxDiagnosticLogFileBytes);
                if (fileLength > MaxDiagnosticLogFileBytes)
                {
                    sourceStream.Seek(fileLength - MaxDiagnosticLogFileBytes, SeekOrigin.Begin);
                }

                ZipArchiveEntry entry = archive.CreateEntry(entryName, CompressionLevel.Optimal);
                await using Stream entryStream = entry.Open();

                while (remainingToCopy > 0)
                {
                    int toRead = (int)Math.Min(copyBuffer.Length, remainingToCopy);
                    int bytesRead = await sourceStream
                        .ReadAsync(copyBuffer.AsMemory(0, toRead), cancellationToken)
                        .ConfigureAwait(false);
                    if (bytesRead <= 0)
                    {
                        break;
                    }

                    await entryStream
                        .WriteAsync(copyBuffer.AsMemory(0, bytesRead), cancellationToken)
                        .ConfigureAwait(false);
                    remainingToCopy -= bytesRead;
                }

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

    private static string ResolveDiagnosticsOutputPath(string dataRootPath, string? requestedPath)
    {
        string defaultFileName = string.Create(
            CultureInfo.InvariantCulture,
            $"Sandvisor-Diagnostics-{DateTime.Now:yyyyMMdd-HHmmss}.zip");

        if (string.IsNullOrWhiteSpace(requestedPath))
        {
            return Path.Combine(dataRootPath, DiagnosticsDirectoryName, defaultFileName);
        }

        string cleaned = requestedPath.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(cleaned))
        {
            return Path.Combine(dataRootPath, DiagnosticsDirectoryName, defaultFileName);
        }

        string fullPath = Path.GetFullPath(cleaned);
        bool endsWithSeparator = cleaned.EndsWith(Path.DirectorySeparatorChar)
            || cleaned.EndsWith(Path.AltDirectorySeparatorChar);
        bool lacksZipExtension = !string.Equals(
            Path.GetExtension(fullPath),
            ".zip",
            StringComparison.OrdinalIgnoreCase);

        if (Directory.Exists(fullPath) || endsWithSeparator || lacksZipExtension)
        {
            return Path.Combine(fullPath, defaultFileName);
        }

        return fullPath;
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

    private static async Task WriteTextZipEntryAsync(
        ZipArchive archive,
        string entryName,
        string content,
        CancellationToken cancellationToken)
    {
        ZipArchiveEntry entry = archive.CreateEntry(entryName, CompressionLevel.Optimal);
        await using Stream entryStream = entry.Open();
        byte[] utf8Bytes = s_utf8NoBom.GetBytes(content);
        await entryStream.WriteAsync(utf8Bytes, cancellationToken).ConfigureAwait(false);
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
        Message = "Updated global settings (logLevel={LogLevel}, debugEnabled={DebugEnabled}, warmStandby={WarmStandby}, behaviorMonitoring={BehaviorMonitoring}, maxTelemetryMb={MaxTelemetryMb}).")]
    private static partial void LogSettingsUpdated(
        ILogger logger,
        string logLevel,
        bool debugEnabled,
        bool warmStandby,
        bool behaviorMonitoring,
        int maxTelemetryMb);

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
}
