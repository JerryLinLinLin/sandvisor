using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Software;
using Sandvisor.Core.Storage;

namespace Sandvisor.Service.Orchestration;

/// <summary>
/// Testable execution hook allowing integration tests to exercise the real
/// <see cref="TemplateSoftwareJobCoordinator"/> state machine, lock discipline, Host Bounce ordering,
/// multi-user privacy, and persistence without requiring a live Hyper-V VM.
/// </summary>
internal interface ITemplateSoftwareExecutionDriver
{
    Task<ActiveSandboxSession?> EnsureHeadlessMaintenanceSessionAsync(
        SoftwareTemplateRecord template,
        CallerIdentityInfo caller,
        bool temporaryAllowInternet,
        bool restartMaintenanceForNetwork,
        CancellationToken cancellationToken);

    Task<ActiveSandboxSession?> BounceMaintenanceSessionAsync(
        SoftwareTemplateRecord template,
        CallerIdentityInfo caller,
        bool temporaryAllowInternet,
        CancellationToken cancellationToken);

    Task EnsureInteractiveSessionReadyAsync(
        SoftwareTemplateRecord template,
        ActiveSandboxSession? session,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken) => Task.CompletedTask;

    Task<GuestWinGetReadyResult> EnsureWinGetReadyAsync(
        SoftwareTemplateRecord template,
        ActiveSandboxSession? session,
        IReadOnlyList<string>? stagedHostBootstrapPaths,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken);

    Task<GuestSoftwareOpResult> RunWinGetPackageOpAsync(
        SoftwareTemplateRecord template,
        ActiveSandboxSession? session,
        TemplateSoftwareOperationRequest operation,
        string? wingetExecutablePath,
        CancellationToken cancellationToken);

    Task<GuestInstalledSoftwareScanResult?> ScanInstalledSoftwareAsync(
        SoftwareTemplateRecord template,
        ActiveSandboxSession? session,
        string? wingetExecutablePath,
        CancellationToken cancellationToken);

    Task<SoftwareTemplateRecord?> FinalizeAndSealTemplateAsync(
        SoftwareTemplateRecord template,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken);

    Task<bool> IsMaintenanceSessionReachableAsync(
        ActiveSandboxSession? session,
        CancellationToken cancellationToken) => Task.FromResult(true);
}

/// <summary>
/// Coordinates headless serial WinGet install/upgrade queues on software templates.
/// Holds per-template locks strictly for atomic state transitions (never across long-running
/// package installs), prevents mid-install <c>SealTemplate</c>/<c>DeleteTemplate</c> races,
/// performs Host Bounce for 3010/1641 reboots before inventory scanning, and executes autonomous
/// auto-seal even if the desktop UI closes to tray. A job that fails or is canceled still scans and seals,
/// so one broken installer never leaves the whole template unusable.
/// </summary>
internal sealed class TemplateSoftwareJobCoordinator : IAsyncDisposable
{
    private const int MaxOperationsPerJob = 48;
    private const int MaxLogTailChars = 16384;
    private static readonly TimeSpan s_disposeDrainTimeout = TimeSpan.FromSeconds(15);

    private sealed class MutableJobItem
    {
        public MutableJobItem(TemplateSoftwareOperationRequest req)
        {
            WingetId = req.WingetId;
            DisplayName = string.IsNullOrWhiteSpace(req.DisplayName) ? req.WingetId : req.DisplayName.Trim();
            Kind = req.Kind;
            IconKey = req.IconKey;
            Status = TemplateSoftwareJobItemStatus.Queued;
        }

        public string WingetId { get; }

        public string DisplayName { get; }

        public TemplateSoftwareOperationKind Kind { get; }

        public string? IconKey { get; }

        public TemplateSoftwareJobItemStatus Status { get; set; }

        public string? Detail { get; set; }

        public string? DetailKey { get; set; }

        public IReadOnlyList<string>? DetailArgs { get; set; }

        public string? ErrorCode { get; set; }

        public string? InstalledVersion { get; set; }

        public long DurationMs { get; set; }

        public bool RequiresReboot { get; set; }

        public bool IsPending => Status is TemplateSoftwareJobItemStatus.Queued or TemplateSoftwareJobItemStatus.Installing;

        public bool IsInstalled => Status is TemplateSoftwareJobItemStatus.Succeeded or TemplateSoftwareJobItemStatus.AlreadyUpToDate;

        public void Finish(TemplateSoftwareJobItemStatus status, string? detailKey)
        {
            Status = status;
            DetailKey = detailKey;
            Detail = detailKey is null ? null : SandvisorLocalizer.Get(detailKey);
        }

        public TemplateSoftwareJobItemState Snapshot()
        {
            return new TemplateSoftwareJobItemState(
                WingetId: WingetId,
                DisplayName: DisplayName,
                Kind: Kind,
                Status: Status,
                Detail: Detail,
                DetailKey: DetailKey,
                DetailArgs: DetailArgs,
                ErrorCode: ErrorCode,
                InstalledVersion: InstalledVersion,
                DurationMs: DurationMs,
                RequiresReboot: RequiresReboot,
                IconKey: IconKey);
        }
    }

    private sealed class TrackedSoftwareJob
    {
        public TrackedSoftwareJob(
            string operationId,
            string templateId,
            string templateName,
            string? initiatorSid,
            bool autoSeal,
            bool openRdpAfter,
            bool temporaryAllowInternet,
            bool restartMaintenanceForNetwork,
            IReadOnlyList<string>? stagedBootstrapPaths,
            List<MutableJobItem> items,
            CancellationToken shutdownToken)
        {
            OperationId = operationId;
            TemplateId = templateId;
            TemplateName = templateName;
            InitiatorSid = initiatorSid;
            AutoSeal = autoSeal;
            OpenRdpAfter = openRdpAfter;
            TemporaryAllowInternet = temporaryAllowInternet;
            RestartMaintenanceForNetwork = restartMaintenanceForNetwork;
            StagedBootstrapPaths = stagedBootstrapPaths;
            Items = items;
            QueueCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
            StartedAtUtc = DateTimeOffset.UtcNow;
            Phase = TemplateSoftwareJobPhase.PreparingVm;
            IsRunning = true;
        }

        public string OperationId { get; }

        public string TemplateId { get; }

        public string TemplateName { get; }

        public string? InitiatorSid { get; }

        public bool AutoSeal { get; set; }

        public bool OpenRdpAfter { get; set; }

        public bool TemporaryAllowInternet { get; }

        public bool RestartMaintenanceForNetwork { get; }

        public IReadOnlyList<string>? StagedBootstrapPaths { get; }

        public List<MutableJobItem> Items { get; }

        /// <summary>
        /// Gets the source that stops preparing and installing. Restarting, scanning and sealing do not listen to it.
        /// </summary>
        public CancellationTokenSource QueueCts { get; }

        public CancellationTokenSource? CurrentItemCts { get; set; }

        public string? CurrentItemWingetId { get; set; }

        public DateTimeOffset StartedAtUtc { get; }

        public DateTimeOffset? CompletedAtUtc { get; set; }

        public TemplateSoftwareJobPhase Phase { get; set; }

        public bool IsRunning { get; set; }

        public bool IsCompleted { get; set; }

        public bool PendingReboot { get; set; }

        public bool WinGetReady { get; set; }

        public bool AutoSealed { get; set; }

        public bool ReadyToOpenRdp { get; set; }

        public string? ErrorMessage { get; set; }

        public long ActivityId { get; set; }

        public ActiveSandboxSession? Session { get; set; }

        public string? WingetExecutablePath { get; set; }

        public StringBuilder LogTail { get; } = new();

        public Task? RunnerTask { get; set; }

        public void AppendLog(string line)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                return;
            }

            LogTail.AppendLine(line.TrimEnd());
            if (LogTail.Length > MaxLogTailChars)
            {
                LogTail.Remove(0, LogTail.Length - MaxLogTailChars);
            }
        }

        public TemplateSoftwareJobState Snapshot(bool canViewDetails)
        {
            if (!canViewDetails)
            {
                return new TemplateSoftwareJobState(
                    OperationId: OperationId,
                    TemplateId: TemplateId,
                    TemplateName: TemplateName,
                    Phase: Phase,
                    IsRunning: IsRunning,
                    IsCompleted: IsCompleted,
                    AutoSeal: AutoSeal,
                    OpenRdpAfter: false,
                    PendingReboot: false,
                    WinGetReady: WinGetReady,
                    Items: [],
                    LogTail: null,
                    StartedAtUtc: StartedAtUtc,
                    CompletedAtUtc: CompletedAtUtc,
                    ErrorMessage: null,
                    InitiatorSid: null,
                    CanViewDetails: false,
                    AutoSealed: AutoSealed,
                    ReadyToOpenRdp: false);
            }

            var itemSnapshots = new List<TemplateSoftwareJobItemState>(Items.Count);
            for (int i = 0; i < Items.Count; i++)
            {
                itemSnapshots.Add(Items[i].Snapshot());
            }

            return new TemplateSoftwareJobState(
                OperationId: OperationId,
                TemplateId: TemplateId,
                TemplateName: TemplateName,
                Phase: Phase,
                IsRunning: IsRunning,
                IsCompleted: IsCompleted,
                AutoSeal: AutoSeal,
                OpenRdpAfter: OpenRdpAfter,
                PendingReboot: PendingReboot,
                WinGetReady: WinGetReady,
                Items: itemSnapshots,
                LogTail: LogTail.Length > 0 ? LogTail.ToString() : null,
                StartedAtUtc: StartedAtUtc,
                CompletedAtUtc: CompletedAtUtc,
                ErrorMessage: ErrorMessage,
                InitiatorSid: InitiatorSid,
                CanViewDetails: true,
                AutoSealed: AutoSealed,
                ReadyToOpenRdp: ReadyToOpenRdp);
        }
    }

    private readonly SandvisorConfigStore _configStore;
    private readonly SandboxRuntimeCoordinator _runtime;
    private readonly GuestControlClient _guestControlClient;
    private readonly TemplateSoftwareIconStore _iconStore;
    private readonly ActivityLogStore? _activityLog;
    private readonly ILogger _logger;
    private readonly CancellationTokenSource _shutdownCts;
    private readonly ITemplateSoftwareExecutionDriver _driver;
    private readonly Lock _stateLock = new();

    private TrackedSoftwareJob? _activeOrLatestJob;
    private int _disposed;

    public TemplateSoftwareJobCoordinator(
        SandvisorConfigStore configStore,
        SandboxRuntimeCoordinator runtime,
        GuestControlClient guestControlClient,
        TemplateSoftwareIconStore iconStore,
        ActivityLogStore? activityLog,
        ILogger logger,
        CancellationToken orchestratorToken,
        ITemplateSoftwareExecutionDriver? executionDriver = null,
        GuestSessionPrimer? sessionPrimer = null)
    {
        _configStore = configStore;
        _runtime = runtime;
        _guestControlClient = guestControlClient;
        _iconStore = iconStore;
        _activityLog = activityLog;
        _logger = logger;
        _shutdownCts = CancellationTokenSource.CreateLinkedTokenSource(orchestratorToken);
        _driver = executionDriver ?? new LiveTemplateSoftwareExecutionDriver(
            configStore,
            runtime,
            guestControlClient,
            sessionPrimer ?? new GuestSessionPrimer(runtime, guestControlClient, logger),
            logger);
    }

    public bool HasActiveJobForTemplate(string? templateId)
    {
        if (string.IsNullOrWhiteSpace(templateId))
        {
            return false;
        }

        string trimmed = templateId.Trim();
        lock (_stateLock)
        {
            return _activeOrLatestJob is { IsRunning: true } job
                && string.Equals(job.TemplateId, trimmed, StringComparison.OrdinalIgnoreCase);
        }
    }

    public bool HasAnyActiveJob()
    {
        lock (_stateLock)
        {
            return _activeOrLatestJob is { IsRunning: true };
        }
    }

    public TemplateSoftwareJobState? GetJobSnapshotForCaller(
        CallerIdentityInfo caller,
        bool isAdmin,
        string? filterTemplateId = null)
    {
        lock (_stateLock)
        {
            if (_activeOrLatestJob is null)
            {
                return null;
            }

            if (!string.IsNullOrWhiteSpace(filterTemplateId)
                && !string.Equals(_activeOrLatestJob.TemplateId, filterTemplateId.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            bool canView = isAdmin
                || HostEnvironmentService.IsOwnedByCaller(_activeOrLatestJob.InitiatorSid, caller.Sid);
            return _activeOrLatestJob.Snapshot(canView);
        }
    }

    public async Task<IpcResponse> HandleStartJobAsync(
        string requestId,
        StartTemplateSoftwareJobRequest? request,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (request is null
            || string.IsNullOrWhiteSpace(request.TemplateId)
            || request.Operations is null
            || request.Operations.Count == 0)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string templateId = request.TemplateId.Trim();
        if (!ResourceIdValidator.IsValidId(templateId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.InvalidResourceId", templateId),
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        if (request.Operations.Count > MaxOperationsPerJob)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"At most {MaxOperationsPerJob} software operations may be queued per job.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        List<MutableJobItem> validatedItems = [];
        var seenOps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < request.Operations.Count; i++)
        {
            TemplateSoftwareOperationRequest op = request.Operations[i];
            if (!WingetIdValidator.TryNormalize(op.WingetId, out string normalizedId))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.InvalidWingetId", op.WingetId ?? string.Empty),
                    ErrorCode: IpcErrorCodes.InvalidArgument);
            }

            if (!seenOps.Add($"{op.Kind}:{normalizedId}"))
            {
                continue;
            }

            validatedItems.Add(new MutableJobItem(op with { WingetId = normalizedId }));
        }

        if (validatedItems.Count == 0)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        using IDisposable templateLock = await _runtime.AcquireTemplateLockAsync(templateId, cancellationToken)
            .ConfigureAwait(false);
        TrackedSoftwareJob job;
        {
            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SoftwareTemplateRecord? template = ServiceRequestHelpers.FindTemplate(state, templateId);
            if (template is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", templateId),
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

            IReadOnlyList<string> dependents = _runtime.GetDependentSandboxNames(state, template.Id);
            if (dependents.Count > 0)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format(
                        "ServiceErr.TemplateDependentSandboxes",
                        template.Name,
                        string.Join(", ", dependents)),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            // Check if maintenance VM is restarting or already running under AirGapped without restart confirmation.
            string maintSandboxId = SandboxRuntimeCoordinator.GetMaintenanceSandboxId(template.Id);
            if (_runtime.TryGetRunningSession(maintSandboxId, out ActiveSandboxSession? existingMaint)
                && existingMaint is not null)
            {
                if (existingMaint.State == SandboxInstanceState.Restarting)
                {
                    return ServiceRequestHelpers.SandboxRestartingResponse(requestId, existingMaint.Name);
                }

                if (existingMaint.EffectiveNetwork.Mode == NetworkIsolationMode.AirGapped
                    && request.TemporaryAllowInternet
                    && !request.RestartMaintenanceForNetwork)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MaintenanceAirGappedRestartRequired"),
                        ErrorCode: IpcErrorCodes.PreconditionFailed,
                        RequiresRestart: true);
                }
            }

            lock (_stateLock)
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                if (_activeOrLatestJob is { IsRunning: true } existingJob)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SoftwareJobAlreadyRunning", existingJob.TemplateName),
                        ErrorCode: IpcErrorCodes.Conflict,
                        TemplateSoftwareJob: existingJob.Snapshot(canViewDetails: true));
                }

                string opId = $"swjob-{Guid.NewGuid().ToString("N")[..12]}";
                job = new TrackedSoftwareJob(
                    operationId: opId,
                    templateId: template.Id,
                    templateName: template.Name,
                    initiatorSid: caller.Sid,
                    autoSeal: request.AutoSeal && !request.OpenRdpAfter,
                    openRdpAfter: request.OpenRdpAfter,
                    temporaryAllowInternet: request.TemporaryAllowInternet,
                    restartMaintenanceForNetwork: request.RestartMaintenanceForNetwork,
                    stagedBootstrapPaths: request.StagedBootstrapPackagePaths,
                    items: validatedItems,
                    shutdownToken: _shutdownCts.Token);

                _activeOrLatestJob = job;
                job.RunnerTask = Task.Run(
                    () => RunJobBackgroundAsync(job, template, caller),
                    CancellationToken.None);
            }
        }

        TemplateSoftwareJobState initialSnapshot;
        lock (_stateLock)
        {
            initialSnapshot = job.Snapshot(canViewDetails: true);
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            TemplateSoftwareJob: initialSnapshot);
    }

    public IpcResponse HandleGetJobProgress(
        string requestId,
        string? templateId,
        CallerIdentityInfo caller,
        bool isAdmin)
    {
        TemplateSoftwareJobState? snapshot = GetJobSnapshotForCaller(caller, isAdmin, templateId);
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            TemplateSoftwareJob: snapshot);
    }

    public IpcResponse HandleModifyJob(
        string requestId,
        ModifyTemplateSoftwareJobRequest? request)
    {
        if (request is null
            || string.IsNullOrWhiteSpace(request.TemplateId)
            || string.IsNullOrWhiteSpace(request.Action))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string templateId = request.TemplateId.Trim();
        string action = request.Action.Trim().ToLowerInvariant();

        lock (_stateLock)
        {
            TrackedSoftwareJob? job = _activeOrLatestJob;
            if (job is null
                || !string.Equals(job.TemplateId, templateId, StringComparison.OrdinalIgnoreCase))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SoftwareJobNotFound"),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            switch (action)
            {
                case TemplateSoftwareJobActions.Append:
                {
                    if (!IsQueueOpen(job) || request.Operations is null || request.Operations.Count == 0)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SoftwareJobNotRunning"),
                            ErrorCode: IpcErrorCodes.PreconditionFailed,
                            TemplateSoftwareJob: job.Snapshot(canViewDetails: true));
                    }

                    // Validate the entire incoming batch atomically before mutating job.Items.
                    // An app that failed or was canceled is tried again in its old place in the list.
                    var pendingAdds = new List<MutableJobItem>(request.Operations.Count);
                    var pendingRetries = new List<(int Index, MutableJobItem Item)>();
                    var batchSeenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    int remainingCapacity = Math.Max(0, MaxOperationsPerJob - job.Items.Count);
                    for (int i = 0; i < request.Operations.Count; i++)
                    {
                        TemplateSoftwareOperationRequest op = request.Operations[i];
                        if (!WingetIdValidator.TryNormalize(op.WingetId, out string normalizedId))
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.InvalidWingetId", op.WingetId ?? string.Empty),
                                ErrorCode: IpcErrorCodes.InvalidArgument);
                        }

                        if (!batchSeenIds.Add(normalizedId))
                        {
                            continue;
                        }

                        if (job.Items.Exists(item => item.IsPending && HasWingetId(item, normalizedId)))
                        {
                            continue;
                        }

                        var newItem = new MutableJobItem(op with { WingetId = normalizedId });
                        int retryIndex = job.Items.FindIndex(item => !item.IsInstalled && HasWingetId(item, normalizedId));
                        if (retryIndex >= 0)
                        {
                            pendingRetries.Add((retryIndex, newItem));
                        }
                        else if (pendingAdds.Count < remainingCapacity)
                        {
                            pendingAdds.Add(newItem);
                        }
                    }

                    foreach ((int index, MutableJobItem item) in pendingRetries)
                    {
                        job.Items[index] = item;
                    }

                    job.Items.AddRange(pendingAdds);

                    return new IpcResponse(requestId, Success: true, TemplateSoftwareJob: job.Snapshot(canViewDetails: true));
                }

                case TemplateSoftwareJobActions.RemoveQueued:
                {
                    if (!IsQueueOpen(job))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SoftwareJobNotRunning"),
                            ErrorCode: IpcErrorCodes.PreconditionFailed,
                            TemplateSoftwareJob: job.Snapshot(canViewDetails: true));
                    }

                    if (string.IsNullOrWhiteSpace(request.TargetWingetId))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                            ErrorCode: IpcErrorCodes.InvalidArgument);
                    }

                    string targetId = request.TargetWingetId.Trim();
                    for (int i = job.Items.Count - 1; i >= 0; i--)
                    {
                        if (HasWingetId(job.Items[i], targetId)
                            && job.Items[i].Status == TemplateSoftwareJobItemStatus.Queued)
                        {
                            job.Items.RemoveAt(i);
                            break;
                        }
                    }

                    return new IpcResponse(requestId, Success: true, TemplateSoftwareJob: job.Snapshot(canViewDetails: true));
                }

                case TemplateSoftwareJobActions.CancelCurrent:
                {
                    if (job.IsRunning && job.CurrentItemCts is not null)
                    {
                        try
                        {
                            job.CurrentItemCts.Cancel();
                        }
                        catch (ObjectDisposedException)
                        {
                        }
                    }

                    return new IpcResponse(requestId, Success: true, TemplateSoftwareJob: job.Snapshot(canViewDetails: true));
                }

                case TemplateSoftwareJobActions.CancelAll:
                {
                    // Nothing is left to cancel once every app is done. The template still gets scanned and locked.
                    if (job.IsRunning && job.Items.Exists(static item => item.IsPending))
                    {
                        foreach (MutableJobItem queued in job.Items.Where(
                            static item => item.Status == TemplateSoftwareJobItemStatus.Queued))
                        {
                            queued.Finish(TemplateSoftwareJobItemStatus.Canceled, "SoftwareJob.ItemCanceled");
                        }

                        job.Phase = TemplateSoftwareJobPhase.StoppingQueue;

                        // The runner must not continue on this thread, which holds the lock and owes the caller an answer.
                        _ = job.QueueCts.CancelAsync();
                    }

                    return new IpcResponse(requestId, Success: true, TemplateSoftwareJob: job.Snapshot(canViewDetails: true));
                }

                case TemplateSoftwareJobActions.SetAutoSeal:
                {
                    if (request.AutoSeal is not bool autoSeal)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                            ErrorCode: IpcErrorCodes.InvalidArgument);
                    }

                    if (!job.IsRunning || job.Phase == TemplateSoftwareJobPhase.FinalizingTemplate)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SoftwareJobNotRunning"),
                            ErrorCode: IpcErrorCodes.PreconditionFailed,
                            TemplateSoftwareJob: job.Snapshot(canViewDetails: true));
                    }

                    job.AutoSeal = autoSeal && !job.OpenRdpAfter;
                    return new IpcResponse(requestId, Success: true, TemplateSoftwareJob: job.Snapshot(canViewDetails: true));
                }

                default:
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: $"Unsupported software job action '{request.Action}'.",
                        ErrorCode: IpcErrorCodes.InvalidArgument);
            }
        }
    }

    private static bool IsQueueOpen(TrackedSoftwareJob job) => job.IsRunning
        && job.Phase is TemplateSoftwareJobPhase.PreparingVm
            or TemplateSoftwareJobPhase.PreparingWinGet
            or TemplateSoftwareJobPhase.RunningQueue;

    private static bool HasWingetId(MutableJobItem item, string wingetId) =>
        string.Equals(item.WingetId, wingetId, StringComparison.OrdinalIgnoreCase);

    public IpcResponse HandleGetTemplateSoftwareIcons(string requestId, string? templateId)
    {
        if (string.IsNullOrWhiteSpace(templateId) || !ResourceIdValidator.IsValidId(templateId.Trim()))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.InvalidResourceId", templateId ?? string.Empty),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        TemplateSoftwareIconsResponse icons = _iconStore.LoadIcons(templateId.Trim());
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            TemplateSoftwareIcons: icons);
    }

    public async Task<IpcResponse> HandleRefreshTemplateInventoryAsync(
        string requestId,
        string? templateId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(templateId) || !ResourceIdValidator.IsValidId(templateId.Trim()))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.InvalidResourceId", templateId ?? string.Empty),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string trimmedId = templateId.Trim();
        using IDisposable templateLock = await _runtime.AcquireTemplateLockAsync(trimmedId, cancellationToken)
            .ConfigureAwait(false);
        {
            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SoftwareTemplateRecord? template = ServiceRequestHelpers.FindTemplate(state, trimmedId);
            if (template is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", trimmedId),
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

            if (HasActiveJobForTemplate(trimmedId))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", template.Name),
                    ErrorCode: IpcErrorCodes.Conflict);
            }

            string maintId = SandboxRuntimeCoordinator.GetMaintenanceSandboxId(trimmedId);
            if (!_runtime.TryGetRunningSession(maintId, out ActiveSandboxSession? runningSession) || runningSession is null)
            {
                return await CheckStoppedTemplateAsync(requestId, trimmedId, maintId, cancellationToken)
                    .ConfigureAwait(false);
            }

            if (runningSession.State == SandboxInstanceState.Restarting)
            {
                return ServiceRequestHelpers.SandboxRestartingResponse(requestId, runningSession.Name);
            }

            SoftwareTemplateRecord updated = await ScanAndPersistTemplateInventoryBestEffortAsync(
                template,
                runningSession,
                wingetExecutablePath: null,
                cancellationToken).ConfigureAwait(false);

            SandvisorStateDocument refreshedState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                State: refreshedState,
                Template: updated);
        }
    }

    private async Task<IpcResponse> CheckStoppedTemplateAsync(
        string requestId,
        string templateId,
        string maintenanceSandboxId,
        CancellationToken cancellationToken)
    {
        // After a shutdown inside Windows the template is locked under the sandbox lock alone. Wait for that to finish
        // and read the saved template again, or this check would write the unlocked state back.
        using IDisposable sandboxLock = await _runtime.AcquireSandboxLockAsync(maintenanceSandboxId, cancellationToken)
            .ConfigureAwait(false);
        if (_runtime.TryGetRunningSession(maintenanceSandboxId, out ActiveSandboxSession? restartedSession)
            && restartedSession is not null)
        {
            return ServiceRequestHelpers.SandboxRestartingResponse(requestId, restartedSession.Name);
        }

        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        SoftwareTemplateRecord template = ServiceRequestHelpers.FindTemplate(state, templateId)
            ?? throw new InvalidOperationException(SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", templateId));
        SoftwareTemplateRecord updated;
        try
        {
            updated = await _runtime.CheckTemplateDiskSoftwareAsync(
                template,
                ServiceRequestHelpers.FindBaseImage(state, template.BaseImageId),
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException && !cancellationToken.IsCancellationRequested)
        {
            if (_logger.IsEnabled(LogLevel.Warning))
            {
                _logger.LogWarning(ex, "Reading software from the disk of template '{TemplateId}' failed.", template.Id);
            }

            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateDiskCheckFailed", template.Name, ex.Message));
        }

        updated = updated with { UpdatedAtUtc = DateTimeOffset.UtcNow };
        _ = await _configStore
            .UpdateTemplateSoftwareAsync(updated.Id, _ => updated, cancellationToken)
            .ConfigureAwait(false);
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            State: await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false),
            Template: updated);
    }

    public async Task<SoftwareTemplateRecord> ScanAndPersistTemplateInventoryBestEffortAsync(
        SoftwareTemplateRecord template,
        ActiveSandboxSession? session,
        string? wingetExecutablePath,
        CancellationToken cancellationToken)
    {
        try
        {
            GuestInstalledSoftwareScanResult? scan = await _driver
                .ScanInstalledSoftwareAsync(template, session, wingetExecutablePath, cancellationToken)
                .ConfigureAwait(false);

            if (scan is null)
            {
                return template;
            }

            if (scan.ExtractedIcons is { Count: > 0 })
            {
                _iconStore.SaveExtractedIcons(template.Id, scan.ExtractedIcons);
            }

            IReadOnlyList<TemplateSoftwareEntry> sanitizedEntries = SanitizeGuestInventoryEntries(scan.Entries);
            DateTimeOffset scannedAtUtc = DateTimeOffset.UtcNow;
            SoftwareTemplateRecord? updated = await _configStore.UpdateTemplateSoftwareAsync(
                template.Id,
                latest =>
                {
                    IReadOnlyList<TemplateSoftwareEntry> inventory = TemplateSoftwareMerger.MergeGuestScan(
                        latest.SoftwareInventory,
                        sanitizedEntries,
                        latest.SoftwareDiskSnapshot,
                        markNewlyFound: latest.NeedsSoftwareCheck == true);
                    return latest with
                    {
                        InstalledSoftware = TemplateSoftwareMerger.GetInstalledSoftwareNames(inventory),
                        SoftwareInventory = inventory,
                        SoftwareInventoryScannedAtUtc = scannedAtUtc,
                        UpdatedAtUtc = scannedAtUtc,
                    };
                },
                cancellationToken).ConfigureAwait(false);
            return updated ?? template;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (_logger.IsEnabled(LogLevel.Warning))
            {
                _logger.LogWarning(ex, "Best-effort software inventory scan failed for template '{TemplateId}'.", template.Id);
            }

            return template;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        Task? activeRunner;
        lock (_stateLock)
        {
            activeRunner = _activeOrLatestJob is { IsRunning: true } job ? job.RunnerTask : null;
        }

        await _shutdownCts.CancelAsync().ConfigureAwait(false);

        if (activeRunner is not null)
        {
            try
            {
                await activeRunner.WaitAsync(s_disposeDrainTimeout).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
            }
            catch (OperationCanceledException)
            {
            }
        }

        if (activeRunner is null || activeRunner.IsCompleted)
        {
            lock (_stateLock)
            {
                _activeOrLatestJob?.CurrentItemCts?.Dispose();
                if (_activeOrLatestJob is not null)
                {
                    _activeOrLatestJob.CurrentItemCts = null;
                    _activeOrLatestJob.QueueCts.Dispose();
                }
            }

            _shutdownCts.Dispose();
        }
    }

    private async Task RunJobBackgroundAsync(
        TrackedSoftwareJob job,
        SoftwareTemplateRecord template,
        CallerIdentityInfo caller)
    {
        CancellationToken shutdownToken = _shutdownCts.Token;
        string startingKey = SelectActivityKey(job, "Activity.SoftwareInstallStarting", "Activity.SoftwareJobStarting");
        job.ActivityId = _activityLog?.StartOperation(
            ActivityCategory.Template,
            SandvisorLocalizer.Format(startingKey, template.Name),
            SandvisorLocalizer.Format("Activity.SoftwareJobItemCount", job.Items.Count),
            targetId: template.Id,
            titleKey: startingKey,
            titleArgs: [template.Name],
            ownerSid: caller.Sid) ?? 0;

        try
        {
            string? error = null;
            try
            {
                await PrepareTemplateAsync(job, template, caller, job.QueueCts.Token).ConfigureAwait(false);
                await RunQueueAsync(job, template, caller, job.QueueCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (job.QueueCts.IsCancellationRequested && !shutdownToken.IsCancellationRequested)
            {
                CloseQueue(job, TemplateSoftwareJobItemStatus.Canceled, "SoftwareJob.ItemCanceled");
            }
            catch (Exception ex) when (ex is not OutOfMemoryException && !shutdownToken.IsCancellationRequested)
            {
                error = ex.Message;
                LogJobStepFailed(job, ex);

                // The apps that never got their turn share the one error of the job.
                CloseQueue(job, TemplateSoftwareJobItemStatus.Failed, detailKey: null);
            }

            await ScanAndSealAsync(job, template, caller, error, shutdownToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (shutdownToken.IsCancellationRequested)
        {
            // The service is stopping. There is no time to seal, so the template stays as it is.
            CloseQueue(job, TemplateSoftwareJobItemStatus.Canceled, "SoftwareJob.ItemCanceled");
            SetResult(job, isCanceled: true, isSealed: false, error: null);
            ReportResult(job);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogJobStepFailed(job, ex);
            CloseQueue(job, TemplateSoftwareJobItemStatus.Failed, detailKey: null);
            SetResult(job, isCanceled: false, isSealed: false, ex.Message);
            ReportResult(job);
        }
        finally
        {
            lock (_stateLock)
            {
                job.IsRunning = false;
                job.Session = null;
                job.CurrentItemCts?.Dispose();
                job.CurrentItemCts = null;
                job.CurrentItemWingetId = null;
                job.QueueCts.Dispose();
            }
        }
    }

    private async Task PrepareTemplateAsync(
        TrackedSoftwareJob job,
        SoftwareTemplateRecord template,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        // Boot or reuse the headless maintenance VM (with StopOnReset = true).
        SetPhase(job, TemplateSoftwareJobPhase.PreparingVm, cancellationToken);
        job.Session = await _driver.EnsureHeadlessMaintenanceSessionAsync(
            template,
            caller,
            job.TemporaryAllowInternet,
            job.RestartMaintenanceForNetwork,
            cancellationToken).ConfigureAwait(false);

        // Ensure a real interactive WTS Session 1 exists so AppXDeploymentServer / WinGet
        // (source2.msix, MSIX packages, Add-AppxPackage bootstrap) never fail with 0x80073D19.
        await _driver.EnsureInteractiveSessionReadyAsync(
            template,
            job.Session,
            caller,
            cancellationToken).ConfigureAwait(false);

        SetPhase(job, TemplateSoftwareJobPhase.PreparingWinGet, cancellationToken);
        GuestWinGetReadyResult ready = await _driver.EnsureWinGetReadyAsync(
            template,
            job.Session,
            job.StagedBootstrapPaths,
            caller,
            cancellationToken).ConfigureAwait(false);

        if (ready.RequiresRebootForServices)
        {
            // Legacy templates built before baseline v4 booted with DoSvc cached as Disabled in SCM.
            // Bounce the maintenance VM once so SCM reloads DoSvc as Manual (Start=3) before MSIX operations.
            await BounceSessionAsync(
                job,
                template,
                caller,
                "[Service] Rebooting maintenance VM once to activate Delivery Optimization (DoSvc) for MSIX packages.",
                cancellationToken).ConfigureAwait(false);

            SetPhase(job, TemplateSoftwareJobPhase.PreparingWinGet, cancellationToken);
            ready = await _driver.EnsureWinGetReadyAsync(
                template,
                job.Session,
                job.StagedBootstrapPaths,
                caller,
                cancellationToken).ConfigureAwait(false);
        }

        if (!ready.IsReady)
        {
            throw new InvalidOperationException(!string.IsNullOrWhiteSpace(ready.DiagnosticMessage)
                ? ready.DiagnosticMessage
                : SandvisorLocalizer.Get("SoftwareErr.WinGetNotReady"));
        }

        lock (_stateLock)
        {
            job.WinGetReady = true;
            job.WingetExecutablePath = ready.WingetExecutablePath;
            job.AppendLog($"[WinGet] Ready ({ready.WingetVersion ?? "unknown"}) at {ready.WingetExecutablePath}");
        }
    }

    private async Task RunQueueAsync(
        TrackedSoftwareJob job,
        SoftwareTemplateRecord template,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        SetPhase(job, TemplateSoftwareJobPhase.RunningQueue, cancellationToken);
        while (TryStartNextItem(job, cancellationToken, out MutableJobItem? item, out CancellationToken itemToken))
        {
            (GuestSoftwareOpResult result, bool lostConnection) = await InstallItemAsync(
                job,
                template,
                item,
                itemToken,
                cancellationToken).ConfigureAwait(false);

            bool spontaneousReboot = result.ExitCode == WingetExitCodes.RebootInitiated;
            if (!spontaneousReboot && lostConnection && job.Session is not null)
            {
                spontaneousReboot = !await _driver
                    .IsMaintenanceSessionReachableAsync(job.Session, cancellationToken)
                    .ConfigureAwait(false);
            }

            RecordItemResult(job, item, result, spontaneousReboot);
            cancellationToken.ThrowIfCancellationRequested();

            // If an installer triggered an immediate reboot (1641), bounce the VM cleanly before continuing.
            if (spontaneousReboot)
            {
                await BounceSessionAsync(job, template, caller, logLine: null, cancellationToken).ConfigureAwait(false);
                SetPhase(job, TemplateSoftwareJobPhase.RunningQueue, cancellationToken);
            }
        }
    }

    /// <summary>
    /// Takes the next queued app. When there is none, the queue closes in the same step, so an app that is added at
    /// that moment is refused instead of being accepted and then never installed.
    /// </summary>
    private bool TryStartNextItem(
        TrackedSoftwareJob job,
        CancellationToken cancellationToken,
        [NotNullWhen(true)] out MutableJobItem? item,
        out CancellationToken itemToken)
    {
        int position;
        int total;
        lock (_stateLock)
        {
            cancellationToken.ThrowIfCancellationRequested();
            item = job.Items.Find(static candidate => candidate.Status == TemplateSoftwareJobItemStatus.Queued);
            if (item is null)
            {
                job.Phase = job.PendingReboot
                    ? TemplateSoftwareJobPhase.RebootingGuest
                    : TemplateSoftwareJobPhase.ScanningInventory;
                itemToken = CancellationToken.None;
                return false;
            }

            item.Finish(TemplateSoftwareJobItemStatus.Installing, "SoftwareJob.StepInstalling");
            job.CurrentItemWingetId = item.WingetId;
            job.CurrentItemCts?.Dispose();
            job.CurrentItemCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            itemToken = job.CurrentItemCts.Token;
            position = job.Items.Count(static candidate => !candidate.IsPending) + 1;
            total = job.Items.Count;
        }

        ReportActivity(
            job,
            SelectActivityKey(job, "Activity.SoftwareInstallProgress", "Activity.SoftwareJobProgress"),
            [job.TemplateName, position.ToString(CultureInfo.InvariantCulture), total.ToString(CultureInfo.InvariantCulture)],
            item.DisplayName);
        return true;
    }

    private async Task<(GuestSoftwareOpResult Result, bool LostConnection)> InstallItemAsync(
        TrackedSoftwareJob job,
        SoftwareTemplateRecord template,
        MutableJobItem item,
        CancellationToken itemToken,
        CancellationToken queueToken)
    {
        var operation = new TemplateSoftwareOperationRequest(
            WingetId: item.WingetId,
            DisplayName: item.DisplayName,
            Kind: item.Kind,
            IconKey: item.IconKey);
        try
        {
            GuestSoftwareOpResult result = await _driver.RunWinGetPackageOpAsync(
                template,
                job.Session,
                operation,
                job.WingetExecutablePath,
                itemToken).ConfigureAwait(false);
            return (result, LostConnection: false);
        }
        catch (OperationCanceledException) when (!queueToken.IsCancellationRequested)
        {
            return (CreateFailedResult(item, IpcErrorCodes.OperationCanceled, diagnosticTail: null), LostConnection: false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
        {
            return (CreateFailedResult(item, ex.GetType().Name, ex.Message), LostConnection: true);
        }
    }

    private static GuestSoftwareOpResult CreateFailedResult(MutableJobItem item, string errorCode, string? diagnosticTail) =>
        new(
            WingetId: item.WingetId,
            Kind: item.Kind,
            Succeeded: false,
            ExitCode: -1,
            ErrorCode: errorCode,
            DiagnosticTail: diagnosticTail);

    private void RecordItemResult(
        TrackedSoftwareJob job,
        MutableJobItem item,
        GuestSoftwareOpResult result,
        bool spontaneousReboot)
    {
        lock (_stateLock)
        {
            item.DurationMs = result.DurationMs;
            item.InstalledVersion = TruncateField(result.InstalledVersion, 64);
            item.RequiresReboot = result.RequiresReboot;
            job.PendingReboot |= result.RequiresReboot || spontaneousReboot;
            job.CurrentItemWingetId = null;

            string? boundedDiagnostic = TruncateField(result.DiagnosticTail, 4096);
            if (!string.IsNullOrWhiteSpace(boundedDiagnostic))
            {
                job.AppendLog($"[{item.DisplayName}] {boundedDiagnostic}");
            }

            if (result.Succeeded)
            {
                item.Finish(
                    result.AlreadyUpToDate
                        ? TemplateSoftwareJobItemStatus.AlreadyUpToDate
                        : TemplateSoftwareJobItemStatus.Succeeded,
                    result.AlreadyUpToDate
                        ? "SoftwareJob.ItemAlreadyUpToDate"
                        : result.RequiresReboot ? "SoftwareJob.ItemRebootPending" : "SoftwareJob.ItemDone");
            }
            else if (string.Equals(result.ErrorCode, IpcErrorCodes.OperationCanceled, StringComparison.OrdinalIgnoreCase))
            {
                item.Finish(TemplateSoftwareJobItemStatus.Canceled, "SoftwareJob.ItemCanceled");
            }
            else
            {
                bool timedOut = string.Equals(result.ErrorCode, IpcErrorCodes.Timeout, StringComparison.OrdinalIgnoreCase);
                item.ErrorCode = TruncateField(result.ErrorCode, 64);
                item.Finish(
                    TemplateSoftwareJobItemStatus.Failed,
                    WingetExitCodes.MapErrorLocalizationKey(result.ExitCode, timedOut));
            }
        }
    }

    private async Task BounceSessionAsync(
        TrackedSoftwareJob job,
        SoftwareTemplateRecord template,
        CallerIdentityInfo caller,
        string? logLine,
        CancellationToken cancellationToken)
    {
        SetPhase(job, TemplateSoftwareJobPhase.RebootingGuest, cancellationToken);
        if (logLine is not null)
        {
            lock (_stateLock)
            {
                job.AppendLog(logLine);
            }
        }

        job.Session = await _driver.BounceMaintenanceSessionAsync(
            template,
            caller,
            job.TemporaryAllowInternet,
            cancellationToken).ConfigureAwait(false);
        lock (_stateLock)
        {
            job.PendingReboot = false;
        }

        await _driver.EnsureInteractiveSessionReadyAsync(
            template,
            job.Session,
            caller,
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Ends every job the same way, whether it succeeded, failed or was canceled: commit pending restarts, read what is
    /// installed, and seal the template. Only a service shutdown interrupts it.
    /// </summary>
    private async Task ScanAndSealAsync(
        TrackedSoftwareJob job,
        SoftwareTemplateRecord template,
        CallerIdentityInfo caller,
        string? error,
        CancellationToken shutdownToken)
    {
        bool isCanceled;
        bool hasChanged;
        lock (_stateLock)
        {
            isCanceled = job.QueueCts.IsCancellationRequested
                && job.Items.Exists(static item => item.Status == TemplateSoftwareJobItemStatus.Canceled);
            hasChanged = job.PendingReboot || job.Items.Exists(static item => item.IsInstalled);
        }

        // The queue is closed by now, so nothing else changes the items.
        // An error or an early cancel can leave the VM half started or gone. As long as it answers, it is scanned all the
        // same: the disk check that is part of sealing cannot see Store apps that the user installed by hand.
        try
        {
            bool canScan = (error is null && (hasChanged || !isCanceled))
                || await _driver.IsMaintenanceSessionReachableAsync(job.Session, shutdownToken).ConfigureAwait(false);
            if (canScan)
            {
                template = await RebootAndScanAsync(job, template, caller, shutdownToken).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException && !shutdownToken.IsCancellationRequested)
        {
            // The first error is the one that explains the result.
            error ??= ex.Message;
            LogJobStepFailed(job, ex);
        }

        bool shouldSeal;
        lock (_stateLock)
        {
            // The user can change the auto-lock choice until this moment.
            shouldSeal = job.AutoSeal && !job.OpenRdpAfter;
            if (shouldSeal)
            {
                job.Phase = TemplateSoftwareJobPhase.FinalizingTemplate;
            }
            else
            {
                SetResult(job, isCanceled, isSealed: false, error);
            }
        }

        if (shouldSeal)
        {
            ReportActivity(job, "Activity.SoftwareJobLocking", [job.TemplateName], detail: string.Empty);
            bool isSealed = await SealTemplateAsync(job, template, caller, shutdownToken).ConfigureAwait(false);
            SetResult(
                job,
                isCanceled,
                isSealed,
                error ?? (isSealed ? null : SandvisorLocalizer.Get("SoftwareErr.TemplateSealFailed")));
        }

        ReportResult(job);
    }

    private async Task<bool> SealTemplateAsync(
        TrackedSoftwareJob job,
        SoftwareTemplateRecord template,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        try
        {
            SoftwareTemplateRecord? sealedRecord = await _driver
                .FinalizeAndSealTemplateAsync(template, caller, cancellationToken)
                .ConfigureAwait(false);
            return sealedRecord is { IsSealedReadOnly: true };
        }
        catch (Exception ex) when (ex is not OutOfMemoryException && !cancellationToken.IsCancellationRequested)
        {
            LogJobStepFailed(job, ex);
            return false;
        }
    }

    private async Task<SoftwareTemplateRecord> RebootAndScanAsync(
        TrackedSoftwareJob job,
        SoftwareTemplateRecord template,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        // Host-orchestrated VM bounce for a pending reboot (3010) BEFORE scanning the inventory.
        if (job.PendingReboot)
        {
            await BounceSessionAsync(
                job,
                template,
                caller,
                "[Service] Performing host-orchestrated maintenance VM bounce for pending reboot (3010).",
                cancellationToken).ConfigureAwait(false);
        }

        // Scan the installed software and extract native icons AFTER the reboot commits.
        SetPhase(job, TemplateSoftwareJobPhase.ScanningInventory, cancellationToken);
        SoftwareTemplateRecord latestTemplate = await ScanAndPersistTemplateInventoryBestEffortAsync(
            template,
            job.Session,
            job.WingetExecutablePath,
            cancellationToken).ConfigureAwait(false);

        string[] installedWingetIds =
        [
            .. job.Items
                .Where(static item => item.Kind == TemplateSoftwareOperationKind.Install && item.IsInstalled)
                .Select(static item => item.WingetId),
        ];
        if (installedWingetIds.Length == 0)
        {
            return latestTemplate;
        }

        return await _configStore.UpdateTemplateAsync(
            latestTemplate.Id,
            latest => latest with
            {
                SoftwareInventory = latest.SoftwareInventory is null
                    ? null
                    : TemplateSoftwareMerger.MarkInstalledFromStore(latest.SoftwareInventory, installedWingetIds),
            },
            cancellationToken).ConfigureAwait(false) ?? latestTemplate;
    }

    private void CloseQueue(TrackedSoftwareJob job, TemplateSoftwareJobItemStatus status, string? detailKey)
    {
        lock (_stateLock)
        {
            foreach (MutableJobItem item in job.Items.Where(static item => item.IsPending))
            {
                item.Finish(status, detailKey);
            }

            job.Phase = TemplateSoftwareJobPhase.ScanningInventory;
        }
    }

    private void SetPhase(TrackedSoftwareJob job, TemplateSoftwareJobPhase phase, CancellationToken cancellationToken)
    {
        lock (_stateLock)
        {
            // A cancel enters the stopping phase under this lock. The runner must not overwrite it.
            cancellationToken.ThrowIfCancellationRequested();
            job.Phase = phase;
        }

        string? activityKey = phase switch
        {
            TemplateSoftwareJobPhase.RebootingGuest => "Activity.SoftwareJobRestarting",
            TemplateSoftwareJobPhase.ScanningInventory => "Activity.SoftwareJobScanning",
            _ => null,
        };
        if (activityKey is not null)
        {
            ReportActivity(job, activityKey, [job.TemplateName], detail: string.Empty);
        }
    }

    private string SelectActivityKey(TrackedSoftwareJob job, string installKey, string updateKey)
    {
        lock (_stateLock)
        {
            return job.Items.Count > 0 && job.Items.TrueForAll(static item => item.Kind == TemplateSoftwareOperationKind.Upgrade)
                ? updateKey
                : installKey;
        }
    }

    private void ReportActivity(TrackedSoftwareJob job, string titleKey, string[] titleArgs, string detail) =>
        _activityLog?.UpdateOperationProgress(
            job.ActivityId,
            SandvisorLocalizer.Format(titleKey, [.. titleArgs]),
            detail,
            titleKey: titleKey,
            titleArgs: titleArgs);

    private void LogJobStepFailed(TrackedSoftwareJob job, Exception exception)
    {
        if (_logger.IsEnabled(LogLevel.Warning))
        {
            _logger.LogWarning(
                exception,
                "Software job '{OperationId}' on template '{TemplateId}' failed in phase {Phase}.",
                job.OperationId,
                job.TemplateId,
                job.Phase);
        }

        lock (_stateLock)
        {
            job.AppendLog($"[Error] {TruncateField(exception.Message, 4096)}");
        }
    }

    private void SetResult(TrackedSoftwareJob job, bool isCanceled, bool isSealed, string? error)
    {
        lock (_stateLock)
        {
            bool hasInstalled = job.Items.Exists(static item => item.IsInstalled);
            bool hasFailed = error is not null
                || job.Items.Exists(static item => item.Status == TemplateSoftwareJobItemStatus.Failed);
            if (isCanceled)
            {
                job.Phase = TemplateSoftwareJobPhase.Canceled;
            }
            else if (error is not null && !hasInstalled)
            {
                job.Phase = TemplateSoftwareJobPhase.Failed;
            }
            else
            {
                job.Phase = hasFailed
                    ? TemplateSoftwareJobPhase.CompletedWithErrors
                    : TemplateSoftwareJobPhase.Completed;
                job.ReadyToOpenRdp = job.OpenRdpAfter;
            }

            job.ErrorMessage = TruncateField(error, 4096);
            job.AutoSealed = isSealed;
            job.IsRunning = false;
            job.IsCompleted = true;
            job.CompletedAtUtc = DateTimeOffset.UtcNow;
        }
    }

    private void ReportResult(TrackedSoftwareJob job)
    {
        (ActivitySeverity severity, string titleKey) = job.Phase switch
        {
            TemplateSoftwareJobPhase.Canceled => (
                ActivitySeverity.Warning,
                SelectActivityKey(job, "Activity.SoftwareInstallCanceled", "Activity.SoftwareJobCanceled")),
            TemplateSoftwareJobPhase.Failed => (
                ActivitySeverity.Error,
                SelectActivityKey(job, "Activity.SoftwareInstallFailed", "Activity.SoftwareJobFailed")),
            TemplateSoftwareJobPhase.CompletedWithErrors => (
                ActivitySeverity.Warning,
                SelectActivityKey(job, "Activity.SoftwareInstallCompletedWithErrors", "Activity.SoftwareJobCompletedWithErrors")),
            _ => (
                ActivitySeverity.Success,
                SelectActivityKey(job, "Activity.SoftwareInstallCompleted", "Activity.SoftwareJobCompleted")),
        };

        string failedApps = string.Join(
            ", ",
            job.Items.Where(static item => item.Status == TemplateSoftwareJobItemStatus.Failed).Select(static item => item.DisplayName));
        string? detailKey = null;
        string[]? detailArgs = null;
        if (job.ErrorMessage is null && failedApps.Length > 0)
        {
            detailKey = "Activity.SoftwareJobFailedAppsDetail";
            detailArgs = [failedApps];
        }
        else if (job.ErrorMessage is null && job.AutoSealed)
        {
            detailKey = "Activity.SoftwareJobAutoSealedDetail";
        }

        _activityLog?.CompleteOperation(
            job.ActivityId,
            severity,
            SandvisorLocalizer.Format(titleKey, job.TemplateName),
            detailKey is null ? job.ErrorMessage ?? string.Empty : SandvisorLocalizer.Format(detailKey, [.. detailArgs ?? []]),
            titleKey: titleKey,
            titleArgs: [job.TemplateName],
            detailKey: detailKey,
            detailArgs: detailArgs);
    }

    internal static IReadOnlyList<TemplateSoftwareEntry> SanitizeGuestInventoryEntries(
        IReadOnlyList<TemplateSoftwareEntry>? rawEntries)
    {
        const int maxHostInventoryEntries = 256;
        if (rawEntries is null || rawEntries.Count == 0)
        {
            return [];
        }

        int capacity = Math.Min(rawEntries.Count, maxHostInventoryEntries);
        var sanitized = new List<TemplateSoftwareEntry>(capacity);
        for (int i = 0; i < rawEntries.Count && sanitized.Count < maxHostInventoryEntries; i++)
        {
            TemplateSoftwareEntry? raw = rawEntries[i];
            if (raw is null || ResourceNameValidator.CleanGuestName(raw.DisplayName) is not string displayName)
            {
                continue;
            }

            string? normalizedWingetId = WingetIdValidator.TryNormalize(raw.WingetId, out string validId)
                ? validId
                : null;
            string? sanitizedIconKey = !string.IsNullOrWhiteSpace(raw.IconKey)
                ? WingetIdValidator.SanitizeIconKey(raw.IconKey)
                : null;
            if (string.IsNullOrEmpty(sanitizedIconKey))
            {
                sanitizedIconKey = null;
            }

            long? sizeBytes = raw.EstimatedSizeBytes is > 0 ? raw.EstimatedSizeBytes : null;
            GuestAppLaunchTarget? sanitizedLaunchTarget = null;
            if (raw.LaunchTarget is not null
                && GuestAppLaunchTargetValidator.TrySanitize(raw.LaunchTarget, out GuestAppLaunchTarget? validTarget, out _))
            {
                sanitizedLaunchTarget = validTarget;
            }

            sanitized.Add(new TemplateSoftwareEntry(
                DisplayName: displayName,
                WingetId: normalizedWingetId,
                Version: TruncateField(raw.Version?.Trim(), 64),
                Publisher: TruncateField(raw.Publisher?.Trim(), 128),
                Category: TruncateField(raw.Category?.Trim(), 64),
                Source: raw.Source,
                IconKey: sanitizedIconKey,
                NeedsLightBackdrop: raw.NeedsLightBackdrop,
                EstimatedSizeBytes: sizeBytes,
                InstalledAtUtc: raw.InstalledAtUtc,
                LaunchTarget: sanitizedLaunchTarget,
                IsLaunchableGuiApp: raw.IsLaunchableGuiApp));
        }

        return sanitized;
    }

    private static string? TruncateField(string? value, int maxChars)
    {
        if (string.IsNullOrEmpty(value))
        {
            return value;
        }

        return value.Length <= maxChars ? value : value[..maxChars];
    }

    private sealed class LiveTemplateSoftwareExecutionDriver : ITemplateSoftwareExecutionDriver
    {
        private readonly SandvisorConfigStore _configStore;
        private readonly SandboxRuntimeCoordinator _runtime;
        private readonly GuestControlClient _guestControl;
        private readonly GuestSessionPrimer _sessionPrimer;
        private readonly ILogger _logger;

        public LiveTemplateSoftwareExecutionDriver(
            SandvisorConfigStore configStore,
            SandboxRuntimeCoordinator runtime,
            GuestControlClient guestControl,
            GuestSessionPrimer sessionPrimer,
            ILogger logger)
        {
            _configStore = configStore;
            _runtime = runtime;
            _guestControl = guestControl;
            _sessionPrimer = sessionPrimer;
            _logger = logger;
        }

        public async Task<ActiveSandboxSession?> EnsureHeadlessMaintenanceSessionAsync(
            SoftwareTemplateRecord template,
            CallerIdentityInfo caller,
            bool temporaryAllowInternet,
            bool restartMaintenanceForNetwork,
            CancellationToken cancellationToken)
        {
            return await _runtime.EnsureTemplateMaintenanceSessionForSoftwareJobAsync(
                template.Id,
                caller,
                temporaryAllowInternet,
                restartMaintenanceForNetwork,
                cancellationToken).ConfigureAwait(false);
        }

        public async Task<ActiveSandboxSession?> BounceMaintenanceSessionAsync(
            SoftwareTemplateRecord template,
            CallerIdentityInfo caller,
            bool temporaryAllowInternet,
            CancellationToken cancellationToken)
        {
            return await _runtime.BounceTemplateMaintenanceSessionAsync(
                template.Id,
                caller,
                temporaryAllowInternet,
                cancellationToken).ConfigureAwait(false);
        }

        public async Task EnsureInteractiveSessionReadyAsync(
            SoftwareTemplateRecord template,
            ActiveSandboxSession? session,
            CallerIdentityInfo caller,
            CancellationToken cancellationToken)
        {
            if (session is null)
            {
                return;
            }

            string protectedPassword = await ResolveProtectedGuestPasswordAsync(
                template,
                session,
                cancellationToken).ConfigureAwait(false);

            await _sessionPrimer.PrimeIfNeededAsync(
                session,
                caller,
                protectedPassword,
                cancellationToken).ConfigureAwait(false);
        }

        public async Task<GuestWinGetReadyResult> EnsureWinGetReadyAsync(
            SoftwareTemplateRecord template,
            ActiveSandboxSession? session,
            IReadOnlyList<string>? stagedHostBootstrapPaths,
            CallerIdentityInfo caller,
            CancellationToken cancellationToken)
        {
            if (session is null)
            {
                return new GuestWinGetReadyResult(IsReady: false, DiagnosticMessage: "Maintenance VM session is unavailable.");
            }

            (string guestUsername, string guestPassword) = await ResolveGuestCredentialsAsync(template, session, cancellationToken)
                .ConfigureAwait(false);

            // Stage host-verified MSIX/Appx bootstrap packages into Guest C:\Windows\Temp\sv-wg\ via ReceiveFile.
            const int MaxBootstrapPackages = 8;
            List<string>? guestPackagePaths = null;
            if (stagedHostBootstrapPaths is { Count: > 0 })
            {
                guestPackagePaths = [];
                int limit = Math.Min(stagedHostBootstrapPaths.Count, MaxBootstrapPackages);
                for (int i = 0; i < limit; i++)
                {
                    string hostPath = stagedHostBootstrapPaths[i]?.Trim() ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(hostPath) || !File.Exists(hostPath))
                    {
                        continue;
                    }

                    string fileName = Path.GetFileName(hostPath);
                    if (!WingetIdValidator.IsSafeBootstrapFileName(fileName))
                    {
                        if (_logger.IsEnabled(LogLevel.Warning))
                        {
                            _logger.LogWarning("Rejected unsafe WinGet bootstrap filename '{File}'.", fileName);
                        }

                        continue;
                    }

                    if (!CatalogFeedClient.IsVerifiedMicrosoftPackage(hostPath))
                    {
                        if (_logger.IsEnabled(LogLevel.Warning))
                        {
                            _logger.LogWarning("Rejected WinGet bootstrap file '{File}' failing Microsoft Authenticode check.", fileName);
                        }

                        continue;
                    }

                    string guestDest = $@"C:\Windows\Temp\sv-wg\{fileName}";
                    try
                    {
                        await _guestControl.SendFileAsync(
                            session.RuntimeVmId,
                            hostPath,
                            guestDest,
                            grantUserAccess: true,
                            caller: caller,
                            dataRootPath: _configStore.DataRootPath,
                            cancellationToken: cancellationToken).ConfigureAwait(false);
                        guestPackagePaths.Add(guestDest);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        if (_logger.IsEnabled(LogLevel.Warning))
                        {
                            _logger.LogWarning(ex, "Failed to stage WinGet bootstrap file '{File}' into guest.", fileName);
                        }
                    }
                }
            }

            return await _guestControl.EnsureWinGetReadyAsync(
                session.RuntimeVmId,
                new GuestWinGetBootstrapRequest(guestUsername, guestPassword, guestPackagePaths),
                cancellationToken).ConfigureAwait(false);
        }

        public async Task<GuestSoftwareOpResult> RunWinGetPackageOpAsync(
            SoftwareTemplateRecord template,
            ActiveSandboxSession? session,
            TemplateSoftwareOperationRequest operation,
            string? wingetExecutablePath,
            CancellationToken cancellationToken)
        {
            if (session is null)
            {
                return new GuestSoftwareOpResult(
                    operation.WingetId,
                    operation.Kind,
                    Succeeded: false,
                    ExitCode: -1,
                    ErrorCode: IpcErrorCodes.PreconditionFailed,
                    DiagnosticTail: "Maintenance VM session is unavailable.");
            }

            (string guestUsername, string guestPassword) = await ResolveGuestCredentialsAsync(template, session, cancellationToken)
                .ConfigureAwait(false);

            return await _guestControl.RunWinGetPackageOpAsync(
                session.RuntimeVmId,
                new GuestSoftwareOpRequest(
                    WingetId: operation.WingetId,
                    Kind: operation.Kind,
                    GuestUsername: guestUsername,
                    GuestPassword: guestPassword,
                    WingetExecutablePath: wingetExecutablePath),
                cancellationToken).ConfigureAwait(false);
        }

        public async Task<GuestInstalledSoftwareScanResult?> ScanInstalledSoftwareAsync(
            SoftwareTemplateRecord template,
            ActiveSandboxSession? session,
            string? wingetExecutablePath,
            CancellationToken cancellationToken)
        {
            if (session is null)
            {
                return null;
            }

            (string guestUsername, string guestPassword) = await ResolveGuestCredentialsAsync(template, session, cancellationToken)
                .ConfigureAwait(false);

            IReadOnlyList<string> excludedPrefixes = GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(
                session.Template,
                session.BaseImage,
                session.HookStagingDirectory);

            return await _guestControl.ScanInstalledSoftwareAsync(
                session.RuntimeVmId,
                new GuestSoftwareScanRequest(
                    GuestUsername: guestUsername,
                    GuestPassword: guestPassword,
                    WingetExecutablePath: wingetExecutablePath,
                    ExcludedGuestPrefixes: excludedPrefixes),
                cancellationToken).ConfigureAwait(false);
        }

        public async Task<SoftwareTemplateRecord?> FinalizeAndSealTemplateAsync(
            SoftwareTemplateRecord template,
            CallerIdentityInfo caller,
            CancellationToken cancellationToken)
        {
            return await _runtime.StopMaintenanceAndSealTemplateAsync(
                template.Id,
                caller,
                cancellationToken).ConfigureAwait(false);
        }

        public async Task<bool> IsMaintenanceSessionReachableAsync(
            ActiveSandboxSession? session,
            CancellationToken cancellationToken)
        {
            if (session is null || !_runtime.TryGetRunningSession(session.SandboxId, out _))
            {
                return false;
            }

            GuestAgentIdentity ping = await _guestControl
                .PingIdentityAsync(session.RuntimeVmId, cancellationToken)
                .ConfigureAwait(false);
            return ping.Ready && _runtime.TryGetRunningSession(session.SandboxId, out _);
        }

        private async Task<string> ResolveProtectedGuestPasswordAsync(
            SoftwareTemplateRecord template,
            ActiveSandboxSession session,
            CancellationToken cancellationToken)
        {
            if (!string.IsNullOrWhiteSpace(session.ProtectedPasswordBase64))
            {
                return session.ProtectedPasswordBase64;
            }

            BaseImageRecord? baseImage = await _configStore
                .GetBaseImageAsync(template.BaseImageId, cancellationToken)
                .ConfigureAwait(false);
            return GuestEnvironmentLayout.ResolveProtectedPasswordBase64(template, baseImage);
        }

        private async Task<(string Username, string Password)> ResolveGuestCredentialsAsync(
            SoftwareTemplateRecord template,
            ActiveSandboxSession session,
            CancellationToken cancellationToken)
        {
            BaseImageRecord? baseImage = await _configStore
                .GetBaseImageAsync(template.BaseImageId, cancellationToken)
                .ConfigureAwait(false);
            string username = !string.IsNullOrWhiteSpace(session.GuestUsername)
                ? session.GuestUsername
                : GuestEnvironmentLayout.ResolveGuestUsername(template, baseImage);
            string protectedPassword = !string.IsNullOrWhiteSpace(session.ProtectedPasswordBase64)
                ? session.ProtectedPasswordBase64
                : GuestEnvironmentLayout.ResolveProtectedPasswordBase64(template, baseImage);
            string plainPassword = !string.IsNullOrWhiteSpace(protectedPassword)
                ? BaseImageBuilder.UnprotectPassword(protectedPassword)
                : string.Empty;
            return (username, plainPassword);
        }
    }
}
