using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class BaseImageProvisioningService : IAsyncDisposable
{
    private sealed class SynchronousProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }

    private readonly SandvisorConfigStore _configStore;
    private readonly VhdxManager _vhdxManager;
    private readonly BaseImageBuilder _baseImageBuilder;
    private readonly TemplateProvisioningService _templateProvisioningService;
    private readonly WarmStandbyPool _warmStandbyPool;
    private readonly ILogger _logger;
    private readonly CancellationToken _orchestratorToken;
    private readonly ActivityLogStore? _activityLog;
    private readonly Lock _buildStateLock = new();

    private CancellationTokenSource? _activeBuildCts;
    private Task? _activeBuildTask;
    private BuildProgressInfo? _latestBuildProgress;
    private BaseImageRecord? _lastBuiltBaseImage;
    private int _disposed;

    public BaseImageProvisioningService(
        SandvisorConfigStore configStore,
        VhdxManager vhdxManager,
        BaseImageBuilder baseImageBuilder,
        TemplateProvisioningService templateProvisioningService,
        WarmStandbyPool warmStandbyPool,
        ILogger logger,
        CancellationToken orchestratorToken,
        ActivityLogStore? activityLog = null)
    {
        ArgumentNullException.ThrowIfNull(configStore);
        ArgumentNullException.ThrowIfNull(vhdxManager);
        ArgumentNullException.ThrowIfNull(baseImageBuilder);
        ArgumentNullException.ThrowIfNull(templateProvisioningService);
        ArgumentNullException.ThrowIfNull(warmStandbyPool);
        ArgumentNullException.ThrowIfNull(logger);

        _configStore = configStore;
        _vhdxManager = vhdxManager;
        _baseImageBuilder = baseImageBuilder;
        _templateProvisioningService = templateProvisioningService;
        _warmStandbyPool = warmStandbyPool;
        _logger = logger;
        _orchestratorToken = orchestratorToken;
        _activityLog = activityLog;
    }

    public BuildProgressInfo? GetLatestProgress()
    {
        lock (_buildStateLock)
        {
            return _latestBuildProgress;
        }
    }

    public async Task<IpcResponse> HandleInspectIsoAsync(
        string requestId,
        string? isoPath,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(caller);

        if (string.IsNullOrWhiteSpace(isoPath))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        lock (_buildStateLock)
        {
            if (_activeBuildTask is { IsCompleted: false })
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.IsoBuildAlreadyRunning"),
                    BuildProgress: _latestBuildProgress);
            }
        }

        SafeFileHandle isoHandle;
        string finalIsoPath;
        try
        {
            (isoHandle, finalIsoPath) = PipeSecurityHelper.OpenPathHandleLockedForReadAsCaller(
                caller,
                isoPath,
                isDirectory: false);
        }
        catch (FileNotFoundException)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.IsoNotFound", isoPath));
        }
        catch (DirectoryNotFoundException)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.IsoNotFound", isoPath));
        }
        catch (Exception ex) when (ex is ArgumentException or UnauthorizedAccessException)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        using (isoHandle)
        {
            IReadOnlyList<IsoEditionInfo> editions = await _baseImageBuilder
                .InspectIsoEditionsAsync(finalIsoPath, cancellationToken)
                .ConfigureAwait(false);

            LogIsoInspected(_logger, finalIsoPath, editions.Count);
            return new IpcResponse(requestId, Success: true, IsoEditions: editions);
        }
    }

    public Task<IpcResponse> HandleBuildBaseImageAsync(
        string requestId,
        BuildBaseImageRequest? buildRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();

        if (buildRequest is null)
        {
            return Task.FromResult(new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload")));
        }

        if (string.IsNullOrWhiteSpace(buildRequest.IsoPath))
        {
            return Task.FromResult(new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.IsoNotFound", string.Empty)));
        }

        if (string.IsNullOrWhiteSpace(buildRequest.Name))
        {
            return Task.FromResult(new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload")));
        }

        if (buildRequest.ImageIndex < 1)
        {
            return Task.FromResult(new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload")));
        }

        SafeFileHandle isoHandle;
        string finalIsoPath;
        try
        {
            (isoHandle, finalIsoPath) = PipeSecurityHelper.OpenPathHandleLockedForReadAsCaller(
                caller,
                buildRequest.IsoPath,
                isDirectory: false);
        }
        catch (FileNotFoundException)
        {
            return Task.FromResult(new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.IsoNotFound", buildRequest.IsoPath)));
        }
        catch (DirectoryNotFoundException)
        {
            return Task.FromResult(new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.IsoNotFound", buildRequest.IsoPath)));
        }
        catch (Exception ex) when (ex is ArgumentException or UnauthorizedAccessException)
        {
            return Task.FromResult(new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.AccessDenied));
        }

        bool handoffToBackground = false;
        try
        {
            string? resolvedGuestAgentPath = null;
            string? resolvedWinFspPath = null;
            if (buildRequest.CreateDefaultTemplate)
            {
                if (!_templateProvisioningService.HasCustomProvisioningHook)
                {
                    resolvedGuestAgentPath = TemplateProvisioningService.ResolveGuestAgentPath(requestedPath: null);
                    if (string.IsNullOrWhiteSpace(resolvedGuestAgentPath) || !File.Exists(resolvedGuestAgentPath))
                    {
                        return Task.FromResult(new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: "Sandvisor.GuestAgent.exe was not found. Deploy Sandvisor.GuestAgent.exe alongside Sandvisor.Service.exe."));
                    }
                }

                resolvedWinFspPath = _templateProvisioningService.ResolveExistingWinFspPath(requestedPath: null);
            }

            BuildBaseImageRequest effectiveRequest = buildRequest with { IsoPath = finalIsoPath };

            string operationId = Guid.NewGuid().ToString("N");
            var initialProgress = new BuildProgressInfo(
                OperationId: operationId,
                Stage: SandvisorLocalizer.Get("BuildStep.Preparing"),
                PercentComplete: 0,
                IsCompleted: false,
                ErrorMessage: null,
                StageKey: "BuildStep.Preparing",
                StageArgs: null,
                CompletedSteps: []);

            lock (_buildStateLock)
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

                if (_activeBuildTask is not null && !_activeBuildTask.IsCompleted)
                {
                    return Task.FromResult(new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Get("ServiceErr.IsoBuildAlreadyRunning"),
                        BuildProgress: _latestBuildProgress));
                }

                if (effectiveRequest.CreateDefaultTemplate
                    && !_templateProvisioningService.TryReserveInlineProvisioning(operationId))
                {
                    return Task.FromResult(new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Get("ServiceErr.TemplateBuildAlreadyRunning"),
                        TemplateBuildProgress: _templateProvisioningService.GetLatestProgress()));
                }

                _activeBuildCts?.Dispose();
                _activeBuildCts = CancellationTokenSource.CreateLinkedTokenSource(_orchestratorToken);
                _latestBuildProgress = initialProgress;
                _lastBuiltBaseImage = null;

                CancellationToken buildToken = _activeBuildCts.Token;
                _activeBuildTask = Task.Run(
                    () => RunBuildBaseImageBackgroundAsync(
                        operationId,
                        effectiveRequest,
                        isoHandle,
                        resolvedGuestAgentPath,
                        resolvedWinFspPath,
                        buildToken),
                    CancellationToken.None);
                handoffToBackground = true;
            }

            return Task.FromResult(new IpcResponse(
                RequestId: requestId,
                Success: true,
                BuildProgress: initialProgress));
        }
        finally
        {
            if (!handoffToBackground)
            {
                isoHandle.Dispose();
            }
        }
    }

    public async Task<IpcResponse> HandleGetBuildProgressAsync(
        string requestId,
        CancellationToken cancellationToken)
    {
        BuildProgressInfo? progress;
        BaseImageRecord? builtImage;
        lock (_buildStateLock)
        {
            progress = _latestBuildProgress;
            builtImage = _lastBuiltBaseImage;
        }

        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            State: state,
            BaseImage: builtImage,
            BuildProgress: progress);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        CancellationTokenSource? buildCts;
        Task? buildTask;
        lock (_buildStateLock)
        {
            buildCts = _activeBuildCts;
            buildTask = _activeBuildTask;
            _activeBuildCts = null;
            _activeBuildTask = null;
        }

        if (buildCts is not null)
        {
            await buildCts.CancelAsync().ConfigureAwait(false);
        }

        if (buildTask is not null)
        {
            try
            {
                await buildTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected during service shutdown.
            }
        }

        buildCts?.Dispose();
    }

    internal static string ResolveCleanTemplateName(
        IReadOnlyList<SoftwareTemplateRecord> existingTemplates,
        string baseImageName)
    {
        string defaultName = SandvisorLocalizer.Get("Home.EnvCleanSystem");
        if (string.IsNullOrWhiteSpace(defaultName))
        {
            defaultName = "Default Template";
        }

        for (int i = 0; i < existingTemplates.Count; i++)
        {
            if (string.Equals(existingTemplates[i].Name, defaultName, StringComparison.OrdinalIgnoreCase))
            {
                return $"{defaultName} ({baseImageName})";
            }
        }

        return defaultName;
    }

    private async Task RunBuildBaseImageBackgroundAsync(
        string operationId,
        BuildBaseImageRequest buildRequest,
        SafeFileHandle lockedIsoHandle,
        string? resolvedGuestAgentPath,
        string? resolvedWinFspPath,
        CancellationToken cancellationToken)
    {
        using SafeFileHandle isoHandle = lockedIsoHandle;
        string shortId = operationId[..12];
        string outputVhdxPath = Path.Combine(_configStore.BaseImagesDirectory, $"base-{shortId}.vhdx");
        string workDir = Path.Combine(_configStore.CacheDirectory, $"build-{shortId}");
        bool buildPersisted = false;
        List<BuildStepProgress> completedSteps = [];
        var stepsLock = new Lock();

        long buildActivityId = _activityLog?.StartOperation(
            ActivityCategory.Image,
            SandvisorLocalizer.Format("Activity.BuildStarting", buildRequest.Name),
            Path.GetFileName(buildRequest.IsoPath),
            titleKey: "Activity.BuildStarting",
            titleArgs: [buildRequest.Name],
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"operationId={operationId}\nimageIndex={buildRequest.ImageIndex}\niso={buildRequest.IsoPath}\noutputVhdx={outputVhdxPath}\ncreateDefaultTemplate={buildRequest.CreateDefaultTemplate}")) ?? 0;

        void AddCompletedStep(string stepKey, IReadOnlyList<string>? stepArgs = null)
        {
            string label = SandvisorLocalizer.FormatOrFallback(stepKey, stepArgs, stepKey);
            lock (stepsLock)
            {
                for (int i = 0; i < completedSteps.Count; i++)
                {
                    if (string.Equals(completedSteps[i].StepKey, stepKey, StringComparison.Ordinal))
                    {
                        return;
                    }
                }

                completedSteps.Add(new BuildStepProgress(stepKey, label, stepArgs));
            }
        }

        void ReportProgress(
            string stageKey,
            int percent,
            IReadOnlyList<string>? stageArgs = null,
            bool isCompleted = false,
            string? error = null,
            IReadOnlyList<BuildStepProgress>? completedStepsOverride = null)
        {
            string stage = SandvisorLocalizer.FormatOrFallback(stageKey, stageArgs, stageKey);
            IReadOnlyList<BuildStepProgress> snapshot;
            if (completedStepsOverride is not null)
            {
                snapshot = [.. completedStepsOverride];
            }
            else
            {
                lock (stepsLock)
                {
                    snapshot = [.. completedSteps];
                }
            }

            lock (_buildStateLock)
            {
                if (_latestBuildProgress is { IsCompleted: true } existing
                    && string.Equals(existing.OperationId, operationId, StringComparison.Ordinal))
                {
                    return;
                }

                _latestBuildProgress = new BuildProgressInfo(
                    OperationId: operationId,
                    Stage: stage,
                    PercentComplete: percent,
                    IsCompleted: isCompleted,
                    ErrorMessage: error,
                    StageKey: stageKey,
                    StageArgs: stageArgs,
                    CompletedSteps: snapshot);
            }

            if (isCompleted)
            {
                bool succeeded = string.IsNullOrWhiteSpace(error);
                string titleKey = succeeded ? "Activity.BuildReady" : "Activity.BuildFailed";
                string completedTrace = succeeded
                    ? string.Create(
                        CultureInfo.InvariantCulture,
                        $"operationId={operationId}\nimageIndex={buildRequest.ImageIndex}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(outputVhdxPath)}\nvhdx={outputVhdxPath}")
                    : string.Create(
                        CultureInfo.InvariantCulture,
                        $"operationId={operationId}\nimageIndex={buildRequest.ImageIndex}\niso={buildRequest.IsoPath}\nerror={error}");
                _activityLog?.CompleteOperation(
                    buildActivityId,
                    succeeded ? ActivitySeverity.Success : ActivitySeverity.Error,
                    SandvisorLocalizer.Format(titleKey, buildRequest.Name),
                    succeeded ? stage : error,
                    titleKey: titleKey,
                    titleArgs: [buildRequest.Name],
                    detailKey: succeeded ? stageKey : null,
                    detailArgs: succeeded ? stageArgs : null,
                    diagnosticTrace: completedTrace);
            }
            else
            {
                string pctText = percent.ToString(CultureInfo.InvariantCulture);
                _activityLog?.UpdateOperationProgress(
                    buildActivityId,
                    SandvisorLocalizer.Format("Activity.BuildProgress", buildRequest.Name, pctText),
                    stage,
                    titleKey: "Activity.BuildProgress",
                    titleArgs: [buildRequest.Name, pctText],
                    detailKey: stageKey,
                    detailArgs: stageArgs);
            }
        }

        // Pure BaseImage import maps BaseImageBuilder 0..100% into 5..94%.
        // Onboarding (CreateDefaultTemplate == true) maps BaseImageBuilder 0..100% into 5..62%
        // so 65..98% seamlessly tracks inline Default Template staging and first-boot specialization.
        int maxBaseBuilderPercent = buildRequest.CreateDefaultTemplate ? 62 : 94;
        double baseBuilderScale = (maxBaseBuilderPercent - 5) / 100.0;

        var builderProgress = new SynchronousProgress<BuildProgressInfo>(report =>
        {
            if (!string.IsNullOrWhiteSpace(report.ErrorMessage))
            {
                return;
            }

            if (report.CompletedSteps is { Count: > 0 })
            {
                lock (stepsLock)
                {
                    completedSteps = [.. report.CompletedSteps];
                }
            }

            int mappedPercent = 5 + (int)Math.Round(
                Math.Clamp(report.PercentComplete, 0, 100) * baseBuilderScale,
                MidpointRounding.AwayFromZero);
            ReportProgress(
                report.StageKey ?? "BuildStep.Preparing",
                Math.Clamp(mappedPercent, 5, maxBaseBuilderPercent),
                stageArgs: report.StageArgs,
                isCompleted: false);
        });

        try
        {
            _configStore.EnsureDirectoryStructure();

            BaseImageRecord baseImage = await _baseImageBuilder.BuildBaseImageAsync(
                buildRequest,
                outputVhdxPath,
                workDir,
                builderProgress,
                cancellationToken).ConfigureAwait(false);

            if (File.Exists(baseImage.VhdxPath))
            {
                baseImage = baseImage with { FileSizeBytes = new FileInfo(baseImage.VhdxPath).Length };
            }

            int sealBasePercent = buildRequest.CreateDefaultTemplate ? 64 : 96;
            ReportProgress("BuildStep.SealBaseImage", sealBasePercent);
            _vhdxManager.SetReadOnlyLock(baseImage.VhdxPath, readOnly: true);
            HostEnvironmentService.TryGrantVmGroupAccess(baseImage.VhdxPath, _logger);

            await _configStore.UpsertBaseImageAsync(baseImage, cancellationToken).ConfigureAwait(false);
            buildPersisted = true;

            lock (_buildStateLock)
            {
                _lastBuiltBaseImage = baseImage;
            }

            AddCompletedStep("BuildStep.SealBaseImageDone");

            if (buildRequest.CreateDefaultTemplate)
            {
                SoftwareTemplateRecord defaultTemplate = await _templateProvisioningService
                    .ProvisionTemplateInlineAsync(
                        baseImage,
                        resolvedGuestAgentPath,
                        resolvedWinFspPath,
                        (stageKey, templatePercent, stageArgs, isDone) =>
                        {
                            if (isDone)
                            {
                                AddCompletedStep(stageKey, stageArgs);
                            }

                            int mappedPercent = 65 + (int)Math.Round(
                                Math.Clamp(templatePercent, 0, 100) * 0.33,
                                MidpointRounding.AwayFromZero);
                            ReportProgress(
                                stageKey,
                                Math.Clamp(mappedPercent, 65, 98),
                                stageArgs: stageArgs,
                                isCompleted: false);
                        },
                        cancellationToken,
                        reservationId: operationId)
                    .ConfigureAwait(false);

                SandvisorStateDocument currentState = await _configStore
                    .GetStateAsync(cancellationToken)
                    .ConfigureAwait(false);

                if (!currentState.Settings.OnboardingCompleted)
                {
                    await _configStore
                        .UpdateSettingsAsync(
                            currentState.Settings with { OnboardingCompleted = true },
                            cancellationToken)
                        .ConfigureAwait(false);
                }

                if (HostEnvironmentService.IsRunningElevated())
                {
                    await _warmStandbyPool.ReconcileAsync(cancellationToken).ConfigureAwait(false);
                }

                AddCompletedStep("BuildStep.SealAndTemplateDone");
                ReportProgress("BuildStep.Ready", 100, isCompleted: true);
                LogBaseImageBuilt(_logger, baseImage.Id, defaultTemplate.Id);
            }
            else
            {
                ReportProgress("BuildStep.BaseImageReady", 100, isCompleted: true);
                LogBaseImageSealed(_logger, baseImage.Id);
            }
        }
        catch (OperationCanceledException)
        {
            LogBaseImageBuildCanceled(_logger, operationId, buildRequest.Name);
            if (!buildPersisted)
            {
                HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, outputVhdxPath, _logger);
            }

            string canceledText = SandvisorLocalizer.Get("BuildStep.Canceled");
            ReportProgress("BuildStep.Canceled", 100, isCompleted: true, error: canceledText);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (!buildPersisted)
            {
                HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, outputVhdxPath, _logger);
            }

            LogBaseImageBuildFailed(_logger, operationId, ex);
            ReportProgress("BuildStep.Failed", 100, isCompleted: true, error: ex.Message);
        }
        finally
        {
            if (buildRequest.CreateDefaultTemplate)
            {
                _templateProvisioningService.ReleaseInlineProvisioningReservation(operationId);
            }

            HostEnvironmentService.TryDeleteDirectoryBestEffort(workDir, _logger);
        }
    }

    [LoggerMessage(
        EventId = 2006,
        Level = LogLevel.Information,
        Message = "Base image {BaseImageId} built and sealed; default template {TemplateId} provisioned.")]
    private static partial void LogBaseImageBuilt(ILogger logger, string baseImageId, string templateId);

    [LoggerMessage(
        EventId = 2007,
        Level = LogLevel.Error,
        Message = "Base image build operation {OperationId} failed.")]
    private static partial void LogBaseImageBuildFailed(ILogger logger, string operationId, Exception exception);

    [LoggerMessage(
        EventId = 2023,
        Level = LogLevel.Information,
        Message = "Pure base image {BaseImageId} built and sealed.")]
    private static partial void LogBaseImageSealed(ILogger logger, string baseImageId);

    [LoggerMessage(
        EventId = 2024,
        Level = LogLevel.Debug,
        Message = "Inspected Windows ISO '{IsoPath}': discovered {EditionCount} edition(s).")]
    private static partial void LogIsoInspected(ILogger logger, string isoPath, int editionCount);

    [LoggerMessage(
        EventId = 2025,
        Level = LogLevel.Warning,
        Message = "Base image build operation {OperationId} ('{ImageName}') was canceled.")]
    private static partial void LogBaseImageBuildCanceled(ILogger logger, string operationId, string imageName);
}
