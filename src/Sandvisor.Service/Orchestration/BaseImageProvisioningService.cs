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
    private readonly ILogger _logger;
    private readonly CancellationToken _orchestratorToken;
    private readonly ActivityLogStore? _activityLog;
    private readonly Lock _buildStateLock = new();

    private CancellationTokenSource? _activeBuildCts;
    private Task? _activeBuildTask;
    private string? _activeOperationId;
    private BuildProgressInfo? _latestBuildProgress;
    private BaseImageRecord? _lastBuiltBaseImage;
    private int _disposed;

    public BaseImageProvisioningService(
        SandvisorConfigStore configStore,
        VhdxManager vhdxManager,
        BaseImageBuilder baseImageBuilder,
        ILogger logger,
        CancellationToken orchestratorToken,
        ActivityLogStore? activityLog = null)
    {
        ArgumentNullException.ThrowIfNull(configStore);
        ArgumentNullException.ThrowIfNull(vhdxManager);
        ArgumentNullException.ThrowIfNull(baseImageBuilder);
        ArgumentNullException.ThrowIfNull(logger);

        _configStore = configStore;
        _vhdxManager = vhdxManager;
        _baseImageBuilder = baseImageBuilder;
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

    private bool HasActiveBuildUnlocked()
    {
        return _activeOperationId is not null
            || (_activeBuildTask is not null && !_activeBuildTask.IsCompleted);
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
            if (HasActiveBuildUnlocked())
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.IsoBuildAlreadyRunning"),
                    BuildProgress: _latestBuildProgress,
                    ErrorCode: IpcErrorCodes.Conflict);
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
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.IsoNotFound", isoPath),
                ErrorCode: IpcErrorCodes.NotFound);
        }
        catch (DirectoryNotFoundException)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.IsoNotFound", isoPath),
                ErrorCode: IpcErrorCodes.NotFound);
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
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.IsoNotFound", buildRequest.IsoPath),
                ErrorCode: IpcErrorCodes.NotFound));
        }
        catch (DirectoryNotFoundException)
        {
            return Task.FromResult(new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.IsoNotFound", buildRequest.IsoPath),
                ErrorCode: IpcErrorCodes.NotFound));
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

                if (HasActiveBuildUnlocked())
                {
                    return Task.FromResult(new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Get("ServiceErr.IsoBuildAlreadyRunning"),
                        BuildProgress: _latestBuildProgress,
                        ErrorCode: IpcErrorCodes.Conflict));
                }

                _activeBuildCts?.Dispose();
                _activeBuildCts = CancellationTokenSource.CreateLinkedTokenSource(_orchestratorToken);
                _activeOperationId = operationId;
                _latestBuildProgress = initialProgress;
                _lastBuiltBaseImage = null;

                CancellationToken buildToken = _activeBuildCts.Token;
                _activeBuildTask = Task.Run(
                    () => RunBuildBaseImageBackgroundAsync(
                        operationId,
                        effectiveRequest,
                        isoHandle,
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
            _activeOperationId = null;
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

    private async Task RunBuildBaseImageBackgroundAsync(
        string operationId,
        BuildBaseImageRequest buildRequest,
        SafeFileHandle lockedIsoHandle,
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
                $"operationId={operationId}\nimageIndex={buildRequest.ImageIndex}\niso={buildRequest.IsoPath}\noutputVhdx={outputVhdxPath}")) ?? 0;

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
            IReadOnlyList<string>? stageArgs = null)
        {
            string stage = SandvisorLocalizer.FormatOrFallback(stageKey, stageArgs, stageKey);
            IReadOnlyList<BuildStepProgress> snapshot;
            lock (stepsLock)
            {
                snapshot = [.. completedSteps];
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
                    IsCompleted: false,
                    ErrorMessage: null,
                    StageKey: stageKey,
                    StageArgs: stageArgs,
                    CompletedSteps: snapshot);
            }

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

        // Pure BaseImage import maps BaseImageBuilder 0..100% into 5..94%, leaving 96..100% for sealing.
        const int MaxBaseBuilderPercent = 94;
        const double BaseBuilderScale = (MaxBaseBuilderPercent - 5) / 100.0;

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
                Math.Clamp(report.PercentComplete, 0, 100) * BaseBuilderScale,
                MidpointRounding.AwayFromZero);
            ReportProgress(
                report.StageKey ?? "BuildStep.Preparing",
                Math.Clamp(mappedPercent, 5, MaxBaseBuilderPercent),
                stageArgs: report.StageArgs);
        });

        string? terminalStageKey = null;
        string? terminalError = null;
        BaseImageRecord? builtBaseImage = null;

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

            ReportProgress("BuildStep.SealBaseImage", 96);
            _vhdxManager.SetReadOnlyLock(baseImage.VhdxPath, readOnly: true);
            HostEnvironmentService.TryGrantVmGroupAccess(baseImage.VhdxPath, _logger);

            await _configStore.UpsertBaseImageAsync(baseImage, cancellationToken).ConfigureAwait(false);
            buildPersisted = true;

            AddCompletedStep("BuildStep.SealBaseImageDone");
            LogBaseImageSealed(_logger, baseImage.Id);
            builtBaseImage = baseImage;
            terminalStageKey = "BuildStep.BaseImageReady";
        }
        catch (OperationCanceledException)
        {
            LogBaseImageBuildCanceled(_logger, operationId, buildRequest.Name);
            if (!buildPersisted)
            {
                HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, outputVhdxPath, _logger);
            }

            terminalStageKey = "BuildStep.Canceled";
            terminalError = SandvisorLocalizer.Get("BuildStep.Canceled");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (!buildPersisted)
            {
                HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, outputVhdxPath, _logger);
            }

            LogBaseImageBuildFailed(_logger, operationId, ex);
            terminalStageKey = "BuildStep.Failed";
            terminalError = ex.Message;
        }
        finally
        {
            BuildProgressInfo? terminalProgress = null;
            CancellationTokenSource? ctsToDispose = null;
            try
            {
                isoHandle.Dispose();
                HostEnvironmentService.TryDeleteDirectoryBestEffort(workDir, _logger);

                if (terminalStageKey is not null)
                {
                    string terminalStage = SandvisorLocalizer.FormatOrFallback(terminalStageKey, null, terminalStageKey);
                    IReadOnlyList<BuildStepProgress> finalSteps;
                    lock (stepsLock)
                    {
                        finalSteps = [.. completedSteps];
                    }

                    terminalProgress = new BuildProgressInfo(
                        OperationId: operationId,
                        Stage: terminalStage,
                        PercentComplete: 100,
                        IsCompleted: true,
                        ErrorMessage: terminalError,
                        StageKey: terminalStageKey,
                        StageArgs: null,
                        CompletedSteps: finalSteps);

                    bool succeeded = string.IsNullOrWhiteSpace(terminalError);
                    string titleKey = succeeded ? "Activity.BuildReady" : "Activity.BuildFailed";
                    string completedTrace = succeeded
                        ? string.Create(
                            CultureInfo.InvariantCulture,
                            $"operationId={operationId}\nimageIndex={buildRequest.ImageIndex}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(outputVhdxPath)}\nvhdx={outputVhdxPath}")
                        : string.Create(
                            CultureInfo.InvariantCulture,
                            $"operationId={operationId}\nimageIndex={buildRequest.ImageIndex}\niso={buildRequest.IsoPath}\nerror={terminalError}");
                    _activityLog?.CompleteOperation(
                        buildActivityId,
                        succeeded ? ActivitySeverity.Success : ActivitySeverity.Error,
                        SandvisorLocalizer.Format(titleKey, buildRequest.Name),
                        succeeded ? terminalStage : terminalError,
                        titleKey: titleKey,
                        titleArgs: [buildRequest.Name],
                        detailKey: succeeded ? terminalStageKey : null,
                        detailArgs: null,
                        diagnosticTrace: completedTrace);
                }
            }
            finally
            {
                // Atomically publish terminal completion and release active-build ownership
                // so a caller polling GetBuildProgress can immediately inspect or start another build.
                lock (_buildStateLock)
                {
                    if (terminalProgress is not null)
                    {
                        if (builtBaseImage is not null)
                        {
                            _lastBuiltBaseImage = builtBaseImage;
                        }

                        if (!(_latestBuildProgress is { IsCompleted: true } existing
                            && string.Equals(existing.OperationId, operationId, StringComparison.Ordinal)))
                        {
                            _latestBuildProgress = terminalProgress;
                        }
                    }

                    if (string.Equals(_activeOperationId, operationId, StringComparison.Ordinal))
                    {
                        _activeOperationId = null;
                        _activeBuildTask = null;
                        ctsToDispose = _activeBuildCts;
                        _activeBuildCts = null;
                    }
                }

                ctsToDispose?.Dispose();
            }
        }
    }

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
