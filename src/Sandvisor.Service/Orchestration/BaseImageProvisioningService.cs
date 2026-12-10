using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class BaseImageProvisioningService : IAsyncDisposable
{
    private sealed class SynchronousProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }

    private delegate void ProgressReporter(
        string stageKey,
        int percent,
        IReadOnlyList<string>? stageArgs = null,
        bool isCompleted = false,
        string? error = null,
        IReadOnlyList<BuildStepProgress>? completedStepsOverride = null);
    private const int ProvisioningMemoryLimitMb = 4096;
    private const int ProvisioningMaxProcessors = 4;

    private static readonly TimeSpan s_specializationTimeout = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan s_guestShutdownCommandTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_provisioningVmShutdownTimeout = TimeSpan.FromSeconds(30);
    private static readonly HttpClient s_httpClient = CreateHttpClient();

    private readonly SandvisorConfigStore _configStore;
    private readonly VhdxManager _vhdxManager;
    private readonly BaseImageBuilder _baseImageBuilder;
    private readonly HcsComputeManager _hcsComputeManager;
    private readonly WarmStandbyPool _warmStandbyPool;
    private readonly GuestControlClient _guestControlClient;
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
        HcsComputeManager hcsComputeManager,
        WarmStandbyPool warmStandbyPool,
        GuestControlClient guestControlClient,
        ILogger logger,
        CancellationToken orchestratorToken,
        ActivityLogStore? activityLog = null)
    {
        _configStore = configStore;
        _vhdxManager = vhdxManager;
        _baseImageBuilder = baseImageBuilder;
        _hcsComputeManager = hcsComputeManager;
        _warmStandbyPool = warmStandbyPool;
        _guestControlClient = guestControlClient;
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
        CancellationToken cancellationToken)
    {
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

        IReadOnlyList<IsoEditionInfo> editions = await _baseImageBuilder
            .InspectIsoEditionsAsync(isoPath, cancellationToken)
            .ConfigureAwait(false);

        LogIsoInspected(_logger, isoPath, editions.Count);
        return new IpcResponse(requestId, Success: true, IsoEditions: editions);
    }

    public Task<IpcResponse> HandleBuildBaseImageAsync(
        string requestId,
        BuildBaseImageRequest? buildRequest,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (buildRequest is null)
        {
            return Task.FromResult(new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload")));
        }

        if (string.IsNullOrWhiteSpace(buildRequest.IsoPath) || !File.Exists(buildRequest.IsoPath))
        {
            return Task.FromResult(new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.IsoNotFound", buildRequest.IsoPath ?? string.Empty)));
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

        string? resolvedGuestAgentPath = ResolveGuestAgentPath(buildRequest.GuestAgentBinaryPath);
        if (string.IsNullOrWhiteSpace(resolvedGuestAgentPath) || !File.Exists(resolvedGuestAgentPath))
        {
            return Task.FromResult(new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: "Sandvisor.GuestAgent.exe was not found. Deploy Sandvisor.GuestAgent.exe alongside Sandvisor.Service.exe or provide GuestAgentBinaryPath."));
        }

        if (!string.IsNullOrWhiteSpace(buildRequest.WinFspMsiPath)
            && !File.Exists(buildRequest.WinFspMsiPath))
        {
            return Task.FromResult(new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TargetNotFound", buildRequest.WinFspMsiPath)));
        }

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

        BuildBaseImageRequest effectiveRequest = buildRequest with
        {
            GuestAgentBinaryPath = resolvedGuestAgentPath,
            WinFspMsiPath = ResolveExistingWinFspPath(buildRequest.WinFspMsiPath),
        };

        lock (_buildStateLock)
        {
            if (_activeBuildTask is not null && !_activeBuildTask.IsCompleted)
            {
                return Task.FromResult(new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.IsoBuildAlreadyRunning"),
                    BuildProgress: _latestBuildProgress));
            }

            _activeBuildCts?.Dispose();
            _activeBuildCts = CancellationTokenSource.CreateLinkedTokenSource(_orchestratorToken);
            _latestBuildProgress = initialProgress;
            _lastBuiltBaseImage = null;

            CancellationToken buildToken = _activeBuildCts.Token;
            _activeBuildTask = Task.Run(
                () => RunBuildBaseImageBackgroundAsync(operationId, effectiveRequest, buildToken),
                CancellationToken.None);
        }

        return Task.FromResult(new IpcResponse(
            RequestId: requestId,
            Success: true,
            BuildProgress: initialProgress));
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
        CancellationToken cancellationToken)
    {
        string shortId = operationId[..12];
        string outputVhdxPath = Path.Combine(_configStore.BaseImagesDirectory, $"base-{shortId}.vhdx");
        string workDir = Path.Combine(_configStore.CacheDirectory, $"build-{shortId}");
        bool buildPersisted = false;
        List<BuildStepProgress> completedSteps = [];

        long buildActivityId = _activityLog?.StartOperation(
            ActivityCategory.Image,
            SandvisorLocalizer.Format("Activity.BuildStarting", buildRequest.Name),
            Path.GetFileName(buildRequest.IsoPath),
            titleKey: "Activity.BuildStarting",
            titleArgs: [buildRequest.Name],
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"operationId={operationId}\nimageIndex={buildRequest.ImageIndex}\niso={buildRequest.IsoPath}\noutputVhdx={outputVhdxPath}")) ?? 0;

        void ReportProgress(
            string stageKey,
            int percent,
            IReadOnlyList<string>? stageArgs = null,
            bool isCompleted = false,
            string? error = null,
            IReadOnlyList<BuildStepProgress>? completedStepsOverride = null)
        {
            string stage = SandvisorLocalizer.FormatOrFallback(stageKey, stageArgs, stageKey);
            IReadOnlyList<BuildStepProgress> snapshot = completedStepsOverride is not null
                ? [.. completedStepsOverride]
                : [.. completedSteps];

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

        var builderProgress = new SynchronousProgress<BuildProgressInfo>(report =>
        {
            if (!string.IsNullOrWhiteSpace(report.ErrorMessage))
            {
                return;
            }

            if (report.CompletedSteps is { Count: > 0 })
            {
                completedSteps = [.. report.CompletedSteps];
            }

            // Map BaseImageBuilder 0..100% into 5..84% so 85..95% tracks first-boot specialization.
            int mappedPercent = 5 + (int)Math.Round(Math.Clamp(report.PercentComplete, 0, 100) * 0.79, MidpointRounding.AwayFromZero);
            ReportProgress(
                report.StageKey ?? "BuildStep.Preparing",
                Math.Clamp(mappedPercent, 5, 84),
                stageArgs: report.StageArgs,
                isCompleted: false,
                completedStepsOverride: completedSteps);
        });

        try
        {
            _configStore.EnsureDirectoryStructure();

            string winFspPath = await EnsureWinFspInstallerAsync(
                buildRequest.WinFspMsiPath,
                ReportProgress,
                cancellationToken).ConfigureAwait(false);

            BuildBaseImageRequest finalBuildRequest = buildRequest with { WinFspMsiPath = winFspPath };

            BaseImageRecord baseImage = await _baseImageBuilder.BuildBaseImageAsync(
                finalBuildRequest,
                outputVhdxPath,
                workDir,
                builderProgress,
                cancellationToken).ConfigureAwait(false);

            // P0-2: Run a one-time first-boot unattended specialization pass inside an AirGapped HCS VM
            // so Windows Setup + Provision-Guest.cmd + WinFsp complete ONCE inside the base VHDX.
            await RunFirstBootSpecializationPassAsync(
                baseImage,
                workDir,
                ReportProgress,
                cancellationToken).ConfigureAwait(false);

            completedSteps.Add(new BuildStepProgress(
                StepKey: "BuildStep.SpecializeDone",
                Label: SandvisorLocalizer.Get("BuildStep.SpecializeDone")));

            if (File.Exists(baseImage.VhdxPath))
            {
                baseImage = baseImage with { FileSizeBytes = new FileInfo(baseImage.VhdxPath).Length };
            }

            string sealStepKey = buildRequest.CreateDefaultTemplate
                ? "BuildStep.SealAndTemplate"
                : "BuildStep.SealBaseImage";
            ReportProgress(sealStepKey, 96);
            _vhdxManager.SetReadOnlyLock(baseImage.VhdxPath, readOnly: true);
            HostEnvironmentService.TryGrantVmGroupAccess(baseImage.VhdxPath);

            await _configStore.UpsertBaseImageAsync(baseImage, cancellationToken).ConfigureAwait(false);
            buildPersisted = true;

            if (buildRequest.CreateDefaultTemplate)
            {
                SoftwareTemplateRecord defaultTemplate = await CreateDefaultCleanTemplateAsync(
                    baseImage,
                    cancellationToken).ConfigureAwait(false);

                SandvisorStateDocument currentState = await _configStore
                    .GetStateAsync(cancellationToken)
                    .ConfigureAwait(false);

                SandvisorGlobalSettings updatedSettings = currentState.Settings;
                bool settingsChanged = false;
                SoftwareTemplateRecord? existingDefaultTemplate = null;
                if (!string.IsNullOrWhiteSpace(updatedSettings.DefaultTemplateId))
                {
                    for (int i = 0; i < currentState.Templates.Count; i++)
                    {
                        if (string.Equals(
                            currentState.Templates[i].Id,
                            updatedSettings.DefaultTemplateId,
                            StringComparison.OrdinalIgnoreCase))
                        {
                            existingDefaultTemplate = currentState.Templates[i];
                            break;
                        }
                    }
                }

                if (existingDefaultTemplate is null
                    || GuestEnvironmentCompatibility.IsTemplateOutdated(currentState, existingDefaultTemplate))
                {
                    updatedSettings = updatedSettings with { DefaultTemplateId = defaultTemplate.Id };
                    settingsChanged = true;
                }

                if (!updatedSettings.OnboardingCompleted)
                {
                    updatedSettings = updatedSettings with { OnboardingCompleted = true };
                    settingsChanged = true;
                }

                if (settingsChanged)
                {
                    await _configStore.UpdateSettingsAsync(updatedSettings, cancellationToken).ConfigureAwait(false);
                }

                if (HostEnvironmentService.IsRunningElevated())
                {
                    await _warmStandbyPool.ReconcileAsync(cancellationToken).ConfigureAwait(false);
                }

                completedSteps.Add(new BuildStepProgress(
                    StepKey: "BuildStep.SealAndTemplateDone",
                    Label: SandvisorLocalizer.Get("BuildStep.SealAndTemplateDone")));

                lock (_buildStateLock)
                {
                    _lastBuiltBaseImage = baseImage;
                }

                ReportProgress("BuildStep.Ready", 100, isCompleted: true);
                LogBaseImageBuilt(_logger, baseImage.Id, defaultTemplate.Id);
            }
            else
            {
                completedSteps.Add(new BuildStepProgress(
                    StepKey: "BuildStep.SealBaseImageDone",
                    Label: SandvisorLocalizer.Get("BuildStep.SealBaseImageDone")));

                lock (_buildStateLock)
                {
                    _lastBuiltBaseImage = baseImage;
                }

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
            HostEnvironmentService.TryDeleteDirectoryBestEffort(workDir, _logger);
        }
    }

    private async Task<string> EnsureWinFspInstallerAsync(
        string? existingPath,
        ProgressReporter reportProgress,
        CancellationToken cancellationToken)
    {
        string siblingMsi = Path.Combine(AppContext.BaseDirectory, SandvisorConstants.WinFspInstallerFileName);
        string cachedPath = Path.Combine(_configStore.CacheDirectory, SandvisorConstants.WinFspInstallerFileName);

        if (!string.IsNullOrWhiteSpace(existingPath) && File.Exists(existingPath))
        {
            string fullExisting = Path.GetFullPath(existingPath);
            if (!string.Equals(fullExisting, siblingMsi, StringComparison.OrdinalIgnoreCase)
                && !string.Equals(fullExisting, cachedPath, StringComparison.OrdinalIgnoreCase))
            {
                return existingPath;
            }
        }

        if (File.Exists(siblingMsi))
        {
            (bool siblingValid, string? actualSiblingSha) = await VerifyWinFspSha256Async(siblingMsi, cancellationToken)
                .ConfigureAwait(false);
            if (siblingValid)
            {
                return siblingMsi;
            }

            if (_logger.IsEnabled(LogLevel.Warning))
            {
                string actualDisplay = actualSiblingSha ?? "unreadable";
                LogWinFspChecksumMismatch(
                    _logger,
                    siblingMsi,
                    SandvisorConstants.WinFspExpectedSha256,
                    actualDisplay);
            }
        }

        if (File.Exists(cachedPath))
        {
            (bool cacheValid, string? actualCacheSha) = await VerifyWinFspSha256Async(cachedPath, cancellationToken)
                .ConfigureAwait(false);
            if (cacheValid)
            {
                return cachedPath;
            }

            if (_logger.IsEnabled(LogLevel.Warning))
            {
                string actualDisplay = actualCacheSha ?? "unreadable";
                LogWinFspChecksumMismatch(
                    _logger,
                    cachedPath,
                    SandvisorConstants.WinFspExpectedSha256,
                    actualDisplay);
            }

            HostEnvironmentService.TryDeleteFileBestEffort(cachedPath, _logger);
        }

        Directory.CreateDirectory(_configStore.CacheDirectory);
        string tempPath = cachedPath + $".{Guid.NewGuid():N}.tmp";

        reportProgress("BuildStep.DownloadWinFsp", 3);
        LogDownloadingWinFsp(_logger, SandvisorConstants.WinFspDownloadUrl, cachedPath);

        try
        {
            using HttpResponseMessage response = await s_httpClient
                .GetAsync(
                    SandvisorConstants.WinFspDownloadUrl,
                    HttpCompletionOption.ResponseHeadersRead,
                    cancellationToken)
                .ConfigureAwait(false);

            response.EnsureSuccessStatusCode();

            await using (Stream remoteStream = await response.Content
                .ReadAsStreamAsync(cancellationToken)
                .ConfigureAwait(false))
            await using (var localFile = new FileStream(
                tempPath,
                FileMode.Create,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 81920,
                FileOptions.Asynchronous))
            {
                await remoteStream.CopyToAsync(localFile, cancellationToken).ConfigureAwait(false);
                await localFile.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            (bool downloadValid, string? actualDownloadSha) = await VerifyWinFspSha256Async(tempPath, cancellationToken)
                .ConfigureAwait(false);
            if (!downloadValid)
            {
                HostEnvironmentService.TryDeleteFileBestEffort(tempPath, _logger);
                throw new InvalidDataException(
                    $"Downloaded WinFsp installer '{SandvisorConstants.WinFspInstallerFileName}' failed SHA-256 verification (expected '{SandvisorConstants.WinFspExpectedSha256}', actual '{actualDownloadSha ?? "unreadable"}').");
            }

            File.Move(tempPath, cachedPath, overwrite: true);
            return cachedPath;
        }
        catch (HttpRequestException ex)
        {
            LogWinFspDownloadFailed(_logger, SandvisorConstants.WinFspDownloadUrl, ex);
            HostEnvironmentService.TryDeleteFileBestEffort(tempPath, _logger);
            throw new InvalidOperationException(
                $"WinFsp installer '{SandvisorConstants.WinFspInstallerFileName}' was not found in cache and automatic download from '{SandvisorConstants.WinFspDownloadUrl}' failed ({ex.Message}). Connect to the internet or place '{SandvisorConstants.WinFspInstallerFileName}' in '{_configStore.CacheDirectory}'.",
                ex);
        }
        catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            LogWinFspDownloadFailed(_logger, SandvisorConstants.WinFspDownloadUrl, ex);
            HostEnvironmentService.TryDeleteFileBestEffort(tempPath, _logger);
            throw new TimeoutException(
                $"Timed out downloading WinFsp installer from '{SandvisorConstants.WinFspDownloadUrl}'. Place '{SandvisorConstants.WinFspInstallerFileName}' in '{_configStore.CacheDirectory}' to build offline.",
                ex);
        }
        catch
        {
            HostEnvironmentService.TryDeleteFileBestEffort(tempPath);
            throw;
        }
    }

    private async Task RunFirstBootSpecializationPassAsync(
        BaseImageRecord baseImage,
        string workDir,
        ProgressReporter reportProgress,
        CancellationToken cancellationToken)
    {
        reportProgress("BuildStep.Specialize", 85);

        Guid vmGuid = Guid.NewGuid();
        string computeSystemId = vmGuid.ToString("D");
        string provisioningVmgsPath = Path.Combine(workDir, $"provision-{vmGuid:N}.vmgs");
        DateTimeOffset now = DateTimeOffset.UtcNow;

        var provisioningProfile = new SandboxProfile(
            Id: $"prov-{vmGuid.ToString("N")[..10]}",
            Name: $"Provision {baseImage.Name}",
            TemplateId: baseImage.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: baseImage.VhdxPath,
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(
                ProcessorCount: Math.Clamp(ProvisioningMaxProcessors, 1, Environment.ProcessorCount),
                MemoryLimitMb: ProvisioningMemoryLimitMb,
                AllowMemoryOvercommit: true,
                EnableColdDiscardHint: false),
            Gpu: new GpuSettings(GpuMode.Disabled, EnableHostDriverStore: false),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#2563EB",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);

        SafeHcsSystemHandle? systemHandle = null;
        try
        {
            _vhdxManager.SetReadOnlyLock(baseImage.VhdxPath, readOnly: false);

            LogSpecializationStarting(_logger, computeSystemId, baseImage.VhdxPath);
            systemHandle = await _hcsComputeManager.CreateAndStartVmAsync(
                computeSystemId: computeSystemId,
                profile: provisioningProfile,
                vhdxPath: baseImage.VhdxPath,
                vmgsPath: provisioningVmgsPath,
                guestOwnerSid: null,
                endpointId: null,
                plan9Shares: null,
                hostGpus: null,
                restoreSaveStatePath: null,
                templateSystemId: null,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            HcsSystemProperties props = await _hcsComputeManager
                .QueryPropertiesAsync(systemHandle, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            Guid runtimeVmId = props.RuntimeId != Guid.Empty ? props.RuntimeId : vmGuid;

            reportProgress("BuildStep.Specialize", 88);

            using var exitMonitorCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            Task<string?> vmExitTask = _hcsComputeManager.WaitForExitAsync(
                systemHandle,
                computeSystemId: null,
                cancellationToken: exitMonitorCts.Token);

            bool agentReady = await _guestControlClient.WaitForGuestAgentReadyAsync(
                runtimeVmId,
                s_specializationTimeout,
                vmExitTask,
                cancellationToken).ConfigureAwait(false);

            if (!agentReady)
            {
                if (vmExitTask.IsCompleted)
                {
                    throw new InvalidOperationException(
                        "First-boot specialization VM exited unexpectedly before SandvisorGuestAgent became ready.");
                }

                throw new TimeoutException(
                    $"Timed out after {(int)s_specializationTimeout.TotalMinutes} minutes waiting for SandvisorGuestAgent during first-boot specialization.");
            }

            reportProgress("BuildStep.Specialize", 93);
            LogSpecializationAgentReady(_logger, computeSystemId);

            // Request clean guest OS shutdown via GuestAgent, then wait for the guest ACPI power-off
            // so NTFS flushes all dirty buffers to the VHDX before sealing it read-only.
            bool guestShutdownInitiated = await _guestControlClient
                .TryShutdownGuestAsync(runtimeVmId, s_guestShutdownCommandTimeout, cancellationToken)
                .ConfigureAwait(false);

            try
            {
                if (!guestShutdownInitiated)
                {
                    LogSpecializationGuestShutdownFallback(_logger, computeSystemId);
                    using var shutdownCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    shutdownCts.CancelAfter(s_provisioningVmShutdownTimeout);

                    await _hcsComputeManager
                        .ShutdownVmAsync(systemHandle, computeSystemId, shutdownCts.Token)
                        .ConfigureAwait(false);
                }

                await vmExitTask.WaitAsync(s_provisioningVmShutdownTimeout, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                LogSpecializationShutdownForcedTerminate(_logger, computeSystemId, "Shutdown timed out");
                await _hcsComputeManager
                    .TerminateVmAsync(systemHandle, computeSystemId, CancellationToken.None)
                    .ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                LogSpecializationShutdownForcedTerminate(_logger, computeSystemId, "Exit wait timed out");
                await _hcsComputeManager
                    .TerminateVmAsync(systemHandle, computeSystemId, CancellationToken.None)
                    .ConfigureAwait(false);
            }
            catch (HcsOperationException ex)
            {
                LogSpecializationShutdownForcedTerminate(_logger, computeSystemId, ex.Message);
                await _hcsComputeManager
                    .TerminateVmAsync(systemHandle, computeSystemId, CancellationToken.None)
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
                    // Expected when releasing the specialization VM exit callback.
                }
                catch (HcsOperationException)
                {
                    // Specialization VM already exited.
                }
            }

            reportProgress("BuildStep.Specialize", 95);
        }
        finally
        {
            if (systemHandle is not null)
            {
                if (!systemHandle.IsClosed && !systemHandle.IsInvalid)
                {
                    try
                    {
                        await _hcsComputeManager
                            .TerminateVmAsync(systemHandle, computeSystemId, CancellationToken.None)
                            .ConfigureAwait(false);
                    }
                    catch (HcsOperationException)
                    {
                        // Provisioning VM already exited cleanly.
                    }
                }

                systemHandle.Dispose();
            }

            HostEnvironmentService.TryDeleteFileBestEffort(provisioningVmgsPath);
        }
    }

    private async Task<SoftwareTemplateRecord> CreateDefaultCleanTemplateAsync(
        BaseImageRecord baseImage,
        CancellationToken cancellationToken)
    {
        SandvisorStateDocument currentState = await _configStore
            .GetStateAsync(cancellationToken)
            .ConfigureAwait(false);

        string templateName = ResolveCleanTemplateName(currentState.Templates, baseImage.Name);
        string templateId = $"tpl-clean-{Guid.NewGuid().ToString("N")[..8]}";
        string templateVhdxPath = Path.Combine(_configStore.TemplatesDirectory, $"{templateId}.vhdx");

        _vhdxManager.CreateDifferencingVhdx(templateVhdxPath, baseImage.VhdxPath);
        _vhdxManager.SetReadOnlyLock(templateVhdxPath, readOnly: true);
        HostEnvironmentService.TryGrantVmGroupAccess(templateVhdxPath);

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var defaultTemplate = new SoftwareTemplateRecord(
            Id: templateId,
            Name: templateName,
            Description: $"Default template derived from {baseImage.Name}.",
            BaseImageId: baseImage.Id,
            VhdxPath: templateVhdxPath,
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now);

        return await _configStore.UpsertTemplateAsync(defaultTemplate, cancellationToken).ConfigureAwait(false);
    }

    private static string? ResolveGuestAgentPath(string? requestedPath)
    {
        if (!string.IsNullOrWhiteSpace(requestedPath))
        {
            return Path.GetFullPath(requestedPath.Trim().Trim('"'));
        }

        string siblingAgent = Path.Combine(AppContext.BaseDirectory, "Sandvisor.GuestAgent.exe");
        return File.Exists(siblingAgent) ? siblingAgent : null;
    }

    private string? ResolveExistingWinFspPath(string? requestedPath)
    {
        if (!string.IsNullOrWhiteSpace(requestedPath))
        {
            return Path.GetFullPath(requestedPath.Trim().Trim('"'));
        }

        string siblingMsi = Path.Combine(AppContext.BaseDirectory, SandvisorConstants.WinFspInstallerFileName);
        if (File.Exists(siblingMsi))
        {
            if (VerifyWinFspSha256(siblingMsi, out string? actualSiblingSha))
            {
                return siblingMsi;
            }

            if (_logger.IsEnabled(LogLevel.Warning))
            {
                string actualDisplay = actualSiblingSha ?? "unreadable";
                LogWinFspChecksumMismatch(
                    _logger,
                    siblingMsi,
                    SandvisorConstants.WinFspExpectedSha256,
                    actualDisplay);
            }
        }

        string cachedMsi = Path.Combine(_configStore.CacheDirectory, SandvisorConstants.WinFspInstallerFileName);
        if (File.Exists(cachedMsi))
        {
            if (VerifyWinFspSha256(cachedMsi, out string? actualCacheSha))
            {
                return cachedMsi;
            }

            if (_logger.IsEnabled(LogLevel.Warning))
            {
                string actualDisplay = actualCacheSha ?? "unreadable";
                LogWinFspChecksumMismatch(
                    _logger,
                    cachedMsi,
                    SandvisorConstants.WinFspExpectedSha256,
                    actualDisplay);
            }

            HostEnvironmentService.TryDeleteFileBestEffort(cachedMsi, _logger);
        }

        return null;
    }

    private static bool VerifyWinFspSha256(string filePath, out string? actualSha256)
    {
        try
        {
            using var stream = new FileStream(
                filePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                bufferSize: 81920,
                FileOptions.SequentialScan);

            byte[] hash = SHA256.HashData(stream);
            actualSha256 = Convert.ToHexStringLower(hash);
            return string.Equals(actualSha256, SandvisorConstants.WinFspExpectedSha256, StringComparison.OrdinalIgnoreCase);
        }
        catch (IOException)
        {
            actualSha256 = null;
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            actualSha256 = null;
            return false;
        }
    }

    private static async Task<(bool IsValid, string? ActualSha256)> VerifyWinFspSha256Async(
        string filePath,
        CancellationToken cancellationToken)
    {
        try
        {
            await using var stream = new FileStream(
                filePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                bufferSize: 81920,
                FileOptions.Asynchronous | FileOptions.SequentialScan);

            byte[] hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
            string actual = Convert.ToHexStringLower(hash);
            bool valid = string.Equals(actual, SandvisorConstants.WinFspExpectedSha256, StringComparison.OrdinalIgnoreCase);
            return (valid, actual);
        }
        catch (IOException)
        {
            return (false, null);
        }
        catch (UnauthorizedAccessException)
        {
            return (false, null);
        }
    }

    private static HttpClient CreateHttpClient()
    {
        var client = new HttpClient
        {
            Timeout = TimeSpan.FromMinutes(2),
        };
        client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("Sandvisor", "1.0"));
        return client;
    }

    [LoggerMessage(
        EventId = 2006,
        Level = LogLevel.Information,
        Message = "Base image {BaseImageId} built, specialized, and default template {TemplateId} created.")]
    private static partial void LogBaseImageBuilt(ILogger logger, string baseImageId, string templateId);

    [LoggerMessage(
        EventId = 2007,
        Level = LogLevel.Error,
        Message = "Base image build operation {OperationId} failed.")]
    private static partial void LogBaseImageBuildFailed(ILogger logger, string operationId, Exception exception);

    [LoggerMessage(
        EventId = 2018,
        Level = LogLevel.Information,
        Message = "Downloading WinFsp installer from '{DownloadUrl}' to '{TargetPath}'.")]
    private static partial void LogDownloadingWinFsp(ILogger logger, string downloadUrl, string targetPath);

    [LoggerMessage(
        EventId = 2019,
        Level = LogLevel.Information,
        Message = "Starting first-boot unattended specialization VM '{ComputeSystemId}' for '{VhdxPath}'.")]
    private static partial void LogSpecializationStarting(ILogger logger, string computeSystemId, string vhdxPath);

    [LoggerMessage(
        EventId = 2020,
        Level = LogLevel.Information,
        Message = "First-boot specialization VM '{ComputeSystemId}' reached SandvisorGuestAgent; shutting down cleanly.")]
    private static partial void LogSpecializationAgentReady(ILogger logger, string computeSystemId);

    [LoggerMessage(
        EventId = 2023,
        Level = LogLevel.Information,
        Message = "Base image {BaseImageId} built, specialized, and sealed.")]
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

    [LoggerMessage(
        EventId = 2026,
        Level = LogLevel.Warning,
        Message = "Automatic WinFsp download from '{DownloadUrl}' failed.")]
    private static partial void LogWinFspDownloadFailed(ILogger logger, string downloadUrl, Exception exception);

    [LoggerMessage(
        EventId = 2027,
        Level = LogLevel.Warning,
        Message = "GuestAgent shutdown did not initiate for specialization VM '{ComputeSystemId}'; falling back to HCS shutdown.")]
    private static partial void LogSpecializationGuestShutdownFallback(ILogger logger, string computeSystemId);

    [LoggerMessage(
        EventId = 2028,
        Level = LogLevel.Warning,
        Message = "Forcing termination of specialization VM '{ComputeSystemId}' ({Reason}).")]
    private static partial void LogSpecializationShutdownForcedTerminate(
        ILogger logger,
        string computeSystemId,
        string reason);

    [LoggerMessage(
        EventId = 2044,
        Level = LogLevel.Warning,
        Message = "WinFsp installer '{FilePath}' failed SHA-256 verification (expected={ExpectedSha256}, actual={ActualSha256}).")]
    private static partial void LogWinFspChecksumMismatch(
        ILogger logger,
        string filePath,
        string expectedSha256,
        string actualSha256);
}
