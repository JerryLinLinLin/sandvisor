using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Networking;

namespace Sandvisor.Service.Orchestration;

internal delegate Task<StagedTemplateGuestEnvironment> TemplateProvisioningHook(
    BaseImageRecord baseImage,
    string templateVhdxPath,
    TemplateProvisioningOptions provisioningOptions,
    Action<string, int, IReadOnlyList<string>?, bool> reportStep,
    CancellationToken cancellationToken);

internal sealed partial class TemplateProvisioningService : IAsyncDisposable
{
    private sealed class BaseImageDeletionGuard(
        TemplateProvisioningService owner,
        string baseImageId) : IDisposable
    {
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            owner.ReleaseBaseImageDeletionGuard(baseImageId);
        }
    }

    internal const string ProvisioningWorkDirPrefix = "sandvisor-tpl-prov-";

    private const int ProvisioningMemoryLimitMb = 4096;
    private const int ProvisioningMaxProcessors = 4;
    private const int ProvisioningPrimeTimeoutMs = 45_000;
    private const int ProvisioningPrimePostLoginSettleMs = 5_000;
    private const long MaxWinFspInstallerBytes = 32L * 1024 * 1024;
    private const int MaxWinFspRedirects = 5;

    private static readonly string[] s_allowedWinFspDownloadHosts =
    [
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    ];

    private static readonly TimeSpan s_specializationTimeout = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan s_provisioningRdpReadyTimeout = TimeSpan.FromSeconds(25);
    private static readonly TimeSpan s_provisioningPrimeRetryDelay = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan s_guestShutdownCommandTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_provisioningVmShutdownTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan s_provisioningPrimedShutdownTimeout = TimeSpan.FromSeconds(120);
    private static readonly TimeSpan s_cancelDrainTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan s_winFspDownloadTimeout = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan s_winFspConnectTimeout = TimeSpan.FromSeconds(15);

    private readonly SandvisorConfigStore _configStore;
    private readonly VhdxManager _vhdxManager;
    private readonly BaseImageBuilder _baseImageBuilder;
    private readonly HcsComputeManager _hcsComputeManager;
    private readonly GuestControlClient _guestControlClient;
    private readonly ILogger _logger;
    private readonly CancellationToken _orchestratorToken;
    private readonly ActivityLogStore? _activityLog;
    private readonly TemplateProvisioningHook? _provisioningHook;
    private readonly Action<SoftwareTemplateRecord>? _onTemplateSealed;
    private readonly ServiceHostProxyResolver? _hostProxyResolver;
    private readonly Lock _buildStateLock = new();
    private readonly HashSet<string> _deletingBaseImageIds = new(StringComparer.OrdinalIgnoreCase);

    private GuestSessionPrimer? _sessionPrimer;

    private CancellationTokenSource? _activeBuildCts;
    private Task? _activeBuildTask;
    private string? _activeOperationId;
    private string? _activeBaseImageId;
    private bool _startingManualBuild;
    private BuildProgressInfo? _latestBuildProgress;
    private SoftwareTemplateRecord? _lastBuiltTemplate;
    private int _disposed;

    public TemplateProvisioningService(
        SandvisorConfigStore configStore,
        VhdxManager vhdxManager,
        BaseImageBuilder baseImageBuilder,
        HcsComputeManager hcsComputeManager,
        GuestControlClient guestControlClient,
        ILogger logger,
        CancellationToken orchestratorToken,
        ActivityLogStore? activityLog = null,
        TemplateProvisioningHook? provisioningHook = null,
        Action<SoftwareTemplateRecord>? onTemplateSealed = null,
        ServiceHostProxyResolver? hostProxyResolver = null)
    {
        ArgumentNullException.ThrowIfNull(configStore);
        ArgumentNullException.ThrowIfNull(vhdxManager);
        ArgumentNullException.ThrowIfNull(baseImageBuilder);
        ArgumentNullException.ThrowIfNull(hcsComputeManager);
        ArgumentNullException.ThrowIfNull(guestControlClient);
        ArgumentNullException.ThrowIfNull(logger);

        _configStore = configStore;
        _vhdxManager = vhdxManager;
        _baseImageBuilder = baseImageBuilder;
        _hcsComputeManager = hcsComputeManager;
        _guestControlClient = guestControlClient;
        _logger = logger;
        _orchestratorToken = orchestratorToken;
        _activityLog = activityLog;
        _provisioningHook = provisioningHook;
        _onTemplateSealed = onTemplateSealed;
        _hostProxyResolver = hostProxyResolver;
    }

    public bool IsBuildRunning
    {
        get
        {
            lock (_buildStateLock)
            {
                return HasActiveBuildUnlocked();
            }
        }
    }

    public void AttachSessionPrimer(GuestSessionPrimer sessionPrimer)
    {
        ArgumentNullException.ThrowIfNull(sessionPrimer);
        Volatile.Write(ref _sessionPrimer, sessionPrimer);
    }

    public bool IsBuildingOnBaseImage(string baseImageId)
    {
        if (string.IsNullOrWhiteSpace(baseImageId))
        {
            return false;
        }

        string trimmed = baseImageId.Trim();
        lock (_buildStateLock)
        {
            return IsBuildingOnBaseImageUnlocked(trimmed);
        }
    }

    public IDisposable? TryAcquireBaseImageDeletionGuard(string baseImageId)
    {
        if (string.IsNullOrWhiteSpace(baseImageId))
        {
            return null;
        }

        string trimmed = baseImageId.Trim();
        lock (_buildStateLock)
        {
            if (IsBuildingOnBaseImageUnlocked(trimmed) || _deletingBaseImageIds.Contains(trimmed))
            {
                return null;
            }

            _deletingBaseImageIds.Add(trimmed);
            return new BaseImageDeletionGuard(this, trimmed);
        }
    }

    private bool HasActiveBuildUnlocked()
    {
        return _startingManualBuild
            || _activeOperationId is not null
            || (_activeBuildTask is not null && !_activeBuildTask.IsCompleted);
    }

    private bool IsBuildingOnBaseImageUnlocked(string trimmedBaseImageId)
    {
        return HasActiveBuildUnlocked()
            && string.Equals(_activeBaseImageId, trimmedBaseImageId, StringComparison.OrdinalIgnoreCase);
    }

    private void ReleaseBaseImageDeletionGuard(string trimmedBaseImageId)
    {
        lock (_buildStateLock)
        {
            _deletingBaseImageIds.Remove(trimmedBaseImageId);
        }
    }

    public BuildProgressInfo? GetLatestProgress()
    {
        lock (_buildStateLock)
        {
            return _latestBuildProgress;
        }
    }

    public static string? ResolveGuestAgentPath(string? requestedPath)
    {
        if (!string.IsNullOrWhiteSpace(requestedPath))
        {
            return Path.GetFullPath(requestedPath.Trim().Trim('"'));
        }

        string siblingAgent = Path.Combine(AppContext.BaseDirectory, "Sandvisor.GuestAgent.exe");
        return File.Exists(siblingAgent) ? siblingAgent : null;
    }

    public string? ResolveExistingWinFspPath(string? requestedPath)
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

    public async Task<string?> EnsureWinFspInstallerCachedAsync(
        string? requestedPath,
        Action? onDownloading,
        CancellationToken cancellationToken,
        string? callerSid = null)
    {
        string siblingMsi = Path.Combine(AppContext.BaseDirectory, SandvisorConstants.WinFspInstallerFileName);
        string cachedPath = Path.Combine(_configStore.CacheDirectory, SandvisorConstants.WinFspInstallerFileName);

        if (!string.IsNullOrWhiteSpace(requestedPath) && File.Exists(requestedPath))
        {
            string fullExisting = Path.GetFullPath(requestedPath);
            if (!string.Equals(fullExisting, siblingMsi, StringComparison.OrdinalIgnoreCase)
                && !string.Equals(fullExisting, cachedPath, StringComparison.OrdinalIgnoreCase))
            {
                return requestedPath;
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

        onDownloading?.Invoke();
        LogDownloadingWinFsp(_logger, SandvisorConstants.WinFspDownloadUrl, cachedPath);

        try
        {
            var initialUri = new Uri(SandvisorConstants.WinFspDownloadUrl, UriKind.Absolute);
            await DownloadWinFspWithHardenedRedirectsAsync(
                initialUri,
                tempPath,
                callerSid,
                cancellationToken).ConfigureAwait(false);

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
            return null;
        }
        catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            LogWinFspDownloadFailed(_logger, SandvisorConstants.WinFspDownloadUrl, ex);
            HostEnvironmentService.TryDeleteFileBestEffort(tempPath, _logger);
            return null;
        }
        catch (InvalidOperationException ex)
        {
            LogWinFspDownloadFailed(_logger, SandvisorConstants.WinFspDownloadUrl, ex);
            HostEnvironmentService.TryDeleteFileBestEffort(tempPath, _logger);
            return null;
        }
        catch
        {
            HostEnvironmentService.TryDeleteFileBestEffort(tempPath, _logger);
            throw;
        }
    }

    public async Task<IpcResponse> HandleCreateTemplateAsync(
        string requestId,
        CreateTemplateRequest? createRequest,
        CancellationToken cancellationToken,
        CallerIdentityInfo? caller = null)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();

        if (createRequest is null
            || string.IsNullOrWhiteSpace(createRequest.Name)
            || string.IsNullOrWhiteSpace(createRequest.BaseImageId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedBaseImageId = createRequest.BaseImageId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedBaseImageId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.InvalidResourceId", trimmedBaseImageId),
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        string trimmedName = createRequest.Name.Trim();
        string trimmedDescription = createRequest.Description?.Trim() ?? string.Empty;

        // Reserve the build slot and pin trimmedBaseImageId BEFORE reading state/disk so concurrent
        // DeleteBaseImage or second CreateTemplate calls cannot race across the async state read.
        lock (_buildStateLock)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            if (HasActiveBuildUnlocked())
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.TemplateBuildAlreadyRunning"),
                    TemplateBuildProgress: _latestBuildProgress,
                    ErrorCode: IpcErrorCodes.Conflict);
            }

            if (_deletingBaseImageIds.Contains(trimmedBaseImageId))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageNotFound", trimmedBaseImageId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            _startingManualBuild = true;
            _activeBaseImageId = trimmedBaseImageId;
        }

        bool handoffToBackground = false;
        try
        {
            BaseImageRecord? baseImage = await _configStore
                .GetBaseImageAsync(trimmedBaseImageId, cancellationToken)
                .ConfigureAwait(false);

            if (baseImage is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageNotFound", trimmedBaseImageId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            if (GuestEnvironmentCompatibility.IsBaseImageOutdated(baseImage))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageOutdated", baseImage.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (string.IsNullOrWhiteSpace(baseImage.VhdxPath) || !File.Exists(baseImage.VhdxPath))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateDiskMissing", baseImage.VhdxPath ?? string.Empty));
            }

            string? resolvedGuestAgentPath = null;
            if (_provisioningHook is null)
            {
                resolvedGuestAgentPath = ResolveGuestAgentPath(requestedPath: null);
                if (string.IsNullOrWhiteSpace(resolvedGuestAgentPath) || !File.Exists(resolvedGuestAgentPath))
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: "Sandvisor.GuestAgent.exe was not found. Deploy Sandvisor.GuestAgent.exe alongside Sandvisor.Service.exe.");
                }
            }

            string operationId = Guid.NewGuid().ToString("N");
            string templateId = $"tpl-{operationId[..12]}";

            var initialProgress = new BuildProgressInfo(
                OperationId: operationId,
                Stage: SandvisorLocalizer.Get("TemplateStep.CreatingDisk"),
                PercentComplete: 0,
                IsCompleted: false,
                ErrorMessage: null,
                StageKey: "TemplateStep.CreatingDisk",
                StageArgs: null,
                CompletedSteps: [],
                TargetName: trimmedName,
                TargetId: templateId);

            lock (_buildStateLock)
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

                _activeBuildCts?.Dispose();
                _activeBuildCts = CancellationTokenSource.CreateLinkedTokenSource(_orchestratorToken);
                _activeOperationId = operationId;
                _activeBaseImageId = baseImage.Id;
                _latestBuildProgress = initialProgress;
                _lastBuiltTemplate = null;

                CancellationToken buildToken = _activeBuildCts.Token;
                _activeBuildTask = Task.Run(
                    () => RunCreateTemplateBackgroundAsync(
                        operationId,
                        templateId,
                        trimmedName,
                        trimmedDescription,
                        baseImage,
                        resolvedGuestAgentPath,
                        caller,
                        buildToken),
                    CancellationToken.None);
                _startingManualBuild = false;
                handoffToBackground = true;
            }

            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                TemplateBuildProgress: initialProgress);
        }
        finally
        {
            if (!handoffToBackground)
            {
                lock (_buildStateLock)
                {
                    _startingManualBuild = false;
                    if (_activeOperationId is null && (_activeBuildTask is null || _activeBuildTask.IsCompleted))
                    {
                        _activeBaseImageId = null;
                    }
                }
            }
        }
    }

    public async Task<IpcResponse> HandleGetTemplateBuildProgressAsync(
        string requestId,
        CancellationToken cancellationToken)
    {
        BuildProgressInfo? progress;
        SoftwareTemplateRecord? builtTemplate;
        lock (_buildStateLock)
        {
            progress = _latestBuildProgress;
            builtTemplate = _lastBuiltTemplate;
        }

        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            State: state,
            Template: builtTemplate,
            TemplateBuildProgress: progress);
    }

    public async Task<IpcResponse> HandleCancelTemplateBuildAsync(
        string requestId,
        CancellationToken cancellationToken)
    {
        CancellationTokenSource? buildCts;
        Task? buildTask;
        lock (_buildStateLock)
        {
            buildCts = _activeBuildCts;
            buildTask = _activeBuildTask;
        }

        if (buildCts is not null && buildTask is { IsCompleted: false })
        {
            try
            {
                await buildCts.CancelAsync().ConfigureAwait(false);
            }
            catch (ObjectDisposedException)
            {
                // Active build completed and disposed its token source concurrently.
            }

            try
            {
                await buildTask.WaitAsync(s_cancelDrainTimeout, cancellationToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                // Cancellation has been signaled; background cleanup will finish tearing down the VM.
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                // Expected when the background task exits via cancellation.
            }
        }

        BuildProgressInfo? progress;
        lock (_buildStateLock)
        {
            progress = _latestBuildProgress;
        }

        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            State: state,
            TemplateBuildProgress: progress);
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
            _activeBaseImageId = null;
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

    internal static bool VerifyWinFspSha256(string filePath, out string? actualSha256)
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

    internal static async Task<(bool IsValid, string? ActualSha256)> VerifyWinFspSha256Async(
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

    private async Task RunCreateTemplateBackgroundAsync(
        string operationId,
        string templateId,
        string templateName,
        string templateDescription,
        BaseImageRecord baseImage,
        string? guestAgentPath,
        CallerIdentityInfo? caller,
        CancellationToken cancellationToken)
    {
        string templateVhdxPath = Path.Combine(_configStore.TemplatesDirectory, $"{templateId}.vhdx");
        string workDir = Path.Combine(_configStore.CacheDirectory, $"{ProvisioningWorkDirPrefix}{operationId[..12]}");
        bool templatePersisted = false;
        List<BuildStepProgress> completedSteps = [];
        var stepsLock = new Lock();

        long buildActivityId = _activityLog?.StartOperation(
            ActivityCategory.Template,
            SandvisorLocalizer.Format("Activity.TemplateBuildStarting", templateName),
            baseImage.Name,
            targetId: templateId,
            titleKey: "Activity.TemplateBuildStarting",
            titleArgs: [templateName],
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"operationId={operationId}\ntemplateId={templateId}\nbaseImageId={baseImage.Id}\nvhdx={templateVhdxPath}")) ?? 0;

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
                    CompletedSteps: snapshot,
                    TargetName: templateName,
                    TargetId: templateId);
            }

            string pctText = percent.ToString(CultureInfo.InvariantCulture);
            _activityLog?.UpdateOperationProgress(
                buildActivityId,
                SandvisorLocalizer.Format("Activity.TemplateBuildProgress", templateName, pctText),
                stage,
                titleKey: "Activity.TemplateBuildProgress",
                titleArgs: [templateName, pctText],
                detailKey: stageKey,
                detailArgs: stageArgs);
        }

        string? terminalStageKey = null;
        string? terminalError = null;
        SoftwareTemplateRecord? builtTemplate = null;

        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            _configStore.EnsureDirectoriesExist();

            // Step 1: Create differencing VHDX backed by the read-only pure BaseImage VHDX.
            ReportProgress("TemplateStep.CreatingDisk", 8);
            _vhdxManager.CreateDifferencingVhdx(templateVhdxPath, baseImage.VhdxPath);
            HostEnvironmentService.TryGrantVmGroupAccess(baseImage.VhdxPath, _logger);
            LogTemplateDiskCreated(_logger, templateId, baseImage.Id, templateVhdxPath);
            AddCompletedStep("TemplateStep.CreatingDiskDone");

            // Steps 2-4: WinFsp cache -> stage randomized guest layout -> first-boot AirGapped specialization VM.
            SandvisorGlobalSettings currentSettings = await _configStore
                .GetSettingsAsync(cancellationToken)
                .ConfigureAwait(false);
            var provisioningOptions = new TemplateProvisioningOptions(
                TrimBackgroundServices: currentSettings.TemplateTrimBackgroundServices,
                DisableSmartAppControl: currentSettings.TemplateDisableSmartAppControl,
                GuestUsername: currentSettings.TemplateGuestUsername);

            StagedTemplateGuestEnvironment staged;
            if (_provisioningHook is not null)
            {
                staged = await _provisioningHook(
                    baseImage,
                    templateVhdxPath,
                    provisioningOptions,
                    (stageKey, percent, stageArgs, isDone) =>
                    {
                        if (isDone)
                        {
                            AddCompletedStep(stageKey, stageArgs);
                        }

                        ReportProgress(stageKey, Math.Clamp(percent, 10, 92), stageArgs);
                    },
                    cancellationToken).ConfigureAwait(false);
            }
            else
            {
                ReportProgress("TemplateStep.PreparingWinFsp", 15);
                string? winFspPath = await EnsureWinFspInstallerCachedAsync(
                    requestedPath: null,
                    onDownloading: () => ReportProgress("TemplateStep.PreparingWinFsp", 18),
                    cancellationToken,
                    callerSid: caller?.Sid).ConfigureAwait(false);

                ReportProgress("TemplateStep.StagingGuest", 28);
                staged = await _baseImageBuilder.StageTemplateGuestEnvironmentAsync(
                    templateVhdxPath,
                    guestAgentPath!,
                    winFspPath,
                    baseImage.Architecture,
                    baseImage.ImageLanguage,
                    provisioningOptions,
                    cancellationToken).ConfigureAwait(false);
                AddCompletedStep("TemplateStep.StagingGuestDone");

                Directory.CreateDirectory(workDir);
                await SpecializeTemplateDiskAsync(
                    templateVhdxPath,
                    templateName,
                    baseImage.Id,
                    staged,
                    caller,
                    workDir,
                    percent => ReportProgress("TemplateStep.SpecializingWindows", percent),
                    startPercent: 45,
                    endPercent: 88,
                    cancellationToken).ConfigureAwait(false);

                // Re-apply offline template policies after clean AirGapped OS specialization so Windows
                // first-boot Defender initialization cannot reset Tamper Protection back to enabled (5),
                // and Smart App Control remains deterministically Off when configured.
                await WaitForExclusiveTemplateVhdxAccessAsync(templateVhdxPath, cancellationToken)
                    .ConfigureAwait(false);
                await _baseImageBuilder.ApplyOfflineTemplatePoliciesAsync(
                    templateVhdxPath,
                    provisioningOptions,
                    cancellationToken).ConfigureAwait(false);

                AddCompletedStep("TemplateStep.SpecializingWindowsDone");
            }

            // Step 5: Lock template VHDX read-only, persist as sealed/ready, ensure default template if needed,
            // and trigger WarmStandbyPool reconciliation in the background.
            cancellationToken.ThrowIfCancellationRequested();
            ReportProgress("TemplateStep.Finalizing", 95);

            _vhdxManager.SetReadOnlyLock(templateVhdxPath, readOnly: true);
            HostEnvironmentService.TryGrantVmGroupAccess(templateVhdxPath, _logger);

            SoftwareTemplateRecord template = BuildTemplateRecord(
                templateId: templateId,
                templateName: templateName,
                description: templateDescription,
                baseImageId: baseImage.Id,
                templateVhdxPath: templateVhdxPath,
                staged: staged,
                isSealedReadOnly: true);

            await _configStore.UpsertTemplateAsync(template, cancellationToken).ConfigureAwait(false);
            templatePersisted = true;

            await EnsureDefaultTemplateSettingAsync(template.Id, cancellationToken).ConfigureAwait(false);

            AddCompletedStep("TemplateStep.Ready");
            LogTemplateBuilt(_logger, template.Id, baseImage.Id, template.IsSealedReadOnly);
            InvokeTemplateSealedCallbackBestEffort(template);
            builtTemplate = template;
            terminalStageKey = "TemplateStep.Ready";
        }
        catch (OperationCanceledException)
        {
            LogTemplateBuildCanceled(_logger, operationId, templateName);
            if (!templatePersisted)
            {
                HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, templateVhdxPath, _logger);
                HostEnvironmentService.TryDeleteFileBestEffort(
                    Path.ChangeExtension(templateVhdxPath, ".vmgs"),
                    _logger);
            }

            terminalStageKey = "BuildStep.Canceled";
            terminalError = SandvisorLocalizer.Get("BuildStep.Canceled");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (!templatePersisted)
            {
                HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, templateVhdxPath, _logger);
                HostEnvironmentService.TryDeleteFileBestEffort(
                    Path.ChangeExtension(templateVhdxPath, ".vmgs"),
                    _logger);
            }

            LogTemplateBuildFailed(_logger, operationId, templateName, ex);
            terminalStageKey = "BuildStep.Failed";
            terminalError = ex.Message;
        }
        finally
        {
            BuildProgressInfo? terminalProgress = null;
            CancellationTokenSource? ctsToDispose = null;
            try
            {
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
                        CompletedSteps: finalSteps,
                        TargetName: templateName,
                        TargetId: templateId);

                    bool succeeded = string.IsNullOrWhiteSpace(terminalError);
                    string titleKey = succeeded ? "Activity.TemplateBuildReady" : "Activity.TemplateBuildFailed";
                    string completedTrace = succeeded
                        ? string.Create(
                            CultureInfo.InvariantCulture,
                            $"operationId={operationId}\ntemplateId={templateId}\nbaseImageId={baseImage.Id}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(templateVhdxPath)}\nvhdx={templateVhdxPath}")
                        : string.Create(
                            CultureInfo.InvariantCulture,
                            $"operationId={operationId}\ntemplateId={templateId}\nbaseImageId={baseImage.Id}\nerror={terminalError}");
                    _activityLog?.CompleteOperation(
                        buildActivityId,
                        succeeded ? ActivitySeverity.Success : ActivitySeverity.Error,
                        SandvisorLocalizer.Format(titleKey, templateName),
                        succeeded ? terminalStage : terminalError,
                        titleKey: titleKey,
                        titleArgs: [templateName],
                        detailKey: succeeded ? terminalStageKey : null,
                        detailArgs: null,
                        diagnosticTrace: completedTrace);
                }
            }
            finally
            {
                // Atomically publish terminal completion and release active-build ownership
                // so a caller polling GetTemplateBuildProgress can immediately start another build
                // without racing post-completion cleanup or async Task state transition.
                lock (_buildStateLock)
                {
                    if (terminalProgress is not null)
                    {
                        if (builtTemplate is not null)
                        {
                            _lastBuiltTemplate = builtTemplate;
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
                        _activeBaseImageId = null;
                        _activeBuildTask = null;
                        ctsToDispose = _activeBuildCts;
                        _activeBuildCts = null;
                    }
                }

                ctsToDispose?.Dispose();
            }
        }
    }

    private async Task SpecializeTemplateDiskAsync(
        string templateVhdxPath,
        string templateName,
        string baseImageId,
        StagedTemplateGuestEnvironment staged,
        CallerIdentityInfo? caller,
        string workDir,
        Action<int> reportPercent,
        int startPercent,
        int endPercent,
        CancellationToken cancellationToken)
    {
        reportPercent(startPercent);

        Guid vmGuid = Guid.NewGuid();
        Guid runtimeVmId = Guid.Empty;
        string computeSystemId = vmGuid.ToString("D");
        string provisioningVmgsPath = Path.Combine(workDir, $"{ProvisioningWorkDirPrefix}{vmGuid:N}.vmgs");
        DateTimeOffset now = DateTimeOffset.UtcNow;

        var provisioningProfile = new SandboxProfile(
            Id: $"tpl-prov-{vmGuid.ToString("N")[..10]}",
            Name: $"Provision {templateName}",
            TemplateId: baseImageId,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: templateVhdxPath,
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(
                ProcessorCount: Math.Clamp(ProvisioningMaxProcessors, 1, Environment.ProcessorCount),
                MemoryLimitMb: ProvisioningMemoryLimitMb,
                AllowMemoryOvercommit: true,
                EnableColdDiscardHint: false),
            Gpu: new GpuSettings(GpuMode.Disabled),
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
            _vhdxManager.SetReadOnlyLock(templateVhdxPath, readOnly: false);
            HostEnvironmentService.TryGrantParentChainAccess(_vhdxManager, templateVhdxPath, _logger);

            LogSpecializationStarting(_logger, computeSystemId, templateVhdxPath);
            systemHandle = await _hcsComputeManager.CreateAndStartVmAsync(
                computeSystemId: computeSystemId,
                profile: provisioningProfile,
                vhdxPath: templateVhdxPath,
                vmgsPath: provisioningVmgsPath,
                guestOwnerSid: null,
                endpointId: null,
                plan9Shares: null,
                gpuDriverCacheVhdxPath: null,
                restoreSaveStatePath: null,
                templateSystemId: null,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            HcsSystemProperties props = await _hcsComputeManager
                .QueryPropertiesAsync(systemHandle, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            runtimeVmId = props.RuntimeId != Guid.Empty ? props.RuntimeId : vmGuid;

            int bootStartedPercent = startPercent + Math.Max(1, (endPercent - startPercent) / 4);
            reportPercent(Math.Min(bootStartedPercent, endPercent));

            using var exitMonitorCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            Task<string?> vmExitTask = _hcsComputeManager.WaitForExitAsync(
                systemHandle,
                computeSystemId: null,
                cancellationToken: exitMonitorCts.Token);

            try
            {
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
                            "Template first-boot specialization VM exited unexpectedly before SandvisorGuestAgent became ready.");
                    }

                    throw new TimeoutException(
                        $"Timed out after {(int)s_specializationTimeout.TotalMinutes} minutes waiting for SandvisorGuestAgent during template specialization.");
                }

                // Bootstrap K_vm immediately after GuestAgent readiness so both optional first-logon
                // priming and subsequent ShutdownGuest execute over an authenticated Control channel.
                _ = await _guestControlClient
                    .TryBootstrapSessionKeyAsync(runtimeVmId, cancellationToken)
                    .ConfigureAwait(false);

                // Best-effort one-time interactive Full-Desktop first logon to bake Windows 11
                // profile initialization (UsrClass.dat, Active Setup, AppReadiness, inbox AppX
                // registrations) into the sealed template VHDX so every future child sandbox skips
                // cold first-logon overhead. Non-fatal if priming is unavailable or times out.
                bool firstLogonPrimed = await TryBakeTemplateFirstLogonBestEffortAsync(
                    provisioningProfile.Id,
                    computeSystemId,
                    runtimeVmId,
                    staged,
                    caller,
                    vmExitTask,
                    cancellationToken).ConfigureAwait(false);

                if (vmExitTask.IsCompleted)
                {
                    throw new InvalidOperationException(
                        "Template first-boot specialization VM exited unexpectedly before clean shutdown.");
                }

                int shuttingDownPercent = Math.Max(bootStartedPercent, endPercent - 4);
                reportPercent(shuttingDownPercent);
                LogSpecializationAgentReady(_logger, computeSystemId);

                TimeSpan shutdownTimeout = firstLogonPrimed
                    ? s_provisioningPrimedShutdownTimeout
                    : s_provisioningVmShutdownTimeout;

                // Request clean guest OS shutdown via GuestAgent, then wait for the guest ACPI power-off
                // so NTFS flushes all dirty buffers cleanly to the template differencing VHDX.
                bool guestShutdownInitiated = await _guestControlClient
                    .TryShutdownGuestAsync(runtimeVmId, s_guestShutdownCommandTimeout, cancellationToken)
                    .ConfigureAwait(false);

                try
                {
                    if (!guestShutdownInitiated)
                    {
                        LogSpecializationGuestShutdownFallback(_logger, computeSystemId);
                        using var shutdownCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                        shutdownCts.CancelAfter(shutdownTimeout);

                        await _hcsComputeManager
                            .ShutdownVmAsync(systemHandle, computeSystemId, shutdownCts.Token)
                            .ConfigureAwait(false);
                    }

                    await vmExitTask.WaitAsync(shutdownTimeout, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    LogSpecializationShutdownForcedTerminate(_logger, computeSystemId, "Shutdown timed out");
                    await _hcsComputeManager
                        .TerminateVmAsync(systemHandle, computeSystemId, CancellationToken.None)
                        .ConfigureAwait(false);
                    throw new InvalidOperationException(
                        string.Create(
                            CultureInfo.InvariantCulture,
                            $"Template specialization VM '{computeSystemId}' did not shut down cleanly within {(int)shutdownTimeout.TotalSeconds} seconds; refusing to seal an unclean template disk."));
                }
                catch (TimeoutException ex)
                {
                    LogSpecializationShutdownForcedTerminate(_logger, computeSystemId, "Exit wait timed out");
                    await _hcsComputeManager
                        .TerminateVmAsync(systemHandle, computeSystemId, CancellationToken.None)
                        .ConfigureAwait(false);
                    throw new InvalidOperationException(
                        string.Create(
                            CultureInfo.InvariantCulture,
                            $"Template specialization VM '{computeSystemId}' did not exit cleanly within {(int)shutdownTimeout.TotalSeconds} seconds; refusing to seal an unclean template disk."),
                        ex);
                }
                catch (HcsOperationException ex)
                {
                    if (!vmExitTask.IsCompletedSuccessfully)
                    {
                        LogSpecializationShutdownForcedTerminate(_logger, computeSystemId, ex.Message);
                        await _hcsComputeManager
                            .TerminateVmAsync(systemHandle, computeSystemId, CancellationToken.None)
                            .ConfigureAwait(false);
                        throw new InvalidOperationException(
                            $"Template specialization VM '{computeSystemId}' failed clean shutdown ({ex.Message}); refusing to seal an unclean template disk.",
                            ex);
                    }
                }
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

            reportPercent(endPercent);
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

            if (runtimeVmId != Guid.Empty)
            {
                _guestControlClient.UnregisterVmSessionKey(runtimeVmId);
            }

            if (vmGuid != Guid.Empty && vmGuid != runtimeVmId)
            {
                _guestControlClient.UnregisterVmSessionKey(vmGuid);
            }

            HostEnvironmentService.TryDeleteFileBestEffort(provisioningVmgsPath, _logger);
        }
    }

    private static async Task WaitForExclusiveTemplateVhdxAccessAsync(
        string vhdxPath,
        CancellationToken cancellationToken)
    {
        DateTimeOffset deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(15);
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
                throw new IOException(
                    $"Timed out waiting for exclusive access to template VHDX '{vhdxPath}' after specialization.",
                    lastSharingError);
            }

            await Task.Delay(TimeSpan.FromMilliseconds(250), cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task<bool> TryBakeTemplateFirstLogonBestEffortAsync(
        string sandboxId,
        string computeSystemId,
        Guid runtimeVmId,
        StagedTemplateGuestEnvironment staged,
        CallerIdentityInfo? caller,
        Task<string?> vmExitTask,
        CancellationToken cancellationToken)
    {
        GuestSessionPrimer? primer = Volatile.Read(ref _sessionPrimer);
        if (caller is null || primer is null)
        {
            return false;
        }

        try
        {
            byte[]? sessionKey = await _guestControlClient
                .TryBootstrapSessionKeyAsync(runtimeVmId, cancellationToken)
                .ConfigureAwait(false);
            if (sessionKey is null)
            {
                LogSpecializationFirstLogonSkipped(_logger, computeSystemId, "session key bootstrap unavailable");
                return false;
            }

            bool rdpReady = await _guestControlClient.WaitForRdpListenerReadyAsync(
                runtimeVmId,
                s_provisioningRdpReadyTimeout,
                shouldAbort: () => vmExitTask.IsCompleted,
                cancellationToken).ConfigureAwait(false);

            if (vmExitTask.IsCompleted)
            {
                return false;
            }

            if (!rdpReady)
            {
                LogSpecializationFirstLogonSkipped(_logger, computeSystemId, "RDP listener not ready within timeout");
                return false;
            }

            using var primeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            _ = vmExitTask.ContinueWith(
                static (_, state) =>
                {
                    try
                    {
                        ((CancellationTokenSource)state!).Cancel();
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                },
                primeCts,
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);

            IReadOnlyList<string>? guestInstalledLanguages = null;
            string? guestDefaultKeyboardLayout = null;
            try
            {
                GuestAgentIdentity identity = await _guestControlClient
                    .PingIdentityAsync(runtimeVmId, primeCts.Token)
                    .ConfigureAwait(false);
                guestInstalledLanguages = identity.GuestInstalledLanguages;
                guestDefaultKeyboardLayout = identity.GuestDefaultKeyboardLayout;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
            {
                // Best-effort guest language probe before template first-logon priming.
            }

            for (int attempt = 1; attempt <= 2; attempt++)
            {
                if (vmExitTask.IsCompleted || primeCts.IsCancellationRequested)
                {
                    return false;
                }

                StandalonePrimeResult result = await primer.TryPrimeStandaloneVmAsync(
                    sandboxId: sandboxId,
                    runtimeVmId: runtimeVmId,
                    guestControl: _guestControlClient,
                    sessionKey: sessionKey,
                    guestUsername: staged.GuestUsername,
                    protectedPasswordBase64: staged.ProtectedPasswordBase64,
                    targetCaller: caller,
                    allowedUserSids: null,
                    useRailMode: false,
                    postLoginSettleMs: ProvisioningPrimePostLoginSettleMs,
                    timeoutMs: ProvisioningPrimeTimeoutMs,
                    guestInstalledLanguages: guestInstalledLanguages,
                    guestDefaultKeyboardLayout: guestDefaultKeyboardLayout,
                    cancellationToken: primeCts.Token).ConfigureAwait(false);

                if (result.Primed)
                {
                    LogSpecializationFirstLogonBaked(_logger, computeSystemId, attempt);
                    return true;
                }

                if (attempt < 2 && !vmExitTask.IsCompleted && !primeCts.IsCancellationRequested)
                {
                    await Task.Delay(s_provisioningPrimeRetryDelay, primeCts.Token).ConfigureAwait(false);
                }
            }

            LogSpecializationFirstLogonSkipped(_logger, computeSystemId, "prime helper did not complete logon");
            return false;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            LogSpecializationFirstLogonSkipped(_logger, computeSystemId, "aborted due to VM exit or prime cancellation");
            return false;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
        {
            LogSpecializationFirstLogonSkipped(_logger, computeSystemId, ex.Message);
            return false;
        }
    }

    private async Task EnsureDefaultTemplateSettingAsync(
        string templateId,
        CancellationToken cancellationToken)
    {
        SandvisorStateDocument currentState = await _configStore
            .GetStateAsync(cancellationToken)
            .ConfigureAwait(false);

        SandvisorGlobalSettings settings = currentState.Settings;
        SoftwareTemplateRecord? existingDefaultTemplate = null;
        if (!string.IsNullOrWhiteSpace(settings.DefaultTemplateId))
        {
            for (int i = 0; i < currentState.Templates.Count; i++)
            {
                if (string.Equals(
                    currentState.Templates[i].Id,
                    settings.DefaultTemplateId,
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
            await _configStore
                .UpdateSettingsAsync(settings with { DefaultTemplateId = templateId }, cancellationToken)
                .ConfigureAwait(false);
        }
    }

    private static SoftwareTemplateRecord BuildTemplateRecord(
        string templateId,
        string templateName,
        string description,
        string baseImageId,
        string templateVhdxPath,
        StagedTemplateGuestEnvironment staged,
        bool isSealedReadOnly)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        GuestEnvironmentLayout layout = staged.Layout;

        return new SoftwareTemplateRecord(
            Id: templateId,
            Name: templateName,
            Description: description,
            BaseImageId: baseImageId,
            VhdxPath: templateVhdxPath,
            InstalledSoftware: [],
            IsSealedReadOnly: isSealedReadOnly,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion,
            GuestUsername: staged.GuestUsername,
            ProtectedPasswordBase64: staged.ProtectedPasswordBase64,
            GuestAgentExecutablePath: layout.GuestAgentExecutablePath,
            GuestAgentServiceName: layout.GuestAgentServiceName,
            GuestRailTrackerPipeName: layout.GuestRailTrackerPipeName,
            GuestEtwSessionName: layout.GuestEtwSessionName,
            GuestVpnDirectory: layout.GuestVpnDirectory,
            GuestVpnTunnelExecutablePath: layout.GuestVpnTunnelExecutablePath,
            GuestVpnAdapterName: layout.GuestVpnAdapterName,
            GuestWinFspInstallDirectory: layout.GuestWinFspInstallDirectory,
            GuestComputerName: layout.GuestComputerName);
    }

    private void InvokeTemplateSealedCallbackBestEffort(SoftwareTemplateRecord template)
    {
        if (_onTemplateSealed is null)
        {
            return;
        }

        try
        {
            _onTemplateSealed(template);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTemplateSealedCallbackWarning(_logger, template.Id, ex);
        }
    }

    internal async Task DownloadWinFspWithHardenedRedirectsAsync(
        Uri initialUri,
        string destinationTempPath,
        string? callerSid,
        CancellationToken cancellationToken,
        bool allowLoopbackForTesting = false)
    {
        Uri currentUri = initialUri;
        HttpClient? activeClient = null;
        HttpResponseMessage? activeResponse = null;

        try
        {
            for (int hop = 0; hop <= MaxWinFspRedirects; hop++)
            {
                ValidateWinFspDownloadUri(currentUri, allowLoopbackForTesting);

                ServiceResolvedHostProxy resolvedProxy = _hostProxyResolver is not null
                    ? await _hostProxyResolver.ResolveForUserAsync(callerSid, currentUri, cancellationToken).ConfigureAwait(false)
                    : ServiceResolvedHostProxy.Direct;

                // Create a hop-scoped HttpClient with fixed proxy state so ConnectCallback
                // unambiguously knows whether each connection is via proxy or direct.
                activeClient = CreateHardenedWinFspHttpClient(resolvedProxy, allowLoopbackForTesting);
                using var request = new HttpRequestMessage(HttpMethod.Get, currentUri);
                activeResponse = await activeClient.SendAsync(
                    request,
                    HttpCompletionOption.ResponseHeadersRead,
                    cancellationToken).ConfigureAwait(false);

                if (IsRedirectStatusCode(activeResponse.StatusCode)
                    && activeResponse.Headers.Location is Uri location)
                {
                    Uri nextUri = location.IsAbsoluteUri
                        ? location
                        : new Uri(currentUri, location);

                    activeResponse.Dispose();
                    activeResponse = null;
                    activeClient.Dispose();
                    activeClient = null;

                    if (hop == MaxWinFspRedirects)
                    {
                        throw new HttpRequestException("Too many HTTP redirects while downloading WinFsp.");
                    }

                    ValidateWinFspDownloadUri(nextUri, allowLoopbackForTesting);
                    currentUri = nextUri;
                    continue;
                }

                break;
            }

            if (activeResponse is null)
            {
                throw new HttpRequestException("WinFsp download terminated without a final HTTP response.");
            }

            activeResponse.EnsureSuccessStatusCode();

            if (activeResponse.Content.Headers.ContentLength is long declaredLength
                && (declaredLength <= 0 || declaredLength > MaxWinFspInstallerBytes))
            {
                throw new InvalidDataException(
                    $"WinFsp download Content-Length ({declaredLength} bytes) is outside permitted bounds.");
            }

            await using Stream remoteStream = await activeResponse.Content
                .ReadAsStreamAsync(cancellationToken)
                .ConfigureAwait(false);
            await using var localFile = new FileStream(
                destinationTempPath,
                FileMode.Create,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 81920,
                FileOptions.Asynchronous | FileOptions.SequentialScan);

            byte[] buffer = new byte[81920];
            long totalRead = 0;
            while (true)
            {
                int read = await remoteStream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                totalRead += read;
                if (totalRead > MaxWinFspInstallerBytes)
                {
                    throw new InvalidDataException(
                        $"WinFsp download exceeded hard size limit ({MaxWinFspInstallerBytes} bytes).");
                }

                await localFile.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            }

            await localFile.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            activeResponse?.Dispose();
            activeClient?.Dispose();
        }
    }

    internal static void ValidateWinFspDownloadUri(Uri uri, bool allowLoopbackForTesting = false)
    {
        ArgumentNullException.ThrowIfNull(uri);

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new InvalidOperationException("WinFsp download URI must not embed credentials.");
        }

        if (allowLoopbackForTesting && HostProxyPolicy.IsLoopbackTarget(uri) && uri.Scheme is "http" or "https")
        {
            return;
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"WinFsp download URI '{uri}' must use HTTPS.");
        }

        if (!uri.IsDefaultPort)
        {
            throw new InvalidOperationException($"WinFsp download URI '{uri}' must use the default HTTPS port.");
        }

        for (int i = 0; i < s_allowedWinFspDownloadHosts.Length; i++)
        {
            if (string.Equals(uri.Host, s_allowedWinFspDownloadHosts[i], StringComparison.OrdinalIgnoreCase))
            {
                if (string.Equals(uri.Host, "github.com", StringComparison.OrdinalIgnoreCase)
                    && !uri.AbsolutePath.StartsWith("/winfsp/winfsp/releases/download/", StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException($"GitHub WinFsp download URI '{uri}' is outside the allowed repository path.");
                }

                return;
            }
        }

        throw new InvalidOperationException($"WinFsp download host '{uri.Host}' is not in the allowed host list.");
    }

    private static HttpClient CreateHardenedWinFspHttpClient(
        ServiceResolvedHostProxy resolvedProxy,
        bool allowLoopbackForTesting)
    {
        bool useProxy = resolvedProxy.ProxyUri is not null;
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            Credentials = null,
            DefaultProxyCredentials = null,
            PreAuthenticate = false,
            UseProxy = useProxy,
            Proxy = useProxy
                ? new WebProxy(resolvedProxy.ProxyUri!) { UseDefaultCredentials = false }
                : null,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
            ConnectTimeout = s_winFspConnectTimeout,
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            },
            ConnectCallback = (context, ct) => ConnectValidatedWinFspAsync(
                context,
                resolvedProxy,
                allowLoopbackForTesting,
                ct),
        };

        var client = new HttpClient(handler, disposeHandler: true)
        {
            Timeout = s_winFspDownloadTimeout,
        };
        client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("Sandvisor", "1.0"));
        return client;
    }

    private static async ValueTask<Stream> ConnectValidatedWinFspAsync(
        SocketsHttpConnectionContext context,
        ServiceResolvedHostProxy resolvedProxy,
        bool allowLoopbackForTesting,
        CancellationToken cancellationToken)
    {
        string connectHost = context.DnsEndPoint.Host;
        int connectPort = context.DnsEndPoint.Port;
        bool isProxyConnection = resolvedProxy.ProxyUri is not null;

        IPAddress[] rawAddresses = IPAddress.TryParse(connectHost.Trim('[', ']'), out IPAddress? literal)
            ? [literal]
            : await Dns.GetHostAddressesAsync(connectHost, cancellationToken).ConfigureAwait(false);

        ModelEndpointClass endpointClass = !isProxyConnection
            && allowLoopbackForTesting
            && HostProxyPolicy.IsLoopbackHost(connectHost)
            ? ModelEndpointClass.LoopbackLocal
            : ModelEndpointClass.CloudPublic;

        bool allowBenchmarkingFakeIp = !isProxyConnection
            && endpointClass == ModelEndpointClass.CloudPublic
            && !IPAddress.TryParse(connectHost.Trim('[', ']'), out _);

        IPAddress[] validatedAddresses = HardenedModelHttpHandler.ValidateResolvedAddresses(
            rawAddresses,
            endpointClass,
            isProxyConnection,
            allowPrivateLanGateway: isProxyConnection && resolvedProxy.AllowPrivateLanProxy,
            isHttps: true,
            allowBenchmarkingFakeIp: allowBenchmarkingFakeIp);

        Exception? lastException = null;
        for (int i = 0; i < validatedAddresses.Length; i++)
        {
            IPAddress ip = validatedAddresses[i];
            var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
            {
                NoDelay = true,
            };

            try
            {
                await socket.ConnectAsync(new IPEndPoint(ip, connectPort), cancellationToken).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException)
            {
                socket.Dispose();
                if (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }

                lastException = ex;
            }
        }

        throw new HttpRequestException(
            $"Unable to connect to validated WinFsp download endpoint '{connectHost}:{connectPort}'.",
            lastException);
    }

    private static bool IsRedirectStatusCode(HttpStatusCode statusCode) =>
        statusCode is HttpStatusCode.MovedPermanently
            or HttpStatusCode.Found
            or HttpStatusCode.SeeOther
            or HttpStatusCode.TemporaryRedirect
            or HttpStatusCode.PermanentRedirect;

    [LoggerMessage(
        EventId = 2401,
        Level = LogLevel.Debug,
        Message = "Created differencing VHDX for template {TemplateId} from base image {BaseImageId} at '{VhdxPath}'.")]
    private static partial void LogTemplateDiskCreated(
        ILogger logger,
        string templateId,
        string baseImageId,
        string vhdxPath);

    [LoggerMessage(
        EventId = 2402,
        Level = LogLevel.Information,
        Message = "Template {TemplateId} provisioned from base image {BaseImageId} (sealed={IsSealed}).")]
    private static partial void LogTemplateBuilt(
        ILogger logger,
        string templateId,
        string baseImageId,
        bool isSealed);

    [LoggerMessage(
        EventId = 2403,
        Level = LogLevel.Warning,
        Message = "Template build operation {OperationId} ('{TemplateName}') was canceled.")]
    private static partial void LogTemplateBuildCanceled(
        ILogger logger,
        string operationId,
        string templateName);

    [LoggerMessage(
        EventId = 2404,
        Level = LogLevel.Error,
        Message = "Template build operation {OperationId} ('{TemplateName}') failed.")]
    private static partial void LogTemplateBuildFailed(
        ILogger logger,
        string operationId,
        string templateName,
        Exception exception);

    [LoggerMessage(
        EventId = 2405,
        Level = LogLevel.Information,
        Message = "Downloading WinFsp installer from '{DownloadUrl}' to '{TargetPath}'.")]
    private static partial void LogDownloadingWinFsp(ILogger logger, string downloadUrl, string targetPath);

    [LoggerMessage(
        EventId = 2406,
        Level = LogLevel.Warning,
        Message = "Automatic WinFsp download from '{DownloadUrl}' failed; continuing without bundled WinFsp installer.")]
    private static partial void LogWinFspDownloadFailed(ILogger logger, string downloadUrl, Exception exception);

    [LoggerMessage(
        EventId = 2407,
        Level = LogLevel.Warning,
        Message = "WinFsp installer '{FilePath}' failed SHA-256 verification (expected={ExpectedSha256}, actual={ActualSha256}).")]
    private static partial void LogWinFspChecksumMismatch(
        ILogger logger,
        string filePath,
        string expectedSha256,
        string actualSha256);

    [LoggerMessage(
        EventId = 2408,
        Level = LogLevel.Information,
        Message = "Starting first-boot unattended specialization VM '{ComputeSystemId}' for template disk '{VhdxPath}'.")]
    private static partial void LogSpecializationStarting(ILogger logger, string computeSystemId, string vhdxPath);

    [LoggerMessage(
        EventId = 2409,
        Level = LogLevel.Information,
        Message = "Template specialization VM '{ComputeSystemId}' reached SandvisorGuestAgent; shutting down cleanly.")]
    private static partial void LogSpecializationAgentReady(ILogger logger, string computeSystemId);

    [LoggerMessage(
        EventId = 2410,
        Level = LogLevel.Warning,
        Message = "GuestAgent shutdown did not initiate for template specialization VM '{ComputeSystemId}'; falling back to HCS shutdown.")]
    private static partial void LogSpecializationGuestShutdownFallback(ILogger logger, string computeSystemId);

    [LoggerMessage(
        EventId = 2411,
        Level = LogLevel.Warning,
        Message = "Forcing termination of template specialization VM '{ComputeSystemId}' ({Reason}).")]
    private static partial void LogSpecializationShutdownForcedTerminate(
        ILogger logger,
        string computeSystemId,
        string reason);

    [LoggerMessage(
        EventId = 2412,
        Level = LogLevel.Warning,
        Message = "Post-seal notification callback failed for template '{TemplateId}'.")]
    private static partial void LogTemplateSealedCallbackWarning(
        ILogger logger,
        string templateId,
        Exception exception);

    [LoggerMessage(
        EventId = 2413,
        Level = LogLevel.Information,
        Message = "Baked first interactive Windows logon into template specialization VM '{ComputeSystemId}' (attempt={Attempt}).")]
    private static partial void LogSpecializationFirstLogonBaked(
        ILogger logger,
        string computeSystemId,
        int attempt);

    [LoggerMessage(
        EventId = 2414,
        Level = LogLevel.Warning,
        Message = "Skipped first-logon baking during template specialization VM '{ComputeSystemId}' ({Reason}); continuing clean shutdown.")]
    private static partial void LogSpecializationFirstLogonSkipped(
        ILogger logger,
        string computeSystemId,
        string reason);
}
