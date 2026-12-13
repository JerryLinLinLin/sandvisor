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

internal delegate Task<StagedTemplateGuestEnvironment> TemplateProvisioningHook(
    BaseImageRecord baseImage,
    string templateVhdxPath,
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

    private static readonly TimeSpan s_specializationTimeout = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan s_guestShutdownCommandTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_provisioningVmShutdownTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan s_cancelDrainTimeout = TimeSpan.FromSeconds(15);
    private static readonly HttpClient s_httpClient = CreateHttpClient();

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
    private readonly Lock _buildStateLock = new();
    private readonly HashSet<string> _deletingBaseImageIds = new(StringComparer.OrdinalIgnoreCase);

    private CancellationTokenSource? _activeBuildCts;
    private Task? _activeBuildTask;
    private string? _activeOperationId;
    private string? _activeBaseImageId;
    private bool _startingManualBuild;
    private bool _inlineProvisioningActive;
    private string? _inlineReservationId;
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
        Action<SoftwareTemplateRecord>? onTemplateSealed = null)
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
    }

    public bool HasCustomProvisioningHook => _provisioningHook is not null;

    public bool IsBuildRunning
    {
        get
        {
            lock (_buildStateLock)
            {
                return _startingManualBuild
                    || _inlineProvisioningActive
                    || _inlineReservationId is not null
                    || (_activeBuildTask is not null && !_activeBuildTask.IsCompleted);
            }
        }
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

    public bool TryReserveInlineProvisioning(string reservationId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reservationId);
        lock (_buildStateLock)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            if (_startingManualBuild
                || _inlineProvisioningActive
                || _inlineReservationId is not null
                || (_activeBuildTask is not null && !_activeBuildTask.IsCompleted))
            {
                return false;
            }

            _inlineReservationId = reservationId;
            return true;
        }
    }

    public void ReleaseInlineProvisioningReservation(string reservationId)
    {
        if (string.IsNullOrWhiteSpace(reservationId))
        {
            return;
        }

        lock (_buildStateLock)
        {
            if (string.Equals(_inlineReservationId, reservationId, StringComparison.Ordinal))
            {
                _inlineReservationId = null;
            }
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

    private bool IsBuildingOnBaseImageUnlocked(string trimmedBaseImageId)
    {
        bool active = _startingManualBuild
            || _inlineProvisioningActive
            || (_activeBuildTask is not null && !_activeBuildTask.IsCompleted);
        return active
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
        CancellationToken cancellationToken)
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
            return null;
        }
        catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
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
        CancellationToken cancellationToken)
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

            if (_startingManualBuild
                || _inlineProvisioningActive
                || _inlineReservationId is not null
                || (_activeBuildTask is not null && !_activeBuildTask.IsCompleted))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.TemplateBuildAlreadyRunning"),
                    TemplateBuildProgress: _latestBuildProgress);
            }

            if (_deletingBaseImageIds.Contains(trimmedBaseImageId))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageNotFound", trimmedBaseImageId));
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
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageNotFound", trimmedBaseImageId));
            }

            if (GuestEnvironmentCompatibility.IsBaseImageOutdated(baseImage))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageOutdated", baseImage.Name));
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
                    if (!_inlineProvisioningActive && (_activeBuildTask is null || _activeBuildTask.IsCompleted))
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

    public async Task<SoftwareTemplateRecord> ProvisionTemplateInlineAsync(
        BaseImageRecord baseImage,
        string? guestAgentBinaryPath,
        string? winFspMsiPath,
        Action<string, int, IReadOnlyList<string>?, bool> reportStep,
        CancellationToken cancellationToken,
        string? reservationId = null)
    {
        ArgumentNullException.ThrowIfNull(baseImage);
        ArgumentNullException.ThrowIfNull(reportStep);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        lock (_buildStateLock)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            bool hasMatchingReservation = !string.IsNullOrWhiteSpace(reservationId)
                && string.Equals(_inlineReservationId, reservationId, StringComparison.Ordinal);

            if (_startingManualBuild
                || _inlineProvisioningActive
                || (_inlineReservationId is not null && !hasMatchingReservation)
                || (_activeBuildTask is not null && !_activeBuildTask.IsCompleted))
            {
                throw new InvalidOperationException(
                    SandvisorLocalizer.Get("ServiceErr.TemplateBuildAlreadyRunning"));
            }

            if (_deletingBaseImageIds.Contains(baseImage.Id))
            {
                throw new InvalidOperationException(
                    SandvisorLocalizer.Format("ServiceErr.BaseImageNotFound", baseImage.Id));
            }

            _inlineProvisioningActive = true;
            _activeBaseImageId = baseImage.Id;
        }

        string operationId = Guid.NewGuid().ToString("N");
        string templateId = $"tpl-clean-{operationId[..8]}";
        string templateVhdxPath = Path.Combine(_configStore.TemplatesDirectory, $"{templateId}.vhdx");
        string workDir = Path.Combine(_configStore.CacheDirectory, $"{ProvisioningWorkDirPrefix}{operationId[..12]}");
        bool templatePersisted = false;

        try
        {
            _configStore.EnsureDirectoryStructure();

            SandvisorStateDocument currentState = await _configStore
                .GetStateAsync(cancellationToken)
                .ConfigureAwait(false);
            string templateName = BaseImageProvisioningService.ResolveCleanTemplateName(
                currentState.Templates,
                baseImage.Name);

            cancellationToken.ThrowIfCancellationRequested();
            reportStep("TemplateStep.CreatingDisk", 8, null, false);
            _vhdxManager.CreateDifferencingVhdx(templateVhdxPath, baseImage.VhdxPath);
            HostEnvironmentService.TryGrantVmGroupAccess(baseImage.VhdxPath, _logger);
            LogTemplateDiskCreated(_logger, templateId, baseImage.Id, templateVhdxPath);
            reportStep("TemplateStep.CreatingDiskDone", 12, null, true);

            StagedTemplateGuestEnvironment staged;
            if (_provisioningHook is not null)
            {
                staged = await _provisioningHook(
                    baseImage,
                    templateVhdxPath,
                    reportStep,
                    cancellationToken).ConfigureAwait(false);
            }
            else
            {
                string? resolvedGuestAgentPath = ResolveGuestAgentPath(guestAgentBinaryPath);
                if (string.IsNullOrWhiteSpace(resolvedGuestAgentPath) || !File.Exists(resolvedGuestAgentPath))
                {
                    throw new FileNotFoundException(
                        "Sandvisor.GuestAgent.exe was not found. Deploy Sandvisor.GuestAgent.exe alongside Sandvisor.Service.exe.",
                        resolvedGuestAgentPath);
                }

                reportStep("TemplateStep.PreparingWinFsp", 15, null, false);
                string? resolvedWinFspPath = await EnsureWinFspInstallerCachedAsync(
                    winFspMsiPath,
                    onDownloading: () => reportStep("TemplateStep.PreparingWinFsp", 18, null, false),
                    cancellationToken).ConfigureAwait(false);

                reportStep("TemplateStep.StagingGuest", 28, null, false);
                staged = await _baseImageBuilder.StageTemplateGuestEnvironmentAsync(
                    templateVhdxPath,
                    resolvedGuestAgentPath,
                    resolvedWinFspPath,
                    baseImage.Architecture,
                    baseImage.ImageLanguage,
                    cancellationToken).ConfigureAwait(false);
                reportStep("TemplateStep.StagingGuestDone", 40, null, true);

                Directory.CreateDirectory(workDir);
                await SpecializeTemplateDiskAsync(
                    templateVhdxPath,
                    templateName,
                    baseImage.Id,
                    workDir,
                    percent => reportStep("TemplateStep.SpecializingWindows", percent, null, false),
                    startPercent: 45,
                    endPercent: 88,
                    cancellationToken).ConfigureAwait(false);
                reportStep("TemplateStep.SpecializingWindowsDone", 90, null, true);
            }

            cancellationToken.ThrowIfCancellationRequested();
            reportStep("TemplateStep.Finalizing", 95, null, false);
            _vhdxManager.SetReadOnlyLock(templateVhdxPath, readOnly: true);
            HostEnvironmentService.TryGrantVmGroupAccess(templateVhdxPath, _logger);

            SoftwareTemplateRecord defaultTemplate = BuildTemplateRecord(
                templateId: templateId,
                templateName: templateName,
                description: $"Default template derived from {baseImage.Name}.",
                baseImageId: baseImage.Id,
                templateVhdxPath: templateVhdxPath,
                staged: staged,
                isSealedReadOnly: true);

            SoftwareTemplateRecord persistedTemplate = await _configStore
                .UpsertTemplateAsync(defaultTemplate, cancellationToken)
                .ConfigureAwait(false);
            templatePersisted = true;

            await EnsureDefaultTemplateSettingAsync(persistedTemplate.Id, cancellationToken).ConfigureAwait(false);
            LogTemplateBuilt(_logger, persistedTemplate.Id, baseImage.Id, persistedTemplate.IsSealedReadOnly);
            return persistedTemplate;
        }
        catch
        {
            if (!templatePersisted)
            {
                HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, templateVhdxPath, _logger);
                HostEnvironmentService.TryDeleteFileBestEffort(
                    Path.ChangeExtension(templateVhdxPath, ".vmgs"),
                    _logger);
            }

            throw;
        }
        finally
        {
            HostEnvironmentService.TryDeleteDirectoryBestEffort(workDir, _logger);
            lock (_buildStateLock)
            {
                _inlineProvisioningActive = false;
                if (!string.IsNullOrWhiteSpace(reservationId)
                    && string.Equals(_inlineReservationId, reservationId, StringComparison.Ordinal))
                {
                    _inlineReservationId = null;
                }

                if (!_startingManualBuild && (_activeBuildTask is null || _activeBuildTask.IsCompleted))
                {
                    _activeBaseImageId = null;
                }
            }
        }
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
            IReadOnlyList<string>? stageArgs = null,
            bool isCompleted = false,
            string? error = null)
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
                    IsCompleted: isCompleted,
                    ErrorMessage: error,
                    StageKey: stageKey,
                    StageArgs: stageArgs,
                    CompletedSteps: snapshot,
                    TargetName: templateName,
                    TargetId: templateId);
            }

            if (isCompleted)
            {
                bool succeeded = string.IsNullOrWhiteSpace(error);
                string titleKey = succeeded ? "Activity.TemplateBuildReady" : "Activity.TemplateBuildFailed";
                string completedTrace = succeeded
                    ? string.Create(
                        CultureInfo.InvariantCulture,
                        $"operationId={operationId}\ntemplateId={templateId}\nbaseImageId={baseImage.Id}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(templateVhdxPath)}\nvhdx={templateVhdxPath}")
                    : string.Create(
                        CultureInfo.InvariantCulture,
                        $"operationId={operationId}\ntemplateId={templateId}\nbaseImageId={baseImage.Id}\nerror={error}");
                _activityLog?.CompleteOperation(
                    buildActivityId,
                    succeeded ? ActivitySeverity.Success : ActivitySeverity.Error,
                    SandvisorLocalizer.Format(titleKey, templateName),
                    succeeded ? stage : error,
                    titleKey: titleKey,
                    titleArgs: [templateName],
                    detailKey: succeeded ? stageKey : null,
                    detailArgs: succeeded ? stageArgs : null,
                    diagnosticTrace: completedTrace);
            }
            else
            {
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
        }

        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            _configStore.EnsureDirectoryStructure();

            // Step 1: Create differencing VHDX backed by the read-only pure BaseImage VHDX.
            ReportProgress("TemplateStep.CreatingDisk", 8);
            _vhdxManager.CreateDifferencingVhdx(templateVhdxPath, baseImage.VhdxPath);
            HostEnvironmentService.TryGrantVmGroupAccess(baseImage.VhdxPath, _logger);
            LogTemplateDiskCreated(_logger, templateId, baseImage.Id, templateVhdxPath);
            AddCompletedStep("TemplateStep.CreatingDiskDone");

            // Steps 2-4: WinFsp cache -> stage randomized guest layout -> first-boot AirGapped specialization VM.
            StagedTemplateGuestEnvironment staged;
            if (_provisioningHook is not null)
            {
                staged = await _provisioningHook(
                    baseImage,
                    templateVhdxPath,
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
                    cancellationToken).ConfigureAwait(false);

                ReportProgress("TemplateStep.StagingGuest", 28);
                staged = await _baseImageBuilder.StageTemplateGuestEnvironmentAsync(
                    templateVhdxPath,
                    guestAgentPath!,
                    winFspPath,
                    baseImage.Architecture,
                    baseImage.ImageLanguage,
                    cancellationToken).ConfigureAwait(false);
                AddCompletedStep("TemplateStep.StagingGuestDone");

                Directory.CreateDirectory(workDir);
                await SpecializeTemplateDiskAsync(
                    templateVhdxPath,
                    templateName,
                    baseImage.Id,
                    workDir,
                    percent => ReportProgress("TemplateStep.SpecializingWindows", percent),
                    startPercent: 45,
                    endPercent: 88,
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

            lock (_buildStateLock)
            {
                _lastBuiltTemplate = template;
            }

            AddCompletedStep("TemplateStep.Ready");
            ReportProgress("TemplateStep.Ready", 100, isCompleted: true);
            LogTemplateBuilt(_logger, template.Id, baseImage.Id, template.IsSealedReadOnly);
            InvokeTemplateSealedCallbackBestEffort(template);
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

            string canceledText = SandvisorLocalizer.Get("BuildStep.Canceled");
            ReportProgress("BuildStep.Canceled", 100, isCompleted: true, error: canceledText);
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
            ReportProgress("BuildStep.Failed", 100, isCompleted: true, error: ex.Message);
        }
        finally
        {
            HostEnvironmentService.TryDeleteDirectoryBestEffort(workDir, _logger);
            lock (_buildStateLock)
            {
                if (string.Equals(_activeOperationId, operationId, StringComparison.Ordinal))
                {
                    _activeOperationId = null;
                    if (!_inlineProvisioningActive)
                    {
                        _activeBaseImageId = null;
                    }
                }
            }
        }
    }

    private async Task SpecializeTemplateDiskAsync(
        string templateVhdxPath,
        string templateName,
        string baseImageId,
        string workDir,
        Action<int> reportPercent,
        int startPercent,
        int endPercent,
        CancellationToken cancellationToken)
    {
        reportPercent(startPercent);

        Guid vmGuid = Guid.NewGuid();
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
                hostGpus: null,
                restoreSaveStatePath: null,
                templateSystemId: null,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            HcsSystemProperties props = await _hcsComputeManager
                .QueryPropertiesAsync(systemHandle, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            Guid runtimeVmId = props.RuntimeId != Guid.Empty ? props.RuntimeId : vmGuid;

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

                int shuttingDownPercent = Math.Max(bootStartedPercent, endPercent - 4);
                reportPercent(shuttingDownPercent);
                LogSpecializationAgentReady(_logger, computeSystemId);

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

            HostEnvironmentService.TryDeleteFileBestEffort(provisioningVmgsPath, _logger);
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
}
