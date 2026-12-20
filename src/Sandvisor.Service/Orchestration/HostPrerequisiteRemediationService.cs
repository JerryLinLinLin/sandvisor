using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Orchestration;

internal sealed record HostProcessExecutionResult(
    int ExitCode,
    string StandardOutput,
    string StandardError,
    bool TimedOut = false,
    Task<int?>? DetachedExitTask = null);

internal interface IHostRemediationExecutor
{
    Task<HostProcessExecutionResult> RunDismEnableVirtualMachinePlatformAsync(
        Action<double> onPercentUpdate,
        CancellationToken timeoutToken);

    Task<HostProcessExecutionResult> RunBcdeditEnableHypervisorAsync(CancellationToken timeoutToken);

    void SetServiceStartType(string serviceName, uint startType);

    bool TryStartServiceBestEffort(string serviceName);

    void InitiatePlannedSystemRestart(string? message);
}

internal sealed record HostRemediationStartResult(
    bool Started,
    string? ErrorMessage,
    HostRemediationProgress? Progress);

internal sealed record HostRestartResult(
    bool Succeeded,
    string? ErrorMessage);

/// <summary>
/// Strictly whitelisted host environment remediation coordinator running inside <c>Sandvisor.Service</c>.
/// Executes only hardcoded <c>System32\dism.exe</c> (VirtualMachinePlatform), <c>System32\bcdedit.exe</c>
/// (<c>hypervisorlaunchtype auto</c>), direct Win32 <c>ChangeServiceConfigW</c> service re-enablement,
/// and graceful planned restarts via <c>InitiateSystemShutdownExW</c>.
/// </summary>
internal sealed partial class HostPrerequisiteRemediationService : IAsyncDisposable
{
    private const int ExitCodeRebootRequired = 3010;
    private const int ExitCodeRebootRequiredPendingUpdate = 3017;
    private const int ExitCodeSourceFilesNotFound = unchecked((int)0x800F081F);
    private const int ExitCodeWsusPolicyBlocked = unchecked((int)0x800F0954);
    private const int ExitCodeComponentServicingBusy = unchecked((int)0x800F0806);

    private static readonly TimeSpan s_dismTimeout = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan s_bcdeditTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan s_disposeWaitGrace = TimeSpan.FromSeconds(5);

    private readonly string _dataRootPath;
    private readonly ActivityLogStore _activityLog;
    private readonly ILogger _logger;
    private readonly IHostPrerequisiteProbe? _probe;
    private readonly IHostRemediationExecutor _executor;
    private readonly Func<HostPrerequisiteReport, bool, Task>? _onReportUpdated;
    private readonly SemaphoreSlim _runGate = new(1, 1);
    private readonly Lock _stateLock = new();

    private HostRemediationProgress? _latestProgress;
    private Task? _activeTask;
    private Task? _detachedDismTask;
    private int _isRunning;
    private int _detachedDismCount;
    private bool _gateHeld;
    private bool _activeTaskRunning;
    private bool _disposed;
    private bool _gateDisposed;

    public HostPrerequisiteRemediationService(
        string dataRootPath,
        ActivityLogStore activityLog,
        ILogger? logger = null,
        IHostPrerequisiteProbe? probe = null,
        IHostRemediationExecutor? executor = null,
        Func<HostPrerequisiteReport, bool, Task>? onReportUpdated = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataRootPath);
        ArgumentNullException.ThrowIfNull(activityLog);

        _dataRootPath = dataRootPath;
        _activityLog = activityLog;
        _logger = logger ?? NullLogger.Instance;
        _probe = probe;
        _executor = executor ?? new WindowsHostRemediationExecutor();
        _onReportUpdated = onReportUpdated;
    }

    public bool IsRemediationInProgress =>
        Volatile.Read(ref _isRunning) != 0 || Volatile.Read(ref _detachedDismCount) > 0;

    public HostRemediationProgress? GetLatestProgress()
    {
        lock (_stateLock)
        {
            return _latestProgress;
        }
    }

    public HostRemediationStartResult StartRemediation(HostRemediationActions? requestedActions)
    {
        lock (_stateLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            if (_gateHeld
                || Volatile.Read(ref _detachedDismCount) > 0
                || _gateDisposed
                || !_runGate.Wait(0))
            {
                return new HostRemediationStartResult(
                    Started: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.HostRemediationAlreadyRunning"),
                    Progress: _latestProgress);
            }

            _gateHeld = true;
        }

        bool handoffToBackground = false;
        try
        {
            if (requestedActions.HasValue
                && (requestedActions.Value & ~HostPrerequisiteEvaluator.AllValidRemediationActions) != 0)
            {
                return new HostRemediationStartResult(
                    Started: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.HostRemediationNoActions"),
                    Progress: null);
            }

            HostRemediationActions effectiveActions = requestedActions is { } explicitActions
                && explicitActions != HostRemediationActions.None
                    ? explicitActions
                    : HostPrerequisiteEvaluator.Evaluate(_dataRootPath, probe: _probe).AggregatedRemediationActions;

            if (effectiveActions == HostRemediationActions.None)
            {
                return new HostRemediationStartResult(
                    Started: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.HostRemediationNoActions"),
                    Progress: null);
            }

            string operationId = Guid.NewGuid().ToString("N");
            (string initialStageKey, int initialPercent) = GetInitialStage(effectiveActions);
            var completedSteps = new List<BuildStepProgress>
            {
                new(
                    StepKey: "RemediationStep.AdminAuthorized",
                    Label: SandvisorLocalizer.Get("RemediationStep.AdminAuthorized")),
            };

            var initialProgress = new HostRemediationProgress(
                OperationId: operationId,
                IsRunning: true,
                IsCompleted: false,
                Succeeded: false,
                RequiresReboot: false,
                RecoveredWithoutReboot: false,
                PercentComplete: initialPercent,
                Stage: SandvisorLocalizer.Get(initialStageKey),
                StageKey: initialStageKey,
                CompletedSteps: [.. completedSteps]);

            lock (_stateLock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);

                _latestProgress = initialProgress;
                Volatile.Write(ref _isRunning, 1);
                _activeTaskRunning = true;
                _activeTask = Task.Run(
                    () => ExecuteRemediationAsync(operationId, effectiveActions, completedSteps));
                handoffToBackground = true;
            }

            return new HostRemediationStartResult(
                Started: true,
                ErrorMessage: null,
                Progress: initialProgress);
        }
        finally
        {
            if (!handoffToBackground)
            {
                lock (_stateLock)
                {
                    ReleaseRunGateLocked();
                }
            }
        }
    }

    public HostRestartResult RequestSystemRestart(bool isHostRebootPending)
    {
        lock (_stateLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            if (_gateHeld || IsRemediationInProgress)
            {
                return new HostRestartResult(
                    Succeeded: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.HostRemediationAlreadyRunning"));
            }
        }

        if (!isHostRebootPending)
        {
            return new HostRestartResult(
                Succeeded: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.HostRestartNotPending"));
        }

        try
        {
            _executor.InitiatePlannedSystemRestart(SandvisorLocalizer.Get("RemediationStep.RestartRequired"));
            LogPlannedRestartRequested(_logger);
            return new HostRestartResult(Succeeded: true, ErrorMessage: null);
        }
        catch (Win32Exception ex)
        {
            LogPlannedRestartFailed(_logger, ex);
            return new HostRestartResult(
                Succeeded: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.HostRestartFailed", ex.Message));
        }
    }

    public async ValueTask DisposeAsync()
    {
        Task? runningTask;
        Task? detachedTask;
        lock (_stateLock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            runningTask = _activeTask;
            detachedTask = _detachedDismTask;
        }

        if (runningTask is not null && !runningTask.IsCompleted)
        {
            // Never kill an active DISM CBS transaction mid-commit; allow a brief graceful wait.
            await Task.WhenAny(runningTask, Task.Delay(s_disposeWaitGrace)).ConfigureAwait(false);
        }

        lock (_stateLock)
        {
            detachedTask = _detachedDismTask;
        }

        if (detachedTask is not null && !detachedTask.IsCompleted)
        {
            await Task.WhenAny(detachedTask, Task.Delay(s_disposeWaitGrace)).ConfigureAwait(false);
        }

        lock (_stateLock)
        {
            TryDisposeRunGateLocked();
        }
    }

    internal static async Task<string> ReadDismOutputAsync(
        TextReader reader,
        Action<double> onPercentUpdate,
        CancellationToken cancellationToken)
    {
        var outputLog = new StringBuilder();
        char[] readBuffer = new char[256];
        var segment = new StringBuilder();
        double lastReported = -1;

        while (true)
        {
            int read;
            try
            {
                read = await reader
                    .ReadAsync(readBuffer.AsMemory(0, readBuffer.Length), cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or IOException)
            {
                break;
            }

            if (read == 0)
            {
                break;
            }

            for (int i = 0; i < read; i++)
            {
                char ch = readBuffer[i];
                if (ch is '\r' or '\n')
                {
                    if (segment.Length > 0)
                    {
                        string text = segment.ToString();
                        segment.Clear();
                        outputLog.AppendLine(text);

                        if (TryParseDismProgressPercent(text, out double percent)
                            && Math.Abs(percent - lastReported) >= 1.0)
                        {
                            lastReported = percent;
                            onPercentUpdate(percent);
                        }
                    }
                }
                else
                {
                    segment.Append(ch);
                }
            }
        }

        if (segment.Length > 0)
        {
            string tail = segment.ToString();
            outputLog.AppendLine(tail);
            if (TryParseDismProgressPercent(tail, out double percent)
                && Math.Abs(percent - lastReported) >= 1.0)
            {
                onPercentUpdate(percent);
            }
        }

        return outputLog.ToString();
    }

    internal static bool TryParseDismProgressPercent(string text, out double percent)
    {
        percent = 0;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        Match match = DismProgressRegex().Match(text);
        if (!match.Success)
        {
            return false;
        }

        return double.TryParse(
            match.Groups[1].Value,
            NumberStyles.Float,
            CultureInfo.InvariantCulture,
            out percent)
            && percent is >= 0 and <= 100;
    }

    private async Task ExecuteRemediationAsync(
        string operationId,
        HostRemediationActions actions,
        List<BuildStepProgress> completedSteps)
    {
        LogRemediationStarted(_logger, operationId, actions);
        _activityLog.Record(
            ActivityCategory.System,
            ActivitySeverity.Info,
            SandvisorLocalizer.Get("Activity.HostRemediationStarted"),
            actions.ToString(),
            titleKey: "Activity.HostRemediationStarted",
            diagnosticTrace: $"operationId={operationId}\nactions={actions}");

        bool requiresReboot = false;
        Task<int?>? detachedDismExitTask = null;
        try
        {
            if (actions.HasFlag(HostRemediationActions.EnableVirtualMachinePlatform))
            {
                UpdateProgress(
                    operationId,
                    isRunning: true,
                    isCompleted: false,
                    succeeded: false,
                    requiresReboot: false,
                    recoveredWithoutReboot: false,
                    percentComplete: 10,
                    stageKey: "RemediationStep.EnablingVmp",
                    stageArgs: null,
                    completedSteps: completedSteps);

                using var dismTimeoutCts = new CancellationTokenSource(s_dismTimeout);
                HostProcessExecutionResult dismResult = await _executor
                    .RunDismEnableVirtualMachinePlatformAsync(
                        percent =>
                        {
                            int scaled = Math.Clamp(10 + (int)Math.Round(percent * 0.65), 10, 75);
                            string pctText = ((int)Math.Round(percent)).ToString(CultureInfo.InvariantCulture);
                            UpdateProgress(
                                operationId,
                                isRunning: true,
                                isCompleted: false,
                                succeeded: false,
                                requiresReboot: false,
                                recoveredWithoutReboot: false,
                                percentComplete: scaled,
                                stageKey: "RemediationStep.EnablingVmpPercent",
                                stageArgs: [pctText],
                                completedSteps: completedSteps);
                        },
                        dismTimeoutCts.Token)
                    .ConfigureAwait(false);

                if (dismResult.TimedOut)
                {
                    detachedDismExitTask = dismResult.DetachedExitTask;
                    await FailRemediationAsync(
                            operationId,
                            completedSteps,
                            SandvisorLocalizer.Get("RemediationErr.DismTimedOut"),
                            errorCode: "DISM_TIMEOUT",
                            diagnosticDetail: $"dism timed out after {s_dismTimeout.TotalMinutes:F0}m",
                            requiresReboot: requiresReboot,
                            rebootMarkerReason: actions.ToString())
                        .ConfigureAwait(false);
                    return;
                }

                if (dismResult.ExitCode == ExitCodeRebootRequired)
                {
                    requiresReboot = true;
                    // Persist the boot-session marker immediately so any subsequent step failure
                    // never drops the committed CBS reboot requirement.
                    HostPrerequisiteEvaluator.WriteRebootPendingMarker(
                        _dataRootPath,
                        reason: actions.ToString(),
                        probe: _probe);
                }
                else if (dismResult.ExitCode != 0)
                {
                    (string errorMessage, string errorCode) = MapDismFailure(dismResult.ExitCode);
                    await FailRemediationAsync(
                            operationId,
                            completedSteps,
                            errorMessage,
                            errorCode: errorCode,
                            diagnosticDetail: $"dism exitCode={dismResult.ExitCode} (0x{dismResult.ExitCode:X8})",
                            requiresReboot: requiresReboot,
                            rebootMarkerReason: actions.ToString())
                        .ConfigureAwait(false);
                    return;
                }

                completedSteps.Add(new BuildStepProgress(
                    StepKey: "RemediationStep.EnabledVmp",
                    Label: SandvisorLocalizer.Get("RemediationStep.EnabledVmp")));
            }

            if (actions.HasFlag(HostRemediationActions.EnableHypervisorAutoLaunch))
            {
                UpdateProgress(
                    operationId,
                    isRunning: true,
                    isCompleted: false,
                    succeeded: false,
                    requiresReboot: requiresReboot,
                    recoveredWithoutReboot: false,
                    percentComplete: 80,
                    stageKey: "RemediationStep.ConfiguringHypervisor",
                    stageArgs: null,
                    completedSteps: completedSteps);

                using var bcdTimeoutCts = new CancellationTokenSource(s_bcdeditTimeout);
                HostProcessExecutionResult bcdResult = await _executor
                    .RunBcdeditEnableHypervisorAsync(bcdTimeoutCts.Token)
                    .ConfigureAwait(false);

                if (bcdResult.TimedOut || bcdResult.ExitCode != 0)
                {
                    string codeStr = bcdResult.TimedOut
                        ? "TIMEOUT"
                        : FormatExitCode(bcdResult.ExitCode);
                    await FailRemediationAsync(
                            operationId,
                            completedSteps,
                            SandvisorLocalizer.Format("RemediationErr.BcdeditFailed", codeStr),
                            errorCode: bcdResult.TimedOut ? "BCDEDIT_TIMEOUT" : $"BCDEDIT_{bcdResult.ExitCode}",
                            diagnosticDetail: $"bcdedit exitCode={bcdResult.ExitCode} timedOut={bcdResult.TimedOut}",
                            requiresReboot: requiresReboot,
                            rebootMarkerReason: actions.ToString())
                        .ConfigureAwait(false);
                    return;
                }

                requiresReboot = true;
                HostPrerequisiteEvaluator.WriteRebootPendingMarker(
                    _dataRootPath,
                    reason: actions.ToString(),
                    probe: _probe);
                completedSteps.Add(new BuildStepProgress(
                    StepKey: "RemediationStep.ConfiguredHypervisor",
                    Label: SandvisorLocalizer.Get("RemediationStep.ConfiguredHypervisor")));
            }

            bool hasServiceActions = actions.HasFlag(HostRemediationActions.EnableVmComputeService)
                || actions.HasFlag(HostRemediationActions.EnableHnsService)
                || actions.HasFlag(HostRemediationActions.EnableBfeService)
                || actions.HasFlag(HostRemediationActions.EnableSharedAccessService);

            if (hasServiceActions)
            {
                UpdateProgress(
                    operationId,
                    isRunning: true,
                    isCompleted: false,
                    succeeded: false,
                    requiresReboot: requiresReboot,
                    recoveredWithoutReboot: false,
                    percentComplete: 88,
                    stageKey: "RemediationStep.ConfiguringServices",
                    stageArgs: null,
                    completedSteps: completedSteps);

                (string? failedService, string? serviceError) = ApplyServiceStartTypeActions(actions, requiresReboot);
                if (failedService is not null)
                {
                    await FailRemediationAsync(
                            operationId,
                            completedSteps,
                            SandvisorLocalizer.Format("RemediationErr.ServiceConfigFailed", failedService, serviceError ?? string.Empty),
                            errorCode: "SCM_CONFIG_FAILED",
                            diagnosticDetail: $"service={failedService} error={serviceError}",
                            requiresReboot: requiresReboot,
                            rebootMarkerReason: actions.ToString())
                        .ConfigureAwait(false);
                    return;
                }

                completedSteps.Add(new BuildStepProgress(
                    StepKey: "RemediationStep.ConfiguredServices",
                    Label: SandvisorLocalizer.Get("RemediationStep.ConfiguredServices")));
            }

            UpdateProgress(
                operationId,
                isRunning: true,
                isCompleted: false,
                succeeded: false,
                requiresReboot: requiresReboot,
                recoveredWithoutReboot: false,
                percentComplete: 95,
                stageKey: "RemediationStep.VerifyingEnvironment",
                stageArgs: null,
                completedSteps: completedSteps);

            if (requiresReboot)
            {
                HostPrerequisiteEvaluator.WriteRebootPendingMarker(
                    _dataRootPath,
                    reason: actions.ToString(),
                    probe: _probe);
            }

            HostPrerequisiteReport updatedReport = HostPrerequisiteEvaluator.Evaluate(_dataRootPath, probe: _probe);
            bool effectiveRequiresReboot = requiresReboot || updatedReport.IsRebootPending;
            bool recoveredWithoutReboot = !effectiveRequiresReboot && updatedReport.IsRuntimeReady;

            if (_onReportUpdated is not null)
            {
                await _onReportUpdated(updatedReport, recoveredWithoutReboot).ConfigureAwait(false);
            }

            string finalStageKey = effectiveRequiresReboot
                ? "RemediationStep.RestartRequired"
                : "RemediationStep.Ready";

            UpdateProgress(
                operationId,
                isRunning: false,
                isCompleted: true,
                succeeded: true,
                requiresReboot: effectiveRequiresReboot,
                recoveredWithoutReboot: recoveredWithoutReboot,
                percentComplete: 100,
                stageKey: finalStageKey,
                stageArgs: null,
                completedSteps: completedSteps,
                updatedReport: updatedReport);

            LogRemediationCompleted(_logger, operationId, effectiveRequiresReboot, recoveredWithoutReboot);
            string activityKey = effectiveRequiresReboot
                ? "Activity.HostRemediationCompletedReboot"
                : "Activity.HostRemediationCompletedHot";
            _activityLog.Record(
                ActivityCategory.System,
                ActivitySeverity.Success,
                SandvisorLocalizer.Get(activityKey),
                null,
                titleKey: activityKey,
                diagnosticTrace: $"operationId={operationId}\nrequiresReboot={effectiveRequiresReboot}\nrecoveredWithoutReboot={recoveredWithoutReboot}\nruntimeReady={updatedReport.IsRuntimeReady}");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogRemediationFailed(_logger, operationId, ex.Message, ex);
            await FailRemediationAsync(
                    operationId,
                    completedSteps,
                    ex.Message,
                    errorCode: "REMEDIATION_EXCEPTION",
                    diagnosticDetail: $"{ex.GetType().Name}: {ex.Message}",
                    requiresReboot: requiresReboot,
                    rebootMarkerReason: actions.ToString())
                .ConfigureAwait(false);
        }
        finally
        {
            lock (_stateLock)
            {
                _activeTaskRunning = false;
                _activeTask = null;

                if (detachedDismExitTask is not null)
                {
                    // Increment _detachedDismCount BEFORE clearing _isRunning so lock-free readers
                    // of IsRemediationInProgress can never observe a transient false gap.
                    Interlocked.Increment(ref _detachedDismCount);
                    Volatile.Write(ref _isRunning, 0);
                    Task<int?> pendingExit = detachedDismExitTask;
                    string detachedReason = actions.ToString();
                    _detachedDismTask = Task.Run(() => ObserveDetachedDismExitAsync(pendingExit, detachedReason));
                }
                else
                {
                    Volatile.Write(ref _isRunning, 0);
                    ReleaseRunGateLocked();
                }
            }
        }
    }

    private async Task ObserveDetachedDismExitAsync(Task<int?> detachedExitTask, string reason)
    {
        int? exitCode = null;
        try
        {
            exitCode = await detachedExitTask.ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogRemediationFailed(_logger, "detached-dism", ex.Message, ex);
        }

        try
        {
            if (exitCode == ExitCodeRebootRequired)
            {
                HostPrerequisiteEvaluator.WriteRebootPendingMarker(
                    _dataRootPath,
                    reason: reason,
                    probe: _probe);
            }

            bool isDisposed;
            lock (_stateLock)
            {
                isDisposed = _disposed;
            }

            if (!isDisposed)
            {
                HostPrerequisiteReport refreshed = HostPrerequisiteEvaluator.Evaluate(_dataRootPath, probe: _probe);
                if (_onReportUpdated is not null)
                {
                    await _onReportUpdated(refreshed, false).ConfigureAwait(false);
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogRemediationFailed(_logger, "detached-dism", ex.Message, ex);
        }
        finally
        {
            lock (_stateLock)
            {
                if (Interlocked.Decrement(ref _detachedDismCount) == 0)
                {
                    _detachedDismTask = null;
                }

                ReleaseRunGateLocked();
            }
        }
    }

    private void ReleaseRunGateLocked()
    {
        if (_gateHeld)
        {
            _gateHeld = false;
            if (!_gateDisposed)
            {
                _runGate.Release();
            }
        }

        TryDisposeRunGateLocked();
    }

    private void TryDisposeRunGateLocked()
    {
        if (_disposed
            && !_gateDisposed
            && !_gateHeld
            && !_activeTaskRunning
            && Volatile.Read(ref _detachedDismCount) == 0)
        {
            _gateDisposed = true;
            _runGate.Dispose();
        }
    }

    private (string? FailedService, string? ErrorMessage) ApplyServiceStartTypeActions(
        HostRemediationActions actions,
        bool requiresReboot)
    {
        ReadOnlySpan<(HostRemediationActions Flag, string ServiceName, uint StartType)> targets =
        [
            (HostRemediationActions.EnableVmComputeService, "vmcompute", Advapi32ServiceConfig.ServiceDemandStart),
            (HostRemediationActions.EnableHnsService, "hns", Advapi32ServiceConfig.ServiceDemandStart),
            (HostRemediationActions.EnableBfeService, "BFE", Advapi32ServiceConfig.ServiceAutoStart),
            (HostRemediationActions.EnableSharedAccessService, "SharedAccess", Advapi32ServiceConfig.ServiceDemandStart),
        ];

        for (int i = 0; i < targets.Length; i++)
        {
            (HostRemediationActions flag, string serviceName, uint startType) = targets[i];
            if (!actions.HasFlag(flag))
            {
                continue;
            }

            try
            {
                _executor.SetServiceStartType(serviceName, startType);
            }
            catch (Win32Exception ex)
            {
                return (serviceName, ex.Message);
            }

            if (!requiresReboot && flag == HostRemediationActions.EnableBfeService)
            {
                try
                {
                    _ = _executor.TryStartServiceBestEffort(serviceName);
                }
                catch (Win32Exception ex)
                {
                    LogRemediationFailed(_logger, "service-start", $"Best-effort start of {serviceName} failed: {ex.Message}", ex);
                }
            }
        }

        return (null, null);
    }

    private async Task FailRemediationAsync(
        string operationId,
        List<BuildStepProgress> completedSteps,
        string errorMessage,
        string errorCode,
        string diagnosticDetail,
        bool requiresReboot = false,
        string? rebootMarkerReason = null)
    {
        if (requiresReboot)
        {
            HostPrerequisiteEvaluator.WriteRebootPendingMarker(
                _dataRootPath,
                reason: rebootMarkerReason ?? errorCode,
                probe: _probe);
        }

        HostPrerequisiteReport refreshedReport = HostPrerequisiteEvaluator.Evaluate(_dataRootPath, probe: _probe);
        if (_onReportUpdated is not null)
        {
            try
            {
                await _onReportUpdated(refreshedReport, false).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                LogRemediationFailed(_logger, operationId, ex.Message, ex);
            }
        }

        UpdateProgress(
            operationId,
            isRunning: false,
            isCompleted: true,
            succeeded: false,
            requiresReboot: requiresReboot || refreshedReport.IsRebootPending,
            recoveredWithoutReboot: false,
            percentComplete: 0,
            stageKey: "Activity.HostRemediationFailed",
            stageArgs: null,
            completedSteps: completedSteps,
            errorMessage: errorMessage,
            errorCode: errorCode,
            updatedReport: refreshedReport);

        LogRemediationFailed(_logger, operationId, diagnosticDetail, null);
        _activityLog.Record(
            ActivityCategory.System,
            ActivitySeverity.Error,
            SandvisorLocalizer.Get("Activity.HostRemediationFailed"),
            errorMessage,
            titleKey: "Activity.HostRemediationFailed",
            diagnosticTrace: $"operationId={operationId}\nerrorCode={errorCode}\ndetail={diagnosticDetail}");
    }

    private void UpdateProgress(
        string operationId,
        bool isRunning,
        bool isCompleted,
        bool succeeded,
        bool requiresReboot,
        bool recoveredWithoutReboot,
        int percentComplete,
        string stageKey,
        IReadOnlyList<string>? stageArgs,
        List<BuildStepProgress> completedSteps,
        string? errorMessage = null,
        string? errorCode = null,
        HostPrerequisiteReport? updatedReport = null)
    {
        string stageText = stageArgs is { Count: > 0 }
            ? SandvisorLocalizer.Format(stageKey, [.. stageArgs])
            : SandvisorLocalizer.Get(stageKey);

        var snapshot = new HostRemediationProgress(
            OperationId: operationId,
            IsRunning: isRunning,
            IsCompleted: isCompleted,
            Succeeded: succeeded,
            RequiresReboot: requiresReboot,
            RecoveredWithoutReboot: recoveredWithoutReboot,
            PercentComplete: percentComplete,
            Stage: stageText,
            StageKey: stageKey,
            StageArgs: stageArgs is { Count: > 0 } ? [.. stageArgs] : null,
            CompletedSteps: [.. completedSteps],
            ErrorMessage: errorMessage,
            ErrorCode: errorCode,
            UpdatedReport: updatedReport);

        lock (_stateLock)
        {
            _latestProgress = snapshot;
        }
    }

    private static (string StageKey, int Percent) GetInitialStage(HostRemediationActions actions)
    {
        if (actions.HasFlag(HostRemediationActions.EnableVirtualMachinePlatform))
        {
            return ("RemediationStep.EnablingVmp", 5);
        }

        if (actions.HasFlag(HostRemediationActions.EnableHypervisorAutoLaunch))
        {
            return ("RemediationStep.ConfiguringHypervisor", 15);
        }

        return ("RemediationStep.ConfiguringServices", 25);
    }

    private static (string ErrorMessage, string ErrorCode) MapDismFailure(int exitCode)
    {
        return exitCode switch
        {
            ExitCodeRebootRequiredPendingUpdate => (
                SandvisorLocalizer.Get("RemediationErr.PendingWindowsUpdateReboot"),
                "DISM_3017"),
            ExitCodeSourceFilesNotFound or ExitCodeWsusPolicyBlocked => (
                SandvisorLocalizer.Format("RemediationErr.SourceFilesUnavailable", FormatExitCode(exitCode)),
                string.Create(CultureInfo.InvariantCulture, $"DISM_0x{unchecked((uint)exitCode):X8}")),
            ExitCodeComponentServicingBusy => (
                SandvisorLocalizer.Format("RemediationErr.ComponentServicingBusy", FormatExitCode(exitCode)),
                string.Create(CultureInfo.InvariantCulture, $"DISM_0x{unchecked((uint)exitCode):X8}")),
            _ => (
                SandvisorLocalizer.Format("RemediationErr.DismFailed", FormatExitCode(exitCode)),
                string.Create(CultureInfo.InvariantCulture, $"DISM_{FormatExitCode(exitCode)}")),
        };
    }

    private static string FormatExitCode(int exitCode)
    {
        return exitCode is < 0 or > 0xFFFF
            ? string.Create(CultureInfo.InvariantCulture, $"0x{unchecked((uint)exitCode):X8}")
            : exitCode.ToString(CultureInfo.InvariantCulture);
    }

    [GeneratedRegex(@"(\d+(?:\.\d+)?)\s*%", RegexOptions.CultureInvariant)]
    private static partial Regex DismProgressRegex();

    [LoggerMessage(
        EventId = 2060,
        Level = LogLevel.Information,
        Message = "Starting host prerequisite remediation (operationId={OperationId}, actions={Actions}).")]
    private static partial void LogRemediationStarted(ILogger logger, string operationId, HostRemediationActions actions);

    [LoggerMessage(
        EventId = 2061,
        Level = LogLevel.Information,
        Message = "Host prerequisite remediation completed (operationId={OperationId}, requiresReboot={RequiresReboot}, recoveredWithoutReboot={RecoveredWithoutReboot}).")]
    private static partial void LogRemediationCompleted(
        ILogger logger,
        string operationId,
        bool requiresReboot,
        bool recoveredWithoutReboot);

    [LoggerMessage(
        EventId = 2062,
        Level = LogLevel.Warning,
        Message = "Host prerequisite remediation failed (operationId={OperationId}, detail={Detail}).")]
    private static partial void LogRemediationFailed(ILogger logger, string operationId, string detail, Exception? exception);

    [LoggerMessage(
        EventId = 2063,
        Level = LogLevel.Information,
        Message = "Initiated planned Windows restart after host prerequisite remediation.")]
    private static partial void LogPlannedRestartRequested(ILogger logger);

    [LoggerMessage(
        EventId = 2064,
        Level = LogLevel.Warning,
        Message = "Failed to initiate planned Windows restart.")]
    private static partial void LogPlannedRestartFailed(ILogger logger, Exception exception);

    private sealed class WindowsHostRemediationExecutor : IHostRemediationExecutor
    {
        public async Task<HostProcessExecutionResult> RunDismEnableVirtualMachinePlatformAsync(
            Action<double> onPercentUpdate,
            CancellationToken timeoutToken)
        {
            string dismExe = Path.Combine(Environment.SystemDirectory, "dism.exe");
            var startInfo = new ProcessStartInfo
            {
                FileName = dismExe,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };

            startInfo.ArgumentList.Add("/English");
            startInfo.ArgumentList.Add("/Online");
            startInfo.ArgumentList.Add("/Enable-Feature");
            startInfo.ArgumentList.Add("/FeatureName:VirtualMachinePlatform");
            startInfo.ArgumentList.Add("/All");
            startInfo.ArgumentList.Add("/NoRestart");

            var process = new Process { StartInfo = startInfo };
            bool ownershipTransferred = false;
            try
            {
                if (!process.Start())
                {
                    throw new InvalidOperationException("Failed to start dism.exe.");
                }

                int timedOut = 0;
                Task<string> stdErrTask = ReadStreamBestEffortAsync(process.StandardError, CancellationToken.None);
                Task<string> stdOutTask = ReadDismOutputAsync(
                    process.StandardOutput,
                    percent =>
                    {
                        if (Volatile.Read(ref timedOut) == 0)
                        {
                            onPercentUpdate(percent);
                        }
                    },
                    CancellationToken.None);

                try
                {
                    await process.WaitForExitAsync(timeoutToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    Volatile.Write(ref timedOut, 1);
                    // Do not kill dism.exe mid-CBS commit and do not close redirected pipes while
                    // dism.exe is still running; drain stdout/stderr and dispose once the child exits.
                    Task<int?> detachedExitTask = WaitForDetachedDismExitAsync(process, stdOutTask, stdErrTask);
                    ownershipTransferred = true;
                    return new HostProcessExecutionResult(
                        -1,
                        string.Empty,
                        string.Empty,
                        TimedOut: true,
                        DetachedExitTask: detachedExitTask);
                }

                string stdOut = await stdOutTask.ConfigureAwait(false);
                string stdErr = await stdErrTask.ConfigureAwait(false);
                return new HostProcessExecutionResult(process.ExitCode, stdOut, stdErr);
            }
            finally
            {
                if (!ownershipTransferred)
                {
                    process.Dispose();
                }
            }
        }

        public async Task<HostProcessExecutionResult> RunBcdeditEnableHypervisorAsync(CancellationToken timeoutToken)
        {
            string bcdeditExe = Path.Combine(Environment.SystemDirectory, "bcdedit.exe");
            var startInfo = new ProcessStartInfo
            {
                FileName = bcdeditExe,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };

            startInfo.ArgumentList.Add("/set");
            startInfo.ArgumentList.Add("hypervisorlaunchtype");
            startInfo.ArgumentList.Add("auto");

            using var process = new Process { StartInfo = startInfo };
            if (!process.Start())
            {
                throw new InvalidOperationException("Failed to start bcdedit.exe.");
            }

            Task<string> stdOutTask = ReadStreamBestEffortAsync(process.StandardOutput, CancellationToken.None);
            Task<string> stdErrTask = ReadStreamBestEffortAsync(process.StandardError, CancellationToken.None);

            try
            {
                await process.WaitForExitAsync(timeoutToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                TryKillProcessBestEffort(process);
                await ObserveProcessCleanupBestEffortAsync(process, stdOutTask, stdErrTask).ConfigureAwait(false);
                return new HostProcessExecutionResult(-1, string.Empty, string.Empty, TimedOut: true);
            }

            string stdOut = await stdOutTask.ConfigureAwait(false);
            string stdErr = await stdErrTask.ConfigureAwait(false);
            return new HostProcessExecutionResult(process.ExitCode, stdOut, stdErr);
        }

        public void SetServiceStartType(string serviceName, uint startType)
        {
            Advapi32ServiceConfig.SetServiceStartType(serviceName, startType);
        }

        public bool TryStartServiceBestEffort(string serviceName)
        {
            return Advapi32ServiceConfig.TryStartServiceBestEffort(serviceName);
        }

        public void InitiatePlannedSystemRestart(string? message)
        {
            Advapi32ServiceConfig.InitiatePlannedSystemRestart(message);
        }

        private static async Task<int?> WaitForDetachedDismExitAsync(
            Process process,
            Task<string> stdOutTask,
            Task<string> stdErrTask)
        {
            try
            {
                await process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
                int exitCode = process.ExitCode;
                _ = await stdOutTask.ConfigureAwait(false);
                _ = await stdErrTask.ConfigureAwait(false);
                return exitCode;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // Best-effort detached drain; never surface unobserved task exceptions.
                return null;
            }
            finally
            {
                process.Dispose();
            }
        }

        private static void TryKillProcessBestEffort(Process process)
        {
            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException)
            {
            }
        }

        private static async Task ObserveProcessCleanupBestEffortAsync(
            Process process,
            Task<string> stdOutTask,
            Task<string> stdErrTask)
        {
            try
            {
                using var cleanupCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                await process.WaitForExitAsync(cleanupCts.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or InvalidOperationException or Win32Exception)
            {
            }

            try
            {
                _ = await Task.WhenAny(Task.WhenAll(stdOutTask, stdErrTask), Task.Delay(TimeSpan.FromSeconds(2)))
                    .ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
            }
        }

        private static async Task<string> ReadStreamBestEffortAsync(StreamReader reader, CancellationToken cancellationToken)
        {
            try
            {
                return await reader.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or IOException)
            {
                return string.Empty;
            }
        }
    }
}
