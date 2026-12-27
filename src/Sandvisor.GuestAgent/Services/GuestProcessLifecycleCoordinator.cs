using System.Collections.Concurrent;
using System.ComponentModel;
using System.Globalization;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.GuestAgent.Hooks;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Owns guest business process tracking (Job Object + IOCP exit monitor), exit grace-period coordination,
/// interactive RAIL tracker Named Pipe sessions, and GUI-launched process job attachment.
/// </summary>
internal sealed class GuestProcessLifecycleCoordinator : IAsyncDisposable
{
    private const int ErrorAccessDenied = 5;
    private const string SeDebugPrivilegeName = "SeDebugPrivilege";
    private static readonly TimeSpan s_telemetryExitSafetyTimeout = TimeSpan.FromSeconds(2);

    private readonly KernelTelemetryCollector _telemetryCollector;
    private readonly GuestApiHookManager _apiHookManager;
    private readonly Func<int> _getActiveExecCount;
    private readonly Func<bool> _hasActiveGuiLease;
    private readonly Func<bool> _isGuestServiceRuntime;
    private readonly Action? _onOsShutdownHint;
    private readonly GuestDiagnosticRingBuffer? _diagnosticRingBuffer;
    private readonly string? _railTrackerPipeName;
    private readonly bool _launchProcessesWithoutWindow;
    private readonly bool _enforceRailCallerImagePath;
    private readonly ILogger? _logger;
    private readonly CancellationToken _shutdownToken;
    private readonly ConcurrentDictionary<long, Task> _activeRailPipeClients = new();
    private readonly Dictionary<string, InteractiveRailSession> _interactiveRailSessions =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, long> _railSessionOwners =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _processLock = new();

    private Task? _railTrackerAcceptLoopTask;
    private ProcessTreeJobTracker? _jobTracker;
    private ProcessTreeJobTracker? _monitoredJobTracker;
    private TimeSpan _latestJobGracePeriod = TimeSpan.FromSeconds(30);
    private CancellationTokenSource? _monitorCts;
    private Task? _monitorTask;
    private CancellationTokenSource? _exitGraceCts;
    private Task? _exitGraceTask;
    private long _monitorGeneration;
    private long _exitGraceGeneration;
    private bool _hasLaunchedProcess;
    private bool _processTreeExited;
    private int _osShutdownPending;
    private long _nextClientId;
    private int _disposed;

    public GuestProcessLifecycleCoordinator(
        KernelTelemetryCollector telemetryCollector,
        GuestApiHookManager apiHookManager,
        Func<int> getActiveExecCount,
        Func<bool> hasActiveGuiLease,
        Func<bool> isGuestServiceRuntime,
        GuestDiagnosticRingBuffer? diagnosticRingBuffer,
        string? railTrackerPipeName,
        bool launchProcessesWithoutWindow,
        bool enforceRailCallerImagePath,
        ILogger? logger,
        CancellationToken shutdownToken,
        Action? onOsShutdownHint = null)
    {
        ArgumentNullException.ThrowIfNull(telemetryCollector);
        ArgumentNullException.ThrowIfNull(apiHookManager);
        ArgumentNullException.ThrowIfNull(getActiveExecCount);
        ArgumentNullException.ThrowIfNull(hasActiveGuiLease);
        ArgumentNullException.ThrowIfNull(isGuestServiceRuntime);

        _telemetryCollector = telemetryCollector;
        _apiHookManager = apiHookManager;
        _getActiveExecCount = getActiveExecCount;
        _hasActiveGuiLease = hasActiveGuiLease;
        _isGuestServiceRuntime = isGuestServiceRuntime;
        _onOsShutdownHint = onOsShutdownHint;
        _diagnosticRingBuffer = diagnosticRingBuffer;
        _railTrackerPipeName = railTrackerPipeName;
        _launchProcessesWithoutWindow = launchProcessesWithoutWindow;
        _enforceRailCallerImagePath = enforceRailCallerImagePath;
        _logger = logger;
        _shutdownToken = shutdownToken;
    }

    public string? RailTrackerPipeName => _railTrackerPipeName;

    public int InteractiveRailSessionCount
    {
        get
        {
            lock (_processLock)
            {
                return _interactiveRailSessions.Count;
            }
        }
    }

    public int[]? GetActiveJobProcessIdsSnapshot()
    {
        lock (_processLock)
        {
            return _jobTracker?.GetActiveProcessIds();
        }
    }

    public void StartRailTrackerPipeIfConfigured()
    {
        if (string.IsNullOrWhiteSpace(_railTrackerPipeName))
        {
            return;
        }

        NamedPipeServerStream? initialRailPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
            _railTrackerPipeName,
            allowedUserSid: null);
        try
        {
            if (_logger is not null)
            {
                GuestControlServerLog.StartedRailTrackerPipe(_logger, _railTrackerPipeName);
            }

            NamedPipeServerStream firstPipe = initialRailPipe;
            initialRailPipe = null;
            _railTrackerAcceptLoopTask = Task.Run(
                () => AcceptRailTrackerPipeLoopAsync(firstPipe, _shutdownToken),
                CancellationToken.None);
        }
        catch
        {
            initialRailPipe?.Dispose();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await AwaitTaskIgnoreShutdownErrorsAsync(_railTrackerAcceptLoopTask).ConfigureAwait(false);

        Task[] pendingClients = [.. _activeRailPipeClients.Values];
        if (pendingClients.Length > 0)
        {
            await Task.WhenAll(pendingClients).ConfigureAwait(false);
        }

        CancellationTokenSource? monitorCts;
        Task? monitorTask;
        CancellationTokenSource? exitGraceCts;
        Task? exitGraceTask;
        ProcessTreeJobTracker? tracker;

        lock (_processLock)
        {
            monitorCts = _monitorCts;
            monitorTask = _monitorTask;
            exitGraceCts = _exitGraceCts;
            exitGraceTask = _exitGraceTask;
            tracker = _jobTracker;
            _monitorCts = null;
            _monitorTask = null;
            _exitGraceCts = null;
            _exitGraceTask = null;
            _jobTracker = null;
            _monitoredJobTracker = null;
            _interactiveRailSessions.Clear();
            _railSessionOwners.Clear();
        }

        if (monitorCts is not null)
        {
            await monitorCts.CancelAsync().ConfigureAwait(false);
        }

        if (exitGraceCts is not null)
        {
            await exitGraceCts.CancelAsync().ConfigureAwait(false);
        }

        await AwaitTaskIgnoreShutdownErrorsAsync(monitorTask).ConfigureAwait(false);
        await AwaitTaskIgnoreShutdownErrorsAsync(exitGraceTask).ConfigureAwait(false);

        monitorCts?.Dispose();
        exitGraceCts?.Dispose();
        if (tracker is not null)
        {
            tracker.ProcessAdded -= OnJobTrackerProcessAdded;
            await tracker.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static async Task AwaitTaskIgnoreShutdownErrorsAsync(Task? task)
    {
        if (task is null)
        {
            return;
        }

        try
        {
            await task.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private sealed class InteractiveRailSession
    {
        public InteractiveRailSession(int activeProcessCount, TimeSpan gracePeriod)
        {
            ActiveProcessCount = Math.Max(1, activeProcessCount);
            GracePeriod = gracePeriod;
        }

        public int ActiveProcessCount { get; set; }

        public TimeSpan GracePeriod { get; set; }
    }

    public GuestControlResponse HandleLaunchProcess(GuestControlRequest request)
    {
        bool hasExecutable = !string.IsNullOrWhiteSpace(request.ExecutablePath);
        bool hasFile = !string.IsNullOrWhiteSpace(request.FilePath);

        if (!hasExecutable && !hasFile)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "ExecutablePath or FilePath is required for LaunchProcess.");
        }

        string targetPath = hasExecutable ? request.ExecutablePath!.Trim() : request.FilePath!.Trim();
        TimeSpan gracePeriod = TimeSpan.FromSeconds(Math.Max(0, request.GracePeriodSeconds));

        _telemetryCollector.AddWatchedLaunchPaths([targetPath]);
        bool isExplorerOrDirTarget = IsExplorerOrDirectoryTarget(targetPath);
        bool shouldTrackRoot = ShouldTrackTargetAsRoot(targetPath);
        ResolveTelemetryLaunchMetadata(
            hasExecutable ? request.ExecutablePath : null,
            targetPath,
            request.Arguments,
            out string? telemetryImagePath,
            out string? telemetryCommandLine);

        Action<int>? onCreatedSuspended = shouldTrackRoot
            ? pid =>
            {
                if (IsExplorerOrDirectoryTarget(targetPath, pid))
                {
                    _telemetryCollector.RegisterExplorerProcess(pid);
                }
                else if (ShouldTrackRailProcessAsRoot(targetPath, pid))
                {
                    _telemetryCollector.RegisterTrackedRootProcess(
                        pid,
                        telemetryImagePath,
                        telemetryCommandLine,
                        suppressLateAttach: true);
                }
            }
            : (isExplorerOrDirTarget ? pid => _telemetryCollector.RegisterExplorerProcess(pid) : null);

        ProcessTreeJobTracker? retiredTracker = null;
        CancellationTokenSource? previousMonitorCts = null;
        CancellationTokenSource? previousGraceCts = null;
        int launchedPid;
        int totalActiveCount;

        try
        {
            lock (_processLock)
            {
                if (_jobTracker is not null && _processTreeExited && _jobTracker.GetActiveProcessCount() == 0)
                {
                    retiredTracker = _jobTracker;
                    _jobTracker = null;
                }

                _jobTracker ??= CreateAndWireJobTrackerLocked();
                ProcessTreeJobTracker tracker = _jobTracker;

                using GuestProcessLaunchResult launch = GuestProcessStarter.LaunchTarget(
                    tracker,
                    request.ExecutablePath,
                    request.FilePath,
                    request.WorkingDirectory,
                    request.Arguments,
                    forceSeparateExplorer: false,
                    onProcessCreatedSuspended: onCreatedSuspended,
                    createNoWindow: _launchProcessesWithoutWindow,
                    onProcessCreatedSuspendedWithHandles: (pid, hProc, hThread) =>
                    {
                        if (!IsExplorerOrDirectoryTarget(targetPath, pid))
                        {
                            _ = _apiHookManager.TryInjectSuspendedProcess(pid, hProc, hThread);
                        }
                    });
                launchedPid = launch.ProcessId;

                if (launchedPid > 0 && launchedPid != Environment.ProcessId)
                {
                    if (IsExplorerOrDirectoryTarget(targetPath, launchedPid))
                    {
                        _telemetryCollector.RegisterExplorerProcess(launchedPid);
                    }
                    else if (shouldTrackRoot
                        && ShouldTrackRailProcessAsRoot(targetPath, launchedPid)
                        && !_telemetryCollector.IsPidTracked(launchedPid))
                    {
                        _telemetryCollector.RegisterTrackedRootProcess(
                            launchedPid,
                            telemetryImagePath,
                            telemetryCommandLine);
                    }
                }

                _telemetryCollector.ReconcileJobTrackedProcesses(tracker.GetActiveProcessIds());

                _hasLaunchedProcess = true;
                _processTreeExited = false;

                previousGraceCts = CancelExitGraceLocked();
                previousMonitorCts = EnsureJobTrackerMonitorStartedLocked(tracker, gracePeriod);

                totalActiveCount = ComputeTotalActiveProcessesLocked();
            }
        }
        finally
        {
            DisposeCancellationSourceBestEffort(previousMonitorCts);
            DisposeCancellationSourceBestEffort(previousGraceCts);
            if (retiredTracker is not null)
            {
                retiredTracker.ProcessAdded -= OnJobTrackerProcessAdded;
                retiredTracker.Dispose();
            }
        }

        if (_logger is not null)
        {
            GuestControlServerLog.ProcessLaunched(_logger, targetPath, launchedPid, totalActiveCount);
        }

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            LaunchedProcessId: launchedPid > 0 ? launchedPid : null,
            ActiveProcessCount: totalActiveCount,
            ProcessTreeExited: false,
            ResolvedGuestPath: targetPath);
    }

    public (int ActiveCount, bool ProcessTreeExited) ReadProcessState()
    {
        lock (_processLock)
        {
            int activeCount = ComputeTotalActiveProcessesLocked();
            bool exited = Volatile.Read(ref _osShutdownPending) == 0
                && _hasLaunchedProcess
                && activeCount == 0
                && _processTreeExited;
            return (activeCount, exited);
        }
    }

    public void MarkOsShutdownPending()
    {
        Volatile.Write(ref _osShutdownPending, 1);

        CancellationTokenSource? previousGraceCts;
        lock (_processLock)
        {
            _processTreeExited = false;
            previousGraceCts = CancelExitGraceLocked();
        }

        DisposeCancellationSourceBestEffort(previousGraceCts);
    }

    private int ComputeTotalActiveProcessesLocked()
    {
        int jobActive = _jobTracker is not null ? _jobTracker.GetActiveProcessCount() : 0;
        int interactiveActive = 0;
        foreach (InteractiveRailSession session in _interactiveRailSessions.Values)
        {
            interactiveActive += session.ActiveProcessCount;
        }

        int trackedChainActive = _telemetryCollector.ActiveNonExecTrackedProcessCount;
        return Math.Max(jobActive + interactiveActive, trackedChainActive);
    }

    public void OnActiveExecCountBecameZero()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        CancellationTokenSource? previousGraceCts = null;
        lock (_processLock)
        {
            if (Volatile.Read(ref _disposed) == 0 && _hasLaunchedProcess && !_processTreeExited)
            {
                previousGraceCts = ScheduleExitGraceIfIdleLocked(_latestJobGracePeriod);
            }
        }

        DisposeCancellationSourceBestEffort(previousGraceCts);
    }

    public void OnGuiAutomationLeaseRefreshed()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        CancellationTokenSource? previousGraceCts;
        lock (_processLock)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            _processTreeExited = false;
            previousGraceCts = CancelExitGraceLocked();
        }

        DisposeCancellationSourceBestEffort(previousGraceCts);
    }

    public void OnGuiAutomationLeaseExpired()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        CancellationTokenSource? previousGraceCts = null;
        lock (_processLock)
        {
            if (Volatile.Read(ref _disposed) == 0 && _hasLaunchedProcess && !_processTreeExited)
            {
                previousGraceCts = ScheduleExitGraceIfIdleLocked(_latestJobGracePeriod);
            }
        }

        DisposeCancellationSourceBestEffort(previousGraceCts);
    }

    public void AttachGuiLaunchedProcessToBusinessJob(int processId, string? targetPath)
    {
        if (processId <= 4 || processId == Environment.ProcessId)
        {
            return;
        }

        if (!string.IsNullOrWhiteSpace(targetPath))
        {
            _telemetryCollector.AddWatchedLaunchPaths([targetPath]);
        }

        ProcessTreeJobTracker? retiredTracker = null;
        CancellationTokenSource? previousMonitorCts = null;
        CancellationTokenSource? previousGraceCts = null;

        try
        {
            lock (_processLock)
            {
                if (_jobTracker is not null && _processTreeExited && _jobTracker.GetActiveProcessCount() == 0)
                {
                    retiredTracker = _jobTracker;
                    _jobTracker = null;
                }

                _jobTracker ??= CreateAndWireJobTrackerLocked();
                ProcessTreeJobTracker tracker = _jobTracker;

                try
                {
                    tracker.AssignProcess(processId);
                }
                catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorAccessDenied
                    && GuestTokenHelpers.TryEnablePrivilege(SeDebugPrivilegeName))
                {
                    tracker.AssignProcess(processId);
                }

                if (IsExplorerOrDirectoryTarget(targetPath, processId))
                {
                    _telemetryCollector.RegisterExplorerProcess(processId);
                }
                else if (ShouldTrackRailProcessAsRoot(targetPath, processId))
                {
                    ResolveTelemetryLaunchMetadata(
                        explicitExecutablePath: null,
                        targetPath,
                        rawArguments: null,
                        out string? rootImagePath,
                        out string? rootCommandLine);
                    _telemetryCollector.RegisterTrackedRootProcess(processId, rootImagePath, rootCommandLine);
                }

                _telemetryCollector.ReconcileJobTrackedProcesses(tracker.GetActiveProcessIds());
                _hasLaunchedProcess = true;
                _processTreeExited = false;
                previousGraceCts = CancelExitGraceLocked();
                previousMonitorCts = EnsureJobTrackerMonitorStartedLocked(tracker, _latestJobGracePeriod);
            }
        }
        finally
        {
            DisposeCancellationSourceBestEffort(previousMonitorCts);
            DisposeCancellationSourceBestEffort(previousGraceCts);
            if (retiredTracker is not null)
            {
                retiredTracker.ProcessAdded -= OnJobTrackerProcessAdded;
                retiredTracker.Dispose();
            }
        }
    }

    private CancellationTokenSource? CancelExitGraceLocked()
    {
        _exitGraceGeneration++;
        CancellationTokenSource? previous = _exitGraceCts;
        _exitGraceCts = null;
        return previous;
    }

    private CancellationTokenSource? ScheduleExitGraceIfIdleLocked(TimeSpan gracePeriod)
    {
        if (Volatile.Read(ref _osShutdownPending) != 0)
        {
            return null;
        }

        int jobActive = _jobTracker is not null ? _jobTracker.GetActiveProcessCount() : 0;
        if (!_hasLaunchedProcess
            || jobActive > 0
            || _interactiveRailSessions.Count > 0
            || _getActiveExecCount() > 0
            || _hasActiveGuiLease())
        {
            return null;
        }

        CancellationTokenSource? previous = _exitGraceCts;
        long generation = ++_exitGraceGeneration;
        var cts = CancellationTokenSource.CreateLinkedTokenSource(_shutdownToken);
        _exitGraceCts = cts;
        _exitGraceTask = CompleteExitGracePeriodAsync(generation, gracePeriod, cts.Token);
        return previous;
    }

    private CancellationTokenSource? EnsureJobTrackerMonitorStartedLocked(
        ProcessTreeJobTracker tracker,
        TimeSpan gracePeriod)
    {
        _latestJobGracePeriod = gracePeriod;

        // Guarantee at most one IOCP waiter loop per ProcessTreeJobTracker instance.
        if (ReferenceEquals(_monitoredJobTracker, tracker) && _monitorTask is { IsCompleted: false })
        {
            return null;
        }

        CancellationTokenSource? previousMonitorCts = _monitorCts;
        long generation = ++_monitorGeneration;
        var newMonitorCts = CancellationTokenSource.CreateLinkedTokenSource(_shutdownToken);
        _monitorCts = newMonitorCts;
        _monitoredJobTracker = tracker;
        _monitorTask = MonitorJobTrackerExitAsync(tracker, generation, newMonitorCts.Token);
        return previousMonitorCts;
    }

    private async Task MonitorJobTrackerExitAsync(
        ProcessTreeJobTracker tracker,
        long generation,
        CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                await tracker.WaitForAllProcessesExitedAsync(TimeSpan.Zero, cancellationToken).ConfigureAwait(false);

                CancellationTokenSource? previousGraceCts = null;
                bool shouldExit = false;

                lock (_processLock)
                {
                    if (generation != _monitorGeneration || !ReferenceEquals(_jobTracker, tracker))
                    {
                        shouldExit = true;
                    }
                    else if (tracker.GetActiveProcessCount() == 0)
                    {
                        previousGraceCts = ScheduleExitGraceIfIdleLocked(_latestJobGracePeriod);
                        _monitoredJobTracker = null;
                        shouldExit = true;
                    }
                }

                DisposeCancellationSourceBestEffort(previousGraceCts);
                if (shouldExit)
                {
                    return;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Superseded by tracker retirement or server shutdown.
        }
        catch (ObjectDisposedException)
        {
            // Tracker disposed during shutdown.
        }
        finally
        {
            lock (_processLock)
            {
                if (generation == _monitorGeneration && ReferenceEquals(_monitoredJobTracker, tracker))
                {
                    _monitoredJobTracker = null;
                }
            }
        }
    }

    private async Task CompleteExitGracePeriodAsync(
        long generation,
        TimeSpan gracePeriod,
        CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                while (_telemetryCollector.ActiveNonExecTrackedProcessCount > 0)
                {
                    await _telemetryCollector.WaitForActiveNonExecTrackedZeroAsync(
                        s_telemetryExitSafetyTimeout,
                        cancellationToken).ConfigureAwait(false);
                }

                if (gracePeriod > TimeSpan.Zero)
                {
                    await Task.Delay(gracePeriod, cancellationToken).ConfigureAwait(false);
                }

                bool markedExited = false;
                bool keepWaitingForTelemetryChain = false;

                lock (_processLock)
                {
                    if (Volatile.Read(ref _osShutdownPending) != 0
                        || generation != _exitGraceGeneration
                        || !_hasLaunchedProcess
                        || _interactiveRailSessions.Count > 0
                        || _getActiveExecCount() > 0
                        || _hasActiveGuiLease())
                    {
                        return;
                    }

                    int jobActive = _jobTracker is not null ? _jobTracker.GetActiveProcessCount() : 0;
                    if (jobActive > 0)
                    {
                        return;
                    }

                    if (_telemetryCollector.ActiveNonExecTrackedProcessCount > 0)
                    {
                        keepWaitingForTelemetryChain = true;
                    }
                    else
                    {
                        _processTreeExited = true;
                        markedExited = true;
                    }
                }

                if (markedExited)
                {
                    if (_logger is not null)
                    {
                        GuestControlServerLog.ProcessTreeExited(_logger, (int)gracePeriod.TotalSeconds);
                    }

                    return;
                }

                if (!keepWaitingForTelemetryChain)
                {
                    return;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // New process launched during grace period or server stopping.
        }
    }

    private async Task AcceptRailTrackerPipeLoopAsync(
        NamedPipeServerStream? initialPipe,
        CancellationToken cancellationToken)
    {
        NamedPipeServerStream? pendingPipe = initialPipe;
        try
        {
            while (!cancellationToken.IsCancellationRequested && !string.IsNullOrWhiteSpace(_railTrackerPipeName))
            {
                NamedPipeServerStream serverPipe = pendingPipe
                    ?? PipeSecurityHelper.CreateAuthenticatedServerPipe(
                        _railTrackerPipeName,
                        allowedUserSid: null);
                pendingPipe = null;

                bool handoffSucceeded = false;
                try
                {
                    await serverPipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);

                    long clientId = Interlocked.Increment(ref _nextClientId);
                    Task clientTask = Task.Run(
                        () => HandleRailTrackerClientAsync(clientId, serverPipe, cancellationToken),
                        CancellationToken.None);

                    handoffSucceeded = true;
                    if (!clientTask.IsCompleted)
                    {
                        _activeRailPipeClients[clientId] = clientTask;
                        if (clientTask.IsCompleted)
                        {
                            _activeRailPipeClients.TryRemove(clientId, out _);
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (IOException)
                {
                    // Transient named pipe error; create next server instance.
                }
                finally
                {
                    if (!handoffSucceeded)
                    {
                        await serverPipe.DisposeAsync().ConfigureAwait(false);
                    }
                }
            }
        }
        finally
        {
            if (pendingPipe is not null)
            {
                await pendingPipe.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    private async Task HandleRailTrackerClientAsync(
        long clientId,
        NamedPipeServerStream pipe,
        CancellationToken cancellationToken)
    {
        var ownedSessions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        TimeSpan lastGracePeriod = TimeSpan.FromSeconds(30);

        try
        {
            await using (pipe.ConfigureAwait(false))
            {
                CallerIdentityInfo caller;
                try
                {
                    caller = PipeSecurityHelper.VerifyClientCaller(pipe, expectedUserSid: null);
                }
                catch (UnauthorizedAccessException)
                {
                    return;
                }
                catch (Win32Exception)
                {
                    return;
                }

                if (!IsAuthorizedRailPipeCaller(caller))
                {
                    return;
                }

                while (!cancellationToken.IsCancellationRequested && pipe.IsConnected)
                {
                    RailTrackerMessage? message;
                    try
                    {
                        message = await IpcFraming.ReceiveAsync(
                            pipe,
                            RailTrackerJsonContext.Default.RailTrackerMessage,
                            cancellationToken).ConfigureAwait(false);
                    }
                    catch (EndOfStreamException)
                    {
                        break;
                    }
                    catch (IOException)
                    {
                        break;
                    }
                    catch (InvalidDataException)
                    {
                        break;
                    }
                    catch (JsonException)
                    {
                        break;
                    }

                    if (message is null)
                    {
                        break;
                    }

                    lastGracePeriod = TimeSpan.FromSeconds(Math.Max(0, message.GracePeriodSeconds));
                    RailTrackerAck ack = ProcessRailTrackerMessage(clientId, message, caller, ownedSessions, lastGracePeriod);

                    try
                    {
                        await IpcFraming.SendAsync(
                            pipe,
                            ack,
                            RailTrackerJsonContext.Default.RailTrackerAck,
                            cancellationToken).ConfigureAwait(false);
                    }
                    catch (IOException)
                    {
                        break;
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Expected during server shutdown.
        }
        catch (ObjectDisposedException)
        {
            // Pipe closed during teardown.
        }
        finally
        {
            if (ownedSessions.Count > 0)
            {
                CancellationTokenSource? previousGraceCts = null;
                lock (_processLock)
                {
                    foreach (string sessionId in ownedSessions)
                    {
                        _interactiveRailSessions.Remove(sessionId);
                        if (_railSessionOwners.TryGetValue(sessionId, out long ownerId) && ownerId == clientId)
                        {
                            _railSessionOwners.Remove(sessionId);
                        }
                    }

                    previousGraceCts = ScheduleExitGraceIfIdleLocked(lastGracePeriod);
                }

                DisposeCancellationSourceBestEffort(previousGraceCts);
            }

            _activeRailPipeClients.TryRemove(clientId, out _);
        }
    }

    private bool IsAuthorizedRailPipeCaller(CallerIdentityInfo caller)
    {
        if (caller.ProcessId <= 0 || string.IsNullOrWhiteSpace(caller.Sid))
        {
            return false;
        }

        if (_isGuestServiceRuntime() || _enforceRailCallerImagePath)
        {
            if (caller.SessionId <= 0)
            {
                return false;
            }

            string? selfExePath = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(selfExePath) || string.IsNullOrWhiteSpace(caller.ProcessImagePath))
            {
                return false;
            }

            string normalizedSelf = Path.GetFullPath(selfExePath);
            string normalizedCaller = Path.GetFullPath(caller.ProcessImagePath);
            if (!string.Equals(normalizedSelf, normalizedCaller, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    internal static bool IsDirectChildFileWithoutReparsePoint(string candidateFilePath, string parentDirectoryPath)
    {
        try
        {
            string normalizedParent = Path.TrimEndingDirectorySeparator(Path.GetFullPath(parentDirectoryPath));
            string normalizedCandidate = Path.GetFullPath(candidateFilePath);
            string? candidateParent = Path.GetDirectoryName(normalizedCandidate);
            if (string.IsNullOrWhiteSpace(candidateParent)
                || !string.Equals(
                    Path.TrimEndingDirectorySeparator(candidateParent),
                    normalizedParent,
                    StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if ((File.GetAttributes(normalizedParent) & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            if ((File.GetAttributes(normalizedCandidate) & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return false;
        }
    }

    private RailTrackerAck ProcessRailTrackerMessage(
        long clientId,
        RailTrackerMessage message,
        CallerIdentityInfo caller,
        HashSet<string> ownedSessions,
        TimeSpan gracePeriod)
    {
        string action = message.Action?.Trim() ?? string.Empty;
        string sessionId = string.IsNullOrWhiteSpace(message.SessionId)
            ? $"pid-{message.ProcessId}"
            : message.SessionId.Trim();

        if (!string.IsNullOrWhiteSpace(message.DiagnosticMessage))
        {
            LogLevel diagLevel = message.DiagnosticLevel?.Trim().ToUpperInvariant() switch
            {
                "ERR" or "ERROR" => LogLevel.Error,
                "WRN" or "WARN" or "WARNING" => LogLevel.Warning,
                "DBG" or "DEBUG" => LogLevel.Debug,
                _ => LogLevel.Information,
            };
            _diagnosticRingBuffer?.Append(
                diagLevel,
                "RailExec",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"[session={sessionId} pid={message.ProcessId}] {message.DiagnosticMessage}"));
        }

        if (action.Equals(RailTrackerActions.Diagnostic, StringComparison.OrdinalIgnoreCase))
        {
            int currentSession0Active;
            lock (_processLock)
            {
                currentSession0Active = _jobTracker is not null ? _jobTracker.GetActiveProcessCount() : 0;
            }

            return new RailTrackerAck(
                Success: true,
                Session0ActiveProcessCount: currentSession0Active,
                AutomationKeepAlive: _hasActiveGuiLease());
        }

        if (action.Equals(RailTrackerActions.OsShutdown, StringComparison.OrdinalIgnoreCase))
        {
            MarkOsShutdownPending();
            _onOsShutdownHint?.Invoke();

            int currentSession0Active;
            lock (_processLock)
            {
                currentSession0Active = _jobTracker is not null ? _jobTracker.GetActiveProcessCount() : 0;
            }

            if (_logger is not null)
            {
                GuestControlServerLog.RailTrackerEvent(_logger, action, sessionId, message.ProcessId, currentSession0Active);
            }

            return new RailTrackerAck(
                Success: true,
                Session0ActiveProcessCount: currentSession0Active,
                AutomationKeepAlive: _hasActiveGuiLease());
        }

        if (action.Equals(RailTrackerActions.PreLaunch, StringComparison.OrdinalIgnoreCase))
        {
            CancellationTokenSource? preLaunchPreviousGraceCts = null;
            int preLaunchSession0Active;
            lock (_processLock)
            {
                if (_railSessionOwners.TryGetValue(sessionId, out long ownerId) && ownerId != clientId)
                {
                    return new RailTrackerAck(
                        Success: false,
                        ErrorMessage: "Cannot modify a RAIL tracker session owned by another connection.");
                }

                // Reserve a pending interactive RAIL session before LaunchTarget so blocking
                // ShellExecuteExW("runas") UAC prompts cannot race with an active exit-grace timer
                // and cancelled UAC prompts still trigger clean idle teardown on disconnect/exit.
                _interactiveRailSessions[sessionId] = new InteractiveRailSession(1, gracePeriod);
                _railSessionOwners[sessionId] = clientId;
                ownedSessions.Add(sessionId);
                _hasLaunchedProcess = true;
                _processTreeExited = false;
                preLaunchPreviousGraceCts = CancelExitGraceLocked();
                preLaunchSession0Active = _jobTracker is not null ? _jobTracker.GetActiveProcessCount() : 0;
            }

            if (!string.IsNullOrWhiteSpace(message.TargetPath))
            {
                _telemetryCollector.AddWatchedLaunchPaths([message.TargetPath]);
            }

            DisposeCancellationSourceBestEffort(preLaunchPreviousGraceCts);

            if (_logger is not null)
            {
                GuestControlServerLog.RailTrackerEvent(_logger, action, sessionId, message.ProcessId, preLaunchSession0Active);
            }

            return new RailTrackerAck(
                Success: true,
                Session0ActiveProcessCount: preLaunchSession0Active,
                AutomationKeepAlive: _hasActiveGuiLease());
        }

        if (action.Equals(RailTrackerActions.AttachPid, StringComparison.OrdinalIgnoreCase))
        {
            lock (_processLock)
            {
                if (_railSessionOwners.TryGetValue(sessionId, out long ownerId) && ownerId != clientId)
                {
                    return new RailTrackerAck(
                        Success: false,
                        ErrorMessage: "Cannot attach a process to a RAIL tracker session owned by another connection.");
                }
            }

            RailTrackerAck attachAck = AttachExistingProcessToJobTracker(
                message.ProcessId,
                caller,
                sessionId,
                gracePeriod,
                message.TargetPath,
                message.ProcessIsSuspended);
            if (attachAck.Success)
            {
                lock (_processLock)
                {
                    if (!_railSessionOwners.TryGetValue(sessionId, out long existingOwner) || existingOwner == clientId)
                    {
                        _railSessionOwners[sessionId] = clientId;
                        ownedSessions.Add(sessionId);
                    }
                }
            }

            return attachAck;
        }

        CancellationTokenSource? previousGraceCts = null;
        CancellationTokenSource? previousMonitorCts = null;
        ProcessTreeJobTracker? retiredJobTracker = null;
        int suspendedPidToInject = 0;
        int totalActive;
        int session0Active;

        lock (_processLock)
        {
            if (action.Equals(RailTrackerActions.Start, StringComparison.OrdinalIgnoreCase)
                || action.Equals(RailTrackerActions.Register, StringComparison.OrdinalIgnoreCase)
                || action.Equals(RailTrackerActions.RegisterSuspended, StringComparison.OrdinalIgnoreCase))
            {
                if (_railSessionOwners.TryGetValue(sessionId, out long ownerId) && ownerId != clientId)
                {
                    return new RailTrackerAck(
                        Success: false,
                        ErrorMessage: "Cannot hijack a RAIL tracker session owned by another connection.");
                }

                int count = Math.Max(1, message.ActiveProcessCount);
                _interactiveRailSessions[sessionId] = new InteractiveRailSession(count, gracePeriod);
                _railSessionOwners[sessionId] = clientId;
                ownedSessions.Add(sessionId);

                if (!string.IsNullOrWhiteSpace(message.TargetPath))
                {
                    _telemetryCollector.AddWatchedLaunchPaths([message.TargetPath]);
                }

                if (message.ProcessId > 0 && message.ProcessId != Environment.ProcessId)
                {
                    if (IsExplorerOrDirectoryTarget(message.TargetPath, message.ProcessId))
                    {
                        _telemetryCollector.RegisterExplorerProcess(message.ProcessId);
                    }
                    else if (ShouldTrackRailProcessAsRoot(message.TargetPath, message.ProcessId))
                    {
                        if (!_telemetryCollector.IsPidTracked(message.ProcessId))
                        {
                            ResolveTelemetryLaunchMetadata(
                                explicitExecutablePath: null,
                                message.TargetPath,
                                rawArguments: null,
                                out string? rootImagePath,
                                out string? rootCommandLine);
                            bool isRegisterSuspended = action.Equals(
                                RailTrackerActions.RegisterSuspended,
                                StringComparison.OrdinalIgnoreCase);
                            _telemetryCollector.RegisterTrackedRootProcess(
                                message.ProcessId,
                                rootImagePath,
                                rootCommandLine,
                                suppressLateAttach: isRegisterSuspended);
                        }

                        if (action.Equals(RailTrackerActions.RegisterSuspended, StringComparison.OrdinalIgnoreCase))
                        {
                            suspendedPidToInject = message.ProcessId;
                        }
                    }
                }

                _hasLaunchedProcess = true;
                _processTreeExited = false;
                previousGraceCts = CancelExitGraceLocked();
                totalActive = ComputeTotalActiveProcessesLocked();
            }
            else if (action.Equals(RailTrackerActions.Update, StringComparison.OrdinalIgnoreCase))
            {
                int count = Math.Max(0, message.ActiveProcessCount);
                if (_interactiveRailSessions.TryGetValue(sessionId, out InteractiveRailSession? existing))
                {
                    if (!ownedSessions.Contains(sessionId))
                    {
                        return new RailTrackerAck(
                            Success: false,
                            ErrorMessage: "Cannot update a RAIL tracker session owned by another connection.");
                    }

                    existing.ActiveProcessCount = count;
                    existing.GracePeriod = gracePeriod;
                }
                else if (count > 0)
                {
                    if (_railSessionOwners.TryGetValue(sessionId, out long ownerId) && ownerId != clientId)
                    {
                        return new RailTrackerAck(
                            Success: false,
                            ErrorMessage: "Cannot update a RAIL tracker session owned by another connection.");
                    }

                    _interactiveRailSessions[sessionId] = new InteractiveRailSession(count, gracePeriod);
                    _railSessionOwners[sessionId] = clientId;
                    ownedSessions.Add(sessionId);
                    _hasLaunchedProcess = true;
                }

                totalActive = ComputeTotalActiveProcessesLocked();
                if (totalActive > 0)
                {
                    _processTreeExited = false;
                    previousGraceCts = CancelExitGraceLocked();
                }
            }
            else if (action.Equals(RailTrackerActions.Exited, StringComparison.OrdinalIgnoreCase))
            {
                bool callerOwnedSession = ownedSessions.Remove(sessionId);
                if (callerOwnedSession)
                {
                    _interactiveRailSessions.Remove(sessionId);
                    if (_railSessionOwners.TryGetValue(sessionId, out long ownerId) && ownerId == clientId)
                    {
                        _railSessionOwners.Remove(sessionId);
                    }
                }

                if (message.TerminateOrphanedElevated
                    && Volatile.Read(ref _osShutdownPending) == 0
                    && callerOwnedSession
                    && _interactiveRailSessions.Count == 0
                    && !_hasActiveGuiLease()
                    && _jobTracker is not null)
                {
                    // When the interactive RAIL desktop stays permanently disconnected, retire the
                    // Session 0 Job Object (killOnClose: true) so elevated processes attached via
                    // attach-pid cannot orphan an ephemeral sandbox indefinitely.
                    retiredJobTracker = _jobTracker;
                    _jobTracker = null;
                    _monitoredJobTracker = null;
                    _monitorGeneration++;
                    previousMonitorCts = _monitorCts;
                    _monitorCts = null;
                }

                previousGraceCts = ScheduleExitGraceIfIdleLocked(gracePeriod);
                totalActive = ComputeTotalActiveProcessesLocked();
            }
            else
            {
                return new RailTrackerAck(Success: false, ErrorMessage: $"Unknown RAIL tracker action '{action}'.");
            }

            session0Active = _jobTracker is not null ? _jobTracker.GetActiveProcessCount() : 0;
        }

        DisposeCancellationSourceBestEffort(previousMonitorCts);
        DisposeCancellationSourceBestEffort(previousGraceCts);
        if (retiredJobTracker is not null)
        {
            retiredJobTracker.ProcessAdded -= OnJobTrackerProcessAdded;
            retiredJobTracker.Dispose();
        }

        if (suspendedPidToInject > 0)
        {
            _ = _apiHookManager.TryInjectSuspendedProcessByPid(suspendedPidToInject);
        }

        if (_logger is not null)
        {
            GuestControlServerLog.RailTrackerEvent(_logger, action, sessionId, message.ProcessId, totalActive);
        }

        return new RailTrackerAck(
            Success: true,
            Session0ActiveProcessCount: session0Active,
            AutomationKeepAlive: _hasActiveGuiLease());
    }

    private RailTrackerAck AttachExistingProcessToJobTracker(
        int processId,
        CallerIdentityInfo caller,
        string sessionId,
        TimeSpan gracePeriod,
        string? targetPath,
        bool processIsSuspended = false)
    {
        if (processId <= 4 || processId == Environment.ProcessId)
        {
            return new RailTrackerAck(
                Success: false,
                ErrorMessage: "Target ProcessId is not eligible for RAIL job tracking.");
        }

        if (!GuestSystemNative.ProcessIdToSessionId((uint)processId, out uint targetSessionId))
        {
            return new RailTrackerAck(
                Success: false,
                ErrorMessage: $"Unable to resolve Windows session for target PID {processId}.");
        }

        if (targetSessionId == 0)
        {
            return new RailTrackerAck(
                Success: false,
                ErrorMessage: "Cannot attach Session 0 processes to the RAIL job tracker.");
        }

        if (caller.SessionId > 0 && targetSessionId != (uint)caller.SessionId)
        {
            return new RailTrackerAck(
                Success: false,
                ErrorMessage: "Cannot attach a process belonging to another Windows session.");
        }

        if (!LoopbackHvSocketTunnel.TryGetProcessUserSid(processId, out string? targetUserSid)
            || string.IsNullOrWhiteSpace(targetUserSid)
            || !string.Equals(targetUserSid, caller.Sid, StringComparison.OrdinalIgnoreCase))
        {
            return new RailTrackerAck(
                Success: false,
                ErrorMessage: "Target process user SID does not match the interactive RAIL caller.");
        }

        if (!string.IsNullOrWhiteSpace(targetPath))
        {
            _telemetryCollector.AddWatchedLaunchPaths([targetPath]);
        }

        ProcessTreeJobTracker? retiredTracker = null;
        CancellationTokenSource? previousMonitorCts = null;
        CancellationTokenSource? previousGraceCts = null;
        bool shouldInjectSuspended = false;
        int totalActive;
        int session0Active;

        try
        {
            lock (_processLock)
            {
                if (_jobTracker is not null && _processTreeExited && _jobTracker.GetActiveProcessCount() == 0)
                {
                    retiredTracker = _jobTracker;
                    _jobTracker = null;
                }

                _jobTracker ??= CreateAndWireJobTrackerLocked();
                ProcessTreeJobTracker tracker = _jobTracker;

                // When the target is still suspended for Early-Bird injection, register it with
                // suppressLateAttach BEFORE AssignProcess so the Job Object's JOB_OBJECT_MSG_NEW_PROCESS
                // callback does not race and enqueue the suspended PID for Late-Attach.
                bool registeredSuspendedRoot = false;
                bool wasTrackedBeforeAttach = _telemetryCollector.IsPidTracked(processId);
                if (processIsSuspended && processId != Environment.ProcessId)
                {
                    if (IsExplorerOrDirectoryTarget(targetPath, processId))
                    {
                        _telemetryCollector.RegisterExplorerProcess(processId);
                        registeredSuspendedRoot = true;
                    }
                    else if (ShouldTrackRailProcessAsRoot(targetPath, processId))
                    {
                        ResolveTelemetryLaunchMetadata(
                            explicitExecutablePath: null,
                            targetPath,
                            rawArguments: null,
                            out string? rootImagePath,
                            out string? rootCommandLine);
                        _telemetryCollector.RegisterTrackedRootProcess(
                            processId,
                            rootImagePath,
                            rootCommandLine,
                            suppressLateAttach: true);
                        shouldInjectSuspended = true;
                        registeredSuspendedRoot = true;
                    }
                }

                try
                {
                    try
                    {
                        tracker.AssignProcess(processId);
                    }
                    catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorAccessDenied
                        && GuestTokenHelpers.TryEnablePrivilege(SeDebugPrivilegeName))
                    {
                        tracker.AssignProcess(processId);
                    }
                }
                catch (Exception ex) when (ex is Win32Exception or ObjectDisposedException)
                {
                    if (registeredSuspendedRoot && shouldInjectSuspended && !wasTrackedBeforeAttach)
                    {
                        _telemetryCollector.UnregisterUnstartedSuspendedRoot(processId);
                    }

                    throw;
                }

                if (!registeredSuspendedRoot && processId != Environment.ProcessId)
                {
                    if (IsExplorerOrDirectoryTarget(targetPath, processId))
                    {
                        _telemetryCollector.RegisterExplorerProcess(processId);
                    }
                    else if (ShouldTrackRailProcessAsRoot(targetPath, processId))
                    {
                        ResolveTelemetryLaunchMetadata(
                            explicitExecutablePath: null,
                            targetPath,
                            rawArguments: null,
                            out string? rootImagePath,
                            out string? rootCommandLine);
                        _telemetryCollector.RegisterTrackedRootProcess(
                            processId,
                            rootImagePath,
                            rootCommandLine,
                            suppressLateAttach: false);
                    }
                }

                _telemetryCollector.ReconcileJobTrackedProcesses(tracker.GetActiveProcessIds());

                _hasLaunchedProcess = true;
                _processTreeExited = false;

                previousGraceCts = CancelExitGraceLocked();
                previousMonitorCts = EnsureJobTrackerMonitorStartedLocked(tracker, gracePeriod);

                session0Active = tracker.GetActiveProcessCount();
                totalActive = ComputeTotalActiveProcessesLocked();
            }
        }
        catch (Win32Exception ex)
        {
            return new RailTrackerAck(Success: false, ErrorMessage: ex.Message);
        }
        catch (ObjectDisposedException ex)
        {
            return new RailTrackerAck(Success: false, ErrorMessage: ex.Message);
        }
        finally
        {
            DisposeCancellationSourceBestEffort(previousMonitorCts);
            DisposeCancellationSourceBestEffort(previousGraceCts);
            if (retiredTracker is not null)
            {
                retiredTracker.ProcessAdded -= OnJobTrackerProcessAdded;
                retiredTracker.Dispose();
            }
        }

        if (shouldInjectSuspended)
        {
            _ = _apiHookManager.TryInjectSuspendedProcessByPid(processId);
        }

        if (_logger is not null)
        {
            GuestControlServerLog.ElevatedProcessAttached(_logger, sessionId, processId, totalActive);
        }

        return new RailTrackerAck(
            Success: true,
            Session0ActiveProcessCount: session0Active,
            AutomationKeepAlive: _hasActiveGuiLease());
    }

    private ProcessTreeJobTracker CreateAndWireJobTrackerLocked()
    {
        var tracker = new ProcessTreeJobTracker(killOnClose: true);
        tracker.ProcessAdded += OnJobTrackerProcessAdded;
        return tracker;
    }

    private void OnJobTrackerProcessAdded(int processId)
    {
        _telemetryCollector.RegisterJobTrackedProcess(processId);
    }

    private static bool IsExplorerOrDirectoryTarget(string? targetPath, int processId = 0)
    {
        if (!string.IsNullOrWhiteSpace(targetPath))
        {
            string trimmed = targetPath.Trim().Trim('"');
            if (GuestProcessStarter.IsExplorerExecutable(trimmed) || Directory.Exists(trimmed))
            {
                return true;
            }
        }

        if (processId > 0)
        {
            string? liveFileName = TryQueryLiveProcessFileName(processId);
            if (!string.IsNullOrWhiteSpace(liveFileName)
                && string.Equals(liveFileName, "explorer.exe", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static void ResolveTelemetryLaunchMetadata(
        string? explicitExecutablePath,
        string? targetPath,
        string? rawArguments,
        out string? imagePath,
        out string? commandLine)
    {
        string? trimmedArgs = string.IsNullOrWhiteSpace(rawArguments) ? null : rawArguments.Trim();
        if (!string.IsNullOrWhiteSpace(explicitExecutablePath))
        {
            imagePath = explicitExecutablePath.Trim();
            commandLine = trimmedArgs;
            return;
        }

        if (string.IsNullOrWhiteSpace(targetPath))
        {
            imagePath = null;
            commandLine = trimmedArgs;
            return;
        }

        string trimmedTarget = targetPath.Trim();
        if (KernelTelemetryCollector.IsDirectExecutableImagePath(trimmedTarget))
        {
            imagePath = trimmedTarget;
            commandLine = trimmedArgs;
            return;
        }

        imagePath = null;
        commandLine = trimmedArgs is null
            ? trimmedTarget
            : $"{trimmedTarget} {trimmedArgs}";
    }

    private static bool ShouldTrackTargetAsRoot(string? targetPath)
    {
        if (string.IsNullOrWhiteSpace(targetPath))
        {
            return false;
        }

        string trimmed = targetPath.Trim().Trim('"');
        if (GuestProcessStarter.IsExplorerExecutable(trimmed) || Directory.Exists(trimmed))
        {
            return false;
        }

        string fileName = Path.GetFileName(trimmed);
        return !IsGuestAgentExecutableName(fileName);
    }

    private static bool ShouldTrackRailProcessAsRoot(string? targetPath, int processId)
    {
        if (!string.IsNullOrWhiteSpace(targetPath) && !ShouldTrackTargetAsRoot(targetPath))
        {
            return false;
        }

        string? liveFileName = TryQueryLiveProcessFileName(processId);
        if (!string.IsNullOrWhiteSpace(liveFileName)
            && (string.Equals(liveFileName, "explorer.exe", StringComparison.OrdinalIgnoreCase)
                || IsGuestAgentExecutableName(liveFileName)))
        {
            return false;
        }

        return true;
    }

    private static bool IsGuestAgentExecutableName(string? fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return false;
        }

        string? currentExe = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(currentExe))
        {
            string currentFileName = Path.GetFileName(currentExe);
            if (!string.IsNullOrWhiteSpace(currentFileName)
                && string.Equals(fileName, currentFileName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static unsafe string? TryQueryLiveProcessFileName(int processId)
    {
        if (processId <= 0)
        {
            return null;
        }

        using SafeKernelHandle handle = GuestSystemNative.OpenProcess(
            GuestSystemNative.ProcessQueryLimitedInformation,
            inheritHandle: false,
            (uint)processId);

        if (handle.IsInvalid)
        {
            return null;
        }

        const uint BufferChars = 512;
        char* pathBuffer = stackalloc char[(int)BufferChars];
        uint size = BufferChars;
        if (!GuestSystemNative.QueryFullProcessImageNameW(handle, 0u, pathBuffer, ref size) || size == 0)
        {
            return null;
        }

        string fullPath = new(pathBuffer, 0, (int)size);
        return Path.GetFileName(fullPath);
    }

    private static void DisposeCancellationSourceBestEffort(CancellationTokenSource? cts)
    {
        if (cts is null)
        {
            return;
        }

        try
        {
            cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Already disposed.
        }
        finally
        {
            cts.Dispose();
        }
    }
}
