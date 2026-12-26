using System.Buffers;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.GuestAgent.Hooks;

namespace Sandvisor.GuestAgent.Services;

internal sealed class GuestCommandExecutor : IAsyncDisposable
{
    internal const int MaxConcurrentActiveJobs = 8;
    internal const int MaxRetainedCompletedJobs = 16;
    internal const int MaxStreamFrameDataBytes = 65536;
    internal const int DefaultForegroundMaxOutputKb = 1024;
    internal const int DefaultDetachedMaxOutputKb = 512;
    internal const int MaxAllowedOutputKb = 8192;

    private static readonly TimeSpan s_postExitDrainTimeout = TimeSpan.FromSeconds(2);
    private static readonly string[] s_defaultPathExts = [".COM", ".EXE", ".BAT", ".CMD"];

    private sealed class BoundedByteBuffer
    {
        private readonly Lock _lock = new();
        private readonly int _maxBytes;
        private readonly ArrayBufferWriter<byte> _writer = new();
        private long _totalBytes;
        private bool _truncated;

        public BoundedByteBuffer(int maxBytes)
        {
            _maxBytes = Math.Max(0, maxBytes);
        }

        public void Append(ReadOnlySpan<byte> data)
        {
            if (data.IsEmpty)
            {
                return;
            }

            lock (_lock)
            {
                _totalBytes += data.Length;
                int remaining = _maxBytes - _writer.WrittenCount;
                if (remaining > 0)
                {
                    int toWrite = Math.Min(remaining, data.Length);
                    Span<byte> dest = _writer.GetSpan(toWrite);
                    data[..toWrite].CopyTo(dest);
                    _writer.Advance(toWrite);
                    if (toWrite < data.Length)
                    {
                        _truncated = true;
                    }
                }
                else
                {
                    _truncated = true;
                }
            }
        }

        public (string? Base64, long TotalBytes, bool Truncated) Snapshot(bool includeContent)
        {
            lock (_lock)
            {
                string? b64 = null;
                if (includeContent)
                {
                    b64 = _writer.WrittenCount > 0
                        ? Convert.ToBase64String(_writer.WrittenSpan)
                        : string.Empty;
                }

                return (b64, _totalBytes, _truncated);
            }
        }
    }

    private sealed class ManagedExecJob
    {
        private readonly Lock _lock = new();
        private readonly List<string> _warnings = [];
        private readonly TaskCompletionSource _completionTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public ManagedExecJob(
            string executionId,
            int guestPid,
            string commandDisplay,
            string workingDirectory,
            string userContext,
            bool isDetached,
            DateTimeOffset startedAtUtc,
            ProcessTreeJobTracker jobTracker,
            SafeKernelHandle processHandle,
            CancellationTokenSource jobCts,
            int maxOutputBytes,
            bool retainOutputBuffers)
        {
            ExecutionId = executionId;
            GuestPid = guestPid;
            CommandDisplay = commandDisplay;
            WorkingDirectory = workingDirectory;
            UserContext = userContext;
            IsDetached = isDetached;
            StartedAtUtc = startedAtUtc;
            JobTracker = jobTracker;
            ProcessHandle = processHandle;
            JobCts = jobCts;
            RetainOutputBuffers = retainOutputBuffers;
            StdoutBuffer = retainOutputBuffers ? new BoundedByteBuffer(maxOutputBytes) : null;
            StderrBuffer = retainOutputBuffers ? new BoundedByteBuffer(maxOutputBytes) : null;
        }

        public string ExecutionId { get; }

        public int GuestPid { get; }

        public string CommandDisplay { get; }

        public string WorkingDirectory { get; }

        public string UserContext { get; }

        public bool IsDetached { get; }

        public DateTimeOffset StartedAtUtc { get; }

        public ProcessTreeJobTracker JobTracker { get; }

        public SafeKernelHandle ProcessHandle { get; }

        public CancellationTokenSource JobCts { get; }

        public bool RetainOutputBuffers { get; }

        public BoundedByteBuffer? StdoutBuffer { get; }

        public BoundedByteBuffer? StderrBuffer { get; }

        public Task CompletionTask => _completionTcs.Task;

        public Task? BackgroundRunnerTask { get; set; }

        private string _status = ExecJobStatuses.Running;
        private int? _exitCode;
        private bool _timedOut;
        private bool _canceled;
        private DateTimeOffset? _completedAtUtc;
        private long _foregroundStdoutBytes;
        private long _foregroundStderrBytes;
        private bool _foregroundStdoutTruncated;
        private bool _foregroundStderrTruncated;

        public void AddWarning(string warning)
        {
            if (string.IsNullOrWhiteSpace(warning))
            {
                return;
            }

            lock (_lock)
            {
                _warnings.Add(warning);
            }
        }

        public void SetForegroundByteStats(long stdoutBytes, long stderrBytes, bool stdoutTruncated, bool stderrTruncated)
        {
            lock (_lock)
            {
                _foregroundStdoutBytes = stdoutBytes;
                _foregroundStderrBytes = stderrBytes;
                _foregroundStdoutTruncated = stdoutTruncated;
                _foregroundStderrTruncated = stderrTruncated;
            }
        }

        public bool RequestCancel(bool timedOut = false)
        {
            bool shouldTerminate;
            lock (_lock)
            {
                if (_completedAtUtc.HasValue)
                {
                    return false;
                }

                if (timedOut)
                {
                    _timedOut = true;
                }
                else
                {
                    _canceled = true;
                }

                shouldTerminate = true;
            }

            if (shouldTerminate)
            {
                try
                {
                    JobCts.Cancel();
                }
                catch (ObjectDisposedException)
                {
                }

                try
                {
                    JobTracker.TerminateAll(1u);
                }
                catch (ObjectDisposedException)
                {
                }
                catch (Win32Exception)
                {
                }
            }

            return true;
        }

        public void MarkCompleted(int? exitCode, bool timedOut, bool canceled, DateTimeOffset completedAtUtc)
        {
            lock (_lock)
            {
                if (_completedAtUtc.HasValue)
                {
                    return;
                }

                _timedOut |= timedOut;
                _canceled |= canceled;
                _completedAtUtc = completedAtUtc;

                if (_timedOut)
                {
                    _status = ExecJobStatuses.TimedOut;
                    _exitCode = null;
                }
                else if (_canceled)
                {
                    _status = ExecJobStatuses.Canceled;
                    _exitCode = exitCode;
                }
                else
                {
                    _status = ExecJobStatuses.Completed;
                    _exitCode = exitCode;
                }
            }

            _completionTcs.TrySetResult();
        }

        public ExecJobInfo ToJobInfo(bool includeOutput)
        {
            lock (_lock)
            {
                DateTimeOffset end = _completedAtUtc ?? DateTimeOffset.UtcNow;
                long durationMs = Math.Max(0L, (long)(end - StartedAtUtc).TotalMilliseconds);

                string? stdoutB64 = null;
                string? stderrB64 = null;
                long stdoutBytes = _foregroundStdoutBytes;
                long stderrBytes = _foregroundStderrBytes;
                bool stdoutTrunc = _foregroundStdoutTruncated;
                bool stderrTrunc = _foregroundStderrTruncated;

                if (StdoutBuffer is not null)
                {
                    (stdoutB64, stdoutBytes, stdoutTrunc) = StdoutBuffer.Snapshot(includeOutput);
                }

                if (StderrBuffer is not null)
                {
                    (stderrB64, stderrBytes, stderrTrunc) = StderrBuffer.Snapshot(includeOutput);
                }

                return new ExecJobInfo(
                    ExecutionId: ExecutionId,
                    GuestPid: GuestPid,
                    Status: _status,
                    CommandDisplay: CommandDisplay,
                    WorkingDirectory: WorkingDirectory,
                    UserContext: UserContext,
                    StartedAtUtc: StartedAtUtc,
                    CompletedAtUtc: _completedAtUtc,
                    DurationMs: durationMs,
                    ExitCode: _exitCode,
                    TimedOut: _timedOut,
                    Canceled: _canceled,
                    StdoutBase64: includeOutput ? stdoutB64 : null,
                    StderrBase64: includeOutput ? stderrB64 : null,
                    StdoutBytes: stdoutBytes,
                    StderrBytes: stderrBytes,
                    StdoutTruncated: stdoutTrunc,
                    StderrTruncated: stderrTrunc,
                    Warnings: _warnings.Count > 0 ? [.. _warnings] : null);
            }
        }
    }

    private sealed class KernelProcessWaitHandle : WaitHandle
    {
        private readonly SafeKernelHandle _kernelHandle;
        private bool _refAdded;

        public KernelProcessWaitHandle(SafeKernelHandle kernelHandle)
        {
            _kernelHandle = kernelHandle;
            _kernelHandle.DangerousAddRef(ref _refAdded);
            SafeWaitHandle = new SafeWaitHandle(_kernelHandle.DangerousGetHandle(), ownsHandle: false);
        }

        protected override void Dispose(bool explicitDisposing)
        {
            base.Dispose(explicitDisposing);
            if (_refAdded)
            {
                _refAdded = false;
                _kernelHandle.DangerousRelease();
            }
        }
    }

    private sealed class OverlappedPipePair : IDisposable
    {
        public OverlappedPipePair(NamedPipeServerStream parentStream, SafeFileHandle childHandle)
        {
            ParentStream = parentStream;
            ChildHandle = childHandle;
        }

        public NamedPipeServerStream ParentStream { get; }

        public SafeFileHandle ChildHandle { get; }

        public void DisposeChildHandle()
        {
            ChildHandle.Dispose();
        }

        public void Dispose()
        {
            ChildHandle.Dispose();
            ParentStream.Dispose();
        }
    }

    private readonly KernelTelemetryCollector _telemetryCollector;
    private readonly GuestPathInspector _pathInspector;
    private readonly Func<bool> _isGuestServiceRuntime;
    private readonly Func<string?> _resolveDefaultProfilePath;
    private readonly Action _onActiveExecCountBecameZero;
    private readonly GuestApiHookManager? _apiHookManager;
    private readonly ILogger? _logger;
    private readonly GuestUserLogonCache _logonCache = new();
    private readonly Lock _jobsLock = new();
    private readonly Dictionary<string, ManagedExecJob> _activeJobs = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, ExecJobInfo> _completedJobs = new(StringComparer.OrdinalIgnoreCase);
    private readonly LinkedList<string> _completedJobOrder = new();
    private readonly CancellationTokenSource _shutdownCts = new();
    private int _activeExecCount;
    private int _disposed;

    public GuestCommandExecutor(
        KernelTelemetryCollector telemetryCollector,
        GuestPathInspector pathInspector,
        Func<bool> isGuestServiceRuntime,
        Func<string?> resolveDefaultProfilePath,
        Action onActiveExecCountBecameZero,
        ILogger? logger = null,
        GuestApiHookManager? apiHookManager = null)
    {
        _telemetryCollector = telemetryCollector;
        _pathInspector = pathInspector;
        _isGuestServiceRuntime = isGuestServiceRuntime;
        _resolveDefaultProfilePath = resolveDefaultProfilePath;
        _onActiveExecCountBecameZero = onActiveExecCountBecameZero;
        _apiHookManager = apiHookManager;
        _logger = logger;
    }

    public int ActiveExecCount => Volatile.Read(ref _activeExecCount);

    internal sealed record BufferedExecResult(
        int ExitCode,
        bool TimedOut,
        bool Canceled,
        string Stdout,
        string Stderr,
        long DurationMs);

    internal async Task<BufferedExecResult> RunBufferedAsync(
        IReadOnlyList<string> commandArgs,
        string? guestUsername,
        string? guestPassword,
        bool elevated,
        string? shell = null,
        int timeoutSeconds = 900,
        int maxOutputKb = 512,
        IReadOnlyList<string>? environmentVariables = null,
        bool preferInteractiveSession = false,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(commandArgs);
        cancellationToken.ThrowIfCancellationRequested();

        string execId = $"sw-{Guid.NewGuid():N}"[..15];
        var start = new GuestExecStartRequest(
            ExecutionId: execId,
            CommandArgs: commandArgs,
            Shell: shell,
            WorkingDirectory: null,
            EnvironmentVariables: environmentVariables,
            Elevated: elevated,
            StdinEnabled: false,
            TimeoutSeconds: timeoutSeconds,
            MaxOutputKb: Math.Clamp(maxOutputKb, 64, MaxAllowedOutputKb),
            Detach: true,
            GuestUsername: guestUsername,
            GuestPassword: guestPassword,
            ExcludedGuestPrefixes: null);

        (ManagedExecJob job, OverlappedPipePair stdinPipe, OverlappedPipePair stdoutPipe, OverlappedPipePair stderrPipe) =
            LaunchManagedProcess(start, isDetached: true, preferInteractiveSession: preferInteractiveSession);
        stdinPipe.Dispose();

        using CancellationTokenRegistration cancelReg = cancellationToken.Register(
            static state => ((ManagedExecJob)state!).RequestCancel(timedOut: false),
            job);

        Task runner = RunDetachedJobLifecycleAsync(job, stdoutPipe, stderrPipe, start.TimeoutSeconds);
        job.BackgroundRunnerTask = runner;
        await runner.ConfigureAwait(false);

        ExecJobInfo info = job.ToJobInfo(includeOutput: true);
        string stdout = !string.IsNullOrEmpty(info.StdoutBase64)
            ? Encoding.UTF8.GetString(Convert.FromBase64String(info.StdoutBase64))
            : string.Empty;
        string stderr = !string.IsNullOrEmpty(info.StderrBase64)
            ? Encoding.UTF8.GetString(Convert.FromBase64String(info.StderrBase64))
            : string.Empty;

        return new BufferedExecResult(
            ExitCode: info.ExitCode ?? -1,
            TimedOut: info.TimedOut,
            Canceled: info.Canceled,
            Stdout: stdout,
            Stderr: stderr,
            DurationMs: info.DurationMs);
    }

    internal string ResolveUserProfileForSoftware(string? username, string? password)
    {
        bool isServiceRuntime = _isGuestServiceRuntime();
        if (isServiceRuntime && !string.IsNullOrWhiteSpace(username))
        {
            string trimmedUser = username.Trim();
            // Only bypass Session 0 LoadUserProfileW when an interactive WTS session is logged on,
            // guaranteeing profsvc has already mounted HKU\<sid> for software inventory scans.
            if (GuestWtsSessionHelper.TryFindLoggedOnUserSession(trimmedUser, out _))
            {
                string? registeredProfile = GuestProfileInitializer.TryGetResolvedProfilePath(trimmedUser);
                if (!string.IsNullOrWhiteSpace(registeredProfile))
                {
                    return registeredProfile;
                }
            }

            if (!string.IsNullOrEmpty(password))
            {
                using GuestLogonExecutionContext ctx = _logonCache.AcquireExecutionContext(
                    trimmedUser,
                    password,
                    elevated: true,
                    isGuestServiceRuntime: true,
                    defaultProfileFallback: _resolveDefaultProfilePath());
                return ctx.ProfilePath;
            }
        }

        return _resolveDefaultProfilePath()
            ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    }

    public async Task HandleExecStreamAsync(
        GuestControlRequest request,
        Stream controlStream,
        CancellationToken serverCancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(controlStream);

        using var writeLock = new SemaphoreSlim(1, 1);

        GuestExecStartRequest? start = request.ExecStart;
        if (start is null)
        {
            await SendFrameSerializedAsync(
                controlStream,
                writeLock,
                new ExecStreamFrame(
                    ExecStreamFrameTypes.Error,
                    ErrorCode: IpcErrorCodes.InvalidArgument,
                    ErrorMessage: "ExecStart payload is required for ExecCommandStream."),
                serverCancellationToken).ConfigureAwait(false);
            return;
        }

        if (start.Detach)
        {
            await HandleDetachedLaunchAsync(start, controlStream, writeLock, serverCancellationToken).ConfigureAwait(false);
            return;
        }

        await HandleForegroundStreamAsync(start, controlStream, writeLock, serverCancellationToken).ConfigureAwait(false);
    }

    public async Task<GuestControlResponse> HandleJobControlAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        ExecJobControlRequest? control = request.ExecJobControl;
        if (control is null || string.IsNullOrWhiteSpace(control.Action))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "ExecJobControl payload and Action are required.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string action = control.Action.Trim().ToLowerInvariant();
        string sandboxId = control.SandboxId ?? string.Empty;

        if (action == ExecJobActions.List)
        {
            List<ExecJobInfo> list = [];
            lock (_jobsLock)
            {
                foreach (ManagedExecJob active in _activeJobs.Values)
                {
                    list.Add(active.ToJobInfo(includeOutput: false));
                }

                foreach (string completedId in _completedJobOrder)
                {
                    if (_completedJobs.TryGetValue(completedId, out ExecJobInfo? completed))
                    {
                        list.Add(completed with { StdoutBase64 = null, StderrBase64 = null });
                    }
                }
            }

            list.Sort(static (a, b) => b.StartedAtUtc.CompareTo(a.StartedAtUtc));
            return new GuestControlResponse(
                request.RequestId,
                Success: true,
                ActiveExecCount: ActiveExecCount,
                ExecJobResult: new ExecJobControlResponse(
                    SandboxId: sandboxId,
                    SandboxName: string.Empty,
                    Action: action,
                    Jobs: list));
        }

        if (string.IsNullOrWhiteSpace(control.ExecutionId))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"ExecutionId is required for sandbox job '{action}'.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string execId = control.ExecutionId.Trim();

        if (action == ExecJobActions.Status)
        {
            if (TryGetJobInfo(execId, includeOutput: true, out ExecJobInfo? info))
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: true,
                    ActiveExecCount: ActiveExecCount,
                    ExecJobResult: new ExecJobControlResponse(
                        SandboxId: sandboxId,
                        SandboxName: string.Empty,
                        Action: action,
                        Job: info));
            }

            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Execution job '{execId}' was not found.",
                ErrorCode: IpcErrorCodes.NotFound);
        }

        if (action == ExecJobActions.Kill)
        {
            ManagedExecJob? activeJob;
            ExecJobInfo? completedJob = null;
            lock (_jobsLock)
            {
                _activeJobs.TryGetValue(execId, out activeJob);
                if (activeJob is null)
                {
                    _completedJobs.TryGetValue(execId, out completedJob);
                }
            }

            if (activeJob is not null)
            {
                bool requested = activeJob.RequestCancel(timedOut: false);
                try
                {
                    await activeJob.CompletionTask.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                }

                ExecJobInfo finalInfo = TryGetJobInfo(execId, includeOutput: false, out ExecJobInfo? updated)
                    ? updated!
                    : activeJob.ToJobInfo(includeOutput: false);

                return new GuestControlResponse(
                    request.RequestId,
                    Success: true,
                    ActiveExecCount: ActiveExecCount,
                    ExecJobResult: new ExecJobControlResponse(
                        SandboxId: sandboxId,
                        SandboxName: string.Empty,
                        Action: action,
                        Job: finalInfo,
                        Killed: requested));
            }

            if (completedJob is not null)
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: true,
                    ActiveExecCount: ActiveExecCount,
                    ExecJobResult: new ExecJobControlResponse(
                        SandboxId: sandboxId,
                        SandboxName: string.Empty,
                        Action: action,
                        Job: completedJob with { StdoutBase64 = null, StderrBase64 = null },
                        Killed: false));
            }

            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Execution job '{execId}' was not found.",
                ErrorCode: IpcErrorCodes.NotFound);
        }

        if (action == ExecJobActions.Wait)
        {
            ManagedExecJob? activeJob;
            ExecJobInfo? completedJob = null;
            lock (_jobsLock)
            {
                _activeJobs.TryGetValue(execId, out activeJob);
                if (activeJob is null)
                {
                    _completedJobs.TryGetValue(execId, out completedJob);
                }
            }

            if (completedJob is not null)
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: true,
                    ActiveExecCount: ActiveExecCount,
                    ExecJobResult: new ExecJobControlResponse(
                        SandboxId: sandboxId,
                        SandboxName: string.Empty,
                        Action: action,
                        Job: completedJob,
                        TimedOut: false));
            }

            if (activeJob is null)
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: $"Execution job '{execId}' was not found.",
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            bool waitTimedOut = false;
            try
            {
                if (control.TimeoutSeconds is int waitSec && waitSec > 0)
                {
                    await activeJob.CompletionTask.WaitAsync(TimeSpan.FromSeconds(waitSec), cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    await activeJob.CompletionTask.WaitAsync(cancellationToken).ConfigureAwait(false);
                }
            }
            catch (TimeoutException)
            {
                waitTimedOut = true;
            }

            ExecJobInfo snapshot = TryGetJobInfo(execId, includeOutput: true, out ExecJobInfo? latest)
                ? latest!
                : activeJob.ToJobInfo(includeOutput: true);

            return new GuestControlResponse(
                request.RequestId,
                Success: true,
                ActiveExecCount: ActiveExecCount,
                ExecJobResult: new ExecJobControlResponse(
                    SandboxId: sandboxId,
                    SandboxName: string.Empty,
                    Action: action,
                    Job: snapshot,
                    TimedOut: waitTimedOut));
        }

        return new GuestControlResponse(
            request.RequestId,
            Success: false,
            ErrorMessage: $"Unsupported job control action '{control.Action}'.",
            ErrorCode: IpcErrorCodes.InvalidArgument);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _shutdownCts.CancelAsync().ConfigureAwait(false);

        List<ManagedExecJob> jobsToStop;
        lock (_jobsLock)
        {
            jobsToStop = [.. _activeJobs.Values];
        }

        foreach (ManagedExecJob job in jobsToStop)
        {
            job.RequestCancel(timedOut: false);
        }

        List<Task> waitTasks = [];
        foreach (ManagedExecJob job in jobsToStop)
        {
            waitTasks.Add(job.CompletionTask);
            if (job.BackgroundRunnerTask is not null)
            {
                waitTasks.Add(job.BackgroundRunnerTask);
            }
        }

        if (waitTasks.Count > 0)
        {
            try
            {
                await Task.WhenAll(waitTasks).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
            }
            catch (OperationCanceledException)
            {
            }
        }

        _logonCache.Dispose();
        _shutdownCts.Dispose();
    }

    private async Task HandleDetachedLaunchAsync(
        GuestExecStartRequest start,
        Stream controlStream,
        SemaphoreSlim writeLock,
        CancellationToken serverCancellationToken)
    {
        ManagedExecJob? job = null;
        OverlappedPipePair? stdinPipe = null;
        OverlappedPipePair? stdoutPipe = null;
        OverlappedPipePair? stderrPipe = null;

        try
        {
            (job, stdinPipe, stdoutPipe, stderrPipe) = LaunchManagedProcess(start, isDetached: true);
            // Detached jobs never read host stdin; close parent stdin immediately for clean EOF.
            stdinPipe.Dispose();
            stdinPipe = null;

            OverlappedPipePair capturedStdout = stdoutPipe;
            OverlappedPipePair capturedStderr = stderrPipe;
            stdoutPipe = null;
            stderrPipe = null;

            job.BackgroundRunnerTask = Task.Run(
                () => RunDetachedJobLifecycleAsync(job, capturedStdout, capturedStderr, start.TimeoutSeconds),
                CancellationToken.None);

            await SendFrameSerializedAsync(
                controlStream,
                writeLock,
                new ExecStreamFrame(
                    ExecStreamFrameTypes.Started,
                    ExecutionId: job.ExecutionId,
                    GuestPid: job.GuestPid,
                    WorkingDirectory: job.WorkingDirectory,
                    UserContext: job.UserContext,
                    Status: ExecJobStatuses.Running,
                    StartedAtUtc: job.StartedAtUtc),
                serverCancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            stdinPipe?.Dispose();
            stdoutPipe?.Dispose();
            stderrPipe?.Dispose();

            (string code, string message) = ClassifyLaunchException(ex);
            await SendFrameSerializedAsync(
                controlStream,
                writeLock,
                new ExecStreamFrame(
                    ExecStreamFrameTypes.Error,
                    ExecutionId: start.ExecutionId,
                    ErrorCode: code,
                    ErrorMessage: message),
                serverCancellationToken).ConfigureAwait(false);
        }
    }

    private async Task HandleForegroundStreamAsync(
        GuestExecStartRequest start,
        Stream controlStream,
        SemaphoreSlim writeLock,
        CancellationToken serverCancellationToken)
    {
        ManagedExecJob? job = null;
        OverlappedPipePair? stdinPipe = null;
        OverlappedPipePair? stdoutPipe = null;
        OverlappedPipePair? stderrPipe = null;

        try
        {
            (job, stdinPipe, stdoutPipe, stderrPipe) = LaunchManagedProcess(start, isDetached: false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            stdinPipe?.Dispose();
            stdoutPipe?.Dispose();
            stderrPipe?.Dispose();

            (string code, string message) = ClassifyLaunchException(ex);
            await SendFrameSerializedAsync(
                controlStream,
                writeLock,
                new ExecStreamFrame(
                    ExecStreamFrameTypes.Error,
                    ExecutionId: start.ExecutionId,
                    ErrorCode: code,
                    ErrorMessage: message),
                serverCancellationToken).ConfigureAwait(false);
            return;
        }

        if (!start.StdinEnabled)
        {
            stdinPipe.Dispose();
            stdinPipe = null;
        }

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(
            _shutdownCts.Token,
            serverCancellationToken,
            job.JobCts.Token);
        using var pipeReadCts = new CancellationTokenSource();
        using var inputLoopCts = CancellationTokenSource.CreateLinkedTokenSource(linkedCts.Token);

        long stdoutBytes = 0;
        long stderrBytes = 0;
        bool timedOut = false;
        bool canceled = false;
        int? exitCode = null;
        bool streamBroken = false;

        try
        {
            await SendFrameSerializedAsync(
                controlStream,
                writeLock,
                new ExecStreamFrame(
                    ExecStreamFrameTypes.Started,
                    ExecutionId: job.ExecutionId,
                    GuestPid: job.GuestPid,
                    WorkingDirectory: job.WorkingDirectory,
                    UserContext: job.UserContext,
                    Status: ExecJobStatuses.Running,
                    StartedAtUtc: job.StartedAtUtc),
                linkedCts.Token).ConfigureAwait(false);

            Task stdoutPump = PumpOutputToStreamAsync(
                stdoutPipe.ParentStream,
                ExecStreamFrameTypes.Stdout,
                controlStream,
                writeLock,
                bytes => Interlocked.Add(ref stdoutBytes, bytes),
                () => Volatile.Write(ref streamBroken, true),
                pipeReadCts.Token);

            Task stderrPump = PumpOutputToStreamAsync(
                stderrPipe.ParentStream,
                ExecStreamFrameTypes.Stderr,
                controlStream,
                writeLock,
                bytes => Interlocked.Add(ref stderrBytes, bytes),
                () => Volatile.Write(ref streamBroken, true),
                pipeReadCts.Token);

            Task inputLoop = PumpClientInputFramesAsync(
                controlStream,
                stdinPipe?.ParentStream,
                job,
                inputLoopCts.Token);

            Task processWaitTask = WaitForProcessHandleExitAsync(job.ProcessHandle, linkedCts.Token);

            if (start.TimeoutSeconds is int timeoutSec && timeoutSec > 0)
            {
                using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSec));
                Task timeoutTask = Task.Delay(Timeout.Infinite, timeoutCts.Token);
                Task winner = await Task.WhenAny(processWaitTask, timeoutTask).ConfigureAwait(false);
                if (ReferenceEquals(winner, timeoutTask) && !processWaitTask.IsCompleted)
                {
                    timedOut = true;
                    job.RequestCancel(timedOut: true);
                    try
                    {
                        await WaitForProcessHandleExitAsync(job.ProcessHandle, CancellationToken.None)
                            .WaitAsync(TimeSpan.FromSeconds(3), CancellationToken.None)
                            .ConfigureAwait(false);
                    }
                    catch (TimeoutException)
                    {
                    }
                }
            }
            else
            {
                try
                {
                    await processWaitTask.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    canceled = true;
                    job.RequestCancel(timedOut: false);
                }
            }

            if (linkedCts.IsCancellationRequested && !timedOut)
            {
                canceled = true;
                job.RequestCancel(timedOut: false);
                try
                {
                    await WaitForProcessHandleExitAsync(job.ProcessHandle, CancellationToken.None)
                        .WaitAsync(TimeSpan.FromSeconds(2), CancellationToken.None)
                        .ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                }
            }

            if (GuestSystemNative.GetExitCodeProcess(job.ProcessHandle, out uint rawExit)
                && rawExit != GuestSystemNative.StillActiveExitCode)
            {
                exitCode = unchecked((int)rawExit);
            }

            // Close stdin immediately once primary process exits.
            stdinPipe?.Dispose();
            stdinPipe = null;

            // Give stdout/stderr up to 2 seconds to finish draining buffered output after process exit.
            Task bothPumps = Task.WhenAll(stdoutPump, stderrPump);
            if (!Volatile.Read(ref streamBroken))
            {
                try
                {
                    await bothPumps.WaitAsync(s_postExitDrainTimeout, serverCancellationToken).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    pipeReadCts.Cancel();
                    try
                    {
                        job.JobTracker.TerminateAll(1u);
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                    catch (Win32Exception)
                    {
                    }

                    job.AddWarning(
                        "Primary command exited, but background child processes kept stdout/stderr open for over 2 seconds and were terminated.");
                }
                catch (OperationCanceledException)
                {
                    pipeReadCts.Cancel();
                }
            }
            else
            {
                pipeReadCts.Cancel();
            }

            if (!bothPumps.IsCompleted)
            {
                pipeReadCts.Cancel();
                stdoutPipe.Dispose();
                stderrPipe.Dispose();
                try
                {
                    await bothPumps.WaitAsync(TimeSpan.FromSeconds(1), CancellationToken.None).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                }
                catch (OperationCanceledException)
                {
                }
            }

            await inputLoopCts.CancelAsync().ConfigureAwait(false);
            _ = inputLoop; // Dedicated stream closes immediately on return, unblocking any pending ReadAsync.

            DateTimeOffset completedAtUtc = DateTimeOffset.UtcNow;
            long finalStdoutBytes = Interlocked.Read(ref stdoutBytes);
            long finalStderrBytes = Interlocked.Read(ref stderrBytes);
            job.SetForegroundByteStats(finalStdoutBytes, finalStderrBytes, stdoutTruncated: false, stderrTruncated: false);
            FinalizeManagedJob(job, exitCode, timedOut, canceled, completedAtUtc);

            ExecJobInfo snapshot = job.ToJobInfo(includeOutput: false);
            if (!Volatile.Read(ref streamBroken) && !serverCancellationToken.IsCancellationRequested)
            {
                try
                {
                    await SendFrameSerializedAsync(
                        controlStream,
                        writeLock,
                        new ExecStreamFrame(
                            ExecStreamFrameTypes.Exited,
                            ExecutionId: job.ExecutionId,
                            GuestPid: job.GuestPid,
                            WorkingDirectory: job.WorkingDirectory,
                            UserContext: job.UserContext,
                            ExitCode: snapshot.ExitCode,
                            TimedOut: snapshot.TimedOut,
                            Canceled: snapshot.Canceled,
                            Status: snapshot.Status,
                            StartedAtUtc: snapshot.StartedAtUtc,
                            CompletedAtUtc: snapshot.CompletedAtUtc,
                            DurationMs: snapshot.DurationMs,
                            StdoutBytes: finalStdoutBytes,
                            StderrBytes: finalStderrBytes,
                            Warnings: snapshot.Warnings),
                        CancellationToken.None).ConfigureAwait(false);
                }
                catch (IOException)
                {
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }
        finally
        {
            stdinPipe?.Dispose();
            stdoutPipe.Dispose();
            stderrPipe.Dispose();

            // Guarantee cleanup if an unexpected exception escaped before FinalizeManagedJob.
            if (!job.CompletionTask.IsCompleted)
            {
                job.RequestCancel(timedOut: timedOut);
                FinalizeManagedJob(job, exitCode, timedOut, canceled: !timedOut, DateTimeOffset.UtcNow);
            }
        }
    }

    private async Task RunDetachedJobLifecycleAsync(
        ManagedExecJob job,
        OverlappedPipePair stdoutPipe,
        OverlappedPipePair stderrPipe,
        int? timeoutSeconds)
    {
        using var pipeReadCts = new CancellationTokenSource();
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(_shutdownCts.Token, job.JobCts.Token);
        bool timedOut = false;
        bool canceled = false;
        int? exitCode = null;

        try
        {
            Task stdoutPump = PumpOutputToBufferAsync(stdoutPipe.ParentStream, job.StdoutBuffer!, pipeReadCts.Token);
            Task stderrPump = PumpOutputToBufferAsync(stderrPipe.ParentStream, job.StderrBuffer!, pipeReadCts.Token);

            Task processWaitTask = WaitForProcessHandleExitAsync(job.ProcessHandle, linkedCts.Token);
            if (timeoutSeconds is int timeoutSec && timeoutSec > 0)
            {
                using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSec));
                Task timeoutTask = Task.Delay(Timeout.Infinite, timeoutCts.Token);
                Task winner = await Task.WhenAny(processWaitTask, timeoutTask).ConfigureAwait(false);
                if (ReferenceEquals(winner, timeoutTask) && !processWaitTask.IsCompleted)
                {
                    timedOut = true;
                    job.RequestCancel(timedOut: true);
                    try
                    {
                        await WaitForProcessHandleExitAsync(job.ProcessHandle, CancellationToken.None)
                            .WaitAsync(TimeSpan.FromSeconds(3))
                            .ConfigureAwait(false);
                    }
                    catch (TimeoutException)
                    {
                    }
                }
            }
            else
            {
                try
                {
                    await processWaitTask.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    canceled = true;
                    job.RequestCancel(timedOut: false);
                }
            }

            if (linkedCts.IsCancellationRequested && !timedOut)
            {
                canceled = true;
                job.RequestCancel(timedOut: false);
            }

            if (GuestSystemNative.GetExitCodeProcess(job.ProcessHandle, out uint rawExit)
                && rawExit != GuestSystemNative.StillActiveExitCode)
            {
                exitCode = unchecked((int)rawExit);
            }

            Task bothPumps = Task.WhenAll(stdoutPump, stderrPump);
            try
            {
                await bothPumps.WaitAsync(s_postExitDrainTimeout).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                pipeReadCts.Cancel();
                try
                {
                    await bothPumps.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                }
                catch (OperationCanceledException)
                {
                }
            }
            catch (OperationCanceledException)
            {
            }
        }
        catch (Exception ex)
        {
            job.AddWarning($"Detached execution monitor encountered an error: {ex.Message}");
        }
        finally
        {
            stdoutPipe.Dispose();
            stderrPipe.Dispose();
            FinalizeManagedJob(job, exitCode, timedOut, canceled, DateTimeOffset.UtcNow);
        }
    }

    private void TryInjectApiHooksFailOpen(
        int pid,
        SafeKernelHandle processHandle,
        SafeKernelHandle threadHandle)
    {
        if (_apiHookManager is null || !_apiHookManager.CanInjectNewProcesses)
        {
            return;
        }

        bool procRef = false;
        bool threadRef = false;
        try
        {
            processHandle.DangerousAddRef(ref procRef);
            threadHandle.DangerousAddRef(ref threadRef);
            _ = _apiHookManager.TryInjectSuspendedProcess(
                pid,
                processHandle.DangerousGetHandle(),
                threadHandle.DangerousGetHandle());
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Fail-Open: API hook injection errors MUST NEVER fail headless exec launches.
        }
        finally
        {
            if (threadRef)
            {
                threadHandle.DangerousRelease();
            }

            if (procRef)
            {
                processHandle.DangerousRelease();
            }
        }
    }

    private (ManagedExecJob Job, OverlappedPipePair StdinPipe, OverlappedPipePair StdoutPipe, OverlappedPipePair StderrPipe)
        LaunchManagedProcess(GuestExecStartRequest start, bool isDetached, bool preferInteractiveSession = false)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (start.CommandArgs is null || start.CommandArgs.Count == 0)
        {
            throw new ArgumentException("At least one command argument is required.");
        }

        string? shell = string.IsNullOrWhiteSpace(start.Shell) ? null : start.Shell.Trim().ToLowerInvariant();
        if (shell is not null && shell is not (ExecShellModes.Cmd or ExecShellModes.PowerShell or ExecShellModes.Pwsh))
        {
            throw new ArgumentException($"Unsupported shell mode '{start.Shell}'. Valid values: cmd, powershell, pwsh.");
        }

        lock (_jobsLock)
        {
            if (_activeJobs.Count >= MaxConcurrentActiveJobs)
            {
                throw new InvalidOperationException(
                    $"Maximum concurrent command execution limit ({MaxConcurrentActiveJobs}) reached in this sandbox.");
            }
        }

        bool isServiceRuntime = _isGuestServiceRuntime();
        GuestLogonExecutionContext? interactiveCtx = null;
        if (preferInteractiveSession
            && isServiceRuntime
            && !string.IsNullOrWhiteSpace(start.GuestUsername))
        {
            _ = GuestWtsSessionHelper.TryAcquireInteractiveExecutionContext(
                start.GuestUsername.Trim(),
                start.Elevated,
                _resolveDefaultProfilePath(),
                out interactiveCtx);
        }

        using GuestLogonExecutionContext logonCtx = interactiveCtx
            ?? _logonCache.AcquireExecutionContext(
                start.GuestUsername,
                start.GuestPassword,
                start.Elevated,
                isServiceRuntime,
                _resolveDefaultProfilePath());

        string rawWorkDir = string.IsNullOrWhiteSpace(start.WorkingDirectory)
            ? logonCtx.ProfilePath
            : start.WorkingDirectory.Trim();

        if (!_pathInspector.TryValidateAndResolvePath(
                rawWorkDir,
                logonCtx.ProfilePath,
                start.ExcludedGuestPrefixes,
                out string resolvedWorkDir,
                out _,
                out string? workDirErr))
        {
            throw new UnauthorizedAccessException(workDirErr ?? $"Working directory '{rawWorkDir}' is not permitted.");
        }

        string canonicalWorkDir = _pathInspector.ValidateExistingDirectoryNoReparse(
            resolvedWorkDir,
            start.ExcludedGuestPrefixes);

        Dictionary<string, string> mergedEnv = logonCtx.EnvironmentVariables;
        if (start.EnvironmentVariables is { Count: > 0 } envOverrides)
        {
            for (int i = 0; i < envOverrides.Count; i++)
            {
                string entry = envOverrides[i];
                if (string.IsNullOrEmpty(entry) || entry.Contains('\0', StringComparison.Ordinal))
                {
                    throw new ArgumentException("Environment variable entries must be valid KEY=VALUE strings.");
                }

                int eq = entry.IndexOf('=');
                if (eq <= 0)
                {
                    throw new ArgumentException($"Invalid environment variable '{entry}'. Expected KEY=VALUE.");
                }

                string key = entry[..eq];
                string val = entry[(eq + 1)..];
                mergedEnv[key] = val;
            }
        }

        (string applicationPath, string commandLine, string commandDisplay) = BuildCommandInvocation(
            shell,
            start.CommandArgs,
            canonicalWorkDir,
            mergedEnv,
            start.ExcludedGuestPrefixes);

        _pathInspector.EnsureFilePathNotExcludedCanonical(applicationPath, start.ExcludedGuestPrefixes);

        string pipeSddl = BuildRestrictedPipeSddl(isServiceRuntime);
        OverlappedPipePair? stdinPipe = null;
        OverlappedPipePair? stdoutPipe = null;
        OverlappedPipePair? stderrPipe = null;
        ProcessTreeJobTracker? jobTracker = null;
        SafeKernelHandle? processHandle = null;
        SafeKernelHandle? threadHandle = null;
        CancellationTokenSource? jobCts = null;
        bool registered = false;

        try
        {
            string pipeTag = Guid.NewGuid().ToString("N")[..12];
            stdinPipe = CreateOverlappedPipePair($@"\\.\pipe\msipc.io.{pipeTag}.0", PipeDirection.Out, pipeSddl);
            stdoutPipe = CreateOverlappedPipePair($@"\\.\pipe\msipc.io.{pipeTag}.1", PipeDirection.In, pipeSddl);
            stderrPipe = CreateOverlappedPipePair($@"\\.\pipe\msipc.io.{pipeTag}.2", PipeDirection.In, pipeSddl);

            (processHandle, threadHandle, int pid) = SpawnSuspendedProcess(
                logonCtx.PrimaryToken,
                applicationPath,
                commandLine,
                canonicalWorkDir,
                mergedEnv,
                stdinPipe.ChildHandle,
                stdoutPipe.ChildHandle,
                stderrPipe.ChildHandle,
                logonCtx.DesktopName);

            // Close child pipe ends immediately in parent so EOF propagates deterministically.
            stdinPipe.DisposeChildHandle();
            stdoutPipe.DisposeChildHandle();
            stderrPipe.DisposeChildHandle();

            jobTracker = new ProcessTreeJobTracker(killOnClose: true);
            jobTracker.AssignProcessHandle(processHandle);

            jobTracker.ProcessAdded += OnExecJobProcessAdded;
            if (_telemetryCollector.IsTelemetryEnabled)
            {
                _telemetryCollector.RegisterTrackedRootProcess(
                    pid,
                    applicationPath,
                    commandDisplay,
                    isHeadlessExec: true,
                    suppressLateAttach: true);
            }

            TryInjectApiHooksFailOpen(pid, processHandle, threadHandle);

            if (GuestSystemNative.ResumeThread(threadHandle) == uint.MaxValue)
            {
                int resumeErr = Marshal.GetLastPInvokeError();
                throw new Win32Exception(resumeErr, $"ResumeThread failed for PID {pid} (Win32 error {resumeErr}).");
            }

            threadHandle.Dispose();
            threadHandle = null;

            string executionId = string.IsNullOrWhiteSpace(start.ExecutionId)
                ? $"exec-{Guid.NewGuid().ToString("N")[..12]}"
                : start.ExecutionId.Trim();

            int defaultKb = isDetached ? DefaultDetachedMaxOutputKb : DefaultForegroundMaxOutputKb;
            int clampedKb = Math.Clamp(start.MaxOutputKb > 0 ? start.MaxOutputKb : defaultKb, 1, MaxAllowedOutputKb);

            jobCts = new CancellationTokenSource();
            var managedJob = new ManagedExecJob(
                executionId: executionId,
                guestPid: pid,
                commandDisplay: commandDisplay,
                workingDirectory: canonicalWorkDir,
                userContext: logonCtx.UserContext,
                isDetached: isDetached,
                startedAtUtc: DateTimeOffset.UtcNow,
                jobTracker: jobTracker,
                processHandle: processHandle,
                jobCts: jobCts,
                maxOutputBytes: clampedKb * 1024,
                retainOutputBuffers: isDetached);

            lock (_jobsLock)
            {
                if (_activeJobs.Count >= MaxConcurrentActiveJobs)
                {
                    throw new InvalidOperationException(
                        $"Maximum concurrent command execution limit ({MaxConcurrentActiveJobs}) reached in this sandbox.");
                }

                if (!_activeJobs.TryAdd(executionId, managedJob))
                {
                    throw new InvalidOperationException(
                        $"Execution ID '{executionId}' is already active in this sandbox.");
                }

                Interlocked.Increment(ref _activeExecCount);
                registered = true;
            }

            return (managedJob, stdinPipe, stdoutPipe, stderrPipe);
        }
        catch
        {
            if (!registered)
            {
                if (processHandle is { IsInvalid: false, IsClosed: false })
                {
                    _ = GuestSystemNative.TerminateProcess(processHandle, 1u);
                }

                if (jobTracker is not null)
                {
                    jobTracker.ProcessAdded -= OnExecJobProcessAdded;
                    jobTracker.Dispose();
                }

                threadHandle?.Dispose();
                processHandle?.Dispose();
                jobCts?.Dispose();
                stdinPipe?.Dispose();
                stdoutPipe?.Dispose();
                stderrPipe?.Dispose();
            }

            throw;
        }
    }

    private void OnExecJobProcessAdded(int pid)
    {
        if (_telemetryCollector.IsTelemetryEnabled)
        {
            _telemetryCollector.RegisterJobTrackedProcess(pid, isHeadlessExec: true);
        }
    }

    private void FinalizeManagedJob(
        ManagedExecJob job,
        int? exitCode,
        bool timedOut,
        bool canceled,
        DateTimeOffset completedAtUtc)
    {
        job.MarkCompleted(exitCode, timedOut, canceled, completedAtUtc);

        _telemetryCollector.MarkHeadlessExecProcessExited(job.GuestPid, exitCode);

        ExecJobInfo completedInfo = job.ToJobInfo(includeOutput: job.RetainOutputBuffers);
        bool becameZero = false;

        lock (_jobsLock)
        {
            if (_activeJobs.TryGetValue(job.ExecutionId, out ManagedExecJob? active)
                && ReferenceEquals(active, job)
                && _activeJobs.Remove(job.ExecutionId))
            {
                int remaining = Interlocked.Decrement(ref _activeExecCount);
                if (remaining == 0)
                {
                    becameZero = true;
                }
            }

            if (_completedJobs.ContainsKey(job.ExecutionId))
            {
                _ = _completedJobOrder.Remove(job.ExecutionId);
            }

            _completedJobs[job.ExecutionId] = completedInfo;
            _completedJobOrder.AddLast(job.ExecutionId);
            while (_completedJobOrder.Count > MaxRetainedCompletedJobs)
            {
                string oldestId = _completedJobOrder.First!.Value;
                _completedJobOrder.RemoveFirst();
                _completedJobs.Remove(oldestId);
            }
        }

        job.JobTracker.ProcessAdded -= OnExecJobProcessAdded;
        job.JobTracker.Dispose();
        job.ProcessHandle.Dispose();
        job.JobCts.Dispose();

        if (becameZero)
        {
            try
            {
                _onActiveExecCountBecameZero();
            }
            catch (Exception ex)
            {
                _logger?.LogDebug(ex, "OnActiveExecCountBecameZero callback failed.");
            }
        }
    }

    private bool TryGetJobInfo(string executionId, bool includeOutput, out ExecJobInfo? info)
    {
        lock (_jobsLock)
        {
            if (_activeJobs.TryGetValue(executionId, out ManagedExecJob? active))
            {
                info = active.ToJobInfo(includeOutput);
                return true;
            }

            if (_completedJobs.TryGetValue(executionId, out ExecJobInfo? completed))
            {
                info = includeOutput ? completed : completed with { StdoutBase64 = null, StderrBase64 = null };
                return true;
            }
        }

        info = null;
        return false;
    }

    private (string ApplicationPath, string CommandLine, string Display) BuildCommandInvocation(
        string? shell,
        IReadOnlyList<string> commandArgs,
        string workingDirectory,
        Dictionary<string, string> env,
        IReadOnlyList<string>? excludedPrefixes)
    {
        string systemDir = Environment.SystemDirectory;
        string cmdExe = Path.Combine(systemDir, "cmd.exe");

        if (shell == ExecShellModes.Cmd)
        {
            string script = string.Join(' ', commandArgs);
            if (string.IsNullOrWhiteSpace(script))
            {
                throw new ArgumentException("A non-empty command string is required for --shell cmd.");
            }

            if (script.Contains('\r', StringComparison.Ordinal) || script.Contains('\n', StringComparison.Ordinal))
            {
                throw new ArgumentException(
                    "--shell cmd does not support multiline scripts. Use --shell powershell or pass a script file instead.");
            }

            string cmdLine = $"\"{cmdExe}\" /d /s /c \"chcp 65001 >nul & {script}\"";
            return (cmdExe, cmdLine, $"cmd: {TruncateDisplay(script)}");
        }

        if (shell is ExecShellModes.PowerShell or ExecShellModes.Pwsh)
        {
            string script = string.Join(' ', commandArgs);
            if (string.IsNullOrWhiteSpace(script))
            {
                throw new ArgumentException($"A non-empty script is required for --shell {shell}.");
            }

            string psExe = ResolvePowerShellExecutable(shell, env);
            string wrappedScript =
                "[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false); "
                + "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
                + "$OutputEncoding = [System.Text.UTF8Encoding]::new($false);\n"
                + script;
            string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(wrappedScript));
            string cmdLine = $"\"{psExe}\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}";
            return (psExe, cmdLine, $"{shell}: {TruncateDisplay(script)}");
        }

        string rawProgram = commandArgs[0].Trim();
        if (string.IsNullOrWhiteSpace(rawProgram))
        {
            throw new ArgumentException("Command executable cannot be empty.");
        }

        string resolvedExe = ResolveExecutablePath(rawProgram, workingDirectory, env);
        _pathInspector.EnsureFilePathNotExcludedCanonical(resolvedExe, excludedPrefixes);

        string ext = Path.GetExtension(resolvedExe);
        if (ext.Equals(".cmd", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".bat", StringComparison.OrdinalIgnoreCase))
        {
            var sb = new StringBuilder();
            sb.Append('"').Append(cmdExe).Append("\" /d /s /c \"");
            sb.Append(QuoteCmdBatchArg(resolvedExe));
            for (int i = 1; i < commandArgs.Count; i++)
            {
                sb.Append(' ').Append(QuoteCmdBatchArg(commandArgs[i]));
            }

            sb.Append('"');
            return (cmdExe, sb.ToString(), TruncateDisplay(BuildDisplayFromArgs(commandArgs)));
        }

        var directSb = new StringBuilder();
        directSb.Append(QuoteWin32Arg(resolvedExe));
        for (int i = 1; i < commandArgs.Count; i++)
        {
            directSb.Append(' ').Append(QuoteWin32Arg(commandArgs[i]));
        }

        return (resolvedExe, directSb.ToString(), TruncateDisplay(BuildDisplayFromArgs(commandArgs)));
    }

    private static string ResolvePowerShellExecutable(string shell, Dictionary<string, string> env)
    {
        if (shell == ExecShellModes.PowerShell)
        {
            string winPs = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
            if (File.Exists(winPs))
            {
                return winPs;
            }

            return ResolveExecutablePath("powershell.exe", Environment.SystemDirectory, env);
        }

        string? fromPath = TryFindInPath("pwsh.exe", env, [".EXE"]);
        if (!string.IsNullOrWhiteSpace(fromPath))
        {
            return fromPath;
        }

        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(programFiles))
        {
            string standardPwsh = Path.Combine(programFiles, "PowerShell", "7", "pwsh.exe");
            if (File.Exists(standardPwsh))
            {
                return standardPwsh;
            }
        }

        throw new FileNotFoundException(
            "pwsh.exe (PowerShell 7) was not found inside the sandbox. Install PowerShell 7 or use --shell powershell.",
            "pwsh.exe");
    }

    private static string ResolveExecutablePath(
        string rawProgram,
        string workingDirectory,
        Dictionary<string, string> env)
    {
        string[] pathExts = ParsePathExts(env);
        bool hasSeparator = rawProgram.Contains('\\', StringComparison.Ordinal)
            || rawProgram.Contains('/', StringComparison.Ordinal)
            || (rawProgram.Length >= 2 && rawProgram[1] == ':');

        if (hasSeparator)
        {
            string candidateBase = Path.IsPathRooted(rawProgram)
                ? Path.GetFullPath(rawProgram)
                : Path.GetFullPath(Path.Combine(workingDirectory, rawProgram));

            string? resolved = TryResolveFileWithPathExts(candidateBase, pathExts);
            if (!string.IsNullOrWhiteSpace(resolved))
            {
                return resolved;
            }

            throw new FileNotFoundException($"Command executable '{rawProgram}' was not found inside the sandbox.", candidateBase);
        }

        string? inPath = TryFindInPath(rawProgram, env, pathExts);
        if (!string.IsNullOrWhiteSpace(inPath))
        {
            return inPath;
        }

        string? inWorkDir = TryResolveFileWithPathExts(Path.Combine(workingDirectory, rawProgram), pathExts);
        if (!string.IsNullOrWhiteSpace(inWorkDir))
        {
            return inWorkDir;
        }

        throw new FileNotFoundException(
            $"Command '{rawProgram}' was not found in PATH or the working directory inside the sandbox.",
            rawProgram);
    }

    private static string? TryFindInPath(
        string programName,
        Dictionary<string, string> env,
        string[] pathExts)
    {
        string pathValue = env.TryGetValue("PATH", out string? p) && !string.IsNullOrWhiteSpace(p)
            ? p
            : Environment.GetEnvironmentVariable("PATH") ?? string.Empty;

        string[] dirs = pathValue.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (string dir in dirs)
        {
            string trimmedDir = dir.Trim('"');
            if (string.IsNullOrWhiteSpace(trimmedDir))
            {
                continue;
            }

            string candidate;
            try
            {
                candidate = Path.Combine(trimmedDir, programName);
            }
            catch (ArgumentException)
            {
                continue;
            }

            string? found = TryResolveFileWithPathExts(candidate, pathExts);
            if (!string.IsNullOrWhiteSpace(found))
            {
                return found;
            }
        }

        return null;
    }

    private static string? TryResolveFileWithPathExts(string candidateBase, string[] pathExts)
    {
        try
        {
            if (File.Exists(candidateBase))
            {
                return Path.GetFullPath(candidateBase);
            }

            if (string.IsNullOrEmpty(Path.GetExtension(candidateBase)))
            {
                for (int i = 0; i < pathExts.Length; i++)
                {
                    string withExt = candidateBase + pathExts[i];
                    if (File.Exists(withExt))
                    {
                        return Path.GetFullPath(withExt);
                    }
                }
            }
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
        }

        return null;
    }

    private static string[] ParsePathExts(Dictionary<string, string> env)
    {
        if (!env.TryGetValue("PATHEXT", out string? raw) || string.IsNullOrWhiteSpace(raw))
        {
            return s_defaultPathExts;
        }

        string[] parts = raw.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return parts.Length > 0 ? parts : s_defaultPathExts;
    }

    private static string QuoteCmdBatchArg(string arg)
    {
        if (arg.Contains('\r', StringComparison.Ordinal) || arg.Contains('\n', StringComparison.Ordinal))
        {
            throw new ArgumentException(
                "Arguments passed directly to .bat/.cmd files cannot contain line breaks. Use --shell powershell or pass inputs via file/stdin.");
        }

        if (arg.Length == 0)
        {
            return "\"\"";
        }

        bool hasQuote = false;
        bool hasCmdMeta = false;
        bool needsQuotes = false;
        for (int i = 0; i < arg.Length; i++)
        {
            char c = arg[i];
            if (c == '"')
            {
                hasQuote = true;
                needsQuotes = true;
            }
            else if (c is '&' or '|' or '<' or '>' or '^' or '(' or ')')
            {
                hasCmdMeta = true;
                needsQuotes = true;
            }
            else if (c is ' ' or '\t' or '%' or '!' or ';' or ',' or '=')
            {
                needsQuotes = true;
            }
        }

        if (hasQuote && hasCmdMeta)
        {
            throw new ArgumentException(
                "Arguments passed directly to .bat/.cmd files cannot combine double quotes with cmd.exe shell operators (&, |, <, >, ^, (, )). Use --shell cmd explicitly or pass inputs via environment/file.");
        }

        if (!needsQuotes)
        {
            return arg;
        }

        var sb = new StringBuilder(arg.Length + 4);
        sb.Append('"');
        int backslashes = 0;
        for (int i = 0; i < arg.Length; i++)
        {
            char c = arg[i];
            if (c == '\\')
            {
                backslashes++;
            }
            else if (c == '"')
            {
                sb.Append('\\', (backslashes * 2) + 1);
                sb.Append('"');
                backslashes = 0;
            }
            else
            {
                if (backslashes > 0)
                {
                    sb.Append('\\', backslashes);
                    backslashes = 0;
                }

                sb.Append(c);
            }
        }

        if (backslashes > 0)
        {
            sb.Append('\\', backslashes * 2);
        }

        sb.Append('"');
        return sb.ToString();
    }

    private static string QuoteWin32Arg(string arg)
    {
        if (arg.Length == 0)
        {
            return "\"\"";
        }

        bool needsQuotes = false;
        for (int i = 0; i < arg.Length; i++)
        {
            char c = arg[i];
            if (c is ' ' or '\t' or '"')
            {
                needsQuotes = true;
                break;
            }
        }

        if (!needsQuotes)
        {
            return arg;
        }

        var sb = new StringBuilder(arg.Length + 4);
        sb.Append('"');
        int backslashes = 0;
        for (int i = 0; i < arg.Length; i++)
        {
            char c = arg[i];
            if (c == '\\')
            {
                backslashes++;
            }
            else if (c == '"')
            {
                sb.Append('\\', (backslashes * 2) + 1);
                sb.Append('"');
                backslashes = 0;
            }
            else
            {
                if (backslashes > 0)
                {
                    sb.Append('\\', backslashes);
                    backslashes = 0;
                }

                sb.Append(c);
            }
        }

        if (backslashes > 0)
        {
            sb.Append('\\', backslashes * 2);
        }

        sb.Append('"');
        return sb.ToString();
    }

    private static string BuildDisplayFromArgs(IReadOnlyList<string> args)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < args.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(' ');
            }

            sb.Append(QuoteWin32Arg(args[i]));
        }

        return sb.ToString();
    }

    private static string TruncateDisplay(string text)
    {
        const int MaxChars = 160;
        string singleLine = text.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return singleLine.Length <= MaxChars ? singleLine : singleLine[..(MaxChars - 3)] + "...";
    }

    private static string BuildRestrictedPipeSddl(bool isServiceRuntime)
    {
        if (isServiceRuntime)
        {
            return "D:P(A;;GA;;;SY)";
        }

        string currentSid = PipeSecurityHelper.GetCurrentUserSid();
        return $"D:P(A;;GA;;;{currentSid})";
    }

    private static unsafe OverlappedPipePair CreateOverlappedPipePair(
        string pipeName,
        PipeDirection parentDirection,
        string sddl)
    {
        if (!GuestSystemNative.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl,
                GuestSystemNative.SddlRevision1,
                out nint sdPtr,
                out _))
        {
            int err = Marshal.GetLastPInvokeError();
            throw new Win32Exception(err, $"ConvertStringSecurityDescriptorToSecurityDescriptorW failed (Win32 error {err}).");
        }

        SafePipeHandle? parentHandle = null;
        SafeFileHandle? childHandle = null;

        try
        {
            GuestSystemNative.SecurityAttributes parentSa = new()
            {
                Length = (uint)sizeof(GuestSystemNative.SecurityAttributes),
                SecurityDescriptor = sdPtr,
                InheritHandle = 0,
            };

            uint openMode = (parentDirection == PipeDirection.In
                    ? GuestSystemNative.PipeAccessInbound
                    : GuestSystemNative.PipeAccessOutbound)
                | GuestSystemNative.FileFlagOverlapped
                | GuestSystemNative.FileFlagFirstPipeInstance;

            uint pipeMode = GuestSystemNative.PipeTypeByte
                | GuestSystemNative.PipeReadmodeByte
                | GuestSystemNative.PipeWait
                | GuestSystemNative.PipeRejectRemoteClients;

            parentHandle = GuestSystemNative.CreateNamedPipeW(
                pipeName,
                openMode,
                pipeMode,
                maxInstances: 1u,
                outBufferSize: 65536u,
                inBufferSize: 65536u,
                defaultTimeOut: 0u,
                &parentSa);

            if (parentHandle.IsInvalid)
            {
                int err = Marshal.GetLastPInvokeError();
                throw new Win32Exception(err, $"CreateNamedPipeW failed for '{pipeName}' (Win32 error {err}).");
            }

            GuestSystemNative.SecurityAttributes childSa = new()
            {
                Length = (uint)sizeof(GuestSystemNative.SecurityAttributes),
                SecurityDescriptor = nint.Zero,
                InheritHandle = 1,
            };

            uint childAccess = parentDirection == PipeDirection.In
                ? GuestSystemNative.GenericWrite
                : GuestSystemNative.GenericRead;

            childHandle = GuestSystemNative.CreateFileSafeHandleW(
                pipeName,
                childAccess,
                shareMode: 0u,
                &childSa,
                GuestSystemNative.OpenExisting,
                GuestSystemNative.FileAttributeNormal,
                nint.Zero);

            if (childHandle.IsInvalid)
            {
                int err = Marshal.GetLastPInvokeError();
                throw new Win32Exception(err, $"CreateFileW failed for child pipe '{pipeName}' (Win32 error {err}).");
            }

            if (!GuestSystemNative.SetHandleInformation(
                    childHandle,
                    GuestSystemNative.HandleFlagInherit,
                    GuestSystemNative.HandleFlagInherit))
            {
                int err = Marshal.GetLastPInvokeError();
                throw new Win32Exception(err, $"SetHandleInformation failed for child pipe '{pipeName}' (Win32 error {err}).");
            }

            var parentStream = new NamedPipeServerStream(
                parentDirection,
                isAsync: true,
                isConnected: true,
                parentHandle);
            parentHandle = null; // Ownership transferred to parentStream.

            SafeFileHandle ownedChild = childHandle;
            childHandle = null;
            return new OverlappedPipePair(parentStream, ownedChild);
        }
        finally
        {
            childHandle?.Dispose();
            parentHandle?.Dispose();
            if (sdPtr != nint.Zero)
            {
                _ = GuestSystemNative.LocalFree(sdPtr);
            }
        }
    }

    private static unsafe (SafeKernelHandle ProcessHandle, SafeKernelHandle ThreadHandle, int ProcessId) SpawnSuspendedProcess(
        SafeKernelHandle? userPrimaryToken,
        string applicationPath,
        string commandLine,
        string workingDirectory,
        Dictionary<string, string> environment,
        SafeFileHandle childStdIn,
        SafeFileHandle childStdOut,
        SafeFileHandle childStdErr,
        string? desktopName)
    {
        char[] commandLineBuffer = new char[commandLine.Length + 1];
        commandLine.CopyTo(commandLineBuffer);

        char[] envBlock = BuildUnicodeEnvironmentBlock(environment);
        char[] desktopBuffer;
        if (!string.IsNullOrEmpty(desktopName))
        {
            desktopBuffer = new char[desktopName.Length + 1];
            desktopName.CopyTo(desktopBuffer);
        }
        else
        {
            desktopBuffer = ['\0'];
        }

        bool inRef = false;
        bool outRef = false;
        bool errRef = false;
        nint attrListPtr = nint.Zero;
        bool attrListInitialized = false;

        try
        {
            childStdIn.DangerousAddRef(ref inRef);
            childStdOut.DangerousAddRef(ref outRef);
            childStdErr.DangerousAddRef(ref errRef);

            nint* inheritHandles = stackalloc nint[3];
            inheritHandles[0] = childStdIn.DangerousGetHandle();
            inheritHandles[1] = childStdOut.DangerousGetHandle();
            inheritHandles[2] = childStdErr.DangerousGetHandle();

            nuint attrListSize = 0;
            _ = GuestSystemNative.InitializeProcThreadAttributeList(nint.Zero, 1u, 0u, ref attrListSize);
            if (attrListSize == 0)
            {
                int err = Marshal.GetLastPInvokeError();
                throw new Win32Exception(err, $"InitializeProcThreadAttributeList size query failed (Win32 error {err}).");
            }

            attrListPtr = (nint)NativeMemory.AllocZeroed(attrListSize);
            if (!GuestSystemNative.InitializeProcThreadAttributeList(attrListPtr, 1u, 0u, ref attrListSize))
            {
                int err = Marshal.GetLastPInvokeError();
                throw new Win32Exception(err, $"InitializeProcThreadAttributeList failed (Win32 error {err}).");
            }

            attrListInitialized = true;

            if (!GuestSystemNative.UpdateProcThreadAttribute(
                    attrListPtr,
                    0u,
                    GuestSystemNative.ProcThreadAttributeHandleList,
                    inheritHandles,
                    (nuint)(3 * sizeof(nint)),
                    previousValue: null,
                    returnSize: null))
            {
                int err = Marshal.GetLastPInvokeError();
                throw new Win32Exception(err, $"UpdateProcThreadAttribute(HANDLE_LIST) failed (Win32 error {err}).");
            }

            uint creationFlags = GuestSystemNative.CreateSuspended
                | GuestSystemNative.CreateNoWindow
                | GuestSystemNative.CreateUnicodeEnvironment
                | GuestSystemNative.ExtendedStartupInfoPresent;

            GuestSystemNative.ProcessInformation procInfo;
            fixed (char* cmdPtr = commandLineBuffer)
            fixed (char* envPtr = envBlock)
            fixed (char* desktopPtr = desktopBuffer)
            {
                GuestSystemNative.StartupInfoExW startupEx = default;
                startupEx.StartupInfo.Cb = (uint)sizeof(GuestSystemNative.StartupInfoExW);
                startupEx.StartupInfo.Desktop = (nint)desktopPtr;
                startupEx.StartupInfo.Flags = GuestSystemNative.StartfUseStdHandles | GuestSystemNative.StartfUseShowWindow;
                startupEx.StartupInfo.ShowWindow = GuestSystemNative.SwHide;
                startupEx.StartupInfo.StdInput = inheritHandles[0];
                startupEx.StartupInfo.StdOutput = inheritHandles[1];
                startupEx.StartupInfo.StdError = inheritHandles[2];
                startupEx.AttributeList = attrListPtr;

                bool created = userPrimaryToken is not null
                    ? GuestSystemNative.CreateProcessAsUserExW(
                        userPrimaryToken,
                        applicationPath,
                        cmdPtr,
                        nint.Zero,
                        nint.Zero,
                        inheritHandles: true,
                        creationFlags,
                        (nint)envPtr,
                        workingDirectory,
                        ref startupEx,
                        out procInfo)
                    : GuestSystemNative.CreateProcessExW(
                        applicationPath,
                        cmdPtr,
                        nint.Zero,
                        nint.Zero,
                        inheritHandles: true,
                        creationFlags,
                        (nint)envPtr,
                        workingDirectory,
                        ref startupEx,
                        out procInfo);

                if (!created)
                {
                    int err = Marshal.GetLastPInvokeError();
                    string apiName = userPrimaryToken is not null ? "CreateProcessAsUserW" : "CreateProcessW";
                    throw new Win32Exception(err, $"{apiName} failed for '{applicationPath}' (Win32 error {err}).");
                }
            }

            return (
                new SafeKernelHandle(procInfo.ProcessHandle, ownsHandle: true),
                new SafeKernelHandle(procInfo.ThreadHandle, ownsHandle: true),
                checked((int)procInfo.ProcessId));
        }
        finally
        {
            if (attrListInitialized)
            {
                GuestSystemNative.DeleteProcThreadAttributeList(attrListPtr);
            }

            if (attrListPtr != nint.Zero)
            {
                NativeMemory.Free((void*)attrListPtr);
            }

            if (errRef)
            {
                childStdErr.DangerousRelease();
            }

            if (outRef)
            {
                childStdOut.DangerousRelease();
            }

            if (inRef)
            {
                childStdIn.DangerousRelease();
            }
        }
    }

    private static char[] BuildUnicodeEnvironmentBlock(Dictionary<string, string> environment)
    {
        var entries = new List<KeyValuePair<string, string>>(environment);
        entries.Sort(static (a, b) => string.Compare(a.Key, b.Key, StringComparison.OrdinalIgnoreCase));

        int totalChars = 1; // Final double-null terminator.
        for (int i = 0; i < entries.Count; i++)
        {
            totalChars += entries[i].Key.Length + 1 + entries[i].Value.Length + 1;
        }

        if (entries.Count == 0)
        {
            return ['\0', '\0'];
        }

        char[] block = new char[totalChars];
        int offset = 0;
        for (int i = 0; i < entries.Count; i++)
        {
            string key = entries[i].Key;
            string value = entries[i].Value;
            key.CopyTo(block.AsSpan(offset));
            offset += key.Length;
            block[offset++] = '=';
            value.CopyTo(block.AsSpan(offset));
            offset += value.Length;
            block[offset++] = '\0';
        }

        block[offset] = '\0';
        return block;
    }

    private static async Task WaitForProcessHandleExitAsync(
        SafeKernelHandle processHandle,
        CancellationToken cancellationToken)
    {
        if (GuestSystemNative.WaitForSingleObject(processHandle, 0u) == GuestSystemNative.WaitObject0)
        {
            return;
        }

        using var waitHandle = new KernelProcessWaitHandle(processHandle);
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        RegisteredWaitHandle? registered = null;
        try
        {
            registered = ThreadPool.RegisterWaitForSingleObject(
                waitHandle,
                static (state, _) => ((TaskCompletionSource)state!).TrySetResult(),
                tcs,
                Timeout.Infinite,
                executeOnlyOnce: true);

            using CancellationTokenRegistration cancelReg = cancellationToken.Register(
                static state => ((TaskCompletionSource)state!).TrySetCanceled(),
                tcs);

            await tcs.Task.ConfigureAwait(false);
        }
        finally
        {
            registered?.Unregister(waitObject: null);
        }
    }

    private static async Task PumpOutputToStreamAsync(
        Stream pipeStream,
        string frameType,
        Stream controlStream,
        SemaphoreSlim writeLock,
        Action<long> onBytesSent,
        Action onStreamBroken,
        CancellationToken cancellationToken)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(MaxStreamFrameDataBytes);
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                int read;
                try
                {
                    read = await pipeStream.ReadAsync(
                        buffer.AsMemory(0, MaxStreamFrameDataBytes),
                        cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (IOException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }

                if (read <= 0)
                {
                    break;
                }

                onBytesSent(read);
                string b64 = Convert.ToBase64String(buffer, 0, read);
                try
                {
                    await SendFrameSerializedAsync(
                        controlStream,
                        writeLock,
                        new ExecStreamFrame(frameType, DataBase64: b64),
                        cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
                {
                    onStreamBroken();
                    break;
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async Task PumpOutputToBufferAsync(
        Stream pipeStream,
        BoundedByteBuffer bufferTarget,
        CancellationToken cancellationToken)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(MaxStreamFrameDataBytes);
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                int read;
                try
                {
                    read = await pipeStream.ReadAsync(
                        buffer.AsMemory(0, MaxStreamFrameDataBytes),
                        cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (IOException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }

                if (read <= 0)
                {
                    break;
                }

                bufferTarget.Append(buffer.AsSpan(0, read));
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async Task PumpClientInputFramesAsync(
        Stream controlStream,
        Stream? stdinStream,
        ManagedExecJob job,
        CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                ExecStreamFrame? frame = await IpcFraming.ReceiveAsync(
                    controlStream,
                    SandvisorIpcJsonContext.Default.ExecStreamFrame,
                    cancellationToken).ConfigureAwait(false);

                if (frame is null)
                {
                    // Client disconnected before completion: cascade cancel to guest process tree.
                    job.RequestCancel(timedOut: false);
                    return;
                }

                if (string.Equals(frame.Type, ExecStreamFrameTypes.Cancel, StringComparison.OrdinalIgnoreCase))
                {
                    job.RequestCancel(timedOut: false);
                    return;
                }

                if (string.Equals(frame.Type, ExecStreamFrameTypes.StdinEof, StringComparison.OrdinalIgnoreCase))
                {
                    if (stdinStream is not null)
                    {
                        try
                        {
                            await stdinStream.DisposeAsync().ConfigureAwait(false);
                        }
                        catch (IOException)
                        {
                        }
                        catch (ObjectDisposedException)
                        {
                        }

                        stdinStream = null;
                    }

                    continue;
                }

                if (string.Equals(frame.Type, ExecStreamFrameTypes.Stdin, StringComparison.OrdinalIgnoreCase)
                    && stdinStream is not null
                    && !string.IsNullOrEmpty(frame.DataBase64))
                {
                    byte[] bytes;
                    try
                    {
                        bytes = Convert.FromBase64String(frame.DataBase64);
                    }
                    catch (FormatException)
                    {
                        continue;
                    }

                    if (bytes.Length > 0)
                    {
                        try
                        {
                            await stdinStream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
                            await stdinStream.FlushAsync(cancellationToken).ConfigureAwait(false);
                        }
                        catch (IOException)
                        {
                            // Child process closed stdin early; ignore remaining stdin writes.
                            stdinStream = null;
                        }
                        catch (ObjectDisposedException)
                        {
                            stdinStream = null;
                        }
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is IOException or EndOfStreamException or ObjectDisposedException or InvalidDataException)
        {
            job.RequestCancel(timedOut: false);
        }
    }

    private static async Task SendFrameSerializedAsync(
        Stream controlStream,
        SemaphoreSlim writeLock,
        ExecStreamFrame frame,
        CancellationToken cancellationToken)
    {
        await writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await IpcFraming.SendAsync(
                controlStream,
                frame,
                SandvisorIpcJsonContext.Default.ExecStreamFrame,
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            writeLock.Release();
        }
    }

    private static (string Code, string Message) ClassifyLaunchException(Exception ex)
    {
        return ex switch
        {
            ArgumentException => (IpcErrorCodes.InvalidArgument, ex.Message),
            UnauthorizedAccessException => (IpcErrorCodes.AccessDenied, ex.Message),
            FileNotFoundException or DirectoryNotFoundException => (IpcErrorCodes.NotFound, ex.Message),
            InvalidOperationException => (IpcErrorCodes.Conflict, ex.Message),
            _ => ("ExecStartFailed", ex.Message),
        };
    }
}
