using System.ComponentModel;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.GuestAgent.Services;

namespace Sandvisor.GuestAgent.Hooks;

/// <summary>
/// Singleton host coordinator for in-guest user-mode API hooking: manages B6 read-only hook DLL
/// staging, Fail-Open Early-Bird APC injection for suspended processes, bounded non-blocking
/// Fail-Open Late-Attach for promoted running processes, zero-trust MPSC ring consumption, host
/// kill-switch propagation, and crash circuit breaking.
/// </summary>
public sealed class GuestApiHookManager : IDisposable
{
    private const int LateAttachChannelCapacity = 128;
    private const int MaxAttemptedLateAttachStartKeys = 4096;
    private const int PidLockStripeCount = 32;
    private static readonly TimeSpan s_lateAttachUninitializedRetryDelay = TimeSpan.FromMilliseconds(60);

    private readonly KernelTelemetryCollector _telemetryCollector;
    private readonly HookBinaryStager _stager;
    private readonly ApiHookInjector _injector;
    private readonly HookRingConsumer _consumer;
    private readonly MemorySnapshotWorker _snapshotWorker;
    private readonly Action<CapturedMemoryArtifact>? _onMemoryArtifactCaptured;
    private readonly ILogger<GuestApiHookManager>? _logger;
    private readonly Lock[] _pidInjectionLocks = CreatePidLockStripes();
    private readonly Lock _attemptedStartKeysLock = new();
    private readonly HashSet<ulong> _attemptedLateAttachStartKeys = [];
    private readonly Channel<(int Pid, ulong ProcessStartKey)> _lateAttachChannel;
    private readonly CancellationTokenSource _lateAttachCts = new();
    private readonly Lock _lateAttachWorkerLock = new();

    private Task? _lateAttachWorkerTask;
    private int _enabled;
    private int _hostKillSwitchActive;
    private int _circuitBreakerTripped;
    private int _disposed;

    public GuestApiHookManager(
        KernelTelemetryCollector telemetryCollector,
        ILogger<GuestApiHookManager>? logger = null,
        string? hookStagingDirectory = null,
        string? localFallbackDirectory = null,
        string? memoryCaptureDirectory = null)
        : this(
            telemetryCollector,
            logger,
            hookStagingDirectory,
            localFallbackDirectory,
            memoryCaptureDirectory,
            onMemoryArtifactCaptured: null)
    {
    }

    internal GuestApiHookManager(
        KernelTelemetryCollector telemetryCollector,
        ILogger<GuestApiHookManager>? logger,
        string? hookStagingDirectory,
        string? localFallbackDirectory,
        string? memoryCaptureDirectory,
        Action<CapturedMemoryArtifact>? onMemoryArtifactCaptured)
    {
        ArgumentNullException.ThrowIfNull(telemetryCollector);

        _telemetryCollector = telemetryCollector;
        _logger = logger;
        _onMemoryArtifactCaptured = onMemoryArtifactCaptured;
        _stager = new HookBinaryStager(hookStagingDirectory, localFallbackDirectory, logger);
        _injector = new ApiHookInjector(_stager, logger);
        MemorySnapshotWorker? workerRef = null;
        _consumer = new HookRingConsumer(
            _telemetryCollector,
            _injector,
            () => CanInjectNewProcesses,
            OnCircuitBreakerTripped,
            memoryCaptureDirectory,
            logger,
            onSnapshotRequestPending: () => Volatile.Read(ref workerRef)?.SignalWake(),
            onInlineMemoryArtifactCaptured: HandleCapturedMemoryArtifact,
            getHookArtifactNames: GetActiveHookArtifactNames,
            tryInjectChildProcess: TryInjectChildProcessSynchronized);
        _snapshotWorker = new MemorySnapshotWorker(
            _telemetryCollector,
            _consumer.CopyActiveSessionsWithRef,
            HandleCapturedMemoryArtifact,
            logger);
        Volatile.Write(ref workerRef, _snapshotWorker);

        _lateAttachChannel = Channel.CreateBounded<(int Pid, ulong ProcessStartKey)>(
            new BoundedChannelOptions(LateAttachChannelCapacity)
            {
                SingleReader = true,
                SingleWriter = false,
                FullMode = BoundedChannelFullMode.DropWrite,
            });

        _enabled = _telemetryCollector.IsApiHookingEnabled ? 1 : 0;
        _hostKillSwitchActive = _telemetryCollector.IsKillSwitchActive ? 1 : 0;
        _telemetryCollector.KillSwitchChanged += OnTelemetryKillSwitchChanged;
        _telemetryCollector.TrackedProcessPromoted += OnTrackedProcessPromoted;
        if (CanInjectNewProcesses)
        {
            EnsureLateAttachWorkerStarted();
        }
    }

    public bool IsEnabled => Volatile.Read(ref _enabled) != 0;

    public bool IsCircuitBreakerTripped => Volatile.Read(ref _circuitBreakerTripped) != 0;

    public bool IsKillSwitchActive =>
        Volatile.Read(ref _hostKillSwitchActive) != 0 || Volatile.Read(ref _circuitBreakerTripped) != 0;

    public bool CanInjectNewProcesses =>
        Volatile.Read(ref _disposed) == 0
        && Volatile.Read(ref _enabled) != 0
        && Volatile.Read(ref _hostKillSwitchActive) == 0
        && Volatile.Read(ref _circuitBreakerTripped) == 0;

    public int ActiveSessionCount => _consumer.ActiveSessionCount;

    public string ActiveHookStagingDirectory => _stager.ActiveStagingDirectory;

    public string StagingDirectory => _stager.ActiveStagingDirectory;

    public string? StagedX64FileName => _stager.StagedX64FileName;

    public string? StagedX86FileName => _stager.StagedX86FileName;

    public void SetEnabled(bool enabled)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        int previous = Interlocked.Exchange(ref _enabled, enabled ? 1 : 0);
        _telemetryCollector.SetApiHookingEnabled(enabled);

        if (enabled && !IsKillSwitchActive)
        {
            _consumer.EnsureStarted();
            _snapshotWorker.EnsureStarted();
            EnsureLateAttachWorkerStarted();
            _consumer.SetAllSessionsKillSwitch(active: false);

            if (previous == 0)
            {
                IReadOnlyList<(int ProcessId, ulong ProcessStartKey)> aliveTracked =
                    _telemetryCollector.GetAliveNonNoisyTrackedProcessesSnapshot();
                for (int i = 0; i < aliveTracked.Count; i++)
                {
                    EnqueueLateAttachCandidate(aliveTracked[i].ProcessId, aliveTracked[i].ProcessStartKey);
                }
            }
        }
        else if (!enabled)
        {
            _consumer.SetAllSessionsKillSwitch(active: true);
        }

        if (_logger is not null)
        {
            GuestApiHookManagerLog.EnabledStateChanged(_logger, enabled, IsKillSwitchActive);
        }
    }

    public void ActivateKillSwitch(string reason)
    {
        Volatile.Write(ref _hostKillSwitchActive, 1);
        _consumer.SetAllSessionsKillSwitch(active: true);

        if (_logger is not null)
        {
            GuestApiHookManagerLog.KillSwitchActivated(_logger, reason);
        }
    }

    internal StagedHookBinaryInfo? StageHookBinaryChunk(
        string architecture,
        byte[] chunkBytes,
        long fileOffset,
        bool isFinalChunk,
        string? expectedSha256 = null,
        string? stagingDirectory = null,
        string? stagedFileName = null)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return _stager.StageChunk(
            architecture,
            chunkBytes,
            fileOffset,
            isFinalChunk,
            expectedSha256,
            stagingDirectory,
            stagedFileName);
    }

    internal StagedHookBinaryInfo StageHookBinary(
        string architecture,
        byte[] binaryBytes,
        string? expectedSha256 = null,
        string? stagingDirectory = null,
        string? stagedFileName = null)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return _stager.StageBinary(
            architecture,
            binaryBytes,
            expectedSha256,
            stagingDirectory,
            stagedFileName);
    }

    internal HookInjectionResult TryInjectSuspendedProcess(
        int pid,
        nint processHandle,
        nint threadHandle) =>
        TryInjectSuspendedProcessCore(pid, processHandle, threadHandle, isRootProcess: true);

    private HookInjectionResult TryInjectChildProcessSynchronized(
        int pid,
        nint processHandle,
        nint threadHandle) =>
        TryInjectSuspendedProcessCore(pid, processHandle, threadHandle, isRootProcess: false);

    private HookInjectionResult TryInjectSuspendedProcessCore(
        int pid,
        nint processHandle,
        nint threadHandle,
        bool isRootProcess)
    {
        if (!CanInjectNewProcesses)
        {
            return new HookInjectionResult(HookInjectionStatus.Skipped, null, "ApiHookingDisabledOrKilled");
        }

        if (pid <= 4 || pid == Environment.ProcessId)
        {
            return new HookInjectionResult(HookInjectionStatus.Skipped, null, "ApiHookingDisabledOrInvalidPid");
        }

        lock (_pidInjectionLocks[pid & (PidLockStripeCount - 1)])
        {
            return TryInjectSuspendedProcessLocked(pid, processHandle, threadHandle, isRootProcess);
        }
    }

    private HookInjectionResult TryInjectSuspendedProcessLocked(
        int pid,
        nint processHandle,
        nint threadHandle,
        bool isRootProcess)
    {
        if (!CanInjectNewProcesses)
        {
            return new HookInjectionResult(HookInjectionStatus.Skipped, null, "ApiHookingDisabledOrKilled");
        }

        if (!_consumer.CanAcceptSession(pid))
        {
            return new HookInjectionResult(HookInjectionStatus.Skipped, null, "SessionCapOrDuplicatePid");
        }

        try
        {
            _consumer.EnsureStarted();
            _snapshotWorker.EnsureStarted();
            HookInjectionResult result = _injector.TryInjectSuspendedProcess(
                pid,
                processHandle,
                threadHandle,
                isRootProcess: isRootProcess,
                activeSessionCount: _consumer.ActiveSessionCount);
            if (result.Status == HookInjectionStatus.Injected && result.Session is not null)
            {
                _consumer.RegisterSession(result.Session);
            }

            return result;
        }
        catch (Exception ex) when (ex is Win32Exception
            or InvalidOperationException
            or IOException
            or UnauthorizedAccessException
            or ObjectDisposedException)
        {
            // Fail-Open: injection failures MUST NEVER break process creation.
            if (_logger is not null)
            {
                GuestApiHookManagerLog.FailOpenInjectionException(_logger, pid, ex);
            }

            return new HookInjectionResult(HookInjectionStatus.Failed, null, ex.Message);
        }
    }

    internal unsafe HookInjectionResult TryAttachRunningProcessByPid(
        int pid,
        ulong expectedProcessStartKey = 0ul)
    {
        if (!CanInjectNewProcesses || pid <= 4 || pid == Environment.ProcessId)
        {
            return new HookInjectionResult(HookInjectionStatus.Skipped, null, "ApiHookingDisabledOrInvalidPid");
        }

        if (expectedProcessStartKey != 0ul && HasAttemptedLateAttachStartKey(expectedProcessStartKey))
        {
            return new HookInjectionResult(HookInjectionStatus.Skipped, null, "AlreadyAttemptedStartKey");
        }

        lock (_pidInjectionLocks[pid & (PidLockStripeCount - 1)])
        {
            try
            {
                if (!CanInjectNewProcesses || !_consumer.CanAcceptSession(pid))
                {
                    return new HookInjectionResult(HookInjectionStatus.Skipped, null, "SessionCapOrDuplicatePid");
                }

                HookNative.ObjectAttributes oa = new() { Length = (uint)sizeof(HookNative.ObjectAttributes) };
                HookNative.ClientId procCid = new() { UniqueProcess = unchecked((nint)(long)pid) };

                // Step 1: Open with least-privilege query access first to verify identity, StartKey,
                // non-noisy image name, and Fail-Open mitigations before requesting ProcessAllAccess.
                if (HookNative.NtOpenProcess(
                    out nint rawQueryProc,
                    HookNative.ProcessQueryLimitedInformation,
                    ref oa,
                    ref procCid) < 0
                    || rawQueryProc == nint.Zero)
                {
                    return new HookInjectionResult(HookInjectionStatus.Skipped, null, "OpenProcessQueryFailed");
                }

                ulong observedStartKey;
                using (var queryProcHandle = new SafeKernelHandle(rawQueryProc, ownsHandle: true))
                {
                    if (!HookNative.GetExitCodeProcess(rawQueryProc, out uint exitCode)
                        || exitCode != HookNative.StillActiveExitCode)
                    {
                        return new HookInjectionResult(HookInjectionStatus.Skipped, null, "ProcessNotAlive");
                    }

                    observedStartKey = ApiHookInjector.TryQueryProcessStartKey(rawQueryProc);
                    if (expectedProcessStartKey != 0ul
                        && observedStartKey != 0ul
                        && observedStartKey != expectedProcessStartKey)
                    {
                        return new HookInjectionResult(HookInjectionStatus.Skipped, null, "ProcessStartKeyMismatch");
                    }

                    if (observedStartKey != 0ul && HasAttemptedLateAttachStartKey(observedStartKey))
                    {
                        return new HookInjectionResult(HookInjectionStatus.Skipped, null, "AlreadyAttemptedStartKey");
                    }

                    string? imagePath = ApiHookInjector.TryQueryProcessImageName(rawQueryProc);
                    string? imageName = !string.IsNullOrWhiteSpace(imagePath) ? Path.GetFileName(imagePath) : null;
                    if (_telemetryCollector.IsNoisyOrInfraProcess(imageName, imagePath))
                    {
                        RecordAttemptedLateAttachStartKey(observedStartKey);
                        return new HookInjectionResult(HookInjectionStatus.Skipped, null, "NoisyOrInfraProcess");
                    }

                    if (ApiHookInjector.ShouldFailOpenSkip(rawQueryProc, out string skipReason))
                    {
                        RecordAttemptedLateAttachStartKey(observedStartKey);
                        return new HookInjectionResult(HookInjectionStatus.Skipped, null, skipReason);
                    }
                }

                // Step 2: Open full access and re-verify ProcessStartKey to close any PID-reuse TOCTOU window.
                if (HookNative.NtOpenProcess(out nint rawProc, HookNative.ProcessAllAccess, ref oa, ref procCid) < 0
                    || rawProc == nint.Zero)
                {
                    return new HookInjectionResult(HookInjectionStatus.Skipped, null, "OpenProcessFailed");
                }

                using var procHandle = new SafeKernelHandle(rawProc, ownsHandle: true);
                ulong postOpenStartKey = ApiHookInjector.TryQueryProcessStartKey(rawProc);
                if ((observedStartKey != 0ul && postOpenStartKey != 0ul && postOpenStartKey != observedStartKey)
                    || (expectedProcessStartKey != 0ul && postOpenStartKey != 0ul && postOpenStartKey != expectedProcessStartKey))
                {
                    return new HookInjectionResult(HookInjectionStatus.Skipped, null, "ProcessStartKeyMismatchPostOpen");
                }

                ulong effectiveStartKey = postOpenStartKey != 0ul ? postOpenStartKey : observedStartKey;
                _consumer.EnsureStarted();
                _snapshotWorker.EnsureStarted();
                HookInjectionResult result = _injector.TryAttachRunningProcess(
                    pid,
                    rawProc,
                    isRootProcess: false,
                    activeSessionCount: _consumer.ActiveSessionCount);

                if (!IsTransientLateAttachSkipReason(result.Reason))
                {
                    RecordAttemptedLateAttachStartKey(effectiveStartKey);
                }

                if (result.Status == HookInjectionStatus.Injected && result.Session is not null)
                {
                    _consumer.RegisterSession(result.Session);
                }

                return result;
            }
            catch (Exception ex) when (ex is Win32Exception
                or InvalidOperationException
                or IOException
                or UnauthorizedAccessException
                or ObjectDisposedException)
            {
                if (_logger is not null)
                {
                    GuestApiHookManagerLog.FailOpenInjectionException(_logger, pid, ex);
                }

                return new HookInjectionResult(HookInjectionStatus.Failed, null, ex.Message);
            }
        }
    }

    /// <summary>
    /// Hooks a suspended process that was registered with its late attach suppressed. If that does not work, the
    /// process is queued for the late attach after all.
    /// </summary>
    internal void InjectSuspendedProcessOrAttachLate(int pid)
    {
        if (TryInjectSuspendedProcessByPid(pid).Status != HookInjectionStatus.Injected)
        {
            EnqueueLateAttachCandidate(pid, processStartKey: 0ul);
        }
    }

    internal unsafe HookInjectionResult TryInjectSuspendedProcessByPid(int pid)
    {
        if (!CanInjectNewProcesses || pid <= 4 || pid == Environment.ProcessId)
        {
            return new HookInjectionResult(HookInjectionStatus.Skipped, null, "ApiHookingDisabledOrInvalidPid");
        }

        lock (_pidInjectionLocks[pid & (PidLockStripeCount - 1)])
        {
            if (!CanInjectNewProcesses || !_consumer.CanAcceptSession(pid))
            {
                return new HookInjectionResult(HookInjectionStatus.Skipped, null, "SessionCapOrDuplicatePid");
            }

            try
            {
                HookNative.ObjectAttributes oa = new() { Length = (uint)sizeof(HookNative.ObjectAttributes) };
                HookNative.ClientId procCid = new() { UniqueProcess = unchecked((nint)(long)pid) };
                if (HookNative.NtOpenProcess(out nint rawProc, HookNative.ProcessAllAccess, ref oa, ref procCid) < 0
                    || rawProc == nint.Zero)
                {
                    return new HookInjectionResult(HookInjectionStatus.Skipped, null, "OpenProcessFailed");
                }

                using var procHandle = new SafeKernelHandle(rawProc, ownsHandle: true);

                // If the launcher timed out waiting for our pipe ack and already resumed the process
                // past LdrpInitializeProcess, queueing an Early-Bird APC on a non-alertable GUI thread
                // would never execute and would block Late-Attach; fall through directly to Late-Attach.
                bool isWow64 = ApiHookInjector.IsTargetWow64(rawProc);
                if (ApiHookInjector.IsTargetProcessLoaderInitialized(rawProc, isWow64))
                {
                    ulong startKey = ApiHookInjector.TryQueryProcessStartKey(rawProc);
                    if (startKey != 0ul && HasAttemptedLateAttachStartKey(startKey))
                    {
                        return new HookInjectionResult(HookInjectionStatus.Skipped, null, "AlreadyAttemptedStartKey");
                    }

                    string? imagePath = ApiHookInjector.TryQueryProcessImageName(rawProc);
                    string? imageName = !string.IsNullOrWhiteSpace(imagePath) ? Path.GetFileName(imagePath) : null;
                    if (_telemetryCollector.IsNoisyOrInfraProcess(imageName, imagePath))
                    {
                        RecordAttemptedLateAttachStartKey(startKey);
                        return new HookInjectionResult(HookInjectionStatus.Skipped, null, "NoisyOrInfraProcess");
                    }

                    _consumer.EnsureStarted();
                    _snapshotWorker.EnsureStarted();
                    HookInjectionResult lateResult = _injector.TryAttachRunningProcess(
                        pid,
                        rawProc,
                        isRootProcess: true,
                        activeSessionCount: _consumer.ActiveSessionCount);
                    if (!IsTransientLateAttachSkipReason(lateResult.Reason))
                    {
                        RecordAttemptedLateAttachStartKey(startKey);
                    }

                    if (lateResult.Status == HookInjectionStatus.Injected && lateResult.Session is not null)
                    {
                        _consumer.RegisterSession(lateResult.Session);
                    }

                    return lateResult;
                }

                uint primaryTid = FindPrimaryThreadId(unchecked((uint)pid));
                if (primaryTid == 0u)
                {
                    return new HookInjectionResult(HookInjectionStatus.Skipped, null, "PrimaryThreadNotFound");
                }

                HookNative.ClientId threadCid = new()
                {
                    UniqueProcess = unchecked((nint)(long)pid),
                    UniqueThread = unchecked((nint)(long)primaryTid),
                };
                if (HookNative.NtOpenThread(out nint rawThread, HookNative.ThreadAllAccess, ref oa, ref threadCid) < 0
                    || rawThread == nint.Zero)
                {
                    return new HookInjectionResult(HookInjectionStatus.Skipped, null, "OpenThreadFailed");
                }

                using var threadHandle = new SafeKernelHandle(rawThread, ownsHandle: true);
                return TryInjectSuspendedProcessLocked(pid, rawProc, rawThread, isRootProcess: true);
            }
            catch (Exception ex) when (ex is Win32Exception
                or InvalidOperationException
                or IOException
                or UnauthorizedAccessException
                or ObjectDisposedException)
            {
                if (_logger is not null)
                {
                    GuestApiHookManagerLog.FailOpenInjectionException(_logger, pid, ex);
                }

                return new HookInjectionResult(HookInjectionStatus.Failed, null, ex.Message);
            }
        }
    }

    private static bool IsTransientLateAttachSkipReason(string? reason) =>
        string.Equals(reason, "ProcessNotYetInitialized", StringComparison.Ordinal)
        || string.Equals(reason, "HookX64DllNotStaged", StringComparison.Ordinal)
        || string.Equals(reason, "HookX86DllNotStaged", StringComparison.Ordinal);

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _telemetryCollector.TrackedProcessPromoted -= OnTrackedProcessPromoted;
        _telemetryCollector.KillSwitchChanged -= OnTelemetryKillSwitchChanged;

        _ = _lateAttachChannel.Writer.TryComplete();
        try
        {
            _lateAttachCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        Task? lateAttachTask;
        lock (_lateAttachWorkerLock)
        {
            lateAttachTask = _lateAttachWorkerTask;
            _lateAttachWorkerTask = null;
        }

        if (lateAttachTask is not null && !lateAttachTask.IsCompleted)
        {
            try
            {
                _ = lateAttachTask.Wait(TimeSpan.FromSeconds(2));
            }
            catch (AggregateException)
            {
            }
        }

        _lateAttachCts.Dispose();
        _snapshotWorker.Dispose();
        _consumer.Dispose();
    }

    private (string? StagingDir, string? X64Name, string? X86Name) GetActiveHookArtifactNames() =>
        (_stager.ActiveStagingDirectory, _stager.StagedX64FileName, _stager.StagedX86FileName);

    private void OnTrackedProcessPromoted(int pid, ulong processStartKey)
    {
        EnqueueLateAttachCandidate(pid, processStartKey);
    }

    private void EnqueueLateAttachCandidate(int pid, ulong processStartKey)
    {
        if (!CanInjectNewProcesses
            || pid <= 4
            || pid == Environment.ProcessId
            || _consumer.HasActiveSession(pid)
            || (processStartKey != 0ul && HasAttemptedLateAttachStartKey(processStartKey)))
        {
            return;
        }

        EnsureLateAttachWorkerStarted();
        _ = _lateAttachChannel.Writer.TryWrite((pid, processStartKey));
    }

    private void EnsureLateAttachWorkerStarted()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        lock (_lateAttachWorkerLock)
        {
            if (Volatile.Read(ref _disposed) != 0 || _lateAttachWorkerTask is not null)
            {
                return;
            }

            _lateAttachWorkerTask = Task.Run(() => RunLateAttachWorkerAsync(_lateAttachCts.Token));
        }
    }

    private async Task RunLateAttachWorkerAsync(CancellationToken cancellationToken)
    {
        try
        {
            await foreach ((int pid, ulong processStartKey) in _lateAttachChannel.Reader
                .ReadAllAsync(cancellationToken)
                .ConfigureAwait(false))
            {
                if (!CanInjectNewProcesses || _consumer.HasActiveSession(pid))
                {
                    continue;
                }

                HookInjectionResult result = TryAttachRunningProcessByPid(pid, processStartKey);
                if (string.Equals(result.Reason, "ProcessNotYetInitialized", StringComparison.Ordinal))
                {
                    await Task.Delay(s_lateAttachUninitializedRetryDelay, cancellationToken).ConfigureAwait(false);
                    if (CanInjectNewProcesses && !_consumer.HasActiveSession(pid))
                    {
                        _ = TryAttachRunningProcessByPid(pid, processStartKey);
                    }
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
    }

    private bool HasAttemptedLateAttachStartKey(ulong processStartKey)
    {
        if (processStartKey == 0ul)
        {
            return false;
        }

        lock (_attemptedStartKeysLock)
        {
            return _attemptedLateAttachStartKeys.Contains(processStartKey);
        }
    }

    private void RecordAttemptedLateAttachStartKey(ulong processStartKey)
    {
        if (processStartKey == 0ul)
        {
            return;
        }

        lock (_attemptedStartKeysLock)
        {
            if (_attemptedLateAttachStartKeys.Count >= MaxAttemptedLateAttachStartKeys)
            {
                _attemptedLateAttachStartKeys.Clear();
            }

            _ = _attemptedLateAttachStartKeys.Add(processStartKey);
        }
    }

    private void HandleCapturedMemoryArtifact(CapturedMemoryArtifact artifact)
    {
        _telemetryCollector.EnqueueMemoryArtifact(
            artifact.ArtifactId,
            artifact.ProcessId,
            artifact.ProcessStartKey,
            artifact.ProcessName,
            artifact.BaseAddress,
            artifact.Reason,
            artifact.Sha256Hex,
            artifact.Bytes,
            artifact.TimestampUtc);
        _onMemoryArtifactCaptured?.Invoke(artifact);
    }

    private void OnTelemetryKillSwitchChanged(bool killSwitchActive)
    {
        Volatile.Write(ref _hostKillSwitchActive, killSwitchActive ? 1 : 0);
        if (killSwitchActive)
        {
            _consumer.SetAllSessionsKillSwitch(active: true);
            if (_logger is not null)
            {
                GuestApiHookManagerLog.KillSwitchActivated(_logger, "HostTelemetryStreamControl");
            }
        }
        else if (CanInjectNewProcesses)
        {
            _consumer.SetAllSessionsKillSwitch(active: false);
        }
    }

    private void OnCircuitBreakerTripped(string detail)
    {
        if (Interlocked.Exchange(ref _circuitBreakerTripped, 1) == 0)
        {
            _consumer.SetAllSessionsKillSwitch(active: true);
            if (_logger is not null)
            {
                GuestApiHookManagerLog.KillSwitchActivated(_logger, detail);
            }
        }
    }

    private static Lock[] CreatePidLockStripes()
    {
        Lock[] locks = new Lock[PidLockStripeCount];
        for (int i = 0; i < locks.Length; i++)
        {
            locks[i] = new Lock();
        }

        return locks;
    }

    private static unsafe uint FindPrimaryThreadId(uint processId)
    {
        using SafeKernelHandle snapshot = HookNative.CreateToolhelp32Snapshot(HookNative.Th32csSnapThread, 0u);
        if (snapshot.IsInvalid)
        {
            return 0u;
        }

        HookNative.ThreadEntry32 entry = new()
        {
            Size = (uint)sizeof(HookNative.ThreadEntry32),
        };

        if (!HookNative.Thread32First(snapshot, ref entry))
        {
            return 0u;
        }

        do
        {
            if (entry.OwnerProcessId == processId && entry.ThreadId != 0u)
            {
                return entry.ThreadId;
            }

            entry.Size = (uint)sizeof(HookNative.ThreadEntry32);
        }
        while (HookNative.Thread32Next(snapshot, ref entry));

        return 0u;
    }
}

internal static partial class GuestApiHookManagerLog
{
    [LoggerMessage(
        EventId = 6401,
        Level = LogLevel.Information,
        Message = "User-mode API hooking enabled={Enabled} (KillSwitchActive={KillSwitchActive}).")]
    internal static partial void EnabledStateChanged(ILogger logger, bool enabled, bool killSwitchActive);

    [LoggerMessage(
        EventId = 6402,
        Level = LogLevel.Warning,
        Message = "API hook kill switch activated ({Reason}).")]
    internal static partial void KillSwitchActivated(ILogger logger, string reason);

    [LoggerMessage(
        EventId = 6403,
        Level = LogLevel.Warning,
        Message = "Fail-Open: API hook injection threw while attaching to suspended PID {Pid}.")]
    internal static partial void FailOpenInjectionException(ILogger logger, int pid, Exception exception);
}
