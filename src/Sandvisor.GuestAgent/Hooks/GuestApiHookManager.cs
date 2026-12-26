using System.ComponentModel;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.GuestAgent.Services;

namespace Sandvisor.GuestAgent.Hooks;

/// <summary>
/// Singleton host coordinator for in-guest user-mode API hooking: manages B6 read-only hook DLL
/// staging, Fail-Open Early-Bird APC injection for suspended processes, zero-trust MPSC ring
/// consumption, host kill-switch propagation, and crash circuit breaking.
/// </summary>
public sealed class GuestApiHookManager : IDisposable
{
    private readonly KernelTelemetryCollector _telemetryCollector;
    private readonly HookBinaryStager _stager;
    private readonly ApiHookInjector _injector;
    private readonly HookRingConsumer _consumer;
    private readonly MemorySnapshotWorker _snapshotWorker;
    private readonly Action<CapturedMemoryArtifact>? _onMemoryArtifactCaptured;
    private readonly ILogger<GuestApiHookManager>? _logger;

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
            getProtectedInfraPids: _telemetryCollector.GetProtectedInfraPidsSnapshot);
        _snapshotWorker = new MemorySnapshotWorker(
            _telemetryCollector,
            _consumer.CopyActiveSessionsWithRef,
            HandleCapturedMemoryArtifact,
            logger);
        Volatile.Write(ref workerRef, _snapshotWorker);

        _enabled = _telemetryCollector.IsApiHookingEnabled ? 1 : 0;
        _hostKillSwitchActive = _telemetryCollector.IsKillSwitchActive ? 1 : 0;
        _telemetryCollector.KillSwitchChanged += OnTelemetryKillSwitchChanged;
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

        Volatile.Write(ref _enabled, enabled ? 1 : 0);
        _telemetryCollector.SetApiHookingEnabled(enabled);

        if (enabled && !IsKillSwitchActive)
        {
            _consumer.EnsureStarted();
            _snapshotWorker.EnsureStarted();
            _consumer.SetAllSessionsKillSwitch(active: false);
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
        nint threadHandle)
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
                isRootProcess: true,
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

    internal unsafe HookInjectionResult TryInjectSuspendedProcessByPid(int pid)
    {
        if (!CanInjectNewProcesses || pid <= 4 || pid == Environment.ProcessId)
        {
            return new HookInjectionResult(HookInjectionStatus.Skipped, null, "ApiHookingDisabledOrInvalidPid");
        }

        try
        {
            uint primaryTid = FindPrimaryThreadId(unchecked((uint)pid));
            if (primaryTid == 0u)
            {
                return new HookInjectionResult(HookInjectionStatus.Skipped, null, "PrimaryThreadNotFound");
            }

            HookNative.ObjectAttributes oa = new() { Length = (uint)sizeof(HookNative.ObjectAttributes) };
            HookNative.ClientId procCid = new() { UniqueProcess = unchecked((nint)(long)pid) };
            if (HookNative.NtOpenProcess(out nint rawProc, HookNative.ProcessAllAccess, ref oa, ref procCid) < 0
                || rawProc == nint.Zero)
            {
                return new HookInjectionResult(HookInjectionStatus.Skipped, null, "OpenProcessFailed");
            }

            using var procHandle = new SafeKernelHandle(rawProc, ownsHandle: true);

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
            return TryInjectSuspendedProcess(pid, rawProc, rawThread);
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

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _telemetryCollector.KillSwitchChanged -= OnTelemetryKillSwitchChanged;
        _snapshotWorker.Dispose();
        _consumer.Dispose();
    }

    private (string? StagingDir, string? X64Name, string? X86Name) GetActiveHookArtifactNames() =>
        (_stager.ActiveStagingDirectory, _stager.StagedX64FileName, _stager.StagedX86FileName);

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
