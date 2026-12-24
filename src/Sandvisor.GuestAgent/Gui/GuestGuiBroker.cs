using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.GuestAgent.Services;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.RemoteDesktop;

namespace Sandvisor.GuestAgent.Gui;

internal sealed record ActiveInteractiveSessionInfo(
    uint SessionId,
    string SessionType);

/// <summary>
/// Session 0 broker that discovers active interactive sessions, spawns and supervises the
/// per-session <c>--gui-helper</c> over a strict single-instance local named pipe, manages
/// sliding GUI automation keep-alive leases, and coordinates <c>gui launch</c>.
/// </summary>
internal sealed class GuestGuiBroker : IAsyncDisposable
{
    private const int DefaultLeaseTtlSeconds = 600;
    private const int MinLeaseTtlSeconds = 30;
    private const int MaxLeaseTtlSeconds = 3600;
    private const int HelperConnectTimeoutMs = 8000;
    private const int DefaultCommandTimeoutSeconds = 15;
    private const int MaxCommandTimeoutSeconds = 60;
    private const int TokenUserClass = 1;
    private const int ErrorElevationRequired = 740;
    private const int ErrorCantAccessFile = 1920;
    private const int ErrorFileNotFound = 2;
    private const int ErrorAccessDenied = 5;
    private const uint WtsCurrentServerHandle = 0u;
    private const uint PipeAccessDuplex = GuestSystemNative.PipeAccessInbound | GuestSystemNative.PipeAccessOutbound;

    private readonly Action _onLeaseExpired;
    private readonly Action? _onLeaseRefreshed;
    private readonly Action<int, string?> _attachLaunchedProcessToBusinessJob;
    private readonly GuestPathInspector _pathInspector;
    private readonly string? _railTrackerPipeName;
    private readonly ILogger? _logger;
    private readonly Func<ActiveInteractiveSessionInfo?> _sessionDiscovery;
    private readonly Func<GuiHelperRequest, CancellationToken, Task<GuiHelperResponse>>? _helperDispatchOverride;
    private readonly Func<uint, IReadOnlyList<int>> _consentPidDiscovery;
    private readonly bool _hasConsentPidDiscoveryOverride;
    private readonly TimeSpan _defaultLeaseTtl;

    private readonly SemaphoreSlim _lifecycleLock = new(1, 1);
    private readonly SemaphoreSlim _rpcLock = new(1, 1);
    private readonly Lock _leaseLock = new();
    private readonly Lock _epochLock = new();
    private CancellationTokenSource _operationEpochCts = new();

    private ProcessTreeJobTracker? _helperJobTracker;
    private SafeKernelHandle? _helperProcessHandle;
    private NamedPipeServerStream? _helperPipe;
    private uint _helperSessionId;
    private string _helperSessionType = GuiSessionTypes.None;
    private bool _helperElevated;
    private int _helperPid;
    private long _helperCreationTimeTicks;
    private bool _isUpgrading;
    private int _disposed;

    private long _leaseExpiresAtTimestamp;
    private TimeSpan _activeLeaseDuration;
    private Timer? _leaseExpiryTimer;

    public GuestGuiBroker(
        Action onLeaseExpired,
        Action<int, string?> attachLaunchedProcessToBusinessJob,
        GuestPathInspector pathInspector,
        string? railTrackerPipeName = null,
        ILogger? logger = null,
        Func<ActiveInteractiveSessionInfo?>? sessionDiscoveryOverride = null,
        Func<GuiHelperRequest, CancellationToken, Task<GuiHelperResponse>>? helperDispatchOverride = null,
        TimeSpan? defaultLeaseTtl = null,
        Action? onLeaseRefreshed = null,
        Func<uint, IReadOnlyList<int>>? consentPidDiscoveryOverride = null)
    {
        _onLeaseExpired = onLeaseExpired;
        _onLeaseRefreshed = onLeaseRefreshed;
        _attachLaunchedProcessToBusinessJob = attachLaunchedProcessToBusinessJob;
        _pathInspector = pathInspector;
        _railTrackerPipeName = railTrackerPipeName;
        _logger = logger;
        _sessionDiscovery = sessionDiscoveryOverride ?? DiscoverActiveInteractiveSession;
        _helperDispatchOverride = helperDispatchOverride;
        _hasConsentPidDiscoveryOverride = consentPidDiscoveryOverride is not null;
        _consentPidDiscovery = consentPidDiscoveryOverride ?? GuestGuiUacWorkerHost.FindVerifiedConsentPidsInSession;
        _defaultLeaseTtl = defaultLeaseTtl is TimeSpan custom && custom > TimeSpan.Zero
            ? custom
            : TimeSpan.FromSeconds(DefaultLeaseTtlSeconds);
    }

    public bool HasActiveLease
    {
        get
        {
            lock (_leaseLock)
            {
                return _leaseExpiresAtTimestamp != 0 && Stopwatch.GetTimestamp() < _leaseExpiresAtTimestamp;
            }
        }
    }

    public void RefreshLease(int? requestedTtlSeconds = null)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        TimeSpan ttl = requestedTtlSeconds is int secs && secs > 0
            ? TimeSpan.FromSeconds(Math.Clamp(secs, MinLeaseTtlSeconds, MaxLeaseTtlSeconds))
            : _defaultLeaseTtl;

        bool refreshed = false;
        lock (_leaseLock)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            _activeLeaseDuration = ttl;
            _leaseExpiresAtTimestamp = Stopwatch.GetTimestamp() + (long)(ttl.TotalSeconds * Stopwatch.Frequency);
            ScheduleLeaseTimerLocked(ttl);
            refreshed = true;
        }

        if (refreshed)
        {
            _onLeaseRefreshed?.Invoke();
        }
    }

    /// <summary>
    /// Resets the sliding lease idle deadline on post-hibernation host Ping if a lease was active.
    /// </summary>
    public void ResetActiveLeaseClockOnPing()
    {
        lock (_leaseLock)
        {
            if (_leaseExpiresAtTimestamp == 0 || Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            if (Stopwatch.GetTimestamp() < _leaseExpiresAtTimestamp)
            {
                TimeSpan ttl = _activeLeaseDuration > TimeSpan.Zero ? _activeLeaseDuration : _defaultLeaseTtl;
                _leaseExpiresAtTimestamp = Stopwatch.GetTimestamp() + (long)(ttl.TotalSeconds * Stopwatch.Frequency);
                ScheduleLeaseTimerLocked(ttl);
            }
        }
    }

    public void ClearLease()
    {
        lock (_leaseLock)
        {
            _leaseExpiresAtTimestamp = 0;
            _activeLeaseDuration = TimeSpan.Zero;
            _leaseExpiryTimer?.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        }
    }

    public async Task<GuestControlResponse> HandleGuiCommandAsync(
        string requestId,
        GuiCommandRequest command,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(command);

        string action = command.Action?.Trim().ToLowerInvariant() ?? string.Empty;
        if (string.IsNullOrEmpty(action))
        {
            return new GuestControlResponse(
                requestId,
                Success: false,
                ErrorCode: IpcErrorCodes.InvalidArgument,
                ErrorMessage: "GuiCommand.Action is required.");
        }

        // Defense in depth: fail closed on bidirectional clipboard paste conflict.
        if (action == GuiActions.Type
            && string.Equals(command.Method?.Trim(), GuiInputMethods.Paste, StringComparison.OrdinalIgnoreCase)
            && command.EffectiveClipboardMode == ClipboardMode.Bidirectional
            && !command.AllowClipboardSync)
        {
            return new GuestControlResponse(
                requestId,
                Success: false,
                ErrorCode: IpcErrorCodes.ClipboardPolicyConflict,
                ErrorMessage: "Clipboard paste is blocked while bidirectional clipboard sync is enabled. "
                    + "Use default Unicode typing or pass --allow-clipboard-sync to override.");
        }

        ActiveInteractiveSessionInfo? activeSession = _sessionDiscovery();
        if (activeSession is null)
        {
            if (action == GuiActions.Status)
            {
                return new GuestControlResponse(
                    requestId,
                    Success: true,
                    GuiResult: new GuiCommandResponse(
                        SandboxId: command.SandboxId,
                        SandboxName: string.Empty,
                        Action: GuiActions.Status,
                        SessionState: "none",
                        SessionId: null,
                        SessionType: GuiSessionTypes.None,
                        ElevatedHelper: false));
            }

            return new GuestControlResponse(
                requestId,
                Success: false,
                ErrorCode: IpcErrorCodes.GuiSessionNotActive,
                ErrorMessage: "No active interactive GUI session exists in this sandbox. "
                    + "Open an application window in Sandvisor or launch a GUI session first.");
        }

        RefreshLease(command.LeaseTtlSeconds);

        int timeoutSeconds = Math.Clamp(
            command.TimeoutSeconds ?? DefaultCommandTimeoutSeconds,
            3,
            MaxCommandTimeoutSeconds);

        if (action == GuiActions.Launch)
        {
            return await HandleLaunchAsync(requestId, command, activeSession, timeoutSeconds, cancellationToken).ConfigureAwait(false);
        }

        if (action == GuiActions.Uac)
        {
            return await HandleUacAsync(requestId, command, activeSession, timeoutSeconds, cancellationToken).ConfigureAwait(false);
        }

        if (_helperDispatchOverride is not null)
        {
            var helperReq = new GuiHelperRequest(
                RequestId: requestId,
                Command: command,
                SessionId: checked((int)activeSession.SessionId),
                SessionType: activeSession.SessionType,
                ElevatedHelper: false);
            GuiHelperResponse testResp = await _helperDispatchOverride(helperReq, cancellationToken).ConfigureAwait(false);
            return EnrichMappedHelperResponse(requestId, action, activeSession.SessionId, testResp);
        }

        using CancellationTokenSource cmdCts = CreateLinkedOperationCts(cancellationToken);
        cmdCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));

        bool rpcLockAcquired = false;
        bool pipeIoStarted = false;
        try
        {
            await _rpcLock.WaitAsync(cmdCts.Token).ConfigureAwait(false);
            rpcLockAcquired = true;

            (NamedPipeServerStream? pipe, int sessionId, string sessionType, bool elevated, string? unavailableReason) =
                await EnsureHelperRunningAsync(activeSession, cmdCts.Token).ConfigureAwait(false);

            if (pipe is null)
            {
                return new GuestControlResponse(
                    requestId,
                    Success: false,
                    ErrorCode: IpcErrorCodes.GuiHelperUnavailable,
                    ErrorMessage: unavailableReason ?? "Guest GUI helper is temporarily unavailable.");
            }

            var helperRequest = new GuiHelperRequest(
                RequestId: requestId,
                Command: command,
                SessionId: sessionId,
                SessionType: sessionType,
                ElevatedHelper: elevated);

            pipeIoStarted = true;
            await IpcFraming.SendAsync(
                pipe,
                helperRequest,
                GuiHelperJsonContext.Default.GuiHelperRequest,
                cmdCts.Token).ConfigureAwait(false);

            GuiHelperResponse? helperResponse = await IpcFraming.ReceiveAsync(
                pipe,
                GuiHelperJsonContext.Default.GuiHelperResponse,
                cmdCts.Token).ConfigureAwait(false);

            if (helperResponse is null)
            {
                await TerminateHelperAsync().ConfigureAwait(false);
                return new GuestControlResponse(
                    requestId,
                    Success: false,
                    ErrorCode: IpcErrorCodes.GuiHelperUnavailable,
                    ErrorMessage: "Guest GUI helper disconnected unexpectedly. Retry the command.");
            }

            if (!string.Equals(helperResponse.RequestId, requestId, StringComparison.Ordinal))
            {
                await TerminateHelperAsync().ConfigureAwait(false);
                return new GuestControlResponse(
                    requestId,
                    Success: false,
                    ErrorCode: IpcErrorCodes.GuiHelperUnavailable,
                    ErrorMessage: "Guest GUI helper pipe returned an out-of-sync response and was recycled. Retry the command.");
            }

            return EnrichMappedHelperResponse(requestId, action, activeSession.SessionId, helperResponse);
        }
        catch (OperationCanceledException)
        {
            if (rpcLockAcquired && (pipeIoStarted || !cancellationToken.IsCancellationRequested))
            {
                await TerminateHelperAsync().ConfigureAwait(false);
            }

            if (cancellationToken.IsCancellationRequested)
            {
                throw;
            }

            return new GuestControlResponse(
                requestId,
                Success: false,
                ErrorCode: IpcErrorCodes.GuiHelperUnavailable,
                ErrorMessage: $"Guest GUI helper command was interrupted or timed out after {timeoutSeconds}s.");
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            if (rpcLockAcquired)
            {
                await TerminateHelperAsync().ConfigureAwait(false);
            }

            return new GuestControlResponse(
                requestId,
                Success: false,
                ErrorCode: IpcErrorCodes.GuiHelperUnavailable,
                ErrorMessage: $"Guest GUI helper pipe failed: {ex.Message}");
        }
        finally
        {
            if (rpcLockAcquired)
            {
                _rpcLock.Release();
            }
        }
    }

    /// <summary>
    /// Synchronously kills the interactive helper, drains in-flight GUI RPCs/launchers, and blocks
    /// new spawns prior to GuestAgent hot-upgrade.
    /// </summary>
    public async Task BeginUpgradeShutdownAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            _isUpgrading = true;
            RotateOperationEpoch();
            TerminateHelperLocked();
        }
        finally
        {
            _lifecycleLock.Release();
        }

        await DrainInFlightRpcBestEffortAsync(TimeSpan.FromSeconds(4), cancellationToken).ConfigureAwait(false);

        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            TerminateHelperLocked();
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    /// <summary>
    /// Re-enables helper spawning if hot-upgrade binary promotion fails and GuestAgent remains running.
    /// </summary>
    public async Task AbortUpgradeShutdownAsync()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        await _lifecycleLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            _isUpgrading = false;
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    /// <summary>
    /// Terminates the transient GUI helper and drains queued pre-hibernation GUI requests before
    /// VM hibernation save-state so stale pipes/handles do not cross <c>.vmrs</c> save/restore boundaries.
    /// </summary>
    public async Task PrepareForSaveStateAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            RotateOperationEpoch();
            TerminateHelperLocked();
        }
        finally
        {
            _lifecycleLock.Release();
        }

        await DrainInFlightRpcBestEffortAsync(TimeSpan.FromSeconds(3), cancellationToken).ConfigureAwait(false);

        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            TerminateHelperLocked();
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        lock (_leaseLock)
        {
            _leaseExpiresAtTimestamp = 0;
            _leaseExpiryTimer?.Dispose();
            _leaseExpiryTimer = null;
        }

        CancellationTokenSource? epochToDispose;
        lock (_epochLock)
        {
            epochToDispose = _operationEpochCts;
        }

        try
        {
            epochToDispose.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        await _lifecycleLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            TerminateHelperLocked();
        }
        finally
        {
            _lifecycleLock.Release();
        }

        await DrainInFlightRpcBestEffortAsync(TimeSpan.FromSeconds(2), CancellationToken.None).ConfigureAwait(false);

        epochToDispose.Dispose();
        _lifecycleLock.Dispose();
        _rpcLock.Dispose();
    }

    private CancellationTokenSource CreateLinkedOperationCts(CancellationToken callerToken)
    {
        lock (_epochLock)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            return CancellationTokenSource.CreateLinkedTokenSource(callerToken, _operationEpochCts.Token);
        }
    }

    private void RotateOperationEpoch()
    {
        CancellationTokenSource previous;
        lock (_epochLock)
        {
            previous = _operationEpochCts;
            _operationEpochCts = new CancellationTokenSource();
        }

        try
        {
            previous.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        previous.Dispose();
    }

    private async Task DrainInFlightRpcBestEffortAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var drainCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        drainCts.CancelAfter(timeout);

        bool acquired = false;
        try
        {
            await _rpcLock.WaitAsync(drainCts.Token).ConfigureAwait(false);
            acquired = true;
        }
        catch (OperationCanceledException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        finally
        {
            if (acquired)
            {
                try
                {
                    _rpcLock.Release();
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }
    }

    private void ScheduleLeaseTimerLocked(TimeSpan ttl)
    {
        if (_leaseExpiryTimer is null)
        {
            _leaseExpiryTimer = new Timer(
                static state => ((GuestGuiBroker)state!).OnLeaseTimerTick(),
                this,
                ttl,
                Timeout.InfiniteTimeSpan);
        }
        else
        {
            _leaseExpiryTimer.Change(ttl, Timeout.InfiniteTimeSpan);
        }
    }

    private void OnLeaseTimerTick()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        bool expired = false;
        lock (_leaseLock)
        {
            if (Volatile.Read(ref _disposed) != 0 || _leaseExpiresAtTimestamp == 0)
            {
                return;
            }

            long now = Stopwatch.GetTimestamp();
            if (now >= _leaseExpiresAtTimestamp)
            {
                _leaseExpiresAtTimestamp = 0;
                _activeLeaseDuration = TimeSpan.Zero;
                expired = true;
            }
            else
            {
                // System.Threading.Timer uses coarse ~15.6ms ticks and can wake slightly before QPC reaches deadline.
                double remainingMs = ((_leaseExpiresAtTimestamp - now) * 1000.0) / Stopwatch.Frequency;
                TimeSpan delay = TimeSpan.FromMilliseconds(Math.Max(15.0, Math.Ceiling(remainingMs)));
                ScheduleLeaseTimerLocked(delay);
            }
        }

        if (expired)
        {
            _onLeaseExpired();
        }
    }

    private async Task<(NamedPipeServerStream? Pipe, int SessionId, string SessionType, bool Elevated, string? UnavailableReason)> EnsureHelperRunningAsync(
        ActiveInteractiveSessionInfo activeSession,
        CancellationToken cancellationToken)
    {
        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_isUpgrading)
            {
                return (null, 0, GuiSessionTypes.None, false, "GuestAgent upgrade is in progress; GUI helper is temporarily unavailable.");
            }

            if (_helperPipe is { IsConnected: true }
                && _helperSessionId == activeSession.SessionId
                && IsHelperProcessAliveLocked())
            {
                return (_helperPipe, checked((int)_helperSessionId), _helperSessionType, _helperElevated, null);
            }

            TerminateHelperLocked();
            await SpawnAndConnectHelperLockedAsync(activeSession, cancellationToken).ConfigureAwait(false);
            return (_helperPipe!, checked((int)_helperSessionId), _helperSessionType, _helperElevated, null);
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    private async Task TerminateHelperAsync()
    {
        await _lifecycleLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            TerminateHelperLocked();
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    private void TerminateHelperLocked()
    {
        if (_helperPipe is not null)
        {
            try
            {
                _helperPipe.Dispose();
            }
            catch (IOException)
            {
            }

            _helperPipe = null;
        }

        if (_helperProcessHandle is { IsInvalid: false, IsClosed: false })
        {
            _ = GuestSystemNative.TerminateProcess(_helperProcessHandle, 1u);
            _ = GuestSystemNative.WaitForSingleObject(_helperProcessHandle, 3000u);
            _helperProcessHandle.Dispose();
            _helperProcessHandle = null;
        }

        if (_helperJobTracker is not null)
        {
            try
            {
                _helperJobTracker.Dispose();
            }
            catch (ObjectDisposedException)
            {
            }

            _helperJobTracker = null;
        }

        _helperPid = 0;
        _helperCreationTimeTicks = 0;
        _helperSessionId = 0;
        _helperSessionType = GuiSessionTypes.None;
        _helperElevated = false;
    }

    private bool IsHelperProcessAliveLocked()
    {
        if (_helperProcessHandle is null || _helperProcessHandle.IsInvalid || _helperProcessHandle.IsClosed)
        {
            return false;
        }

        return GuestSystemNative.GetExitCodeProcess(_helperProcessHandle, out uint exitCode)
            && exitCode == GuestSystemNative.StillActiveExitCode;
    }

    private async Task SpawnAndConnectHelperLockedAsync(
        ActiveInteractiveSessionInfo activeSession,
        CancellationToken cancellationToken)
    {
        string? agentExe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(agentExe) || !File.Exists(agentExe))
        {
            throw new InvalidOperationException("Unable to locate GuestAgent executable path for GUI helper spawn.");
        }

        using SafeKernelHandle rawUserToken = QuerySessionUserToken(activeSession.SessionId);
        string userSid = ExtractTokenUserSid(rawUserToken);

        SafeKernelHandle? elevatedToken = GuestUserLogonCache.TryResolveElevatedPrimaryToken(rawUserToken);
        bool isElevated = elevatedToken is not null;
        using SafeKernelHandle launchToken = elevatedToken ?? GuestUserLogonCache.DuplicateAsPrimaryToken(rawUserToken);

        string pipeName = CreateRandomPipeName("msipc.gui");
        NamedPipeServerStream pipe = CreateStrictSingleInstancePipe(pipeName, userSid);
        ProcessTreeJobTracker? jobTracker = null;
        SafeKernelHandle? processHandle = null;

        try
        {
            jobTracker = new ProcessTreeJobTracker(killOnClose: true);
            string args = string.Create(
                CultureInfo.InvariantCulture,
                $"--gui-helper --pipe {pipeName} --parent-pid {Environment.ProcessId}");

            (processHandle, int helperPid, long creationTimeTicks) = SpawnProcessInSession(
                launchToken,
                agentExe,
                args,
                workingDirectory: null,
                desktopName: @"winsta0\default",
                createNoWindow: true,
                jobTracker: jobTracker);

            await WaitForVerifiedClientAsync(
                pipe,
                helperPid,
                creationTimeTicks,
                HelperConnectTimeoutMs,
                cancellationToken).ConfigureAwait(false);

            _helperPipe = pipe;
            _helperJobTracker = jobTracker;
            _helperProcessHandle = processHandle;
            _helperPid = helperPid;
            _helperCreationTimeTicks = creationTimeTicks;
            _helperSessionId = activeSession.SessionId;
            _helperSessionType = activeSession.SessionType;
            _helperElevated = isElevated;

            pipe = null!;
            jobTracker = null;
            processHandle = null;
        }
        finally
        {
            pipe?.Dispose();
            if (processHandle is not null)
            {
                _ = GuestSystemNative.TerminateProcess(processHandle, 1u);
                processHandle.Dispose();
            }

            jobTracker?.Dispose();
        }
    }

    private async Task<GuestControlResponse> HandleUacAsync(
        string requestId,
        GuiCommandRequest command,
        ActiveInteractiveSessionInfo activeSession,
        int timeoutSeconds,
        CancellationToken cancellationToken)
    {
        string uacOp = command.UacOperation?.Trim().ToLowerInvariant() ?? string.Empty;
        if (uacOp is not (GuiUacOperations.Status or GuiUacOperations.Approve or GuiUacOperations.Deny))
        {
            return new GuestControlResponse(
                requestId,
                Success: false,
                ErrorCode: IpcErrorCodes.InvalidArgument,
                ErrorMessage: "GuiCommand.UacOperation must be 'status', 'approve', or 'deny'.");
        }

        GuiCommandRequest normalizedCommand = command with { UacOperation = uacOp };

        if (_helperDispatchOverride is not null)
        {
            if (_hasConsentPidDiscoveryOverride)
            {
                IReadOnlyList<int> testConsentPids = _consentPidDiscovery(activeSession.SessionId);
                if (testConsentPids.Count == 0)
                {
                    return BuildNoActiveUacResponse(requestId, normalizedCommand, activeSession, uacOp);
                }
            }

            var helperReq = new GuiHelperRequest(
                RequestId: requestId,
                Command: normalizedCommand,
                SessionId: checked((int)activeSession.SessionId),
                SessionType: activeSession.SessionType,
                ElevatedHelper: true,
                ExpectedDesktopName: "Default");
            GuiHelperResponse testResp = await _helperDispatchOverride(helperReq, cancellationToken).ConfigureAwait(false);
            return MapHelperResponse(requestId, testResp);
        }

        using CancellationTokenSource cmdCts = CreateLinkedOperationCts(cancellationToken);
        cmdCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));

        bool rpcLockAcquired = false;
        try
        {
            await _rpcLock.WaitAsync(cmdCts.Token).ConfigureAwait(false);
            rpcLockAcquired = true;

            await _lifecycleLock.WaitAsync(cmdCts.Token).ConfigureAwait(false);
            bool upgrading;
            try
            {
                upgrading = _isUpgrading;
            }
            finally
            {
                _lifecycleLock.Release();
            }

            cmdCts.Token.ThrowIfCancellationRequested();

            if (upgrading)
            {
                return new GuestControlResponse(
                    requestId,
                    Success: false,
                    ErrorCode: IpcErrorCodes.GuiHelperUnavailable,
                    ErrorMessage: "GuestAgent upgrade is in progress; UAC automation is temporarily unavailable.");
            }

            IReadOnlyList<int> consentPids = _consentPidDiscovery(activeSession.SessionId);
            if (consentPids.Count == 0)
            {
                return BuildNoActiveUacResponse(requestId, normalizedCommand, activeSession, uacOp);
            }

            GuiHelperResponse workerResp = await ExecuteUacWorkerOnceAsync(
                requestId,
                normalizedCommand,
                activeSession,
                desktopName: @"winsta0\default",
                expectedDesktopName: "Default",
                cmdCts.Token).ConfigureAwait(false);

            if (workerResp.DesktopMismatchWinlogon)
            {
                await _lifecycleLock.WaitAsync(cmdCts.Token).ConfigureAwait(false);
                try
                {
                    upgrading = _isUpgrading;
                }
                finally
                {
                    _lifecycleLock.Release();
                }

                cmdCts.Token.ThrowIfCancellationRequested();

                if (upgrading)
                {
                    return new GuestControlResponse(
                        requestId,
                        Success: false,
                        ErrorCode: IpcErrorCodes.GuiHelperUnavailable,
                        ErrorMessage: "GuestAgent upgrade is in progress; UAC automation is temporarily unavailable.");
                }

                workerResp = await ExecuteUacWorkerOnceAsync(
                    requestId,
                    normalizedCommand,
                    activeSession,
                    desktopName: @"winsta0\Winlogon",
                    expectedDesktopName: "Winlogon",
                    cmdCts.Token).ConfigureAwait(false);
            }

            return MapHelperResponse(requestId, workerResp);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new GuestControlResponse(
                requestId,
                Success: false,
                ErrorCode: IpcErrorCodes.GuiHelperUnavailable,
                ErrorMessage: $"Guest UAC automation worker was interrupted or timed out after {timeoutSeconds}s.");
        }
        catch (UnauthorizedAccessException ex)
        {
            return new GuestControlResponse(
                requestId,
                Success: false,
                ErrorCode: IpcErrorCodes.AccessDenied,
                ErrorMessage: ex.Message);
        }
        catch (Exception ex) when (ex is Win32Exception or IOException or InvalidOperationException or TimeoutException)
        {
            return new GuestControlResponse(
                requestId,
                Success: false,
                ErrorCode: IpcErrorCodes.GuiHelperUnavailable,
                ErrorMessage: $"Guest UAC automation worker failed: {ex.Message}");
        }
        finally
        {
            if (rpcLockAcquired)
            {
                _rpcLock.Release();
            }
        }
    }

    private static GuestControlResponse BuildNoActiveUacResponse(
        string requestId,
        GuiCommandRequest command,
        ActiveInteractiveSessionInfo activeSession,
        string uacOp)
    {
        if (uacOp == GuiUacOperations.Status)
        {
            return new GuestControlResponse(
                requestId,
                Success: true,
                GuiResult: new GuiCommandResponse(
                    SandboxId: command.SandboxId,
                    SandboxName: string.Empty,
                    Action: GuiActions.Uac,
                    SessionState: "active",
                    SessionId: checked((int)activeSession.SessionId),
                    SessionType: activeSession.SessionType,
                    ElevatedHelper: true,
                    UacPromptActive: false,
                    UacPrompt: new GuiUacPromptInfo(Active: false)));
        }

        return new GuestControlResponse(
            requestId,
            Success: false,
            ErrorCode: IpcErrorCodes.NotFound,
            ErrorMessage: "No active UAC prompt was found in the sandbox.");
    }

    private async Task<GuiHelperResponse> ExecuteUacWorkerOnceAsync(
        string requestId,
        GuiCommandRequest command,
        ActiveInteractiveSessionInfo activeSession,
        string desktopName,
        string expectedDesktopName,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        string? agentExe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(agentExe) || !File.Exists(agentExe))
        {
            throw new InvalidOperationException("Unable to locate GuestAgent executable path for UAC worker spawn.");
        }

        using SafeKernelHandle systemSessionToken = CreateSystemSessionUiAccessToken(activeSession.SessionId);
        string pipeName = CreateRandomPipeName("msipc.guiuac");
        NamedPipeServerStream? pipe = null;
        ProcessTreeJobTracker? jobTracker = null;
        SafeKernelHandle? workerHandle = null;
        bool completedCleanly = false;

        try
        {
            pipe = CreateStrictSystemOnlyPipe(pipeName);
            jobTracker = new ProcessTreeJobTracker(killOnClose: true);
            cancellationToken.ThrowIfCancellationRequested();
            string args = string.Create(
                CultureInfo.InvariantCulture,
                $"--gui-uac --pipe {pipeName} --parent-pid {Environment.ProcessId}");

            (workerHandle, int workerPid, long creationTimeTicks) = SpawnProcessInSession(
                systemSessionToken,
                agentExe,
                args,
                workingDirectory: null,
                desktopName: desktopName,
                createNoWindow: true,
                jobTracker: jobTracker);

            await WaitForVerifiedClientAsync(
                pipe,
                workerPid,
                creationTimeTicks,
                timeoutMs: 6000,
                cancellationToken).ConfigureAwait(false);

            var workerRequest = new GuiHelperRequest(
                RequestId: requestId,
                Command: command,
                SessionId: checked((int)activeSession.SessionId),
                SessionType: activeSession.SessionType,
                ElevatedHelper: true,
                ExpectedDesktopName: expectedDesktopName);

            await IpcFraming.SendAsync(
                pipe,
                workerRequest,
                GuiHelperJsonContext.Default.GuiHelperRequest,
                cancellationToken).ConfigureAwait(false);

            GuiHelperResponse? response = await IpcFraming.ReceiveAsync(
                pipe,
                GuiHelperJsonContext.Default.GuiHelperResponse,
                cancellationToken).ConfigureAwait(false);

            completedCleanly = response is not null;

            if (response is null)
            {
                return new GuiHelperResponse(
                    requestId,
                    Success: false,
                    ErrorCode: IpcErrorCodes.GuiHelperUnavailable,
                    ErrorMessage: "Guest UAC automation worker exited without returning a response.");
            }

            if (!string.Equals(response.RequestId, requestId, StringComparison.Ordinal))
            {
                return new GuiHelperResponse(
                    requestId,
                    Success: false,
                    ErrorCode: IpcErrorCodes.GuiHelperUnavailable,
                    ErrorMessage: "Guest UAC automation worker returned an out-of-sync response.");
            }

            return response;
        }
        finally
        {
            if (pipe is not null)
            {
                try
                {
                    pipe.Dispose();
                }
                catch (IOException)
                {
                }
            }

            if (workerHandle is { IsInvalid: false, IsClosed: false })
            {
                if (completedCleanly)
                {
                    uint waitStatus = GuestSystemNative.WaitForSingleObject(workerHandle, 1500u);
                    if (waitStatus != GuestSystemNative.WaitObject0)
                    {
                        _ = GuestSystemNative.TerminateProcess(workerHandle, 1u);
                    }
                }
                else
                {
                    _ = GuestSystemNative.TerminateProcess(workerHandle, 1u);
                }
            }

            try
            {
                jobTracker?.Dispose();
            }
            catch (ObjectDisposedException)
            {
            }

            // Guarantee the one-shot SYSTEM worker has fully exited before releasing _rpcLock so
            // GuestAgent binary hot-upgrade (MoveFileExW) and .vmrs save-state never race mapped images.
            if (workerHandle is { IsInvalid: false, IsClosed: false })
            {
                _ = GuestSystemNative.WaitForSingleObject(workerHandle, 2000u);
                workerHandle.Dispose();
            }
        }
    }

    private static unsafe SafeKernelHandle CreateSystemSessionUiAccessToken(uint sessionId)
    {
        if (!GuestSystemNative.OpenProcessToken(
            GuestSystemNative.GetCurrentProcess(),
            GuestSystemNative.TokenDuplicate | GuestSystemNative.TokenQuery | GuestSystemNative.TokenAdjustPrivileges,
            out SafeKernelHandle selfToken)
            || selfToken.IsInvalid)
        {
            int err = Marshal.GetLastPInvokeError();
            selfToken.Dispose();
            throw new Win32Exception(err, $"OpenProcessToken(current) failed (Win32 error {err}).");
        }

        using (selfToken)
        {
            EnablePrivilegeOrThrow(selfToken, "SeTcbPrivilege");

            const uint childTokenRights = GuestSystemNative.TokenAssignPrimary
                | GuestSystemNative.TokenDuplicate
                | GuestSystemNative.TokenQuery
                | GuestSystemNative.TokenAdjustDefault
                | GuestSystemNative.TokenAdjustSessionId
                | GuestSystemNative.TokenAdjustPrivileges;

            if (!GuestSystemNative.DuplicateTokenEx(
                selfToken,
                childTokenRights,
                nint.Zero,
                GuestSystemNative.SecurityImpersonation,
                GuestSystemNative.TokenPrimary,
                out SafeKernelHandle childToken)
                || childToken.IsInvalid)
            {
                int err = Marshal.GetLastPInvokeError();
                childToken.Dispose();
                throw new Win32Exception(err, $"DuplicateTokenEx failed for Session N UAC worker token (Win32 error {err}).");
            }

            try
            {
                uint targetSession = sessionId;
                if (!GuestSystemNative.SetTokenInformation(
                    childToken,
                    GuestSystemNative.TokenSessionIdClass,
                    &targetSession,
                    sizeof(uint)))
                {
                    int err = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(err, $"SetTokenInformation(TokenSessionId={sessionId}) failed (Win32 error {err}).");
                }

                uint uiAccess = 1u;
                if (!GuestSystemNative.SetTokenInformation(
                    childToken,
                    GuestSystemNative.TokenUIAccessClass,
                    &uiAccess,
                    sizeof(uint)))
                {
                    int err = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(err, $"SetTokenInformation(TokenUIAccess=1) failed (Win32 error {err}).");
                }

                // Permanently strip all high-risk privileges (SE_PRIVILEGE_REMOVED) except
                // SeChangeNotifyPrivilege so the Session N UAC worker cannot re-enable SeTcbPrivilege
                // or other LocalSystem privileges while parsing UIA/XAML trees.
                PurgeNonEssentialPrivilegesOrThrow(childToken);

                return childToken;
            }
            catch
            {
                childToken.Dispose();
                throw;
            }
        }
    }

    private static unsafe void PurgeNonEssentialPrivilegesOrThrow(SafeKernelHandle tokenHandle)
    {
        bool hasChangeNotifyLuid = GuestSystemNative.LookupPrivilegeValueW(
            null,
            "SeChangeNotifyPrivilege",
            out GuestSystemNative.Luid changeNotifyLuid);

        _ = GuestSystemNative.GetTokenInformation(
            tokenHandle,
            GuestSystemNative.TokenPrivilegesClass,
            null,
            0u,
            out uint needed);
        if (needed == 0 || needed > 65536u)
        {
            int sizeErr = Marshal.GetLastPInvokeError();
            throw new Win32Exception(sizeErr, $"GetTokenInformation(TokenPrivileges) size query failed (Win32 error {sizeErr}).");
        }

        byte[] buffer = new byte[needed];
        fixed (byte* bufPtr = buffer)
        {
            if (!GuestSystemNative.GetTokenInformation(
                tokenHandle,
                GuestSystemNative.TokenPrivilegesClass,
                bufPtr,
                needed,
                out _))
            {
                int queryErr = Marshal.GetLastPInvokeError();
                throw new Win32Exception(queryErr, $"GetTokenInformation(TokenPrivileges) failed (Win32 error {queryErr}).");
            }

            uint count = *(uint*)bufPtr;
            int headerBytes = sizeof(uint);
            int entryBytes = sizeof(GuestSystemNative.LuidAndAttributes);
            if (count == 0)
            {
                return;
            }

            if ((ulong)headerBytes + ((ulong)count * (ulong)entryBytes) > needed)
            {
                throw new InvalidOperationException("TokenPrivileges buffer size is smaller than reported privilege count.");
            }

            var entries = (GuestSystemNative.LuidAndAttributes*)(bufPtr + headerBytes);
            for (uint i = 0; i < count; i++)
            {
                bool isChangeNotify = hasChangeNotifyLuid
                    && entries[i].Luid.LowPart == changeNotifyLuid.LowPart
                    && entries[i].Luid.HighPart == changeNotifyLuid.HighPart;
                if (!isChangeNotify)
                {
                    entries[i].Attributes = GuestSystemNative.SePrivilegeRemoved;
                }
            }

            if (!GuestSystemNative.AdjustTokenPrivileges(
                tokenHandle,
                disableAllPrivileges: false,
                (GuestSystemNative.TokenPrivileges*)bufPtr,
                bufferLength: 0u,
                previousState: null,
                returnLength: null))
            {
                int adjustErr = Marshal.GetLastPInvokeError();
                throw new Win32Exception(adjustErr, $"AdjustTokenPrivileges(SE_PRIVILEGE_REMOVED) failed on UAC worker token (Win32 error {adjustErr}).");
            }

            const int ErrorNotAllAssigned = 1300;
            int purgeErr = Marshal.GetLastPInvokeError();
            if (purgeErr == ErrorNotAllAssigned)
            {
                throw new Win32Exception(
                    purgeErr,
                    "AdjustTokenPrivileges(SE_PRIVILEGE_REMOVED) did not remove all non-essential privileges from the UAC worker token.");
            }
        }
    }

    private static unsafe void EnablePrivilegeOrThrow(SafeKernelHandle tokenHandle, string privilegeName)
    {
        if (!GuestSystemNative.LookupPrivilegeValueW(null, privilegeName, out GuestSystemNative.Luid luid))
        {
            int err = Marshal.GetLastPInvokeError();
            throw new Win32Exception(err, $"LookupPrivilegeValueW('{privilegeName}') failed (Win32 error {err}).");
        }

        var tp = new GuestSystemNative.TokenPrivileges
        {
            PrivilegeCount = 1u,
            Privilege = new GuestSystemNative.LuidAndAttributes
            {
                Luid = luid,
                Attributes = GuestSystemNative.SePrivilegeEnabled,
            },
        };

        if (!GuestSystemNative.AdjustTokenPrivileges(
            tokenHandle,
            disableAllPrivileges: false,
            &tp,
            (uint)sizeof(GuestSystemNative.TokenPrivileges),
            previousState: null,
            returnLength: null))
        {
            int err = Marshal.GetLastPInvokeError();
            throw new Win32Exception(err, $"AdjustTokenPrivileges('{privilegeName}') failed (Win32 error {err}).");
        }

        const int ErrorNotAllAssigned = 1300;
        int adjustErr = Marshal.GetLastPInvokeError();
        if (adjustErr == ErrorNotAllAssigned)
        {
            throw new UnauthorizedAccessException(
                $"GuestAgent service process does not hold '{privilegeName}', which is required for UAC automation.");
        }
    }

    private static NamedPipeServerStream CreateStrictSystemOnlyPipe(string pipeName)
    {
        return CreateStrictPipeWithSddl(pipeName, "D:P(A;;GA;;;SY)");
    }

    private GuestControlResponse EnrichMappedHelperResponse(
        string requestId,
        string action,
        uint sessionId,
        GuiHelperResponse helperResponse)
    {
        GuestControlResponse mapped = MapHelperResponse(requestId, helperResponse);

        if (action == GuiActions.Status && mapped.Success && mapped.GuiResult is not null && mapped.GuiResult.UacPromptActive is null)
        {
            bool uacActive = _consentPidDiscovery(sessionId).Count > 0;
            return mapped with
            {
                GuiResult = mapped.GuiResult with
                {
                    UacPromptActive = uacActive,
                },
            };
        }

        if (!mapped.Success
            && string.Equals(mapped.ErrorCode, IpcErrorCodes.DesktopLocked, StringComparison.OrdinalIgnoreCase)
            && _consentPidDiscovery(sessionId).Count > 0)
        {
            return mapped with
            {
                ErrorMessage = "Interactive input desktop is on the UAC secure desktop. "
                    + "Use 'sandvisor gui uac status <sandbox>' to inspect or 'gui uac approve|deny' to respond.",
            };
        }

        return mapped;
    }

    private async Task<GuestControlResponse> HandleLaunchAsync(
        string requestId,
        GuiCommandRequest command,
        ActiveInteractiveSessionInfo activeSession,
        int timeoutSeconds,
        CancellationToken cancellationToken)
    {
        bool hasExe = !string.IsNullOrWhiteSpace(command.ExecutablePath);
        bool hasFile = !string.IsNullOrWhiteSpace(command.FilePath);
        if (!hasExe && !hasFile)
        {
            return new GuestControlResponse(
                requestId,
                Success: false,
                ErrorCode: IpcErrorCodes.InvalidArgument,
                ErrorMessage: "'gui launch' requires --exe <path> or --file <path>.");
        }

        if (hasExe && hasFile)
        {
            return new GuestControlResponse(
                requestId,
                Success: false,
                ErrorCode: IpcErrorCodes.InvalidArgument,
                ErrorMessage: "'gui launch' accepts either --exe or --file, not both.");
        }

        string rawTargetPath = hasExe ? command.ExecutablePath!.Trim() : command.FilePath!.Trim();
        if (!TryValidateLaunchPathsNotExcluded(
                rawTargetPath,
                command.WorkingDirectory,
                command.GuestProfilePath,
                command.ExcludedGuestPrefixes,
                out string targetPath,
                out string? validatedWorkingDir,
                out string pathErrorCode,
                out string pathErrorMessage))
        {
            return new GuestControlResponse(
                requestId,
                Success: false,
                ErrorCode: pathErrorCode,
                ErrorMessage: pathErrorMessage);
        }

        // If a test override is configured, forward launch directly through the override.
        if (_helperDispatchOverride is not null)
        {
            var helperReq = new GuiHelperRequest(
                requestId,
                command,
                checked((int)activeSession.SessionId),
                activeSession.SessionType,
                ElevatedHelper: false);
            return MapHelperResponse(requestId, await _helperDispatchOverride(helperReq, cancellationToken).ConfigureAwait(false));
        }

        using CancellationTokenSource cmdCts = CreateLinkedOperationCts(cancellationToken);
        cmdCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));

        bool rpcLockAcquired = false;
        try
        {
            await _rpcLock.WaitAsync(cmdCts.Token).ConfigureAwait(false);
            rpcLockAcquired = true;

            // Block spawning new launchers while GuestAgent binary replacement is underway.
            await _lifecycleLock.WaitAsync(cmdCts.Token).ConfigureAwait(false);
            bool upgrading;
            try
            {
                upgrading = _isUpgrading;
            }
            finally
            {
                _lifecycleLock.Release();
            }

            if (upgrading)
            {
                return new GuestControlResponse(
                    requestId,
                    Success: false,
                    ErrorCode: IpcErrorCodes.GuiHelperUnavailable,
                    ErrorMessage: "GuestAgent upgrade is in progress; GUI launch is temporarily unavailable.");
            }

            using SafeKernelHandle rawUserToken = QuerySessionUserToken(activeSession.SessionId);
            string userSid = ExtractTokenUserSid(rawUserToken);

            SafeKernelHandle? launchToken;
            if (command.Elevated)
            {
                launchToken = GuestUserLogonCache.TryResolveElevatedPrimaryToken(rawUserToken);
                if (launchToken is null)
                {
                    return new GuestControlResponse(
                        requestId,
                        Success: false,
                        ErrorCode: IpcErrorCodes.GuestElevationRequired,
                        ErrorMessage: "Guest session user does not have an elevated token for --elevated.");
                }
            }
            else
            {
                launchToken = GuestUserLogonCache.DuplicateAsPrimaryToken(rawUserToken);
            }

            using (launchToken)
            {
                bool preferDirectSession0 = hasExe
                    && !Directory.Exists(targetPath)
                    && !IsShellOrAppAliasTarget(targetPath);

                if (preferDirectSession0)
                {
                    try
                    {
                        (string resolvedExe, string? resolvedArgs) = ResolveDirectExecutableCommand(targetPath, command.Arguments);
                        string? workDir = GuestProcessStarter.ResolveWorkingDirectory(validatedWorkingDir ?? command.WorkingDirectory, targetPath);

                        (SafeKernelHandle procHandle, int launchedPid, _) = SpawnProcessInSession(
                            launchToken,
                            resolvedExe,
                            resolvedArgs,
                            workDir,
                            desktopName: @"winsta0\default",
                            createNoWindow: false,
                            jobTracker: null,
                            onProcessCreatedSuspended: pid => _attachLaunchedProcessToBusinessJob(pid, targetPath));

                        procHandle.Dispose();

                        return new GuestControlResponse(
                            requestId,
                            Success: true,
                            GuiResult: new GuiCommandResponse(
                                SandboxId: command.SandboxId,
                                SandboxName: string.Empty,
                                Action: GuiActions.Launch,
                                SessionState: "active",
                                SessionId: checked((int)activeSession.SessionId),
                                SessionType: activeSession.SessionType,
                                LaunchedPid: launchedPid,
                                ResolvedGuestPath: targetPath,
                                UsedMethod: "direct-session0"));
                    }
                    catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorElevationRequired && !command.Elevated)
                    {
                        return new GuestControlResponse(
                            requestId,
                            Success: false,
                            ErrorCode: IpcErrorCodes.GuestElevationRequired,
                            ErrorMessage: "Launch target requires elevation; re-run 'gui launch' with --elevated.");
                    }
                    catch (Win32Exception ex) when (ex.NativeErrorCode is ErrorElevationRequired
                        or ErrorCantAccessFile
                        or ErrorFileNotFound
                        or ErrorAccessDenied)
                    {
                        // Fall through to one-shot Session N launcher (handles MSIX aliases, PATH lookup, ShellExecuteEx).
                    }
                }

                return await LaunchViaSessionNOneShotAsync(
                    requestId,
                    command,
                    activeSession,
                    launchToken,
                    userSid,
                    targetPath,
                    validatedWorkingDir,
                    cmdCts.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new GuestControlResponse(
                requestId,
                Success: false,
                ErrorCode: IpcErrorCodes.GuiHelperUnavailable,
                ErrorMessage: $"GUI launch was interrupted or timed out after {timeoutSeconds}s.");
        }
        finally
        {
            if (rpcLockAcquired)
            {
                _rpcLock.Release();
            }
        }
    }

    private async Task<GuestControlResponse> LaunchViaSessionNOneShotAsync(
        string requestId,
        GuiCommandRequest command,
        ActiveInteractiveSessionInfo activeSession,
        SafeKernelHandle launchToken,
        string userSid,
        string targetPath,
        string? validatedWorkingDir,
        CancellationToken cancellationToken)
    {
        string? agentExe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(agentExe) || !File.Exists(agentExe))
        {
            throw new InvalidOperationException("Unable to locate GuestAgent executable path for Session N launcher.");
        }

        string resultPipeName = CreateRandomPipeName("msipc.guilaunch");
        using NamedPipeServerStream resultPipe = CreateStrictSingleInstancePipe(resultPipeName, userSid);

        var sb = new StringBuilder();
        sb.Append("--gui-launch --result-pipe ").Append(resultPipeName);
        if (command.Elevated)
        {
            sb.Append(" --elevated");
        }

        if (!string.IsNullOrWhiteSpace(_railTrackerPipeName))
        {
            sb.Append(" --pipe ").Append(QuoteArg(_railTrackerPipeName));
        }

        if (!string.IsNullOrWhiteSpace(command.ExecutablePath))
        {
            sb.Append(" --exe ").Append(QuoteArg(targetPath));
        }
        else if (!string.IsNullOrWhiteSpace(command.FilePath))
        {
            sb.Append(" --file ").Append(QuoteArg(targetPath));
        }

        string? effectiveWorkDir = validatedWorkingDir ?? command.WorkingDirectory?.Trim();
        if (!string.IsNullOrWhiteSpace(effectiveWorkDir))
        {
            sb.Append(" --workdir ").Append(QuoteArg(effectiveWorkDir));
        }

        if (!string.IsNullOrWhiteSpace(command.Arguments))
        {
            sb.Append(" --args ").Append(QuoteArg(command.Arguments));
        }

        // Spawn OUTSIDE _helperJobTracker so recycling --gui-helper never kills user applications.
        (SafeKernelHandle launcherHandle, int launcherPid, long creationTimeTicks) = SpawnProcessInSession(
            launchToken,
            agentExe,
            sb.ToString(),
            workingDirectory: null,
            desktopName: @"winsta0\default",
            createNoWindow: true,
            jobTracker: null);

        bool completedCleanly = false;
        using (launcherHandle)
        {
            try
            {
                await WaitForVerifiedClientAsync(
                    resultPipe,
                    launcherPid,
                    creationTimeTicks,
                    timeoutMs: 12000,
                    cancellationToken).ConfigureAwait(false);

                GuiHelperResponse? launchResp = await IpcFraming.ReceiveAsync(
                    resultPipe,
                    GuiHelperJsonContext.Default.GuiHelperResponse,
                    cancellationToken).ConfigureAwait(false);

                completedCleanly = true;

                if (launchResp is null)
                {
                    return new GuestControlResponse(
                        requestId,
                        Success: false,
                        ErrorCode: IpcErrorCodes.InternalError,
                        ErrorMessage: "Interactive Session N launcher exited without returning a launch result.");
                }

                if (launchResp.Success && launchResp.Result?.LaunchedPid is int launchedPid && launchedPid > 0)
                {
                    try
                    {
                        _attachLaunchedProcessToBusinessJob(launchedPid, targetPath);
                    }
                    catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
                    {
                        // Process may have exited immediately after handing off to an existing single-instance app.
                    }
                }

                if (!launchResp.Success)
                {
                    return MapHelperResponse(requestId, launchResp);
                }

                GuiCommandResponse enriched = (launchResp.Result ?? new GuiCommandResponse(command.SandboxId, string.Empty, GuiActions.Launch)) with
                {
                    SandboxId = command.SandboxId,
                    SessionId = checked((int)activeSession.SessionId),
                    SessionType = activeSession.SessionType,
                    UsedMethod = "session-launcher",
                };

                return new GuestControlResponse(requestId, Success: true, GuiResult: enriched);
            }
            catch (TimeoutException ex)
            {
                return new GuestControlResponse(
                    requestId,
                    Success: false,
                    ErrorCode: IpcErrorCodes.Timeout,
                    ErrorMessage: ex.Message);
            }
            finally
            {
                if (!completedCleanly)
                {
                    _ = GuestSystemNative.TerminateProcess(launcherHandle, 1u);
                    _ = GuestSystemNative.WaitForSingleObject(launcherHandle, 2000u);
                }
                else
                {
                    // Allow the one-shot launcher to finish exiting so GuestAgent.exe is not left mapped.
                    _ = GuestSystemNative.WaitForSingleObject(launcherHandle, 1500u);
                }
            }
        }
    }

    private static (string Executable, string? Arguments) ResolveDirectExecutableCommand(
        string targetPath,
        string? rawArgs)
    {
        string ext = Path.GetExtension(targetPath);
        if (ext.Equals(".bat", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".cmd", StringComparison.OrdinalIgnoreCase))
        {
            string cmdArgs = string.IsNullOrWhiteSpace(rawArgs)
                ? $"/c \"\"{targetPath}\"\""
                : $"/c \"\"{targetPath}\" {rawArgs}\"";
            return (GuestProcessStarter.ResolveSystemShellHostPath(ext), cmdArgs);
        }

        if (ext.Equals(".msi", StringComparison.OrdinalIgnoreCase))
        {
            string msiArgs = string.IsNullOrWhiteSpace(rawArgs)
                ? $"/i \"{targetPath}\""
                : $"/i \"{targetPath}\" {rawArgs}";
            return (GuestProcessStarter.ResolveSystemShellHostPath(ext), msiArgs);
        }

        if (ext.Equals(".ps1", StringComparison.OrdinalIgnoreCase))
        {
            string psArgs = string.IsNullOrWhiteSpace(rawArgs)
                ? $"-NoProfile -ExecutionPolicy Bypass -File \"{targetPath}\""
                : $"-NoProfile -ExecutionPolicy Bypass -File \"{targetPath}\" {rawArgs}";
            return (GuestProcessStarter.ResolveSystemShellHostPath(ext), psArgs);
        }

        return (targetPath, rawArgs);
    }

    private static bool IsShellOrAppAliasTarget(string targetPath)
    {
        if (targetPath.Contains("://", StringComparison.Ordinal))
        {
            return true;
        }

        if (targetPath.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string ext = Path.GetExtension(targetPath);
        if (!Path.IsPathRooted(targetPath))
        {
            // Bare app names like "notepad", "notepad.exe", "calc" often resolve to Win11 MSIX aliases.
            return true;
        }

        return !(ext.Equals(".exe", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".com", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".bat", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".cmd", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".msi", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".ps1", StringComparison.OrdinalIgnoreCase));
    }

    private bool TryValidateLaunchPathsNotExcluded(
        string rawTargetPath,
        string? rawWorkingDirectory,
        string? guestProfilePath,
        IReadOnlyList<string>? excludedPrefixes,
        out string cleanedTargetPath,
        out string? validatedWorkingDirectory,
        out string errorCode,
        out string errorMessage)
    {
        cleanedTargetPath = rawTargetPath.Trim().Trim('"').Trim();
        validatedWorkingDirectory = null;
        errorCode = string.Empty;
        errorMessage = string.Empty;

        if (cleanedTargetPath.Length == 0
            || cleanedTargetPath.Contains('\0', StringComparison.Ordinal))
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = "Launch target path cannot be empty or contain NUL characters.";
            return false;
        }

        if (cleanedTargetPath.StartsWith(@"\\", StringComparison.Ordinal)
            || cleanedTargetPath.StartsWith("//", StringComparison.Ordinal)
            || cleanedTargetPath.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = "Launch target must be a local path, app alias, or URI; UNC and Win32 device paths are not permitted.";
            return false;
        }

        if (!string.IsNullOrWhiteSpace(rawWorkingDirectory))
        {
            if (!_pathInspector.TryValidateAndResolvePath(
                    rawWorkingDirectory,
                    guestProfilePath,
                    excludedPrefixes,
                    out string resolvedWorkDir,
                    out string? wdErrCode,
                    out string? wdErrMessage))
            {
                errorCode = wdErrCode ?? IpcErrorCodes.AccessDenied;
                errorMessage = wdErrMessage ?? "Working directory points to a protected internal guest path.";
                return false;
            }

            try
            {
                _pathInspector.EnsureFilePathNotExcludedCanonical(resolvedWorkDir, excludedPrefixes);
            }
            catch (UnauthorizedAccessException ex)
            {
                errorCode = IpcErrorCodes.AccessDenied;
                errorMessage = ex.Message;
                return false;
            }
            catch (Exception ex) when (ex is IOException or Win32Exception)
            {
            }

            validatedWorkingDirectory = resolvedWorkDir;
        }

        // URI schemes (e.g., https:// or ms-settings://) are not filesystem targets.
        if (cleanedTargetPath.Contains("://", StringComparison.Ordinal))
        {
            return true;
        }

        bool isDriveRooted = cleanedTargetPath.Length >= 3
            && char.IsAsciiLetter(cleanedTargetPath[0])
            && cleanedTargetPath[1] == ':'
            && (cleanedTargetPath[2] == '\\' || cleanedTargetPath[2] == '/');

        if (cleanedTargetPath.Length >= 2
            && char.IsAsciiLetter(cleanedTargetPath[0])
            && cleanedTargetPath[1] == ':'
            && !isDriveRooted)
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = $"Launch target '{cleanedTargetPath}' uses ambiguous drive-relative syntax; specify a full drive path.";
            return false;
        }

        string? baseDir = validatedWorkingDirectory
            ?? (!string.IsNullOrWhiteSpace(guestProfilePath) ? guestProfilePath.Trim() : null);

        string? fullCandidateToCheck = null;
        if (isDriveRooted)
        {
            try
            {
                fullCandidateToCheck = Path.GetFullPath(cleanedTargetPath);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                errorCode = IpcErrorCodes.InvalidArgument;
                errorMessage = $"Launch target path '{cleanedTargetPath}' is invalid: {ex.Message}";
                return false;
            }
        }
        else if (cleanedTargetPath.StartsWith('\\') || cleanedTargetPath.StartsWith('/'))
        {
            string driveRoot = Path.GetPathRoot(baseDir ?? Environment.SystemDirectory) ?? @"C:\";
            try
            {
                fullCandidateToCheck = Path.GetFullPath(Path.Combine(driveRoot, cleanedTargetPath.TrimStart('\\', '/')));
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                errorCode = IpcErrorCodes.InvalidArgument;
                errorMessage = $"Launch target path '{cleanedTargetPath}' is invalid: {ex.Message}";
                return false;
            }
        }
        else if (cleanedTargetPath.Contains('\\', StringComparison.Ordinal)
            || cleanedTargetPath.Contains('/', StringComparison.Ordinal)
            || cleanedTargetPath is "." or "..")
        {
            // Check volume-relative form immediately even if baseDir is unavailable.
            if (_pathInspector.IsExcludedInfrastructurePath(cleanedTargetPath, excludedPrefixes))
            {
                errorCode = IpcErrorCodes.AccessDenied;
                errorMessage = "Launch target resides inside a protected internal guest path.";
                return false;
            }

            if (!string.IsNullOrWhiteSpace(baseDir))
            {
                try
                {
                    fullCandidateToCheck = Path.GetFullPath(Path.Combine(baseDir, cleanedTargetPath));
                }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
                {
                    errorCode = IpcErrorCodes.InvalidArgument;
                    errorMessage = $"Launch target path '{cleanedTargetPath}' is invalid: {ex.Message}";
                    return false;
                }
            }
        }
        else if (!string.IsNullOrWhiteSpace(baseDir))
        {
            // Bare executable/file name: check if a matching file or symlink exists inside the working/profile directory.
            try
            {
                string candidate = Path.GetFullPath(Path.Combine(baseDir, cleanedTargetPath));
                if (_pathInspector.IsExcludedInfrastructurePath(candidate, excludedPrefixes))
                {
                    errorCode = IpcErrorCodes.AccessDenied;
                    errorMessage = "Launch target resides inside a protected internal guest path.";
                    return false;
                }

                if (File.Exists(candidate) || Directory.Exists(candidate))
                {
                    fullCandidateToCheck = candidate;
                }
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
            }
        }

        if (fullCandidateToCheck is not null)
        {
            if (_pathInspector.IsExcludedInfrastructurePath(fullCandidateToCheck, excludedPrefixes))
            {
                errorCode = IpcErrorCodes.AccessDenied;
                errorMessage = "Launch target resides inside a protected internal guest path.";
                return false;
            }

            try
            {
                _pathInspector.EnsureFilePathNotExcludedCanonical(fullCandidateToCheck, excludedPrefixes);
            }
            catch (UnauthorizedAccessException ex)
            {
                errorCode = IpcErrorCodes.AccessDenied;
                errorMessage = ex.Message;
                return false;
            }
            catch (Exception ex) when (ex is IOException or Win32Exception)
            {
            }
        }

        return true;
    }

    private static unsafe ActiveInteractiveSessionInfo? DiscoverActiveInteractiveSession()
    {
        WTS_SESSION_INFOW* sessions = null;
        uint count = 0;
        if (!PInvoke.WTSEnumerateSessions(
            new HANDLE((nint)WtsCurrentServerHandle),
            0u,
            1u,
            &sessions,
            &count) || sessions is null)
        {
            return null;
        }

        try
        {
            uint? consoleCandidate = null;
            for (uint i = 0; i < count; i++)
            {
                WTS_SESSION_INFOW info = sessions[i];
                if (info.SessionId == 0 || info.State != WTS_CONNECTSTATE_CLASS.WTSActive)
                {
                    continue;
                }

                ushort protocolType = QuerySessionClientProtocolType(info.SessionId);
                if (protocolType == 2)
                {
                    string sessionType = IsRailSession(info.SessionId)
                        ? GuiSessionTypes.Rail
                        : GuiSessionTypes.Desktop;
                    return new ActiveInteractiveSessionInfo(info.SessionId, sessionType);
                }

                consoleCandidate ??= info.SessionId;
            }

            if (consoleCandidate is uint consoleSid)
            {
                return new ActiveInteractiveSessionInfo(consoleSid, GuiSessionTypes.Console);
            }

            return null;
        }
        finally
        {
            PInvoke.WTSFreeMemory(sessions);
        }
    }

    private static unsafe ushort QuerySessionClientProtocolType(uint sessionId)
    {
        PWSTR buffer = default;
        uint bytesReturned = 0;
        if (!PInvoke.WTSQuerySessionInformation(
            new HANDLE((nint)WtsCurrentServerHandle),
            sessionId,
            WTS_INFO_CLASS.WTSClientProtocolType,
            &buffer,
            &bytesReturned) || buffer.Value is null)
        {
            return 0;
        }

        try
        {
            return bytesReturned >= sizeof(ushort) ? *(ushort*)buffer.Value : (ushort)0;
        }
        finally
        {
            PInvoke.WTSFreeMemory(buffer.Value);
        }
    }

    private static bool IsRailSession(uint sessionId)
    {
        Process[] rdpInitProcs = Process.GetProcessesByName("rdpinit");
        try
        {
            for (int i = 0; i < rdpInitProcs.Length; i++)
            {
                try
                {
                    if (rdpInitProcs[i].SessionId == (int)sessionId)
                    {
                        return true;
                    }
                }
                catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
                {
                }
            }

            return false;
        }
        finally
        {
            for (int i = 0; i < rdpInitProcs.Length; i++)
            {
                rdpInitProcs[i].Dispose();
            }
        }
    }

    private static unsafe SafeKernelHandle QuerySessionUserToken(uint sessionId)
    {
        HANDLE rawToken = default;
        if (!PInvoke.WTSQueryUserToken(sessionId, &rawToken) || rawToken.IsNull)
        {
            int err = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                err,
                $"WTSQueryUserToken failed for interactive session {sessionId} (Win32 error {err}).");
        }

        return new SafeKernelHandle((nint)rawToken.Value, ownsHandle: true);
    }

    internal static unsafe string ExtractTokenUserSid(SafeKernelHandle tokenHandle)
    {
        _ = GuestSystemNative.GetTokenInformation(tokenHandle, TokenUserClass, null, 0, out uint needed);
        if (needed == 0 || needed > 4096)
        {
            int err = Marshal.GetLastPInvokeError();
            throw new Win32Exception(err, $"GetTokenInformation(TokenUser) size query failed (Win32 error {err}).");
        }

        byte[] buffer = new byte[needed];
        fixed (byte* bufPtr = buffer)
        {
            if (!GuestSystemNative.GetTokenInformation(tokenHandle, TokenUserClass, bufPtr, needed, out _))
            {
                int err = Marshal.GetLastPInvokeError();
                throw new Win32Exception(err, $"GetTokenInformation(TokenUser) failed (Win32 error {err}).");
            }

            // TOKEN_USER layout starts with PSID (nint).
            void* sidPtr = *(void**)bufPtr;
            if (!GuestSystemNative.ConvertSidToStringSidW(sidPtr, out nint stringSidPtr) || stringSidPtr == nint.Zero)
            {
                int err = Marshal.GetLastPInvokeError();
                throw new Win32Exception(err, $"ConvertSidToStringSidW failed (Win32 error {err}).");
            }

            try
            {
                return Marshal.PtrToStringUni(stringSidPtr)
                    ?? throw new InvalidOperationException("ConvertSidToStringSidW returned an empty SID string.");
            }
            finally
            {
                _ = GuestSystemNative.LocalFree(stringSidPtr);
            }
        }
    }

    private static NamedPipeServerStream CreateStrictSingleInstancePipe(string pipeName, string allowedUserSid)
    {
        return CreateStrictPipeWithSddl(pipeName, $"D:P(A;;GA;;;SY)(A;;GRGW;;;{allowedUserSid})");
    }

    private static unsafe NamedPipeServerStream CreateStrictPipeWithSddl(string pipeName, string sddl)
    {
        if (!GuestSystemNative.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl,
            GuestSystemNative.SddlRevision1,
            out nint sdPtr,
            out _) || sdPtr == nint.Zero)
        {
            int err = Marshal.GetLastPInvokeError();
            throw new Win32Exception(err, $"Failed to build security descriptor for GUI helper pipe (Win32 error {err}).");
        }

        try
        {
            var sa = new GuestSystemNative.SecurityAttributes
            {
                Length = (uint)sizeof(GuestSystemNative.SecurityAttributes),
                SecurityDescriptor = sdPtr,
                InheritHandle = 0,
            };

            SafePipeHandle rawHandle = GuestSystemNative.CreateNamedPipeW(
                @"\\.\pipe\" + pipeName,
                PipeAccessDuplex | GuestSystemNative.FileFlagOverlapped | GuestSystemNative.FileFlagFirstPipeInstance,
                GuestSystemNative.PipeTypeByte
                    | GuestSystemNative.PipeReadmodeByte
                    | GuestSystemNative.PipeWait
                    | GuestSystemNative.PipeRejectRemoteClients,
                maxInstances: 1u,
                outBufferSize: 65536u,
                inBufferSize: 65536u,
                defaultTimeOut: 0u,
                &sa);

            if (rawHandle.IsInvalid)
            {
                int err = Marshal.GetLastPInvokeError();
                rawHandle.Dispose();
                throw new Win32Exception(err, $"CreateNamedPipeW failed for '{pipeName}' (Win32 error {err}).");
            }

            try
            {
                return new NamedPipeServerStream(PipeDirection.InOut, isAsync: true, isConnected: false, rawHandle);
            }
            catch
            {
                rawHandle.Dispose();
                throw;
            }
        }
        finally
        {
            _ = GuestSystemNative.LocalFree(sdPtr);
        }
    }

    private static unsafe (SafeKernelHandle ProcessHandle, int ProcessId, long CreationTimeTicks) SpawnProcessInSession(
        SafeKernelHandle primaryToken,
        string executablePath,
        string? arguments,
        string? workingDirectory,
        string desktopName,
        bool createNoWindow,
        ProcessTreeJobTracker? jobTracker,
        Action<int>? onProcessCreatedSuspended = null)
    {
        if (!GuestSystemNative.CreateEnvironmentBlock(out nint envBlock, primaryToken, inherit: false)
            || envBlock == nint.Zero)
        {
            int envErr = Marshal.GetLastPInvokeError();
            throw new Win32Exception(envErr, $"CreateEnvironmentBlock failed (Win32 error {envErr}).");
        }

        try
        {
            string quotedExe = executablePath.StartsWith('"') && executablePath.EndsWith('"')
                ? executablePath
                : $"\"{executablePath}\"";
            string cmdLine = string.IsNullOrWhiteSpace(arguments) ? quotedExe : $"{quotedExe} {arguments}";
            char[] cmdBuf = new char[cmdLine.Length + 1];
            cmdLine.CopyTo(cmdBuf);

            char[] desktopBuf = new char[desktopName.Length + 1];
            desktopName.CopyTo(desktopBuf);

            GuestSystemNative.ProcessInformation procInfo;
            fixed (char* cmdPtr = cmdBuf)
            fixed (char* desktopPtr = desktopBuf)
            {
                GuestSystemNative.StartupInfoExW siEx = default;
                siEx.StartupInfo.Cb = (uint)sizeof(GuestSystemNative.StartupInfoExW);
                siEx.StartupInfo.Desktop = (nint)desktopPtr;
                if (createNoWindow)
                {
                    siEx.StartupInfo.Flags = GuestSystemNative.StartfUseShowWindow;
                    siEx.StartupInfo.ShowWindow = GuestSystemNative.SwHide;
                }

                uint flags = GuestSystemNative.CreateSuspended
                    | GuestSystemNative.CreateUnicodeEnvironment
                    | (createNoWindow ? GuestSystemNative.CreateNoWindow : 0u);

                if (!GuestSystemNative.CreateProcessAsUserExW(
                    primaryToken,
                    applicationName: null,
                    commandLine: cmdPtr,
                    processAttributes: nint.Zero,
                    threadAttributes: nint.Zero,
                    inheritHandles: false,
                    creationFlags: flags,
                    environment: envBlock,
                    currentDirectory: workingDirectory,
                    ref siEx,
                    out procInfo))
                {
                    int createErr = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(
                        createErr,
                        $"CreateProcessAsUserW failed for '{executablePath}' (Win32 error {createErr}).");
                }
            }

            var processHandle = new SafeKernelHandle(procInfo.ProcessHandle, ownsHandle: true);
            using var threadHandle = new SafeKernelHandle(procInfo.ThreadHandle, ownsHandle: true);
            bool resumed = false;

            try
            {
                int pid = checked((int)procInfo.ProcessId);
                long creationTicks = 0;
                if (GuestSystemNative.GetProcessTimes(processHandle, out GuestSystemNative.NativeFileTime createdFt, out _, out _, out _))
                {
                    creationTicks = createdFt.ToInt64();
                }

                jobTracker?.AssignProcessHandle(processHandle);
                onProcessCreatedSuspended?.Invoke(pid);

                if (GuestSystemNative.ResumeThread(threadHandle) == uint.MaxValue)
                {
                    int resumeErr = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(resumeErr, $"ResumeThread failed for PID {pid} (Win32 error {resumeErr}).");
                }

                resumed = true;
                return (processHandle, pid, creationTicks);
            }
            finally
            {
                if (!resumed)
                {
                    _ = GuestSystemNative.TerminateProcess(processHandle, 1u);
                    processHandle.Dispose();
                }
            }
        }
        finally
        {
            _ = GuestSystemNative.DestroyEnvironmentBlock(envBlock);
        }
    }

    private static async Task WaitForVerifiedClientAsync(
        NamedPipeServerStream pipe,
        int expectedPid,
        long expectedCreationTimeTicks,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeoutMs);

        while (!timeoutCts.Token.IsCancellationRequested)
        {
            await pipe.WaitForConnectionAsync(timeoutCts.Token).ConfigureAwait(false);

            if (TryGetNamedPipeClientPid(pipe, out uint clientPid)
                && clientPid == (uint)expectedPid
                && VerifyProcessCreationTime(expectedPid, expectedCreationTimeTicks))
            {
                return;
            }

            // Unexpected client connected — immediately disconnect and keep listening for our spawned child.
            pipe.Disconnect();
        }

        throw new TimeoutException($"Timed out waiting for verified GUI helper PID {expectedPid} to connect.");
    }

    private static unsafe bool TryGetNamedPipeClientPid(NamedPipeServerStream pipe, out uint clientPid)
    {
        clientPid = 0;
        uint pid = 0;
        bool refAdded = false;
        try
        {
            pipe.SafePipeHandle.DangerousAddRef(ref refAdded);
            bool ok = PInvoke.GetNamedPipeClientProcessId(
                new HANDLE(pipe.SafePipeHandle.DangerousGetHandle()),
                &pid);
            clientPid = pid;
            return ok;
        }
        finally
        {
            if (refAdded)
            {
                pipe.SafePipeHandle.DangerousRelease();
            }
        }
    }

    private static bool VerifyProcessCreationTime(int pid, long expectedCreationTimeTicks)
    {
        if (expectedCreationTimeTicks <= 0)
        {
            return true;
        }

        using SafeKernelHandle procHandle = GuestSystemNative.OpenProcess(
            GuestSystemNative.ProcessQueryLimitedInformation,
            inheritHandle: false,
            (uint)pid);
        if (procHandle.IsInvalid)
        {
            return false;
        }

        return GuestSystemNative.GetProcessTimes(procHandle, out GuestSystemNative.NativeFileTime actual, out _, out _, out _)
            && actual.ToInt64() == expectedCreationTimeTicks;
    }

    private static GuestControlResponse MapHelperResponse(string requestId, GuiHelperResponse helperResponse)
    {
        return new GuestControlResponse(
            RequestId: requestId,
            Success: helperResponse.Success,
            ErrorMessage: helperResponse.ErrorMessage,
            ErrorCode: helperResponse.ErrorCode,
            GuiResult: helperResponse.Result);
    }

    private static string CreateRandomPipeName(string prefix)
    {
        Span<byte> random = stackalloc byte[16];
        RandomNumberGenerator.Fill(random);
        return $"{prefix}.{Convert.ToHexStringLower(random)}";
    }

    private static string QuoteArg(string value)
    {
        if (value.Length == 0)
        {
            return "\"\"";
        }

        var sb = new StringBuilder(value.Length + 4);
        sb.Append('"');
        int backslashCount = 0;
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (c == '\\')
            {
                backslashCount++;
            }
            else if (c == '"')
            {
                sb.Append('\\', (backslashCount * 2) + 1);
                sb.Append('"');
                backslashCount = 0;
            }
            else
            {
                if (backslashCount > 0)
                {
                    sb.Append('\\', backslashCount);
                    backslashCount = 0;
                }

                sb.Append(c);
            }
        }

        if (backslashCount > 0)
        {
            sb.Append('\\', backslashCount * 2);
        }

        sb.Append('"');
        return sb.ToString();
    }
}
