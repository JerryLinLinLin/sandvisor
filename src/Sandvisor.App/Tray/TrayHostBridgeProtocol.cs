using System.Collections.Concurrent;
using System.ComponentModel;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Channels;
using Sandvisor.App.Services;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.App.Tray;

internal static class TrayBridgeEnvelopeKinds
{
    public const string Request = "Request";
    public const string Response = "Response";
    public const string Event = "Event";
}

internal static class TrayBridgeCommands
{
    public const string ConnectAndLaunch = "ConnectAndLaunch";
    public const string DisconnectSandbox = "DisconnectSandbox";
    public const string UpdateBorderColor = "UpdateBorderColor";
    public const string FocusSandboxWindows = "FocusSandboxWindows";
    public const string ReconcileRunningSandboxes = "ReconcileRunningSandboxes";
    public const string SetDebugLogging = "SetDebugLogging";
    public const string GetTrackedWindowCounts = "GetTrackedWindowCounts";
    public const string ShowNotification = "ShowNotification";
    public const string ShowProgressNotification = "ShowProgressNotification";
    public const string UpdateProgressNotification = "UpdateProgressNotification";
    public const string RemoveNotification = "RemoveNotification";
    public const string SaveUiWindowState = "SaveUiWindowState";
    public const string SyncPreferences = "SyncPreferences";
    public const string GetStartupSnapshot = "GetStartupSnapshot";
    public const string GetUpdateStatus = "GetUpdateStatus";
    public const string CheckForUpdates = "CheckForUpdates";
    public const string DownloadUpdate = "DownloadUpdate";
    public const string CancelUpdateDownload = "CancelUpdateDownload";
    public const string SkipUpdateVersion = "SkipUpdateVersion";
    public const string SetUpdatePreferences = "SetUpdatePreferences";
    public const string ApplyUpdateAndShutdown = "ApplyUpdateAndShutdown";
    public const string ClearJustUpdatedFlag = "ClearJustUpdatedFlag";
    public const string EnsureReleaseNotesLoaded = "EnsureReleaseNotesLoaded";
}

internal static class TrayBridgeEvents
{
    public const string WindowCountChanged = "WindowCountChanged";
    public const string WorkerProcessIdsChanged = "WorkerProcessIdsChanged";
    public const string SessionError = "SessionError";
    public const string SessionDisconnected = "SessionDisconnected";
    public const string ActivateWindow = "ActivateWindow";
    public const string ShutdownUi = "ShutdownUi";
    public const string UpdateStateChanged = "UpdateStateChanged";
}

public sealed record TrayUiWindowState(
    double Width,
    double Height,
    int? PositionX,
    int? PositionY,
    bool IsMaximized,
    string? ActiveSection);

public sealed record TrayUiStartupSnapshot(
    TrayUiWindowState? WindowState = null,
    string? UiTheme = null,
    string? UiLanguage = null,
    bool? EnableSidebarMica = null,
    bool? EnableAnimations = null,
    Dictionary<string, int>? TrackedWindowCounts = null,
    Dictionary<string, int>? WorkerProcessIdsBySandbox = null,
    long? WorkerProcessIdsVersion = null,
    UpdateStateSnapshot? UpdateState = null,
    bool HasServiceSnapshot = false,
    bool ServiceConnected = false,
    bool HostEnvironmentReady = true,
    SandvisorStateDocument? CachedState = null,
    IReadOnlyList<RunningSandboxInfo>? CachedRunningSandboxes = null,
    WarmStandbyStatus? CachedStandbyStatus = null,
    IReadOnlyList<HostGpuDeviceInfo>? CachedHostGpus = null);

internal sealed record TrayBridgeRequest(
    string RequestId,
    string Command,
    RunningSandboxInfo? Sandbox = null,
    DeviceRedirectionSettings? Redirection = null,
    string? GuestExecutablePath = null,
    string? GuestFilePath = null,
    string? GuestWorkingDirectory = null,
    string? Arguments = null,
    int? GracePeriodSeconds = null,
    string? SandboxId = null,
    string? AccentColorHex = null,
    string? SandboxLabel = null,
    IReadOnlyList<string>? ActiveSandboxIds = null,
    bool? IncludeMaintenanceInReconcile = null,
    IReadOnlyList<RunningSandboxInfo>? RunningSandboxes = null,
    bool? HasRestartingTemplateMaintenance = null,
    bool? HasActiveTemplateMaintenance = null,
    bool? DebugLoggingEnabled = null,
    string? NotificationTitle = null,
    string? NotificationMessage = null,
    int? NotificationSeverity = null,
    string? NotificationSandboxId = null,
    string? NotificationTag = null,
    string? NotificationGroup = null,
    string? NotificationTargetLabel = null,
    string? NotificationStatusText = null,
    double? NotificationProgressValue = null,
    string? NotificationValueStringOverride = null,
    bool? NotificationIsIndeterminate = null,
    uint? NotificationSequenceNumber = null,
    TrayUiWindowState? WindowState = null,
    bool? IsClosingToTray = null,
    string? UiTheme = null,
    string? UiLanguage = null,
    bool? EnableSidebarMica = null,
    bool? EnableAnimations = null,
    UpdateChannel? UpdateChannel = null,
    bool? AutoCheckUpdates = null,
    bool? AutoDownloadUpdates = null,
    string? NotificationCancelLabel = null,
    string? NotificationCancelOperationId = null,
    bool? IsManualCheck = null,
    bool? SkipAutoDownload = null);

internal sealed record TrayBridgeResponse(
    string RequestId,
    bool Success,
    string? ErrorMessage = null,
    Dictionary<string, int>? TrackedWindowCounts = null,
    Dictionary<string, int>? WorkerProcessIdsBySandbox = null,
    long? WorkerProcessIdsVersion = null,
    TrayUiStartupSnapshot? StartupSnapshot = null,
    UpdateStateSnapshot? UpdateState = null,
    int? UpdateApplyStatus = null);

internal sealed record TrayBridgeEvent(
    string Kind,
    string? SandboxId = null,
    int? WindowCount = null,
    string? ErrorMessage = null,
    int? DisconnectReason = null,
    int? ExtendedDisconnectReason = null,
    IReadOnlyList<string>? ActivationArguments = null,
    string? OpenSandboxId = null,
    Dictionary<string, int>? WorkerProcessIdsBySandbox = null,
    long? WorkerProcessIdsVersion = null,
    UpdateStateSnapshot? UpdateState = null);

internal sealed record TrayBridgeEnvelope(
    string Kind,
    TrayBridgeRequest? Request = null,
    TrayBridgeResponse? Response = null,
    TrayBridgeEvent? Event = null);

[JsonSourceGenerationOptions(
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(TrayBridgeEnvelope))]
[JsonSerializable(typeof(TrayBridgeRequest))]
[JsonSerializable(typeof(TrayBridgeResponse))]
[JsonSerializable(typeof(TrayBridgeEvent))]
[JsonSerializable(typeof(TrayUiWindowState))]
[JsonSerializable(typeof(TrayUiStartupSnapshot))]
[JsonSerializable(typeof(SandvisorStateDocument))]
[JsonSerializable(typeof(WarmStandbyStatus))]
[JsonSerializable(typeof(HostGpuDeviceInfo))]
[JsonSerializable(typeof(IReadOnlyList<RunningSandboxInfo>))]
[JsonSerializable(typeof(IReadOnlyList<HostGpuDeviceInfo>))]
[JsonSerializable(typeof(UpdateStateSnapshot))]
internal sealed partial class TrayBridgeJsonContext : JsonSerializerContext;

/// <summary>
/// Per-user SID-authenticated duplex Named Pipe server hosted inside the lightweight Win32 tray daemon
/// to coordinate RAIL session ownership, notifications, window state persistence, and activation
/// with the on-demand <c>--ui</c> Avalonia process.
/// </summary>
internal sealed class TrayHostBridgeServer : IDisposable
{
    public const string PipePrefix = "Sandvisor.TrayBridge.v1.";

    private static readonly HashSet<string> s_allowedBridgeClientExecutables = new(
        ["Sandvisor.App.exe"],
        StringComparer.OrdinalIgnoreCase);

    private readonly string _pipeName;
    private readonly SecurityIdentifier _currentUserSid;
    private readonly Func<TrayBridgeRequest, CancellationToken, Task<TrayBridgeResponse>> _requestHandler;
    private readonly Func<int?>? _expectedClientPidProvider;
    private readonly string? _hostImagePath;
    private readonly string? _hostSignerThumbprint;
    private readonly bool _hostSignatureVerificationFailed;
    private readonly CancellationTokenSource _shutdownCts = new();
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly Lock _clientLock = new();
    private readonly ConcurrentDictionary<long, Task> _inFlightHandlers = new();
    private readonly Channel<(NamedPipeServerStream Pipe, TrayBridgeRequest Request)> _orderedCommandChannel =
        Channel.CreateUnbounded<(NamedPipeServerStream, TrayBridgeRequest)>(
            new UnboundedChannelOptions { SingleReader = true, SingleWriter = false });
    private readonly Task _orderedCommandTask;
    private readonly Task _acceptLoopTask;

    private NamedPipeServerStream? _activeClientPipe;
    private long _nextHandlerId;
    private volatile bool _disposed;

    public event Action<bool>? UiConnectionChanged;

    public TrayHostBridgeServer(
        string pipeName,
        SecurityIdentifier currentUserSid,
        Func<TrayBridgeRequest, CancellationToken, Task<TrayBridgeResponse>> requestHandler,
        Func<int?>? expectedClientPidProvider = null,
        bool enforceAuthenticodeGate = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);
        ArgumentNullException.ThrowIfNull(currentUserSid);
        ArgumentNullException.ThrowIfNull(requestHandler);

        _pipeName = pipeName;
        _currentUserSid = currentUserSid;
        _requestHandler = requestHandler;
        _expectedClientPidProvider = expectedClientPidProvider;
        _hostImagePath = Environment.ProcessPath;
        if (enforceAuthenticodeGate
            && !string.IsNullOrWhiteSpace(_hostImagePath)
            && string.Equals(Path.GetFileName(_hostImagePath), "Sandvisor.App.exe", StringComparison.OrdinalIgnoreCase))
        {
            BinarySignatureState selfState = AuthenticodeVerifier.GetBinarySignatureState(
                _hostImagePath,
                out string? selfThumbprint);
            if (selfState == BinarySignatureState.VerifiedSigned)
            {
                _hostSignerThumbprint = selfThumbprint;
            }
            else if (selfState == BinarySignatureState.VerificationError)
            {
                _hostSignatureVerificationFailed = true;
            }
        }
        _orderedCommandTask = Task.Run(() => ProcessOrderedCommandsLoopAsync(_shutdownCts.Token));
        _acceptLoopTask = Task.Run(() => AcceptLoopAsync(_shutdownCts.Token));
    }

    public string PipeName => _pipeName;

    public bool IsUiConnected
    {
        get
        {
            lock (_clientLock)
            {
                return _activeClientPipe is { IsConnected: true };
            }
        }
    }

    public static string BuildRandomPipeName() => $"{PipePrefix}{Guid.NewGuid():N}";

    public async Task<bool> TryPushEventAsync(TrayBridgeEvent evt, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(evt);
        if (_disposed)
        {
            return false;
        }

        NamedPipeServerStream? pipe;
        lock (_clientLock)
        {
            pipe = _activeClientPipe;
        }

        if (pipe is not { IsConnected: true })
        {
            return false;
        }

        var envelope = new TrayBridgeEnvelope(TrayBridgeEnvelopeKinds.Event, Event: evt);
        bool lockAcquired = false;
        try
        {
            await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            lockAcquired = true;

            if (_disposed || !pipe.IsConnected)
            {
                return false;
            }

            await IpcFraming.SendAsync(
                pipe,
                envelope,
                TrayBridgeJsonContext.Default.TrayBridgeEnvelope,
                cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            return false;
        }
        finally
        {
            if (lockAcquired)
            {
                try
                {
                    _writeLock.Release();
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _orderedCommandChannel.Writer.TryComplete();
        _shutdownCts.Cancel();

        NamedPipeServerStream? active;
        lock (_clientLock)
        {
            active = _activeClientPipe;
            _activeClientPipe = null;
        }

        active?.Dispose();

        bool allTasksCompleted = true;
        try
        {
            if (!Task.WhenAll(_acceptLoopTask, _orderedCommandTask).Wait(TimeSpan.FromMilliseconds(1000)))
            {
                allTasksCompleted = false;
            }
        }
        catch (AggregateException)
        {
        }

        Task[] handlers = [.. _inFlightHandlers.Values];
        if (handlers.Length > 0)
        {
            try
            {
                if (!Task.WhenAll(handlers).Wait(TimeSpan.FromMilliseconds(1500)))
                {
                    allTasksCompleted = false;
                }
            }
            catch (AggregateException)
            {
            }
        }

        // Only dispose _writeLock/_shutdownCts once all tasks have exited to avoid ObjectDisposedException in finally blocks.
        if (allTasksCompleted)
        {
            _writeLock.Dispose();
            _shutdownCts.Dispose();
        }
    }

    private async Task AcceptLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            bool connected = false;
            try
            {
                pipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
                    _pipeName,
                    _currentUserSid,
                    maxNumberOfServerInstances: 1);
                await pipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);

                CallerIdentityInfo caller = PipeSecurityHelper.VerifyClientCaller(pipe, _currentUserSid);

                if (_expectedClientPidProvider is not null)
                {
                    int? expectedPid = _expectedClientPidProvider();
                    if (!expectedPid.HasValue || caller.ProcessId != expectedPid.Value)
                    {
                        AppDiagnostics.Warning(
                            "TrayBridge",
                            $"Rejected unexpected tray bridge client PID {caller.ProcessId} (expected PID {expectedPid?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "none"}).");
                        continue;
                    }
                }

                (bool gateAllowed, string gateReason) = AuthenticodeVerifier.EvaluateClientAccess(
                    caller.ProcessImagePath,
                    _hostImagePath,
                    _hostSignerThumbprint,
                    s_allowedBridgeClientExecutables,
                    selfSignatureVerificationFailed: _hostSignatureVerificationFailed);
                if (!gateAllowed)
                {
                    AppDiagnostics.Warning(
                        "TrayBridge",
                        $"Rejected tray bridge client PID {caller.ProcessId} (image='{caller.ProcessImagePath ?? "(unknown)"}', reason={gateReason}).");
                    continue;
                }

                connected = true;

                NamedPipeServerStream? previous;
                lock (_clientLock)
                {
                    previous = _activeClientPipe;
                    _activeClientPipe = pipe;
                }

                previous?.Dispose();
                UiConnectionChanged?.Invoke(true);

                await PumpClientRequestsAsync(pipe, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception or JsonException or InvalidDataException or ObjectDisposedException)
            {
                AppDiagnostics.Debug("TrayBridge", $"UI bridge client connection ended: {ex.GetType().Name}: {ex.Message}");
                if (!connected && !cancellationToken.IsCancellationRequested)
                {
                    try
                    {
                        await Task.Delay(250, cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                }
            }
            finally
            {
                bool wasActive = false;
                if (pipe is not null)
                {
                    lock (_clientLock)
                    {
                        if (ReferenceEquals(_activeClientPipe, pipe))
                        {
                            _activeClientPipe = null;
                            wasActive = true;
                        }
                    }

                    await pipe.DisposeAsync().ConfigureAwait(false);
                }

                if (wasActive && !_disposed)
                {
                    UiConnectionChanged?.Invoke(false);
                }
            }
        }
    }

    private async Task PumpClientRequestsAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested && pipe.IsConnected)
        {
            TrayBridgeEnvelope? envelope = await IpcFraming.ReceiveAsync(
                pipe,
                TrayBridgeJsonContext.Default.TrayBridgeEnvelope,
                cancellationToken).ConfigureAwait(false);

            if (envelope is null)
            {
                break;
            }

            if (!string.Equals(envelope.Kind, TrayBridgeEnvelopeKinds.Request, StringComparison.Ordinal)
                || envelope.Request is null)
            {
                continue;
            }

            TrayBridgeRequest request = envelope.Request;
            if (IsOrderedBridgeCommand(request.Command))
            {
                _ = _orderedCommandChannel.Writer.TryWrite((pipe, request));
                continue;
            }

            long handlerId = Interlocked.Increment(ref _nextHandlerId);
            Task handlerTask = Task.Run(async () =>
            {
                try
                {
                    await ExecuteAndRespondAsync(pipe, request, cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    _inFlightHandlers.TryRemove(handlerId, out _);
                }
            }, CancellationToken.None);

            if (!handlerTask.IsCompleted)
            {
                _inFlightHandlers[handlerId] = handlerTask;
                if (handlerTask.IsCompleted)
                {
                    _inFlightHandlers.TryRemove(handlerId, out _);
                }
            }
        }
    }

    private async Task ProcessOrderedCommandsLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            await foreach ((NamedPipeServerStream pipe, TrayBridgeRequest request) in _orderedCommandChannel.Reader
                .ReadAllAsync(cancellationToken)
                .ConfigureAwait(false))
            {
                await ExecuteAndRespondAsync(pipe, request, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
    }

    private async Task ExecuteAndRespondAsync(
        NamedPipeServerStream pipe,
        TrayBridgeRequest request,
        CancellationToken cancellationToken)
    {
        TrayBridgeResponse response;
        try
        {
            response = await _requestHandler(request, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("TrayBridge", $"Bridge command '{request.Command}' failed.", ex);
            response = new TrayBridgeResponse(request.RequestId, Success: false, ErrorMessage: ex.Message);
        }

        await SendResponseSafeAsync(pipe, response, cancellationToken).ConfigureAwait(false);
    }

    private static bool IsOrderedBridgeCommand(string command)
    {
        return string.Equals(command, TrayBridgeCommands.ShowNotification, StringComparison.Ordinal)
            || string.Equals(command, TrayBridgeCommands.ShowProgressNotification, StringComparison.Ordinal)
            || string.Equals(command, TrayBridgeCommands.UpdateProgressNotification, StringComparison.Ordinal)
            || string.Equals(command, TrayBridgeCommands.RemoveNotification, StringComparison.Ordinal)
            || string.Equals(command, TrayBridgeCommands.SyncPreferences, StringComparison.Ordinal)
            || string.Equals(command, TrayBridgeCommands.SaveUiWindowState, StringComparison.Ordinal)
            || string.Equals(command, TrayBridgeCommands.UpdateBorderColor, StringComparison.Ordinal)
            || string.Equals(command, TrayBridgeCommands.SetDebugLogging, StringComparison.Ordinal);
    }

    private async Task SendResponseSafeAsync(
        NamedPipeServerStream pipe,
        TrayBridgeResponse response,
        CancellationToken cancellationToken)
    {
        if (_disposed || !pipe.IsConnected)
        {
            return;
        }

        var envelope = new TrayBridgeEnvelope(TrayBridgeEnvelopeKinds.Response, Response: response);
        bool lockAcquired = false;
        try
        {
            await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            lockAcquired = true;

            if (!_disposed && pipe.IsConnected)
            {
                await IpcFraming.SendAsync(
                    pipe,
                    envelope,
                    TrayBridgeJsonContext.Default.TrayBridgeEnvelope,
                    cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
        }
        finally
        {
            if (lockAcquired)
            {
                try
                {
                    _writeLock.Release();
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }
    }
}

/// <summary>
/// Persistent duplex Named Pipe client used inside the on-demand <c>--ui</c> process to
/// delegate RAIL workers, native tray notifications, window state persistence, and activation
/// signals to the resident <see cref="TrayDaemonHost"/>.
/// </summary>
internal sealed class TrayHostBridgeClient : IDisposable
{
    private const int ConnectTimeoutMs = 2500;

    private readonly string _pipeName;
    private readonly NamedPipeClientStream _pipe;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly ConcurrentDictionary<string, TaskCompletionSource<TrayBridgeResponse>> _pending = new(StringComparer.Ordinal);
    private readonly CancellationTokenSource _cts = new();
    private Task? _readLoopTask;
    private int _readLoopExited;
    private volatile bool _disposed;

    private static readonly Dictionary<string, int> s_emptyWorkerPids = new(StringComparer.OrdinalIgnoreCase);

    public event Action<string, int>? WindowCountChanged;

    public event Action<IReadOnlyDictionary<string, int>, long?>? WorkerProcessIdsChanged;

    public event Action<string, string>? SessionError;

    public event Action<string, int, int>? SessionDisconnected;

    public event Action<IReadOnlyList<string>, string?>? ActivateWindowRequested;

    public event Action? ShutdownRequested;

    public event Action<UpdateStateSnapshot>? UpdateStateChanged;

    public TrayHostBridgeClient(string pipeName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);
        _pipeName = pipeName;
        _pipe = new NamedPipeClientStream(
            ".",
            _pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);
    }

    public bool IsConnected => !_disposed && Volatile.Read(ref _readLoopExited) == 0 && _pipe.IsConnected;

    public bool TryAllowSetForegroundWindowForServer()
    {
        if (!IsConnected)
        {
            return false;
        }

        try
        {
            return ForegroundWindowHelper.TryAllowSetForegroundWindowForPipeServer(_pipe.SafePipeHandle);
        }
        catch (Exception ex) when (ex is ObjectDisposedException or InvalidOperationException)
        {
            return false;
        }
    }

    public bool TryConnect(bool startReceiving = true)
    {
        try
        {
            _pipe.Connect(ConnectTimeoutMs);
            if (startReceiving)
            {
                StartReceiving();
            }

            return true;
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException)
        {
            AppDiagnostics.Warning("TrayBridge", $"Unable to connect to tray bridge pipe '{_pipeName}': {ex.Message}");
            return false;
        }
    }

    public void StartReceiving()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_readLoopTask is not null)
        {
            return;
        }

        _readLoopTask = Task.Run(() => ReadLoopAsync(_cts.Token));
    }

    public async Task<TrayBridgeResponse> SendRequestAsync(
        TrayBridgeRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (!IsConnected)
        {
            return new TrayBridgeResponse(request.RequestId, Success: false, ErrorMessage: "Tray host bridge is not connected.");
        }

        var tcs = new TaskCompletionSource<TrayBridgeResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[request.RequestId] = tcs;

        if (!IsConnected)
        {
            _pending.TryRemove(request.RequestId, out _);
            return new TrayBridgeResponse(request.RequestId, Success: false, ErrorMessage: "Tray host bridge is not connected.");
        }

        using CancellationTokenRegistration reg = cancellationToken.Register(
            static state => ((TaskCompletionSource<TrayBridgeResponse>)state!).TrySetCanceled(),
            tcs);

        bool lockAcquired = false;
        try
        {
            var envelope = new TrayBridgeEnvelope(TrayBridgeEnvelopeKinds.Request, Request: request);
            await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            lockAcquired = true;
            try
            {
                await IpcFraming.SendAsync(
                    _pipe,
                    envelope,
                    TrayBridgeJsonContext.Default.TrayBridgeEnvelope,
                    cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                lockAcquired = false;
                try
                {
                    _writeLock.Release();
                }
                catch (ObjectDisposedException)
                {
                }
            }

            return await tcs.Task.ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            return new TrayBridgeResponse(request.RequestId, Success: false, ErrorMessage: ex.Message);
        }
        finally
        {
            if (lockAcquired)
            {
                try
                {
                    _writeLock.Release();
                }
                catch (ObjectDisposedException)
                {
                }
            }

            _pending.TryRemove(request.RequestId, out _);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _cts.Cancel();

        foreach (KeyValuePair<string, TaskCompletionSource<TrayBridgeResponse>> pair in _pending)
        {
            pair.Value.TrySetCanceled();
        }

        _pending.Clear();
        _pipe.Dispose();

        if (_readLoopTask is not null)
        {
            try
            {
                _readLoopTask.Wait(TimeSpan.FromMilliseconds(400));
            }
            catch (AggregateException)
            {
            }
        }

        _writeLock.Dispose();
        _cts.Dispose();
    }

    private async Task ReadLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested && _pipe.IsConnected)
            {
                TrayBridgeEnvelope? envelope = await IpcFraming.ReceiveAsync(
                    _pipe,
                    TrayBridgeJsonContext.Default.TrayBridgeEnvelope,
                    cancellationToken).ConfigureAwait(false);

                if (envelope is null)
                {
                    break;
                }

                if (string.Equals(envelope.Kind, TrayBridgeEnvelopeKinds.Response, StringComparison.Ordinal)
                    && envelope.Response is { } response)
                {
                    if (_pending.TryRemove(response.RequestId, out TaskCompletionSource<TrayBridgeResponse>? tcs))
                    {
                        tcs.TrySetResult(response);
                    }
                }
                else if (string.Equals(envelope.Kind, TrayBridgeEnvelopeKinds.Event, StringComparison.Ordinal)
                    && envelope.Event is { } evt)
                {
                    try
                    {
                        DispatchEvent(evt);
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        AppDiagnostics.Warning("TrayBridge", $"Tray bridge event handler for '{evt.Kind}' failed.", ex);
                    }
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or JsonException or InvalidDataException)
        {
            AppDiagnostics.Debug("TrayBridge", $"Tray bridge client loop ended: {ex.GetType().Name}: {ex.Message}");
        }
        finally
        {
            Interlocked.Exchange(ref _readLoopExited, 1);
            try
            {
                _pipe.Dispose();
            }
            catch (ObjectDisposedException)
            {
            }

            foreach (KeyValuePair<string, TaskCompletionSource<TrayBridgeResponse>> pair in _pending)
            {
                pair.Value.TrySetResult(new TrayBridgeResponse(pair.Key, Success: false, ErrorMessage: "Tray host bridge disconnected."));
            }

            _pending.Clear();
        }
    }

    private void DispatchEvent(TrayBridgeEvent evt)
    {
        switch (evt.Kind)
        {
            case TrayBridgeEvents.WindowCountChanged when !string.IsNullOrWhiteSpace(evt.SandboxId):
                WindowCountChanged?.Invoke(evt.SandboxId, evt.WindowCount ?? 0);
                break;

            case TrayBridgeEvents.WorkerProcessIdsChanged:
                WorkerProcessIdsChanged?.Invoke(
                    evt.WorkerProcessIdsBySandbox ?? s_emptyWorkerPids,
                    evt.WorkerProcessIdsVersion);
                break;

            case TrayBridgeEvents.SessionError when !string.IsNullOrWhiteSpace(evt.SandboxId):
                SessionError?.Invoke(evt.SandboxId, evt.ErrorMessage ?? string.Empty);
                break;

            case TrayBridgeEvents.SessionDisconnected when !string.IsNullOrWhiteSpace(evt.SandboxId):
                SessionDisconnected?.Invoke(evt.SandboxId, evt.DisconnectReason ?? 0, evt.ExtendedDisconnectReason ?? 0);
                break;

            case TrayBridgeEvents.ActivateWindow:
                ActivateWindowRequested?.Invoke(evt.ActivationArguments ?? [], evt.OpenSandboxId);
                break;

            case TrayBridgeEvents.ShutdownUi:
                ShutdownRequested?.Invoke();
                break;

            case TrayBridgeEvents.UpdateStateChanged when evt.UpdateState is not null:
                UpdateStateChanged?.Invoke(evt.UpdateState);
                break;
        }
    }
}

/// <summary>
/// <see cref="IRailSessionController"/> proxy used inside the on-demand <c>--ui</c> process.
/// Delegates all RAIL worker lifecycle calls to the resident <see cref="TrayDaemonHost"/> so
/// running sandbox windows remain alive after the UI process exits.
/// </summary>
internal sealed class TrayBridgeRailController : IRailSessionController
{
    private readonly TrayHostBridgeClient _bridge;
    private readonly ConcurrentDictionary<string, int> _trackedWindowCounts = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _liveUpdatedSandboxIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _workerPidsLock = new();
    private Dictionary<string, int> _workerProcessIdsBySandbox = new(StringComparer.OrdinalIgnoreCase);
    private long _lastWorkerPidsVersion;
    private bool _disposed;

    public event Action<string, int>? WindowCountChanged;

    public event Action<string, string>? SessionError;

    public event Action<string, int, int>? SessionDisconnected;

    public TrayBridgeRailController(TrayHostBridgeClient bridge)
    {
        ArgumentNullException.ThrowIfNull(bridge);
        _bridge = bridge;
        _bridge.WindowCountChanged += OnBridgeWindowCountChanged;
        _bridge.WorkerProcessIdsChanged += OnBridgeWorkerProcessIdsChanged;
        _bridge.SessionError += OnBridgeSessionError;
        _bridge.SessionDisconnected += OnBridgeSessionDisconnected;
    }

    public bool IsWorkerProcessForSandbox(string sandboxId, int processId)
    {
        if (_disposed || processId <= 0 || string.IsNullOrWhiteSpace(sandboxId))
        {
            return false;
        }

        lock (_workerPidsLock)
        {
            return _workerProcessIdsBySandbox.TryGetValue(sandboxId, out int workerPid)
                && workerPid == processId;
        }
    }

    public void ApplyInitialSnapshot(
        Dictionary<string, int>? trackedWindowCounts,
        Dictionary<string, int>? workerProcessIdsBySandbox,
        long? workerProcessIdsVersion)
    {
        if (_disposed)
        {
            return;
        }

        if (trackedWindowCounts is not null)
        {
            // Merge snapshot entries without overwriting any newer live WindowCountChanged / SessionDisconnected events.
            foreach (KeyValuePair<string, int> pair in trackedWindowCounts)
            {
                if (!_liveUpdatedSandboxIds.ContainsKey(pair.Key))
                {
                    _trackedWindowCounts.TryAdd(pair.Key, pair.Value);
                }
            }
        }

        if (workerProcessIdsBySandbox is not null)
        {
            ReplaceWorkerProcessIds(workerProcessIdsBySandbox, workerProcessIdsVersion);
        }
    }

    public async Task SyncInitialWindowCountsAsync(CancellationToken cancellationToken = default)
    {
        if (_disposed || !_bridge.IsConnected)
        {
            return;
        }

        TrayBridgeResponse resp = await _bridge.SendRequestAsync(
            new TrayBridgeRequest(Guid.NewGuid().ToString("N"), TrayBridgeCommands.GetTrackedWindowCounts),
            cancellationToken).ConfigureAwait(false);

        if (resp.Success)
        {
            ApplyInitialSnapshot(
                resp.TrackedWindowCounts,
                resp.WorkerProcessIdsBySandbox,
                resp.WorkerProcessIdsVersion);
        }
    }

    public Task ConnectAndLaunchAsync(
        RunningSandboxInfo sandbox,
        DeviceRedirectionSettings redirection,
        string? guestExecutablePath,
        string? guestFilePath,
        string? guestWorkingDirectory,
        string? arguments,
        CancellationToken cancellationToken = default)
    {
        return ConnectAndLaunchAsync(
            sandbox,
            redirection,
            guestExecutablePath,
            guestFilePath,
            guestWorkingDirectory,
            arguments,
            gracePeriodSeconds: 30,
            cancellationToken);
    }

    public async Task ConnectAndLaunchAsync(
        RunningSandboxInfo sandbox,
        DeviceRedirectionSettings redirection,
        string? guestExecutablePath,
        string? guestFilePath,
        string? guestWorkingDirectory,
        string? arguments,
        int gracePeriodSeconds,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        TrayBridgeResponse response = await _bridge.SendRequestAsync(
            new TrayBridgeRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: TrayBridgeCommands.ConnectAndLaunch,
                Sandbox: sandbox,
                Redirection: redirection,
                GuestExecutablePath: guestExecutablePath,
                GuestFilePath: guestFilePath,
                GuestWorkingDirectory: guestWorkingDirectory,
                Arguments: arguments,
                GracePeriodSeconds: gracePeriodSeconds),
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw new InvalidOperationException(
                response.ErrorMessage ?? "Failed to connect RAIL display session via tray host.");
        }

        if (response.WorkerProcessIdsBySandbox is not null)
        {
            ReplaceWorkerProcessIds(response.WorkerProcessIdsBySandbox, response.WorkerProcessIdsVersion);
        }
    }

    public async Task DisconnectSandboxAsync(string sandboxId)
    {
        if (_disposed || string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        _trackedWindowCounts.TryRemove(sandboxId, out _);
        RemoveWorkerProcessId(sandboxId);
        TrayBridgeResponse response = await _bridge.SendRequestAsync(
            new TrayBridgeRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: TrayBridgeCommands.DisconnectSandbox,
                SandboxId: sandboxId)).ConfigureAwait(false);
        if (response.Success && response.WorkerProcessIdsBySandbox is not null)
        {
            ReplaceWorkerProcessIds(response.WorkerProcessIdsBySandbox, response.WorkerProcessIdsVersion);
        }
    }

    public void UpdateBorderColor(string sandboxId, string accentColorHex, string? sandboxLabel = null)
    {
        if (_disposed || string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        _ = _bridge.SendRequestAsync(new TrayBridgeRequest(
            RequestId: Guid.NewGuid().ToString("N"),
            Command: TrayBridgeCommands.UpdateBorderColor,
            SandboxId: sandboxId,
            AccentColorHex: accentColorHex,
            SandboxLabel: sandboxLabel));
    }

    public async Task<bool> FocusSandboxWindowsAsync(string sandboxId, CancellationToken cancellationToken = default)
    {
        if (_disposed || string.IsNullOrWhiteSpace(sandboxId))
        {
            return false;
        }

        _ = _bridge.TryAllowSetForegroundWindowForServer();
        TrayBridgeResponse response = await _bridge.SendRequestAsync(
            new TrayBridgeRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: TrayBridgeCommands.FocusSandboxWindows,
                SandboxId: sandboxId),
            cancellationToken).ConfigureAwait(false);
        return response.Success;
    }

    public int GetTrackedWindowCount(string sandboxId)
    {
        if (_disposed || string.IsNullOrWhiteSpace(sandboxId))
        {
            return 0;
        }

        return _trackedWindowCounts.TryGetValue(sandboxId, out int count) ? count : 0;
    }

    public void SetDebugLoggingEnabled(bool enabled)
    {
        if (_disposed)
        {
            return;
        }

        _ = _bridge.SendRequestAsync(new TrayBridgeRequest(
            RequestId: Guid.NewGuid().ToString("N"),
            Command: TrayBridgeCommands.SetDebugLogging,
            DebugLoggingEnabled: enabled));
    }

    public Task ReconcileRunningSandboxesAsync(IReadOnlySet<string> activeSandboxIds)
    {
        return ReconcileRunningSandboxesAsync(activeSandboxIds, includeMaintenance: true);
    }

    public async Task ReconcileRunningSandboxesAsync(IReadOnlySet<string> activeSandboxIds, bool includeMaintenance)
    {
        if (_disposed)
        {
            return;
        }

        foreach (string key in _trackedWindowCounts.Keys)
        {
            if (!includeMaintenance && key.StartsWith("maint-", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!activeSandboxIds.Contains(key))
            {
                _trackedWindowCounts.TryRemove(key, out _);
            }
        }

        TrayBridgeResponse response = await _bridge.SendRequestAsync(new TrayBridgeRequest(
            RequestId: Guid.NewGuid().ToString("N"),
            Command: TrayBridgeCommands.ReconcileRunningSandboxes,
            ActiveSandboxIds: [.. activeSandboxIds],
            IncludeMaintenanceInReconcile: includeMaintenance)).ConfigureAwait(false);
        if (response.Success && response.WorkerProcessIdsBySandbox is not null)
        {
            ReplaceWorkerProcessIds(response.WorkerProcessIdsBySandbox, response.WorkerProcessIdsVersion);
        }
    }

    public async Task ReconcileRunningSandboxesAsync(
        IReadOnlyList<RunningSandboxInfo> runningSandboxes,
        bool includeMaintenance,
        bool hasRestartingTemplateMaintenance = false,
        bool hasActiveTemplateMaintenance = false)
    {
        if (_disposed)
        {
            return;
        }

        var activeIds = new HashSet<string>(runningSandboxes.Count, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            if (runningSandboxes[i].State != SandboxInstanceState.Restarting)
            {
                activeIds.Add(runningSandboxes[i].SandboxId);
            }
        }

        foreach (string key in _trackedWindowCounts.Keys)
        {
            if (!includeMaintenance && key.StartsWith("maint-", StringComparison.OrdinalIgnoreCase))
            {
                if (hasRestartingTemplateMaintenance)
                {
                    _trackedWindowCounts.TryRemove(key, out _);
                }

                continue;
            }

            if (!activeIds.Contains(key))
            {
                _trackedWindowCounts.TryRemove(key, out _);
            }
        }

        TrayBridgeResponse response = await _bridge.SendRequestAsync(new TrayBridgeRequest(
            RequestId: Guid.NewGuid().ToString("N"),
            Command: TrayBridgeCommands.ReconcileRunningSandboxes,
            ActiveSandboxIds: [.. activeIds],
            IncludeMaintenanceInReconcile: includeMaintenance,
            RunningSandboxes: runningSandboxes,
            HasRestartingTemplateMaintenance: hasRestartingTemplateMaintenance,
            HasActiveTemplateMaintenance: hasActiveTemplateMaintenance)).ConfigureAwait(false);
        if (response.Success && response.WorkerProcessIdsBySandbox is not null)
        {
            ReplaceWorkerProcessIds(response.WorkerProcessIdsBySandbox, response.WorkerProcessIdsVersion);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _bridge.WindowCountChanged -= OnBridgeWindowCountChanged;
        _bridge.WorkerProcessIdsChanged -= OnBridgeWorkerProcessIdsChanged;
        _bridge.SessionError -= OnBridgeSessionError;
        _bridge.SessionDisconnected -= OnBridgeSessionDisconnected;
        _trackedWindowCounts.Clear();
        _liveUpdatedSandboxIds.Clear();
        lock (_workerPidsLock)
        {
            _workerProcessIdsBySandbox.Clear();
            _lastWorkerPidsVersion = 0;
        }
    }

    private void ReplaceWorkerProcessIds(IReadOnlyDictionary<string, int> pidsBySandbox, long? version)
    {
        lock (_workerPidsLock)
        {
            if (version is long snapshotVersion)
            {
                if (snapshotVersion < _lastWorkerPidsVersion)
                {
                    return;
                }

                _lastWorkerPidsVersion = snapshotVersion;
            }

            var updatedMap = new Dictionary<string, int>(pidsBySandbox.Count, StringComparer.OrdinalIgnoreCase);
            foreach (KeyValuePair<string, int> entry in pidsBySandbox)
            {
                if (!string.IsNullOrWhiteSpace(entry.Key) && entry.Value > 0)
                {
                    updatedMap[entry.Key] = entry.Value;
                }
            }

            _workerProcessIdsBySandbox = updatedMap;
        }
    }

    private void RemoveWorkerProcessId(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        lock (_workerPidsLock)
        {
            _workerProcessIdsBySandbox.Remove(sandboxId);
        }
    }

    private void OnBridgeWorkerProcessIdsChanged(IReadOnlyDictionary<string, int> pidsBySandbox, long? version)
    {
        ReplaceWorkerProcessIds(pidsBySandbox, version);
    }

    private void OnBridgeWindowCountChanged(string sandboxId, int count)
    {
        _liveUpdatedSandboxIds[sandboxId] = 1;
        _trackedWindowCounts[sandboxId] = count;
        WindowCountChanged?.Invoke(sandboxId, count);
    }

    private void OnBridgeSessionError(string sandboxId, string message)
    {
        SessionError?.Invoke(sandboxId, message);
    }

    private void OnBridgeSessionDisconnected(string sandboxId, int reason, int extendedReason)
    {
        _liveUpdatedSandboxIds[sandboxId] = 1;
        _trackedWindowCounts.TryRemove(sandboxId, out _);
        RemoveWorkerProcessId(sandboxId);
        SessionDisconnected?.Invoke(sandboxId, reason, extendedReason);
    }
}
