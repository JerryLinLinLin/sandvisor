using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Service.Orchestration;

namespace Sandvisor.Service.Ipc;

public sealed partial class NamedPipeIpcServer : IAsyncDisposable
{
    private const int MaxNonAdminConnectionsPerSid = 16;
    private const int MaxGlobalNonAdminConnections = 64;
    private const int MaxConcurrentBusyResponders = 4;
    private const int MaxIngressLogTokenChars = 64;
    private const int RejectedClientMaxFrameBytes = 4096;
    private const int BusyClientMaxFrameBytes = 256 * 1024;
    private const int PreBindRetryAttempts = 10;
    private const int PreBindRetryDelayMs = 150;


    // Each for reading the request of a refused client and for answering it. Such a client holds a connection meanwhile.
    private static readonly TimeSpan s_rejectedClientStepTimeout = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan s_busyClientResponseTimeout = TimeSpan.FromMilliseconds(250);
    private static readonly TimeSpan s_initialFrameFirstByteTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan s_pooledIdleFirstByteTimeout = TimeSpan.FromSeconds(90);
    private static readonly TimeSpan s_frameBodyTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan s_responseWriteTimeout = TimeSpan.FromSeconds(30);
    private static readonly HashSet<string> s_allowedClientExecutables = new(
        ["Sandvisor.App.exe", "sandvisor.exe", "Sandvisor-Setup.exe"],
        StringComparer.OrdinalIgnoreCase);

    private readonly Func<IpcRequest, CallerIdentityInfo, CancellationToken, Task<IpcResponse>> _requestHandler;
    private readonly Func<IpcRequest, Stream, CallerIdentityInfo, CancellationToken, Task>? _streamingRequestHandler;
    private readonly SecurityIdentifier? _allowedUserSid;
    private readonly ILogger<NamedPipeIpcServer> _logger;
    private readonly string? _serviceImagePath;
    private readonly string? _serviceSignerThumbprint;
    private readonly bool _selfSignatureVerificationFailed;
    private readonly Func<string, string?>? _signerResolver;
    private readonly IReadOnlySet<string> _allowedClientExecutables;
    private readonly CancellationTokenSource _shutdownCts = new();
    private readonly ConcurrentDictionary<long, Task> _activeClients = new();
    private readonly Lock _nonAdminQuotaLock = new();
    private readonly Dictionary<string, int> _nonAdminConnectionsBySid = new(StringComparer.OrdinalIgnoreCase);

    private NamedPipeServerStream? _preBoundInitialPipe;
    private Task? _acceptLoopTask;
    private int _globalNonAdminConnectionCount;
    private int _activeBusyResponders;
    private long _nextClientId;
    private int _started;
    private int _stopped;
    private int _disposed;

    public NamedPipeIpcServer(
        SandboxOrchestrator orchestrator,
        string pipeName = SandvisorConstants.PipeName,
        SecurityIdentifier? allowedUserSid = null,
        ILogger<NamedPipeIpcServer>? logger = null)
        : this(
            orchestrator is null
                ? throw new ArgumentNullException(nameof(orchestrator))
                : orchestrator.HandleRequestAsync,
            pipeName,
            allowedUserSid,
            logger,
            serviceImagePath: null,
            serviceSignerThumbprint: null,
            useExplicitSignerThumbprint: false,
            signerResolver: null,
            allowedClientExecutables: null,
            streamingRequestHandler: orchestrator.HandleStreamingRequestAsync)
    {
    }

    public NamedPipeIpcServer(
        Func<IpcRequest, CallerIdentityInfo, CancellationToken, Task<IpcResponse>> requestHandler,
        string pipeName = SandvisorConstants.PipeName,
        SecurityIdentifier? allowedUserSid = null,
        ILogger<NamedPipeIpcServer>? logger = null,
        Func<IpcRequest, Stream, CallerIdentityInfo, CancellationToken, Task>? streamingRequestHandler = null)
        : this(
            requestHandler,
            pipeName,
            allowedUserSid,
            logger,
            serviceImagePath: null,
            serviceSignerThumbprint: null,
            useExplicitSignerThumbprint: false,
            signerResolver: null,
            allowedClientExecutables: null,
            streamingRequestHandler: streamingRequestHandler)
    {
    }

    internal NamedPipeIpcServer(
        Func<IpcRequest, CallerIdentityInfo, CancellationToken, Task<IpcResponse>> requestHandler,
        string pipeName,
        SecurityIdentifier? allowedUserSid,
        ILogger<NamedPipeIpcServer>? logger,
        string? serviceImagePath,
        string? serviceSignerThumbprint,
        bool useExplicitSignerThumbprint = true,
        Func<string, string?>? signerResolver = null,
        IReadOnlySet<string>? allowedClientExecutables = null,
        Func<IpcRequest, Stream, CallerIdentityInfo, CancellationToken, Task>? streamingRequestHandler = null)
    {
        ArgumentNullException.ThrowIfNull(requestHandler);
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);

        _requestHandler = requestHandler;
        _streamingRequestHandler = streamingRequestHandler;
        PipeName = pipeName.Trim();
        _allowedUserSid = allowedUserSid;
        _logger = logger ?? NullLogger<NamedPipeIpcServer>.Instance;
        _serviceImagePath = string.IsNullOrWhiteSpace(serviceImagePath)
            ? Environment.ProcessPath
            : serviceImagePath;
        _signerResolver = signerResolver;
        _allowedClientExecutables = allowedClientExecutables ?? s_allowedClientExecutables;

        if (useExplicitSignerThumbprint)
        {
            _serviceSignerThumbprint = serviceSignerThumbprint;
        }
        else
        {
            (_serviceSignerThumbprint, _selfSignatureVerificationFailed) =
                ServiceSelfIdentity.ResolveServiceSigner(_serviceImagePath, signerResolver);
        }
    }

    public string PipeName { get; }

    public bool IsRunning =>
        Volatile.Read(ref _started) != 0
        && Volatile.Read(ref _stopped) == 0
        && Volatile.Read(ref _disposed) == 0;

    public int ActiveClientCount => _activeClients.Count;

    internal static IReadOnlySet<string> DefaultAllowedClientExecutables => s_allowedClientExecutables;

    /// <summary>
    /// Synchronously claims the named pipe namespace with <c>FILE_FLAG_FIRST_PIPE_INSTANCE</c>
    /// before long-running orchestrator initialization begins, eliminating the startup pipe-squatting window.
    /// </summary>
    public void PreBindInitialPipe()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (Volatile.Read(ref _started) != 0
            || Volatile.Read(ref _stopped) != 0
            || Volatile.Read(ref _preBoundInitialPipe) is not null)
        {
            return;
        }

        NamedPipeServerStream candidate = CreateInitialServerPipeWithRetry();
        if (Interlocked.CompareExchange(ref _preBoundInitialPipe, candidate, null) is not null)
        {
            candidate.Dispose();
            return;
        }

        if (Volatile.Read(ref _stopped) != 0 || Volatile.Read(ref _disposed) != 0)
        {
            Interlocked.Exchange(ref _preBoundInitialPipe, null)?.Dispose();
        }
    }

    public void Start()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (Interlocked.CompareExchange(ref _started, 1, 0) != 0)
        {
            throw new InvalidOperationException("NamedPipeIpcServer has already been started.");
        }

        // Reuse the pre-bound first pipe instance if claimed earlier during startup, otherwise
        // claim the first instance synchronously with retry so clients can connect immediately.
        NamedPipeServerStream initialPipe = Interlocked.Exchange(ref _preBoundInitialPipe, null)
            ?? CreateInitialServerPipeWithRetry();

        try
        {
            LogServerStarted(_logger, PipeName);
            _acceptLoopTask = Task.Run(
                () => AcceptLoopAsync(initialPipe, _shutdownCts.Token),
                CancellationToken.None);
        }
        catch
        {
            initialPipe.Dispose();
            Volatile.Write(ref _started, 0);
            throw;
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.Exchange(ref _stopped, 1) != 0)
        {
            return;
        }

        LogServerStopping(_logger, PipeName);
        NamedPipeServerStream? unconsumedPipe = Interlocked.Exchange(ref _preBoundInitialPipe, null);
        if (unconsumedPipe is not null)
        {
            await unconsumedPipe.DisposeAsync().ConfigureAwait(false);
        }

        await _shutdownCts.CancelAsync().ConfigureAwait(false);

        if (_acceptLoopTask is not null)
        {
            try
            {
                await _acceptLoopTask.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected during shutdown or caller timeout.
            }
        }

        Task[] clientTasks = [.. _activeClients.Values];
        if (clientTasks.Length > 0)
        {
            try
            {
                await Task.WhenAll(clientTasks).WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Caller stop timeout elapsed while waiting for in-flight clients.
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await StopAsync(CancellationToken.None).ConfigureAwait(false);
        _shutdownCts.Dispose();
    }

    private NamedPipeServerStream CreateInitialServerPipeWithRetry()
    {
        for (int attempt = 0; attempt < PreBindRetryAttempts; attempt++)
        {
            try
            {
                return PipeSecurityHelper.CreateAuthenticatedServerPipe(
                    PipeName,
                    _allowedUserSid,
                    firstPipeInstance: true);
            }
            catch (UnauthorizedAccessException) when (attempt + 1 < PreBindRetryAttempts)
            {
                // During rapid SCM service restarts, NPFS rundown of the exiting instance can briefly
                // return ERROR_ACCESS_DENIED for FILE_FLAG_FIRST_PIPE_INSTANCE.
                Thread.Sleep(PreBindRetryDelayMs);
            }
        }

        return PipeSecurityHelper.CreateAuthenticatedServerPipe(
            PipeName,
            _allowedUserSid,
            firstPipeInstance: true);
    }

    private async Task AcceptLoopAsync(
        NamedPipeServerStream? initialPipe,
        CancellationToken cancellationToken)
    {
        NamedPipeServerStream? pendingPipe = initialPipe;

        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                NamedPipeServerStream serverPipe;
                if (pendingPipe is not null)
                {
                    serverPipe = pendingPipe;
                    pendingPipe = null;
                }
                else
                {
                    try
                    {
                        serverPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(PipeName, _allowedUserSid);
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        LogAcceptIoError(_logger, PipeName, ex);
                        try
                        {
                            await Task.Delay(PreBindRetryDelayMs, cancellationToken).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException)
                        {
                            break;
                        }

                        continue;
                    }
                }

                bool handoffSucceeded = false;
                try
                {
                    await serverPipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);

                    // Pre-create the next server pipe instance BEFORE handing off the connected pipe
                    // so NPFS never briefly drops to zero live instances (preventing pipe-squatting).
                    if (!cancellationToken.IsCancellationRequested)
                    {
                        try
                        {
                            pendingPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(PipeName, _allowedUserSid);
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                        {
                            LogAcceptIoError(_logger, PipeName, ex);
                        }
                    }

                    long clientId = Interlocked.Increment(ref _nextClientId);
                    Task clientTask = Task.Run(
                        () => HandleClientConnectionAsync(clientId, serverPipe, cancellationToken),
                        CancellationToken.None);

                    handoffSucceeded = true;

                    if (!clientTask.IsCompleted)
                    {
                        _activeClients[clientId] = clientTask;
                        if (clientTask.IsCompleted)
                        {
                            _activeClients.TryRemove(clientId, out _);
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
                catch (IOException ex)
                {
                    // Ensure a replacement server pipe instance exists BEFORE finally disposes serverPipe
                    // so an aborted handshake cannot create a zero-instance pipe-squatting window.
                    if (!cancellationToken.IsCancellationRequested && pendingPipe is null)
                    {
                        try
                        {
                            pendingPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(PipeName, _allowedUserSid);
                        }
                        catch (Exception replacementEx) when (replacementEx is IOException or UnauthorizedAccessException)
                        {
                            LogAcceptIoError(_logger, PipeName, replacementEx);
                        }
                    }

                    LogAcceptIoError(_logger, PipeName, ex);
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

    private async Task HandleClientConnectionAsync(
        long clientId,
        NamedPipeServerStream pipe,
        CancellationToken cancellationToken)
    {
        string? countedNonAdminSid = null;
        try
        {
            await using (pipe.ConfigureAwait(false))
            {
                CallerIdentityInfo caller;
                try
                {
                    caller = PipeSecurityHelper.VerifyClientCaller(pipe, _allowedUserSid);
                }
                catch (UnauthorizedAccessException ex)
                {
                    LogClientRejected(_logger, ex);
                    return;
                }
                catch (Win32Exception ex)
                {
                    LogClientIdentityError(_logger, ex);
                    return;
                }

                // Authenticate caller image/signature BEFORE enforcing per-SID connection quotas so untrusted
                // local executables can never probe saturation state or occupy Busy responder slots.
                (bool gateAllowed, string gateReason) = AuthenticodeVerifier.EvaluateClientAccess(
                    caller.ProcessImagePath,
                    _serviceImagePath,
                    _serviceSignerThumbprint,
                    _allowedClientExecutables,
                    _signerResolver,
                    _selfSignatureVerificationFailed);

                if (!gateAllowed)
                {
                    LogClientGateRejected(
                        _logger,
                        caller.ProcessId,
                        caller.Sid,
                        caller.ProcessImagePath ?? "(unknown)",
                        gateReason);
                    await TrySendUnauthorizedClientResponseAsync(pipe, cancellationToken).ConfigureAwait(false);
                    return;
                }

                if (!caller.IsElevatedAdmin)
                {
                    if (!TryAcquireNonAdminConnectionSlot(caller.Sid))
                    {
                        LogClientConnectionQuotaExceeded(_logger, caller.ProcessId, caller.Sid);
                        await TrySendBusyResponseAsync(pipe, cancellationToken).ConfigureAwait(false);
                        return;
                    }

                    countedNonAdminSid = caller.Sid;
                }

                LogClientConnected(_logger, clientId, caller.ProcessId, caller.Sid);

                bool receivedAnyFrame = false;
                while (!cancellationToken.IsCancellationRequested && pipe.IsConnected)
                {
                    IpcRequest? request;
                    try
                    {
                        TimeSpan firstByteTimeout = receivedAnyFrame
                            ? s_pooledIdleFirstByteTimeout
                            : s_initialFrameFirstByteTimeout;
                        request = await IpcFraming.ReceiveWithSplitTimeoutsAsync(
                            pipe,
                            SandvisorIpcJsonContext.Default.IpcRequest,
                            firstByteTimeout,
                            s_frameBodyTimeout,
                            IpcFraming.MaxFrameSizeBytes,
                            cancellationToken).ConfigureAwait(false);
                    }
                    catch (TimeoutException)
                    {
                        break;
                    }
                    catch (EndOfStreamException)
                    {
                        break;
                    }
                    catch (IOException)
                    {
                        break;
                    }
                    catch (InvalidDataException ex)
                    {
                        LogMalformedFrame(_logger, caller.ProcessId, ex);
                        break;
                    }
                    catch (JsonException ex)
                    {
                        LogMalformedFrame(_logger, caller.ProcessId, ex);
                        break;
                    }

                    if (request is null)
                    {
                        break;
                    }

                    receivedAnyFrame = true;
                    long dispatchStart = Stopwatch.GetTimestamp();
                    string commandName = TruncateIngressToken(request.Command, "(empty)");
                    string safeRequestId = TruncateIngressToken(request.RequestId, "(none)");

                    if (_streamingRequestHandler is not null
                        && string.Equals(commandName, IpcCommandNames.ExecCommand, StringComparison.OrdinalIgnoreCase))
                    {
                        try
                        {
                            await _streamingRequestHandler(request, pipe, caller, cancellationToken).ConfigureAwait(false);
                            double streamElapsedMs = Stopwatch.GetElapsedTime(dispatchStart).TotalMilliseconds;
                            LogCommandCompleted(_logger, commandName, safeRequestId, caller.ProcessId, streamElapsedMs);
                        }
                        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                        {
                        }
                        catch (Exception ex) when (ex is not OutOfMemoryException)
                        {
                            LogDispatchError(_logger, commandName, caller.ProcessId, ex);
                        }

                        break;
                    }

                    IpcResponse response;
                    try
                    {
                        response = await _requestHandler(request, caller, cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        break;
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogDispatchError(_logger, commandName, caller.ProcessId, ex);
                        response = new IpcResponse(
                            RequestId: string.IsNullOrWhiteSpace(request.RequestId)
                                ? Guid.NewGuid().ToString("N")
                                : safeRequestId,
                            Success: false,
                            ErrorMessage: DiagnosticRedactor.SanitizeModelErrorMessage(ex.Message));
                    }

                    double elapsedMs = Stopwatch.GetElapsedTime(dispatchStart).TotalMilliseconds;
                    if (!response.Success)
                    {
                        LogCommandReturnedError(
                            _logger,
                            commandName,
                            safeRequestId,
                            caller.ProcessId,
                            elapsedMs,
                            DiagnosticRedactor.SanitizeModelErrorMessage(response.ErrorMessage ?? "Unknown error"));
                    }
                    else
                    {
                        LogCommandCompleted(_logger, commandName, safeRequestId, caller.ProcessId, elapsedMs);
                    }

                    try
                    {
                        using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                        writeCts.CancelAfter(s_responseWriteTimeout);
                        await IpcFraming.SendAsync(
                            pipe,
                            response,
                            SandvisorIpcJsonContext.Default.IpcResponse,
                            writeCts.Token).ConfigureAwait(false);
                    }
                    catch (InvalidDataException ex)
                    {
                        LogResponseTooLarge(_logger, commandName, caller.ProcessId, ex);
                        await TrySendPayloadTooLargeResponseAsync(pipe, safeRequestId, cancellationToken)
                            .ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                    {
                        LogResponseWriteTimeout(_logger, commandName, caller.ProcessId);
                        break;
                    }
                    catch (IOException ex)
                    {
                        LogResponseWriteIoError(_logger, commandName, caller.ProcessId, ex);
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
            // Expected when client disconnects abruptly.
        }
        finally
        {
            if (countedNonAdminSid is not null)
            {
                ReleaseNonAdminConnectionSlot(countedNonAdminSid);
            }

            _activeClients.TryRemove(clientId, out _);
        }
    }

    private bool TryAcquireNonAdminConnectionSlot(string sid)
    {
        lock (_nonAdminQuotaLock)
        {
            if (_globalNonAdminConnectionCount >= MaxGlobalNonAdminConnections)
            {
                return false;
            }

            _ = _nonAdminConnectionsBySid.TryGetValue(sid, out int sidCount);
            if (sidCount >= MaxNonAdminConnectionsPerSid)
            {
                return false;
            }

            _globalNonAdminConnectionCount++;
            _nonAdminConnectionsBySid[sid] = sidCount + 1;
            return true;
        }
    }

    private void ReleaseNonAdminConnectionSlot(string sid)
    {
        lock (_nonAdminQuotaLock)
        {
            if (_globalNonAdminConnectionCount > 0)
            {
                _globalNonAdminConnectionCount--;
            }

            if (_nonAdminConnectionsBySid.TryGetValue(sid, out int sidCount))
            {
                if (sidCount <= 1)
                {
                    _nonAdminConnectionsBySid.Remove(sid);
                }
                else
                {
                    _nonAdminConnectionsBySid[sid] = sidCount - 1;
                }
            }
        }
    }

    private static string TruncateIngressToken(string? rawValue, string fallback)
    {
        if (string.IsNullOrWhiteSpace(rawValue))
        {
            return fallback;
        }

        string trimmed = rawValue.Trim();
        return trimmed.Length <= MaxIngressLogTokenChars
            ? trimmed
            : trimmed[..MaxIngressLogTokenChars];
    }

    private static async Task TrySendPayloadTooLargeResponseAsync(
        NamedPipeServerStream pipe,
        string safeRequestId,
        CancellationToken cancellationToken)
    {
        if (!pipe.IsConnected)
        {
            return;
        }

        try
        {
            using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            writeCts.CancelAfter(s_responseWriteTimeout);
            var errorResponse = new IpcResponse(
                RequestId: safeRequestId == "(none)" ? Guid.NewGuid().ToString("N") : safeRequestId,
                Success: false,
                ErrorMessage: "Response payload exceeded the maximum IPC frame size.",
                ErrorCode: IpcErrorCodes.PayloadTooLarge);

            await IpcFraming.SendAsync(
                pipe,
                errorResponse,
                SandvisorIpcJsonContext.Default.IpcResponse,
                writeCts.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException)
        {
        }
    }

    private static async Task TrySendUnauthorizedClientResponseAsync(
        NamedPipeServerStream pipe,
        CancellationToken cancellationToken)
    {
        if (!pipe.IsConnected)
        {
            return;
        }

        try
        {
            using var readCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            readCts.CancelAfter(s_rejectedClientStepTimeout);

            IpcRequest? request = await IpcFraming.ReceiveAsync(
                pipe,
                SandvisorIpcJsonContext.Default.IpcRequest,
                RejectedClientMaxFrameBytes,
                readCts.Token).ConfigureAwait(false);

            if (request is null)
            {
                return;
            }

            string requestId = string.IsNullOrWhiteSpace(request.RequestId)
                ? Guid.NewGuid().ToString("N")
                : TruncateIngressToken(request.RequestId, Guid.NewGuid().ToString("N"));

            using IDisposable langScope = SandvisorLocalizer.BeginScope(request.ClientLanguage);
            var rejectedResponse = new IpcResponse(
                RequestId: requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.UnauthorizedClient"),
                ErrorCode: IpcErrorCodes.UnauthorizedClient);

            using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            writeCts.CancelAfter(s_rejectedClientStepTimeout);
            await IpcFraming.SendAsync(
                pipe,
                rejectedResponse,
                SandvisorIpcJsonContext.Default.IpcResponse,
                writeCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Client disconnected or timed out while being rejected.
        }
        catch (EndOfStreamException)
        {
            // Client closed the pipe without sending a frame.
        }
        catch (IOException)
        {
            // Pipe closed before rejection frame could be sent.
        }
        catch (InvalidDataException)
        {
            // Malformed frame from rejected client.
        }
        catch (JsonException)
        {
            // Malformed JSON from rejected client.
        }
    }

    private async Task TrySendBusyResponseAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        if (Interlocked.Increment(ref _activeBusyResponders) > MaxConcurrentBusyResponders)
        {
            Interlocked.Decrement(ref _activeBusyResponders);
            return;
        }

        try
        {
            using var busyCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            busyCts.CancelAfter(s_busyClientResponseTimeout);

            IpcRequest? request = await IpcFraming.ReceiveAsync(
                pipe,
                SandvisorIpcJsonContext.Default.IpcRequest,
                BusyClientMaxFrameBytes,
                busyCts.Token).ConfigureAwait(false);

            if (request is null)
            {
                return;
            }

            string requestId = string.IsNullOrWhiteSpace(request.RequestId)
                ? Guid.NewGuid().ToString("N")
                : TruncateIngressToken(request.RequestId, Guid.NewGuid().ToString("N"));

            var busyResponse = new IpcResponse(
                RequestId: requestId,
                Success: false,
                ErrorMessage: "Service IPC queue is temporarily busy. Please retry.",
                ErrorCode: IpcErrorCodes.Busy);

            using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            writeCts.CancelAfter(s_busyClientResponseTimeout);
            await IpcFraming.SendAsync(
                pipe,
                busyResponse,
                SandvisorIpcJsonContext.Default.IpcResponse,
                writeCts.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is OperationCanceledException or EndOfStreamException or IOException or InvalidDataException or JsonException)
        {
            // Best-effort structured backpressure reply.
        }
        finally
        {
            Interlocked.Decrement(ref _activeBusyResponders);
        }
    }

    [LoggerMessage(
        EventId = 3012,
        Level = LogLevel.Warning,
        Message = "ClientGateRejected: rejected IPC client PID {ProcessId} (sid={UserSid}, image='{ImagePath}', reason={Reason}).")]
    private static partial void LogClientGateRejected(
        ILogger logger,
        int processId,
        string userSid,
        string imagePath,
        string reason);

    [LoggerMessage(
        EventId = 3001,
        Level = LogLevel.Information,
        Message = "Sandvisor IPC server listening on named pipe '{PipeName}'.")]
    private static partial void LogServerStarted(ILogger logger, string pipeName);

    [LoggerMessage(
        EventId = 3002,
        Level = LogLevel.Information,
        Message = "Stopping Sandvisor IPC server on named pipe '{PipeName}'.")]
    private static partial void LogServerStopping(ILogger logger, string pipeName);

    [LoggerMessage(
        EventId = 3003,
        Level = LogLevel.Warning,
        Message = "I/O error while accepting connection on named pipe '{PipeName}'.")]
    private static partial void LogAcceptIoError(ILogger logger, string pipeName, Exception exception);

    [LoggerMessage(
        EventId = 3004,
        Level = LogLevel.Warning,
        Message = "Rejected unauthorized named pipe client.")]
    private static partial void LogClientRejected(ILogger logger, Exception exception);

    [LoggerMessage(
        EventId = 3005,
        Level = LogLevel.Warning,
        Message = "Unable to verify named pipe client process identity.")]
    private static partial void LogClientIdentityError(ILogger logger, Exception exception);

    [LoggerMessage(
        EventId = 3006,
        Level = LogLevel.Warning,
        Message = "Received malformed IPC frame from client PID {ProcessId}.")]
    private static partial void LogMalformedFrame(ILogger logger, int processId, Exception exception);

    [LoggerMessage(
        EventId = 3007,
        Level = LogLevel.Error,
        Message = "Unhandled exception while dispatching IPC command '{Command}' from PID {ProcessId}.")]
    private static partial void LogDispatchError(ILogger logger, string command, int processId, Exception exception);

    [LoggerMessage(
        EventId = 3008,
        Level = LogLevel.Debug,
        Message = "Accepted authenticated IPC client #{ClientId} (pid={ProcessId}, sid={UserSid}).")]
    private static partial void LogClientConnected(ILogger logger, long clientId, int processId, string userSid);

    [LoggerMessage(
        EventId = 3009,
        Level = LogLevel.Debug,
        Message = "IPC command '{Command}' (requestId={RequestId}, pid={ProcessId}) succeeded in {ElapsedMs:F1} ms.")]
    private static partial void LogCommandCompleted(
        ILogger logger,
        string command,
        string requestId,
        int processId,
        double elapsedMs);

    [LoggerMessage(
        EventId = 3010,
        Level = LogLevel.Warning,
        Message = "IPC command '{Command}' (requestId={RequestId}, pid={ProcessId}) returned failure in {ElapsedMs:F1} ms: {ErrorMessage}")]
    private static partial void LogCommandReturnedError(
        ILogger logger,
        string command,
        string requestId,
        int processId,
        double elapsedMs,
        string errorMessage);

    [LoggerMessage(
        EventId = 3011,
        Level = LogLevel.Debug,
        Message = "I/O error writing IPC response for '{Command}' to client PID {ProcessId}.")]
    private static partial void LogResponseWriteIoError(
        ILogger logger,
        string command,
        int processId,
        Exception exception);

    [LoggerMessage(
        EventId = 3013,
        Level = LogLevel.Warning,
        Message = "Rejected IPC connection from PID {ProcessId} (sid={UserSid}): non-admin connection quota exceeded.")]
    private static partial void LogClientConnectionQuotaExceeded(
        ILogger logger,
        int processId,
        string userSid);

    [LoggerMessage(
        EventId = 3014,
        Level = LogLevel.Warning,
        Message = "IPC response for '{Command}' to client PID {ProcessId} exceeded maximum frame size.")]
    private static partial void LogResponseTooLarge(
        ILogger logger,
        string command,
        int processId,
        Exception exception);

    [LoggerMessage(
        EventId = 3015,
        Level = LogLevel.Warning,
        Message = "Timed out writing IPC response for '{Command}' to client PID {ProcessId}; disconnecting slow client.")]
    private static partial void LogResponseWriteTimeout(
        ILogger logger,
        string command,
        int processId);
}
