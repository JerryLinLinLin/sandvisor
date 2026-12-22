using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Service.Orchestration;

namespace Sandvisor.Service.Ipc;

public sealed partial class NamedPipeIpcServer : IAsyncDisposable
{
    private static readonly TimeSpan s_rejectedClientReadTimeout = TimeSpan.FromSeconds(2);
    private static readonly HashSet<string> s_allowedClientExecutables = new(
        ["Sandvisor.App.exe", "sandvisor-cli.exe", "Sandvisor-Setup.exe"],
        StringComparer.OrdinalIgnoreCase);

    private readonly Func<IpcRequest, CallerIdentityInfo, CancellationToken, Task<IpcResponse>> _requestHandler;
    private readonly Func<IpcRequest, Stream, CallerIdentityInfo, CancellationToken, Task>? _streamingRequestHandler;
    private readonly SecurityIdentifier? _allowedUserSid;
    private readonly ILogger<NamedPipeIpcServer> _logger;
    private readonly string? _serviceImagePath;
    private readonly string? _serviceSignerThumbprint;
    private readonly Func<string, string?>? _signerResolver;
    private readonly IReadOnlySet<string> _allowedClientExecutables;
    private readonly CancellationTokenSource _shutdownCts = new();
    private readonly ConcurrentDictionary<long, Task> _activeClients = new();

    private Task? _acceptLoopTask;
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
            Func<string, string?> resolver = signerResolver ?? AuthenticodeVerifier.TryGetSignerThumbprint;
            _serviceSignerThumbprint = !string.IsNullOrWhiteSpace(_serviceImagePath)
                && AdminSessionLeaseManager.IsSandvisorServiceBinary(_serviceImagePath)
                ? resolver(_serviceImagePath)
                : null;
        }
    }

    public string PipeName { get; }

    public bool IsRunning =>
        Volatile.Read(ref _started) != 0
        && Volatile.Read(ref _stopped) == 0
        && Volatile.Read(ref _disposed) == 0;

    public int ActiveClientCount => _activeClients.Count;

    public void Start()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (Interlocked.CompareExchange(ref _started, 1, 0) != 0)
        {
            throw new InvalidOperationException("NamedPipeIpcServer has already been started.");
        }

        // Create the first server pipe synchronously so clients can connect immediately after Start() returns.
        NamedPipeServerStream initialPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
            PipeName,
            _allowedUserSid);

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

    private async Task AcceptLoopAsync(
        NamedPipeServerStream? initialPipe,
        CancellationToken cancellationToken)
    {
        NamedPipeServerStream? pendingPipe = initialPipe;

        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                NamedPipeServerStream serverPipe = pendingPipe
                    ?? PipeSecurityHelper.CreateAuthenticatedServerPipe(PipeName, _allowedUserSid);
                pendingPipe = null;

                bool handoffSucceeded = false;
                try
                {
                    await serverPipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);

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

                (bool gateAllowed, string gateReason) = AuthenticodeVerifier.EvaluateClientAccess(
                    caller.ProcessImagePath,
                    _serviceImagePath,
                    _serviceSignerThumbprint,
                    _allowedClientExecutables,
                    _signerResolver);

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

                LogClientConnected(_logger, clientId, caller.ProcessId, caller.Sid);

                while (!cancellationToken.IsCancellationRequested && pipe.IsConnected)
                {
                    IpcRequest? request;
                    try
                    {
                        request = await IpcFraming.ReceiveAsync(
                            pipe,
                            SandvisorIpcJsonContext.Default.IpcRequest,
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

                    long dispatchStart = Stopwatch.GetTimestamp();
                    string commandName = string.IsNullOrWhiteSpace(request.Command) ? "(empty)" : request.Command.Trim();
                    string requestId = string.IsNullOrWhiteSpace(request.RequestId) ? "(none)" : request.RequestId.Trim();

                    if (_streamingRequestHandler is not null
                        && string.Equals(commandName, IpcCommandNames.ExecCommand, StringComparison.OrdinalIgnoreCase))
                    {
                        try
                        {
                            await _streamingRequestHandler(request, pipe, caller, cancellationToken).ConfigureAwait(false);
                            double streamElapsedMs = Stopwatch.GetElapsedTime(dispatchStart).TotalMilliseconds;
                            LogCommandCompleted(_logger, commandName, requestId, caller.ProcessId, streamElapsedMs);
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
                                : request.RequestId,
                            Success: false,
                            ErrorMessage: ex.Message);
                    }

                    double elapsedMs = Stopwatch.GetElapsedTime(dispatchStart).TotalMilliseconds;
                    if (!response.Success)
                    {
                        LogCommandReturnedError(
                            _logger,
                            commandName,
                            requestId,
                            caller.ProcessId,
                            elapsedMs,
                            response.ErrorMessage ?? "Unknown error");
                    }
                    else
                    {
                        LogCommandCompleted(_logger, commandName, requestId, caller.ProcessId, elapsedMs);
                    }

                    try
                    {
                        await IpcFraming.SendAsync(
                            pipe,
                            response,
                            SandvisorIpcJsonContext.Default.IpcResponse,
                            cancellationToken).ConfigureAwait(false);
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
            _activeClients.TryRemove(clientId, out _);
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
            readCts.CancelAfter(s_rejectedClientReadTimeout);

            IpcRequest? request = await IpcFraming.ReceiveAsync(
                pipe,
                SandvisorIpcJsonContext.Default.IpcRequest,
                readCts.Token).ConfigureAwait(false);

            if (request is null)
            {
                return;
            }

            string requestId = string.IsNullOrWhiteSpace(request.RequestId)
                ? Guid.NewGuid().ToString("N")
                : request.RequestId;

            using IDisposable langScope = SandvisorLocalizer.BeginScope(request.ClientLanguage);
            var rejectedResponse = new IpcResponse(
                RequestId: requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.UnauthorizedClient"),
                ErrorCode: IpcErrorCodes.UnauthorizedClient);

            await IpcFraming.SendAsync(
                pipe,
                rejectedResponse,
                SandvisorIpcJsonContext.Default.IpcResponse,
                readCts.Token).ConfigureAwait(false);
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
}
