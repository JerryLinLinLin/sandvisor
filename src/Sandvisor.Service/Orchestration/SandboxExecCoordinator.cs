using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Storage;

namespace Sandvisor.Service.Orchestration;

/// <summary>
/// Isolated coordinator handling headless guest command execution (duplex streaming),
/// in-memory job management, and bidirectional host &lt;-&gt; sandbox file/directory copy.
/// </summary>
internal sealed partial class SandboxExecCoordinator
{
    private const int MaxCopyDepth = 64;

    private const int MaxCopyEntries = 10_000;

    private const int MaxCopyMbLimit = 2048;

    private const int MaxPrepareDirectoryBatch = 500;

    private const long GuestFreeSpaceReserveBytes = 256L * 1024 * 1024;

    private const long HostFreeSpaceReserveBytes = 1024L * 1024 * 1024;

    private const long DirectoryFreeSpaceCheckIntervalBytes = 16L * 1024 * 1024;

    private const int DefaultForegroundExecTimeoutSeconds = 120;

    private const int MaxForegroundExecTimeoutSeconds = 86_400;

    private const int HostExecDeadlineGraceSeconds = 15;

    private const int MaxClientExecStreamFrameBytes = 512 * 1024;

    private const int ClientStdinChannelCapacity = 16;

    private static readonly TimeSpan s_execHandshakeTimeout = TimeSpan.FromSeconds(15);

    private static readonly TimeSpan s_clientErrorWriteTimeout = TimeSpan.FromSeconds(2);

    private static readonly TimeSpan s_pipeDisconnectPollInterval = TimeSpan.FromMilliseconds(250);

    private static readonly TimeSpan s_prepareDirectoryTimeout = TimeSpan.FromSeconds(30);

    private static readonly TimeSpan s_directoryDownloadOverallTimeout = TimeSpan.FromMinutes(10);

    private static readonly TimeSpan s_jobControlDefaultTimeout = TimeSpan.FromSeconds(30);

    private static readonly TimeSpan s_jobWaitMaxTimeout = TimeSpan.FromMinutes(15);

    private readonly SandvisorConfigStore _configStore;

    private readonly GuestControlClient _guestControlClient;

    private readonly SandboxRuntimeCoordinator _runtimeCoordinator;

    private readonly SandboxTelemetryCoordinator _telemetryCoordinator;

    private readonly ILogger _logger;

    private readonly Func<CallerIdentityInfo, bool> _isEffectiveAdmin;

    internal TimeSpan HostExecDeadlineGrace { get; set; } = TimeSpan.FromSeconds(HostExecDeadlineGraceSeconds);

    public SandboxExecCoordinator(
        SandvisorConfigStore configStore,
        GuestControlClient guestControlClient,
        SandboxRuntimeCoordinator runtimeCoordinator,
        SandboxTelemetryCoordinator telemetryCoordinator,
        ILogger logger,
        Func<CallerIdentityInfo, bool> isEffectiveAdmin)
    {
        _configStore = configStore;
        _guestControlClient = guestControlClient;
        _runtimeCoordinator = runtimeCoordinator;
        _telemetryCoordinator = telemetryCoordinator;
        _logger = logger;
        _isEffectiveAdmin = isEffectiveAdmin;
    }

    public async Task HandleExecStreamAsync(
        string requestId,
        IpcRequest request,
        Stream clientPipe,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        ExecCommandRequest? execReq = request.ExecCommand;
        if (execReq is null || string.IsNullOrWhiteSpace(execReq.SandboxId))
        {
            await SendHandshakeFailureAsync(
                clientPipe,
                requestId,
                IpcErrorCodes.InvalidArgument,
                SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                cancellationToken).ConfigureAwait(false);
            return;
        }

        if (execReq.CommandArgs is null || execReq.CommandArgs.Count == 0)
        {
            await SendHandshakeFailureAsync(
                clientPipe,
                requestId,
                IpcErrorCodes.InvalidArgument,
                "Command arguments are required for ExecCommand.",
                cancellationToken).ConfigureAwait(false);
            return;
        }

        (ActiveSandboxSession? session, IpcResponse? sessionErr) = await TryResolveAuthorizedRunningSessionAsync(
            requestId,
            execReq.SandboxId.Trim(),
            caller,
            cancellationToken).ConfigureAwait(false);
        if (sessionErr is not null || session is null)
        {
            await SendHandshakeResponseAsync(clientPipe, sessionErr!, cancellationToken).ConfigureAwait(false);
            return;
        }

        IpcResponse? channelErr = await EnsureAuthenticatedExecChannelAsync(
            requestId,
            session,
            requireSessionKey: true,
            cancellationToken).ConfigureAwait(false);
        if (channelErr is not null)
        {
            await SendHandshakeResponseAsync(clientPipe, channelErr, cancellationToken).ConfigureAwait(false);
            return;
        }

        string? guestPassword = null;
        if (!string.IsNullOrWhiteSpace(session.ProtectedPasswordBase64))
        {
            try
            {
                guestPassword = BaseImageBuilder.UnprotectPassword(session.ProtectedPasswordBase64);
            }
            catch (CryptographicException)
            {
                await SendHandshakeFailureAsync(
                    clientPipe,
                    requestId,
                    IpcErrorCodes.PreconditionFailed,
                    $"Could not decrypt sandbox credentials for '{session.Name}'.",
                    cancellationToken).ConfigureAwait(false);
                return;
            }
        }

        if (!session.TryAcquireExecScope(cancellationToken, out SessionExecScope? execScope) || execScope is null)
        {
            bool isRestarting = session.State == SandboxInstanceState.Restarting
                || session.ExecCancelReason == SandboxExecCancelReason.GuestRebooting;
            await SendHandshakeFailureAsync(
                clientPipe,
                requestId,
                isRestarting ? IpcErrorCodes.SandboxRestarting : IpcErrorCodes.PreconditionFailed,
                SandvisorLocalizer.Format(isRestarting ? "ServiceErr.SandboxRestarting" : "ServiceErr.SandboxNotRunning", session.Name),
                cancellationToken).ConfigureAwait(false);
            return;
        }

        using (execScope)
        {
            IReadOnlyList<string> excludedPrefixes = GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(
                session.Template,
                session.BaseImage,
                session.HookStagingDirectory);

            int? effectiveTimeoutSeconds = execReq.Detach
                ? execReq.TimeoutSeconds
                : Math.Clamp(execReq.TimeoutSeconds ?? DefaultForegroundExecTimeoutSeconds, 1, MaxForegroundExecTimeoutSeconds);

            string executionId = $"exec-{Guid.NewGuid().ToString("N")[..12]}";
            var guestStart = new GuestExecStartRequest(
                ExecutionId: executionId,
                CommandArgs: execReq.CommandArgs,
                Shell: execReq.Shell,
                WorkingDirectory: execReq.WorkingDirectory,
                EnvironmentVariables: execReq.EnvironmentVariables,
                Elevated: execReq.Elevated,
                StdinEnabled: execReq.StdinEnabled && !execReq.Detach,
                TimeoutSeconds: effectiveTimeoutSeconds,
                MaxOutputKb: execReq.MaxOutputKb,
                Detach: execReq.Detach,
                GuestUsername: session.GuestUsername,
                GuestPassword: guestPassword,
                ExcludedGuestPrefixes: excludedPrefixes);

            Stream? guestStream = null;
            bool handshakeSent = false;
            try
            {
                using (var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(execScope.Token))
                {
                    handshakeCts.CancelAfter(s_execHandshakeTimeout);
                    guestStream = await _guestControlClient
                        .OpenAuthenticatedControlStreamAsync(session.RuntimeVmId, handshakeCts.Token)
                        .ConfigureAwait(false);

                    await IpcFraming.SendAsync(
                        guestStream,
                        new GuestControlRequest(
                            RequestId: requestId,
                            Command: GuestControlCommands.ExecCommandStream,
                            ExecStart: guestStart),
                        SandvisorIpcJsonContext.Default.GuestControlRequest,
                        handshakeCts.Token).ConfigureAwait(false);
                }

                // Wait for the initial Started or Error frame from GuestAgent before completing handshake.
                ExecStreamFrame? firstFrame;
                using (var firstFrameCts = CancellationTokenSource.CreateLinkedTokenSource(execScope.Token))
                {
                    firstFrameCts.CancelAfter(s_execHandshakeTimeout);
                    firstFrame = await ReceiveValidatedGuestExecFrameAsync(
                        guestStream,
                        firstFrameCts.Token).ConfigureAwait(false);
                }

                if (firstFrame is null)
                {
                    await SendHandshakeFailureAsync(
                        clientPipe,
                        requestId,
                        IpcErrorCodes.PreconditionFailed,
                        SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name),
                        cancellationToken).ConfigureAwait(false);
                    return;
                }

                if (string.Equals(firstFrame.Type, ExecStreamFrameTypes.Error, StringComparison.OrdinalIgnoreCase))
                {
                    string safeErrorCode = GuestControlClient.SanitizeGuestErrorCode(firstFrame.ErrorCode, "ExecStartFailed")!;
                    string safeErrorMessage = firstFrame.ErrorMessage is { Length: > 512 }
                        ? firstFrame.ErrorMessage[..512]
                        : firstFrame.ErrorMessage ?? "Failed to start command inside sandbox.";
                    await SendHandshakeFailureAsync(
                        clientPipe,
                        requestId,
                        safeErrorCode,
                        safeErrorMessage,
                        cancellationToken).ConfigureAwait(false);
                    return;
                }

                // Handshake succeeded: emit IpcResponse(Success: true) + initial Started frame.
                using var clientWriteLock = new SemaphoreSlim(1, 1);
                using var guestWriteLock = new SemaphoreSlim(1, 1);

                await SendHandshakeResponseAsync(
                    clientPipe,
                    new IpcResponse(
                        RequestId: requestId,
                        Success: true,
                        LaunchedSandbox: session.ToRunningInfo()),
                    execScope.Token).ConfigureAwait(false);
                handshakeSent = true;

                await SendFrameSerializedAsync(clientPipe, clientWriteLock, firstFrame, execScope.Token).ConfigureAwait(false);

                if (execReq.Detach)
                {
                    return;
                }

                // Duplex relay between Named Pipe client and HvSocket GuestAgent stream.
                // Enforce a host-side foreground deadline (+15s grace for honest GuestAgent cleanup)
                // and a dedicated client-disconnect token so killing the CLI wakes blocked stdin writes.
                TimeSpan hostDeadline = TimeSpan.FromSeconds(effectiveTimeoutSeconds!.Value) + HostExecDeadlineGrace;
                using var deadlineCts = new CancellationTokenSource(hostDeadline);
                using var clientDisconnectCts = new CancellationTokenSource();
                using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(
                    execScope.Token,
                    deadlineCts.Token,
                    clientDisconnectCts.Token);
                CancellationToken relayToken = relayCts.Token;

                Task<bool> guestToClientTask = RelayGuestToClientAsync(
                    guestStream,
                    clientPipe,
                    clientWriteLock,
                    relayToken);

                Task clientToGuestTask = RelayClientToGuestAsync(
                    clientPipe,
                    guestStream,
                    guestWriteLock,
                    clientDisconnectCts,
                    relayToken);

                bool terminalFrameSent = false;
                try
                {
                    Task firstFinished = await Task.WhenAny(guestToClientTask, clientToGuestTask).ConfigureAwait(false);

                    if (deadlineCts.IsCancellationRequested || clientDisconnectCts.IsCancellationRequested)
                    {
                        await relayCts.CancelAsync().ConfigureAwait(false);
                    }
                    else if (ReferenceEquals(firstFinished, guestToClientTask))
                    {
                        await relayCts.CancelAsync().ConfigureAwait(false);
                    }
                    else
                    {
                        // Live client sent graceful Cancel: allow brief window for GuestAgent Exited frame, then close.
                        try
                        {
                            await guestToClientTask.WaitAsync(TimeSpan.FromSeconds(3), CancellationToken.None).ConfigureAwait(false);
                        }
                        catch (TimeoutException)
                        {
                        }

                        await relayCts.CancelAsync().ConfigureAwait(false);
                    }
                }
                finally
                {
                    await relayCts.CancelAsync().ConfigureAwait(false);
                    if (guestStream is not null)
                    {
                        await guestStream.DisposeAsync().ConfigureAwait(false);
                        guestStream = null;
                    }

                    try
                    {
                        await Task.WhenAll(guestToClientTask, clientToGuestTask)
                            .WaitAsync(TimeSpan.FromSeconds(1), CancellationToken.None)
                            .ConfigureAwait(false);
                    }
                    catch (TimeoutException)
                    {
                    }

                    if (guestToClientTask.IsCompletedSuccessfully)
                    {
                        terminalFrameSent = guestToClientTask.Result;
                    }
                }

                if (deadlineCts.IsCancellationRequested
                    && !terminalFrameSent
                    && !execScope.Token.IsCancellationRequested
                    && !clientDisconnectCts.IsCancellationRequested)
                {
                    try
                    {
                        using var writeTimeoutCts = new CancellationTokenSource(s_clientErrorWriteTimeout);
                        await SendFrameSerializedAsync(
                            clientPipe,
                            clientWriteLock,
                            new ExecStreamFrame(
                                Type: ExecStreamFrameTypes.Exited,
                                ExecutionId: executionId,
                                TimedOut: true,
                                Status: ExecJobStatuses.TimedOut,
                                ErrorCode: IpcErrorCodes.Timeout,
                                ErrorMessage: $"Command timed out after {effectiveTimeoutSeconds.Value}s."),
                            writeTimeoutCts.Token).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
                    {
                    }
                }
                else if (!terminalFrameSent
                    && execScope.Token.IsCancellationRequested
                    && !cancellationToken.IsCancellationRequested
                    && !clientDisconnectCts.IsCancellationRequested
                    && (session.ExecCancelReason == SandboxExecCancelReason.GuestRebooting
                        || session.State == SandboxInstanceState.Restarting))
                {
                    try
                    {
                        using var writeTimeoutCts = new CancellationTokenSource(s_clientErrorWriteTimeout);
                        await SendFrameSerializedAsync(
                            clientPipe,
                            clientWriteLock,
                            new ExecStreamFrame(
                                Type: ExecStreamFrameTypes.Error,
                                ExecutionId: executionId,
                                ErrorCode: IpcErrorCodes.SandboxRestarting,
                                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxRestarting", session.Name)),
                            writeTimeoutCts.Token).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
                    {
                    }
                }
            }
            catch (OperationCanceledException) when (execScope.Token.IsCancellationRequested)
            {
                await TrySendGuestCancelBestEffortAsync(guestStream).ConfigureAwait(false);
                if (!cancellationToken.IsCancellationRequested
                    && (session.ExecCancelReason == SandboxExecCancelReason.GuestRebooting
                        || session.State == SandboxInstanceState.Restarting))
                {
                    try
                    {
                        using var writeTimeoutCts = new CancellationTokenSource(s_clientErrorWriteTimeout);
                        string restartMessage = SandvisorLocalizer.Format("ServiceErr.SandboxRestarting", session.Name);
                        if (handshakeSent)
                        {
                            await IpcFraming.SendAsync(
                                clientPipe,
                                new ExecStreamFrame(
                                    Type: ExecStreamFrameTypes.Error,
                                    ExecutionId: executionId,
                                    ErrorCode: IpcErrorCodes.SandboxRestarting,
                                    ErrorMessage: restartMessage),
                                SandvisorIpcJsonContext.Default.ExecStreamFrame,
                                writeTimeoutCts.Token).ConfigureAwait(false);
                        }
                        else
                        {
                            await SendHandshakeFailureAsync(
                                clientPipe,
                                requestId,
                                IpcErrorCodes.SandboxRestarting,
                                restartMessage,
                                writeTimeoutCts.Token).ConfigureAwait(false);
                        }
                    }
                    catch (Exception writeEx) when (writeEx is IOException or ObjectDisposedException or OperationCanceledException)
                    {
                    }
                }
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _logger.LogWarning(ex, "Headless exec stream failed for sandbox {SandboxId}.", session.SandboxId);
                try
                {
                    using var writeTimeoutCts = new CancellationTokenSource(s_clientErrorWriteTimeout);
                    if (handshakeSent)
                    {
                        await IpcFraming.SendAsync(
                            clientPipe,
                            new ExecStreamFrame(
                                ExecStreamFrameTypes.Error,
                                ErrorCode: IpcErrorCodes.PreconditionFailed,
                                ErrorMessage: ex.Message),
                            SandvisorIpcJsonContext.Default.ExecStreamFrame,
                            writeTimeoutCts.Token).ConfigureAwait(false);
                    }
                    else
                    {
                        await SendHandshakeFailureAsync(
                            clientPipe,
                            requestId,
                            IpcErrorCodes.PreconditionFailed,
                            ex.Message,
                            writeTimeoutCts.Token).ConfigureAwait(false);
                    }
                }
                catch (Exception writeEx) when (writeEx is IOException or ObjectDisposedException or OperationCanceledException)
                {
                }
            }
            finally
            {
                if (guestStream is not null)
                {
                    await guestStream.DisposeAsync().ConfigureAwait(false);
                }
            }
        }
    }

    public async Task<IpcResponse> HandleExecJobControlAsync(
        string requestId,
        ExecJobControlRequest? jobReq,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (jobReq is null || string.IsNullOrWhiteSpace(jobReq.SandboxId) || string.IsNullOrWhiteSpace(jobReq.Action))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        (ActiveSandboxSession? session, IpcResponse? sessionErr) = await TryResolveAuthorizedRunningSessionAsync(
            requestId,
            jobReq.SandboxId.Trim(),
            caller,
            cancellationToken).ConfigureAwait(false);
        if (sessionErr is not null || session is null)
        {
            return sessionErr!;
        }

        IpcResponse? channelErr = await EnsureAuthenticatedExecChannelAsync(
            requestId,
            session,
            requireSessionKey: true,
            cancellationToken).ConfigureAwait(false);
        if (channelErr is not null)
        {
            return channelErr;
        }

        if (!session.TryAcquireExecScope(cancellationToken, out SessionExecScope? execScope) || execScope is null)
        {
            if (session.State == SandboxInstanceState.Restarting
                || session.ExecCancelReason == SandboxExecCancelReason.GuestRebooting)
            {
                return ServiceRequestHelpers.SandboxRestartingResponse(requestId, session.Name);
            }

            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", session.Name),
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        using (execScope)
        {
            TimeSpan rpcTimeout = s_jobControlDefaultTimeout;
            ExecJobControlRequest effectiveJobReq = jobReq with { SandboxId = session.SandboxId };
            if (string.Equals(jobReq.Action.Trim(), ExecJobActions.Wait, StringComparison.OrdinalIgnoreCase))
            {
                int maxWaitSeconds = (int)s_jobWaitMaxTimeout.TotalSeconds;
                int effectiveWaitSeconds = jobReq.TimeoutSeconds is int sec && sec > 0
                    ? Math.Min(sec, maxWaitSeconds)
                    : maxWaitSeconds;
                effectiveJobReq = effectiveJobReq with { TimeoutSeconds = effectiveWaitSeconds };
                rpcTimeout = TimeSpan.FromSeconds((long)effectiveWaitSeconds + 30L);
            }

            GuestControlResponse guestResp;
            try
            {
                guestResp = await _guestControlClient.ExecJobControlAsync(
                    session.RuntimeVmId,
                    effectiveJobReq,
                    rpcTimeout,
                    execScope.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (execScope.Token.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                if (session.ExecCancelReason == SandboxExecCancelReason.GuestRebooting
                    || session.State == SandboxInstanceState.Restarting)
                {
                    return ServiceRequestHelpers.SandboxRestartingResponse(requestId, session.Name);
                }

                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", session.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (guestResp.ActiveExecCount.HasValue)
            {
                session.ActiveExecCount = guestResp.ActiveExecCount.Value;
            }

            if (!guestResp.Success || guestResp.ExecJobResult is null)
            {
                string errCode = GuestControlClient.SanitizeGuestErrorCode(guestResp.ErrorCode, IpcErrorCodes.PreconditionFailed)!;
                string errMsg = guestResp.ErrorMessage
                    ?? (errCode == IpcErrorCodes.NotFound
                        ? SandvisorLocalizer.Format("ServiceErr.ExecJobNotFound", jobReq.ExecutionId ?? string.Empty, session.Name)
                        : "Failed to query sandbox job.");
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: errMsg,
                    ErrorCode: errCode);
            }

            ExecJobControlResponse enriched = guestResp.ExecJobResult with
            {
                SandboxId = session.SandboxId,
                SandboxName = session.Name,
            };

            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                ExecJobControl: enriched);
        }
    }

    private Task<(ActiveSandboxSession? Session, IpcResponse? ErrorResponse)> TryResolveAuthorizedRunningSessionAsync(
        string requestId,
        string sandboxId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken) =>
        ServiceRequestHelpers.TryResolveAuthorizedRunningSessionAsync(
            _configStore,
            _runtimeCoordinator,
            _isEffectiveAdmin,
            requestId,
            sandboxId,
            caller,
            validateResourceId: true,
            cancellationToken);

    private async Task<IpcResponse?> EnsureAuthenticatedExecChannelAsync(
        string requestId,
        ActiveSandboxSession session,
        bool requireSessionKey,
        CancellationToken cancellationToken)
    {
        if (requireSessionKey)
        {
            IpcResponse? keyError = await ServiceRequestHelpers
                .EnsureVmSessionKeyBootstrappedAsync(_guestControlClient, requestId, session, cancellationToken)
                .ConfigureAwait(false);
            if (keyError is not null)
            {
                return keyError;
            }
        }

        GuestAgentIdentity identity = await _guestControlClient
            .PingIdentityAsync(session.RuntimeVmId, cancellationToken)
            .ConfigureAwait(false);

        if (!identity.Ready)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name),
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        if (!identity.SupportsExecStream)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestExecUnsupported", session.Name),
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        return null;
    }

    internal const int MaxRelativeEntryPathChars = 4096;

    private const int MaxGuestExecStreamFrameBytes = 256 * 1024;

    internal static ValueTask<ExecStreamFrame?> ReceiveValidatedGuestExecFrameAsync(
        Stream guestStream,
        CancellationToken cancellationToken) =>
        IpcFraming.ReceiveValidatedAsync(
            guestStream,
            SandvisorIpcJsonContext.Default.ExecStreamFrame,
            maxFrameSizeBytes: MaxGuestExecStreamFrameBytes,
            payloadValidator: static payload => GuestControlClient.ValidateGuestControlResponseJson(payload, command: null),
            cancellationToken);

    private static async Task<bool> RelayGuestToClientAsync(
        Stream guestStream,
        Stream clientPipe,
        SemaphoreSlim clientWriteLock,
        CancellationToken relayToken)
    {
        bool terminalFrameSent = false;
        try
        {
            while (!relayToken.IsCancellationRequested)
            {
                ExecStreamFrame? frame = await ReceiveValidatedGuestExecFrameAsync(
                    guestStream,
                    relayToken).ConfigureAwait(false);

                if (frame is null)
                {
                    break;
                }

                if (string.Equals(frame.Type, ExecStreamFrameTypes.Error, StringComparison.OrdinalIgnoreCase))
                {
                    string safeCode = GuestControlClient.SanitizeGuestErrorCode(frame.ErrorCode, "ExecFailed")!;
                    string? safeMessage = frame.ErrorMessage is { Length: > 512 }
                        ? frame.ErrorMessage[..512]
                        : frame.ErrorMessage;
                    frame = frame with
                    {
                        ErrorCode = safeCode,
                        ErrorMessage = safeMessage,
                    };
                }

                await SendFrameSerializedAsync(clientPipe, clientWriteLock, frame, relayToken).ConfigureAwait(false);

                if (string.Equals(frame.Type, ExecStreamFrameTypes.Exited, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(frame.Type, ExecStreamFrameTypes.Error, StringComparison.OrdinalIgnoreCase))
                {
                    terminalFrameSent = true;
                    break;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is IOException or EndOfStreamException or ObjectDisposedException or InvalidDataException or JsonException)
        {
        }

        return terminalFrameSent;
    }

    internal static async Task RelayClientToGuestAsync(
        Stream clientPipe,
        Stream guestStream,
        SemaphoreSlim guestWriteLock,
        CancellationTokenSource clientDisconnectCts,
        CancellationToken relayToken)
    {
        Channel<ExecStreamFrame> outboundChannel = Channel.CreateBounded<ExecStreamFrame>(
            new BoundedChannelOptions(ClientStdinChannelCapacity)
            {
                SingleReader = true,
                SingleWriter = true,
                FullMode = BoundedChannelFullMode.Wait,
            });

        Task writerTask = WriteClientFramesToGuestAsync(
            outboundChannel.Reader,
            guestStream,
            guestWriteLock,
            relayToken);

        bool gracefulCancelReceived = false;
        try
        {
            while (!relayToken.IsCancellationRequested)
            {
                ExecStreamFrame? frame = await IpcFraming.ReceiveValidatedAsync(
                    clientPipe,
                    SandvisorIpcJsonContext.Default.ExecStreamFrame,
                    maxFrameSizeBytes: MaxClientExecStreamFrameBytes,
                    payloadValidator: null,
                    relayToken).ConfigureAwait(false);

                if (frame is null)
                {
                    await CancelTokenSafelyAsync(clientDisconnectCts).ConfigureAwait(false);
                    break;
                }

                bool isCancel = string.Equals(frame.Type, ExecStreamFrameTypes.Cancel, StringComparison.OrdinalIgnoreCase);
                if (isCancel
                    || string.Equals(frame.Type, ExecStreamFrameTypes.Stdin, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(frame.Type, ExecStreamFrameTypes.StdinEof, StringComparison.OrdinalIgnoreCase))
                {
                    if (!outboundChannel.Writer.TryWrite(frame))
                    {
                        if (isCancel)
                        {
                            // Deliver graceful Ctrl+C Cancel without blocking indefinitely on full stdin backlog.
                            gracefulCancelReceived = true;
                            await TrySendGuestCancelBestEffortAsync(guestStream, guestWriteLock).ConfigureAwait(false);
                            break;
                        }

                        if (!await WaitForChannelSpaceWithPipeLivenessAsync(
                                outboundChannel.Writer,
                                clientPipe,
                                clientDisconnectCts,
                                relayToken).ConfigureAwait(false))
                        {
                            break;
                        }

                        if (!outboundChannel.Writer.TryWrite(frame))
                        {
                            await outboundChannel.Writer.WriteAsync(frame, relayToken).ConfigureAwait(false);
                        }
                    }

                    if (isCancel)
                    {
                        gracefulCancelReceived = true;
                        break;
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is IOException or EndOfStreamException or ObjectDisposedException or InvalidDataException or JsonException)
        {
            await CancelTokenSafelyAsync(clientDisconnectCts).ConfigureAwait(false);
        }
        finally
        {
            outboundChannel.Writer.TryComplete();
            try
            {
                if (gracefulCancelReceived)
                {
                    await writerTask.WaitAsync(TimeSpan.FromSeconds(1), CancellationToken.None).ConfigureAwait(false);
                }
                else
                {
                    await writerTask.ConfigureAwait(false);
                }
            }
            catch (TimeoutException)
            {
            }
            catch (OperationCanceledException)
            {
            }
        }
    }

    private static async Task<bool> WaitForChannelSpaceWithPipeLivenessAsync(
        ChannelWriter<ExecStreamFrame> writer,
        Stream clientPipe,
        CancellationTokenSource clientDisconnectCts,
        CancellationToken relayToken)
    {
        if (clientPipe is not NamedPipeServerStream pipeServer)
        {
            return await writer.WaitToWriteAsync(relayToken).ConfigureAwait(false);
        }

        Task<bool> spaceTask = writer.WaitToWriteAsync(relayToken).AsTask();
        while (!spaceTask.IsCompleted)
        {
            if (!PipeSecurityHelper.IsNamedPipeServerConnected(pipeServer))
            {
                await CancelTokenSafelyAsync(clientDisconnectCts).ConfigureAwait(false);
                return false;
            }

            try
            {
                Task delayTask = Task.Delay(s_pipeDisconnectPollInterval, relayToken);
                Task finished = await Task.WhenAny(spaceTask, delayTask).ConfigureAwait(false);
                if (ReferenceEquals(finished, spaceTask))
                {
                    return await spaceTask.ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                return false;
            }
        }

        return await spaceTask.ConfigureAwait(false);
    }

    private static async Task WriteClientFramesToGuestAsync(
        ChannelReader<ExecStreamFrame> reader,
        Stream guestStream,
        SemaphoreSlim guestWriteLock,
        CancellationToken relayToken)
    {
        try
        {
            await foreach (ExecStreamFrame frame in reader.ReadAllAsync(relayToken).ConfigureAwait(false))
            {
                await SendFrameSerializedAsync(guestStream, guestWriteLock, frame, relayToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
        }
    }

    private static async Task CancelTokenSafelyAsync(CancellationTokenSource cts)
    {
        try
        {
            await cts.CancelAsync().ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private static async Task TrySendGuestCancelBestEffortAsync(Stream? guestStream, SemaphoreSlim? writeLock = null)
    {
        if (guestStream is null)
        {
            return;
        }

        try
        {
            using var cancelTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(1));
            var cancelFrame = new ExecStreamFrame(ExecStreamFrameTypes.Cancel);
            if (writeLock is not null)
            {
                await SendFrameSerializedAsync(guestStream, writeLock, cancelFrame, cancelTimeout.Token).ConfigureAwait(false);
            }
            else
            {
                await IpcFraming.SendAsync(
                    guestStream,
                    cancelFrame,
                    SandvisorIpcJsonContext.Default.ExecStreamFrame,
                    cancelTimeout.Token).ConfigureAwait(false);
            }
        }
        catch (Exception)
        {
        }
    }

    private static async Task SendFrameSerializedAsync(
        Stream stream,
        SemaphoreSlim writeLock,
        ExecStreamFrame frame,
        CancellationToken cancellationToken)
    {
        await writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await IpcFraming.SendAsync(
                stream,
                frame,
                SandvisorIpcJsonContext.Default.ExecStreamFrame,
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            writeLock.Release();
        }
    }

    private static Task SendHandshakeFailureAsync(
        Stream clientPipe,
        string requestId,
        string errorCode,
        string errorMessage,
        CancellationToken cancellationToken)
    {
        return SendHandshakeResponseAsync(
            clientPipe,
            new IpcResponse(
                RequestId: requestId,
                Success: false,
                ErrorMessage: errorMessage,
                ErrorCode: errorCode),
            cancellationToken);
    }

    private static async Task SendHandshakeResponseAsync(
        Stream clientPipe,
        IpcResponse response,
        CancellationToken cancellationToken)
    {
        await IpcFraming.SendAsync(
            clientPipe,
            response,
            SandvisorIpcJsonContext.Default.IpcResponse,
            cancellationToken).ConfigureAwait(false);
    }
}
