using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;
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
internal sealed class SandboxExecCoordinator
{
    private const int MaxCopyDepth = 64;
    private const int MaxCopyEntries = 10_000;
    private const int MaxCopyMbLimit = 2048;
    private const int MaxPrepareDirectoryBatch = 500;
    private const long GuestFreeSpaceReserveBytes = 256L * 1024 * 1024;
    private const long HostFreeSpaceReserveBytes = 1024L * 1024 * 1024;

    private static readonly TimeSpan s_execHandshakeTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan s_jobControlDefaultTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan s_jobWaitMaxTimeout = TimeSpan.FromMinutes(15);

    private readonly SandvisorConfigStore _configStore;
    private readonly GuestControlClient _guestControlClient;
    private readonly SandboxRuntimeCoordinator _runtimeCoordinator;
    private readonly SandboxTelemetryCoordinator _telemetryCoordinator;
    private readonly ILogger _logger;
    private readonly Func<CallerIdentityInfo, bool> _isEffectiveAdmin;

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
            await SendHandshakeFailureAsync(
                clientPipe,
                requestId,
                IpcErrorCodes.PreconditionFailed,
                SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", session.Name),
                cancellationToken).ConfigureAwait(false);
            return;
        }

        using (execScope)
        {
            IReadOnlyList<string> excludedPrefixes = GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(
                session.Template,
                session.BaseImage);

            string executionId = $"exec-{Guid.NewGuid().ToString("N")[..12]}";
            var guestStart = new GuestExecStartRequest(
                ExecutionId: executionId,
                CommandArgs: execReq.CommandArgs,
                Shell: execReq.Shell,
                WorkingDirectory: execReq.WorkingDirectory,
                EnvironmentVariables: execReq.EnvironmentVariables,
                Elevated: execReq.Elevated,
                StdinEnabled: execReq.StdinEnabled && !execReq.Detach,
                TimeoutSeconds: execReq.TimeoutSeconds,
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
                    firstFrame = await IpcFraming.ReceiveAsync(
                        guestStream,
                        SandvisorIpcJsonContext.Default.ExecStreamFrame,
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
                    await SendHandshakeFailureAsync(
                        clientPipe,
                        requestId,
                        firstFrame.ErrorCode ?? "ExecStartFailed",
                        firstFrame.ErrorMessage ?? "Failed to start command inside sandbox.",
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
                using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(execScope.Token);
                CancellationToken relayToken = relayCts.Token;

                Task guestToClientTask = RelayGuestToClientAsync(
                    guestStream,
                    clientPipe,
                    clientWriteLock,
                    relayToken);

                Task clientToGuestTask = RelayClientToGuestAsync(
                    clientPipe,
                    guestStream,
                    guestWriteLock,
                    relayToken);

                try
                {
                    Task firstFinished = await Task.WhenAny(guestToClientTask, clientToGuestTask).ConfigureAwait(false);

                    if (ReferenceEquals(firstFinished, guestToClientTask))
                    {
                        await relayCts.CancelAsync().ConfigureAwait(false);
                    }
                    else
                    {
                        // Client disconnected or sent Cancel: allow brief window for GuestAgent Exited frame, then close.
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
                }
            }
            catch (OperationCanceledException) when (execScope.Token.IsCancellationRequested)
            {
                await TrySendGuestCancelBestEffortAsync(guestStream).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _logger.LogWarning(ex, "Headless exec stream failed for sandbox {SandboxId}.", session.SandboxId);
                try
                {
                    if (handshakeSent)
                    {
                        await IpcFraming.SendAsync(
                            clientPipe,
                            new ExecStreamFrame(
                                ExecStreamFrameTypes.Error,
                                ErrorCode: IpcErrorCodes.PreconditionFailed,
                                ErrorMessage: ex.Message),
                            SandvisorIpcJsonContext.Default.ExecStreamFrame,
                            CancellationToken.None).ConfigureAwait(false);
                    }
                    else
                    {
                        await SendHandshakeFailureAsync(
                            clientPipe,
                            requestId,
                            IpcErrorCodes.PreconditionFailed,
                            ex.Message,
                            CancellationToken.None).ConfigureAwait(false);
                    }
                }
                catch (IOException)
                {
                }
                catch (ObjectDisposedException)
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

            GuestControlResponse guestResp = await _guestControlClient.ExecJobControlAsync(
                session.RuntimeVmId,
                effectiveJobReq,
                rpcTimeout,
                execScope.Token).ConfigureAwait(false);

            if (guestResp.ActiveExecCount.HasValue)
            {
                session.ActiveExecCount = guestResp.ActiveExecCount.Value;
            }

            if (!guestResp.Success || guestResp.ExecJobResult is null)
            {
                string errCode = guestResp.ErrorCode ?? IpcErrorCodes.PreconditionFailed;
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

    public async Task<IpcResponse> HandleCopySandboxFilesAsync(
        string requestId,
        CopySandboxFilesRequest? copyReq,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (copyReq is null
            || string.IsNullOrWhiteSpace(copyReq.SandboxId)
            || string.IsNullOrWhiteSpace(copyReq.Direction)
            || string.IsNullOrWhiteSpace(copyReq.SourcePath)
            || string.IsNullOrWhiteSpace(copyReq.DestinationPath))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string direction = copyReq.Direction.Trim().ToLowerInvariant();
        if (direction is not (CopyDirections.ToSandbox or CopyDirections.FromSandbox))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Unsupported copy direction '{copyReq.Direction}'.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        (ActiveSandboxSession? session, IpcResponse? sessionErr) = await TryResolveAuthorizedRunningSessionAsync(
            requestId,
            copyReq.SandboxId.Trim(),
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
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", session.Name),
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        using (execScope)
        {
            SafeKernelHandle? callerPrimaryToken = null;
            _ = PipeSecurityHelper.TryOpenVerifiedCallerPrimaryToken(caller, out callerPrimaryToken);

            try
            {
                string? callerUserProfile = PipeSecurityHelper.TryResolveCallerUserProfileDirectory(caller);
                IReadOnlyList<string> excludedPrefixes = GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(
                    session.Template,
                    session.BaseImage);

                return direction == CopyDirections.ToSandbox
                    ? await CopyHostToSandboxAsync(
                        requestId,
                        session,
                        copyReq,
                        caller,
                        callerPrimaryToken,
                        callerUserProfile,
                        excludedPrefixes,
                        execScope.Token).ConfigureAwait(false)
                    : await CopySandboxToHostAsync(
                        requestId,
                        session,
                        copyReq,
                        caller,
                        callerPrimaryToken,
                        callerUserProfile,
                        excludedPrefixes,
                        execScope.Token).ConfigureAwait(false);
            }
            catch (GuestControlErrorException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: ex.ErrorCode ?? IpcErrorCodes.PreconditionFailed);
            }
            catch (HostWriteDestinationExistsException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.CopyDestinationExists", ex.DestinationPath),
                    ErrorCode: IpcErrorCodes.Conflict);
            }
            catch (UnauthorizedAccessException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.AccessDenied);
            }
            catch (FileNotFoundException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.NotFound);
            }
            catch (DirectoryNotFoundException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.NotFound);
            }
            catch (ArgumentException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.InvalidArgument);
            }
            finally
            {
                callerPrimaryToken?.Dispose();
            }
        }
    }

    private async Task<IpcResponse> CopyHostToSandboxAsync(
        string requestId,
        ActiveSandboxSession session,
        CopySandboxFilesRequest copyReq,
        CallerIdentityInfo caller,
        SafeKernelHandle? callerPrimaryToken,
        string? callerUserProfile,
        IReadOnlyList<string> excludedPrefixes,
        CancellationToken cancellationToken)
    {
        long startedAt = Stopwatch.GetTimestamp();
        int effectiveMaxMb = Math.Clamp(copyReq.MaxTotalMb > 0 ? copyReq.MaxTotalMb : 256, 1, MaxCopyMbLimit);
        long maxTotalBytes = (long)effectiveMaxMb * 1024L * 1024L;
        string normalizedHostSource = PipeSecurityHelper.ValidateCallerHostPathSyntax(copyReq.SourcePath);

        if (!PipeSecurityHelper.TryInspectLocalPathNoReparseAsCaller(
                caller,
                normalizedHostSource,
                out bool hostExists,
                out bool hostIsDirectory,
                out bool hostIsReparsePoint,
                out string? canonicalHostSource,
                out int win32Err,
                callerPrimaryToken))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Could not access host source '{normalizedHostSource}' (Win32 error {win32Err}).",
                ErrorCode: win32Err == 5 ? IpcErrorCodes.AccessDenied : IpcErrorCodes.PreconditionFailed);
        }

        if (!hostExists)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TargetNotFound", normalizedHostSource),
                ErrorCode: IpcErrorCodes.NotFound);
        }

        if (hostIsReparsePoint)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Host path '{normalizedHostSource}' is a symbolic link or junction and cannot be copied.",
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        string effectiveHostSource = canonicalHostSource ?? normalizedHostSource;
        HostPathPolicyEvaluation sourcePolicy = HostPathMappingPolicy.Evaluate(
            effectiveHostSource,
            isFile: !hostIsDirectory,
            FileDeliveryMode.Copy,
            _configStore.DataRootPath,
            callerUserProfilePath: callerUserProfile);
        if (sourcePolicy.IsBlocked)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: sourcePolicy.Message ?? $"Host path '{effectiveHostSource}' is blocked.",
                ErrorCode: sourcePolicy.ErrorCode ?? IpcErrorCodes.SensitivePathBlocked);
        }

        GuestControlResponse inspectResp = await _guestControlClient.InspectGuestPathAsync(
            session.RuntimeVmId,
            copyReq.DestinationPath,
            enumerateChildren: false,
            maxDepth: 1,
            maxEntries: 1,
            excludedPrefixes,
            cancellationToken).ConfigureAwait(false);
        if (!inspectResp.Success || inspectResp.PathInspect is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: inspectResp.ErrorMessage ?? SandvisorLocalizer.Format("ServiceErr.CopyGuestPathBlocked", copyReq.DestinationPath),
                ErrorCode: inspectResp.ErrorCode ?? IpcErrorCodes.AccessDenied);
        }

        GuestPathInspectResult guestDestInspect = inspectResp.PathInspect;
        if (guestDestInspect.Exists && guestDestInspect.IsReparsePoint)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Sandbox destination '{guestDestInspect.ResolvedPath}' is a symbolic link or reparse point.",
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        long? guestFreeBytes = await _guestControlClient
            .TryGetGuestVolumeFreeBytesAsync(session.RuntimeVmId, guestDestInspect.ResolvedPath, cancellationToken)
            .ConfigureAwait(false);

        if (!hostIsDirectory)
        {
            // Single-file Host -> Sandbox upload.
            (SafeFileHandle hostHandle, string pinnedFinalPath, long fileLength, DateTime lastWriteUtc, _, _) =
                PipeSecurityHelper.OpenPinnedReadOnlyFileHandleNoReparseAsCaller(caller, effectiveHostSource, callerPrimaryToken);

            await using var hostFileStream = new FileStream(hostHandle, FileAccess.Read, bufferSize: 65536, isAsync: hostHandle.IsAsync);
            HostPathPolicyEvaluation pinnedPolicy = HostPathMappingPolicy.Evaluate(
                pinnedFinalPath,
                isFile: true,
                FileDeliveryMode.Copy,
                _configStore.DataRootPath,
                callerUserProfilePath: callerUserProfile);
            if (pinnedPolicy.IsBlocked)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: pinnedPolicy.Message ?? $"Host path '{pinnedFinalPath}' is blocked.",
                    ErrorCode: pinnedPolicy.ErrorCode ?? IpcErrorCodes.SensitivePathBlocked);
            }

            if (fileLength > maxTotalBytes)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format(
                        "ServiceErr.CopyLimitExceeded",
                        pinnedFinalPath,
                        effectiveMaxMb),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            string finalGuestDest = guestDestInspect.Exists && guestDestInspect.IsDirectory
                ? Path.Combine(guestDestInspect.ResolvedPath, Path.GetFileName(pinnedFinalPath))
                : guestDestInspect.ResolvedPath;

            if (guestDestInspect.Exists && !guestDestInspect.IsDirectory && !copyReq.Overwrite)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.CopyDestinationExists", finalGuestDest),
                    ErrorCode: IpcErrorCodes.Conflict);
            }

            if (guestFreeBytes.HasValue && fileLength + GuestFreeSpaceReserveBytes > guestFreeBytes.Value)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format(
                        "ServiceErr.CopyInsufficientGuestSpace",
                        session.Name,
                        Path.GetFileName(pinnedFinalPath),
                        FormatHumanBytes(fileLength + GuestFreeSpaceReserveBytes),
                        FormatHumanBytes(guestFreeBytes.Value)),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            await using Stream guestStream = await _guestControlClient
                .OpenAuthenticatedControlStreamAsync(session.RuntimeVmId, cancellationToken)
                .ConfigureAwait(false);

            (string writtenGuestPath, long bytesWritten, string sha256) = await _guestControlClient
                .SendPinnedFileOverStreamWithGuardsAsync(
                    guestStream,
                    hostFileStream,
                    finalGuestDest,
                    failIfExists: !copyReq.Overwrite,
                    grantUserAccess: true,
                    excludedPrefixes,
                    lastWriteUtc.Ticks,
                    maxBytes: maxTotalBytes,
                    cancellationToken: cancellationToken).ConfigureAwait(false);

            _telemetryCoordinator.RecordCopiedInFiles(
                session.SandboxId,
                session.Name,
                session.OwnerSid,
                [new CopiedInBaselineFile(writtenGuestPath, bytesWritten, lastWriteUtc)]);
            session.RecordDeliveredDropPath(writtenGuestPath);

            long elapsedMs = (long)Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                CopySandboxFiles: new CopySandboxFilesResponse(
                    SandboxId: session.SandboxId,
                    SandboxName: session.Name,
                    Direction: CopyDirections.ToSandbox,
                    SourcePath: pinnedFinalPath,
                    DestinationPath: writtenGuestPath,
                    IsDirectory: false,
                    FilesCopied: 1,
                    DirectoriesCreated: 0,
                    BytesTransferred: bytesWritten,
                    SkippedReparsePoints: 0,
                    Sha256: sha256,
                    DurationMs: elapsedMs));
        }

        // Directory Host -> Sandbox upload.
        if (guestDestInspect.Exists && !guestDestInspect.IsDirectory)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.CopyTypeMismatch", guestDestInspect.ResolvedPath),
                ErrorCode: IpcErrorCodes.Conflict);
        }

        (SafeFileHandle rootDirHandle, string pinnedHostDir) = PipeSecurityHelper.OpenDirectoryHandleLockedNoReparseAsCaller(
            caller,
            effectiveHostSource,
            requireWriteAccess: false,
            callerPrimaryToken);

        using (rootDirHandle)
        {
            HostPathPolicyEvaluation dirPolicy = HostPathMappingPolicy.Evaluate(
                pinnedHostDir,
                isFile: false,
                FileDeliveryMode.Copy,
                _configStore.DataRootPath,
                callerUserProfilePath: callerUserProfile);
            if (dirPolicy.IsBlocked)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: dirPolicy.Message ?? $"Host directory '{pinnedHostDir}' is blocked.",
                    ErrorCode: dirPolicy.ErrorCode ?? IpcErrorCodes.SensitivePathBlocked);
            }

            (List<string> relativeDirs, List<(string HostPath, string RelativePath, long SizeBytes)> files, int skippedReparse, long plannedTotalBytes) =
                EnumerateHostDirectorySafeAsCaller(caller, callerPrimaryToken, pinnedHostDir);

            if (plannedTotalBytes > maxTotalBytes)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format(
                        "ServiceErr.CopyLimitExceeded",
                        pinnedHostDir,
                        effectiveMaxMb),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (guestFreeBytes.HasValue && plannedTotalBytes + GuestFreeSpaceReserveBytes > guestFreeBytes.Value)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format(
                        "ServiceErr.CopyInsufficientGuestSpace",
                        session.Name,
                        Path.GetFileName(pinnedHostDir),
                        FormatHumanBytes(plannedTotalBytes + GuestFreeSpaceReserveBytes),
                        FormatHumanBytes(guestFreeBytes.Value)),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            bool createdGuestRoot = !guestDestInspect.Exists;
            string guestRootPath = guestDestInspect.ResolvedPath;
            int filesCopied = 0;
            long bytesTransferred = 0;
            var baselineFiles = new List<CopiedInBaselineFile>(files.Count);
            var warnings = new List<string>();
            if (skippedReparse > 0)
            {
                warnings.Add(string.Create(CultureInfo.InvariantCulture, $"Skipped {skippedReparse} symbolic link/reparse point item(s) on the host."));
            }

            try
            {
                await using Stream guestStream = await _guestControlClient
                    .OpenAuthenticatedControlStreamAsync(session.RuntimeVmId, cancellationToken)
                    .ConfigureAwait(false);

                // Prepare root and relative subdirectories in batches (without altering existing dir ACLs).
                int dirOffset = 0;
                do
                {
                    List<string>? batch = null;
                    if (relativeDirs.Count > 0)
                    {
                        int count = Math.Min(MaxPrepareDirectoryBatch, relativeDirs.Count - dirOffset);
                        batch = relativeDirs.GetRange(dirOffset, count);
                        dirOffset += count;
                    }

                    var prepReq = new GuestControlRequest(
                        RequestId: Guid.NewGuid().ToString("N"),
                        Command: GuestControlCommands.PrepareDirectoryCopy,
                        DestinationPath: guestRootPath,
                        GrantUserAccess: true,
                        SkipAclUpdate: false,
                        RelativeDirectories: batch,
                        RejectReparsePoints: true,
                        ExcludedGuestPrefixes: excludedPrefixes);

                    await IpcFraming.SendAsync(
                        guestStream,
                        prepReq,
                        SandvisorIpcJsonContext.Default.GuestControlRequest,
                        cancellationToken).ConfigureAwait(false);

                    GuestControlResponse? prepResp = await IpcFraming.ReceiveAsync(
                        guestStream,
                        SandvisorIpcJsonContext.Default.GuestControlResponse,
                        cancellationToken).ConfigureAwait(false);

                    if (prepResp is null || !prepResp.Success)
                    {
                        throw new GuestControlErrorException(
                            prepResp?.ErrorCode ?? IpcErrorCodes.PreconditionFailed,
                            prepResp?.ErrorMessage ?? $"Failed to prepare sandbox directory '{guestRootPath}'.");
                    }

                    if (!string.IsNullOrWhiteSpace(prepResp.ResolvedGuestPath))
                    {
                        guestRootPath = prepResp.ResolvedGuestPath;
                    }
                }
                while (dirOffset < relativeDirs.Count);

                for (int i = 0; i < files.Count; i++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    (string hostFilePath, string relPath, _) = files[i];
                    (SafeFileHandle fHandle, string fFinalPath, long fLength, DateTime fLastWriteUtc, _, _) =
                        PipeSecurityHelper.OpenPinnedReadOnlyFileHandleNoReparseAsCaller(caller, hostFilePath, callerPrimaryToken);

                    await using var fStream = new FileStream(fHandle, FileAccess.Read, bufferSize: 65536, isAsync: fHandle.IsAsync);

                    if (!HostPathMappingPolicy.IsSameOrDescendant(fFinalPath, pinnedHostDir))
                    {
                        throw new UnauthorizedAccessException(
                            $"Host file '{hostFilePath}' resolved outside source directory '{pinnedHostDir}'.");
                    }

                    HostPathPolicyEvaluation childPolicy = HostPathMappingPolicy.Evaluate(
                        fFinalPath,
                        isFile: true,
                        FileDeliveryMode.Copy,
                        _configStore.DataRootPath,
                        callerUserProfilePath: callerUserProfile);
                    if (childPolicy.IsBlocked)
                    {
                        throw new GuestControlErrorException(
                            childPolicy.ErrorCode ?? IpcErrorCodes.SensitivePathBlocked,
                            childPolicy.Message ?? $"Host path '{fFinalPath}' is blocked.");
                    }

                    long remainingBudget = maxTotalBytes - bytesTransferred;
                    if (fLength > remainingBudget)
                    {
                        throw new GuestControlErrorException(
                            IpcErrorCodes.PreconditionFailed,
                            SandvisorLocalizer.Format("ServiceErr.CopyLimitExceeded", pinnedHostDir, effectiveMaxMb));
                    }

                    string guestFilePath = Path.Combine(guestRootPath, relPath);

                    (string writtenPath, long writtenBytes, _) = await _guestControlClient
                        .SendPinnedFileOverStreamWithGuardsAsync(
                            guestStream,
                            fStream,
                            guestFilePath,
                            failIfExists: !copyReq.Overwrite,
                            grantUserAccess: true,
                            excludedPrefixes,
                            fLastWriteUtc.Ticks,
                            maxBytes: remainingBudget,
                            cancellationToken: cancellationToken).ConfigureAwait(false);

                    filesCopied++;
                    bytesTransferred += writtenBytes;
                    baselineFiles.Add(new CopiedInBaselineFile(writtenPath, writtenBytes, fLastWriteUtc));
                }
            }
            catch
            {
                // Never delete a pre-existing guest directory on error; only clean up a root created by this cp operation.
                if (createdGuestRoot)
                {
                    try
                    {
                        _ = await _guestControlClient.SendRequestAsync(
                            session.RuntimeVmId,
                            new GuestControlRequest(
                                RequestId: Guid.NewGuid().ToString("N"),
                                Command: GuestControlCommands.CleanupPartialPath,
                                DestinationPath: guestRootPath),
                            TimeSpan.FromSeconds(10),
                            CancellationToken.None).ConfigureAwait(false);
                    }
                    catch (Exception)
                    {
                    }
                }

                throw;
            }

            if (baselineFiles.Count > 0)
            {
                _telemetryCoordinator.RecordCopiedInFiles(
                    session.SandboxId,
                    session.Name,
                    session.OwnerSid,
                    baselineFiles);
            }

            session.RecordDeliveredDropPath(guestRootPath);

            long elapsedMs = (long)Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                CopySandboxFiles: new CopySandboxFilesResponse(
                    SandboxId: session.SandboxId,
                    SandboxName: session.Name,
                    Direction: CopyDirections.ToSandbox,
                    SourcePath: pinnedHostDir,
                    DestinationPath: guestRootPath,
                    IsDirectory: true,
                    FilesCopied: filesCopied,
                    DirectoriesCreated: (createdGuestRoot ? 1 : 0) + relativeDirs.Count,
                    BytesTransferred: bytesTransferred,
                    SkippedReparsePoints: skippedReparse,
                    Sha256: null,
                    DurationMs: elapsedMs,
                    Warnings: warnings.Count > 0 ? warnings : null));
        }
    }

    private async Task<IpcResponse> CopySandboxToHostAsync(
        string requestId,
        ActiveSandboxSession session,
        CopySandboxFilesRequest copyReq,
        CallerIdentityInfo caller,
        SafeKernelHandle? callerPrimaryToken,
        string? callerUserProfile,
        IReadOnlyList<string> excludedPrefixes,
        CancellationToken cancellationToken)
    {
        long startedAt = Stopwatch.GetTimestamp();
        int effectiveMaxMb = Math.Clamp(copyReq.MaxTotalMb > 0 ? copyReq.MaxTotalMb : 256, 1, MaxCopyMbLimit);
        long maxTotalBytes = (long)effectiveMaxMb * 1024L * 1024L;

        string normalizedHostDest = PipeSecurityHelper.ValidateCallerHostPathSyntax(copyReq.DestinationPath);

        GuestControlResponse inspectResp = await _guestControlClient.InspectGuestPathAsync(
            session.RuntimeVmId,
            copyReq.SourcePath,
            enumerateChildren: true,
            maxDepth: MaxCopyDepth,
            maxEntries: MaxCopyEntries,
            excludedPrefixes,
            cancellationToken).ConfigureAwait(false);

        if (!inspectResp.Success || inspectResp.PathInspect is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: inspectResp.ErrorMessage ?? SandvisorLocalizer.Format("ServiceErr.CopyGuestPathBlocked", copyReq.SourcePath),
                ErrorCode: inspectResp.ErrorCode ?? IpcErrorCodes.AccessDenied);
        }

        GuestPathInspectResult guestSource = inspectResp.PathInspect;
        if (!guestSource.Exists)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Sandbox path '{guestSource.ResolvedPath}' was not found.",
                ErrorCode: IpcErrorCodes.NotFound);
        }

        if (guestSource.IsReparsePoint)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Sandbox path '{guestSource.ResolvedPath}' is a symbolic link or reparse point and cannot be copied.",
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        if (!PipeSecurityHelper.TryInspectLocalPathNoReparseAsCaller(
                caller,
                normalizedHostDest,
                out bool hostDestExists,
                out bool hostDestIsDir,
                out bool hostDestIsReparse,
                out string? canonicalHostDest,
                out int hostErr,
                callerPrimaryToken))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Could not inspect host destination '{normalizedHostDest}' (Win32 error {hostErr}).",
                ErrorCode: hostErr == 5 ? IpcErrorCodes.AccessDenied : IpcErrorCodes.PreconditionFailed);
        }

        if (hostDestExists && hostDestIsReparse)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Host destination '{normalizedHostDest}' is a symbolic link or junction, which is not permitted.",
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        void ValidateHostWritePolicy(string canonicalTargetPath)
        {
            HostPathPolicyEvaluation eval = HostPathMappingPolicy.EvaluateHostWriteDestination(
                canonicalTargetPath,
                _configStore.DataRootPath,
                callerUserProfilePath: callerUserProfile);
            if (eval.IsBlocked)
            {
                throw new GuestControlErrorException(
                    eval.ErrorCode ?? IpcErrorCodes.SensitivePathBlocked,
                    eval.Message ?? SandvisorLocalizer.Format("ServiceErr.PathBlockedHostWrite", canonicalTargetPath));
            }
        }

        if (!guestSource.IsDirectory)
        {
            if (guestSource.FileSizeBytes > maxTotalBytes)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.CopyLimitExceeded", guestSource.ResolvedPath, effectiveMaxMb),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            string targetHostFile = hostDestExists && hostDestIsDir
                ? Path.Combine(canonicalHostDest ?? normalizedHostDest, Path.GetFileName(guestSource.ResolvedPath))
                : normalizedHostDest;

            ValidateHostWritePolicy(targetHostFile);
            EnsureHostFreeSpace(targetHostFile, guestSource.FileSizeBytes + HostFreeSpaceReserveBytes, guestSource.ResolvedPath);

            await using SafeCallerWriteFileSession writeSession = PipeSecurityHelper.OpenFileForWriteNoReparseAsCaller(
                caller,
                targetHostFile,
                copyReq.Overwrite,
                ValidateHostWritePolicy,
                callerPrimaryToken);

            await using Stream guestStream = await _guestControlClient
                .OpenAuthenticatedControlStreamAsync(session.RuntimeVmId, cancellationToken)
                .ConfigureAwait(false);

            (long bytesRead, string sha256) = await _guestControlClient.ReadGuestFileOverStreamWithGuardsAsync(
                guestStream,
                guestSource.ResolvedPath,
                writeSession.Stream,
                maxTotalBytes,
                excludedPrefixes,
                cancellationToken).ConfigureAwait(false);

            await writeSession.CommitAsync(lastWriteTimeUtc: null, cancellationToken).ConfigureAwait(false);

            long elapsedMs = (long)Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                CopySandboxFiles: new CopySandboxFilesResponse(
                    SandboxId: session.SandboxId,
                    SandboxName: session.Name,
                    Direction: CopyDirections.FromSandbox,
                    SourcePath: guestSource.ResolvedPath,
                    DestinationPath: writeSession.FinalDestinationPath,
                    IsDirectory: false,
                    FilesCopied: 1,
                    DirectoriesCreated: writeSession.DirectoriesCreated,
                    BytesTransferred: bytesRead,
                    SkippedReparsePoints: 0,
                    Sha256: sha256,
                    DurationMs: elapsedMs));
        }

        // Directory Sandbox -> Host download.
        if (hostDestExists && !hostDestIsDir)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.CopyTypeMismatch", normalizedHostDest),
                ErrorCode: IpcErrorCodes.Conflict);
        }

        ValidateHostWritePolicy(normalizedHostDest);

        IReadOnlyList<GuestPathInspectEntry> entries = guestSource.Entries ?? [];
        long estimatedTotalBytes = 0;
        for (int i = 0; i < entries.Count; i++)
        {
            if (!entries[i].IsDirectory)
            {
                estimatedTotalBytes = checked(estimatedTotalBytes + Math.Max(0L, entries[i].SizeBytes));
                if (estimatedTotalBytes > maxTotalBytes)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.CopyLimitExceeded", guestSource.ResolvedPath, effectiveMaxMb),
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
                }
            }
        }

        EnsureHostFreeSpace(normalizedHostDest, estimatedTotalBytes + HostFreeSpaceReserveBytes, guestSource.ResolvedPath);

        string canonicalDestRoot = PipeSecurityHelper.EnsureDirectoryPathNoReparseAsCaller(
            caller,
            normalizedHostDest,
            out int totalDirsCreated,
            callerPrimaryToken,
            ValidateHostWritePolicy);
        ValidateHostWritePolicy(canonicalDestRoot);

        void ValidateContainedHostWriteTarget(string canonicalCandidate)
        {
            if (!HostPathMappingPolicy.IsSameOrDescendant(canonicalCandidate, canonicalDestRoot))
            {
                throw new UnauthorizedAccessException(
                    $"Host destination path '{canonicalCandidate}' escaped target root '{canonicalDestRoot}'.");
            }

            ValidateHostWritePolicy(canonicalCandidate);
        }

        var warnings = new List<string>();
        if (guestSource.SkippedReparsePoints > 0)
        {
            warnings.Add(string.Create(
                CultureInfo.InvariantCulture,
                $"Skipped {guestSource.SkippedReparsePoints} symbolic link/reparse point item(s) inside the sandbox."));
        }

        if (guestSource.Truncated)
        {
            warnings.Add(string.Create(
                CultureInfo.InvariantCulture,
                $"Directory listing reached safety cap (depth {MaxCopyDepth} or {MaxCopyEntries} items); some entries were omitted."));
        }

        int filesCopied = 0;
        long bytesTransferred = 0;

        await using Stream guestDirStream = await _guestControlClient
            .OpenAuthenticatedControlStreamAsync(session.RuntimeVmId, cancellationToken)
            .ConfigureAwait(false);

        for (int i = 0; i < entries.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            GuestPathInspectEntry entry = entries[i];
            string safeRel = ValidateRelativeEntryPath(entry.RelativePath);
            string hostEntryPath = Path.GetFullPath(Path.Combine(canonicalDestRoot, safeRel));
            if (!HostPathMappingPolicy.IsSameOrDescendant(hostEntryPath, canonicalDestRoot))
            {
                throw new UnauthorizedAccessException($"Guest entry '{entry.RelativePath}' escapes host destination directory.");
            }

            if (entry.IsDirectory)
            {
                string createdDir = PipeSecurityHelper.EnsureDirectoryPathNoReparseAsCaller(
                    caller,
                    hostEntryPath,
                    out int createdCount,
                    callerPrimaryToken,
                    ValidateContainedHostWriteTarget);
                ValidateContainedHostWriteTarget(createdDir);
                totalDirsCreated += createdCount;
                continue;
            }

            long remainingBudget = maxTotalBytes - bytesTransferred;
            if (remainingBudget < 0)
            {
                throw new GuestControlErrorException(
                    IpcErrorCodes.PreconditionFailed,
                    SandvisorLocalizer.Format("ServiceErr.CopyLimitExceeded", guestSource.ResolvedPath, effectiveMaxMb));
            }

            await using SafeCallerWriteFileSession fileSession = PipeSecurityHelper.OpenFileForWriteNoReparseAsCaller(
                caller,
                hostEntryPath,
                copyReq.Overwrite,
                ValidateContainedHostWriteTarget,
                callerPrimaryToken);
            totalDirsCreated += fileSession.DirectoriesCreated;

            string guestEntryPath = Path.Combine(guestSource.ResolvedPath, safeRel);
            (long readBytes, _) = await _guestControlClient.ReadGuestFileOverStreamWithGuardsAsync(
                guestDirStream,
                guestEntryPath,
                fileSession.Stream,
                remainingBudget,
                excludedPrefixes,
                cancellationToken).ConfigureAwait(false);

            DateTime? lastWriteUtc = entry.LastWriteTimeUtcTicks > 0
                ? new DateTime(entry.LastWriteTimeUtcTicks, DateTimeKind.Utc)
                : null;
            await fileSession.CommitAsync(lastWriteUtc, cancellationToken).ConfigureAwait(false);

            filesCopied++;
            bytesTransferred += readBytes;
        }

        long dirElapsedMs = (long)Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            CopySandboxFiles: new CopySandboxFilesResponse(
                SandboxId: session.SandboxId,
                SandboxName: session.Name,
                Direction: CopyDirections.FromSandbox,
                SourcePath: guestSource.ResolvedPath,
                DestinationPath: canonicalDestRoot,
                IsDirectory: true,
                FilesCopied: filesCopied,
                DirectoriesCreated: totalDirsCreated,
                BytesTransferred: bytesTransferred,
                SkippedReparsePoints: guestSource.SkippedReparsePoints,
                Sha256: null,
                DurationMs: dirElapsedMs,
                Warnings: warnings.Count > 0 ? warnings : null));
    }

    private async Task<(ActiveSandboxSession? Session, IpcResponse? ErrorResponse)> TryResolveAuthorizedRunningSessionAsync(
        string requestId,
        string sandboxId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (!ResourceIdValidator.IsValidId(sandboxId))
        {
            return (null, new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.InvalidResourceId", sandboxId),
                ErrorCode: IpcErrorCodes.AccessDenied));
        }

        if (!_runtimeCoordinator.TryGetRunningSession(sandboxId, out ActiveSandboxSession? session) || session is null)
        {
            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? persisted = null;
            for (int i = 0; i < state.Sandboxes.Count; i++)
            {
                if (string.Equals(state.Sandboxes[i].Id, sandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    persisted = state.Sandboxes[i];
                    break;
                }
            }

            if (persisted is not null)
            {
                if (!HostEnvironmentService.IsCallerAuthorizedForResource(caller, persisted.OwnerSid, _isEffectiveAdmin(caller)))
                {
                    return (null, new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Get("ServiceErr.ElevationRequired"),
                        ErrorCode: IpcErrorCodes.ElevationRequired));
                }

                return (null, new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", persisted.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed));
            }

            return (null, new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", sandboxId),
                ErrorCode: IpcErrorCodes.NotFound));
        }

        if (!_runtimeCoordinator.IsAuthorizedForSessionInternal(caller, session))
        {
            if (!_isEffectiveAdmin(caller))
            {
                return (null, new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.ElevationRequired"),
                    ErrorCode: IpcErrorCodes.ElevationRequired));
            }

            return (null, new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.AccessDenied"),
                ErrorCode: IpcErrorCodes.AccessDenied));
        }

        if (session.AgentHealth == GuestAgentHealth.Unresponsive)
        {
            return (null, new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name),
                ErrorCode: IpcErrorCodes.PreconditionFailed));
        }

        return (session, null);
    }

    private async Task<IpcResponse?> EnsureAuthenticatedExecChannelAsync(
        string requestId,
        ActiveSandboxSession session,
        bool requireSessionKey,
        CancellationToken cancellationToken)
    {
        if (requireSessionKey && !_guestControlClient.HasVmSessionKey(session.RuntimeVmId))
        {
            byte[]? bootstrapped = await _guestControlClient
                .TryBootstrapSessionKeyAsync(session.RuntimeVmId, cancellationToken)
                .ConfigureAwait(false);
            if (bootstrapped is null && !_guestControlClient.HasVmSessionKey(session.RuntimeVmId))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestSessionKeyRequired", session.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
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

    private static (List<string> RelativeDirs, List<(string HostPath, string RelativePath, long SizeBytes)> Files, int SkippedReparse, long TotalBytes)
        EnumerateHostDirectorySafeAsCaller(
            CallerIdentityInfo caller,
            SafeKernelHandle? callerPrimaryToken,
            string pinnedHostRootDir)
    {
        return PipeSecurityHelper.RunWithCallerToken(caller, callerPrimaryToken, () =>
        {
            var relDirs = new List<string>();
            var files = new List<(string HostPath, string RelativePath, long SizeBytes)>();
            int skippedReparse = 0;
            long totalBytes = 0;
            int totalEntries = 0;

            var queue = new Queue<(string FullDir, string RelDir, int Depth)>();
            queue.Enqueue((pinnedHostRootDir, string.Empty, 0));

            var options = new EnumerationOptions
            {
                AttributesToSkip = 0,
                IgnoreInaccessible = false,
                RecurseSubdirectories = false,
                ReturnSpecialDirectories = false,
            };

            while (queue.Count > 0)
            {
                (string currentDir, string relDir, int depth) = queue.Dequeue();
                var dirInfo = new DirectoryInfo(currentDir);
                foreach (FileSystemInfo child in dirInfo.EnumerateFileSystemInfos("*", options))
                {
                    if ((child.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        bool inspected = PipeSecurityHelper.TryInspectLocalPathNoReparse(
                            child.FullName,
                            out _,
                            out _,
                            out bool isForbiddenReparse,
                            out _,
                            out _);
                        if (!inspected || isForbiddenReparse)
                        {
                            skippedReparse++;
                            continue;
                        }
                    }

                    totalEntries++;
                    if (totalEntries > MaxCopyEntries)
                    {
                        throw new InvalidOperationException(
                            $"Host directory '{pinnedHostRootDir}' exceeds maximum copy item limit ({MaxCopyEntries} entries).");
                    }

                    string childRel = string.IsNullOrEmpty(relDir)
                        ? child.Name
                        : Path.Combine(relDir, child.Name);

                    if ((child.Attributes & FileAttributes.Directory) != 0)
                    {
                        if (depth + 1 >= MaxCopyDepth)
                        {
                            throw new InvalidOperationException(
                                $"Host directory '{pinnedHostRootDir}' exceeds maximum directory nesting depth ({MaxCopyDepth}).");
                        }

                        relDirs.Add(childRel);
                        queue.Enqueue((child.FullName, childRel, depth + 1));
                    }
                    else
                    {
                        long len = child is FileInfo fi ? fi.Length : 0L;
                        totalBytes = checked(totalBytes + len);
                        files.Add((child.FullName, childRel, len));
                    }
                }
            }

            return (relDirs, files, skippedReparse, totalBytes);
        });
    }

    private static string ValidateRelativeEntryPath(string relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath))
        {
            throw new UnauthorizedAccessException("Guest directory entry path cannot be empty.");
        }

        string trimmed = relativePath.Trim().Replace('/', '\\').TrimStart('\\');
        if (trimmed.Length == 0
            || Path.IsPathRooted(trimmed)
            || trimmed.Contains(':', StringComparison.Ordinal)
            || trimmed.Contains('\0', StringComparison.Ordinal))
        {
            throw new UnauthorizedAccessException($"Guest directory entry '{relativePath}' is invalid.");
        }

        string[] parts = trimmed.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < parts.Length; i++)
        {
            if (parts[i] is "." or "..")
            {
                throw new UnauthorizedAccessException($"Guest directory entry '{relativePath}' contains path traversal.");
            }
        }

        return string.Join('\\', parts);
    }

    private static void EnsureHostFreeSpace(string hostDestinationPath, long requiredBytes, string itemName)
    {
        try
        {
            string? root = Path.GetPathRoot(Path.GetFullPath(hostDestinationPath));
            if (string.IsNullOrWhiteSpace(root))
            {
                return;
            }

            var drive = new DriveInfo(root);
            if (drive.IsReady && drive.AvailableFreeSpace < requiredBytes)
            {
                throw new GuestControlErrorException(
                    IpcErrorCodes.PreconditionFailed,
                    SandvisorLocalizer.Format(
                        "ServiceErr.CopyInsufficientHostSpace",
                        itemName,
                        FormatHumanBytes(requiredBytes),
                        FormatHumanBytes(drive.AvailableFreeSpace)));
            }
        }
        catch (Exception ex) when (ex is ArgumentException or DriveNotFoundException or UnauthorizedAccessException)
        {
        }
    }

    private static string FormatHumanBytes(long bytes)
    {
        if (bytes >= 1024L * 1024 * 1024)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024 * 1024):F1} GB");
        }

        if (bytes >= 1024L * 1024)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024):F1} MB");
        }

        if (bytes >= 1024L)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{bytes / 1024.0:F1} KB");
        }

        return string.Create(CultureInfo.InvariantCulture, $"{bytes} B");
    }

    private static async Task RelayGuestToClientAsync(
        Stream guestStream,
        Stream clientPipe,
        SemaphoreSlim clientWriteLock,
        CancellationToken relayToken)
    {
        try
        {
            while (!relayToken.IsCancellationRequested)
            {
                ExecStreamFrame? frame = await IpcFraming.ReceiveAsync(
                    guestStream,
                    SandvisorIpcJsonContext.Default.ExecStreamFrame,
                    relayToken).ConfigureAwait(false);

                if (frame is null)
                {
                    break;
                }

                await SendFrameSerializedAsync(clientPipe, clientWriteLock, frame, relayToken).ConfigureAwait(false);

                if (string.Equals(frame.Type, ExecStreamFrameTypes.Exited, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(frame.Type, ExecStreamFrameTypes.Error, StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is IOException or EndOfStreamException or ObjectDisposedException or InvalidDataException)
        {
        }
    }

    private static async Task RelayClientToGuestAsync(
        Stream clientPipe,
        Stream guestStream,
        SemaphoreSlim guestWriteLock,
        CancellationToken relayToken)
    {
        try
        {
            while (!relayToken.IsCancellationRequested)
            {
                ExecStreamFrame? frame = await IpcFraming.ReceiveAsync(
                    clientPipe,
                    SandvisorIpcJsonContext.Default.ExecStreamFrame,
                    relayToken).ConfigureAwait(false);

                if (frame is null)
                {
                    await TrySendGuestCancelBestEffortAsync(guestStream, guestWriteLock).ConfigureAwait(false);
                    break;
                }

                if (string.Equals(frame.Type, ExecStreamFrameTypes.Stdin, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(frame.Type, ExecStreamFrameTypes.StdinEof, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(frame.Type, ExecStreamFrameTypes.Cancel, StringComparison.OrdinalIgnoreCase))
                {
                    await SendFrameSerializedAsync(guestStream, guestWriteLock, frame, relayToken).ConfigureAwait(false);
                    if (string.Equals(frame.Type, ExecStreamFrameTypes.Cancel, StringComparison.OrdinalIgnoreCase))
                    {
                        break;
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is IOException or EndOfStreamException or ObjectDisposedException or InvalidDataException)
        {
            await TrySendGuestCancelBestEffortAsync(guestStream, guestWriteLock).ConfigureAwait(false);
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
