using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Security.Principal;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.Cli.Infrastructure;

internal sealed class CliExecStreamConnection : IAsyncDisposable
{
    private readonly NamedPipeClientStream _pipe;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private int _disposed;

    internal CliExecStreamConnection(NamedPipeClientStream pipe, RunningSandboxInfo? sandbox)
    {
        _pipe = pipe;
        Sandbox = sandbox;
    }

    public RunningSandboxInfo? Sandbox { get; }

    public ValueTask<ExecStreamFrame?> ReceiveFrameAsync(CancellationToken cancellationToken)
    {
        return IpcFraming.ReceiveAsync(
            _pipe,
            SandvisorIpcJsonContext.Default.ExecStreamFrame,
            cancellationToken);
    }

    public async Task SendFrameAsync(ExecStreamFrame frame, CancellationToken cancellationToken)
    {
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await IpcFraming.SendAsync(
                _pipe,
                frame,
                SandvisorIpcJsonContext.Default.ExecStreamFrame,
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _pipe.DisposeAsync().ConfigureAwait(false);
        _writeLock.Dispose();
    }
}

internal sealed class CliIpcClient : IAsyncDisposable
{
    private const string CliLogCategory = "Sandvisor.Cli";
    private const int DefaultConnectTimeoutMs = 5000;
    private static readonly TimeSpan s_defaultCommandTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan s_revokeTimeout = TimeSpan.FromSeconds(2);

    private readonly CliRuntimeEnvironment _env;
    private readonly CliGlobalOptions _globals;
    private readonly CliOutputWriter _output;
    private readonly RollingDiagnosticLogger? _logger;
    private bool _acquiredAdminLease;
    private bool _disposed;

    public CliIpcClient(
        CliRuntimeEnvironment env,
        CliGlobalOptions globals,
        CliOutputWriter output,
        RollingDiagnosticLogger? logger)
    {
        _env = env;
        _globals = globals;
        _output = output;
        _logger = logger;
    }

    public bool HasAcquiredAdminLease => _acquiredAdminLease;

    public async Task<IpcResponse> SendAsync(
        IpcRequest request,
        string commandContext,
        CancellationToken cancellationToken,
        TimeSpan? defaultTimeout = null,
        bool allowUacRetry = true,
        bool ignoreGlobalTimeoutOverride = false,
        TokenImpersonationLevel impersonationLevel = TokenImpersonationLevel.Impersonation)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(_disposed, this);

        IpcRequest englishRequest = request with { ClientLanguage = SandvisorLocalizer.EnglishLanguageCode };
        TimeSpan effectiveTimeout = ignoreGlobalTimeoutOverride
            ? (defaultTimeout ?? s_defaultCommandTimeout)
            : (_globals.TimeoutOverride ?? defaultTimeout ?? s_defaultCommandTimeout);

        IpcResponse response = await SendCoreAsync(
                englishRequest,
                effectiveTimeout,
                commandContext,
                impersonationLevel,
                cancellationToken)
            .ConfigureAwait(false);

        if (!response.Success
            && allowUacRetry
            && string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase)
            && !string.Equals(englishRequest.Command, IpcCommandNames.GrantAdminSession, StringComparison.Ordinal)
            && !string.Equals(englishRequest.Command, IpcCommandNames.RevokeAdminSession, StringComparison.Ordinal)
            && _globals.ShouldRequestUacOnElevationRequired(_env))
        {
            ElevationRequestResult elevation = await RequestElevationAsync(cancellationToken).ConfigureAwait(false);
            if (elevation.Status == ElevationRequestStatus.Granted)
            {
                _acquiredAdminLease = true;
                response = await SendCoreAsync(
                        englishRequest,
                        effectiveTimeout,
                        commandContext,
                        impersonationLevel,
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            else if (elevation.Status == ElevationRequestStatus.Cancelled)
            {
                throw CliException.ElevationRequired(
                    detail: elevation.ErrorMessage,
                    cancelledByUser: true,
                    command: commandContext);
            }
            else
            {
                throw CliException.ElevationRequired(
                    detail: elevation.ErrorMessage ?? response.ErrorMessage,
                    command: commandContext);
            }
        }

        return response;
    }

    public async Task<CliExecStreamConnection> OpenExecStreamAsync(
        IpcRequest request,
        string commandContext,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(_disposed, this);

        IpcRequest englishRequest = request with { ClientLanguage = SandvisorLocalizer.EnglishLanguageCode };

        (CliExecStreamConnection? connection, IpcResponse handshake) = await OpenExecStreamCoreAsync(
            englishRequest,
            commandContext,
            cancellationToken).ConfigureAwait(false);

        if (connection is not null)
        {
            return connection;
        }

        if (string.Equals(handshake.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase)
            && _globals.ShouldRequestUacOnElevationRequired(_env))
        {
            ElevationRequestResult elevation = await RequestElevationAsync(cancellationToken).ConfigureAwait(false);
            if (elevation.Status == ElevationRequestStatus.Granted)
            {
                _acquiredAdminLease = true;
                (connection, handshake) = await OpenExecStreamCoreAsync(
                    englishRequest,
                    commandContext,
                    cancellationToken).ConfigureAwait(false);
                if (connection is not null)
                {
                    return connection;
                }
            }
            else if (elevation.Status == ElevationRequestStatus.Cancelled)
            {
                throw CliException.ElevationRequired(
                    detail: elevation.ErrorMessage,
                    cancelledByUser: true,
                    command: commandContext);
            }
            else
            {
                throw CliException.ElevationRequired(
                    detail: elevation.ErrorMessage ?? handshake.ErrorMessage,
                    command: commandContext);
            }
        }

        throw CliException.FromIpcResponse(handshake, "Failed to start command inside sandbox.", commandContext);
    }

    private async Task<(CliExecStreamConnection? Connection, IpcResponse Handshake)> OpenExecStreamCoreAsync(
        IpcRequest request,
        string commandContext,
        CancellationToken cancellationToken)
    {
        TimeSpan handshakeTimeout = TimeSpan.FromSeconds(30);
        using var timeoutCts = new CancellationTokenSource(handshakeTimeout);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

        var pipe = new NamedPipeClientStream(
            ".",
            _env.PipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Impersonation);

        bool transferred = false;
        try
        {
            try
            {
                await pipe.ConnectAsync(DefaultConnectTimeoutMs, linkedCts.Token).ConfigureAwait(false);
                PipeSecurityHelper.VerifyServerPipeIdentity(pipe, _env.PipeName);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw CliException.Canceled("Command cancelled by user.", command: commandContext);
            }
            catch (OperationCanceledException ex) when (timeoutCts.IsCancellationRequested)
            {
                throw BuildServiceUnavailableException(commandContext, ex);
            }
            catch (Exception ex) when (ex is TimeoutException or IOException or FileNotFoundException)
            {
                throw BuildServiceUnavailableException(commandContext, ex);
            }
            catch (UnauthorizedAccessException ex)
            {
                throw CliException.AccessDenied(
                    IpcErrorCodes.AccessDenied,
                    $"Access denied connecting to Sandvisor service pipe: {ex.Message}",
                    command: commandContext);
            }

            try
            {
                await IpcFraming.SendAsync(pipe, request, SandvisorIpcJsonContext.Default.IpcRequest, linkedCts.Token)
                    .ConfigureAwait(false);
                IpcResponse? handshake = await IpcFraming.ReceiveAsync(
                    pipe,
                    SandvisorIpcJsonContext.Default.IpcResponse,
                    linkedCts.Token).ConfigureAwait(false);

                if (handshake is null)
                {
                    return (null, new IpcResponse(request.RequestId, Success: false, ErrorMessage: "Empty response from Sandvisor service."));
                }

                if (!handshake.Success)
                {
                    return (null, handshake);
                }

                var connection = new CliExecStreamConnection(pipe, handshake.LaunchedSandbox);
                transferred = true;
                return (connection, handshake);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw CliException.Canceled("Command cancelled by user.", command: commandContext);
            }
            catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested)
            {
                throw CliException.Timeout(
                    "Timed out starting command execution in Sandvisor service.",
                    command: commandContext);
            }
            catch (IOException ex)
            {
                throw CliException.ServiceUnavailable(
                    $"Connection to Sandvisor service was interrupted during '{request.Command}': {ex.Message}",
                    hint: "Check 'sandvisor-cli host doctor' or verify that SandvisorService is running.",
                    command: commandContext);
            }
        }
        finally
        {
            if (!transferred)
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    public async Task<bool> TryEnsureAdminLeaseAsync(
        string commandContext,
        CancellationToken cancellationToken)
    {
        if (_env.IsElevatedAdmin || _acquiredAdminLease)
        {
            return true;
        }

        if (!_globals.ShouldRequestUacOnElevationRequired(_env))
        {
            return false;
        }

        ElevationRequestResult elevation = await RequestElevationAsync(cancellationToken).ConfigureAwait(false);
        if (elevation.Status == ElevationRequestStatus.Granted)
        {
            _acquiredAdminLease = true;
            return true;
        }

        if (elevation.Status == ElevationRequestStatus.Cancelled)
        {
            throw CliException.ElevationRequired(
                detail: elevation.ErrorMessage,
                cancelledByUser: true,
                command: commandContext);
        }

        throw CliException.ElevationRequired(
            detail: elevation.ErrorMessage,
            command: commandContext);
    }

    public async Task RevokeLeaseNowAsync()
    {
        if (!_acquiredAdminLease)
        {
            return;
        }

        _acquiredAdminLease = false;
        try
        {
            using var revokeCts = new CancellationTokenSource(s_revokeTimeout);
            var revokeRequest = new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.RevokeAdminSession,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode);

            await using var pipe = new NamedPipeClientStream(
                ".",
                _env.PipeName,
                PipeDirection.InOut,
                PipeOptions.Asynchronous,
                TokenImpersonationLevel.Identification);

            await pipe.ConnectAsync((int)s_revokeTimeout.TotalMilliseconds, revokeCts.Token).ConfigureAwait(false);
            PipeSecurityHelper.VerifyServerPipeIdentity(pipe, _env.PipeName);
            await IpcFraming.SendAsync(pipe, revokeRequest, SandvisorIpcJsonContext.Default.IpcRequest, revokeCts.Token)
                .ConfigureAwait(false);
            _ = await IpcFraming.ReceiveAsync(pipe, SandvisorIpcJsonContext.Default.IpcResponse, revokeCts.Token)
                .ConfigureAwait(false);
            _logger?.Debug(CliLogCategory, "Revoked CLI admin session lease.");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _logger?.Warning(CliLogCategory, "Best-effort RevokeAdminSession cleanup failed.", ex);
        }
    }

    public async Task TryCancelLaunchOperationBestEffortAsync(string operationId)
    {
        if (string.IsNullOrWhiteSpace(operationId))
        {
            return;
        }

        try
        {
            using var cancelCts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var request = new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CancelLaunchOperation,
                OperationId: operationId,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode);

            await using var pipe = new NamedPipeClientStream(
                ".",
                _env.PipeName,
                PipeDirection.InOut,
                PipeOptions.Asynchronous,
                TokenImpersonationLevel.Identification);

            await pipe.ConnectAsync(2000, cancelCts.Token).ConfigureAwait(false);
            PipeSecurityHelper.VerifyServerPipeIdentity(pipe, _env.PipeName);
            await IpcFraming.SendAsync(pipe, request, SandvisorIpcJsonContext.Default.IpcRequest, cancelCts.Token)
                .ConfigureAwait(false);
            _ = await IpcFraming.ReceiveAsync(pipe, SandvisorIpcJsonContext.Default.IpcResponse, cancelCts.Token)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _logger?.Debug(CliLogCategory, $"Best-effort CancelLaunchOperation('{operationId}') failed: {ex.Message}");
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        await RevokeLeaseNowAsync().ConfigureAwait(false);
    }

    private async Task<ElevationRequestResult> RequestElevationAsync(CancellationToken cancellationToken)
    {
        _output.WriteDiagnosticNotice("Administrator privileges required. Requesting Windows UAC elevation...");
        if (_env.ElevationRequester is not null)
        {
            return await _env.ElevationRequester(_env.PipeName, cancellationToken).ConfigureAwait(false);
        }

        return await CliElevationHelper.RequestAdminLeaseForCurrentProcessAsync(_logger, cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task<IpcResponse> SendCoreAsync(
        IpcRequest request,
        TimeSpan timeout,
        string commandContext,
        TokenImpersonationLevel impersonationLevel,
        CancellationToken cancellationToken)
    {
        long startedAt = Stopwatch.GetTimestamp();
        using var timeoutCts = new CancellationTokenSource(timeout);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

        await using var pipe = new NamedPipeClientStream(
            ".",
            _env.PipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            impersonationLevel);

        int connectTimeoutMs = (int)Math.Clamp(timeout.TotalMilliseconds, 500, DefaultConnectTimeoutMs);

        try
        {
            await pipe.ConnectAsync(connectTimeoutMs, linkedCts.Token).ConfigureAwait(false);
            PipeSecurityHelper.VerifyServerPipeIdentity(pipe, _env.PipeName);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw CliException.Canceled("Command cancelled by user.", command: commandContext);
        }
        catch (OperationCanceledException ex) when (timeoutCts.IsCancellationRequested)
        {
            throw BuildServiceUnavailableException(commandContext, ex);
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or FileNotFoundException)
        {
            throw BuildServiceUnavailableException(commandContext, ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw CliException.AccessDenied(
                IpcErrorCodes.AccessDenied,
                $"Access denied connecting to Sandvisor service pipe: {ex.Message}",
                command: commandContext);
        }

        try
        {
            await IpcFraming.SendAsync(pipe, request, SandvisorIpcJsonContext.Default.IpcRequest, linkedCts.Token)
                .ConfigureAwait(false);
            IpcResponse? response = await IpcFraming.ReceiveAsync(
                pipe,
                SandvisorIpcJsonContext.Default.IpcResponse,
                linkedCts.Token).ConfigureAwait(false);

            double elapsedMs = Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
            if (response is null)
            {
                _logger?.Warning(
                    CliLogCategory,
                    string.Create(CultureInfo.InvariantCulture, $"IPC command '{request.Command}' received empty response after {elapsedMs:F1} ms."));
                return new IpcResponse(request.RequestId, Success: false, ErrorMessage: "Empty response from Sandvisor service.");
            }

            _logger?.Debug(
                CliLogCategory,
                string.Create(CultureInfo.InvariantCulture, $"IPC command '{request.Command}' returned success={response.Success} in {elapsedMs:F1} ms."));
            return response;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw CliException.Canceled("Command cancelled by user.", command: commandContext);
        }
        catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested)
        {
            throw CliException.Timeout(
                string.Create(CultureInfo.InvariantCulture, $"IPC command '{request.Command}' timed out after {(int)timeout.TotalSeconds}s."),
                command: commandContext);
        }
        catch (TimeoutException ex)
        {
            throw CliException.Timeout(
                $"IPC command '{request.Command}' timed out: {ex.Message}",
                command: commandContext);
        }
        catch (IOException ex)
        {
            throw CliException.ServiceUnavailable(
                $"Connection to Sandvisor service was interrupted during '{request.Command}': {ex.Message}",
                hint: "Check 'sandvisor-cli host doctor' or verify that SandvisorService is running.",
                command: commandContext);
        }
    }

    private CliException BuildServiceUnavailableException(string commandContext, Exception inner)
    {
        if (!string.Equals(_env.PipeName, SandvisorConstants.PipeName, StringComparison.OrdinalIgnoreCase))
        {
            return CliException.ServiceUnavailable(
                $"Unable to connect to Sandvisor service pipe '{_env.PipeName}': {inner.Message}",
                hint: "Ensure the Sandvisor service is running.",
                command: commandContext);
        }

        string serviceState = HostDiagnosticsSnapshot.QueryWindowsServiceState(SandvisorConstants.ServiceName);
        if (string.Equals(serviceState, "NotInstalled", StringComparison.OrdinalIgnoreCase))
        {
            return CliException.ServiceUnavailable(
                "SandvisorService is not installed on this machine.",
                hint: "Install Sandvisor using Sandvisor-Setup before running service commands.",
                command: commandContext);
        }

        if (string.Equals(serviceState, "Stopped", StringComparison.OrdinalIgnoreCase)
            || string.Equals(serviceState, "StopPending", StringComparison.OrdinalIgnoreCase))
        {
            return CliException.ServiceUnavailable(
                $"SandvisorService is currently {serviceState}.",
                hint: "Start the service from Windows Services (services.msc) or an elevated terminal: sc start SandvisorService",
                command: commandContext);
        }

        return CliException.ServiceUnavailable(
            $"SandvisorService is unreachable (SCM state: {serviceState}).",
            hint: "Run 'sandvisor-cli host doctor' or check service logs under C:\\ProgramData\\Sandvisor\\logs.",
            command: commandContext);
    }
}
