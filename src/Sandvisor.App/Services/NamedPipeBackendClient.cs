using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Security.Principal;
using Sandvisor.App.Localization;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.App.Services;

/// <summary>
/// Communicates with <c>Sandvisor.Service</c> over the SID-authenticated Named Pipe
/// using <see cref="TokenImpersonationLevel.Impersonation"/>, <see cref="IpcFraming"/>,
/// and source-generated <see cref="SandvisorIpcJsonContext"/>. Transparently coordinates
/// serialized UAC administrator session leases when an operation returns
/// <see cref="IpcErrorCodes.ElevationRequired"/>.
/// </summary>
public sealed class NamedPipeBackendClient : ISandvisorBackendClient, IDisposable
{
    private const int PipeConnectTimeoutMs = 1200;

    private readonly string _pipeName;
    private readonly Func<CancellationToken, Task<bool>> _requestAdminElevationAsync;
    private readonly SemaphoreSlim _elevationGate = new(1, 1);
    private long _elevationEpoch;
    private volatile bool _isServiceConnected;
    private int _offlineWarningLogged;
    private bool _disposed;

    public event Action<bool>? ConnectionStateChanged;

    public NamedPipeBackendClient(
        string pipeName = SandvisorConstants.PipeName,
        Func<CancellationToken, Task<bool>>? requestAdminElevationAsync = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);

        _pipeName = pipeName;
        _requestAdminElevationAsync = requestAdminElevationAsync ?? AdminElevationHelper.TryRequestAdminSessionAsync;
    }

    public bool IsServiceConnected => _isServiceConnected;

    public async Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(_disposed, this);

        IpcRequest localizedRequest = string.IsNullOrWhiteSpace(request.ClientLanguage)
            ? request with { ClientLanguage = SandvisorLocalizer.EffectiveLanguage }
            : request;

        long elevationEpochBeforeSend = Volatile.Read(ref _elevationEpoch);
        IpcResponse response = await SendCoreAsync(localizedRequest, cancellationToken);

        if (!response.Success
            && string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase)
            && !string.Equals(localizedRequest.Command, IpcCommands.GrantAdminSession, StringComparison.Ordinal)
            && !string.Equals(localizedRequest.Command, IpcCommands.RevokeAdminSession, StringComparison.Ordinal))
        {
            bool elevated = await EnsureAdminSessionForRetryAsync(elevationEpochBeforeSend, cancellationToken);
            if (elevated)
            {
                response = await SendCoreAsync(localizedRequest, cancellationToken);
            }
        }

        return response;
    }

    public async Task<IReadOnlyList<HostVpnAdapterInfo>> EnumerateHostVpnAdaptersAsync(
        CancellationToken cancellationToken = default)
    {
        IpcResponse response = await SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.EnumerateHostVpnAdapters),
            cancellationToken);
        return response.Success && response.HostVpnAdapters is not null
            ? response.HostVpnAdapters
            : [];
    }

    public async Task<bool> RequestAdminSessionAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _elevationGate.WaitAsync(cancellationToken);
        try
        {
            bool granted = await _requestAdminElevationAsync(cancellationToken);
            if (granted)
            {
                Interlocked.Increment(ref _elevationEpoch);
            }

            return granted;
        }
        finally
        {
            _elevationGate.Release();
        }
    }

    public async Task RevokeAdminSessionAsync(CancellationToken cancellationToken = default)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            _ = await SendCoreAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.RevokeAdminSession,
                    ClientLanguage: SandvisorLocalizer.EffectiveLanguage),
                cancellationToken);
        }
        catch (OperationCanceledException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("IPC", "Best-effort RevokeAdminSession IPC failed.", ex);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _elevationGate.Dispose();
    }

    private async Task<bool> EnsureAdminSessionForRetryAsync(
        long observedEpoch,
        CancellationToken cancellationToken)
    {
        await _elevationGate.WaitAsync(cancellationToken);
        try
        {
            if (Volatile.Read(ref _elevationEpoch) != observedEpoch)
            {
                return true;
            }

            bool granted = await _requestAdminElevationAsync(cancellationToken);
            if (granted)
            {
                Interlocked.Increment(ref _elevationEpoch);
            }

            return granted;
        }
        finally
        {
            _elevationGate.Release();
        }
    }

    private async Task<IpcResponse> SendCoreAsync(IpcRequest localizedRequest, CancellationToken cancellationToken)
    {
        long startTimestamp = Stopwatch.GetTimestamp();
        try
        {
            await using var pipe = new NamedPipeClientStream(
                ".",
                _pipeName,
                PipeDirection.InOut,
                PipeOptions.Asynchronous,
                TokenImpersonationLevel.Impersonation);

            await pipe.ConnectAsync(PipeConnectTimeoutMs, cancellationToken);
            await IpcFraming.SendAsync(pipe, localizedRequest, SandvisorIpcJsonContext.Default.IpcRequest, cancellationToken);
            IpcResponse? response = await IpcFraming.ReceiveAsync(
                pipe,
                SandvisorIpcJsonContext.Default.IpcResponse,
                cancellationToken);

            SetConnectionState(true);
            double elapsedMs = Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds;

            if (response is null)
            {
                AppDiagnostics.Warning(
                    "IPC",
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Command '{localizedRequest.Command}' returned null response after {elapsedMs:F1}ms."));
                return new IpcResponse(
                    localizedRequest.RequestId,
                    Success: false,
                    ErrorMessage: Loc.Instance.ServiceEmptyResponse);
            }

            if (response.Success)
            {
                AppDiagnostics.Debug(
                    "IPC",
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Command '{localizedRequest.Command}' succeeded in {elapsedMs:F1}ms."));
            }
            else
            {
                AppDiagnostics.Debug(
                    "IPC",
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Command '{localizedRequest.Command}' returned failure in {elapsedMs:F1}ms: {response.ErrorMessage}"));
            }

            return response;
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException)
        {
            double elapsedMs = Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds;
            bool isRepeatedGetStatusPoll = string.Equals(localizedRequest.Command, IpcCommands.GetStatus, StringComparison.Ordinal)
                && Interlocked.CompareExchange(ref _offlineWarningLogged, 1, 0) != 0;

            SetConnectionState(false);

            if (isRepeatedGetStatusPoll)
            {
                AppDiagnostics.Debug(
                    "IPC",
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Command '{localizedRequest.Command}' failed while service is offline after {elapsedMs:F1}ms: {ex.GetType().Name}: {ex.Message}"));
            }
            else
            {
                AppDiagnostics.Warning(
                    "IPC",
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Command '{localizedRequest.Command}' failed after {elapsedMs:F1}ms because the service pipe is unreachable."),
                    ex);
            }

            return new IpcResponse(
                localizedRequest.RequestId,
                Success: false,
                ErrorMessage: Loc.Instance.ServiceOfflineOperationBlocked);
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            double elapsedMs = Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds;
            AppDiagnostics.Error(
                "IPC",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Unexpected IPC exception for '{localizedRequest.Command}' after {elapsedMs:F1}ms."),
                ex);
            throw;
        }
    }

    private void SetConnectionState(bool connected)
    {
        if (connected)
        {
            Interlocked.Exchange(ref _offlineWarningLogged, 0);
        }

        if (_isServiceConnected == connected)
        {
            return;
        }

        _isServiceConnected = connected;
        AppDiagnostics.Info("IPC", $"Sandvisor.Service connection state changed: connected={connected}.");
        ConnectionStateChanged?.Invoke(connected);
    }
}
