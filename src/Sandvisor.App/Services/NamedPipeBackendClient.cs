using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Net.NetworkInformation;
using System.Security.Principal;
using Sandvisor.App.Localization;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;

namespace Sandvisor.App.Services;

/// <summary>
/// Communicates with <c>Sandvisor.Service</c> over the SID-authenticated Named Pipe
/// using <see cref="IpcFraming"/> and source-generated <see cref="SandvisorIpcJsonContext"/>.
/// When the Windows Service is offline, allows read preview of persisted configuration and
/// global settings updates via <see cref="SandvisorConfigStore"/> while strictly rejecting all
/// VM, sandbox create/delete, disk, and build operations so offline actions never orphan VHDXs
/// or corrupt <c>config.json</c>.
/// </summary>
public sealed class NamedPipeBackendClient : ISandvisorBackendClient, IDisposable
{
    private const int PipeConnectTimeoutMs = 1200;

    private readonly string _pipeName;
    private readonly SandvisorConfigStore _localStore;
    private volatile bool _isServiceConnected;
    private int _offlineWarningLogged;
    private bool _disposed;

    public event Action<bool>? ConnectionStateChanged;

    public NamedPipeBackendClient(
        string pipeName = SandvisorConstants.PipeName,
        string? localDataRootPath = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);

        _pipeName = pipeName;
        _localStore = new SandvisorConfigStore(localDataRootPath ?? SandvisorConstants.DefaultDataRoot);
    }

    public bool IsServiceConnected => _isServiceConnected;

    public async Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(_disposed, this);

        IpcRequest localizedRequest = string.IsNullOrWhiteSpace(request.ClientLanguage)
            ? request with { ClientLanguage = SandvisorLocalizer.EffectiveLanguage }
            : request;

        long startTimestamp = Stopwatch.GetTimestamp();
        try
        {
            await using var pipe = new NamedPipeClientStream(
                ".",
                _pipeName,
                PipeDirection.InOut,
                PipeOptions.Asynchronous,
                TokenImpersonationLevel.Identification);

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
                        $"Command '{localizedRequest.Command}' fell back to offline mode after {elapsedMs:F1}ms: {ex.GetType().Name}: {ex.Message}"));
            }
            else
            {
                AppDiagnostics.Warning(
                    "IPC",
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Command '{localizedRequest.Command}' failed after {elapsedMs:F1}ms; using offline handler."),
                    ex);
            }

            return await HandleOfflinePreviewAsync(localizedRequest, cancellationToken);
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

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _localStore.Dispose();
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

    private async Task<IpcResponse> HandleOfflinePreviewAsync(
        IpcRequest request,
        CancellationToken cancellationToken)
    {
        try
        {
            return request.Command switch
            {
                IpcCommands.GetStatus => await HandleOfflineGetStatusAsync(request.RequestId, cancellationToken),
                IpcCommands.UpdateSettings => await HandleOfflineUpdateSettingsAsync(request, cancellationToken),
                IpcCommands.UpdateNetworkAcl => await HandleOfflineUpdateNetworkAclAsync(request, cancellationToken),
                IpcCommands.EnumerateHostAdapters => new IpcResponse(
                    request.RequestId,
                    Success: true,
                    HostNetworkAdapters: []),
                IpcCommands.EnumerateHostVpnAdapters => new IpcResponse(
                    request.RequestId,
                    Success: true,
                    HostVpnAdapters: EnumerateHostVpnAdaptersSafe()),
                _ => new IpcResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: Loc.Instance.ServiceOfflineOperationBlocked),
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or KeyNotFoundException)
        {
            AppDiagnostics.Error("IPC", $"Offline handler failed for command '{request.Command}'.", ex);
            return new IpcResponse(request.RequestId, Success: false, ErrorMessage: ex.Message);
        }
    }

    private async Task<IpcResponse> HandleOfflineGetStatusAsync(
        string requestId,
        CancellationToken cancellationToken)
    {
        SandvisorStateDocument state = await LoadStateReadSafeAsync(cancellationToken);
        IReadOnlyList<HostGpuDeviceInfo> hostGpus = EnumerateHostGpusSafe();
        var standby = new WarmStandbyStatus(
            Enabled: state.Settings.EnableWarmStandby,
            Ready: false,
            TemplateId: state.Settings.DefaultTemplateId,
            TemplateName: null,
            ComputeSystemId: null,
            EstimatedMemoryMb: 0);

        return new IpcResponse(
            requestId,
            Success: true,
            State: state,
            RunningSandboxes: [],
            StandbyStatus: standby,
            HostGpus: hostGpus);
    }

    private async Task<IpcResponse> HandleOfflineUpdateSettingsAsync(
        IpcRequest request,
        CancellationToken cancellationToken)
    {
        if (request.Settings is null)
        {
            return new IpcResponse(request.RequestId, Success: false, ErrorMessage: Loc.Instance.ServiceMissingSettingsPayload);
        }

        await _localStore.UpdateSettingsAsync(request.Settings, cancellationToken);
        SandvisorStateDocument state = await _localStore.GetStateAsync(cancellationToken);
        return new IpcResponse(request.RequestId, Success: true, State: state);
    }

    private async Task<IpcResponse> HandleOfflineUpdateNetworkAclAsync(
        IpcRequest request,
        CancellationToken cancellationToken)
    {
        if (request.UpdateNetworkAcl is null)
        {
            return new IpcResponse(request.RequestId, Success: false, ErrorMessage: Loc.Instance.ServiceMissingNetworkAclPayload);
        }

        SandboxProfile updated = await _localStore.UpdateSandboxAsync(
            request.UpdateNetworkAcl.SandboxId,
            existing => existing with { Network = request.UpdateNetworkAcl.Network },
            cancellationToken);

        SandvisorStateDocument state = await _localStore.GetStateAsync(cancellationToken);
        return new IpcResponse(request.RequestId, Success: true, State: state, Sandbox: updated);
    }

    private async Task<SandvisorStateDocument> LoadStateReadSafeAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await _localStore.ReloadAsync(cancellationToken);
        }
        catch (UnauthorizedAccessException)
        {
            return new SandvisorStateDocument(
                SchemaVersion: SandvisorConfigStore.CurrentSchemaVersion,
                Settings: new SandvisorGlobalSettings(SandvisorConstants.DefaultDataRoot),
                BaseImages: [],
                Templates: [],
                Sandboxes: []);
        }
    }

    private static IReadOnlyList<HostGpuDeviceInfo> EnumerateHostGpusSafe()
    {
        try
        {
            return GpuDiscovery.EnumeratePartitionableGpus();
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or InvalidOperationException)
        {
            return [];
        }
    }

    private static IReadOnlyList<HostVpnAdapterInfo> EnumerateHostVpnAdaptersSafe()
    {
        try
        {
            return HostVpnAdapterDiscovery.EnumerateHostVpnAdapters();
        }
        catch (Exception ex) when (ex is NetworkInformationException or Win32Exception or DllNotFoundException or EntryPointNotFoundException or InvalidOperationException)
        {
            return [];
        }
    }
}
