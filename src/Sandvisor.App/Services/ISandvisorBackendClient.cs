using Sandvisor.Core.Models;

namespace Sandvisor.App.Services;

public interface ISandvisorBackendClient
{
    event Action<bool>? ConnectionStateChanged;

    bool IsServiceConnected { get; }

    Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken = default);

    async Task<IReadOnlyList<HostVpnAdapterInfo>> EnumerateHostVpnAdaptersAsync(
        CancellationToken cancellationToken = default)
    {
        IpcResponse response = await SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.EnumerateHostVpnAdapters),
            cancellationToken);
        return response.Success && response.HostVpnAdapters is not null
            ? response.HostVpnAdapters
            : [];
    }

    Task<bool> RequestAdminSessionAsync(CancellationToken cancellationToken = default);

    Task RevokeAdminSessionAsync(CancellationToken cancellationToken = default);

    Task<IpcResponse> CancelLaunchOperationAsync(string operationId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(operationId);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.CancelLaunchOperation,
                OperationId: operationId),
            cancellationToken);
    }

    Task<IpcResponse> UnmountSessionShareAsync(
        string sandboxId,
        string shareId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentException.ThrowIfNullOrWhiteSpace(shareId);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.UnmountSessionShare,
                SandboxId: sandboxId,
                ShareId: shareId),
            cancellationToken);
    }
}
