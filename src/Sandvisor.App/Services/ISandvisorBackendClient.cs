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
}
