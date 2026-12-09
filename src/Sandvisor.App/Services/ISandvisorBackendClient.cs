using Sandvisor.Core.Models;

namespace Sandvisor.App.Services;

public interface ISandvisorBackendClient
{
    event Action<bool>? ConnectionStateChanged;

    bool IsServiceConnected { get; }

    Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken = default);
}
