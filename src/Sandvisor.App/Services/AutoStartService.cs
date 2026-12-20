using Sandvisor.Core.Shell;

namespace Sandvisor.App.Services;

public sealed class AutoStartService : IAutoStartService
{
    public bool IsEnabled() => AutoStartRegistryHelper.IsEnabled();

    public void SetEnabled(bool enabled, string installDirectory) =>
        AutoStartRegistryHelper.SetEnabled(enabled, installDirectory);
}
