namespace Sandvisor.App.Services;

public interface IAutoStartService
{
    bool IsEnabled();

    void SetEnabled(bool enabled, string installDirectory);
}
