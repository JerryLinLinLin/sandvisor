using Sandvisor.Core.Models;

namespace Sandvisor.App.Services;

public interface IRailSessionController : IDisposable
{
    event Action<string, int>? WindowCountChanged;

    event Action<string, string>? SessionError;

    event Action<string, int, int>? SessionDisconnected;

    Task ConnectAndLaunchAsync(
        RunningSandboxInfo sandbox,
        DeviceRedirectionSettings redirection,
        string? guestExecutablePath,
        string? guestFilePath,
        string? guestWorkingDirectory,
        string? arguments,
        CancellationToken cancellationToken = default);

    Task ConnectAndLaunchAsync(
        RunningSandboxInfo sandbox,
        DeviceRedirectionSettings redirection,
        string? guestExecutablePath,
        string? guestFilePath,
        string? guestWorkingDirectory,
        string? arguments,
        int gracePeriodSeconds,
        CancellationToken cancellationToken = default) =>
        ConnectAndLaunchAsync(
            sandbox,
            redirection,
            guestExecutablePath,
            guestFilePath,
            guestWorkingDirectory,
            arguments,
            cancellationToken);

    Task DisconnectSandboxAsync(string sandboxId);

    void UpdateBorderColor(string sandboxId, string accentColorHex, string? sandboxLabel = null);

    int GetTrackedWindowCount(string sandboxId);

    void SetDebugLoggingEnabled(bool enabled)
    {
    }

    Task ReconcileRunningSandboxesAsync(IReadOnlySet<string> activeSandboxIds) => Task.CompletedTask;

    Task ReconcileRunningSandboxesAsync(IReadOnlySet<string> activeSandboxIds, bool includeMaintenance) =>
        ReconcileRunningSandboxesAsync(activeSandboxIds);
}
