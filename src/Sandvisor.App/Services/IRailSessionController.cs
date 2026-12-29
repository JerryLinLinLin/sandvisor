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

    Task<bool> FocusSandboxWindowsAsync(string sandboxId, CancellationToken cancellationToken = default) =>
        Task.FromResult(false);

    int GetTrackedWindowCount(string sandboxId);

    void SetDebugLoggingEnabled(bool enabled)
    {
    }

    Task ReconcileRunningSandboxesAsync(IReadOnlySet<string> activeSandboxIds) => Task.CompletedTask;

    Task ReconcileRunningSandboxesAsync(IReadOnlySet<string> activeSandboxIds, bool includeMaintenance) =>
        ReconcileRunningSandboxesAsync(activeSandboxIds);

    Task ReconcileRunningSandboxesAsync(
        IReadOnlyList<RunningSandboxInfo> runningSandboxes,
        bool includeMaintenance,
        bool hasRestartingTemplateMaintenance = false,
        bool hasActiveTemplateMaintenance = false)
    {
        var activeIds = new HashSet<string>(runningSandboxes.Count, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            if (runningSandboxes[i].State != SandboxInstanceState.Restarting)
            {
                activeIds.Add(runningSandboxes[i].SandboxId);
            }
        }

        return ReconcileRunningSandboxesAsync(activeIds, includeMaintenance);
    }
}
