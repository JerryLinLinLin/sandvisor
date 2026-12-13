using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;

namespace Sandvisor.App.Services;

/// <summary>
/// Requests a time-limited administrator session lease for the current UI process
/// by launching the sibling <c>sandvisor-cli.exe</c> helper with UAC elevation (<c>runas</c>).
/// </summary>
public static class AdminElevationHelper
{
    private const int ErrorCancelled = 1223;
    private const string CliExecutableName = "sandvisor-cli.exe";

    public static async Task<bool> TryRequestAdminSessionAsync(CancellationToken cancellationToken = default)
    {
        string cliPath = Path.Combine(AppContext.BaseDirectory, CliExecutableName);
        if (!File.Exists(cliPath))
        {
            AppDiagnostics.Warning("Elevation", $"Administrator elevation helper was not found at '{cliPath}'.");
            return false;
        }

        var startInfo = new ProcessStartInfo
        {
            FileName = cliPath,
            Arguments = string.Create(CultureInfo.InvariantCulture, $"--grant-admin-session {Environment.ProcessId}"),
            UseShellExecute = true,
            Verb = "runas",
            WindowStyle = ProcessWindowStyle.Hidden,
        };

        try
        {
            using Process? process = Process.Start(startInfo);
            if (process is null)
            {
                AppDiagnostics.Warning("Elevation", "Failed to start elevated administrator session helper process.");
                return false;
            }

            await process.WaitForExitAsync(cancellationToken);
            bool granted = process.ExitCode == 0;
            AppDiagnostics.Info(
                "Elevation",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Elevated administrator session helper exited with code {process.ExitCode} (granted={granted})."));
            return granted;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorCancelled)
        {
            AppDiagnostics.Info("Elevation", "Administrator elevation prompt was cancelled by the user.");
            return false;
        }
        catch (Win32Exception ex)
        {
            AppDiagnostics.Warning("Elevation", $"Administrator elevation helper failed with Win32 error {ex.NativeErrorCode}.", ex);
            return false;
        }
        catch (InvalidOperationException ex)
        {
            AppDiagnostics.Warning("Elevation", "Administrator elevation helper failed to start.", ex);
            return false;
        }
    }
}
