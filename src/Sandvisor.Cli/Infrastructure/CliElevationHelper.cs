using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using Sandvisor.Core.Diagnostics;

namespace Sandvisor.Cli.Infrastructure;

internal static class CliElevationHelper
{
    private const int ErrorCancelled = 1223;
    private const string CliLogCategory = "Sandvisor.Cli";

    public static async Task<ElevationRequestResult> RequestAdminLeaseForCurrentProcessAsync(
        RollingDiagnosticLogger? logger,
        CancellationToken cancellationToken)
    {
        string? cliPath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(cliPath) || !File.Exists(cliPath))
        {
            string fallback = Path.Combine(AppContext.BaseDirectory, "sandvisor-cli.exe");
            cliPath = File.Exists(fallback) ? fallback : null;
        }

        if (cliPath is null)
        {
            return new ElevationRequestResult(
                ElevationRequestStatus.Failed,
                "Unable to locate sandvisor-cli.exe to request Windows UAC elevation.");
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
                return new ElevationRequestResult(
                    ElevationRequestStatus.Failed,
                    "Failed to start elevated Windows UAC helper process.");
            }

            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            if (process.ExitCode == 0)
            {
                logger?.Info(CliLogCategory, $"UAC elevation granted admin lease for CLI PID {Environment.ProcessId}.");
                return new ElevationRequestResult(ElevationRequestStatus.Granted);
            }

            logger?.Warning(
                CliLogCategory,
                string.Create(CultureInfo.InvariantCulture, $"Elevated UAC helper exited with code {process.ExitCode}."));
            return new ElevationRequestResult(
                ElevationRequestStatus.Failed,
                string.Create(CultureInfo.InvariantCulture, $"Elevation helper exited with code {process.ExitCode}."));
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorCancelled)
        {
            logger?.Info(CliLogCategory, "Windows UAC elevation prompt was cancelled by the user.");
            return new ElevationRequestResult(
                ElevationRequestStatus.Cancelled,
                "Elevation was cancelled by the user.");
        }
        catch (Win32Exception ex)
        {
            logger?.Warning(CliLogCategory, $"Windows UAC elevation failed with Win32 error {ex.NativeErrorCode}.", ex);
            return new ElevationRequestResult(
                ElevationRequestStatus.Failed,
                $"Windows UAC elevation failed (Win32 error {ex.NativeErrorCode}): {ex.Message}");
        }
        catch (InvalidOperationException ex)
        {
            logger?.Warning(CliLogCategory, "Windows UAC elevation failed to start.", ex);
            return new ElevationRequestResult(ElevationRequestStatus.Failed, ex.Message);
        }
    }
}
