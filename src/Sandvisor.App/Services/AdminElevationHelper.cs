using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.App.Services;

/// <summary>
/// Coordinates time-limited administrator session leases by elevating <c>Sandvisor.App.exe</c>
/// (<c>WinExe</c>) with Windows UAC (<c>runas</c>) and dispatching <c>GrantAdminSession</c>
/// over the verified service Named Pipe using <see cref="TokenImpersonationLevel.Identification"/>.
/// Using the <c>WinExe</c> host instead of the console CLI avoids allocating an elevated
/// console host or flashing Windows Terminal on Windows 11.
/// </summary>
public static class AdminElevationHelper
{
    public const string GrantAdminSessionFlag = "--grant-admin-session";

    internal const int ExitCodeSuccess = 0;
    internal const int ExitCodeUsageError = 2;
    internal const int ExitCodeAccessDenied = 5;

    private const int ErrorCancelled = 1223;
    private const int PipeConnectTimeoutMs = 5000;
    private const string AppExecutableName = "Sandvisor.App.exe";

    private static readonly TimeSpan s_grantOperationTimeout = TimeSpan.FromSeconds(15);

    public static bool IsGrantAdminSessionCommandLine(IReadOnlyList<string> args)
    {
        ArgumentNullException.ThrowIfNull(args);

        return args.Count > 0
            && string.Equals(args[0], GrantAdminSessionFlag, StringComparison.Ordinal);
    }

    public static async Task<bool> TryRequestAdminSessionAsync(CancellationToken cancellationToken = default)
    {
        string? appPath = ResolveAppExecutablePath();
        if (appPath is null)
        {
            AppDiagnostics.Warning(
                "Elevation",
                $"Administrator elevation helper '{AppExecutableName}' was not found in '{AppContext.BaseDirectory}'.");
            return false;
        }

        var startInfo = new ProcessStartInfo
        {
            FileName = appPath,
            Arguments = string.Create(CultureInfo.InvariantCulture, $"{GrantAdminSessionFlag} {Environment.ProcessId}"),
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
            bool granted = process.ExitCode == ExitCodeSuccess;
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

    internal static int RunGrantAdminSession(IReadOnlyList<string> args)
    {
        return RunGrantAdminSessionAsync(args, SandvisorConstants.PipeName, CancellationToken.None)
            .GetAwaiter()
            .GetResult();
    }

    internal static async Task<int> RunGrantAdminSessionAsync(
        IReadOnlyList<string> args,
        string pipeName = SandvisorConstants.PipeName,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);

        if (args.Count != 2
            || !string.Equals(args[0], GrantAdminSessionFlag, StringComparison.Ordinal)
            || !int.TryParse(args[1].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int targetPid)
            || targetPid <= 0)
        {
            return ExitCodeUsageError;
        }

        using var timeoutCts = new CancellationTokenSource(s_grantOperationTimeout);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

        // Downgrade pipe impersonation to Identification so an elevated UAC helper never exposes
        // an impersonable administrator token on the named pipe, and verify server identity first.
        await using var pipe = new NamedPipeClientStream(
            ".",
            pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);

        try
        {
            await pipe.ConnectAsync(PipeConnectTimeoutMs, linkedCts.Token).ConfigureAwait(false);
            PipeSecurityHelper.VerifyServerPipeIdentity(pipe, pipeName);

            var request = new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GrantAdminSession,
                TargetProcessId: targetPid);

            await IpcFraming.SendAsync(
                pipe,
                request,
                SandvisorIpcJsonContext.Default.IpcRequest,
                linkedCts.Token).ConfigureAwait(false);

            IpcResponse? response = await IpcFraming.ReceiveAsync(
                pipe,
                SandvisorIpcJsonContext.Default.IpcResponse,
                linkedCts.Token).ConfigureAwait(false);

            return response is { Success: true } ? ExitCodeSuccess : ExitCodeAccessDenied;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is OperationCanceledException
            or TimeoutException
            or IOException
            or FileNotFoundException
            or UnauthorizedAccessException
            or InvalidDataException
            or JsonException)
        {
            return ExitCodeAccessDenied;
        }
    }

    internal static string? ResolveAppExecutablePath()
    {
        string? processPath = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(processPath)
            && string.Equals(Path.GetFileName(processPath), AppExecutableName, StringComparison.OrdinalIgnoreCase)
            && File.Exists(processPath))
        {
            return processPath;
        }

        string siblingPath = Path.Combine(AppContext.BaseDirectory, AppExecutableName);
        return File.Exists(siblingPath) ? siblingPath : null;
    }
}
