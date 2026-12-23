using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;

namespace Sandvisor.Cli.Infrastructure;

internal static class DesktopAppActivator
{
    private const int AppActivationConnectTimeoutMs = 1500;
    private const string CliLogCategory = "Sandvisor.Cli";

    public static async Task<(bool Success, string? ErrorMessage)> LaunchOrActivateAsync(
        string[] arguments,
        CliRuntimeEnvironment env,
        RollingDiagnosticLogger? logger,
        CancellationToken cancellationToken)
    {
        if (env.DesktopActivator is not null)
        {
            return await env.DesktopActivator(arguments, cancellationToken).ConfigureAwait(false);
        }

        if (await TryForwardToRunningAppAsync(arguments, logger, cancellationToken).ConfigureAwait(false))
        {
            logger?.Debug(CliLogCategory, "Forwarded activation arguments to existing Sandvisor.App instance.");
            return (true, null);
        }

        string? appPath = FindSiblingDesktopAppPath();
        if (appPath is null)
        {
            string message = "Sandvisor.App.exe not found next to sandvisor-cli.exe.";
            logger?.Warning(CliLogCategory, $"{message} (dir='{AppContext.BaseDirectory}').");
            return (false, message);
        }

        string[] startArgs = PrepareProcessStartArguments(arguments);
        var startInfo = new ProcessStartInfo
        {
            FileName = appPath,
            UseShellExecute = false,
        };
        for (int i = 0; i < startArgs.Length; i++)
        {
            startInfo.ArgumentList.Add(startArgs[i]);
        }

        logger?.Debug(CliLogCategory, $"Starting desktop app '{appPath}' with {startArgs.Length} argument(s).");
        try
        {
            _ = ForegroundWindowHelper.TryAllowAnySetForegroundWindow();
            using Process? started = Process.Start(startInfo);
            if (started is null)
            {
                return (false, "Failed to start Sandvisor.App.exe.");
            }

            return (true, null);
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or IOException)
        {
            logger?.Warning(CliLogCategory, $"Failed to start desktop app '{appPath}'.", ex);
            return (false, $"Failed to start Sandvisor.App.exe: {ex.Message}");
        }
    }

    public static string[] BuildChooseActivationArgs(
        IReadOnlyList<string> fullPaths,
        LifecycleMode? mode,
        FileDeliveryMode? deliveryMode)
    {
        var args = new List<string>(fullPaths.Count + 5) { "--choose" };
        if (mode.HasValue)
        {
            args.Add("--mode");
            args.Add(mode.Value == LifecycleMode.Persistent ? "persistent" : "ephemeral");
        }

        if (deliveryMode.HasValue && deliveryMode.Value != FileDeliveryMode.Auto)
        {
            args.Add("--delivery");
            args.Add(FormatDeliveryModeCliValue(deliveryMode.Value));
        }

        for (int i = 0; i < fullPaths.Count; i++)
        {
            args.Add(fullPaths[i]);
        }

        return [.. args];
    }

    public static string FormatDeliveryModeCliValue(FileDeliveryMode mode) => mode switch
    {
        FileDeliveryMode.Copy => "copy",
        FileDeliveryMode.MapReadOnly => "map-ro",
        FileDeliveryMode.MapReadWrite => "map-rw",
        _ => "auto",
    };

    private static string[] PrepareProcessStartArguments(string[] arguments)
    {
        if (arguments.Length <= 32)
        {
            int totalLength = 0;
            for (int i = 0; i < arguments.Length; i++)
            {
                totalLength += arguments[i].Length + 3;
            }

            if (totalLength <= 24_000)
            {
                return arguments;
            }
        }

        var flagArgs = new List<string>();
        var pathArgs = new List<string>();
        for (int i = 0; i < arguments.Length; i++)
        {
            string arg = arguments[i];
            if (arg.StartsWith("--", StringComparison.Ordinal))
            {
                flagArgs.Add(arg);
                if (arg is "--mode" or "--delivery" or "--attach" && i + 1 < arguments.Length)
                {
                    flagArgs.Add(arguments[++i]);
                }
            }
            else
            {
                pathArgs.Add(arg);
            }
        }

        if (pathArgs.Count == 0)
        {
            return arguments;
        }

        string pathsFile = PathsFileHelper.WritePathsFile(pathArgs);
        flagArgs.Add("--paths-file");
        flagArgs.Add(pathsFile);
        return [.. flagArgs];
    }

    private static async Task<bool> TryForwardToRunningAppAsync(
        string[] arguments,
        RollingDiagnosticLogger? logger,
        CancellationToken cancellationToken)
    {
        string currentUserSid;
        try
        {
            currentUserSid = PipeSecurityHelper.GetCurrentUserSid();
        }
        catch (Win32Exception ex)
        {
            logger?.Warning(CliLogCategory, "Unable to query current user SID for app activation pipe.", ex);
            return false;
        }

        string activationPipeName = $"{SandvisorConstants.AppActivationPipePrefix}{currentUserSid}";
        using var timeoutCts = new CancellationTokenSource(AppActivationConnectTimeoutMs);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

        await using var pipe = new NamedPipeClientStream(
            ".",
            activationPipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);

        try
        {
            await pipe.ConnectAsync(AppActivationConnectTimeoutMs, linkedCts.Token).ConfigureAwait(false);
            PipeSecurityHelper.VerifyServerPipeOwnedByCurrentUser(pipe, activationPipeName, currentUserSid);
            _ = ForegroundWindowHelper.TryAllowSetForegroundWindowForPipeServer(pipe.SafePipeHandle);
            await IpcFraming.SendAsync(
                pipe,
                new AppActivationMessage(arguments),
                SandvisorIpcJsonContext.Default.AppActivationMessage,
                linkedCts.Token).ConfigureAwait(false);
            await pipe.FlushAsync(linkedCts.Token).ConfigureAwait(false);
            pipe.WaitForPipeDrain();
            return true;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return false;
        }
        catch (TimeoutException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException ex)
        {
            logger?.Warning(CliLogCategory, $"Access denied connecting to activation pipe '{activationPipeName}'.", ex);
            return false;
        }
    }

    private static string? FindSiblingDesktopAppPath()
    {
        string candidate = Path.Combine(AppContext.BaseDirectory, "Sandvisor.App.exe");
        return File.Exists(candidate) ? candidate : null;
    }
}
