using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;

namespace Sandvisor.Cli;

internal static class Program
{
    private const int AppActivationConnectTimeoutMs = 1500;
    private const string CliLogCategory = "Sandvisor.Cli";

    public static async Task<int> Main(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            PrintUsage();
            return 0;
        }

        using var logger = new RollingDiagnosticLogger(
            DiagnosticLogPaths.GetUserLogsDirectory(),
            "cli",
            debugEnabled: TryReadDebugEnabledFromConfig());

        string command = args[0].ToLowerInvariant();
        logger.Debug(
            CliLogCategory,
            string.Create(CultureInfo.InvariantCulture, $"Invoking CLI command '{command}' (argCount={args.Length - 1})."));

        try
        {
            int exitCode = command switch
            {
                "run" => await HandleRunAsync(args[1..], logger).ConfigureAwait(false),
                "choose" => await HandleChooseAsync(args[1..], logger).ConfigureAwait(false),
                "install-menu" => HandleInstallMenu(args[1..], logger),
                "uninstall-menu" => HandleUninstallMenu(logger),
                "status" => await HandleStatusAsync(logger).ConfigureAwait(false),
                "stop" => await HandleStopAsync(args[1..], logger).ConfigureAwait(false),
                "save-state" => await HandleSaveStateAsync(args[1..], logger).ConfigureAwait(false),
                "restart" => await HandleRestartAsync(args[1..], logger).ConfigureAwait(false),
                _ => InvalidCommand(command, logger),
            };

            logger.Debug(
                CliLogCategory,
                string.Create(CultureInfo.InvariantCulture, $"CLI command '{command}' completed with exit code {exitCode}."));
            return exitCode;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            logger.Error(CliLogCategory, $"CLI command '{command}' failed with unhandled exception.", ex);
            await Console.Error.WriteLineAsync($"Sandvisor CLI error: {ex.Message}").ConfigureAwait(false);
            return 1;
        }
    }

    private static async Task<int> HandleRunAsync(string[] args, RollingDiagnosticLogger logger)
    {
        LifecycleMode mode = LifecycleMode.Ephemeral;
        string? templateId = null;
        string? sandboxId = null;
        NetworkIsolationMode? networkOverride = null;
        string? vpnAdapter = null;
        bool forceHostInstalled = false;
        string? targetPath = null;
        string? passThroughArgs = null;

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--mode" when i + 1 < args.Length:
                    mode = Enum.Parse<LifecycleMode>(args[++i], ignoreCase: true);
                    break;
                case "--template" when i + 1 < args.Length:
                    templateId = args[++i];
                    break;
                case "--sandbox" when i + 1 < args.Length:
                    sandboxId = args[++i];
                    break;
                case "--network" when i + 1 < args.Length:
                    string rawNetwork = args[++i];
                    if (!TryParseNetworkMode(rawNetwork, out NetworkIsolationMode parsedNetwork))
                    {
                        logger.Warning(CliLogCategory, $"CLI 'run' invoked with invalid --network '{rawNetwork}'.");
                        await Console.Error.WriteLineAsync(
                            $"Invalid network mode '{rawNetwork}'. Valid modes: AirGapped, InternetOnly, StandardNat, Transparent, VpnTunnel.")
                            .ConfigureAwait(false);
                        return 2;
                    }

                    networkOverride = parsedNetwork;
                    break;
                case "--vpn-adapter" when i + 1 < args.Length:
                    vpnAdapter = args[++i];
                    break;
                case "--args" when i + 1 < args.Length:
                    passThroughArgs = args[++i];
                    break;
                case "--force":
                    forceHostInstalled = true;
                    break;
                default:
                    if (targetPath is null)
                    {
                        targetPath = args[i];
                    }

                    break;
            }
        }

        if (!string.IsNullOrWhiteSpace(vpnAdapter) && !networkOverride.HasValue)
        {
            networkOverride = NetworkIsolationMode.VpnTunnel;
        }

        NetworkProfileConfig? customNetworkProfile = null;
        if (networkOverride == NetworkIsolationMode.VpnTunnel && !string.IsNullOrWhiteSpace(vpnAdapter))
        {
            string trimmedAdapter = vpnAdapter.Trim();
            ResolvedHostVpnAdapter? resolvedAdapter = HostVpnAdapterDiscovery.ResolveAdapterBinding(
                trimmedAdapter,
                trimmedAdapter);
            customNetworkProfile = new NetworkProfileConfig(
                Mode: NetworkIsolationMode.VpnTunnel,
                VpnAdapterId: resolvedAdapter?.Id ?? trimmedAdapter,
                VpnAdapterName: resolvedAdapter?.Name ?? trimmedAdapter);
        }

        if (string.IsNullOrWhiteSpace(targetPath))
        {
            logger.Warning(CliLogCategory, "CLI 'run' invoked without a target file or folder path.");
            await Console.Error.WriteLineAsync("Missing target file or folder path.").ConfigureAwait(false);
            return 2;
        }

        string fullPath = Path.GetFullPath(targetPath.Trim().Trim('"'));

        if (!forceHostInstalled)
        {
            PathAnalysisResult analysis = PathSafetyAnalyzer.Analyze(fullPath);
            if (analysis.RequiresHostInstallWarning)
            {
                logger.Debug(CliLogCategory, $"Target '{fullPath}' requires host-install confirmation; handing off to desktop UI.");
                return await LaunchOrActivateDesktopUiAsync(["--choose", fullPath], logger).ConfigureAwait(false);
            }
        }

        var launchRequest = new LaunchSandboxRequest(
            TargetPath: fullPath,
            Arguments: passThroughArgs,
            LifecycleMode: mode,
            SandboxId: sandboxId,
            TemplateId: templateId,
            NetworkOverride: networkOverride,
            ForceHostInstalledRun: forceHostInstalled,
            CustomNetworkProfile: customNetworkProfile);

        IpcResponse response = await SendPipeRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.LaunchSandbox, Launch: launchRequest),
            logger)
            .ConfigureAwait(false);

        if (!response.Success || response.LaunchedSandbox is null)
        {
            string errorMessage = response.ErrorMessage ?? "Failed to launch sandbox.";
            logger.Warning(CliLogCategory, $"LaunchSandbox failed for '{fullPath}': {errorMessage}");
            await Console.Error.WriteLineAsync(errorMessage).ConfigureAwait(false);
            return 1;
        }

        // Forward --attach to an existing Sandvisor.App instance first to avoid spawning duplicate RAIL hosts.
        return await LaunchOrActivateDesktopUiAsync(["--attach", response.LaunchedSandbox.SandboxId], logger)
            .ConfigureAwait(false);
    }

    private static async Task<int> HandleChooseAsync(string[] args, RollingDiagnosticLogger logger)
    {
        string targetPath = args.Length > 0 ? Path.GetFullPath(args[0].Trim().Trim('"')) : string.Empty;
        string[] appArgs = string.IsNullOrEmpty(targetPath) ? [] : ["--choose", targetPath];
        return await LaunchOrActivateDesktopUiAsync(appArgs, logger).ConfigureAwait(false);
    }

    private static int HandleInstallMenu(string[] args, RollingDiagnosticLogger logger)
    {
        string? appPath = FindSiblingDesktopAppPath();
        string launcherPath = appPath
            ?? Environment.ProcessPath
            ?? Path.Combine(AppContext.BaseDirectory, "sandvisor-cli.exe");
        string? iconPath = args.Length > 0 ? args[0] : appPath;

        var registrar = new ClassicContextMenuRegistrar();
        registrar.Install(launcherPath, iconPath);
        logger.Debug(CliLogCategory, $"Installed classic context menu (launcher='{launcherPath}').");
        Console.WriteLine("Classic Sandvisor context menu installed under HKCU\\Software\\Classes.");
        return 0;
    }

    private static int HandleUninstallMenu(RollingDiagnosticLogger logger)
    {
        var registrar = new ClassicContextMenuRegistrar();
        registrar.Uninstall();
        logger.Debug(CliLogCategory, "Uninstalled classic context menu.");
        Console.WriteLine("Classic Sandvisor context menu removed.");
        return 0;
    }

    private static async Task<int> HandleStatusAsync(RollingDiagnosticLogger logger)
    {
        IpcResponse response = await SendPipeRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            logger).ConfigureAwait(false);

        if (!response.Success)
        {
            string errorMessage = response.ErrorMessage ?? "Unable to query Sandvisor service.";
            logger.Warning(CliLogCategory, $"GetStatus failed: {errorMessage}");
            await Console.Error.WriteLineAsync(errorMessage).ConfigureAwait(false);
            return 1;
        }

        int runningCount = response.RunningSandboxes?.Count ?? 0;
        bool standbyReady = response.StandbyStatus is { Ready: true };
        Console.WriteLine($"Running sandboxes: {runningCount}");
        Console.WriteLine($"Warm standby ready: {standbyReady}");
        if (response.RunningSandboxes is not null)
        {
            foreach (RunningSandboxInfo item in response.RunningSandboxes)
            {
                Console.WriteLine($"  [{item.State}] {item.Name} ({item.SandboxId}) Port={item.LocalRdpTunnelPort}");
            }
        }

        return 0;
    }

    private static async Task<int> HandleStopAsync(string[] args, RollingDiagnosticLogger logger)
    {
        if (args.Length == 0 || string.IsNullOrWhiteSpace(args[0]))
        {
            logger.Warning(CliLogCategory, "CLI 'stop' invoked without a sandbox ID.");
            await Console.Error.WriteLineAsync("Usage: sandvisor-cli stop <sandbox-id>").ConfigureAwait(false);
            return 2;
        }

        string sandboxId = args[0].Trim();
        IpcResponse response = await SendPipeRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: sandboxId),
            logger)
            .ConfigureAwait(false);

        if (!response.Success)
        {
            string errorMessage = response.ErrorMessage ?? "Failed to stop sandbox.";
            logger.Warning(CliLogCategory, $"StopSandbox failed for '{sandboxId}': {errorMessage}");
            await Console.Error.WriteLineAsync(errorMessage).ConfigureAwait(false);
            return 1;
        }

        Console.WriteLine($"Sandbox {sandboxId} stopped.");
        return 0;
    }

    private static async Task<int> HandleSaveStateAsync(string[] args, RollingDiagnosticLogger logger)
    {
        if (args.Length == 0 || string.IsNullOrWhiteSpace(args[0]))
        {
            logger.Warning(CliLogCategory, "CLI 'save-state' invoked without a sandbox ID.");
            await Console.Error.WriteLineAsync("Usage: sandvisor-cli save-state <sandbox-id>").ConfigureAwait(false);
            return 2;
        }

        string sandboxId = args[0].Trim();
        IpcResponse response = await SendPipeRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.SaveSandboxState, SandboxId: sandboxId),
            logger)
            .ConfigureAwait(false);

        if (!response.Success)
        {
            string errorMessage = response.ErrorMessage ?? "Failed to save sandbox state.";
            logger.Warning(CliLogCategory, $"SaveSandboxState failed for '{sandboxId}': {errorMessage}");
            await Console.Error.WriteLineAsync(errorMessage).ConfigureAwait(false);
            return 1;
        }

        Console.WriteLine($"Sandbox {sandboxId} memory state saved.");
        return 0;
    }

    private static async Task<int> HandleRestartAsync(string[] args, RollingDiagnosticLogger logger)
    {
        if (args.Length == 0 || string.IsNullOrWhiteSpace(args[0]))
        {
            logger.Warning(CliLogCategory, "CLI 'restart' invoked without a sandbox ID.");
            await Console.Error.WriteLineAsync("Usage: sandvisor-cli restart <sandbox-id>").ConfigureAwait(false);
            return 2;
        }

        string sandboxId = args[0].Trim();
        IpcResponse response = await SendPipeRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RestartSandbox, SandboxId: sandboxId),
            logger)
            .ConfigureAwait(false);

        if (!response.Success)
        {
            string errorMessage = response.ErrorMessage ?? "Failed to restart sandbox.";
            logger.Warning(CliLogCategory, $"RestartSandbox failed for '{sandboxId}': {errorMessage}");
            await Console.Error.WriteLineAsync(errorMessage).ConfigureAwait(false);
            return 1;
        }

        Console.WriteLine($"Sandbox {sandboxId} restarted.");

        if (response.LaunchedSandbox is not null)
        {
            return await LaunchOrActivateDesktopUiAsync(["--attach", response.LaunchedSandbox.SandboxId], logger)
                .ConfigureAwait(false);
        }

        return 0;
    }

    private static async Task<IpcResponse> SendPipeRequestAsync(IpcRequest request, RollingDiagnosticLogger logger)
    {
        long startedAt = Stopwatch.GetTimestamp();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await using var pipe = new NamedPipeClientStream(
            ".",
            SandvisorConstants.PipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);

        try
        {
            await pipe.ConnectAsync(5000, cts.Token).ConfigureAwait(false);
            await IpcFraming.SendAsync(pipe, request, SandvisorIpcJsonContext.Default.IpcRequest, cts.Token).ConfigureAwait(false);
            IpcResponse? response = await IpcFraming.ReceiveAsync(pipe, SandvisorIpcJsonContext.Default.IpcResponse, cts.Token).ConfigureAwait(false);
            double elapsedMs = Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;

            if (response is null)
            {
                logger.Warning(
                    CliLogCategory,
                    string.Create(CultureInfo.InvariantCulture, $"IPC command '{request.Command}' received empty response after {elapsedMs:F1} ms."));
                return new IpcResponse(request.RequestId, false, "Empty response from Sandvisor service.");
            }

            logger.Debug(
                CliLogCategory,
                string.Create(CultureInfo.InvariantCulture, $"IPC command '{request.Command}' returned success={response.Success} in {elapsedMs:F1} ms."));
            return response;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            double elapsedMs = Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
            logger.Warning(
                CliLogCategory,
                string.Create(CultureInfo.InvariantCulture, $"IPC transport error on command '{request.Command}' after {elapsedMs:F1} ms."),
                ex);
            throw;
        }
    }

    private static async Task<int> LaunchOrActivateDesktopUiAsync(string[] arguments, RollingDiagnosticLogger logger)
    {
        if (await TryForwardToRunningAppAsync(arguments, logger).ConfigureAwait(false))
        {
            logger.Debug(CliLogCategory, "Forwarded activation arguments to existing Sandvisor.App instance.");
            return 0;
        }

        string? appPath = FindSiblingDesktopAppPath();
        if (appPath is null)
        {
            logger.Warning(CliLogCategory, $"Sandvisor.App.exe not found next to sandvisor-cli.exe (dir='{AppContext.BaseDirectory}').");
            await Console.Error.WriteLineAsync("Sandvisor.App.exe not found next to sandvisor-cli.exe.").ConfigureAwait(false);
            return 1;
        }

        var startInfo = new ProcessStartInfo
        {
            FileName = appPath,
            UseShellExecute = false,
        };
        for (int i = 0; i < arguments.Length; i++)
        {
            startInfo.ArgumentList.Add(arguments[i]);
        }

        logger.Debug(CliLogCategory, $"Starting desktop app '{appPath}' with {arguments.Length} argument(s).");
        Process.Start(startInfo);
        return 0;
    }

    private static async Task<bool> TryForwardToRunningAppAsync(string[] arguments, RollingDiagnosticLogger logger)
    {
        string currentUserSid;
        try
        {
            currentUserSid = PipeSecurityHelper.GetCurrentUserSid();
        }
        catch (Win32Exception ex)
        {
            logger.Warning(CliLogCategory, "Unable to query current user SID for app activation pipe.", ex);
            return false;
        }

        string activationPipeName = $"{SandvisorConstants.AppActivationPipePrefix}{currentUserSid}";
        using var cts = new CancellationTokenSource(AppActivationConnectTimeoutMs);

        await using var pipe = new NamedPipeClientStream(
            ".",
            activationPipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);

        try
        {
            await pipe.ConnectAsync(AppActivationConnectTimeoutMs, cts.Token).ConfigureAwait(false);
            await IpcFraming.SendAsync(
                pipe,
                new AppActivationMessage(arguments),
                SandvisorIpcJsonContext.Default.AppActivationMessage,
                cts.Token).ConfigureAwait(false);
            await pipe.FlushAsync(cts.Token).ConfigureAwait(false);
            pipe.WaitForPipeDrain();
            return true;
        }
        catch (OperationCanceledException)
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
            logger.Warning(CliLogCategory, $"Access denied connecting to activation pipe '{activationPipeName}'.", ex);
            return false;
        }
    }

    private static bool TryReadDebugEnabledFromConfig()
    {
        string statePath = Path.Combine(SandvisorConstants.DefaultDataRoot, SandvisorConfigStore.StateFileName);
        if (!File.Exists(statePath))
        {
            return false;
        }

        try
        {
            using var stream = new FileStream(
                statePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            using JsonDocument document = JsonDocument.Parse(stream);
            if (document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty("settings", out JsonElement settingsElement)
                && settingsElement.ValueKind == JsonValueKind.Object
                && settingsElement.TryGetProperty("logLevel", out JsonElement logLevelElement)
                && logLevelElement.ValueKind == JsonValueKind.String)
            {
                return DiagnosticLogPaths.IsDebugLogLevel(logLevelElement.GetString());
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
        }

        return false;
    }

    private static string? FindSiblingDesktopAppPath()
    {
        string candidate = Path.Combine(AppContext.BaseDirectory, "Sandvisor.App.exe");
        return File.Exists(candidate) ? candidate : null;
    }

    private static int InvalidCommand(string command, RollingDiagnosticLogger logger)
    {
        logger.Warning(CliLogCategory, $"Unknown CLI command '{command}'.");
        Console.Error.WriteLine($"Unknown command '{command}'.");
        PrintUsage();
        return 2;
    }

    private static bool TryParseNetworkMode(string raw, out NetworkIsolationMode mode)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            mode = default;
            return false;
        }

        string trimmed = raw.Trim();
        if (string.Equals(trimmed, "vpn", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "vpn-tunnel", StringComparison.OrdinalIgnoreCase))
        {
            mode = NetworkIsolationMode.VpnTunnel;
            return true;
        }

        return Enum.TryParse(trimmed, ignoreCase: true, out mode) && Enum.IsDefined(mode);
    }

    private static void PrintUsage()
    {
        Console.WriteLine("Usage:");
        Console.WriteLine("  sandvisor-cli run --mode ephemeral|persistent [--template <id>] [--sandbox <id>] [--network AirGapped|InternetOnly|StandardNat|Transparent|VpnTunnel] [--vpn-adapter <name-or-id>] [--args <str>] [--force] <path>");
        Console.WriteLine("  sandvisor-cli choose <path>");
        Console.WriteLine("  sandvisor-cli install-menu [icon-path]");
        Console.WriteLine("  sandvisor-cli uninstall-menu");
        Console.WriteLine("  sandvisor-cli status");
        Console.WriteLine("  sandvisor-cli stop <sandbox-id>");
        Console.WriteLine("  sandvisor-cli save-state <sandbox-id>");
        Console.WriteLine("  sandvisor-cli restart <sandbox-id>");
    }
}
