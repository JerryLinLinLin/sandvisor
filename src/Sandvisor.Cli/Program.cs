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
    private const int ExitCodeAccessDenied = 5;
    private const string CliLogCategory = "Sandvisor.Cli";

    public static async Task<int> Main(string[] args)
    {
        ProcessHardening.HardenDllSearchOrder();
        return await RunAsync(args).ConfigureAwait(false);
    }

    internal static async Task<int> RunAsync(
        string[] args,
        string pipeName = SandvisorConstants.PipeName,
        TextWriter? outputWriter = null,
        TextWriter? errorWriter = null)
    {
        TextWriter stdout = outputWriter ?? Console.Out;
        TextWriter stderr = errorWriter ?? Console.Error;

        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            PrintUsage(stdout);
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
                "run" => await HandleRunAsync(args[1..], pipeName, logger, stderr).ConfigureAwait(false),
                "choose" => await HandleChooseAsync(args[1..], logger, stderr).ConfigureAwait(false),
                "install-menu" => HandleInstallMenu(logger, stdout, stderr),
                "uninstall-menu" => HandleUninstallMenu(args[1..], logger, stdout, stderr),
                "status" => await HandleStatusAsync(pipeName, logger, stdout, stderr).ConfigureAwait(false),
                "stop" => await HandleStopAsync(args[1..], pipeName, logger, stdout, stderr).ConfigureAwait(false),
                "save-state" => await HandleSaveStateAsync(args[1..], pipeName, logger, stdout, stderr).ConfigureAwait(false),
                "restart" => await HandleRestartAsync(args[1..], pipeName, logger, stdout, stderr).ConfigureAwait(false),
                "export-diagnostics" => await HandleExportDiagnosticsAsync(args[1..], pipeName, logger, stdout, stderr).ConfigureAwait(false),
                "--grant-admin-session" => await HandleGrantAdminSessionAsync(args[1..], pipeName, logger, stderr).ConfigureAwait(false),
                _ => InvalidCommand(command, logger, stdout, stderr),
            };

            logger.Debug(
                CliLogCategory,
                string.Create(CultureInfo.InvariantCulture, $"CLI command '{command}' completed with exit code {exitCode}."));
            return exitCode;
        }
        catch (UnauthorizedAccessException ex)
        {
            logger.Warning(CliLogCategory, $"CLI command '{command}' denied access.", ex);
            await stderr.WriteLineAsync($"Access denied: {ex.Message}").ConfigureAwait(false);
            return ExitCodeAccessDenied;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            logger.Error(CliLogCategory, $"CLI command '{command}' failed with unhandled exception.", ex);
            await stderr.WriteLineAsync($"Sandvisor CLI error: {ex.Message}").ConfigureAwait(false);
            return 1;
        }
    }

    private static async Task<int> HandleRunAsync(
        string[] args,
        string pipeName,
        RollingDiagnosticLogger logger,
        TextWriter stderr)
    {
        LifecycleMode mode = LifecycleMode.Ephemeral;
        FileDeliveryMode deliveryMode = FileDeliveryMode.Auto;
        string? templateId = null;
        string? sandboxId = null;
        NetworkIsolationMode? networkOverride = null;
        string? vpnAdapter = null;
        bool forceHostInstalled = false;
        string? passThroughArgs = null;
        string? pathsFilePath = null;
        var rawTargets = new List<string>();

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--mode" when i + 1 < args.Length:
                    if (!Enum.TryParse(args[++i], ignoreCase: true, out LifecycleMode parsedMode)
                        || !Enum.IsDefined(parsedMode))
                    {
                        await stderr.WriteLineAsync("Invalid --mode value. Valid modes: ephemeral, persistent.").ConfigureAwait(false);
                        return 2;
                    }

                    mode = parsedMode;
                    break;
                case "--delivery" when i + 1 < args.Length:
                    string rawDelivery = args[++i];
                    if (!TryParseDeliveryMode(rawDelivery, out FileDeliveryMode parsedDelivery))
                    {
                        logger.Warning(CliLogCategory, $"CLI 'run' invoked with invalid --delivery '{rawDelivery}'.");
                        await stderr.WriteLineAsync(
                            $"Invalid delivery mode '{rawDelivery}'. Valid modes: auto, copy, map-ro, map-rw.")
                            .ConfigureAwait(false);
                        return 2;
                    }

                    deliveryMode = parsedDelivery;
                    break;
                case "--paths-file" when i + 1 < args.Length:
                    pathsFilePath = args[++i];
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
                        await stderr.WriteLineAsync(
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
                    if (!string.IsNullOrWhiteSpace(args[i]))
                    {
                        rawTargets.Add(args[i]);
                    }

                    break;
            }
        }

        if (!string.IsNullOrWhiteSpace(pathsFilePath))
        {
            IReadOnlyList<string> filePaths = PathsFileHelper.ReadAndConsumePathsFile(pathsFilePath);
            for (int i = 0; i < filePaths.Count; i++)
            {
                rawTargets.Add(filePaths[i]);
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

        List<string> fullPaths = NormalizeTargetPaths(rawTargets);
        if (fullPaths.Count == 0)
        {
            logger.Warning(CliLogCategory, "CLI 'run' invoked without a target file or folder path.");
            await stderr.WriteLineAsync("Missing target file or folder path.").ConfigureAwait(false);
            return 2;
        }

        if (!forceHostInstalled)
        {
            for (int i = 0; i < fullPaths.Count; i++)
            {
                PathAnalysisResult analysis = PathSafetyAnalyzer.Analyze(fullPaths[i]);
                if (analysis.RequiresHostInstallWarning)
                {
                    logger.Debug(CliLogCategory, $"Target '{fullPaths[i]}' requires host-install confirmation; handing off to desktop UI.");
                    string[] chooseArgs = BuildChooseActivationArgs(fullPaths, mode, deliveryMode);
                    return await LaunchOrActivateDesktopUiAsync(chooseArgs, logger, stderr).ConfigureAwait(false);
                }
            }
        }

        IReadOnlyList<string>? additionalTargets = fullPaths.Count > 1
            ? fullPaths.GetRange(1, fullPaths.Count - 1)
            : null;

        var launchRequest = new LaunchSandboxRequest(
            TargetPath: fullPaths[0],
            Arguments: passThroughArgs,
            LifecycleMode: mode,
            SandboxId: sandboxId,
            TemplateId: templateId,
            NetworkOverride: networkOverride,
            ForceHostInstalledRun: forceHostInstalled,
            AdditionalTargetPaths: additionalTargets,
            CustomNetworkProfile: customNetworkProfile,
            DeliveryMode: deliveryMode,
            OperationId: Guid.NewGuid().ToString("N"));

        IpcResponse response = await SendPipeRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.LaunchSandbox, Launch: launchRequest),
            pipeName,
            logger,
            timeout: TimeSpan.FromMinutes(15))
            .ConfigureAwait(false);

        if (!response.Success || response.LaunchedSandbox is null)
        {
            return await WriteIpcFailureAsync(
                response,
                "Failed to launch sandbox.",
                $"LaunchSandbox for '{fullPaths[0]}' ({fullPaths.Count} target(s))",
                logger,
                stderr).ConfigureAwait(false);
        }

        // Forward --attach to an existing Sandvisor.App instance first to avoid spawning duplicate RAIL hosts.
        return await LaunchOrActivateDesktopUiAsync(["--attach", response.LaunchedSandbox.SandboxId], logger, stderr)
            .ConfigureAwait(false);
    }

    private static async Task<int> HandleChooseAsync(
        string[] args,
        RollingDiagnosticLogger logger,
        TextWriter stderr)
    {
        LifecycleMode? mode = null;
        FileDeliveryMode? deliveryMode = null;
        string? pathsFilePath = null;
        var rawTargets = new List<string>();

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--mode" when i + 1 < args.Length:
                    if (Enum.TryParse(args[++i], ignoreCase: true, out LifecycleMode parsedMode)
                        && Enum.IsDefined(parsedMode))
                    {
                        mode = parsedMode;
                    }

                    break;
                case "--delivery" when i + 1 < args.Length:
                    if (TryParseDeliveryMode(args[++i], out FileDeliveryMode parsedDelivery))
                    {
                        deliveryMode = parsedDelivery;
                    }

                    break;
                case "--paths-file" when i + 1 < args.Length:
                    pathsFilePath = args[++i];
                    break;
                default:
                    if (!string.IsNullOrWhiteSpace(args[i]))
                    {
                        rawTargets.Add(args[i]);
                    }

                    break;
            }
        }

        if (!string.IsNullOrWhiteSpace(pathsFilePath))
        {
            IReadOnlyList<string> filePaths = PathsFileHelper.ReadAndConsumePathsFile(pathsFilePath);
            for (int i = 0; i < filePaths.Count; i++)
            {
                rawTargets.Add(filePaths[i]);
            }
        }

        List<string> fullPaths = NormalizeTargetPaths(rawTargets);
        string[] appArgs = fullPaths.Count == 0
            ? []
            : BuildChooseActivationArgs(fullPaths, mode, deliveryMode);
        return await LaunchOrActivateDesktopUiAsync(appArgs, logger, stderr).ConfigureAwait(false);
    }

    private static int HandleInstallMenu(
        RollingDiagnosticLogger logger,
        TextWriter stdout,
        TextWriter stderr)
    {
        string installDir = AppContext.BaseDirectory;
        ModernContextMenuRegistrar.RemoveLegacyClassicContextMenuKeys();

        if (!ModernContextMenuRegistrar.CanRegisterInDirectory(installDir))
        {
            const string SkipMessage =
                "Skipping Windows 11 modern context menu registration (unsigned local build or Sandvisor.ShellExt.msix not present).";
            logger.Info(CliLogCategory, $"{SkipMessage} (dir='{installDir}').");
            stdout.WriteLine(SkipMessage);
            return 0;
        }

        var registrar = new ModernContextMenuRegistrar();
        (bool success, string? errorMessage) = registrar.Install(installDir);
        if (!success)
        {
            string detail = string.IsNullOrWhiteSpace(errorMessage)
                ? "Failed to register Windows 11 modern context menu package."
                : errorMessage;
            logger.Warning(CliLogCategory, $"Modern context menu installation failed (dir='{installDir}'): {detail}");
            stderr.WriteLine($"Failed to install Windows 11 modern context menu: {detail}");
            return 1;
        }

        logger.Info(CliLogCategory, $"Installed Windows 11 modern context menu package from '{installDir}'.");
        stdout.WriteLine("Windows 11 modern Sandvisor context menu installed.");
        return 0;
    }

    private static int HandleUninstallMenu(
        string[] args,
        RollingDiagnosticLogger logger,
        TextWriter stdout,
        TextWriter stderr)
    {
        bool allUsers = false;
        for (int i = 0; i < args.Length; i++)
        {
            if (string.Equals(args[i], "--all-users", StringComparison.OrdinalIgnoreCase))
            {
                allUsers = true;
            }
            else
            {
                logger.Warning(CliLogCategory, $"CLI 'uninstall-menu' invoked with unrecognized argument '{args[i]}'.");
                stderr.WriteLine($"Unrecognized argument '{args[i]}'. Usage: sandvisor-cli uninstall-menu [--all-users]");
                return 2;
            }
        }

        var registrar = new ModernContextMenuRegistrar();
        (bool success, string? errorMessage) = registrar.Uninstall(allUsers);
        if (!success)
        {
            string detail = string.IsNullOrWhiteSpace(errorMessage)
                ? "Failed to remove Windows 11 modern context menu package."
                : errorMessage;
            logger.Warning(CliLogCategory, $"Modern context menu uninstallation failed (allUsers={allUsers}): {detail}");
            stderr.WriteLine($"Failed to uninstall Windows 11 modern context menu: {detail}");
            return 1;
        }

        logger.Info(CliLogCategory, $"Uninstalled Windows 11 modern context menu package (allUsers={allUsers}).");
        stdout.WriteLine(allUsers
            ? "Windows 11 modern Sandvisor context menu removed for all users."
            : "Windows 11 modern Sandvisor context menu removed.");
        return 0;
    }

    private static async Task<int> HandleStatusAsync(
        string pipeName,
        RollingDiagnosticLogger logger,
        TextWriter stdout,
        TextWriter stderr)
    {
        IpcResponse response = await SendPipeRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            pipeName,
            logger).ConfigureAwait(false);

        if (!response.Success)
        {
            return await WriteIpcFailureAsync(
                response,
                "Unable to query Sandvisor service.",
                "GetStatus",
                logger,
                stderr).ConfigureAwait(false);
        }

        int runningCount = response.RunningSandboxes?.Count ?? 0;
        bool standbyReady = response.StandbyStatus is { Ready: true };
        await stdout.WriteLineAsync($"Running sandboxes: {runningCount}").ConfigureAwait(false);
        await stdout.WriteLineAsync($"Warm standby ready: {standbyReady}").ConfigureAwait(false);
        if (response.RunningSandboxes is not null)
        {
            foreach (RunningSandboxInfo item in response.RunningSandboxes)
            {
                await stdout.WriteLineAsync(
                    $"  [{item.State}] {item.Name} ({item.SandboxId}) Port={item.LocalRdpTunnelPort}")
                    .ConfigureAwait(false);
            }
        }

        return 0;
    }

    private static async Task<int> HandleStopAsync(
        string[] args,
        string pipeName,
        RollingDiagnosticLogger logger,
        TextWriter stdout,
        TextWriter stderr)
    {
        if (args.Length == 0 || string.IsNullOrWhiteSpace(args[0]))
        {
            logger.Warning(CliLogCategory, "CLI 'stop' invoked without a sandbox ID.");
            await stderr.WriteLineAsync("Usage: sandvisor-cli stop <sandbox-id>").ConfigureAwait(false);
            return 2;
        }

        string sandboxId = args[0].Trim();
        IpcResponse response = await SendPipeRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: sandboxId),
            pipeName,
            logger)
            .ConfigureAwait(false);

        if (!response.Success)
        {
            return await WriteIpcFailureAsync(
                response,
                "Failed to stop sandbox.",
                $"StopSandbox for '{sandboxId}'",
                logger,
                stderr).ConfigureAwait(false);
        }

        await stdout.WriteLineAsync($"Sandbox {sandboxId} stopped.").ConfigureAwait(false);
        return 0;
    }

    private static async Task<int> HandleSaveStateAsync(
        string[] args,
        string pipeName,
        RollingDiagnosticLogger logger,
        TextWriter stdout,
        TextWriter stderr)
    {
        if (args.Length == 0 || string.IsNullOrWhiteSpace(args[0]))
        {
            logger.Warning(CliLogCategory, "CLI 'save-state' invoked without a sandbox ID.");
            await stderr.WriteLineAsync("Usage: sandvisor-cli save-state <sandbox-id>").ConfigureAwait(false);
            return 2;
        }

        string sandboxId = args[0].Trim();
        IpcResponse response = await SendPipeRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.SaveSandboxState, SandboxId: sandboxId),
            pipeName,
            logger)
            .ConfigureAwait(false);

        if (!response.Success)
        {
            return await WriteIpcFailureAsync(
                response,
                "Failed to save sandbox state.",
                $"SaveSandboxState for '{sandboxId}'",
                logger,
                stderr).ConfigureAwait(false);
        }

        await stdout.WriteLineAsync($"Sandbox {sandboxId} memory state saved.").ConfigureAwait(false);
        return 0;
    }

    private static async Task<int> HandleRestartAsync(
        string[] args,
        string pipeName,
        RollingDiagnosticLogger logger,
        TextWriter stdout,
        TextWriter stderr)
    {
        if (args.Length == 0 || string.IsNullOrWhiteSpace(args[0]))
        {
            logger.Warning(CliLogCategory, "CLI 'restart' invoked without a sandbox ID.");
            await stderr.WriteLineAsync("Usage: sandvisor-cli restart <sandbox-id>").ConfigureAwait(false);
            return 2;
        }

        string sandboxId = args[0].Trim();
        IpcResponse response = await SendPipeRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RestartSandbox, SandboxId: sandboxId),
            pipeName,
            logger)
            .ConfigureAwait(false);

        if (!response.Success)
        {
            return await WriteIpcFailureAsync(
                response,
                "Failed to restart sandbox.",
                $"RestartSandbox for '{sandboxId}'",
                logger,
                stderr).ConfigureAwait(false);
        }

        await stdout.WriteLineAsync($"Sandbox {sandboxId} restarted.").ConfigureAwait(false);

        if (response.LaunchedSandbox is not null)
        {
            return await LaunchOrActivateDesktopUiAsync(["--attach", response.LaunchedSandbox.SandboxId], logger, stderr)
                .ConfigureAwait(false);
        }

        return 0;
    }

    private static async Task<int> HandleExportDiagnosticsAsync(
        string[] args,
        string pipeName,
        RollingDiagnosticLogger logger,
        TextWriter stdout,
        TextWriter stderr)
    {
        string? requestedPath = null;
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (string.Equals(arg, "--output", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "-o", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                {
                    await stderr.WriteLineAsync("Option '--output' requires a file or directory path.").ConfigureAwait(false);
                    return 2;
                }

                requestedPath = args[++i].Trim().Trim('"');
                continue;
            }

            if (!arg.StartsWith('-'))
            {
                requestedPath = arg.Trim().Trim('"');
            }
        }

        string defaultDesktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        if (string.IsNullOrWhiteSpace(defaultDesktop))
        {
            defaultDesktop = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        }

        string timestamp = DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        string resolvedFullPath = ResolveDiagnosticsTargetZipPath(
            requestedPath,
            defaultDesktop,
            $"Sandvisor-Diagnostics-{timestamp}.zip");

        logger.Info(CliLogCategory, $"Exporting diagnostic bundle to '{resolvedFullPath}'.");
        logger.Flush();

        string? fallbackReason = null;
        try
        {
            IpcResponse response = await SendPipeRequestAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.ExportDiagnostics,
                    Path: resolvedFullPath),
                pipeName,
                logger).ConfigureAwait(false);

            if (response.Success)
            {
                string savedPath = string.IsNullOrWhiteSpace(response.DiagnosticBundlePath)
                    ? resolvedFullPath
                    : response.DiagnosticBundlePath;
                logger.Flush();
                await HostDiagnosticsSnapshot.AppendClientDiagnosticsToZipAsync(
                    savedPath,
                    redactionKeyBase64: response.DiagnosticRedactionKey,
                    clientDebugLoggingEnabled: logger.IsDebugEnabled,
                    warningSink: logger).ConfigureAwait(false);

                logger.Info(CliLogCategory, $"Diagnostic bundle exported to '{savedPath}'.");
                await stdout.WriteLineAsync($"Diagnostic bundle saved to: {savedPath}").ConfigureAwait(false);
                return 0;
            }

            if (string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase))
            {
                fallbackReason = "ElevationRequired";
                await stderr.WriteLineAsync(
                    "Note: Full service and guest diagnostics require an elevated terminal (Run as Administrator). Falling back to offline client diagnostics.").ConfigureAwait(false);
            }
            else
            {
                fallbackReason = $"ServiceExportFailed ({response.ErrorCode ?? "unknown"}: {response.ErrorMessage ?? "unavailable"})";
                await stderr.WriteLineAsync(
                    $"Note: Service diagnostic export failed ({response.ErrorMessage ?? "unavailable"}). Falling back to offline client diagnostics.").ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException)
        {
            fallbackReason = $"ServiceUnreachable ({ex.GetType().Name})";
            await stderr.WriteLineAsync(
                "Note: Sandvisor.Service is unreachable. Falling back to offline client diagnostics.").ConfigureAwait(false);
        }

        string offlinePath = ResolveDiagnosticsTargetZipPath(
            requestedPath,
            defaultDesktop,
            $"Sandvisor-Diagnostics-Offline-{timestamp}.zip");
        if (!string.IsNullOrWhiteSpace(requestedPath)
            && string.Equals(Path.GetExtension(offlinePath), ".zip", StringComparison.OrdinalIgnoreCase)
            && !Path.GetFileName(offlinePath).Contains("Offline", StringComparison.OrdinalIgnoreCase))
        {
            string? dir = Path.GetDirectoryName(offlinePath);
            string stem = Path.GetFileNameWithoutExtension(offlinePath);
            offlinePath = string.IsNullOrWhiteSpace(dir)
                ? $"{stem}-Offline.zip"
                : Path.Combine(dir, $"{stem}-Offline.zip");
        }

        logger.Flush();
        string savedOfflinePath = await HostDiagnosticsSnapshot.CreateOfflineDiagnosticBundleAsync(
            offlinePath,
            reason: fallbackReason ?? "OfflineFallback",
            callerAssembly: typeof(Program).Assembly,
            clientDebugLoggingEnabled: logger.IsDebugEnabled,
            warningSink: logger).ConfigureAwait(false);

        logger.Info(CliLogCategory, $"Offline client diagnostic bundle exported to '{savedOfflinePath}'.");
        await stdout.WriteLineAsync($"Offline client diagnostic bundle saved to: {savedOfflinePath}").ConfigureAwait(false);
        return 0;
    }

    private static string ResolveDiagnosticsTargetZipPath(
        string? requestedPath,
        string fallbackDir,
        string defaultFileName)
    {
        if (string.IsNullOrWhiteSpace(requestedPath))
        {
            return Path.Combine(fallbackDir, defaultFileName);
        }

        string fullPath = PipeSecurityHelper.ValidateCallerHostPathSyntax(requestedPath);
        bool endsWithSeparator = requestedPath.EndsWith(Path.DirectorySeparatorChar)
            || requestedPath.EndsWith(Path.AltDirectorySeparatorChar);
        bool lacksZipExtension = !string.Equals(
            Path.GetExtension(fullPath),
            ".zip",
            StringComparison.OrdinalIgnoreCase);

        return Directory.Exists(fullPath) || endsWithSeparator || lacksZipExtension
            ? Path.Combine(fullPath, defaultFileName)
            : fullPath;
    }

    private static async Task<int> HandleGrantAdminSessionAsync(
        string[] args,
        string pipeName,
        RollingDiagnosticLogger logger,
        TextWriter stderr)
    {
        if (args.Length != 1
            || !int.TryParse(args[0].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int targetPid)
            || targetPid <= 0)
        {
            logger.Warning(CliLogCategory, "CLI '--grant-admin-session' invoked with invalid target process ID.");
            await stderr.WriteLineAsync("Invalid target process ID for --grant-admin-session.").ConfigureAwait(false);
            return 2;
        }

        IpcResponse response = await SendPipeRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GrantAdminSession,
                TargetProcessId: targetPid),
            pipeName,
            logger).ConfigureAwait(false);

        if (!response.Success)
        {
            return await WriteIpcFailureAsync(
                response,
                "Failed to grant administrator session.",
                $"GrantAdminSession for PID {targetPid}",
                logger,
                stderr,
                alwaysReturnAccessDenied: true).ConfigureAwait(false);
        }

        return 0;
    }

    private static async Task<int> WriteIpcFailureAsync(
        IpcResponse response,
        string fallbackMessage,
        string logContext,
        RollingDiagnosticLogger logger,
        TextWriter stderr,
        bool alwaysReturnAccessDenied = false)
    {
        string errorMessage;
        int exitCode;

        if (string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase))
        {
            errorMessage = string.IsNullOrWhiteSpace(response.ErrorMessage)
                ? "Administrator privileges required. Re-run this command from an elevated terminal (Run as Administrator)."
                : $"Administrator privileges required. Re-run this command from an elevated terminal (Run as Administrator). ({response.ErrorMessage})";
            exitCode = ExitCodeAccessDenied;
        }
        else if (string.Equals(response.ErrorCode, IpcErrorCodes.UnauthorizedClient, StringComparison.OrdinalIgnoreCase))
        {
            errorMessage = string.IsNullOrWhiteSpace(response.ErrorMessage)
                ? "Unauthorized client. Access to Sandvisor service was denied."
                : $"Unauthorized client: {response.ErrorMessage}";
            exitCode = ExitCodeAccessDenied;
        }
        else if (string.Equals(response.ErrorCode, IpcErrorCodes.AccessDenied, StringComparison.OrdinalIgnoreCase))
        {
            errorMessage = string.IsNullOrWhiteSpace(response.ErrorMessage)
                ? "Access denied. You do not have permission to perform this operation."
                : $"Access denied: {response.ErrorMessage}";
            exitCode = ExitCodeAccessDenied;
        }
        else
        {
            errorMessage = string.IsNullOrWhiteSpace(response.ErrorMessage)
                ? fallbackMessage
                : response.ErrorMessage;
            exitCode = alwaysReturnAccessDenied ? ExitCodeAccessDenied : 1;
        }

        logger.Warning(
            CliLogCategory,
            $"{logContext} failed (errorCode={response.ErrorCode ?? "none"}): {errorMessage}");
        await stderr.WriteLineAsync(errorMessage).ConfigureAwait(false);
        return exitCode;
    }

    private static async Task<IpcResponse> SendPipeRequestAsync(
        IpcRequest request,
        string pipeName,
        RollingDiagnosticLogger logger,
        TimeSpan? timeout = null)
    {
        long startedAt = Stopwatch.GetTimestamp();
        using var cts = new CancellationTokenSource(timeout ?? TimeSpan.FromSeconds(60));
        await using var pipe = new NamedPipeClientStream(
            ".",
            pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Impersonation);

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

    private static async Task<int> LaunchOrActivateDesktopUiAsync(
        string[] arguments,
        RollingDiagnosticLogger logger,
        TextWriter stderr)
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
            await stderr.WriteLineAsync("Sandvisor.App.exe not found next to sandvisor-cli.exe.").ConfigureAwait(false);
            return 1;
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

        logger.Debug(CliLogCategory, $"Starting desktop app '{appPath}' with {startArgs.Length} argument(s).");
        _ = ForegroundWindowHelper.TryAllowAnySetForegroundWindow();
        Process.Start(startInfo);
        return 0;
    }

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

    private static List<string> NormalizeTargetPaths(List<string> rawTargets)
    {
        var results = new List<string>(rawTargets.Count);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < rawTargets.Count; i++)
        {
            string trimmed = rawTargets[i].Trim().Trim('"');
            if (string.IsNullOrWhiteSpace(trimmed))
            {
                continue;
            }

            string fullPath = Path.GetFullPath(trimmed);
            if (seen.Add(fullPath))
            {
                results.Add(fullPath);
            }
        }

        return results;
    }

    private static string[] BuildChooseActivationArgs(
        List<string> fullPaths,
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

    private static string FormatDeliveryModeCliValue(FileDeliveryMode mode) => mode switch
    {
        FileDeliveryMode.Copy => "copy",
        FileDeliveryMode.MapReadOnly => "map-ro",
        FileDeliveryMode.MapReadWrite => "map-rw",
        _ => "auto",
    };

    private static bool TryParseDeliveryMode(string raw, out FileDeliveryMode mode)
    {
        mode = FileDeliveryMode.Auto;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string normalized = raw.Trim().ToLowerInvariant();
        switch (normalized)
        {
            case "auto":
                mode = FileDeliveryMode.Auto;
                return true;
            case "copy":
                mode = FileDeliveryMode.Copy;
                return true;
            case "map-ro":
            case "mapreadonly":
            case "readonly":
                mode = FileDeliveryMode.MapReadOnly;
                return true;
            case "map-rw":
            case "mapreadwrite":
            case "readwrite":
                mode = FileDeliveryMode.MapReadWrite;
                return true;
            default:
                return false;
        }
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
            _ = ForegroundWindowHelper.TryAllowSetForegroundWindowForPipeServer(pipe.SafePipeHandle);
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

        try
        {
            if (!File.Exists(statePath))
            {
                return false;
            }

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
            // state.json is locked to SYSTEM + Administrators; non-elevated CLI silently defaults to standard logging.
        }

        return false;
    }

    private static string? FindSiblingDesktopAppPath()
    {
        string candidate = Path.Combine(AppContext.BaseDirectory, "Sandvisor.App.exe");
        return File.Exists(candidate) ? candidate : null;
    }

    private static int InvalidCommand(
        string command,
        RollingDiagnosticLogger logger,
        TextWriter stdout,
        TextWriter stderr)
    {
        logger.Warning(CliLogCategory, $"Unknown CLI command '{command}'.");
        stderr.WriteLine($"Unknown command '{command}'.");
        PrintUsage(stdout);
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

    private static void PrintUsage(TextWriter stdout)
    {
        stdout.WriteLine("Usage:");
        stdout.WriteLine("  sandvisor-cli run --mode ephemeral|persistent [--delivery auto|copy|map-ro|map-rw] [--template <id>] [--sandbox <id>] [--network AirGapped|InternetOnly|StandardNat|Transparent|VpnTunnel] [--vpn-adapter <name-or-id>] [--args <str>] [--force] [--paths-file <file>] <path...>");
        stdout.WriteLine("  sandvisor-cli choose [--mode ephemeral|persistent] [--delivery auto|copy|map-ro|map-rw] [--paths-file <file>] <path...>");
        stdout.WriteLine("  sandvisor-cli install-menu");
        stdout.WriteLine("  sandvisor-cli uninstall-menu [--all-users]");
        stdout.WriteLine("  sandvisor-cli status");
        stdout.WriteLine("  sandvisor-cli stop <sandbox-id>");
        stdout.WriteLine("  sandvisor-cli save-state <sandbox-id>");
        stdout.WriteLine("  sandvisor-cli restart <sandbox-id>");
        stdout.WriteLine("  sandvisor-cli export-diagnostics [output-path]");
    }
}
