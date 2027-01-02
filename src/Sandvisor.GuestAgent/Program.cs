using System.Globalization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Console;
using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Gui;
using Sandvisor.GuestAgent.Hooks;
using Sandvisor.GuestAgent.Services;
using Sandvisor.GuestAgent.WinFsp;

namespace Sandvisor.GuestAgent;

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        GuestAgentOptions options = GuestAgentOptions.Parse(args);
        if (options.ShowHelp)
        {
            PrintUsage();
            return 0;
        }

        if (options.RailExec is not null)
        {
            return await RailProcessLauncher.RunAsync(options.RailExec).ConfigureAwait(false);
        }

        if (options.GuiHelper is not null)
        {
            return await GuestGuiHelperHost.RunAsync(options.GuiHelper).ConfigureAwait(false);
        }

        if (options.GuiLaunch is not null)
        {
            return await GuestGuiLauncherHost.RunAsync(options.GuiLaunch).ConfigureAwait(false);
        }

        if (options.GuiUacWorker is not null)
        {
            return await GuestGuiUacWorkerHost.RunAsync(options.GuiUacWorker).ConfigureAwait(false);
        }

        if (options.InitPolicy)
        {
            GuestBackgroundHardening.RunOneShotTemplateBaselineBestEffort(
                options.ServiceName,
                options.GuestUsername);
            return 0;
        }

        GuestControlServer.TryDeletePreviousBinaryLeftover();

        using var diagnosticRingBuffer = new GuestDiagnosticRingBuffer();

        UnhandledExceptionEventHandler unhandledExceptionHandler = (_, eventArgs) =>
        {
            if (eventArgs.ExceptionObject is Exception ex)
            {
                diagnosticRingBuffer.Append(
                    LogLevel.Critical,
                    "GuestHost.UnhandledException",
                    $"Unhandled AppDomain exception (isTerminating={eventArgs.IsTerminating}).",
                    ex);
            }
            else
            {
                diagnosticRingBuffer.Append(
                    LogLevel.Critical,
                    "GuestHost.UnhandledException",
                    $"Unhandled non-Exception object (isTerminating={eventArgs.IsTerminating}): {eventArgs.ExceptionObject}");
            }
        };

        EventHandler<UnobservedTaskExceptionEventArgs> unobservedTaskHandler = (_, eventArgs) =>
        {
            diagnosticRingBuffer.Append(
                LogLevel.Error,
                "GuestHost.UnobservedTaskException",
                "Unobserved background task exception.",
                eventArgs.Exception);
        };

        AppDomain.CurrentDomain.UnhandledException += unhandledExceptionHandler;
        TaskScheduler.UnobservedTaskException += unobservedTaskHandler;

        try
        {
            IHostBuilder hostBuilder = Host.CreateDefaultBuilder(args)
                .ConfigureLogging(logging =>
                {
                    logging.ClearProviders();
                    logging.SetMinimumLevel(LogLevel.Debug);
                    if (options.ConsoleMode)
                    {
                        logging.AddSimpleConsole(console =>
                        {
                            console.SingleLine = true;
                            console.TimestampFormat = "HH:mm:ss ";
                        });
                        logging.AddFilter<ConsoleLoggerProvider>(null, LogLevel.Information);
                    }

                    logging.AddProvider(diagnosticRingBuffer);
                })
                .ConfigureServices(services =>
                {
                    services.AddSingleton(options);
                    services.AddSingleton(diagnosticRingBuffer);
                    services.AddSingleton(new GuestSessionKeyStore(
                        serviceName: options.ServiceName,
                        enableVolatileRegistryPersistence: !options.ConsoleMode,
                        requireAuthenticatedChannelsForVpnAndRdp: !options.ConsoleMode));
                    services.AddSingleton(sp => new Plan9MountManager(
                        transportFactory: null,
                        startWinFspDispatcher: true,
                        loggerFactory: sp.GetRequiredService<ILoggerFactory>()));
                    services.AddSingleton(sp =>
                    {
                        var collector = new KernelTelemetryCollector(
                            sp.GetRequiredService<ILogger<KernelTelemetryCollector>>(),
                            sessionName: string.IsNullOrWhiteSpace(options.EtwSessionName)
                                ? KernelTelemetryCollector.TraceSessionName
                                : options.EtwSessionName);
                        string? vpnDir = !string.IsNullOrWhiteSpace(options.VpnTunnelExecutablePath)
                            ? Path.GetDirectoryName(Path.GetFullPath(options.VpnTunnelExecutablePath.Trim().Trim('"')))
                            : null;
                        string? winFspDir = WinFspNative.TryReadWinFspInstallDir();
                        collector.ConfigureReverseMonitoringIdentity(
                            serviceName: options.ServiceName,
                            railTrackerPipeName: options.RailTrackerPipeName,
                            agentDirectory: null,
                            guestVpnDirectory: vpnDir,
                            winFspInstallDirectory: winFspDir);
                        return collector;
                    });
                    services.AddSingleton(sp => new GuestApiHookManager(
                        sp.GetRequiredService<KernelTelemetryCollector>(),
                        sp.GetRequiredService<ILogger<GuestApiHookManager>>()));
                    services.AddSingleton(sp => new GuestVpnTunnelService(
                        sp.GetRequiredService<KernelTelemetryCollector>(),
                        sp.GetRequiredService<ILogger<GuestVpnTunnelService>>(),
                        tunnelExecutablePath: options.VpnTunnelExecutablePath,
                        adapterName: options.VpnAdapterName,
                        sessionKeyStore: sp.GetRequiredService<GuestSessionKeyStore>()));
                    services.AddSingleton(sp => CreateRdpBridge(
                        options,
                        sp.GetRequiredService<GuestSessionKeyStore>(),
                        sp.GetRequiredService<ILogger<GuestRdpBridge>>()));
                    services.AddSingleton(sp => CreateControlServer(
                        options,
                        sp.GetRequiredService<Plan9MountManager>(),
                        sp.GetRequiredService<KernelTelemetryCollector>(),
                        sp.GetRequiredService<GuestApiHookManager>(),
                        sp.GetRequiredService<GuestVpnTunnelService>(),
                        sp.GetRequiredService<GuestDiagnosticRingBuffer>(),
                        sp.GetRequiredService<GuestSessionKeyStore>(),
                        sp.GetRequiredService<ILogger<GuestControlServer>>()));
                    services.AddHostedService<GuestAgentHostedService>();
                    if (!options.ConsoleMode && WindowsServiceHelpers.IsWindowsService())
                    {
                        string serviceName = string.IsNullOrWhiteSpace(options.ServiceName)
                            ? SandvisorConstants.GuestAgentServiceName
                            : options.ServiceName;
                        services.AddSingleton<IHostLifetime>(sp => new GuestWindowsServiceLifetime(
                            serviceName,
                            sp.GetRequiredService<IHostApplicationLifetime>(),
                            cancellationToken => sp.GetRequiredService<GuestControlServer>()
                                .NotifyOsShutdownAndDrainAsync(cancellationToken),
                            sp.GetRequiredService<ILogger<GuestWindowsServiceLifetime>>()));
                    }
                });

            using IHost host = hostBuilder.Build();
            await host.RunAsync().ConfigureAwait(false);
            return 0;
        }
        finally
        {
            AppDomain.CurrentDomain.UnhandledException -= unhandledExceptionHandler;
            TaskScheduler.UnobservedTaskException -= unobservedTaskHandler;
        }
    }

    private static GuestRdpBridge CreateRdpBridge(
        GuestAgentOptions options,
        GuestSessionKeyStore sessionKeyStore,
        ILogger<GuestRdpBridge> logger)
    {
        return options.RdpListenPort is int tcpPort
            ? GuestRdpBridge.CreateForTcpLoopback(tcpPort, options.RdpTargetPort, logger)
            : new GuestRdpBridge(options.RdpTargetPort, logger, sessionKeyStore);
    }

    private static GuestControlServer CreateControlServer(
        GuestAgentOptions options,
        Plan9MountManager mountManager,
        KernelTelemetryCollector telemetryCollector,
        GuestApiHookManager apiHookManager,
        GuestVpnTunnelService vpnTunnelService,
        GuestDiagnosticRingBuffer diagnosticRingBuffer,
        GuestSessionKeyStore sessionKeyStore,
        ILogger<GuestControlServer> logger)
    {
        return options.ControlListenPort is int tcpPort
            ? GuestControlServer.CreateForTcpLoopback(
                tcpPort,
                mountManager,
                ownsMountManager: false,
                logger: logger,
                railTrackerPipeName: options.RailTrackerPipeName,
                telemetryCollector: telemetryCollector,
                ownsTelemetryCollector: false,
                diagnosticRingBuffer: diagnosticRingBuffer,
                vpnTunnelService: vpnTunnelService,
                ownsVpnTunnelService: false,
                sessionKeyStore: sessionKeyStore,
                apiHookManager: apiHookManager,
                ownsApiHookManager: false)
            : new GuestControlServer(
                mountManager,
                ownsMountManager: false,
                logger: logger,
                railTrackerPipeName: options.RailTrackerPipeName ?? SandvisorConstants.GuestRailTrackerPipeName,
                telemetryCollector: telemetryCollector,
                ownsTelemetryCollector: false,
                applyGuestSessionHardening: !options.ConsoleMode,
                diagnosticRingBuffer: diagnosticRingBuffer,
                vpnTunnelService: vpnTunnelService,
                ownsVpnTunnelService: false,
                sessionKeyStore: sessionKeyStore,
                enforceRailCallerImagePath: !options.ConsoleMode,
                vpnExecutablePathForAcl: options.VpnTunnelExecutablePath,
                serviceName: options.ServiceName,
                rdpTargetPort: options.RdpTargetPort,
                apiHookManager: apiHookManager,
                ownsApiHookManager: false,
                guestUsername: options.GuestUsername);
    }

    private static void PrintUsage()
    {
        Console.WriteLine("Host Session Service");
        Console.WriteLine("Usage:");
        Console.WriteLine("  --service [--service-name <name>] [--pipe <name>] [--etw-session <name>] [--vpn-exe <path>] [--vpn-adapter <name>] [--user-name <name>]");
        Console.WriteLine("  --init-policy --service-name <name> [--user-name <name>]");
        Console.WriteLine("  --console [--control-port <port>] [--rdp-listen-port <port>] [--rdp-target-port <port>]");
        Console.WriteLine("  --rail-exec [--workdir <dir>] [--file <path> | --exe <path>] [--args <args>] [--pipe <name>] [--grace-seconds <n>]");
    }
}

internal sealed record GuestAgentOptions(
    bool ConsoleMode,
    bool ShowHelp,
    int? ControlListenPort,
    int? RdpListenPort,
    int RdpTargetPort,
    string? RailTrackerPipeName,
    RailExecOptions? RailExec,
    string? ServiceName = null,
    string? EtwSessionName = null,
    string? VpnTunnelExecutablePath = null,
    string? VpnAdapterName = null,
    bool InitPolicy = false,
    GuiHelperOptions? GuiHelper = null,
    GuiLaunchOptions? GuiLaunch = null,
    GuiUacWorkerOptions? GuiUacWorker = null,
    string GuestUsername = SandvisorConstants.DefaultGuestUsername)
{
    public static GuestAgentOptions Parse(string[] args)
    {
        bool consoleMode = false;
        bool showHelp = false;
        bool railExecMode = false;
        bool guiHelperMode = false;
        bool guiLaunchMode = false;
        bool guiUacMode = false;
        bool guiLaunchElevated = false;
        bool initPolicyMode = false;
        int? controlListenPort = null;
        int? rdpListenPort = null;
        int rdpTargetPort = GuestRdpBridge.DefaultRdpPort;
        string? railTrackerPipeName = null;
        string? resultPipeName = null;
        int parentProcessId = 0;
        string? serviceName = null;
        string? etwSessionName = null;
        string? vpnTunnelExecutablePath = null;
        string? vpnAdapterName = null;
        string? guestUsername = null;
        string? railExe = null;
        string? railFile = null;
        string? railWorkDir = null;
        string? railArgs = null;
        int railGraceSeconds = 30;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (TryConsumeOptionValue(args, ref i, "--workdir", out string? workDirValue))
            {
                railWorkDir = workDirValue;
                continue;
            }

            if (TryConsumeOptionValue(args, ref i, "--exe", out string? exeValue))
            {
                railExe = exeValue;
                continue;
            }

            if (TryConsumeOptionValue(args, ref i, "--file", out string? fileValue))
            {
                railFile = fileValue;
                continue;
            }

            if (TryConsumeOptionValue(args, ref i, "--args", out string? argsValue))
            {
                railArgs = argsValue;
                continue;
            }

            if (TryConsumeOptionValue(args, ref i, "--pipe", out string? pipeValue))
            {
                railTrackerPipeName = pipeValue;
                continue;
            }

            if (TryConsumeOptionValue(args, ref i, "--result-pipe", out string? resultPipeValue))
            {
                resultPipeName = resultPipeValue;
                continue;
            }

            if (TryConsumeOptionValue(args, ref i, "--parent-pid", out string? parentPidValue))
            {
                if (int.TryParse(parentPidValue, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedPid)
                    && parsedPid > 0)
                {
                    parentProcessId = parsedPid;
                }

                continue;
            }

            if (TryConsumeOptionValue(args, ref i, "--service-name", out string? svcValue))
            {
                serviceName = svcValue;
                continue;
            }

            if (TryConsumeOptionValue(args, ref i, "--etw-session", out string? etwValue))
            {
                etwSessionName = etwValue;
                continue;
            }

            if (TryConsumeOptionValue(args, ref i, "--vpn-exe", out string? vpnExeValue))
            {
                vpnTunnelExecutablePath = vpnExeValue;
                continue;
            }

            if (TryConsumeOptionValue(args, ref i, "--vpn-adapter", out string? vpnAdapterValue))
            {
                vpnAdapterName = vpnAdapterValue;
                continue;
            }

            if (TryConsumeOptionValue(args, ref i, "--user-name", out string? userNameValue))
            {
                guestUsername = userNameValue;
                continue;
            }

            if (TryConsumeOptionValue(args, ref i, "--grace-seconds", out string? graceValue))
            {
                if (!int.TryParse(graceValue, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedGrace)
                    || parsedGrace < 0)
                {
                    throw new ArgumentOutOfRangeException(
                        nameof(args),
                        graceValue,
                        $"Invalid grace period '{graceValue}' specified for '--grace-seconds'.");
                }

                railGraceSeconds = parsedGrace;
                continue;
            }

            switch (arg)
            {
                case "--rail-exec":
                    railExecMode = true;
                    break;
                case "--gui-helper":
                    guiHelperMode = true;
                    break;
                case "--gui-launch":
                    guiLaunchMode = true;
                    break;
                case "--gui-uac":
                    guiUacMode = true;
                    break;
                case "--elevated":
                    guiLaunchElevated = true;
                    break;
                case "--init-policy":
                    initPolicyMode = true;
                    break;
                case "--console":
                    consoleMode = true;
                    break;
                case "-h" or "--help" or "help":
                    showHelp = true;
                    break;
                case "--control-port" when i + 1 < args.Length:
                    controlListenPort = ParsePort(args[++i], "--control-port", allowZero: true);
                    break;
                case "--rdp-listen-port" when i + 1 < args.Length:
                    rdpListenPort = ParsePort(args[++i], "--rdp-listen-port", allowZero: true);
                    break;
                case "--rdp-target-port" when i + 1 < args.Length:
                    rdpTargetPort = ParsePort(args[++i], "--rdp-target-port", allowZero: false);
                    break;
            }
        }

        RailExecOptions? railExec = railExecMode
            ? new RailExecOptions(
                ExecutablePath: railExe,
                FilePath: railFile,
                WorkingDirectory: railWorkDir,
                Arguments: railArgs,
                PipeName: string.IsNullOrWhiteSpace(railTrackerPipeName)
                    ? SandvisorConstants.GuestRailTrackerPipeName
                    : railTrackerPipeName,
                GracePeriodSeconds: railGraceSeconds)
            : null;

        GuiHelperOptions? guiHelper = guiHelperMode
            ? new GuiHelperOptions(
                PipeName: railTrackerPipeName ?? string.Empty,
                ParentProcessId: parentProcessId)
            : null;

        GuiLaunchOptions? guiLaunch = guiLaunchMode
            ? new GuiLaunchOptions(
                ExecutablePath: railExe,
                FilePath: railFile,
                WorkingDirectory: railWorkDir,
                Arguments: railArgs,
                ResultPipeName: resultPipeName ?? string.Empty,
                RailTrackerPipeName: railTrackerPipeName,
                Elevated: guiLaunchElevated)
            : null;

        GuiUacWorkerOptions? guiUacWorker = guiUacMode
            ? new GuiUacWorkerOptions(
                PipeName: railTrackerPipeName ?? string.Empty,
                ParentProcessId: parentProcessId)
            : null;

        return new GuestAgentOptions(
            ConsoleMode: consoleMode,
            ShowHelp: showHelp,
            ControlListenPort: controlListenPort,
            RdpListenPort: rdpListenPort,
            RdpTargetPort: rdpTargetPort,
            RailTrackerPipeName: railTrackerPipeName,
            RailExec: railExec,
            ServiceName: serviceName,
            EtwSessionName: etwSessionName,
            VpnTunnelExecutablePath: vpnTunnelExecutablePath,
            VpnAdapterName: vpnAdapterName,
            InitPolicy: initPolicyMode,
            GuiHelper: guiHelper,
            GuiLaunch: guiLaunch,
            GuiUacWorker: guiUacWorker,
            // Services registered by templates created before the username became configurable have no
            // --user-name argument, and those templates always use the built-in default account.
            GuestUsername: string.IsNullOrWhiteSpace(guestUsername)
                ? SandvisorConstants.DefaultGuestUsername
                : guestUsername.Trim());
    }

    private static bool TryConsumeOptionValue(
        string[] args,
        ref int index,
        string optionName,
        out string? value)
    {
        string current = args[index];
        if (string.Equals(current, optionName, StringComparison.OrdinalIgnoreCase))
        {
            if (index + 1 < args.Length)
            {
                value = args[++index];
                return true;
            }

            value = null;
            return true;
        }

        string prefix = optionName + "=";
        if (current.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            value = current[prefix.Length..];
            return true;
        }

        value = null;
        return false;
    }

    private static int ParsePort(string rawValue, string flagName, bool allowZero)
    {
        if (!int.TryParse(rawValue, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
            || parsed > ushort.MaxValue
            || (allowZero ? parsed < 0 : parsed <= 0))
        {
            throw new ArgumentOutOfRangeException(
                flagName,
                rawValue,
                $"Invalid port '{rawValue}' specified for '{flagName}'.");
        }

        return parsed;
    }
}

internal sealed class GuestAgentHostedService : IHostedService
{
    private readonly GuestRdpBridge _rdpBridge;
    private readonly GuestControlServer _controlServer;
    private readonly GuestVpnTunnelService _vpnTunnelService;
    private readonly Plan9MountManager _mountManager;
    private readonly GuestApiHookManager _apiHookManager;
    private readonly KernelTelemetryCollector _telemetryCollector;
    private readonly GuestAgentOptions _options;
    private readonly ILogger<GuestAgentHostedService> _logger;

    public GuestAgentHostedService(
        GuestRdpBridge rdpBridge,
        GuestControlServer controlServer,
        GuestVpnTunnelService vpnTunnelService,
        Plan9MountManager mountManager,
        GuestApiHookManager apiHookManager,
        KernelTelemetryCollector telemetryCollector,
        GuestAgentOptions options,
        ILogger<GuestAgentHostedService> logger)
    {
        _rdpBridge = rdpBridge;
        _controlServer = controlServer;
        _vpnTunnelService = vpnTunnelService;
        _mountManager = mountManager;
        _apiHookManager = apiHookManager;
        _telemetryCollector = telemetryCollector;
        _options = options;
        _logger = logger;
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        GuestAgentHostLog.Starting(_logger, GuestControlServer.AgentVersion, _options.ConsoleMode);

        bool rdpStarted = false;
        try
        {
            _rdpBridge.Start();
            rdpStarted = true;
            _controlServer.Start();
            GuestAgentHostLog.Started(_logger);
        }
        catch
        {
            if (rdpStarted)
            {
                await _rdpBridge.DisposeAsync().ConfigureAwait(false);
            }

            throw;
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        GuestAgentHostLog.Stopping(_logger);

        await _controlServer.DisposeAsync().ConfigureAwait(false);
        await _vpnTunnelService.DisposeAsync().ConfigureAwait(false);
        await _rdpBridge.DisposeAsync().ConfigureAwait(false);
        await _mountManager.DisposeAsync().ConfigureAwait(false);
        _apiHookManager.Dispose();
        _telemetryCollector.Dispose();

        GuestAgentHostLog.Stopped(_logger);
    }
}

internal static partial class GuestAgentHostLog
{
    [LoggerMessage(
        EventId = 4001,
        Level = LogLevel.Information,
        Message = "Starting guest session host v{Version} (ConsoleMode={ConsoleMode}).")]
    internal static partial void Starting(ILogger logger, string version, bool consoleMode);

    [LoggerMessage(
        EventId = 4002,
        Level = LogLevel.Information,
        Message = "Guest session host started successfully.")]
    internal static partial void Started(ILogger logger);

    [LoggerMessage(
        EventId = 4003,
        Level = LogLevel.Information,
        Message = "Stopping guest session host.")]
    internal static partial void Stopping(ILogger logger);

    [LoggerMessage(
        EventId = 4004,
        Level = LogLevel.Information,
        Message = "Guest session host stopped.")]
    internal static partial void Stopped(ILogger logger);
}
