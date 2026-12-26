using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Console;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Diagnostics;
using Sandvisor.Service.Ipc;
using Sandvisor.Service.Orchestration;

namespace Sandvisor.Service;

internal static partial class Program
{
    private sealed record ServiceHostOptions(
        bool ConsoleMode,
        string DataRootPath,
        string PipeName,
        bool ShowHelp);

    private sealed partial class SandvisorControlHostedService : IHostedService
    {
        private readonly SandboxOrchestrator _orchestrator;
        private readonly NamedPipeIpcServer _ipcServer;
        private readonly ServiceHostOptions _options;
        private readonly ILogger<SandvisorControlHostedService> _logger;

        public SandvisorControlHostedService(
            SandboxOrchestrator orchestrator,
            NamedPipeIpcServer ipcServer,
            ServiceHostOptions options,
            ILogger<SandvisorControlHostedService> logger)
        {
            _orchestrator = orchestrator;
            _ipcServer = ipcServer;
            _options = options;
            _logger = logger;
        }

        public async Task StartAsync(CancellationToken cancellationToken)
        {
            LogServiceStarting(_logger, _options.ConsoleMode, _options.DataRootPath, _options.PipeName);
            _ipcServer.PreBindInitialPipe();
            await _orchestrator.InitializeAsync(cancellationToken).ConfigureAwait(false);
            _ipcServer.Start();
            LogServiceStarted(_logger, _options.PipeName);
        }

        public async Task StopAsync(CancellationToken cancellationToken)
        {
            LogServiceStopping(_logger);
            await _ipcServer.StopAsync(cancellationToken).ConfigureAwait(false);
            await _orchestrator.DisposeAsync().ConfigureAwait(false);
            LogServiceStopped(_logger);
        }

        [LoggerMessage(
            EventId = 4001,
            Level = LogLevel.Information,
            Message = "Starting Sandvisor.Service (console={ConsoleMode}, dataRoot={DataRoot}, pipe={PipeName}).")]
        private static partial void LogServiceStarting(
            ILogger logger,
            bool consoleMode,
            string dataRoot,
            string pipeName);

        [LoggerMessage(
            EventId = 4002,
            Level = LogLevel.Information,
            Message = "Sandvisor.Service is ready and accepting IPC requests on pipe '{PipeName}'.")]
        private static partial void LogServiceStarted(ILogger logger, string pipeName);

        [LoggerMessage(
            EventId = 4003,
            Level = LogLevel.Information,
            Message = "Stopping Sandvisor.Service and tearing down managed sandboxes.")]
        private static partial void LogServiceStopping(ILogger logger);

        [LoggerMessage(
            EventId = 4004,
            Level = LogLevel.Information,
            Message = "Sandvisor.Service stopped cleanly.")]
        private static partial void LogServiceStopped(ILogger logger);
    }

    public static async Task<int> Main(string[] args)
    {
        ProcessHardening.HardenDllSearchOrder();
        SqliteDatabaseSupport.EnsureSqliteInitialized();

        ServiceHostOptions options;
        try
        {
            options = ParseArguments(args);
        }
        catch (ArgumentException ex)
        {
            await Console.Error.WriteLineAsync($"Sandvisor.Service argument error: {ex.Message}").ConfigureAwait(false);
            PrintUsage();
            return 2;
        }

        if (options.ShowHelp)
        {
            PrintUsage();
            return 0;
        }

        _ = DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
            options.DataRootPath,
            quarantineUntrustedExisting: true,
            takeOwnershipIfExistingRealDirectory: false);

        using var fileLoggerProvider = new RollingFileLoggerProvider(options.DataRootPath);

        UnhandledExceptionEventHandler unhandledExceptionHandler = (_, eventArgs) =>
        {
            if (eventArgs.ExceptionObject is Exception ex)
            {
                fileLoggerProvider.RecordUnhandledError(
                    "Sandvisor.Service.UnhandledException",
                    $"Unhandled AppDomain exception (isTerminating={eventArgs.IsTerminating}).",
                    ex,
                    isCritical: true);
            }
            else
            {
                fileLoggerProvider.RecordUnhandledError(
                    "Sandvisor.Service.UnhandledException",
                    $"Unhandled non-Exception object (isTerminating={eventArgs.IsTerminating}): {eventArgs.ExceptionObject}",
                    exception: null,
                    isCritical: true);
            }
        };

        EventHandler<UnobservedTaskExceptionEventArgs> unobservedTaskHandler = (_, eventArgs) =>
        {
            fileLoggerProvider.RecordUnhandledError(
                "Sandvisor.Service.UnobservedTaskException",
                "Unobserved background task exception.",
                eventArgs.Exception,
                isCritical: false);
        };

        AppDomain.CurrentDomain.UnhandledException += unhandledExceptionHandler;
        TaskScheduler.UnobservedTaskException += unobservedTaskHandler;

        bool fatalLogged = false;
        try
        {
            IHostBuilder hostBuilder = new HostBuilder()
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

                    logging.AddProvider(fileLoggerProvider);
                })
                .ConfigureServices(services =>
                {
                    services.AddSingleton(options);
                    services.AddSingleton(fileLoggerProvider);
                    services.AddSingleton<Sandvisor.Core.Diagnostics.IDiagnosticSink>(sp =>
                        new LoggerDiagnosticSinkAdapter(sp.GetRequiredService<ILoggerFactory>()));
                    services.AddSingleton(_ => new SandvisorConfigStore(options.DataRootPath));
                    services.AddSingleton(_ => new VhdxManager());
                    services.AddSingleton(sp => new BaseImageBuilder(
                        sp.GetRequiredService<VhdxManager>(),
                        sp.GetRequiredService<Sandvisor.Core.Diagnostics.IDiagnosticSink>()));
                    services.AddSingleton(sp => new HcsComputeManager(
                        diagnosticSink: sp.GetRequiredService<Sandvisor.Core.Diagnostics.IDiagnosticSink>()));
                    services.AddSingleton(sp => new HcnNetworkManager(
                        diagnosticSink: sp.GetRequiredService<Sandvisor.Core.Diagnostics.IDiagnosticSink>()));
                    services.AddSingleton(sp => new GpuDriverCacheManager(
                        sp.GetRequiredService<SandvisorConfigStore>().CacheDirectory,
                        sp.GetRequiredService<VhdxManager>(),
                        sp.GetRequiredService<Sandvisor.Core.Diagnostics.IDiagnosticSink>()));
                    services.AddSingleton(sp => new GuestControlClient(
                        sp.GetRequiredService<ILogger<GuestControlClient>>()));
                    services.AddSingleton(sp => new WarmStandbyPool(
                        sp.GetRequiredService<SandvisorConfigStore>(),
                        sp.GetRequiredService<HcsComputeManager>(),
                        sp.GetRequiredService<HcnNetworkManager>(),
                        sp.GetRequiredService<VhdxManager>(),
                        sp.GetRequiredService<ILogger<WarmStandbyPool>>(),
                        isHostEnvironmentReady: null,
                        guestControlClient: sp.GetRequiredService<GuestControlClient>(),
                        gpuDriverCacheManager: sp.GetRequiredService<GpuDriverCacheManager>()));
                    services.AddSingleton(sp => new SandboxOrchestrator(
                        sp.GetRequiredService<SandvisorConfigStore>(),
                        sp.GetRequiredService<HcsComputeManager>(),
                        sp.GetRequiredService<HcnNetworkManager>(),
                        sp.GetRequiredService<VhdxManager>(),
                        sp.GetRequiredService<BaseImageBuilder>(),
                        sp.GetRequiredService<WarmStandbyPool>(),
                        templateProvisioningHook: null,
                        logger: sp.GetRequiredService<ILogger<SandboxOrchestrator>>(),
                        ownsDependencies: false,
                        onDebugLogLevelChanged: fileLoggerProvider.SetDebugEnabled,
                        onBeforeDiagnosticsExport: fileLoggerProvider.Flush,
                        guestControlClient: sp.GetRequiredService<GuestControlClient>(),
                        gpuDriverCacheManager: sp.GetRequiredService<GpuDriverCacheManager>()));
                    services.AddSingleton(sp => new NamedPipeIpcServer(
                        sp.GetRequiredService<SandboxOrchestrator>(),
                        options.PipeName,
                        allowedUserSid: null,
                        sp.GetRequiredService<ILogger<NamedPipeIpcServer>>()));
                    services.AddSingleton<IHostedService>(sp => new SandvisorControlHostedService(
                        sp.GetRequiredService<SandboxOrchestrator>(),
                        sp.GetRequiredService<NamedPipeIpcServer>(),
                        options,
                        sp.GetRequiredService<ILogger<SandvisorControlHostedService>>()));
                });

            if (options.ConsoleMode)
            {
                hostBuilder.UseConsoleLifetime();
            }
            else
            {
                hostBuilder.UseWindowsService(serviceOptions =>
                {
                    serviceOptions.ServiceName = SandvisorConstants.ServiceName;
                });
            }

            using IHost host = hostBuilder.Build();
            try
            {
                await host.RunAsync().ConfigureAwait(false);
                return 0;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                fatalLogged = true;
                fileLoggerProvider.RecordUnhandledError(
                    "Sandvisor.Service.Host",
                    "Sandvisor.Service host terminated with an unhandled exception.",
                    ex,
                    isCritical: true);
                throw;
            }
        }
        catch (Exception ex) when (!fatalLogged && ex is not OutOfMemoryException)
        {
            fileLoggerProvider.RecordUnhandledError(
                "Sandvisor.Service.Host",
                "Sandvisor.Service failed during host initialization.",
                ex,
                isCritical: true);
            throw;
        }
        finally
        {
            AppDomain.CurrentDomain.UnhandledException -= unhandledExceptionHandler;
            TaskScheduler.UnobservedTaskException -= unobservedTaskHandler;
        }
    }

    private static ServiceHostOptions ParseArguments(string[] args)
    {
        bool consoleMode = false;
        bool showHelp = false;
        string dataRootPath = SandvisorConstants.DefaultDataRoot;
        string pipeName = SandvisorConstants.PipeName;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (string.Equals(arg, "--console", StringComparison.OrdinalIgnoreCase))
            {
                consoleMode = true;
                continue;
            }

            if (string.Equals(arg, "-h", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "--help", StringComparison.OrdinalIgnoreCase))
            {
                showHelp = true;
                continue;
            }

            if (string.Equals(arg, "--data-root", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                {
                    throw new ArgumentException("Option '--data-root' requires a directory path value.");
                }

                dataRootPath = Path.GetFullPath(args[++i].Trim().Trim('"'));
                continue;
            }

            if (arg.StartsWith("--data-root=", StringComparison.OrdinalIgnoreCase))
            {
                string value = arg["--data-root=".Length..].Trim().Trim('"');
                if (string.IsNullOrWhiteSpace(value))
                {
                    throw new ArgumentException("Option '--data-root=' requires a non-empty directory path.");
                }

                dataRootPath = Path.GetFullPath(value);
                continue;
            }

            if (string.Equals(arg, "--pipe", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                {
                    throw new ArgumentException("Option '--pipe' requires a pipe name value.");
                }

                pipeName = args[++i].Trim();
                continue;
            }

            if (arg.StartsWith("--pipe=", StringComparison.OrdinalIgnoreCase))
            {
                string value = arg["--pipe=".Length..].Trim();
                if (string.IsNullOrWhiteSpace(value))
                {
                    throw new ArgumentException("Option '--pipe=' requires a non-empty pipe name.");
                }

                pipeName = value;
                continue;
            }

            throw new ArgumentException($"Unknown command-line argument '{arg}'.");
        }

        return new ServiceHostOptions(consoleMode, dataRootPath, pipeName, showHelp);
    }

    private static void PrintUsage()
    {
        Console.WriteLine("Sandvisor Virtualization Control Service");
        Console.WriteLine("Usage:");
        Console.WriteLine("  Sandvisor.Service.exe [--console] [--data-root <path>] [--pipe <name>]");
    }
}
