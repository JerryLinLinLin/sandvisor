using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Sandvisor.Service.Ipc;
using Sandvisor.Service.Orchestration;

namespace Sandvisor.Service.Hosting;

internal sealed partial class SandvisorControlHostedService : IHostedService
{
    private readonly SandboxOrchestrator _orchestrator;
    private readonly NamedPipeIpcServer _ipcServer;
    private readonly ServiceHostOptions _options;
    private readonly ServiceStopLimits _stopLimits;
    private readonly ILogger<SandvisorControlHostedService> _logger;

    public SandvisorControlHostedService(
        SandboxOrchestrator orchestrator,
        NamedPipeIpcServer ipcServer,
        ServiceHostOptions options,
        ServiceStopLimits stopLimits,
        ILogger<SandvisorControlHostedService> logger)
    {
        _orchestrator = orchestrator;
        _ipcServer = ipcServer;
        _options = options;
        _stopLimits = stopLimits;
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

        // Some of this calls into Windows, and could block before there is anything to wait for.
        Task cleanup = Task.Run(CleanUpAsync, CancellationToken.None);
        Task limit = Task.Delay(_stopLimits.Cleanup, cancellationToken);
        if (await Task.WhenAny(cleanup, limit).ConfigureAwait(false) != cleanup)
        {
            LogServiceStopTimedOut(_logger, _stopLimits.Cleanup.TotalSeconds);
            return;
        }

        await cleanup.ConfigureAwait(false);
        LogServiceStopped(_logger);
    }

    private async Task CleanUpAsync()
    {
        using (var requestDrainCts = new CancellationTokenSource(_stopLimits.RequestDrain))
        {
            await _ipcServer.StopAsync(requestDrainCts.Token).ConfigureAwait(false);
        }

        await _orchestrator.DisposeAsync().ConfigureAwait(false);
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

    [LoggerMessage(
        EventId = 4005,
        Level = LogLevel.Warning,
        Message = "Sandvisor.Service did not finish its clean-up within {LimitSeconds} seconds and stops without it. The next start ends the virtual machines that are left.")]
    private static partial void LogServiceStopTimedOut(ILogger logger, double limitSeconds);
}
