using System.Runtime.CompilerServices;
using System.ServiceProcess;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Sandvisor.Service.Hosting;

/// <summary>
/// Also stops the service when the PC shuts down, early enough to shut down Windows in the persistent sandboxes. The
/// usual notification leaves a service a few seconds, the one before it (pre-shutdown) as long as Setup has set.
/// </summary>
internal sealed class SandvisorServiceLifetime : WindowsServiceLifetime
{
    private const int ServiceAcceptPreshutdown = 0x100;
    private const int ServiceControlPreshutdown = 0x0F;

    private readonly TimeSpan _shutdownTimeout;

    public SandvisorServiceLifetime(
        IHostEnvironment environment,
        IHostApplicationLifetime applicationLifetime,
        ILoggerFactory loggerFactory,
        IOptions<HostOptions> hostOptions,
        IOptions<WindowsServiceLifetimeOptions> windowsServiceOptions)
        : base(environment, applicationLifetime, loggerFactory, hostOptions, windowsServiceOptions)
    {
        _shutdownTimeout = hostOptions.Value.ShutdownTimeout;

        // ServiceBase passes unknown controls on, but has no property to accept this one.
        AcceptedCommands(this) |= ServiceAcceptPreshutdown;
    }

    internal bool AcceptsPreshutdown => (AcceptedCommands(this) & ServiceAcceptPreshutdown) != 0;

    protected override void OnCustomCommand(int command)
    {
        if (command == ServiceControlPreshutdown)
        {
            Stop();
            return;
        }

        base.OnCustomCommand(command);
    }

    protected override void OnStop()
    {
        try
        {
            RequestAdditionalTime(_shutdownTimeout);
        }
        catch (InvalidOperationException)
        {
            // ServiceBase changes its state for a moment when a second stop arrives. This is only a hint for Windows.
        }

        base.OnStop();
    }

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_acceptedCommands")]
    private static extern ref int AcceptedCommands(ServiceBase service);
}
