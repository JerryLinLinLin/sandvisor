using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Sandvisor.Service.Hosting;

internal static class ServiceHostRunner
{
    /// <summary>
    /// Runs the host until it stops. Unlike <see cref="HostingAbstractionsHostExtensions.RunAsync"/>, this also returns
    /// when something that the host owns hangs while it is released: the process has to end, or the next service would
    /// run beside it.
    /// </summary>
    public static async Task RunAsync(IHost host, TimeSpan disposeLimit)
    {
        CancellationToken stopping = host.Services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping;
        try
        {
            try
            {
                await host.StartAsync().ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stopping.IsCancellationRequested)
            {
                // Windows can stop the service while it still starts. The stop below cleans up what has started.
            }

            await host.WaitForShutdownAsync().ConfigureAwait(false);
        }
        finally
        {
            Task disposal = Task.Run(() => DisposeHostAsync(host));
            if (await Task.WhenAny(disposal, Task.Delay(disposeLimit)).ConfigureAwait(false) == disposal)
            {
                await disposal.ConfigureAwait(false);
            }
        }
    }

    private static async Task DisposeHostAsync(IHost host)
    {
        if (host is IAsyncDisposable asyncDisposable)
        {
            await asyncDisposable.DisposeAsync().ConfigureAwait(false);
        }
        else
        {
            host.Dispose();
        }
    }
}
