namespace Sandvisor.Service.Hosting;

/// <summary>
/// How long each part of a service stop may take. A persistent sandbox needs up to 20 seconds to shut down its Windows.
/// Setup, and Windows when the PC restarts, wait 45 seconds for the whole stop.
/// </summary>
/// <param name="RequestDrain">For requests that are still running to react to their cancellation.</param>
/// <param name="Cleanup">For all of the clean-up, requests included. Virtual machines that are left end at the next start.</param>
/// <param name="HostShutdown">For the host. Has to be longer than <paramref name="Cleanup"/>: when it runs out, the host throws.</param>
/// <param name="HostDispose">For releasing what is left, after the service has reported that it stopped.</param>
internal sealed record ServiceStopLimits(
    TimeSpan RequestDrain,
    TimeSpan Cleanup,
    TimeSpan HostShutdown,
    TimeSpan HostDispose)
{
    public static ServiceStopLimits Default { get; } = new(
        RequestDrain: TimeSpan.FromSeconds(10),
        Cleanup: TimeSpan.FromSeconds(35),
        HostShutdown: TimeSpan.FromSeconds(40),
        HostDispose: TimeSpan.FromSeconds(3));
}
