using System.ComponentModel;
using System.Diagnostics;
using Sandvisor.Core.Interop;

namespace Sandvisor.GuestAgent.Services;

internal enum DetachedInstallerOutcome
{
    NotFound = 0,
    Exited = 1,
    TimedOut = 2,
}

/// <summary>
/// Waits for installers that are still running after WinGet has reported success.
/// Squirrel installers do not install with administrator rights. They ask Explorer to start them again as a normal
/// user and exit with code 0 at once, so WinGet reports success before anything is installed. Explorer is the parent
/// of the second process, so no process tree or job of WinGet contains it, but it still runs from the folder WinGet
/// downloaded it to.
/// </summary>
internal static class DetachedInstallerMonitor
{
    /// <summary>
    /// The part of the download path that does not depend on the user name, which Windows can shorten to 8.3 form.
    /// </summary>
    internal const string WingetDownloadFolder = @"\AppData\Local\Temp\WinGet\";

    private const int MaxImagePathChars = 1024;

    private static readonly TimeSpan s_pollInterval = TimeSpan.FromMilliseconds(500);

    /// <summary>
    /// Waits until no process runs from <paramref name="downloadFolder"/>. The time limit and cancellation end these
    /// processes, as they end the installers that WinGet still tracks.
    /// </summary>
    internal static async Task<DetachedInstallerOutcome> WaitForExitAsync(
        string downloadFolder,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(downloadFolder);

        long startTimestamp = Stopwatch.GetTimestamp();
        DetachedInstallerOutcome outcomeWhenIdle = DetachedInstallerOutcome.NotFound;
        try
        {
            while (FindProcessIds(downloadFolder).Count > 0)
            {
                outcomeWhenIdle = DetachedInstallerOutcome.Exited;
                if (Stopwatch.GetElapsedTime(startTimestamp) >= timeout)
                {
                    EndProcesses(downloadFolder);
                    return DetachedInstallerOutcome.TimedOut;
                }

                await Task.Delay(s_pollInterval, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            EndProcesses(downloadFolder);
            throw;
        }

        return outcomeWhenIdle;
    }

    private static List<int> FindProcessIds(string downloadFolder)
    {
        var processIds = new List<int>();
        Process[] processes = Process.GetProcesses();
        for (int i = 0; i < processes.Length; i++)
        {
            using Process process = processes[i];
            if (TryGetImagePath(process.Id)?.Contains(downloadFolder, StringComparison.OrdinalIgnoreCase) == true)
            {
                processIds.Add(process.Id);
            }
        }

        return processIds;
    }

    private static void EndProcesses(string downloadFolder)
    {
        List<int> processIds = FindProcessIds(downloadFolder);
        for (int i = 0; i < processIds.Count; i++)
        {
            try
            {
                using Process process = Process.GetProcessById(processIds[i]);
                process.Kill(entireProcessTree: true);
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception or AggregateException)
            {
                // The process has ended already or is ending.
            }
        }
    }

    private static unsafe string? TryGetImagePath(int processId)
    {
        if (processId <= 0)
        {
            return null;
        }

        using SafeKernelHandle handle = GuestSystemNative.OpenProcess(
            GuestSystemNative.ProcessQueryLimitedInformation,
            inheritHandle: false,
            (uint)processId);
        if (handle.IsInvalid)
        {
            return null;
        }

        char* buffer = stackalloc char[MaxImagePathChars];
        uint size = MaxImagePathChars;
        return GuestSystemNative.QueryFullProcessImageNameW(handle, 0u, buffer, ref size) && size > 0
            ? new string(buffer, 0, (int)size)
            : null;
    }
}
