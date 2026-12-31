using System.Runtime.InteropServices;
using Sandvisor.Core.Models;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Picks opens of ordinary processes that the guest still reports under load. The host tells a program that
/// lists every process from one that goes straight for lsass by the other processes it opened with the same
/// access around that time. Without them, an ordinary process list would look like credential theft.
/// </summary>
internal sealed class ProcessListingSampler
{
    // The host needs five other processes within ten seconds.
    private const int OpensPerWindow = 8;
    private const long WindowMilliseconds = 5_000;
    private const int MaxWindows = 128;

    private readonly Dictionary<(int CallerPid, int Access), Window> _windows = [];

    private sealed class Window(long startedAt)
    {
        public long StartedAt { get; } = startedAt;

        public HashSet<int> Targets { get; } = [];
    }

    /// <summary>Returns whether to report this open although no rule needs the record itself.</summary>
    public bool Takes(TelemetryApiEvent apiEvent, long nowMilliseconds)
    {
        const string AccessLabel = "access=";
        if (apiEvent.ApiName != "NtOpenProcess"
            || apiEvent.TargetProcessId <= 0
            || apiEvent.TargetProcessId == apiEvent.ProcessId
            || apiEvent.ReturnStatus == ApiEventShedPolicy.InvalidClientId
            || apiEvent.ArgumentsSummary is not { } arguments
            || !arguments.Contains("PROCESS_VM_READ", StringComparison.Ordinal))
        {
            return false;
        }

        ReadOnlySpan<char> access = arguments.AsSpan(Math.Max(0, arguments.IndexOf(AccessLabel, StringComparison.Ordinal)));
        (int, int) key = (apiEvent.ProcessId, string.GetHashCode(access));
        if (_windows.Count >= MaxWindows && !_windows.ContainsKey(key))
        {
            RemoveEnded(nowMilliseconds);
            if (_windows.Count >= MaxWindows)
            {
                return false;
            }
        }

        ref Window? window = ref CollectionsMarshal.GetValueRefOrAddDefault(_windows, key, out _);
        if (window is null || nowMilliseconds - window.StartedAt >= WindowMilliseconds)
        {
            window = new Window(nowMilliseconds);
        }

        return window.Targets.Count < OpensPerWindow && window.Targets.Add(apiEvent.TargetProcessId);
    }

    private void RemoveEnded(long nowMilliseconds)
    {
        foreach (((int, int) key, Window window) in _windows)
        {
            if (nowMilliseconds - window.StartedAt >= WindowMilliseconds)
            {
                _windows.Remove(key);
            }
        }
    }
}
