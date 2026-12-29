using Sandvisor.Core.Models;

namespace Sandvisor.Service.Detection;

// Boot-local process snapshots. A hook carries only the target PID, so the event
// must fall in exactly one observed generation. Never pick the newest snapshot.
internal sealed class HookProcessLifetimes(int capacity)
{
    private readonly record struct Lifetime(DateTimeOffset Start, DateTimeOffset? Exit)
    {
        public bool Contains(DateTimeOffset time) => time >= Start && (Exit is null || time <= Exit);
    }

    private readonly Dictionary<int, Dictionary<ulong, Lifetime>?> _byPid = [];
    private int _count;

    public bool Incomplete { get; private set; }

    // Exclude both the collector high-bit fallback and the adapter-generated
    // PID/time prefix. Neither is an observed kernel process start key.
    public static bool IsKnown(int pid, ulong processStartKey) =>
        pid > 0 && processStartKey is > 0 and <= long.MaxValue
        && (processStartKey & 0xF000_0000_0000_0000UL) != 0x2000_0000_0000_0000UL;

    // Callers match the PID and validate the full lifetime before using a replacement.
    // Either the original timestamp is identical, or the collector explicitly linked
    // the early snapshot to a kernel start that predates it.
    internal static bool ReplacesProvisionalRoot(TelemetryProcessRecord process, DateTimeOffset start) =>
        process.IsTrackedRoot && IsKnown(process.ProcessId, process.ProcessStartKey)
        && (process.ProvisionalStartUtc is { } marker
            ? marker == start && process.StartedAtUtc < marker
                && (process.ExitedAtUtc is null || process.ExitedAtUtc >= marker)
            : process.StartedAtUtc == start);

    public void Clear()
    {
        _byPid.Clear();
        _count = 0;
        Incomplete = false;
    }

    public void Observe(TelemetryProcessRecord process)
    {
        int pid = process.ProcessId;
        if (pid <= 0 || process.Source != TelemetrySource.LiveKernel)
        {
            return;
        }

        if (!_byPid.TryGetValue(pid, out Dictionary<ulong, Lifetime>? generations))
        {
            if (_count >= capacity)
            {
                Incomplete = true;
                return;
            }

            generations = [];
            _byPid.Add(pid, generations);
        }

        if (generations is null)
        {
            return;
        }

        ulong key = process.ProcessStartKey;
        var lifetime = new Lifetime(process.StartedAtUtc, process.ExitedAtUtc);
        // A headless launch can report its tracked root before the kernel assigns
        // a key. Keep that one snapshot unresolved until an exact replacement.
        // Never join on PID alone, a synthesized key or merely nearby times.
        bool provisional = key == 0 && process.IsTrackedRoot && process.IsAlive && lifetime.Exit is null;
        if (generations.TryGetValue(0, out Lifetime pending) && key != 0)
        {
            if (!ReplacesProvisionalRoot(process, pending.Start))
            {
                _byPid[pid] = null;
                return;
            }

            generations.Remove(0);
            _count--;
        }

        bool known = generations.TryGetValue(key, out Lifetime prior);
        if (!known)
        {
            if (_count >= capacity)
            {
                // Dropping just the new generation could leave a stale single match.
                // Invalidate this PID, preserving independent, known lifetimes.
                _byPid[pid] = null;
                Incomplete = true;
                return;
            }

            _count++;
        }

        if ((!IsKnown(pid, key) && !(provisional && generations.Count == (known ? 1 : 0)))
            || lifetime.Start == default || lifetime.Exit < lifetime.Start
            || (!process.IsAlive && lifetime.Exit is null)
            || (known && prior.Start != lifetime.Start))
        {
            _byPid[pid] = null;
            return;
        }

        // An observed stop may refine a later poll-based exit. Never extend or
        // reopen the lifetime on replay. Ties across two keys fail in TryResolve.
        generations[key] = prior.Exit is { } stop && (lifetime.Exit is null || stop < lifetime.Exit)
            ? prior : lifetime;
    }

    public bool TryResolve(int pid, DateTimeOffset at, out ulong processStartKey)
    {
        processStartKey = 0;
        if (at == default || !_byPid.TryGetValue(pid, out Dictionary<ulong, Lifetime>? generations)
            || generations is null)
        {
            return false;
        }

        foreach ((ulong key, Lifetime lifetime) in generations)
        {
            if (!lifetime.Contains(at))
            {
                continue;
            }

            // Stop and hook timestamps may tie. A PID alone cannot establish
            // whether the call preceded exit. An explicit key is still useful.
            if (lifetime.Exit == at || processStartKey != 0)
            {
                processStartKey = 0;
                return false;
            }

            processStartKey = key;
        }

        return processStartKey != 0;
    }

    // File events and hook actors carry explicit generation keys. Keep that
    // evidence without a process page, but reject a contradictory lifetime.
    public bool IsCompatible(int pid, ulong key, DateTimeOffset at) =>
        IsKnown(pid, key) && at != default
        && (_byPid.TryGetValue(pid, out Dictionary<ulong, Lifetime>? generations)
            ? generations is not null && generations.TryGetValue(key, out Lifetime lifetime) && lifetime.Contains(at)
            : !Incomplete);
}
