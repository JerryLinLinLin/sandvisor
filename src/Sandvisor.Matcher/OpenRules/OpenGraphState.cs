using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Sandvisor.Matcher.Matching;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>
/// Reevaluate joins on process snapshots, including a late intermediate ancestor that matches
/// no node. Keep a local change stamp for each generation. Never retain guest strings.
/// </summary>
internal sealed class OpenGraphState
{
    private const int MaxMemberships = 65_536;
    private readonly Dictionary<ulong, ProcessLifetime> _starts = [];
    private readonly Dictionary<ulong, Guid> _stamps = [];
    private readonly Dictionary<int, ProcessAssignment> _graphs = [];
    private readonly HashSet<int> _reported = [];
    private int _memberships;
    private int _budget = ProcessAssignment.MaxSearchSteps;
    private bool _disabled;
    private bool _missingFields;

    internal int SearchSteps => ProcessAssignment.MaxSearchSteps - Math.Max(0, _budget);

    internal ProcessLifetime Terminal(ulong[] witnesses) => _starts[witnesses[^1]];

    internal bool HasGap { get; private set; }

    internal bool Partial => HasGap || _missingFields || _graphs.Values.Any(static graph => graph.MissingLink);

    internal void ClearBatchGap() => HasGap = _disabled;

    internal void Gap()
    {
        HasGap = true;
        // Reset all node eligibility. Lifetime facts span the same capture epoch
        // and remain available only to verify lineage and reject conflicting snapshots.
        _graphs.Clear();
        _memberships = 0;
    }

    // A stop, a late parent key or a corrected field value can change a join
    // even if the set of fields is identical to that of a previous snapshot.
    internal bool LifetimeChanged(OpenEvent item) =>
        !_disabled && (!_starts.TryGetValue(item.ProcessStartKey, out ProcessLifetime prior)
            || prior.Pid != item.ProcessId || prior.Started != item.TimestampUtc.UtcTicks
            || (item.ParentProcessId > 0 && prior.ParentPid != item.ParentProcessId)
            || (item.ParentProcessStartKey > 0 && prior.ParentKey != item.ParentProcessStartKey)
            || (item.ProcessExitTicks.HasValue && prior.Exited != item.ProcessExitTicks)
            || _stamps[item.ProcessStartKey] != Stamp(item));

    internal void BeginStart(OpenEvent item)
    {
        _budget = ProcessAssignment.MaxSearchSteps;
        if (_disabled)
        {
            return;
        }

        ulong key = item.ProcessStartKey;
        var lifetime = new ProcessLifetime(
            item.ProcessId,
            key,
            item.TimestampUtc.UtcTicks,
            item.ParentProcessId,
            item.ParentProcessStartKey,
            item.ProcessExitTicks);
        bool known = _starts.TryGetValue(key, out ProcessLifetime prior);
        if (known)
        {
            // Omitted metadata cannot retract a verified parent or reopen a closed generation.
            // The next snapshot may supply the previously unknown parent key or shorten a stop.
            lifetime = lifetime with
            {
                ParentPid = lifetime.ParentPid == 0 ? prior.ParentPid : lifetime.ParentPid,
                ParentKey = lifetime.ParentKey == 0 ? prior.ParentKey : lifetime.ParentKey,
                Exited = lifetime.Exited ?? prior.Exited,
            };
        }

        if (!known && _starts.Count >= ProcessAssignment.MaxActors)
        {
            // Evict the oldest exited (or oldest started) actor instead of permanently disabling
            // all process graphs on a 4,096-process fork storm.
            EvictOldestActor();
        }

        if (key is 0 or > long.MaxValue || item.ProcessId <= 0 || lifetime.Exited < lifetime.Started
            || (known
                ? prior.Pid != lifetime.Pid || prior.Started != lifetime.Started
                    || (prior.ParentPid > 0 && prior.ParentPid != lifetime.ParentPid)
                    || (prior.ParentKey > 0 && prior.ParentKey != lifetime.ParentKey)
                    || lifetime.Exited > prior.Exited
                : _starts.Count >= ProcessAssignment.MaxActors))
        {
            // No safe generation joins remain after a conflicting snapshot or an exhausted identity table.
            _disabled = true;
            Gap();
            return;
        }

        _starts[key] = lifetime;
        _stamps[key] = Stamp(item);
    }

    private void EvictOldestActor()
    {
        ulong victimKey = 0;
        bool victimExited = false;
        long oldestTime = long.MaxValue;
        foreach ((ulong candidateKey, ProcessLifetime candidate) in _starts)
        {
            bool isExited = candidate.Exited.HasValue;
            long candidateTime = isExited ? candidate.Exited!.Value : candidate.Started;
            if (victimKey == 0
                || (isExited && !victimExited)
                || (isExited == victimExited && candidateTime < oldestTime))
            {
                victimKey = candidateKey;
                victimExited = isExited;
                oldestTime = candidateTime;
            }
        }

        if (victimKey != 0)
        {
            _starts.Remove(victimKey);
            _stamps.Remove(victimKey);
            foreach (ProcessAssignment state in _graphs.Values)
            {
                _memberships -= state.RemoveActor(victimKey);
            }
        }
    }

    internal bool Observe(
        int ruleIndex,
        OpenGraph graph,
        int withinSeconds,
        OpenEvent item,
        out ulong[]? witness,
        bool lineageOnly)
    {
        witness = null;
        if (_disabled || _reported.Contains(ruleIndex))
        {
            return false;
        }

        if (!_graphs.TryGetValue(ruleIndex, out ProcessAssignment? state))
        {
            if (lineageOnly)
            {
                return false;
            }

            state = new ProcessAssignment(graph.Nodes.Length, graph.Edges, withinSeconds * TimeSpan.TicksPerSecond);
            _graphs.Add(ruleIndex, state);
        }

        _memberships -= state.Memberships;
        // A checkpoint or gap can restore an intermediate link, never an old node.
        for (int i = 0; !lineageOnly && i < graph.Nodes.Length; i++)
        {
            bool? match = graph.Nodes[i].Match(item);
            _missingFields |= !match.HasValue;
            state.Update(i, item.ProcessStartKey, match == true);
        }

        if (_memberships + state.Memberships > MaxMemberships)
        {
            _disabled = true;
            Gap();
            return false;
        }

        // Even if search ran out of budget, update every remaining node above.
        // Otherwise an old eligibility decision could survive a later correction.
        witness = _budget >= 0 ? state.TryMatch(_starts, ref _budget) : null;
        _memberships += state.Memberships;
        HasGap |= _budget < 0 || state.Truncated;
        if (witness is not null)
        {
            _reported.Add(ruleIndex);
            _graphs.Remove(ruleIndex);
        }

        return witness is not null;
    }

    // This stamp only skips repeated snapshots. A different field order causes
    // a harmless reevaluation. Keys and values have already been checked for NULs.
    private static Guid Stamp(OpenEvent item)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        ReadOnlySpan<byte> separator = [0, 0];
        foreach ((string name, string value) in item.Fields)
        {
            hash.AppendData(MemoryMarshal.AsBytes(name.AsSpan()));
            hash.AppendData(separator);
            hash.AppendData(MemoryMarshal.AsBytes(value.AsSpan()));
            hash.AppendData(separator);
        }

        Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
        hash.GetHashAndReset(digest);
        return new Guid(digest[..16]);
    }
}
