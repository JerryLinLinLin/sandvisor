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
    private readonly Dictionary<ulong, int> _stamps = [];
    private readonly Dictionary<int, ProcessAssignment> _graphs = [];
    private readonly HashSet<int> _reported = [];
    private int _memberships;
    private int _budget = ProcessAssignment.MaxSearchSteps;
    private bool _disabled;
    private bool _missingFields;

    internal int SearchSteps => ProcessAssignment.MaxSearchSteps - Math.Max(0, _budget);

    internal ProcessLifetime Terminal(ulong[] witnesses) => _starts[witnesses[^1]];

    internal bool HasGap => GapCauses != OpenGapCauses.None;

    internal OpenGapCauses GapCauses { get; private set; }

    internal bool Partial => HasGap || _missingFields || _graphs.Values.Any(static graph => graph.MissingLink);

    internal void ClearBatchGap() => GapCauses = _disabled ? OpenGapCauses.ProcessGraphLimit : OpenGapCauses.None;

    internal void Gap(OpenGapCauses causes)
    {
        GapCauses |= causes;
        // Reset all node eligibility. Lifetime facts span the same capture epoch
        // and remain available only to verify lineage and reject conflicting snapshots.
        _graphs.Clear();
        _memberships = 0;
    }

    // A stop, a late parent key or a corrected field value can change a join
    // even if the set of fields is identical to that of a previous snapshot.
    internal bool LifetimeChanged(OpenEvent item) =>
        !_disabled && (!_starts.TryGetValue(item.ProcessStartKey, out ProcessLifetime prior)
            || (prior.Key != 0
                && (prior.Pid != item.ProcessId || prior.Started != item.TimestampUtc.UtcTicks
                    || (item.ParentProcessId > 0 && prior.ParentPid != item.ParentProcessId)
                    || (item.ParentProcessStartKey > 0 && prior.ParentKey != item.ParentProcessStartKey)
                    || (item.ProcessExitTicks.HasValue && prior.Exited != item.ProcessExitTicks)
                    || _stamps[item.ProcessStartKey] != Stamp(item))));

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
        if (_starts.TryGetValue(key, out ProcessLifetime prior))
        {
            if (prior.Key == 0)
            {
                return;
            }

            if (prior.Pid != lifetime.Pid || prior.Started != lifetime.Started)
            {
                // A generation with competing identities links nothing from now on.
                _starts[key] = default;
                DropContradicted(key);
                return;
            }

            if (prior.ParentKey != 0 && lifetime.ParentKey != 0
                && (prior.ParentKey != lifetime.ParentKey || prior.ParentPid != lifetime.ParentPid))
            {
                if (item.IsStartConfirmation)
                {
                    RemoveFromGraphs(key);
                }
                else
                {
                    DropContradicted(key);
                }
            }

            // Omitted metadata cannot retract a verified parent or reopen a closed generation. A later snapshot
            // may supply the unknown parent or correct the stop. All joins are then tried again.
            ProcessLifetime parentSource = lifetime.ParentKey == 0 && (prior.ParentKey != 0 || lifetime.ParentPid == 0)
                ? prior
                : lifetime;
            lifetime = lifetime with
            {
                ParentPid = parentSource.ParentPid,
                ParentKey = parentSource.ParentKey,
                Exited = lifetime.Exited ?? prior.Exited,
            };
        }
        else if (_starts.Count >= ProcessAssignment.MaxActors)
        {
            // Evict the oldest exited (or oldest started) actor instead of permanently disabling
            // all process graphs on a 4,096-process fork storm.
            EvictOldestActor(lifetime.Started);
        }

        _starts[key] = lifetime;
        _stamps[key] = Stamp(item);
    }

    /// <summary>
    /// Other processes keep their place in every graph. Their unchanged snapshots are not looked at again, so
    /// they could not get it back.
    /// </summary>
    private void DropContradicted(ulong key)
    {
        GapCauses |= OpenGapCauses.ProcessIdentity;
        RemoveFromGraphs(key);
    }

    private void RemoveFromGraphs(ulong key)
    {
        foreach (ProcessAssignment state in _graphs.Values)
        {
            _memberships -= state.RemoveActor(key);
        }
    }

    private void EvictOldestActor(long now)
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
            if (_graphs.Values.Any(state => state.AwaitsPartner(victimKey, _starts[victimKey].Started, now)))
            {
                GapCauses |= OpenGapCauses.ProcessGraphLimit;
            }

            _starts.Remove(victimKey);
            _stamps.Remove(victimKey);
            RemoveFromGraphs(victimKey);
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
            Gap(OpenGapCauses.ProcessGraphLimit);
            return false;
        }

        // Even if search ran out of budget, update every remaining node above.
        // Otherwise an old eligibility decision could survive a later correction.
        witness = _budget >= 0 ? state.TryMatch(_starts, ref _budget) : null;
        _memberships += state.Memberships;
        if (_budget < 0 || state.Truncated)
        {
            GapCauses |= OpenGapCauses.SearchLimit;
        }

        if (witness is not null)
        {
            _reported.Add(ruleIndex);
            _graphs.Remove(ruleIndex);
        }

        return witness is not null;
    }

    // This stamp only skips repeated snapshots, and every snapshot of every process needs one, so it has to be
    // cheap. String hashes are seeded per run, so a guest cannot prepare two values with the same stamp. A
    // different field order causes a harmless reevaluation.
    private static int Stamp(OpenEvent item)
    {
        var hash = default(HashCode);
        foreach ((string name, string value) in item.Fields)
        {
            hash.Add(name);
            hash.Add(value);
        }

        return hash.ToHashCode();
    }
}
