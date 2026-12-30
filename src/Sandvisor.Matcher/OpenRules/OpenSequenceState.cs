using Sandvisor.Matcher.Matching;

namespace Sandvisor.Matcher.OpenRules;

internal sealed record OpenStepBranch(
    string Event,
    OpenExpression Where,
    OpenExpression? Except)
{
    internal int Cost => Where.Cost + (Except?.Cost ?? 0);
}

internal sealed record OpenStep(
    string Event,
    OpenExpression Where,
    OpenExpression? Except,
    string Relation,
    bool SameArtifact,
    OpenStepBranch[]? Alternatives = null)
{
    // Dynamic hop and prefix-scan costs are billed via OpenSequenceState.SearchSteps during evaluation.
    internal int RelationCost => Relation == "sameProcess" ? 1 : 2;

    internal int Cost => (Alternatives is { Length: > 0 } branches
        ? branches.Sum(static branch => branch.Cost)
        : Where.Cost + (Except?.Cost ?? 0)) + RelationCost;

    internal bool MatchesEvent(string eventName)
    {
        if (Alternatives is not { Length: > 0 } branches)
        {
            return Event == eventName;
        }

        for (int i = 0; i < branches.Length; i++)
        {
            if (branches[i].Event == eventName)
            {
                return true;
            }
        }

        return false;
    }

    internal IReadOnlyList<OpenStepBranch> EnumerateBranches() =>
        Alternatives is { Length: > 0 } branches
            ? branches
            : [new OpenStepBranch(Event, Where, Except)];
}

/// <summary>
/// One epoch of ordered, positive evidence. Keep only the last actor, step sequences, and any file
/// version needed by the next edge. No path, command, or other guest text survives the observation.
/// </summary>
internal sealed class OpenSequenceState
{
    private const long MaxBoundedClockSkewTicks = 2L * TimeSpan.TicksPerSecond;

    private readonly record struct Prefix(int Next, int Pid, ulong Key, ulong Artifact, ulong Version);

    private readonly record struct Window(long First, long Last, long Order, long[] Sequences, ulong[] Actors);

    internal const int MaxPrefixes = 64;
    internal const int HopBudget = MaxPrefixes * 32;
    private const int MaxStarts = 4_096;

    private readonly Dictionary<int, Dictionary<Prefix, Window>> _pending = [];
    private readonly Dictionary<ulong, ProcessLifetime> _starts = [];
    private long _nextOrder;
    private int _searchSteps;
    private bool _missing;

    internal IReadOnlyDictionary<ulong, ProcessLifetime> Starts => _starts;

    internal int SearchSteps => _searchSteps;

    internal bool Partial => HasGap || _missing;

    internal bool HasGap { get; private set; }

    internal void Begin() => _searchSteps = 0;

    internal void Forget(int ruleIndex) => _pending.Remove(ruleIndex);

    internal void Gap()
    {
        HasGap = true;
        _pending.Clear();
        // Keep known lifetimes so later records cannot reopen a closed generation.
    }

    // Also ingest intervening generations that are not themselves a step of any rule.
    internal bool Track(OpenEvent item)
    {
        if (item.Event != "process.start")
        {
            return false;
        }

        bool lateParent = false;
        ulong key = item.ProcessStartKey;
        var start = new ProcessLifetime(
            item.ProcessId,
            key,
            item.TimestampUtc.UtcTicks,
            item.ParentProcessId,
            item.ParentProcessStartKey,
            item.ProcessExitTicks);
        if (_starts.TryGetValue(key, out ProcessLifetime prior))
        {
            if (prior.Pid != start.Pid || prior.Started != start.Started
                || (prior.ParentPid != 0 && start.ParentPid != 0 && prior.ParentPid != start.ParentPid)
                || (prior.ParentKey != 0 && start.ParentKey != 0 && prior.ParentKey != start.ParentKey)
                || start.Exited > prior.Exited)
            {
                // A generation with competing identities cannot be a trustworthy intermediate link.
                _starts[key] = default;
                HasGap = true;
                _pending.Clear();
                return false;
            }

            // Accept a complete parent from one snapshot. Never stitch a PID from one
            // snapshot to a generation from another.
            lateParent = (prior.ParentPid == 0 || prior.ParentKey == 0) && start.ParentPid > 0 && start.ParentKey != 0;
            long? exit = start.Exited ?? prior.Exited;
            start = start.ParentPid > 0 && start.ParentKey != 0
                ? start with { Exited = exit }
                : prior with { Exited = exit };
        }
        else if (_starts.Count >= MaxStarts)
        {
            // Evict the oldest exited (or oldest started) process entry instead of dropping
            // all subsequent lineage on a 4,096-process fork storm.
            EvictOldestStart();
        }

        _starts[key] = start;
        return lateParent;
    }

    private void EvictOldestStart()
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
        }
    }

    internal bool Observe(
        int index,
        OpenStep[] steps,
        int withinSeconds,
        OpenEvent item,
        out long[]? matchedSequences,
        out ulong[]? matchedActors)
    {
        matchedSequences = null;
        matchedActors = null;
        _pending.TryGetValue(index, out Dictionary<Prefix, Window>? paths);
        long now = item.TimestampUtc.UtcTicks;
        long earliest = now - withinSeconds * TimeSpan.TicksPerSecond;
        bool hit = false;

        // Visit later steps first so one record can never advance its own prefix.
        for (int i = steps.Length - 1; i >= 0; i--)
        {
            OpenStep step = steps[i];
            if (!step.MatchesEvent(item.Event) || (i > 0 && paths is null) || !Matches(step, item))
            {
                continue;
            }

            if (!ValidActor(item.ProcessId, item.ProcessStartKey, now, item.IsHostAudit))
            {
                return false;
            }

            long first = now;
            long[]? priorSequences = null;
            ulong[]? priorActors = null;
            if (i > 0 && !TryAdvance(paths!, i, step, item, earliest, out first, out priorSequences, out priorActors))
            {
                continue;
            }

            long[] nextSequences = AppendSequence(priorSequences, item.Sequence);
            ulong[] nextActors = AppendActor(priorActors, item.ProcessStartKey);

            if (i == steps.Length - 1)
            {
                hit = true;
                matchedSequences = nextSequences;
                matchedActors = nextActors;
                continue;
            }

            OpenStep next = steps[i + 1];
            if (next.SameArtifact && !HasVersion(item))
            {
                continue;
            }

            if (paths is null)
            {
                paths = [];
                _pending.Add(index, paths);
            }

            Save(
                paths,
                Key(i + 1, next, item),
                new Window(first, now, ++_nextOrder, nextSequences, nextActors),
                earliest);
        }

        return hit;
    }

    private static long[] AppendSequence(long[]? prior, long sequence)
    {
        if (prior is null or { Length: 0 })
        {
            return [sequence];
        }

        var next = new long[prior.Length + 1];
        Array.Copy(prior, next, prior.Length);
        next[^1] = sequence;
        return next;
    }

    private static ulong[] AppendActor(ulong[]? prior, ulong actorKey)
    {
        if (prior is null or { Length: 0 })
        {
            return [actorKey];
        }

        var next = new ulong[prior.Length + 1];
        Array.Copy(prior, next, prior.Length);
        next[^1] = actorKey;
        return next;
    }

    private bool Matches(OpenStep step, OpenEvent item)
    {
        if (step.Alternatives is not { Length: > 0 } branches)
        {
            return MatchesBranch(step.Where, step.Except, item);
        }

        bool anyMissing = false;
        for (int i = 0; i < branches.Length; i++)
        {
            OpenStepBranch branch = branches[i];
            if (branch.Event != item.Event)
            {
                continue;
            }

            bool? included = branch.Where.Match(item);
            if (included == false)
            {
                continue;
            }

            bool? excluded = branch.Except is null ? false : branch.Except.Match(item);
            if (excluded == true)
            {
                continue;
            }

            if (included == true && excluded == false)
            {
                return true;
            }

            anyMissing = true;
        }

        _missing |= anyMissing;
        return false;
    }

    private bool MatchesBranch(OpenExpression where, OpenExpression? except, OpenEvent item)
    {
        bool? included = where.Match(item);
        if (included == false)
        {
            return false;
        }

        bool? excluded = except is null ? false : except.Match(item);
        if (excluded == true)
        {
            return false;
        }

        _missing |= included is null || excluded is null;
        return included == true && excluded == false;
    }

    private bool ValidActor(int pid, ulong key, long ticks, bool isHostAudit)
    {
        if (isHostAudit && pid == 0 && key == 0)
        {
            return true;
        }

        if (pid <= 0 || key is 0 or > long.MaxValue)
        {
            _missing = true;
            return false;
        }

        if (_starts.TryGetValue(key, out ProcessLifetime start))
        {
            if (pid != start.Pid)
            {
                HasGap = true;
                return false;
            }

            if (ticks < start.Started - MaxBoundedClockSkewTicks || ticks > start.Exited + MaxBoundedClockSkewTicks)
            {
                HasGap = true;
                return false;
            }
        }

        return true;
    }

    private bool HasVersion(OpenEvent item)
    {
        bool known = item.ArtifactId > 0 && item.ArtifactVersion > 0;
        _missing |= !known;
        return known;
    }

    private static Prefix Key(int next, OpenStep step, OpenEvent item) => new(
        next,
        item.ProcessId,
        item.ProcessStartKey,
        step.SameArtifact ? item.ArtifactId : 0,
        step.SameArtifact ? item.ArtifactVersion : 0);

    private bool TryAdvance(
        Dictionary<Prefix, Window> paths,
        int position,
        OpenStep step,
        OpenEvent item,
        long earliest,
        out long first,
        out long[]? priorSequences,
        out ulong[]? priorActors)
    {
        first = 0;
        priorSequences = null;
        priorActors = null;
        if (step.SameArtifact && !HasVersion(item))
        {
            return false;
        }

        Prefix target = Key(position, step, item);
        long now = item.TimestampUtc.UtcTicks;
        if (step.Relation == "sameProcess")
        {
            _searchSteps++;
            if (!paths.TryGetValue(target, out Window prior))
            {
                return false;
            }

            if (!Eligible(target, prior, earliest, now, item.IsHostAudit))
            {
                paths.Remove(target);
                return false;
            }

            first = prior.First;
            priorSequences = prior.Sequences;
            priorActors = prior.Actors;
            return true;
        }

        // Several ancestors or children can establish the same next step. With adjacent
        // joins and a whole-sequence deadline, the latest first witness dominates the others.
        int budget = HopBudget;
        foreach ((Prefix source, Window prior) in paths)
        {
            _searchSteps++;
            if (source.Next != position || prior.First <= first
                || (step.Relation != "anyProcess" && source.Key == target.Key)
                || source.Artifact != target.Artifact || source.Version != target.Version
                || !Eligible(source, prior, earliest, now, isHostAudit: source.Pid == 0 && source.Key == 0))
            {
                continue;
            }

            if (source.Key == target.Key && source.Pid != target.Pid)
            {
                HasGap = true;
                continue;
            }

            if (step.Relation != "anyProcess")
            {
                if (!_starts.TryGetValue(source.Key, out ProcessLifetime previous)
                    || !_starts.TryGetValue(target.Key, out ProcessLifetime current))
                {
                    _missing = true;
                    continue;
                }

                int budgetBefore = budget;
                bool? related = step.Relation switch
                {
                    "child" => ProcessLineage.IsAncestor(previous, current, false, _starts, ref budget),
                    "descendant" => ProcessLineage.IsAncestor(previous, current, true, _starts, ref budget),
                    "parent" => ProcessLineage.IsAncestor(current, previous, false, _starts, ref budget),
                    "ancestor" => ProcessLineage.IsAncestor(current, previous, true, _starts, ref budget),
                    _ => null,
                };
                int hopsUsed = Math.Max(0, budgetBefore - Math.Max(0, budget));
                _searchSteps += hopsUsed;
                if (related is null && budget < 0)
                {
                    HasGap = true;
                    break;
                }

                _missing |= related is null;
                if (related != true)
                {
                    continue;
                }
            }

            first = prior.First;
            priorSequences = prior.Sequences;
            priorActors = prior.Actors;
        }

        return first != 0;
    }

    private bool Eligible(Prefix source, Window prior, long earliest, long now, bool isHostAudit)
    {
        if (prior.Last > now)
        {
            if (prior.Last - now > MaxBoundedClockSkewTicks)
            {
                HasGap = true;
                return false;
            }
        }

        return prior.First >= earliest && ValidActor(source.Pid, source.Key, prior.Last, isHostAudit);
    }

    private void Save(Dictionary<Prefix, Window> paths, Prefix key, Window incoming, long earliest)
    {
        if (paths.TryGetValue(key, out Window saved))
        {
            if (incoming.Last < saved.Last - MaxBoundedClockSkewTicks)
            {
                HasGap = true;
            }

            if (saved.First >= incoming.First)
            {
                return;
            }
        }
        else if (paths.Count == MaxPrefixes)
        {
            Prefix victim = default;
            long oldest = long.MaxValue;
            long order = long.MaxValue;
            foreach ((Prefix candidate, Window window) in paths)
            {
                if (window.First < oldest || (window.First == oldest && window.Order < order))
                {
                    victim = candidate;
                    order = window.Order;
                    oldest = window.First;
                }
            }

            paths.Remove(victim);
            HasGap |= oldest >= earliest;
        }

        paths[key] = incoming;
    }

    internal void ClearBatchGap() => HasGap = false;
}
