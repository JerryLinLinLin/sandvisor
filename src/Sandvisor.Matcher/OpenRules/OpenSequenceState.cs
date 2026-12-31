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
    // Dynamic hop and prefix-scan costs are added through OpenSequenceState.SearchSteps during evaluation.
    internal int RelationCost => Relation == "sameProcess" ? 1 : 2;

    internal bool LooksUpAncestors => Relation is "child" or "descendant";

    // The other relations look their partial match up by key.
    internal bool SearchesAllMatches => Relation is "parent" or "ancestor" or "anyProcess";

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

    // Evidence that only counts against an impostor is kept apart, so that it never replaces plain evidence.
    private readonly record struct Prefix(int Next, int Pid, ulong Key, ulong Artifact, ulong Version, bool IsConditional);

    private readonly record struct Window(long First, long Last, long Order, long[] Sequences, ulong[] Actors);

    // The partial matches of one rule.
    private sealed class PartialMatches : Dictionary<Prefix, Window>
    {
        internal int AddedSinceCleanup { get; set; }

        internal long CleanupTicks { get; set; }
    }

    // One browser or build runs hundreds of processes, and each can hold one partial match of a rule.
    internal const int MaxPrefixes = 512;

    // For rules with a step that searches all partial matches.
    internal const int MaxSearchedPrefixes = 64;
    internal const int HopBudget = MaxSearchedPrefixes * MaxHops;
    private const int MaxHops = 32;
    private const int MaxStarts = 4_096;

    // No built-in guest sequence has a longer window.
    internal const long RecentExitTicks = 300L * TimeSpan.TicksPerSecond;

    private readonly Dictionary<int, PartialMatches> _pending = [];
    private readonly HashSet<int> _rulesWithConditionalEvidence = [];
    private readonly Dictionary<ulong, ProcessLifetime> _starts = [];

    // Where the known ancestry of a process ended when one of its records matched a step, and the
    // parents on the way that seemed to have ended before their child started.
    private readonly HashSet<ulong> _unknownLinks = [];
    private readonly HashSet<ulong> _endedParents = [];
    private long _nextOrder;
    private int _searchSteps;
    private bool _missing;

    internal IReadOnlyDictionary<ulong, ProcessLifetime> Starts => _starts;

    internal int SearchSteps => _searchSteps;

    internal bool Partial => HasGap || _missing;

    internal bool HasGap => GapCauses != OpenGapCauses.None;

    internal OpenGapCauses GapCauses { get; private set; }

    internal void Begin() => _searchSteps = 0;

    internal void Forget(int ruleIndex)
    {
        _ = _pending.Remove(ruleIndex);
        _ = _rulesWithConditionalEvidence.Remove(ruleIndex);
    }

    internal void Gap(OpenGapCauses causes)
    {
        GapCauses |= causes;
        ClearPending();
        _unknownLinks.Clear();
        _endedParents.Clear();
        // Keep known lifetimes so later records cannot reopen a closed generation.
    }

    private void ClearPending()
    {
        _pending.Clear();
        _rulesWithConditionalEvidence.Clear();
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
            if (prior.Key == 0)
            {
                // The conflict below was already reported. NoteUnknownLink reports what it hides from now on.
                return false;
            }

            if (prior.Pid != start.Pid || prior.Started != start.Started)
            {
                // A generation with competing identities cannot be a trustworthy intermediate link.
                _starts[key] = default;
                Gap(OpenGapCauses.ProcessIdentity);
                return false;
            }

            if (prior.ParentKey != 0 && start.ParentKey != 0
                && (prior.ParentKey != start.ParentKey || prior.ParentPid != start.ParentPid))
            {
                // Earlier records were joined through the other parent and are not evaluated again.
                Gap(OpenGapCauses.ProcessIdentity);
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
            EvictOldestStart(start.Started);
        }

        _starts[key] = start;
        if (((prior.Key == 0 || start.ParentKey != prior.ParentKey) && _unknownLinks.Remove(key))
            || (start.Exited > prior.Exited && _endedParents.Remove(key)))
        {
            // A record matched a step while this link was unknown, and it is not evaluated again.
            GapCauses |= OpenGapCauses.ProcessIdentity;
            NoteUnknownLink(key);
        }

        return lateParent;
    }

    /// <summary>Remembers the processes that a later snapshot may still place among the ancestors of this one.</summary>
    internal void NoteUnknownLink(ulong key)
    {
        for (int hop = 0; hop < MaxHops && _starts.TryGetValue(key, out ProcessLifetime link); hop++)
        {
            if (link.Key == 0)
            {
                // Snapshots disagreed about this process, so it links nothing.
                GapCauses |= OpenGapCauses.ProcessIdentity;
                return;
            }

            if (link.ParentKey == 0)
            {
                break;
            }

            key = link.ParentKey;
            if (_starts.ContainsKey(key) && !ProcessLineage.TryGetParent(link, _starts, out _))
            {
                _endedParents.Add(key);
            }
        }

        if (_unknownLinks.Count + _endedParents.Count >= MaxStarts)
        {
            _unknownLinks.Clear();
            _endedParents.Clear();
            GapCauses |= OpenGapCauses.ProcessLimit;
        }

        _unknownLinks.Add(key);
    }

    private void EvictOldestStart(long now)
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
            if (!victimExited || oldestTime > now - RecentExitTicks)
            {
                GapCauses |= OpenGapCauses.ProcessLimit;
            }
        }
    }

    internal bool Observe(
        int index,
        OpenStep[] steps,
        int withinSeconds,
        OpenEvent item,
        out long[]? matchedSequences,
        out ulong[]? matchedActors,
        out bool isConditional)
    {
        matchedSequences = null;
        matchedActors = null;
        isConditional = false;
        _pending.TryGetValue(index, out PartialMatches? paths);
        long now = item.TimestampUtc.UtcTicks;
        long earliest = now - withinSeconds * TimeSpan.TicksPerSecond;
        bool hit = false;

        // Visit later steps first so one record can never advance its own prefix.
        for (int i = steps.Length - 1; i >= 0; i--)
        {
            OpenStep step = steps[i];
            if (!step.MatchesEvent(item.Event) || (i > 0 && paths is null && !step.LooksUpAncestors))
            {
                continue;
            }

            bool needsImpostor = !Matches(step, item);
            if (needsImpostor && !(item.IfImpostor is { } impostor && Matches(step, impostor)))
            {
                continue;
            }

            if (i > 0 && paths is null)
            {
                NoteUnknownLink(item.ProcessStartKey);
                continue;
            }

            if (!ValidActor(item.ProcessId, item.ProcessStartKey, now, item.IsHostAudit))
            {
                return false;
            }

            if (paths is not null && !item.IsHostAudit && now < paths.CleanupTicks - MaxBoundedClockSkewTicks)
            {
                // A clean-up trusted a clock that ran ahead and may have dropped live partial matches.
                GapCauses |= OpenGapCauses.SequenceLimit;
                paths.CleanupTicks = 0;
            }

            // Plain evidence goes first, so a sequence that is complete without a condition is reported as such.
            int sources = i > 0 && _rulesWithConditionalEvidence.Contains(index) ? 2 : 1;
            for (int source = 0; source < sources; source++)
            {
                bool isPriorConditional = source == 1;
                long first = now;
                long[]? priorSequences = null;
                ulong[]? priorActors = null;
                if (i > 0 && !TryAdvance(paths!, i, step, item, isPriorConditional, earliest, out first, out priorSequences, out priorActors))
                {
                    if (step.LooksUpAncestors && !isPriorConditional)
                    {
                        NoteUnknownLink(item.ProcessStartKey);
                    }

                    continue;
                }

                bool isNextConditional = needsImpostor || isPriorConditional;
                long[] nextSequences = AppendSequence(priorSequences, item.Sequence);
                ulong[] nextActors = AppendActor(priorActors, item.ProcessStartKey);

                if (i == steps.Length - 1)
                {
                    hit = true;
                    matchedSequences = nextSequences;
                    matchedActors = nextActors;
                    isConditional = isNextConditional;
                    break;
                }

                OpenStep next = steps[i + 1];
                if (next.SameArtifact && !HasVersion(item))
                {
                    break;
                }

                if (paths is null)
                {
                    paths = [];
                    _pending.Add(index, paths);
                }

                if (isNextConditional)
                {
                    _ = _rulesWithConditionalEvidence.Add(index);
                }

                Save(
                    paths,
                    Key(i + 1, next, item, isNextConditional),
                    new Window(first, now, ++_nextOrder, nextSequences, nextActors),
                    steps,
                    earliest,
                    item.IsHostAudit);
            }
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
                GapCauses |= OpenGapCauses.ProcessIdentity;
                return false;
            }

            if (ticks < start.Started - MaxBoundedClockSkewTicks || ticks > start.Exited + MaxBoundedClockSkewTicks)
            {
                GapCauses |= OpenGapCauses.ProcessLifetime;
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

    private static Prefix Key(int next, OpenStep step, OpenEvent item, bool isConditional) => new(
        next,
        item.ProcessId,
        item.ProcessStartKey,
        step.SameArtifact ? item.ArtifactId : 0,
        step.SameArtifact ? item.ArtifactVersion : 0,
        isConditional);

    private bool TryAdvance(
        PartialMatches paths,
        int position,
        OpenStep step,
        OpenEvent item,
        bool isConditional,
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

        Prefix target = Key(position, step, item, isConditional);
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
        if (step.LooksUpAncestors)
        {
            _missing |= !_starts.TryGetValue(target.Key, out ProcessLifetime current);
            for (int hop = step.Relation == "child" ? MaxHops : 1; hop <= MaxHops; hop++)
            {
                _searchSteps++;
                if (!ProcessLineage.TryGetParent(current, _starts, out ProcessLifetime parent))
                {
                    _missing |= current.ParentPid != 0 || current.ParentKey != 0;
                    break;
                }

                current = parent;
                Prefix ancestor = target with { Pid = parent.Pid, Key = parent.Key };
                if (paths.TryGetValue(ancestor, out Window prior) && prior.First > first
                    && Eligible(ancestor, prior, earliest, now, isHostAudit: false))
                {
                    first = prior.First;
                    priorSequences = prior.Sequences;
                    priorActors = prior.Actors;
                }
            }

            return first != 0;
        }

        int budget = HopBudget;
        foreach ((Prefix source, Window prior) in paths)
        {
            _searchSteps++;
            if (source.Next != position || source.IsConditional != isConditional || prior.First <= first
                || (step.Relation != "anyProcess" && source.Key == target.Key)
                || source.Artifact != target.Artifact || source.Version != target.Version
                || !Eligible(source, prior, earliest, now, isHostAudit: source.Pid == 0 && source.Key == 0))
            {
                continue;
            }

            if (source.Key == target.Key && source.Pid != target.Pid)
            {
                GapCauses |= OpenGapCauses.ProcessIdentity;
                continue;
            }

            if (step.Relation != "anyProcess")
            {
                if (!_starts.TryGetValue(source.Key, out ProcessLifetime previous)
                    || !_starts.TryGetValue(target.Key, out ProcessLifetime current))
                {
                    _missing = true;
                    NoteUnknownLink(source.Key);
                    continue;
                }

                int budgetBefore = budget;
                bool? related = step.Relation switch
                {
                    "parent" => ProcessLineage.IsAncestor(current, previous, false, _starts, ref budget),
                    "ancestor" => ProcessLineage.IsAncestor(current, previous, true, _starts, ref budget),
                    _ => null,
                };
                int hopsUsed = Math.Max(0, budgetBefore - Math.Max(0, budget));
                _searchSteps += hopsUsed;
                if (related is null && budget < 0)
                {
                    GapCauses |= OpenGapCauses.SearchLimit;
                    break;
                }

                if (related is null)
                {
                    _missing = true;
                    NoteUnknownLink(source.Key);
                }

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
                GapCauses |= OpenGapCauses.ClockRollback;
                return false;
            }
        }

        return prior.First >= earliest && ValidActor(source.Pid, source.Key, prior.Last, isHostAudit);
    }

    private void Save(
        PartialMatches paths,
        Prefix key,
        Window incoming,
        OpenStep[] steps,
        long earliest,
        bool isHostAudit)
    {
        if (paths.TryGetValue(key, out Window saved))
        {
            if (incoming.Last < saved.Last - MaxBoundedClockSkewTicks)
            {
                GapCauses |= OpenGapCauses.ClockRollback;
            }

            if (saved.First >= incoming.First)
            {
                return;
            }
        }
        else
        {
            int limit = steps.Any(static step => step.SearchesAllMatches) ? MaxSearchedPrefixes : MaxPrefixes;
            if (paths.Count >= limit
                && (isHostAudit || !RemoveFinished(paths, limit, steps, incoming.Last, earliest)))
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
                if (oldest >= earliest - MaxBoundedClockSkewTicks)
                {
                    GapCauses |= OpenGapCauses.SequenceLimit;
                }
                else
                {
                    paths.CleanupTicks = Math.Max(paths.CleanupTicks, incoming.Last);
                }
            }

            paths.AddedSinceCleanup++;
        }

        paths[key] = incoming;
    }

    /// <summary>
    /// Drops partial matches that no later record can continue. The guest sets the time of its records, so
    /// <see cref="Observe"/> checks later whether this clean-up ran ahead of it, and the number of new
    /// partial matches limits how often it runs.
    /// </summary>
    private bool RemoveFinished(PartialMatches paths, int limit, OpenStep[] steps, long now, long earliest)
    {
        if (paths.AddedSinceCleanup < limit / 8)
        {
            return false;
        }

        paths.AddedSinceCleanup = 0;
        int before = paths.Count;
        foreach ((Prefix candidate, Window window) in paths)
        {
            if (candidate.Key != 0
                && (window.First < earliest - MaxBoundedClockSkewTicks
                    || (steps[candidate.Next].Relation == "sameProcess"
                        && _starts.TryGetValue(candidate.Key, out ProcessLifetime start)
                        && start.Exited < now - (2 * MaxBoundedClockSkewTicks))))
            {
                paths.Remove(candidate);
            }
        }

        if (paths.Count == before)
        {
            return false;
        }

        paths.CleanupTicks = Math.Max(paths.CleanupTicks, now);
        return true;
    }

    internal void ClearBatchGap() => GapCauses = OpenGapCauses.None;
}
