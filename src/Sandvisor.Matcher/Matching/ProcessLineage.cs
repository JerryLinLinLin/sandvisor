namespace Sandvisor.Matcher.Matching;

/// <summary>Identities within one capture epoch. Times are UTC ticks.</summary>
internal readonly record struct ProcessLifetime(
    int Pid,
    ulong Key,
    long Started,
    int ParentPid,
    ulong ParentKey,
    long? Exited = null);

internal static class ProcessLineage
{
    /// <summary>Only a chain of independently verified parent links can prove ancestry.</summary>
    internal static bool? IsAncestor(
        in ProcessLifetime ancestor,
        in ProcessLifetime descendant,
        bool transitive,
        IReadOnlyDictionary<ulong, ProcessLifetime> starts,
        ref int budget,
        int maxHops = 32) =>
        IsAncestor(ancestor, descendant, transitive, starts, ref budget, maxHops, out _);

    internal static bool? IsAncestor(
        in ProcessLifetime ancestor,
        in ProcessLifetime descendant,
        bool transitive,
        IReadOnlyDictionary<ulong, ProcessLifetime> starts,
        ref int budget,
        int maxHops,
        out bool truncated,
        int? exactDistance = null)
    {
        truncated = false;
        if (ancestor.Key == 0 || descendant.Key == 0 || ancestor.Pid <= 0 || descendant.Pid <= 0)
        {
            return null;
        }

        ProcessLifetime current = descendant;
        int limit = transitive ? Math.Min(maxHops, exactDistance ?? maxHops) : 1;
        for (int hop = 1; hop <= limit; hop++)
        {
            // A true root disproves additional ancestry. A known parent PID without a
            // generation is unresolved, and must never be joined by PID alone.
            if (current.ParentPid == 0 && current.ParentKey == 0)
            {
                return false;
            }

            if (--budget < 0 || !TryGetParent(current, starts, out ProcessLifetime owner))
            {
                return null;
            }

            if (owner.Key == ancestor.Key)
            {
                // A valid ancestor at a different depth cannot be revisited further
                // up the chain because every verified hop decreases the start time.
                if (owner != ancestor)
                {
                    return null;
                }

                return !exactDistance.HasValue || hop == exactDistance;
            }

            current = owner;
        }

        // Reaching the requested depth without the named generation is a negative,
        // not a truncated search. A missing intermediate link above remains unknown.
        truncated = transitive && current.ParentKey != 0 && exactDistance != limit;
        return truncated ? null : false;
    }

    /// <summary>Strictly decreasing starts reject cycles without a separate visited set.</summary>
    internal static bool TryGetParent(
        in ProcessLifetime process,
        IReadOnlyDictionary<ulong, ProcessLifetime> starts,
        out ProcessLifetime parent)
    {
        parent = default;
        return process.ParentKey != 0
            && starts.TryGetValue(process.ParentKey, out parent)
            && parent.Key == process.ParentKey && parent.Pid == process.ParentPid && parent.Pid > 0
            && parent.Pid != process.Pid && parent.Started < process.Started && !(parent.Exited <= process.Started);
    }
}
