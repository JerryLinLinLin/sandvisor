namespace Sandvisor.Matcher.Matching;

internal readonly record struct GraphEdge(int Parent, int Child, bool Transitive, int? Distance = null);

/// <summary>
/// Joins process generations that passed each node's predicates. Each generation can fill at
/// most one node. Search order is deterministic even when the source delivers a child first.
/// </summary>
internal sealed class ProcessAssignment
{
    internal const int MaxNodes = 8;
    internal const int MaxEdges = 16;
    private const int MaxExactDistance = 8;
    internal const int MaxActors = 4_096;
    internal const int MaxSearchSteps = 100_000;
    private const int MaxParentLinks = 1_000;

    private readonly SortedSet<ulong>[] _domains;
    private readonly GraphEdge[] _edges;
    private readonly long _spanTicks;

    internal ProcessAssignment(int count, GraphEdge[] edges, long spanTicks)
    {
        _domains = new SortedSet<ulong>[count];
        for (int i = 0; i < count; i++)
        {
            _domains[i] = [];
        }

        _edges = edges;
        _spanTicks = spanTicks;
    }

    internal bool Reported { get; private set; }

    internal bool Truncated { get; private set; }

    internal bool MissingLink { get; private set; }

    internal int Memberships { get; private set; }

    internal static void Validate(int count, GraphEdge[] edges, bool requireConnected)
    {
        if (count is < 1 or > MaxNodes || edges.Length > MaxEdges)
        {
            throw new InvalidDataException("Invalid process graph size.");
        }

        Span<int> reachable = stackalloc int[count];
        reachable.Clear();
        int connected = 1;
        foreach (GraphEdge edge in edges)
        {
            if ((uint)edge.Parent >= (uint)count || (uint)edge.Child >= (uint)count
                || edge.Parent == edge.Child || (reachable[edge.Parent] & (1 << edge.Child)) != 0
                || (edge.Distance.HasValue && (!edge.Transitive || edge.Distance is < 1 or > MaxExactDistance)))
            {
                throw new InvalidDataException("Invalid process graph edge.");
            }

            reachable[edge.Parent] |= 1 << edge.Child;
        }

        for (int k = 0; k < count; k++)
        {
            for (int i = 0; i < count; i++)
            {
                if ((reachable[i] & (1 << k)) != 0)
                {
                    reachable[i] |= reachable[k];
                }

                if ((reachable[i] & (1 << i)) != 0)
                {
                    throw new InvalidDataException("Cyclic process graph.");
                }
            }

            // Connectedness is undirected. Sibling nodes can share a parent.
            if (requireConnected)
            {
                foreach (GraphEdge edge in edges)
                {
                    int endpoints = (1 << edge.Parent) | (1 << edge.Child);
                    if ((connected & endpoints) != 0)
                    {
                        connected |= endpoints;
                    }
                }
            }
        }

        if (requireConnected && connected != (1 << count) - 1)
        {
            throw new InvalidDataException("Disconnected process graph.");
        }
    }

    internal void Update(int node, ulong key, bool eligible)
    {
        if (eligible)
        {
            if (_domains[node].Add(key))
            {
                Memberships++;
            }
        }
        else if (_domains[node].Remove(key))
        {
            Memberships--;
        }
    }

    /// <summary>Return witnesses in node index order. Share one budget across all graphs.</summary>
    internal ulong[]? TryMatch(Dictionary<ulong, ProcessLifetime> starts, ref int budget)
    {
        MissingLink = false;
        Span<int> order = stackalloc int[_domains.Length];
        for (int i = 0; i < order.Length; i++)
        {
            int count = _domains[i].Count;
            if (count == 0)
            {
                return null;
            }

            // Smallest set first. Keep declaration order for ties.
            int j = i;
            while (j > 0 && _domains[order[j - 1]].Count > count)
            {
                order[j] = order[j - 1];
                j--;
            }

            order[j] = i;
        }

        Span<ulong> witness = stackalloc ulong[order.Length];
        witness.Clear();
        if (!Find(starts, order, witness, long.MaxValue, long.MinValue, ref budget))
        {
            return null;
        }

        Reported = true;
        MissingLink = false;
        foreach (SortedSet<ulong> domain in _domains)
        {
            domain.Clear();
        }

        Memberships = 0;
        return witness.ToArray();
    }

    /// <summary>
    /// Whether a process that starts now could still complete a match with this one. Broad conditions are
    /// written for the parent end of a link, so holding only that end does not count.
    /// </summary>
    internal bool AwaitsPartner(ulong key, long started, long now) =>
        now - started <= _spanTicks && Array.Exists(_edges, link => _domains[link.Child].Contains(key));

    internal int RemoveActor(ulong key)
    {
        int removed = 0;
        for (int i = 0; i < _domains.Length; i++)
        {
            if (_domains[i].Remove(key))
            {
                Memberships--;
                removed++;
            }
        }

        return removed;
    }

    private bool Find(
        Dictionary<ulong, ProcessLifetime> starts,
        ReadOnlySpan<int> order,
        Span<ulong> witness,
        long earliest,
        long latest,
        ref int budget)
    {
        int node = order[0];
        foreach (ulong key in Candidates(starts, witness, node, ref budget))
        {
            if (--budget < 0)
            {
                return false;
            }

            if (witness.Contains(key))
            {
                continue;
            }

            long ticks = starts[key].Started;
            long first = Math.Min(ticks, earliest);
            long last = Math.Max(ticks, latest);
            if (last - first > _spanTicks)
            {
                continue;
            }

            witness[node] = key;
            if (LinksMatch(starts, witness, node, ref budget)
                && (order.Length == 1 || Find(starts, order[1..], witness, first, last, ref budget)))
            {
                return true;
            }

            witness[node] = 0;
        }

        return false;
    }

    /// <summary>
    /// Only the ancestors of a chosen child can be its parent. They are far fewer than all processes that
    /// meet a broad parent condition.
    /// </summary>
    private SortedSet<ulong> Candidates(
        Dictionary<ulong, ProcessLifetime> starts,
        ReadOnlySpan<ulong> witness,
        int node,
        ref int budget)
    {
        foreach (GraphEdge link in _edges)
        {
            if (link.Parent == node && witness[link.Child] != 0)
            {
                return Ancestors(starts, starts[witness[link.Child]], node, link, ref budget);
            }
        }

        return _domains[node];
    }

    private SortedSet<ulong> Ancestors(
        Dictionary<ulong, ProcessLifetime> starts,
        ProcessLifetime child,
        int node,
        GraphEdge link,
        ref int budget)
    {
        var ancestors = new SortedSet<ulong>();
        ProcessLifetime current = child;
        int limit = link.Transitive ? link.Distance ?? MaxParentLinks : 1;
        for (int hop = 0; hop < limit; hop++)
        {
            if (current.ParentPid == 0 && current.ParentKey == 0)
            {
                return ancestors;
            }

            if (--budget < 0 || !ProcessLineage.TryGetParent(current, starts, out ProcessLifetime parent))
            {
                MissingLink = true;
                return ancestors;
            }

            if (_domains[node].Contains(parent.Key))
            {
                ancestors.Add(parent.Key);
            }

            current = parent;
        }

        if (link is { Transitive: true, Distance: null } && current.ParentKey != 0)
        {
            Truncated = true;
            MissingLink = true;
        }

        return ancestors;
    }

    private bool LinksMatch(
        Dictionary<ulong, ProcessLifetime> starts,
        ReadOnlySpan<ulong> witness,
        int node,
        ref int budget)
    {
        foreach (GraphEdge link in _edges)
        {
            if (link.Parent != node && link.Child != node)
            {
                continue;
            }

            ulong parent = witness[link.Parent];
            ulong child = witness[link.Child];
            if (parent == 0 || child == 0)
            {
                continue;
            }

            bool? related = ProcessLineage.IsAncestor(
                starts[parent],
                starts[child],
                link.Transitive,
                starts,
                ref budget,
                MaxParentLinks,
                out bool truncated,
                link.Distance);
            Truncated |= truncated;
            MissingLink |= !related.HasValue;
            if (related != true)
            {
                return false;
            }
        }

        return true;
    }
}
