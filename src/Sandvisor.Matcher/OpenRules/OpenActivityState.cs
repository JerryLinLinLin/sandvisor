using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Sandvisor.Matcher.Matching;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>Bounded positive witnesses only. Never retain raw guest paths or command lines.</summary>
internal sealed class OpenActivityState(OpenSequenceState lineage)
{
    internal sealed record Proof(ulong[] Actors, long[] Sequences);

    private readonly record struct Target(ulong Id, ulong Version, Guid Path);

    private readonly record struct Row(
        ulong Key,
        int Pid,
        long Ticks,
        long Sequence,
        Target File,
        long Writer,
        bool Producer);

    private sealed class Writer(OpenEvent item)
    {
        internal readonly long FirstSequence = item.Sequence;
        internal readonly int Pid = item.ProcessId;
        internal readonly ulong Key = item.ProcessStartKey;
        internal int Pending;
    }

    private const int MaxCandidates = 64;
    private const int MaxEntries = 65_536;
    private const long MaxBoundedClockSkewTicks = 2L * TimeSpan.TicksPerSecond;

    private readonly Dictionary<int, List<Row>[]> _domains = [];
    private readonly Dictionary<int, long> _windows = [];
    private readonly Dictionary<Guid, Writer> _writers = [];
    private bool _reclaimed;
    private int _entries;
    private int _budget;
    private bool _missing;
    private Guid? _path;

    internal bool Partial => HasGap || _missing;

    internal bool HasGap => GapCauses != OpenGapCauses.None;

    internal OpenGapCauses GapCauses { get; private set; }

    internal void ClearBatchGap() => GapCauses = OpenGapCauses.None;

    internal int SearchSteps => ProcessAssignment.MaxSearchSteps - Math.Max(0, _budget);

    internal static bool IsWriter(string name) => name is "file.create" or "file.write" or "file.rename";

    internal void Begin(OpenEvent item)
    {
        _budget = ProcessAssignment.MaxSearchSteps;
        _path = null;
        _reclaimed = false;
        if (_writers.Count == 0 || !(IsWriter(item.Event) || item.Event == "file.delete"))
        {
            return;
        }

        if (item.Event == "file.rename")
        {
            if (PathKey(item.Fields.GetValueOrDefault("oldPath")) is { } oldPath)
            {
                _writers.Remove(oldPath);
            }
            else
            {
                _writers.Clear();
                _missing = true;
            }
        }

        _path = PathKey(item.Fields.GetValueOrDefault("path"));
        if (_path is not { } path)
        {
            // An unresolved mutation may replace any pending path. Independent
            // file-version evidence and unrelated graph state remain valid.
            _writers.Clear();
            _missing = true;
            return;
        }

        if (_writers.TryGetValue(path, out Writer? writer)
            && (item.Event != "file.write" || writer.Key != item.ProcessStartKey || writer.Pid != item.ProcessId))
        {
            // Requests have no guaranteed outcome. Withdraw only this path's writer
            // attribution when a replacement or competing write becomes possible.
            _writers.Remove(path);
            _missing = true;
        }
    }

    internal void Forget(int ruleIndex)
    {
        if (!_domains.Remove(ruleIndex, out List<Row>[]? lists))
        {
            return;
        }

        _windows.Remove(ruleIndex);
        foreach (List<Row>? list in lists)
        {
            if (list is null)
            {
                continue;
            }

            foreach (Row row in list)
            {
                Release(row);
            }

            _entries -= list.Count;
        }
    }

    internal void Gap(OpenGapCauses causes)
    {
        GapCauses |= causes;
        _domains.Clear();
        _writers.Clear();
        _windows.Clear();
        _entries = 0;
    }

    internal Proof? Observe(int index, OpenActivityGraph graph, int seconds, OpenEvent item)
    {
        OpenActivityGraph.Action[] actions = graph.Actions;
        _domains.TryGetValue(index, out List<Row>[]? domains);
        long ticks = item.TimestampUtc.UtcTicks;
        long earliest = ticks - seconds * TimeSpan.TicksPerSecond;
        Proof? hit = null;
        // Search with this row as the terminal before saving it as a candidate.
        for (int i = actions.Length - 1; i >= 0; i--)
        {
            OpenActivityGraph.Action action = actions[i];
            bool end = i == actions.Length - 1;
            if (item.Event != action.Event || (end && domains is null))
            {
                continue;
            }

            bool? match = action.Where.Match(item);
            if (match == false)
            {
                continue;
            }

            bool? except = action.Except is null ? false : action.Except.Match(item);
            if (except == true)
            {
                continue;
            }

            if (!match.HasValue || !except.HasValue || item.ProcessId <= 0 || item.ProcessStartKey == 0
                || !TryTarget(item, graph.Identity, out Target file))
            {
                _missing = true;
                continue;
            }

            bool path = graph.Identity == "path";
            long writer = path && _writers.TryGetValue(file.Path, out Writer? current) ? current.FirstSequence : 0;
            var row = new Row(
                item.ProcessStartKey,
                item.ProcessId,
                ticks,
                item.Sequence,
                file,
                writer,
                path && IsWriter(item.Event));
            if (!Valid(row))
            {
                continue;
            }

            if (end)
            {
                hit = Search(graph, domains!, row, earliest);
                continue;
            }

            if (domains is null)
            {
                domains = new List<Row>[actions.Length - 1];
                _domains.Add(index, domains);
                _windows.Add(index, seconds * TimeSpan.TicksPerSecond);
            }

            List<Row> queue = domains[i] ??= [];
            Expire(queue, earliest);
            if (item.IsLookedAtAgain && queue.Exists(known => known.Key == row.Key && known.Ticks == ticks))
            {
                continue;
            }

            if (queue.Count == MaxCandidates)
            {
                GapCauses |= OpenGapCauses.ActivityLimit;
                Release(queue[0]);
                queue.RemoveAt(0);
                _entries--;
            }

            if (_entries >= MaxEntries && !_reclaimed)
            {
                // Reclaim inactive rules' expired slots at most once per event.
                _reclaimed = true;
                foreach ((int other, List<Row>[] lists) in _domains)
                {
                    foreach (List<Row>? list in lists)
                    {
                        if (list is not null)
                        {
                            Expire(list, ticks - _windows[other]);
                        }
                    }
                }
            }

            if (_entries >= MaxEntries)
            {
                GapCauses |= OpenGapCauses.ActivityLimit;
                continue;
            }

            if (row.Producer)
            {
                if (!_writers.TryGetValue(file.Path, out Writer? owner))
                {
                    owner = new Writer(item);
                    _writers.Add(file.Path, owner);
                }

                owner.Pending++;
                row = row with { Writer = owner.FirstSequence };
            }

            queue.Add(row);
            _entries++;
        }

        return hit;
    }

    private void Release(in Row row)
    {
        if (row.Producer && _writers.TryGetValue(row.File.Path, out Writer? writer)
            && writer.FirstSequence == row.Writer && --writer.Pending == 0)
        {
            _writers.Remove(row.File.Path);
        }
    }

    private void Expire(List<Row> rows, long earliest)
    {
        int count = 0;
        while (count < rows.Count && rows[count].Ticks < earliest)
        {
            Release(rows[count++]);
        }

        if (count > 0)
        {
            rows.RemoveRange(0, count);
            _entries -= count;
        }
    }

    private bool TryTarget(OpenEvent item, string identity, out Target file)
    {
        file = default;
        // Some collectors also report overwrite intent as Modified with no byte count.
        if (item.Event == "file.write"
            && (!ulong.TryParse(item.Fields.GetValueOrDefault("sizeBytes"), NumberStyles.None, CultureInfo.InvariantCulture, out ulong bytes)
                || bytes == 0))
        {
            return false;
        }

        if (identity == "version")
        {
            file = new Target(item.ArtifactId, item.ArtifactVersion, default);
            return file.Id != 0 && file.Version != 0;
        }

        _path ??= PathKey(item.Fields.GetValueOrDefault(item.Event == "process.start" ? "imagePath" : "path"));
        if (!_path.HasValue)
        {
            return false;
        }

        file = new Target(item.ArtifactId, item.ArtifactVersion, _path.Value);
        return true;
    }

    private static Guid? PathKey(string? input)
    {
        if (GuestDrivePath.Normalize(input) is not { } path)
        {
            return null;
        }

        Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(MemoryMarshal.AsBytes(path.ToUpperInvariant().AsSpan()), digest);
        return new Guid(digest[..16]);
    }

    private bool Valid(in Row row)
    {
        if (lineage.Starts.TryGetValue(row.Key, out ProcessLifetime known))
        {
            if (known.Pid != row.Pid)
            {
                GapCauses |= OpenGapCauses.ProcessIdentity;
                return false;
            }

            if (row.Ticks < known.Started - MaxBoundedClockSkewTicks
                || row.Ticks > known.Exited + MaxBoundedClockSkewTicks)
            {
                GapCauses |= OpenGapCauses.ProcessLifetime;
                return false;
            }
        }

        return true;
    }

    private Proof? Search(OpenActivityGraph graph, List<Row>[] domains, Row terminal, long earliest)
    {
        if (_budget <= 0 || domains.Any(static domain => domain is null))
        {
            if (_budget <= 0)
            {
                GapCauses |= OpenGapCauses.SearchLimit;
            }

            return null;
        }

        foreach (List<Row> list in domains)
        {
            Expire(list, earliest);
            if (list.Count == 0)
            {
                return null;
            }
        }

        Span<Row> rows = stackalloc Row[domains.Length + 1];
        rows[^1] = terminal;
        if (!Find(graph, domains, rows, domains.Length - 1, earliest))
        {
            return null;
        }

        var proof = new Proof(new ulong[rows.Length], new long[rows.Length]);
        for (int i = 0; i < rows.Length; i++)
        {
            proof.Actors[i] = rows[i].Key;
            proof.Sequences[i] = rows[i].Sequence;
        }

        return proof;
    }

    private bool Find(OpenActivityGraph graph, List<Row>[] domains, Span<Row> rows, int slot, long earliest)
    {
        List<Row> choices = domains[slot];
        for (int j = choices.Count - 1; j >= 0; j--)
        {
            Row candidate = choices[j];
            if (--_budget < 0)
            {
                GapCauses |= OpenGapCauses.SearchLimit;
                return false;
            }

            if (candidate.Ticks < earliest || candidate.Ticks >= rows[^1].Ticks || !Valid(candidate))
            {
                continue;
            }

            rows[slot] = candidate;
            if (Fits(graph, rows, slot) && (slot == 0 || Find(graph, domains, rows, slot - 1, earliest)))
            {
                return true;
            }
        }

        return false;
    }

    private static bool CompatibleTargets(
        string identity,
        OpenActivityGraph.Action a,
        OpenActivityGraph.Action b,
        in Row x,
        in Row y)
    {
        bool sameId = x.File.Id != 0 && x.File.Id == y.File.Id;
        if (a.Artifact != b.Artifact)
        {
            // Two revisions of one physical file cannot fill independent file slots.
            return !sameId && (identity != "path" || x.File.Path != y.File.Path);
        }

        if (identity == "version")
        {
            return x.File == y.File;
        }

        if (x.File.Path != y.File.Path || (x.File.Id != 0 && y.File.Id != 0 && x.File != y.File))
        {
            return false;
        }

        // A path can still be used to describe delete/recreate or two writers.
        // Linking an output to a later consumer requires continuous writer evidence.
        return x.Writer == y.Writer
            || !((x.Producer && x.Ticks < y.Ticks && Consumes(b.Event))
                || (y.Producer && y.Ticks < x.Ticks && Consumes(a.Event)));

        static bool Consumes(string name) => name is "file.read" or "process.start" or "module.load" or "script.observe";
    }

    private bool Fits(OpenActivityGraph graph, ReadOnlySpan<Row> rows, int slot)
    {
        OpenActivityGraph.Action a = graph.Actions[slot];
        Row x = rows[slot];
        for (int i = slot + 1; i < rows.Length; i++)
        {
            OpenActivityGraph.Action b = graph.Actions[i];
            Row y = rows[i];
            if ((a.Actor == b.Actor) != (x.Key == y.Key) || (a.Actor == b.Actor && x.Pid != y.Pid)
                || (x.Sequence > 0 && x.Sequence == y.Sequence))
            {
                return false;
            }

            if (!CompatibleTargets(graph.Identity, a, b, x, y))
            {
                return false;
            }

            if (b.After.Contains(slot)
                && (x.Ticks >= y.Ticks || (x.Sequence > 0 && y.Sequence > 0 && x.Sequence >= y.Sequence)))
            {
                return false;
            }

            foreach (GraphEdge edge in graph.Edges)
            {
                bool forward = a.Actor == edge.Parent && b.Actor == edge.Child;
                if (!forward && !(a.Actor == edge.Child && b.Actor == edge.Parent))
                {
                    continue;
                }

                if (!lineage.Starts.TryGetValue(forward ? x.Key : y.Key, out ProcessLifetime parent)
                    || !lineage.Starts.TryGetValue(forward ? y.Key : x.Key, out ProcessLifetime child))
                {
                    _missing = true;
                    lineage.SkipJoin(forward ? x.Key : y.Key, forward ? y.Key : x.Key, rows[^1].Ticks);
                    return false;
                }

                bool? related = ProcessLineage.IsAncestor(
                    parent,
                    child,
                    edge.Transitive,
                    lineage.Starts,
                    ref _budget,
                    32,
                    out bool truncated,
                    edge.Distance);
                if (truncated || _budget < 0)
                {
                    GapCauses |= OpenGapCauses.SearchLimit;
                }

                if (!related.HasValue)
                {
                    _missing = true;
                    lineage.SkipJoin(parent.Key, child.Key, rows[^1].Ticks);
                }

                if (related != true)
                {
                    return false;
                }
            }
        }

        return true;
    }
}
