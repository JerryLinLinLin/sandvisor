namespace Sandvisor.Matcher.Matching;

internal sealed record RateBand(int Id, int ActivityClass, int Tier, int MinimumCount, long LimitTicks);

internal sealed record RateTrigger(int Id, long Count, long ElapsedTicks);

/// <summary>
/// Consumes one validated guest stream in sequence order. Use a new instance
/// for each capture epoch. A trigger describes only the observed activity rate.
/// </summary>
internal sealed class FileRateState
{
    private enum Activity
    {
        Created = 0,
        Written = 1,
        Renamed = 2,
        WrittenWithInnerExtension = 3,
        SuffixAppended = 4,
    }

    private struct Counter
    {
        public long Count;
        public long FirstTicks;
        public long LastTicks;
        public bool Finished;
    }

    private sealed class Actor(int pid)
    {
        internal int Pid { get; } = pid;
        internal Counter[] Counters { get; } = new Counter[ActivityCount];
    }

    private const int ActivityCount = 5;
    internal const int MaxBands = 256;
    private readonly int _maxActors;
    private readonly RateBand[][] _bands;
    private readonly Func<string, bool> _includesExtension;
    private readonly Dictionary<ulong, Actor> _actors = [];
    private long _lastSequence;

    internal FileRateState(IReadOnlyList<RateBand> bands, Func<string, bool> includesExtension, int maxActors)
    {
        ArgumentNullException.ThrowIfNull(bands);
        ArgumentNullException.ThrowIfNull(includesExtension);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxActors);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(bands.Count, MaxBands);
        var ids = new HashSet<int>();
        var tiers = new HashSet<(int Class, int Tier)>();
        foreach (RateBand band in bands)
        {
            if (band is null || band.Id < 0 || band.ActivityClass is < 0 or >= ActivityCount
                || band.Tier < 0 || band.MinimumCount <= 0 || band.LimitTicks <= 0
                || !ids.Add(band.Id) || !tiers.Add((band.ActivityClass, band.Tier)))
            {
                throw new ArgumentException("Invalid or duplicate rate band.", nameof(bands));
            }
        }

        _bands = new RateBand[ActivityCount][];
        for (int i = 0; i < ActivityCount; i++)
        {
            _bands[i] = bands.Where(b => b.ActivityClass == i).OrderBy(b => b.Tier).ToArray();
        }
        _includesExtension = includesExtension;
        _maxActors = maxActors;
    }

    internal bool Partial { get; private set; }

    internal IReadOnlyList<RateTrigger> Observe(int pid, ulong startKey, long sequence, long utcTicks,
        string action, string path, string? oldPath, long bytes)
    {
        if (sequence <= _lastSequence)
        {
            Partial = true;
            return [];
        }

        // Consume even an irrelevant or malformed row so it cannot be replayed as a different action.
        _lastSequence = sequence;
        if (IsStream(path) || (action == "Renamed" && IsStream(oldPath)))
        {
            return [];
        }
        if (pid <= 0 || startKey is 0 or > long.MaxValue || utcTicks <= 0 || utcTicks > DateTime.MaxValue.Ticks
            || bytes < 0 || string.IsNullOrWhiteSpace(action) || !IsValidPath(path)
            || (action == "Renamed" && !IsValidPath(oldPath)))
        {
            Partial = true;
            return [];
        }

        Activity? first = null;
        Activity? second = null;
        switch (action)
        {
            case "Created" when IncludesLeaf(path):
                // Creation is a proxy. The stream does not include every file open.
                first = Activity.Created;
                break;
            case "Modified" when bytes > 0:
                if (IncludesLeaf(path))
                {
                    first = Activity.Written;
                }
                if (IncludesInnerExtension(path))
                {
                    second = Activity.WrittenWithInnerExtension;
                }
                break;
            case "Renamed" when oldPath is not null
                && !string.Equals(oldPath, path, StringComparison.OrdinalIgnoreCase):
                bool includedSource = IncludesLeaf(oldPath);
                if (includedSource || IncludesLeaf(path))
                {
                    first = Activity.Renamed;
                }
                if (includedSource && path.Length > oldPath.Length + 1 && path[oldPath.Length] == '.'
                    && path.StartsWith(oldPath, StringComparison.OrdinalIgnoreCase)
                    && !path.AsSpan(oldPath.Length + 1).ContainsAny('\\', '/'))
                {
                    second = Activity.SuffixAppended;
                }
                break;
        }

        if (first.HasValue && _bands[(int)first.Value].Length == 0)
        {
            first = null;
        }
        if (second.HasValue && _bands[(int)second.Value].Length == 0)
        {
            second = null;
        }
        if (first is null && second is null)
        {
            return [];
        }

        if (!_actors.TryGetValue(startKey, out Actor? actor))
        {
            // Never evict a prior trigger and allow it to fire a second time.
            if (_actors.Count >= _maxActors)
            {
                Partial = true;
                return [];
            }
            actor = new Actor(pid);
            _actors.Add(startKey, actor);
        }
        if (actor.Pid != pid)
        {
            // Never count the conflicting row against the original generation.
            Partial = true;
            return [];
        }

        RateTrigger? a = first.HasValue ? Advance(actor, first.Value, utcTicks) : null;
        RateTrigger? b = second.HasValue ? Advance(actor, second.Value, utcTicks) : null;
        if (a is null)
        {
            return b is null ? [] : [b];
        }
        return b is null ? [a] : [a, b];
    }

    private RateTrigger? Advance(Actor actor, Activity activity, long ticks)
    {
        int index = (int)activity;
        ref Counter state = ref actor.Counters[index];
        if (ticks < state.LastTicks)
        {
            // A reversed clock invalidates this activity interval for the rest of the epoch.
            Partial = true;
            state.Finished = true;
        }
        if (state.Finished)
        {
            return null;
        }

        if (++state.Count == 1)
        {
            state.FirstTicks = ticks;
        }
        state.LastTicks = ticks;
        // For an ordered stream the successive intervals sum to last minus first.
        long elapsed = ticks - state.FirstTicks;
        foreach (RateBand band in _bands[index])
        {
            if (state.Count >= band.MinimumCount && elapsed < band.LimitTicks)
            {
                state.Finished = true;
                return new RateTrigger(band.Id, state.Count, elapsed);
            }
        }
        return null;
    }

    internal static bool IsStream(string? path) => Path.GetFileName(path.AsSpan()).IndexOf(':') > 0;

    private static bool IsValidPath(string? path) =>
        !string.IsNullOrWhiteSpace(path) && path.Length <= 32767 && !path.Contains('\0')
        && path[^1] is not ('\\' or '/' or '.' or ' ') && !Path.GetFileName(path.AsSpan()).Contains(':');

    private bool IncludesLeaf(string path)
    {
        ReadOnlySpan<char> extension = Path.GetExtension(path.AsSpan());
        return extension.Length > 1 && _includesExtension(extension[1..].ToString().ToLowerInvariant());
    }

    private bool IncludesInnerExtension(string path)
    {
        ReadOnlySpan<char> leaf = Path.GetFileName(path.AsSpan());
        int dot = leaf.IndexOf('.');
        while (dot >= 0)
        {
            leaf = leaf[(dot + 1)..];
            dot = leaf.IndexOf('.');
            if (dot > 0 && _includesExtension(leaf[..dot].ToString().ToLowerInvariant()))
            {
                return true;
            }
        }
        return false;
    }
}
