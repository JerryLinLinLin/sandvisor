namespace Sandvisor.Matcher.Matching;

internal sealed record RateBand(int Id, int ActivityClass, int Tier, int MinimumCount, long LimitTicks);

internal sealed record RateTrigger(int Id, long Count, long ElapsedTicks);

/// <summary>
/// Tracks per-actor file mutation rates using a 60-bucket 1-second sliding ring buffer
/// with O(1) amortized updates. Immune to sleep-past-origin evasion, and gap resets
/// attenuate only the current sliding window without permanently disabling the session.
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

    private readonly record struct CompiledBand(RateBand Band, int WindowBuckets);

    private struct SlidingCounter
    {
        public int[]? Buckets;
        public long HeadBucket;
        public long LastTicks;
        public long TotalInRing;
        public bool Finished;

        public void ResetWindow()
        {
            if (Buckets is not null)
            {
                Array.Clear(Buckets);
            }

            HeadBucket = 0;
            LastTicks = 0;
            TotalInRing = 0;
        }
    }

    private sealed class Actor(int pid)
    {
        internal int Pid { get; } = pid;

        internal long LastObservedTicks { get; set; }

        internal SlidingCounter[] Counters { get; } = new SlidingCounter[ActivityCount];
    }

    private const int ActivityCount = 5;
    internal const int BucketCount = 60;
    internal const int MaxBands = 256;

    private const long MaxBoundedClockSkewTicks = 2L * TimeSpan.TicksPerSecond;

    private readonly int _maxActors;
    private readonly long _bucketTicks;
    private readonly CompiledBand[][] _bands;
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
        long maxLimitTicks = 0;
        foreach (RateBand band in bands)
        {
            if (band is null || band.Id < 0 || band.ActivityClass is < 0 or >= ActivityCount
                || band.Tier < 0 || band.MinimumCount <= 0 || band.LimitTicks <= 0
                || !ids.Add(band.Id) || !tiers.Add((band.ActivityClass, band.Tier)))
            {
                throw new ArgumentException("Invalid or duplicate rate band.", nameof(bands));
            }

            if (band.LimitTicks > maxLimitTicks)
            {
                maxLimitTicks = band.LimitTicks;
            }
        }

        // Default to exact 1-second buckets for all windows up to 60 seconds; scale bucket width
        // proportionally only if an explicit rule configures a window longer than 60 seconds.
        long defaultRingSpan = BucketCount * TimeSpan.TicksPerSecond;
        _bucketTicks = maxLimitTicks <= defaultRingSpan
            ? TimeSpan.TicksPerSecond
            : (maxLimitTicks + BucketCount - 1) / BucketCount;

        _bands = new CompiledBand[ActivityCount][];
        for (int i = 0; i < ActivityCount; i++)
        {
            RateBand[] ordered = bands
                .Where(band => band.ActivityClass == i)
                .OrderBy(static band => band.Tier)
                .ToArray();
            var compiled = new CompiledBand[ordered.Length];
            for (int j = 0; j < ordered.Length; j++)
            {
                int windowBuckets = (int)Math.Clamp(
                    (ordered[j].LimitTicks + _bucketTicks - 1) / _bucketTicks,
                    1,
                    BucketCount);
                compiled[j] = new CompiledBand(ordered[j], windowBuckets);
            }

            _bands[i] = compiled;
        }

        _includesExtension = includesExtension;
        _maxActors = maxActors;
    }

    internal bool Partial { get; private set; }

    internal void ClearBatchPartial() => Partial = false;

    /// <summary>
    /// Resets only the active sliding bucket windows after a telemetry gap while keeping the
    /// session operational for post-gap activity and preserving already-fired deduplication.
    /// </summary>
    internal void ResetCurrentWindows()
    {
        Partial = true;
        foreach (Actor actor in _actors.Values)
        {
            for (int i = 0; i < actor.Counters.Length; i++)
            {
                actor.Counters[i].ResetWindow();
            }
        }
    }

    internal IReadOnlyList<RateTrigger> Observe(
        int pid,
        ulong startKey,
        long sequence,
        long utcTicks,
        string action,
        string path,
        string? oldPath,
        long bytes)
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
            if (_actors.Count >= _maxActors)
            {
                // Evict only the stalest unfired actor so an actor flood cannot blind active detection.
                if (!TryEvictStalestUnfiredActor())
                {
                    Partial = true;
                    return [];
                }

                Partial = true;
            }

            actor = new Actor(pid);
            _actors.Add(startKey, actor);
        }

        if (actor.Pid != pid)
        {
            Partial = true;
            return [];
        }

        actor.LastObservedTicks = utcTicks;
        RateTrigger? primary = first.HasValue ? Advance(actor, first.Value, utcTicks) : null;
        RateTrigger? secondary = second.HasValue ? Advance(actor, second.Value, utcTicks) : null;
        if (primary is null)
        {
            return secondary is null ? [] : [secondary];
        }

        return secondary is null ? [primary] : [primary, secondary];
    }

    internal static bool IsStream(string? path) => WindowsPath.FileName(path).IndexOf(':') > 0;

    private RateTrigger? Advance(Actor actor, Activity activity, long ticks)
    {
        int index = (int)activity;
        ref SlidingCounter state = ref actor.Counters[index];
        if (state.Finished)
        {
            return null;
        }

        if (state.LastTicks > 0 && ticks < state.LastTicks)
        {
            long skew = state.LastTicks - ticks;
            if (skew <= MaxBoundedClockSkewTicks)
            {
                // Bounded cross-stream skew (ETW Bulk 1s flush vs immediate Hook/Critical):
                // clamp to the active bucket instead of wiping the ransomware rate window.
                ticks = state.LastTicks;
            }
            else
            {
                // Genuine clock rollback invalidates only the current sliding window; later forward events recover cleanly.
                Partial = true;
                state.ResetWindow();
                return null;
            }
        }

        int[] buckets = state.Buckets ??= new int[BucketCount];
        long bucketIndex = ticks / _bucketTicks;
        if (state.TotalInRing == 0)
        {
            state.HeadBucket = bucketIndex;
            buckets[(int)(bucketIndex % BucketCount)] = 1;
            state.TotalInRing = 1;
        }
        else
        {
            long delta = bucketIndex - state.HeadBucket;
            if (delta >= BucketCount)
            {
                Array.Clear(buckets);
                state.TotalInRing = 0;
                state.HeadBucket = bucketIndex;
            }
            else if (delta > 0)
            {
                for (long step = 1; step <= delta; step++)
                {
                    int clearSlot = (int)((state.HeadBucket + step) % BucketCount);
                    state.TotalInRing -= buckets[clearSlot];
                    buckets[clearSlot] = 0;
                }

                state.HeadBucket = bucketIndex;
            }

            int currentSlot = (int)(bucketIndex % BucketCount);
            buckets[currentSlot]++;
            state.TotalInRing++;
        }

        state.LastTicks = ticks;

        CompiledBand[] bands = _bands[index];
        for (int b = 0; b < bands.Length; b++)
        {
            CompiledBand compiled = bands[b];
            long count;
            int oldestOffset;
            if (compiled.WindowBuckets == BucketCount)
            {
                count = state.TotalInRing;
                oldestOffset = count >= compiled.Band.MinimumCount
                    ? FindOldestNonZeroOffset(buckets, state.HeadBucket, BucketCount)
                    : 0;
            }
            else
            {
                count = SumNewestBuckets(buckets, state.HeadBucket, compiled.WindowBuckets, out oldestOffset);
            }

            if (count >= compiled.Band.MinimumCount)
            {
                long oldestBucketStart = (state.HeadBucket - oldestOffset) * _bucketTicks;
                long elapsed = Math.Max(0L, ticks - oldestBucketStart);
                state.Finished = true;
                return new RateTrigger(compiled.Band.Id, count, elapsed);
            }
        }

        return null;
    }

    private static long SumNewestBuckets(int[] buckets, long headBucket, int windowBuckets, out int oldestNonZeroOffset)
    {
        long sum = 0;
        oldestNonZeroOffset = 0;
        for (int offset = 0; offset < windowBuckets; offset++)
        {
            long bucket = headBucket - offset;
            if (bucket < 0)
            {
                break;
            }

            int slot = (int)(bucket % BucketCount);
            int value = buckets[slot];
            if (value > 0)
            {
                sum += value;
                oldestNonZeroOffset = offset;
            }
        }

        return sum;
    }

    private static int FindOldestNonZeroOffset(int[] buckets, long headBucket, int windowBuckets)
    {
        for (int offset = windowBuckets - 1; offset >= 0; offset--)
        {
            long bucket = headBucket - offset;
            if (bucket < 0)
            {
                continue;
            }

            if (buckets[(int)(bucket % BucketCount)] > 0)
            {
                return offset;
            }
        }

        return 0;
    }

    private bool TryEvictStalestUnfiredActor()
    {
        ulong victimKey = 0;
        long oldestTicks = long.MaxValue;
        foreach ((ulong key, Actor candidate) in _actors)
        {
            bool anyFinished = false;
            for (int i = 0; i < candidate.Counters.Length; i++)
            {
                if (candidate.Counters[i].Finished)
                {
                    anyFinished = true;
                    break;
                }
            }

            if (!anyFinished && candidate.LastObservedTicks < oldestTicks)
            {
                oldestTicks = candidate.LastObservedTicks;
                victimKey = key;
            }
        }

        if (victimKey == 0)
        {
            return false;
        }

        return _actors.Remove(victimKey);
    }

    private static bool IsValidPath(string? path) =>
        !string.IsNullOrWhiteSpace(path) && path.Length <= 32_767 && !path.Contains('\0')
        && path[^1] is not ('\\' or '/' or '.' or ' ') && !WindowsPath.FileName(path).Contains(':');

    private bool IncludesLeaf(string path)
    {
        ReadOnlySpan<char> extension = WindowsPath.Extension(path);
        return extension.Length > 1 && _includesExtension(extension[1..].ToString().ToLowerInvariant());
    }

    private bool IncludesInnerExtension(string path)
    {
        ReadOnlySpan<char> leaf = WindowsPath.FileName(path);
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
