using Sandvisor.Matcher.OpenRules;

namespace Sandvisor.Matcher.Matching;

internal sealed record RateBand(int Id, int ActivityClass, int Tier, int MinimumCount, long LimitTicks);

internal sealed record RateTrigger(int Id, long Count, long ElapsedTicks);

internal delegate bool ExtensionPredicate(ReadOnlySpan<char> extension);

internal sealed record FileRateTrackSpec(
    int ActivityClass,
    RateBand[] Bands,
    ExtensionPredicate IncludesExtension,
    bool ExcludeCreatedInSession = false,
    Func<string, bool>? MatchesPathPrefix = null,
    Func<string, bool>? HasBenignSuffix = null);

/// <summary>
/// Tracks per-actor file mutation rates across independent <c>(groupKey, activity)</c> tracks using
/// 60-bucket sliding ring buffers with O(1) amortized updates, bounded session-wide newly-created
/// path exclusion (capped at 4,096 64-bit hashes), and bounded per-actor per-path deduplication
/// (capped at <c>MinimumCount + 64</c> and freed immediately when a track finishes).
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

    private sealed class CompiledTrack(
        Activity activity,
        CompiledBand[] bands,
        int maxDedupEntries,
        ExtensionPredicate includesExtension,
        bool excludeCreatedInSession,
        Func<string, bool>? matchesPathPrefix,
        Func<string, bool>? hasBenignSuffix)
    {
        internal Activity Activity { get; } = activity;

        internal CompiledBand[] Bands { get; } = bands;

        internal int MaxDedupEntries { get; } = maxDedupEntries;

        internal ExtensionPredicate IncludesExtension { get; } = includesExtension;

        internal bool ExcludeCreatedInSession { get; } = excludeCreatedInSession;

        internal Func<string, bool>? MatchesPathPrefix { get; } = matchesPathPrefix;

        internal Func<string, bool>? HasBenignSuffix { get; } = hasBenignSuffix;
    }

    private struct SlidingCounter
    {
        public int[]? Buckets;
        public HashSet<ulong>? DedupPaths;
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

            DedupPaths?.Clear();
            HeadBucket = 0;
            LastTicks = 0;
            TotalInRing = 0;
        }
    }

    private sealed class Actor(int pid, int trackCount)
    {
        internal int Pid { get; } = pid;

        internal long LastObservedTicks { get; set; }

        internal SlidingCounter[] Counters { get; } = new SlidingCounter[trackCount];
    }

    private const int ActivityCount = 5;
    internal const int BucketCount = 60;
    internal const int MaxBands = 256;
    internal const int MaxCreatedInSessionPaths = 4_096;
    internal const int MaxDedupEntriesPerTrack = 4_096;
    private const int DedupHeadroom = 64;
    private const long MaxBoundedClockSkewTicks = 2L * TimeSpan.TicksPerSecond;

    private readonly int _maxActors;
    private readonly long _bucketTicks;
    private readonly CompiledTrack[] _tracks;
    private readonly bool _hasExcludeCreatedInSession;
    private readonly HashSet<ulong>? _createdInSessionPaths;
    private readonly Dictionary<ulong, Actor> _actors = [];
    private long _lastSequence;

    internal FileRateState(IReadOnlyList<FileRateTrackSpec> tracks, int maxActors)
    {
        ArgumentNullException.ThrowIfNull(tracks);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxActors);

        var ids = new HashSet<int>();
        int totalBands = 0;
        long maxLimitTicks = 0;
        bool anyExcludeCreated = false;

        for (int t = 0; t < tracks.Count; t++)
        {
            FileRateTrackSpec spec = tracks[t];
            if (spec is null
                || spec.ActivityClass is < 0 or >= ActivityCount
                || spec.Bands is null or { Length: 0 }
                || spec.IncludesExtension is null)
            {
                throw new ArgumentException("Invalid file rate track.", nameof(tracks));
            }

            anyExcludeCreated |= spec.ExcludeCreatedInSession;
            var trackTiers = new HashSet<int>();
            for (int b = 0; b < spec.Bands.Length; b++)
            {
                RateBand band = spec.Bands[b];
                totalBands++;
                if (totalBands > MaxBands
                    || band is null
                    || band.Id < 0
                    || band.ActivityClass != spec.ActivityClass
                    || band.Tier < 0
                    || band.MinimumCount <= 0
                    || band.LimitTicks <= 0
                    || !ids.Add(band.Id)
                    || !trackTiers.Add(band.Tier))
                {
                    throw new ArgumentException("Invalid or duplicate rate band.", nameof(tracks));
                }

                if (band.LimitTicks > maxLimitTicks)
                {
                    maxLimitTicks = band.LimitTicks;
                }
            }
        }

        // Default to exact 1-second buckets for all windows up to 60 seconds; scale bucket width
        // proportionally only if an explicit rule configures a window longer than 60 seconds.
        long defaultRingSpan = BucketCount * TimeSpan.TicksPerSecond;
        _bucketTicks = maxLimitTicks <= defaultRingSpan
            ? TimeSpan.TicksPerSecond
            : (maxLimitTicks + BucketCount - 1) / BucketCount;

        _tracks = new CompiledTrack[tracks.Count];
        for (int t = 0; t < tracks.Count; t++)
        {
            FileRateTrackSpec spec = tracks[t];
            RateBand[] ordered = [.. spec.Bands.OrderBy(static band => band.Tier)];
            var compiled = new CompiledBand[ordered.Length];
            int maxMinCount = 0;
            for (int j = 0; j < ordered.Length; j++)
            {
                if (ordered[j].MinimumCount > maxMinCount)
                {
                    maxMinCount = ordered[j].MinimumCount;
                }

                int windowBuckets = (int)Math.Clamp(
                    (ordered[j].LimitTicks + _bucketTicks - 1) / _bucketTicks,
                    1,
                    BucketCount);
                compiled[j] = new CompiledBand(ordered[j], windowBuckets);
            }

            _tracks[t] = new CompiledTrack(
                (Activity)spec.ActivityClass,
                compiled,
                maxDedupEntries: Math.Min(maxMinCount + DedupHeadroom, MaxDedupEntriesPerTrack),
                spec.IncludesExtension,
                spec.ExcludeCreatedInSession,
                spec.MatchesPathPrefix,
                spec.HasBenignSuffix);
        }

        _hasExcludeCreatedInSession = anyExcludeCreated;
        _createdInSessionPaths = anyExcludeCreated ? [] : null;
        _maxActors = maxActors;
    }

    internal bool Partial => GapCauses != OpenGapCauses.None;

    internal OpenGapCauses GapCauses { get; private set; }

    internal int CreatedInSessionCount => _createdInSessionPaths?.Count ?? 0;

    internal void ClearBatchPartial() => GapCauses = OpenGapCauses.None;

    /// <summary>
    /// Resets only the active sliding bucket windows after a telemetry gap while keeping the
    /// session operational for post-gap activity and preserving already-fired deduplication.
    /// </summary>
    internal void ResetCurrentWindows(OpenGapCauses causes)
    {
        GapCauses |= causes;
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
            GapCauses |= OpenGapCauses.InvalidRecord;
            return [];
        }

        // Consume even an irrelevant or malformed row so it cannot be replayed as a different action.
        _lastSequence = sequence;
        path = StripDefaultDataStream(path);
        if (oldPath is not null)
        {
            oldPath = StripDefaultDataStream(oldPath);
        }

        if (IsStream(path) || IsDirectory(path)
            || (action == "Renamed" && (IsStream(oldPath) || IsDirectory(oldPath))))
        {
            return [];
        }

        if (pid <= 0 || startKey is 0 or > long.MaxValue || utcTicks <= 0 || utcTicks > DateTime.MaxValue.Ticks
            || bytes < 0 || string.IsNullOrWhiteSpace(action) || !IsValidPath(path)
            || (action == "Renamed" && !IsValidPath(oldPath)))
        {
            GapCauses |= OpenGapCauses.InvalidRecord;
            return [];
        }

        // Record qualifying newly-created paths into the single bounded session-wide hash set
        // (filtered by pathPrefixes + extensions BEFORE recording; capped at 4,096 entries).
        if (action == "Created"
            && _hasExcludeCreatedInSession
            && _createdInSessionPaths is not null
            && _createdInSessionPaths.Count < MaxCreatedInSessionPaths)
        {
            for (int t = 0; t < _tracks.Length; t++)
            {
                CompiledTrack track = _tracks[t];
                if (!track.ExcludeCreatedInSession)
                {
                    continue;
                }

                if (track.MatchesPathPrefix is not null && !track.MatchesPathPrefix(path))
                {
                    continue;
                }

                if (IncludesLeaf(track, path) || IncludesInnerExtension(track, path))
                {
                    _createdInSessionPaths.Add(ComputePathHash64(path));
                    break;
                }
            }
        }

        Actor? actor = null;
        List<RateTrigger>? hits = null;
        bool isDistinctRename = action == "Renamed"
            && oldPath is not null
            && !string.Equals(oldPath, path, StringComparison.OrdinalIgnoreCase);

        for (int t = 0; t < _tracks.Length; t++)
        {
            CompiledTrack track = _tracks[t];
            string? prefixPath = null;
            string? suffixCheckPath = null;
            string? dedupPath = null;

            switch (track.Activity)
            {
                case Activity.Created when action == "Created" && IncludesLeaf(track, path):
                    prefixPath = path;
                    suffixCheckPath = path;
                    dedupPath = path;
                    break;

                case Activity.Written when action == "Modified" && bytes > 0 && IncludesLeaf(track, path):
                    prefixPath = path;
                    suffixCheckPath = path;
                    dedupPath = path;
                    break;

                case Activity.WrittenWithInnerExtension when action == "Modified" && bytes > 0 && IncludesInnerExtension(track, path):
                    prefixPath = path;
                    suffixCheckPath = path;
                    dedupPath = path;
                    break;

                case Activity.Renamed when isDistinctRename
                    && (IncludesLeaf(track, oldPath!) || IncludesLeaf(track, path)):
                    prefixPath = oldPath!;
                    suffixCheckPath = path;
                    dedupPath = oldPath!;
                    break;

                case Activity.SuffixAppended when isDistinctRename
                    && IncludesLeaf(track, oldPath!)
                    && path.Length > oldPath!.Length + 1
                    && path[oldPath.Length] == '.'
                    && path.StartsWith(oldPath, StringComparison.OrdinalIgnoreCase)
                    && !path.AsSpan(oldPath.Length + 1).ContainsAny('\\', '/'):
                    prefixPath = oldPath;
                    suffixCheckPath = path;
                    dedupPath = oldPath;
                    break;

                default:
                    continue;
            }

            if (track.MatchesPathPrefix is not null && !track.MatchesPathPrefix(prefixPath))
            {
                continue;
            }

            if (track.HasBenignSuffix is not null && track.HasBenignSuffix(suffixCheckPath))
            {
                continue;
            }

            ulong dedupHash = ComputePathHash64(dedupPath);
            if (track.ExcludeCreatedInSession
                && _createdInSessionPaths is not null
                && _createdInSessionPaths.Contains(dedupHash))
            {
                continue;
            }

            if (actor is null)
            {
                if (!_actors.TryGetValue(startKey, out actor))
                {
                    if (_actors.Count >= _maxActors)
                    {
                        if (!TryEvictStalestUnfiredActor())
                        {
                            GapCauses |= OpenGapCauses.FileRateLimit;
                            return [];
                        }

                        GapCauses |= OpenGapCauses.FileRateLimit;
                    }

                    actor = new Actor(pid, _tracks.Length);
                    _actors.Add(startKey, actor);
                }

                if (actor.Pid != pid)
                {
                    GapCauses |= OpenGapCauses.ProcessIdentity;
                    return [];
                }

                actor.LastObservedTicks = utcTicks;
            }

            RateTrigger? trigger = Advance(actor, t, track, utcTicks, dedupHash);
            if (trigger is not null)
            {
                hits ??= [];
                hits.Add(trigger);
            }
        }

        return hits is null ? [] : hits;
    }

    internal static string StripDefaultDataStream(string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return path;
        }

        if (path.EndsWith("::$DATA", StringComparison.OrdinalIgnoreCase) && path.Length > 7)
        {
            return path[..^7];
        }

        if (path.EndsWith(":$DATA", StringComparison.OrdinalIgnoreCase) && path.Length > 6)
        {
            return path[..^6];
        }

        return path;
    }

    internal static bool IsStream(string? path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return false;
        }

        string canonical = StripDefaultDataStream(path);
        return WindowsPath.FileName(canonical).IndexOf(':') >= 0;
    }

    // The kernel reports a directory with the trailing separator that the caller used.
    private static bool IsDirectory(string? path) => path is [.., '\\' or '/'];

    internal static ulong ComputePathHash64(ReadOnlySpan<char> path)
    {
        const ulong FnvOffsetBasis = 14695981039346656037UL;
        const ulong FnvPrime = 1099511628211UL;
        ulong hash = FnvOffsetBasis;
        for (int i = 0; i < path.Length; i++)
        {
            char c = path[i];
            if (c == '/')
            {
                c = '\\';
            }
            else if (c is >= 'a' and <= 'z')
            {
                c = (char)(c - 32);
            }
            else if (c > 127)
            {
                c = char.ToUpperInvariant(c);
            }

            hash ^= (byte)c;
            hash *= FnvPrime;
            hash ^= (byte)(c >> 8);
            hash *= FnvPrime;
        }

        return hash;
    }

    private RateTrigger? Advance(Actor actor, int trackIndex, CompiledTrack track, long ticks, ulong dedupHash)
    {
        ref SlidingCounter state = ref actor.Counters[trackIndex];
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
                GapCauses |= OpenGapCauses.ClockRollback;
                state.ResetWindow();
                return null;
            }
        }

        int[] buckets = state.Buckets ??= new int[BucketCount];
        long bucketIndex = ticks / _bucketTicks;
        if (state.TotalInRing == 0)
        {
            state.HeadBucket = bucketIndex;
            state.DedupPaths?.Clear();
        }
        else
        {
            long delta = bucketIndex - state.HeadBucket;
            if (delta >= BucketCount)
            {
                Array.Clear(buckets);
                state.DedupPaths?.Clear();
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
                if (state.TotalInRing <= 0)
                {
                    state.TotalInRing = 0;
                    state.DedupPaths?.Clear();
                }
            }
        }

        HashSet<ulong> dedup = state.DedupPaths ??= [];
        if (dedup.Contains(dedupHash))
        {
            state.LastTicks = ticks;
            return null;
        }

        if (dedup.Count >= track.MaxDedupEntries)
        {
            dedup.Clear();
        }

        dedup.Add(dedupHash);

        int currentSlot = (int)(bucketIndex % BucketCount);
        buckets[currentSlot]++;
        state.TotalInRing++;
        state.LastTicks = ticks;

        CompiledBand[] bands = track.Bands;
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
                state.DedupPaths = null;
                state.Buckets = null;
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
        !string.IsNullOrWhiteSpace(path) && path.Length <= 32_767 && !path.Contains('\0');

    private static bool IncludesLeaf(CompiledTrack track, string path)
    {
        ReadOnlySpan<char> extension = WindowsPath.Extension(path);
        return extension.Length > 1 && track.IncludesExtension(extension[1..]);
    }

    private static bool IncludesInnerExtension(CompiledTrack track, string path)
    {
        ReadOnlySpan<char> leaf = WindowsPath.FileName(path);
        int dot = leaf.IndexOf('.');
        while (dot >= 0)
        {
            leaf = leaf[(dot + 1)..];
            dot = leaf.IndexOf('.');
            if (dot > 0 && track.IncludesExtension(leaf[..dot]))
            {
                return true;
            }
        }

        return false;
    }
}
