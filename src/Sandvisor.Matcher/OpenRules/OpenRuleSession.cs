using System.Collections;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using static Sandvisor.Matcher.OpenRules.OpenRuleSet;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>
/// Single-reader stateful streaming rule session for one compiled <see cref="OpenRuleSet"/>.
/// Supports category-local gap isolation, host-verified <c>HOST_AUDIT</c> (<c>pid == 0</c>)
/// exemption from guest gaps, and incremental dirty <see cref="StartMarker"/> tracking.
/// </summary>
public sealed class OpenRuleSession
{
    internal enum RuleEvaluationFilter
    {
        All = 0,
        SuspiciousOrHigher = 1,
        InfoOnly = 2,
    }

    /// <summary>
    /// Compact checkpoint marker for one observed process generation (identity, 24-bit field mask,
    /// and Kleene pending predicate bitmap; never retains guest strings).
    /// </summary>
    public sealed record StartMarker(int Pid, ulong Key, long Ticks, int Fields, byte[]? Pending);

    private readonly record struct WindowKey(int Index, int Pid, ulong Key, bool IsHostAudit);

    private readonly record struct DistinctEntry(Guid Digest, long Ticks);

    private readonly record struct ReadKey(int Pid, ulong Key, Guid Digest);

    private readonly record struct Observation(long Ticks, long Sequence);

    // Remember only field presence and unresolved predicates, never guest strings.
    // Separate bits for a rule and its lead allow both to refer to process.start.
    private sealed class StartState(long ticks, long gapNumber, int fields)
    {
        internal long Ticks { get; } = ticks;

        internal long GapNumber { get; } = gapNumber;

        internal int Fields { get; set; } = fields;

        internal bool Restored { get; init; }

        internal BitArray? Pending { get; set; }

        internal long CreatedInSplitBatchId { get; set; }

        internal long EnrichedInSplitBatchId { get; set; }

        internal long InfoObservedInSplitBatchId { get; set; }

        internal bool LastSplitLineageOnly { get; set; }
    }

    private sealed class Window(WindowKey key)
    {
        internal WindowKey Key { get; } = key;

        internal long LastTicks { get; set; }

        internal long LeadTicks { get; set; }

        internal Queue<Observation>? ReadLeads { get; set; }

        internal Queue<long>? Times { get; set; }

        internal List<DistinctEntry>? Values { get; set; }
    }

    private const int MaxStarts = 4_096;
    private const int MaxWindows = 2_048;
    private const int MaxObservedPaths = 4_096;
    private const int MaxReadLeads = 256;
    private const int MaxFieldsPerEvent = 32;

    // Bit positions are checkpoint data. Append new fields at the end.
    private static readonly string[] s_startFields =
    [
        "process", "imagePath", "commandLine", "creationMethod", "originalFileName", "signer", "signatureStatus",
        "companyName", "productName", "imageSha256", "integrityLevel", "fileDescription", "managed", "imageFolder",
        "role", "fileKind", "internalName", "productVersion", "fileVersion",
        "signatureType", "signatureValid", "removableVolume", "systemAccount", "administrator",
    ];

    private readonly OpenRuleSet _rules;
    private readonly Dictionary<(int Pid, ulong Key), StartState> _starts = [];
    private readonly HashSet<(int Pid, ulong Key)> _dirtyStarts = [];
    private readonly Dictionary<WindowKey, LinkedListNode<Window>> _windows = [];
    private readonly LinkedList<Window> _recent = [];
    private readonly Dictionary<ReadKey, Observation> _reads = [];
    private readonly Queue<ReadKey> _readOrder = new();
    private readonly Dictionary<Guid, Observation> _replacements = [];
    private readonly Queue<Guid> _replacementOrder = new();
    private readonly OpenSequenceState? _sequences;
    private readonly OpenGraphState? _graphs;
    private readonly OpenFileRateSession? _rates;
    private readonly OpenActivityState? _activities;

    private long _gapNumber;
    private const long MaxBoundedClockSkewTicks = 2L * TimeSpan.TicksPerSecond;
    private long _lastSequence;
    private Observation _evictedReplacement = new(long.MinValue, 0);
    private long _lastInfoSequence;
    private long _lastSignalSequence;
    private long _lastInfoSignalSequence;
    private long _lastCpuSequence;
    private long _lastInfoCpuSequence;
    private long _lastHostSequence;
    private bool _hasCategoryGap;
    private bool _hasRuntimeGap;
    private bool _missingFields;
    private EventCategoryMask _gappedCategories;

    internal OpenRuleSession(OpenRuleSet rules)
    {
        _rules = rules;
        _sequences = rules.UsesSequences || rules.UsesActivityGraphs ? new OpenSequenceState() : null;
        _activities = rules.UsesActivityGraphs ? new OpenActivityState(_sequences!) : null;
        _graphs = rules.UsesProcessGraphs ? new OpenGraphState() : null;
        _rates = rules.FileRates?.Start();
    }

    public int StartRevision { get; private set; }

    public bool TracksProcessStarts => _rules.GetPlan("process.start") is not null;

    public bool HasDirtyStartMarkers => _dirtyStarts.Count > 0;

    public int LastSearchSteps { get; private set; }

    public EventCategoryMask GappedCategories => _gappedCategories;

    public bool HasRuntimeGap => _hasRuntimeGap || _sequences?.HasGap == true || _graphs?.HasGap == true
        || _rates?.Partial == true || _activities?.HasGap == true;

    public bool Partial => HasGap || _missingFields || _sequences?.Partial == true
        || _graphs?.Partial == true || _activities?.Partial == true;

    public bool HasGap
    {
        get => _hasCategoryGap || HasRuntimeGap;
        private set => _hasRuntimeGap = value;
    }

    internal OpenRuleSet RuleSet => _rules;

    private static int MaxStartMask => s_startFields.Length <= 31
        ? (int)((1U << s_startFields.Length) - 1U)
        : throw new InvalidOperationException("The process checkpoint needs a wider field mask.");

    public StartMarker[] CaptureStarts()
    {
        var result = new StartMarker[_starts.Count];
        int index = 0;
        foreach (((int pid, ulong key), StartState state) in _starts)
        {
            result[index++] = CreateMarker(pid, key, state);
        }

        return result;
    }

    /// <summary>
    /// Returns only the <see cref="StartMarker"/> entries created or mutated since the last
    /// <see cref="ClearDirtyStartMarkers"/> call so SQLite persists incremental row deltas.
    /// </summary>
    public IReadOnlyList<StartMarker> GetDirtyStartMarkers()
    {
        if (_dirtyStarts.Count == 0)
        {
            return [];
        }

        var result = new List<StartMarker>(_dirtyStarts.Count);
        foreach ((int pid, ulong key) identity in _dirtyStarts)
        {
            if (_starts.TryGetValue(identity, out StartState? state))
            {
                result.Add(CreateMarker(identity.pid, identity.key, state));
            }
        }

        return result;
    }

    public void ClearDirtyStartMarkers() => _dirtyStarts.Clear();

    public void RestoreStarts(StartMarker[] markers) => RestoreStartMarkers(markers);

    public void RestoreStartMarkers(IReadOnlyList<StartMarker> markers)
    {
        ArgumentNullException.ThrowIfNull(markers);
        if (_starts.Count > 0 || _lastSequence != 0 || _lastSignalSequence != 0
            || _lastCpuSequence != 0 || _lastHostSequence != 0 || markers.Count > MaxStarts)
        {
            throw new InvalidDataException("Cannot restore start markers into an active or oversized session.");
        }

        int expectedPendingBytes = (2 * _rules.TotalCount + 7) / 8;
        var identities = new HashSet<(int, ulong)>();
        foreach (StartMarker marker in markers)
        {
            if (marker is not { Pid: > 0, Key: > 0 and <= long.MaxValue, Ticks: > 0, Fields: >= 0 }
                || marker.Fields > MaxStartMask
                || !identities.Add((marker.Pid, marker.Key))
                || marker.Ticks > DateTimeOffset.MaxValue.Ticks
                || (marker.Pending is { Length: > 0 } bytes && bytes.Length != expectedPendingBytes))
            {
                throw new InvalidDataException("Invalid start marker checkpoint.");
            }
        }

        // Advance epoch cleanly so pre-restore pending bits stay scoped without falsely flagging a telemetry gap.
        _gapNumber++;
        foreach (StartMarker marker in markers)
        {
            _starts.Add((marker.Pid, marker.Key), new StartState(marker.Ticks, _gapNumber, marker.Fields)
            {
                Restored = true,
                Pending = marker.Pending is { Length: > 0 } bits ? new BitArray(bits) : null,
            });
        }

        // Restored rows already exist in persistence; do not immediately mark them dirty.
        _dirtyStarts.Clear();
    }

    /// <summary>
    /// Marks a guest-wide telemetry gap while keeping <c>HOST_AUDIT</c> (<c>pid == 0</c>)
    /// windows and host-verified state exempt, and attenuating sliding file-rate buckets
    /// without permanently disabling post-gap detection.
    /// </summary>
    public void Gap() => GapCategory(EventCategoryMask.AllGuest);

    /// <summary>
    /// Invalidates ONLY the rule state machines whose event categories intersect <paramref name="categories"/>.
    /// For example, <see cref="EventCategoryMask.FileRead"/> shedding leaves process graphs,
    /// file-rate counters, hooks, network, registry, and <c>HOST_AUDIT</c> state completely untouched.
    /// </summary>
    public void GapCategory(EventCategoryMask categories)
    {
        // HOST_AUDIT / HostVerified / DiskDiff are always exempt from guest telemetry gaps.
        EventCategoryMask guestCategories = categories & EventCategoryMask.AllGuest;
        if (guestCategories == EventCategoryMask.None)
        {
            return;
        }

        EventCategoryMask relevant = guestCategories & _rules.UsedCategories;
        if (relevant == EventCategoryMask.None)
        {
            return;
        }

        _gappedCategories |= relevant;
        _hasCategoryGap = true;

        if ((guestCategories & EventCategoryMask.Process) != EventCategoryMask.None)
        {
            long priorGap = _gapNumber;
            _gapNumber++;
            foreach (((int pid, ulong key) identity, StartState state) in _starts)
            {
                if (state.Pending is not null && state.GapNumber == priorGap)
                {
                    state.Pending = null;
                    _dirtyStarts.Add(identity);
                }
            }

            _graphs?.Gap();
        }

        if ((guestCategories & (EventCategoryMask.FileRead | EventCategoryMask.FileMutation)) != EventCategoryMask.None)
        {
            // Neither kind of loss can turn a known replacement into a pre-existing file.
            _reads.Clear();
            _readOrder.Clear();
        }

        if ((guestCategories & EventCategoryMask.FileMutation) != EventCategoryMask.None)
        {
            _rates?.Gap();
        }

        if (guestCategories == EventCategoryMask.AllGuest)
        {
            _sequences?.Gap();
            _activities?.Gap();
        }
        else
        {
            for (int i = 0; i < _rules.TotalCount; i++)
            {
                if ((_rules.CategoriesOfRule(i) & guestCategories) != EventCategoryMask.None)
                {
                    _sequences?.Forget(i);
                    _activities?.Forget(i);
                }
            }
        }

        LinkedListNode<Window>? node = _recent.First;
        while (node is not null)
        {
            LinkedListNode<Window>? next = node.Next;
            WindowKey key = node.Value.Key;
            if (!key.IsHostAudit && (_rules.CategoriesOfRule(key.Index) & guestCategories) != EventCategoryMask.None)
            {
                _windows.Remove(key);
                _recent.Remove(node);
            }

            node = next;
        }
    }

    /// <summary>Hook loss invalidates only correlations that consume hook evidence.</summary>
    public void GapApi() => GapCategory(EventCategoryMask.ApiCall | EventCategoryMask.ApiSignal);

    /// <summary>
    /// Clears transient per-batch gap latches after the batch evaluator captures them so a
    /// single-slice drop does not permanently poison every subsequent clean slice.
    /// </summary>
    public void ClearBatchGapFlags()
    {
        _hasCategoryGap = false;
        _hasRuntimeGap = false;
        _gappedCategories = EventCategoryMask.None;
        _sequences?.ClearBatchGap();
        _graphs?.ClearBatchGap();
        _activities?.ClearBatchGap();
        _rates?.ClearBatchPartial();
    }

    /// <summary>Signal IDs advance independently of operations. A signal can only satisfy a single event.</summary>
    public IReadOnlyList<OpenHit> ObserveSignal(OpenEvent item) =>
        ObserveCore(item, RuleEvaluationFilter.All, splitBatchId: 0) ?? (IReadOnlyList<OpenHit>)[];

    public IReadOnlyList<OpenHit> Observe(OpenEvent item) =>
        ObserveCore(item, RuleEvaluationFilter.All, splitBatchId: 0) ?? (IReadOnlyList<OpenHit>)[];

    internal IReadOnlyList<OpenHit> ObserveLane(OpenEvent item, RuleEvaluationFilter filter, long splitBatchId) =>
        ObserveCore(item, filter, splitBatchId) ?? (IReadOnlyList<OpenHit>)[];

    private List<OpenHit>? ObserveCore(OpenEvent item, RuleEvaluationFilter filter, long splitBatchId)
    {
        LastSearchSteps = 0;
        if (item is null)
        {
            Gap();
            return null;
        }

        if (item.Event == ApiSignal)
        {
            if (_rules.GetPlan(ApiSignal) is null)
            {
                return null;
            }

            long sigCursor = filter == RuleEvaluationFilter.InfoOnly ? _lastInfoSignalSequence : _lastSignalSequence;
            if (!Valid(item, sigCursor))
            {
                GapCategory(EventCategoryMask.ApiSignal);
                return null;
            }

            if (item.Sequence > 0)
            {
                if (filter == RuleEvaluationFilter.InfoOnly)
                {
                    _lastInfoSignalSequence = item.Sequence;
                }
                else
                {
                    _lastSignalSequence = item.Sequence;
                    if (filter == RuleEvaluationFilter.All)
                    {
                        _lastInfoSignalSequence = item.Sequence;
                    }
                }
            }

            return Evaluate(item, filter, splitBatchId);
        }

        if (IsHostManagedStream(item))
        {
            if (!Valid(item, _lastHostSequence))
            {
                // Host-audit validation rejects malformed rows without firing a guest Gap().
                return null;
            }

            if (filter != RuleEvaluationFilter.InfoOnly && item.Sequence > 0)
            {
                _lastHostSequence = item.Sequence;
            }

            return Evaluate(item, filter, splitBatchId);
        }

        if (item.Event == ProcessCpu)
        {
            long cpuCursor = filter == RuleEvaluationFilter.InfoOnly ? _lastInfoCpuSequence : _lastCpuSequence;
            if (!Valid(item, cpuCursor))
            {
                GapCategory(EventCategoryMask.ProcessCpu);
                return null;
            }

            if (item.Sequence > 0)
            {
                if (filter == RuleEvaluationFilter.InfoOnly)
                {
                    _lastInfoCpuSequence = item.Sequence;
                }
                else
                {
                    _lastCpuSequence = item.Sequence;
                    if (filter == RuleEvaluationFilter.All)
                    {
                        _lastInfoCpuSequence = item.Sequence;
                    }
                }
            }

            return Evaluate(item, filter, splitBatchId);
        }

        long cursor = filter == RuleEvaluationFilter.InfoOnly ? _lastInfoSequence : _lastSequence;
        if (!Valid(item, cursor))
        {
            GapCategory(CategoryOf(item.Event));
            return null;
        }

        if (item.Sequence > 0)
        {
            if (filter == RuleEvaluationFilter.InfoOnly)
            {
                _lastInfoSequence = item.Sequence;
            }
            else
            {
                _lastSequence = item.Sequence;
                if (filter == RuleEvaluationFilter.All)
                {
                    _lastInfoSequence = item.Sequence;
                }
            }
        }

        return Evaluate(item, filter, splitBatchId);
    }

    private List<OpenHit>? Evaluate(OpenEvent item, RuleEvaluationFilter filter, long splitBatchId)
    {
        if (_rules.GetPlan(item.Event) is not { } plan)
        {
            return null;
        }

        List<Rule> currentRules = filter switch
        {
            RuleEvaluationFilter.SuspiciousOrHigher => plan.SuspiciousCurrent,
            RuleEvaluationFilter.InfoOnly => plan.InfoCurrent,
            _ => plan.Current,
        };
        List<Rule> leadRules = filter switch
        {
            RuleEvaluationFilter.SuspiciousOrHigher => plan.SuspiciousLeads,
            RuleEvaluationFilter.InfoOnly => plan.InfoLeads,
            _ => plan.Leads,
        };

        bool runProcessTracking = filter != RuleEvaluationFilter.InfoOnly || splitBatchId == 0;
        bool lateParent = runProcessTracking && _sequences?.Track(item) == true;
        StartState? start = null;
        bool enrichment = false;
        bool lineageOnly = false;

        if (item.Event == "process.start")
        {
            (int ProcessId, ulong ProcessStartKey) identity = (item.ProcessId, item.ProcessStartKey);
            int fields = StartFields(item.Fields);
            if (_starts.TryGetValue(identity, out start))
            {
                if (filter == RuleEvaluationFilter.InfoOnly && splitBatchId != 0
                    && (start.CreatedInSplitBatchId == splitBatchId || start.EnrichedInSplitBatchId == splitBatchId))
                {
                    bool firstInfoInBatch = start.CreatedInSplitBatchId == splitBatchId
                        && start.InfoObservedInSplitBatchId != splitBatchId;
                    start.InfoObservedInSplitBatchId = splitBatchId;
                    enrichment = !firstInfoInBatch;
                    lineageOnly = start.LastSplitLineageOnly;
                }
                else
                {
                    lineageOnly = start.GapNumber != _gapNumber || start.Restored;
                    bool newFields = (fields & ~start.Fields) != 0;
                    bool refresh = runProcessTracking && _graphs?.LifetimeChanged(item) == true;
                    if (!refresh && !lateParent && (!newFields || start.GapNumber != _gapNumber
                        || (start.Pending is null && _sequences is null && _graphs is null)))
                    {
                        return null;
                    }

                    if (start.Ticks != item.TimestampUtc.UtcTicks || (!lineageOnly && (fields & start.Fields) != start.Fields))
                    {
                        GapCategory(EventCategoryMask.Process);
                        return null;
                    }

                    // Routine process.start enrichment (CommandLine / late ParentStartKey / exit time)
                    // is normal ETW metadata completion, never a telemetry coverage gap.
                    if (newFields && start.GapNumber == _gapNumber)
                    {
                        StartRevision++;
                        start.Fields = fields;
                        _dirtyStarts.Add(identity);
                    }

                    enrichment = true;
                    if (splitBatchId != 0 && filter == RuleEvaluationFilter.SuspiciousOrHigher)
                    {
                        start.EnrichedInSplitBatchId = splitBatchId;
                        start.LastSplitLineageOnly = lineageOnly;
                    }
                }
            }
            else
            {
                if (_starts.Count >= MaxStarts)
                {
                    HasGap = true;
                    return null;
                }

                start = new StartState(item.TimestampUtc.UtcTicks, _gapNumber, fields);
                if (splitBatchId != 0 && filter == RuleEvaluationFilter.SuspiciousOrHigher)
                {
                    start.CreatedInSplitBatchId = splitBatchId;
                    start.LastSplitLineageOnly = false;
                }

                StartRevision++;
                _starts.Add(identity, start);
                _dirtyStarts.Add(identity);
            }
        }

        if (runProcessTracking && _rules.UsesPathEvidence && item.Event is "file.read" or "file.create" or "file.delete")
        {
            ObservePath(item, "path", created: item.Event != "file.read");
        }

        bool observeRename = runProcessTracking && _rules.UsesPathEvidence && item.Event == "file.rename";
        if (!observeRename && currentRules.Count == 0 && leadRules.Count == 0
            && !(start is not null && runProcessTracking && _graphs is not null))
        {
            return null;
        }

        if (start is not null && runProcessTracking)
        {
            _graphs?.BeginStart(item);
        }

        if (runProcessTracking)
        {
            _activities?.Begin(item);
        }

        List<OpenHit>? hits = null;
        IReadOnlyList<Matching.RateTrigger>? rateHits = plan.UsesRates && currentRules.Any(static r => r.FileRate is not null)
            ? _rates?.Observe(item)
            : null;

        EventTrustLevel effectiveTrust = _rules.Layer == AstaRuleLayer.Custom
            ? EventTrustLevel.GuestReported
            : item.TrustLevel;

        foreach (Rule rule in currentRules)
        {
            OpenActivityState.Proof? proof = null;
            ulong[]? witnesses = null;
            bool match = rule switch
            {
                { ActivityGraph: { } activity } => !enrichment
                    && (proof = _activities!.Observe(rule.Index, activity, rule.WithinSeconds, item)) is not null,
                { FileRate: not null } => rateHits is { Count: > 0 } && (rateHits[0].Id == rule.Index
                    || (rateHits.Count > 1 && rateHits[1].Id == rule.Index)),
                { Graph: { } graph } => _graphs!.Observe(rule.Index, graph, rule.WithinSeconds, item, out witnesses, lineageOnly),
                { Sequence: { } steps } => !enrichment && _sequences!.Observe(rule.Index, steps, rule.WithinSeconds, item),
                _ => Accept(rule, item, start, enrichment, lead: false)
                    && (rule.WithinSeconds == 0 || Correlate(rule, item, lead: false)),
            };
            if (!match)
            {
                continue;
            }

            Matching.ProcessLifetime terminal = witnesses is null ? default : _graphs!.Terminal(witnesses);
            (hits ??= []).Add(new OpenHit(
                rule.Id,
                rule.Title,
                rule.Severity,
                item.Event,
                item.Sequence,
                witnesses is null ? item.TimestampUtc.ToUniversalTime() : new DateTimeOffset(terminal.Started, TimeSpan.Zero),
                witnesses is null ? item.ProcessId : terminal.Pid)
            {
                Layer = _rules.Layer,
                PackId = _rules.PackId,
                TrustLevel = effectiveTrust,
                GraphProcessStartKeys = witnesses,
                ActivityProcessStartKeys = proof?.Actors,
                ActivitySequences = proof?.Sequences,
                ArtifactBinding = rule.ActivityGraph?.Identity,
                IsSingleEvent = rule.Where is not null && rule.WithinSeconds == 0,
                Group = rule.Group,
                GroupTitle = rule.GroupTitle,
                Description = rule.Description,
            });
        }

        // Evaluate the original file before invalidating the source and destination identities.
        if (observeRename)
        {
            ObservePath(item, "oldPath", created: true);
            ObservePath(item, "path", created: true);
        }

        if (start is not null && _graphs is not null)
        {
            LastSearchSteps = _graphs.SearchSteps;
        }

        LastSearchSteps += _activities?.SearchSteps ?? 0;

        // A record must never serve as its own "after" prerequisite.
        foreach (Rule rule in leadRules)
        {
            if (Accept(rule, item, start, enrichment, lead: true))
            {
                Correlate(rule, item, lead: true);
            }
        }

        return hits;
    }

    private StartMarker CreateMarker(int pid, ulong key, StartState state)
    {
        byte[]? pending = null;
        if (state.GapNumber == _gapNumber && state.Pending is { } bits)
        {
            pending = new byte[(bits.Length + 7) / 8];
            bits.CopyTo(pending, 0);
        }

        return new StartMarker(pid, key, state.Ticks, state.Fields, pending);
    }

    private static bool IsHostManagedStream(OpenEvent item) =>
        item.Event is HostSignal or DiskFile or DiskRegistry
        || (item.TrustLevel == EventTrustLevel.HostVerified && item.Event == "network.observe");

    private static int StartFields(IReadOnlyDictionary<string, string> fields)
    {
        _ = MaxStartMask;
        int mask = 0;
        foreach ((string field, string value) in fields)
        {
            if (!string.IsNullOrEmpty(value))
            {
                int index = Array.IndexOf(s_startFields, field);
                if (index >= 0)
                {
                    mask |= 1 << index;
                }
            }
        }

        return mask;
    }

    private bool Accept(Rule rule, OpenEvent item, StartState? start, bool enrichment, bool lead)
    {
        int bit = lead ? rule.Index + _rules.TotalCount : rule.Index;
        if (enrichment && (start!.GapNumber != _gapNumber || start.Pending?[bit] != true))
        {
            return false;
        }

        bool? matches = (lead ? rule.After!.Where : rule.Where!).Match(item);
        bool? excluded = matches != false && !lead && rule.Except is { } except
            ? except.Match(item)
            : false;
        bool unresolved = matches != false && excluded != true && (matches is null || excluded is null);
        // A missing field on an immutable event cannot be enriched later.
        // Keep unrelated evidence and temporal windows intact.
        if (unresolved && (start is null || _rules.Version >= 2))
        {
            _missingFields = true;
        }

        if (start is not null && (unresolved || enrichment))
        {
            BitArray pending = start.Pending ??= new BitArray(2 * _rules.TotalCount);
            if (pending[bit] != unresolved)
            {
                pending[bit] = unresolved;
                _dirtyStarts.Add((item.ProcessId, item.ProcessStartKey));
            }
        }

        if (matches != true || excluded != false)
        {
            return false;
        }

        if (enrichment && rule.WithinSeconds > 0)
        {
            // Late process metadata enrichment cannot retroactively seed or count a temporal rule,
            // and must not trigger a false coverage gap.
            return false;
        }

        return true;
    }

    private static bool Valid(OpenEvent item, long lastSequence)
    {
        bool allowsZeroSequence = item.Event is "process.start" or HostSignal or DiskFile or DiskRegistry or ProcessCpu
            || (item.TrustLevel == EventTrustLevel.HostVerified && item.Event == "network.observe");

        if (!KnownEventV2(item.Event) || item.ProcessId < 0 || item.TimestampUtc == default
            || item.ProcessStartKey > long.MaxValue || item.ParentProcessId < 0 || item.ParentProcessStartKey > long.MaxValue
            || (item.ParentProcessId == 0 && item.ParentProcessStartKey != 0)
            || (item.Event != "process.start" && (item.ParentProcessId != 0 || item.ParentProcessStartKey != 0 || item.ProcessExitTicks is not null))
            || (item.ProcessExitTicks is { } exit && (exit < item.TimestampUtc.UtcTicks || exit > DateTimeOffset.MaxValue.Ticks))
            || ((item.ArtifactId == 0) != (item.ArtifactVersion == 0)) || (item.ArtifactId != 0 && !SupportsArtifact(item.Event))
            || item.Sequence < 0 || (item.Sequence > 0 && item.Sequence <= lastSequence)
            || (item.Sequence == 0 && !allowsZeroSequence)
            || (item.Event is "process.start" or ApiCall or ApiSignal && (item.ProcessId == 0 || item.ProcessStartKey == 0))
            || item.Fields is null || item.Fields.Count > MaxFieldsPerEvent)
        {
            return false;
        }

        bool api = item.Event is ApiCall or ApiSignal;
        if (api && !item.Fields.ContainsKey("api"))
        {
            return false;
        }

        if (item.Event == HostSignal && !item.Fields.ContainsKey("signal"))
        {
            return false;
        }

        foreach ((string field, string value) in item.Fields)
        {
            if (!AllowsInput(item.Event, field) || value is null
                || (api ? !ValidApiField(item.Event, field, value) : value.Length > 32_768 || value.Contains('\0')))
            {
                return false;
            }
        }

        return true;
    }

    private static bool ValidApiField(string name, string field, string value) => field switch
    {
        "outcome" or "trust" when name == ApiSignal => value == "unknown",
        "outcome" => value is "success" or "failure" or "unknown",
        "trust" => value is "system" or "app" or "other" or "unknown",
        "path" or "endpoint" => value.Length is > 0 and <= 512 && !value.Contains('\0'),
        "port" => value.Length is > 0 and <= 5 && value.All(char.IsAsciiDigit),
        _ => value.Length is > 0 and <= 96 && value[0] is not ('.' or '-')
            && value.All(static c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-'),
    };

    private static Guid Digest(string value)
    {
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(MemoryMarshal.AsBytes(value.AsSpan()), digest);
        return new Guid(digest[..16]);
    }

    // Bounded path history stores no guest strings. A read of a newly created file must
    // not turn installation or extraction into evidence of an in-place overwrite.
    private void ObservePath(OpenEvent item, string field, bool created)
    {
        if (GuestDrivePath.Normalize(item.Fields.GetValueOrDefault(field)) is not { } path)
        {
            return;
        }

        Guid key = Digest(path.ToUpperInvariant());
        long ticks = item.TimestampUtc.UtcTicks;
        if (created)
        {
            if (!_replacements.TryGetValue(key, out Observation prior))
            {
                if (_replacementOrder.Count == MaxObservedPaths)
                {
                    _replacements.Remove(_replacementOrder.Dequeue(), out Observation lost);
                    // Until the lost marker expires, absence from this cache proves nothing.
                    _evictedReplacement = new Observation(
                        Math.Max(_evictedReplacement.Ticks, lost.Ticks),
                        Math.Max(_evictedReplacement.Sequence, lost.Sequence));
                    HasGap = true;
                }

                _replacementOrder.Enqueue(key);
            }

            _replacements[key] = new Observation(Math.Max(ticks, prior.Ticks), item.Sequence);
            return;
        }

        var reader = new ReadKey(item.ProcessId, item.ProcessStartKey, key);
        if (!_reads.ContainsKey(reader))
        {
            if (_readOrder.Count == MaxObservedPaths)
            {
                _reads.Remove(_readOrder.Dequeue());
                HasGap = true;
            }

            _readOrder.Enqueue(reader);
        }

        _reads[reader] = new Observation(ticks, item.Sequence);
    }

    private bool HasPathEvidence(Rule rule, OpenEvent item, Guid key, Window window, long earliest, out long leadTicks)
    {
        leadTicks = window.LeadTicks;
        if (leadTicks < earliest || _evictedReplacement.Ticks >= earliest
            || (_replacements.TryGetValue(key, out Observation replaced) && replaced.Ticks >= earliest))
        {
            return false;
        }

        if (rule.PathEvidence == "readBeforeWrite")
        {
            if (!_reads.TryGetValue(new ReadKey(item.ProcessId, item.ProcessStartKey, key), out Observation read)
                || read.Sequence <= Math.Max(replaced.Sequence, _evictedReplacement.Sequence)
                || read.Ticks < earliest || read.Ticks > item.TimestampUtc.UtcTicks)
            {
                return false;
            }

            // Bind to the latest qualifying API *before the read*, including sequence
            // order when timestamps coincide. Later calls leave that chain intact.
            leadTicks = long.MinValue;
            foreach (Observation lead in window.ReadLeads!)
            {
                if (lead.Ticks > read.Ticks || lead.Sequence >= read.Sequence)
                {
                    break;
                }

                leadTicks = lead.Ticks;
            }

            return leadTicks >= earliest;
        }

        string? extension = OpenExpression.ReadField(item, "extension");
        return GuestDrivePath.Normalize(item.Fields.GetValueOrDefault("path")) is not null
            && !string.IsNullOrEmpty(extension)
            && !extension.Equals(OpenExpression.ReadField(item, "oldExtension"), StringComparison.OrdinalIgnoreCase);
    }

    private static bool CountDistinct(Window state, Rule rule, long observed, long earliest, Guid key)
    {
        List<DistinctEntry> entries = state.Values ??= [];
        int stale = 0;
        while (stale < entries.Count && entries[stale].Ticks < earliest)
        {
            stale++;
        }

        entries.RemoveRange(0, stale);
        bool alreadyMet = entries.Count == rule.Count;
        int remove = alreadyMet ? 0 : -1;
        for (int i = 0; i < entries.Count; i++)
        {
            if (entries[i].Digest == key)
            {
                if (rule.PathEvidence is not null)
                {
                    // A second write cannot refresh an already counted prerequisite.
                    return false;
                }

                remove = i;
                break;
            }
        }

        if (remove >= 0)
        {
            if (alreadyMet && rule.PathEvidence is not null && observed < entries[0].Ticks)
            {
                return false;
            }

            entries.RemoveAt(remove);
        }

        // Reads may complete in a different order from their API prerequisites.
        int insert = entries.Count;
        while (insert > 0 && entries[insert - 1].Ticks > observed)
        {
            insert--;
        }

        entries.Insert(insert, new DistinctEntry(key, observed));
        return !alreadyMet && entries.Count == rule.Count;
    }

    private bool Correlate(Rule rule, OpenEvent item, bool lead)
    {
        bool hostAudit = item.IsHostAudit;
        if (!hostAudit && (item.ProcessId == 0 || item.ProcessStartKey == 0))
        {
            HasGap = true;
            return false;
        }

        string? value = null;
        if (!lead && rule.DistinctBy is { } field)
        {
            value = OpenExpression.ReadField(item, field);
            if (rule.PathEvidence is not null)
            {
                value = GuestDrivePath.Normalize(value);
            }

            if (string.IsNullOrEmpty(value))
            {
                _missingFields = true;
                return false;
            }

            if (item.Event != ObservedObject || field != "name")
            {
                value = value.ToUpperInvariant();
            }
        }

        var key = new WindowKey(
            rule.Index,
            hostAudit ? 0 : item.ProcessId,
            hostAudit ? 0UL : item.ProcessStartKey,
            hostAudit);
        long now = item.TimestampUtc.UtcTicks;
        long earliest = now - rule.WithinSeconds * TimeSpan.TicksPerSecond;
        if (_windows.TryGetValue(key, out LinkedListNode<Window>? node))
        {
            _recent.Remove(node);
            if (now < node.Value.LastTicks)
            {
                long skew = node.Value.LastTicks - now;
                if (skew <= MaxBoundedClockSkewTicks)
                {
                    // Bounded cross-stream skew (ETW Bulk 1s flush vs immediate Hook/Critical):
                    // preserve the active temporal window and clamp to the high-water timestamp.
                    now = node.Value.LastTicks;
                }
                else
                {
                    // Genuine rollback > 2s invalidates this window and marks a gap.
                    if (!hostAudit)
                    {
                        HasGap = true;
                    }

                    _windows.Remove(key);
                    node = null;
                }
            }
            else if (node.Value.LastTicks < earliest)
            {
                _windows.Remove(key);
                node = null;
            }
        }

        if (node is not null)
        {
            _recent.AddLast(node);
            if (!lead && rule.After is not null)
            {
                if (rule.PathEvidence is null)
                {
                    return true;
                }

                Guid digest = Digest(value!);
                if (!HasPathEvidence(rule, item, digest, node.Value, earliest, out long leadTicks))
                {
                    return false;
                }

                // Expire each path with its prerequisite. Repeated API calls may
                // start new chains, but must never extend an earlier observation.
                node.Value.LastTicks = now;
                return CountDistinct(node.Value, rule, leadTicks, earliest, digest);
            }
        }
        else
        {
            if (!lead && rule.After is not null)
            {
                return false;
            }

            if (_windows.Count >= MaxWindows)
            {
                // Prefer evicting non-HostAudit windows so guest floods cannot evict host-verified audit windows.
                LinkedListNode<Window>? victim = _recent.First;
                while (victim is not null && victim.Value.Key.IsHostAudit)
                {
                    victim = victim.Next;
                }

                victim ??= _recent.First!;
                _windows.Remove(victim.Value.Key);
                _recent.Remove(victim);
                HasGap = true;
            }

            node = _recent.AddLast(new Window(key));
            _windows.Add(key, node);
        }

        node.Value.LastTicks = now;
        if (lead)
        {
            if (rule.PathEvidence == "readBeforeWrite" && node.Value.LeadTicks != now)
            {
                Queue<Observation> leads = node.Value.ReadLeads ??= new();
                while (leads.TryPeek(out Observation firstLead) && firstLead.Ticks < earliest)
                {
                    leads.Dequeue();
                }

                if (leads.Count == MaxReadLeads)
                {
                    leads.Dequeue();
                    HasGap = true;
                }

                leads.Enqueue(new Observation(now, item.Sequence));
            }

            node.Value.LeadTicks = now;
            return false;
        }

        if (value is not null)
        {
            return CountDistinct(node.Value, rule, now, earliest, Digest(value));
        }

        // Keep only the most recent threshold events. Fire on crossing, not every extra record.
        Queue<long> times = node.Value.Times ??= new Queue<long>(rule.Count);
        while (times.TryPeek(out long first) && first < earliest)
        {
            times.Dequeue();
        }

        bool alreadyMet = times.Count == rule.Count;
        if (alreadyMet)
        {
            times.Dequeue();
        }

        times.Enqueue(now);
        return !alreadyMet && times.Count == rule.Count;
    }
}
