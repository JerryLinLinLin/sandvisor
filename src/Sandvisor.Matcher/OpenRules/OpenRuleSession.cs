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

    // Remember only field presence and unresolved predicates, never guest strings.
    // Separate bits for a rule and its lead allow both to refer to process.start.
    private sealed class StartState(long ticks, long gapNumber, int fields)
    {
        internal long Ticks { get; } = ticks;

        internal long GapNumber { get; } = gapNumber;

        internal int Fields { get; set; } = fields;

        internal long? ExitTicks { get; set; }

        internal bool Restored { get; init; }

        /// <summary>Higher for a process that was in a later snapshot, or 0 for a restored one that was in none.</summary>
        internal long LastSeen { get; set; }

        internal BitArray? Pending { get; set; }

        /// <summary>The rules that this start has matched, so that a second look at it reports none of them again.</summary>
        internal HashSet<int>? Matched { get; set; }

        internal long CreatedInSplitBatchId { get; set; }

        internal long EnrichedInSplitBatchId { get; set; }

        internal long InfoObservedInSplitBatchId { get; set; }

        internal bool LastSplitLineageOnly { get; set; }
    }

    private sealed class Window(WindowKey key, long lengthTicks)
    {
        internal WindowKey Key { get; } = key;

        internal long LengthTicks { get; } = lengthTicks;

        internal long LastTicks { get; set; }

        internal long LeadTicks { get; set; }

        internal Queue<long>? Times { get; set; }

        internal List<DistinctEntry>? Values { get; set; }
    }

    private const int MaxStarts = 4_096;

    // Looking at one entry of a process table takes far less time than comparing a condition.
    private const int EvictionCost = MaxStarts / 32;
    private const int MaxWindows = 2_048;
    private const int MaxFieldsPerEvent = 32;

    // Bit positions are checkpoint data. Append new fields at the end.
    private static readonly string[] s_startFields =
    [
        "process", "imagePath", "commandLine", "creationMethod", "originalFileName", "signer", "signatureStatus",
        "companyName", "productName", "imageSha256", "integrityLevel", "fileDescription", "managed", "imageFolder",
        "role", "fileKind", "internalName", "productVersion", "fileVersion",
        "signatureType", "signatureValid", "removableVolume", "systemAccount", "administrator",
        "signatureLevel", "parentProcess", "parentImagePath",
    ];

    private readonly OpenRuleSet _rules;
    private readonly Dictionary<(int Pid, ulong Key), StartState> _starts = [];
    private long _startsSeen;
    private readonly HashSet<(int Pid, ulong Key)> _dirtyStarts = [];
    private readonly Dictionary<WindowKey, LinkedListNode<Window>> _windows = [];
    private readonly LinkedList<Window> _recent = [];
    private readonly OpenSequenceState? _sequences;
    private readonly OpenGraphState? _graphs;
    private readonly OpenFileRateSession? _rates;
    private readonly OpenActivityState? _activities;

    private long _gapNumber;
    private const long MaxBoundedClockSkewTicks = 2L * TimeSpan.TicksPerSecond;
    private long _windowCleanupTicks;
    private int _windowsAddedSinceCleanup;
    private long _lastSequence;
    private long _lastInfoSequence;
    private long _lastSignalSequence;
    private long _lastInfoSignalSequence;
    private long _lastCpuSequence;
    private long _lastInfoCpuSequence;
    private long _lastHostSequence;
    private OpenGapCauses _categoryGapCauses;
    private OpenGapCauses _runtimeGapCauses;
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

    /// <summary>What the evaluation of the last record cost, in the unit of <see cref="OpenRuleSet.EvaluationCost(string)"/>.</summary>
    public int LastChecks { get; private set; }

    public EventCategoryMask GappedCategories => _gappedCategories;

    public bool HasRuntimeGap => RuntimeGapCauses != OpenGapCauses.None;

    /// <summary>Why this batch lost correlation state, for diagnostics.</summary>
    public OpenGapCauses GapCauses => _categoryGapCauses | RuntimeGapCauses;

    public bool Partial => HasGap || _missingFields || _sequences?.Partial == true
        || _graphs?.Partial == true || _activities?.Partial == true;

    public bool HasGap => GapCauses != OpenGapCauses.None;

    internal OpenRuleSet RuleSet => _rules;

    private OpenGapCauses RuntimeGapCauses => _runtimeGapCauses
        | (_sequences?.GapCauses ?? OpenGapCauses.None)
        | (_graphs?.GapCauses ?? OpenGapCauses.None)
        | (_rates?.GapCauses ?? OpenGapCauses.None)
        | (_activities?.GapCauses ?? OpenGapCauses.None);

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
    public void GapCategory(EventCategoryMask categories) => GapCategory(categories, OpenGapCauses.LostTelemetry);

    internal void GapCategory(EventCategoryMask categories, OpenGapCauses causes)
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
        _categoryGapCauses |= causes;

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

            _graphs?.Gap(causes);
        }

        if ((guestCategories & EventCategoryMask.FileMutation) != EventCategoryMask.None)
        {
            _rates?.Gap(causes);
        }

        if (guestCategories == EventCategoryMask.AllGuest)
        {
            _sequences?.Gap(causes);
            _activities?.Gap(causes);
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

    internal void ReportLateJoins() => _sequences?.ReportLateJoins();

    /// <summary>
    /// Clears transient per-batch gap latches after the batch evaluator captures them so a
    /// single-slice drop does not permanently poison every subsequent clean slice.
    /// </summary>
    public void ClearBatchGapFlags()
    {
        _categoryGapCauses = OpenGapCauses.None;
        _runtimeGapCauses = OpenGapCauses.None;
        _gappedCategories = EventCategoryMask.None;
        _sequences?.ClearBatchGap();
        _graphs?.ClearBatchGap();
        _activities?.ClearBatchGap();
        _rates?.ClearBatchPartial();
    }

    /// <summary>Signal IDs advance independently of operations. A signal can only satisfy a single event.</summary>
    public IReadOnlyList<OpenHit> ObserveSignal(OpenEvent item) =>
        ObserveLane(item, RuleEvaluationFilter.All, splitBatchId: 0);

    public IReadOnlyList<OpenHit> Observe(OpenEvent item) =>
        ObserveLane(item, RuleEvaluationFilter.All, splitBatchId: 0);

    internal IReadOnlyList<OpenHit> ObserveLane(OpenEvent item, RuleEvaluationFilter filter, long splitBatchId)
    {
        LastChecks = 1;
        _ = OpenExpression.TakeChecks();
        _ = OpenExpression.TakePatternTimeout();
        List<OpenHit>? hits = ObserveCore(item, filter, splitBatchId);
        LastChecks += OpenExpression.TakeChecks();
        if (OpenExpression.TakePatternTimeout())
        {
            _runtimeGapCauses |= OpenGapCauses.PatternTimeLimit;
        }

        return hits ?? (IReadOnlyList<OpenHit>)[];
    }

    private List<OpenHit>? ObserveCore(OpenEvent item, RuleEvaluationFilter filter, long splitBatchId)
    {
        if (item is null)
        {
            GapCategory(EventCategoryMask.AllGuest, OpenGapCauses.InvalidRecord);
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
                GapCategory(EventCategoryMask.ApiSignal, OpenGapCauses.InvalidRecord);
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
                GapCategory(EventCategoryMask.ProcessCpu, OpenGapCauses.InvalidRecord);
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
            GapCategory(CategoryOf(item.Event), OpenGapCauses.InvalidRecord);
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
        bool isSecondLook = false;

        if (item.Event == "process.start")
        {
            (int ProcessId, ulong ProcessStartKey) identity = (item.ProcessId, item.ProcessStartKey);
            int fields = StartFields(item.Fields);
            if (_starts.TryGetValue(identity, out start))
            {
                start.ExitTicks = item.ProcessExitTicks ?? start.ExitTicks;
                start.LastSeen = ++_startsSeen;
                isSecondLook = item.IsLookedAtAgain && !start.Restored;
                if (item.HasOtherCreator && runProcessTracking)
                {
                    start.Matched = null;
                }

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
                    if (!refresh && !lateParent && !isSecondLook && (!newFields || start.GapNumber != _gapNumber
                        || (start.Pending is null && _sequences is null && _graphs is null)))
                    {
                        return null;
                    }

                    if (start.Ticks != item.TimestampUtc.UtcTicks)
                    {
                        GapCategory(EventCategoryMask.Process, OpenGapCauses.ProcessIdentity);
                        return null;
                    }

                    // Routine process.start enrichment (CommandLine / late ParentStartKey / exit time)
                    // is normal ETW metadata completion, never a telemetry coverage gap.
                    if (newFields && start.GapNumber == _gapNumber)
                    {
                        StartRevision++;
                        start.Fields |= fields;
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
                    // Evict a tracked process start so a 4,096-process fork storm can never permanently
                    // blind subsequent process.start rules.
                    EvictLeastRecentlySeenStart(item.TimestampUtc.UtcTicks);
                    LastChecks += EvictionCost;
                }

                start = new StartState(item.TimestampUtc.UtcTicks, _gapNumber, fields)
                {
                    ExitTicks = item.ProcessExitTicks,
                    LastSeen = ++_startsSeen,
                };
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

        if (currentRules.Count == 0
            && leadRules.Count == 0
            && !(start is not null && runProcessTracking && _graphs is not null)
            && !(plan.UsesRates && runProcessTracking))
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

        _sequences?.Begin();

        List<OpenHit>? hits = null;
        IReadOnlyList<Matching.RateTrigger>? rateHits = null;
        if (plan.UsesRates && runProcessTracking)
        {
            rateHits = _rates?.Observe(item);
            LastChecks += plan.RateCost;
        }

        EventTrustLevel effectiveTrust = _rules.Layer == AstaRuleLayer.Custom
            ? EventTrustLevel.GuestReported
            : item.TrustLevel;

        foreach (Rule rule in currentRules)
        {
            // Enforce rule-level HostVerified provenance boundary inside the session (defense in depth).
            if (rule.RequiredTrust == EventTrustLevel.HostVerified && effectiveTrust != EventTrustLevel.HostVerified)
            {
                continue;
            }

            OpenActivityState.Proof? proof = null;
            ulong[]? witnesses = null;
            long[]? sequenceNumbers = null;
            ulong[]? sequenceActors = null;
            bool isConditional = false;
            bool match = rule switch
            {
                { ActivityGraph: { } activity } => (!enrichment || isSecondLook)
                    && (proof = _activities!.Observe(rule.Index, activity, rule.WithinSeconds, item)) is not null,
                { FileRate: not null } => HasRateHit(rateHits, rule.Index),
                { Graph: { } graph } => _graphs!.Observe(rule.Index, graph, rule.WithinSeconds, item, out witnesses, lineageOnly),
                { Sequence: { } steps } => (!enrichment || isSecondLook)
                    && _sequences!.Observe(rule.Index, steps, rule.WithinSeconds, item, out sequenceNumbers, out sequenceActors, out isConditional),
                _ => Accept(rule, item, start, enrichment && !(isSecondLook && rule.WithinSeconds == 0), lead: false)
                    && (rule.WithinSeconds == 0 || Correlate(rule, item, lead: false)),
            };
            if (!match && item.IfImpostor is { } impostor && rule is { Where: not null, WithinSeconds: 0 })
            {
                match = isConditional = Accept(rule, impostor, start: null, enrichment: false, lead: false);
            }

            if (!match || (start is not null && !(start.Matched ??= []).Add(rule.Index)))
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
                ActivityProcessStartKeys = proof?.Actors ?? sequenceActors,
                ActivitySequences = proof?.Sequences ?? sequenceNumbers,
                ArtifactBinding = rule.ActivityGraph?.Identity,
                IsSingleEvent = rule.Where is not null && rule.WithinSeconds == 0,
                IsConditional = isConditional,
                Group = rule.Group,
                GroupTitle = rule.GroupTitle,
                Description = rule.Description,
            });
        }

        LastChecks += _sequences?.SearchSteps ?? 0;
        if (runProcessTracking)
        {
            LastChecks += _activities?.SearchSteps ?? 0;
            LastChecks += start is null ? 0 : _graphs?.SearchSteps ?? 0;
        }

        // A record must never serve as its own "after" prerequisite.
        foreach (Rule rule in leadRules)
        {
            if (rule.RequiredTrust == EventTrustLevel.HostVerified && effectiveTrust != EventTrustLevel.HostVerified)
            {
                continue;
            }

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

    private static bool HasRateHit(IReadOnlyList<Matching.RateTrigger>? rateHits, int ruleIndex)
    {
        if (rateHits is null or { Count: 0 })
        {
            return false;
        }

        for (int i = 0; i < rateHits.Count; i++)
        {
            if (rateHits[i].Id == ruleIndex)
            {
                return true;
            }
        }

        return false;
    }

    private static readonly System.Buffers.SearchValues<char> s_asciiDigits =
        System.Buffers.SearchValues.Create("0123456789");
    private static readonly System.Buffers.SearchValues<char> s_apiDomainChars =
        System.Buffers.SearchValues.Create("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._-");
    private static readonly System.Buffers.SearchValues<char> s_apiClsidChars =
        System.Buffers.SearchValues.Create("0123456789ABCDEFabcdef{}-");
    private static readonly System.Buffers.SearchValues<char> s_apiMaskChars =
        System.Buffers.SearchValues.Create("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_|.-");
    private static readonly System.Buffers.SearchValues<char> s_apiContentTagChars =
        System.Buffers.SearchValues.Create("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_.-,:");

    private static bool ValidApiField(string name, string field, string value) => field switch
    {
        "outcome" or "trust" when name == ApiSignal => value == "unknown",
        "outcome" => value is "success" or "failure" or "unknown",
        "trust" => value is "system" or "app" or "other" or "unknown",
        "isRemote" or "isPrivateIp" or "isRawIp" or "isKnownDohResolver" or "isPeHeader" or "isGlobal" =>
            value is "true" or "false",
        "path" or "endpoint" or "localPath" or "remoteUrl" or "pipeName" or "wmiQuery" =>
            value.Length is > 0 and <= 512 && !value.Contains('\0'),
        "domain" => value.Length is > 0 and <= 255
            && !value.AsSpan().ContainsAnyExcept(s_apiDomainChars),
        "port" or "sourcePort" => value.Length is > 0 and <= 5
            && !value.AsSpan().ContainsAnyExcept(s_asciiDigits),
        "dataSizeBytes" => value.Length is > 0 and <= 20
            && !value.AsSpan().ContainsAnyExcept(s_asciiDigits),
        "clsid" => value.Length is > 0 and <= 64
            && !value.AsSpan().ContainsAnyExcept(s_apiClsidChars),
        "accessMask" or "fileAttributes" or "flags" => value.Length is > 0 and <= 96
            && !value.AsSpan().ContainsAnyExcept(s_apiMaskChars),
        "contentTags" => value.Length is > 0 and <= 256
            && !value.AsSpan().ContainsAnyExcept(s_apiContentTagChars),
        _ => value.Length is > 0 and <= 96 && value[0] is not ('.' or '-')
            && !value.AsSpan().ContainsAnyExcept(s_apiDomainChars),
    };

    private static bool CountDistinct(Window state, Rule rule, long nowTicks, long earliest, string value)
    {
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(MemoryMarshal.AsBytes(value.AsSpan()), digest);
        var key = new Guid(digest[..16]);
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
                remove = i;
                break;
            }
        }

        if (remove >= 0)
        {
            entries.RemoveAt(remove);
        }

        entries.Add(new DistinctEntry(key, nowTicks));
        return !alreadyMet && entries.Count == rule.Count;
    }

    /// <summary>
    /// Removes the process that has been missing from the snapshots for the longest time. A process that is
    /// still in them would count as new again without its entry. The guest also leaves out running processes
    /// when it tracks too many, so an entry without an end time does not tell whether that is the case.
    /// </summary>
    private void EvictLeastRecentlySeenStart(long now)
    {
        ((int Pid, ulong Key) identity, StartState state) = _starts.MinBy(static entry => entry.Value.LastSeen);

        // Details that were still missing long after the end of a process will not arrive any more. A restored
        // entry may belong to a process that ended while nobody was watching.
        bool ended = state.ExitTicks.HasValue || state.Restored;
        if (state.Pending is not null && state.GapNumber == _gapNumber
            && (!ended || (state.ExitTicks ?? state.Ticks) > now - OpenSequenceState.RecentExitTicks))
        {
            _runtimeGapCauses |= OpenGapCauses.ProcessLimit;
        }

        _starts.Remove(identity);
        _dirtyStarts.Remove(identity);
    }

    private bool Correlate(Rule rule, OpenEvent item, bool lead)
    {
        // Stateful HostVerified rules (e.g. WfpBlockedBurst, WfpLanScanBurst) aggregate sandbox-wide
        // even after guest-PID attribution so multi-PID spraying cannot split the window and guest
        // network drops / window floods can never clear or evict Lane 0 HostVerified windows.
        bool hostAudit = item.IsHostAudit || rule.RequiredTrust == EventTrustLevel.HostVerified;
        if (!hostAudit && (item.ProcessId == 0 || item.ProcessStartKey == 0))
        {
            _runtimeGapCauses |= OpenGapCauses.ProcessIdentity;
            return false;
        }

        string? value = null;
        if (!lead && rule.DistinctBy is { } field)
        {
            value = OpenExpression.ReadField(item, field);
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

        // Every start is a process of its own, so starts are counted for the program that made them.
        bool countsStarts = item.Event == "process.start" && rule.After is null;
        (int pid, ulong startKey) = countsStarts
            ? (item.ParentProcessId, item.ParentProcessStartKey)
            : (item.ProcessId, item.ProcessStartKey);
        if (!hostAudit && (pid == 0 || startKey == 0))
        {
            _missingFields = true;
            return false;
        }

        var key = new WindowKey(rule.Index, hostAudit ? 0 : pid, hostAudit ? 0UL : startKey, hostAudit);
        long now = item.TimestampUtc.UtcTicks;
        long length = rule.WithinSeconds * TimeSpan.TicksPerSecond;
        if (!hostAudit && now < _windowCleanupTicks - MaxBoundedClockSkewTicks)
        {
            // A clean-up trusted a clock that ran ahead and may have dropped live windows.
            _runtimeGapCauses |= OpenGapCauses.WindowLimit;
            _windowCleanupTicks = 0;
        }

        if (_windows.TryGetValue(key, out LinkedListNode<Window>? node))
        {
            _recent.Remove(node);
            if (now < node.Value.LastTicks)
            {
                long skew = node.Value.LastTicks - now;
                if (countsStarts && skew > length)
                {
                    // A start can be reported long after later ones of the same parent. This one is too old to count.
                    _recent.AddLast(node);
                    return false;
                }

                if (countsStarts || skew <= MaxBoundedClockSkewTicks)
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
                        _runtimeGapCauses |= OpenGapCauses.ClockRollback;
                    }

                    _windows.Remove(key);
                    node = null;
                }
            }
            else if (node.Value.LastTicks < now - length)
            {
                _windows.Remove(key);
                node = null;
            }
        }

        long earliest = now - length;
        if (node is not null)
        {
            _recent.AddLast(node);
            if (!lead && rule.After is not null)
            {
                if (node.Value.LeadTicks < earliest)
                {
                    return false;
                }

                if (rule.Count == 0)
                {
                    return true;
                }
            }
        }
        else
        {
            if (!lead && rule.After is not null)
            {
                return false;
            }

            if (_windows.Count >= MaxWindows && (hostAudit || !RemoveFinishedWindows(now)))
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
                _runtimeGapCauses |= OpenGapCauses.WindowLimit;
            }

            node = _recent.AddLast(new Window(key, length));
            _windows.Add(key, node);
            _windowsAddedSinceCleanup++;
        }

        node.Value.LastTicks = now;
        if (lead)
        {
            node.Value.LeadTicks = now;
            return false;
        }

        if (value is not null)
        {
            LastChecks += rule.Count;
            return CountDistinct(node.Value, rule, now, earliest, value);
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

    /// <summary>
    /// Frees guest windows that no later record can complete: their time is over or their process has ended.
    /// The guest sets the time of its records, so <see cref="Correlate"/> checks later whether this clean-up
    /// ran ahead of it, and the number of new windows limits how often it runs.
    /// </summary>
    private bool RemoveFinishedWindows(long now)
    {
        if (_windowsAddedSinceCleanup < MaxWindows / 8)
        {
            return false;
        }

        _windowsAddedSinceCleanup = 0;
        int before = _windows.Count;
        LinkedListNode<Window>? node = _recent.First;
        while (node is not null)
        {
            LinkedListNode<Window>? next = node.Next;
            Window window = node.Value;
            if (!window.Key.IsHostAudit
                && (window.LastTicks + window.LengthTicks < now - MaxBoundedClockSkewTicks
                    || (_starts.TryGetValue((window.Key.Pid, window.Key.Key), out StartState? start)
                        && start.ExitTicks < now - (2 * MaxBoundedClockSkewTicks))))
            {
                _windows.Remove(window.Key);
                _recent.Remove(node);
            }

            node = next;
        }

        if (_windows.Count == before)
        {
            return false;
        }

        _windowCleanupTicks = Math.Max(_windowCleanupTicks, now);
        return true;
    }
}
