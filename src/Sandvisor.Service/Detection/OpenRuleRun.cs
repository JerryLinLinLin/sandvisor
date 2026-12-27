using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Matcher.OpenRules;

namespace Sandvisor.Service.Detection;

/// <summary>One writer per open telemetry database. No guest strings are retained here.</summary>
internal sealed class OpenRuleRun
{
    private readonly record struct SessionLoss(long Events, long Buffers, long Ring, long Hooks, bool Shedding);

    internal const int MaxGroups = 128;
    internal const int MaxMembers = 16;
    private const int MaxChecksPerBatch = 2_000_000;
    private const int MaxHealthSessions = 8;
    private const int MaxSessionNameChars = 260;
    private readonly (RuleSource Source, OpenRuleSession Session)[] _sessions;
    private readonly Dictionary<Guid, SessionLoss> _health = [];
    private readonly Dictionary<(string Source, string Group), BehaviorRuleFinding> _rows = [];
    private readonly InfoRepeatTracker? _repeats;
    private readonly InspectorHistory? _history;
    private readonly HookCorrelation? _hooks;
    private bool _truncated;
    private bool _dirty;
    private bool _unresolvedStart;
    private bool _startsSinceGap;

    internal Guid Vm { get; }
    internal string Agent { get; }
    internal bool StartsChanged { get; private set; }
    internal OpenRuleSession.StartMarker[][] CaptureStarts()
    {
        // Inspector restores its actor set from the first pack's marker array. A hooks-only
        // pack has no process predicates, so use its empty slot for the observed identities.
        var markers = new OpenRuleSession.StartMarker[_sessions.Length][];
        for (int i = 0; i < _sessions.Length; i++)
        {
            OpenRuleSession session = _sessions[i].Session;
            markers[i] = i == 0 && _history is not null && !session.TracksProcessStarts
                ? _history.CaptureStarts() : session.CaptureStarts();
        }
        return markers;
    }

    internal OpenRuleRun(DetectionProfile profile, Guid vm, string agent, RuleCheckpoint? saved,
        OpenRuleSession.StartMarker[][]? starts, long previous)
    {
        Vm = vm;
        Agent = agent;
        _history = profile.CaptureBehaviorSlices ? new(saved?.View.Window, starts) : null;
        _repeats = profile.MarkRepeatedInfo ? new() : null;
        _sessions = profile.Sources.Select(static source => (source, source.Rules.CreateSession())).ToArray();
        if (profile.Sources.Any(static source => source.Rules.UsesApiEvents))
        {
            _hooks = new();
        }
        if (saved is not null)
        {
            // A database reopen cannot restore in-flight temporal windows.
            if (starts is null || starts.Length != _sessions.Length)
            {
                throw new InvalidDataException();
            }
            for (int i = 0; i < starts.Length; i++)
            {
                _sessions[i].Session.RestoreStarts(starts[i]);
                _startsSinceGap |= starts[i].Length > 0;
            }
            // Counters and unfinished joins are deliberately not part of a checkpoint.
            _history?.MarkGap();
            _truncated = saved.View.Truncated;
            foreach (var row in saved.View.Findings)
            {
                _rows[(row.Source, (row.Grouped ? "group/" : "rule/") + row.Group)] = row;
            }
        }
        else
        {
            StartsChanged = true;
            if (previous > 0)
            {
                Gap();
            }
        }
        _dirty = true;
    }

    private void Gap()
    {
        _history?.MarkGap();
        _repeats?.Clear();
        // Session.Gap invalidates pending process predicates. Save that change once
        // so a reopen cannot restore stale pending bits after a health-only page.
        StartsChanged |= _startsSinceGap;
        _startsSinceGap = false;
        foreach (var (_, session) in _sessions)
        {
            session.Gap();
        }
        _dirty = true;
    }

    // A guest can drop ETW records before assigning sequence numbers. A new loss or
    // reset invalidates temporal joins. Repeated cumulative snapshots do not. Keep
    // the affected page partial until a session reports that shedding has ended.
    private bool ObserveHealth(IReadOnlyList<TelemetryHealthMetric>? metrics, out bool hookLoss)
    {
        hookLoss = false;
        bool lost = false;
        foreach (SessionLoss prior in _health.Values)
        {
            lost |= prior.Shedding;
        }
        if (metrics is null or { Count: 0 })
        {
            return lost;
        }
        if (metrics.Count > TelemetryStreamProtocol.MaxHealthMetricsPerBatch)
        {
            return true;
        }

        // Bound the number of counters and retain neither guest session names nor details.
        Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
        foreach (TelemetryHealthMetric metric in metrics)
        {
            if (metric is null || string.IsNullOrWhiteSpace(metric.SessionName)
                || metric.SessionName.Length > MaxSessionNameChars || metric.SessionName.Contains('\0')
                || metric.EventsLost < 0 || metric.RealTimeBuffersLost < 0
                || metric.RingDropped < 0 || metric.HookRingDropped < 0)
            {
                lost = true;
                continue;
            }

            SHA256.HashData(MemoryMarshal.AsBytes(metric.SessionName.AsSpan()), digest);
            var id = new Guid(digest[..16]);
            if (!_health.TryGetValue(id, out SessionLoss previous) && _health.Count >= MaxHealthSessions)
            {
                lost = true;
                continue;
            }
            lost |= metric.EventsLost != previous.Events || metric.RealTimeBuffersLost != previous.Buffers
                || metric.RingDropped != previous.Ring || metric.BulkSheddingActive;
            if (metric.HookRingDropped != previous.Hooks)
            {
                hookLoss = true;
            }
            _health[id] = new(metric.EventsLost, metric.RealTimeBuffersLost, metric.RingDropped,
                metric.HookRingDropped, metric.BulkSheddingActive);
        }
        return lost;
    }

    internal bool Observe(GuestTelemetryBatch batch, long previous, bool clipped,
        IReadOnlyDictionary<long, long>? evidence, long previousSignalSequence = 0,
        IReadOnlyDictionary<long, long>? signalEvidence = null)
    {
        StartsChanged = _dirty;
        int priorStarts = _history?.StartCount ?? 0;
        var events = OpenEventAdapter.Project(batch, out bool incomplete, out bool unresolvedStart);
        incomplete |= ObserveHealth(batch.HealthMetrics, out bool hookLoss);
        if (unresolvedStart && !_unresolvedStart)
        {
            _unresolvedStart = true;
            _dirty = true;
        }
        // Starts are sorted by time, so a launch can precede the first numbered row
        // after a hole. Break old chains before that launch can become a witness.
        bool lostOperations = HasHole(events, previous, batch.LastSequence);
        if (clipped || incomplete || lostOperations)
        {
            Gap();
        }

        // A missing operation may lie between two apparent witnesses. Check continuity
        // before pairing, even when the hole is near the end of the page.
        bool gap = clipped || incomplete || hookLoss || lostOperations;
        HookPage? hooks = _hooks?.Project(batch, events, previous, previousSignalSequence, gap, _history?.Run ?? Vm);
        hookLoss |= hooks?.Partial == true;
        if (hookLoss)
        {
            GapHooks();
        }

        long cursor = previous;
        // Signals have a separate cursor. Reserve at most one quarter of the same
        // bounded page budget so a dense registry burst cannot starve every report.
        int reserve = 0;
        if (hooks is { Signals.Count: > 0 })
        {
            long signalCost = _sessions.Sum(static pair => (long)pair.Source.Rules.EvaluationCost("api.signal"));
            reserve = (int)Math.Min(MaxChecksPerBatch / 4, signalCost * hooks.Signals.Count);
        }
        int budget = MaxChecksPerBatch - reserve;
        bool exhausted = false;
        foreach (OpenEvent item in events)
        {
            if (item.Sequence != 0)
            {
                if (item.Sequence <= previous)
                {
                    continue;
                }
                if (item.Sequence != cursor + 1)
                {
                    Gap();
                }
                cursor = item.Sequence;
            }

            _history?.Observe(item);
            // Keep counting admitted receipts after the matcher stops. The compact
            // hook summary and partial timeline must still describe the same page.
            if (exhausted || item.Event == OpenEventAdapter.OtherCursor)
            {
                continue;
            }
            OpenEvent input = item;
            if (item.Event == OpenEventAdapter.ApiCursor)
            {
                if (hooks is null || !hooks.Calls.TryGetValue(item.Sequence, out var call))
                {
                    continue;
                }
                input = call;
            }
            NearbyEtwObservation? nearby = null;
            if (input.Event == "api.call" && hooks is not null
                && hooks.Nearby.TryGetValue(item.Sequence, out var context)
                && evidence is not null && evidence.TryGetValue(context.Sequence, out long row) && row > 0)
            {
                nearby = new(context.Event, row, (context.TimestampUtc - item.TimestampUtc).Ticks);
            }
            if (!Match(input, evidence, incomplete || clipped, hookLoss, ref budget, hooks, nearby))
            {
                exhausted = true;
                Gap();
            }
        }

        budget += reserve;
        if (hooks is not null)
        {
            // Signals have their own cursor. Never order them among ETW operations by sequence.
            foreach (OpenEvent signal in hooks.Signals)
            {
                if (!Match(signal, signalEvidence, incomplete || clipped, hookLoss, ref budget, hooks))
                {
                    exhausted = true;
                    break;
                }
            }
        }
        _truncated |= exhausted;
        if (exhausted || cursor < batch.LastSequence || incomplete || clipped)
        {
            Gap();
        }
        if (hookLoss)
        {
            GapHooks();
        }
        StartsChanged |= _history is not null && _history.StartCount != priorStarts;
        _dirty |= _history?.Flush(hooks?.Summary) == true;
        bool changed = _dirty || StartsChanged;
        _dirty = false;
        return changed;
    }

    private static bool HasHole(IReadOnlyList<OpenEvent> events, long cursor, long last)
    {
        foreach (OpenEvent item in events)
        {
            if (item.Sequence <= cursor)
            {
                continue;
            }
            if (item.Sequence != cursor + 1)
            {
                return true;
            }
            cursor = item.Sequence;
        }
        return cursor < last;
    }

    private void GapHooks()
    {
        _history?.MarkGap();
        foreach (var (_, session) in _sessions)
        {
            session.GapApi();
        }
        _dirty = true;
    }

    private bool Match(OpenEvent item, IReadOnlyDictionary<long, long>? evidence, bool gap,
        bool hookLoss, ref int budget, HookPage? hooks, NearbyEtwObservation? nearby = null)
    {
        foreach (var (source, session) in _sessions)
        {
            if (item.Event is "api.call" or "api.signal" && !source.Rules.UsesApiEvents)
            {
                continue;
            }
            int cost = source.Rules.EvaluationCost(item.Event);
            if (budget < cost)
            {
                return false;
            }
            budget -= cost;
            if (gap)
            {
                session.Gap();
            }
            else if (hookLoss)
            {
                session.GapApi();
            }
            bool partial = session.Partial;
            int revision = session.StartRevision;
            var hits = item.Event == "api.signal" ? session.ObserveSignal(item) : session.Observe(item);
            if ((budget -= session.LastSearchSteps) < 0)
            {
                return false;
            }
            if (revision != session.StartRevision)
            {
                StartsChanged = true;
                _startsSinceGap = true;
            }
            _dirty |= partial != session.Partial;
            if (hits.Count > 0)
            {
                if (_history is not null && source.Bundled && hooks?.CanCite(item) != false)
                {
                    foreach (OpenHit hit in hits)
                    {
                        _history.Record(hit, hit.GraphProcessStartKeys?[^1] ?? item.ProcessStartKey, item.Event);
                    }
                }
                Record(source.Id, item, hits, session.Partial,
                    evidence is not null && evidence.TryGetValue(item.Sequence, out var row) ? row : null, nearby);
            }
        }
        return true;
    }

    private void Record(string source, OpenEvent item, IReadOnlyList<OpenHit> hits, bool partial, long? row,
        NearbyEtwObservation? nearby)
    {
        _dirty = true;
        InfoRepeatTracker.Evidence? observation = _repeats is not null && !partial && !_truncated && !_unresolvedStart && row > 0
            && hits.All(static hit => hit is { Severity: "info", IsSingleEvent: true })
            ? InfoRepeatTracker.Identify(item) : null;
        static string GroupKey(OpenHit hit) => hit.Group is null ? "rule/" + hit.Id : "group/" + hit.Group;

        // Routine API calls often match a single member. Avoid a grouping and distinct set per call.
        if (hits.Count == 1)
        {
            RecordGroup(GroupKey(hits[0]), hits[0], null);
            return;
        }
        foreach (var group in hits.GroupBy(GroupKey))
        {
            RecordGroup(group.Key, group.MaxBy(static h => Rank(h.Severity))!, group);
        }

        void RecordGroup(string groupKey, OpenHit first, IGrouping<string, OpenHit>? group)
        {
            var key = (source, groupKey);
            if (!_rows.TryGetValue(key, out var old) && _rows.Count >= MaxGroups)
            {
                _truncated = true;
                return;
            }

            ulong keyOfActor = first.GraphProcessStartKeys?[^1] ?? item.ProcessStartKey;
            string[] members;
            if (group is null)
            {
                string[] prior = old?.MemberIds ?? [];
                members = Array.IndexOf(prior, first.Id) >= 0 ? [.. prior] : [.. prior, first.Id];
            }
            else
            {
                members = (old?.MemberIds ?? []).Concat(group.Select(static h => h.Id))
                    .Distinct(StringComparer.Ordinal).Take(MaxMembers + 1).ToArray();
            }
            if (members.Length > MaxMembers)
            {
                _truncated = true;
                members = members[..MaxMembers];
            }
            var severity = first.Severity;
            bool sameStart = item.Sequence == 0 && old is { GuestSequence: 0 }
                && old.ProcessStartKey == keyOfActor && old.ProcessId == first.ProcessId;
            int count = old?.Occurrences ?? 0;
            if (!sameStart && count < int.MaxValue)
            {
                count++;
            }

            // Keep the strongest witness. A later routine write must not be
            // shown as the evidence for a restriction reported earlier.
            bool keep = old is not null && (Rank(old.Severity) > Rank(severity)
                || (old.Severity == severity && old.WitnessUtc > first.TimestampUtc));
            // Mark only a new, single-member informational occurrence with
            // matching evidence. A stronger witness or backdated event clears eligibility.
            int repeated = old?.RepeatedInfoCount ?? 0;
            string? reason = _repeats?.Observe(key, first.Id,
                !keep && old?.Occurrences != int.MaxValue && (group is null || group.Count() == 1) ? observation : null,
                first.TimestampUtc.UtcTicks);
            _rows[key] = new(source, first.Group ?? first.Id, first.GroupTitle ?? first.Title,
                keep ? old!.Severity : severity, members, count,
                old is not null && old.FirstUtc < first.TimestampUtc ? old.FirstUtc : first.TimestampUtc,
                old is not null && old.LastUtc > first.TimestampUtc ? old.LastUtc : first.TimestampUtc,
                keep ? old!.Event : item.Event, keep ? old!.ProcessId : first.ProcessId,
                keep ? old!.ProcessStartKey : keyOfActor, keep ? old!.GuestSequence : item.Sequence)
            {
                EvidenceSequence = keep ? old!.EvidenceSequence : row,
                NearbyEtw = keep ? old!.NearbyEtw : nearby,
                Grouped = first.Group is not null,
                WitnessUtc = keep ? old!.WitnessUtc : first.TimestampUtc,
                ArtifactBinding = keep ? old!.ArtifactBinding : first.ArtifactBinding,
                RepeatedInfoCount = reason is null ? repeated : repeated + 1,
                LatestInfoRepeat = reason,
            };
        }
    }

    private static int Rank(string severity) => severity switch { "malicious" => 2, "suspicious" => 1, _ => 0 };

    internal static BehaviorRuleFinding[] OrderFindings(IEnumerable<BehaviorRuleFinding> rows) =>
        rows.OrderByDescending(static row => Rank(row.Severity))
            .ThenBy(static row => row.LatestInfoRepeat is not null)
            .ThenByDescending(static row => row.LastUtc).ToArray();

    internal BehaviorRuleSummary Snapshot()
    {
        var sources = _sessions.Select(s => new BehaviorRuleSource(s.Source.Id, s.Source.Rules.Sha256,
            s.Source.Rules.Count, s.Source.Rules.ConditionalInputCount,
            s.Session.HasGap ? "partial" : s.Session.Partial || _unresolvedStart ? "limited" :
            s.Source.Rules.ConditionalInputCount > 0 ? "conditional" : "loaded")).ToArray();
        return new("active", _truncated || _unresolvedStart || _sessions.Any(static s => s.Session.Partial), _truncated,
            sources, OrderFindings(_rows.Values.Select(CurrentHint)))
        {
            MarkRepeatedInfo = _repeats is not null,
            Window = _history?.Snapshot(),
        };

        BehaviorRuleFinding CurrentHint(BehaviorRuleFinding finding)
        {
            if (finding.LatestInfoRepeat is not null &&
                (_truncated || _unresolvedStart || _sessions.Any(s => s.Source.Id == finding.Source && s.Session.Partial)))
            {
                return finding with { LatestInfoRepeat = null };
            }
            return finding;
        }
    }
}

internal sealed record RuleCheckpoint(Guid Vm, string Agent, bool CaptureFileReads, BehaviorRuleSummary View);
