using Sandvisor.Core.Models;
using Sandvisor.Matcher.OpenRules;

namespace Sandvisor.Service.Detection;

/// <summary>One writer per open telemetry database. No guest strings are retained here.</summary>
internal sealed class OpenRuleRun
{
    internal const int MaxGroups = 128;
    internal const int MaxMembers = 16;
    private const int MaxChecksPerBatch = 2_000_000;
    private readonly (RuleSource Source, OpenRuleSession Session)[] _sessions;
    private readonly Dictionary<(string Source, string Group), BehaviorRuleFinding> _rows = [];
    private readonly InfoRepeatTracker? _repeats;
    private bool _truncated;
    private bool _dirty;
    private bool _unresolvedStart;

    internal Guid Vm { get; }
    internal string Agent { get; }
    internal bool StartsChanged { get; private set; }
    internal OpenRuleSession.StartMarker[][] CaptureStarts() =>
        _sessions.Select(static entry => entry.Session.CaptureStarts()).ToArray();

    internal OpenRuleRun(DetectionProfile profile, Guid vm, string agent, RuleCheckpoint? saved,
        OpenRuleSession.StartMarker[][]? starts, long previous)
    {
        Vm = vm;
        Agent = agent;
        _repeats = profile.MarkRepeatedInfo ? new() : null;
        _sessions = profile.Sources.Select(static source => (source, source.Rules.CreateSession())).ToArray();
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
            }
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
        _repeats?.Clear();
        foreach (var (_, session) in _sessions)
        {
            session.Gap();
        }
        _dirty = true;
    }

    internal bool Observe(GuestTelemetryBatch batch, long previous, bool clipped,
        IReadOnlyDictionary<long, long>? evidence)
    {
        StartsChanged = _dirty;
        var events = OpenEventAdapter.Project(batch, out bool incomplete, out bool unresolvedStart);
        if (unresolvedStart && !_unresolvedStart)
        {
            _unresolvedStart = true;
            _dirty = true;
        }
        if (clipped || incomplete)
        {
            Gap();
        }

        long cursor = previous;
        int budget = MaxChecksPerBatch;
        foreach (var item in events)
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

            foreach (var (source, session) in _sessions)
            {
                if ((budget -= source.Rules.EvaluationCost(item.Event)) < 0)
                {
                    Gap();
                    _truncated = true;
                    return true;
                }
                if (incomplete || clipped)
                {
                    session.Gap();
                }
                bool partial = session.Partial;
                int revision = session.StartRevision;
                var hits = session.Observe(item);
                if ((budget -= session.LastSearchSteps) < 0)
                {
                    Gap();
                    _truncated = true;
                    return true;
                }
                StartsChanged |= revision != session.StartRevision;
                _dirty |= partial != session.Partial;
                if (hits.Count > 0)
                {
                    Record(source.Id, item, hits, session.Partial,
                        evidence is not null && evidence.TryGetValue(item.Sequence, out var row) ? row : null);
                }
            }
        }
        if (cursor < batch.LastSequence || incomplete || clipped)
        {
            Gap();
        }
        bool changed = _dirty || StartsChanged;
        _dirty = false;
        return changed;
    }

    private void Record(string source, OpenEvent item, IReadOnlyList<OpenHit> hits, bool partial, long? row)
    {
        _dirty = true;
        InfoRepeatTracker.Evidence? observation = _repeats is not null && !partial && !_truncated && !_unresolvedStart && row > 0
            && hits.All(static hit => hit is { Severity: "info", IsSingleEvent: true })
            ? InfoRepeatTracker.Identify(item) : null;
        foreach (var group in hits.GroupBy(static h => h.Group is null ? "rule/" + h.Id : "group/" + h.Group))
        {
            var key = (source, group.Key);
            if (!_rows.TryGetValue(key, out var old) && _rows.Count >= MaxGroups)
            {
                _truncated = true;
                continue;
            }

            var first = group.MaxBy(static h => Rank(h.Severity))!;
            ulong keyOfActor = first.GraphProcessStartKeys?[^1] ?? item.ProcessStartKey;
            string[] members = (old?.MemberIds ?? []).Concat(group.Select(static h => h.Id))
                .Distinct(StringComparer.Ordinal).Take(MaxMembers + 1).ToArray();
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
                !keep && old?.Occurrences != int.MaxValue && group.Count() == 1 ? observation : null,
                first.TimestampUtc.UtcTicks);
            _rows[key] = new(source, first.Group ?? first.Id, first.GroupTitle ?? first.Title,
                keep ? old!.Severity : severity, members, count,
                old is not null && old.FirstUtc < first.TimestampUtc ? old.FirstUtc : first.TimestampUtc,
                old is not null && old.LastUtc > first.TimestampUtc ? old.LastUtc : first.TimestampUtc,
                keep ? old!.Event : item.Event, keep ? old!.ProcessId : first.ProcessId,
                keep ? old!.ProcessStartKey : keyOfActor, keep ? old!.GuestSequence : item.Sequence)
            {
                EvidenceSequence = keep ? old!.EvidenceSequence : row,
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
