using Sandvisor.Analysis;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Matcher.OpenRules;

namespace Sandvisor.Service.Detection;

/// <summary>One instance per guest agent epoch. Retains no arguments, paths or raw guest objects.</summary>
internal sealed class HookCorrelation
{
    private readonly GuestProcessLifetimes _actors = new();

    internal HookPage Project(GuestTelemetryBatch batch, IReadOnlyList<OpenEvent> projection,
        long previous, long previousSignalSequence, bool gap, Guid run)
    {
        bool partial = !_actors.Update(batch, out _);
        var calls = new Dictionary<long, OpenEvent>();
        var signals = new List<OpenEvent>();
        var activityBySequence = new Dictionary<long, Activity>();
        var groups = new Dictionary<(ulong Key, HookCategory Category), Activity>();
        int unknown = 0, unresolved = 0, missingSignals = 0;

        // Only consume receipts admitted by the shared sequence/duplicate validator.
        var admitted = projection.Where(e => e.Event == OpenEventAdapter.ApiCursor && e.Sequence > previous)
            .Select(static e => e.Sequence).ToHashSet();
        foreach (TelemetryApiEvent api in batch.ApiEvents ?? [])
        {
            if (api is null || !admitted.Remove(api.Sequence))
            {
                continue;
            }
            HookFact? fact = HookCatalog.Normalize(api);
            if (fact is null)
            {
                unknown++;
                continue;
            }
            Activity? activity = Resolve(api.ProcessId, api.ProcessStartKey, api.TimestampUtc, fact.Category);
            if (activity is null)
            {
                unresolved++;
                continue;
            }
            calls.Add(api.Sequence, Event("api.call", api.Sequence, api.TimestampUtc, api.ProcessId,
                api.ProcessStartKey, fact));
            activity.Add(fact);
            activityBySequence.Add(api.Sequence, activity);
            partial |= fact.Api == "HookDegraded";
        }
        unresolved += admitted.Count;

        // Duplicates, even across different security providers, cannot identify a unique witness.
        IReadOnlyList<TelemetrySecuritySignal> reports = batch.SecuritySignals ?? [];
        if (reports.Count > TelemetryStreamProtocol.MaxSignalsPerBatch)
        {
            partial = true;
        }
        else if (reports.Count != 0)
        {
            var ids = new HashSet<long>();
            var repeated = new HashSet<long>();
            foreach (var report in reports)
            {
                if (report is not null && !ids.Add(report.Sequence))
                {
                    repeated.Add(report.Sequence);
                }
            }
            // Queue overflow can remove reports without losing a single ETW operation.
            long cursor = previousSignalSequence;
            foreach (long id in ids.Order())
            {
                if (id > cursor)
                {
                    partial |= id != cursor + 1;
                    cursor = id;
                }
            }
            foreach (var report in reports)
            {
                if (report is not { Source: TelemetrySource.UserApiHook }
                    || report.Sequence > 0 && report.Sequence <= previousSignalSequence)
                {
                    continue;
                }
                if (report.Sequence <= 0 || repeated.Contains(report.Sequence)
                    || HookCatalog.Normalize(report) is not { } fact
                    || Resolve(report.ProcessId, report.ProcessStartKey, report.TimestampUtc, fact.Category) is not { } activity)
                {
                    missingSignals++;
                    continue;
                }
                signals.Add(Event("api.signal", report.Sequence, report.TimestampUtc, report.ProcessId,
                    report.ProcessStartKey, fact));
                activity.Signals++;
                partial |= fact.Api is "HookRingTampered" or "ApiHookCircuitBreakerTripped";
            }
            signals.Sort(static (a, b) => a.Sequence.CompareTo(b.Sequence));
        }

        partial |= unknown != 0 || unresolved != 0 || missingSignals != 0;
        // A large number of actors may exceed the Inspector's budget. Keep matching the
        // complete validated page. Prefer reports over routine calls in the compact view.
        HashSet<(ulong, string)>? retained = null;
        if (groups.Count > HookSummary.MaxActivities)
        {
            retained = [];
            var ranked = groups.OrderByDescending(static pair => pair.Value.Signals)
                .ThenByDescending(static pair => pair.Value.Calls).ToArray();
            foreach (var (key, activity) in ranked)
            {
                if (retained.Count < HookSummary.MaxActivities)
                {
                    retained.Add((key.Key, key.Category.ToString()));
                    continue;
                }
                groups.Remove(key);
                unresolved += activity.Calls;
                missingSignals += activity.Signals;
            }
        }
        Dictionary<long, OpenEvent> nearby = [];
        if (!partial && !gap && retained is null && calls.Count != 0)
        {
            nearby = HookCoincidence.Find(calls.Values, projection, batch.Network, previous, IsLive);
            foreach (long sequence in nearby.Keys)
            {
                activityBySequence[sequence].Pairs++;
            }
        }

        HookSummary? summary = groups.Count == 0 && !partial ? null : new(HookSummary.CurrentVersion,
            unknown, unresolved, missingSignals, partial || gap || retained is not null,
            groups.Values.Select(static row => row.Freeze()).ToArray());
        return new(calls, signals, summary, partial, nearby, retained);

        Activity? Resolve(int pid, ulong key, DateTimeOffset when, HookCategory category)
        {
            if (!IsLive(pid, key, when))
            {
                return null;
            }
            if (!groups.TryGetValue((key, category), out Activity? row))
            {
                row = new(InspectorHistory.ActorAlias(run, pid, key), category);
                groups.Add((key, category), row);
            }
            return row;
        }
    }

    private bool IsLive(int pid, ulong key, DateTimeOffset when) =>
        _actors.TryGet(key, out var actor) && actor.Pid == pid
        && when >= actor.Start && (actor.Exit is null || when < actor.Exit);

    private static OpenEvent Event(string kind, long sequence, DateTimeOffset when, int pid, ulong key,
        HookFact fact) => new(kind, sequence, when.ToUniversalTime(), pid, key, new Dictionary<string, string>
        {
            ["api"] = fact.Api,
            ["operation"] = fact.Operation,
            ["category"] = fact.Category.ToString(),
            ["outcome"] = fact.Outcome,
            ["trust"] = fact.Trust,
        });

    private sealed class Activity(string actor, HookCategory category)
    {
        private readonly HashSet<string> _apis = new(StringComparer.Ordinal);
        internal int Calls { get; private set; }
        private int _succeeded;
        private int _failed;
        private int _unbacked;
        internal int Pairs;
        internal int Signals;

        internal void Add(HookFact fact)
        {
            _apis.Add(fact.Api);
            Calls++;
            if (fact.Outcome == "success")
            {
                _succeeded++;
            }
            if (fact.Outcome == "failure")
            {
                _failed++;
            }
            if (fact.Trust == "other")
            {
                _unbacked++;
            }
        }

        internal HookActivity Freeze() => new(actor, category, Calls, _apis.Count, _succeeded, _failed,
            _unbacked, Pairs, Signals);
    }
}
