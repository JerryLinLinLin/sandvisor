using System.Collections.Frozen;
using System.Diagnostics;
using Sandvisor.Matcher.OpenRules;
using MatcherAstaRuleLayer = Sandvisor.Matcher.OpenRules.AstaRuleLayer;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Holds a rule match for a short time when the only open question is who the process is.
/// The event itself is never delayed: every rule, including the redline chains, has already seen it.
/// A match that is not cleared in time becomes an ordinary finding with its original time and evidence.
/// </summary>
internal sealed partial class SandboxDetectionPipeline
{
    internal const int MaxHeldMatches = 64;

    internal static readonly TimeSpan IdentityHoldWindow = TimeSpan.FromSeconds(3);

    /// <summary>
    /// Rules whose only reason to fire on a browser is that the process was not recognized as the owner
    /// of its own profile. Nothing outside this set may wait for an ownership answer, except matches that only count
    /// if a program is an impostor while exactly that is being checked.
    /// </summary>
    internal static readonly FrozenSet<string> BrowserOwnershipRuleIds = new HashSet<string>(
        [
            "SV.Hook.Creds.BrowserStoreOpenApi",
            "SV.Chain.Stealer.BrowserCredFileAccess",
            "SV.Creds.Browser.ChromeStoreRead",
            "SV.Creds.Browser.EdgeStoreRead",
            "SV.Creds.Browser.FirefoxStoreRead",
            "SV.Creds.Browser.ChromiumCookiesRead",
            "SV.Creds.Browser.AltChromiumStoreRead",
            "SV.Creds.Browser.ExtensionWalletRead",
            "SV.Browser.Session.WebAuthDataRead",
        ],
        StringComparer.OrdinalIgnoreCase).ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private readonly record struct HeldMatchKey(
        string RuleId,
        int ProcessId,
        ulong ProcessStartKey,
        string Subject);

    /// <summary>A match with the events that prove it, which may be gone from memory by the time it is reported.</summary>
    private sealed record HeldMatchObservation(
        OpenMatch Match,
        IReadOnlyList<OpenEvent> Events,
        ulong ProcessStartKey,
        bool IsUnbackedApiCaller);

    private enum MatchDispositionKind : byte
    {
        Report,
        Drop,
        Explain,
        Wait,
    }

    private readonly record struct MatchDisposition(
        MatchDispositionKind Kind,
        ActorExemption? Exemption = null,
        string? WaitSubject = null,
        TimeSpan WaitLimit = default);

    /// <summary>
    /// One held rule and process. A browser opens its own store hundreds of times while starting, so repeats
    /// share the entry. It keeps every observation whose evidence a finding would still have room for, and counts
    /// the others.
    /// </summary>
    private sealed class HeldMatch(OpenEvent? trigger, long heldAtTimestamp, TimeSpan waitLimit)
    {
        private readonly List<HeldMatchObservation> _shown = [];
        private readonly HashSet<string> _evidence = new(StringComparer.OrdinalIgnoreCase);
        private HeldMatchObservation? _latestRepeat;
        private int _repeatCount;

        public OpenMatch FirstMatch => _shown[0].Match;

        /// <summary>The event of a single-event match. Decides the outcome for every match in this entry.</summary>
        public OpenEvent? Trigger { get; } = trigger;

        public bool IsExpired(long nowTimestamp) => Stopwatch.GetElapsedTime(heldAtTimestamp, nowTimestamp) >= waitLimit;

        public void Add(HeldMatchObservation observation, string evidence)
        {
            if (_shown.Count < MaxEvidenceSnippetsPerFinding && _evidence.Add(evidence))
            {
                _shown.Add(observation);
            }
            else
            {
                _latestRepeat = observation;
                _repeatCount++;
            }
        }

        public IEnumerable<HeldMatchObservation> GetObservations() =>
            _latestRepeat is null ? _shown : _shown.Concat(Enumerable.Repeat(_latestRepeat, _repeatCount));
    }

    private readonly OrderedDictionary<HeldMatchKey, HeldMatch> _heldMatches = [];

    /// <summary>
    /// Matches that only count if a program is an impostor. They have no time limit of their own, because each one
    /// waits for a match in <see cref="_heldMatches"/> or for a signature, and both end by themselves.
    /// </summary>
    private readonly OrderedDictionary<HeldMatchKey, HeldMatch> _heldConditionalMatches = [];

    /// <summary>
    /// Start key and ID of processes behind a reported match that a genuine program would have been excused for.
    /// </summary>
    private readonly Dictionary<ulong, int> _questionedProcesses = [];

    /// <summary>
    /// Reports every match that is still waiting for a process identity. Called before the pipeline is
    /// detached or moved to another guest boot without a final evaluation.
    /// </summary>
    public bool TryReleaseHeldMatches(DateTimeOffset nowUtc, out DetectionBatchOutput? output)
    {
        output = null;
        if (_finalized || (_heldMatches.Count == 0 && _heldConditionalMatches.Count == 0))
        {
            return false;
        }

        output = EvaluateAdaptedEventsCore(
            events: [],
            preBatchGaps: EventCategoryMask.None,
            coincidences: null,
            batchTimestampUtc: nowUtc.ToUniversalTime(),
            forceFlushSlice: true,
            isFinalEvaluation: false,
            releaseAllHeldMatches: true);
        return true;
    }

    private static OpenEvent? FindTriggeringEvent(
        OpenMatch match,
        Dictionary<(bool IsSignal, long Sequence), OpenEvent>? batchEventsBySeq)
    {
        // Only sequenced events identify exactly one observation.
        if (batchEventsBySeq is null || !match.Hit.IsSingleEvent || match.Hit.Sequence <= 0)
        {
            return null;
        }

        bool isSignal = string.Equals(match.Hit.Event, "api.signal", StringComparison.Ordinal);
        return batchEventsBySeq.TryGetValue((isSignal, match.Hit.Sequence), out OpenEvent? trigger)
            && trigger.ProcessId == match.ProcessId
                ? trigger
                : null;
    }

    /// <summary>
    /// Decides what happens to a match from what is known about its process right now. Host-verified, multi-event,
    /// and custom matches, and calls from unbacked memory, are always reported at once. So are critical ones, except
    /// where a program is allowed to act on itself.
    /// </summary>
    private MatchDisposition ResolveDisposition(OpenMatch match, OpenEvent? trigger, bool isUnbackedApiCaller)
    {
        if (trigger is null
            || match.Layer == MatcherAstaRuleLayer.Custom
            || match.TrustLevel == EventTrustLevel.HostVerified
            || (match.CatalogEntry.IsRedline && !HasSelfExemption(match.RuleId))
            || isUnbackedApiCaller)
        {
            return new MatchDisposition(MatchDispositionKind.Report);
        }

        return ResolveBrowserOwnership(match, trigger) switch
        {
            BrowserStoreOwnership.Owner => new MatchDisposition(MatchDispositionKind.Drop),
            BrowserStoreOwnership.Unknown => new MatchDisposition(
                MatchDispositionKind.Wait,
                WaitSubject: trigger.Fields["path"].ToUpperInvariant(),
                WaitLimit: IdentityHoldWindow),
            _ => ResolveExemption(match, trigger),
        };
    }

    private void HandleMatch(
        OpenMatch match,
        bool isUnbackedApiCaller,
        bool canWait,
        Dictionary<(bool IsSignal, long Sequence), OpenEvent>? batchEventsBySeq,
        Dictionary<(string EventName, int Pid), OpenEvent>? batchZeroSeqEvents,
        MatchReportSink sink)
    {
        OpenEvent? trigger = FindTriggeringEvent(match, batchEventsBySeq);
        MatchDisposition disposition = ResolveDisposition(match, trigger, isUnbackedApiCaller);
        if (disposition.Kind == MatchDispositionKind.Drop
            || (disposition.Kind == MatchDispositionKind.Wait
                && canWait
                && !_finalized
                && TryHoldMatch(
                    _heldMatches,
                    disposition.WaitSubject!,
                    new HeldMatchObservation(match, [trigger!], trigger!.ProcessStartKey, isUnbackedApiCaller),
                    trigger,
                    disposition.WaitLimit)))
        {
            return;
        }

        ReportMatch(match, isUnbackedApiCaller, batchEventsBySeq, batchZeroSeqEvents, sink, exemption: disposition.Exemption);
        if (trigger is not null && disposition.Kind != MatchDispositionKind.Explain)
        {
            QuestionParticipants(match.RuleId, trigger);
        }
    }

    private bool TryHoldMatch(
        OrderedDictionary<HeldMatchKey, HeldMatch> heldMatches,
        string subject,
        HeldMatchObservation observation,
        OpenEvent? trigger,
        TimeSpan waitLimit)
    {
        OpenMatch match = observation.Match;
        var key = new HeldMatchKey(match.RuleId, match.ProcessId, observation.ProcessStartKey, subject);
        if (!heldMatches.TryGetValue(key, out HeldMatch? held))
        {
            if (heldMatches.Count >= MaxHeldMatches)
            {
                return false;
            }

            held = new HeldMatch(trigger, _timestampProvider(), waitLimit);
            heldMatches.Add(key, held);
        }

        held.Add(observation, string.Join('\n', observation.Events.Select(FormatRedactedEventSnippet)));
        return true;
    }

    /// <summary>
    /// Decides about matches that only count if a program is an impostor. They wait while a held match keeps that
    /// question open. After that they are reported, or dropped because the program only used its own data. Must run
    /// after all other matches of the batch, because those decide what is known about the program.
    /// </summary>
    private void SettleConditionalMatches(
        List<OpenMatch>? newMatches,
        HashSet<long>? unbackedApiSequences,
        bool canWait,
        Dictionary<(bool IsSignal, long Sequence), OpenEvent>? batchEventsBySeq,
        MatchReportSink sink)
    {
        if (newMatches is null && _heldConditionalMatches.Count == 0)
        {
            return;
        }

        HashSet<ulong> undecidedKeys = GetProcessesBehindHeldChildSetups();
        for (int i = 0; i < _heldConditionalMatches.Count;)
        {
            HeldMatch held = _heldConditionalMatches.GetAt(i).Value;
            MatchDispositionKind kind = ResolveConditionalMatch(held.FirstMatch, held.Trigger, undecidedKeys);
            if (kind == MatchDispositionKind.Wait && canWait)
            {
                i++;
                continue;
            }

            _heldConditionalMatches.RemoveAt(i);
            if (kind != MatchDispositionKind.Drop)
            {
                ReplayHeldMatch(held, exemption: null, sink);
            }
        }

        foreach (OpenMatch match in newMatches ?? [])
        {
            OpenEvent? trigger = FindTriggeringEvent(match, batchEventsBySeq);
            MatchDispositionKind kind = ResolveConditionalMatch(match, trigger, undecidedKeys);
            if (kind == MatchDispositionKind.Drop)
            {
                continue;
            }

            var observation = new HeldMatchObservation(
                match,
                FindImpostorEvidence(match, batchEventsBySeq),
                trigger?.ProcessStartKey ?? match.Hit.ActivityProcessStartKeys?[^1] ?? 0ul,
                IsMatchUnbackedApiCaller(match, unbackedApiSequences));
            if (kind == MatchDispositionKind.Report
                || !canWait
                || _finalized
                || !TryHoldMatch(
                    _heldConditionalMatches,
                    subject: string.Join(',', match.Hit.ActivityProcessStartKeys ?? []),
                    observation,
                    trigger,
                    waitLimit: TimeSpan.MaxValue))
            {
                ReportObservation(observation, exemption: null, sink);
            }
        }
    }

    private MatchDispositionKind ResolveConditionalMatch(OpenMatch match, OpenEvent? trigger, HashSet<ulong> undecidedKeys)
    {
        bool isUndecided = false;
        foreach (ulong key in match.Hit.ActivityProcessStartKeys ?? (trigger is null ? [] : [trigger.ProcessStartKey]))
        {
            ActorStanding standing = _questionedProcesses.TryGetValue(key, out int pid)
                ? ResolveQuestionedProcess(pid, key)
                : ActorStanding.Accepted;
            if (standing == ActorStanding.Rejected)
            {
                return MatchDispositionKind.Report;
            }

            isUndecided |= standing == ActorStanding.Pending || undecidedKeys.Contains(key);
        }

        return isUndecided ? MatchDispositionKind.Wait : MatchDispositionKind.Drop;
    }

    /// <summary>Both sides of every held match about a program that prepares its own child.</summary>
    private HashSet<ulong> GetProcessesBehindHeldChildSetups()
    {
        var keys = new HashSet<ulong>();
        foreach (HeldMatch held in _heldMatches.Values)
        {
            if (held.Trigger is { TargetProcessId: > 4 } trigger)
            {
                _ = keys.Add(trigger.ProcessStartKey);
                if (TryGetStartedTarget(trigger) is { } target)
                {
                    _ = keys.Add(target.ProcessStartKey);
                }
            }
        }

        return keys;
    }

    private List<OpenEvent> FindImpostorEvidence(
        OpenMatch match,
        Dictionary<(bool IsSignal, long Sequence), OpenEvent>? batchEventsBySeq)
    {
        var events = new List<OpenEvent>();
        foreach (long sequence in match.Hit.ActivitySequences ?? [match.Hit.Sequence])
        {
            if (sequence > 0
                && (Find(isSignal: false, sequence) ?? Find(isSignal: true, sequence)) is { } item
                && !events.Contains(item.IfImpostor ?? item))
            {
                events.Add(item.IfImpostor ?? item);
            }
        }

        return events;

        OpenEvent? Find(bool isSignal, long sequence) =>
            batchEventsBySeq?.GetValueOrDefault((isSignal, sequence)) ?? _recentRawEventsBySeq.GetValueOrDefault((isSignal, sequence));
    }

    private BrowserStoreOwnership ResolveBrowserOwnership(OpenMatch match, OpenEvent trigger)
    {
        if (!BrowserOwnershipRuleIds.Contains(match.RuleId)
            || !trigger.Fields.TryGetValue("path", out string? path))
        {
            return BrowserStoreOwnership.NotOwner;
        }

        return _adapter.ResolveBrowserStoreOwnership(
            trigger.ProcessId,
            trigger.ProcessStartKey,
            path,
            trigger.Fields.GetValueOrDefault("process"),
            trigger.TimestampUtc);
    }

    private bool HasDecidedHeldMatch(long nowTimestamp)
    {
        if (_heldMatches.Values.Any(held => held.IsExpired(nowTimestamp)))
        {
            return true;
        }

        HashSet<ulong> undecidedKeys = GetProcessesBehindHeldChildSetups();
        return _heldConditionalMatches.Values.Any(
            held => ResolveConditionalMatch(held.FirstMatch, held.Trigger, undecidedKeys) != MatchDispositionKind.Wait);
    }

    private void ReleaseHeldMatches(bool releaseAll, MatchReportSink sink)
    {
        if (_heldMatches.Count == 0)
        {
            return;
        }

        long now = _timestampProvider();
        for (int i = 0; i < _heldMatches.Count;)
        {
            HeldMatch held = _heldMatches.GetAt(i).Value;
            MatchDisposition disposition = ResolveDisposition(held.FirstMatch, held.Trigger, isUnbackedApiCaller: false);
            if (disposition.Kind == MatchDispositionKind.Wait && !releaseAll && !held.IsExpired(now))
            {
                i++;
                continue;
            }

            _heldMatches.RemoveAt(i);
            if (disposition.Kind == MatchDispositionKind.Drop)
            {
                continue;
            }

            ReplayHeldMatch(held, disposition.Exemption, sink);
            if (disposition.Kind != MatchDispositionKind.Explain)
            {
                QuestionParticipants(held.FirstMatch.RuleId, held.Trigger!);
            }
        }
    }

    private void ReplayHeldMatch(HeldMatch held, ActorExemption? exemption, MatchReportSink sink)
    {
        foreach (HeldMatchObservation observation in held.GetObservations())
        {
            ReportObservation(observation, exemption, sink);
        }
    }

    private void ReportObservation(HeldMatchObservation observation, ActorExemption? exemption, MatchReportSink sink) =>
        ReportMatch(
            observation.Match,
            observation.IsUnbackedApiCaller,
            observation.Events.ToDictionary(static item => (string.Equals(item.Event, "api.signal", StringComparison.Ordinal), item.Sequence)),
            batchZeroSeqEvents: null,
            sink,
            observation.ProcessStartKey,
            exemption);
}
