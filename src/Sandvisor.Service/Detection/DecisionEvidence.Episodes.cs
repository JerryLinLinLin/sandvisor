using System.Globalization;
using System.Text;
using Sandvisor.Core.Detection;

namespace Sandvisor.Service.Detection;

internal sealed partial class DecisionEvidence
{
    // Keep novelty bounded by the closed vocabulary, even when aliases churn.
    private readonly record struct EpisodeFact(int Action, int Target, int Outcome, int Scope, int Relation, int RenameDestination);

    private const int MaxSamples = 96;
    private const int PinnedSamples = 64;
    private const int ReservedEpisodeChars = 320;
    private const int MaxEpisodeChars = 800;
    private const int UnresolvedSelf = -1;
    private const int UnresolvedDifferent = -2;
    private const int HookAction = 0;

    // These ordinals are part of the numeric checkpoint format. Append only.
    // Hook targets use ABI IDs and are resolved through the same contract as live events.
    private static readonly string[] s_actions =
    [
        "hook", "process", "read", "read-request", "create", "write", "rename", "delete", "other",
        "network", "reg-set", "reg-create", "reg-delete", "reg-other", "file-other", "hook-artifact",
        "etw", "api", "capture",
    ];
    private static readonly string[] s_targets =
    [
        "unknown", "startup", "temp", "program-files", "windows", "browser-login-store", "appdata",
        "user-data", "share", "other", "autorun", "service", "task", "winlogon", "loopback", "public",
        "private", "special", "memory", "DotNetModuleLoad", "MemoryPayloadCapture",
        BrowserPolicyEvidence.Home, BrowserPolicyEvidence.Search, BrowserPolicyEvidence.Extension,
    ];
    private static readonly string[] s_outcomes =
    [
        "unknown", "ok", "failed", "nonzero", "more-data", "blocked", "sent", "observed",
        "new", "prior-read", "-", "saved", "unverified", "tracked-root",
    ];
    private static readonly string[] s_scopes = ["unknown", "direct", "descendant", "linked", "background"];

    private readonly HashSet<EpisodeFact> _facts = [];
    private readonly List<EpisodeCheckpoint> _episodes = [];
    private readonly Dictionary<EpisodeFact, (int Actor, int TargetActor)> _firstActors = [];
    private readonly HashSet<EpisodeFact> _firstActorOutcomes = [];
    private readonly Dictionary<EpisodeFact, int> _firstChangeCaller = [];
    private bool _episodesTrimmed;

    public long NoveltyRevision { get; private set; }
    internal int LastActor => _nextActor;
    internal int LastBatch => _batch;

    internal void ResumeCounters(int lastActor, int lastBatch)
    {
        _nextActor = Math.Max(_nextActor, Math.Clamp(lastActor, 0, MaxActors));
        _batch = Math.Max(_batch, lastBatch);
        // The rolling tail and process lifetimes do not survive a service restart.
        _trimmed = true;
    }

    internal EpisodeCheckpoint[] CaptureEpisodes() => [.. _episodes];

    internal void RestoreEpisodes(IReadOnlyList<EpisodeCheckpoint> episodes)
    {
        _episodesTrimmed |= episodes.Count > MaxSamples;
        for (int i = 0; i < Math.Min(episodes.Count, MaxSamples); i++)
        {
            EpisodeCheckpoint sample = episodes[i];
            if (sample.Batch <= 0 || sample.Batch > _batch || sample.Sequence < 0
                || sample.Actor < 0 || sample.Actor > _nextActor || sample.Pair is < 0 or > MaxPaths
                || sample.TargetActor < UnresolvedDifferent || sample.TargetActor > _nextActor
                || sample.Action < 0 || sample.Action >= s_actions.Length
                || sample.RenameDestination < 0 || sample.RenameDestination >= s_targets.Length
                || sample.RenameDestination != 0 && s_actions[sample.Action] != "rename"
                || sample.Scope < 0 || sample.Scope >= s_scopes.Length
                || sample.Outcome < 0 || sample.Outcome >= s_outcomes.Length
                || sample.Actor == 0 && (sample.Scope != 0 || sample.TargetActor > 0)
                || (sample.Action == HookAction
                    ? sample.Target < 0 || sample.Target != 0 && HookApiObservation.SymbolFor((uint)sample.Target) is null
                    : sample.Target < 0 || sample.Target >= s_targets.Length || sample.TargetActor != 0))
            {
                _episodesTrimmed = true;
                continue;
            }

            Retain(sample);
        }
    }

    private void RememberEpisode(Observation item, long sequence, int hookId, string? status, int targetActor)
    {
        // Keep the source and its origin. A rename can change the destination class
        // without identifying any contents of the destination.
        int renameDestination = item.RenameTo is null ? 0 : Array.IndexOf(s_targets, item.RenameTo);
        string action = item.Action == "hook" ? "capture" : item.Action;
        int operation = status is null ? Array.IndexOf(s_actions, action) : HookAction;
        int target = status is null ? Array.IndexOf(s_targets, item.Target) : hookId;
        string result = action switch
        {
            "process" => item.Outcome.EndsWith(" tracked-root", StringComparison.Ordinal) ? "tracked-root" : "observed",
            "read" or "read-request" => "observed",
            _ => status ?? item.Outcome,
        };
        int outcome = Array.IndexOf(s_outcomes, result);
        int scope = Array.IndexOf(s_scopes, item.Relevance);
        if (operation < 0 || target < 0 || outcome < 0 || scope < 0 || renameDestination < 0)
        {
            _episodesTrimmed = true;
            return;
        }

        Retain(new(_batch, Math.Max(0, sequence), item.Actor, operation, target, outcome, scope, targetActor, item.Pair)
        {
            RenameDestination = renameDestination,
        });
    }

    private void Retain(EpisodeCheckpoint sample)
    {
        int relation = sample.TargetActor <= 0 ? sample.TargetActor : sample.TargetActor == sample.Actor ? 1 : 2;
        var fact = new EpisodeFact(sample.Action, sample.Target, sample.Outcome, sample.Scope, relation, sample.RenameDestination);
        // Preserve a later outcome for the first observed caller and destination
        // even when a different actor already supplied that outcome.
        EpisodeFact operation = fact with { Outcome = -1 };
        (int Actor, int TargetActor) actors = (sample.Actor, sample.TargetActor);
        bool linked = false;
        if (sample.Actor > 0)
        {
            _firstActors.TryAdd(operation, actors);

            // Track successful callers independently. A failure by a third process
            // or an unresolved caller must not spend either successful caller slot.
            if (IsObservedChange(sample))
            {
                if (_firstChangeCaller.TryAdd(fact, sample.Actor))
                {
                    linked = true;
                }
                else if (_firstChangeCaller[fact] > 0 && _firstChangeCaller[fact] != sample.Actor)
                {
                    _firstChangeCaller[fact] = 0; // Both samples accounted for.
                    linked = true;
                }
            }
            else
            {
                linked = _firstActors[operation] == actors && _firstActorOutcomes.Add(fact);
            }
        }

        if (!_facts.Add(fact) && !linked)
        {
            return;
        }

        // The set is bounded by the fixed action, symbol, outcome, scope and
        // relation vocabularies. A full checkpoint must not silence new effects.
        NoveltyRevision++;
        if (_episodes.Count < MaxSamples)
        {
            _episodes.Add(sample);
            return;
        }

        _episodesTrimmed = true;
        // Keep the original prefix. Within the rolling tail prefer changes and
        // corrections, retaining their original order for checkpoint replay.
        int victim = PinnedSamples;
        while (victim < MaxSamples && (IsChangeOperation(_episodes[victim]) || MatchesPinned(_episodes[victim])))
        {
            victim++;
        }

        if (victim == MaxSamples && !IsChangeOperation(sample) && !MatchesPinned(sample))
        {
            return;
        }

        _episodes.RemoveAt(victim == MaxSamples ? PinnedSamples : victim);
        _episodes.Add(sample);
    }

    private static bool IsObservedChange(EpisodeCheckpoint sample) =>
        (sample.Action != HookAction || s_outcomes[sample.Outcome] == "ok") && IsChangeOperation(sample);

    // Keep contrasting results for a change together, including failures and
    // unknown results. Only a reported success earns display priority for a hook.
    private static bool IsChangeOperation(EpisodeCheckpoint sample)
    {
        if (sample.Action != HookAction)
        {
            return s_actions[sample.Action] is "delete" or "rename"
                || s_actions[sample.Action] == "write" && s_outcomes[sample.Outcome] == "prior-read";
        }

        string? symbol = HookApiObservation.SymbolFor((uint)sample.Target);
        // An unresolved target can still be part of an observed caller sequence.
        // Keep the operation without turning an unresolved target into a remote one.
        return IsChangeHook(symbol,
            mayDiffer: sample.Actor > 0 && sample.TargetActor != sample.Actor && sample.TargetActor != UnresolvedSelf,
            different: sample.TargetActor > 0 && sample.TargetActor != sample.Actor);
    }

    private static bool IsChangeHook(string? symbol, bool mayDiffer, bool different) =>
        symbol is "NtWriteVirtualMemory" or "WriteProcessMemory" or "VssDeleteSnapshots"
        || (mayDiffer && symbol is "NtSetContextThread" or "NtUnmapViewOfSection" or "NtCreateThreadEx"
            or "CreateRemoteThread" or "CreateRemoteThreadEx")
        || (different && symbol is "NtProtectVirtualMemory" or "NtMapViewOfSection");

    private bool MatchesPinned(EpisodeCheckpoint candidate)
    {
        for (int i = 0; i < PinnedSamples; i++)
        {
            EpisodeCheckpoint prior = _episodes[i];
            if (prior.Actor == candidate.Actor && prior.TargetActor == candidate.TargetActor
                && prior.Action == candidate.Action && prior.Target == candidate.Target
                && prior.RenameDestination == candidate.RenameDestination && prior.Outcome != candidate.Outcome)
            {
                return true;
            }
        }

        return false;
    }

    private void AppendCoverage(StringBuilder output)
    {
        output.Append(CultureInfo.InvariantCulture,
            $"Unverified guest loss_reported={(_loss ? 1 : 0)} order_uncertain={(_uncertainOrder ? 1 : 0)} hooks_truncated={_truncatedHooks}\n");
        if (_resumed)
        {
            output.Append("resumed=1 prior_tail_unavailable=1 actor_links_reset=1\n");
        }
    }

    internal string RenderEpisodes(int maxBytes)
    {
        int limit = Math.Clamp(maxBytes, 0, MaxEpisodeChars);
        string result = FormatEpisodes(limit, out bool omitted);
        const string Short = "trimmed=1\n";
        return omitted && result.Length == 0 && limit >= Short.Length ? Short : result;
    }

    private string FormatEpisodes(int limit, out bool omitted)
    {
        const string Header = "Episodes (samples, s=sequence) omitted=0\n";
        omitted = _episodesTrimmed;
        if (_episodes.Count == 0 || limit < Header.Length)
        {
            omitted |= _episodes.Count != 0;
            return "";
        }

        // Give changing outcomes priority as a group, without assuming that
        // separate calls address the same object or that one caused another.
        var output = new StringBuilder(Header);
        foreach (EpisodeCheckpoint sample in _episodes
            .GroupBy(static e => (e.Action, e.Target, e.Actor, e.TargetActor, e.RenameDestination))
            .OrderByDescending(static group => group.Any(IsObservedChange))
            .ThenByDescending(static group => group.Key.TargetActor > 0 && group.Key.TargetActor != group.Key.Actor)
            .ThenByDescending(static group => group.Key.Action != HookAction
                && group.Any(static e => IsChangeOperation(e)))
            .ThenByDescending(static group => group.Key.TargetActor == UnresolvedDifferent)
            .ThenByDescending(static group => group.Select(static e => e.Outcome).Distinct().Skip(1).Any())
            .ThenBy(static group => s_actions[group.Key.Action] is "process" or "read" or "read-request")
            .SelectMany(static group => group))
        {
            string operation = sample.Action == HookAction
                ? HookApiObservation.SymbolFor((uint)sample.Target) ?? "other"
                : s_actions[sample.Action] + " " + s_targets[sample.Target];
            string scope = sample.Scope == 0 ? "" : " scope=" + s_scopes[sample.Scope];
            string actor = sample.Actor == 0 ? "?" : sample.Actor.ToString(CultureInfo.InvariantCulture);
            string destination = sample.TargetActor switch
            {
                UnresolvedSelf => " self generation=?",
                UnresolvedDifferent => " different generation=?",
                > 0 => string.Create(CultureInfo.InvariantCulture, $" target=p{sample.TargetActor}"),
                _ => "",
            };
            if (sample.RenameDestination != 0)
            {
                destination = " to=" + s_targets[sample.RenameDestination];
            }

            string pair = sample.Pair == 0 ? "" : string.Create(CultureInfo.InvariantCulture, $" pair?{sample.Pair}");
            string sequence = sample.Sequence == 0 ? "" : string.Create(CultureInfo.InvariantCulture, $"/s{sample.Sequence}");
            string line = string.Create(CultureInfo.InvariantCulture,
                $"b{sample.Batch}{sequence} p{actor} {operation} {s_outcomes[sample.Outcome]}{destination}{pair}{scope}\n");
            if (output.Length + line.Length <= limit)
            {
                output.Append(line);
            }
            else
            {
                omitted = true;
            }
        }

        if (omitted)
        {
            output[Header.Length - 2] = '1';
        }

        return output.ToString();
    }
}
