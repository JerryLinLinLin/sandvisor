using System.Globalization;
using System.Text;

namespace Sandvisor.Service.Detection;

internal sealed partial class DecisionEvidence
{
    private readonly record struct Interaction(int Peer, DateTimeOffset At);

    // Every entry belongs to an observed generation, bounded by MaxActors. The
    // counters span the retained boot, while relationship state stops at gaps.
    private readonly Dictionary<ulong, int> _generationOwners = [];
    private readonly HashSet<int> _rootTree = [];
    private readonly Dictionary<int, Interaction> _interactions = [];
    private DateTimeOffset? _firstRoot;
    private long _observations;
    private long _repeats;
    private long _backgroundRows;
    private long _backgroundRuns;
    private long _unknownRows;
    private bool _groupBackground;

    private void ClearRelevance()
    {
        _generationOwners.Clear();
        _rootTree.Clear();
        _interactions.Clear();
        _firstRoot = null;
    }

    private void IndexRelevance()
    {
        _generationOwners.Clear();
        _rootTree.Clear();
        _firstRoot = null;
        foreach (ProcessProfile profile in _processes.Values)
        {
            if (!_generationOwners.TryAdd(profile.Key, profile.Pid))
            {
                // A kernel start key reported for two PIDs cannot anchor either.
                _generationOwners[profile.Key] = 0;
            }
        }

        // Require a strictly earlier parent. Equal timestamps cannot establish
        // order. Sorting also bounds the walk for cyclic or very deep input.
        foreach ((int actor, ProcessProfile profile) in _processes.OrderBy(static item => item.Value.Start))
        {
            if (!Resolves(profile, profile.Start))
            {
                continue;
            }

            if (profile.TrackedRoot)
            {
                _firstRoot ??= profile.Start;
                _rootTree.Add(actor);
            }
            else if (_rootTree.Contains(ParentActor(profile)))
            {
                _rootTree.Add(actor);
            }
        }

        foreach ((int actor, Interaction link) in _interactions)
        {
            if (!_rootTree.Contains(link.Peer) || !Resolves(_processes[link.Peer], link.At)
                || !Resolves(_processes[actor], link.At))
            {
                _interactions.Remove(actor);
            }
        }
    }

    private bool UniqueOwner(ProcessProfile profile) => _generationOwners.GetValueOrDefault(profile.Key) == profile.Pid;

    private bool Resolves(ProcessProfile profile, DateTimeOffset at) =>
        UniqueOwner(profile) && _lifetimes.TryResolve(profile.Pid, at, out ulong key) && key == profile.Key;

    private int ParentActor(ProcessProfile child) =>
        child.ParentPid != child.Pid && _actors.TryGetValue((child.ParentPid, child.ParentKey), out int parent)
        && _processes.TryGetValue(parent, out ProcessProfile profile)
        && profile.Start < child.Start && Resolves(profile, child.Start) ? parent : 0;

    // Only called for a decoded success with a typed target and two unique
    // lifetimes. A linked service cannot bring its own contacts into scope.
    private void ObserveInteraction(int actor, int target, DateTimeOffset at)
    {
        bool callerInTree = _rootTree.Contains(actor);
        if (callerInTree == _rootTree.Contains(target))
        {
            return;
        }

        int outside = callerInTree ? target : actor;
        if (!_interactions.TryGetValue(outside, out Interaction prior) || at < prior.At)
        {
            _interactions[outside] = new(callerInTree ? actor : target, at);
        }
    }

    // Attach the label to the observation at ingestion. Later interactions do
    // not reclassify older rows, including late arrivals before the first link.
    private string Classify(int actor, DateTimeOffset at)
    {
        if (!_processes.TryGetValue(actor, out ProcessProfile profile) || !Resolves(profile, at))
        {
            return "unknown";
        }

        if (_rootTree.Contains(actor))
        {
            return profile.TrackedRoot ? "direct" : "descendant";
        }

        if (_interactions.TryGetValue(actor, out Interaction link) && at >= link.At)
        {
            return "linked";
        }

        // A pre-existing process is context only. Never infer trust or discard
        // work based on its image, template, prevalence or time since launch.
        return profile.Start < _firstRoot ? "background" : "unknown";
    }

    private void ObserveGrouping(Observation item, bool repeated)
    {
        _observations++;
        if (repeated)
        {
            _repeats++;
        }

        if (item.Relevance == "background")
        {
            _backgroundRows++;
            if (!repeated)
            {
                _backgroundRuns++;
            }
        }
        else if (item.Relevance == "unknown")
        {
            _unknownRows++;
        }
    }

    // Only interleave prior reads with successful open calls. A first read, sensitive
    // target, changed outcome, possible pair or any other event breaks the pattern.
    private static bool CanGroupBackground(Observation item, uint flags)
    {
        const uint Tlv = 0x0400;
        return item is { Relevance: "background", Actor: > 0, Pair: 0 }
            && (item is { Action: "hook/File", Target: "NtOpenFile", Outcome: "ok" } && flags is 0 or Tlv
                || item is { Action: "read", Outcome: "prior-read",
                    Target: not ("unknown" or "browser-login-store" or "user-data" or "startup" or "share") });
    }

    // Fold A B A into B A(x2) in the prompt tail, ordered by last occurrence.
    // Keep independent sequence spans and counts for each sensor. The caller has
    // already recorded the original adjacency, totals and episode before eviction.
    private bool FoldBackground(int last, Observation item, long sequence)
    {
        int prior = (last + _runs.Length - 1) % _runs.Length;
        Run other = _runs[last];
        Run same = _runs[prior];
        if (_retained < 2 || same.Batch != _batch || other.Batch != _batch
            || same.FirstSequence == 0 || other.FirstSequence == 0 || same.Count == int.MaxValue
            || same.Item != item || other.Item.Actor != item.Actor || other.Item.Action == item.Action)
        {
            return false;
        }

        _runs[prior] = other;
        _runs[last] = same with { Count = same.Count + 1, InterleavedEnd = sequence };
        return true;
    }

    private void AppendRelevance(StringBuilder output)
    {
        output.Append(CultureInfo.InvariantCulture,
            $"Unmarked scope=unknown. Background predates root. rows={_observations} repeats={_repeats}");
        output.Append(CultureInfo.InvariantCulture,
            $" background(rows/runs)={_backgroundRows}/{_backgroundRuns} unknown={_unknownRows}\n");
    }
}
