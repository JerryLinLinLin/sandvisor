namespace Sandvisor.Analysis;

/// <summary>Closed categories from the Windows sensor. Numeric values are stable on the wire.</summary>
public enum HookCategory
{
    Lifecycle, Process, File, Registry, Memory, CryptoTls, Network, Script, AntiEvasion,
    Integrity, ComWmi, Input, Service, GoRuntime, SyscallMonitor, AgentTamper,
}

/// <summary>Calls are attempts. EtwPairs counts unique compatible observations, never additional effects.</summary>
public sealed record HookActivity(string Actor, HookCategory Category, int Calls, int DistinctApis,
    int Succeeded, int Failed, int UnbackedCaller, int EtwPairs, int Signals);

/// <summary>Minimized breakdown. Unclassified and unattributed calls are disjoint.
/// Unattributed includes validated rows whose actors could not fit in the compact view.</summary>
public sealed record HookSummary(int Version, int Unclassified, int Unattributed, int UnattributedSignals,
    bool Partial, IReadOnlyList<HookActivity> Activities)
{
    public const int CurrentVersion = 1;
    public const int MaxActivities = 24;
    private static readonly System.Buffers.SearchValues<char> s_hex =
        System.Buffers.SearchValues.Create("0123456789abcdef");

    public bool IsValid(int apiCalls)
    {
        if (Version != CurrentVersion || Activities is not { Count: <= MaxActivities }
            || apiCalls is < 0 or > SliceInputValidator.MaxDeltaCount
            || Unclassified < 0 || Unattributed < 0 || UnattributedSignals is < 0 or > SliceInputValidator.MaxDeltaCount)
        {
            return false;
        }
        if (!Partial && (Unclassified != 0 || Unattributed != 0 || UnattributedSignals != 0))
        {
            return false;
        }
        long calls = (long)Unclassified + Unattributed;
        long signals = UnattributedSignals;
        var seen = new HashSet<(string, HookCategory)>();
        foreach (HookActivity row in Activities)
        {
            if (row is null || row.Actor is not { Length: 25 } || row.Actor[0] != 'P'
                || row.Actor.AsSpan(1).ContainsAnyExcept(s_hex)
                || !Enum.IsDefined(row.Category) || !seen.Add((row.Actor, row.Category))
                || row.Calls < 0 || row.Signals < 0 || (row.Calls == 0 && row.Signals == 0)
                || row.DistinctApis < (row.Calls > 0 ? 1 : 0) || row.DistinctApis > row.Calls
                || row.Succeeded < 0 || row.Failed < 0 || row.Succeeded > row.Calls - row.Failed
                || row.UnbackedCaller < 0 || row.UnbackedCaller > row.Calls
                || row.EtwPairs < 0 || row.EtwPairs > row.Calls - row.Failed || Partial && row.EtwPairs != 0)
            {
                return false;
            }
            calls += row.Calls;
            signals += row.Signals;
        }
        return calls == apiCalls && signals <= SliceInputValidator.MaxDeltaCount;
    }

    internal HookSummary Copy() => this with { Activities = Array.AsReadOnly(Activities.ToArray()) };

    internal static bool Equivalent(HookSummary? left, HookSummary? right) =>
        ReferenceEquals(left, right) || (left is not null && right is not null
            && left.Version == right.Version && left.Partial == right.Partial
            && left.Unclassified == right.Unclassified && left.Unattributed == right.Unattributed
            && left.UnattributedSignals == right.UnattributedSignals && left.Activities.SequenceEqual(right.Activities));
}
