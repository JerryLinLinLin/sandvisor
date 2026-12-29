namespace Sandvisor.Core.Detection;

/// <summary>
/// Monotonic ages of charged requests at the last committed window. Service
/// downtime is never credited as refill time. No guest clock enters this ledger.
/// </summary>
public sealed record DecisionWindow(
    IReadOnlyList<double> Ages,
    bool FinalSpent = false,
    bool HasUnchargedNovelty = false);

/// <summary>Boot-scoped numeric references into the fixed observation vocabulary.</summary>
public readonly record struct EpisodeCheckpoint(
    int Batch, long Sequence, int Actor, int Action, int Target, int Outcome, int Scope, int TargetActor, int Pair)
{
    // Absent in earlier checkpoints. Zero means no additional destination class.
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingDefault)]
    public int RenameDestination { get; init; }
}

public readonly record struct HookCountCheckpoint(
    uint Id, long Ok, long Failed, long Unknown, long Other, long Same, long Different);

/// <summary>
/// Optional service state. No raw guest strings, paths, addresses or process IDs.
/// The epoch digest is for local replay filtering only and never enters prompts.
/// </summary>
public sealed record ObservationCheckpoint(
    int Version,
    int Batch,
    int Actor,
    string? EpochDigest,
    IReadOnlyList<SequenceCheckpoint> Streams,
    IReadOnlyList<long> Totals,
    IReadOnlyList<EpisodeCheckpoint> Episodes,
    IReadOnlyList<HookCountCheckpoint> Hooks,
    int ScriptTerms = 0,
    long? GuestSequence = null,
    bool PendingSlice = false,
    WorkflowCounts? Workflows = null);

/// <summary>Optional cumulative observations. No actor links or file identities survive a restore.</summary>
public sealed record WorkflowCounts(
    long ProgramBinaryWrites,
    long UninstallValueWrites,
    long AutorunWrites,
    long ServiceWrites,
    long TaskWrites,
    long WinlogonWrites,
    long ProgramBinaryCreates = 0,
    long ProgramBinaryRenames = 0,
    long UserDataDestinations = 0,
    long OtherDestinations = 0,
    long OriginEvictions = 0,
    bool ObservedSend = false,
    bool StoreOrder = false,
    bool GeneralOrder = false,
    bool TimingConflict = false);

public sealed record SequenceCheckpoint(long Highest, IReadOnlyList<ulong> Blocks);
