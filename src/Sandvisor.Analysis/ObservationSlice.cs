namespace Sandvisor.Analysis;

/// <summary>One immutable time window of delta counts and minimized observations, never a rolling total.</summary>
public sealed record ObservationSlice(
    Guid Run, Guid Epoch, int Index, DateTimeOffset EndUtc, bool Partial,
    int ProcessStarts, int FileReads, int FileWrites, int Renames, int RegistryChanges, int Connections,
    IReadOnlyList<BehaviorSignal> Signals)
{
    /// <summary>Hook receipts in this interval, excluding arguments and payloads.</summary>
    public int ApiCalls { get; init; }

    /// <summary>Null on legacy or ETW-only pages. Never contains raw API parameters.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public HookSummary? Hooks { get; init; }
}

/// <summary>Reference is unique within a run. Actor is an opaque process-generation alias.
/// Code is a reviewed rule or event identifier. Do not include arguments, paths, or payloads.</summary>
public sealed record BehaviorSignal(
    string Reference, string Actor, string Code, string Kind, int Count, bool Suspicious,
    IReadOnlyList<string> Techniques);
