namespace Sandvisor.Analysis;

public sealed record LocalModelWeightOutput(
    double Routine, double Suspicious, double Insufficient, IReadOnlyList<FeatureFactor>? FeatureFactors = null);

public sealed record TemporalSliceFeatures(
    int Index, long DeltaMillisecondsFromPrevious, bool Partial,
    int ProcessStarts, int FileReads, int FileWrites, int Renames, int RegistryChanges, int Connections,
    int SignalCount, int SuspiciousSignalCount, int InformationalSignalCount,
    int DistinctActorCount, int DistinctRuleCodeCount, int DistinctKindCount, int DistinctTechniqueCount,
    IReadOnlyList<BehaviorSignal> Signals)
{
    public int ApiCalls { get; init; }

    /// <summary>Optional guest-reported breakdown of ApiCalls and independent hook signals.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public HookSummary? Hooks { get; init; }
}

public sealed record TemporalScoringInput(
    int ContractVersion, Guid Run, Guid Epoch, int CurrentSliceIndex, DateTimeOffset CurrentEndUtc,
    bool ContextResetBeforeCurrentSlice, bool HasPartialSliceInWindow,
    TemporalSliceFeatures CurrentSlice, IReadOnlyList<TemporalSliceFeatures> ContiguousWindow);

/// <summary>Cancellable local scoring interface wired by the host for experimental Engine B inference.</summary>
public interface ILocalBehaviorScorer
{
    string PredictorId { get; }
    ScoringBackendKind BackendKind { get; }
    ValueTask<LocalModelWeightOutput?> ScoreAsync(TemporalScoringInput input, CancellationToken cancellationToken = default);
}
