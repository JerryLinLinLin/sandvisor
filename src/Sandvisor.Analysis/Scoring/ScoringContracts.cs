using System.Text.Json.Serialization;

namespace Sandvisor.Analysis;

[JsonConverter(typeof(JsonStringEnumConverter<ExperimentalScoringMode>))]
public enum ExperimentalScoringMode
{
    Disabled = 0,
    LocalModel = 1,
    ExperimentalFeatureBaseline = 2,
}

[JsonConverter(typeof(JsonStringEnumConverter<ScoringBackendKind>))]
public enum ScoringBackendKind
{
    None = 0,
    LocalModel = 1,
    ExperimentalFeatureBaseline = 2,
}

[JsonConverter(typeof(JsonStringEnumConverter<ScoringOutcome>))]
public enum ScoringOutcome
{
    Disabled = 0,
    Unavailable = 1,
    Routine = 2,
    Suspicious = 3,
    Insufficient = 4,
}

[JsonConverter(typeof(JsonStringEnumConverter<ScoringFailureReason>))]
public enum ScoringFailureReason
{
    None = 0,
    Disabled = 1,
    ModelMissing = 2,
    ModelBackendMismatch = 3,
    ModelReturnedNull = 4,
    InvalidModelWeights = 5,
    ModelExecutionFailed = 6,
    InvalidSliceInput = 7,
}

[JsonConverter(typeof(JsonStringEnumConverter<ScoringBoundaryKind>))]
public enum ScoringBoundaryKind
{
    MissingSlices = 0,
    EpochChanged = 1,
    ScoringUnavailable = 2,
    OutOfOrderOrConflict = 3,
    NonMonotonicTimestamp = 4,
}

[JsonConverter(typeof(JsonStringEnumConverter<SliceIngestionDisposition>))]
public enum SliceIngestionDisposition
{
    Accepted = 0,
    DuplicateIgnored = 1,
    ConflictingDuplicateRejected = 2,
    OutOfOrderRejected = 3,
    NonMonotonicTimestampRejected = 4,
    InvalidSliceRejected = 5,
    RunDiscarded = 6,
}

[JsonConverter(typeof(JsonStringEnumConverter<OverallScoringAssessment>))]
public enum OverallScoringAssessment
{
    Disabled = 0,
    NoObservations = 1,
    Unavailable = 2,
    InsufficientEvidence = 3,
    CoverageIncomplete = 4,
    Routine = 5,
    ElevatedAttention = 6,
    ElevatedAttentionWithGaps = 7,
}

/// <summary>Validated [routine, suspicious, insufficient] preference weights. Not calibrated probabilities.</summary>
public readonly record struct BehaviorScoreWeights
{
    public const double SumTolerance = 1e-3;

    public double Routine { get; }
    public double Suspicious { get; }
    public double Insufficient { get; }

    /// <summary>Bounded 0..100 attention index equal to rounded <c>100 * Suspicious</c> (not a probability).</summary>
    public int SuspiciousScore => Math.Clamp((int)Math.Round(Suspicious * 100.0, MidpointRounding.AwayFromZero), 0, 100);

    public ScoringOutcome Outcome
    {
        get
        {
            if (Routine >= Suspicious && Routine >= Insufficient)
            {
                return ScoringOutcome.Routine;
            }

            return Suspicious >= Insufficient ? ScoringOutcome.Suspicious : ScoringOutcome.Insufficient;
        }
    }

    public bool IsInsufficient => Outcome == ScoringOutcome.Insufficient;

    [JsonConstructor]
    public BehaviorScoreWeights(double routine, double suspicious, double insufficient)
    {
        if (!IsValid(routine, suspicious, insufficient))
        {
            throw new ArgumentOutOfRangeException(
                nameof(routine),
                "Weights must be finite values in [0, 1] summing within 1e-3 of 1.0.");
        }

        Routine = routine;
        Suspicious = suspicious;
        Insufficient = insufficient;
    }

    public static bool TryCreate(double routine, double suspicious, double insufficient, out BehaviorScoreWeights weights)
    {
        if (!IsValid(routine, suspicious, insufficient))
        {
            weights = default;
            return false;
        }

        weights = new BehaviorScoreWeights(routine, suspicious, insufficient);
        return true;
    }

    public static bool IsValid(double routine, double suspicious, double insufficient)
    {
        if (!double.IsFinite(routine) || !double.IsFinite(suspicious) || !double.IsFinite(insufficient))
        {
            return false;
        }

        if (routine < 0.0 || routine > 1.0 || suspicious < 0.0 || suspicious > 1.0 || insufficient < 0.0 || insufficient > 1.0)
        {
            return false;
        }

        double sum = routine + suspicious + insufficient;
        return double.IsFinite(sum) && Math.Abs(sum - 1.0) <= SumTolerance;
    }
}

public sealed record ScoringEvidenceLink(
    string Reference, string Actor, string Code, string Kind, int Count, bool Suspicious,
    IReadOnlyList<string> Techniques, int SliceIndex, DateTimeOffset EndUtc);

public sealed record FeatureFactor(string Name, double Value, double Contribution);

public sealed record ScoringPoint(
    Guid Run, Guid Epoch, int SliceIndex, DateTimeOffset EndUtc, bool IsPartial,
    ScoringBackendKind BackendKind, string? PredictorId, ScoringOutcome Outcome,
    int? Score, BehaviorScoreWeights? Weights, bool IsInsufficient, bool IsGap,
    ScoringFailureReason FailureReason, int ContextSliceCount, bool ContextResetBeforeSlice,
    IReadOnlyList<ScoringEvidenceLink> EvidenceLinks, IReadOnlyList<FeatureFactor> FeatureFactors);

public sealed record ScoringPeak(
    Guid Epoch, int SliceIndex, DateTimeOffset EndUtc, int Score, BehaviorScoreWeights Weights,
    ScoringOutcome Outcome, bool IsInsufficient, bool IsPartial,
    ScoringBackendKind BackendKind, string? PredictorId, IReadOnlyList<ScoringEvidenceLink> EvidenceLinks);

public sealed record ScoringGap(
    Guid Epoch, int StartSliceIndex, int EndSliceIndex, DateTimeOffset ObservedAtUtc,
    ScoringBoundaryKind Kind, ScoringFailureReason FailureReason);

public sealed record OverallScoringSummary(
    OverallScoringAssessment Assessment, ScoringBackendKind BackendKind,
    bool IsExperimental, bool IsCalibratedProbability,
    int TotalObservedSlices, int ScoredSliceCount, int RoutineSliceCount,
    int SuspiciousSliceCount, int InsufficientSliceCount, int GapSliceCount,
    int PartialSliceCount, int EpochTransitionCount, int EvictedPointCount,
    bool HasGaps, bool HasPartialCoverage, bool HasInsufficientSlices, bool HistoryTruncated,
    int? LatestScore, int? PeakScore, DateTimeOffset? FirstObservedUtc, DateTimeOffset? LastObservedUtc);

public sealed record ScoringRunSnapshot(
    int ContractVersion, Guid Run, Guid CurrentEpoch, ExperimentalScoringMode Mode,
    ScoringBackendKind BackendKind, string? PredictorId, bool IsCalibratedProbability,
    ScoringPoint? Latest, ScoringPoint? LatestScored, ScoringPeak? Peak,
    OverallScoringSummary Overall, IReadOnlyList<ScoringPoint> Points, IReadOnlyList<ScoringGap> Gaps);

public sealed record ScoringUpdate(SliceIngestionDisposition Disposition, ScoringPoint? Point, ScoringRunSnapshot Snapshot);

/// <summary>Configuration for <see cref="ExperimentalBehaviorScoringEngine"/>. Disabled by default.</summary>
public sealed record ExperimentalScoringOptions
{
    public const int CurrentContractVersion = 1;
    public const int DefaultMaxContextSlices = 8;
    public const int DefaultMaxRetainedPoints = 256;
    public const int DefaultMaxRetainedGaps = 128;
    public const int DefaultMaxTrackedRuns = 16;
    public const int DefaultMaxEvidenceLinks = 16;

    public ExperimentalScoringMode Mode { get; init; } = ExperimentalScoringMode.Disabled;
    public int MaxContextSlices { get; init; } = DefaultMaxContextSlices;
    public int MaxRetainedPoints { get; init; } = DefaultMaxRetainedPoints;
    public int MaxRetainedGaps { get; init; } = DefaultMaxRetainedGaps;
    public int MaxTrackedRuns { get; init; } = DefaultMaxTrackedRuns;
    public int MaxEvidenceLinks { get; init; } = DefaultMaxEvidenceLinks;

    public void Validate()
    {
        if (!Enum.IsDefined(Mode))
        {
            throw new ArgumentOutOfRangeException(nameof(Mode), "Unsupported experimental scoring mode.");
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(MaxContextSlices, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxContextSlices, 32);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxRetainedPoints, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxRetainedPoints, 4096);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxRetainedGaps, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxRetainedGaps, 1024);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxTrackedRuns, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxTrackedRuns, 256);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxEvidenceLinks, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxEvidenceLinks, 64);
    }
}
