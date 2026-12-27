using System.Text.Json.Serialization;

namespace Sandvisor.Analysis;

/// <summary>
/// Twelve canonical behavior radar axes covering workload profiles and threat classes.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<BehaviorCategoryAxis>))]
public enum BehaviorCategoryAxis
{
    Installer = 0,
    Updater = 1,
    Browser = 2,
    Developer = 3,
    Utility = 4,
    Office = 5,
    Stealer = 6,
    Ransomware = 7,
    Backdoor = 8,
    Miner = 9,
    Worm = 10,
    Loader = 11,
}

/// <summary>
/// Coarse evidence-backed prediction band. Missing evidence is always <see cref="Unknown"/>.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<PredictionLevel>))]
public enum PredictionLevel
{
    Unknown = 0,
    Low = 1,
    Moderate = 2,
    High = 3,
}

/// <summary>
/// Completeness state of the evaluated slice or run telemetry.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<CoverageQuality>))]
public enum CoverageQuality
{
    Empty = 0,
    Complete = 1,
    Partial = 2,
    Gapped = 3,
}

/// <summary>
/// Single immutable evidence contribution linking a prediction back to a reviewed signal.
/// </summary>
public sealed record CategoryEvidenceItem(
    int SliceIndex,
    string Actor,
    string SignalReference,
    string RuleCode,
    string Kind,
    string FeatureId,
    int Points,
    bool IsPrimary,
    bool IsStrong,
    IReadOnlyList<string> Techniques);

/// <summary>
/// Per-axis prediction with coarse level, integer radar score (0..100), linked evidence, and caveat.
/// </summary>
public sealed record AxisPrediction(
    BehaviorCategoryAxis Axis,
    PredictionLevel Level,
    int RadarScore,
    bool IsUnknown,
    bool HasDirectApprovedSignals,
    string? LeadActor,
    bool CappedByGap,
    IReadOnlyList<CategoryEvidenceItem> Evidence,
    string Caveat);

/// <summary>
/// Multi-label prediction snapshot for one observation slice or the complete run.
/// </summary>
public sealed record CategoryPredictionSnapshot(
    int SliceIndex,
    DateTimeOffset? EndUtc,
    CoverageQuality Coverage,
    bool HasGaps,
    IReadOnlyList<string> GapReasons,
    IReadOnlyList<BehaviorCategoryAxis> ActiveAxes,
    IReadOnlyList<AxisPrediction> Axes,
    int SignalsEvaluated,
    int DuplicateReferencesSkipped,
    int InvalidSignalsRejected);

/// <summary>
/// Complete versioned, evidence-linked multi-label category prediction report for a run and its slices.
/// </summary>
public sealed record CategoryPredictionReport(
    string ModelSchema,
    string ModelVersion,
    string RuleCatalogVersion,
    Guid Run,
    Guid Epoch,
    CategoryPredictionSnapshot RunSummary,
    IReadOnlyList<CategoryPredictionSnapshot> Slices);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(CategoryPredictionReport))]
[JsonSerializable(typeof(CategoryPredictionSnapshot))]
[JsonSerializable(typeof(AxisPrediction))]
[JsonSerializable(typeof(CategoryEvidenceItem))]
public sealed partial class BehaviorCategoriesJsonContext : JsonSerializerContext;
