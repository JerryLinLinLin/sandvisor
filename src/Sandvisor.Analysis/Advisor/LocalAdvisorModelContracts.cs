using System.Text.Json.Serialization;

namespace Sandvisor.Analysis;

/// <summary>Bounded structured prompt payload sent to an injected local LLM provider.</summary>
public sealed record LocalAdvisorModelRequest(
    int SchemaVersion,
    AdvisorMode Mode,
    string SystemInstructions,
    string StructuredContextJson,
    IReadOnlyList<string> AllowedEvidenceIds,
    int MaxResponseBytes,
    bool ContextTruncated,
    Guid Run = default,
    Guid Epoch = default);

/// <summary>Raw JSON response returned by an injected local LLM provider.</summary>
public sealed record LocalAdvisorModelResponse(string JsonContent);

/// <summary>Async local model host contract implemented by the Windows host layer (no network or shell access).</summary>
public interface ILocalAdvisorModelProvider
{
    string ProviderName { get; }

    Task<LocalAdvisorModelResponse?> GenerateAsync(
        LocalAdvisorModelRequest request,
        CancellationToken cancellationToken = default);
}

internal sealed record PromptContextDocument(
    int SchemaVersion,
    string Mode,
    int SliceCount,
    bool PartialCoverage,
    PromptTotals Totals,
    IReadOnlyList<PromptSliceRow> Slices,
    IReadOnlyList<PromptEvidenceRow> Evidence,
    IReadOnlyList<string> CandidateTechniques,
    PromptScoreSummary? ExperimentalScores,
    PromptArtifactSummary? FinalArtifacts,
    bool ContextTruncated);

internal sealed record PromptTotals(
    int ProcessStarts,
    int FileReads,
    int FileWrites,
    int Renames,
    int RegistryChanges,
    int Connections,
    int Signals,
    int SuspiciousSignals);

internal sealed record PromptSliceRow(
    int Index,
    long ElapsedMs,
    bool Partial,
    int ProcessStarts,
    int FileReads,
    int FileWrites,
    int Renames,
    int RegistryChanges,
    int Connections,
    int ApiCalls,
    int SignalCount,
    string? ExperimentalOutcome,
    double? ExperimentalReviewPreference);

internal sealed record PromptEvidenceRow(
    string Id,
    string Kind,
    int? Slice,
    string? Actor,
    string Identifier,
    int? Count,
    bool Suspicious,
    string Summary);

internal sealed record PromptScoreSummary(
    int ScoredSlices,
    int RoutineSlices,
    int ReviewSlices,
    int AbstainedSlices,
    int UnavailableSlices,
    double? PeakReviewPreference,
    int? PeakSliceIndex);

internal sealed record PromptArtifactSummary(
    int CreatedFiles,
    int ModifiedFiles,
    int RenamedOrReplacedFiles,
    int DeletedFiles,
    int RetainedVersions,
    int ReadRequests,
    int WriteRequests,
    bool Partial,
    IReadOnlyList<PromptStreamRow> InspectedStreams);

internal sealed record PromptStreamRow(
    string EvidenceId,
    string ArtifactId,
    long BytesInspected,
    long? KnownTotalLength,
    bool Truncated,
    string Signature,
    double ShannonEntropy,
    string EntropyBand,
    bool HashCoversEntireStream,
    bool? ChangedVsBaseline,
    bool? SignatureChangedVsBaseline,
    double? EntropyDeltaVsBaseline,
    bool? BaselineComparisonIncomplete);

internal sealed class ModelOutputDocument
{
    [JsonPropertyName("hypothesis")]
    public string? Hypothesis { get; init; }

    [JsonPropertyName("hypothesisEvidenceIds")]
    public string[]? HypothesisEvidenceIds { get; init; }

    [JsonPropertyName("benignAlternatives")]
    public string[]? BenignAlternatives { get; init; }

    [JsonPropertyName("facts")]
    public ModelFactItem[]? Facts { get; init; }

    [JsonPropertyName("limitations")]
    public string[]? Limitations { get; init; }
}

internal sealed class ModelFactItem
{
    [JsonPropertyName("text")]
    public string? Text { get; init; }

    [JsonPropertyName("evidenceIds")]
    public string[]? EvidenceIds { get; init; }
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    AllowDuplicateProperties = false,
    MaxDepth = 12,
    WriteIndented = false)]
[JsonSerializable(typeof(PromptContextDocument))]
[JsonSerializable(typeof(ModelOutputDocument))]
internal sealed partial class AdvisorJsonContext : JsonSerializerContext;
