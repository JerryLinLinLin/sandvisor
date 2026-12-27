using System.Text.Json.Serialization;

namespace Sandvisor.Analysis;

/// <summary>
/// Source-generated System.Text.Json serialization context for Native AOT compatibility.
/// Never uses runtime reflection.
/// </summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(ObservationSlice))]
[JsonSerializable(typeof(BehaviorSignal))]
[JsonSerializable(typeof(BehaviorScoreWeights))]
[JsonSerializable(typeof(LocalModelWeightOutput))]
[JsonSerializable(typeof(TemporalScoringInput))]
[JsonSerializable(typeof(ScoringRunSnapshot))]
[JsonSerializable(typeof(ScoringUpdate))]
[JsonSerializable(typeof(ExperimentalScoringOptions))]
public sealed partial class ScoringJsonContext : JsonSerializerContext;
