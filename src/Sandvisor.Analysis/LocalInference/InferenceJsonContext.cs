using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sandvisor.Analysis;

internal sealed record InferenceHeader(
    int Version, Guid Session, Guid RequestId, Guid Run, Guid Epoch, string Model, string Operation);

internal sealed record InferenceRequest(
    InferenceHeader Header, TemporalScoringInput? Score, LocalAdvisorModelRequest? Advisor);

internal sealed record InferenceReply(
    InferenceHeader Header, double[]? Weights, double[]? Logits, JsonElement? Advisor);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    AllowDuplicateProperties = false,
    MaxDepth = 16,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(InferenceRequest))]
[JsonSerializable(typeof(InferenceReply))]
internal sealed partial class InferenceJsonContext : JsonSerializerContext;
