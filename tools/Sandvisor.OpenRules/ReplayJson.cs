using System.Text.Json.Serialization;
using Sandvisor.Matcher.OpenRules;

namespace Sandvisor.OpenRules;

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    RespectRequiredConstructorParameters = true,
    RespectNullableAnnotations = true,
    AllowDuplicateProperties = false,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    MaxDepth = 4)]
[JsonSerializable(typeof(OpenEvent))]
[JsonSerializable(typeof(OpenHit))]
[JsonSerializable(typeof(ReplayMatch))]
internal sealed partial class ReplayJson : JsonSerializerContext;

internal sealed record ReplayMatch(int Source, OpenHit Hit);
