using System.Text.Json.Serialization;

namespace Sandvisor.Core.Skills;

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(SkillInstallManifest))]
internal sealed partial class SkillManifestJsonContext : JsonSerializerContext;
