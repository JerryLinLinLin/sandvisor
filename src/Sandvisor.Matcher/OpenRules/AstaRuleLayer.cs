using System.Text.Json.Serialization;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>
/// Four-layer rule pack taxonomy separating built-in behavioral tiers from administrator-imported rules.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<AstaRuleLayer>))]
public enum AstaRuleLayer
{
    Generic = 0,
    ApiHook = 1,
    Specific = 2,
    Custom = 3,
}

/// <summary>
/// Provenance boundary for telemetry observations. Defaults to <see cref="GuestReported"/> (fail-closed).
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<EventTrustLevel>))]
public enum EventTrustLevel
{
    GuestReported = 0,
    HostVerified = 1,
}

/// <summary>
/// Semantic role of a compiled rule within the detection pipeline.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<RuleRole>))]
public enum RuleRole
{
    Observation = 0,

    /// <summary>Recognizes everyday activity. Two on one axis in one process tree earn a small risk discount.</summary>
    Profile = 1,

    /// <summary>Only says what a program is or does. Never earns a discount and never affects the score.</summary>
    Descriptor = 2,
}

/// <summary>
/// Bitmask of telemetry event categories used for category-local gap propagation so bulk shedding
/// in one category (such as FileRead) never resets unrelated process, hook, or network state machines.
/// </summary>
[Flags]
public enum EventCategoryMask
{
    None = 0,
    Process = 1 << 0,
    FileRead = 1 << 1,
    FileMutation = 1 << 2,
    Registry = 1 << 3,
    Network = 1 << 4,
    ApiCall = 1 << 5,
    ApiSignal = 1 << 6,
    KernelObject = 1 << 7,
    Module = 1 << 8,
    Script = 1 << 9,
    ProcessCpu = 1 << 10,
    HostVerified = 1 << 11,
    DiskDiff = 1 << 12,
    Dns = 1 << 13,
    Wmi = 1 << 14,
    Service = 1 << 15,
    Task = 1 << 16,
    ProcessAccess = 1 << 17,
    Bits = 1 << 18,
    AllGuest = Process | FileRead | FileMutation | Registry | Network | ApiCall | ApiSignal
        | KernelObject | Module | Script | ProcessCpu | Dns | Wmi | Service | Task
        | ProcessAccess | Bits,
    All = AllGuest | HostVerified | DiskDiff,
}

/// <summary>
/// Strict evaluation priority lanes inside <see cref="AstaRuleBatchEvaluator"/>.
/// </summary>
public enum AstaEvaluationLane
{
    HostVerified = 0,
    Specific = 1,
    ApiHook = 2,
    GenericSuspicious = 3,
    GenericInfo = 4,
    Custom = 5,
}

/// <summary>
/// Optional localized presentation overrides embedded in a custom rule pack.
/// </summary>
public sealed record OpenRuleLocalizedText(
    string? Title = null,
    string? GroupTitle = null,
    string? Description = null,
    string? BenignContext = null,
    string? MaliciousContext = null);

/// <summary>
/// Public immutable descriptor for one compiled rule within an <see cref="OpenRuleSet"/>.
/// </summary>
public sealed record OpenRule(
    int Index,
    string Id,
    string Title,
    string? Description,
    string? Group,
    string? GroupTitle,
    string Severity,
    bool Enabled,
    string Event,
    AstaRuleLayer Layer,
    bool IsStateful,
    bool IsGraph,
    EventCategoryMask Categories,
    RuleRole Role = RuleRole.Observation,
    EventTrustLevel RequiredTrust = EventTrustLevel.GuestReported,
    string? PrimaryTactic = null,
    IReadOnlyList<string>? AttackIds = null,
    IReadOnlyList<RuleAxisContribution>? RadarAxes = null,
    double? BaseWeight = null,
    int HardCeiling = RuleCatalogMetadata.NoHardCeiling,
    IReadOnlyList<string>? CoversHostSignals = null,
    bool IsRedline = false,
    bool IsLowConfidenceNoise = false,
    string? BenignContext = null,
    string? MaliciousContext = null,
    IReadOnlyDictionary<string, OpenRuleLocalizedText>? I18n = null);

/// <summary>
/// Metadata descriptor for an embedded built-in or administrator-imported rule pack.
/// </summary>
public sealed record RulePackDescriptor(
    string PackId,
    AstaRuleLayer Layer,
    string Name,
    string ResourceName,
    string Sha256,
    int ActiveRuleCount,
    int TotalRuleCount,
    int EnabledGraphCount,
    bool IsBuiltIn,
    bool DefaultEnabled,
    string? Description = null);

/// <summary>
/// Enriched match emitted by <see cref="AstaRuleBatchEvaluator"/> carrying pack provenance,
/// rule layer, authoritative trust level, priority lane, and catalog metadata.
/// </summary>
public sealed record OpenMatch(
    string PackId,
    AstaRuleLayer Layer,
    OpenHit Hit,
    EventTrustLevel TrustLevel,
    RuleCatalogEntry CatalogEntry,
    AstaEvaluationLane Lane)
{
    public string RuleId => Hit.Id;

    public string GroupKey => Hit.Group ?? Hit.Id;

    public string Severity => Hit.Severity;

    public string Event => Hit.Event;

    public long Sequence => Hit.Sequence;

    public DateTimeOffset TimestampUtc => Hit.TimestampUtc;

    public int ProcessId => Hit.ProcessId;

    public bool IsHostVerified => TrustLevel == EventTrustLevel.HostVerified;
}
