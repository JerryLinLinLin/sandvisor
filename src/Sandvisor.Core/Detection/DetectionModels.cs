using System.Text.Json;
using System.Text.Json.Serialization;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Detection;

public enum AstaRuleLayer
{
    Generic = 0,
    ApiHook = 1,
    Specific = 2,
    Custom = 3,
}

public enum DetectionVerdict
{
    Unknown = 0,
    Safe = 1,
    Suspicious = 2,
    Malicious = 3,
}

public enum DetectionReportKind
{
    Final = 0,
    ForensicHoldFinal = 1,
    InterimSnapshot = 2,
}

public enum ModelProtocolKind
{
    BuiltinOffline = 0,
    GeminiDecisions = 1,
    OpenAiDecisions = 2,
    JevDecisions = 3,
    OpenAiChat = 4,
    OpenAiResponses = 5,
    AnthropicMessages = 6,
    GeminiGenerate = 7,
}

public enum ModelRoleKind
{
    LiveDecision = 0,
    AnalysisLlm = 1,
}

public enum ModelEndpointClass
{
    CloudPublic = 0,
    LoopbackLocal = 1,
    PrivateLanGateway = 2,
}

public static class DetectionRadarAxes
{
    public const string Installer = "installer";
    public const string Updater = "updater";
    public const string Browser = "browser";
    public const string Developer = "developer";
    public const string Utility = "utility";
    public const string Office = "office";

    public const string Stealer = "stealer";
    public const string Ransomware = "ransomware";
    public const string Backdoor = "backdoor";
    public const string Miner = "miner";
    public const string Worm = "worm";
    public const string Loader = "loader";

    public static readonly IReadOnlyList<string> BenignKeys =
    [
        Installer,
        Updater,
        Browser,
        Developer,
        Utility,
        Office,
    ];

    public static readonly IReadOnlyList<string> MaliciousKeys =
    [
        Stealer,
        Ransomware,
        Backdoor,
        Miner,
        Worm,
        Loader,
    ];
}

// ---------- Detection Analysis & Report IPC DTOs ----------

public sealed record DetectionRadarAxisDto(
    string AxisKey,
    int Score,
    bool IsStrongFloorActive = false,
    int? RuleScore = null,
    double? ModelProbability = null,
    int? ModelSliceIndex = null,
    IReadOnlyList<string>? RuleIds = null);

/// <summary>
/// An accepted behavior answer before host policy. Missing categories have no dictionary
/// entry. The local comparison key excludes credentials and must never enter a prompt.
/// </summary>
public sealed record JuliusEstimateDto(
    [property: JsonRequired] double Safety,
    [property: JsonRequired] double Confidence,
    [property: JsonRequired] string ComparisonKey,
    [property: JsonRequired] IReadOnlyDictionary<string, double> Probabilities,
    bool LimitedCoverage = false);

public sealed record DetectionAnalysisRequest(
    string SandboxId,
    int? BootSeq = null,
    int MaxSlices = 512,
    int MaxFindings = 512);

public sealed record DetectionSliceDriverDto(
    string RuleId,
    AstaRuleLayer Layer,
    TelemetrySignalSeverity Severity,
    double WeightDelta,
    string? Title = null);

public sealed record DetectionSliceDto(
    int SliceIndex,
    DateTimeOffset StartUtc,
    DateTimeOffset EndUtc,
    double ActiveElapsedSec,
    int SafetyScore,
    int SafetyDelta,
    bool IsPartial,
    string? GapReason,
    string Source,
    IReadOnlyList<DetectionSliceDriverDto>? Drivers = null,
    JuliusEstimateDto? ModelEstimate = null);

public static class DetectionTreeGroups
{
    // A PID-only group has no verified process instance or connection to a tracked root.
    public static string Unresolved(int bootSeq, int pid) =>
        FormattableString.Invariant($"tree:{bootSeq}:pid{pid}");
}

public sealed record DetectionFindingDto(
    string FindingId,
    int BootSeq,
    AstaRuleLayer Layer,
    string RuleId,
    string GroupKey,
    string ExecutionTreeGroup,
    TelemetrySignalSeverity Severity,
    TelemetryTrustLevel TrustLevel,
    string Title,
    string? Detail,
    IReadOnlyList<string> AttckIds,
    int Occurrences,
    DateTimeOffset FirstUtc,
    DateTimeOffset LastUtc,
    string? LeadActor,
    int LeadPid,
    bool IsStrong = false,
    IReadOnlyList<string>? EvidenceSummaries = null);

public sealed record DetectionAttckHitDto(
    string TechniqueId,
    string? Tactic,
    TelemetrySignalSeverity MaxSeverity,
    int FindingCount,
    IReadOnlyList<string> FindingIds);

public sealed record DetectionAnalysisResponse(
    string SandboxId,
    int BootSeq,
    long AnalysisRevision,
    bool HasData,
    bool IsLegacyUnscored,
    int? CurrentSafetyScore,
    int? LowestSafetyScore,
    double LowestSafetyScoreElapsedSec,
    DetectionVerdict Verdict,
    int HardCeiling,
    bool HasCoverageGap,
    string? CoverageGapReason,
    double ActiveElapsedSec,
    IReadOnlyList<DetectionRadarAxisDto> BenignRadarAxes,
    IReadOnlyList<DetectionRadarAxisDto> MaliciousRadarAxes,
    IReadOnlyList<DetectionAttckHitDto> AttckHits,
    IReadOnlyList<DetectionSliceDto> Slices,
    IReadOnlyList<DetectionFindingDto> Findings,
    string ActiveDecisionModelName,
    bool IsUsingOfflineBaseline,
    int DecisionCallsUsed = 0,
    int DecisionCallBudget = 24,
    IReadOnlyList<DecisionAuditEntry>? DecisionAudit = null,
    LaunchFileEvidence? LaunchFile = null,
    LaunchDecisionEvidence? LaunchDecision = null,
    LaunchConsumptionEvidence? LaunchConsumption = null);

/// <summary>Guest observations of a delivered path. No observation proves execution of the host bytes.</summary>
public enum LaunchConsumptionState
{
    Unobserved,
    Read,
    ImageStart,
    Changed,
    Ambiguous,
    Incomplete,
}

public sealed record LaunchConsumptionEvidence(
    LaunchConsumptionState State,
    int? Actor = null,
    bool? StartedBeforeDelivery = null,
    bool HashMatched = false);

/// <summary>Provider estimate from the copied image metadata alone, independent of runtime evidence.</summary>
public sealed record LaunchDecisionEvidence(double SafetyScore, double Confidence,
    IReadOnlyList<LaunchRoleEstimate>? Roles = null);

/// <summary>Live, bounded diagnostics. A prepared input does not establish that a provider was called.</summary>
public sealed record DecisionAuditEntry(
    int SliceIndex,
    int RuleSafety,
    int HardCeiling,
    string? Trigger,
    string? PreparedInput,
    int CombinedSafety,
    string Source,
    double? ModelSafety,
    double ModelConfidence,
    double ModelWeight,
    JuliusModelAnswer? Answer = null,
    bool FileHintOmitted = false);

public enum LaunchImageKind
{
    Unknown,
    PeX86,
    PeX64,
    PeArm64,
    PeOther,
    ScriptNameHint,
}

public enum LaunchSignature
{
    Unknown,
    ConfirmedUnsigned,
    VerifiedOffline,
    Unverified,
}

public sealed record LaunchFileEvidence(
    LaunchImageKind ImageKind,
    LaunchSignature Signature,
    long SizeBytes,
    string Sha256,
    bool InstallerNameHint,
    LaunchContainerEvidence? Container = null,
    LaunchStaticEvidence? StaticEvidence = null);

public sealed record DetectionReportRequest(
    string SandboxId,
    int? BootSeq = null,
    long? ReportId = null,
    bool ForceRefresh = false,
    string? LanguageCode = null,
    string? ModelProfileId = null);

public sealed record DetectionReportKpiDto(
    int FinalSafetyScore,
    int LowestSafetyScore,
    double LowestSafetyScoreElapsedSec,
    double ActiveElapsedSec,
    int ProcessCount,
    int ArtifactCount,
    int FindingCount,
    int HighCriticalFindingCount,
    int AttckTechniqueCount,
    int BlockedNetworkCount,
    int PersistenceCount,
    bool HasOfflineScan,
    bool IsForensicHold);

public sealed record DetectionReportSectionDto(
    string Heading,
    string Body,
    IReadOnlyList<string>? CitedFindingIds = null);

public sealed record DetectionReportDto(
    long ReportId,
    int BootSeq,
    DateTimeOffset GeneratedUtc,
    DetectionReportKind ReportKind,
    bool IsInterim,
    bool IsStaleAfterOfflineScan,
    string? ModelProfileId,
    string ModelDisplayName,
    bool IsDeterministicFallback,
    string? FallbackReason,
    int FinalSafetyScore,
    int LowestSafetyScore,
    DetectionVerdict Verdict,
    DetectionReportKpiDto Kpi,
    string ExecutiveSummary,
    IReadOnlyList<DetectionReportSectionDto> Sections,
    IReadOnlyList<string> SummaryParagraphs,
    IReadOnlyList<string> CitedFindingIds,
    IReadOnlyList<string>? RecommendedActions = null);

public sealed record DetectionReportResponse(
    string SandboxId,
    long ReportRevision,
    bool HasReport,
    bool CanGenerateInterim,
    int CooldownRemainingSeconds,
    bool IsGenerationInProgress,
    DetectionReportDto? LatestReport,
    IReadOnlyList<DetectionReportDto>? History = null);

// ---------- Rule Pack Management IPC DTOs ----------

public sealed record RulePackInfo(
    string PackId,
    string Name,
    AstaRuleLayer Layer,
    bool IsBuiltIn,
    bool IsEnabled,
    int RuleCount,
    int GraphRuleCount,
    string? Description = null,
    string? Version = null,
    DateTimeOffset? ImportedUtc = null,
    string? PreviewJson = null);

public sealed record ListRulePacksResponse(
    IReadOnlyList<RulePackInfo> Packs,
    int MaxCustomPacks = 4,
    int MaxTotalCustomGraphRules = 64);

public sealed record ToggleRulePackRequest(
    string PackId,
    bool Enabled);

public sealed record ImportCustomRulePackRequest(
    string SourceFilePath,
    string? DisplayName = null);

public sealed record DeleteCustomRulePackRequest(
    string PackId);

// ---------- Model Profile & Per-SID AI Preferences DTOs ----------

public sealed record ModelProfileRecord(
    string ProfileId,
    string DisplayName,
    ModelRoleKind Role,
    ModelProtocolKind Protocol,
    string BaseUrl,
    string ModelId,
    string? ApiKey = null,
    bool AllowPrivateLanGateway = false,
    int TimeoutSeconds = 0,
    int MaxTokens = 0,
    DateTimeOffset? UpdatedUtc = null)
{
    public ModelProfileSummaryDto ToSummary(bool isBuiltIn = false) =>
        new(
            ProfileId,
            DisplayName,
            Role,
            Protocol,
            BaseUrl,
            ModelId,
            HasApiKey: !string.IsNullOrWhiteSpace(ApiKey),
            MaskedApiKey: MaskApiKey(ApiKey),
            AllowPrivateLanGateway: AllowPrivateLanGateway,
            TimeoutSeconds: TimeoutSeconds,
            MaxTokens: MaxTokens,
            IsBuiltIn: isBuiltIn,
            UpdatedUtc: UpdatedUtc);

    public static string? MaskApiKey(string? apiKey)
    {
        if (string.IsNullOrWhiteSpace(apiKey))
        {
            return null;
        }

        string trimmed = apiKey.Trim();
        if (trimmed.Length <= 8)
        {
            return "••••";
        }

        return string.Concat(trimmed.AsSpan(0, 4), "••••", trimmed.AsSpan(trimmed.Length - 4));
    }
}

public sealed record ModelProfileSummaryDto(
    string ProfileId,
    string DisplayName,
    ModelRoleKind Role,
    ModelProtocolKind Protocol,
    string BaseUrl,
    string ModelId,
    bool HasApiKey,
    string? MaskedApiKey,
    bool AllowPrivateLanGateway,
    int TimeoutSeconds,
    int MaxTokens,
    bool IsBuiltIn = false,
    DateTimeOffset? UpdatedUtc = null);

public sealed record ListModelProfilesResponse(
    IReadOnlyList<ModelProfileSummaryDto> Profiles);

public sealed record SaveModelProfileRequest(
    string? ProfileId,
    string DisplayName,
    ModelRoleKind Role,
    ModelProtocolKind Protocol,
    string BaseUrl,
    string ModelId,
    string? ApiKey = null,
    bool ClearApiKey = false,
    bool AllowPrivateLanGateway = false,
    int TimeoutSeconds = 0,
    int MaxTokens = 0);

public sealed record DeleteModelProfileRequest(
    string ProfileId);

public sealed record TestModelConnectionRequest(
    string? ProfileId = null,
    ModelRoleKind Role = ModelRoleKind.LiveDecision,
    ModelProtocolKind Protocol = ModelProtocolKind.BuiltinOffline,
    string? BaseUrl = null,
    string? ModelId = null,
    string? ApiKey = null,
    bool AllowPrivateLanGateway = false,
    string? ProxyUrlOverride = null);

public sealed record TestModelConnectionResponse(
    bool Success,
    int LatencyMs,
    string? DiagnosticMessage = null,
    int? HttpStatusCode = null,
    string? ResolvedEndpoint = null);

public sealed record UserAiPreferences(
    string? ActiveDecisionModelProfileId = null,
    string? ActiveAnalysisModelProfileId = null,
    bool StrictRedaction = true,
    string? ModelProxyUrl = null,
    bool AllowPrivateLanProxy = false)
{
    public UserAiPreferencesDto ToDto() =>
        new(
            ActiveDecisionModelProfileId,
            ActiveAnalysisModelProfileId,
            StrictRedaction,
            ModelProxyUrl);
}

public sealed record UserAiPreferencesDto(
    string? ActiveDecisionModelProfileId,
    string? ActiveAnalysisModelProfileId,
    bool StrictRedaction,
    string? ModelProxyUrl);

public sealed record SaveUserAiPreferencesRequest(
    string? ActiveDecisionModelProfileId,
    string? ActiveAnalysisModelProfileId,
    bool StrictRedaction = true,
    string? ModelProxyUrl = null);

public sealed record ModelCredentialVaultDocument(
    int SchemaVersion,
    UserAiPreferences Preferences,
    IReadOnlyList<ModelProfileRecord> Profiles);

// ---------- Julius Scoring & Dual Radar Domain Models ----------

public sealed record JuliusFindingInput(
    string RuleId,
    string GroupKey,
    string ExecutionTreeGroup,
    AstaRuleLayer Layer,
    TelemetrySignalSeverity Severity,
    TelemetryTrustLevel TrustLevel,
    int Occurrences = 1,
    bool IsStrong = false,
    bool IsIrreversibleCeiling30 = false,
    bool IsIrreversibleCeiling45 = false,
    bool IsCrossProcess = false,
    IReadOnlyList<string>? AttckIds = null,
    IReadOnlyList<string>? BenignAxes = null,
    IReadOnlyList<string>? MaliciousAxes = null,
    string? Title = null,
    double? MaxBaseWeight = null);

public sealed record JuliusSliceInput(
    int SliceIndex,
    DateTimeOffset StartUtc,
    DateTimeOffset EndUtc,
    double ActiveDeltaSeconds,
    bool IsActiveSlice,
    bool IsCriticalPartial,
    bool IsPartial,
    string? GapReason,
    IReadOnlyList<JuliusFindingInput> Findings,
    int CumulativeBenignFeatureCount = 0,
    int ProcessCount = 0,
    int FileMutationCount = 0,
    int RegistryPersistenceCount = 0,
    int NetworkExternalCount = 0,
    int BlockedNetworkCount = 0,
    int ApiSuspiciousCount = 0,
    int SignalHighCriticalCount = 0,
    bool HasHostVerifiedTamper = false,
    bool IsFinalEvaluation = false,
    bool? HasNovelEvidence = null,
    double? SecondsSinceDispatch = null,
    bool PriorEstimateExpired = false);

public sealed record JuliusStateSnapshot(
    int BootSeq = 1,
    double ActiveElapsedSec = 0.0,
    double PersistRisk = 0.0,
    double BurstRisk = 0.0,
    int HardCeiling = 100,
    bool BenignDiscountApplied = false,
    bool IrreversibleRedPeakHit = false,
    int LowestSafetyScore = 100,
    double LowestSafetyScoreElapsedSec = 0.0,
    double? LastModelScore = null,
    double? LastModelConf = null,
    int? LastModelSliceIndex = null,
    double? LastDecisionRequestElapsedSec = null,
    int DecisionCallsUsed = 0,
    int LastSafetyScore = 100,
    bool HasSpecificOrApiOrHostSuspiciousHit = false,
    IReadOnlyDictionary<string, int>? GroupHitCounts = null,
    IReadOnlyDictionary<string, double>? CustomGroupWeightTotals = null,
    IReadOnlyDictionary<string, double>? AstaBenignRadar = null,
    IReadOnlyDictionary<string, double>? AstaMaliciousRadar = null,
    IReadOnlyList<string>? StrongMaliciousAxes = null,
    IReadOnlyList<DetectionRadarAxisDto>? CurrentBenignRadar = null,
    IReadOnlyList<DetectionRadarAxisDto>? CurrentMaliciousRadar = null,
    bool HasUsedFirstCriticalBypass = false,
    IReadOnlyDictionary<string, double>? ObservedRadarRuleAxisBoosts = null,
    DecisionWindow? Window = null,
    ObservationCheckpoint? Checkpoint = null);

public sealed record JuliusModelAnswer(
    double BenignProbability,
    double LowRiskProbability,
    double SuspiciousProbability,
    double MaliciousProbability,
    IReadOnlyDictionary<string, double> BenignAxisProbabilities,
    IReadOnlyDictionary<string, double> MaliciousAxisProbabilities,
    IReadOnlyDictionary<string, double>? BehaviorProbabilities = null);

public sealed record JuliusDecisionResult(
    JuliusStateSnapshot State,
    DetectionSliceDto Slice,
    int DeterministicScore,
    double? ModelScore,
    double EffectiveModelConfidence,
    double EffectiveLambda,
    bool ShouldInvokeDecisionModel,
    string? ModelTriggerReason,
    bool IsReservedBudgetTrigger,
    IReadOnlyList<DetectionRadarAxisDto> BenignRadarAxes,
    IReadOnlyList<DetectionRadarAxisDto> MaliciousRadarAxes);

public sealed record JuliusBackfillSliceRecord(
    int SliceIndex,
    int DeterministicScore,
    int HardCeiling,
    bool IsCriticalPartial,
    bool HadAnyAstaSuspicious,
    bool HadSpecificApiOrHostSuspicious,
    DetectionSliceDto OriginalSlice,
    bool IsFinalEvaluation = false,
    double? HostElapsedSeconds = null);

public sealed record JuliusBackfillResult(
    JuliusStateSnapshot UpdatedState,
    IReadOnlyList<DetectionSliceDto> UpdatedSlices);

// ---------- Nero Report Engine Domain Models ----------

public sealed record NeroProcessHighlight(
    int ProcessId,
    string ImageStem,
    int Depth,
    bool IsAlive,
    int? ExitCode = null,
    int SignalCount = 0);

public sealed record NeroArtifactHighlight(
    string FileNameStem,
    string InitialAction,
    long SizeBytes,
    string? Sha256Prefix = null,
    double? ShannonEntropy = null,
    bool IsFromDiskScan = false,
    string? ArtifactKind = null,
    bool IsMetadataOnly = true,
    bool SizeKnown = false,
    string? ObservedPrefix = null,
    bool? MatchesTemplateHash = null,
    string? OriginalPrefix = null,
    long? OriginalSizeBytes = null,
    double? EntropyDelta = null);

public sealed record NeroNetworkHighlight(
    string Protocol,
    ushort RemotePort,
    bool IsBlocked,
    string? SanitizedDestination = null,
    int ConnectionCount = 1);

public sealed record NeroReportInput(
    string SandboxId,
    string SandboxName,
    int BootSeq,
    DetectionReportKind ReportKind,
    string LanguageCode,
    bool StrictRedaction,
    int FinalSafetyScore,
    int LowestSafetyScore,
    double LowestSafetyScoreElapsedSec,
    DetectionVerdict Verdict,
    int HardCeiling,
    double ActiveElapsedSec,
    bool HasCoverageGap,
    string? CoverageGapReason,
    IReadOnlyList<DetectionRadarAxisDto> BenignRadarAxes,
    IReadOnlyList<DetectionRadarAxisDto> MaliciousRadarAxes,
    DetectionReportKpiDto Kpi,
    IReadOnlyList<DetectionFindingDto> Findings,
    IReadOnlyList<DetectionAttckHitDto> AttckHits,
    IReadOnlyList<NeroProcessHighlight>? ProcessHighlights = null,
    IReadOnlyList<NeroArtifactHighlight>? ArtifactHighlights = null,
    IReadOnlyList<NeroNetworkHighlight>? NetworkHighlights = null,
    IReadOnlyList<DetectionSliceDto>? RecentSlices = null,
    bool ArtifactSampleIncomplete = false,
    LaunchFileEvidence? DeliveredFile = null,
    LaunchDecisionEvidence? FileAssessment = null,
    LaunchConsumptionState? FileAccess = null);

public sealed record NeroReportOutput(
    string ExecutiveSummary,
    IReadOnlyList<DetectionReportSectionDto> Sections,
    IReadOnlyList<string> SummaryParagraphs,
    IReadOnlyList<string> CitedFindingIds,
    IReadOnlyList<string> RecommendedActions,
    int FinalSafetyScore,
    int LowestSafetyScore,
    DetectionVerdict Verdict,
    bool IsDeterministicFallback,
    string? FallbackReason,
    string ModelDisplayName,
    string? ModelProfileId);

// ---------- Internal Source-Generated Wire DTOs for All 7 Model Protocols ----------

internal sealed record DecisionQuestionSpec(
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("instructions")] string Instructions,
    [property: JsonPropertyName("criteria")] IReadOnlyDictionary<string, string>? Criteria = null);

internal sealed record OpenAiDecisionChoiceSpec(
    [property: JsonPropertyName("value")] string Value,
    [property: JsonPropertyName("description")] string? Description = null);

internal sealed record OpenAiDecisionQuestionSpec(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("instructions")] string Instructions,
    [property: JsonPropertyName("choices")] IReadOnlyList<OpenAiDecisionChoiceSpec>? Choices = null);

internal sealed record GeminiDecisionsRequestWire(
    [property: JsonPropertyName("model")] string Model,
    [property: JsonPropertyName("input")] string Input,
    [property: JsonPropertyName("questions")] IReadOnlyDictionary<string, DecisionQuestionSpec> Questions);

internal sealed record OpenAiDecisionsRequestWire(
    [property: JsonPropertyName("model")] string Model,
    [property: JsonPropertyName("input")] string Input,
    [property: JsonPropertyName("prompt_cache_key")] string PromptCacheKey,
    [property: JsonPropertyName("questions")] IReadOnlyList<OpenAiDecisionQuestionSpec> Questions);

internal sealed record JevSystemOneRequestWire(
    [property: JsonPropertyName("model")] string Model,
    [property: JsonPropertyName("state")] string State,
    [property: JsonPropertyName("questions")] IReadOnlyDictionary<string, DecisionQuestionSpec> Questions);

internal sealed record OpenAiChatMessageWire(
    [property: JsonPropertyName("role")] string Role,
    [property: JsonPropertyName("content")] string Content);

internal sealed record OpenAiJsonSchemaSpecWire(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("strict")] bool Strict,
    [property: JsonPropertyName("schema")] JsonElement Schema);

internal sealed record OpenAiResponseFormatWire(
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("json_schema")] OpenAiJsonSchemaSpecWire? JsonSchema = null);

internal sealed record OpenAiChatRequestWire(
    [property: JsonPropertyName("model")] string Model,
    [property: JsonPropertyName("messages")] IReadOnlyList<OpenAiChatMessageWire> Messages,
    [property: JsonPropertyName("max_tokens")] int? MaxTokens = null,
    [property: JsonPropertyName("max_completion_tokens")] int? MaxCompletionTokens = null,
    [property: JsonPropertyName("temperature")] double? Temperature = null,
    [property: JsonPropertyName("response_format")] OpenAiResponseFormatWire? ResponseFormat = null);

internal sealed record OpenAiResponsesFormatSpecWire(
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("strict")] bool Strict,
    [property: JsonPropertyName("schema")] JsonElement Schema);

internal sealed record OpenAiResponsesTextConfigWire(
    [property: JsonPropertyName("format")] OpenAiResponsesFormatSpecWire Format);

internal sealed record OpenAiResponsesRequestWire(
    [property: JsonPropertyName("model")] string Model,
    [property: JsonPropertyName("instructions")] string Instructions,
    [property: JsonPropertyName("input")] string Input,
    [property: JsonPropertyName("max_output_tokens")] int MaxOutputTokens,
    [property: JsonPropertyName("text")] OpenAiResponsesTextConfigWire? Text = null);

internal sealed record AnthropicMessageWire(
    [property: JsonPropertyName("role")] string Role,
    [property: JsonPropertyName("content")] string Content);

internal sealed record AnthropicOutputFormatWire(
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("schema")] JsonElement Schema);

internal sealed record AnthropicOutputConfigWire(
    [property: JsonPropertyName("format")] AnthropicOutputFormatWire Format);

internal sealed record AnthropicToolWire(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("description")] string Description,
    [property: JsonPropertyName("input_schema")] JsonElement InputSchema);

internal sealed record AnthropicToolChoiceWire(
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("name")] string Name);

internal sealed record AnthropicMessagesRequestWire(
    [property: JsonPropertyName("model")] string Model,
    [property: JsonPropertyName("max_tokens")] int MaxTokens,
    [property: JsonPropertyName("system")] string System,
    [property: JsonPropertyName("messages")] IReadOnlyList<AnthropicMessageWire> Messages,
    [property: JsonPropertyName("output_config")] AnthropicOutputConfigWire? OutputConfig = null,
    [property: JsonPropertyName("tools")] IReadOnlyList<AnthropicToolWire>? Tools = null,
    [property: JsonPropertyName("tool_choice")] AnthropicToolChoiceWire? ToolChoice = null);

internal sealed record GeminiTextPartWire(
    [property: JsonPropertyName("text")] string Text);

internal sealed record GeminiContentWire(
    [property: JsonPropertyName("role")] string? Role,
    [property: JsonPropertyName("parts")] IReadOnlyList<GeminiTextPartWire> Parts);

internal sealed record GeminiGenerationConfigWire(
    [property: JsonPropertyName("maxOutputTokens")] int MaxOutputTokens,
    [property: JsonPropertyName("responseMimeType")] string? ResponseMimeType = null,
    [property: JsonPropertyName("responseJsonSchema")] JsonElement? ResponseJsonSchema = null);

internal sealed record GeminiGenerateContentRequestWire(
    [property: JsonPropertyName("systemInstruction")] GeminiContentWire? SystemInstruction,
    [property: JsonPropertyName("contents")] IReadOnlyList<GeminiContentWire> Contents,
    [property: JsonPropertyName("generationConfig")] GeminiGenerationConfigWire GenerationConfig);

internal sealed record NeroRedactedTelemetryWire(
    [property: JsonPropertyName("sandbox_name")] string SandboxName,
    [property: JsonPropertyName("report_kind")] string ReportKind,
    [property: JsonPropertyName("host_authoritative_score")] int HostAuthoritativeScore,
    [property: JsonPropertyName("lowest_safety_score")] int LowestSafetyScore,
    [property: JsonPropertyName("lowest_score_elapsed_sec")] double LowestScoreElapsedSec,
    [property: JsonPropertyName("host_authoritative_verdict")] string HostAuthoritativeVerdict,
    [property: JsonPropertyName("hard_ceiling")] int HardCeiling,
    [property: JsonPropertyName("active_elapsed_sec")] double ActiveElapsedSec,
    [property: JsonPropertyName("has_coverage_gap")] bool HasCoverageGap,
    [property: JsonPropertyName("coverage_gap_reason")] string? CoverageGapReason,
    [property: JsonPropertyName("kpi")] DetectionReportKpiDto Kpi,
    [property: JsonPropertyName("benign_radar")] IReadOnlyList<DetectionRadarAxisDto> BenignRadar,
    [property: JsonPropertyName("malicious_radar")] IReadOnlyList<DetectionRadarAxisDto> MaliciousRadar,
    [property: JsonPropertyName("attck_hits")] IReadOnlyList<NeroRedactedAttckWire> AttckHits,
    [property: JsonPropertyName("findings")] IReadOnlyList<NeroRedactedFindingWire> Findings,
    [property: JsonPropertyName("processes")] IReadOnlyList<NeroRedactedProcessWire> Processes,
    [property: JsonPropertyName("artifacts")] IReadOnlyList<NeroRedactedArtifactWire> Artifacts,
    [property: JsonPropertyName("network")] IReadOnlyList<NeroRedactedNetworkWire> Network,
    [property: JsonPropertyName("recent_slices")] IReadOnlyList<NeroRedactedSliceWire>? RecentSlices = null,
    [property: JsonPropertyName("artifact_sample_incomplete")] bool ArtifactSampleIncomplete = false,
    [property: JsonPropertyName("file_hypothesis")] string? FileHypothesis = null);

internal sealed record NeroRedactedAttckWire(
    [property: JsonPropertyName("technique_id")] string TechniqueId,
    [property: JsonPropertyName("tactic")] string? Tactic,
    [property: JsonPropertyName("max_severity")] string MaxSeverity,
    [property: JsonPropertyName("finding_count")] int FindingCount);

internal sealed record NeroRedactedFindingWire(
    [property: JsonPropertyName("finding_id")] string FindingId,
    [property: JsonPropertyName("layer")] string Layer,
    [property: JsonPropertyName("rule_id")] string RuleId,
    [property: JsonPropertyName("severity")] string Severity,
    [property: JsonPropertyName("trust_level")] string TrustLevel,
    [property: JsonPropertyName("title")] string Title,
    [property: JsonPropertyName("detail")] string? Detail,
    [property: JsonPropertyName("occurrences")] int Occurrences,
    [property: JsonPropertyName("lead_actor")] string? LeadActor,
    [property: JsonPropertyName("attck_ids")] IReadOnlyList<string> AttckIds,
    [property: JsonPropertyName("first_order")] int? FirstOrder = null,
    [property: JsonPropertyName("last_order")] int? LastOrder = null,
    [property: JsonPropertyName("actor_link")] string? ActorLink = null);

internal sealed record NeroRedactedProcessWire(
    [property: JsonPropertyName("pid")] int Pid,
    [property: JsonPropertyName("image_stem")] string ImageStem,
    [property: JsonPropertyName("depth")] int Depth,
    [property: JsonPropertyName("is_alive")] bool IsAlive,
    [property: JsonPropertyName("signal_count")] int SignalCount);

internal sealed record NeroRedactedArtifactWire(
    [property: JsonPropertyName("file_stem")] string FileStem,
    [property: JsonPropertyName("action")] string Action,
    [property: JsonPropertyName("size_bytes")] long SizeBytes,
    [property: JsonPropertyName("shannon_entropy")] double? ShannonEntropy,
    [property: JsonPropertyName("from_disk_scan")] bool FromDiskScan,
    [property: JsonPropertyName("artifact_kind")] string? ArtifactKind = null,
    [property: JsonPropertyName("metadata_only")] bool IsMetadataOnly = true,
    [property: JsonPropertyName("size_known")] bool SizeKnown = false,
    [property: JsonPropertyName("observed_prefix")] string? ObservedPrefix = null,
    [property: JsonPropertyName("template_comparison")] string TemplateComparison = "unavailable",
    [property: JsonPropertyName("original_prefix")] string? OriginalPrefix = null,
    [property: JsonPropertyName("original_size_bytes")] long? OriginalSizeBytes = null,
    [property: JsonPropertyName("entropy_delta")] double? EntropyDelta = null);

internal sealed record NeroRedactedNetworkWire(
    [property: JsonPropertyName("protocol")] string Protocol,
    [property: JsonPropertyName("port")] ushort Port,
    [property: JsonPropertyName("is_blocked")] bool IsBlocked,
    [property: JsonPropertyName("destination")] string? Destination,
    [property: JsonPropertyName("count")] int Count);

internal sealed record NeroLlmSectionWire(
    [property: JsonPropertyName("heading")] string? Heading,
    [property: JsonPropertyName("body")] string? Body,
    [property: JsonPropertyName("cited_finding_ids")] IReadOnlyList<string>? CitedFindingIds = null);

internal sealed record NeroLlmResponseWire(
    [property: JsonPropertyName("executive_summary")] string? ExecutiveSummary,
    [property: JsonPropertyName("sections")] IReadOnlyList<NeroLlmSectionWire>? Sections = null,
    [property: JsonPropertyName("cited_finding_ids")] IReadOnlyList<string>? CitedFindingIds = null,
    [property: JsonPropertyName("recommended_actions")] IReadOnlyList<string>? RecommendedActions = null);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(AstaRuleLayer))]
[JsonSerializable(typeof(DetectionVerdict))]
[JsonSerializable(typeof(DetectionReportKind))]
[JsonSerializable(typeof(ModelProtocolKind))]
[JsonSerializable(typeof(ModelRoleKind))]
[JsonSerializable(typeof(ModelEndpointClass))]
[JsonSerializable(typeof(DetectionRadarAxisDto))]
[JsonSerializable(typeof(IReadOnlyList<DetectionRadarAxisDto>))]
[JsonSerializable(typeof(DetectionAnalysisRequest))]
[JsonSerializable(typeof(DetectionSliceDriverDto))]
[JsonSerializable(typeof(IReadOnlyList<DetectionSliceDriverDto>))]
[JsonSerializable(typeof(DetectionSliceDto))]
[JsonSerializable(typeof(JuliusEstimateDto))]
[JsonSerializable(typeof(IReadOnlyList<DetectionSliceDto>))]
[JsonSerializable(typeof(DetectionFindingDto))]
[JsonSerializable(typeof(IReadOnlyList<DetectionFindingDto>))]
[JsonSerializable(typeof(DetectionAttckHitDto))]
[JsonSerializable(typeof(IReadOnlyList<DetectionAttckHitDto>))]
[JsonSerializable(typeof(DetectionAnalysisResponse))]
[JsonSerializable(typeof(DetectionReportRequest))]
[JsonSerializable(typeof(DetectionReportKpiDto))]
[JsonSerializable(typeof(DetectionReportSectionDto))]
[JsonSerializable(typeof(IReadOnlyList<DetectionReportSectionDto>))]
[JsonSerializable(typeof(DetectionReportDto))]
[JsonSerializable(typeof(IReadOnlyList<DetectionReportDto>))]
[JsonSerializable(typeof(DetectionReportResponse))]
[JsonSerializable(typeof(RulePackInfo))]
[JsonSerializable(typeof(IReadOnlyList<RulePackInfo>))]
[JsonSerializable(typeof(ListRulePacksResponse))]
[JsonSerializable(typeof(ToggleRulePackRequest))]
[JsonSerializable(typeof(ImportCustomRulePackRequest))]
[JsonSerializable(typeof(DeleteCustomRulePackRequest))]
[JsonSerializable(typeof(ModelProfileRecord))]
[JsonSerializable(typeof(IReadOnlyList<ModelProfileRecord>))]
[JsonSerializable(typeof(ModelProfileSummaryDto))]
[JsonSerializable(typeof(IReadOnlyList<ModelProfileSummaryDto>))]
[JsonSerializable(typeof(ListModelProfilesResponse))]
[JsonSerializable(typeof(SaveModelProfileRequest))]
[JsonSerializable(typeof(DeleteModelProfileRequest))]
[JsonSerializable(typeof(TestModelConnectionRequest))]
[JsonSerializable(typeof(TestModelConnectionResponse))]
[JsonSerializable(typeof(UserAiPreferences))]
[JsonSerializable(typeof(UserAiPreferencesDto))]
[JsonSerializable(typeof(SaveUserAiPreferencesRequest))]
[JsonSerializable(typeof(ModelCredentialVaultDocument))]
[JsonSerializable(typeof(JuliusStateSnapshot))]
[JsonSerializable(typeof(Dictionary<string, int>))]
[JsonSerializable(typeof(Dictionary<string, double>))]
[JsonSerializable(typeof(List<string>))]
[JsonSerializable(typeof(IReadOnlyList<string>))]
public sealed partial class DetectionJsonContext : JsonSerializerContext;

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(GeminiDecisionsRequestWire))]
[JsonSerializable(typeof(OpenAiDecisionsRequestWire))]
[JsonSerializable(typeof(JevSystemOneRequestWire))]
[JsonSerializable(typeof(OpenAiChatRequestWire))]
[JsonSerializable(typeof(OpenAiResponsesRequestWire))]
[JsonSerializable(typeof(AnthropicMessagesRequestWire))]
[JsonSerializable(typeof(GeminiGenerateContentRequestWire))]
[JsonSerializable(typeof(NeroRedactedTelemetryWire))]
[JsonSerializable(typeof(NeroLlmResponseWire))]
internal sealed partial class DetectionWireJsonContext : JsonSerializerContext;
