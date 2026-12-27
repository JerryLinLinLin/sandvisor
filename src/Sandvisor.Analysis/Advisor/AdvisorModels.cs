using System.Globalization;
using System.Text;

namespace Sandvisor.Analysis;

public enum AdvisorMode
{
    OnDemand = 0,
    Postmortem = 1,
}

public enum ExperimentalScoreOutcome
{
    Routine = 0,
    Review = 1,
    Abstention = 2,
    Unavailable = 3,
}

public enum AdvisorEvidenceKind
{
    BehaviorRule = 0,
    EtAlert = 1,
    AttackTechnique = 2,
    ExperimentalScore = 3,
    ArtifactMetric = 4,
    ArtifactStream = 5,
    IntervalCounts = 6,
    HookSummary = 7,
    NetworkAlert = 8,
}

public enum AdvisorReportSource
{
    LocalModel = 0,
    DeterministicFallback = 1,
}

public enum AdvisorFallbackReason
{
    None = 0,
    NoProviderConfigured = 1,
    ProviderReturnedEmpty = 2,
    ProviderFailed = 3,
    ResponseTooLarge = 4,
    MalformedResponse = 5,
    InvalidEvidenceId = 6,
    UnsafeContent = 7,
    NoCitableEvidence = 8,
}

/// <summary>Optional experimental suspicion score bound to a single <see cref="ObservationSlice.Index"/>.</summary>
public sealed record SliceSuspicionScore(
    int SliceIndex,
    ExperimentalScoreOutcome Outcome,
    double? ReviewPreference = null);

/// <summary>Bounded postmortem artifact metrics and pre-inspected stream summaries (no raw paths or payloads).</summary>
public sealed record FinalArtifactMetrics(
    int CreatedFiles,
    int ModifiedFiles,
    int RenamedOrReplacedFiles,
    int DeletedFiles,
    int RetainedVersions,
    int ReadRequests,
    int WriteRequests,
    bool Partial,
    IReadOnlyList<ArtifactStreamSummary>? InspectedArtifacts = null);

/// <summary>Immutable request for on-demand prefix or postmortem intent analysis.</summary>
public sealed record AdvisorRequest(
    AdvisorMode Mode,
    IReadOnlyList<ObservationSlice> Slices,
    IReadOnlyList<SliceSuspicionScore>? ExperimentalScores = null,
    FinalArtifactMetrics? FinalArtifacts = null);

/// <summary>Bounding caps for prompt formatting and local model response validation.</summary>
public sealed record AdvisorOptions(
    int MaxContextBytes = AdvisorOptions.DefaultMaxContextBytes,
    int MaxModelResponseBytes = AdvisorOptions.DefaultMaxModelResponseBytes,
    int MaxFacts = AdvisorOptions.DefaultMaxFacts,
    int MaxAlternatives = AdvisorOptions.DefaultMaxAlternatives,
    int MaxLimitations = AdvisorOptions.DefaultMaxLimitations)
{
    public const int DefaultMaxContextBytes = 12_288;
    public const int DefaultMaxModelResponseBytes = 16_384;
    public const int DefaultMaxFacts = 12;
    public const int DefaultMaxAlternatives = 6;
    public const int DefaultMaxLimitations = 12;

    public const int HardMaxContextBytes = 65_536;
    public const int HardMaxModelResponseBytes = 65_536;
    public const int HardMaxListItems = 32;

    internal void Validate()
    {
        RequireRange(MaxContextBytes, 512, HardMaxContextBytes, nameof(MaxContextBytes));
        RequireRange(MaxModelResponseBytes, 256, HardMaxModelResponseBytes, nameof(MaxModelResponseBytes));
        RequireRange(MaxFacts, 1, HardMaxListItems, nameof(MaxFacts));
        RequireRange(MaxAlternatives, 1, HardMaxListItems, nameof(MaxAlternatives));
        RequireRange(MaxLimitations, 1, HardMaxListItems, nameof(MaxLimitations));
    }

    private static void RequireRange(int value, int min, int max, string name)
    {
        if (value < min || value > max)
        {
            throw new ArgumentOutOfRangeException(name, $"{name} must be between {min} and {max}.");
        }
    }
}

/// <summary>Grounded link to a rule finding, network alert, candidate ATT&amp;CK technique, score, or artifact.</summary>
public sealed record AdvisorEvidenceLink(
    string EvidenceId,
    AdvisorEvidenceKind Kind,
    int? SliceIndex,
    string? Actor,
    string Identifier,
    string Summary,
    bool Suspicious);

/// <summary>Factual claim or hypothesis paired with exact validated evidence IDs.</summary>
public sealed record AdvisorClaim(
    string Text,
    IReadOnlyList<string> EvidenceIds);

/// <summary>Immutable intent-analysis report separating hypothesis, benign alternatives, facts, links, and limitations.</summary>
public sealed record AdvisorReport(
    AdvisorMode Mode,
    Guid? Run,
    Guid? Epoch,
    int AnalyzedSliceCount,
    bool PartialCoverage,
    AdvisorReportSource Source,
    AdvisorFallbackReason FallbackReason,
    string? ModelProviderName,
    AdvisorClaim Hypothesis,
    IReadOnlyList<string> BenignAlternatives,
    IReadOnlyList<AdvisorClaim> Facts,
    IReadOnlyList<string> Limitations,
    IReadOnlyList<AdvisorEvidenceLink> EvidenceLinks,
    IReadOnlyList<string> TechniqueIds,
    bool ContextTruncated);

internal static class AdvisorValidation
{
    internal const int MaxSlices = 4_096;
    internal const int MaxSignalsPerSlice = 512;
    internal const int MaxTotalSignals = 8_192;
    internal const int MaxTechniquesPerSignal = 16;
    internal const int MaxInspectedArtifacts = 64;
    internal const int MaxIdentifierLength = 96;
    internal const int MaxOpaqueAliasLength = 64;
    internal const int MaxProseLength = 600;
    internal const int MaxCountValue = 1_000_000_000;

    private static readonly string[] s_unixPathPrefixes =
    [
        "/Users/",
        "/home/",
        "/private/tmp/",
        "/tmp/",
        "/var/",
        "/etc/",
        "/proc/",
        "/Windows/",
        "/ProgramData/",
    ];

    internal static bool IsSafeOpaqueAlias(string? value) =>
        IsSafeAsciiToken(value, MaxOpaqueAliasLength, allowColon: false, lowercaseOnly: false);

    internal static bool IsSafeRuleOrReferenceToken(string? value) =>
        IsSafeAsciiToken(value, MaxIdentifierLength, allowColon: true, lowercaseOnly: false);

    internal static bool IsSafeKindToken(string? value) =>
        IsSafeAsciiToken(value, MaxOpaqueAliasLength, allowColon: false, lowercaseOnly: true);

    internal static bool IsValidAttackTechniqueId(string? value)
    {
        if (string.IsNullOrEmpty(value) || (value.Length != 5 && value.Length != 9) || value[0] != 'T')
        {
            return false;
        }

        for (int i = 1; i < 5; i++)
        {
            if (!char.IsAsciiDigit(value[i]))
            {
                return false;
            }
        }

        return value.Length == 5
            || (value[5] == '.'
                && char.IsAsciiDigit(value[6])
                && char.IsAsciiDigit(value[7])
                && char.IsAsciiDigit(value[8]));
    }

    internal static bool IsNetworkRuleCode(string code) =>
        IsEtRuleCode(code) || code.StartsWith("suricata:", StringComparison.OrdinalIgnoreCase);

    internal static bool IsEtRuleCode(string code) =>
        code.StartsWith("ET.", StringComparison.OrdinalIgnoreCase)
        || code.StartsWith("ET:", StringComparison.OrdinalIgnoreCase)
        || code.StartsWith("ET-", StringComparison.OrdinalIgnoreCase);

    internal static bool TryValidateSafeProse(string? raw, int maxLength, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string trimmed = raw.Trim();
        if (trimmed.Length == 0 || trimmed.Length > maxLength)
        {
            return false;
        }

        foreach (Rune rune in trimmed.EnumerateRunes())
        {
            int v = rune.Value;
            if (v < 0x20 || v == 0x7F || (v is >= 0x80 and <= 0x9F)
                || v == 0x061C || v == 0x200E || v == 0x200F
                || (v is >= 0x2028 and <= 0x202E)
                || (v is >= 0x2066 and <= 0x2069)
                || v == 0xFEFF)
            {
                return false;
            }
        }

        if (ContainsRawPathLeak(trimmed))
        {
            return false;
        }

        normalized = trimmed;
        return true;
    }

    internal static bool ContainsRawPathLeak(string text)
    {
        if (text.Contains(@"\\", StringComparison.Ordinal))
        {
            return true;
        }

        for (int i = 0; i + 2 < text.Length; i++)
        {
            if (char.IsAsciiLetter(text[i])
                && text[i + 1] == ':'
                && (text[i + 2] == '\\' || text[i + 2] == '/')
                && (i == 0 || !char.IsAsciiLetterOrDigit(text[i - 1])))
            {
                return true;
            }
        }

        foreach (string prefix in s_unixPathPrefixes)
        {
            if (text.Contains(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal static string FormatDouble(double value) =>
        value.ToString("F2", CultureInfo.InvariantCulture);

    internal static string Plural(int count, string singular, string plural) =>
        count == 1 ? singular : plural;

    internal static void ValidateNonNegativeCount(int value, string paramName)
    {
        if (value is < 0 or > MaxCountValue)
        {
            throw new ArgumentOutOfRangeException(
                paramName,
                $"{paramName} must be between 0 and {MaxCountValue}.");
        }
    }

    private static bool IsSafeAsciiToken(string? value, int maxLength, bool allowColon, bool lowercaseOnly)
    {
        if (string.IsNullOrEmpty(value) || value.Length > maxLength || value.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        char first = value[0];
        if (lowercaseOnly ? !char.IsAsciiLetterLower(first) : !char.IsAsciiLetterOrDigit(first))
        {
            return false;
        }

        foreach (char ch in value)
        {
            bool validLetter = lowercaseOnly ? char.IsAsciiLetterLower(ch) : char.IsAsciiLetter(ch);
            if (!(validLetter || char.IsAsciiDigit(ch) || ch is '.' or '_' or '-' || (allowColon && ch == ':')))
            {
                return false;
            }
        }

        return true;
    }
}
