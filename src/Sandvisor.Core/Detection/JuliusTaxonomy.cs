using System.Collections.Frozen;

namespace Sandvisor.Core.Detection;

public enum JuliusFacetGroup
{
    Role,
    Harm,
    Nuisance,
    Sufficiency,
}

public sealed record JuliusFacetQuestion(string QuestionKey, string AxisKey, JuliusFacetGroup Group, string Prompt)
{
    // The wire model retains two six-axis radars and a separate map of supplemental answers.
    internal T SelectMap<T>(T benignAxes, T maliciousAxes, T supplemental) =>
        DetectionRadarAxes.BenignKeys.Contains(AxisKey) ? benignAxes :
        DetectionRadarAxes.MaliciousKeys.Contains(AxisKey) ? maliciousAxes : supplemental;
}

/// <summary>Independent behavior questions in stable request order. Only the risk question contributes to safety.</summary>
public static class JuliusTaxonomy
{
    // Advance this version when changing behavior questions, criteria or their interpretation.
    public const string Version = "behavior-v3.5";
    public const string Pua = "pua";
    public const string InsufficientEvidence = "insufficient_evidence";

    public static IReadOnlyList<JuliusFacetQuestion> Questions { get; } =
    [
        new("is_installer", DetectionRadarAxes.Installer, JuliusFacetGroup.Role,
            "Do observed actions install software, such as deploying an application and registering it for removal?"),
        new("is_updater", DetectionRadarAxes.Updater, JuliusFacetGroup.Role,
            "Do observed actions update or replace components of an existing installation?"),
        new("is_browser", DetectionRadarAxes.Browser, JuliusFacetGroup.Role,
            "Do observed actions match a web browser navigating or rendering web content?"),
        new("is_developer", DetectionRadarAxes.Developer, JuliusFacetGroup.Role,
            "Do observed actions match software development work such as compiling, building or debugging?"),
        new("is_utility", DetectionRadarAxes.Utility, JuliusFacetGroup.Role,
            "Do observed actions match a desktop utility performing a specific task such as file or device management?"),
        new("is_office", DetectionRadarAxes.Office, JuliusFacetGroup.Role,
            "Do observed actions match office productivity work such as editing documents or spreadsheets?"),

        new("is_stealer", DetectionRadarAxes.Stealer, JuliusFacetGroup.Harm,
            "Is there linked evidence of theft of credentials, saved secrets or browser data?"),
        new("is_ransomware", DetectionRadarAxes.Ransomware, JuliusFacetGroup.Harm,
            "Is there evidence of ransomware denying access to existing data or inhibiting recovery? "
            + "Encrypted copies with originals intact are insufficient."),
        new("is_backdoor", DetectionRadarAxes.Backdoor, JuliusFacetGroup.Harm,
            "Is there linked evidence of unauthorized remote control or a backdoor? A connection alone is insufficient."),
        new("is_miner", DetectionRadarAxes.Miner, JuliusFacetGroup.Harm,
            "Is there evidence of unauthorized cryptocurrency mining beyond ordinary compute or graphics activity?"),
        new("is_worm", DetectionRadarAxes.Worm, JuliusFacetGroup.Harm,
            "Is there evidence of unauthorized self-propagation or lateral movement to another system?"),
        new("is_loader", DetectionRadarAxes.Loader, JuliusFacetGroup.Harm,
            "Is there linked evidence of a malicious payload being staged or injected? Ordinary module loads are insufficient."),

        new("is_pua", Pua, JuliusFacetGroup.Nuisance,
            "Do linked observations support a potentially unwanted application (PUA, grayware)? "
            + "Look for concrete effects an informed user might reasonably find undesirable, such as a download wrapper "
            + "installing an unrelated extra product, intrusive advertising, unexpected browser redirection, tracking, "
            + "bandwidth resale, resource mining or deceptive utility claims. A user may knowingly accept a PUA. "
            + "A mere offer, required component, legitimate tool that could be misused, routine setup, counts of "
            + "registrations or policy writes alone are insufficient. A policy write does not prove an effective change. "
            + "Never infer consent or refusal from missing data. Assess separately from malware."),
        new("is_adware", "adware", JuliusFacetGroup.Nuisance,
            "Is there evidence of intrusive advertising beyond ordinary application content?"),
        new("is_bundler", "bundling", JuliusFacetGroup.Nuisance,
            "Is there evidence that unrelated software was installed alongside the main application? "
            + "An offer alone is insufficient. Do not infer consent."),
        new("is_browser_change", "browser_change", JuliusFacetGroup.Nuisance,
            "Is there evidence of a change to browser defaults, search provider or home page? Do not infer consent."),
        new("is_surveillance", "surveillance", JuliusFacetGroup.Harm,
            "Is there linked evidence of covert user surveillance beyond ordinary application operation?"),
        new("is_destructive", "destructive", JuliusFacetGroup.Harm,
            "Is there evidence of deliberate destruction of existing user data beyond expected cleanup?"),
        new("is_storage_utility", "storage_utility", JuliusFacetGroup.Role,
            "Do observed actions match a storage management utility operating on files, disks or volumes?"),
        new("is_graphics_tool", "graphics_tool", JuliusFacetGroup.Role,
            "Do observed actions match a graphics or display configuration utility?"),
        new("is_uninstaller", "uninstaller", JuliusFacetGroup.Role,
            "Do observed actions remove installed software and its components?"),
        new(InsufficientEvidence, InsufficientEvidence, JuliusFacetGroup.Sufficiency,
            "Is the evidence too sparse or incomplete to assess the application's behavior reliably, "
            + "for example because key outcomes or targets are missing?"),
    ];

    private static FrozenSet<string> KnownKeys { get; } = Questions
        .Select(static question => question.AxisKey).ToFrozenSet(StringComparer.Ordinal);

    internal static IReadOnlyList<JuliusFacetQuestion> SupportedQuestions { get; } = Questions
        .Where(static question => IsSupported(question.AxisKey)).ToArray();

    // Keep retired keys readable. Never convert old uncalibrated categories into a PUA estimate.
    public static bool IsSupported(string axisKey) =>
        axisKey is not ("adware" or "bundling" or "browser_change" or "graphics_tool") && IsKnown(axisKey);

    internal static bool IsKnown(string axisKey) => KnownKeys.Contains(axisKey);
}
