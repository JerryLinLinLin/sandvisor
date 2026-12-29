using System.Globalization;
using System.Text;

namespace Sandvisor.Core.Detection;

public enum LaunchRole
{
    Installer,
    Archive,
    Document,
    Script,
}

public readonly record struct LaunchRoleEstimate(LaunchRole Role, double Probability);

/// <summary>File-only hypotheses. Never propagate raw file text, publisher names or model-generated prose.</summary>
public static class LaunchProfile
{
    internal sealed record RoleQuestion(LaunchRole Role, string Key, string Question, string Expected);

    internal static IReadOnlyList<RoleQuestion> Questions { get; } =
    [
        new(LaunchRole.Installer, "file_installer",
            "Does the limited metadata suggest a setup program or installer package? A signature alone is insufficient.",
            "extract,deploy,register-uninstall,helpers"),
        new(LaunchRole.Archive, "file_archive",
            "Does the file have a recognized archive header? Size alone is insufficient.",
            "read-archive,extract"),
        new(LaunchRole.Document, "file_document",
            "Does the metadata suggest a document, such as Office or PDF content?",
            "open-document,render"),
        new(LaunchRole.Script, "file_script",
            "Do both text and file type suggest a script for an interpreter?",
            "script-host"),
    ];

    internal static LaunchRoleEstimate[] ReadRoles(IReadOnlyDictionary<string, double>? answers) =>
        Questions.Where(q => answers?.ContainsKey(q.Key) == true)
            .Select(q => new LaunchRoleEstimate(q.Role, answers![q.Key])).ToArray();

    // A high provider probability cannot invent an application role from signature, size or a suffix alone.
    private static bool Compatible(LaunchRole role, LaunchFileEvidence file) => role switch
    {
        LaunchRole.Installer => (file.StaticEvidence is
            { Header: LaunchHeaderKind.Pe, Pe.Dll: false }) || file.StaticEvidence is
            { Header: LaunchHeaderKind.CompoundFile, Suffix: LaunchSuffixHint.InstallerDatabase },
        LaunchRole.Archive => file.StaticEvidence?.Header is LaunchHeaderKind.Zip or LaunchHeaderKind.Cabinet
            or LaunchHeaderKind.SevenZip or LaunchHeaderKind.Rar
            && file.StaticEvidence.Suffix is not (LaunchSuffixHint.OfficeMacroEnabled or LaunchSuffixHint.OfficeOpenXml),
        LaunchRole.Document => file.StaticEvidence?.Header is LaunchHeaderKind.Pdf or LaunchHeaderKind.RichText
            || file.StaticEvidence is { Header: LaunchHeaderKind.CompoundFile, Suffix: LaunchSuffixHint.LegacyOffice }
            || file.StaticEvidence is { Header: LaunchHeaderKind.Zip,
                Suffix: LaunchSuffixHint.OfficeMacroEnabled or LaunchSuffixHint.OfficeOpenXml },
        LaunchRole.Script => file.StaticEvidence is { Header: LaunchHeaderKind.TextPrefix,
            Suffix: LaunchSuffixHint.PowerShell or LaunchSuffixHint.JavaScript or LaunchSuffixHint.Batch
                or LaunchSuffixHint.VisualBasicScript or LaunchSuffixHint.WindowsScript },
        _ => false,
    };

    public static string? Describe(LaunchFileEvidence file, LaunchDecisionEvidence? estimate,
        LaunchConsumptionState access)
    {
        ArgumentNullException.ThrowIfNull(file);
        if (file.StaticEvidence is null
            || estimate is not { SafetyScore: >= 0 and <= 100, Confidence: > 0 and <= 1 }
            || access is not (LaunchConsumptionState.Read or LaunchConsumptionState.ImageStart))
        {
            return null;
        }

        // The file formats above are mutually exclusive. Distinguish a missing answer from zero.
        if (estimate.Roles?.Where(r => r.Probability is >= 0 and <= 1 && Compatible(r.Role, file))
            .ToArray() is not [var role])
        {
            return null;
        }

        var text = new StringBuilder("Weak file-only prior for delivered ");
        text.Append(access == LaunchConsumptionState.Read ? "input (not reader)" : "image (not children)");
        text.Append(". No trust or observed effects.");
        text.Append(CultureInfo.InvariantCulture, $" File model P({role.Role})={role.Probability:F2}.");
        if (role.Role == LaunchRole.Installer)
        {
            text.Append(" Require observed deployment and registration by that actor to support setup. A name is weak.");
        }
        else
        {
            string expected = Questions.First(q => q.Role == role.Role).Expected;
            text.Append(" If confirmed, may involve ").Append(expected).Append('.');
        }

        return text.ToString();
    }
}
