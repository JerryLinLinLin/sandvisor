using System.Text;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Skills;

public enum SkillInstallScope
{
    Global = 0,
    Project = 1,
}

public enum HarnessGlobalPathRoot
{
    UserProfile = 0,
    ApplicationData = 1,
}

public enum SkillOperationErrorKind
{
    Usage = 0,
    NotFound = 1,
    AccessDenied = 2,
    PreconditionFailed = 3,
}

public sealed class SkillOperationException : Exception
{
    public SkillOperationException()
        : this(SkillOperationErrorKind.Usage, IpcErrorCodes.InvalidArgument, "Skill operation failed.")
    {
    }

    public SkillOperationException(string message)
        : this(SkillOperationErrorKind.Usage, IpcErrorCodes.InvalidArgument, message)
    {
    }

    public SkillOperationException(string message, Exception innerException)
        : base(message, innerException)
    {
        ErrorKind = SkillOperationErrorKind.Usage;
        ErrorCode = IpcErrorCodes.InvalidArgument;
    }

    public SkillOperationException(
        SkillOperationErrorKind errorKind,
        string errorCode,
        string message,
        string? hint = null)
        : base(message)
    {
        ErrorKind = errorKind;
        ErrorCode = errorCode;
        Hint = hint;
    }

    public SkillOperationErrorKind ErrorKind { get; }

    public string ErrorCode { get; }

    public string? Hint { get; }
}

public sealed record HarnessDefinition(
    string Id,
    string DisplayName,
    IReadOnlyList<string> Aliases,
    HarnessGlobalPathRoot GlobalPathRoot,
    string GlobalSkillsRelativePath,
    string ProjectSkillsRelativePath,
    IReadOnlyList<string> GlobalDetectDirectories,
    IReadOnlyList<string> GlobalProfileFallbackDetectDirectories,
    IReadOnlyList<string> DetectCommands,
    IReadOnlyList<string> SearchKeywords);

public sealed record EmbeddedSkillFile(
    string RelativePath,
    string Content);

public sealed record EmbeddedSkillPackage(
    string Name,
    string Version,
    string Description,
    string License,
    string Compatibility,
    string SkillMarkdown,
    IReadOnlyList<EmbeddedSkillFile> ReferenceFiles)
{
    public IReadOnlyList<EmbeddedSkillFile> GetAllFiles()
    {
        var files = new List<EmbeddedSkillFile>(ReferenceFiles.Count + 1)
        {
            new("SKILL.md", SkillMarkdown),
        };
        for (int i = 0; i < ReferenceFiles.Count; i++)
        {
            files.Add(ReferenceFiles[i]);
        }

        return files;
    }

    public EmbeddedSkillFile? FindReference(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        string normalized = name.Trim().Replace('\\', '/');
        if (normalized.StartsWith("references/", StringComparison.OrdinalIgnoreCase))
        {
            normalized = normalized["references/".Length..];
        }

        string withExt = normalized.EndsWith(".md", StringComparison.OrdinalIgnoreCase)
            ? normalized
            : normalized + ".md";

        for (int i = 0; i < ReferenceFiles.Count; i++)
        {
            string fileName = Path.GetFileName(ReferenceFiles[i].RelativePath);
            if (string.Equals(fileName, withExt, StringComparison.OrdinalIgnoreCase))
            {
                return ReferenceFiles[i];
            }
        }

        return null;
    }

    public string BuildBundledMarkdown()
    {
        var sb = new StringBuilder(SkillMarkdown.Length + 4096);
        sb.Append(SkillMarkdown.TrimEnd('\n'));
        sb.Append('\n');

        for (int i = 0; i < ReferenceFiles.Count; i++)
        {
            EmbeddedSkillFile reference = ReferenceFiles[i];
            sb.Append("\n---\n\n");
            sb.Append("<!-- Reference: ").Append(reference.RelativePath).Append(" -->\n\n");
            sb.Append(reference.Content.TrimEnd('\n'));
            sb.Append('\n');
        }

        return sb.ToString();
    }
}

public sealed record SkillInstallTarget(
    string BaseRoot,
    string TargetDirectory,
    SkillInstallScope Scope,
    IReadOnlyList<string> Harnesses);

public sealed record SkillInstallManifest(
    int SchemaVersion,
    string SkillName,
    string CliVersion,
    DateTimeOffset InstalledAtUtc,
    IReadOnlyDictionary<string, string> Files);

public sealed record SkillOperationResult(
    string Action,
    string TargetDirectory,
    IReadOnlyList<string> Harnesses,
    SkillInstallScope Scope,
    bool DryRun,
    IReadOnlyList<string> Files);

public sealed record HarnessSkillStatus(
    HarnessDefinition Harness,
    SkillInstallScope Scope,
    string TargetDirectory,
    string DisplayPath,
    bool HarnessDetected,
    string Status,
    string? InstalledVersion,
    string CurrentVersion,
    IReadOnlyList<string>? SharedWithHarnesses);

public sealed class AgentSkillEnvironment
{
    public AgentSkillEnvironment(
        string? userProfileDirectory = null,
        string? appDataDirectory = null,
        Func<string, string?>? getEnvironmentVariable = null,
        string? skillVersion = null)
    {
        bool hasCustomUserProfile = !string.IsNullOrWhiteSpace(userProfileDirectory);
        UserProfileDirectory = hasCustomUserProfile
            ? Path.GetFullPath(userProfileDirectory!)
            : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        if (!string.IsNullOrWhiteSpace(appDataDirectory))
        {
            AppDataDirectory = Path.GetFullPath(appDataDirectory);
        }
        else if (hasCustomUserProfile)
        {
            // Keep isolated test environments completely decoupled from host %APPDATA%.
            AppDataDirectory = Path.Combine(UserProfileDirectory, "AppData", "Roaming");
        }
        else
        {
            AppDataDirectory = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        }

        GetEnvironmentVariable = getEnvironmentVariable ?? Environment.GetEnvironmentVariable;
        SkillVersion = string.IsNullOrWhiteSpace(skillVersion)
            ? HostDiagnosticsSnapshot.GetInformationalVersion(typeof(AgentSkillEnvironment).Assembly)
            : skillVersion.Trim();
    }

    public string UserProfileDirectory { get; }

    public string AppDataDirectory { get; }

    public Func<string, string?> GetEnvironmentVariable { get; }

    public string SkillVersion { get; }

    public static AgentSkillEnvironment CreateDefault(string? skillVersion = null) =>
        new(skillVersion: skillVersion);
}
