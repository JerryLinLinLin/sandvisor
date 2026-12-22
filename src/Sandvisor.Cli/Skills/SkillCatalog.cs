using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Sandvisor.Cli.Infrastructure;

namespace Sandvisor.Cli.Skills;

internal sealed record EmbeddedSkillFile(
    string RelativePath,
    string Content);

internal sealed record EmbeddedSkillPackage(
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

internal static class SkillCatalog
{
    public const string DefaultSkillName = "sandvisor";
    private const string EmbeddedPrefix = "Sandvisor.Cli.Skills.EmbeddedSkills.sandvisor.";
    private const string ReferencesPrefix = EmbeddedPrefix + "references.";

    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public static IReadOnlyList<EmbeddedSkillPackage> GetAllSkills(string cliVersion)
    {
        return [LoadSandvisorSkill(cliVersion)];
    }

    public static EmbeddedSkillPackage GetSkill(string? skillName, string cliVersion, string commandContext)
    {
        string requested = string.IsNullOrWhiteSpace(skillName) ? DefaultSkillName : skillName.Trim();
        if (string.Equals(requested, DefaultSkillName, StringComparison.OrdinalIgnoreCase))
        {
            return LoadSandvisorSkill(cliVersion);
        }

        throw CliException.NotFound(
            $"Embedded skill '{requested}' was not found.",
            hint: $"Run 'sandvisor-cli skill list' to see available skills (default: '{DefaultSkillName}').",
            command: commandContext);
    }

    public static string NormalizeToLf(string text) =>
        text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace("\r", "\n", StringComparison.Ordinal);

    public static byte[] EncodeLfUtf8(string text) =>
        s_utf8NoBom.GetBytes(NormalizeToLf(text));

    public static string ComputeLfSha256Hex(string text)
    {
        byte[] bytes = EncodeLfUtf8(text);
        return Convert.ToHexStringLower(SHA256.HashData(bytes));
    }

    public static string ComputeLfSha256HexFromFile(string path)
    {
        string text = File.ReadAllText(path, Encoding.UTF8);
        return ComputeLfSha256Hex(text);
    }

    private static EmbeddedSkillPackage LoadSandvisorSkill(string cliVersion)
    {
        Assembly assembly = typeof(SkillCatalog).Assembly;
        string normalizedVersion = string.IsNullOrWhiteSpace(cliVersion) ? "0.0.0" : cliVersion.Trim();

        string skillMarkdown = ReadEmbeddedResource(assembly, EmbeddedPrefix + "SKILL.md", normalizedVersion);
        string[] resourceNames = assembly.GetManifestResourceNames();
        var references = new List<EmbeddedSkillFile>();

        for (int i = 0; i < resourceNames.Length; i++)
        {
            string resName = resourceNames[i];
            if (!resName.StartsWith(ReferencesPrefix, StringComparison.OrdinalIgnoreCase)
                || !resName.EndsWith(".md", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string fileName = resName[ReferencesPrefix.Length..];
            string content = ReadEmbeddedResource(assembly, resName, normalizedVersion);
            references.Add(new EmbeddedSkillFile($"references/{fileName}", content));
        }

        references.Sort((a, b) => StringComparer.OrdinalIgnoreCase.Compare(a.RelativePath, b.RelativePath));

        return new EmbeddedSkillPackage(
            Name: DefaultSkillName,
            Version: normalizedVersion,
            Description: "Launch, execute commands in, transfer files with, manage, and inspect Windows 11 hardware-isolated Hyper-V sandboxes using sandvisor-cli.",
            License: "Apache-2.0",
            Compatibility: "Requires Windows 11 with Sandvisor installed and sandvisor-cli on PATH.",
            SkillMarkdown: skillMarkdown,
            ReferenceFiles: references);
    }

    private static string ReadEmbeddedResource(Assembly assembly, string resourceName, string cliVersion)
    {
        using Stream? stream = assembly.GetManifestResourceStream(resourceName);
        if (stream is null)
        {
            throw new InvalidOperationException($"Embedded skill resource '{resourceName}' was not found.");
        }

        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        string raw = reader.ReadToEnd();
        return NormalizeToLf(raw).Replace("{{CLI_VERSION}}", cliVersion, StringComparison.Ordinal);
    }
}
