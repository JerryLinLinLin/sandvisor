using Sandvisor.Cli.Infrastructure;

namespace Sandvisor.Cli.Skills;

internal enum SkillInstallScope
{
    Global = 0,
    Project = 1,
}

internal sealed record HarnessDefinition(
    string Id,
    string DisplayName,
    IReadOnlyList<string> Aliases,
    string GlobalSkillsRelativePath,
    string ProjectSkillsRelativePath,
    IReadOnlyList<string> GlobalDetectDirectories,
    IReadOnlyList<string> DetectCommands);

internal static class HarnessRegistry
{
    private static readonly HarnessDefinition[] s_harnesses =
    [
        new(
            Id: "universal",
            DisplayName: "Cross-Agent Standard (.agents)",
            Aliases: ["agents"],
            GlobalSkillsRelativePath: @".agents\skills",
            ProjectSkillsRelativePath: @".agents\skills",
            GlobalDetectDirectories: [".agents"],
            DetectCommands: []),
        new(
            Id: "claude",
            DisplayName: "Claude Code",
            Aliases: ["claude-code"],
            GlobalSkillsRelativePath: @".claude\skills",
            ProjectSkillsRelativePath: @".claude\skills",
            GlobalDetectDirectories: [".claude"],
            DetectCommands: ["claude"]),
        new(
            Id: "antigravity",
            DisplayName: "Google Antigravity",
            Aliases: ["agy"],
            GlobalSkillsRelativePath: @".gemini\config\skills",
            ProjectSkillsRelativePath: @".agents\skills",
            GlobalDetectDirectories: [@".gemini\antigravity", @".gemini\config"],
            DetectCommands: ["agy"]),
        new(
            Id: "gemini",
            DisplayName: "Gemini CLI",
            Aliases: ["gemini-cli"],
            GlobalSkillsRelativePath: @".gemini\skills",
            ProjectSkillsRelativePath: @".gemini\skills",
            GlobalDetectDirectories: [".gemini"],
            DetectCommands: ["gemini"]),
        new(
            Id: "codex",
            DisplayName: "OpenAI Codex",
            Aliases: ["openai-codex"],
            GlobalSkillsRelativePath: @".codex\skills",
            ProjectSkillsRelativePath: @".agents\skills",
            GlobalDetectDirectories: [".codex"],
            DetectCommands: ["codex"]),
        new(
            Id: "copilot",
            DisplayName: "GitHub Copilot",
            Aliases: ["github-copilot"],
            GlobalSkillsRelativePath: @".copilot\skills",
            ProjectSkillsRelativePath: @".github\skills",
            GlobalDetectDirectories: [".copilot"],
            DetectCommands: ["copilot"]),
        new(
            Id: "cursor",
            DisplayName: "Cursor",
            Aliases: [],
            GlobalSkillsRelativePath: @".cursor\skills",
            ProjectSkillsRelativePath: @".cursor\skills",
            GlobalDetectDirectories: [".cursor"],
            DetectCommands: ["cursor"]),
        new(
            Id: "windsurf",
            DisplayName: "Windsurf",
            Aliases: [],
            GlobalSkillsRelativePath: @".codeium\windsurf\skills",
            ProjectSkillsRelativePath: @".windsurf\skills",
            GlobalDetectDirectories: [@".codeium\windsurf"],
            DetectCommands: []),
        new(
            Id: "opencode",
            DisplayName: "OpenCode",
            Aliases: [],
            GlobalSkillsRelativePath: @".config\opencode\skills",
            ProjectSkillsRelativePath: @".opencode\skills",
            GlobalDetectDirectories: [@".config\opencode"],
            DetectCommands: ["opencode"]),
    ];

    public static IReadOnlyList<HarnessDefinition> All => s_harnesses;

    public static HarnessDefinition Resolve(string rawId, string commandContext)
    {
        if (string.IsNullOrWhiteSpace(rawId))
        {
            throw CliException.Usage("Harness ID cannot be empty.", command: commandContext);
        }

        string trimmed = rawId.Trim();
        for (int i = 0; i < s_harnesses.Length; i++)
        {
            HarnessDefinition h = s_harnesses[i];
            if (string.Equals(h.Id, trimmed, StringComparison.OrdinalIgnoreCase))
            {
                return h;
            }

            for (int a = 0; a < h.Aliases.Count; a++)
            {
                if (string.Equals(h.Aliases[a], trimmed, StringComparison.OrdinalIgnoreCase))
                {
                    return h;
                }
            }
        }

        string[] validIds = s_harnesses.Select(static h => h.Id).ToArray();
        string? suggestion = CliArgumentParser.SuggestClosest(trimmed, validIds);
        string hint = suggestion is not null
            ? $"Did you mean '{suggestion}'? Valid harnesses: {string.Join(", ", validIds)}."
            : $"Valid harnesses: {string.Join(", ", validIds)}.";
        throw CliException.Usage($"Unknown AI harness '{rawId}'.", hint: hint, command: commandContext);
    }

    public static string GetSkillTargetDirectory(
        HarnessDefinition harness,
        SkillInstallScope scope,
        string baseRoot,
        string skillName)
    {
        string rel = scope == SkillInstallScope.Global
            ? harness.GlobalSkillsRelativePath
            : harness.ProjectSkillsRelativePath;
        return Path.GetFullPath(Path.Combine(baseRoot, rel, skillName));
    }

    public static bool IsHarnessDetected(
        HarnessDefinition harness,
        SkillInstallScope scope,
        string baseRoot,
        CliRuntimeEnvironment env)
    {
        if (scope == SkillInstallScope.Project)
        {
            string relParent = Path.GetDirectoryName(harness.ProjectSkillsRelativePath) ?? harness.ProjectSkillsRelativePath;
            return Directory.Exists(Path.Combine(baseRoot, relParent));
        }

        for (int i = 0; i < harness.GlobalDetectDirectories.Count; i++)
        {
            if (Directory.Exists(Path.Combine(baseRoot, harness.GlobalDetectDirectories[i])))
            {
                return true;
            }
        }

        string? pathEnv = env.GetEnvironmentVariable("PATH");
        if (!string.IsNullOrWhiteSpace(pathEnv) && harness.DetectCommands.Count > 0)
        {
            string[] pathSegments = pathEnv.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            for (int c = 0; c < harness.DetectCommands.Count; c++)
            {
                string cmd = harness.DetectCommands[c];
                if (IsExecutableOnPath(cmd, pathSegments))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool IsExecutableOnPath(string commandName, string[] pathSegments)
    {
        string[] extensions = [".exe", ".cmd", ".bat", ""];
        for (int i = 0; i < pathSegments.Length; i++)
        {
            string dir = pathSegments[i].Trim().Trim('"');
            if (string.IsNullOrWhiteSpace(dir))
            {
                continue;
            }

            for (int e = 0; e < extensions.Length; e++)
            {
                try
                {
                    string candidate = Path.Combine(dir, commandName + extensions[e]);
                    if (File.Exists(candidate))
                    {
                        return true;
                    }
                }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
                {
                }
            }
        }

        return false;
    }
}
