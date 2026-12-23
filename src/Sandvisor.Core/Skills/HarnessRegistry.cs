using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;

namespace Sandvisor.Core.Skills;

public static class HarnessRegistry
{
    public const string UniversalHarnessId = "universal";
    public const string DevinHarnessId = "devin";

    private static readonly HarnessDefinition[] s_harnesses =
    [
        new(
            Id: "claude",
            DisplayName: "Claude Code",
            Aliases: ["claude-code"],
            GlobalPathRoot: HarnessGlobalPathRoot.UserProfile,
            GlobalSkillsRelativePath: @".claude\skills",
            ProjectSkillsRelativePath: @".claude\skills",
            GlobalDetectDirectories: [".claude"],
            GlobalProfileFallbackDetectDirectories: [],
            DetectCommands: ["claude"],
            SearchKeywords: ["anthropic", "claude-code"]),
        new(
            Id: "cursor",
            DisplayName: "Cursor",
            Aliases: [],
            GlobalPathRoot: HarnessGlobalPathRoot.UserProfile,
            GlobalSkillsRelativePath: @".cursor\skills",
            ProjectSkillsRelativePath: @".cursor\skills",
            GlobalDetectDirectories: [".cursor"],
            GlobalProfileFallbackDetectDirectories: [],
            DetectCommands: ["cursor"],
            SearchKeywords: []),
        new(
            Id: "codex",
            DisplayName: "OpenAI Codex",
            Aliases: ["openai-codex"],
            GlobalPathRoot: HarnessGlobalPathRoot.UserProfile,
            GlobalSkillsRelativePath: @".codex\skills",
            ProjectSkillsRelativePath: @".agents\skills",
            GlobalDetectDirectories: [".codex"],
            GlobalProfileFallbackDetectDirectories: [],
            DetectCommands: ["codex"],
            SearchKeywords: ["openai"]),
        new(
            Id: "copilot",
            DisplayName: "GitHub Copilot",
            Aliases: ["github-copilot"],
            GlobalPathRoot: HarnessGlobalPathRoot.UserProfile,
            GlobalSkillsRelativePath: @".copilot\skills",
            ProjectSkillsRelativePath: @".github\skills",
            GlobalDetectDirectories: [".copilot"],
            GlobalProfileFallbackDetectDirectories: [],
            DetectCommands: ["copilot"],
            SearchKeywords: ["github"]),
        new(
            Id: "antigravity",
            DisplayName: "Google Antigravity",
            Aliases: ["agy"],
            GlobalPathRoot: HarnessGlobalPathRoot.UserProfile,
            GlobalSkillsRelativePath: @".gemini\config\skills",
            ProjectSkillsRelativePath: @".agents\skills",
            GlobalDetectDirectories: [@".gemini\antigravity", @".gemini\config"],
            GlobalProfileFallbackDetectDirectories: [],
            DetectCommands: ["agy"],
            SearchKeywords: ["google", "agy"]),
        new(
            Id: "gemini",
            DisplayName: "Gemini CLI",
            Aliases: ["gemini-cli"],
            GlobalPathRoot: HarnessGlobalPathRoot.UserProfile,
            GlobalSkillsRelativePath: @".gemini\skills",
            ProjectSkillsRelativePath: @".gemini\skills",
            GlobalDetectDirectories: [".gemini"],
            GlobalProfileFallbackDetectDirectories: [],
            DetectCommands: ["gemini"],
            SearchKeywords: ["google"]),
        new(
            Id: "opencode",
            DisplayName: "OpenCode",
            Aliases: [],
            GlobalPathRoot: HarnessGlobalPathRoot.UserProfile,
            GlobalSkillsRelativePath: @".config\opencode\skills",
            ProjectSkillsRelativePath: @".opencode\skills",
            GlobalDetectDirectories: [@".config\opencode"],
            GlobalProfileFallbackDetectDirectories: [],
            DetectCommands: ["opencode"],
            SearchKeywords: ["sst"]),
        new(
            Id: DevinHarnessId,
            DisplayName: "Devin",
            Aliases: ["devin-cli", "devin-desktop"],
            GlobalPathRoot: HarnessGlobalPathRoot.ApplicationData,
            GlobalSkillsRelativePath: @"devin\skills",
            ProjectSkillsRelativePath: @".devin\skills",
            GlobalDetectDirectories: ["devin"],
            GlobalProfileFallbackDetectDirectories: [@".config\devin"],
            DetectCommands: ["devin"],
            SearchKeywords: ["cognition", "windsurf"]),
        new(
            Id: "openclaw",
            DisplayName: "OpenClaw",
            Aliases: [],
            GlobalPathRoot: HarnessGlobalPathRoot.UserProfile,
            GlobalSkillsRelativePath: @".openclaw\skills",
            ProjectSkillsRelativePath: @".agents\skills",
            GlobalDetectDirectories: [".openclaw"],
            GlobalProfileFallbackDetectDirectories: [],
            DetectCommands: ["openclaw"],
            SearchKeywords: ["claw"]),
        new(
            Id: "cline",
            DisplayName: "Cline",
            Aliases: [],
            GlobalPathRoot: HarnessGlobalPathRoot.UserProfile,
            GlobalSkillsRelativePath: @".cline\skills",
            ProjectSkillsRelativePath: @".cline\skills",
            GlobalDetectDirectories: [".cline"],
            GlobalProfileFallbackDetectDirectories: [],
            DetectCommands: ["cline"],
            SearchKeywords: []),
        new(
            Id: "kilocode",
            DisplayName: "Kilo Code",
            Aliases: ["kilo"],
            GlobalPathRoot: HarnessGlobalPathRoot.UserProfile,
            GlobalSkillsRelativePath: @".kilocode\skills",
            ProjectSkillsRelativePath: @".kilocode\skills",
            GlobalDetectDirectories: [".kilocode"],
            GlobalProfileFallbackDetectDirectories: [],
            DetectCommands: ["kilo", "kilocode"],
            SearchKeywords: ["kilo"]),
        new(
            Id: "kiro",
            DisplayName: "Kiro",
            Aliases: ["kiro-cli"],
            GlobalPathRoot: HarnessGlobalPathRoot.UserProfile,
            GlobalSkillsRelativePath: @".kiro\skills",
            ProjectSkillsRelativePath: @".kiro\skills",
            GlobalDetectDirectories: [".kiro"],
            GlobalProfileFallbackDetectDirectories: [],
            DetectCommands: ["kiro", "kiro-cli"],
            SearchKeywords: ["aws"]),
        new(
            Id: "trae",
            DisplayName: "Trae",
            Aliases: [],
            GlobalPathRoot: HarnessGlobalPathRoot.UserProfile,
            GlobalSkillsRelativePath: @".trae\skills",
            ProjectSkillsRelativePath: @".trae\skills",
            GlobalDetectDirectories: [".trae"],
            GlobalProfileFallbackDetectDirectories: [],
            DetectCommands: ["trae"],
            SearchKeywords: []),
        new(
            Id: UniversalHarnessId,
            DisplayName: "Cross-Agent Standard (.agents)",
            Aliases: ["agents"],
            GlobalPathRoot: HarnessGlobalPathRoot.UserProfile,
            GlobalSkillsRelativePath: @".agents\skills",
            ProjectSkillsRelativePath: @".agents\skills",
            GlobalDetectDirectories: [".agents"],
            GlobalProfileFallbackDetectDirectories: [],
            DetectCommands: [],
            SearchKeywords: ["amp", "goose", "standard", "universal", "agentskills"]),
    ];

    public static IReadOnlyList<HarnessDefinition> All => s_harnesses;

    public static HarnessDefinition Resolve(
        string rawId,
        Func<string, IReadOnlyList<string>, string?>? closestMatcher = null)
    {
        if (string.IsNullOrWhiteSpace(rawId))
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.Usage,
                IpcErrorCodes.InvalidArgument,
                "Harness ID cannot be empty.");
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

        string[] validIds = new string[s_harnesses.Length];
        for (int i = 0; i < s_harnesses.Length; i++)
        {
            validIds[i] = s_harnesses[i].Id;
        }

        string? suggestion = closestMatcher?.Invoke(trimmed, validIds);
        string hint = suggestion is not null
            ? $"Did you mean '{suggestion}'? Valid harnesses: {string.Join(", ", validIds)}."
            : $"Valid harnesses: {string.Join(", ", validIds)}.";
        throw new SkillOperationException(
            SkillOperationErrorKind.Usage,
            IpcErrorCodes.InvalidArgument,
            $"Unknown AI harness '{rawId}'.",
            hint: hint);
    }

    public static string GetScopeBaseRoot(
        HarnessDefinition harness,
        SkillInstallScope scope,
        AgentSkillEnvironment env,
        string? projectRoot)
    {
        if (scope == SkillInstallScope.Project)
        {
            if (string.IsNullOrWhiteSpace(projectRoot))
            {
                throw new SkillOperationException(
                    SkillOperationErrorKind.Usage,
                    IpcErrorCodes.InvalidArgument,
                    "A project directory is required for project-scoped skill operations.");
            }

            return Path.GetFullPath(projectRoot);
        }

        return harness.GlobalPathRoot == HarnessGlobalPathRoot.ApplicationData
            ? env.AppDataDirectory
            : env.UserProfileDirectory;
    }

    public static string GetVerifiedCreationRoot(
        HarnessDefinition harness,
        SkillInstallScope scope,
        AgentSkillEnvironment env,
        string? projectRoot)
    {
        string scopeRoot = GetScopeBaseRoot(harness, scope, env, projectRoot);
        if (scope == SkillInstallScope.Global && harness.GlobalPathRoot == HarnessGlobalPathRoot.ApplicationData)
        {
            string profileFull = Path.TrimEndingDirectorySeparator(Path.GetFullPath(env.UserProfileDirectory));
            string appDataFull = Path.TrimEndingDirectorySeparator(Path.GetFullPath(env.AppDataDirectory));
            if (HostPathMappingPolicy.IsSameOrDescendant(appDataFull, profileFull))
            {
                return profileFull;
            }
        }

        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(scopeRoot));
    }

    public static string GetSkillTargetDirectory(
        HarnessDefinition harness,
        SkillInstallScope scope,
        AgentSkillEnvironment env,
        string? projectRoot,
        string skillName)
    {
        string baseRoot = GetScopeBaseRoot(harness, scope, env, projectRoot);
        string rel = scope == SkillInstallScope.Global
            ? harness.GlobalSkillsRelativePath
            : harness.ProjectSkillsRelativePath;
        return Path.GetFullPath(Path.Combine(baseRoot, rel, skillName));
    }

    public static string GetDisplayTargetPath(
        HarnessDefinition harness,
        SkillInstallScope scope,
        string skillName)
    {
        if (scope == SkillInstallScope.Project)
        {
            return $"{harness.ProjectSkillsRelativePath.Replace('\\', '/')}/{skillName}";
        }

        if (harness.GlobalPathRoot == HarnessGlobalPathRoot.ApplicationData)
        {
            return $@"%APPDATA%\{harness.GlobalSkillsRelativePath}\{skillName}";
        }

        return $"~/{harness.GlobalSkillsRelativePath.Replace('\\', '/')}/{skillName}";
    }

    public static bool IsHarnessDetected(
        HarnessDefinition harness,
        SkillInstallScope scope,
        AgentSkillEnvironment env,
        string? projectRoot)
    {
        if (scope == SkillInstallScope.Project)
        {
            if (string.IsNullOrWhiteSpace(projectRoot))
            {
                return false;
            }

            string relParent = Path.GetDirectoryName(harness.ProjectSkillsRelativePath) ?? harness.ProjectSkillsRelativePath;
            return Directory.Exists(Path.Combine(projectRoot, relParent));
        }

        string globalRoot = GetScopeBaseRoot(harness, SkillInstallScope.Global, env, projectRoot: null);
        for (int i = 0; i < harness.GlobalDetectDirectories.Count; i++)
        {
            if (Directory.Exists(Path.Combine(globalRoot, harness.GlobalDetectDirectories[i])))
            {
                return true;
            }
        }

        for (int i = 0; i < harness.GlobalProfileFallbackDetectDirectories.Count; i++)
        {
            if (Directory.Exists(Path.Combine(env.UserProfileDirectory, harness.GlobalProfileFallbackDetectDirectories[i])))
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
                if (IsExecutableOnPath(harness.DetectCommands[c], pathSegments))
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
