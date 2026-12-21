using Sandvisor.Cli.Infrastructure;
using Sandvisor.Cli.Skills;

namespace Sandvisor.Cli.Commands;

internal static class SkillCommand
{
    private static readonly string[] s_subcommands = ["list", "show", "status", "install", "uninstall", "export"];

    public static int Execute(CliContext ctx, ReadOnlySpan<string> args)
    {
        if (args.Length == 0 || ctx.Globals.HelpRequested)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "skill");
        }

        string sub = args[0].Trim().ToLowerInvariant();
        ReadOnlySpan<string> rest = args[1..];

        return sub switch
        {
            "list" => HandleList(ctx, rest),
            "show" => HandleShow(ctx, rest),
            "status" => HandleStatus(ctx, rest),
            "install" => HandleInstall(ctx, rest),
            "uninstall" => HandleUninstall(ctx, rest),
            "export" => HandleExport(ctx, rest),
            _ => throw UnknownSubcommand(sub),
        };
    }

    private static int HandleList(CliContext ctx, ReadOnlySpan<string> args)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "skill list");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "skill list");
        }

        IReadOnlyList<EmbeddedSkillPackage> skills = SkillCatalog.GetAllSkills(ctx.Env.GetCliVersion());
        var dtos = new List<CliSkillInfoDto>(skills.Count);
        for (int i = 0; i < skills.Count; i++)
        {
            EmbeddedSkillPackage s = skills[i];
            dtos.Add(new CliSkillInfoDto(
                Name: s.Name,
                Version: s.Version,
                Description: s.Description,
                License: s.License,
                Compatibility: s.Compatibility,
                References: [.. s.ReferenceFiles.Select(static r => Path.GetFileNameWithoutExtension(r.RelativePath))]));
        }

        var result = new CliSkillListDto(dtos, dtos.Count);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("skill list", result, CliJsonContext.Default.CliSkillListDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < dtos.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(dtos[i].Name);
            }

            return CliExitCodes.Success;
        }

        var rows = new List<string[]>(dtos.Count);
        for (int i = 0; i < dtos.Count; i++)
        {
            CliSkillInfoDto s = dtos[i];
            rows.Add([s.Name, s.Version, string.Join(", ", s.References), s.Description]);
        }

        CliTextFormatter.WriteTable(ctx.Output.Stdout, ["NAME", "VERSION", "REFERENCES", "DESCRIPTION"], rows);
        return CliExitCodes.Success;
    }

    private static int HandleShow(CliContext ctx, ReadOnlySpan<string> args)
    {
        CliOptionSpec[] specs =
        [
            new("ref", ExpectsValue: true),
            new("bundle"),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "skill show");
        if (parsed.Positionals.Count > 1)
        {
            throw CliException.Usage("Usage: sandvisor-cli skill show [name] [--ref <ref-name>] [--bundle]", command: "skill show");
        }

        string? refName = parsed.GetValue("ref");
        bool bundle = parsed.HasFlag("bundle");
        if (!string.IsNullOrWhiteSpace(refName) && bundle)
        {
            throw CliException.Usage("Options '--ref' and '--bundle' cannot be used together.", command: "skill show");
        }

        string? skillName = parsed.Positionals.Count == 1 ? parsed.Positionals[0] : null;
        EmbeddedSkillPackage skill = SkillCatalog.GetSkill(skillName, ctx.Env.GetCliVersion(), "skill show");

        string fileLabel;
        string content;
        if (!string.IsNullOrWhiteSpace(refName))
        {
            EmbeddedSkillFile? found = skill.FindReference(refName);
            if (found is null)
            {
                string validRefs = string.Join(", ", skill.ReferenceFiles.Select(static r => Path.GetFileNameWithoutExtension(r.RelativePath)));
                throw CliException.NotFound(
                    $"Reference '{refName}' was not found in skill '{skill.Name}'.",
                    hint: $"Available references: {validRefs}.",
                    command: "skill show");
            }

            fileLabel = found.RelativePath;
            content = found.Content;
        }
        else if (bundle)
        {
            fileLabel = "SKILL.md (bundled)";
            content = skill.BuildBundledMarkdown();
        }
        else
        {
            fileLabel = "SKILL.md";
            content = skill.SkillMarkdown;
        }

        if (ctx.Output.IsJson)
        {
            var dto = new CliSkillShowDto(
                Name: skill.Name,
                Version: skill.Version,
                File: fileLabel,
                Content: content,
                References: [.. skill.ReferenceFiles.Select(static r => Path.GetFileNameWithoutExtension(r.RelativePath))]);
            ctx.Output.WriteJsonSuccess("skill show", dto, CliJsonContext.Default.CliSkillShowDto);
            return CliExitCodes.Success;
        }

        // Write pure Markdown directly to stdout so AI agents or shell pipes consume it cleanly.
        ctx.Output.Stdout.Write(content);
        if (!content.EndsWith('\n'))
        {
            ctx.Output.Stdout.WriteLine();
        }

        return CliExitCodes.Success;
    }

    private static int HandleStatus(CliContext ctx, ReadOnlySpan<string> args)
    {
        CliOptionSpec[] specs =
        [
            new("scope", ExpectsValue: true),
            new("project-dir", ExpectsValue: true),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "skill status");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "skill status");
        }

        string rawScope = (parsed.GetValue("scope") ?? "all").Trim().ToLowerInvariant();
        if (rawScope is not ("global" or "project" or "all"))
        {
            throw CliException.Usage(
                $"Invalid --scope value '{rawScope}'. Valid values: global, project, all.",
                command: "skill status");
        }

        string? explicitProjectDir = parsed.GetValue("project-dir");
        if (explicitProjectDir is not null && rawScope == "global")
        {
            throw CliException.Usage("Option '--project-dir' cannot be used with '--scope global'.", command: "skill status");
        }

        bool includeGlobal = rawScope is "global" or "all";
        bool includeProject = rawScope is "project" or "all";

        string? validatedProjectDir = null;
        List<string> warnings = [];
        if (includeProject)
        {
            string candidate = explicitProjectDir ?? ctx.Env.CurrentDirectory;
            if (rawScope == "project" || explicitProjectDir is not null)
            {
                validatedProjectDir = CliPathHelper.ValidateSafeProjectDirectory(
                    candidate,
                    ctx.Env.CurrentDirectory,
                    ctx.Env.UserProfileDirectory,
                    "skill status");
            }
            else
            {
                try
                {
                    validatedProjectDir = CliPathHelper.ValidateSafeProjectDirectory(
                        candidate,
                        ctx.Env.CurrentDirectory,
                        ctx.Env.UserProfileDirectory,
                        "skill status");
                }
                catch (CliException ex)
                {
                    includeProject = false;
                    warnings.Add($"Skipped project-scope inspection for current directory: {ex.Error.Message}");
                }
            }
        }

        string cliVersion = ctx.Env.GetCliVersion();
        EmbeddedSkillPackage skill = SkillCatalog.GetSkill(null, cliVersion, "skill status");
        var entries = new List<CliSkillHarnessStatusDto>();

        if (includeGlobal)
        {
            AppendScopeStatusEntries(entries, SkillInstallScope.Global, ctx.Env.UserProfileDirectory, skill, ctx.Env);
        }

        if (includeProject && validatedProjectDir is not null)
        {
            AppendScopeStatusEntries(entries, SkillInstallScope.Project, validatedProjectDir, skill, ctx.Env);
        }

        var dto = new CliSkillStatusDto(skill.Name, cliVersion, entries, entries.Count);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("skill status", dto, CliJsonContext.Default.CliSkillStatusDto, warnings);
            return CliExitCodes.Success;
        }

        ctx.Output.WriteWarnings(warnings);
        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < entries.Count; i++)
            {
                if (entries[i].Status is "installed" or "outdated" or "modified")
                {
                    ctx.Output.Stdout.WriteLine($"{entries[i].HarnessId}:{entries[i].Scope}:{entries[i].Status}");
                }
            }

            return CliExitCodes.Success;
        }

        var rows = new List<string[]>(entries.Count);
        for (int i = 0; i < entries.Count; i++)
        {
            CliSkillHarnessStatusDto e = entries[i];
            rows.Add(
            [
                e.HarnessId,
                e.Scope,
                e.HarnessDetected ? "yes" : "no",
                e.Status,
                e.InstalledVersion ?? "-",
                e.TargetDirectory,
            ]);
        }

        CliTextFormatter.WriteTable(
            ctx.Output.Stdout,
            ["HARNESS", "SCOPE", "DETECTED", "STATUS", "VERSION", "TARGET DIRECTORY"],
            rows);
        return CliExitCodes.Success;
    }

    private static int HandleInstall(CliContext ctx, ReadOnlySpan<string> args)
    {
        CliOptionSpec[] specs =
        [
            new("agent", ExpectsValue: true, Repeatable: true),
            new("detected"),
            new("all"),
            new("dir", ExpectsValue: true),
            new("scope", ExpectsValue: true),
            new("project-dir", ExpectsValue: true),
            new("force"),
            new("dry-run"),
            new("yes", ShortName: "y"),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "skill install");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "skill install");
        }

        IReadOnlyList<string> rawAgents = parsed.GetValues("agent");
        bool flagDetected = parsed.HasFlag("detected");
        bool flagAll = parsed.HasFlag("all");
        string? rawDir = parsed.GetValue("dir");
        string? rawScope = parsed.GetValue("scope");
        string? rawProjectDir = parsed.GetValue("project-dir");
        bool force = parsed.HasFlag("force");
        bool dryRun = parsed.HasFlag("dry-run");

        if (rawDir is not null
            && (rawAgents.Count > 0 || flagDetected || flagAll || rawScope is not null || rawProjectDir is not null))
        {
            throw CliException.Usage(
                "Option '--dir' cannot be combined with '--agent', '--detected', '--all', '--scope', or '--project-dir'.",
                command: "skill install");
        }

        if (flagAll && (rawAgents.Count > 0 || flagDetected))
        {
            throw CliException.Usage(
                "Option '--all' cannot be combined with '--agent' or '--detected'.",
                command: "skill install");
        }

        if (flagDetected && rawAgents.Count > 0)
        {
            throw CliException.Usage(
                "Option '--detected' cannot be combined with '--agent'.",
                command: "skill install");
        }

        string cliVersion = ctx.Env.GetCliVersion();
        EmbeddedSkillPackage skill = SkillCatalog.GetSkill(null, cliVersion, "skill install");
        IReadOnlyList<SkillInstallTarget> targets;
        List<string> warnings = [];

        if (rawDir is not null)
        {
            targets = [SkillInstaller.BuildCustomDirectoryTarget(rawDir, ctx.Env.CurrentDirectory, skill.Name, "skill install")];
        }
        else
        {
            SkillInstallScope scope = ResolveWriteScope(rawScope, rawProjectDir, "skill install");
            string baseRoot = scope == SkillInstallScope.Global
                ? ctx.Env.UserProfileDirectory
                : CliPathHelper.ValidateSafeProjectDirectory(
                    rawProjectDir ?? ctx.Env.CurrentDirectory,
                    ctx.Env.CurrentDirectory,
                    ctx.Env.UserProfileDirectory,
                    "skill install");

            List<HarnessDefinition> selectedHarnesses;
            if (flagAll)
            {
                selectedHarnesses = [.. HarnessRegistry.All];
            }
            else if (rawAgents.Count > 0)
            {
                selectedHarnesses = ResolveHarnessList(rawAgents, "skill install");
            }
            else if (flagDetected || scope == SkillInstallScope.Global)
            {
                selectedHarnesses = [.. HarnessRegistry.All.Where(h => HarnessRegistry.IsHarnessDetected(h, scope, baseRoot, ctx.Env))];
                if (selectedHarnesses.Count == 0)
                {
                    HarnessDefinition universal = HarnessRegistry.Resolve("universal", "skill install");
                    selectedHarnesses = [universal];
                    string fallbackRel = scope == SkillInstallScope.Project
                        ? universal.ProjectSkillsRelativePath
                        : universal.GlobalSkillsRelativePath;
                    warnings.Add(
                        $"No specific AI agent harness was detected in {scope.ToString().ToLowerInvariant()} scope; falling back to the cross-agent standard target ({fallbackRel}).");
                }
            }
            else
            {
                // Project scope with no explicit --agent defaults to universal (.agents/skills/sandvisor).
                selectedHarnesses = [HarnessRegistry.Resolve("universal", "skill install")];
            }

            targets = SkillInstaller.DeduplicateTargets(selectedHarnesses, scope, baseRoot, skill.Name);
        }

        if (flagAll && !dryRun)
        {
            ctx.Output.EnsureConfirmed(
                parsed.HasFlag("yes"),
                $"installing skill '{skill.Name}' into {targets.Count} directories across all supported AI harnesses",
                "skill install");
        }

        var results = new List<CliSkillOperationItemDto>(targets.Count);
        for (int i = 0; i < targets.Count; i++)
        {
            results.Add(SkillInstaller.InstallToTarget(
                targets[i],
                skill,
                force: force,
                dryRun: dryRun,
                writeManifest: true,
                commandContext: "skill install"));
        }

        var dto = new CliSkillOperationDto("install", skill.Name, cliVersion, dryRun, results, results.Count);
        return WriteOperationOutput(ctx, "skill install", dto, warnings);
    }

    private static int HandleUninstall(CliContext ctx, ReadOnlySpan<string> args)
    {
        CliOptionSpec[] specs =
        [
            new("agent", ExpectsValue: true, Repeatable: true),
            new("all"),
            new("dir", ExpectsValue: true),
            new("scope", ExpectsValue: true),
            new("project-dir", ExpectsValue: true),
            new("force"),
            new("dry-run"),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "skill uninstall");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "skill uninstall");
        }

        IReadOnlyList<string> rawAgents = parsed.GetValues("agent");
        bool flagAll = parsed.HasFlag("all");
        string? rawDir = parsed.GetValue("dir");
        string? rawScope = parsed.GetValue("scope");
        string? rawProjectDir = parsed.GetValue("project-dir");
        bool force = parsed.HasFlag("force");
        bool dryRun = parsed.HasFlag("dry-run");

        if (rawDir is null && !flagAll && rawAgents.Count == 0)
        {
            throw CliException.Usage(
                "Specify at least one uninstall target via '--agent <id>', '--all', or '--dir <path>'.",
                command: "skill uninstall");
        }

        if (rawDir is not null && (rawAgents.Count > 0 || flagAll || rawScope is not null || rawProjectDir is not null))
        {
            throw CliException.Usage(
                "Option '--dir' cannot be combined with '--agent', '--all', '--scope', or '--project-dir'.",
                command: "skill uninstall");
        }

        if (flagAll && rawAgents.Count > 0)
        {
            throw CliException.Usage("Option '--all' cannot be combined with '--agent'.", command: "skill uninstall");
        }

        string cliVersion = ctx.Env.GetCliVersion();
        EmbeddedSkillPackage skill = SkillCatalog.GetSkill(null, cliVersion, "skill uninstall");
        IReadOnlyList<SkillInstallTarget> targets;

        if (rawDir is not null)
        {
            targets = [SkillInstaller.BuildCustomDirectoryTarget(rawDir, ctx.Env.CurrentDirectory, skill.Name, "skill uninstall")];
        }
        else
        {
            SkillInstallScope scope = ResolveWriteScope(rawScope, rawProjectDir, "skill uninstall");
            string baseRoot = scope == SkillInstallScope.Global
                ? ctx.Env.UserProfileDirectory
                : CliPathHelper.ValidateSafeProjectDirectory(
                    rawProjectDir ?? ctx.Env.CurrentDirectory,
                    ctx.Env.CurrentDirectory,
                    ctx.Env.UserProfileDirectory,
                    "skill uninstall");

            List<HarnessDefinition> harnesses = flagAll
                ? [.. HarnessRegistry.All]
                : ResolveHarnessList(rawAgents, "skill uninstall");
            targets = SkillInstaller.DeduplicateTargets(harnesses, scope, baseRoot, skill.Name);
        }

        var results = new List<CliSkillOperationItemDto>(targets.Count);
        for (int i = 0; i < targets.Count; i++)
        {
            results.Add(SkillInstaller.UninstallFromTarget(
                targets[i],
                skill,
                force: force,
                dryRun: dryRun,
                commandContext: "skill uninstall"));
        }

        var dto = new CliSkillOperationDto("uninstall", skill.Name, cliVersion, dryRun, results, results.Count);
        return WriteOperationOutput(ctx, "skill uninstall", dto, warnings: null);
    }

    private static int HandleExport(CliContext ctx, ReadOnlySpan<string> args)
    {
        CliOptionSpec[] specs =
        [
            new("dir", ExpectsValue: true),
            new("force"),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "skill export");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "skill export");
        }

        string? rawDir = parsed.GetValue("dir");
        if (string.IsNullOrWhiteSpace(rawDir))
        {
            throw CliException.Usage("Option '--dir <parent-dir>' is required for 'skill export'.", command: "skill export");
        }

        string cliVersion = ctx.Env.GetCliVersion();
        EmbeddedSkillPackage skill = SkillCatalog.GetSkill(null, cliVersion, "skill export");
        SkillInstallTarget target = SkillInstaller.BuildCustomDirectoryTarget(rawDir, ctx.Env.CurrentDirectory, skill.Name, "skill export");

        CliSkillOperationItemDto item = SkillInstaller.InstallToTarget(
            target,
            skill,
            force: parsed.HasFlag("force"),
            dryRun: false,
            writeManifest: false,
            commandContext: "skill export");

        var dto = new CliSkillOperationDto("export", skill.Name, cliVersion, DryRun: false, [item], 1);
        return WriteOperationOutput(ctx, "skill export", dto, warnings: null);
    }

    private static void AppendScopeStatusEntries(
        List<CliSkillHarnessStatusDto> entries,
        SkillInstallScope scope,
        string baseRoot,
        EmbeddedSkillPackage skill,
        CliRuntimeEnvironment env)
    {
        string scopeName = scope.ToString().ToLowerInvariant();
        IReadOnlyList<HarnessDefinition> all = HarnessRegistry.All;
        var pathToHarnesses = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < all.Count; i++)
        {
            string dir = Path.TrimEndingDirectorySeparator(HarnessRegistry.GetSkillTargetDirectory(all[i], scope, baseRoot, skill.Name));
            if (!pathToHarnesses.TryGetValue(dir, out List<string>? list))
            {
                list = [];
                pathToHarnesses[dir] = list;
            }

            list.Add(all[i].Id);
        }

        for (int i = 0; i < all.Count; i++)
        {
            HarnessDefinition h = all[i];
            string dir = Path.TrimEndingDirectorySeparator(HarnessRegistry.GetSkillTargetDirectory(h, scope, baseRoot, skill.Name));
            bool detected = HarnessRegistry.IsHarnessDetected(h, scope, baseRoot, env);
            (string status, string? installedVersion) = SkillInstaller.InspectTargetStatus(dir, skill);
            List<string> sharers = pathToHarnesses[dir];
            IReadOnlyList<string>? sharedWith = sharers.Count > 1
                ? [.. sharers.Where(id => !string.Equals(id, h.Id, StringComparison.OrdinalIgnoreCase))]
                : null;

            entries.Add(new CliSkillHarnessStatusDto(
                HarnessId: h.Id,
                DisplayName: h.DisplayName,
                Scope: scopeName,
                TargetDirectory: dir,
                HarnessDetected: detected,
                Status: status,
                InstalledVersion: installedVersion,
                CurrentCliVersion: skill.Version,
                SharedWithHarnesses: sharedWith));
        }
    }

    private static SkillInstallScope ResolveWriteScope(string? rawScope, string? rawProjectDir, string commandContext)
    {
        if (string.IsNullOrWhiteSpace(rawScope))
        {
            return rawProjectDir is not null ? SkillInstallScope.Project : SkillInstallScope.Global;
        }

        return rawScope.Trim().ToLowerInvariant() switch
        {
            "global" => rawProjectDir is null
                ? SkillInstallScope.Global
                : throw CliException.Usage("Option '--project-dir' cannot be used with '--scope global'.", command: commandContext),
            "project" => SkillInstallScope.Project,
            _ => throw CliException.Usage(
                $"Invalid --scope value '{rawScope}'. Valid values: global, project.",
                command: commandContext),
        };
    }

    private static List<HarnessDefinition> ResolveHarnessList(IReadOnlyList<string> rawAgents, string commandContext)
    {
        var results = new List<HarnessDefinition>(rawAgents.Count);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < rawAgents.Count; i++)
        {
            string[] split = rawAgents[i].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            for (int s = 0; s < split.Length; s++)
            {
                HarnessDefinition resolved = HarnessRegistry.Resolve(split[s], commandContext);
                if (seen.Add(resolved.Id))
                {
                    results.Add(resolved);
                }
            }
        }

        if (results.Count == 0)
        {
            throw CliException.Usage("Option '--agent' must specify at least one harness ID.", command: commandContext);
        }

        return results;
    }

    private static int WriteOperationOutput(
        CliContext ctx,
        string commandName,
        CliSkillOperationDto dto,
        List<string>? warnings)
    {
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess(commandName, dto, CliJsonContext.Default.CliSkillOperationDto, warnings);
            return CliExitCodes.Success;
        }

        ctx.Output.WriteWarnings(warnings);
        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < dto.Results.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(dto.Results[i].TargetDirectory);
            }

            return CliExitCodes.Success;
        }

        string dryPrefix = dto.DryRun ? "[dry-run] " : string.Empty;
        for (int i = 0; i < dto.Results.Count; i++)
        {
            CliSkillOperationItemDto r = dto.Results[i];
            ctx.Output.Stdout.WriteLine(
                $"{dryPrefix}{r.Action}: {r.TargetDirectory} (harnesses: {string.Join(", ", r.Harnesses)}, files: {r.Files.Count})");
        }

        return CliExitCodes.Success;
    }

    private static CliException UnknownSubcommand(string sub)
    {
        string? suggestion = CliArgumentParser.SuggestClosest(sub, s_subcommands);
        string hint = suggestion is not null
            ? $"Did you mean 'sandvisor-cli skill {suggestion}'? Valid subcommands: {string.Join(", ", s_subcommands)}."
            : $"Valid subcommands: {string.Join(", ", s_subcommands)}.";
        return CliException.Usage($"Unknown 'skill' subcommand '{sub}'.", hint: hint, command: "skill");
    }
}
