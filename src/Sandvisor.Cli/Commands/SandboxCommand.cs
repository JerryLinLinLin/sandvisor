using System.Globalization;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;

namespace Sandvisor.Cli.Commands;

internal static class SandboxCommand
{
    private static readonly TimeSpan s_launchTimeout = TimeSpan.FromMinutes(15);

    private static readonly CliOptionSpec[] s_listOptions =
    [
        new("running"),
        new("lifecycle", ExpectsValue: true),
    ];

    private static readonly CliOptionSpec[] s_configOptions =
    [
        new("name", ExpectsValue: true),
        new("template", ExpectsValue: true),
        new("cpu", ExpectsValue: true),
        new("memory-mb", ExpectsValue: true),
        new("overcommit"),
        new("no-overcommit"),
        new("cold-discard"),
        new("no-cold-discard"),
        new("gpu", ExpectsValue: true),
        new("gpu-device", ExpectsValue: true),
        new("network", ExpectsValue: true),
        new("vpn-adapter", ExpectsValue: true),
        new("bridge-adapter", ExpectsValue: true),
        new("clipboard", ExpectsValue: true),
        new("audio"),
        new("no-audio"),
        new("mic"),
        new("no-mic"),
        new("printers"),
        new("no-printers"),
        new("com-ports"),
        new("no-com-ports"),
        new("monitoring"),
        new("no-monitoring"),
        new("api-hook"),
        new("no-api-hook"),
        new("border-color", ExpectsValue: true),
        new("pin"),
        new("no-pin"),
        new("add-share", ExpectsValue: true, Repeatable: true),
        new("remove-share", ExpectsValue: true, Repeatable: true),
        new("confirm-drive-root-rw"),
    ];

    private static readonly CliOptionSpec[] s_startOptions =
    [
        new("no-attach"),
        new("network", ExpectsValue: true),
        new("vpn-adapter", ExpectsValue: true),
        new("bridge-adapter", ExpectsValue: true),
        new("api-hook"),
        new("no-api-hook"),
    ];

    private static readonly CliOptionSpec[] s_launchOptions =
    [
        new("sandbox", ExpectsValue: true),
        new("mode", ExpectsValue: true),
        new("template", ExpectsValue: true),
        new("network", ExpectsValue: true),
        new("vpn-adapter", ExpectsValue: true),
        new("bridge-adapter", ExpectsValue: true),
        new("clipboard", ExpectsValue: true),
        new("monitoring"),
        new("no-monitoring"),
        new("api-hook"),
        new("no-api-hook"),
        new("gpu", ExpectsValue: true),
        new("gpu-device", ExpectsValue: true),
        new("args", ExpectsValue: true),
        new("no-attach"),
    ];

    private static readonly CliOptionSpec[] s_restartOptions =
    [
        new("no-attach"),
    ];

    private static readonly CliOptionSpec[] s_deleteOptions =
    [
        new("yes", ShortName: "y"),
    ];

    private static readonly CliOptionSpec[] s_shareAddOptions =
    [
        new("host", ExpectsValue: true),
        new("mode", ExpectsValue: true),
        new("guest", ExpectsValue: true),
        new("confirm-drive-root-rw"),
    ];

    private static readonly CliOptionSpec[] s_jobOutputOptions =
    [
        new("output-encoding", ExpectsValue: true),
    ];

    public static async Task<int> ExecuteAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "sandbox");
        }

        string sub = args[0].ToLowerInvariant();
        string[] rest = args[1..];

        return sub switch
        {
            "list" or "ls" => await HandleListAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "get" or "show" or "inspect" => await HandleGetAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "create" => await HandleCreateAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "update" or "set" => await HandleUpdateAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "delete" or "rm" => await HandleDeleteAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "start" => await HandleStartAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "launch" => await HandleLaunchAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "stop" => await ExecuteStopAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "restart" => await ExecuteRestartAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "save-state" => await ExecuteSaveStateAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "compact" => await HandleCompactAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "attach" => await HandleAttachAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "share" or "shares" => await HandleShareGroupAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "exec" => await ExecCommand.ExecuteAsync(rest, ctx, cancellationToken, commandName: "sandbox exec").ConfigureAwait(false),
            "cp" => await CpCommand.ExecuteAsync(rest, ctx, cancellationToken, commandName: "sandbox cp").ConfigureAwait(false),
            "gui" => await GuiCommand.ExecuteAsync(rest, ctx, cancellationToken, commandName: "sandbox gui").ConfigureAwait(false),
            "job" or "jobs" => await HandleJobGroupAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            _ => throw CliException.Usage(
                $"Unknown subcommand 'sandbox {args[0]}'.",
                hint: "Run 'sandvisor sandbox --help' to see available subcommands.",
                command: "sandbox"),
        };
    }

    public static async Task<int> ExecuteStopAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "sandbox stop");
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage("Usage: sandvisor stop <sandbox-id-or-name>", command: "sandbox stop");
        }

        string sandboxId = await ResourceResolver
            .ResolveSandboxIdForDirectCommandAsync(parsed.Positionals[0], ctx.Ipc, "sandbox stop", cancellationToken)
            .ConfigureAwait(false);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: sandboxId),
            "sandbox stop",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to stop sandbox.", "sandbox stop");
        }

        var dto = new CliSandboxActionDto(sandboxId, "stopped");
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("sandbox stop", dto, CliJsonContext.Default.CliSandboxActionDto);
        }
        else if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(sandboxId);
        }
        else
        {
            ctx.Output.Stdout.WriteLine($"Sandbox {sandboxId} stopped.");
        }

        return CliExitCodes.Success;
    }

    public static async Task<int> ExecuteSaveStateAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "sandbox save-state");
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage("Usage: sandvisor save-state <sandbox-id-or-name>", command: "sandbox save-state");
        }

        string sandboxId = await ResourceResolver
            .ResolveSandboxIdForDirectCommandAsync(parsed.Positionals[0], ctx.Ipc, "sandbox save-state", cancellationToken)
            .ConfigureAwait(false);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.SaveSandboxState, SandboxId: sandboxId),
            "sandbox save-state",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to save sandbox state.", "sandbox save-state");
        }

        var dto = new CliSandboxActionDto(sandboxId, "saved-state");
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("sandbox save-state", dto, CliJsonContext.Default.CliSandboxActionDto);
        }
        else if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(sandboxId);
        }
        else
        {
            ctx.Output.Stdout.WriteLine($"Sandbox {sandboxId} memory state saved.");
        }

        return CliExitCodes.Success;
    }

    public static async Task<int> ExecuteRestartAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_restartOptions, "sandbox restart");
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage("Usage: sandvisor restart <sandbox-id-or-name> [--no-attach]", command: "sandbox restart");
        }

        bool noAttach = parsed.HasFlag("no-attach");
        string sandboxId = await ResourceResolver
            .ResolveSandboxIdForDirectCommandAsync(parsed.Positionals[0], ctx.Ipc, "sandbox restart", cancellationToken)
            .ConfigureAwait(false);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RestartSandbox, SandboxId: sandboxId),
            "sandbox restart",
            cancellationToken,
            defaultTimeout: s_launchTimeout).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to restart sandbox.", "sandbox restart");
        }

        var warnings = new List<string>();
        if (!string.IsNullOrWhiteSpace(response.WarningMessage))
        {
            warnings.Add(response.WarningMessage);
        }

        bool? attached = null;
        if (response.LaunchedSandbox is not null && !noAttach)
        {
            (bool ok, string? err) = await DesktopAppActivator
                .LaunchOrActivateAsync(["--attach", response.LaunchedSandbox.SandboxId], ctx.Env, ctx.Logger, cancellationToken)
                .ConfigureAwait(false);
            attached = ok;
            if (!ok)
            {
                warnings.Add($"Sandbox '{sandboxId}' restarted, but attaching desktop RAIL display failed: {err ?? "Sandvisor.App.exe unavailable"}.");
            }
        }
        else if (response.LaunchedSandbox is not null)
        {
            attached = false;
        }

        var dto = new CliSandboxActionDto(
            SandboxId: sandboxId,
            Action: "restarted",
            Attached: attached,
            Sandbox: response.LaunchedSandbox is not null ? CliRunningSandboxDto.FromRunningInfo(response.LaunchedSandbox) : null);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("sandbox restart", dto, CliJsonContext.Default.CliSandboxActionDto, warnings);
        }
        else
        {
            ctx.Output.WriteWarnings(warnings);
            if (ctx.Output.IsQuiet)
            {
                ctx.Output.Stdout.WriteLine(sandboxId);
            }
            else
            {
                ctx.Output.Stdout.WriteLine($"Sandbox {sandboxId} restarted.");
            }
        }

        return CliExitCodes.Success;
    }

    private static async Task<int> HandleListAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_listOptions, "sandbox list");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected argument '{parsed.Positionals[0]}'.", command: "sandbox list");
        }

        bool runningOnly = parsed.HasFlag("running");
        LifecycleMode? lifecycleFilter = parsed.HasOption("lifecycle")
            ? CliValueParsers.ParseLifecycleMode(parsed.GetValue("lifecycle")!, "sandbox list")
            : null;

        IpcResponse status = await ResourceResolver
            .FetchStatusAsync(ctx.Ipc, "sandbox list", cancellationToken)
            .ConfigureAwait(false);

        IReadOnlyList<SandboxProfile> persisted = status.State?.Sandboxes ?? [];
        IReadOnlyList<RunningSandboxInfo> running = status.RunningSandboxes ?? [];
        var runningById = new Dictionary<string, RunningSandboxInfo>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < running.Count; i++)
        {
            runningById[running[i].SandboxId] = running[i];
        }

        var list = new List<CliSandboxDto>(persisted.Count + running.Count);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < persisted.Count; i++)
        {
            SandboxProfile p = persisted[i];
            seen.Add(p.Id);
            runningById.TryGetValue(p.Id, out RunningSandboxInfo? r);
            if (runningOnly && r is null)
            {
                continue;
            }

            if (lifecycleFilter.HasValue && p.LifecycleMode != lifecycleFilter.Value)
            {
                continue;
            }

            list.Add(CliSandboxDto.FromProfile(p, status.State, r));
        }

        for (int i = 0; i < running.Count; i++)
        {
            RunningSandboxInfo r = running[i];
            if (!seen.Add(r.SandboxId))
            {
                continue;
            }

            if (lifecycleFilter.HasValue && r.LifecycleMode != lifecycleFilter.Value)
            {
                continue;
            }

            list.Add(CliSandboxDto.FromTransientRunning(r));
        }

        var dto = new CliSandboxListDto(
            Sandboxes: list,
            Count: list.Count,
            HasAdminAccess: status.HasAdminAccess,
            HasOtherUsersResources: status.HasOtherUsersResources);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("sandbox list", dto, CliJsonContext.Default.CliSandboxListDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < list.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(list[i].Id);
            }

            return CliExitCodes.Success;
        }

        if (list.Count == 0)
        {
            ctx.Output.Stdout.WriteLine("No sandboxes found.");
            return CliExitCodes.Success;
        }

        var rows = new List<string[]>(list.Count);
        for (int i = 0; i < list.Count; i++)
        {
            CliSandboxDto s = list[i];
            string statusCol = s.IsOutdated ? $"{s.State} (outdated)" : s.State.ToString();
            rows.Add(
            [
                s.Id,
                s.Name,
                s.LifecycleMode.ToString(),
                statusCol,
                CliValueParsers.FormatNetworkModeCli(s.Network.Mode),
                CliTextFormatter.FormatBytes(s.FileSizeBytes),
                s.Snapshots.Count.ToString(CultureInfo.InvariantCulture),
            ]);
        }

        CliTextFormatter.WriteTable(
            ctx.Output.Stdout,
            ["ID", "NAME", "MODE", "STATE", "NETWORK", "DISK", "SNAPSHOTS"],
            rows);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleGetAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "sandbox get");
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage("Usage: sandvisor sandbox get <id-or-name>", command: "sandbox get");
        }

        (_, IpcResponse status, SandboxProfile? profile, RunningSandboxInfo? running) =
            await ResourceResolver.ResolveSandboxDetailsWithElevationAsync(
                parsed.Positionals[0],
                ctx.Ipc,
                "sandbox get",
                cancellationToken).ConfigureAwait(false);

        CliSandboxDto dto = profile is not null
            ? CliSandboxDto.FromProfile(profile, status.State, running)
            : CliSandboxDto.FromTransientRunning(running!);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("sandbox get", dto, CliJsonContext.Default.CliSandboxDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(dto.Id);
            return CliExitCodes.Success;
        }

        CliTextFormatter.WriteKeyValues(ctx.Output.Stdout,
        [
            ("ID", dto.Id),
            ("Name", dto.Name),
            ("Lifecycle", dto.LifecycleMode.ToString()),
            ("State", dto.IsOutdated ? $"{dto.State} (outdated)" : dto.State.ToString()),
            ("Template ID", string.IsNullOrWhiteSpace(dto.TemplateId) ? "-" : dto.TemplateId),
            ("CPU / Memory", $"{dto.Resources.ProcessorCount} vCPU / {dto.Resources.MemoryLimitMb} MB"),
            ("GPU", dto.Gpu.Mode == GpuMode.SpecificDevice ? $"specific ({dto.Gpu.DeviceInterfacePath})" : CliValueParsers.FormatGpuModeCli(dto.Gpu.Mode)),
            ("Network", FormatNetworkSummary(dto.Network)),
            ("Clipboard", CliValueParsers.FormatClipboardModeCli(dto.Redirection.Clipboard)),
            ("Behavior Monitoring", dto.EnableBehaviorMonitoring == false ? "off" : "on"),
            ("API Hooking", dto.EnableApiHooking == true ? "on" : "off"),
            ("Border Color", dto.BorderAccentHex),
            ("Disk Size", CliTextFormatter.FormatBytes(dto.FileSizeBytes)),
            ("Saved State", dto.HasSavedState ? "present" : "none"),
            ("Shared Folders", dto.SharedFolders.Count.ToString(CultureInfo.InvariantCulture)),
            ("Session Mounts", (dto.ActiveSessionMounts?.Count ?? 0).ToString(CultureInfo.InvariantCulture)),
            ("Snapshots", dto.Snapshots.Count.ToString(CultureInfo.InvariantCulture)),
            ("Last Used", CliTextFormatter.FormatTimestamp(dto.LastUsedAtUtc)),
        ]);

        return CliExitCodes.Success;
    }

    private static async Task<int> HandleCreateAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_configOptions, "sandbox create");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "sandbox create");
        }

        if (parsed.GetValues("remove-share").Count > 0)
        {
            throw CliException.Usage("Option '--remove-share' is only valid on 'sandbox update'.", command: "sandbox create");
        }

        string? name = parsed.GetValue("name")?.Trim();
        if (string.IsNullOrWhiteSpace(name))
        {
            throw CliException.Usage("Option '--name <name>' is required for 'sandbox create'.", command: "sandbox create");
        }

        IpcResponse status = await ResourceResolver
            .FetchStatusAsync(ctx.Ipc, "sandbox create", cancellationToken)
            .ConfigureAwait(false);
        SandvisorGlobalSettings settings = status.State?.Settings
            ?? new SandvisorGlobalSettings(SandvisorConstants.DefaultDataRoot);

        string templateId = string.Empty;
        string? rawTemplate = parsed.GetValue("template");
        if (!string.IsNullOrWhiteSpace(rawTemplate))
        {
            templateId = ResourceResolver.ResolveTemplateIdFromStatus(rawTemplate, status, "sandbox create");
        }
        else if (!string.IsNullOrWhiteSpace(settings.DefaultTemplateId))
        {
            templateId = settings.DefaultTemplateId;
        }

        NetworkProfileConfig defaultNetwork =
            settings.DefaultCustomNetworkProfile is not null
            && settings.DefaultCustomNetworkProfile.Mode == settings.DefaultNetworkMode
                ? settings.DefaultCustomNetworkProfile
                : new NetworkProfileConfig(settings.DefaultNetworkMode);

        var seedProfile = new SandboxProfile(
            Id: string.Empty,
            Name: name,
            TemplateId: templateId,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: string.Empty,
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(
                ProcessorCount: Math.Clamp(settings.DefaultProcessorCount, 1, Environment.ProcessorCount),
                MemoryLimitMb: Math.Clamp(settings.DefaultMemoryLimitMb, 1024, 65536)),
            Gpu: new GpuSettings(settings.DefaultGpuMode == GpuMode.MirrorAll ? GpuMode.Default : settings.DefaultGpuMode),
            Network: defaultNetwork,
            Redirection: new DeviceRedirectionSettings(Clipboard: settings.DefaultClipboardMode),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: settings.DefaultBorderAccentHex,
            PinnedOnHome: false,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            LastUsedAtUtc: DateTimeOffset.UtcNow,
            EnableBehaviorMonitoring: settings.EnableBehaviorMonitoring,
            EnableApiHooking: settings.EnableApiHooking);

        SandboxProfile configured = ApplyProfileOptions(seedProfile, parsed, ctx, isRunningEphemeral: false, hasPlan9Device: true, "sandbox create");

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.UpsertSandbox, Profile: configured),
            "sandbox create",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success || response.Sandbox is null)
        {
            throw CliException.FromIpcResponse(response, "Failed to create sandbox.", "sandbox create");
        }

        var warnings = CollectWarnings(response.WarningMessage);
        CliSandboxDto sandboxDto = CliSandboxDto.FromProfile(response.Sandbox, response.State, running: null);
        var dto = new CliSandboxMutationDto(sandboxDto, response.RequiresRestart, response.LiveAppliedChanges);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("sandbox create", dto, CliJsonContext.Default.CliSandboxMutationDto, warnings);
            return CliExitCodes.Success;
        }

        ctx.Output.WriteWarnings(warnings);
        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(sandboxDto.Id);
            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine($"Created persistent sandbox '{sandboxDto.Name}' ({sandboxDto.Id}).");
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleUpdateAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_configOptions, "sandbox update");
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage("Usage: sandvisor sandbox update <id-or-name> [options]", command: "sandbox update");
        }

        if (parsed.HasOption("template"))
        {
            throw CliException.Usage("Option '--template' cannot be changed on an existing sandbox.", command: "sandbox update");
        }

        (_, _, SandboxProfile? existing, RunningSandboxInfo? running) =
            await ResourceResolver.ResolveSandboxDetailsWithElevationAsync(
                parsed.Positionals[0],
                ctx.Ipc,
                "sandbox update",
                cancellationToken,
                rejectMaintenance: true).ConfigureAwait(false);

        bool isRunningEphemeral = existing is null && running is not null && running.LifecycleMode == LifecycleMode.Ephemeral;
        SandboxProfile baseProfile = existing ?? BuildProfileFromTransientRunning(running!);
        SandboxProfile updatedProfile = ApplyProfileOptions(
            baseProfile,
            parsed,
            ctx,
            isRunningEphemeral: isRunningEphemeral,
            hasPlan9Device: running?.HasPlan9Device ?? true,
            "sandbox update");

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.UpsertSandbox, Profile: updatedProfile),
            "sandbox update",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success || response.Sandbox is null)
        {
            throw CliException.FromIpcResponse(response, "Failed to update sandbox.", "sandbox update");
        }

        var warnings = CollectWarnings(response.WarningMessage);
        if (response.RequiresRestart)
        {
            warnings.Add("Some changes require restarting the sandbox to take effect.");
        }

        CliSandboxDto sandboxDto = CliSandboxDto.FromProfile(response.Sandbox, response.State, running, preferProfileState: true);
        var dto = new CliSandboxMutationDto(sandboxDto, response.RequiresRestart, response.LiveAppliedChanges);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("sandbox update", dto, CliJsonContext.Default.CliSandboxMutationDto, warnings);
            return CliExitCodes.Success;
        }

        ctx.Output.WriteWarnings(warnings);
        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(sandboxDto.Id);
            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine($"Updated sandbox '{sandboxDto.Name}' ({sandboxDto.Id}).");
        if (response.LiveAppliedChanges is { Count: > 0 })
        {
            ctx.Output.Stdout.WriteLine($"Live-applied changes: {string.Join(", ", response.LiveAppliedChanges)}");
        }

        return CliExitCodes.Success;
    }

    private static async Task<int> HandleDeleteAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_deleteOptions, "sandbox delete");
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage("Usage: sandvisor sandbox delete <id-or-name> [--yes]", command: "sandbox delete");
        }

        string sandboxId = await ResourceResolver
            .ResolveSandboxIdForDirectCommandAsync(parsed.Positionals[0], ctx.Ipc, "sandbox delete", cancellationToken)
            .ConfigureAwait(false);

        ctx.Output.EnsureConfirmed(
            parsed.HasFlag("yes"),
            $"permanently deleting sandbox '{sandboxId}' and its VHDX disk/snapshots",
            "sandbox delete");

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.DeleteSandbox, SandboxId: sandboxId),
            "sandbox delete",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to delete sandbox.", "sandbox delete");
        }

        var dto = new CliSandboxActionDto(sandboxId, "deleted");
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("sandbox delete", dto, CliJsonContext.Default.CliSandboxActionDto);
        }
        else if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(sandboxId);
        }
        else
        {
            ctx.Output.Stdout.WriteLine($"Sandbox {sandboxId} deleted.");
        }

        return CliExitCodes.Success;
    }

    private static async Task<int> HandleStartAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_startOptions, "sandbox start");
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage("Usage: sandvisor sandbox start <id-or-name> [--no-attach] [--network ...] [--api-hook|--no-api-hook]", command: "sandbox start");
        }

        string sandboxId = await ResourceResolver
            .ResolveSandboxIdForDirectCommandAsync(parsed.Positionals[0], ctx.Ipc, "sandbox start", cancellationToken)
            .ConfigureAwait(false);

        bool? apiHookOverride = parsed.GetMutuallyExclusiveBool("api-hook", "no-api-hook", "sandbox start");
        NetworkIsolationMode? networkOverride = parsed.HasOption("network")
            ? CliValueParsers.ParseNetworkMode(parsed.GetValue("network")!, "sandbox start")
            : null;
        string? vpnAdapter = parsed.GetValue("vpn-adapter");
        string? bridgeAdapter = parsed.GetValue("bridge-adapter");
        NetworkProfileConfig? customNetwork = null;

        if (!string.IsNullOrWhiteSpace(vpnAdapter) || !string.IsNullOrWhiteSpace(bridgeAdapter))
        {
            customNetwork = CliValueParsers.BuildNetworkProfileWithOverrides(
                existing: null,
                modeOverride: networkOverride,
                vpnAdapter: vpnAdapter,
                bridgeAdapter: bridgeAdapter,
                commandContext: "sandbox start");
            networkOverride = customNetwork.Mode;
        }

        var launchRequest = new LaunchSandboxRequest(
            TargetPath: null,
            Arguments: null,
            LifecycleMode: LifecycleMode.Persistent,
            SandboxId: sandboxId,
            NetworkOverride: networkOverride,
            CustomNetworkProfile: customNetwork,
            ApiHookingOverride: apiHookOverride);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.LaunchSandbox, Launch: launchRequest),
            "sandbox start",
            cancellationToken,
            defaultTimeout: s_launchTimeout).ConfigureAwait(false);

        if (!response.Success || response.LaunchedSandbox is null)
        {
            throw CliException.FromIpcResponse(response, "Failed to start sandbox.", "sandbox start");
        }

        var warnings = CollectWarnings(response.WarningMessage);
        bool attached = false;
        if (!parsed.HasFlag("no-attach"))
        {
            (bool ok, string? err) = await DesktopAppActivator
                .LaunchOrActivateAsync(["--attach", response.LaunchedSandbox.SandboxId], ctx.Env, ctx.Logger, cancellationToken)
                .ConfigureAwait(false);
            attached = ok;
            if (!ok)
            {
                warnings.Add($"Sandbox '{sandboxId}' started, but attaching desktop RAIL display failed: {err ?? "Sandvisor.App.exe unavailable"}.");
            }
        }

        var dto = new CliSandboxActionDto(
            SandboxId: response.LaunchedSandbox.SandboxId,
            Action: "started",
            Attached: attached,
            Sandbox: CliRunningSandboxDto.FromRunningInfo(response.LaunchedSandbox));

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("sandbox start", dto, CliJsonContext.Default.CliSandboxActionDto, warnings);
        }
        else
        {
            ctx.Output.WriteWarnings(warnings);
            if (ctx.Output.IsQuiet)
            {
                ctx.Output.Stdout.WriteLine(dto.SandboxId);
            }
            else
            {
                ctx.Output.Stdout.WriteLine($"Sandbox '{response.LaunchedSandbox.Name}' ({dto.SandboxId}) started (attached={attached}).");
            }
        }

        return CliExitCodes.Success;
    }

    private static async Task<int> HandleLaunchAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        const string Cmd = "sandbox launch";
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_launchOptions, Cmd);
        if (parsed.Positionals.Count > 1)
        {
            throw CliException.Usage(
                "Usage: sandvisor sandbox launch [<sandbox-id-or-name> | <target-path>] [--sandbox <id-or-name>] [--mode ephemeral|persistent] [--template <id-or-name>] [--network ...] [--monitoring|--no-monitoring] [--api-hook|--no-api-hook] [--no-attach]",
                command: Cmd);
        }

        bool hasModeOption = parsed.HasOption("mode");
        LifecycleMode mode = hasModeOption
            ? CliValueParsers.ParseLifecycleMode(parsed.GetValue("mode")!, Cmd)
            : LifecycleMode.Ephemeral;

        string? sandboxArg = parsed.GetValue("sandbox");
        string? templateArg = parsed.GetValue("template");
        string? rawPositional = parsed.Positionals.Count == 1 ? parsed.Positionals[0].Trim() : null;
        string? targetPath = null;

        if (!string.IsNullOrWhiteSpace(rawPositional))
        {
            bool looksLikeLocalPath = File.Exists(rawPositional)
                || Directory.Exists(rawPositional)
                || Path.IsPathRooted(rawPositional)
                || rawPositional.Contains('\\')
                || rawPositional.Contains('/');

            if (!string.IsNullOrWhiteSpace(sandboxArg) || hasModeOption || !string.IsNullOrWhiteSpace(templateArg) || looksLikeLocalPath)
            {
                targetPath = CliPathHelper.NormalizeLocalHostPath(rawPositional, ctx.Env.CurrentDirectory, "target path", Cmd);
            }
            else
            {
                sandboxArg = rawPositional;
            }
        }

        NetworkIsolationMode? networkOverride = parsed.HasOption("network")
            ? CliValueParsers.ParseNetworkMode(parsed.GetValue("network")!, Cmd)
            : null;
        string? vpnAdapter = parsed.GetValue("vpn-adapter");
        string? bridgeAdapter = parsed.GetValue("bridge-adapter");
        ClipboardMode? clipboardOverride = parsed.HasOption("clipboard")
            ? CliValueParsers.ParseClipboardMode(parsed.GetValue("clipboard")!, Cmd)
            : null;
        bool? monitoringOverride = parsed.GetMutuallyExclusiveBool("monitoring", "no-monitoring", Cmd);
        bool? apiHookOverride = parsed.GetMutuallyExclusiveBool("api-hook", "no-api-hook", Cmd);
        GpuMode? gpuModeOverride = parsed.HasOption("gpu")
            ? CliValueParsers.ParseGpuMode(parsed.GetValue("gpu")!, Cmd, allowSpecific: true)
            : null;
        string? gpuDevicePath = parsed.GetValue("gpu-device")?.Trim();
        string? passThroughArgs = parsed.GetValue("args");
        bool noAttach = parsed.HasFlag("no-attach");

        if (gpuModeOverride == GpuMode.SpecificDevice && string.IsNullOrWhiteSpace(gpuDevicePath))
        {
            throw CliException.Usage("Option '--gpu specific' requires '--gpu-device <interface-path>'.", command: Cmd);
        }

        if (!string.IsNullOrWhiteSpace(gpuDevicePath) && gpuModeOverride != GpuMode.SpecificDevice)
        {
            throw CliException.Usage("Option '--gpu-device' may only be used together with '--gpu specific'.", command: Cmd);
        }

        NetworkProfileConfig? customNetwork = null;
        if (!string.IsNullOrWhiteSpace(vpnAdapter) || !string.IsNullOrWhiteSpace(bridgeAdapter))
        {
            customNetwork = CliValueParsers.BuildNetworkProfileWithOverrides(
                existing: null,
                modeOverride: networkOverride,
                vpnAdapter: vpnAdapter,
                bridgeAdapter: bridgeAdapter,
                commandContext: Cmd);
            networkOverride = customNetwork.Mode;
        }

        string? resolvedSandboxId = null;
        if (!string.IsNullOrWhiteSpace(sandboxArg))
        {
            resolvedSandboxId = await ResourceResolver
                .ResolveSandboxIdForDirectCommandAsync(sandboxArg, ctx.Ipc, Cmd, cancellationToken)
                .ConfigureAwait(false);
            if (!hasModeOption)
            {
                mode = LifecycleMode.Persistent;
            }
        }

        string? resolvedTemplateId = null;
        if (!string.IsNullOrWhiteSpace(templateArg))
        {
            resolvedTemplateId = await ResourceResolver
                .ResolveTemplateIdForDirectCommandAsync(templateArg, ctx.Ipc, Cmd, cancellationToken)
                .ConfigureAwait(false);
        }

        string operationId = Guid.NewGuid().ToString("N");
        var launchRequest = new LaunchSandboxRequest(
            TargetPath: targetPath,
            Arguments: passThroughArgs,
            LifecycleMode: mode,
            SandboxId: resolvedSandboxId,
            TemplateId: resolvedTemplateId,
            NetworkOverride: networkOverride,
            CustomNetworkProfile: customNetwork,
            ClipboardOverride: clipboardOverride,
            BehaviorMonitoringOverride: monitoringOverride,
            GpuModeOverride: gpuModeOverride,
            OperationId: operationId,
            GpuDeviceInterfacePathOverride: gpuDevicePath,
            ApiHookingOverride: apiHookOverride);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.LaunchSandbox, Launch: launchRequest),
            Cmd,
            cancellationToken,
            defaultTimeout: s_launchTimeout).ConfigureAwait(false);

        if (!response.Success || response.LaunchedSandbox is null)
        {
            throw CliException.FromIpcResponse(response, "Failed to launch sandbox.", Cmd);
        }

        RunningSandboxInfo launched = response.LaunchedSandbox;
        var warnings = CollectWarnings(response.WarningMessage);
        bool attached = false;
        if (!noAttach)
        {
            (bool ok, string? err) = await DesktopAppActivator
                .LaunchOrActivateAsync(["--attach", launched.SandboxId], ctx.Env, ctx.Logger, cancellationToken)
                .ConfigureAwait(false);
            attached = ok;
            if (!ok)
            {
                warnings.Add($"Sandbox '{launched.SandboxId}' started, but attaching desktop RAIL display failed: {err ?? "Sandvisor.App.exe unavailable"}.");
            }
        }

        var dto = new CliLaunchResultDto(
            SandboxId: launched.SandboxId,
            Name: launched.Name,
            State: launched.State,
            LifecycleMode: launched.LifecycleMode,
            NetworkMode: launched.NetworkMode,
            Attached: attached,
            OperationId: operationId,
            Sandbox: CliRunningSandboxDto.FromRunningInfo(launched));

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess(Cmd, dto, CliJsonContext.Default.CliLaunchResultDto, warnings);
            return CliExitCodes.Success;
        }

        ctx.Output.WriteWarnings(warnings);
        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(launched.SandboxId);
            return CliExitCodes.Success;
        }

        CliTextFormatter.WriteKeyValues(ctx.Output.Stdout,
        [
            ("Sandbox ID", launched.SandboxId),
            ("Name", launched.Name),
            ("State", launched.State.ToString()),
            ("Mode", launched.LifecycleMode.ToString()),
            ("Network", CliValueParsers.FormatNetworkModeCli(launched.NetworkMode)),
            ("API Hooking", launched.IsApiHookingEnabled ? "on" : "off"),
            ("Attached", attached ? "yes" : "no"),
        ]);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleCompactAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "sandbox compact");
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage("Usage: sandvisor sandbox compact <id-or-name>", command: "sandbox compact");
        }

        string sandboxId = await ResourceResolver
            .ResolveSandboxIdForDirectCommandAsync(parsed.Positionals[0], ctx.Ipc, "sandbox compact", cancellationToken)
            .ConfigureAwait(false);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.CompactSandboxDisk, SandboxId: sandboxId),
            "sandbox compact",
            cancellationToken,
            defaultTimeout: TimeSpan.FromMinutes(15)).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to compact sandbox disk.", "sandbox compact");
        }

        long savedBytes = response.CompactedSavedBytes ?? 0;
        var dto = new CliSandboxActionDto(sandboxId, "compacted", CompactedSavedBytes: savedBytes);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("sandbox compact", dto, CliJsonContext.Default.CliSandboxActionDto);
        }
        else if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(savedBytes.ToString(CultureInfo.InvariantCulture));
        }
        else
        {
            ctx.Output.Stdout.WriteLine($"Compacted sandbox {sandboxId} (reclaimed {CliTextFormatter.FormatBytes(savedBytes)}).");
        }

        return CliExitCodes.Success;
    }

    private static async Task<int> HandleAttachAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "sandbox attach");
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage("Usage: sandvisor sandbox attach <id-or-name>", command: "sandbox attach");
        }

        (string sandboxId, _, SandboxProfile? persisted, RunningSandboxInfo? running) =
            await ResourceResolver.ResolveSandboxDetailsWithElevationAsync(
                parsed.Positionals[0],
                ctx.Ipc,
                "sandbox attach",
                cancellationToken).ConfigureAwait(false);

        if (running is null)
        {
            if (persisted is not null)
            {
                throw CliException.PreconditionFailed(
                    IpcErrorCodes.PreconditionFailed,
                    $"Sandbox '{persisted.Name}' ({sandboxId}) is not currently running.",
                    hint: $"Start it first with 'sandvisor sandbox start {sandboxId}'.",
                    command: "sandbox attach");
            }

            throw CliException.NotFound($"Sandbox '{sandboxId}' was not found.", command: "sandbox attach");
        }

        await ctx.Ipc.RevokeLeaseNowAsync().ConfigureAwait(false);

        (bool ok, string? err) = await DesktopAppActivator
            .LaunchOrActivateAsync(["--attach", running.SandboxId], ctx.Env, ctx.Logger, cancellationToken)
            .ConfigureAwait(false);
        if (!ok)
        {
            throw CliException.General("DesktopAppUnavailable", err ?? "Sandvisor.App.exe not found next to sandvisor.exe.", command: "sandbox attach");
        }

        var dto = new CliSandboxActionDto(running.SandboxId, "attached", Attached: true, Sandbox: CliRunningSandboxDto.FromRunningInfo(running));
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("sandbox attach", dto, CliJsonContext.Default.CliSandboxActionDto);
        }
        else if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(running.SandboxId);
        }
        else
        {
            ctx.Output.Stdout.WriteLine($"Attached desktop display to sandbox '{running.Name}' ({running.SandboxId}).");
        }

        return CliExitCodes.Success;
    }

    private static async Task<int> HandleShareGroupAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0)
        {
            throw CliException.Usage(
                "Usage: sandvisor sandbox share <list|add|remove|unmount> <sandbox-id-or-name> ...",
                command: "sandbox share");
        }

        string sub = args[0].ToLowerInvariant();
        string[] rest = args[1..];

        return sub switch
        {
            "list" or "ls" => await HandleShareListAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "add" => await HandleShareAddAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "remove" or "rm" => await HandleShareRemoveAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "unmount" => await HandleShareUnmountAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            _ => throw CliException.Usage(
                $"Unknown subcommand 'sandbox share {args[0]}'. Valid subcommands: list, add, remove, unmount.",
                command: "sandbox share"),
        };
    }

    private static async Task<int> HandleShareListAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "sandbox share list");
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage("Usage: sandvisor sandbox share list <sandbox-id-or-name>", command: "sandbox share list");
        }

        (string sandboxId, _, SandboxProfile? profile, RunningSandboxInfo? running) =
            await ResourceResolver.ResolveSandboxDetailsWithElevationAsync(
                parsed.Positionals[0],
                ctx.Ipc,
                "sandbox share list",
                cancellationToken).ConfigureAwait(false);

        IReadOnlyList<SharedFolderRule> profileShares = running?.ActiveSharedFolders ?? profile?.SharedFolders ?? [];
        IReadOnlyList<SessionMountInfo> sessionMounts = running?.ActiveSessionMounts ?? [];

        var dto = new CliShareListDto(sandboxId, profileShares, sessionMounts);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("sandbox share list", dto, CliJsonContext.Default.CliShareListDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < profileShares.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(profileShares[i].Id);
            }

            for (int i = 0; i < sessionMounts.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(sessionMounts[i].ShareId);
            }

            return CliExitCodes.Success;
        }

        if (profileShares.Count == 0 && sessionMounts.Count == 0)
        {
            ctx.Output.Stdout.WriteLine("No shared folders or active session mounts.");
            return CliExitCodes.Success;
        }

        var rows = new List<string[]>(profileShares.Count + sessionMounts.Count);
        for (int i = 0; i < profileShares.Count; i++)
        {
            SharedFolderRule s = profileShares[i];
            string modeStr = s.UseSingleCopy ? "copy" : (s.ReadOnly ? "ro" : "rw");
            rows.Add([s.Id, "profile", s.IsFile ? "file" : "folder", modeStr, s.HostPath, s.GuestMountPath]);
        }

        for (int i = 0; i < sessionMounts.Count; i++)
        {
            SessionMountInfo m = sessionMounts[i];
            rows.Add([m.ShareId, "session", m.IsFile ? "file" : "folder", m.ReadOnly ? "ro" : "rw", m.HostPath, m.GuestMountPath]);
        }

        CliTextFormatter.WriteTable(
            ctx.Output.Stdout,
            ["ID", "SCOPE", "KIND", "MODE", "HOST PATH", "GUEST PATH"],
            rows);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleShareAddAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_shareAddOptions, "sandbox share add");
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage(
                "Usage: sandvisor sandbox share add <sandbox-id-or-name> --host <path> --mode <ro|rw|copy> [--guest <guest-path>] [--confirm-drive-root-rw]",
                command: "sandbox share add");
        }

        string? rawHost = parsed.GetValue("host");
        string? rawMode = parsed.GetValue("mode");
        if (string.IsNullOrWhiteSpace(rawHost) || string.IsNullOrWhiteSpace(rawMode))
        {
            throw CliException.Usage("Options '--host <path>' and '--mode <ro|rw|copy>' are required.", command: "sandbox share add");
        }

        (string sandboxId, _, SandboxProfile? existing, RunningSandboxInfo? running) =
            await ResourceResolver.ResolveSandboxDetailsWithElevationAsync(
                parsed.Positionals[0],
                ctx.Ipc,
                "sandbox share add",
                cancellationToken,
                rejectMaintenance: true).ConfigureAwait(false);
        bool isRunningEphemeral = existing is null && running is not null && running.LifecycleMode == LifecycleMode.Ephemeral;
        SandboxProfile baseProfile = existing ?? BuildProfileFromTransientRunning(running!);

        SharedFolderRule newRule = BuildValidatedShareRule(
            rawHost,
            rawMode,
            parsed.GetValue("guest"),
            parsed.HasFlag("confirm-drive-root-rw"),
            ctx,
            isRunningEphemeral,
            running?.HasPlan9Device ?? true,
            "sandbox share add");

        var updatedShares = new List<SharedFolderRule>(baseProfile.SharedFolders.Count + 1);
        updatedShares.AddRange(baseProfile.SharedFolders);
        updatedShares.Add(newRule);

        SandboxProfile updatedProfile = baseProfile with { SharedFolders = updatedShares };
        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.UpsertSandbox, Profile: updatedProfile),
            "sandbox share add",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success || response.Sandbox is null)
        {
            throw CliException.FromIpcResponse(response, "Failed to add shared folder.", "sandbox share add");
        }

        var warnings = CollectWarnings(response.WarningMessage);
        if (response.RequiresRestart)
        {
            warnings.Add("Share added to sandbox profile; restart the sandbox for it to mount.");
        }

        CliSandboxDto sandboxDto = CliSandboxDto.FromProfile(response.Sandbox, response.State, running, preferProfileState: true);
        var dto = new CliSandboxMutationDto(sandboxDto, response.RequiresRestart, response.LiveAppliedChanges);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("sandbox share add", dto, CliJsonContext.Default.CliSandboxMutationDto, warnings);
        }
        else
        {
            ctx.Output.WriteWarnings(warnings);
            if (ctx.Output.IsQuiet)
            {
                ctx.Output.Stdout.WriteLine(newRule.Id);
            }
            else
            {
                ctx.Output.Stdout.WriteLine($"Added share '{newRule.Id}' ({newRule.HostPath} -> {newRule.GuestMountPath}) on sandbox {sandboxId}.");
            }
        }

        return CliExitCodes.Success;
    }

    private static async Task<int> HandleShareRemoveAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "sandbox share remove");
        if (parsed.Positionals.Count != 2)
        {
            throw CliException.Usage(
                "Usage: sandvisor sandbox share remove <sandbox-id-or-name> <share-id-or-host-path>",
                command: "sandbox share remove");
        }

        (string sandboxId, _, SandboxProfile? existing, RunningSandboxInfo? running) =
            await ResourceResolver.ResolveSandboxDetailsWithElevationAsync(
                parsed.Positionals[0],
                ctx.Ipc,
                "sandbox share remove",
                cancellationToken,
                rejectMaintenance: true).ConfigureAwait(false);
        SandboxProfile baseProfile = existing ?? BuildProfileFromTransientRunning(running!);

        string targetSelector = parsed.Positionals[1].Trim();
        var kept = new List<SharedFolderRule>(baseProfile.SharedFolders.Count);
        bool removed = false;

        for (int i = 0; i < baseProfile.SharedFolders.Count; i++)
        {
            SharedFolderRule rule = baseProfile.SharedFolders[i];
            if (string.Equals(rule.Id, targetSelector, StringComparison.OrdinalIgnoreCase)
                || string.Equals(rule.HostPath, targetSelector, StringComparison.OrdinalIgnoreCase))
            {
                removed = true;
                continue;
            }

            kept.Add(rule);
        }

        if (!removed)
        {
            if (running?.ActiveSessionMounts is { Count: > 0 })
            {
                for (int i = 0; i < running.ActiveSessionMounts.Count; i++)
                {
                    if (string.Equals(running.ActiveSessionMounts[i].ShareId, targetSelector, StringComparison.OrdinalIgnoreCase)
                        || string.Equals(running.ActiveSessionMounts[i].HostPath, targetSelector, StringComparison.OrdinalIgnoreCase))
                    {
                        throw CliException.PreconditionFailed(
                            IpcErrorCodes.PreconditionFailed,
                            $"'{targetSelector}' is a temporary session mount, not a profile share.",
                            hint: $"Unmount it with 'sandvisor sandbox share unmount {sandboxId} {running.ActiveSessionMounts[i].ShareId}'.",
                            command: "sandbox share remove");
                    }
                }
            }

            throw CliException.NotFound(
                $"Share '{targetSelector}' was not found on sandbox '{sandboxId}'.",
                hint: $"Run 'sandvisor sandbox share list {sandboxId}' to see configured shares.",
                command: "sandbox share remove");
        }

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.UpsertSandbox, Profile: baseProfile with { SharedFolders = kept }),
            "sandbox share remove",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success || response.Sandbox is null)
        {
            throw CliException.FromIpcResponse(response, "Failed to remove shared folder.", "sandbox share remove");
        }

        var warnings = CollectWarnings(response.WarningMessage);
        if (response.RequiresRestart)
        {
            warnings.Add("Share removed from sandbox profile; restart the sandbox for changes to take full effect.");
        }

        CliSandboxDto sandboxDto = CliSandboxDto.FromProfile(response.Sandbox, response.State, running, preferProfileState: true);
        var dto = new CliSandboxMutationDto(sandboxDto, response.RequiresRestart, response.LiveAppliedChanges);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("sandbox share remove", dto, CliJsonContext.Default.CliSandboxMutationDto, warnings);
        }
        else
        {
            ctx.Output.WriteWarnings(warnings);
            if (ctx.Output.IsQuiet)
            {
                ctx.Output.Stdout.WriteLine(targetSelector);
            }
            else
            {
                ctx.Output.Stdout.WriteLine($"Removed share '{targetSelector}' from sandbox {sandboxId}.");
            }
        }

        return CliExitCodes.Success;
    }

    private static async Task<int> HandleShareUnmountAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "sandbox share unmount");
        if (parsed.Positionals.Count != 2)
        {
            throw CliException.Usage(
                "Usage: sandvisor sandbox share unmount <sandbox-id-or-name> <share-id>",
                command: "sandbox share unmount");
        }

        string sandboxId = await ResourceResolver
            .ResolveSandboxIdForDirectCommandAsync(parsed.Positionals[0], ctx.Ipc, "sandbox share unmount", cancellationToken)
            .ConfigureAwait(false);
        string shareId = parsed.Positionals[1].Trim();

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UnmountSessionShare,
                SandboxId: sandboxId,
                ShareId: shareId),
            "sandbox share unmount",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to unmount session share.", "sandbox share unmount");
        }

        var dto = new CliSimpleActionDto("unmounted-session-share", shareId, $"Unmounted session share '{shareId}' from sandbox {sandboxId}.");
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("sandbox share unmount", dto, CliJsonContext.Default.CliSimpleActionDto);
        }
        else if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(shareId);
        }
        else
        {
            ctx.Output.Stdout.WriteLine(dto.Message);
        }

        return CliExitCodes.Success;
    }

    private static SandboxProfile BuildProfileFromTransientRunning(RunningSandboxInfo running) => new(
        Id: running.SandboxId,
        Name: running.Name,
        TemplateId: running.TemplateId ?? string.Empty,
        LifecycleMode: running.LifecycleMode,
        ActiveVhdxPath: string.Empty,
        SavedStateFilePath: null,
        Resources: new ResourceQuotaSettings(),
        Gpu: new GpuSettings(running.HasGpuPv ? GpuMode.Default : GpuMode.Disabled),
        Network: running.EffectiveNetwork ?? new NetworkProfileConfig(running.NetworkMode),
        Redirection: running.EffectiveRedirection ?? new DeviceRedirectionSettings(),
        SharedFolders: running.ActiveSharedFolders ?? [],
        Snapshots: [],
        BorderAccentHex: running.BorderAccentHex,
        PinnedOnHome: false,
        CreatedAtUtc: running.StartedAtUtc,
        LastUsedAtUtc: running.StartedAtUtc,
        EnableBehaviorMonitoring: running.IsTelemetryEnabled,
        EnableApiHooking: running.IsApiHookingEnabled);

    private static SandboxProfile ApplyProfileOptions(
        SandboxProfile profile,
        ParsedCommandArgs parsed,
        CliContext ctx,
        bool isRunningEphemeral,
        bool hasPlan9Device,
        string commandContext)
    {
        int? cpu = parsed.GetInt("cpu", 1, Environment.ProcessorCount, commandContext);
        int? memoryMb = parsed.GetInt("memory-mb", 1024, 65536, commandContext);
        bool? overcommit = parsed.GetMutuallyExclusiveBool("overcommit", "no-overcommit", commandContext);
        bool? coldDiscard = parsed.GetMutuallyExclusiveBool("cold-discard", "no-cold-discard", commandContext);
        GpuMode? gpuMode = parsed.HasOption("gpu")
            ? CliValueParsers.ParseGpuMode(parsed.GetValue("gpu")!, commandContext, allowSpecific: true)
            : null;
        string? gpuDevice = parsed.GetValue("gpu-device")?.Trim();
        ClipboardMode? clipboard = parsed.HasOption("clipboard")
            ? CliValueParsers.ParseClipboardMode(parsed.GetValue("clipboard")!, commandContext)
            : null;
        bool? audio = parsed.GetMutuallyExclusiveBool("audio", "no-audio", commandContext);
        bool? mic = parsed.GetMutuallyExclusiveBool("mic", "no-mic", commandContext);
        bool? printers = parsed.GetMutuallyExclusiveBool("printers", "no-printers", commandContext);
        bool? comPorts = parsed.GetMutuallyExclusiveBool("com-ports", "no-com-ports", commandContext);
        bool? monitoring = parsed.GetMutuallyExclusiveBool("monitoring", "no-monitoring", commandContext);
        bool? apiHooking = parsed.GetMutuallyExclusiveBool("api-hook", "no-api-hook", commandContext);
        bool? pinned = parsed.GetMutuallyExclusiveBool("pin", "no-pin", commandContext);
        string? borderColor = parsed.HasOption("border-color")
            ? CliValueParsers.ValidateHexBorderColor(parsed.GetValue("border-color")!, commandContext)
            : null;
        string? newName = parsed.GetValue("name")?.Trim();

        if (gpuMode == GpuMode.SpecificDevice && string.IsNullOrWhiteSpace(gpuDevice))
        {
            throw CliException.Usage("Option '--gpu specific' requires '--gpu-device <interface-path>'.", command: commandContext);
        }

        if (!string.IsNullOrWhiteSpace(gpuDevice) && gpuMode.HasValue && gpuMode != GpuMode.SpecificDevice)
        {
            throw CliException.Usage("Option '--gpu-device' may only be used with '--gpu specific'.", command: commandContext);
        }

        if (isRunningEphemeral)
        {
            if (cpu.HasValue || memoryMb.HasValue || overcommit.HasValue || coldDiscard.HasValue
                || gpuMode.HasValue || !string.IsNullOrWhiteSpace(gpuDevice) || clipboard.HasValue
                || audio.HasValue || mic.HasValue || printers.HasValue || comPorts.HasValue
                || pinned.HasValue || !string.IsNullOrWhiteSpace(newName))
            {
                throw CliException.PreconditionFailed(
                    IpcErrorCodes.PreconditionFailed,
                    "Running ephemeral sandboxes only support live-applicable updates (--border-color, --monitoring/--no-monitoring, --api-hook/--no-api-hook, compatible --network/--vpn-adapter, and live --add-share/--remove-share).",
                    command: commandContext);
            }
        }

        NetworkProfileConfig updatedNetwork = profile.Network;
        if (parsed.HasOption("network") || parsed.HasOption("vpn-adapter") || parsed.HasOption("bridge-adapter"))
        {
            NetworkIsolationMode? modeOverride = parsed.HasOption("network")
                ? CliValueParsers.ParseNetworkMode(parsed.GetValue("network")!, commandContext)
                : null;
            updatedNetwork = CliValueParsers.BuildNetworkProfileWithOverrides(
                profile.Network,
                modeOverride,
                parsed.GetValue("vpn-adapter"),
                parsed.GetValue("bridge-adapter"),
                commandContext);

            if (isRunningEphemeral && !CliValueParsers.IsLiveCompatibleEphemeralNetworkSwitch(profile.Network.Mode, updatedNetwork.Mode))
            {
                throw CliException.PreconditionFailed(
                    IpcErrorCodes.PreconditionFailed,
                    $"Cannot switch running ephemeral sandbox network from '{profile.Network.Mode}' to '{updatedNetwork.Mode}' without restart.",
                    hint: "Only compatible live transitions (air-gapped <-> vpn-tunnel, internet-only <-> standard-nat) are supported on running ephemeral sandboxes.",
                    command: commandContext);
            }
        }

        var shares = new List<SharedFolderRule>(profile.SharedFolders);
        IReadOnlyList<string> removeSelectors = parsed.GetValues("remove-share");
        for (int i = 0; i < removeSelectors.Count; i++)
        {
            string sel = removeSelectors[i].Trim();
            shares.RemoveAll(r =>
                string.Equals(r.Id, sel, StringComparison.OrdinalIgnoreCase)
                || string.Equals(r.HostPath, sel, StringComparison.OrdinalIgnoreCase));
        }

        bool confirmDriveRootRw = parsed.HasFlag("confirm-drive-root-rw");
        IReadOnlyList<string> addShareSpecs = parsed.GetValues("add-share");
        for (int i = 0; i < addShareSpecs.Count; i++)
        {
            string spec = addShareSpecs[i];
            int colonIndex = spec.IndexOf(':', StringComparison.Ordinal);
            if (colonIndex <= 0 || colonIndex == spec.Length - 1)
            {
                throw CliException.Usage(
                    $"Invalid --add-share value '{spec}'. Expected <ro|rw|copy>:<host-path>.",
                    hint: "Example: --add-share ro:C:\\Work\\Repo",
                    command: commandContext);
            }

            string modeToken = spec[..colonIndex].Trim();
            string rawHostPath = spec[(colonIndex + 1)..];
            shares.Add(BuildValidatedShareRule(
                rawHostPath,
                modeToken,
                guestMountOverride: null,
                confirmDriveRootRw,
                ctx,
                isRunningEphemeral,
                hasPlan9Device,
                commandContext));
        }

        ResourceQuotaSettings updatedResources = profile.Resources with
        {
            ProcessorCount = cpu ?? profile.Resources.ProcessorCount,
            MemoryLimitMb = memoryMb ?? profile.Resources.MemoryLimitMb,
            AllowMemoryOvercommit = overcommit ?? profile.Resources.AllowMemoryOvercommit,
            EnableColdDiscardHint = coldDiscard ?? profile.Resources.EnableColdDiscardHint,
        };

        GpuSettings updatedGpu = gpuMode.HasValue
            ? new GpuSettings(gpuMode.Value, gpuMode.Value == GpuMode.SpecificDevice ? gpuDevice : null)
            : !string.IsNullOrWhiteSpace(gpuDevice)
                ? new GpuSettings(GpuMode.SpecificDevice, gpuDevice)
                : profile.Gpu;

        DeviceRedirectionSettings updatedRedirection = profile.Redirection with
        {
            Clipboard = clipboard ?? profile.Redirection.Clipboard,
            RedirectAudioOutput = audio ?? profile.Redirection.RedirectAudioOutput,
            RedirectMicrophone = mic ?? profile.Redirection.RedirectMicrophone,
            RedirectPrinters = printers ?? profile.Redirection.RedirectPrinters,
            RedirectComPorts = comPorts ?? profile.Redirection.RedirectComPorts,
        };

        return profile with
        {
            Name = !string.IsNullOrWhiteSpace(newName) ? newName : profile.Name,
            Resources = updatedResources,
            Gpu = updatedGpu,
            Network = updatedNetwork,
            Redirection = updatedRedirection,
            SharedFolders = shares,
            BorderAccentHex = borderColor ?? profile.BorderAccentHex,
            PinnedOnHome = pinned ?? profile.PinnedOnHome,
            EnableBehaviorMonitoring = monitoring ?? profile.EnableBehaviorMonitoring,
            EnableApiHooking = apiHooking ?? profile.EnableApiHooking,
        };
    }

    private static SharedFolderRule BuildValidatedShareRule(
        string rawHostPath,
        string rawMode,
        string? guestMountOverride,
        bool confirmDriveRootRw,
        CliContext ctx,
        bool isRunningEphemeral,
        bool hasPlan9Device,
        string commandContext)
    {
        string normalizedHost = CliPathHelper.NormalizeLocalHostPath(rawHostPath, ctx.Env.CurrentDirectory, "share host path", commandContext);

        bool readOnly;
        bool useSingleCopy;
        FileDeliveryMode deliveryForPolicy;
        switch (rawMode.Trim().ToLowerInvariant())
        {
            case "ro":
            case "readonly":
            case "map-ro":
                readOnly = true;
                useSingleCopy = false;
                deliveryForPolicy = FileDeliveryMode.MapReadOnly;
                break;
            case "rw":
            case "readwrite":
            case "map-rw":
                readOnly = false;
                useSingleCopy = false;
                deliveryForPolicy = FileDeliveryMode.MapReadWrite;
                break;
            case "copy":
                readOnly = true;
                useSingleCopy = true;
                deliveryForPolicy = FileDeliveryMode.Copy;
                break;
            default:
                throw CliException.Usage(
                    $"Invalid share mode '{rawMode}'. Valid modes: ro, rw, copy.",
                    command: commandContext);
        }

        if (isRunningEphemeral && useSingleCopy)
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.PreconditionFailed,
                "Copy-mode shares cannot be added live to a running ephemeral sandbox.",
                hint: "Use 'ro' (or 'rw' for folders when Plan 9 is active) instead.",
                command: commandContext);
        }

        bool isFile = File.Exists(normalizedHost) && !Directory.Exists(normalizedHost);
        if (isRunningEphemeral && !isFile && !hasPlan9Device)
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.Plan9RestartRequired,
                "Folder shares cannot be mounted live on this running ephemeral sandbox because it booted without an HCS Plan 9 device.",
                hint: "Single-file 'ro' shares remain supported via authenticated Virtual Plan 9.",
                command: commandContext);
        }

        HostPathPolicyEvaluation policy = HostPathMappingPolicy.Evaluate(
            normalizedHost,
            isFile: isFile,
            deliveryForPolicy,
            callerUserProfilePath: ctx.Env.UserProfileDirectory);
        if (policy.IsBlocked)
        {
            throw CliException.PreconditionFailed(
                policy.ErrorCode ?? IpcErrorCodes.SensitivePathBlocked,
                policy.Message ?? $"Share host path '{normalizedHost}' is blocked by host path policy.",
                command: commandContext);
        }

        if (policy.RequiresExplicitConfirmation && !confirmDriveRootRw)
        {
            if (ctx.Globals.CanPromptInteractively(ctx.Env))
            {
                ctx.Output.EnsureConfirmed(
                    hasYesFlag: false,
                    $"sharing entire drive root '{normalizedHost}' read-write",
                    commandContext);
            }
            else
            {
                throw CliException.PreconditionFailed(
                    "DriveRootReadWriteConfirmationRequired",
                    policy.Message ?? $"Mapping drive root '{normalizedHost}' read-write exposes the entire volume.",
                    hint: "Re-run with --confirm-drive-root-rw if intended.",
                    command: commandContext);
            }
        }

        string guestMountPath = string.IsNullOrWhiteSpace(guestMountOverride)
            ? CliValueParsers.BuildDefaultGuestMountPath(normalizedHost)
            : guestMountOverride.Trim();

        return new SharedFolderRule(
            Id: $"shr-{Guid.NewGuid().ToString("N")[..8]}",
            HostPath: normalizedHost,
            GuestMountPath: guestMountPath,
            ReadOnly: readOnly,
            UseSingleCopy: useSingleCopy,
            IsFile: isFile);
    }

    private static string FormatNetworkSummary(NetworkProfileConfig net)
    {
        string mode = CliValueParsers.FormatNetworkModeCli(net.Mode);
        if (net.Mode == NetworkIsolationMode.VpnTunnel && !string.IsNullOrWhiteSpace(net.VpnAdapterName ?? net.VpnAdapterId))
        {
            return $"{mode} ({net.VpnAdapterName ?? net.VpnAdapterId})";
        }

        if (net.Mode == NetworkIsolationMode.Transparent && !string.IsNullOrWhiteSpace(net.ExternalAdapterName))
        {
            return $"{mode} ({net.ExternalAdapterName})";
        }

        if (net.Mode == NetworkIsolationMode.StandardNat && net.WhitelistRules is { Count: > 0 })
        {
            return string.Create(CultureInfo.InvariantCulture, $"{mode} ({net.WhitelistRules.Count} ACL rule(s))");
        }

        return mode;
    }

    private static async Task<int> HandleJobGroupAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0)
        {
            throw CliException.Usage(
                "Usage: sandvisor sandbox job <list|status|wait|kill> <sandbox-id-or-name> [execution-id]",
                command: "sandbox job");
        }

        string sub = args[0].ToLowerInvariant();
        string[] rest = args[1..];

        return sub switch
        {
            "list" or "ls" => await HandleJobListAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "status" or "get" or "show" => await HandleJobStatusOrWaitAsync(rest, ctx, ExecJobActions.Status, cancellationToken).ConfigureAwait(false),
            "wait" => await HandleJobStatusOrWaitAsync(rest, ctx, ExecJobActions.Wait, cancellationToken).ConfigureAwait(false),
            "kill" or "stop" => await HandleJobKillAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            _ => throw CliException.Usage(
                $"Unknown subcommand 'sandbox job {args[0]}'. Valid subcommands: list, status, wait, kill.",
                command: "sandbox job"),
        };
    }

    private static async Task<int> HandleJobListAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        const string Cmd = "sandbox job list";
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], Cmd);
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage("Usage: sandvisor sandbox job list <sandbox-id-or-name>", command: Cmd);
        }

        string sandboxId = await ResourceResolver
            .ResolveSandboxIdForDirectCommandAsync(parsed.Positionals[0], ctx.Ipc, Cmd, cancellationToken)
            .ConfigureAwait(false);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.ExecJobControl,
                ExecJobControl: new ExecJobControlRequest(sandboxId, ExecJobActions.List)),
            Cmd,
            cancellationToken).ConfigureAwait(false);

        if (!response.Success || response.ExecJobControl is null)
        {
            throw CliException.FromIpcResponse(response, "Failed to list sandbox jobs.", Cmd);
        }

        ExecJobControlResponse data = response.ExecJobControl;
        IReadOnlyList<ExecJobInfo> rawJobs = data.Jobs ?? [];
        var summaries = new List<CliExecJobSummaryDto>(rawJobs.Count);
        for (int i = 0; i < rawJobs.Count; i++)
        {
            ExecJobInfo j = rawJobs[i];
            summaries.Add(new CliExecJobSummaryDto(
                ExecutionId: j.ExecutionId,
                GuestPid: j.GuestPid,
                Status: j.Status,
                ExitCode: j.ExitCode,
                DurationMs: j.DurationMs,
                UserContext: j.UserContext,
                WorkingDirectory: j.WorkingDirectory,
                Command: j.CommandDisplay,
                StartedAtUtc: j.StartedAtUtc,
                CompletedAtUtc: j.CompletedAtUtc));
        }

        var dto = new CliExecJobListDto(data.SandboxId, data.SandboxName, summaries, summaries.Count);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess(Cmd, dto, CliJsonContext.Default.CliExecJobListDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < summaries.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(CliTextFormatter.SanitizeDisplay(summaries[i].ExecutionId));
            }

            return CliExitCodes.Success;
        }

        if (summaries.Count == 0)
        {
            ctx.Output.Stdout.WriteLine("No active or recent execution jobs in this sandbox.");
            return CliExitCodes.Success;
        }

        var rows = new List<string[]>(summaries.Count);
        for (int i = 0; i < summaries.Count; i++)
        {
            CliExecJobSummaryDto s = summaries[i];
            rows.Add(
            [
                s.ExecutionId,
                s.GuestPid.ToString(CultureInfo.InvariantCulture),
                s.Status,
                s.ExitCode.HasValue ? s.ExitCode.Value.ToString(CultureInfo.InvariantCulture) : "-",
                string.Create(CultureInfo.InvariantCulture, $"{s.DurationMs} ms"),
                s.UserContext,
                CliTextFormatter.Truncate(s.Command, 60),
            ]);
        }

        CliTextFormatter.WriteTable(
            ctx.Output.Stdout,
            ["EXECUTION ID", "PID", "STATUS", "EXIT", "DURATION", "USER", "COMMAND"],
            rows);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleJobStatusOrWaitAsync(
        string[] args,
        CliContext ctx,
        string action,
        CancellationToken cancellationToken)
    {
        string cmd = $"sandbox job {action}";
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_jobOutputOptions, cmd);
        if (parsed.Positionals.Count != 2
            || string.IsNullOrWhiteSpace(parsed.Positionals[0])
            || string.IsNullOrWhiteSpace(parsed.Positionals[1]))
        {
            throw CliException.Usage($"Usage: sandvisor {cmd} <sandbox-id-or-name> <execution-id>", command: cmd);
        }

        bool hasEncoding = parsed.HasOption("output-encoding");
        string encoding = hasEncoding
            ? parsed.GetValue("output-encoding")!.Trim().ToLowerInvariant()
            : "utf8";
        if (encoding is not ("utf8" or "base64"))
        {
            throw CliException.Usage("Option '--output-encoding' must be 'utf8' or 'base64'.", command: cmd);
        }

        if (hasEncoding && !ctx.Output.IsJson)
        {
            throw CliException.Usage("Option '--output-encoding' is only valid together with '--json'.", command: cmd);
        }

        string sandboxId = await ResourceResolver
            .ResolveSandboxIdForDirectCommandAsync(parsed.Positionals[0], ctx.Ipc, cmd, cancellationToken)
            .ConfigureAwait(false);
        string executionId = parsed.Positionals[1].Trim();

        const int MaxJobWaitSeconds = 900;
        int? waitTimeoutSeconds = null;
        if (action == ExecJobActions.Wait)
        {
            if (ctx.Globals.TimeoutOverride.HasValue)
            {
                int requestedSeconds = (int)Math.Ceiling(ctx.Globals.TimeoutOverride.Value.TotalSeconds);
                if (requestedSeconds < 1 || requestedSeconds > MaxJobWaitSeconds)
                {
                    throw CliException.Usage(
                        string.Create(
                            CultureInfo.InvariantCulture,
                            $"Option '--timeout' for 'sandbox job wait' must be between 1 and {MaxJobWaitSeconds} seconds (got {requestedSeconds})."),
                        command: cmd);
                }

                waitTimeoutSeconds = requestedSeconds;
            }
            else
            {
                waitTimeoutSeconds = MaxJobWaitSeconds;
            }
        }

        TimeSpan ipcTimeout = action == ExecJobActions.Wait
            ? TimeSpan.FromSeconds((long)waitTimeoutSeconds!.Value + 60L)
            : TimeSpan.FromSeconds(30);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.ExecJobControl,
                ExecJobControl: new ExecJobControlRequest(sandboxId, action, executionId, waitTimeoutSeconds)),
            cmd,
            cancellationToken,
            defaultTimeout: ipcTimeout,
            ignoreGlobalTimeoutOverride: action == ExecJobActions.Wait).ConfigureAwait(false);

        if (!response.Success || response.ExecJobControl?.Job is null)
        {
            throw CliException.FromIpcResponse(response, $"Failed to query job '{executionId}'.", cmd);
        }

        ExecJobControlResponse data = response.ExecJobControl;
        ExecJobInfo job = data.Job;
        bool isWaitAction = action == ExecJobActions.Wait;
        bool effectiveTimedOut = isWaitAction ? (data.TimedOut || job.TimedOut) : job.TimedOut;
        int exitCode = isWaitAction && effectiveTimedOut ? CliExitCodes.Timeout : CliExitCodes.Success;

        byte[] stdoutBytesRaw = string.IsNullOrEmpty(job.StdoutBase64) ? [] : Convert.FromBase64String(job.StdoutBase64);
        byte[] stderrBytesRaw = string.IsNullOrEmpty(job.StderrBase64) ? [] : Convert.FromBase64String(job.StderrBase64);

        var dto = new CliExecResultDto(
            SandboxId: data.SandboxId,
            SandboxName: data.SandboxName,
            SandboxStarted: false,
            SandboxKept: null,
            ExecutionId: job.ExecutionId,
            Status: job.Status,
            GuestPid: job.GuestPid,
            ExitCode: job.ExitCode,
            TimedOut: effectiveTimedOut,
            Canceled: job.Canceled,
            StartedAtUtc: job.StartedAtUtc,
            CompletedAtUtc: job.CompletedAtUtc,
            DurationMs: job.DurationMs,
            WorkingDirectory: job.WorkingDirectory,
            UserContext: job.UserContext,
            OutputEncoding: encoding,
            Stdout: ExecCommand.EncodeCapturedBytes(stdoutBytesRaw, encoding),
            Stderr: ExecCommand.EncodeCapturedBytes(stderrBytesRaw, encoding),
            StdoutBytes: job.StdoutBytes,
            StderrBytes: job.StderrBytes,
            StdoutTruncated: job.StdoutTruncated,
            StderrTruncated: job.StderrTruncated);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess(cmd, dto, CliJsonContext.Default.CliExecResultDto, job.Warnings);
            return exitCode;
        }

        ctx.Output.WriteWarnings(job.Warnings);
        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(CliTextFormatter.SanitizeDisplay(job.Status));
            return exitCode;
        }

        CliTextFormatter.WriteKeyValues(ctx.Output.Stdout,
        [
            ("Execution ID", dto.ExecutionId),
            ("Sandbox ID", dto.SandboxId),
            ("Guest PID", dto.GuestPid.ToString(CultureInfo.InvariantCulture)),
            ("Status", dto.Status),
            ("Exit Code", dto.ExitCode.HasValue ? dto.ExitCode.Value.ToString(CultureInfo.InvariantCulture) : "-"),
            ("Duration", string.Create(CultureInfo.InvariantCulture, $"{dto.DurationMs} ms")),
            ("Working Directory", dto.WorkingDirectory),
            ("User Context", dto.UserContext),
            ("Stdout Bytes", string.Create(CultureInfo.InvariantCulture, $"{dto.StdoutBytes}{(dto.StdoutTruncated ? " (truncated)" : string.Empty)}")),
            ("Stderr Bytes", string.Create(CultureInfo.InvariantCulture, $"{dto.StderrBytes}{(dto.StderrTruncated ? " (truncated)" : string.Empty)}")),
        ]);

        if (!string.IsNullOrEmpty(dto.Stdout))
        {
            ctx.Output.Stdout.WriteLine();
            ctx.Output.Stdout.WriteLine("--- stdout ---");
            ctx.Output.Stdout.Write(dto.Stdout);
            if (!dto.Stdout.EndsWith('\n'))
            {
                ctx.Output.Stdout.WriteLine();
            }
        }

        if (!string.IsNullOrEmpty(dto.Stderr))
        {
            ctx.Output.Stdout.WriteLine();
            ctx.Output.Stdout.WriteLine("--- stderr ---");
            ctx.Output.Stdout.Write(dto.Stderr);
            if (!dto.Stderr.EndsWith('\n'))
            {
                ctx.Output.Stdout.WriteLine();
            }
        }

        return exitCode;
    }

    private static async Task<int> HandleJobKillAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        const string Cmd = "sandbox job kill";
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], Cmd);
        if (parsed.Positionals.Count != 2
            || string.IsNullOrWhiteSpace(parsed.Positionals[0])
            || string.IsNullOrWhiteSpace(parsed.Positionals[1]))
        {
            throw CliException.Usage("Usage: sandvisor sandbox job kill <sandbox-id-or-name> <execution-id>", command: Cmd);
        }

        string sandboxId = await ResourceResolver
            .ResolveSandboxIdForDirectCommandAsync(parsed.Positionals[0], ctx.Ipc, Cmd, cancellationToken)
            .ConfigureAwait(false);
        string executionId = parsed.Positionals[1].Trim();

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.ExecJobControl,
                ExecJobControl: new ExecJobControlRequest(sandboxId, ExecJobActions.Kill, executionId)),
            Cmd,
            cancellationToken).ConfigureAwait(false);

        if (!response.Success || response.ExecJobControl is null)
        {
            throw CliException.FromIpcResponse(response, $"Failed to kill job '{executionId}'.", Cmd);
        }

        ExecJobControlResponse data = response.ExecJobControl;
        bool killed = data.Killed == true;
        string status = data.Job?.Status ?? (killed ? ExecJobStatuses.Canceled : ExecJobStatuses.Completed);
        var dto = new CliExecJobActionDto(data.SandboxId, data.SandboxName, executionId, "kill", killed, status);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess(Cmd, dto, CliJsonContext.Default.CliExecJobActionDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(executionId);
            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine(killed
            ? $"Terminated execution job '{executionId}' in sandbox {data.SandboxId} (status={status})."
            : $"Execution job '{executionId}' in sandbox {data.SandboxId} had already finished (status={status}).");
        return CliExitCodes.Success;
    }

    private static List<string> CollectWarnings(string? warning)
    {
        var list = new List<string>();
        if (!string.IsNullOrWhiteSpace(warning))
        {
            list.Add(warning);
        }

        return list;
    }
}
