using System.Globalization;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;

namespace Sandvisor.Cli.Commands;

internal static partial class SandboxCommand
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
        new("background"),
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
        new("background"),
    ];

    private static readonly CliOptionSpec[] s_restartOptions =
    [
        new("no-attach"),
        new("background"),
    ];

    private static readonly CliOptionSpec[] s_attachOptions =
    [
        new("background"),
    ];

    private static readonly CliOptionSpec[] s_deleteOptions =
    [
        new("yes", ShortName: "y"),
        new("keep-telemetry"),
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
        CliContext ctx,
        string[] args,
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
            "stop" => await ExecuteStopAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "restart" => await ExecuteRestartAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "save-state" => await ExecuteSaveStateAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "compact" => await HandleCompactAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "attach" => await HandleAttachAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "share" or "shares" => await HandleShareGroupAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "exec" => await ExecCommand.ExecuteAsync(ctx, rest, cancellationToken, commandName: "sandbox exec").ConfigureAwait(false),
            "cp" => await CpCommand.ExecuteAsync(ctx, rest, cancellationToken, commandName: "sandbox cp").ConfigureAwait(false),
            "gui" => await GuiCommand.ExecuteAsync(ctx, rest, cancellationToken, commandName: "sandbox gui").ConfigureAwait(false),
            "job" or "jobs" => await HandleJobGroupAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            _ => throw CliException.Usage(
                $"Unknown subcommand 'sandbox {args[0]}'.",
                hint: "Run 'sandvisor sandbox --help' to see available subcommands.",
                command: "sandbox"),
        };
    }

    public static async Task<int> ExecuteStopAsync(
        CliContext ctx,
        string[] args,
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
        CliContext ctx,
        string[] args,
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
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_restartOptions, "sandbox restart");
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage("Usage: sandvisor restart <sandbox-id-or-name> [--no-attach] [--background]", command: "sandbox restart");
        }

        bool noAttach = parsed.HasFlag("no-attach");
        bool startInBackground = parsed.HasFlag("background");
        string sandboxId = await ResourceResolver
            .ResolveSandboxIdForDirectCommandAsync(parsed.Positionals[0], ctx.Ipc, "sandbox restart", cancellationToken)
            .ConfigureAwait(false);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.RestartSandbox,
                SandboxId: sandboxId,
                StartInBackground: startInBackground ? true : null),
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
            string[] attachArgs = startInBackground
                ? ["--attach", response.LaunchedSandbox.SandboxId, "--background"]
                : ["--attach", response.LaunchedSandbox.SandboxId];
            (bool ok, string? err) = await DesktopAppActivator
                .LaunchOrActivateAsync(attachArgs, ctx.Env, ctx.Logger, cancellationToken)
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
            throw CliException.Usage("Usage: sandvisor sandbox delete <id-or-name> [--keep-telemetry] [--yes]", command: "sandbox delete");
        }

        string sandboxId = await ResourceResolver
            .ResolveSandboxIdForDirectCommandAsync(parsed.Positionals[0], ctx.Ipc, "sandbox delete", cancellationToken)
            .ConfigureAwait(false);
        bool keepTelemetry = parsed.HasFlag("keep-telemetry");

        ctx.Output.EnsureConfirmed(
            parsed.HasFlag("yes"),
            keepTelemetry
                ? $"permanently deleting sandbox '{sandboxId}' and its VHDX disk/snapshots (retaining behavior history)"
                : $"permanently deleting sandbox '{sandboxId}' and its VHDX disk/snapshots",
            "sandbox delete");

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteSandbox,
                SandboxId: sandboxId,
                KeepTelemetry: keepTelemetry ? true : null),
            "sandbox delete",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to delete sandbox.", "sandbox delete");
        }

        var dto = new CliSandboxActionDto(sandboxId, "deleted", TelemetryKept: keepTelemetry ? true : null);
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
            ctx.Output.Stdout.WriteLine(keepTelemetry
                ? $"Sandbox {sandboxId} deleted (behavior history retained)."
                : $"Sandbox {sandboxId} deleted.");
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
            throw CliException.Usage("Usage: sandvisor sandbox start <id-or-name> [--no-attach] [--background] [--network ...] [--api-hook|--no-api-hook]", command: "sandbox start");
        }

        bool startInBackground = parsed.HasFlag("background");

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
            ApiHookingOverride: apiHookOverride,
            StartInBackground: startInBackground);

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
            string[] attachArgs = startInBackground
                ? ["--attach", response.LaunchedSandbox.SandboxId, "--background"]
                : ["--attach", response.LaunchedSandbox.SandboxId];
            (bool ok, string? err) = await DesktopAppActivator
                .LaunchOrActivateAsync(attachArgs, ctx.Env, ctx.Logger, cancellationToken)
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
                "Usage: sandvisor sandbox launch [<sandbox-id-or-name> | <target-path>] [--sandbox <id-or-name>] [--mode ephemeral|persistent] [--template <id-or-name>] [--network ...] [--monitoring|--no-monitoring] [--api-hook|--no-api-hook] [--no-attach] [--background]",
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
        bool startInBackground = parsed.HasFlag("background");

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
            ApiHookingOverride: apiHookOverride,
            StartInBackground: startInBackground);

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
            string[] attachArgs = startInBackground
                ? ["--attach", launched.SandboxId, "--background"]
                : ["--attach", launched.SandboxId];
            (bool ok, string? err) = await DesktopAppActivator
                .LaunchOrActivateAsync(attachArgs, ctx.Env, ctx.Logger, cancellationToken)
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
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_attachOptions, "sandbox attach");
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage("Usage: sandvisor sandbox attach <id-or-name> [--background]", command: "sandbox attach");
        }

        bool startInBackground = parsed.HasFlag("background");
        bool hadAdminLeaseBefore = ctx.Ipc.HasAcquiredAdminLease;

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

        if (startInBackground)
        {
            if (running.IsTemplateMaintenance || running.UseFullDesktopRdp)
            {
                throw CliException.PreconditionFailed(
                    IpcErrorCodes.PreconditionFailed,
                    "Option '--background' is only supported for RAIL sandbox sessions, not full-desktop or template maintenance sessions.",
                    hint: $"Run 'sandvisor sandbox attach {running.SandboxId}' without '--background' to open the desktop window.",
                    command: "sandbox attach");
            }

            string currentUserSid = ProcessTokenHelper.GetCurrentUserSid();
            bool ownedByOtherUser = !string.IsNullOrWhiteSpace(persisted?.OwnerSid)
                && !string.Equals(persisted.OwnerSid, currentUserSid, StringComparison.OrdinalIgnoreCase);
            bool requiredAdminLease = !hadAdminLeaseBefore && ctx.Ipc.HasAcquiredAdminLease;
            if (ownedByOtherUser || requiredAdminLease)
            {
                throw CliException.PreconditionFailed(
                    IpcErrorCodes.PreconditionFailed,
                    "Option '--background' is only supported for your own RAIL sandbox sessions because silent background attach cannot prompt for UAC elevation.",
                    hint: $"Run 'sandvisor sandbox attach {running.SandboxId}' without '--background' to attach interactively.",
                    command: "sandbox attach");
            }
        }

        await ctx.Ipc.RevokeLeaseNowAsync().ConfigureAwait(false);

        string[] attachArgs = startInBackground
            ? ["--attach", running.SandboxId, "--background"]
            : ["--attach", running.SandboxId];
        (bool ok, string? err) = await DesktopAppActivator
            .LaunchOrActivateAsync(attachArgs, ctx.Env, ctx.Logger, cancellationToken)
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
