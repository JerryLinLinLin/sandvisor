using System.Globalization;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Models;
using Sandvisor.Core.Software;

namespace Sandvisor.Cli.Commands;

internal static class AppCommand
{
    private static readonly TimeSpan s_launchTimeout = TimeSpan.FromMinutes(15);

    private static readonly string[] s_subcommands = ["list", "run"];

    private static readonly CliOptionSpec[] s_runOptions =
    [
        new("mode", ExpectsValue: true),
        new("sandbox", ExpectsValue: true),
        new("monitoring"),
        new("no-monitoring"),
        new("no-attach"),
    ];

    public static async Task<int> ExecuteAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0 || ctx.Globals.HelpRequested)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "app");
        }

        string sub = args[0].Trim().ToLowerInvariant();
        string[] rest = args[1..];

        return sub switch
        {
            "list" => await HandleListAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "run" => await HandleRunAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            _ => throw UnknownSubcommand(sub),
        };
    }

    private static async Task<int> HandleListAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "app list");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "app list");
        }

        IpcResponse status = await ResourceResolver.FetchStatusAsync(ctx.Ipc, "app list", cancellationToken)
            .ConfigureAwait(false);
        List<CliAppDto> apps = BuildMergedAppsList(status.State, status.RunningSandboxes ?? []);
        var result = new CliAppListDto(apps, apps.Count);

        return ctx.Output.WriteResult(
            "app list",
            result,
            CliJsonContext.Default.CliAppListDto,
            writeHuman: () =>
            {
                if (apps.Count == 0)
                {
                    ctx.Output.Stdout.WriteLine("No launcher apps found in sealed templates.");
                    return;
                }

                var rows = new List<string[]>(apps.Count);
                for (int i = 0; i < apps.Count; i++)
                {
                    CliAppDto app = apps[i];
                    rows.Add(
                    [
                        app.Id,
                        app.DisplayName,
                        app.TemplateName,
                        app.LaunchMode.ToString(),
                        app.RunningCount.ToString(CultureInfo.InvariantCulture),
                        app.EnableBehaviorMonitoring ? "on" : "off",
                    ]);
                }

                CliTextFormatter.WriteTable(
                    ctx.Output.Stdout,
                    ["ID", "NAME", "TEMPLATE", "MODE", "RUNNING", "MONITORING"],
                    rows);
            },
            writeQuiet: () =>
            {
                for (int i = 0; i < apps.Count; i++)
                {
                    ctx.Output.Stdout.WriteLine(apps[i].Id);
                }
            });
    }

    private static async Task<int> HandleRunAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_runOptions, "app run");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage(
                "Usage: sandvisor app run <id-or-name> [--mode ephemeral|persistent] [--sandbox <id-or-name>] [--monitoring|--no-monitoring] [--no-attach]",
                command: "app run");
        }

        string query = parsed.Positionals[0].Trim();
        bool hasModeOverride = parsed.HasOption("mode");
        LifecycleMode? modeOverride = hasModeOverride
            ? CliValueParsers.ParseLifecycleMode(parsed.GetValue("mode")!, "app run")
            : null;
        string? sandboxArg = parsed.GetValue("sandbox");
        bool? monitoringOverride = parsed.GetMutuallyExclusiveBool("monitoring", "no-monitoring", "app run");
        bool noAttach = parsed.HasFlag("no-attach");

        IpcResponse status = await ResourceResolver.FetchStatusAsync(ctx.Ipc, "app run", cancellationToken)
            .ConfigureAwait(false);
        SandvisorStateDocument? state = status.State;
        List<CliAppDto> apps = BuildMergedAppsList(state, status.RunningSandboxes ?? []);

        CliAppDto? matched = ResolveApp(apps, query);
        if (matched is null)
        {
            throw CliException.NotFound($"No app matched '{query}'.", command: "app run");
        }

        string? resolvedSandboxId = null;
        if (!string.IsNullOrWhiteSpace(sandboxArg))
        {
            resolvedSandboxId = await ResourceResolver
                .ResolveSandboxIdForDirectCommandAsync(sandboxArg, ctx.Ipc, "app run", cancellationToken)
                .ConfigureAwait(false);
        }
        else if (!hasModeOverride
            && matched.LaunchMode == AppLaunchModePreference.Persistent
            && !string.IsNullOrWhiteSpace(matched.BoundPersistentSandboxId))
        {
            resolvedSandboxId = matched.BoundPersistentSandboxId;
        }

        LifecycleMode effectiveLifecycle = modeOverride
            ?? (!string.IsNullOrWhiteSpace(resolvedSandboxId)
                ? LifecycleMode.Persistent
                : matched.LaunchMode == AppLaunchModePreference.Persistent
                    ? LifecycleMode.Persistent
                    : LifecycleMode.Ephemeral);

        string operationId = Guid.NewGuid().ToString("N");
        GuestLaunchDescriptor? guestLaunch = BuildGuestLaunchDescriptor(matched.LaunchTarget);
        var launchReq = new LaunchSandboxRequest(
            TargetPath: null,
            Arguments: null,
            LifecycleMode: effectiveLifecycle,
            SandboxId: resolvedSandboxId,
            TemplateId: string.IsNullOrWhiteSpace(resolvedSandboxId) ? matched.TemplateId : null,
            NetworkOverride: matched.Network?.Mode,
            CustomNetworkProfile: matched.Network is not null
                && matched.Network.Mode is not (NetworkIsolationMode.AirGapped or NetworkIsolationMode.InternetOnly)
                ? matched.Network
                : null,
            ClipboardOverride: matched.Clipboard,
            BehaviorMonitoringOverride: monitoringOverride ?? matched.EnableBehaviorMonitoring,
            GpuModeOverride: matched.Gpu?.Mode,
            GpuDeviceInterfacePathOverride: matched.Gpu?.DeviceInterfacePath,
            OperationId: operationId,
            AppId: matched.Id,
            GuestAppLaunch: guestLaunch,
            AppWingetId: matched.WingetId,
            AppDisplayName: matched.DisplayName,
            CustomSandboxName: string.IsNullOrWhiteSpace(resolvedSandboxId) ? matched.DisplayName : null,
            BorderAccentHexOverride: matched.BorderAccentHex);

        IpcResponse resp = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.LaunchSandbox, Launch: launchReq),
            "app run",
            cancellationToken,
            defaultTimeout: s_launchTimeout).ConfigureAwait(false);

        if (!resp.Success || resp.LaunchedSandbox is null)
        {
            throw CliException.FromIpcResponse(resp, "Failed to launch app.", "app run");
        }

        RunningSandboxInfo launched = resp.LaunchedSandbox;
        bool attached = false;
        List<string>? warnings = !string.IsNullOrWhiteSpace(resp.WarningMessage) ? [resp.WarningMessage!] : null;

        if (!noAttach && launched.LocalRdpTunnelPort > 0)
        {
            (bool attachOk, string? attachErr) = await DesktopAppActivator.LaunchOrActivateAsync(
                ["--attach", launched.SandboxId],
                ctx.Env,
                ctx.Logger,
                cancellationToken).ConfigureAwait(false);
            attached = attachOk;
            if (!attachOk && !string.IsNullOrWhiteSpace(attachErr))
            {
                warnings ??= [];
                warnings.Add(attachErr);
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

        return ctx.Output.WriteResult(
            "app run",
            dto,
            CliJsonContext.Default.CliLaunchResultDto,
            writeHuman: () =>
            {
                ctx.Output.Stdout.WriteLine($"Launched '{matched.DisplayName}' in sandbox '{launched.Name}' ({launched.SandboxId}).");
            },
            writeQuiet: () => ctx.Output.Stdout.WriteLine(launched.SandboxId),
            warnings: warnings);
    }

    private static List<CliAppDto> BuildMergedAppsList(
        SandvisorStateDocument? state,
        IReadOnlyList<RunningSandboxInfo> running)
    {
        var list = new List<CliAppDto>();
        if (state is null)
        {
            return list;
        }

        var templatesById = new Dictionary<string, SoftwareTemplateRecord>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < state.Templates.Count; i++)
        {
            templatesById[state.Templates[i].Id] = state.Templates[i];
        }

        var persistedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var emittedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (state.Apps is { Count: > 0 })
        {
            for (int i = 0; i < state.Apps.Count; i++)
            {
                SandboxAppEntry saved = state.Apps[i];
                if (!templatesById.TryGetValue(saved.TemplateId, out SoftwareTemplateRecord? tpl)
                    || !tpl.IsSealedReadOnly
                    || GuestEnvironmentCompatibility.IsTemplateOutdated(state, tpl))
                {
                    continue;
                }

                persistedKeys.Add($"{saved.TemplateId}|{saved.AppKey}");
                if (saved.IsHidden || !emittedIds.Add(saved.Id))
                {
                    continue;
                }

                int runningCount = CountRunningForApp(running, saved.Id, saved.BoundPersistentSandboxId);
                list.Add(new CliAppDto(
                    Id: saved.Id,
                    DisplayName: saved.DisplayName,
                    TemplateId: saved.TemplateId,
                    TemplateName: tpl.Name,
                    AppKey: saved.AppKey,
                    WingetId: saved.WingetId,
                    LaunchMode: saved.LaunchMode,
                    BoundPersistentSandboxId: saved.BoundPersistentSandboxId,
                    ReclickMode: saved.ReclickMode,
                    EnableBehaviorMonitoring: saved.EnableBehaviorMonitoring,
                    RunningCount: runningCount,
                    LaunchTarget: saved.LaunchTarget,
                    Network: saved.Network,
                    Gpu: saved.Gpu,
                    Clipboard: saved.Clipboard,
                    BorderAccentHex: saved.BorderAccentHex));
            }
        }

        for (int t = 0; t < state.Templates.Count; t++)
        {
            SoftwareTemplateRecord tpl = state.Templates[t];
            if (!tpl.IsSealedReadOnly
                || GuestEnvironmentCompatibility.IsTemplateOutdated(state, tpl)
                || tpl.SoftwareInventory is not { Count: > 0 } inv)
            {
                continue;
            }

            for (int j = 0; j < inv.Count; j++)
            {
                TemplateSoftwareEntry entry = inv[j];
                if (string.IsNullOrWhiteSpace(entry.DisplayName)
                    || string.Equals(entry.Category, "builtin", StringComparison.OrdinalIgnoreCase)
                    || (entry.IsLaunchableGuiApp == false && entry.LaunchTarget is null))
                {
                    continue;
                }

                string appKey = GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(entry.WingetId, entry.DisplayName);
                if (persistedKeys.Contains($"{tpl.Id}|{appKey}"))
                {
                    continue;
                }

                string raw = $"{tpl.Id}-{appKey}";
                string safe = WingetIdValidator.SanitizeIconKey(raw);
                string autoId = safe.Length <= 56 ? $"app-{safe}" : $"app-{safe[..56]}";
                if (!emittedIds.Add(autoId))
                {
                    continue;
                }

                int runningCount = CountRunningForApp(running, autoId, null);
                list.Add(new CliAppDto(
                    Id: autoId,
                    DisplayName: entry.DisplayName,
                    TemplateId: tpl.Id,
                    TemplateName: tpl.Name,
                    AppKey: appKey,
                    WingetId: entry.WingetId,
                    LaunchMode: AppLaunchModePreference.Ask,
                    BoundPersistentSandboxId: null,
                    ReclickMode: AppReclickPreference.Ask,
                    EnableBehaviorMonitoring: false,
                    RunningCount: runningCount,
                    LaunchTarget: entry.LaunchTarget,
                    Network: null,
                    Gpu: null,
                    Clipboard: null,
                    BorderAccentHex: null));
            }
        }

        return list;
    }

    private static int CountRunningForApp(
        IReadOnlyList<RunningSandboxInfo> running,
        string appId,
        string? boundSandboxId)
    {
        int count = 0;
        for (int i = 0; i < running.Count; i++)
        {
            RunningSandboxInfo sb = running[i];
            if (sb.IsTemplateMaintenance)
            {
                continue;
            }

            if (string.Equals(sb.LaunchedAppId, appId, StringComparison.OrdinalIgnoreCase)
                || (sb.ActiveAppIds is { Count: > 0 } active && active.Any(a => string.Equals(a, appId, StringComparison.OrdinalIgnoreCase)))
                || (!string.IsNullOrWhiteSpace(boundSandboxId) && string.Equals(sb.SandboxId, boundSandboxId, StringComparison.OrdinalIgnoreCase)))
            {
                count++;
            }
        }

        return count;
    }

    private static CliAppDto? ResolveApp(List<CliAppDto> apps, string query)
    {
        for (int i = 0; i < apps.Count; i++)
        {
            if (string.Equals(apps[i].Id, query, StringComparison.OrdinalIgnoreCase))
            {
                return apps[i];
            }
        }

        for (int i = 0; i < apps.Count; i++)
        {
            if (string.Equals(apps[i].DisplayName, query, StringComparison.OrdinalIgnoreCase)
                || (!string.IsNullOrWhiteSpace(apps[i].WingetId) && string.Equals(apps[i].WingetId, query, StringComparison.OrdinalIgnoreCase)))
            {
                return apps[i];
            }
        }

        return null;
    }

    private static GuestLaunchDescriptor? BuildGuestLaunchDescriptor(GuestAppLaunchTarget? target)
    {
        if (target is null || string.IsNullOrWhiteSpace(target.Target))
        {
            return null;
        }

        return target.Kind == GuestAppLaunchKind.Executable
            ? new GuestLaunchDescriptor(ExecutablePath: target.Target, WorkingDirectory: target.WorkingDirectory, Arguments: target.Arguments)
            : new GuestLaunchDescriptor(FilePath: target.Target, WorkingDirectory: target.WorkingDirectory, Arguments: target.Arguments);
    }

    private static CliException UnknownSubcommand(string sub)
    {
        return CliException.Usage(
            $"Unknown 'app' subcommand '{sub}'. Supported: {string.Join(", ", s_subcommands)}.",
            command: "app");
    }
}
