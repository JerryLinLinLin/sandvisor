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
            CliAppDto? locked = ResolveApp(
                BuildMergedAppsList(state, status.RunningSandboxes ?? [], includeUnfinalizedTemplates: true),
                query);
            throw locked is null
                ? CliException.NotFound($"No app matched '{query}'.", command: "app run")
                : CreateTemplateNotReadyError(locked, status.TemplateSoftwareJob);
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

        if (string.IsNullOrWhiteSpace(resolvedSandboxId)
            && !hasModeOverride
            && matched.LaunchMode == AppLaunchModePreference.Persistent
            && await TryBindSandboxAsync(ctx, matched, launched.SandboxId, cancellationToken).ConfigureAwait(false) is { } bindError)
        {
            warnings ??= [];
            warnings.Add($"The next run of '{matched.DisplayName}' creates another persistent sandbox, because this one could not be saved for the app: {bindError}");
        }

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

    /// <summary>
    /// Saves the new persistent sandbox as the one this app opens in, so the next run reuses it.
    /// Returns an error message when that failed.
    /// </summary>
    private static async Task<string?> TryBindSandboxAsync(
        CliContext ctx,
        CliAppDto app,
        string sandboxId,
        CancellationToken cancellationToken)
    {
        try
        {
            // A launch can take minutes. The app is read again, because the user may have saved or changed it since.
            IpcResponse status = await ResourceResolver.FetchStatusAsync(ctx.Ipc, "app run", cancellationToken).ConfigureAwait(false);
            SandboxAppEntry? entry = status.State?.Apps?.FirstOrDefault(saved =>
                string.Equals(saved.Id, app.Id, StringComparison.OrdinalIgnoreCase)
                || string.Equals(SandboxAppIdentity.BuildAutoAppId(saved.TemplateId, saved.AppKey), app.Id, StringComparison.OrdinalIgnoreCase));
            if (entry is not null
                && (entry.LaunchMode != AppLaunchModePreference.Persistent || !string.IsNullOrWhiteSpace(entry.BoundPersistentSandboxId)))
            {
                return null;
            }

            entry ??= status.State is { } state ? BuildUnsavedApp(state, app) : null;
            if (entry is null)
            {
                return "The app was not found in its template.";
            }

            IpcResponse response = await ctx.Ipc.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.UpsertSandboxApp,
                    AppEntry: entry with { BoundPersistentSandboxId = sandboxId }),
                "app run",
                cancellationToken).ConfigureAwait(false);
            return response.Success ? null : response.ErrorMessage ?? "Unknown error.";
        }
        catch (CliException ex)
        {
            return ex.Message;
        }
    }

    private static SandboxAppEntry? BuildUnsavedApp(SandvisorStateDocument state, CliAppDto app)
    {
        TemplateSoftwareEntry? software = state.Templates
            .FirstOrDefault(template => string.Equals(template.Id, app.TemplateId, StringComparison.OrdinalIgnoreCase))?
            .SoftwareInventory?
            .FirstOrDefault(entry => string.Equals(
                GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(entry.WingetId, entry.DisplayName),
                app.AppKey,
                StringComparison.OrdinalIgnoreCase));

        // The ID stays empty because the service assigns it. An auto ID is the same for every Windows user.
        return software is null
            ? null
            : new SandboxAppEntry(
                Id: string.Empty,
                OwnerSid: string.Empty,
                DisplayName: app.DisplayName,
                TemplateId: app.TemplateId,
                AppKey: app.AppKey,
                WingetId: app.WingetId,
                IconKey: software.IconKey,
                NeedsLightBackdrop: software.NeedsLightBackdrop,
                LaunchTarget: app.LaunchTarget,
                LaunchMode: app.LaunchMode,
                ReclickMode: app.ReclickMode,
                EnableBehaviorMonitoring: app.EnableBehaviorMonitoring);
    }

    /// <summary>
    /// Describes an app that exists but cannot start, because a software install or an edit unlocked its template.
    /// </summary>
    private static CliException CreateTemplateNotReadyError(CliAppDto app, TemplateSoftwareJobState? softwareJob)
    {
        bool isInstalling = softwareJob is { IsRunning: true }
            && string.Equals(softwareJob.TemplateId, app.TemplateId, StringComparison.OrdinalIgnoreCase);
        return isInstalling
            ? CliException.PreconditionFailed(
                IpcErrorCodes.Conflict,
                $"'{app.DisplayName}' cannot start while software is being installed in template '{app.TemplateName}'.",
                hint: "Try again when the installation is finished and the template is finalized.",
                command: "app run")
            : CliException.PreconditionFailed(
                IpcErrorCodes.PreconditionFailed,
                $"'{app.DisplayName}' cannot start because template '{app.TemplateName}' is not finalized.",
                hint: "Finalize the template on the Templates page, then try again.",
                command: "app run");
    }

    private static List<CliAppDto> BuildMergedAppsList(
        SandvisorStateDocument? state,
        IReadOnlyList<RunningSandboxInfo> running,
        bool includeUnfinalizedTemplates = false)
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

        AppDefaultSettings defaults = state.Settings.EffectiveAppDefaults;
        var emittedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (state.Apps is { Count: > 0 })
        {
            for (int i = 0; i < state.Apps.Count; i++)
            {
                SandboxAppEntry saved = state.Apps[i];
                if (!templatesById.TryGetValue(saved.TemplateId, out SoftwareTemplateRecord? tpl)
                    || (!tpl.IsSealedReadOnly && !includeUnfinalizedTemplates)
                    || GuestEnvironmentCompatibility.IsTemplateOutdated(state, tpl))
                {
                    continue;
                }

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
            if ((!tpl.IsSealedReadOnly && !includeUnfinalizedTemplates)
                || GuestEnvironmentCompatibility.IsTemplateOutdated(state, tpl)
                || tpl.SoftwareInventory is not { Count: > 0 } inv)
            {
                continue;
            }

            bool[] isSaved = SandboxAppIdentity.FindSavedApps(tpl.Id, inv, state.Apps);
            for (int j = 0; j < inv.Count; j++)
            {
                TemplateSoftwareEntry entry = inv[j];
                if (isSaved[j]
                    || string.IsNullOrWhiteSpace(entry.DisplayName)
                    || string.Equals(entry.Category, "builtin", StringComparison.OrdinalIgnoreCase)
                    || (entry.IsLaunchableGuiApp == false && entry.LaunchTarget is null))
                {
                    continue;
                }

                string appKey = GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(entry.WingetId, entry.DisplayName);
                string autoId = SandboxAppIdentity.BuildAutoAppId(tpl.Id, appKey);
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
                    LaunchMode: defaults.LaunchMode,
                    BoundPersistentSandboxId: null,
                    ReclickMode: defaults.ReclickMode,
                    EnableBehaviorMonitoring: defaults.EnableBehaviorMonitoring,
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

        // A saved app gets a new ID. Scripts that use the ID from before keep working.
        for (int i = 0; i < apps.Count; i++)
        {
            if (string.Equals(
                SandboxAppIdentity.BuildAutoAppId(apps[i].TemplateId, apps[i].AppKey),
                query,
                StringComparison.OrdinalIgnoreCase))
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
