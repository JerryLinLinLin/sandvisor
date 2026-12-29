using System.Globalization;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;

namespace Sandvisor.Cli.Commands;

internal static class RunCommand
{
    private static readonly TimeSpan s_launchTimeout = TimeSpan.FromMinutes(15);

    private static readonly CliOptionSpec[] s_runOptions =
    [
        new("mode", ExpectsValue: true),
        new("delivery", ExpectsValue: true),
        new("target", ExpectsValue: true, Repeatable: true),
        new("sandbox", ExpectsValue: true),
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
        new("force"),
        new("confirm-drive-root-rw"),
        new("restart-for-plan9"),
        new("paths-file", ExpectsValue: true),
        new("operation-id", ExpectsValue: true),
        new("no-attach"),
        new("background"),
        new("open-ui-on-warning"),
    ];

    private static readonly CliOptionSpec[] s_chooseOptions =
    [
        new("mode", ExpectsValue: true),
        new("delivery", ExpectsValue: true),
        new("paths-file", ExpectsValue: true),
    ];

    public static async Task<int> ExecuteRunAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_runOptions, "run");

        bool hasModeOption = parsed.HasOption("mode");
        LifecycleMode mode = hasModeOption
            ? CliValueParsers.ParseLifecycleMode(parsed.GetValue("mode")!, "run")
            : LifecycleMode.Ephemeral;

        FileDeliveryMode deliveryMode = parsed.HasOption("delivery")
            ? CliValueParsers.ParseDeliveryMode(parsed.GetValue("delivery")!, "run")
            : FileDeliveryMode.Auto;

        string? sandboxArg = parsed.GetValue("sandbox");
        string? templateArg = parsed.GetValue("template");
        NetworkIsolationMode? networkOverride = parsed.HasOption("network")
            ? CliValueParsers.ParseNetworkMode(parsed.GetValue("network")!, "run")
            : null;
        string? vpnAdapter = parsed.GetValue("vpn-adapter");
        string? bridgeAdapter = parsed.GetValue("bridge-adapter");
        ClipboardMode? clipboardOverride = parsed.HasOption("clipboard")
            ? CliValueParsers.ParseClipboardMode(parsed.GetValue("clipboard")!, "run")
            : null;
        bool? monitoringOverride = parsed.GetMutuallyExclusiveBool("monitoring", "no-monitoring", "run");
        bool? apiHookOverride = parsed.GetMutuallyExclusiveBool("api-hook", "no-api-hook", "run");
        GpuMode? gpuModeOverride = parsed.HasOption("gpu")
            ? CliValueParsers.ParseGpuMode(parsed.GetValue("gpu")!, "run", allowSpecific: true)
            : null;
        string? gpuDevicePath = parsed.GetValue("gpu-device")?.Trim();
        string? passThroughArgs = parsed.GetValue("args");
        bool forceHostInstalled = parsed.HasFlag("force");
        bool confirmDriveRootRw = parsed.HasFlag("confirm-drive-root-rw");
        bool restartForPlan9 = parsed.HasFlag("restart-for-plan9");
        string? pathsFilePath = parsed.GetValue("paths-file");
        string operationId = !string.IsNullOrWhiteSpace(parsed.GetValue("operation-id"))
            ? parsed.GetValue("operation-id")!.Trim()
            : Guid.NewGuid().ToString("N");
        bool noAttach = parsed.HasFlag("no-attach");
        bool startInBackground = parsed.HasFlag("background");
        bool openUiOnWarning = parsed.HasFlag("open-ui-on-warning");

        // Validate GPU specific-device pairing.
        if (gpuModeOverride == GpuMode.SpecificDevice && string.IsNullOrWhiteSpace(gpuDevicePath))
        {
            throw CliException.Usage(
                "Option '--gpu specific' requires '--gpu-device <interface-path>'.",
                hint: "Run 'sandvisor host gpus' to list partitionable GPU device interface paths.",
                command: "run");
        }

        if (!string.IsNullOrWhiteSpace(gpuDevicePath) && gpuModeOverride != GpuMode.SpecificDevice)
        {
            throw CliException.Usage(
                "Option '--gpu-device' may only be used together with '--gpu specific'.",
                command: "run");
        }

        // Reject creation-only overrides when targeting an existing sandbox instead of silently ignoring them.
        if (!string.IsNullOrWhiteSpace(sandboxArg))
        {
            if (hasModeOption || !string.IsNullOrWhiteSpace(templateArg) || gpuModeOverride.HasValue
                || !string.IsNullOrWhiteSpace(gpuDevicePath) || clipboardOverride.HasValue || monitoringOverride.HasValue)
            {
                throw CliException.Usage(
                    "Creation-only options (--mode, --template, --gpu, --gpu-device, --clipboard, --monitoring/--no-monitoring) cannot be used with '--sandbox'.",
                    hint: "Modify an existing sandbox's configuration with 'sandvisor sandbox update <id> ...'.",
                    command: "run");
            }
        }

        // Build network override / custom profile.
        NetworkProfileConfig? customNetworkProfile = null;
        if (!string.IsNullOrWhiteSpace(vpnAdapter) || !string.IsNullOrWhiteSpace(bridgeAdapter))
        {
            customNetworkProfile = CliValueParsers.BuildNetworkProfileWithOverrides(
                existing: null,
                modeOverride: networkOverride,
                vpnAdapter: vpnAdapter,
                bridgeAdapter: bridgeAdapter,
                commandContext: "run");
            networkOverride = customNetworkProfile.Mode;
        }

        // Collect all targets: --target <mode>:<path>, positionals, and --paths-file.
        IReadOnlyList<string> explicitTargetSpecs = parsed.GetValues("target");
        var mergedTargets = new List<TargetDeliveryEntry>();
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < explicitTargetSpecs.Count; i++)
        {
            TargetDeliveryEntry entry = ParsePerItemTargetSpec(explicitTargetSpecs[i], ctx.Env.CurrentDirectory);
            if (seenPaths.Add(entry.HostPath))
            {
                mergedTargets.Add(entry);
            }
        }

        for (int i = 0; i < parsed.Positionals.Count; i++)
        {
            string raw = parsed.Positionals[i];
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            string normalized = CliPathHelper.NormalizeLocalHostPath(raw, ctx.Env.CurrentDirectory, "target path", "run");
            if (seenPaths.Add(normalized))
            {
                mergedTargets.Add(new TargetDeliveryEntry(normalized, deliveryMode));
            }
        }

        if (!string.IsNullOrWhiteSpace(pathsFilePath))
        {
            string normalizedPathsFile = CliPathHelper.NormalizeLocalHostPath(pathsFilePath, ctx.Env.CurrentDirectory, "--paths-file", "run");
            IReadOnlyList<string> filePaths = PathsFileHelper.ReadAndConsumePathsFile(normalizedPathsFile);
            for (int i = 0; i < filePaths.Count; i++)
            {
                string normalized = CliPathHelper.NormalizeLocalHostPath(filePaths[i], ctx.Env.CurrentDirectory, "--paths-file entry", "run");
                if (seenPaths.Add(normalized))
                {
                    mergedTargets.Add(new TargetDeliveryEntry(normalized, deliveryMode));
                }
            }
        }

        if (mergedTargets.Count == 0 && string.IsNullOrWhiteSpace(sandboxArg) && !noAttach)
        {
            throw CliException.Usage(
                "Missing target file or folder path.",
                hint: "Pass one or more paths, --target <mode>:<path>, --sandbox <id>, or --no-attach to boot an empty headless sandbox.",
                command: "run");
        }

        // Pre-flight host path policy & host-installed warning checks across ALL merged targets.
        for (int i = 0; i < mergedTargets.Count; i++)
        {
            TargetDeliveryEntry item = mergedTargets[i];
            bool isFile = File.Exists(item.HostPath) && !Directory.Exists(item.HostPath);
            bool isDir = Directory.Exists(item.HostPath);
            if (isFile || isDir)
            {
                FileDeliveryMode effectiveItemMode = HostPathMappingPolicy.ResolveEffectiveMode(item.DeliveryMode, isFile);
                HostPathPolicyEvaluation policy = HostPathMappingPolicy.Evaluate(
                    item.HostPath,
                    isFile: isFile,
                    effectiveItemMode,
                    callerUserProfilePath: ctx.Env.UserProfileDirectory);
                if (policy.IsBlocked)
                {
                    throw CliException.PreconditionFailed(
                        policy.ErrorCode ?? IpcErrorCodes.SensitivePathBlocked,
                        policy.Message ?? $"Path '{item.HostPath}' is blocked by host path policy.",
                        command: "run");
                }

                if (policy.RequiresExplicitConfirmation && !confirmDriveRootRw)
                {
                    if (ctx.Globals.CanPromptInteractively(ctx.Env))
                    {
                        ctx.Output.EnsureConfirmed(
                            hasYesFlag: false,
                            $"mapping entire drive root '{item.HostPath}' read-write into the sandbox",
                            "run");
                    }
                    else
                    {
                        throw CliException.PreconditionFailed(
                            "DriveRootReadWriteConfirmationRequired",
                            policy.Message ?? $"Mapping drive root '{item.HostPath}' read-write exposes the entire volume to the sandbox.",
                            hint: "Re-run with --confirm-drive-root-rw if you intentionally want read-write access to the full drive root.",
                            command: "run");
                    }
                }
            }

            if (!forceHostInstalled)
            {
                PathAnalysisResult analysis = PathSafetyAnalyzer.Analyze(item.HostPath);
                if (analysis.RequiresHostInstallWarning)
                {
                    if (openUiOnWarning)
                    {
                        string[] chooseArgs = DesktopAppActivator.BuildChooseActivationArgs(
                            [.. mergedTargets.Select(static t => t.HostPath)],
                            mode,
                            deliveryMode);
                        (bool activated, string? err) = await DesktopAppActivator
                            .LaunchOrActivateAsync(chooseArgs, ctx.Env, ctx.Logger, cancellationToken)
                            .ConfigureAwait(false);
                        if (!activated)
                        {
                            throw CliException.General("DesktopAppUnavailable", err ?? "Unable to activate Sandvisor.App.", command: "run");
                        }

                        var handoffDto = new CliSimpleActionDto(
                            Action: "opened-launch-options",
                            Message: "Opened Sandvisor Launch Options dialog for host-installed executable confirmation.");
                        if (ctx.Output.IsJson)
                        {
                            ctx.Output.WriteJsonSuccess("run", handoffDto, CliJsonContext.Default.CliSimpleActionDto);
                        }
                        else if (!ctx.Output.IsQuiet)
                        {
                            ctx.Output.Stdout.WriteLine(handoffDto.Message);
                        }

                        return CliExitCodes.Success;
                    }

                    throw CliException.PreconditionFailed(
                        "HostInstalledWarning",
                        analysis.WarningMessage ?? $"Target executable '{item.HostPath}' resides in a host installation directory.",
                        hint: "Re-run with --force to launch anyway, run the original setup installer in a persistent sandbox, or pass --open-ui-on-warning.",
                        command: "run");
                }
            }
        }

        // Resolve optional --sandbox / --template IDs cleanly.
        string? resolvedSandboxId = null;
        if (!string.IsNullOrWhiteSpace(sandboxArg))
        {
            resolvedSandboxId = await ResourceResolver
                .ResolveSandboxIdForDirectCommandAsync(sandboxArg, ctx.Ipc, "run", cancellationToken)
                .ConfigureAwait(false);
        }

        string? resolvedTemplateId = null;
        if (!string.IsNullOrWhiteSpace(templateArg))
        {
            resolvedTemplateId = await ResourceResolver
                .ResolveTemplateIdForDirectCommandAsync(templateArg, ctx.Ipc, "run", cancellationToken)
                .ConfigureAwait(false);
        }

        // When ANY --target is supplied, send all targets via TargetEntries (CollectRequestedTargets returns early when TargetEntries is non-empty).
        bool useTargetEntries = explicitTargetSpecs.Count > 0;
        string? primaryTargetPath = !useTargetEntries && mergedTargets.Count > 0 ? mergedTargets[0].HostPath : null;
        IReadOnlyList<string>? additionalTargets = !useTargetEntries && mergedTargets.Count > 1
            ? [.. mergedTargets.Skip(1).Select(static t => t.HostPath)]
            : null;

        var launchRequest = new LaunchSandboxRequest(
            TargetPath: primaryTargetPath,
            Arguments: passThroughArgs,
            LifecycleMode: mode,
            SandboxId: resolvedSandboxId,
            TemplateId: resolvedTemplateId,
            NetworkOverride: networkOverride,
            ForceHostInstalledRun: forceHostInstalled,
            CustomNetworkProfile: customNetworkProfile,
            AdditionalTargetPaths: additionalTargets,
            ClipboardOverride: clipboardOverride,
            BehaviorMonitoringOverride: monitoringOverride,
            ApiHookingOverride: apiHookOverride,
            GpuModeOverride: gpuModeOverride,
            DeliveryMode: deliveryMode,
            TargetEntries: useTargetEntries ? mergedTargets : null,
            RestartForPlan9IfNeeded: restartForPlan9,
            OperationId: operationId,
            GpuDeviceInterfacePathOverride: gpuDevicePath,
            StartInBackground: startInBackground);

        IpcResponse response;
        try
        {
            response = await ctx.Ipc.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.LaunchSandbox, Launch: launchRequest),
                "run",
                cancellationToken,
                defaultTimeout: s_launchTimeout).ConfigureAwait(false);
        }
        catch (CliException ex) when (ex.Error.ExitCode == CliExitCodes.Canceled)
        {
            await ctx.Ipc.TryCancelLaunchOperationBestEffortAsync(operationId).ConfigureAwait(false);
            throw;
        }

        if (!response.Success || response.LaunchedSandbox is null)
        {
            throw CliException.FromIpcResponse(response, "Failed to launch sandbox.", "run");
        }

        RunningSandboxInfo launched = response.LaunchedSandbox;
        var warnings = new List<string>();
        if (!string.IsNullOrWhiteSpace(response.WarningMessage))
        {
            warnings.Add(response.WarningMessage);
        }

        bool attached = false;
        if (!noAttach)
        {
            string[] attachArgs = startInBackground
                ? ["--attach", launched.SandboxId, "--background"]
                : ["--attach", launched.SandboxId];
            (bool attachOk, string? attachErr) = await DesktopAppActivator
                .LaunchOrActivateAsync(attachArgs, ctx.Env, ctx.Logger, cancellationToken)
                .ConfigureAwait(false);
            attached = attachOk;
            if (!attachOk)
            {
                warnings.Add(
                    $"Sandbox '{launched.SandboxId}' is running, but attaching desktop RAIL display failed: {attachErr ?? "Sandvisor.App.exe unavailable"}. Attach later with 'sandvisor sandbox attach {launched.SandboxId}' or stop it with 'sandvisor sandbox stop {launched.SandboxId}'.");
            }
        }

        var resultDto = new CliLaunchResultDto(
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
            ctx.Output.WriteJsonSuccess("run", resultDto, CliJsonContext.Default.CliLaunchResultDto, warnings);
            return CliExitCodes.Success;
        }

        ctx.Output.WriteWarnings(warnings);
        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(launched.SandboxId);
            return CliExitCodes.Success;
        }

        var kvRows = new List<(string Key, string Value)>
        {
            ("Sandbox ID", launched.SandboxId),
            ("Name", launched.Name),
            ("State", launched.State.ToString()),
            ("Mode", launched.LifecycleMode.ToString()),
            ("Network", CliValueParsers.FormatNetworkModeCli(launched.NetworkMode)),
            ("Attached", attached ? "yes" : "no"),
        };
        if (!string.IsNullOrWhiteSpace(launched.GuestUserProfilePath))
        {
            kvRows.Add(("Guest Profile", launched.GuestUserProfilePath));
        }

        if (launched.CopiedGuestPaths is { Count: > 0 })
        {
            kvRows.Add(("Copied Guest Paths", string.Join(", ", launched.CopiedGuestPaths)));
        }

        CliTextFormatter.WriteKeyValues(ctx.Output.Stdout, kvRows);

        return CliExitCodes.Success;
    }

    public static async Task<int> ExecuteChooseAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_chooseOptions, "choose");

        LifecycleMode? mode = parsed.HasOption("mode")
            ? CliValueParsers.ParseLifecycleMode(parsed.GetValue("mode")!, "choose")
            : null;
        FileDeliveryMode? deliveryMode = parsed.HasOption("delivery")
            ? CliValueParsers.ParseDeliveryMode(parsed.GetValue("delivery")!, "choose")
            : null;

        var fullPaths = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < parsed.Positionals.Count; i++)
        {
            if (!string.IsNullOrWhiteSpace(parsed.Positionals[i]))
            {
                string full = CliPathHelper.NormalizeLocalHostPath(parsed.Positionals[i], ctx.Env.CurrentDirectory, "target path", "choose");
                if (seen.Add(full))
                {
                    fullPaths.Add(full);
                }
            }
        }

        string? pathsFilePath = parsed.GetValue("paths-file");
        if (!string.IsNullOrWhiteSpace(pathsFilePath))
        {
            string normalizedPathsFile = CliPathHelper.NormalizeLocalHostPath(pathsFilePath, ctx.Env.CurrentDirectory, "--paths-file", "choose");
            IReadOnlyList<string> filePaths = PathsFileHelper.ReadAndConsumePathsFile(normalizedPathsFile);
            for (int i = 0; i < filePaths.Count; i++)
            {
                string full = CliPathHelper.NormalizeLocalHostPath(filePaths[i], ctx.Env.CurrentDirectory, "--paths-file entry", "choose");
                if (seen.Add(full))
                {
                    fullPaths.Add(full);
                }
            }
        }

        string[] appArgs = fullPaths.Count == 0
            ? []
            : DesktopAppActivator.BuildChooseActivationArgs(fullPaths, mode, deliveryMode);

        (bool success, string? error) = await DesktopAppActivator
            .LaunchOrActivateAsync(appArgs, ctx.Env, ctx.Logger, cancellationToken)
            .ConfigureAwait(false);
        if (!success)
        {
            throw CliException.General("DesktopAppUnavailable", error ?? "Sandvisor.App.exe not found next to sandvisor.exe.", command: "choose");
        }

        var dto = new CliSimpleActionDto(
            Action: "choose",
            Message: fullPaths.Count == 0
                ? "Opened Sandvisor desktop application."
                : string.Create(CultureInfo.InvariantCulture, $"Opened Launch Options for {fullPaths.Count} target(s)."));
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("choose", dto, CliJsonContext.Default.CliSimpleActionDto);
        }
        else if (!ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(dto.Message);
        }

        return CliExitCodes.Success;
    }

    public static async Task<int> ExecuteLaunchGroupAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "launch");
        }

        string sub = args[0].ToLowerInvariant();
        if (sub != "cancel")
        {
            throw CliException.Usage(
                $"Unknown subcommand 'launch {args[0]}'.",
                hint: "Valid subcommand: cancel <operation-id>.",
                command: "launch");
        }

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args.AsSpan(1), [], "launch cancel");
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage("Usage: sandvisor launch cancel <operation-id>", command: "launch cancel");
        }

        string operationId = parsed.Positionals[0].Trim();
        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.CancelLaunchOperation, OperationId: operationId),
            "launch cancel",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to cancel launch operation.", "launch cancel");
        }

        var dto = new CliSimpleActionDto("cancel-launch", operationId, $"Cancellation requested for operation '{operationId}'.");
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("launch cancel", dto, CliJsonContext.Default.CliSimpleActionDto);
        }
        else if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(operationId);
        }
        else
        {
            ctx.Output.Stdout.WriteLine(dto.Message);
        }

        return CliExitCodes.Success;
    }

    internal static TargetDeliveryEntry ParsePerItemTargetSpec(
        string rawSpec,
        string currentDirectory,
        string commandContext = "run")
    {
        int colonIndex = rawSpec.IndexOf(':', StringComparison.Ordinal);
        if (colonIndex <= 0 || colonIndex == rawSpec.Length - 1)
        {
            throw CliException.Usage(
                $"Invalid --target specification '{rawSpec}'. Expected <auto|copy|map-ro|map-rw>:<host-path>.",
                hint: "Example: --target map-ro:C:\\Repos\\project",
                command: commandContext);
        }

        string modeToken = rawSpec[..colonIndex].Trim();
        string rawPath = rawSpec[(colonIndex + 1)..];
        FileDeliveryMode mode = CliValueParsers.ParseDeliveryMode(modeToken, commandContext, "--target");
        string fullPath = CliPathHelper.NormalizeLocalHostPath(rawPath, currentDirectory, "--target", commandContext);
        return new TargetDeliveryEntry(fullPath, mode);
    }
}
