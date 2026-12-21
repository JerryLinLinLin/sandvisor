using System.Diagnostics;
using System.Globalization;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Models;

namespace Sandvisor.Cli.Commands;

internal static class HostCommand
{
    private static readonly string[] s_subcommands =
    [
        "doctor", "prerequisites", "gpus", "remediate", "remediation-status", "restart",
    ];

    public static async Task<int> ExecuteAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0 || ctx.Globals.HelpRequested)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "host");
        }

        string sub = args[0].Trim().ToLowerInvariant();
        string[] rest = args[1..];

        return sub switch
        {
            "doctor" => await HandleDoctorAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "prerequisites" => await HandlePrerequisitesAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "gpus" => await HandleGpusAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "remediate" => await HandleRemediateAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "remediation-status" => await HandleRemediationStatusAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "restart" => await HandleRestartAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            _ => throw UnknownSubcommand(sub),
        };
    }

    private static async Task<int> HandleDoctorAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "host doctor");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "host doctor");
        }

        string serviceState = HostDiagnosticsSnapshot.QueryWindowsServiceState(SandvisorConstants.ServiceName);
        string cliVersion = ctx.Env.GetCliVersion();

        try
        {
            IpcResponse status = await ctx.Ipc.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
                "host doctor",
                cancellationToken,
                allowUacRetry: false).ConfigureAwait(false);

            if (!status.Success)
            {
                throw CliException.FromIpcResponse(status, "Failed to query Sandvisor service status.", "host doctor");
            }

            HostPrerequisiteReport? prereq = status.HostPrerequisites;
            if (prereq is null)
            {
                IpcResponse prereqResp = await ctx.Ipc.SendAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetHostPrerequisites),
                    "host doctor",
                    cancellationToken,
                    allowUacRetry: false).ConfigureAwait(false);
                prereq = prereqResp.Success ? prereqResp.HostPrerequisites : null;
            }

            bool isReady = prereq?.IsRuntimeReady ?? status.IsHostEnvironmentReady;
            var dto = new CliHostDoctorDto(
                CliVersion: cliVersion,
                ServiceVersion: status.ServiceVersion ?? TryReadSiblingServiceVersion(),
                ServiceState: serviceState,
                ServiceReachable: true,
                HasAdminAccess: status.HasAdminAccess,
                IsHostEnvironmentReady: isReady,
                IsHostOsSupported: prereq?.IsOsSupported ?? status.IsHostOsSupported,
                IsHostRebootPending: prereq?.IsRebootPending ?? status.IsHostRebootPending,
                IsHostRemediationInProgress: status.IsHostRemediationInProgress,
                StandbyStatus: status.StandbyStatus,
                GpuCount: status.HostGpus?.Count ?? 0,
                Prerequisites: prereq);

            WriteDoctorOutput(ctx, dto);
            return isReady ? CliExitCodes.Success : CliExitCodes.PreconditionFailed;
        }
        catch (CliException ex) when (ex.Error.ExitCode == CliExitCodes.ServiceUnavailable)
        {
            // Never inspect C:\ProgramData\Sandvisor unless elevated; HostPrerequisiteEvaluator handles null safely.
            HostPrerequisiteReport localPrereq = HostPrerequisiteEvaluator.Evaluate(
                dataRootPath: ctx.Env.IsElevatedAdmin ? SandvisorConstants.DefaultDataRoot : null);

            var dto = new CliHostDoctorDto(
                CliVersion: cliVersion,
                ServiceVersion: TryReadSiblingServiceVersion(),
                ServiceState: serviceState,
                ServiceReachable: false,
                HasAdminAccess: ctx.Env.IsElevatedAdmin,
                IsHostEnvironmentReady: localPrereq.IsRuntimeReady,
                IsHostOsSupported: localPrereq.IsOsSupported,
                IsHostRebootPending: localPrereq.IsRebootPending,
                IsHostRemediationInProgress: false,
                StandbyStatus: null,
                GpuCount: 0,
                Prerequisites: localPrereq);

            WriteDoctorOutput(ctx, dto);
            return CliExitCodes.ServiceUnavailable;
        }
    }

    private static async Task<int> HandlePrerequisitesAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "host prerequisites");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "host prerequisites");
        }

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetHostPrerequisites),
            "host prerequisites",
            cancellationToken,
            allowUacRetry: false).ConfigureAwait(false);

        if (!response.Success || response.HostPrerequisites is null)
        {
            throw CliException.FromIpcResponse(response, "Failed to query host prerequisites.", "host prerequisites");
        }

        HostPrerequisiteReport report = response.HostPrerequisites;
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("host prerequisites", report, CliJsonContext.Default.HostPrerequisiteReport);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(report.IsRuntimeReady ? "ready" : "not-ready");
            return CliExitCodes.Success;
        }

        WritePrerequisiteTable(ctx.Output.Stdout, report);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleGpusAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "host gpus");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "host gpus");
        }

        IpcResponse status = await ResourceResolver.FetchStatusAsync(ctx.Ipc, "host gpus", cancellationToken)
            .ConfigureAwait(false);
        IReadOnlyList<HostGpuDeviceInfo> gpus = status.HostGpus ?? [];
        var dto = new CliHostGpusDto(gpus, gpus.Count);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("host gpus", dto, CliJsonContext.Default.CliHostGpusDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < gpus.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(gpus[i].DeviceInterfacePath);
            }

            return CliExitCodes.Success;
        }

        if (gpus.Count == 0)
        {
            ctx.Output.Stdout.WriteLine("No partitionable GPU-PV devices detected.");
            return CliExitCodes.Success;
        }

        var rows = new List<string[]>(gpus.Count);
        for (int i = 0; i < gpus.Count; i++)
        {
            rows.Add([gpus[i].Name, gpus[i].DeviceInterfacePath]);
        }

        CliTextFormatter.WriteTable(ctx.Output.Stdout, ["NAME", "DEVICE INTERFACE PATH"], rows);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleRemediateAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs =
        [
            new("actions", ExpectsValue: true),
            new("wait"),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "host remediate");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "host remediate");
        }

        HostRemediationActions? actions = null;
        string? rawActions = parsed.GetValue("actions");
        if (!string.IsNullOrWhiteSpace(rawActions))
        {
            actions = ParseRemediationActions(rawActions);
        }

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.RemediateHostPrerequisites,
                RemediationActions: actions),
            "host remediate",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to start host prerequisite remediation.", "host remediate");
        }

        HostRemediationProgress? progress = response.HostRemediationProgress;
        HostPrerequisiteReport? prereq = response.HostPrerequisites;

        if (parsed.HasFlag("wait") && progress is not null && !progress.IsCompleted)
        {
            // Release any acquired CLI admin lease BEFORE entering the standard-user polling loop.
            await ctx.Ipc.RevokeLeaseNowAsync().ConfigureAwait(false);
            progress = await WaitForRemediationAsync(ctx, progress, cancellationToken).ConfigureAwait(false);
            prereq = progress.UpdatedReport ?? prereq;
        }

        var dto = new CliHostRemediateDto(Started: true, Progress: progress, Prerequisites: prereq);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("host remediate", dto, CliJsonContext.Default.CliHostRemediateDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(progress?.OperationId ?? "started");
            return CliExitCodes.Success;
        }

        if (progress is not null && progress.IsCompleted)
        {
            ctx.Output.Stdout.WriteLine(progress.RequiresReboot
                ? "Host remediation completed. A Windows restart is required to finish enabling virtualization features."
                : "Host remediation completed successfully.");
        }
        else
        {
            ctx.Output.Stdout.WriteLine(
                $"Host remediation started (operation={progress?.OperationId ?? "unknown"}, stage={progress?.Stage ?? "starting"}).");
        }

        return CliExitCodes.Success;
    }

    private static async Task<int> HandleRemediationStatusAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "host remediation-status");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "host remediation-status");
        }

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetHostRemediationProgress),
            "host remediation-status",
            cancellationToken,
            allowUacRetry: false).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to query host remediation status.", "host remediation-status");
        }

        HostRemediationProgress? progress = response.HostRemediationProgress;
        var dto = new CliHostRemediateDto(
            Started: progress is not null && progress.IsRunning,
            Progress: progress,
            Prerequisites: progress?.UpdatedReport ?? response.HostPrerequisites);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("host remediation-status", dto, CliJsonContext.Default.CliHostRemediateDto);
            return CliExitCodes.Success;
        }

        if (progress is null)
        {
            if (!ctx.Output.IsQuiet)
            {
                ctx.Output.Stdout.WriteLine("No host remediation operation has run in this session.");
            }

            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(progress.PercentComplete.ToString(CultureInfo.InvariantCulture));
            return CliExitCodes.Success;
        }

        CliTextFormatter.WriteKeyValues(ctx.Output.Stdout,
        [
            ("Operation ID", progress.OperationId),
            ("Running", progress.IsRunning ? "yes" : "no"),
            ("Completed", progress.IsCompleted ? "yes" : "no"),
            ("Succeeded", progress.Succeeded ? "yes" : "no"),
            ("Requires Reboot", progress.RequiresReboot ? "yes" : "no"),
            ("Progress", string.Create(CultureInfo.InvariantCulture, $"{progress.PercentComplete}%")),
            ("Stage", progress.Stage),
            ("Error", progress.ErrorMessage ?? "none"),
        ]);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleRestartAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs = [new("yes", ShortName: "y")];
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "host restart");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "host restart");
        }

        // Always require explicit --yes even in interactive terminals to prevent accidental host reboots.
        ctx.Output.EnsureConfirmed(
            parsed.HasFlag("yes"),
            "restarting the host Windows computer immediately",
            "host restart",
            requireExplicitYesEvenInteractive: true);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RequestSystemRestart),
            "host restart",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to initiate host system restart.", "host restart");
        }

        var dto = new CliHostRestartDto(RestartRequested: true, IsHostRebootPending: response.IsHostRebootPending);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("host restart", dto, CliJsonContext.Default.CliHostRestartDto);
            return CliExitCodes.Success;
        }

        if (!ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine("Host Windows system restart initiated.");
        }

        return CliExitCodes.Success;
    }

    private static async Task<HostRemediationProgress> WaitForRemediationAsync(
        CliContext ctx,
        HostRemediationProgress initial,
        CancellationToken cancellationToken)
    {
        TimeSpan waitLimit = ctx.Globals.TimeoutOverride ?? TimeSpan.FromMinutes(15);
        DateTimeOffset deadline = DateTimeOffset.UtcNow + waitLimit;
        string pinnedOpId = initial.OperationId;
        int lastPercent = -1;
        string? lastStage = null;

        while (true)
        {
            if (DateTimeOffset.UtcNow >= deadline)
            {
                throw CliException.Timeout(
                    $"Timed out waiting for host remediation operation '{pinnedOpId}' after {(int)waitLimit.TotalSeconds}s.",
                    command: "host remediate");
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw CliException.Canceled("Wait cancelled by user (remediation continues in service).", command: "host remediate");
            }

            IpcResponse poll = await ctx.Ipc.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetHostRemediationProgress),
                "host remediate",
                cancellationToken,
                allowUacRetry: false).ConfigureAwait(false);

            if (!poll.Success)
            {
                throw CliException.FromIpcResponse(poll, "Failed to poll host remediation status.", "host remediate");
            }

            HostRemediationProgress? current = poll.HostRemediationProgress;
            if (current is null)
            {
                throw CliException.ServiceUnavailable(
                    "Host remediation progress disappeared (SandvisorService may have restarted).",
                    command: "host remediate");
            }

            if (!string.Equals(current.OperationId, pinnedOpId, StringComparison.OrdinalIgnoreCase))
            {
                throw CliException.PreconditionFailed(
                    IpcErrorCodes.Conflict,
                    $"Host remediation operation changed from '{pinnedOpId}' to '{current.OperationId}'.",
                    command: "host remediate");
            }

            if (current.PercentComplete != lastPercent || !string.Equals(current.Stage, lastStage, StringComparison.Ordinal))
            {
                lastPercent = current.PercentComplete;
                lastStage = current.Stage;
                ctx.Output.WriteProgress(string.Create(
                    CultureInfo.InvariantCulture,
                    $"[{current.PercentComplete}%] {current.Stage}"));
            }

            if (current.IsCompleted)
            {
                if (!current.Succeeded)
                {
                    throw CliException.General(
                        current.ErrorCode ?? "RemediationFailed",
                        current.ErrorMessage ?? "Host prerequisite remediation failed.",
                        command: "host remediate");
                }

                return current;
            }
        }
    }

    private static HostRemediationActions ParseRemediationActions(string csv)
    {
        HostRemediationActions result = HostRemediationActions.None;
        string[] parts = csv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        for (int i = 0; i < parts.Length; i++)
        {
            string token = parts[i].ToLowerInvariant();
            HostRemediationActions flag = token switch
            {
                "enablevirtualmachineplatform" or "vmp" or "virtual-machine-platform" => HostRemediationActions.EnableVirtualMachinePlatform,
                "enablehypervisorautolaunch" or "hypervisor" or "hypervisor-auto-launch" => HostRemediationActions.EnableHypervisorAutoLaunch,
                "enablevmcomputeservice" or "vmcompute" => HostRemediationActions.EnableVmComputeService,
                "enablehnsservice" or "hns" => HostRemediationActions.EnableHnsService,
                "enablebfeservice" or "bfe" => HostRemediationActions.EnableBfeService,
                "enablesharedaccessservice" or "shared-access" or "sharedaccess" => HostRemediationActions.EnableSharedAccessService,
                _ => throw CliException.Usage(
                    $"Invalid remediation action '{parts[i]}'. Valid actions: vmp, hypervisor, vmcompute, hns, bfe, shared-access (or full HostRemediationActions flag names).",
                    command: "host remediate"),
            };

            result |= flag;
        }

        if (result == HostRemediationActions.None)
        {
            throw CliException.Usage("Option '--actions' must specify at least one remediation action.", command: "host remediate");
        }

        return result;
    }

    private static void WriteDoctorOutput(CliContext ctx, CliHostDoctorDto dto)
    {
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("host doctor", dto, CliJsonContext.Default.CliHostDoctorDto);
            return;
        }

        if (ctx.Output.IsQuiet)
        {
            string summary = !dto.ServiceReachable
                ? "service-unavailable"
                : dto.IsHostEnvironmentReady
                    ? "ready"
                    : "not-ready";
            ctx.Output.Stdout.WriteLine(summary);
            return;
        }

        CliTextFormatter.WriteKeyValues(ctx.Output.Stdout,
        [
            ("CLI Version", dto.CliVersion),
            ("Service Version", dto.ServiceVersion ?? "unknown"),
            ("Service SCM State", dto.ServiceState),
            ("Service Reachable", dto.ServiceReachable ? "yes" : "no"),
            ("Admin Access", dto.HasAdminAccess ? "yes" : "no"),
            ("Host Ready", dto.IsHostEnvironmentReady ? "yes" : "no"),
            ("Host OS Supported", dto.IsHostOsSupported ? "yes" : "no"),
            ("Reboot Pending", dto.IsHostRebootPending ? "yes" : "no"),
            ("Partitionable GPUs", dto.GpuCount.ToString(CultureInfo.InvariantCulture)),
        ]);

        if (dto.Prerequisites is not null)
        {
            ctx.Output.Stdout.WriteLine();
            WritePrerequisiteTable(ctx.Output.Stdout, dto.Prerequisites);
        }
    }

    private static void WritePrerequisiteTable(TextWriter stdout, HostPrerequisiteReport report)
    {
        var rows = new List<string[]>(report.Items.Count);
        for (int i = 0; i < report.Items.Count; i++)
        {
            HostPrerequisiteItem item = report.Items[i];
            rows.Add(
            [
                item.Id.ToString(),
                item.Status.ToString(),
                item.Severity.ToString(),
                item.Reason.ToString(),
                CliTextFormatter.Truncate(item.Detail, 65),
            ]);
        }

        CliTextFormatter.WriteTable(stdout, ["CHECK", "STATUS", "SEVERITY", "REASON", "DETAIL"], rows);
    }

    private static string? TryReadSiblingServiceVersion()
    {
        try
        {
            string candidate = Path.Combine(AppContext.BaseDirectory, "Sandvisor.Service.exe");
            if (!File.Exists(candidate))
            {
                return null;
            }

            FileVersionInfo info = FileVersionInfo.GetVersionInfo(candidate);
            if (!string.IsNullOrWhiteSpace(info.ProductVersion))
            {
                return info.ProductVersion.Trim();
            }

            return string.IsNullOrWhiteSpace(info.FileVersion) ? null : info.FileVersion.Trim();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static CliException UnknownSubcommand(string sub)
    {
        string? suggestion = CliArgumentParser.SuggestClosest(sub, s_subcommands);
        string hint = suggestion is not null
            ? $"Did you mean 'sandvisor-cli host {suggestion}'? Valid subcommands: {string.Join(", ", s_subcommands)}."
            : $"Valid subcommands: {string.Join(", ", s_subcommands)}.";
        return CliException.Usage($"Unknown 'host' subcommand '{sub}'.", hint: hint, command: "host");
    }
}
