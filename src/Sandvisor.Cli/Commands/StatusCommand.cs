using System.Globalization;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Models;

namespace Sandvisor.Cli.Commands;

internal static class StatusCommand
{
    public static async Task<int> ExecuteAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "status");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected argument '{parsed.Positionals[0]}'.", command: "status");
        }

        IpcResponse response = await ResourceResolver
            .FetchStatusAsync(ctx.Ipc, "status", cancellationToken)
            .ConfigureAwait(false);

        IReadOnlyList<RunningSandboxInfo> rawRunning = response.RunningSandboxes ?? [];
        var runningDtos = new List<CliRunningSandboxDto>(rawRunning.Count);
        for (int i = 0; i < rawRunning.Count; i++)
        {
            runningDtos.Add(CliRunningSandboxDto.FromRunningInfo(rawRunning[i]));
        }

        var dto = new CliStatusDto(
            CliVersion: ctx.Env.GetCliVersion(),
            ServiceVersion: response.ServiceVersion,
            HasAdminAccess: response.HasAdminAccess,
            IsHostEnvironmentReady: response.IsHostEnvironmentReady,
            IsHostOsSupported: response.IsHostOsSupported,
            IsHostRebootPending: response.IsHostRebootPending,
            IsHostRemediationInProgress: response.IsHostRemediationInProgress,
            HasOtherUsersResources: response.HasOtherUsersResources,
            HasOtherUsersRunningSandboxes: response.HasOtherUsersRunningSandboxes,
            HasActiveTemplateMaintenance: response.HasActiveTemplateMaintenance,
            StandbyStatus: response.StandbyStatus,
            BaseImageCount: response.State?.BaseImages.Count ?? 0,
            TemplateCount: response.State?.Templates.Count ?? 0,
            SandboxProfileCount: response.State?.Sandboxes.Count ?? 0,
            RunningSandboxCount: runningDtos.Count,
            RunningSandboxes: runningDtos,
            ActiveCopyOperations: response.ActiveCopyOperations,
            BaseImageBuildProgress: response.BuildProgress,
            TemplateBuildProgress: response.TemplateBuildProgress,
            ActiveLaunchPhase: response.ActiveLaunchPhase);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("status", dto, CliJsonContext.Default.CliStatusDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < runningDtos.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(runningDtos[i].SandboxId);
            }

            return CliExitCodes.Success;
        }

        bool standbyReady = response.StandbyStatus is { Ready: true };
        var pairs = new List<(string, string)>
        {
            ("Service Version", response.ServiceVersion ?? "unknown"),
            ("Admin Access", response.HasAdminAccess ? "yes" : "no"),
            ("Host Ready", response.IsHostEnvironmentReady ? "yes" : (response.IsHostRebootPending ? "no (reboot pending)" : "no")),
            ("Warm standby ready", standbyReady ? "True" : "False"),
            ("Base Images", dto.BaseImageCount.ToString(CultureInfo.InvariantCulture)),
            ("Templates", dto.TemplateCount.ToString(CultureInfo.InvariantCulture)),
            ("Sandbox Profiles", dto.SandboxProfileCount.ToString(CultureInfo.InvariantCulture)),
            ("Running sandboxes", dto.RunningSandboxCount.ToString(CultureInfo.InvariantCulture)),
        };

        if (response.StandbyStatus is { LastError.Length: > 0 })
        {
            pairs.Add(("Standby Error", response.StandbyStatus.LastError));
        }

        if (response.HasOtherUsersResources)
        {
            pairs.Add(("Other Users", "Resources exist under other Windows accounts (run elevated to view)"));
        }

        if (response.HasActiveTemplateMaintenance)
        {
            pairs.Add(("Template Maintenance", "Active maintenance session in progress"));
        }

        CliTextFormatter.WriteKeyValues(ctx.Output.Stdout, pairs);

        if (runningDtos.Count > 0)
        {
            ctx.Output.Stdout.WriteLine();
            var rows = new List<string[]>(runningDtos.Count);
            for (int i = 0; i < runningDtos.Count; i++)
            {
                CliRunningSandboxDto item = runningDtos[i];
                rows.Add(
                [
                    item.SandboxId,
                    item.Name,
                    item.State.ToString(),
                    item.LifecycleMode.ToString(),
                    CliValueParsers.FormatNetworkModeCli(item.NetworkMode),
                    item.AgentHealth.ToString(),
                    item.HasGpuPv ? "yes" : "no",
                ]);
            }

            CliTextFormatter.WriteTable(
                ctx.Output.Stdout,
                ["ID", "NAME", "STATE", "MODE", "NETWORK", "AGENT", "GPU"],
                rows);
        }

        if (response.ActiveCopyOperations is { Count: > 0 })
        {
            ctx.Output.Stdout.WriteLine();
            ctx.Output.Stdout.WriteLine("Active Copy Operations:");
            for (int i = 0; i < response.ActiveCopyOperations.Count; i++)
            {
                CopyProgressInfo op = response.ActiveCopyOperations[i];
                ctx.Output.Stdout.WriteLine(string.Create(
                    CultureInfo.InvariantCulture,
                    $"  {op.OperationId}  {op.TargetName}  {op.FilesCompleted}/{op.TotalFiles} files ({CliTextFormatter.FormatBytes(op.BytesCopied)} / {CliTextFormatter.FormatBytes(op.TotalBytes)})"));
            }
        }

        return CliExitCodes.Success;
    }
}
