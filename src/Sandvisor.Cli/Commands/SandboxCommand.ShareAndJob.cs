using System.Globalization;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Models;

namespace Sandvisor.Cli.Commands;

internal static partial class SandboxCommand
{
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
        return ctx.Output.WriteResult(
            "sandbox share list",
            dto,
            CliJsonContext.Default.CliShareListDto,
            writeHuman: () =>
            {
                if (profileShares.Count == 0 && sessionMounts.Count == 0)
                {
                    ctx.Output.Stdout.WriteLine("No shared folders or active session mounts.");
                    return;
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
            },
            writeQuiet: () =>
            {
                for (int i = 0; i < profileShares.Count; i++)
                {
                    ctx.Output.Stdout.WriteLine(profileShares[i].Id);
                }

                for (int i = 0; i < sessionMounts.Count; i++)
                {
                    ctx.Output.Stdout.WriteLine(sessionMounts[i].ShareId);
                }
            });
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

        return ctx.Output.WriteResult(
            "sandbox share add",
            dto,
            CliJsonContext.Default.CliSandboxMutationDto,
            writeHuman: () => ctx.Output.Stdout.WriteLine($"Added share '{newRule.Id}' ({newRule.HostPath} -> {newRule.GuestMountPath}) on sandbox {sandboxId}."),
            writeQuiet: () => ctx.Output.Stdout.WriteLine(newRule.Id),
            warnings: warnings);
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
        return ctx.Output.WriteResult(
            "sandbox share remove",
            dto,
            CliJsonContext.Default.CliSandboxMutationDto,
            writeHuman: () => ctx.Output.Stdout.WriteLine($"Removed share '{targetSelector}' from sandbox {sandboxId}."),
            writeQuiet: () => ctx.Output.Stdout.WriteLine(targetSelector),
            warnings: warnings);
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
        return ctx.Output.WriteResult(
            "sandbox share unmount",
            dto,
            CliJsonContext.Default.CliSimpleActionDto,
            writeHuman: () => ctx.Output.Stdout.WriteLine(dto.Message),
            writeQuiet: () => ctx.Output.Stdout.WriteLine(shareId));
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
        return ctx.Output.WriteResult(
            Cmd,
            dto,
            CliJsonContext.Default.CliExecJobListDto,
            writeHuman: () =>
            {
                if (summaries.Count == 0)
                {
                    ctx.Output.Stdout.WriteLine("No active or recent execution jobs in this sandbox.");
                    return;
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
            },
            writeQuiet: () =>
            {
                for (int i = 0; i < summaries.Count; i++)
                {
                    ctx.Output.Stdout.WriteLine(CliTextFormatter.SanitizeDisplay(summaries[i].ExecutionId));
                }
            });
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

        return ctx.Output.WriteResult(
            cmd,
            dto,
            CliJsonContext.Default.CliExecResultDto,
            writeHuman: () =>
            {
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
            },
            writeQuiet: () => ctx.Output.Stdout.WriteLine(CliTextFormatter.SanitizeDisplay(job.Status)),
            warnings: job.Warnings,
            exitCode: exitCode);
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

        return ctx.Output.WriteResult(
            Cmd,
            dto,
            CliJsonContext.Default.CliExecJobActionDto,
            writeHuman: () => ctx.Output.Stdout.WriteLine(killed
                ? $"Terminated execution job '{executionId}' in sandbox {data.SandboxId} (status={status})."
                : $"Execution job '{executionId}' in sandbox {data.SandboxId} had already finished (status={status})."),
            writeQuiet: () => ctx.Output.Stdout.WriteLine(executionId));
    }
}
