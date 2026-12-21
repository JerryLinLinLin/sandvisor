using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Models;

namespace Sandvisor.Cli.Commands;

internal static class SnapshotCommand
{
    private static readonly CliOptionSpec[] s_createOptions =
    [
        new("name", ExpectsValue: true),
    ];

    private static readonly CliOptionSpec[] s_confirmOptions =
    [
        new("yes", ShortName: "y"),
    ];

    public static async Task<int> ExecuteAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "snapshot");
        }

        string sub = args[0].ToLowerInvariant();
        string[] rest = args[1..];

        return sub switch
        {
            "list" or "ls" => await HandleListAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "create" => await HandleCreateAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "rollback" or "restore" => await HandleRollbackAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            "delete" or "rm" => await HandleDeleteAsync(rest, ctx, cancellationToken).ConfigureAwait(false),
            _ => throw CliException.Usage(
                $"Unknown subcommand 'snapshot {args[0]}'. Valid subcommands: list, create, rollback, delete.",
                command: "snapshot"),
        };
    }

    private static async Task<int> HandleListAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "snapshot list");
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage("Usage: sandvisor-cli snapshot list <sandbox-id-or-name>", command: "snapshot list");
        }

        (string sandboxId, _, SandboxProfile? profile, _) =
            await ResourceResolver.ResolveSandboxDetailsWithElevationAsync(
                parsed.Positionals[0],
                ctx.Ipc,
                "snapshot list",
                cancellationToken).ConfigureAwait(false);
        if (profile is null)
        {
            throw CliException.NotFound($"Persistent sandbox '{sandboxId}' was not found.", command: "snapshot list");
        }

        var snaps = new List<CliSnapshotDto>(profile.Snapshots.Count);
        for (int i = 0; i < profile.Snapshots.Count; i++)
        {
            snaps.Add(CliSnapshotDto.FromRecord(profile.Snapshots[i]));
        }

        var dto = new CliSnapshotListDto(sandboxId, snaps, snaps.Count);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("snapshot list", dto, CliJsonContext.Default.CliSnapshotListDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < snaps.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(snaps[i].Id);
            }

            return CliExitCodes.Success;
        }

        if (snaps.Count == 0)
        {
            ctx.Output.Stdout.WriteLine($"No snapshots found on sandbox {sandboxId}.");
            return CliExitCodes.Success;
        }

        var rows = new List<string[]>(snaps.Count);
        for (int i = 0; i < snaps.Count; i++)
        {
            CliSnapshotDto s = snaps[i];
            rows.Add([s.Id, s.Name, CliTextFormatter.FormatBytes(s.FileSizeBytes), CliTextFormatter.FormatTimestamp(s.CreatedAtUtc)]);
        }

        CliTextFormatter.WriteTable(ctx.Output.Stdout, ["ID", "NAME", "SIZE", "CREATED"], rows);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleCreateAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_createOptions, "snapshot create");
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage("Usage: sandvisor-cli snapshot create <sandbox-id-or-name> [--name <name>]", command: "snapshot create");
        }

        string sandboxId = await ResourceResolver
            .ResolveSandboxIdForDirectCommandAsync(parsed.Positionals[0], ctx.Ipc, "snapshot create", cancellationToken)
            .ConfigureAwait(false);
        string? name = parsed.GetValue("name")?.Trim();

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CreateSnapshot,
                SandboxId: sandboxId,
                Name: name),
            "snapshot create",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success || response.Snapshot is null)
        {
            throw CliException.FromIpcResponse(response, "Failed to create snapshot.", "snapshot create");
        }

        CliSnapshotDto snapDto = CliSnapshotDto.FromRecord(response.Snapshot);
        var dto = new CliSnapshotActionDto(sandboxId, snapDto.Id, "created", snapDto);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("snapshot create", dto, CliJsonContext.Default.CliSnapshotActionDto);
        }
        else if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(snapDto.Id);
        }
        else
        {
            ctx.Output.Stdout.WriteLine($"Created snapshot '{snapDto.Name}' ({snapDto.Id}) on sandbox {sandboxId}.");
        }

        return CliExitCodes.Success;
    }

    private static async Task<int> HandleRollbackAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_confirmOptions, "snapshot rollback");
        if (parsed.Positionals.Count != 2)
        {
            throw CliException.Usage("Usage: sandvisor-cli snapshot rollback <sandbox-id-or-name> <snapshot-id-or-name> [--yes]", command: "snapshot rollback");
        }

        (string sandboxId, string snapshotId) = await ResourceResolver
            .ResolveSandboxAndSnapshotIdsAsync(parsed.Positionals[0], parsed.Positionals[1], ctx.Ipc, "snapshot rollback", cancellationToken)
            .ConfigureAwait(false);

        ctx.Output.EnsureConfirmed(
            parsed.HasFlag("yes"),
            $"rolling back sandbox '{sandboxId}' to snapshot '{snapshotId}' (discarding current disk changes)",
            "snapshot rollback");

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.RollbackSnapshot,
                SandboxId: sandboxId,
                SnapshotId: snapshotId),
            "snapshot rollback",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to roll back snapshot.", "snapshot rollback");
        }

        CliSnapshotDto? snapDto = response.Snapshot is not null ? CliSnapshotDto.FromRecord(response.Snapshot) : null;
        var dto = new CliSnapshotActionDto(sandboxId, snapshotId, "rolled-back", snapDto);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("snapshot rollback", dto, CliJsonContext.Default.CliSnapshotActionDto);
        }
        else if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(snapshotId);
        }
        else
        {
            ctx.Output.Stdout.WriteLine($"Rolled back sandbox {sandboxId} to snapshot {snapshotId}.");
        }

        return CliExitCodes.Success;
    }

    private static async Task<int> HandleDeleteAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_confirmOptions, "snapshot delete");
        if (parsed.Positionals.Count != 2)
        {
            throw CliException.Usage("Usage: sandvisor-cli snapshot delete <sandbox-id-or-name> <snapshot-id-or-name> [--yes]", command: "snapshot delete");
        }

        (string sandboxId, string snapshotId) = await ResourceResolver
            .ResolveSandboxAndSnapshotIdsAsync(parsed.Positionals[0], parsed.Positionals[1], ctx.Ipc, "snapshot delete", cancellationToken)
            .ConfigureAwait(false);

        ctx.Output.EnsureConfirmed(
            parsed.HasFlag("yes"),
            $"permanently deleting snapshot '{snapshotId}' from sandbox '{sandboxId}'",
            "snapshot delete");

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteSnapshot,
                SandboxId: sandboxId,
                SnapshotId: snapshotId),
            "snapshot delete",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to delete snapshot.", "snapshot delete");
        }

        var dto = new CliSnapshotActionDto(sandboxId, snapshotId, "deleted");
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("snapshot delete", dto, CliJsonContext.Default.CliSnapshotActionDto);
        }
        else if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(snapshotId);
        }
        else
        {
            ctx.Output.Stdout.WriteLine($"Deleted snapshot {snapshotId} from sandbox {sandboxId}.");
        }

        return CliExitCodes.Success;
    }
}
