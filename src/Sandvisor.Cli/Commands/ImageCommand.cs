using System.Globalization;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Models;

namespace Sandvisor.Cli.Commands;

internal static class ImageCommand
{
    private static readonly string[] s_subcommands = ["list", "get", "inspect-iso", "build", "build-status", "delete"];

    public static async Task<int> ExecuteAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0 || ctx.Globals.HelpRequested)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "image");
        }

        string sub = args[0].Trim().ToLowerInvariant();
        string[] rest = args[1..];

        return sub switch
        {
            "list" => await HandleListAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "get" => await HandleGetAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "inspect-iso" => await HandleInspectIsoAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "build" => await HandleBuildAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "build-status" => await HandleBuildStatusAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "delete" => await HandleDeleteAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            _ => throw UnknownSubcommand(sub),
        };
    }

    private static async Task<int> HandleListAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "image list");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "image list");
        }

        IpcResponse status = await ResourceResolver.FetchStatusAsync(ctx.Ipc, "image list", cancellationToken)
            .ConfigureAwait(false);
        IReadOnlyList<BaseImageRecord> images = status.State?.BaseImages ?? [];

        var dtos = new List<CliBaseImageDto>(images.Count);
        for (int i = 0; i < images.Count; i++)
        {
            dtos.Add(CliBaseImageDto.FromRecord(images[i]));
        }

        var result = new CliImageListDto(dtos, dtos.Count);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("image list", result, CliJsonContext.Default.CliImageListDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < dtos.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(dtos[i].Id);
            }

            return CliExitCodes.Success;
        }

        if (dtos.Count == 0)
        {
            ctx.Output.Stdout.WriteLine("No Windows 11 base images found.");
            return CliExitCodes.Success;
        }

        var rows = new List<string[]>(dtos.Count);
        for (int i = 0; i < dtos.Count; i++)
        {
            CliBaseImageDto img = dtos[i];
            rows.Add(
            [
                img.Id,
                img.Name,
                img.EditionName,
                img.Architecture ?? "-",
                img.IsOutdated ? "outdated" : "current",
                CliTextFormatter.FormatBytes(img.FileSizeBytes),
            ]);
        }

        CliTextFormatter.WriteTable(
            ctx.Output.Stdout,
            ["ID", "NAME", "EDITION", "ARCH", "COMPAT", "SIZE"],
            rows);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleGetAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "image get");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage("Usage: sandvisor-cli image get <id-or-name>", command: "image get");
        }

        IpcResponse status = await ResourceResolver.FetchStatusAsync(ctx.Ipc, "image get", cancellationToken)
            .ConfigureAwait(false);
        string imageId = ResourceResolver.ResolveBaseImageIdFromStatus(parsed.Positionals[0], status, "image get");
        BaseImageRecord? record = FindBaseImage(status, imageId);
        if (record is null)
        {
            throw CliException.NotFound($"Base image '{imageId}' was not found.", command: "image get");
        }

        CliBaseImageDto dto = CliBaseImageDto.FromRecord(record);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("image get", dto, CliJsonContext.Default.CliBaseImageDto);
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
            ("Edition", dto.EditionName),
            ("Architecture", dto.Architecture ?? "-"),
            ("Language", dto.ImageLanguage ?? "-"),
            ("Outdated", dto.IsOutdated ? "yes" : "no"),
            ("Disk Path", dto.VhdxPath),
            ("File Size", CliTextFormatter.FormatBytes(dto.FileSizeBytes)),
            ("Virtual Size", CliTextFormatter.FormatBytes(dto.VirtualSizeBytes)),
            ("Created", CliTextFormatter.FormatTimestamp(dto.CreatedAtUtc)),
        ]);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleInspectIsoAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "image inspect-iso");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage("Usage: sandvisor-cli image inspect-iso <host-iso-path>", command: "image inspect-iso");
        }

        string isoPath = CliPathHelper.NormalizeLocalHostPath(
            parsed.Positionals[0],
            ctx.Env.CurrentDirectory,
            "<host-iso-path>",
            "image inspect-iso");

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.InspectIso,
                Path: isoPath),
            "image inspect-iso",
            cancellationToken,
            defaultTimeout: TimeSpan.FromMinutes(3)).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, $"Failed to inspect ISO '{isoPath}'.", "image inspect-iso");
        }

        IReadOnlyList<IsoEditionInfo> editions = response.IsoEditions ?? [];
        var dto = new CliIsoInspectDto(isoPath, editions, editions.Count);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("image inspect-iso", dto, CliJsonContext.Default.CliIsoInspectDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < editions.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(editions[i].ImageIndex.ToString(CultureInfo.InvariantCulture));
            }

            return CliExitCodes.Success;
        }

        if (editions.Count == 0)
        {
            ctx.Output.Stdout.WriteLine("No Windows editions found inside the ISO.");
            return CliExitCodes.Success;
        }

        var rows = new List<string[]>(editions.Count);
        for (int i = 0; i < editions.Count; i++)
        {
            IsoEditionInfo ed = editions[i];
            rows.Add(
            [
                ed.ImageIndex.ToString(CultureInfo.InvariantCulture),
                ed.ImageName,
                ed.IsSupportedForRail ? "yes" : "no",
                CliTextFormatter.FormatBytes(ed.ImageSizeBytes),
            ]);
        }

        CliTextFormatter.WriteTable(ctx.Output.Stdout, ["INDEX", "EDITION", "RAIL SUPPORTED", "SIZE"], rows);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleBuildAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs =
        [
            new("iso", ExpectsValue: true),
            new("index", ExpectsValue: true),
            new("name", ExpectsValue: true),
            new("wait"),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "image build");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "image build");
        }

        string? rawIso = parsed.GetValue("iso");
        int? imageIndex = parsed.GetInt("index", 1, 256, "image build");
        string? name = parsed.GetValue("name");

        if (string.IsNullOrWhiteSpace(rawIso))
        {
            throw CliException.Usage("Option '--iso <host-iso-path>' is required.", command: "image build");
        }

        if (!imageIndex.HasValue)
        {
            throw CliException.Usage("Option '--index <edition-index>' is required.", command: "image build");
        }

        if (string.IsNullOrWhiteSpace(name))
        {
            throw CliException.Usage("Option '--name <name>' is required.", command: "image build");
        }

        string isoPath = CliPathHelper.NormalizeLocalHostPath(rawIso, ctx.Env.CurrentDirectory, "--iso", "image build");

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.BuildBaseImage,
                BuildBaseImage: new BuildBaseImageRequest(isoPath, imageIndex.Value, name.Trim())),
            "image build",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to start base image build.", "image build");
        }

        BuildProgressInfo? progress = response.BuildProgress;
        CliBaseImageDto? builtImage = response.BaseImage is not null
            ? CliBaseImageDto.FromRecord(response.BaseImage)
            : null;

        if (parsed.HasFlag("wait") && progress is not null && !progress.IsCompleted)
        {
            // Release any acquired CLI admin lease BEFORE entering the long-running standard-user poll loop.
            await ctx.Ipc.RevokeLeaseNowAsync().ConfigureAwait(false);

            progress = await WaitForImageBuildAsync(ctx, progress, cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(progress.TargetId))
            {
                IpcResponse postStatus = await ResourceResolver.FetchStatusAsync(ctx.Ipc, "image build", cancellationToken)
                    .ConfigureAwait(false);
                BaseImageRecord? rec = FindBaseImage(postStatus, progress.TargetId);
                if (rec is not null)
                {
                    builtImage = CliBaseImageDto.FromRecord(rec);
                }
            }
        }

        var dto = new CliImageBuildDto(Started: true, Progress: progress, BaseImage: builtImage);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("image build", dto, CliJsonContext.Default.CliImageBuildDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(builtImage?.Id ?? progress?.TargetId ?? progress?.OperationId ?? name.Trim());
            return CliExitCodes.Success;
        }

        if (builtImage is not null)
        {
            ctx.Output.Stdout.WriteLine($"Base image '{builtImage.Name}' ({builtImage.Id}) built successfully.");
        }
        else
        {
            ctx.Output.Stdout.WriteLine(
                $"Base image build started (operation={progress?.OperationId ?? "unknown"}, stage={progress?.Stage ?? "starting"}).");
        }

        return CliExitCodes.Success;
    }

    private static async Task<int> HandleBuildStatusAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "image build-status");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "image build-status");
        }

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetBuildProgress),
            "image build-status",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to query base image build progress.", "image build-status");
        }

        BuildProgressInfo? progress = response.BuildProgress;
        var dto = new CliImageBuildDto(Started: progress is not null && !progress.IsCompleted, Progress: progress);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("image build-status", dto, CliJsonContext.Default.CliImageBuildDto);
            return CliExitCodes.Success;
        }

        if (progress is null)
        {
            if (!ctx.Output.IsQuiet)
            {
                ctx.Output.Stdout.WriteLine("No base image build is currently in progress.");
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
            ("Target", progress.TargetName ?? progress.TargetId ?? "-"),
            ("Stage", progress.Stage),
            ("Progress", string.Create(CultureInfo.InvariantCulture, $"{progress.PercentComplete}%")),
            ("Completed", progress.IsCompleted ? "yes" : "no"),
            ("Error", progress.ErrorMessage ?? "none"),
        ]);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleDeleteAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs = [new("yes", ShortName: "y")];
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "image delete");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage("Usage: sandvisor-cli image delete <id-or-name> [--yes]", command: "image delete");
        }

        string imageId = await ResourceResolver.ResolveBaseImageIdForDirectCommandAsync(
            parsed.Positionals[0],
            ctx.Ipc,
            "image delete",
            cancellationToken).ConfigureAwait(false);

        ctx.Output.EnsureConfirmed(
            parsed.HasFlag("yes"),
            $"deleting base image '{imageId}' and its VHDX disk",
            "image delete");

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteBaseImage,
                BaseImageId: imageId),
            "image delete",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, $"Failed to delete base image '{imageId}'.", "image delete");
        }

        var dto = new CliImageActionDto(imageId, "deleted");
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("image delete", dto, CliJsonContext.Default.CliImageActionDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(imageId);
            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine($"Deleted base image '{imageId}'.");
        return CliExitCodes.Success;
    }

    private static async Task<BuildProgressInfo> WaitForImageBuildAsync(
        CliContext ctx,
        BuildProgressInfo initial,
        CancellationToken cancellationToken)
    {
        TimeSpan waitLimit = ctx.Globals.TimeoutOverride ?? TimeSpan.FromMinutes(30);
        DateTimeOffset deadline = DateTimeOffset.UtcNow + waitLimit;
        string pinnedOpId = initial.OperationId;
        int lastPercent = -1;
        string? lastStage = null;

        while (true)
        {
            if (DateTimeOffset.UtcNow >= deadline)
            {
                throw CliException.Timeout(
                    $"Timed out waiting for base image build operation '{pinnedOpId}' after {(int)waitLimit.TotalSeconds}s.",
                    hint: "Check status with 'sandvisor-cli image build-status' or pass a larger --timeout.",
                    command: "image build");
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw CliException.Canceled("Wait cancelled by user (base image build continues in service).", command: "image build");
            }

            IpcResponse poll = await ctx.Ipc.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetBuildProgress),
                "image build",
                cancellationToken,
                allowUacRetry: false).ConfigureAwait(false);

            if (!poll.Success)
            {
                throw CliException.FromIpcResponse(poll, "Failed to poll base image build progress.", "image build");
            }

            BuildProgressInfo? current = poll.BuildProgress;
            if (current is null)
            {
                throw CliException.ServiceUnavailable(
                    "Base image build progress is no longer available (SandvisorService may have restarted).",
                    command: "image build");
            }

            if (!string.Equals(current.OperationId, pinnedOpId, StringComparison.OrdinalIgnoreCase))
            {
                throw CliException.PreconditionFailed(
                    IpcErrorCodes.Conflict,
                    $"Active base image build operation changed from '{pinnedOpId}' to '{current.OperationId}'.",
                    command: "image build");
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
                if (!string.IsNullOrWhiteSpace(current.ErrorMessage))
                {
                    if (string.Equals(current.StageKey, "BuildStep.Canceled", StringComparison.OrdinalIgnoreCase))
                    {
                        throw CliException.Canceled(current.ErrorMessage, command: "image build");
                    }

                    throw CliException.General("BaseImageBuildFailed", current.ErrorMessage, command: "image build");
                }

                return current;
            }
        }
    }

    private static BaseImageRecord? FindBaseImage(IpcResponse status, string imageId)
    {
        IReadOnlyList<BaseImageRecord>? images = status.State?.BaseImages;
        if (images is null)
        {
            return null;
        }

        for (int i = 0; i < images.Count; i++)
        {
            if (string.Equals(images[i].Id, imageId, StringComparison.OrdinalIgnoreCase))
            {
                return images[i];
            }
        }

        return null;
    }

    private static CliException UnknownSubcommand(string sub)
    {
        string? suggestion = CliArgumentParser.SuggestClosest(sub, s_subcommands);
        string hint = suggestion is not null
            ? $"Did you mean 'sandvisor-cli image {suggestion}'? Valid subcommands: {string.Join(", ", s_subcommands)}."
            : $"Valid subcommands: {string.Join(", ", s_subcommands)}.";
        return CliException.Usage($"Unknown 'image' subcommand '{sub}'.", hint: hint, command: "image");
    }
}
