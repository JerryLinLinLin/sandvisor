using System.Globalization;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Models;

namespace Sandvisor.Cli.Commands;

internal static class TemplateCommand
{
    private static readonly string[] s_subcommands =
    [
        "list", "get", "create", "build-status", "build-cancel", "clone", "maintain", "seal", "delete",
    ];

    public static async Task<int> ExecuteAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0 || ctx.Globals.HelpRequested)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "template");
        }

        string sub = args[0].Trim().ToLowerInvariant();
        string[] rest = args[1..];

        return sub switch
        {
            "list" => await HandleListAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "get" => await HandleGetAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "create" => await HandleCreateAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "build-status" => await HandleBuildStatusAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "build-cancel" => await HandleBuildCancelAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "clone" => await HandleCloneAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "maintain" => await HandleMaintainAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "seal" => await HandleSealAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "delete" => await HandleDeleteAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            _ => throw UnknownSubcommand(sub),
        };
    }

    private static async Task<int> HandleListAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "template list");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "template list");
        }

        IpcResponse status = await ResourceResolver.FetchStatusAsync(ctx.Ipc, "template list", cancellationToken)
            .ConfigureAwait(false);
        IReadOnlyList<SoftwareTemplateRecord> templates = status.State?.Templates ?? [];

        var dtos = new List<CliTemplateDto>(templates.Count);
        for (int i = 0; i < templates.Count; i++)
        {
            dtos.Add(CliTemplateDto.FromRecord(templates[i], status.State));
        }

        var result = new CliTemplateListDto(dtos, dtos.Count, status.State?.Settings.DefaultTemplateId);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("template list", result, CliJsonContext.Default.CliTemplateListDto);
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
            ctx.Output.Stdout.WriteLine("No software templates found.");
            return CliExitCodes.Success;
        }

        var rows = new List<string[]>(dtos.Count);
        for (int i = 0; i < dtos.Count; i++)
        {
            CliTemplateDto t = dtos[i];
            rows.Add(
            [
                t.Id,
                t.Name,
                t.BaseImageId,
                t.IsSealedReadOnly ? "sealed" : "writable",
                t.IsDefault ? "yes" : "no",
                t.IsOutdated ? "outdated" : "current",
                CliTextFormatter.FormatBytes(t.FileSizeBytes),
            ]);
        }

        CliTextFormatter.WriteTable(
            ctx.Output.Stdout,
            ["ID", "NAME", "BASE IMAGE", "STATE", "DEFAULT", "COMPAT", "SIZE"],
            rows);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleGetAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "template get");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage("Usage: sandvisor-cli template get <id-or-name>", command: "template get");
        }

        IpcResponse status = await ResourceResolver.FetchStatusAsync(ctx.Ipc, "template get", cancellationToken)
            .ConfigureAwait(false);
        string templateId = ResourceResolver.ResolveTemplateIdFromStatus(parsed.Positionals[0], status, "template get");
        SoftwareTemplateRecord? record = FindTemplate(status, templateId);
        if (record is null)
        {
            throw CliException.NotFound($"Software template '{templateId}' was not found.", command: "template get");
        }

        CliTemplateDto dto = CliTemplateDto.FromRecord(record, status.State);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("template get", dto, CliJsonContext.Default.CliTemplateDto);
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
            ("Description", string.IsNullOrWhiteSpace(dto.Description) ? "-" : dto.Description),
            ("Base Image", dto.BaseImageId),
            ("Sealed", dto.IsSealedReadOnly ? "yes" : "no"),
            ("Default", dto.IsDefault ? "yes" : "no"),
            ("Outdated", dto.IsOutdated ? "yes" : "no"),
            ("Disk Path", dto.VhdxPath),
            ("File Size", CliTextFormatter.FormatBytes(dto.FileSizeBytes)),
            ("Created", CliTextFormatter.FormatTimestamp(dto.CreatedAtUtc)),
            ("Updated", CliTextFormatter.FormatTimestamp(dto.UpdatedAtUtc)),
        ]);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleCreateAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs =
        [
            new("name", ExpectsValue: true),
            new("base-image", ExpectsValue: true),
            new("description", ExpectsValue: true),
            new("wait"),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "template create");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "template create");
        }

        string? name = parsed.GetValue("name");
        string? rawBaseImage = parsed.GetValue("base-image");
        if (string.IsNullOrWhiteSpace(name))
        {
            throw CliException.Usage("Option '--name <name>' is required.", command: "template create");
        }

        if (string.IsNullOrWhiteSpace(rawBaseImage))
        {
            throw CliException.Usage("Option '--base-image <id-or-name>' is required.", command: "template create");
        }

        string baseImageId = await ResourceResolver.ResolveBaseImageIdForDirectCommandAsync(
            rawBaseImage,
            ctx.Ipc,
            "template create",
            cancellationToken).ConfigureAwait(false);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CreateTemplate,
                CreateTemplate: new CreateTemplateRequest(
                    Name: name.Trim(),
                    Description: parsed.GetValue("description")?.Trim() ?? string.Empty,
                    BaseImageId: baseImageId)),
            "template create",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to start template creation.", "template create");
        }

        BuildProgressInfo? progress = response.TemplateBuildProgress;
        CliTemplateDto? createdTemplate = response.Template is not null
            ? CliTemplateDto.FromRecord(response.Template, state: null)
            : null;

        if (parsed.HasFlag("wait") && progress is not null && !progress.IsCompleted)
        {
            // Release any acquired CLI admin lease BEFORE entering the long-running standard-user poll loop.
            await ctx.Ipc.RevokeLeaseNowAsync().ConfigureAwait(false);

            progress = await WaitForTemplateBuildAsync(ctx, progress, cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(progress.TargetId))
            {
                IpcResponse postStatus = await ResourceResolver.FetchStatusAsync(ctx.Ipc, "template create", cancellationToken)
                    .ConfigureAwait(false);
                SoftwareTemplateRecord? rec = FindTemplate(postStatus, progress.TargetId);
                if (rec is not null)
                {
                    createdTemplate = CliTemplateDto.FromRecord(rec, postStatus.State);
                }
            }
        }

        var dto = new CliTemplateBuildDto(Started: true, Progress: progress, Template: createdTemplate);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("template create", dto, CliJsonContext.Default.CliTemplateBuildDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(createdTemplate?.Id ?? progress?.TargetId ?? progress?.OperationId ?? name.Trim());
            return CliExitCodes.Success;
        }

        if (createdTemplate is not null)
        {
            ctx.Output.Stdout.WriteLine($"Template '{createdTemplate.Name}' ({createdTemplate.Id}) created.");
        }
        else
        {
            ctx.Output.Stdout.WriteLine(
                $"Template creation started (operation={progress?.OperationId ?? "unknown"}, stage={progress?.Stage ?? "starting"}).");
        }

        return CliExitCodes.Success;
    }

    private static async Task<int> HandleBuildStatusAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "template build-status");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "template build-status");
        }

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetTemplateBuildProgress),
            "template build-status",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to query template build progress.", "template build-status");
        }

        BuildProgressInfo? progress = response.TemplateBuildProgress;
        var dto = new CliTemplateBuildDto(Started: progress is not null && !progress.IsCompleted, Progress: progress);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("template build-status", dto, CliJsonContext.Default.CliTemplateBuildDto);
            return CliExitCodes.Success;
        }

        if (progress is null)
        {
            if (!ctx.Output.IsQuiet)
            {
                ctx.Output.Stdout.WriteLine("No template build is currently in progress.");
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

    private static async Task<int> HandleBuildCancelAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "template build-cancel");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "template build-cancel");
        }

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.CancelTemplateBuild),
            "template build-cancel",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to cancel template build.", "template build-cancel");
        }

        var dto = new CliSimpleActionDto("build-canceled", Message: "Template build cancellation requested.");
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("template build-cancel", dto, CliJsonContext.Default.CliSimpleActionDto);
            return CliExitCodes.Success;
        }

        if (!ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine("Template build cancellation requested.");
        }

        return CliExitCodes.Success;
    }

    private static async Task<int> HandleCloneAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs = [new("name", ExpectsValue: true)];
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "template clone");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage("Usage: sandvisor-cli template clone <id-or-name> --name <new-name>", command: "template clone");
        }

        string? newName = parsed.GetValue("name");
        if (string.IsNullOrWhiteSpace(newName))
        {
            throw CliException.Usage("Option '--name <new-name>' is required.", command: "template clone");
        }

        string templateId = await ResourceResolver.ResolveTemplateIdForDirectCommandAsync(
            parsed.Positionals[0],
            ctx.Ipc,
            "template clone",
            cancellationToken).ConfigureAwait(false);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CloneTemplate,
                TemplateId: templateId,
                Name: newName.Trim()),
            "template clone",
            cancellationToken,
            defaultTimeout: TimeSpan.FromMinutes(10)).ConfigureAwait(false);

        if (!response.Success || response.Template is null)
        {
            throw CliException.FromIpcResponse(response, $"Failed to clone template '{templateId}'.", "template clone");
        }

        CliTemplateDto templateDto = CliTemplateDto.FromRecord(response.Template, state: null);
        var dto = new CliTemplateActionDto(templateDto.Id, "cloned", Template: templateDto);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("template clone", dto, CliJsonContext.Default.CliTemplateActionDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(templateDto.Id);
            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine($"Cloned template '{templateId}' -> '{templateDto.Name}' ({templateDto.Id}).");
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleMaintainAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs =
        [
            new("target", ExpectsValue: true),
            new("no-attach"),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "template maintain");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage(
                "Usage: sandvisor-cli template maintain <id-or-name> [--target <host-installer-path>] [--no-attach]",
                command: "template maintain");
        }

        string? rawTarget = parsed.GetValue("target");
        string? normalizedTarget = !string.IsNullOrWhiteSpace(rawTarget)
            ? CliPathHelper.NormalizeLocalHostPath(rawTarget, ctx.Env.CurrentDirectory, "--target", "template maintain")
            : null;

        string templateId = await ResourceResolver.ResolveTemplateIdForDirectCommandAsync(
            parsed.Positionals[0],
            ctx.Ipc,
            "template maintain",
            cancellationToken).ConfigureAwait(false);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.StartTemplateMaintenance,
                TemplateId: templateId,
                Path: normalizedTarget),
            "template maintain",
            cancellationToken,
            defaultTimeout: TimeSpan.FromMinutes(10)).ConfigureAwait(false);

        if (!response.Success || response.LaunchedSandbox is null)
        {
            throw CliException.FromIpcResponse(response, $"Failed to start maintenance session for template '{templateId}'.", "template maintain");
        }

        bool attached = false;
        List<string>? warnings = null;
        if (!parsed.HasFlag("no-attach"))
        {
            (bool ok, string? attachError) = await DesktopAppActivator.LaunchOrActivateAsync(
                ["--attach", response.LaunchedSandbox.SandboxId],
                ctx.Env,
                ctx.Logger,
                cancellationToken).ConfigureAwait(false);
            attached = ok;
            if (!ok)
            {
                warnings = [attachError ?? "Maintenance session started, but Sandvisor.App could not be attached."];
            }
        }

        var runningDto = CliRunningSandboxDto.FromRunningInfo(response.LaunchedSandbox);
        var dto = new CliTemplateActionDto(templateId, "maintenance-started", MaintenanceSession: runningDto, Attached: attached);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("template maintain", dto, CliJsonContext.Default.CliTemplateActionDto, warnings);
            return CliExitCodes.Success;
        }

        ctx.Output.WriteWarnings(warnings);
        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(runningDto.SandboxId);
            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine(
            $"Started maintenance session '{runningDto.SandboxId}' for template '{templateId}' (attached={(attached ? "yes" : "no")}).");
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleSealAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "template seal");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage("Usage: sandvisor-cli template seal <id-or-name>", command: "template seal");
        }

        string templateId = await ResourceResolver.ResolveTemplateIdForDirectCommandAsync(
            parsed.Positionals[0],
            ctx.Ipc,
            "template seal",
            cancellationToken).ConfigureAwait(false);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.SealTemplate,
                TemplateId: templateId),
            "template seal",
            cancellationToken,
            defaultTimeout: TimeSpan.FromMinutes(10)).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, $"Failed to seal template '{templateId}'.", "template seal");
        }

        CliTemplateDto? templateDto = response.Template is not null
            ? CliTemplateDto.FromRecord(response.Template, state: null)
            : null;
        var dto = new CliTemplateActionDto(templateId, "sealed", Template: templateDto);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("template seal", dto, CliJsonContext.Default.CliTemplateActionDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(templateId);
            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine($"Sealed template '{templateId}' as read-only.");
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleDeleteAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs = [new("yes", ShortName: "y")];
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "template delete");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage("Usage: sandvisor-cli template delete <id-or-name> [--yes]", command: "template delete");
        }

        string templateId = await ResourceResolver.ResolveTemplateIdForDirectCommandAsync(
            parsed.Positionals[0],
            ctx.Ipc,
            "template delete",
            cancellationToken).ConfigureAwait(false);

        ctx.Output.EnsureConfirmed(
            parsed.HasFlag("yes"),
            $"deleting software template '{templateId}' and its VHDX disk",
            "template delete");

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteTemplate,
                TemplateId: templateId),
            "template delete",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, $"Failed to delete template '{templateId}'.", "template delete");
        }

        var dto = new CliTemplateActionDto(templateId, "deleted");
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("template delete", dto, CliJsonContext.Default.CliTemplateActionDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(templateId);
            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine($"Deleted template '{templateId}'.");
        return CliExitCodes.Success;
    }

    private static async Task<BuildProgressInfo> WaitForTemplateBuildAsync(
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
                    $"Timed out waiting for template build operation '{pinnedOpId}' after {(int)waitLimit.TotalSeconds}s.",
                    hint: "Check status with 'sandvisor-cli template build-status' or pass a larger --timeout.",
                    command: "template create");
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw CliException.Canceled("Wait cancelled by user (build continues in service; run 'sandvisor-cli template build-cancel' to stop it).", command: "template create");
            }

            IpcResponse poll = await ctx.Ipc.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetTemplateBuildProgress),
                "template create",
                cancellationToken,
                allowUacRetry: false).ConfigureAwait(false);

            if (!poll.Success)
            {
                throw CliException.FromIpcResponse(poll, "Failed to poll template build progress.", "template create");
            }

            BuildProgressInfo? current = poll.TemplateBuildProgress;
            if (current is null)
            {
                throw CliException.ServiceUnavailable(
                    "Template build progress is no longer available (SandvisorService may have restarted).",
                    command: "template create");
            }

            if (!string.Equals(current.OperationId, pinnedOpId, StringComparison.OrdinalIgnoreCase))
            {
                throw CliException.PreconditionFailed(
                    IpcErrorCodes.Conflict,
                    $"Active template build operation changed from '{pinnedOpId}' to '{current.OperationId}'.",
                    command: "template create");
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
                        throw CliException.Canceled(current.ErrorMessage, command: "template create");
                    }

                    throw CliException.General("TemplateBuildFailed", current.ErrorMessage, command: "template create");
                }

                return current;
            }
        }
    }

    private static SoftwareTemplateRecord? FindTemplate(IpcResponse status, string templateId)
    {
        IReadOnlyList<SoftwareTemplateRecord>? templates = status.State?.Templates;
        if (templates is null)
        {
            return null;
        }

        for (int i = 0; i < templates.Count; i++)
        {
            if (string.Equals(templates[i].Id, templateId, StringComparison.OrdinalIgnoreCase))
            {
                return templates[i];
            }
        }

        return null;
    }

    private static CliException UnknownSubcommand(string sub)
    {
        string? suggestion = CliArgumentParser.SuggestClosest(sub, s_subcommands);
        string hint = suggestion is not null
            ? $"Did you mean 'sandvisor-cli template {suggestion}'? Valid subcommands: {string.Join(", ", s_subcommands)}."
            : $"Valid subcommands: {string.Join(", ", s_subcommands)}.";
        return CliException.Usage($"Unknown 'template' subcommand '{sub}'.", hint: hint, command: "template");
    }
}
