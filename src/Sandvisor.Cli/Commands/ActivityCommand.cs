using System.Globalization;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Models;

namespace Sandvisor.Cli.Commands;

internal static class ActivityCommand
{
    private static readonly string[] s_subcommands = ["list", "clear"];

    public static async Task<int> ExecuteAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0 || ctx.Globals.HelpRequested)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "activity");
        }

        string sub = args[0].Trim().ToLowerInvariant();
        string[] rest = args[1..];

        return sub switch
        {
            "list" => await HandleListAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "clear" => await HandleClearAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            _ => throw UnknownSubcommand(sub),
        };
    }

    private static async Task<int> HandleListAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs =
        [
            new("after", ExpectsValue: true),
            new("before", ExpectsValue: true),
            new("before-ts", ExpectsValue: true),
            new("limit", ExpectsValue: true),
            new("category", ExpectsValue: true),
            new("severity", ExpectsValue: true),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "activity list");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "activity list");
        }

        long? afterId = parsed.GetLong("after", 0, long.MaxValue, "activity list");
        long? beforeId = parsed.GetLong("before", 1, long.MaxValue, "activity list");
        long? beforeTsMs = parsed.GetLong("before-ts", 0, long.MaxValue, "activity list");
        int? limit = parsed.GetInt("limit", 1, 200, "activity list");

        if (afterId.HasValue && (beforeId.HasValue || beforeTsMs.HasValue))
        {
            throw CliException.Usage(
                "Options '--after' and '--before'/'--before-ts' cannot be combined.",
                command: "activity list");
        }

        if (beforeTsMs.HasValue && !beforeId.HasValue)
        {
            throw CliException.Usage(
                "Option '--before-ts' requires '--before <id>'.",
                command: "activity list");
        }

        ActivityCategory? categoryFilter = null;
        string? rawCategory = parsed.GetValue("category");
        if (!string.IsNullOrWhiteSpace(rawCategory))
        {
            if (!Enum.TryParse(rawCategory.Trim(), ignoreCase: true, out ActivityCategory cat) || !Enum.IsDefined(cat))
            {
                throw CliException.Usage(
                    $"Invalid --category value '{rawCategory}'. Valid categories: system, sandbox, template, image, network, standby.",
                    command: "activity list");
            }

            categoryFilter = cat;
        }

        ActivitySeverity? severityFilter = null;
        string? rawSeverity = parsed.GetValue("severity");
        if (!string.IsNullOrWhiteSpace(rawSeverity))
        {
            if (!Enum.TryParse(rawSeverity.Trim(), ignoreCase: true, out ActivitySeverity sev) || !Enum.IsDefined(sev))
            {
                throw CliException.Usage(
                    $"Invalid --severity value '{rawSeverity}'. Valid severities: info, inprogress, success, warning, error.",
                    command: "activity list");
            }

            severityFilter = sev;
        }

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GetActivityLog,
                AfterActivityId: afterId,
                BeforeActivityId: beforeId,
                BeforeActivityTimestampUtcMs: beforeTsMs,
                ActivityLimit: limit,
                ActivityCategoryFilter: categoryFilter,
                ActivitySeverityFilter: severityFilter),
            "activity list",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to query activity log.", "activity list");
        }

        IReadOnlyList<ActivityLogEntry> all = response.ActivityEntries ?? [];
        var filtered = new List<ActivityLogEntry>(all.Count);
        for (int i = 0; i < all.Count; i++)
        {
            ActivityLogEntry entry = all[i];
            if (categoryFilter.HasValue && entry.Category != categoryFilter.Value)
            {
                continue;
            }

            if (severityFilter.HasValue && entry.Severity != severityFilter.Value)
            {
                continue;
            }

            filtered.Add(entry);
        }

        bool hasMore = response.HasMoreActivityEntries;
        if (limit.HasValue && filtered.Count > limit.Value)
        {
            if (afterId.HasValue || beforeId.HasValue)
            {
                filtered = filtered.GetRange(0, limit.Value);
                hasMore = true;
            }
            else
            {
                var active = new List<ActivityLogEntry>();
                var completed = new List<ActivityLogEntry>();
                for (int i = 0; i < filtered.Count; i++)
                {
                    if (filtered[i].IsInProgress)
                    {
                        active.Add(filtered[i]);
                    }
                    else
                    {
                        completed.Add(filtered[i]);
                    }
                }

                if (completed.Count == 0)
                {
                    filtered = active.GetRange(0, limit.Value);
                }
                else
                {
                    // Preserve pinned active rows plus at least one completed cursor anchor so
                    // Page 1 never silently drops completed rows or emits a dead-end hasMore=true.
                    int completedKeep = Math.Min(completed.Count, Math.Max(1, limit.Value - active.Count));
                    if (completedKeep < completed.Count)
                    {
                        hasMore = true;
                    }

                    filtered = new List<ActivityLogEntry>(active.Count + completedKeep);
                    filtered.AddRange(active);
                    for (int i = 0; i < completedKeep; i++)
                    {
                        filtered.Add(completed[i]);
                    }
                }
            }
        }

        long? nextBeforeId = null;
        long? nextBeforeTsMs = null;
        if (hasMore && !afterId.HasValue)
        {
            for (int i = filtered.Count - 1; i >= 0; i--)
            {
                if (!filtered[i].IsInProgress)
                {
                    nextBeforeId = filtered[i].Id;
                    nextBeforeTsMs = filtered[i].TimestampUtc.ToUnixTimeMilliseconds();
                    break;
                }
            }
        }

        var dto = new CliActivityListDto(
            filtered,
            filtered.Count,
            hasMore,
            nextBeforeId,
            nextBeforeTsMs);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("activity list", dto, CliJsonContext.Default.CliActivityListDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < filtered.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(filtered[i].Id.ToString(CultureInfo.InvariantCulture));
            }

            return CliExitCodes.Success;
        }

        if (filtered.Count == 0)
        {
            ctx.Output.Stdout.WriteLine("No activity log entries found.");
            return CliExitCodes.Success;
        }

        var rows = new List<string[]>(filtered.Count);
        for (int i = 0; i < filtered.Count; i++)
        {
            ActivityLogEntry e = filtered[i];
            rows.Add(
            [
                e.Id.ToString(CultureInfo.InvariantCulture),
                CliTextFormatter.FormatTimestamp(e.TimestampUtc),
                e.Category.ToString(),
                e.Severity.ToString(),
                CliTextFormatter.Truncate(e.Title, 40),
                CliTextFormatter.Truncate(e.Detail, 50),
            ]);
        }

        CliTextFormatter.WriteTable(
            ctx.Output.Stdout,
            ["ID", "TIMESTAMP", "CATEGORY", "SEVERITY", "TITLE", "DETAIL"],
            rows);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleClearAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs = [new("yes", ShortName: "y")];
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "activity clear");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "activity clear");
        }

        ctx.Output.EnsureConfirmed(
            parsed.HasFlag("yes"),
            "clearing the Sandvisor activity log",
            "activity clear");

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ClearActivityLog),
            "activity clear",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to clear activity log.", "activity clear");
        }

        int remaining = response.ActivityEntries?.Count ?? 0;
        var dto = new CliActivityClearDto(Cleared: true, RemainingCount: remaining);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("activity clear", dto, CliJsonContext.Default.CliActivityClearDto);
            return CliExitCodes.Success;
        }

        if (!ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine("Activity log cleared.");
        }

        return CliExitCodes.Success;
    }

    private static CliException UnknownSubcommand(string sub)
    {
        string? suggestion = CliArgumentParser.SuggestClosest(sub, s_subcommands);
        string hint = suggestion is not null
            ? $"Did you mean 'sandvisor activity {suggestion}'? Valid subcommands: {string.Join(", ", s_subcommands)}."
            : $"Valid subcommands: {string.Join(", ", s_subcommands)}.";
        return CliException.Usage($"Unknown 'activity' subcommand '{sub}'.", hint: hint, command: "activity");
    }
}
