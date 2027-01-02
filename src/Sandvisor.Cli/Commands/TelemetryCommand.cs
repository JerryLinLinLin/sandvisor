using System.Globalization;
using System.Text;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.Cli.Commands;

internal static class TelemetryCommand
{
    private const int MaxTimelineDisplayRows = 24;
    private const int MaxReportFindingsDisplayRows = 25;
    private const string BuiltInOfflineModelProfileId = "builtin-offline";

    private static readonly string[] s_subcommands =
    [
        "list",
        "summary",
        "query",
        "api",
        "signals",
        "analysis",
        "report",
        "rules",
        "events",
        "scan",
        "extract",
        "dump-memory",
        "rename",
        "delete",
        "export",
    ];

    private static readonly string[] s_ruleSubcommands = ["list", "enable", "disable", "import", "delete"];

    private static readonly AstaRuleLayer[] s_reportLayerOrder =
    [
        AstaRuleLayer.Specific,
        AstaRuleLayer.ApiHook,
        AstaRuleLayer.Generic,
        AstaRuleLayer.Custom,
    ];

    private static readonly HashSet<string> s_processFilterFields = new(StringComparer.OrdinalIgnoreCase)
    {
        "pid", "ppid", "name", "imagename", "path", "imagepath", "commandline", "status", "method", "creationmethod",
    };

    private static readonly HashSet<string> s_artifactFilterFields = new(StringComparer.OrdinalIgnoreCase)
    {
        "name", "filename", "path", "process", "pid", "size", "action", "source", "extractable",
    };

    private static readonly HashSet<string> s_fileFilterFields = new(StringComparer.OrdinalIgnoreCase)
    {
        "seq", "sequence", "action", "path", "process", "pid", "size", "extractable",
    };

    private static readonly HashSet<string> s_registryFilterFields = new(StringComparer.OrdinalIgnoreCase)
    {
        "seq", "sequence", "action", "key", "keypath", "valuename", "valuedata", "process", "pid", "persistence",
    };

    private static readonly HashSet<string> s_networkFilterFields = new(StringComparer.OrdinalIgnoreCase)
    {
        "seq", "sequence", "protocol", "destination", "endpoint", "port", "process", "pid", "status",
    };

    private static readonly HashSet<string> s_apiFilterFields = new(StringComparer.OrdinalIgnoreCase)
    {
        "seq", "sequence", "time", "process", "pid", "category", "api", "apiname",
        "module", "arguments", "result", "returnstatus", "caller", "callermodule",
        "callertier", "callertrusttier", "flagged", "source",
    };

    private static readonly HashSet<string> s_signalFilterFields = new(StringComparer.OrdinalIgnoreCase)
    {
        "seq", "sequence", "code", "signalcode", "category", "severity", "trust",
        "trustlevel", "score", "summary", "process", "pid", "source",
    };

    private static readonly Dictionary<string, string> s_processSortColumns = new(StringComparer.OrdinalIgnoreCase)
    {
        ["pid"] = "Pid",
        ["processid"] = "ProcessId",
        ["imagename"] = "ImageName",
        ["name"] = "Name",
        ["ppid"] = "ParentPid",
        ["parentpid"] = "ParentPid",
        ["parentprocessid"] = "ParentProcessId",
        ["status"] = "Status",
        ["isalive"] = "IsAlive",
        ["method"] = "Method",
        ["creationmethod"] = "CreationMethod",
        ["startedat"] = "StartedAt",
        ["startedatutc"] = "StartedAtUtc",
    };

    private static readonly Dictionary<string, string> s_artifactSortColumns = new(StringComparer.OrdinalIgnoreCase)
    {
        ["name"] = "FileName",
        ["filename"] = "FileName",
        ["path"] = "Path",
        ["normalizedpath"] = "NormalizedPath",
        ["process"] = "Process",
        ["size"] = "Size",
        ["sizebytes"] = "SizeBytes",
        ["lastwrite"] = "LastWrite",
        ["lastwriteutc"] = "LastWriteUtc",
        ["action"] = "Action",
        ["canextract"] = "CanExtract",
    };

    private static readonly Dictionary<string, string> s_fileSortColumns = new(StringComparer.OrdinalIgnoreCase)
    {
        ["seq"] = "Sequence",
        ["sequence"] = "Sequence",
        ["timestamp"] = "Timestamp",
        ["timestamputc"] = "TimestampUtc",
        ["action"] = "Action",
        ["path"] = "Path",
        ["process"] = "Process",
        ["size"] = "Size",
        ["sizebytes"] = "SizeBytes",
    };

    private static readonly Dictionary<string, string> s_registrySortColumns = new(StringComparer.OrdinalIgnoreCase)
    {
        ["seq"] = "Sequence",
        ["sequence"] = "Sequence",
        ["timestamp"] = "Timestamp",
        ["timestamputc"] = "TimestampUtc",
        ["action"] = "Action",
        ["key"] = "KeyPath",
        ["keypath"] = "KeyPath",
        ["process"] = "Process",
    };

    private static readonly Dictionary<string, string> s_networkSortColumns = new(StringComparer.OrdinalIgnoreCase)
    {
        ["seq"] = "Sequence",
        ["sequence"] = "Sequence",
        ["timestamp"] = "Timestamp",
        ["timestamputc"] = "TimestampUtc",
        ["protocol"] = "Protocol",
        ["destination"] = "Destination",
        ["process"] = "Process",
        ["status"] = "Status",
        ["isblocked"] = "IsBlocked",
    };

    private static readonly Dictionary<string, string> s_apiSortColumns = new(StringComparer.OrdinalIgnoreCase)
    {
        ["seq"] = "Sequence",
        ["sequence"] = "Sequence",
        ["time"] = "Timestamp",
        ["timestamp"] = "Timestamp",
        ["timestamputc"] = "TimestampUtc",
        ["process"] = "Process",
        ["category"] = "Category",
        ["api"] = "ApiName",
        ["apiname"] = "ApiName",
        ["module"] = "Module",
        ["arguments"] = "Arguments",
        ["result"] = "Result",
        ["returnstatus"] = "Result",
        ["callertier"] = "CallerTrustTier",
        ["callertrusttier"] = "CallerTrustTier",
    };

    private static readonly Dictionary<string, string> s_signalSortColumns = new(StringComparer.OrdinalIgnoreCase)
    {
        ["seq"] = "Sequence",
        ["sequence"] = "Sequence",
        ["time"] = "Timestamp",
        ["timestamp"] = "Timestamp",
        ["timestamputc"] = "TimestampUtc",
        ["severity"] = "Severity",
        ["score"] = "Score",
        ["code"] = "SignalCode",
        ["signalcode"] = "SignalCode",
        ["category"] = "Category",
        ["process"] = "Process",
    };

    public static async Task<int> ExecuteAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0 || ctx.Globals.HelpRequested)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "telemetry");
        }

        string sub = args[0].Trim().ToLowerInvariant();
        string[] rest = args[1..];

        return sub switch
        {
            "list" or "ls" => await HandleListAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "summary" => await HandleSummaryAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "query" => await HandleQueryAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "api" => await HandleApiAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "signals" => await HandleSignalsAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "analysis" => await HandleAnalysisAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "report" => await HandleReportAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "rules" => await HandleRulesAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "events" => await HandleEventsAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "scan" => await HandleScanAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "extract" => await HandleExtractAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "dump-memory" => await HandleDumpMemoryAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "rename" => await HandleRenameAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "delete" or "rm" => await HandleDeleteAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "export" => await HandleExportAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            _ => throw UnknownSubcommand(sub),
        };
    }

    private static async Task<int> HandleListAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        const string Cmd = "telemetry list";
        CliOptionSpec[] specs =
        [
            new("archived"),
            new("running"),
            new("stopped"),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, Cmd);
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected argument '{parsed.Positionals[0]}'.", command: Cmd);
        }

        bool archivedOnly = parsed.HasFlag("archived");
        bool runningOnly = parsed.HasFlag("running");
        bool stoppedOnly = parsed.HasFlag("stopped");
        if (runningOnly && (stoppedOnly || archivedOnly))
        {
            throw CliException.Usage(
                "Option '--running' cannot be combined with '--stopped' or '--archived'.",
                command: Cmd);
        }

        IpcResponse status = await ResourceResolver.FetchStatusAsync(ctx.Ipc, Cmd, cancellationToken).ConfigureAwait(false);
        var runningIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        IReadOnlyList<RunningSandboxInfo> runningList = status.RunningSandboxes ?? [];
        for (int i = 0; i < runningList.Count; i++)
        {
            runningIds.Add(runningList[i].SandboxId);
        }

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetTelemetryOverview),
            Cmd,
            cancellationToken).ConfigureAwait(false);
        if (!response.Success || response.TelemetryOverview?.Items is null)
        {
            throw CliException.FromIpcResponse(response, "Failed to list behavior telemetry records.", Cmd);
        }

        IReadOnlyList<TelemetrySandboxOverviewItem> overviewItems = response.TelemetryOverview.Items;
        var filtered = new List<TelemetrySandboxOverviewItem>(overviewItems.Count);
        for (int i = 0; i < overviewItems.Count; i++)
        {
            TelemetrySandboxOverviewItem item = overviewItems[i];
            bool isRunning = runningIds.Contains(item.SandboxId);
            if (runningOnly && !isRunning)
            {
                continue;
            }

            if (stoppedOnly && isRunning)
            {
                continue;
            }

            if (archivedOnly && !item.IsArchived)
            {
                continue;
            }

            filtered.Add(item);
        }

        var dto = new CliTelemetryListDto(filtered, filtered.Count);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess(Cmd, dto, CliJsonContext.Default.CliTelemetryListDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < filtered.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(filtered[i].SandboxId);
            }

            return CliExitCodes.Success;
        }

        if (filtered.Count == 0)
        {
            ctx.Output.Stdout.WriteLine("No behavior telemetry records found.");
            return CliExitCodes.Success;
        }

        var rows = new List<string[]>(filtered.Count);
        for (int i = 0; i < filtered.Count; i++)
        {
            TelemetrySandboxOverviewItem item = filtered[i];
            bool isRunning = runningIds.Contains(item.SandboxId);
            string stateCol = isRunning ? "running" : (item.IsArchived ? "archived" : "stopped");
            string modeCol = item.LifecycleMode.ToString().ToLowerInvariant();
            rows.Add(
            [
                item.SandboxId,
                string.IsNullOrWhiteSpace(item.SandboxName) ? item.SandboxId : item.SandboxName,
                stateCol,
                modeCol,
                item.ProcessCount.ToString(CultureInfo.InvariantCulture),
                item.ArtifactCount.ToString(CultureInfo.InvariantCulture),
                CliTextFormatter.FormatBytes(item.StorageSizeBytes),
                CliTextFormatter.FormatTimestamp(item.LastEventUtc ?? item.ArchivedAtUtc),
            ]);
        }

        CliTextFormatter.WriteTable(
            ctx.Output.Stdout,
            ["ID", "NAME", "STATE", "MODE", "PROCS", "ARTIFACTS", "STORAGE", "LAST EVENT"],
            rows);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleDeleteAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        const string Cmd = "telemetry delete";
        CliOptionSpec[] specs =
        [
            new("yes", ShortName: "y"),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, Cmd);
        if (parsed.Positionals.Count == 0)
        {
            throw CliException.Usage(
                "Usage: sandvisor telemetry delete <sandbox-id-or-name>... [--yes]",
                command: Cmd);
        }

        var ids = new List<string>(parsed.Positionals.Count);
        for (int i = 0; i < parsed.Positionals.Count; i++)
        {
            string resolved = await ResourceResolver.ResolveTelemetrySandboxIdAsync(
                parsed.Positionals[i],
                ctx.Ipc,
                Cmd,
                cancellationToken).ConfigureAwait(false);
            ids.Add(resolved);
        }

        string targetLabel = ids.Count == 1
            ? $"behavior telemetry record '{ids[0]}'"
            : $"{ids.Count} behavior telemetry records";
        ctx.Output.EnsureConfirmed(parsed.HasFlag("yes"), $"permanently deleting {targetLabel}", Cmd);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteSandboxTelemetry,
                DeleteTelemetry: new DeleteTelemetryRequest(ids)),
            Cmd,
            cancellationToken).ConfigureAwait(false);

        if (!response.Success || response.DeleteTelemetryResult is null)
        {
            throw CliException.FromIpcResponse(response, "Failed to delete behavior telemetry records.", Cmd);
        }

        DeleteTelemetryResult result = response.DeleteTelemetryResult;
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess(Cmd, result, CliJsonContext.Default.DeleteTelemetryResult);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < result.DeletedSandboxIds.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(result.DeletedSandboxIds[i]);
            }

            for (int i = 0; i < result.ClearedSandboxIds.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(result.ClearedSandboxIds[i]);
            }

            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"Deleted {result.DeletedSandboxIds.Count} archived record(s), cleared {result.ClearedSandboxIds.Count} sandbox log(s), skipped {result.SkippedSandboxIds.Count} (freed {CliTextFormatter.FormatBytes(result.FreedBytes)})."));
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleRenameAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        const string Cmd = "telemetry rename";
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], Cmd);
        if (parsed.Positionals.Count != 2)
        {
            throw CliException.Usage(
                "Usage: sandvisor telemetry rename <sandbox-id-or-name> <new-name>",
                command: Cmd);
        }

        string sandboxId = await ResourceResolver.ResolveTelemetrySandboxIdAsync(
            parsed.Positionals[0],
            ctx.Ipc,
            Cmd,
            cancellationToken).ConfigureAwait(false);
        string newName = parsed.Positionals[1].Trim();
        if (string.IsNullOrWhiteSpace(newName))
        {
            throw CliException.Usage("New name cannot be empty.", command: Cmd);
        }

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.RenameSandboxTelemetry,
                SandboxId: sandboxId,
                RenameTelemetry: new RenameTelemetryRequest(sandboxId, newName)),
            Cmd,
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, $"Failed to rename behavior record '{sandboxId}'.", Cmd);
        }

        var dto = new CliTelemetryRenameDto(sandboxId, newName);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess(Cmd, dto, CliJsonContext.Default.CliTelemetryRenameDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(sandboxId);
            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine($"Renamed behavior record {sandboxId} to '{newName}'.");
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleExportAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        const string Cmd = "telemetry export";
        CliOptionSpec[] specs =
        [
            new("format", ExpectsValue: true),
            new("output", ShortName: "o", ExpectsValue: true),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, Cmd);
        if (parsed.Positionals.Count == 0)
        {
            throw CliException.Usage(
                "Usage: sandvisor telemetry export <sandbox-id-or-name>... [--format <html|json|zip>] [-o|--output <path>]",
                command: Cmd);
        }

        string? rawFormat = parsed.GetValue("format")?.Trim().ToLowerInvariant();
        string effectiveFormat;
        if (parsed.Positionals.Count > 1)
        {
            if (!string.IsNullOrEmpty(rawFormat) && rawFormat != "zip")
            {
                throw CliException.Usage(
                    "Exporting multiple sandboxes always produces a ZIP bundle (--format zip).",
                    command: Cmd);
            }

            effectiveFormat = "zip";
        }
        else
        {
            effectiveFormat = string.IsNullOrEmpty(rawFormat) ? "html" : rawFormat;
            if (effectiveFormat is not ("html" or "json" or "zip"))
            {
                throw CliException.Usage(
                    $"Invalid --format value '{rawFormat}'. Valid values: html, json, zip.",
                    command: Cmd);
            }
        }

        string? rawOutput = parsed.GetValue("output");
        string? normalizedOutput = !string.IsNullOrWhiteSpace(rawOutput)
            ? CliPathHelper.NormalizeLocalHostPath(rawOutput, ctx.Env.CurrentDirectory, "--output", Cmd)
            : null;

        var ids = new List<string>(parsed.Positionals.Count);
        for (int i = 0; i < parsed.Positionals.Count; i++)
        {
            string resolved = await ResourceResolver.ResolveTelemetrySandboxIdAsync(
                parsed.Positionals[i],
                ctx.Ipc,
                Cmd,
                cancellationToken).ConfigureAwait(false);
            ids.Add(resolved);
        }

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.ExportBehaviorReport,
                ExportBehaviorReport: new ExportBehaviorReportRequest(
                    SandboxIds: ids,
                    OutputPath: normalizedOutput,
                    Format: effectiveFormat)),
            Cmd,
            cancellationToken,
            defaultTimeout: TimeSpan.FromMinutes(5)).ConfigureAwait(false);

        if (!response.Success || string.IsNullOrWhiteSpace(response.ExportedReportPath))
        {
            throw CliException.FromIpcResponse(response, "Failed to export behavior report.", Cmd);
        }

        var dto = new CliBehaviorReportExportDto(ids, effectiveFormat, response.ExportedReportPath);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess(Cmd, dto, CliJsonContext.Default.CliBehaviorReportExportDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(response.ExportedReportPath);
            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine($"Exported behavior report to: {response.ExportedReportPath}");
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleSummaryAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs =
        [
            new("include-graph"),
            new("include-icons"),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "telemetry summary");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage(
                "Usage: sandvisor telemetry summary <sandbox-id-or-name> [--include-graph] [--include-icons]",
                command: "telemetry summary");
        }

        string sandboxId = await ResourceResolver.ResolveTelemetrySandboxIdAsync(
            parsed.Positionals[0],
            ctx.Ipc,
            "telemetry summary",
            cancellationToken).ConfigureAwait(false);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GetSandboxTelemetrySummary,
                SandboxId: sandboxId),
            "telemetry summary",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success || response.TelemetrySummary is null)
        {
            throw CliException.FromIpcResponse(response, $"Failed to query telemetry summary for '{sandboxId}'.", "telemetry summary");
        }

        TelemetrySummaryResponse s = response.TelemetrySummary;
        bool includeGraph = parsed.HasFlag("include-graph");
        bool includeIcons = parsed.HasFlag("include-icons");

        var dto = new CliTelemetrySummaryDto(
            SandboxId: s.SandboxId,
            SandboxName: s.SandboxName,
            IsRunning: s.IsRunning,
            IsMonitoringEnabled: s.IsMonitoringEnabled,
            CanOfflineScan: s.CanOfflineScan,
            HasOfflineScan: s.HasOfflineScan,
            LastOfflineScanUtc: s.LastOfflineScanUtc,
            LastSequence: s.LastSequence,
            DatabaseSizeBytes: s.DatabaseSizeBytes,
            ProcessCount: s.ProcessCount,
            ArtifactCount: s.ArtifactCount,
            FileCount: s.FileCount,
            RegistryCount: s.RegistryCount,
            NetworkCount: s.NetworkCount,
            HasExtractableArtifacts: s.HasExtractableArtifacts,
            AgentHealth: s.AgentHealth,
            GraphProcesses: includeGraph ? s.GraphProcesses : null,
            GraphFiles: includeGraph ? s.GraphFiles : null,
            GraphRegistry: includeGraph ? s.GraphRegistry : null,
            GraphNetwork: includeGraph ? s.GraphNetwork : null,
            ProcessIconsBase64: includeIcons ? s.ProcessIconsBase64 : null,
            ApiCount: s.ApiCount,
            SecuritySignalCount: s.SecuritySignalCount,
            SecuritySignals: s.SecuritySignals,
            LatestHealthMetrics: s.LatestHealthMetrics,
            IsArchived: s.IsArchived,
            HasDisk: s.HasDisk,
            LifecycleMode: s.LifecycleMode,
            TotalStorageBytes: s.TotalStorageBytes);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("telemetry summary", dto, CliJsonContext.Default.CliTelemetrySummaryDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(s.LastSequence.ToString(CultureInfo.InvariantCulture));
            return CliExitCodes.Success;
        }

        CliTextFormatter.WriteKeyValues(ctx.Output.Stdout,
        [
            ("Sandbox", $"{s.SandboxName} ({s.SandboxId})"),
            ("State", s.IsRunning ? "running" : (s.IsArchived ? "archived" : "stopped")),
            ("Disk", s.HasDisk ? "present" : "destroyed"),
            ("Monitoring", s.IsMonitoringEnabled ? "enabled" : "disabled"),
            ("Agent Health", s.AgentHealth.ToString()),
            ("Last Sequence", s.LastSequence.ToString(CultureInfo.InvariantCulture)),
            ("Processes", s.ProcessCount.ToString(CultureInfo.InvariantCulture)),
            ("Artifacts", s.ArtifactCount.ToString(CultureInfo.InvariantCulture)),
            ("File Events", s.FileCount.ToString(CultureInfo.InvariantCulture)),
            ("Registry Events", s.RegistryCount.ToString(CultureInfo.InvariantCulture)),
            ("Network Events", s.NetworkCount.ToString(CultureInfo.InvariantCulture)),
            ("API Events", s.ApiCount.ToString(CultureInfo.InvariantCulture)),
            ("Security Signals", s.SecuritySignalCount.ToString(CultureInfo.InvariantCulture)),
            ("Extractable", s.HasExtractableArtifacts ? "yes" : "no"),
            ("Offline Scan", s.HasOfflineScan ? CliTextFormatter.FormatTimestamp(s.LastOfflineScanUtc) : (s.CanOfflineScan ? "available" : "unavailable")),
            ("Storage Size", CliTextFormatter.FormatBytes(s.TotalStorageBytes > 0 ? s.TotalStorageBytes : s.DatabaseSizeBytes)),
        ]);
        return CliExitCodes.Success;
    }

    private static Task<int> HandleQueryAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        const string Cmd = "telemetry query";
        CliOptionSpec[] specs =
        [
            new("tab", ExpectsValue: true),
            new("page", ExpectsValue: true),
            new("page-size", ExpectsValue: true),
            new("search", ExpectsValue: true),
            new("filter", ExpectsValue: true, Repeatable: true),
            new("logic", ExpectsValue: true),
            new("sort", ExpectsValue: true),
            new("desc"),
            new("include-icons"),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, Cmd);
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage(
                "Usage: sandvisor telemetry query <sandbox-id-or-name> --tab <processes|artifacts|files|registry|network|api|signals> [options]",
                command: Cmd);
        }

        string? rawTab = parsed.GetValue("tab");
        if (string.IsNullOrWhiteSpace(rawTab))
        {
            throw CliException.Usage(
                "Option '--tab' is required. Valid tabs: processes, artifacts, files, registry, network, api, signals.",
                command: Cmd);
        }

        TelemetryPageTab tab = ParseTab(rawTab);
        int maxPageSize = tab == TelemetryPageTab.ProcessTree ? 500 : 200;
        return ExecuteQueryCoreAsync(
            ctx,
            Cmd,
            parsed,
            tab,
            maxPageSize,
            filterKey: null,
            extraConditions: null,
            failureLabel: "telemetry page",
            cancellationToken);
    }

    private static Task<int> HandleApiAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        const string Cmd = "telemetry api";
        CliOptionSpec[] specs =
        [
            new("page", ExpectsValue: true),
            new("page-size", ExpectsValue: true),
            new("search", ExpectsValue: true),
            new("category", ExpectsValue: true),
            new("flagged"),
            new("pid", ExpectsValue: true),
            new("filter", ExpectsValue: true, Repeatable: true),
            new("logic", ExpectsValue: true),
            new("sort", ExpectsValue: true),
            new("desc"),
            new("include-icons"),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, Cmd);
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage(
                "Usage: sandvisor telemetry api <sandbox-id-or-name> [--category <cat>] [--flagged] [--pid N] [--search text] [--page N] [--page-size N] [--filter field:op:value] [--logic and|or] [--sort col] [--desc]",
                command: Cmd);
        }

        bool flagged = parsed.HasFlag("flagged");
        string? category = parsed.GetValue("category")?.Trim();
        if (string.IsNullOrEmpty(category))
        {
            category = null;
        }

        // Route --flagged and --category onto FilterKey so SandboxTelemetryDatabase.QueryApiPageLocked
        // always AND-s them with FilterGroup even when the caller passes --logic or.
        string? filterKey = (flagged, category) switch
        {
            (true, not null) => $"Flagged:{category}",
            (true, null) => "Flagged",
            (false, not null) => category,
            (false, null) => null,
        };

        List<TelemetryFilterCondition>? extraConditions = null;
        int? pid = parsed.GetInt("pid", 1, int.MaxValue, Cmd);
        if (pid.HasValue)
        {
            TelemetryFilterLogic logic = ParseFilterLogic(parsed.GetValue("logic"));
            if (logic == TelemetryFilterLogic.Or && parsed.GetValues("filter").Count > 0)
            {
                throw CliException.Usage(
                    "Option '--pid' cannot be combined with '--logic or' and '--filter'. Use '--filter pid:eq:<N>' inside the OR filter group instead.",
                    command: Cmd);
            }

            extraConditions ??= [];
            extraConditions.Add(new TelemetryFilterCondition(
                "pid",
                TelemetryFilterOperator.Equals,
                pid.Value.ToString(CultureInfo.InvariantCulture)));
        }

        return ExecuteQueryCoreAsync(
            ctx,
            Cmd,
            parsed,
            TelemetryPageTab.Api,
            maxPageSize: 200,
            filterKey: filterKey,
            extraConditions: extraConditions,
            failureLabel: "API telemetry",
            cancellationToken);
    }

    private static async Task<int> ExecuteQueryCoreAsync(
        CliContext ctx,
        string commandName,
        ParsedCommandArgs parsed,
        TelemetryPageTab tab,
        int maxPageSize,
        string? filterKey,
        List<TelemetryFilterCondition>? extraConditions,
        string failureLabel,
        CancellationToken cancellationToken)
    {
        int page = parsed.GetInt("page", 1, 1_000_000, commandName) ?? 1;
        int pageSize = parsed.GetInt("page-size", 1, maxPageSize, commandName) ?? 50;
        TelemetryFilterLogic logic = ParseFilterLogic(parsed.GetValue("logic"));

        IReadOnlyList<string> rawFilters = parsed.GetValues("filter");
        TelemetryFilterGroup? filterGroup = null;
        if ((extraConditions is { Count: > 0 }) || rawFilters.Count > 0)
        {
            var conditions = new List<TelemetryFilterCondition>((extraConditions?.Count ?? 0) + rawFilters.Count);
            if (extraConditions is not null)
            {
                conditions.AddRange(extraConditions);
            }

            for (int i = 0; i < rawFilters.Count; i++)
            {
                conditions.Add(ParseFilterCondition(rawFilters[i], tab));
            }

            filterGroup = new TelemetryFilterGroup(logic, conditions);
        }

        string? rawSort = parsed.GetValue("sort");
        string? sortColumn = rawSort is not null ? ValidateAndMapSortColumn(rawSort, tab) : null;
        bool includeIcons = parsed.HasFlag("include-icons");

        string sandboxId = await ResourceResolver.ResolveTelemetrySandboxIdAsync(
            parsed.Positionals[0],
            ctx.Ipc,
            commandName,
            cancellationToken).ConfigureAwait(false);

        var query = new TelemetryPageQueryRequest(
            SandboxId: sandboxId,
            Tab: tab,
            Page: page,
            PageSize: pageSize,
            SearchText: parsed.GetValue("search"),
            FilterKey: filterKey,
            SortColumn: sortColumn,
            SortDescending: parsed.HasFlag("desc"),
            IncludeIcons: includeIcons,
            FilterGroup: filterGroup);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.QuerySandboxTelemetryPage,
                SandboxId: sandboxId,
                TelemetryPageQuery: query),
            commandName,
            cancellationToken).ConfigureAwait(false);

        if (!response.Success || response.TelemetryPage is null)
        {
            throw CliException.FromIpcResponse(response, $"Failed to query {failureLabel} for '{sandboxId}'.", commandName);
        }

        TelemetryPageResponse pageResp = includeIcons
            ? response.TelemetryPage
            : response.TelemetryPage with { ProcessIconsBase64 = null };

        return ctx.Output.WriteResult(
            commandName,
            pageResp,
            CliJsonContext.Default.TelemetryPageResponse,
            writeHuman: () =>
            {
                ctx.Output.Stdout.WriteLine(string.Create(
                    CultureInfo.InvariantCulture,
                    $"Sandbox {pageResp.SandboxId} | Tab: {pageResp.Tab} | Page {pageResp.Page}/{Math.Max(1, pageResp.TotalPages)} | Total: {pageResp.TotalCount}"));
                WriteHumanPageTable(ctx.Output.Stdout, pageResp);
            },
            writeQuiet: () => WriteQuietPageRows(ctx.Output.Stdout, pageResp));
    }

    private static async Task<int> HandleSignalsAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        const string Cmd = "telemetry signals";
        CliOptionSpec[] specs =
        [
            new("severity", ExpectsValue: true),
            new("min-severity", ExpectsValue: true),
            new("pid", ExpectsValue: true),
            new("page", ExpectsValue: true),
            new("page-size", ExpectsValue: true),
            new("search", ExpectsValue: true),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, Cmd);
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage(
                "Usage: sandvisor telemetry signals <sandbox-id-or-name> [--severity <info|low|medium|high|critical>] [--pid N] [--page N] [--page-size N] [--search text]",
                command: Cmd);
        }

        string? rawSeverityOpt = parsed.GetValue("severity");
        string? rawMinSeverityOpt = parsed.GetValue("min-severity");
        if (!string.IsNullOrWhiteSpace(rawSeverityOpt) && !string.IsNullOrWhiteSpace(rawMinSeverityOpt))
        {
            throw CliException.Usage(
                "Specify either '--severity' or '--min-severity', not both.",
                command: Cmd);
        }

        TelemetrySignalSeverity? minSeverity = null;
        if (!string.IsNullOrWhiteSpace(rawSeverityOpt))
        {
            minSeverity = ParseSignalSeverity(rawSeverityOpt, "--severity", Cmd);
        }
        else if (!string.IsNullOrWhiteSpace(rawMinSeverityOpt))
        {
            minSeverity = ParseSignalSeverity(rawMinSeverityOpt, "--min-severity", Cmd);
        }

        int? pidFilter = parsed.GetInt("pid", 1, int.MaxValue, Cmd);
        bool usePagedQuery = parsed.HasOption("page") || parsed.HasOption("page-size") || parsed.HasOption("search");
        int page = parsed.GetInt("page", 1, 1_000_000, Cmd) ?? 1;
        int pageSize = parsed.GetInt("page-size", 1, 200, Cmd) ?? 50;
        string? searchText = parsed.GetValue("search");

        string sandboxId = await ResourceResolver.ResolveTelemetrySandboxIdAsync(
            parsed.Positionals[0],
            ctx.Ipc,
            Cmd,
            cancellationToken).ConfigureAwait(false);

        if (usePagedQuery)
        {
            TelemetryFilterGroup? pidFilterGroup = pidFilter.HasValue
                ? new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [new TelemetryFilterCondition("pid", TelemetryFilterOperator.Equals, pidFilter.Value.ToString(CultureInfo.InvariantCulture))])
                : null;

            var pageQuery = new TelemetryPageQueryRequest(
                SandboxId: sandboxId,
                Tab: TelemetryPageTab.SecuritySignals,
                Page: page,
                PageSize: pageSize,
                SearchText: searchText,
                FilterKey: null,
                SortColumn: null,
                SortDescending: false,
                IncludeIcons: false,
                FilterGroup: pidFilterGroup);

            IpcResponse pageResponse = await ctx.Ipc.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.QuerySandboxTelemetryPage,
                    SandboxId: sandboxId,
                    TelemetryPageQuery: pageQuery),
                Cmd,
                cancellationToken).ConfigureAwait(false);

            if (!pageResponse.Success)
            {
                throw CliException.FromIpcResponse(pageResponse, $"Failed to query telemetry signals for '{sandboxId}'.", Cmd);
            }

            if (pageResponse.TelemetryPage is { SecuritySignals: not null } pageResp)
            {
                List<TelemetrySecuritySignal> pageFiltered = FilterSecuritySignals(
                    pageResp.SecuritySignals,
                    minSeverity,
                    pidFilter,
                    searchText: null);

                int effectiveTotalPages = Math.Max(1, pageResp.TotalPages);
                var pagedDto = new CliTelemetrySignalsDto(
                    SandboxId: pageResp.SandboxId,
                    SandboxName: null,
                    IsRunning: null,
                    AgentHealth: null,
                    SecuritySignalCount: pageFiltered.Count,
                    Signals: pageFiltered,
                    LatestHealthMetrics: null,
                    Page: pageResp.Page,
                    PageSize: pageResp.PageSize,
                    TotalCount: pageResp.TotalCount,
                    TotalPages: effectiveTotalPages);

                return WriteSignalsOutput(
                    ctx,
                    Cmd,
                    pagedDto,
                    header: string.Create(
                        CultureInfo.InvariantCulture,
                        $"Sandbox {pageResp.SandboxId} | Page {pageResp.Page}/{effectiveTotalPages} | Security Signals: {pageFiltered.Count} (Total: {pageResp.TotalCount})"),
                    truncationNote: null);
            }

            // Clean fallback to telemetry summary when the connected service does not populate paged SecuritySignals.
            IpcResponse fallbackResponse = await ctx.Ipc.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.GetSandboxTelemetrySummary,
                    SandboxId: sandboxId),
                Cmd,
                cancellationToken).ConfigureAwait(false);

            if (!fallbackResponse.Success || fallbackResponse.TelemetrySummary is null)
            {
                throw CliException.FromIpcResponse(fallbackResponse, $"Failed to query telemetry signals for '{sandboxId}'.", Cmd);
            }

            TelemetrySummaryResponse fallbackSummary = fallbackResponse.TelemetrySummary;
            IReadOnlyList<TelemetrySecuritySignal> fallbackRaw = fallbackSummary.SecuritySignals ?? [];
            List<TelemetrySecuritySignal> fallbackAll = FilterSecuritySignals(
                fallbackRaw,
                minSeverity,
                pidFilter,
                searchText);

            int fallbackTotal = fallbackAll.Count;
            int fallbackTotalPages = Math.Max(1, (fallbackTotal + pageSize - 1) / pageSize);
            int effectivePage = Math.Clamp(page, 1, fallbackTotalPages);
            int skip = (effectivePage - 1) * pageSize;
            int take = Math.Max(0, Math.Min(pageSize, fallbackTotal - skip));
            List<TelemetrySecuritySignal> pageSlice = take > 0
                ? fallbackAll.GetRange(skip, take)
                : [];

            var fallbackDto = new CliTelemetrySignalsDto(
                SandboxId: fallbackSummary.SandboxId,
                SandboxName: fallbackSummary.SandboxName,
                IsRunning: fallbackSummary.IsRunning,
                AgentHealth: fallbackSummary.AgentHealth,
                SecuritySignalCount: pageSlice.Count,
                Signals: pageSlice,
                LatestHealthMetrics: fallbackSummary.LatestHealthMetrics,
                Page: effectivePage,
                PageSize: pageSize,
                TotalCount: fallbackTotal,
                TotalPages: fallbackTotalPages);

            string? fallbackNote = fallbackSummary.SecuritySignalCount > fallbackRaw.Count
                ? string.Create(
                    CultureInfo.InvariantCulture,
                    $"Note: Summary fallback is limited to the latest {fallbackRaw.Count} of {fallbackSummary.SecuritySignalCount} recorded security signals.")
                : null;

            return WriteSignalsOutput(
                ctx,
                Cmd,
                fallbackDto,
                header: string.Create(
                    CultureInfo.InvariantCulture,
                    $"Sandbox {fallbackSummary.SandboxName} ({fallbackSummary.SandboxId}) | Page {effectivePage}/{fallbackTotalPages} | Security Signals: {pageSlice.Count} (Total: {fallbackTotal})"),
                truncationNote: fallbackNote);
        }

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GetSandboxTelemetrySummary,
                SandboxId: sandboxId),
            Cmd,
            cancellationToken).ConfigureAwait(false);

        if (!response.Success || response.TelemetrySummary is null)
        {
            throw CliException.FromIpcResponse(response, $"Failed to query telemetry signals for '{sandboxId}'.", Cmd);
        }

        TelemetrySummaryResponse s = response.TelemetrySummary;
        IReadOnlyList<TelemetrySecuritySignal> rawSignals = s.SecuritySignals ?? [];
        List<TelemetrySecuritySignal> filtered = FilterSecuritySignals(rawSignals, minSeverity, pidFilter, searchText: null);

        bool isSummaryTruncated = s.SecuritySignalCount > rawSignals.Count;
        var dto = new CliTelemetrySignalsDto(
            SandboxId: s.SandboxId,
            SandboxName: s.SandboxName,
            IsRunning: s.IsRunning,
            AgentHealth: s.AgentHealth,
            SecuritySignalCount: filtered.Count,
            Signals: filtered,
            LatestHealthMetrics: s.LatestHealthMetrics,
            TotalCount: isSummaryTruncated ? s.SecuritySignalCount : null);

        string? note = isSummaryTruncated
            ? string.Create(
                CultureInfo.InvariantCulture,
                $"Note: Showing the latest {rawSignals.Count} of {s.SecuritySignalCount} recorded security signals. Pass --page and --page-size to inspect all signals.")
            : null;

        return WriteSignalsOutput(
            ctx,
            Cmd,
            dto,
            header: string.Create(
                CultureInfo.InvariantCulture,
                $"Sandbox {s.SandboxName} ({s.SandboxId}) | Security Signals: {filtered.Count}"),
            truncationNote: note);
    }

    private static async Task<int> HandleAnalysisAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        const string Cmd = "telemetry analysis";
        CliOptionSpec[] specs =
        [
            new("boot-seq", ExpectsValue: true),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, Cmd);
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage(
                "Usage: sandvisor telemetry analysis <sandbox-id-or-name> [--boot-seq N]",
                command: Cmd);
        }

        int? bootSeq = parsed.GetInt("boot-seq", 1, int.MaxValue, Cmd);
        string sandboxId = await ResourceResolver.ResolveTelemetrySandboxIdAsync(
            parsed.Positionals[0],
            ctx.Ipc,
            Cmd,
            cancellationToken).ConfigureAwait(false);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GetDetectionAnalysis,
                SandboxId: sandboxId,
                DetectionAnalysis: new DetectionAnalysisRequest(sandboxId, BootSeq: bootSeq)),
            Cmd,
            cancellationToken).ConfigureAwait(false);

        if (!response.Success || response.DetectionAnalysis is null)
        {
            throw CliException.FromIpcResponse(
                response,
                $"Failed to query detection analysis for '{sandboxId}'.",
                Cmd);
        }

        DetectionAnalysisResponse analysis = response.DetectionAnalysis;
        return ctx.Output.WriteResult(
            Cmd,
            analysis,
            CliJsonContext.Default.DetectionAnalysisResponse,
            writeHuman: () => WriteHumanAnalysis(ctx.Output.Stdout, analysis),
            writeQuiet: () =>
            {
                string line = analysis.CurrentSafetyScore.HasValue
                    ? string.Create(CultureInfo.InvariantCulture, $"{analysis.CurrentSafetyScore.Value} {analysis.Verdict}")
                    : analysis.Verdict.ToString();
                ctx.Output.Stdout.WriteLine(line);
            });
    }

    private static async Task<int> HandleReportAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        const string Cmd = "telemetry report";
        CliOptionSpec[] specs =
        [
            new("generate"),
            new("model", ExpectsValue: true),
            new("boot-seq", ExpectsValue: true),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, Cmd);
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage(
                "Usage: sandvisor telemetry report <sandbox-id-or-name> [--generate] [--model <id-or-name>] [--boot-seq N]",
                command: Cmd);
        }

        bool generate = parsed.HasFlag("generate");
        string? rawModel = parsed.GetValue("model")?.Trim();
        if (parsed.HasOption("model") && string.IsNullOrWhiteSpace(rawModel))
        {
            throw CliException.Usage("Option '--model' requires a non-empty model profile ID or name.", command: Cmd);
        }

        if (!string.IsNullOrWhiteSpace(rawModel) && !generate)
        {
            throw CliException.Usage(
                "Option '--model' requires '--generate'.",
                hint: "Re-run with '--generate --model <id-or-name>' to generate a report with that model.",
                command: Cmd);
        }

        int? bootSeq = parsed.GetInt("boot-seq", 1, int.MaxValue, Cmd);
        string sandboxId = await ResourceResolver.ResolveTelemetrySandboxIdAsync(
            parsed.Positionals[0],
            ctx.Ipc,
            Cmd,
            cancellationToken).ConfigureAwait(false);

        string? resolvedModelProfileId = null;
        if (generate && !string.IsNullOrWhiteSpace(rawModel))
        {
            resolvedModelProfileId = await ResolveAnalysisModelProfileIdAsync(
                ctx,
                rawModel,
                Cmd,
                cancellationToken).ConfigureAwait(false);
        }

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                generate ? IpcCommandNames.GenerateReport : IpcCommandNames.GetDetectionReport,
                SandboxId: sandboxId,
                DetectionReport: new DetectionReportRequest(
                    SandboxId: sandboxId,
                    BootSeq: bootSeq,
                    ForceRefresh: generate,
                    LanguageCode: SandvisorLocalizer.EnglishLanguageCode,
                    ModelProfileId: resolvedModelProfileId)),
            Cmd,
            cancellationToken,
            defaultTimeout: generate ? TimeSpan.FromMinutes(3) : null).ConfigureAwait(false);

        if (!response.Success || response.DetectionReport is null)
        {
            string fallbackErr = generate
                ? $"Failed to generate detection report for '{sandboxId}'."
                : $"Failed to query detection report for '{sandboxId}'.";
            throw CliException.FromIpcResponse(response, fallbackErr, Cmd);
        }

        DetectionReportResponse reportResponse = response.DetectionReport;
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess(Cmd, reportResponse, CliJsonContext.Default.DetectionReportResponse);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            if (reportResponse.HasReport && reportResponse.LatestReport is not null)
            {
                DetectionReportDto latest = reportResponse.LatestReport;
                ctx.Output.Stdout.WriteLine(string.Create(
                    CultureInfo.InvariantCulture,
                    $"{latest.FinalSafetyScore} {latest.Verdict}"));
            }

            return CliExitCodes.Success;
        }

        IReadOnlyList<DetectionFindingDto>? findings = null;
        if (reportResponse.HasReport
            && reportResponse.LatestReport is not null
            && (reportResponse.LatestReport.Kpi.FindingCount > 0 || reportResponse.LatestReport.CitedFindingIds.Count > 0))
        {
            findings = await TryFetchAnalysisFindingsBestEffortAsync(
                ctx,
                sandboxId,
                reportResponse.LatestReport.BootSeq,
                Cmd,
                cancellationToken).ConfigureAwait(false);
        }

        WriteHumanReport(ctx.Output.Stdout, reportResponse, findings);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleRulesAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0)
        {
            return await HandleRulesListAsync(ctx, [], cancellationToken).ConfigureAwait(false);
        }

        string action = args[0].Trim().ToLowerInvariant();
        string[] rest = args[1..];

        return action switch
        {
            "list" or "ls" => await HandleRulesListAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "enable" => await HandleRulesToggleAsync(ctx, rest, enabled: true, cancellationToken).ConfigureAwait(false),
            "disable" => await HandleRulesToggleAsync(ctx, rest, enabled: false, cancellationToken).ConfigureAwait(false),
            "import" => await HandleRulesImportAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "delete" or "rm" => await HandleRulesDeleteAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            _ => throw CliArgumentParser.UnknownSubcommand("telemetry rules", action, s_ruleSubcommands),
        };
    }

    private static async Task<int> HandleRulesListAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        const string Cmd = "telemetry rules list";
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], Cmd);
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage(
                $"Unexpected positional argument '{parsed.Positionals[0]}'. Usage: sandvisor telemetry rules [list]",
                command: Cmd);
        }

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ListRulePacks),
            Cmd,
            cancellationToken).ConfigureAwait(false);

        if (!response.Success || response.RulePacks is null)
        {
            throw CliException.FromIpcResponse(response, "Failed to list detection rule packs.", Cmd);
        }

        ListRulePacksResponse packsResp = response.RulePacks;
        return ctx.Output.WriteResult(
            Cmd,
            packsResp,
            CliJsonContext.Default.ListRulePacksResponse,
            writeHuman: () => WriteHumanRulePacksList(ctx.Output.Stdout, packsResp),
            writeQuiet: () =>
            {
                for (int i = 0; i < packsResp.Packs.Count; i++)
                {
                    ctx.Output.Stdout.WriteLine(CliTextFormatter.SanitizeDisplay(packsResp.Packs[i].PackId));
                }
            });
    }

    private static async Task<int> HandleRulesToggleAsync(
        CliContext ctx,
        string[] args,
        bool enabled,
        CancellationToken cancellationToken)
    {
        string cmd = enabled ? "telemetry rules enable" : "telemetry rules disable";
        string verb = enabled ? "enable" : "disable";
        string pastVerb = enabled ? "Enabled" : "Disabled";

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], cmd);
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage($"Usage: sandvisor telemetry rules {verb} <pack-id>", command: cmd);
        }

        string packId = parsed.Positionals[0].Trim();
        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.ToggleRulePack,
                ToggleRulePack: new ToggleRulePackRequest(packId, enabled)),
            cmd,
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, $"Failed to {verb} rule pack '{packId}'.", cmd);
        }

        if (response.RulePack is not null)
        {
            RulePackInfo pack = response.RulePack;
            return ctx.Output.WriteResult(
                cmd,
                pack,
                CliJsonContext.Default.RulePackInfo,
                writeHuman: () =>
                {
                    ctx.Output.Stdout.WriteLine(
                        $"{pastVerb} rule pack '{CliTextFormatter.SanitizeDisplay(pack.Name)}' ({CliTextFormatter.SanitizeDisplay(pack.PackId)}).");
                    WriteRulePacksTable(ctx.Output.Stdout, [pack]);
                },
                writeQuiet: () => ctx.Output.Stdout.WriteLine(CliTextFormatter.SanitizeDisplay(pack.PackId)));
        }

        var fallbackDto = new CliSimpleActionDto(
            Action: enabled ? "enabled" : "disabled",
            TargetId: packId,
            Message: $"{pastVerb} rule pack '{packId}'.");
        return ctx.Output.WriteResult(
            cmd,
            fallbackDto,
            CliJsonContext.Default.CliSimpleActionDto,
            writeHuman: () => ctx.Output.Stdout.WriteLine($"{pastVerb} rule pack '{CliTextFormatter.SanitizeDisplay(packId)}'."),
            writeQuiet: () => ctx.Output.Stdout.WriteLine(CliTextFormatter.SanitizeDisplay(packId)));
    }

    private static async Task<int> HandleRulesImportAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        const string Cmd = "telemetry rules import";
        CliOptionSpec[] specs =
        [
            new("name", ExpectsValue: true),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, Cmd);
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage(
                "Usage: sandvisor telemetry rules import <json-path> [--name <display-name>]",
                command: Cmd);
        }

        string normalizedPath = CliPathHelper.NormalizeLocalHostPath(
            parsed.Positionals[0],
            ctx.Env.CurrentDirectory,
            "<json-path>",
            Cmd);
        if (!File.Exists(normalizedPath))
        {
            throw CliException.NotFound($"Rule pack file '{normalizedPath}' was not found.", command: Cmd);
        }

        string? displayName = parsed.GetValue("name")?.Trim();
        if (string.IsNullOrWhiteSpace(displayName))
        {
            displayName = null;
        }

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.ImportCustomRulePack,
                ImportCustomRulePack: new ImportCustomRulePackRequest(normalizedPath, displayName)),
            Cmd,
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(
                response,
                $"Failed to import custom rule pack from '{normalizedPath}'.",
                Cmd);
        }

        if (response.RulePack is not null)
        {
            RulePackInfo pack = response.RulePack;
            return ctx.Output.WriteResult(
                Cmd,
                pack,
                CliJsonContext.Default.RulePackInfo,
                writeHuman: () =>
                {
                    ctx.Output.Stdout.WriteLine(
                        $"Imported custom rule pack '{CliTextFormatter.SanitizeDisplay(pack.Name)}' ({CliTextFormatter.SanitizeDisplay(pack.PackId)}).");
                    WriteRulePacksTable(ctx.Output.Stdout, [pack]);
                },
                writeQuiet: () => ctx.Output.Stdout.WriteLine(CliTextFormatter.SanitizeDisplay(pack.PackId)));
        }

        var fallbackDto = new CliSimpleActionDto(
            Action: "imported",
            TargetId: normalizedPath,
            Message: $"Imported custom rule pack from '{normalizedPath}'.");
        return ctx.Output.WriteResult(
            Cmd,
            fallbackDto,
            CliJsonContext.Default.CliSimpleActionDto,
            writeHuman: () => ctx.Output.Stdout.WriteLine($"Imported custom rule pack from '{CliTextFormatter.SanitizeDisplay(normalizedPath)}'."),
            writeQuiet: () => ctx.Output.Stdout.WriteLine(CliTextFormatter.SanitizeDisplay(normalizedPath)));
    }

    private static async Task<int> HandleRulesDeleteAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        const string Cmd = "telemetry rules delete";
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], Cmd);
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage("Usage: sandvisor telemetry rules delete <pack-id>", command: Cmd);
        }

        string packId = parsed.Positionals[0].Trim();
        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteCustomRulePack,
                DeleteCustomRulePack: new DeleteCustomRulePackRequest(packId)),
            Cmd,
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, $"Failed to delete custom rule pack '{packId}'.", Cmd);
        }

        var dto = new CliSimpleActionDto(
            Action: "deleted",
            TargetId: packId,
            Message: $"Deleted custom rule pack '{packId}'.");
        return ctx.Output.WriteResult(
            Cmd,
            dto,
            CliJsonContext.Default.CliSimpleActionDto,
            writeHuman: () => ctx.Output.Stdout.WriteLine($"Deleted custom rule pack '{CliTextFormatter.SanitizeDisplay(packId)}'."),
            writeQuiet: () => ctx.Output.Stdout.WriteLine(CliTextFormatter.SanitizeDisplay(packId)));
    }

    private static async Task<int> HandleEventsAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs =
        [
            new("after-seq", ExpectsValue: true),
            new("include-icons"),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "telemetry events");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage(
                "Usage: sandvisor telemetry events <sandbox-id-or-name> [--after-seq <n>] [--include-icons]",
                command: "telemetry events");
        }

        long? afterSeq = parsed.GetLong("after-seq", 0, long.MaxValue, "telemetry events");
        bool includeIcons = parsed.HasFlag("include-icons");

        string sandboxId = await ResourceResolver.ResolveTelemetrySandboxIdAsync(
            parsed.Positionals[0],
            ctx.Ipc,
            "telemetry events",
            cancellationToken).ConfigureAwait(false);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GetSandboxTelemetry,
                SandboxId: sandboxId,
                AfterSequence: afterSeq),
            "telemetry events",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success || response.Telemetry is null)
        {
            throw CliException.FromIpcResponse(response, $"Failed to fetch telemetry events for '{sandboxId}'.", "telemetry events");
        }

        return WriteEventsSnapshot(ctx, response.Telemetry, includeIcons, "telemetry events");
    }

    private static async Task<int> HandleScanAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "telemetry scan");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage(
                "Usage: sandvisor telemetry scan <sandbox-id-or-name>",
                command: "telemetry scan");
        }

        string sandboxId = await ResourceResolver.ResolveTelemetrySandboxIdAsync(
            parsed.Positionals[0],
            ctx.Ipc,
            "telemetry scan",
            cancellationToken).ConfigureAwait(false);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.RunOfflineDiskScan,
                SandboxId: sandboxId),
            "telemetry scan",
            cancellationToken,
            defaultTimeout: TimeSpan.FromMinutes(10)).ConfigureAwait(false);

        if (!response.Success || response.Telemetry is null)
        {
            throw CliException.FromIpcResponse(response, $"Failed to run offline VHDX disk scan for '{sandboxId}'.", "telemetry scan");
        }

        return WriteEventsSnapshot(
            ctx,
            response.Telemetry,
            includeIcons: false,
            "telemetry scan",
            ToWarnings(response.WarningMessage));
    }

    private static async Task<int> HandleExtractAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs =
        [
            new("path", ExpectsValue: true, Repeatable: true),
            new("output", ShortName: "o", ExpectsValue: true),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "telemetry extract");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage(
                "Usage: sandvisor telemetry extract <sandbox-id-or-name> [--path <guest-path>...] [-o|--output <zip-path>]",
                command: "telemetry extract");
        }

        // Guest paths are inside the VM and must NOT be normalized against host CWD!
        List<string>? guestPaths = null;
        IReadOnlyList<string> rawPaths = parsed.GetValues("path");
        if (rawPaths.Count > 0)
        {
            guestPaths = new List<string>(rawPaths.Count);
            for (int i = 0; i < rawPaths.Count; i++)
            {
                string trimmed = rawPaths[i].Trim();
                if (string.IsNullOrWhiteSpace(trimmed))
                {
                    throw CliException.Usage("Option '--path' cannot be empty.", command: "telemetry extract");
                }

                guestPaths.Add(trimmed);
            }
        }

        string? rawOutput = parsed.GetValue("output");
        string? normalizedOutput = !string.IsNullOrWhiteSpace(rawOutput)
            ? CliPathHelper.NormalizeLocalHostPath(rawOutput, ctx.Env.CurrentDirectory, "--output", "telemetry extract")
            : null;

        string sandboxId = await ResourceResolver.ResolveTelemetrySandboxIdAsync(
            parsed.Positionals[0],
            ctx.Ipc,
            "telemetry extract",
            cancellationToken).ConfigureAwait(false);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.ExtractArtifacts,
                SandboxId: sandboxId,
                ExtractArtifacts: new ExtractArtifactsRequest(sandboxId, guestPaths, normalizedOutput)),
            "telemetry extract",
            cancellationToken,
            defaultTimeout: TimeSpan.FromMinutes(10)).ConfigureAwait(false);

        if (!response.Success || string.IsNullOrWhiteSpace(response.ExtractedArtifactPath))
        {
            throw CliException.FromIpcResponse(response, $"Failed to extract artifacts from '{sandboxId}'.", "telemetry extract");
        }

        var dto = new CliArtifactExtractDto(sandboxId, response.ExtractedArtifactPath, ArtifactArchiveFormat.Password);
        List<string>? warnings = ToWarnings(response.WarningMessage);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("telemetry extract", dto, CliJsonContext.Default.CliArtifactExtractDto, warnings);
            return CliExitCodes.Success;
        }

        ctx.Output.WriteWarnings(warnings);

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(response.ExtractedArtifactPath);
            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine($"Extracted artifacts to: {response.ExtractedArtifactPath}");
        ctx.Output.Stdout.WriteLine($"Password: {ArtifactArchiveFormat.Password}");
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleDumpMemoryAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs =
        [
            new("pid", ExpectsValue: true),
            new("output", ShortName: "o", ExpectsValue: true),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "telemetry dump-memory");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage(
                "Usage: sandvisor telemetry dump-memory <sandbox-id-or-name> --pid <guest-pid> [-o|--output <dmp-path>]",
                command: "telemetry dump-memory");
        }

        int? pid = parsed.GetInt("pid", 1, int.MaxValue, "telemetry dump-memory");
        if (!pid.HasValue)
        {
            throw CliException.Usage("Option '--pid <guest-pid>' is required.", command: "telemetry dump-memory");
        }

        string? rawOutput = parsed.GetValue("output");
        string? normalizedOutput = !string.IsNullOrWhiteSpace(rawOutput)
            ? CliPathHelper.NormalizeLocalHostPath(rawOutput, ctx.Env.CurrentDirectory, "--output", "telemetry dump-memory")
            : null;

        string sandboxId = await ResourceResolver.ResolveSandboxIdForDirectCommandAsync(
            parsed.Positionals[0],
            ctx.Ipc,
            "telemetry dump-memory",
            cancellationToken).ConfigureAwait(false);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DumpProcessMemory,
                SandboxId: sandboxId,
                DumpProcessMemory: new DumpProcessMemoryRequest(sandboxId, pid.Value, normalizedOutput)),
            "telemetry dump-memory",
            cancellationToken,
            defaultTimeout: TimeSpan.FromMinutes(10)).ConfigureAwait(false);

        if (!response.Success || string.IsNullOrWhiteSpace(response.MemoryDumpPath))
        {
            throw CliException.FromIpcResponse(response, $"Failed to dump process memory for PID {pid.Value} in '{sandboxId}'.", "telemetry dump-memory");
        }

        var dto = new CliMemoryDumpDto(sandboxId, pid.Value, response.MemoryDumpPath);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("telemetry dump-memory", dto, CliJsonContext.Default.CliMemoryDumpDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(response.MemoryDumpPath);
            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine($"Process memory dump saved to: {response.MemoryDumpPath}");
        return CliExitCodes.Success;
    }

    private static List<string>? ToWarnings(string? warningMessage) =>
        string.IsNullOrWhiteSpace(warningMessage) ? null : [warningMessage];

    private static int WriteEventsSnapshot(
        CliContext ctx,
        SandboxTelemetrySnapshot snapshot,
        bool includeIcons,
        string commandContext,
        IReadOnlyList<string>? warnings = null)
    {
        var dto = new CliTelemetryEventsDto(
            SandboxId: snapshot.SandboxId,
            SandboxName: snapshot.SandboxName,
            IsRunning: snapshot.IsRunning,
            IsMonitoringEnabled: snapshot.IsMonitoringEnabled,
            CanOfflineScan: snapshot.CanOfflineScan,
            HasOfflineScan: snapshot.HasOfflineScan,
            LastOfflineScanUtc: snapshot.LastOfflineScanUtc,
            LastSequence: snapshot.LastSequence,
            DatabaseSizeBytes: snapshot.DatabaseSizeBytes,
            AgentHealth: snapshot.AgentHealth,
            Processes: snapshot.Processes,
            Files: snapshot.Files,
            Registry: snapshot.Registry,
            Network: snapshot.Network,
            OfflineArtifacts: snapshot.OfflineArtifacts,
            ProcessIconsBase64: includeIcons ? snapshot.ProcessIconsBase64 : null,
            ApiEvents: snapshot.ApiEvents,
            SecuritySignals: snapshot.SecuritySignals,
            HealthMetrics: snapshot.HealthMetrics);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess(commandContext, dto, CliJsonContext.Default.CliTelemetryEventsDto, warnings);
            return CliExitCodes.Success;
        }

        ctx.Output.WriteWarnings(warnings);

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(snapshot.LastSequence.ToString(CultureInfo.InvariantCulture));
            return CliExitCodes.Success;
        }

        CliTextFormatter.WriteKeyValues(ctx.Output.Stdout,
        [
            ("Sandbox", $"{snapshot.SandboxName} ({snapshot.SandboxId})"),
            ("Last Sequence", snapshot.LastSequence.ToString(CultureInfo.InvariantCulture)),
            ("Processes", snapshot.Processes.Count.ToString(CultureInfo.InvariantCulture)),
            ("Files", snapshot.Files.Count.ToString(CultureInfo.InvariantCulture)),
            ("Registry", snapshot.Registry.Count.ToString(CultureInfo.InvariantCulture)),
            ("Network", snapshot.Network.Count.ToString(CultureInfo.InvariantCulture)),
            ("API Events", (snapshot.ApiEvents?.Count ?? 0).ToString(CultureInfo.InvariantCulture)),
            ("Security Signals", (snapshot.SecuritySignals?.Count ?? 0).ToString(CultureInfo.InvariantCulture)),
            ("Offline Artifacts", (snapshot.OfflineArtifacts?.Count ?? 0).ToString(CultureInfo.InvariantCulture)),
        ]);
        return CliExitCodes.Success;
    }

    private static TelemetryPageTab ParseTab(string raw) => raw.Trim().ToLowerInvariant() switch
    {
        "processes" or "process" or "processtree" or "process-tree" => TelemetryPageTab.ProcessTree,
        "artifacts" or "artifact" => TelemetryPageTab.Artifacts,
        "files" or "file" => TelemetryPageTab.Files,
        "registry" or "reg" => TelemetryPageTab.Registry,
        "network" or "net" => TelemetryPageTab.Network,
        "api" or "apis" or "api-events" => TelemetryPageTab.Api,
        "signals" or "signal" or "security-signals" or "securitysignals" => TelemetryPageTab.SecuritySignals,
        _ => throw CliException.Usage(
            $"Invalid --tab value '{raw}'. Valid tabs: processes, artifacts, files, registry, network, api, signals.",
            command: "telemetry query"),
    };

    private static TelemetrySignalSeverity ParseSignalSeverity(string raw, string optionName, string commandContext) => raw.Trim().ToLowerInvariant() switch
    {
        "info" => TelemetrySignalSeverity.Info,
        "low" => TelemetrySignalSeverity.Low,
        "medium" or "med" => TelemetrySignalSeverity.Medium,
        "high" => TelemetrySignalSeverity.High,
        "critical" or "crit" => TelemetrySignalSeverity.Critical,
        _ => throw CliException.Usage(
            $"Invalid {optionName} value '{raw}'. Valid values: info, low, medium, high, critical.",
            command: commandContext),
    };

    private static TelemetryFilterLogic ParseFilterLogic(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return TelemetryFilterLogic.And;
        }

        return raw.Trim().ToLowerInvariant() switch
        {
            "and" => TelemetryFilterLogic.And,
            "or" => TelemetryFilterLogic.Or,
            _ => throw CliException.Usage(
                $"Invalid --logic value '{raw}'. Valid values: and, or.",
                command: "telemetry query"),
        };
    }

    private static TelemetryFilterCondition ParseFilterCondition(string raw, TelemetryPageTab tab)
    {
        string[] parts = raw.Split(':', 3);
        if (parts.Length != 3 || string.IsNullOrWhiteSpace(parts[0]) || string.IsNullOrWhiteSpace(parts[1]))
        {
            throw CliException.Usage(
                $"Invalid --filter expression '{raw}'. Expected format '<field>:<op>:<value>' (e.g., name:contains:powershell).",
                command: "telemetry query");
        }

        string field = parts[0].Trim();
        HashSet<string> allowedFields = GetAllowedFilterFields(tab);
        if (!allowedFields.Contains(field))
        {
            throw CliException.Usage(
                $"Invalid filter field '{field}' for tab '{tab}'. Valid fields: {string.Join(", ", allowedFields.OrderBy(static f => f, StringComparer.Ordinal))}.",
                command: "telemetry query");
        }

        TelemetryFilterOperator op = parts[1].Trim().ToLowerInvariant() switch
        {
            "eq" or "equals" => TelemetryFilterOperator.Equals,
            "neq" or "not-equals" or "notequals" => TelemetryFilterOperator.NotEquals,
            "contains" => TelemetryFilterOperator.Contains,
            "not-contains" or "notcontains" => TelemetryFilterOperator.NotContains,
            "starts-with" or "startswith" => TelemetryFilterOperator.StartsWith,
            "gt" or "greater-than" or "greaterthan" => TelemetryFilterOperator.GreaterThan,
            "lt" or "less-than" or "lessthan" => TelemetryFilterOperator.LessThan,
            _ => throw CliException.Usage(
                $"Invalid filter operator '{parts[1]}' in '{raw}'. Valid operators: eq, neq, contains, not-contains, starts-with, gt, lt.",
                command: "telemetry query"),
        };

        return new TelemetryFilterCondition(field, op, parts[2]);
    }

    private static HashSet<string> GetAllowedFilterFields(TelemetryPageTab tab) => tab switch
    {
        TelemetryPageTab.ProcessTree => s_processFilterFields,
        TelemetryPageTab.Artifacts => s_artifactFilterFields,
        TelemetryPageTab.Files => s_fileFilterFields,
        TelemetryPageTab.Registry => s_registryFilterFields,
        TelemetryPageTab.Network => s_networkFilterFields,
        TelemetryPageTab.Api => s_apiFilterFields,
        TelemetryPageTab.SecuritySignals => s_signalFilterFields,
        _ => s_processFilterFields,
    };

    private static string ValidateAndMapSortColumn(string rawSort, TelemetryPageTab tab)
    {
        Dictionary<string, string> map = tab switch
        {
            TelemetryPageTab.ProcessTree => s_processSortColumns,
            TelemetryPageTab.Artifacts => s_artifactSortColumns,
            TelemetryPageTab.Files => s_fileSortColumns,
            TelemetryPageTab.Registry => s_registrySortColumns,
            TelemetryPageTab.Network => s_networkSortColumns,
            TelemetryPageTab.Api => s_apiSortColumns,
            TelemetryPageTab.SecuritySignals => s_signalSortColumns,
            _ => s_processSortColumns,
        };

        if (map.TryGetValue(rawSort.Trim(), out string? mapped))
        {
            return mapped;
        }

        throw CliException.Usage(
            $"Invalid --sort column '{rawSort}' for tab '{tab}'. Valid columns: {string.Join(", ", map.Keys.OrderBy(static k => k, StringComparer.Ordinal))}.",
            command: "telemetry query");
    }

    private static void WriteQuietPageRows(TextWriter stdout, TelemetryPageResponse page)
    {
        switch (page.Tab)
        {
            case TelemetryPageTab.ProcessTree when page.Processes is not null:
                for (int i = 0; i < page.Processes.Count; i++)
                {
                    stdout.WriteLine(page.Processes[i].ProcessId.ToString(CultureInfo.InvariantCulture));
                }

                break;
            case TelemetryPageTab.Artifacts when page.Artifacts is not null:
                for (int i = 0; i < page.Artifacts.Count; i++)
                {
                    stdout.WriteLine(CliTextFormatter.SanitizeDisplay(page.Artifacts[i].NormalizedPath));
                }

                break;
            case TelemetryPageTab.Files when page.Files is not null:
                for (int i = 0; i < page.Files.Count; i++)
                {
                    stdout.WriteLine(CliTextFormatter.SanitizeDisplay(page.Files[i].Path));
                }

                break;
            case TelemetryPageTab.Registry when page.Registry is not null:
                for (int i = 0; i < page.Registry.Count; i++)
                {
                    stdout.WriteLine(CliTextFormatter.SanitizeDisplay(page.Registry[i].KeyPath));
                }

                break;
            case TelemetryPageTab.Network when page.Network is not null:
                for (int i = 0; i < page.Network.Count; i++)
                {
                    TelemetryNetworkEvent n = page.Network[i];
                    string dest = CliTextFormatter.SanitizeDisplay(
                        string.IsNullOrWhiteSpace(n.DomainName) ? n.RemoteEndpoint : n.DomainName);
                    stdout.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{dest}:{n.RemotePort}"));
                }

                break;
            case TelemetryPageTab.Api when page.ApiEvents is not null:
                for (int i = 0; i < page.ApiEvents.Count; i++)
                {
                    TelemetryApiEvent e = page.ApiEvents[i];
                    string name = string.IsNullOrWhiteSpace(e.ModuleName)
                        ? e.ApiName
                        : $"{e.ModuleName}!{e.ApiName}";
                    stdout.WriteLine(CliTextFormatter.SanitizeDisplay(name));
                }

                break;
            case TelemetryPageTab.SecuritySignals when page.SecuritySignals is not null:
                for (int i = 0; i < page.SecuritySignals.Count; i++)
                {
                    TelemetrySecuritySignal sig = page.SecuritySignals[i];
                    stdout.WriteLine(CliTextFormatter.SanitizeDisplay($"{sig.SignalCode} ({sig.Severity})"));
                }

                break;
        }
    }

    private static void WriteHumanPageTable(TextWriter stdout, TelemetryPageResponse page)
    {
        switch (page.Tab)
        {
            case TelemetryPageTab.ProcessTree when page.Processes is { Count: > 0 }:
                CliTextFormatter.WriteTable(
                    stdout,
                    ["PID", "PPID", "NAME", "STATUS", "METHOD", "COMMAND LINE"],
                    page.Processes.Select(static p => new[]
                    {
                        p.ProcessId.ToString(CultureInfo.InvariantCulture),
                        p.ParentProcessId.ToString(CultureInfo.InvariantCulture),
                        p.ImageName,
                        p.IsAlive ? "alive" : $"exit({p.ExitCode?.ToString(CultureInfo.InvariantCulture) ?? "?"})",
                        p.CreationMethod ?? "-",
                        CliTextFormatter.Truncate(p.CommandLine, 60),
                    }).ToArray());
                break;

            case TelemetryPageTab.Artifacts when page.Artifacts is { Count: > 0 }:
                CliTextFormatter.WriteTable(
                    stdout,
                    ["FILE", "SIZE", "EXTRACT", "PROCESS", "PATH"],
                    page.Artifacts.Select(static a => new[]
                    {
                        a.FileName,
                        CliTextFormatter.FormatBytes(a.SizeBytes),
                        a.CanExtract ? "yes" : "no",
                        a.ProcessName ?? "-",
                        CliTextFormatter.Truncate(a.NormalizedPath, 60),
                    }).ToArray());
                break;

            case TelemetryPageTab.Files when page.Files is { Count: > 0 }:
                CliTextFormatter.WriteTable(
                    stdout,
                    ["SEQ", "ACTION", "PROCESS", "SIZE", "PATH"],
                    page.Files.Select(static f => new[]
                    {
                        f.Sequence.ToString(CultureInfo.InvariantCulture),
                        f.Action,
                        f.ProcessName ?? "-",
                        CliTextFormatter.FormatBytes(f.SizeBytes),
                        CliTextFormatter.Truncate(f.Path, 60),
                    }).ToArray());
                break;

            case TelemetryPageTab.Registry when page.Registry is { Count: > 0 }:
                CliTextFormatter.WriteTable(
                    stdout,
                    ["SEQ", "ACTION", "PERSIST", "PROCESS", "KEY"],
                    page.Registry.Select(static r => new[]
                    {
                        r.Sequence.ToString(CultureInfo.InvariantCulture),
                        r.Action,
                        r.IsPersistence ? "yes" : "no",
                        r.ProcessName ?? "-",
                        CliTextFormatter.Truncate(r.KeyPath, 60),
                    }).ToArray());
                break;

            case TelemetryPageTab.Network when page.Network is { Count: > 0 }:
                CliTextFormatter.WriteTable(
                    stdout,
                    ["SEQ", "PROTO", "DESTINATION", "STATUS", "PROCESS"],
                    page.Network.Select(static n => new[]
                    {
                        n.Sequence.ToString(CultureInfo.InvariantCulture),
                        n.Protocol,
                        string.Create(CultureInfo.InvariantCulture, $"{(string.IsNullOrWhiteSpace(n.DomainName) ? n.RemoteEndpoint : n.DomainName)}:{n.RemotePort}"),
                        n.IsBlocked ? "blocked" : "allowed",
                        n.ProcessName ?? "-",
                    }).ToArray());
                break;

            case TelemetryPageTab.Api when page.ApiEvents is { Count: > 0 }:
                CliTextFormatter.WriteTable(
                    stdout,
                    ["TIME", "PROCESS", "CATEGORY", "API", "ARGUMENTS", "RESULT"],
                    page.ApiEvents.Select(static e => new[]
                    {
                        e.TimestampUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture),
                        !string.IsNullOrWhiteSpace(e.ProcessName)
                            ? (e.ProcessId > 0 ? $"{e.ProcessName} ({e.ProcessId})" : e.ProcessName)
                            : (e.ProcessId > 0 ? $"PID {e.ProcessId}" : "-"),
                        e.Category,
                        e.ApiName,
                        CliTextFormatter.Truncate(e.ArgumentsSummary, 48),
                        e.CallerTrustTier >= 2
                            ? $"{(string.IsNullOrWhiteSpace(e.ReturnStatus) ? "-" : e.ReturnStatus)} [unbacked]"
                            : (string.IsNullOrWhiteSpace(e.ReturnStatus) ? "-" : e.ReturnStatus),
                    }).ToArray());
                break;

            case TelemetryPageTab.SecuritySignals when page.SecuritySignals is { Count: > 0 }:
                WriteSecuritySignalsTable(stdout, page.SecuritySignals);
                break;

            default:
                stdout.WriteLine("No records found.");
                break;
        }
    }

    private static List<TelemetrySecuritySignal> FilterSecuritySignals(
        IReadOnlyList<TelemetrySecuritySignal> signals,
        TelemetrySignalSeverity? minSeverity,
        int? pidFilter,
        string? searchText)
    {
        string? trimmedSearch = string.IsNullOrWhiteSpace(searchText) ? null : searchText.Trim();
        var filtered = new List<TelemetrySecuritySignal>(signals.Count);
        for (int i = 0; i < signals.Count; i++)
        {
            TelemetrySecuritySignal sig = signals[i];
            if (minSeverity.HasValue && sig.Severity < minSeverity.Value)
            {
                continue;
            }

            if (pidFilter.HasValue && sig.ProcessId != pidFilter.Value)
            {
                continue;
            }

            if (trimmedSearch is not null && !MatchesSignalSearch(sig, trimmedSearch))
            {
                continue;
            }

            filtered.Add(sig);
        }

        return filtered;
    }

    private static bool MatchesSignalSearch(TelemetrySecuritySignal sig, string query)
    {
        if (sig.SignalCode.Contains(query, StringComparison.OrdinalIgnoreCase)
            || sig.Category.Contains(query, StringComparison.OrdinalIgnoreCase)
            || sig.Summary.Contains(query, StringComparison.OrdinalIgnoreCase)
            || (!string.IsNullOrWhiteSpace(sig.Detail) && sig.Detail.Contains(query, StringComparison.OrdinalIgnoreCase))
            || (!string.IsNullOrWhiteSpace(sig.ProcessName) && sig.ProcessName.Contains(query, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return sig.ProcessId > 0
            && sig.ProcessId.ToString(CultureInfo.InvariantCulture).Contains(query, StringComparison.OrdinalIgnoreCase);
    }

    private static int WriteSignalsOutput(
        CliContext ctx,
        string commandName,
        CliTelemetrySignalsDto dto,
        string header,
        string? truncationNote)
    {
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess(commandName, dto, CliJsonContext.Default.CliTelemetrySignalsDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < dto.Signals.Count; i++)
            {
                TelemetrySecuritySignal sig = dto.Signals[i];
                ctx.Output.Stdout.WriteLine(CliTextFormatter.SanitizeDisplay($"{sig.SignalCode} ({sig.Severity})"));
            }

            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine(CliTextFormatter.SanitizeDisplay(header));
        if (!string.IsNullOrWhiteSpace(truncationNote))
        {
            ctx.Output.Stdout.WriteLine(CliTextFormatter.SanitizeDisplay(truncationNote));
        }

        if (dto.Signals.Count == 0)
        {
            ctx.Output.Stdout.WriteLine("No security signals recorded.");
            return CliExitCodes.Success;
        }

        WriteSecuritySignalsTable(ctx.Output.Stdout, dto.Signals);
        return CliExitCodes.Success;
    }

    private static void WriteSecuritySignalsTable(
        TextWriter stdout,
        IReadOnlyList<TelemetrySecuritySignal> signals)
    {
        var rows = new List<string[]>(signals.Count);
        for (int i = 0; i < signals.Count; i++)
        {
            TelemetrySecuritySignal sig = signals[i];
            string proc = !string.IsNullOrWhiteSpace(sig.ProcessName)
                ? (sig.ProcessId > 0 ? $"{sig.ProcessName} ({sig.ProcessId})" : sig.ProcessName)
                : (sig.ProcessId > 0 ? $"PID {sig.ProcessId}" : "-");
            rows.Add(
            [
                sig.TimestampUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture),
                sig.Severity.ToString(),
                sig.TrustLevel == TelemetryTrustLevel.HostVerified ? "host" : "guest",
                sig.Score.ToString(CultureInfo.InvariantCulture),
                sig.SignalCode,
                proc,
                CliTextFormatter.Truncate(sig.Summary, 60),
            ]);
        }

        CliTextFormatter.WriteTable(
            stdout,
            ["TIME", "SEVERITY", "TRUST", "SCORE", "CODE", "PROCESS", "SUMMARY"],
            rows);
    }

    private static async Task<string> ResolveAnalysisModelProfileIdAsync(
        CliContext ctx,
        string rawModel,
        string commandName,
        CancellationToken cancellationToken)
    {
        bool requestsOffline = rawModel.Equals("offline", StringComparison.OrdinalIgnoreCase)
            || rawModel.Equals("builtin", StringComparison.OrdinalIgnoreCase)
            || rawModel.Equals("built-in", StringComparison.OrdinalIgnoreCase)
            || rawModel.Equals("none", StringComparison.OrdinalIgnoreCase);

        if (requestsOffline)
        {
            return BuiltInOfflineModelProfileId;
        }

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ListModelProfiles),
            commandName,
            cancellationToken).ConfigureAwait(false);

        if (!response.Success || response.ModelProfiles is null)
        {
            throw CliException.FromIpcResponse(response, "Failed to list configured AI model profiles.", commandName);
        }

        IReadOnlyList<ModelProfileSummaryDto> profiles = response.ModelProfiles.Profiles;

        var analysisProfiles = new List<ModelProfileSummaryDto>(profiles.Count);
        for (int i = 0; i < profiles.Count; i++)
        {
            if (profiles[i].Role == ModelRoleKind.AnalysisLlm)
            {
                analysisProfiles.Add(profiles[i]);
            }
        }

        for (int i = 0; i < analysisProfiles.Count; i++)
        {
            if (string.Equals(analysisProfiles[i].ProfileId, rawModel, StringComparison.OrdinalIgnoreCase))
            {
                return analysisProfiles[i].ProfileId;
            }
        }

        var matchedByName = new List<ModelProfileSummaryDto>();
        for (int i = 0; i < analysisProfiles.Count; i++)
        {
            if (string.Equals(analysisProfiles[i].DisplayName, rawModel, StringComparison.OrdinalIgnoreCase))
            {
                matchedByName.Add(analysisProfiles[i]);
            }
        }

        if (matchedByName.Count == 1)
        {
            return matchedByName[0].ProfileId;
        }

        if (matchedByName.Count > 1)
        {
            string candidates = string.Join(", ", matchedByName.Select(static p => $"{p.ProfileId} ({p.DisplayName})"));
            throw CliException.Usage(
                $"Report LLM name '{rawModel}' is ambiguous. Matching profiles: {candidates}.",
                hint: "Specify an exact profile ID with --model.",
                command: commandName);
        }

        var matchedByModelId = new List<ModelProfileSummaryDto>();
        for (int i = 0; i < analysisProfiles.Count; i++)
        {
            if (string.Equals(analysisProfiles[i].ModelId, rawModel, StringComparison.OrdinalIgnoreCase))
            {
                matchedByModelId.Add(analysisProfiles[i]);
            }
        }

        if (matchedByModelId.Count == 1)
        {
            return matchedByModelId[0].ProfileId;
        }

        if (matchedByModelId.Count > 1)
        {
            string candidates = string.Join(", ", matchedByModelId.Select(static p => $"{p.ProfileId} ({p.DisplayName})"));
            throw CliException.Usage(
                $"Report LLM identifier '{rawModel}' is ambiguous. Matching profiles: {candidates}.",
                hint: "Specify an exact profile ID with --model.",
                command: commandName);
        }

        for (int i = 0; i < profiles.Count; i++)
        {
            ModelProfileSummaryDto p = profiles[i];
            if (p.Role != ModelRoleKind.AnalysisLlm
                && (string.Equals(p.ProfileId, rawModel, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(p.DisplayName, rawModel, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(p.ModelId, rawModel, StringComparison.OrdinalIgnoreCase)))
            {
                throw CliException.Usage(
                    $"Model profile '{rawModel}' is configured for live decision scoring, not report analysis.",
                    hint: "Select a report LLM profile or pass '--model offline' for the built-in deterministic summary.",
                    command: commandName);
            }
        }

        throw CliException.NotFound(
            $"Report LLM profile '{rawModel}' was not found.",
            hint: "Add a report LLM in Settings or pass '--model offline' for the built-in deterministic summary.",
            command: commandName);
    }

    private static async Task<IReadOnlyList<DetectionFindingDto>?> TryFetchAnalysisFindingsBestEffortAsync(
        CliContext ctx,
        string sandboxId,
        int bootSeq,
        string commandName,
        CancellationToken cancellationToken)
    {
        try
        {
            IpcResponse analysisResponse = await ctx.Ipc.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.GetDetectionAnalysis,
                    SandboxId: sandboxId,
                    DetectionAnalysis: new DetectionAnalysisRequest(sandboxId, BootSeq: bootSeq)),
                commandName,
                cancellationToken,
                defaultTimeout: TimeSpan.FromSeconds(5),
                allowUacRetry: false,
                ignoreGlobalTimeoutOverride: true).ConfigureAwait(false);

            if (analysisResponse.Success && analysisResponse.DetectionAnalysis is not null)
            {
                return analysisResponse.DetectionAnalysis.Findings;
            }
        }
        catch (CliException)
        {
            // Findings enrichment is best-effort for human report rendering.
        }

        return null;
    }

    private static void WriteHumanAnalysis(TextWriter stdout, DetectionAnalysisResponse analysis)
    {
        string scoreText = analysis.CurrentSafetyScore.HasValue
            ? string.Create(CultureInfo.InvariantCulture, $"{analysis.CurrentSafetyScore.Value}/100")
            : "N/A";
        string lowestText = analysis.LowestSafetyScore.HasValue
            ? string.Create(
                CultureInfo.InvariantCulture,
                $"{analysis.LowestSafetyScore.Value}/100 (at {FormatElapsedMmSs(analysis.LowestSafetyScoreElapsedSec)})")
            : "N/A";

        string modelDisplay = string.IsNullOrWhiteSpace(analysis.ActiveDecisionModelName)
            ? (analysis.IsUsingOfflineBaseline ? "Built-in Offline Baseline" : "Live Decision Model")
            : analysis.ActiveDecisionModelName.Trim();
        string decisionModelLine = analysis.IsUsingOfflineBaseline
            ? $"{modelDisplay} (offline baseline)"
            : string.Create(
                CultureInfo.InvariantCulture,
                $"{modelDisplay} (live decision model, calls: {analysis.DecisionCallsUsed}/{analysis.DecisionCallBudget})");

        var pairs = new List<(string Key, string Value)>
        {
            ("Sandbox", string.Create(CultureInfo.InvariantCulture, $"{analysis.SandboxId} (boot #{analysis.BootSeq})")),
            ("Safety Score", scoreText),
            ("Lowest Score", lowestText),
            ("Verdict", analysis.Verdict.ToString()),
        };

        if (analysis.HardCeiling < 100)
        {
            pairs.Add(("Hard Ceiling", string.Create(CultureInfo.InvariantCulture, $"{analysis.HardCeiling}/100")));
        }

        pairs.Add(("Active Runtime", FormatElapsedMmSs(analysis.ActiveElapsedSec)));
        pairs.Add(("Decision Model", decisionModelLine));
        pairs.Add(("Findings", analysis.Findings.Count.ToString(CultureInfo.InvariantCulture)));

        CliTextFormatter.WriteKeyValues(stdout, pairs);

        if (analysis.IsLegacyUnscored)
        {
            stdout.WriteLine("Notice: Legacy sandbox session predates behavior detection scoring.");
        }
        else if (!analysis.HasData)
        {
            stdout.WriteLine("No behavior detection analysis data recorded yet for this sandbox.");
        }

        if (analysis.HasCoverageGap)
        {
            string reason = CliTextFormatter.SanitizeDisplay(analysis.CoverageGapReason);
            string notice = string.IsNullOrWhiteSpace(reason)
                ? "Notice: Telemetry coverage gap detected. Some high-volume events may be incomplete."
                : $"Notice: Telemetry coverage gap detected ({reason}). Some high-volume events may be incomplete.";
            stdout.WriteLine(notice);
        }

        if (analysis.BenignRadarAxes.Count > 0 || analysis.MaliciousRadarAxes.Count > 0)
        {
            stdout.WriteLine();
            stdout.WriteLine("Behavior Radar (0-100):");
            int rowCount = Math.Max(analysis.BenignRadarAxes.Count, analysis.MaliciousRadarAxes.Count);
            var radarRows = new List<string[]>(rowCount);
            for (int i = 0; i < rowCount; i++)
            {
                string benignAxis = i < analysis.BenignRadarAxes.Count
                    ? FormatRadarAxisLabel(analysis.BenignRadarAxes[i].AxisKey)
                    : string.Empty;
                string benignScore = i < analysis.BenignRadarAxes.Count
                    ? analysis.BenignRadarAxes[i].Score.ToString(CultureInfo.InvariantCulture)
                    : string.Empty;

                string maliciousAxis = i < analysis.MaliciousRadarAxes.Count
                    ? FormatRadarAxisLabel(analysis.MaliciousRadarAxes[i].AxisKey)
                    : string.Empty;
                string maliciousScore = string.Empty;
                if (i < analysis.MaliciousRadarAxes.Count)
                {
                    DetectionRadarAxisDto mal = analysis.MaliciousRadarAxes[i];
                    maliciousScore = mal.IsStrongFloorActive
                        ? string.Create(CultureInfo.InvariantCulture, $"{mal.Score} [strong]")
                        : mal.Score.ToString(CultureInfo.InvariantCulture);
                }

                radarRows.Add([benignAxis, benignScore, maliciousAxis, maliciousScore]);
            }

            CliTextFormatter.WriteTable(
                stdout,
                ["BENIGN AXIS", "SCORE", "MALICIOUS AXIS", "SCORE"],
                radarRows);
        }

        if (analysis.AttckHits.Count > 0)
        {
            stdout.WriteLine();
            stdout.WriteLine(string.Create(CultureInfo.InvariantCulture, $"MITRE ATT&CK Hits ({analysis.AttckHits.Count}):"));
            var attckRows = new List<string[]>(analysis.AttckHits.Count);
            for (int i = 0; i < analysis.AttckHits.Count; i++)
            {
                DetectionAttckHitDto hit = analysis.AttckHits[i];
                attckRows.Add(
                [
                    hit.TechniqueId,
                    string.IsNullOrWhiteSpace(hit.Tactic) ? "-" : hit.Tactic,
                    hit.MaxSeverity.ToString(),
                    hit.FindingCount.ToString(CultureInfo.InvariantCulture),
                ]);
            }

            CliTextFormatter.WriteTable(
                stdout,
                ["TECHNIQUE", "TACTIC", "MAX SEVERITY", "FINDINGS"],
                attckRows);
        }
        else if (analysis.HasData)
        {
            stdout.WriteLine();
            stdout.WriteLine("MITRE ATT&CK Hits: none");
        }

        if (analysis.Slices.Count > 0)
        {
            List<DetectionSliceDto> keySlices = SelectKeyTimelineSlices(analysis.Slices, MaxTimelineDisplayRows);
            string startElapsed = FormatElapsedMmSs(analysis.Slices[0].ActiveElapsedSec);
            string endElapsed = FormatElapsedMmSs(analysis.Slices[^1].ActiveElapsedSec);

            stdout.WriteLine();
            stdout.WriteLine(string.Create(
                CultureInfo.InvariantCulture,
                $"Score Timeline ({startElapsed}..{endElapsed}, {keySlices.Count} key point(s) of {analysis.Slices.Count} slices):"));

            var sliceRows = new List<string[]>(keySlices.Count);
            for (int i = 0; i < keySlices.Count; i++)
            {
                DetectionSliceDto slice = keySlices[i];
                string deltaText = slice.SafetyDelta > 0
                    ? string.Create(CultureInfo.InvariantCulture, $"+{slice.SafetyDelta}")
                    : slice.SafetyDelta.ToString(CultureInfo.InvariantCulture);
                sliceRows.Add(
                [
                    FormatElapsedMmSs(slice.ActiveElapsedSec),
                    slice.SafetyScore.ToString(CultureInfo.InvariantCulture),
                    deltaText,
                    FormatSliceSource(slice.Source),
                    FormatSliceNotes(slice),
                ]);
            }

            CliTextFormatter.WriteTable(
                stdout,
                ["ELAPSED", "SCORE", "DELTA", "SOURCE", "DRIVERS / NOTES"],
                sliceRows);
        }
    }

    private static void WriteHumanReport(
        TextWriter stdout,
        DetectionReportResponse reportResponse,
        IReadOnlyList<DetectionFindingDto>? findings)
    {
        if (!reportResponse.HasReport || reportResponse.LatestReport is null)
        {
            if (reportResponse.IsGenerationInProgress)
            {
                stdout.WriteLine($"Detection report generation is currently in progress for sandbox {CliTextFormatter.SanitizeDisplay(reportResponse.SandboxId)}.");
                return;
            }

            stdout.WriteLine($"No detection report is available yet for sandbox {CliTextFormatter.SanitizeDisplay(reportResponse.SandboxId)}.");
            if (reportResponse.CanGenerateInterim)
            {
                stdout.WriteLine($"Run 'sandvisor telemetry report {CliTextFormatter.SanitizeDisplay(reportResponse.SandboxId)} --generate' to generate an interim report.");
            }
            else if (reportResponse.CooldownRemainingSeconds > 0)
            {
                stdout.WriteLine(string.Create(
                    CultureInfo.InvariantCulture,
                    $"Interim report generation is on cooldown ({reportResponse.CooldownRemainingSeconds}s remaining)."));
            }

            return;
        }

        DetectionReportDto report = reportResponse.LatestReport;
        DetectionReportKpiDto kpi = report.Kpi;

        string reportKindLabel = FormatReportKind(report.ReportKind);
        if (report.IsStaleAfterOfflineScan)
        {
            reportKindLabel += " (stale after offline scan)";
        }

        string modelLabel = string.IsNullOrWhiteSpace(report.ModelDisplayName)
            ? "Built-in Deterministic Summary"
            : report.ModelDisplayName.Trim();
        if (report.IsDeterministicFallback)
        {
            modelLabel += " (deterministic fallback)";
        }

        var pairs = new List<(string Key, string Value)>
        {
            ("Sandbox", string.Create(CultureInfo.InvariantCulture, $"{reportResponse.SandboxId} (boot #{report.BootSeq})")),
            ("Report", reportKindLabel),
            ("Generated", CliTextFormatter.FormatTimestamp(report.GeneratedUtc)),
            ("Model", modelLabel),
        };

        if (!string.IsNullOrWhiteSpace(report.FallbackReason))
        {
            pairs.Add(("Fallback Reason", report.FallbackReason));
        }

        pairs.Add(("Verdict", report.Verdict.ToString()));
        pairs.Add(("FinalScore", string.Create(CultureInfo.InvariantCulture, $"{kpi.FinalSafetyScore}/100")));
        pairs.Add((
            "LowestScore",
            string.Create(
                CultureInfo.InvariantCulture,
                $"{kpi.LowestSafetyScore}/100 (at {FormatElapsedMmSs(kpi.LowestSafetyScoreElapsedSec)})")));
        pairs.Add(("Active Runtime", FormatElapsedMmSs(kpi.ActiveElapsedSec)));
        pairs.Add((
            "Findings",
            string.Create(
                CultureInfo.InvariantCulture,
                $"{kpi.FindingCount} ({kpi.HighCriticalFindingCount} high/critical)")));
        pairs.Add(("ATT&CK", string.Create(CultureInfo.InvariantCulture, $"{kpi.AttckTechniqueCount} technique(s)")));
        pairs.Add((
            "Artifacts",
            string.Create(
                CultureInfo.InvariantCulture,
                $"{kpi.ArtifactCount} (offline scan: {(kpi.HasOfflineScan ? "yes" : "no")})")));
        pairs.Add(("Processes", kpi.ProcessCount.ToString(CultureInfo.InvariantCulture)));
        pairs.Add(("Blocked Network", kpi.BlockedNetworkCount.ToString(CultureInfo.InvariantCulture)));
        pairs.Add(("Persistence", kpi.PersistenceCount.ToString(CultureInfo.InvariantCulture)));
        if (kpi.IsForensicHold)
        {
            pairs.Add(("Forensic Hold", "active"));
        }

        CliTextFormatter.WriteKeyValues(stdout, pairs);

        var paragraphs = new List<string>();
        bool hasSections = report.Sections is { Count: > 0 };
        if (!string.IsNullOrWhiteSpace(report.ExecutiveSummary))
        {
            paragraphs.Add(report.ExecutiveSummary.Trim());
        }

        if (!hasSections && report.SummaryParagraphs is { Count: > 0 })
        {
            for (int i = 0; i < report.SummaryParagraphs.Count; i++)
            {
                string para = report.SummaryParagraphs[i]?.Trim() ?? string.Empty;
                if (para.Length == 0)
                {
                    continue;
                }

                if (paragraphs.Count > 0 && string.Equals(paragraphs[0], para, StringComparison.Ordinal))
                {
                    continue;
                }

                paragraphs.Add(para);
            }
        }
        else if (hasSections
            && paragraphs.Count == 0
            && report.SummaryParagraphs is { Count: > 0 }
            && !string.IsNullOrWhiteSpace(report.SummaryParagraphs[0]))
        {
            paragraphs.Add(report.SummaryParagraphs[0].Trim());
        }

        if (paragraphs.Count > 0)
        {
            stdout.WriteLine();
            stdout.WriteLine("Summary:");
            for (int i = 0; i < paragraphs.Count; i++)
            {
                if (i > 0)
                {
                    stdout.WriteLine();
                }

                stdout.WriteLine(DiagnosticExceptionFormatter.SanitizeTerminalAndDisplayText(paragraphs[i], preserveNewLines: true));
            }
        }

        if (report.Sections is { Count: > 0 })
        {
            for (int i = 0; i < report.Sections.Count; i++)
            {
                DetectionReportSectionDto section = report.Sections[i];
                if (string.IsNullOrWhiteSpace(section.Heading) && string.IsNullOrWhiteSpace(section.Body))
                {
                    continue;
                }

                stdout.WriteLine();
                if (!string.IsNullOrWhiteSpace(section.Heading))
                {
                    stdout.WriteLine($"{CliTextFormatter.SanitizeDisplay(section.Heading)}:");
                }

                if (!string.IsNullOrWhiteSpace(section.Body))
                {
                    stdout.WriteLine(DiagnosticExceptionFormatter.SanitizeTerminalAndDisplayText(section.Body, preserveNewLines: true));
                }

                if (section.CitedFindingIds is { Count: > 0 })
                {
                    stdout.WriteLine($"  Cited Findings: {CliTextFormatter.SanitizeDisplay(string.Join(", ", section.CitedFindingIds))}");
                }
            }
        }

        WriteHumanReportFindings(stdout, reportResponse.SandboxId, report, findings);

        if (report.RecommendedActions is { Count: > 0 })
        {
            stdout.WriteLine();
            stdout.WriteLine("Recommended Actions:");
            for (int i = 0; i < report.RecommendedActions.Count; i++)
            {
                string action = CliTextFormatter.SanitizeDisplay(report.RecommendedActions[i]);
                if (!string.IsNullOrWhiteSpace(action))
                {
                    stdout.WriteLine($"  - {action}");
                }
            }
        }
    }

    private static void WriteHumanReportFindings(
        TextWriter stdout,
        string sandboxId,
        DetectionReportDto report,
        IReadOnlyList<DetectionFindingDto>? findings)
    {
        if (findings is { Count: > 0 })
        {
            var citedSet = new HashSet<string>(report.CitedFindingIds ?? [], StringComparer.Ordinal);
            var countsByLayer = new Dictionary<AstaRuleLayer, int>
            {
                [AstaRuleLayer.Specific] = 0,
                [AstaRuleLayer.ApiHook] = 0,
                [AstaRuleLayer.Generic] = 0,
                [AstaRuleLayer.Custom] = 0,
            };

            var actionable = new List<DetectionFindingDto>(findings.Count);
            for (int i = 0; i < findings.Count; i++)
            {
                DetectionFindingDto f = findings[i];
                if (f.Severity == TelemetrySignalSeverity.Info && !citedSet.Contains(f.FindingId))
                {
                    continue;
                }

                actionable.Add(f);
                countsByLayer[f.Layer] = countsByLayer.GetValueOrDefault(f.Layer) + 1;
            }

            if (actionable.Count == 0)
            {
                for (int i = 0; i < findings.Count; i++)
                {
                    DetectionFindingDto f = findings[i];
                    actionable.Add(f);
                    countsByLayer[f.Layer] = countsByLayer.GetValueOrDefault(f.Layer) + 1;
                }
            }

            var groupedRows = new List<string[]>(Math.Min(actionable.Count, MaxReportFindingsDisplayRows));
            for (int layerIndex = 0; layerIndex < s_reportLayerOrder.Length && groupedRows.Count < MaxReportFindingsDisplayRows; layerIndex++)
            {
                AstaRuleLayer layer = s_reportLayerOrder[layerIndex];
                var layerItems = new List<DetectionFindingDto>();
                for (int i = 0; i < actionable.Count; i++)
                {
                    if (actionable[i].Layer == layer)
                    {
                        layerItems.Add(actionable[i]);
                    }
                }

                layerItems.Sort((a, b) =>
                {
                    int citedCmp = citedSet.Contains(b.FindingId).CompareTo(citedSet.Contains(a.FindingId));
                    if (citedCmp != 0)
                    {
                        return citedCmp;
                    }

                    int sevCmp = b.Severity.CompareTo(a.Severity);
                    if (sevCmp != 0)
                    {
                        return sevCmp;
                    }

                    int trustCmp = a.TrustLevel.CompareTo(b.TrustLevel);
                    if (trustCmp != 0)
                    {
                        return trustCmp;
                    }

                    return b.Occurrences.CompareTo(a.Occurrences);
                });

                for (int i = 0; i < layerItems.Count && groupedRows.Count < MaxReportFindingsDisplayRows; i++)
                {
                    DetectionFindingDto f = layerItems[i];
                    string actor = !string.IsNullOrWhiteSpace(f.LeadActor)
                        ? (f.LeadPid > 0 ? $"{f.LeadActor} ({f.LeadPid})" : f.LeadActor)
                        : (f.LeadPid > 0 ? $"PID {f.LeadPid}" : "-");
                    string title = citedSet.Contains(f.FindingId) ? $"* {f.Title}" : f.Title;
                    groupedRows.Add(
                    [
                        FormatRuleLayer(f.Layer),
                        f.Severity.ToString(),
                        f.TrustLevel == TelemetryTrustLevel.HostVerified ? "host" : "guest",
                        f.RuleId,
                        actor,
                        f.Occurrences.ToString(CultureInfo.InvariantCulture),
                        CliTextFormatter.Truncate(title, 52),
                    ]);
                }
            }

            stdout.WriteLine();
            stdout.WriteLine(string.Create(
                CultureInfo.InvariantCulture,
                $"Key Findings by Rule Layer (Specific: {countsByLayer[AstaRuleLayer.Specific]}, ApiHook: {countsByLayer[AstaRuleLayer.ApiHook]}, Generic: {countsByLayer[AstaRuleLayer.Generic]}, Custom: {countsByLayer[AstaRuleLayer.Custom]}):"));
            CliTextFormatter.WriteTable(
                stdout,
                ["LAYER", "SEVERITY", "TRUST", "RULE", "ACTOR", "OCC", "TITLE"],
                groupedRows);

            if (actionable.Count > groupedRows.Count)
            {
                stdout.WriteLine(string.Create(
                    CultureInfo.InvariantCulture,
                    $"  (+{actionable.Count - groupedRows.Count} additional finding(s); run 'sandvisor telemetry analysis {CliTextFormatter.SanitizeDisplay(sandboxId)}' or pass --json for full details)"));
            }

            return;
        }

        if (report.CitedFindingIds is { Count: > 0 })
        {
            stdout.WriteLine();
            stdout.WriteLine($"Cited Findings: {CliTextFormatter.SanitizeDisplay(string.Join(", ", report.CitedFindingIds))}");
        }
    }

    private static void WriteHumanRulePacksList(TextWriter stdout, ListRulePacksResponse response)
    {
        IReadOnlyList<RulePackInfo> packs = response.Packs;
        int enabledPacks = 0;
        int activeRules = 0;
        int totalRules = 0;
        int customPacks = 0;
        int customGraphRules = 0;

        for (int i = 0; i < packs.Count; i++)
        {
            RulePackInfo pack = packs[i];
            totalRules += pack.RuleCount;
            if (pack.IsEnabled)
            {
                enabledPacks++;
                activeRules += pack.RuleCount;
            }

            if (!pack.IsBuiltIn)
            {
                customPacks++;
                customGraphRules += pack.GraphRuleCount;
            }
        }

        stdout.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"Rule Packs: {packs.Count} ({enabledPacks} enabled, {activeRules}/{totalRules} active rules; custom packs: {customPacks}/{response.MaxCustomPacks}, custom graph rules: {customGraphRules}/{response.MaxTotalCustomGraphRules})"));

        if (packs.Count == 0)
        {
            stdout.WriteLine("No rule packs configured.");
            return;
        }

        WriteRulePacksTable(stdout, packs);
    }

    private static void WriteRulePacksTable(TextWriter stdout, IReadOnlyList<RulePackInfo> packs)
    {
        var rows = new List<string[]>(packs.Count);
        for (int i = 0; i < packs.Count; i++)
        {
            RulePackInfo pack = packs[i];
            int activeCount = pack.IsEnabled ? pack.RuleCount : 0;
            string rulesCell = pack.GraphRuleCount > 0
                ? string.Create(CultureInfo.InvariantCulture, $"{activeCount}/{pack.RuleCount} ({pack.GraphRuleCount} graph)")
                : string.Create(CultureInfo.InvariantCulture, $"{activeCount}/{pack.RuleCount}");
            string origin = pack.IsBuiltIn ? "built-in" : "custom";
            string statusCell = pack.IsEnabled ? $"enabled ({origin})" : $"disabled ({origin})";

            rows.Add(
            [
                pack.PackId,
                pack.Name,
                FormatRuleLayer(pack.Layer),
                rulesCell,
                statusCell,
            ]);
        }

        CliTextFormatter.WriteTable(
            stdout,
            ["PACK ID", "NAME", "LAYER", "ACTIVE/TOTAL RULES", "STATUS"],
            rows);
    }

    private static List<DetectionSliceDto> SelectKeyTimelineSlices(
        IReadOnlyList<DetectionSliceDto> slices,
        int maxRows)
    {
        if (slices.Count <= 2)
        {
            return [.. slices];
        }

        var selected = new List<DetectionSliceDto>(Math.Min(slices.Count, maxRows));
        for (int i = 0; i < slices.Count; i++)
        {
            DetectionSliceDto slice = slices[i];
            bool isEndpoint = i == 0 || i == slices.Count - 1;
            bool isSignificant = slice.SafetyDelta != 0
                || slice.Drivers is { Count: > 0 }
                || slice.IsPartial
                || !string.IsNullOrWhiteSpace(slice.GapReason);

            if (isEndpoint || isSignificant)
            {
                selected.Add(slice);
            }
        }

        if (selected.Count <= maxRows)
        {
            return selected;
        }

        DetectionSliceDto first = selected[0];
        DetectionSliceDto last = selected[^1];
        var middle = new List<DetectionSliceDto>(selected.Count - 2);
        for (int i = 1; i < selected.Count - 1; i++)
        {
            middle.Add(selected[i]);
        }

        middle.Sort(static (a, b) =>
        {
            int deltaCmp = Math.Abs(b.SafetyDelta).CompareTo(Math.Abs(a.SafetyDelta));
            if (deltaCmp != 0)
            {
                return deltaCmp;
            }

            int gapCmp = b.IsPartial.CompareTo(a.IsPartial);
            if (gapCmp != 0)
            {
                return gapCmp;
            }

            int driverCmp = (b.Drivers?.Count ?? 0).CompareTo(a.Drivers?.Count ?? 0);
            if (driverCmp != 0)
            {
                return driverCmp;
            }

            return a.SliceIndex.CompareTo(b.SliceIndex);
        });

        int keepMiddle = Math.Max(0, maxRows - 2);
        var reduced = new List<DetectionSliceDto>(keepMiddle + 2) { first };
        for (int i = 0; i < keepMiddle && i < middle.Count; i++)
        {
            reduced.Add(middle[i]);
        }

        reduced.Add(last);
        reduced.Sort(static (a, b) => a.SliceIndex.CompareTo(b.SliceIndex));
        return reduced;
    }

    private static string FormatElapsedMmSs(double seconds)
    {
        double clamped = double.IsFinite(seconds) && seconds > 0.0 ? seconds : 0.0;
        int totalSeconds = (int)Math.Round(clamped, MidpointRounding.AwayFromZero);
        int minutes = totalSeconds / 60;
        int remSeconds = totalSeconds % 60;
        return string.Create(CultureInfo.InvariantCulture, $"{minutes:D2}:{remSeconds:D2}");
    }

    private static string FormatRuleLayer(AstaRuleLayer layer) => layer switch
    {
        AstaRuleLayer.Generic => "Generic",
        AstaRuleLayer.ApiHook => "ApiHook",
        AstaRuleLayer.Specific => "Specific",
        AstaRuleLayer.Custom => "Custom",
        _ => layer.ToString(),
    };

    private static string FormatReportKind(DetectionReportKind kind) => kind switch
    {
        DetectionReportKind.Final => "Final",
        DetectionReportKind.ForensicHoldFinal => "Forensic Hold Final",
        DetectionReportKind.InterimSnapshot => "Interim Snapshot",
        _ => kind.ToString(),
    };

    private static string FormatRadarAxisLabel(string axisKey)
    {
        if (string.IsNullOrWhiteSpace(axisKey))
        {
            return "-";
        }

        return axisKey.Trim().ToLowerInvariant() switch
        {
            DetectionRadarAxes.Installer => "Installer",
            DetectionRadarAxes.Updater => "Updater",
            DetectionRadarAxes.Browser => "Browser",
            DetectionRadarAxes.Developer => "Developer",
            DetectionRadarAxes.Utility => "Utility",
            DetectionRadarAxes.Office => "Office",
            DetectionRadarAxes.Stealer => "Stealer",
            DetectionRadarAxes.Ransomware => "Ransomware",
            DetectionRadarAxes.Backdoor => "Backdoor",
            DetectionRadarAxes.Miner => "Miner",
            DetectionRadarAxes.Worm => "Worm",
            DetectionRadarAxes.Loader => "Loader",
            _ => CultureInfo.InvariantCulture.TextInfo.ToTitleCase(axisKey.Trim()),
        };
    }

    private static string FormatSliceSource(string? source)
    {
        if (string.IsNullOrWhiteSpace(source))
        {
            return "offline";
        }

        return source.Trim().ToLowerInvariant() switch
        {
            "offline" => "offline",
            "decision_model" => "model",
            "posterior_carry" => "model-carry",
            _ => CliTextFormatter.SanitizeDisplay(source),
        };
    }

    private static string FormatSliceNotes(DetectionSliceDto slice)
    {
        var sb = new StringBuilder();
        if (slice.IsPartial)
        {
            if (string.IsNullOrWhiteSpace(slice.GapReason))
            {
                sb.Append("[partial]");
            }
            else
            {
                sb.Append("[partial: ");
                sb.Append(CliTextFormatter.SanitizeDisplay(slice.GapReason));
                sb.Append(']');
            }
        }
        else if (!string.IsNullOrWhiteSpace(slice.GapReason))
        {
            sb.Append("[gap: ");
            sb.Append(CliTextFormatter.SanitizeDisplay(slice.GapReason));
            sb.Append(']');
        }

        if (slice.Drivers is { Count: > 0 })
        {
            int count = Math.Min(slice.Drivers.Count, 2);
            for (int i = 0; i < count; i++)
            {
                DetectionSliceDriverDto driver = slice.Drivers[i];
                if (sb.Length > 0)
                {
                    sb.Append("; ");
                }

                string label = !string.IsNullOrWhiteSpace(driver.Title) ? driver.Title : driver.RuleId;
                sb.Append('[');
                sb.Append(FormatRuleLayer(driver.Layer));
                sb.Append("] ");
                sb.Append(CliTextFormatter.SanitizeDisplay(label));
                sb.Append(" (");
                sb.Append(driver.Severity.ToString());
                sb.Append(')');
            }

            if (slice.Drivers.Count > count)
            {
                sb.Append(string.Create(CultureInfo.InvariantCulture, $" (+{slice.Drivers.Count - count} more)"));
            }
        }

        return sb.Length == 0 ? "-" : CliTextFormatter.Truncate(sb.ToString(), 64);
    }

    private static CliException UnknownSubcommand(string sub) =>
        CliArgumentParser.UnknownSubcommand("telemetry", sub, s_subcommands);
}
