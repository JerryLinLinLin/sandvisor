using System.Globalization;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Models;

namespace Sandvisor.Cli.Commands;

internal static class TelemetryCommand
{
    private static readonly string[] s_subcommands = ["summary", "query", "events", "scan", "extract", "dump-memory"];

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
            "summary" => await HandleSummaryAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "query" => await HandleQueryAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "events" => await HandleEventsAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "scan" => await HandleScanAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "extract" => await HandleExtractAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "dump-memory" => await HandleDumpMemoryAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            _ => throw UnknownSubcommand(sub),
        };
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
                "Usage: sandvisor-cli telemetry summary <sandbox-id-or-name> [--include-graph] [--include-icons]",
                command: "telemetry summary");
        }

        string sandboxId = await ResourceResolver.ResolveSandboxIdForDirectCommandAsync(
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
            ProcessIconsBase64: includeIcons ? s.ProcessIconsBase64 : null);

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
            ("Running", s.IsRunning ? "yes" : "no"),
            ("Monitoring", s.IsMonitoringEnabled ? "enabled" : "disabled"),
            ("Agent Health", s.AgentHealth.ToString()),
            ("Last Sequence", s.LastSequence.ToString(CultureInfo.InvariantCulture)),
            ("Processes", s.ProcessCount.ToString(CultureInfo.InvariantCulture)),
            ("Artifacts", s.ArtifactCount.ToString(CultureInfo.InvariantCulture)),
            ("File Events", s.FileCount.ToString(CultureInfo.InvariantCulture)),
            ("Registry Events", s.RegistryCount.ToString(CultureInfo.InvariantCulture)),
            ("Network Events", s.NetworkCount.ToString(CultureInfo.InvariantCulture)),
            ("Extractable", s.HasExtractableArtifacts ? "yes" : "no"),
            ("Offline Scan", s.HasOfflineScan ? CliTextFormatter.FormatTimestamp(s.LastOfflineScanUtc) : (s.CanOfflineScan ? "available" : "unavailable")),
            ("Database Size", CliTextFormatter.FormatBytes(s.DatabaseSizeBytes)),
        ]);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleQueryAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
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

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "telemetry query");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage(
                "Usage: sandvisor-cli telemetry query <sandbox-id-or-name> --tab <processes|artifacts|files|registry|network> [options]",
                command: "telemetry query");
        }

        string? rawTab = parsed.GetValue("tab");
        if (string.IsNullOrWhiteSpace(rawTab))
        {
            throw CliException.Usage(
                "Option '--tab' is required. Valid tabs: processes, artifacts, files, registry, network.",
                command: "telemetry query");
        }

        TelemetryPageTab tab = ParseTab(rawTab);
        int maxPageSize = tab == TelemetryPageTab.ProcessTree ? 500 : 200;
        int page = parsed.GetInt("page", 1, 1_000_000, "telemetry query") ?? 1;
        int pageSize = parsed.GetInt("page-size", 1, maxPageSize, "telemetry query") ?? 50;

        TelemetryFilterLogic logic = ParseFilterLogic(parsed.GetValue("logic"));
        IReadOnlyList<string> rawFilters = parsed.GetValues("filter");
        TelemetryFilterGroup? filterGroup = null;
        if (rawFilters.Count > 0)
        {
            var conditions = new List<TelemetryFilterCondition>(rawFilters.Count);
            for (int i = 0; i < rawFilters.Count; i++)
            {
                conditions.Add(ParseFilterCondition(rawFilters[i], tab));
            }

            filterGroup = new TelemetryFilterGroup(logic, conditions);
        }

        string? rawSort = parsed.GetValue("sort");
        string? sortColumn = rawSort is not null ? ValidateAndMapSortColumn(rawSort, tab) : null;
        bool includeIcons = parsed.HasFlag("include-icons");

        string sandboxId = await ResourceResolver.ResolveSandboxIdForDirectCommandAsync(
            parsed.Positionals[0],
            ctx.Ipc,
            "telemetry query",
            cancellationToken).ConfigureAwait(false);

        var query = new TelemetryPageQueryRequest(
            SandboxId: sandboxId,
            Tab: tab,
            Page: page,
            PageSize: pageSize,
            SearchText: parsed.GetValue("search"),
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
            "telemetry query",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success || response.TelemetryPage is null)
        {
            throw CliException.FromIpcResponse(response, $"Failed to query telemetry page for '{sandboxId}'.", "telemetry query");
        }

        TelemetryPageResponse pageResp = includeIcons
            ? response.TelemetryPage
            : response.TelemetryPage with { ProcessIconsBase64 = null };

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("telemetry query", pageResp, CliJsonContext.Default.TelemetryPageResponse);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            WriteQuietPageRows(ctx.Output.Stdout, pageResp);
            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"Sandbox {pageResp.SandboxId} | Tab: {pageResp.Tab} | Page {pageResp.Page}/{Math.Max(1, pageResp.TotalPages)} | Total: {pageResp.TotalCount}"));
        WriteHumanPageTable(ctx.Output.Stdout, pageResp);
        return CliExitCodes.Success;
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
                "Usage: sandvisor-cli telemetry events <sandbox-id-or-name> [--after-seq <n>] [--include-icons]",
                command: "telemetry events");
        }

        long? afterSeq = parsed.GetLong("after-seq", 0, long.MaxValue, "telemetry events");
        bool includeIcons = parsed.HasFlag("include-icons");

        string sandboxId = await ResourceResolver.ResolveSandboxIdForDirectCommandAsync(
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
                "Usage: sandvisor-cli telemetry scan <sandbox-id-or-name>",
                command: "telemetry scan");
        }

        string sandboxId = await ResourceResolver.ResolveSandboxIdForDirectCommandAsync(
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

        return WriteEventsSnapshot(ctx, response.Telemetry, includeIcons: false, "telemetry scan");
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
                "Usage: sandvisor-cli telemetry extract <sandbox-id-or-name> [--path <guest-path>...] [-o|--output <zip-path>]",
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

        string sandboxId = await ResourceResolver.ResolveSandboxIdForDirectCommandAsync(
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

        var dto = new CliArtifactExtractDto(sandboxId, response.ExtractedArtifactPath);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("telemetry extract", dto, CliJsonContext.Default.CliArtifactExtractDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(response.ExtractedArtifactPath);
            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine($"Extracted artifacts to: {response.ExtractedArtifactPath}");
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
                "Usage: sandvisor-cli telemetry dump-memory <sandbox-id-or-name> --pid <guest-pid> [-o|--output <dmp-path>]",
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

    private static int WriteEventsSnapshot(
        CliContext ctx,
        SandboxTelemetrySnapshot snapshot,
        bool includeIcons,
        string commandContext)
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
            ProcessIconsBase64: includeIcons ? snapshot.ProcessIconsBase64 : null);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess(commandContext, dto, CliJsonContext.Default.CliTelemetryEventsDto);
            return CliExitCodes.Success;
        }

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
        _ => throw CliException.Usage(
            $"Invalid --tab value '{raw}'. Valid tabs: processes, artifacts, files, registry, network.",
            command: "telemetry query"),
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

            default:
                stdout.WriteLine("No records found.");
                break;
        }
    }

    private static CliException UnknownSubcommand(string sub)
    {
        string? suggestion = CliArgumentParser.SuggestClosest(sub, s_subcommands);
        string hint = suggestion is not null
            ? $"Did you mean 'sandvisor-cli telemetry {suggestion}'? Valid subcommands: {string.Join(", ", s_subcommands)}."
            : $"Valid subcommands: {string.Join(", ", s_subcommands)}.";
        return CliException.Usage($"Unknown 'telemetry' subcommand '{sub}'.", hint: hint, command: "telemetry");
    }
}
