using System.Globalization;
using System.Text.Json;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;

namespace Sandvisor.Cli.Commands;

internal sealed record PacketObservation(
    int PacketNumber, DateTimeOffset TimestampUtc, int NanosecondRemainder, string Protocol, bool? Outbound, int PayloadBytes,
    bool TlsRecordObserved, FlowAttribution Attribution, int? CandidatePid, string? CandidateStartKey);

internal sealed record NetworkInspectionReport(
    bool Partial, bool HasProcessEvidence, bool EveEnabled, IReadOnlyList<PacketObservation> Packets,
    SuricataEveResult Eve, IReadOnlyList<DetectionFindingDto> Findings);

/// <summary>
/// Performs a local, opt-in replay without a privileged service or a model connection.
/// Imported alerts have no authority to change a sandbox's persisted findings or score.
/// </summary>
internal static class NetworkInspectionCommand
{
    private const string Command = "telemetry inspect-network";
    // Allow for the service's 12 MiB snapshot budget plus the CLI envelope.
    private const int MaxEventsBytes = 16 * 1024 * 1024;

    public static async Task<int> ExecuteAsync(CliContext ctx, string[] args, CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args,
            [new("guest-ip", ExpectsValue: true), new("eve", ExpectsValue: true),
             new("events", ExpectsValue: true), new("same-boot"), new("loss")], Command);
        string? evePath = parsed.GetValue("eve");
        string? eventsPath = parsed.GetValue("events");
        string? guest = parsed.GetValue("guest-ip");
        if (parsed.Positionals.Count != 1 || !NetworkCapture.IsValidGuestAddress(guest)
            || (eventsPath is not null) != parsed.HasFlag("same-boot"))
        {
            throw CliException.Usage(
                "Supply a PCAP file and --guest-ip. Use --events with --same-boot only for one boot with aligned clocks.",
                command: Command);
        }

        NetworkInspectionReport report;
        try
        {
            byte[] pcap = await ReadAsync(parsed.Positionals[0], NetworkCapture.MaxCaptureBytes, cancellationToken)
                .ConfigureAwait(false);
            byte[] eve = evePath is null ? [] : await ReadAsync(evePath, SuricataEveImporter.MaxEveBytes, cancellationToken)
                .ConfigureAwait(false);
            (TelemetryNetworkEvent[] events, NetworkLocalEndpoint[] local, bool incomplete) = eventsPath is null
                ? ([], [], false)
                : ReadEvents(await ReadAsync(eventsPath, MaxEventsBytes, cancellationToken).ConfigureAwait(false));
            report = Inspect(pcap, guest, events, local, parsed.HasFlag("loss"), incomplete, evePath is not null, eve);
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException
            or InvalidDataException or ArgumentException or NotSupportedException)
        {
            throw CliException.Usage("Cannot read the bounded PCAP, event or EVE input. Check format, size and access.",
                command: Command);
        }

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess(Command, report, CliJsonContext.Default.NetworkInspectionReport);
        }
        else if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(report.Findings.Count.ToString(CultureInfo.InvariantCulture));
        }
        else
        {
            ctx.Output.Stdout.WriteLine(string.Create(CultureInfo.InvariantCulture,
                $"Offline replay | packets {report.Packets.Count} | alerts {report.Findings.Count} | partial {report.Partial} | EVE enabled {report.EveEnabled}"));
            foreach (DetectionFindingDto finding in report.Findings)
            {
                ctx.Output.Stdout.WriteLine($"{finding.RuleId}  {finding.Detail}");
            }

            ctx.Output.Stdout.WriteLine("Unverified sensor output. Use --json for packet associations and rejected rows.");
        }

        return CliExitCodes.Success;
    }

    private static NetworkInspectionReport Inspect(byte[] pcap, string guest, TelemetryNetworkEvent[] events,
        NetworkLocalEndpoint[] local, bool loss, bool incomplete, bool enabled, byte[] eve)
    {
        NetworkCaptureResult capture = NetworkCapture.Parse(pcap, loss);
        if (capture.Packets.Count == 0 && capture.IsPartial)
        {
            throw new InvalidDataException("No readable packet in incomplete capture.");
        }

        IReadOnlyList<CorrelatedPacket> linked = NetworkCapture.Correlate(capture, guest, events, local, loss || incomplete);
        SuricataEveResult imported = SuricataEveImporter.Import(enabled, eve, capture);
        var packets = new List<PacketObservation>(linked.Count);
        bool partial = incomplete || capture.IsPartial || imported.Invalid > 0 || imported.Truncated
            || imported.Ambiguous > 0 || imported.Unmatched > 0;
        foreach (CorrelatedPacket item in linked)
        {
            CapturedPacket packet = item.Packet;
            partial |= item.Attribution == FlowAttribution.Incomplete;
            packets.Add(new(packet.PacketNumber, packet.TimestampUtc, packet.NanosecondRemainder, packet.Protocol, item.IsOutbound,
                packet.PayloadBytes, packet.IsTls, item.Attribution,
                item.CandidateProcessId > 0 ? item.CandidateProcessId : null,
                item.CandidateStartKey == 0 ? null : item.CandidateStartKey.ToString(CultureInfo.InvariantCulture)));
        }

        var findings = new List<DetectionFindingDto>(imported.Alerts.Count);
        foreach (SuricataAlert alert in imported.Alerts)
        {
            PacketObservation packet = packets[alert.PacketIndex];
            string rule = FormattableString.Invariant($"Suricata.{alert.GeneratorId}.{alert.SignatureId}");
            string id = FormattableString.Invariant($"{rule}.{packet.PacketNumber}");
            // The reporting frame can be later than the triggering frame. Never turn a candidate
            // process into the owner of a rule match. Boot zero means offline, outside the store.
            findings.Add(new(id, 0, AstaRuleLayer.Custom, rule, rule, string.Empty,
                TelemetrySignalSeverity.Info, TelemetryTrustLevel.GuestReported, "External network alert",
                FormattableString.Invariant($"Report frame {packet.PacketNumber}, {packet.Protocol}, association {packet.Attribution}, revision {alert.Revision}"),
                [], 1, alert.Timestamp, alert.Timestamp, null, 0));
        }

        return new(partial, events.Length != 0, enabled, packets, imported, findings);
    }

    private static (TelemetryNetworkEvent[], NetworkLocalEndpoint[], bool) ReadEvents(byte[] data)
    {
        using JsonDocument document = JsonDocument.Parse(data, new JsonDocumentOptions
        {
            AllowDuplicateProperties = false,
            MaxDepth = 16,
        });
        JsonElement root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new JsonException();
        }

        bool export = root.TryGetProperty("data", out JsonElement envelope);
        if (export)
        {
            root = envelope;
        }

        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("network", out JsonElement rows)
            || rows.ValueKind != JsonValueKind.Array || rows.GetArrayLength() > NetworkCapture.MaxNetworkEvents)
        {
            throw new JsonException();
        }

        foreach (JsonElement row in rows.EnumerateArray())
        {
            if (row.ValueKind != JsonValueKind.Object || !row.TryGetProperty("source", out _)
                || !row.TryGetProperty("isBlocked", out _) || !row.TryGetProperty("timestampUtc", out JsonElement time)
                || time.ValueKind != JsonValueKind.String || time.GetString() is not { } stamp
                || !(stamp.EndsWith('Z') || stamp.EndsWith("+00:00", StringComparison.Ordinal)))
            {
                throw new JsonException();
            }
        }

        NetworkLocalEndpoint[] local = [];
        if (root.TryGetProperty("localEndpoints", out JsonElement endpoints))
        {
            if (endpoints.ValueKind != JsonValueKind.Array || endpoints.GetArrayLength() > NetworkCapture.MaxNetworkEvents)
            {
                throw new JsonException();
            }

            local = endpoints.Deserialize(CliJsonContext.Default.NetworkLocalEndpointArray) ?? throw new JsonException();
            if (Array.Exists(local, static row => row is null))
            {
                throw new JsonException();
            }
        }

        return (rows.Deserialize(CliJsonContext.Default.TelemetryNetworkEventArray) ?? throw new JsonException(),
            local, HasIncompleteScope(root, export || root.TryGetProperty("sandboxId", out _)));
    }

    // Plain input is an explicit caller declaration. For a service export, also require
    // positive evidence of intact scope. Older exports lack truncation information.
    private static bool HasIncompleteScope(JsonElement root, bool export)
    {
        if ((root.TryGetProperty("networkScopeIncomplete", out JsonElement partial)
                ? partial.ValueKind != JsonValueKind.False : export)
            || (root.TryGetProperty("isMonitoringEnabled", out JsonElement enabled)
                ? enabled.ValueKind != JsonValueKind.True : export)
            || (root.TryGetProperty("agentHealth", out JsonElement health)
                ? health.ValueKind != JsonValueKind.String || !health.ValueEquals("Healthy") : export))
        {
            return true;
        }

        if (root.TryGetProperty("processes", out JsonElement processes))
        {
            if (processes.ValueKind != JsonValueKind.Array)
            {
                return true;
            }

            int? boot = null;
            foreach (JsonElement process in processes.EnumerateArray())
            {
                if (process.ValueKind != JsonValueKind.Object || !process.TryGetProperty("bootSeq", out JsonElement id)
                    || id.ValueKind != JsonValueKind.Number || !id.TryGetInt32(out int value) || value < 1
                    || (boot.HasValue && boot != value))
                {
                    return true;
                }

                boot = value;
            }
        }

        if (!root.TryGetProperty("healthMetrics", out JsonElement metrics))
        {
            return export;
        }

        if (metrics.ValueKind != JsonValueKind.Array || metrics.GetArrayLength() == 0)
        {
            return true;
        }

        foreach (JsonElement metric in metrics.EnumerateArray())
        {
            if (metric.ValueKind != JsonValueKind.Object || !IsZero(metric, "eventsLost")
                || !IsZero(metric, "realTimeBuffersLost") || !IsZero(metric, "ringDropped")
                || !IsZero(metric, "hookRingDropped") || !metric.TryGetProperty("bulkSheddingActive", out JsonElement shedding)
                || shedding.ValueKind != JsonValueKind.False)
            {
                return true;
            }
        }

        return false;

        static bool IsZero(JsonElement metric, string name) =>
            metric.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.Number
            && value.TryGetInt64(out long count) && count == 0;
    }

    private static async Task<byte[]> ReadAsync(string path, int limit, CancellationToken cancellationToken)
    {
        await using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
            bufferSize: 4096, FileOptions.Asynchronous | FileOptions.SequentialScan);
        long length = file.CanSeek ? file.Length : -1;
        if (length < 0 || length > limit)
        {
            throw new InvalidDataException();
        }

        byte[] data = new byte[(int)length];
        await file.ReadExactlyAsync(data, cancellationToken).ConfigureAwait(false);
        return data;
    }
}
