using System.Text;

namespace Sandvisor.Analysis;

public sealed record NetworkSliceSignal(int SliceIndex, BehaviorSignal Signal)
{
    public int SocketOrdinal { get; init; }
}

/// <summary>Only Signals should enter a behavioral slice. Correlation contains sensitive endpoint metadata.</summary>
public sealed record NetworkInspectionResult(
    Guid Run, Guid Epoch, string CaptureSha256, string RulesSha256, string Status, string Reason,
    int Packets, int Evaluated, NetworkCorrelationResult? Correlation)
{
    /// <summary>Derive the evidence from this scan so it cannot be replaced by an unrelated signal list.</summary>
    public IReadOnlyList<NetworkSliceSignal> Signals
    {
        get
        {
            if ((Status, Reason) is not (("complete", "verified") or ("partial", "unresolved-flows"))
                || Evaluated < 1 || Correlation is not { Complete: true, AlertAttributionAllowed: true } links
                || links.Scope.Run != Run || links.Scope.Epoch != Epoch
                || links.Scope.CaptureSha256 != CaptureSha256 || links.TotalPackets != Packets)
            {
                return [];
            }

            List<NetworkSliceSignal> signals = [];
            IReadOnlyList<BehaviorSignal> candidates = links.ToBehaviorSignals();
            for (int i = 0; i < candidates.Count; i++)
            {
                AttributedFlowAlert alert = links.AttributedAlerts[i];
                if (alert.FlowOrdinal <= 0 || alert.FlowOrdinal > links.Flows.Count)
                {
                    return [];
                }
                CorrelatedFlow flow = links.Flows[alert.FlowOrdinal - 1];
                if (flow is { Status: NetworkFlowStatus.Matched, Strength: FlowAttributionStrength.Exact,
                        SliceIndex: > 0, SocketOrdinal: > 0 } && flow.FlowOrdinal == alert.FlowOrdinal
                    && flow.ActorAlias == alert.ActorAlias &&
                    alert.ActorAlias.All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
                {
                    signals.Add(new NetworkSliceSignal(flow.SliceIndex.Value, candidates[i])
                    {
                        SocketOrdinal = flow.SocketOrdinal.Value,
                    });
                }
            }
            return signals.AsReadOnly();
        }
    }
}

/// <summary>Client-side offline inspection of an authorized capture and its guest socket evidence.</summary>
public static class NetworkInspection
{
    /// <summary>
    /// Supply the independently decoded capture and the recorder's completion status.
    /// The client must pin the VM boot when available. A scan cannot establish capture completeness.
    /// </summary>
    public static async Task<NetworkInspectionResult> InspectAsync(
        SuricataRequest request, PacketCapture capture, ProcessNetworkTelemetry telemetry,
        bool sourceComplete, string? bootId = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(capture);
        ArgumentNullException.ThrowIfNull(telemetry);
        cancellationToken.ThrowIfCancellationRequested();
        string digest = capture.Sha256 ?? "";
        string rules = request.Rules?.Sha256 is { Length: 64 } pin && pin.All(char.IsAsciiHexDigit)
            ? pin.ToLowerInvariant() : "";

        if (!request.Enabled)
        {
            return Result("disabled", "disabled");
        }
        if (request.Run != capture.Run || request.Epoch != capture.Epoch ||
            telemetry.Run != capture.Run || telemetry.Epoch != capture.Epoch ||
            (bootId != null && !string.Equals(bootId, telemetry.BootId, StringComparison.Ordinal)))
        {
            return Result("unavailable", "scope-mismatch");
        }
        if (!sourceComplete || capture.Partial || capture.SkippedPackets != 0)
        {
            return Result("partial", "capture-incomplete");
        }
        if (!string.Equals(request.Capture?.Sha256, digest, StringComparison.OrdinalIgnoreCase))
        {
            return Result("unavailable", "capture-mismatch");
        }

        var scope = new NetworkCorrelationScope(capture.Run, capture.Epoch, digest, bootId ?? telemetry.BootId);
        NetworkCaptureBatch? batch = capture.Bind(scope, sourceComplete, cancellationToken);
        if (batch is null)
        {
            return Result("unavailable", "capture-mismatch");
        }

        SuricataResult scan = await SuricataRunner.ScanAsync(request, cancellationToken).ConfigureAwait(false);
        if (scan.Status != "complete" || scan.Reason != "verified")
        {
            return Result(scan.Status, scan.Reason, scan.Evaluated);
        }
        if (scan.Run != scope.Run || scan.Epoch != scope.Epoch || scan.CaptureSha256 != digest ||
            scan.RulesSha256 != rules || scan.Evaluated < 1 || scan.Packets != capture.TotalPackets)
        {
            return Result("partial", "scan-mismatch");
        }

        byte[] lines = Encoding.UTF8.GetBytes(string.Join('\n', scan.AlertLines));
        SuricataEveParseResult parsed = SuricataEveParser.Parse(lines, cancellationToken: cancellationToken);
        if (!parsed.IsValid || parsed.Truncated || parsed.Alerts.Count != scan.AlertLines.Count ||
            parsed.Alerts.Any(static alert => alert.TimestampUs == null))
        {
            return Result("partial", "invalid-alerts", scan.Evaluated);
        }

        var verified = new SuricataScanBatch(scan.Run, scan.Epoch, digest, SuricataScanStatus.Complete,
            scan.Evaluated, FailedRuleCount: 0, ChecksumErrorsDetected: false, ScannerLossDetected: false,
            Truncated: false, parsed.Alerts, RuleSetSha256: rules);
        NetworkCorrelationResult links = NetworkFlowCorrelator.Correlate(
            scope, batch, telemetry, verified, cancellationToken: cancellationToken);
        if (!links.Complete || !links.AlertAttributionAllowed ||
            links.TotalPackets != capture.TotalPackets)
        {
            return Result("partial", "correlation-incomplete", scan.Evaluated, links);
        }

        // An ambiguous tuple cannot supply an alert owner. Other independently verified tuples
        // retain their links, while the capture still advertises incomplete attribution.
        bool mixed = links.AmbiguousFlows > 0 || links.UnknownFlows > 0;
        return Result(mixed ? "partial" : "complete", mixed ? "unresolved-flows" : "verified",
            scan.Evaluated, links);

        NetworkInspectionResult Result(string status, string reason, int evaluated = 0,
            NetworkCorrelationResult? correlation = null) =>
            new(capture.Run, capture.Epoch, digest, rules, status, reason, capture.TotalPackets,
                evaluated, correlation);
    }
}
