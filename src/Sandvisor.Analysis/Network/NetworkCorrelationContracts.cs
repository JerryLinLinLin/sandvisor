using System.Text.Json.Serialization;

namespace Sandvisor.Analysis;

/// <summary>Supported layer-4 transport protocols for normalized network correlation.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<NetworkTransport>))]
public enum NetworkTransport
{
    Tcp = 0,
    Udp = 1,
}

/// <summary>Supported guest ETW socket operations.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<NetworkOperation>))]
public enum NetworkOperation
{
    Connect = 0,
    Send = 1,
}

/// <summary>Fail-closed process attribution outcome for a canonical captured flow.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<NetworkFlowStatus>))]
public enum NetworkFlowStatus
{
    Matched = 0,
    Ambiguous = 1,
    Unknown = 2,
}

/// <summary>Distinguishes exact event-level correlation from weaker generation-only association.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<FlowAttributionStrength>))]
public enum FlowAttributionStrength
{
    None = 0,
    Exact = 1,
    ProcessOnly = 2,
}

/// <summary>Health state of an offline Suricata scan result.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<SuricataScanStatus>))]
public enum SuricataScanStatus
{
    Unavailable = 0,
    Partial = 1,
    Complete = 2,
}

/// <summary>Run, packet epoch, capture digest, and optional boot identity binding all inputs.</summary>
public sealed record NetworkCorrelationScope(
    Guid Run,
    Guid Epoch,
    string CaptureSha256,
    string? BootId = null);

/// <summary>Bounded correlation timing and capacity limits.</summary>
public sealed record NetworkCorrelationOptions(
    long PreEventWindowUs = NetworkCorrelationOptions.DefaultPreEventWindowUs,
    long PostEventWindowUs = NetworkCorrelationOptions.DefaultPostEventWindowUs,
    long MaxClockJumpUs = NetworkCorrelationOptions.DefaultMaxClockJumpUs,
    long AlertTimestampToleranceUs = NetworkCorrelationOptions.DefaultAlertTimestampToleranceUs,
    int MaxFlows = NetworkCorrelationOptions.DefaultMaxFlows,
    int MaxPackets = NetworkCorrelationOptions.DefaultMaxPackets,
    int MaxEvents = NetworkCorrelationOptions.DefaultMaxEvents,
    int MaxAttributedLinks = NetworkCorrelationOptions.DefaultMaxAttributedLinks,
    int MaxAttributedAlerts = NetworkCorrelationOptions.DefaultMaxAttributedAlerts,
    bool RequireSingleInterface = true)
{
    public const long DefaultPreEventWindowUs = 100_000;
    public const long DefaultPostEventWindowUs = 100_000;
    public const long DefaultMaxClockJumpUs = 3_600_000_000;
    public const long DefaultAlertTimestampToleranceUs = 1_000;
    public const int DefaultMaxFlows = 4_096;
    public const int DefaultMaxPackets = 50_000;
    public const int DefaultMaxEvents = 200_000;
    public const int DefaultMaxAttributedLinks = 96;
    public const int DefaultMaxAttributedAlerts = 128;

    public static NetworkCorrelationOptions Default { get; } = new();
}

/// <summary>One normalized captured packet observation from an offline capture decoder.</summary>
public sealed record CapturedFlowPacket(
    NetworkTransport Transport,
    string SourceAddress,
    int SourcePort,
    string DestinationAddress,
    int DestinationPort,
    string InterfaceId,
    long TimestampUs,
    int PacketCount = 1,
    bool Truncated = false,
    bool Fragmented = false);

/// <summary>Scoped normalized capture stream summary and packets.</summary>
public sealed record NetworkCaptureBatch(
    Guid Run,
    Guid Epoch,
    string CaptureSha256,
    bool Complete,
    int DroppedPackets,
    int TruncatedPackets,
    int FragmentedPackets,
    bool ClockGapDetected,
    IReadOnlyList<CapturedFlowPacket> Packets,
    string? BootId = null);

/// <summary>One guest ETW socket observation bound to a process generation and opaque actor alias.</summary>
public sealed record ProcessTupleEvidence(
    long TimestampUs,
    int ProcessId,
    long ProcessStartUs,
    string ActorAlias,
    NetworkTransport Transport,
    NetworkOperation Operation,
    string LocalAddress,
    int LocalPort,
    string RemoteAddress,
    int RemotePort,
    long? ProcessExitUs = null,
    string? ImageName = null,
    int? SliceIndex = null,
    int? SocketOrdinal = null,
    bool WitnessObserved = true);

/// <summary>Scoped guest ETW socket telemetry batch.</summary>
public sealed record ProcessNetworkTelemetry(
    Guid Run,
    Guid Epoch,
    bool Complete,
    long EventsLost,
    bool ClockGapDetected,
    IReadOnlyList<ProcessTupleEvidence> Events,
    string? BootId = null);

/// <summary>Bounded, sanitized public Suricata alert parsed from offline EVE JSONL.</summary>
public sealed record SuricataAlertRecord(
    string AlertId,
    int Gid,
    int SignatureId,
    int Revision,
    string Title,
    string? Category,
    int Severity,
    string Protocol,
    string SourceAddress,
    int SourcePort,
    string DestinationAddress,
    int DestinationPort,
    long? TimestampUs);

/// <summary>Scoped offline Suricata scan metadata and parsed alert records.</summary>
public sealed record SuricataScanBatch(
    Guid Run,
    Guid Epoch,
    string CaptureSha256,
    SuricataScanStatus Status,
    int EvaluatedRuleCount,
    int FailedRuleCount,
    bool ChecksumErrorsDetected,
    bool ScannerLossDetected,
    bool Truncated,
    IReadOnlyList<SuricataAlertRecord> Alerts,
    string? ProfileName = null,
    string? RuleSetSha256 = null);

/// <summary>Correlated flow outcome with strict exact vs. process-only separation.</summary>
public sealed record CorrelatedFlow(
    int FlowOrdinal,
    NetworkTransport Transport,
    string LocalAddress,
    int LocalPort,
    string RemoteAddress,
    int RemotePort,
    string InterfaceId,
    NetworkFlowStatus Status,
    FlowAttributionStrength Strength,
    string? ActorAlias,
    int? SliceIndex,
    int? SocketOrdinal,
    int PacketCount,
    long FirstPacketUs,
    long LastPacketUs,
    IReadOnlyList<string> Diagnostics);

/// <summary>Suricata alert bound exclusively to a verified exact-matched flow.</summary>
public sealed record AttributedFlowAlert(
    int FlowOrdinal,
    string ActorAlias,
    string AlertId,
    string Title,
    int Severity,
    int Count);

/// <summary>Capture-level alert tally retained independently of process attribution.</summary>
public sealed record CaptureAlertSummary(
    string AlertId,
    string Title,
    int Severity,
    int TotalCount,
    int AttributedCount);

/// <summary>Immutable fail-closed correlation receipt for normalized flows and offline alerts.</summary>
public sealed record NetworkCorrelationResult(
    NetworkCorrelationScope Scope,
    bool Complete,
    bool FailClosed,
    bool AlertAttributionAllowed,
    bool ProcessOnlyAllowed,
    int TotalPackets,
    int MatchedFlows,
    int AmbiguousFlows,
    int UnknownFlows,
    int ExactLinks,
    int ProcessOnlyLinks,
    IReadOnlyList<CorrelatedFlow> Flows,
    IReadOnlyList<AttributedFlowAlert> AttributedAlerts,
    IReadOnlyList<CaptureAlertSummary> CaptureAlerts,
    IReadOnlyList<string> Diagnostics)
{
    /// <summary>Projects only verified exact-attributed flow alerts into minimized behavior signals.</summary>
    public IReadOnlyList<BehaviorSignal> ToBehaviorSignals()
    {
        if (!AlertAttributionAllowed || AttributedAlerts.Count == 0)
        {
            return [];
        }

        List<BehaviorSignal> signals = new(AttributedAlerts.Count);
        foreach (AttributedFlowAlert alert in AttributedAlerts)
        {
            signals.Add(new BehaviorSignal(
                Reference: $"net:flow:{alert.FlowOrdinal}:{alert.AlertId}",
                Actor: alert.ActorAlias,
                Code: alert.AlertId,
                Kind: "network.alert",
                Count: alert.Count,
                Suspicious: alert.Severity is >= 1 and <= 2,
                Techniques: []));
        }

        return signals;
    }
}
