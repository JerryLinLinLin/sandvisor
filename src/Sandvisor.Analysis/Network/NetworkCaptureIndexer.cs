namespace Sandvisor.Analysis;

internal sealed class FlowAccumulator
{
    private readonly HashSet<string> _interfaces = new(StringComparer.Ordinal);
    private readonly List<long> _timestamps = [];
    private bool _timestampsSorted = true;

    public FlowAccumulator(DirectedEndpoints firstOrientation, string primaryInterface, long firstTimestampUs)
    {
        FirstOrientation = firstOrientation;
        PrimaryInterface = primaryInterface;
        FirstPacketUs = firstTimestampUs;
        LastPacketUs = firstTimestampUs;
    }

    public DirectedEndpoints FirstOrientation { get; }

    public string PrimaryInterface { get; }

    public int PacketCount { get; private set; }

    public long FirstPacketUs { get; private set; }

    public long LastPacketUs { get; private set; }

    public bool HasDegradedPacket { get; private set; }

    public bool HasUnsupportedInterface { get; private set; }

    public bool HasMultipleInterfaces => _interfaces.Count > 1;

    public void Add(CapturedFlowPacket packet, bool interfaceSupported)
    {
        PacketCount += packet.PacketCount;
        if (packet.TimestampUs < FirstPacketUs)
        {
            FirstPacketUs = packet.TimestampUs;
        }

        if (packet.TimestampUs > LastPacketUs)
        {
            LastPacketUs = packet.TimestampUs;
        }

        if (packet.Truncated || packet.Fragmented)
        {
            HasDegradedPacket = true;
        }

        if (!interfaceSupported)
        {
            HasUnsupportedInterface = true;
        }
        else
        {
            _interfaces.Add(packet.InterfaceId);
        }

        if (_timestamps.Count == 0)
        {
            _timestamps.Add(packet.TimestampUs);
        }
        else
        {
            long previous = _timestamps[^1];
            if (packet.TimestampUs > previous)
            {
                _timestamps.Add(packet.TimestampUs);
            }
            else if (packet.TimestampUs < previous)
            {
                _timestampsSorted = false;
                _timestamps.Add(packet.TimestampUs);
            }
        }
    }

    public IReadOnlyList<long> GetSortedUniqueTimestamps()
    {
        if (_timestampsSorted)
        {
            return _timestamps;
        }

        _timestamps.Sort();
        int write = 0;
        for (int read = 0; read < _timestamps.Count; read++)
        {
            if (write == 0 || _timestamps[read] != _timestamps[write - 1])
            {
                _timestamps[write++] = _timestamps[read];
            }
        }

        if (write < _timestamps.Count)
        {
            _timestamps.RemoveRange(write, _timestamps.Count - write);
        }

        _timestampsSorted = true;
        return _timestamps;
    }
}

internal sealed record CaptureIndexResult(
    bool Malformed,
    bool Degraded,
    int TotalPackets,
    Dictionary<BidirectionalFlowKey, FlowAccumulator> Flows);

internal static class NetworkCaptureIndexer
{
    public static CaptureIndexResult Index(
        NetworkCaptureBatch capture,
        NetworkCorrelationOptions options,
        List<string> diagnostics,
        CancellationToken cancellationToken)
    {
        Dictionary<BidirectionalFlowKey, FlowAccumulator> flowMap = [];
        int totalPackets = 0;
        bool degraded = false;

        if (!capture.Complete)
        {
            degraded = true;
            diagnostics.Add("capture_incomplete");
        }

        if (capture.DroppedPackets > 0)
        {
            degraded = true;
            diagnostics.Add("capture_packets_dropped");
        }

        if (capture.TruncatedPackets > 0)
        {
            degraded = true;
            diagnostics.Add("capture_packets_truncated");
        }

        if (capture.FragmentedPackets > 0)
        {
            degraded = true;
            diagnostics.Add("capture_packets_fragmented");
        }

        if (capture.ClockGapDetected)
        {
            degraded = true;
            diagnostics.Add("capture_clock_gap");
        }

        Dictionary<string, long> lastTimestampByInterface = new(StringComparer.Ordinal);
        HashSet<string> activeInterfaces = new(StringComparer.Ordinal);
        bool sawClockRegression = false;
        bool sawClockJump = false;
        bool sawUnsupportedInterface = false;

        foreach (CapturedFlowPacket packet in capture.Packets)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (packet is null
                || !Enum.IsDefined(packet.Transport)
                || packet.TimestampUs < 0
                || packet.PacketCount < 1
                || !CanonicalEndpointPair.TryCreate(
                    packet.SourceAddress,
                    packet.SourcePort,
                    packet.DestinationAddress,
                    packet.DestinationPort,
                    out CanonicalEndpointPair pair,
                    out DirectedEndpoints directed))
            {
                diagnostics.Add("capture_malformed_packet");
                return new CaptureIndexResult(Malformed: true, Degraded: true, TotalPackets: 0, Flows: []);
            }

            if (totalPackets > options.MaxPackets - packet.PacketCount)
            {
                diagnostics.Add("capture_packet_limit_exceeded");
                return new CaptureIndexResult(Malformed: true, Degraded: true, TotalPackets: 0, Flows: []);
            }

            totalPackets += packet.PacketCount;

            bool interfaceSupported = NetworkValidation.IsSupportedInterfaceId(packet.InterfaceId);
            string interfaceKey = interfaceSupported ? packet.InterfaceId : string.Empty;
            if (!interfaceSupported)
            {
                sawUnsupportedInterface = true;
            }
            else
            {
                activeInterfaces.Add(packet.InterfaceId);
            }

            if (lastTimestampByInterface.TryGetValue(interfaceKey, out long prevTs))
            {
                if (packet.TimestampUs < prevTs)
                {
                    sawClockRegression = true;
                }
                else if (packet.TimestampUs - prevTs > options.MaxClockJumpUs)
                {
                    sawClockJump = true;
                }
            }

            lastTimestampByInterface[interfaceKey] = packet.TimestampUs;

            BidirectionalFlowKey key = new(packet.Transport, pair);
            if (!flowMap.TryGetValue(key, out FlowAccumulator? acc))
            {
                if (flowMap.Count >= options.MaxFlows)
                {
                    diagnostics.Add("capture_flow_limit_exceeded");
                    return new CaptureIndexResult(Malformed: true, Degraded: true, TotalPackets: 0, Flows: []);
                }

                string displayInterface = interfaceSupported ? packet.InterfaceId : "unsupported";
                acc = new FlowAccumulator(directed, displayInterface, packet.TimestampUs);
                flowMap[key] = acc;
            }

            acc.Add(packet, interfaceSupported);
        }

        if (sawUnsupportedInterface)
        {
            degraded = true;
            diagnostics.Add("unsupported_interface_proof");
        }

        if (options.RequireSingleInterface && activeInterfaces.Count > 1)
        {
            degraded = true;
            if (!sawUnsupportedInterface)
            {
                diagnostics.Add("unsupported_interface_proof");
            }

            diagnostics.Add("capture_mixed_interfaces");
        }

        if (sawClockRegression)
        {
            degraded = true;
            diagnostics.Add("capture_clock_regression");
        }

        if (sawClockJump)
        {
            degraded = true;
            diagnostics.Add("capture_clock_jump");
        }

        return new CaptureIndexResult(Malformed: false, Degraded: degraded, TotalPackets: totalPackets, Flows: flowMap);
    }
}
