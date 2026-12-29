using System.Diagnostics.CodeAnalysis;
using System.Net;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Detection;

public enum FlowAttribution
{
    Unknown,
    Candidate,
    Matched,
    Ambiguous,
    Incomplete,
}

/// <summary>An independently observed local endpoint for one same-boot network event sequence.</summary>
public sealed record NetworkLocalEndpoint(long Sequence, string LocalIp, ushort LocalPort);

public sealed record CorrelatedPacket(
    CapturedPacket Packet,
    bool? IsOutbound,
    int CandidateProcessId,
    ulong CandidateStartKey,
    FlowAttribution Attribution);

public static partial class NetworkCapture
{
    private readonly record struct Remote(string Protocol, string Address, ushort Port);
    private readonly record struct Observation(TelemetryNetworkEvent Event, NetworkLocalEndpoint? Local);

    public const int MaxNetworkEvents = 4096;
    private const long WindowTicks = 250 * TimeSpan.TicksPerMillisecond;

    /// <summary>
    /// Accept a canonical guest interface address, without a scope, brackets or port.
    /// An unspecified, loopback or multicast address cannot establish packet direction.
    /// </summary>
    public static bool IsValidGuestAddress([NotNullWhen(true)] string? address) => GuestAddress(address) is not null;

    /// <summary>
    /// Use only observations from one sandbox boot and a common clock. The guest collector
    /// records TCP connects and UDP sends. Older rows without a local endpoint can
    /// suggest a candidate only. Never assign replies or propagate ownership across time.
    /// </summary>
    public static IReadOnlyList<CorrelatedPacket> Correlate(
        NetworkCaptureResult capture,
        string? guestIp,
        IReadOnlyList<TelemetryNetworkEvent> network,
        bool hasLoss = false) =>
        Correlate(capture, guestIp, network, [], hasLoss);

    /// <summary>
    /// Matched means one observed process generation on a complete outbound tuple within
    /// 250 ms. This is a temporal association, not proof of execution or socket lifetime.
    /// Supply hasLoss for missing telemetry, unknown clock alignment or incomplete boot scope.
    /// </summary>
    public static IReadOnlyList<CorrelatedPacket> Correlate(
        NetworkCaptureResult capture,
        string? guestIp,
        IReadOnlyList<TelemetryNetworkEvent> network,
        IReadOnlyList<NetworkLocalEndpoint> localEndpoints,
        bool hasLoss = false)
    {
        string? guest = GuestAddress(guestIp);
        IReadOnlyList<CapturedPacket> packets = capture.Packets;
        var events = new Dictionary<Remote, List<Observation>>();
        bool incomplete = guest is null || capture.IsPartial || hasLoss || packets.Count > MaxPackets
            || network.Count > MaxNetworkEvents || localEndpoints.Count > MaxNetworkEvents
            || !Index(network, localEndpoints, events);
        int count = Math.Min(packets.Count, MaxPackets);
        var result = new List<CorrelatedPacket>(count);
        for (int i = 0; i < count; i++)
        {
            CapturedPacket packet = packets[i];
            bool source = guest is not null && guest == packet.SourceIp;
            bool destination = guest is not null && guest == packet.DestinationIp;
            bool? outbound = source == destination ? null : source;
            var remote = new Remote(packet.Protocol, packet.DestinationIp, packet.DestinationPort);
            if (incomplete || outbound != true || !events.TryGetValue(remote, out List<Observation>? observations))
            {
                result.Add(new(packet, outbound, 0, 0, incomplete ? FlowAttribution.Incomplete : FlowAttribution.Unknown));
                continue;
            }

            result.Add(Match(packet, observations, packets));
        }

        return result.AsReadOnly();
    }

    private static bool Index(
        IReadOnlyList<TelemetryNetworkEvent> network,
        IReadOnlyList<NetworkLocalEndpoint> localEndpoints,
        Dictionary<Remote, List<Observation>> events)
    {
        var locals = new Dictionary<long, NetworkLocalEndpoint>();
        foreach (NetworkLocalEndpoint local in localEndpoints)
        {
            if (local.Sequence <= 0 || local.LocalPort == 0 || GuestAddress(local.LocalIp) is not { } ip
                || !locals.TryAdd(local.Sequence, local with { LocalIp = ip }))
            {
                return false;
            }
        }

        var sequences = new HashSet<long>();
        foreach (TelemetryNetworkEvent row in network)
        {
            if (row.IsBlocked || row.Source != TelemetrySource.LiveKernel)
            {
                continue;
            }

            if (row.Sequence <= 0 || !sequences.Add(row.Sequence) || row.TimestampUtc == default
                || row.RemotePort == 0 || Address(row.RemoteEndpoint) is not { } ip
                || row.Protocol is not ("TCP" or "UDP"))
            {
                return false;
            }

            var remote = new Remote(row.Protocol, ip, row.RemotePort);
            if (!events.TryGetValue(remote, out List<Observation>? list))
            {
                list = [];
                events.Add(remote, list);
            }

            locals.Remove(row.Sequence, out NetworkLocalEndpoint? local);
            if (row.LocalAddress is not null || row.LocalPort != 0)
            {
                if (row.LocalPort == 0 || GuestAddress(row.LocalAddress) is not { } address
                    || (local is not null && (local.LocalIp != address || local.LocalPort != row.LocalPort)))
                {
                    return false;
                }

                local = new(row.Sequence, address, row.LocalPort);
            }

            list.Add(new(row, local));
        }

        return locals.Count == 0;
    }

    private static CorrelatedPacket Match(
        CapturedPacket packet,
        List<Observation> observations,
        IReadOnlyList<CapturedPacket> packets)
    {
        TelemetryNetworkEvent? candidate = null;
        bool exact = false;
        bool uncertain = false;
        long earliest = long.MaxValue;
        long latest = long.MinValue;
        foreach (Observation observation in observations)
        {
            TelemetryNetworkEvent row = observation.Event;
            long time = row.TimestampUtc.UtcTicks;
            if (!InWindow(packet, time, time)
                || (observation.Local is { } local
                    && (local.LocalPort != packet.SourcePort || local.LocalIp != packet.SourceIp)))
            {
                continue;
            }

            // Exclude both synthetic key spaces recognized by HookProcessLifetimes.IsKnown.
            if (row.ProcessId <= 0 || row.ProcessStartKey is 0 or > long.MaxValue
                || (row.ProcessStartKey & 0xf000_0000_0000_0000UL) == 0x2000_0000_0000_0000UL)
            {
                uncertain = true;
                continue;
            }

            if (candidate is not null
                && (candidate.ProcessId != row.ProcessId || candidate.ProcessStartKey != row.ProcessStartKey))
            {
                return new(packet, true, 0, 0, FlowAttribution.Ambiguous);
            }

            // All eligible event windows contain this packet, so their union is contiguous.
            // Check it once per packet, even for thousands of overlapping observations.
            earliest = Math.Min(earliest, time);
            latest = Math.Max(latest, time);
            exact |= observation.Local is not null;
            candidate = row;
        }

        if (candidate is null)
        {
            return new(packet, true, 0, 0, FlowAttribution.Unknown);
        }

        if (uncertain || (!exact && HasOtherLocalPort(packet, packets, earliest, latest)))
        {
            return new(packet, true, 0, 0, FlowAttribution.Ambiguous);
        }

        return new(packet, true, candidate.ProcessId, candidate.ProcessStartKey,
            exact ? FlowAttribution.Matched : FlowAttribution.Candidate);
    }

    private static bool InWindow(CapturedPacket packet, long earliest, long latest)
    {
        long time = packet.TimestampUtc.UtcTicks;
        return time >= earliest - WindowTicks
            && (time < latest + WindowTicks || (time == latest + WindowTicks && packet.NanosecondRemainder == 0));
    }

    private static bool HasOtherLocalPort(
        CapturedPacket packet, IReadOnlyList<CapturedPacket> packets, long earliest, long latest)
    {
        foreach (CapturedPacket other in packets)
        {
            if (other.SourcePort != packet.SourcePort && other.DestinationPort == packet.DestinationPort
                && other.SourceIp == packet.SourceIp && other.DestinationIp == packet.DestinationIp
                && other.Protocol == packet.Protocol
                && InWindow(other, earliest, latest))
            {
                return true;
            }
        }

        return false;
    }

    private static string? GuestAddress(string? input) => Address(input, guest: true);

    private static string? Address(string? input, bool guest = false)
    {
        if (input is not { Length: > 0 and <= 45 } || input.Contains('%') || input.Contains('[')
            || !IPAddress.TryParse(input, out IPAddress? ip) || ip.IsIPv4MappedToIPv6
            || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
        {
            return null;
        }

        string canonical = ip.ToString();
        if (!guest)
        {
            return input.Contains(':') || input == canonical ? canonical : null;
        }

        if (!string.Equals(canonical, input, StringComparison.OrdinalIgnoreCase)
            || IPAddress.IsLoopback(ip) || ip.IsIPv6Multicast)
        {
            return null;
        }

        // Exclude IPv4 this-network, multicast and reserved ranges, including limited
        // broadcast. The IPv6 ::/96 prefix also contains obsolete IPv4-compatible forms.
        Span<byte> bytes = stackalloc byte[16];
        ip.TryWriteBytes(bytes, out int length);
        bool invalid = length == 4 ? bytes[0] is 0 or >= 224 : !bytes[..12].ContainsAnyExcept((byte)0);
        return invalid ? null : canonical;
    }
}
