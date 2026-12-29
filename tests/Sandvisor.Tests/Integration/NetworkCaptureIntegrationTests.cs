using System.Buffers.Binary;
using System.Text;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class NetworkCaptureIntegrationTests
{
    private const string Guest = "192.0.2.10";
    private const string Remote = "198.51.100.20";
    private const uint Seconds = 1767225600;
    private static readonly DateTimeOffset s_time = DateTimeOffset.FromUnixTimeSeconds(Seconds);

    [Fact]
    public void OutboundMatchesRequireACompleteTupleAndOneGenerationAtPacketTime()
    {
        NetworkCaptureResult capture = NetworkCapture.Parse(Pcap((Seconds, Tcp(51000)), (Seconds + 1, Tcp(51000))));
        TelemetryNetworkEvent first = Event(1);
        TelemetryNetworkEvent reused = Event(2) with { TimestampUtc = s_time.AddSeconds(1), ProcessStartKey = 202 };
        NetworkLocalEndpoint[] locals = [new(1, Guest, 51000), new(2, Guest, 51000)];
        IReadOnlyList<CorrelatedPacket> matches = NetworkCapture.Correlate(capture, Guest, [first, reused], locals);
        Assert.All(matches, match => Assert.Equal(FlowAttribution.Matched, match.Attribution));
        Assert.Equal(101UL, matches[0].CandidateStartKey);
        Assert.Equal(202UL, matches[1].CandidateStartKey);
        Assert.Equal(FlowAttribution.Candidate, NetworkCapture.Correlate(capture, Guest, [first])[0].Attribution);
        Assert.Equal(FlowAttribution.Unknown, NetworkCapture.Correlate(capture, Guest, [first])[1].Attribution);

        foreach (TelemetryNetworkEvent conflict in new[]
        {
            Event(2) with { ProcessId = 12, ProcessStartKey = 301 },
            Event(2) with { ProcessStartKey = 202, TimestampUtc = s_time.AddMilliseconds(250) },
            Event(2) with { ProcessStartKey = 0 },
            Event(2) with { ProcessStartKey = 0x8000_0000_0000_0011UL },
            Event(2) with { ProcessStartKey = 0x2000_0000_0000_0011UL },
        })
        {
            CorrelatedPacket mixed = NetworkCapture.Correlate(capture, Guest, [first, conflict], locals)[0];
            Assert.Equal(FlowAttribution.Ambiguous, mixed.Attribution);
            Assert.Equal(0, mixed.CandidateProcessId);
            Assert.Equal(0UL, mixed.CandidateStartKey);
        }
    }

    [Fact]
    public void RecordedEndpointRequiresBothFieldsAndCannotBeOverriddenByAnExternalTuple()
    {
        NetworkCaptureResult capture = NetworkCapture.Parse(Pcap((Seconds, Tcp(51000))));
        TelemetryNetworkEvent complete = Event(1) with { LocalAddress = Guest, LocalPort = 51000 };
        FlowAttribution Link(TelemetryNetworkEvent row, params NetworkLocalEndpoint[] sidecar) =>
            Assert.Single(NetworkCapture.Correlate(capture, Guest, [row], sidecar)).Attribution;

        Assert.Equal(FlowAttribution.Matched, Link(complete));
        Assert.Equal(FlowAttribution.Matched, Link(complete, new NetworkLocalEndpoint(1, Guest, 51000)));
        Assert.Equal(FlowAttribution.Unknown, Link(complete with { LocalPort = 51001 }));
        Assert.Equal(FlowAttribution.Incomplete, Link(complete with { LocalPort = 0 }));
        Assert.Equal(FlowAttribution.Incomplete, Link(complete with { LocalAddress = null }));
        Assert.Equal(FlowAttribution.Incomplete, Link(complete with { LocalAddress = "0.0.0.0" }));
        Assert.Equal(FlowAttribution.Incomplete, Link(complete, new NetworkLocalEndpoint(1, Guest, 51001)));
    }

    [Fact]
    public void InvalidGuestAddressesCannotEstablishDirectionOrProcessEvidence()
    {
        NetworkCaptureResult capture = NetworkCapture.Parse(Pcap((Seconds, Tcp(51000))));
        Assert.True(NetworkCapture.IsValidGuestAddress(Guest));
        Assert.True(NetworkCapture.IsValidGuestAddress("2001:db8::1"));
        Assert.True(NetworkCapture.IsValidGuestAddress("fd00::2"));
        foreach (string? address in new string?[]
        {
            null, "", "0.0.0.0", "0.1.2.3", "127.0.0.1", "192.522", "0300.0.2.10", "0xc000020a",
            "192.0.2.10:51000", "224.0.0.1", "255.255.255.255", "::", "::1", "ff02::1", "fe80::1%4",
            "::ffff:192.0.2.10", "::192.0.2.10", "[2001:db8::1]", "2001:db8::1%test",
        })
        {
            Assert.False(NetworkCapture.IsValidGuestAddress(address));
            CorrelatedPacket result = Assert.Single(NetworkCapture.Correlate(
                capture, address, [Event(1)], [new(1, Guest, 51000)]));
            Assert.Equal(FlowAttribution.Incomplete, result.Attribution);
            Assert.Null(result.IsOutbound);
            Assert.Equal(0, result.CandidateProcessId);
            Assert.Equal(0UL, result.CandidateStartKey);
        }
    }

    [Fact]
    public void ConcurrentLocalPortsNeedDistinctSequenceEvidenceAndRepliesStayUnassigned()
    {
        NetworkCaptureResult capture = NetworkCapture.Parse(Pcap((Seconds, Tcp(51000)), (Seconds, Tcp(51001))));
        TelemetryNetworkEvent[] events = [Event(1), Event(2) with { ProcessId = 17, ProcessStartKey = 207 }];
        Assert.All(NetworkCapture.Correlate(capture, Guest, [events[0]]),
            match => Assert.Equal(FlowAttribution.Ambiguous, match.Attribution));
        IReadOnlyList<CorrelatedPacket> matches = NetworkCapture.Correlate(
            capture, Guest, events, [new(1, Guest, 51000), new(2, Guest, 51001)]);
        Assert.Equal(11, matches[0].CandidateProcessId);
        Assert.Equal(17, matches[1].CandidateProcessId);
        Assert.All(matches, match => Assert.Equal(FlowAttribution.Matched, match.Attribution));

        TelemetryNetworkEvent reverse = Event(1) with { RemoteEndpoint = Guest, RemotePort = 51000 };
        CorrelatedPacket reply = NetworkCapture.Correlate(capture, Remote, [reverse], [new(1, Remote, 8080)])[0];
        Assert.False(reply.IsOutbound);
        Assert.Equal(FlowAttribution.Unknown, reply.Attribution);
        Assert.Null(NetworkCapture.Correlate(capture, "192.0.2.11", events)[0].IsOutbound);
        Assert.Equal(FlowAttribution.Incomplete, NetworkCapture.Correlate(
            capture, Guest, events, [new(1, Guest, 51000), new(1, Guest, 51001)])[0].Attribution);
        Assert.Equal(FlowAttribution.Incomplete, NetworkCapture.Correlate(
            capture, Guest, [events[0], events[0]], [new(1, Guest, 51000)])[0].Attribution);
    }

    [Fact]
    public void TwoSocketsWithinOneEventWindowAreAmbiguousEvenWhenTheirPacketsAreFartherApart()
    {
        byte[] first = Tcp(51000);
        byte[] bytes = Pcap((Seconds, first), (Seconds, Tcp(51001)));
        // Advance the second record by 400 ms. Both packets are within 200 ms of the event.
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(24 + 16 + first.Length + 4), 400_000);
        NetworkCaptureResult capture = NetworkCapture.Parse(bytes);
        TelemetryNetworkEvent shared = Event(1) with { TimestampUtc = s_time.AddMilliseconds(200) };
        IReadOnlyList<CorrelatedPacket> results = NetworkCapture.Correlate(capture, Guest, [shared]);
        Assert.Equal(2, results.Count);
        Assert.All(results, result =>
        {
            Assert.Equal(FlowAttribution.Ambiguous, result.Attribution);
            Assert.Equal(0, result.CandidateProcessId);
            Assert.Equal(0UL, result.CandidateStartKey);
        });

        // A second observation for the same process must not hide the shared event.
        TelemetryNetworkEvent late = Event(2) with { TimestampUtc = s_time.AddMilliseconds(400) };
        Assert.All(NetworkCapture.Correlate(capture, Guest, [shared, late, Event(3)]),
            match => Assert.Equal(FlowAttribution.Ambiguous, match.Attribution));
        IReadOnlyList<CorrelatedPacket> distinct = NetworkCapture.Correlate(capture, Guest, [shared], [new(1, Guest, 51001)]);
        Assert.Equal(FlowAttribution.Unknown, distinct[0].Attribution);
        Assert.Equal(FlowAttribution.Matched, distinct[1].Attribution);
    }

    [Fact]
    public void LossAndMalformedRecordsRetainOnlyDecodableFactsAndOriginalFileOrdinals()
    {
        byte[] frame = Tcp(51000);
        byte[] fragment = Tcp(51000);
        fragment[20] = 0x20;
        byte[] invalidOffset = Tcp(51000);
        invalidOffset[46] = 0xf0;
        byte[] bytes = Pcap((Seconds, fragment), (Seconds, frame), (Seconds, invalidOffset), (Seconds, frame));
        NetworkCaptureResult capture = NetworkCapture.Parse(bytes.AsSpan(0, bytes.Length - 1));
        Assert.True(capture.IsPartial);
        Assert.Equal(2, Assert.Single(capture.Packets).PacketNumber);
        Assert.Equal(FlowAttribution.Incomplete, Assert.Single(NetworkCapture.Correlate(
            capture, Guest, [Event(1)], [new(1, Guest, 51000)])).Attribution);

        byte[] single = Pcap((Seconds, frame));
        Assert.True(NetworkCapture.Parse(single, hasLoss: true).IsPartial);
        Assert.Equal(FlowAttribution.Incomplete, Assert.Single(NetworkCapture.Correlate(
            NetworkCapture.Parse(single), Guest, [Event(1)], hasLoss: true)).Attribution);
        BinaryPrimitives.WriteUInt32LittleEndian(single.AsSpan(36), (uint)frame.Length + 5);
        Assert.Empty(NetworkCapture.Parse(single).Packets);
        BinaryPrimitives.WriteUInt32LittleEndian(single.AsSpan(32), uint.MaxValue);
        Assert.True(NetworkCapture.Parse(single).IsPartial);
    }

    [Fact]
    public void ResourceCapsNeverPromoteACompletePrefixToAnOwner()
    {
        byte[] frame = Tcp(51000);
        byte[] records = Pcap(Enumerable.Repeat((Seconds, frame), NetworkCapture.MaxPackets + 1).ToArray());
        NetworkCaptureResult capture = NetworkCapture.Parse(records);
        Assert.True(capture.IsPartial);
        Assert.Equal(NetworkCapture.MaxPackets, capture.Packets.Count);
        Array.Resize(ref records, NetworkCapture.MaxCaptureBytes + 1);
        Assert.Empty(NetworkCapture.Parse(records).Packets);
        TelemetryNetworkEvent[] overflow = Enumerable.Range(1, NetworkCapture.MaxNetworkEvents + 1)
            .Select(Event).ToArray();
        Assert.Equal(FlowAttribution.Incomplete, Assert.Single(NetworkCapture.Correlate(
            NetworkCapture.Parse(Pcap((Seconds, frame))), Guest, overflow)).Attribution);
    }

    [Fact]
    public void TlsRecordShapeDoesNotDependOnPortOrDisclosePayload()
    {
        byte[] tls = Tcp(51000, [23, 3, 3, 0, 4, 0xa1, 0xb2, 0xc3, 0xd4]);
        byte[] other = Tcp(51000, "opaque-test-only"u8);
        BinaryPrimitives.WriteUInt16BigEndian(other.AsSpan(36), 443);
        NetworkCaptureResult capture = NetworkCapture.Parse(Pcap((Seconds, tls), (Seconds, other)));
        Assert.False(capture.IsPartial);
        Assert.True(capture.Packets[0].IsTls);
        Assert.Equal(9, capture.Packets[0].PayloadBytes);
        Assert.False(capture.Packets[1].IsTls);
        Assert.DoesNotContain("opaque-test-only", capture.Packets[1].ToString(), StringComparison.Ordinal);

        TelemetryNetworkEvent[] ignored =
        [
            Event(1) with { IsBlocked = true },
            Event(2) with { Source = TelemetrySource.HostNetwork },
            Event(3) with { Protocol = "UDP" },
            Event(4) with { TimestampUtc = s_time.AddMilliseconds(251) },
        ];
        Assert.All(NetworkCapture.Correlate(capture, Guest, ignored),
            match => Assert.Equal(FlowAttribution.Unknown, match.Attribution));
    }

    [Fact]
    public void BigEndianNanosecondRawIpv6UdpPreservesSubsecondTimeAndDatagramBounds()
    {
        byte[] bytes = Convert.FromHexString(
            "A1B23C4D0002000400000000000000000000FFFF00000065" +
            "00000001075BCD150000003400000034" +
            "60000000000C1140" +
            "20010DB8000000000000000000000001" +
            "20010DB8000000000000000000000002" +
            "C7381F90000C0000ABCD1234");
        NetworkCaptureResult capture = NetworkCapture.Parse(bytes);
        Assert.False(capture.IsPartial);
        CapturedPacket packet = Assert.Single(capture.Packets);
        Assert.Equal(DateTimeOffset.UnixEpoch.AddSeconds(1).AddTicks(1234567), packet.TimestampUtc);
        Assert.Equal(89, packet.NanosecondRemainder);
        var boundary = new TelemetryNetworkEvent(1, packet.TimestampUtc.AddMilliseconds(-250), "UDP",
            packet.DestinationIp, null, packet.DestinationPort, null, 11, ProcessStartKey: 101);
        Assert.Equal(FlowAttribution.Unknown, Assert.Single(NetworkCapture.Correlate(
            capture, packet.SourceIp, [boundary])).Attribution);
        Assert.Equal("UDP", packet.Protocol);
        Assert.Equal("2001:db8::2", packet.DestinationIp);
        Assert.Equal(4, packet.PayloadBytes);
        bytes[^7]++;
        Assert.True(NetworkCapture.Parse(bytes).IsPartial);
    }

    private static TelemetryNetworkEvent Event(int sequence) =>
        new(sequence, s_time, "TCP", Remote, null, 8080, null, 11, ProcessStartKey: 101);

    [Fact]
    public void PacketMonitorRequiresOneInterfaceAndACompleteLossFreeStatisticsTrailer()
    {
        byte[] bytes =
        [
            .. Convert.FromHexString("0A0D0D0A1C0000004D3C2B1A01000000FFFFFFFFFFFFFFFF1C000000"),
            .. Convert.FromHexString("0100000014000000010000000000000014000000"),
            .. Convert.FromHexString("0600000058000000000000000000000041420F003600000036000000"),
            .. Tcp(51000), 0, 0, 88, 0, 0, 0,
            .. Convert.FromHexString("050000002400000000000000000000000000000005000800000000000000000024000000"),
        ];
        NetworkCaptureResult capture = NetworkCapture.Parse(bytes);
        CapturedPacket packet = Assert.Single(capture.Packets);
        Assert.False(capture.IsPartial);
        Assert.Equal(DateTimeOffset.UnixEpoch.AddTicks(10_000_010), packet.TimestampUtc);
        Assert.Equal((ushort)51000, packet.SourcePort);
        Assert.Equal(1, packet.PacketNumber);
        Assert.True(NetworkCapture.Parse(bytes, hasLoss: true).IsPartial);
        for (int i = 0; i < bytes.Length; i++)
        {
            Assert.True(NetworkCapture.Parse(bytes.AsSpan(0, i)).IsPartial);
        }

        foreach (int offset in new[] { 8, 24, 36, 56, 69, 132, 156, 160, 168 })
        {
            byte[] broken = [.. bytes];
            broken[offset] ^= 1;
            Assert.True(NetworkCapture.Parse(broken).IsPartial);
        }

        byte[] mixed = [.. bytes[..136], .. bytes[48..]];
        Convert.FromHexString("08060001080006040001").CopyTo(mixed, 88);
        var withArp = NetworkCapture.Parse(mixed);
        Assert.False(withArp.IsPartial);
        Assert.Equal(2, Assert.Single(withArp.Packets).PacketNumber);
        mixed[89] = 0x42;
        var unknownFrame = NetworkCapture.Parse(mixed);
        Assert.True(unknownFrame.IsPartial);
        Assert.Equal(2, Assert.Single(unknownFrame.Packets).PacketNumber);

        byte[] withWriter =
        [
            .. bytes[..24], 4, 0, 3, 0, 65, 66, 67, 0, 36, 0, 0, 0, .. bytes[28..],
        ];
        withWriter[4] = 36;
        Assert.False(NetworkCapture.Parse(withWriter).IsPartial);
        withWriter[26] = 5;
        Assert.True(NetworkCapture.Parse(withWriter).IsPartial);
        withWriter[24] = 0;
        withWriter[26] = 0;
        Assert.True(NetworkCapture.Parse(withWriter).IsPartial);

        byte[] overflow = [.. bytes];
        overflow.AsSpan(60, 8).Fill(255);
        Assert.True(NetworkCapture.Parse(overflow).IsPartial);
    }

    internal static byte[] Tcp(ushort sourcePort, ReadOnlySpan<byte> payload = default)
    {
        byte[] frame = new byte[54 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12), 0x0800);
        frame[14] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(16), (ushort)(40 + payload.Length));
        frame[22] = 64;
        frame[23] = 6;
        new byte[] { 192, 0, 2, 10, 198, 51, 100, 20 }.CopyTo(frame, 26);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(34), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(36), 8080);
        frame[46] = 0x50;
        frame[47] = payload.IsEmpty ? (byte)2 : (byte)0x18;
        payload.CopyTo(frame.AsSpan(54));
        return frame;
    }

    internal static byte[] Pcap(params (uint Seconds, byte[] Frame)[] records)
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true);
        writer.Write(Convert.FromHexString("D4C3B2A1020004000000000000000000FFFF000001000000"));
        foreach ((uint seconds, byte[] frame) in records)
        {
            writer.Write(seconds);
            writer.Write(0);
            writer.Write(frame.Length);
            writer.Write(frame.Length);
            writer.Write(frame);
        }

        return stream.ToArray();
    }
}
