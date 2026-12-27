using System.Buffers.Binary;
using System.Security.Cryptography;
using Sandvisor.Analysis;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorCaptureTests
{
    [Fact]
    public async Task EnhancedPacketsPreserveOrdinalClockDirectionAndInterfaceWithoutPublishingIncompletePackets()
    {
        byte[] datagram = Datagram();
        byte[] fragmented = [.. datagram];
        fragmented[6] = 0x20;
        byte[] bytes = [
            .. Section(),
            .. Block(1, [1, 0, 0, 0, 0, 0, 0, 0]),
            .. Block(1, [101, 0, 0, 0, 0, 0, 0, 0, 9, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0]),
            .. Packet(1, fragmented, 28),
            .. Packet(1, datagram, 40),
            .. Packet(1, datagram, 28),
            .. Block(5, [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        ];
        PacketCapture evidence = await ReadAsync(bytes);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(bytes)), evidence.Sha256);
        Assert.Null(evidence.Bind(new(evidence.Run, evidence.Epoch, evidence.Sha256!), true, TestContext.Current.CancellationToken));
        Assert.Equal(2, evidence.SkippedPackets);
        Assert.Equal(CaptureIssues.Fragmented | CaptureIssues.Truncated | CaptureIssues.ReportedLoss, evidence.Issues);
        Assert.Equal(new CapturedPacket(3, 1, DateTimeOffset.UnixEpoch.AddSeconds(1), "UDP",
            "192.0.2.1", 1234, "198.51.100.2", 53, CaptureDirection.Outbound), Assert.Single(evidence.Packets));
    }

    [Fact]
    public async Task OnlyVerifiedCaptureScopeCanLinkAnObservedSocketToAPacket()
    {
        byte[] bytes = [.. Section(), .. Block(1, [101, 0, 0, 0, 0, 0, 0, 0]), .. Packet(0, Datagram(), 28)];
        PacketCapture capture = await ReadAsync(bytes);
        var scope = new NetworkCorrelationScope(capture.Run, capture.Epoch, Convert.ToHexStringLower(SHA256.HashData(bytes)));
        var process = new ProcessTupleEvidence(1_000_000_000, 123, 999_000_000, "actor-1", NetworkTransport.Udp,
            NetworkOperation.Send, "192.0.2.1", 1234, "198.51.100.2", 53, SliceIndex: 1, SocketOrdinal: 1);
        var events = new ProcessNetworkTelemetry(scope.Run, scope.Epoch, true, 0, false, [process]);
        CancellationToken token = TestContext.Current.CancellationToken;
        NetworkCaptureBatch batch = Assert.IsType<NetworkCaptureBatch>(capture.Bind(scope, true, token));
        NetworkCorrelationResult linked = NetworkFlowCorrelator.Correlate(scope, batch, events, cancellationToken: token);
        Assert.Equal(1, linked.ExactLinks);
        Assert.Equal(process.ActorAlias, Assert.Single(linked.Flows).ActorAlias);

        NetworkCaptureBatch incomplete = Assert.IsType<NetworkCaptureBatch>(capture.Bind(scope, false, token));
        NetworkCorrelationResult missing = NetworkFlowCorrelator.Correlate(scope, incomplete, events, cancellationToken: token);
        Assert.False(missing.Complete);
        Assert.Equal(0, missing.ExactLinks);
        Assert.Null(Assert.Single(missing.Flows).ActorAlias);
        Assert.Null(capture.Bind(scope with { Epoch = Guid.NewGuid() }, true, token));
        Assert.Null(capture.Bind(scope with { CaptureSha256 = new string('0', 64) }, true, token));
    }

    [Fact]
    public async Task BigEndianEthernetPcapRetainsVerifiedPrefixAndMarksTruncatedTail()
    {
        byte[] frame = new byte[14 + 40 + 20];
        frame[12] = 0x86;
        frame[13] = 0xDD;
        frame[14] = 0x60;
        frame[19] = 20;
        frame[20] = 6;
        frame[37] = 1;
        frame[53] = 2;
        frame[55] = 42;
        frame[56] = 1;
        frame[57] = 187;
        frame[66] = 0x50;
        byte[] bytes = [
            0xA1, 0xB2, 0xC3, 0xD4, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 0, 1,
            0, 0, 0, 2, 0, 0, 0, 5, 0, 0, 0, 74, 0, 0, 0, 74, .. frame, 1, 2,
        ];
        PacketCapture evidence = await ReadAsync(bytes);
        Assert.Null(evidence.Sha256);
        Assert.Equal(CaptureIssues.Truncated, evidence.Issues);
        Assert.Equal(new CapturedPacket(1, 0, DateTimeOffset.UnixEpoch.AddSeconds(2).AddTicks(50), "TCP",
            "::1", 42, "::2", 443, CaptureDirection.Unknown), Assert.Single(evidence.Packets));
    }

    [Fact]
    public async Task MalformedBlockAndTransportLengthsCannotProduceTuples()
    {
        byte[] datagram = Datagram();
        datagram[25] = 12;
        byte[] bytes = [.. Section(), .. Block(1, [101, 0, 0, 0, 0, 0, 0, 0]), .. Packet(0, datagram, 28)];
        PacketCapture malformed = await ReadAsync(bytes);
        Assert.Empty(malformed.Packets);
        Assert.Equal(CaptureIssues.Malformed, malformed.Issues);
        bytes[^1] = 1;
        Assert.Null((await ReadAsync(bytes)).Sha256);
        Assert.Equal(CaptureIssues.Truncated, (await ReadAsync(bytes[..^4])).Issues);
    }

    [Fact]
    public async Task OverBudgetCaptureAndUnscopedInputFailClosed()
    {
        byte[] bytes = [.. Section(), 6, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0];
        PacketCapture evidence = await ReadAsync(bytes);
        Assert.Equal(CaptureIssues.LimitExceeded, evidence.Issues);
        Assert.Null(evidence.Sha256);
        Guid run = Guid.NewGuid();
        using var input = new MemoryStream(bytes);
        await Assert.ThrowsAsync<ArgumentException>(() => PacketCaptureReader.ReadAsync(input, run, run, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task RepeatedFramesAndMetadataCannotExceedTheIndependentBudgets()
    {
        using var input = new MemoryStream();
        input.Write(Section());
        input.Write(Block(1, [101, 0, 0, 0, 0, 0, 0, 0]));
        byte[] datagram = Datagram();
        datagram[6] = 0x20;
        byte[] frame = Packet(0, datagram, 28);
        for (int i = 0; i <= 50_000; i++)
        {
            input.Write(frame);
        }

        input.Position = 0;
        PacketCapture capped = await PacketCaptureReader.ReadAsync(input, Guid.NewGuid(), Guid.NewGuid(),
            TestContext.Current.CancellationToken);
        Assert.Equal(50_000, capped.SkippedPackets);
        Assert.Equal(CaptureIssues.LimitExceeded | CaptureIssues.Fragmented, capped.Issues);
        Assert.Null(capped.Sha256);

        input.SetLength(0);
        input.Write(Section());
        byte[] metadata = Block(0x00000BAD, new byte[65_536 - 12]);
        for (int i = 0; i < 256; i++)
        {
            input.Write(metadata);
        }

        input.Position = 0;
        PacketCapture oversized = await PacketCaptureReader.ReadAsync(input, Guid.NewGuid(), Guid.NewGuid(),
            TestContext.Current.CancellationToken);
        Assert.Equal(CaptureIssues.LimitExceeded, oversized.Issues);
        Assert.Null(oversized.Sha256);
        Assert.Equal(16 * 1024 * 1024 + 1, input.Position);
    }

    private static async Task<PacketCapture> ReadAsync(byte[] bytes)
    {
        using var input = new MemoryStream(bytes);
        return await PacketCaptureReader.ReadAsync(input, Guid.NewGuid(), Guid.NewGuid(), TestContext.Current.CancellationToken);
    }

    private static byte[] Datagram() =>
        [0x45, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2, 4, 210, 0, 53, 0, 8, 0, 0];

    private static byte[] Section() =>
        Block(0x0A0D0D0A, [0x4D, 0x3C, 0x2B, 0x1A, 1, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255]);

    private static byte[] Packet(byte id, byte[] packet, byte original) =>
        Block(6, [id, 0, 0, 0, 0, 0, 0, 0, 0, 202, 154, 59, (byte)packet.Length, 0, 0, 0, original, 0, 0, 0,
            .. packet, 2, 0, 4, 0, 2, 0, 0, 0, 0, 0, 0, 0]);

    private static byte[] Block(uint kind, byte[] body)
    {
        byte[] block = new byte[12 + body.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(block, kind);
        BinaryPrimitives.WriteInt32LittleEndian(block.AsSpan(4), block.Length);
        body.CopyTo(block, 8);
        BinaryPrimitives.WriteInt32LittleEndian(block.AsSpan(^4), block.Length);
        return block;
    }
}
