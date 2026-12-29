using System.Buffers.Binary;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class NetworkTupleStreamTests
{
    private static readonly TelemetryNetworkEvent s_row = new(
        1, DateTimeOffset.UnixEpoch, "TCP", "198.51.100.20", null, 8080, null, 71,
        ProcessStartKey: 101, LocalAddress: "192.0.2.10", LocalPort: 51000);

    [Fact]
    public void SparseEndpointsRoundTripOnlyCompleteNumericPairsInTheirOriginalRows()
    {
        TelemetryNetworkEvent[] rows =
        [
            s_row,
            s_row with { Sequence = 2, LocalAddress = null },
            s_row with { Sequence = 3, LocalPort = 0 },
            s_row with { Sequence = 4, LocalAddress = "private-marker.invalid" },
            s_row with { Sequence = 5, LocalAddress = "0.0.0.0" },
            s_row with { Sequence = 6, LocalAddress = "192.0.522" },
            s_row with { Sequence = 7, LocalAddress = "fe80::1%3" },
            s_row with { Sequence = 8, LocalAddress = "2001:0DB8::A", LocalPort = 65535, RemoteEndpoint = "2001:db8::b" },
        ];
        GuestTelemetryBatch batch = Decode(Encode(new(rows.Length, [], [], [], rows)));
        Assert.Equal(rows.Length, batch.Network.Count);
        Assert.Equal(s_row, batch.Network[0]);
        for (int i = 1; i < rows.Length - 1; i++)
        {
            Assert.Equal(rows[i] with { LocalAddress = null, LocalPort = 0 }, batch.Network[i]);
        }
        Assert.Equal(rows[^1] with { LocalAddress = "2001:db8::a" }, batch.Network[^1]);
    }

    [Fact]
    public void UnknownBlockCanBeSkippedBetweenStartKeysAndCpuWithoutChangingLegacyFields()
    {
        var cpu = new TelemetryProcessCpuDelta(71, 101, 5, 101, 22, 100);
        var batch = new GuestTelemetryBatch(1, [], [], [], [s_row], ProcessCpuDeltas: [cpu]);
        byte[] wire = Encode(batch);
        int offset = EndpointBlock(wire);
        wire[offset] = 0xfe;
        GuestTelemetryBatch skipped = Decode(wire);
        TelemetryNetworkEvent legacy = s_row with { LocalAddress = null, LocalPort = 0 };
        Assert.Equal(legacy, Assert.Single(skipped.Network));
        Assert.Equal(cpu, Assert.Single(skipped.ProcessCpuDeltas!));

        byte[] old = Encode(batch with { Network = [legacy] });
        Assert.Equal(legacy, Assert.Single(Decode(old).Network));
        Assert.Equal(old, Encode(batch with { Network = [s_row with { LocalAddress = "private-marker.invalid" }] }));
    }

    [Fact]
    public void RejectsRepeatedBlocksAndBadCountsIndicesPortsLengthsAndAddresses()
    {
        byte[] wire = Encode(new(1, [], [], [], [s_row with { ProcessStartKey = 0 }]));
        int block = EndpointBlock(wire);
        // Type, length, count, row, port, address length, address.
        foreach ((int position, byte bad) in new (int, byte)[] { (5, 0), (5, 2), (9, 1), (13, 5), (14, 255) })
        {
            byte[] corrupt = [.. wire];
            corrupt[block + position] = bad;
            Assert.Throws<InvalidDataException>(() => Decode(corrupt));
        }

        byte[] zeroPort = [.. wire];
        BinaryPrimitives.WriteUInt16LittleEndian(zeroPort.AsSpan(block + 11), 0);
        Assert.Throws<InvalidDataException>(() => Decode(zeroPort));

        byte[] repeatedRow = Encode(new(2, [], [], [], [s_row, s_row with { Sequence = 2 }]));
        int secondRow = EndpointBlock(repeatedRow) + 9 + 9;
        BinaryPrimitives.WriteUInt16LittleEndian(repeatedRow.AsSpan(secondRow), 0);
        Assert.Throws<InvalidDataException>(() => Decode(repeatedRow));

        byte[] duplicate = [.. wire, .. wire.AsSpan(block)];
        BinaryPrimitives.WriteInt32LittleEndian(duplicate.AsSpan(block - 4), 2);
        Assert.Throws<InvalidDataException>(() => Decode(duplicate));
    }

    private static int EndpointBlock(byte[] wire)
    {
        // Single-event control stays below the compression threshold.
        Assert.Equal((byte)0, wire[0]);
        Span<byte> magic = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(magic, TelemetryStreamProtocol.ExtensionTrailerMagic);
        int start = wire.AsSpan().IndexOf(magic);
        Assert.True(start > 0);
        int offset = start + 9;
        while (offset < wire.Length && wire[offset] != 7)
        {
            offset += 5 + BinaryPrimitives.ReadInt32LittleEndian(wire.AsSpan(offset + 1));
        }

        Assert.True(offset < wire.Length);
        return offset;
    }

    private static byte[] Encode(GuestTelemetryBatch batch) =>
        TelemetryStreamProtocol.EncodePayload(new(TelemetryStreamFrameKind.Batch, Batch: batch));

    private static GuestTelemetryBatch Decode(byte[] payload) =>
        TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, payload).Batch!;
}
