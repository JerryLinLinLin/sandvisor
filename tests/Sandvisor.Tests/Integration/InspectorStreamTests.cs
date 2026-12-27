using System.Buffers.Binary;
using Sandvisor.Analysis;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorStreamTests
{
    private const string Agent = "agent-1";
    private const ulong Key = (1UL << 48) | 7;
    private static readonly DateTimeOffset s_time = DateTimeOffset.UnixEpoch.AddDays(20_000);

    [Fact]
    public async Task StreamPreservesRuleAndSocketEvidenceWithoutChangingTheNextLegacyFrame()
    {
        var actor = new TelemetryProcessRecord(42, 0, "writer.exe", null, null, s_time, ProcessStartKey: Key);
        DateTimeOffset observed = s_time.AddSeconds(1);
        var rename = new TelemetryFileEvent(1, observed, "Renamed", @"C:\new.txt", null, 42,
            OldPath: @"C:\old.txt", ProcessStartKey: Key);
        var setting = new TelemetryRegistryEvent(2, observed, "SetValue", @"HKCU\Demo", "Flag", "1", null, 42,
            ProcessStartKey: Key);
        var socket = new TelemetryNetworkEvent(3, observed, "TCP", "198.51.100.1", null, 443, null, 42,
            ProcessStartKey: Key) { LocalAddress = "192.0.2.1", LocalPort = 53000, Operation = "Connect" };
        var legacy = new TelemetryNetworkEvent(4, observed, "UDP", "192.0.2.2", null, 53, null, 42);
        var page = new GuestTelemetryBatch(4, [actor], [rename], [setting], [socket, legacy],
            new Dictionary<string, string> { ["writer.exe"] = "AA==" }, Agent);
        var next = new GuestTelemetryBatch(5, [], [], [], [legacy with { Sequence = 5 }], AgentInstanceId: Agent);
        CancellationToken token = TestContext.Current.CancellationToken;
        using var stream = new MemoryStream();
        await TelemetryStreamProtocol.WriteFrameAsync(stream,
            new(TelemetryStreamFrameKind.DyingGasp, TelemetryStreamBatchFlags.DyingGasp, page), token);
        await TelemetryStreamProtocol.WriteFrameAsync(stream, new(TelemetryStreamFrameKind.Batch, Batch: next), token);
        stream.Position = 0;
        TelemetryStreamFrame? frame = await TelemetryStreamProtocol.ReadFrameAsync(stream, token);
        GuestTelemetryBatch decoded = Assert.IsType<GuestTelemetryBatch>(frame?.Batch);
        Assert.Equal(TelemetryStreamBatchFlags.DyingGasp, frame!.Flags);
        Assert.Equal("AA==", decoded.ProcessIconsBase64!["writer.exe"]);
        var events = OpenEventAdapter.Project(decoded, out bool partial, out _);
        Assert.False(partial);
        Assert.Equal(rename.OldPath, Assert.Single(events, e => e.Event == "file.rename").Fields["oldPath"]);
        Assert.All(events.Where(e => e.Sequence is >= 1 and <= 3), e => Assert.Equal(Key, e.ProcessStartKey));
        Assert.Equal(setting, Assert.Single(decoded.Registry));
        var scope = new NetworkCorrelationScope(Guid.NewGuid(), Guid.NewGuid(), new string('a', 64), Agent);
        ProcessNetworkTelemetry sockets = SocketEvidenceAdapter.Project(scope, decoded, 1, true,
            new Dictionary<ulong, string> { [Key] = "actor-1" }, token);
        Assert.False(sockets.Complete);
        Assert.Equal(socket, decoded.Network[0]);
        Assert.Equal(legacy, decoded.Network[1]);
        Assert.Equal(1, Assert.Single(sockets.Events).SocketOrdinal);
        TelemetryStreamFrame? following = await TelemetryStreamProtocol.ReadFrameAsync(stream, token);
        Assert.Equal(legacy with { Sequence = 5 }, Assert.Single(following!.Batch!.Network));
        Assert.Null(await TelemetryStreamProtocol.ReadFrameAsync(stream, token));
    }

    [Fact]
    public void LegacyPrefixRemainsReadableAndMalformedEvidenceIsRejected()
    {
        var item = new TelemetryNetworkEvent(1, s_time, "TCP", "192.0.2.1", null, 443, null, 42);
        var page = new GuestTelemetryBatch(1, [], [], [], [item]);
        const TelemetryStreamFrameKind Kind = TelemetryStreamFrameKind.Batch;
        byte[] legacy = TelemetryStreamProtocol.EncodePayload(new(Kind, Batch: page));
        byte[] enriched = TelemetryStreamProtocol.EncodePayload(new(Kind,
            Batch: page with { Network = [item with { ProcessStartKey = Key }] }));

        // This short frame is uncompressed and the key adds no table strings.
        Assert.True(enriched.AsSpan().StartsWith(legacy));
        Assert.Equal(item, Assert.Single(TelemetryStreamProtocol.DecodePayload(Kind, legacy).Batch!.Network));
        Assert.Equal(Key, Assert.Single(TelemetryStreamProtocol.DecodePayload(Kind, enriched).Batch!.Network).ProcessStartKey);
        Assert.Throws<InvalidDataException>(() => TelemetryStreamProtocol.DecodePayload(Kind, enriched.AsSpan()[..^1]));
        Assert.Throws<InvalidDataException>(() => TelemetryStreamProtocol.DecodePayload(Kind, [.. enriched, 0]));
        BinaryPrimitives.WriteInt32LittleEndian(enriched.AsSpan()[^8..], ushort.MaxValue + 1);
        Assert.Throws<InvalidDataException>(() => TelemetryStreamProtocol.DecodePayload(Kind, enriched));
        BinaryPrimitives.WriteInt32LittleEndian(enriched.AsSpan()[^8..], -1);
        BinaryPrimitives.WriteInt32LittleEndian(enriched.AsSpan()[^4..], int.MaxValue);
        Assert.Throws<InvalidDataException>(() => TelemetryStreamProtocol.DecodePayload(Kind, enriched));
    }

    [Fact]
    public void RenameOriginsShareTheUncompressedFrameBudget()
    {
        // Distinct, individually legal UTF-8 strings. Compression must not hide their total.
        const int Characters = TelemetryStreamProtocol.MaxStringUtf8Bytes / 3;
        const int Count = TelemetryStreamProtocol.MaxDecompressedFrameBytes / (Characters * 3) + 1;
        TelemetryFileEvent[] files = Enumerable.Range(1, Count)
            .Select(i => new TelemetryFileEvent(i, s_time, "Renamed", @"C:\new.txt", null, 42,
                OldPath: new string((char)(0x4E00 + i), Characters), ProcessStartKey: Key))
            .ToArray();
        var page = new GuestTelemetryBatch(Count, [], files, [], []);
        Assert.Throws<InvalidDataException>(() =>
            TelemetryStreamProtocol.EncodePayload(new(TelemetryStreamFrameKind.Batch, Batch: page)));
    }
}
