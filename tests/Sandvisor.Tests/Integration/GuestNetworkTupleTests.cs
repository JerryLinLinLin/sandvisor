using System.Buffers.Binary;
using System.Net;
using System.Text.Json;
using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Services;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class GuestNetworkTupleTests
{
    private const int Pid = 712_001;
    private const ulong StartKey = 4567;
    private const byte Version = 0;
    private static readonly DateTimeOffset s_time = DateTimeOffset.UnixEpoch.AddDays(20000);

    [Theory]
    [InlineData(12, "TCP", "192.0.2.10", "198.51.100.20")]
    [InlineData(28, "TCP", "2001:db8::1", "2001:db8::2")]
    [InlineData(42, "UDP", "192.0.2.10", "198.51.100.20")]
    [InlineData(58, "UDP", "2001:db8::1", "2001:db8::2")]
    public void KernelEndpointsSurviveDrainAndGuestWireRoundTrip(int eventId, string protocol, string local, string remote)
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        Track(collector);
        byte[] payload = Prefix(local, remote);
        if (protocol == "TCP")
        {
            BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(4), 0);
        }
        collector.HandleKernelNetworkEvent((ushort)eventId, Version, Pid, StartKey, payload, s_time.ToFileTime());
        byte[] wire = JsonSerializer.SerializeToUtf8Bytes(
            collector.DrainOrGetSince(0), SandvisorIpcJsonContext.Default.GuestTelemetryBatch);
        var batch = Assert.IsType<GuestTelemetryBatch>(
            JsonSerializer.Deserialize(wire, SandvisorIpcJsonContext.Default.GuestTelemetryBatch));
        var promoted = Assert.Single(batch.Processes, p => p.ProcessId == Pid);
        Assert.Equal(s_time.AddSeconds(-1), promoted.StartedAtUtc);
        Assert.True(promoted.ProvisionalStartUtc > promoted.StartedAtUtc);
        TelemetryNetworkEvent row = Assert.Single(batch.Network);
        Assert.Equal(protocol, row.Protocol);
        Assert.Equal(local, row.LocalAddress);
        Assert.Equal((ushort)51000, row.LocalPort);
        Assert.Equal(remote, row.RemoteEndpoint);
        Assert.Equal((ushort)8080, row.RemotePort);
        Assert.Equal(Pid, row.ProcessId);
        Assert.Equal(StartKey, row.ProcessStartKey);
        Assert.Equal(s_time, row.TimestampUtc);
        Assert.Equal(protocol == "TCP" ? 0L : 132L, row.BytesSent);
    }

    [Fact]
    public void MissingTupleOrProvenanceKeepsLegacyRemoteFactsWithoutStrengtheningOwnership()
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        Track(collector);
        const string Remote = "198.51.100.20";
        long time = s_time.ToFileTime();
        byte[] payload = Prefix("192.0.2.10", Remote);
        collector.HandleKernelNetworkEvent(12, Version, Pid, StartKey, payload.AsSpan(0, 18), time);
        collector.HandleKernelNetworkEvent(12, Version, Pid, StartKey, payload.AsSpan(0, 19), time);
        collector.HandleKernelNetworkEvent(12, byte.MaxValue, Pid, StartKey, payload, time);
        collector.HandleKernelNetworkEvent(12, Version, Pid, 0, payload, time);
        collector.HandleKernelNetworkEvent(12, Version, Pid + 1, StartKey, payload, time);
        collector.HandleKernelNetworkEvent(12, Version, Pid, StartKey, payload, 0);
        collector.HandleKernelNetworkEvent(12, Version, Pid, StartKey, Prefix("0.0.0.0", Remote), time);
        BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(18), 0);
        collector.HandleKernelNetworkEvent(12, Version, Pid, StartKey, payload, time);

        // Unsupported events, missing destination port and a previous generation are still ignored.
        collector.HandleKernelNetworkEvent(13, Version, Pid, StartKey, payload, time);
        collector.HandleKernelNetworkEvent(12, Version, Pid, StartKey, payload.AsSpan(0, 17), time);
        collector.HandleKernelNetworkEvent(12, Version, Pid, StartKey - 1, payload, time);
        IReadOnlyList<TelemetryNetworkEvent> rows = collector.DrainOrGetSince(0).Network;
        Assert.Equal(8, rows.Count);
        Assert.All(rows, row =>
        {
            Assert.Equal(Remote, row.RemoteEndpoint);
            Assert.Equal((ushort)8080, row.RemotePort);
            Assert.Null(row.LocalAddress);
            Assert.Equal((ushort)0, row.LocalPort);
        });
    }

    [Theory]
    [InlineData(12, "192.0.2.10", "198.51.100.20")]
    [InlineData(28, "2001:db8::1", "2001:db8::2")]
    public void IdleContextTcpCompletionUsesTheLivePayloadOwnerOnlyAfterItsStart(
        int eventId, string local, string remote)
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        Track(collector);
        byte[] bytes = Prefix(local, remote);
        // Draining the synthetic PID polls for exit. Keep both completions in a single page.
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4), 0);
        collector.HandleKernelNetworkEvent((ushort)eventId, Version, 0, 42, bytes, s_time.AddSeconds(-2).ToFileTime());
        collector.HandleKernelNetworkEvent((ushort)eventId, Version, 0, 42, bytes, s_time.AddSeconds(-1).ToFileTime());
        collector.HandleKernelNetworkEvent((ushort)eventId, Version, 0, 42, bytes, s_time.ToFileTime());
        var network = collector.DrainOrGetSince(0).Network;
        Assert.Equal(3, network.Count);
        Assert.All(network.Take(2), item =>
        {
            Assert.Equal(remote, item.RemoteEndpoint);
            Assert.Equal(0, item.ProcessId);
            Assert.Equal(0UL, item.ProcessStartKey);
            Assert.Null(item.LocalAddress);
            Assert.Equal(0, item.LocalPort);
        });
        TelemetryNetworkEvent row = network[2];
        Assert.Equal(0, row.BytesSent);
        Assert.Equal(Pid, row.ProcessId);
        Assert.Equal(StartKey, row.ProcessStartKey);
        Assert.Equal(local, row.LocalAddress);
        Assert.Equal((ushort)51000, row.LocalPort);
    }

    [Fact]
    public void ProvisionalRootKeepsRemoteEvidenceWithoutAttribution()
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.RegisterTrackedRootProcess(Pid, @"C:\Synthetic\test.exe", suppressLateAttach: true);
        byte[] bytes = Prefix("192.0.2.10", "198.51.100.20");
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4), 0);
        collector.HandleKernelNetworkEvent(12, Version, 0, 42, bytes, s_time.ToFileTime());
        var item = Assert.Single(collector.DrainOrGetSince(0).Network);
        Assert.Equal("198.51.100.20", item.RemoteEndpoint);
        Assert.Equal(0, item.ProcessId);
        Assert.Equal(0UL, item.ProcessStartKey);
        Assert.Null(item.LocalAddress);
    }

    [Fact]
    public void ConnectCompletionOnAnotherThreadUsesOnlyThePayloadGeneration()
    {
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        Track(collector);
        byte[] bytes = Prefix("192.0.2.10", "198.51.100.20");
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4), 0);
        long time = s_time.ToFileTime();
        collector.HandleKernelNetworkEvent(12, Version, Pid + 1, 42, bytes, time);
        collector.HandleKernelNetworkEvent(12, Version, Pid + 1, StartKey, bytes, time);
        collector.HandleKernelNetworkEvent(12, Version, Pid + 1, 42, bytes, 0);
        collector.HandleKernelNetworkEvent(12, 1, Pid + 1, 42, bytes, time);
        var rows = collector.DrainOrGetSince(0).Network;
        Assert.Equal(4, rows.Count);
        Assert.Equal(Pid, rows[0].ProcessId);
        Assert.Equal(StartKey, rows[0].ProcessStartKey);
        Assert.Equal(51000, rows[0].LocalPort);
        Assert.All(rows.Skip(1), row =>
        {
            Assert.Equal(0, row.ProcessId);
            Assert.Equal(0UL, row.ProcessStartKey);
            Assert.Null(row.LocalAddress);
        });
    }

    private static void Track(KernelTelemetryCollector collector)
    {
        const string Image = @"C:\Synthetic\paper-reader.exe";
        collector.RegisterTrackedRootProcess(Pid, Image, suppressLateAttach: true);
        collector.RecordProcessStart(Pid, 4, Image, startedAtUtc: s_time.AddSeconds(-1), processStartKey: StartKey);
    }

    private static byte[] Prefix(string local, string remote)
    {
        byte[] source = IPAddress.Parse(local).GetAddressBytes();
        byte[] destination = IPAddress.Parse(remote).GetAddressBytes();
        byte[] payload = new byte[12 + source.Length + destination.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(payload, Pid);
        BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(4), 132);
        destination.CopyTo(payload, 8);
        source.CopyTo(payload, 8 + destination.Length);
        BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(payload.Length - 4), 8080);
        BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(payload.Length - 2), 51000);
        return payload;
    }
}
