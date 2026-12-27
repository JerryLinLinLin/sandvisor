using System.Buffers.Binary;
using System.Net;
using System.Text;
using System.Text.Json;
using Sandvisor.Analysis;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Services;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorSocketTests
{
    private const string Agent = "guest-agent-1";
    private const int Pid = 813_045;
    private const ulong StartKey = (1UL << 48) | 42;
    private const string Local = "192.0.2.3";
    private const string Remote = "198.51.100.6";
    private static readonly DateTimeOffset s_time = DateTimeOffset.UnixEpoch.AddSeconds(1_700_000_000);

    [Theory]
    [InlineData(Local, Remote, false)]
    [InlineData("2001:db8::3", "2001:db8::6", true)]
    public void AddressesAndBigEndianPortsNeedACompleteKnownLayout(string local, string remote, bool ipv6)
    {
        long time = s_time.ToFileTime();
        byte[] fields = [.. IPAddress.Parse(remote).GetAddressBytes(), .. IPAddress.Parse(local).GetAddressBytes(),
            0x01, 0xBB, 0xC0, 0x01];
        var observed = KernelTelemetryCollector.DecodeSocketEndpoints(ipv6, 0, time, fields);
        Assert.True(observed.HasValue);
        Assert.Equal((remote, (ushort)443, local, (ushort?)49153), observed.Value);
        Assert.Null(KernelTelemetryCollector.DecodeSocketEndpoints(ipv6, 0, time, fields.AsSpan(..^3)));
        Assert.Null(KernelTelemetryCollector.DecodeSocketEndpoints(ipv6, 0, time, fields.AsSpan(..^1))?.LocalPort);
        Assert.Null(KernelTelemetryCollector.DecodeSocketEndpoints(ipv6, 255, time, fields)?.Local);
        Assert.Null(KernelTelemetryCollector.DecodeSocketEndpoints(ipv6, 0, 0, fields)?.Local);
    }

    [Theory]
    [InlineData(12, Local, Remote, "TCP", "Connect")]
    [InlineData(28, "2001:db8::3", "2001:db8::6", "TCP", "Connect")]
    [InlineData(42, Local, Remote, "UDP", "Send")]
    [InlineData(58, "2001:db8::3", "2001:db8::6", "UDP", "Send")]
    public void KernelSocketPrefixesCarryBothEndpointsAndRejectUnverifiedGeneration(
        int id, string local, string remote, string protocol, string operation)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Guest path normalization requires QueryDosDeviceW.");
        const string Image = @"C:\Demo\Viewer.exe";
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.AddWatchedLaunchPaths([Image]);
        collector.RecordProcessStart(Pid, 0, Image, startedAtUtc: s_time, processStartKey: StartKey);
        byte[] payload = [0, 0, 0, 0, 24, 0, 0, 0, .. IPAddress.Parse(remote).GetAddressBytes(),
            .. IPAddress.Parse(local).GetAddressBytes(), 0x01, 0xBB, 0xC0, 0x01];
        BinaryPrimitives.WriteInt32LittleEndian(payload, Pid);
        long time = s_time.AddMilliseconds(100).ToFileTime();
        collector.HandleKernelNetworkEvent((ushort)id, 0, Pid, StartKey, payload, time);
        collector.HandleKernelNetworkEvent((ushort)id, 0, Pid, StartKey, payload.AsSpan(..^2), time + 1);
        collector.HandleKernelNetworkEvent((ushort)id, 0, Pid, StartKey + 1, payload, time + 2);
        collector.HandleKernelNetworkEvent((ushort)id, 255, Pid, StartKey, payload, time + 3);
        // The payload may have been reported by a different process. Its header key is unrelated.
        collector.HandleKernelNetworkEvent((ushort)id, 0, Pid + 1, StartKey + 1, payload, time + 4);
        collector.RecordProcessStop(Pid, 0, s_time.AddSeconds(1), StartKey);
        GuestTelemetryBatch batch = collector.DrainOrGetSince(0, Agent);
        Assert.Equal(4, batch.Network.Count);
        TelemetryNetworkEvent first = batch.Network[0];
        Assert.Equal((protocol, operation, local, remote), (first.Protocol, first.Operation, first.LocalAddress, first.RemoteEndpoint));
        Assert.Equal<ushort?>(49153, first.LocalPort);
        Assert.Equal(443, first.RemotePort);
        Assert.Equal(first with { Sequence = first.Sequence + 3, TimestampUtc = first.TimestampUtc.AddTicks(4) },
            batch.Network[^1]);
        Assert.All(batch.Network.Skip(1).Take(2), incomplete =>
        {
            Assert.Null(incomplete.LocalAddress);
            Assert.Null(incomplete.LocalPort);
            Assert.Null(incomplete.Operation);
        });
    }

    [Fact]
    public void FileAndRegistryHeaderGenerationMustNotContradictTheTrackedProcess()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Guest path normalization requires QueryDosDeviceW.");
        const string Image = @"C:\Demo\Viewer.exe";
        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.AddWatchedLaunchPaths([Image]);
        collector.RecordProcessStart(Pid, 0, Image, startedAtUtc: s_time, processStartKey: StartKey);
        long time = s_time.AddMilliseconds(100).ToFileTime();
        foreach (ulong headerKey in new[] { StartKey + 1, 0UL, StartKey })
        {
            byte[] create = [.. new byte[36], .. Encoding.Unicode.GetBytes($@"C:\Demo\Document{headerKey}.txt" + "\0")];
            byte[] delete = [.. new byte[12], .. Encoding.Unicode.GetBytes(@"\REGISTRY\MACHINE\Software\Demo" + "\0Key\0")];
            collector.HandleKernelFileEvent(30, 0, Pid, headerKey, 8, create, time++);
            collector.HandleKernelRegistryEvent(6, 0, Pid, headerKey, 8, delete, time++);
        }
        collector.RecordProcessStop(Pid, 0, s_time.AddSeconds(1), StartKey);
        GuestTelemetryBatch page = collector.DrainOrGetSince(0, Agent);
        Assert.Equal([time - 4, time - 2], page.Files.Select(item => item.TimestampUtc.ToFileTime()));
        Assert.Equal([time - 3, time - 1], page.Registry.Select(item => item.TimestampUtc.ToFileTime()));
    }

    [Fact]
    public void WireEvidenceRequiresMatchingAgentGenerationAndLifetime()
    {
        var actor = new TelemetryProcessRecord(Pid, 0, "example.exe", null, null, s_time, ProcessStartKey: StartKey);
        var socket = new TelemetryNetworkEvent(1, s_time.AddSeconds(1), "TCP", Remote, null, 443, null, Pid,
            ProcessStartKey: StartKey) { LocalAddress = Local, LocalPort = 49153, Operation = "Connect" };
        var batch = new GuestTelemetryBatch(1, [actor], [], [], [socket], AgentInstanceId: Agent);
        var format = SandvisorIpcJsonContext.Default.GuestTelemetryBatch;
        byte[] serialized = JsonSerializer.SerializeToUtf8Bytes(batch, format);
        GuestTelemetryBatch decoded = Assert.IsType<GuestTelemetryBatch>(JsonSerializer.Deserialize(serialized, format));
        var scope = new NetworkCorrelationScope(Guid.NewGuid(), Guid.NewGuid(), new string('a', 64), Agent);
        var aliases = new Dictionary<ulong, string> { [StartKey] = "actor-1" };
        CancellationToken token = TestContext.Current.CancellationToken;
        ProcessNetworkTelemetry Project(GuestTelemetryBatch page) =>
            SocketEvidenceAdapter.Project(scope, page, 3, true, aliases, token);

        ProcessNetworkTelemetry events = Project(decoded);
        Assert.True(events.Complete);
        long timestamp = socket.TimestampUtc.ToUnixTimeMilliseconds() * 1_000;
        var packet = new CapturedFlowPacket(NetworkTransport.Tcp, Local, 49153, Remote, 443, "test", timestamp);
        var capture = new NetworkCaptureBatch(scope.Run, scope.Epoch, scope.CaptureSha256, true, 0, 0, 0, false, [packet], Agent);
        CorrelatedFlow flow = Assert.Single(NetworkFlowCorrelator.Correlate(scope, capture, events, cancellationToken: token).Flows);
        Assert.Equal(FlowAttributionStrength.Exact, flow.Strength);
        Assert.Equal(3, flow.SliceIndex);
        Assert.Equal(1, flow.SocketOrdinal);

        Assert.False(Project(decoded with { AgentInstanceId = "previous" }).Complete);
        Assert.False(Project(decoded with { Processes = [] }).Complete);
        Assert.False(Project(decoded with { Processes = [actor with { ProcessStartKey = StartKey + 1 }] }).Complete);
        Assert.False(Project(decoded with { Processes = [actor with { IsAlive = false, ExitedAtUtc = socket.TimestampUtc }] }).Complete);
        Assert.False(Project(decoded with { Network = [socket with { LocalAddress = null }] }).Complete);
        ProcessNetworkTelemetry loss = Project(decoded with { HealthMetrics = [new(s_time, "test", 5, 0, 0)] });
        Assert.Equal(5, loss.EventsLost);
        Assert.Equal(0, NetworkFlowCorrelator.Correlate(scope, capture, loss, cancellationToken: token).ExactLinks);
    }

    [Fact]
    public void ProcessOnlyExitRevisionClosesThePriorWitnessWithoutChangingFrozenReceipts()
    {
        var adapter = new SocketEvidenceAdapter(Guid.NewGuid(), Guid.NewGuid(), Agent);
        SocketEvidenceStatus status = adapter.Status;
        var actor = new TelemetryProcessRecord(Pid, 0, "demo.exe", null, null, s_time, ProcessStartKey: StartKey);
        DateTimeOffset time = s_time.AddSeconds(1);
        var socket = new TelemetryNetworkEvent(1, time, "TCP", Remote, null, 443, null, Pid,
            ProcessStartKey: StartKey) { LocalAddress = Local, LocalPort = 49153, Operation = "Connect" };
        var page = new GuestTelemetryBatch(1, [actor], [], [], [socket], AgentInstanceId: Agent, ProcessRevision: 1);
        var slice = new ObservationSlice(status.Run, status.Epoch, 1, time, false, 1, 0, 0, 0, 0, 1, []);
        adapter.Observe(page, slice, 0);
        ProcessNetworkTelemetry original = adapter.ClientSnapshot();
        var exited = actor with { IsAlive = false, ExitedAtUtc = time.AddMilliseconds(20) };
        adapter.Observe(page with { Processes = [exited], Network = [], ProcessRevision = 2 }, slice, 1);
        ProcessNetworkTelemetry closed = adapter.ClientSnapshot();
        Assert.True(closed.Complete);
        Assert.Null(Assert.Single(original.Events).ProcessExitUs);
        long exitUs = exited.ExitedAtUtc.Value.ToUnixTimeMilliseconds() * 1000;
        Assert.Equal(exitUs, Assert.Single(closed.Events).ProcessExitUs);

        var scope = new NetworkCorrelationScope(status.Run, status.Epoch, new string('b', 64), closed.BootId);
        int Links(long timestamp)
        {
            var packet = new CapturedFlowPacket(NetworkTransport.Tcp, Local, 49153, Remote, 443, "test", timestamp);
            var capture = new NetworkCaptureBatch(scope.Run, scope.Epoch, scope.CaptureSha256, true, 0, 0, 0, false, [packet]);
            return NetworkFlowCorrelator.Correlate(scope, capture, closed,
                cancellationToken: TestContext.Current.CancellationToken).ExactLinks;
        }
        Assert.Equal(1, Links(exitUs - 1));
        Assert.Equal(0, Links(exitUs));

        adapter.Observe(page with { Processes = [actor], Network = [], ProcessRevision = 3 }, slice, 1);
        Assert.False(adapter.Status.Complete);
        Assert.Empty(adapter.ClientSnapshot().Events);
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void CommittedSlicesBindOnlyToFreshSocketLifetimes(bool captureSlices, bool captureSockets)
    {
        string root = Directory.CreateTempSubdirectory("InspectorSocket-").FullName;
        try
        {
            Guid vm = Guid.NewGuid();
            var profile = new DetectionProfile([DetectionProfile.Bundle("community")])
            {
                CaptureBehaviorSlices = captureSlices,
                CaptureSocketEvidence = captureSockets,
            };
            string path = Path.Combine(root, "inspector.db");
            using var db = new SandboxTelemetryDatabase("example", "Example", path, rules: profile);
            var actor = new TelemetryProcessRecord(Pid, 0, "demo.exe", null, null, s_time, ProcessStartKey: StartKey);
            var start = new GuestTelemetryBatch(0, [actor], [], [], [], AgentInstanceId: Agent, ProcessRevision: 1);
            const string Owner = "owner-1";
            db.MergeGuestBatch(null, start, vm, ownerSid: Owner);
            var socket = new TelemetryNetworkEvent(1, s_time.AddSeconds(1), "TCP", Remote, null, 443, null, Pid,
                ProcessStartKey: StartKey) { Operation = "Connect", LocalAddress = Local, LocalPort = 49153 };
            var first = start with { Processes = [], LastSequence = 1, Network = [socket] };
            db.MergeGuestBatch(null, first, vm);
            db.MergeGuestBatch(null, first, vm); // Replayed page cannot add another witness.
            TelemetrySummaryResponse Request(SocketEvidenceQuery query, string caller = Owner) =>
                db.GetSummary(null, true, true, false, socketAccess: new(query, new CallerIdentityInfo(17, caller), false));
            BehaviorRuleSummary Summary() =>
                Assert.IsType<BehaviorRuleSummary>(db.GetSummary(null, true, true, false).BehaviorRules);
            Assert.Null(db.GetSummary(null, true, true, false).SocketEvidence);
            BehaviorRuleSummary view = Summary();
            if (!captureSlices || !captureSockets)
            {
                Assert.Null(view.SocketEvidence);
                return;
            }

            SocketEvidenceStatus status = Assert.IsType<SocketEvidenceStatus>(view.SocketEvidence);
            Assert.True(status.Complete);
            Assert.Equal(1, status.TupleCount);
            var query = new SocketEvidenceQuery(status.Run, status.Epoch);
            Assert.Null(Request(query with { Epoch = Guid.NewGuid() }).SocketEvidence);
            Assert.Null(Request(query, "somebody-else").SocketEvidence);
            var request = new IpcRequest("1", IpcCommandNames.GetSandboxTelemetrySummary, SandboxId: "example");
            var format = SandvisorIpcJsonContext.Default;
            Assert.DoesNotContain("socketEvidence", JsonSerializer.Serialize(request, format.IpcRequest), StringComparison.Ordinal);
            string json = JsonSerializer.Serialize(request with { SocketEvidence = query }, format.IpcRequest);
            IpcRequest decoded = Assert.IsType<IpcRequest>(JsonSerializer.Deserialize(json, format.IpcRequest));
            Assert.Equal(query, decoded.SocketEvidence);
            var reply = new IpcResponse("1", true, TelemetrySummary: Request(decoded.SocketEvidence!));
            string response = JsonSerializer.Serialize(reply, format.IpcResponse);
            Assert.DoesNotContain(Agent, response, StringComparison.Ordinal);
            IpcResponse received = Assert.IsType<IpcResponse>(JsonSerializer.Deserialize(response, format.IpcResponse));
            ProcessNetworkTelemetry evidence = Assert.IsType<ProcessNetworkTelemetry>(received.TelemetrySummary?.SocketEvidence);
            Assert.False(string.IsNullOrEmpty(evidence.BootId));
            Assert.Equal(evidence.BootId, Request(query).SocketEvidence?.BootId);
            ProcessTupleEvidence receipt = Assert.Single(evidence.Events);
            Assert.Equal(view.Window!.Slices[^1].Index, receipt.SliceIndex);
            Assert.Equal(1, receipt.SocketOrdinal);
            Assert.Equal(Local, receipt.LocalAddress);

            var second = first with { LastSequence = 2, ProcessRevision = 2, Network = [socket with { Sequence = 2 }] };
            db.MergeGuestBatch(null, second, vm);
            Assert.True(Summary().SocketEvidence is { TupleCount: 1, Complete: false });
            db.MergeGuestBatch(null, first with { AgentInstanceId = "new-agent" }, vm);
            Assert.Null(Request(query).SocketEvidence);
            Assert.True(Summary().SocketEvidence is { TupleCount: 0, Complete: false });
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}
