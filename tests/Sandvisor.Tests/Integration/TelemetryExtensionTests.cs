using System.Buffers.Binary;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class TelemetryExtensionTests
{
    private static readonly TelemetryApiEvent s_create = new(
        2, DateTimeOffset.UnixEpoch, 0x0101, "Process", "NtCreateUserProcess",
        null, null, "0", null, 17, ProcessStartKey: 51, TargetProcessId: 71342);

    private static readonly TelemetryNetworkEvent s_network = new(
        1, DateTimeOffset.UnixEpoch, "TCP", "198.51.100.5", null, 443, null, 17,
        LocalAddress: "192.0.2.4", LocalPort: 51835);

    [Fact]
    public void DenseApiAndSparseEndpointExtensionsKeepTheirOwnRowIndices()
    {
        TelemetryApiEvent[] calls =
        [
            s_create,
            s_create with { Sequence = 3, TargetProcessId = 0 },
            new(4, DateTimeOffset.UnixEpoch, 0x0601, "Network", "WinHttpConnect",
                null, null, null, null, 17, AuxPort: 8443),
        ];
        TelemetryNetworkEvent[] connections =
        [
            s_network with { LocalAddress = null, LocalPort = 0 },
            s_network with { Sequence = 5, ProcessStartKey = 51 },
        ];
        var cpu = new TelemetryProcessCpuDelta(17, 51, 3.5, 4, 8, 200);
        var batch = new GuestTelemetryBatch(5, [], [], [], connections, ApiEvents: calls,
            CategoryDropDelta: new(ApiDropped: 2), ProcessCpuDeltas: [cpu]);
        GuestTelemetryBatch decoded = Decode(Encode(batch));
        Assert.Equal(calls, decoded.ApiEvents);
        Assert.Equal(connections, decoded.Network);
        Assert.Equal(cpu, Assert.Single(decoded.ProcessCpuDeltas!));
        Assert.Equal(batch.CategoryDropDelta, decoded.CategoryDropDelta);
        Assert.True(HookProcessTarget.TryGetPid(decoded.ApiEvents![0], out int child));
        Assert.Equal(s_create.TargetProcessId, child);
    }

    [Fact]
    public void DenseApiTagAndSparseEndpointTagRemainOptionalAndCannotBeInterpretedAsEachOther()
    {
        byte[] api = Encode(new(2, [], [], [], [], ApiEvents: [s_create]));
        byte[] network = Encode(new(1, [], [], [], [s_network]));
        int apiBlock = OnlyBlock(api, 6);
        int endpointBlock = OnlyBlock(network, 7);
        Assert.Equal(s_create, Assert.Single(Decode(api).ApiEvents!));
        Assert.Equal(s_network, Assert.Single(Decode(network).Network));

        // No trailer is the original v1 format. Unrecognized extensions are skipped.
        TelemetryApiEvent legacy = s_create with { TargetProcessId = 0 };
        Assert.Equal(legacy, Assert.Single(Decode(api[..(apiBlock - 9)]).ApiEvents!));
        byte[] future = [.. api];
        future[apiBlock] = 0xee;
        Assert.Equal(legacy, Assert.Single(Decode(future).ApiEvents!));
        future = [.. api];
        future[apiBlock - 5] = 2;
        Assert.Equal(legacy, Assert.Single(Decode(future).ApiEvents!));

        // The legacy sparse endpoint format also used tag 6. Even with an
        // equal row count it must never supply a PID or a port for an API call.
        byte[] oldGuest = [.. network];
        oldGuest[endpointBlock] = 6;
        Assert.Equal(s_network, Assert.Single(Decode(oldGuest).Network));
        byte[] conflicting = [.. oldGuest, .. network.AsSpan(endpointBlock)];
        BinaryPrimitives.WriteInt32LittleEndian(conflicting.AsSpan(endpointBlock - 4), 2);
        Assert.Throws<InvalidDataException>(() => Decode(conflicting));

        byte[] collision = [.. api.AsSpan(0, apiBlock), 6, .. network.AsSpan(endpointBlock + 1)];
        Assert.Throws<InvalidDataException>(() => Decode(collision));
        byte[] reversed = [.. network.AsSpan(0, endpointBlock), 7, .. api.AsSpan(apiBlock + 1)];
        Assert.Throws<InvalidDataException>(() => Decode(reversed));
    }

    [Fact]
    public void PromotedRootKeepsItsRowAndRejectsAmbiguousOrInvalidMarkers()
    {
        DateTimeOffset start = DateTimeOffset.UnixEpoch;
        var child = new TelemetryProcessRecord(11, 10, "child.exe", null, null, start);
        var root = new TelemetryProcessRecord(10, 0, "app.exe", null, null, start, IsTrackedRoot: true,
            ProcessStartKey: 33) { ProvisionalStartUtc = start.AddMilliseconds(50) };
        byte[] wire = Encode(new(1, [child, root], [], [], []));
        int block = OnlyBlock(wire, 8);
        Assert.Equal([child, root], Decode(wire).Processes);
        Assert.Null(Decode(wire[..(block - 9)]).Processes[1].ProvisionalStartUtc);

        byte[] duplicate = [.. wire, .. wire.AsSpan(block)];
        BinaryPrimitives.WriteInt32LittleEndian(duplicate.AsSpan(block - 4), 2);
        Assert.Throws<InvalidDataException>(() => Decode(duplicate));
        byte[] invalid = [.. wire];
        BinaryPrimitives.WriteUInt16LittleEndian(invalid.AsSpan(block + 9), 2);
        Assert.Throws<InvalidDataException>(() => Decode(invalid));
        BinaryPrimitives.WriteInt64LittleEndian(wire.AsSpan(block + 11), long.MaxValue);
        Assert.Throws<InvalidDataException>(() => Decode(wire));
    }

    [Fact]
    public void AmbiguousOrTruncatedExtensionsCannotYieldPartialMetadata()
    {
        byte[] wire = Encode(new(2, [], [], [], [], ApiEvents: [s_create]));
        int block = OnlyBlock(wire, 6);
        Assert.Throws<InvalidDataException>(() => Decode(wire[..^1]));
        Assert.Throws<InvalidDataException>(() => Decode([.. wire, 0]));
        byte[] duplicate = [.. wire, .. wire.AsSpan(block)];
        BinaryPrimitives.WriteInt32LittleEndian(duplicate.AsSpan(block - 4), 2);
        Assert.Throws<InvalidDataException>(() => Decode(duplicate));
        byte[] shortBlock = wire[..^1];
        BinaryPrimitives.WriteInt32LittleEndian(shortBlock.AsSpan(block + 1), shortBlock.Length - block - 5);
        Assert.Throws<InvalidDataException>(() => Decode(shortBlock));
        byte[] badCount = [.. wire];
        BinaryPrimitives.WriteInt32LittleEndian(badCount.AsSpan(block + 5), 0);
        Assert.Throws<InvalidDataException>(() => Decode(badCount));
        byte[] negativePid = [.. wire];
        BinaryPrimitives.WriteInt32LittleEndian(negativePid.AsSpan(block + 9), -1);
        Assert.Throws<InvalidDataException>(() => Decode(negativePid));
        byte[] network = Encode(new(1, [], [], [], [s_network]));
        Assert.Throws<InvalidDataException>(() => Decode(network[..^1]));
    }

    [Fact]
    public void CreationResultsAndExplicitTargetsRejectContradictionsAndDoNotExposePids()
    {
        var created = s_create with
        {
            ApiId = 0x0102, ApiName = "CreateProcessInternalW", ReturnStatus = "1", Flags = 0x0400,
            ArgumentsSummary = "app=private-editor, cmdLine=private-document, childPid=71342, creationFlags=0x0",
        };
        var open = s_create with
        {
            ApiId = 0x0103, ApiName = "NtOpenProcess", Flags = 0x0400, ArgumentsSummary = "targetPid=71342",
        };
        Assert.True(HookProcessTarget.TryGetPid(created, out int child));
        Assert.Equal(created.TargetProcessId, child);
        Assert.True(HookProcessTarget.TryGetPid(open, out int target));
        Assert.Equal(open.TargetProcessId, target);
        foreach (TelemetryApiEvent invalid in new[]
        {
            created with { TargetProcessId = 0 },
            created with { TargetProcessId = 33 },
            created with { ReturnStatus = "0" },
            created with { Source = TelemetrySource.LiveKernel },
            created with { ApiId = 0x0101 },
            created with { ArgumentsSummary = "childPid=71342, childPid=33" },
            s_create with { TargetProcessId = s_create.ProcessId },
            open with { TargetProcessId = 33 },
            open with { Flags = 0x0440 },
            open with { ArgumentsSummary = null },
        })
        {
            Assert.False(HookProcessTarget.TryGetPid(invalid, out int missing));
            Assert.Equal(0, missing);
        }

        var evidence = new DecisionEvidence();
        evidence.Observe(Decode(Encode(new(2, [], [], [], [], ApiEvents: [created]))));
        string observations = evidence.Render();
        Assert.Contains("target=different", observations, StringComparison.Ordinal);
        Assert.DoesNotContain("71342", observations, StringComparison.Ordinal);
        Assert.DoesNotContain("private-", observations, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0x0102, "1", "app=editor, childPid=71342, creationFlags=0x0", false)]
    [InlineData(0x0102, "1", "childPid=33, childPid=71342", false)]
    [InlineData(0x0102, "1", "childPid=33x", false)]
    [InlineData(0x0102, "1", "app=editor, childPid=33, creationFlags=0x0", true)]
    [InlineData(1, "0x0", "child_pid=33, path=editor.exe", true)]
    [InlineData(1, "0x0", "target=editor.exe", true)]
    [InlineData(1, "0x0", null, true)]
    public void UnifiedCreationKeepsConflictsSeparateAndPreservesLegacyEnrichment(
        int apiId, string status, string? summary, bool enrich)
    {
        const string Id = "creation-correlation";
        string folder = Directory.CreateTempSubdirectory().FullName;
        try
        {
            using var db = new SandboxTelemetryDatabase(Id, Id, Path.Combine(folder, "telemetry.db"));
            DateTimeOffset now = DateTimeOffset.UtcNow;
            var created = s_create with
            {
                TimestampUtc = now, ApiId = (uint)apiId, ApiName = "CreateProcessInternalW",
                TargetProcessId = 33, ArgumentsSummary = summary, ReturnStatus = status,
                Flags = apiId == 1 ? 0u : 0x0400u,
            };
            var child = new TelemetryProcessRecord(33, created.ProcessId, "editor.exe", null, null, now,
                ProcessStartKey: 52, ParentProcessStartKey: created.ProcessStartKey, CreationMethod: "ETW");
            var batch = new GuestTelemetryBatch(2, [child], [], [], [], ApiEvents: [created]);
            db.MergeGuestBatch(Id, Decode(Encode(batch)));

            var processes = db.QueryPage(new TelemetryPageQueryRequest(Id, TelemetryPageTab.ProcessTree));
            TelemetryProcessRecord stored = Assert.Single(processes.Processes!);
            Assert.Equal(enrich ? created.ApiName : "ETW", stored.CreationMethod);
            Assert.Equal(enrich ? created.ProcessId : 0, stored.CreatorProcessId);
            var page = db.QueryUnifiedBehaviorPage(new UnifiedBehaviorPageRequest(Id, UnifiedBehaviorDomain.Api));
            if (enrich)
            {
                Assert.Empty(page.Items);
            }
            else
            {
                Assert.Equal(created.ApiName, Assert.Single(page.Items).PrimaryApiName);
            }
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    private static int OnlyBlock(byte[] wire, byte expectedKind)
    {
        Assert.Equal((byte)0, wire[0]);
        Span<byte> magic = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(magic, TelemetryStreamProtocol.ExtensionTrailerMagic);
        int trailer = wire.AsSpan().IndexOf(magic);
        Assert.True(trailer > 0);
        Assert.Equal(1, BinaryPrimitives.ReadInt32LittleEndian(wire.AsSpan(trailer + 5)));
        Assert.Equal(expectedKind, wire[trailer + 9]);
        return trailer + 9;
    }

    private static byte[] Encode(GuestTelemetryBatch batch) =>
        TelemetryStreamProtocol.EncodePayload(new(TelemetryStreamFrameKind.Batch, Batch: batch));

    private static GuestTelemetryBatch Decode(byte[] wire) =>
        TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, wire).Batch!;
}
