using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class LaunchConsumerTests
{
    private const string Destination = @"C:\Users\Guest\Desktop\private (2).ps1";
    private static readonly DateTimeOffset s_delivered = DateTimeOffset.UnixEpoch.AddDays(19000);
    private static readonly Guid s_runtime = Guid.NewGuid();
    private static readonly LaunchFileEvidence s_file = new(LaunchImageKind.ScriptNameHint, LaunchSignature.Unknown,
        512, new string('A', 64), false);
    private static readonly CopiedInBaselineFile s_delivery = new(Destination, s_file.SizeBytes, s_delivered.UtcDateTime,
        s_file.Sha256, s_file, s_runtime, s_delivered);
    private static readonly TelemetryProcessRecord s_editor = new(75321, 0, "private-editor.exe",
        @"C:\Editor\private-editor.exe", "private-command", s_delivered.AddMinutes(-5), ProcessStartKey: 105321);
    private static readonly TelemetryProcessRecord s_helper = new(75322, 0, "private-helper.exe",
        @"C:\App\private-helper.exe", Destination, s_delivered.AddSeconds(1), IsTrackedRoot: true, ProcessStartKey: 105322);
    private static readonly TelemetryFileEvent s_read = new(10, s_delivered.AddSeconds(2), "Read", Destination,
        s_editor.ImageName, s_editor.ProcessId, 128, ProcessStartKey: s_editor.ProcessStartKey);
    private static readonly DetectionAnalysisResponse s_analysis = new("fixture", 1, 1, true, false, 100, 100, 0,
        DetectionVerdict.Safe, 100, false, null, 0, [], [], [], [], [], "Offline Baseline", true);

    [Fact]
    public void AFinalChunkCannotRepairMissingOrMismatchedDeliveryReceipts()
    {
        const int Chunk = 256;
        var first = new GuestControlRequest("first", GuestControlCommands.ReceiveFile,
            DestinationPath: Destination, IsFinalChunk: false, VerifyLaunchDelivery: true);
        GuestControlRequest last = first with { RequestId = "last", FileOffset = Chunk, IsFinalChunk = true };
        var accepted = new GuestControlResponse("first", true, ResolvedGuestPath: Destination);
        GuestControlResponse complete = accepted with
        {
            RequestId = "last", FileSha256 = s_file.Sha256, TotalFileBytes = s_file.SizeBytes,
            LaunchCompletedUtc = s_delivered,
        };

        foreach (GuestControlResponse invalid in new[]
        {
            accepted with { RequestId = "previous" },
            accepted with { ResolvedGuestPath = null },
            accepted with { ResolvedGuestPath = @"D:\Other\private (2).ps1" },
        })
        {
            LaunchTransferReceipt receipt = NewReceipt();
            receipt.Accept(first, Chunk, invalid, null);
            receipt.Accept(last, Chunk, complete, s_file.Sha256);
            Assert.False(receipt.Confirmed);
        }

        foreach (GuestControlResponse reply in new[]
        {
            accepted with { RequestId = "last" },
            complete with { LaunchCompletedUtc = null },
            complete with { TotalFileBytes = null },
            complete with { FileSha256 = null },
            complete with { TotalFileBytes = 1 },
            complete with { FileSha256 = new string('B', 64) },
            complete,
        })
        {
            LaunchTransferReceipt receipt = NewReceipt();
            receipt.Accept(first, Chunk, accepted, null);
            Assert.False(receipt.Confirmed);
            receipt.Accept(last, Chunk, reply, s_file.Sha256);
            Assert.Equal(reply == complete, receipt.Confirmed);
            Assert.Equal(reply == complete ? s_delivered : default, receipt.GuestCompletedUtc);
        }

        static LaunchTransferReceipt NewReceipt() => new("source.ps1", Destination, s_file.SizeBytes);
    }

    [Theory]
    [InlineData(-8)]
    [InlineData(8)]
    public void GuestCompletionSeparatesEarlierReadsFromAccessBeforeTheHostAcknowledgment(int hostOffsetHours)
    {
        DateTimeOffset hostClock = s_delivered.AddHours(hostOffsetHours);
        var receipt = new LaunchTransferReceipt("source.ps1", Destination, s_file.SizeBytes);
        receipt.Accept(new("copy", GuestControlCommands.ReceiveFile, DestinationPath: Destination,
            VerifyLaunchDelivery: true), (int)s_file.SizeBytes, new("copy", true, ResolvedGuestPath: Destination,
            TotalFileBytes: s_file.SizeBytes, FileSha256: s_file.Sha256, LaunchCompletedUtc: s_delivered), s_file.Sha256);
        SandboxDetectionPipeline pipeline = Create(s_delivery with
        {
            LaunchDeliveredUtc = receipt.GuestCompletedUtc, LaunchStartedHostUtc = hostClock,
        });
        pipeline.EvaluateGuestBatch(new(9, [s_editor],
            [s_read with { Sequence = 9, TimestampUtc = s_delivered.AddMilliseconds(-1) }], [], []));
        Assert.Equal(LaunchConsumptionState.Unobserved, Current(pipeline).State);
        pipeline.EvaluateGuestBatch(new(10, [], [s_read with { TimestampUtc = s_delivered.AddMilliseconds(1) }], [], []));
        Assert.Equal(LaunchConsumptionState.Read, Current(pipeline).State);
    }

    [Fact]
    public void RestoredCursorRejectsReplayedReadsEvenWhenDeliveryPrecedesHydration()
    {
        var previous = new DecisionEvidence();
        previous.Observe(new(15, [s_editor], [s_read], [], []));
        var pending = new DecisionEvidence.LaunchObservation(s_delivery, new DecisionEvidence());
        var restored = new DecisionEvidence();
        restored.RestoreCheckpoint(previous.CaptureCheckpoint(), resumed: true, cursor: 20);
        pending.BindReplayFloor(restored);
        // A restored page and a delayed row in the already committed raw tail.
        var old = new GuestTelemetryBatch(20, [s_editor], [s_read, s_read with { Sequence = 20 }], [], []);
        restored.Observe(old);
        pending.Observe(old, restored);
        Assert.Equal(LaunchConsumptionState.Unobserved, pending.Consumption.State);
        var fresh = new GuestTelemetryBatch(21, [], [s_read with { Sequence = 21 }], [], []);
        restored.Observe(fresh);
        pending.Observe(fresh, restored);
        Assert.Equal(LaunchConsumptionState.Read, pending.Consumption.State);
    }

    [Fact]
    public void OnlyTheExistingReaderOwnsTheAccessAndASecondReaderMakesItAmbiguous()
    {
        SandboxDetectionPipeline pipeline = Create();
        DetectionBatchOutput output = pipeline.EvaluateGuestBatch(new(10, [s_helper, s_editor], [s_read], [], []));
        var reader = new LaunchConsumptionEvidence(LaunchConsumptionState.Read, 2, true);
        Assert.Equal(reader, Current(pipeline));
        string prompt = Assert.IsType<AsyncDecisionDispatchPlan>(output.AsyncDecisionPlan).ZeroGuestStringPrompt;
        Assert.Contains("launch_access=Read guest_actor=p2 at_delivery=existing guest_digest=unknown", prompt,
            StringComparison.Ordinal);
        Assert.Contains("execution_identity=unconfirmed", prompt, StringComparison.Ordinal);
        Assert.Contains("host_copy", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("private-", prompt, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("private (2)", prompt, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(s_file.Sha256, prompt, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("75321", prompt, StringComparison.Ordinal);

        // Repeating one access does not add another reader. The SHA, when supplied,
        // is guest-reported and independent of requested I/O length.
        pipeline.EvaluateGuestBatch(new(11, [], [s_read with { Sequence = 11, Sha256 = s_file.Sha256 }], [], []));
        Assert.Equal(reader with { HashMatched = true }, Current(pipeline));
        pipeline.EvaluateGuestBatch(new(12, [], [s_read with
        {
            Sequence = 12, ProcessId = s_helper.ProcessId, ProcessStartKey = s_helper.ProcessStartKey,
        }], [], []));
        Assert.Equal(new(LaunchConsumptionState.Ambiguous), Current(pipeline));
    }

    [Fact]
    public void CanceledOpenAndHelperCommandAloneNeverEstablishAccess()
    {
        SandboxDetectionPipeline pipeline = Create();
        pipeline.EvaluateGuestBatch(new(10, [s_editor, s_helper],
        [
            s_read with { Sequence = 6, TimestampUtc = s_delivered.AddSeconds(-1) },
            s_read with { Sequence = 7, Path = @"D:\Other\private (2).ps1" },
            s_read with { Sequence = 8, Action = "ReadRequested" },
            s_read with { Sequence = 9, Source = TelemetrySource.DiskDiff },
            s_read with { SizeBytes = 0 },
        ], [], []));
        Assert.Equal(new(LaunchConsumptionState.Unobserved), Current(pipeline));
        pipeline.EvaluateGuestBatch(new(11, [], [s_read with
        {
            Sequence = 11, ProcessId = s_helper.ProcessId, ProcessStartKey = s_helper.ProcessStartKey,
        }], [], []));
        Assert.Equal(new(LaunchConsumptionState.Read, 2, false), Current(pipeline));
    }

    [Fact]
    public void ImageStartRequiresTheActualDeliveryPathAndAUniqueLiveGeneration()
    {
        const string Target = @"C:\Drop\private-helper.exe";
        SandboxDetectionPipeline pipeline = Create(s_delivery with
        {
            GuestPath = Target,
            LaunchEvidence = s_file with { ImageKind = LaunchImageKind.PeX64 },
        });
        pipeline.EvaluateGuestBatch(new(1, [s_helper], [], [], []));
        Assert.Equal(new(LaunchConsumptionState.Unobserved), Current(pipeline));

        TelemetryProcessRecord image = s_helper with
        {
            ProcessId = 330, ProcessStartKey = 690, ImagePath = Target, IsTrackedRoot = false,
        };
        pipeline.EvaluateGuestBatch(new(2, [image], [], [], []));
        Assert.Equal(new(LaunchConsumptionState.ImageStart, 2, false), Current(pipeline));
        // A delayed snapshot contradicts ownership of this process generation.
        pipeline.EvaluateGuestBatch(new(3, [image with { ProcessId = 440, ImagePath = null }], [], [], []));
        Assert.Equal(new(LaunchConsumptionState.Incomplete), Current(pipeline));
    }

    [Fact]
    public void ReplacementRevokesTheAssociationEvenWhenTheMutationArrivesBeforeRegistration()
    {
        SandboxDetectionPipeline pipeline = Create();
        pipeline.EvaluateGuestBatch(new(10, [s_editor], [s_read], [], []));
        Assert.Equal(LaunchConsumptionState.Read, Current(pipeline).State);
        pipeline.EvaluateGuestBatch(new(11, [], [s_read with
        {
            Sequence = 11, Action = "Renamed", OldPath = Destination, Path = @"C:\Drop\moved.ps1",
        }], [], []));
        Assert.Equal(new(LaunchConsumptionState.Changed), Current(pipeline));
        pipeline.RecordLaunchDelivery(s_runtime, 1, s_runtime, s_delivery);
        pipeline.EvaluateGuestBatch(new(12, [], [s_read with { Sequence = 12 }], [], []));
        Assert.Equal(new(LaunchConsumptionState.Changed), Current(pipeline));

        SandboxDetectionPipeline mismatch = Create();
        mismatch.EvaluateGuestBatch(new(10, [s_editor], [s_read with { Sha256 = new string('B', 64) }], [], []));
        Assert.Equal(new(LaunchConsumptionState.Changed), Current(mismatch));
    }

    [Fact]
    public void MissingFileCoverageAndReusedProcessIdsDoNotCreateFalseJoins()
    {
        SandboxDetectionPipeline pipeline = Create();
        pipeline.EvaluateGuestBatch(new(10, [s_editor], [s_read], [], [],
            CategoryDropDelta: new(FileMutationDropped: 1)));
        Assert.Equal(new(LaunchConsumptionState.Incomplete), Current(pipeline));

        SandboxDetectionPipeline recycled = Create();
        recycled.EvaluateGuestBatch(new(10,
        [
            s_editor with { ExitedAtUtc = s_delivered, IsAlive = false },
            s_editor with { StartedAtUtc = s_delivered.AddSeconds(1), ProcessStartKey = 112233 },
        ], [s_read], [], []));
        Assert.Equal(new(LaunchConsumptionState.Incomplete), Current(recycled));
    }

    [Fact]
    public void OnlyAnExactLiveRootPromotionRecoversAnIncompleteLaunch()
    {
        TelemetryProcessRecord root = s_helper with { ImagePath = Destination };
        TelemetryProcessRecord provisional = root with { ProcessStartKey = 0, StartedAtUtc = root.StartedAtUtc.AddMilliseconds(27) };
        root = root with { ProvisionalStartUtc = provisional.StartedAtUtc };
        TelemetryFileEvent read = s_read with { ProcessId = root.ProcessId, ProcessStartKey = root.ProcessStartKey };

        SandboxDetectionPipeline AwaitingKey()
        {
            var pipeline = Create();
            pipeline.EvaluateGuestBatch(new(1, [provisional], [], [], []));
            Assert.Equal(new(LaunchConsumptionState.Incomplete), Current(pipeline));
            pipeline.EvaluateGuestBatch(new(2, [], [], [], []));
            return pipeline;
        }

        SandboxDetectionPipeline valid = AwaitingKey();
        var batch = new GuestTelemetryBatch(10, [root], [read], [], []);
        byte[] payload = TelemetryStreamProtocol.EncodePayload(new(TelemetryStreamFrameKind.Batch, Batch: batch));
        valid.EvaluateGuestBatch(TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, payload).Batch!);
        Assert.Equal(LaunchConsumptionState.ImageStart, Current(valid).State);
        Assert.Contains("host_copy", valid.FinalizeSessionEvaluation(s_delivered.AddMinutes(1))
            .AsyncDecisionPlan!.ZeroGuestStringPrompt, StringComparison.Ordinal);

        SandboxDetectionPipeline exact = AwaitingKey();
        TelemetryProcessRecord same = root with { StartedAtUtc = provisional.StartedAtUtc, ProvisionalStartUtc = null };
        exact.EvaluateGuestBatch(new(3, [same], [], [], []));
        Assert.Equal(LaunchConsumptionState.ImageStart, Current(exact).State);

        foreach (TelemetryProcessRecord conflict in new[]
        {
            root with { ProvisionalStartUtc = null },
            same with { StartedAtUtc = same.StartedAtUtc.AddTicks(1) },
            root with { ProvisionalStartUtc = provisional.StartedAtUtc.AddTicks(1) },
            root with { IsTrackedRoot = false },
            root with { ProcessId = 12345 },
            root with { ImagePath = s_helper.ImagePath },
            root with { ExitedAtUtc = provisional.StartedAtUtc.AddTicks(-1), IsAlive = false },
        })
        {
            SandboxDetectionPipeline changed = AwaitingKey();
            changed.EvaluateGuestBatch(new(3, [conflict], [], [], []));
            changed.EvaluateGuestBatch(new(10, [root], [read], [], []));
            Assert.Equal(new(LaunchConsumptionState.Incomplete), Current(changed));
        }

        SandboxDetectionPipeline gap = AwaitingKey();
        gap.EvaluateGuestBatch(new(3, [], [], [], [], CategoryDropDelta: new(FileMutationDropped: 1)));
        gap.EvaluateGuestBatch(new(10, [root], [read], [], []));
        Assert.Equal(new(LaunchConsumptionState.Incomplete), Current(gap));

        SandboxDetectionPipeline mutation = AwaitingKey();
        mutation.EvaluateGuestBatch(new(10, [], [read with { Action = "Modified" }], [], []));
        mutation.EvaluateGuestBatch(new(11, [root], [], [], []));
        Assert.Equal(new(LaunchConsumptionState.Changed), Current(mutation));
    }

    private static LaunchConsumptionEvidence Current(SandboxDetectionPipeline pipeline) =>
        Assert.IsType<LaunchConsumptionEvidence>(pipeline.AttachLiveEvidence(s_analysis).LaunchConsumption);

    private static SandboxDetectionPipeline Create(CopiedInBaselineFile? delivery = null)
    {
        string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        var clients = new ModelProtocolClients();
        var pipeline = new SandboxDetectionPipeline("fixture", "fixture", null, new RulePackManager(root),
            new ModelVaultStore(root, clients), clients, new NeroReportEngine(clients));
        pipeline.RecordLaunchDelivery(s_runtime, 1, s_runtime, delivery ?? s_delivery);
        return pipeline;
    }
}
