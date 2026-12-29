using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class NetworkResumeIntegrationTests
{
    [Fact]
    public void RepeatedActionsAdvanceTheDurableCursorWithoutForcingAnotherInference()
    {
        const string Id = "repeat-resume";
        string root = Directory.CreateTempSubdirectory().FullName;
        string path = Path.Combine(root, "repeat.db");
        var clients = new ModelProtocolClients();
        SandboxDetectionPipeline Open() => new(Id, Id, null, new RulePackManager(root),
            new ModelVaultStore(root, clients), clients, new NeroReportEngine(clients), timestampProvider: () => 0);
        Guid runtime = Guid.NewGuid();
        DateTimeOffset start = DateTimeOffset.UnixEpoch.AddDays(21000);
        try
        {
            for (int i = 1; i <= 3; i++)
            {
                using var db = new SandboxTelemetryDatabase(Id, Id, path);
                Assert.Equal(i - 1, db.PreparePollCursor(Id, runtime, isResumingSavedState: i != 1));
                var pipeline = Open();
                pipeline.EnsureHydrated(db);
                var row = new TelemetryNetworkEvent(i, start.AddMilliseconds(i), "TCP", "10.0.0.1",
                    null, 443, null, 123, BytesSent: 40, ProcessStartKey: 456);
                var page = new GuestTelemetryBatch(i, [], [], [], [row]);
                DetectionBatchOutput output = pipeline.EvaluateGuestBatch(page);
                Assert.Equal(i, output.UpdatedState?.Checkpoint?.GuestSequence);
                if (i > 1)
                {
                    Assert.Null(output.AsyncDecisionPlan);
                }

                db.MergeGuestBatch(Id, page, runtime, decisionState: output.UpdatedState, decisionSlice: output.Slice);
                Assert.Null(pipeline.EvaluateGuestBatch(page).UpdatedState);
                runtime = Guid.NewGuid();
            }

            using var reopened = new SandboxTelemetryDatabase(Id, Id, path);
            Assert.Equal(3, reopened.PreparePollCursor(Id, runtime, isResumingSavedState: true));
            var last = Open();
            last.EnsureHydrated(reopened);
            var final = last.FinalizeSessionEvaluation(start.AddSeconds(1));
            var plan = Assert.IsType<AsyncDecisionDispatchPlan>(final.AsyncDecisionPlan);
            Assert.True(plan.LimitedCoverage);
            Assert.Contains("network(public/private)=0/3", plan.ZeroGuestStringPrompt, StringComparison.Ordinal);
            Assert.Contains("loss_reported=0", plan.ZeroGuestStringPrompt, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SavedStateCursorPreservesNetworkTotalsAndResetsActorLinksEvenWithoutReportedDrops(bool networkLoss)
    {
        const string Id = "network-resume";
        string root = Directory.CreateTempSubdirectory().FullName;
        string path = Path.Combine(root, "network.db");
        var clients = new ModelProtocolClients();
        SandboxDetectionPipeline Open() => new(Id, Id, null, new RulePackManager(root),
            new ModelVaultStore(root, clients), clients, new NeroReportEngine(clients), timestampProvider: () => 0);
        DateTimeOffset origin = DateTimeOffset.UnixEpoch.AddDays(21000);
        var initial = new TelemetryNetworkEvent(1, origin, "UDP", "10.0.0.42", "private.example.test",
            8080, "private.exe", 6100, BytesSent: 40, ProcessStartKey: 123,
            LocalAddress: "192.0.2.10", LocalPort: 51471);
        try
        {
            Guid runtime = Guid.NewGuid();
            using (var db = new SandboxTelemetryDatabase(Id, Id, path))
            {
                db.PreparePollCursor(Id, runtime);
                SandboxDetectionPipeline pipeline = Open();
                pipeline.EnsureHydrated(db);
                var first = new GuestTelemetryBatch(1, [], [], [], [initial]);
                DetectionBatchOutput output = pipeline.EvaluateGuestBatch(first);
                var plan = Assert.IsType<AsyncDecisionDispatchPlan>(output.AsyncDecisionPlan);
                Assert.False(plan.LimitedCoverage);
                Assert.DoesNotContain("192.0.2.10", plan.ZeroGuestStringPrompt, StringComparison.Ordinal);
                Assert.DoesNotContain("51471", plan.ZeroGuestStringPrompt, StringComparison.Ordinal);
                Assert.Contains("b1 p1 network private sent", plan.ZeroGuestStringPrompt, StringComparison.Ordinal);
                db.MergeGuestBatch(Id, first, runtime, decisionState: output.UpdatedState, decisionSlice: output.Slice);
            }

            using var resume = new SandboxTelemetryDatabase(Id, Id, path);
            Assert.False(resume.BuildSnapshot(Id, true, true, false, null).NetworkScopeIncomplete);
            Assert.True(resume.BuildSnapshot(Id, true, true, false, 1).NetworkScopeIncomplete);
            Assert.True(resume.BuildSnapshot(Id, true, false, false, null).NetworkScopeIncomplete);
            Guid resumedRuntime = Guid.NewGuid();
            Assert.Equal(1, resume.PreparePollCursor(Id, resumedRuntime, isResumingSavedState: true));
            Assert.Equal(1, resume.GetCurrentBoot().BootSeq);
            SandboxDetectionPipeline reopened = Open();
            reopened.EnsureHydrated(resume);
            // A replayed row, the original key, a recycled PID and an unknown generation.
            var page = new GuestTelemetryBatch(4, [], [], [],
                [
                    initial,
                    initial with { Sequence = 2, TimestampUtc = origin.AddSeconds(1) },
                    initial with { Sequence = 3, TimestampUtc = origin.AddSeconds(2), ProcessStartKey = 456 },
                    initial with { Sequence = 4, TimestampUtc = origin.AddSeconds(3), ProcessStartKey = 0 },
                ],
                CategoryDropDelta: networkLoss ? new(NetworkDropped: 1) : null);
            reopened.EvaluateGuestBatch(page);
            DetectionBatchOutput final = reopened.FinalizeSessionEvaluation(origin.AddSeconds(4));
            var restored = Assert.IsType<AsyncDecisionDispatchPlan>(final.AsyncDecisionPlan);
            Assert.True(restored.LimitedCoverage);
            string prompt = restored.ZeroGuestStringPrompt;
            Assert.Contains("resumed=1 prior_tail_unavailable=1 actor_links_reset=1", prompt, StringComparison.Ordinal);
            Assert.Contains(networkLoss ? "loss_reported=1" : "loss_reported=0", prompt, StringComparison.Ordinal);
            Assert.Contains("repeated_sequences_ignored=1", prompt, StringComparison.Ordinal);
            Assert.Contains("network(public/private)=0/4", prompt, StringComparison.Ordinal);
            Assert.Contains("b2 p2 network private sent", prompt, StringComparison.Ordinal);
            Assert.Contains("b2 p3 network private sent", prompt, StringComparison.Ordinal);
            Assert.Contains("b2 p? network private sent", prompt, StringComparison.Ordinal);
            Assert.DoesNotContain("b2 p1 network", prompt, StringComparison.Ordinal);
            Assert.DoesNotContain(initial.RemoteEndpoint, prompt, StringComparison.Ordinal);
            Assert.DoesNotContain(initial.DomainName!, prompt, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}
