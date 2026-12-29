using System.Diagnostics;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class DecisionContinuityTests
{
    private static readonly DateTimeOffset s_epoch = DateTimeOffset.UnixEpoch.AddDays(21000);

    [Fact]
    public void AFullWindowRecoversGraduallyAndOldCountsNeverMintAnImmediateRefill()
    {
        DecisionWindow window = DecisionBudget.Advance(null, 17, 0);
        window = DecisionBudget.Charge(DecisionBudget.Advance(window, 17, 15), 1, false);
        Assert.Equal(18, DecisionBudget.Advance(window, 18, 584.99).Ages.Count);
        DecisionWindow next = DecisionBudget.Advance(window, 18, 585);
        Assert.Equal(585, Assert.Single(next.Ages));
        Assert.Equal(585, Assert.Single(DecisionBudget.Advance(next, 1, -2).Ages));
        Assert.Empty(DecisionBudget.Advance(next, 1, 15).Ages);
        Assert.All(DecisionBudget.Advance(new([double.NaN]), 20, 0).Ages, static age => Assert.Equal(0, age));

        var full = DecisionBudget.Advance(null, 23, 0);
        Assert.Throws<InvalidOperationException>(() => DecisionBudget.Charge(full, 1, false));
        var done = DecisionBudget.Charge(full, 1, true);
        Assert.True(DecisionBudget.Advance(done, 24, 601).FinalSpent);
    }

    [Fact]
    public void NewEffectsPreemptRoutineHeartbeatsButRemainThrottled()
    {
        var prior = new JuliusStateSnapshot(LastDecisionRequestElapsedSec: 0, DecisionCallsUsed: 1);
        JuliusDecisionResult Next(double elapsed, bool changed) =>
            JuliusScoringEngine.EvaluateSlice(prior, new(1, s_epoch, s_epoch.AddSeconds(5), 5, true,
                false, false, null, [], HasNovelEvidence: changed, SecondsSinceDispatch: elapsed));
        Assert.False(Next(9.99, true).ShouldInvokeDecisionModel);
        Assert.Equal("new_observation", Next(10, true).ModelTriggerReason);
        Assert.False(Next(59.99, false).ShouldInvokeDecisionModel);
        Assert.Equal("active_heartbeat", Next(60, false).ModelTriggerReason);
    }

    [Fact]
    public void RestartUsesBoundedPerStreamMemoryAndDoesNotDropPreviouslyUnseenLateRows()
    {
        string root = Directory.CreateTempSubdirectory().FullName;
        string path = Path.Combine(root, "fixture.db");
        try
        {
            GuestTelemetryBatch page = Page(100);
            var captured = new DecisionEvidence();
            captured.Observe(page);
            captured.Observe(Page(102));
            ObservationCheckpoint saved = captured.CaptureCheckpoint();
            Assert.NotEqual(page.AgentInstanceId, saved.EpochDigest);
            using (var db = new SandboxTelemetryDatabase("fixture", "fixture", path, NullLogger.Instance))
            {
                db.SaveDetectionSessionState(new(DecisionCallsUsed: 2, Window: new([450, 10]), Checkpoint: saved));
            }

            using var reopened = new SandboxTelemetryDatabase("fixture", "fixture", path, NullLogger.Instance);
            var state = Assert.IsType<JuliusStateSnapshot>(reopened.LoadDetectionSessionState(1));
            Assert.Equal(450, state.Window!.Ages[0]);
            var recovered = new DecisionEvidence();
            recovered.RestoreCheckpoint(state.Checkpoint, true);
            recovered.Observe(page);
            recovered.Observe(Page(101));
            string text = recovered.Render();
            Assert.Contains("resumed=1", text, StringComparison.Ordinal);
            Assert.Contains("api_records=3", text, StringComparison.Ordinal);
            Assert.Contains("NtOpenFile=3/0/0/0", text, StringComparison.Ordinal);
            Assert.Contains("repeated_sequences_ignored=1", text, StringComparison.Ordinal);
            Assert.DoesNotContain("private-", text, StringComparison.OrdinalIgnoreCase);
            var bad = new DecisionEvidence();
            bad.RestoreCheckpoint(saved with { Version = 50 }, true);
            Assert.Contains("loss_reported=1", bad.Render(), StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void PriorModelEstimateExpiresAcrossIdleTimeEvenWithOneInterveningSlice()
    {
        string root = Directory.CreateTempSubdirectory().FullName;
        try
        {
            long now = 0;
            var clients = new ModelProtocolClients();
            SandboxDetectionPipeline Create() => new("fixture", "fixture", null, new RulePackManager(root),
                new ModelVaultStore(root, clients), clients, new NeroReportEngine(clients), timestampProvider: () => now);
            SandboxDetectionPipeline early = Create();
            SandboxDetectionPipeline late = Create();
            var answer = new JuliusModelAnswer(0, 0, 0, 1, new Dictionary<string, double>(), new Dictionary<string, double>());
            early.EvaluateGuestBatch(Page(1));
            late.EvaluateGuestBatch(Page(1));
            early.ApplyAsyncDecisionBackfill(1, 0, 100, answer);
            now = 45 * Stopwatch.Frequency;
            var immediate = early.EvaluateGuestBatch(Page(2));
            late.EvaluateGuestBatch(Page(2));
            var delayed = late.ApplyAsyncDecisionBackfill(1, 0, 100, answer);
            Assert.Equal("stale_model", immediate.Slice!.Source);
            Assert.Equal("stale_model", delayed!.UpdatedSlices[^1].Source);
            Assert.Equal(immediate.Slice.SafetyScore, delayed.UpdatedSlices[^1].SafetyScore);
            Assert.True(immediate.Slice.SafetyScore < JuliusScoringEngine.SafeThreshold);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    private static GuestTelemetryBatch Page(long sequence) =>
        new(sequence, [], [], [], [], AgentInstanceId: "private-epoch",
            ApiEvents: [new(sequence, s_epoch, 0x0202, "File", "NtOpenFile", null, "private-path", "0",
                "private-name", 87, ProcessStartKey: 7574)]);
}
