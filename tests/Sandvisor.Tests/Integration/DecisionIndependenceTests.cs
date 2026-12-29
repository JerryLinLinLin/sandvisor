using System.Diagnostics;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class DecisionIndependenceTests
{
    private static readonly DateTimeOffset s_epoch = DateTimeOffset.UnixEpoch.AddDays(20400);
    private static readonly JuliusModelAnswer s_adverse = new(0, 0, 0, 1,
        new Dictionary<string, double>(), new Dictionary<string, double>());

    [Fact]
    public void ChangingRulePacksDoesNotResliceObservationsOrChangePreparedRequests()
    {
        string root = Directory.CreateTempSubdirectory().FullName;
        try
        {
            long now = 0;
            var clients = new ModelProtocolClients();
            SandboxDetectionPipeline Create(string name, bool disable)
            {
                string path = Path.Combine(root, name);
                var manager = new RulePackManager(path);
                if (disable)
                {
                    foreach (RulePackInfo pack in manager.ListRulePacks().Packs.Where(static pack => pack.IsEnabled))
                    {
                        Assert.True(manager.HandleToggleRulePack("disable", new ToggleRulePackRequest(pack.PackId, false)).Success);
                    }
                }

                return new SandboxDetectionPipeline(name, name, null, manager, new ModelVaultStore(path, clients),
                    clients, new NeroReportEngine(clients), timestampProvider: () => now);
            }

            SandboxDetectionPipeline enabled = Create("enabled", false);
            SandboxDetectionPipeline disabled = Create("disabled", true);
            bool findingsDiffer = false;
            int requests = 0;
            foreach (int second in new[] { 0, 2, 5, 11, 16 })
            {
                now = Stopwatch.Frequency * second;
                DateTimeOffset date = s_epoch.AddSeconds(second);
                var batch = new GuestTelemetryBatch(second + 1,
                    [new(872, 0, "test.exe", null, null, s_epoch, IsTrackedRoot: true, ProcessStartKey: 15872)],
                    [], [new(second + 1, date, "SetValue",
                        @"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\demo.exe",
                        "Debugger", "debug.exe", null, 872, ProcessStartKey: 15872)], []);
                DetectionBatchOutput a = enabled.EvaluateGuestBatch(batch);
                DetectionBatchOutput b = disabled.EvaluateGuestBatch(batch);
                findingsDiffer |= a.Findings.Count > b.Findings.Count;
                Assert.Equal(a.Slice?.SliceIndex, b.Slice?.SliceIndex);
                Assert.Equal(a.AsyncDecisionPlan?.TriggerReason, b.AsyncDecisionPlan?.TriggerReason);
                Assert.Equal(a.AsyncDecisionPlan?.ZeroGuestStringPrompt, b.AsyncDecisionPlan?.ZeroGuestStringPrompt);
                if (a.AsyncDecisionPlan is not null)
                {
                    requests++;
                }
            }

            Assert.True(findingsDiffer);
            Assert.True(requests >= 2);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void RuleSeverityAndPreviousVerdictCannotSpendFinalSlotOrOverrideThrottle()
    {
        var critical = new JuliusFindingInput("test", "group", "tree", AstaRuleLayer.Specific,
            TelemetrySignalSeverity.Critical, TelemetryTrustLevel.GuestReported, IsIrreversibleCeiling30: true);
        var input = Window(2) with { Findings = [critical] };
        var state = new JuliusStateSnapshot(LastSafetyScore: 98, LastDecisionRequestElapsedSec: 0);
        JuliusDecisionResult result = JuliusScoringEngine.EvaluateSlice(state, input);
        Assert.True(result.Slice.SafetyScore <= 30);
        Assert.False(result.ShouldInvokeDecisionModel);
        Assert.Null(result.ModelScore);

        state = state with { DecisionCallsUsed = JuliusScoringEngine.DefaultDecisionCallBudget - 1 };
        Assert.False(JuliusScoringEngine.EvaluateSlice(state, input with { HasHostVerifiedTamper = true }).ShouldInvokeDecisionModel);
        Assert.True(JuliusScoringEngine.EvaluateSlice(state, input with { IsFinalEvaluation = true }).ShouldInvokeDecisionModel);
    }

    [Fact]
    public void AFinalWindowWithoutAnAnswerHasNoProviderEstimateAndLateRepliesCannotReplaceIt()
    {
        JuliusDecisionResult first = JuliusScoringEngine.EvaluateSlice(new JuliusStateSnapshot(), Window(0), s_adverse);
        JuliusDecisionResult final = JuliusScoringEngine.EvaluateSlice(first.State, Window(1) with { IsFinalEvaluation = true });
        Assert.Null(final.ModelScore);
        Assert.Equal(0, final.EffectiveLambda);
        Assert.True(final.Slice.SafetyScore < JuliusScoringEngine.SafeThreshold);
        Assert.Equal(100, final.DeterministicScore);
        Assert.Equal("stale_model", final.Slice.Source);
        Assert.False(final.State.IrreversibleRedPeakHit);

        var record = new JuliusBackfillSliceRecord(1, final.DeterministicScore, 100, false, false, false, final.Slice, true);
        JuliusModelAnswer benign = s_adverse with { BenignProbability = 1, MaliciousProbability = 0 };
        JuliusBackfillResult updated = JuliusScoringEngine.ApplyAsyncModelBackfill(final.State, 1, benign, [record]);
        Assert.True(updated.UpdatedState.LastSafetyScore >= JuliusScoringEngine.SafeThreshold);
        Assert.Empty(JuliusScoringEngine.ApplyAsyncModelBackfill(updated.UpdatedState, 1, s_adverse, [record]).UpdatedSlices);
    }

    [Fact]
    public void ExpiredConcernRequiresReviewEvenIfTheAnswerArrivesAfterFinalization()
    {
        var state = new JuliusStateSnapshot();
        var records = new List<JuliusBackfillSliceRecord>();
        for (int index = 0; index < 5; index++)
        {
            bool final = index == 4;
            var decision = JuliusScoringEngine.EvaluateSlice(state, Window(index) with { IsFinalEvaluation = final });
            records.Add(new(index, decision.DeterministicScore, 100, false, false, false, decision.Slice, final));
            state = decision.State;
        }

        var backfill = JuliusScoringEngine.ApplyAsyncModelBackfill(state, 0, s_adverse, records);
        Assert.True(backfill.UpdatedSlices[0].SafetyScore < JuliusScoringEngine.SuspiciousThreshold);
        Assert.All(backfill.UpdatedSlices.Skip(3), static slice =>
        {
            Assert.Equal("stale_model", slice.Source);
            Assert.InRange(slice.SafetyScore, JuliusScoringEngine.SuspiciousThreshold, JuliusScoringEngine.SafeThreshold - 1);
        });
        Assert.False(backfill.UpdatedState.IrreversibleRedPeakHit);
    }

    private static JuliusSliceInput Window(int index) =>
        new(index, s_epoch.AddSeconds(index * 5), s_epoch.AddSeconds(index * 5 + 5), 5, true, false, false, null, []);
}
