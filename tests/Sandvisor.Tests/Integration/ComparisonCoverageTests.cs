using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class ComparisonCoverageTests
{
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void DispatchRetainsUncertaintyAfterRestorationOrOutOfOrderEvents(bool resume, bool reordered)
    {
        const string Id = "comparison";
        string root = Directory.CreateTempSubdirectory().FullName;
        try
        {
            using var db = new SandboxTelemetryDatabase(Id, Id, Path.Combine(root, "events.db"));
            db.PreparePollCursor(Id, Guid.NewGuid());
            if (resume)
            {
                var prior = new DecisionEvidence();
                prior.Observe(new(1, [], [Change(1)], [], []));
                db.SaveDetectionSessionState(new(Checkpoint: prior.CaptureCheckpoint()));
            }

            var clients = new ModelProtocolClients();
            var pipeline = new SandboxDetectionPipeline(Id, Id, null, new RulePackManager(root),
                new ModelVaultStore(root, clients), clients, new NeroReportEngine(clients));
            pipeline.EnsureHydrated(db);
            TelemetryFileEvent[] changes = reordered ? [Change(3), Change(2)] : [Change(2), Change(3)];
            DetectionBatchOutput output = pipeline.EvaluateGuestBatch(new(3, [], changes, [], []));
            AsyncDecisionDispatchPlan plan = Assert.IsType<AsyncDecisionDispatchPlan>(output.AsyncDecisionPlan);
            Assert.Contains("loss_reported=0", plan.ZeroGuestStringPrompt, StringComparison.Ordinal);
            Assert.Contains(reordered ? "order_uncertain=1" : "order_uncertain=0",
                plan.ZeroGuestStringPrompt, StringComparison.Ordinal);
            Assert.Equal(resume, plan.ZeroGuestStringPrompt.Contains("prior_tail_unavailable=1", StringComparison.Ordinal));
            Assert.Equal(resume || reordered, plan.LimitedCoverage);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void LosingTotalsOnlyLimitsTheRenderingThatDroppedThem()
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(new(1, [], [Change(1)], [], []));
        string compact = evidence.Render(256, out bool omitted);
        Assert.DoesNotContain("Unverified guest totals", compact, StringComparison.Ordinal);
        Assert.Contains("trimmed=1", compact, StringComparison.Ordinal);
        Assert.True(omitted);
        string full = evidence.Render(3100, out bool limited);
        Assert.Contains("creates=1", full, StringComparison.Ordinal);
        Assert.False(limited);
    }

    [Fact]
    public void LaunchAtCapacityUsesTheExistingMarkerAndLeavesObservedEffectsIntact()
    {
        const string Header = "SANDBOX_OBSERVATIONS_V2\n";
        var evidence = new DecisionEvidence();
        evidence.Observe(new(1, [], [Change(1)], [], []));
        string launch = new('x', JuliusScoringEngine.MaxDecisionPromptUtf8Bytes - Header.Length - 1024);
        string exact = SandboxDetectionPipeline.ComposeDecisionInput(Header, launch, evidence, out bool limited);
        Assert.False(limited);
        Assert.Equal(Header + launch + evidence.Render(1024), exact);

        string overflow = SandboxDetectionPipeline.ComposeDecisionInput(Header, launch + "x", evidence, out bool omitted);
        Assert.True(omitted);
        Assert.Equal(Header + "launch_context=omitted_capacity\n" + evidence.Render(), overflow);
    }

    private static TelemetryFileEvent Change(long sequence) =>
        new(sequence, DateTimeOffset.UnixEpoch.AddDays(21000).AddSeconds(sequence), "Created",
            @"C:\Temp\sample.txt", "demo.exe", 55, ProcessStartKey: 42);
}
