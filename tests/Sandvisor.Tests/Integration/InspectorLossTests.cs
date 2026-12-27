using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorLossTests
{
    private const string Pair = "Behmon.B.restrictions.paired";
    private static readonly DateTimeOffset s_time = DateTimeOffset.UnixEpoch.AddDays(20_000);
    private static readonly DetectionProfile s_profile = new([DetectionProfile.Bundle("system")])
    {
        CaptureBehaviorSlices = true,
    };

    private static OpenRuleRun Start() => new(s_profile, Guid.NewGuid(), "agent-1", null, null, 0);

    private static BehaviorRuleSummary Write(OpenRuleRun run, int sequence, params TelemetryHealthMetric[] metrics)
    {
        // Two different values by one actor normally trigger the paired policy rule.
        var change = new TelemetryRegistryEvent(sequence, s_time.AddSeconds(sequence), "SetValue",
            @"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System",
            sequence % 2 == 1 ? "DisableTaskMgr" : "DisableRegistryTools", "0x00000001 (1)",
            "demo.exe", 51, ProcessStartKey: 101);
        var page = new GuestTelemetryBatch(sequence, [], [], [change], [], AgentInstanceId: run.Agent,
            HealthMetrics: metrics.Length == 0 ? null : metrics);
        run.Observe(page, sequence - 1, false, new Dictionary<long, long> { [sequence] = 100 + sequence });
        return run.Snapshot();
    }

    [Theory]
    [InlineData(1, 0, 0)]
    [InlineData(0, 2, 0)]
    [InlineData(0, 0, 3)]
    public void EtwLossInterruptsPairEvenWithContinuousSequencesAndRepeatedCountersRecover(
        long events, long buffers, long ring)
    {
        OpenRuleRun run = Start();
        var loss = new TelemetryHealthMetric(s_time, "bulk", events, buffers, ring);
        var other = new TelemetryHealthMetric(s_time, "process", 0, 0, 0);
        Write(run, 1);
        BehaviorRuleSummary interrupted = Write(run, 2, loss, other);
        Assert.True(interrupted.Window!.Slices[^1].Partial);
        Assert.Equal("partial", Assert.Single(interrupted.Sources).Status);
        Assert.DoesNotContain(interrupted.Findings, f => f.MemberIds.Contains(Pair));

        // Cumulative metrics can repeat in either session order. Their unchanged
        // values must not indefinitely suppress new complete temporal windows.
        Write(run, 3, other, loss);
        BehaviorRuleSummary recovered = Write(run, 4, loss, other);
        Assert.False(recovered.Window!.Slices[^1].Partial);
        Assert.Contains(recovered.Findings, f => f.MemberIds.Contains(Pair));
    }

    [Fact]
    public void HookOnlyLossMarksTheSliceWithoutDestroyingIndependentRegistryEvidence()
    {
        OpenRuleRun run = Start();
        var hookLoss = new TelemetryHealthMetric(s_time, "critical", 0, 0, 0, HookRingDropped: 7);
        Write(run, 1);
        BehaviorRuleSummary view = Write(run, 2, hookLoss);
        Assert.True(view.Window!.Slices[^1].Partial);
        Assert.Contains(view.Findings, f => f.MemberIds.Contains(Pair));
        Assert.NotEqual("partial", Assert.Single(view.Sources).Status);
        Assert.False(Write(run, 3, hookLoss).Window!.Slices[^1].Partial);
    }

    [Fact]
    public void LossWithoutOperationsClearsPendingProcessFieldsBeforeCheckpoint()
    {
        var profile = new DetectionProfile([DetectionProfile.Bundle("community")]) { CaptureBehaviorSlices = true };
        var run = new OpenRuleRun(profile, Guid.NewGuid(), "agent-1", null, null, 0);
        var process = new TelemetryProcessRecord(51, 0, "net.exe", null, null, s_time, ProcessStartKey: 101);
        run.Observe(new(0, [process], [], [], []), 0, false, null);
        Assert.NotNull(Assert.Single(Assert.Single(run.CaptureStarts())).Pending);
        var report = new TelemetryHealthMetric(s_time, "process", 1, 0, 0);
        Assert.True(run.Observe(new(0, [], [], [], [], HealthMetrics: [report]), 0, false, null));
        Assert.True(run.StartsChanged);
        Assert.Null(Assert.Single(Assert.Single(run.CaptureStarts())).Pending);
        Assert.True(run.Snapshot().Window!.Slices[^1].Partial);
        Assert.False(run.Observe(new(0, [], [], [], [], HealthMetrics: [report]), 0, false, null));
    }

    [Fact]
    public void SheddingSpansUnreportedPagesAndReopenDoesNotRestoreAnUnfinishedJoin()
    {
        OpenRuleRun run = Start();
        var active = new TelemetryHealthMetric(s_time, "bulk", 0, 0, 0, BulkSheddingActive: true);
        Write(run, 1, active);
        Assert.True(Write(run, 2).Window!.Slices[^1].Partial);
        Write(run, 3, active with { BulkSheddingActive = false });
        BehaviorRuleSummary saved = Write(run, 4);
        Assert.False(saved.Window!.Slices[^1].Partial);
        Assert.DoesNotContain(saved.Findings, f => f.MemberIds.Contains(Pair));
        var checkpoint = new RuleCheckpoint(run.Vm, run.Agent, false, saved);
        var reopened = new OpenRuleRun(s_profile, run.Vm, run.Agent, checkpoint, run.CaptureStarts(), 4);
        BehaviorRuleSummary after = Write(reopened, 5);
        Assert.True(after.Window!.Slices[^1].Partial);
        Assert.DoesNotContain(after.Findings, f => f.MemberIds.Contains(Pair));
    }
}
