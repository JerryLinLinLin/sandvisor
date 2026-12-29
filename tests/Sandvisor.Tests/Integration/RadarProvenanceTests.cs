using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class RadarProvenanceTests
{
    [Fact]
    public void PolicyAndCarriedAxisKeepTheirSourcesAndExpireIndependently()
    {
        const string Axis = "ransomware";
        var state = new JuliusStateSnapshot(AstaMaliciousRadar: new Dictionary<string, double> { [Axis] = 61 });
        var answer = new JuliusModelAnswer(1, 0, 0, 0, new Dictionary<string, double>(),
            new Dictionary<string, double> { [Axis] = 0.05 });
        JuliusBackfillResult held = JuliusScoringEngine.ApplyAsyncModelBackfill(state, 1, answer,
            [Row(1), Row(2)], comparisonKey: new string('a', 64));
        Assert.Equal(30, held.UpdatedSlices[0].SafetyScore);
        Assert.True(held.UpdatedSlices[0].ModelEstimate!.Safety > 75);
        Assert.Null(held.UpdatedSlices[1].ModelEstimate);
        DetectionRadarAxisDto axis = held.UpdatedState.CurrentMaliciousRadar!.Single(a => a.AxisKey == Axis);
        Assert.Equal(61, axis.RuleScore);
        Assert.Equal(0.05, axis.ModelProbability);
        Assert.Equal(1, axis.ModelSliceIndex);

        JuliusBackfillResult missing = JuliusScoringEngine.ApplyAsyncModelBackfill(held.UpdatedState, 3,
            answer with { MaliciousAxisProbabilities = new Dictionary<string, double>() }, [Row(3)]);
        JuliusBackfillResult expired = JuliusScoringEngine.ApplyAsyncModelBackfill(state, 1, answer,
            [Row(1), Row(2), Row(3), Row(4)]);
        foreach (JuliusBackfillResult result in new[] { missing, expired })
        {
            axis = result.UpdatedState.CurrentMaliciousRadar!.Single(a => a.AxisKey == Axis);
            Assert.Equal(61, axis.RuleScore);
            Assert.Equal(61, axis.Score);
            Assert.Null(axis.ModelProbability);
            Assert.Null(axis.ModelSliceIndex);
        }

        static JuliusBackfillSliceRecord Row(int i) => new(i, 100, 30, false, false, false,
            new DetectionSliceDto(i, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, i * 5, 30, 0, false, null, "asta"));
    }

    [Fact]
    public void EvidenceReferencesRequireVisibleContributorsOnTheCorrectAxisAndAreBounded()
    {
        List<DetectionRadarAxisDto> axes = [new("ransomware", 50, RuleScore: 30), new("worm", 50, RuleScore: 0)];
        var boosts = new Dictionary<string, double>
        {
            ["M:hidden|ransomware"] = 2,
            ["B:other|ransomware"] = 5,
            ["M:zero|ransomware"] = 0,
            ["M:one|worm"] = 2,
        };
        foreach (string id in new[] { "one", "two", "three", "four" })
        {
            boosts.Add($"M:{id}|ransomware", 10);
        }

        SandboxTelemetryDatabase.AttachRuleEvidence(axes, "M:", boosts,
            [Finding("other"), Finding("zero"), Finding("one"), Finding("one"), Finding("two"), Finding("three"), Finding("four")]);
        Assert.Equal(["one", "two", "three"], axes[0].RuleIds);
        Assert.Null(axes[1].RuleIds);

        static DetectionFindingDto Finding(string id) => new(id, 1, AstaRuleLayer.Generic, id, "group", "tree",
            TelemetrySignalSeverity.High, TelemetryTrustLevel.GuestReported, "Example", null, [], 1,
            DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, null, 0);
    }
}
