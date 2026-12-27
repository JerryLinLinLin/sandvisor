using System.Text.Json;
using Sandvisor.Analysis;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorHookCategoryTests
{
    private const string Actor = "P111111111111111111111111";
    private static readonly Guid s_run = Guid.NewGuid();
    private static readonly Guid s_epoch = Guid.NewGuid();

    [Fact]
    public void BundledIdsHaveExactKindsAndOnlyReviewedReportsHaveTechniqueLabels()
    {
        using JsonDocument pack = JsonDocument.Parse(DetectionProfile.Bundle("hooks").Rules.Export());
        var signals = new List<BehaviorSignal>();
        var calls = new List<BehaviorSignal>();
        var mapped = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (JsonElement rule in pack.RootElement.GetProperty("rules").EnumerateArray())
        {
            string id = rule.GetProperty("id").GetString()!;
            string kind = rule.GetProperty("event").GetString()!;
            var signal = Signal(id, id, kind);
            signals.Add(signal);
            string[] techniques = BehaviorCategories.TechniquesFor(id);
            if (kind == "api.call")
            {
                calls.Add(signal);
                Assert.Empty(techniques);
            }
            if (techniques.Length > 0)
            {
                mapped.Add(id, Assert.Single(techniques));
            }
        }

        Assert.Equal(71, BehaviorCategories.ReviewedHookRuleCount);
        Assert.Equal(BehaviorCategories.ReviewedHookRuleCount, signals.Count);
        Assert.Equal(12, BehaviorCategories.MappedHookTechniqueRuleCount);
        Assert.Equal(BehaviorCategories.MappedHookTechniqueRuleCount, mapped.Count);
        Assert.Equal(9, mapped.Values.Distinct(StringComparer.Ordinal).Count());
        Assert.Equal("T1055.002", mapped["Hook.RemotePeInjection"]);
        Assert.Equal("T1055.012", mapped["Hook.ProcessHollowing"]);
        Assert.Equal("T1055.003", mapped["Hook.WaitingThreadHijacking"]);
        Assert.Equal("T1055", mapped["Hook.EarlyCascadeInjection"]);
        Assert.Equal("T1055", mapped["Hook.PoolPartyInjection"]);
        Assert.Equal("T1685", mapped["Hook.EtwEventWritePatched"]);
        Assert.Equal("T1685", mapped["Hook.DotNetEtwTampered"]);
        Assert.Equal("T1685", mapped["Hook.AmsiTampered"]);
        Assert.Equal("T1622", mapped["Hook.AntiDebugHideThread"]);
        Assert.Equal("T1113", mapped["Hook.ScreenCapture"]);
        Assert.Equal("T1490", mapped["Hook.VssShadowCopyDelete"]);
        Assert.Equal("T1555.003", mapped["Hook.ChromiumAbeAttempt"]);
        Assert.Empty(BehaviorCategories.TechniquesFor("Hook.KeyloggerOrHook"));
        Assert.Empty(BehaviorCategories.TechniquesFor("Hook.CredentialDump"));
        Assert.Empty(BehaviorCategories.TechniquesFor("Hook.ProcessGhosting"));
        CategoryPredictionReport report = BehaviorCategories.Predict(
            [Slice(1, [.. signals])], TestContext.Current.CancellationToken);
        Assert.Equal("1.1.0-open-v2-explicit", report.ModelVersion);
        Assert.Equal("sandvisor.open-rules.v2/windows-bundled/attack-20.2/hooks-v1.1", report.RuleCatalogVersion);
        CategoryPredictionSnapshot all = report.RunSummary;
        Assert.Equal(0, all.InvalidSignalsRejected);
        Assert.Equal(signals.Count, all.SignalsEvaluated);
        Assert.All(all.Axes, static axis => Assert.True(axis.Level <= PredictionLevel.Low));
        Assert.Empty(Predict(Slice(1, [.. calls])).ActiveAxes);
    }

    [Fact]
    public void OnlyCanonicalReportIdentitySuppliesEvidenceAndCallerLabelsCannotOverrideIt()
    {
        BehaviorSignal report = Signal("original", "Hook.ProcessHollowing");
        CategoryPredictionSnapshot result = Predict(Slice(1, report,
            report with { Reference = "wrong-kind", Kind = "api.call" },
            report with { Reference = "case", Code = "hook.processhollowing" },
            report with { Reference = "invented", Code = "Hook.Unknown" },
            report with { Reference = "duplicate-pattern", Code = "Hook.RemotePeInjection" }));
        Assert.Equal(3, result.InvalidSignalsRejected);
        AxisPrediction loader = Axis(result, BehaviorCategoryAxis.Loader);
        Assert.Equal(PredictionLevel.Low, loader.Level);
        Assert.Contains("guest hook report", loader.Caveat, StringComparison.OrdinalIgnoreCase);
        CategoryEvidenceItem evidence = Assert.Single(loader.Evidence);
        Assert.Equal("original", evidence.SignalReference);
        Assert.Equal(Actor, evidence.Actor);
        Assert.Equal(1, evidence.SliceIndex);
        Assert.Equal("Hook.ProcessHollowing", evidence.RuleCode);
        Assert.Equal(["T1055.012"], evidence.Techniques);
    }

    [Fact]
    public void SharedFeaturesTakeOneWitnessAndOnlyIndependentEvidenceCanRaiseTheScore()
    {
        ObservationSlice report = Slice(1, Signal("first", "Hook.VssShadowCopyDelete"));
        ObservationSlice policy = Slice(2, Signal("policy", "Behmon.A.systemrestore.preview", "registry.set"));
        AxisPrediction combined = Axis(Predict(report, policy), BehaviorCategoryAxis.Ransomware);
        Assert.Equal(PredictionLevel.Low, combined.Level);
        Assert.Equal("policy", Assert.Single(combined.Evidence).SignalReference);
        Assert.Equal(Axis(Predict(Slice(1, policy.Signals[0])), BehaviorCategoryAxis.Ransomware).RadarScore,
            combined.RadarScore);

        ObservationSlice renames = Slice(2, Signal("renames", "Behmon.C.renameburst.distinct", "file.rename"));
        AxisPrediction corroborated = Axis(Predict(report, renames), BehaviorCategoryAxis.Ransomware);
        Assert.Equal(PredictionLevel.Moderate, corroborated.Level);
        Assert.Contains(corroborated.Evidence, item => item.SignalReference == "first" && item.SliceIndex == 1);
        Assert.Contains(corroborated.Evidence, item => item.SignalReference == "renames" && item.SliceIndex == 2);

        var loss = new HookSummary(HookSummary.CurrentVersion, 0, 0, 1, true,
            [new(Actor, HookCategory.File, 0, 0, 0, 0, 0, 0, 1)]);
        CategoryPredictionSnapshot interrupted = Predict(report with { Hooks = loss }, renames);
        Assert.Equal(CoverageQuality.Partial, interrupted.Coverage);
        Assert.Contains("hook_coverage_partial", interrupted.GapReasons);
        Assert.Equal(PredictionLevel.Low, Axis(interrupted, BehaviorCategoryAxis.Ransomware).Level);
        Assert.Throws<ArgumentException>(() => Predict(report with { Hooks = loss, ApiCalls = 1 }));
    }

    private static BehaviorSignal Signal(string reference, string code, string kind = "api.signal") =>
        new(reference, Actor, code, kind, 200, true, ["T9999"]);

    private static ObservationSlice Slice(int index, params BehaviorSignal[] signals) =>
        new(s_run, s_epoch, index, DateTimeOffset.UnixEpoch.AddSeconds(index), false, 0, 0, 0, 0, 0, 0, signals);

    private static CategoryPredictionSnapshot Predict(params ObservationSlice[] slices) =>
        BehaviorCategories.Predict(slices, TestContext.Current.CancellationToken).RunSummary;

    private static AxisPrediction Axis(CategoryPredictionSnapshot summary, BehaviorCategoryAxis axis) =>
        Assert.Single(summary.Axes, item => item.Axis == axis);
}
