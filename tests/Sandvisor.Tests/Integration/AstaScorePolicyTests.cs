using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class AstaScorePolicyTests
{
    [Fact]
    public void OnlyMaliciousBuiltInRulesCanPermanentlyLimitTheScore()
    {
        foreach (OpenRule rule in BuiltInRulePackRegistry.AllRuleSets.SelectMany(static set => set.Rules))
        {
            if (!rule.Enabled)
            {
                continue;
            }

            Assert.True(RuleCatalogMetadata.TryGet(rule.Id, out RuleCatalogEntry? entry), rule.Id);
            Assert.NotNull(entry);
            Assert.Equal(rule.Severity != "info", entry.IsSuspicious);
            Assert.Equal(rule.Severity == "malicious", entry.HardCeilingCap < RuleCatalogMetadata.NoHardCeiling);
            if (rule.Severity == "info")
            {
                Assert.Equal(0.0, entry.BaseWeight);
                Assert.Equal(RuleRiskTrack.None, entry.RiskTrack);
                Assert.DoesNotContain(entry.Contributions, static item => RuleCatalogMetadata.IsMaliciousAxis(item.Axis));
            }
        }
    }

    [Theory]
    [InlineData("WfpBlockedBurst", 100)]
    [InlineData("WfpIsolationBreachAttempt", 100)]
    [InlineData("TelemetryMismatchTampering", 100)]
    [InlineData("GuestAgentBinaryTamperedOnDisk", 30)]
    [InlineData("WfpIsolationBreach", 30)]
    public void HostCriticalLabelAloneCannotForceAnIrreversibleVerdict(string code, int expected)
    {
        string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        var clients = new ModelProtocolClients();
        var pipeline = new SandboxDetectionPipeline("fixture", "fixture", null, new RulePackManager(root),
            new ModelVaultStore(root, clients), clients, new NeroReportEngine(clients));
        var signal = new TelemetrySecuritySignal(1, DateTimeOffset.UnixEpoch.AddDays(20000),
            code, "Tamper", TelemetrySignalSeverity.Critical, TelemetryTrustLevel.HostVerified,
            100, "Host observation", null, null, 0, 0, TelemetrySource.HostAudit);

        DetectionBatchOutput result = pipeline.EvaluateHostFeedBatch([], [signal], forceFlush: true);
        Assert.Equal(expected, Assert.IsType<JuliusStateSnapshot>(result.UpdatedState).HardCeiling);
        if (code == "WfpIsolationBreachAttempt")
        {
            Assert.All(result.Findings, static item => Assert.Equal(TelemetrySignalSeverity.Info, item.Severity));
        }
    }
}
