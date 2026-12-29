using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class FindingPersistenceTests : IDisposable
{
    private const string Id = "finding-attribution";
    private static readonly DateTimeOffset s_start = DateTimeOffset.UnixEpoch.AddDays(20000);
    private readonly string _root = Directory.CreateTempSubdirectory().FullName;

    public void Dispose() => Directory.Delete(_root, recursive: true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void HostWarningsDoNotRelabelAnIntegrityFailure(bool warningFirst)
    {
        const string Warning = "HostNetworkMismatch";
        const string Failure = "GuestAgentBinaryTamperedOnDisk";
        var clients = new ModelProtocolClients();
        var pipeline = new SandboxDetectionPipeline(Id, Id, null, new RulePackManager(_root),
            new ModelVaultStore(_root, clients), clients, new NeroReportEngine(clients));

        DetectionFindingDto first = Observe(1, warningFirst ? Warning : Failure);
        Assert.Equal(warningFirst ? TelemetrySignalSeverity.Medium : TelemetrySignalSeverity.Critical, first.Severity);
        DetectionFindingDto merged = Observe(2, warningFirst ? Failure : Warning);
        Assert.Equal(first.FindingId, merged.FindingId);
        Assert.Equal("Specific.HostVerified.AgentBinaryTampered", merged.RuleId);
        Assert.Equal(TelemetrySignalSeverity.Critical, merged.Severity);
        Assert.True(merged.IsStrong);
        Assert.Equal("T1562.001", Assert.Single(merged.AttckIds));
        Assert.Equal(2, merged.Occurrences);
        Assert.Equal(s_start.AddSeconds(1), merged.FirstUtc);
        Assert.Equal(s_start.AddSeconds(2), merged.LastUtc);
        if (!warningFirst)
        {
            Assert.Equal(first.Title, merged.Title);
            Assert.Equal(first.Detail, merged.Detail);
        }

        // A new integrity finding at the same severity still updates the displayed rule.
        DetectionFindingDto peer = Observe(3, "WfpIsolationBreach");
        Assert.Equal(merged.FindingId, peer.FindingId);
        Assert.Equal("Specific.HostVerified.WfpIsolationBypassAttempt", peer.RuleId);
        Assert.NotEqual(merged.Title, peer.Title);
        Assert.Empty(peer.AttckIds);
        Assert.Equal(3, peer.Occurrences);

        DetectionFindingDto Observe(int sequence, string code)
        {
            var signal = new TelemetrySecuritySignal(sequence, s_start.AddSeconds(sequence), code, "Tamper",
                TelemetrySignalSeverity.Critical, TelemetryTrustLevel.HostVerified, 100, "Host observation");
            DetectionBatchOutput output = pipeline.EvaluateHostFeedBatch([], [signal], forceFlush: true);
            return Assert.Single(output.Findings, static f => f.GroupKey == "Specific.HostVerified.Tamper");
        }
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void StoredAttributionStaysWithTheStrongestFindingAcrossReopen(bool warningFirst, bool additive)
    {
        string path = Path.Combine(_root, "telemetry.db");
        TelemetryTrustLevel failureTrust = additive ? TelemetryTrustLevel.GuestReported : TelemetryTrustLevel.HostVerified;
        TelemetryTrustLevel warningTrust = additive ? TelemetryTrustLevel.HostVerified : TelemetryTrustLevel.GuestReported;
        var failure = new DetectionFindingDto("finding", 1, AstaRuleLayer.Specific, "Failure", "group", "tree",
            TelemetrySignalSeverity.Critical, failureTrust, "Integrity change", null, [],
            2, s_start, s_start.AddSeconds(1), null, 0, IsStrong: true);
        var warning = new DetectionFindingDto(additive ? "finding" : "alternate", 1, AstaRuleLayer.Specific,
            "Warning", "group", "tree", TelemetrySignalSeverity.Medium, warningTrust,
            "Service observation", "Detail about the service", ["T1071"], 3, s_start.AddSeconds(2),
            s_start.AddSeconds(4), "service.exe", 101, EvidenceSummaries: ["Service activity"]);

        // Exercise both the finding ID and the unique boot/layer/group/tree conflict targets.
        using (var db = new SandboxTelemetryDatabase(Id, Id, path))
        {
            db.UpsertDetectionFinding(warningFirst ? warning : failure, additive);
            db.UpsertDetectionFinding(warningFirst ? failure : warning, additive);
        }

        using var reopened = new SandboxTelemetryDatabase(Id, Id, path);
        DetectionFindingDto stored = Assert.Single(reopened.LoadDetectionFindings());
        Assert.Equal(warningFirst ? warning.FindingId : failure.FindingId, stored.FindingId);
        Assert.Equal(failure.RuleId, stored.RuleId);
        Assert.Equal(failure.Title, stored.Title);
        Assert.Equal(failure.Severity, stored.Severity);
        Assert.Equal(TelemetryTrustLevel.HostVerified, stored.TrustLevel);
        Assert.True(stored.IsStrong);
        Assert.Null(stored.Detail);
        Assert.Empty(stored.AttckIds);
        Assert.Null(stored.LeadActor);
        Assert.Equal(0, stored.LeadPid);
        Assert.Null(stored.EvidenceSummaries);
        Assert.Equal(additive ? 5 : 3, stored.Occurrences);
        Assert.Equal(failure.FirstUtc, stored.FirstUtc);
        Assert.Equal(warning.LastUtc, stored.LastUtc);
    }
}
