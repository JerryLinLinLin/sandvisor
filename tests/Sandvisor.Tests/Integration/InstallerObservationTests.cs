using Sandvisor.Core.Detection;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InstallerObservationTests
{
    [Fact]
    public void OnlyCompareMatchingNonemptyRegistrationScopes()
    {
        var before = new OfflineRegistryHiveDiffer.InstallerSnapshot();
        before.RecordRegistrations("scope", [("one", 0u), ("old", 1u)]);
        var after = new OfflineRegistryHiveDiffer.InstallerSnapshot();
        after.RecordRegistrations("other", [("other", 0u)]);
        Assert.Null(after.Compare(before));
        after.RecordRegistrations("scope", [("ONE", 0u), ("new", 2u)]);
        Assert.Equal(new InstallerObservations(1, 0), after.Compare(before));
        Assert.Null(after.Compare(after));
        Assert.Null(after.Compare(null));

        var incomplete = new OfflineRegistryHiveDiffer.InstallerSnapshot();
        incomplete.RecordRegistrations("scope", [("duplicate", 0u), ("Duplicate", 1u)]);
        incomplete.RecordRegistrations("scope", Enumerable.Range(0, 513)
            .Select(i => (FormattableString.Invariant($"key{i}"), (uint)i)).ToArray());
        Assert.Null(incomplete.Compare(before));
        Assert.Null(after.Compare(incomplete));
    }

    [Fact]
    public void RegistryDeltaIsScopedRedactedAndSeparateFromPersistence()
    {
        string root = Directory.CreateTempSubdirectory().FullName;
        try
        {
            var user = Directory.CreateDirectory(Path.Combine(root, "Users", "fixture"));
            string hive = Path.Combine(user.FullName, "NTUSER.DAT");
            void Write(string value) => File.WriteAllBytes(hive,
                HookTestPayloads.BuildMinimalValueHive(10, 10, ["Software", "Policies", "Microsoft", "Edge"],
                    ("HomepageLocation", value)));
            Write("private-marker-1");
            var before = OfflineRegistryHiveDiffer.CaptureVolumeSnapshot(root, cancellationToken: TestContext.Current.CancellationToken);
            var same = OfflineRegistryHiveDiffer.CaptureVolumeSnapshot(root, cancellationToken: TestContext.Current.CancellationToken);
            Assert.Null(same.Installer!.Compare(before.Installer));
            Write("private-marker-2");
            var after = OfflineRegistryHiveDiffer.CaptureVolumeSnapshot(root, cancellationToken: TestContext.Current.CancellationToken);
            var sample = after.Installer!.Compare(before.Installer);
            Assert.Equal(new InstallerObservations(0, 1), sample);
            Assert.Empty(OfflineRegistryHiveDiffer.DiffSnapshots(before, after).Entries);

            var clients = new ModelProtocolClients();
            var pipeline = new SandboxDetectionPipeline("fixture", "fixture", null, new RulePackManager(root),
                new ModelVaultStore(root, clients), clients, new NeroReportEngine(clients));
            var output = pipeline.EvaluateOfflineDiff(new OfflineDiffResult([], Installer: sample),
                DateTimeOffset.UtcNow, isFinalEvaluation: true);
            var plan = Assert.IsType<AsyncDecisionDispatchPlan>(output.AsyncDecisionPlan);
            string prompt = plan.ZeroGuestStringPrompt;
            Assert.Contains("changed_browser_policy_values=1", prompt, StringComparison.Ordinal);
            Assert.Contains("effective_settings=unknown consent=unknown", prompt, StringComparison.Ordinal);
            Assert.DoesNotContain("private-marker", prompt, StringComparison.Ordinal);
            Assert.DoesNotContain("HomepageLocation", prompt, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}
