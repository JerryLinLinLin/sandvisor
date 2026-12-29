using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Services;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class BrowserPolicyEvidenceTests
{
    [Fact]
    public void OnlyExactLivePolicyValueWritesYieldAFixedTargetRegardlessOfValueData()
    {
        var write = new TelemetryRegistryEvent(1, DateTimeOffset.UnixEpoch, "SetValue",
            @"HKCU\software\POLICIES\Microsoft\Edge", "homepagelocation", null, null, 100);
        Assert.Equal("browser-home-policy", BrowserPolicyEvidence.Target(write));
        Assert.Equal("browser-search-policy", BrowserPolicyEvidence.Target(write with
        {
            KeyPath = @"HKLM\Software\Policies\Google\Chrome",
            ValueName = "DefaultSearchProviderSearchURL",
            ValueData = "private data",
        }));

        var slot = write with { KeyPath = write.KeyPath + @"\ExtensionInstallForcelist", ValueName = "1" };
        Assert.Equal(BrowserPolicyEvidence.Extension, BrowserPolicyEvidence.Target(slot));
        Assert.Null(BrowserPolicyEvidence.Target(slot with { ValueName = "1x" }));
        Assert.Null(BrowserPolicyEvidence.Target(slot with { KeyPath = slot.KeyPath + @"\Other" }));
        Assert.Null(BrowserPolicyEvidence.Target(slot with { ValueName = "HomepageLocation" }));
        Assert.Null(BrowserPolicyEvidence.Target(write with { Action = "DeleteValue" }));
        Assert.Null(BrowserPolicyEvidence.Target(write with { Source = TelemetrySource.DiskDiff }));
        Assert.Null(BrowserPolicyEvidence.Target(write with { KeyPath = write.KeyPath + @"\Nested" }));
        Assert.Null(BrowserPolicyEvidence.Target(write with { KeyPath = @"HKCU\Shadow\" + write.KeyPath }));
        Assert.Null(BrowserPolicyEvidence.Target(write with { ValueName = "HomepageLocationBackup" }));
        Assert.Null(BrowserPolicyEvidence.Target(write with { ValueName = null, ValueData = "HomepageLocation" }));
    }

    [Fact]
    public void GuestNormalizedPolicyWritesSurviveCheckpointsWithoutRegistryDataOrPersistenceClaims()
    {
        string user = KernelTelemetryCollector.NormalizeRegistryPath(
            @"\REGISTRY\USER\S-1-5-21-1000-1001-1002-1003\Software\Policies\Microsoft\Edge");
        string machine = KernelTelemetryCollector.NormalizeRegistryPath(
            @"\REGISTRY\MACHINE\SOFTWARE\Policies\Google\Chrome");
        var home = new TelemetryRegistryEvent(1, DateTimeOffset.UnixEpoch, "SetValue", user,
            "HomepageIsNewTabPage", "private-marker", null, 100, ProcessStartKey: 981);
        var search = home with { Sequence = 2, KeyPath = machine, ValueName = "DefaultSearchProviderSearchURL" };

        var extension = home with { Sequence = 3, KeyPath = machine + @"\ExtensionInstallForcelist", ValueName = "1" };
        var first = new DecisionEvidence();
        first.Observe(new GuestTelemetryBatch(3, [], [], [home, search, extension], []));
        var restored = new DecisionEvidence();
        restored.RestoreCheckpoint(first.CaptureCheckpoint(), resumed: true);
        string text = restored.Render();
        Assert.Contains("reg-set browser-home-policy", text, StringComparison.Ordinal);
        Assert.Contains("reg-set browser-search-policy", text, StringComparison.Ordinal);
        Assert.Contains("reg-set browser-extension-forcelist-policy", text, StringComparison.Ordinal);
        Assert.Contains("persistence_key_writes=0", text, StringComparison.Ordinal);
        Assert.DoesNotContain("private-marker", text, StringComparison.Ordinal);
        Assert.DoesNotContain("DefaultSearchProvider", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Policies", text, StringComparison.Ordinal);
    }
}
