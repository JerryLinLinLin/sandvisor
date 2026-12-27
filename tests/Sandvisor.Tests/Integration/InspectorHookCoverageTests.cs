using Sandvisor.Analysis;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorHookCoverageTests
{
    [Fact]
    public void AnEnabledSilentRuntimeCannotClaimObservedCoverage()
    {
        Assert.Equal(HookEvidenceState.Unknown, HookCoverage.Assess(null, null, null).State);
        Assert.Equal(HookEvidenceState.Unsupported, HookCoverage.Assess(null, false, true).State);
        Assert.Equal(HookEvidenceState.Disabled, HookCoverage.Assess(null, true, false).State);
        Assert.Equal(new HookCoverage(HookEvidenceState.NoReceipts, 0, 0, true), HookCoverage.Assess(null, true, true));
        Assert.Equal(HookEvidenceState.Unknown, HookCoverage.Assess(new(-1, false, []), true, true).State);
    }

    [Fact]
    public void ReportsAndLegacyCountsAreDistinctFromObservedCalls()
    {
        var slice = new ObservationSlice(Guid.NewGuid(), Guid.NewGuid(), 1, DateTimeOffset.UnixEpoch,
            false, 0, 0, 0, 0, 0, 0, []) { ApiCalls = 3 };
        var report = new HookActivity("P111111111111111111111111", HookCategory.File, 0, 0, 0, 0, 0, 0, 1);
        HookCoverage Assess(ObservationSlice item, bool truncated = false) =>
            HookCoverage.Assess(new(ObservationWindow.CurrentVersion, truncated, [item]), true, false);
        Assert.Equal(HookEvidenceState.CountsOnly, Assess(slice).State);
        Assert.Equal(HookEvidenceState.CountsOnly, Assess(slice with { Hooks = new(1, 3, 0, 0, true, []) }).State);
        Assert.Equal(HookEvidenceState.CountsOnly, Assess(slice with { Hooks = new(1, 0, 3, 0, true, []) }).State);
        Assert.Equal(HookEvidenceState.CountsOnly, Assess(slice with
        {
            ApiCalls = 0, Hooks = new(1, 0, 0, 1, true, []),
        }).State);
        Assert.Equal(new HookCoverage(HookEvidenceState.ReportsOnly, 0, 1, true),
            Assess(slice with { ApiCalls = 0, Hooks = new(1, 0, 0, 0, false, [report]) }));
        var calls = slice with { Hooks = new(1, 0, 0, 0, false, [report with { Calls = 3, DistinctApis = 2 }]) };
        Assert.Equal(new HookCoverage(HookEvidenceState.CallsObserved, 3, 1, false), Assess(calls));
        Assert.True(Assess(calls, true).Incomplete);
        Assert.True(Assess(calls with { Partial = true }).Incomplete);
        Assert.Equal(HookEvidenceState.Unknown, HookCoverage.Assess(new(1, false,
            [calls with { ApiCalls = 1 }]), true, true).State);
    }
}
