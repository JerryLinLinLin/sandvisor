using Sandvisor.Core.Models;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class EffectAttributionTests
{
    private const string DiskRule = "Specific.Ransomware.DiskDiffHighEntropyBurst";
    private const string ShareRule = "Specific.Worm.LanScanThenSmbAdminDrop";
    private const string Peer = "192.168.1.20";
    private const int Pid = 8410;
    private const ulong Instance = 78410;
    private static readonly DateTimeOffset s_start = DateTimeOffset.UnixEpoch.AddDays(20000);

    [Fact]
    public void OfflineComparisonRequiresDistinctValidatedDigestsAndLossOfTheOriginalDocumentHeader()
    {
        TelemetryFileEvent file = ModifiedDocument(0);
        OfflineFileProfile profile = file.OfflineProfile!;
        TelemetryFileEvent[] invalid =
        [
            file with { Source = TelemetrySource.LiveKernel },
            file with { Action = "Created" },
            file with { OfflineProfile = null },
            file with { SizeBytes = 4095 },
            file with { Sha256 = profile.OriginalSha256!.ToLowerInvariant() },
            file with { Sha256 = new string('z', 64) },
            file with { OfflineProfile = profile with { OriginalSha256 = null } },
            file with { OfflineProfile = profile with { OriginalSizeBytes = 4095 } },
            file with { OfflineProfile = profile with { OriginalEntropy = double.NaN } },
            file with { OfflineProfile = profile with { OriginalEntropy = 6.7 } },
            file with { OfflineProfile = profile with { PrefixKind = "pdf" } },
            file with { OfflineProfile = profile with { OriginalPrefixKind = "unrecognized" } },
            file with { OfflineProfile = profile with { OriginalPrefixKind = "zip" } },
        ];
        var adapter = new DetectionEventAdapter();
        var events = new List<OpenEvent>();
        adapter.AdaptOfflineDiff(new OfflineDiffResult(invalid), s_start, events);
        adapter.AdaptOfflineDiff(new OfflineDiffResult([file],
            FileEntropiesByPath: new Dictionary<string, double> { [file.Path] = 7.9 }), s_start, events);
        adapter.AdaptGuestBatch(new GuestTelemetryBatch(1, [], [file], [], []), events, []);
        Assert.DoesNotContain(events, static item => item.Fields.ContainsKey("documentHeaderLost"));

        events.Clear();
        adapter.AdaptOfflineDiff(new OfflineDiffResult([file]), s_start, events);
        OpenEvent verified = Assert.Single(events);
        Assert.True(verified.IsHostAudit);
        Assert.Equal("true", verified.Fields["documentHeaderLost"]);
        Assert.DoesNotContain(profile.OriginalSha256!, verified.Fields.Values);
    }

    [Fact]
    public void OfflineEntropyThresholdUsesTheActualSampleBeforeDisplayRounding()
    {
        TelemetryFileEvent[] files = [.. Enumerable.Range(1, 10).Select(ModifiedDocument)];
        OfflineFileProfile profile = files[0].OfflineProfile!;
        files[0] = files[0] with { OfflineProfile = profile with { Entropy = 7.499, OriginalEntropy = 6.0 } };
        Assert.DoesNotContain(Evaluate(files), static hit => hit.RuleId == DiskRule);
        files[0] = files[0] with { OfflineProfile = profile };
        Assert.Contains(Evaluate(files), static hit => hit.RuleId == DiskRule && hit.IsHostVerified);

        static IReadOnlyList<OpenMatch> Evaluate(TelemetryFileEvent[] files)
        {
            var events = new List<OpenEvent>();
            new DetectionEventAdapter().AdaptOfflineDiff(new OfflineDiffResult(files,
                FileEntropiesByPath: files.ToDictionary(static f => f.Path, static f => f.OfflineProfile!.Entropy)),
                s_start, events);
            return new AstaRuleBatchEvaluator(BuiltInRulePackRegistry.AllRuleSets).EvaluateBatch(events).Matches;
        }
    }

    [Fact]
    public void ZeroByteConnectAndLaterAdministrativeWriteRequireTheSameLiteralPeerAndActor()
    {
        var adapter = new DetectionEventAdapter();
        TelemetryFileEvent write = Write();
        var events = new List<OpenEvent>();
        adapter.AdaptGuestBatch(new GuestTelemetryBatch(1, [], [], [], [Contact()]), events, []);
        adapter.AdaptGuestBatch(new GuestTelemetryBatch(7, [],
        [
            write with { Sequence = 2, Path = @"\\192.168.1.201\ADMIN$\agent.exe" },
            write with { Sequence = 3, Path = @"\\server\ADMIN$\agent.exe" },
            write with { Sequence = 4, ProcessStartKey = Instance + 1 },
            write with { Sequence = 5, ProcessId = Pid + 1 },
            write with { Sequence = 6, ProcessStartKey = 0 },
            write with { Sequence = 7, TimestampUtc = s_start.AddSeconds(120) },
        ], [], []), events, []);
        OpenEvent attributed = Assert.Single(events, static item => item.Fields.ContainsKey("recentSmbPeer"));
        Assert.Equal(s_start.AddSeconds(120), attributed.TimestampUtc);
        IReadOnlyList<OpenMatch> hits =
            new AstaRuleBatchEvaluator(BuiltInRulePackRegistry.AllRuleSets).EvaluateBatch(events).Matches;
        OpenMatch match = Assert.Single(hits, static item => item.RuleId == ShareRule);
        Assert.Equal(attributed.Sequence, match.Sequence);
    }

    [Fact]
    public void BlockedUnattributedOrOutOfOrderContactsNeverEstablishThePeer()
    {
        TelemetryNetworkEvent contact = Contact();
        TelemetryNetworkEvent[] rejected =
        [
            contact with { IsBlocked = true },
            contact with { Source = TelemetrySource.HostNetwork },
            contact with { Protocol = "UDP" },
            contact with { RemotePort = 139 },
            contact with { ProcessStartKey = 0 },
            contact with { TimestampUtc = s_start.AddSeconds(3) },
            contact with { TimestampUtc = s_start.AddSeconds(-120) },
            contact with { Sequence = 2 },
        ];
        var process = new TelemetryProcessRecord(Pid, 0, "deploy.exe", null, null, s_start.AddMinutes(-3),
            ProcessStartKey: Instance);
        foreach (TelemetryNetworkEvent observation in rejected)
        {
            var events = new List<OpenEvent>();
            new DetectionEventAdapter().AdaptGuestBatch(
                new GuestTelemetryBatch(2, [process], [Write()], [], [observation]), events, []);
            Assert.DoesNotContain(events, static item => item.Fields.ContainsKey("recentSmbPeer"));
        }
    }

    [Fact]
    public void BootAgentAndNetworkGapsEndTheContactWindow()
    {
        var adapter = new DetectionEventAdapter();
        var before = new GuestTelemetryBatch(1, [], [], [], [Contact()], AgentInstanceId: "agent-one");
        var after = new GuestTelemetryBatch(2, [], [Write()], [], [], AgentInstanceId: "agent-one");
        var events = new List<OpenEvent>();
        adapter.AdaptGuestBatch(before, events, []);
        adapter.ResetForBoot(2);
        adapter.AdaptGuestBatch(after, events, []);
        adapter.AdaptGuestBatch(before, events, []);
        adapter.AdaptGuestBatch(after with { AgentInstanceId = "agent-two" }, events, []);
        adapter.AdaptGuestBatch(before, events, []);
        adapter.AdaptGuestBatch(after with { CategoryDropDelta = new(NetworkDropped: 1) }, events, []);
        Assert.DoesNotContain(events, static item => item.Fields.ContainsKey("recentSmbPeer"));
    }

    private static TelemetryFileEvent ModifiedDocument(int index) =>
        new(index + 1, s_start, "Modified", FormattableString.Invariant($@"C:\Users\Demo\Documents\Report{index}.pdf"),
            null, 0, 4096, new string('B', 64), Source: TelemetrySource.DiskDiff)
        {
            OfflineProfile = new("unrecognized", 7.5, "pdf", 4096, 6.5, new string('A', 64)),
        };

    private static TelemetryNetworkEvent Contact() =>
        new(1, s_start, "TCP", Peer, null, 445, "deploy.exe", Pid, ProcessStartKey: Instance);

    private static TelemetryFileEvent Write() =>
        new(2, s_start.AddSeconds(1), "Modified", @"\\" + Peer + @"\ADMIN$\agent.exe",
            "deploy.exe", Pid, 1024, ProcessStartKey: Instance);
}
