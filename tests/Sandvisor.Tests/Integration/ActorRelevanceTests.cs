using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Hooks;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class ActorRelevanceTests
{
    private static readonly DateTimeOffset s_start = DateTimeOffset.UnixEpoch.AddDays(18000);
    private static readonly TelemetryProcessRecord s_root = new(71234, 0, "private-marker", null, null,
        s_start, ProcessStartKey: 96001, IsTrackedRoot: true);
    private static readonly TelemetryProcessRecord s_service = new(71235, 0, "private-marker", null, null,
        s_start.AddMinutes(-5), ProcessStartKey: 96002);

    [Fact]
    public void ChildFirstSnapshotsRequireAnObservedParentGenerationAtEachBirth()
    {
        var evidence = new DecisionEvidence();
        var child = new TelemetryProcessRecord(71236, s_root.ProcessId, "private-marker", null, null,
            s_start.AddSeconds(1), ProcessStartKey: 96003, ParentProcessStartKey: s_root.ProcessStartKey);
        var grandchild = new TelemetryProcessRecord(71237, child.ProcessId, "private-marker", null, null,
            s_start.AddSeconds(2), ProcessStartKey: 96004, ParentProcessStartKey: child.ProcessStartKey);
        TelemetryProcessRecord orphan = grandchild with
        {
            ProcessId = 71238, ProcessStartKey = 96005, ParentProcessStartKey = 0,
        };
        evidence.Observe(new GuestTelemetryBatch(4, [grandchild, orphan, child, s_root],
            [Write(1, s_root), Write(2, grandchild), Write(3, orphan), Write(4, orphan with { ProcessStartKey = 0 })],
            [], []));
        string text = evidence.Render();
        Assert.Contains("p4 write user-data unknown scope=direct", text, StringComparison.Ordinal);
        Assert.Contains("p1 write user-data unknown scope=descendant", text, StringComparison.Ordinal);
        Assert.Contains("p2 write user-data unknown x1", text, StringComparison.Ordinal);
        Assert.Contains("p? write user-data unknown x1", text, StringComparison.Ordinal);

        // A delayed stop places the grandchild's birth outside its parent's lifetime.
        evidence.Observe(new GuestTelemetryBatch(5,
            [child with { IsAlive = false, ExitedAtUtc = s_start.AddMilliseconds(1500) }],
            [Write(5, grandchild)], [], []));
        Assert.Contains("b2 p1 write user-data unknown x1", evidence.Render(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(@"C:\Windows\private-marker.exe", 48)]
    [InlineData(@"C:\Program Files\private-marker.exe", 80)]
    public void RepetitionsRemainCountedAndOnlyPreexistingActorsAreBackground(string image, int count)
    {
        var evidence = new DecisionEvidence();
        TelemetryProcessRecord service = s_service with { ImagePath = image };
        TelemetryProcessRecord later = service with
        {
            ProcessId = 71239, ProcessStartKey = 96006, StartedAtUtc = s_start.AddSeconds(1),
        };
        TelemetryFileEvent[] noise = Enumerable.Range(1, count).Select(i => Write(i, service)).ToArray();
        evidence.Observe(new GuestTelemetryBatch(count + 2, [service, s_root, later],
            [.. noise, Write(count + 1, s_root), Write(count + 2, later)], [], []));
        string text = evidence.Render();
        string expected = FormattableString.Invariant(
            $"rows={count + 5} repeats={count - 1} background(rows/runs)={count + 1}/2 unknown=2");
        Assert.Contains(expected, text, StringComparison.Ordinal);
        Assert.Contains(FormattableString.Invariant($"write user-data unknown scope=background x{count}"),
            text, StringComparison.Ordinal);
        Assert.Contains(FormattableString.Invariant($"changes(write/rename/delete)={count + 2}/0/0"),
            text, StringComparison.Ordinal);
        Assert.Contains("p2 write user-data unknown scope=direct", text, StringComparison.Ordinal);
        Assert.Contains("p3 write user-data unknown x1", text, StringComparison.Ordinal);
        Assert.DoesNotContain("private-marker", text, StringComparison.Ordinal);
    }

    [Fact]
    public void SuccessfulDirectInteractionLinksLaterWorkWithoutRewritingHistoryOrSpreadingToOtherPeers()
    {
        var evidence = new DecisionEvidence();
        TelemetryProcessRecord peer = s_service with { ProcessId = 71236, ProcessStartKey = 96003 };
        evidence.Observe(new GuestTelemetryBatch(2, [s_root, s_service, peer],
            [Write(1, s_service) with { TimestampUtc = s_start }], [], [], ApiEvents: [Interaction(2)]));
        evidence.Observe(new GuestTelemetryBatch(2, [], [], [], []));
        evidence.Observe(new GuestTelemetryBatch(6, [],
            [
                Write(3, s_service) with { TimestampUtc = s_start.AddMilliseconds(500) },
                Write(4, s_service) with { TimestampUtc = s_start.AddHours(2) },
                Write(6, peer),
            ], [], [], ApiEvents:
            [
                Interaction(5) with
                {
                    ProcessId = s_service.ProcessId, ProcessStartKey = s_service.ProcessStartKey,
                    ArgumentsSummary = "targetPid=71236", TimestampUtc = s_start.AddSeconds(2),
                },
            ]));
        string text = evidence.Render();
        Assert.Contains("b1 p2 write user-data unknown scope=background", text, StringComparison.Ordinal);
        Assert.Contains("b3 p2 write user-data unknown scope=background", text, StringComparison.Ordinal);
        Assert.Contains("b3 p2 write user-data unknown scope=linked", text, StringComparison.Ordinal);
        Assert.Contains("b3 p3 write user-data unknown scope=background", text, StringComparison.Ordinal);
        Assert.Contains("NtOpenProcess ok target=different generation=p2", text, StringComparison.Ordinal);
        Assert.DoesNotContain("71235", text, StringComparison.Ordinal);
        Assert.DoesNotContain("private-marker", text, StringComparison.Ordinal);
    }

    [Fact]
    public void FailedPendingOrUntypedAttemptsDoNotLinkAService()
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(new GuestTelemetryBatch(5, [s_root, s_service], [Write(5, s_service)], [], [], ApiEvents:
        [
            Interaction(1) with { ReturnStatus = "0xC0000022" },
            Interaction(2) with { ReturnStatus = "0x103" },
            Interaction(3) with { Flags = 0 },
            Interaction(4) with { Category = "Memory" },
        ]));
        string text = evidence.Render();
        Assert.Contains("NtOpenProcess failed target=different generation=p2", text, StringComparison.Ordinal);
        Assert.Contains("p2 write user-data unknown scope=background", text, StringComparison.Ordinal);
        Assert.DoesNotContain("scope=linked", text, StringComparison.Ordinal);
    }

    [Fact]
    public void ReuseAndSensorLossCannotTransferAnInteractionToAnotherGeneration()
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(new GuestTelemetryBatch(2, [s_root, s_service], [Write(2, s_service)], [], [],
            ApiEvents: [Interaction(1)]));
        TelemetryProcessRecord replacement = s_service with
        {
            StartedAtUtc = s_start.AddSeconds(15), ProcessStartKey = 96007,
        };
        evidence.Observe(new GuestTelemetryBatch(3,
            [s_service with { IsAlive = false, ExitedAtUtc = s_start.AddSeconds(14) }, replacement],
            [Write(3, replacement) with { TimestampUtc = s_start.AddSeconds(16) }], [], []));
        evidence.Observe(new GuestTelemetryBatch(4, [], [Write(4, s_service)], [], [],
            HealthMetrics: [new(s_start.AddSeconds(17), "kernel", 1, 0, 0)]));
        string text = evidence.Render();
        Assert.Contains("b1 p2 write user-data unknown scope=linked", text, StringComparison.Ordinal);
        Assert.Contains("b2 p3 write user-data unknown x1", text, StringComparison.Ordinal);
        Assert.Contains("b3 p2 write user-data unknown x1", text, StringComparison.Ordinal);
        Assert.Contains("loss_reported=1", text, StringComparison.Ordinal);
    }

    private static TelemetryFileEvent Write(long sequence, TelemetryProcessRecord actor) =>
        new(sequence, s_start.AddSeconds(10), "Modified", @"C:\Documents\private-marker.txt", null,
            actor.ProcessId, ProcessStartKey: actor.ProcessStartKey);

    private static TelemetryApiEvent Interaction(long sequence) =>
        new(sequence, s_start.AddSeconds(1), (uint)SvApiId.NtOpenProcess, "Process", "NtOpenProcess",
            null, "targetPid=71235", "0", null, s_root.ProcessId, ProcessStartKey: s_root.ProcessStartKey,
            Flags: HookAbiConstants.EventFlagTlvPayload);
}
