using System.Diagnostics;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class TelemetryGapTests
{
    private const EventCategoryMask Primary = EventCategoryMask.Process | EventCategoryMask.Network;
    private const EventCategoryMask Hooks = EventCategoryMask.ApiCall | EventCategoryMask.ApiSignal;
    private const EventCategoryMask Files = EventCategoryMask.FileRead | EventCategoryMask.FileMutation;
    private static readonly DateTimeOffset s_start = DateTimeOffset.UnixEpoch.AddDays(20000);
    private static readonly TelemetryProcessRecord s_actor = new(4200, 0, "editor.exe", null, null, s_start,
        IsTrackedRoot: true, ProcessStartKey: 94200);
    private static readonly TelemetryHealthMetric s_health = new(s_start, "SysDiagTrace_abcd", 8, 5, 4, 6);

    [Fact]
    public void LowerTotalsEstablishNewBaselinesWithinAnAgentAndRestartsInvalidateGuestState()
    {
        var adapter = new DetectionEventAdapter();
        GuestTelemetryBatch first = Page(1, s_health);
        Assert.Equal(Primary | Hooks, adapter.ComputePreBatchGapMask(first));
        Assert.Equal(EventCategoryMask.None, adapter.ComputePreBatchGapMask(first with { LastSequence = 2 }));

        var reset = new TelemetryHealthMetric(s_start.AddSeconds(1), s_health.SessionName, 0, 0, 0, 0);
        Assert.Equal(EventCategoryMask.None, adapter.ComputePreBatchGapMask(Page(3, reset)));
        Assert.Equal(Primary, adapter.ComputePreBatchGapMask(Page(4, reset with { EventsLost = 1 })));
        Assert.Equal(Primary, adapter.ComputePreBatchGapMask(Page(5, reset with { RealTimeBuffersLost = 1 })));
        Assert.Equal(Primary, adapter.ComputePreBatchGapMask(Page(6, reset with { RingDropped = 1 })));
        Assert.Equal(Hooks, adapter.ComputePreBatchGapMask(Page(7, reset with { HookRingDropped = 1 })));

        Assert.Equal(Primary | Hooks, adapter.ComputePreBatchGapMask(Page(8, s_health)));
        var restarted = new GuestTelemetryBatch(0, [], [], [], [], AgentInstanceId: "agent-two");
        GuestPageGaps boundary = adapter.PrepareGuestPage(restarted);
        Assert.Equal(EventCategoryMask.AllGuest, boundary.BeforePage);
        Assert.Equal(EventCategoryMask.None, boundary.Reported);
        GuestTelemetryBatch newTotals = Page(1, reset with { EventsLost = 2, HookRingDropped = 2 })
            with { AgentInstanceId = "agent-two" };
        Assert.Equal(Primary | Hooks, adapter.ComputePreBatchGapMask(newTotals));
        Assert.Equal(EventCategoryMask.None, adapter.ComputePreBatchGapMask(newTotals with { LastSequence = 2 }));
        adapter.ResetForBoot(2);
        Assert.Equal(Primary | Hooks, adapter.ComputePreBatchGapMask(newTotals));
    }

    [Fact]
    public void SessionOverflowMarksCoverageAndDiscardsUncertainBaselines()
    {
        var adapter = new DetectionEventAdapter();
        GuestTelemetryBatch full = Page(1, s_health) with
        {
            HealthMetrics = [.. Enumerable.Range(0, 64).Select(static i =>
                s_health with { SessionName = FormattableString.Invariant($"session{i}") })],
        };
        Assert.Equal(Primary | Hooks, adapter.ComputePreBatchGapMask(full));
        GuestTelemetryBatch known = Page(2, s_health with { SessionName = "SESSION0" });
        Assert.Equal(EventCategoryMask.None, adapter.ComputePreBatchGapMask(known));
        Assert.Equal(EventCategoryMask.AllGuest, adapter.ComputePreBatchGapMask(Page(3, s_health)));
        Assert.Equal(Primary | Hooks, adapter.ComputePreBatchGapMask(known with { LastSequence = 4 }));
        Assert.Equal(EventCategoryMask.AllGuest, adapter.ComputePreBatchGapMask(
            Page(5, s_health with { SessionName = new string('X', 257) })));
        Assert.Equal(Primary | Hooks, adapter.ComputePreBatchGapMask(known with { LastSequence = 6 }));
    }

    [Fact]
    public void BulkTransitionAndAuxiliaryCountersDoNotReplayPrimaryLosses()
    {
        var adapter = new DetectionEventAdapter();
        var bulk = new TelemetryHealthMetric(s_start, "SysDiagTrace_abcd_Bulk", 3, 1, 0);
        var process = new TelemetryHealthMetric(s_start, "SysDiagTrace_abcd_SysProc", 0, 0, 0);
        GuestTelemetryBatch snapshot = Page(1, s_health) with { HealthMetrics = [s_health, process, bulk] };
        Assert.Equal(Primary | Hooks | Files | EventCategoryMask.Registry, adapter.ComputePreBatchGapMask(snapshot));
        Assert.Equal(EventCategoryMask.None, adapter.ComputePreBatchGapMask(snapshot with { LastSequence = 2 }));

        var notice = bulk with
        {
            EventsLost = 0, RealTimeBuffersLost = 0, HookRingDropped = 7, BulkSheddingActive = true,
            Detail = "Adaptive bulk shedding enabled: disabled Kernel-File Create (0x80) and Read (0x100) for 10s.",
        };
        Assert.Equal(Files | Hooks, adapter.ComputePreBatchGapMask(Page(3, notice)));
        Assert.Equal(EventCategoryMask.None, adapter.ComputePreBatchGapMask(Page(4, notice with
        {
            BulkSheddingActive = false, Detail = "Adaptive bulk shedding restored: re-enabled Kernel-File Create (0x80) and Read (0x100).",
        })));
        Assert.Equal(EventCategoryMask.None, adapter.ComputePreBatchGapMask(snapshot with
        {
            LastSequence = 5, HealthMetrics = [s_health with { HookRingDropped = 7 }, process, bulk],
        }));
        Assert.Equal(EventCategoryMask.Process, adapter.ComputePreBatchGapMask(Page(6, process with { EventsLost = 1 })));
    }

    [Theory]
    [InlineData(EventCategoryMask.None, true, true)]
    [InlineData(Primary, false, false)]
    [InlineData(Hooks, false, true)]
    [InlineData(Files | EventCategoryMask.Registry, true, false)]
    public void OnlyFreshLossBreaksTheAffectedHookAndShareObservations(
        EventCategoryMask loss, bool pairExpected, bool shareExpected)
    {
        var adapter = new DetectionEventAdapter();
        var pairs = new List<HookCoincidenceSignal>();
        var read = new TelemetryApiEvent(1, s_start.AddMilliseconds(10), 0x050D, "CryptoTls", "CryptUnprotectData",
            null, null, "1", null, s_actor.ProcessId, ProcessStartKey: s_actor.ProcessStartKey);
        var send = new TelemetryApiEvent(4, s_start.AddMilliseconds(40), 0x060F, "Network", "send",
            null, null, "32", null, s_actor.ProcessId, ProcessStartKey: s_actor.ProcessStartKey);
        var contact = new TelemetryNetworkEvent(2, s_start.AddMilliseconds(20), "TCP", "192.168.1.5", null,
            445, null, s_actor.ProcessId, ProcessStartKey: s_actor.ProcessStartKey);
        GuestTelemetryBatch first = Page(2, s_health) with
        {
            Processes = [s_actor], ApiEvents = [read], Network = [contact],
        };
        Assert.Equal(Primary | Hooks, adapter.ComputePreBatchGapMask(first));
        adapter.AdaptGuestBatch(first, [], pairs);

        TelemetryHealthMetric latest = loss switch
        {
            Primary => s_health with { EventsLost = 9 },
            Hooks => s_health with { HookRingDropped = 7 },
            EventCategoryMask.None => s_health,
            _ => new(s_start, "SysDiagTrace_abcd_Bulk", 1, 0, 0),
        };
        GuestTelemetryBatch second = Page(4, latest) with
        {
            Files = [Document(3, "Modified") with { Path = @"\\192.168.1.5\ADMIN$\setup.exe" }],
            ApiEvents = [send],
        };
        var rows = new List<OpenEvent>();
        adapter.AdaptGuestBatch(second, rows, pairs);
        Assert.Equal(loss, adapter.ComputePreBatchGapMask(second));
        Assert.Equal(pairExpected, pairs.Any(static p => p.RuleId == "HookCoincidence.SecretReadAndSend"));
        Assert.Equal(shareExpected, rows.Any(static row => row.Fields.ContainsKey("recentSmbPeer")));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RepeatedTotalsPreserveFileHistoryWhileActualLossRemainsVisible(bool freshLoss)
    {
        var evidence = new DecisionEvidence();
        var clients = new ModelProtocolClients();
        string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        long ticks = 0;
        var pipeline = new SandboxDetectionPipeline("gaps", "gaps", null, new RulePackManager(root),
            new ModelVaultStore(root, clients), clients, new NeroReportEngine(clients), timestampProvider: () => ticks);

        Observe(Page(1, s_health) with { Processes = [s_actor] }, partial: true);
        Observe(Page(2, s_health) with { Files = [Document(2, "Read")] }, partial: false);
        TelemetryHealthMetric latest = freshLoss ? s_health with { EventsLost = 9 } : s_health;
        Observe(Page(3, latest) with { Files = [Document(3, "Modified")] }, partial: freshLoss);

        DetectionBatchOutput final = pipeline.FinalizeSessionEvaluation(s_start.AddMinutes(1));
        foreach (string text in new[] { evidence.Render(), final.AsyncDecisionPlan!.ZeroGuestStringPrompt })
        {
            Assert.Contains("loss_reported=1", text, StringComparison.Ordinal);
            Assert.Equal(!freshLoss, text.Contains("same-path(write/rename/delete)=1/0/0", StringComparison.Ordinal));
        }

        void Observe(GuestTelemetryBatch page, bool partial)
        {
            ticks += 6 * Stopwatch.Frequency;
            evidence.Observe(page);
            DetectionBatchOutput output = pipeline.EvaluateGuestBatch(page);
            Assert.Equal(partial, output.Slice!.IsPartial);
        }
    }

    private static GuestTelemetryBatch Page(long sequence, TelemetryHealthMetric health) =>
        new(sequence, [], [], [], [], AgentInstanceId: "agent-one", HealthMetrics: [health]);

    private static TelemetryFileEvent Document(int sequence, string action) =>
        new(sequence, s_start.AddMilliseconds(sequence * 10), action, @"C:\Users\Demo\Documents\report.pdf", null,
            s_actor.ProcessId, 512, ProcessStartKey: s_actor.ProcessStartKey);
}
