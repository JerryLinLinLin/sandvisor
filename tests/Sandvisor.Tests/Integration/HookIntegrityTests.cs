using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Hooks;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Detection;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class HookIntegrityTests
{
    private const uint Tlv = HookAbiConstants.EventFlagTlvPayload;
    private static readonly DateTimeOffset s_start = DateTimeOffset.UnixEpoch;
    private static readonly TelemetryProcessRecord s_actor = new(
        100, 0, "viewer.exe", null, null, s_start, ProcessStartKey: 1001);
    private static readonly TelemetryProcessRecord s_target = new(
        200, 0, "worker.exe", null, null, s_start, ProcessStartKey: 2001);

    [Fact]
    public void ScansTracingAndProtectionChangesKeepOrdinaryCallsSeparateFromExplicitIntegrityReports()
    {
        TelemetryApiEvent protect = Call(1, SvApiId.NtProtectVirtualMemory, "Memory", "0") with
        {
            Flags = Tlv | HookAbiConstants.EventFlagUnhookSuspicious,
            ArgumentsSummary = "target=pid=100 (0xFFFFFFFFFFFFFFFF), base=0x1000, size=4096 B",
            CallerModule = "amsi.dll",
            Detail = "amsi.dll",
        };
        TelemetryApiEvent scan = Call(2, SvApiId.AmsiScanBuffer, "Script", "0");
        var events = new List<OpenEvent>();
        var signals = new List<HookCoincidenceSignal>();
        var adapter = new DetectionEventAdapter();
        adapter.AdaptGuestBatch(new GuestTelemetryBatch(1, [s_actor], [], [], [], ApiEvents: [protect]), events, signals);
        adapter.AdaptGuestBatch(new GuestTelemetryBatch(5, [], [], [], [], ApiEvents:
        [
            scan,
            Call(3, SvApiId.EtwEventWritePatched, "Integrity", "1"),
            Call(4, SvApiId.ControlTraceW, "Service", "0"),
            Call(5, SvApiId.StopTraceW, "Service", "0"),
        ]), events, signals);

        Assert.Empty(signals);
        OpenEvent protection = Assert.Single(events, static e =>
            e.Event == "api.call" && e.Fields["api"] == "NtProtectVirtualMemory");
        Assert.DoesNotContain("tag", protection.Fields.Keys);
        Assert.DoesNotContain("module", protection.Fields.Keys);
        Assert.Contains(events, static e => e.Event == "api.call"
            && e.Fields["api"] == "AmsiScanBuffer" && e.Fields["outcome"] == "unknown");
        var evaluator = new AstaRuleBatchEvaluator(BuiltInRulePackRegistry.AllRuleSets);
        Assert.DoesNotContain(evaluator.EvaluateBatch(events).Matches, static match =>
            match.RuleId is "Specific.Injection.AmsiPatchThenScriptExec" or "Hook.AmsiTampered" or "Hook.EtwEventWritePatched");

        events.Clear();
        var report = new TelemetrySecuritySignal(6, s_start.AddSeconds(2), "AmsiTampered", "Integrity",
            TelemetrySignalSeverity.Critical, TelemetryTrustLevel.GuestReported, 96, "Integrity report",
            ProcessId: 100, ProcessStartKey: 1001, Source: TelemetrySource.UserApiHook);
        adapter.AdaptGuestBatch(new GuestTelemetryBatch(7, [], [], [], [], SecuritySignals:
            [report, report with { Sequence = 7, SignalCode = "EtwEventWritePatched" }]), events, signals);
        Assert.All(events, static e => Assert.Equal(EventTrustLevel.GuestReported, e.TrustLevel));
        IReadOnlyList<OpenMatch> matches = evaluator.EvaluateBatch(events).Matches;
        Assert.Contains(matches, static match => match.RuleId == "Hook.AmsiTampered");
        Assert.Contains(matches, static match => match.RuleId == "Hook.EtwEventWritePatched");
    }

    [Fact]
    public void RemoteCallsRequireSuccessfulReturnsAndOrderedEventsForOneVerifiedTarget()
    {
        TelemetryApiEvent write = RemoteCall(1, SvApiId.NtWriteVirtualMemory, 200);
        TelemetryApiEvent thread = RemoteCall(2, SvApiId.NtCreateThreadEx, 200) with
        {
            TimestampUtc = write.TimestampUtc.AddMilliseconds(500),
        };
        HookCoincidenceSignal signal = Assert.Single(Pair(write, thread));
        Assert.Equal("HookCoincidence.RemoteInjectionPair", signal.RuleId);
        Assert.True(signal.IsStrong);
        Assert.Equal(s_actor.ProcessStartKey, signal.ProcessStartKey);
        Assert.Empty(Pair(write, thread with { TimestampUtc = thread.TimestampUtc.AddTicks(1) }));
        Assert.Empty(Pair(write, thread with { TimestampUtc = write.TimestampUtc.AddMilliseconds(-1) }));
        Assert.Empty(Pair(write, thread with { Sequence = write.Sequence }));
        Assert.Empty(Pair(thread, write with { Sequence = 3, TimestampUtc = thread.TimestampUtc.AddMilliseconds(1) }));
        Assert.Empty(Pair(write with { ReturnStatus = "0x00000103" }, thread));
        Assert.Empty(Pair(write, thread with { ReturnStatus = "0xC0000022" }));
        Assert.Empty(Pair(write, thread with { ReturnStatus = null }));
        Assert.Empty(Pair(write, thread with { ApiId = (uint)SvApiId.NtResumeThread }));
        Assert.Empty(Pair(write, thread with { Source = TelemetrySource.LiveKernel }));
        Assert.Empty(Pair(write with { Flags = Tlv | HookAbiConstants.EventFlagTruncated }, thread));
        Assert.Empty(Pair(write, thread with { ArgumentsSummary = null, Detail = "target=pid=200 (0x8D)" }));
        Assert.Empty(Pair(write, thread with { ArgumentsSummary = "target=pid=200 (0x8D), target=pid=201 (0x4)" }));
    }

    [Fact]
    public void UnknownReusedOrAmbiguousGenerationsCannotCompleteAnEarlierWrite()
    {
        TelemetryApiEvent write = RemoteCall(1, SvApiId.NtWriteVirtualMemory, 200);
        TelemetryApiEvent thread = RemoteCall(2, SvApiId.NtCreateThreadEx, 200);
        TelemetryProcessRecord different = s_target with { ProcessId = 201, ProcessStartKey = 2011 };
        Assert.Empty(Pair(write, RemoteCall(2, SvApiId.NtCreateThreadEx, 201), [s_actor, s_target, different]));
        Assert.Empty(Pair(write, thread, [s_actor]));
        Assert.Empty(Pair(write, thread, [s_target]));
        Assert.Empty(Pair(write with { ProcessStartKey = 0 }, thread));
        Assert.Empty(Pair(write, thread with { ProcessStartKey = 1002 }));
        Assert.Empty(Pair(write, thread, [s_actor, s_target with { ProcessStartKey = (1UL << 63) | 200 }]));
        Assert.Empty(Pair(write, thread, [s_actor, s_target with { ProcessStartKey = 0x2000_0000_0000_0123UL }]));

        DateTimeOffset boundary = thread.TimestampUtc;
        TelemetryProcessRecord closed = s_target with { ExitedAtUtc = boundary, IsAlive = false };
        TelemetryProcessRecord reused = s_target with { ProcessStartKey = 2002, StartedAtUtc = boundary };
        Assert.Empty(Pair(write, thread, later: [closed, reused]));
        Assert.Empty(Pair(write, thread, later: [reused]));
        Assert.Empty(Pair(write, thread, later: [closed]));
        // Late records can make only the earlier observation ambiguous.
        Assert.Empty(Pair(write, thread, later: [closed with { ProcessStartKey = 2002 }]));
    }

    [Fact]
    public void DataAccessBeforeSendingDoesNotProveTheBytesOrTheirDestination()
    {
        TelemetryApiEvent read = Call(1, SvApiId.CryptUnprotectData, "CryptoTls", "1");
        TelemetryApiEvent sent = Call(2, SvApiId.SocketSend, "Network", "0x00000020") with
        {
            TimestampUtc = read.TimestampUtc.AddSeconds(5),
        };
        HookCoincidenceSignal pair = Assert.Single(Pair(read, sent));
        Assert.Equal("HookCoincidence.SecretReadAndSend", pair.RuleId);
        Assert.Equal(TelemetrySignalSeverity.Info, pair.Severity);
        Assert.False(pair.IsStrong);
        Assert.Empty(pair.AttckIds);
        Assert.Empty(pair.MaliciousAxes);
        Assert.Empty(Pair(read, sent with { TimestampUtc = sent.TimestampUtc.AddTicks(1) }));
        Assert.Empty(Pair(read, sent with { TimestampUtc = s_start }));
        Assert.Empty(Pair(read with { ReturnStatus = "0" }, sent));
        Assert.Empty(Pair(read with { ReturnStatus = "2" }, sent));
        Assert.Empty(Pair(read, sent with { ReturnStatus = "0" }));
        Assert.Empty(Pair(read, sent with { ReturnStatus = "0xFFFFFFFF" }));
        Assert.Empty(Pair(read, sent with { ReturnStatus = "1\0" }));
        Assert.Empty(Pair(read, sent with { Category = "File" }));
        Assert.Empty(Pair(read, Call(2, SvApiId.WsaSend, "Network", "0xFFFFFFFF")));
        Assert.Empty(Pair(read, Call(2, SvApiId.WinHttpSendRequest, "Network", "0")));
    }

    [Fact]
    public void GapsAgentRestartsAndReplaysCannotReusePendingHookPairs()
    {
        TelemetryApiEvent write = RemoteCall(1, SvApiId.NtWriteVirtualMemory, 200);
        TelemetryApiEvent thread = RemoteCall(2, SvApiId.NtCreateThreadEx, 200);
        var pending = new GuestTelemetryBatch(1, [s_actor, s_target], [], [], [], ApiEvents: [write]);
        var finish = new GuestTelemetryBatch(2, [s_actor, s_target], [], [], [], ApiEvents: [thread]);
        var signals = new List<HookCoincidenceSignal>();
        var adapter = new DetectionEventAdapter();
        adapter.AdaptGuestBatch(pending, [], signals);
        adapter.AdaptGuestBatch(finish with { CategoryDropDelta = new TelemetryCategoryDropDelta(ApiDropped: 1) },
            [], signals);
        Assert.Empty(signals);
        adapter.ResetForBoot(2);
        adapter.AdaptGuestBatch(pending with { AgentInstanceId = "first" }, [], signals);
        adapter.AdaptGuestBatch(finish with { AgentInstanceId = "second" }, [], signals);
        Assert.Empty(signals);

        adapter.ResetForBoot(3);
        adapter.AdaptGuestBatch(pending, [], signals);
        adapter.AdaptGuestBatch(finish, [], signals);
        Assert.Single(signals);
        signals.Clear();
        adapter.ResetSliceCoincidenceBudget();
        adapter.AdaptGuestBatch(pending, [], signals);
        adapter.AdaptGuestBatch(finish, [], signals);
        Assert.Empty(signals);
    }

    private static List<HookCoincidenceSignal> Pair(
        TelemetryApiEvent first,
        TelemetryApiEvent second,
        IReadOnlyList<TelemetryProcessRecord>? initial = null,
        IReadOnlyList<TelemetryProcessRecord>? later = null)
    {
        var adapter = new DetectionEventAdapter();
        var signals = new List<HookCoincidenceSignal>();
        adapter.AdaptGuestBatch(new GuestTelemetryBatch(first.Sequence, initial ?? [s_actor, s_target],
            [], [], [], ApiEvents: [first]), [], signals);
        adapter.AdaptGuestBatch(new GuestTelemetryBatch(second.Sequence, later ?? [],
            [], [], [], ApiEvents: [second]), [], signals);
        return signals;
    }

    [Fact]
    public void AProvisionalRootCanOnlyBeReplacedByItsExactKernelSnapshot()
    {
        var life = new HookProcessLifetimes(1);
        var initial = s_actor with { IsTrackedRoot = true, ProcessStartKey = 0 };
        var known = initial with { ProcessStartKey = 1001 };
        life.Observe(initial);
        life.Observe(initial);
        Assert.False(life.TryResolve(100, s_start, out _));
        Assert.False(life.IsCompatible(100, 1001, s_start));
        life.Observe(known);
        Assert.True(life.TryResolve(100, s_start, out ulong key));
        Assert.Equal(1001ul, key);
        Assert.True(life.IsCompatible(100, key, s_start));
        Assert.False(life.Incomplete);

        life.Clear();
        life.Observe(initial);
        var promoted = known with { StartedAtUtc = s_start.AddSeconds(-2), ProvisionalStartUtc = s_start };
        life.Observe(promoted);
        Assert.True(life.TryResolve(100, s_start.AddSeconds(-1), out ulong promotedKey));
        Assert.Equal(1001ul, promotedKey);
        Assert.False(life.TryResolve(100, s_start.AddSeconds(-3), out _));

        foreach (var other in new[]
        {
            promoted with { ProvisionalStartUtc = s_start.AddTicks(1) },
            promoted with { ProvisionalStartUtc = null },
            promoted with { StartedAtUtc = s_start.AddTicks(1) },
            promoted with { ExitedAtUtc = s_start.AddSeconds(-1), IsAlive = false },
            known with { StartedAtUtc = s_start.AddTicks(1) },
            known with { IsTrackedRoot = false },
            known with { ProcessStartKey = 1ul << 63 },
        })
        {
            life.Clear();
            life.Observe(initial);
            life.Observe(other);
            life.Observe(known);
            Assert.False(life.TryResolve(100, s_start.AddSeconds(1), out _));
        }
    }

    [Fact]
    public void MonitorHandleIsInformationalAndTerminationAttemptRaisesAnUncappedWarning()
    {
        var handle = new TelemetrySecuritySignal(1, s_start, "AgentOpenProcessTamperAttempt", "AgentTamper",
            TelemetrySignalSeverity.Critical, TelemetryTrustLevel.GuestReported, 95, "Handle request",
            ProcessId: 100, ProcessStartKey: 1001, Source: TelemetrySource.UserApiHook);
        var input = new GuestTelemetryBatch(3, [s_actor], [], [], [], SecuritySignals:
        [
            handle,
            handle with { Sequence = 2, Source = TelemetrySource.LiveKernel },
            handle with { Sequence = 3, SignalCode = "AgentTerminateProcessAttempt" },
        ]);
        var events = new List<OpenEvent>();
        new DetectionEventAdapter().AdaptGuestBatch(input, events, []);
        var evaluator = new AstaRuleBatchEvaluator(BuiltInRulePackRegistry.AllRuleSets);
        var results = evaluator.EvaluateBatch(events).Matches;
        Assert.Contains(results, static m => m.RuleId == "Hook.AgentOpenProcessTamperAttempt"
            && m.Severity == "info" && m.CatalogEntry.BaseWeight == 0.0
            && !m.CatalogEntry.IsStrong && m.CatalogEntry.HardCeilingCap == RuleCatalogMetadata.NoHardCeiling
            && m.CatalogEntry.AttackIds.Count == 0);
        Assert.Contains(results, static m => m.RuleId == "Hook.AgentTerminateProcessAttempt"
            && m.Severity == "suspicious" && !m.CatalogEntry.IsStrong
            && m.CatalogEntry.HardCeilingCap == RuleCatalogMetadata.NoHardCeiling);
    }

    private static TelemetryApiEvent RemoteCall(int sequence, SvApiId id, uint target)
    {
        bool write = id == SvApiId.NtWriteVirtualMemory;
        byte[] tlv = HookTestPayloads.BuildTlv(writer =>
        {
            HookTestPayloads.WriteHandlePid(writer, 0, write ? 0x84UL : 0x88UL, target);
            HookTestPayloads.WritePtr(writer, 1, 0x1000);
            if (write)
            {
                HookTestPayloads.WriteU64(writer, 2, 4096);
            }
        });
        Assert.True(HookMetadataGenerated.TryFormatTlvSummary((uint)id, tlv, out string summary));
        return Call(sequence, id, write ? "Memory" : "Process", "0x00000000") with
        {
            Flags = Tlv,
            ArgumentsSummary = summary,
        };
    }

    private static TelemetryApiEvent Call(int sequence, SvApiId id, string category, string status)
    {
        (string name, string module) = HookMetadataGenerated.ResolveApiMetadata((uint)id);
        return new(sequence, s_start.AddMilliseconds(sequence * 100), (uint)id, category, name, module, null, status,
            s_actor.ImageName, s_actor.ProcessId, ProcessStartKey: s_actor.ProcessStartKey);
    }
}
