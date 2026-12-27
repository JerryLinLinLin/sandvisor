using Sandvisor.Analysis;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorEvidenceContinuityTests
{
    private const string Agent = "audit-agent-1";
    private const int Pid = 420;
    private const ulong Key = (1UL << 48) | 17;
    private const string Local = "192.0.2.19";
    private const string Remote = "198.51.100.18";
    private static readonly DateTimeOffset s_time = DateTimeOffset.UnixEpoch.AddDays(20_000);

    private static readonly TelemetryProcessRecord s_actor =
        new(Pid, 0, "viewer.exe", null, null, s_time.AddSeconds(-1), ProcessStartKey: Key);

    private static readonly TelemetryApiEvent s_connect =
        new(1, s_time, 0x060E, "Network", "connect", "ws2_32.dll", "private-argument", null, null, Pid,
            ProcessStartKey: Key);

    private static readonly TelemetryApiEvent s_deleteCall =
        new(1, s_time, 0x0204, "File", "NtDeleteFile", "ntdll.dll", "private-argument", "0x00000000",
            "viewer.exe", Pid, ProcessStartKey: Key);

    private static readonly TelemetryApiEvent s_moveCall =
        new(1, s_time, 0x020A, "File", "MoveFileWithProgressW", "kernel32.dll", null, null, null, Pid,
            ProcessStartKey: Key);

    private static readonly TelemetryNetworkEvent s_socket =
        new(2, s_time.AddMilliseconds(-40), "TCP", Remote, null, 443, null, Pid,
            ProcessStartKey: Key) { LocalAddress = Local, LocalPort = 50003, Operation = "Connect" };

    private static readonly TelemetryFileEvent s_rename =
        new(2, s_time.AddMilliseconds(5), "Renamed", @"C:\new.txt", null, Pid,
            OldPath: @"C:\old.txt", ProcessStartKey: Key);

    private static readonly DetectionProfile s_hooks = new(
    [
        DetectionProfile.Bundle("hooks"),
    ])
    {
        CaptureBehaviorSlices = true,
    };

    private static readonly DetectionProfile s_hookAndSystemProfile = new(
    [
        DetectionProfile.Bundle("system"),
        DetectionProfile.Bundle("hooks"),
    ])
    {
        CaptureBehaviorSlices = true,
        CaptureSocketEvidence = true,
    };

    [Fact]
    public void OrderedProcessPrefixAttributesHooksAndSocketsWithoutAcknowledgingFutureStarts()
    {
        Guid runId = Guid.NewGuid();
        Guid epoch = Guid.NewGuid();
        var run = new OpenRuleRun(s_hooks, runId, Agent, null, null, 0);
        var adapter = new SocketEvidenceAdapter(runId, epoch, Agent);
        var basis = new GuestTelemetryBatch(0, [], [], [], [], AgentInstanceId: Agent, ProcessRevision: 1);
        var first = new ObservationSlice(runId, epoch, 1, s_time, false, 0, 0, 0, 0, 0, 0, []);
        run.Observe(basis, 0, false, null);
        adapter.Observe(basis, first, 0);
        var page = new GuestTelemetryBatch(2, [s_actor], [], [], [s_socket], AgentInstanceId: Agent,
            ApiEvents: [s_connect]) { ProcessPrefixRevision = 2 };
        const TelemetryStreamFrameKind Kind = TelemetryStreamFrameKind.Batch;
        byte[] payload = TelemetryStreamProtocol.EncodePayload(new(Kind, Batch: page));
        GuestTelemetryBatch decoded = TelemetryStreamProtocol.DecodePayload(Kind, payload).Batch!;
        Assert.Null(decoded.ProcessRevision);
        Assert.Equal(2, decoded.ProcessPrefixRevision);
        run.Observe(decoded, 0, false, new Dictionary<long, long> { [1] = 101, [2] = 202 });
        Assert.NotNull(Assert.Single(run.Snapshot().Findings).NearbyEtw);
        adapter.Observe(decoded, first with { Index = 2, ProcessStarts = 1, Connections = 1, ApiCalls = 1 }, 0);
        Assert.Single(adapter.ClientSnapshot().Events);

        var actors = new GuestProcessLifetimes();
        Assert.True(actors.Update(basis, out _));
        Assert.True(actors.Update(decoded, out _));
        Assert.False(actors.Update(basis, out _));
        Assert.False(actors.TryGet(Key, out _));
        Assert.True(actors.Update(decoded with { ProcessRevision = 2, ProcessPrefixRevision = null }, out _));
        Assert.False(actors.Update(decoded, out _));
        Assert.False(actors.TryGet(Key, out _));
    }

    [Fact]
    public void NullProcessRevisionCannotResurrectExitedActorInHookCorrelation()
    {
        DateTimeOffset exit = s_time.AddMilliseconds(20);
        TelemetryProcessRecord exited = s_actor with { IsAlive = false, ExitedAtUtc = exit };
        var run = new OpenRuleRun(s_hooks, Guid.NewGuid(), Agent, null, null, 0);

        run.Observe(new(0, [exited], [], [], [], AgentInstanceId: Agent, ProcessRevision: 2), 0, false, null);

        DateTimeOffset postExit = exit.AddMilliseconds(80);
        GuestTelemetryBatch downgrade = new(
            2,
            [s_actor],
            [],
            [],
            [s_socket with { TimestampUtc = postExit.AddMilliseconds(5) }],
            AgentInstanceId: Agent,
            ProcessRevision: null,
            ApiEvents: [s_connect with { TimestampUtc = postExit }]);

        run.Observe(downgrade, 0, false, new Dictionary<long, long> { [1] = 101, [2] = 202 });
        BehaviorRuleSummary view = run.Snapshot();

        Assert.Empty(view.Findings);
        ObservationSlice slice = Assert.Single(view.Window!.Slices, item => item.ApiCalls > 0);
        Assert.True(slice.Partial);
        Assert.Equal(1, slice.Hooks!.Unattributed);
        Assert.Empty(slice.Hooks.Activities);
    }

    [Fact]
    public void CorruptHighProcessRevisionCannotPoisonSubsequentHookLifetimes()
    {
        var run = new OpenRuleRun(s_hooks, Guid.NewGuid(), Agent, null, null, 0);
        run.Observe(new(0, [s_actor], [], [], [], AgentInstanceId: Agent, ProcessRevision: 1), 0, false, null);

        // Corrupt high revision must fail closed without locking _revision to 999.
        TelemetryProcessRecord corrupt = s_actor with { IsAlive = false, ExitedAtUtc = null };
        run.Observe(new(0, [corrupt], [], [], [], AgentInstanceId: Agent, ProcessRevision: 999), 0, false, null);
        Assert.True(run.Snapshot().Window!.Slices[^1].Partial);

        // Omitted snapshot at rev 1 must not reuse cleared actors after corruption.
        run.Observe(
            new(1, [], [], [], [], AgentInstanceId: Agent, ProcessRevision: 1, ApiEvents: [s_connect]),
            0,
            false,
            new Dictionary<long, long> { [1] = 101 });
        Assert.Equal(1, run.Snapshot().Window!.Slices[^1].Hooks!.Unattributed);

        // Next valid revision (2) recovers cleanly.
        run.Observe(
            new(3, [s_actor], [], [], [s_socket with { Sequence = 3 }], AgentInstanceId: Agent, ProcessRevision: 2,
                ApiEvents: [s_connect with { Sequence = 2 }]),
            1,
            false,
            new Dictionary<long, long> { [2] = 202, [3] = 303 });
        BehaviorRuleSummary recovered = run.Snapshot();
        BehaviorRuleFinding finding = Assert.Single(recovered.Findings);
        Assert.Equal(202, finding.EvidenceSequence);
        Assert.NotNull(finding.NearbyEtw);
        Assert.Equal(303, finding.NearbyEtw!.EvidenceSequence);
    }

    [Fact]
    public void NullProcessRevisionCannotResurrectExitedActorInSocketEvidence()
    {
        Guid runId = Guid.NewGuid();
        Guid epochId = Guid.NewGuid();
        var adapter = new SocketEvidenceAdapter(runId, epochId, Agent);
        DateTimeOffset exit = s_time.AddMilliseconds(20);
        TelemetryProcessRecord exited = s_actor with { IsAlive = false, ExitedAtUtc = exit };

        var slice1 = new ObservationSlice(runId, epochId, 1, s_time, false, 1, 0, 0, 0, 0, 0, []);
        adapter.Observe(new(0, [exited], [], [], [], AgentInstanceId: Agent, ProcessRevision: 2), slice1, 0);
        Assert.True(adapter.Status.Complete);

        DateTimeOffset postExit = exit.AddMilliseconds(80);
        var slice2 = new ObservationSlice(runId, epochId, 2, postExit, false, 0, 0, 0, 0, 0, 1, []);
        TelemetryNetworkEvent lateSocket = s_socket with { Sequence = 1, TimestampUtc = postExit };
        adapter.Observe(
            new(1, [s_actor], [], [], [lateSocket], AgentInstanceId: Agent, ProcessRevision: null),
            slice2,
            0);

        Assert.False(adapter.Status.Complete);
        Assert.Empty(adapter.ClientSnapshot().Events);
    }

    [Fact]
    public void ContradictoryProcessLifetimeMarksSocketEvidenceIncomplete()
    {
        Guid runId = Guid.NewGuid();
        Guid epochId = Guid.NewGuid();
        var adapter = new SocketEvidenceAdapter(runId, epochId, Agent);

        TelemetryNetworkEvent first = s_socket with { Sequence = 1, TimestampUtc = s_time };
        var slice1 = new ObservationSlice(runId, epochId, 1, s_time, false, 1, 0, 0, 0, 0, 1, []);
        adapter.Observe(new(1, [s_actor], [], [], [first], AgentInstanceId: Agent, ProcessRevision: 1), slice1, 0);
        Assert.True(adapter.Status.Complete);
        Assert.Single(adapter.ClientSnapshot().Events);

        // Contradictory exit state (IsAlive = false, ExitedAtUtc = null) must fail closed, not silently continue.
        TelemetryProcessRecord contradictory = s_actor with { IsAlive = false, ExitedAtUtc = null };
        adapter.Observe(new(1, [contradictory], [], [], [], AgentInstanceId: Agent, ProcessRevision: 2), slice1, 1);

        Assert.False(adapter.Status.Complete);
    }

    [Fact]
    public void SubMicrosecondExitNeverEmitsInvalidCompleteSocketTuple()
    {
        // Windows ETW FILETIME has 100 ns tick granularity (10 ticks per microsecond).
        // Exit at +5 ticks truncates to the same microsecond as the socket event.
        DateTimeOffset eventTime = s_time;
        DateTimeOffset exitTime = eventTime.AddTicks(5);
        TelemetryProcessRecord exited = s_actor with { IsAlive = false, ExitedAtUtc = exitTime };
        TelemetryNetworkEvent socket = s_socket with { Sequence = 1, TimestampUtc = eventTime };
        var batch = new GuestTelemetryBatch(1, [exited], [], [], [socket], AgentInstanceId: Agent, ProcessRevision: 1);

        var scope = new NetworkCorrelationScope(Guid.NewGuid(), Guid.NewGuid(), new string('a', 64), Agent);
        var aliases = new Dictionary<ulong, string> { [Key] = "actor-1" };
        CancellationToken token = TestContext.Current.CancellationToken;

        ProcessNetworkTelemetry projected = SocketEvidenceAdapter.Project(scope, batch, 1, true, aliases, token);

        Assert.False(projected.Complete);
        Assert.All(projected.Events, static ev =>
            Assert.True(ev.ProcessExitUs is null || ev.TimestampUs < ev.ProcessExitUs.Value));
    }

    [Fact]
    public void DuplicateNetworkSequenceNeverEntersSocketEvidenceQueue()
    {
        var scope = new NetworkCorrelationScope(Guid.NewGuid(), Guid.NewGuid(), new string('b', 64), Agent);
        var aliases = new Dictionary<ulong, string> { [Key] = "actor-1" };
        TelemetryNetworkEvent first = s_socket with { Sequence = 1, TimestampUtc = s_time };
        TelemetryNetworkEvent duplicate = first with { RemotePort = 8443 };
        var batch = new GuestTelemetryBatch(1, [s_actor], [], [], [first, duplicate],
            AgentInstanceId: Agent, ProcessRevision: 1);

        ProcessNetworkTelemetry projected = SocketEvidenceAdapter.Project(
            scope,
            batch,
            1,
            true,
            aliases,
            TestContext.Current.CancellationToken);

        Assert.False(projected.Complete);
        Assert.Empty(projected.Events);
    }

    [Fact]
    public void InvalidRowSharingGuestSequenceNeverMisbindsPersistedEvidenceSequence()
    {
        string root = Directory.CreateTempSubdirectory("EvidenceSeq-").FullName;
        try
        {
            Guid vm = Guid.NewGuid();
            string dbPath = Path.Combine(root, "telemetry.db");
            using var db = new SandboxTelemetryDatabase("example", "Example", dbPath, rules: s_hookAndSystemProfile);

            // Cross-table collision: malformed file row (empty Path) shares guest Sequence 1 with valid NtDeleteFile.
            var malformedFile = new TelemetryFileEvent(1, s_time, "Created", "", "viewer.exe", Pid, ProcessStartKey: Key);
            var crossTableBatch = new GuestTelemetryBatch(
                1,
                [s_actor],
                [malformedFile],
                [],
                [],
                AgentInstanceId: Agent,
                ProcessRevision: 1,
                ApiEvents: [s_deleteCall with { Sequence = 1 }]);

            db.MergeGuestBatch(null, crossTableBatch, vm);
            BehaviorRuleSummary afterCross = Assert.IsType<BehaviorRuleSummary>(
                db.GetSummary(null, true, true, false).BehaviorRules);

            Assert.True(afterCross.Partial);
            Assert.DoesNotContain(afterCross.Findings, static f => f.Event == "api.call");

            // Same-table collision: malformed registry row (empty KeyPath) shares guest Sequence 2 with a real policy write.
            var malformedReg = new TelemetryRegistryEvent(2, s_time.AddSeconds(1), "SetValue", "", "V", "1", "viewer.exe", Pid,
                ProcessStartKey: Key);
            var realPolicy = new TelemetryRegistryEvent(2, s_time.AddSeconds(1), "SetValue",
                @"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System",
                "DisableTaskMgr", "0x00000001 (1)", "viewer.exe", Pid, ProcessStartKey: Key);
            var sameTableBatch = new GuestTelemetryBatch(
                2,
                [],
                [],
                [malformedReg, realPolicy],
                [],
                AgentInstanceId: Agent,
                ProcessRevision: 1);

            db.MergeGuestBatch(null, sameTableBatch, vm);
            BehaviorRuleSummary afterSame = Assert.IsType<BehaviorRuleSummary>(
                db.GetSummary(null, true, true, false).BehaviorRules);

            Assert.DoesNotContain(afterSame.Findings, static f => f.Group == "Behmon.B.jokeware");
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void StaleReplayedPollDoesNotWipeLiveSocketEvidenceState()
    {
        string root = Directory.CreateTempSubdirectory("StalePoll-").FullName;
        try
        {
            Guid vm = Guid.NewGuid();
            string dbPath = Path.Combine(root, "telemetry.db");
            using var db = new SandboxTelemetryDatabase("example", "Example", dbPath, rules: s_hookAndSystemProfile);

            var startBatch = new GuestTelemetryBatch(0, [s_actor], [], [], [], AgentInstanceId: Agent, ProcessRevision: 1);
            var socket1 = s_socket with { Sequence = 1, TimestampUtc = s_time };
            var page1 = startBatch with { LastSequence = 1, Processes = [], Network = [socket1] };
            var socket2 = s_socket with { Sequence = 2, TimestampUtc = s_time.AddMilliseconds(500), LocalPort = 50004 };
            var page2 = startBatch with { LastSequence = 2, Processes = [], Network = [socket2] };

            db.MergeGuestBatch(null, startBatch, vm);
            db.MergeGuestBatch(null, page1, vm);

            // Simulate a late poll delivering the older LastSequence = 0 snapshot after LastSequence = 1 committed.
            db.MergeGuestBatch(null, startBatch, vm);
            db.MergeGuestBatch(null, page2, vm);

            BehaviorRuleSummary view = Assert.IsType<BehaviorRuleSummary>(
                db.GetSummary(null, true, true, false).BehaviorRules);
            SocketEvidenceStatus status = Assert.IsType<SocketEvidenceStatus>(view.SocketEvidence);
            Assert.True(status.Complete);
            Assert.Equal(2, status.TupleCount);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void EmptyAgentRestartClearsPriorRuleFindingsAndHookState()
    {
        string root = Directory.CreateTempSubdirectory("EmptyRestart-").FullName;
        try
        {
            Guid vm = Guid.NewGuid();
            string dbPath = Path.Combine(root, "telemetry.db");
            using var db = new SandboxTelemetryDatabase("example", "Example", dbPath, rules: s_hooks);

            // Legacy / empty AgentInstanceId run records a hook finding.
            var first = new GuestTelemetryBatch(
                1,
                [s_actor],
                [],
                [],
                [],
                AgentInstanceId: null,
                ProcessRevision: 1,
                ApiEvents: [s_deleteCall with { Sequence = 1 }]);
            db.MergeGuestBatch(null, first, vm);
            Assert.Single(db.GetSummary(null, true, true, false).BehaviorRules!.Findings);

            // Agent restarts without an AgentInstanceId: prior findings must not survive the cursor reset.
            db.ResetGuestCursorForAgentRestart(null);
            Assert.Empty(db.GetSummary(null, true, true, false).BehaviorRules!.Findings);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Theory]
    [InlineData(-HookCoincidence.Radius, true)]
    [InlineData(HookCoincidence.Radius, true)]
    [InlineData(-HookCoincidence.Radius - 1, false)]
    [InlineData(HookCoincidence.Radius + 1, false)]
    public void ConnectAndMoveAssociationRespectExactRadiusBoundaries(long offsetTicks, bool expectedPaired)
    {
        var connectBatch = new GuestTelemetryBatch(
            2,
            [s_actor],
            [],
            [],
            [s_socket with { TimestampUtc = s_time.AddTicks(offsetTicks) }],
            ProcessRevision: 1,
            ApiEvents: [s_connect]);

        BehaviorRuleSummary connectView = ObserveOnce(connectBatch);
        BehaviorRuleFinding connectFinding = Assert.Single(connectView.Findings);
        if (expectedPaired)
        {
            Assert.Equal(new NearbyEtwObservation("network.observe", 202, offsetTicks), connectFinding.NearbyEtw);
        }
        else
        {
            Assert.Null(connectFinding.NearbyEtw);
        }

        var moveBatch = new GuestTelemetryBatch(
            2,
            [s_actor],
            [s_rename with { TimestampUtc = s_time.AddTicks(offsetTicks) }],
            [],
            [],
            ProcessRevision: 1,
            ApiEvents: [s_moveCall]);

        BehaviorRuleSummary moveView = ObserveOnce(moveBatch);
        BehaviorRuleFinding moveFinding = Assert.Single(moveView.Findings);
        if (expectedPaired)
        {
            Assert.Equal(new NearbyEtwObservation("file.rename", 202, offsetTicks), moveFinding.NearbyEtw);
        }
        else
        {
            Assert.Null(moveFinding.NearbyEtw);
        }
    }

    [Fact]
    public void CompetingNonConnectTcpRowsAndMoveAmbiguitiesSuppressPairing()
    {
        foreach (TelemetryNetworkEvent competitor in new[]
        {
            s_socket with { Sequence = 3, Source = TelemetrySource.HostNetwork },
            s_socket with { Sequence = 3, IsBlocked = true },
            s_socket with { Sequence = 3, Operation = "Send" },
        })
        {
            var batch = new GuestTelemetryBatch(
                3,
                [s_actor],
                [],
                [],
                [s_socket, competitor],
                ProcessRevision: 1,
                ApiEvents: [s_connect]);
            AssertUnpaired(ObserveOnce(batch));
        }

        // Competing second rename or second MoveFileWithProgressW call within the radius must suppress pairing.
        AssertUnpaired(ObserveOnce(new(
            3,
            [s_actor],
            [s_rename, s_rename with { Sequence = 3, Path = @"C:\other.txt", TimestampUtc = s_time.AddMilliseconds(20) }],
            [],
            [],
            ProcessRevision: 1,
            ApiEvents: [s_moveCall])));

        AssertUnpaired(ObserveOnce(new(
            3,
            [s_actor],
            [s_rename],
            [],
            [],
            ProcessRevision: 1,
            ApiEvents: [s_moveCall, s_moveCall with { Sequence = 3, TimestampUtc = s_time.AddMilliseconds(20) }])));
    }

    [Fact]
    public void MoveFileWithProgressWCannotPairAtOrAfterCachedExitOnOmittedSnapshot()
    {
        DateTimeOffset exit = s_time.AddMilliseconds(20);
        TelemetryProcessRecord exited = s_actor with { IsAlive = false, ExitedAtUtc = exit };
        var run = new OpenRuleRun(s_hooks, Guid.NewGuid(), Agent, null, null, 0);
        run.Observe(new(0, [exited], [], [], [], AgentInstanceId: Agent, ProcessRevision: 1), 0, false, null);

        var page = new GuestTelemetryBatch(
            2,
            [],
            [s_rename with { TimestampUtc = exit }],
            [],
            [],
            AgentInstanceId: Agent,
            ProcessRevision: 1,
            ApiEvents: [s_moveCall]);

        run.Observe(page, 0, false, new Dictionary<long, long> { [1] = 101, [2] = 202 });
        AssertUnpaired(run.Snapshot());
    }

    [Fact]
    public void ReopenedDatabaseFailsClosedForNewOmittedSnapshotHookEvents()
    {
        string root = Directory.CreateTempSubdirectory("ReopenOmitted-").FullName;
        try
        {
            Guid vm = Guid.NewGuid();
            string dbPath = Path.Combine(root, "hooks.db");
            var first = new GuestTelemetryBatch(0, [s_actor], [], [], [], AgentInstanceId: Agent, ProcessRevision: 1);
            var second = first with { LastSequence = 1, Processes = [], ApiEvents = [s_deleteCall with { Sequence = 1 }] };
            var third = first with
            {
                LastSequence = 2,
                Processes = [],
                ApiEvents = [s_connect with { Sequence = 2, TimestampUtc = s_time.AddSeconds(1) }],
            };

            using (var db = new SandboxTelemetryDatabase("example", "Example", dbPath, rules: s_hooks))
            {
                db.MergeGuestBatch(null, first, vm);
                db.MergeGuestBatch(null, second, vm);
                Assert.Single(db.GetSummary(null, true, true, false).BehaviorRules!.Findings);
            }

            // Reopen loses in-memory HookCorrelation lifetimes because ProcessRevision is not persisted.
            // A new omitted-snapshot batch must fail closed (Unattributed + Partial) rather than guessing lifetimes.
            using var reopened = new SandboxTelemetryDatabase("example", "Example", dbPath, rules: s_hooks);
            reopened.MergeGuestBatch(null, third, vm);
            BehaviorRuleSummary afterReopen = Assert.IsType<BehaviorRuleSummary>(
                reopened.GetSummary(null, true, true, false).BehaviorRules);
            Assert.True(afterReopen.Partial);
            Assert.DoesNotContain(afterReopen.Findings, static f => f.MemberIds.Contains("Hook.NetworkConnect"));
            ObservationSlice latest = afterReopen.Window!.Slices[^1];
            Assert.True(latest.Partial);
            Assert.Equal(1, latest.Hooks!.Unattributed);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    private static BehaviorRuleSummary ObserveOnce(GuestTelemetryBatch batch)
    {
        var run = new OpenRuleRun(s_hooks, Guid.NewGuid(), Agent, null, null, 0);
        run.Observe(batch, 0, false, new Dictionary<long, long> { [1] = 101, [2] = 202, [3] = 303 });
        return run.Snapshot();
    }

    private static void AssertUnpaired(BehaviorRuleSummary view)
    {
        HookActivity activity = Assert.Single(view.Window!.Slices[^1].Hooks!.Activities);
        Assert.True(activity.Calls > 0);
        Assert.Equal(0, activity.EtwPairs);
        Assert.All(view.Findings, static finding => Assert.Null(finding.NearbyEtw));
    }
}
