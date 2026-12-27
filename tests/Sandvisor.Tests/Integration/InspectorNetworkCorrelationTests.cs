using System.Text.Json;
using Sandvisor.Analysis;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorNetworkCorrelationTests
{
    private const long BaseTimeUs = 1_700_000_001_000_000;
    private const long ProcessStartUs = 1_700_000_000_000_000;
    private const string DigestA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string DigestB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private const string BootId = "boot-session-01";
    private const string ActorA = "actor-0000000000000001";
    private const string ActorB = "actor-0000000000000002";
    private const string ActorC = "actor-0000000000000003";
    private const string AlertId1 = "suricata:1:2024897:3";
    private const string AlertId2 = "suricata:1:2099999:1";

    private static readonly Guid s_run = Guid.Parse("11111111-1111-4111-8111-111111111111");
    private static readonly Guid s_epoch = Guid.Parse("22222222-2222-4222-8222-222222222222");
    private static readonly Guid s_otherGuid = Guid.Parse("33333333-3333-4333-8333-333333333333");

    private static NetworkCorrelationScope MakeScope(string? bootId = BootId) =>
        new(s_run, s_epoch, DigestA, bootId);

    private static CapturedFlowPacket TcpPacket(
        int localPort = 50001,
        long timestampUs = BaseTimeUs,
        string localIp = "192.0.2.3",
        string remoteIp = "192.0.2.10",
        int remotePort = 8080,
        string iface = "if0",
        bool truncated = false,
        bool fragmented = false) =>
        new(NetworkTransport.Tcp, localIp, localPort, remoteIp, remotePort, iface, timestampUs, 1, truncated, fragmented);

    private static CapturedFlowPacket UdpPacket(
        int localPort = 50001,
        long timestampUs = BaseTimeUs,
        string localIp = "192.0.2.3",
        string remoteIp = "192.0.2.10",
        int remotePort = 53,
        string iface = "if0") =>
        new(NetworkTransport.Udp, localIp, localPort, remoteIp, remotePort, iface, timestampUs);

    private static ProcessTupleEvidence TcpEvent(
        int pid = 4200,
        long startUs = ProcessStartUs,
        long timestampUs = BaseTimeUs,
        string actor = ActorA,
        int localPort = 50001,
        string localIp = "192.0.2.3",
        string remoteIp = "192.0.2.10",
        int remotePort = 8080,
        NetworkOperation operation = NetworkOperation.Connect,
        long? exitUs = null,
        string? image = "client.exe",
        int? sliceIndex = 1,
        int? socketOrdinal = 1,
        bool witnessObserved = true) =>
        new(timestampUs, pid, startUs, actor, NetworkTransport.Tcp, operation, localIp, localPort, remoteIp, remotePort,
            exitUs, image, sliceIndex, socketOrdinal, witnessObserved);

    private static ProcessTupleEvidence UdpEvent(
        int pid = 4200,
        long startUs = ProcessStartUs,
        long timestampUs = BaseTimeUs,
        string actor = ActorA,
        int localPort = 50001,
        string localIp = "192.0.2.3",
        string remoteIp = "192.0.2.10",
        int remotePort = 53,
        int? sliceIndex = 1,
        int? socketOrdinal = 1,
        bool witnessObserved = true) =>
        new(timestampUs, pid, startUs, actor, NetworkTransport.Udp, NetworkOperation.Send, localIp, localPort, remoteIp, remotePort,
            null, "client.exe", sliceIndex, socketOrdinal, witnessObserved);

    private static NetworkCaptureBatch MakeCapture(
        IReadOnlyList<CapturedFlowPacket> packets,
        bool complete = true,
        int dropped = 0,
        int truncated = 0,
        int fragmented = 0,
        bool clockGap = false,
        Guid? run = null,
        Guid? epoch = null,
        string digest = DigestA,
        string? bootId = BootId) =>
        new(run ?? s_run, epoch ?? s_epoch, digest, complete, dropped, truncated, fragmented, clockGap, packets, bootId);

    private static ProcessNetworkTelemetry MakeTelemetry(
        IReadOnlyList<ProcessTupleEvidence> events,
        bool complete = true,
        long eventsLost = 0,
        bool clockGap = false,
        Guid? run = null,
        Guid? epoch = null,
        string? bootId = BootId) =>
        new(run ?? s_run, epoch ?? s_epoch, complete, eventsLost, clockGap, events, bootId);

    private static SuricataAlertRecord MakeAlert(
        int localPort = 50001,
        string protocol = "HTTP",
        int sid = 2024897,
        int rev = 3,
        int severity = 2,
        long? timestampUs = BaseTimeUs,
        string localIp = "192.0.2.3",
        string remoteIp = "192.0.2.10",
        int remotePort = 8080,
        string title = "ET INFO Synthetic HTTP Client") =>
        new($"suricata:1:{sid}:{rev}", 1, sid, rev, title, "Misc activity", severity, protocol,
            localIp, localPort, remoteIp, remotePort, timestampUs);

    private static SuricataScanBatch MakeScan(
        IReadOnlyList<SuricataAlertRecord> alerts,
        SuricataScanStatus status = SuricataScanStatus.Complete,
        int evaluatedRules = 4642,
        int failedRules = 0,
        bool checksumErrors = false,
        bool scannerLoss = false,
        bool truncated = false,
        Guid? run = null,
        Guid? epoch = null,
        string digest = DigestA) =>
        new(run ?? s_run, epoch ?? s_epoch, digest, status, evaluatedRules, failedRules,
            checksumErrors, scannerLoss, truncated, alerts, "et-open-core-triage", DigestB);

    private static NetworkCorrelationResult Correlate(
        NetworkCorrelationScope scope,
        NetworkCaptureBatch capture,
        ProcessNetworkTelemetry telemetry,
        SuricataScanBatch? scan = null,
        NetworkCorrelationOptions? options = null) =>
        NetworkFlowCorrelator.Correlate(scope, capture, telemetry, scan, options, TestContext.Current.CancellationToken);

    [Fact]
    public void ExactFlowBindsVerifiedAlertProjectsSignalsAndRoundTripsAotJson()
    {
        NetworkCorrelationResult result = Correlate(
            MakeScope(),
            MakeCapture([TcpPacket()]),
            MakeTelemetry([TcpEvent()]),
            MakeScan([MakeAlert()]));

        Assert.True(result.Complete);
        Assert.False(result.FailClosed);
        Assert.True(result.AlertAttributionAllowed);
        Assert.True(result.ProcessOnlyAllowed);
        Assert.Equal(1, result.MatchedFlows);
        Assert.Equal(1, result.ExactLinks);
        Assert.Equal(0, result.ProcessOnlyLinks);

        CorrelatedFlow flow = Assert.Single(result.Flows);
        Assert.Equal(NetworkFlowStatus.Matched, flow.Status);
        Assert.Equal(FlowAttributionStrength.Exact, flow.Strength);
        Assert.Equal(ActorA, flow.ActorAlias);
        Assert.Equal(1, flow.SliceIndex);
        Assert.Equal(1, flow.SocketOrdinal);

        AttributedFlowAlert alert = Assert.Single(result.AttributedAlerts);
        Assert.Equal(1, alert.FlowOrdinal);
        Assert.Equal(ActorA, alert.ActorAlias);
        Assert.Equal(AlertId1, alert.AlertId);
        Assert.Equal(1, alert.Count);

        CaptureAlertSummary summary = Assert.Single(result.CaptureAlerts);
        Assert.Equal(1, summary.TotalCount);
        Assert.Equal(1, summary.AttributedCount);

        BehaviorSignal signal = Assert.Single(result.ToBehaviorSignals());
        Assert.Equal("net:flow:1:suricata:1:2024897:3", signal.Reference);
        Assert.Equal(ActorA, signal.Actor);
        Assert.Equal(AlertId1, signal.Code);
        Assert.Equal("network.alert", signal.Kind);
        Assert.Equal(1, signal.Count);
        Assert.True(signal.Suspicious);
        Assert.Empty(signal.Techniques);

        string json = JsonSerializer.Serialize(result, NetworkAnalysisJsonContext.Default.NetworkCorrelationResult);
        NetworkCorrelationResult? restored = JsonSerializer.Deserialize(json, NetworkAnalysisJsonContext.Default.NetworkCorrelationResult);
        Assert.NotNull(restored);
        Assert.Equal(result.ExactLinks, restored.ExactLinks);
        Assert.Equal(AlertId1, Assert.Single(restored.AttributedAlerts).AlertId);
    }

    [Fact]
    public void InvalidOrMismatchedRunEpochDigestAndBootScopeFailClosed()
    {
        CapturedFlowPacket[] packets = [TcpPacket()];
        ProcessTupleEvidence[] events = [TcpEvent()];
        SuricataAlertRecord[] alerts = [MakeAlert()];

        (string Name, NetworkCorrelationScope Scope, NetworkCaptureBatch Capture, ProcessNetworkTelemetry Telemetry, SuricataScanBatch Scan)[] cases =
        [
            ("empty-run", new NetworkCorrelationScope(Guid.Empty, s_epoch, DigestA), MakeCapture(packets, run: Guid.Empty), MakeTelemetry(events, run: Guid.Empty), MakeScan(alerts, run: Guid.Empty)),
            ("empty-epoch", new NetworkCorrelationScope(s_run, Guid.Empty, DigestA), MakeCapture(packets, epoch: Guid.Empty), MakeTelemetry(events, epoch: Guid.Empty), MakeScan(alerts, epoch: Guid.Empty)),
            ("run-equals-epoch", new NetworkCorrelationScope(s_run, s_run, DigestA), MakeCapture(packets, epoch: s_run), MakeTelemetry(events, epoch: s_run), MakeScan(alerts, epoch: s_run)),
            ("uppercase-digest", new NetworkCorrelationScope(s_run, s_epoch, DigestA.ToUpperInvariant()), MakeCapture(packets, digest: DigestA.ToUpperInvariant()), MakeTelemetry(events), MakeScan(alerts, digest: DigestA.ToUpperInvariant())),
            ("capture-run-mismatch", MakeScope(), MakeCapture(packets, run: s_otherGuid), MakeTelemetry(events), MakeScan(alerts)),
            ("capture-digest-mismatch", MakeScope(), MakeCapture(packets, digest: DigestB), MakeTelemetry(events), MakeScan(alerts)),
            ("telemetry-epoch-mismatch", MakeScope(), MakeCapture(packets), MakeTelemetry(events, epoch: s_otherGuid), MakeScan(alerts)),
            ("boot-id-mismatch", MakeScope("boot-a"), MakeCapture(packets, bootId: "boot-b"), MakeTelemetry(events, bootId: "boot-a"), MakeScan(alerts)),
        ];

        foreach ((string name, NetworkCorrelationScope scope, NetworkCaptureBatch cap, ProcessNetworkTelemetry tel, SuricataScanBatch sc) in cases)
        {
            NetworkCorrelationResult res = Correlate(scope, cap, tel, sc);
            Assert.False(res.Complete, name);
            Assert.True(res.FailClosed, name);
            Assert.False(res.AlertAttributionAllowed, name);
            Assert.Empty(res.Flows);
            Assert.Empty(res.AttributedAlerts);
            Assert.Empty(res.ToBehaviorSignals());
        }

        // Scope with BootId allows capture.BootId == null (PCAP) when telemetry.BootId matches (SocketEvidenceAdapter),
        // but rejects missing telemetry.BootId.
        NetworkCorrelationResult pcapNoBoot = Correlate(
            MakeScope(BootId),
            MakeCapture(packets, bootId: null),
            MakeTelemetry(events, bootId: BootId),
            MakeScan(alerts));
        Assert.True(pcapNoBoot.Complete);
        Assert.Equal(1, pcapNoBoot.ExactLinks);

        NetworkCorrelationResult missingTelBoot = Correlate(
            MakeScope(BootId),
            MakeCapture(packets, bootId: null),
            MakeTelemetry(events, bootId: null),
            MakeScan(alerts));
        Assert.False(missingTelBoot.Complete);
        Assert.True(missingTelBoot.FailClosed);
        Assert.Contains("boot_id_mismatch", missingTelBoot.Diagnostics);

        // Scan bound to a different capture digest or epoch withholds alerts while keeping flow attribution intact.
        NetworkCorrelationResult wrongScanDigest = Correlate(
            MakeScope(),
            MakeCapture(packets),
            MakeTelemetry(events),
            MakeScan(alerts, digest: DigestB));
        Assert.Equal(1, wrongScanDigest.ExactLinks);
        Assert.False(wrongScanDigest.AlertAttributionAllowed);
        Assert.Empty(wrongScanDigest.AttributedAlerts);
        Assert.Empty(wrongScanDigest.CaptureAlerts);
        Assert.Contains("scan_capture_digest_mismatch", wrongScanDigest.Diagnostics);
    }

    [Fact]
    public void ExactVersusProcessOnlySeparatesAlertsAndRequiresCleanAllMatchedCapture()
    {
        // Overlapping connect (witnessed) + send (unwitnessed) on a single flow yields ProcessOnly, never alerts.
        CapturedFlowPacket[] packets =
        [
            TcpPacket(localPort: 50001, timestampUs: BaseTimeUs),
            TcpPacket(localPort: 50001, timestampUs: BaseTimeUs + 2_000),
        ];
        ProcessTupleEvidence[] events =
        [
            TcpEvent(localPort: 50001, timestampUs: BaseTimeUs, operation: NetworkOperation.Connect, witnessObserved: true),
            TcpEvent(localPort: 50001, timestampUs: BaseTimeUs + 2_000, operation: NetworkOperation.Send, witnessObserved: false),
        ];

        NetworkCorrelationResult procOnly = Correlate(
            MakeScope(),
            MakeCapture(packets),
            MakeTelemetry(events),
            MakeScan([MakeAlert(localPort: 50001)]));

        Assert.True(procOnly.Complete);
        Assert.False(procOnly.FailClosed);
        Assert.True(procOnly.ProcessOnlyAllowed);
        Assert.Equal(0, procOnly.ExactLinks);
        Assert.Equal(1, procOnly.ProcessOnlyLinks);
        CorrelatedFlow procFlow = Assert.Single(procOnly.Flows);
        Assert.Equal(NetworkFlowStatus.Matched, procFlow.Status);
        Assert.Equal(FlowAttributionStrength.ProcessOnly, procFlow.Strength);
        Assert.Equal(ActorA, procFlow.ActorAlias);
        Assert.Null(procFlow.SliceIndex);
        Assert.Null(procFlow.SocketOrdinal);
        Assert.Empty(procOnly.AttributedAlerts);
        Assert.Equal(1, Assert.Single(procOnly.CaptureAlerts).TotalCount);
        Assert.Equal(0, Assert.Single(procOnly.CaptureAlerts).AttributedCount);

        // Adding one unrelated Unknown flow disables ProcessOnly globally while preserving an independent Exact flow.
        CapturedFlowPacket exactPkt = TcpPacket(localPort: 50002, timestampUs: BaseTimeUs + 300_000);
        CapturedFlowPacket unknownPkt = TcpPacket(localPort: 50099, timestampUs: BaseTimeUs + 400_000);
        ProcessTupleEvidence exactEv = TcpEvent(
            pid: 4300,
            startUs: ProcessStartUs + 1_000,
            timestampUs: BaseTimeUs + 300_000,
            actor: ActorB,
            localPort: 50002,
            sliceIndex: 2,
            socketOrdinal: 1);

        NetworkCorrelationResult mixed = Correlate(
            MakeScope(),
            MakeCapture([.. packets, exactPkt, unknownPkt]),
            MakeTelemetry([.. events, exactEv]),
            MakeScan([MakeAlert(localPort: 50001), MakeAlert(localPort: 50002, timestampUs: BaseTimeUs + 300_000)]));

        Assert.True(mixed.Complete);
        Assert.False(mixed.ProcessOnlyAllowed);
        Assert.Equal(2, mixed.MatchedFlows);
        Assert.Equal(1, mixed.UnknownFlows);
        Assert.Equal(1, mixed.ExactLinks);
        Assert.Equal(0, mixed.ProcessOnlyLinks);

        CorrelatedFlow withheldFlow = Assert.Single(mixed.Flows, f => f.LocalPort == 50001);
        Assert.Equal(NetworkFlowStatus.Matched, withheldFlow.Status);
        Assert.Equal(FlowAttributionStrength.None, withheldFlow.Strength);
        Assert.Null(withheldFlow.ActorAlias);

        CorrelatedFlow preservedFlow = Assert.Single(mixed.Flows, f => f.LocalPort == 50002);
        Assert.Equal(FlowAttributionStrength.Exact, preservedFlow.Strength);
        Assert.Equal(ActorB, preservedFlow.ActorAlias);

        CorrelatedFlow unknownFlow = Assert.Single(mixed.Flows, f => f.LocalPort == 50099);
        Assert.Equal(NetworkFlowStatus.Unknown, unknownFlow.Status);
        Assert.Null(unknownFlow.ActorAlias);

        AttributedFlowAlert preservedAlert = Assert.Single(mixed.AttributedAlerts);
        Assert.Equal(preservedFlow.FlowOrdinal, preservedAlert.FlowOrdinal);
        Assert.Equal(ActorB, preservedAlert.ActorAlias);
    }

    [Fact]
    public void SystemPidInvalidStartsAndLifetimeViolationsWithholdAffectedFlowAndPreserveValidFlow()
    {
        ProcessTupleEvidence[] invalidFirstFlowEvents =
        [
            TcpEvent(pid: 4, localPort: 50001),
            TcpEvent(pid: 1, localPort: 50001),
            TcpEvent(pid: 0, localPort: 50001),
            TcpEvent(startUs: 0, localPort: 50001),
            TcpEvent(startUs: BaseTimeUs + 1, timestampUs: BaseTimeUs, localPort: 50001),
            TcpEvent(startUs: ProcessStartUs, timestampUs: BaseTimeUs, exitUs: BaseTimeUs, localPort: 50001),
            TcpEvent(startUs: ProcessStartUs, timestampUs: BaseTimeUs, exitUs: ProcessStartUs - 1, localPort: 50001),
        ];

        CapturedFlowPacket badPkt = TcpPacket(localPort: 50001, timestampUs: BaseTimeUs);
        CapturedFlowPacket goodPkt = TcpPacket(localPort: 50002, timestampUs: BaseTimeUs + 50_000);
        ProcessTupleEvidence goodEv = TcpEvent(
            pid: 4500,
            startUs: ProcessStartUs + 5_000,
            timestampUs: BaseTimeUs + 50_000,
            actor: ActorB,
            localPort: 50002,
            sliceIndex: 1,
            socketOrdinal: 2);

        foreach (ProcessTupleEvidence badEv in invalidFirstFlowEvents)
        {
            NetworkCorrelationResult res = Correlate(
                MakeScope(),
                MakeCapture([badPkt, goodPkt]),
                MakeTelemetry([badEv, goodEv]),
                MakeScan([
                    MakeAlert(localPort: 50001, timestampUs: BaseTimeUs),
                    MakeAlert(localPort: 50002, sid: 2099999, rev: 1, timestampUs: BaseTimeUs + 50_000),
                ]));

            Assert.True(res.FailClosed);
            Assert.Equal(1, res.AmbiguousFlows);
            Assert.Equal(1, res.MatchedFlows);
            Assert.Equal(1, res.ExactLinks);

            CorrelatedFlow badFlow = Assert.Single(res.Flows, f => f.LocalPort == 50001);
            Assert.Equal(NetworkFlowStatus.Ambiguous, badFlow.Status);
            Assert.Equal(FlowAttributionStrength.None, badFlow.Strength);
            Assert.Null(badFlow.ActorAlias);

            CorrelatedFlow goodFlow = Assert.Single(res.Flows, f => f.LocalPort == 50002);
            Assert.Equal(NetworkFlowStatus.Matched, goodFlow.Status);
            Assert.Equal(FlowAttributionStrength.Exact, goodFlow.Strength);
            Assert.Equal(ActorB, goodFlow.ActorAlias);

            AttributedFlowAlert onlyGoodAlert = Assert.Single(res.AttributedAlerts);
            Assert.Equal(goodFlow.FlowOrdinal, onlyGoodAlert.FlowOrdinal);
            Assert.Equal(AlertId2, onlyGoodAlert.AlertId);
            var scan = new NetworkInspectionResult(s_run, s_epoch, DigestA, DigestB, "partial",
                "unresolved-flows", res.TotalPackets, 2, res);
            Assert.Equal(ActorB, Assert.Single(scan.Signals).Signal.Actor);
            Assert.Empty((scan with { Reason = "capture-incomplete" }).Signals);
        }
    }

    [Fact]
    public void PidReuseCleanBoundaryOverlapPropagationAndSameTupleReuse()
    {
        long gen2Start = BaseTimeUs + 500_000;
        ProcessTupleEvidence gen1 = TcpEvent(
            pid: 4200,
            startUs: ProcessStartUs,
            timestampUs: gen2Start - 1,
            actor: ActorA,
            localPort: 50001,
            sliceIndex: 1,
            socketOrdinal: 1);
        ProcessTupleEvidence gen2 = TcpEvent(
            pid: 4200,
            startUs: gen2Start,
            timestampUs: gen2Start + 20_000,
            actor: ActorB,
            localPort: 50002,
            sliceIndex: 2,
            socketOrdinal: 1);
        ProcessTupleEvidence independent = TcpEvent(
            pid: 5100,
            startUs: ProcessStartUs,
            timestampUs: gen2Start + 40_000,
            actor: ActorC,
            localPort: 50003,
            sliceIndex: 2,
            socketOrdinal: 2);

        // 1. Clean PID reuse on distinct 5-tuples links both generations to distinct actors.
        NetworkCorrelationResult clean = Correlate(
            MakeScope(),
            MakeCapture([
                TcpPacket(localPort: 50001, timestampUs: gen2Start - 1),
                TcpPacket(localPort: 50002, timestampUs: gen2Start + 20_000),
            ]),
            MakeTelemetry([gen1, gen2]));

        Assert.False(clean.FailClosed);
        Assert.Equal(2, clean.ExactLinks);
        Assert.Equal(ActorA, Assert.Single(clean.Flows, f => f.LocalPort == 50001).ActorAlias);
        Assert.Equal(ActorB, Assert.Single(clean.Flows, f => f.LocalPort == 50002).ActorAlias);

        // 2. Cross-tuple lifetime contradiction: gen1 emits an event at == gen2Start on an unrelated port.
        //    Taints both gen1 and gen2 across all their tuples while preserving independent PID 5100.
        ProcessTupleEvidence gen1Overlap = TcpEvent(
            pid: 4200,
            startUs: ProcessStartUs,
            timestampUs: gen2Start,
            actor: ActorA,
            localPort: 50099,
            sliceIndex: 2,
            socketOrdinal: 3);

        NetworkCorrelationResult overlapped = Correlate(
            MakeScope(),
            MakeCapture([
                TcpPacket(localPort: 50001, timestampUs: gen2Start - 1),
                TcpPacket(localPort: 50002, timestampUs: gen2Start + 20_000),
                TcpPacket(localPort: 50003, timestampUs: gen2Start + 40_000),
            ]),
            MakeTelemetry([gen1, gen2, gen1Overlap, independent]),
            MakeScan([
                MakeAlert(localPort: 50001, timestampUs: gen2Start - 1),
                MakeAlert(localPort: 50002, timestampUs: gen2Start + 20_000),
                MakeAlert(localPort: 50003, sid: 2099999, rev: 1, timestampUs: gen2Start + 40_000),
            ]));

        Assert.True(overlapped.FailClosed);
        Assert.Equal(2, overlapped.AmbiguousFlows);
        Assert.Equal(1, overlapped.MatchedFlows);
        Assert.Equal(1, overlapped.ExactLinks);
        Assert.Equal(NetworkFlowStatus.Ambiguous, Assert.Single(overlapped.Flows, f => f.LocalPort == 50001).Status);
        Assert.Equal(NetworkFlowStatus.Ambiguous, Assert.Single(overlapped.Flows, f => f.LocalPort == 50002).Status);
        CorrelatedFlow cleanOther = Assert.Single(overlapped.Flows, f => f.LocalPort == 50003);
        Assert.Equal(FlowAttributionStrength.Exact, cleanOther.Strength);
        Assert.Equal(ActorC, cleanOther.ActorAlias);
        Assert.Equal(cleanOther.FlowOrdinal, Assert.Single(overlapped.AttributedAlerts).FlowOrdinal);

        // 3. Clean PID reuse on the EXACT SAME 5-tuple is ambiguous (alerts cannot pick a generation).
        ProcessTupleEvidence gen2SameTuple = gen2 with { LocalPort = 50001 };
        NetworkCorrelationResult reusedTuple = Correlate(
            MakeScope(),
            MakeCapture([
                TcpPacket(localPort: 50001, timestampUs: gen2Start - 1),
                TcpPacket(localPort: 50001, timestampUs: gen2Start + 20_000),
                TcpPacket(localPort: 50003, timestampUs: gen2Start + 40_000),
            ]),
            MakeTelemetry([gen1, gen2SameTuple, independent]),
            MakeScan([
                MakeAlert(localPort: 50001, timestampUs: gen2Start - 1),
                MakeAlert(localPort: 50003, sid: 2099999, rev: 1, timestampUs: gen2Start + 40_000),
            ]));

        Assert.Equal(NetworkFlowStatus.Ambiguous, Assert.Single(reusedTuple.Flows, f => f.LocalPort == 50001).Status);
        Assert.Equal(ActorC, Assert.Single(reusedTuple.AttributedAlerts).ActorAlias);
    }

    [Fact]
    public void ReverseTupleAndConflictingNonContributorWithholdContestedTupleOnly()
    {
        CapturedFlowPacket contestedPkt = TcpPacket(
            localIp: "127.0.0.1",
            localPort: 50001,
            remoteIp: "127.0.0.1",
            remotePort: 8080,
            timestampUs: BaseTimeUs);
        CapturedFlowPacket validPkt = TcpPacket(localPort: 50002, timestampUs: BaseTimeUs + 50_000);

        ProcessTupleEvidence primaryEv = TcpEvent(
            pid: 4200,
            startUs: ProcessStartUs,
            timestampUs: BaseTimeUs,
            actor: ActorA,
            localIp: "127.0.0.1",
            localPort: 50001,
            remoteIp: "127.0.0.1",
            remotePort: 8080);
        ProcessTupleEvidence validEv = TcpEvent(
            pid: 4300,
            startUs: ProcessStartUs,
            timestampUs: BaseTimeUs + 50_000,
            actor: ActorB,
            localPort: 50002,
            sliceIndex: 1,
            socketOrdinal: 2);

        // Both conflicting events occur 500 ms AFTER the packet (non-contributors outside +/-100 ms),
        // plus an active overlapping second owner and a non-contributing system PID event.
        (string Name, ProcessTupleEvidence Conflict, string[] ExpectedDiagnostics)[] conflictCases =
        [
            (
                "foreign-noncontributor",
                TcpEvent(
                    pid: 4999,
                    startUs: ProcessStartUs + 10_000,
                    timestampUs: BaseTimeUs + 500_000,
                    actor: ActorC,
                    localIp: "127.0.0.1",
                    localPort: 50001,
                    remoteIp: "127.0.0.1",
                    remotePort: 8080),
                ["ambiguous_ownership", "conflicting_same_tuple_noncontributor"]
            ),
            (
                "reverse-direction-noncontributor",
                TcpEvent(
                    pid: 4200,
                    startUs: ProcessStartUs,
                    timestampUs: BaseTimeUs + 500_000,
                    actor: ActorA,
                    localIp: "127.0.0.1",
                    localPort: 8080,
                    remoteIp: "127.0.0.1",
                    remotePort: 50001),
                ["reverse_direction_conflict", "conflicting_same_tuple_noncontributor"]
            ),
            (
                "overlapping-competing-owner",
                TcpEvent(
                    pid: 4999,
                    startUs: ProcessStartUs + 10_000,
                    timestampUs: BaseTimeUs + 1_000,
                    actor: ActorC,
                    localIp: "127.0.0.1",
                    localPort: 50001,
                    remoteIp: "127.0.0.1",
                    remotePort: 8080),
                ["ambiguous_ownership", "overlapping_owner_windows"]
            ),
            (
                "invalid-pid-noncontributor",
                TcpEvent(
                    pid: 4,
                    startUs: ProcessStartUs,
                    timestampUs: BaseTimeUs + 500_000,
                    actor: ActorC,
                    localIp: "127.0.0.1",
                    localPort: 50001,
                    remoteIp: "127.0.0.1",
                    remotePort: 8080),
                ["invalid_process_id", "conflicting_same_tuple_noncontributor"]
            ),
        ];

        foreach ((string name, ProcessTupleEvidence conflict, string[] expectedDiag) in conflictCases)
        {
            NetworkCorrelationResult res = Correlate(
                MakeScope(),
                MakeCapture([contestedPkt, validPkt]),
                MakeTelemetry([primaryEv, conflict, validEv]),
                MakeScan([
                    MakeAlert(localIp: "127.0.0.1", localPort: 50001, remoteIp: "127.0.0.1", remotePort: 8080),
                    MakeAlert(localPort: 50002, sid: 2099999, rev: 1, timestampUs: BaseTimeUs + 50_000),
                ]));

            Assert.True(res.FailClosed, name);
            CorrelatedFlow contested = Assert.Single(res.Flows, f => f.LocalAddress == "127.0.0.1");
            Assert.Equal(NetworkFlowStatus.Ambiguous, contested.Status);
            Assert.Equal(FlowAttributionStrength.None, contested.Strength);
            Assert.Null(contested.ActorAlias);
            foreach (string diag in expectedDiag)
            {
                Assert.Contains(diag, contested.Diagnostics);
            }

            CorrelatedFlow intact = Assert.Single(res.Flows, f => f.LocalPort == 50002);
            Assert.Equal(FlowAttributionStrength.Exact, intact.Strength);
            Assert.Equal(ActorB, intact.ActorAlias);

            AttributedFlowAlert attributed = Assert.Single(res.AttributedAlerts);
            Assert.Equal(intact.FlowOrdinal, attributed.FlowOrdinal);
            Assert.Equal(ActorB, attributed.ActorAlias);
        }
    }

    [Fact]
    public void GlobalLossClockGapsMixedInterfacesAndScannerHealthBlockAlertAttribution()
    {
        CapturedFlowPacket[] singlePacket = [TcpPacket()];
        ProcessTupleEvidence[] singleEvent = [TcpEvent()];
        SuricataAlertRecord[] singleAlert = [MakeAlert()];

        // 1. Capture and telemetry hazards (loss, drops, truncation, clock gap, regression, jump, mixed interfaces).
        (string Name, NetworkCaptureBatch Capture, ProcessNetworkTelemetry Telemetry, NetworkCorrelationOptions? Opts)[] transportHazards =
        [
            ("capture-incomplete", MakeCapture(singlePacket, complete: false), MakeTelemetry(singleEvent), null),
            ("capture-dropped", MakeCapture(singlePacket, dropped: 1), MakeTelemetry(singleEvent), null),
            ("capture-truncated", MakeCapture(singlePacket, truncated: 1), MakeTelemetry(singleEvent), null),
            ("capture-fragmented", MakeCapture(singlePacket, fragmented: 1), MakeTelemetry(singleEvent), null),
            ("capture-clock-gap", MakeCapture(singlePacket, clockGap: true), MakeTelemetry(singleEvent), null),
            ("capture-clock-regression", MakeCapture([TcpPacket(timestampUs: BaseTimeUs + 10), TcpPacket(timestampUs: BaseTimeUs)]), MakeTelemetry(singleEvent), null),
            ("capture-clock-jump", MakeCapture([TcpPacket(timestampUs: BaseTimeUs), TcpPacket(localPort: 50002, timestampUs: BaseTimeUs + 10_000_000)]), MakeTelemetry(singleEvent), new NetworkCorrelationOptions(MaxClockJumpUs: 5_000_000)),
            ("capture-mixed-interfaces", MakeCapture([TcpPacket(iface: "if0"), TcpPacket(localPort: 50002, iface: "if1")]), MakeTelemetry(singleEvent), null),
            ("telemetry-incomplete", MakeCapture(singlePacket), MakeTelemetry(singleEvent, complete: false), null),
            ("telemetry-events-lost", MakeCapture(singlePacket), MakeTelemetry(singleEvent, eventsLost: 2), null),
            ("telemetry-clock-gap", MakeCapture(singlePacket), MakeTelemetry(singleEvent, clockGap: true), null),
        ];

        foreach ((string name, NetworkCaptureBatch cap, ProcessNetworkTelemetry tel, NetworkCorrelationOptions? opts) in transportHazards)
        {
            NetworkCorrelationResult res = Correlate(MakeScope(), cap, tel, MakeScan(singleAlert), opts);
            Assert.False(res.Complete, name);
            Assert.True(res.FailClosed, name);
            Assert.False(res.AlertAttributionAllowed, name);
            Assert.Equal(0, res.ExactLinks);
            Assert.Equal(0, res.ProcessOnlyLinks);
            Assert.Empty(res.AttributedAlerts);
            Assert.Empty(res.ToBehaviorSignals());
        }

        // 2. Scanner health/count hazards block alert attribution while keeping capture summary semantics honest.
        (string Name, SuricataScanBatch Scan, bool ExpectCaptureSummary)[] scannerHazards =
        [
            ("unavailable", MakeScan(singleAlert, status: SuricataScanStatus.Unavailable), false),
            ("zero-evaluated", MakeScan(singleAlert, evaluatedRules: 0), false),
            ("negative-evaluated", MakeScan(singleAlert, evaluatedRules: -5), false),
            ("partial-status", MakeScan(singleAlert, status: SuricataScanStatus.Partial), true),
            ("failed-rules", MakeScan(singleAlert, failedRules: 1), true),
            ("checksum-errors", MakeScan(singleAlert, checksumErrors: true), true),
            ("scanner-loss", MakeScan(singleAlert, scannerLoss: true), true),
            ("scanner-truncated", MakeScan(singleAlert, truncated: true), true),
        ];

        foreach ((string name, SuricataScanBatch scan, bool expectSummary) in scannerHazards)
        {
            NetworkCorrelationResult res = Correlate(
                MakeScope(),
                MakeCapture(singlePacket),
                MakeTelemetry(singleEvent),
                scan);

            Assert.Equal(1, res.ExactLinks);
            Assert.False(res.AlertAttributionAllowed, name);
            Assert.Empty(res.AttributedAlerts);
            Assert.Empty(res.ToBehaviorSignals());
            Assert.Equal(expectSummary ? 1 : 0, res.CaptureAlerts.Count);
            if (expectSummary)
            {
                Assert.Equal(0, res.CaptureAlerts[0].AttributedCount);
            }
        }
    }

    [Fact]
    public void DualTransportDnsAlertWithholdsOnSameFourTupleAndOutOfSpanAlertIsRejected()
    {
        // Both TCP and UDP share the exact same 4-tuple (192.0.2.3:50001 <-> 192.0.2.10:53).
        CapturedFlowPacket tcpPkt = TcpPacket(localPort: 50001, remotePort: 53, timestampUs: BaseTimeUs);
        CapturedFlowPacket udpPkt = UdpPacket(localPort: 50001, remotePort: 53, timestampUs: BaseTimeUs + 500);
        ProcessTupleEvidence tcpEv = TcpEvent(localPort: 50001, remotePort: 53, timestampUs: BaseTimeUs, sliceIndex: 1, socketOrdinal: 1);
        ProcessTupleEvidence udpEv = UdpEvent(localPort: 50001, remotePort: 53, timestampUs: BaseTimeUs + 500, sliceIndex: 1, socketOrdinal: 2);

        SuricataAlertRecord ambiguousDns = MakeAlert(localPort: 50001, remotePort: 53, protocol: "DNS", timestampUs: BaseTimeUs);
        SuricataAlertRecord staleTcp = MakeAlert(localPort: 50001, remotePort: 53, protocol: "TCP", sid: 2099999, rev: 1, timestampUs: BaseTimeUs + 50_000);
        SuricataAlertRecord exactUdp = MakeAlert(localPort: 50001, remotePort: 53, protocol: "UDP", sid: 2099998, rev: 1, timestampUs: BaseTimeUs + 500);

        NetworkCorrelationResult res = Correlate(
            MakeScope(),
            MakeCapture([tcpPkt, udpPkt]),
            MakeTelemetry([tcpEv, udpEv]),
            MakeScan([ambiguousDns, staleTcp, exactUdp]));

        Assert.Equal(2, res.ExactLinks);
        AttributedFlowAlert onlyUdp = Assert.Single(res.AttributedAlerts);
        Assert.Equal("suricata:1:2099998:1", onlyUdp.AlertId);
    }

    [Fact]
    public void ExactLinkCapNeverSpillsClippedFlowsIntoProcessOnlyAndRespectsCancellation()
    {
        NetworkCorrelationOptions capped = new(MaxAttributedLinks: 2);
        CapturedFlowPacket[] packets =
        [
            TcpPacket(localPort: 50001, timestampUs: BaseTimeUs),
            TcpPacket(localPort: 50002, timestampUs: BaseTimeUs + 1_000),
            TcpPacket(localPort: 50003, timestampUs: BaseTimeUs + 2_000),
        ];
        ProcessTupleEvidence[] events =
        [
            TcpEvent(localPort: 50001, timestampUs: BaseTimeUs, sliceIndex: 1, socketOrdinal: 1),
            TcpEvent(localPort: 50002, timestampUs: BaseTimeUs + 1_000, sliceIndex: 1, socketOrdinal: 2),
            TcpEvent(localPort: 50003, timestampUs: BaseTimeUs + 2_000, sliceIndex: 1, socketOrdinal: 3),
        ];

        NetworkCorrelationResult res = Correlate(
            MakeScope(),
            MakeCapture(packets),
            MakeTelemetry(events),
            options: capped);

        Assert.Equal(3, res.MatchedFlows);
        Assert.Equal(2, res.ExactLinks);
        Assert.Equal(0, res.ProcessOnlyLinks);
        CorrelatedFlow clipped = Assert.Single(res.Flows, f => f.Strength == FlowAttributionStrength.None);
        Assert.Null(clipped.ActorAlias);
        Assert.Contains("exact_link_cap_reached", clipped.Diagnostics);

        using CancellationTokenSource cts = new();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() =>
            NetworkFlowCorrelator.Correlate(MakeScope(), MakeCapture(packets), MakeTelemetry(events), cancellationToken: cts.Token));
    }

    [Fact]
    public void CrossSliceSplitDemotesToProcessOnlyWhileSameSliceAggregateRemainsExactAndPostExitTaintsGeneration()
    {
        // Same-slice repeated UDP sends on one flow stay Exact and alert-eligible.
        CapturedFlowPacket[] udpPackets =
        [
            UdpPacket(localPort: 50010, timestampUs: BaseTimeUs),
            UdpPacket(localPort: 50010, timestampUs: BaseTimeUs + 250_000),
        ];
        ProcessTupleEvidence[] sameSliceEvents =
        [
            UdpEvent(localPort: 50010, timestampUs: BaseTimeUs, sliceIndex: 1, socketOrdinal: 1),
            UdpEvent(localPort: 50010, timestampUs: BaseTimeUs + 250_000, sliceIndex: 1, socketOrdinal: 1),
        ];
        NetworkCorrelationResult sameSlice = Correlate(
            MakeScope(),
            MakeCapture(udpPackets),
            MakeTelemetry(sameSliceEvents),
            MakeScan([MakeAlert(localPort: 50010, remotePort: 53, protocol: "UDP", timestampUs: BaseTimeUs)]));
        Assert.Equal(1, sameSlice.ExactLinks);
        Assert.Single(sameSlice.AttributedAlerts);

        // Splitting the same flow across two slices demotes to ProcessOnly with zero alerts.
        ProcessTupleEvidence[] splitSliceEvents =
        [
            UdpEvent(localPort: 50010, timestampUs: BaseTimeUs, sliceIndex: 1, socketOrdinal: 1),
            UdpEvent(localPort: 50010, timestampUs: BaseTimeUs + 250_000, sliceIndex: 2, socketOrdinal: 1),
        ];
        NetworkCorrelationResult splitSlice = Correlate(
            MakeScope(),
            MakeCapture(udpPackets),
            MakeTelemetry(splitSliceEvents),
            MakeScan([MakeAlert(localPort: 50010, remotePort: 53, protocol: "UDP", timestampUs: BaseTimeUs)]));
        Assert.Equal(0, splitSlice.ExactLinks);
        Assert.Equal(1, splitSlice.ProcessOnlyLinks);
        Assert.Equal(FlowAttributionStrength.ProcessOnly, Assert.Single(splitSlice.Flows).Strength);
        Assert.Empty(splitSlice.AttributedAlerts);

        // Post-exit contradiction across events of the same generation taints that generation across tuples.
        ProcessTupleEvidence exited = TcpEvent(
            pid: 4200,
            startUs: ProcessStartUs,
            timestampUs: BaseTimeUs,
            exitUs: BaseTimeUs + 10_000,
            actor: ActorA,
            localPort: 50001);
        ProcessTupleEvidence afterExitNoExitField = TcpEvent(
            pid: 4200,
            startUs: ProcessStartUs,
            timestampUs: BaseTimeUs + 20_000,
            exitUs: null,
            actor: ActorA,
            localPort: 50002);
        NetworkCorrelationResult postExit = Correlate(
            MakeScope(),
            MakeCapture([TcpPacket(localPort: 50001, timestampUs: BaseTimeUs), TcpPacket(localPort: 50002, timestampUs: BaseTimeUs + 20_000)]),
            MakeTelemetry([exited, afterExitNoExitField]),
            MakeScan([MakeAlert(localPort: 50001, timestampUs: BaseTimeUs)]));
        Assert.True(postExit.FailClosed);
        Assert.Equal(2, postExit.AmbiguousFlows);
        Assert.Empty(postExit.AttributedAlerts);
        Assert.All(postExit.Flows, static f => Assert.Contains("ambiguous_ownership", f.Diagnostics));
    }

    [Fact]
    public void UnsupportedInterfaceProofWithholdsAttributionAndAlertsExplicitly()
    {
        foreach (string badIface in new[] { "", " ", "-1", "unknown", "none", "any", "*" })
        {
            NetworkCorrelationResult res = Correlate(
                MakeScope(),
                MakeCapture([TcpPacket(iface: badIface)]),
                MakeTelemetry([TcpEvent()]),
                MakeScan([MakeAlert()]));

            Assert.False(res.Complete, badIface);
            Assert.True(res.FailClosed, badIface);
            Assert.False(res.AlertAttributionAllowed, badIface);
            Assert.Contains("unsupported_interface_proof", res.Diagnostics);
            CorrelatedFlow flow = Assert.Single(res.Flows);
            Assert.Equal(NetworkFlowStatus.Ambiguous, flow.Status);
            Assert.Contains("unsupported_interface_proof", flow.Diagnostics);
            Assert.Empty(res.AttributedAlerts);
        }

        // Mixed interfaces across capture (even on separate flows) fail closed with explicit diagnostic.
        NetworkCorrelationResult mixed = Correlate(
            MakeScope(),
            MakeCapture([TcpPacket(localPort: 50001, iface: "0"), TcpPacket(localPort: 50002, iface: "1")]),
            MakeTelemetry([TcpEvent(localPort: 50001), TcpEvent(localPort: 50002, sliceIndex: 1, socketOrdinal: 2)]),
            MakeScan([MakeAlert(localPort: 50001)]));
        Assert.False(mixed.Complete);
        Assert.Contains("unsupported_interface_proof", mixed.Diagnostics);
        Assert.Contains("capture_mixed_interfaces", mixed.Diagnostics);
        Assert.Empty(mixed.AttributedAlerts);
    }

    [Fact]
    public void HandlesFiftyThousandPacketsAndOverlappingHotFlowWithoutCrossProductBlowup()
    {
        // 1. Full 50,000-packet budget across 1,000 flows + 10,000 uncaptured background events + 1,000 alerts.
        const int FlowCount = 1_000;
        const int PacketsPerFlow = 50;
        List<CapturedFlowPacket> packets = new(FlowCount * PacketsPerFlow);
        List<ProcessTupleEvidence> events = new(FlowCount + 10_000);
        List<SuricataAlertRecord> alerts = new(FlowCount);

        for (int p = 0; p < PacketsPerFlow; p++)
        {
            for (int f = 0; f < FlowCount; f++)
            {
                long ts = BaseTimeUs + (p * 1_000L) + f;
                packets.Add(TcpPacket(localPort: 10_000 + f, timestampUs: ts));
            }
        }

        for (int f = 0; f < FlowCount; f++)
        {
            events.Add(TcpEvent(
                pid: 4200,
                startUs: ProcessStartUs,
                timestampUs: BaseTimeUs + f,
                actor: ActorA,
                localPort: 10_000 + f,
                sliceIndex: 1,
                socketOrdinal: f + 1));
            alerts.Add(MakeAlert(localPort: 10_000 + f, timestampUs: BaseTimeUs + f));
        }

        for (int bg = 0; bg < 10_000; bg++)
        {
            events.Add(TcpEvent(
                pid: 4300,
                startUs: ProcessStartUs,
                timestampUs: BaseTimeUs + bg,
                actor: ActorB,
                localPort: 30_000 + (bg % 20_000),
                remotePort: 9000 + (bg / 20_000),
                sliceIndex: 2,
                socketOrdinal: bg + 1));
        }

        NetworkCorrelationResult scaleResult = Correlate(
            MakeScope(),
            MakeCapture(packets),
            MakeTelemetry(events),
            MakeScan(alerts));

        Assert.True(scaleResult.Complete);
        Assert.False(scaleResult.FailClosed);
        Assert.Equal(50_000, scaleResult.TotalPackets);
        Assert.Equal(FlowCount, scaleResult.MatchedFlows);
        Assert.Equal(NetworkCorrelationOptions.DefaultMaxAttributedLinks, scaleResult.ExactLinks);
        Assert.Equal(0, scaleResult.ProcessOnlyLinks);
        Assert.Equal(NetworkCorrelationOptions.DefaultMaxAttributedLinks, scaleResult.AttributedAlerts.Count);

        // Exceeding 50,000 packets fails closed.
        packets.Add(TcpPacket(localPort: 60_000, timestampUs: BaseTimeUs + 1_000_000));
        NetworkCorrelationResult overPacketCap = Correlate(
            MakeScope(),
            MakeCapture(packets),
            MakeTelemetry(events));
        Assert.False(overPacketCap.Complete);
        Assert.Contains("capture_packet_limit_exceeded", overPacketCap.Diagnostics);

        // Exceeding scan alert cap fails closed without attributing alerts.
        SuricataAlertRecord[] tooManyAlerts = Enumerable.Range(0, SuricataEveParseOptions.DefaultMaxAlerts + 1)
            .Select(i => MakeAlert(localPort: 50001, timestampUs: BaseTimeUs + (i % 10)))
            .ToArray();
        NetworkCorrelationResult overAlertCap = Correlate(
            MakeScope(),
            MakeCapture([TcpPacket()]),
            MakeTelemetry([TcpEvent()]),
            MakeScan(tooManyAlerts));
        Assert.False(overAlertCap.AlertAttributionAllowed);
        Assert.Contains("scan_alert_limit_exceeded", overAlertCap.Diagnostics);
        Assert.Empty(overAlertCap.AttributedAlerts);

        // 2. Single hot flow: 10,000 packets x 2,000 overlapping events exercises O((P + E) log E) sweep.
        List<CapturedFlowPacket> hotPackets = new(10_000);
        for (int i = 0; i < 10_000; i++)
        {
            hotPackets.Add(UdpPacket(localPort: 50001, timestampUs: BaseTimeUs + (i * 10L)));
        }

        List<ProcessTupleEvidence> hotEvents = new(2_000);
        for (int i = 0; i < 2_000; i++)
        {
            hotEvents.Add(UdpEvent(localPort: 50001, timestampUs: BaseTimeUs + (i * 50L), sliceIndex: 1, socketOrdinal: 1));
        }

        NetworkCorrelationResult hotResult = Correlate(
            MakeScope(),
            MakeCapture(hotPackets),
            MakeTelemetry(hotEvents));
        Assert.True(hotResult.Complete);
        Assert.Equal(10_000, hotResult.TotalPackets);
        Assert.Equal(1, hotResult.MatchedFlows);
    }
}
