using Sandvisor.Analysis;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorHookAssociationTests
{
    private const ulong Key = (1UL << 48) | 7;
    private static readonly DateTimeOffset s_time = DateTimeOffset.UnixEpoch.AddDays(20_000);
    private static readonly TelemetryProcessRecord s_actor =
        new(42, 0, "viewer.exe", null, null, s_time.AddSeconds(-1), ProcessStartKey: Key);
    private static readonly TelemetryApiEvent s_connect =
        new(1, s_time, 0x060E, "Network", "connect", "ws2_32.dll", "private-argument", null, null, 42,
            ProcessStartKey: Key);
    private static readonly TelemetryNetworkEvent s_socket =
        new(2, s_time.AddMilliseconds(-40), "TCP", "198.51.100.18", "private.example", 443, null, 42,
            ProcessStartKey: Key) { LocalAddress = "192.0.2.19", LocalPort = 50003, Operation = "Connect" };
    private static readonly GuestTelemetryBatch s_page =
        new(2, [s_actor], [], [], [s_socket], ProcessRevision: 1, ApiEvents: [s_connect]);
    private static readonly DetectionProfile s_profile =
        new([DetectionProfile.Bundle("hooks")]) { CaptureBehaviorSlices = true };

    [Theory]
    [InlineData(0x060E, "connect")]
    [InlineData(0x060B, "WSAConnect")]
    public void WinsockConnectReferencesOneLiveTcpRowWithoutExposingEndpointFields(int id, string api)
    {
        GuestTelemetryBatch page = Wire(s_page with { ApiEvents = [s_connect with { ApiId = (uint)id, ApiName = api }] });
        BehaviorRuleSummary view = Observe(page);
        BehaviorRuleFinding finding = Assert.Single(view.Findings);
        Assert.Equal(101, finding.EvidenceSequence);
        Assert.Equal(new NearbyEtwObservation("network.observe", 212, -40 * TimeSpan.TicksPerMillisecond),
            finding.NearbyEtw);
        ObservationSlice slice = Assert.Single(view.Window!.Slices);
        Assert.Equal((1, 1, 1), (slice.ApiCalls, slice.Connections, Assert.Single(slice.Hooks!.Activities).EtwPairs));
        Assert.Null(view.SocketEvidence);

        IReadOnlyList<OpenEvent> events = OpenEventAdapter.Project(page, out bool partial, out _);
        HookPage hooks = new HookCorrelation().Project(page, events, 0, 0, partial, Guid.NewGuid());
        Assert.Empty(Assert.Single(hooks.Nearby).Value.Fields);
    }

    [Fact]
    public void HostBlockedIncompleteOrIncompatibleSocketsCannotBackAConnect()
    {
        foreach (TelemetryNetworkEvent socket in new[]
        {
            s_socket with { Source = TelemetrySource.HostNetwork },
            s_socket with { IsBlocked = true },
            s_socket with { Operation = null, LocalAddress = null, LocalPort = null },
            s_socket with { Operation = "Send" },
            s_socket with { Protocol = "UDP", Operation = "Send" },
            s_socket with { LocalPort = 0 },
            s_socket with { LocalAddress = "2001:db8::1" },
            s_socket with { ProcessStartKey = Key + 1 },
        })
        {
            AssertUnpaired(s_page with { Network = [socket] });
        }
        AssertUnpaired(s_page with
        {
            LastSequence = 3, Network = [s_socket, s_socket with { Sequence = 3, LocalPort = null }],
        });
        AssertUnpaired(s_page with { LastSequence = 3, ApiEvents = [s_connect, s_connect with { Sequence = 3 }] });
        AssertUnpaired(s_page with
        {
            ApiEvents = [s_connect with { ApiId = 0x0601, ApiName = "WinHttpConnect", ModuleName = "winhttp.dll" }],
        });
    }

    [Fact]
    public void OmittedSnapshotStillBoundsEtwByTheCachedActorExit()
    {
        DateTimeOffset exit = s_time.AddMilliseconds(20);
        TelemetryProcessRecord actor = s_actor with { IsAlive = false, ExitedAtUtc = exit };
        var run = new OpenRuleRun(s_profile, Guid.NewGuid(), "fixture", null, null, 0);
        run.Observe(new(0, [actor], [], [], [], ProcessRevision: 1), 0, false, null);
        GuestTelemetryBatch page = s_page with
        {
            Processes = [],
            Network = [s_socket with { TimestampUtc = exit }],
        };
        AssertUnpaired(page, run);
        BehaviorRuleSummary inconsistent = Observe(s_page with { Processes = [actor with { ExitedAtUtc = null }] });
        Assert.Equal(1, Assert.Single(inconsistent.Window!.Slices).Hooks!.Unattributed);
        Assert.Empty(inconsistent.Findings);
    }

    [Fact]
    public void OnlyExplicitMoveRequestsCanCiteRenameRows()
    {
        var move = new TelemetryApiEvent(1, s_time, 0x020A, "File", "MoveFileWithProgressW", "kernel32.dll",
            null, null, null, 42, ProcessStartKey: Key);
        var rename = new TelemetryFileEvent(2, s_time.AddMilliseconds(5), "Renamed", @"C:\new.txt", null, 42,
            OldPath: @"C:\old.txt", ProcessStartKey: Key);
        GuestTelemetryBatch page = s_page with { Network = [], Files = [rename], ApiEvents = [move] };
        BehaviorRuleSummary view = Observe(Wire(page));
        Assert.Equal("Hook.FileMove", Assert.Single(Assert.Single(view.Findings).MemberIds));
        Assert.Equal(new NearbyEtwObservation("file.rename", 212, 5 * TimeSpan.TicksPerMillisecond),
            Assert.Single(view.Findings).NearbyEtw);
        ObservationSlice slice = Assert.Single(view.Window!.Slices);
        Assert.Equal((1, 1, 0), (Assert.Single(slice.Hooks!.Activities).EtwPairs, slice.Renames, slice.FileWrites));
        AssertUnpaired(page with { Files = [rename with { Action = "Deleted" }] });
        var open = move with { ApiId = 0x0201, ApiName = "NtCreateFile", ModuleName = "ntdll.dll" };
        AssertUnpaired(page with { ApiEvents = [open], Files = [rename with { Action = "Created", OldPath = null }] });
        AssertUnpaired(page with { ApiEvents = [open with { ApiId = 0x0203, ApiName = "NtSetInformationFile" }] });
    }

    private static GuestTelemetryBatch Wire(GuestTelemetryBatch page)
    {
        const TelemetryStreamFrameKind Kind = TelemetryStreamFrameKind.Batch;
        byte[] frame = TelemetryStreamProtocol.EncodePayload(new(Kind, Batch: page));
        return Assert.IsType<GuestTelemetryBatch>(TelemetryStreamProtocol.DecodePayload(Kind, frame).Batch);
    }

    private static BehaviorRuleSummary Observe(GuestTelemetryBatch page, OpenRuleRun? run = null)
    {
        run ??= new OpenRuleRun(s_profile, Guid.NewGuid(), "fixture", null, null, 0);
        run.Observe(page, 0, false, new Dictionary<long, long> { [1] = 101, [2] = 212, [3] = 313 });
        return run.Snapshot();
    }

    private static void AssertUnpaired(GuestTelemetryBatch page, OpenRuleRun? run = null)
    {
        BehaviorRuleSummary view = Observe(page, run);
        HookActivity activity = Assert.Single(view.Window!.Slices[^1].Hooks!.Activities);
        Assert.True(activity.Calls > 0);
        Assert.Equal(0, activity.EtwPairs);
        Assert.All(view.Findings, static finding => Assert.Null(finding.NearbyEtw));
    }
}
