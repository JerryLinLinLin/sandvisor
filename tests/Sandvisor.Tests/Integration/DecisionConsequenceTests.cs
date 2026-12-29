using System.Text;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class DecisionConsequenceTests
{
    private const string LoginPath = @"C:\Users\private-marker\AppData\Local\Example\User Data\Default\Login Data";
    private const string SettingsPath = @"C:\Users\private-marker\AppData\Roaming\Example\profile.ini";
    private static readonly DateTimeOffset s_start = DateTimeOffset.UnixEpoch.AddDays(21000);
    private static readonly TelemetryProcessRecord s_root = new(
        300, 0, "private-marker.exe", null, null, s_start, IsTrackedRoot: true, ProcessStartKey: 101);
    private static readonly TelemetryFileEvent s_read = new(
        1, s_start.AddSeconds(1), "Read", LoginPath, null, 300, 4096, ProcessStartKey: 101);
    private static readonly TelemetryApiEvent s_unprotect = new(
        2, s_start.AddSeconds(2), 0x050D, "CryptoTls", "CryptUnprotectData", null, "private-marker", "1",
        null, 300, ProcessStartKey: 101);
    private static readonly TelemetryNetworkEvent s_send = new(
        3, s_start.AddSeconds(4), "TCP", "192.0.2.1", null, 443, null, 300, BytesSent: 700, ProcessStartKey: 101);
    private static readonly GuestTelemetryBatch s_page = new(
        3, [s_root], [s_read], [], [s_send], ApiEvents: [s_unprotect]);

    [Theory]
    [InlineData(LoginPath, "browser-login-store")]
    [InlineData(SettingsPath, "general appdata")]
    public void OrderedExampleKeepsTheEarlierPathClassAcrossNoiseAndSmallPrompts(string path, string family)
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(new GuestTelemetryBatch(1, [s_root], [s_read with { Path = path }], [], []));
        evidence.Observe(new GuestTelemetryBatch(2, [], [], [], [], ApiEvents: [s_unprotect]));

        // Later reads include both classes. Neither can explain the earlier DPAPI call.
        TelemetryFileEvent[] noise = [.. Enumerable.Range(3, 90).Select(i => s_read with
        {
            Sequence = i,
            TimestampUtc = s_start.AddSeconds(2).AddMilliseconds(i),
            Path = i % 2 == 0 ? LoginPath : SettingsPath,
        })];
        evidence.Observe(new GuestTelemetryBatch(92, [], noise, [], []));
        evidence.Observe(new GuestTelemetryBatch(93, [], [], [], [s_send with { Sequence = 93 }]));
        string text = evidence.Render(1024);
        Assert.Contains("Guest order p1 over 3000 ms.", text, StringComparison.Ordinal);
        Assert.Contains($"Read of {family} path, then DPAPI unprotect OK, then send (special).", text,
            StringComparison.Ordinal);
        Assert.Contains("No content or causal link established.", text, StringComparison.Ordinal);
        Assert.DoesNotContain("private-marker", text, StringComparison.Ordinal);
        Assert.DoesNotContain("192.0.2.1", text, StringComparison.Ordinal);
        Assert.InRange(Encoding.UTF8.GetByteCount(text), 1, 1024);
    }

    [Fact]
    public void AStoreReadSurvivesInterleavedGeneralReadsButExpiresFromTheOriginalReadTime()
    {
        GuestTelemetryBatch page = s_page with
        {
            LastSequence = 4,
            Files = [s_read, s_read with { Sequence = 2, TimestampUtc = s_start.AddSeconds(2), Path = SettingsPath }],
            ApiEvents = [s_unprotect with { Sequence = 3, TimestampUtc = s_start.AddSeconds(4) }],
            Network = [s_send with { Sequence = 4, TimestampUtc = s_start.AddSeconds(6) }],
        };
        var evidence = new DecisionEvidence();
        evidence.Observe(page);
        Assert.Contains("Read of browser-login-store path", evidence.Render(), StringComparison.Ordinal);
        var later = new DecisionEvidence();
        later.Observe(page with { Network = [page.Network[0] with { TimestampUtc = s_start.AddSeconds(7) }] });
        Assert.Contains("Read of general appdata path", later.Render(), StringComparison.Ordinal);
        AssertUnlinked(page with { Network = [page.Network[0] with { TimestampUtc = s_start.AddSeconds(8) }] });
    }

    [Fact]
    public void OrderedExampleRequiresMeasuredKernelActivityAndTypedSuccessfulUnprotect()
    {
        AssertUnlinked(s_page with { Files = [s_read with { Action = "ReadRequested" }] });
        AssertUnlinked(s_page with { Files = [s_read with { SizeBytes = 0 }] });
        AssertUnlinked(s_page with { Files = [s_read with { Source = TelemetrySource.DiskDiff }] });
        AssertUnlinked(s_page with { ApiEvents = [s_unprotect with { ReturnStatus = "0" }] });
        AssertUnlinked(s_page with { ApiEvents = [s_unprotect with { ApiId = 0x050E }] });
        AssertUnlinked(s_page with { ApiEvents = [s_unprotect with { Flags = 0x0040 }] });
        AssertUnlinked(s_page with { Network = [s_send with { IsBlocked = true }] });
        AssertUnlinked(s_page with { Network = [s_send with { BytesSent = 0 }] });
        AssertUnlinked(s_page with { Network = [s_send with { Source = TelemetrySource.HostNetwork }] });
        AssertUnlinked(s_page with { ApiEvents = [s_unprotect with { TimestampUtc = s_read.TimestampUtc }] });
        AssertUnlinked(s_page with { ApiEvents = [s_unprotect with { TimestampUtc = default }] });
        AssertUnlinked(s_page with { Network = [s_send with { TimestampUtc = s_start.AddMilliseconds(1500) }] });
        AssertUnlinked(s_page with
        {
            Network = [s_send with { Sequence = 2 }],
            ApiEvents = [s_unprotect with { Sequence = 3 }],
        });
    }

    [Fact]
    public void SeparateGenerationsAndLateLifetimeCorrectionsLeaveOnlyIndependentObservations()
    {
        AssertUnlinked(s_page with { Processes = [] });
        TelemetryProcessRecord peer = s_root with { ProcessId = 301, ProcessStartKey = 102 };
        string separate = AssertUnlinked(s_page with
        {
            Processes = [s_root, peer],
            Network = [s_send with { ProcessId = peer.ProcessId, ProcessStartKey = peer.ProcessStartKey }],
        });
        Assert.Contains("Same-process order unconfirmed.", separate, StringComparison.Ordinal);

        TelemetryProcessRecord stopped = s_root with { IsAlive = false, ExitedAtUtc = s_start.AddSeconds(3) };
        AssertUnlinked(s_page with
        {
            Processes = [stopped, peer with { ProcessId = s_root.ProcessId, StartedAtUtc = s_start.AddSeconds(3) }],
            Network = [s_send with { ProcessStartKey = peer.ProcessStartKey }],
        });
        var evidence = new DecisionEvidence();
        evidence.Observe(s_page);
        Assert.Contains("Guest order p1", evidence.Render(), StringComparison.Ordinal);
        evidence.Observe(new GuestTelemetryBatch(3, [stopped], [], [], []));
        Assert.Contains("Same-process order unconfirmed.", evidence.Render(), StringComparison.Ordinal);
    }

    [Fact]
    public void CompletedExampleSurvivesAConfirmedExitAndLaterActivityUnderTheReusedPid()
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(s_page);
        TelemetryProcessRecord stopped = s_root with { IsAlive = false, ExitedAtUtc = s_start.AddSeconds(5) };
        TelemetryProcessRecord replacement = s_root with { ProcessStartKey = 102, StartedAtUtc = s_start.AddSeconds(6) };
        TelemetryFileEvent[] noise = [.. Enumerable.Range(4, 90).Select(i => s_read with
        {
            Sequence = i,
            TimestampUtc = s_start.AddMinutes(i),
            ProcessStartKey = 102,
            Path = i % 2 == 0 ? SettingsPath : @"C:\Temp\private-marker.txt",
        })];
        evidence.Observe(new GuestTelemetryBatch(93, [stopped, replacement], noise, [], []));
        string text = evidence.Render();
        Assert.Contains("Guest order p1 over 3000 ms. Read of browser-login-store path", text, StringComparison.Ordinal);
        Assert.Contains("p2 read", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Guest order p2", text, StringComparison.Ordinal);
        Assert.DoesNotContain("private-marker", text, StringComparison.Ordinal);
    }

    [Fact]
    public void LaterSendsImproveTheExampleOnlyWhenTheirScopeAndGuestTimingSupportIt()
    {
        var evidence = new DecisionEvidence();
        var local = s_page with { Network = [s_send with { RemoteEndpoint = "127.0.0.1" }] };
        evidence.Observe(local);
        Assert.Contains("then send (loopback)", evidence.Render(), StringComparison.Ordinal);
        evidence.Observe(Send(4, "192.0.2.1"));
        Assert.Contains("then send (special)", evidence.Render(), StringComparison.Ordinal);
        evidence.Observe(Send(5, "10.0.0.1"));
        Assert.Contains("then send (private)", evidence.Render(), StringComparison.Ordinal);
        evidence.Observe(Send(6, "8.8.8.8"));
        Assert.Contains("then send (public)", evidence.Render(), StringComparison.Ordinal);
        long revision = evidence.NoveltyRevision;
        evidence.Observe(Send(7, "10.0.0.1"));
        evidence.Observe(Send(8, "8.8.8.8"));
        Assert.Equal(revision, evidence.NoveltyRevision);
        Assert.Contains("then send (public)", evidence.Render(), StringComparison.Ordinal);

        var conflicting = new DecisionEvidence();
        conflicting.Observe(local);
        conflicting.Observe(Send(4, "8.8.8.8", s_start.AddSeconds(3)));
        string text = conflicting.Render();
        Assert.Contains("then send (loopback)", text, StringComparison.Ordinal);
        Assert.Contains("Some guest times conflict.", text, StringComparison.Ordinal);

        static GuestTelemetryBatch Send(int sequence, string address, DateTimeOffset? at = null) =>
            new(sequence, [], [], [], [s_send with
            {
                Sequence = sequence,
                RemoteEndpoint = address,
                TimestampUtc = at ?? s_send.TimestampUtc.AddMilliseconds(sequence),
            }]);
    }

    [Fact]
    public void GapsReplaysAndRestoreCannotCompletePendingObservations()
    {
        var first = new GuestTelemetryBatch(2, [s_root], [s_read], [], [], ApiEvents: [s_unprotect]);
        var last = new GuestTelemetryBatch(3, [], [], [], [s_send]);
        string gap = AssertUnlinked(first, last with { CategoryDropDelta = new(ApiDropped: 1) });
        Assert.Contains("loss_reported=1", gap, StringComparison.Ordinal);
        Assert.Contains("Same-process order unconfirmed.", gap, StringComparison.Ordinal);
        AssertUnlinked(first, new GuestTelemetryBatch(2, [], [], [], [], CategoryDropDelta: new(NetworkDropped: 1)), last);
        AssertUnlinked(first with { AgentInstanceId = "agent-one" },
            last with { AgentInstanceId = "agent-two", Processes = [s_root] });
        AssertUnlinked(first, first, last);
        AssertUnlinked(first with { LastSequence = 4 }, last with { LastSequence = 5 });
        AssertUnlinked(first, last with { LastSequence = 2 });
        AssertUnlinked(first, last with { Network = [s_send with { Sequence = 2 }] });
        AssertUnlinked(first, last with { Network = [s_send, s_send] });

        var original = new DecisionEvidence();
        original.Observe(first);
        var restored = new DecisionEvidence();
        restored.RestoreCheckpoint(original.CaptureCheckpoint(), resumed: true, cursor: 2);
        restored.Observe(last with { Processes = [s_root] });
        Assert.DoesNotContain("Guest order p", restored.Render(), StringComparison.Ordinal);
    }

    [Fact]
    public void OnlyCompletedOrdersSurviveInHistoricalFormWithoutActorAttribution()
    {
        var original = new DecisionEvidence();
        original.Observe(s_page);
        var saved = original.CaptureCheckpoint();
        var restored = new DecisionEvidence();
        restored.RestoreCheckpoint(saved, resumed: true, cursor: 3);
        string text = restored.Render();
        Assert.Contains("Historical order (browser-login-store path)", text, StringComparison.Ordinal);
        Assert.Contains("Actor unavailable.", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Guest order p", text, StringComparison.Ordinal);
        Assert.DoesNotContain("private-marker", text, StringComparison.Ordinal);

        var invalid = new DecisionEvidence();
        invalid.RestoreCheckpoint(saved with { Hooks = [] }, resumed: true, cursor: 3);
        Assert.DoesNotContain("Historical order", invalid.Render(), StringComparison.Ordinal);
        Assert.True(invalid.HasCoverageLoss);
    }

    private static string AssertUnlinked(params GuestTelemetryBatch[] pages)
    {
        var evidence = new DecisionEvidence();
        foreach (GuestTelemetryBatch page in pages)
        {
            evidence.Observe(page);
        }

        string text = evidence.Render();
        Assert.DoesNotContain("Guest order p", text, StringComparison.Ordinal);
        return text;
    }
}
