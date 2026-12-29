using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class FileHistoryTests
{
    private const string Document = @"C:\Users\Example\Documents\private-marker.txt";
    private const string Destination = @"D:\Exports\private-marker.bak";
    private static readonly DateTimeOffset s_start = DateTimeOffset.UnixEpoch.AddDays(21000);
    private static readonly TelemetryProcessRecord s_process = new(
        1024, 0, "private-marker", null, null, s_start, IsTrackedRoot: true, ProcessStartKey: 2001);

    [Fact]
    public void OverwriteOpenDoesNotSpendAReadBeforeTheFirstMeasuredWrite()
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(new GuestTelemetryBatch(2, [s_process],
            [Row(1, "Read"), Row(2, "Modified") with { SizeBytes = 0 }], [], []));
        Assert.DoesNotContain("same-path(write/rename/delete)", evidence.Render(), StringComparison.Ordinal);
        evidence.Observe(new GuestTelemetryBatch(5, [],
            [
                Row(3, "Modified"),
                Row(4, "Read"),
                Row(5, "Modified", Destination) with { SizeBytes = 0 },
            ], [], []));
        evidence.Observe(new GuestTelemetryBatch(6, [], [Row(6, "Modified", Destination)], [], []));
        Assert.Contains("same-path(write/rename/delete)=1/0/0 other-path writes=1 across-batches=2",
            evidence.Render(), StringComparison.Ordinal);

        TelemetryProcessRecord peer = s_process with { ProcessId = 1040, ProcessStartKey = 2010 };
        var interrupted = new DecisionEvidence();
        interrupted.Observe(new GuestTelemetryBatch(3, [s_process, peer],
            [
                Row(1, "Read"),
                Row(2, "Modified") with { SizeBytes = 0, ProcessId = peer.ProcessId, ProcessStartKey = peer.ProcessStartKey },
                Row(3, "Modified"),
            ], [], []));
        Assert.DoesNotContain("same-path(write/rename/delete)", interrupted.Render(), StringComparison.Ordinal);
    }

    [Fact]
    public void KernelPathsWithCommasAndSharesKeepTheirOriginsWithoutMakingLegacyHooksUnambiguous()
    {
        const string Local = @"C:\Users\Smith, John\Documents\Smith, John.pdf";
        const string Share = @"\\fileserver\share\private-marker.txt";
        var evidence = new DecisionEvidence();
        TelemetryProcessRecord reader = s_process with { ImageName = "AcroRd32.exe" };
        evidence.Observe(new GuestTelemetryBatch(4, [reader],
            [
                Row(1, "Read", Local), Row(2, "Read", Share),
                Row(3, "Modified", Share), Row(4, "Modified", Local),
            ], [], []));
        string text = evidence.Render(3100, out bool limited);
        Assert.False(limited);
        Assert.Contains("changes(new/prior-read/unknown)=0/2/0 distinct_changed_paths>=2", text, StringComparison.Ordinal);
        Assert.Contains("same-path(write/rename/delete)=1/0/0", text, StringComparison.Ordinal);
        Assert.Contains(" document-read", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Smith", text, StringComparison.Ordinal);
        Assert.DoesNotContain("fileserver", text, StringComparison.Ordinal);

        TelemetryFileEvent deleted = Row(5, "Deleted", Local);
        evidence.Observe(new GuestTelemetryBatch(6, [], [deleted], [], [], ApiEvents:
        [
            new(6, deleted.TimestampUtc, 0x0204, "File", "NtDeleteFile", null, Local, "0", null,
                reader.ProcessId, ProcessStartKey: reader.ProcessStartKey),
        ]));
        Assert.DoesNotContain("possible_etw_hook_pairs=", evidence.Render(), StringComparison.Ordinal);
    }

    [Fact]
    public void DifferentDestinationDoesNotHideALaterChangeToTheReadPath()
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(new GuestTelemetryBatch(1, [s_process], [Row(1, "Read")], [], []));
        evidence.Observe(new GuestTelemetryBatch(3, [],
            [Row(2, "Modified", Destination), Row(3, "Modified", Destination)], [], []));
        string first = evidence.Render();
        Assert.Contains("same-path(write/rename/delete)=0/0/0 other-path writes=1 across-batches=1", first,
            StringComparison.Ordinal);
        Assert.Contains("changes(new/prior-read/unknown)=0/0/2", first, StringComparison.Ordinal);
        Assert.Contains("Copy and original state unknown", first, StringComparison.Ordinal);

        evidence.Observe(new GuestTelemetryBatch(7, [],
            [
                Row(4, "Modified", @"\??\c:\Users\Example\Documents\PRIVATE-MARKER.txt"),
                Row(5, "Read"),
                Row(6, "Renamed", Document + ".old") with { OldPath = Document },
                Row(7, "Deleted", Document + ".old"),
            ], [], []));
        string text = evidence.Render(1024);
        Assert.Contains("same-path(write/rename/delete)=1/1/0 other-path writes=1 across-batches=2", text,
            StringComparison.Ordinal);
        Assert.DoesNotContain("private-marker", text, StringComparison.OrdinalIgnoreCase);
        Assert.InRange(Encoding.UTF8.GetByteCount(text), 1, 1024);
    }

    [Fact]
    public void RecycledOrUnresolvedProcessAndMissingOrLateRowsCannotCompleteARead()
    {
        var read = new GuestTelemetryBatch(1, [s_process], [Row(1, "Read")], [], []);
        var write = new GuestTelemetryBatch(3, [], [Row(3, "Modified")], [], []);
        NoLink(read, write with
        {
            Processes =
            [
                s_process with { IsAlive = false, ExitedAtUtc = s_start.AddMilliseconds(150) },
                s_process with { StartedAtUtc = s_start.AddMilliseconds(200), ProcessStartKey = 2002 },
            ],
            Files = [Row(3, "Modified") with { ProcessStartKey = 2002 }],
        });
        NoLink(read with { Processes = [] }, write);
        NoLink(read with { Files = [Row(1, "ReadRequested")] }, write);
        NoLink(read, write with { Files = [Row(3, "Modified") with { SizeBytes = 0 }] });
        NoLink(read, write with { Files = [Row(3, "Modified") with { TimestampUtc = s_start.AddSeconds(8) }] });
        NoLink(read, write with { Files = [Row(3, "Modified") with { TimestampUtc = read.Files[0].TimestampUtc }] });
        NoLink(read, write with { Files = [Row(3, "Modified") with { Source = TelemetrySource.DiskDiff }] });
        NoLink(read, write with { CategoryDropDelta = new(FileReadDropped: 1) });
        NoLink(read, write with { Files = [Row(3, "Modified"), Row(2, "Modified")] });
        NoLink(read, write with { Files = [Row(2, "Created"), Row(3, "Modified")] });
        NoLink(read, write with { Files = [Row(2, "Modified", Document + new string('x', 1024)), Row(3, "Modified")] });

        static void NoLink(GuestTelemetryBatch first, GuestTelemetryBatch second)
        {
            var evidence = new DecisionEvidence();
            evidence.Observe(first);
            evidence.Observe(second);
            string text = evidence.Render();
            Assert.DoesNotContain("same-path(write/rename/delete)=1", text, StringComparison.Ordinal);
            Assert.DoesNotContain("other-path writes=1", text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void ReplayLossAndHistoryCapacityCannotSupplyAStaleSource()
    {
        var evidence = new DecisionEvidence();
        var page = new GuestTelemetryBatch(2, [s_process], [Row(1, "Read"), Row(2, "Deleted")], [], []);
        evidence.Observe(page);
        evidence.Observe(page);
        evidence.Observe(page with { LastSequence = 3, Files = [Row(3, "Read")] });
        evidence.Observe(new GuestTelemetryBatch(4, [], [], [], [], CategoryDropDelta: new(FileMutationDropped: 1)));
        evidence.Observe(new GuestTelemetryBatch(5, [], [Row(5, "Modified")], [], []));
        TelemetryFileEvent[] reads = [.. Enumerable.Range(6, 513).Select(i =>
            Row(i, "Read", Document + i) with { TimestampUtc = s_start.AddSeconds(1) })];
        evidence.Observe(new GuestTelemetryBatch(518, [], reads, [], []));
        evidence.Observe(new GuestTelemetryBatch(519, [],
            [Row(519, "Modified", Document + 6) with { TimestampUtc = s_start.AddSeconds(2) }], [], []));
        string text = evidence.Render();
        Assert.Contains("same-path(write/rename/delete)=0/0/1", text, StringComparison.Ordinal);
        Assert.Contains("across-batches=0 partial", text, StringComparison.Ordinal);
        Assert.Contains("repeated_sequences_ignored=2", text, StringComparison.Ordinal);
    }

    [Fact]
    public void CheckpointKeepsCountsAndForgetsPendingReadsIncludingLegacyRestores()
    {
        string root = Directory.CreateTempSubdirectory().FullName;
        string path = Path.Combine(root, "history.db");
        try
        {
            var original = new DecisionEvidence();
            original.Observe(new GuestTelemetryBatch(3, [s_process],
                [Row(1, "Read"), Row(2, "Modified", Destination), Row(3, "Read")], [], []));
            using (var db = new SandboxTelemetryDatabase("history", "history", path, NullLogger.Instance))
            {
                db.SaveDetectionSessionState(new(Checkpoint: original.CaptureCheckpoint()));
            }

            using var reopened = new SandboxTelemetryDatabase("history", "history", path, NullLogger.Instance);
            var saved = Assert.IsType<ObservationCheckpoint>(reopened.LoadDetectionSessionState(1)?.Checkpoint);
            var restored = new DecisionEvidence();
            restored.RestoreCheckpoint(saved, resumed: true);
            restored.Observe(new GuestTelemetryBatch(4, [s_process], [Row(4, "Modified")], [], []));
            string text = restored.Render();
            Assert.Contains("same-path(write/rename/delete)=0/0/0 other-path writes=1 across-batches=0 partial", text,
                StringComparison.Ordinal);
            Assert.Contains("actor_links_reset=1", text, StringComparison.Ordinal);
            Assert.DoesNotContain("private-marker", text, StringComparison.Ordinal);

            var legacy = new DecisionEvidence();
            legacy.RestoreCheckpoint(saved with { Version = 1, Totals = [.. saved.Totals.Take(28)] }, resumed: true);
            string prior = legacy.Render();
            Assert.Contains("loss_reported=0", prior, StringComparison.Ordinal);
            Assert.Contains("reads=2", prior, StringComparison.Ordinal);
            Assert.DoesNotContain("other-path writes=", prior, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    private static TelemetryFileEvent Row(int sequence, string action, string path = Document) =>
        new(sequence, s_start.AddMilliseconds(sequence * 100), action, path, null, s_process.ProcessId,
            SizeBytes: 4096, ProcessStartKey: s_process.ProcessStartKey);
}
