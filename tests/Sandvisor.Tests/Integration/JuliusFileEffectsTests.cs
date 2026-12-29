using System.Text;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class JuliusFileEffectsTests
{
    private const string Document = @"C:\Users\Example\Desktop\private-marker.pdf";
    private static readonly DateTimeOffset s_start = DateTimeOffset.UnixEpoch.AddDays(21000);
    private static readonly TelemetryProcessRecord s_actor = new(
        300, 0, "preview.exe", null, null, s_start, IsTrackedRoot: true, ProcessStartKey: 101);

    [Fact]
    public void RepeatedSavesToAnotherPathAndDeleteCallsDoNotEstablishSourceRemoval()
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(new GuestTelemetryBatch(8, [s_actor],
            [
                Row(1, "Read"), Row(2, "Read"), Row(3, "Modified", Document + ".new"),
                Row(4, "Modified", Document + ".new"), Row(5, "Read"), Row(6, "Modified", Document + ".new"),
            ], [], [], ApiEvents: [DeleteCall(7, "0xC0000022"), DeleteCall(8, "0")]));

        string text = evidence.Render();
        Assert.Contains("NtDeleteFile=1/1/0/0", text, StringComparison.Ordinal);
        Assert.Contains("same-path(write/rename/delete)=0/0/0 other-path writes=2", text, StringComparison.Ordinal);
        Assert.Contains("distinct linked read paths=1 written=0 renamed=0 deleted=0", text, StringComparison.Ordinal);
        Assert.Contains("write-then-delete=0 write-elsewhere=1", text, StringComparison.Ordinal);
        Assert.Contains("Copy and original state unknown", text, StringComparison.Ordinal);
        Assert.DoesNotContain("private-marker", text, StringComparison.OrdinalIgnoreCase);

        static TelemetryApiEvent DeleteCall(int sequence, string status) =>
            new(sequence, At(sequence), 0x0204, "File", "NtDeleteFile", null, Document, status,
                s_actor.ImageName, s_actor.ProcessId, ProcessStartKey: s_actor.ProcessStartKey);
    }

    [Fact]
    public void RepeatedDocumentSavesAndCacheWritesShareOneReadPathButDifferentDestinations()
    {
        const string Cache = @"C:\Users\Example\AppData\Local\Editor\Cache\entry";
        const string Temp = @"C:\Users\Example\AppData\Local\Temp\session.tmp";
        var evidence = new DecisionEvidence();
        evidence.Observe(new GuestTelemetryBatch(6, [s_actor],
            [
                Row(1, "Read"), Row(2, "Modified", Document + ".new"), Row(3, "Modified", Cache),
                Row(4, "Read"), Row(5, "Modified", Cache), Row(6, "Modified", Cache),
            ], [], []));
        evidence.Observe(new GuestTelemetryBatch(11, [],
            [
                Row(7, "Read"), Row(8, "Modified", Temp), Row(9, "Read"),
                Row(10, "Modified", Temp) with { SizeBytes = 0 }, Row(11, "Modified", Document + ".new"),
            ], [], []));

        string text = evidence.Render();
        Assert.Contains("same-path(write/rename/delete)=0/0/0 other-path writes=4", text, StringComparison.Ordinal);
        Assert.Contains("other-path writes(user-data/other)=2/2. distinct linked read paths=1 written=0", text,
            StringComparison.Ordinal);
        Assert.Contains("write-elsewhere=1", text, StringComparison.Ordinal);
    }

    [Fact]
    public void RestartKeepsDestinationTotalsWithoutCombiningDistinctPathSamples()
    {
        var original = new DecisionEvidence();
        original.Observe(new GuestTelemetryBatch(2, [s_actor],
            [Row(1, "Read"), Row(2, "Modified", Document + ".new")], [], []));
        var resumed = new DecisionEvidence();
        resumed.RestoreCheckpoint(original.CaptureCheckpoint(), resumed: true);
        string prior = resumed.Render();
        Assert.Contains("other-path writes(user-data/other)=1/0", prior, StringComparison.Ordinal);
        Assert.DoesNotContain("distinct linked read paths", prior, StringComparison.Ordinal);

        var next = new GuestTelemetryBatch(4, [s_actor],
            [Row(3, "Read", Document + ".second"), Row(4, "Modified", @"C:\Temp\cache.tmp")], [], []);
        resumed.Observe(next);
        Assert.Contains("other-path writes(user-data/other)=1/1. Since resume, distinct linked read paths=1",
            resumed.Render(), StringComparison.Ordinal);

        var legacy = new DecisionEvidence();
        legacy.RestoreCheckpoint(original.CaptureCheckpoint() with { Workflows = null }, resumed: true);
        Assert.DoesNotContain("other-path writes(user-data/other)=0/0", legacy.Render(), StringComparison.Ordinal);
        legacy.Observe(next);
        Assert.Contains("other-path writes(user-data/other)=0/1 partial. Since resume, distinct linked read paths=1",
            legacy.Render(), StringComparison.Ordinal);
    }

    [Fact]
    public void CrossBatchWriteChunksAndLaterDeleteCountOncePerReadPath()
    {
        var evidence = new DecisionEvidence();
        for (int i = 0; i < 10; i++)
        {
            int sequence = 4 * i + 1;
            string path = Document + i;
            evidence.Observe(new GuestTelemetryBatch(sequence, i == 0 ? [s_actor] : [],
                [Row(sequence, "Read", path)], [], []));
            evidence.Observe(new GuestTelemetryBatch(sequence + 3, [],
                [
                    Row(sequence + 1, "Modified", path), Row(sequence + 2, "Modified", path),
                    Row(sequence + 3, "Deleted", path),
                ], [], []));
        }

        string text = evidence.Render(1024);
        Assert.Contains("same-path(write/rename/delete)=10/0/10 other-path writes=0 across-batches=20",
            text, StringComparison.Ordinal);
        Assert.Contains("distinct linked read paths=10 written=10 renamed=0 deleted=10", text, StringComparison.Ordinal);
        Assert.Contains("write-then-delete=10 write-elsewhere=0", text, StringComparison.Ordinal);
        Assert.InRange(Encoding.UTF8.GetByteCount(text), 1, 1024);
    }

    [Fact]
    public void ARemovalCannotCompleteAWriteAcrossReplacementReorderingOrProcessReuse()
    {
        TelemetryFileEvent deleted = Row(4, "Deleted");
        NoRemoval([Row(3, "Created"), deleted]);
        NoRemoval([deleted with { TimestampUtc = At(2) }]);
        NoRemoval([deleted with { TimestampUtc = At(1).AddSeconds(5).AddTicks(1) }]);
        NoRemoval([deleted with { ProcessStartKey = 102 }],
            [
                s_actor with { IsAlive = false, ExitedAtUtc = At(3) },
                s_actor with { StartedAtUtc = At(3).AddTicks(1), ProcessStartKey = 102 },
            ]);
        TelemetryProcessRecord peer = s_actor with { ProcessId = 301, ProcessStartKey = 103 };
        NoRemoval([Row(3, "Modified") with { ProcessId = peer.ProcessId, ProcessStartKey = peer.ProcessStartKey },
            deleted], [peer]);

        static void NoRemoval(TelemetryFileEvent[] files, TelemetryProcessRecord[]? processes = null)
        {
            DecisionEvidence evidence = AfterWrite();
            evidence.Observe(new GuestTelemetryBatch(4, processes ?? [], files, [], []));
            Assert.Contains("written=1 renamed=0 deleted=0 write-then-delete=0", evidence.Render(),
                StringComparison.Ordinal);
        }
    }

    [Fact]
    public void GapsAndRestartKeepWriteTotalsButCannotSupplyTheMissingRead()
    {
        DecisionEvidence interrupted = AfterWrite();
        interrupted.Observe(new GuestTelemetryBatch(3, [], [Row(3, "Deleted")], [], [],
            CategoryDropDelta: new(FileMutationDropped: 1)));
        Assert.Contains("same-path(write/rename/delete)=1/0/0 other-path writes=0 across-batches=0 partial gap",
            interrupted.Render(), StringComparison.Ordinal);

        var resumed = new DecisionEvidence();
        resumed.RestoreCheckpoint(AfterWrite().CaptureCheckpoint(), resumed: true);
        resumed.Observe(new GuestTelemetryBatch(3, [s_actor], [Row(3, "Deleted")], [], []));
        string text = resumed.Render();
        Assert.Contains("same-path(write/rename/delete)=1/0/0 other-path writes=0 across-batches=0 partial resumed",
            text, StringComparison.Ordinal);
        Assert.DoesNotContain("distinct linked read paths", text, StringComparison.Ordinal);
        resumed.Observe(new GuestTelemetryBatch(5, [], [Row(4, "Read"), Row(5, "Deleted")], [], []));
        Assert.Contains("Since resume, distinct linked read paths=1 written=0 renamed=0 deleted=1 write-then-delete=0",
            resumed.Render(), StringComparison.Ordinal);
    }

    [Fact]
    public void FullPathSampleRetainsExactLinkTotalsAndMarksDistinctCoveragePartial()
    {
        var evidence = new DecisionEvidence();
        var files = new List<TelemetryFileEvent>();
        for (int i = 0; i < 513; i++)
        {
            files.Add(Row(2 * i + 1, "Read", Document + i));
            files.Add(Row(2 * i + 2, "Deleted", Document + i));
        }

        evidence.Observe(new GuestTelemetryBatch(files.Count, [s_actor], files, [], []));
        string text = evidence.Render(3100, out bool limited);
        Assert.True(limited);
        Assert.Contains("same-path(write/rename/delete)=0/0/513", text, StringComparison.Ordinal);
        Assert.Contains("partial capacity. distinct linked read paths sampled=512 written=0 renamed=0 deleted=512",
            text, StringComparison.Ordinal);
    }

    private static DecisionEvidence AfterWrite()
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(new GuestTelemetryBatch(2, [s_actor], [Row(1, "Read"), Row(2, "Modified")], [], []));
        return evidence;
    }

    private static DateTimeOffset At(int sequence) => s_start.AddMilliseconds(100 * sequence);

    private static TelemetryFileEvent Row(int sequence, string action, string path = Document) =>
        new(sequence, At(sequence), action, path, s_actor.ImageName, s_actor.ProcessId,
            SizeBytes: action == "Deleted" ? 0 : 4096, ProcessStartKey: s_actor.ProcessStartKey);
}
