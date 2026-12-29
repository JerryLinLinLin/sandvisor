using System.Globalization;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class JuliusOriginTests
{
    [Fact]
    public void InstallerBurstKeepsRecentlyUsedPathsAndReportsOnlyOriginEvictions()
    {
        DecisionEvidence evidence = ObserveInstaller();
        evidence.Observe(new GuestTelemetryBatch(647, [],
            [
                Row(642, "Modified", 0), Row(643, "Modified", 1), Row(644, "Modified", 128),
                Row(645, "Modified", 129), Row(646, "Modified", 511), Row(647, "Modified", 639),
            ], [], []));

        // Touching path 0 before the burst keeps it. Paths 1 through 128 aged out.
        string text = evidence.Render();
        Assert.Contains("reads=1 creates=640 changes(new/prior-read/unknown)=4/0/2", text, StringComparison.Ordinal);
        Assert.Contains("changes(write/rename/delete)=6/0/0", text, StringComparison.Ordinal);
        Assert.DoesNotContain("private-", text, StringComparison.OrdinalIgnoreCase);
        var resumed = new DecisionEvidence();
        resumed.RestoreCheckpoint(evidence.CaptureCheckpoint(), resumed: true);
        foreach (string prompt in new[] { text, evidence.Render(384), resumed.Render() })
        {
            Assert.Contains("path_origin_evictions=128", prompt, StringComparison.Ordinal);
            Assert.Contains("loss_reported=0", prompt, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void RenameReplacementAndDeletionInvalidateTheDisplacedOrigins()
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(new GuestTelemetryBatch(13, [],
            [
                Row(1, "Created", 0), Row(2, "Read", 1), Row(3, "Renamed", 1) with { OldPath = FilePath(0) },
                Row(4, "Modified", 0), Row(5, "Modified", 1), Row(6, "Deleted", 1), Row(7, "Modified", 1),
                Row(8, "Read", 1), Row(9, "Modified", 1), Row(10, "Created", 1), Row(11, "Modified", 1),
                Row(12, "Renamed", 1) with { OldPath = FilePath(2) }, Row(13, "Modified", 1),
            ], [], []));

        string text = evidence.Render();
        Assert.Contains("changes(new/prior-read/unknown)=4/1/4", text, StringComparison.Ordinal);
        Assert.DoesNotContain("path_origin_evictions", text, StringComparison.Ordinal);
    }

    [Fact]
    public void FileGapErasesAssociationsAndPreservesTheEarlierCapacityNotice()
    {
        DecisionEvidence evidence = ObserveInstaller();
        evidence.Observe(new GuestTelemetryBatch(642, [], [Row(642, "Read", 0)], [], [],
            CategoryDropDelta: new(FileMutationDropped: 1)));
        evidence.Observe(new GuestTelemetryBatch(646, [],
            [
                Row(643, "Modified", 0), Row(644, "Modified", 639),
                Row(645, "Read", 1), Row(646, "Modified", 1),
            ], [], []));

        string text = evidence.Render();
        Assert.Contains("loss_reported=1", text, StringComparison.Ordinal);
        Assert.Contains("path_origin_evictions=128", text, StringComparison.Ordinal);
        Assert.Contains("changes(new/prior-read/unknown)=0/1/2", text, StringComparison.Ordinal);
    }

    private static DecisionEvidence ObserveInstaller()
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(new GuestTelemetryBatch(512, [],
            [.. Enumerable.Range(0, 512).Select(static i => Row(i + 1, "Created", i))], [], []));
        evidence.Observe(new GuestTelemetryBatch(641, [],
            [Row(513, "Read", 0), .. Enumerable.Range(512, 128).Select(static i => Row(i + 2, "Created", i))],
            [], []));
        return evidence;
    }

    private static TelemetryFileEvent Row(int sequence, string action, int index) =>
        new(sequence, DateTimeOffset.UnixEpoch.AddMilliseconds(sequence), action, FilePath(index),
            "installer.exe", 22, 4096, ProcessStartKey: 99);

    private static string FilePath(int index) =>
        string.Create(CultureInfo.InvariantCulture, $@"C:\Temp\private-{index}.dat");
}
