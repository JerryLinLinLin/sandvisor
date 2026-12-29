using System.Text.Json;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class NeroArtifactTests
{
    [Fact]
    public void EarlierProcessesCannotCrowdTheSelectedBootOutOfTheAdvisorSample()
    {
        const string Id = "advisor-boots";
        string root = Directory.CreateTempSubdirectory().FullName;
        try
        {
            using var db = new SandboxTelemetryDatabase(Id, Id, Path.Combine(root, "boots.db"));
            for (int boot = 1; boot <= 2; boot++)
            {
                Guid runtime = Guid.NewGuid();
                db.PreparePollCursor(Id, runtime);
                TelemetryProcessRecord[] processes = Enumerable.Range(1, 16).Select(index =>
                    new TelemetryProcessRecord(boot * 100 + index, 0, "demo.exe", null, null,
                        DateTimeOffset.UnixEpoch.AddDays(21000 + boot), ProcessStartKey: (ulong)(boot * 100 + index))).ToArray();
                db.MergeGuestBatch(Id, new GuestTelemetryBatch(1, processes, [], [], []), runtime);
            }

            Assert.Equal(2, db.CurrentBootSeq);
            foreach (int boot in new[] { 1, 2 })
            {
                var sample = db.GetSummary(Id, true, true, false, forAdvisor: true, advisorBootSeq: boot).GraphProcesses;
                Assert.NotEmpty(sample);
                Assert.All(sample, row => Assert.Equal(boot, row.BootSeq));
            }
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void DiskOnlyScanSurvivesReopenWithoutManufacturingLiveEventsAndIsRemovedOnRescan()
    {
        const string Id = "offline-report";
        string root = Directory.CreateTempSubdirectory().FullName;
        string path = Path.Combine(root, "advisor.db");
        try
        {
            using (var db = new SandboxTelemetryDatabase(Id, Id, path))
            {
                db.PreparePollCursor(Id, Guid.NewGuid());
                db.MergeOfflineArtifacts(Id, new OfflineDiffResult(
                    [File(1, @"C:\confidential\personal.docx", 1024, TelemetrySource.DiskDiff)]));
            }

            using var reopened = new SandboxTelemetryDatabase(Id, Id, path);
            Assert.Empty(reopened.GetSummary(Id, false, true, false).GraphFiles);
            TelemetrySummaryResponse summary = reopened.GetSummary(Id, false, true, false, forAdvisor: true);
            Assert.Equal(0, summary.FileCount);
            NeroArtifactSample sample = NeroArtifactSample.FromSummary(summary);
            NeroArtifactHighlight only = Assert.Single(sample.Items);
            Assert.True(only.IsFromDiskScan && only.IsMetadataOnly && only.SizeKnown);
            Assert.Equal("document", only.ArtifactKind);
            Assert.Null(only.Sha256Prefix);
            string payload = Payload(sample);
            Assert.DoesNotContain("personal", payload, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("confidential", payload, StringComparison.OrdinalIgnoreCase);
            using JsonDocument document = JsonDocument.Parse(payload.Split('\n')[1]);
            Assert.True(document.RootElement.GetProperty("artifacts")[0].GetProperty("from_disk_scan").GetBoolean());

            reopened.MergeOfflineArtifacts(Id, new OfflineDiffResult([]));
            Assert.Empty(NeroArtifactSample.FromSummary(reopened.GetSummary(Id, false, true, false, forAdvisor: true)).Items);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void BoundedMetadataPreservesDistinctOperationsWithoutTreatingMissingSizeAsAnEmptyFile()
    {
        TelemetryFileEvent first = File(1, @"C:\items\test.pdf.exe", 0);
        NeroArtifactSample small = NeroArtifactSample.Create(
            [first, first, first with { Sequence = 2, Action = "Modified" }], 2, false);
        Assert.False(small.IsIncomplete);
        Assert.Equal(2, small.Items.Count);
        Assert.All(small.Items, static item =>
        {
            Assert.False(item.SizeKnown);
            Assert.Equal("executable", item.ArtifactKind);
            Assert.Null(item.ShannonEntropy);
        });

        List<TelemetryFileEvent> events = [first with { Source = TelemetrySource.UserApiHook },
            first with { Path = @"C:\personal.exe:stream" }, first with { Action = "MemoryCapture" }];
        for (int i = 0; i < 100; i++)
        {
            events.Add(first with { Sequence = 3 + i });
        }

        NeroArtifactSample truncated = NeroArtifactSample.Create(events, events.Count, false);
        Assert.Equal(NeroReportEngine.MaxArtifactsInPrompt, truncated.Items.Count);
        Assert.True(truncated.IsIncomplete);
        Assert.True(NeroArtifactSample.Create([], 0, true).IsIncomplete);
        Assert.Empty(NeroArtifactSample.Create(events.GetRange(0, 3), 3, false).Items);
        Assert.DoesNotContain("stream", Payload(truncated), StringComparison.Ordinal);
    }

    [Fact]
    public void FinalDiskProfileSurvivesReopenAndIsReplacedWithoutSendingNamesOrBytes()
    {
        string root = Directory.CreateTempSubdirectory().FullName;
        try
        {
            string active = Path.Combine(root, "active");
            string documents = Directory.CreateDirectory(Path.Combine(active, "Users", "Pat", "Documents")).FullName;
            string before = Directory.CreateDirectory(Path.Combine(root, "before")).FullName;
            byte[] bytes = new byte[8192];
            "%PDF-1.7 hidden-content-marker"u8.CopyTo(bytes);
            System.IO.File.WriteAllBytes(Path.Combine(documents, "private-file.docx"), bytes);
            var diff = VhdxOfflineDiffer.DiffDirectories(before, active, DateTimeOffset.UnixEpoch,
                TestContext.Current.CancellationToken);
            var row = Assert.Single(diff.Files);
            Assert.Equal("pdf", row.OfflineProfile?.PrefixKind);
            string dbPath = Path.Combine(root, "advisor.db");
            const string Id = "sample";
            using (var db = new SandboxTelemetryDatabase(Id, Id, dbPath))
            {
                db.PreparePollCursor(Id, Guid.NewGuid());
                db.MergeOfflineArtifacts(Id, diff);
            }

            using var reopened = new SandboxTelemetryDatabase(Id, Id, dbPath);
            var sample = NeroArtifactSample.FromSummary(reopened.GetSummary(Id, false, true, false, forAdvisor: true));
            NeroArtifactHighlight item = Assert.Single(sample.Items);
            Assert.Equal("pdf", item.ObservedPrefix);
            Assert.InRange(item.ShannonEntropy!.Value, 0, 0.1);
            string text = Payload(sample);
            Assert.Contains("observed_prefix", text, StringComparison.Ordinal);
            Assert.DoesNotContain("private-file", text, StringComparison.Ordinal);
            Assert.DoesNotContain("hidden-content-marker", text, StringComparison.Ordinal);
            Assert.DoesNotContain(row.Sha256!, text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("injected", Payload(new NeroArtifactSample(
                [item with { ObservedPrefix = "injected" }], false)), StringComparison.Ordinal);
            reopened.MergeOfflineArtifacts(Id, new OfflineDiffResult([row with { OfflineProfile = null }]));
            var refreshed = NeroArtifactSample.FromSummary(reopened.GetSummary(Id, false, true, false, forAdvisor: true));
            Assert.Null(Assert.Single(refreshed.Items).ObservedPrefix);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void AdvisorReadsLastCommittedDiskSampleWhileWriterIsBusy()
    {
        const string Id = "large-scan";
        string root = Directory.CreateTempSubdirectory().FullName;
        try
        {
            using var db = new SandboxTelemetryDatabase(Id, Id, Path.Combine(root, "test.db"));
            Guid runtime = Guid.NewGuid();
            db.PreparePollCursor(Id, runtime);
            var rows = Enumerable.Range(1, 48).Select(i => File(i, $@"C:\data\file-{i}.pdf", 8192)).ToArray();
            db.MergeGuestBatch(Id, new GuestTelemetryBatch(30, [], rows[..30], [], []), runtime);
            db.MergeOfflineArtifacts(Id, new OfflineDiffResult(rows.Select(f => f with
            {
                Source = TelemetrySource.DiskDiff,
                OfflineProfile = new OfflineFileProfile("pdf", 4.5),
            }).ToArray()));

            var writer = Assert.IsType<Microsoft.Data.Sqlite.SqliteConnection>(
                typeof(SandboxTelemetryDatabase).GetField("_connection",
                    System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!.GetValue(db));
            using var tx = writer.BeginTransaction();
            var summary = db.GetSummary(Id, false, true, false, forAdvisor: true);
            var disk = summary.GraphFiles.Where(f => f.Source == TelemetrySource.DiskDiff).ToArray();
            Assert.Equal(NeroReportEngine.MaxArtifactsInPrompt / 2, disk.Length);
            Assert.All(disk, f => Assert.Equal("pdf", f.OfflineProfile?.PrefixKind));
            Assert.Contains(disk, f => f.Path.EndsWith("file-48.pdf", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    private static TelemetryFileEvent File(long sequence, string path, int size,
        TelemetrySource source = TelemetrySource.LiveKernel) =>
        new(sequence, DateTimeOffset.UnixEpoch.AddDays(21000), "Created", path, null, 0, size,
            new string('b', 64), Source: source);

    private static string Payload(NeroArtifactSample sample) =>
        NeroReportEngine.BuildRedactedTelemetryPayload(new("test", "Test", 1, DetectionReportKind.Final,
            "en-US", true, 100, 100, 0, DetectionVerdict.Safe, 100, 5, false, null, [], [],
            new(100, 100, 0, 5, 1, sample.Items.Count, 0, 0, 0, 0, 0, true, false), [], [],
            ArtifactHighlights: sample.Items, ArtifactSampleIncomplete: sample.IsIncomplete));
}
