using System.Text.Json;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class OfflineArtifactComparisonTests : IAsyncDisposable
{
    private const string Id = "disk-comparison";
    private readonly string _root = Directory.CreateTempSubdirectory().FullName;

    private string Template => Path.Combine(_root, "template");
    private string Active => Path.Combine(_root, "active");

    public ValueTask DisposeAsync()
    {
        Directory.Delete(_root, recursive: true);
        return ValueTask.CompletedTask;
    }

    [Fact]
    public void BoundComparisonSurvivesLiveOverlapAndReopenUntilScanReplacement()
    {
        byte[] original = new byte[4096];
        "%PDF-1.7 private-content-marker"u8.CopyTo(original);
        byte[] final = new byte[8192];
        for (int i = 0; i < final.Length; i++)
        {
            final[i] = (byte)(i % 256);
        }

        const string Name = "private-expenses.pdf";
        WriteDocument(Template, Name, original);
        WriteDocument(Active, Name, final);
        for (int i = 0; i < 25; i++)
        {
            WriteDocument(Active, $"background-{i}.tmp", "background"u8);
        }

        OfflineDiffResult diff = Scan();
        TelemetryFileEvent changed = Assert.Single(diff.Files, f => f.Action == "Modified");
        Assert.Equal("pdf", changed.OfflineProfile?.OriginalPrefixKind);
        string dbPath = Path.Combine(_root, "telemetry.db");
        using (var db = new SandboxTelemetryDatabase(Id, Id, dbPath))
        {
            Guid runtime = Guid.NewGuid();
            db.PreparePollCursor(Id, runtime);
            var live = new TelemetryFileEvent(1, DateTimeOffset.UtcNow, "Created", changed.Path, "app.exe", 14, 50);
            db.MergeGuestBatch(Id, new GuestTelemetryBatch(1, [], [live], [], []), runtime);
            // Force the change below the limit if the query only looks at the last twelve files.
            db.MergeOfflineArtifacts(Id, diff with { Files = diff.Files.OrderByDescending(f => f.Action == "Modified").ToArray() });
        }

        using var reopened = new SandboxTelemetryDatabase(Id, Id, dbPath);
        NeroArtifactSample sample = ReadSample(reopened);
        Assert.True(sample.IsIncomplete);
        NeroArtifactHighlight pair = Assert.Single(sample.Items, f => f.MatchesTemplateHash == false);
        Assert.Equal("Modified", pair.InitialAction);
        string payload = Payload(sample.Items);
        Assert.DoesNotContain("private-", payload, StringComparison.Ordinal);
        Assert.DoesNotContain("Demo", payload, StringComparison.Ordinal);
        Assert.DoesNotContain(changed.OfflineProfile!.OriginalSha256!, payload, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(changed.Sha256!, payload, StringComparison.OrdinalIgnoreCase);
        using JsonDocument parsed = JsonDocument.Parse(payload.Split('\n')[1]);
        JsonElement wire = Assert.Single(parsed.RootElement.GetProperty("artifacts").EnumerateArray(),
            entry => entry.GetProperty("template_comparison").GetString() == "different");
        Assert.Equal("pdf", wire.GetProperty("original_prefix").GetString());
        Assert.Equal("unrecognized", wire.GetProperty("observed_prefix").GetString());
        Assert.Equal(original.Length, wire.GetProperty("original_size_bytes").GetInt32());
        Assert.Equal(final.Length, wire.GetProperty("size_bytes").GetInt32());
        Assert.InRange(wire.GetProperty("entropy_delta").GetDouble(), 7.8, 8.0);
        Assert.DoesNotContain("injected", Payload([pair with { OriginalPrefix = "injected" }]), StringComparison.Ordinal);

        reopened.MergeOfflineArtifacts(Id, new OfflineDiffResult([changed with { OfflineProfile = null }]));
        NeroArtifactHighlight observed = Assert.Single(ReadSample(reopened).Items, f => f.IsFromDiskScan);
        Assert.Equal("Observed", observed.InitialAction);
        Assert.Null(observed.MatchesTemplateHash);
        Assert.False(observed.SizeKnown);
    }

    [Fact]
    public void MetadataOnlyChangeAndShortDifferentFileKeepDistinctEvidence()
    {
        const string Name = "touched.pdf";
        WriteDocument(Template, Name, "%PDF-1.7"u8);
        string touched = WriteDocument(Active, Name, "%PDF-1.7"u8);
        File.SetLastWriteTimeUtc(touched, DateTime.UtcNow.AddHours(-1));
        WriteDocument(Template, "small.docx", "PK\u0003\u0004example"u8);
        WriteDocument(Active, "small.docx", "new short replacement"u8);
        NeroArtifactSample sample = NeroArtifactSample.Create(Scan().Files, 2, false);
        Assert.Equal(2, sample.Items.Count);
        using JsonDocument parsed = JsonDocument.Parse(Payload(sample.Items).Split('\n')[1]);
        JsonElement items = parsed.RootElement.GetProperty("artifacts");
        Assert.Contains(items.EnumerateArray(), f => f.GetProperty("template_comparison").GetString() == "same_hash");
        JsonElement different = Assert.Single(items.EnumerateArray(),
            f => f.GetProperty("template_comparison").GetString() == "different");
        Assert.Equal("zip", different.GetProperty("original_prefix").GetString());
        Assert.False(different.TryGetProperty("entropy_delta", out _));
    }

    [Fact]
    public void MatchingMetadataReportsOnlyTheFullyVerifiedContentChange()
    {
        DateTime stamp = DateTime.UnixEpoch.AddDays(21_000);
        foreach (string name in new[] { "changed.pdf", "same.pdf", "locked.pdf" })
        {
            string original = WriteDocument(Template, name, "%PDF-1.7"u8);
            string final = WriteDocument(Active, name, name == "same.pdf" ? "%PDF-1.7"u8 : "replaced"u8);
            File.SetLastWriteTimeUtc(original, stamp);
            File.SetLastWriteTimeUtc(final, stamp);
        }

        using FileStream locked = File.Open(Path.Combine(Active, "Users", "Demo", "Documents", "locked.pdf"),
            FileMode.Open, FileAccess.Read, FileShare.None);
        OfflineDiffResult scan = Scan();
        TelemetryFileEvent changed = Assert.Single(scan.Files);
        Assert.EndsWith(@"Documents\changed.pdf", changed.Path, StringComparison.Ordinal);
        Assert.Equal("Modified", changed.Action);
        Assert.Equal("pdf", changed.OfflineProfile?.OriginalPrefixKind);
        Assert.Equal("unrecognized", changed.OfflineProfile?.PrefixKind);
        Assert.False(Assert.Single(NeroArtifactSample.Create(scan.Files, 1, false).Items).MatchesTemplateHash);
        Assert.Single(scan.FileEntropiesByPath!);
    }

    [Fact]
    public void EarlierLargeDownloadsCannotExhaustTheComparisonBudgetBeforeUserFolders()
    {
        string downloads = Directory.CreateDirectory(Path.Combine(Template, "Users", "Aaron", "Downloads")).FullName;
        string activeDownloads = Directory.CreateDirectory(Path.Combine(Active, "Users", "Aaron", "Downloads")).FullName;
        for (int i = 0; i < 4; i++)
        {
            string name = $"download-{i}.bin";
            using FileStream large = File.Create(Path.Combine(downloads, name));
            large.SetLength(VhdxOfflineDiffer.MaxTemplateProfileBytes);
            File.WriteAllBytes(Path.Combine(activeDownloads, name), "new bytes"u8);
        }

        foreach (string folder in new[] { "Desktop", "Documents", "Pictures" })
        {
            string before = Directory.CreateDirectory(Path.Combine(Template, "Users", "Demo", folder)).FullName;
            string after = Directory.CreateDirectory(Path.Combine(Active, "Users", "Demo", folder)).FullName;
            File.WriteAllBytes(Path.Combine(before, "file.pdf"), "%PDF-1.7"u8);
            File.WriteAllBytes(Path.Combine(after, "file.pdf"), "changed bytes"u8);
        }

        OfflineDiffResult scan = Scan();
        Assert.Equal(7, scan.Files.Count);
        Assert.Equal(3, scan.Files.Count(f => f.OfflineProfile?.OriginalPrefixKind == "pdf"));
        Assert.Single(scan.Files, f => f.OfflineProfile?.OriginalSha256 is null);
        Assert.All(scan.Files, file => Assert.NotNull(file.OfflineProfile));
    }

    [Fact]
    public void CopiedInOverrideOversizedOriginalAndParentJunctionCannotSupplyOriginalEvidence()
    {
        string outside = Directory.CreateDirectory(Path.Combine(_root, "outside")).FullName;
        File.WriteAllBytes(Path.Combine(outside, "escaped.pdf"), "%PDF-1.7"u8);
        WriteDocument(Template, "copied.pdf", "%PDF-1.7"u8);
        string large = WriteDocument(Template, "huge.pdf", "%PDF-1.7"u8);
        using (FileStream stream = File.OpenWrite(large))
        {
            stream.SetLength(VhdxOfflineDiffer.MaxTemplateProfileBytes + 1);
        }

        WriteDocument(Active, "copied.pdf", "modified copied file"u8);
        WriteDocument(Active, "huge.pdf", "changed large file"u8);
        WriteDocument(Active, @"nested\escaped.pdf", "inside volume"u8);
        string junction = Path.Combine(Template, "Users", "Demo", "Documents", "nested");
        TestFsHelpers.CreateNtfsJunction(junction, outside);
        try
        {
            var copied = new Dictionary<string, CopiedInBaselineEntry>(StringComparer.OrdinalIgnoreCase)
            {
                [@"C:\Users\Demo\Documents\copied.pdf"] = new(9, DateTime.UnixEpoch),
            };
            OfflineDiffResult diff = VhdxOfflineDiffer.DiffDirectories(Template, Active, DateTimeOffset.UnixEpoch,
                additionalExcludedPrefixes: null, copiedInBaselineFiles: copied, cancellationToken: TestContext.Current.CancellationToken);
            Assert.Equal(3, diff.Files.Count);
            Assert.Single(diff.Files, f => f.Action == "Created" && f.Path.EndsWith("escaped.pdf", StringComparison.Ordinal));
            NeroArtifactSample sample = NeroArtifactSample.Create(diff.Files, 3, false);
            using JsonDocument parsed = JsonDocument.Parse(Payload(sample.Items).Split('\n')[1]);
            Assert.All(parsed.RootElement.GetProperty("artifacts").EnumerateArray(), item =>
            {
                Assert.Equal("unavailable", item.GetProperty("template_comparison").GetString());
                Assert.False(item.TryGetProperty("original_prefix", out _));
                Assert.False(item.TryGetProperty("entropy_delta", out _));
            });
        }
        finally
        {
            TestFsHelpers.TryDeleteJunction(junction);
        }
    }

    private static string WriteDocument(string root, string name, ReadOnlySpan<byte> contents)
    {
        string path = Path.Combine(root, "Users", "Demo", "Documents", name);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, contents);
        return path;
    }

    private OfflineDiffResult Scan() => VhdxOfflineDiffer.DiffDirectories(
        Template, Active, DateTimeOffset.UnixEpoch, TestContext.Current.CancellationToken);

    private static NeroArtifactSample ReadSample(SandboxTelemetryDatabase db) =>
        NeroArtifactSample.FromSummary(db.GetSummary(Id, false, true, false, forAdvisor: true));

    private static string Payload(IReadOnlyList<NeroArtifactHighlight> items) =>
        NeroReportEngine.BuildRedactedTelemetryPayload(new(Id, Id, 1, DetectionReportKind.Final,
            "en-US", true, 100, 100, 0, DetectionVerdict.Safe, 100, 5, false, null, [], [],
            new(100, 100, 0, 5, 1, items.Count, 0, 0, 0, 0, 0, true, false), [], [],
            ArtifactHighlights: items));
}
