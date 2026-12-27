using System.IO.Compression;
using System.Text.Json;
using Sandvisor.Analysis;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorIntegrationTests
{
    private static readonly DateTimeOffset s_start = DateTimeOffset.UnixEpoch.AddDays(20_000);
    private static readonly TelemetryProcessRecord s_process = new(
        51, 0, "xcopy.exe", null, "private-argument", s_start, ProcessStartKey: 501);
    private static readonly DetectionProfile s_profile = new(
        [DetectionProfile.Bundle("community", true), DetectionProfile.Bundle("system", true),
         DetectionProfile.Bundle("monitoring", true)])
    {
        CaptureBehaviorSlices = true,
        CaptureFileReads = true,
    };

    private static OpenRuleRun NewRun() => new(s_profile, Guid.NewGuid(), "agent", null, null, 0);

    private static ObservationWindow FirstPage(OpenRuleRun run)
    {
        TelemetryApiEvent hook = new(1, s_start.AddSeconds(1), 10, "test", "Example", null,
            "private-argument", null, "xcopy.exe", 51, ProcessStartKey: 501);
        var batch = new GuestTelemetryBatch(1, [s_process], [], [], [], ApiEvents: [hook]);
        Assert.True(run.Observe(batch, 0, false, null));
        run.Observe(batch, 1, false, null);
        ObservationWindow window = Assert.IsType<ObservationWindow>(run.Snapshot().Window);
        ObservationSlice first = Assert.Single(window.Slices);
        Assert.False(first.Partial);
        Assert.Equal(1, first.ProcessStarts);
        Assert.Equal(1, first.ApiCalls);
        Assert.Contains(first.Signals, item => item.Code == "Behmon.A.filecopy.launch");
        Assert.DoesNotContain("private-argument", JsonSerializer.Serialize(window), StringComparison.Ordinal);
        return window;
    }

    [Fact]
    public async Task ClickFreezesThePrefixAndLaterEvidenceFeedsRadarAndPostmortem()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        var session = new InspectorSession(new() { Mode = ExperimentalScoringMode.ExperimentalFeatureBaseline });
        var run = NewRun();
        var first = FirstPage(run);
        await session.UpdateAsync(first, token);
        InspectorSnapshot clicked = session.Snapshot();
        var change = new TelemetryRegistryEvent(2, s_start.AddSeconds(2), "SetValue",
            @"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "Demo",
            "private-content", "xcopy.exe", 51, ProcessStartKey: 501);
        run.Observe(new(2, [s_process], [], [change], []), 1, false, new Dictionary<long, long> { [2] = 55 });
        ObservationWindow window = Assert.IsType<ObservationWindow>(run.Snapshot().Window);
        Assert.Equal(0, window.Slices[^1].ProcessStarts);
        await session.UpdateAsync(window, token);
        var scores = await session.UpdateAsync(window, token);
        Assert.NotNull(scores);
        Assert.Equal(2, scores.Points.Count);
        Assert.Equal(2, scores.Overall.TotalObservedSlices);
        Assert.True(scores.Latest?.Score > scores.Points[0].Score);
        Assert.Equal(scores.Latest.Score, scores.Overall.PeakScore);
        Assert.Equal(1, clicked.ThroughIndex);
        var interim = await clicked.AnalyzeNowAsync(token);
        Assert.Equal(1, interim.AnalyzedSliceCount);
        Assert.Empty(interim.TechniqueIds);
        Assert.Contains(interim.EvidenceLinks, link => link.Kind == AdvisorEvidenceKind.IntervalCounts
            && link.SliceIndex == 1 && link.Summary.Contains("1 API", StringComparison.Ordinal));
        var result = session.Snapshot();
        CategoryPredictionReport categories = result.PredictCategories(token);
        Assert.Equal(12, categories.RunSummary.Axes.Count);
        Assert.Equal(2, categories.Slices.Count);
        Assert.Contains(categories.RunSummary.Axes, axis => axis.Axis == BehaviorCategoryAxis.Backdoor
            && axis.Evidence.Any(item => item.RuleCode == "Behmon.B.autostart.policy"));

        using var zip = MakeArchive("files/001_private-content.artifact");
        var report = await result.AnalyzeArchiveAsync(result.Run, result.Epoch, zip, Metrics, token);
        Assert.Equal(AdvisorMode.Postmortem, report.Mode);
        Assert.Equal(2, report.AnalyzedSliceCount);
        Assert.Contains("T1547.001", report.TechniqueIds);
        Assert.Contains(report.EvidenceLinks, item => item.Kind == AdvisorEvidenceKind.ArtifactStream);
        Assert.Contains(report.EvidenceLinks, item => item.Kind == AdvisorEvidenceKind.ExperimentalScore);
        Assert.DoesNotContain("private-content", JsonSerializer.Serialize(report), StringComparison.Ordinal);
        Assert.Equal(AdvisorReportSource.DeterministicFallback, report.Source);
    }

    [Fact]
    public async Task RejectsUnrelatedRunsConflictingPollsAndUnexpectedArchiveEntries()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        var session = new InspectorSession();
        var window = FirstPage(NewRun());
        await session.UpdateAsync(window, token);
        Assert.False((window with { Slices = [null!] }).IsValid());
        await Assert.ThrowsAsync<ArgumentException>(() => session.UpdateAsync(FirstPage(NewRun()), token));
        var conflict = window with { Slices = [window.Slices[0] with { ApiCalls = 22 }] };
        await Assert.ThrowsAsync<ArgumentException>(() => session.UpdateAsync(conflict, token));
        var result = session.Snapshot();
        Assert.Equal(ExperimentalScoringMode.Disabled, result.Scores?.Mode);
        using var zip = MakeArchive("files/001_../other.artifact");
        await Assert.ThrowsAsync<ArgumentException>(() =>
            result.AnalyzeArchiveAsync(Guid.NewGuid(), result.Epoch, zip, Metrics, token));
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            result.AnalyzeArchiveAsync(result.Run, result.Epoch, zip, Metrics, token));
        Assert.True(zip.CanRead);
    }

    [Fact]
    public async Task LateJoinMarksMissingHistoryAndRetainsTheLastIntervals()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        var run = NewRun();
        FirstPage(run);
        for (int i = 2; i <= 52; i++)
        {
            TelemetryApiEvent api = new(i, s_start.AddSeconds(i), 1, "test", "Example", null,
                null, null, "xcopy.exe", 51, ProcessStartKey: 501);
            run.Observe(new(i, [s_process], [], [], [], ApiEvents: [api]), i - 1, false, null);
        }
        var window = Assert.IsType<ObservationWindow>(run.Snapshot().Window);
        Assert.True(window.Truncated);
        Assert.Equal(ObservationWindow.Capacity, window.Slices.Count);
        var session = new InspectorSession(new() { Mode = ExperimentalScoringMode.LocalModel });
        var scores = await session.UpdateAsync(window, token);
        Assert.Equal(ScoringOutcome.Unavailable, scores?.Latest?.Outcome);
        Assert.Null(scores?.Latest?.Score);
        var final = session.Snapshot();
        Assert.Equal(52, final.ThroughIndex);
        Assert.True((await final.AnalyzePostmortemAsync(cancellationToken: token)).PartialCoverage);
    }

    private static FinalArtifactMetrics Metrics => new(1, 0, 0, 0, 1, 0, 1, false);

    private static MemoryStream MakeArchive(string name)
    {
        var buffer = new MemoryStream();
        using (var archive = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            archive.CreateEntry("manifest.txt");
            using var payload = archive.CreateEntry(name).Open();
            payload.Write("private-content"u8);
        }
        buffer.Position = 0;
        return buffer;
    }
}
