using Sandvisor.Analysis;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorReviewEdgeTests
{
    [Fact]
    public async Task DifferentInspectionLimitsCannotProveAFileChangedAsync()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        byte[] contents = new byte[512];
        using var original = new MemoryStream(contents);
        ArtifactStreamSummary baseline = await ArtifactStreamAnalyzer.AnalyzeAsync(
            "original", original, new ArtifactStreamOptions(64), cancellationToken: token);

        foreach (int limit in new[] { 128, contents.Length })
        {
            using var current = new MemoryStream(contents);
            ArtifactStreamSummary result = await ArtifactStreamAnalyzer.AnalyzeAsync(
                "current", current, new ArtifactStreamOptions(limit), baseline, token);
            Assert.NotNull(result.BaselineComparison);
            Assert.True(result.BaselineComparison.ComparisonIncomplete);
            Assert.Null(result.BaselineComparison.ContentChanged);
        }

        using var longer = new MemoryStream(new byte[513]);
        ArtifactStreamSummary resized = await ArtifactStreamAnalyzer.AnalyzeAsync(
            "resized", longer, new ArtifactStreamOptions(128), baseline, token);
        Assert.True(resized.BaselineComparison?.ContentChanged);
    }

    [Fact]
    public async Task ScoringRejectsRecentRetiredEpochsAfterHistoryRollsOverAsync()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        var engine = new ExperimentalBehaviorScoringEngine();
        Guid run = Guid.NewGuid();
        Guid[] epochs = Enumerable.Range(0, 66).Select(static _ => Guid.NewGuid()).ToArray();
        ObservationSlice Slice(int epoch, int index) =>
            new(run, epochs[epoch], index, DateTimeOffset.UnixEpoch.AddSeconds(epoch + index),
                false, 1, 0, 0, 0, 0, 0, []);

        for (int i = 0; i < epochs.Length; i++)
        {
            ScoringUpdate update = await engine.ObserveAsync(Slice(i, 1), token);
            Assert.Equal(SliceIngestionDisposition.Accepted, update.Disposition);
        }

        // At transition 65, only the oldest of the retired epochs should have aged out.
        foreach (int retired in new[] { 1, 63, 64 })
        {
            ScoringUpdate replay = await engine.ObserveAsync(Slice(retired, 2), token);
            Assert.Equal(SliceIngestionDisposition.OutOfOrderRejected, replay.Disposition);
            Assert.Equal(epochs[^1], replay.Snapshot.CurrentEpoch);
            Assert.Equal(epochs.Length, replay.Snapshot.Overall.TotalObservedSlices);
        }
    }
}
