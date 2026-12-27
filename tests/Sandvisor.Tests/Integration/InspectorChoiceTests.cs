using Sandvisor.Analysis;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorChoiceTests
{
    private static readonly Guid s_run = Guid.NewGuid();
    private static readonly Guid s_epoch = Guid.NewGuid();

    private static ObservationSlice Slice(int index, int ms, params BehaviorSignal[] signals) =>
        new(s_run, s_epoch, index, DateTimeOffset.UnixEpoch.AddMilliseconds(ms), false, 1, 2, 3, 4, 5, 6, signals)
        { ApiCalls = 7 };

    private static InspectorSession Inspector(LocalChoiceScorer scorer) =>
        new(new ExperimentalScoringOptions { Mode = ExperimentalScoringMode.LocalModel, MaxContextSlices = 32 }, scorer);

    [Fact]
    public async Task LowercaseRegistryOperationsKeepReviewedHints()
    {
        string? text = null;
        var inspector = Inspector(new("test-model", (prompt, _) =>
        {
            text = prompt;
            return ValueTask.FromResult<BehaviorScoreWeights?>(new(0.1, 0.2, 0.7));
        }));
        var row = Slice(1, 110,
            new("ref1", "actor", "Behmon.B.authentication.registration", "registry.createkey", 1, true, []),
            new("ref2", "actor", "Behmon.C.etwsettings.key-removed", "registry.deletekey", 1, true, []));
        await inspector.UpdateAsync(new(1, false, [row]), TestContext.Current.CancellationToken);
        Assert.Contains("authentication package registration", text, StringComparison.Ordinal);
        Assert.Contains("monitoring configuration disable request", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task OnlyApprovedHintsAndAlertCountsReachTheModel()
    {
        string? text = null;
        var inspector = Inspector(new("test-model", (prompt, _) =>
        {
            text = prompt;
            return ValueTask.FromResult<BehaviorScoreWeights?>(new(0.1, 0.2, 0.7));
        }));
        ObservationSlice second = Slice(2, 967,
            new("private1", "actor", "Behmon.C.renameburst.distinct", "file.rename", 1, true, ["T1486"]),
            new("private2", "actor", "Behmon.B.startupscript.staged", "file.write", 1, true, []),
            new("private3", "actor", "suricata:1:2043210:1", "network.alert", 3, true, []),
            new("private4", "actor", "ET.private", "network.alert", 2, false, []),
            new("private5", "actor", "suricata:bad", "network.alert", 10, true, []),
            new("private6", "actor", "ET.private", "file.write", 10, true, []),
            new("private7", "actor", "unreviewed.private", "private.kind", 1, true, []));
        var snapshot = await inspector.UpdateAsync(new(1, false, [Slice(1, 110), second]), TestContext.Current.CancellationToken);
        Assert.Equal(ScoringOutcome.Insufficient, snapshot?.Latest?.Outcome);
        Assert.Equal(ScoringBackendKind.LocalModel, snapshot?.BackendKind);
        Assert.NotNull(text);
        Assert.Contains("\n? 1 2 3 4 5 6 7 0 0", text, StringComparison.Ordinal);
        Assert.Contains("\n857 1 2 3 4 5 6 7 0 5 | document rename burst", text, StringComparison.Ordinal);
        foreach (string token in new[] { "private", "actor", "2043210", "T1486", "Behmon", "logon", s_run.ToString() })
        {
            Assert.DoesNotContain(token, text, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task ResetAndEvidenceLossAreExplicit()
    {
        string? text = null;
        var inspector = Inspector(new("test-model", (prompt, _) =>
        {
            text = prompt;
            return ValueTask.FromResult<BehaviorScoreWeights?>(default(BehaviorScoreWeights));
        }));
        var result = await inspector.UpdateAsync(new(1, true, [Slice(4, 1000) with { Partial = true }]),
            TestContext.Current.CancellationToken);
        Assert.Equal(ScoringOutcome.Unavailable, result?.Latest?.Outcome);
        Assert.NotNull(text);
        Assert.Contains("Context reset", text, StringComparison.Ordinal);
        Assert.Contains("Evidence loss", text, StringComparison.Ordinal);
        Assert.Contains("Choose C", text, StringComparison.Ordinal);
        Assert.Contains("\n? 1 2 3 4 5 6 7 1 0", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LargeWindowsKeepLatestRowsAndBoundAsciiOutput()
    {
        string? text = null;
        var inspector = Inspector(new("test-model", (prompt, _) =>
        {
            text = prompt;
            return ValueTask.FromResult<BehaviorScoreWeights?>(new(0.1, 0.8, 0.1));
        }));
        ObservationSlice[] slices = Enumerable.Range(1, 32).Select(i => Slice(i, i * 100,
            new($"ref{i}a", "a", "Behmon.B.startupscript.staged", "registry.set", 1, true, []),
            new($"ref{i}b", "a", "Behmon.C.renameburst.documents", "file.rename", 1, true, []),
            new($"ref{i}c", "a", "Behmon.C.renameburst.distinct", "file.rename", 1, true, []),
            new($"ref{i}d", "a", "Behmon.C.taskfiles.write", "file.write", 1, false, []))
            with { ProcessStarts = i, Partial = i == 1 }).ToArray();
        var result = await inspector.UpdateAsync(new(1, false, slices), TestContext.Current.CancellationToken);
        Assert.Equal(80, result?.Latest?.Score);
        Assert.NotNull(text);
        Assert.InRange(text.Length, 1, LocalChoiceScorer.MaxPromptBytes);
        Assert.All(text, value => Assert.True(value is '\n' or >= ' ' and <= '~'));
        Assert.Contains("Earlier rows omitted: 24", text, StringComparison.Ordinal);
        Assert.Contains("Evidence loss", text, StringComparison.Ordinal);
        Assert.Contains("\n100 32 2 3 4 5 6 7 0 0 | script staged for logon, document rename burst, task file write",
            text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task UnsupportedConflictingOrCancelledInputsCannotReachInference()
    {
        var row = new TemporalSliceFeatures(1, 0, false, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, []);
        var input = new TemporalScoringInput(1, s_run, s_epoch, 1, DateTimeOffset.UnixEpoch, false, false, row, [row]);
        var scorer = new LocalChoiceScorer("fixture", (_, _) => throw new InvalidOperationException());
        var token = TestContext.Current.CancellationToken;
        Assert.Null(await scorer.ScoreAsync(input with { ContractVersion = 0 }, token));
        Assert.Null(await scorer.ScoreAsync(input with { CurrentSlice = row with { ProcessStarts = 2 } }, token));
        Assert.Null(await scorer.ScoreAsync(input with { ContiguousWindow = [row with { DeltaMillisecondsFromPrevious = -1 }] }, token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => scorer.ScoreAsync(input, new CancellationToken(canceled: true)).AsTask());
    }
}
