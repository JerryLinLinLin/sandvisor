using System.Text.Json;
using Sandvisor.Analysis;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorScoringTests
{
    private static readonly DateTimeOffset s_baseTime = new(2026, 12, 26, 12, 0, 0, TimeSpan.Zero);

    private static ObservationSlice MakeSlice(
        Guid run, Guid epoch, int index, int offsetSeconds = 0, bool partial = false,
        int processStarts = 1, int fileReads = 2, int fileWrites = 1, int renames = 0,
        int registryChanges = 0, int connections = 0, IReadOnlyList<BehaviorSignal>? signals = null) =>
        new(run, epoch, index, s_baseTime.AddSeconds(offsetSeconds == 0 ? index * 2 : offsetSeconds),
            partial, processStarts, fileReads, fileWrites, renames, registryChanges, connections, signals ?? []);

    private static BehaviorSignal MakeSignal(
        string reference, string actor = "actor-0001", string code = "Behmon.A.startup.write",
        string kind = "registry.set", int count = 1, bool suspicious = true, IReadOnlyList<string>? techniques = null) =>
        new(reference, actor, code, kind, count, suspicious, techniques ?? ["T1547.001"]);

    [Fact]
    public async Task EngineIsDisabledByDefaultAndDoesNotInvokeInjectedModel()
    {
        var model = new DelegateLocalScorer((_, _) => ValueTask.FromResult<LocalModelWeightOutput?>(new(0.1, 0.8, 0.1)));
        var engine = new ExperimentalBehaviorScoringEngine(localModel: model);

        ScoringUpdate update = await engine.ObserveAsync(
            MakeSlice(Guid.NewGuid(), Guid.NewGuid(), 1), TestContext.Current.CancellationToken);

        Assert.Equal(ExperimentalScoringMode.Disabled, engine.Mode);
        Assert.Equal(0, model.CallCount);
        Assert.Equal(SliceIngestionDisposition.Accepted, update.Disposition);
        Assert.Equal(ScoringOutcome.Disabled, update.Point!.Outcome);
        Assert.Equal(ScoringBackendKind.None, update.Point.BackendKind);
        Assert.Null(update.Point.Score);
        Assert.Null(update.Point.Weights);
        Assert.False(update.Point.IsGap);
        Assert.Equal(OverallScoringAssessment.Disabled, update.Snapshot.Overall.Assessment);
        Assert.False(update.Snapshot.IsCalibratedProbability);
        Assert.Null(update.Snapshot.Peak);
        Assert.Null(update.Snapshot.LatestScored);
    }

    [Fact]
    public async Task LocalModelScoresLiveProgressionPreservesPeakEvidenceAndSeparateOverallSummary()
    {
        var observedWindows = new List<int>();
        var model = new DelegateLocalScorer((input, _) =>
        {
            observedWindows.Add(input.ContiguousWindow.Count);
            return ValueTask.FromResult<LocalModelWeightOutput?>(input.CurrentSliceIndex switch
            {
                1 => new(0.84, 0.09, 0.07),
                2 => new(0.08, 0.815, 0.105), // 100 * 0.815 = 82 (not probability)
                _ => new(0.88, 0.05, 0.07),
            });
        });

        var engine = new ExperimentalBehaviorScoringEngine(
            new ExperimentalScoringOptions { Mode = ExperimentalScoringMode.LocalModel, MaxContextSlices = 4 },
            model);
        Guid run = Guid.NewGuid();
        Guid epoch = Guid.NewGuid();

        BehaviorSignal peakSig = MakeSignal("sig-peak-1", "actor-a2", "Behmon.B.runkey.set", "registry.set", 2, true, ["T1547.001"]);
        BehaviorSignal infoSig = MakeSignal("sig-info-1", "actor-a1", "Behmon.A.process.launch", "process.start", 1, false, []);

        ScoringUpdate u1 = await engine.ObserveAsync(MakeSlice(run, epoch, 1, offsetSeconds: 2), TestContext.Current.CancellationToken);
        ScoringUpdate u2 = await engine.ObserveAsync(
            MakeSlice(run, epoch, 2, offsetSeconds: 5, registryChanges: 2, signals: [infoSig, peakSig]),
            TestContext.Current.CancellationToken);
        ScoringUpdate u3 = await engine.ObserveAsync(MakeSlice(run, epoch, 3, offsetSeconds: 9), TestContext.Current.CancellationToken);

        Assert.Equal([1, 2, 3], observedWindows);
        Assert.Equal(9, u1.Point!.Score);
        Assert.Equal(82, u2.Point!.Score);
        Assert.Equal(5, u3.Point!.Score);

        ScoringRunSnapshot snap = u3.Snapshot;
        Assert.Equal(ExperimentalScoringOptions.CurrentContractVersion, snap.ContractVersion);
        Assert.Equal(ScoringBackendKind.LocalModel, snap.BackendKind);
        Assert.Equal(3, snap.Latest!.SliceIndex);
        Assert.Equal(2, snap.Peak!.SliceIndex);
        Assert.Equal(82, snap.Peak.Score);
        Assert.Equal(s_baseTime.AddSeconds(5), snap.Peak.EndUtc);
        Assert.Equal("sig-peak-1", snap.Peak.EvidenceLinks[0].Reference);
        Assert.Equal(OverallScoringAssessment.ElevatedAttention, snap.Overall.Assessment);
        Assert.Equal(3, snap.Overall.ScoredSliceCount);
        Assert.Equal(5, snap.Overall.LatestScore);
        Assert.Equal(82, snap.Overall.PeakScore);
        Assert.False(snap.Overall.IsCalibratedProbability);
    }

    [Fact]
    public async Task LocalModelFailsClosedWithoutFallbackOnMissingMismatchNullInvalidOrThrowingModel()
    {
        Guid run = Guid.NewGuid();
        Guid epoch = Guid.NewGuid();
        var options = new ExperimentalScoringOptions { Mode = ExperimentalScoringMode.LocalModel };

        // Missing model and backend mismatch both fail closed with null score (never 0, never switches to baseline).
        ScoringUpdate missing = await new ExperimentalBehaviorScoringEngine(options, localModel: null)
            .ObserveAsync(MakeSlice(run, epoch, 1), TestContext.Current.CancellationToken);
        Assert.Equal(ScoringOutcome.Unavailable, missing.Point!.Outcome);
        Assert.Equal(ScoringBackendKind.LocalModel, missing.Point.BackendKind);
        Assert.Null(missing.Point.Score);
        Assert.True(missing.Point.IsGap);
        Assert.Equal(ScoringFailureReason.ModelMissing, missing.Point.FailureReason);
        Assert.Empty(missing.Point.FeatureFactors);

        ScoringUpdate mismatch = await new ExperimentalBehaviorScoringEngine(options, new TransparentFeatureBaselineScorer())
            .ObserveAsync(MakeSlice(run, epoch, 1), TestContext.Current.CancellationToken);
        Assert.Null(mismatch.Point!.Score);
        Assert.Equal(ScoringFailureReason.ModelBackendMismatch, mismatch.Point.FailureReason);

        (Func<TemporalScoringInput, LocalModelWeightOutput?> Fn, ScoringFailureReason Reason)[] faults =
        [
            (_ => null, ScoringFailureReason.ModelReturnedNull),
            (_ => new(double.NaN, 0.5, 0.5), ScoringFailureReason.InvalidModelWeights),
            (_ => new(double.PositiveInfinity, 0.0, 0.0), ScoringFailureReason.InvalidModelWeights),
            (_ => new(-0.1, 0.6, 0.5), ScoringFailureReason.InvalidModelWeights),
            (_ => new(1.1, 0.0, 0.0), ScoringFailureReason.InvalidModelWeights),
            (_ => new(0.4, 0.4, 0.4), ScoringFailureReason.InvalidModelWeights),
            (_ => throw new InvalidOperationException("local runtime error"), ScoringFailureReason.ModelExecutionFailed),
        ];

        int step = 0;
        var faultyEngine = new ExperimentalBehaviorScoringEngine(
            options,
            new DelegateLocalScorer((input, _) => ValueTask.FromResult(faults[step++].Fn(input))));
        Guid faultyRun = Guid.NewGuid();

        for (int i = 0; i < faults.Length; i++)
        {
            ScoringUpdate u = await faultyEngine.ObserveAsync(MakeSlice(faultyRun, epoch, i + 1), TestContext.Current.CancellationToken);
            Assert.Equal(ScoringOutcome.Unavailable, u.Point!.Outcome);
            Assert.Null(u.Point.Score);
            Assert.True(u.Point.IsGap);
            Assert.Equal(faults[i].Reason, u.Point.FailureReason);
            Assert.Empty(u.Point.FeatureFactors);
        }

        ScoringRunSnapshot snap = faultyEngine.GetSnapshot(faultyRun)!;
        Assert.Equal(0, snap.Overall.ScoredSliceCount);
        Assert.Equal(faults.Length, snap.Overall.GapSliceCount);
        Assert.Equal(OverallScoringAssessment.Unavailable, snap.Overall.Assessment);
        Assert.Null(snap.Peak);
    }

    [Fact]
    public async Task CancellationAbortsCleanlyWithoutCorruptingStateAndAllowsRetry()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var engine = new ExperimentalBehaviorScoringEngine(
            new ExperimentalScoringOptions { Mode = ExperimentalScoringMode.LocalModel },
            new DelegateLocalScorer(async (input, ct) =>
            {
                if (input.CurrentSliceIndex == 2 && ct.CanBeCanceled)
                {
                    entered.TrySetResult();
                    await Task.Delay(TimeSpan.FromSeconds(10), ct);
                }

                return new LocalModelWeightOutput(0.80, 0.12, 0.08);
            }));

        Guid run = Guid.NewGuid();
        Guid epoch = Guid.NewGuid();
        await engine.ObserveAsync(MakeSlice(run, epoch, 1), TestContext.Current.CancellationToken);

        using var cts = new CancellationTokenSource();
        ValueTask<ScoringUpdate> pending = engine.ObserveAsync(MakeSlice(run, epoch, 2), cts.Token);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await pending);

        Assert.Equal(1, engine.GetSnapshot(run)!.Overall.TotalObservedSlices);

        ScoringUpdate retry = await engine.ObserveAsync(MakeSlice(run, epoch, 2), CancellationToken.None);
        Assert.Equal(SliceIngestionDisposition.Accepted, retry.Disposition);
        Assert.Equal(2, retry.Snapshot.Overall.TotalObservedSlices);
        Assert.Equal(12, retry.Point!.Score);
    }

    [Fact]
    public async Task InsufficientAbstentionsStayVisiblyDistinctFromRoutineAndGaps()
    {
        var engine = new ExperimentalBehaviorScoringEngine(
            new ExperimentalScoringOptions { Mode = ExperimentalScoringMode.LocalModel },
            new DelegateLocalScorer((input, _) => ValueTask.FromResult<LocalModelWeightOutput?>(input.CurrentSliceIndex switch
            {
                1 => new(0.10, 0.19, 0.71),
                2 => null,
                _ => new(0.15, 0.25, 0.60),
            })));

        Guid run = Guid.NewGuid();
        Guid epoch = Guid.NewGuid();
        ScoringUpdate u1 = await engine.ObserveAsync(MakeSlice(run, epoch, 1, fileReads: 0, fileWrites: 0), TestContext.Current.CancellationToken);
        ScoringUpdate u2 = await engine.ObserveAsync(MakeSlice(run, epoch, 2), TestContext.Current.CancellationToken);
        ScoringUpdate u3 = await engine.ObserveAsync(MakeSlice(run, epoch, 3, fileReads: 0, fileWrites: 0), TestContext.Current.CancellationToken);

        Assert.Equal(ScoringOutcome.Insufficient, u1.Point!.Outcome);
        Assert.True(u1.Point.IsInsufficient);
        Assert.Equal(19, u1.Point.Score);

        Assert.Equal(ScoringOutcome.Unavailable, u2.Point!.Outcome);
        Assert.True(u2.Point.IsGap);
        Assert.Null(u2.Point.Score);
        Assert.Null(u2.Snapshot.Overall.LatestScore);

        Assert.Equal(OverallScoringAssessment.InsufficientEvidence, u3.Snapshot.Overall.Assessment);
        Assert.Equal(2, u3.Snapshot.Overall.InsufficientSliceCount);
        Assert.Equal(1, u3.Snapshot.Overall.GapSliceCount);
        Assert.True(u3.Snapshot.Peak!.IsInsufficient);
        Assert.Equal(25, u3.Snapshot.Peak.Score);
    }

    [Fact]
    public async Task HandlesInterleavedRunsEpochResetsLossGapsAndNoPerPollInflation()
    {
        var model = new DelegateLocalScorer((input, _) =>
        {
            double s = input.CurrentSlice.SuspiciousSignalCount > 0 ? 0.72 : 0.11;
            double r = input.CurrentSlice.SuspiciousSignalCount > 0 ? 0.14 : 0.79;
            return ValueTask.FromResult<LocalModelWeightOutput?>(new(r, s, 1.0 - r - s));
        });

        var engine = new ExperimentalBehaviorScoringEngine(
            new ExperimentalScoringOptions { Mode = ExperimentalScoringMode.LocalModel, MaxContextSlices = 4 },
            model);

        Guid runA = Guid.NewGuid();
        Guid runB = Guid.NewGuid();
        Guid epochA1 = Guid.NewGuid();
        Guid epochA2 = Guid.NewGuid();
        Guid epochB1 = Guid.NewGuid();

        ObservationSlice a1 = MakeSlice(runA, epochA1, 1, offsetSeconds: 2);
        await engine.ObserveAsync(a1, TestContext.Current.CancellationToken);
        await engine.ObserveAsync(MakeSlice(runB, epochB1, 1, offsetSeconds: 3, signals: [MakeSignal("sig-b-1")]), TestContext.Current.CancellationToken);

        // Identical repeated polls neither re-invoke the model nor inflate counters.
        int calls = model.CallCount;
        for (int i = 0; i < 4; i++)
        {
            ScoringUpdate dup = await engine.ObserveAsync(a1, TestContext.Current.CancellationToken);
            Assert.Equal(SliceIngestionDisposition.DuplicateIgnored, dup.Disposition);
            Assert.Equal(1, dup.Snapshot.Overall.ScoredSliceCount);
        }

        Assert.Equal(calls, model.CallCount);

        // Conflicting duplicate on index 1 rejected without re-scoring.
        ScoringUpdate conflict = await engine.ObserveAsync(MakeSlice(runA, epochA1, 1, offsetSeconds: 2, fileWrites: 9), TestContext.Current.CancellationToken);
        Assert.Equal(SliceIngestionDisposition.ConflictingDuplicateRejected, conflict.Disposition);
        Assert.Equal(calls, model.CallCount);

        // Missing slices (1 -> 4) resets context and records explicit MissingSlices gap (2..3).
        ScoringUpdate a4 = await engine.ObserveAsync(MakeSlice(runA, epochA1, 4, offsetSeconds: 10, partial: true), TestContext.Current.CancellationToken);
        Assert.True(a4.Point!.ContextResetBeforeSlice);
        Assert.Equal(1, a4.Point.ContextSliceCount);
        Assert.Contains(a4.Snapshot.Gaps, g => g.Kind == ScoringBoundaryKind.MissingSlices && g.StartSliceIndex == 2 && g.EndSliceIndex == 3);

        // Out-of-order stale index and non-monotonic timestamp rejected fail-closed.
        Assert.Equal(SliceIngestionDisposition.OutOfOrderRejected,
            (await engine.ObserveAsync(MakeSlice(runA, epochA1, 2, offsetSeconds: 12), TestContext.Current.CancellationToken)).Disposition);
        Assert.Equal(SliceIngestionDisposition.NonMonotonicTimestampRejected,
            (await engine.ObserveAsync(MakeSlice(runA, epochA1, 5, offsetSeconds: 9), TestContext.Current.CancellationToken)).Disposition);

        // Epoch transition resets context cleanly; late replay of retired epochA1 is rejected.
        ScoringUpdate aNewEpoch = await engine.ObserveAsync(MakeSlice(runA, epochA2, 1, offsetSeconds: 15), TestContext.Current.CancellationToken);
        Assert.True(aNewEpoch.Point!.ContextResetBeforeSlice);
        Assert.Equal(epochA2, aNewEpoch.Snapshot.CurrentEpoch);
        Assert.Equal(1, aNewEpoch.Snapshot.Overall.EpochTransitionCount);
        Assert.Contains(aNewEpoch.Snapshot.Gaps, g => g.Kind == ScoringBoundaryKind.EpochChanged && g.Epoch == epochA2);

        ScoringUpdate retired = await engine.ObserveAsync(MakeSlice(runA, epochA1, 6, offsetSeconds: 20), TestContext.Current.CancellationToken);
        Assert.Equal(SliceIngestionDisposition.OutOfOrderRejected, retired.Disposition);
        Assert.Equal(epochA2, retired.Snapshot.CurrentEpoch);

        // Run B stayed completely isolated.
        ScoringRunSnapshot snapB = engine.GetSnapshot(runB)!;
        Assert.Equal(72, snapB.Peak!.Score);
        Assert.Equal(0, snapB.Overall.GapSliceCount);
        Assert.Equal(OverallScoringAssessment.ElevatedAttention, snapB.Overall.Assessment);
    }

    [Fact]
    public async Task HistoryRetentionEvictsOldestPointsWhilePreservingPeakEvidenceAndEnforcesRunLimit()
    {
        var engine = new ExperimentalBehaviorScoringEngine(
            new ExperimentalScoringOptions { Mode = ExperimentalScoringMode.LocalModel, MaxRetainedPoints = 3, MaxTrackedRuns = 2 },
            new DelegateLocalScorer((input, _) => ValueTask.FromResult<LocalModelWeightOutput?>(
                input.CurrentSliceIndex == 2 ? new(0.05, 0.90, 0.05) : new(0.85, 0.07, 0.08))));

        Guid run1 = Guid.NewGuid();
        Guid epoch = Guid.NewGuid();
        for (int idx = 1; idx <= 6; idx++)
        {
            IReadOnlyList<BehaviorSignal> sigs = idx == 2
                ? [MakeSignal("sig-retained-peak", code: "ET-2024001", kind: "network.connect", techniques: ["T1071.001"])]
                : [];
            await engine.ObserveAsync(MakeSlice(run1, epoch, idx, signals: sigs), TestContext.Current.CancellationToken);
        }

        ScoringRunSnapshot snap = engine.GetSnapshot(run1)!;
        Assert.Equal([4, 5, 6], snap.Points.Select(p => p.SliceIndex).ToArray());
        Assert.Equal(3, snap.Overall.EvictedPointCount);
        Assert.True(snap.Overall.HistoryTruncated);
        Assert.Equal(2, snap.Peak!.SliceIndex);
        Assert.Equal(90, snap.Peak.Score);
        Assert.Equal("sig-retained-peak", Assert.Single(snap.Peak.EvidenceLinks).Reference);

        Guid run2 = Guid.NewGuid();
        Guid run3 = Guid.NewGuid();
        await engine.ObserveAsync(MakeSlice(run2, epoch, 1), TestContext.Current.CancellationToken);
        _ = engine.GetSnapshot(run1); // Refresh run1 so run2 is oldest inactive.
        await engine.ObserveAsync(MakeSlice(run3, epoch, 1), TestContext.Current.CancellationToken);

        Assert.Equal(2, engine.GetTrackedRuns().Count);
        Assert.NotNull(engine.GetSnapshot(run1));
        Assert.Null(engine.GetSnapshot(run2));
        Assert.NotNull(engine.GetSnapshot(run3));
    }

    [Fact]
    public async Task TransparentFeatureBaselineRunsEndToEndDistinctFromMlAndHandlesLossAndAbstention()
    {
        var engine = new ExperimentalBehaviorScoringEngine(
            new ExperimentalScoringOptions { Mode = ExperimentalScoringMode.ExperimentalFeatureBaseline, MaxContextSlices = 4 });
        Guid run = Guid.NewGuid();
        Guid epoch = Guid.NewGuid();

        ScoringUpdate s1 = await engine.ObserveAsync(MakeSlice(run, epoch, 1, processStarts: 1, fileReads: 0, fileWrites: 0), TestContext.Current.CancellationToken);
        Assert.Equal(ScoringBackendKind.ExperimentalFeatureBaseline, s1.Point!.BackendKind);
        Assert.Equal(TransparentFeatureBaselineScorer.DefaultPredictorId, s1.Point.PredictorId);
        Assert.Equal(ScoringOutcome.Insufficient, s1.Point.Outcome);
        Assert.NotEmpty(s1.Point.FeatureFactors);

        ScoringUpdate s2 = await engine.ObserveAsync(MakeSlice(run, epoch, 2, processStarts: 1, fileReads: 12, fileWrites: 3), TestContext.Current.CancellationToken);
        Assert.Equal(ScoringOutcome.Routine, s2.Point!.Outcome);
        Assert.InRange(s2.Point.Score!.Value, 0, 35);

        ScoringUpdate s3 = await engine.ObserveAsync(MakeSlice(run, epoch, 3, partial: true, processStarts: 0, fileReads: 4, fileWrites: 1), TestContext.Current.CancellationToken);
        Assert.Equal(ScoringOutcome.Insufficient, s3.Point!.Outcome);

        ScoringUpdate s4 = await engine.ObserveAsync(
            MakeSlice(run, epoch, 4, processStarts: 2, fileReads: 5, fileWrites: 6, renames: 5, registryChanges: 3, connections: 2,
                signals:
                [
                    MakeSignal("sig-r1", "actor-02", "Behmon.B.persistence.runkey", "registry.set", 2, true, ["T1547.001"]),
                    MakeSignal("sig-r2", "actor-03", "Behmon.C.staging.rename", "file.rename", 5, true, ["T1486", "T1074"]),
                ]),
            TestContext.Current.CancellationToken);
        Assert.Equal(ScoringOutcome.Suspicious, s4.Point!.Outcome);
        Assert.True(s4.Point.Score > 50);
        Assert.Contains(s4.Point.FeatureFactors, f => f.Name == "corroborated_suspicious_rules");
        Assert.Contains(s4.Point.FeatureFactors, f => f.Name == "multi_actor_suspicious_activity");
        Assert.Equal(OverallScoringAssessment.ElevatedAttentionWithGaps, s4.Snapshot.Overall.Assessment);
        Assert.Equal(ScoringBackendKind.ExperimentalFeatureBaseline, s4.Snapshot.BackendKind);
    }

    [Fact]
    public async Task RejectsUnsafeInputsAndRoundTripsSnapshotViaSourceGeneratedJson()
    {
        var engine = new ExperimentalBehaviorScoringEngine(
            new ExperimentalScoringOptions { Mode = ExperimentalScoringMode.ExperimentalFeatureBaseline });
        Guid run = Guid.NewGuid();
        Guid epoch = Guid.NewGuid();

        ObservationSlice[] invalidSlices =
        [
            MakeSlice(run, epoch, 1, fileWrites: -1),
            MakeSlice(run, epoch, 1, signals: [MakeSignal("sig-1", actor: @"C:\Users\alice\app.exe")]),
            MakeSlice(run, epoch, 1, signals: [MakeSignal("sig-1", code: "Behmon.A.bad code")]),
            MakeSlice(run, epoch, 1, signals: [MakeSignal("sig-1", kind: "bad/kind")]),
            MakeSlice(run, epoch, 1, signals: [MakeSignal("sig-1", techniques: ["not-attack"])]),
            MakeSlice(Guid.Empty, epoch, 1),
        ];
        foreach (ObservationSlice bad in invalidSlices)
        {
            Assert.Equal(SliceIngestionDisposition.InvalidSliceRejected,
                (await engine.ObserveAsync(bad, TestContext.Current.CancellationToken)).Disposition);
        }

        ScoringUpdate accepted = await engine.ObserveAsync(
            MakeSlice(run, epoch, 1, signals: [MakeSignal("sig-valid-1", code: "Behmon.A.file.write", kind: "file.write", suspicious: false, techniques: ["T1105"])]),
            TestContext.Current.CancellationToken);
        string json = JsonSerializer.Serialize(accepted.Snapshot, ScoringJsonContext.Default.ScoringRunSnapshot);
        ScoringRunSnapshot? roundTripped = JsonSerializer.Deserialize(json, ScoringJsonContext.Default.ScoringRunSnapshot);

        Assert.NotNull(roundTripped);
        Assert.Equal(accepted.Snapshot.ContractVersion, roundTripped.ContractVersion);
        Assert.Equal(accepted.Snapshot.BackendKind, roundTripped.BackendKind);
        Assert.Equal(accepted.Snapshot.Latest!.Score, roundTripped.Latest!.Score);
        Assert.Equal("sig-valid-1", Assert.Single(roundTripped.Peak!.EvidenceLinks).Reference);

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            JsonSerializer.Deserialize("""{"routine":0.2,"suspicious":1.5,"insufficient":0.0}""",
                ScoringJsonContext.Default.BehaviorScoreWeights));
    }

    [Fact]
    public async Task OverlappingPollsForSameSliceSerializeWithoutDuplicateInference()
    {
        var firstEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirst = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var model = new DelegateLocalScorer(async (_, ct) =>
        {
            firstEntered.TrySetResult();
            await releaseFirst.Task.WaitAsync(ct);
            return new LocalModelWeightOutput(0.75, 0.15, 0.10);
        });

        var engine = new ExperimentalBehaviorScoringEngine(
            new ExperimentalScoringOptions { Mode = ExperimentalScoringMode.LocalModel }, model);
        var signals = new List<BehaviorSignal> { MakeSignal("sig-original") };
        ObservationSlice slice = MakeSlice(Guid.NewGuid(), Guid.NewGuid(), 1, signals: signals);

        Task<ScoringUpdate> first = engine.ObserveAsync(slice, TestContext.Current.CancellationToken).AsTask();
        await firstEntered.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Task<ScoringUpdate> overlap = engine.ObserveAsync(slice, TestContext.Current.CancellationToken).AsTask();

        signals.Clear();
        releaseFirst.TrySetResult();
        ScoringUpdate[] results = await Task.WhenAll(first, overlap);

        Assert.Equal(1, model.CallCount);
        Assert.Equal(SliceIngestionDisposition.Accepted, results[0].Disposition);
        Assert.Equal(SliceIngestionDisposition.DuplicateIgnored, results[1].Disposition);
        Assert.Equal(1, results[1].Snapshot.Overall.ScoredSliceCount);
        Assert.Equal("sig-original", Assert.Single(results[0].Point!.EvidenceLinks).Reference);
    }

    [Fact]
    public async Task RemovalInvalidatesBothScoringAndWaitingPollsWithoutResurrectingTheRun()
    {
        var token = TestContext.Current.CancellationToken;
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var model = new DelegateLocalScorer(async (_, ct) =>
        {
            entered.TrySetResult();
            await resume.Task.WaitAsync(ct);
            return new LocalModelWeightOutput(0.10, 0.80, 0.10);
        });
        var engine = new ExperimentalBehaviorScoringEngine(
            new ExperimentalScoringOptions { Mode = ExperimentalScoringMode.LocalModel }, model);
        ObservationSlice slice = MakeSlice(Guid.NewGuid(), Guid.NewGuid(), 1);
        Task<ScoringUpdate> active = engine.ObserveAsync(slice, token).AsTask();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), token);
        Task<ScoringUpdate> waiting = engine.ObserveAsync(slice, token).AsTask();
        Assert.True(engine.RemoveRun(slice.Run));
        resume.TrySetResult();
        foreach (ScoringUpdate update in await Task.WhenAll(active, waiting))
        {
            Assert.Equal(SliceIngestionDisposition.RunDiscarded, update.Disposition);
            Assert.Null(update.Point);
        }
        Assert.Null(engine.GetSnapshot(slice.Run));
        Assert.Equal(1, model.CallCount);
    }

    private sealed class DelegateLocalScorer(
        Func<TemporalScoringInput, CancellationToken, ValueTask<LocalModelWeightOutput?>> callback) : ILocalBehaviorScorer
    {
        private int _callCount;
        public int CallCount => Volatile.Read(ref _callCount);
        public string PredictorId => "test-local-ml/v1";
        public ScoringBackendKind BackendKind => ScoringBackendKind.LocalModel;

        public ValueTask<LocalModelWeightOutput?> ScoreAsync(TemporalScoringInput input, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _callCount);
            return callback(input, cancellationToken);
        }
    }
}
