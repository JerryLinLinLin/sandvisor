namespace Sandvisor.Analysis;

/// <summary>
/// Per-run state machine owning epoch/sequence checks, temporal context construction,
/// loss/gap tracking, bounded FIFO history retention, peak preservation, and snapshot assembly.
/// </summary>
internal sealed class RunScoringState(Guid run, Guid initialEpoch)
{
    private const int MaxRetiredEpochs = 64;

    private readonly List<TemporalSliceFeatures> _contextWindow = [];
    private readonly List<ScoringPoint> _points = [];
    private readonly List<ScoringGap> _gaps = [];
    private readonly Dictionary<int, (ObservationSlice Slice, ScoringPoint Point)> _processedByIndex = [];
    private readonly Queue<Guid> _retiredEpochs = new();

    private bool _hasObservedSlice;
    private int _lastSliceIndex;
    private DateTimeOffset _lastEndUtc;
    private DateTimeOffset? _firstObservedUtc;
    private string? _lastPredictorId;
    private int _totalObservedSlices;
    private int _scoredSliceCount;
    private int _routineSliceCount;
    private int _suspiciousSliceCount;
    private int _insufficientSliceCount;
    private int _gapSliceCount;
    private int _partialSliceCount;
    private int _epochTransitionCount;
    private int _evictedPointCount;
    private ScoringPoint? _latest;
    private ScoringPoint? _latestScored;
    private ScoringPeak? _peak;

    internal Guid Run { get; } = run;
    internal Guid CurrentEpoch { get; private set; } = initialEpoch;
    internal long LastAccessSequence { get; set; }
    internal RunAsyncGate ExecutionGate { get; } = new();

    internal bool TryHandleExistingOrInvalidSequence(
        ObservationSlice slice,
        ExperimentalScoringOptions options,
        ScoringBackendKind configuredBackend,
        string? defaultPredictorId,
        out ScoringUpdate? earlyUpdate)
    {
        ScoringUpdate Reject(ScoringBoundaryKind kind, SliceIngestionDisposition disposition)
        {
            AddGap(
                new ScoringGap(slice.Epoch, slice.Index, slice.Index, slice.EndUtc,
                    kind, ScoringFailureReason.InvalidSliceInput),
                options.MaxRetainedGaps);
            return new ScoringUpdate(
                disposition,
                Point: null,
                BuildSnapshot(options.Mode, configuredBackend, defaultPredictorId));
        }

        if (_hasObservedSlice && slice.Epoch != CurrentEpoch && _retiredEpochs.Contains(slice.Epoch))
        {
            earlyUpdate = Reject(ScoringBoundaryKind.OutOfOrderOrConflict, SliceIngestionDisposition.OutOfOrderRejected);
            return true;
        }

        if (!_hasObservedSlice || slice.Epoch != CurrentEpoch)
        {
            earlyUpdate = null;
            return false;
        }

        if (_processedByIndex.TryGetValue(slice.Index, out (ObservationSlice Slice, ScoringPoint Point) prior))
        {
            earlyUpdate = SliceInputValidator.AreSlicesEquivalent(prior.Slice, slice)
                ? new ScoringUpdate(
                    SliceIngestionDisposition.DuplicateIgnored,
                    prior.Point,
                    BuildSnapshot(options.Mode, configuredBackend, defaultPredictorId))
                : Reject(ScoringBoundaryKind.OutOfOrderOrConflict, SliceIngestionDisposition.ConflictingDuplicateRejected);
            return true;
        }

        if (slice.Index < _lastSliceIndex)
        {
            earlyUpdate = Reject(ScoringBoundaryKind.OutOfOrderOrConflict, SliceIngestionDisposition.OutOfOrderRejected);
            return true;
        }

        if (slice.EndUtc < _lastEndUtc)
        {
            earlyUpdate = Reject(ScoringBoundaryKind.NonMonotonicTimestamp, SliceIngestionDisposition.NonMonotonicTimestampRejected);
            return true;
        }

        earlyUpdate = null;
        return false;
    }

    internal TemporalScoringInput PrepareInput(ObservationSlice slice, int maxContextSlices)
    {
        bool epochChanged = _hasObservedSlice && slice.Epoch != CurrentEpoch;
        bool missingGap = epochChanged || !_hasObservedSlice
            ? slice.Index > 1
            : slice.Index > _lastSliceIndex + 1;
        bool resetContext = epochChanged || missingGap;

        var window = new List<TemporalSliceFeatures>(maxContextSlices);
        if (!resetContext)
        {
            int copyCount = Math.Min(_contextWindow.Count, maxContextSlices - 1);
            int offset = _contextWindow.Count - copyCount;
            for (int i = offset; i < _contextWindow.Count; i++)
            {
                window.Add(_contextWindow[i]);
            }
        }

        long deltaMs = (!resetContext && _hasObservedSlice)
            ? Math.Max(0L, (long)Math.Round((slice.EndUtc - _lastEndUtc).TotalMilliseconds))
            : 0L;
        TemporalSliceFeatures current = SliceInputValidator.BuildFeatures(slice, deltaMs);
        window.Add(current);

        bool hasPartial = false;
        for (int i = 0; i < window.Count; i++)
        {
            if (window[i].Partial)
            {
                hasPartial = true;
                break;
            }
        }

        return new TemporalScoringInput(
            ExperimentalScoringOptions.CurrentContractVersion,
            slice.Run, slice.Epoch, slice.Index, slice.EndUtc,
            resetContext, hasPartial, current, window);
    }

    internal ScoringPoint Commit(
        ObservationSlice slice,
        ExperimentalScoringOptions options,
        ScoringBackendKind backendKind,
        string? predictorId,
        BehaviorScoreWeights? weights,
        ScoringFailureReason failureReason,
        IReadOnlyList<FeatureFactor> featureFactors)
    {
        bool epochChanged = _hasObservedSlice && slice.Epoch != CurrentEpoch;
        (int missingStart, int missingEnd) = AdvanceEpochAndDetectGap(slice, epochChanged, options.MaxRetainedGaps);
        bool hasMissingGap = missingStart > 0;
        if (hasMissingGap)
        {
            _gapSliceCount += missingEnd - missingStart + 1;
            AddGap(
                new ScoringGap(slice.Epoch, missingStart, missingEnd, slice.EndUtc,
                    ScoringBoundaryKind.MissingSlices, ScoringFailureReason.None),
                options.MaxRetainedGaps);
        }

        bool contextReset = epochChanged || hasMissingGap;
        long deltaMs = (!contextReset && _hasObservedSlice)
            ? Math.Max(0L, (long)Math.Round((slice.EndUtc - _lastEndUtc).TotalMilliseconds))
            : 0L;

        _contextWindow.Add(SliceInputValidator.BuildFeatures(slice, deltaMs));
        while (_contextWindow.Count > options.MaxContextSlices)
        {
            _contextWindow.RemoveAt(0);
        }

        _hasObservedSlice = true;
        _lastSliceIndex = slice.Index;
        _lastEndUtc = slice.EndUtc;
        _totalObservedSlices++;
        if (slice.Partial || slice.Hooks?.Partial == true)
        {
            _partialSliceCount++;
        }

        if (!string.IsNullOrEmpty(predictorId))
        {
            _lastPredictorId = predictorId;
        }

        List<ScoringEvidenceLink> links = SliceInputValidator.BuildEvidenceLinks(slice, options.MaxEvidenceLinks);
        ScoringPoint point = CreatePointAndUpdateTallies(
            slice, options, backendKind, predictorId, weights, failureReason, featureFactors, contextReset, links);

        _latest = point;
        if (weights is BehaviorScoreWeights scoredWeights && point.Score is int scoredValue)
        {
            _latestScored = point;
            if (_peak is null || scoredValue > _peak.Score)
            {
                _peak = new ScoringPeak(
                    slice.Epoch, slice.Index, slice.EndUtc, scoredValue, scoredWeights,
                    point.Outcome, point.IsInsufficient, point.IsPartial, backendKind, predictorId, links);
            }
        }

        _points.Add(point);
        if (_points.Count > options.MaxRetainedPoints)
        {
            _points.RemoveAt(0);
            _evictedPointCount++;
        }

        _processedByIndex[slice.Index] = (SliceInputValidator.CloneSlice(slice), point);
        if (_processedByIndex.Count > options.MaxRetainedPoints * 2)
        {
            TrimProcessedIndexCache(options.MaxRetainedPoints);
        }

        return point;
    }

    internal void RecordRejectedInvalidSlice(ObservationSlice slice, int maxRetainedGaps)
    {
        int safeIndex = Math.Max(0, slice.Index);
        AddGap(
            new ScoringGap(
                slice.Epoch != Guid.Empty ? slice.Epoch : CurrentEpoch,
                safeIndex, safeIndex, slice.EndUtc,
                ScoringBoundaryKind.ScoringUnavailable, ScoringFailureReason.InvalidSliceInput),
            maxRetainedGaps);
    }

    internal ScoringRunSnapshot BuildSnapshot(
        ExperimentalScoringMode mode,
        ScoringBackendKind backend,
        string? defaultPredictorId)
    {
        OverallScoringAssessment assessment = ComputeAssessment(mode);
        bool hasGaps = _gapSliceCount > 0 || _gaps.Count > 0;
        var overall = new OverallScoringSummary(
            assessment, backend, IsExperimental: true, IsCalibratedProbability: false,
            _totalObservedSlices, _scoredSliceCount, _routineSliceCount, _suspiciousSliceCount,
            _insufficientSliceCount, _gapSliceCount, _partialSliceCount, _epochTransitionCount, _evictedPointCount,
            hasGaps, _partialSliceCount > 0 || hasGaps, _insufficientSliceCount > 0, _evictedPointCount > 0,
            _latest?.Score, _peak?.Score, _firstObservedUtc, _hasObservedSlice ? _lastEndUtc : null);

        return new ScoringRunSnapshot(
            ExperimentalScoringOptions.CurrentContractVersion,
            Run, CurrentEpoch, mode, backend, _lastPredictorId ?? defaultPredictorId,
            IsCalibratedProbability: false, _latest, _latestScored, _peak, overall,
            [.. _points], [.. _gaps]);
    }

    private (int MissingStart, int MissingEnd) AdvanceEpochAndDetectGap(
        ObservationSlice slice,
        bool epochChanged,
        int maxRetainedGaps)
    {
        if (epochChanged)
        {
            _epochTransitionCount++;
            if (_retiredEpochs.Count >= MaxRetiredEpochs)
            {
                _retiredEpochs.Dequeue();
            }

            _retiredEpochs.Enqueue(CurrentEpoch);
            CurrentEpoch = slice.Epoch;
            _contextWindow.Clear();
            _processedByIndex.Clear();
            AddGap(
                new ScoringGap(slice.Epoch, slice.Index, slice.Index, slice.EndUtc,
                    ScoringBoundaryKind.EpochChanged, ScoringFailureReason.None),
                maxRetainedGaps);
            return slice.Index > 1 ? (1, slice.Index - 1) : (0, 0);
        }

        if (!_hasObservedSlice)
        {
            CurrentEpoch = slice.Epoch;
            _firstObservedUtc = slice.EndUtc;
            return slice.Index > 1 ? (1, slice.Index - 1) : (0, 0);
        }

        if (slice.Index > _lastSliceIndex + 1)
        {
            _contextWindow.Clear();
            return (_lastSliceIndex + 1, slice.Index - 1);
        }

        return (0, 0);
    }

    private ScoringPoint CreatePointAndUpdateTallies(
        ObservationSlice slice,
        ExperimentalScoringOptions options,
        ScoringBackendKind backendKind,
        string? predictorId,
        BehaviorScoreWeights? weights,
        ScoringFailureReason failureReason,
        IReadOnlyList<FeatureFactor> featureFactors,
        bool contextReset,
        List<ScoringEvidenceLink> links)
    {
        ScoringOutcome outcome;
        int? score;
        bool isInsufficient;
        bool isGap;

        if (options.Mode == ExperimentalScoringMode.Disabled)
        {
            outcome = ScoringOutcome.Disabled;
            score = null;
            isInsufficient = false;
            isGap = false;
        }
        else if (weights is BehaviorScoreWeights valid)
        {
            outcome = valid.Outcome;
            score = valid.SuspiciousScore;
            isInsufficient = valid.IsInsufficient;
            isGap = false;
            _scoredSliceCount++;
            if (outcome == ScoringOutcome.Routine)
            {
                _routineSliceCount++;
            }
            else if (outcome == ScoringOutcome.Suspicious)
            {
                _suspiciousSliceCount++;
            }
            else if (outcome == ScoringOutcome.Insufficient)
            {
                _insufficientSliceCount++;
            }
        }
        else
        {
            outcome = ScoringOutcome.Unavailable;
            score = null;
            isInsufficient = false;
            isGap = true;
            _gapSliceCount++;
            AddGap(
                new ScoringGap(slice.Epoch, slice.Index, slice.Index, slice.EndUtc,
                    ScoringBoundaryKind.ScoringUnavailable, failureReason),
                options.MaxRetainedGaps);
        }

        return new ScoringPoint(
            slice.Run, slice.Epoch, slice.Index, slice.EndUtc, slice.Partial || slice.Hooks?.Partial == true,
            backendKind, predictorId, outcome, score, weights, isInsufficient, isGap,
            failureReason, _contextWindow.Count, contextReset, links, featureFactors);
    }

    private OverallScoringAssessment ComputeAssessment(ExperimentalScoringMode mode)
    {
        if (mode == ExperimentalScoringMode.Disabled)
        {
            return OverallScoringAssessment.Disabled;
        }

        if (_totalObservedSlices == 0)
        {
            return OverallScoringAssessment.NoObservations;
        }

        if (_scoredSliceCount == 0)
        {
            return OverallScoringAssessment.Unavailable;
        }

        bool hasGapsOrPartial = _gapSliceCount > 0 || _gaps.Count > 0 || _partialSliceCount > 0 || _epochTransitionCount > 0;
        if (_suspiciousSliceCount > 0)
        {
            return hasGapsOrPartial
                ? OverallScoringAssessment.ElevatedAttentionWithGaps
                : OverallScoringAssessment.ElevatedAttention;
        }

        if (_routineSliceCount == 0 && _insufficientSliceCount > 0)
        {
            return OverallScoringAssessment.InsufficientEvidence;
        }

        return (hasGapsOrPartial || _insufficientSliceCount > 0)
            ? OverallScoringAssessment.CoverageIncomplete
            : OverallScoringAssessment.Routine;
    }

    private void AddGap(ScoringGap gap, int maxRetainedGaps)
    {
        if (_gaps.Count > 0 && _gaps[^1] == gap)
        {
            return;
        }

        _gaps.Add(gap);
        if (_gaps.Count > maxRetainedGaps)
        {
            _gaps.RemoveAt(0);
        }
    }

    private void TrimProcessedIndexCache(int maxRetainedPoints)
    {
        int cutoff = _lastSliceIndex - maxRetainedPoints;
        var stale = new List<int>();
        foreach (int index in _processedByIndex.Keys)
        {
            if (index < cutoff)
            {
                stale.Add(index);
            }
        }

        for (int i = 0; i < stale.Count; i++)
        {
            _processedByIndex.Remove(stale[i]);
        }
    }
}
