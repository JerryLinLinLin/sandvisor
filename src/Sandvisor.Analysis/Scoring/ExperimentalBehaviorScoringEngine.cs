namespace Sandvisor.Analysis;

/// <summary>
/// Versioned experimental Engine B scoring coordinator over <see cref="ObservationSlice"/> deltas.
/// Disabled by default; fails closed in LocalModel mode without ever falling back to the feature baseline.
/// </summary>
public sealed class ExperimentalBehaviorScoringEngine
{
    private readonly ExperimentalScoringOptions _options;
    private readonly ILocalBehaviorScorer? _localModel;
    private readonly TransparentFeatureBaselineScorer? _featureBaseline;
    private readonly Lock _gate = new();
    private readonly Dictionary<Guid, RunScoringState> _runs = [];
    private long _accessCounter;

    public ExperimentalBehaviorScoringEngine(
        ExperimentalScoringOptions? options = null,
        ILocalBehaviorScorer? localModel = null)
    {
        _options = options ?? new ExperimentalScoringOptions();
        _options.Validate();
        _localModel = localModel;
        _featureBaseline = _options.Mode == ExperimentalScoringMode.ExperimentalFeatureBaseline
            ? new TransparentFeatureBaselineScorer()
            : null;
    }

    public ExperimentalScoringMode Mode => _options.Mode;

    public ScoringBackendKind ConfiguredBackendKind => _options.Mode switch
    {
        ExperimentalScoringMode.LocalModel => ScoringBackendKind.LocalModel,
        ExperimentalScoringMode.ExperimentalFeatureBaseline => ScoringBackendKind.ExperimentalFeatureBaseline,
        _ => ScoringBackendKind.None,
    };

    private string? DefaultPredictorId => _featureBaseline?.PredictorId ?? _localModel?.PredictorId;

    public async ValueTask<ScoringUpdate> ObserveAsync(
        ObservationSlice slice,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(slice);
        cancellationToken.ThrowIfCancellationRequested();

        if (!SliceInputValidator.IsValidSlice(slice))
        {
            return RecordInvalidSlice(slice);
        }

        // The source may be backed by a mutable list. Freeze before the first wait
        // so validation, model input and replay comparison see the same receipts.
        slice = SliceInputValidator.CloneSlice(slice);

        RunScoringState state;
        lock (_gate)
        {
            state = GetOrCreateRunLocked(slice.Run, slice.Epoch);
        }

        await state.ExecutionGate.EnterAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            TemporalScoringInput? prepared;
            lock (_gate)
            {
                if (!ReferenceEquals(_runs.GetValueOrDefault(slice.Run), state))
                {
                    return Discarded(slice);
                }

                if (state.TryHandleExistingOrInvalidSequence(
                        slice, _options, ConfiguredBackendKind, DefaultPredictorId, out ScoringUpdate? earlyUpdate))
                {
                    return earlyUpdate!;
                }

                if (_options.Mode == ExperimentalScoringMode.Disabled)
                {
                    ScoringPoint disabledPoint = state.Commit(
                        slice, _options, ScoringBackendKind.None, predictorId: null,
                        weights: null, ScoringFailureReason.Disabled, featureFactors: []);
                    return new ScoringUpdate(
                        SliceIngestionDisposition.Accepted,
                        disabledPoint,
                        state.BuildSnapshot(_options.Mode, ConfiguredBackendKind, DefaultPredictorId));
                }

                prepared = state.PrepareInput(slice, _options.MaxContextSlices);
            }

            EvaluationResult evaluation = await EvaluateAsync(prepared, cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();

            lock (_gate)
            {
                if (!ReferenceEquals(_runs.GetValueOrDefault(slice.Run), state))
                {
                    return Discarded(slice);
                }

                if (state.TryHandleExistingOrInvalidSequence(
                        slice, _options, ConfiguredBackendKind, DefaultPredictorId, out ScoringUpdate? concurrentUpdate))
                {
                    return concurrentUpdate!;
                }

                ScoringPoint point = state.Commit(
                    slice, _options, evaluation.BackendKind, evaluation.PredictorId,
                    evaluation.Weights, evaluation.FailureReason, evaluation.FeatureFactors);
                return new ScoringUpdate(
                    SliceIngestionDisposition.Accepted,
                    point,
                    state.BuildSnapshot(_options.Mode, ConfiguredBackendKind, DefaultPredictorId));
            }
        }
        finally
        {
            state.ExecutionGate.Exit();
        }
    }

    // Removal, clearing or eviction invalidates both the in-flight inference and
    // any callers waiting on the old gate. Do not return the replacement's data.
    private ScoringUpdate Discarded(ObservationSlice slice) =>
        new(SliceIngestionDisposition.RunDiscarded, null,
            new RunScoringState(slice.Run, slice.Epoch).BuildSnapshot(_options.Mode, ConfiguredBackendKind, DefaultPredictorId));

    public ScoringRunSnapshot? GetSnapshot(Guid run)
    {
        lock (_gate)
        {
            if (!_runs.TryGetValue(run, out RunScoringState? state))
            {
                return null;
            }

            state.LastAccessSequence = ++_accessCounter;
            return state.BuildSnapshot(_options.Mode, ConfiguredBackendKind, DefaultPredictorId);
        }
    }

    public IReadOnlyList<Guid> GetTrackedRuns()
    {
        lock (_gate)
        {
            return [.. _runs.Keys];
        }
    }

    public bool RemoveRun(Guid run)
    {
        lock (_gate)
        {
            return _runs.Remove(run);
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _runs.Clear();
        }
    }

    private ScoringUpdate RecordInvalidSlice(ObservationSlice slice)
    {
        lock (_gate)
        {
            if (slice.Run != Guid.Empty && _runs.TryGetValue(slice.Run, out RunScoringState? existing))
            {
                existing.LastAccessSequence = ++_accessCounter;
                existing.RecordRejectedInvalidSlice(slice, _options.MaxRetainedGaps);
                return new ScoringUpdate(
                    SliceIngestionDisposition.InvalidSliceRejected,
                    Point: null,
                    existing.BuildSnapshot(_options.Mode, ConfiguredBackendKind, DefaultPredictorId));
            }

            var empty = new RunScoringState(slice.Run, slice.Epoch);
            return new ScoringUpdate(
                SliceIngestionDisposition.InvalidSliceRejected,
                Point: null,
                empty.BuildSnapshot(_options.Mode, ConfiguredBackendKind, DefaultPredictorId));
        }
    }

    private RunScoringState GetOrCreateRunLocked(Guid run, Guid epoch)
    {
        if (_runs.TryGetValue(run, out RunScoringState? state))
        {
            state.LastAccessSequence = ++_accessCounter;
            return state;
        }

        if (_runs.Count >= _options.MaxTrackedRuns)
        {
            Guid oldestRun = Guid.Empty;
            long oldestSequence = long.MaxValue;
            foreach (KeyValuePair<Guid, RunScoringState> entry in _runs)
            {
                if (entry.Value.LastAccessSequence < oldestSequence)
                {
                    oldestSequence = entry.Value.LastAccessSequence;
                    oldestRun = entry.Key;
                }
            }

            if (oldestRun != Guid.Empty)
            {
                _runs.Remove(oldestRun);
            }
        }

        var created = new RunScoringState(run, epoch) { LastAccessSequence = ++_accessCounter };
        _runs[run] = created;
        return created;
    }

    private async ValueTask<EvaluationResult> EvaluateAsync(
        TemporalScoringInput input,
        CancellationToken cancellationToken)
    {
        if (_options.Mode == ExperimentalScoringMode.LocalModel)
        {
            // Strict isolation: LocalModel mode never silently switches to the transparent baseline.
            if (_localModel is null)
            {
                return EvaluationResult.FailClosed(ScoringBackendKind.LocalModel, null, ScoringFailureReason.ModelMissing);
            }

            if (_localModel.BackendKind != ScoringBackendKind.LocalModel)
            {
                return EvaluationResult.FailClosed(
                    ScoringBackendKind.LocalModel, _localModel.PredictorId, ScoringFailureReason.ModelBackendMismatch);
            }

            return await InvokeFailClosedAsync(_localModel, ScoringBackendKind.LocalModel, input, cancellationToken)
                .ConfigureAwait(false);
        }

        if (_options.Mode == ExperimentalScoringMode.ExperimentalFeatureBaseline && _featureBaseline is not null)
        {
            return await InvokeFailClosedAsync(
                _featureBaseline, ScoringBackendKind.ExperimentalFeatureBaseline, input, cancellationToken)
                .ConfigureAwait(false);
        }

        return EvaluationResult.FailClosed(ScoringBackendKind.None, null, ScoringFailureReason.Disabled);
    }

    private static async ValueTask<EvaluationResult> InvokeFailClosedAsync(
        ILocalBehaviorScorer scorer,
        ScoringBackendKind expectedBackend,
        TemporalScoringInput input,
        CancellationToken cancellationToken)
    {
        LocalModelWeightOutput? rawOutput;
        try
        {
            rawOutput = await scorer.ScoreAsync(input, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // Fail-closed boundary: isolate arbitrary injected local model errors without fallback.
        catch (Exception)
#pragma warning restore CA1031
        {
            return EvaluationResult.FailClosed(expectedBackend, scorer.PredictorId, ScoringFailureReason.ModelExecutionFailed);
        }

        if (rawOutput is null)
        {
            return EvaluationResult.FailClosed(expectedBackend, scorer.PredictorId, ScoringFailureReason.ModelReturnedNull);
        }

        if (!BehaviorScoreWeights.TryCreate(
                rawOutput.Routine, rawOutput.Suspicious, rawOutput.Insufficient, out BehaviorScoreWeights validated))
        {
            return EvaluationResult.FailClosed(expectedBackend, scorer.PredictorId, ScoringFailureReason.InvalidModelWeights);
        }

        List<FeatureFactor> factors = expectedBackend == ScoringBackendKind.ExperimentalFeatureBaseline
            ? SanitizeFactors(rawOutput.FeatureFactors)
            : [];
        return new EvaluationResult(expectedBackend, scorer.PredictorId, validated, ScoringFailureReason.None, factors);
    }

    private static List<FeatureFactor> SanitizeFactors(IReadOnlyList<FeatureFactor>? raw)
    {
        if (raw is null || raw.Count == 0)
        {
            return [];
        }

        const int MaxFactors = 16;
        var list = new List<FeatureFactor>(Math.Min(raw.Count, MaxFactors));
        for (int i = 0; i < raw.Count && list.Count < MaxFactors; i++)
        {
            FeatureFactor factor = raw[i];
            if (!string.IsNullOrWhiteSpace(factor.Name) && double.IsFinite(factor.Value) && double.IsFinite(factor.Contribution))
            {
                list.Add(factor);
            }
        }

        return list;
    }

    private sealed record EvaluationResult(
        ScoringBackendKind BackendKind,
        string? PredictorId,
        BehaviorScoreWeights? Weights,
        ScoringFailureReason FailureReason,
        IReadOnlyList<FeatureFactor> FeatureFactors)
    {
        public static EvaluationResult FailClosed(
            ScoringBackendKind backendKind,
            string? predictorId,
            ScoringFailureReason reason) =>
            new(backendKind, predictorId, Weights: null, reason, FeatureFactors: []);
    }
}
