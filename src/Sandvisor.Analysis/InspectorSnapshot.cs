namespace Sandvisor.Analysis;

/// <summary>Frozen Inspector evidence. Generate a separate snapshot on completion before adding final evidence.</summary>
public sealed class InspectorSnapshot
{
    private readonly ObservationSlice[] _slices;
    private readonly IntentAdvisor _advisor;
    private readonly ObservationSlice[] _categoryInput;

    internal InspectorSnapshot(ObservationSlice[] slices, ScoringRunSnapshot? scores, IntentAdvisor advisor,
        ObservationSlice[]? categoryInput = null)
    {
        _slices = slices;
        // A capture enriches the Advisor only. The radar uses the original open-rule evidence.
        _categoryInput = categoryInput ?? slices;
        _advisor = advisor;
        Scores = scores;
    }

    public ScoringRunSnapshot? Scores { get; }

    public Guid Run => _slices.Length == 0 ? Guid.Empty : _slices[0].Run;
    public Guid Epoch => _slices.Length == 0 ? Guid.Empty : _slices[0].Epoch;

    public int ThroughIndex => _slices.Length == 0 ? 0 : _slices[^1].Index;

    public CategoryPredictionReport PredictCategories(CancellationToken cancellationToken = default) =>
        BehaviorCategories.Predict(_categoryInput, cancellationToken);

    public Task<AdvisorReport> AnalyzeNowAsync(CancellationToken cancellationToken = default) =>
        _advisor.AnalyzeOnDemandAsync(_slices, ScoreEvidence(), cancellationToken);

    public Task<AdvisorReport> AnalyzePostmortemAsync(
        FinalArtifactMetrics? artifacts = null, CancellationToken cancellationToken = default) =>
        _advisor.AnalyzePostmortemAsync(_slices, ScoreEvidence(), artifacts, cancellationToken);

    /// <summary>
    /// Add the verified alerts from one completed capture to a separate report. Preserve the original
    /// score series so a later scan cannot change what the user saw when clicking Analyze.
    /// </summary>
    public InspectorSnapshot WithNetworkEvidence(NetworkInspectionResult scan)
    {
        ArgumentNullException.ThrowIfNull(scan);
        IReadOnlyList<NetworkSliceSignal> evidence = scan.Signals;
        if (scan.Run != Run || scan.Epoch != Epoch || evidence.Count == 0
            || evidence.Count > AdvisorValidation.MaxTotalSignals - _slices.Sum(static s => s.Signals.Count))
        {
            throw new ArgumentException("Expected a verified scan of this run.", nameof(scan));
        }

        var byIndex = _slices.ToDictionary(static slice => slice.Index);
        var references = _slices.SelectMany(static s => s.Signals)
            .Select(static s => s.Reference).ToHashSet(StringComparer.Ordinal);
        foreach (var group in evidence.GroupBy(static match => match.SliceIndex))
        {
            if (!byIndex.TryGetValue(group.Key, out ObservationSlice? slice) || slice.Partial
                || slice.Signals.Count + group.Count() > AdvisorValidation.MaxSignalsPerSlice)
            {
                throw new ArgumentException("Alert is outside the retained complete evidence.", nameof(scan));
            }

            var signals = slice.Signals.ToList();
            foreach (NetworkSliceSignal item in group)
            {
                if (item.SocketOrdinal <= 0 || item.SocketOrdinal > slice.Connections
                    || item.Signal is not { Kind: "network.alert", Techniques.Count: 0 }
                    || !references.Add(item.Signal.Reference) || !AdvisorValidation.IsNetworkRuleCode(item.Signal.Code))
                {
                    throw new ArgumentException("Duplicate or invalid network evidence.", nameof(scan));
                }
                signals.Add(item.Signal);
            }
            byIndex[group.Key] = slice with { Signals = signals };
        }
        return new(_slices.Select(slice => byIndex[slice.Index]).ToArray(), Scores, _advisor, _categoryInput);
    }

    /// <summary>The caller must bind the authorized extraction result to this exact run and epoch.</summary>
    public async Task<AdvisorReport> AnalyzeArchiveAsync(
        Guid run, Guid epoch, Stream approvedArchive, FinalArtifactMetrics metrics,
        CancellationToken cancellationToken = default)
    {
        if (run == Guid.Empty || run != Run || epoch != Epoch)
        {
            throw new ArgumentException("The artifact source belongs to another run.", nameof(run));
        }
        FinalArtifactMetrics inspected = await ArtifactArchive.InspectAsync(
            approvedArchive, metrics, cancellationToken).ConfigureAwait(false);
        return await AnalyzePostmortemAsync(inspected, cancellationToken).ConfigureAwait(false);
    }

    private SliceSuspicionScore[]? ScoreEvidence()
    {
        if (Scores is null || Scores.Mode == ExperimentalScoringMode.Disabled)
        {
            return null;
        }
        var available = _slices.Select(static slice => slice.Index).ToHashSet();
        return Scores.Points.Where(point => available.Contains(point.SliceIndex))
            .Select(static point => new SliceSuspicionScore(point.SliceIndex,
                point.Outcome switch
                {
                    ScoringOutcome.Routine => ExperimentalScoreOutcome.Routine,
                    ScoringOutcome.Suspicious => ExperimentalScoreOutcome.Review,
                    ScoringOutcome.Insufficient => ExperimentalScoreOutcome.Abstention,
                    _ => ExperimentalScoreOutcome.Unavailable,
                },
                point.Outcome is ScoringOutcome.Routine or ScoringOutcome.Suspicious
                    ? point.Weights?.Suspicious : null))
            .ToArray();
    }
}
