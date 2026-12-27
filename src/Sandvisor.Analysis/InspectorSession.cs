namespace Sandvisor.Analysis;

/// <summary>One client-side Inspector per telemetry run. No model executes inside the privileged service.</summary>
public sealed class InspectorSession
{
    private const int MaxClientSlices = 256;
    private readonly ExperimentalBehaviorScoringEngine _scoring;
    private readonly IntentAdvisor _advisor;
    private readonly Lock _gate = new();
    private readonly Queue<ObservationSlice> _history = new();
    private int _consuming;
    private Guid _run;
    private Guid _epoch;
    private int _latest;
    private ScoringRunSnapshot? _scores;

    public InspectorSession(
        ExperimentalScoringOptions? options = null,
        ILocalBehaviorScorer? scorer = null,
        ILocalAdvisorModelProvider? advisor = null)
    {
        _scoring = new(options, scorer);
        _advisor = new(advisor);
    }

    /// <summary>Feed in poll order. Overlapping windows are idempotent. Use a new session on epoch changes.</summary>
    public async Task<ScoringRunSnapshot?> UpdateAsync(
        ObservationWindow window, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(window);
        if (!window.IsValid())
        {
            throw new ArgumentException("Unsupported or unbounded observation window.", nameof(window));
        }
        if (Interlocked.Exchange(ref _consuming, 1) != 0)
        {
            throw new InvalidOperationException("Wait for the preceding poll before submitting another window.");
        }

        try
        {
            ObservationSlice[] page = ValidateAndCopy(window);
            foreach (ObservationSlice slice in page)
            {
                if (slice.Index <= _latest)
                {
                    continue;
                }
                cancellationToken.ThrowIfCancellationRequested();
                ScoringUpdate update = await _scoring.ObserveAsync(slice, cancellationToken).ConfigureAwait(false);
                lock (_gate)
                {
                    _run = slice.Run;
                    _epoch = slice.Epoch;
                    _latest = slice.Index;
                    _scores = update.Snapshot;
                    if (_history.Count == MaxClientSlices)
                    {
                        _history.Dequeue();
                    }
                    _history.Enqueue(slice);
                }
            }
            return _scores;
        }
        finally
        {
            Volatile.Write(ref _consuming, 0);
        }
    }

    private ObservationSlice[] ValidateAndCopy(ObservationWindow window)
    {
        var page = new ObservationSlice[window.Slices.Count];
        var references = _history.SelectMany(static slice => slice.Signals)
            .Select(static signal => signal.Reference).ToHashSet(StringComparer.Ordinal);
        int count = _history.Sum(static slice => slice.Signals.Count);
        for (int i = 0; i < page.Length; i++)
        {
            ObservationSlice slice = window.Slices[i];
            if (_run != Guid.Empty && (_run != slice.Run || _epoch != slice.Epoch))
            {
                throw new ArgumentException("Invalid, reordered or unrelated telemetry.", nameof(window));
            }
            if (slice.Index <= _latest)
            {
                ObservationSlice? prior = _history.FirstOrDefault(p => p.Index == slice.Index);
                if (prior is not null && !SliceInputValidator.AreSlicesEquivalent(prior, slice))
                {
                    throw new ArgumentException("A committed interval cannot be replaced.", nameof(window));
                }
            }
            else if ((_history.Count > 0 && slice.EndUtc <= _history.Last().EndUtc)
                || slice.Signals.Any(signal => !references.Add(signal.Reference))
                || (count += slice.Signals.Count) > AdvisorValidation.MaxTotalSignals)
            {
                throw new ArgumentException("Conflicting timeline or evidence references.", nameof(window));
            }
            page[i] = SliceInputValidator.CloneSlice(slice);
        }
        return page;
    }

    /// <summary>Capture the committed prefix immediately. Later polls cannot change an in-flight request.</summary>
    public InspectorSnapshot Snapshot()
    {
        lock (_gate)
        {
            ObservationSlice[] slices = _history.Select(SliceInputValidator.CloneSlice).ToArray();
            int prior = 0;
            for (int i = 0; i < slices.Length; i++)
            {
                if (slices[i].Index != prior + 1)
                {
                    slices[i] = slices[i] with { Partial = true };
                }
                prior = slices[i].Index;
            }
            return new(slices, _scores, _advisor);
        }
    }
}
