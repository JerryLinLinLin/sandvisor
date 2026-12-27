namespace Sandvisor.Analysis;

/// <summary>
/// Portable, deterministic, evidence-linked multi-label behavior category predictor and
/// conservative MITRE ATT&amp;CK mapping over approved Windows open v2 behavior signals.
/// </summary>
public static class BehaviorCategories
{
    public const string ModelSchema = "sandvisor.behavior-categories/1";
    public const string ModelVersion = "1.1.0-open-v2-explicit";
    public const int MaxSlices = 4_096;
    public const int MaxSignalsPerSlice = 4_096;
    public const int MaxTotalSignals = 65_536;
    public const int MaxTrackedActorsPerSegment = 4_096;
    public const int MaxEvidencePerAxis = 32;
    public const int MaxGapReasons = 16;

    private const int MaxIdentifierLength = 128;
    private const int LowScoreCap = 35;
    private const int GapScoreCap = 60;
    private const int ModerateThreshold = 40;
    private const int HighThreshold = 70;

    private static readonly BehaviorCategoryAxis[] s_radarAxes =
    [
        BehaviorCategoryAxis.Installer,
        BehaviorCategoryAxis.Updater,
        BehaviorCategoryAxis.Browser,
        BehaviorCategoryAxis.Developer,
        BehaviorCategoryAxis.Utility,
        BehaviorCategoryAxis.Office,
        BehaviorCategoryAxis.Stealer,
        BehaviorCategoryAxis.Ransomware,
        BehaviorCategoryAxis.Backdoor,
        BehaviorCategoryAxis.Miner,
        BehaviorCategoryAxis.Worm,
        BehaviorCategoryAxis.Loader,
    ];

    /// <summary>
    /// Canonical 12-axis radar ordering.
    /// </summary>
    public static IReadOnlyList<BehaviorCategoryAxis> RadarAxes => s_radarAxes;

    /// <summary>
    /// Number of reviewed public rules in the three baseline Windows bundles.
    /// </summary>
    public static int ReviewedRuleCount => BehaviorRuleCatalog.TotalRuleCount;

    /// <summary>
    /// Number of baseline Windows rules with a conservative MITRE ATT&amp;CK mapping.
    /// </summary>
    public static int MappedTechniqueRuleCount => BehaviorRuleCatalog.MappedTechniqueRuleCount;

    /// <summary>
    /// Number of reviewed rules in the optional Windows hook bundle.
    /// </summary>
    public static int ReviewedHookRuleCount => BehaviorRuleCatalog.HookRuleCount;

    /// <summary>Number of reviewed hook reports with a conservative MITRE ATT&amp;CK mapping.</summary>
    public static int MappedHookTechniqueRuleCount => BehaviorRuleCatalog.MappedHookTechniqueRuleCount;

    /// <summary>
    /// Returns the reviewed MITRE ATT&amp;CK labels for a behavior pattern. Ambiguous reports,
    /// generic API requests and unknown rule identifiers carry no technique labels.
    /// </summary>
    public static string[] TechniquesFor(string ruleId) =>
        BehaviorRuleCatalog.GetConservativeTechniques(ruleId);

    /// <summary>
    /// Produces an evidence-linked, versioned multi-label category prediction for each slice and
    /// for the overall run. Missing evidence always yields <see cref="PredictionLevel.Unknown"/>.
    /// </summary>
    public static CategoryPredictionReport Predict(IReadOnlyList<ObservationSlice> slices) =>
        Predict(slices, CancellationToken.None);

    /// <summary>
    /// Produces an evidence-linked, versioned multi-label category prediction for each slice and
    /// for the overall run, honoring cooperative cancellation.
    /// </summary>
    public static CategoryPredictionReport Predict(
        IReadOnlyList<ObservationSlice> slices,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(slices);
        if (slices.Count > MaxSlices)
        {
            throw new ArgumentException($"Input exceeded maximum supported slice count ({MaxSlices}).", nameof(slices));
        }

        if (slices.Count == 0)
        {
            AxisPrediction[] emptyAxes = BuildAxes(new AxisBestCandidate?[s_radarAxes.Length], hasGap: false);
            var emptyRun = new CategoryPredictionSnapshot(
                SliceIndex: 0,
                EndUtc: null,
                Coverage: CoverageQuality.Empty,
                HasGaps: false,
                GapReasons: [],
                ActiveAxes: [],
                Axes: emptyAxes,
                SignalsEvaluated: 0,
                DuplicateReferencesSkipped: 0,
                InvalidSignalsRejected: 0);
            return new CategoryPredictionReport(
                ModelSchema: ModelSchema,
                ModelVersion: ModelVersion,
                RuleCatalogVersion: BehaviorRuleCatalog.CatalogVersion,
                Run: Guid.Empty,
                Epoch: Guid.Empty,
                RunSummary: emptyRun,
                Slices: []);
        }

        Guid runId = Guid.Empty;
        Guid lastEpoch = Guid.Empty;
        int prevIndex = 0;
        DateTimeOffset prevEndUtc = DateTimeOffset.MinValue;
        int totalSignalsSeen = 0;

        var seenRunReferences = new HashSet<string>(StringComparer.Ordinal);
        var runGapReasons = new HashSet<string>(StringComparer.Ordinal);
        var runSegmentBestByAxis = new AxisBestCandidate?[s_radarAxes.Length];
        var currentSegmentActors = new Dictionary<string, ActorFeatureAccumulator>(StringComparer.Ordinal);
        bool currentSegmentHadGap = false;
        bool previousSliceWasLossy = false;

        int runSignalsEvaluated = 0;
        int runDuplicatesSkipped = 0;
        int runInvalidRejected = 0;

        var sliceSnapshots = new List<CategoryPredictionSnapshot>(slices.Count);

        for (int s = 0; s < slices.Count; s++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            ObservationSlice slice = slices[s]
                ?? throw new ArgumentException($"Observation slice at position {s} is null.", nameof(slices));

            ValidateSliceHeader(slice, s, ref runId, prevIndex, prevEndUtc);

            var sliceGapReasons = new HashSet<string>(StringComparer.Ordinal);
            bool boundaryBeforeSlice = previousSliceWasLossy;

            if (s == 0)
            {
                if (slice.Index != 1)
                {
                    RecordGap("leading_slice_gap", sliceGapReasons, runGapReasons);
                }
            }
            else
            {
                if (slice.Index != prevIndex + 1)
                {
                    RecordGap("slice_index_gap", sliceGapReasons, runGapReasons);
                    boundaryBeforeSlice = true;
                }
                if (slice.Epoch != lastEpoch)
                {
                    RecordGap("epoch_changed", sliceGapReasons, runGapReasons);
                    boundaryBeforeSlice = true;
                }
            }

            if (slice.Partial)
            {
                RecordGap("slice_partial", sliceGapReasons, runGapReasons);
                boundaryBeforeSlice = true;
            }

            if (slice.Hooks is { Partial: true })
            {
                RecordGap("hook_coverage_partial", sliceGapReasons, runGapReasons);
                boundaryBeforeSlice = true;
            }

            if (slice.Signals is null)
            {
                RecordGap("missing_signals_collection", sliceGapReasons, runGapReasons);
                boundaryBeforeSlice = true;
            }

            prevIndex = slice.Index;
            prevEndUtc = slice.EndUtc;
            lastEpoch = slice.Epoch;

            IReadOnlyList<BehaviorSignal> signals = slice.Signals ?? [];
            if (signals.Count > MaxSignalsPerSlice)
            {
                throw new ArgumentException(
                    $"Slice {slice.Index} exceeded maximum signals per slice ({MaxSignalsPerSlice}).",
                    nameof(slices));
            }
            if (totalSignalsSeen + signals.Count > MaxTotalSignals)
            {
                throw new ArgumentException(
                    $"Input exceeded maximum total signals ({MaxTotalSignals}).",
                    nameof(slices));
            }
            totalSignalsSeen += signals.Count;

            var sliceActors = new Dictionary<string, ActorFeatureAccumulator>(StringComparer.Ordinal);
            int sliceEvaluated = 0;
            int sliceDuplicates = 0;
            int sliceInvalid = 0;

            for (int i = 0; i < signals.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();

                BehaviorSignal? signal = signals[i];
                if (!TryValidateSignal(signal, out ApprovedRuleDefinition? rule) || signal is null || rule is null
                    || slice.Hooks is not null && rule.ExpectedKind is "api.signal" or "api.call"
                        && !rule.SupportsHook(signal, slice.Hooks))
                {
                    sliceInvalid++;
                    runInvalidRejected++;
                    RecordGap("invalid_or_unapproved_signal_rejected", sliceGapReasons, runGapReasons);
                    continue;
                }

                string reference = signal.Reference.Trim();
                if (!seenRunReferences.Add(reference))
                {
                    sliceDuplicates++;
                    runDuplicatesSkipped++;
                    continue;
                }

                string actor = signal.Actor.Trim();
                sliceEvaluated++;
                runSignalsEvaluated++;

                if (rule.Contributions.Length == 0)
                {
                    continue;
                }

                string[] techniques = BehaviorRuleCatalog.GetConservativeTechniques(rule.RuleId);
                if (!TryAddRuleContributions(sliceActors, actor, slice.Index, reference, rule, techniques))
                {
                    RecordGap("actor_table_capped", sliceGapReasons, runGapReasons);
                }
            }

            bool sliceHasGaps = sliceGapReasons.Count > 0;
            CoverageQuality sliceCoverage = DetermineCoverage(sliceEvaluated, sliceHasGaps, sliceGapReasons);
            AxisBestCandidate?[] sliceBest = SelectBestPerAxis(sliceActors, sliceHasGaps);
            AxisPrediction[] sliceAxes = BuildAxes(sliceBest, sliceHasGaps);

            sliceSnapshots.Add(new CategoryPredictionSnapshot(
                SliceIndex: slice.Index,
                EndUtc: slice.EndUtc,
                Coverage: sliceCoverage,
                HasGaps: sliceHasGaps,
                GapReasons: SortBounded(sliceGapReasons),
                ActiveAxes: CollectActiveAxes(sliceAxes),
                Axes: sliceAxes,
                SignalsEvaluated: sliceEvaluated,
                DuplicateReferencesSkipped: sliceDuplicates,
                InvalidSignalsRejected: sliceInvalid));

            bool sliceWasLossy = slice.Partial || slice.Hooks is { Partial: true }
                || slice.Signals is null
                || sliceInvalid > 0
                || sliceGapReasons.Contains("actor_table_capped");

            // Reconcile loss and gap boundaries symmetrically before merging this slice so a
            // partial, missing, or invalid-signal slice can never corroborate with either its
            // predecessor or its successor segment.
            if ((boundaryBeforeSlice || sliceWasLossy) && currentSegmentActors.Count > 0)
            {
                FoldSegmentIntoRunBest(currentSegmentActors, currentSegmentHadGap, runSegmentBestByAxis);
                currentSegmentActors.Clear();
                currentSegmentHadGap = false;
            }

            if (sliceWasLossy)
            {
                if (sliceActors.Count > 0)
                {
                    FoldSegmentIntoRunBest(sliceActors, segmentHadGap: true, runSegmentBestByAxis);
                }
                currentSegmentHadGap = false;
                previousSliceWasLossy = true;
            }
            else
            {
                if (WouldOverflowActorCap(currentSegmentActors, sliceActors))
                {
                    RecordGap("actor_table_capped", runGapReasons);
                    FoldSegmentIntoRunBest(currentSegmentActors, segmentHadGap: true, runSegmentBestByAxis);
                    currentSegmentActors.Clear();
                    currentSegmentHadGap = true;
                }

                if (sliceHasGaps)
                {
                    currentSegmentHadGap = true;
                }

                MergeActorsIntoSegment(currentSegmentActors, sliceActors);
                previousSliceWasLossy = false;
            }
        }

        // Fold the final continuity segment into the run-level best candidates.
        if (currentSegmentActors.Count > 0)
        {
            FoldSegmentIntoRunBest(currentSegmentActors, currentSegmentHadGap, runSegmentBestByAxis);
        }

        bool runHasGaps = runGapReasons.Count > 0;
        CoverageQuality runCoverage = DetermineCoverage(runSignalsEvaluated, runHasGaps, runGapReasons);
        AxisPrediction[] runAxes = BuildAxes(runSegmentBestByAxis, runHasGaps);

        var runSummary = new CategoryPredictionSnapshot(
            SliceIndex: prevIndex,
            EndUtc: prevEndUtc,
            Coverage: runCoverage,
            HasGaps: runHasGaps,
            GapReasons: SortBounded(runGapReasons),
            ActiveAxes: CollectActiveAxes(runAxes),
            Axes: runAxes,
            SignalsEvaluated: runSignalsEvaluated,
            DuplicateReferencesSkipped: runDuplicatesSkipped,
            InvalidSignalsRejected: runInvalidRejected);

        return new CategoryPredictionReport(
            ModelSchema: ModelSchema,
            ModelVersion: ModelVersion,
            RuleCatalogVersion: BehaviorRuleCatalog.CatalogVersion,
            Run: runId,
            Epoch: lastEpoch,
            RunSummary: runSummary,
            Slices: sliceSnapshots);
    }

    private static void ValidateSliceHeader(
        ObservationSlice slice,
        int position,
        ref Guid runId,
        int prevIndex,
        DateTimeOffset prevEndUtc)
    {
        if (slice.Run == Guid.Empty)
        {
            throw new ArgumentException($"Slice at position {position} has an empty Run identifier.", nameof(slice));
        }
        if (slice.Epoch == Guid.Empty)
        {
            throw new ArgumentException($"Slice at position {position} has an empty Epoch identifier.", nameof(slice));
        }
        if (position == 0)
        {
            runId = slice.Run;
        }
        else if (slice.Run != runId)
        {
            throw new ArgumentException($"Slice at position {position} belongs to a different Run than slice 0.", nameof(slice));
        }

        if (slice.Index < 1 || slice.Index <= prevIndex)
        {
            throw new ArgumentException(
                $"Slice at position {position} has non-monotonic Index {slice.Index} (previous {prevIndex}).",
                nameof(slice));
        }
        if (slice.EndUtc == default || slice.EndUtc < prevEndUtc)
        {
            throw new ArgumentException($"Slice {slice.Index} has invalid or backward EndUtc timestamp.", nameof(slice));
        }
        if (slice.Hooks is { } hooks && !hooks.IsValid(slice.ApiCalls))
        {
            throw new ArgumentException($"Slice {slice.Index} has inconsistent hook counters.", nameof(slice));
        }
        if (slice.ProcessStarts < 0
            || slice.FileReads < 0
            || slice.FileWrites < 0
            || slice.Renames < 0
            || slice.RegistryChanges < 0
            || slice.Connections < 0 || slice.ApiCalls < 0)
        {
            throw new ArgumentException($"Slice {slice.Index} contains negative delta counters.", nameof(slice));
        }
    }

    private static bool TryValidateSignal(BehaviorSignal? signal, out ApprovedRuleDefinition? rule)
    {
        rule = null;
        if (signal is null
            || signal.Count <= 0
            || !IsSafeToken(signal.Reference)
            || !IsSafeToken(signal.Actor)
            || !IsSafeToken(signal.Kind)
            || !BehaviorRuleCatalog.TryGetRule(signal.Code, out rule)
            || rule is null)
        {
            return false;
        }

        return rule.ExpectedKind is "api.call" or "api.signal"
            ? signal.Kind == rule.ExpectedKind
            : string.Equals(signal.Kind.Trim(), rule.ExpectedKind, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsSafeToken(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        ReadOnlySpan<char> trimmed = value.AsSpan().Trim();
        if (trimmed.Length == 0 || trimmed.Length > MaxIdentifierLength)
        {
            return false;
        }

        for (int i = 0; i < trimmed.Length; i++)
        {
            if (char.IsControl(trimmed[i]))
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryAddRuleContributions(
        Dictionary<string, ActorFeatureAccumulator> actors,
        string actor,
        int sliceIndex,
        string reference,
        ApprovedRuleDefinition rule,
        string[] techniques)
    {
        if (!actors.TryGetValue(actor, out ActorFeatureAccumulator? acc))
        {
            if (actors.Count >= MaxTrackedActorsPerSegment)
            {
                return false;
            }

            acc = new ActorFeatureAccumulator(actor);
            actors.Add(actor, acc);
        }

        for (int i = 0; i < rule.Contributions.Length; i++)
        {
            AxisFeatureContribution contrib = rule.Contributions[i];
            var item = new CategoryEvidenceItem(
                SliceIndex: sliceIndex,
                Actor: actor,
                SignalReference: reference,
                RuleCode: rule.RuleId,
                Kind: rule.ExpectedKind,
                FeatureId: contrib.FeatureId,
                Points: contrib.Points,
                IsPrimary: contrib.IsPrimary,
                IsStrong: contrib.IsStrong,
                Techniques: techniques);
            acc.TryRecord(contrib.Axis, item);
        }

        return true;
    }

    private static bool WouldOverflowActorCap(
        Dictionary<string, ActorFeatureAccumulator> currentSegmentActors,
        Dictionary<string, ActorFeatureAccumulator> sliceActors)
    {
        int available = MaxTrackedActorsPerSegment - currentSegmentActors.Count;
        if (sliceActors.Count <= available)
        {
            return false;
        }

        int newActors = 0;
        foreach (string actor in sliceActors.Keys)
        {
            if (!currentSegmentActors.ContainsKey(actor))
            {
                newActors++;
                if (newActors > available)
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static void MergeActorsIntoSegment(
        Dictionary<string, ActorFeatureAccumulator> segmentActors,
        Dictionary<string, ActorFeatureAccumulator> sliceActors)
    {
        foreach ((string actor, ActorFeatureAccumulator sliceAcc) in sliceActors)
        {
            if (segmentActors.TryGetValue(actor, out ActorFeatureAccumulator? existing))
            {
                existing.MergeFrom(sliceAcc);
            }
            else
            {
                segmentActors.Add(actor, sliceAcc);
            }
        }
    }

    private static void FoldSegmentIntoRunBest(
        Dictionary<string, ActorFeatureAccumulator> segmentActors,
        bool segmentHadGap,
        AxisBestCandidate?[] runBestByAxis)
    {
        AxisBestCandidate?[] segBest = SelectBestPerAxis(segmentActors, segmentHadGap);
        for (int axisIndex = 0; axisIndex < s_radarAxes.Length; axisIndex++)
        {
            AxisBestCandidate? candidate = segBest[axisIndex];
            if (candidate is null)
            {
                continue;
            }

            AxisBestCandidate? existing = runBestByAxis[axisIndex];
            if (existing is null || IsBetterCandidate(candidate, existing))
            {
                runBestByAxis[axisIndex] = candidate;
            }
        }
    }

    private static AxisBestCandidate?[] SelectBestPerAxis(
        Dictionary<string, ActorFeatureAccumulator> actors,
        bool segmentHasGap)
    {
        var bestByAxis = new AxisBestCandidate?[s_radarAxes.Length];
        if (actors.Count == 0)
        {
            return bestByAxis;
        }

        for (int i = 0; i < s_radarAxes.Length; i++)
        {
            BehaviorCategoryAxis axis = s_radarAxes[i];
            if (!BehaviorRuleCatalog.HasDirectApprovedSignals(axis))
            {
                continue;
            }

            AxisBestCandidate? best = null;
            foreach (ActorFeatureAccumulator acc in actors.Values)
            {
                AxisBestCandidate? candidate = acc.EvaluateAxis(axis, segmentHasGap);
                if (candidate is not null && (best is null || IsBetterCandidate(candidate, best)))
                {
                    best = candidate;
                }
            }

            bestByAxis[i] = best;
        }

        return bestByAxis;
    }

    private static AxisPrediction[] BuildAxes(AxisBestCandidate?[] bestByAxis, bool hasGap)
    {
        var result = new AxisPrediction[s_radarAxes.Length];
        for (int i = 0; i < s_radarAxes.Length; i++)
        {
            BehaviorCategoryAxis axis = s_radarAxes[i];
            if (!BehaviorRuleCatalog.HasDirectApprovedSignals(axis))
            {
                result[i] = new AxisPrediction(
                    Axis: axis,
                    Level: PredictionLevel.Unknown,
                    RadarScore: 0,
                    IsUnknown: true,
                    HasDirectApprovedSignals: false,
                    LeadActor: null,
                    CappedByGap: false,
                    Evidence: [],
                    Caveat: BehaviorRuleCatalog.GetUnsupportedCaveat(axis));
                continue;
            }

            AxisBestCandidate? candidate = bestByAxis[i];
            if (candidate is null)
            {
                result[i] = new AxisPrediction(
                    Axis: axis,
                    Level: PredictionLevel.Unknown,
                    RadarScore: 0,
                    IsUnknown: true,
                    HasDirectApprovedSignals: true,
                    LeadActor: null,
                    CappedByGap: false,
                    Evidence: [],
                    Caveat: hasGap
                        ? "Unknown: no qualifying evidence observed for this axis; telemetry had partial coverage or gaps, so absence does not establish safety."
                        : "Unknown: no qualifying evidence observed for this axis; absence of signals does not establish safety.");
                continue;
            }

            PredictionLevel level = candidate.Level;
            int score = candidate.RadarScore;
            bool capped = candidate.CappedByGap;

            if (hasGap && level == PredictionLevel.High)
            {
                level = PredictionLevel.Moderate;
                score = Math.Min(score, GapScoreCap);
                capped = true;
            }

            result[i] = new AxisPrediction(
                Axis: axis,
                Level: level,
                RadarScore: score,
                IsUnknown: level == PredictionLevel.Unknown,
                HasDirectApprovedSignals: true,
                LeadActor: candidate.Actor,
                CappedByGap: capped,
                Evidence: candidate.Evidence,
                Caveat: BuildCaveat(axis, level, capped, hasGap,
                    candidate.Evidence.Any(static item => item.Kind == "api.signal")));
        }

        return result;
    }

    private static bool IsBetterCandidate(AxisBestCandidate candidate, AxisBestCandidate existing)
    {
        if (candidate.Level != existing.Level)
        {
            return candidate.Level > existing.Level;
        }
        if (candidate.RadarScore != existing.RadarScore)
        {
            return candidate.RadarScore > existing.RadarScore;
        }
        if (candidate.Evidence.Count != existing.Evidence.Count)
        {
            return candidate.Evidence.Count > existing.Evidence.Count;
        }

        return string.CompareOrdinal(candidate.Actor, existing.Actor) < 0;
    }

    private static string BuildCaveat(
        BehaviorCategoryAxis axis,
        PredictionLevel level,
        bool cappedByGap,
        bool hasGap,
        bool includesHook)
    {
        string baseNote = axis switch
        {
            _ when includesHook =>
                "Includes a guest hook report. Check independent evidence to determine the outcome and intent.",
            BehaviorCategoryAxis.Stealer when level == PredictionLevel.Low =>
                "Contextual credential-adjacent signal only; a single read or listing does not establish credential theft.",
            BehaviorCategoryAxis.Ransomware when level == PredictionLevel.Low =>
                "Unconfirmed rename burst or utility signal; batch renaming or encryption utilities can be benign without corroboration.",
            BehaviorCategoryAxis.Installer or BehaviorCategoryAxis.Updater =>
                "Setup and update signals overlap with administrative or dual-use persistence patterns; review linked rules.",
            BehaviorCategoryAxis.Backdoor or BehaviorCategoryAxis.Loader =>
                "Evidence-linked behavioral indicator from open v2 rules only; does not confirm execution outcome or payload intent.",
            _ =>
                "Evidence-linked indicator from reviewed open v2 signals only; review linked rules and actor context.",
        };

        if (cappedByGap)
        {
            return baseNote + " Confidence capped at Moderate due to partial telemetry or observation gaps.";
        }

        return hasGap ? baseNote + " Telemetry had partial coverage or gaps." : baseNote;
    }

    private static void RecordGap(string reason, HashSet<string> reasons)
    {
        if (reasons.Count < MaxGapReasons)
        {
            _ = reasons.Add(reason);
        }
    }

    private static void RecordGap(string reason, HashSet<string> sliceReasons, HashSet<string> runReasons)
    {
        RecordGap(reason, sliceReasons);
        RecordGap(reason, runReasons);
    }

    private static CoverageQuality DetermineCoverage(
        int signalsEvaluated,
        bool hasGaps,
        HashSet<string> gapReasons)
    {
        if (gapReasons.Contains("slice_index_gap")
            || gapReasons.Contains("leading_slice_gap")
            || gapReasons.Contains("epoch_changed"))
        {
            return CoverageQuality.Gapped;
        }
        if (hasGaps)
        {
            return CoverageQuality.Partial;
        }

        return signalsEvaluated == 0 ? CoverageQuality.Empty : CoverageQuality.Complete;
    }

    private static BehaviorCategoryAxis[] CollectActiveAxes(AxisPrediction[] axes)
    {
        var active = new List<BehaviorCategoryAxis>();
        for (int i = 0; i < axes.Length; i++)
        {
            if (!axes[i].IsUnknown)
            {
                active.Add(axes[i].Axis);
            }
        }

        return [.. active];
    }

    private static string[] SortBounded(HashSet<string> values)
    {
        if (values.Count == 0)
        {
            return [];
        }

        int count = Math.Min(values.Count, MaxGapReasons);
        string[] sorted = new string[values.Count];
        values.CopyTo(sorted);
        Array.Sort(sorted, StringComparer.Ordinal);
        return sorted.Length == count ? sorted : sorted[..count];
    }

    private static bool IsThreatAxis(BehaviorCategoryAxis axis) =>
        axis is BehaviorCategoryAxis.Stealer
            or BehaviorCategoryAxis.Ransomware
            or BehaviorCategoryAxis.Backdoor
            or BehaviorCategoryAxis.Miner
            or BehaviorCategoryAxis.Worm
            or BehaviorCategoryAxis.Loader;

    private sealed record AxisBestCandidate(
        string Actor,
        PredictionLevel Level,
        int RadarScore,
        bool CappedByGap,
        IReadOnlyList<CategoryEvidenceItem> Evidence);

    private sealed class ActorFeatureAccumulator
    {
        private readonly string _actor;
        private readonly Dictionary<string, CategoryEvidenceItem>?[] _featuresByAxis =
            new Dictionary<string, CategoryEvidenceItem>?[s_radarAxes.Length];

        internal ActorFeatureAccumulator(string actor)
        {
            _actor = actor;
        }

        internal void TryRecord(BehaviorCategoryAxis axis, CategoryEvidenceItem item)
        {
            int idx = (int)axis;
            Dictionary<string, CategoryEvidenceItem>? features = _featuresByAxis[idx];
            if (features is null)
            {
                features = new Dictionary<string, CategoryEvidenceItem>(StringComparer.Ordinal);
                _featuresByAxis[idx] = features;
            }

            // Dedup per (Actor, FeatureId): repeated hits on the same feature never stack,
            // while a stronger reviewed variant in the same feature group replaces a weaker one.
            if (!features.TryGetValue(item.FeatureId, out CategoryEvidenceItem? existing)
                || item.Points > existing.Points
                || (item.Points == existing.Points && item.IsStrong && !existing.IsStrong))
            {
                features[item.FeatureId] = item;
            }
        }

        internal void MergeFrom(ActorFeatureAccumulator other)
        {
            for (int i = 0; i < _featuresByAxis.Length; i++)
            {
                Dictionary<string, CategoryEvidenceItem>? otherFeatures = other._featuresByAxis[i];
                if (otherFeatures is null)
                {
                    continue;
                }

                var axis = (BehaviorCategoryAxis)i;
                foreach (CategoryEvidenceItem item in otherFeatures.Values)
                {
                    TryRecord(axis, item);
                }
            }
        }

        internal AxisBestCandidate? EvaluateAxis(BehaviorCategoryAxis axis, bool segmentHasGap)
        {
            Dictionary<string, CategoryEvidenceItem>? features = _featuresByAxis[(int)axis];
            if (features is null || features.Count == 0)
            {
                return null;
            }

            bool hasPrimary = false;
            foreach (CategoryEvidenceItem item in features.Values)
            {
                if (item.IsPrimary)
                {
                    hasPrimary = true;
                    break;
                }
            }

            if (!hasPrimary)
            {
                return null;
            }

            int rawSum = 0;
            bool hasStrong = false;
            var evidence = new List<CategoryEvidenceItem>(features.Count);
            foreach (CategoryEvidenceItem item in features.Values)
            {
                rawSum += item.Points;
                hasStrong |= item.IsStrong;
                evidence.Add(item);
            }

            evidence.Sort(static (left, right) =>
            {
                int cmp = right.Points.CompareTo(left.Points);
                if (cmp != 0)
                {
                    return cmp;
                }
                cmp = left.SliceIndex.CompareTo(right.SliceIndex);
                if (cmp != 0)
                {
                    return cmp;
                }

                return string.CompareOrdinal(left.FeatureId, right.FeatureId);
            });

            if (evidence.Count > MaxEvidencePerAxis)
            {
                evidence.RemoveRange(MaxEvidencePerAxis, evidence.Count - MaxEvidencePerAxis);
            }

            int boundedScore = Math.Min(100, rawSum);
            int featureCount = features.Count;
            bool isThreat = IsThreatAxis(axis);
            PredictionLevel level;
            bool cappedByGap = false;

            bool meetsHigh = isThreat
                ? boundedScore >= HighThreshold && featureCount >= 2 && hasStrong
                : boundedScore >= HighThreshold && featureCount >= 3;

            if (meetsHigh)
            {
                if (segmentHasGap)
                {
                    level = PredictionLevel.Moderate;
                    boundedScore = Math.Min(boundedScore, GapScoreCap);
                    cappedByGap = true;
                }
                else
                {
                    level = PredictionLevel.High;
                }
            }
            else if (boundedScore >= ModerateThreshold && (featureCount >= 2 || hasStrong))
            {
                level = PredictionLevel.Moderate;
            }
            else
            {
                level = PredictionLevel.Low;
                boundedScore = Math.Min(boundedScore, LowScoreCap);
            }

            return new AxisBestCandidate(_actor, level, boundedScore, cappedByGap, evidence);
        }
    }
}
