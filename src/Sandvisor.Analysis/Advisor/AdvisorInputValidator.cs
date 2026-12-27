using System.Collections.ObjectModel;

namespace Sandvisor.Analysis;

internal sealed record ValidatedSignal(
    int SliceIndex,
    string Reference,
    string Actor,
    string Code,
    string Kind,
    int Count,
    bool Suspicious,
    IReadOnlyList<string> Techniques,
    bool IsNetworkAlert);

internal sealed record ValidatedSlice(
    int Index,
    DateTimeOffset EndUtc,
    bool Partial,
    int ProcessStarts,
    int FileReads,
    int FileWrites,
    int Renames,
    int RegistryChanges,
    int Connections,
    int ApiCalls,
    IReadOnlyList<ValidatedSignal> Signals,
    HookFeatures? Hooks);

internal sealed record ScoreAggregate(
    IReadOnlyDictionary<int, SliceSuspicionScore> BySlice,
    int ScoredSlices,
    int RoutineSlices,
    int ReviewSlices,
    int AbstainedSlices,
    int UnavailableSlices,
    double? PeakReviewPreference,
    int? PeakReviewSliceIndex);

internal sealed record ValidatedAdvisorInput(
    AdvisorMode Mode,
    Guid? Run,
    Guid? Epoch,
    IReadOnlyList<ValidatedSlice> Slices,
    ScoreAggregate Scores,
    FinalArtifactMetrics? FinalArtifacts,
    IReadOnlyList<ArtifactStreamSummary> InspectedArtifacts,
    bool PartialCoverage,
    int TotalProcessStarts,
    int TotalFileReads,
    int TotalFileWrites,
    int TotalRenames,
    int TotalRegistryChanges,
    int TotalConnections,
    int TotalSignals,
    int SuspiciousSignals,
    int NetworkAlertSignals,
    int BehaviorRuleSignals);

internal static class AdvisorInputValidator
{
    internal static ValidatedAdvisorInput ValidateAndSnapshot(AdvisorRequest request)
    {
        ArgumentNullException.ThrowIfNull(request.Slices);

        if (request.Mode == AdvisorMode.OnDemand && request.FinalArtifacts is not null)
        {
            throw new ArgumentException("Final artifact metrics are only permitted in Postmortem mode.", nameof(request));
        }

        if (request.Slices.Count > AdvisorValidation.MaxSlices)
        {
            throw new ArgumentOutOfRangeException(nameof(request), $"Slice count exceeds limit of {AdvisorValidation.MaxSlices}.");
        }

        Guid? run = null;
        Guid? epoch = null;
        DateTimeOffset previousEnd = DateTimeOffset.MinValue;
        var seenReferences = new HashSet<string>(StringComparer.Ordinal);
        var slices = new List<ValidatedSlice>(request.Slices.Count);

        int processStarts = 0;
        int fileReads = 0;
        int fileWrites = 0;
        int renames = 0;
        int registryChanges = 0;
        int connections = 0;
        int totalSignals = 0;
        int suspiciousSignals = 0;
        int networkAlertSignals = 0;
        int behaviorRuleSignals = 0;
        bool anySlicePartial = false;

        for (int i = 0; i < request.Slices.Count; i++)
        {
            ObservationSlice slice = request.Slices[i]
                ?? throw new ArgumentException($"Slice at offset {i} is null.", nameof(request));

            int prior = i == 0 ? 0 : slices[^1].Index;
            ValidateSliceEnvelope(slice, prior, ref run, ref epoch, ref previousEnd);

            processStarts = CheckedAddBounded(processStarts, slice.ProcessStarts);
            fileReads = CheckedAddBounded(fileReads, slice.FileReads);
            fileWrites = CheckedAddBounded(fileWrites, slice.FileWrites);
            renames = CheckedAddBounded(renames, slice.Renames);
            registryChanges = CheckedAddBounded(registryChanges, slice.RegistryChanges);
            connections = CheckedAddBounded(connections, slice.Connections);
            if (slice.Hooks?.IsValid(slice.ApiCalls) == false)
            {
                throw new ArgumentException("Inconsistent guest hook counts or actor identity.", nameof(request));
            }
            HookFeatures? hooks = slice.Hooks is { } details ? HookFeatures.From(details.Copy()) : null;
            bool partial = slice.Partial || hooks?.Partial == true;
            anySlicePartial |= partial;

            ReadOnlyCollection<ValidatedSignal> signals = ValidateSliceSignals(
                slice,
                seenReferences,
                ref totalSignals,
                ref suspiciousSignals,
                ref networkAlertSignals,
                ref behaviorRuleSignals);

            slices.Add(new ValidatedSlice(
                slice.Index,
                slice.EndUtc,
                partial,
                slice.ProcessStarts,
                slice.FileReads,
                slice.FileWrites,
                slice.Renames,
                slice.RegistryChanges,
                slice.Connections,
                slice.ApiCalls,
                signals,
                hooks));
        }

        ScoreAggregate scores = ValidateScores(request.ExperimentalScores, slices.Select(static x => x.Index).ToHashSet());
        ReadOnlyCollection<ArtifactStreamSummary> inspected = ValidateFinalArtifacts(request.FinalArtifacts);

        bool partialCoverage = request.Mode == AdvisorMode.OnDemand
            || slices.Count == 0
            || anySlicePartial
            || (request.FinalArtifacts?.Partial ?? false)
            || inspected.Any(static s => s.Truncated || s.BaselineComparison?.ComparisonIncomplete == true);

        return new ValidatedAdvisorInput(
            request.Mode,
            run,
            epoch,
            slices.AsReadOnly(),
            scores,
            request.FinalArtifacts,
            inspected,
            partialCoverage,
            processStarts,
            fileReads,
            fileWrites,
            renames,
            registryChanges,
            connections,
            totalSignals,
            suspiciousSignals,
            networkAlertSignals,
            behaviorRuleSignals);
    }

    private static void ValidateSliceEnvelope(
        ObservationSlice slice,
        int previousIndex,
        ref Guid? run,
        ref Guid? epoch,
        ref DateTimeOffset previousEnd)
    {
        if (slice.Run == Guid.Empty)
        {
            throw new ArgumentException("Slice Run identifier must not be empty.", nameof(slice));
        }

        if (slice.Epoch == Guid.Empty)
        {
            throw new ArgumentException("Slice Epoch identifier must not be empty.", nameof(slice));
        }

        if (run is null)
        {
            run = slice.Run;
            epoch = slice.Epoch;
        }
        else if (slice.Run != run.Value || slice.Epoch != epoch!.Value)
        {
            throw new ArgumentException("All slices in a prefix must share the same Run and Epoch identifiers.", nameof(slice));
        }

        // A late-opening Inspector can receive a bounded tail. Keep original evidence indexes.
        if (slice.Index <= previousIndex || (slice.Index != previousIndex + 1 && !slice.Partial))
        {
            throw new ArgumentException("Missing history must be explicitly marked partial.", nameof(slice));
        }

        if (previousIndex > 0 && slice.EndUtc < previousEnd)
        {
            throw new ArgumentException($"Slice {slice.Index} timestamp precedes slice {slice.Index - 1}.", nameof(slice));
        }

        previousEnd = slice.EndUtc;

        AdvisorValidation.ValidateNonNegativeCount(slice.ProcessStarts, nameof(slice.ProcessStarts));
        AdvisorValidation.ValidateNonNegativeCount(slice.FileReads, nameof(slice.FileReads));
        AdvisorValidation.ValidateNonNegativeCount(slice.FileWrites, nameof(slice.FileWrites));
        AdvisorValidation.ValidateNonNegativeCount(slice.Renames, nameof(slice.Renames));
        AdvisorValidation.ValidateNonNegativeCount(slice.RegistryChanges, nameof(slice.RegistryChanges));
        AdvisorValidation.ValidateNonNegativeCount(slice.Connections, nameof(slice.Connections));
        AdvisorValidation.ValidateNonNegativeCount(slice.ApiCalls, nameof(slice.ApiCalls));
    }

    private static ReadOnlyCollection<ValidatedSignal> ValidateSliceSignals(
        ObservationSlice slice,
        HashSet<string> seenReferences,
        ref int totalSignals,
        ref int suspiciousSignals,
        ref int networkAlertSignals,
        ref int behaviorRuleSignals)
    {
        IReadOnlyList<BehaviorSignal> rawSignals = slice.Signals ?? [];
        if (rawSignals.Count > AdvisorValidation.MaxSignalsPerSlice)
        {
            throw new ArgumentOutOfRangeException(nameof(slice), $"Slice {slice.Index} exceeds {AdvisorValidation.MaxSignalsPerSlice} signals.");
        }

        if (totalSignals + rawSignals.Count > AdvisorValidation.MaxTotalSignals)
        {
            throw new ArgumentOutOfRangeException(nameof(slice), $"Total signals exceed limit of {AdvisorValidation.MaxTotalSignals}.");
        }

        var validated = new List<ValidatedSignal>(rawSignals.Count);
        Dictionary<(string Actor, HookCategory Category), long>? claimedApiSignals = null;
        foreach (BehaviorSignal signal in rawSignals)
        {
            if (signal is null)
            {
                throw new ArgumentException($"Null signal in slice {slice.Index}.", nameof(slice));
            }

            if (!AdvisorValidation.IsSafeRuleOrReferenceToken(signal.Reference))
            {
                throw new ArgumentException($"Signal reference in slice {slice.Index} is invalid or unsafe.", nameof(slice));
            }

            if (!seenReferences.Add(signal.Reference))
            {
                throw new ArgumentException($"Duplicate signal reference '{signal.Reference}' in run prefix.", nameof(slice));
            }

            if (!AdvisorValidation.IsSafeOpaqueAlias(signal.Actor))
            {
                throw new ArgumentException($"Signal actor alias in slice {slice.Index} must be a safe opaque identifier.", nameof(slice));
            }

            if (!AdvisorValidation.IsSafeRuleOrReferenceToken(signal.Code))
            {
                throw new ArgumentException($"Signal rule code in slice {slice.Index} is invalid or unsafe.", nameof(slice));
            }

            if (!AdvisorValidation.IsSafeKindToken(signal.Kind))
            {
                throw new ArgumentException($"Signal kind in slice {slice.Index} must be a lowercase event token (e.g. process.start).", nameof(slice));
            }

            if (signal.Count is < 1 or > AdvisorValidation.MaxCountValue)
            {
                throw new ArgumentOutOfRangeException(nameof(slice), $"Signal count in slice {slice.Index} must be positive.");
            }

            ReadOnlyCollection<string> techniques = ValidateTechniques(signal.Techniques, slice.Index);
            if (signal.Kind is "api.call" or "api.signal" || signal.Code.StartsWith("Hook.", StringComparison.OrdinalIgnoreCase))
            {
                // Unlike external rule codes, hook reports have a closed local taxonomy.
                // Do not use an arbitrary safe-looking token as model evidence.
                if (!BehaviorRuleCatalog.TryGetRule(signal.Code, out var rule)
                    || rule is not { ExpectedKind: "api.signal" or "api.call" }
                    || techniques.Any(id => !rule.ConservativeTechniques.Contains(id, StringComparer.Ordinal))
                    || slice.Hooks is null || !rule.SupportsHook(signal, slice.Hooks))
                {
                    throw new ArgumentException("Unknown or ungrounded guest hook rule.", nameof(slice));
                }

                if (rule.ExpectedKind == "api.signal" && rule.ReportCategory is HookCategory category)
                {
                    claimedApiSignals ??= new Dictionary<(string, HookCategory), long>();
                    (string Actor, HookCategory Category) key = (signal.Actor, category);
                    long updated = claimedApiSignals.GetValueOrDefault(key) + signal.Count;
                    int observed = slice.Hooks.Activities
                        .First(row => row.Actor == signal.Actor && row.Category == category).Signals;
                    if (updated > observed)
                    {
                        throw new ArgumentException("Unknown or ungrounded guest hook rule.", nameof(slice));
                    }

                    claimedApiSignals[key] = updated;
                }
            }
            bool isNetworkAlert = AdvisorValidation.IsNetworkRuleCode(signal.Code);
            if (isNetworkAlert)
            {
                networkAlertSignals++;
            }
            else
            {
                behaviorRuleSignals++;
            }

            if (signal.Suspicious)
            {
                suspiciousSignals++;
            }

            totalSignals++;
            validated.Add(new ValidatedSignal(
                slice.Index,
                signal.Reference,
                signal.Actor,
                signal.Code,
                signal.Kind,
                signal.Count,
                signal.Suspicious,
                techniques,
                isNetworkAlert));
        }

        return validated.AsReadOnly();
    }

    private static ReadOnlyCollection<string> ValidateTechniques(IReadOnlyList<string>? rawTechniques, int sliceIndex)
    {
        if (rawTechniques is null || rawTechniques.Count == 0)
        {
            return Array.AsReadOnly<string>([]);
        }

        if (rawTechniques.Count > AdvisorValidation.MaxTechniquesPerSignal)
        {
            throw new ArgumentOutOfRangeException(nameof(rawTechniques), $"Signal in slice {sliceIndex} exceeds {AdvisorValidation.MaxTechniquesPerSignal} techniques.");
        }

        var techniques = new List<string>(rawTechniques.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string technique in rawTechniques)
        {
            if (!AdvisorValidation.IsValidAttackTechniqueId(technique))
            {
                throw new ArgumentException($"Signal in slice {sliceIndex} contains an invalid ATT&CK technique ID.", nameof(rawTechniques));
            }

            if (seen.Add(technique))
            {
                techniques.Add(technique);
            }
        }

        return techniques.AsReadOnly();
    }

    private static ScoreAggregate ValidateScores(IReadOnlyList<SliceSuspicionScore>? rawScores, HashSet<int> indexes)
    {
        var bySlice = new Dictionary<int, SliceSuspicionScore>();
        int scored = 0;
        int routine = 0;
        int review = 0;
        int abstained = 0;
        int unavailable = 0;
        double? peakPref = null;
        int? peakSlice = null;

        if (rawScores is null)
        {
            return new ScoreAggregate(bySlice, 0, 0, 0, 0, 0, null, null);
        }

        foreach (SliceSuspicionScore score in rawScores)
        {
            if (score is null)
            {
                throw new ArgumentException("Experimental score entry must not be null.", nameof(rawScores));
            }

            if (!indexes.Contains(score.SliceIndex))
            {
                throw new ArgumentOutOfRangeException(nameof(rawScores), "Experimental score references a missing observation.");
            }

            if (!bySlice.TryAdd(score.SliceIndex, score))
            {
                throw new ArgumentException($"Duplicate experimental score for slice {score.SliceIndex}.", nameof(rawScores));
            }

            if (score.Outcome == ExperimentalScoreOutcome.Unavailable)
            {
                if (score.ReviewPreference is not null)
                {
                    throw new ArgumentException($"Unavailable experimental score for slice {score.SliceIndex} must not carry a numeric preference.", nameof(rawScores));
                }

                unavailable++;
                continue;
            }

            if (score.ReviewPreference is double pref)
            {
                if (!double.IsFinite(pref) || pref < 0.0 || pref > 1.0)
                {
                    throw new ArgumentOutOfRangeException(nameof(rawScores), $"Experimental score ReviewPreference for slice {score.SliceIndex} must be within [0, 1].");
                }
            }
            else if (score.Outcome != ExperimentalScoreOutcome.Abstention)
            {
                throw new ArgumentException($"Experimental score outcome {score.Outcome} for slice {score.SliceIndex} requires a ReviewPreference.", nameof(rawScores));
            }

            scored++;
            switch (score.Outcome)
            {
                case ExperimentalScoreOutcome.Routine:
                    routine++;
                    break;
                case ExperimentalScoreOutcome.Review:
                    review++;
                    if (score.ReviewPreference is double reviewPref && (peakPref is null || reviewPref > peakPref.Value))
                    {
                        peakPref = reviewPref;
                        peakSlice = score.SliceIndex;
                    }
                    break;
                case ExperimentalScoreOutcome.Abstention:
                    abstained++;
                    break;
            }
        }

        return new ScoreAggregate(bySlice, scored, routine, review, abstained, unavailable, peakPref, peakSlice);
    }

    private static ReadOnlyCollection<ArtifactStreamSummary> ValidateFinalArtifacts(FinalArtifactMetrics? metrics)
    {
        if (metrics is null)
        {
            return Array.AsReadOnly<ArtifactStreamSummary>([]);
        }

        AdvisorValidation.ValidateNonNegativeCount(metrics.CreatedFiles, nameof(metrics.CreatedFiles));
        AdvisorValidation.ValidateNonNegativeCount(metrics.ModifiedFiles, nameof(metrics.ModifiedFiles));
        AdvisorValidation.ValidateNonNegativeCount(metrics.RenamedOrReplacedFiles, nameof(metrics.RenamedOrReplacedFiles));
        AdvisorValidation.ValidateNonNegativeCount(metrics.DeletedFiles, nameof(metrics.DeletedFiles));
        AdvisorValidation.ValidateNonNegativeCount(metrics.RetainedVersions, nameof(metrics.RetainedVersions));
        AdvisorValidation.ValidateNonNegativeCount(metrics.ReadRequests, nameof(metrics.ReadRequests));
        AdvisorValidation.ValidateNonNegativeCount(metrics.WriteRequests, nameof(metrics.WriteRequests));

        IReadOnlyList<ArtifactStreamSummary> rawStreams = metrics.InspectedArtifacts ?? [];
        if (rawStreams.Count > AdvisorValidation.MaxInspectedArtifacts)
        {
            throw new ArgumentOutOfRangeException(nameof(metrics), $"Inspected artifact count exceeds limit of {AdvisorValidation.MaxInspectedArtifacts}.");
        }

        var validated = new List<ArtifactStreamSummary>(rawStreams.Count);
        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (ArtifactStreamSummary item in rawStreams)
        {
            if (item is null)
            {
                throw new ArgumentException("Inspected artifact summary must not be null.", nameof(metrics));
            }

            if (!AdvisorValidation.IsSafeOpaqueAlias(item.ArtifactId))
            {
                throw new ArgumentException("Inspected artifact ID must be a safe opaque alias without path characters.", nameof(metrics));
            }

            if (!seenIds.Add(item.ArtifactId))
            {
                throw new ArgumentException($"Duplicate inspected artifact ID '{item.ArtifactId}'.", nameof(metrics));
            }

            if (item.BytesInspected < 0 || !double.IsFinite(item.ShannonEntropy) || item.ShannonEntropy < 0.0 || item.ShannonEntropy > 8.0)
            {
                throw new ArgumentOutOfRangeException(nameof(metrics), $"Inspected artifact '{item.ArtifactId}' contains invalid byte count or entropy.");
            }

            validated.Add(item);
        }

        return validated.AsReadOnly();
    }

    private static int CheckedAddBounded(int current, int delta)
    {
        long sum = (long)current + delta;
        return sum > AdvisorValidation.MaxCountValue ? AdvisorValidation.MaxCountValue : (int)sum;
    }
}
