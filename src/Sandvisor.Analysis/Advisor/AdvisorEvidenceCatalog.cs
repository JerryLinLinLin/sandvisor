namespace Sandvisor.Analysis;

internal sealed record EvidenceCatalog(
    IReadOnlyList<AdvisorEvidenceLink> Links,
    IReadOnlyList<string> AllowedEvidenceIds,
    IReadOnlySet<string> AllowedEvidenceIdSet,
    IReadOnlyList<string> TechniqueIds,
    IReadOnlyDictionary<string, int> SignalCountsByEvidenceId);

internal static class AdvisorEvidenceCatalog
{
    internal static EvidenceCatalog Build(ValidatedAdvisorInput validated)
    {
        var links = new List<AdvisorEvidenceLink>();
        var allowedIds = new List<string>();
        var allowedSet = new HashSet<string>(StringComparer.Ordinal);
        var signalCounts = new Dictionary<string, int>(StringComparer.Ordinal);
        var techniqueOrigin = new Dictionary<string, (int SliceIndex, string Actor, bool Suspicious)>(StringComparer.Ordinal);

        void AddLink(AdvisorEvidenceLink link, int? count = null)
        {
            if (!allowedSet.Add(link.EvidenceId))
            {
                return;
            }

            links.Add(link);
            allowedIds.Add(link.EvidenceId);
            if (count.HasValue)
            {
                signalCounts[link.EvidenceId] = count.Value;
            }
        }

        foreach (ValidatedSlice slice in validated.Slices)
        {
            foreach (ValidatedSignal signal in slice.Signals)
            {
                // A local Suricata rule ID does not identify its publisher.
                bool et = AdvisorValidation.IsEtRuleCode(signal.Code);
                string prefix = et ? "et:" : signal.IsNetworkAlert ? "network:" : "rule:";
                string evidenceId = prefix + signal.Reference;
                string summary = signal.IsNetworkAlert
                    ? $"Network alert {signal.Code} on {signal.Kind} (count {signal.Count}, slice {slice.Index})"
                    : $"{signal.Code} on {signal.Kind} (count {signal.Count}, slice {slice.Index})";

                AddLink(
                    new AdvisorEvidenceLink(
                        evidenceId,
                        et ? AdvisorEvidenceKind.EtAlert :
                            signal.IsNetworkAlert ? AdvisorEvidenceKind.NetworkAlert : AdvisorEvidenceKind.BehaviorRule,
                        slice.Index,
                        signal.Actor,
                        signal.Code,
                        summary,
                        signal.Suspicious),
                    signal.Count);

                foreach (string technique in signal.Techniques)
                {
                    // Keep the first witness intact. A later actor cannot change its severity.
                    techniqueOrigin.TryAdd(technique, (slice.Index, signal.Actor, signal.Suspicious));
                }
            }
        }

        // Counts are independently citable even if a run has no rule matches or model verdict.
        foreach (ValidatedSlice slice in validated.Slices)
        {
            if (slice.Hooks is { } hooks)
            {
                AddLink(HookLink(slice.Index, hooks));
            }
            if (slice.ProcessStarts == 0 && slice.FileReads == 0 && slice.FileWrites == 0 && slice.Renames == 0
                && slice.RegistryChanges == 0 && slice.Connections == 0 && slice.ApiCalls == 0)
            {
                continue;
            }
            AddLink(new AdvisorEvidenceLink(
                $"interval:{slice.Index}", AdvisorEvidenceKind.IntervalCounts, slice.Index, null, "observations",
                $"Interval {slice.Index} recorded {slice.ProcessStarts} starts, {slice.FileReads} reads, "
                + $"{slice.FileWrites} file creates or writes, {slice.Renames} renames, {slice.RegistryChanges} registry changes, "
                + $"{slice.Connections} network observations and {slice.ApiCalls} API receipts"
                + (slice.Partial ? " with partial coverage" : ""), false));
        }

        List<string> sortedTechniques = [.. techniqueOrigin.Keys];
        sortedTechniques.Sort(StringComparer.Ordinal);
        foreach (string technique in sortedTechniques)
        {
            (int sliceIndex, string actor, bool suspicious) = techniqueOrigin[technique];
            AddLink(new AdvisorEvidenceLink(
                $"attack:{technique}",
                AdvisorEvidenceKind.AttackTechnique,
                sliceIndex,
                actor,
                technique,
                $"Candidate ATT&CK association {technique} first noted at slice {sliceIndex}",
                suspicious));
        }

        foreach (ValidatedSlice slice in validated.Slices)
        {
            if (!validated.Scores.BySlice.TryGetValue(slice.Index, out SliceSuspicionScore? score))
            {
                continue;
            }

            AdvisorEvidenceLink? scoreLink = BuildScoreLink(slice.Index, score);
            if (scoreLink is not null)
            {
                AddLink(scoreLink);
            }
        }

        if (validated.FinalArtifacts is { } artifacts)
        {
            AddLink(new AdvisorEvidenceLink(
                "artifact:summary",
                AdvisorEvidenceKind.ArtifactMetric,
                SliceIndex: null,
                Actor: null,
                Identifier: "final-artifacts",
                Summary: $"Final artifact metrics: {artifacts.CreatedFiles} created, {artifacts.ModifiedFiles} modified, {artifacts.RenamedOrReplacedFiles} renamed or replaced, {artifacts.RetainedVersions} retained versions",
                Suspicious: false));

            foreach (ArtifactStreamSummary stream in validated.InspectedArtifacts)
            {
                string truncTag = stream.Truncated ? ", truncated" : string.Empty;
                string deltaTag = stream.BaselineComparison switch
                {
                    { ContentChanged: true, SignatureChanged: true } => ", changed and signature altered vs baseline",
                    { ContentChanged: true } => ", changed vs baseline",
                    { ContentChanged: false } => ", unchanged vs baseline",
                    { ContentChanged: null } => ", baseline comparison incomplete",
                    _ => string.Empty,
                };
                AddLink(new AdvisorEvidenceLink(
                    $"stream:{stream.ArtifactId}",
                    AdvisorEvidenceKind.ArtifactStream,
                    SliceIndex: null,
                    Actor: null,
                    Identifier: stream.ArtifactId,
                    Summary: $"Stream {stream.ArtifactId}: {stream.Signature}, entropy {AdvisorValidation.FormatDouble(stream.ShannonEntropy)} ({stream.EntropyBand}), {stream.BytesInspected} bytes inspected{truncTag}{deltaTag}",
                    Suspicious: false));
            }
        }

        return new EvidenceCatalog(
            links.AsReadOnly(),
            allowedIds.AsReadOnly(),
            allowedSet,
            sortedTechniques.AsReadOnly(),
            signalCounts);
    }

    // One link per interval, even for a hook-only signal without a matching rule.
    // Actor attribution is safe only if every row belongs to the same generation.
    private static AdvisorEvidenceLink HookLink(int index, HookFeatures hooks)
    {
        string categories = hooks.Categories.Length > 0
            ? $" Leading categories by calls/signals include {hooks.Categories}." : string.Empty;
        string coverage = hooks.Partial ? " Coverage is partial." : string.Empty;
        string summary = $"Guest hooks reported {hooks.Calls} classified API attempts and {hooks.Signals} signals "
            + $"in interval {index}. Return statuses included {hooks.Succeeded} successes, {hooks.Failed} failures "
            + $"and {hooks.Unknown} unknowns. {hooks.UnbackedCaller} calls had a guest-reported unbacked caller. "
            + $"{hooks.Pairs} possible ETW pairs add no operations. {hooks.Unclassified} calls were unclassified. "
            + $"{hooks.Unattributed} calls and {hooks.UnattributedSignals} signals lack attribution in this view."
            + categories + coverage;
        return new($"hook:{index}", AdvisorEvidenceKind.HookSummary, index, hooks.SoleActor,
            "guest-hooks-v1", summary.TrimEnd('.'), false);
    }

    private static AdvisorEvidenceLink? BuildScoreLink(int sliceIndex, SliceSuspicionScore score)
    {
        int pct = score.ReviewPreference.HasValue
            ? (int)Math.Round(score.ReviewPreference.Value * 100.0, MidpointRounding.AwayFromZero)
            : 0;

        return score.Outcome switch
        {
            ExperimentalScoreOutcome.Review when score.ReviewPreference.HasValue => new AdvisorEvidenceLink(
                $"score:slice-{sliceIndex}",
                AdvisorEvidenceKind.ExperimentalScore,
                sliceIndex,
                Actor: null,
                Identifier: $"slice-{sliceIndex}",
                Summary: $"Experimental scorer favored review ({pct}/100) at slice {sliceIndex}",
                Suspicious: true),
            ExperimentalScoreOutcome.Routine when score.ReviewPreference.HasValue => new AdvisorEvidenceLink(
                $"score:slice-{sliceIndex}",
                AdvisorEvidenceKind.ExperimentalScore,
                sliceIndex,
                Actor: null,
                Identifier: $"slice-{sliceIndex}",
                Summary: $"Experimental scorer favored routine ({pct}/100 review preference) at slice {sliceIndex}",
                Suspicious: false),
            ExperimentalScoreOutcome.Abstention => new AdvisorEvidenceLink(
                $"score:slice-{sliceIndex}",
                AdvisorEvidenceKind.ExperimentalScore,
                sliceIndex,
                Actor: null,
                Identifier: $"slice-{sliceIndex}",
                Summary: $"Experimental scorer abstained at slice {sliceIndex} due to insufficient evidence",
                Suspicious: false),
            _ => null,
        };
    }
}
