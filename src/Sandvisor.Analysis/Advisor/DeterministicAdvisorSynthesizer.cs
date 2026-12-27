using System.Collections.ObjectModel;

namespace Sandvisor.Analysis;

internal static class DeterministicAdvisorSynthesizer
{
    internal static AdvisorReport BuildFallbackReport(
        ValidatedAdvisorInput validated,
        EvidenceCatalog catalog,
        AdvisorFallbackReason reason,
        string? providerName,
        bool contextTruncated,
        AdvisorOptions options)
    {
        List<AdvisorClaim> facts = BuildDeterministicFacts(catalog, options.MaxFacts);
        List<string> limitations = BuildMandatoryLimitations(validated, reason, contextTruncated, options.MaxLimitations);
        (AdvisorClaim hypothesis, List<string> alternatives) = BuildHypothesisAndAlternatives(
            validated,
            catalog,
            options.MaxAlternatives);

        return new AdvisorReport(
            validated.Mode,
            validated.Run,
            validated.Epoch,
            validated.Slices.Count,
            validated.PartialCoverage,
            AdvisorReportSource.DeterministicFallback,
            reason,
            providerName,
            hypothesis,
            alternatives.AsReadOnly(),
            facts.AsReadOnly(),
            limitations.AsReadOnly(),
            catalog.Links,
            catalog.TechniqueIds,
            contextTruncated);
    }

    internal static List<string> BuildMandatoryLimitations(
        ValidatedAdvisorInput validated,
        AdvisorFallbackReason fallbackReason,
        bool contextTruncated,
        int maxLimitations)
    {
        var limits = new List<string>();
        void Add(string text)
        {
            if (limits.Count < maxLimitations && !limits.Contains(text, StringComparer.Ordinal))
            {
                limits.Add(text);
            }
        }

        if (validated.Mode == AdvisorMode.OnDemand)
        {
            Add("On-demand analysis reflects only the current observation prefix; final postmortem artifact metrics are pending until the run ends.");
        }

        if (validated.Slices.Any(static slice => slice.Hooks is not null))
        {
            Add("Guest API reports describe attempts. Return values and nearby ETW events cannot establish a shared target, an effect or intent.");
        }

        if (validated.Slices.Count == 0)
        {
            Add("No observation slices are present yet. Absence of telemetry cannot establish safety.");
        }
        else if (validated.Slices.Any(static s => s.Partial))
        {
            Add("One or more observation slices report partial coverage, so unmonitored activity may be missing.");
        }

        if (validated.FinalArtifacts is { Partial: true })
        {
            Add("Final artifact metrics are partial; additional file changes may not be represented.");
        }

        if (validated.InspectedArtifacts.Any(static s => s.EntropyBand == ArtifactEntropyBand.High || s.Signature == ArtifactSignatureKind.UnknownBinary))
        {
            Add(ArtifactStreamAnalyzer.HighEntropyOrUnknownCaveat);
        }

        if (validated.InspectedArtifacts.Any(static s => s.Truncated))
        {
            Add(ArtifactStreamAnalyzer.TruncationCaveat);
        }

        if (validated.InspectedArtifacts.Any(static s => s.BaselineComparison?.ComparisonIncomplete == true))
        {
            Add("At least one artifact baseline comparison was incomplete due to stream truncation.");
        }

        if (validated.Scores.BySlice.Count > 0)
        {
            Add(validated.Scores.ReviewSlices == 0 && validated.Scores.RoutineSlices == 0
                ? "Experimental suspicion scores abstained or were unavailable across all slices; abstentions never imply benign behavior or disagreement with rules."
                : "Experimental slice suspicion scores are advisory estimates only and cannot establish malicious or benign intent on their own.");
        }

        if (validated.TotalSignals > 0 || validated.NetworkAlertSignals > 0)
        {
            Add("Rule matches, network alerts, and candidate ATT&CK associations identify patterns for review rather than confirmed malicious intent.");
        }

        if (contextTruncated)
        {
            Add("Structured model context was bounded to fit the token budget; full counts remain reflected in aggregate totals.");
        }

        if (fallbackReason is not AdvisorFallbackReason.None and not AdvisorFallbackReason.NoProviderConfigured)
        {
            Add($"Deterministic summary was used because local model synthesis did not pass validation ({fallbackReason}).");
        }

        if (limits.Count == 0)
        {
            Add("Minimized telemetry excludes raw paths, arguments, and payloads; absence of alerts cannot prove safety.");
        }

        return limits;
    }

    private static (AdvisorClaim Hypothesis, List<string> Alternatives) BuildHypothesisAndAlternatives(
        ValidatedAdvisorInput validated,
        EvidenceCatalog catalog,
        int maxAlternatives)
    {
        var alternatives = new List<string>();
        void AddAlt(string text)
        {
            if (alternatives.Count < maxAlternatives && !alternatives.Contains(text, StringComparer.Ordinal))
            {
                alternatives.Add(text);
            }
        }

        bool hasActivity = validated.TotalProcessStarts > 0 || validated.TotalFileReads > 0
            || validated.TotalFileWrites > 0 || validated.TotalRenames > 0
            || validated.TotalRegistryChanges > 0 || validated.TotalConnections > 0
            || validated.Slices.Any(static slice => slice.ApiCalls > 0 || slice.Hooks is not null)
            || validated.TotalSignals > 0 || validated.InspectedArtifacts.Count > 0;

        string sliceNoun = AdvisorValidation.Plural(validated.Slices.Count, "slice", "slices");
        if (validated.Slices.Count == 0 || !hasActivity)
        {
            AddAlt("The process may still be initializing, exited immediately, or performed actions outside observed telemetry channels.");
            string emptyText = validated.Slices.Count == 0
                ? "No observation slices have been recorded yet, so program intent cannot be evaluated."
                : $"No operational activity or rule findings were recorded across {validated.Slices.Count} {sliceNoun}; intent cannot be evaluated.";
            return (new AdvisorClaim(emptyText, []), alternatives);
        }

        ReadOnlyCollection<string> topEvidenceIds = SelectHeadlineEvidenceIds(catalog);
        string scopeLabel = validated.Mode == AdvisorMode.OnDemand
            ? $"prefix of {validated.Slices.Count} {sliceNoun}"
            : $"{validated.Slices.Count} {sliceNoun}";
        string scoreClause = FormatScoreProgressionPhrase(validated.Scores);

        if (validated.SuspiciousSignals > 0)
        {
            string networkClause = validated.NetworkAlertSignals > 0
                ? $" including {validated.NetworkAlertSignals} network {AdvisorValidation.Plural(validated.NetworkAlertSignals, "alert", "alerts")}"
                : string.Empty;
            string techClause = catalog.TechniqueIds.Count > 0
                ? $" with {catalog.TechniqueIds.Count} candidate ATT&CK {AdvisorValidation.Plural(catalog.TechniqueIds.Count, "association", "associations")}"
                : string.Empty;
            string text =
                $"Observed {validated.SuspiciousSignals} suspicious {AdvisorValidation.Plural(validated.SuspiciousSignals, "signal", "signals")} ({validated.TotalSignals} total{networkClause}{techClause}) across {scopeLabel}.{scoreClause} Inspect the linked evidence before assigning intent.";

            AddAlt("Installers, updaters, archive tools, and administrative utilities can trigger generic behavioral or network rules without malicious intent.");
            if (validated.TotalFileWrites > 0 && validated.TotalRenames > 0)
            {
                AddAlt("Document editors, sync clients, and backup tools routinely write temporary files and rename them into place.");
            }

            if (validated.NetworkAlertSignals > 0 || validated.TotalConnections > 0)
            {
                AddAlt("Routine telemetry, update checks, or local protocol handshakes can trigger network signatures.");
            }

            return (new AdvisorClaim(text, topEvidenceIds), alternatives);
        }

        if (validated.TotalFileWrites > 0 && validated.TotalRenames > 0)
        {
            bool changed = validated.InspectedArtifacts.Any(static s => s.BaselineComparison?.ContentChanged == true);
            bool highEntropy = validated.InspectedArtifacts.Any(static s => s.EntropyBand == ArtifactEntropyBand.High);
            string streamNote = changed
                ? " A file differs from its baseline. Format conversion or compression could explain the change."
                : highEntropy
                    ? " An inspected file has high entropy. Compression can produce this result."
                    : string.Empty;
            string text =
                $"Recorded {validated.TotalFileWrites} file {AdvisorValidation.Plural(validated.TotalFileWrites, "write", "writes")} and {validated.TotalRenames} {AdvisorValidation.Plural(validated.TotalRenames, "rename", "renames")} across {scopeLabel}, suggesting file staging, conversion, or replacement.{streamNote}{scoreClause}";

            AddAlt("Routine document saves, archive extraction or compression, software updates, and backup workflows produce similar write-and-rename patterns.");
            if (changed || highEntropy)
            {
                AddAlt("Compressed archives, media encoders, and packaged installers naturally produce high-entropy or unknown binary headers.");
            }

            return (new AdvisorClaim(text, topEvidenceIds), alternatives);
        }

        if (validated.TotalSignals > 0)
        {
            string text =
                $"Recorded {validated.TotalSignals} informational rule {AdvisorValidation.Plural(validated.TotalSignals, "finding", "findings")} across {scopeLabel} with no suspicious rule escalations.{scoreClause}";
            AddAlt("Ordinary startup sequences, configuration queries, and helper utilities routinely trigger informational observations.");
            return (new AdvisorClaim(text, topEvidenceIds), alternatives);
        }

        if (validated.Scores.ReviewSlices > 0)
        {
            int peakPct = validated.Scores.PeakReviewPreference.HasValue
                ? (int)Math.Round(validated.Scores.PeakReviewPreference.Value * 100.0, MidpointRounding.AwayFromZero)
                : 0;
            string text =
                $"Experimental scoring favored review in {validated.Scores.ReviewSlices} of {validated.Scores.ScoredSlices} scored {AdvisorValidation.Plural(validated.Scores.ScoredSlices, "slice", "slices")} (peak {peakPct}/100 at slice {validated.Scores.PeakReviewSliceIndex}) without matching behavior rules or network alerts. Experimental preference alone cannot establish malicious behavior.";
            AddAlt("Unusual but benign startup timing, transient I/O bursts, or out-of-distribution utility behavior can elevate experimental scores.");
            return (new AdvisorClaim(text, topEvidenceIds), alternatives);
        }

        if (validated.TotalConnections > 0)
        {
            string text =
                $"Observed {validated.TotalConnections} network {AdvisorValidation.Plural(validated.TotalConnections, "connection", "connections")} across {scopeLabel} without rule alerts.{scoreClause}";
            AddAlt("Update checks, license verification, local IPC, or service health probes commonly initiate connections.");
            return (new AdvisorClaim(text, topEvidenceIds), alternatives);
        }

        if (catalog.Links.LastOrDefault(static link => link.Kind == AdvisorEvidenceKind.HookSummary) is { } hooks)
        {
            AddAlt("Routine applications and system libraries can make these requests during normal operation.");
            return (new AdvisorClaim($"The guest reported API activity across {scopeLabel}. "
                + $"The observations alone cannot establish intent.{scoreClause}", [hooks.EvidenceId]), alternatives);
        }

        string baselineText =
            $"Observed activity counts across {scopeLabel} with no rule findings.{scoreClause} Recorded counts alone do not establish a specific intent.";
        AddAlt("Standard application startup, initialization, or idle execution can account for these baseline observations.");
        return (new AdvisorClaim(baselineText, topEvidenceIds), alternatives);
    }

    private static string FormatScoreProgressionPhrase(ScoreAggregate scores)
    {
        if (scores.BySlice.Count == 0)
        {
            return string.Empty;
        }

        if (scores.ReviewSlices > 0)
        {
            int peakPct = scores.PeakReviewPreference.HasValue
                ? (int)Math.Round(scores.PeakReviewPreference.Value * 100.0, MidpointRounding.AwayFromZero)
                : 0;
            return $" Experimental scoring favored review in {scores.ReviewSlices} of {scores.ScoredSlices} scored {AdvisorValidation.Plural(scores.ScoredSlices, "slice", "slices")} (peak {peakPct}/100).";
        }

        if (scores.RoutineSlices == 0)
        {
            if (scores.AbstainedSlices > 0 && scores.UnavailableSlices == 0)
            {
                return $" Experimental scoring abstained in all {scores.AbstainedSlices} scored {AdvisorValidation.Plural(scores.AbstainedSlices, "slice", "slices")} due to insufficient evidence.";
            }

            if (scores.AbstainedSlices > 0)
            {
                return $" Experimental scoring abstained in {scores.AbstainedSlices} {AdvisorValidation.Plural(scores.AbstainedSlices, "slice", "slices")} and left {scores.UnavailableSlices} unavailable due to insufficient evidence.";
            }

            return " Experimental scoring was unavailable across recorded slices.";
        }

        string abstainNote = scores.AbstainedSlices > 0 ? $" ({scores.AbstainedSlices} abstained)" : string.Empty;
        return $" Experimental scoring favored routine in {scores.RoutineSlices} of {scores.ScoredSlices} scored {AdvisorValidation.Plural(scores.ScoredSlices, "slice", "slices")}{abstainNote}.";
    }

    private static ReadOnlyCollection<string> SelectHeadlineEvidenceIds(EvidenceCatalog catalog)
    {
        var ids = new List<string>(4);
        foreach (AdvisorEvidenceLink link in catalog.Links)
        {
            if (link.Suspicious && ids.Count < 4)
            {
                ids.Add(link.EvidenceId);
            }
        }

        if (ids.Count == 0)
        {
            foreach (AdvisorEvidenceLink link in catalog.Links)
            {
                if (ids.Count >= 4)
                {
                    break;
                }

                ids.Add(link.EvidenceId);
            }
        }

        return ids.AsReadOnly();
    }

    private static List<AdvisorClaim> BuildDeterministicFacts(EvidenceCatalog catalog, int maxFacts)
    {
        var facts = new List<AdvisorClaim>(maxFacts);
        // Reserve one fact for the latest guest report even when the list is full of rule matches.
        AdvisorEvidenceLink? hook = catalog.Links.LastOrDefault(static link => link.Kind == AdvisorEvidenceKind.HookSummary);
        if (hook is not null && (maxFacts > 1 || !catalog.Links.Any(static link => link.Suspicious)))
        {
            facts.Add(new AdvisorClaim(hook.Summary + ".", [hook.EvidenceId]));
        }
        AppendFacts(catalog.Links, facts, maxFacts, primaryOnly: true);
        AppendFacts(catalog.Links, facts, maxFacts, primaryOnly: false);
        return facts;
    }

    private static void AppendFacts(
        IReadOnlyList<AdvisorEvidenceLink> links,
        List<AdvisorClaim> facts,
        int maxFacts,
        bool primaryOnly)
    {
        foreach (AdvisorEvidenceLink link in links)
        {
            if (facts.Count >= maxFacts)
            {
                break;
            }

            bool isPrimary = link.Kind is AdvisorEvidenceKind.BehaviorRule
                or AdvisorEvidenceKind.EtAlert
                or AdvisorEvidenceKind.NetworkAlert
                or AdvisorEvidenceKind.ArtifactStream
                or AdvisorEvidenceKind.ArtifactMetric;
            if (link.Kind != AdvisorEvidenceKind.HookSummary && isPrimary == primaryOnly)
            {
                facts.Add(new AdvisorClaim(link.Summary + ".", [link.EvidenceId]));
            }
        }
    }
}
