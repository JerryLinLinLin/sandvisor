using System.Text;
using System.Text.Json;

namespace Sandvisor.Analysis;

/// <summary>Builds bounded, privacy-minimized structured prompts for an injected local LLM provider.</summary>
public static class AdvisorPromptFormatter
{
    public const int PromptSchemaVersion = 1;

    private const string SystemInstructionsText =
        "You summarize sandboxed Windows behavioral telemetry for defensive review. "
        + "Return ONLY a single JSON object with keys: hypothesis (string), hypothesisEvidenceIds (string[]), "
        + "benignAlternatives (string[]), facts ([{text, evidenceIds}]), and limitations (string[]). "
        + "Every evidence ID must come verbatim from allowedEvidenceIds. "
        + "Never invent file paths, commands, payloads, or verdicts. "
        + "Candidate ATT&CK techniques are associations, not confirmed detections. "
        + "Experimental suspicion scores are advisory only, and abstentions never imply benign behavior or disagreement. "
        + "Unknown binary headers or high entropy are never proof of encryption.";

    private const string HookInstructions =
        " Guest hooks report attempts and signals. Return statuses cannot establish effects or intent. "
        + "A possible ETW pair is temporal context only. Never add it to operation counts or assume a common target.";

    public static LocalAdvisorModelRequest Format(AdvisorRequest request, AdvisorOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        AdvisorOptions effectiveOptions = options ?? new AdvisorOptions();
        effectiveOptions.Validate();

        ValidatedAdvisorInput validated = AdvisorInputValidator.ValidateAndSnapshot(request);
        EvidenceCatalog catalog = AdvisorEvidenceCatalog.Build(validated);
        return FormatValidated(validated, catalog, effectiveOptions);
    }

    internal static LocalAdvisorModelRequest FormatValidated(
        ValidatedAdvisorInput validated,
        EvidenceCatalog catalog,
        AdvisorOptions options)
    {
        string modeName = validated.Mode == AdvisorMode.Postmortem ? "postmortem" : "on-demand";
        PromptTotals totals = new(
            validated.TotalProcessStarts,
            validated.TotalFileReads,
            validated.TotalFileWrites,
            validated.TotalRenames,
            validated.TotalRegistryChanges,
            validated.TotalConnections,
            validated.TotalSignals,
            validated.SuspiciousSignals);

        List<PromptSliceRow> allSliceRows = BuildSliceRows(validated);
        List<PromptEvidenceRow> allEvidenceRows = BuildEvidenceRows(catalog);
        PromptScoreSummary? scoreSummary = BuildScoreSummary(validated.Scores);
        PromptArtifactSummary? artifactSummary = BuildArtifactSummary(validated);

        // Bound the first serialization too. Preserve a mix of relevant, recent and final evidence.
        int maxSlices = Math.Min(allSliceRows.Count, options.MaxContextBytes / 96);
        int maxEvidence = Math.Min(allEvidenceRows.Count, options.MaxContextBytes / 64);
        IReadOnlyList<string> visibleIds = [];
        bool truncated = false;
        string json;

        while (true)
        {
            List<PromptSliceRow> keptSlices = maxSlices < allSliceRows.Count
                ? SelectBoundedSlices(allSliceRows, maxSlices)
                : allSliceRows;
            List<PromptEvidenceRow> keptEvidence = maxEvidence < allEvidenceRows.Count
                ? SelectEvidence(allEvidenceRows, maxEvidence)
                : allEvidenceRows;

            bool isTruncated = truncated || keptSlices.Count < allSliceRows.Count || keptEvidence.Count < allEvidenceRows.Count;
            PromptContextDocument document = new(
                PromptSchemaVersion,
                modeName,
                validated.Slices.Count,
                validated.PartialCoverage,
                totals,
                keptSlices,
                keptEvidence,
                catalog.TechniqueIds,
                scoreSummary,
                artifactSummary,
                isTruncated);

            json = JsonSerializer.Serialize(document, AdvisorJsonContext.Default.PromptContextDocument);
            if (Encoding.UTF8.GetByteCount(json) <= options.MaxContextBytes)
            {
                truncated = isTruncated;
                visibleIds = keptEvidence.Select(static row => row.Id).ToList().AsReadOnly();
                break;
            }

            truncated = true;
            if (maxSlices > 4)
            {
                maxSlices = Math.Max(4, maxSlices / 2);
            }
            else if (maxEvidence > 8)
            {
                maxEvidence = Math.Max(8, maxEvidence / 2);
            }
            else if (maxSlices > 0)
            {
                maxSlices = 0;
            }
            else if (maxEvidence > 2)
            {
                maxEvidence = Math.Max(2, maxEvidence / 2);
            }
            else if (artifactSummary is { InspectedStreams.Count: > 0 })
            {
                artifactSummary = artifactSummary with { InspectedStreams = [] };
            }
            else if (maxEvidence > 0)
            {
                maxEvidence = 0;
            }
            else
            {
                PromptContextDocument minimal = document with
                {
                    Slices = [],
                    Evidence = [],
                    CandidateTechniques = [],
                    FinalArtifacts = null,
                    ExperimentalScores = null,
                    ContextTruncated = true,
                };
                json = JsonSerializer.Serialize(minimal, AdvisorJsonContext.Default.PromptContextDocument);
                break;
            }
        }

        return new LocalAdvisorModelRequest(
            PromptSchemaVersion,
            validated.Mode,
            validated.Slices.Any(static slice => slice.Hooks is not null)
                ? SystemInstructionsText + HookInstructions : SystemInstructionsText,
            json,
            visibleIds,
            options.MaxModelResponseBytes,
            truncated,
            Run: validated.Run ?? Guid.Empty,
            Epoch: validated.Epoch ?? Guid.Empty);
    }

    private static List<PromptSliceRow> BuildSliceRows(ValidatedAdvisorInput validated)
    {
        var rows = new List<PromptSliceRow>(validated.Slices.Count);
        foreach (ValidatedSlice slice in validated.Slices)
        {
            validated.Scores.BySlice.TryGetValue(slice.Index, out SliceSuspicionScore? score);
            double? preference = score is { Outcome: not ExperimentalScoreOutcome.Abstention and not ExperimentalScoreOutcome.Unavailable }
                ? score.ReviewPreference
                : null;

            rows.Add(new PromptSliceRow(
                slice.Index,
                (long)(slice.EndUtc - validated.Slices[0].EndUtc).TotalMilliseconds,
                slice.Partial,
                slice.ProcessStarts,
                slice.FileReads,
                slice.FileWrites,
                slice.Renames,
                slice.RegistryChanges,
                slice.Connections,
                slice.ApiCalls,
                slice.Signals.Count,
                score?.Outcome.ToString().ToLowerInvariant(),
                preference));
        }

        return rows;
    }

    private static List<PromptSliceRow> SelectBoundedSlices(List<PromptSliceRow> allRows, int maxCount)
    {
        if (maxCount <= 0)
        {
            return [];
        }

        if (allRows.Count <= maxCount)
        {
            return allRows;
        }

        var chosenIndices = new SortedSet<int> { 0, allRows.Count - 1 };
        List<int> ranked = [.. Enumerable.Range(0, allRows.Count)];
        ranked.Sort((left, right) =>
        {
            PromptSliceRow a = allRows[left];
            PromptSliceRow b = allRows[right];
            int scoreA = a.SignalCount * 10 + (a.ExperimentalOutcome == "review" ? 20 : 0) + (a.Renames > 0 ? 5 : 0);
            int scoreB = b.SignalCount * 10 + (b.ExperimentalOutcome == "review" ? 20 : 0) + (b.Renames > 0 ? 5 : 0);
            int cmp = scoreB.CompareTo(scoreA);
            return cmp != 0 ? cmp : a.Index.CompareTo(b.Index);
        });

        foreach (int idx in ranked)
        {
            if (chosenIndices.Count >= maxCount)
            {
                break;
            }

            chosenIndices.Add(idx);
        }

        var result = new List<PromptSliceRow>(chosenIndices.Count);
        foreach (int idx in chosenIndices)
        {
            result.Add(allRows[idx]);
        }

        return result;
    }

    private static List<PromptEvidenceRow> SelectEvidence(List<PromptEvidenceRow> rows, int limit)
    {
        // Round-robin across kinds. A burst of low-value startup entries must not hide a late alert,
        // score change or inspected file. Restore temporal order after selection.
        return rows.GroupBy(static row => row.Kind)
            .SelectMany(static group => group.OrderByDescending(static row => row.Suspicious)
                .ThenByDescending(static row => row.Slice)
                .Select(static (row, rank) => (Row: row, Rank: rank)))
            .OrderBy(static entry => entry.Rank)
            .ThenByDescending(static entry => entry.Row.Suspicious)
            .Take(limit)
            .Select(static entry => entry.Row)
            .OrderBy(static row => row.Slice ?? int.MaxValue)
            .ToList();
    }

    private static List<PromptEvidenceRow> BuildEvidenceRows(EvidenceCatalog catalog)
    {
        var rows = new List<PromptEvidenceRow>(catalog.Links.Count);
        foreach (AdvisorEvidenceLink link in catalog.Links)
        {
            catalog.SignalCountsByEvidenceId.TryGetValue(link.EvidenceId, out int count);
            rows.Add(new PromptEvidenceRow(
                link.EvidenceId,
                link.Kind.ToString(),
                link.SliceIndex,
                link.Actor,
                link.Identifier,
                count > 0 ? count : null,
                link.Suspicious,
                link.Summary));
        }

        return rows;
    }

    private static PromptScoreSummary? BuildScoreSummary(ScoreAggregate scores) =>
        scores.BySlice.Count == 0
            ? null
            : new PromptScoreSummary(
                scores.ScoredSlices,
                scores.RoutineSlices,
                scores.ReviewSlices,
                scores.AbstainedSlices,
                scores.UnavailableSlices,
                scores.PeakReviewPreference,
                scores.PeakReviewSliceIndex);

    private static PromptArtifactSummary? BuildArtifactSummary(ValidatedAdvisorInput validated)
    {
        FinalArtifactMetrics? metrics = validated.FinalArtifacts;
        if (metrics is null)
        {
            return null;
        }

        var streams = new List<PromptStreamRow>(validated.InspectedArtifacts.Count);
        foreach (ArtifactStreamSummary item in validated.InspectedArtifacts)
        {
            ArtifactBaselineComparison? cmp = item.BaselineComparison;
            streams.Add(new PromptStreamRow(
                $"stream:{item.ArtifactId}",
                item.ArtifactId,
                item.BytesInspected,
                item.KnownTotalLength,
                item.Truncated,
                item.Signature.ToString(),
                item.ShannonEntropy,
                item.EntropyBand.ToString(),
                item.HashCoversEntireStream,
                cmp?.ContentChanged,
                cmp?.SignatureChanged,
                cmp?.EntropyDelta,
                cmp?.ComparisonIncomplete));
        }

        return new PromptArtifactSummary(
            metrics.CreatedFiles,
            metrics.ModifiedFiles,
            metrics.RenamedOrReplacedFiles,
            metrics.DeletedFiles,
            metrics.RetainedVersions,
            metrics.ReadRequests,
            metrics.WriteRequests,
            metrics.Partial,
            streams);
    }
}
