using System.Text;
using System.Text.Json;

namespace Sandvisor.Analysis;

/// <summary>
/// Portable on-demand and postmortem behavioral intent advisor.
/// Validates local model responses against closed evidence IDs and falls back cleanly when unavailable or ungrounded.
/// </summary>
public sealed class IntentAdvisor
{
    private readonly ILocalAdvisorModelProvider? _modelProvider;
    private readonly AdvisorOptions _options;

    public IntentAdvisor(
        ILocalAdvisorModelProvider? modelProvider = null,
        AdvisorOptions? options = null)
    {
        _modelProvider = modelProvider;
        _options = options ?? new AdvisorOptions();
        _options.Validate();
    }

    public Task<AdvisorReport> AnalyzeOnDemandAsync(
        IReadOnlyList<ObservationSlice> slicePrefix,
        IReadOnlyList<SliceSuspicionScore>? experimentalScores = null,
        CancellationToken cancellationToken = default) =>
        AnalyzeAsync(new AdvisorRequest(AdvisorMode.OnDemand, slicePrefix, experimentalScores), cancellationToken);

    public Task<AdvisorReport> AnalyzePostmortemAsync(
        IReadOnlyList<ObservationSlice> slices,
        IReadOnlyList<SliceSuspicionScore>? experimentalScores = null,
        FinalArtifactMetrics? finalArtifacts = null,
        CancellationToken cancellationToken = default) =>
        AnalyzeAsync(new AdvisorRequest(AdvisorMode.Postmortem, slices, experimentalScores, finalArtifacts), cancellationToken);

    public async Task<AdvisorReport> AnalyzeAsync(
        AdvisorRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        ValidatedAdvisorInput validated = AdvisorInputValidator.ValidateAndSnapshot(request);
        EvidenceCatalog catalog = AdvisorEvidenceCatalog.Build(validated);

        if (_modelProvider is null)
        {
            return DeterministicAdvisorSynthesizer.BuildFallbackReport(
                validated, catalog, AdvisorFallbackReason.NoProviderConfigured, providerName: null, contextTruncated: false, _options);
        }

        string providerName = string.IsNullOrWhiteSpace(_modelProvider.ProviderName)
            ? "local-model"
            : _modelProvider.ProviderName.Trim();

        LocalAdvisorModelRequest modelRequest = AdvisorPromptFormatter.FormatValidated(validated, catalog, _options);

        AdvisorReport Fallback(AdvisorFallbackReason reason) =>
            DeterministicAdvisorSynthesizer.BuildFallbackReport(
                validated, catalog, reason, providerName, modelRequest.ContextTruncated, _options);

        if (modelRequest.AllowedEvidenceIds.Count == 0)
        {
            return Fallback(AdvisorFallbackReason.NoCitableEvidence);
        }

        LocalAdvisorModelResponse? response;
        try
        {
            response = await _modelProvider.GenerateAsync(modelRequest, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException or InvalidOperationException or TimeoutException or JsonException or FormatException or NotSupportedException)
        {
            return Fallback(AdvisorFallbackReason.ProviderFailed);
        }

        if (response is null || string.IsNullOrWhiteSpace(response.JsonContent))
        {
            return Fallback(AdvisorFallbackReason.ProviderReturnedEmpty);
        }

        if (Encoding.UTF8.GetByteCount(response.JsonContent) > _options.MaxModelResponseBytes)
        {
            return Fallback(AdvisorFallbackReason.ResponseTooLarge);
        }

        // A model must not cite an ID hidden by context truncation, even if it can guess its format.
        var visible = catalog with { AllowedEvidenceIdSet = modelRequest.AllowedEvidenceIds.ToHashSet(StringComparer.Ordinal) };
        return TryValidateModelOutput(
            response.JsonContent, validated, visible, modelRequest.ContextTruncated, providerName,
            out AdvisorReport? validatedReport, out AdvisorFallbackReason rejectionReason)
            ? validatedReport!
            : Fallback(rejectionReason);
    }

    private bool TryValidateModelOutput(
        string jsonContent,
        ValidatedAdvisorInput validated,
        EvidenceCatalog catalog,
        bool contextTruncated,
        string providerName,
        out AdvisorReport? report,
        out AdvisorFallbackReason rejectionReason)
    {
        report = null;
        rejectionReason = AdvisorFallbackReason.MalformedResponse;

        ModelOutputDocument? parsed;
        try
        {
            parsed = JsonSerializer.Deserialize(jsonContent, AdvisorJsonContext.Default.ModelOutputDocument);
        }
        catch (JsonException)
        {
            return false;
        }

        if (parsed is null || string.IsNullOrWhiteSpace(parsed.Hypothesis))
        {
            return false;
        }

        if (!AdvisorValidation.TryValidateSafeProse(parsed.Hypothesis, AdvisorValidation.MaxProseLength, out string cleanHypothesis))
        {
            rejectionReason = AdvisorFallbackReason.UnsafeContent;
            return false;
        }

        if (!TryValidateEvidenceIdList(
                parsed.HypothesisEvidenceIds,
                catalog.AllowedEvidenceIdSet,
                requireAtLeastOne: catalog.AllowedEvidenceIds.Count > 0,
                out IReadOnlyList<string> hypothesisIds,
                out rejectionReason))
        {
            return false;
        }

        if (!TryValidateStringList(parsed.BenignAlternatives, _options.MaxAlternatives, out List<string> alternatives, out rejectionReason))
        {
            return false;
        }

        if (parsed.Facts is null || (catalog.AllowedEvidenceIds.Count > 0 && parsed.Facts.Length == 0))
        {
            rejectionReason = AdvisorFallbackReason.MalformedResponse;
            return false;
        }

        // A valid citation does not prove that generated prose follows from it. Let the model
        // select evidence, but render observations from the same catalog the user can inspect.
        var selected = new HashSet<string>(StringComparer.Ordinal);
        foreach (ModelFactItem? rawFact in parsed.Facts)
        {
            if (rawFact is null || string.IsNullOrWhiteSpace(rawFact.Text))
            {
                rejectionReason = AdvisorFallbackReason.MalformedResponse;
                return false;
            }

            if (!AdvisorValidation.TryValidateSafeProse(rawFact.Text, AdvisorValidation.MaxProseLength, out _))
            {
                rejectionReason = AdvisorFallbackReason.UnsafeContent;
                return false;
            }

            if (!TryValidateEvidenceIdList(rawFact.EvidenceIds, catalog.AllowedEvidenceIdSet, requireAtLeastOne: true, out IReadOnlyList<string> factIds, out rejectionReason))
            {
                return false;
            }

            selected.UnionWith(factIds);
        }

        List<AdvisorClaim> facts = catalog.Links.Where(link => selected.Contains(link.EvidenceId))
            .OrderBy(static link => link.SliceIndex ?? int.MaxValue)
            .Take(_options.MaxFacts)
            .Select(static link => new AdvisorClaim(link.Summary, [link.EvidenceId])).ToList();

        if (!TryValidateStringList(parsed.Limitations, _options.MaxLimitations, out List<string> modelLimitations, out rejectionReason))
        {
            return false;
        }

        List<string> mergedLimitations = DeterministicAdvisorSynthesizer.BuildMandatoryLimitations(
            validated, AdvisorFallbackReason.None, contextTruncated, _options.MaxLimitations);
        foreach (string item in modelLimitations)
        {
            if (mergedLimitations.Count < _options.MaxLimitations && !mergedLimitations.Contains(item, StringComparer.Ordinal))
            {
                mergedLimitations.Add(item);
            }
        }

        report = new AdvisorReport(
            validated.Mode,
            validated.Run,
            validated.Epoch,
            validated.Slices.Count,
            validated.PartialCoverage,
            AdvisorReportSource.LocalModel,
            AdvisorFallbackReason.None,
            providerName,
            new AdvisorClaim(cleanHypothesis, hypothesisIds),
            alternatives.AsReadOnly(),
            facts.AsReadOnly(),
            mergedLimitations.AsReadOnly(),
            catalog.Links,
            catalog.TechniqueIds,
            contextTruncated);

        rejectionReason = AdvisorFallbackReason.None;
        return true;
    }

    private static bool TryValidateStringList(
        string[]? rawItems,
        int maxCount,
        out List<string> validated,
        out AdvisorFallbackReason rejectionReason)
    {
        validated = [];
        rejectionReason = AdvisorFallbackReason.MalformedResponse;
        if (rawItems is null || rawItems.Length == 0)
        {
            return false;
        }

        var items = new List<string>(Math.Min(rawItems.Length, maxCount));
        foreach (string? raw in rawItems)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                return false;
            }

            if (!AdvisorValidation.TryValidateSafeProse(raw, AdvisorValidation.MaxProseLength, out string clean))
            {
                rejectionReason = AdvisorFallbackReason.UnsafeContent;
                return false;
            }

            if (items.Count < maxCount && !items.Contains(clean, StringComparer.Ordinal))
            {
                items.Add(clean);
            }
        }

        if (items.Count == 0)
        {
            return false;
        }

        validated = items;
        rejectionReason = AdvisorFallbackReason.None;
        return true;
    }

    private static bool TryValidateEvidenceIdList(
        string[]? rawIds,
        IReadOnlySet<string> allowedIds,
        bool requireAtLeastOne,
        out IReadOnlyList<string> validatedIds,
        out AdvisorFallbackReason rejectionReason)
    {
        validatedIds = [];
        rejectionReason = AdvisorFallbackReason.None;

        if (rawIds is null || rawIds.Length == 0)
        {
            if (requireAtLeastOne)
            {
                rejectionReason = AdvisorFallbackReason.InvalidEvidenceId;
                return false;
            }

            return true;
        }

        var clean = new List<string>(rawIds.Length);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string? id in rawIds)
        {
            if (string.IsNullOrWhiteSpace(id) || !allowedIds.Contains(id))
            {
                rejectionReason = AdvisorFallbackReason.InvalidEvidenceId;
                return false;
            }

            if (seen.Add(id))
            {
                clean.Add(id);
            }
        }

        if (requireAtLeastOne && clean.Count == 0)
        {
            rejectionReason = AdvisorFallbackReason.InvalidEvidenceId;
            return false;
        }

        validatedIds = clean.AsReadOnly();
        return true;
    }
}
