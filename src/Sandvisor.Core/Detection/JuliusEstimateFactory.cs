using System.Diagnostics.CodeAnalysis;

namespace Sandvisor.Core.Detection;

public static class JuliusEstimateFactory
{
    public const double InsufficientThreshold = 0.5;

    public static JuliusEstimateDto? Create(JuliusModelAnswer answer, string comparisonKey, bool limitedCoverage)
    {
        ArgumentNullException.ThrowIfNull(answer);
        if (!ValidKey(comparisonKey)
            || !JuliusScoringEngine.TryGetModelEstimate(answer, out double safety, out double confidence))
        {
            return null;
        }

        var probabilities = new Dictionary<string, double>(
            JuliusTaxonomy.SupportedQuestions.Count, StringComparer.Ordinal);
        foreach (JuliusFacetQuestion question in JuliusTaxonomy.SupportedQuestions)
        {
            IReadOnlyDictionary<string, double>? source = question.SelectMap(
                answer.BenignAxisProbabilities, answer.MaliciousAxisProbabilities, answer.BehaviorProbabilities);
            if (source is not null && source.TryGetValue(question.AxisKey, out double value) && value is >= 0 and <= 1)
            {
                probabilities.Add(question.AxisKey, value);
            }
        }

        return new JuliusEstimateDto(safety, confidence, comparisonKey, probabilities, limitedCoverage);
    }

    public static bool IsValid([NotNullWhen(true)] JuliusEstimateDto? estimate)
    {
        if (estimate is not { Safety: >= 0 and <= 100, Confidence: > 0 and <= 1, Probabilities: not null }
            || !ValidKey(estimate.ComparisonKey)
            || estimate.Probabilities.Count > JuliusTaxonomy.Questions.Count)
        {
            return false;
        }

        foreach ((string key, double value) in estimate.Probabilities)
        {
            if (value is not (>= 0 and <= 1) || !JuliusTaxonomy.IsKnown(key))
            {
                return false;
            }
        }

        return true;
    }

    public static bool IsPoint(DetectionSliceDto slice)
    {
        ArgumentNullException.ThrowIfNull(slice);
        return slice.Source == "decision_model" && IsValid(slice.ModelEstimate);
    }

    public static double? ComparableDelta(DetectionSliceDto previous, DetectionSliceDto current)
    {
        ArgumentNullException.ThrowIfNull(previous);
        ArgumentNullException.ThrowIfNull(current);
        return EndpointDelta(previous, current, 1);
    }

    /// <summary>
    /// Compares consecutive provider answers using positions in the original slice list.
    /// Only a complete run of held or expired estimates can separate the answers.
    /// </summary>
    public static double? ComparableDelta(IReadOnlyList<DetectionSliceDto> slices, int previousIndex, int currentIndex)
    {
        ArgumentNullException.ThrowIfNull(slices);
        if (previousIndex < 0 || currentIndex <= previousIndex || currentIndex >= slices.Count)
        {
            return null;
        }

        DetectionSliceDto previous = slices[previousIndex];
        for (int i = previousIndex + 1; i < currentIndex; i++)
        {
            DetectionSliceDto between = slices[i];
            if (between.Source is not ("posterior_carry" or "stale_model") || between.ModelEstimate is not null
                || between.IsPartial || !string.IsNullOrWhiteSpace(between.GapReason)
                || between.SliceIndex != (long)previous.SliceIndex + (i - previousIndex))
            {
                return null;
            }
        }

        return EndpointDelta(previous, slices[currentIndex], currentIndex - previousIndex);
    }

    private static double? EndpointDelta(DetectionSliceDto previous, DetectionSliceDto current, int distance)
    {
        if (previous.SliceIndex < 0 || current.SliceIndex != (long)previous.SliceIndex + distance
            || !Comparable(previous, out JuliusEstimateDto? before)
            || !Comparable(current, out JuliusEstimateDto? after)
            || before.ComparisonKey != after.ComparisonKey)
        {
            return null;
        }

        return after.Safety - before.Safety;
    }

    // Only show a PUA estimate on its own complete model slice. Missing observations,
    // carried safety scores and retired category keys cannot supply this probability.
    public static double? PuaProbability(DetectionSliceDto slice)
    {
        ArgumentNullException.ThrowIfNull(slice);
        return Comparable(slice, out JuliusEstimateDto? estimate)
            && estimate.Probabilities.TryGetValue(JuliusTaxonomy.Pua, out double pua) ? pua : null;
    }

    private static bool Comparable(DetectionSliceDto slice, [NotNullWhen(true)] out JuliusEstimateDto? estimate)
    {
        estimate = slice.ModelEstimate;
        return IsPoint(slice) && !slice.IsPartial && string.IsNullOrWhiteSpace(slice.GapReason)
            && estimate is { LimitedCoverage: false }
            && estimate.Probabilities.TryGetValue(JuliusTaxonomy.InsufficientEvidence, out double insufficient)
            && insufficient < InsufficientThreshold;
    }

    private static bool ValidKey(string? key) =>
        key is { Length: 64 } && key.All(static character => char.IsAsciiHexDigitLower(character));
}
