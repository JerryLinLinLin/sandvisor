using System.Diagnostics;
using Sandvisor.Core.Detection;

namespace Sandvisor.Service.Detection;

internal static class DecisionBudget
{
    internal const double WindowSeconds = 600;

    // Age requests against host monotonic time. For an old or inconsistent
    // snapshot, conservatively charge its retained count for one full window.
    internal static DecisionWindow Advance(DecisionWindow? previous, int count, double delta)
    {
        int bounded = Math.Clamp(count, 0, JuliusScoringEngine.DefaultDecisionCallBudget);
        IReadOnlyList<double> ages = previous?.Ages is { } saved && saved.Count == bounded
            && saved.All(static age => double.IsFinite(age) && age >= 0 && age < WindowSeconds)
            ? saved
            : new double[bounded];
        var active = new List<double>(bounded);
        double step = double.IsFinite(delta) ? Math.Max(0, delta) : 0;
        foreach (double age in ages)
        {
            if (age + step < WindowSeconds)
            {
                active.Add(age + step);
            }
        }

        return new(active, previous?.FinalSpent == true, previous?.HasUnchargedNovelty == true);
    }

    internal static DecisionWindow Charge(DecisionWindow? previous, int calls, bool final)
    {
        IReadOnlyList<double> ages = previous?.Ages ?? [];
        if (calls is < 1 or > 2 || ages.Count + calls > JuliusScoringEngine.DefaultDecisionCallBudget - (final ? 0 : 1))
        {
            throw new InvalidOperationException("Invalid decision reservation.");
        }

        return new([.. ages, .. new double[calls]], final || previous?.FinalSpent == true);
    }
}

internal sealed partial class SandboxDetectionPipeline
{
    private readonly DecisionAdmission _admission;
    private long? _windowTimestamp;
    private double _hostElapsed;
    private long _lastChargedRevision = -1;

    private DecisionWindow AdvanceBudget(long now)
    {
        // Separate clock from the capped five-second behavior slices. Neither a
        // quiet interval nor a clock rollback should introduce a burst of calls.
        long previous = _windowTimestamp ?? now;
        _windowTimestamp = Math.Max(previous, now);
        double delta = Stopwatch.GetElapsedTime(previous, _windowTimestamp.Value).TotalSeconds;
        _hostElapsed += delta;
        DecisionWindow window = DecisionBudget.Advance(_juliusState.Window, _juliusState.DecisionCallsUsed, delta);
        _juliusState = _juliusState with { Window = window, DecisionCallsUsed = window.Ages.Count };
        return window;
    }

    private bool PriorEstimateExpired()
    {
        if (_juliusState.LastModelSliceIndex is not { } index)
        {
            return false;
        }

        // A restored session has no comparable monotonic timestamp. Keep its
        // historical answer and expire the live estimate until fresh inference.
        double? at = _backfillHistory.FindLast(row => row.SliceIndex == index)?.HostElapsedSeconds;
        return !at.HasValue || _hostElapsed - at.Value >= JuliusScoringEngine.EstimateLifetimeSeconds;
    }
}
