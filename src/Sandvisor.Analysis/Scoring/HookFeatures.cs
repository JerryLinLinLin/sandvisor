using System.Globalization;

namespace Sandvisor.Analysis;

/// <summary>
/// Compact, derived counts for a validated interval. Never add API receipts or ETW pairs
/// to operation totals. Only closed category names and numeric counts reach the choice model.
/// </summary>
internal sealed record HookFeatures(int Calls, int Succeeded, int Failed, int Unknown, int UnbackedCaller,
    int Pairs, int Signals, int Unclassified, int Unattributed, int UnattributedSignals, bool Partial,
    string Categories, string? SoleActor)
{
    private const int MaxCategories = 3;

    internal static HookFeatures From(HookSummary hooks)
    {
        IReadOnlyList<HookActivity> rows = hooks.Activities;
        int calls = rows.Sum(static row => row.Calls);
        int succeeded = rows.Sum(static row => row.Succeeded);
        int failed = rows.Sum(static row => row.Failed);
        var categories = rows.GroupBy(static row => row.Category)
            .Select(static group => (Category: group.Key, Calls: group.Sum(static row => row.Calls),
                Signals: group.Sum(static row => row.Signals)))
            .OrderByDescending(static group => group.Signals)
            .ThenByDescending(static group => group.Calls)
            .ThenBy(static group => group.Category)
            .ToArray();
        string labels = string.Join(", ", categories.Take(MaxCategories).Select(static group =>
            string.Create(CultureInfo.InvariantCulture, $"{group.Category}={group.Calls}/{group.Signals}")));
        if (categories.Length > MaxCategories)
        {
            labels += string.Create(CultureInfo.InvariantCulture, $" +{categories.Length - MaxCategories} more");
        }
        string? actor = !hooks.Partial && rows.Count > 0 && rows.All(row => row.Actor == rows[0].Actor)
            && hooks.Unclassified == 0 && hooks.Unattributed == 0 && hooks.UnattributedSignals == 0
            ? rows[0].Actor : null;
        return new(calls, succeeded, failed, calls - succeeded - failed,
            rows.Sum(static row => row.UnbackedCaller), rows.Sum(static row => row.EtwPairs),
            rows.Sum(static row => row.Signals), hooks.Unclassified, hooks.Unattributed,
            hooks.UnattributedSignals, hooks.Partial, labels, actor);
    }
}
