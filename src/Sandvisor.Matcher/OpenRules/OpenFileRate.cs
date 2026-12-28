using System.Globalization;
using System.Text.Json;
using Sandvisor.Matcher.Matching;
using static Sandvisor.Matcher.OpenRules.OpenRuleJson;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>Each tier has its own finding ID. Tiers share one sliding-ring counter per activity and actor.</summary>
internal sealed record OpenFileRate(string Activity, string Extensions, int Tier, int Count, int WithinMilliseconds)
{
    private static readonly string[] s_activities = ["create", "write", "rename", "innerExtension", "suffixAppended"];

    internal string Event => Activity switch
    {
        "create" => "file.create",
        "write" or "innerExtension" => "file.write",
        _ => "file.rename",
    };

    internal RateBand ToBand(int index) =>
        new(index, Array.IndexOf(s_activities, Activity), Tier, Count, WithinMilliseconds * TimeSpan.TicksPerMillisecond);

    internal static OpenFileRate Parse(JsonElement item)
    {
        ObjectFields(item, "activity", "extensions", "tier", "count", "withinMilliseconds");
        var rate = new OpenFileRate(
            Text(Required(item, "activity"), 16),
            Text(Required(item, "extensions"), 64),
            Integer(item, "tier"),
            Integer(item, "count"),
            Integer(item, "withinMilliseconds"));
        Require(
            s_activities.Contains(rate.Activity)
            && rate.Tier is >= 0 and <= 255
            && rate.Count is >= 1 and <= 1_000_000
            && rate.WithinMilliseconds is >= 1 and <= 86_400_000,
            "Invalid file rate band.");
        return rate;
    }

    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject("fileRate");
        writer.WriteString("activity", Activity);
        writer.WriteString("extensions", Extensions);
        writer.WriteNumber("tier", Tier);
        writer.WriteNumber("count", Count);
        writer.WriteNumber("withinMilliseconds", WithinMilliseconds);
        writer.WriteEndObject();
    }
}

internal sealed class OpenFileRatePlan(RateBand[] bands, HashSet<string> extensions)
{
    internal OpenFileRateSession Start() => new(new FileRateState(bands, extensions.Contains, 2_000));

    internal static OpenFileRatePlan? Compile(Document document)
    {
        string? name = null;
        var tiers = new HashSet<(string, int)>();
        var definitions = new List<RateBand>();
        var enabled = new List<RateBand>();
        foreach (OpenRuleSet.Rule rule in document.Rules)
        {
            if (rule.FileRate is not { } rate)
            {
                continue;
            }

            name ??= rate.Extensions;
            Require(
                name == rate.Extensions && tiers.Add((rate.Activity, rate.Tier)) && tiers.Count <= FileRateState.MaxBands,
                "File rate rules need a shared extension list and unique tiers per activity.");
            RateBand band = rate.ToBand(rule.Index);
            definitions.Add(band);
            if (rule.Enabled)
            {
                enabled.Add(band);
            }
        }

        if (name is null)
        {
            return null;
        }

        if (!document.Lists.TryGetValue(name, out string[]? values))
        {
            throw new InvalidDataException("Unknown file rate extension list.");
        }

        // A lower-priority tier must not finish the counter before a faster
        // one can be evaluated. Every later tier must offer a longer window.
        foreach (IGrouping<int, RateBand> activity in definitions.GroupBy(static b => b.ActivityClass))
        {
            RateBand? prior = null;
            foreach (RateBand band in activity.OrderBy(static b => b.Tier))
            {
                Require(
                    prior is null || (prior.MinimumCount <= band.MinimumCount && prior.LimitTicks < band.LimitTicks),
                    "Higher tier numbers require nondecreasing counts and strictly increasing time limits.");
                prior = band;
            }
        }

        var extensions = new HashSet<string>(StringComparer.Ordinal);
        foreach (string value in values)
        {
            Require(
                value.Length <= 128
                && value.All(static c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '_' or '-')
                && extensions.Add(value),
                "Expected unique lowercase bare file extensions.");
        }

        return enabled.Count == 0 ? null : new OpenFileRatePlan([.. enabled], extensions);
    }
}

/// <summary>
/// Sliding-ring file-rate session. Calling <see cref="Gap"/> attenuates only the active
/// sliding buckets and records partial coverage without permanently disabling post-gap matching.
/// </summary>
internal sealed class OpenFileRateSession(FileRateState state)
{
    internal bool Partial { get; private set; }

    internal void Gap()
    {
        Partial = true;
        state.ResetCurrentWindows();
    }

    internal void ClearBatchPartial()
    {
        Partial = false;
        state.ClearBatchPartial();
    }

    internal IReadOnlyList<RateTrigger> Observe(OpenEvent item)
    {
        string action = item.Event switch
        {
            "file.create" => "Created",
            "file.rename" => "Renamed",
            "file.write" => "Modified",
            _ => throw new InvalidOperationException("Unexpected file rate operation."),
        };

        long bytes = 0;
        string? oldPath = item.Fields.GetValueOrDefault("oldPath");
        string? path = item.Fields.GetValueOrDefault("path");
        // A named data stream is outside the file-rate vocabulary. Even an
        // unmeasured stream write cannot affect a regular-file counter.
        if (FileRateState.IsStream(path) || FileRateState.IsStream(oldPath))
        {
            return [];
        }

        if (string.IsNullOrWhiteSpace(path))
        {
            Partial = true;
            return [];
        }

        if (action == "Renamed" && string.IsNullOrWhiteSpace(oldPath))
        {
            // Uncached rename source handle is a cache miss, not a telemetry drop; skip silently without poisoning coverage.
            return [];
        }

        if (action == "Modified")
        {
            string? rawSize = item.Fields.GetValueOrDefault("sizeBytes");
            if (string.IsNullOrWhiteSpace(rawSize))
            {
                // Zero-byte writes legitimately omit sizeBytes; treat as 0 without triggering Gap() or Partial.
                return [];
            }

            if (!long.TryParse(
                rawSize,
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out bytes) || bytes < 0)
            {
                Partial = true;
                return [];
            }

            if (bytes == 0)
            {
                return [];
            }
        }

        IReadOnlyList<RateTrigger> hits = state.Observe(
            item.ProcessId,
            item.ProcessStartKey,
            item.Sequence,
            item.TimestampUtc.UtcTicks,
            action,
            path,
            oldPath,
            bytes);
        Partial |= state.Partial;
        return hits;
    }
}
