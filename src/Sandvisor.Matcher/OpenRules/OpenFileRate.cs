using System.Globalization;
using System.Text.Json;
using Sandvisor.Matcher.Matching;
using static Sandvisor.Matcher.OpenRules.OpenRuleJson;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>
/// Sliding-ring file mutation rate band. Tiers within the same <c>(groupKey, activity)</c>
/// share one sliding-ring counter per actor and must agree on filter criteria.
/// </summary>
internal sealed record OpenFileRate(
    string Activity,
    string Extensions,
    int Tier,
    int Count,
    int WithinMilliseconds,
    bool ExcludeCreatedInSession = false,
    string? PathPrefixesList = null,
    string? BenignSuffixesList = null,
    string[]? InlinePathPrefixes = null,
    string[]? InlineBenignSuffixes = null)
{
    private const int MaxInlineFilterItems = 16;
    private const int MaxInlinePrefixChars = 256;
    private const int MaxInlineSuffixChars = 64;

    private static readonly string[] s_activities = ["create", "write", "rename", "innerExtension", "suffixAppended"];

    internal string Event => Activity switch
    {
        "create" => "file.create",
        "write" or "innerExtension" => "file.write",
        _ => "file.rename",
    };

    internal int ActivityClass => Array.IndexOf(s_activities, Activity);

    internal RateBand ToBand(int index) =>
        new(index, ActivityClass, Tier, Count, WithinMilliseconds * TimeSpan.TicksPerMillisecond);

    internal const int MaxCustomCount = 1_024;
    internal const int MaxCustomTracks = 16;
    internal const int MaxCustomPatternChars = 256;

    internal static OpenFileRate Parse(JsonElement item, bool isBuiltIn, ref int budget)
    {
        ObjectFields(
            item,
            "activity",
            "extensions",
            "tier",
            "count",
            "withinMilliseconds",
            "excludeCreatedInSession",
            "pathPrefixes",
            "benignSuffixes");

        bool excludeCreatedInSession = item.TryGetProperty("excludeCreatedInSession", out JsonElement excludeEl)
            && excludeEl.GetBoolean();

        int maxPrefixChars = isBuiltIn ? MaxInlinePrefixChars : Math.Min(MaxInlinePrefixChars, MaxCustomPatternChars);
        (string? pathPrefixesList, string[]? inlinePathPrefixes) = ReadOptionalFilterList(
            item,
            "pathPrefixes",
            maxPrefixChars);
        (string? benignSuffixesList, string[]? inlineBenignSuffixes) = ReadOptionalFilterList(
            item,
            "benignSuffixes",
            MaxInlineSuffixChars);

        int filterCharge = (inlinePathPrefixes?.Length ?? 0) + (inlineBenignSuffixes?.Length ?? 0) + 1;
        budget -= filterCharge;
        Require(budget >= 0, "Rule fileRate predicates exceed expression budget.");

        var rate = new OpenFileRate(
            Text(Required(item, "activity"), 16),
            Text(Required(item, "extensions"), 64),
            Integer(item, "tier"),
            Integer(item, "count"),
            Integer(item, "withinMilliseconds"),
            excludeCreatedInSession,
            pathPrefixesList,
            benignSuffixesList,
            inlinePathPrefixes,
            inlineBenignSuffixes);
        int maxAllowedCount = isBuiltIn ? 1_000_000 : MaxCustomCount;
        Require(
            s_activities.Contains(rate.Activity)
            && rate.Tier is >= 0 and <= 255
            && rate.Count >= 1 && rate.Count <= maxAllowedCount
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
        if (ExcludeCreatedInSession)
        {
            writer.WriteBoolean("excludeCreatedInSession", true);
        }

        WriteOptionalFilterList(writer, "pathPrefixes", PathPrefixesList, InlinePathPrefixes);
        WriteOptionalFilterList(writer, "benignSuffixes", BenignSuffixesList, InlineBenignSuffixes);
        writer.WriteEndObject();
    }

    private static (string? ListName, string[]? InlineValues) ReadOptionalFilterList(
        JsonElement item,
        string propertyName,
        int maxElementChars)
    {
        if (!item.TryGetProperty(propertyName, out JsonElement element))
        {
            return (null, null);
        }

        if (element.ValueKind == JsonValueKind.String)
        {
            return (Text(element, 64), null);
        }

        Require(
            element.ValueKind == JsonValueKind.Array
            && element.GetArrayLength() is > 0 and <= MaxInlineFilterItems,
            $"Invalid {propertyName} list.");

        var values = new string[element.GetArrayLength()];
        int index = 0;
        foreach (JsonElement entry in element.EnumerateArray())
        {
            values[index++] = Text(entry, maxElementChars);
        }

        Array.Sort(values, StringComparer.Ordinal);
        return (null, values);
    }

    private static void WriteOptionalFilterList(
        Utf8JsonWriter writer,
        string propertyName,
        string? listName,
        string[]? inlineValues)
    {
        if (listName is not null)
        {
            writer.WriteString(propertyName, listName);
            return;
        }

        if (inlineValues is { Length: > 0 })
        {
            writer.WriteStartArray(propertyName);
            for (int i = 0; i < inlineValues.Length; i++)
            {
                writer.WriteStringValue(inlineValues[i]);
            }

            writer.WriteEndArray();
        }
    }
}

internal sealed class OpenFileRatePlan(FileRateTrackSpec[] tracks, int createObserveCost, int perTrackPatternCost)
{
    internal int CreateObserveCost { get; } = createObserveCost;

    internal int PerTrackPatternCost { get; } = perTrackPatternCost;

    internal OpenFileRateSession Start() => new(new FileRateState(tracks, maxActors: 2_000));

    internal static OpenFileRatePlan? Compile(Document document, AstaRuleLayer layer)
    {
        bool isCustom = layer == AstaRuleLayer.Custom;
        var tiers = new HashSet<(string GroupKey, string Activity, int Tier)>(new TrackTierComparer());
        var trackMembers = new Dictionary<(string GroupKey, string Activity), List<(OpenRuleSet.Rule Rule, OpenFileRate Rate)>>(
            new TrackKeyComparer());
        var validatedExtLists = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        int customPatternBudget = 512;

        foreach (OpenRuleSet.Rule rule in document.Rules)
        {
            if (rule.FileRate is not { } rate)
            {
                continue;
            }

            string groupKey = rule.Group ?? rule.Id;
            Require(
                tiers.Add((groupKey, rate.Activity, rate.Tier)) && tiers.Count <= FileRateState.MaxBands,
                "File rate rules require unique tiers per (group, activity) within the maximum band limit.");

            if (!validatedExtLists.ContainsKey(rate.Extensions))
            {
                if (!document.Lists.TryGetValue(rate.Extensions, out string[]? values))
                {
                    throw new InvalidDataException("Unknown file rate extension list.");
                }

                var extensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (string value in values)
                {
                    Require(
                        value.Length <= 128
                        && value.All(static c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '_' or '-')
                        && extensions.Add(value),
                        "Expected unique lowercase bare file extensions.");
                }

                validatedExtLists.Add(rate.Extensions, extensions);
            }

            if (rate.PathPrefixesList is not null && !document.Lists.ContainsKey(rate.PathPrefixesList))
            {
                throw new InvalidDataException("Unknown file rate pathPrefixes list.");
            }

            if (rate.BenignSuffixesList is not null && !document.Lists.ContainsKey(rate.BenignSuffixesList))
            {
                throw new InvalidDataException("Unknown file rate benignSuffixes list.");
            }

            (string GroupKey, string Activity) trackKey = (groupKey, rate.Activity);
            if (!trackMembers.TryGetValue(trackKey, out List<(OpenRuleSet.Rule Rule, OpenFileRate Rate)>? list))
            {
                list = [];
                trackMembers.Add(trackKey, list);
            }

            list.Add((rule, rate));
        }

        if (trackMembers.Count == 0)
        {
            return null;
        }

        if (isCustom && trackMembers.Count > OpenFileRate.MaxCustomTracks)
        {
            throw new InvalidDataException("Custom rule packs exceed the maximum number of fileRate tracks.");
        }

        var compiledTracks = new List<FileRateTrackSpec>(trackMembers.Count);
        int createObserveCost = 0;
        int totalTrackPatternCost = 0;
        foreach (List<(OpenRuleSet.Rule Rule, OpenFileRate Rate)> members in trackMembers.Values)
        {
            OpenFileRate exemplar = members[0].Rate;
            var allBands = new List<RateBand>(members.Count);
            var enabledBands = new List<RateBand>(members.Count);

            for (int i = 0; i < members.Count; i++)
            {
                (OpenRuleSet.Rule rule, OpenFileRate rate) = members[i];
                Require(
                    SameTrackConfig(exemplar, rate),
                    "Tiers in the same file rate group and activity must share identical filter settings.");
                RateBand band = rate.ToBand(rule.Index);
                allBands.Add(band);
                if (rule.Enabled)
                {
                    enabledBands.Add(band);
                }
            }

            // A lower-priority tier must not finish the counter before a faster one can be evaluated.
            RateBand? prior = null;
            foreach (RateBand band in allBands.OrderBy(static b => b.Tier))
            {
                Require(
                    prior is null || (prior.MinimumCount <= band.MinimumCount && prior.LimitTicks < band.LimitTicks),
                    "Higher tier numbers require nondecreasing counts and strictly increasing time limits.");
                prior = band;
            }

            if (enabledBands.Count == 0)
            {
                continue;
            }

            string[]? rawPrefixes = exemplar.PathPrefixesList is not null
                ? document.Lists[exemplar.PathPrefixesList]
                : exemplar.InlinePathPrefixes;
            string[]? rawSuffixes = exemplar.BenignSuffixesList is not null
                ? document.Lists[exemplar.BenignSuffixesList]
                : exemplar.InlineBenignSuffixes;

            if (isCustom && rawPrefixes is not null)
            {
                for (int p = 0; p < rawPrefixes.Length; p++)
                {
                    Require(
                        rawPrefixes[p].Length <= OpenFileRate.MaxCustomPatternChars,
                        "Custom fileRate pathPrefixes pattern exceeds maximum length.");
                }

                customPatternBudget -= rawPrefixes.Length;
                Require(customPatternBudget >= 0, "Custom fileRate pathPrefixes exceed pattern budget.");
            }

            if (isCustom && rawSuffixes is not null)
            {
                customPatternBudget -= rawSuffixes.Length;
                Require(customPatternBudget >= 0, "Custom fileRate benignSuffixes exceed pattern budget.");
            }

            int trackCost = 1 + (rawPrefixes?.Length ?? 0) + (rawSuffixes?.Length ?? 0);
            totalTrackPatternCost += trackCost;
            if (exemplar.ExcludeCreatedInSession)
            {
                createObserveCost += Math.Max(1, 1 + (rawPrefixes?.Length ?? 0));
            }

            HashSet<string> extensions = validatedExtLists[exemplar.Extensions];
            HashSet<string>.AlternateLookup<ReadOnlySpan<char>> extLookup =
                extensions.GetAlternateLookup<ReadOnlySpan<char>>();
            Func<string, bool>? pathPrefixMatcher = BuildPathPrefixMatcher(rawPrefixes);
            Func<string, bool>? benignSuffixMatcher = BuildBenignSuffixMatcher(rawSuffixes);

            compiledTracks.Add(new FileRateTrackSpec(
                ActivityClass: exemplar.ActivityClass,
                Bands: [.. enabledBands],
                IncludesExtension: ext => extLookup.Contains(ext),
                ExcludeCreatedInSession: exemplar.ExcludeCreatedInSession,
                MatchesPathPrefix: pathPrefixMatcher,
                HasBenignSuffix: benignSuffixMatcher));
        }

        int perTrackCost = compiledTracks.Count > 0 ? Math.Max(1, totalTrackPatternCost / compiledTracks.Count) : 1;
        return compiledTracks.Count == 0
            ? null
            : new OpenFileRatePlan([.. compiledTracks], createObserveCost, perTrackCost);
    }

    private static bool SameTrackConfig(OpenFileRate left, OpenFileRate right) =>
        string.Equals(left.Extensions, right.Extensions, StringComparison.Ordinal)
        && left.ExcludeCreatedInSession == right.ExcludeCreatedInSession
        && string.Equals(left.PathPrefixesList, right.PathPrefixesList, StringComparison.Ordinal)
        && string.Equals(left.BenignSuffixesList, right.BenignSuffixesList, StringComparison.Ordinal)
        && SequenceEqualOrdinal(left.InlinePathPrefixes, right.InlinePathPrefixes)
        && SequenceEqualOrdinal(left.InlineBenignSuffixes, right.InlineBenignSuffixes);

    private static bool SequenceEqualOrdinal(string[]? left, string[]? right)
    {
        if (left is null && right is null)
        {
            return true;
        }

        if (left is null || right is null || left.Length != right.Length)
        {
            return false;
        }

        for (int i = 0; i < left.Length; i++)
        {
            if (!string.Equals(left[i], right[i], StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    private static Func<string, bool>? BuildPathPrefixMatcher(string[]? rawPatterns)
    {
        if (rawPatterns is null or { Length: 0 })
        {
            return null;
        }

        List<WindowsPathPattern>? wildcardPatterns = null;
        List<string>? literalPrefixes = null;

        for (int i = 0; i < rawPatterns.Length; i++)
        {
            string entry = rawPatterns[i];
            if (entry.Contains('*') || entry.Contains('?'))
            {
                wildcardPatterns ??= [];
                wildcardPatterns.Add(new WindowsPathPattern(entry, caseSensitive: false));
            }
            else
            {
                literalPrefixes ??= [];
                literalPrefixes.Add(entry);
            }
        }

        WindowsPathPattern[]? compiledWildcards = wildcardPatterns?.ToArray();
        string[]? compiledLiterals = literalPrefixes?.ToArray();

        return path =>
        {
            if (compiledWildcards is not null
                && GuestDrivePath.Normalize(path) is { } normalizedGuestPath)
            {
                for (int i = 0; i < compiledWildcards.Length; i++)
                {
                    if (compiledWildcards[i].Match(normalizedGuestPath))
                    {
                        return true;
                    }
                }
            }

            if (compiledLiterals is not null)
            {
                for (int i = 0; i < compiledLiterals.Length; i++)
                {
                    string prefix = compiledLiterals[i];
                    if (path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }

                    if (prefix.StartsWith('\\')
                        && !prefix.StartsWith(@"\\", StringComparison.Ordinal)
                        && path.Length > 2
                        && char.IsAsciiLetter(path[0])
                        && path[1] == ':'
                        && path.AsSpan(2).StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }

            return false;
        };
    }

    private static Func<string, bool>? BuildBenignSuffixMatcher(string[]? suffixes)
    {
        if (suffixes is null or { Length: 0 })
        {
            return null;
        }

        string[] copy = (string[])suffixes.Clone();
        return path =>
        {
            for (int i = 0; i < copy.Length; i++)
            {
                if (path.EndsWith(copy[i], StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        };
    }

    private sealed class TrackKeyComparer : IEqualityComparer<(string GroupKey, string Activity)>
    {
        public bool Equals((string GroupKey, string Activity) x, (string GroupKey, string Activity) y) =>
            string.Equals(x.GroupKey, y.GroupKey, StringComparison.OrdinalIgnoreCase)
            && string.Equals(x.Activity, y.Activity, StringComparison.Ordinal);

        public int GetHashCode((string GroupKey, string Activity) obj) =>
            HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.GroupKey),
                StringComparer.Ordinal.GetHashCode(obj.Activity));
    }

    private sealed class TrackTierComparer : IEqualityComparer<(string GroupKey, string Activity, int Tier)>
    {
        public bool Equals((string GroupKey, string Activity, int Tier) x, (string GroupKey, string Activity, int Tier) y) =>
            x.Tier == y.Tier
            && string.Equals(x.GroupKey, y.GroupKey, StringComparison.OrdinalIgnoreCase)
            && string.Equals(x.Activity, y.Activity, StringComparison.Ordinal);

        public int GetHashCode((string GroupKey, string Activity, int Tier) obj) =>
            HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.GroupKey),
                StringComparer.Ordinal.GetHashCode(obj.Activity),
                obj.Tier);
    }
}

/// <summary>
/// Sliding-ring file-rate session. Calling <see cref="Gap"/> attenuates only the active
/// sliding buckets and records partial coverage without permanently disabling post-gap matching.
/// </summary>
internal sealed class OpenFileRateSession(FileRateState state)
{
    internal OpenGapCauses GapCauses { get; private set; }

    internal bool Partial => GapCauses != OpenGapCauses.None;

    internal void Gap(OpenGapCauses causes)
    {
        GapCauses |= causes;
        state.ResetCurrentWindows(causes);
    }

    internal void ClearBatchPartial()
    {
        GapCauses = OpenGapCauses.None;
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
            GapCauses |= OpenGapCauses.InvalidRecord;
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
                GapCauses |= OpenGapCauses.InvalidRecord;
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
        GapCauses |= state.GapCauses;
        return hits;
    }
}
