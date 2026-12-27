namespace Sandvisor.Analysis;

internal static class SliceInputValidator
{
    internal const int MaxDeltaCount = 10_000_000;
    internal const int MaxSignalsPerSlice = 64;
    internal const int MaxTechniquesPerSignal = 16;
    internal const int MaxTokenLength = 96;

    internal static bool IsValidSlice(ObservationSlice? slice)
    {
        if (slice is null || slice.Run == Guid.Empty || slice.Epoch == Guid.Empty || slice.Index < 1
            || !InCountRange(slice.ProcessStarts) || !InCountRange(slice.FileReads)
            || !InCountRange(slice.FileWrites) || !InCountRange(slice.Renames)
            || !InCountRange(slice.RegistryChanges) || !InCountRange(slice.Connections) || !InCountRange(slice.ApiCalls)
            || slice.Hooks?.IsValid(slice.ApiCalls) == false
            || slice.Signals is null || slice.Signals.Count > MaxSignalsPerSlice)
        {
            return false;
        }

        var seenReferences = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < slice.Signals.Count; i++)
        {
            BehaviorSignal? signal = slice.Signals[i];
            if (!IsValidSignal(signal) || !seenReferences.Add(signal!.Reference))
            {
                return false;
            }
        }

        return true;
    }

    internal static bool AreSlicesEquivalent(ObservationSlice left, ObservationSlice right)
    {
        if (left.Run != right.Run || left.Epoch != right.Epoch || left.Index != right.Index
            || left.EndUtc != right.EndUtc || left.Partial != right.Partial
            || left.ProcessStarts != right.ProcessStarts || left.FileReads != right.FileReads
            || left.FileWrites != right.FileWrites || left.Renames != right.Renames
            || left.RegistryChanges != right.RegistryChanges || left.Connections != right.Connections
            || !HookSummary.Equivalent(left.Hooks, right.Hooks)
            || left.ApiCalls != right.ApiCalls || left.Signals.Count != right.Signals.Count)
        {
            return false;
        }

        for (int i = 0; i < left.Signals.Count; i++)
        {
            BehaviorSignal a = left.Signals[i];
            BehaviorSignal b = right.Signals[i];
            if (!string.Equals(a.Reference, b.Reference, StringComparison.Ordinal)
                || !string.Equals(a.Actor, b.Actor, StringComparison.Ordinal)
                || !string.Equals(a.Code, b.Code, StringComparison.Ordinal)
                || !string.Equals(a.Kind, b.Kind, StringComparison.Ordinal)
                || a.Count != b.Count || a.Suspicious != b.Suspicious
                || a.Techniques.Count != b.Techniques.Count)
            {
                return false;
            }

            for (int j = 0; j < a.Techniques.Count; j++)
            {
                if (!string.Equals(a.Techniques[j], b.Techniques[j], StringComparison.Ordinal))
                {
                    return false;
                }
            }
        }

        return true;
    }

    internal static TemporalSliceFeatures BuildFeatures(ObservationSlice slice, long deltaMs)
    {
        int suspiciousCount = 0;
        var actors = new HashSet<string>(StringComparer.Ordinal);
        var codes = new HashSet<string>(StringComparer.Ordinal);
        var kinds = new HashSet<string>(StringComparer.Ordinal);
        var techniques = new HashSet<string>(StringComparer.Ordinal);
        var cloned = new List<BehaviorSignal>(slice.Signals.Count);

        for (int i = 0; i < slice.Signals.Count; i++)
        {
            BehaviorSignal signal = slice.Signals[i];
            if (signal.Suspicious)
            {
                suspiciousCount++;
            }

            actors.Add(signal.Actor);
            codes.Add(signal.Code);
            kinds.Add(signal.Kind);
            for (int j = 0; j < signal.Techniques.Count; j++)
            {
                techniques.Add(signal.Techniques[j]);
            }

            cloned.Add(signal with { Techniques = [.. signal.Techniques] });
        }

        return new TemporalSliceFeatures(
            slice.Index, deltaMs, slice.Partial || slice.Hooks?.Partial == true,
            slice.ProcessStarts, slice.FileReads, slice.FileWrites, slice.Renames, slice.RegistryChanges, slice.Connections,
            slice.Signals.Count, suspiciousCount, slice.Signals.Count - suspiciousCount,
            actors.Count, codes.Count, kinds.Count, techniques.Count, cloned)
        { ApiCalls = slice.ApiCalls, Hooks = slice.Hooks?.Copy() };
    }

    internal static List<ScoringEvidenceLink> BuildEvidenceLinks(ObservationSlice slice, int maxLinks)
    {
        if (slice.Signals.Count == 0)
        {
            return [];
        }

        var links = new List<ScoringEvidenceLink>(Math.Min(slice.Signals.Count, maxLinks));
        for (int pass = 0; pass < 2 && links.Count < maxLinks; pass++)
        {
            bool wantSuspicious = pass == 0;
            for (int i = 0; i < slice.Signals.Count && links.Count < maxLinks; i++)
            {
                BehaviorSignal signal = slice.Signals[i];
                if (signal.Suspicious != wantSuspicious)
                {
                    continue;
                }

                links.Add(new ScoringEvidenceLink(
                    signal.Reference, signal.Actor, signal.Code, signal.Kind, signal.Count,
                    signal.Suspicious, [.. signal.Techniques], slice.Index, slice.EndUtc));
            }
        }

        return links;
    }

    internal static ObservationSlice CloneSlice(ObservationSlice slice)
    {
        var cloned = new List<BehaviorSignal>(slice.Signals.Count);
        for (int i = 0; i < slice.Signals.Count; i++)
        {
            cloned.Add(slice.Signals[i] with { Techniques = [.. slice.Signals[i].Techniques] });
        }

        return slice with { Signals = cloned, Hooks = slice.Hooks?.Copy() };
    }

    private static bool IsValidSignal(BehaviorSignal? signal)
    {
        if (signal is null || signal.Count < 1 || signal.Count > MaxDeltaCount
            || signal.Techniques is null || signal.Techniques.Count > MaxTechniquesPerSignal
            || !IsSafeToken(signal.Reference) || !IsSafeToken(signal.Actor)
            || !IsValidRuleCode(signal.Code) || !IsValidKind(signal.Kind))
        {
            return false;
        }

        for (int i = 0; i < signal.Techniques.Count; i++)
        {
            if (!IsValidTechniqueId(signal.Techniques[i]))
            {
                return false;
            }
        }

        return true;
    }

    private static bool InCountRange(int value) => value >= 0 && value <= MaxDeltaCount;

    private static bool IsSafeToken(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > MaxTokenLength)
        {
            return false;
        }

        for (int i = 0; i < value.Length; i++)
        {
            char ch = value[i];
            if (!char.IsAsciiLetterOrDigit(ch) && ch != '-' && ch != '_' && ch != '.' && ch != ':')
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsValidRuleCode(string? value) =>
        IsSafeToken(value) && value!.Length >= 2 && char.IsAsciiLetterOrDigit(value[0])
        && !value.Contains("..", StringComparison.Ordinal);

    private static bool IsValidKind(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 48 || value.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        bool hasSeparator = false;
        for (int i = 0; i < value.Length; i++)
        {
            char ch = value[i];
            if (ch == '.' || ch == '_')
            {
                if (i == 0 || i == value.Length - 1)
                {
                    return false;
                }

                hasSeparator = true;
            }
            else if (!char.IsAsciiLetterLower(ch) && !char.IsAsciiDigit(ch))
            {
                return false;
            }
        }

        return hasSeparator;
    }

    private static bool IsValidTechniqueId(string? value)
    {
        if (string.IsNullOrEmpty(value) || value[0] != 'T' || (value.Length != 5 && value.Length != 9))
        {
            return false;
        }

        bool baseOk = char.IsAsciiDigit(value[1]) && char.IsAsciiDigit(value[2])
            && char.IsAsciiDigit(value[3]) && char.IsAsciiDigit(value[4]);
        if (value.Length == 5)
        {
            return baseOk;
        }

        return baseOk && value[5] == '.' && char.IsAsciiDigit(value[6])
            && char.IsAsciiDigit(value[7]) && char.IsAsciiDigit(value[8]);
    }
}
