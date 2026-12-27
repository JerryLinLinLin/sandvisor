namespace Sandvisor.Analysis;

/// <summary>A bounded tail. Clients merge by run, epoch and index and leave missing intervals blank.</summary>
public sealed record ObservationWindow(int Version, bool Truncated, IReadOnlyList<ObservationSlice> Slices)
{
    public const int CurrentVersion = 1;
    public const int Capacity = 48;

    /// <summary>Validate a bounded service tail before accepting a checkpoint or merging a poll.</summary>
    public bool IsValid()
    {
        if (Version != CurrentVersion || Slices is not { Count: <= Capacity })
        {
            return false;
        }
        ObservationSlice? prior = null;
        var references = new HashSet<string>(StringComparer.Ordinal);
        foreach (ObservationSlice slice in Slices)
        {
            if (!SliceInputValidator.IsValidSlice(slice) || slice.Run == slice.Epoch
                || slice.EndUtc == default || slice.EndUtc == DateTimeOffset.MaxValue || slice.Index == int.MaxValue
                || (prior is not null && (slice.Run != prior.Run || slice.Epoch != prior.Epoch
                    || slice.EndUtc <= prior.EndUtc || slice.Index != prior.Index + 1))
                || slice.Signals.Any(signal => !references.Add(signal.Reference)
                    || !AdvisorValidation.IsSafeRuleOrReferenceToken(signal.Reference)
                    || !AdvisorValidation.IsSafeOpaqueAlias(signal.Actor)
                    || !AdvisorValidation.IsSafeKindToken(signal.Kind)))
            {
                return false;
            }
            prior = slice;
        }
        return true;
    }
}
