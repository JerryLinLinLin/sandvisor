namespace Sandvisor.Analysis;

/// <summary>Evidence in the displayed window. None of these values certifies continuous capture.</summary>
public enum HookEvidenceState
{
    Unknown,
    Unsupported,
    Disabled,
    NoReceipts,
    CountsOnly,
    ReportsOnly,
    CallsObserved,
}

/// <summary>Compute locally from a single poll. Settings and capability are independent of rule availability.</summary>
public readonly record struct HookCoverage(
    HookEvidenceState State, long AttributedCalls, long AttributedReports, bool Incomplete)
{
    public static HookCoverage Assess(ObservationWindow? window, bool? supported, bool? enabled)
    {
        // Report recorded evidence even if the user has since switched the monitor off.
        bool valid = window?.IsValid() == true;
        bool incomplete = !valid || window!.Truncated;
        long calls = 0, reports = 0;
        bool countsOnly = false;
        if (valid)
        {
            foreach (ObservationSlice slice in window!.Slices)
            {
                incomplete |= slice.Partial;
                if (slice.Hooks is not { } hooks)
                {
                    countsOnly |= slice.ApiCalls > 0;
                    continue;
                }

                incomplete |= hooks.Partial;
                countsOnly |= hooks.Unclassified > 0 || hooks.Unattributed > 0 || hooks.UnattributedSignals > 0;
                foreach (HookActivity row in hooks.Activities)
                {
                    calls += row.Calls;
                    reports += row.Signals;
                }
            }
        }

        HookEvidenceState state = (calls, reports, countsOnly, supported, enabled) switch
        {
            (> 0, _, _, _, _) => HookEvidenceState.CallsObserved,
            (_, > 0, _, _, _) => HookEvidenceState.ReportsOnly,
            (_, _, true, _, _) => HookEvidenceState.CountsOnly,
            (_, _, _, false, _) => HookEvidenceState.Unsupported,
            (_, _, _, _, false) => HookEvidenceState.Disabled,
            (_, _, _, true, true) when window is null || valid => HookEvidenceState.NoReceipts,
            _ => HookEvidenceState.Unknown,
        };
        return new(state, calls, reports, incomplete || countsOnly || calls == 0);
    }
}
