using System.Collections.ObjectModel;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>
/// Aggregate outcome for one batch evaluated across all active packs by <see cref="AstaRuleBatchEvaluator"/>.
/// </summary>
public sealed record AstaBatchEvaluationResult(
    IReadOnlyList<OpenMatch> Matches,
    int ChecksUsed,
    int CustomChecksUsed,
    bool BudgetShed,
    AstaEvaluationLane? FirstShedLane,
    IReadOnlyList<string> ShedPackIds,
    bool AnyPartial,
    bool AnyHighPriorityPartial,
    OpenGapCauses GapCauses);

/// <summary>
/// Evaluates active rule packs across one sandbox telemetry batch in strict priority order:
/// <c>HostVerified -&gt; Specific -&gt; ApiHook -&gt; Generic(Suspicious) -&gt; Generic(BenignProfiles reserved slice + Info) -&gt; Custom(10% sub-budget)</c>
/// within <see cref="MaxChecksPerBatch"/>. Host-verified-only packs (<c>host-integrity</c>) never
/// evaluate guest events, and <c>benign-profiles</c> receives a reserved check slice so heavy
/// installers never shed their own benign profiles.
/// </summary>
public sealed class AstaRuleBatchEvaluator
{
    public const int DefaultMaxChecksPerBatch = 2_000_000;
    public const double CustomSubBudgetRatio = 0.10;
    public const double BenignProfileReservedBudgetRatio = 0.05;

    private sealed record PackSlot(string PackId, OpenRuleSet RuleSet, OpenRuleSession Session);

    private readonly PackSlot[] _allSlots;
    private readonly PackSlot[] _builtInHostSlots;
    private readonly PackSlot[] _specificGuestSlots;
    private readonly PackSlot[] _apiHookSlots;
    private readonly PackSlot[] _genericRegularSlots;
    private readonly PackSlot[] _benignProfileSlots;
    private readonly PackSlot[] _customSlots;
    private readonly ReadOnlyDictionary<string, OpenRuleSession> _sessionsByPackId;
    private readonly int _maxChecksPerBatch;
    private readonly int _maxCustomChecksPerBatch;
    private readonly int _reservedBenignProfileChecks;
    private long _batchSequence;

    public AstaRuleBatchEvaluator(
        IReadOnlyList<OpenRuleSet> ruleSets,
        int maxChecksPerBatch = DefaultMaxChecksPerBatch)
    {
        ArgumentNullException.ThrowIfNull(ruleSets);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxChecksPerBatch);

        OpenRuleSet.ValidateSelection(ruleSets);
        _maxChecksPerBatch = maxChecksPerBatch;
        _maxCustomChecksPerBatch = Math.Max(1, (int)(maxChecksPerBatch * CustomSubBudgetRatio));

        var all = new List<PackSlot>(ruleSets.Count);
        var hostVerifiedOnly = new List<PackSlot>();
        var specificGuest = new List<PackSlot>();
        var apiHook = new List<PackSlot>();
        var genericRegular = new List<PackSlot>();
        var benignProfiles = new List<PackSlot>();
        var custom = new List<PackSlot>();
        var byPackId = new Dictionary<string, OpenRuleSession>(ruleSets.Count, StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < ruleSets.Count; i++)
        {
            OpenRuleSet ruleSet = ruleSets[i];
            string packId = string.IsNullOrWhiteSpace(ruleSet.PackId)
                ? FormattableString.Invariant($"{ruleSet.Layer.ToString().ToLowerInvariant()}-{i + 1}")
                : ruleSet.PackId;
            OpenRuleSession session = ruleSet.CreateSession();
            var slot = new PackSlot(packId, ruleSet, session);
            all.Add(slot);
            if (!byPackId.TryAdd(packId, session))
            {
                throw new InvalidDataException($"Duplicate pack identifier '{packId}'.");
            }

            switch (ruleSet.Layer)
            {
                case AstaRuleLayer.Specific:
                    if (ruleSet.IsHostVerifiedOnly)
                    {
                        hostVerifiedOnly.Add(slot);
                    }
                    else
                    {
                        specificGuest.Add(slot);
                    }

                    break;
                case AstaRuleLayer.ApiHook:
                    apiHook.Add(slot);
                    break;
                case AstaRuleLayer.Generic:
                    if (ruleSet.IsProfileOnly
                        || string.Equals(packId, BuiltInRulePackRegistry.BenignProfilesPackId, StringComparison.OrdinalIgnoreCase))
                    {
                        benignProfiles.Add(slot);
                    }
                    else
                    {
                        genericRegular.Add(slot);
                    }

                    break;
                case AstaRuleLayer.Custom:
                    custom.Add(slot);
                    break;
                default:
                    throw new InvalidDataException($"Unsupported rule layer '{ruleSet.Layer}'.");
            }
        }

        // HostVerified lane checks HostVerifiedOnly packs first, then other built-in layers (never Custom or BenignProfiles).
        var builtInHost = new List<PackSlot>(
            hostVerifiedOnly.Count + specificGuest.Count + apiHook.Count + genericRegular.Count);
        builtInHost.AddRange(hostVerifiedOnly);
        builtInHost.AddRange(specificGuest);
        builtInHost.AddRange(apiHook);
        builtInHost.AddRange(genericRegular);

        _allSlots = [.. all];
        _builtInHostSlots = [.. builtInHost];
        _specificGuestSlots = [.. specificGuest];
        _apiHookSlots = [.. apiHook];
        _genericRegularSlots = [.. genericRegular];
        _benignProfileSlots = [.. benignProfiles];
        _customSlots = [.. custom];
        _sessionsByPackId = new ReadOnlyDictionary<string, OpenRuleSession>(byPackId);
        _reservedBenignProfileChecks = _benignProfileSlots.Length > 0 && maxChecksPerBatch >= 20
            ? Math.Max(1, (int)(maxChecksPerBatch * BenignProfileReservedBudgetRatio))
            : 0;
    }

    public int MaxChecksPerBatch => _maxChecksPerBatch;

    public int MaxCustomChecksPerBatch => _maxCustomChecksPerBatch;

    public int ReservedBenignProfileChecks => _reservedBenignProfileChecks;

    public IReadOnlyDictionary<string, OpenRuleSession> SessionsByPackId => _sessionsByPackId;

    /// <summary>
    /// Applies a category-local gap ONCE across all pack sessions before a batch.
    /// Callers must never invoke gap methods inside a per-event loop.
    /// </summary>
    public void GapCategory(EventCategoryMask categories)
    {
        if (categories == EventCategoryMask.None)
        {
            return;
        }

        for (int i = 0; i < _allSlots.Length; i++)
        {
            _allSlots[i].Session.GapCategory(categories);
        }
    }

    /// <summary>
    /// Applies a guest-wide gap ONCE across all pack sessions while keeping <c>HOST_AUDIT</c> exempt.
    /// </summary>
    public void GapAllGuest() => GapCategory(EventCategoryMask.AllGuest);

    /// <param name="events">Records of this batch in evaluation order.</param>
    /// <param name="preBatchGaps">Categories that lost records before this batch.</param>
    /// <param name="apiRecordsDeclined">
    /// The guest declined API records on purpose. It knows what the built-in rules need, but not what imported ones need.
    /// </param>
    public AstaBatchEvaluationResult EvaluateBatch(
        IReadOnlyList<OpenEvent> events,
        EventCategoryMask preBatchGaps = EventCategoryMask.None,
        bool apiRecordsDeclined = false)
    {
        ArgumentNullException.ThrowIfNull(events);

        // Apply batch-level loss ONCE prior to per-event evaluation, never inside the loop.
        if (preBatchGaps != EventCategoryMask.None)
        {
            GapCategory(preBatchGaps);
        }

        if (apiRecordsDeclined)
        {
            for (int i = 0; i < _customSlots.Length; i++)
            {
                _customSlots[i].Session.GapCategory(EventCategoryMask.ApiCall, OpenGapCauses.DeclinedTelemetry);
            }
        }

        if (events.Count == 0 || _allSlots.Length == 0)
        {
            return BuildEmptyResult();
        }

        long splitBatchId = ++_batchSequence;
        var hostVerifiedEvents = new List<OpenEvent>();
        var guestEvents = new List<OpenEvent>(events.Count);
        for (int i = 0; i < events.Count; i++)
        {
            OpenEvent item = events[i];
            if (item is null)
            {
                continue;
            }

            if (item.TrustLevel == EventTrustLevel.HostVerified)
            {
                hostVerifiedEvents.Add(item);
            }
            else
            {
                guestEvents.Add(item);
            }
        }

        var matches = new List<OpenMatch>();
        var shedPackIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int reservedBenignBudget = guestEvents.Count > 0 ? _reservedBenignProfileChecks : 0;
        int remainingBudget = _maxChecksPerBatch - reservedBenignBudget;
        int totalChecksUsed = 0;
        bool budgetShed = false;
        AstaEvaluationLane? firstShedLane = null;

        // Lane 0: HostVerified (authoritative host signals, WFP/VPN, offline disk/hive diffs).
        // Host-verified-only packs (such as host-integrity) evaluate ONLY in this lane.
        if (hostVerifiedEvents.Count > 0)
        {
            int before = remainingBudget;
            EvaluateLane(
                AstaEvaluationLane.HostVerified,
                _builtInHostSlots,
                hostVerifiedEvents,
                OpenRuleSession.RuleEvaluationFilter.All,
                splitBatchId: 0,
                ref remainingBudget,
                matches,
                shedPackIds,
                ref budgetShed,
                ref firstShedLane);
            totalChecksUsed += Math.Max(0, before - Math.Max(0, remainingBudget));
        }

        // Lane 1: Specific threat chains (excludes HostVerifiedOnly packs so host-integrity never sees guestEvents).
        if (guestEvents.Count > 0 && !budgetShed)
        {
            int before = remainingBudget;
            EvaluateLane(
                AstaEvaluationLane.Specific,
                _specificGuestSlots,
                guestEvents,
                OpenRuleSession.RuleEvaluationFilter.All,
                splitBatchId: 0,
                ref remainingBudget,
                matches,
                shedPackIds,
                ref budgetShed,
                ref firstShedLane);
            totalChecksUsed += Math.Max(0, before - Math.Max(0, remainingBudget));
        }

        // Lane 2: Deep API & Hook rules
        if (guestEvents.Count > 0 && !budgetShed)
        {
            int before = remainingBudget;
            EvaluateLane(
                AstaEvaluationLane.ApiHook,
                _apiHookSlots,
                guestEvents,
                OpenRuleSession.RuleEvaluationFilter.All,
                splitBatchId: 0,
                ref remainingBudget,
                matches,
                shedPackIds,
                ref budgetShed,
                ref firstShedLane);
            totalChecksUsed += Math.Max(0, before - Math.Max(0, remainingBudget));
        }

        // Lane 3: Generic (Suspicious & Malicious rules only)
        if (guestEvents.Count > 0 && !budgetShed)
        {
            int before = remainingBudget;
            EvaluateLane(
                AstaEvaluationLane.GenericSuspicious,
                _genericRegularSlots,
                guestEvents,
                OpenRuleSession.RuleEvaluationFilter.SuspiciousOrHigher,
                splitBatchId,
                ref remainingBudget,
                matches,
                shedPackIds,
                ref budgetShed,
                ref firstShedLane);
            totalChecksUsed += Math.Max(0, before - Math.Max(0, remainingBudget));
        }

        // Lane 4a: Benign Workload Profiles (always runs with its guaranteed reserved slice so heavy
        // installers never shed their own benign profiles, plus any unused main budget when un-shed).
        if (guestEvents.Count > 0 && _benignProfileSlots.Length > 0)
        {
            int profileBudget = budgetShed
                ? reservedBenignBudget
                : reservedBenignBudget + Math.Max(0, remainingBudget);
            int profileStart = profileBudget;
            bool profileShed = false;
            EvaluateLane(
                AstaEvaluationLane.GenericInfo,
                _benignProfileSlots,
                guestEvents,
                OpenRuleSession.RuleEvaluationFilter.InfoOnly,
                splitBatchId: 0,
                ref profileBudget,
                matches,
                shedPackIds,
                ref profileShed,
                ref firstShedLane);
            int profileUsed = Math.Max(0, profileStart - Math.Max(0, profileBudget));
            totalChecksUsed += profileUsed;
            if (!budgetShed)
            {
                remainingBudget = Math.Max(0, profileBudget);
            }

            budgetShed |= profileShed;
        }
        else if (reservedBenignBudget > 0)
        {
            remainingBudget += reservedBenignBudget;
        }

        // Lane 4b: Generic (Observational Info rules — low-priority overflow never clears Lanes 0..4a)
        if (guestEvents.Count > 0 && !budgetShed)
        {
            int before = remainingBudget;
            EvaluateLane(
                AstaEvaluationLane.GenericInfo,
                _genericRegularSlots,
                guestEvents,
                OpenRuleSession.RuleEvaluationFilter.InfoOnly,
                splitBatchId,
                ref remainingBudget,
                matches,
                shedPackIds,
                ref budgetShed,
                ref firstShedLane);
            totalChecksUsed += Math.Max(0, before - Math.Max(0, remainingBudget));
        }

        // Lane 5: Custom packs with strict 10% CPU sub-budget; always GuestReported
        int customChecksUsed = 0;
        if (guestEvents.Count > 0 && _customSlots.Length > 0)
        {
            if (budgetShed || remainingBudget <= 0)
            {
                budgetShed = true;
                firstShedLane ??= AstaEvaluationLane.Custom;
                foreach (PackSlot slot in _customSlots)
                {
                    shedPackIds.Add(slot.PackId);
                }
            }
            else
            {
                int customBudget = Math.Min(remainingBudget, _maxCustomChecksPerBatch);
                int customBudgetStart = customBudget;
                bool customShed = false;
                EvaluateLane(
                    AstaEvaluationLane.Custom,
                    _customSlots,
                    guestEvents,
                    OpenRuleSession.RuleEvaluationFilter.All,
                    splitBatchId: 0,
                    ref customBudget,
                    matches,
                    shedPackIds,
                    ref customShed,
                    ref firstShedLane);
                customChecksUsed = Math.Max(0, customBudgetStart - Math.Max(0, customBudget));
                totalChecksUsed += customChecksUsed;
                budgetShed |= customShed;
            }
        }

        totalChecksUsed = Math.Clamp(totalChecksUsed, 0, _maxChecksPerBatch);
        ComputePartialFlags(out bool anyPartial, out bool anyHighPriorityPartial, out OpenGapCauses gapCauses);
        ClearAllBatchGapFlags();
        return new AstaBatchEvaluationResult(
            matches,
            totalChecksUsed,
            customChecksUsed,
            budgetShed,
            firstShedLane,
            shedPackIds.Count == 0 ? [] : shedPackIds.OrderBy(static id => id, StringComparer.OrdinalIgnoreCase).ToArray(),
            anyPartial,
            anyHighPriorityPartial,
            gapCauses);
    }

    private AstaBatchEvaluationResult BuildEmptyResult()
    {
        ComputePartialFlags(out bool anyPartial, out bool anyHighPriorityPartial, out OpenGapCauses gapCauses);
        ClearAllBatchGapFlags();
        return new AstaBatchEvaluationResult([], 0, 0, false, null, [], anyPartial, anyHighPriorityPartial, gapCauses);
    }

    private void ClearAllBatchGapFlags()
    {
        for (int i = 0; i < _allSlots.Length; i++)
        {
            _allSlots[i].Session.ClearBatchGapFlags();
        }
    }

    private void ComputePartialFlags(
        out bool anyPartial,
        out bool anyHighPriorityPartial,
        out OpenGapCauses gapCauses)
    {
        anyPartial = false;
        anyHighPriorityPartial = false;
        gapCauses = OpenGapCauses.None;
        for (int i = 0; i < _allSlots.Length; i++)
        {
            PackSlot slot = _allSlots[i];
            slot.Session.ReportLateJoins();
            if (!slot.Session.HasGap)
            {
                continue;
            }

            // Benign FileRead-only shedding with NO runtime capacity/DoS eviction, rollback, or
            // disabled state is intentional noise throttling, not a critical coverage gap.
            if (!slot.Session.HasRuntimeGap && slot.Session.GappedCategories == EventCategoryMask.FileRead)
            {
                continue;
            }

            anyPartial = true;
            gapCauses |= slot.Session.GapCauses;
            if (slot.RuleSet.Layer is AstaRuleLayer.Specific or AstaRuleLayer.ApiHook)
            {
                anyHighPriorityPartial = true;
            }
            else if (slot.RuleSet.Layer == AstaRuleLayer.Generic)
            {
                EventCategoryMask criticalGaps = slot.Session.GappedCategories & ~EventCategoryMask.FileRead;
                if (slot.Session.HasRuntimeGap || criticalGaps != EventCategoryMask.None)
                {
                    anyHighPriorityPartial = true;
                }
            }
        }
    }

    private static void EvaluateLane(
        AstaEvaluationLane lane,
        PackSlot[] slots,
        List<OpenEvent> events,
        OpenRuleSession.RuleEvaluationFilter filter,
        long splitBatchId,
        ref int budget,
        List<OpenMatch> output,
        HashSet<string> shedPackIds,
        ref bool budgetShed,
        ref AstaEvaluationLane? firstShedLane)
    {
        if (slots.Length == 0)
        {
            return;
        }

        for (int slotIndex = 0; slotIndex < slots.Length; slotIndex++)
        {
            PackSlot slot = slots[slotIndex];
            for (int eventIndex = 0; eventIndex < events.Count; eventIndex++)
            {
                OpenEvent item = events[eventIndex];
                if (item.Event is OpenRuleSet.ApiCall or OpenRuleSet.ApiSignal && !slot.RuleSet.UsesApiEvents)
                {
                    continue;
                }

                int cost = filter switch
                {
                    OpenRuleSession.RuleEvaluationFilter.SuspiciousOrHigher => slot.RuleSet.EvaluationCost(item.Event, suspiciousOnly: true),
                    OpenRuleSession.RuleEvaluationFilter.InfoOnly => slot.RuleSet.EvaluationCost(item.Event, suspiciousOnly: false),
                    _ => slot.RuleSet.EvaluationCost(item.Event),
                };

                // Still allow process.start bookkeeping in GenericSuspicious even when cost == 0
                // so process lifetimes and StartState are seeded for GenericInfo.
                if (cost == 0 && !(filter == OpenRuleSession.RuleEvaluationFilter.SuspiciousOrHigher && item.Event == "process.start"))
                {
                    continue;
                }

                if (budget < cost)
                {
                    // Budget overflow: shed only this and remaining slots in this lane without wiping prior state.
                    budgetShed = true;
                    firstShedLane ??= lane;
                    for (int k = slotIndex; k < slots.Length; k++)
                    {
                        shedPackIds.Add(slots[k].PackId);
                    }

                    return;
                }

                // The cost assumes that every condition of every rule is compared. Most rules stop at their first
                // condition, and a process record that says nothing new is not evaluated, so charge only what was done.
                IReadOnlyList<OpenHit> hits = slot.Session.ObserveLane(item, filter, splitBatchId);
                budget -= slot.Session.LastChecks;

                for (int h = 0; h < hits.Count; h++)
                {
                    OpenHit hit = hits[h];
                    EventTrustLevel effectiveTrust = slot.RuleSet.Layer == AstaRuleLayer.Custom
                        ? EventTrustLevel.GuestReported
                        : hit.TrustLevel;
                    RuleCatalogEntry catalog = RuleCatalogMetadata.Resolve(
                        hit.Id,
                        slot.RuleSet.Layer,
                        hit.Severity,
                        effectiveTrust);
                    output.Add(new OpenMatch(
                        slot.PackId,
                        slot.RuleSet.Layer,
                        hit,
                        effectiveTrust,
                        catalog,
                        lane));
                }

                if (budget < 0)
                {
                    budget = 0;
                    budgetShed = true;
                    firstShedLane ??= lane;
                    for (int k = slotIndex; k < slots.Length; k++)
                    {
                        shedPackIds.Add(slots[k].PackId);
                    }

                    return;
                }
            }
        }
    }
}
