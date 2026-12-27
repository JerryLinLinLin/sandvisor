namespace Sandvisor.Analysis;

internal readonly record struct FlowOutcome(
    NetworkFlowStatus Status,
    bool IsExact,
    OwnerIdentity? Owner,
    DirectedEndpoints Orientation,
    int? SliceIndex,
    int? SocketOrdinal,
    IReadOnlyList<string> Diagnostics)
{
    public static FlowOutcome Unknown(DirectedEndpoints orientation, IReadOnlyList<string> diagnostics) =>
        new(NetworkFlowStatus.Unknown, false, null, orientation, null, null, diagnostics);

    public static FlowOutcome Ambiguous(DirectedEndpoints orientation, IReadOnlyList<string> diagnostics) =>
        new(NetworkFlowStatus.Ambiguous, false, null, orientation, null, null, diagnostics);

    public static FlowOutcome MatchedProcessOnly(
        OwnerIdentity owner,
        DirectedEndpoints orientation,
        IReadOnlyList<string> diagnostics) =>
        new(NetworkFlowStatus.Matched, false, owner, orientation, null, null, diagnostics);

    public static FlowOutcome MatchedExact(
        OwnerIdentity owner,
        DirectedEndpoints orientation,
        int? sliceIndex,
        int? socketOrdinal,
        IReadOnlyList<string> diagnostics) =>
        new(NetworkFlowStatus.Matched, true, owner, orientation, sliceIndex, socketOrdinal, diagnostics);
}

internal static class NetworkFlowResolver
{
    private readonly record struct EventWindow(long Lo, long Hi, ValidatedEvent Event);

    public static FlowOutcome Resolve(
        BidirectionalFlowKey key,
        FlowAccumulator acc,
        IndexedTelemetry indexed,
        bool globalDegraded,
        NetworkCorrelationOptions options)
    {
        List<string> flowDiagnostics = [];
        DirectedEndpoints fallbackOrientation = acc.FirstOrientation;

        if (acc.HasDegradedPacket)
        {
            flowDiagnostics.Add("flow_packet_degraded");
            return FlowOutcome.Ambiguous(fallbackOrientation, flowDiagnostics);
        }

        if (acc.HasUnsupportedInterface)
        {
            flowDiagnostics.Add("unsupported_interface_proof");
            return FlowOutcome.Ambiguous(fallbackOrientation, flowDiagnostics);
        }

        if (acc.HasMultipleInterfaces)
        {
            flowDiagnostics.Add("unsupported_interface_proof");
            flowDiagnostics.Add("flow_mixed_interfaces");
            return FlowOutcome.Ambiguous(fallbackOrientation, flowDiagnostics);
        }

        bool hasValidEvents = indexed.CapturedEventsByTuple.TryGetValue(key, out List<ValidatedEvent>? tupleEvents)
            && tupleEvents.Count > 0;
        bool hasInvalidEvents = indexed.InvalidEventsByTuple.TryGetValue(key, out List<InvalidTupleEvent>? invalidEvents)
            && invalidEvents.Count > 0;

        if (!hasValidEvents && !hasInvalidEvents)
        {
            return FlowOutcome.Unknown(fallbackOrientation, flowDiagnostics);
        }

        IReadOnlyList<long> packetStamps = acc.GetSortedUniqueTimestamps();

        if (hasInvalidEvents)
        {
            HashSet<string> reasons = new(StringComparer.Ordinal);
            bool anyInvalidNonContributor = false;
            foreach (InvalidTupleEvent bad in invalidEvents!)
            {
                reasons.Add(bad.Reason);
                if (hasValidEvents && !TimestampWindowHitsPackets(
                    bad.TimestampUs - options.PreEventWindowUs,
                    bad.TimestampUs + options.PostEventWindowUs,
                    packetStamps))
                {
                    anyInvalidNonContributor = true;
                }
            }

            if (anyInvalidNonContributor)
            {
                reasons.Add("conflicting_same_tuple_noncontributor");
            }

            flowDiagnostics.AddRange(reasons.Order(StringComparer.Ordinal));
            return FlowOutcome.Ambiguous(fallbackOrientation, flowDiagnostics);
        }

        // Check for conflicting owners or reverse-direction events on the same canonical 5-tuple,
        // distinguishing active overlaps from conflicting same-tuple non-contributors explicitly.
        if (HasTupleOwnerOrDirectionConflict(tupleEvents!, indexed, packetStamps, options, flowDiagnostics))
        {
            return FlowOutcome.Ambiguous(fallbackOrientation, flowDiagnostics);
        }

        ValidatedEvent first = tupleEvents![0];
        OwnerIdentity owner = first.Owner;
        DirectedEndpoints orientation = first.Orientation;
        ProcessGeneration generation = new(owner.ProcessId, owner.ProcessStartUs);

        if (indexed.GenerationConflictReasons.TryGetValue(generation, out HashSet<string>? genReasons)
            && genReasons.Count > 0)
        {
            flowDiagnostics.Add("ambiguous_ownership");
            flowDiagnostics.AddRange(genReasons.Order(StringComparer.Ordinal));
            return FlowOutcome.Ambiguous(orientation, flowDiagnostics);
        }

        if (globalDegraded)
        {
            flowDiagnostics.Add("capture_or_telemetry_degraded");
            return FlowOutcome.Ambiguous(orientation, flowDiagnostics);
        }

        long? upperBoundExcl = indexed.UpperBoundByGeneration.TryGetValue(generation, out long ub) ? ub : null;
        List<EventWindow> windows = BuildSortedWindows(tupleEvents, owner.ProcessStartUs, upperBoundExcl, options);
        if (windows.Count == 0)
        {
            return FlowOutcome.Unknown(orientation, flowDiagnostics);
        }

        (int coveredPackets, HashSet<int> uniqueContributors, HashSet<int> overlappingEvents) =
            SweepWindows(packetStamps, windows);

        if (coveredPackets == 0)
        {
            return FlowOutcome.Unknown(orientation, flowDiagnostics);
        }

        if (coveredPackets < packetStamps.Count)
        {
            flowDiagnostics.Add("partial_packet_window_coverage");
            return FlowOutcome.Ambiguous(orientation, flowDiagnostics);
        }

        if (uniqueContributors.Count == 0)
        {
            flowDiagnostics.Add("no_unique_contributing_event");
            return FlowOutcome.MatchedProcessOnly(owner, orientation, flowDiagnostics);
        }

        List<ValidatedEvent> participating = new(overlappingEvents.Count);
        foreach (ValidatedEvent ev in tupleEvents)
        {
            if (overlappingEvents.Contains(ev.Ordinal))
            {
                participating.Add(ev);
            }
        }

        if (!AreContributorsExact(participating, tupleEvents, flowDiagnostics, out int? sliceIndex, out int? socketOrdinal))
        {
            return FlowOutcome.MatchedProcessOnly(owner, orientation, flowDiagnostics);
        }

        return FlowOutcome.MatchedExact(owner, orientation, sliceIndex, socketOrdinal, flowDiagnostics);
    }

    public static bool HasWitnessedProcessEndpoint(
        OwnerIdentity owner,
        BidirectionalFlowKey key,
        IndexedTelemetry indexed)
    {
        if (!indexed.CapturedEventsByTuple.TryGetValue(key, out List<ValidatedEvent>? events))
        {
            return false;
        }

        ProcessGeneration generation = new(owner.ProcessId, owner.ProcessStartUs);
        foreach (ValidatedEvent ev in events)
        {
            WitnessedEndpoint witnessKey = new(generation, key.Transport, ev.Orientation.Remote, ev.Operation);
            if (indexed.WitnessedEndpoints.Contains(witnessKey))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasTupleOwnerOrDirectionConflict(
        List<ValidatedEvent> tupleEvents,
        IndexedTelemetry indexed,
        IReadOnlyList<long> packetStamps,
        NetworkCorrelationOptions options,
        List<string> diagnostics)
    {
        OwnerIdentity firstOwner = tupleEvents[0].Owner;
        DirectedEndpoints firstOrientation = tupleEvents[0].Orientation;
        bool multipleOwners = false;
        bool reverseDirection = false;

        for (int i = 1; i < tupleEvents.Count; i++)
        {
            if (tupleEvents[i].Owner != firstOwner)
            {
                multipleOwners = true;
            }

            if (tupleEvents[i].Orientation != firstOrientation)
            {
                reverseDirection = true;
            }
        }

        if (!multipleOwners && !reverseDirection)
        {
            return false;
        }

        HashSet<OwnerIdentity> overlappingOwners = [];
        HashSet<DirectedEndpoints> overlappingOrientations = [];
        bool hasNonContributor = false;

        foreach (ValidatedEvent ev in tupleEvents)
        {
            ProcessGeneration gen = new(ev.Owner.ProcessId, ev.Owner.ProcessStartUs);
            long lo = Math.Max(ev.Owner.ProcessStartUs, ev.TimestampUs - options.PreEventWindowUs);
            long hi = ev.TimestampUs + options.PostEventWindowUs;
            if (indexed.UpperBoundByGeneration.TryGetValue(gen, out long excl))
            {
                hi = Math.Min(hi, excl - 1);
            }

            if (lo <= hi && TimestampWindowHitsPackets(lo, hi, packetStamps))
            {
                overlappingOwners.Add(ev.Owner);
                overlappingOrientations.Add(ev.Orientation);
            }
            else
            {
                hasNonContributor = true;
            }
        }

        if (multipleOwners)
        {
            diagnostics.Add("ambiguous_ownership");
            if (overlappingOwners.Count > 1)
            {
                diagnostics.Add("overlapping_owner_windows");
            }
        }

        if (reverseDirection)
        {
            diagnostics.Add("reverse_direction_conflict");
        }

        if (hasNonContributor)
        {
            diagnostics.Add("conflicting_same_tuple_noncontributor");
        }

        return true;
    }

    private static bool TimestampWindowHitsPackets(long lo, long hi, IReadOnlyList<long> sortedPacketStamps)
    {
        if (sortedPacketStamps.Count == 0 || lo > hi)
        {
            return false;
        }

        int left = 0;
        int right = sortedPacketStamps.Count - 1;
        int firstAtOrAfterLo = sortedPacketStamps.Count;
        while (left <= right)
        {
            int mid = left + ((right - left) / 2);
            if (sortedPacketStamps[mid] >= lo)
            {
                firstAtOrAfterLo = mid;
                right = mid - 1;
            }
            else
            {
                left = mid + 1;
            }
        }

        return firstAtOrAfterLo < sortedPacketStamps.Count && sortedPacketStamps[firstAtOrAfterLo] <= hi;
    }

    private static List<EventWindow> BuildSortedWindows(
        List<ValidatedEvent> tupleEvents,
        long processStartUs,
        long? upperBoundExcl,
        NetworkCorrelationOptions options)
    {
        List<EventWindow> windows = new(tupleEvents.Count);
        foreach (ValidatedEvent ev in tupleEvents)
        {
            long lo = Math.Max(processStartUs, ev.TimestampUs - options.PreEventWindowUs);
            long hi = ev.TimestampUs + options.PostEventWindowUs;
            if (upperBoundExcl is long excl)
            {
                hi = Math.Min(hi, excl - 1);
            }

            if (lo <= hi)
            {
                windows.Add(new EventWindow(lo, hi, ev));
            }
        }

        windows.Sort(static (a, b) =>
        {
            int loCmp = a.Lo.CompareTo(b.Lo);
            if (loCmp != 0)
            {
                return loCmp;
            }

            int hiCmp = a.Hi.CompareTo(b.Hi);
            return hiCmp != 0 ? hiCmp : a.Event.Ordinal.CompareTo(b.Event.Ordinal);
        });
        return windows;
    }

    private static (int CoveredPackets, HashSet<int> UniqueContributors, HashSet<int> OverlappingEvents) SweepWindows(
        IReadOnlyList<long> packetStamps,
        List<EventWindow> windows)
    {
        // O((P + E) log E) sweep line: every window is enqueued and dequeued at most once.
        int coveredPackets = 0;
        HashSet<int> uniqueContributors = [];
        HashSet<int> overlappingEvents = [];
        PriorityQueue<EventWindow, long> active = new();
        int wi = 0;

        for (int pi = 0; pi < packetStamps.Count; pi++)
        {
            long pktTs = packetStamps[pi];
            while (wi < windows.Count && windows[wi].Lo <= pktTs)
            {
                EventWindow candidate = windows[wi];
                if (candidate.Hi >= pktTs)
                {
                    active.Enqueue(candidate, candidate.Hi);
                    overlappingEvents.Add(candidate.Event.Ordinal);
                }

                wi++;
            }

            while (active.Count > 0 && active.Peek().Hi < pktTs)
            {
                _ = active.Dequeue();
            }

            if (active.Count == 0)
            {
                continue;
            }

            coveredPackets++;
            if (active.Count == 1)
            {
                uniqueContributors.Add(active.Peek().Event.Ordinal);
            }
        }

        return (coveredPackets, uniqueContributors, overlappingEvents);
    }

    private static bool AreContributorsExact(
        List<ValidatedEvent> participating,
        List<ValidatedEvent> allTupleEvents,
        List<string> diagnostics,
        out int? sliceIndex,
        out int? socketOrdinal)
    {
        sliceIndex = null;
        socketOrdinal = null;

        Dictionary<(long TimestampUs, NetworkOperation Operation), int> stampCounts = [];
        foreach (ValidatedEvent ev in allTupleEvents)
        {
            (long TimestampUs, NetworkOperation Operation) stampKey = (ev.TimestampUs, ev.Operation);
            stampCounts[stampKey] = stampCounts.GetValueOrDefault(stampKey) + 1;
        }

        int? firstSlice = participating[0].SliceIndex;
        int? firstSocket = participating[0].SocketOrdinal;

        foreach (ValidatedEvent ev in participating)
        {
            if (!ev.WitnessObserved)
            {
                diagnostics.Add("unwitnessed_contributing_event");
                return false;
            }

            if (stampCounts[(ev.TimestampUs, ev.Operation)] > 1)
            {
                diagnostics.Add("duplicate_event_timestamp_witness");
                return false;
            }

            if (ev.SliceIndex != firstSlice || ev.SocketOrdinal != firstSocket)
            {
                diagnostics.Add("contributors_span_multiple_slices");
                return false;
            }
        }

        sliceIndex = firstSlice;
        socketOrdinal = firstSocket;
        return true;
    }
}
