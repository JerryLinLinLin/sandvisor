namespace Sandvisor.Analysis;

internal readonly record struct ProcessGeneration(int ProcessId, long ProcessStartUs);

internal readonly record struct OwnerIdentity(int ProcessId, long ProcessStartUs, string ActorAlias);

internal readonly record struct WitnessedEndpoint(
    ProcessGeneration Generation,
    NetworkTransport Transport,
    CanonicalEndpoint Remote,
    NetworkOperation Operation);

internal readonly record struct ValidatedEvent(
    int Ordinal,
    long TimestampUs,
    NetworkOperation Operation,
    OwnerIdentity Owner,
    DirectedEndpoints Orientation,
    long? ProcessExitUs,
    int? SliceIndex,
    int? SocketOrdinal,
    bool WitnessObserved);

internal readonly record struct InvalidTupleEvent(long TimestampUs, string Reason);

internal sealed record IndexedTelemetry(
    int TotalEvents,
    bool HasMalformedEvent,
    Dictionary<BidirectionalFlowKey, List<ValidatedEvent>> CapturedEventsByTuple,
    Dictionary<BidirectionalFlowKey, List<InvalidTupleEvent>> InvalidEventsByTuple,
    Dictionary<ProcessGeneration, HashSet<string>> GenerationConflictReasons,
    Dictionary<ProcessGeneration, long> UpperBoundByGeneration,
    HashSet<WitnessedEndpoint> WitnessedEndpoints,
    bool ActorBijectionValid)
{
    public bool ExpectedFlowsMissing(int observedFlowCount) => TotalEvents > 0 && observedFlowCount == 0;
}

internal static class NetworkTelemetryIndexer
{
    public static IndexedTelemetry Index(
        IReadOnlyList<ProcessTupleEvidence> rawEvents,
        Dictionary<BidirectionalFlowKey, FlowAccumulator> capturedFlows,
        CancellationToken cancellationToken)
    {
        Dictionary<BidirectionalFlowKey, List<ValidatedEvent>> capturedEventsByTuple = [];
        Dictionary<BidirectionalFlowKey, List<InvalidTupleEvent>> invalidEventsByTuple = [];
        Dictionary<int, SortedSet<long>> startsByPid = [];
        Dictionary<ProcessGeneration, long> maxTimeByGeneration = [];
        Dictionary<ProcessGeneration, long?> exitTimeByGeneration = [];
        Dictionary<ProcessGeneration, HashSet<string>> imagesByGeneration = [];
        Dictionary<ProcessGeneration, string> aliasByGeneration = [];
        Dictionary<string, ProcessGeneration> generationByAlias = new(StringComparer.Ordinal);
        Dictionary<ProcessGeneration, HashSet<string>> generationConflicts = [];
        HashSet<WitnessedEndpoint> witnessedEndpoints = [];
        bool actorBijectionValid = true;
        bool hasMalformedEvent = false;

        for (int i = 0; i < rawEvents.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ProcessTupleEvidence ev = rawEvents[i];
            if (ev is null
                || !Enum.IsDefined(ev.Transport)
                || !Enum.IsDefined(ev.Operation)
                || !CanonicalEndpointPair.TryCreate(
                    ev.LocalAddress,
                    ev.LocalPort,
                    ev.RemoteAddress,
                    ev.RemotePort,
                    out CanonicalEndpointPair pair,
                    out DirectedEndpoints directed))
            {
                hasMalformedEvent = true;
                continue;
            }

            BidirectionalFlowKey key = new(ev.Transport, pair);
            bool isCapturedTuple = capturedFlows.ContainsKey(key);

            if (!ValidateEventSemantics(ev, out string? invalidReason, out bool breaksActorBijection))
            {
                if (breaksActorBijection)
                {
                    actorBijectionValid = false;
                }

                if (isCapturedTuple)
                {
                    AddInvalidTupleEvent(invalidEventsByTuple, key, ev.TimestampUs, invalidReason!);
                }

                continue;
            }

            ProcessGeneration generation = new(ev.ProcessId, ev.ProcessStartUs);
            RecordGenerationMetadata(
                ev,
                generation,
                startsByPid,
                maxTimeByGeneration,
                exitTimeByGeneration,
                imagesByGeneration,
                aliasByGeneration,
                generationByAlias,
                generationConflicts,
                ref actorBijectionValid);

            if (ev.WitnessObserved)
            {
                witnessedEndpoints.Add(new WitnessedEndpoint(generation, ev.Transport, directed.Remote, ev.Operation));
            }

            if (!isCapturedTuple)
            {
                continue;
            }

            OwnerIdentity owner = new(ev.ProcessId, ev.ProcessStartUs, ev.ActorAlias);
            ValidatedEvent validated = new(
                Ordinal: i + 1,
                TimestampUs: ev.TimestampUs,
                Operation: ev.Operation,
                Owner: owner,
                Orientation: directed,
                ProcessExitUs: ev.ProcessExitUs,
                SliceIndex: ev.SliceIndex,
                SocketOrdinal: ev.SocketOrdinal,
                WitnessObserved: ev.WitnessObserved);

            if (!capturedEventsByTuple.TryGetValue(key, out List<ValidatedEvent>? list))
            {
                list = [];
                capturedEventsByTuple[key] = list;
            }

            list.Add(validated);
        }

        Dictionary<ProcessGeneration, long> upperBoundByGeneration = ComputeLifetimeBounds(
            startsByPid,
            maxTimeByGeneration,
            exitTimeByGeneration,
            generationConflicts);

        return new IndexedTelemetry(
            TotalEvents: rawEvents.Count,
            HasMalformedEvent: hasMalformedEvent,
            CapturedEventsByTuple: capturedEventsByTuple,
            InvalidEventsByTuple: invalidEventsByTuple,
            GenerationConflictReasons: generationConflicts,
            UpperBoundByGeneration: upperBoundByGeneration,
            WitnessedEndpoints: witnessedEndpoints,
            ActorBijectionValid: actorBijectionValid);
    }

    private static bool ValidateEventSemantics(
        ProcessTupleEvidence ev,
        out string? reason,
        out bool breaksActorBijection)
    {
        reason = null;
        breaksActorBijection = false;

        if (ev.Transport == NetworkTransport.Udp && ev.Operation == NetworkOperation.Connect)
        {
            reason = "invalid_udp_connect";
            return false;
        }

        if (ev.ProcessId < NetworkValidation.MinimumUserProcessId)
        {
            reason = "invalid_process_id";
            return false;
        }

        if (ev.ProcessStartUs <= 0 || ev.TimestampUs < 0)
        {
            reason = "invalid_process_start";
            return false;
        }

        if (ev.ProcessStartUs > ev.TimestampUs)
        {
            reason = "causal_pre_birth_event";
            return false;
        }

        if (ev.ProcessExitUs is long exitUs)
        {
            if (exitUs < ev.ProcessStartUs)
            {
                reason = "invalid_process_exit";
                return false;
            }

            if (ev.TimestampUs >= exitUs)
            {
                reason = "event_after_process_exit";
                return false;
            }
        }

        if (!NetworkValidation.IsValidActorAlias(ev.ActorAlias))
        {
            reason = "invalid_actor_alias";
            breaksActorBijection = true;
            return false;
        }

        if (ev.ImageName is not null && !NetworkValidation.IsSafeToken(ev.ImageName, NetworkValidation.MaxImageNameLength))
        {
            reason = "invalid_image_name";
            return false;
        }

        if ((ev.SliceIndex is not null && ev.SliceIndex < 1)
            || (ev.SocketOrdinal is not null && ev.SocketOrdinal < 1)
            || (ev.SliceIndex is null != ev.SocketOrdinal is null))
        {
            reason = "invalid_slice_reference";
            return false;
        }

        return true;
    }

    private static void RecordGenerationMetadata(
        ProcessTupleEvidence ev,
        ProcessGeneration generation,
        Dictionary<int, SortedSet<long>> startsByPid,
        Dictionary<ProcessGeneration, long> maxTimeByGeneration,
        Dictionary<ProcessGeneration, long?> exitTimeByGeneration,
        Dictionary<ProcessGeneration, HashSet<string>> imagesByGeneration,
        Dictionary<ProcessGeneration, string> aliasByGeneration,
        Dictionary<string, ProcessGeneration> generationByAlias,
        Dictionary<ProcessGeneration, HashSet<string>> generationConflicts,
        ref bool actorBijectionValid)
    {
        if (!startsByPid.TryGetValue(ev.ProcessId, out SortedSet<long>? starts))
        {
            starts = [];
            startsByPid[ev.ProcessId] = starts;
        }

        starts.Add(ev.ProcessStartUs);

        if (!maxTimeByGeneration.TryGetValue(generation, out long existingMax) || ev.TimestampUs > existingMax)
        {
            maxTimeByGeneration[generation] = ev.TimestampUs;
        }

        if (ev.ProcessExitUs is long observedExit)
        {
            if (exitTimeByGeneration.TryGetValue(generation, out long? prevExit))
            {
                if (prevExit is not null && prevExit.Value != observedExit)
                {
                    AddGenerationConflict(generationConflicts, generation, "conflicting_process_exit");
                }
            }
            else
            {
                exitTimeByGeneration[generation] = observedExit;
            }
        }

        if (ev.ImageName is not null)
        {
            if (!imagesByGeneration.TryGetValue(generation, out HashSet<string>? imgs))
            {
                imgs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                imagesByGeneration[generation] = imgs;
            }

            imgs.Add(ev.ImageName);
            if (imgs.Count > 1)
            {
                AddGenerationConflict(generationConflicts, generation, "conflicting_image_name");
            }
        }

        if (aliasByGeneration.TryGetValue(generation, out string? prevAlias))
        {
            if (!string.Equals(prevAlias, ev.ActorAlias, StringComparison.Ordinal))
            {
                AddGenerationConflict(generationConflicts, generation, "conflicting_actor_identity");
                actorBijectionValid = false;
            }
        }
        else
        {
            aliasByGeneration[generation] = ev.ActorAlias;
        }

        if (generationByAlias.TryGetValue(ev.ActorAlias, out ProcessGeneration prevGen))
        {
            if (prevGen != generation)
            {
                AddGenerationConflict(generationConflicts, generation, "conflicting_actor_identity");
                AddGenerationConflict(generationConflicts, prevGen, "conflicting_actor_identity");
                actorBijectionValid = false;
            }
        }
        else
        {
            generationByAlias[ev.ActorAlias] = generation;
        }
    }

    private static Dictionary<ProcessGeneration, long> ComputeLifetimeBounds(
        Dictionary<int, SortedSet<long>> startsByPid,
        Dictionary<ProcessGeneration, long> maxTimeByGeneration,
        Dictionary<ProcessGeneration, long?> exitTimeByGeneration,
        Dictionary<ProcessGeneration, HashSet<string>> generationConflicts)
    {
        Dictionary<ProcessGeneration, long> upperBoundByGeneration = [];

        foreach (KeyValuePair<int, SortedSet<long>> entry in startsByPid)
        {
            int pid = entry.Key;
            if (entry.Value.Count <= 1)
            {
                long onlyStart = entry.Value.Min;
                ProcessGeneration onlyGen = new(pid, onlyStart);
                if (exitTimeByGeneration.TryGetValue(onlyGen, out long? onlyExit) && onlyExit is long ex)
                {
                    upperBoundByGeneration[onlyGen] = ex;
                    if (maxTimeByGeneration[onlyGen] >= ex)
                    {
                        AddGenerationConflict(generationConflicts, onlyGen, "post_exit_event_contradiction");
                    }
                }

                continue;
            }

            // Linear O(G) pass over sorted starts per PID to compute exclusive lifetime bounds
            // and propagate cross-tuple PID-reuse overlap contradictions without quadratic scans.
            long[] sortedStarts = [.. entry.Value];
            long? prevMaxEnd = null;
            for (int i = 0; i < sortedStarts.Length; i++)
            {
                long startI = sortedStarts[i];
                ProcessGeneration genI = new(pid, startI);
                long maxObserved = maxTimeByGeneration[genI];
                long? exitI = exitTimeByGeneration.GetValueOrDefault(genI);
                long effectiveEnd = exitI is long ex && ex > maxObserved ? ex : maxObserved;

                if (exitI is long exitLimit && maxObserved >= exitLimit)
                {
                    AddGenerationConflict(generationConflicts, genI, "post_exit_event_contradiction");
                }

                bool overlapsNext = false;
                if (i + 1 < sortedStarts.Length)
                {
                    long nextStart = sortedStarts[i + 1];
                    long bound = exitI is long exBound ? Math.Min(exBound, nextStart) : nextStart;
                    upperBoundByGeneration[genI] = bound;
                    overlapsNext = maxObserved >= nextStart || (exitI is long exCheck && exCheck > nextStart);
                }
                else if (exitI is long lastExit)
                {
                    upperBoundByGeneration[genI] = lastExit;
                }

                if (overlapsNext || (prevMaxEnd is long prevEnd && prevEnd >= startI))
                {
                    AddGenerationConflict(generationConflicts, genI, "pid_reuse_lifetime_overlap");
                }

                if (prevMaxEnd is null || effectiveEnd > prevMaxEnd.Value)
                {
                    prevMaxEnd = effectiveEnd;
                }
            }
        }

        return upperBoundByGeneration;
    }

    private static void AddInvalidTupleEvent(
        Dictionary<BidirectionalFlowKey, List<InvalidTupleEvent>> map,
        BidirectionalFlowKey key,
        long timestampUs,
        string reason)
    {
        if (!map.TryGetValue(key, out List<InvalidTupleEvent>? list))
        {
            list = [];
            map[key] = list;
        }

        list.Add(new InvalidTupleEvent(timestampUs, reason));
    }

    private static void AddGenerationConflict(
        Dictionary<ProcessGeneration, HashSet<string>> map,
        ProcessGeneration generation,
        string reason)
    {
        if (!map.TryGetValue(generation, out HashSet<string>? reasons))
        {
            reasons = new HashSet<string>(StringComparer.Ordinal);
            map[generation] = reasons;
        }

        reasons.Add(reason);
    }
}
