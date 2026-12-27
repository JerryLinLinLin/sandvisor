namespace Sandvisor.Analysis;

/// <summary>Portable fail-closed packet-to-process and offline Suricata alert correlator.</summary>
public static class NetworkFlowCorrelator
{
    private readonly record struct ExactCandidateInfo(
        int FlowOrdinal,
        string ActorAlias,
        int? SliceIndex,
        int? SocketOrdinal);

    public static NetworkCorrelationResult Correlate(
        NetworkCorrelationScope scope,
        NetworkCaptureBatch capture,
        ProcessNetworkTelemetry telemetry,
        SuricataScanBatch? scan = null,
        NetworkCorrelationOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(capture);
        ArgumentNullException.ThrowIfNull(telemetry);

        NetworkCorrelationOptions effective = ValidateOptions(options ?? NetworkCorrelationOptions.Default);
        List<string> diagnostics = [];

        if (!ValidateScope(scope, diagnostics) || !ValidateBatchIdentity(scope, capture, telemetry, effective, diagnostics))
        {
            return BuildEmptyFailure(scope, diagnostics);
        }

        CaptureIndexResult captureIndex = NetworkCaptureIndexer.Index(capture, effective, diagnostics, cancellationToken);
        if (captureIndex.Malformed)
        {
            return BuildEmptyFailure(scope, diagnostics);
        }

        bool telemetryDegraded = EvaluateTelemetryHealth(telemetry, diagnostics);
        bool globalDegraded = captureIndex.Degraded || telemetryDegraded;

        IndexedTelemetry indexed = NetworkTelemetryIndexer.Index(telemetry.Events, captureIndex.Flows, cancellationToken);
        if (indexed.HasMalformedEvent)
        {
            globalDegraded = true;
            diagnostics.Add("telemetry_malformed_event");
        }

        if (indexed.ExpectedFlowsMissing(captureIndex.Flows.Count))
        {
            globalDegraded = true;
            diagnostics.Add("capture_missing_expected_flows");
        }

        List<BidirectionalFlowKey> orderedKeys = [.. captureIndex.Flows.Keys];
        orderedKeys.Sort();

        List<CorrelatedFlow> preliminaryFlows = new(orderedKeys.Count);
        Dictionary<BidirectionalFlowKey, ExactCandidateInfo> exactCandidates = [];
        Dictionary<int, (BidirectionalFlowKey Key, OwnerIdentity Owner)> processOnlyCandidates = [];

        int matchedCount = 0;
        int ambiguousCount = 0;
        int unknownCount = 0;

        for (int i = 0; i < orderedKeys.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            BidirectionalFlowKey key = orderedKeys[i];
            FlowAccumulator acc = captureIndex.Flows[key];
            int ordinal = i + 1;

            FlowOutcome outcome = NetworkFlowResolver.Resolve(key, acc, indexed, globalDegraded, effective);
            switch (outcome.Status)
            {
                case NetworkFlowStatus.Matched:
                    matchedCount++;
                    break;
                case NetworkFlowStatus.Ambiguous:
                    ambiguousCount++;
                    break;
                default:
                    unknownCount++;
                    break;
            }

            if (outcome.Status == NetworkFlowStatus.Matched && outcome.Owner is { } owner)
            {
                if (outcome.IsExact)
                {
                    exactCandidates[key] = new ExactCandidateInfo(ordinal, owner.ActorAlias, outcome.SliceIndex, outcome.SocketOrdinal);
                }
                else
                {
                    processOnlyCandidates[ordinal] = (key, owner);
                }
            }

            preliminaryFlows.Add(new CorrelatedFlow(
                FlowOrdinal: ordinal,
                Transport: key.Transport,
                LocalAddress: outcome.Orientation.Local.Address,
                LocalPort: outcome.Orientation.Local.Port,
                RemoteAddress: outcome.Orientation.Remote.Address,
                RemotePort: outcome.Orientation.Remote.Port,
                InterfaceId: acc.PrimaryInterface,
                Status: outcome.Status,
                Strength: FlowAttributionStrength.None,
                ActorAlias: null,
                SliceIndex: null,
                SocketOrdinal: null,
                PacketCount: acc.PacketCount,
                FirstPacketUs: acc.FirstPacketUs,
                LastPacketUs: acc.LastPacketUs,
                Diagnostics: outcome.Diagnostics));
        }

        bool processOnlyAllowed = !globalDegraded
            && ambiguousCount == 0
            && unknownCount == 0
            && matchedCount == preliminaryFlows.Count
            && preliminaryFlows.Count > 0
            && indexed.ActorBijectionValid;

        HashSet<int> exactFlowOrdinals = [];
        HashSet<int> processOnlyFlowOrdinals = [];
        List<CorrelatedFlow> finalFlows = ApplyLinkCaps(
            preliminaryFlows,
            orderedKeys,
            exactCandidates,
            processOnlyCandidates,
            processOnlyAllowed,
            indexed,
            effective.MaxAttributedLinks,
            exactFlowOrdinals,
            processOnlyFlowOrdinals);

        (bool alertAttributionAllowed, List<AttributedFlowAlert> attributedAlerts, List<CaptureAlertSummary> captureAlerts) =
            NetworkAlertBinder.Bind(scope, scan, globalDegraded, finalFlows, orderedKeys, exactFlowOrdinals, effective, diagnostics, cancellationToken);

        bool complete = !globalDegraded;
        bool failClosed = globalDegraded || ambiguousCount > 0;

        return new NetworkCorrelationResult(
            Scope: scope,
            Complete: complete,
            FailClosed: failClosed,
            AlertAttributionAllowed: alertAttributionAllowed,
            ProcessOnlyAllowed: processOnlyAllowed,
            TotalPackets: captureIndex.TotalPackets,
            MatchedFlows: matchedCount,
            AmbiguousFlows: ambiguousCount,
            UnknownFlows: unknownCount,
            ExactLinks: exactFlowOrdinals.Count,
            ProcessOnlyLinks: processOnlyFlowOrdinals.Count,
            Flows: finalFlows,
            AttributedAlerts: attributedAlerts,
            CaptureAlerts: captureAlerts,
            Diagnostics: diagnostics);
    }

    private static List<CorrelatedFlow> ApplyLinkCaps(
        List<CorrelatedFlow> preliminaryFlows,
        List<BidirectionalFlowKey> orderedKeys,
        Dictionary<BidirectionalFlowKey, ExactCandidateInfo> exactCandidates,
        Dictionary<int, (BidirectionalFlowKey Key, OwnerIdentity Owner)> processOnlyCandidates,
        bool processOnlyAllowed,
        IndexedTelemetry indexed,
        int maxAttributedLinks,
        HashSet<int> exactFlowOrdinals,
        HashSet<int> processOnlyFlowOrdinals)
    {
        List<CorrelatedFlow> finalFlows = new(preliminaryFlows.Count);
        for (int i = 0; i < preliminaryFlows.Count; i++)
        {
            CorrelatedFlow flow = preliminaryFlows[i];
            BidirectionalFlowKey key = orderedKeys[i];

            if (flow.Status == NetworkFlowStatus.Matched
                && exactCandidates.TryGetValue(key, out ExactCandidateInfo exactInfo))
            {
                if (exactFlowOrdinals.Count < maxAttributedLinks)
                {
                    exactFlowOrdinals.Add(flow.FlowOrdinal);
                    finalFlows.Add(flow with
                    {
                        Strength = FlowAttributionStrength.Exact,
                        ActorAlias = exactInfo.ActorAlias,
                        SliceIndex = exactInfo.SliceIndex,
                        SocketOrdinal = exactInfo.SocketOrdinal,
                    });
                    continue;
                }

                finalFlows.Add(flow with { Diagnostics = [.. flow.Diagnostics, "exact_link_cap_reached"] });
                continue;
            }

            if (processOnlyAllowed
                && flow.Status == NetworkFlowStatus.Matched
                && processOnlyCandidates.TryGetValue(flow.FlowOrdinal, out (BidirectionalFlowKey Key, OwnerIdentity Owner) candidate)
                && NetworkFlowResolver.HasWitnessedProcessEndpoint(candidate.Owner, candidate.Key, indexed))
            {
                if (processOnlyFlowOrdinals.Count < maxAttributedLinks)
                {
                    processOnlyFlowOrdinals.Add(flow.FlowOrdinal);
                    finalFlows.Add(flow with
                    {
                        Strength = FlowAttributionStrength.ProcessOnly,
                        ActorAlias = candidate.Owner.ActorAlias,
                        SliceIndex = null,
                        SocketOrdinal = null,
                    });
                    continue;
                }

                finalFlows.Add(flow with { Diagnostics = [.. flow.Diagnostics, "process_link_cap_reached"] });
                continue;
            }

            finalFlows.Add(flow);
        }

        return finalFlows;
    }

    private static NetworkCorrelationOptions ValidateOptions(NetworkCorrelationOptions options)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(options.PreEventWindowUs);
        ArgumentOutOfRangeException.ThrowIfNegative(options.PostEventWindowUs);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.MaxClockJumpUs, 0);
        ArgumentOutOfRangeException.ThrowIfNegative(options.AlertTimestampToleranceUs);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.MaxFlows, 0);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.MaxPackets, 0);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.MaxEvents, 0);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.MaxAttributedLinks, 0);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(options.MaxAttributedAlerts, 0);
        return options;
    }

    private static bool ValidateScope(NetworkCorrelationScope scope, List<string> diagnostics)
    {
        bool ok = true;
        if (scope.Run == Guid.Empty)
        {
            diagnostics.Add("scope_invalid_run");
            ok = false;
        }

        if (scope.Epoch == Guid.Empty)
        {
            diagnostics.Add("scope_invalid_epoch");
            ok = false;
        }

        if (scope.Run != Guid.Empty && scope.Run == scope.Epoch)
        {
            diagnostics.Add("scope_run_equals_epoch");
            ok = false;
        }

        if (!NetworkValidation.IsLowercaseSha256(scope.CaptureSha256))
        {
            diagnostics.Add("scope_invalid_capture_sha256");
            ok = false;
        }

        if (scope.BootId is not null && !NetworkValidation.IsSafeToken(scope.BootId, NetworkValidation.MaxTokenLength))
        {
            diagnostics.Add("scope_invalid_boot_id");
            ok = false;
        }

        return ok;
    }

    private static bool ValidateBatchIdentity(
        NetworkCorrelationScope scope,
        NetworkCaptureBatch capture,
        ProcessNetworkTelemetry telemetry,
        NetworkCorrelationOptions options,
        List<string> diagnostics)
    {
        bool ok = true;
        if (capture.Run != scope.Run || capture.Epoch != scope.Epoch)
        {
            diagnostics.Add("capture_scope_mismatch");
            ok = false;
        }

        if (!string.Equals(capture.CaptureSha256, scope.CaptureSha256, StringComparison.Ordinal))
        {
            diagnostics.Add("capture_digest_mismatch");
            ok = false;
        }

        if (telemetry.Run != scope.Run || telemetry.Epoch != scope.Epoch)
        {
            diagnostics.Add("telemetry_scope_mismatch");
            ok = false;
        }

        if (!BootIdsAgree(scope.BootId, capture.BootId, telemetry.BootId))
        {
            diagnostics.Add("boot_id_mismatch");
            ok = false;
        }

        if (capture.DroppedPackets < 0 || capture.TruncatedPackets < 0 || capture.FragmentedPackets < 0)
        {
            diagnostics.Add("capture_negative_counters");
            ok = false;
        }

        if (telemetry.EventsLost < 0)
        {
            diagnostics.Add("telemetry_negative_events_lost");
            ok = false;
        }

        if (capture.Packets is null || capture.Packets.Count > options.MaxPackets)
        {
            diagnostics.Add("capture_packet_limit_exceeded");
            ok = false;
        }

        if (telemetry.Events is null || telemetry.Events.Count > options.MaxEvents)
        {
            diagnostics.Add("telemetry_event_limit_exceeded");
            ok = false;
        }

        return ok;
    }

    private static bool BootIdsAgree(string? scopeBootId, string? captureBootId, string? telemetryBootId)
    {
        if (scopeBootId is not null)
        {
            // When scope pins BootId (e.g., SocketEvidenceAdapter), telemetry must carry the matching
            // BootId; capture BootId remains optional for PCAP files that lack guest boot metadata.
            if (telemetryBootId is null || !string.Equals(telemetryBootId, scopeBootId, StringComparison.Ordinal))
            {
                return false;
            }

            if (captureBootId is not null && !string.Equals(captureBootId, scopeBootId, StringComparison.Ordinal))
            {
                return false;
            }

            return true;
        }

        string? expected = captureBootId ?? telemetryBootId;
        if (expected is null)
        {
            return true;
        }

        if (!NetworkValidation.IsSafeToken(expected, NetworkValidation.MaxTokenLength))
        {
            return false;
        }

        return (captureBootId is null || string.Equals(captureBootId, expected, StringComparison.Ordinal))
            && (telemetryBootId is null || string.Equals(telemetryBootId, expected, StringComparison.Ordinal));
    }

    private static bool EvaluateTelemetryHealth(ProcessNetworkTelemetry telemetry, List<string> diagnostics)
    {
        bool degraded = false;
        if (!telemetry.Complete)
        {
            degraded = true;
            diagnostics.Add("telemetry_incomplete");
        }

        if (telemetry.EventsLost > 0)
        {
            degraded = true;
            diagnostics.Add("telemetry_events_lost");
        }

        if (telemetry.ClockGapDetected)
        {
            degraded = true;
            diagnostics.Add("telemetry_clock_gap");
        }

        return degraded;
    }

    private static NetworkCorrelationResult BuildEmptyFailure(NetworkCorrelationScope scope, List<string> diagnostics)
    {
        return new NetworkCorrelationResult(
            Scope: scope,
            Complete: false,
            FailClosed: true,
            AlertAttributionAllowed: false,
            ProcessOnlyAllowed: false,
            TotalPackets: 0,
            MatchedFlows: 0,
            AmbiguousFlows: 0,
            UnknownFlows: 0,
            ExactLinks: 0,
            ProcessOnlyLinks: 0,
            Flows: [],
            AttributedAlerts: [],
            CaptureAlerts: [],
            Diagnostics: diagnostics);
    }
}
