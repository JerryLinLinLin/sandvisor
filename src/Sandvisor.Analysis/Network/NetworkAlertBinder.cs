namespace Sandvisor.Analysis;

internal static class NetworkAlertBinder
{
    private const int MaxScanAlerts = SuricataEveParseOptions.DefaultMaxAlerts;

    private static readonly HashSet<string> s_tcpProtocols = new(StringComparer.OrdinalIgnoreCase)
    {
        "TCP", "HTTP", "HTTP1", "HTTP2", "TLS", "SMB", "SMTP", "FTP", "RDP", "SSH", "IMAP", "TELNET",
    };

    private static readonly HashSet<string> s_udpProtocols = new(StringComparer.OrdinalIgnoreCase)
    {
        "UDP", "QUIC", "DHCP", "NTP", "TFTP", "SNMP",
    };

    private static readonly HashSet<string> s_dualTransportProtocols = new(StringComparer.OrdinalIgnoreCase)
    {
        "DNS", "KRB5",
    };

    public static (bool Allowed, List<AttributedFlowAlert> Attributed, List<CaptureAlertSummary> CaptureSummaries) Bind(
        NetworkCorrelationScope scope,
        SuricataScanBatch? scan,
        bool globalDegraded,
        List<CorrelatedFlow> flows,
        List<BidirectionalFlowKey> orderedKeys,
        HashSet<int> exactFlowOrdinals,
        NetworkCorrelationOptions options,
        List<string> diagnostics,
        CancellationToken cancellationToken)
    {
        if (scan is null)
        {
            return (false, [], []);
        }

        if (!ValidateScanBinding(scope, scan, diagnostics))
        {
            return (false, [], []);
        }

        if (scan.Status == SuricataScanStatus.Unavailable)
        {
            diagnostics.Add("scanner_unavailable");
            return (false, [], []);
        }

        if (scan.EvaluatedRuleCount <= 0)
        {
            diagnostics.Add("scanner_invalid_evaluated_count");
            return (false, [], []);
        }

        bool scannerHealthy = EvaluateScannerHealth(scan, diagnostics);
        bool alertAttributionAllowed = !globalDegraded && scannerHealthy;

        Dictionary<BidirectionalFlowKey, CorrelatedFlow> flowByKey = new(flows.Count);
        for (int i = 0; i < flows.Count; i++)
        {
            flowByKey[orderedKeys[i]] = flows[i];
        }

        Dictionary<string, CaptureAlertAccumulator> captureByAlertId = new(StringComparer.Ordinal);
        Dictionary<(int FlowOrdinal, string AlertId), AttributedAlertAccumulator> attributedByFlowAlert = [];

        foreach (SuricataAlertRecord alert in scan.Alerts)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!TryValidateAlert(alert, out CanonicalEndpointPair pair))
            {
                diagnostics.Add("scan_malformed_alert_record");
                return (false, [], []);
            }

            string cleanTitle = NetworkValidation.SanitizeDisplayText(alert.Title, NetworkValidation.MaxTitleLength, alert.AlertId);
            if (!captureByAlertId.TryGetValue(alert.AlertId, out CaptureAlertAccumulator? capAcc))
            {
                capAcc = new CaptureAlertAccumulator(alert.AlertId, cleanTitle, alert.Severity);
                captureByAlertId[alert.AlertId] = capAcc;
            }

            capAcc.TotalCount++;
            if (alert.Severity > 0 && (capAcc.Severity == 0 || alert.Severity < capAcc.Severity))
            {
                capAcc.Severity = alert.Severity;
            }

            if (!alertAttributionAllowed
                || !TryResolveAlertFlow(alert.Protocol, pair, flowByKey, out CorrelatedFlow? matchedFlow)
                || matchedFlow is null
                || matchedFlow.Status != NetworkFlowStatus.Matched
                || matchedFlow.Strength != FlowAttributionStrength.Exact
                || !exactFlowOrdinals.Contains(matchedFlow.FlowOrdinal)
                || matchedFlow.ActorAlias is null)
            {
                continue;
            }

            if (alert.TimestampUs is long alertTs)
            {
                long minAllowed = matchedFlow.FirstPacketUs - options.AlertTimestampToleranceUs;
                long maxAllowed = matchedFlow.LastPacketUs + options.AlertTimestampToleranceUs;
                if (alertTs < minAllowed || alertTs > maxAllowed)
                {
                    continue;
                }
            }

            (int FlowOrdinal, string AlertId) attrKey = (matchedFlow.FlowOrdinal, alert.AlertId);
            if (!attributedByFlowAlert.TryGetValue(attrKey, out AttributedAlertAccumulator? attrAcc))
            {
                if (attributedByFlowAlert.Count >= options.MaxAttributedAlerts)
                {
                    continue;
                }

                attrAcc = new AttributedAlertAccumulator(
                    matchedFlow.FlowOrdinal,
                    matchedFlow.ActorAlias,
                    alert.AlertId,
                    cleanTitle,
                    alert.Severity);
                attributedByFlowAlert[attrKey] = attrAcc;
            }

            attrAcc.Count++;
            capAcc.AttributedCount++;
            if (alert.Severity > 0 && (attrAcc.Severity == 0 || alert.Severity < attrAcc.Severity))
            {
                attrAcc.Severity = alert.Severity;
            }
        }

        List<AttributedFlowAlert> attributedList = attributedByFlowAlert.Values
            .OrderBy(static item => item.FlowOrdinal)
            .ThenBy(static item => item.AlertId, StringComparer.Ordinal)
            .Select(static item => new AttributedFlowAlert(
                item.FlowOrdinal,
                item.ActorAlias,
                item.AlertId,
                item.Title,
                item.Severity,
                item.Count))
            .ToList();

        List<CaptureAlertSummary> summaryList = captureByAlertId.Values
            .OrderByDescending(static item => item.TotalCount)
            .ThenBy(static item => item.Severity == 0 ? int.MaxValue : item.Severity)
            .ThenBy(static item => item.AlertId, StringComparer.Ordinal)
            .Select(static item => new CaptureAlertSummary(
                item.AlertId,
                item.Title,
                item.Severity,
                item.TotalCount,
                item.AttributedCount))
            .ToList();

        return (alertAttributionAllowed, attributedList, summaryList);
    }

    private static bool ValidateScanBinding(
        NetworkCorrelationScope scope,
        SuricataScanBatch scan,
        List<string> diagnostics)
    {
        bool bound = true;
        if (scan.Run != scope.Run || scan.Epoch != scope.Epoch)
        {
            diagnostics.Add("scan_scope_mismatch");
            bound = false;
        }

        if (!string.Equals(scan.CaptureSha256, scope.CaptureSha256, StringComparison.Ordinal))
        {
            diagnostics.Add("scan_capture_digest_mismatch");
            bound = false;
        }

        if (scan.RuleSetSha256 is not null && !NetworkValidation.IsLowercaseSha256(scan.RuleSetSha256))
        {
            diagnostics.Add("scan_invalid_ruleset_sha256");
            bound = false;
        }

        if (scan.ProfileName is not null && !NetworkValidation.IsSafeToken(scan.ProfileName, NetworkValidation.MaxTokenLength))
        {
            diagnostics.Add("scan_invalid_profile_name");
            bound = false;
        }

        if (scan.Alerts is null || scan.Alerts.Count > MaxScanAlerts)
        {
            diagnostics.Add("scan_alert_limit_exceeded");
            bound = false;
        }

        return bound;
    }

    private static bool EvaluateScannerHealth(SuricataScanBatch scan, List<string> diagnostics)
    {
        bool healthy = true;
        if (scan.Status != SuricataScanStatus.Complete)
        {
            healthy = false;
            diagnostics.Add("scanner_partial");
        }

        if (scan.FailedRuleCount != 0)
        {
            healthy = false;
            diagnostics.Add("scanner_failed_rules");
        }

        if (scan.ChecksumErrorsDetected)
        {
            healthy = false;
            diagnostics.Add("scanner_checksum_errors");
        }

        if (scan.ScannerLossDetected)
        {
            healthy = false;
            diagnostics.Add("scanner_loss_detected");
        }

        if (scan.Truncated)
        {
            healthy = false;
            diagnostics.Add("scanner_truncated");
        }

        return healthy;
    }

    private static bool TryValidateAlert(SuricataAlertRecord? alert, out CanonicalEndpointPair pair)
    {
        pair = default;
        return alert is not null
            && alert.Gid >= 0
            && alert.SignatureId >= 1
            && alert.Revision >= 0
            && alert.Severity >= 0
            && NetworkValidation.IsValidSuricataAlertId(alert.AlertId)
            && string.Equals(
                alert.AlertId,
                NetworkValidation.FormatSuricataAlertId(alert.Gid, alert.SignatureId, alert.Revision),
                StringComparison.Ordinal)
            && CanonicalEndpointPair.TryCreate(
                alert.SourceAddress,
                alert.SourcePort,
                alert.DestinationAddress,
                alert.DestinationPort,
                out pair,
                out _);
    }

    private static bool TryResolveAlertFlow(
        string? protocol,
        CanonicalEndpointPair pair,
        Dictionary<BidirectionalFlowKey, CorrelatedFlow> flowByKey,
        out CorrelatedFlow? flow)
    {
        flow = null;
        if (string.IsNullOrWhiteSpace(protocol))
        {
            return false;
        }

        if (s_tcpProtocols.Contains(protocol))
        {
            return flowByKey.TryGetValue(new BidirectionalFlowKey(NetworkTransport.Tcp, pair), out flow);
        }

        if (s_udpProtocols.Contains(protocol))
        {
            return flowByKey.TryGetValue(new BidirectionalFlowKey(NetworkTransport.Udp, pair), out flow);
        }

        if (s_dualTransportProtocols.Contains(protocol))
        {
            bool hasTcp = flowByKey.TryGetValue(new BidirectionalFlowKey(NetworkTransport.Tcp, pair), out CorrelatedFlow? tcpFlow);
            bool hasUdp = flowByKey.TryGetValue(new BidirectionalFlowKey(NetworkTransport.Udp, pair), out CorrelatedFlow? udpFlow);
            if (hasTcp && hasUdp)
            {
                return false;
            }

            if (hasTcp)
            {
                flow = tcpFlow;
                return true;
            }

            if (hasUdp)
            {
                flow = udpFlow;
                return true;
            }
        }

        return false;
    }

    private sealed class CaptureAlertAccumulator(string alertId, string title, int severity)
    {
        public string AlertId { get; } = alertId;

        public string Title { get; } = title;

        public int Severity { get; set; } = severity;

        public int TotalCount { get; set; }

        public int AttributedCount { get; set; }
    }

    private sealed class AttributedAlertAccumulator(
        int flowOrdinal,
        string actorAlias,
        string alertId,
        string title,
        int severity)
    {
        public int FlowOrdinal { get; } = flowOrdinal;

        public string ActorAlias { get; } = actorAlias;

        public string AlertId { get; } = alertId;

        public string Title { get; } = title;

        public int Severity { get; set; } = severity;

        public int Count { get; set; }
    }
}
