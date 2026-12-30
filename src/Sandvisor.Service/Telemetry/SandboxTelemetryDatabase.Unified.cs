using System.Globalization;
using System.Text;
using Microsoft.Data.Sqlite;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxTelemetryDatabase
{
    private const string CounterMetricUnifiedFiles = "unified_files";
    private const string CounterMetricUnifiedRegistry = "unified_registry";
    private const string CounterMetricUnifiedNetwork = "unified_network";
    private const string CounterMetricUnifiedApi = "unified_api";

    private const int UnifiedSourceKindEtw = (int)UnifiedSourceMask.Etw;
    private const int UnifiedSourceKindApi = (int)UnifiedSourceMask.Api;
    private const long HostNetworkGuestFusionWindowTicks = 3_000L * TimeSpan.TicksPerMillisecond;

    private SqliteCommand? _upsertTimelineDensityCmd;

    private static string GetUnifiedCounterMetric(UnifiedBehaviorDomain domain) => domain switch
    {
        UnifiedBehaviorDomain.Files => CounterMetricUnifiedFiles,
        UnifiedBehaviorDomain.Registry => CounterMetricUnifiedRegistry,
        UnifiedBehaviorDomain.Network => CounterMetricUnifiedNetwork,
        _ => CounterMetricUnifiedApi,
    };

    private void InitializeUnifiedPreparedCommandsLocked()
    {
        _upsertTimelineDensityCmd = _connection!.CreateCommand();
        _upsertTimelineDensityCmd.CommandText = """
            INSERT INTO timeline_density_1s (
                epoch_sec, file_count, registry_count, network_count, api_count, signal_count, max_severity)
            VALUES (@sec, @f, @r, @n, @a, @s, @sev)
            ON CONFLICT(epoch_sec) DO UPDATE SET
                file_count = file_count + excluded.file_count,
                registry_count = registry_count + excluded.registry_count,
                network_count = network_count + excluded.network_count,
                api_count = api_count + excluded.api_count,
                signal_count = signal_count + excluded.signal_count,
                max_severity = MAX(max_severity, excluded.max_severity);
            """;
        _upsertTimelineDensityCmd.Parameters.Add("@sec", SqliteType.Integer);
        _upsertTimelineDensityCmd.Parameters.Add("@f", SqliteType.Integer);
        _upsertTimelineDensityCmd.Parameters.Add("@r", SqliteType.Integer);
        _upsertTimelineDensityCmd.Parameters.Add("@n", SqliteType.Integer);
        _upsertTimelineDensityCmd.Parameters.Add("@a", SqliteType.Integer);
        _upsertTimelineDensityCmd.Parameters.Add("@s", SqliteType.Integer);
        _upsertTimelineDensityCmd.Parameters.Add("@sev", SqliteType.Integer);
        _upsertTimelineDensityCmd.Prepare();
    }

    private void DisposeUnifiedPreparedCommandsLocked()
    {
        _upsertTimelineDensityCmd?.Dispose();
        _upsertTimelineDensityCmd = null;
    }

    private void IncrementTimelineDensityLocked(
        SqliteTransaction tx,
        DateTimeOffset timestampUtc,
        int fileDelta = 0,
        int registryDelta = 0,
        int networkDelta = 0,
        int apiDelta = 0,
        int signalDelta = 0,
        int severity = 0)
    {
        if (!IsSaneTimelineTimestamp(timestampUtc))
        {
            return;
        }

        long epochSec = timestampUtc.ToUnixTimeSeconds();
        if (_upsertTimelineDensityCmd is not null)
        {
            _upsertTimelineDensityCmd.Transaction = tx;
            try
            {
                _upsertTimelineDensityCmd.Parameters[0].Value = epochSec;
                _upsertTimelineDensityCmd.Parameters[1].Value = fileDelta;
                _upsertTimelineDensityCmd.Parameters[2].Value = registryDelta;
                _upsertTimelineDensityCmd.Parameters[3].Value = networkDelta;
                _upsertTimelineDensityCmd.Parameters[4].Value = apiDelta;
                _upsertTimelineDensityCmd.Parameters[5].Value = signalDelta;
                _upsertTimelineDensityCmd.Parameters[6].Value = severity;
                _upsertTimelineDensityCmd.ExecuteNonQuery();
            }
            finally
            {
                _upsertTimelineDensityCmd.Transaction = null;
            }

            return;
        }

        using SqliteCommand cmd = _connection!.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO timeline_density_1s (
                epoch_sec, file_count, registry_count, network_count, api_count, signal_count, max_severity)
            VALUES (@sec, @f, @r, @n, @a, @s, @sev)
            ON CONFLICT(epoch_sec) DO UPDATE SET
                file_count = file_count + excluded.file_count,
                registry_count = registry_count + excluded.registry_count,
                network_count = network_count + excluded.network_count,
                api_count = api_count + excluded.api_count,
                signal_count = signal_count + excluded.signal_count,
                max_severity = MAX(max_severity, excluded.max_severity);
            """;
        cmd.Parameters.AddWithValue("@sec", epochSec);
        cmd.Parameters.AddWithValue("@f", fileDelta);
        cmd.Parameters.AddWithValue("@r", registryDelta);
        cmd.Parameters.AddWithValue("@n", networkDelta);
        cmd.Parameters.AddWithValue("@a", apiDelta);
        cmd.Parameters.AddWithValue("@s", signalDelta);
        cmd.Parameters.AddWithValue("@sev", severity);
        cmd.ExecuteNonQuery();
    }

    private void ProjectFileEventToUnifiedLocked(
        SqliteTransaction tx,
        long fileSeq,
        DateTimeOffset timestampUtc,
        string action,
        string path,
        string? oldPath,
        string? processName,
        int processId,
        ulong processStartKey,
        long sizeBytes,
        string? sha256,
        bool canExtract,
        TelemetrySource source)
    {
        long tsTicks = timestampUtc.UtcTicks;
        string? matchKey = TelemetryCorrelationEngine.BuildFileMatchKey(path, action);
        bool isDeleted = string.Equals(action, "Deleted", StringComparison.OrdinalIgnoreCase);
        bool isHighlighted = canExtract || isDeleted;
        TelemetryTrustLevel trust = source is TelemetrySource.DiskDiff or TelemetrySource.HostAudit
            ? TelemetryTrustLevel.HostVerified
            : TelemetryTrustLevel.GuestReported;

        // Check for an existing API-originated unified row in this process/window to enrich in-place
        // (stable PK + frozen timestamp_utc_ticks prevents pagination cursor drift).
        if (!string.IsNullOrEmpty(matchKey))
        {
            long? existingSeq = FindMatchingUnifiedSeqLocked(
                tx,
                UnifiedBehaviorDomain.Files,
                processStartKey,
                processId,
                matchKey,
                tsTicks,
                TelemetryCorrelationEngine.FileRegistryFusionWindowTicks,
                requireMissingEtwBit: true);

            if (existingSeq.HasValue)
            {
                using SqliteCommand updateCmd = _connection!.CreateCommand();
                updateCmd.Transaction = tx;
                updateCmd.CommandText = """
                    UPDATE unified_events
                    SET sources_mask = sources_mask | @etwBit,
                        linked_count = linked_count + 1,
                        action = @action,
                        target = @target,
                        size_or_bytes = CASE WHEN @size > 0 THEN @size ELSE size_or_bytes END,
                        can_extract = CASE WHEN @canExtract <> 0 THEN 1 ELSE can_extract END,
                        sha256 = COALESCE(@sha256, sha256),
                        old_path = COALESCE(@oldPath, old_path),
                        is_highlighted = CASE WHEN @hl <> 0 THEN 1 ELSE is_highlighted END,
                        trust_level = MIN(trust_level, @trust),
                        anchor_table = 'file_events',
                        anchor_seq = @anchorSeq
                    WHERE unified_seq = @uSeq;
                    """;
                updateCmd.Parameters.AddWithValue("@etwBit", UnifiedSourceKindEtw);
                updateCmd.Parameters.AddWithValue("@action", action);
                updateCmd.Parameters.AddWithValue("@target", path);
                updateCmd.Parameters.AddWithValue("@size", sizeBytes);
                updateCmd.Parameters.AddWithValue("@canExtract", canExtract ? 1 : 0);
                updateCmd.Parameters.AddWithValue("@sha256", ToDbValue(sha256));
                updateCmd.Parameters.AddWithValue("@oldPath", ToDbValue(oldPath));
                updateCmd.Parameters.AddWithValue("@hl", isHighlighted ? 1 : 0);
                updateCmd.Parameters.AddWithValue("@trust", (int)trust);
                updateCmd.Parameters.AddWithValue("@anchorSeq", fileSeq);
                updateCmd.Parameters.AddWithValue("@uSeq", existingSeq.Value);
                updateCmd.ExecuteNonQuery();

                InsertUnifiedEventLinkLocked(tx, existingSeq.Value, "file_events", fileSeq, UnifiedSourceKindEtw);
                return;
            }
        }

        string? detail = !string.IsNullOrWhiteSpace(oldPath)
            ? string.Concat("From: ", oldPath)
            : null;
        InsertNewUnifiedEventLocked(
            tx,
            unifiedSeq: fileSeq,
            timestampUtcTicks: tsTicks,
            timestampUtc: FormatUtc(timestampUtc),
            domain: UnifiedBehaviorDomain.Files,
            subcategory: null,
            sourcesMask: UnifiedSourceKindEtw,
            action: action,
            target: path,
            detail: detail,
            processId: processId,
            processStartKey: processStartKey,
            processName: processName,
            severity: (int)TelemetrySignalSeverity.Info,
            trustLevel: (int)trust,
            isHighlighted: isHighlighted,
            apiName: null,
            returnStatus: null,
            sizeOrBytes: sizeBytes,
            canExtract: canExtract,
            sha256: sha256,
            oldPath: oldPath,
            valueName: null,
            valueData: null,
            isPersistence: false,
            protocol: null,
            remotePort: 0,
            domainName: null,
            isBlocked: false,
            moduleName: null,
            callerModule: null,
            callerTrustTier: 0,
            threadId: 0,
            anchorTable: "file_events",
            anchorSeq: fileSeq,
            matchKey: matchKey);
        InsertUnifiedEventLinkLocked(tx, fileSeq, "file_events", fileSeq, UnifiedSourceKindEtw);
        IncrementCounterLocked(tx, CounterMetricUnifiedFiles, 1);
    }

    private void ProjectRegistryEventToUnifiedLocked(
        SqliteTransaction tx,
        long regSeq,
        DateTimeOffset timestampUtc,
        string action,
        string keyPath,
        string? valueName,
        string? valueData,
        string? processName,
        int processId,
        ulong processStartKey,
        bool isPersistence,
        TelemetrySource source)
    {
        long tsTicks = timestampUtc.UtcTicks;
        string? normalizedKey = TelemetryCorrelationEngine.NormalizeRegistryKeyPath(keyPath) ?? keyPath;
        string? matchKey = TelemetryCorrelationEngine.BuildRegistryMatchKey(normalizedKey, valueName);
        TelemetrySignalSeverity sev = isPersistence ? TelemetrySignalSeverity.Medium : TelemetrySignalSeverity.Info;
        TelemetryTrustLevel trust = source == TelemetrySource.DiskDiff
            ? TelemetryTrustLevel.HostVerified
            : TelemetryTrustLevel.GuestReported;

        if (!string.IsNullOrEmpty(matchKey))
        {
            long? existingSeq = FindMatchingUnifiedSeqLocked(
                tx,
                UnifiedBehaviorDomain.Registry,
                processStartKey,
                processId,
                matchKey,
                tsTicks,
                TelemetryCorrelationEngine.FileRegistryFusionWindowTicks,
                requireMissingEtwBit: true);

            if (existingSeq.HasValue)
            {
                using SqliteCommand updateCmd = _connection!.CreateCommand();
                updateCmd.Transaction = tx;
                updateCmd.CommandText = """
                    UPDATE unified_events
                    SET sources_mask = sources_mask | @etwBit,
                        linked_count = linked_count + 1,
                        action = @action,
                        target = @target,
                        value_name = COALESCE(@valName, value_name),
                        value_data = COALESCE(@valData, value_data),
                        is_persistence = CASE WHEN @persist <> 0 THEN 1 ELSE is_persistence END,
                        severity = MAX(severity, @sev),
                        is_highlighted = CASE WHEN @persist <> 0 THEN 1 ELSE is_highlighted END,
                        trust_level = MIN(trust_level, @trust),
                        anchor_table = 'registry_events',
                        anchor_seq = @anchorSeq
                    WHERE unified_seq = @uSeq;
                    """;
                updateCmd.Parameters.AddWithValue("@etwBit", UnifiedSourceKindEtw);
                updateCmd.Parameters.AddWithValue("@action", action);
                updateCmd.Parameters.AddWithValue("@target", normalizedKey);
                updateCmd.Parameters.AddWithValue("@valName", ToDbValue(valueName));
                updateCmd.Parameters.AddWithValue("@valData", ToDbValue(valueData));
                updateCmd.Parameters.AddWithValue("@persist", isPersistence ? 1 : 0);
                updateCmd.Parameters.AddWithValue("@sev", (int)sev);
                updateCmd.Parameters.AddWithValue("@trust", (int)trust);
                updateCmd.Parameters.AddWithValue("@anchorSeq", regSeq);
                updateCmd.Parameters.AddWithValue("@uSeq", existingSeq.Value);
                updateCmd.ExecuteNonQuery();

                InsertUnifiedEventLinkLocked(tx, existingSeq.Value, "registry_events", regSeq, UnifiedSourceKindEtw);
                return;
            }
        }

        InsertNewUnifiedEventLocked(
            tx,
            unifiedSeq: regSeq,
            timestampUtcTicks: tsTicks,
            timestampUtc: FormatUtc(timestampUtc),
            domain: UnifiedBehaviorDomain.Registry,
            subcategory: null,
            sourcesMask: UnifiedSourceKindEtw,
            action: action,
            target: normalizedKey,
            detail: valueData,
            processId: processId,
            processStartKey: processStartKey,
            processName: processName,
            severity: (int)sev,
            trustLevel: (int)trust,
            isHighlighted: isPersistence,
            apiName: null,
            returnStatus: null,
            sizeOrBytes: 0,
            canExtract: false,
            sha256: null,
            oldPath: null,
            valueName: valueName,
            valueData: valueData,
            isPersistence: isPersistence,
            protocol: null,
            remotePort: 0,
            domainName: null,
            isBlocked: false,
            moduleName: null,
            callerModule: null,
            callerTrustTier: 0,
            threadId: 0,
            anchorTable: "registry_events",
            anchorSeq: regSeq,
            matchKey: matchKey);
        InsertUnifiedEventLinkLocked(tx, regSeq, "registry_events", regSeq, UnifiedSourceKindEtw);
        IncrementCounterLocked(tx, CounterMetricUnifiedRegistry, 1);
    }

    private void ProjectNetworkEventToUnifiedLocked(
        SqliteTransaction tx,
        long netSeq,
        DateTimeOffset timestampUtc,
        string protocol,
        string remoteEndpoint,
        string? domainName,
        int remotePort,
        string? processName,
        int processId,
        ulong processStartKey,
        bool isBlocked,
        long bytesSent,
        TelemetrySource source)
    {
        long tsTicks = timestampUtc.UtcTicks;
        string displayHost = !string.IsNullOrWhiteSpace(domainName) ? domainName : remoteEndpoint;
        string target = TelemetryCorrelationEngine.FormatHostPortTarget(displayHost, remotePort);
        string? ipDetail = !string.IsNullOrWhiteSpace(domainName) && !string.IsNullOrWhiteSpace(remoteEndpoint)
            ? remoteEndpoint
            : (isBlocked ? "Blocked" : null);
        string? primaryMatchKey = TelemetryCorrelationEngine.BuildNetworkMatchKey(displayHost, remotePort);
        string? secondaryMatchKey = !string.IsNullOrWhiteSpace(domainName)
            ? TelemetryCorrelationEngine.BuildNetworkMatchKey(remoteEndpoint, remotePort)
            : null;
        TelemetrySignalSeverity sev = isBlocked ? TelemetrySignalSeverity.Medium : TelemetrySignalSeverity.Info;
        TelemetryTrustLevel trust = source == TelemetrySource.HostNetwork
            ? TelemetryTrustLevel.HostVerified
            : TelemetryTrustLevel.GuestReported;

        long? existingSeq = null;
        if (!string.IsNullOrEmpty(primaryMatchKey))
        {
            existingSeq = FindMatchingUnifiedSeqLocked(
                tx,
                UnifiedBehaviorDomain.Network,
                processStartKey,
                processId,
                primaryMatchKey,
                tsTicks,
                TelemetryCorrelationEngine.NetworkFusionWindowTicks,
                requireMissingEtwBit: true,
                incomingTrustLevel: trust,
                protocol: protocol,
                remoteEndpoint: remoteEndpoint,
                remotePort: remotePort);
        }

        // For HostVerified network rows with no guest process identity, FindMatchingUnifiedSeqLocked
        // delegates to FindUniqueHostVerifiedGuestNetworkRowLocked which already matches on
        // remoteEndpoint + remotePort independently of matchKey; skip the redundant second lookup.
        bool isHostVerifiedUnattributed = processStartKey == 0
            && processId <= 0
            && trust == TelemetryTrustLevel.HostVerified;
        if (!existingSeq.HasValue && !isHostVerifiedUnattributed && !string.IsNullOrEmpty(secondaryMatchKey))
        {
            existingSeq = FindMatchingUnifiedSeqLocked(
                tx,
                UnifiedBehaviorDomain.Network,
                processStartKey,
                processId,
                secondaryMatchKey,
                tsTicks,
                TelemetryCorrelationEngine.NetworkFusionWindowTicks,
                requireMissingEtwBit: true,
                incomingTrustLevel: trust,
                protocol: protocol,
                remoteEndpoint: remoteEndpoint,
                remotePort: remotePort);
        }

        if (existingSeq.HasValue)
        {
            using SqliteCommand updateCmd = _connection!.CreateCommand();
            updateCmd.Transaction = tx;
            updateCmd.CommandText = """
                UPDATE unified_events
                SET sources_mask = sources_mask | @etwBit,
                    linked_count = linked_count + 1,
                    action = CASE WHEN length(trim(@protocol)) > 0 THEN @protocol ELSE action END,
                    target = CASE
                        WHEN domain_name IS NOT NULL AND length(trim(domain_name)) > 0
                             AND (@domain IS NULL OR length(trim(@domain)) = 0)
                        THEN target
                        ELSE @target
                    END,
                    detail = CASE
                        WHEN domain_name IS NOT NULL AND length(trim(domain_name)) > 0
                             AND (@domain IS NULL OR length(trim(@domain)) = 0)
                             AND detail IS NOT NULL AND length(trim(detail)) > 0
                        THEN detail
                        ELSE COALESCE(@detail, detail)
                    END,
                    protocol = CASE WHEN length(trim(@protocol)) > 0 THEN @protocol ELSE protocol END,
                    domain_name = COALESCE(@domain, domain_name),
                    remote_port = CASE WHEN @port > 0 THEN @port ELSE remote_port END,
                    is_blocked = CASE WHEN @blocked <> 0 THEN 1 ELSE is_blocked END,
                    size_or_bytes = CASE WHEN @bytes > size_or_bytes THEN @bytes ELSE size_or_bytes END,
                    severity = MAX(severity, @sev),
                    is_highlighted = CASE WHEN @blocked <> 0 THEN 1 ELSE is_highlighted END,
                    trust_level = MIN(trust_level, @trust),
                    anchor_table = CASE
                        WHEN @trust = 0 AND (process_start_key <> 0 OR process_id > 0) AND anchor_table = 'network_events'
                        THEN anchor_table
                        ELSE 'network_events'
                    END,
                    anchor_seq = CASE
                        WHEN @trust = 0 AND (process_start_key <> 0 OR process_id > 0) AND anchor_table = 'network_events'
                        THEN anchor_seq
                        ELSE @anchorSeq
                    END
                WHERE unified_seq = @uSeq;
                """;
            updateCmd.Parameters.AddWithValue("@etwBit", UnifiedSourceKindEtw);
            updateCmd.Parameters.AddWithValue("@protocol", protocol);
            updateCmd.Parameters.AddWithValue("@target", target);
            updateCmd.Parameters.AddWithValue("@detail", ToDbValue(ipDetail));
            updateCmd.Parameters.AddWithValue("@domain", ToDbValue(domainName));
            updateCmd.Parameters.AddWithValue("@port", remotePort);
            updateCmd.Parameters.AddWithValue("@blocked", isBlocked ? 1 : 0);
            updateCmd.Parameters.AddWithValue("@bytes", bytesSent);
            updateCmd.Parameters.AddWithValue("@sev", (int)sev);
            updateCmd.Parameters.AddWithValue("@trust", (int)trust);
            updateCmd.Parameters.AddWithValue("@anchorSeq", netSeq);
            updateCmd.Parameters.AddWithValue("@uSeq", existingSeq.Value);
            updateCmd.ExecuteNonQuery();

            InsertUnifiedEventLinkLocked(tx, existingSeq.Value, "network_events", netSeq, UnifiedSourceKindEtw);
            return;
        }

        InsertNewUnifiedEventLocked(
            tx,
            unifiedSeq: netSeq,
            timestampUtcTicks: tsTicks,
            timestampUtc: FormatUtc(timestampUtc),
            domain: UnifiedBehaviorDomain.Network,
            subcategory: null,
            sourcesMask: UnifiedSourceKindEtw,
            action: protocol,
            target: target,
            detail: ipDetail,
            processId: processId,
            processStartKey: processStartKey,
            processName: processName,
            severity: (int)sev,
            trustLevel: (int)trust,
            isHighlighted: isBlocked,
            apiName: null,
            returnStatus: null,
            sizeOrBytes: bytesSent,
            canExtract: false,
            sha256: null,
            oldPath: null,
            valueName: null,
            valueData: null,
            isPersistence: false,
            protocol: protocol,
            remotePort: remotePort,
            domainName: domainName,
            isBlocked: isBlocked,
            moduleName: null,
            callerModule: null,
            callerTrustTier: 0,
            threadId: 0,
            anchorTable: "network_events",
            anchorSeq: netSeq,
            matchKey: primaryMatchKey ?? secondaryMatchKey);
        InsertUnifiedEventLinkLocked(tx, netSeq, "network_events", netSeq, UnifiedSourceKindEtw);
        IncrementCounterLocked(tx, CounterMetricUnifiedNetwork, 1);
    }

    private void ProjectApiEventToUnifiedLocked(
        SqliteTransaction tx,
        long apiSeq,
        TelemetryApiEvent ev,
        int effectiveBootSeq,
        ref bool processRevisionDirty)
    {
        TelemetryCorrelationEngine.ApiClassification cls = TelemetryCorrelationEngine.ClassifyApiEvent(ev);
        long tsTicks = ev.TimestampUtc.UtcTicks;
        bool isCritical = TelemetryCorrelationEngine.IsCriticalApiEvent(ev);
        bool isFlagged = isCritical || TelemetryCorrelationEngine.IsFlaggedApiEvent(ev);
        TelemetrySignalSeverity apiSev = isCritical
            ? TelemetrySignalSeverity.Critical
            : isFlagged
                ? TelemetrySignalSeverity.High
                : (cls.IsPersistence ? TelemetrySignalSeverity.Medium : TelemetrySignalSeverity.Info);

        // 1. Process creation API enrichment on (ParentStartKey/ParentPid, TargetProcessId) in current boot.
        if (cls.IsProcessCreation && ev.TargetProcessId > 0)
        {
            if (TryEnrichProcessCreationMethodLocked(
                tx,
                effectiveBootSeq,
                ev.TargetProcessId,
                ev.ProcessId,
                ev.ProcessStartKey,
                ev.ApiName))
            {
                processRevisionDirty = true;
                return;
            }
        }

        // 2. Strict unique value-only registry fusion (RegSetValueExW / NtSetValueKey with non-empty,
        //    non-"(Default)" ValueName matching exactly 1 ETW registry row in the 250ms window).
        if (cls.IsRegistryValueOnlyCandidate && !string.IsNullOrWhiteSpace(cls.ExtractedValueName))
        {
            long? uniqueRegSeq = FindUniqueRegistryValueCandidateLocked(
                tx,
                ev.ProcessStartKey,
                ev.ProcessId,
                cls.ExtractedValueName,
                cls.ExtractedValueData,
                tsTicks,
                TelemetryCorrelationEngine.FileRegistryFusionWindowTicks);

            if (uniqueRegSeq.HasValue)
            {
                FuseApiIntoUnifiedRowLocked(tx, uniqueRegSeq.Value, apiSeq, ev, apiSev, isFlagged);
                return;
            }
        }

        // 3. Domain-routed File / Registry / Network path/endpoint fusion.
        if (cls.Domain is UnifiedBehaviorDomain.Files or UnifiedBehaviorDomain.Registry or UnifiedBehaviorDomain.Network
            && !string.IsNullOrEmpty(cls.MatchKey))
        {
            long windowTicks = cls.Domain == UnifiedBehaviorDomain.Network
                ? TelemetryCorrelationEngine.NetworkFusionWindowTicks
                : TelemetryCorrelationEngine.FileRegistryFusionWindowTicks;

            long? existingSeq = FindMatchingUnifiedSeqLocked(
                tx,
                cls.Domain,
                ev.ProcessStartKey,
                ev.ProcessId,
                cls.MatchKey,
                tsTicks,
                windowTicks,
                requireMissingEtwBit: false);

            if (existingSeq.HasValue)
            {
                FuseApiIntoUnifiedRowLocked(tx, existingSeq.Value, apiSeq, ev, apiSev, isFlagged);
                return;
            }
        }

        // 4. Insert new unified_events row (either API-only File/Registry/Network row or pure API row).
        InsertNewUnifiedEventLocked(
            tx,
            unifiedSeq: apiSeq,
            timestampUtcTicks: tsTicks,
            timestampUtc: FormatUtc(ev.TimestampUtc),
            domain: cls.Domain,
            subcategory: cls.Subcategory,
            sourcesMask: UnifiedSourceKindApi,
            action: TruncateNonNull(cls.Action, MaxCreationMethodChars),
            target: TruncateNonNull(cls.Target, MaxPathChars),
            detail: TruncateNullable(cls.Detail, MaxApiSummaryChars),
            processId: ev.ProcessId,
            processStartKey: ev.ProcessStartKey,
            processName: TruncateNullable(ev.ProcessName, MaxImageNameChars),
            severity: (int)apiSev,
            trustLevel: (int)TelemetryTrustLevel.GuestReported,
            isHighlighted: isFlagged || cls.IsPersistence,
            apiName: TruncateNullable(ev.ApiName, MaxImageNameChars),
            returnStatus: TruncateNullable(ev.ReturnStatus, MaxCreationMethodChars),
            sizeOrBytes: 0,
            canExtract: false,
            sha256: null,
            oldPath: null,
            valueName: TruncateNullable(cls.ExtractedValueName, MaxImageNameChars),
            valueData: TruncateNullable(cls.ExtractedValueData, MaxValueDataChars),
            isPersistence: cls.IsPersistence,
            protocol: cls.Domain == UnifiedBehaviorDomain.Network ? TruncateNullable(cls.Action, MaxCreationMethodChars) : null,
            remotePort: cls.ExtractedPort,
            domainName: TruncateNullable(cls.ExtractedDomain, MaxImageNameChars),
            isBlocked: false,
            moduleName: TruncateNullable(ev.ModuleName, MaxImageNameChars),
            callerModule: TruncateNullable(ev.CallerModule, MaxPathChars),
            callerTrustTier: unchecked((int)ev.CallerTrustTier),
            threadId: ev.ThreadId,
            anchorTable: "api_events",
            anchorSeq: apiSeq,
            matchKey: cls.MatchKey);
        InsertUnifiedEventLinkLocked(tx, apiSeq, "api_events", apiSeq, UnifiedSourceKindApi);
        IncrementCounterLocked(tx, GetUnifiedCounterMetric(cls.Domain), 1);
    }

    private bool TryEnrichProcessCreationMethodLocked(
        SqliteTransaction tx,
        int bootSeq,
        int childPid,
        int creatorPid,
        ulong creatorStartKey,
        string? apiName)
    {
        if (childPid <= 0 || string.IsNullOrWhiteSpace(apiName))
        {
            return false;
        }

        string method = TruncateNonNull(apiName.Trim(), MaxCreationMethodChars);
        using SqliteCommand cmd = _connection!.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            UPDATE processes
            SET creation_method = CASE
                    WHEN creation_method IS NULL OR length(trim(creation_method)) = 0 OR creation_method = 'ETW'
                    THEN @method
                    ELSE creation_method
                END,
                creator_process_id = CASE WHEN creator_process_id <= 0 THEN @creatorPid ELSE creator_process_id END
            WHERE boot_seq = @bootSeq
              AND process_id = @childPid
              AND (
                  (@creatorStartKey <> 0 AND parent_process_start_key = @creatorStartKey)
                  OR (@creatorPid > 0 AND (parent_process_id = @creatorPid OR creator_process_id = @creatorPid))
              );
            """;
        cmd.Parameters.AddWithValue("@method", method);
        cmd.Parameters.AddWithValue("@creatorPid", creatorPid);
        cmd.Parameters.AddWithValue("@bootSeq", Math.Max(1, bootSeq));
        cmd.Parameters.AddWithValue("@childPid", childPid);
        cmd.Parameters.AddWithValue("@creatorStartKey", unchecked((long)creatorStartKey));
        return cmd.ExecuteNonQuery() > 0;
    }

    private long? FindMatchingUnifiedSeqLocked(
        SqliteTransaction tx,
        UnifiedBehaviorDomain domain,
        ulong processStartKey,
        int processId,
        string matchKey,
        long timestampUtcTicks,
        long windowTicks,
        bool requireMissingEtwBit,
        TelemetryTrustLevel incomingTrustLevel = TelemetryTrustLevel.GuestReported,
        string? protocol = null,
        string? remoteEndpoint = null,
        int remotePort = 0)
    {
        long minTicks = Math.Max(0L, timestampUtcTicks - windowTicks);
        long maxTicks = timestampUtcTicks <= long.MaxValue - windowTicks ? timestampUtcTicks + windowTicks : long.MaxValue;

        using SqliteCommand cmd = _connection!.CreateCommand();
        cmd.Transaction = tx;
        string etwFilter = requireMissingEtwBit ? " AND (sources_mask & 1) = 0" : string.Empty;

        if (processStartKey != 0)
        {
            cmd.CommandText = $"""
                SELECT unified_seq
                FROM unified_events
                WHERE domain = @domain
                  AND process_start_key = @psk
                  AND match_key = @mk
                  AND timestamp_utc_ticks >= @minTicks
                  AND timestamp_utc_ticks <= @maxTicks
                  {etwFilter}
                ORDER BY ABS(timestamp_utc_ticks - @tsTicks) ASC, unified_seq DESC
                LIMIT 1;
                """;
            cmd.Parameters.AddWithValue("@psk", unchecked((long)processStartKey));
        }
        else if (processId > 0)
        {
            cmd.CommandText = $"""
                SELECT unified_seq
                FROM unified_events
                WHERE domain = @domain
                  AND process_id = @pid
                  AND match_key = @mk
                  AND timestamp_utc_ticks >= @minTicks
                  AND timestamp_utc_ticks <= @maxTicks
                  {etwFilter}
                ORDER BY ABS(timestamp_utc_ticks - @tsTicks) ASC, unified_seq DESC
                LIMIT 1;
                """;
            cmd.Parameters.AddWithValue("@pid", processId);
        }
        else if (domain == UnifiedBehaviorDomain.Network
            && incomingTrustLevel == TelemetryTrustLevel.HostVerified)
        {
            return FindUniqueHostVerifiedGuestNetworkRowLocked(
                tx,
                protocol,
                remoteEndpoint,
                remotePort,
                matchKey,
                timestampUtcTicks);
        }
        else
        {
            return null;
        }

        cmd.Parameters.AddWithValue("@domain", (int)domain);
        cmd.Parameters.AddWithValue("@mk", matchKey);
        cmd.Parameters.AddWithValue("@minTicks", minTicks);
        cmd.Parameters.AddWithValue("@maxTicks", maxTicks);
        cmd.Parameters.AddWithValue("@tsTicks", timestampUtcTicks);

        object? scalar = cmd.ExecuteScalar();
        return scalar is null or DBNull ? null : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
    }

    private long? FindUniqueHostVerifiedGuestNetworkRowLocked(
        SqliteTransaction tx,
        string? protocol,
        string? remoteEndpoint,
        int remotePort,
        string endpointMatchKey,
        long timestampUtcTicks)
    {
        string normalizedEndpoint = string.IsNullOrWhiteSpace(remoteEndpoint)
            ? string.Empty
            : remoteEndpoint.Trim().Trim('[', ']');
        if (normalizedEndpoint.Length == 0 || remotePort <= 0)
        {
            return null;
        }

        string normalizedProtocol = string.IsNullOrWhiteSpace(protocol) ? string.Empty : protocol.Trim();
        string endpointTarget = TelemetryCorrelationEngine.FormatHostPortTarget(normalizedEndpoint, remotePort);
        string? computedMatchKey = TelemetryCorrelationEngine.BuildNetworkMatchKey(normalizedEndpoint, remotePort);
        string effectiveMatchKey = !string.IsNullOrEmpty(computedMatchKey) ? computedMatchKey : endpointMatchKey;

        long hostMinTicks = Math.Max(0L, timestampUtcTicks - HostNetworkGuestFusionWindowTicks);
        long hostMaxTicks = timestampUtcTicks <= long.MaxValue - HostNetworkGuestFusionWindowTicks
            ? timestampUtcTicks + HostNetworkGuestFusionWindowTicks
            : long.MaxValue;

        using SqliteCommand cmd = _connection!.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            SELECT unified_seq, protocol
            FROM unified_events
            WHERE domain = @domain
              AND (process_start_key <> 0 OR process_id > 0)
              AND remote_port = @port
              AND timestamp_utc_ticks >= @minTicks
              AND timestamp_utc_ticks <= @maxTicks
              AND (
                  match_key = @mk
                  OR detail = @endpoint COLLATE NOCASE
                  OR target = @endpointTarget COLLATE NOCASE
              )
            LIMIT 4;
            """;
        cmd.Parameters.AddWithValue("@domain", (int)UnifiedBehaviorDomain.Network);
        cmd.Parameters.AddWithValue("@port", remotePort);
        cmd.Parameters.AddWithValue("@minTicks", hostMinTicks);
        cmd.Parameters.AddWithValue("@maxTicks", hostMaxTicks);
        cmd.Parameters.AddWithValue("@mk", effectiveMatchKey);
        cmd.Parameters.AddWithValue("@endpoint", normalizedEndpoint);
        cmd.Parameters.AddWithValue("@endpointTarget", endpointTarget);

        long matchedSeq = 0;
        int matchCount = 0;
        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            string? rowProtocol = reader.IsDBNull(1) ? null : reader.GetString(1);
            if (!IsMatchingNetworkProtocol(rowProtocol, normalizedProtocol))
            {
                continue;
            }

            matchedSeq = reader.GetInt64(0);
            matchCount++;
            if (matchCount > 1)
            {
                // Ambiguous (>1 guest network candidates in +-3s) -> strictly fail-safe.
                return null;
            }
        }

        return matchCount == 1 ? matchedSeq : null;
    }

    private static bool IsMatchingNetworkProtocol(string? guestProtocol, string hostProtocol)
    {
        if (string.IsNullOrWhiteSpace(hostProtocol)
            || hostProtocol.Equals("IP", StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrWhiteSpace(guestProtocol))
        {
            return true;
        }

        string trimmedGuest = guestProtocol.Trim();
        if (trimmedGuest.Equals(hostProtocol, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (hostProtocol.Equals("TCP", StringComparison.OrdinalIgnoreCase)
            && trimmedGuest.StartsWith("TCP", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (hostProtocol.Equals("UDP", StringComparison.OrdinalIgnoreCase)
            && trimmedGuest.StartsWith("UDP", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    private long? FindUniqueRegistryValueCandidateLocked(
        SqliteTransaction tx,
        ulong processStartKey,
        int processId,
        string valueName,
        string? valueData,
        long timestampUtcTicks,
        long windowTicks)
    {
        long minTicks = Math.Max(0L, timestampUtcTicks - windowTicks);
        long maxTicks = timestampUtcTicks <= long.MaxValue - windowTicks ? timestampUtcTicks + windowTicks : long.MaxValue;

        using SqliteCommand cmd = _connection!.CreateCommand();
        cmd.Transaction = tx;
        string procClause = processStartKey != 0
            ? "process_start_key = @psk"
            : (processId > 0 ? "process_id = @pid" : "1 = 0");

        cmd.CommandText = $"""
            SELECT unified_seq, value_data
            FROM unified_events
            WHERE domain = @domain
              AND {procClause}
              AND value_name IS NOT NULL
              AND value_name = @valName COLLATE NOCASE
              AND (sources_mask & 1) <> 0
              AND timestamp_utc_ticks >= @minTicks
              AND timestamp_utc_ticks <= @maxTicks
            LIMIT 4;
            """;
        cmd.Parameters.AddWithValue("@domain", (int)UnifiedBehaviorDomain.Registry);
        if (processStartKey != 0)
        {
            cmd.Parameters.AddWithValue("@psk", unchecked((long)processStartKey));
        }
        else if (processId > 0)
        {
            cmd.Parameters.AddWithValue("@pid", processId);
        }

        cmd.Parameters.AddWithValue("@valName", valueName.Trim());
        cmd.Parameters.AddWithValue("@minTicks", minTicks);
        cmd.Parameters.AddWithValue("@maxTicks", maxTicks);

        long matchedSeq = 0;
        int matchCount = 0;
        string? incomingDataPrefix = !string.IsNullOrWhiteSpace(valueData)
            ? valueData.Trim()[..Math.Min(valueData.Trim().Length, 32)]
            : null;

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            string? rowData = reader.IsDBNull(1) ? null : reader.GetString(1);
            if (!string.IsNullOrEmpty(incomingDataPrefix)
                && !string.IsNullOrWhiteSpace(rowData)
                && !rowData.Trim().StartsWith(incomingDataPrefix, StringComparison.OrdinalIgnoreCase)
                && !incomingDataPrefix.StartsWith(rowData.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            matchedSeq = reader.GetInt64(0);
            matchCount++;
            if (matchCount > 1)
            {
                // Ambiguous (>1 ETW candidates) -> strictly fail-safe, do NOT guess.
                return null;
            }
        }

        return matchCount == 1 ? matchedSeq : null;
    }

    private void FuseApiIntoUnifiedRowLocked(
        SqliteTransaction tx,
        long unifiedSeq,
        long apiSeq,
        TelemetryApiEvent ev,
        TelemetrySignalSeverity apiSev,
        bool isFlagged)
    {
        using SqliteCommand updateCmd = _connection!.CreateCommand();
        updateCmd.Transaction = tx;
        updateCmd.CommandText = """
            UPDATE unified_events
            SET sources_mask = sources_mask | @apiBit,
                linked_count = linked_count + 1,
                api_name = COALESCE(api_name, @apiName),
                return_status = COALESCE(return_status, @retStatus),
                module_name = COALESCE(module_name, @moduleName),
                caller_module = COALESCE(caller_module, @callerModule),
                caller_trust_tier = MAX(caller_trust_tier, @trustTier),
                thread_id = CASE WHEN thread_id <= 0 THEN @tid ELSE thread_id END,
                severity = MAX(severity, @sev),
                is_highlighted = CASE WHEN @hl <> 0 THEN 1 ELSE is_highlighted END
            WHERE unified_seq = @uSeq;
            """;
        updateCmd.Parameters.AddWithValue("@apiBit", UnifiedSourceKindApi);
        updateCmd.Parameters.AddWithValue("@apiName", ToDbValue(TruncateNullable(ev.ApiName, MaxImageNameChars)));
        updateCmd.Parameters.AddWithValue("@retStatus", ToDbValue(TruncateNullable(ev.ReturnStatus, MaxCreationMethodChars)));
        updateCmd.Parameters.AddWithValue("@moduleName", ToDbValue(TruncateNullable(ev.ModuleName, MaxImageNameChars)));
        updateCmd.Parameters.AddWithValue("@callerModule", ToDbValue(TruncateNullable(ev.CallerModule, MaxPathChars)));
        updateCmd.Parameters.AddWithValue("@trustTier", unchecked((int)ev.CallerTrustTier));
        updateCmd.Parameters.AddWithValue("@tid", ev.ThreadId);
        updateCmd.Parameters.AddWithValue("@sev", (int)apiSev);
        updateCmd.Parameters.AddWithValue("@hl", isFlagged ? 1 : 0);
        updateCmd.Parameters.AddWithValue("@uSeq", unifiedSeq);
        updateCmd.ExecuteNonQuery();

        InsertUnifiedEventLinkLocked(tx, unifiedSeq, "api_events", apiSeq, UnifiedSourceKindApi);
    }

    private void InsertNewUnifiedEventLocked(
        SqliteTransaction tx,
        long unifiedSeq,
        long timestampUtcTicks,
        string timestampUtc,
        UnifiedBehaviorDomain domain,
        string? subcategory,
        int sourcesMask,
        string action,
        string target,
        string? detail,
        int processId,
        ulong processStartKey,
        string? processName,
        int severity,
        int trustLevel,
        bool isHighlighted,
        string? apiName,
        string? returnStatus,
        long sizeOrBytes,
        bool canExtract,
        string? sha256,
        string? oldPath,
        string? valueName,
        string? valueData,
        bool isPersistence,
        string? protocol,
        int remotePort,
        string? domainName,
        bool isBlocked,
        string? moduleName,
        string? callerModule,
        int callerTrustTier,
        int threadId,
        string anchorTable,
        long anchorSeq,
        string? matchKey)
    {
        using SqliteCommand cmd = _connection!.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT OR REPLACE INTO unified_events (
                unified_seq, timestamp_utc_ticks, timestamp_utc, domain, subcategory,
                sources_mask, linked_count, action, target, detail,
                process_id, process_start_key, process_name, severity, trust_level, is_highlighted,
                api_name, return_status, size_or_bytes, can_extract, sha256, old_path,
                value_name, value_data, is_persistence, protocol, remote_port, domain_name, is_blocked,
                module_name, caller_module, caller_trust_tier, thread_id,
                anchor_table, anchor_seq, match_key)
            VALUES (
                @uSeq, @tsTicks, @ts, @domain, @sub,
                @srcMask, 1, @action, @target, @detail,
                @pid, @psk, @procName, @sev, @trust, @hl,
                @apiName, @retStatus, @sizeBytes, @canExtract, @sha256, @oldPath,
                @valName, @valData, @persist, @proto, @port, @domainName, @blocked,
                @modName, @callerMod, @trustTier, @tid,
                @anchorTable, @anchorSeq, @matchKey);
            """;
        cmd.Parameters.AddWithValue("@uSeq", unifiedSeq);
        cmd.Parameters.AddWithValue("@tsTicks", timestampUtcTicks);
        cmd.Parameters.AddWithValue("@ts", timestampUtc);
        cmd.Parameters.AddWithValue("@domain", (int)domain);
        cmd.Parameters.AddWithValue("@sub", ToDbValue(subcategory));
        cmd.Parameters.AddWithValue("@srcMask", sourcesMask);
        cmd.Parameters.AddWithValue("@action", action);
        cmd.Parameters.AddWithValue("@target", target);
        cmd.Parameters.AddWithValue("@detail", ToDbValue(detail));
        cmd.Parameters.AddWithValue("@pid", processId);
        cmd.Parameters.AddWithValue("@psk", unchecked((long)processStartKey));
        cmd.Parameters.AddWithValue("@procName", ToDbValue(processName));
        cmd.Parameters.AddWithValue("@sev", severity);
        cmd.Parameters.AddWithValue("@trust", trustLevel);
        cmd.Parameters.AddWithValue("@hl", isHighlighted ? 1 : 0);
        cmd.Parameters.AddWithValue("@apiName", ToDbValue(apiName));
        cmd.Parameters.AddWithValue("@retStatus", ToDbValue(returnStatus));
        cmd.Parameters.AddWithValue("@sizeBytes", sizeOrBytes);
        cmd.Parameters.AddWithValue("@canExtract", canExtract ? 1 : 0);
        cmd.Parameters.AddWithValue("@sha256", ToDbValue(sha256));
        cmd.Parameters.AddWithValue("@oldPath", ToDbValue(oldPath));
        cmd.Parameters.AddWithValue("@valName", ToDbValue(valueName));
        cmd.Parameters.AddWithValue("@valData", ToDbValue(valueData));
        cmd.Parameters.AddWithValue("@persist", isPersistence ? 1 : 0);
        cmd.Parameters.AddWithValue("@proto", ToDbValue(protocol));
        cmd.Parameters.AddWithValue("@port", remotePort);
        cmd.Parameters.AddWithValue("@domainName", ToDbValue(domainName));
        cmd.Parameters.AddWithValue("@blocked", isBlocked ? 1 : 0);
        cmd.Parameters.AddWithValue("@modName", ToDbValue(moduleName));
        cmd.Parameters.AddWithValue("@callerMod", ToDbValue(callerModule));
        cmd.Parameters.AddWithValue("@trustTier", callerTrustTier);
        cmd.Parameters.AddWithValue("@tid", threadId);
        cmd.Parameters.AddWithValue("@anchorTable", anchorTable);
        cmd.Parameters.AddWithValue("@anchorSeq", anchorSeq);
        cmd.Parameters.AddWithValue("@matchKey", ToDbValue(matchKey));
        cmd.ExecuteNonQuery();
    }

    private void InsertUnifiedEventLinkLocked(
        SqliteTransaction tx,
        long unifiedSeq,
        string sourceTable,
        long sourceSeq,
        int sourceKind)
    {
        using SqliteCommand cmd = _connection!.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT OR IGNORE INTO unified_event_links (unified_seq, source_table, source_seq, source_kind)
            VALUES (@uSeq, @tbl, @srcSeq, @kind);
            """;
        cmd.Parameters.AddWithValue("@uSeq", unifiedSeq);
        cmd.Parameters.AddWithValue("@tbl", sourceTable);
        cmd.Parameters.AddWithValue("@srcSeq", sourceSeq);
        cmd.Parameters.AddWithValue("@kind", sourceKind);
        cmd.ExecuteNonQuery();
    }

    /// <summary>
    /// 3-step per-table rolling-quota cascade inside <c>EnforceRollingQuotaCoreLocked</c>:
    /// 1) Delete evicted links from <c>unified_event_links</c> per pruned table cutoff and collect impacted <c>unified_seq</c>s.
    /// 2) Delete <c>unified_events</c> with 0 surviving links and decrement <c>sandbox_counters['unified_*']</c>.
    /// 3) Recompute <c>linked_count</c>, <c>sources_mask</c>, and <c>anchor_table</c>/<c>anchor_seq</c> for partially surviving fused rows.
    /// </summary>
    private void CascadePruneUnifiedEventsLocked(
        SqliteTransaction tx,
        List<(string TableName, long CutoffSequence)> prunedTables)
    {
        if (prunedTables.Count == 0)
        {
            return;
        }

        var impactedSeqs = new HashSet<long>();
        for (int i = 0; i < prunedTables.Count; i++)
        {
            (string tableName, long cutoffSeq) = prunedTables[i];
            if (cutoffSeq <= 0)
            {
                continue;
            }

            using SqliteCommand delLinkCmd = _connection!.CreateCommand();
            delLinkCmd.Transaction = tx;
            delLinkCmd.CommandText = """
                DELETE FROM unified_event_links
                WHERE source_table = @tbl AND source_seq <= @cutoff
                RETURNING unified_seq;
                """;
            delLinkCmd.Parameters.AddWithValue("@tbl", tableName);
            delLinkCmd.Parameters.AddWithValue("@cutoff", cutoffSeq);

            using SqliteDataReader reader = delLinkCmd.ExecuteReader();
            while (reader.Read())
            {
                impactedSeqs.Add(reader.GetInt64(0));
            }
        }

        if (impactedSeqs.Count == 0)
        {
            return;
        }

        int delFiles = 0;
        int delRegistry = 0;
        int delNetwork = 0;
        int delApi = 0;

        using SqliteCommand readLinksCmd = _connection!.CreateCommand();
        readLinksCmd.Transaction = tx;
        readLinksCmd.CommandText = """
            SELECT source_table, source_seq, source_kind
            FROM unified_event_links
            WHERE unified_seq = @uSeq
            ORDER BY source_kind ASC, source_seq ASC;
            """;
        SqliteParameter pLinksSeq = readLinksCmd.Parameters.Add("@uSeq", SqliteType.Integer);

        using SqliteCommand deleteUnifiedCmd = _connection.CreateCommand();
        deleteUnifiedCmd.Transaction = tx;
        deleteUnifiedCmd.CommandText = "DELETE FROM unified_events WHERE unified_seq = @uSeq RETURNING domain;";
        SqliteParameter pDelSeq = deleteUnifiedCmd.Parameters.Add("@uSeq", SqliteType.Integer);

        using SqliteCommand updateUnifiedCmd = _connection.CreateCommand();
        updateUnifiedCmd.Transaction = tx;
        updateUnifiedCmd.CommandText = """
            UPDATE unified_events
            SET linked_count = @cnt,
                sources_mask = @mask,
                anchor_table = @anchorTbl,
                anchor_seq = @anchorSeq
            WHERE unified_seq = @uSeq;
            """;
        SqliteParameter pUpdCnt = updateUnifiedCmd.Parameters.Add("@cnt", SqliteType.Integer);
        SqliteParameter pUpdMask = updateUnifiedCmd.Parameters.Add("@mask", SqliteType.Integer);
        SqliteParameter pUpdAnchorTbl = updateUnifiedCmd.Parameters.Add("@anchorTbl", SqliteType.Text);
        SqliteParameter pUpdAnchorSeq = updateUnifiedCmd.Parameters.Add("@anchorSeq", SqliteType.Integer);
        SqliteParameter pUpdSeq = updateUnifiedCmd.Parameters.Add("@uSeq", SqliteType.Integer);

        foreach (long uSeq in impactedSeqs)
        {
            pLinksSeq.Value = uSeq;
            int survivingCount = 0;
            int survivingMask = 0;
            string? bestAnchorTable = null;
            long bestAnchorSeq = 0;

            using (SqliteDataReader reader = readLinksCmd.ExecuteReader())
            {
                while (reader.Read())
                {
                    survivingCount++;
                    int kind = reader.GetInt32(2);
                    survivingMask |= kind;
                    if (bestAnchorTable is null)
                    {
                        bestAnchorTable = reader.GetString(0);
                        bestAnchorSeq = reader.GetInt64(1);
                    }
                }
            }

            if (survivingCount == 0)
            {
                pDelSeq.Value = uSeq;
                object? domainObj = deleteUnifiedCmd.ExecuteScalar();
                if (domainObj is not null and not DBNull)
                {
                    var dom = (UnifiedBehaviorDomain)Convert.ToInt32(domainObj, CultureInfo.InvariantCulture);
                    switch (dom)
                    {
                        case UnifiedBehaviorDomain.Files:
                            delFiles++;
                            break;
                        case UnifiedBehaviorDomain.Registry:
                            delRegistry++;
                            break;
                        case UnifiedBehaviorDomain.Network:
                            delNetwork++;
                            break;
                        default:
                            delApi++;
                            break;
                    }
                }
            }
            else
            {
                pUpdCnt.Value = survivingCount;
                pUpdMask.Value = survivingMask;
                pUpdAnchorTbl.Value = bestAnchorTable!;
                pUpdAnchorSeq.Value = bestAnchorSeq;
                pUpdSeq.Value = uSeq;
                updateUnifiedCmd.ExecuteNonQuery();
            }
        }

        if (delFiles > 0)
        {
            IncrementCounterLocked(tx, CounterMetricUnifiedFiles, -delFiles);
        }

        if (delRegistry > 0)
        {
            IncrementCounterLocked(tx, CounterMetricUnifiedRegistry, -delRegistry);
        }

        if (delNetwork > 0)
        {
            IncrementCounterLocked(tx, CounterMetricUnifiedNetwork, -delNetwork);
        }

        if (delApi > 0)
        {
            IncrementCounterLocked(tx, CounterMetricUnifiedApi, -delApi);
        }
    }

    private void BackfillV7TablesOnMigrationLocked(SqliteTransaction tx)
    {
        // Only backfill if unified_events is empty while raw tables have pre-existing rows (v6 -> v7 persistent upgrade).
        using (SqliteCommand checkCmd = _connection!.CreateCommand())
        {
            checkCmd.Transaction = tx;
            checkCmd.CommandText = "SELECT EXISTS(SELECT 1 FROM unified_events LIMIT 1);";
            if (Convert.ToInt64(checkCmd.ExecuteScalar(), CultureInfo.InvariantCulture) != 0)
            {
                return;
            }
        }

        // Backfill File events
        using (SqliteCommand cmd = _connection.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = """
                SELECT sequence, timestamp_utc, action, path, old_path, process_name, process_id,
                       process_start_key, size_bytes, sha256, can_extract, source
                FROM file_events
                ORDER BY sequence ASC;
                """;
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                DateTimeOffset ts = ParseUtc(reader.GetString(1));
                string action = reader.GetString(2);
                string path = reader.GetString(3);
                string? oldPath = reader.IsDBNull(4) ? null : reader.GetString(4);
                string? procName = reader.IsDBNull(5) ? null : reader.GetString(5);
                int pid = reader.GetInt32(6);
                ulong psk = unchecked((ulong)reader.GetInt64(7));
                long size = reader.GetInt64(8);
                string? sha = reader.IsDBNull(9) ? null : reader.GetString(9);
                bool canExtract = reader.GetInt32(10) != 0;
                var src = (TelemetrySource)reader.GetInt32(11);
                ProjectFileEventToUnifiedLocked(tx, reader.GetInt64(0), ts, action, path, oldPath, procName, pid, psk, size, sha, canExtract, src);
                IncrementTimelineDensityLocked(tx, ts, fileDelta: 1);
            }
        }

        // Backfill Registry events
        using (SqliteCommand cmd = _connection.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = """
                SELECT sequence, timestamp_utc, action, key_path, value_name, value_data,
                       process_name, process_id, process_start_key, is_persistence, source
                FROM registry_events
                ORDER BY sequence ASC;
                """;
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                DateTimeOffset ts = ParseUtc(reader.GetString(1));
                bool isPersist = reader.GetInt32(9) != 0;
                ProjectRegistryEventToUnifiedLocked(
                    tx,
                    reader.GetInt64(0),
                    ts,
                    reader.GetString(2),
                    reader.GetString(3),
                    reader.IsDBNull(4) ? null : reader.GetString(4),
                    reader.IsDBNull(5) ? null : reader.GetString(5),
                    reader.IsDBNull(6) ? null : reader.GetString(6),
                    reader.GetInt32(7),
                    unchecked((ulong)reader.GetInt64(8)),
                    isPersist,
                    (TelemetrySource)reader.GetInt32(10));
                IncrementTimelineDensityLocked(tx, ts, registryDelta: 1, severity: isPersist ? 2 : 0);
            }
        }

        // Backfill Network events
        using (SqliteCommand cmd = _connection.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = """
                SELECT sequence, timestamp_utc, protocol, remote_endpoint, domain_name, remote_port,
                       process_name, process_id, process_start_key, is_blocked, bytes_sent, source
                FROM network_events
                ORDER BY sequence ASC;
                """;
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                DateTimeOffset ts = ParseUtc(reader.GetString(1));
                bool isBlocked = reader.GetInt32(9) != 0;
                ProjectNetworkEventToUnifiedLocked(
                    tx,
                    reader.GetInt64(0),
                    ts,
                    reader.GetString(2),
                    reader.GetString(3),
                    reader.IsDBNull(4) ? null : reader.GetString(4),
                    reader.GetInt32(5),
                    reader.IsDBNull(6) ? null : reader.GetString(6),
                    reader.GetInt32(7),
                    unchecked((ulong)reader.GetInt64(8)),
                    isBlocked,
                    reader.GetInt64(10),
                    (TelemetrySource)reader.GetInt32(11));
                IncrementTimelineDensityLocked(tx, ts, networkDelta: 1, severity: isBlocked ? 2 : 0);
            }
        }

        // Backfill API events
        bool dummyProcDirty = false;
        using (SqliteCommand cmd = _connection.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = """
                SELECT sequence, timestamp_utc, api_id, category, api_name, module_name,
                       arguments_summary, return_status, process_name, process_id, thread_id,
                       process_start_key, caller_trust_tier, caller_module, flags, detail, source
                FROM api_events
                ORDER BY sequence ASC;
                """;
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                long seq = reader.GetInt64(0);
                DateTimeOffset ts = ParseUtc(reader.GetString(1));
                uint trustTier = unchecked((uint)reader.GetInt64(12));
                var ev = new TelemetryApiEvent(
                    Sequence: seq,
                    TimestampUtc: ts,
                    ApiId: unchecked((uint)reader.GetInt64(2)),
                    Category: reader.GetString(3),
                    ApiName: reader.GetString(4),
                    ModuleName: reader.IsDBNull(5) ? null : reader.GetString(5),
                    ArgumentsSummary: reader.IsDBNull(6) ? null : reader.GetString(6),
                    ReturnStatus: reader.IsDBNull(7) ? null : reader.GetString(7),
                    ProcessName: reader.IsDBNull(8) ? null : reader.GetString(8),
                    ProcessId: reader.GetInt32(9),
                    ThreadId: reader.GetInt32(10),
                    ProcessStartKey: unchecked((ulong)reader.GetInt64(11)),
                    CallerTrustTier: trustTier,
                    CallerModule: reader.IsDBNull(13) ? null : reader.GetString(13),
                    Flags: unchecked((uint)reader.GetInt64(14)),
                    Detail: reader.IsDBNull(15) ? null : reader.GetString(15),
                    Source: (TelemetrySource)reader.GetInt32(16));
                ProjectApiEventToUnifiedLocked(tx, seq, ev, CurrentBootSeq, ref dummyProcDirty);
                IncrementTimelineDensityLocked(tx, ts, apiDelta: 1, severity: trustTier >= 2 ? 3 : 0);
            }
        }

        // Backfill security_signals into timeline_density_1s
        using (SqliteCommand cmd = _connection.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = "SELECT timestamp_utc, severity FROM security_signals;";
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                DateTimeOffset ts = ParseUtc(reader.GetString(0));
                int sev = Math.Clamp(reader.GetInt32(1), 0, 4);
                IncrementTimelineDensityLocked(tx, ts, signalDelta: 1, severity: sev);
            }
        }
    }

    public UnifiedBehaviorPageResponse QueryUnifiedBehaviorPage(
        UnifiedBehaviorPageRequest request,
        bool hasDiskBacking = true)
    {
        ArgumentNullException.ThrowIfNull(request);

        int pageSize = Math.Clamp(request.PageSize <= 0 ? DefaultPageSize : request.PageSize, 1, MaxPageSize);
        int requestedPage = Math.Max(1, request.Page);

        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            if (!HasUnifiedEventsTable)
            {
                return QueryUnifiedBehaviorPageLegacyV6FallbackLocked(request, pageSize, requestedPage, hasDiskBacking);
            }

            var parameters = new List<SqliteParameter>(8);
            var conditions = new List<string>(8)
            {
                "domain = @domain",
            };
            parameters.Add(new SqliteParameter("@domain", (int)request.Domain));

            string sourceFilter = request.SourceFilter?.Trim().ToLowerInvariant() ?? "all";
            if (sourceFilter is "etw" or "etw_only" or "kernel")
            {
                conditions.Add("(sources_mask & 1) <> 0");
            }
            else if (sourceFilter is "api" or "api_only" or "hook")
            {
                conditions.Add("(sources_mask & 2) <> 0");
            }

            string subFilter = request.SubcategoryFilter?.Trim().ToLowerInvariant() ?? string.Empty;
            if (request.Domain == UnifiedBehaviorDomain.Api
                && !string.IsNullOrEmpty(subFilter)
                && !string.Equals(subFilter, "all", StringComparison.OrdinalIgnoreCase))
            {
                conditions.Add("subcategory = @sub");
                parameters.Add(new SqliteParameter("@sub", subFilter));
            }

            if (request.ProcessStartKey is > 0 && request.ProcessId is > 0)
            {
                conditions.Add("(process_start_key = @psk OR (process_start_key = 0 AND process_id = @pid))");
                parameters.Add(new SqliteParameter("@psk", unchecked((long)request.ProcessStartKey.Value)));
                parameters.Add(new SqliteParameter("@pid", request.ProcessId.Value));
            }
            else if (request.ProcessStartKey is > 0)
            {
                conditions.Add("process_start_key = @psk");
                parameters.Add(new SqliteParameter("@psk", unchecked((long)request.ProcessStartKey.Value)));
            }
            else if (request.ProcessId is > 0)
            {
                conditions.Add("process_id = @pid");
                parameters.Add(new SqliteParameter("@pid", request.ProcessId.Value));
            }

            if (request.FlaggedOnly)
            {
                conditions.Add("(is_highlighted <> 0 OR caller_trust_tier >= 2 OR severity >= 2)");
            }

            string searchText = request.SearchText?.Trim() ?? string.Empty;
            if (searchText.Length > 0)
            {
                string like = BuildLikePattern(searchText);
                parameters.Add(new SqliteParameter("@search", like));
                bool isDiskScanQuery = MatchesDiskScanSearchTerm(searchText)
                    || ContainsOrdinalIgnoreCase("磁盘取证", searchText)
                    || ContainsOrdinalIgnoreCase("磁碟取證", searchText)
                    || ContainsOrdinalIgnoreCase("ディスクスキャン", searchText);
                string diskScanClause = isDiskScanQuery
                    ? $" OR (process_id <= 0 AND trust_level = {(int)TelemetryTrustLevel.HostVerified} AND (process_name IS NULL OR length(trim(process_name)) = 0 OR process_name = 'DiskDiff' COLLATE NOCASE))"
                    : string.Empty;
                conditions.Add($"""
                    (target LIKE @search ESCAPE '\' COLLATE NOCASE
                     OR action LIKE @search ESCAPE '\' COLLATE NOCASE
                     OR (detail IS NOT NULL AND detail LIKE @search ESCAPE '\' COLLATE NOCASE)
                     OR (process_name IS NOT NULL AND process_name LIKE @search ESCAPE '\' COLLATE NOCASE)
                     OR (api_name IS NOT NULL AND api_name LIKE @search ESCAPE '\' COLLATE NOCASE)
                     OR (value_name IS NOT NULL AND value_name LIKE @search ESCAPE '\' COLLATE NOCASE)
                     OR (value_data IS NOT NULL AND value_data LIKE @search ESCAPE '\' COLLATE NOCASE)
                     OR (domain_name IS NOT NULL AND domain_name LIKE @search ESCAPE '\' COLLATE NOCASE){diskScanClause})
                    """);
            }

            if (TelemetryFilterSqlBuilder.TryBuildUnifiedWhereFragment(
                request.Domain,
                request.FilterGroup,
                parameters,
                out string filterSql,
                hasDiskBacking))
            {
                conditions.Add(filterSql);
            }

            string whereClause = "WHERE " + string.Join(" AND ", conditions);
            bool hasFilterBeyondDomain = conditions.Count > 1;

            int totalCount;
            if (!hasFilterBeyondDomain)
            {
                totalCount = (int)Math.Min(ReadUnifiedDomainCounterLocked(request.Domain), int.MaxValue);
            }
            else
            {
                totalCount = ExecuteCountWithParametersLocked($"SELECT COUNT(*) FROM unified_events {whereClause};", parameters);
            }

            int totalPages = Math.Max(1, (totalCount + pageSize - 1) / pageSize);
            int effectivePage = Math.Clamp(requestedPage, 1, totalPages);
            string orderBy = BuildUnifiedOrderByClause(request.SortColumn, request.SortDescending);

            // Handle LocateItemKey (supports unified:<seq>, file:<seq>, reg:<seq>, net:<seq>, api:<seq>)
            int? locatedRowIndex = null;
            if (!string.IsNullOrWhiteSpace(request.LocateItemKey))
            {
                long? targetUnifiedSeq = ResolveLocateUnifiedSeqLocked(request.Domain, request.LocateItemKey.Trim());
                if (targetUnifiedSeq.HasValue)
                {
                    int? rowIndex = FindUnifiedRowIndexLocked(whereClause, orderBy, parameters, targetUnifiedSeq.Value);
                    if (rowIndex.HasValue)
                    {
                        effectivePage = Math.Clamp((rowIndex.Value / pageSize) + 1, 1, totalPages);
                        locatedRowIndex = rowIndex.Value % pageSize;
                    }
                }
            }

            // O(log N) keyset cursor pagination when sorting by Sequence (prevents live-tail duplicates).
            bool isSequenceSort = string.IsNullOrWhiteSpace(request.SortColumn)
                || string.Equals(request.SortColumn.Trim(), "Sequence", StringComparison.OrdinalIgnoreCase)
                || string.Equals(request.SortColumn.Trim(), "Seq", StringComparison.OrdinalIgnoreCase);
            bool useKeysetCursor = isSequenceSort
                && !locatedRowIndex.HasValue
                && string.IsNullOrWhiteSpace(request.LocateItemKey)
                && request.CursorSequence.HasValue
                && (string.Equals(request.CursorDirection, TelemetryCursorDirections.Next, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(request.CursorDirection, TelemetryCursorDirections.Previous, StringComparison.OrdinalIgnoreCase));

            int offset = (effectivePage - 1) * pageSize;
            var items = new List<UnifiedBehaviorEventDto>(Math.Min(pageSize, Math.Max(0, totalCount - (useKeysetCursor ? 0 : offset))));
            var referencedPids = new HashSet<int>();

            using (SqliteCommand cmd = _readConnection.CreateCommand())
            {
                bool reverseKeysetRows = false;
                if (useKeysetCursor)
                {
                    bool isPrev = string.Equals(request.CursorDirection, TelemetryCursorDirections.Previous, StringComparison.OrdinalIgnoreCase);
                    bool queryGreater = (request.SortDescending && isPrev) || (!request.SortDescending && !isPrev);
                    string op = queryGreater ? ">" : "<";
                    string keysetOrderDir = queryGreater ? "ASC" : "DESC";
                    reverseKeysetRows = isPrev;

                    cmd.CommandText = $"""
                        SELECT unified_seq, timestamp_utc, domain, subcategory, sources_mask, linked_count,
                               action, target, detail, process_id, process_start_key, process_name,
                               severity, trust_level, is_highlighted, api_name, return_status,
                               size_or_bytes, can_extract, sha256, old_path,
                               value_name, value_data, is_persistence, protocol, remote_port, domain_name, is_blocked,
                               module_name, caller_module, caller_trust_tier, thread_id,
                               anchor_table, anchor_seq
                        FROM unified_events
                        {whereClause} AND unified_seq {op} @cursorSeq
                        ORDER BY unified_seq {keysetOrderDir}
                        LIMIT @limit;
                        """;
                    AddClonedParameters(cmd, parameters);
                    cmd.Parameters.AddWithValue("@cursorSeq", request.CursorSequence!.Value);
                    cmd.Parameters.AddWithValue("@limit", pageSize);
                }
                else
                {
                    cmd.CommandText = $"""
                        SELECT unified_seq, timestamp_utc, domain, subcategory, sources_mask, linked_count,
                               action, target, detail, process_id, process_start_key, process_name,
                               severity, trust_level, is_highlighted, api_name, return_status,
                               size_or_bytes, can_extract, sha256, old_path,
                               value_name, value_data, is_persistence, protocol, remote_port, domain_name, is_blocked,
                               module_name, caller_module, caller_trust_tier, thread_id,
                               anchor_table, anchor_seq
                        FROM unified_events
                        {whereClause}
                        ORDER BY {orderBy}
                        LIMIT @limit OFFSET @offset;
                        """;
                    AddClonedParameters(cmd, parameters);
                    cmd.Parameters.AddWithValue("@limit", pageSize);
                    cmd.Parameters.AddWithValue("@offset", offset);
                }

                using SqliteDataReader reader = cmd.ExecuteReader();
                while (reader.Read())
                {
                    UnifiedBehaviorEventDto row = ReadUnifiedBehaviorEventRow(reader, hasDiskBacking);
                    items.Add(row);
                    if (row.ProcessId > 0)
                    {
                        referencedPids.Add(row.ProcessId);
                    }
                }

                if (reverseKeysetRows && items.Count > 1)
                {
                    items.Reverse();
                }
            }

            Dictionary<int, string>? pathsByPid = referencedPids.Count > 0
                ? QueryProcessImagePathsByPidLocked(referencedPids)
                : null;

            return new UnifiedBehaviorPageResponse(
                SandboxId: SandboxId,
                Domain: request.Domain,
                Page: effectivePage,
                PageSize: pageSize,
                TotalCount: totalCount,
                TotalPages: totalPages,
                LastSequence: CurrentGlobalSequence,
                Items: items,
                LocatedRowIndexOnPage: locatedRowIndex,
                IsLegacyReadOnlyFallback: false,
                ProcessImagePathsByPid: pathsByPid);
        }
    }

    public UnifiedBehaviorEvidenceResponse GetUnifiedBehaviorEvidence(UnifiedBehaviorEvidenceRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            var refs = new List<UnifiedBehaviorEvidenceRef>();
            if (!HasUnifiedEventsTable)
            {
                // Graceful ReadOnly v6 fallback: load directly from FallbackTable/FallbackSeq or probe raw tables.
                if (!string.IsNullOrWhiteSpace(request.FallbackTable) && request.FallbackSeq > 0)
                {
                    UnifiedSourceMask kind = string.Equals(request.FallbackTable, "api_events", StringComparison.OrdinalIgnoreCase)
                        ? UnifiedSourceMask.Api
                        : UnifiedSourceMask.Etw;
                    UnifiedBehaviorEvidenceRef? direct = ReadRawEvidenceRefLocked(request.FallbackTable, request.FallbackSeq, kind);
                    if (direct is not null)
                    {
                        refs.Add(direct);
                    }
                }
                else
                {
                    TryLoadSingleLegacyEvidenceRefLocked(request.UnifiedSeq, refs);
                }

                return new UnifiedBehaviorEvidenceResponse(SandboxId, request.UnifiedSeq, refs);
            }

            var links = new List<(string Table, long Seq, UnifiedSourceMask Kind)>();
            using (SqliteCommand linkCmd = _readConnection.CreateCommand())
            {
                linkCmd.CommandText = """
                    SELECT source_table, source_seq, source_kind
                    FROM unified_event_links
                    WHERE unified_seq = @uSeq
                    ORDER BY source_kind ASC, source_seq ASC
                    LIMIT 64;
                    """;
                linkCmd.Parameters.AddWithValue("@uSeq", request.UnifiedSeq);
                using SqliteDataReader reader = linkCmd.ExecuteReader();
                while (reader.Read())
                {
                    links.Add((reader.GetString(0), reader.GetInt64(1), (UnifiedSourceMask)reader.GetInt32(2)));
                }
            }

            for (int i = 0; i < links.Count; i++)
            {
                (string tbl, long seq, UnifiedSourceMask kind) = links[i];
                UnifiedBehaviorEvidenceRef? evRef = ReadRawEvidenceRefLocked(tbl, seq, kind);
                if (evRef is not null)
                {
                    refs.Add(evRef);
                }
            }

            return new UnifiedBehaviorEvidenceResponse(SandboxId, request.UnifiedSeq, refs);
        }
    }

    private long ReadUnifiedDomainCounterLocked(UnifiedBehaviorDomain domain)
    {
        string metric = GetUnifiedCounterMetric(domain);
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = "SELECT value FROM sandbox_counters WHERE metric = @metric LIMIT 1;";
        cmd.Parameters.AddWithValue("@metric", metric);
        object? scalar = cmd.ExecuteScalar();
        if (scalar is not null and not DBNull)
        {
            return Math.Max(0L, Convert.ToInt64(scalar, CultureInfo.InvariantCulture));
        }

        using SqliteCommand countCmd = _readConnection.CreateCommand();
        countCmd.CommandText = "SELECT COUNT(*) FROM unified_events WHERE domain = @domain;";
        countCmd.Parameters.AddWithValue("@domain", (int)domain);
        object? fallback = countCmd.ExecuteScalar();
        return fallback is null or DBNull ? 0L : Convert.ToInt64(fallback, CultureInfo.InvariantCulture);
    }

    private long? ResolveLocateUnifiedSeqLocked(UnifiedBehaviorDomain domain, string locateKey)
    {
        long? direct = TryParseLocateLong(locateKey, "unified:");
        if (direct.HasValue)
        {
            return direct.Value;
        }

        string? sourceTable = null;
        long? sourceSeq = null;
        if ((sourceSeq = TryParseLocateLong(locateKey, "file:")).HasValue)
        {
            sourceTable = "file_events";
        }
        else if ((sourceSeq = TryParseLocateLong(locateKey, "reg:")).HasValue)
        {
            sourceTable = "registry_events";
        }
        else if ((sourceSeq = TryParseLocateLong(locateKey, "net:")).HasValue)
        {
            sourceTable = "network_events";
        }
        else if ((sourceSeq = TryParseLocateLong(locateKey, "api:")).HasValue)
        {
            sourceTable = "api_events";
        }

        if (sourceTable is null || !sourceSeq.HasValue)
        {
            return null;
        }

        using (SqliteCommand cmd = _readConnection.CreateCommand())
        {
            cmd.CommandText = """
                SELECT unified_seq
                FROM unified_event_links
                WHERE source_table = @tbl AND source_seq = @seq
                LIMIT 1;
                """;
            cmd.Parameters.AddWithValue("@tbl", sourceTable);
            cmd.Parameters.AddWithValue("@seq", sourceSeq.Value);
            object? scalar = cmd.ExecuteScalar();
            if (scalar is not null and not DBNull)
            {
                return Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
            }
        }

        // Fallback for API-only rows routed into Files / Registry / Network (JumpToSequenceAsync sends "file:<seq>",
        // "reg:<seq>", or "net:<seq>", while the unified row's link sits under source_table = 'api_events').
        using (SqliteCommand fallbackCmd = _readConnection.CreateCommand())
        {
            fallbackCmd.CommandText = """
                SELECT unified_seq
                FROM unified_events
                WHERE domain = @domain AND (unified_seq = @seq OR anchor_seq = @seq)
                LIMIT 1;
                """;
            fallbackCmd.Parameters.AddWithValue("@domain", (int)domain);
            fallbackCmd.Parameters.AddWithValue("@seq", sourceSeq.Value);
            object? scalar = fallbackCmd.ExecuteScalar();
            return scalar is null or DBNull ? null : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }
    }

    private void PruneTimelineDensityBeforeOldestSurvivingLocked(SqliteTransaction tx)
    {
        if (!HasTimelineDensityTable)
        {
            return;
        }

        DateTimeOffset maxSane = DateTimeOffset.UtcNow.AddDays(1);
        string minSaneIso = FormatUtc(s_minSaneTimelineUtc);
        string maxSaneIso = FormatUtc(maxSane);
        long? earliestSurvivingEpoch = null;

        string[] tables = ["file_events", "registry_events", "network_events", "api_events", "security_signals"];
        for (int i = 0; i < tables.Length; i++)
        {
            using SqliteCommand minCmd = _connection!.CreateCommand();
            minCmd.Transaction = tx;
            minCmd.CommandText = $"SELECT MIN(timestamp_utc) FROM {tables[i]} WHERE timestamp_utc >= @minIso AND timestamp_utc <= @maxIso;";
            minCmd.Parameters.AddWithValue("@minIso", minSaneIso);
            minCmd.Parameters.AddWithValue("@maxIso", maxSaneIso);
            object? scalar = minCmd.ExecuteScalar();
            if (scalar is string raw
                && DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset parsed)
                && parsed >= s_minSaneTimelineUtc
                && parsed <= maxSane)
            {
                long epoch = parsed.ToUnixTimeSeconds();
                if (!earliestSurvivingEpoch.HasValue || epoch < earliestSurvivingEpoch.Value)
                {
                    earliestSurvivingEpoch = epoch;
                }
            }
        }

        using SqliteCommand deleteCmd = _connection!.CreateCommand();
        deleteCmd.Transaction = tx;
        if (earliestSurvivingEpoch.HasValue)
        {
            deleteCmd.CommandText = "DELETE FROM timeline_density_1s WHERE epoch_sec < @minEpoch;";
            deleteCmd.Parameters.AddWithValue("@minEpoch", earliestSurvivingEpoch.Value);
        }
        else
        {
            deleteCmd.CommandText = "DELETE FROM timeline_density_1s;";
        }

        deleteCmd.ExecuteNonQuery();
    }

    private int? FindUnifiedRowIndexLocked(
        string whereClause,
        string orderBy,
        List<SqliteParameter> parameters,
        long targetUnifiedSeq)
    {
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = $"""
            SELECT pos FROM (
                SELECT unified_seq, (ROW_NUMBER() OVER (ORDER BY {orderBy}) - 1) AS pos
                FROM unified_events
                {whereClause}
            ) WHERE unified_seq = @targetSeq
            LIMIT 1;
            """;
        AddClonedParameters(cmd, parameters);
        cmd.Parameters.AddWithValue("@targetSeq", targetUnifiedSeq);
        object? scalar = cmd.ExecuteScalar();
        return scalar is null or DBNull ? null : Convert.ToInt32(scalar, CultureInfo.InvariantCulture);
    }

    private static string BuildUnifiedOrderByClause(string? sortColumn, bool descending)
    {
        string dir = descending ? "DESC" : "ASC";
        return (sortColumn?.Trim().ToUpperInvariant() ?? string.Empty) switch
        {
            "TIMESTAMP" or "TIMESTAMPUTC" or "TIME" => $"timestamp_utc_ticks {dir}, unified_seq {dir}",
            "ACTION" or "API" or "APINAME" or "PROTOCOL" => $"action COLLATE NOCASE {dir}, unified_seq {dir}",
            "TARGET" or "PATH" or "KEYPATH" or "DESTINATION" or "ARGUMENTS" => $"target COLLATE NOCASE {dir}, unified_seq {dir}",
            "PROCESS" => $"COALESCE(process_name, '') COLLATE NOCASE {dir}, process_id {dir}, unified_seq {dir}",
            "SOURCE" or "SOURCES" => $"sources_mask {dir}, unified_seq {dir}",
            "SIZE" or "SIZEBYTES" => $"size_or_bytes {dir}, unified_seq {dir}",
            "STATUS" or "ISBLOCKED" or "RESULT" => $"is_blocked {dir}, COALESCE(return_status, '') COLLATE NOCASE {dir}, unified_seq {dir}",
            "CATEGORY" or "SUBCATEGORY" => $"COALESCE(subcategory, '') COLLATE NOCASE {dir}, unified_seq {dir}",
            _ => $"unified_seq {dir}",
        };
    }

    private static UnifiedBehaviorEventDto ReadUnifiedBehaviorEventRow(SqliteDataReader reader, bool hasDiskBacking)
    {
        long unifiedSeq = reader.GetInt64(0);
        DateTimeOffset ts = ParseUtc(reader.GetString(1));
        var domain = (UnifiedBehaviorDomain)reader.GetInt32(2);
        string? subcategory = reader.IsDBNull(3) ? null : reader.GetString(3);
        var sourcesMask = (UnifiedSourceMask)reader.GetInt32(4);
        int linkedCount = Math.Max(1, reader.GetInt32(5));
        string action = reader.GetString(6);
        string target = reader.GetString(7);
        string? detail = reader.IsDBNull(8) ? null : reader.GetString(8);
        int pid = reader.GetInt32(9);
        ulong psk = unchecked((ulong)reader.GetInt64(10));
        string? procName = reader.IsDBNull(11) ? null : reader.GetString(11);
        var severity = (TelemetrySignalSeverity)Math.Clamp(reader.GetInt32(12), 0, 4);
        var trust = (TelemetryTrustLevel)Math.Clamp(reader.GetInt32(13), 0, 2);
        bool isHighlighted = reader.GetInt32(14) != 0;
        string? apiName = reader.IsDBNull(15) ? null : reader.GetString(15);
        string? returnStatus = reader.IsDBNull(16) ? null : reader.GetString(16);
        long sizeOrBytes = reader.GetInt64(17);
        bool rawCanExtract = reader.GetInt32(18) != 0;
        bool canExtract = rawCanExtract && (hasDiskBacking || string.Equals(action, "MemoryCapture", StringComparison.OrdinalIgnoreCase));
        string? sha256 = reader.IsDBNull(19) ? null : reader.GetString(19);
        string? oldPath = reader.IsDBNull(20) ? null : reader.GetString(20);
        string? valueName = reader.IsDBNull(21) ? null : reader.GetString(21);
        string? valueData = reader.IsDBNull(22) ? null : reader.GetString(22);
        bool isPersistence = reader.GetInt32(23) != 0;
        string? protocol = reader.IsDBNull(24) ? null : reader.GetString(24);
        int remotePort = reader.GetInt32(25);
        string? domainName = reader.IsDBNull(26) ? null : reader.GetString(26);
        bool isBlocked = reader.GetInt32(27) != 0;
        string? moduleName = reader.IsDBNull(28) ? null : reader.GetString(28);
        string? callerModule = reader.IsDBNull(29) ? null : reader.GetString(29);
        uint callerTrustTier = unchecked((uint)reader.GetInt64(30));
        int threadId = reader.GetInt32(31);
        string anchorTable = reader.GetString(32);
        long anchorSeq = reader.GetInt64(33);

        return new UnifiedBehaviorEventDto(
            UnifiedSeq: unifiedSeq,
            Domain: domain,
            Subcategory: subcategory,
            AnchorTable: anchorTable,
            AnchorSeq: anchorSeq,
            TimestampUtc: ts,
            Sources: sourcesMask,
            Action: action,
            Target: target,
            DetailSummary: detail,
            IsFlagged: isHighlighted || severity >= TelemetrySignalSeverity.Medium || callerTrustTier >= 2,
            ProcessId: pid,
            ProcessStartKey: psk,
            ProcessName: procName,
            PrimaryApiName: apiName,
            ReturnStatus: returnStatus,
            CallerTrustTier: callerTrustTier,
            LinkedRecordCount: linkedCount,
            SizeOrBytes: sizeOrBytes,
            CanExtract: canExtract,
            Sha256: sha256,
            OldPath: oldPath,
            ValueName: valueName,
            ValueData: valueData,
            IsPersistence: isPersistence,
            Protocol: protocol,
            RemotePort: remotePort,
            DomainName: domainName,
            IsBlocked: isBlocked,
            ModuleName: moduleName,
            CallerModule: callerModule,
            ThreadId: threadId);
    }

    private UnifiedBehaviorEvidenceRef? ReadRawEvidenceRefLocked(
        string sourceTable,
        long sourceSeq,
        UnifiedSourceMask sourceKind)
    {
        string kindLabel = sourceKind == UnifiedSourceMask.Api ? "API" : "ETW";
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.Parameters.AddWithValue("@seq", sourceSeq);

        switch (sourceTable)
        {
            case "file_events":
                cmd.CommandText = "SELECT timestamp_utc, action, path, old_path, size_bytes, process_name, process_id FROM file_events WHERE sequence = @seq LIMIT 1;";
                using (SqliteDataReader r = cmd.ExecuteReader())
                {
                    if (!r.Read())
                    {
                        return null;
                    }

                    string action = r.GetString(1);
                    string path = r.GetString(2);
                    string? oldP = r.IsDBNull(3) ? null : r.GetString(3);
                    long bytes = r.GetInt64(4);
                    string? det = !string.IsNullOrWhiteSpace(oldP)
                        ? $"From: {oldP}"
                        : (bytes > 0 ? string.Create(CultureInfo.InvariantCulture, $"{bytes} bytes") : null);
                    return new UnifiedBehaviorEvidenceRef(
                        SourceTable: sourceTable,
                        SourceSeq: sourceSeq,
                        SourceKind: kindLabel,
                        TimestampUtc: ParseUtc(r.GetString(0)),
                        Summary: $"{action}: {path}",
                        Detail: det);
                }

            case "registry_events":
                cmd.CommandText = "SELECT timestamp_utc, action, key_path, value_name, value_data, process_name, process_id FROM registry_events WHERE sequence = @seq LIMIT 1;";
                using (SqliteDataReader r = cmd.ExecuteReader())
                {
                    if (!r.Read())
                    {
                        return null;
                    }

                    string action = r.GetString(1);
                    string key = r.GetString(2);
                    string? valName = r.IsDBNull(3) ? null : r.GetString(3);
                    string? valData = r.IsDBNull(4) ? null : r.GetString(4);
                    string tgt = string.IsNullOrWhiteSpace(valName) ? key : $"{key}\\{valName}";
                    return new UnifiedBehaviorEvidenceRef(
                        SourceTable: sourceTable,
                        SourceSeq: sourceSeq,
                        SourceKind: kindLabel,
                        TimestampUtc: ParseUtc(r.GetString(0)),
                        Summary: $"{action}: {tgt}",
                        Detail: valData);
                }

            case "network_events":
                cmd.CommandText = "SELECT timestamp_utc, protocol, remote_endpoint, domain_name, remote_port, is_blocked, process_name, process_id FROM network_events WHERE sequence = @seq LIMIT 1;";
                using (SqliteDataReader r = cmd.ExecuteReader())
                {
                    if (!r.Read())
                    {
                        return null;
                    }

                    string proto = r.GetString(1);
                    string host = !r.IsDBNull(3) && !string.IsNullOrWhiteSpace(r.GetString(3))
                        ? r.GetString(3)
                        : r.GetString(2);
                    int port = r.GetInt32(4);
                    string tgt = port > 0 ? string.Create(CultureInfo.InvariantCulture, $"{host}:{port}") : host;
                    return new UnifiedBehaviorEvidenceRef(
                        SourceTable: sourceTable,
                        SourceSeq: sourceSeq,
                        SourceKind: kindLabel,
                        TimestampUtc: ParseUtc(r.GetString(0)),
                        Summary: $"{proto} {tgt}",
                        Detail: r.GetInt32(5) != 0 ? "Blocked" : "Allowed");
                }

            case "api_events":
                cmd.CommandText = "SELECT timestamp_utc, api_name, arguments_summary, detail, return_status, module_name, caller_module, process_name, process_id, thread_id FROM api_events WHERE sequence = @seq LIMIT 1;";
                using (SqliteDataReader r = cmd.ExecuteReader())
                {
                    if (!r.Read())
                    {
                        return null;
                    }

                    string apiName = r.GetString(1);
                    string? args = r.IsDBNull(2) ? null : r.GetString(2);
                    string? detail = r.IsDBNull(3) ? null : r.GetString(3);
                    string? ret = r.IsDBNull(4) ? null : r.GetString(4);
                    string? mod = r.IsDBNull(5) ? null : r.GetString(5);
                    string? caller = r.IsDBNull(6) ? null : r.GetString(6);
                    string summary = string.IsNullOrWhiteSpace(mod) ? apiName : $"{mod}!{apiName}";
                    if (!string.IsNullOrWhiteSpace(ret))
                    {
                        summary = $"{summary} -> {ret}";
                    }

                    var detSb = new StringBuilder();
                    if (!string.IsNullOrWhiteSpace(args))
                    {
                        detSb.Append(args);
                    }

                    if (!string.IsNullOrWhiteSpace(caller))
                    {
                        if (detSb.Length > 0)
                        {
                            detSb.AppendLine();
                        }

                        detSb.Append("Caller: ").Append(caller);
                    }

                    if (!string.IsNullOrWhiteSpace(detail))
                    {
                        if (detSb.Length > 0)
                        {
                            detSb.AppendLine();
                        }

                        detSb.Append(detail);
                    }

                    return new UnifiedBehaviorEvidenceRef(
                        SourceTable: sourceTable,
                        SourceSeq: sourceSeq,
                        SourceKind: kindLabel,
                        TimestampUtc: ParseUtc(r.GetString(0)),
                        Summary: summary,
                        Detail: detSb.Length > 0 ? detSb.ToString() : null);
                }

            default:
                return null;
        }
    }

    private void TryLoadSingleLegacyEvidenceRefLocked(long sequence, List<UnifiedBehaviorEvidenceRef> destination)
    {
        (string Table, UnifiedSourceMask Kind)[] probeOrder =
        [
            ("file_events", UnifiedSourceMask.Etw),
            ("registry_events", UnifiedSourceMask.Etw),
            ("network_events", UnifiedSourceMask.Etw),
            ("api_events", UnifiedSourceMask.Api),
        ];

        for (int i = 0; i < probeOrder.Length; i++)
        {
            UnifiedBehaviorEvidenceRef? found = ReadRawEvidenceRefLocked(probeOrder[i].Table, sequence, probeOrder[i].Kind);
            if (found is not null)
            {
                destination.Add(found);
                return;
            }
        }
    }

    /// <summary>
    /// Graceful zero-migration fallback when browsing archived ReadOnly v6 databases that do not
    /// have the v7 <c>unified_events</c> table: maps raw table pages directly into <see cref="UnifiedBehaviorEventDto"/>.
    /// </summary>
    private UnifiedBehaviorPageResponse QueryUnifiedBehaviorPageLegacyV6FallbackLocked(
        UnifiedBehaviorPageRequest request,
        int pageSize,
        int requestedPage,
        bool hasDiskBacking)
    {
        string sourceFilter = request.SourceFilter?.Trim().ToLowerInvariant() ?? "all";
        if (request.Domain is UnifiedBehaviorDomain.Files or UnifiedBehaviorDomain.Registry or UnifiedBehaviorDomain.Network
            && sourceFilter is "api" or "api_only" or "hook")
        {
            return new UnifiedBehaviorPageResponse(
                SandboxId: SandboxId,
                Domain: request.Domain,
                Page: 1,
                PageSize: pageSize,
                TotalCount: 0,
                TotalPages: 1,
                LastSequence: CurrentGlobalSequence,
                Items: [],
                IsLegacyReadOnlyFallback: true);
        }

        if (request.Domain == UnifiedBehaviorDomain.Api
            && sourceFilter is "etw" or "etw_only" or "kernel")
        {
            return new UnifiedBehaviorPageResponse(
                SandboxId: SandboxId,
                Domain: request.Domain,
                Page: 1,
                PageSize: pageSize,
                TotalCount: 0,
                TotalPages: 1,
                LastSequence: CurrentGlobalSequence,
                Items: [],
                IsLegacyReadOnlyFallback: true);
        }

        TelemetryPageTab rawTab = request.Domain switch
        {
            UnifiedBehaviorDomain.Files => TelemetryPageTab.Files,
            UnifiedBehaviorDomain.Registry => TelemetryPageTab.Registry,
            UnifiedBehaviorDomain.Network => TelemetryPageTab.Network,
            _ => TelemetryPageTab.Api,
        };

        // Translate unified "source" FilterGroup predicates cleanly for legacy ReadOnly v6 tables
        // (Files/Registry/Network are ETW-only; Api is API-only).
        if (!TryTranslateLegacyFilterGroup(request.Domain, request.FilterGroup, out TelemetryFilterGroup? legacyFilterGroup))
        {
            return new UnifiedBehaviorPageResponse(
                SandboxId: SandboxId,
                Domain: request.Domain,
                Page: 1,
                PageSize: pageSize,
                TotalCount: 0,
                TotalPages: 1,
                LastSequence: CurrentGlobalSequence,
                Items: [],
                IsLegacyReadOnlyFallback: true);
        }

        string? legacyLocateKey = request.LocateItemKey;
        if (!string.IsNullOrWhiteSpace(legacyLocateKey)
            && TryParseLocateLong(legacyLocateKey.Trim(), "unified:") is long unifiedLocateSeq)
        {
            string rawPrefix = request.Domain switch
            {
                UnifiedBehaviorDomain.Files => "file:",
                UnifiedBehaviorDomain.Registry => "reg:",
                UnifiedBehaviorDomain.Network => "net:",
                _ => "api:",
            };
            legacyLocateKey = string.Create(CultureInfo.InvariantCulture, $"{rawPrefix}{unifiedLocateSeq}");
        }

        string subFilter = request.SubcategoryFilter?.Trim().ToLowerInvariant() ?? string.Empty;
        string? legacyFilterKey = null;
        if (request.Domain == UnifiedBehaviorDomain.Files && request.FlaggedOnly)
        {
            legacyFilterKey = "Flagged";
        }
        else if (request.Domain == UnifiedBehaviorDomain.Registry && request.FlaggedOnly)
        {
            legacyFilterKey = "Persistence";
        }
        else if (request.Domain == UnifiedBehaviorDomain.Network && request.FlaggedOnly)
        {
            legacyFilterKey = "Blocked";
        }
        else if (request.Domain == UnifiedBehaviorDomain.Api)
        {
            // For v6 API subcategory queries (memory/crypto/script/system), run a dedicated exact-parity
            // SQL fallback that applies the same 4-way classification as ClassifyApiSubcategory so
            // TotalCount/TotalPages and rows match v7 identically (including Process-category injection APIs).
            if (!string.IsNullOrEmpty(subFilter) && !string.Equals(subFilter, "all", StringComparison.OrdinalIgnoreCase))
            {
                return QueryLegacyV6ApiSubcategoryFallbackLocked(
                    request,
                    subFilter,
                    legacyFilterGroup,
                    legacyLocateKey,
                    pageSize,
                    requestedPage);
            }

            legacyFilterKey = request.FlaggedOnly ? "Flagged" : null;
        }

        var legacyReq = new TelemetryPageQueryRequest(
            SandboxId: SandboxId,
            Tab: rawTab,
            Page: requestedPage,
            PageSize: pageSize,
            SearchText: request.SearchText,
            FilterKey: legacyFilterKey,
            SortColumn: request.SortColumn,
            SortDescending: request.SortDescending,
            FilterGroup: legacyFilterGroup,
            LocateItemKey: legacyLocateKey,
            CursorSequence: request.CursorSequence,
            CursorDirection: request.CursorDirection,
            ProcessId: request.ProcessId ?? 0,
            ProcessStartKey: request.ProcessStartKey ?? 0UL);

        TelemetryPageResponse rawPage = QueryPage(legacyReq, hasDiskBacking);
        var items = new List<UnifiedBehaviorEventDto>();

        switch (request.Domain)
        {
            case UnifiedBehaviorDomain.Files when rawPage.Files is not null:
                for (int i = 0; i < rawPage.Files.Count; i++)
                {
                    TelemetryFileEvent f = rawPage.Files[i];
                    items.Add(new UnifiedBehaviorEventDto(
                        UnifiedSeq: f.Sequence,
                        Domain: UnifiedBehaviorDomain.Files,
                        Subcategory: null,
                        AnchorTable: "file_events",
                        AnchorSeq: f.Sequence,
                        TimestampUtc: f.TimestampUtc,
                        Sources: UnifiedSourceMask.Etw,
                        Action: f.Action,
                        Target: f.Path,
                        DetailSummary: !string.IsNullOrWhiteSpace(f.OldPath) ? $"From: {f.OldPath}" : null,
                        IsFlagged: f.CanExtract || string.Equals(f.Action, "Deleted", StringComparison.OrdinalIgnoreCase),
                        ProcessId: f.ProcessId,
                        ProcessStartKey: f.ProcessStartKey,
                        ProcessName: f.ProcessName,
                        PrimaryApiName: null,
                        ReturnStatus: null,
                        CallerTrustTier: 0,
                        LinkedRecordCount: 1,
                        SizeOrBytes: f.SizeBytes,
                        CanExtract: f.CanExtract,
                        Sha256: f.Sha256,
                        OldPath: f.OldPath));
                }

                break;

            case UnifiedBehaviorDomain.Registry when rawPage.Registry is not null:
                for (int i = 0; i < rawPage.Registry.Count; i++)
                {
                    TelemetryRegistryEvent r = rawPage.Registry[i];
                    items.Add(new UnifiedBehaviorEventDto(
                        UnifiedSeq: r.Sequence,
                        Domain: UnifiedBehaviorDomain.Registry,
                        Subcategory: null,
                        AnchorTable: "registry_events",
                        AnchorSeq: r.Sequence,
                        TimestampUtc: r.TimestampUtc,
                        Sources: UnifiedSourceMask.Etw,
                        Action: r.Action,
                        Target: r.KeyPath,
                        DetailSummary: r.ValueData,
                        IsFlagged: r.IsPersistence,
                        ProcessId: r.ProcessId,
                        ProcessStartKey: r.ProcessStartKey,
                        ProcessName: r.ProcessName,
                        PrimaryApiName: null,
                        ReturnStatus: null,
                        CallerTrustTier: 0,
                        LinkedRecordCount: 1,
                        ValueName: r.ValueName,
                        ValueData: r.ValueData,
                        IsPersistence: r.IsPersistence));
                }

                break;

            case UnifiedBehaviorDomain.Network when rawPage.Network is not null:
                for (int i = 0; i < rawPage.Network.Count; i++)
                {
                    TelemetryNetworkEvent n = rawPage.Network[i];
                    string host = !string.IsNullOrWhiteSpace(n.DomainName) ? n.DomainName : n.RemoteEndpoint;
                    string tgt = TelemetryCorrelationEngine.FormatHostPortTarget(host, n.RemotePort);
                    string? ipDetail = !string.IsNullOrWhiteSpace(n.DomainName) && !string.IsNullOrWhiteSpace(n.RemoteEndpoint)
                        ? n.RemoteEndpoint
                        : (n.IsBlocked ? "Blocked" : null);
                    items.Add(new UnifiedBehaviorEventDto(
                        UnifiedSeq: n.Sequence,
                        Domain: UnifiedBehaviorDomain.Network,
                        Subcategory: null,
                        AnchorTable: "network_events",
                        AnchorSeq: n.Sequence,
                        TimestampUtc: n.TimestampUtc,
                        Sources: UnifiedSourceMask.Etw,
                        Action: n.Protocol,
                        Target: tgt,
                        DetailSummary: ipDetail,
                        IsFlagged: n.IsBlocked,
                        ProcessId: n.ProcessId,
                        ProcessStartKey: n.ProcessStartKey,
                        ProcessName: n.ProcessName,
                        PrimaryApiName: null,
                        ReturnStatus: null,
                        CallerTrustTier: 0,
                        LinkedRecordCount: 1,
                        SizeOrBytes: n.BytesSent,
                        Protocol: n.Protocol,
                        RemotePort: n.RemotePort,
                        DomainName: n.DomainName,
                        IsBlocked: n.IsBlocked));
                }

                break;

            case UnifiedBehaviorDomain.Api when rawPage.ApiEvents is not null:
                for (int i = 0; i < rawPage.ApiEvents.Count; i++)
                {
                    TelemetryApiEvent a = rawPage.ApiEvents[i];
                    string sub = TelemetryCorrelationEngine.ClassifyApiSubcategory(a.Category, a.ApiName, a.ModuleName);
                    bool flagged = TelemetryCorrelationEngine.IsFlaggedApiEvent(a);
                    items.Add(new UnifiedBehaviorEventDto(
                        UnifiedSeq: a.Sequence,
                        Domain: UnifiedBehaviorDomain.Api,
                        Subcategory: sub,
                        AnchorTable: "api_events",
                        AnchorSeq: a.Sequence,
                        TimestampUtc: a.TimestampUtc,
                        Sources: UnifiedSourceMask.Api,
                        Action: a.ApiName,
                        Target: !string.IsNullOrWhiteSpace(a.ArgumentsSummary) ? a.ArgumentsSummary : a.ApiName,
                        DetailSummary: a.Detail,
                        IsFlagged: flagged,
                        ProcessId: a.ProcessId,
                        ProcessStartKey: a.ProcessStartKey,
                        ProcessName: a.ProcessName,
                        PrimaryApiName: a.ApiName,
                        ReturnStatus: a.ReturnStatus,
                        CallerTrustTier: a.CallerTrustTier,
                        LinkedRecordCount: 1,
                        ModuleName: a.ModuleName,
                        CallerModule: a.CallerModule,
                        ThreadId: a.ThreadId));
                }

                break;
        }

        return new UnifiedBehaviorPageResponse(
            SandboxId: SandboxId,
            Domain: request.Domain,
            Page: rawPage.Page,
            PageSize: rawPage.PageSize,
            TotalCount: rawPage.TotalCount,
            TotalPages: rawPage.TotalPages,
            LastSequence: rawPage.LastSequence,
            Items: items,
            LocatedRowIndexOnPage: rawPage.LocatedRowIndexOnPage,
            IsLegacyReadOnlyFallback: true,
            ProcessImagePathsByPid: rawPage.ProcessImagePathsByPid);
    }

    private static bool TryTranslateLegacyFilterGroup(
        UnifiedBehaviorDomain domain,
        TelemetryFilterGroup? group,
        out TelemetryFilterGroup? translated)
    {
        translated = group;
        if (group?.Conditions is not { Count: > 0 } conds)
        {
            return true;
        }

        bool domainIsApi = domain == UnifiedBehaviorDomain.Api;
        var kept = new List<TelemetryFilterCondition>(conds.Count);
        bool anyMatchedStatic = false;
        bool anyFailedStatic = false;

        for (int i = 0; i < conds.Count; i++)
        {
            TelemetryFilterCondition c = conds[i];
            if (!string.Equals(c.Field?.Trim(), "source", StringComparison.OrdinalIgnoreCase))
            {
                kept.Add(c);
                continue;
            }

            string val = c.Value?.Trim().ToLowerInvariant() ?? string.Empty;
            bool rowMatches = val switch
            {
                "etw" or "etw_only" or "kernel" => !domainIsApi,
                "api" or "api_only" or "hook" or "userapihook" or "apihook" => domainIsApi,
                "both" or "etw+api" or "etw + api" => false,
                _ => false,
            };
            bool condResult = c.Operator == TelemetryFilterOperator.NotEquals ? !rowMatches : rowMatches;
            if (condResult)
            {
                anyMatchedStatic = true;
            }
            else
            {
                anyFailedStatic = true;
            }
        }

        if (group.Logic == TelemetryFilterLogic.And && anyFailedStatic)
        {
            translated = null;
            return false;
        }

        if (group.Logic == TelemetryFilterLogic.Or && anyMatchedStatic && kept.Count < conds.Count)
        {
            // An OR branch evaluated statically true -> entire OR group is satisfied.
            translated = null;
            return true;
        }

        if (group.Logic == TelemetryFilterLogic.Or && kept.Count == 0 && anyFailedStatic)
        {
            translated = null;
            return false;
        }

        translated = kept.Count > 0 ? new TelemetryFilterGroup(group.Logic, kept) : null;
        return true;
    }

    private UnifiedBehaviorPageResponse QueryLegacyV6ApiSubcategoryFallbackLocked(
        UnifiedBehaviorPageRequest request,
        string subFilter,
        TelemetryFilterGroup? legacyFilterGroup,
        string? legacyLocateKey,
        int pageSize,
        int requestedPage)
    {
        // Load filtered raw Api events (up to bounded scan cap) and classify using exact
        // TelemetryCorrelationEngine.ClassifyApiSubcategory so v6 ReadOnly counts/paging match v7.
        var scanReq = new TelemetryPageQueryRequest(
            SandboxId: SandboxId,
            Tab: TelemetryPageTab.Api,
            Page: 1,
            PageSize: MaxPageSize,
            SearchText: request.SearchText,
            FilterKey: request.FlaggedOnly ? "Flagged" : "All",
            SortColumn: request.SortColumn,
            SortDescending: request.SortDescending,
            FilterGroup: legacyFilterGroup,
            ProcessId: request.ProcessId ?? 0,
            ProcessStartKey: request.ProcessStartKey ?? 0UL);

        TelemetryPageResponse firstPage = QueryPage(scanReq, hasDiskBacking: true);
        var matched = new List<UnifiedBehaviorEventDto>();
        IReadOnlyDictionary<int, string>? pidPaths = firstPage.ProcessImagePathsByPid;

        void CollectMatched(IReadOnlyList<TelemetryApiEvent>? list)
        {
            if (list is null)
            {
                return;
            }

            for (int i = 0; i < list.Count; i++)
            {
                TelemetryApiEvent a = list[i];
                string sub = TelemetryCorrelationEngine.ClassifyApiSubcategory(a.Category, a.ApiName, a.ModuleName);
                if (!string.Equals(sub, subFilter, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                bool flagged = TelemetryCorrelationEngine.IsFlaggedApiEvent(a);
                matched.Add(new UnifiedBehaviorEventDto(
                    UnifiedSeq: a.Sequence,
                    Domain: UnifiedBehaviorDomain.Api,
                    Subcategory: sub,
                    AnchorTable: "api_events",
                    AnchorSeq: a.Sequence,
                    TimestampUtc: a.TimestampUtc,
                    Sources: UnifiedSourceMask.Api,
                    Action: a.ApiName,
                    Target: !string.IsNullOrWhiteSpace(a.ArgumentsSummary) ? a.ArgumentsSummary : a.ApiName,
                    DetailSummary: a.Detail,
                    IsFlagged: flagged,
                    ProcessId: a.ProcessId,
                    ProcessStartKey: a.ProcessStartKey,
                    ProcessName: a.ProcessName,
                    PrimaryApiName: a.ApiName,
                    ReturnStatus: a.ReturnStatus,
                    CallerTrustTier: a.CallerTrustTier,
                    LinkedRecordCount: 1,
                    ModuleName: a.ModuleName,
                    CallerModule: a.CallerModule,
                    ThreadId: a.ThreadId));
            }
        }

        CollectMatched(firstPage.ApiEvents);
        int maxScanPages = Math.Min(firstPage.TotalPages, 20);
        for (int p = 2; p <= maxScanPages; p++)
        {
            TelemetryPageResponse next = QueryPage(scanReq with { Page = p }, hasDiskBacking: true);
            CollectMatched(next.ApiEvents);
        }

        int totalCount = matched.Count;
        int totalPages = Math.Max(1, (totalCount + pageSize - 1) / pageSize);
        int effectivePage = Math.Clamp(requestedPage, 1, totalPages);
        int? locatedIdx = null;
        if (!string.IsNullOrWhiteSpace(legacyLocateKey)
            && TryParseLocateLong(legacyLocateKey, "api:") is long locateSeq)
        {
            for (int i = 0; i < matched.Count; i++)
            {
                if (matched[i].AnchorSeq == locateSeq)
                {
                    effectivePage = Math.Clamp((i / pageSize) + 1, 1, totalPages);
                    locatedIdx = i % pageSize;
                    break;
                }
            }
        }

        int start = (effectivePage - 1) * pageSize;
        int count = Math.Clamp(totalCount - start, 0, pageSize);
        List<UnifiedBehaviorEventDto> pageItems = count > 0 ? matched.GetRange(start, count) : [];

        return new UnifiedBehaviorPageResponse(
            SandboxId: SandboxId,
            Domain: UnifiedBehaviorDomain.Api,
            Page: effectivePage,
            PageSize: pageSize,
            TotalCount: totalCount,
            TotalPages: totalPages,
            LastSequence: firstPage.LastSequence,
            Items: pageItems,
            LocatedRowIndexOnPage: locatedIdx,
            IsLegacyReadOnlyFallback: true,
            ProcessImagePathsByPid: pidPaths);
    }
}
