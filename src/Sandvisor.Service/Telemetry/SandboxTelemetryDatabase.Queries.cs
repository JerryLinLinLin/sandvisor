using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.StaticAnalysis;
using Sandvisor.Service.Detection;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxTelemetryDatabase
{
    private const int MaxTreeDepth = 64;
    private const int TimelineIndexThreshold = 16;
    private const int SnapshotMaxProcesses = 4_000;
    private const int SnapshotMaxFileEvents = 5_000;
    private const int SnapshotMaxRegistryEvents = 5_000;
    private const int SnapshotMaxNetworkEvents = 5_000;
    private const int SnapshotMaxApiEvents = 5_000;
    private const int SnapshotMaxOfflineArtifacts = 5_000;
    private const int SummaryMaxSecuritySignals = 100;
    private const int SummaryMaxHealthMetrics = 20;
    private const int SnapshotMaxJsonBytes = 12 * 1024 * 1024;
    private const int ReportMaxProcesses = 2_000;
    private const int ReportMaxArtifacts = 2_000;
    private const int ReportMaxEventsPerTable = 2_000;
    private const int ReportMaxSecuritySignals = 500;
    private const string HostOnlyArtifactExtractableSql =
        "can_extract = 1 AND source = 4 AND UPPER(initial_action) = 'MEMORYCAPTURE' AND is_host_verified = 1";
    private const string HostOnlyFileExtractableSql =
        "can_extract = 1 AND source = 4 AND UPPER(action) = 'MEMORYCAPTURE' AND EXISTS (SELECT 1 FROM artifacts a WHERE a.normalized_path = file_events.path AND a.is_host_verified = 1 AND a.can_extract = 1)";
    private const string FileEventHostVerifiedSelectExpr =
        "CASE WHEN can_extract = 1 AND source = 4 AND UPPER(action) = 'MEMORYCAPTURE' THEN EXISTS (SELECT 1 FROM artifacts a WHERE a.normalized_path = file_events.path AND a.is_host_verified = 1 AND a.can_extract = 1) ELSE 0 END";

    private const string ProcessSelectColumns = """
        process_id, parent_process_id, image_name, image_path, command_line,
        started_at_ticks, exited_at_ticks, exit_code, is_alive, is_tracked_root, source,
        process_start_key, parent_process_start_key, creator_process_id, creation_method, boot_seq
        """;

    private const string FileEventSelectColumns = """
        sequence, timestamp_utc, action, path, process_name, process_id,
        size_bytes, sha256, can_extract, source, old_path, process_start_key
        """;

    private const string FileEventSelectColumnsWithHostVerified = $"""
        {FileEventSelectColumns},
        {FileEventHostVerifiedSelectExpr}
        """;

    private const string RegistryEventSelectColumns = """
        sequence, timestamp_utc, action, key_path, value_name, value_data,
        process_name, process_id, is_persistence, source, process_start_key
        """;

    private const string NetworkEventSelectColumns = """
        sequence, timestamp_utc, protocol, remote_endpoint, domain_name, remote_port,
        process_name, process_id, is_blocked, bytes_sent, source, process_start_key
        """;

    private const string ApiEventSelectColumns = """
        sequence, timestamp_utc, api_id, category, api_name, module_name,
        arguments_summary, return_status, process_name, process_id, thread_id,
        process_start_key, caller_trust_tier, caller_module, flags, detail, source
        """;

    private const string SecuritySignalSelectColumns = """
        sequence, timestamp_utc, signal_code, category, severity, trust_level,
        score, summary, detail, process_name, process_id, process_start_key, source
        """;

    private const string ArtifactSelectColumns = """
        normalized_path, file_name, initial_action, first_sequence, latest_sequence,
        last_write_utc, size_bytes, sha256, process_name, process_id, can_extract,
        source, is_from_disk_scan, is_host_verified
        """;

    private static string BuildFileEventHostVerifiedSelectExpr(string tableAlias) =>
        $"CASE WHEN {tableAlias}.can_extract = 1 AND {tableAlias}.source = 4 AND UPPER({tableAlias}.action) = 'MEMORYCAPTURE' THEN EXISTS (SELECT 1 FROM artifacts a WHERE a.normalized_path = {tableAlias}.path AND a.is_host_verified = 1 AND a.can_extract = 1) ELSE 0 END";

    private readonly record struct SandboxCounterSnapshot(
        int Processes,
        int Artifacts,
        int ExtractableArtifacts,
        int Files,
        int Registry,
        int PersistenceReg,
        int Network,
        int BlockedNet,
        int Api,
        int SecuritySignals,
        int DetectionFindings,
        int DetectionAlerts);

    private readonly record struct CachedProcessTreeNode(
        string InstanceKey,
        int BootSeq,
        int ProcessId,
        ulong ProcessStartKey,
        long StartedAtTicks,
        int Depth,
        bool HasChildren,
        int DescendantCount);

    private readonly record struct ProcessLocateKey(
        int? BootSeq,
        ulong? ProcessStartKey,
        int? ProcessId,
        long? StartedAtTicks);

    // Process tree structural cache keyed by atomic _processRevision (guarded by _readLock).
    private long _cachedProcessTreeRevision = -1;
    private List<CachedProcessTreeNode>? _cachedProcessTreeNodes;

    public TelemetrySummaryResponse GetSummary(
        string? sandboxNameOverride,
        bool isRunning,
        bool isMonitoringEnabled,
        bool canOfflineScan,
        GuestAgentHealth agentHealth = GuestAgentHealth.Healthy,
        string? ifNoneMatchEtag = null,
        bool isArchived = false,
        LifecycleMode? lifecycleModeOverride = null,
        bool hasDiskBacking = true,
        DateTimeOffset? archivedAtUtcOverride = null,
        long extraStorageBytes = 0)
    {
        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            string effectiveName = !string.IsNullOrWhiteSpace(sandboxNameOverride)
                ? sandboxNameOverride.Trim()
                : SandboxName;

            // Capture one consistent post-commit snapshot of all revisions/flags BEFORE computing ETag
            // and issuing SQLite WAL reads so ETag, revision fields, and returned rows never drift.
            long snapshotLastSequence = CurrentGlobalSequence;
            long snapshotProcessRevision = ProcessRevision;
            long snapshotAnalysisRevision = AnalysisRevision;
            long snapshotReportRevision = ReportRevision;
            long snapshotPruneRevision = PruneRevision;
            bool snapshotHasOfflineScan = HasOfflineScanSnapshot;
            DateTimeOffset? snapshotLastOfflineScanUtc = LastOfflineScanUtcSnapshot;
            bool snapshotIsForensicHold = IsForensicHoldActive;
            string? snapshotForensicHoldReason = ForensicHoldReason;
            bool snapshotHasCoverageGap = HasCoverageGap;
            string? snapshotCoverageGapReason = CoverageGapReason;
            bool effectiveIsArchived = isArchived || IsArchived;
            LifecycleMode effectiveLifecycle = lifecycleModeOverride ?? LifecycleMode;
            DateTimeOffset? effectiveArchivedAtUtc = archivedAtUtcOverride ?? ArchivedAtUtc;
            long clampedExtraStorageBytes = Math.Max(0L, extraStorageBytes);

            string etag = ComputeCompositeEtag(
                snapshotLastSequence,
                snapshotProcessRevision,
                snapshotAnalysisRevision,
                snapshotReportRevision,
                snapshotPruneRevision,
                snapshotHasOfflineScan,
                snapshotIsForensicHold,
                isRunning,
                isMonitoringEnabled,
                canOfflineScan,
                agentHealth,
                effectiveIsArchived,
                hasDiskBacking,
                effectiveName);
            if (!string.IsNullOrWhiteSpace(ifNoneMatchEtag)
                && string.Equals(ifNoneMatchEtag.Trim(), etag, StringComparison.Ordinal))
            {
                return new TelemetrySummaryResponse(
                    SandboxId: SandboxId,
                    SandboxName: effectiveName,
                    IsRunning: isRunning,
                    IsMonitoringEnabled: isMonitoringEnabled,
                    CanOfflineScan: canOfflineScan,
                    HasOfflineScan: snapshotHasOfflineScan,
                    LastOfflineScanUtc: snapshotLastOfflineScanUtc,
                    LastSequence: snapshotLastSequence,
                    DatabaseSizeBytes: 0,
                    ProcessCount: 0,
                    ArtifactCount: 0,
                    FileCount: 0,
                    RegistryCount: 0,
                    NetworkCount: 0,
                    HasExtractableArtifacts: false,
                    GraphProcesses: [],
                    GraphFiles: [],
                    GraphRegistry: [],
                    GraphNetwork: [],
                    AgentHealth: agentHealth,
                    Etag: etag,
                    NotModified: true,
                    IsForensicHoldActive: snapshotIsForensicHold,
                    ForensicHoldReason: snapshotForensicHoldReason,
                    ProcessRevision: snapshotProcessRevision,
                    AnalysisRevision: snapshotAnalysisRevision,
                    ReportRevision: snapshotReportRevision,
                    HasCoverageGap: snapshotHasCoverageGap,
                    CoverageGapReason: snapshotCoverageGapReason,
                    IsArchived: effectiveIsArchived,
                    LifecycleMode: effectiveLifecycle,
                    HasDisk: hasDiskBacking,
                    ArchivedAtUtc: effectiveArchivedAtUtc,
                    TotalStorageBytes: 0);
            }

            // O(1) counter read from sandbox_counters (eliminates 7 full-table COUNT(*) scans).
            SandboxCounterSnapshot counters = ReadCountersLocked();
            bool hasExtractable = hasDiskBacking
                ? counters.ExtractableArtifacts > 0
                : ExecuteReadScalarLongLocked($"SELECT EXISTS(SELECT 1 FROM artifacts WHERE {HostOnlyArtifactExtractableSql} LIMIT 1);") != 0;

            List<TelemetryProcessRecord> graphProcesses = ReadProcessesLocked(
                $"""
                SELECT {ProcessSelectColumns}
                FROM processes
                ORDER BY is_tracked_root DESC, started_at_ticks ASC, process_id ASC
                LIMIT {GraphMaxProcesses};
                """);

            // Two-step partial-index Top-N queries (O(log N) instead of full-table temp B-tree sorts).
            List<TelemetryFileEvent> graphFiles = QueryTopGraphFilesTwoStepLocked(hasDiskBacking);
            List<TelemetryRegistryEvent> graphRegistry = QueryTopGraphRegistryTwoStepLocked();
            List<TelemetryNetworkEvent> graphNetwork = QueryTopGraphNetworkTwoStepLocked();

            List<TelemetrySecuritySignal> securitySignals = ReadSecuritySignalsLocked(
                $"""
                SELECT {SecuritySignalSelectColumns}
                FROM security_signals
                ORDER BY sequence DESC
                LIMIT {SummaryMaxSecuritySignals};
                """);

            List<TelemetryHealthMetric> latestHealthMetrics = ReadHealthMetricsLocked(
                $"""
                SELECT timestamp_utc, session_name, events_lost, rt_buffers_lost,
                       ring_dropped, hook_ring_dropped, bulk_shedding_active, detail
                FROM telemetry_health_metrics
                ORDER BY id DESC
                LIMIT {SummaryMaxHealthMetrics};
                """);

            var referencedPids = new HashSet<int>();
            var graphProcessPaths = new List<string?>(graphProcesses.Count);
            for (int i = 0; i < graphProcesses.Count; i++)
            {
                if (graphProcesses[i].ProcessId > 0)
                {
                    referencedPids.Add(graphProcesses[i].ProcessId);
                }

                if (!string.IsNullOrWhiteSpace(graphProcesses[i].ImagePath))
                {
                    graphProcessPaths.Add(graphProcesses[i].ImagePath);
                }
            }

            for (int i = 0; i < graphFiles.Count; i++)
            {
                if (graphFiles[i].ProcessId > 0)
                {
                    referencedPids.Add(graphFiles[i].ProcessId);
                }
            }

            for (int i = 0; i < graphRegistry.Count; i++)
            {
                if (graphRegistry[i].ProcessId > 0)
                {
                    referencedPids.Add(graphRegistry[i].ProcessId);
                }
            }

            for (int i = 0; i < graphNetwork.Count; i++)
            {
                if (graphNetwork[i].ProcessId > 0)
                {
                    referencedPids.Add(graphNetwork[i].ProcessId);
                }
            }

            Dictionary<int, string> pathsByPid = QueryProcessImagePathsByPidLocked(referencedPids);
            Dictionary<string, string> iconsByPath = QueryIconsForPathsLocked(graphProcessPaths);
            long dbSizeBytes = GetDatabaseSizeBytesLocked();
            long totalStorageBytes = dbSizeBytes + clampedExtraStorageBytes;
            TryReadLatestDetectionScoreLocked(out int? safetyScore, out string? verdict);

            return new TelemetrySummaryResponse(
                SandboxId: SandboxId,
                SandboxName: effectiveName,
                IsRunning: isRunning,
                IsMonitoringEnabled: isMonitoringEnabled,
                CanOfflineScan: canOfflineScan,
                HasOfflineScan: snapshotHasOfflineScan,
                LastOfflineScanUtc: snapshotLastOfflineScanUtc,
                LastSequence: snapshotLastSequence,
                DatabaseSizeBytes: dbSizeBytes,
                ProcessCount: counters.Processes,
                ArtifactCount: counters.Artifacts,
                FileCount: counters.Files,
                RegistryCount: counters.Registry,
                NetworkCount: counters.Network,
                HasExtractableArtifacts: hasExtractable,
                GraphProcesses: graphProcesses,
                GraphFiles: graphFiles,
                GraphRegistry: graphRegistry,
                GraphNetwork: graphNetwork,
                GraphProcessImagePathsByPid: pathsByPid,
                ProcessIconsBase64: iconsByPath,
                AgentHealth: agentHealth,
                ApiCount: counters.Api,
                SecuritySignalCount: counters.SecuritySignals,
                SecuritySignals: securitySignals,
                LatestHealthMetrics: latestHealthMetrics,
                Etag: etag,
                NotModified: false,
                IsForensicHoldActive: snapshotIsForensicHold,
                ForensicHoldReason: snapshotForensicHoldReason,
                ProcessRevision: snapshotProcessRevision,
                AnalysisRevision: snapshotAnalysisRevision,
                ReportRevision: snapshotReportRevision,
                SafetyScore: safetyScore,
                Verdict: verdict,
                DetectionAlertCount: counters.DetectionAlerts,
                HasCoverageGap: snapshotHasCoverageGap,
                CoverageGapReason: snapshotCoverageGapReason,
                IsArchived: effectiveIsArchived,
                LifecycleMode: effectiveLifecycle,
                HasDisk: hasDiskBacking,
                ArchivedAtUtc: effectiveArchivedAtUtc,
                TotalStorageBytes: totalStorageBytes);
        }
    }

    public TelemetrySandboxOverviewItem GetOverviewItem(
        bool isMonitoringEnabled,
        bool includePrimaryProcessIcon,
        bool hasDiskBacking = true,
        long extraStorageBytes = 0,
        string? sandboxNameOverride = null,
        bool isArchived = false,
        LifecycleMode? lifecycleModeOverride = null,
        string? templateNameOverride = null,
        string? launchTargetPathOverride = null,
        bool? launchTargetIsDirectoryOverride = null,
        DateTimeOffset? archivedAtUtcOverride = null,
        DateTimeOffset? startedAtUtcOverride = null)
    {
        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            SandboxCounterSnapshot counters = ReadCountersLocked();
            int extractableArtifactCount = hasDiskBacking
                ? counters.ExtractableArtifacts
                : (int)ExecuteReadScalarLongLocked($"SELECT COUNT(*) FROM artifacts WHERE {HostOnlyArtifactExtractableSql};");
            DateTimeOffset? lastEventUtc = LastEventUtcSnapshot;
            if (!lastEventUtc.HasValue
                && (counters.Processes > 0
                    || counters.Artifacts > 0
                    || counters.Files > 0
                    || counters.Registry > 0
                    || counters.Network > 0
                    || counters.Api > 0
                    || counters.SecuritySignals > 0))
            {
                lastEventUtc = QueryLatestTelemetryTimestampLocked();
            }

            long storageSizeBytes = GetDatabaseSizeBytesLocked() + Math.Max(0L, extraStorageBytes);

            string? primaryIconBase64 = null;
            if (includePrimaryProcessIcon)
            {
                primaryIconBase64 = QueryPrimaryProcessIconBase64Locked();
            }

            TryReadLatestDetectionScoreLocked(out int? safetyScore, out string? verdict);

            return new TelemetrySandboxOverviewItem(
                SandboxId: SandboxId,
                IsMonitoringEnabled: isMonitoringEnabled,
                ProcessCount: counters.Processes,
                ArtifactCount: counters.Artifacts,
                ExtractableArtifactCount: extractableArtifactCount,
                PersistenceCount: counters.PersistenceReg,
                BlockedNetworkCount: counters.BlockedNet,
                LastEventUtc: lastEventUtc,
                PrimaryProcessIconBase64: primaryIconBase64,
                SafetyScore: safetyScore,
                Verdict: verdict,
                DetectionAlertCount: counters.DetectionAlerts,
                IsForensicHoldActive: IsForensicHoldActive,
                SandboxName: !string.IsNullOrWhiteSpace(sandboxNameOverride) ? sandboxNameOverride.Trim() : SandboxName,
                IsArchived: isArchived || IsArchived,
                LifecycleMode: lifecycleModeOverride ?? LifecycleMode,
                HasDisk: hasDiskBacking,
                StorageSizeBytes: storageSizeBytes,
                TemplateName: !string.IsNullOrWhiteSpace(templateNameOverride) ? templateNameOverride.Trim() : TemplateName,
                LaunchTargetPath: !string.IsNullOrWhiteSpace(launchTargetPathOverride) ? launchTargetPathOverride.Trim() : LaunchTargetPath,
                LaunchTargetIsDirectory: launchTargetIsDirectoryOverride ?? LaunchTargetIsDirectory,
                ArchivedAtUtc: archivedAtUtcOverride ?? ArchivedAtUtc,
                StartedAtUtc: startedAtUtcOverride ?? StartedAtUtc);
        }
    }

    public BehaviorReportDocument BuildBehaviorReportDocument(
        string? sandboxNameOverride,
        bool isRunning,
        bool isArchived,
        bool hasDiskBacking,
        LifecycleMode? lifecycleModeOverride,
        string? templateNameOverride,
        DateTimeOffset? startedAtUtcOverride,
        DateTimeOffset? archivedAtUtcOverride,
        long extraStorageBytes)
    {
        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            string effectiveName = !string.IsNullOrWhiteSpace(sandboxNameOverride)
                ? sandboxNameOverride.Trim()
                : SandboxName;

            SandboxCounterSnapshot counters = ReadCountersLocked();
            int extractableArtifactCount = hasDiskBacking
                ? counters.ExtractableArtifacts
                : (int)ExecuteReadScalarLongLocked($"SELECT COUNT(*) FROM artifacts WHERE {HostOnlyArtifactExtractableSql};");
            long storageSizeBytes = GetDatabaseSizeBytesLocked() + Math.Max(0L, extraStorageBytes);

            List<TelemetrySecuritySignal> signals = ReadSecuritySignalsLocked(
                $"""
                SELECT {SecuritySignalSelectColumns}
                FROM security_signals
                ORDER BY severity DESC, sequence DESC
                LIMIT {ReportMaxSecuritySignals};
                """);

            List<TelemetryProcessRecord> processes = ReadProcessesLocked(
                $"""
                SELECT {ProcessSelectColumns}
                FROM processes
                ORDER BY started_at_ticks ASC, process_id ASC
                LIMIT {ReportMaxProcesses};
                """);

            List<TelemetryArtifactRecord> artifacts = ReadArtifactsLocked(
                $"""
                SELECT {ArtifactSelectColumns}
                FROM artifacts
                ORDER BY latest_sequence DESC
                LIMIT {ReportMaxArtifacts};
                """,
                hasDiskBacking: hasDiskBacking);

            string fileSelectCols = hasDiskBacking ? FileEventSelectColumns : FileEventSelectColumnsWithHostVerified;
            List<TelemetryFileEvent> files = ReadFileEventsLocked(
                $"""
                SELECT {fileSelectCols}
                FROM file_events
                ORDER BY sequence ASC
                LIMIT {ReportMaxEventsPerTable};
                """,
                hasDiskBacking: hasDiskBacking);

            List<TelemetryRegistryEvent> registry = ReadRegistryEventsLocked(
                $"""
                SELECT {RegistryEventSelectColumns}
                FROM registry_events
                ORDER BY is_persistence DESC, sequence ASC
                LIMIT {ReportMaxEventsPerTable};
                """);

            List<TelemetryNetworkEvent> network = ReadNetworkEventsLocked(
                $"""
                SELECT {NetworkEventSelectColumns}
                FROM network_events
                ORDER BY is_blocked DESC, sequence ASC
                LIMIT {ReportMaxEventsPerTable};
                """);

            List<TelemetryApiEvent> apiEvents = ReadApiEventsLocked(
                $"""
                SELECT {ApiEventSelectColumns}
                FROM api_events
                ORDER BY caller_trust_tier DESC, sequence ASC
                LIMIT {ReportMaxEventsPerTable};
                """);

            return new BehaviorReportDocument(
                SchemaVersion: "1.0",
                ExportedAtUtc: DateTimeOffset.UtcNow,
                SandboxId: SandboxId,
                SandboxName: effectiveName,
                LifecycleMode: lifecycleModeOverride ?? LifecycleMode,
                IsRunning: isRunning,
                IsArchived: isArchived || IsArchived,
                HasDisk: hasDiskBacking,
                TemplateName: !string.IsNullOrWhiteSpace(templateNameOverride) ? templateNameOverride.Trim() : TemplateName,
                StartedAtUtc: startedAtUtcOverride ?? StartedAtUtc,
                ArchivedAtUtc: archivedAtUtcOverride ?? ArchivedAtUtc,
                HasOfflineScan: HasOfflineScanSnapshot,
                LastOfflineScanUtc: LastOfflineScanUtcSnapshot,
                StorageSizeBytes: storageSizeBytes,
                ProcessCount: counters.Processes,
                ArtifactCount: counters.Artifacts,
                ExtractableArtifactCount: extractableArtifactCount,
                FileCount: counters.Files,
                RegistryCount: counters.Registry,
                NetworkCount: counters.Network,
                ApiCount: counters.Api,
                SecuritySignalCount: counters.SecuritySignals,
                SecuritySignals: signals,
                Processes: processes,
                Artifacts: artifacts,
                Files: files,
                Registry: registry,
                Network: network,
                ApiEvents: apiEvents);
        }
    }

    public Dictionary<string, string> GetProcessIcons(IReadOnlyList<string> imagePaths)
    {
        ArgumentNullException.ThrowIfNull(imagePaths);
        if (imagePaths.Count == 0)
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }

        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            return QueryIconsForPathsLocked(imagePaths, MaxProcessIconsQueryBase64Chars);
        }
    }

    private SandboxCounterSnapshot ReadCountersLocked()
    {
        int processes = 0;
        int artifacts = 0;
        int extractableArtifacts = 0;
        int files = 0;
        int registry = 0;
        int persistenceReg = 0;
        int network = 0;
        int blockedNet = 0;
        int api = 0;
        int securitySignals = 0;
        int detectionFindings = 0;
        int detectionAlerts = 0;

        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = "SELECT metric, value FROM sandbox_counters;";
        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            string metric = reader.GetString(0);
            int val = (int)Math.Clamp(reader.GetInt64(1), 0L, int.MaxValue);
            switch (metric)
            {
                case CounterMetricProcesses:
                    processes = val;
                    break;
                case CounterMetricArtifacts:
                    artifacts = val;
                    break;
                case CounterMetricExtractableArtifacts:
                    extractableArtifacts = val;
                    break;
                case CounterMetricFiles:
                    files = val;
                    break;
                case CounterMetricRegistry:
                    registry = val;
                    break;
                case CounterMetricPersistenceReg:
                    persistenceReg = val;
                    break;
                case CounterMetricNetwork:
                    network = val;
                    break;
                case CounterMetricBlockedNet:
                    blockedNet = val;
                    break;
                case CounterMetricApi:
                    api = val;
                    break;
                case CounterMetricSecuritySignals:
                    securitySignals = val;
                    break;
                case CounterMetricDetectionFindings:
                    detectionFindings = val;
                    break;
                case CounterMetricDetectionAlerts:
                    detectionAlerts = val;
                    break;
            }
        }

        return new SandboxCounterSnapshot(
            processes,
            artifacts,
            extractableArtifacts,
            files,
            registry,
            persistenceReg,
            network,
            blockedNet,
            api,
            securitySignals,
            detectionFindings,
            detectionAlerts);
    }

    private List<TelemetryFileEvent> QueryTopGraphFilesTwoStepLocked(bool hasDiskBacking)
    {
        if (!hasDiskBacking)
        {
            return ReadFileEventsLocked(
                $"""
                SELECT {FileEventSelectColumnsWithHostVerified}
                FROM file_events
                ORDER BY CASE WHEN {HostOnlyFileExtractableSql} THEN 1 ELSE 0 END DESC,
                         CASE WHEN UPPER(action) = 'DELETED' THEN 1 ELSE 0 END DESC,
                         sequence ASC
                LIMIT {GraphMaxFiles};
                """,
                hasDiskBacking: false);
        }

        // Step 1: Extractable files (uses partial index idx_file_extractable_seq).
        List<TelemetryFileEvent> results = ReadFileEventsLocked(
            $"""
            SELECT {FileEventSelectColumns}
            FROM file_events
            WHERE can_extract = 1
            ORDER BY sequence ASC
            LIMIT {GraphMaxFiles};
            """,
            hasDiskBacking: true);

        if (results.Count >= GraphMaxFiles)
        {
            return results;
        }

        // Step 2: Deleted files not already included (uses partial index idx_file_deleted_seq).
        int remaining = GraphMaxFiles - results.Count;
        List<TelemetryFileEvent> deleted = ReadFileEventsLocked(
            $"""
            SELECT {FileEventSelectColumns}
            FROM file_events
            WHERE action = 'Deleted' AND can_extract = 0
            ORDER BY sequence ASC
            LIMIT @limit;
            """,
            parameters: null,
            limit: remaining,
            offset: null,
            hasDiskBacking: true);
        results.AddRange(deleted);

        if (results.Count >= GraphMaxFiles)
        {
            return results;
        }

        // Step 3: Fill any remainder from normal file events in sequence order.
        remaining = GraphMaxFiles - results.Count;
        List<TelemetryFileEvent> fallback = ReadFileEventsLocked(
            $"""
            SELECT {FileEventSelectColumns}
            FROM file_events
            WHERE can_extract = 0 AND action <> 'Deleted'
            ORDER BY sequence ASC
            LIMIT @limit;
            """,
            parameters: null,
            limit: remaining,
            offset: null,
            hasDiskBacking: true);
        results.AddRange(fallback);
        return results;
    }

    private List<TelemetryRegistryEvent> QueryTopGraphRegistryTwoStepLocked()
    {
        // Step 1: Persistence registry writes (uses partial index idx_registry_persistence_seq).
        List<TelemetryRegistryEvent> results = ReadRegistryEventsLocked(
            $"""
            SELECT {RegistryEventSelectColumns}
            FROM registry_events
            WHERE is_persistence = 1
            ORDER BY sequence ASC
            LIMIT {GraphMaxRegistry};
            """);

        if (results.Count >= GraphMaxRegistry)
        {
            return results;
        }

        // Step 2: Fill remainder from non-persistence writes only if < GraphMaxRegistry.
        int remaining = GraphMaxRegistry - results.Count;
        List<TelemetryRegistryEvent> fallback = ReadRegistryEventsLocked(
            $"""
            SELECT {RegistryEventSelectColumns}
            FROM registry_events
            WHERE is_persistence = 0
            ORDER BY sequence ASC
            LIMIT @limit;
            """,
            parameters: null,
            limit: remaining,
            offset: null);
        results.AddRange(fallback);
        return results;
    }

    private List<TelemetryNetworkEvent> QueryTopGraphNetworkTwoStepLocked()
    {
        // Step 1: Blocked network connections (uses partial index idx_network_blocked_seq).
        List<TelemetryNetworkEvent> results = ReadNetworkEventsLocked(
            $"""
            SELECT {NetworkEventSelectColumns}
            FROM network_events
            WHERE is_blocked = 1
            ORDER BY sequence ASC
            LIMIT {GraphMaxNetwork};
            """);

        if (results.Count >= GraphMaxNetwork)
        {
            return results;
        }

        // Step 2: Fill remainder from allowed connections only if < GraphMaxNetwork.
        int remaining = GraphMaxNetwork - results.Count;
        List<TelemetryNetworkEvent> fallback = ReadNetworkEventsLocked(
            $"""
            SELECT {NetworkEventSelectColumns}
            FROM network_events
            WHERE is_blocked = 0
            ORDER BY sequence ASC
            LIMIT @limit;
            """,
            parameters: null,
            limit: remaining,
            offset: null);
        results.AddRange(fallback);
        return results;
    }

    private DateTimeOffset? QueryLatestTelemetryTimestampLocked()
    {
        DateTimeOffset? latest = null;

        long maxProcTicks = ExecuteReadScalarLongLocked("SELECT COALESCE(MAX(started_at_ticks), 0) FROM processes;");
        if (maxProcTicks > 0 && maxProcTicks <= DateTime.MaxValue.Ticks)
        {
            latest = new DateTimeOffset(new DateTime(maxProcTicks, DateTimeKind.Utc));
        }

        string[] isoQueries =
        [
            "SELECT MAX(last_write_utc) FROM artifacts;",
            "SELECT MAX(timestamp_utc) FROM file_events;",
            "SELECT MAX(timestamp_utc) FROM registry_events;",
            "SELECT MAX(timestamp_utc) FROM network_events;",
            "SELECT timestamp_utc FROM api_events ORDER BY sequence DESC LIMIT 1;",
        ];

        for (int i = 0; i < isoQueries.Length; i++)
        {
            using SqliteCommand cmd = _readConnection.CreateCommand();
            cmd.CommandText = isoQueries[i];
            object? scalar = cmd.ExecuteScalar();
            if (scalar is string raw
                && !string.IsNullOrWhiteSpace(raw)
                && DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset parsed)
                && (!latest.HasValue || parsed > latest.Value))
            {
                latest = parsed;
            }
        }

        return latest;
    }

    private string? QueryPrimaryProcessIconBase64Locked()
    {
        string? primaryImagePath = null;
        using (SqliteCommand cmd = _readConnection.CreateCommand())
        {
            cmd.CommandText = """
                SELECT p.image_path
                FROM processes p
                INNER JOIN process_icons i ON i.image_path = p.image_path
                WHERE p.image_path IS NOT NULL
                ORDER BY p.is_tracked_root DESC, p.started_at_ticks ASC, p.process_id ASC
                LIMIT 1;
                """;
            object? scalar = cmd.ExecuteScalar();
            if (scalar is string path && !string.IsNullOrWhiteSpace(path))
            {
                primaryImagePath = path;
            }
        }

        if (string.IsNullOrWhiteSpace(primaryImagePath))
        {
            return null;
        }

        Dictionary<string, string> icons = QueryIconsForPathsLocked([primaryImagePath]);
        foreach (string base64 in icons.Values)
        {
            if (!string.IsNullOrWhiteSpace(base64))
            {
                return base64;
            }
        }

        return null;
    }

    public TelemetryPageResponse QueryPage(TelemetryPageQueryRequest request, bool hasDiskBacking = true)
    {
        ArgumentNullException.ThrowIfNull(request);

        int maxPageSize = request.Tab == TelemetryPageTab.ProcessTree
            ? MaxProcessTreePageSize
            : MaxPageSize;
        int pageSize = Math.Clamp(request.PageSize <= 0 ? DefaultPageSize : request.PageSize, 1, maxPageSize);
        int requestedPage = Math.Max(1, request.Page);
        string searchText = request.SearchText?.Trim() ?? string.Empty;
        string filterKey = string.IsNullOrWhiteSpace(request.FilterKey) ? "All" : request.FilterKey.Trim();
        string? sortColumn = string.IsNullOrWhiteSpace(request.SortColumn) ? null : request.SortColumn.Trim();
        string? locateItemKey = string.IsNullOrWhiteSpace(request.LocateItemKey) ? null : request.LocateItemKey.Trim();

        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            return request.Tab switch
            {
                TelemetryPageTab.ProcessTree => QueryProcessPageLocked(
                    requestedPage,
                    pageSize,
                    searchText,
                    filterKey,
                    sortColumn,
                    request.SortDescending,
                    locateItemKey,
                    request.IncludeIcons,
                    request.FilterGroup),
                TelemetryPageTab.Artifacts => QueryArtifactsPageLocked(
                    requestedPage,
                    pageSize,
                    searchText,
                    filterKey,
                    sortColumn,
                    request.SortDescending,
                    locateItemKey,
                    request.IncludeIcons,
                    request.FilterGroup,
                    hasDiskBacking),
                TelemetryPageTab.Files => QueryFilesPageLocked(
                    requestedPage,
                    pageSize,
                    searchText,
                    filterKey,
                    sortColumn,
                    request.SortDescending,
                    locateItemKey,
                    request.IncludeIcons,
                    request.FilterGroup,
                    request.CursorSequence,
                    request.CursorDirection,
                    hasDiskBacking,
                    request.ProcessId,
                    request.ProcessStartKey),
                TelemetryPageTab.Registry => QueryRegistryPageLocked(
                    requestedPage,
                    pageSize,
                    searchText,
                    filterKey,
                    sortColumn,
                    request.SortDescending,
                    locateItemKey,
                    request.IncludeIcons,
                    request.FilterGroup,
                    request.CursorSequence,
                    request.CursorDirection,
                    request.ProcessId,
                    request.ProcessStartKey),
                TelemetryPageTab.Network => QueryNetworkPageLocked(
                    requestedPage,
                    pageSize,
                    searchText,
                    filterKey,
                    sortColumn,
                    request.SortDescending,
                    locateItemKey,
                    request.IncludeIcons,
                    request.FilterGroup,
                    request.CursorSequence,
                    request.CursorDirection,
                    request.ProcessId,
                    request.ProcessStartKey),
                TelemetryPageTab.Api => QueryApiPageLocked(
                    requestedPage,
                    pageSize,
                    searchText,
                    filterKey,
                    sortColumn,
                    request.SortDescending,
                    locateItemKey,
                    request.IncludeIcons,
                    request.FilterGroup,
                    request.CursorSequence,
                    request.CursorDirection,
                    request.ProcessId,
                    request.ProcessStartKey),
                TelemetryPageTab.SecuritySignals => QuerySecuritySignalsPageLocked(
                    requestedPage,
                    pageSize,
                    searchText,
                    filterKey,
                    sortColumn,
                    request.SortDescending,
                    locateItemKey,
                    request.IncludeIcons,
                    request.FilterGroup,
                    request.CursorSequence,
                    request.CursorDirection,
                    request.ProcessId,
                    request.ProcessStartKey),
                _ => new TelemetryPageResponse(
                    SandboxId: SandboxId,
                    Tab: request.Tab,
                    Page: 1,
                    PageSize: pageSize,
                    TotalCount: 0,
                    TotalPages: 1,
                    LastSequence: CurrentGlobalSequence),
            };
        }
    }

    public SandboxTelemetrySnapshot BuildSnapshot(
        string? sandboxNameOverride,
        bool isRunning,
        bool isMonitoringEnabled,
        bool canOfflineScan,
        long? afterSequence,
        GuestAgentHealth agentHealth = GuestAgentHealth.Healthy,
        bool isArchived = false,
        bool hasDiskBacking = true,
        DateTimeOffset? archivedAtUtcOverride = null)
    {
        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            string effectiveName = !string.IsNullOrWhiteSpace(sandboxNameOverride)
                ? sandboxNameOverride.Trim()
                : SandboxName;
            long cursor = afterSequence is > 0 ? afterSequence.Value : 0;

            List<TelemetryProcessRecord> rawProcesses = ReadProcessesLocked(
                $"""
                SELECT {ProcessSelectColumns}
                FROM processes
                ORDER BY started_at_ticks ASC, process_id ASC
                LIMIT {SnapshotMaxProcesses};
                """);

            string snapshotFileCols = hasDiskBacking ? FileEventSelectColumns : FileEventSelectColumnsWithHostVerified;
            List<TelemetryFileEvent> rawFiles = ReadFileEventsLocked(
                $"""
                SELECT {snapshotFileCols}
                FROM file_events
                WHERE sequence > @cursor
                ORDER BY sequence ASC
                LIMIT {SnapshotMaxFileEvents};
                """,
                cursor,
                hasDiskBacking);

            List<TelemetryRegistryEvent> rawRegistry = ReadRegistryEventsLocked(
                $"""
                SELECT {RegistryEventSelectColumns}
                FROM registry_events
                WHERE sequence > @cursor
                ORDER BY sequence ASC
                LIMIT {SnapshotMaxRegistryEvents};
                """,
                cursor);

            List<TelemetryNetworkEvent> rawNetwork = ReadNetworkEventsLocked(
                $"""
                SELECT {NetworkEventSelectColumns}
                FROM network_events
                WHERE sequence > @cursor
                ORDER BY sequence ASC
                LIMIT {SnapshotMaxNetworkEvents};
                """,
                cursor);

            List<TelemetryApiEvent> rawApiEvents = ReadApiEventsLocked(
                $"""
                SELECT {ApiEventSelectColumns}
                FROM api_events
                WHERE sequence > @cursor
                ORDER BY sequence ASC
                LIMIT {SnapshotMaxApiEvents};
                """,
                cursor);

            List<TelemetrySecuritySignal> rawSignals = ReadSecuritySignalsLocked(
                $"""
                SELECT {SecuritySignalSelectColumns}
                FROM security_signals
                ORDER BY sequence DESC
                LIMIT {SummaryMaxSecuritySignals};
                """);

            List<TelemetryHealthMetric> rawHealth = ReadHealthMetricsLocked(
                $"""
                SELECT timestamp_utc, session_name, events_lost, rt_buffers_lost,
                       ring_dropped, hook_ring_dropped, bulk_shedding_active, detail
                FROM telemetry_health_metrics
                ORDER BY id DESC
                LIMIT {SummaryMaxHealthMetrics};
                """);

            List<TelemetryArtifactRecord> rawOfflineArtifacts = ReadArtifactsLocked(
                $"""
                SELECT normalized_path, file_name, initial_action, first_sequence, latest_sequence,
                       last_write_utc, size_bytes, sha256, process_name, process_id, can_extract,
                       source, is_from_disk_scan, is_host_verified
                FROM artifacts
                WHERE is_from_disk_scan = 1 AND latest_sequence > @cursor
                ORDER BY latest_sequence DESC
                LIMIT {SnapshotMaxOfflineArtifacts};
                """,
                cursor,
                hasDiskBacking);

            int remainingJsonBytes = SnapshotMaxJsonBytes;
            List<TelemetryProcessRecord> processes = ApplySnapshotJsonByteBudget(rawProcesses, ref remainingJsonBytes, EstimateProcessJsonBytes);
            List<TelemetrySecuritySignal> securitySignals = ApplySnapshotJsonByteBudget(rawSignals, ref remainingJsonBytes, EstimateSecuritySignalJsonBytes);
            List<TelemetryHealthMetric> healthMetrics = ApplySnapshotJsonByteBudget(rawHealth, ref remainingJsonBytes, EstimateHealthMetricJsonBytes);
            List<TelemetryFileEvent> files = ApplySnapshotJsonByteBudget(rawFiles, ref remainingJsonBytes, EstimateFileEventJsonBytes);
            List<TelemetryRegistryEvent> registry = ApplySnapshotJsonByteBudget(rawRegistry, ref remainingJsonBytes, EstimateRegistryEventJsonBytes);
            List<TelemetryNetworkEvent> network = ApplySnapshotJsonByteBudget(rawNetwork, ref remainingJsonBytes, EstimateNetworkEventJsonBytes);
            List<TelemetryApiEvent> apiEvents = ApplySnapshotJsonByteBudget(rawApiEvents, ref remainingJsonBytes, EstimateApiEventJsonBytes);
            List<TelemetryArtifactRecord> offlineArtifacts = ApplySnapshotJsonByteBudget(rawOfflineArtifacts, ref remainingJsonBytes, EstimateArtifactJsonBytes);

            var allProcessPaths = new List<string?>(processes.Count);
            for (int i = 0; i < processes.Count; i++)
            {
                if (!string.IsNullOrWhiteSpace(processes[i].ImagePath))
                {
                    allProcessPaths.Add(processes[i].ImagePath);
                }
            }

            int maxIconJsonBytes = Math.Min(MaxProcessIconsQueryBase64Chars, Math.Max(0, remainingJsonBytes));
            Dictionary<string, string> icons = maxIconJsonBytes > 0
                ? ReadAllProcessIconsLocked(allProcessPaths, maxIconJsonBytes)
                : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            long dbSizeBytes = GetDatabaseSizeBytesLocked();

            return new SandboxTelemetrySnapshot(
                SandboxId: SandboxId,
                SandboxName: effectiveName,
                IsRunning: isRunning,
                CanOfflineScan: canOfflineScan,
                HasOfflineScan: HasOfflineScanSnapshot,
                LastOfflineScanUtc: LastOfflineScanUtcSnapshot,
                Processes: processes,
                Files: files,
                Registry: registry,
                Network: network,
                LastSequence: CurrentGlobalSequence,
                OfflineArtifacts: offlineArtifacts,
                ProcessIconsBase64: icons,
                DatabaseSizeBytes: dbSizeBytes,
                IsMonitoringEnabled: isMonitoringEnabled,
                AgentHealth: agentHealth,
                ApiEvents: apiEvents,
                SecuritySignals: securitySignals,
                HealthMetrics: healthMetrics,
                IsArchived: isArchived || IsArchived,
                HasDisk: hasDiskBacking,
                ArchivedAtUtc: archivedAtUtcOverride ?? ArchivedAtUtc);
        }
    }

    internal const int DefaultMaxExtractableArtifactPaths = 1_000;

    public List<string> GetExtractableArtifactPaths(
        int maxCount = DefaultMaxExtractableArtifactPaths,
        bool hasDiskBacking = true)
    {
        int effectiveLimit = Math.Clamp(maxCount, 1, 10_000);
        string extractableWhere = hasDiskBacking ? "can_extract = 1" : HostOnlyArtifactExtractableSql;
        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            var paths = new List<string>();
            using SqliteCommand cmd = _readConnection.CreateCommand();
            cmd.CommandText = $"""
                SELECT normalized_path
                FROM artifacts
                WHERE {extractableWhere}
                ORDER BY latest_sequence DESC
                LIMIT @limit;
                """;
            cmd.Parameters.AddWithValue("@limit", effectiveLimit);

            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string path = TruncateNonNull(reader.GetString(0), MaxPathChars);
                if (!string.IsNullOrWhiteSpace(path))
                {
                    paths.Add(path);
                }
            }

            return paths;
        }
    }

    internal static List<(TelemetryProcessRecord Process, int Depth)> BuildIndentedProcessRows(
        List<TelemetryProcessRecord> processes)
    {
        if (processes.Count == 0)
        {
            return [];
        }

        int count = processes.Count;
        BuildProcessAdjacency(processes, out List<int> roots, out Dictionary<int, List<int>> childrenByParent, out Comparison<int> orderComparison);

        var rows = new List<(TelemetryProcessRecord Process, int Depth)>(count);
        var visited = new HashSet<int>(count);
        var stack = new Stack<(int NodeIndex, int Depth)>();

        void VisitIterative(int startNodeIndex)
        {
            stack.Push((startNodeIndex, 0));
            while (stack.Count > 0)
            {
                (int nodeIndex, int depth) = stack.Pop();
                if (!visited.Add(nodeIndex))
                {
                    continue;
                }

                rows.Add((processes[nodeIndex], depth));
                if (childrenByParent.TryGetValue(nodeIndex, out List<int>? kids))
                {
                    int childDepth = Math.Min(depth + 1, MaxTreeDepth);
                    for (int k = kids.Count - 1; k >= 0; k--)
                    {
                        int childIdx = kids[k];
                        if (!visited.Contains(childIdx))
                        {
                            stack.Push((childIdx, childDepth));
                        }
                    }
                }
            }
        }

        for (int i = 0; i < roots.Count; i++)
        {
            VisitIterative(roots[i]);
        }

        if (visited.Count < count)
        {
            var remaining = new List<int>(count - visited.Count);
            for (int i = 0; i < count; i++)
            {
                if (!visited.Contains(i))
                {
                    remaining.Add(i);
                }
            }

            remaining.Sort(orderComparison);
            for (int i = 0; i < remaining.Count; i++)
            {
                VisitIterative(remaining[i]);
            }
        }

        return rows;
    }

    private List<CachedProcessTreeNode> GetOrBuildProcessTreeCacheLocked()
    {
        long currentRev = ProcessRevision;
        if (_cachedProcessTreeNodes is not null && _cachedProcessTreeRevision == currentRev)
        {
            return _cachedProcessTreeNodes;
        }

        // Load ONLY lightweight structural columns (skip image_name, image_path, command_line)
        // to build and cache the tree order, depths, HasChildren, and DescendantCount.
        var instanceKeys = new List<string>();
        var lightProcesses = new List<TelemetryProcessRecord>();

        using (SqliteCommand cmd = _readConnection.CreateCommand())
        {
            cmd.CommandText = """
                SELECT instance_key, process_id, parent_process_id,
                       process_start_key, parent_process_start_key, creator_process_id, creation_method,
                       started_at_ticks, exited_at_ticks, is_alive, is_tracked_root, boot_seq
                FROM processes
                ORDER BY is_alive DESC, started_at_ticks DESC
                LIMIT @limit;
                """;
            cmd.Parameters.AddWithValue("@limit", MaxProcessRows);

            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                instanceKeys.Add(reader.GetString(0));
                lightProcesses.Add(new TelemetryProcessRecord(
                    ProcessId: reader.GetInt32(1),
                    ParentProcessId: reader.GetInt32(2),
                    ImageName: string.Empty,
                    ImagePath: null,
                    CommandLine: null,
                    StartedAtUtc: FromUtcTicks(reader.GetInt64(7)),
                    ExitedAtUtc: reader.IsDBNull(8) ? null : FromUtcTicks(reader.GetInt64(8)),
                    ExitCode: null,
                    IsAlive: reader.GetInt32(9) != 0,
                    IsTrackedRoot: reader.GetInt32(10) != 0,
                    Source: TelemetrySource.LiveKernel,
                    ProcessStartKey: unchecked((ulong)reader.GetInt64(3)),
                    ParentProcessStartKey: unchecked((ulong)reader.GetInt64(4)),
                    CreatorProcessId: reader.GetInt32(5),
                    CreationMethod: reader.IsDBNull(6) ? null : TruncateNullable(reader.GetString(6), MaxCreationMethodChars),
                    BootSeq: reader.IsDBNull(11) ? 1 : Math.Max(1, reader.GetInt32(11))));
            }
        }

        List<CachedProcessTreeNode> built = BuildCachedProcessTreeNodes(instanceKeys, lightProcesses);
        _cachedProcessTreeNodes = built;
        _cachedProcessTreeRevision = currentRev;
        return built;
    }

    private static List<CachedProcessTreeNode> BuildCachedProcessTreeNodes(
        List<string> instanceKeys,
        List<TelemetryProcessRecord> processes)
    {
        int count = processes.Count;
        if (count == 0)
        {
            return [];
        }

        BuildProcessAdjacency(processes, out List<int> roots, out Dictionary<int, List<int>> childrenByParent, out Comparison<int> orderComparison);

        // Iteratively compute DFS pre-order traversal, depths, HasChildren, and DescendantCount.
        var orderedIndices = new List<int>(count);
        var depths = new int[count];
        var visited = new HashSet<int>(count);
        var dfsStack = new Stack<(int NodeIndex, int Depth)>();

        void VisitIterative(int startNodeIndex)
        {
            dfsStack.Push((startNodeIndex, 0));
            while (dfsStack.Count > 0)
            {
                (int nodeIndex, int depth) = dfsStack.Pop();
                if (!visited.Add(nodeIndex))
                {
                    continue;
                }

                orderedIndices.Add(nodeIndex);
                depths[nodeIndex] = depth;

                if (childrenByParent.TryGetValue(nodeIndex, out List<int>? kids))
                {
                    int childDepth = Math.Min(depth + 1, MaxTreeDepth);
                    for (int k = kids.Count - 1; k >= 0; k--)
                    {
                        int childIdx = kids[k];
                        if (!visited.Contains(childIdx))
                        {
                            dfsStack.Push((childIdx, childDepth));
                        }
                    }
                }
            }
        }

        for (int i = 0; i < roots.Count; i++)
        {
            VisitIterative(roots[i]);
        }

        if (visited.Count < count)
        {
            var remaining = new List<int>(count - visited.Count);
            for (int i = 0; i < count; i++)
            {
                if (!visited.Contains(i))
                {
                    remaining.Add(i);
                }
            }

            remaining.Sort(orderComparison);
            for (int i = 0; i < remaining.Count; i++)
            {
                VisitIterative(remaining[i]);
            }
        }

        // Compute DescendantCount in reverse pre-order (strictly bottom-up on the acyclic DFS forest).
        var treeParent = new int[count];
        Array.Fill(treeParent, -1);
        var inTree = new HashSet<int>(count);
        for (int i = 0; i < orderedIndices.Count; i++)
        {
            int nodeIdx = orderedIndices[i];
            inTree.Add(nodeIdx);
            if (childrenByParent.TryGetValue(nodeIdx, out List<int>? kids))
            {
                for (int k = 0; k < kids.Count; k++)
                {
                    int childIdx = kids[k];
                    if (treeParent[childIdx] == -1 && !inTree.Contains(childIdx))
                    {
                        treeParent[childIdx] = nodeIdx;
                    }
                }
            }
        }

        var descendantCounts = new int[count];
        var directChildCounts = new int[count];
        for (int i = orderedIndices.Count - 1; i >= 0; i--)
        {
            int nodeIdx = orderedIndices[i];
            int parentIdx = treeParent[nodeIdx];
            if (parentIdx >= 0)
            {
                directChildCounts[parentIdx]++;
                descendantCounts[parentIdx] += 1 + descendantCounts[nodeIdx];
            }
        }

        var result = new List<CachedProcessTreeNode>(orderedIndices.Count);
        for (int i = 0; i < orderedIndices.Count; i++)
        {
            int nodeIdx = orderedIndices[i];
            TelemetryProcessRecord p = processes[nodeIdx];
            result.Add(new CachedProcessTreeNode(
                InstanceKey: instanceKeys[nodeIdx],
                BootSeq: Math.Max(1, p.BootSeq),
                ProcessId: p.ProcessId,
                ProcessStartKey: p.ProcessStartKey,
                StartedAtTicks: p.StartedAtUtc.UtcTicks,
                Depth: depths[nodeIdx],
                HasChildren: directChildCounts[nodeIdx] > 0,
                DescendantCount: descendantCounts[nodeIdx]));
        }

        return result;
    }

    private static void BuildProcessAdjacency(
        List<TelemetryProcessRecord> processes,
        out List<int> roots,
        out Dictionary<int, List<int>> childrenByParent,
        out Comparison<int> orderComparison)
    {
        int count = processes.Count;
        var byStartKey = new Dictionary<(int BootSeq, ulong StartKey), List<int>>(count);
        var byPid = new Dictionary<(int BootSeq, int Pid), List<int>>(count);

        for (int i = 0; i < count; i++)
        {
            TelemetryProcessRecord p = processes[i];
            int bootSeq = Math.Max(1, p.BootSeq);
            if (p.ProcessStartKey > 0)
            {
                var startKeySlot = (bootSeq, p.ProcessStartKey);
                if (!byStartKey.TryGetValue(startKeySlot, out List<int>? startKeyList))
                {
                    startKeyList = [];
                    byStartKey[startKeySlot] = startKeyList;
                }

                startKeyList.Add(i);
            }

            if (p.ProcessId > 0)
            {
                var pidSlot = (bootSeq, p.ProcessId);
                if (!byPid.TryGetValue(pidSlot, out List<int>? pidList))
                {
                    pidList = [];
                    byPid[pidSlot] = pidList;
                }

                pidList.Add(i);
            }
        }

        var byStartKeyIndex = new Dictionary<(int BootSeq, ulong StartKey), CandidateTimelineIndex>();
        foreach (KeyValuePair<(int BootSeq, ulong StartKey), List<int>> entry in byStartKey)
        {
            List<int> startKeyList = entry.Value;
            if (startKeyList.Count > 1)
            {
                startKeyList.Sort((leftIdx, rightIdx) =>
                {
                    int cmp = processes[leftIdx].StartedAtUtc.CompareTo(processes[rightIdx].StartedAtUtc);
                    return cmp != 0 ? cmp : leftIdx.CompareTo(rightIdx);
                });

                if (startKeyList.Count > TimelineIndexThreshold)
                {
                    byStartKeyIndex[entry.Key] = new CandidateTimelineIndex(processes, startKeyList);
                }
            }
        }

        var byPidIndex = new Dictionary<(int BootSeq, int Pid), CandidateTimelineIndex>();
        foreach (KeyValuePair<(int BootSeq, int Pid), List<int>> entry in byPid)
        {
            List<int> pidList = entry.Value;
            if (pidList.Count > 1)
            {
                pidList.Sort((leftIdx, rightIdx) =>
                {
                    int cmp = processes[leftIdx].StartedAtUtc.CompareTo(processes[rightIdx].StartedAtUtc);
                    return cmp != 0 ? cmp : leftIdx.CompareTo(rightIdx);
                });

                if (pidList.Count > TimelineIndexThreshold)
                {
                    byPidIndex[entry.Key] = new CandidateTimelineIndex(processes, pidList);
                }
            }
        }

        childrenByParent = new Dictionary<int, List<int>>();
        roots = new List<int>();

        for (int i = 0; i < count; i++)
        {
            TelemetryProcessRecord child = processes[i];
            int parentIndex = ResolveParentIndex(processes, byStartKey, byStartKeyIndex, byPid, byPidIndex, i, child);

            if (parentIndex >= 0 && parentIndex != i)
            {
                if (!childrenByParent.TryGetValue(parentIndex, out List<int>? kids))
                {
                    kids = [];
                    childrenByParent[parentIndex] = kids;
                }

                kids.Add(i);
            }
            else
            {
                roots.Add(i);
            }
        }

        orderComparison = (leftIdx, rightIdx) =>
        {
            TelemetryProcessRecord a = processes[leftIdx];
            TelemetryProcessRecord b = processes[rightIdx];

            int rootCmp = b.IsTrackedRoot.CompareTo(a.IsTrackedRoot);
            if (rootCmp != 0)
            {
                return rootCmp;
            }

            int timeCmp = a.StartedAtUtc.CompareTo(b.StartedAtUtc);
            if (timeCmp != 0)
            {
                return timeCmp;
            }

            int pidCmp = a.ProcessId.CompareTo(b.ProcessId);
            return pidCmp != 0 ? pidCmp : a.ProcessStartKey.CompareTo(b.ProcessStartKey);
        };

        roots.Sort(orderComparison);
        foreach (List<int> kids in childrenByParent.Values)
        {
            kids.Sort(orderComparison);
        }
    }

    private Dictionary<string, TelemetryProcessRecord> ReadProcessesByInstanceKeysLocked(
        List<string> instanceKeys)
    {
        var result = new Dictionary<string, TelemetryProcessRecord>(instanceKeys.Count, StringComparer.Ordinal);
        if (instanceKeys.Count == 0)
        {
            return result;
        }

        const int ChunkSize = 250;
        for (int start = 0; start < instanceKeys.Count; start += ChunkSize)
        {
            int count = Math.Min(ChunkSize, instanceKeys.Count - start);
            using SqliteCommand cmd = _readConnection.CreateCommand();
            var inClause = new StringBuilder(count * 5);
            for (int i = 0; i < count; i++)
            {
                if (i > 0)
                {
                    inClause.Append(", ");
                }

                string pName = string.Create(CultureInfo.InvariantCulture, $"@pk{i}");
                inClause.Append(pName);
                cmd.Parameters.AddWithValue(pName, instanceKeys[start + i]);
            }

            cmd.CommandText = $"""
                SELECT instance_key, {ProcessSelectColumns}
                FROM processes
                WHERE instance_key IN ({inClause});
                """;

            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string key = reader.GetString(0);
                result[key] = new TelemetryProcessRecord(
                    ProcessId: reader.GetInt32(1),
                    ParentProcessId: reader.GetInt32(2),
                    ImageName: TruncateNonNull(reader.GetString(3), MaxImageNameChars),
                    ImagePath: reader.IsDBNull(4) ? null : TruncateNullable(reader.GetString(4), MaxPathChars),
                    CommandLine: reader.IsDBNull(5) ? null : TruncateNullable(reader.GetString(5), MaxCommandLineChars),
                    StartedAtUtc: FromUtcTicks(reader.GetInt64(6)),
                    ExitedAtUtc: reader.IsDBNull(7) ? null : FromUtcTicks(reader.GetInt64(7)),
                    ExitCode: reader.IsDBNull(8) ? null : reader.GetInt32(8),
                    IsAlive: reader.GetInt32(9) != 0,
                    IsTrackedRoot: reader.GetInt32(10) != 0,
                    Source: (TelemetrySource)reader.GetInt32(11),
                    ProcessStartKey: unchecked((ulong)reader.GetInt64(12)),
                    ParentProcessStartKey: unchecked((ulong)reader.GetInt64(13)),
                    CreatorProcessId: reader.GetInt32(14),
                    CreationMethod: reader.IsDBNull(15) ? null : TruncateNullable(reader.GetString(15), MaxCreationMethodChars),
                    BootSeq: reader.FieldCount > 16 && !reader.IsDBNull(16) ? Math.Max(1, reader.GetInt32(16)) : 1);
            }
        }

        AttachStaticProfilesToProcessMapLocked(result);
        return result;
    }

    private static bool MatchesCachedNodeLocateKey(CachedProcessTreeNode node, ProcessLocateKey locateKey)
    {
        if (locateKey.BootSeq.HasValue && node.BootSeq != locateKey.BootSeq.Value)
        {
            return false;
        }

        if (locateKey.ProcessStartKey.HasValue)
        {
            return node.ProcessStartKey == locateKey.ProcessStartKey.Value;
        }

        if (locateKey.ProcessId.HasValue && locateKey.StartedAtTicks.HasValue)
        {
            return node.ProcessId == locateKey.ProcessId.Value
                && node.StartedAtTicks == locateKey.StartedAtTicks.Value;
        }

        return locateKey.ProcessId.HasValue && node.ProcessId == locateKey.ProcessId.Value;
    }

    private TelemetryPageResponse QueryProcessPageLocked(
        int requestedPage,
        int pageSize,
        string searchText,
        string filterKey,
        string? sortColumn,
        bool sortDescending,
        string? locateItemKey,
        bool includeIcons,
        TelemetryFilterGroup? filterGroup)
    {
        ProcessLocateKey? locateKey = TryParseLocateProcessKey(locateItemKey);

        var filterGroupParameters = new List<SqliteParameter>();
        bool hasFilterGroup = TelemetryFilterSqlBuilder.TryBuildWhereFragment(
            TelemetryPageTab.ProcessTree,
            filterGroup,
            filterGroupParameters,
            out string filterGroupFragment,
            hasStaticProfilesTable: HasStaticProfilesTable);

        bool isTreeMode = string.IsNullOrEmpty(sortColumn)
            && string.IsNullOrEmpty(searchText)
            && string.Equals(filterKey, "All", StringComparison.OrdinalIgnoreCase)
            && !hasFilterGroup;

        if (isTreeMode)
        {
            List<CachedProcessTreeNode> cachedTree = GetOrBuildProcessTreeCacheLocked();
            int totalCount = cachedTree.Count;
            int totalPages = Math.Max(1, (totalCount + pageSize - 1) / pageSize);
            int effectivePage = Math.Clamp(requestedPage, 1, totalPages);
            int? locatedRowIndex = null;

            if (locateKey.HasValue)
            {
                for (int i = 0; i < cachedTree.Count; i++)
                {
                    if (MatchesCachedNodeLocateKey(cachedTree[i], locateKey.Value))
                    {
                        effectivePage = (i / pageSize) + 1;
                        locatedRowIndex = i % pageSize;
                        break;
                    }
                }
            }

            int skip = (effectivePage - 1) * pageSize;
            int take = Math.Min(pageSize, Math.Max(0, totalCount - skip));
            var pageInstanceKeys = new List<string>(take);
            for (int i = 0; i < take; i++)
            {
                pageInstanceKeys.Add(cachedTree[skip + i].InstanceKey);
            }

            // Fetch full wide columns (image_path, command_line) ONLY for the active page.
            Dictionary<string, TelemetryProcessRecord> pageProcessMap = ReadProcessesByInstanceKeysLocked(pageInstanceKeys);

            var pagedProcesses = new List<TelemetryProcessRecord>(take);
            var pagedDepths = new List<int>(take);
            var imagePathsByPid = new Dictionary<int, string>();
            var processPaths = new List<string?>(take);
            int remainingJsonBytes = SnapshotMaxJsonBytes;

            for (int i = 0; i < take; i++)
            {
                CachedProcessTreeNode node = cachedTree[skip + i];
                if (!pageProcessMap.TryGetValue(node.InstanceKey, out TelemetryProcessRecord? proc))
                {
                    continue;
                }

                int rowBytes = EstimateProcessJsonBytes(proc) + 16;
                string? trimmedPath = proc.ProcessId > 0 && !string.IsNullOrWhiteSpace(proc.ImagePath)
                    ? proc.ImagePath.Trim()
                    : null;
                int pidMapBytes = trimmedPath is not null && !imagePathsByPid.ContainsKey(proc.ProcessId)
                    ? 24 + EstimateJsonUtf8Bytes(trimmedPath)
                    : 0;

                if (pagedProcesses.Count > 0 && rowBytes + pidMapBytes > remainingJsonBytes)
                {
                    break;
                }

                remainingJsonBytes = Math.Max(0, remainingJsonBytes - rowBytes - pidMapBytes);
                pagedProcesses.Add(proc);
                pagedDepths.Add(node.Depth);

                if (trimmedPath is not null)
                {
                    imagePathsByPid[proc.ProcessId] = trimmedPath;
                    processPaths.Add(proc.ImagePath);
                }
            }

            int maxIconBytes = Math.Min(MaxProcessIconsQueryBase64Chars, remainingJsonBytes);
            Dictionary<string, string>? icons = includeIcons && maxIconBytes > 0
                ? QueryIconsForPathsLocked(processPaths, maxIconBytes)
                : (includeIcons ? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) : null);

            return new TelemetryPageResponse(
                SandboxId: SandboxId,
                Tab: TelemetryPageTab.ProcessTree,
                Page: effectivePage,
                PageSize: pageSize,
                TotalCount: totalCount,
                TotalPages: totalPages,
                LastSequence: CurrentGlobalSequence,
                LocatedRowIndexOnPage: locatedRowIndex,
                Processes: pagedProcesses,
                ProcessDepths: pagedDepths,
                ProcessImagePathsByPid: imagePathsByPid,
                ProcessIconsBase64: icons);
        }

        var conditions = new List<string>(3);
        var parameters = new List<SqliteParameter>(2 + filterGroupParameters.Count);

        if (string.Equals(filterKey, "Alive", StringComparison.OrdinalIgnoreCase))
        {
            conditions.Add("is_alive = 1");
        }
        else if (string.Equals(filterKey, "Exited", StringComparison.OrdinalIgnoreCase))
        {
            conditions.Add("is_alive = 0");
        }
        else if (string.Equals(filterKey, "WithSignals", StringComparison.OrdinalIgnoreCase))
        {
            // Synced to Detection v4 process_signal_rollups (max_severity > 0) + signature anomalies
            // in static_profiles (gated on HasStaticProfilesTable for read-only v7 archives).
            conditions.Add(TelemetryFilterSqlBuilder.BuildProcessWithDetectionsSqlPredicate(HasStaticProfilesTable));
        }

        if (!string.IsNullOrEmpty(searchText))
        {
            string pattern = BuildLikePattern(searchText);
            conditions.Add("""
                (image_name LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR CAST(process_id AS TEXT) LIKE @search ESCAPE '\'
                 OR CAST(parent_process_id AS TEXT) LIKE @search ESCAPE '\'
                 OR (command_line IS NOT NULL AND command_line LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (image_path IS NOT NULL AND image_path LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (creation_method IS NOT NULL AND creation_method LIKE @search ESCAPE '\' COLLATE NOCASE))
                """);
            parameters.Add(new SqliteParameter("@search", pattern));
        }

        if (hasFilterGroup)
        {
            conditions.Add(filterGroupFragment);
            parameters.AddRange(filterGroupParameters);
        }

        string whereClause = conditions.Count > 0 ? "WHERE " + string.Join(" AND ", conditions) : string.Empty;
        string orderByClause = BuildProcessOrderByClause(sortColumn, sortDescending);

        int sqlTotalCount = conditions.Count == 0
            ? ReadCountersLocked().Processes
            : ExecuteCountWithParametersLocked($"SELECT COUNT(*) FROM processes {whereClause};", parameters);
        int sqlTotalPages = Math.Max(1, (sqlTotalCount + pageSize - 1) / pageSize);
        int sqlEffectivePage = Math.Clamp(requestedPage, 1, sqlTotalPages);
        int? sqlLocatedRowIndex = null;

        if (sqlTotalCount > 0 && locateKey.HasValue)
        {
            long? index = LocateProcessRowIndexLocked(whereClause, orderByClause, parameters, locateKey.Value);
            if (index.HasValue)
            {
                sqlEffectivePage = (int)(index.Value / pageSize) + 1;
                sqlLocatedRowIndex = (int)(index.Value % pageSize);
            }
        }

        int offset = (sqlEffectivePage - 1) * pageSize;
        string procQuerySql = offset > 0
            ? BuildDeferredJoinPageSql("processes", "instance_key", ProcessSelectColumns, whereClause, orderByClause)
            : $"""
              SELECT {ProcessSelectColumns}
              FROM processes
              {whereClause}
              ORDER BY {orderByClause}
              LIMIT @limit OFFSET @offset;
              """;
        List<TelemetryProcessRecord> rows = ReadProcessesLocked(
            procQuerySql,
            parameters,
            pageSize,
            offset);

        var boundedRows = new List<TelemetryProcessRecord>(rows.Count);
        var depths = new List<int>(rows.Count);
        var pidPaths = new Dictionary<int, string>();
        var iconPaths = new List<string?>(rows.Count);
        int sqlRemainingJsonBytes = SnapshotMaxJsonBytes;

        for (int i = 0; i < rows.Count; i++)
        {
            TelemetryProcessRecord proc = rows[i];
            int rowBytes = EstimateProcessJsonBytes(proc) + 16;
            string? trimmedPath = proc.ProcessId > 0 && !string.IsNullOrWhiteSpace(proc.ImagePath)
                ? proc.ImagePath.Trim()
                : null;
            int pidMapBytes = trimmedPath is not null && !pidPaths.ContainsKey(proc.ProcessId)
                ? 24 + EstimateJsonUtf8Bytes(trimmedPath)
                : 0;

            if (boundedRows.Count > 0 && rowBytes + pidMapBytes > sqlRemainingJsonBytes)
            {
                break;
            }

            sqlRemainingJsonBytes = Math.Max(0, sqlRemainingJsonBytes - rowBytes - pidMapBytes);
            boundedRows.Add(proc);
            depths.Add(0);
            if (trimmedPath is not null)
            {
                pidPaths[proc.ProcessId] = trimmedPath;
                iconPaths.Add(proc.ImagePath);
            }
        }

        int sqlMaxIconBytes = Math.Min(MaxProcessIconsQueryBase64Chars, sqlRemainingJsonBytes);
        Dictionary<string, string>? pageIcons = includeIcons && sqlMaxIconBytes > 0
            ? QueryIconsForPathsLocked(iconPaths, sqlMaxIconBytes)
            : (includeIcons ? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) : null);

        return new TelemetryPageResponse(
            SandboxId: SandboxId,
            Tab: TelemetryPageTab.ProcessTree,
            Page: sqlEffectivePage,
            PageSize: pageSize,
            TotalCount: sqlTotalCount,
            TotalPages: sqlTotalPages,
            LastSequence: CurrentGlobalSequence,
            LocatedRowIndexOnPage: sqlLocatedRowIndex,
            Processes: boundedRows,
            ProcessDepths: depths,
            ProcessImagePathsByPid: pidPaths,
            ProcessIconsBase64: pageIcons);
    }

    private TelemetryPageResponse QueryArtifactsPageLocked(
        int requestedPage,
        int pageSize,
        string searchText,
        string filterKey,
        string? sortColumn,
        bool sortDescending,
        string? locateItemKey,
        bool includeIcons,
        TelemetryFilterGroup? filterGroup,
        bool hasDiskBacking)
    {
        var conditions = new List<string>(3);
        var parameters = new List<SqliteParameter>(4);

        if (string.Equals(filterKey, "Extractable", StringComparison.OrdinalIgnoreCase))
        {
            conditions.Add(hasDiskBacking ? "can_extract = 1" : HostOnlyArtifactExtractableSql);
        }
        else if (string.Equals(filterKey, "DiskDiff", StringComparison.OrdinalIgnoreCase))
        {
            conditions.Add("is_from_disk_scan = 1");
        }

        if (!string.IsNullOrEmpty(searchText))
        {
            string pattern = BuildLikePattern(searchText);
            bool matchesDiskScanLabel = MatchesDiskScanSearchTerm(searchText);
            conditions.Add("""
                (file_name LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR normalized_path LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR (sha256 IS NOT NULL AND sha256 LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_name IS NOT NULL AND process_name LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_id > 0 AND CAST(process_id AS TEXT) LIKE @search ESCAPE '\')
                 OR (process_name IS NOT NULL AND process_id > 0 AND (process_name || ' (' || CAST(process_id AS TEXT) || ')') LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_id > 0 AND ('PID ' || CAST(process_id AS TEXT)) LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (@matchDiskScan = 1 AND source = 2 AND process_id <= 0 AND (process_name IS NULL OR length(trim(process_name)) = 0)))
                """);
            parameters.Add(new SqliteParameter("@search", pattern));
            parameters.Add(new SqliteParameter("@matchDiskScan", matchesDiskScanLabel ? 1 : 0));
        }

        if (TelemetryFilterSqlBuilder.TryBuildWhereFragment(
            TelemetryPageTab.Artifacts,
            filterGroup,
            parameters,
            out string filterGroupFragment,
            hasDiskBacking))
        {
            conditions.Add(filterGroupFragment);
        }

        string whereClause = conditions.Count > 0 ? "WHERE " + string.Join(" AND ", conditions) : string.Empty;
        string orderByClause = BuildArtifactOrderByClause(sortColumn, sortDescending, hasDiskBacking);

        int totalCount;
        if (conditions.Count == 0)
        {
            totalCount = ReadCountersLocked().Artifacts;
        }
        else if (hasDiskBacking
            && conditions.Count == 1
            && string.IsNullOrEmpty(searchText)
            && string.Equals(filterKey, "Extractable", StringComparison.OrdinalIgnoreCase))
        {
            totalCount = ReadCountersLocked().ExtractableArtifacts;
        }
        else
        {
            totalCount = ExecuteCountWithParametersLocked($"SELECT COUNT(*) FROM artifacts {whereClause};", parameters);
        }

        int totalPages = Math.Max(1, (totalCount + pageSize - 1) / pageSize);
        int effectivePage = Math.Clamp(requestedPage, 1, totalPages);
        int? locatedRowIndex = null;

        string? locatePath = TryParseLocateArtifactPath(locateItemKey);
        if (totalCount > 0 && !string.IsNullOrWhiteSpace(locatePath))
        {
            long? index = LocateRowIndexLocked(
                $"SELECT normalized_path, (ROW_NUMBER() OVER (ORDER BY {orderByClause}) - 1) AS idx FROM artifacts {whereClause}",
                "normalized_path = @locateKey COLLATE NOCASE",
                parameters,
                "@locateKey",
                locatePath);
            if (index.HasValue)
            {
                effectivePage = (int)(index.Value / pageSize) + 1;
                locatedRowIndex = (int)(index.Value % pageSize);
            }
        }

        int offset = (effectivePage - 1) * pageSize;
        string artifactSql = offset > 0
            ? BuildDeferredJoinPageSql("artifacts", "normalized_path", ArtifactSelectColumns, whereClause, orderByClause)
            : $"""
              SELECT {ArtifactSelectColumns}
              FROM artifacts
              {whereClause}
              ORDER BY {orderByClause}
              LIMIT @limit OFFSET @offset;
              """;
        List<TelemetryArtifactRecord> rows = ReadArtifactsLocked(
            artifactSql,
            parameters,
            pageSize,
            offset,
            hasDiskBacking);

        var pids = new HashSet<int>();
        for (int i = 0; i < rows.Count; i++)
        {
            if (rows[i].ProcessId > 0)
            {
                pids.Add(rows[i].ProcessId);
            }
        }

        Dictionary<int, string> pidPaths = QueryProcessImagePathsByPidLocked(pids);
        Dictionary<string, string>? icons = includeIcons ? QueryIconsForPathsLocked(pidPaths.Values) : null;

        return new TelemetryPageResponse(
            SandboxId: SandboxId,
            Tab: TelemetryPageTab.Artifacts,
            Page: effectivePage,
            PageSize: pageSize,
            TotalCount: totalCount,
            TotalPages: totalPages,
            LastSequence: CurrentGlobalSequence,
            LocatedRowIndexOnPage: locatedRowIndex,
            Artifacts: rows,
            ProcessImagePathsByPid: pidPaths,
            ProcessIconsBase64: icons);
    }

    private TelemetryPageResponse QueryFilesPageLocked(
        int requestedPage,
        int pageSize,
        string searchText,
        string filterKey,
        string? sortColumn,
        bool sortDescending,
        string? locateItemKey,
        bool includeIcons,
        TelemetryFilterGroup? filterGroup,
        long? cursorSequence,
        string? cursorDirection,
        bool hasDiskBacking,
        int scopeProcessId = 0,
        ulong scopeProcessStartKey = 0)
    {
        var conditions = new List<string>(4);
        var parameters = new List<SqliteParameter>(8);

        switch (filterKey.ToUpperInvariant())
        {
            case "CREATED":
                conditions.Add("UPPER(action) = 'CREATED'");
                break;
            case "MODIFIED":
                conditions.Add("UPPER(action) = 'MODIFIED'");
                break;
            case "DELETED":
                conditions.Add("UPPER(action) = 'DELETED'");
                break;
            case "EXTRACTABLE":
                conditions.Add(hasDiskBacking ? "can_extract = 1" : HostOnlyFileExtractableSql);
                break;
            case "FLAGGED":
                conditions.Add(hasDiskBacking
                    ? "(can_extract = 1 OR UPPER(action) = 'DELETED')"
                    : $"({HostOnlyFileExtractableSql} OR UPPER(action) = 'DELETED')");
                break;
        }

        AddProcessScopeCondition(conditions, parameters, scopeProcessId, scopeProcessStartKey);

        if (!string.IsNullOrEmpty(searchText))
        {
            string pattern = BuildLikePattern(searchText);
            bool matchCreated = ContainsOrdinalIgnoreCase("Created", searchText) || ContainsOrdinalIgnoreCase("已创建", searchText);
            bool matchModified = ContainsOrdinalIgnoreCase("Modified", searchText) || ContainsOrdinalIgnoreCase("已修改", searchText);
            bool matchDeleted = ContainsOrdinalIgnoreCase("Deleted", searchText) || ContainsOrdinalIgnoreCase("已删除", searchText);
            bool matchRenamed = ContainsOrdinalIgnoreCase("Renamed", searchText) || ContainsOrdinalIgnoreCase("已重命名", searchText);
            bool matchDiskScan = MatchesDiskScanSearchTerm(searchText);

            conditions.Add("""
                (path LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR action LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR (sha256 IS NOT NULL AND sha256 LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_name IS NOT NULL AND process_name LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_id > 0 AND CAST(process_id AS TEXT) LIKE @search ESCAPE '\')
                 OR (process_name IS NOT NULL AND process_id > 0 AND (process_name || ' (' || CAST(process_id AS TEXT) || ')') LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_id > 0 AND ('PID ' || CAST(process_id AS TEXT)) LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (@matchCreated = 1 AND UPPER(action) IN ('CREATED', 'CREATE'))
                 OR (@matchModified = 1 AND UPPER(action) IN ('MODIFIED', 'MODIFY', 'WRITE'))
                 OR (@matchDeleted = 1 AND UPPER(action) IN ('DELETED', 'DELETE'))
                 OR (@matchRenamed = 1 AND UPPER(action) IN ('RENAMED', 'RENAME'))
                 OR (@matchDiskScan = 1 AND source = 2 AND process_id <= 0 AND (process_name IS NULL OR length(trim(process_name)) = 0)))
                """);
            parameters.Add(new SqliteParameter("@search", pattern));
            parameters.Add(new SqliteParameter("@matchCreated", matchCreated ? 1 : 0));
            parameters.Add(new SqliteParameter("@matchModified", matchModified ? 1 : 0));
            parameters.Add(new SqliteParameter("@matchDeleted", matchDeleted ? 1 : 0));
            parameters.Add(new SqliteParameter("@matchRenamed", matchRenamed ? 1 : 0));
            parameters.Add(new SqliteParameter("@matchDiskScan", matchDiskScan ? 1 : 0));
        }

        if (TelemetryFilterSqlBuilder.TryBuildWhereFragment(
            TelemetryPageTab.Files,
            filterGroup,
            parameters,
            out string filterGroupFragment,
            hasDiskBacking))
        {
            conditions.Add(filterGroupFragment);
        }

        string whereClause = conditions.Count > 0 ? "WHERE " + string.Join(" AND ", conditions) : string.Empty;
        string orderByClause = BuildFileOrderByClause(sortColumn, sortDescending);

        int totalCount = conditions.Count == 0
            ? ReadCountersLocked().Files
            : ExecuteCountWithParametersLocked($"SELECT COUNT(*) FROM file_events {whereClause};", parameters);
        int totalPages = Math.Max(1, (totalCount + pageSize - 1) / pageSize);
        int effectivePage = Math.Clamp(requestedPage, 1, totalPages);
        int? locatedRowIndex = null;

        long? locateSeq = TryParseLocateLong(locateItemKey, "file:");
        if (totalCount > 0 && locateSeq.HasValue)
        {
            long? index = LocateSequenceRowIndexLocked(
                "file_events",
                conditions,
                parameters,
                sortColumn,
                sortDescending,
                orderByClause,
                locateSeq.Value);
            if (index.HasValue)
            {
                effectivePage = (int)(index.Value / pageSize) + 1;
                locatedRowIndex = (int)(index.Value % pageSize);
            }
        }

        string fileSelectCols = hasDiskBacking ? FileEventSelectColumns : FileEventSelectColumnsWithHostVerified;
        List<TelemetryFileEvent> rows;
        if (TryBuildKeysetCursorQuery(
            "file_events",
            fileSelectCols,
            conditions,
            parameters,
            sortColumn,
            sortDescending,
            cursorSequence,
            cursorDirection,
            locateSeq,
            out string cursorSql,
            out List<SqliteParameter> cursorParams,
            out bool reverseRows))
        {
            rows = ReadFileEventsLocked(cursorSql, cursorParams, pageSize, offset: null, hasDiskBacking: hasDiskBacking);
            if (reverseRows && rows.Count > 1)
            {
                rows.Reverse();
            }
        }
        else
        {
            int offset = (effectivePage - 1) * pageSize;
            string sql = offset > 0
                ? BuildDeferredJoinPageSql(
                    "file_events",
                    "sequence",
                    FileEventSelectColumns,
                    whereClause,
                    orderByClause,
                    extraOuterSelectExpression: hasDiskBacking ? null : BuildFileEventHostVerifiedSelectExpr("e"))
                : $"""
                  SELECT {fileSelectCols}
                  FROM file_events
                  {whereClause}
                  ORDER BY {orderByClause}
                  LIMIT @limit OFFSET @offset;
                  """;
            rows = ReadFileEventsLocked(sql, parameters, pageSize, offset, hasDiskBacking);
        }

        var pids = new HashSet<int>();
        for (int i = 0; i < rows.Count; i++)
        {
            if (rows[i].ProcessId > 0)
            {
                pids.Add(rows[i].ProcessId);
            }
        }

        Dictionary<int, string> pidPaths = QueryProcessImagePathsByPidLocked(pids);
        Dictionary<string, string>? icons = includeIcons ? QueryIconsForPathsLocked(pidPaths.Values) : null;

        return new TelemetryPageResponse(
            SandboxId: SandboxId,
            Tab: TelemetryPageTab.Files,
            Page: effectivePage,
            PageSize: pageSize,
            TotalCount: totalCount,
            TotalPages: totalPages,
            LastSequence: CurrentGlobalSequence,
            LocatedRowIndexOnPage: locatedRowIndex,
            Files: rows,
            ProcessImagePathsByPid: pidPaths,
            ProcessIconsBase64: icons);
    }

    private TelemetryPageResponse QueryRegistryPageLocked(
        int requestedPage,
        int pageSize,
        string searchText,
        string filterKey,
        string? sortColumn,
        bool sortDescending,
        string? locateItemKey,
        bool includeIcons,
        TelemetryFilterGroup? filterGroup,
        long? cursorSequence,
        string? cursorDirection,
        int scopeProcessId = 0,
        ulong scopeProcessStartKey = 0)
    {
        var conditions = new List<string>(4);
        var parameters = new List<SqliteParameter>(4);
        AddProcessScopeCondition(conditions, parameters, scopeProcessId, scopeProcessStartKey);

        switch (filterKey.ToUpperInvariant())
        {
            case "PERSISTENCE":
                conditions.Add("is_persistence = 1");
                break;
            case "SETVALUE":
                conditions.Add("(UPPER(action) IN ('SETVALUE', 'MODIFIED') OR (UPPER(action) = 'CREATED' AND value_name IS NOT NULL AND length(trim(value_name)) > 0))");
                break;
            case "CREATEKEY":
                conditions.Add("UPPER(action) IN ('CREATEKEY', 'CREATED')");
                break;
            case "DELETE":
                conditions.Add("action LIKE '%Delete%' COLLATE NOCASE");
                break;
        }

        if (!string.IsNullOrEmpty(searchText))
        {
            string pattern = BuildLikePattern(searchText);
            bool matchDiskScan = MatchesDiskScanSearchTerm(searchText);
            conditions.Add("""
                (key_path LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR action LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR (value_name IS NOT NULL AND value_name LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (value_data IS NOT NULL AND value_data LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_name IS NOT NULL AND process_name LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_id > 0 AND CAST(process_id AS TEXT) LIKE @search ESCAPE '\')
                 OR (process_name IS NOT NULL AND process_id > 0 AND (process_name || ' (' || CAST(process_id AS TEXT) || ')') LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_id > 0 AND ('PID ' || CAST(process_id AS TEXT)) LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (@matchDiskScan = 1 AND source = 2 AND process_id <= 0 AND (process_name IS NULL OR length(trim(process_name)) = 0)))
                """);
            parameters.Add(new SqliteParameter("@search", pattern));
            parameters.Add(new SqliteParameter("@matchDiskScan", matchDiskScan ? 1 : 0));
        }

        if (TelemetryFilterSqlBuilder.TryBuildWhereFragment(
            TelemetryPageTab.Registry,
            filterGroup,
            parameters,
            out string filterGroupFragment))
        {
            conditions.Add(filterGroupFragment);
        }

        string whereClause = conditions.Count > 0 ? "WHERE " + string.Join(" AND ", conditions) : string.Empty;
        string orderByClause = BuildRegistryOrderByClause(sortColumn, sortDescending);

        int totalCount;
        if (conditions.Count == 0)
        {
            totalCount = ReadCountersLocked().Registry;
        }
        else if (conditions.Count == 1
            && string.IsNullOrEmpty(searchText)
            && string.Equals(filterKey, "Persistence", StringComparison.OrdinalIgnoreCase))
        {
            totalCount = ReadCountersLocked().PersistenceReg;
        }
        else
        {
            totalCount = ExecuteCountWithParametersLocked($"SELECT COUNT(*) FROM registry_events {whereClause};", parameters);
        }

        int totalPages = Math.Max(1, (totalCount + pageSize - 1) / pageSize);
        int effectivePage = Math.Clamp(requestedPage, 1, totalPages);
        int? locatedRowIndex = null;

        long? locateSeq = TryParseLocateLong(locateItemKey, "reg:");
        if (totalCount > 0 && locateSeq.HasValue)
        {
            long? index = LocateSequenceRowIndexLocked(
                "registry_events",
                conditions,
                parameters,
                sortColumn,
                sortDescending,
                orderByClause,
                locateSeq.Value);
            if (index.HasValue)
            {
                effectivePage = (int)(index.Value / pageSize) + 1;
                locatedRowIndex = (int)(index.Value % pageSize);
            }
        }

        List<TelemetryRegistryEvent> rows;
        if (TryBuildKeysetCursorQuery(
            "registry_events",
            RegistryEventSelectColumns,
            conditions,
            parameters,
            sortColumn,
            sortDescending,
            cursorSequence,
            cursorDirection,
            locateSeq,
            out string cursorSql,
            out List<SqliteParameter> cursorParams,
            out bool reverseRows))
        {
            rows = ReadRegistryEventsLocked(cursorSql, cursorParams, pageSize, offset: null);
            if (reverseRows && rows.Count > 1)
            {
                rows.Reverse();
            }
        }
        else
        {
            int offset = (effectivePage - 1) * pageSize;
            string sql = offset > 0
                ? BuildDeferredJoinPageSql("registry_events", "sequence", RegistryEventSelectColumns, whereClause, orderByClause)
                : $"""
                  SELECT {RegistryEventSelectColumns}
                  FROM registry_events
                  {whereClause}
                  ORDER BY {orderByClause}
                  LIMIT @limit OFFSET @offset;
                  """;
            rows = ReadRegistryEventsLocked(sql, parameters, pageSize, offset);
        }

        var pids = new HashSet<int>();
        for (int i = 0; i < rows.Count; i++)
        {
            if (rows[i].ProcessId > 0)
            {
                pids.Add(rows[i].ProcessId);
            }
        }

        Dictionary<int, string> pidPaths = QueryProcessImagePathsByPidLocked(pids);
        Dictionary<string, string>? icons = includeIcons ? QueryIconsForPathsLocked(pidPaths.Values) : null;

        return new TelemetryPageResponse(
            SandboxId: SandboxId,
            Tab: TelemetryPageTab.Registry,
            Page: effectivePage,
            PageSize: pageSize,
            TotalCount: totalCount,
            TotalPages: totalPages,
            LastSequence: CurrentGlobalSequence,
            LocatedRowIndexOnPage: locatedRowIndex,
            Registry: rows,
            ProcessImagePathsByPid: pidPaths,
            ProcessIconsBase64: icons);
    }

    private TelemetryPageResponse QueryNetworkPageLocked(
        int requestedPage,
        int pageSize,
        string searchText,
        string filterKey,
        string? sortColumn,
        bool sortDescending,
        string? locateItemKey,
        bool includeIcons,
        TelemetryFilterGroup? filterGroup,
        long? cursorSequence,
        string? cursorDirection,
        int scopeProcessId = 0,
        ulong scopeProcessStartKey = 0)
    {
        var conditions = new List<string>(4);
        var parameters = new List<SqliteParameter>(4);
        AddProcessScopeCondition(conditions, parameters, scopeProcessId, scopeProcessStartKey);

        switch (filterKey.ToUpperInvariant())
        {
            case "BLOCKED":
                conditions.Add("is_blocked = 1");
                break;
            case "ALLOWED":
                conditions.Add("is_blocked = 0");
                break;
            case "TCP":
                conditions.Add("UPPER(protocol) = 'TCP'");
                break;
            case "UDP":
                conditions.Add("UPPER(protocol) = 'UDP'");
                break;
            case "DNS":
                conditions.Add("UPPER(protocol) = 'DNS'");
                break;
        }

        if (!string.IsNullOrEmpty(searchText))
        {
            string pattern = BuildLikePattern(searchText);
            conditions.Add("""
                (remote_endpoint LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR (domain_name IS NOT NULL AND domain_name LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR protocol LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR CAST(remote_port AS TEXT) LIKE @search ESCAPE '\'
                 OR (process_name IS NOT NULL AND process_name LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_id > 0 AND CAST(process_id AS TEXT) LIKE @search ESCAPE '\')
                 OR (process_name IS NOT NULL AND process_id > 0 AND (process_name || ' (' || CAST(process_id AS TEXT) || ')') LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_id > 0 AND ('PID ' || CAST(process_id AS TEXT)) LIKE @search ESCAPE '\' COLLATE NOCASE))
                """);
            parameters.Add(new SqliteParameter("@search", pattern));
        }

        if (TelemetryFilterSqlBuilder.TryBuildWhereFragment(
            TelemetryPageTab.Network,
            filterGroup,
            parameters,
            out string filterGroupFragment))
        {
            conditions.Add(filterGroupFragment);
        }

        string whereClause = conditions.Count > 0 ? "WHERE " + string.Join(" AND ", conditions) : string.Empty;
        string orderByClause = BuildNetworkOrderByClause(sortColumn, sortDescending);

        int totalCount;
        if (conditions.Count == 0)
        {
            totalCount = ReadCountersLocked().Network;
        }
        else if (conditions.Count == 1 && string.IsNullOrEmpty(searchText) && string.Equals(filterKey, "Blocked", StringComparison.OrdinalIgnoreCase))
        {
            totalCount = ReadCountersLocked().BlockedNet;
        }
        else if (conditions.Count == 1 && string.IsNullOrEmpty(searchText) && string.Equals(filterKey, "Allowed", StringComparison.OrdinalIgnoreCase))
        {
            SandboxCounterSnapshot c = ReadCountersLocked();
            totalCount = Math.Max(0, c.Network - c.BlockedNet);
        }
        else
        {
            totalCount = ExecuteCountWithParametersLocked($"SELECT COUNT(*) FROM network_events {whereClause};", parameters);
        }

        int totalPages = Math.Max(1, (totalCount + pageSize - 1) / pageSize);
        int effectivePage = Math.Clamp(requestedPage, 1, totalPages);
        int? locatedRowIndex = null;

        long? locateSeq = TryParseLocateLong(locateItemKey, "net:");
        if (totalCount > 0 && locateSeq.HasValue)
        {
            long? index = LocateSequenceRowIndexLocked(
                "network_events",
                conditions,
                parameters,
                sortColumn,
                sortDescending,
                orderByClause,
                locateSeq.Value);
            if (index.HasValue)
            {
                effectivePage = (int)(index.Value / pageSize) + 1;
                locatedRowIndex = (int)(index.Value % pageSize);
            }
        }

        List<TelemetryNetworkEvent> rows;
        if (TryBuildKeysetCursorQuery(
            "network_events",
            NetworkEventSelectColumns,
            conditions,
            parameters,
            sortColumn,
            sortDescending,
            cursorSequence,
            cursorDirection,
            locateSeq,
            out string cursorSql,
            out List<SqliteParameter> cursorParams,
            out bool reverseRows))
        {
            rows = ReadNetworkEventsLocked(cursorSql, cursorParams, pageSize, offset: null);
            if (reverseRows && rows.Count > 1)
            {
                rows.Reverse();
            }
        }
        else
        {
            int offset = (effectivePage - 1) * pageSize;
            string sql = offset > 0
                ? BuildDeferredJoinPageSql("network_events", "sequence", NetworkEventSelectColumns, whereClause, orderByClause)
                : $"""
                  SELECT {NetworkEventSelectColumns}
                  FROM network_events
                  {whereClause}
                  ORDER BY {orderByClause}
                  LIMIT @limit OFFSET @offset;
                  """;
            rows = ReadNetworkEventsLocked(sql, parameters, pageSize, offset);
        }

        var pids = new HashSet<int>();
        for (int i = 0; i < rows.Count; i++)
        {
            if (rows[i].ProcessId > 0)
            {
                pids.Add(rows[i].ProcessId);
            }
        }

        Dictionary<int, string> pidPaths = QueryProcessImagePathsByPidLocked(pids);
        Dictionary<string, string>? icons = includeIcons ? QueryIconsForPathsLocked(pidPaths.Values) : null;

        return new TelemetryPageResponse(
            SandboxId: SandboxId,
            Tab: TelemetryPageTab.Network,
            Page: effectivePage,
            PageSize: pageSize,
            TotalCount: totalCount,
            TotalPages: totalPages,
            LastSequence: CurrentGlobalSequence,
            LocatedRowIndexOnPage: locatedRowIndex,
            Network: rows,
            ProcessImagePathsByPid: pidPaths,
            ProcessIconsBase64: icons);
    }

    private TelemetryPageResponse QueryApiPageLocked(
        int requestedPage,
        int pageSize,
        string searchText,
        string filterKey,
        string? sortColumn,
        bool sortDescending,
        string? locateItemKey,
        bool includeIcons,
        TelemetryFilterGroup? filterGroup,
        long? cursorSequence,
        string? cursorDirection,
        int scopeProcessId = 0,
        ulong scopeProcessStartKey = 0)
    {
        var conditions = new List<string>(4);
        var parameters = new List<SqliteParameter>(4);
        AddProcessScopeCondition(conditions, parameters, scopeProcessId, scopeProcessStartKey);

        if (!string.Equals(filterKey, "All", StringComparison.OrdinalIgnoreCase))
        {
            if (string.Equals(filterKey, "UntrustedCaller", StringComparison.OrdinalIgnoreCase))
            {
                conditions.Add("caller_trust_tier >= 2");
            }
            else if (string.Equals(filterKey, "Flagged", StringComparison.OrdinalIgnoreCase))
            {
                conditions.Add(TelemetryFilterSqlBuilder.ApiFlaggedSqlPredicate);
            }
            else if (filterKey.StartsWith("Flagged:", StringComparison.OrdinalIgnoreCase))
            {
                conditions.Add(TelemetryFilterSqlBuilder.ApiFlaggedSqlPredicate);
                string categoryPart = filterKey["Flagged:".Length..].Trim();
                if (!string.IsNullOrEmpty(categoryPart)
                    && !string.Equals(categoryPart, "All", StringComparison.OrdinalIgnoreCase))
                {
                    if (TelemetryFilterSqlBuilder.TryBuildCanonicalApiCategoryPredicate(categoryPart, out string combinedCat))
                    {
                        conditions.Add(combinedCat);
                    }
                    else
                    {
                        conditions.Add("category = @filterCat COLLATE NOCASE");
                        parameters.Add(new SqliteParameter("@filterCat", categoryPart));
                    }
                }
            }
            else if (TelemetryFilterSqlBuilder.TryBuildCanonicalApiCategoryPredicate(filterKey, out string canonicalPredicate))
            {
                conditions.Add(canonicalPredicate);
            }
            else
            {
                conditions.Add("category = @filterCat COLLATE NOCASE");
                parameters.Add(new SqliteParameter("@filterCat", filterKey));
            }
        }

        if (!string.IsNullOrEmpty(searchText))
        {
            string pattern = BuildLikePattern(searchText);
            conditions.Add("""
                (api_name LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR category LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR (module_name IS NOT NULL AND module_name LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (arguments_summary IS NOT NULL AND arguments_summary LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (return_status IS NOT NULL AND return_status LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (caller_module IS NOT NULL AND caller_module LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (detail IS NOT NULL AND detail LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_name IS NOT NULL AND process_name LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_id > 0 AND CAST(process_id AS TEXT) LIKE @search ESCAPE '\'))
                """);
            parameters.Add(new SqliteParameter("@search", pattern));
        }

        if (TelemetryFilterSqlBuilder.TryBuildWhereFragment(
            TelemetryPageTab.Api,
            filterGroup,
            parameters,
            out string filterGroupFragment))
        {
            conditions.Add(filterGroupFragment);
        }

        string whereClause = conditions.Count > 0 ? "WHERE " + string.Join(" AND ", conditions) : string.Empty;
        string orderByClause = BuildApiOrderByClause(sortColumn, sortDescending);

        int totalCount = conditions.Count == 0
            ? ReadCountersLocked().Api
            : ExecuteCountWithParametersLocked($"SELECT COUNT(*) FROM api_events {whereClause};", parameters);
        int totalPages = Math.Max(1, (totalCount + pageSize - 1) / pageSize);
        int effectivePage = Math.Clamp(requestedPage, 1, totalPages);
        int? locatedRowIndex = null;

        long? locateSeq = TryParseLocateLong(locateItemKey, "api:");
        if (totalCount > 0 && locateSeq.HasValue)
        {
            long? index = LocateSequenceRowIndexLocked(
                "api_events",
                conditions,
                parameters,
                sortColumn,
                sortDescending,
                orderByClause,
                locateSeq.Value);
            if (index.HasValue)
            {
                effectivePage = (int)(index.Value / pageSize) + 1;
                locatedRowIndex = (int)(index.Value % pageSize);
            }
        }

        List<TelemetryApiEvent> rows;
        if (TryBuildKeysetCursorQuery(
            "api_events",
            ApiEventSelectColumns,
            conditions,
            parameters,
            sortColumn,
            sortDescending,
            cursorSequence,
            cursorDirection,
            locateSeq,
            out string cursorSql,
            out List<SqliteParameter> cursorParams,
            out bool reverseRows))
        {
            rows = ReadApiEventsLocked(cursorSql, cursorParams, pageSize, offset: null);
            if (reverseRows && rows.Count > 1)
            {
                rows.Reverse();
            }
        }
        else
        {
            int offset = (effectivePage - 1) * pageSize;
            string sql = offset > 0
                ? BuildDeferredJoinPageSql("api_events", "sequence", ApiEventSelectColumns, whereClause, orderByClause)
                : $"""
                  SELECT {ApiEventSelectColumns}
                  FROM api_events
                  {whereClause}
                  ORDER BY {orderByClause}
                  LIMIT @limit OFFSET @offset;
                  """;
            rows = ReadApiEventsLocked(sql, parameters, pageSize, offset);
        }

        var pids = new HashSet<int>();
        for (int i = 0; i < rows.Count; i++)
        {
            if (rows[i].ProcessId > 0)
            {
                pids.Add(rows[i].ProcessId);
            }
        }

        Dictionary<int, string> pidPaths = QueryProcessImagePathsByPidLocked(pids);
        Dictionary<string, string>? icons = includeIcons ? QueryIconsForPathsLocked(pidPaths.Values) : null;

        return new TelemetryPageResponse(
            SandboxId: SandboxId,
            Tab: TelemetryPageTab.Api,
            Page: effectivePage,
            PageSize: pageSize,
            TotalCount: totalCount,
            TotalPages: totalPages,
            LastSequence: CurrentGlobalSequence,
            LocatedRowIndexOnPage: locatedRowIndex,
            ProcessImagePathsByPid: pidPaths,
            ProcessIconsBase64: icons,
            ApiEvents: rows);
    }

    private TelemetryPageResponse QuerySecuritySignalsPageLocked(
        int requestedPage,
        int pageSize,
        string searchText,
        string filterKey,
        string? sortColumn,
        bool sortDescending,
        string? locateItemKey,
        bool includeIcons,
        TelemetryFilterGroup? filterGroup,
        long? cursorSequence,
        string? cursorDirection,
        int scopeProcessId = 0,
        ulong scopeProcessStartKey = 0)
    {
        var conditions = new List<string>(4);
        var parameters = new List<SqliteParameter>(4);
        AddProcessScopeCondition(conditions, parameters, scopeProcessId, scopeProcessStartKey);

        if (!string.Equals(filterKey, "All", StringComparison.OrdinalIgnoreCase))
        {
            switch (filterKey.ToUpperInvariant())
            {
                case "HOSTVERIFIED" or "HOST":
                    conditions.Add("trust_level = 0");
                    break;
                case "GUESTREPORTED" or "GUEST":
                    conditions.Add("trust_level = 1");
                    break;
                case "CRITICAL":
                    conditions.Add("severity = 4");
                    break;
                case "HIGH":
                    conditions.Add("severity = 3");
                    break;
                case "HIGHORCRITICAL" or "HIGHCRITICAL":
                    conditions.Add("severity >= 3");
                    break;
                case "MEDIUM":
                    conditions.Add("severity = 2");
                    break;
                case "LOW":
                    conditions.Add("severity = 1");
                    break;
                case "INFO":
                    conditions.Add("severity = 0");
                    break;
                case "ALERT" or "ALERTS" or "SUSPICIOUS":
                    conditions.Add("severity >= 2");
                    break;
                default:
                    conditions.Add("category = @filterCat COLLATE NOCASE");
                    parameters.Add(new SqliteParameter("@filterCat", filterKey));
                    break;
            }
        }

        if (!string.IsNullOrEmpty(searchText))
        {
            string pattern = BuildLikePattern(searchText);
            conditions.Add("""
                (signal_code LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR category LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR summary LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR (detail IS NOT NULL AND detail LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_name IS NOT NULL AND process_name LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_id > 0 AND CAST(process_id AS TEXT) LIKE @search ESCAPE '\'))
                """);
            parameters.Add(new SqliteParameter("@search", pattern));
        }

        if (TelemetryFilterSqlBuilder.TryBuildWhereFragment(
            TelemetryPageTab.SecuritySignals,
            filterGroup,
            parameters,
            out string filterGroupFragment))
        {
            conditions.Add(filterGroupFragment);
        }

        string whereClause = conditions.Count > 0 ? "WHERE " + string.Join(" AND ", conditions) : string.Empty;
        string orderByClause = BuildSecuritySignalOrderByClause(sortColumn, sortDescending);

        int totalCount = conditions.Count == 0
            ? ReadCountersLocked().SecuritySignals
            : ExecuteCountWithParametersLocked($"SELECT COUNT(*) FROM security_signals {whereClause};", parameters);
        int totalPages = Math.Max(1, (totalCount + pageSize - 1) / pageSize);
        int effectivePage = Math.Clamp(requestedPage, 1, totalPages);
        int? locatedRowIndex = null;

        long? locateSeq = TryParseLocateLong(locateItemKey, "sig:")
            ?? TryParseLocateLong(locateItemKey, "signal:");
        if (totalCount > 0 && locateSeq.HasValue)
        {
            long? index = LocateSequenceRowIndexLocked(
                "security_signals",
                conditions,
                parameters,
                sortColumn,
                sortDescending,
                orderByClause,
                locateSeq.Value);
            if (index.HasValue)
            {
                effectivePage = (int)(index.Value / pageSize) + 1;
                locatedRowIndex = (int)(index.Value % pageSize);
            }
        }

        List<TelemetrySecuritySignal> rows;
        if (TryBuildKeysetCursorQuery(
            "security_signals",
            SecuritySignalSelectColumns,
            conditions,
            parameters,
            sortColumn,
            sortDescending,
            cursorSequence,
            cursorDirection,
            locateSeq,
            out string cursorSql,
            out List<SqliteParameter> cursorParams,
            out bool reverseRows))
        {
            rows = ReadSecuritySignalsLocked(cursorSql, cursorParams, pageSize, offset: null);
            if (reverseRows && rows.Count > 1)
            {
                rows.Reverse();
            }
        }
        else
        {
            int offset = (effectivePage - 1) * pageSize;
            string sql = offset > 0
                ? BuildDeferredJoinPageSql("security_signals", "sequence", SecuritySignalSelectColumns, whereClause, orderByClause)
                : $"""
                  SELECT {SecuritySignalSelectColumns}
                  FROM security_signals
                  {whereClause}
                  ORDER BY {orderByClause}
                  LIMIT @limit OFFSET @offset;
                  """;
            rows = ReadSecuritySignalsLocked(sql, parameters, pageSize, offset);
        }

        var pids = new HashSet<int>();
        for (int i = 0; i < rows.Count; i++)
        {
            if (rows[i].ProcessId > 0)
            {
                pids.Add(rows[i].ProcessId);
            }
        }

        Dictionary<int, string> pidPaths = QueryProcessImagePathsByPidLocked(pids);
        Dictionary<string, string>? icons = includeIcons ? QueryIconsForPathsLocked(pidPaths.Values) : null;

        return new TelemetryPageResponse(
            SandboxId: SandboxId,
            Tab: TelemetryPageTab.SecuritySignals,
            Page: effectivePage,
            PageSize: pageSize,
            TotalCount: totalCount,
            TotalPages: totalPages,
            LastSequence: CurrentGlobalSequence,
            LocatedRowIndexOnPage: locatedRowIndex,
            ProcessImagePathsByPid: pidPaths,
            ProcessIconsBase64: icons,
            SecuritySignals: rows);
    }

    private static bool IsDefaultSequenceSort(string? sortColumn) =>
        string.IsNullOrEmpty(sortColumn)
        || string.Equals(sortColumn, "seq", StringComparison.OrdinalIgnoreCase)
        || string.Equals(sortColumn, "sequence", StringComparison.OrdinalIgnoreCase);

    private long? LocateSequenceRowIndexLocked(
        string tableName,
        List<string> conditions,
        List<SqliteParameter> baseParameters,
        string? sortColumn,
        bool sortDescending,
        string orderByClause,
        long targetSeq)
    {
        if (IsDefaultSequenceSort(sortColumn))
        {
            string andExisting = conditions.Count > 0 ? " AND " + string.Join(" AND ", conditions) : string.Empty;
            using (SqliteCommand existsCmd = _readConnection.CreateCommand())
            {
                existsCmd.CommandText = $"SELECT 1 FROM {tableName} WHERE sequence = @targetSeq{andExisting} LIMIT 1;";
                AddClonedParameters(existsCmd, baseParameters);
                existsCmd.Parameters.AddWithValue("@targetSeq", targetSeq);
                if (existsCmd.ExecuteScalar() is null or DBNull)
                {
                    return null;
                }
            }

            string cmpOp = sortDescending ? ">" : "<";
            using SqliteCommand countCmd = _readConnection.CreateCommand();
            countCmd.CommandText = $"SELECT COUNT(*) FROM {tableName} WHERE sequence {cmpOp} @targetSeq{andExisting};";
            AddClonedParameters(countCmd, baseParameters);
            countCmd.Parameters.AddWithValue("@targetSeq", targetSeq);
            object? scalar = countCmd.ExecuteScalar();
            return scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }

        string whereClause = conditions.Count > 0 ? "WHERE " + string.Join(" AND ", conditions) : string.Empty;
        return LocateRowIndexLocked(
            $"SELECT sequence, (ROW_NUMBER() OVER (ORDER BY {orderByClause}) - 1) AS idx FROM {tableName} {whereClause}",
            "sequence = @locateKey",
            baseParameters,
            "@locateKey",
            targetSeq);
    }

    private static bool TryBuildKeysetCursorQuery(
        string tableName,
        string selectColumns,
        List<string> baseConditions,
        List<SqliteParameter> baseParameters,
        string? sortColumn,
        bool sortDescending,
        long? cursorSequence,
        string? cursorDirection,
        long? locateSeq,
        out string sql,
        out List<SqliteParameter> effectiveParameters,
        out bool reverseResults)
    {
        sql = string.Empty;
        effectiveParameters = baseParameters;
        reverseResults = false;

        if (!cursorSequence.HasValue || locateSeq.HasValue || !IsDefaultSequenceSort(sortColumn))
        {
            return false;
        }

        bool isPrev = string.Equals(cursorDirection, TelemetryCursorDirections.Previous, StringComparison.OrdinalIgnoreCase);
        string cmpOp;
        string dir;
        if (sortDescending)
        {
            if (isPrev)
            {
                cmpOp = ">";
                dir = "ASC";
                reverseResults = true;
            }
            else
            {
                cmpOp = "<";
                dir = "DESC";
            }
        }
        else
        {
            if (isPrev)
            {
                cmpOp = "<";
                dir = "DESC";
                reverseResults = true;
            }
            else
            {
                cmpOp = ">";
                dir = "ASC";
            }
        }

        var cursorConditions = new List<string>(baseConditions.Count + 1);
        cursorConditions.AddRange(baseConditions);
        cursorConditions.Add($"sequence {cmpOp} @cursorSeq");

        effectiveParameters = new List<SqliteParameter>(baseParameters.Count + 1);
        effectiveParameters.AddRange(baseParameters);
        effectiveParameters.Add(new SqliteParameter("@cursorSeq", cursorSequence.Value));

        string whereClause = "WHERE " + string.Join(" AND ", cursorConditions);
        sql = $"""
            SELECT {selectColumns}
            FROM {tableName}
            {whereClause}
            ORDER BY sequence {dir}
            LIMIT @limit;
            """;
        return true;
    }

    private static string BuildDeferredJoinPageSql(
        string tableName,
        string pkColumn,
        string selectColumns,
        string whereClause,
        string orderByClause,
        string? extraOuterSelectExpression = null)
    {
        string aliasedSelect = PrefixColumnsWithAlias(selectColumns, "e");
        if (!string.IsNullOrWhiteSpace(extraOuterSelectExpression))
        {
            aliasedSelect = $"{aliasedSelect}, {extraOuterSelectExpression}";
        }

        return $"""
            WITH page_keys(k, ord) AS (
                SELECT {pkColumn}, ROW_NUMBER() OVER ()
                FROM (
                    SELECT {pkColumn}
                    FROM {tableName}
                    {whereClause}
                    ORDER BY {orderByClause}
                    LIMIT @limit OFFSET @offset
                )
            )
            SELECT {aliasedSelect}
            FROM page_keys p
            INNER JOIN {tableName} e ON e.{pkColumn} = p.k
            ORDER BY p.ord ASC;
            """;
    }

    private static string PrefixColumnsWithAlias(string columnList, string alias)
    {
        string[] parts = columnList.Split(',', StringSplitOptions.RemoveEmptyEntries);
        var sb = new StringBuilder(columnList.Length + (parts.Length * (alias.Length + 1)));
        for (int i = 0; i < parts.Length; i++)
        {
            if (i > 0)
            {
                sb.Append(", ");
            }

            sb.Append(alias).Append('.').Append(parts[i].Trim());
        }

        return sb.ToString();
    }

    private long? LocateProcessRowIndexLocked(
        string whereClause,
        string orderByClause,
        List<SqliteParameter> baseParameters,
        ProcessLocateKey locateKey)
    {
        string rankedSubquery =
            $"SELECT instance_key, process_id, process_start_key, started_at_ticks, boot_seq, (ROW_NUMBER() OVER (ORDER BY {orderByClause}) - 1) AS idx FROM processes {whereClause}";

        string bootPredicate = locateKey.BootSeq.HasValue
            ? $" AND boot_seq = {locateKey.BootSeq.Value.ToString(CultureInfo.InvariantCulture)}"
            : string.Empty;

        if (locateKey.ProcessStartKey.HasValue)
        {
            return LocateRowIndexLocked(
                rankedSubquery,
                $"process_start_key = @locateKey{bootPredicate}",
                baseParameters,
                "@locateKey",
                unchecked((long)locateKey.ProcessStartKey.Value));
        }

        if (locateKey.ProcessId.HasValue && locateKey.StartedAtTicks.HasValue)
        {
            return LocateRowIndexLocked(
                rankedSubquery,
                $"process_id = @locateKey AND started_at_ticks = {locateKey.StartedAtTicks.Value.ToString(CultureInfo.InvariantCulture)}{bootPredicate}",
                baseParameters,
                "@locateKey",
                locateKey.ProcessId.Value);
        }

        if (locateKey.ProcessId.HasValue)
        {
            return LocateRowIndexLocked(
                rankedSubquery,
                $"process_id = @locateKey{bootPredicate}",
                baseParameters,
                "@locateKey",
                locateKey.ProcessId.Value);
        }

        return null;
    }

    private long ExecuteReadScalarLongLocked(string sql)
    {
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = sql;
        object? scalar = cmd.ExecuteScalar();
        return scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
    }

    private long? LocateRowIndexLocked(
        string rankedSubquerySql,
        string matchPredicateSql,
        List<SqliteParameter> baseParameters,
        string locateParameterName,
        object locateParameterValue)
    {
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = $"SELECT idx FROM ({rankedSubquerySql}) WHERE {matchPredicateSql} LIMIT 1;";
        AddClonedParameters(cmd, baseParameters);
        cmd.Parameters.AddWithValue(locateParameterName, locateParameterValue);

        object? scalar = cmd.ExecuteScalar();
        return scalar is null or DBNull
            ? null
            : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
    }

    private int ExecuteCountWithParametersLocked(string sql, List<SqliteParameter> parameters)
    {
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = sql;
        AddClonedParameters(cmd, parameters);
        object? scalar = cmd.ExecuteScalar();
        return scalar is null or DBNull ? 0 : Convert.ToInt32(scalar, CultureInfo.InvariantCulture);
    }

    private Dictionary<int, string> QueryProcessImagePathsByPidLocked(IEnumerable<int> pids)
    {
        var distinct = new List<int>();
        var seen = new HashSet<int>();
        foreach (int pid in pids)
        {
            if (pid > 0 && seen.Add(pid))
            {
                distinct.Add(pid);
            }
        }

        var result = new Dictionary<int, string>();
        if (distinct.Count == 0)
        {
            return result;
        }

        const int ChunkSize = 250;
        for (int start = 0; start < distinct.Count; start += ChunkSize)
        {
            int count = Math.Min(ChunkSize, distinct.Count - start);
            using SqliteCommand cmd = _readConnection.CreateCommand();
            var inClause = new StringBuilder(count * 5);

            for (int i = 0; i < count; i++)
            {
                if (i > 0)
                {
                    inClause.Append(", ");
                }

                string paramName = string.Create(CultureInfo.InvariantCulture, $"@p{i}");
                inClause.Append(paramName);
                cmd.Parameters.AddWithValue(paramName, distinct[start + i]);
            }

            cmd.CommandText = $"""
                SELECT process_id, image_path
                FROM processes
                WHERE process_id IN ({inClause})
                  AND image_path IS NOT NULL
                  AND length(trim(image_path)) > 0
                ORDER BY is_alive ASC, started_at_ticks ASC;
                """;

            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                int pid = reader.GetInt32(0);
                string path = TruncateNonNull(reader.GetString(1).Trim(), MaxPathChars);
                if (!string.IsNullOrEmpty(path))
                {
                    result[pid] = path;
                }
            }
        }

        return result;
    }

    private Dictionary<string, string> QueryIconsForPathsLocked(
        IEnumerable<string?> rawPaths,
        int maxIconJsonBytes = MaxProcessIconsQueryBase64Chars)
    {
        var requested = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string? raw in rawPaths)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            string trimmed = raw.Trim();
            if (seen.Add(trimmed))
            {
                requested.Add(trimmed);
            }
        }

        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (requested.Count == 0 || maxIconJsonBytes <= 0)
        {
            return result;
        }

        int effectiveMaxBytes = Math.Min(maxIconJsonBytes, MaxProcessIconsQueryBase64Chars);
        var found = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        int totalBase64Chars = 0;
        const int ChunkSize = 250;
        for (int start = 0; start < requested.Count && totalBase64Chars < effectiveMaxBytes; start += ChunkSize)
        {
            int count = Math.Min(ChunkSize, requested.Count - start);
            using SqliteCommand cmd = _readConnection.CreateCommand();
            var inClause = new StringBuilder(count * 5);

            for (int i = 0; i < count; i++)
            {
                if (i > 0)
                {
                    inClause.Append(", ");
                }

                string paramName = string.Create(CultureInfo.InvariantCulture, $"@i{i}");
                inClause.Append(paramName);
                cmd.Parameters.AddWithValue(paramName, requested[start + i]);
            }

            cmd.CommandText = $"SELECT image_path, icon_png FROM process_icons WHERE image_path IN ({inClause});";
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string path = TruncateNonNull(reader.GetString(0), MaxPathChars);
                byte[] pngBytes = ReadBlobBytes(reader, 1);
                if (!PngHeaderValidator.IsValidPng(pngBytes))
                {
                    continue;
                }

                string encoded = Convert.ToBase64String(pngBytes);
                int entryBytes = 8 + EstimateJsonUtf8Bytes(path) + EstimateJsonUtf8Bytes(encoded);
                if (totalBase64Chars + entryBytes > effectiveMaxBytes)
                {
                    totalBase64Chars = effectiveMaxBytes;
                    break;
                }

                totalBase64Chars += entryBytes;
                found[path] = encoded;
            }
        }

        int emittedBase64Chars = 0;
        for (int i = 0; i < requested.Count; i++)
        {
            if (found.TryGetValue(requested[i], out string? iconBase64))
            {
                int entryBytes = 8 + EstimateJsonUtf8Bytes(requested[i]) + EstimateJsonUtf8Bytes(iconBase64);
                if (emittedBase64Chars + entryBytes > effectiveMaxBytes)
                {
                    break;
                }

                emittedBase64Chars += entryBytes;
                result[requested[i]] = iconBase64;
            }
        }

        return result;
    }

    private Dictionary<string, string> ReadAllProcessIconsLocked(
        List<string?> preferredProcessPaths,
        int maxIconJsonBytes = MaxProcessIconsQueryBase64Chars)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (maxIconJsonBytes <= 0)
        {
            return result;
        }

        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = string.Create(
            CultureInfo.InvariantCulture,
            $"SELECT image_path, icon_png FROM process_icons LIMIT {MaxProcessIconRows};");

        int totalIconJsonBytes = 0;
        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            string path = TruncateNonNull(reader.GetString(0), MaxPathChars);
            byte[] pngBytes = ReadBlobBytes(reader, 1);
            if (!PngHeaderValidator.IsValidPng(pngBytes))
            {
                continue;
            }

            string encoded = Convert.ToBase64String(pngBytes);
            int entryBytes = 8 + EstimateJsonUtf8Bytes(path) + EstimateJsonUtf8Bytes(encoded);
            if (totalIconJsonBytes + entryBytes > maxIconJsonBytes)
            {
                break;
            }

            totalIconJsonBytes += entryBytes;
            result[path] = encoded;
        }

        // Align keys to exact casing used on processes so Ordinal dictionary lookups also succeed
        // without adding duplicate entries or exceeding the icon JSON byte budget.
        var alignedKeys = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < preferredProcessPaths.Count; i++)
        {
            string? procPath = preferredProcessPaths[i];
            if (!string.IsNullOrWhiteSpace(procPath))
            {
                string trimmed = procPath.Trim();
                if (alignedKeys.Add(trimmed) && result.Remove(trimmed, out string? icon))
                {
                    result[trimmed] = icon;
                }
            }
        }

        return result;
    }

    private List<TelemetryProcessRecord> ReadProcessesLocked(
        string sql,
        List<SqliteParameter>? parameters = null,
        int? limit = null,
        int? offset = null)
    {
        var results = new List<TelemetryProcessRecord>();
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = sql;
        if (parameters is not null)
        {
            AddClonedParameters(cmd, parameters);
        }

        if (limit.HasValue)
        {
            cmd.Parameters.AddWithValue("@limit", limit.Value);
        }

        if (offset.HasValue)
        {
            cmd.Parameters.AddWithValue("@offset", offset.Value);
        }

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(new TelemetryProcessRecord(
                ProcessId: reader.GetInt32(0),
                ParentProcessId: reader.GetInt32(1),
                ImageName: TruncateNonNull(reader.GetString(2), MaxImageNameChars),
                ImagePath: reader.IsDBNull(3) ? null : TruncateNullable(reader.GetString(3), MaxPathChars),
                CommandLine: reader.IsDBNull(4) ? null : TruncateNullable(reader.GetString(4), MaxCommandLineChars),
                StartedAtUtc: FromUtcTicks(reader.GetInt64(5)),
                ExitedAtUtc: reader.IsDBNull(6) ? null : FromUtcTicks(reader.GetInt64(6)),
                ExitCode: reader.IsDBNull(7) ? null : reader.GetInt32(7),
                IsAlive: reader.GetInt32(8) != 0,
                IsTrackedRoot: reader.GetInt32(9) != 0,
                Source: (TelemetrySource)reader.GetInt32(10),
                ProcessStartKey: unchecked((ulong)reader.GetInt64(11)),
                ParentProcessStartKey: unchecked((ulong)reader.GetInt64(12)),
                CreatorProcessId: reader.GetInt32(13),
                CreationMethod: reader.IsDBNull(14) ? null : TruncateNullable(reader.GetString(14), MaxCreationMethodChars),
                BootSeq: reader.FieldCount > 15 && !reader.IsDBNull(15) ? Math.Max(1, reader.GetInt32(15)) : 1));
        }

        AttachStaticProfilesToProcessListLocked(results);
        return results;
    }

    private List<TelemetryArtifactRecord> ReadArtifactsLocked(
        string sql,
        List<SqliteParameter>? parameters = null,
        int? limit = null,
        int? offset = null,
        bool hasDiskBacking = true)
    {
        var results = new List<TelemetryArtifactRecord>();
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = sql;
        if (parameters is not null)
        {
            AddClonedParameters(cmd, parameters);
        }

        if (limit.HasValue)
        {
            cmd.Parameters.AddWithValue("@limit", limit.Value);
        }

        if (offset.HasValue)
        {
            cmd.Parameters.AddWithValue("@offset", offset.Value);
        }

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(ReadArtifactRecord(reader, hasDiskBacking));
        }

        AttachStaticProfilesToArtifactListLocked(results);
        return results;
    }

    private void AttachStaticProfilesToProcessMapLocked(Dictionary<string, TelemetryProcessRecord> processMap)
    {
        if (!HasStaticProfilesTable || processMap.Count == 0)
        {
            return;
        }

        var keys = new List<string>(processMap.Count * 3);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (KeyValuePair<string, TelemetryProcessRecord> pair in processMap)
        {
            CollectProcessStaticProfileLookupKeys(pair.Key, pair.Value, keys, seen);
        }

        Dictionary<string, TelemetryStaticProfileDto> loaded = LoadStaticProfilesByKeysLocked(keys);
        if (loaded.Count == 0)
        {
            return;
        }

        List<string> mapKeys = [.. processMap.Keys];
        for (int i = 0; i < mapKeys.Count; i++)
        {
            string instKey = mapKeys[i];
            TelemetryProcessRecord proc = processMap[instKey];
            TelemetryStaticProfileDto? resolved = ResolveProcessStaticProfile(instKey, proc, loaded);
            if (resolved is not null)
            {
                processMap[instKey] = proc with { StaticProfile = resolved };
            }
        }
    }

    private void AttachStaticProfilesToProcessListLocked(List<TelemetryProcessRecord> processes)
    {
        if (!HasStaticProfilesTable || processes.Count == 0)
        {
            return;
        }

        var keys = new List<string>(processes.Count * 3);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < processes.Count; i++)
        {
            CollectProcessStaticProfileLookupKeys(null, processes[i], keys, seen);
        }

        Dictionary<string, TelemetryStaticProfileDto> loaded = LoadStaticProfilesByKeysLocked(keys);
        if (loaded.Count == 0)
        {
            return;
        }

        for (int i = 0; i < processes.Count; i++)
        {
            TelemetryProcessRecord proc = processes[i];
            TelemetryStaticProfileDto? resolved = ResolveProcessStaticProfile(null, proc, loaded);
            if (resolved is not null)
            {
                processes[i] = proc with { StaticProfile = resolved };
            }
        }
    }

    private void AttachStaticProfilesToArtifactListLocked(List<TelemetryArtifactRecord> artifacts)
    {
        if (!HasStaticProfilesTable || artifacts.Count == 0)
        {
            return;
        }

        var keys = new List<string>(artifacts.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < artifacts.Count; i++)
        {
            string normPath = TrustDampingPolicy.NormalizePath(artifacts[i].NormalizedPath);
            if (normPath.Length > 0)
            {
                string artKey = "art:" + normPath;
                if (seen.Add(artKey))
                {
                    keys.Add(artKey);
                }
            }
        }

        Dictionary<string, TelemetryStaticProfileDto> loaded = LoadStaticProfilesByKeysLocked(keys);
        if (loaded.Count == 0)
        {
            return;
        }

        for (int i = 0; i < artifacts.Count; i++)
        {
            string normPath = TrustDampingPolicy.NormalizePath(artifacts[i].NormalizedPath);
            if (normPath.Length > 0
                && loaded.TryGetValue("art:" + normPath, out TelemetryStaticProfileDto? profile))
            {
                artifacts[i] = artifacts[i] with { StaticProfile = profile };
            }
        }
    }

    private static void CollectProcessStaticProfileLookupKeys(
        string? knownInstanceKey,
        TelemetryProcessRecord proc,
        List<string> keys,
        HashSet<string> seen)
    {
        static void AddKey(string key, List<string> target, HashSet<string> dedup)
        {
            if (key.Length > 0 && dedup.Add(key))
            {
                target.Add(key);
            }
        }

        if (!string.IsNullOrEmpty(knownInstanceKey))
        {
            AddKey("proc:" + knownInstanceKey, keys, seen);
        }

        int bootSeq = Math.Max(1, proc.BootSeq);
        if (proc.ProcessStartKey != 0UL)
        {
            AddKey(string.Create(CultureInfo.InvariantCulture, $"proc:b:{bootSeq}:k:{proc.ProcessStartKey}"), keys, seen);
            AddKey(string.Create(CultureInfo.InvariantCulture, $"proc:k:{proc.ProcessStartKey}"), keys, seen);
        }
        else if (proc.ProcessId > 0)
        {
            long ticks = proc.StartedAtUtc.UtcTicks;
            AddKey(string.Create(CultureInfo.InvariantCulture, $"proc:b:{bootSeq}:p:{proc.ProcessId}:{ticks}"), keys, seen);
            AddKey(string.Create(CultureInfo.InvariantCulture, $"proc:p:{proc.ProcessId}:{ticks}"), keys, seen);
        }

        string normPath = TrustDampingPolicy.NormalizePath(proc.ImagePath);
        if (normPath.Length > 0)
        {
            AddKey("art:" + normPath, keys, seen);
        }
    }

    private static TelemetryStaticProfileDto? ResolveProcessStaticProfile(
        string? knownInstanceKey,
        TelemetryProcessRecord proc,
        Dictionary<string, TelemetryStaticProfileDto> loaded)
    {
        TelemetryStaticProfileDto? procProfile = null;
        if (!string.IsNullOrEmpty(knownInstanceKey))
        {
            _ = loaded.TryGetValue("proc:" + knownInstanceKey, out procProfile);
        }

        int bootSeq = Math.Max(1, proc.BootSeq);
        if (procProfile is null && proc.ProcessStartKey != 0UL)
        {
            if (!loaded.TryGetValue(string.Create(CultureInfo.InvariantCulture, $"proc:b:{bootSeq}:k:{proc.ProcessStartKey}"), out procProfile))
            {
                _ = loaded.TryGetValue(string.Create(CultureInfo.InvariantCulture, $"proc:k:{proc.ProcessStartKey}"), out procProfile);
            }
        }
        else if (procProfile is null && proc.ProcessId > 0)
        {
            long ticks = proc.StartedAtUtc.UtcTicks;
            if (!loaded.TryGetValue(string.Create(CultureInfo.InvariantCulture, $"proc:b:{bootSeq}:p:{proc.ProcessId}:{ticks}"), out procProfile))
            {
                _ = loaded.TryGetValue(string.Create(CultureInfo.InvariantCulture, $"proc:p:{proc.ProcessId}:{ticks}"), out procProfile);
            }
        }

        TelemetryStaticProfileDto? artProfile = null;
        string normPath = TrustDampingPolicy.NormalizePath(proc.ImagePath);
        if (normPath.Length > 0)
        {
            _ = loaded.TryGetValue("art:" + normPath, out artProfile);
        }

        if (procProfile is null)
        {
            return artProfile;
        }

        if (artProfile is null)
        {
            return procProfile;
        }

        // Merge richer artifact static metrics into live process row while preserving
        // live process anomalies, mixed-trust lineage, and signature status.
        bool artHasRicherStatic = artProfile.SourceKind > procProfile.SourceKind
            || (procProfile.ImportCount == 0 && artProfile.ImportCount > 0)
            || (procProfile.MaxEntropy <= 0 && artProfile.MaxEntropy > 0);
        if (!artHasRicherStatic)
        {
            return procProfile;
        }

        return procProfile with
        {
            FormatKind = !string.IsNullOrWhiteSpace(artProfile.FormatKind) ? artProfile.FormatKind : procProfile.FormatKind,
            Architecture = !string.IsNullOrWhiteSpace(artProfile.Architecture) ? artProfile.Architecture : procProfile.Architecture,
            FileSizeBytes = artProfile.FileSizeBytes > 0 ? artProfile.FileSizeBytes : procProfile.FileSizeBytes,
            MaxEntropy = artProfile.MaxEntropy > 0 ? artProfile.MaxEntropy : procProfile.MaxEntropy,
            OverlaySizeBytes = artProfile.OverlaySizeBytes > 0 ? artProfile.OverlaySizeBytes : procProfile.OverlaySizeBytes,
            OverlayEntropy = artProfile.OverlayEntropy ?? procProfile.OverlayEntropy,
            ImportCount = artProfile.ImportCount > 0 ? artProfile.ImportCount : procProfile.ImportCount,
            ExportCount = artProfile.ExportCount > 0 ? artProfile.ExportCount : procProfile.ExportCount,
            ImphashMd5 = !string.IsNullOrWhiteSpace(artProfile.ImphashMd5) ? artProfile.ImphashMd5 : procProfile.ImphashMd5,
            PackerOrRuntimeTag = !string.IsNullOrWhiteSpace(artProfile.PackerOrRuntimeTag) ? artProfile.PackerOrRuntimeTag : procProfile.PackerOrRuntimeTag,
            StructuralFlags = procProfile.StructuralFlags | artProfile.StructuralFlags,
            CapabilityBits = procProfile.CapabilityBits | artProfile.CapabilityBits,
            Capabilities = artProfile.Capabilities is { Count: > 0 } ? artProfile.Capabilities : procProfile.Capabilities,
            AttckIds = artProfile.AttckIds is { Count: > 0 } ? artProfile.AttckIds : procProfile.AttckIds,
            Sha256 = !string.IsNullOrWhiteSpace(artProfile.Sha256) ? artProfile.Sha256 : procProfile.Sha256,
            SourceKind = Math.Max(procProfile.SourceKind, artProfile.SourceKind),
        };
    }

    private Dictionary<string, TelemetryStaticProfileDto> LoadStaticProfilesByKeysLocked(List<string> keys)
    {
        var result = new Dictionary<string, TelemetryStaticProfileDto>(StringComparer.Ordinal);
        if (!HasStaticProfilesTable || keys.Count == 0)
        {
            return result;
        }

        const int ChunkSize = 250;
        for (int start = 0; start < keys.Count; start += ChunkSize)
        {
            int count = Math.Min(ChunkSize, keys.Count - start);
            using SqliteCommand cmd = _readConnection.CreateCommand();
            var inClause = new StringBuilder(count * 6);
            for (int i = 0; i < count; i++)
            {
                if (i > 0)
                {
                    inClause.Append(", ");
                }

                string pName = string.Create(CultureInfo.InvariantCulture, $"@sp{i}");
                inClause.Append(pName);
                cmd.Parameters.AddWithValue(pName, keys[start + i]);
            }

            cmd.CommandText = $"""
                SELECT profile_key, source_kind, signature_trust_tier, signature_valid,
                       verified_publisher_org, signature_anomalies, is_lolbin, is_mixed_trust_lineage,
                       installer_marker, format_kind, architecture, file_size_bytes, max_entropy,
                       overlay_size_bytes, overlay_entropy, import_count, export_count, imphash_md5,
                       packer_or_runtime_tag, structural_flags, capability_bits, capabilities_json,
                       attck_ids_json, sha256
                FROM static_profiles
                WHERE profile_key IN ({inClause});
                """;

            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string key = reader.GetString(0);
                int sourceKind = reader.GetInt32(1);
                var trustTier = (ImageSignatureTrustTier)reader.GetInt32(2);
                bool sigValid = reader.GetInt32(3) != 0;
                string? pubOrg = reader.IsDBNull(4) ? null : reader.GetString(4);
                uint sigAnomalies = unchecked((uint)reader.GetInt64(5));
                bool isLolBin = reader.GetInt32(6) != 0;
                bool isMixedTrust = reader.GetInt32(7) != 0;
                var marker = (PeInstallerRuntimeMarker)reader.GetInt32(8);
                var fmtKind = (StaticArtifactFormatKind)reader.GetInt32(9);
                string? arch = reader.IsDBNull(10) ? null : reader.GetString(10);
                long fileSize = reader.GetInt64(11);
                double maxEntropy = reader.GetDouble(12);
                long overlaySize = reader.GetInt64(13);
                double? overlayEntropy = reader.IsDBNull(14) ? null : reader.GetDouble(14);
                int importCount = reader.GetInt32(15);
                int exportCount = reader.GetInt32(16);
                string? imphash = reader.IsDBNull(17) ? null : reader.GetString(17);
                string? packerTag = reader.IsDBNull(18) ? null : reader.GetString(18);
                uint structFlags = unchecked((uint)reader.GetInt64(19));
                ulong capBits = unchecked((ulong)reader.GetInt64(20));
                string? capsJson = reader.IsDBNull(21) ? null : reader.GetString(21);
                string? attckJson = reader.IsDBNull(22) ? null : reader.GetString(22);
                string? sha256 = reader.IsDBNull(23) ? null : reader.GetString(23);

                IReadOnlyList<TelemetryStaticCapabilityDto>? caps = TryDeserializeStaticCapabilities(capsJson);
                IReadOnlyList<string>? attckIds = TryDeserializeStringList(attckJson);

                result[key] = new TelemetryStaticProfileDto(
                    SignatureTrustTier: trustTier.ToString(),
                    SignatureValid: sigValid,
                    VerifiedPublisherOrg: pubOrg,
                    SignatureAnomalies: sigAnomalies,
                    IsLolBin: isLolBin,
                    IsMixedTrustLineage: isMixedTrust,
                    InstallerMarker: marker != PeInstallerRuntimeMarker.None ? marker.ToString() : null,
                    FormatKind: fmtKind != StaticArtifactFormatKind.Unknown ? fmtKind.ToString() : null,
                    Architecture: arch,
                    FileSizeBytes: fileSize,
                    MaxEntropy: maxEntropy,
                    OverlaySizeBytes: overlaySize,
                    OverlayEntropy: overlayEntropy,
                    ImportCount: importCount,
                    ExportCount: exportCount,
                    ImphashMd5: imphash,
                    PackerOrRuntimeTag: packerTag,
                    StructuralFlags: structFlags,
                    CapabilityBits: capBits,
                    Capabilities: caps,
                    AttckIds: attckIds,
                    Sha256: sha256,
                    SourceKind: sourceKind);
            }
        }

        return result;
    }

    private static IReadOnlyList<TelemetryStaticCapabilityDto>? TryDeserializeStaticCapabilities(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize(
                json,
                ServiceDetectionStorageJsonContext.Default.IReadOnlyListTelemetryStaticCapabilityDto);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private List<TelemetryArtifactRecord> ReadArtifactsLocked(string sql, long cursor, bool hasDiskBacking = true)
    {
        return ReadArtifactsLocked(
            sql,
            [new SqliteParameter("@cursor", cursor)],
            limit: null,
            offset: null,
            hasDiskBacking: hasDiskBacking);
    }

    private List<TelemetryFileEvent> ReadFileEventsLocked(
        string sql,
        long? cursor = null,
        bool hasDiskBacking = true)
    {
        List<SqliteParameter>? parameters = cursor.HasValue
            ? [new SqliteParameter("@cursor", cursor.Value)]
            : null;
        return ReadFileEventsLocked(sql, parameters, limit: null, offset: null, hasDiskBacking: hasDiskBacking);
    }

    private List<TelemetryFileEvent> ReadFileEventsLocked(
        string sql,
        List<SqliteParameter>? parameters,
        int? limit,
        int? offset,
        bool hasDiskBacking = true)
    {
        var results = new List<TelemetryFileEvent>();
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = sql;
        if (parameters is not null)
        {
            AddClonedParameters(cmd, parameters);
        }

        if (limit.HasValue)
        {
            cmd.Parameters.AddWithValue("@limit", limit.Value);
        }

        if (offset.HasValue)
        {
            cmd.Parameters.AddWithValue("@offset", offset.Value);
        }

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            string action = TruncateNonNull(reader.GetString(2), MaxCreationMethodChars);
            TelemetrySource source = (TelemetrySource)reader.GetInt32(9);
            bool rawCanExtract = reader.GetInt32(8) != 0;
            string? oldPath = reader.FieldCount > 10 && !reader.IsDBNull(10)
                ? TruncateNullable(reader.GetString(10), MaxPathChars)
                : null;
            ulong processStartKey = reader.FieldCount > 11 && !reader.IsDBNull(11)
                ? unchecked((ulong)reader.GetInt64(11))
                : 0UL;
            bool isHostVerifiedMemoryCapture = reader.FieldCount > 12 && !reader.IsDBNull(12)
                && reader.GetInt32(12) != 0;
            bool effectiveCanExtract = rawCanExtract && (hasDiskBacking || isHostVerifiedMemoryCapture);

            results.Add(new TelemetryFileEvent(
                Sequence: reader.GetInt64(0),
                TimestampUtc: ParseUtc(reader.GetString(1)),
                Action: action,
                Path: TruncateNonNull(reader.GetString(3), MaxPathChars),
                ProcessName: reader.IsDBNull(4) ? null : TruncateNullable(reader.GetString(4), MaxImageNameChars),
                ProcessId: reader.GetInt32(5),
                SizeBytes: reader.GetInt64(6),
                Sha256: reader.IsDBNull(7) ? null : TruncateNullable(reader.GetString(7), MaxCreationMethodChars),
                CanExtract: effectiveCanExtract,
                Source: source,
                OldPath: oldPath,
                ProcessStartKey: processStartKey));
        }

        return results;
    }

    private List<TelemetryRegistryEvent> ReadRegistryEventsLocked(
        string sql,
        long? cursor = null)
    {
        List<SqliteParameter>? parameters = cursor.HasValue
            ? [new SqliteParameter("@cursor", cursor.Value)]
            : null;
        return ReadRegistryEventsLocked(sql, parameters, limit: null, offset: null);
    }

    private List<TelemetryRegistryEvent> ReadRegistryEventsLocked(
        string sql,
        List<SqliteParameter>? parameters,
        int? limit,
        int? offset)
    {
        var results = new List<TelemetryRegistryEvent>();
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = sql;
        if (parameters is not null)
        {
            AddClonedParameters(cmd, parameters);
        }

        if (limit.HasValue)
        {
            cmd.Parameters.AddWithValue("@limit", limit.Value);
        }

        if (offset.HasValue)
        {
            cmd.Parameters.AddWithValue("@offset", offset.Value);
        }

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(new TelemetryRegistryEvent(
                Sequence: reader.GetInt64(0),
                TimestampUtc: ParseUtc(reader.GetString(1)),
                Action: TruncateNonNull(reader.GetString(2), MaxCreationMethodChars),
                KeyPath: TruncateNonNull(reader.GetString(3), MaxPathChars),
                ValueName: reader.IsDBNull(4) ? null : TruncateNullable(reader.GetString(4), MaxImageNameChars),
                ValueData: reader.IsDBNull(5) ? null : TruncateNullable(reader.GetString(5), MaxValueDataChars),
                ProcessName: reader.IsDBNull(6) ? null : TruncateNullable(reader.GetString(6), MaxImageNameChars),
                ProcessId: reader.GetInt32(7),
                IsPersistence: reader.GetInt32(8) != 0,
                Source: (TelemetrySource)reader.GetInt32(9),
                ProcessStartKey: reader.FieldCount > 10 && !reader.IsDBNull(10) ? unchecked((ulong)reader.GetInt64(10)) : 0UL));
        }

        return results;
    }

    private List<TelemetryNetworkEvent> ReadNetworkEventsLocked(
        string sql,
        long? cursor = null)
    {
        List<SqliteParameter>? parameters = cursor.HasValue
            ? [new SqliteParameter("@cursor", cursor.Value)]
            : null;
        return ReadNetworkEventsLocked(sql, parameters, limit: null, offset: null);
    }

    private List<TelemetryNetworkEvent> ReadNetworkEventsLocked(
        string sql,
        List<SqliteParameter>? parameters,
        int? limit,
        int? offset)
    {
        var results = new List<TelemetryNetworkEvent>();
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = sql;
        if (parameters is not null)
        {
            AddClonedParameters(cmd, parameters);
        }

        if (limit.HasValue)
        {
            cmd.Parameters.AddWithValue("@limit", limit.Value);
        }

        if (offset.HasValue)
        {
            cmd.Parameters.AddWithValue("@offset", offset.Value);
        }

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(new TelemetryNetworkEvent(
                Sequence: reader.GetInt64(0),
                TimestampUtc: ParseUtc(reader.GetString(1)),
                Protocol: TruncateNonNull(reader.GetString(2), MaxCreationMethodChars),
                RemoteEndpoint: TruncateNonNull(reader.GetString(3), MaxImageNameChars),
                DomainName: reader.IsDBNull(4) ? null : TruncateNullable(reader.GetString(4), MaxImageNameChars),
                RemotePort: (ushort)Math.Clamp(reader.GetInt32(5), 0, ushort.MaxValue),
                ProcessName: reader.IsDBNull(6) ? null : TruncateNullable(reader.GetString(6), MaxImageNameChars),
                ProcessId: reader.GetInt32(7),
                IsBlocked: reader.GetInt32(8) != 0,
                BytesSent: reader.GetInt64(9),
                Source: (TelemetrySource)reader.GetInt32(10),
                ProcessStartKey: reader.FieldCount > 11 && !reader.IsDBNull(11) ? unchecked((ulong)reader.GetInt64(11)) : 0UL));
        }

        return results;
    }

    private List<TelemetryApiEvent> ReadApiEventsLocked(
        string sql,
        long? cursor = null)
    {
        List<SqliteParameter>? parameters = cursor.HasValue
            ? [new SqliteParameter("@cursor", cursor.Value)]
            : null;
        return ReadApiEventsLocked(sql, parameters, limit: null, offset: null);
    }

    private List<TelemetryApiEvent> ReadApiEventsLocked(
        string sql,
        List<SqliteParameter>? parameters,
        int? limit,
        int? offset)
    {
        var results = new List<TelemetryApiEvent>();
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = sql;
        if (parameters is not null)
        {
            AddClonedParameters(cmd, parameters);
        }

        if (limit.HasValue)
        {
            cmd.Parameters.AddWithValue("@limit", limit.Value);
        }

        if (offset.HasValue)
        {
            cmd.Parameters.AddWithValue("@offset", offset.Value);
        }

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(new TelemetryApiEvent(
                Sequence: reader.GetInt64(0),
                TimestampUtc: ParseUtc(reader.GetString(1)),
                ApiId: unchecked((uint)reader.GetInt64(2)),
                Category: TruncateNonNull(reader.GetString(3), MaxCreationMethodChars),
                ApiName: TruncateNonNull(reader.GetString(4), MaxImageNameChars),
                ModuleName: reader.IsDBNull(5) ? null : TruncateNullable(reader.GetString(5), MaxImageNameChars),
                ArgumentsSummary: reader.IsDBNull(6) ? null : TruncateNullable(reader.GetString(6), MaxApiSummaryChars),
                ReturnStatus: reader.IsDBNull(7) ? null : TruncateNullable(reader.GetString(7), MaxCreationMethodChars),
                ProcessName: reader.IsDBNull(8) ? null : TruncateNullable(reader.GetString(8), MaxImageNameChars),
                ProcessId: reader.GetInt32(9),
                ThreadId: reader.GetInt32(10),
                ProcessStartKey: unchecked((ulong)reader.GetInt64(11)),
                CallerTrustTier: unchecked((uint)reader.GetInt64(12)),
                CallerModule: reader.IsDBNull(13) ? null : TruncateNullable(reader.GetString(13), MaxPathChars),
                Flags: unchecked((uint)reader.GetInt64(14)),
                Detail: reader.IsDBNull(15) ? null : TruncateNullable(reader.GetString(15), MaxApiSummaryChars),
                Source: (TelemetrySource)reader.GetInt32(16)));
        }

        return results;
    }

    private List<TelemetrySecuritySignal> ReadSecuritySignalsLocked(string sql)
    {
        return ReadSecuritySignalsLocked(sql, parameters: null, limit: null, offset: null);
    }

    private List<TelemetrySecuritySignal> ReadSecuritySignalsLocked(
        string sql,
        List<SqliteParameter>? parameters,
        int? limit,
        int? offset)
    {
        var results = new List<TelemetrySecuritySignal>();
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = sql;
        if (parameters is not null)
        {
            AddClonedParameters(cmd, parameters);
        }

        if (limit.HasValue)
        {
            cmd.Parameters.AddWithValue("@limit", limit.Value);
        }

        if (offset.HasValue)
        {
            cmd.Parameters.AddWithValue("@offset", offset.Value);
        }

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(new TelemetrySecuritySignal(
                Sequence: reader.GetInt64(0),
                TimestampUtc: ParseUtc(reader.GetString(1)),
                SignalCode: TruncateNonNull(reader.GetString(2), MaxImageNameChars),
                Category: TruncateNonNull(reader.GetString(3), MaxCreationMethodChars),
                Severity: (TelemetrySignalSeverity)reader.GetInt32(4),
                TrustLevel: (TelemetryTrustLevel)reader.GetInt32(5),
                Score: reader.GetInt32(6),
                Summary: TruncateNonNull(reader.GetString(7), MaxSignalSummaryChars),
                Detail: reader.IsDBNull(8) ? null : TruncateNullable(reader.GetString(8), MaxApiSummaryChars),
                ProcessName: reader.IsDBNull(9) ? null : TruncateNullable(reader.GetString(9), MaxImageNameChars),
                ProcessId: reader.GetInt32(10),
                ProcessStartKey: unchecked((ulong)reader.GetInt64(11)),
                Source: (TelemetrySource)reader.GetInt32(12)));
        }

        return results;
    }

    private List<TelemetryHealthMetric> ReadHealthMetricsLocked(string sql)
    {
        var results = new List<TelemetryHealthMetric>();
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = sql;

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(new TelemetryHealthMetric(
                TimestampUtc: ParseUtc(reader.GetString(0)),
                SessionName: TruncateNonNull(reader.GetString(1), MaxImageNameChars),
                EventsLost: reader.GetInt64(2),
                RealTimeBuffersLost: reader.GetInt64(3),
                RingDropped: reader.GetInt64(4),
                HookRingDropped: reader.GetInt64(5),
                BulkSheddingActive: reader.GetInt32(6) != 0,
                Detail: reader.IsDBNull(7) ? null : TruncateNullable(reader.GetString(7), MaxSignalSummaryChars)));
        }

        return results;
    }

    private sealed class CandidateTimelineIndex
    {
        private readonly List<int> _candidates;
        private readonly long[] _startedTicks;
        private readonly long[] _tree;
        private readonly int _size;
        private readonly int _lastLivePos;

        public CandidateTimelineIndex(List<TelemetryProcessRecord> processes, List<int> sortedCandidates)
        {
            _candidates = sortedCandidates;
            int n = sortedCandidates.Count;
            _startedTicks = new long[n];
            int size = 1;
            while (size < n)
            {
                size <<= 1;
            }

            _size = size;
            _tree = new long[size * 2];
            Array.Fill(_tree, long.MinValue);

            int lastLivePos = -1;
            for (int i = 0; i < n; i++)
            {
                TelemetryProcessRecord proc = processes[sortedCandidates[i]];
                _startedTicks[i] = proc.StartedAtUtc.UtcTicks;
                _tree[size + i] = proc.IsAlive || !proc.ExitedAtUtc.HasValue
                    ? long.MaxValue
                    : proc.ExitedAtUtc.Value.UtcTicks;
                if (proc.IsAlive)
                {
                    lastLivePos = i;
                }
            }

            for (int i = size - 1; i >= 1; i--)
            {
                _tree[i] = Math.Max(_tree[i << 1], _tree[(i << 1) | 1]);
            }

            _lastLivePos = lastLivePos;
        }

        public int FindNearest(int childIndex, DateTimeOffset childStartedAtUtc, bool allowLiveFallback)
        {
            long targetTicks = childStartedAtUtc.UtcTicks;
            int upperIdx = FindUpperBound(targetTicks);
            int childPos = FindPosition(childIndex, targetTicks);

            int bestLiveAtSpawn = -1;
            int bestEarlierAny = -1;

            if (upperIdx >= 0)
            {
                if (childPos < 0 || childPos > upperIdx)
                {
                    bestEarlierAny = _candidates[upperIdx];
                    int livePos = FindRightmostAtLeast(0, upperIdx, targetTicks);
                    if (livePos >= 0)
                    {
                        bestLiveAtSpawn = _candidates[livePos];
                    }
                }
                else
                {
                    bestEarlierAny = childPos < upperIdx
                        ? _candidates[upperIdx]
                        : (childPos > 0 ? _candidates[childPos - 1] : -1);

                    int rightPos = childPos < upperIdx
                        ? FindRightmostAtLeast(childPos + 1, upperIdx, targetTicks)
                        : -1;
                    if (rightPos >= 0)
                    {
                        bestLiveAtSpawn = _candidates[rightPos];
                    }
                    else if (childPos > 0)
                    {
                        int leftPos = FindRightmostAtLeast(0, childPos - 1, targetTicks);
                        if (leftPos >= 0)
                        {
                            bestLiveAtSpawn = _candidates[leftPos];
                        }
                    }
                }
            }

            if (bestLiveAtSpawn >= 0)
            {
                return bestLiveAtSpawn;
            }

            if (bestEarlierAny >= 0)
            {
                return bestEarlierAny;
            }

            return allowLiveFallback && _lastLivePos > upperIdx
                ? _candidates[_lastLivePos]
                : -1;
        }

        private int FindUpperBound(long targetTicks)
        {
            int lo = 0;
            int hi = _startedTicks.Length - 1;
            int ans = -1;
            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                if (_startedTicks[mid] <= targetTicks)
                {
                    ans = mid;
                    lo = mid + 1;
                }
                else
                {
                    hi = mid - 1;
                }
            }

            return ans;
        }

        private int FindPosition(int targetIndex, long targetTicks)
        {
            int lo = 0;
            int hi = _candidates.Count - 1;
            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                int cmp = _startedTicks[mid].CompareTo(targetTicks);
                if (cmp == 0)
                {
                    cmp = _candidates[mid].CompareTo(targetIndex);
                }

                if (cmp == 0)
                {
                    return mid;
                }

                if (cmp < 0)
                {
                    lo = mid + 1;
                }
                else
                {
                    hi = mid - 1;
                }
            }

            return -1;
        }

        private int FindRightmostAtLeast(int left, int right, long minValue)
        {
            if (left > right)
            {
                return -1;
            }

            Span<int> leftNodes = stackalloc int[32];
            Span<int> rightNodes = stackalloc int[32];
            int leftCount = 0;
            int rightCount = 0;

            int a = left + _size;
            int b = right + _size;
            while (a <= b)
            {
                if ((a & 1) == 1)
                {
                    leftNodes[leftCount++] = a++;
                }

                if ((b & 1) == 0)
                {
                    rightNodes[rightCount++] = b--;
                }

                a >>= 1;
                b >>= 1;
            }

            int matchNode = -1;
            for (int i = 0; i < rightCount; i++)
            {
                if (_tree[rightNodes[i]] >= minValue)
                {
                    matchNode = rightNodes[i];
                    break;
                }
            }

            if (matchNode < 0)
            {
                for (int i = leftCount - 1; i >= 0; i--)
                {
                    if (_tree[leftNodes[i]] >= minValue)
                    {
                        matchNode = leftNodes[i];
                        break;
                    }
                }
            }

            if (matchNode < 0)
            {
                return -1;
            }

            while (matchNode < _size)
            {
                int rightChild = (matchNode << 1) | 1;
                matchNode = _tree[rightChild] >= minValue ? rightChild : (matchNode << 1);
            }

            return matchNode - _size;
        }
    }

    private static List<T> ApplySnapshotJsonByteBudget<T>(
        List<T> source,
        ref int remainingJsonBytes,
        Func<T, int> estimateJsonBytes)
    {
        if (source.Count == 0 || remainingJsonBytes <= 0)
        {
            return [];
        }

        var result = new List<T>(source.Count);
        for (int i = 0; i < source.Count; i++)
        {
            int cost = estimateJsonBytes(source[i]);
            if (cost > remainingJsonBytes)
            {
                break;
            }

            remainingJsonBytes -= cost;
            result.Add(source[i]);
        }

        return result;
    }

    private static int EstimateJsonUtf8Bytes(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return 0;
        }

        int bytes = 0;
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (c is >= (char)0x20 and <= (char)0x7E)
            {
                bytes += c switch
                {
                    '"' or '\\' => 2,
                    '<' or '>' or '&' or '\'' or '+' or '`' => 6,
                    _ => 1,
                };
            }
            else
            {
                // System.Text.Json JavaScriptEncoder.Default escapes control chars and non-ASCII as \uXXXX (6 bytes).
                bytes += 6;
            }
        }

        return bytes;
    }

    private static int EstimateProcessJsonBytes(TelemetryProcessRecord p) =>
        256 + EstimateJsonUtf8Bytes(p.ImageName) + EstimateJsonUtf8Bytes(p.ImagePath)
            + EstimateJsonUtf8Bytes(p.CommandLine) + EstimateJsonUtf8Bytes(p.CreationMethod)
            + EstimateStaticProfileJsonBytes(p.StaticProfile);

    private static int EstimateFileEventJsonBytes(TelemetryFileEvent e) =>
        220 + EstimateJsonUtf8Bytes(e.Action) + EstimateJsonUtf8Bytes(e.Path)
            + EstimateJsonUtf8Bytes(e.ProcessName) + EstimateJsonUtf8Bytes(e.Sha256);

    private static int EstimateRegistryEventJsonBytes(TelemetryRegistryEvent e) =>
        220 + EstimateJsonUtf8Bytes(e.Action) + EstimateJsonUtf8Bytes(e.KeyPath)
            + EstimateJsonUtf8Bytes(e.ValueName) + EstimateJsonUtf8Bytes(e.ValueData) + EstimateJsonUtf8Bytes(e.ProcessName);

    private static int EstimateNetworkEventJsonBytes(TelemetryNetworkEvent e) =>
        220 + EstimateJsonUtf8Bytes(e.Protocol) + EstimateJsonUtf8Bytes(e.RemoteEndpoint)
            + EstimateJsonUtf8Bytes(e.DomainName) + EstimateJsonUtf8Bytes(e.ProcessName);

    private static int EstimateArtifactJsonBytes(TelemetryArtifactRecord a) =>
        256 + EstimateJsonUtf8Bytes(a.ItemKey) + EstimateJsonUtf8Bytes(a.FileName)
            + EstimateJsonUtf8Bytes(a.NormalizedPath) + EstimateJsonUtf8Bytes(a.InitialAction)
            + EstimateJsonUtf8Bytes(a.Sha256) + EstimateJsonUtf8Bytes(a.ProcessName)
            + EstimateStaticProfileJsonBytes(a.StaticProfile);

    private static int EstimateStaticProfileJsonBytes(TelemetryStaticProfileDto? sp)
    {
        if (sp is null)
        {
            return 0;
        }

        int bytes = 320 + EstimateJsonUtf8Bytes(sp.VerifiedPublisherOrg)
            + EstimateJsonUtf8Bytes(sp.PackerOrRuntimeTag)
            + EstimateJsonUtf8Bytes(sp.ImphashMd5)
            + EstimateJsonUtf8Bytes(sp.Sha256);
        if (sp.Capabilities is { Count: > 0 } caps)
        {
            bytes += caps.Count * 120;
        }

        return bytes;
    }

    private static int EstimateApiEventJsonBytes(TelemetryApiEvent a) =>
        256 + EstimateJsonUtf8Bytes(a.Category) + EstimateJsonUtf8Bytes(a.ApiName)
            + EstimateJsonUtf8Bytes(a.ModuleName) + EstimateJsonUtf8Bytes(a.ArgumentsSummary)
            + EstimateJsonUtf8Bytes(a.ReturnStatus) + EstimateJsonUtf8Bytes(a.ProcessName)
            + EstimateJsonUtf8Bytes(a.CallerModule) + EstimateJsonUtf8Bytes(a.Detail);

    private static int EstimateSecuritySignalJsonBytes(TelemetrySecuritySignal s) =>
        256 + EstimateJsonUtf8Bytes(s.SignalCode) + EstimateJsonUtf8Bytes(s.Category)
            + EstimateJsonUtf8Bytes(s.Summary) + EstimateJsonUtf8Bytes(s.Detail)
            + EstimateJsonUtf8Bytes(s.ProcessName);

    private static int EstimateHealthMetricJsonBytes(TelemetryHealthMetric h) =>
        160 + EstimateJsonUtf8Bytes(h.SessionName) + EstimateJsonUtf8Bytes(h.Detail);

    private static int ResolveParentIndex(
        List<TelemetryProcessRecord> processes,
        Dictionary<(int BootSeq, ulong StartKey), List<int>> byStartKey,
        Dictionary<(int BootSeq, ulong StartKey), CandidateTimelineIndex> byStartKeyIndex,
        Dictionary<(int BootSeq, int Pid), List<int>> byPid,
        Dictionary<(int BootSeq, int Pid), CandidateTimelineIndex> byPidIndex,
        int childIndex,
        TelemetryProcessRecord child)
    {
        int bootSeq = Math.Max(1, child.BootSeq);

        // 1. Exact OS kernel identity match via ParentProcessStartKey scoped strictly to the same boot session.
        if (child.ParentProcessStartKey > 0
            && child.ParentProcessStartKey != child.ProcessStartKey)
        {
            int startKeyParent = FindNearestInstanceByStartKey(
                byStartKey,
                byStartKeyIndex,
                processes,
                bootSeq,
                child.ParentProcessStartKey,
                childIndex,
                child.StartedAtUtc);
            if (startKeyParent >= 0)
            {
                return startKeyParent;
            }
        }

        // 2. Indirect/spoofed creation lineage or missing OS parent -> resolve via CreatorProcessId within the same boot.
        if (child.CreatorProcessId > 0)
        {
            bool useCreator = IsIndirectCreationMethod(child.CreationMethod)
                || child.ParentProcessId <= 0
                || FindNearestInstanceByPid(
                    byPid,
                    byPidIndex,
                    processes,
                    bootSeq,
                    child.ParentProcessId,
                    childIndex,
                    child.StartedAtUtc,
                    allowLiveFallback: false) < 0;

            if (useCreator)
            {
                int creatorParent = FindNearestInstanceByPid(
                    byPid,
                    byPidIndex,
                    processes,
                    bootSeq,
                    child.CreatorProcessId,
                    childIndex,
                    child.StartedAtUtc,
                    allowLiveFallback: true);
                if (creatorParent >= 0)
                {
                    return creatorParent;
                }
            }
        }

        // 3. Fallback to ParentProcessId within the same boot matching an instance whose StartedAtUtc <= child.StartedAtUtc.
        if (child.ParentProcessId > 0)
        {
            return FindNearestInstanceByPid(
                byPid,
                byPidIndex,
                processes,
                bootSeq,
                child.ParentProcessId,
                childIndex,
                child.StartedAtUtc,
                allowLiveFallback: false);
        }

        return -1;
    }

    private static int FindNearestInstanceByStartKey(
        Dictionary<(int BootSeq, ulong StartKey), List<int>> byStartKey,
        Dictionary<(int BootSeq, ulong StartKey), CandidateTimelineIndex> byStartKeyIndex,
        List<TelemetryProcessRecord> processes,
        int bootSeq,
        ulong targetStartKey,
        int childIndex,
        DateTimeOffset childStartedAtUtc)
    {
        var key = (bootSeq, targetStartKey);
        if (targetStartKey == 0 || !byStartKey.TryGetValue(key, out List<int>? candidates))
        {
            return -1;
        }

        if (candidates.Count == 1)
        {
            return candidates[0] != childIndex ? candidates[0] : -1;
        }

        if (byStartKeyIndex.TryGetValue(key, out CandidateTimelineIndex? timelineIndex))
        {
            return timelineIndex.FindNearest(childIndex, childStartedAtUtc, allowLiveFallback: false);
        }

        int bestLiveAtSpawn = -1;
        int bestEarlierAny = -1;

        for (int i = 0; i < candidates.Count; i++)
        {
            int candidateIndex = candidates[i];
            if (candidateIndex == childIndex)
            {
                continue;
            }

            TelemetryProcessRecord candidate = processes[candidateIndex];
            if (candidate.StartedAtUtc <= childStartedAtUtc)
            {
                bestEarlierAny = candidateIndex;

                bool aliveAtSpawn = candidate.IsAlive
                    || !candidate.ExitedAtUtc.HasValue
                    || candidate.ExitedAtUtc.Value >= childStartedAtUtc;
                if (aliveAtSpawn)
                {
                    bestLiveAtSpawn = candidateIndex;
                }
            }
        }

        return bestLiveAtSpawn >= 0 ? bestLiveAtSpawn : bestEarlierAny;
    }

    private static int FindNearestInstanceByPid(
        Dictionary<(int BootSeq, int Pid), List<int>> byPid,
        Dictionary<(int BootSeq, int Pid), CandidateTimelineIndex> byPidIndex,
        List<TelemetryProcessRecord> processes,
        int bootSeq,
        int targetPid,
        int childIndex,
        DateTimeOffset childStartedAtUtc,
        bool allowLiveFallback)
    {
        var key = (bootSeq, targetPid);
        if (targetPid <= 0 || !byPid.TryGetValue(key, out List<int>? candidates))
        {
            return -1;
        }

        if (byPidIndex.TryGetValue(key, out CandidateTimelineIndex? timelineIndex))
        {
            return timelineIndex.FindNearest(childIndex, childStartedAtUtc, allowLiveFallback);
        }

        int bestLiveAtSpawn = -1;
        int bestEarlierAny = -1;
        int bestLiveFallback = -1;

        for (int i = 0; i < candidates.Count; i++)
        {
            int candidateIndex = candidates[i];
            if (candidateIndex == childIndex)
            {
                continue;
            }

            TelemetryProcessRecord candidate = processes[candidateIndex];
            if (candidate.StartedAtUtc <= childStartedAtUtc)
            {
                // Candidates are sorted ascending by StartedAtUtc, so later matches are nearer in time.
                bestEarlierAny = candidateIndex;

                bool aliveAtSpawn = candidate.IsAlive
                    || !candidate.ExitedAtUtc.HasValue
                    || candidate.ExitedAtUtc.Value >= childStartedAtUtc;
                if (aliveAtSpawn)
                {
                    bestLiveAtSpawn = candidateIndex;
                }
            }
            else if (allowLiveFallback && candidate.IsAlive)
            {
                bestLiveFallback = candidateIndex;
            }
        }

        if (bestLiveAtSpawn >= 0)
        {
            return bestLiveAtSpawn;
        }

        if (bestEarlierAny >= 0)
        {
            return bestEarlierAny;
        }

        return allowLiveFallback ? bestLiveFallback : -1;
    }

    private static bool IsIndirectCreationMethod(string? creationMethod)
    {
        if (string.IsNullOrWhiteSpace(creationMethod))
        {
            return false;
        }

        string method = creationMethod.Trim();
        return string.Equals(method, "RemoteThread", StringComparison.OrdinalIgnoreCase)
            || string.Equals(method, "Wmi", StringComparison.OrdinalIgnoreCase)
            || string.Equals(method, "Service", StringComparison.OrdinalIgnoreCase)
            || string.Equals(method, "ScheduledTask", StringComparison.OrdinalIgnoreCase)
            || string.Equals(method, "PpidSpoofed", StringComparison.OrdinalIgnoreCase);
    }

    private static TelemetryArtifactRecord ReadArtifactRecord(SqliteDataReader reader, bool hasDiskBacking = true)
    {
        string normalizedPath = TruncateNonNull(reader.GetString(0), MaxPathChars);
        string initialAction = TruncateNonNull(reader.GetString(2), MaxCreationMethodChars);
        TelemetrySource source = (TelemetrySource)reader.GetInt32(11);
        bool rawCanExtract = reader.GetInt32(10) != 0;
        bool isHostVerified = reader.FieldCount > 13 && !reader.IsDBNull(13) && reader.GetInt32(13) != 0;
        bool effectiveCanExtract = rawCanExtract
            && (hasDiskBacking
                || (isHostVerified
                    && source == TelemetrySource.UserApiHook
                    && string.Equals(initialAction, "MemoryCapture", StringComparison.OrdinalIgnoreCase)));

        return new TelemetryArtifactRecord(
            ItemKey: $"artifact:{normalizedPath.ToUpperInvariant()}",
            FileName: TruncateNonNull(reader.GetString(1), MaxImageNameChars),
            NormalizedPath: normalizedPath,
            InitialAction: initialAction,
            FirstSequence: reader.GetInt64(3),
            LatestSequence: reader.GetInt64(4),
            LastWriteUtc: ParseUtc(reader.GetString(5)),
            SizeBytes: reader.GetInt64(6),
            Sha256: reader.IsDBNull(7) ? null : TruncateNullable(reader.GetString(7), MaxCreationMethodChars),
            ProcessName: reader.IsDBNull(8) ? null : TruncateNullable(reader.GetString(8), MaxImageNameChars),
            ProcessId: reader.GetInt32(9),
            CanExtract: effectiveCanExtract,
            Source: source,
            IsFromDiskScan: reader.GetInt32(12) != 0);
    }

    private static byte[] ReadBlobBytes(SqliteDataReader reader, int ordinal)
    {
        long length = reader.GetBytes(ordinal, 0, null, 0, 0);
        if (length <= 0 || length > PngHeaderValidator.MaxIconBytes)
        {
            return [];
        }

        byte[] buffer = new byte[length];
        _ = reader.GetBytes(ordinal, 0, buffer, 0, buffer.Length);
        return buffer;
    }

    private static string BuildProcessOrderByClause(string? sortColumn, bool descending)
    {
        string dir = descending ? "DESC" : "ASC";
        return (sortColumn?.ToUpperInvariant() ?? string.Empty) switch
        {
            "PID" or "PROCESSID" => $"process_id {dir}, started_at_ticks {dir}",
            "IMAGENAME" or "NAME" => $"image_name COLLATE NOCASE {dir}, process_id {dir}",
            "PARENTPID" or "PARENTPROCESSID" => $"parent_process_id {dir}, process_id {dir}",
            "STATUS" or "ISALIVE" => descending
                ? "is_alive ASC, process_id DESC"
                : "is_alive DESC, process_id ASC",
            "METHOD" or "CREATIONMETHOD" => $"COALESCE(creation_method, '') COLLATE NOCASE {dir}, started_at_ticks {dir}, process_id {dir}",
            "STARTEDAT" or "STARTEDATUTC" => $"started_at_ticks {dir}, process_id {dir}",
            _ => $"started_at_ticks {dir}, process_id {dir}",
        };
    }

    private static string BuildArtifactOrderByClause(string? sortColumn, bool descending, bool hasDiskBacking = true)
    {
        string dir = descending ? "DESC" : "ASC";
        string extractSortExpr = hasDiskBacking
            ? "can_extract"
            : $"CASE WHEN {HostOnlyArtifactExtractableSql} THEN 1 ELSE 0 END";
        return (sortColumn?.ToUpperInvariant() ?? string.Empty) switch
        {
            "PATH" or "NORMALIZEDPATH" => $"normalized_path COLLATE NOCASE {dir}, file_name COLLATE NOCASE {dir}",
            "PROCESS" => $"""
                CASE
                    WHEN process_name IS NOT NULL AND length(trim(process_name)) > 0 THEN
                        CASE WHEN process_id > 0 THEN process_name || ' (' || CAST(process_id AS TEXT) || ')' ELSE process_name END
                    WHEN source = 2 AND process_id <= 0 THEN 'Disk Scan'
                    WHEN process_id > 0 THEN 'PID ' || CAST(process_id AS TEXT)
                    ELSE '—'
                END COLLATE NOCASE {dir}, file_name COLLATE NOCASE {dir}, normalized_path COLLATE NOCASE {dir}
                """,
            "SIZE" or "SIZEBYTES" => $"size_bytes {dir}, file_name COLLATE NOCASE {dir}, normalized_path COLLATE NOCASE {dir}",
            "LASTWRITE" or "LASTWRITEUTC" => $"last_write_utc {dir}, file_name COLLATE NOCASE {dir}, normalized_path COLLATE NOCASE {dir}",
            "ACTION" or "CANEXTRACT" => $"{extractSortExpr} {dir}, file_name COLLATE NOCASE {dir}, normalized_path COLLATE NOCASE {dir}",
            _ => $"file_name COLLATE NOCASE {dir}, normalized_path COLLATE NOCASE {dir}",
        };
    }

    private static string BuildFileOrderByClause(string? sortColumn, bool descending)
    {
        string dir = descending ? "DESC" : "ASC";
        return (sortColumn?.ToUpperInvariant() ?? string.Empty) switch
        {
            "TIMESTAMP" or "TIMESTAMPUTC" => $"timestamp_utc {dir}, sequence {dir}",
            "ACTION" => $"action COLLATE NOCASE {dir}, sequence {dir}",
            "PATH" => $"path COLLATE NOCASE {dir}, sequence {dir}",
            "PROCESS" => $"""
                CASE
                    WHEN process_name IS NOT NULL AND length(trim(process_name)) > 0 THEN
                        CASE WHEN process_id > 0 THEN process_name || ' (' || CAST(process_id AS TEXT) || ')' ELSE process_name END
                    WHEN source = 2 AND process_id <= 0 THEN 'Disk Scan'
                    WHEN process_id > 0 THEN 'PID ' || CAST(process_id AS TEXT)
                    ELSE '—'
                END COLLATE NOCASE {dir}, sequence {dir}
                """,
            "SIZE" or "SIZEBYTES" => $"size_bytes {dir}, sequence {dir}",
            _ => $"sequence {dir}",
        };
    }

    private static string BuildRegistryOrderByClause(string? sortColumn, bool descending)
    {
        string dir = descending ? "DESC" : "ASC";
        return (sortColumn?.ToUpperInvariant() ?? string.Empty) switch
        {
            "TIMESTAMP" or "TIMESTAMPUTC" => $"timestamp_utc {dir}, sequence {dir}",
            "ACTION" => $"action COLLATE NOCASE {dir}, sequence {dir}",
            "KEYPATH" => $"key_path COLLATE NOCASE {dir}, sequence {dir}",
            "PROCESS" => $"""
                CASE
                    WHEN process_name IS NOT NULL AND length(trim(process_name)) > 0 THEN
                        CASE WHEN process_id > 0 THEN process_name || ' (' || CAST(process_id AS TEXT) || ')' ELSE process_name END
                    WHEN source = 2 AND process_id <= 0 THEN 'Disk Scan'
                    WHEN process_id > 0 THEN 'PID ' || CAST(process_id AS TEXT)
                    ELSE '—'
                END COLLATE NOCASE {dir}, sequence {dir}
                """,
            _ => $"sequence {dir}",
        };
    }

    private static string BuildNetworkOrderByClause(string? sortColumn, bool descending)
    {
        string dir = descending ? "DESC" : "ASC";
        return (sortColumn?.ToUpperInvariant() ?? string.Empty) switch
        {
            "TIMESTAMP" or "TIMESTAMPUTC" => $"timestamp_utc {dir}, sequence {dir}",
            "PROTOCOL" => $"protocol COLLATE NOCASE {dir}, sequence {dir}",
            "DESTINATION" => $"""
                (COALESCE(NULLIF(trim(domain_name), ''), remote_endpoint)
                 || CASE WHEN remote_port > 0 THEN ':' || CAST(remote_port AS TEXT) ELSE '' END) COLLATE NOCASE {dir}, sequence {dir}
                """,
            "PROCESS" => $"""
                CASE
                    WHEN process_name IS NOT NULL AND length(trim(process_name)) > 0 THEN
                        CASE WHEN process_id > 0 THEN process_name || ' (' || CAST(process_id AS TEXT) || ')' ELSE process_name END
                    WHEN process_id > 0 THEN 'PID ' || CAST(process_id AS TEXT)
                    ELSE '—'
                END COLLATE NOCASE {dir}, sequence {dir}
                """,
            "STATUS" or "ISBLOCKED" => $"is_blocked {dir}, sequence {dir}",
            _ => $"sequence {dir}",
        };
    }

    private static string BuildApiOrderByClause(string? sortColumn, bool descending)
    {
        string dir = descending ? "DESC" : "ASC";
        return (sortColumn?.ToUpperInvariant() ?? string.Empty) switch
        {
            "TIMESTAMP" or "TIMESTAMPUTC" or "TIME" => $"timestamp_utc {dir}, sequence {dir}",
            "CATEGORY" => $"category COLLATE NOCASE {dir}, sequence {dir}",
            "API" or "APINAME" => $"api_name COLLATE NOCASE {dir}, sequence {dir}",
            "ARGUMENTS" or "ARGUMENTSSUMMARY" => $"COALESCE(arguments_summary, '') COLLATE NOCASE {dir}, sequence {dir}",
            "MODULE" or "MODULENAME" => $"COALESCE(module_name, '') COLLATE NOCASE {dir}, sequence {dir}",
            "RESULT" or "RETURNSTATUS" => $"COALESCE(return_status, '') COLLATE NOCASE {dir}, sequence {dir}",
            "CALLER" or "CALLERMODULE" => $"COALESCE(caller_module, '') COLLATE NOCASE {dir}, sequence {dir}",
            "TRUST_TIER" or "TRUSTTIER" or "CALLERTRUSTTIER" => $"caller_trust_tier {dir}, sequence {dir}",
            "PROCESS" => $"""
                CASE
                    WHEN process_name IS NOT NULL AND length(trim(process_name)) > 0 THEN
                        CASE WHEN process_id > 0 THEN process_name || ' (' || CAST(process_id AS TEXT) || ')' ELSE process_name END
                    WHEN process_id > 0 THEN 'PID ' || CAST(process_id AS TEXT)
                    ELSE '—'
                END COLLATE NOCASE {dir}, sequence {dir}
                """,
            _ => $"sequence {dir}",
        };
    }

    private static string BuildSecuritySignalOrderByClause(string? sortColumn, bool descending)
    {
        string dir = descending ? "DESC" : "ASC";
        return (sortColumn?.ToUpperInvariant() ?? string.Empty) switch
        {
            "TIMESTAMP" or "TIMESTAMPUTC" or "TIME" => $"timestamp_utc {dir}, sequence {dir}",
            "CODE" or "SIGNALCODE" => $"signal_code COLLATE NOCASE {dir}, sequence {dir}",
            "CATEGORY" => $"category COLLATE NOCASE {dir}, sequence {dir}",
            "SEVERITY" => $"severity {dir}, sequence {dir}",
            "TRUST" or "TRUSTLEVEL" => $"trust_level {dir}, sequence {dir}",
            "SCORE" => $"score {dir}, sequence {dir}",
            "SUMMARY" => $"summary COLLATE NOCASE {dir}, sequence {dir}",
            "PROCESS" => $"""
                CASE
                    WHEN process_name IS NOT NULL AND length(trim(process_name)) > 0 THEN
                        CASE WHEN process_id > 0 THEN process_name || ' (' || CAST(process_id AS TEXT) || ')' ELSE process_name END
                    WHEN process_id > 0 THEN 'PID ' || CAST(process_id AS TEXT)
                    ELSE '—'
                END COLLATE NOCASE {dir}, sequence {dir}
                """,
            _ => $"sequence {dir}",
        };
    }

    private static void AddClonedParameters(SqliteCommand target, List<SqliteParameter> source)
    {
        for (int i = 0; i < source.Count; i++)
        {
            target.Parameters.AddWithValue(source[i].ParameterName, source[i].Value ?? DBNull.Value);
        }
    }

    private static string BuildLikePattern(string query)
    {
        return "%" + TelemetryFilterSqlBuilder.EscapeLikeValue(query) + "%";
    }

    private static bool MatchesDiskScanSearchTerm(string query)
    {
        return ContainsOrdinalIgnoreCase("Disk Scan", query)
            || ContainsOrdinalIgnoreCase("DiskDiff", query)
            || ContainsOrdinalIgnoreCase("磁盘扫描", query);
    }

    private static bool ContainsOrdinalIgnoreCase(string source, string term)
    {
        return source.Contains(term, StringComparison.OrdinalIgnoreCase);
    }

    private static ProcessLocateKey? TryParseLocateProcessKey(string? locateKey)
    {
        const string Prefix = "proc:";
        if (string.IsNullOrWhiteSpace(locateKey)
            || !locateKey.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        ReadOnlySpan<char> payload = locateKey.AsSpan(Prefix.Length).Trim();
        if (payload.IsEmpty)
        {
            return null;
        }

        int? bootSeq = null;
        if (payload.Length > 2 && (payload[0] == 'b' || payload[0] == 'B'))
        {
            int bootColon = payload.IndexOf(':');
            if (bootColon > 1
                && int.TryParse(payload[1..bootColon], NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedBoot)
                && parsedBoot > 0)
            {
                bootSeq = parsedBoot;
                payload = payload[(bootColon + 1)..];
                if (payload.IsEmpty)
                {
                    return null;
                }
            }
        }

        if (payload.StartsWith("k:", StringComparison.OrdinalIgnoreCase)
            && ulong.TryParse(payload[2..], NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong startKey))
        {
            return new ProcessLocateKey(BootSeq: bootSeq, ProcessStartKey: startKey, ProcessId: null, StartedAtTicks: null);
        }

        int colonIdx = payload.IndexOf(':');
        if (colonIdx > 0
            && int.TryParse(payload[..colonIdx], NumberStyles.Integer, CultureInfo.InvariantCulture, out int pidWithTicks)
            && long.TryParse(payload[(colonIdx + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out long ticks))
        {
            return new ProcessLocateKey(BootSeq: bootSeq, ProcessStartKey: null, ProcessId: pidWithTicks, StartedAtTicks: ticks);
        }

        if (int.TryParse(payload, NumberStyles.Integer, CultureInfo.InvariantCulture, out int pid))
        {
            return new ProcessLocateKey(BootSeq: bootSeq, ProcessStartKey: null, ProcessId: pid, StartedAtTicks: null);
        }

        return null;
    }

    private static long? TryParseLocateLong(string? locateKey, string prefix)
    {
        if (string.IsNullOrWhiteSpace(locateKey)
            || !locateKey.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return long.TryParse(
            locateKey.AsSpan(prefix.Length),
            NumberStyles.Integer,
            CultureInfo.InvariantCulture,
            out long value)
            ? value
            : null;
    }

    private static string? TryParseLocateArtifactPath(string? locateKey)
    {
        const string Prefix = "artifact:";
        if (string.IsNullOrWhiteSpace(locateKey)
            || !locateKey.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string raw = locateKey[Prefix.Length..].Trim();
        if (string.IsNullOrEmpty(raw))
        {
            return null;
        }

        return TryNormalizeConcreteDrivePath(raw, out string normalized) ? normalized : raw;
    }

    private static void AddProcessScopeCondition(
        List<string> conditions,
        List<SqliteParameter> parameters,
        int processId,
        ulong processStartKey)
    {
        if (processStartKey > 0 && processId > 0)
        {
            conditions.Add("(process_start_key = @scopePsk OR (process_start_key = 0 AND process_id = @scopePid))");
            parameters.Add(new SqliteParameter("@scopePsk", unchecked((long)processStartKey)));
            parameters.Add(new SqliteParameter("@scopePid", processId));
        }
        else if (processStartKey > 0)
        {
            conditions.Add("process_start_key = @scopePsk");
            parameters.Add(new SqliteParameter("@scopePsk", unchecked((long)processStartKey)));
        }
        else if (processId > 0)
        {
            conditions.Add("process_id = @scopePid");
            parameters.Add(new SqliteParameter("@scopePid", processId));
        }
    }
}
