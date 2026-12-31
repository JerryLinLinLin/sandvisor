using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Data.Sqlite;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Matcher.OpenRules;
using DetectionAstaRuleLayer = Sandvisor.Core.Detection.AstaRuleLayer;

namespace Sandvisor.Service.Orchestration;

internal enum StaticProfileSubjectKind
{
    Process = 0,
    Artifact = 1,
}

internal enum StaticProfileSourcePriority
{
    Unknown = 0,
    GuestHint = 1,
    HostOffline = 2,
    HostVerified = 3,
}

internal sealed record StaticProfileDbRecord(
    string ProfileKey,
    StaticProfileSubjectKind SubjectKind,
    StaticProfileSourcePriority SourceKind,
    ulong ProcessStartKey,
    string? NormalizedPath,
    ImageSignatureTrustTier SignatureTrustTier,
    bool SignatureValid,
    string? VerifiedPublisherOrg,
    HostAuthenticodeAnomalies SignatureAnomalies,
    bool IsLolBin,
    bool IsMixedTrustLineage,
    PeInstallerRuntimeMarker InstallerMarker,
    int FormatKind,
    string? Architecture,
    long FileSizeBytes,
    double MaxEntropy,
    long OverlaySizeBytes,
    double? OverlayEntropy,
    int ImportCount,
    int ExportCount,
    string? ImphashMd5,
    string? PackerOrRuntimeTag,
    uint StructuralFlags,
    ulong CapabilityBits,
    IReadOnlyList<TelemetryStaticCapabilityDto>? Capabilities,
    IReadOnlyList<string>? AttckIds,
    string? Sha256,
    DateTimeOffset UpdatedUtc);

internal sealed record ProcessSignalRollupRecord(
    string InstanceKey,
    TelemetrySignalSeverity MaxSeverity,
    int TotalCount,
    IReadOnlyList<string>? TopBadges = null);

internal sealed record StoredDetectionStateExt(
    double? LastDecisionRequestElapsedSec = null,
    int LastSafetyScore = 100,
    bool HasSpecificOrApiOrHostSuspiciousHit = false,
    Dictionary<string, double>? CustomGroupWeightTotals = null,
    Dictionary<string, double>? AstaBenignRadar = null,
    Dictionary<string, double>? AstaMaliciousRadar = null,
    List<string>? StrongMaliciousAxes = null,
    bool HasUsedFirstCriticalBypass = false,
    Dictionary<string, double>? ObservedRadarRuleAxisBoosts = null,
    Dictionary<string, double>? LowConfidencePrimaryAxisRisk = null,
    Dictionary<string, double>? PrimaryMaliciousAxisRisk = null,
    List<double>? RecentDecisionCallElapsedSecs = null,
    bool HasCompletedEarlyBaseline = false,
    int NonQuietSliceCount = 0,
    int? LastModelNonQuietSliceCount = null,
    string? WorstClusterId = null,
    bool HadStrongSpecificApiOrHost = false,
    bool HadCriticalSpecificOrHost = false,
    List<JuliusDecisionCallRecord>? RecentDecisionCalls = null,
    Dictionary<string, JuliusClusterRiskState>? ClusterStates = null,
    Dictionary<string, string>? ClusterAliases = null,
    int SemanticMilestoneStreak = 0,
    double? LastSemanticMilestoneElapsedSec = null,
    int? LastModelDetScore = null,
    int? BenignFastDecayStartNonQuietCount = null);

internal sealed record StoredFindingEvidenceEnvelope(
    bool IsStrong = false,
    List<string>? Summaries = null);

internal sealed record StoredReportBodyEnvelope(
    DetectionReportKind ReportKind = DetectionReportKind.Final,
    string ExecutiveSummary = "",
    List<DetectionReportSectionDto>? Sections = null,
    List<string>? SummaryParagraphs = null,
    List<string>? RecommendedActions = null);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(StoredDetectionStateExt))]
[JsonSerializable(typeof(StoredFindingEvidenceEnvelope))]
[JsonSerializable(typeof(StoredReportBodyEnvelope))]
[JsonSerializable(typeof(JuliusDecisionCallTier))]
[JsonSerializable(typeof(JuliusDecisionCallRecord))]
[JsonSerializable(typeof(List<JuliusDecisionCallRecord>))]
[JsonSerializable(typeof(JuliusClusterRiskState))]
[JsonSerializable(typeof(Dictionary<string, JuliusClusterRiskState>))]
[JsonSerializable(typeof(Dictionary<string, string>))]
[JsonSerializable(typeof(Dictionary<string, int>))]
[JsonSerializable(typeof(IReadOnlyDictionary<string, double>))]
[JsonSerializable(typeof(IReadOnlyDictionary<string, int>))]
[JsonSerializable(typeof(List<DetectionReportSectionDto>))]
[JsonSerializable(typeof(List<string>))]
[JsonSerializable(typeof(List<double>))]
[JsonSerializable(typeof(TelemetryStaticCapabilityDto))]
[JsonSerializable(typeof(IReadOnlyList<TelemetryStaticCapabilityDto>))]
[JsonSerializable(typeof(List<TelemetryStaticCapabilityDto>))]
[JsonSerializable(typeof(TelemetryStaticProfileDto))]
[JsonSerializable(typeof(Dictionary<string, double>))]
internal sealed partial class ServiceDetectionStorageJsonContext : JsonSerializerContext;

internal sealed partial class SandboxTelemetryDatabase
{
    private const int MaxTimelinePageSize = 1_000;
    private const int MaxTimelineNonCursorStreamRows = 5_000;
    private const int MaxTimelineBucketCount = 256;
    private const int DefaultTimelineBucketCount = 128;
    private const int MaxTimelineProcessSpans = 500;
    private const int TimelineMaxPayloadBytes = 8 * 1024 * 1024;
    private const string DefaultOfflineDecisionModelName = "Offline Baseline";
    private static readonly DateTimeOffset s_minSaneTimelineUtc = new(2020, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private readonly record struct CachedOverviewDensityKey(
        long Sequence,
        long PruneRevision,
        int BucketCount,
        int CategoryMask,
        long StartTicks,
        long EndTicks);

    private CachedOverviewDensityKey _cachedOverviewDensityKey;
    private List<TimelineDensityBucketDto>? _cachedOverviewDensityBuckets;

    internal static bool IsSaneTimelineTimestamp(DateTimeOffset utc)
    {
        DateTimeOffset maxSane = DateTimeOffset.UtcNow.AddDays(1);
        return utc >= s_minSaneTimelineUtc && utc <= maxSane;
    }

    private readonly record struct TimelineBucketAccumulator(
        int FileCount,
        int RegistryCount,
        int NetworkCount,
        int ApiCount,
        int SignalCount,
        TelemetrySignalSeverity MaxSeverity);

    private readonly record struct AttckAggregationState(
        TelemetrySignalSeverity MaxSeverity,
        List<string> FindingIds);

    public string ComputeCompositeEtag(
        bool isRunning = false,
        bool isMonitoringEnabled = true,
        bool canOfflineScan = false,
        GuestAgentHealth agentHealth = GuestAgentHealth.Healthy)
    {
        return ComputeCompositeEtag(
            CurrentGlobalSequence,
            ProcessRevision,
            AnalysisRevision,
            ReportRevision,
            PruneRevision,
            HasOfflineScanSnapshot,
            IsForensicHoldActive,
            isRunning,
            isMonitoringEnabled,
            canOfflineScan,
            agentHealth);
    }

    public static string ComputeCompositeEtag(
        long lastSequence,
        long processRevision,
        long analysisRevision,
        long reportRevision,
        long pruneRevision,
        bool hasOfflineScan,
        bool isForensicHoldActive,
        bool isRunning,
        bool isMonitoringEnabled,
        bool canOfflineScan,
        GuestAgentHealth agentHealth,
        bool isArchived = false,
        bool hasDiskBacking = true,
        string? sandboxName = null)
    {
        int flags =
            (hasOfflineScan ? 1 : 0)
            | (isForensicHoldActive ? 2 : 0)
            | (isRunning ? 4 : 0)
            | (isMonitoringEnabled ? 8 : 0)
            | (canOfflineScan ? 16 : 0)
            | (isArchived ? 32 : 0)
            | (hasDiskBacking ? 64 : 0);

        if (string.IsNullOrEmpty(sandboxName))
        {
            return string.Create(
                CultureInfo.InvariantCulture,
                $"v6:{lastSequence}:{processRevision}:{analysisRevision}:{reportRevision}:{pruneRevision}:{flags}:{(int)agentHealth}");
        }

        byte[] nameHash = SHA256.HashData(Encoding.UTF8.GetBytes(sandboxName));
        string nameTag = Convert.ToHexStringLower(nameHash.AsSpan(0, 6));
        return string.Create(
            CultureInfo.InvariantCulture,
            $"v6:{lastSequence}:{processRevision}:{analysisRevision}:{reportRevision}:{pruneRevision}:{flags}:{(int)agentHealth}:{nameTag}");
    }

    public static string ComputeOverviewEtag(IReadOnlyList<TelemetrySandboxOverviewItem> items)
    {
        ArgumentNullException.ThrowIfNull(items);

        var sb = new StringBuilder(items.Count * 96 + 16);
        sb.Append("ov6:");
        for (int i = 0; i < items.Count; i++)
        {
            TelemetrySandboxOverviewItem item = items[i];
            sb.Append(item.SandboxId).Append('|')
              .Append(item.SandboxName ?? string.Empty).Append('|')
              .Append(item.IsMonitoringEnabled ? '1' : '0').Append('|')
              .Append(item.IsArchived ? '1' : '0').Append('|')
              .Append((int)item.LifecycleMode).Append('|')
              .Append(item.HasDisk ? '1' : '0').Append('|')
              .Append(item.StorageSizeBytes).Append('|')
              .Append(item.ProcessCount).Append('|')
              .Append(item.ArtifactCount).Append('|')
              .Append(item.ExtractableArtifactCount).Append('|')
              .Append(item.PersistenceCount).Append('|')
              .Append(item.BlockedNetworkCount).Append('|')
              .Append(item.LastEventUtc?.UtcTicks ?? 0L).Append('|')
              .Append(item.ArchivedAtUtc?.UtcTicks ?? 0L).Append('|')
              .Append(item.SafetyScore?.ToString(CultureInfo.InvariantCulture) ?? string.Empty).Append('|')
              .Append(item.Verdict ?? string.Empty).Append('|')
              .Append(item.DetectionAlertCount).Append('|')
              .Append(item.IsForensicHoldActive ? '1' : '0').Append(';');
        }

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()));
        return "ov6:" + Convert.ToHexStringLower(hash.AsSpan(0, 16));
    }

    public void SetForensicHold(bool active, string? reason = null)
    {
        string? normalizedReason = active
            ? TruncateNullable(string.IsNullOrWhiteSpace(reason) ? null : reason.Trim(), MaxSignalSummaryChars)
            : null;

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            using SqliteTransaction tx = _connection.BeginTransaction();
            UpsertMetaLocked(tx, MetaKeyForensicHoldActive, active ? "1" : "0");
            UpsertMetaLocked(tx, MetaKeyIsForensicHold, active ? "1" : "0");
            UpsertMetaLocked(tx, MetaKeyForensicHoldReason, normalizedReason);
            tx.Commit();

            Volatile.Write(ref _forensicHoldActiveFlag, active ? 1 : 0);
            Volatile.Write(ref _forensicHoldReason, normalizedReason);
            _ = Interlocked.Increment(ref _analysisRevision);
        }
    }

    public void SetCoverageGap(bool hasGap, string? reason = null)
    {
        string? normalizedReason = hasGap
            ? TruncateNullable(string.IsNullOrWhiteSpace(reason) ? null : reason.Trim(), MaxSignalSummaryChars)
            : null;

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            using SqliteTransaction tx = _connection.BeginTransaction();
            UpsertMetaLocked(tx, MetaKeyHasCoverageGap, hasGap ? "1" : "0");
            UpsertMetaLocked(tx, MetaKeyCoverageGapReason, normalizedReason);
            tx.Commit();

            Volatile.Write(ref _hasCoverageGapFlag, hasGap ? 1 : 0);
            Volatile.Write(ref _coverageGapReason, normalizedReason);
            _ = Interlocked.Increment(ref _analysisRevision);
        }
    }

    public void SetDecisionModelMetadata(
        string? activeDecisionModelName,
        bool isUsingOfflineBaseline,
        int decisionCallBudget = JuliusScoringEngine.DefaultDecisionCallBudget)
    {
        string? normalizedName = string.IsNullOrWhiteSpace(activeDecisionModelName)
            ? null
            : TruncateNonNull(activeDecisionModelName.Trim(), MaxImageNameChars);
        int clampedBudget = Math.Max(1, decisionCallBudget);

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            using SqliteTransaction tx = _connection.BeginTransaction();
            UpsertMetaLocked(tx, MetaKeyActiveDecisionModelName, normalizedName);
            UpsertMetaLocked(tx, MetaKeyIsUsingOfflineBaseline, isUsingOfflineBaseline ? "1" : "0");
            UpsertMetaLocked(tx, MetaKeyDecisionCallBudget, clampedBudget.ToString(CultureInfo.InvariantCulture));
            tx.Commit();

            Volatile.Write(ref _activeDecisionModelName, normalizedName);
            Volatile.Write(ref _isUsingOfflineBaselineFlag, isUsingOfflineBaseline ? 1 : 0);
            Volatile.Write(ref _decisionCallBudget, clampedBudget);
            _ = Interlocked.Increment(ref _analysisRevision);
        }
    }

    public List<OpenRuleSession.StartMarker> LoadAstaProcessMarkers(int? bootSeq = null)
    {
        int effectiveBootSeq = Math.Max(1, bootSeq ?? CurrentBootSeq);
        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            var results = new List<OpenRuleSession.StartMarker>();
            using SqliteCommand cmd = _readConnection.CreateCommand();
            cmd.CommandText = """
                SELECT pid, process_start_key, started_ticks, field_mask, pending_blob
                FROM asta_process_markers
                WHERE boot_seq = @bootSeq
                ORDER BY started_ticks ASC, process_start_key ASC
                LIMIT @limit;
                """;
            cmd.Parameters.AddWithValue("@bootSeq", effectiveBootSeq);
            cmd.Parameters.AddWithValue("@limit", MaxAstaProcessMarkerRows);

            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                int pid = reader.GetInt32(0);
                ulong startKey = unchecked((ulong)reader.GetInt64(1));
                long startedTicks = reader.GetInt64(2);
                int fieldMask = reader.GetInt32(3);
                byte[]? pending = reader.IsDBNull(4) ? null : ReadRawBlobBytes(reader, 4, maxBytes: 16_384);
                results.Add(new OpenRuleSession.StartMarker(pid, startKey, startedTicks, fieldMask, pending));
            }

            return results;
        }
    }

    public void SaveAstaProcessMarkers(
        IReadOnlyList<OpenRuleSession.StartMarker> dirtyMarkers,
        int? bootSeq = null)
    {
        ArgumentNullException.ThrowIfNull(dirtyMarkers);
        if (dirtyMarkers.Count == 0)
        {
            return;
        }

        int effectiveBootSeq = Math.Max(1, bootSeq ?? CurrentBootSeq);
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            using SqliteTransaction tx = _connection.BeginTransaction();
            using (SqliteCommand cmd = _connection.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = """
                    INSERT INTO asta_process_markers (
                        boot_seq, process_start_key, pid, started_ticks, field_mask, pending_blob)
                    VALUES (
                        @bootSeq, @startKey, @pid, @startedTicks, @fieldMask, @pendingBlob)
                    ON CONFLICT(boot_seq, process_start_key) DO UPDATE SET
                        pid = excluded.pid,
                        started_ticks = excluded.started_ticks,
                        field_mask = excluded.field_mask,
                        pending_blob = excluded.pending_blob;
                    """;

                SqliteParameter pBootSeq = cmd.Parameters.Add("@bootSeq", SqliteType.Integer);
                SqliteParameter pStartKey = cmd.Parameters.Add("@startKey", SqliteType.Integer);
                SqliteParameter pPid = cmd.Parameters.Add("@pid", SqliteType.Integer);
                SqliteParameter pStartedTicks = cmd.Parameters.Add("@startedTicks", SqliteType.Integer);
                SqliteParameter pFieldMask = cmd.Parameters.Add("@fieldMask", SqliteType.Integer);
                SqliteParameter pPending = cmd.Parameters.Add("@pendingBlob", SqliteType.Blob);
                pBootSeq.Value = effectiveBootSeq;

                int limit = Math.Min(dirtyMarkers.Count, MaxAstaProcessMarkerRows);
                for (int i = 0; i < limit; i++)
                {
                    OpenRuleSession.StartMarker marker = dirtyMarkers[i];
                    if (marker.Key == 0 || marker.Pid <= 0)
                    {
                        continue;
                    }

                    pStartKey.Value = unchecked((long)marker.Key);
                    pPid.Value = marker.Pid;
                    pStartedTicks.Value = marker.Ticks;
                    pFieldMask.Value = marker.Fields;
                    pPending.Value = marker.Pending is { Length: > 0 } ? marker.Pending : DBNull.Value;
                    cmd.ExecuteNonQuery();
                }
            }

            TrimAstaProcessMarkersToCapLocked(tx, effectiveBootSeq);
            tx.Commit();
        }
    }

    public void ClearAstaProcessMarkers(int? bootSeq = null)
    {
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            using SqliteTransaction tx = _connection.BeginTransaction();
            using SqliteCommand cmd = _connection.CreateCommand();
            cmd.Transaction = tx;
            if (bootSeq.HasValue)
            {
                cmd.CommandText = "DELETE FROM asta_process_markers WHERE boot_seq = @bootSeq;";
                cmd.Parameters.AddWithValue("@bootSeq", Math.Max(1, bootSeq.Value));
            }
            else
            {
                cmd.CommandText = "DELETE FROM asta_process_markers;";
            }

            cmd.ExecuteNonQuery();
            tx.Commit();
        }
    }

    public JuliusStateSnapshot? LoadDetectionSessionState(int? bootSeq = null)
    {
        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            return LoadDetectionSessionStateLocked(bootSeq);
        }
    }

    public void SaveDetectionSessionState(JuliusStateSnapshot state)
    {
        ArgumentNullException.ThrowIfNull(state);

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            using SqliteTransaction tx = _connection.BeginTransaction();
            SaveDetectionSessionStateLocked(tx, state);
            tx.Commit();

            _ = Interlocked.Increment(ref _analysisRevision);
        }
    }

    /// <summary>Stores what is known about the trust of running programs while the sandbox hibernates.</summary>
    public void SaveProcessTrustState(string state)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(state);

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            using SqliteTransaction tx = _connection.BeginTransaction();
            UpsertMetaLocked(tx, MetaKeyProcessTrustState, state);
            tx.Commit();
        }
    }

    /// <summary>Returns the stored trust state and removes it, so that it can never be applied once it is outdated.</summary>
    public string? TakeProcessTrustState()
    {
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            using SqliteCommand cmd = _connection.CreateCommand();
            cmd.CommandText = "DELETE FROM meta WHERE key = @key RETURNING value;";
            cmd.Parameters.AddWithValue("@key", MetaKeyProcessTrustState);
            return cmd.ExecuteScalar() as string;
        }
    }

    public void UpsertDetectionFinding(DetectionFindingDto finding, bool additiveOccurrences = false)
    {
        ArgumentNullException.ThrowIfNull(finding);
        UpsertDetectionFindings([finding], additiveOccurrences);
    }

    public void UpsertDetectionFindings(
        IReadOnlyList<DetectionFindingDto> findings,
        bool additiveOccurrences = false)
    {
        ArgumentNullException.ThrowIfNull(findings);
        if (findings.Count == 0)
        {
            return;
        }

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            using SqliteTransaction tx = _connection.BeginTransaction();
            UpsertDetectionFindingsLocked(tx, findings, additiveOccurrences);
            tx.Commit();

            _ = Interlocked.Increment(ref _analysisRevision);
        }
    }

    public List<DetectionFindingDto> LoadDetectionFindings(int? bootSeq = null, int maxFindings = 512)
    {
        int clampedLimit = Math.Clamp(maxFindings <= 0 ? 512 : maxFindings, 1, MaxHostDetectionFindingRows + MaxGuestDetectionFindingRows);
        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            return LoadDetectionFindingsLocked(bootSeq, clampedLimit);
        }
    }

    public void AppendDetectionSlice(
        int bootSeq,
        DetectionSliceDto slice,
        JuliusStateSnapshot? updatedState = null)
    {
        ArgumentNullException.ThrowIfNull(slice);
        int effectiveBootSeq = Math.Max(1, bootSeq);

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            using SqliteTransaction tx = _connection.BeginTransaction();
            UpsertDetectionSliceLocked(tx, effectiveBootSeq, slice);
            if (updatedState is not null)
            {
                SaveDetectionSessionStateLocked(tx, updatedState);
            }

            EnforceDetectionSlicesCapLocked(tx);
            tx.Commit();

            _ = Interlocked.Increment(ref _analysisRevision);
        }
    }

    public void ApplyAsyncModelBackfill(int bootSeq, JuliusBackfillResult backfillResult)
    {
        ArgumentNullException.ThrowIfNull(backfillResult);
        ApplyAsyncModelBackfill(bootSeq, backfillResult.UpdatedSlices, backfillResult.UpdatedState);
    }

    public void ApplyAsyncModelBackfill(
        int bootSeq,
        IReadOnlyList<DetectionSliceDto> updatedSlices,
        JuliusStateSnapshot updatedState)
    {
        ArgumentNullException.ThrowIfNull(updatedSlices);
        ArgumentNullException.ThrowIfNull(updatedState);

        int effectiveBootSeq = Math.Max(1, bootSeq);
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            // Atomic transaction: update target slice k, all trailing slices k+1..N, and session state together.
            using SqliteTransaction tx = _connection.BeginTransaction();
            if (updatedSlices.Count > 0)
            {
                using SqliteCommand updateCmd = _connection.CreateCommand();
                updateCmd.Transaction = tx;
                updateCmd.CommandText = """
                    UPDATE detection_slices
                    SET safety_score = @safetyScore,
                        safety_delta = @safetyDelta,
                        source = @source,
                        drivers_json = @driversJson
                    WHERE boot_seq = @bootSeq AND slice_index = @sliceIndex;
                    """;

                SqliteParameter pBootSeq = updateCmd.Parameters.Add("@bootSeq", SqliteType.Integer);
                SqliteParameter pSliceIdx = updateCmd.Parameters.Add("@sliceIndex", SqliteType.Integer);
                SqliteParameter pScore = updateCmd.Parameters.Add("@safetyScore", SqliteType.Integer);
                SqliteParameter pDelta = updateCmd.Parameters.Add("@safetyDelta", SqliteType.Integer);
                SqliteParameter pSource = updateCmd.Parameters.Add("@source", SqliteType.Text);
                SqliteParameter pDrivers = updateCmd.Parameters.Add("@driversJson", SqliteType.Text);
                pBootSeq.Value = effectiveBootSeq;

                for (int i = 0; i < updatedSlices.Count; i++)
                {
                    DetectionSliceDto slice = updatedSlices[i];
                    pSliceIdx.Value = slice.SliceIndex;
                    pScore.Value = Math.Clamp(slice.SafetyScore, 0, 100);
                    pDelta.Value = slice.SafetyDelta;
                    pSource.Value = TruncateNonNull(string.IsNullOrWhiteSpace(slice.Source) ? "offline" : slice.Source.Trim(), MaxCreationMethodChars);
                    string? driversJson = slice.Drivers is { Count: > 0 }
                        ? JsonSerializer.Serialize(slice.Drivers, DetectionJsonContext.Default.IReadOnlyListDetectionSliceDriverDto)
                        : null;
                    pDrivers.Value = (object?)driversJson ?? DBNull.Value;
                    int updated = updateCmd.ExecuteNonQuery();
                    if (updated == 0)
                    {
                        UpsertDetectionSliceLocked(tx, effectiveBootSeq, slice);
                    }
                }
            }

            JuliusStateSnapshot reconciledState = updatedState;
            if (updatedSlices.Count > 0)
            {
                using SqliteCommand lowestCmd = _connection.CreateCommand();
                lowestCmd.Transaction = tx;
                lowestCmd.CommandText = """
                    SELECT safety_score, active_elapsed_sec
                    FROM detection_slices
                    WHERE boot_seq = @bootSeq
                    ORDER BY safety_score ASC, slice_index ASC
                    LIMIT 1;
                    """;
                lowestCmd.Parameters.AddWithValue("@bootSeq", effectiveBootSeq);
                using SqliteDataReader lowestReader = lowestCmd.ExecuteReader();
                if (lowestReader.Read())
                {
                    int dbLowest = Math.Clamp(lowestReader.GetInt32(0), 0, 100);
                    double dbLowestElapsed = lowestReader.GetDouble(1);
                    reconciledState = updatedState with
                    {
                        LowestSafetyScore = dbLowest,
                        LowestSafetyScoreElapsedSec = double.IsFinite(dbLowestElapsed) && dbLowestElapsed >= 0.0
                            ? dbLowestElapsed
                            : 0.0,
                    };
                }
            }

            SaveDetectionSessionStateLocked(tx, reconciledState);
            tx.Commit();

            _ = Interlocked.Increment(ref _analysisRevision);
        }
    }

    public List<DetectionSliceDto> LoadDetectionSlices(int? bootSeq = null, int maxSlices = 512)
    {
        int clampedLimit = Math.Clamp(maxSlices <= 0 ? 512 : maxSlices, 1, MaxDetectionSliceRows);
        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            int resolvedBootSeq = ResolveAnalysisBootSeqLocked(bootSeq);
            return LoadDetectionSlicesLocked(resolvedBootSeq, clampedLimit);
        }
    }

    public (int LowestSafetyScore, double LowestSafetyScoreElapsedSec) GetPreTargetLowestSafetyScore(
        int bootSeq,
        int targetSliceIndex)
    {
        int effectiveBootSeq = Math.Max(1, bootSeq);
        if (targetSliceIndex <= 0)
        {
            return (100, 0.0);
        }

        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            using SqliteCommand cmd = _readConnection.CreateCommand();
            cmd.CommandText = """
                SELECT safety_score, active_elapsed_sec
                FROM detection_slices
                WHERE boot_seq = @bootSeq AND slice_index < @targetSliceIndex
                ORDER BY safety_score ASC, slice_index ASC
                LIMIT 1;
                """;
            cmd.Parameters.AddWithValue("@bootSeq", effectiveBootSeq);
            cmd.Parameters.AddWithValue("@targetSliceIndex", targetSliceIndex);

            using SqliteDataReader reader = cmd.ExecuteReader();
            if (reader.Read())
            {
                int lowest = Math.Clamp(reader.GetInt32(0), 0, 100);
                double elapsed = reader.GetDouble(1);
                return (lowest, double.IsFinite(elapsed) && elapsed >= 0.0 ? elapsed : 0.0);
            }

            return (100, 0.0);
        }
    }

    public List<TelemetryProcessRecord> LoadBootProcesses(int bootSeq, int maxProcesses = 4_096)
    {
        int effectiveBootSeq = Math.Max(1, bootSeq);
        int clampedLimit = Math.Clamp(maxProcesses <= 0 ? 4_096 : maxProcesses, 1, 16_384);
        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            var parameters = new List<SqliteParameter>(1)
            {
                new("@bootSeq", effectiveBootSeq),
            };
            return ReadProcessesLocked(
                $"""
                SELECT {ProcessSelectColumns}
                FROM processes
                WHERE boot_seq = @bootSeq
                ORDER BY started_at_ticks ASC, process_id ASC
                LIMIT @limit;
                """,
                parameters,
                limit: clampedLimit);
        }
    }

    public void UpsertProcessSignalRollups(IReadOnlyList<ProcessSignalRollupRecord> rollups)
    {
        ArgumentNullException.ThrowIfNull(rollups);
        if (rollups.Count == 0)
        {
            return;
        }

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            using SqliteTransaction tx = _connection.BeginTransaction();
            using SqliteCommand cmd = _connection.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO process_signal_rollups (instance_key, max_severity, total_count, top_badges_json)
                VALUES (@instanceKey, @maxSeverity, @totalCount, @topBadgesJson)
                ON CONFLICT(instance_key) DO UPDATE SET
                    max_severity = excluded.max_severity,
                    total_count = excluded.total_count,
                    top_badges_json = excluded.top_badges_json;
                """;

            SqliteParameter pKey = cmd.Parameters.Add("@instanceKey", SqliteType.Text);
            SqliteParameter pSev = cmd.Parameters.Add("@maxSeverity", SqliteType.Integer);
            SqliteParameter pCount = cmd.Parameters.Add("@totalCount", SqliteType.Integer);
            SqliteParameter pBadges = cmd.Parameters.Add("@topBadgesJson", SqliteType.Text);

            for (int i = 0; i < rollups.Count; i++)
            {
                ProcessSignalRollupRecord rollup = rollups[i];
                if (string.IsNullOrWhiteSpace(rollup.InstanceKey))
                {
                    continue;
                }

                pKey.Value = TruncateNonNull(rollup.InstanceKey.Trim(), MaxImageNameChars);
                pSev.Value = (int)(Enum.IsDefined(rollup.MaxSeverity) ? rollup.MaxSeverity : TelemetrySignalSeverity.Info);
                pCount.Value = Math.Max(0, rollup.TotalCount);
                pBadges.Value = rollup.TopBadges is { Count: > 0 }
                    ? JsonSerializer.Serialize(rollup.TopBadges, DetectionJsonContext.Default.IReadOnlyListString)
                    : DBNull.Value;
                cmd.ExecuteNonQuery();
            }

            tx.Commit();
            _ = Interlocked.Increment(ref _analysisRevision);
        }
    }

    public void UpsertStaticProfiles(IReadOnlyList<StaticProfileDbRecord> profiles)
    {
        ArgumentNullException.ThrowIfNull(profiles);
        if (profiles.Count == 0)
        {
            return;
        }

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            using SqliteTransaction tx = _connection.BeginTransaction();
            using SqliteCommand cmd = _connection.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO static_profiles (
                    profile_key, subject_kind, source_kind, process_start_key, normalized_path,
                    signature_trust_tier, signature_valid, verified_publisher_org, signature_anomalies,
                    is_lolbin, is_mixed_trust_lineage, installer_marker, format_kind, architecture,
                    file_size_bytes, max_entropy, overlay_size_bytes, overlay_entropy, import_count,
                    export_count, imphash_md5, packer_or_runtime_tag, structural_flags, capability_bits,
                    capabilities_json, attck_ids_json, sha256, updated_utc)
                VALUES (
                    @profileKey, @subjectKind, @sourceKind, @processStartKey, @normalizedPath,
                    @sigTier, @sigValid, @publisherOrg, @sigAnomalies,
                    @isLolBin, @isMixedTrust, @installerMarker, @formatKind, @architecture,
                    @fileSizeBytes, @maxEntropy, @overlaySizeBytes, @overlayEntropy, @importCount,
                    @exportCount, @imphashMd5, @packerTag, @structuralFlags, @capabilityBits,
                    @capabilitiesJson, @attckIdsJson, @sha256, @updatedUtc)
                ON CONFLICT(profile_key) DO UPDATE SET
                    source_kind = MAX(static_profiles.source_kind, excluded.source_kind),
                    process_start_key = CASE WHEN excluded.process_start_key <> 0 THEN excluded.process_start_key ELSE static_profiles.process_start_key END,
                    normalized_path = COALESCE(excluded.normalized_path, static_profiles.normalized_path),
                    signature_anomalies = (static_profiles.signature_anomalies | excluded.signature_anomalies),
                    is_lolbin = (static_profiles.is_lolbin OR excluded.is_lolbin),
                    is_mixed_trust_lineage = (static_profiles.is_mixed_trust_lineage OR excluded.is_mixed_trust_lineage),
                    structural_flags = (static_profiles.structural_flags | excluded.structural_flags),
                    capability_bits = (static_profiles.capability_bits | excluded.capability_bits),
                    signature_trust_tier = CASE
                        WHEN (excluded.signature_anomalies & 3135) <> 0 THEN excluded.signature_trust_tier
                        WHEN (static_profiles.signature_anomalies & 3135) <> 0 THEN static_profiles.signature_trust_tier
                        WHEN excluded.signature_trust_tier <> 0 AND (static_profiles.signature_trust_tier = 0 OR excluded.source_kind >= static_profiles.source_kind) THEN excluded.signature_trust_tier
                        ELSE static_profiles.signature_trust_tier
                    END,
                    signature_valid = CASE
                        WHEN (excluded.signature_anomalies & 3135) <> 0 THEN excluded.signature_valid
                        WHEN (static_profiles.signature_anomalies & 3135) <> 0 THEN static_profiles.signature_valid
                        WHEN excluded.signature_trust_tier <> 0 AND (static_profiles.signature_trust_tier = 0 OR excluded.source_kind >= static_profiles.source_kind) THEN excluded.signature_valid
                        ELSE static_profiles.signature_valid
                    END,
                    verified_publisher_org = CASE
                        WHEN (excluded.signature_anomalies & 3135) <> 0 THEN excluded.verified_publisher_org
                        WHEN (static_profiles.signature_anomalies & 3135) <> 0 THEN static_profiles.verified_publisher_org
                        WHEN excluded.signature_trust_tier <> 0 AND (static_profiles.signature_trust_tier = 0 OR excluded.source_kind >= static_profiles.source_kind) THEN excluded.verified_publisher_org
                        ELSE static_profiles.verified_publisher_org
                    END,
                    installer_marker = CASE WHEN excluded.installer_marker <> 0 THEN excluded.installer_marker ELSE static_profiles.installer_marker END,
                    format_kind = CASE WHEN excluded.format_kind <> 0 AND (static_profiles.format_kind = 0 OR excluded.source_kind >= static_profiles.source_kind) THEN excluded.format_kind ELSE static_profiles.format_kind END,
                    architecture = CASE WHEN excluded.architecture IS NOT NULL AND (static_profiles.architecture IS NULL OR excluded.source_kind >= static_profiles.source_kind) THEN excluded.architecture ELSE static_profiles.architecture END,
                    file_size_bytes = CASE WHEN excluded.file_size_bytes > 0 AND (static_profiles.file_size_bytes = 0 OR excluded.source_kind >= static_profiles.source_kind) THEN excluded.file_size_bytes ELSE static_profiles.file_size_bytes END,
                    max_entropy = CASE WHEN excluded.max_entropy > 0 AND (static_profiles.max_entropy = 0 OR excluded.source_kind >= static_profiles.source_kind) THEN excluded.max_entropy ELSE static_profiles.max_entropy END,
                    overlay_size_bytes = CASE WHEN excluded.overlay_size_bytes > 0 AND (static_profiles.overlay_size_bytes = 0 OR excluded.source_kind >= static_profiles.source_kind) THEN excluded.overlay_size_bytes ELSE static_profiles.overlay_size_bytes END,
                    overlay_entropy = CASE WHEN excluded.overlay_entropy IS NOT NULL AND (static_profiles.overlay_entropy IS NULL OR excluded.source_kind >= static_profiles.source_kind) THEN excluded.overlay_entropy ELSE static_profiles.overlay_entropy END,
                    import_count = CASE WHEN excluded.import_count > 0 AND (static_profiles.import_count = 0 OR excluded.source_kind >= static_profiles.source_kind) THEN excluded.import_count ELSE static_profiles.import_count END,
                    export_count = CASE WHEN excluded.export_count > 0 AND (static_profiles.export_count = 0 OR excluded.source_kind >= static_profiles.source_kind) THEN excluded.export_count ELSE static_profiles.export_count END,
                    imphash_md5 = CASE WHEN excluded.imphash_md5 IS NOT NULL AND (static_profiles.imphash_md5 IS NULL OR excluded.source_kind >= static_profiles.source_kind) THEN excluded.imphash_md5 ELSE static_profiles.imphash_md5 END,
                    packer_or_runtime_tag = CASE WHEN excluded.packer_or_runtime_tag IS NOT NULL AND (static_profiles.packer_or_runtime_tag IS NULL OR excluded.source_kind >= static_profiles.source_kind) THEN excluded.packer_or_runtime_tag ELSE static_profiles.packer_or_runtime_tag END,
                    capabilities_json = CASE WHEN excluded.capabilities_json IS NOT NULL AND (static_profiles.capabilities_json IS NULL OR excluded.source_kind >= static_profiles.source_kind) THEN excluded.capabilities_json ELSE static_profiles.capabilities_json END,
                    attck_ids_json = CASE WHEN excluded.attck_ids_json IS NOT NULL AND (static_profiles.attck_ids_json IS NULL OR excluded.source_kind >= static_profiles.source_kind) THEN excluded.attck_ids_json ELSE static_profiles.attck_ids_json END,
                    sha256 = CASE WHEN excluded.sha256 IS NOT NULL AND (static_profiles.sha256 IS NULL OR excluded.source_kind >= static_profiles.source_kind) THEN excluded.sha256 ELSE static_profiles.sha256 END,
                    updated_utc = excluded.updated_utc;
                """;

            SqliteParameter pKey = cmd.Parameters.Add("@profileKey", SqliteType.Text);
            SqliteParameter pSubject = cmd.Parameters.Add("@subjectKind", SqliteType.Integer);
            SqliteParameter pSource = cmd.Parameters.Add("@sourceKind", SqliteType.Integer);
            SqliteParameter pStartKey = cmd.Parameters.Add("@processStartKey", SqliteType.Integer);
            SqliteParameter pNormPath = cmd.Parameters.Add("@normalizedPath", SqliteType.Text);
            SqliteParameter pSigTier = cmd.Parameters.Add("@sigTier", SqliteType.Integer);
            SqliteParameter pSigValid = cmd.Parameters.Add("@sigValid", SqliteType.Integer);
            SqliteParameter pPubOrg = cmd.Parameters.Add("@publisherOrg", SqliteType.Text);
            SqliteParameter pSigAnom = cmd.Parameters.Add("@sigAnomalies", SqliteType.Integer);
            SqliteParameter pLolBin = cmd.Parameters.Add("@isLolBin", SqliteType.Integer);
            SqliteParameter pMixed = cmd.Parameters.Add("@isMixedTrust", SqliteType.Integer);
            SqliteParameter pMarker = cmd.Parameters.Add("@installerMarker", SqliteType.Integer);
            SqliteParameter pFmt = cmd.Parameters.Add("@formatKind", SqliteType.Integer);
            SqliteParameter pArch = cmd.Parameters.Add("@architecture", SqliteType.Text);
            SqliteParameter pSize = cmd.Parameters.Add("@fileSizeBytes", SqliteType.Integer);
            SqliteParameter pEnt = cmd.Parameters.Add("@maxEntropy", SqliteType.Real);
            SqliteParameter pOvSize = cmd.Parameters.Add("@overlaySizeBytes", SqliteType.Integer);
            SqliteParameter pOvEnt = cmd.Parameters.Add("@overlayEntropy", SqliteType.Real);
            SqliteParameter pImp = cmd.Parameters.Add("@importCount", SqliteType.Integer);
            SqliteParameter pExp = cmd.Parameters.Add("@exportCount", SqliteType.Integer);
            SqliteParameter pImphash = cmd.Parameters.Add("@imphashMd5", SqliteType.Text);
            SqliteParameter pPacker = cmd.Parameters.Add("@packerTag", SqliteType.Text);
            SqliteParameter pStructFlags = cmd.Parameters.Add("@structuralFlags", SqliteType.Integer);
            SqliteParameter pCapBits = cmd.Parameters.Add("@capabilityBits", SqliteType.Integer);
            SqliteParameter pCapsJson = cmd.Parameters.Add("@capabilitiesJson", SqliteType.Text);
            SqliteParameter pAttckJson = cmd.Parameters.Add("@attckIdsJson", SqliteType.Text);
            SqliteParameter pSha = cmd.Parameters.Add("@sha256", SqliteType.Text);
            SqliteParameter pUpdated = cmd.Parameters.Add("@updatedUtc", SqliteType.Text);

            for (int i = 0; i < profiles.Count; i++)
            {
                StaticProfileDbRecord item = profiles[i];
                if (string.IsNullOrWhiteSpace(item.ProfileKey))
                {
                    continue;
                }

                string? capsJson = item.Capabilities is { Count: > 0 }
                    ? JsonSerializer.Serialize(item.Capabilities, ServiceDetectionStorageJsonContext.Default.IReadOnlyListTelemetryStaticCapabilityDto)
                    : null;
                string? attckJson = item.AttckIds is { Count: > 0 }
                    ? JsonSerializer.Serialize(item.AttckIds, DetectionJsonContext.Default.IReadOnlyListString)
                    : null;

                pKey.Value = TruncateNonNull(item.ProfileKey.Trim(), MaxPathChars);
                pSubject.Value = (int)item.SubjectKind;
                pSource.Value = (int)item.SourceKind;
                pStartKey.Value = unchecked((long)item.ProcessStartKey);
                pNormPath.Value = ToDbValue(TruncateNullable(item.NormalizedPath, MaxPathChars));
                pSigTier.Value = (int)item.SignatureTrustTier;
                pSigValid.Value = item.SignatureValid ? 1 : 0;
                pPubOrg.Value = ToDbValue(TruncateNullable(item.VerifiedPublisherOrg, MaxImageNameChars));
                pSigAnom.Value = (long)(uint)item.SignatureAnomalies;
                pLolBin.Value = item.IsLolBin ? 1 : 0;
                pMixed.Value = item.IsMixedTrustLineage ? 1 : 0;
                pMarker.Value = (int)item.InstallerMarker;
                pFmt.Value = item.FormatKind;
                pArch.Value = ToDbValue(TruncateNullable(item.Architecture, 32));
                pSize.Value = Math.Max(0L, item.FileSizeBytes);
                pEnt.Value = double.IsFinite(item.MaxEntropy) ? Math.Clamp(item.MaxEntropy, 0.0, 8.0) : 0.0;
                pOvSize.Value = Math.Max(0L, item.OverlaySizeBytes);
                pOvEnt.Value = item.OverlayEntropy.HasValue && double.IsFinite(item.OverlayEntropy.Value)
                    ? Math.Clamp(item.OverlayEntropy.Value, 0.0, 8.0)
                    : DBNull.Value;
                pImp.Value = Math.Max(0, item.ImportCount);
                pExp.Value = Math.Max(0, item.ExportCount);
                pImphash.Value = ToDbValue(TruncateNullable(item.ImphashMd5, 64));
                pPacker.Value = ToDbValue(TruncateNullable(item.PackerOrRuntimeTag, 128));
                pStructFlags.Value = (long)item.StructuralFlags;
                pCapBits.Value = unchecked((long)item.CapabilityBits);
                pCapsJson.Value = ToDbValue(capsJson);
                pAttckJson.Value = ToDbValue(attckJson);
                pSha.Value = ToDbValue(TruncateNullable(item.Sha256, 128));
                pUpdated.Value = FormatUtc(item.UpdatedUtc);
                cmd.ExecuteNonQuery();
            }

            tx.Commit();
            _ = Interlocked.Increment(ref _processRevision);
        }
    }

    public Dictionary<string, ProcessSignalRollupRecord> LoadProcessSignalRollups(
        IReadOnlyList<string>? instanceKeys = null)
    {
        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            return LoadProcessSignalRollupsLocked(instanceKeys);
        }
    }

    public long SaveDetectionReport(DetectionReportDto report)
    {
        ArgumentNullException.ThrowIfNull(report);

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            long reportId;
            using (SqliteTransaction tx = _connection.BeginTransaction())
            {
                string kpiJson = JsonSerializer.Serialize(report.Kpi, DetectionJsonContext.Default.DetectionReportKpiDto);
                var bodyEnvelope = new StoredReportBodyEnvelope(
                    ReportKind: report.ReportKind,
                    ExecutiveSummary: report.ExecutiveSummary ?? string.Empty,
                    Sections: report.Sections is { Count: > 0 } ? [.. report.Sections] : [],
                    SummaryParagraphs: report.SummaryParagraphs is { Count: > 0 } ? [.. report.SummaryParagraphs] : [],
                    RecommendedActions: report.RecommendedActions is { Count: > 0 } ? [.. report.RecommendedActions] : null);
                string bodyJson = JsonSerializer.Serialize(bodyEnvelope, ServiceDetectionStorageJsonContext.Default.StoredReportBodyEnvelope);
                string citedJson = JsonSerializer.Serialize(
                    report.CitedFindingIds ?? [],
                    DetectionJsonContext.Default.IReadOnlyListString);

                using (SqliteCommand insertCmd = _connection.CreateCommand())
                {
                    insertCmd.Transaction = tx;
                    insertCmd.CommandText = """
                        INSERT INTO detection_reports (
                            boot_seq, generated_utc, is_interim, is_stale_after_offline_scan,
                            model_profile_id, model_display_name, is_deterministic_fallback, fallback_reason,
                            final_safety_score, lowest_safety_score, verdict,
                            kpi_json, summary_paragraphs_json, cited_finding_ids_json)
                        VALUES (
                            @bootSeq, @generatedUtc, @isInterim, @isStale,
                            @modelProfileId, @modelDisplayName, @isFallback, @fallbackReason,
                            @finalScore, @lowestScore, @verdict,
                            @kpiJson, @bodyJson, @citedJson);
                        SELECT last_insert_rowid();
                        """;

                    insertCmd.Parameters.AddWithValue("@bootSeq", Math.Max(1, report.BootSeq));
                    insertCmd.Parameters.AddWithValue("@generatedUtc", FormatUtc(report.GeneratedUtc));
                    insertCmd.Parameters.AddWithValue("@isInterim", report.IsInterim ? 1 : 0);
                    insertCmd.Parameters.AddWithValue("@isStale", report.IsStaleAfterOfflineScan ? 1 : 0);
                    insertCmd.Parameters.AddWithValue("@modelProfileId", ToDbValue(TruncateNullable(report.ModelProfileId, MaxImageNameChars)));
                    insertCmd.Parameters.AddWithValue("@modelDisplayName", ToDbValue(TruncateNullable(report.ModelDisplayName, MaxImageNameChars)));
                    insertCmd.Parameters.AddWithValue("@isFallback", report.IsDeterministicFallback ? 1 : 0);
                    insertCmd.Parameters.AddWithValue("@fallbackReason", ToDbValue(TruncateNullable(report.FallbackReason, MaxSignalSummaryChars)));
                    insertCmd.Parameters.AddWithValue("@finalScore", Math.Clamp(report.FinalSafetyScore, 0, 100));
                    insertCmd.Parameters.AddWithValue("@lowestScore", Math.Clamp(report.LowestSafetyScore, 0, 100));
                    insertCmd.Parameters.AddWithValue("@verdict", report.Verdict.ToString());
                    insertCmd.Parameters.AddWithValue("@kpiJson", kpiJson);
                    insertCmd.Parameters.AddWithValue("@bodyJson", bodyJson);
                    insertCmd.Parameters.AddWithValue("@citedJson", citedJson);

                    object? scalar = insertCmd.ExecuteScalar();
                    reportId = scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
                }

                TrimDetectionReportsToCapLocked(tx);
                tx.Commit();
            }

            _ = Interlocked.Increment(ref _reportRevision);
            return reportId;
        }
    }

    public int MarkReportsStaleAfterOfflineScan()
    {
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            int updated;
            using (SqliteTransaction tx = _connection.BeginTransaction())
            {
                updated = MarkReportsStaleAfterOfflineScanLocked(tx);
                tx.Commit();
            }

            if (updated > 0)
            {
                _ = Interlocked.Increment(ref _reportRevision);
            }

            return updated;
        }
    }

    public DetectionAnalysisResponse GetDetectionAnalysis(
        DetectionAnalysisRequest request,
        string? activeDecisionModelName = null,
        bool? isUsingOfflineBaseline = null,
        int? decisionCallBudget = null,
        Func<string, OpenRule?>? customRuleResolver = null)
    {
        ArgumentNullException.ThrowIfNull(request);

        int maxSlices = Math.Clamp(request.MaxSlices <= 0 ? 512 : request.MaxSlices, 1, MaxDetectionSliceRows);
        int maxFindings = Math.Clamp(request.MaxFindings <= 0 ? 512 : request.MaxFindings, 1, MaxHostDetectionFindingRows + MaxGuestDetectionFindingRows);
        string effectiveLanguage = !string.IsNullOrWhiteSpace(request.LanguageCode)
            ? request.LanguageCode.Trim()
            : SandvisorLocalizer.EffectiveLanguage;

        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            int resolvedBootSeq = ResolveAnalysisBootSeqLocked(request.BootSeq);
            JuliusStateSnapshot? sessionState = LoadDetectionSessionStateLocked(resolvedBootSeq);
            List<DetectionSliceDto> slices = LoadDetectionSlicesLocked(resolvedBootSeq, maxSlices);
            List<DetectionFindingDto> findings = LoadDetectionFindingsLocked(resolvedBootSeq, maxFindings);
            LocalizeFindingsInPlace(findings, effectiveLanguage, customRuleResolver);
            LocalizeSliceDriversInPlace(slices, effectiveLanguage, customRuleResolver);
            SandboxCounterSnapshot counters = ReadCountersLocked();

            bool hasData = sessionState is not null || slices.Count > 0 || findings.Count > 0;
            bool hasAnyTelemetry = counters.Processes > 0
                || counters.Artifacts > 0
                || counters.Files > 0
                || counters.Registry > 0
                || counters.Network > 0
                || counters.Api > 0
                || counters.SecuritySignals > 0;
            bool isLegacyUnscored = !hasData && hasAnyTelemetry;

            int hardCeiling = sessionState is not null
                ? Math.Clamp(sessionState.HardCeiling, JuliusScoringEngine.HardCeilingKillChain, 100)
                : 100;
            int? currentScore = null;
            int? lowestScore = null;
            double lowestElapsed = sessionState?.LowestSafetyScoreElapsedSec ?? 0.0;
            DetectionVerdict verdict = DetectionVerdict.Unknown;

            if (hasData)
            {
                int computedCurrent = slices.Count > 0
                    ? Math.Clamp(slices[^1].SafetyScore, 0, hardCeiling)
                    : (sessionState is not null ? JuliusScoringEngine.ComputeFinalSessionScore(sessionState) : 100);
                if (sessionState?.IrreversibleRedPeakHit == true)
                {
                    computedCurrent = Math.Min(computedCurrent, JuliusScoringEngine.SuspiciousThreshold - 1);
                }

                currentScore = Math.Clamp(computedCurrent, 0, 100);
                int computedLowest = sessionState?.LowestSafetyScore ?? currentScore.Value;
                for (int i = 0; i < slices.Count; i++)
                {
                    if (slices[i].SafetyScore < computedLowest)
                    {
                        computedLowest = slices[i].SafetyScore;
                        lowestElapsed = slices[i].ActiveElapsedSec;
                    }
                }

                lowestScore = Math.Clamp(Math.Min(computedLowest, currentScore.Value), 0, 100);
                verdict = JuliusScoringEngine.ClassifyVerdict(currentScore.Value);
            }

            bool hasGap = HasCoverageGap;
            string? gapReason = CoverageGapReason;
            for (int i = slices.Count - 1; i >= 0; i--)
            {
                if (slices[i].IsPartial)
                {
                    hasGap = true;
                    if (string.IsNullOrWhiteSpace(gapReason) && !string.IsNullOrWhiteSpace(slices[i].GapReason))
                    {
                        gapReason = slices[i].GapReason;
                    }

                    break;
                }
            }

            List<DetectionRadarAxisDto> benignAxes = NormalizeRadarAxes(
                DetectionRadarAxes.BenignKeys,
                sessionState?.CurrentBenignRadar);
            List<DetectionRadarAxisDto> maliciousAxes = NormalizeRadarAxes(
                DetectionRadarAxes.MaliciousKeys,
                sessionState?.CurrentMaliciousRadar);
            List<DetectionAttckHitDto> attckHits = AggregateAttckHits(findings);

            string resolvedModelName = !string.IsNullOrWhiteSpace(activeDecisionModelName)
                ? activeDecisionModelName.Trim()
                : (Volatile.Read(ref _activeDecisionModelName) ?? DefaultOfflineDecisionModelName);
            bool resolvedOffline = isUsingOfflineBaseline ?? (Volatile.Read(ref _isUsingOfflineBaselineFlag) != 0);
            int resolvedBudget = decisionCallBudget is > 0
                ? decisionCallBudget.Value
                : Math.Max(1, Volatile.Read(ref _decisionCallBudget));

            double resolvedActiveElapsed = sessionState?.ActiveElapsedSec ?? (slices.Count > 0 ? slices[^1].ActiveElapsedSec : 0.0);
            int windowDecisionCallsUsed = sessionState is not null
                ? JuliusScoringEngine.CountCallsInSlidingWindow(
                    sessionState.RecentDecisionCallElapsedSecs,
                    resolvedActiveElapsed,
                    sessionState.DecisionCallsUsed)
                : 0;

            return new DetectionAnalysisResponse(
                SandboxId: SandboxId,
                BootSeq: resolvedBootSeq,
                AnalysisRevision: AnalysisRevision,
                HasData: hasData,
                IsLegacyUnscored: isLegacyUnscored,
                CurrentSafetyScore: currentScore,
                LowestSafetyScore: lowestScore,
                LowestSafetyScoreElapsedSec: lowestElapsed,
                Verdict: verdict,
                HardCeiling: hardCeiling,
                HasCoverageGap: hasGap,
                CoverageGapReason: gapReason,
                ActiveElapsedSec: resolvedActiveElapsed,
                BenignRadarAxes: benignAxes,
                MaliciousRadarAxes: maliciousAxes,
                AttckHits: attckHits,
                Slices: slices,
                Findings: findings,
                ActiveDecisionModelName: resolvedModelName,
                IsUsingOfflineBaseline: resolvedOffline,
                DecisionCallsUsed: windowDecisionCallsUsed,
                DecisionCallBudget: resolvedBudget);
        }
    }

    public DetectionReportResponse GetDetectionReport(
        DetectionReportRequest request,
        bool canGenerateInterim = false,
        int cooldownRemainingSeconds = 0,
        bool isGenerationInProgress = false)
    {
        ArgumentNullException.ThrowIfNull(request);

        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            List<DetectionReportDto> history = LoadDetectionReportsLocked(request.BootSeq);
            DetectionReportDto? latest = null;
            if (request.ReportId.HasValue)
            {
                for (int i = 0; i < history.Count; i++)
                {
                    if (history[i].ReportId == request.ReportId.Value)
                    {
                        latest = history[i];
                        break;
                    }
                }

                if (latest is null && request.BootSeq.HasValue)
                {
                    latest = LoadSingleDetectionReportByIdLocked(request.ReportId.Value);
                }
            }
            else if (history.Count > 0)
            {
                latest = history[0];
            }

            return new DetectionReportResponse(
                SandboxId: SandboxId,
                ReportRevision: ReportRevision,
                HasReport: latest is not null,
                CanGenerateInterim: canGenerateInterim,
                CooldownRemainingSeconds: Math.Max(0, cooldownRemainingSeconds),
                IsGenerationInProgress: isGenerationInProgress,
                LatestReport: latest,
                History: history);
        }
    }

    public SandboxTimelineResponse QueryTimeline(SandboxTimelineRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        int pageSize = Math.Clamp(request.PageSize <= 0 ? 500 : request.PageSize, 1, MaxTimelinePageSize);
        int requestedPage = Math.Max(1, request.Page);
        int bucketCount = Math.Clamp(
            request.BucketCount <= 0 ? DefaultTimelineBucketCount : request.BucketCount,
            1,
            MaxTimelineBucketCount);
        bool isPrev = request.CursorSequence.HasValue
            && string.Equals(request.CursorDirection, TelemetryCursorDirections.Previous, StringComparison.OrdinalIgnoreCase);
        string searchText = request.SearchText?.Trim() ?? string.Empty;

        ResolveTimelineCategories(
            request.Categories,
            out bool includeFile,
            out bool includeRegistry,
            out bool includeNetwork,
            out bool includeApi,
            out bool includeSignal);

        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            bool hasFilters = request.WindowStartUtc.HasValue
                || request.WindowEndUtc.HasValue
                || request.SeekTimestampUtc.HasValue
                || request.ProcessId is > 0
                || request.ProcessStartKey is > 0
                || (request.MinSeverity.HasValue && request.MinSeverity.Value > TelemetrySignalSeverity.Info)
                || searchText.Length > 0;

            SandboxCounterSnapshot counters = ReadCountersLocked();
            int totalCount = ComputeTimelineTotalCountLocked(
                counters,
                includeFile,
                includeRegistry,
                includeNetwork,
                includeApi,
                includeSignal,
                hasFilters,
                request,
                searchText);
            int totalPages = Math.Max(1, (totalCount + pageSize - 1) / pageSize);
            int effectivePage = Math.Clamp(requestedPage, 1, totalPages);

            List<TimelineEventDto> mergedEvents;
            if (!request.CursorSequence.HasValue && (long)effectivePage * pageSize > MaxTimelineNonCursorStreamRows)
            {
                long deepSkip = (long)(effectivePage - 1) * pageSize;
                mergedEvents = QueryTimelineDeepOffsetPageLocked(
                    request,
                    searchText,
                    includeFile,
                    includeRegistry,
                    includeNetwork,
                    includeApi,
                    includeSignal,
                    deepSkip,
                    pageSize);
            }
            else
            {
                int perStreamLimit = request.CursorSequence.HasValue || effectivePage == 1
                    ? pageSize
                    : Math.Min(effectivePage * pageSize, MaxTimelineNonCursorStreamRows);

                // 5 bounded O(log N) primary-key seeks (WHERE sequence < @cursor ORDER BY sequence DESC LIMIT @limit).
                var streams = new List<List<TimelineEventDto>>(5);
                if (includeFile)
                {
                    List<TimelineEventDto> fileRows = QueryTimelineFileStreamLocked(request, searchText, perStreamLimit, isPrev);
                    if (fileRows.Count > 0)
                    {
                        streams.Add(fileRows);
                    }
                }

                if (includeRegistry)
                {
                    List<TimelineEventDto> regRows = QueryTimelineRegistryStreamLocked(request, searchText, perStreamLimit, isPrev);
                    if (regRows.Count > 0)
                    {
                        streams.Add(regRows);
                    }
                }

                if (includeNetwork)
                {
                    List<TimelineEventDto> netRows = QueryTimelineNetworkStreamLocked(request, searchText, perStreamLimit, isPrev);
                    if (netRows.Count > 0)
                    {
                        streams.Add(netRows);
                    }
                }

                if (includeApi)
                {
                    List<TimelineEventDto> apiRows = QueryTimelineApiStreamLocked(request, searchText, perStreamLimit, isPrev);
                    if (apiRows.Count > 0)
                    {
                        streams.Add(apiRows);
                    }
                }

                if (includeSignal)
                {
                    List<TimelineEventDto> sigRows = QueryTimelineSignalStreamLocked(request, searchText, perStreamLimit, isPrev);
                    if (sigRows.Count > 0)
                    {
                        streams.Add(sigRows);
                    }
                }

                int skip = request.CursorSequence.HasValue ? 0 : (effectivePage - 1) * pageSize;
                mergedEvents = MergeTimelineStreams(streams, skip, pageSize, isPrev);
            }

            mergedEvents = ApplyTimelinePayloadBudget(mergedEvents, TimelineMaxPayloadBytes);

            (DateTimeOffset? sessionStartUtc, DateTimeOffset? sessionEndUtc) = QuerySessionTimeBoundsLocked();

            List<TimelineProcessSpanDto> processSpans = request.IncludeProcessSpans
                ? BuildTimelineProcessSpansLocked(request, sessionEndUtc)
                : [];

            List<TimelineDensityBucketDto> densityBuckets = request.IncludeDensityBuckets
                ? BuildTimelineDensityBucketsLocked(
                    request,
                    searchText,
                    includeFile,
                    includeRegistry,
                    includeNetwork,
                    includeApi,
                    includeSignal,
                    bucketCount,
                    sessionStartUtc,
                    sessionEndUtc)
                : [];

            return new SandboxTimelineResponse(
                SandboxId: SandboxId,
                Page: effectivePage,
                PageSize: pageSize,
                TotalCount: totalCount,
                TotalPages: totalPages,
                LastSequence: CurrentGlobalSequence,
                SessionStartUtc: sessionStartUtc,
                SessionEndUtc: sessionEndUtc,
                ProcessSpans: processSpans,
                DensityBuckets: densityBuckets,
                Events: mergedEvents);
        }
    }

    public void ResetDatabase(bool preserveCopiedInBaseline = false)
    {
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            using (SqliteTransaction tx = _connection.BeginTransaction())
            {
                using (SqliteCommand wipeCmd = _connection.CreateCommand())
                {
                    wipeCmd.Transaction = tx;
                    wipeCmd.CommandText = preserveCopiedInBaseline
                        ? """
                          DELETE FROM processes;
                          DELETE FROM process_icons;
                          DELETE FROM artifacts;
                          DELETE FROM file_events;
                          DELETE FROM registry_events;
                          DELETE FROM network_events;
                          DELETE FROM api_events;
                          DELETE FROM security_signals;
                          DELETE FROM telemetry_health_metrics;
                          DELETE FROM sandbox_counters;
                          DELETE FROM process_signal_rollups;
                          DELETE FROM asta_process_markers;
                          DELETE FROM detection_session_state;
                          DELETE FROM detection_slices;
                          DELETE FROM detection_findings;
                          DELETE FROM detection_reports;
                          DELETE FROM timeline_density_1s;
                          DELETE FROM unified_events;
                          DELETE FROM unified_event_links;
                          DELETE FROM static_profiles;
                          DELETE FROM meta WHERE key IN (
                              'last_event_utc',
                              'last_offline_scan_utc',
                              'forensic_hold_active',
                              'is_forensic_hold',
                              'forensic_hold_reason',
                              'has_coverage_gap',
                              'coverage_gap_reason',
                              'process_trust_state'
                          ) OR key LIKE 'detection_state_ext:%';
                          """
                        : """
                          DELETE FROM processes;
                          DELETE FROM process_icons;
                          DELETE FROM artifacts;
                          DELETE FROM file_events;
                          DELETE FROM registry_events;
                          DELETE FROM network_events;
                          DELETE FROM api_events;
                          DELETE FROM security_signals;
                          DELETE FROM telemetry_health_metrics;
                          DELETE FROM copied_in_files;
                          DELETE FROM sandbox_counters;
                          DELETE FROM process_signal_rollups;
                          DELETE FROM asta_process_markers;
                          DELETE FROM detection_session_state;
                          DELETE FROM detection_slices;
                          DELETE FROM detection_findings;
                          DELETE FROM detection_reports;
                          DELETE FROM timeline_density_1s;
                          DELETE FROM unified_events;
                          DELETE FROM unified_event_links;
                          DELETE FROM static_profiles;
                          DELETE FROM meta WHERE key IN (
                              'last_event_utc',
                              'last_offline_scan_utc',
                              'forensic_hold_active',
                              'is_forensic_hold',
                              'forensic_hold_reason',
                              'has_coverage_gap',
                              'coverage_gap_reason',
                              'process_trust_state'
                          ) OR key LIKE 'detection_state_ext:%';
                          """;
                    wipeCmd.ExecuteNonQuery();
                }

                SeedZeroCountersLocked(tx);

                UpsertMetaLocked(tx, MetaKeyCurrentBootSeq, "1");
                UpsertMetaLocked(tx, MetaKeyBootInstanceScope, string.Empty);
                UpsertMetaLocked(tx, MetaKeyLastGuestSequence, "0");
                UpsertMetaLocked(tx, MetaKeyLastGuestSignalSequence, "0");
                UpsertMetaLocked(tx, MetaKeyGlobalSequence, "0");
                UpsertMetaLocked(tx, MetaKeyHasOfflineScan, "0");

                tx.Commit();
            }

            _lastGuestSequence = 0;
            _lastGuestSignalSequence = 0;
            Volatile.Write(ref _currentBootSeq, 1);
            _bootInstanceScope = string.Empty;
            Volatile.Write(ref _hasOfflineScanFlag, 0);
            Volatile.Write(ref _lastOfflineScanUtcTicks, 0);
            Volatile.Write(ref _lastEventUtcTicks, 0);
            Volatile.Write(ref _forensicHoldActiveFlag, 0);
            Volatile.Write(ref _forensicHoldReason, null);
            Volatile.Write(ref _hasCoverageGapFlag, 0);
            Volatile.Write(ref _coverageGapReason, null);
            Volatile.Write(ref _globalSequence, 0);

            _ = Interlocked.Increment(ref _processRevision);
            _ = Interlocked.Increment(ref _analysisRevision);
            _ = Interlocked.Increment(ref _reportRevision);
            _ = Interlocked.Increment(ref _pruneRevision);

            ExecuteNonQueryLocked(string.Create(CultureInfo.InvariantCulture, $"PRAGMA incremental_vacuum({AdaptiveVacuumPages});"));
        }
    }

    private int MarkReportsStaleAfterOfflineScanLocked(SqliteTransaction tx)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "UPDATE detection_reports SET is_stale_after_offline_scan = 1 WHERE is_stale_after_offline_scan = 0;";
        return cmd.ExecuteNonQuery();
    }

    private void SaveDetectionSessionStateLocked(SqliteTransaction tx, JuliusStateSnapshot state)
    {
        int bootSeq = Math.Max(1, state.BootSeq);
        string? benignJson = state.CurrentBenignRadar is { Count: > 0 }
            ? JsonSerializer.Serialize(state.CurrentBenignRadar, DetectionJsonContext.Default.IReadOnlyListDetectionRadarAxisDto)
            : null;
        string? maliciousJson = state.CurrentMaliciousRadar is { Count: > 0 }
            ? JsonSerializer.Serialize(state.CurrentMaliciousRadar, DetectionJsonContext.Default.IReadOnlyListDetectionRadarAxisDto)
            : null;
        string? groupHitsJson = state.GroupHitCounts is { Count: > 0 }
            ? JsonSerializer.Serialize(
                new Dictionary<string, int>(state.GroupHitCounts, StringComparer.Ordinal),
                DetectionJsonContext.Default.DictionaryStringInt32)
            : null;

        using (SqliteCommand cmd = _connection.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO detection_session_state (
                    boot_seq, active_elapsed_sec, persist_risk, burst_risk, hard_ceiling,
                    benign_discount_applied, irreversible_red_peak_hit,
                    lowest_safety_score, lowest_safety_score_elapsed_sec,
                    last_model_score, last_model_conf, last_model_slice_index,
                    decision_calls_used, current_radar_benign_json, current_radar_malicious_json,
                    group_hit_counts_json)
                VALUES (
                    @bootSeq, @activeElapsed, @persistRisk, @burstRisk, @hardCeiling,
                    @benignDiscount, @redPeakHit,
                    @lowestScore, @lowestScoreElapsed,
                    @lastModelScore, @lastModelConf, @lastModelSliceIdx,
                    @decisionCallsUsed, @benignJson, @maliciousJson, @groupHitsJson)
                ON CONFLICT(boot_seq) DO UPDATE SET
                    active_elapsed_sec = excluded.active_elapsed_sec,
                    persist_risk = excluded.persist_risk,
                    burst_risk = excluded.burst_risk,
                    hard_ceiling = excluded.hard_ceiling,
                    benign_discount_applied = excluded.benign_discount_applied,
                    irreversible_red_peak_hit = excluded.irreversible_red_peak_hit,
                    lowest_safety_score = excluded.lowest_safety_score,
                    lowest_safety_score_elapsed_sec = excluded.lowest_safety_score_elapsed_sec,
                    last_model_score = excluded.last_model_score,
                    last_model_conf = excluded.last_model_conf,
                    last_model_slice_index = excluded.last_model_slice_index,
                    decision_calls_used = excluded.decision_calls_used,
                    current_radar_benign_json = excluded.current_radar_benign_json,
                    current_radar_malicious_json = excluded.current_radar_malicious_json,
                    group_hit_counts_json = excluded.group_hit_counts_json;
                """;

            cmd.Parameters.AddWithValue("@bootSeq", bootSeq);
            cmd.Parameters.AddWithValue("@activeElapsed", state.ActiveElapsedSec);
            cmd.Parameters.AddWithValue("@persistRisk", state.PersistRisk);
            cmd.Parameters.AddWithValue("@burstRisk", state.BurstRisk);
            cmd.Parameters.AddWithValue("@hardCeiling", Math.Clamp(state.HardCeiling, JuliusScoringEngine.HardCeilingKillChain, 100));
            cmd.Parameters.AddWithValue("@benignDiscount", state.BenignDiscountApplied ? 1 : 0);
            cmd.Parameters.AddWithValue("@redPeakHit", state.IrreversibleRedPeakHit ? 1 : 0);
            cmd.Parameters.AddWithValue("@lowestScore", Math.Clamp(state.LowestSafetyScore, 0, 100));
            cmd.Parameters.AddWithValue("@lowestScoreElapsed", state.LowestSafetyScoreElapsedSec);
            cmd.Parameters.AddWithValue("@lastModelScore", state.LastModelScore.HasValue ? state.LastModelScore.Value : DBNull.Value);
            cmd.Parameters.AddWithValue("@lastModelConf", state.LastModelConf.HasValue ? state.LastModelConf.Value : DBNull.Value);
            cmd.Parameters.AddWithValue("@lastModelSliceIdx", state.LastModelSliceIndex.HasValue ? state.LastModelSliceIndex.Value : DBNull.Value);
            cmd.Parameters.AddWithValue("@decisionCallsUsed", Math.Max(0, state.DecisionCallsUsed));
            cmd.Parameters.AddWithValue("@benignJson", ToDbValue(benignJson));
            cmd.Parameters.AddWithValue("@maliciousJson", ToDbValue(maliciousJson));
            cmd.Parameters.AddWithValue("@groupHitsJson", ToDbValue(groupHitsJson));
            cmd.ExecuteNonQuery();
        }

        var ext = new StoredDetectionStateExt(
            LastDecisionRequestElapsedSec: state.LastDecisionRequestElapsedSec,
            LastSafetyScore: Math.Clamp(state.LastSafetyScore, 0, 100),
            HasSpecificOrApiOrHostSuspiciousHit: state.HasSpecificOrApiOrHostSuspiciousHit,
            CustomGroupWeightTotals: state.CustomGroupWeightTotals is { Count: > 0 }
                ? new Dictionary<string, double>(state.CustomGroupWeightTotals, StringComparer.Ordinal)
                : null,
            AstaBenignRadar: state.AstaBenignRadar is { Count: > 0 }
                ? new Dictionary<string, double>(state.AstaBenignRadar, StringComparer.OrdinalIgnoreCase)
                : null,
            AstaMaliciousRadar: state.AstaMaliciousRadar is { Count: > 0 }
                ? new Dictionary<string, double>(state.AstaMaliciousRadar, StringComparer.OrdinalIgnoreCase)
                : null,
            StrongMaliciousAxes: state.StrongMaliciousAxes is { Count: > 0 }
                ? [.. state.StrongMaliciousAxes]
                : null,
            HasUsedFirstCriticalBypass: state.HasUsedFirstCriticalBypass,
            ObservedRadarRuleAxisBoosts: state.ObservedRadarRuleAxisBoosts is { Count: > 0 }
                ? new Dictionary<string, double>(state.ObservedRadarRuleAxisBoosts, StringComparer.OrdinalIgnoreCase)
                : null,
            LowConfidencePrimaryAxisRisk: state.LowConfidencePrimaryAxisRisk is { Count: > 0 }
                ? new Dictionary<string, double>(state.LowConfidencePrimaryAxisRisk, StringComparer.OrdinalIgnoreCase)
                : null,
            PrimaryMaliciousAxisRisk: state.PrimaryMaliciousAxisRisk is { Count: > 0 }
                ? new Dictionary<string, double>(state.PrimaryMaliciousAxisRisk, StringComparer.OrdinalIgnoreCase)
                : null,
            RecentDecisionCallElapsedSecs: state.RecentDecisionCallElapsedSecs is { Count: > 0 }
                ? [.. state.RecentDecisionCallElapsedSecs]
                : null,
            HasCompletedEarlyBaseline: state.HasCompletedEarlyBaseline,
            NonQuietSliceCount: state.NonQuietSliceCount,
            LastModelNonQuietSliceCount: state.LastModelNonQuietSliceCount,
            WorstClusterId: state.WorstClusterId,
            HadStrongSpecificApiOrHost: state.HadStrongSpecificApiOrHost,
            HadCriticalSpecificOrHost: state.HadCriticalSpecificOrHost,
            RecentDecisionCalls: state.RecentDecisionCalls is { Count: > 0 }
                ? [.. state.RecentDecisionCalls]
                : null,
            ClusterStates: state.ClusterStates is { Count: > 0 }
                ? new Dictionary<string, JuliusClusterRiskState>(state.ClusterStates, StringComparer.OrdinalIgnoreCase)
                : null,
            ClusterAliases: state.ClusterAliases is { Count: > 0 }
                ? new Dictionary<string, string>(state.ClusterAliases, StringComparer.OrdinalIgnoreCase)
                : null,
            SemanticMilestoneStreak: state.SemanticMilestoneStreak,
            LastSemanticMilestoneElapsedSec: state.LastSemanticMilestoneElapsedSec,
            LastModelDetScore: state.LastModelDetScore,
            BenignFastDecayStartNonQuietCount: state.BenignFastDecayStartNonQuietCount);

        string extKey = string.Create(CultureInfo.InvariantCulture, $"{MetaKeyDetectionStateExtPrefix}{bootSeq}");
        string extJson = JsonSerializer.Serialize(ext, ServiceDetectionStorageJsonContext.Default.StoredDetectionStateExt);
        UpsertMetaLocked(tx, extKey, extJson);
    }

    private JuliusStateSnapshot? LoadDetectionSessionStateLocked(int? bootSeq)
    {
        using SqliteCommand cmd = _readConnection.CreateCommand();
        if (bootSeq.HasValue)
        {
            cmd.CommandText = """
                SELECT boot_seq, active_elapsed_sec, persist_risk, burst_risk, hard_ceiling,
                       benign_discount_applied, irreversible_red_peak_hit,
                       lowest_safety_score, lowest_safety_score_elapsed_sec,
                       last_model_score, last_model_conf, last_model_slice_index,
                       decision_calls_used, current_radar_benign_json, current_radar_malicious_json,
                       group_hit_counts_json
                FROM detection_session_state
                WHERE boot_seq = @bootSeq
                LIMIT 1;
                """;
            cmd.Parameters.AddWithValue("@bootSeq", Math.Max(1, bootSeq.Value));
        }
        else
        {
            cmd.CommandText = """
                SELECT boot_seq, active_elapsed_sec, persist_risk, burst_risk, hard_ceiling,
                       benign_discount_applied, irreversible_red_peak_hit,
                       lowest_safety_score, lowest_safety_score_elapsed_sec,
                       last_model_score, last_model_conf, last_model_slice_index,
                       decision_calls_used, current_radar_benign_json, current_radar_malicious_json,
                       group_hit_counts_json
                FROM detection_session_state
                ORDER BY boot_seq DESC
                LIMIT 1;
                """;
        }

        using SqliteDataReader reader = cmd.ExecuteReader();
        if (!reader.Read())
        {
            return null;
        }

        int resolvedBootSeq = Math.Max(1, reader.GetInt32(0));
        double activeElapsed = reader.GetDouble(1);
        double persistRisk = reader.GetDouble(2);
        double burstRisk = reader.GetDouble(3);
        int hardCeiling = reader.GetInt32(4);
        bool benignDiscount = reader.GetInt32(5) != 0;
        bool redPeakHit = reader.GetInt32(6) != 0;
        int lowestScore = reader.GetInt32(7);
        double lowestElapsed = reader.GetDouble(8);
        double? lastModelScore = reader.IsDBNull(9) ? null : reader.GetDouble(9);
        double? lastModelConf = reader.IsDBNull(10) ? null : reader.GetDouble(10);
        int? lastModelSliceIdx = reader.IsDBNull(11) ? null : reader.GetInt32(11);
        int decisionCallsUsed = reader.GetInt32(12);
        string? benignJson = reader.IsDBNull(13) ? null : reader.GetString(13);
        string? maliciousJson = reader.IsDBNull(14) ? null : reader.GetString(14);
        string? groupHitsJson = reader.IsDBNull(15) ? null : reader.GetString(15);

        IReadOnlyList<DetectionRadarAxisDto>? currentBenign = TryDeserializeRadarAxes(benignJson);
        IReadOnlyList<DetectionRadarAxisDto>? currentMalicious = TryDeserializeRadarAxes(maliciousJson);
        Dictionary<string, int>? groupHits = TryDeserializeStringIntMap(groupHitsJson);

        StoredDetectionStateExt? ext = TryReadDetectionStateExtLocked(resolvedBootSeq);
        int lastSafetyScore = ext?.LastSafetyScore
            ?? TryReadLatestSliceSafetyScoreLocked(resolvedBootSeq)
            ?? Math.Clamp(lowestScore, 0, hardCeiling);

        return new JuliusStateSnapshot(
            BootSeq: resolvedBootSeq,
            ActiveElapsedSec: activeElapsed,
            PersistRisk: persistRisk,
            BurstRisk: burstRisk,
            HardCeiling: hardCeiling,
            BenignDiscountApplied: benignDiscount,
            IrreversibleRedPeakHit: redPeakHit,
            LowestSafetyScore: lowestScore,
            LowestSafetyScoreElapsedSec: lowestElapsed,
            LastModelScore: lastModelScore,
            LastModelConf: lastModelConf,
            LastModelSliceIndex: lastModelSliceIdx,
            LastDecisionRequestElapsedSec: ext?.LastDecisionRequestElapsedSec,
            DecisionCallsUsed: decisionCallsUsed,
            LastSafetyScore: lastSafetyScore,
            HasSpecificOrApiOrHostSuspiciousHit: ext?.HasSpecificOrApiOrHostSuspiciousHit ?? false,
            GroupHitCounts: groupHits,
            CustomGroupWeightTotals: ext?.CustomGroupWeightTotals,
            AstaBenignRadar: ext?.AstaBenignRadar,
            AstaMaliciousRadar: ext?.AstaMaliciousRadar,
            StrongMaliciousAxes: ext?.StrongMaliciousAxes,
            CurrentBenignRadar: currentBenign,
            CurrentMaliciousRadar: currentMalicious,
            HasUsedFirstCriticalBypass: ext?.HasUsedFirstCriticalBypass ?? false,
            ObservedRadarRuleAxisBoosts: ext?.ObservedRadarRuleAxisBoosts,
            LowConfidencePrimaryAxisRisk: ext?.LowConfidencePrimaryAxisRisk,
            PrimaryMaliciousAxisRisk: ext?.PrimaryMaliciousAxisRisk,
            RecentDecisionCallElapsedSecs: ext?.RecentDecisionCallElapsedSecs,
            HasCompletedEarlyBaseline: ext?.HasCompletedEarlyBaseline ?? false,
            NonQuietSliceCount: ext?.NonQuietSliceCount ?? 0,
            LastModelNonQuietSliceCount: ext?.LastModelNonQuietSliceCount,
            WorstClusterId: ext?.WorstClusterId,
            HadStrongSpecificApiOrHost: ext?.HadStrongSpecificApiOrHost ?? false,
            HadCriticalSpecificOrHost: ext?.HadCriticalSpecificOrHost ?? false,
            RecentDecisionCalls: ext?.RecentDecisionCalls,
            ClusterStates: ext?.ClusterStates,
            ClusterAliases: ext?.ClusterAliases,
            SemanticMilestoneStreak: ext?.SemanticMilestoneStreak ?? 0,
            LastSemanticMilestoneElapsedSec: ext?.LastSemanticMilestoneElapsedSec,
            LastModelDetScore: ext?.LastModelDetScore,
            BenignFastDecayStartNonQuietCount: ext?.BenignFastDecayStartNonQuietCount);
    }

    private static void LocalizeFindingsInPlace(
        List<DetectionFindingDto> findings,
        string languageCode,
        Func<string, OpenRule?>? customRuleResolver)
    {
        for (int i = 0; i < findings.Count; i++)
        {
            DetectionFindingDto finding = findings[i];
            OpenRule? customRule = finding.Layer == DetectionAstaRuleLayer.Custom
                ? customRuleResolver?.Invoke(finding.RuleId)
                : null;
            if (RuleLocalizationCatalog.TryGetRuleText(
                    finding.RuleId,
                    languageCode,
                    out LocalizedRuleText? localized,
                    customRule: customRule)
                && localized is not null)
            {
                findings[i] = finding with
                {
                    Title = !string.IsNullOrWhiteSpace(localized.Title) ? localized.Title : finding.Title,
                    Detail = !string.IsNullOrWhiteSpace(localized.Description) ? localized.Description : finding.Detail,
                    GroupTitle = !string.IsNullOrWhiteSpace(localized.GroupTitle) ? localized.GroupTitle : finding.GroupTitle,
                    BenignContext = !string.IsNullOrWhiteSpace(localized.BenignContext) ? localized.BenignContext : finding.BenignContext,
                    MaliciousContext = !string.IsNullOrWhiteSpace(localized.MaliciousContext) ? localized.MaliciousContext : finding.MaliciousContext,
                };
            }
        }
    }

    private static void LocalizeSliceDriversInPlace(
        List<DetectionSliceDto> slices,
        string languageCode,
        Func<string, OpenRule?>? customRuleResolver)
    {
        for (int i = 0; i < slices.Count; i++)
        {
            DetectionSliceDto slice = slices[i];
            if (slice.Drivers is not { Count: > 0 } drivers)
            {
                continue;
            }

            List<DetectionSliceDriverDto>? updatedDrivers = null;
            for (int j = 0; j < drivers.Count; j++)
            {
                DetectionSliceDriverDto driver = drivers[j];
                OpenRule? customRule = driver.Layer == DetectionAstaRuleLayer.Custom
                    ? customRuleResolver?.Invoke(driver.RuleId)
                    : null;
                _ = RuleLocalizationCatalog.TryGetRuleText(
                    driver.RuleId,
                    languageCode,
                    out LocalizedRuleText? localized,
                    customRule: customRule);
                string canonicalPackId = ResolveCanonicalPackIdForDto(driver.RuleId, driver.Layer, driver.PackId);
                bool packChanged = !string.Equals(canonicalPackId, driver.PackId, StringComparison.Ordinal);
                if ((localized is not null
                        && !string.IsNullOrWhiteSpace(localized.Title)
                        && !string.Equals(localized.Title, driver.Title, StringComparison.Ordinal))
                    || packChanged)
                {
                    updatedDrivers ??= [.. drivers];
                    updatedDrivers[j] = driver with
                    {
                        Title = localized is not null && !string.IsNullOrWhiteSpace(localized.Title)
                            ? localized.Title
                            : driver.Title,
                        PackId = canonicalPackId,
                    };
                }
            }

            if (updatedDrivers is not null)
            {
                slices[i] = slice with { Drivers = updatedDrivers };
            }
        }
    }

    private StoredDetectionStateExt? TryReadDetectionStateExtLocked(int bootSeq)
    {
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = "SELECT value FROM meta WHERE key = @key LIMIT 1;";
        cmd.Parameters.AddWithValue("@key", string.Create(CultureInfo.InvariantCulture, $"{MetaKeyDetectionStateExtPrefix}{bootSeq}"));
        object? scalar = cmd.ExecuteScalar();
        if (scalar is not string raw || string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize(raw, ServiceDetectionStorageJsonContext.Default.StoredDetectionStateExt);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private int? TryReadLatestSliceSafetyScoreLocked(int bootSeq)
    {
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = """
            SELECT safety_score
            FROM detection_slices
            WHERE boot_seq = @bootSeq
            ORDER BY slice_index DESC
            LIMIT 1;
            """;
        cmd.Parameters.AddWithValue("@bootSeq", bootSeq);
        object? scalar = cmd.ExecuteScalar();
        return scalar is null or DBNull ? null : Convert.ToInt32(scalar, CultureInfo.InvariantCulture);
    }

    private void TryReadLatestDetectionScoreLocked(out int? safetyScore, out string? verdict)
    {
        safetyScore = null;
        verdict = null;

        int resolvedBootSeq = 0;
        int hardCeiling = 100;
        bool redPeakHit = false;
        int lowestScore = 100;

        using (SqliteCommand stateCmd = _readConnection.CreateCommand())
        {
            stateCmd.CommandText = """
                SELECT boot_seq, hard_ceiling, irreversible_red_peak_hit, lowest_safety_score
                FROM detection_session_state
                ORDER BY boot_seq DESC
                LIMIT 1;
                """;
            using SqliteDataReader reader = stateCmd.ExecuteReader();
            if (reader.Read())
            {
                resolvedBootSeq = Math.Max(1, reader.GetInt32(0));
                hardCeiling = Math.Clamp(reader.GetInt32(1), JuliusScoringEngine.HardCeilingKillChain, 100);
                redPeakHit = reader.GetInt32(2) != 0;
                lowestScore = Math.Clamp(reader.GetInt32(3), 0, 100);
            }
        }

        int? latestSliceScore = null;
        using (SqliteCommand sliceCmd = _readConnection.CreateCommand())
        {
            if (resolvedBootSeq > 0)
            {
                sliceCmd.CommandText = """
                    SELECT safety_score
                    FROM detection_slices
                    WHERE boot_seq = @bootSeq
                    ORDER BY slice_index DESC
                    LIMIT 1;
                    """;
                sliceCmd.Parameters.AddWithValue("@bootSeq", resolvedBootSeq);
            }
            else
            {
                sliceCmd.CommandText = """
                    SELECT safety_score
                    FROM detection_slices
                    ORDER BY boot_seq DESC, slice_index DESC
                    LIMIT 1;
                    """;
            }

            object? scalar = sliceCmd.ExecuteScalar();
            if (scalar is not null and not DBNull)
            {
                latestSliceScore = Convert.ToInt32(scalar, CultureInfo.InvariantCulture);
            }
        }

        if (resolvedBootSeq == 0 && !latestSliceScore.HasValue)
        {
            return;
        }

        int effectiveScore = latestSliceScore ?? TryReadDetectionStateExtLocked(resolvedBootSeq)?.LastSafetyScore ?? lowestScore;
        effectiveScore = Math.Clamp(effectiveScore, 0, hardCeiling);
        if (redPeakHit)
        {
            effectiveScore = Math.Min(effectiveScore, JuliusScoringEngine.SuspiciousThreshold - 1);
        }

        safetyScore = Math.Clamp(effectiveScore, 0, 100);
        verdict = JuliusScoringEngine.ClassifyVerdict(safetyScore.Value).ToString();
    }

    private void UpsertDetectionFindingsLocked(
        SqliteTransaction tx,
        IReadOnlyList<DetectionFindingDto> findings,
        bool additiveOccurrences)
    {
        string occurrenceExpr = additiveOccurrences
            ? "detection_findings.occurrences + excluded.occurrences"
            : "MAX(detection_findings.occurrences, excluded.occurrences)";

        string updateAssignments = $"""
            rule_id = CASE WHEN excluded.severity >= detection_findings.severity THEN excluded.rule_id ELSE detection_findings.rule_id END,
            severity = MAX(detection_findings.severity, excluded.severity),
            trust_level = MIN(detection_findings.trust_level, excluded.trust_level),
            title = CASE WHEN excluded.severity >= detection_findings.severity AND length(trim(excluded.title)) > 0 THEN excluded.title ELSE detection_findings.title END,
            detail = CASE WHEN excluded.severity >= detection_findings.severity AND length(trim(excluded.detail)) > 0 THEN excluded.detail ELSE detection_findings.detail END,
            attck_ids_json = COALESCE(excluded.attck_ids_json, detection_findings.attck_ids_json),
            occurrences = {occurrenceExpr},
            first_utc = CASE WHEN excluded.first_utc < detection_findings.first_utc THEN excluded.first_utc ELSE detection_findings.first_utc END,
            last_utc = CASE WHEN excluded.last_utc > detection_findings.last_utc THEN excluded.last_utc ELSE detection_findings.last_utc END,
            lead_actor = COALESCE(excluded.lead_actor, detection_findings.lead_actor),
            lead_pid = CASE WHEN excluded.lead_pid > 0 THEN excluded.lead_pid ELSE detection_findings.lead_pid END,
            evidence_json = COALESCE(excluded.evidence_json, detection_findings.evidence_json),
            pack_id = COALESCE(excluded.pack_id, detection_findings.pack_id)
            """;

        using (SqliteCommand cmd = _connection.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = $"""
                INSERT INTO detection_findings (
                    finding_id, boot_seq, layer, rule_id, group_key, execution_tree_group,
                    severity, trust_level, title, detail, attck_ids_json,
                    occurrences, first_utc, last_utc, lead_actor, lead_pid, evidence_json, pack_id)
                VALUES (
                    @findingId, @bootSeq, @layer, @ruleId, @groupKey, @treeGroup,
                    @severity, @trustLevel, @title, @detail, @attckJson,
                    @occurrences, @firstUtc, @lastUtc, @leadActor, @leadPid, @evidenceJson, @packId)
                ON CONFLICT(finding_id) DO UPDATE SET
                    {updateAssignments}
                ON CONFLICT(boot_seq, layer, group_key, execution_tree_group) DO UPDATE SET
                    {updateAssignments};
                """;

            SqliteParameter pFindingId = cmd.Parameters.Add("@findingId", SqliteType.Text);
            SqliteParameter pBootSeq = cmd.Parameters.Add("@bootSeq", SqliteType.Integer);
            SqliteParameter pLayer = cmd.Parameters.Add("@layer", SqliteType.Integer);
            SqliteParameter pRuleId = cmd.Parameters.Add("@ruleId", SqliteType.Text);
            SqliteParameter pGroupKey = cmd.Parameters.Add("@groupKey", SqliteType.Text);
            SqliteParameter pTreeGroup = cmd.Parameters.Add("@treeGroup", SqliteType.Text);
            SqliteParameter pSeverity = cmd.Parameters.Add("@severity", SqliteType.Integer);
            SqliteParameter pTrust = cmd.Parameters.Add("@trustLevel", SqliteType.Integer);
            SqliteParameter pTitle = cmd.Parameters.Add("@title", SqliteType.Text);
            SqliteParameter pDetail = cmd.Parameters.Add("@detail", SqliteType.Text);
            SqliteParameter pAttck = cmd.Parameters.Add("@attckJson", SqliteType.Text);
            SqliteParameter pOccurrences = cmd.Parameters.Add("@occurrences", SqliteType.Integer);
            SqliteParameter pFirstUtc = cmd.Parameters.Add("@firstUtc", SqliteType.Text);
            SqliteParameter pLastUtc = cmd.Parameters.Add("@lastUtc", SqliteType.Text);
            SqliteParameter pLeadActor = cmd.Parameters.Add("@leadActor", SqliteType.Text);
            SqliteParameter pLeadPid = cmd.Parameters.Add("@leadPid", SqliteType.Integer);
            SqliteParameter pEvidence = cmd.Parameters.Add("@evidenceJson", SqliteType.Text);
            SqliteParameter pPackId = cmd.Parameters.Add("@packId", SqliteType.Text);

            for (int i = 0; i < findings.Count; i++)
            {
                DetectionFindingDto finding = findings[i];
                string findingId = string.IsNullOrWhiteSpace(finding.FindingId)
                    ? string.Create(CultureInfo.InvariantCulture, $"f:{Math.Max(1, finding.BootSeq)}:{(int)finding.Layer}:{finding.GroupKey}:{finding.ExecutionTreeGroup}")
                    : finding.FindingId.Trim();
                TelemetrySignalSeverity safeSeverity = Enum.IsDefined(finding.Severity)
                    ? finding.Severity
                    : TelemetrySignalSeverity.Info;
                TelemetryTrustLevel safeTrust = finding.Layer == DetectionAstaRuleLayer.Custom
                    ? TelemetryTrustLevel.GuestReported
                    : (Enum.IsDefined(finding.TrustLevel) ? finding.TrustLevel : TelemetryTrustLevel.GuestReported);

                string? attckJson = finding.AttckIds is { Count: > 0 }
                    ? JsonSerializer.Serialize(finding.AttckIds, DetectionJsonContext.Default.IReadOnlyListString)
                    : null;
                string? evidenceJson = SerializeFindingEvidence(finding.IsStrong, finding.EvidenceSummaries);
                string resolvedPackId = ResolveCanonicalPackIdForDto(finding.RuleId, finding.Layer, finding.PackId);

                pFindingId.Value = TruncateNonNull(findingId, MaxImageNameChars);
                pBootSeq.Value = Math.Max(1, finding.BootSeq);
                pLayer.Value = (int)finding.Layer;
                pRuleId.Value = TruncateNonNull(finding.RuleId, MaxImageNameChars);
                pGroupKey.Value = TruncateNonNull(finding.GroupKey, MaxImageNameChars);
                pTreeGroup.Value = TruncateNonNull(finding.ExecutionTreeGroup ?? string.Empty, MaxImageNameChars);
                pSeverity.Value = (int)safeSeverity;
                pTrust.Value = (int)safeTrust;
                pTitle.Value = TruncateNonNull(finding.Title, MaxSignalSummaryChars);
                pDetail.Value = TruncateNonNull(finding.Detail ?? string.Empty, MaxApiSummaryChars);
                pAttck.Value = ToDbValue(attckJson);
                pOccurrences.Value = Math.Max(1, finding.Occurrences);
                pFirstUtc.Value = FormatUtc(finding.FirstUtc);
                pLastUtc.Value = FormatUtc(finding.LastUtc);
                pLeadActor.Value = ToDbValue(TruncateNullable(finding.LeadActor, MaxImageNameChars));
                pLeadPid.Value = Math.Max(0, finding.LeadPid);
                pEvidence.Value = ToDbValue(evidenceJson);
                pPackId.Value = ToDbValue(TruncateNullable(resolvedPackId, 64));
                cmd.ExecuteNonQuery();
            }
        }

        // Partitioned 512 cap (<= 256 HostVerified + <= 256 GuestReported) so guest floods never evict host findings.
        TrimDetectionFindingPartitionToCapLocked(tx, hostVerifiedOnly: true, MaxHostDetectionFindingRows);
        TrimDetectionFindingPartitionToCapLocked(tx, hostVerifiedOnly: false, MaxGuestDetectionFindingRows);
    }

    private void TrimDetectionFindingPartitionToCapLocked(
        SqliteTransaction tx,
        bool hostVerifiedOnly,
        int maxRows)
    {
        long count;
        using (SqliteCommand countCmd = _connection.CreateCommand())
        {
            countCmd.Transaction = tx;
            countCmd.CommandText = hostVerifiedOnly
                ? "SELECT COUNT(*) FROM detection_findings WHERE trust_level = 0;"
                : "SELECT COUNT(*) FROM detection_findings WHERE trust_level <> 0;";
            object? scalar = countCmd.ExecuteScalar();
            count = scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }

        long excess = count - maxRows;
        if (excess <= 0)
        {
            return;
        }

        using SqliteCommand deleteCmd = _connection.CreateCommand();
        deleteCmd.Transaction = tx;
        deleteCmd.CommandText = hostVerifiedOnly
            ? """
              DELETE FROM detection_findings
              WHERE finding_id IN (
                  SELECT finding_id
                  FROM detection_findings
                  WHERE trust_level = 0
                  ORDER BY severity ASC, last_utc ASC, finding_id ASC
                  LIMIT @excess
              );
              """
            : """
              DELETE FROM detection_findings
              WHERE finding_id IN (
                  SELECT finding_id
                  FROM detection_findings
                  WHERE trust_level <> 0
                  ORDER BY severity ASC, last_utc ASC, finding_id ASC
                  LIMIT @excess
              );
              """;
        deleteCmd.Parameters.AddWithValue("@excess", excess);
        deleteCmd.ExecuteNonQuery();
    }

    private List<DetectionFindingDto> LoadDetectionFindingsLocked(int? bootSeq, int limit)
    {
        var results = new List<DetectionFindingDto>();
        string selectCols = HasFindingsPackIdColumn
            ? """
              finding_id, boot_seq, layer, rule_id, group_key, execution_tree_group,
              severity, trust_level, title, detail, attck_ids_json,
              occurrences, first_utc, last_utc, lead_actor, lead_pid, evidence_json, pack_id
              """
            : """
              finding_id, boot_seq, layer, rule_id, group_key, execution_tree_group,
              severity, trust_level, title, detail, attck_ids_json,
              occurrences, first_utc, last_utc, lead_actor, lead_pid, evidence_json
              """;

        using SqliteCommand cmd = _readConnection.CreateCommand();
        if (bootSeq.HasValue)
        {
            cmd.CommandText = $"""
                SELECT {selectCols}
                FROM detection_findings
                WHERE boot_seq = @bootSeq
                ORDER BY severity DESC, trust_level ASC, last_utc DESC, finding_id ASC
                LIMIT @limit;
                """;
            cmd.Parameters.AddWithValue("@bootSeq", Math.Max(1, bootSeq.Value));
        }
        else
        {
            cmd.CommandText = $"""
                SELECT {selectCols}
                FROM detection_findings
                ORDER BY boot_seq DESC, severity DESC, trust_level ASC, last_utc DESC, finding_id ASC
                LIMIT @limit;
                """;
        }

        cmd.Parameters.AddWithValue("@limit", limit);

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            string? attckRaw = reader.IsDBNull(10) ? null : reader.GetString(10);
            string? evidenceRaw = reader.IsDBNull(16) ? null : reader.GetString(16);
            string? rawPackId = HasFindingsPackIdColumn && reader.FieldCount > 17 && !reader.IsDBNull(17)
                ? reader.GetString(17)
                : null;
            IReadOnlyList<string> attckIds = TryDeserializeStringList(attckRaw) ?? [];
            (bool isStrong, IReadOnlyList<string>? evidenceSummaries) = TryDeserializeFindingEvidence(evidenceRaw);
            string detailText = reader.IsDBNull(9) ? string.Empty : reader.GetString(9);
            var layer = (DetectionAstaRuleLayer)reader.GetInt32(2);
            string ruleId = reader.GetString(3);
            string resolvedPackId = ResolveCanonicalPackIdForDto(ruleId, layer, rawPackId);

            results.Add(new DetectionFindingDto(
                FindingId: reader.GetString(0),
                BootSeq: Math.Max(1, reader.GetInt32(1)),
                Layer: layer,
                RuleId: ruleId,
                GroupKey: reader.GetString(4),
                ExecutionTreeGroup: reader.IsDBNull(5) ? string.Empty : reader.GetString(5),
                Severity: (TelemetrySignalSeverity)reader.GetInt32(6),
                TrustLevel: (TelemetryTrustLevel)reader.GetInt32(7),
                Title: reader.GetString(8),
                Detail: detailText.Length > 0 ? detailText : null,
                AttckIds: attckIds,
                Occurrences: Math.Max(1, reader.GetInt32(11)),
                FirstUtc: ParseUtc(reader.GetString(12)),
                LastUtc: ParseUtc(reader.GetString(13)),
                LeadActor: reader.IsDBNull(14) ? null : reader.GetString(14),
                LeadPid: reader.GetInt32(15),
                IsStrong: isStrong,
                EvidenceSummaries: evidenceSummaries,
                PackId: resolvedPackId));
        }

        return results;
    }

    internal static string ResolveCanonicalPackIdForDto(
        string? ruleId,
        DetectionAstaRuleLayer layer,
        string? explicitPackId = null)
    {
        if (string.Equals(explicitPackId?.Trim(), DetectionSliceDriverPacks.DecisionModel, StringComparison.OrdinalIgnoreCase)
            || (!string.IsNullOrWhiteSpace(ruleId) && ruleId.Trim().StartsWith("Model.", StringComparison.OrdinalIgnoreCase)))
        {
            return DetectionSliceDriverPacks.DecisionModel;
        }

        Sandvisor.Matcher.OpenRules.AstaRuleLayer matcherLayer = layer switch
        {
            DetectionAstaRuleLayer.ApiHook => Sandvisor.Matcher.OpenRules.AstaRuleLayer.ApiHook,
            DetectionAstaRuleLayer.Specific => Sandvisor.Matcher.OpenRules.AstaRuleLayer.Specific,
            DetectionAstaRuleLayer.Custom => Sandvisor.Matcher.OpenRules.AstaRuleLayer.Custom,
            _ => Sandvisor.Matcher.OpenRules.AstaRuleLayer.Generic,
        };
        return RuleCatalogMetadata.ResolveCanonicalPackId(ruleId, matcherLayer, explicitPackId);
    }

    private void UpsertDetectionSliceLocked(SqliteTransaction tx, int bootSeq, DetectionSliceDto slice)
    {
        string? driversJson = slice.Drivers is { Count: > 0 }
            ? JsonSerializer.Serialize(slice.Drivers, DetectionJsonContext.Default.IReadOnlyListDetectionSliceDriverDto)
            : null;

        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO detection_slices (
                boot_seq, slice_index, start_utc, end_utc, active_elapsed_sec,
                safety_score, safety_delta, is_partial, gap_reason, source, drivers_json)
            VALUES (
                @bootSeq, @sliceIndex, @startUtc, @endUtc, @activeElapsed,
                @safetyScore, @safetyDelta, @isPartial, @gapReason, @source, @driversJson)
            ON CONFLICT(boot_seq, slice_index) DO UPDATE SET
                start_utc = excluded.start_utc,
                end_utc = excluded.end_utc,
                active_elapsed_sec = excluded.active_elapsed_sec,
                safety_score = excluded.safety_score,
                safety_delta = excluded.safety_delta,
                is_partial = excluded.is_partial,
                gap_reason = excluded.gap_reason,
                source = excluded.source,
                drivers_json = excluded.drivers_json;
            """;

        cmd.Parameters.AddWithValue("@bootSeq", bootSeq);
        cmd.Parameters.AddWithValue("@sliceIndex", slice.SliceIndex);
        cmd.Parameters.AddWithValue("@startUtc", FormatUtc(slice.StartUtc));
        cmd.Parameters.AddWithValue("@endUtc", FormatUtc(slice.EndUtc));
        cmd.Parameters.AddWithValue("@activeElapsed", slice.ActiveElapsedSec);
        cmd.Parameters.AddWithValue("@safetyScore", Math.Clamp(slice.SafetyScore, 0, 100));
        cmd.Parameters.AddWithValue("@safetyDelta", slice.SafetyDelta);
        cmd.Parameters.AddWithValue("@isPartial", slice.IsPartial ? 1 : 0);
        cmd.Parameters.AddWithValue("@gapReason", ToDbValue(TruncateNullable(slice.GapReason, MaxSignalSummaryChars)));
        cmd.Parameters.AddWithValue("@source", TruncateNonNull(string.IsNullOrWhiteSpace(slice.Source) ? "offline" : slice.Source.Trim(), MaxCreationMethodChars));
        cmd.Parameters.AddWithValue("@driversJson", ToDbValue(driversJson));
        cmd.ExecuteNonQuery();
    }

    private void EnforceDetectionSlicesCapLocked(SqliteTransaction tx)
    {
        long totalCount;
        using (SqliteCommand countCmd = _connection.CreateCommand())
        {
            countCmd.Transaction = tx;
            countCmd.CommandText = "SELECT COUNT(*) FROM detection_slices;";
            object? scalar = countCmd.ExecuteScalar();
            totalCount = scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }

        if (totalCount <= MaxDetectionSliceRows)
        {
            return;
        }

        // Downsample older slices first (keeping recent half at full resolution and preserving
        // global minimum safety_score, partial gaps, and model-scored slices).
        int recentHighResWindow = MaxDetectionSliceRows / 2;
        var candidates = new List<(int BootSeq, int SliceIndex, int SafetyScore, bool Protected)>();
        int minScore = int.MaxValue;
        int minScorePos = -1;

        using (SqliteCommand selectCmd = _connection.CreateCommand())
        {
            selectCmd.Transaction = tx;
            selectCmd.CommandText = """
                SELECT boot_seq, slice_index, safety_score, is_partial, source
                FROM detection_slices
                ORDER BY boot_seq ASC, slice_index ASC;
                """;
            using SqliteDataReader reader = selectCmd.ExecuteReader();
            while (reader.Read())
            {
                int b = reader.GetInt32(0);
                int idx = reader.GetInt32(1);
                int score = reader.GetInt32(2);
                bool isPartial = reader.GetInt32(3) != 0;
                string source = reader.IsDBNull(4) ? string.Empty : reader.GetString(4);
                bool isProtected = isPartial
                    || !string.Equals(source, "offline", StringComparison.OrdinalIgnoreCase);

                int pos = candidates.Count;
                if (score < minScore)
                {
                    minScore = score;
                    minScorePos = pos;
                }

                candidates.Add((b, idx, score, isProtected));
            }
        }

        int excess = candidates.Count - MaxDetectionSliceRows;
        if (excess <= 0)
        {
            return;
        }

        int olderCutoff = Math.Max(0, candidates.Count - recentHighResWindow);
        var toDelete = new List<(int BootSeq, int SliceIndex)>(excess);

        // Pass 1: stride-2 thinning of older non-protected slices (always keep index 0 and min-score peak).
        for (int i = 1; i < olderCutoff && toDelete.Count < excess; i += 2)
        {
            if (i == minScorePos || candidates[i].Protected)
            {
                continue;
            }

            toDelete.Add((candidates[i].BootSeq, candidates[i].SliceIndex));
        }

        // Pass 2: if still over cap, drop remaining oldest non-min-score slices (preferring older boot_seq first).
        if (toDelete.Count < excess)
        {
            var marked = new HashSet<(int, int)>(toDelete);
            for (int i = 1; i < candidates.Count - 1 && toDelete.Count < excess; i++)
            {
                if (i == minScorePos)
                {
                    continue;
                }

                var key = (candidates[i].BootSeq, candidates[i].SliceIndex);
                if (marked.Add(key))
                {
                    toDelete.Add(key);
                }
            }
        }

        if (toDelete.Count == 0)
        {
            return;
        }

        using SqliteCommand deleteCmd = _connection.CreateCommand();
        deleteCmd.Transaction = tx;
        deleteCmd.CommandText = "DELETE FROM detection_slices WHERE boot_seq = @bootSeq AND slice_index = @sliceIndex;";
        SqliteParameter pBoot = deleteCmd.Parameters.Add("@bootSeq", SqliteType.Integer);
        SqliteParameter pIdx = deleteCmd.Parameters.Add("@sliceIndex", SqliteType.Integer);

        for (int i = 0; i < toDelete.Count; i++)
        {
            pBoot.Value = toDelete[i].BootSeq;
            pIdx.Value = toDelete[i].SliceIndex;
            deleteCmd.ExecuteNonQuery();
        }
    }

    private List<DetectionSliceDto> LoadDetectionSlicesLocked(int bootSeq, int maxSlices)
    {
        var all = new List<DetectionSliceDto>();
        using (SqliteCommand cmd = _readConnection.CreateCommand())
        {
            cmd.CommandText = """
                SELECT slice_index, start_utc, end_utc, active_elapsed_sec,
                       safety_score, safety_delta, is_partial, gap_reason, source, drivers_json
                FROM detection_slices
                WHERE boot_seq = @bootSeq
                ORDER BY slice_index ASC;
                """;
            cmd.Parameters.AddWithValue("@bootSeq", bootSeq);

            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string? driversRaw = reader.IsDBNull(9) ? null : reader.GetString(9);
                all.Add(new DetectionSliceDto(
                    SliceIndex: reader.GetInt32(0),
                    StartUtc: ParseUtc(reader.GetString(1)),
                    EndUtc: ParseUtc(reader.GetString(2)),
                    ActiveElapsedSec: reader.GetDouble(3),
                    SafetyScore: reader.GetInt32(4),
                    SafetyDelta: reader.GetInt32(5),
                    IsPartial: reader.GetInt32(6) != 0,
                    GapReason: reader.IsDBNull(7) ? null : reader.GetString(7),
                    Source: reader.GetString(8),
                    Drivers: TryDeserializeSliceDrivers(driversRaw)));
            }
        }

        if (all.Count <= maxSlices)
        {
            return all;
        }

        return DownsampleSlicesPreservingPeaks(all, maxSlices);
    }

    private static List<DetectionSliceDto> DownsampleSlicesPreservingPeaks(
        List<DetectionSliceDto> source,
        int maxSlices)
    {
        if (source.Count <= maxSlices || maxSlices <= 2)
        {
            return maxSlices == 1
                ? [source[^1]]
                : [source[0], source[^1]];
        }

        int minPos = 0;
        int minScore = source[0].SafetyScore;
        for (int i = 1; i < source.Count; i++)
        {
            if (source[i].SafetyScore < minScore)
            {
                minScore = source[i].SafetyScore;
                minPos = i;
            }
        }

        var selectedIndices = new SortedSet<int> { 0, source.Count - 1, minPos };
        double step = (double)(source.Count - 1) / (maxSlices - 1);
        for (int i = 1; i < maxSlices - 1 && selectedIndices.Count < maxSlices; i++)
        {
            int idx = Math.Clamp((int)Math.Round(i * step, MidpointRounding.AwayFromZero), 1, source.Count - 2);
            selectedIndices.Add(idx);
        }

        var result = new List<DetectionSliceDto>(selectedIndices.Count);
        foreach (int idx in selectedIndices)
        {
            result.Add(source[idx]);
        }

        return result;
    }

    private void TrimDetectionReportsToCapLocked(SqliteTransaction tx)
    {
        long count;
        using (SqliteCommand countCmd = _connection.CreateCommand())
        {
            countCmd.Transaction = tx;
            countCmd.CommandText = "SELECT COUNT(*) FROM detection_reports;";
            object? scalar = countCmd.ExecuteScalar();
            count = scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }

        long excess = count - MaxDetectionReportRows;
        if (excess <= 0)
        {
            return;
        }

        using SqliteCommand deleteCmd = _connection.CreateCommand();
        deleteCmd.Transaction = tx;
        deleteCmd.CommandText = """
            DELETE FROM detection_reports
            WHERE report_id IN (
                SELECT report_id
                FROM detection_reports
                ORDER BY is_interim DESC, report_id ASC
                LIMIT @excess
            );
            """;
        deleteCmd.Parameters.AddWithValue("@excess", excess);
        deleteCmd.ExecuteNonQuery();
    }

    private void TrimAstaProcessMarkersToCapLocked(SqliteTransaction tx, int bootSeq)
    {
        using (SqliteCommand prunePriorBootsCmd = _connection.CreateCommand())
        {
            prunePriorBootsCmd.Transaction = tx;
            prunePriorBootsCmd.CommandText = "DELETE FROM asta_process_markers WHERE boot_seq < @bootSeq;";
            prunePriorBootsCmd.Parameters.AddWithValue("@bootSeq", bootSeq);
            prunePriorBootsCmd.ExecuteNonQuery();
        }

        long count;
        using (SqliteCommand countCmd = _connection.CreateCommand())
        {
            countCmd.Transaction = tx;
            countCmd.CommandText = "SELECT COUNT(*) FROM asta_process_markers WHERE boot_seq = @bootSeq;";
            countCmd.Parameters.AddWithValue("@bootSeq", bootSeq);
            object? scalar = countCmd.ExecuteScalar();
            count = scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }

        long excess = count - MaxAstaProcessMarkerRows;
        if (excess <= 0)
        {
            return;
        }

        using SqliteCommand deleteCmd = _connection.CreateCommand();
        deleteCmd.Transaction = tx;
        deleteCmd.CommandText = """
            DELETE FROM asta_process_markers
            WHERE boot_seq = @bootSeq
              AND process_start_key IN (
                  SELECT process_start_key
                  FROM asta_process_markers
                  WHERE boot_seq = @bootSeq
                  ORDER BY started_ticks ASC, process_start_key ASC
                  LIMIT @excess
              );
            """;
        deleteCmd.Parameters.AddWithValue("@bootSeq", bootSeq);
        deleteCmd.Parameters.AddWithValue("@excess", excess);
        deleteCmd.ExecuteNonQuery();
    }

    private List<DetectionReportDto> LoadDetectionReportsLocked(int? bootSeq)
    {
        var results = new List<DetectionReportDto>();
        using SqliteCommand cmd = _readConnection.CreateCommand();
        if (bootSeq.HasValue)
        {
            cmd.CommandText = """
                SELECT report_id, boot_seq, generated_utc, is_interim, is_stale_after_offline_scan,
                       model_profile_id, model_display_name, is_deterministic_fallback, fallback_reason,
                       final_safety_score, lowest_safety_score, verdict,
                       kpi_json, summary_paragraphs_json, cited_finding_ids_json
                FROM detection_reports
                WHERE boot_seq = @bootSeq
                ORDER BY report_id DESC
                LIMIT @limit;
                """;
            cmd.Parameters.AddWithValue("@bootSeq", Math.Max(1, bootSeq.Value));
        }
        else
        {
            cmd.CommandText = """
                SELECT report_id, boot_seq, generated_utc, is_interim, is_stale_after_offline_scan,
                       model_profile_id, model_display_name, is_deterministic_fallback, fallback_reason,
                       final_safety_score, lowest_safety_score, verdict,
                       kpi_json, summary_paragraphs_json, cited_finding_ids_json
                FROM detection_reports
                ORDER BY report_id DESC
                LIMIT @limit;
                """;
        }

        cmd.Parameters.AddWithValue("@limit", MaxDetectionReportRows);
        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(ReadDetectionReportRecord(reader));
        }

        return results;
    }

    private DetectionReportDto? LoadSingleDetectionReportByIdLocked(long reportId)
    {
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = """
            SELECT report_id, boot_seq, generated_utc, is_interim, is_stale_after_offline_scan,
                   model_profile_id, model_display_name, is_deterministic_fallback, fallback_reason,
                   final_safety_score, lowest_safety_score, verdict,
                   kpi_json, summary_paragraphs_json, cited_finding_ids_json
            FROM detection_reports
            WHERE report_id = @reportId
            LIMIT 1;
            """;
        cmd.Parameters.AddWithValue("@reportId", reportId);
        using SqliteDataReader reader = cmd.ExecuteReader();
        return reader.Read() ? ReadDetectionReportRecord(reader) : null;
    }

    private static DetectionReportDto ReadDetectionReportRecord(SqliteDataReader reader)
    {
        long reportId = reader.GetInt64(0);
        int bootSeq = Math.Max(1, reader.GetInt32(1));
        DateTimeOffset generatedUtc = ParseUtc(reader.GetString(2));
        bool isInterim = reader.GetInt32(3) != 0;
        bool isStale = reader.GetInt32(4) != 0;
        string? modelProfileId = reader.IsDBNull(5) ? null : reader.GetString(5);
        string modelDisplayName = reader.IsDBNull(6) ? DefaultOfflineDecisionModelName : reader.GetString(6);
        bool isFallback = reader.GetInt32(7) != 0;
        string? fallbackReason = reader.IsDBNull(8) ? null : reader.GetString(8);
        int finalScore = Math.Clamp(reader.GetInt32(9), 0, 100);
        int lowestScore = Math.Clamp(reader.GetInt32(10), 0, 100);
        string verdictRaw = reader.IsDBNull(11) ? string.Empty : reader.GetString(11);
        DetectionVerdict verdict = Enum.TryParse(verdictRaw, ignoreCase: true, out DetectionVerdict parsedVerdict)
            ? parsedVerdict
            : JuliusScoringEngine.ClassifyVerdict(finalScore);

        DetectionReportKpiDto kpi = TryDeserializeReportKpi(reader.IsDBNull(12) ? null : reader.GetString(12))
            ?? new DetectionReportKpiDto(
                FinalSafetyScore: finalScore,
                LowestSafetyScore: lowestScore,
                LowestSafetyScoreElapsedSec: 0.0,
                ActiveElapsedSec: 0.0,
                ProcessCount: 0,
                ArtifactCount: 0,
                FindingCount: 0,
                HighCriticalFindingCount: 0,
                AttckTechniqueCount: 0,
                BlockedNetworkCount: 0,
                PersistenceCount: 0,
                HasOfflineScan: false,
                IsForensicHold: false);

        string? bodyRaw = reader.IsDBNull(13) ? null : reader.GetString(13);
        (DetectionReportKind reportKind, string execSummary, IReadOnlyList<DetectionReportSectionDto> sections, IReadOnlyList<string> paragraphs, IReadOnlyList<string>? actions) =
            DeserializeReportBody(bodyRaw, isInterim, kpi.IsForensicHold);

        IReadOnlyList<string> citedIds = TryDeserializeStringList(reader.IsDBNull(14) ? null : reader.GetString(14)) ?? [];

        return new DetectionReportDto(
            ReportId: reportId,
            BootSeq: bootSeq,
            GeneratedUtc: generatedUtc,
            ReportKind: reportKind,
            IsInterim: isInterim,
            IsStaleAfterOfflineScan: isStale,
            ModelProfileId: modelProfileId,
            ModelDisplayName: modelDisplayName,
            IsDeterministicFallback: isFallback,
            FallbackReason: fallbackReason,
            FinalSafetyScore: finalScore,
            LowestSafetyScore: lowestScore,
            Verdict: verdict,
            Kpi: kpi,
            ExecutiveSummary: execSummary,
            Sections: sections,
            SummaryParagraphs: paragraphs,
            CitedFindingIds: citedIds,
            RecommendedActions: actions);
    }

    private Dictionary<string, ProcessSignalRollupRecord> LoadProcessSignalRollupsLocked(
        IReadOnlyList<string>? instanceKeys)
    {
        var result = new Dictionary<string, ProcessSignalRollupRecord>(StringComparer.Ordinal);
        if (instanceKeys is null)
        {
            using SqliteCommand cmd = _readConnection.CreateCommand();
            cmd.CommandText = "SELECT instance_key, max_severity, total_count, top_badges_json FROM process_signal_rollups;";
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string key = reader.GetString(0);
                var sev = (TelemetrySignalSeverity)reader.GetInt32(1);
                int count = reader.GetInt32(2);
                IReadOnlyList<string>? badges = TryDeserializeStringList(reader.IsDBNull(3) ? null : reader.GetString(3));
                result[key] = new ProcessSignalRollupRecord(key, sev, count, badges);
            }

            return result;
        }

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

                string pName = string.Create(CultureInfo.InvariantCulture, $"@k{i}");
                inClause.Append(pName);
                cmd.Parameters.AddWithValue(pName, instanceKeys[start + i]);
            }

            cmd.CommandText = $"SELECT instance_key, max_severity, total_count, top_badges_json FROM process_signal_rollups WHERE instance_key IN ({inClause});";
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string key = reader.GetString(0);
                var sev = (TelemetrySignalSeverity)reader.GetInt32(1);
                int totalCount = reader.GetInt32(2);
                IReadOnlyList<string>? badges = TryDeserializeStringList(reader.IsDBNull(3) ? null : reader.GetString(3));
                result[key] = new ProcessSignalRollupRecord(key, sev, totalCount, badges);
            }
        }

        return result;
    }

    private int ResolveAnalysisBootSeqLocked(int? requestedBootSeq)
    {
        if (requestedBootSeq.HasValue && requestedBootSeq.Value >= 1)
        {
            return requestedBootSeq.Value;
        }

        long maxStateBoot = ExecuteReadScalarLongLocked("SELECT COALESCE(MAX(boot_seq), 0) FROM detection_session_state;");
        if (maxStateBoot > 0)
        {
            return (int)Math.Min(maxStateBoot, int.MaxValue);
        }

        long maxSliceBoot = ExecuteReadScalarLongLocked("SELECT COALESCE(MAX(boot_seq), 0) FROM detection_slices;");
        if (maxSliceBoot > 0)
        {
            return (int)Math.Min(maxSliceBoot, int.MaxValue);
        }

        long maxFindingBoot = ExecuteReadScalarLongLocked("SELECT COALESCE(MAX(boot_seq), 0) FROM detection_findings;");
        if (maxFindingBoot > 0)
        {
            return (int)Math.Min(maxFindingBoot, int.MaxValue);
        }

        return CurrentBootSeq;
    }

    // ---------- 5-Way Bounded K-Merge Timeline Helpers ----------

    private static void ResolveTimelineCategories(
        IReadOnlyList<string>? categories,
        out bool includeFile,
        out bool includeRegistry,
        out bool includeNetwork,
        out bool includeApi,
        out bool includeSignal)
    {
        if (categories is null || categories.Count == 0)
        {
            includeFile = true;
            includeRegistry = true;
            includeNetwork = true;
            includeApi = true;
            includeSignal = true;
            return;
        }

        includeFile = false;
        includeRegistry = false;
        includeNetwork = false;
        includeApi = false;
        includeSignal = false;

        for (int i = 0; i < categories.Count; i++)
        {
            string? raw = categories[i];
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            switch (raw.Trim().ToLowerInvariant())
            {
                case "all":
                    includeFile = true;
                    includeRegistry = true;
                    includeNetwork = true;
                    includeApi = true;
                    includeSignal = true;
                    return;
                case "file" or "files":
                    includeFile = true;
                    break;
                case "registry" or "reg":
                    includeRegistry = true;
                    break;
                case "network" or "net":
                    includeNetwork = true;
                    break;
                case "api" or "apis":
                    includeApi = true;
                    break;
                case "signal" or "signals" or "security" or "securitysignals":
                    includeSignal = true;
                    break;
            }
        }
    }

    private int ComputeTimelineTotalCountLocked(
        SandboxCounterSnapshot counters,
        bool includeFile,
        bool includeRegistry,
        bool includeNetwork,
        bool includeApi,
        bool includeSignal,
        bool hasFilters,
        SandboxTimelineRequest request,
        string searchText)
    {
        if (!hasFilters)
        {
            long sum = 0;
            if (includeFile)
            {
                sum += counters.Files;
            }

            if (includeRegistry)
            {
                sum += counters.Registry;
            }

            if (includeNetwork)
            {
                sum += counters.Network;
            }

            if (includeApi)
            {
                sum += counters.Api;
            }

            if (includeSignal)
            {
                sum += counters.SecuritySignals;
            }

            return (int)Math.Min(sum, int.MaxValue);
        }

        long filteredSum = 0;
        if (includeFile && (!request.MinSeverity.HasValue || request.MinSeverity.Value <= TelemetrySignalSeverity.Info))
        {
            filteredSum += CountTimelineTableLocked("file_events", request, searchText, "file");
        }

        if (includeRegistry && (!request.MinSeverity.HasValue || request.MinSeverity.Value <= TelemetrySignalSeverity.Medium))
        {
            filteredSum += CountTimelineTableLocked("registry_events", request, searchText, "registry");
        }

        if (includeNetwork && (!request.MinSeverity.HasValue || request.MinSeverity.Value <= TelemetrySignalSeverity.Medium))
        {
            filteredSum += CountTimelineTableLocked("network_events", request, searchText, "network");
        }

        if (includeApi && (!request.MinSeverity.HasValue || request.MinSeverity.Value <= TelemetrySignalSeverity.High))
        {
            filteredSum += CountTimelineTableLocked("api_events", request, searchText, "api");
        }

        if (includeSignal)
        {
            filteredSum += CountTimelineTableLocked("security_signals", request, searchText, "signal");
        }

        return (int)Math.Min(filteredSum, int.MaxValue);
    }

    private int CountTimelineTableLocked(
        string tableName,
        SandboxTimelineRequest request,
        string searchText,
        string kind)
    {
        var parameters = new List<SqliteParameter>(6);
        string whereClause = BuildTimelineTableWhereClause(kind, request, searchText, includeCursor: false, isPrev: false, parameters);
        return ExecuteCountWithParametersLocked($"SELECT COUNT(*) FROM {tableName} {whereClause};", parameters);
    }

    private static string BuildTimelineTableWhereClause(
        string kind,
        SandboxTimelineRequest request,
        string searchText,
        bool includeCursor,
        bool isPrev,
        List<SqliteParameter> parameters,
        bool includeTimeWindow = true)
    {
        var conditions = new List<string>(6);

        if (includeCursor && request.CursorSequence.HasValue)
        {
            conditions.Add(isPrev ? "sequence > @cursorSeq" : "sequence < @cursorSeq");
            parameters.Add(new SqliteParameter("@cursorSeq", request.CursorSequence.Value));
        }

        if (includeTimeWindow)
        {
            if (request.WindowStartUtc.HasValue)
            {
                conditions.Add("timestamp_utc >= @winStart");
                parameters.Add(new SqliteParameter("@winStart", FormatUtc(request.WindowStartUtc.Value)));
            }

            if (request.WindowEndUtc.HasValue)
            {
                conditions.Add("timestamp_utc <= @winEnd");
                parameters.Add(new SqliteParameter("@winEnd", FormatUtc(request.WindowEndUtc.Value)));
            }

            if (request.SeekTimestampUtc.HasValue)
            {
                conditions.Add("timestamp_utc <= @seekTs");
                parameters.Add(new SqliteParameter("@seekTs", FormatUtc(request.SeekTimestampUtc.Value)));
            }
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

        if (request.MinSeverity.HasValue && request.MinSeverity.Value > TelemetrySignalSeverity.Info)
        {
            TelemetrySignalSeverity minSev = request.MinSeverity.Value;
            switch (kind)
            {
                case "file":
                    conditions.Add("1 = 0");
                    break;
                case "registry":
                    conditions.Add(minSev <= TelemetrySignalSeverity.Medium ? "is_persistence = 1" : "1 = 0");
                    break;
                case "network":
                    conditions.Add(minSev <= TelemetrySignalSeverity.Medium ? "is_blocked = 1" : "1 = 0");
                    break;
                case "api":
                    conditions.Add(minSev <= TelemetrySignalSeverity.High ? "caller_trust_tier >= 2" : "1 = 0");
                    break;
                case "signal":
                    conditions.Add("severity >= @minSev");
                    parameters.Add(new SqliteParameter("@minSev", (int)minSev));
                    break;
            }
        }

        if (!string.IsNullOrEmpty(searchText))
        {
            string pattern = BuildLikePattern(searchText);
            parameters.Add(new SqliteParameter("@search", pattern));
            switch (kind)
            {
                case "file":
                    conditions.Add("(path LIKE @search ESCAPE '\\' COLLATE NOCASE OR action LIKE @search ESCAPE '\\' COLLATE NOCASE OR (process_name IS NOT NULL AND process_name LIKE @search ESCAPE '\\' COLLATE NOCASE))");
                    break;
                case "registry":
                    conditions.Add("(key_path LIKE @search ESCAPE '\\' COLLATE NOCASE OR action LIKE @search ESCAPE '\\' COLLATE NOCASE OR (value_name IS NOT NULL AND value_name LIKE @search ESCAPE '\\' COLLATE NOCASE) OR (value_data IS NOT NULL AND value_data LIKE @search ESCAPE '\\' COLLATE NOCASE) OR (process_name IS NOT NULL AND process_name LIKE @search ESCAPE '\\' COLLATE NOCASE))");
                    break;
                case "network":
                    conditions.Add("(remote_endpoint LIKE @search ESCAPE '\\' COLLATE NOCASE OR (domain_name IS NOT NULL AND domain_name LIKE @search ESCAPE '\\' COLLATE NOCASE) OR protocol LIKE @search ESCAPE '\\' COLLATE NOCASE OR (process_name IS NOT NULL AND process_name LIKE @search ESCAPE '\\' COLLATE NOCASE))");
                    break;
                case "api":
                    conditions.Add("(api_name LIKE @search ESCAPE '\\' COLLATE NOCASE OR category LIKE @search ESCAPE '\\' COLLATE NOCASE OR (arguments_summary IS NOT NULL AND arguments_summary LIKE @search ESCAPE '\\' COLLATE NOCASE) OR (process_name IS NOT NULL AND process_name LIKE @search ESCAPE '\\' COLLATE NOCASE))");
                    break;
                case "signal":
                    conditions.Add("(signal_code LIKE @search ESCAPE '\\' COLLATE NOCASE OR category LIKE @search ESCAPE '\\' COLLATE NOCASE OR summary LIKE @search ESCAPE '\\' COLLATE NOCASE OR (detail IS NOT NULL AND detail LIKE @search ESCAPE '\\' COLLATE NOCASE) OR (process_name IS NOT NULL AND process_name LIKE @search ESCAPE '\\' COLLATE NOCASE))");
                    break;
            }
        }

        return conditions.Count > 0 ? "WHERE " + string.Join(" AND ", conditions) : string.Empty;
    }

    private List<TimelineEventDto> QueryTimelineFileStreamLocked(
        SandboxTimelineRequest request,
        string searchText,
        int limit,
        bool isPrev)
    {
        if (request.MinSeverity.HasValue && request.MinSeverity.Value > TelemetrySignalSeverity.Info)
        {
            return [];
        }

        var parameters = new List<SqliteParameter>(6);
        string whereClause = BuildTimelineTableWhereClause("file", request, searchText, includeCursor: true, isPrev, parameters);
        string dir = isPrev ? "ASC" : "DESC";

        var results = new List<TimelineEventDto>();
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = $"""
            SELECT sequence, timestamp_utc, action, path, old_path, process_name, process_id,
                   process_start_key, size_bytes, can_extract, source
            FROM file_events
            {whereClause}
            ORDER BY sequence {dir}
            LIMIT @limit;
            """;
        AddClonedParameters(cmd, parameters);
        cmd.Parameters.AddWithValue("@limit", limit);

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(ReadTimelineFileRow(reader));
        }

        return results;
    }

    private List<TimelineEventDto> QueryTimelineRegistryStreamLocked(
        SandboxTimelineRequest request,
        string searchText,
        int limit,
        bool isPrev)
    {
        if (request.MinSeverity.HasValue && request.MinSeverity.Value > TelemetrySignalSeverity.Medium)
        {
            return [];
        }

        var parameters = new List<SqliteParameter>(6);
        string whereClause = BuildTimelineTableWhereClause("registry", request, searchText, includeCursor: true, isPrev, parameters);
        string dir = isPrev ? "ASC" : "DESC";

        var results = new List<TimelineEventDto>();
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = $"""
            SELECT sequence, timestamp_utc, action, key_path, value_name, value_data,
                   process_name, process_id, process_start_key, is_persistence, source
            FROM registry_events
            {whereClause}
            ORDER BY sequence {dir}
            LIMIT @limit;
            """;
        AddClonedParameters(cmd, parameters);
        cmd.Parameters.AddWithValue("@limit", limit);

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(ReadTimelineRegistryRow(reader));
        }

        return results;
    }

    private List<TimelineEventDto> QueryTimelineNetworkStreamLocked(
        SandboxTimelineRequest request,
        string searchText,
        int limit,
        bool isPrev)
    {
        if (request.MinSeverity.HasValue && request.MinSeverity.Value > TelemetrySignalSeverity.Medium)
        {
            return [];
        }

        var parameters = new List<SqliteParameter>(6);
        string whereClause = BuildTimelineTableWhereClause("network", request, searchText, includeCursor: true, isPrev, parameters);
        string dir = isPrev ? "ASC" : "DESC";

        var results = new List<TimelineEventDto>();
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = $"""
            SELECT sequence, timestamp_utc, protocol, remote_endpoint, domain_name, remote_port,
                   process_name, process_id, process_start_key, is_blocked, bytes_sent, source
            FROM network_events
            {whereClause}
            ORDER BY sequence {dir}
            LIMIT @limit;
            """;
        AddClonedParameters(cmd, parameters);
        cmd.Parameters.AddWithValue("@limit", limit);

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(ReadTimelineNetworkRow(reader));
        }

        return results;
    }

    private List<TimelineEventDto> QueryTimelineApiStreamLocked(
        SandboxTimelineRequest request,
        string searchText,
        int limit,
        bool isPrev)
    {
        if (request.MinSeverity.HasValue && request.MinSeverity.Value > TelemetrySignalSeverity.High)
        {
            return [];
        }

        var parameters = new List<SqliteParameter>(6);
        string whereClause = BuildTimelineTableWhereClause("api", request, searchText, includeCursor: true, isPrev, parameters);
        string dir = isPrev ? "ASC" : "DESC";

        var results = new List<TimelineEventDto>();
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = $"""
            SELECT sequence, timestamp_utc, category, api_name, arguments_summary,
                   process_name, process_id, process_start_key, caller_trust_tier, source
            FROM api_events
            {whereClause}
            ORDER BY sequence {dir}
            LIMIT @limit;
            """;
        AddClonedParameters(cmd, parameters);
        cmd.Parameters.AddWithValue("@limit", limit);

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(ReadTimelineApiRow(reader));
        }

        return results;
    }

    private List<TimelineEventDto> QueryTimelineSignalStreamLocked(
        SandboxTimelineRequest request,
        string searchText,
        int limit,
        bool isPrev)
    {
        var parameters = new List<SqliteParameter>(6);
        string whereClause = BuildTimelineTableWhereClause("signal", request, searchText, includeCursor: true, isPrev, parameters);
        string dir = isPrev ? "ASC" : "DESC";

        var results = new List<TimelineEventDto>();
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = $"""
            SELECT sequence, timestamp_utc, signal_code, category, severity, trust_level,
                   summary, detail, process_name, process_id, process_start_key, source
            FROM security_signals
            {whereClause}
            ORDER BY sequence {dir}
            LIMIT @limit;
            """;
        AddClonedParameters(cmd, parameters);
        cmd.Parameters.AddWithValue("@limit", limit);

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(ReadTimelineSignalRow(reader));
        }

        return results;
    }

    private List<TimelineEventDto> QueryTimelineDeepOffsetPageLocked(
        SandboxTimelineRequest request,
        string searchText,
        bool includeFile,
        bool includeRegistry,
        bool includeNetwork,
        bool includeApi,
        bool includeSignal,
        long skip,
        int pageSize)
    {
        var unionBranches = new List<string>(5);
        var sharedParameters = new Dictionary<string, SqliteParameter>(StringComparer.Ordinal);

        void TryAddBranch(string tableName, string kind, int streamId, TelemetrySignalSeverity maxSupportedSeverity)
        {
            if (request.MinSeverity.HasValue && request.MinSeverity.Value > maxSupportedSeverity)
            {
                return;
            }

            var branchParams = new List<SqliteParameter>(6);
            string whereClause = BuildTimelineTableWhereClause(
                kind,
                request,
                searchText,
                includeCursor: false,
                isPrev: false,
                branchParams);
            for (int i = 0; i < branchParams.Count; i++)
            {
                sharedParameters.TryAdd(branchParams[i].ParameterName, branchParams[i]);
            }

            unionBranches.Add(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"SELECT sequence, {streamId} AS stream_id FROM {tableName} {whereClause}"));
        }

        if (includeFile)
        {
            TryAddBranch("file_events", "file", 0, TelemetrySignalSeverity.Info);
        }

        if (includeRegistry)
        {
            TryAddBranch("registry_events", "registry", 1, TelemetrySignalSeverity.Medium);
        }

        if (includeNetwork)
        {
            TryAddBranch("network_events", "network", 2, TelemetrySignalSeverity.Medium);
        }

        if (includeApi)
        {
            TryAddBranch("api_events", "api", 3, TelemetrySignalSeverity.High);
        }

        if (includeSignal)
        {
            TryAddBranch("security_signals", "signal", 4, TelemetrySignalSeverity.Critical);
        }

        if (unionBranches.Count == 0)
        {
            return [];
        }

        List<long>? fileSeqs = null;
        List<long>? regSeqs = null;
        List<long>? netSeqs = null;
        List<long>? apiSeqs = null;
        List<long>? sigSeqs = null;

        using (SqliteCommand indexCmd = _readConnection.CreateCommand())
        {
            string unionSql = string.Join("\nUNION ALL\n", unionBranches);
            indexCmd.CommandText = $"""
                SELECT sequence, stream_id
                FROM (
                    {unionSql}
                )
                ORDER BY sequence DESC
                LIMIT @pageSize OFFSET @skip;
                """;
            foreach (SqliteParameter p in sharedParameters.Values)
            {
                indexCmd.Parameters.AddWithValue(p.ParameterName, p.Value ?? DBNull.Value);
            }

            indexCmd.Parameters.AddWithValue("@pageSize", pageSize);
            indexCmd.Parameters.AddWithValue("@skip", skip);

            using SqliteDataReader reader = indexCmd.ExecuteReader();
            while (reader.Read())
            {
                long seq = reader.GetInt64(0);
                int streamId = reader.GetInt32(1);
                switch (streamId)
                {
                    case 0:
                        (fileSeqs ??= []).Add(seq);
                        break;
                    case 1:
                        (regSeqs ??= []).Add(seq);
                        break;
                    case 2:
                        (netSeqs ??= []).Add(seq);
                        break;
                    case 3:
                        (apiSeqs ??= []).Add(seq);
                        break;
                    case 4:
                        (sigSeqs ??= []).Add(seq);
                        break;
                }
            }
        }

        int totalSelected = (fileSeqs?.Count ?? 0)
            + (regSeqs?.Count ?? 0)
            + (netSeqs?.Count ?? 0)
            + (apiSeqs?.Count ?? 0)
            + (sigSeqs?.Count ?? 0);
        if (totalSelected == 0)
        {
            return [];
        }

        var hydrated = new List<TimelineEventDto>(totalSelected);
        if (fileSeqs is { Count: > 0 })
        {
            HydrateTimelineStreamBySequencesLocked(
                "file_events",
                "sequence, timestamp_utc, action, path, old_path, process_name, process_id, process_start_key, size_bytes, can_extract, source",
                fileSeqs,
                ReadTimelineFileRow,
                hydrated);
        }

        if (regSeqs is { Count: > 0 })
        {
            HydrateTimelineStreamBySequencesLocked(
                "registry_events",
                "sequence, timestamp_utc, action, key_path, value_name, value_data, process_name, process_id, process_start_key, is_persistence, source",
                regSeqs,
                ReadTimelineRegistryRow,
                hydrated);
        }

        if (netSeqs is { Count: > 0 })
        {
            HydrateTimelineStreamBySequencesLocked(
                "network_events",
                "sequence, timestamp_utc, protocol, remote_endpoint, domain_name, remote_port, process_name, process_id, process_start_key, is_blocked, bytes_sent, source",
                netSeqs,
                ReadTimelineNetworkRow,
                hydrated);
        }

        if (apiSeqs is { Count: > 0 })
        {
            HydrateTimelineStreamBySequencesLocked(
                "api_events",
                "sequence, timestamp_utc, category, api_name, arguments_summary, process_name, process_id, process_start_key, caller_trust_tier, source",
                apiSeqs,
                ReadTimelineApiRow,
                hydrated);
        }

        if (sigSeqs is { Count: > 0 })
        {
            HydrateTimelineStreamBySequencesLocked(
                "security_signals",
                "sequence, timestamp_utc, signal_code, category, severity, trust_level, summary, detail, process_name, process_id, process_start_key, source",
                sigSeqs,
                ReadTimelineSignalRow,
                hydrated);
        }

        hydrated.Sort(static (left, right) => right.Sequence.CompareTo(left.Sequence));
        return hydrated;
    }

    private void HydrateTimelineStreamBySequencesLocked(
        string tableName,
        string selectColumns,
        List<long> sequences,
        Func<SqliteDataReader, TimelineEventDto> rowMapper,
        List<TimelineEventDto> destination)
    {
        const int ChunkSize = 250;
        for (int start = 0; start < sequences.Count; start += ChunkSize)
        {
            int count = Math.Min(ChunkSize, sequences.Count - start);
            using SqliteCommand cmd = _readConnection.CreateCommand();
            var inClause = new StringBuilder(count * 5);
            for (int i = 0; i < count; i++)
            {
                if (i > 0)
                {
                    inClause.Append(", ");
                }

                string pName = string.Create(CultureInfo.InvariantCulture, $"@s{i}");
                inClause.Append(pName);
                cmd.Parameters.AddWithValue(pName, sequences[start + i]);
            }

            cmd.CommandText = $"SELECT {selectColumns} FROM {tableName} WHERE sequence IN ({inClause});";
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                destination.Add(rowMapper(reader));
            }
        }
    }

    private static TimelineEventDto ReadTimelineFileRow(SqliteDataReader reader)
    {
        string action = TruncateNonNull(reader.GetString(2), MaxCreationMethodChars);
        string path = TruncateNonNull(reader.GetString(3), MaxPathChars);
        string? oldPath = reader.IsDBNull(4) ? null : TruncateNullable(reader.GetString(4), MaxPathChars);
        bool canExtract = reader.GetInt32(9) != 0;
        bool isDeleted = string.Equals(action, "Deleted", StringComparison.OrdinalIgnoreCase);
        var source = (TelemetrySource)reader.GetInt32(10);
        string? detail = !string.IsNullOrWhiteSpace(oldPath)
            ? string.Concat("From: ", oldPath)
            : (reader.GetInt64(8) > 0 ? string.Create(CultureInfo.InvariantCulture, $"{reader.GetInt64(8)} bytes") : null);

        return new TimelineEventDto(
            Sequence: reader.GetInt64(0),
            TimestampUtc: ParseUtc(reader.GetString(1)),
            Category: "File",
            Action: action,
            Target: path,
            Detail: detail,
            ProcessId: reader.GetInt32(6),
            ProcessStartKey: unchecked((ulong)reader.GetInt64(7)),
            ProcessName: reader.IsDBNull(5) ? null : TruncateNullable(reader.GetString(5), MaxImageNameChars),
            Severity: TelemetrySignalSeverity.Info,
            TrustLevel: source == TelemetrySource.DiskDiff ? TelemetryTrustLevel.HostVerified : TelemetryTrustLevel.GuestReported,
            Source: source,
            IsHighlighted: canExtract || isDeleted);
    }

    private static TimelineEventDto ReadTimelineRegistryRow(SqliteDataReader reader)
    {
        string action = TruncateNonNull(reader.GetString(2), MaxCreationMethodChars);
        string keyPath = TruncateNonNull(reader.GetString(3), MaxPathChars);
        string? valueName = reader.IsDBNull(4) ? null : TruncateNullable(reader.GetString(4), MaxImageNameChars);
        string? valueData = reader.IsDBNull(5) ? null : TruncateNullable(reader.GetString(5), MaxValueDataChars);
        bool isPersistence = reader.GetInt32(9) != 0;
        var source = (TelemetrySource)reader.GetInt32(10);
        string target = string.IsNullOrWhiteSpace(valueName) ? keyPath : string.Concat(keyPath, "\\", valueName);

        return new TimelineEventDto(
            Sequence: reader.GetInt64(0),
            TimestampUtc: ParseUtc(reader.GetString(1)),
            Category: "Registry",
            Action: action,
            Target: target,
            Detail: valueData,
            ProcessId: reader.GetInt32(7),
            ProcessStartKey: unchecked((ulong)reader.GetInt64(8)),
            ProcessName: reader.IsDBNull(6) ? null : TruncateNullable(reader.GetString(6), MaxImageNameChars),
            Severity: isPersistence ? TelemetrySignalSeverity.Medium : TelemetrySignalSeverity.Info,
            TrustLevel: source == TelemetrySource.DiskDiff ? TelemetryTrustLevel.HostVerified : TelemetryTrustLevel.GuestReported,
            Source: source,
            IsHighlighted: isPersistence);
    }

    private static TimelineEventDto ReadTimelineNetworkRow(SqliteDataReader reader)
    {
        string protocol = TruncateNonNull(reader.GetString(2), MaxCreationMethodChars);
        string remoteEndpoint = TruncateNonNull(reader.GetString(3), MaxImageNameChars);
        string? domainName = reader.IsDBNull(4) ? null : TruncateNullable(reader.GetString(4), MaxImageNameChars);
        int port = Math.Clamp(reader.GetInt32(5), 0, ushort.MaxValue);
        bool isBlocked = reader.GetInt32(9) != 0;
        var source = (TelemetrySource)reader.GetInt32(11);
        string destHost = !string.IsNullOrWhiteSpace(domainName) ? domainName : remoteEndpoint;
        string target = port > 0 ? string.Create(CultureInfo.InvariantCulture, $"{destHost}:{port}") : destHost;
        string? detail = isBlocked ? "Blocked" : null;

        return new TimelineEventDto(
            Sequence: reader.GetInt64(0),
            TimestampUtc: ParseUtc(reader.GetString(1)),
            Category: "Network",
            Action: protocol,
            Target: target,
            Detail: detail,
            ProcessId: reader.GetInt32(7),
            ProcessStartKey: unchecked((ulong)reader.GetInt64(8)),
            ProcessName: reader.IsDBNull(6) ? null : TruncateNullable(reader.GetString(6), MaxImageNameChars),
            Severity: isBlocked ? TelemetrySignalSeverity.Medium : TelemetrySignalSeverity.Info,
            TrustLevel: source == TelemetrySource.HostNetwork ? TelemetryTrustLevel.HostVerified : TelemetryTrustLevel.GuestReported,
            Source: source,
            IsHighlighted: isBlocked);
    }

    private static TimelineEventDto ReadTimelineApiRow(SqliteDataReader reader)
    {
        string category = TruncateNonNull(reader.GetString(2), MaxCreationMethodChars);
        string apiName = TruncateNonNull(reader.GetString(3), MaxImageNameChars);
        string? args = reader.IsDBNull(4) ? null : TruncateNullable(reader.GetString(4), MaxApiSummaryChars);
        uint trustTier = unchecked((uint)reader.GetInt64(8));
        bool flagged = trustTier >= 2;

        return new TimelineEventDto(
            Sequence: reader.GetInt64(0),
            TimestampUtc: ParseUtc(reader.GetString(1)),
            Category: "Api",
            Action: category,
            Target: apiName,
            Detail: args,
            ProcessId: reader.GetInt32(6),
            ProcessStartKey: unchecked((ulong)reader.GetInt64(7)),
            ProcessName: reader.IsDBNull(5) ? null : TruncateNullable(reader.GetString(5), MaxImageNameChars),
            Severity: flagged ? TelemetrySignalSeverity.High : TelemetrySignalSeverity.Info,
            TrustLevel: TelemetryTrustLevel.GuestReported,
            Source: (TelemetrySource)reader.GetInt32(9),
            IsHighlighted: flagged);
    }

    private static TimelineEventDto ReadTimelineSignalRow(SqliteDataReader reader)
    {
        var sev = (TelemetrySignalSeverity)reader.GetInt32(4);
        var trust = (TelemetryTrustLevel)reader.GetInt32(5);
        string summary = TruncateNonNull(reader.GetString(6), MaxSignalSummaryChars);
        string? detail = reader.IsDBNull(7) ? null : TruncateNullable(reader.GetString(7), MaxApiSummaryChars);

        return new TimelineEventDto(
            Sequence: reader.GetInt64(0),
            TimestampUtc: ParseUtc(reader.GetString(1)),
            Category: "Signal",
            Action: TruncateNonNull(reader.GetString(2), MaxImageNameChars),
            Target: summary,
            Detail: detail,
            ProcessId: reader.GetInt32(9),
            ProcessStartKey: unchecked((ulong)reader.GetInt64(10)),
            ProcessName: reader.IsDBNull(8) ? null : TruncateNullable(reader.GetString(8), MaxImageNameChars),
            Severity: sev,
            TrustLevel: trust,
            Source: (TelemetrySource)reader.GetInt32(11),
            IsHighlighted: sev >= TelemetrySignalSeverity.Medium);
    }

    private static List<TimelineEventDto> MergeTimelineStreams(
        List<List<TimelineEventDto>> streams,
        int skip,
        int pageSize,
        bool isPrev)
    {
        if (streams.Count == 0)
        {
            return [];
        }

        // O(pageSize log K) K-way heap merge (K <= 5).
        // For descending order (!isPrev), use negated sequence priority (min-heap pops largest sequence).
        // For ascending previous-cursor order (isPrev), pop smallest sequence and reverse at the end.
        var heap = new PriorityQueue<(int StreamIndex, int ItemIndex), long>(streams.Count);
        for (int s = 0; s < streams.Count; s++)
        {
            if (streams[s].Count > 0)
            {
                long seq = streams[s][0].Sequence;
                heap.Enqueue((s, 0), isPrev ? seq : -seq);
            }
        }

        var merged = new List<TimelineEventDto>(pageSize);
        int skipped = 0;
        while (heap.Count > 0 && merged.Count < pageSize)
        {
            (int streamIdx, int itemIdx) = heap.Dequeue();
            List<TimelineEventDto> stream = streams[streamIdx];
            if (skipped < skip)
            {
                skipped++;
            }
            else
            {
                merged.Add(stream[itemIdx]);
            }

            int nextIdx = itemIdx + 1;
            if (nextIdx < stream.Count)
            {
                long nextSeq = stream[nextIdx].Sequence;
                heap.Enqueue((streamIdx, nextIdx), isPrev ? nextSeq : -nextSeq);
            }
        }

        if (isPrev && merged.Count > 1)
        {
            merged.Reverse();
        }

        return merged;
    }

    private static List<TimelineEventDto> ApplyTimelinePayloadBudget(
        List<TimelineEventDto> events,
        int maxPayloadBytes)
    {
        if (events.Count <= 1)
        {
            return events;
        }

        long estimatedBytes = 0;
        for (int i = 0; i < events.Count; i++)
        {
            TimelineEventDto ev = events[i];
            long rowBytes = 256L
                + (ev.Category.Length * 2L)
                + (ev.Action.Length * 2L)
                + (ev.Target.Length * 2L)
                + ((ev.Detail?.Length ?? 0) * 2L)
                + ((ev.ProcessName?.Length ?? 0) * 2L);
            if (i > 0 && estimatedBytes + rowBytes > maxPayloadBytes)
            {
                return events.GetRange(0, i);
            }

            estimatedBytes += rowBytes;
        }

        return events;
    }

    private (DateTimeOffset? StartUtc, DateTimeOffset? EndUtc) QuerySessionTimeBoundsLocked()
    {
        DateTimeOffset maxSane = DateTimeOffset.UtcNow.AddDays(1);
        long minSaneTicks = s_minSaneTimelineUtc.UtcTicks;
        long maxSaneTicks = maxSane.UtcTicks;
        long minSaneEpoch = s_minSaneTimelineUtc.ToUnixTimeSeconds();
        long maxSaneEpoch = maxSane.ToUnixTimeSeconds();
        string minSaneIso = FormatUtc(s_minSaneTimelineUtc);
        string maxSaneIso = FormatUtc(maxSane);

        DateTimeOffset? minUtc = null;
        DateTimeOffset? maxUtc = LastEventUtcSnapshot is DateTimeOffset snapMax && IsSaneTimelineTimestamp(snapMax)
            ? snapMax
            : null;

        // O(1) primary-key min/max from v7 timeline_density_1s when available (already filtered for sane bounds).
        if (HasTimelineDensityTable)
        {
            using SqliteCommand densityBoundsCmd = _readConnection.CreateCommand();
            densityBoundsCmd.CommandText = """
                SELECT MIN(epoch_sec), MAX(epoch_sec)
                FROM timeline_density_1s
                WHERE epoch_sec >= @minSec AND epoch_sec <= @maxSec;
                """;
            densityBoundsCmd.Parameters.AddWithValue("@minSec", minSaneEpoch);
            densityBoundsCmd.Parameters.AddWithValue("@maxSec", maxSaneEpoch);
            using SqliteDataReader reader = densityBoundsCmd.ExecuteReader();
            if (reader.Read())
            {
                if (!reader.IsDBNull(0))
                {
                    DateTimeOffset dMin = DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(0));
                    if (!minUtc.HasValue || dMin < minUtc.Value)
                    {
                        minUtc = dMin;
                    }
                }

                if (!reader.IsDBNull(1))
                {
                    DateTimeOffset dMax = DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(1));
                    if (!maxUtc.HasValue || dMax > maxUtc.Value)
                    {
                        maxUtc = dMax;
                    }
                }
            }
        }

        using (SqliteCommand minProcCmd = _readConnection.CreateCommand())
        {
            minProcCmd.CommandText = """
                SELECT COALESCE(MIN(started_at_ticks), 0), COALESCE(MAX(started_at_ticks), 0)
                FROM processes
                WHERE started_at_ticks >= @minTicks AND started_at_ticks <= @maxTicks;
                """;
            minProcCmd.Parameters.AddWithValue("@minTicks", minSaneTicks);
            minProcCmd.Parameters.AddWithValue("@maxTicks", maxSaneTicks);
            using SqliteDataReader procReader = minProcCmd.ExecuteReader();
            if (procReader.Read())
            {
                long minProcTicks = procReader.IsDBNull(0) ? 0L : procReader.GetInt64(0);
                long maxProcTicks = procReader.IsDBNull(1) ? 0L : procReader.GetInt64(1);
                if (minProcTicks >= minSaneTicks && minProcTicks <= maxSaneTicks)
                {
                    DateTimeOffset pMin = FromUtcTicks(minProcTicks);
                    if (!minUtc.HasValue || pMin < minUtc.Value)
                    {
                        minUtc = pMin;
                    }
                }

                if (maxProcTicks >= minSaneTicks && maxProcTicks <= maxSaneTicks)
                {
                    DateTimeOffset pMax = FromUtcTicks(maxProcTicks);
                    if (!maxUtc.HasValue || pMax > maxUtc.Value)
                    {
                        maxUtc = pMax;
                    }
                }
            }
        }

        // For legacy v6 DBs (no timeline_density_1s) or when either bound is still missing, query sane-bounded
        // MIN/MAX per raw table so bogus 1601 or 2099 outlier rows never collapse or blind the session bounds.
        if (!HasTimelineDensityTable || !minUtc.HasValue || !maxUtc.HasValue)
        {
            string[] tables =
            [
                "file_events",
                "registry_events",
                "network_events",
                "api_events",
                "security_signals",
            ];

            for (int i = 0; i < tables.Length; i++)
            {
                using SqliteCommand cmd = _readConnection.CreateCommand();
                cmd.CommandText = $"""
                    SELECT MIN(timestamp_utc), MAX(timestamp_utc)
                    FROM {tables[i]}
                    WHERE timestamp_utc >= @minIso AND timestamp_utc <= @maxIso;
                    """;
                cmd.Parameters.AddWithValue("@minIso", minSaneIso);
                cmd.Parameters.AddWithValue("@maxIso", maxSaneIso);
                using SqliteDataReader r = cmd.ExecuteReader();
                if (r.Read())
                {
                    if (!r.IsDBNull(0)
                        && DateTimeOffset.TryParse(r.GetString(0), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset parsedMin)
                        && parsedMin >= s_minSaneTimelineUtc
                        && parsedMin <= maxSane
                        && (!minUtc.HasValue || parsedMin < minUtc.Value))
                    {
                        minUtc = parsedMin;
                    }

                    if (!r.IsDBNull(1)
                        && DateTimeOffset.TryParse(r.GetString(1), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset parsedMax)
                        && parsedMax >= s_minSaneTimelineUtc
                        && parsedMax <= maxSane
                        && (!maxUtc.HasValue || parsedMax > maxUtc.Value))
                    {
                        maxUtc = parsedMax;
                    }
                }
            }
        }

        if (minUtc.HasValue && (!maxUtc.HasValue || maxUtc.Value < minUtc.Value))
        {
            maxUtc = minUtc;
        }
        else if (maxUtc.HasValue && !minUtc.HasValue)
        {
            minUtc = maxUtc;
        }

        return (minUtc, maxUtc);
    }

    private List<TimelineProcessSpanDto> BuildTimelineProcessSpansLocked(
        SandboxTimelineRequest request,
        DateTimeOffset? sessionEndUtc)
    {
        List<CachedProcessTreeNode> cachedNodes = GetOrBuildProcessTreeCacheLocked();
        if (cachedNodes.Count == 0)
        {
            return [];
        }

        var selectedKeys = new List<string>(Math.Min(cachedNodes.Count, MaxTimelineProcessSpans));
        var depthByKey = new Dictionary<string, int>(Math.Min(cachedNodes.Count, MaxTimelineProcessSpans), StringComparer.Ordinal);

        for (int i = 0; i < cachedNodes.Count && selectedKeys.Count < MaxTimelineProcessSpans; i++)
        {
            CachedProcessTreeNode node = cachedNodes[i];
            if (request.ProcessStartKey is > 0 && node.ProcessStartKey != request.ProcessStartKey.Value)
            {
                continue;
            }

            if (request.ProcessId is > 0 && node.ProcessId != request.ProcessId.Value)
            {
                continue;
            }

            selectedKeys.Add(node.InstanceKey);
            depthByKey[node.InstanceKey] = node.Depth;
        }

        if (selectedKeys.Count == 0)
        {
            return [];
        }

        Dictionary<string, TelemetryProcessRecord> procByKey = ReadProcessesByInstanceKeysLocked(selectedKeys);
        Dictionary<string, ProcessSignalRollupRecord> rollupsByKey = LoadProcessSignalRollupsLocked(selectedKeys);

        var spans = new List<TimelineProcessSpanDto>(selectedKeys.Count);
        for (int i = 0; i < selectedKeys.Count; i++)
        {
            string key = selectedKeys[i];
            if (!procByKey.TryGetValue(key, out TelemetryProcessRecord? proc))
            {
                continue;
            }

            DateTimeOffset effectiveEnd = proc.ExitedAtUtc ?? sessionEndUtc ?? proc.StartedAtUtc;
            if (request.WindowStartUtc.HasValue && effectiveEnd < request.WindowStartUtc.Value)
            {
                continue;
            }

            if (request.WindowEndUtc.HasValue && proc.StartedAtUtc > request.WindowEndUtc.Value)
            {
                continue;
            }

            TelemetrySignalSeverity maxSev = TelemetrySignalSeverity.Info;
            int sigCount = 0;
            if (rollupsByKey.TryGetValue(key, out ProcessSignalRollupRecord? rollup))
            {
                maxSev = rollup.MaxSeverity;
                sigCount = rollup.TotalCount;
            }

            spans.Add(new TimelineProcessSpanDto(
                InstanceKey: key,
                ProcessId: proc.ProcessId,
                ParentProcessId: proc.ParentProcessId,
                ProcessStartKey: proc.ProcessStartKey,
                ImageName: proc.ImageName,
                ImagePath: proc.ImagePath,
                StartedAtUtc: proc.StartedAtUtc,
                ExitedAtUtc: proc.ExitedAtUtc,
                IsAlive: proc.IsAlive,
                IsTrackedRoot: proc.IsTrackedRoot,
                Depth: depthByKey.GetValueOrDefault(key, 0),
                MaxSeverity: maxSev,
                SignalCount: sigCount,
                EventCount: sigCount));
        }

        return spans;
    }

    private List<TimelineDensityBucketDto> BuildTimelineDensityBucketsLocked(
        SandboxTimelineRequest request,
        string searchText,
        bool includeFile,
        bool includeRegistry,
        bool includeNetwork,
        bool includeApi,
        bool includeSignal,
        int bucketCount,
        DateTimeOffset? sessionStartUtc,
        DateTimeOffset? sessionEndUtc)
    {
        // Always anchor overview density buckets to the full session span [sessionStartUtc, sessionEndUtc]
        // so zoomed sub-windows never collapse or shift overview minimap coordinates.
        DateTimeOffset? effectiveStart = sessionStartUtc ?? request.WindowStartUtc;
        DateTimeOffset? effectiveEnd = sessionEndUtc ?? request.WindowEndUtc;
        if (!effectiveStart.HasValue || !effectiveEnd.HasValue)
        {
            return [];
        }

        DateTimeOffset startUtc = effectiveStart.Value.ToUniversalTime();
        DateTimeOffset endUtc = effectiveEnd.Value.ToUniversalTime();
        if (endUtc <= startUtc)
        {
            endUtc = startUtc.AddSeconds(1);
        }

        bool hasContentFilter = request.ProcessId is > 0
            || request.ProcessStartKey is > 0
            || (request.MinSeverity.HasValue && request.MinSeverity.Value > TelemetrySignalSeverity.Info)
            || searchText.Length > 0;

        int categoryMask = (includeFile ? 1 : 0)
            | (includeRegistry ? 2 : 0)
            | (includeNetwork ? 4 : 0)
            | (includeApi ? 8 : 0)
            | (includeSignal ? 16 : 0);

        if (!hasContentFilter)
        {
            var cacheKey = new CachedOverviewDensityKey(
                CurrentGlobalSequence,
                Volatile.Read(ref _pruneRevision),
                bucketCount,
                categoryMask,
                startUtc.UtcTicks,
                endUtc.UtcTicks);

            if (_cachedOverviewDensityBuckets is not null && _cachedOverviewDensityKey == cacheKey)
            {
                return _cachedOverviewDensityBuckets;
            }

            if (HasTimelineDensityTable)
            {
                List<TimelineDensityBucketDto> fastBuckets = BuildTimelineDensityFromRollupLocked(
                    includeFile,
                    includeRegistry,
                    includeNetwork,
                    includeApi,
                    includeSignal,
                    bucketCount,
                    startUtc,
                    endUtc);
                _cachedOverviewDensityKey = cacheKey;
                _cachedOverviewDensityBuckets = fastBuckets;
                return fastBuckets;
            }

            // ReadOnly v6 DB fast path: single-pass C# timestamp streaming (zero SQLite julianday() / GROUP BY temp sort)
            // cached by (CurrentGlobalSequence, bucketCount, categoryMask, bounds) so zooms/pans hit memory in <0.1ms.
            List<TimelineDensityBucketDto> legacyBuckets = BuildTimelineDensityLegacyStreamLocked(
                includeFile,
                includeRegistry,
                includeNetwork,
                includeApi,
                includeSignal,
                bucketCount,
                startUtc,
                endUtc);
            _cachedOverviewDensityKey = cacheKey;
            _cachedOverviewDensityBuckets = legacyBuckets;
            return legacyBuckets;
        }

        double startJd = ToSqliteJulianDay(startUtc);
        double spanJd = Math.Max(1e-9, ToSqliteJulianDay(endUtc) - startJd);
        double invSpanJd = 1.0 / spanJd;
        var buckets = new TimelineBucketAccumulator[bucketCount];

        if (includeFile && (!request.MinSeverity.HasValue || request.MinSeverity.Value <= TelemetrySignalSeverity.Info))
        {
            AccumulateTimelineTableBucketsLocked("file_events", "file", request, searchText, startJd, invSpanJd, buckets);
        }

        if (includeRegistry && (!request.MinSeverity.HasValue || request.MinSeverity.Value <= TelemetrySignalSeverity.Medium))
        {
            AccumulateTimelineTableBucketsLocked("registry_events", "registry", request, searchText, startJd, invSpanJd, buckets);
        }

        if (includeNetwork && (!request.MinSeverity.HasValue || request.MinSeverity.Value <= TelemetrySignalSeverity.Medium))
        {
            AccumulateTimelineTableBucketsLocked("network_events", "network", request, searchText, startJd, invSpanJd, buckets);
        }

        if (includeApi && (!request.MinSeverity.HasValue || request.MinSeverity.Value <= TelemetrySignalSeverity.High))
        {
            AccumulateTimelineTableBucketsLocked("api_events", "api", request, searchText, startJd, invSpanJd, buckets);
        }

        if (includeSignal)
        {
            AccumulateTimelineTableBucketsLocked("security_signals", "signal", request, searchText, startJd, invSpanJd, buckets);
        }

        return MaterializeDensityBuckets(buckets, startUtc, endUtc);
    }

    private List<TimelineDensityBucketDto> BuildTimelineDensityFromRollupLocked(
        bool includeFile,
        bool includeRegistry,
        bool includeNetwork,
        bool includeApi,
        bool includeSignal,
        int bucketCount,
        DateTimeOffset startUtc,
        DateTimeOffset endUtc)
    {
        var buckets = new TimelineBucketAccumulator[bucketCount];
        long startSec = startUtc.ToUnixTimeSeconds();
        long endSec = endUtc.ToUnixTimeSeconds();
        double spanSec = Math.Max(1.0, (endUtc - startUtc).TotalSeconds);

        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = """
            SELECT epoch_sec, file_count, registry_count, network_count, api_count, signal_count, max_severity
            FROM timeline_density_1s
            WHERE epoch_sec >= @minSec AND epoch_sec <= @maxSec;
            """;
        cmd.Parameters.AddWithValue("@minSec", startSec - 1);
        cmd.Parameters.AddWithValue("@maxSec", endSec + 1);

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            long sec = reader.GetInt64(0);
            int idx = (int)Math.Clamp((long)Math.Floor(((sec - startSec) / spanSec) * bucketCount), 0L, bucketCount - 1L);
            int f = includeFile ? reader.GetInt32(1) : 0;
            int r = includeRegistry ? reader.GetInt32(2) : 0;
            int n = includeNetwork ? reader.GetInt32(3) : 0;
            int a = includeApi ? reader.GetInt32(4) : 0;
            int s = includeSignal ? reader.GetInt32(5) : 0;
            if ((f | r | n | a | s) == 0)
            {
                continue;
            }

            var sev = (TelemetrySignalSeverity)Math.Clamp(reader.GetInt32(6), 0, 4);
            TimelineBucketAccumulator current = buckets[idx];
            buckets[idx] = new TimelineBucketAccumulator(
                FileCount: current.FileCount + f,
                RegistryCount: current.RegistryCount + r,
                NetworkCount: current.NetworkCount + n,
                ApiCount: current.ApiCount + a,
                SignalCount: current.SignalCount + s,
                MaxSeverity: sev > current.MaxSeverity ? sev : current.MaxSeverity);
        }

        return MaterializeDensityBuckets(buckets, startUtc, endUtc);
    }

    private List<TimelineDensityBucketDto> BuildTimelineDensityLegacyStreamLocked(
        bool includeFile,
        bool includeRegistry,
        bool includeNetwork,
        bool includeApi,
        bool includeSignal,
        int bucketCount,
        DateTimeOffset startUtc,
        DateTimeOffset endUtc)
    {
        var buckets = new TimelineBucketAccumulator[bucketCount];
        long startTicks = startUtc.UtcTicks;
        double invSpanTicks = 1.0 / Math.Max(1.0, (double)(endUtc.UtcTicks - startTicks));

        if (includeFile)
        {
            StreamLegacyDensityTableLocked("SELECT timestamp_utc, 0 FROM file_events;", "file", startTicks, invSpanTicks, buckets);
        }

        if (includeRegistry)
        {
            StreamLegacyDensityTableLocked("SELECT timestamp_utc, CASE WHEN is_persistence <> 0 THEN 2 ELSE 0 END FROM registry_events;", "registry", startTicks, invSpanTicks, buckets);
        }

        if (includeNetwork)
        {
            StreamLegacyDensityTableLocked("SELECT timestamp_utc, CASE WHEN is_blocked <> 0 THEN 2 ELSE 0 END FROM network_events;", "network", startTicks, invSpanTicks, buckets);
        }

        if (includeApi)
        {
            StreamLegacyDensityTableLocked("SELECT timestamp_utc, CASE WHEN caller_trust_tier >= 2 THEN 3 ELSE 0 END FROM api_events;", "api", startTicks, invSpanTicks, buckets);
        }

        if (includeSignal)
        {
            StreamLegacyDensityTableLocked("SELECT timestamp_utc, severity FROM security_signals;", "signal", startTicks, invSpanTicks, buckets);
        }

        return MaterializeDensityBuckets(buckets, startUtc, endUtc);
    }

    private void StreamLegacyDensityTableLocked(
        string sql,
        string kind,
        long startTicks,
        double invSpanTicks,
        TimelineBucketAccumulator[] buckets)
    {
        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = sql;
        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            if (reader.IsDBNull(0))
            {
                continue;
            }

            if (!DateTimeOffset.TryParse(reader.GetString(0), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset ts)
                || !IsSaneTimelineTimestamp(ts))
            {
                continue;
            }

            long rawIdx = (long)Math.Floor((ts.UtcTicks - startTicks) * invSpanTicks * buckets.Length);
            int idx = (int)Math.Clamp(rawIdx, 0L, buckets.Length - 1L);
            var sev = (TelemetrySignalSeverity)Math.Clamp(reader.IsDBNull(1) ? 0 : reader.GetInt32(1), 0, 4);
            TimelineBucketAccumulator current = buckets[idx];
            TelemetrySignalSeverity mergedSev = sev > current.MaxSeverity ? sev : current.MaxSeverity;
            buckets[idx] = kind switch
            {
                "file" => current with { FileCount = current.FileCount + 1, MaxSeverity = mergedSev },
                "registry" => current with { RegistryCount = current.RegistryCount + 1, MaxSeverity = mergedSev },
                "network" => current with { NetworkCount = current.NetworkCount + 1, MaxSeverity = mergedSev },
                "api" => current with { ApiCount = current.ApiCount + 1, MaxSeverity = mergedSev },
                "signal" => current with { SignalCount = current.SignalCount + 1, MaxSeverity = mergedSev },
                _ => current,
            };
        }
    }

    private static List<TimelineDensityBucketDto> MaterializeDensityBuckets(
        TimelineBucketAccumulator[] buckets,
        DateTimeOffset startUtc,
        DateTimeOffset endUtc)
    {
        int bucketCount = buckets.Length;
        double bucketSpanTicks = (double)(endUtc - startUtc).Ticks / bucketCount;
        var result = new List<TimelineDensityBucketDto>(bucketCount);
        for (int i = 0; i < bucketCount; i++)
        {
            TimelineBucketAccumulator acc = buckets[i];
            DateTimeOffset bStart = startUtc.AddTicks((long)Math.Round(i * bucketSpanTicks, MidpointRounding.AwayFromZero));
            DateTimeOffset bEnd = i == bucketCount - 1
                ? endUtc
                : startUtc.AddTicks((long)Math.Round((i + 1) * bucketSpanTicks, MidpointRounding.AwayFromZero));
            int total = acc.FileCount + acc.RegistryCount + acc.NetworkCount + acc.ApiCount + acc.SignalCount;

            result.Add(new TimelineDensityBucketDto(
                BucketIndex: i,
                StartUtc: bStart,
                EndUtc: bEnd,
                TotalCount: total,
                FileCount: acc.FileCount,
                RegistryCount: acc.RegistryCount,
                NetworkCount: acc.NetworkCount,
                ApiCount: acc.ApiCount,
                SignalCount: acc.SignalCount,
                MaxSeverity: acc.MaxSeverity));
        }

        return result;
    }

    private void AccumulateTimelineTableBucketsLocked(
        string tableName,
        string kind,
        SandboxTimelineRequest request,
        string searchText,
        double startJd,
        double invSpanJd,
        TimelineBucketAccumulator[] buckets)
    {
        var parameters = new List<SqliteParameter>(6);
        string whereClause = BuildTimelineTableWhereClause(
            kind,
            request,
            searchText,
            includeCursor: false,
            isPrev: false,
            parameters,
            includeTimeWindow: false);

        string sevExpr = kind switch
        {
            "registry" => "MAX(CASE WHEN is_persistence <> 0 THEN 2 ELSE 0 END)",
            "network" => "MAX(CASE WHEN is_blocked <> 0 THEN 2 ELSE 0 END)",
            "api" => "MAX(CASE WHEN caller_trust_tier >= 2 THEN 3 ELSE 0 END)",
            "signal" => "MAX(severity)",
            _ => "0",
        };

        using SqliteCommand cmd = _readConnection.CreateCommand();
        cmd.CommandText = $"""
            SELECT CAST(((julianday(timestamp_utc) - @startJd) * @invSpanJd * @buckets) AS INTEGER) AS b,
                   COUNT(*),
                   {sevExpr}
            FROM {tableName}
            {whereClause}
            GROUP BY b;
            """;
        AddClonedParameters(cmd, parameters);
        cmd.Parameters.AddWithValue("@startJd", startJd);
        cmd.Parameters.AddWithValue("@invSpanJd", invSpanJd);
        cmd.Parameters.AddWithValue("@buckets", buckets.Length);

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            if (reader.IsDBNull(0))
            {
                continue;
            }

            long rawIdx = reader.GetInt64(0);
            int idx = (int)Math.Clamp(rawIdx, 0L, buckets.Length - 1L);
            int count = (int)Math.Clamp(reader.GetInt64(1), 0L, int.MaxValue);
            var maxSev = (TelemetrySignalSeverity)Math.Clamp(reader.IsDBNull(2) ? 0 : reader.GetInt32(2), 0, 4);

            TimelineBucketAccumulator current = buckets[idx];
            TelemetrySignalSeverity mergedSev = maxSev > current.MaxSeverity ? maxSev : current.MaxSeverity;
            buckets[idx] = kind switch
            {
                "file" => current with { FileCount = current.FileCount + count, MaxSeverity = mergedSev },
                "registry" => current with { RegistryCount = current.RegistryCount + count, MaxSeverity = mergedSev },
                "network" => current with { NetworkCount = current.NetworkCount + count, MaxSeverity = mergedSev },
                "api" => current with { ApiCount = current.ApiCount + count, MaxSeverity = mergedSev },
                "signal" => current with { SignalCount = current.SignalCount + count, MaxSeverity = mergedSev },
                _ => current,
            };
        }
    }

    private static double ToSqliteJulianDay(DateTimeOffset utc)
    {
        // SQLite julianday epoch: Unix epoch 1970-01-01T00:00:00Z == JD 2440587.5.
        const double UnixEpochJulianDay = 2440587.5;
        double unixSeconds = (utc.UtcDateTime - DateTime.UnixEpoch).TotalSeconds;
        return UnixEpochJulianDay + (unixSeconds / 86400.0);
    }

    // ---------- Serialization & Aggregation Helpers ----------

    private static List<DetectionAttckHitDto> AggregateAttckHits(List<DetectionFindingDto> findings)
    {
        if (findings.Count == 0)
        {
            return [];
        }

        var map = new Dictionary<string, AttckAggregationState>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < findings.Count; i++)
        {
            DetectionFindingDto finding = findings[i];
            if (finding.Severity <= TelemetrySignalSeverity.Info
                || finding.AttckIds is null
                || finding.AttckIds.Count == 0)
            {
                continue;
            }

            for (int a = 0; a < finding.AttckIds.Count; a++)
            {
                string rawId = finding.AttckIds[a];
                if (string.IsNullOrWhiteSpace(rawId))
                {
                    continue;
                }

                string techId = rawId.Trim().ToUpperInvariant();
                if (!map.TryGetValue(techId, out AttckAggregationState state))
                {
                    state = new AttckAggregationState(finding.Severity, [finding.FindingId]);
                }
                else
                {
                    TelemetrySignalSeverity nextSev = finding.Severity > state.MaxSeverity
                        ? finding.Severity
                        : state.MaxSeverity;
                    if (!state.FindingIds.Contains(finding.FindingId, StringComparer.Ordinal))
                    {
                        state.FindingIds.Add(finding.FindingId);
                    }

                    state = state with { MaxSeverity = nextSev };
                }

                map[techId] = state;
            }
        }

        if (map.Count == 0)
        {
            return [];
        }

        var hits = new List<DetectionAttckHitDto>(map.Count);
        foreach (KeyValuePair<string, AttckAggregationState> entry in map)
        {
            hits.Add(new DetectionAttckHitDto(
                TechniqueId: entry.Key,
                Tactic: Sandvisor.Matcher.OpenRules.RuleCatalogMetadata.ResolveAttackTactic(entry.Key),
                MaxSeverity: entry.Value.MaxSeverity,
                FindingCount: entry.Value.FindingIds.Count,
                FindingIds: entry.Value.FindingIds));
        }

        hits.Sort(static (left, right) =>
        {
            int sevCmp = right.MaxSeverity.CompareTo(left.MaxSeverity);
            if (sevCmp != 0)
            {
                return sevCmp;
            }

            int countCmp = right.FindingCount.CompareTo(left.FindingCount);
            return countCmp != 0 ? countCmp : string.Compare(left.TechniqueId, right.TechniqueId, StringComparison.Ordinal);
        });

        return hits;
    }

    private static List<DetectionRadarAxisDto> NormalizeRadarAxes(
        IReadOnlyList<string> canonicalKeys,
        IReadOnlyList<DetectionRadarAxisDto>? storedAxes)
    {
        var byKey = new Dictionary<string, DetectionRadarAxisDto>(StringComparer.OrdinalIgnoreCase);
        if (storedAxes is not null)
        {
            for (int i = 0; i < storedAxes.Count; i++)
            {
                DetectionRadarAxisDto axis = storedAxes[i];
                if (!string.IsNullOrWhiteSpace(axis.AxisKey))
                {
                    byKey[axis.AxisKey.Trim()] = axis;
                }
            }
        }

        var normalized = new List<DetectionRadarAxisDto>(canonicalKeys.Count);
        for (int i = 0; i < canonicalKeys.Count; i++)
        {
            string key = canonicalKeys[i];
            if (byKey.TryGetValue(key, out DetectionRadarAxisDto? existing))
            {
                normalized.Add(existing with { AxisKey = key, Score = Math.Clamp(existing.Score, 0, 100) });
            }
            else
            {
                normalized.Add(new DetectionRadarAxisDto(key, Score: 0, IsStrongFloorActive: false));
            }
        }

        return normalized;
    }

    private static IReadOnlyList<DetectionRadarAxisDto>? TryDeserializeRadarAxes(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize(json, DetectionJsonContext.Default.IReadOnlyListDetectionRadarAxisDto);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static IReadOnlyList<DetectionSliceDriverDto>? TryDeserializeSliceDrivers(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize(json, DetectionJsonContext.Default.IReadOnlyListDetectionSliceDriverDto);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static Dictionary<string, int>? TryDeserializeStringIntMap(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize(json, DetectionJsonContext.Default.DictionaryStringInt32);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static IReadOnlyList<string>? TryDeserializeStringList(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize(json, DetectionJsonContext.Default.IReadOnlyListString);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string? SerializeFindingEvidence(bool isStrong, IReadOnlyList<string>? summaries)
    {
        if (!isStrong && (summaries is null || summaries.Count == 0))
        {
            return null;
        }

        if (!isStrong && summaries is { Count: > 0 })
        {
            return JsonSerializer.Serialize(summaries, DetectionJsonContext.Default.IReadOnlyListString);
        }

        var envelope = new StoredFindingEvidenceEnvelope(
            IsStrong: isStrong,
            Summaries: summaries is { Count: > 0 } ? [.. summaries] : null);
        return JsonSerializer.Serialize(envelope, ServiceDetectionStorageJsonContext.Default.StoredFindingEvidenceEnvelope);
    }

    private static (bool IsStrong, IReadOnlyList<string>? Summaries) TryDeserializeFindingEvidence(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return (false, null);
        }

        string trimmed = json.TrimStart();
        try
        {
            if (trimmed.StartsWith('['))
            {
                return (false, JsonSerializer.Deserialize(trimmed, DetectionJsonContext.Default.IReadOnlyListString));
            }

            StoredFindingEvidenceEnvelope? envelope = JsonSerializer.Deserialize(
                trimmed,
                ServiceDetectionStorageJsonContext.Default.StoredFindingEvidenceEnvelope);
            return envelope is not null
                ? (envelope.IsStrong, envelope.Summaries)
                : (false, null);
        }
        catch (JsonException)
        {
            return (false, null);
        }
    }

    private static DetectionReportKpiDto? TryDeserializeReportKpi(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize(json, DetectionJsonContext.Default.DetectionReportKpiDto);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static (
        DetectionReportKind ReportKind,
        string ExecutiveSummary,
        IReadOnlyList<DetectionReportSectionDto> Sections,
        IReadOnlyList<string> SummaryParagraphs,
        IReadOnlyList<string>? RecommendedActions)
        DeserializeReportBody(string? json, bool isInterim, bool isForensicHold)
    {
        DetectionReportKind defaultKind = isInterim
            ? DetectionReportKind.InterimSnapshot
            : (isForensicHold ? DetectionReportKind.ForensicHoldFinal : DetectionReportKind.Final);

        if (string.IsNullOrWhiteSpace(json))
        {
            return (defaultKind, string.Empty, [], [], null);
        }

        string trimmed = json.TrimStart();
        try
        {
            if (trimmed.StartsWith('['))
            {
                IReadOnlyList<string> paragraphs = JsonSerializer.Deserialize(trimmed, DetectionJsonContext.Default.IReadOnlyListString) ?? [];
                string execSummary = paragraphs.Count > 0 ? paragraphs[0] : string.Empty;
                return (defaultKind, execSummary, [], paragraphs, null);
            }

            StoredReportBodyEnvelope? envelope = JsonSerializer.Deserialize(
                trimmed,
                ServiceDetectionStorageJsonContext.Default.StoredReportBodyEnvelope);
            if (envelope is not null)
            {
                IReadOnlyList<string> paragraphs = envelope.SummaryParagraphs is { Count: > 0 }
                    ? envelope.SummaryParagraphs
                    : (!string.IsNullOrWhiteSpace(envelope.ExecutiveSummary) ? [envelope.ExecutiveSummary] : []);
                return (
                    envelope.ReportKind,
                    envelope.ExecutiveSummary ?? string.Empty,
                    envelope.Sections is { Count: > 0 } ? envelope.Sections : [],
                    paragraphs,
                    envelope.RecommendedActions);
            }
        }
        catch (JsonException)
        {
        }

        return (defaultKind, string.Empty, [], [], null);
    }

    private static byte[]? ReadRawBlobBytes(SqliteDataReader reader, int ordinal, int maxBytes)
    {
        long length = reader.GetBytes(ordinal, 0, null, 0, 0);
        if (length <= 0 || length > maxBytes)
        {
            return null;
        }

        byte[] buffer = new byte[length];
        _ = reader.GetBytes(ordinal, 0, buffer, 0, buffer.Length);
        return buffer;
    }
}
