using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Service.Diagnostics;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxTelemetryCoordinator
{
    private const string ReportsDirectoryName = "reports";
    private const int MaxDeleteTelemetryBatchCount = 256;
    private const int MaxExportReportBatchCount = 64;

    private sealed record CachedArchivedOverview(
        long DbLastWriteUtcTicks,
        long DbLengthBytes,
        long MemoryCapturesBytes,
        string? OwnerSid,
        bool IsForensicHold,
        TelemetrySandboxOverviewItem Item);

    private readonly ConcurrentDictionary<string, CachedArchivedOverview> _archivedOverviewCache =
        new(StringComparer.OrdinalIgnoreCase);

    private int _maxRetainedEphemeralCount = SandvisorSettingsBounds.DefaultMaxRetainedEphemeralTelemetryCount;

    public void SetMaxRetainedEphemeralTelemetryCount(int count, bool enforceQuota = true)
    {
        int resolved = count < SandvisorSettingsBounds.UnlimitedRetainedEphemeralTelemetryCount
            ? SandvisorSettingsBounds.DefaultMaxRetainedEphemeralTelemetryCount
            : count == SandvisorSettingsBounds.UnlimitedRetainedEphemeralTelemetryCount
                ? SandvisorSettingsBounds.UnlimitedRetainedEphemeralTelemetryCount
                : Math.Clamp(count, 0, SandvisorSettingsBounds.MaxRetainedEphemeralTelemetryCountLimit);

        Volatile.Write(ref _maxRetainedEphemeralCount, resolved);
        if (enforceQuota && Volatile.Read(ref _disposed) == 0)
        {
            EnforceEphemeralRetentionQuota();
        }
    }

    public void ArchiveSandboxTelemetry(TelemetryArchiveMetadata metadata) =>
        ArchiveSandboxTelemetry(metadata, enforceQuota: true);

    public void ArchiveSandboxTelemetry(TelemetryArchiveMetadata metadata, bool enforceQuota)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        if (string.IsNullOrWhiteSpace(metadata.SandboxId) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string trimmedId = metadata.SandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return;
        }

        int maxRetained = Volatile.Read(ref _maxRetainedEphemeralCount);
        if (metadata.LifecycleMode == LifecycleMode.Ephemeral
            && maxRetained == 0
            && !metadata.IsForensicHold)
        {
            DeleteSandboxTelemetry(trimmedId);
            return;
        }

        // Enforce strict global lock ordering: NEVER acquire _ingestLock while holding slot.SyncRoot.
        // Flush coalesced host telemetry, finalize any live detection session (for retained ephemeral
        // sandboxes), and tear down detection runtime timers/pipelines BEFORE archiving and closing SQLite.
        FlushHostFeedSynchronously(trimmedId);

        StopDetectionFinalizationPlan? stopPlan = null;
        if (!metadata.IsForensicHold && _pipelines.ContainsKey(trimmedId))
        {
            lock (GetIngestLock(trimmedId))
            {
                _ = TryExecuteWithDatabase(
                    trimmedId,
                    fallbackName: metadata.SandboxName,
                    createIfMissing: false,
                    preOpenGuard: null,
                    db =>
                    {
                        if (!db.HasAnyRecordedTelemetry())
                        {
                            return false;
                        }

                        _ = db.MarkRunningProcessesExited(metadata.ArchivedAtUtc.ToUniversalTime());
                        stopPlan = FinalizeDetectionOnPersistentStopLocked(db, trimmedId, deferFinalReport: false);
                        return true;
                    },
                    out _,
                    ownerSid: metadata.OwnerSid);
            }
        }

        ClearDetectionRuntimeState(trimmedId);
        ClearPreVerifiedLaunchSignatures(trimmedId);

        bool archived = false;
        while (true)
        {
            SandboxDbSlot? slot;
            bool missingDbWithoutSlot = false;
            lock (_dbMapLock)
            {
                if (Volatile.Read(ref _disposed) != 0)
                {
                    return;
                }

                if (!_dbSlots.TryGetValue(trimmedId, out slot))
                {
                    string dbPath = SandboxTelemetryDatabase.GetDatabasePath(_configStore.DataRootPath, trimmedId);
                    if (!File.Exists(dbPath))
                    {
                        missingDbWithoutSlot = true;
                    }
                    else
                    {
                        slot = new SandboxDbSlot();
                        _dbSlots[trimmedId] = slot;
                    }
                }
            }

            if (missingDbWithoutSlot)
            {
                _pollGates.TryRemove(trimmedId, out _);
                _pollCursors.TryRemove(trimmedId, out _);
                ClearMemoryArtifactState(trimmedId);
                TryDeleteSandboxMemoryCapturesDirectory(trimmedId);
                _archivedOverviewCache.TryRemove(trimmedId, out _);
                return;
            }

            lock (slot!.SyncRoot)
            {
                WaitForClosingClearedLocked(slot);
                if (slot.IsRetired)
                {
                    continue;
                }

                if (Volatile.Read(ref _disposed) != 0)
                {
                    return;
                }

                slot.IsClosing = true;
                try
                {
                    WaitForActiveUsersDrainedLocked(slot);

                    string dbPath = SandboxTelemetryDatabase.GetDatabasePath(_configStore.DataRootPath, trimmedId);
                    bool quarantined = false;
                    if (slot.Database is not null && slot.Database.IsReadOnly)
                    {
                        slot.Database.Dispose();
                        slot.Database = null;
                    }

                    if (slot.Database is null)
                    {
                        if (!File.Exists(dbPath))
                        {
                            RetireEmptySlotLocked(trimmedId, slot);
                            _pollGates.TryRemove(trimmedId, out _);
                            _pollCursors.TryRemove(trimmedId, out _);
                            ClearMemoryArtifactState(trimmedId);
                            if (!metadata.IsForensicHold && !SandboxTelemetryDatabase.HasQuarantinedDatabaseFiles(dbPath))
                            {
                                TryDeleteSandboxMemoryCapturesDirectory(trimmedId);
                            }

                            _archivedOverviewCache.TryRemove(trimmedId, out _);
                            return;
                        }

                        slot.Database = OpenOrRecoverDatabaseLocked(trimmedId, metadata.SandboxName, dbPath, metadata.OwnerSid, out quarantined);
                    }

                    bool hasAnyData = false;
                    try
                    {
                        hasAnyData = slot.Database.HasAnyRecordedTelemetry();
                        if (hasAnyData || metadata.IsForensicHold)
                        {
                            slot.Database.MarkArchived(metadata);
                            slot.Database.CheckpointAndShrinkMemory();
                            archived = true;
                        }
                    }
                    catch (SqliteException ex) when (SqliteDatabaseSupport.IsCorruptionError(ex))
                    {
                        quarantined = true;
                        string corruptPath = slot.Database.DbPath;
                        string? knownOwnerSid = metadata.OwnerSid ?? slot.Database.OwnerSid;
                        slot.Database.Dispose();
                        slot.Database = null;

                        string quarantinedPath = SqliteDatabaseSupport.QuarantineDatabaseFiles(corruptPath);
                        RecordTelemetryDatabaseQuarantined(trimmedId, metadata.SandboxName, corruptPath, quarantinedPath, ex, knownOwnerSid);
                    }

                    if (slot.Database is not null)
                    {
                        slot.Database.Dispose();
                        slot.Database = null;
                    }

                    if (!archived)
                    {
                        bool preserveQuarantine = quarantined || SandboxTelemetryDatabase.HasQuarantinedDatabaseFiles(dbPath);
                        if (preserveQuarantine)
                        {
                            // Preserve freshly quarantined .corrupt-* forensic files and any host memcaptures.
                            SandboxTelemetryDatabase.DeleteActiveDatabaseFilesOnly(dbPath);
                        }
                        else
                        {
                            SandboxTelemetryDatabase.DeleteDatabaseFiles(dbPath);
                            if (!metadata.IsForensicHold)
                            {
                                TryDeleteSandboxMemoryCapturesDirectory(trimmedId);
                            }
                        }
                    }

                    RetireEmptySlotLocked(trimmedId, slot);
                }
                finally
                {
                    slot.IsClosing = false;
                    Monitor.PulseAll(slot.SyncRoot);
                }

                _pollGates.TryRemove(trimmedId, out _);
                _pollCursors.TryRemove(trimmedId, out _);
                ClearMemoryArtifactState(trimmedId);
                _archivedOverviewCache.TryRemove(trimmedId, out _);
                break;
            }
        }

        if (archived && enforceQuota && metadata.LifecycleMode == LifecycleMode.Ephemeral)
        {
            EnforceEphemeralRetentionQuota();
        }

        if (archived
            && stopPlan is not null
            && (stopPlan.FinalDecisionPlan is not null || stopPlan.GenerateFinalReport)
            && TryGetDetectionToken(out CancellationToken detectionToken))
        {
            StopDetectionFinalizationPlan capturedPlan = stopPlan;
            _ = Task.Run(
                async () =>
                {
                    if (capturedPlan.FinalDecisionPlan is not null && capturedPlan.Pipeline is not null)
                    {
                        await ExecuteReservedFinalDecisionAndBackfillAsync(
                            trimmedId,
                            capturedPlan.SandboxName,
                            capturedPlan.OwnerSid,
                            capturedPlan.Pipeline,
                            capturedPlan.FinalDecisionPlan,
                            detectionToken).ConfigureAwait(false);
                    }

                    if (capturedPlan.GenerateFinalReport)
                    {
                        await TryGenerateLifecycleReportBestEffortAsync(
                            trimmedId,
                            capturedPlan.SandboxName,
                            capturedPlan.OwnerSid,
                            DetectionReportKind.Final,
                            detectionToken).ConfigureAwait(false);
                    }

                    _archivedOverviewCache.TryRemove(trimmedId, out _);
                },
                CancellationToken.None);
        }
    }

    public void ReconcileUnclosedEphemeralDatabasesOnStartup()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string telemetryDir = Path.Combine(Path.GetFullPath(_configStore.DataRootPath), "telemetry");
        if (!Directory.Exists(telemetryDir))
        {
            return;
        }

        try
        {
            foreach (string dbPath in Directory.EnumerateFiles(telemetryDir, "eph-*.db", SearchOption.TopDirectoryOnly))
            {
                string sandboxId = Path.GetFileNameWithoutExtension(dbPath);
                if (!ResourceIdValidator.IsValidId(sandboxId) || _runtime.IsRunning(sandboxId))
                {
                    continue;
                }

                try
                {
                    bool needsArchive = false;
                    string? storedName = null;
                    string? storedOwner = null;
                    string? storedTemplate = null;
                    string? storedLaunchPath = null;
                    bool storedLaunchIsDir = false;
                    DateTimeOffset? storedStartedAt = null;
                    bool storedMonitoring = true;
                    bool storedForensicHold = false;
                    bool hasAnyData = false;

                    if (TryExecuteWithDatabase(
                        sandboxId,
                        fallbackName: null,
                        createIfMissing: false,
                        preOpenGuard: null,
                        db =>
                        {
                            needsArchive = !db.IsArchived;
                            storedName = db.SandboxName;
                            storedOwner = db.OwnerSid;
                            storedTemplate = db.TemplateName;
                            storedLaunchPath = db.LaunchTargetPath;
                            storedLaunchIsDir = db.LaunchTargetIsDirectory;
                            storedStartedAt = db.StartedAtUtc;
                            storedMonitoring = db.IsMonitoringEnabledMeta;
                            storedForensicHold = db.IsForensicHold;
                            hasAnyData = db.HasAnyRecordedTelemetry();
                            return true;
                        },
                        out _,
                        releaseIfIdleAfter: true,
                        requireWrite: false))
                    {
                        if (!hasAnyData && !storedForensicHold)
                        {
                            if (SandboxTelemetryDatabase.HasQuarantinedDatabaseFiles(dbPath))
                            {
                                SandboxTelemetryDatabase.DeleteActiveDatabaseFilesOnly(dbPath);
                            }
                            else
                            {
                                DeleteSandboxTelemetry(sandboxId);
                            }
                        }
                        else if (needsArchive)
                        {
                            DateTime lastWriteUtc = File.GetLastWriteTimeUtc(dbPath);
                            ArchiveSandboxTelemetry(new TelemetryArchiveMetadata(
                                SandboxId: sandboxId,
                                SandboxName: storedName ?? sandboxId,
                                LifecycleMode: LifecycleMode.Ephemeral,
                                OwnerSid: storedOwner,
                                TemplateName: storedTemplate,
                                LaunchTargetPath: storedLaunchPath,
                                LaunchTargetIsDirectory: storedLaunchIsDir,
                                StartedAtUtc: storedStartedAt,
                                ArchivedAtUtc: new DateTimeOffset(DateTime.SpecifyKind(lastWriteUtc, DateTimeKind.Utc)),
                                IsMonitoringEnabled: storedMonitoring,
                                IsForensicHold: storedForensicHold),
                                enforceQuota: false);
                        }
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SqliteException or InvalidOperationException)
                {
                    // Best-effort crash-recovery reconciliation.
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }

        EnforceEphemeralRetentionQuota();
    }

    internal void EnforceEphemeralRetentionQuota()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        int maxRetained = Volatile.Read(ref _maxRetainedEphemeralCount);
        if (maxRetained == SandvisorSettingsBounds.UnlimitedRetainedEphemeralTelemetryCount)
        {
            return;
        }

        string telemetryDir = Path.Combine(Path.GetFullPath(_configStore.DataRootPath), "telemetry");
        if (!Directory.Exists(telemetryDir))
        {
            return;
        }

        int effectiveLimit = Math.Max(0, maxRetained);
        var candidateFiles = new List<(string SandboxId, string DbPath)>();
        try
        {
            foreach (string dbPath in Directory.EnumerateFiles(telemetryDir, "eph-*.db", SearchOption.TopDirectoryOnly))
            {
                string sandboxId = Path.GetFileNameWithoutExtension(dbPath);
                if (!ResourceIdValidator.IsValidId(sandboxId) || _runtime.IsRunning(sandboxId))
                {
                    continue;
                }

                candidateFiles.Add((sandboxId, dbPath));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return;
        }

        // Fast-path: total non-running ephemeral DB files are already within quota — avoid opening any SQLite DB.
        if (candidateFiles.Count <= effectiveLimit)
        {
            return;
        }

        var ephemeralCandidates = new List<(string SandboxId, DateTimeOffset SortTimestamp)>(candidateFiles.Count);
        for (int i = 0; i < candidateFiles.Count; i++)
        {
            (string sandboxId, string dbPath) = candidateFiles[i];
            CachedArchivedOverview? cached = TryReadArchivedOverviewEntry(sandboxId, dbPath);
            if (cached is null)
            {
                continue;
            }

            if (cached.IsForensicHold || cached.Item.LifecycleMode != LifecycleMode.Ephemeral)
            {
                continue;
            }

            DateTimeOffset ts = cached.Item.ArchivedAtUtc
                ?? cached.Item.LastEventUtc
                ?? new DateTimeOffset(DateTime.SpecifyKind(new DateTime(cached.DbLastWriteUtcTicks), DateTimeKind.Utc));
            ephemeralCandidates.Add((sandboxId, ts));
        }

        if (ephemeralCandidates.Count <= effectiveLimit)
        {
            return;
        }

        ephemeralCandidates.Sort(static (a, b) => a.SortTimestamp.CompareTo(b.SortTimestamp));
        int toEvict = ephemeralCandidates.Count - effectiveLimit;
        for (int i = 0; i < toEvict; i++)
        {
            string victimId = ephemeralCandidates[i].SandboxId;
            if (!_runtime.IsRunning(victimId))
            {
                DeleteSandboxTelemetry(victimId);
            }
        }
    }

    public async Task<IpcResponse> HandleDeleteSandboxTelemetryAsync(
        string requestId,
        DeleteTelemetryRequest? deleteRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (deleteRequest?.SandboxIds is null || deleteRequest.SandboxIds.Count == 0)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        var uniqueIds = new List<string>(Math.Min(deleteRequest.SandboxIds.Count, MaxDeleteTelemetryBatchCount));
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < deleteRequest.SandboxIds.Count; i++)
        {
            string? raw = deleteRequest.SandboxIds[i];
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            string trimmed = raw.Trim();
            if (!ResourceIdValidator.IsValidId(trimmed))
            {
                return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmed);
            }

            if (seen.Add(trimmed))
            {
                uniqueIds.Add(trimmed);
                if (uniqueIds.Count > MaxDeleteTelemetryBatchCount)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Get("ServiceErr.InvalidArgument"),
                        ErrorCode: IpcErrorCodes.InvalidArgument);
                }
            }
        }

        if (uniqueIds.Count == 0)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        SandvisorStateDocument initialState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);

        // Pre-flight authorization check across the entire batch before mutating any record.
        for (int i = 0; i < uniqueIds.Count; i++)
        {
            string id = uniqueIds[i];
            if (_runtime.TryGetRunningSession(id, out ActiveSandboxSession? runningSession)
                && runningSession is not null)
            {
                if (!IsAuthorizedForSession(caller, runningSession))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }

                if (uniqueIds.Count == 1)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxRunningStopFirst", runningSession.Name),
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
                }

                continue;
            }

            SandboxProfile? profile = ServiceRequestHelpers.FindSandbox(initialState, id);
            if (profile is not null)
            {
                if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }
            }
            else if (TryGetDatabaseOwnerSid(id, out string? dbOwnerSid))
            {
                if (!IsAuthorizedForSandbox(caller, dbOwnerSid))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }
            }
            else if (Directory.Exists(GetSandboxMemoryCapturesDirectoryPath(id)))
            {
                if (!IsAuthorizedForSandbox(caller, ownerSid: null))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }
            }
            else if (uniqueIds.Count == 1)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", id),
                    ErrorCode: IpcErrorCodes.NotFound);
            }
        }

        var deletedIds = new List<string>();
        var clearedIds = new List<string>();
        var skippedIds = new List<string>();
        long totalFreedBytes = 0;

        for (int i = 0; i < uniqueIds.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string id = uniqueIds[i];

            using IDisposable sandboxLock = await _runtime.AcquireSandboxLockAsync(id, cancellationToken)
                .ConfigureAwait(false);
            if (_runtime.TryGetRunningSession(id, out ActiveSandboxSession? runningSession)
                && runningSession is not null)
            {
                if (!IsAuthorizedForSession(caller, runningSession))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }

                if (uniqueIds.Count == 1)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxRunningStopFirst", runningSession.Name),
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
                }

                skippedIds.Add(id);
                continue;
            }

            SandboxProfile? profile = await _configStore.GetSandboxAsync(id, cancellationToken).ConfigureAwait(false);
            if (profile is not null && !IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            if (profile is null)
            {
                if (TryGetDatabaseOwnerSid(id, out string? dbOwnerSid))
                {
                    if (!IsAuthorizedForSandbox(caller, dbOwnerSid))
                    {
                        return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                    }
                }
                else if (Directory.Exists(GetSandboxMemoryCapturesDirectoryPath(id))
                    && !IsAuthorizedForSandbox(caller, ownerSid: null))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }
            }

            string dbPath = SandboxTelemetryDatabase.GetDatabasePath(_configStore.DataRootPath, id);
            bool hasTelemetryFiles = File.Exists(dbPath)
                || Directory.Exists(GetSandboxMemoryCapturesDirectoryPath(id));
            if (!hasTelemetryFiles && profile is null)
            {
                skippedIds.Add(id);
                continue;
            }

            long bytesBefore = MeasureSandboxTelemetryBytes(id);
            DeleteSandboxTelemetry(id);
            totalFreedBytes += bytesBefore;

            if (profile is not null)
            {
                clearedIds.Add(id);
            }
            else
            {
                deletedIds.Add(id);
            }
        }

        int mutatedCount = deletedIds.Count + clearedIds.Count;
        if (mutatedCount > 0)
        {
            _activityLog?.Record(
                ActivityCategory.Sandbox,
                ActivitySeverity.Info,
                SandvisorLocalizer.Format("Activity.TelemetryHistoryDeleted", mutatedCount),
                HostEnvironmentService.FormatByteSize(totalFreedBytes),
                mutatedCount == 1 ? (deletedIds.Count == 1 ? deletedIds[0] : clearedIds[0]) : null,
                titleKey: "Activity.TelemetryHistoryDeleted",
                titleArgs: [mutatedCount.ToString(CultureInfo.InvariantCulture)],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"deleted={deletedIds.Count}\ncleared={clearedIds.Count}\nskipped={skippedIds.Count}\nfreedBytes={totalFreedBytes}"),
                ownerSid: caller.Sid);
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            DeleteTelemetryResult: new DeleteTelemetryResult(
                DeletedSandboxIds: deletedIds,
                ClearedSandboxIds: clearedIds,
                SkippedSandboxIds: skippedIds,
                FreedBytes: totalFreedBytes));
    }

    public async Task<IpcResponse> HandleRenameSandboxTelemetryAsync(
        string requestId,
        RenameTelemetryRequest? renameRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (renameRequest is null || string.IsNullOrWhiteSpace(renameRequest.SandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string trimmedId = renameRequest.SandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedId);
        }

        if (!ResourceNameValidator.TryNormalize(renameRequest.Name, out string normalizedName))
        {
            return ServiceRequestHelpers.InvalidResourceNameResponse(requestId);
        }

        using IDisposable sandboxLock = await _runtime.AcquireSandboxLockAsync(trimmedId, cancellationToken)
            .ConfigureAwait(false);
        if (_runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
            && runningSession is not null)
        {
            if (!IsAuthorizedForSession(caller, runningSession))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxRunningStopFirst", runningSession.Name),
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        SandboxProfile? profile = await _configStore.GetSandboxAsync(trimmedId, cancellationToken).ConfigureAwait(false);
        if (profile is not null)
        {
            if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.RenameTelemetryArchivedOnly"),
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        if (!TryGetDatabaseOwnerSid(trimmedId, out string? dbOwnerSid))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                ErrorCode: IpcErrorCodes.NotFound);
        }

        if (!IsAuthorizedForSandbox(caller, dbOwnerSid))
        {
            return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
        }

        bool renamed = TryExecuteWithDatabase(
            trimmedId,
            normalizedName,
            createIfMissing: false,
            preOpenGuard: null,
            db =>
            {
                db.UpdateSandboxName(normalizedName);
                return true;
            },
            out _);

        if (!renamed)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                ErrorCode: IpcErrorCodes.NotFound);
        }

        _archivedOverviewCache.TryRemove(trimmedId, out _);
        return new IpcResponse(RequestId: requestId, Success: true);
    }

    public async Task<IpcResponse> HandleExportBehaviorReportAsync(
        string requestId,
        ExportBehaviorReportRequest? exportRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (exportRequest?.SandboxIds is null || exportRequest.SandboxIds.Count == 0)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        var uniqueIds = new List<string>(Math.Min(exportRequest.SandboxIds.Count, MaxExportReportBatchCount));
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < exportRequest.SandboxIds.Count; i++)
        {
            string? raw = exportRequest.SandboxIds[i];
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            string trimmed = raw.Trim();
            if (!ResourceIdValidator.IsValidId(trimmed))
            {
                return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmed);
            }

            if (seen.Add(trimmed))
            {
                uniqueIds.Add(trimmed);
                if (uniqueIds.Count > MaxExportReportBatchCount)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Get("ServiceErr.InvalidArgument"),
                        ErrorCode: IpcErrorCodes.InvalidArgument);
                }
            }
        }

        if (uniqueIds.Count == 0)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string requestedFormat = string.IsNullOrWhiteSpace(exportRequest.Format)
            ? (uniqueIds.Count == 1 ? "html" : "zip")
            : exportRequest.Format.Trim().ToLowerInvariant();
        if (uniqueIds.Count > 1)
        {
            requestedFormat = "zip";
        }
        else if (requestedFormat is not ("html" or "json" or "zip"))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.InvalidArgument"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        var templateNamesById = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < state.Templates.Count; i++)
        {
            templateNamesById[state.Templates[i].Id] = state.Templates[i].Name;
        }

        var reports = new List<BehaviorReportDocument>(uniqueIds.Count);

        for (int i = 0; i < uniqueIds.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string id = uniqueIds[i];

            bool isRunning = _runtime.TryGetRunningSession(id, out ActiveSandboxSession? runningSession)
                && runningSession is not null;
            SandboxProfile? profile = ServiceRequestHelpers.FindSandbox(state, id);

            if (isRunning)
            {
                if (!IsAuthorizedForSession(caller, runningSession!))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }

                if (runningSession!.IsTelemetryEnabled && !_activeStreamSandboxIds.ContainsKey(id))
                {
                    await PollRunningSessionAsync(runningSession, cancellationToken).ConfigureAwait(false);
                }
            }
            else if (profile is not null)
            {
                if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }
            }
            else if (TryGetDatabaseOwnerSid(id, out string? dbOwnerSid))
            {
                if (!IsAuthorizedForSandbox(caller, dbOwnerSid))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }
            }
            else
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", id),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            FlushHostFeedIfPending(id);

            bool hasDiskBacking = isRunning
                || (!string.IsNullOrWhiteSpace(profile?.ActiveVhdxPath) && File.Exists(profile.ActiveVhdxPath));
            bool isArchived = !isRunning && profile is null;
            string? knownName = runningSession?.Name ?? profile?.Name;
            LifecycleMode? lifecycleMode = runningSession?.LifecycleMode ?? profile?.LifecycleMode;
            string? templateId = runningSession?.TemplateId ?? profile?.TemplateId;
            string? templateName = runningSession?.Template?.Name
                ?? (!string.IsNullOrWhiteSpace(templateId) && templateNamesById.TryGetValue(templateId, out string? resolvedTpl)
                    ? resolvedTpl
                    : null);
            DateTimeOffset? startedAtUtc = runningSession?.StartedAtUtc ?? profile?.CreatedAtUtc;
            long memBytes = ComputeSandboxMemoryCapturesBytes(id);

            bool hasDb = TryExecuteWithDatabase(
                id,
                knownName,
                createIfMissing: false,
                preOpenGuard: null,
                db => db.BuildBehaviorReportDocument(
                    sandboxNameOverride: knownName,
                    isRunning: isRunning,
                    isArchived: isArchived,
                    hasDiskBacking: hasDiskBacking,
                    lifecycleModeOverride: lifecycleMode,
                    templateNameOverride: templateName,
                    startedAtUtcOverride: startedAtUtc,
                    archivedAtUtcOverride: null,
                    extraStorageBytes: memBytes),
                out BehaviorReportDocument reportDoc,
                ownerSid: runningSession?.OwnerSid ?? profile?.OwnerSid,
                requireWrite: false);

            if (!hasDb)
            {
                reportDoc = new BehaviorReportDocument(
                    SchemaVersion: "1.0",
                    ExportedAtUtc: DateTimeOffset.UtcNow,
                    SandboxId: id,
                    SandboxName: knownName ?? id,
                    LifecycleMode: lifecycleMode ?? LifecycleMode.Persistent,
                    IsRunning: isRunning,
                    IsArchived: isArchived,
                    HasDisk: hasDiskBacking,
                    TemplateName: templateName,
                    StartedAtUtc: startedAtUtc,
                    ArchivedAtUtc: null,
                    HasOfflineScan: false,
                    LastOfflineScanUtc: null,
                    StorageSizeBytes: 0,
                    ProcessCount: 0,
                    ArtifactCount: 0,
                    ExtractableArtifactCount: 0,
                    FileCount: 0,
                    RegistryCount: 0,
                    NetworkCount: 0,
                    ApiCount: 0,
                    SecuritySignalCount: 0,
                    SecuritySignals: [],
                    Processes: [],
                    Artifacts: [],
                    Files: [],
                    Registry: [],
                    Network: [],
                    ApiEvents: []);
            }

            reports.Add(reportDoc);
        }

        string ext = requestedFormat switch
        {
            "json" => ".json",
            "zip" => ".zip",
            _ => ".html",
        };
        string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        string defaultFileName = reports.Count == 1
            ? $"Sandvisor-Report-{SanitizeFileName(reports[0].SandboxName)}-{stamp}{ext}"
            : $"Sandvisor-Reports-{stamp}.zip";

        string outputPath;
        bool writeAsCaller;
        try
        {
            (outputPath, writeAsCaller) = ServiceRequestHelpers.ResolveCallerExportOutputPath(
                _configStore.DataRootPath,
                ReportsDirectoryName,
                defaultFileName,
                ext,
                exportRequest.OutputPath,
                caller);
        }
        catch (Exception ex) when (ex is ArgumentException or UnauthorizedAccessException)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        string stagingDir = DirectoryAclHelper.CreateSecureAdminTempDirectory("sandvisor-report");
        try
        {
            string stagedOutputPath = Path.Combine(stagingDir, "report" + ext);
            if (requestedFormat == "html")
            {
                string html = RenderHtmlBehaviorReport(reports[0]);
                await File.WriteAllTextAsync(stagedOutputPath, html, s_utf8NoBom, cancellationToken).ConfigureAwait(false);
            }
            else if (requestedFormat == "json")
            {
                string json = JsonSerializer.Serialize(reports[0], BehaviorReportJsonContext.Default.BehaviorReportDocument);
                await File.WriteAllTextAsync(stagedOutputPath, json, s_utf8NoBom, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                await PackageBehaviorReportsZipAsync(stagedOutputPath, reports, cancellationToken).ConfigureAwait(false);
            }

            try
            {
                if (writeAsCaller)
                {
                    GuestControlClient.EnsureHostFreeSpaceReserve(outputPath, MinHostFreeDiskReserveBytes);
                    await using FileStream destinationStream = SafeHostFileAccess.OpenFileStreamAsCaller(
                        caller,
                        outputPath,
                        FileMode.Create,
                        FileAccess.Write,
                        FileShare.None,
                        bufferSize: CopyBufferSizeBytes,
                        options: FileOptions.Asynchronous,
                        createParentDirectory: true);

                    await using var stagedReadStream = new FileStream(
                        stagedOutputPath,
                        FileMode.Open,
                        FileAccess.Read,
                        FileShare.Read,
                        bufferSize: CopyBufferSizeBytes,
                        FileOptions.Asynchronous | FileOptions.SequentialScan);

                    await stagedReadStream.CopyToAsync(destinationStream, CopyBufferSizeBytes, cancellationToken)
                        .ConfigureAwait(false);
                    await destinationStream.FlushAsync(cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    GuestControlClient.EnsureHostFreeSpaceReserve(outputPath, MinHostFreeDiskReserveBytes);
                    string? parentDir = Path.GetDirectoryName(outputPath);
                    if (!string.IsNullOrWhiteSpace(parentDir))
                    {
                        Directory.CreateDirectory(parentDir);
                    }

                    File.Move(stagedOutputPath, outputPath, overwrite: true);
                }
            }
            catch (Exception ex) when (ex is ArgumentException or UnauthorizedAccessException)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.AccessDenied);
            }
        }
        finally
        {
            HostEnvironmentService.TryDeleteDirectoryBestEffort(stagingDir);
        }

        string label = reports.Count == 1 ? reports[0].SandboxName : reports.Count.ToString(CultureInfo.InvariantCulture);
        _activityLog?.Record(
            ActivityCategory.Sandbox,
            ActivitySeverity.Success,
            SandvisorLocalizer.Format("Activity.BehaviorReportExported", label),
            Path.GetFileName(outputPath),
            reports.Count == 1 ? reports[0].SandboxId : null,
            titleKey: "Activity.BehaviorReportExported",
            titleArgs: [label],
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"count={reports.Count}\nformat={requestedFormat}\npath={outputPath}"),
            ownerSid: caller.Sid);

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            ExportedReportPath: outputPath);
    }

    private void AppendArchivedOverviewItems(
        CallerIdentityInfo caller,
        HashSet<string> seenIds,
        List<TelemetrySandboxOverviewItem> items)
    {
        string telemetryDir = Path.Combine(Path.GetFullPath(_configStore.DataRootPath), "telemetry");
        if (!Directory.Exists(telemetryDir))
        {
            _archivedOverviewCache.Clear();
            return;
        }

        var existingOnDisk = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (string dbPath in Directory.EnumerateFiles(telemetryDir, "*.db", SearchOption.TopDirectoryOnly))
            {
                string sandboxId = Path.GetFileNameWithoutExtension(dbPath);
                if (string.IsNullOrWhiteSpace(sandboxId)
                    || sandboxId.StartsWith("maint-", StringComparison.OrdinalIgnoreCase)
                    || !ResourceIdValidator.IsValidId(sandboxId))
                {
                    continue;
                }

                existingOnDisk.Add(sandboxId);
                if (!seenIds.Add(sandboxId))
                {
                    continue;
                }

                CachedArchivedOverview? cached = TryReadArchivedOverviewEntry(sandboxId, dbPath);
                if (cached is null)
                {
                    continue;
                }

                if (!IsAuthorizedForSandbox(caller, cached.OwnerSid))
                {
                    continue;
                }

                items.Add(cached.Item);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }

        foreach (string cachedId in _archivedOverviewCache.Keys)
        {
            if (!existingOnDisk.Contains(cachedId))
            {
                _archivedOverviewCache.TryRemove(cachedId, out _);
            }
        }
    }

    private CachedArchivedOverview? TryReadArchivedOverviewEntry(string sandboxId, string dbPath)
    {
        long lastWriteTicks;
        long dbLength;
        try
        {
            var info = new FileInfo(dbPath);
            if (!info.Exists || (info.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return null;
            }

            lastWriteTicks = info.LastWriteTimeUtc.Ticks;
            dbLength = info.Length;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }

        long memBytes = ComputeSandboxMemoryCapturesBytes(sandboxId);
        if (_archivedOverviewCache.TryGetValue(sandboxId, out CachedArchivedOverview? existing)
            && existing.DbLastWriteUtcTicks == lastWriteTicks
            && existing.DbLengthBytes == dbLength
            && existing.MemoryCapturesBytes == memBytes)
        {
            return existing;
        }

        try
        {
            bool loaded = TryExecuteWithDatabase(
                sandboxId,
                fallbackName: null,
                createIfMissing: false,
                preOpenGuard: null,
                db =>
                {
                    if (!db.IsArchived)
                    {
                        return (Valid: false, OwnerSid: (string?)null, IsForensicHold: false, Item: (TelemetrySandboxOverviewItem?)null);
                    }

                    if (!db.HasAnyRecordedTelemetry() && !db.IsForensicHold)
                    {
                        return (Valid: false, OwnerSid: (string?)null, IsForensicHold: false, Item: (TelemetrySandboxOverviewItem?)null);
                    }

                    bool includePrimaryIcon = string.IsNullOrWhiteSpace(db.LaunchTargetPath);
                    TelemetrySandboxOverviewItem overviewItem = db.GetOverviewItem(
                        isMonitoringEnabled: db.IsMonitoringEnabledMeta,
                        includePrimaryProcessIcon: includePrimaryIcon,
                        hasDiskBacking: false,
                        extraStorageBytes: memBytes,
                        sandboxNameOverride: db.SandboxName,
                        isArchived: true,
                        lifecycleModeOverride: db.LifecycleMode,
                        templateNameOverride: db.TemplateName,
                        launchTargetPathOverride: db.LaunchTargetPath,
                        launchTargetIsDirectoryOverride: db.LaunchTargetIsDirectory,
                        archivedAtUtcOverride: db.ArchivedAtUtc,
                        startedAtUtcOverride: db.StartedAtUtc);
                    return (Valid: true, OwnerSid: db.OwnerSid, IsForensicHold: db.IsForensicHold, Item: (TelemetrySandboxOverviewItem?)overviewItem);
                },
                out (bool Valid, string? OwnerSid, bool IsForensicHold, TelemetrySandboxOverviewItem? Item) entry,
                releaseIfIdleAfter: true,
                requireWrite: false);

            if (!loaded || !entry.Valid || entry.Item is null)
            {
                _archivedOverviewCache.TryRemove(sandboxId, out _);
                return null;
            }

            var fresh = new CachedArchivedOverview(
                lastWriteTicks,
                dbLength,
                memBytes,
                entry.OwnerSid,
                entry.IsForensicHold,
                entry.Item);
            _archivedOverviewCache[sandboxId] = fresh;
            return fresh;
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            return null;
        }
    }

    internal long ComputeSandboxMemoryCapturesBytes(string sandboxId)
    {
        try
        {
            string dir = GetSandboxMemoryCapturesDirectoryPath(sandboxId);
            if (!Directory.Exists(dir) || HasReparsePointAttribute(dir))
            {
                return 0L;
            }

            long total = 0L;
            foreach (string filePath in Directory.EnumerateFiles(dir, "*", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    var fi = new FileInfo(filePath);
                    if (fi.Exists
                        && (fi.Attributes & FileAttributes.ReparsePoint) == 0
                        && !MemoryCaptureFile.IsConversionTempFile(filePath))
                    {
                        total += fi.Length;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }

            return total;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return 0L;
        }
    }

    internal long MeasureSandboxTelemetryBytes(string sandboxId)
    {
        long total = ComputeSandboxMemoryCapturesBytes(sandboxId);
        string dbPath = SandboxTelemetryDatabase.GetDatabasePath(_configStore.DataRootPath, sandboxId);
        string[] files = [dbPath, dbPath + "-wal", dbPath + "-shm"];
        for (int i = 0; i < files.Length; i++)
        {
            try
            {
                var fi = new FileInfo(files[i]);
                if (fi.Exists && (fi.Attributes & FileAttributes.ReparsePoint) == 0)
                {
                    total += fi.Length;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }

        return total;
    }

    private static async Task PackageBehaviorReportsZipAsync(
        string outputZipPath,
        List<BehaviorReportDocument> reports,
        CancellationToken cancellationToken)
    {
        await using var zipStream = new FileStream(
            outputZipPath,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None,
            bufferSize: CopyBufferSizeBytes);
        using var archive = new ZipArchive(
            zipStream,
            ZipArchiveMode.Create,
            leaveOpen: false,
            entryNameEncoding: Encoding.UTF8);

        for (int i = 0; i < reports.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            BehaviorReportDocument doc = reports[i];
            string safeName = SanitizeFileName(doc.SandboxName);
            string folder = string.Create(CultureInfo.InvariantCulture, $"{i + 1:D2}_{safeName}_{SanitizeFileName(doc.SandboxId)}");

            ZipArchiveEntry htmlEntry = archive.CreateEntry($"{folder}/report.html", CompressionLevel.Optimal);
            await using (Stream htmlStream = htmlEntry.Open())
            await using (var htmlWriter = new StreamWriter(htmlStream, s_utf8NoBom, leaveOpen: false))
            {
                await htmlWriter.WriteAsync(RenderHtmlBehaviorReport(doc)).ConfigureAwait(false);
            }

            ZipArchiveEntry jsonEntry = archive.CreateEntry($"{folder}/report.json", CompressionLevel.Optimal);
            await using (Stream jsonStream = jsonEntry.Open())
            {
                await JsonSerializer.SerializeAsync(
                    jsonStream,
                    doc,
                    BehaviorReportJsonContext.Default.BehaviorReportDocument,
                    cancellationToken).ConfigureAwait(false);
            }
        }
    }

    internal static string RenderHtmlBehaviorReport(BehaviorReportDocument doc)
    {
        static string E(string? value) => WebUtility.HtmlEncode(value ?? string.Empty);

        var sb = new StringBuilder(16_384);
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\"><head><meta charset=\"utf-8\"/><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/>");
        sb.Append("<title>Sandvisor Behavior Report — ").Append(E(doc.SandboxName)).AppendLine("</title>");
        sb.AppendLine("""
            <style>
            :root{--bg:#fff;--sub:#f6f7fa;--line:#e5e8ee;--ink:#111827;--sec:#525e70;--muted:#8590a2;--accent:#0066cc;--warn:#d97706;--danger:#dc2626;}
            @media(prefers-color-scheme:dark){:root{--bg:#1a1b1e;--sub:#222428;--line:#2a2c32;--ink:#f3f4f6;--sec:#a1a7b3;--muted:#6f7684;--accent:#4b9eff;--warn:#f59e0b;--danger:#ef4444;}}
            body{margin:0;padding:28px;background:var(--bg);color:var(--ink);font:13.5px/1.55 Inter,"Segoe UI","Microsoft YaHei UI",system-ui,sans-serif;}
            .wrap{max-width:1180px;margin:0 auto;}
            h1{font-size:20px;margin:0 0 4px;} h2{font-size:14.5px;margin:24px 0 10px;border-bottom:1px solid var(--line);padding-bottom:6px;}
            .meta{color:var(--sec);font-size:12.5px;margin-bottom:18px;}
            .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:16px 0;}
            .kpi{background:var(--sub);border:1px solid var(--line);border-radius:8px;padding:10px 12px;}
            .kpi b{display:block;font-size:18px;font-family:"Cascadia Mono",Consolas,monospace;}
            .kpi span{font-size:11.5px;color:var(--sec);}
            table{width:100%;border-collapse:collapse;font-size:12px;margin-bottom:16px;}
            th,td{text-align:left;padding:7px 9px;border-bottom:1px solid var(--line);vertical-align:top;word-break:break-word;}
            th{background:var(--sub);color:var(--sec);font-weight:600;}
            .mono{font-family:"Cascadia Mono",Consolas,monospace;font-size:11.5px;}
            .tag-d{color:var(--danger);font-weight:600;} .tag-w{color:var(--warn);font-weight:600;} .tag-a{color:var(--accent);font-weight:600;}
            </style></head><body><div class="wrap">
            """);

        sb.Append("<h1>").Append(E(doc.SandboxName)).AppendLine("</h1>");
        sb.Append("<div class=\"meta\">");
        sb.Append("ID: <span class=\"mono\">").Append(E(doc.SandboxId)).Append("</span>");
        sb.Append(" &middot; Lifecycle: ").Append(E(doc.LifecycleMode.ToString()));
        sb.Append(" &middot; Status: ").Append(doc.IsRunning ? "Running" : (doc.IsArchived ? "Archived" : "Stopped"));
        if (!string.IsNullOrWhiteSpace(doc.TemplateName))
        {
            sb.Append(" &middot; Template: ").Append(E(doc.TemplateName));
        }

        sb.Append(" &middot; Exported: <span class=\"mono\">")
            .Append(E(doc.ExportedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)))
            .Append("</span></div>");

        sb.AppendLine("<div class=\"kpis\">");
        AppendKpi(sb, "Processes", doc.ProcessCount);
        AppendKpi(sb, "Artifacts", doc.ArtifactCount);
        AppendKpi(sb, "Files", doc.FileCount);
        AppendKpi(sb, "Registry", doc.RegistryCount);
        AppendKpi(sb, "Network", doc.NetworkCount);
        AppendKpi(sb, "API Calls", doc.ApiCount);
        AppendKpi(sb, "Signals", doc.SecuritySignalCount);
        sb.AppendLine("</div>");

        if (doc.SecuritySignals.Count > 0)
        {
            sb.AppendLine("<h2>Security Signals</h2><table><thead><tr><th>Time</th><th>Severity</th><th>Code</th><th>Process</th><th>Summary</th></tr></thead><tbody>");
            for (int i = 0; i < doc.SecuritySignals.Count; i++)
            {
                TelemetrySecuritySignal sig = doc.SecuritySignals[i];
                string sevCls = sig.Severity >= TelemetrySignalSeverity.High ? "tag-d" : sig.Severity >= TelemetrySignalSeverity.Medium ? "tag-w" : string.Empty;
                sb.Append("<tr><td class=\"mono\">").Append(E(sig.TimestampUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture)))
                    .Append("</td><td class=\"").Append(sevCls).Append("\">").Append(E(sig.Severity.ToString()))
                    .Append("</td><td class=\"mono\">").Append(E(sig.SignalCode))
                    .Append("</td><td>").Append(E(FormatProcessLabel(sig.ProcessName, sig.ProcessId)))
                    .Append("</td><td>").Append(E(sig.Summary)).AppendLine("</td></tr>");
            }

            sb.AppendLine("</tbody></table>");
        }

        if (doc.Processes.Count > 0)
        {
            sb.AppendLine("<h2>Processes</h2><table><thead><tr><th>PID</th><th>PPID</th><th>Image</th><th>Status</th><th>Command Line</th></tr></thead><tbody>");
            for (int i = 0; i < doc.Processes.Count; i++)
            {
                TelemetryProcessRecord p = doc.Processes[i];
                string status = p.IsAlive ? "Running" : (p.ExitCode.HasValue ? $"Exited ({p.ExitCode.Value})" : "Exited");
                sb.Append("<tr><td class=\"mono\">").Append(p.ProcessId.ToString(CultureInfo.InvariantCulture))
                    .Append("</td><td class=\"mono\">").Append(p.ParentProcessId.ToString(CultureInfo.InvariantCulture))
                    .Append("</td><td>").Append(E(p.ImageName))
                    .Append("</td><td>").Append(E(status))
                    .Append("</td><td class=\"mono\">").Append(E(p.CommandLine ?? p.ImagePath)).AppendLine("</td></tr>");
            }

            sb.AppendLine("</tbody></table>");
        }

        if (doc.Artifacts.Count > 0)
        {
            sb.AppendLine("<h2>Artifacts</h2><table><thead><tr><th>File</th><th>Path</th><th>Process</th><th>Size</th><th>SHA-256</th></tr></thead><tbody>");
            for (int i = 0; i < doc.Artifacts.Count; i++)
            {
                TelemetryArtifactRecord a = doc.Artifacts[i];
                sb.Append("<tr><td>").Append(E(a.FileName))
                    .Append("</td><td class=\"mono\">").Append(E(a.NormalizedPath))
                    .Append("</td><td>").Append(E(FormatProcessLabel(a.ProcessName, a.ProcessId)))
                    .Append("</td><td class=\"mono\">").Append(E(a.SizeBytes > 0 ? HostEnvironmentService.FormatByteSize(a.SizeBytes) : "—"))
                    .Append("</td><td class=\"mono\">").Append(E(a.Sha256 ?? "—")).AppendLine("</td></tr>");
            }

            sb.AppendLine("</tbody></table>");
        }

        if (doc.Registry.Count > 0)
        {
            sb.AppendLine("<h2>Registry</h2><table><thead><tr><th>Time</th><th>Action</th><th>Key</th><th>Value</th><th>Process</th></tr></thead><tbody>");
            for (int i = 0; i < doc.Registry.Count; i++)
            {
                TelemetryRegistryEvent r = doc.Registry[i];
                sb.Append("<tr><td class=\"mono\">").Append(E(r.TimestampUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture)))
                    .Append("</td><td class=\"").Append(r.IsPersistence ? "tag-w" : string.Empty).Append("\">").Append(E(r.Action))
                    .Append("</td><td class=\"mono\">").Append(E(r.KeyPath))
                    .Append("</td><td class=\"mono\">").Append(E(string.IsNullOrWhiteSpace(r.ValueName) ? r.ValueData : $"{r.ValueName} = {r.ValueData}"))
                    .Append("</td><td>").Append(E(FormatProcessLabel(r.ProcessName, r.ProcessId))).AppendLine("</td></tr>");
            }

            sb.AppendLine("</tbody></table>");
        }

        if (doc.Network.Count > 0)
        {
            sb.AppendLine("<h2>Network</h2><table><thead><tr><th>Time</th><th>Protocol</th><th>Destination</th><th>Process</th><th>Status</th></tr></thead><tbody>");
            for (int i = 0; i < doc.Network.Count; i++)
            {
                TelemetryNetworkEvent n = doc.Network[i];
                string dest = !string.IsNullOrWhiteSpace(n.DomainName)
                    ? $"{n.DomainName}:{n.RemotePort}"
                    : $"{n.RemoteEndpoint}:{n.RemotePort}";
                sb.Append("<tr><td class=\"mono\">").Append(E(n.TimestampUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture)))
                    .Append("</td><td class=\"mono\">").Append(E(n.Protocol))
                    .Append("</td><td class=\"mono\">").Append(E(dest))
                    .Append("</td><td>").Append(E(FormatProcessLabel(n.ProcessName, n.ProcessId)))
                    .Append("</td><td class=\"").Append(n.IsBlocked ? "tag-d" : string.Empty).Append("\">").Append(n.IsBlocked ? "Blocked" : "Allowed").AppendLine("</td></tr>");
            }

            sb.AppendLine("</tbody></table>");
        }

        if (doc.Files.Count > 0)
        {
            sb.AppendLine("<h2>File Events</h2><table><thead><tr><th>Time</th><th>Action</th><th>Path</th><th>Process</th></tr></thead><tbody>");
            for (int i = 0; i < doc.Files.Count; i++)
            {
                TelemetryFileEvent f = doc.Files[i];
                sb.Append("<tr><td class=\"mono\">").Append(E(f.TimestampUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture)))
                    .Append("</td><td>").Append(E(f.Action))
                    .Append("</td><td class=\"mono\">").Append(E(f.Path))
                    .Append("</td><td>").Append(E(FormatProcessLabel(f.ProcessName, f.ProcessId))).AppendLine("</td></tr>");
            }

            sb.AppendLine("</tbody></table>");
        }

        if (doc.ApiEvents.Count > 0)
        {
            sb.AppendLine("<h2>API Events</h2><table><thead><tr><th>Time</th><th>Process</th><th>Category</th><th>API</th><th>Arguments</th><th>Result</th></tr></thead><tbody>");
            for (int i = 0; i < doc.ApiEvents.Count; i++)
            {
                TelemetryApiEvent a = doc.ApiEvents[i];
                sb.Append("<tr><td class=\"mono\">").Append(E(a.TimestampUtc.ToLocalTime().ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture)))
                    .Append("</td><td>").Append(E(FormatProcessLabel(a.ProcessName, a.ProcessId)))
                    .Append("</td><td>").Append(E(a.Category))
                    .Append("</td><td class=\"mono\">").Append(E(a.ApiName))
                    .Append("</td><td class=\"mono\">").Append(E(a.ArgumentsSummary))
                    .Append("</td><td class=\"mono\">").Append(E(a.ReturnStatus)).AppendLine("</td></tr>");
            }

            sb.AppendLine("</tbody></table>");
        }

        sb.AppendLine("</div></body></html>");
        return sb.ToString();
    }

    private static void AppendKpi(StringBuilder sb, string label, int count)
    {
        sb.Append("<div class=\"kpi\"><b>")
            .Append(count.ToString(CultureInfo.InvariantCulture))
            .Append("</b><span>")
            .Append(WebUtility.HtmlEncode(label))
            .AppendLine("</span></div>");
    }

    private static string FormatProcessLabel(string? name, int pid)
    {
        if (!string.IsNullOrWhiteSpace(name))
        {
            return pid > 0 ? $"{name} ({pid})" : name;
        }

        return pid > 0 ? $"PID {pid}" : "—";
    }
}
