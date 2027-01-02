using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Networking;

namespace Sandvisor.Service.Orchestration;

internal interface IOfflineVolumeMount : IDisposable
{
    string VolumeRootPath { get; }

    /// <summary>Opens a file on the volume as a readable, seekable stream.</summary>
    Stream OpenRead(string fullPath);
}

internal sealed partial class SandboxTelemetryCoordinator : IDisposable
{
    private sealed class SandboxDbSlot
    {
        public object SyncRoot { get; } = new();

        public SandboxTelemetryDatabase? Database;

        public long LastAccessedTimestamp;

        public int ActiveUsers;

        public bool IsClosing;

        public bool IsRetired;
    }

    private sealed class SessionPollCursor
    {
        public Guid RuntimeVmId;

        public string AgentInstanceId = string.Empty;

        public string LastObservedSessionAgentId = string.Empty;

        public long LastGuestSequence;

        public long? LastProcessRevision;

        public bool DbInitializedForBoot;
    }

    private const string ArtifactsDirectoryName = "artifacts";

    private const string DumpsDirectoryName = "dumps";

    private const string MemoryCapturesDirectoryName = "memcaptures";

    private const int MaxHostMemoryArtifactBytes = TelemetryStreamProtocol.MaxMemoryArtifactTotalBytes;

    private const int MaxHostMemoryArtifactsPerSandbox = 64;

    internal const long MaxHostMemoryArtifactTotalBytesPerSandbox = 128L * 1024 * 1024;

    private const long MaxHostMemoryArtifactIngestedBytesPerSandbox = 256L * 1024 * 1024;

    private const int MaxHostMemoryArtifactAttemptsPerSandbox = 128;

    private const int MaxInFlightMemoryArtifactsPerSandbox = 4;

    private const int MinNonFinalMemoryArtifactChunkBytes = 4096;

    private const int InitialMemoryArtifactStreamCapacityBytes = 64 * 1024;

    private const int MinStorageMb = 64;

    private const int MaxStorageMb = 16384;

    private const int CopyBufferSizeBytes = 65536;

    private const long MaxArtifactFileBytes = 512L * 1024 * 1024;

    private const long MaxArtifactBatchBytes = 2L * 1024 * 1024 * 1024;

    internal const int MaxArtifactExtractCount = 1_000;

    private const long FreeSpaceCheckIntervalBytes = 32L * 1024 * 1024;

    private const long MaxMemoryDumpBytes = 8L * 1024 * 1024 * 1024;

    private const long MinHostFreeDiskReserveBytes = 1024L * 1024 * 1024;

    private static readonly TimeSpan s_memoryDumpTransferTimeout = TimeSpan.FromMinutes(10);

    private static readonly TimeSpan s_inFlightMemoryArtifactTtl = TimeSpan.FromSeconds(30);

    private static readonly TimeSpan s_defaultIdleDatabaseTimeout = TimeSpan.FromSeconds(90);

    private static readonly TimeSpan s_timerWarningInterval = TimeSpan.FromMinutes(1);

    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly SandvisorConfigStore _configStore;

    private readonly GuestControlClient _guestControlClient;

    private readonly SandboxRuntimeCoordinator _runtime;

    private readonly VhdxOfflineDiffer _offlineDiffer;

    private readonly ActivityLogStore? _activityLog;

    private readonly ILogger _logger;

    private readonly Func<string, CancellationToken, Task<IOfflineVolumeMount>> _openOfflineVolumeAsync;

    private readonly Func<CallerIdentityInfo, bool>? _isEffectiveAdmin;

    private readonly Lock _dbMapLock = new();

    private readonly Dictionary<string, SandboxDbSlot> _dbSlots =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentDictionary<string, SemaphoreSlim> _pollGates =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentDictionary<string, SessionPollCursor> _pollCursors =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentDictionary<string, byte> _activeStreamSandboxIds =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentDictionary<string, SandboxMemoryArtifactState> _memoryArtifactStates =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly Lock _idleTimerLock = new();

    private readonly Timer _idleEvictionTimer;

    private long _idleDatabaseTimeoutTicks = s_defaultIdleDatabaseTimeout.Ticks;

    private long _nextIdleEvictionDueTimestamp;

    private long _nextTimerWarningTickCount;

    private long _maxStorageBytes = SandboxTelemetryDatabase.DefaultMaxStorageBytes;

    private int _disposed;

    public SandboxTelemetryCoordinator(
        SandvisorConfigStore configStore,
        GuestControlClient guestControlClient,
        SandboxRuntimeCoordinator runtime,
        VhdxOfflineDiffer? offlineDiffer = null,
        ActivityLogStore? activityLog = null,
        Func<string, CancellationToken, Task<IOfflineVolumeMount>>? openOfflineVolumeAsync = null,
        ILogger? logger = null,
        Func<CallerIdentityInfo, bool>? isEffectiveAdmin = null,
        RulePackManager? rulePackManager = null,
        ModelVaultStore? modelVaultStore = null,
        ModelProtocolClients? modelProtocolClients = null,
        NeroReportEngine? neroReportEngine = null,
        ServiceHostProxyResolver? hostProxyResolver = null)
    {
        ArgumentNullException.ThrowIfNull(configStore);
        ArgumentNullException.ThrowIfNull(guestControlClient);
        ArgumentNullException.ThrowIfNull(runtime);

        _configStore = configStore;
        _guestControlClient = guestControlClient;
        _runtime = runtime;
        _offlineDiffer = offlineDiffer ?? new VhdxOfflineDiffer();
        _activityLog = activityLog;
        _logger = logger ?? NullLogger.Instance;
        _openOfflineVolumeAsync = openOfflineVolumeAsync ?? AttachVhdxReadOnlyAsync;
        _isEffectiveAdmin = isEffectiveAdmin;
        _hostProxyResolver = hostProxyResolver;
        _modelProtocolClients = modelProtocolClients ?? new ModelProtocolClients();
        _modelVaultStore = modelVaultStore ?? new ModelVaultStore(configStore.DataRootPath, _modelProtocolClients, _logger, hostProxyResolver: hostProxyResolver);
        _rulePackManager = rulePackManager ?? new RulePackManager(configStore.DataRootPath, _logger);
        _neroReportEngine = neroReportEngine ?? new NeroReportEngine(_modelProtocolClients);
        _idleEvictionTimer = new Timer(
            EvictIdleDatabasesCallback,
            state: null,
            dueTime: Timeout.InfiniteTimeSpan,
            period: Timeout.InfiniteTimeSpan);
        _runtime.AttachTelemetryAuditReaders(
            GetMaxGuestNetworkSequence,
            CountGuestNetworkEventsAfterSequence,
            GetMaxHealthMetricId,
            GetLatestGuestKernelNetworkObservedCount,
            TryGetCopiedInBaselineFiles,
            CountUnreportedOfflineFiles,
            TryGetPersistentWatchlistSeed,
            CountUnreportedOfflineRegistryPersistence);
        _runtime.OnHostHcnEgressSampled = RecordHostHcnEgressBytes;
        _runtime.AttachTelemetryStaticCapabilityProfileHook(RecordStaticCapabilityProfile);
        _runtime.AttachOfflineDiskStaticInspector(InspectOfflineDiskFileStaticCapabilities);
        _runtime.AttachTelemetryMappedHostPathPrefixesHook(SyncMappedHostPathPrefixes);
    }

    internal TimeSpan IdleDatabaseTimeout
    {
        get => TimeSpan.FromTicks(Volatile.Read(ref _idleDatabaseTimeoutTicks));
        set
        {
            long ticks = value <= TimeSpan.Zero ? TimeSpan.FromMilliseconds(50).Ticks : value.Ticks;
            Volatile.Write(ref _idleDatabaseTimeoutTicks, ticks);
        }
    }

    internal int OpenDatabaseCount
    {
        get
        {
            lock (_dbMapLock)
            {
                int count = 0;
                foreach (SandboxDbSlot slot in _dbSlots.Values)
                {
                    if (!slot.IsRetired && Volatile.Read(ref slot.Database) is not null)
                    {
                        count++;
                    }
                }

                return count;
            }
        }
    }

    public void SetMaxTelemetryStorageMb(int mb)
    {
        int clampedMb = Math.Clamp(mb, MinStorageMb, MaxStorageMb);
        Volatile.Write(ref _maxStorageBytes, (long)clampedMb * 1024L * 1024L);
    }

    public void DeleteSandboxTelemetry(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        string trimmedId = sandboxId.Trim();

        // Disarm any coalesced host-feed timer and finalize/remove the live pipeline BEFORE
        // closing and deleting SQLite so a concurrent 100ms coalescer tick cannot recreate an
        // orphaned <id>.db after deletion.
        ClearDetectionRuntimeState(trimmedId);
        ClearPreVerifiedLaunchSignatures(trimmedId);

        while (true)
        {
            SandboxDbSlot slot;
            lock (_dbMapLock)
            {
                if (!_dbSlots.TryGetValue(trimmedId, out SandboxDbSlot? existing))
                {
                    existing = new SandboxDbSlot();
                    _dbSlots[trimmedId] = existing;
                }

                slot = existing;
            }

            lock (slot.SyncRoot)
            {
                WaitForClosingClearedLocked(slot);
                if (slot.IsRetired)
                {
                    continue;
                }

                slot.IsClosing = true;
                try
                {
                    WaitForActiveUsersDrainedLocked(slot);

                    slot.Database?.Dispose();
                    slot.Database = null;

                    string dbPath = SandboxTelemetryDatabase.GetDatabasePath(_configStore.DataRootPath, trimmedId);
                    SandboxTelemetryDatabase.DeleteDatabaseFiles(dbPath);

                    slot.IsRetired = true;
                }
                finally
                {
                    slot.IsClosing = false;
                    Monitor.PulseAll(slot.SyncRoot);
                }

                lock (_dbMapLock)
                {
                    if (_dbSlots.TryGetValue(trimmedId, out SandboxDbSlot? current)
                        && ReferenceEquals(current, slot))
                    {
                        _dbSlots.Remove(trimmedId);
                    }
                }
            }

            _pollGates.TryRemove(trimmedId, out _);
            _pollCursors.TryRemove(trimmedId, out _);
            ClearMemoryArtifactState(trimmedId);
            ClearDetectionRuntimeState(trimmedId);
            ClearPreVerifiedLaunchSignatures(trimmedId);
            _archivedOverviewCache.TryRemove(trimmedId, out _);

            TryDeleteSandboxMemoryCapturesDirectory(trimmedId);
            return;
        }
    }

    public void MarkSandboxStopped(string sandboxId) =>
        MarkSandboxStopped(sandboxId, deferFinalReport: false, clearRuntimeState: true);

    public void MarkSandboxStopped(string sandboxId, bool deferFinalReport) =>
        MarkSandboxStopped(sandboxId, deferFinalReport, clearRuntimeState: !deferFinalReport);

    public void MarkSandboxStopped(string sandboxId, bool deferFinalReport, bool clearRuntimeState)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string trimmedId = sandboxId.Trim();

        // Enforce strict global lock ordering: NEVER acquire _ingestLock while holding slot.SyncRoot.
        // Step 1: Drain any coalesced host events and finalize detection under _ingestLock -> slot.SyncRoot.
        FlushHostFeedSynchronously(trimmedId);

        StopDetectionFinalizationPlan? stopPlan = null;
        lock (GetIngestLock(trimmedId))
        {
            _ = TryExecuteWithDatabase(
                trimmedId,
                fallbackName: null,
                createIfMissing: false,
                preOpenGuard: null,
                db =>
                {
                    _ = db.MarkRunningProcessesExited();
                    stopPlan = FinalizeDetectionOnPersistentStopLocked(db, trimmedId, deferFinalReport);
                    return true;
                },
                out _);
        }

        // Clear detection runtime state (disposing coalescer timers and removing _pipelines under
        // _ingestLock) BEFORE closing SQLite so zero concurrent backfills mutate the closed/copied DB.
        ProcessTrustTable? capturedTrustTable = null;
        if (clearRuntimeState)
        {
            _ = TryGetProcessTrustTable(trimmedId, out capturedTrustTable);
            ClearDetectionRuntimeState(trimmedId);
            ClearPreVerifiedLaunchSignatures(trimmedId);
        }

        CloseAndRetireDatabaseSlotOnStop(trimmedId);

        _pollGates.TryRemove(trimmedId, out _);
        _pollCursors.TryRemove(trimmedId, out _);
        ClearMemoryArtifactState(trimmedId);

        if (stopPlan is not null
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
                            detectionToken,
                            trustTableOverride: capturedTrustTable).ConfigureAwait(false);
                    }
                },
                CancellationToken.None);
        }
    }

    public async Task MarkSandboxStoppedAsync(
        string sandboxId,
        bool deferFinalReport = false,
        bool clearRuntimeState = true,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string trimmedId = sandboxId.Trim();

        // Step 1: Drain any coalesced host events and finalize detection under _ingestLock -> slot.SyncRoot.
        FlushHostFeedSynchronously(trimmedId);

        StopDetectionFinalizationPlan? stopPlan = null;
        lock (GetIngestLock(trimmedId))
        {
            _ = TryExecuteWithDatabase(
                trimmedId,
                fallbackName: null,
                createIfMissing: false,
                preOpenGuard: null,
                db =>
                {
                    _ = db.MarkRunningProcessesExited();
                    stopPlan = FinalizeDetectionOnPersistentStopLocked(db, trimmedId, deferFinalReport);
                    return true;
                },
                out _);
        }

        // Step 1b: If a remote final Julius evaluation was reserved, execute it with a bounded 10s
        // timeout + backfill BEFORE generating the final report and BEFORE closing the DB slot.
        if (stopPlan is { FinalDecisionPlan: not null, Pipeline: not null }
            && TryGetDetectionToken(out CancellationToken stopDetectionToken))
        {
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken,
                stopDetectionToken);
            await ExecuteReservedFinalDecisionAndBackfillAsync(
                trimmedId,
                stopPlan.SandboxName,
                stopPlan.OwnerSid,
                stopPlan.Pipeline,
                stopPlan.FinalDecisionPlan,
                linkedCts.Token).ConfigureAwait(false);

            if (stopPlan.GenerateFinalReport && !stopPlan.HasRemoteAnalysisModel)
            {
                lock (GetIngestLock(trimmedId))
                {
                    _ = TryExecuteWithDatabase(
                        trimmedId,
                        fallbackName: stopPlan.SandboxName,
                        createIfMissing: false,
                        preOpenGuard: null,
                        db =>
                        {
                            GenerateDeterministicFinalReportSynchronouslyLocked(
                                db,
                                stopPlan.Pipeline,
                                DetectionReportKind.Final);
                            return true;
                        },
                        out _,
                        ownerSid: stopPlan.OwnerSid);
                }

                stopPlan = stopPlan with { GenerateFinalReport = false };
            }
        }

        // Clear detection runtime state BEFORE closing SQLite so zero concurrent backfills mutate
        // the closed or forensic-copied DB.
        ProcessTrustTable? capturedTrustTable = null;
        if (clearRuntimeState)
        {
            _ = TryGetProcessTrustTable(trimmedId, out capturedTrustTable);
            ClearDetectionRuntimeState(trimmedId);
            ClearPreVerifiedLaunchSignatures(trimmedId);
        }

        CloseAndRetireDatabaseSlotOnStop(trimmedId);

        _pollGates.TryRemove(trimmedId, out _);
        _pollCursors.TryRemove(trimmedId, out _);
        ClearMemoryArtifactState(trimmedId);

        if (stopPlan is { GenerateFinalReport: true }
            && TryGetDetectionToken(out CancellationToken reportDetectionToken))
        {
            string capturedName = stopPlan.SandboxName;
            string? capturedOwnerSid = stopPlan.OwnerSid;
            _ = Task.Run(
                () => TryGenerateLifecycleReportBestEffortAsync(
                    trimmedId,
                    capturedName,
                    capturedOwnerSid,
                    DetectionReportKind.Final,
                    reportDetectionToken,
                    trustTableOverride: capturedTrustTable),
                CancellationToken.None);
        }
    }

    private void CloseAndRetireDatabaseSlotOnStop(string trimmedId)
    {
        // Step 2: Acquire slot.SyncRoot only (never _ingestLock) to checkpoint, dispose, and retire the DB slot.
        while (true)
        {
            SandboxDbSlot? slot;
            lock (_dbMapLock)
            {
                if (Volatile.Read(ref _disposed) != 0)
                {
                    return;
                }

                if (!_dbSlots.TryGetValue(trimmedId, out slot))
                {
                    break;
                }
            }

            lock (slot.SyncRoot)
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

                    if (slot.Database is not null)
                    {
                        try
                        {
                            if (!slot.Database.IsReadOnly)
                            {
                                _ = slot.Database.MarkRunningProcessesExited();
                                slot.Database.CheckpointAndShrinkMemory();
                            }
                        }
                        catch (SqliteException ex) when (SqliteDatabaseSupport.IsCorruptionError(ex))
                        {
                            string dbPath = slot.Database.DbPath;
                            string? knownOwnerSid = slot.Database.OwnerSid;
                            slot.Database.Dispose();
                            slot.Database = null;

                            string quarantinedPath = SqliteDatabaseSupport.QuarantineDatabaseFiles(dbPath);
                            RecordTelemetryDatabaseQuarantined(trimmedId, trimmedId, dbPath, quarantinedPath, ex, knownOwnerSid);
                        }

                        // Release SQLite page cache, WAL/SHM handles, and native memory promptly once the sandbox stops.
                        if (slot.Database is not null)
                        {
                            slot.Database.Dispose();
                            slot.Database = null;
                        }
                    }

                    RetireEmptySlotLocked(trimmedId, slot);
                }
                finally
                {
                    slot.IsClosing = false;
                    Monitor.PulseAll(slot.SyncRoot);
                }

                break;
            }
        }
    }

    public void NotifyAgentRestarted(string sandboxId, string? newAgentInstanceId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _pollCursors.TryRemove(sandboxId.Trim(), out _);

        TryExecuteWithDatabase(
            sandboxId,
            fallbackName: null,
            createIfMissing: false,
            preOpenGuard: null,
            db =>
            {
                db.ResetGuestCursorForAgentRestart(newAgentInstanceId);
                return true;
            },
            out _);
    }

    /// <summary>
    /// Marks processes from the prior guest OS boot as exited and clears in-memory poll cursors
    /// without closing or retiring the sandbox's telemetry DB slot, preserving continuity across
    /// guest-initiated OS reboots.
    /// </summary>
    public void MarkSandboxRebooting(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        FlushHostFeedSynchronously(trimmedId);
        _pollCursors.TryRemove(trimmedId, out _);
        ClearMemoryArtifactState(trimmedId);
        // Evict cached pipeline (clearing pre-reboot PID/LSASS maps) and reset the shared
        // ProcessTrustTable in place so Boot 2 pipelines stay bound to the same table instance
        // while preserving immutable read-only Plan 9 mount pre-seeds.
        ClearDetectionRuntimeState(trimmedId);
        ResetPreVerifiedLaunchSignaturesForReboot(trimmedId);

        _ = TryExecuteWithDatabase(
            trimmedId,
            fallbackName: null,
            createIfMissing: false,
            preOpenGuard: null,
            static db =>
            {
                _ = db.MarkRunningProcessesExited();
                return true;
            },
            out _);
    }

    public void RecordCopiedInFiles(
        string sandboxId,
        string? sandboxName,
        string? ownerSid,
        IReadOnlyList<CopiedInBaselineFile> files)
    {
        if (string.IsNullOrWhiteSpace(sandboxId)
            || files is null or { Count: 0 }
            || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        TryExecuteWithDatabase(
            sandboxId,
            fallbackName: sandboxName,
            createIfMissing: true,
            preOpenGuard: null,
            db =>
            {
                db.RecordCopiedInFiles(files, ownerSid);
                return true;
            },
            out _,
            ownerSid: ownerSid);
    }

    public async Task PollRunningSessionAsync(
        ActiveSandboxSession session,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!session.IsTelemetryEnabled
            || session.State == SandboxInstanceState.Restarting
            || session.RuntimeVmId == Guid.Empty
            || session.AgentHealth != GuestAgentHealth.Healthy
            || _activeStreamSandboxIds.ContainsKey(session.SandboxId)
            || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        SemaphoreSlim pollGate = _pollGates.GetOrAdd(session.SandboxId, static _ => new SemaphoreSlim(1, 1));
        await pollGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            bool IsSessionStillActive() =>
                Volatile.Read(ref _disposed) == 0
                && session.IsTelemetryEnabled
                && _runtime.TryGetRunningSession(session.SandboxId, out ActiveSandboxSession? active)
                && ReferenceEquals(active, session);

            // A sandbox about to hibernate keeps its events and delivers them after the resume.
            if (!IsSessionStillActive() || session.State == SandboxInstanceState.Draining)
            {
                return;
            }

            SessionPollCursor cursor = _pollCursors.GetOrAdd(session.SandboxId, static _ => new SessionPollCursor());
            string normalizedAgentId = string.IsNullOrWhiteSpace(session.LastKnownAgentInstanceId)
                ? string.Empty
                : session.LastKnownAgentInstanceId.Trim();

            bool bootChanged = cursor.RuntimeVmId != session.RuntimeVmId;
            bool sessionAgentUpdated = !string.IsNullOrEmpty(normalizedAgentId)
                && !string.Equals(cursor.LastObservedSessionAgentId, normalizedAgentId, StringComparison.Ordinal);
            bool agentChanged = sessionAgentUpdated
                && !string.Equals(cursor.AgentInstanceId, normalizedAgentId, StringComparison.Ordinal);

            if (sessionAgentUpdated && !bootChanged && !agentChanged)
            {
                cursor.LastObservedSessionAgentId = normalizedAgentId;
            }

            if (bootChanged || agentChanged || !cursor.DbInitializedForBoot)
            {
                string effectiveAgentIdForCursor = bootChanged || agentChanged
                    ? normalizedAgentId
                    : (!string.IsNullOrEmpty(cursor.AgentInstanceId) ? cursor.AgentInstanceId : normalizedAgentId);

                // Lazily defer SQLite file creation until actual telemetry data arrives; only open
                // an existing DB (e.g., persistent prior run or copied-in baseline) to restore cursor
                // and mark prior-boot processes exited.
                bool hasExistingDb = TryExecuteWithDatabase(
                    session.SandboxId,
                    session.Name,
                    createIfMissing: false,
                    preOpenGuard: IsSessionStillActive,
                    db => db.PreparePollCursor(
                        session.Name,
                        session.RuntimeVmId,
                        effectiveAgentIdForCursor,
                        session.OwnerSid,
                        session.IsResumingSavedState),
                    out long persistedSequence,
                    ownerSid: session.OwnerSid);

                if (!IsSessionStillActive())
                {
                    return;
                }

                if (bootChanged)
                {
                    cursor.RuntimeVmId = session.RuntimeVmId;
                    cursor.AgentInstanceId = normalizedAgentId;
                    cursor.LastObservedSessionAgentId = normalizedAgentId;
                    cursor.LastGuestSequence = hasExistingDb ? persistedSequence : 0;
                    cursor.LastProcessRevision = null;
                }
                else if (agentChanged)
                {
                    bool hadPreviousAgent = !string.IsNullOrEmpty(cursor.AgentInstanceId);
                    cursor.AgentInstanceId = normalizedAgentId;
                    cursor.LastObservedSessionAgentId = normalizedAgentId;
                    if (hadPreviousAgent)
                    {
                        cursor.LastGuestSequence = 0;
                        cursor.LastProcessRevision = null;
                    }
                    else if (hasExistingDb)
                    {
                        cursor.LastGuestSequence = persistedSequence;
                    }
                }
                else if (hasExistingDb)
                {
                    cursor.LastGuestSequence = persistedSequence;
                }

                cursor.DbInitializedForBoot = true;
            }

            long? sentProcessRevision = cursor.LastProcessRevision;
            GuestTelemetryBatch? batch = await _guestControlClient
                .GetTelemetryAsync(
                    session.RuntimeVmId,
                    cursor.LastGuestSequence,
                    afterProcessRevision: sentProcessRevision,
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);

            if (batch is null || !IsSessionStillActive())
            {
                return;
            }

            string batchAgentId = GuestControlClient.TryNormalizeAgentInstanceId(batch.AgentInstanceId, out string? safeBatchAgentId)
                && !string.IsNullOrEmpty(safeBatchAgentId)
                ? safeBatchAgentId
                : string.Empty;
            bool batchAgentRestarted = !string.IsNullOrEmpty(batchAgentId)
                && !string.IsNullOrEmpty(cursor.AgentInstanceId)
                && !string.Equals(cursor.AgentInstanceId, batchAgentId, StringComparison.Ordinal);

            GuestTelemetryBatch effectiveBatch = batch;
            if (batchAgentRestarted)
            {
                if (session.TryConsumeAgentRestartBudget(batchAgentId))
                {
                    cursor.AgentInstanceId = batchAgentId;
                    cursor.LastGuestSequence = 0;
                    cursor.LastProcessRevision = null;
                }
                else
                {
                    batchAgentRestarted = false;
                    // Suppress the throttled spoofed/rotating AgentInstanceId so SQLite does not
                    // churn running process states or reset cursors on every telemetry poll.
                    effectiveBatch = batch with { AgentInstanceId = null };
                }
            }
            else if (!string.IsNullOrEmpty(batchAgentId) && string.IsNullOrEmpty(cursor.AgentInstanceId))
            {
                cursor.AgentInstanceId = batchAgentId;
            }
            else if (string.IsNullOrEmpty(batchAgentId) && !string.IsNullOrWhiteSpace(batch.AgentInstanceId))
            {
                effectiveBatch = batch with { AgentInstanceId = null };
            }

            // If the GuestAgent restarted and our stale AfterProcessRevision happened to match the
            // new agent's ProcessRevision, the new agent omitted its process list; keep LastProcessRevision
            // null so the next poll retrieves the restarted agent's full process snapshot.
            bool restartedProcessRevisionCollided = batchAgentRestarted
                && sentProcessRevision.HasValue
                && batch.ProcessRevision.HasValue
                && batch.ProcessRevision.Value == sentProcessRevision.Value;

            bool hasPayload = (batch.Processes is { Count: > 0 })
                || (batch.Files is { Count: > 0 })
                || (batch.Registry is { Count: > 0 })
                || (batch.Network is { Count: > 0 })
                || (batch.ApiEvents is { Count: > 0 })
                || (batch.SecuritySignals is { Count: > 0 })
                || (batch.ProcessImageSignatures is { Count: > 0 })
                || (batch.StructuredEtwEvents is { Count: > 0 })
                || (batch.ScriptBlobs is { Count: > 0 })
                || (batch.HealthMetrics is { Count: > 0 })
                || (batch.ProcessIconsBase64 is { Count: > 0 })
                || (batch.ProcessCpuDeltas is { Count: > 0 })
                || batch.CategoryDropDelta is not null;
            bool sequenceAdvanced = batch.LastSequence > cursor.LastGuestSequence;

            if (!hasPayload && !sequenceAdvanced && !batchAgentRestarted)
            {
                if (batch.ProcessRevision.HasValue)
                {
                    cursor.LastProcessRevision = batch.ProcessRevision.Value;
                }

                return;
            }

            bool shouldCreateDb = hasPayload || sequenceAdvanced;
            if (!HasSufficientTelemetryDiskSpace())
            {
                return;
            }

            bool merged;
            lock (GetIngestLock(session.SandboxId))
            {
                merged = TryExecuteWithDatabase(
                    session.SandboxId,
                    session.Name,
                    createIfMissing: shouldCreateDb,
                    preOpenGuard: IsSessionStillActive,
                    db =>
                    {
                        IngestGuestBatchWithDetectionLocked(
                            db,
                            session.SandboxId,
                            session.Name,
                            effectiveBatch,
                            session.RuntimeVmId,
                            Volatile.Read(ref _maxStorageBytes),
                            session.OwnerSid,
                            session.IsResumingSavedState);
                        return true;
                    },
                    out _,
                    ownerSid: session.OwnerSid);
            }

            if (merged || !shouldCreateDb)
            {
                cursor.LastGuestSequence = Math.Max(cursor.LastGuestSequence, batch.LastSequence);
                if (!restartedProcessRevisionCollided && batch.ProcessRevision.HasValue)
                {
                    cursor.LastProcessRevision = batch.ProcessRevision.Value;
                }
            }
        }
        finally
        {
            pollGate.Release();
        }
    }

    public Task RunTelemetryStreamSessionAsync(
        string sandboxId,
        Guid runtimeVmId,
        string sandboxName,
        CancellationToken cancellationToken = default)
    {
        return RunTelemetryStreamSessionAsync(
            sandboxId,
            runtimeVmId,
            sandboxName,
            ownerSid: null,
            cancellationToken);
    }

    public async Task RunTelemetryStreamSessionAsync(
        string sandboxId,
        Guid runtimeVmId,
        string sandboxName,
        string? ownerSid,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        if (runtimeVmId == Guid.Empty || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        string effectiveName = string.IsNullOrWhiteSpace(sandboxName) ? trimmedId : sandboxName.Trim();
        string? effectiveOwnerSid = ownerSid;
        ActiveSandboxSession? runningSession = null;
        if (_runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? active) && active is not null)
        {
            runningSession = active;
            effectiveOwnerSid ??= active.OwnerSid;
        }

        bool IsStreamStillActive() =>
            IsSessionActiveForTelemetry(trimmedId, runtimeVmId)
            && !cancellationToken.IsCancellationRequested;

        if (!IsStreamStillActive())
        {
            return;
        }

        _activeStreamSandboxIds[trimmedId] = 0;
        try
        {
            SessionPollCursor cursor = _pollCursors.GetOrAdd(trimmedId, static _ => new SessionPollCursor());
            bool isResumingSavedState = runningSession?.IsResumingSavedState ?? false;
            long initialGuestSeq = 0;
            if (TryExecuteWithDatabase(
                trimmedId,
                effectiveName,
                createIfMissing: false,
                preOpenGuard: IsStreamStillActive,
                db => db.PreparePollCursor(
                    effectiveName,
                    runtimeVmId,
                    runningSession?.LastKnownAgentInstanceId,
                    effectiveOwnerSid,
                    isResumingSavedState),
                out long restoredSeq,
                ownerSid: effectiveOwnerSid))
            {
                initialGuestSeq = restoredSeq;
            }

            if (!IsStreamStillActive())
            {
                return;
            }

            bool streamBootChanged = cursor.RuntimeVmId != runtimeVmId;
            cursor.RuntimeVmId = runtimeVmId;
            if (streamBootChanged)
            {
                cursor.AgentInstanceId = runningSession?.LastKnownAgentInstanceId?.Trim() ?? string.Empty;
            }

            cursor.LastGuestSequence = initialGuestSeq;
            cursor.LastProcessRevision = null;
            cursor.DbInitializedForBoot = true;

            await using Stream stream = await _guestControlClient
                .OpenTelemetryStreamAsync(
                    runtimeVmId,
                    afterSequence: initialGuestSeq,
                    afterProcessRevision: null,
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);

            while (IsStreamStillActive())
            {
                TelemetryStreamFrame? frame = await TelemetryStreamProtocol
                    .ReadFrameAsync(stream, cancellationToken)
                    .ConfigureAwait(false);
                if (frame is null || !IsStreamStillActive())
                {
                    break;
                }

                if (frame.Kind == TelemetryStreamFrameKind.Heartbeat)
                {
                    continue;
                }

                if (frame.Kind == TelemetryStreamFrameKind.MemoryArtifactChunk
                    && frame.MemoryArtifactChunk is not null)
                {
                    _ = IngestMemoryArtifactChunkInternal(
                        trimmedId,
                        effectiveName,
                        frame.MemoryArtifactChunk,
                        effectiveOwnerSid,
                        preOpenGuard: IsStreamStillActive);
                    continue;
                }

                if ((frame.Kind == TelemetryStreamFrameKind.Batch || frame.Kind == TelemetryStreamFrameKind.DyingGasp)
                    && frame.Batch is not null)
                {
                    if ((frame.Flags & TelemetryStreamBatchFlags.OsShutdownPending) != 0)
                    {
                        _ = runningSession?.TryBeginOsShutdownGraceWindow();
                    }

                    GuestTelemetryBatch batch = frame.Batch;
                    string batchAgentId = GuestControlClient.TryNormalizeAgentInstanceId(batch.AgentInstanceId, out string? safeBatchAgentId)
                        && !string.IsNullOrEmpty(safeBatchAgentId)
                        ? safeBatchAgentId
                        : string.Empty;

                    GuestTelemetryBatch effectiveBatch = batch;
                    if (!string.IsNullOrEmpty(batchAgentId)
                        && !string.IsNullOrEmpty(cursor.AgentInstanceId)
                        && !string.Equals(cursor.AgentInstanceId, batchAgentId, StringComparison.Ordinal))
                    {
                        if (runningSession is null || runningSession.TryConsumeAgentRestartBudget(batchAgentId))
                        {
                            cursor.AgentInstanceId = batchAgentId;
                            cursor.LastGuestSequence = 0;
                            cursor.LastProcessRevision = null;
                        }
                        else
                        {
                            effectiveBatch = batch with { AgentInstanceId = null };
                        }
                    }
                    else if (!string.IsNullOrEmpty(batchAgentId) && string.IsNullOrEmpty(cursor.AgentInstanceId))
                    {
                        cursor.AgentInstanceId = batchAgentId;
                    }
                    else if (string.IsNullOrEmpty(batchAgentId) && !string.IsNullOrWhiteSpace(batch.AgentInstanceId))
                    {
                        effectiveBatch = batch with { AgentInstanceId = null };
                    }

                    bool hasStreamPayload = (effectiveBatch.Processes is { Count: > 0 })
                        || (effectiveBatch.Files is { Count: > 0 })
                        || (effectiveBatch.Registry is { Count: > 0 })
                        || (effectiveBatch.Network is { Count: > 0 })
                        || (effectiveBatch.ApiEvents is { Count: > 0 })
                        || (effectiveBatch.SecuritySignals is { Count: > 0 })
                        || (effectiveBatch.ProcessImageSignatures is { Count: > 0 })
                        || (effectiveBatch.StructuredEtwEvents is { Count: > 0 })
                        || (effectiveBatch.ScriptBlobs is { Count: > 0 })
                        || (effectiveBatch.HealthMetrics is { Count: > 0 })
                        || (effectiveBatch.ProcessIconsBase64 is { Count: > 0 })
                        || (effectiveBatch.ProcessCpuDeltas is { Count: > 0 })
                        || effectiveBatch.CategoryDropDelta is not null
                        || effectiveBatch.LastSequence > cursor.LastGuestSequence;

                    long committedGuestSeq = Math.Max(cursor.LastGuestSequence, effectiveBatch.LastSequence);
                    if (hasStreamPayload && HasSufficientTelemetryDiskSpace())
                    {
                        bool committed;
                        long dbSeq;
                        lock (GetIngestLock(trimmedId))
                        {
                            committed = TryExecuteWithDatabase(
                                trimmedId,
                                effectiveName,
                                createIfMissing: true,
                                preOpenGuard: IsStreamStillActive,
                                db =>
                                {
                                    IngestGuestBatchWithDetectionLocked(
                                        db,
                                        trimmedId,
                                        effectiveName,
                                        effectiveBatch,
                                        runtimeVmId,
                                        Volatile.Read(ref _maxStorageBytes),
                                        effectiveOwnerSid,
                                        isResumingSavedState);
                                    return db.LastGuestSequence;
                                },
                                out dbSeq,
                                ownerSid: effectiveOwnerSid);
                        }

                        if (committed)
                        {
                            committedGuestSeq = Math.Max(dbSeq, effectiveBatch.LastSequence);
                            cursor.LastGuestSequence = committedGuestSeq;
                            if (effectiveBatch.ProcessRevision.HasValue)
                            {
                                cursor.LastProcessRevision = effectiveBatch.ProcessRevision.Value;
                            }
                        }
                    }

                    if (!IsStreamStillActive())
                    {
                        break;
                    }

                    await TelemetryStreamProtocol.WriteFrameAsync(
                        stream,
                        new TelemetryStreamFrame(
                            TelemetryStreamFrameKind.CreditAck,
                            CreditAck: new TelemetryStreamCreditAck(
                                AckedSequence: committedGuestSeq,
                                GrantedCredits: 1)),
                        cancellationToken).ConfigureAwait(false);
                }
            }
        }
        finally
        {
            _activeStreamSandboxIds.TryRemove(trimmedId, out _);
            if (_memoryArtifactStates.TryGetValue(trimmedId, out SandboxMemoryArtifactState? artifactState))
            {
                artifactState.ClearInFlight();
            }
        }
    }

    private bool IsSessionActiveForTelemetry(string sandboxId, Guid runtimeVmId)
    {
        return Volatile.Read(ref _disposed) == 0
            && _runtime.TryGetRunningSession(sandboxId, out ActiveSandboxSession? active)
            && active is not null
            && active.RuntimeVmId == runtimeVmId
            && active.IsTelemetryEnabled;
    }

    public PersistentTelemetryWatchSeed? TryGetPersistentWatchlistSeed(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || Volatile.Read(ref _disposed) != 0)
        {
            return null;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return null;
        }

        try
        {
            if (TryExecuteWithDatabase(
                trimmedId,
                fallbackName: null,
                createIfMissing: false,
                preOpenGuard: null,
                static db => db.GetPersistentWatchlistSeed(),
                out PersistentTelemetryWatchSeed seed))
            {
                return seed;
            }
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            // Best-effort read for persistent sandbox cross-reboot watchlist seeding.
        }

        return null;
    }

    public Dictionary<string, CopiedInBaselineEntry>? TryGetCopiedInBaselineFiles(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || Volatile.Read(ref _disposed) != 0)
        {
            return null;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return null;
        }

        try
        {
            if (TryExecuteWithDatabase(
                trimmedId,
                fallbackName: null,
                createIfMissing: false,
                preOpenGuard: null,
                static db => db.GetCopiedInBaselineFiles(),
                out Dictionary<string, CopiedInBaselineEntry> loaded)
                && loaded.Count > 0)
            {
                return loaded;
            }
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            // Best-effort read for offline forensic audit.
        }

        return null;
    }

    public long GetMaxGuestNetworkSequence(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || Volatile.Read(ref _disposed) != 0)
        {
            return 0L;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return 0L;
        }

        try
        {
            if (TryExecuteWithDatabase(
                trimmedId,
                fallbackName: null,
                createIfMissing: false,
                preOpenGuard: null,
                static db => db.GetMaxGuestNetworkSequence(),
                out long maxSeq))
            {
                return maxSeq;
            }
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            // Best-effort read for host network mismatch audit.
        }

        return 0L;
    }

    public long CountGuestNetworkEventsAfterSequence(string sandboxId, long afterSequence)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || Volatile.Read(ref _disposed) != 0)
        {
            return 0L;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return 0L;
        }

        try
        {
            if (TryExecuteWithDatabase(
                trimmedId,
                fallbackName: null,
                createIfMissing: false,
                preOpenGuard: null,
                db => db.CountGuestNetworkEventsAfterSequence(afterSequence),
                out long count))
            {
                return count;
            }
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            // Best-effort read for host network mismatch audit.
        }

        return 0L;
    }

    public long GetMaxHealthMetricId(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || Volatile.Read(ref _disposed) != 0)
        {
            return 0L;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return 0L;
        }

        try
        {
            if (TryExecuteWithDatabase(
                trimmedId,
                fallbackName: null,
                createIfMissing: false,
                preOpenGuard: null,
                static db => db.GetMaxHealthMetricId(),
                out long maxId))
            {
                return maxId;
            }
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            // Best-effort read for host network mismatch audit.
        }

        return 0L;
    }

    public long GetLatestGuestKernelNetworkObservedCount(string sandboxId, long afterHealthMetricId = 0)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || Volatile.Read(ref _disposed) != 0)
        {
            return 0L;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return 0L;
        }

        try
        {
            if (TryExecuteWithDatabase(
                trimmedId,
                fallbackName: null,
                createIfMissing: false,
                preOpenGuard: null,
                db => db.GetLatestGuestKernelNetworkObservedCount(afterHealthMetricId),
                out long observed))
            {
                return observed;
            }
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            // Best-effort read for host network mismatch audit.
        }

        return 0L;
    }

    public int CountUnreportedOfflineFiles(string sandboxId, IReadOnlyList<TelemetryFileEvent> offlineFiles)
    {
        ArgumentNullException.ThrowIfNull(offlineFiles);
        if (offlineFiles.Count == 0)
        {
            return 0;
        }

        if (string.IsNullOrWhiteSpace(sandboxId) || Volatile.Read(ref _disposed) != 0)
        {
            return offlineFiles.Count;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return offlineFiles.Count;
        }

        try
        {
            if (TryExecuteWithDatabase(
                trimmedId,
                fallbackName: null,
                createIfMissing: false,
                preOpenGuard: null,
                db => db.CountUnreportedOfflineFiles(offlineFiles),
                out int unreported))
            {
                return unreported;
            }
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            // If live DB is unreadable/empty, treat offline files as unreported.
        }

        return offlineFiles.Count;
    }

    internal int CountUnreportedOfflineRegistryPersistence(
        string sandboxId,
        IReadOnlyList<OfflineRegistryDiffEntry> offlineEntries)
    {
        ArgumentNullException.ThrowIfNull(offlineEntries);
        if (offlineEntries.Count == 0)
        {
            return 0;
        }

        if (string.IsNullOrWhiteSpace(sandboxId) || Volatile.Read(ref _disposed) != 0)
        {
            return offlineEntries.Count;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return offlineEntries.Count;
        }

        try
        {
            if (TryExecuteWithDatabase(
                trimmedId,
                fallbackName: null,
                createIfMissing: false,
                preOpenGuard: null,
                db => db.CountUnreportedOfflineRegistryPersistence(offlineEntries),
                out int unreported))
            {
                return unreported;
            }
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            // If live DB is unreadable/empty, treat offline persistence entries as unreported.
        }

        return offlineEntries.Count;
    }

    public void RecordHostNetworkEvent(string sandboxId, TelemetryNetworkEvent ev)
    {
        if (string.IsNullOrWhiteSpace(sandboxId)
            || ev is null
            || Volatile.Read(ref _disposed) != 0
            || !HasSufficientTelemetryDiskSpace())
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return;
        }

        string? sandboxName = null;
        string? ownerSid = null;
        if (_runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? running) && running is not null)
        {
            sandboxName = running.Name;
            ownerSid = running.OwnerSid;
        }

        TelemetryNetworkEvent hostEvent = ev with { Source = TelemetrySource.HostNetwork };
        EnqueueCoalescedHostNetworkEvent(trimmedId, sandboxName, ownerSid, hostEvent);
    }

    public void RecordHostSecuritySignal(string sandboxId, TelemetrySecuritySignal signal)
    {
        if (string.IsNullOrWhiteSpace(sandboxId)
            || signal is null
            || Volatile.Read(ref _disposed) != 0
            || !HasSufficientTelemetryDiskSpace())
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return;
        }

        string? sandboxName = null;
        string? ownerSid = null;
        if (_runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? running) && running is not null)
        {
            sandboxName = running.Name;
            ownerSid = running.OwnerSid;
        }

        TelemetrySecuritySignal hostSignal = signal with
        {
            TrustLevel = TelemetryTrustLevel.HostVerified,
            Source = TelemetrySource.HostAudit,
        };
        EnqueueCoalescedHostSecuritySignal(trimmedId, sandboxName, ownerSid, hostSignal);
    }

    private bool HasSufficientTelemetryDiskSpace()
    {
        try
        {
            GuestControlClient.EnsureHostFreeSpaceReserve(_configStore.DataRootPath, MinHostFreeDiskReserveBytes);
            return true;
        }
        catch (IOException)
        {
            return false;
        }
    }

    internal void MergeGuestBatch(
        string sandboxId,
        string sandboxName,
        GuestTelemetryBatch batch,
        Guid? runtimeVmId = null,
        string? ownerSid = null,
        bool isResumingSavedState = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentNullException.ThrowIfNull(batch);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        bool merged;
        lock (GetIngestLock(sandboxId))
        {
            merged = TryExecuteWithDatabase(
                sandboxId,
                sandboxName,
                createIfMissing: true,
                preOpenGuard: null,
                db =>
                {
                    IngestGuestBatchWithDetectionLocked(
                        db,
                        sandboxId,
                        sandboxName,
                        batch,
                        runtimeVmId,
                        Volatile.Read(ref _maxStorageBytes),
                        ownerSid,
                        isResumingSavedState);
                    return true;
                },
                out _,
                ownerSid: ownerSid);
        }

        ObjectDisposedException.ThrowIf(!merged && Volatile.Read(ref _disposed) != 0, this);
    }

    internal void MergeOfflineArtifacts(
        string sandboxId,
        string sandboxName,
        OfflineDiffResult diff,
        DateTimeOffset? scannedAtUtc = null,
        string? ownerSid = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentNullException.ThrowIfNull(diff);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        bool merged;
        lock (GetIngestLock(sandboxId))
        {
            merged = TryExecuteWithDatabase(
                sandboxId,
                sandboxName,
                createIfMissing: true,
                preOpenGuard: null,
                db =>
                {
                    db.MergeOfflineArtifacts(sandboxName, diff, scannedAtUtc, ownerSid);
                    return true;
                },
                out _,
                ownerSid: ownerSid);
        }

        ObjectDisposedException.ThrowIf(!merged && Volatile.Read(ref _disposed) != 0, this);
    }

    public void UpdateSandboxName(string sandboxId, string newName)
    {
        if (Volatile.Read(ref _disposed) != 0
            || string.IsNullOrWhiteSpace(sandboxId)
            || string.IsNullOrWhiteSpace(newName))
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        string trimmedName = newName.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return;
        }

        try
        {
            _ = TryExecuteWithDatabase(
                trimmedId,
                trimmedName,
                createIfMissing: false,
                preOpenGuard: null,
                db =>
                {
                    db.UpdateSandboxName(trimmedName);
                    return true;
                },
                out _);
            _archivedOverviewCache.TryRemove(trimmedId, out _);
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            LogTelemetryMetadataRenameSkipped(_logger, trimmedId, ex);
        }
    }

    public async Task<IpcResponse> HandleGetSandboxTelemetryAsync(
        string requestId,
        string? sandboxId,
        long? afterSequence,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedId);
        }

        bool isRunning = _runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
            && runningSession is not null;
        SandboxProfile? profile = await _configStore.GetSandboxAsync(trimmedId, cancellationToken).ConfigureAwait(false);

        if (isRunning)
        {
            if (!IsAuthorizedForSession(caller, runningSession!))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }
        }
        else if (profile is not null)
        {
            if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }
        }
        else if (TryGetDatabaseOwnerSid(trimmedId, out string? dbOwnerSid))
        {
            if (!IsAuthorizedForSandbox(caller, dbOwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }
        }

        if (isRunning
            && runningSession!.IsTelemetryEnabled
            && !_activeStreamSandboxIds.ContainsKey(trimmedId))
        {
            await PollRunningSessionAsync(runningSession, cancellationToken).ConfigureAwait(false);
        }

        FlushHostFeedIfPending(trimmedId);

        bool hasDiskBacking = isRunning
            || (!string.IsNullOrWhiteSpace(profile?.ActiveVhdxPath) && File.Exists(profile.ActiveVhdxPath));
        bool canOfflineScan = !isRunning && hasDiskBacking;
        bool isArchived = !isRunning && profile is null;
        bool isMonitoringEnabled = isRunning
            ? runningSession!.IsTelemetryEnabled
            : profile?.EnableBehaviorMonitoring
                ?? (await _configStore.GetSettingsAsync(cancellationToken).ConfigureAwait(false)).EnableBehaviorMonitoring;
        string? knownName = runningSession?.Name ?? profile?.Name;
        GuestAgentHealth agentHealth = runningSession?.AgentHealth ?? GuestAgentHealth.Healthy;

        bool hasDb = TryExecuteWithDatabase(
            trimmedId,
            knownName,
            createIfMissing: false,
            preOpenGuard: null,
            db => db.BuildSnapshot(
                knownName ?? db.SandboxName,
                isRunning,
                isArchived ? db.IsMonitoringEnabledMeta : isMonitoringEnabled,
                canOfflineScan,
                afterSequence,
                agentHealth,
                isArchived: isArchived,
                hasDiskBacking: hasDiskBacking),
            out SandboxTelemetrySnapshot snapshot,
            ownerSid: runningSession?.OwnerSid ?? profile?.OwnerSid,
            requireWrite: false);

        if (!isRunning && profile is null && !hasDb)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                ErrorCode: IpcErrorCodes.NotFound);
        }

        if (!hasDb)
        {
            snapshot = new SandboxTelemetrySnapshot(
                SandboxId: trimmedId,
                SandboxName: knownName ?? trimmedId,
                IsRunning: isRunning,
                CanOfflineScan: canOfflineScan,
                HasOfflineScan: false,
                LastOfflineScanUtc: null,
                Processes: [],
                Files: [],
                Registry: [],
                Network: [],
                LastSequence: 0,
                OfflineArtifacts: [],
                ProcessIconsBase64: null,
                DatabaseSizeBytes: 0,
                IsMonitoringEnabled: isMonitoringEnabled,
                AgentHealth: agentHealth,
                IsArchived: isArchived,
                HasDisk: hasDiskBacking);
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            Telemetry: snapshot);
    }

    public async Task<IpcResponse> HandleGetSandboxTelemetrySummaryAsync(
        string requestId,
        string? sandboxId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken,
        string? ifNoneMatchEtag = null)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedId);
        }

        bool isRunning = _runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
            && runningSession is not null;
        SandboxProfile? profile = await _configStore.GetSandboxAsync(trimmedId, cancellationToken).ConfigureAwait(false);

        if (isRunning)
        {
            if (!IsAuthorizedForSession(caller, runningSession!))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }
        }
        else if (profile is not null)
        {
            if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }
        }
        else if (TryGetDatabaseOwnerSid(trimmedId, out string? dbOwnerSid))
        {
            if (!IsAuthorizedForSandbox(caller, dbOwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }
        }

        if (isRunning
            && runningSession!.IsTelemetryEnabled
            && !_activeStreamSandboxIds.ContainsKey(trimmedId))
        {
            await PollRunningSessionAsync(runningSession, cancellationToken).ConfigureAwait(false);
        }

        FlushHostFeedIfPending(trimmedId);

        bool hasDiskBacking = isRunning
            || (!string.IsNullOrWhiteSpace(profile?.ActiveVhdxPath) && File.Exists(profile.ActiveVhdxPath));
        bool canOfflineScan = !isRunning && hasDiskBacking;
        bool isArchived = !isRunning && profile is null;
        bool isMonitoringEnabled = isRunning
            ? runningSession!.IsTelemetryEnabled
            : profile?.EnableBehaviorMonitoring
                ?? (await _configStore.GetSettingsAsync(cancellationToken).ConfigureAwait(false)).EnableBehaviorMonitoring;
        string? knownName = runningSession?.Name ?? profile?.Name;
        GuestAgentHealth agentHealth = runningSession?.AgentHealth ?? GuestAgentHealth.Healthy;
        LifecycleMode? knownLifecycle = runningSession?.LifecycleMode ?? profile?.LifecycleMode;
        long memBytes = ComputeSandboxMemoryCapturesBytes(trimmedId);

        bool hasDb = TryExecuteWithDatabase(
            trimmedId,
            knownName,
            createIfMissing: false,
            preOpenGuard: null,
            db => db.GetSummary(
                knownName ?? db.SandboxName,
                isRunning,
                isArchived ? db.IsMonitoringEnabledMeta : isMonitoringEnabled,
                canOfflineScan,
                agentHealth,
                ifNoneMatchEtag,
                isArchived: isArchived,
                lifecycleModeOverride: knownLifecycle,
                hasDiskBacking: hasDiskBacking,
                extraStorageBytes: memBytes),
            out TelemetrySummaryResponse summary,
            ownerSid: runningSession?.OwnerSid ?? profile?.OwnerSid,
            requireWrite: false);

        if (!isRunning && profile is null && !hasDb)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                ErrorCode: IpcErrorCodes.NotFound);
        }

        if (!hasDb)
        {
            string emptyName = knownName ?? trimmedId;
            string emptyEtag = SandboxTelemetryDatabase.ComputeCompositeEtag(
                lastSequence: 0,
                processRevision: 0,
                analysisRevision: 0,
                reportRevision: 0,
                pruneRevision: 0,
                hasOfflineScan: false,
                isForensicHoldActive: false,
                isRunning: isRunning,
                isMonitoringEnabled: isMonitoringEnabled,
                canOfflineScan: canOfflineScan,
                agentHealth: agentHealth,
                isArchived: isArchived,
                hasDiskBacking: hasDiskBacking,
                sandboxName: emptyName);
            bool notModified = !string.IsNullOrWhiteSpace(ifNoneMatchEtag)
                && string.Equals(ifNoneMatchEtag.Trim(), emptyEtag, StringComparison.Ordinal);

            summary = new TelemetrySummaryResponse(
                SandboxId: trimmedId,
                SandboxName: emptyName,
                IsRunning: isRunning,
                IsMonitoringEnabled: isMonitoringEnabled,
                CanOfflineScan: canOfflineScan,
                HasOfflineScan: false,
                LastOfflineScanUtc: null,
                LastSequence: 0,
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
                Etag: emptyEtag,
                NotModified: notModified,
                IsArchived: isArchived,
                LifecycleMode: knownLifecycle ?? LifecycleMode.Persistent,
                HasDisk: hasDiskBacking,
                TotalStorageBytes: memBytes);
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            TelemetrySummary: summary);
    }

    public async Task<IpcResponse> HandleGetTelemetryOverviewAsync(
        string requestId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken,
        string? ifNoneMatchEtag = null)
    {
        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        bool isAdmin = CheckIsAdmin(caller);
        IReadOnlyList<RunningSandboxInfo> runningVisible = _runtime.GetRunningSandboxesSnapshotForCaller(
            caller,
            isAdmin,
            out _);

        var items = new List<TelemetrySandboxOverviewItem>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < runningVisible.Count; i++)
        {
            RunningSandboxInfo running = runningVisible[i];
            if (running.IsTemplateMaintenance
                || !ResourceIdValidator.IsValidId(running.SandboxId)
                || !seen.Add(running.SandboxId))
            {
                continue;
            }

            if (_runtime.TryGetRunningSession(running.SandboxId, out ActiveSandboxSession? runningSession)
                && runningSession is not null
                && runningSession.IsTelemetryEnabled
                && !_activeStreamSandboxIds.ContainsKey(running.SandboxId))
            {
                await PollRunningSessionAsync(runningSession, cancellationToken).ConfigureAwait(false);
            }

            FlushHostFeedIfPending(running.SandboxId);

            bool includePrimaryIcon = string.IsNullOrWhiteSpace(running.LaunchTargetPath);
            long memBytes = ComputeSandboxMemoryCapturesBytes(running.SandboxId);
            bool hasDb = TryExecuteWithDatabase(
                running.SandboxId,
                running.Name,
                createIfMissing: false,
                preOpenGuard: null,
                db => db.GetOverviewItem(
                    running.IsTelemetryEnabled,
                    includePrimaryIcon,
                    hasDiskBacking: true,
                    extraStorageBytes: memBytes,
                    sandboxNameOverride: running.Name,
                    isArchived: false,
                    lifecycleModeOverride: running.LifecycleMode,
                    launchTargetPathOverride: running.LaunchTargetPath,
                    launchTargetIsDirectoryOverride: running.LaunchTargetIsDirectory == true,
                    startedAtUtcOverride: running.StartedAtUtc),
                out TelemetrySandboxOverviewItem item,
                ownerSid: null,
                requireWrite: false);

            items.Add(hasDb
                ? item
                : new TelemetrySandboxOverviewItem(
                    SandboxId: running.SandboxId,
                    IsMonitoringEnabled: running.IsTelemetryEnabled,
                    ProcessCount: 0,
                    ArtifactCount: 0,
                    ExtractableArtifactCount: 0,
                    PersistenceCount: 0,
                    BlockedNetworkCount: 0,
                    SandboxName: running.Name,
                    IsArchived: false,
                    LifecycleMode: running.LifecycleMode,
                    HasDisk: true,
                    StorageSizeBytes: memBytes,
                    LaunchTargetPath: running.LaunchTargetPath,
                    LaunchTargetIsDirectory: running.LaunchTargetIsDirectory == true,
                    StartedAtUtc: running.StartedAtUtc));
        }

        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            SandboxProfile profile = state.Sandboxes[i];
            if (!ResourceIdValidator.IsValidId(profile.Id)
                || !seen.Add(profile.Id)
                || !IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                continue;
            }

            FlushHostFeedIfPending(profile.Id);

            bool isMonitoringEnabled = profile.EnableBehaviorMonitoring ?? state.Settings.EnableBehaviorMonitoring;
            bool includePrimaryIcon = string.IsNullOrWhiteSpace(profile.LaunchTargetPath);
            bool hasDisk = !string.IsNullOrWhiteSpace(profile.ActiveVhdxPath) && File.Exists(profile.ActiveVhdxPath);
            long memBytes = ComputeSandboxMemoryCapturesBytes(profile.Id);
            bool hasDb = TryExecuteWithDatabase(
                profile.Id,
                profile.Name,
                createIfMissing: false,
                preOpenGuard: null,
                db => db.GetOverviewItem(
                    isMonitoringEnabled,
                    includePrimaryIcon,
                    hasDiskBacking: hasDisk,
                    extraStorageBytes: memBytes,
                    sandboxNameOverride: profile.Name,
                    isArchived: false,
                    lifecycleModeOverride: profile.LifecycleMode,
                    launchTargetPathOverride: profile.LaunchTargetPath,
                    launchTargetIsDirectoryOverride: profile.LaunchTargetIsDirectory == true,
                    startedAtUtcOverride: profile.CreatedAtUtc),
                out TelemetrySandboxOverviewItem item,
                ownerSid: profile.OwnerSid,
                requireWrite: false);

            items.Add(hasDb
                ? item
                : new TelemetrySandboxOverviewItem(
                    SandboxId: profile.Id,
                    IsMonitoringEnabled: isMonitoringEnabled,
                    ProcessCount: 0,
                    ArtifactCount: 0,
                    ExtractableArtifactCount: 0,
                    PersistenceCount: 0,
                    BlockedNetworkCount: 0,
                    SandboxName: profile.Name,
                    IsArchived: false,
                    LifecycleMode: profile.LifecycleMode,
                    HasDisk: hasDisk,
                    StorageSizeBytes: memBytes,
                    LaunchTargetPath: profile.LaunchTargetPath,
                    LaunchTargetIsDirectory: profile.LaunchTargetIsDirectory == true,
                    StartedAtUtc: profile.CreatedAtUtc));
        }

        AppendArchivedOverviewItems(caller, seen, items);

        string etag = SandboxTelemetryDatabase.ComputeOverviewEtag(items);
        if (!string.IsNullOrWhiteSpace(ifNoneMatchEtag)
            && string.Equals(ifNoneMatchEtag.Trim(), etag, StringComparison.Ordinal))
        {
            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                TelemetryOverview: new TelemetryOverviewResponse([], Etag: etag, NotModified: true));
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            TelemetryOverview: new TelemetryOverviewResponse(items, Etag: etag, NotModified: false));
    }

    public async Task<IpcResponse> HandleQuerySandboxTelemetryPageAsync(
        string requestId,
        TelemetryPageQueryRequest? queryRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (queryRequest is null || string.IsNullOrWhiteSpace(queryRequest.SandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedId = queryRequest.SandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedId);
        }

        bool isRunning = _runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
            && runningSession is not null;
        SandboxProfile? profile = await _configStore.GetSandboxAsync(trimmedId, cancellationToken).ConfigureAwait(false);

        if (isRunning)
        {
            if (!IsAuthorizedForSession(caller, runningSession!))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }
        }
        else if (profile is not null)
        {
            if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }
        }
        else if (TryGetDatabaseOwnerSid(trimmedId, out string? dbOwnerSid))
        {
            if (!IsAuthorizedForSandbox(caller, dbOwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }
        }

        if (isRunning
            && runningSession!.IsTelemetryEnabled
            && !_activeStreamSandboxIds.ContainsKey(trimmedId))
        {
            await PollRunningSessionAsync(runningSession, cancellationToken).ConfigureAwait(false);
        }

        FlushHostFeedIfPending(trimmedId);

        bool hasDiskBacking = isRunning
            || (!string.IsNullOrWhiteSpace(profile?.ActiveVhdxPath) && File.Exists(profile.ActiveVhdxPath));
        long queryStartedAt = Stopwatch.GetTimestamp();
        bool hasDb = TryExecuteWithDatabase(
            trimmedId,
            profile?.Name,
            createIfMissing: false,
            preOpenGuard: null,
            db => db.QueryPage(queryRequest, hasDiskBacking),
            out TelemetryPageResponse pageResponse,
            ownerSid: runningSession?.OwnerSid ?? profile?.OwnerSid,
            requireWrite: false);
        if (hasDb && _logger.IsEnabled(LogLevel.Debug))
        {
            double elapsedMs = Stopwatch.GetElapsedTime(queryStartedAt).TotalMilliseconds;
            LogTelemetryPageQueried(
                _logger,
                trimmedId,
                queryRequest.Tab,
                pageResponse.Page,
                pageResponse.TotalCount,
                elapsedMs);
        }

        if (!isRunning && profile is null && !hasDb)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                ErrorCode: IpcErrorCodes.NotFound);
        }

        if (!hasDb)
        {
            int maxPageSize = queryRequest.Tab == TelemetryPageTab.ProcessTree
                ? SandboxTelemetryDatabase.MaxProcessTreePageSize
                : SandboxTelemetryDatabase.MaxPageSize;
            int clampedPageSize = Math.Clamp(
                queryRequest.PageSize <= 0 ? SandboxTelemetryDatabase.DefaultPageSize : queryRequest.PageSize,
                1,
                maxPageSize);
            pageResponse = new TelemetryPageResponse(
                SandboxId: trimmedId,
                Tab: queryRequest.Tab,
                Page: 1,
                PageSize: clampedPageSize,
                TotalCount: 0,
                TotalPages: 1,
                LastSequence: 0);
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            TelemetryPage: pageResponse);
    }

    public async Task<IpcResponse> HandleQueryUnifiedBehaviorPageAsync(
        string requestId,
        UnifiedBehaviorPageRequest? queryRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (queryRequest is null || string.IsNullOrWhiteSpace(queryRequest.SandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string trimmedId = queryRequest.SandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedId);
        }

        bool isRunning = _runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
            && runningSession is not null;
        SandboxProfile? profile = await _configStore.GetSandboxAsync(trimmedId, cancellationToken).ConfigureAwait(false);

        if (isRunning)
        {
            if (!IsAuthorizedForSession(caller, runningSession!))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }
        }
        else if (profile is not null)
        {
            if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }
        }
        else if (TryGetDatabaseOwnerSid(trimmedId, out string? dbOwnerSid))
        {
            if (!IsAuthorizedForSandbox(caller, dbOwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }
        }

        if (isRunning
            && runningSession!.IsTelemetryEnabled
            && !_activeStreamSandboxIds.ContainsKey(trimmedId))
        {
            await PollRunningSessionAsync(runningSession, cancellationToken).ConfigureAwait(false);
        }

        FlushHostFeedIfPending(trimmedId);

        bool hasDiskBacking = isRunning
            || (!string.IsNullOrWhiteSpace(profile?.ActiveVhdxPath) && File.Exists(profile.ActiveVhdxPath));

        bool hasDb = TryExecuteWithDatabase(
            trimmedId,
            profile?.Name,
            createIfMissing: false,
            preOpenGuard: null,
            db => db.QueryUnifiedBehaviorPage(queryRequest, hasDiskBacking),
            out UnifiedBehaviorPageResponse pageResponse,
            ownerSid: runningSession?.OwnerSid ?? profile?.OwnerSid,
            requireWrite: false);

        if (!isRunning && profile is null && !hasDb)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                ErrorCode: IpcErrorCodes.NotFound);
        }

        if (!hasDb)
        {
            int clampedPageSize = Math.Clamp(
                queryRequest.PageSize <= 0 ? SandboxTelemetryDatabase.DefaultPageSize : queryRequest.PageSize,
                1,
                SandboxTelemetryDatabase.MaxPageSize);
            pageResponse = new UnifiedBehaviorPageResponse(
                SandboxId: trimmedId,
                Domain: queryRequest.Domain,
                Page: 1,
                PageSize: clampedPageSize,
                TotalCount: 0,
                TotalPages: 1,
                LastSequence: 0,
                Items: []);
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            UnifiedBehaviorPage: pageResponse);
    }

    public async Task<IpcResponse> HandleGetUnifiedBehaviorEvidenceAsync(
        string requestId,
        UnifiedBehaviorEvidenceRequest? evidenceRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (evidenceRequest is null || string.IsNullOrWhiteSpace(evidenceRequest.SandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string trimmedId = evidenceRequest.SandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedId);
        }

        bool isRunning = _runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
            && runningSession is not null;
        SandboxProfile? profile = await _configStore.GetSandboxAsync(trimmedId, cancellationToken).ConfigureAwait(false);

        if (isRunning)
        {
            if (!IsAuthorizedForSession(caller, runningSession!))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }
        }
        else if (profile is not null)
        {
            if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }
        }
        else if (TryGetDatabaseOwnerSid(trimmedId, out string? dbOwnerSid))
        {
            if (!IsAuthorizedForSandbox(caller, dbOwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }
        }

        bool hasDb = TryExecuteWithDatabase(
            trimmedId,
            profile?.Name,
            createIfMissing: false,
            preOpenGuard: null,
            db => db.GetUnifiedBehaviorEvidence(evidenceRequest),
            out UnifiedBehaviorEvidenceResponse evidenceResponse,
            ownerSid: runningSession?.OwnerSid ?? profile?.OwnerSid,
            requireWrite: false);

        if (!isRunning && profile is null && !hasDb)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                ErrorCode: IpcErrorCodes.NotFound);
        }

        if (!hasDb)
        {
            evidenceResponse = new UnifiedBehaviorEvidenceResponse(trimmedId, evidenceRequest.UnifiedSeq, []);
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            UnifiedBehaviorEvidence: evidenceResponse);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        lock (_idleTimerLock)
        {
            _nextIdleEvictionDueTimestamp = 0;
            _idleEvictionTimer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        }

        _idleEvictionTimer.Dispose();

        List<SandboxDbSlot> snapshot;
        lock (_dbMapLock)
        {
            snapshot = [.. _dbSlots.Values];
            _dbSlots.Clear();
        }

        for (int i = 0; i < snapshot.Count; i++)
        {
            SandboxDbSlot slot = snapshot[i];
            lock (slot.SyncRoot)
            {
                WaitForClosingClearedLocked(slot);
                if (slot.IsRetired)
                {
                    continue;
                }

                slot.IsClosing = true;
                try
                {
                    WaitForActiveUsersDrainedLocked(slot);
                    slot.Database?.Dispose();
                    slot.Database = null;
                    slot.IsRetired = true;
                }
                finally
                {
                    slot.IsClosing = false;
                    Monitor.PulseAll(slot.SyncRoot);
                }
            }
        }

        // Do not dispose SemaphoreSlim entries because in-flight PollRunningSessionAsync
        // calls may still execute finally { pollGate.Release(); }. SemaphoreSlim without
        // AvailableWaitHandle allocates no OS kernel wait handles.
        _pollGates.Clear();

        foreach (SandboxMemoryArtifactState artifactState in _memoryArtifactStates.Values)
        {
            artifactState.ClearInFlight();
        }

        _memoryArtifactStates.Clear();
        DisposeDetectionResources();
        _modelProtocolClients.Dispose();
    }

    private static void WaitForClosingClearedLocked(SandboxDbSlot slot)
    {
        while (slot.IsClosing && !slot.IsRetired)
        {
            _ = Monitor.Wait(slot.SyncRoot, 50);
        }
    }

    private static void WaitForActiveUsersDrainedLocked(SandboxDbSlot slot)
    {
        while (slot.ActiveUsers > 0)
        {
            _ = Monitor.Wait(slot.SyncRoot, 50);
        }
    }

    private bool TryExecuteWithDatabase<T>(
        string sandboxId,
        string? fallbackName,
        bool createIfMissing,
        Func<bool>? preOpenGuard,
        Func<SandboxTelemetryDatabase, T> action,
        out T result,
        string? ownerSid = null,
        bool releaseIfIdleAfter = false,
        bool requireWrite = true)
    {
        string trimmedId = sandboxId.Trim();
        while (true)
        {
            SandboxDbSlot slot;
            lock (_dbMapLock)
            {
                if (Volatile.Read(ref _disposed) != 0)
                {
                    result = default!;
                    return false;
                }

                if (!_dbSlots.TryGetValue(trimmedId, out SandboxDbSlot? existing))
                {
                    existing = new SandboxDbSlot();
                    _dbSlots[trimmedId] = existing;
                }

                slot = existing;
            }

            SandboxTelemetryDatabase db;
            lock (slot.SyncRoot)
            {
                if (slot.IsRetired)
                {
                    continue;
                }

                if (slot.IsClosing)
                {
                    _ = Monitor.Wait(slot.SyncRoot, 50);
                    continue;
                }

                if (Volatile.Read(ref _disposed) != 0)
                {
                    result = default!;
                    return false;
                }

                if (preOpenGuard is not null && !preOpenGuard())
                {
                    if (slot.Database is null && slot.ActiveUsers == 0)
                    {
                        RetireEmptySlotLocked(trimmedId, slot);
                    }

                    result = default!;
                    return false;
                }

                bool effectiveRequireWrite = requireWrite || createIfMissing || _runtime.IsRunning(trimmedId);

                // Atomic RO -> RW slot upgrade when a write operation (e.g. GenerateReport, Rename,
                // RunOfflineDiskScan, or sandbox restart) arrives while an archived DB is open ReadOnly.
                if (slot.Database is not null && slot.Database.IsReadOnly && effectiveRequireWrite)
                {
                    slot.IsClosing = true;
                    try
                    {
                        WaitForActiveUsersDrainedLocked(slot);
                        if (slot.IsRetired || Volatile.Read(ref _disposed) != 0)
                        {
                            continue;
                        }

                        if (slot.Database is not null && slot.Database.IsReadOnly)
                        {
                            string upgradeDbPath = slot.Database.DbPath;
                            string upgradeName = fallbackName ?? slot.Database.SandboxName;
                            string? upgradeOwner = ownerSid ?? slot.Database.OwnerSid;
                            slot.Database.Dispose();
                            slot.Database = null;
                            slot.Database = OpenOrRecoverDatabaseLocked(trimmedId, upgradeName, upgradeDbPath, upgradeOwner, out _, readOnly: false);
                        }
                    }
                    finally
                    {
                        slot.IsClosing = false;
                        Monitor.PulseAll(slot.SyncRoot);
                    }
                }

                if (slot.Database is null)
                {
                    string dbPath = SandboxTelemetryDatabase.GetDatabasePath(_configStore.DataRootPath, trimmedId);
                    if (!createIfMissing && !File.Exists(dbPath))
                    {
                        if (slot.ActiveUsers == 0)
                        {
                            RetireEmptySlotLocked(trimmedId, slot);
                        }

                        result = default!;
                        return false;
                    }

                    slot.Database = OpenOrRecoverDatabaseLocked(
                        trimmedId,
                        fallbackName ?? trimmedId,
                        dbPath,
                        ownerSid,
                        out _,
                        readOnly: !effectiveRequireWrite);
                }

                db = slot.Database;
                slot.ActiveUsers++;
            }

            // Execute DB work outside slot.SyncRoot so concurrent WAL ReadOnly queries never block behind writers.
            bool activeUserReleased = false;
            try
            {
                result = action(db);
                Volatile.Write(ref slot.LastAccessedTimestamp, Stopwatch.GetTimestamp());
                if (!releaseIfIdleAfter && !_runtime.IsRunning(trimmedId))
                {
                    ScheduleIdleEvictionIfNeeded(IdleDatabaseTimeout);
                }

                return true;
            }
            catch (SqliteException ex) when (SqliteDatabaseSupport.IsCorruptionError(ex))
            {
                bool shouldRetryLoop = false;
                SandboxTelemetryDatabase? recoveredDb = null;
                lock (slot.SyncRoot)
                {
                    slot.ActiveUsers--;
                    activeUserReleased = true;
                    if (slot.IsClosing || slot.IsRetired || !ReferenceEquals(slot.Database, db))
                    {
                        if (slot.ActiveUsers == 0)
                        {
                            Monitor.PulseAll(slot.SyncRoot);
                        }

                        shouldRetryLoop = true;
                    }
                    else
                    {
                        slot.IsClosing = true;
                        try
                        {
                            WaitForActiveUsersDrainedLocked(slot);

                            string dbPath = db.DbPath;
                            string? knownOwnerSid = !string.IsNullOrWhiteSpace(ownerSid) ? ownerSid : db.OwnerSid;
                            db.Dispose();
                            slot.Database = null;

                            if (slot.IsRetired || Volatile.Read(ref _disposed) != 0)
                            {
                                shouldRetryLoop = true;
                            }
                            else
                            {
                                string quarantinedPath = SqliteDatabaseSupport.QuarantineDatabaseFiles(dbPath);
                                RecordTelemetryDatabaseQuarantined(trimmedId, fallbackName ?? trimmedId, dbPath, quarantinedPath, ex, knownOwnerSid);

                                recoveredDb = new SandboxTelemetryDatabase(trimmedId, fallbackName ?? trimmedId, dbPath, _logger);
                                slot.Database = recoveredDb;
                                slot.ActiveUsers++;
                                activeUserReleased = false;
                            }
                        }
                        finally
                        {
                            slot.IsClosing = false;
                            Monitor.PulseAll(slot.SyncRoot);
                        }
                    }
                }

                if (shouldRetryLoop)
                {
                    continue;
                }

                result = action(recoveredDb!);
                Volatile.Write(ref slot.LastAccessedTimestamp, Stopwatch.GetTimestamp());
                if (!releaseIfIdleAfter && !_runtime.IsRunning(trimmedId))
                {
                    ScheduleIdleEvictionIfNeeded(IdleDatabaseTimeout);
                }

                return true;
            }
            finally
            {
                if (!activeUserReleased)
                {
                    bool scheduleDeferredEviction = false;
                    lock (slot.SyncRoot)
                    {
                        slot.ActiveUsers--;
                        if (releaseIfIdleAfter)
                        {
                            if (slot.ActiveUsers == 0
                                && !slot.IsClosing
                                && !slot.IsRetired
                                && slot.Database is not null
                                && !_runtime.IsRunning(trimmedId))
                            {
                                slot.Database.Dispose();
                                slot.Database = null;
                                RetireEmptySlotLocked(trimmedId, slot);
                            }
                            else if (slot.ActiveUsers > 0 && !_runtime.IsRunning(trimmedId))
                            {
                                scheduleDeferredEviction = true;
                            }
                        }

                        if (slot.ActiveUsers == 0)
                        {
                            Monitor.PulseAll(slot.SyncRoot);
                        }
                    }

                    if (scheduleDeferredEviction)
                    {
                        ScheduleIdleEvictionIfNeeded(IdleDatabaseTimeout);
                    }
                }
            }
        }
    }

    private SandboxTelemetryDatabase OpenOrRecoverDatabaseLocked(
        string sandboxId,
        string sandboxName,
        string dbPath,
        string? ownerSid,
        out bool quarantined,
        bool readOnly = false)
    {
        quarantined = false;
        try
        {
            var db = new SandboxTelemetryDatabase(sandboxId, sandboxName, dbPath, _logger, readOnly: readOnly);
            if (readOnly && db.LoadedSchemaVersion < 6)
            {
                // Stopped/archived pre-v6 databases require one-time transactional DDL migration
                // (creating sandbox_counters, detection_reports, unified_events, etc.) before querying.
                db.Dispose();
                db = new SandboxTelemetryDatabase(sandboxId, sandboxName, dbPath, _logger, readOnly: false);
            }

            return db;
        }
        catch (SqliteException ex) when (SqliteDatabaseSupport.IsCorruptionError(ex))
        {
            quarantined = true;
            string quarantinedPath = SqliteDatabaseSupport.QuarantineDatabaseFiles(dbPath);
            RecordTelemetryDatabaseQuarantined(sandboxId, sandboxName, dbPath, quarantinedPath, ex, ownerSid);
            return new SandboxTelemetryDatabase(sandboxId, sandboxName, dbPath, _logger, readOnly: false);
        }
    }

    private void RecordTelemetryDatabaseQuarantined(
        string sandboxId,
        string sandboxName,
        string dbPath,
        string quarantinedPath,
        SqliteException exception,
        string? ownerSid)
    {
        _pollCursors.TryRemove(sandboxId.Trim(), out _);
        const string BuiltinAdministratorsSidValue = "S-1-5-32-544";

        string effectiveOwnerSid = !string.IsNullOrWhiteSpace(ownerSid)
            ? ownerSid.Trim()
            : (_runtime.TryGetRunningSession(sandboxId, out ActiveSandboxSession? running)
                && running is not null
                && !string.IsNullOrWhiteSpace(running.OwnerSid)
                    ? running.OwnerSid
                    : BuiltinAdministratorsSidValue);

        LogTelemetryDatabaseQuarantined(_logger, sandboxId, dbPath, quarantinedPath, exception.SqliteErrorCode, exception);
        _activityLog?.Record(
            ActivityCategory.System,
            ActivitySeverity.Warning,
            $"Reset unreadable telemetry database ({sandboxName})",
            "Quarantined incompatible or corrupt telemetry file and created a clean database.",
            sandboxId,
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"sandboxId={sandboxId}\ndbPath={dbPath}\nquarantinedPath={quarantinedPath}\nsqliteErrorCode={exception.SqliteErrorCode}\nerror={exception.Message}"),
            ownerSid: effectiveOwnerSid);
    }

    private void ScheduleIdleEvictionIfNeeded(TimeSpan delay)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        TimeSpan effectiveDelay = delay < TimeSpan.FromMilliseconds(50)
            ? TimeSpan.FromMilliseconds(50)
            : delay;
        long nowTs = Stopwatch.GetTimestamp();
        long desiredDueTs = nowTs + (long)(effectiveDelay.TotalSeconds * Stopwatch.Frequency);

        lock (_idleTimerLock)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            if (_nextIdleEvictionDueTimestamp != 0 && _nextIdleEvictionDueTimestamp <= desiredDueTs)
            {
                return;
            }

            _nextIdleEvictionDueTimestamp = desiredDueTs;
            try
            {
                _idleEvictionTimer.Change(effectiveDelay, Timeout.InfiniteTimeSpan);
            }
            catch (ObjectDisposedException)
            {
                _nextIdleEvictionDueTimestamp = 0;
            }
        }
    }

    private void EvictIdleDatabasesCallback(object? state)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        lock (_idleTimerLock)
        {
            _nextIdleEvictionDueTimestamp = 0;
        }

        List<KeyValuePair<string, SandboxDbSlot>> snapshot;
        lock (_dbMapLock)
        {
            if (Volatile.Read(ref _disposed) != 0 || _dbSlots.Count == 0)
            {
                return;
            }

            snapshot = [.. _dbSlots];
        }

        TimeSpan timeout = IdleDatabaseTimeout;
        TimeSpan? earliestRemaining = null;

        for (int i = 0; i < snapshot.Count; i++)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            string sandboxId = snapshot[i].Key;
            SandboxDbSlot slot = snapshot[i].Value;

            if (_runtime.IsRunning(sandboxId))
            {
                continue;
            }

            if (!Monitor.TryEnter(slot.SyncRoot))
            {
                TimeSpan retry = timeout < TimeSpan.FromSeconds(5) ? timeout : TimeSpan.FromSeconds(5);
                if (!earliestRemaining.HasValue || retry < earliestRemaining.Value)
                {
                    earliestRemaining = retry;
                }

                continue;
            }

            try
            {
                if (Volatile.Read(ref _disposed) != 0
                    || slot.IsRetired
                    || slot.IsClosing
                    || slot.Database is null
                    || _runtime.IsRunning(sandboxId))
                {
                    continue;
                }

                if (slot.ActiveUsers > 0)
                {
                    TimeSpan retry = timeout < TimeSpan.FromSeconds(5) ? timeout : TimeSpan.FromSeconds(5);
                    if (!earliestRemaining.HasValue || retry < earliestRemaining.Value)
                    {
                        earliestRemaining = retry;
                    }

                    continue;
                }

                long lastAccessTs = Volatile.Read(ref slot.LastAccessedTimestamp);
                TimeSpan elapsed = lastAccessTs > 0
                    ? Stopwatch.GetElapsedTime(lastAccessTs)
                    : timeout;

                if (elapsed < timeout)
                {
                    TimeSpan remaining = timeout - elapsed;
                    if (!earliestRemaining.HasValue || remaining < earliestRemaining.Value)
                    {
                        earliestRemaining = remaining;
                    }

                    continue;
                }

                slot.Database.CheckpointAndShrinkMemory();
                slot.Database.Dispose();
                slot.Database = null;
                RetireEmptySlotLocked(sandboxId, slot);
                Monitor.PulseAll(slot.SyncRoot);
                _pollGates.TryRemove(sandboxId, out _);
            }
            finally
            {
                Monitor.Exit(slot.SyncRoot);
            }
        }

        if (earliestRemaining.HasValue)
        {
            ScheduleIdleEvictionIfNeeded(earliestRemaining.Value);
        }
    }

    private void RetireEmptySlotLocked(string trimmedId, SandboxDbSlot slot)
    {
        slot.IsRetired = true;
        lock (_dbMapLock)
        {
            if (_dbSlots.TryGetValue(trimmedId, out SandboxDbSlot? current)
                && ReferenceEquals(current, slot))
            {
                _dbSlots.Remove(trimmedId);
            }
        }
    }

    private bool CheckIsAdmin(CallerIdentityInfo caller)
    {
        return caller.IsElevatedAdmin || (_isEffectiveAdmin is not null && _isEffectiveAdmin(caller));
    }

    private bool IsAuthorizedForSandbox(CallerIdentityInfo caller, string? ownerSid)
    {
        if (CheckIsAdmin(caller))
        {
            return true;
        }

        if (_isEffectiveAdmin is null && string.IsNullOrWhiteSpace(ownerSid))
        {
            return true;
        }

        return HostEnvironmentService.IsOwnedByCaller(ownerSid, caller.Sid);
    }

    private bool IsAuthorizedForSession(CallerIdentityInfo caller, ActiveSandboxSession session)
    {
        if (session.IsTemplateMaintenance)
        {
            return CheckIsAdmin(caller);
        }

        return IsAuthorizedForSandbox(caller, session.OwnerSid);
    }

    private bool TryGetDatabaseOwnerSid(string sandboxId, out string? ownerSid)
    {
        return TryExecuteWithDatabase(
            sandboxId,
            fallbackName: null,
            createIfMissing: false,
            preOpenGuard: null,
            db => db.OwnerSid,
            out ownerSid,
            requireWrite: false);
    }

    [LoggerMessage(
        EventId = 2321,
        Level = LogLevel.Warning,
        Message = "Telemetry database for sandbox {SandboxId} ('{DbPath}') failed with SQLite error {SqliteErrorCode}; quarantined to '{QuarantinedPath}' and recreated.")]
    private static partial void LogTelemetryDatabaseQuarantined(
        ILogger logger,
        string sandboxId,
        string dbPath,
        string quarantinedPath,
        int sqliteErrorCode,
        Exception exception);

    [LoggerMessage(
        EventId = 2326,
        Level = LogLevel.Debug,
        Message = "Queried telemetry page for sandbox {SandboxId} (tab={Tab}, page={Page}, total={TotalCount}) in {ElapsedMs:F1} ms.")]
    private static partial void LogTelemetryPageQueried(
        ILogger logger,
        string sandboxId,
        TelemetryPageTab tab,
        int page,
        int totalCount,
        double elapsedMs);

    [LoggerMessage(
        EventId = 2327,
        Level = LogLevel.Debug,
        Message = "Skipped telemetry metadata rename for sandbox '{SandboxId}'.")]
    private static partial void LogTelemetryMetadataRenameSkipped(
        ILogger logger,
        string sandboxId,
        Exception exception);
}
