using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;

namespace Sandvisor.Service.Orchestration;

internal interface IOfflineVolumeMount : IDisposable
{
    string VolumeRootPath { get; }
}

internal sealed partial class SandboxTelemetryCoordinator : IDisposable
{
    private sealed class ReadOnlyVhdxVolumeAdapter(ReadOnlyVhdxVolumeMount mount) : IOfflineVolumeMount
    {
        public string VolumeRootPath => mount.VolumeRootPath;

        public void Dispose() => mount.Dispose();
    }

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

    private sealed record StagedArtifact(
        string OriginalGuestPath,
        string StagedHostPath,
        string LeafFileName,
        long SizeBytes,
        string Sha256,
        DateTimeOffset TimestampUtc);

    internal sealed record MemoryArtifactIngestResult(
        string HostFilePath,
        string Sha256Hex,
        long WrittenBytes,
        bool IsPe,
        bool Is64Bit,
        bool IsDotNet,
        bool WasUnmapped,
        int SectionCount);

    private sealed class InFlightMemoryArtifact : IDisposable
    {
        public required string ArtifactId;
        public required int ProcessId;
        public required ulong ProcessStartKey;
        public required string? ProcessName;
        public required ulong BaseAddress;
        public required uint Reason;
        public required string ExpectedSha256Hex;
        public required int TotalLength;
        public required MemoryStream Stream;
        public required DateTimeOffset TimestampUtc;
        public required long LastActivityTimestamp;

        public void Dispose() => Stream.Dispose();
    }

    private sealed class SandboxMemoryArtifactState
    {
        public Lock SyncRoot { get; } = new();
        public Dictionary<string, InFlightMemoryArtifact> InFlight { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> CompletedSha256 { get; } = new(StringComparer.OrdinalIgnoreCase);
        public int CompletedCount;
        public long CompletedBytes;
        public int AttemptCount;
        public long IngestedChunkBytes;

        public void ClearInFlight()
        {
            lock (SyncRoot)
            {
                foreach (InFlightMemoryArtifact entry in InFlight.Values)
                {
                    entry.Dispose();
                }

                InFlight.Clear();
            }
        }
    }

    private const string ArtifactsDirectoryName = "artifacts";
    private const string DumpsDirectoryName = "dumps";
    private const string MemoryCapturesDirectoryName = "memcaptures";
    private const int MaxHostMemoryArtifactBytes = TelemetryStreamProtocol.MaxMemoryArtifactTotalBytes;
    private const int MaxHostMemoryArtifactsPerSandbox = 64;
    private const long MaxHostMemoryArtifactTotalBytesPerSandbox = 128L * 1024 * 1024;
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
    private const long MinArtifactBudgetChargeBytes = 4L * 1024L;
    private const int MaxManifestSkippedEntries = 200;
    private const long FreeSpaceCheckIntervalBytes = 32L * 1024 * 1024;
    private const long MaxMemoryDumpBytes = 8L * 1024 * 1024 * 1024;
    private const long MinHostFreeDiskReserveBytes = 1024L * 1024 * 1024;

    private static readonly TimeSpan s_memoryDumpTransferTimeout = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan s_inFlightMemoryArtifactTtl = TimeSpan.FromSeconds(30);

    private static readonly TimeSpan s_defaultIdleDatabaseTimeout = TimeSpan.FromSeconds(90);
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
        Func<CallerIdentityInfo, bool>? isEffectiveAdmin = null)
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
        _idleEvictionTimer = new Timer(
            EvictIdleDatabasesCallback,
            state: null,
            dueTime: Timeout.InfiniteTimeSpan,
            period: Timeout.InfiniteTimeSpan);
        _runtime.AttachTelemetryAuditReaders(
            GetMaxGuestNetworkSequence,
            CountGuestNetworkEventsAfterSequence,
            TryGetCopiedInBaselineFiles,
            CountUnreportedOfflineFiles,
            TryGetPersistentWatchlistSeed);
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

                _pollGates.TryRemove(trimmedId, out _);
                _pollCursors.TryRemove(trimmedId, out _);
                ClearMemoryArtifactState(trimmedId);

                TryDeleteSandboxMemoryCapturesDirectory(trimmedId);
                return;
            }
        }
    }

    public void MarkSandboxStopped(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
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

                    if (slot.Database is null)
                    {
                        string dbPath = SandboxTelemetryDatabase.GetDatabasePath(_configStore.DataRootPath, trimmedId);
                        if (!File.Exists(dbPath))
                        {
                            RetireEmptySlotLocked(trimmedId, slot);
                            _pollGates.TryRemove(trimmedId, out _);
                            _pollCursors.TryRemove(trimmedId, out _);
                            ClearMemoryArtifactState(trimmedId);
                            return;
                        }

                        slot.Database = OpenOrRecoverDatabaseLocked(trimmedId, trimmedId, dbPath, ownerSid: null);
                    }

                    try
                    {
                        _ = slot.Database.MarkRunningProcessesExited();
                    }
                    catch (SqliteException ex)
                    {
                        string dbPath = slot.Database.DbPath;
                        string? knownOwnerSid = slot.Database.OwnerSid;
                        slot.Database.Dispose();
                        slot.Database = null;

                        string quarantinedPath = SandboxTelemetryDatabase.QuarantineDatabaseFiles(dbPath);
                        RecordTelemetryDatabaseQuarantined(trimmedId, trimmedId, dbPath, quarantinedPath, ex, knownOwnerSid);
                    }

                    // Release SQLite page cache, WAL/SHM handles, and native memory promptly once the sandbox stops.
                    if (slot.Database is not null)
                    {
                        slot.Database.CheckpointAndShrinkMemory();
                        slot.Database.Dispose();
                        slot.Database = null;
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

                return;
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

            if (!IsSessionStillActive())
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
                || (batch.HealthMetrics is { Count: > 0 })
                || (batch.ProcessIconsBase64 is { Count: > 0 });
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

            bool merged = TryExecuteWithDatabase(
                session.SandboxId,
                session.Name,
                createIfMissing: shouldCreateDb,
                preOpenGuard: IsSessionStillActive,
                db =>
                {
                    db.MergeGuestBatch(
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

                    long committedGuestSeq = Math.Max(cursor.LastGuestSequence, effectiveBatch.LastSequence);
                    if (HasSufficientTelemetryDiskSpace())
                    {
                        if (TryExecuteWithDatabase(
                            trimmedId,
                            effectiveName,
                            createIfMissing: true,
                            preOpenGuard: IsStreamStillActive,
                            db =>
                            {
                                db.MergeGuestBatch(
                                    effectiveName,
                                    effectiveBatch,
                                    runtimeVmId,
                                    Volatile.Read(ref _maxStorageBytes),
                                    effectiveOwnerSid,
                                    isResumingSavedState);
                                return db.LastGuestSequence;
                            },
                            out long dbSeq,
                            ownerSid: effectiveOwnerSid))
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
        _ = TryExecuteWithDatabase(
            trimmedId,
            fallbackName: sandboxName,
            createIfMissing: true,
            preOpenGuard: null,
            db =>
            {
                db.InsertHostNetworkEvent(hostEvent, Volatile.Read(ref _maxStorageBytes));
                return true;
            },
            out _,
            ownerSid: ownerSid);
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
        _ = TryExecuteWithDatabase(
            trimmedId,
            fallbackName: sandboxName,
            createIfMissing: true,
            preOpenGuard: null,
            db =>
            {
                db.InsertHostSecuritySignal(hostSignal);
                return true;
            },
            out _,
            ownerSid: ownerSid);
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

    internal MemoryArtifactIngestResult? IngestMemoryArtifactChunk(
        string sandboxId,
        string sandboxName,
        TelemetryMemoryArtifactChunk chunk,
        string? ownerSid = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentNullException.ThrowIfNull(chunk);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        string trimmedId = sandboxId.Trim();
        string effectiveName = string.IsNullOrWhiteSpace(sandboxName) ? trimmedId : sandboxName.Trim();
        return IngestMemoryArtifactChunkInternal(trimmedId, effectiveName, chunk, ownerSid, preOpenGuard: null);
    }

    internal string GetSandboxMemoryCapturesDirectoryPath(string sandboxId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        return Path.Combine(
            Path.GetFullPath(_configStore.DataRootPath),
            "telemetry",
            MemoryCapturesDirectoryName,
            SandboxTelemetryDatabase.SanitizeId(sandboxId));
    }

    private MemoryArtifactIngestResult? IngestMemoryArtifactChunkInternal(
        string sandboxId,
        string sandboxName,
        TelemetryMemoryArtifactChunk chunk,
        string? ownerSid,
        Func<bool>? preOpenGuard)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return null;
        }

        if (chunk.TotalLength <= 0
            || chunk.TotalLength > MaxHostMemoryArtifactBytes
            || chunk.ChunkOffset < 0
            || chunk.ChunkBytes is null
            || chunk.ChunkBytes.Length <= 0
            || chunk.ChunkBytes.Length > TelemetryStreamProtocol.MaxMemoryArtifactChunkBytes
            || (long)chunk.ChunkOffset + chunk.ChunkBytes.Length > chunk.TotalLength
            || !IsValidSha256Hex(chunk.Sha256Hex))
        {
            return null;
        }

        bool isFinalChunk = (long)chunk.ChunkOffset + chunk.ChunkBytes.Length == chunk.TotalLength;
        if (!isFinalChunk && chunk.ChunkBytes.Length < MinNonFinalMemoryArtifactChunkBytes)
        {
            return null;
        }

        string safeArtifactId = SanitizeHexOrAlnumId(chunk.ArtifactId);
        if (safeArtifactId.Length == 0)
        {
            return null;
        }

        SandboxMemoryArtifactState state = _memoryArtifactStates.GetOrAdd(
            sandboxId,
            CreateMemoryArtifactState);

        long nowTimestamp = Stopwatch.GetTimestamp();
        InFlightMemoryArtifact? completed = null;
        lock (state.SyncRoot)
        {
            PurgeExpiredInFlightLocked(state, nowTimestamp);

            if (state.CompletedSha256.Contains(chunk.Sha256Hex))
            {
                if (state.InFlight.Remove(safeArtifactId, out InFlightMemoryArtifact? duplicateEntry))
                {
                    duplicateEntry.Dispose();
                }

                return null;
            }

            if (state.CompletedCount >= MaxHostMemoryArtifactsPerSandbox
                || state.CompletedBytes + chunk.TotalLength > MaxHostMemoryArtifactTotalBytesPerSandbox
                || state.IngestedChunkBytes + chunk.ChunkBytes.Length > MaxHostMemoryArtifactIngestedBytesPerSandbox)
            {
                if (state.InFlight.Remove(safeArtifactId, out InFlightMemoryArtifact? overQuotaEntry))
                {
                    overQuotaEntry.Dispose();
                }

                return null;
            }

            if (!state.InFlight.TryGetValue(safeArtifactId, out InFlightMemoryArtifact? entry))
            {
                if (chunk.ChunkOffset != 0)
                {
                    return null;
                }

                if (state.AttemptCount >= MaxHostMemoryArtifactAttemptsPerSandbox
                    || state.InFlight.Count >= MaxInFlightMemoryArtifactsPerSandbox)
                {
                    return null;
                }

                state.AttemptCount++;
                entry = new InFlightMemoryArtifact
                {
                    ArtifactId = safeArtifactId,
                    ProcessId = chunk.ProcessId,
                    ProcessStartKey = chunk.ProcessStartKey,
                    ProcessName = chunk.ProcessName,
                    BaseAddress = chunk.BaseAddress,
                    Reason = chunk.Reason,
                    ExpectedSha256Hex = chunk.Sha256Hex,
                    TotalLength = chunk.TotalLength,
                    Stream = new MemoryStream(Math.Min(chunk.TotalLength, InitialMemoryArtifactStreamCapacityBytes)),
                    TimestampUtc = chunk.TimestampUtc ?? DateTimeOffset.UtcNow,
                    LastActivityTimestamp = nowTimestamp,
                };
                state.InFlight[safeArtifactId] = entry;
            }
            else
            {
                if (entry.TotalLength != chunk.TotalLength
                    || !string.Equals(entry.ExpectedSha256Hex, chunk.Sha256Hex, StringComparison.OrdinalIgnoreCase)
                    || chunk.ChunkOffset != entry.Stream.Length
                    || entry.Stream.Length + chunk.ChunkBytes.Length > entry.TotalLength)
                {
                    _ = state.InFlight.Remove(safeArtifactId);
                    entry.Dispose();
                    return null;
                }
            }

            entry.Stream.Write(chunk.ChunkBytes, 0, chunk.ChunkBytes.Length);
            state.IngestedChunkBytes += chunk.ChunkBytes.Length;
            entry.LastActivityTimestamp = nowTimestamp;

            if (entry.Stream.Length == entry.TotalLength)
            {
                _ = state.InFlight.Remove(safeArtifactId);
                completed = entry;
            }
        }

        if (completed is null)
        {
            return null;
        }

        byte[] rawBytes;
        using (completed)
        {
            rawBytes = completed.Stream.ToArray();
        }

        string actualRawSha256 = Convert.ToHexStringLower(SHA256.HashData(rawBytes));
        if (!string.Equals(actualRawSha256, completed.ExpectedSha256Hex, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        PeUnmapResult unmapped = PeMemoryUnmapper.TryUnmap(rawBytes);
        byte[] finalBytes = unmapped.Bytes;
        string finalSha256 = unmapped.WasUnmapped
            ? Convert.ToHexStringLower(SHA256.HashData(finalBytes))
            : actualRawSha256;

        if ((preOpenGuard is not null && !preOpenGuard()) || !HasSufficientTelemetryDiskSpace())
        {
            return null;
        }

        lock (state.SyncRoot)
        {
            if (state.CompletedCount >= MaxHostMemoryArtifactsPerSandbox
                || state.CompletedBytes + finalBytes.Length > MaxHostMemoryArtifactTotalBytesPerSandbox
                || !state.CompletedSha256.Add(actualRawSha256))
            {
                return null;
            }

            state.CompletedCount++;
            state.CompletedBytes += finalBytes.Length;
        }

        string captureDir = GetSandboxMemoryCapturesDirectoryPath(sandboxId);
        string? hostFilePath = TryWriteHostMemoryCaptureFile(
            captureDir,
            completed.ProcessId,
            completed.Reason,
            completed.BaseAddress,
            completed.ArtifactId,
            finalSha256,
            unmapped.IsPe,
            finalBytes);
        if (string.IsNullOrWhiteSpace(hostFilePath))
        {
            RollbackCompletedMemoryArtifactQuota(state, actualRawSha256, finalBytes.Length);
            return null;
        }

        var fileEvent = new TelemetryFileEvent(
            Sequence: 0,
            TimestampUtc: completed.TimestampUtc,
            Action: "MemoryCapture",
            Path: hostFilePath,
            ProcessName: completed.ProcessName,
            ProcessId: completed.ProcessId,
            SizeBytes: finalBytes.Length,
            Sha256: finalSha256,
            CanExtract: true,
            Source: TelemetrySource.UserApiHook);

        bool persisted = TryExecuteWithDatabase(
            sandboxId,
            sandboxName,
            createIfMissing: true,
            preOpenGuard: preOpenGuard,
            db =>
            {
                db.InsertHostMemoryCaptureEvent(fileEvent, Volatile.Read(ref _maxStorageBytes));
                return true;
            },
            out _,
            ownerSid: ownerSid);
        if (!persisted)
        {
            TryDeleteFileBestEffort(hostFilePath);
            RollbackCompletedMemoryArtifactQuota(state, actualRawSha256, finalBytes.Length);
            return null;
        }

        return new MemoryArtifactIngestResult(
            HostFilePath: hostFilePath,
            Sha256Hex: finalSha256,
            WrittenBytes: finalBytes.Length,
            IsPe: unmapped.IsPe,
            Is64Bit: unmapped.Is64Bit,
            IsDotNet: unmapped.IsDotNet,
            WasUnmapped: unmapped.WasUnmapped,
            SectionCount: unmapped.SectionCount);
    }

    private static void PurgeExpiredInFlightLocked(SandboxMemoryArtifactState state, long nowTimestamp)
    {
        if (state.InFlight.Count == 0)
        {
            return;
        }

        List<string>? expiredKeys = null;
        foreach (KeyValuePair<string, InFlightMemoryArtifact> pair in state.InFlight)
        {
            if (Stopwatch.GetElapsedTime(pair.Value.LastActivityTimestamp, nowTimestamp) >= s_inFlightMemoryArtifactTtl)
            {
                expiredKeys ??= [];
                expiredKeys.Add(pair.Key);
            }
        }

        if (expiredKeys is null)
        {
            return;
        }

        for (int i = 0; i < expiredKeys.Count; i++)
        {
            if (state.InFlight.Remove(expiredKeys[i], out InFlightMemoryArtifact? expired))
            {
                expired.Dispose();
            }
        }
    }

    private static void RollbackCompletedMemoryArtifactQuota(
        SandboxMemoryArtifactState state,
        string rawSha256,
        int finalBytesLength)
    {
        lock (state.SyncRoot)
        {
            _ = state.CompletedSha256.Remove(rawSha256);
            state.CompletedCount = Math.Max(0, state.CompletedCount - 1);
            state.CompletedBytes = Math.Max(0L, state.CompletedBytes - finalBytesLength);
        }
    }

    private static void TryDeleteFileBestEffort(string filePath)
    {
        try
        {
            if (File.Exists(filePath))
            {
                File.Delete(filePath);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            // Best-effort cleanup of unpersisted host capture file.
        }
    }

    private static string? TryWriteHostMemoryCaptureFile(
        string captureDir,
        int processId,
        uint reason,
        ulong baseAddress,
        string safeArtifactId,
        string finalSha256,
        bool isPe,
        byte[] content)
    {
        try
        {
            DirectoryInfo dirInfo = Directory.CreateDirectory(captureDir);
            if ((dirInfo.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return null;
            }

            string reasonTag = FormatMemoryCaptureReasonTag(reason);
            string shortId = safeArtifactId.Length > 12 ? safeArtifactId[..12] : safeArtifactId;
            string shortSha = finalSha256.Length > 8 ? finalSha256[..8] : finalSha256;
            string ext = isPe ? ".pe.bin" : ".bin";
            string fileName = string.Create(
                CultureInfo.InvariantCulture,
                $"mem_pid{Math.Max(0, processId)}_{reasonTag}_0x{baseAddress:X}_{shortId}_{shortSha}{ext}");
            string fullPath = Path.Combine(captureDir, fileName);
            if (!ResourceIdValidator.IsPathWithinDirectory(fullPath, captureDir))
            {
                return null;
            }

            if (File.Exists(fullPath) && (File.GetAttributes(fullPath) & FileAttributes.ReparsePoint) != 0)
            {
                return null;
            }

            using (var fs = new FileStream(fullPath, FileMode.Create, FileAccess.Write, FileShare.Read))
            {
                fs.Write(content, 0, content.Length);
            }

            return fullPath;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return null;
        }
    }

    private void ClearMemoryArtifactState(string sandboxId)
    {
        if (_memoryArtifactStates.TryRemove(sandboxId, out SandboxMemoryArtifactState? removedArtifactState))
        {
            removedArtifactState.ClearInFlight();
        }
    }

    private SandboxMemoryArtifactState CreateMemoryArtifactState(string sandboxId)
    {
        var state = new SandboxMemoryArtifactState();
        try
        {
            string dir = GetSandboxMemoryCapturesDirectoryPath(sandboxId);
            if (!Directory.Exists(dir) || HasReparsePointAttribute(dir))
            {
                return state;
            }

            foreach (string filePath in Directory.EnumerateFiles(dir, "*", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    var info = new FileInfo(filePath);
                    if (!info.Exists || (info.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }

                    state.CompletedCount++;
                    state.CompletedBytes += info.Length;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }

        return state;
    }

    private void TryDeleteSandboxMemoryCapturesDirectory(string sandboxId)
    {
        try
        {
            string dir = GetSandboxMemoryCapturesDirectoryPath(sandboxId);
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best-effort cleanup on sandbox deletion.
        }
    }

    private static string FormatMemoryCaptureReasonTag(uint reason)
    {
        return reason switch
        {
            1u => "rw2rx",
            2u => "remotepe",
            3u => "hollowed",
            4u => "hollowdiff",
            5u => "ghosting",
            6u => "dotnetpe",
            7u => "amsi",
            8u => "earlycascade",
            _ => "memcap",
        };
    }

    private static bool IsValidSha256Hex(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length != 64)
        {
            return false;
        }

        for (int i = 0; i < value.Length; i++)
        {
            if (!Uri.IsHexDigit(value[i]))
            {
                return false;
            }
        }

        return true;
    }

    private static string SanitizeHexOrAlnumId(string? rawId)
    {
        if (string.IsNullOrWhiteSpace(rawId))
        {
            return string.Empty;
        }

        int maxLen = Math.Min(rawId.Length, 64);
        Span<char> buf = stackalloc char[maxLen];
        int written = 0;
        for (int i = 0; i < rawId.Length && written < maxLen; i++)
        {
            char c = rawId[i];
            if (char.IsAsciiLetterOrDigit(c) || c is '-' or '_')
            {
                buf[written++] = c;
            }
        }

        return written == 0 ? string.Empty : new string(buf[..written]);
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

        bool merged = TryExecuteWithDatabase(
            sandboxId,
            sandboxName,
            createIfMissing: true,
            preOpenGuard: null,
            db =>
            {
                db.MergeGuestBatch(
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

        bool merged = TryExecuteWithDatabase(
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
            return InvalidResourceIdResponse(requestId, trimmedId);
        }

        bool isRunning = _runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
            && runningSession is not null;
        SandboxProfile? profile = await _configStore.GetSandboxAsync(trimmedId, cancellationToken).ConfigureAwait(false);

        if (isRunning)
        {
            if (!IsAuthorizedForSession(caller, runningSession!))
            {
                return ElevationRequiredResponse(requestId);
            }
        }
        else if (profile is not null)
        {
            if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return ElevationRequiredResponse(requestId);
            }
        }
        else if (TryGetDatabaseOwnerSid(trimmedId, out string? dbOwnerSid))
        {
            if (!IsAuthorizedForSandbox(caller, dbOwnerSid))
            {
                return ElevationRequiredResponse(requestId);
            }
        }

        if (isRunning
            && runningSession!.IsTelemetryEnabled
            && !_activeStreamSandboxIds.ContainsKey(trimmedId))
        {
            await PollRunningSessionAsync(runningSession, cancellationToken).ConfigureAwait(false);
        }

        bool canOfflineScan = !isRunning
            && !string.IsNullOrWhiteSpace(profile?.ActiveVhdxPath)
            && File.Exists(profile.ActiveVhdxPath);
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
                isMonitoringEnabled,
                canOfflineScan,
                afterSequence,
                agentHealth),
            out SandboxTelemetrySnapshot snapshot,
            ownerSid: runningSession?.OwnerSid ?? profile?.OwnerSid);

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
                AgentHealth: agentHealth);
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
            return InvalidResourceIdResponse(requestId, trimmedId);
        }

        bool isRunning = _runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
            && runningSession is not null;
        SandboxProfile? profile = await _configStore.GetSandboxAsync(trimmedId, cancellationToken).ConfigureAwait(false);

        if (isRunning)
        {
            if (!IsAuthorizedForSession(caller, runningSession!))
            {
                return ElevationRequiredResponse(requestId);
            }
        }
        else if (profile is not null)
        {
            if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return ElevationRequiredResponse(requestId);
            }
        }
        else if (TryGetDatabaseOwnerSid(trimmedId, out string? dbOwnerSid))
        {
            if (!IsAuthorizedForSandbox(caller, dbOwnerSid))
            {
                return ElevationRequiredResponse(requestId);
            }
        }

        if (isRunning
            && runningSession!.IsTelemetryEnabled
            && !_activeStreamSandboxIds.ContainsKey(trimmedId))
        {
            await PollRunningSessionAsync(runningSession, cancellationToken).ConfigureAwait(false);
        }

        bool canOfflineScan = !isRunning
            && !string.IsNullOrWhiteSpace(profile?.ActiveVhdxPath)
            && File.Exists(profile.ActiveVhdxPath);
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
            db => db.GetSummary(
                knownName ?? db.SandboxName,
                isRunning,
                isMonitoringEnabled,
                canOfflineScan,
                agentHealth),
            out TelemetrySummaryResponse summary,
            ownerSid: runningSession?.OwnerSid ?? profile?.OwnerSid);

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
            summary = new TelemetrySummaryResponse(
                SandboxId: trimmedId,
                SandboxName: knownName ?? trimmedId,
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
                AgentHealth: agentHealth);
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            TelemetrySummary: summary);
    }

    public async Task<IpcResponse> HandleGetTelemetryOverviewAsync(
        string requestId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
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
            if (running.State == SandboxInstanceState.Maintenance
                || !ResourceIdValidator.IsValidId(running.SandboxId)
                || !seen.Add(running.SandboxId))
            {
                continue;
            }

            if (_runtime.TryGetRunningSession(running.SandboxId, out ActiveSandboxSession? runningSession)
                && runningSession is not null
                && runningSession.IsTelemetryEnabled)
            {
                await PollRunningSessionAsync(runningSession, cancellationToken).ConfigureAwait(false);
            }

            bool includePrimaryIcon = string.IsNullOrWhiteSpace(running.LaunchTargetPath);
            bool hasDb = TryExecuteWithDatabase(
                running.SandboxId,
                running.Name,
                createIfMissing: false,
                preOpenGuard: null,
                db => db.GetOverviewItem(running.IsTelemetryEnabled, includePrimaryIcon),
                out TelemetrySandboxOverviewItem item,
                ownerSid: null);

            items.Add(hasDb
                ? item
                : new TelemetrySandboxOverviewItem(
                    SandboxId: running.SandboxId,
                    IsMonitoringEnabled: running.IsTelemetryEnabled,
                    ProcessCount: 0,
                    ArtifactCount: 0,
                    ExtractableArtifactCount: 0,
                    PersistenceCount: 0,
                    BlockedNetworkCount: 0));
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

            bool isMonitoringEnabled = profile.EnableBehaviorMonitoring ?? state.Settings.EnableBehaviorMonitoring;
            bool includePrimaryIcon = string.IsNullOrWhiteSpace(profile.LaunchTargetPath);
            bool hasDb = TryExecuteWithDatabase(
                profile.Id,
                profile.Name,
                createIfMissing: false,
                preOpenGuard: null,
                db => db.GetOverviewItem(isMonitoringEnabled, includePrimaryIcon),
                out TelemetrySandboxOverviewItem item,
                ownerSid: profile.OwnerSid);

            items.Add(hasDb
                ? item
                : new TelemetrySandboxOverviewItem(
                    SandboxId: profile.Id,
                    IsMonitoringEnabled: isMonitoringEnabled,
                    ProcessCount: 0,
                    ArtifactCount: 0,
                    ExtractableArtifactCount: 0,
                    PersistenceCount: 0,
                    BlockedNetworkCount: 0));
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            TelemetryOverview: new TelemetryOverviewResponse(items));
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
            return InvalidResourceIdResponse(requestId, trimmedId);
        }

        bool isRunning = _runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
            && runningSession is not null;
        SandboxProfile? profile = await _configStore.GetSandboxAsync(trimmedId, cancellationToken).ConfigureAwait(false);

        if (isRunning)
        {
            if (!IsAuthorizedForSession(caller, runningSession!))
            {
                return ElevationRequiredResponse(requestId);
            }
        }
        else if (profile is not null)
        {
            if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return ElevationRequiredResponse(requestId);
            }
        }
        else if (TryGetDatabaseOwnerSid(trimmedId, out string? dbOwnerSid))
        {
            if (!IsAuthorizedForSandbox(caller, dbOwnerSid))
            {
                return ElevationRequiredResponse(requestId);
            }
        }

        if (isRunning
            && runningSession!.IsTelemetryEnabled
            && !_activeStreamSandboxIds.ContainsKey(trimmedId))
        {
            await PollRunningSessionAsync(runningSession, cancellationToken).ConfigureAwait(false);
        }

        long queryStartedAt = Stopwatch.GetTimestamp();
        bool hasDb = TryExecuteWithDatabase(
            trimmedId,
            profile?.Name,
            createIfMissing: false,
            preOpenGuard: null,
            db => db.QueryPage(queryRequest),
            out TelemetryPageResponse pageResponse,
            ownerSid: runningSession?.OwnerSid ?? profile?.OwnerSid);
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

    public async Task<IpcResponse> HandleRunOfflineDiskScanAsync(
        string requestId,
        string? sandboxId,
        CallerIdentityInfo? caller,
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
            return InvalidResourceIdResponse(requestId, trimmedId);
        }

        using IDisposable sandboxLock = await _runtime.AcquireSandboxLockAsync(trimmedId, cancellationToken)
            .ConfigureAwait(false);
        {
            if (_runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
                && runningSession is not null)
            {
                if (caller is not null && !IsAuthorizedForSession(caller, runningSession))
                {
                    return ElevationRequiredResponse(requestId);
                }

                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxMustStopForOfflineScan", runningSession.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            SandvisorStateDocument stateDoc = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? profile = FindSandbox(stateDoc, trimmedId);
            if (profile is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            if (caller is not null && !IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return ElevationRequiredResponse(requestId);
            }

            if (string.IsNullOrWhiteSpace(profile.ActiveVhdxPath)
                || !ResourceIdValidator.IsPathWithinDirectory(profile.ActiveVhdxPath, _configStore.DataRootPath)
                || !File.Exists(profile.ActiveVhdxPath))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateDiskMissing", profile.ActiveVhdxPath ?? string.Empty));
            }

            SoftwareTemplateRecord? template = FindTemplate(stateDoc, profile.TemplateId);
            if (template is not null
                && !string.IsNullOrWhiteSpace(template.VhdxPath)
                && !ResourceIdValidator.IsPathWithinDirectory(template.VhdxPath, _configStore.DataRootPath))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateDiskMissing", template.VhdxPath));
            }

            BaseImageRecord? baseImage = template is not null
                ? FindBaseImage(stateDoc, template.BaseImageId)
                : null;
            IReadOnlyList<string> exclusionPrefixes =
                GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(
                    template,
                    baseImage,
                    profile.HookStagingDirectory);

            Dictionary<string, CopiedInBaselineEntry>? copiedInBaseline = null;
            if (TryExecuteWithDatabase(
                profile.Id,
                profile.Name,
                createIfMissing: false,
                preOpenGuard: null,
                db => db.GetCopiedInBaselineFiles(),
                out Dictionary<string, CopiedInBaselineEntry> loadedCopiedBaseline,
                ownerSid: profile.OwnerSid)
                && loadedCopiedBaseline.Count > 0)
            {
                copiedInBaseline = loadedCopiedBaseline;
            }

            OfflineDiffResult diff = await _offlineDiffer.ScanVhdxDiffAsync(
                profile.ActiveVhdxPath,
                template?.VhdxPath,
                profile.CreatedAtUtc,
                exclusionPrefixes,
                copiedInBaselineFiles: copiedInBaseline,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            MergeOfflineArtifacts(profile.Id, profile.Name, diff, ownerSid: profile.OwnerSid);
            LogOfflineDiskScanCompleted(_logger, profile.Id, profile.ActiveVhdxPath, diff.Files.Count);

            bool isMonitoringEnabled = profile.EnableBehaviorMonitoring ?? stateDoc.Settings.EnableBehaviorMonitoring;
            bool hasDb = TryExecuteWithDatabase(
                profile.Id,
                profile.Name,
                createIfMissing: false,
                preOpenGuard: null,
                db => (
                    Snapshot: db.BuildSnapshot(
                        profile.Name,
                        isRunning: false,
                        isMonitoringEnabled: isMonitoringEnabled,
                        canOfflineScan: true,
                        afterSequence: null),
                    Summary: db.GetSummary(
                        profile.Name,
                        isRunning: false,
                        isMonitoringEnabled: isMonitoringEnabled,
                        canOfflineScan: true)),
                out (SandboxTelemetrySnapshot Snapshot, TelemetrySummaryResponse Summary) postScan,
                ownerSid: profile.OwnerSid);

            SandboxTelemetrySnapshot snapshot = hasDb
                ? postScan.Snapshot
                : new SandboxTelemetrySnapshot(
                    SandboxId: profile.Id,
                    SandboxName: profile.Name,
                    IsRunning: false,
                    CanOfflineScan: true,
                    HasOfflineScan: true,
                    LastOfflineScanUtc: DateTimeOffset.UtcNow,
                    Processes: [],
                    Files: [],
                    Registry: [],
                    Network: [],
                    LastSequence: 0,
                    OfflineArtifacts: [],
                    ProcessIconsBase64: null,
                    DatabaseSizeBytes: 0,
                    IsMonitoringEnabled: isMonitoringEnabled);

            TelemetrySummaryResponse summary = hasDb
                ? postScan.Summary
                : new TelemetrySummaryResponse(
                    SandboxId: profile.Id,
                    SandboxName: profile.Name,
                    IsRunning: false,
                    IsMonitoringEnabled: isMonitoringEnabled,
                    CanOfflineScan: true,
                    HasOfflineScan: true,
                    LastOfflineScanUtc: DateTimeOffset.UtcNow,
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
                    GraphNetwork: []);

            _activityLog?.Record(
                ActivityCategory.Sandbox,
                ActivitySeverity.Success,
                SandvisorLocalizer.Format("Activity.OfflineScanCompleted", profile.Name),
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"{diff.Files.Count} file artifacts"),
                profile.Id,
                titleKey: "Activity.OfflineScanCompleted",
                titleArgs: [profile.Name],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"sandboxId={profile.Id}\nvhdx={profile.ActiveVhdxPath}\nfileArtifacts={diff.Files.Count}"),
                ownerSid: profile.OwnerSid);

            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                Telemetry: snapshot,
                TelemetrySummary: summary);
        }
    }

    public async Task<IpcResponse> HandleExtractArtifactsAsync(
        string requestId,
        ExtractArtifactsRequest? extractRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (extractRequest is null || string.IsNullOrWhiteSpace(extractRequest.SandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedId = extractRequest.SandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return InvalidResourceIdResponse(requestId, trimmedId);
        }

        using IDisposable sandboxLock = await _runtime.AcquireSandboxLockAsync(trimmedId, cancellationToken)
            .ConfigureAwait(false);
        {
            bool isRunning = _runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
                && runningSession is not null;
            SandboxProfile? profile = await _configStore.GetSandboxAsync(trimmedId, cancellationToken).ConfigureAwait(false);

            if (runningSession is not null)
            {
                if (!IsAuthorizedForSession(caller, runningSession))
                {
                    return ElevationRequiredResponse(requestId);
                }

                if (runningSession.AgentHealth != GuestAgentHealth.Healthy)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", runningSession.Name),
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
                }
            }
            else if (profile is not null)
            {
                if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
                {
                    return ElevationRequiredResponse(requestId);
                }
            }
            else if (TryGetDatabaseOwnerSid(trimmedId, out string? dbOwnerSid))
            {
                if (!IsAuthorizedForSandbox(caller, dbOwnerSid))
                {
                    return ElevationRequiredResponse(requestId);
                }
            }

            string? knownName = runningSession?.Name ?? profile?.Name;
            bool hasDb = TryExecuteWithDatabase(
                trimmedId,
                knownName,
                createIfMissing: false,
                preOpenGuard: null,
                db => (
                    SandboxName: db.SandboxName,
                    Paths: ResolveArtifactGuestPaths(extractRequest.GuestPaths, db)),
                out (string SandboxName, List<string> Paths) dbArtifactInfo,
                ownerSid: runningSession?.OwnerSid ?? profile?.OwnerSid);

            if (!isRunning && profile is null && !hasDb)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            string sandboxName = knownName
                ?? (hasDb ? dbArtifactInfo.SandboxName : null)
                ?? trimmedId;

            List<string> requestedGuestPaths = hasDb
                ? dbArtifactInfo.Paths
                : ResolveArtifactGuestPaths(extractRequest.GuestPaths, db: null);
            if (requestedGuestPaths.Count == 0)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.NoExtractableArtifacts"),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            string outputZipPath;
            bool writeAsCaller;
            try
            {
                (outputZipPath, writeAsCaller) = ResolveArtifactZipOutputPath(
                    _configStore.DataRootPath,
                    sandboxName,
                    extractRequest.OutputZipPath,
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

            string stagingDir = DirectoryAclHelper.CreateSecureAdminTempDirectory("sandvisor-artifacts");

            List<StagedArtifact> stagedArtifacts = [];
            List<string> skippedEntries = [];
            int omittedSkippedCount = 0;

            void RecordSkippedEntry(string entry)
            {
                if (skippedEntries.Count < MaxManifestSkippedEntries)
                {
                    skippedEntries.Add(entry);
                }
                else
                {
                    omittedSkippedCount++;
                }
            }

            try
            {
                long remainingBatchBytes = MaxArtifactBatchBytes;
                string dataRootPath = Path.GetFullPath(_configStore.DataRootPath);
                string telemetryDirPath = Path.Combine(dataRootPath, "telemetry");
                string allMemoryCapturesRoot = Path.Combine(telemetryDirPath, MemoryCapturesDirectoryName);
                string captureDir = GetSandboxMemoryCapturesDirectoryPath(trimmedId);

                List<(int Index, string GuestPath)> guestOnlyPaths = [];

                // Classify and handle host-staged memcaptures/ directly on the host (for BOTH running
                // and stopped sandboxes) and NEVER forward any _dataRootPath / memcaptures path to
                // the guest control client or offline VHDX volume mapper.
                for (int i = 0; i < requestedGuestPaths.Count; i++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string candidatePath = requestedGuestPaths[i];

                    if (ResourceIdValidator.IsPathWithinDirectory(candidatePath, captureDir))
                    {
                        if (stagedArtifacts.Count >= MaxArtifactExtractCount)
                        {
                            RecordSkippedEntry($"{candidatePath} (Exceeded artifact item limit)");
                            continue;
                        }

                        if (remainingBatchBytes <= 0)
                        {
                            RecordSkippedEntry($"{candidatePath} (Exceeded artifact batch size limit)");
                            continue;
                        }

                        try
                        {
                            if (!TryValidateHostMemoryCaptureFile(
                                telemetryDirPath,
                                allMemoryCapturesRoot,
                                captureDir,
                                candidatePath,
                                out string? verifiedHostPath,
                                out string? rejectionReason))
                            {
                                RecordSkippedEntry($"{candidatePath} ({rejectionReason})");
                                continue;
                            }

                            string stagedFile = Path.Combine(stagingDir, $"item-{i:D4}.bin");
                            DateTime lastWriteUtc = File.GetLastWriteTimeUtc(verifiedHostPath!);
                            long perFileLimit = Math.Min(MaxArtifactFileBytes, remainingBatchBytes);
                            await CopyFileAsync(verifiedHostPath!, stagedFile, perFileLimit, cancellationToken)
                                .ConfigureAwait(false);

                            StagedArtifact artifact = await BuildStagedArtifactMetadataAsync(
                                candidatePath,
                                stagedFile,
                                new DateTimeOffset(DateTime.SpecifyKind(lastWriteUtc, DateTimeKind.Utc)),
                                cancellationToken).ConfigureAwait(false);
                            long chargedBytes = Math.Max(MinArtifactBudgetChargeBytes, artifact.SizeBytes);
                            remainingBatchBytes = Math.Max(0L, remainingBatchBytes - chargedBytes);
                            stagedArtifacts.Add(artifact);
                        }
                        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                        {
                            throw;
                        }
                        catch (Exception ex) when (ex is IOException
                            or UnauthorizedAccessException
                            or ArgumentException
                            or NotSupportedException
                            or PathTooLongException)
                        {
                            LogArtifactExtractionSkipped(_logger, trimmedId, candidatePath, ex);
                            RecordSkippedEntry($"{candidatePath} ({ex.Message})");
                        }

                        continue;
                    }

                    if (ResourceIdValidator.IsPathWithinDirectory(candidatePath, dataRootPath)
                        || ResourceIdValidator.IsPathWithinDirectory(candidatePath, allMemoryCapturesRoot))
                    {
                        RecordSkippedEntry($"{candidatePath} (Blocked host data path)");
                        continue;
                    }

                    guestOnlyPaths.Add((i, candidatePath));
                }

                if (guestOnlyPaths.Count > 0)
                {
                    if (isRunning)
                    {
                        for (int idx = 0; idx < guestOnlyPaths.Count; idx++)
                        {
                            cancellationToken.ThrowIfCancellationRequested();
                            (int i, string guestPath) = guestOnlyPaths[idx];
                            if (stagedArtifacts.Count >= MaxArtifactExtractCount)
                            {
                                RecordSkippedEntry($"{guestPath} (Exceeded artifact item limit)");
                                continue;
                            }

                            if (remainingBatchBytes <= 0)
                            {
                                RecordSkippedEntry($"{guestPath} (Exceeded artifact batch size limit)");
                                continue;
                            }

                            string stagedFile = Path.Combine(stagingDir, $"item-{i:D4}.bin");

                            try
                            {
                                long perFileLimit = Math.Min(MaxArtifactFileBytes, remainingBatchBytes);
                                await _guestControlClient
                                    .ReadFileAsync(
                                        runningSession!.RuntimeVmId,
                                        guestPath,
                                        stagedFile,
                                        maxBytes: perFileLimit,
                                        cancellationToken: cancellationToken)
                                    .ConfigureAwait(false);

                                StagedArtifact artifact = await BuildStagedArtifactMetadataAsync(
                                    guestPath,
                                    stagedFile,
                                    DateTimeOffset.UtcNow,
                                    cancellationToken).ConfigureAwait(false);
                                long chargedBytes = Math.Max(MinArtifactBudgetChargeBytes, artifact.SizeBytes);
                                remainingBatchBytes = Math.Max(0L, remainingBatchBytes - chargedBytes);
                                stagedArtifacts.Add(artifact);
                            }
                            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                            {
                                throw;
                            }
                            catch (Exception ex) when (ex is IOException
                                or InvalidDataException
                                or TimeoutException
                                or InvalidOperationException
                                or UnauthorizedAccessException
                                or ArgumentException
                                or NotSupportedException
                                or PathTooLongException)
                            {
                                LogArtifactExtractionSkipped(_logger, trimmedId, guestPath, ex);
                                RecordSkippedEntry($"{guestPath} ({ex.Message})");
                            }
                        }
                    }
                    else
                    {
                        string activeVhdxPath = profile?.ActiveVhdxPath ?? string.Empty;
                        if (string.IsNullOrWhiteSpace(activeVhdxPath)
                            || !ResourceIdValidator.IsPathWithinDirectory(activeVhdxPath, _configStore.DataRootPath))
                        {
                            if (stagedArtifacts.Count == 0)
                            {
                                return new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.NoExtractableArtifacts"));
                            }

                            for (int idx = 0; idx < guestOnlyPaths.Count; idx++)
                            {
                                RecordSkippedEntry($"{guestOnlyPaths[idx].GuestPath} (Offline disk unavailable)");
                            }
                        }
                        else
                        {
                            using IOfflineVolumeMount mountedVolume = await _openOfflineVolumeAsync(activeVhdxPath, cancellationToken)
                                .ConfigureAwait(false);

                            string normalizedVolumeRoot = Path.GetFullPath(mountedVolume.VolumeRootPath);
                            string fullVolumeRoot = Path.EndsInDirectorySeparator(normalizedVolumeRoot)
                                ? normalizedVolumeRoot
                                : normalizedVolumeRoot + Path.DirectorySeparatorChar;

                            for (int idx = 0; idx < guestOnlyPaths.Count; idx++)
                            {
                                cancellationToken.ThrowIfCancellationRequested();
                                (int i, string guestPath) = guestOnlyPaths[idx];
                                if (stagedArtifacts.Count >= MaxArtifactExtractCount)
                                {
                                    RecordSkippedEntry($"{guestPath} (Exceeded artifact item limit)");
                                    continue;
                                }

                                try
                                {
                                    string? resolvedSourcePath = TryMapGuestPathIntoVolume(fullVolumeRoot, guestPath);
                                    if (string.IsNullOrWhiteSpace(resolvedSourcePath))
                                    {
                                        RecordSkippedEntry($"{guestPath} (Not found on offline disk)");
                                        continue;
                                    }

                                    string relativeTargetPath = resolvedSourcePath[fullVolumeRoot.Length..];
                                    if (VhdxOfflineDiffer.ContainsReparsePointInRelativePath(fullVolumeRoot, relativeTargetPath))
                                    {
                                        RecordSkippedEntry($"{guestPath} (Blocked reparse point)");
                                        continue;
                                    }

                                    if (!File.Exists(resolvedSourcePath))
                                    {
                                        RecordSkippedEntry($"{guestPath} (Not found on offline disk)");
                                        continue;
                                    }

                                    if (remainingBatchBytes <= 0)
                                    {
                                        RecordSkippedEntry($"{guestPath} (Exceeded artifact batch size limit)");
                                        continue;
                                    }

                                    string stagedFile = Path.Combine(stagingDir, $"item-{i:D4}.bin");
                                    DateTime lastWriteUtc = File.GetLastWriteTimeUtc(resolvedSourcePath);
                                    long perFileLimit = Math.Min(MaxArtifactFileBytes, remainingBatchBytes);
                                    await CopyFileAsync(resolvedSourcePath, stagedFile, perFileLimit, cancellationToken)
                                        .ConfigureAwait(false);

                                    StagedArtifact artifact = await BuildStagedArtifactMetadataAsync(
                                        guestPath,
                                        stagedFile,
                                        new DateTimeOffset(DateTime.SpecifyKind(lastWriteUtc, DateTimeKind.Utc)),
                                        cancellationToken).ConfigureAwait(false);
                                    long chargedBytes = Math.Max(MinArtifactBudgetChargeBytes, artifact.SizeBytes);
                                    remainingBatchBytes = Math.Max(0L, remainingBatchBytes - chargedBytes);
                                    stagedArtifacts.Add(artifact);
                                }
                                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                                {
                                    throw;
                                }
                                catch (Exception ex) when (ex is IOException
                                    or UnauthorizedAccessException
                                    or ArgumentException
                                    or NotSupportedException
                                    or PathTooLongException)
                                {
                                    LogArtifactExtractionSkipped(_logger, trimmedId, guestPath, ex);
                                    RecordSkippedEntry($"{guestPath} ({ex.Message})");
                                }
                            }
                        }
                    }
                }

                if (stagedArtifacts.Count == 0)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Get("ServiceErr.NoExtractableArtifacts"));
                }

                string stagedZipPath = Path.Combine(stagingDir, "artifacts.zip");
                await PackageArtifactsZipAsync(
                    stagedZipPath,
                    trimmedId,
                    sandboxName,
                    stagedArtifacts,
                    skippedEntries,
                    omittedSkippedCount,
                    cancellationToken).ConfigureAwait(false);

                try
                {
                    if (writeAsCaller)
                    {
                        GuestControlClient.EnsureHostFreeSpaceReserve(outputZipPath, MinHostFreeDiskReserveBytes);
                        await using FileStream destinationStream = PipeSecurityHelper.OpenFileStreamAsCaller(
                            caller,
                            outputZipPath,
                            FileMode.Create,
                            FileAccess.Write,
                            FileShare.None,
                            bufferSize: CopyBufferSizeBytes,
                            options: FileOptions.Asynchronous,
                            createParentDirectory: true);

                        await using var stagedReadStream = new FileStream(
                            stagedZipPath,
                            FileMode.Open,
                            FileAccess.Read,
                            FileShare.Read,
                            bufferSize: CopyBufferSizeBytes,
                            FileOptions.Asynchronous | FileOptions.SequentialScan);

                        byte[] copyBuf = new byte[CopyBufferSizeBytes];
                        long copiedSinceCheck = 0;
                        while (true)
                        {
                            int read = await stagedReadStream.ReadAsync(copyBuf, cancellationToken).ConfigureAwait(false);
                            if (read <= 0)
                            {
                                break;
                            }

                            copiedSinceCheck += read;
                            if (copiedSinceCheck >= FreeSpaceCheckIntervalBytes)
                            {
                                GuestControlClient.EnsureHostFreeSpaceReserve(outputZipPath, MinHostFreeDiskReserveBytes);
                                copiedSinceCheck = 0;
                            }

                            await destinationStream.WriteAsync(copyBuf.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                        }

                        await destinationStream.FlushAsync(cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        GuestControlClient.EnsureHostFreeSpaceReserve(outputZipPath, MinHostFreeDiskReserveBytes);
                        string? parentDir = Path.GetDirectoryName(outputZipPath);
                        if (!string.IsNullOrWhiteSpace(parentDir))
                        {
                            Directory.CreateDirectory(parentDir);
                        }

                        File.Move(stagedZipPath, outputZipPath, overwrite: true);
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

            _activityLog?.Record(
                ActivityCategory.Sandbox,
                ActivitySeverity.Success,
                SandvisorLocalizer.Format("Activity.ArtifactsExtracted", sandboxName),
                Path.GetFileName(outputZipPath),
                trimmedId,
                titleKey: "Activity.ArtifactsExtracted",
                titleArgs: [sandboxName],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"sandboxId={trimmedId}\nzipPath={outputZipPath}\nartifactCount={stagedArtifacts.Count}\nskippedCount={skippedEntries.Count}"),
                ownerSid: runningSession?.OwnerSid ?? profile?.OwnerSid);

            LogArtifactsExtracted(_logger, trimmedId, stagedArtifacts.Count, skippedEntries.Count, outputZipPath);
            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                ExtractedArtifactPath: outputZipPath);
        }
    }

    public async Task<IpcResponse> HandleDumpProcessMemoryAsync(
        string requestId,
        DumpProcessMemoryRequest? dumpRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (dumpRequest is null
            || string.IsNullOrWhiteSpace(dumpRequest.SandboxId)
            || dumpRequest.ProcessId <= 0)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedId = dumpRequest.SandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return InvalidResourceIdResponse(requestId, trimmedId);
        }

        if (!_runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
            || runningSession is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", trimmedId),
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        if (!IsAuthorizedForSession(caller, runningSession))
        {
            return ElevationRequiredResponse(requestId);
        }

        if (runningSession.AgentHealth != GuestAgentHealth.Healthy)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", runningSession.Name),
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        string outputPath;
        bool writeAsCaller;
        try
        {
            (outputPath, writeAsCaller) = ResolveMemoryDumpOutputPath(
                _configStore.DataRootPath,
                runningSession.Name,
                dumpRequest.ProcessId,
                dumpRequest.OutputFilePath,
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

        string guestDumpPath;
        if (writeAsCaller)
        {
            FileStream destinationStream;
            try
            {
                destinationStream = PipeSecurityHelper.OpenFileStreamAsCaller(
                    caller,
                    outputPath,
                    FileMode.Create,
                    FileAccess.Write,
                    FileShare.None,
                    bufferSize: CopyBufferSizeBytes,
                    options: FileOptions.Asynchronous,
                    createParentDirectory: true);
            }
            catch (Exception ex) when (ex is ArgumentException or UnauthorizedAccessException)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.AccessDenied);
            }

            bool dumpCompleted = false;
            try
            {
                await using (destinationStream.ConfigureAwait(false))
                {
                    GuestControlClient.EnsureHostFreeSpaceReserve(outputPath, MinHostFreeDiskReserveBytes);

                    guestDumpPath = await _guestControlClient
                        .DumpProcessMemoryAsync(runningSession.RuntimeVmId, dumpRequest.ProcessId, cancellationToken)
                        .ConfigureAwait(false);

                    await _guestControlClient
                        .ReadFileToStreamAsync(
                            runningSession.RuntimeVmId,
                            guestDumpPath,
                            destinationStream,
                            deleteAfterRead: true,
                            maxBytes: MaxMemoryDumpBytes,
                            overallTimeout: s_memoryDumpTransferTimeout,
                            onPeriodicFreeSpaceCheck: () => GuestControlClient.EnsureHostFreeSpaceReserve(outputPath, MinHostFreeDiskReserveBytes),
                            cancellationToken: cancellationToken)
                        .ConfigureAwait(false);

                    dumpCompleted = true;
                }
            }
            finally
            {
                if (!dumpCompleted)
                {
                    TryDeleteCallerFileBestEffort(caller, outputPath);
                }
            }
        }
        else
        {
            guestDumpPath = await _guestControlClient
                .DumpProcessMemoryAsync(runningSession.RuntimeVmId, dumpRequest.ProcessId, cancellationToken)
                .ConfigureAwait(false);

            await _guestControlClient
                .ReadFileAsync(
                    runningSession.RuntimeVmId,
                    guestDumpPath,
                    outputPath,
                    deleteAfterRead: true,
                    maxBytes: MaxMemoryDumpBytes,
                    overallTimeout: s_memoryDumpTransferTimeout,
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }

        string pidText = dumpRequest.ProcessId.ToString(CultureInfo.InvariantCulture);
        _activityLog?.Record(
            ActivityCategory.Sandbox,
            ActivitySeverity.Success,
            SandvisorLocalizer.Format("Activity.MemoryDumped", pidText),
            Path.GetFileName(outputPath),
            trimmedId,
            titleKey: "Activity.MemoryDumped",
            titleArgs: [pidText],
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"sandboxId={trimmedId}\npid={dumpRequest.ProcessId}\nguestDumpPath={guestDumpPath}\nhostDumpPath={outputPath}\nsize={HostEnvironmentService.FormatFileSizeForTrace(outputPath)}"),
            ownerSid: runningSession.OwnerSid);

        LogMemoryDumpExtracted(_logger, trimmedId, dumpRequest.ProcessId, outputPath);
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            MemoryDumpPath: outputPath);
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
    }

    private static bool TryValidateHostMemoryCaptureFile(
        string telemetryDirPath,
        string allMemoryCapturesRoot,
        string captureDir,
        string candidatePath,
        out string? verifiedHostPath,
        out string? rejectionReason)
    {
        verifiedHostPath = null;
        rejectionReason = null;

        if (candidatePath.IndexOf(':', 2) >= 0)
        {
            rejectionReason = "Blocked NTFS alternate data stream";
            return false;
        }

        string fullCandidate = Path.GetFullPath(candidatePath);
        string fullCaptureDir = Path.GetFullPath(captureDir);
        if (!ResourceIdValidator.IsPathWithinDirectory(fullCandidate, fullCaptureDir))
        {
            rejectionReason = "Blocked host data path";
            return false;
        }

        if (!Directory.Exists(fullCaptureDir))
        {
            rejectionReason = "Host memory capture directory not found";
            return false;
        }

        if (HasReparsePointAttribute(telemetryDirPath)
            || HasReparsePointAttribute(allMemoryCapturesRoot)
            || HasReparsePointAttribute(fullCaptureDir))
        {
            rejectionReason = "Blocked reparse point";
            return false;
        }

        string captureRootPrefix = Path.EndsInDirectorySeparator(fullCaptureDir)
            ? fullCaptureDir
            : fullCaptureDir + Path.DirectorySeparatorChar;
        string relativeTargetPath = fullCandidate[captureRootPrefix.Length..];
        if (VhdxOfflineDiffer.ContainsReparsePointInRelativePath(captureRootPrefix, relativeTargetPath))
        {
            rejectionReason = "Blocked reparse point";
            return false;
        }

        if (!File.Exists(fullCandidate))
        {
            rejectionReason = "Host memory capture file not found";
            return false;
        }

        if ((File.GetAttributes(fullCandidate) & FileAttributes.ReparsePoint) != 0)
        {
            rejectionReason = "Blocked reparse point";
            return false;
        }

        verifiedHostPath = fullCandidate;
        return true;
    }

    private static bool HasReparsePointAttribute(string path)
    {
        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }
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
        string? ownerSid = null)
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

                    slot.Database = OpenOrRecoverDatabaseLocked(trimmedId, fallbackName ?? trimmedId, dbPath, ownerSid);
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
                if (!_runtime.IsRunning(trimmedId))
                {
                    ScheduleIdleEvictionIfNeeded(IdleDatabaseTimeout);
                }

                return true;
            }
            catch (SqliteException ex)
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
                                string quarantinedPath = SandboxTelemetryDatabase.QuarantineDatabaseFiles(dbPath);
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
                if (!_runtime.IsRunning(trimmedId))
                {
                    ScheduleIdleEvictionIfNeeded(IdleDatabaseTimeout);
                }

                return true;
            }
            finally
            {
                if (!activeUserReleased)
                {
                    lock (slot.SyncRoot)
                    {
                        slot.ActiveUsers--;
                        if (slot.ActiveUsers == 0)
                        {
                            Monitor.PulseAll(slot.SyncRoot);
                        }
                    }
                }
            }
        }
    }

    private SandboxTelemetryDatabase OpenOrRecoverDatabaseLocked(
        string sandboxId,
        string sandboxName,
        string dbPath,
        string? ownerSid)
    {
        try
        {
            return new SandboxTelemetryDatabase(sandboxId, sandboxName, dbPath, _logger);
        }
        catch (SqliteException ex)
        {
            string quarantinedPath = SandboxTelemetryDatabase.QuarantineDatabaseFiles(dbPath);
            RecordTelemetryDatabaseQuarantined(sandboxId, sandboxName, dbPath, quarantinedPath, ex, ownerSid);
            return new SandboxTelemetryDatabase(sandboxId, sandboxName, dbPath, _logger);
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

    private static List<string> ResolveArtifactGuestPaths(
        IReadOnlyList<string>? explicitGuestPaths,
        SandboxTelemetryDatabase? db)
    {
        List<string> paths = [];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int maxCandidates = MaxArtifactExtractCount + 1;

        if (explicitGuestPaths is { Count: > 0 })
        {
            for (int i = 0; i < explicitGuestPaths.Count && paths.Count < maxCandidates; i++)
            {
                string? raw = explicitGuestPaths[i];
                if (string.IsNullOrWhiteSpace(raw))
                {
                    continue;
                }

                string cleaned = raw.Trim().Trim('"');
                if (cleaned.Length > 0 && seen.Add(cleaned))
                {
                    paths.Add(cleaned);
                }
            }

            return paths;
        }

        if (db is null)
        {
            return paths;
        }

        List<string> dbPaths = db.GetExtractableArtifactPaths(maxCandidates);
        for (int i = 0; i < dbPaths.Count && paths.Count < maxCandidates; i++)
        {
            string cleaned = dbPaths[i].Trim();
            if (cleaned.Length > 0 && seen.Add(cleaned))
            {
                paths.Add(cleaned);
            }
        }

        return paths;
    }

    internal static string? TryMapGuestPathIntoVolume(string volumeRootPath, string guestPath)
    {
        if (string.IsNullOrWhiteSpace(volumeRootPath) || string.IsNullOrWhiteSpace(guestPath))
        {
            return null;
        }

        string normalizedGuest = guestPath.Trim().Trim('"').Replace('/', '\\');
        for (int i = 0; i < normalizedGuest.Length; i++)
        {
            if (normalizedGuest[i] < 0x20)
            {
                return null;
            }
        }

        if (normalizedGuest.Length >= 2 && normalizedGuest[1] == ':')
        {
            normalizedGuest = normalizedGuest[2..];
        }

        normalizedGuest = normalizedGuest.TrimStart('\\');
        if (string.IsNullOrWhiteSpace(normalizedGuest))
        {
            return null;
        }

        string[] segments = normalizedGuest.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            return null;
        }

        for (int i = 0; i < segments.Length; i++)
        {
            if (string.Equals(segments[i], "..", StringComparison.Ordinal)
                || string.Equals(segments[i], ".", StringComparison.Ordinal)
                || segments[i].Contains(':', StringComparison.Ordinal))
            {
                return null;
            }
        }

        string normalizedFullRoot = Path.GetFullPath(volumeRootPath);
        string fullRoot = Path.EndsInDirectorySeparator(normalizedFullRoot)
            ? normalizedFullRoot
            : normalizedFullRoot + Path.DirectorySeparatorChar;
        string combined = Path.Combine(fullRoot, normalizedGuest);
        string fullCombined = Path.GetFullPath(combined);

        return fullCombined.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase)
            ? fullCombined
            : null;
    }

    private static async Task CopyFileAsync(
        string sourcePath,
        string destinationPath,
        long maxBytes,
        CancellationToken cancellationToken)
    {
        GuestControlClient.EnsureHostFreeSpaceReserve(destinationPath, MinHostFreeDiskReserveBytes);

        var sourceInfo = new FileInfo(sourcePath);
        if (sourceInfo.Length > maxBytes)
        {
            throw new IOException(
                $"File '{sourcePath}' ({sourceInfo.Length} bytes) exceeds the maximum allowed extraction limit ({maxBytes} bytes).");
        }

        await using var sourceStream = new FileStream(
            sourcePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: CopyBufferSizeBytes,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        await using var destStream = new FileStream(
            destinationPath,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None,
            bufferSize: CopyBufferSizeBytes,
            FileOptions.Asynchronous);

        byte[] buffer = new byte[CopyBufferSizeBytes];
        long totalCopied = 0;
        long copiedSinceSpaceCheck = 0;
        while (true)
        {
            int bytesRead = await sourceStream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (bytesRead <= 0)
            {
                break;
            }

            totalCopied += bytesRead;
            if (totalCopied > maxBytes)
            {
                throw new IOException(
                    $"File '{sourcePath}' exceeded the maximum allowed extraction limit ({maxBytes} bytes) during copy.");
            }

            copiedSinceSpaceCheck += bytesRead;
            if (copiedSinceSpaceCheck >= FreeSpaceCheckIntervalBytes)
            {
                GuestControlClient.EnsureHostFreeSpaceReserve(destinationPath, MinHostFreeDiskReserveBytes);
                copiedSinceSpaceCheck = 0;
            }

            await destStream.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
        }

        await destStream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task<StagedArtifact> BuildStagedArtifactMetadataAsync(
        string originalGuestPath,
        string stagedHostPath,
        DateTimeOffset timestampUtc,
        CancellationToken cancellationToken)
    {
        var fileInfo = new FileInfo(stagedHostPath);
        await using var stream = new FileStream(
            stagedHostPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: CopyBufferSizeBytes,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        byte[] hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
        string sha256 = Convert.ToHexStringLower(hash);
        string leafName = Path.GetFileName(originalGuestPath.Replace('/', '\\'));
        if (string.IsNullOrWhiteSpace(leafName))
        {
            leafName = "artifact.bin";
        }

        return new StagedArtifact(
            OriginalGuestPath: originalGuestPath,
            StagedHostPath: stagedHostPath,
            LeafFileName: leafName,
            SizeBytes: fileInfo.Length,
            Sha256: sha256,
            TimestampUtc: timestampUtc);
    }

    private static async Task PackageArtifactsZipAsync(
        string outputZipPath,
        string sandboxId,
        string sandboxName,
        List<StagedArtifact> artifacts,
        List<string> skippedEntries,
        int omittedSkippedCount,
        CancellationToken cancellationToken)
    {
        string? parentDir = Path.GetDirectoryName(outputZipPath);
        if (!string.IsNullOrWhiteSpace(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        string tempZipPath = outputZipPath + string.Create(CultureInfo.InvariantCulture, $".{Guid.NewGuid():N}.tmp");
        GuestControlClient.EnsureHostFreeSpaceReserve(tempZipPath, MinHostFreeDiskReserveBytes);

        try
        {
            var entryNames = new string[artifacts.Count];
            long zippedBytesSinceSpaceCheck = 0;

            await using (var zipStream = new FileStream(
                tempZipPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: CopyBufferSizeBytes))
            using (var archive = new ZipArchive(
                zipStream,
                ZipArchiveMode.Create,
                leaveOpen: false,
                entryNameEncoding: Encoding.UTF8))
            {
                byte[] copyBuffer = new byte[CopyBufferSizeBytes];
                for (int i = 0; i < artifacts.Count; i++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    StagedArtifact artifact = artifacts[i];
                    int index = i + 1;
                    string safeLeaf = SanitizeFileName(artifact.LeafFileName);
                    string entryName = string.Create(CultureInfo.InvariantCulture, $"files/{index:D3}_{safeLeaf}.artifact");
                    entryNames[i] = entryName;

                    ZipArchiveEntry fileEntry = archive.CreateEntry(entryName, CompressionLevel.Optimal);
                    await using (Stream entryStream = fileEntry.Open())
                    await using (var sourceStream = new FileStream(
                        artifact.StagedHostPath,
                        FileMode.Open,
                        FileAccess.Read,
                        FileShare.Read,
                        bufferSize: CopyBufferSizeBytes,
                        FileOptions.Asynchronous | FileOptions.SequentialScan))
                    {
                        while (true)
                        {
                            int read = await sourceStream.ReadAsync(copyBuffer, cancellationToken).ConfigureAwait(false);
                            if (read <= 0)
                            {
                                break;
                            }

                            zippedBytesSinceSpaceCheck += read;
                            if (zippedBytesSinceSpaceCheck >= FreeSpaceCheckIntervalBytes)
                            {
                                GuestControlClient.EnsureHostFreeSpaceReserve(tempZipPath, MinHostFreeDiskReserveBytes);
                                zippedBytesSinceSpaceCheck = 0;
                            }

                            await entryStream.WriteAsync(copyBuffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                        }
                    }
                }

                // Stream manifest.txt directly into the ZIP entry (never materializing a giant StringBuilder)
                // and neutralize CR/LF/ANSI/bidi characters on guest-controlled strings to prevent line forging.
                ZipArchiveEntry manifestEntry = archive.CreateEntry("manifest.txt", CompressionLevel.Optimal);
                await using Stream manifestStream = manifestEntry.Open();
                await using var manifestWriter = new StreamWriter(manifestStream, s_utf8NoBom, bufferSize: 16384, leaveOpen: false);

                await manifestWriter.WriteLineAsync("Sandvisor Extracted Artifacts Manifest").ConfigureAwait(false);
                await manifestWriter.WriteLineAsync("======================================").ConfigureAwait(false);
                await manifestWriter.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"SandboxId: {DiagnosticExceptionFormatter.SanitizeInlineText(sandboxId)}")).ConfigureAwait(false);
                await manifestWriter.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"SandboxName: {DiagnosticExceptionFormatter.SanitizeInlineText(sandboxName)}")).ConfigureAwait(false);
                await manifestWriter.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"ExportedAtUtc: {DateTimeOffset.UtcNow:O}")).ConfigureAwait(false);
                await manifestWriter.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"ExtractedCount: {artifacts.Count}")).ConfigureAwait(false);
                await manifestWriter.WriteLineAsync("Note: Files are stored with a .artifact suffix to prevent accidental host execution.").ConfigureAwait(false);
                await manifestWriter.WriteLineAsync().ConfigureAwait(false);

                for (int i = 0; i < artifacts.Count; i++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    StagedArtifact artifact = artifacts[i];
                    int index = i + 1;
                    await manifestWriter.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"[{index:D3}] {DiagnosticExceptionFormatter.SanitizeInlineText(entryNames[i])}")).ConfigureAwait(false);
                    await manifestWriter.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"  OriginalGuestPath: {DiagnosticExceptionFormatter.SanitizeInlineText(artifact.OriginalGuestPath)}")).ConfigureAwait(false);
                    await manifestWriter.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"  SizeBytes: {artifact.SizeBytes}")).ConfigureAwait(false);
                    await manifestWriter.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"  Sha256: {DiagnosticExceptionFormatter.SanitizeInlineText(artifact.Sha256)}")).ConfigureAwait(false);
                    await manifestWriter.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"  TimestampUtc: {artifact.TimestampUtc:O}")).ConfigureAwait(false);
                    await manifestWriter.WriteLineAsync().ConfigureAwait(false);
                }

                if (skippedEntries.Count > 0 || omittedSkippedCount > 0)
                {
                    await manifestWriter.WriteLineAsync("Skipped Paths").ConfigureAwait(false);
                    await manifestWriter.WriteLineAsync("-------------").ConfigureAwait(false);
                    for (int i = 0; i < skippedEntries.Count; i++)
                    {
                        await manifestWriter.WriteLineAsync($"- {DiagnosticExceptionFormatter.SanitizeInlineText(skippedEntries[i])}").ConfigureAwait(false);
                    }

                    if (omittedSkippedCount > 0)
                    {
                        await manifestWriter.WriteLineAsync(
                            string.Create(CultureInfo.InvariantCulture, $"... and {omittedSkippedCount} additional skipped path(s) omitted.")).ConfigureAwait(false);
                    }
                }

                await manifestWriter.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            File.Move(tempZipPath, outputZipPath, overwrite: true);
        }
        catch
        {
            HostEnvironmentService.TryDeleteFileBestEffort(tempZipPath);
            throw;
        }
    }

    private static async Task<IOfflineVolumeMount> AttachVhdxReadOnlyAsync(
        string vhdxPath,
        CancellationToken cancellationToken)
    {
        ReadOnlyVhdxVolumeMount mount = await ReadOnlyVhdxVolumeMount
            .AttachAsync(vhdxPath, cancellationToken)
            .ConfigureAwait(false);
        return new ReadOnlyVhdxVolumeAdapter(mount);
    }

    private static (string OutputPath, bool WriteAsCaller) ResolveArtifactZipOutputPath(
        string dataRootPath,
        string sandboxName,
        string? requestedPath,
        CallerIdentityInfo caller)
    {
        string safeName = SanitizeFileName(sandboxName);
        string defaultFileName = string.Create(
            CultureInfo.InvariantCulture,
            $"Sandvisor-Artifacts-{safeName}-{DateTime.Now:yyyyMMdd-HHmmss}.zip");

        if (string.IsNullOrWhiteSpace(requestedPath))
        {
            if (caller.IsElevatedAdmin)
            {
                return (Path.Combine(dataRootPath, ArtifactsDirectoryName, defaultFileName), WriteAsCaller: false);
            }

            string callerDir = HostEnvironmentService.ResolveCallerDefaultExportDirectory(caller);
            return (Path.Combine(callerDir, defaultFileName), WriteAsCaller: true);
        }

        string cleaned = requestedPath.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(cleaned))
        {
            if (caller.IsElevatedAdmin)
            {
                return (Path.Combine(dataRootPath, ArtifactsDirectoryName, defaultFileName), WriteAsCaller: false);
            }

            string callerDir = HostEnvironmentService.ResolveCallerDefaultExportDirectory(caller);
            return (Path.Combine(callerDir, defaultFileName), WriteAsCaller: true);
        }

        string fullPath = PipeSecurityHelper.ValidateCallerHostPathSyntax(cleaned);
        bool endsWithSeparator = cleaned.EndsWith(Path.DirectorySeparatorChar)
            || cleaned.EndsWith(Path.AltDirectorySeparatorChar);
        bool lacksZipExtension = !string.Equals(
            Path.GetExtension(fullPath),
            ".zip",
            StringComparison.OrdinalIgnoreCase);
        bool isExistingDirectory = PipeSecurityHelper.RunAsCaller(caller, () => Directory.Exists(fullPath));

        string resolvedPath = isExistingDirectory || endsWithSeparator || lacksZipExtension
            ? Path.Combine(fullPath, defaultFileName)
            : fullPath;

        return (resolvedPath, WriteAsCaller: true);
    }

    private static (string OutputPath, bool WriteAsCaller) ResolveMemoryDumpOutputPath(
        string dataRootPath,
        string sandboxName,
        int processId,
        string? requestedPath,
        CallerIdentityInfo caller)
    {
        string safeName = SanitizeFileName(sandboxName);
        string defaultFileName = string.Create(
            CultureInfo.InvariantCulture,
            $"Sandvisor-Dump-{safeName}-PID{processId}-{DateTime.Now:yyyyMMdd-HHmmss}.dmp");

        if (string.IsNullOrWhiteSpace(requestedPath))
        {
            if (caller.IsElevatedAdmin)
            {
                return (Path.Combine(dataRootPath, DumpsDirectoryName, defaultFileName), WriteAsCaller: false);
            }

            string callerDir = HostEnvironmentService.ResolveCallerDefaultExportDirectory(caller);
            return (Path.Combine(callerDir, defaultFileName), WriteAsCaller: true);
        }

        string cleaned = requestedPath.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(cleaned))
        {
            if (caller.IsElevatedAdmin)
            {
                return (Path.Combine(dataRootPath, DumpsDirectoryName, defaultFileName), WriteAsCaller: false);
            }

            string callerDir = HostEnvironmentService.ResolveCallerDefaultExportDirectory(caller);
            return (Path.Combine(callerDir, defaultFileName), WriteAsCaller: true);
        }

        string fullPath = PipeSecurityHelper.ValidateCallerHostPathSyntax(cleaned);
        bool endsWithSeparator = cleaned.EndsWith(Path.DirectorySeparatorChar)
            || cleaned.EndsWith(Path.AltDirectorySeparatorChar);
        bool lacksDumpExtension = !string.Equals(
            Path.GetExtension(fullPath),
            ".dmp",
            StringComparison.OrdinalIgnoreCase);
        bool isExistingDirectory = PipeSecurityHelper.RunAsCaller(caller, () => Directory.Exists(fullPath));

        string resolvedPath = isExistingDirectory || endsWithSeparator || lacksDumpExtension
            ? Path.Combine(fullPath, defaultFileName)
            : fullPath;

        return (resolvedPath, WriteAsCaller: true);
    }

    private static void TryDeleteCallerFileBestEffort(CallerIdentityInfo caller, string filePath)
    {
        try
        {
            PipeSecurityHelper.RunAsCaller(caller, () =>
            {
                if (File.Exists(filePath))
                {
                    File.Delete(filePath);
                }
            });
        }
        catch (IOException)
        {
            // Best-effort cleanup.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort cleanup.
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
            out ownerSid);
    }

    private static IpcResponse ElevationRequiredResponse(string requestId)
    {
        return new IpcResponse(
            RequestId: requestId,
            Success: false,
            ErrorMessage: SandvisorLocalizer.Get("ServiceErr.ElevationRequired"),
            ErrorCode: IpcErrorCodes.ElevationRequired);
    }

    private static IpcResponse InvalidResourceIdResponse(string requestId, string id)
    {
        return new IpcResponse(
            RequestId: requestId,
            Success: false,
            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.InvalidResourceId", id),
            ErrorCode: IpcErrorCodes.AccessDenied);
    }

    private static string SanitizeFileName(string rawName)
    {
        if (string.IsNullOrWhiteSpace(rawName))
        {
            return "sandbox";
        }

        char[] invalid = Path.GetInvalidFileNameChars();
        var sb = new StringBuilder(rawName.Length);
        for (int i = 0; i < rawName.Length; i++)
        {
            char c = rawName[i];
            if (Array.IndexOf(invalid, c) >= 0 || c is ' ' or '/' or '\\')
            {
                sb.Append('_');
            }
            else
            {
                sb.Append(c);
            }
        }

        string sanitized = sb.ToString().Trim('_');
        return sanitized.Length > 0 ? sanitized : "sandbox";
    }

    private static SandboxProfile? FindSandbox(SandvisorStateDocument state, string sandboxId)
    {
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            if (string.Equals(state.Sandboxes[i].Id, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return state.Sandboxes[i];
            }
        }

        return null;
    }

    private static SoftwareTemplateRecord? FindTemplate(SandvisorStateDocument state, string templateId)
    {
        for (int i = 0; i < state.Templates.Count; i++)
        {
            if (string.Equals(state.Templates[i].Id, templateId, StringComparison.OrdinalIgnoreCase))
            {
                return state.Templates[i];
            }
        }

        return null;
    }

    private static BaseImageRecord? FindBaseImage(SandvisorStateDocument state, string baseImageId)
    {
        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            if (string.Equals(state.BaseImages[i].Id, baseImageId, StringComparison.OrdinalIgnoreCase))
            {
                return state.BaseImages[i];
            }
        }

        return null;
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
        EventId = 2322,
        Level = LogLevel.Warning,
        Message = "Skipped extracting artifact '{GuestPath}' from sandbox {SandboxId}.")]
    private static partial void LogArtifactExtractionSkipped(
        ILogger logger,
        string sandboxId,
        string guestPath,
        Exception exception);

    [LoggerMessage(
        EventId = 2323,
        Level = LogLevel.Debug,
        Message = "Extracted {ArtifactCount} artifact(s) ({SkippedCount} skipped) from sandbox {SandboxId} to '{OutputZipPath}'.")]
    private static partial void LogArtifactsExtracted(
        ILogger logger,
        string sandboxId,
        int artifactCount,
        int skippedCount,
        string outputZipPath);

    [LoggerMessage(
        EventId = 2324,
        Level = LogLevel.Debug,
        Message = "Completed offline VHDX diff scan for sandbox {SandboxId} ('{VhdxPath}'): {FileCount} file artifact(s).")]
    private static partial void LogOfflineDiskScanCompleted(
        ILogger logger,
        string sandboxId,
        string vhdxPath,
        int fileCount);

    [LoggerMessage(
        EventId = 2325,
        Level = LogLevel.Debug,
        Message = "Extracted process memory dump for sandbox {SandboxId} PID {ProcessId} to '{OutputPath}'.")]
    private static partial void LogMemoryDumpExtracted(
        ILogger logger,
        string sandboxId,
        int processId,
        string outputPath);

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
