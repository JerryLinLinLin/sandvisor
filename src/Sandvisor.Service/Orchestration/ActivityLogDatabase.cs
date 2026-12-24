using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Orchestration;

internal readonly record struct ActivityQueryParameters(
    long? AfterActivityId = null,
    long? AfterRevision = null,
    long? BeforeTimestampUtcMs = null,
    long? BeforeActivityId = null,
    int? Limit = null,
    ActivityFilterMode? Filter = null,
    ActivityCategory? CategoryFilter = null,
    ActivitySeverity? SeverityFilter = null,
    string? FilterCallerSid = null);

internal readonly record struct ActivityQueryResult(
    IReadOnlyList<ActivityLogEntry> Entries,
    bool HasMore,
    long LatestRevision,
    bool ResetRequired);

internal sealed class ActivityFutureSchemaVersionException : InvalidOperationException
{
    public ActivityFutureSchemaVersionException(string dbPath, int storedVersion, int maxSupportedVersion)
        : base($"Activity database '{dbPath}' has unsupported future schema version {storedVersion} (max supported {maxSupportedVersion}).")
    {
        DbPath = dbPath;
        StoredVersion = storedVersion;
        MaxSupportedVersion = maxSupportedVersion;
    }

    public string DbPath { get; }

    public int StoredVersion { get; }

    public int MaxSupportedVersion { get; }
}

internal sealed partial class ActivityLogDatabase : IDisposable
{
    public const string DatabaseFileName = "activity.db";
    public const int CurrentSchemaVersion = 1;
    public const int DefaultPageSize = 100;
    public const int MaxPageSize = 200;
    public const int MaxActiveEntriesPerPage = 50;
    public const long MaxRevisionDeltaWindow = 1_000;
    public const long DefaultMaxStorageBytes = 1024L * 1024L * 1024L;
    public const long MinStorageBytes = 64L * 1024L * 1024L;
    public const long MaxStorageBytes = 16384L * 1024L * 1024L;
    public const int MaxResponseEstimatedBytes = 4 * 1024 * 1024;
    public const double QuotaTriggerRatio = 0.95;
    public const double QuotaTargetRatio = 0.85;
    public const int DeleteChunkRows = 5_000;
    public const int VacuumSlicePages = 4_096;

    private const string MetaKeyLatestRevision = "latest_revision";
    private const string MetaKeyClearRevision = "clear_revision";
    private const uint WalMagicLittleEndian = 0x377F0682u;
    private const uint WalMagicBigEndian = 0x377F0683u;

    private static readonly byte[] s_sqliteHeaderMagic = "SQLite format 3\0"u8.ToArray();
    private static readonly Lock s_sqliteInitLock = new();
    private static bool s_sqliteInitialized;

    private readonly SqliteConnection _connection;
    private readonly ILogger _logger;
    private long _latestRevision;
    private long _clearRevision;
    private long _highestId;
    private bool _disposed;

    public ActivityLogDatabase(string dbPath, ILogger? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dbPath);

        EnsureSqliteInitialized();

        DbPath = Path.GetFullPath(dbPath);
        _logger = logger ?? NullLogger.Instance;

        string? parentDir = Path.GetDirectoryName(DbPath);
        if (string.IsNullOrWhiteSpace(parentDir))
        {
            throw new ArgumentException("Activity database path must include a parent directory.", nameof(dbPath));
        }

        EnsurePathsNotReparsePoints(parentDir, DbPath);
        Directory.CreateDirectory(parentDir);
        EnsurePathsNotReparsePoints(parentDir, DbPath);

        bool existedBeforeOpen = File.Exists(DbPath);
        long existingFileLength = existedBeforeOpen ? new FileInfo(DbPath).Length : 0L;
        if (existedBeforeOpen && existingFileLength > 0)
        {
            if (TryProbeFutureSchemaVersion(DbPath, out int detectedVersion))
            {
                throw new ActivityFutureSchemaVersionException(DbPath, detectedVersion, CurrentSchemaVersion);
            }
        }

        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = DbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Default,
            Pooling = false,
        };

        _connection = new SqliteConnection(builder.ToString());
        _connection.Open();

        try
        {
            bool isBrandNew = !existedBeforeOpen || existingFileLength == 0;
            if (isBrandNew)
            {
                // Must execute BEFORE journal_mode = WAL and BEFORE any table creation so page 1 enables incremental vacuum.
                ExecuteNonQuery("PRAGMA auto_vacuum = INCREMENTAL;");
            }

            ConfigureConnectionPragmas();
            EnsureSchema(isBrandNew);
            LoadWatermarks();
        }
        catch
        {
            _connection.Dispose();
            throw;
        }
    }

    public string DbPath { get; }

    public long LatestRevision => _latestRevision;

    public long ClearRevision => _clearRevision;

    public long HighestId => _highestId;

    internal static void EnsureSqliteInitialized()
    {
        if (Volatile.Read(ref s_sqliteInitialized))
        {
            return;
        }

        lock (s_sqliteInitLock)
        {
            if (!s_sqliteInitialized)
            {
                SQLitePCL.Batteries_V2.Init();
                s_sqliteInitialized = true;
            }
        }
    }

    internal static bool IsCorruptionError(SqliteException ex)
    {
        ArgumentNullException.ThrowIfNull(ex);
        return ex.SqliteErrorCode is SQLitePCL.raw.SQLITE_CORRUPT or SQLitePCL.raw.SQLITE_NOTADB;
    }

    internal static void EnsurePathsNotReparsePoints(string directoryPath, string dbPath)
    {
        if (Directory.Exists(directoryPath)
            && (File.GetAttributes(directoryPath) & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException($"Activity directory '{directoryPath}' is a reparse point and cannot be opened.");
        }

        ThrowIfFileReparsePoint(dbPath);
        ThrowIfFileReparsePoint(dbPath + "-wal");
        ThrowIfFileReparsePoint(dbPath + "-shm");
    }

    /// <summary>
    /// Probes SQLite <c>PRAGMA user_version</c> strictly read-only via <see cref="FileStream"/> without
    /// invoking SQLite, guaranteeing zero disk writes and zero <c>-wal</c>/<c>-shm</c> sidecar creation
    /// when a downgraded binary inspects a newer-schema WAL database.
    /// </summary>
    internal static bool TryProbeFutureSchemaVersion(string dbPath, out int detectedUserVersion)
    {
        detectedUserVersion = 0;
        if (!File.Exists(dbPath))
        {
            return false;
        }

        int pageSize;
        int headerUserVersion;
        using (var fs = new FileStream(dbPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            if (fs.Length < 100)
            {
                return false;
            }

            Span<byte> header = stackalloc byte[100];
            if (!TryReadExact(fs, header))
            {
                return false;
            }

            if (!header[..16].SequenceEqual(s_sqliteHeaderMagic))
            {
                return false;
            }

            ushort rawPageSize = BinaryPrimitives.ReadUInt16BigEndian(header.Slice(16, 2));
            pageSize = rawPageSize == 1 ? 65536 : rawPageSize;
            if (pageSize < 512 || pageSize > 65536 || (pageSize & (pageSize - 1)) != 0)
            {
                return false;
            }

            headerUserVersion = BinaryPrimitives.ReadInt32BigEndian(header.Slice(60, 4));
            if (headerUserVersion > CurrentSchemaVersion)
            {
                detectedUserVersion = headerUserVersion;
                return true;
            }
        }

        // Also scan committed WAL frames for page 1 in case a future version updated user_version
        // without checkpointing page 1 back into the main .db file.
        string walPath = dbPath + "-wal";
        if (File.Exists(walPath) && (File.GetAttributes(walPath) & FileAttributes.ReparsePoint) == 0)
        {
            if (TryReadCommittedWalPage1UserVersion(walPath, pageSize, out int walUserVersion)
                && walUserVersion > CurrentSchemaVersion)
            {
                detectedUserVersion = walUserVersion;
                return true;
            }
        }

        return false;
    }

    internal static string QuarantineDatabaseFiles(string dbPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dbPath);

        string fullPath = Path.GetFullPath(dbPath);
        string stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        string quarantineBase = $"{fullPath}.corrupt-{stamp}";
        if (File.Exists(quarantineBase))
        {
            quarantineBase = $"{quarantineBase}-{Guid.NewGuid().ToString("N")[..8]}";
        }

        TryMoveOrDeleteFileWithRetry(fullPath, quarantineBase);
        TryMoveOrDeleteFileWithRetry(fullPath + "-wal", quarantineBase + "-wal");
        TryMoveOrDeleteFileWithRetry(fullPath + "-shm", quarantineBase + "-shm");
        return quarantineBase;
    }

    public int ReconcileInterruptedOperations(string interruptedDetail, string interruptedDetailKey)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        List<(long Id, string? Detail, string? DetailKey)> activeRows = [];
        using (SqliteCommand selectCmd = _connection.CreateCommand())
        {
            selectCmd.CommandText = """
                SELECT id, detail, detail_key
                FROM activity_entries
                WHERE is_in_progress = 1
                ORDER BY id ASC;
                """;
            using SqliteDataReader reader = selectCmd.ExecuteReader();
            while (reader.Read())
            {
                activeRows.Add((
                    reader.GetInt64(0),
                    reader.IsDBNull(1) ? null : reader.GetString(1),
                    reader.IsDBNull(2) ? null : reader.GetString(2)));
            }
        }

        if (activeRows.Count == 0)
        {
            return 0;
        }

        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        using SqliteTransaction tx = _connection.BeginTransaction();
        using SqliteCommand updateCmd = _connection.CreateCommand();
        updateCmd.Transaction = tx;
        updateCmd.CommandText = """
            UPDATE activity_entries
            SET revision = @rev,
                timestamp_utc_ms = @ts,
                severity = @sev,
                is_in_progress = 0,
                detail = @detail,
                detail_key = @detailKey,
                detail_args_json = CASE WHEN @clearDetailArgs = 1 THEN NULL ELSE detail_args_json END
            WHERE id = @id;
            """;

        SqliteParameter pRev = updateCmd.Parameters.Add("@rev", SqliteType.Integer);
        SqliteParameter pTs = updateCmd.Parameters.Add("@ts", SqliteType.Integer);
        SqliteParameter pSev = updateCmd.Parameters.Add("@sev", SqliteType.Integer);
        SqliteParameter pDetail = updateCmd.Parameters.Add("@detail", SqliteType.Text);
        SqliteParameter pDetailKey = updateCmd.Parameters.Add("@detailKey", SqliteType.Text);
        SqliteParameter pClearDetailArgs = updateCmd.Parameters.Add("@clearDetailArgs", SqliteType.Integer);
        SqliteParameter pId = updateCmd.Parameters.Add("@id", SqliteType.Integer);

        pTs.Value = nowMs;
        pSev.Value = (int)ActivitySeverity.Warning;

        long nextRevision = _latestRevision;
        for (int i = 0; i < activeRows.Count; i++)
        {
            (long id, string? detail, string? detailKey) = activeRows[i];
            nextRevision++;
            bool hasExistingDetail = !string.IsNullOrWhiteSpace(detail) || !string.IsNullOrWhiteSpace(detailKey);

            pRev.Value = nextRevision;
            pDetail.Value = hasExistingDetail ? (object?)detail ?? DBNull.Value : interruptedDetail;
            pDetailKey.Value = hasExistingDetail ? (object?)detailKey ?? DBNull.Value : interruptedDetailKey;
            pClearDetailArgs.Value = hasExistingDetail ? 0 : 1;
            pId.Value = id;
            updateCmd.ExecuteNonQuery();
        }

        UpsertMeta(tx, MetaKeyLatestRevision, nextRevision.ToString(CultureInfo.InvariantCulture));
        tx.Commit();
        _latestRevision = nextRevision;
        return activeRows.Count;
    }

    public (long Id, long Revision) Insert(ActivityLogEntry entry, bool isPublicSystemEvent)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        long nextRevision = _latestRevision + 1;
        using SqliteTransaction tx = _connection.BeginTransaction();
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO activity_entries (
                revision, timestamp_utc_ms, category, severity, title, detail, target_id,
                is_in_progress, title_key, title_args_json, detail_key, detail_args_json,
                diagnostic_trace, owner_sid, is_public_system_event)
            VALUES (
                @rev, @ts, @cat, @sev, @title, @detail, @targetId,
                @inProg, @titleKey, @titleArgs, @detailKey, @detailArgs,
                @trace, @ownerSid, @isPublic);
            SELECT last_insert_rowid();
            """;

        cmd.Parameters.AddWithValue("@rev", nextRevision);
        cmd.Parameters.AddWithValue("@ts", entry.TimestampUtc.ToUnixTimeMilliseconds());
        cmd.Parameters.AddWithValue("@cat", (int)entry.Category);
        cmd.Parameters.AddWithValue("@sev", (int)entry.Severity);
        cmd.Parameters.AddWithValue("@title", entry.Title);
        cmd.Parameters.AddWithValue("@detail", ToDbValue(entry.Detail));
        cmd.Parameters.AddWithValue("@targetId", ToDbValue(entry.TargetId));
        cmd.Parameters.AddWithValue("@inProg", entry.IsInProgress ? 1 : 0);
        cmd.Parameters.AddWithValue("@titleKey", ToDbValue(entry.TitleKey));
        cmd.Parameters.AddWithValue("@titleArgs", ToDbValue(SerializeArgs(entry.TitleArgs)));
        cmd.Parameters.AddWithValue("@detailKey", ToDbValue(entry.DetailKey));
        cmd.Parameters.AddWithValue("@detailArgs", ToDbValue(SerializeArgs(entry.DetailArgs)));
        cmd.Parameters.AddWithValue("@trace", ToDbValue(entry.DiagnosticTrace));
        cmd.Parameters.AddWithValue("@ownerSid", ToDbValue(entry.OwnerSid));
        cmd.Parameters.AddWithValue("@isPublic", isPublicSystemEvent ? 1 : 0);

        long insertedId = Convert.ToInt64(cmd.ExecuteScalar(), CultureInfo.InvariantCulture);
        UpsertMeta(tx, MetaKeyLatestRevision, nextRevision.ToString(CultureInfo.InvariantCulture));
        tx.Commit();

        _latestRevision = nextRevision;
        if (insertedId > _highestId)
        {
            _highestId = insertedId;
        }

        return (insertedId, nextRevision);
    }

    public bool UpdateOperation(
        long operationId,
        DateTimeOffset timestampUtc,
        ActivitySeverity? finalSeverity,
        bool? isInProgress,
        bool titleUpdated,
        string? updatedTitle,
        string? titleKey,
        IReadOnlyList<string>? titleArgs,
        bool detailUpdated,
        bool detailTextUpdated,
        string? updatedDetail,
        string? detailKey,
        IReadOnlyList<string>? detailArgs,
        bool traceUpdated,
        string? diagnosticTrace,
        out long assignedRevision)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        assignedRevision = _latestRevision;
        long nextRevision = _latestRevision + 1;

        using SqliteTransaction tx = _connection.BeginTransaction();
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;

        var sql = new StringBuilder(384);
        sql.Append("UPDATE activity_entries SET revision = @rev, timestamp_utc_ms = @ts");
        cmd.Parameters.AddWithValue("@rev", nextRevision);
        cmd.Parameters.AddWithValue("@ts", timestampUtc.ToUnixTimeMilliseconds());

        if (finalSeverity.HasValue)
        {
            sql.Append(", severity = @sev");
            cmd.Parameters.AddWithValue("@sev", (int)finalSeverity.Value);
        }

        if (isInProgress.HasValue)
        {
            sql.Append(", is_in_progress = @inProg");
            cmd.Parameters.AddWithValue("@inProg", isInProgress.Value ? 1 : 0);
        }

        if (titleUpdated)
        {
            if (!string.IsNullOrWhiteSpace(updatedTitle))
            {
                sql.Append(", title = @title");
                cmd.Parameters.AddWithValue("@title", updatedTitle);
            }

            sql.Append(", title_key = @titleKey, title_args_json = @titleArgs");
            cmd.Parameters.AddWithValue("@titleKey", ToDbValue(titleKey));
            cmd.Parameters.AddWithValue("@titleArgs", ToDbValue(SerializeArgs(titleArgs)));
        }

        if (detailUpdated)
        {
            if (detailTextUpdated)
            {
                sql.Append(", detail = @detail");
                cmd.Parameters.AddWithValue("@detail", ToDbValue(updatedDetail));
            }

            sql.Append(", detail_key = @detailKey, detail_args_json = @detailArgs");
            cmd.Parameters.AddWithValue("@detailKey", ToDbValue(detailKey));
            cmd.Parameters.AddWithValue("@detailArgs", ToDbValue(SerializeArgs(detailArgs)));
        }

        if (traceUpdated)
        {
            sql.Append(", diagnostic_trace = @trace");
            cmd.Parameters.AddWithValue("@trace", ToDbValue(diagnosticTrace));
        }

        sql.Append(" WHERE id = @id;");
        cmd.Parameters.AddWithValue("@id", operationId);
        cmd.CommandText = sql.ToString();

        int affected = cmd.ExecuteNonQuery();
        if (affected <= 0)
        {
            tx.Rollback();
            return false;
        }

        UpsertMeta(tx, MetaKeyLatestRevision, nextRevision.ToString(CultureInfo.InvariantCulture));
        tx.Commit();
        _latestRevision = nextRevision;
        assignedRevision = nextRevision;
        return true;
    }

    public long ClearCompleted()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        long nextRevision = _latestRevision + 1;
        using (SqliteTransaction tx = _connection.BeginTransaction())
        {
            using SqliteCommand delCmd = _connection.CreateCommand();
            delCmd.Transaction = tx;
            delCmd.CommandText = "DELETE FROM activity_entries WHERE is_in_progress = 0;";
            delCmd.ExecuteNonQuery();

            UpsertMeta(tx, MetaKeyLatestRevision, nextRevision.ToString(CultureInfo.InvariantCulture));
            UpsertMeta(tx, MetaKeyClearRevision, nextRevision.ToString(CultureInfo.InvariantCulture));
            tx.Commit();
        }

        _latestRevision = nextRevision;
        _clearRevision = nextRevision;

        ReclaimFreelistAndCheckpoint(maxPasses: 4);
        return nextRevision;
    }

    public void SeedWatermarksAfterRecovery(
        long idFloor,
        long revisionFloor,
        IReadOnlyList<(ActivityLogEntry Entry, bool IsPublicSystemEvent)> activeEntries)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        long effectiveIdFloor = Math.Max(idFloor, _highestId);
        long effectiveRevision = Math.Max(revisionFloor + 1, _latestRevision + 1);

        using SqliteTransaction tx = _connection.BeginTransaction();

        using (SqliteCommand seqDel = _connection.CreateCommand())
        {
            seqDel.Transaction = tx;
            seqDel.CommandText = "DELETE FROM sqlite_sequence WHERE name = 'activity_entries';";
            seqDel.ExecuteNonQuery();
        }

        if (effectiveIdFloor > 0)
        {
            using SqliteCommand seqIns = _connection.CreateCommand();
            seqIns.Transaction = tx;
            seqIns.CommandText = "INSERT INTO sqlite_sequence (name, seq) VALUES ('activity_entries', @seq);";
            seqIns.Parameters.AddWithValue("@seq", effectiveIdFloor);
            seqIns.ExecuteNonQuery();
        }

        for (int i = 0; i < activeEntries.Count; i++)
        {
            (ActivityLogEntry entry, bool isPublic) = activeEntries[i];
            if (entry.Id > effectiveIdFloor)
            {
                effectiveIdFloor = entry.Id;
            }

            effectiveRevision++;
            using SqliteCommand ins = _connection.CreateCommand();
            ins.Transaction = tx;
            ins.CommandText = """
                INSERT OR REPLACE INTO activity_entries (
                    id, revision, timestamp_utc_ms, category, severity, title, detail, target_id,
                    is_in_progress, title_key, title_args_json, detail_key, detail_args_json,
                    diagnostic_trace, owner_sid, is_public_system_event)
                VALUES (
                    @id, @rev, @ts, @cat, @sev, @title, @detail, @targetId,
                    1, @titleKey, @titleArgs, @detailKey, @detailArgs,
                    @trace, @ownerSid, @isPublic);
                """;
            ins.Parameters.AddWithValue("@id", entry.Id);
            ins.Parameters.AddWithValue("@rev", effectiveRevision);
            ins.Parameters.AddWithValue("@ts", entry.TimestampUtc.ToUnixTimeMilliseconds());
            ins.Parameters.AddWithValue("@cat", (int)entry.Category);
            ins.Parameters.AddWithValue("@sev", (int)entry.Severity);
            ins.Parameters.AddWithValue("@title", entry.Title);
            ins.Parameters.AddWithValue("@detail", ToDbValue(entry.Detail));
            ins.Parameters.AddWithValue("@targetId", ToDbValue(entry.TargetId));
            ins.Parameters.AddWithValue("@titleKey", ToDbValue(entry.TitleKey));
            ins.Parameters.AddWithValue("@titleArgs", ToDbValue(SerializeArgs(entry.TitleArgs)));
            ins.Parameters.AddWithValue("@detailKey", ToDbValue(entry.DetailKey));
            ins.Parameters.AddWithValue("@detailArgs", ToDbValue(SerializeArgs(entry.DetailArgs)));
            ins.Parameters.AddWithValue("@trace", ToDbValue(entry.DiagnosticTrace));
            ins.Parameters.AddWithValue("@ownerSid", ToDbValue(entry.OwnerSid));
            ins.Parameters.AddWithValue("@isPublic", isPublic ? 1 : 0);
            ins.ExecuteNonQuery();
        }

        // Bump clear_revision so online UI clients reset cleanly after a mid-run quarantine rebuild.
        UpsertMeta(tx, MetaKeyLatestRevision, effectiveRevision.ToString(CultureInfo.InvariantCulture));
        UpsertMeta(tx, MetaKeyClearRevision, effectiveRevision.ToString(CultureInfo.InvariantCulture));
        tx.Commit();

        _highestId = effectiveIdFloor;
        _latestRevision = effectiveRevision;
        _clearRevision = effectiveRevision;
    }

    public ActivityQueryResult Query(ActivityQueryParameters parameters)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        int limit = Math.Clamp(parameters.Limit ?? DefaultPageSize, 1, MaxPageSize);
        bool restrictToNonAdmin = parameters.FilterCallerSid is not null;
        string? callerSid = string.IsNullOrWhiteSpace(parameters.FilterCallerSid)
            ? null
            : parameters.FilterCallerSid.Trim();

        using SqliteTransaction tx = _connection.BeginTransaction();
        long latestRevision = ReadMetaLong(tx, MetaKeyLatestRevision, _latestRevision);
        long clearRevision = ReadMetaLong(tx, MetaKeyClearRevision, _clearRevision);

        // Mode 1: Legacy / CLI forward drain via AfterActivityId (ascending id order)
        if (parameters.AfterActivityId.HasValue)
        {
            (List<ActivityLogEntry> entries, bool hasMore) = QueryAfterId(
                tx,
                parameters.AfterActivityId.Value,
                limit,
                parameters.Filter,
                parameters.CategoryFilter,
                parameters.SeverityFilter,
                restrictToNonAdmin,
                callerSid);
            tx.Commit();
            return new ActivityQueryResult(entries, hasMore, latestRevision, ResetRequired: false);
        }

        // Mode 2: InProgress tab — always query the live active slice directly via idx_activity_active.
        if (parameters.Filter == ActivityFilterMode.InProgress)
        {
            (List<ActivityLogEntry> activeEntries, bool hasMoreActive) = QueryActiveRows(
                tx,
                limit,
                parameters.CategoryFilter,
                parameters.SeverityFilter,
                restrictToNonAdmin,
                callerSid,
                remainingByteBudget: MaxResponseEstimatedBytes);
            tx.Commit();
            return new ActivityQueryResult(activeEntries, hasMoreActive, latestRevision, ResetRequired: false);
        }

        // Mode 3: Revision delta poll for All / Issues with O(1) anti-DoS reset guard.
        if (parameters.AfterRevision.HasValue)
        {
            long afterRev = parameters.AfterRevision.Value;
            bool forceReset = afterRev > latestRevision
                || clearRevision > afterRev
                || (latestRevision - afterRev) > MaxRevisionDeltaWindow;

            if (!forceReset && latestRevision <= afterRev)
            {
                tx.Commit();
                return new ActivityQueryResult([], HasMore: false, latestRevision, ResetRequired: false);
            }

            if (!forceReset)
            {
                (List<ActivityLogEntry> deltaEntries, bool deltaOverflowed) = QueryRevisionDelta(
                    tx,
                    afterRev,
                    limit,
                    parameters.Filter,
                    parameters.CategoryFilter,
                    parameters.SeverityFilter,
                    restrictToNonAdmin,
                    callerSid);

                if (!deltaOverflowed)
                {
                    tx.Commit();
                    return new ActivityQueryResult(deltaEntries, HasMore: false, latestRevision, ResetRequired: false);
                }

                forceReset = true;
            }

            // Single-roundtrip fallback: return ResetRequired = true with a fresh Page 1.
            ActivityQueryResult resetPage = QueryPageLocked(
                tx,
                latestRevision,
                beforeTsMs: null,
                beforeId: null,
                limit,
                parameters.Filter,
                parameters.CategoryFilter,
                parameters.SeverityFilter,
                restrictToNonAdmin,
                callerSid,
                resetRequired: true);
            tx.Commit();
            return resetPage;
        }

        // Mode 4: Initial Page 1 OR bottom keyset pagination.
        long? resolvedBeforeTs = parameters.BeforeTimestampUtcMs;
        long? resolvedBeforeId = parameters.BeforeActivityId;

        if (resolvedBeforeId.HasValue && !resolvedBeforeTs.HasValue)
        {
            long? lookedUpTs = TryResolveVisibleCompletedTimestamp(
                tx,
                resolvedBeforeId.Value,
                restrictToNonAdmin,
                callerSid);
            if (!lookedUpTs.HasValue)
            {
                tx.Commit();
                return new ActivityQueryResult([], HasMore: false, latestRevision, ResetRequired: false);
            }

            resolvedBeforeTs = lookedUpTs.Value;
        }

        ActivityQueryResult page = QueryPageLocked(
            tx,
            latestRevision,
            resolvedBeforeTs,
            resolvedBeforeId,
            limit,
            parameters.Filter,
            parameters.CategoryFilter,
            parameters.SeverityFilter,
            restrictToNonAdmin,
            callerSid,
            resetRequired: false);
        tx.Commit();
        return page;
    }

    public IReadOnlyList<ActivityLogEntry> QueryRecentForDiagnostics(int maxEntries)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        int clamped = Math.Clamp(maxEntries, 1, 5_000);
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.CommandText = """
            SELECT id, timestamp_utc_ms, category, severity, title, detail, target_id,
                   is_in_progress, title_key, title_args_json, detail_key, detail_args_json,
                   diagnostic_trace, owner_sid
            FROM activity_entries
            ORDER BY is_in_progress DESC, timestamp_utc_ms DESC, id DESC
            LIMIT @limit;
            """;
        cmd.Parameters.AddWithValue("@limit", clamped);

        List<ActivityLogEntry> result = new(Math.Min(clamped, 512));
        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            result.Add(ReadEntry(reader, restrictToNonAdmin: false));
        }

        return result;
    }

    public (long TotalCount, long TrackedBytes) GetStats()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        long count = ExecuteScalarLong("SELECT COUNT(*) FROM activity_entries;");
        long bytes = GetTrackedDatabaseBytes();
        return (count, bytes);
    }

    public long GetTrackedDatabaseBytes()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        long pageCount = ExecuteScalarLong("PRAGMA page_count;");
        long pageSize = ExecuteScalarLong("PRAGMA page_size;");
        long walBytes = 0L;
        try
        {
            string walPath = DbPath + "-wal";
            if (File.Exists(walPath))
            {
                walBytes = new FileInfo(walPath).Length;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }

        return (pageCount * pageSize) + walBytes;
    }

    public bool ReclaimFreelistAndCheckpoint(int maxPasses = 1)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        bool reclaimedAny = false;
        int passes = Math.Clamp(maxPasses, 1, 64);
        for (int i = 0; i < passes; i++)
        {
            long bytesBefore = GetTrackedDatabaseBytes();
            long freelistBefore = ExecuteScalarLong("PRAGMA freelist_count;");
            if (freelistBefore > 0)
            {
                ExecuteNonQuery(string.Create(CultureInfo.InvariantCulture, $"PRAGMA incremental_vacuum({VacuumSlicePages});"));
            }

            ExecuteNonQuery("PRAGMA wal_checkpoint(TRUNCATE);");

            long freelistAfter = ExecuteScalarLong("PRAGMA freelist_count;");
            long bytesAfter = GetTrackedDatabaseBytes();
            if (freelistAfter < freelistBefore || bytesAfter < bytesBefore)
            {
                reclaimedAny = true;
            }

            if (freelistAfter == 0 || freelistAfter >= freelistBefore)
            {
                break;
            }
        }

        return reclaimedAny;
    }

    /// <summary>
    /// Deletes a single bounded chunk of the oldest completed entries and runs a bounded
    /// <c>PRAGMA incremental_vacuum</c> + <c>wal_checkpoint(TRUNCATE)</c> slice.
    /// Returns <see langword="true"/> when more slices may still be needed.
    /// </summary>
    public bool PruneQuotaSlice(long maxStorageBytes, out int deletedRows)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        deletedRows = 0;

        long currentBytes = GetTrackedDatabaseBytes();
        long targetBytes = (long)(maxStorageBytes * QuotaTargetRatio);
        if (currentBytes <= targetBytes)
        {
            return false;
        }

        long completedCount = ExecuteScalarLong("SELECT COUNT(*) FROM activity_entries WHERE is_in_progress = 0;");
        if (completedCount <= 0)
        {
            bool reclaimed = ReclaimFreelistAndCheckpoint(maxPasses: 1);
            return reclaimed && GetTrackedDatabaseBytes() > targetBytes;
        }

        double gapFraction = Math.Clamp((currentBytes - targetBytes) / (double)Math.Max(currentBytes, 1L), 0.15, 0.90);
        int rowsToDelete = (int)Math.Clamp(Math.Ceiling(completedCount * gapFraction), 100L, DeleteChunkRows);

        using (SqliteTransaction tx = _connection.BeginTransaction())
        {
            using SqliteCommand delCmd = _connection.CreateCommand();
            delCmd.Transaction = tx;
            delCmd.CommandText = """
                DELETE FROM activity_entries
                WHERE id IN (
                    SELECT id
                    FROM activity_entries
                    WHERE is_in_progress = 0
                    ORDER BY timestamp_utc_ms ASC, id ASC
                    LIMIT @rows
                );
                """;
            delCmd.Parameters.AddWithValue("@rows", rowsToDelete);
            deletedRows = delCmd.ExecuteNonQuery();
            tx.Commit();
        }

        long bytesBeforeVacuum = GetTrackedDatabaseBytes();
        ExecuteNonQuery(string.Create(CultureInfo.InvariantCulture, $"PRAGMA incremental_vacuum({VacuumSlicePages});"));
        ExecuteNonQuery("PRAGMA wal_checkpoint(TRUNCATE);");
        long bytesAfterVacuum = GetTrackedDatabaseBytes();

        if (deletedRows <= 0 && bytesAfterVacuum >= bytesBeforeVacuum)
        {
            return false;
        }

        return bytesAfterVacuum > targetBytes;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try
        {
            ExecuteNonQuery("PRAGMA wal_checkpoint(TRUNCATE);");
        }
        catch (Exception ex) when (ex is SqliteException or IOException or ObjectDisposedException)
        {
            LogFinalCheckpointSkipped(_logger, DbPath, ex);
        }

        _connection.Dispose();
    }

    private ActivityQueryResult QueryPageLocked(
        SqliteTransaction tx,
        long latestRevision,
        long? beforeTsMs,
        long? beforeId,
        int limit,
        ActivityFilterMode? filter,
        ActivityCategory? categoryFilter,
        ActivitySeverity? severityFilter,
        bool restrictToNonAdmin,
        string? callerSid,
        bool resetRequired)
    {
        bool isInitialPage = !beforeTsMs.HasValue && !beforeId.HasValue;
        var entries = new List<ActivityLogEntry>(Math.Min(limit + 8, MaxPageSize + MaxActiveEntriesPerPage));
        int usedBytes = 0;

        if (isInitialPage && filter != ActivityFilterMode.Issues)
        {
            (List<ActivityLogEntry> activeRows, _) = QueryActiveRows(
                tx,
                MaxActiveEntriesPerPage,
                categoryFilter,
                severityFilter,
                restrictToNonAdmin,
                callerSid,
                remainingByteBudget: MaxResponseEstimatedBytes / 2);

            for (int i = 0; i < activeRows.Count; i++)
            {
                entries.Add(activeRows[i]);
                usedBytes += EstimateSerializedBytes(activeRows[i]);
            }
        }

        int remainingBudget = Math.Max(0, MaxResponseEstimatedBytes - usedBytes);
        (List<ActivityLogEntry> completedRows, bool hasMore) = QueryCompletedRows(
            tx,
            beforeTsMs,
            beforeId,
            limit,
            filter,
            categoryFilter,
            severityFilter,
            restrictToNonAdmin,
            callerSid,
            remainingBudget);

        entries.AddRange(completedRows);
        return new ActivityQueryResult(entries, hasMore, latestRevision, resetRequired);
    }

    private (List<ActivityLogEntry> Entries, bool HasMore) QueryActiveRows(
        SqliteTransaction tx,
        int limit,
        ActivityCategory? categoryFilter,
        ActivitySeverity? severityFilter,
        bool restrictToNonAdmin,
        string? callerSid,
        int remainingByteBudget)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;

        var where = new StringBuilder("WHERE is_in_progress = 1");
        AppendOptionalFilters(where, cmd, categoryFilter, severityFilter);

        if (restrictToNonAdmin)
        {
            if (callerSid is not null)
            {
                where.Append(" AND (owner_sid = @callerSid OR is_public_system_event = 1)");
                cmd.Parameters.AddWithValue("@callerSid", callerSid);
            }
            else
            {
                where.Append(" AND is_public_system_event = 1");
            }
        }

        cmd.CommandText = $"""
            SELECT id, timestamp_utc_ms, category, severity, title, detail, target_id,
                   is_in_progress, title_key, title_args_json, detail_key, detail_args_json,
                   diagnostic_trace, owner_sid
            FROM activity_entries
            {where}
            ORDER BY timestamp_utc_ms DESC, id DESC
            LIMIT @limitPlusOne;
            """;
        cmd.Parameters.AddWithValue("@limitPlusOne", limit + 1);

        return ReadBoundedEntries(cmd, limit, remainingByteBudget, restrictToNonAdmin, ensureAtLeastOne: false);
    }

    private (List<ActivityLogEntry> Entries, bool HasMore) QueryCompletedRows(
        SqliteTransaction tx,
        long? beforeTsMs,
        long? beforeId,
        int limit,
        ActivityFilterMode? filter,
        ActivityCategory? categoryFilter,
        ActivitySeverity? severityFilter,
        bool restrictToNonAdmin,
        string? callerSid,
        int remainingByteBudget)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;

        bool hasCursor = beforeTsMs.HasValue && beforeId.HasValue;
        bool issuesOnly = filter == ActivityFilterMode.Issues;

        if (!restrictToNonAdmin)
        {
            var where = new StringBuilder("WHERE is_in_progress = 0");
            if (issuesOnly)
            {
                where.Append(" AND severity IN (3, 4)");
            }

            if (hasCursor)
            {
                where.Append(" AND (timestamp_utc_ms, id) < (@beforeTs, @beforeId)");
                cmd.Parameters.AddWithValue("@beforeTs", beforeTsMs!.Value);
                cmd.Parameters.AddWithValue("@beforeId", beforeId!.Value);
            }

            AppendOptionalFilters(where, cmd, categoryFilter, severityFilter);

            cmd.CommandText = $"""
                SELECT id, timestamp_utc_ms, category, severity, title, detail, target_id,
                       is_in_progress, title_key, title_args_json, detail_key, detail_args_json,
                       diagnostic_trace, owner_sid
                FROM activity_entries
                {where}
                ORDER BY timestamp_utc_ms DESC, id DESC
                LIMIT @limitPlusOne;
                """;
            cmd.Parameters.AddWithValue("@limitPlusOne", limit + 1);
            return ReadBoundedEntries(cmd, limit, remainingByteBudget, restrictToNonAdmin: false, ensureAtLeastOne: true);
        }

        // Non-admin: bounded UNION ALL across idx_activity_owner_time and idx_activity_public_time.
        var sharedFilters = new StringBuilder();
        if (issuesOnly)
        {
            sharedFilters.Append(" AND severity IN (3, 4)");
        }

        if (hasCursor)
        {
            sharedFilters.Append(" AND (timestamp_utc_ms, id) < (@beforeTs, @beforeId)");
            cmd.Parameters.AddWithValue("@beforeTs", beforeTsMs!.Value);
            cmd.Parameters.AddWithValue("@beforeId", beforeId!.Value);
        }

        AppendOptionalFilters(sharedFilters, cmd, categoryFilter, severityFilter);
        string sharedSql = sharedFilters.ToString();
        cmd.Parameters.AddWithValue("@limitPlusOne", limit + 1);

        if (callerSid is null)
        {
            // Fail closed: empty/missing caller SID may only see public system events.
            cmd.CommandText = $"""
                SELECT id, timestamp_utc_ms, category, severity, title, detail, target_id,
                       is_in_progress, title_key, title_args_json, detail_key, detail_args_json,
                       diagnostic_trace, owner_sid
                FROM activity_entries
                WHERE is_in_progress = 0 AND is_public_system_event = 1{sharedSql}
                ORDER BY timestamp_utc_ms DESC, id DESC
                LIMIT @limitPlusOne;
                """;
            return ReadBoundedEntries(cmd, limit, remainingByteBudget, restrictToNonAdmin: true, ensureAtLeastOne: true);
        }

        cmd.Parameters.AddWithValue("@callerSid", callerSid);
        cmd.CommandText = $"""
            SELECT * FROM (
                SELECT id, timestamp_utc_ms, category, severity, title, detail, target_id,
                       is_in_progress, title_key, title_args_json, detail_key, detail_args_json,
                       diagnostic_trace, owner_sid
                FROM activity_entries
                WHERE is_in_progress = 0 AND owner_sid = @callerSid AND is_public_system_event = 0{sharedSql}
                ORDER BY timestamp_utc_ms DESC, id DESC
                LIMIT @limitPlusOne
            )
            UNION ALL
            SELECT * FROM (
                SELECT id, timestamp_utc_ms, category, severity, title, detail, target_id,
                       is_in_progress, title_key, title_args_json, detail_key, detail_args_json,
                       diagnostic_trace, owner_sid
                FROM activity_entries
                WHERE is_in_progress = 0 AND is_public_system_event = 1{sharedSql}
                ORDER BY timestamp_utc_ms DESC, id DESC
                LIMIT @limitPlusOne
            )
            ORDER BY timestamp_utc_ms DESC, id DESC
            LIMIT @limitPlusOne;
            """;

        return ReadBoundedEntries(cmd, limit, remainingByteBudget, restrictToNonAdmin: true, ensureAtLeastOne: true);
    }

    private (List<ActivityLogEntry> Entries, bool Overflowed) QueryRevisionDelta(
        SqliteTransaction tx,
        long afterRevision,
        int limit,
        ActivityFilterMode? filter,
        ActivityCategory? categoryFilter,
        ActivitySeverity? severityFilter,
        bool restrictToNonAdmin,
        string? callerSid)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;

        var where = new StringBuilder("WHERE revision > @afterRev");
        cmd.Parameters.AddWithValue("@afterRev", afterRevision);

        if (filter == ActivityFilterMode.Issues)
        {
            where.Append(" AND severity IN (3, 4)");
        }

        AppendOptionalFilters(where, cmd, categoryFilter, severityFilter);

        if (restrictToNonAdmin)
        {
            if (callerSid is not null)
            {
                where.Append(" AND (owner_sid = @callerSid OR is_public_system_event = 1)");
                cmd.Parameters.AddWithValue("@callerSid", callerSid);
            }
            else
            {
                where.Append(" AND is_public_system_event = 1");
            }
        }

        cmd.CommandText = $"""
            SELECT id, timestamp_utc_ms, category, severity, title, detail, target_id,
                   is_in_progress, title_key, title_args_json, detail_key, detail_args_json,
                   diagnostic_trace, owner_sid
            FROM activity_entries
            {where}
            ORDER BY revision ASC
            LIMIT @limitPlusOne;
            """;
        cmd.Parameters.AddWithValue("@limitPlusOne", limit + 1);

        (List<ActivityLogEntry> list, bool overflowed) = ReadBoundedEntries(
            cmd,
            limit,
            MaxResponseEstimatedBytes,
            restrictToNonAdmin,
            ensureAtLeastOne: false);

        if (!overflowed && list.Count > 1)
        {
            list.Sort(CompareNewestFirst);
        }

        return (list, overflowed);
    }

    private (List<ActivityLogEntry> Entries, bool HasMore) QueryAfterId(
        SqliteTransaction tx,
        long afterId,
        int limit,
        ActivityFilterMode? filter,
        ActivityCategory? categoryFilter,
        ActivitySeverity? severityFilter,
        bool restrictToNonAdmin,
        string? callerSid)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;

        var where = new StringBuilder("WHERE id > @afterId");
        cmd.Parameters.AddWithValue("@afterId", afterId);

        if (filter == ActivityFilterMode.InProgress)
        {
            where.Append(" AND is_in_progress = 1");
        }
        else if (filter == ActivityFilterMode.Issues)
        {
            where.Append(" AND severity IN (3, 4)");
        }

        AppendOptionalFilters(where, cmd, categoryFilter, severityFilter);

        if (restrictToNonAdmin)
        {
            if (callerSid is not null)
            {
                where.Append(" AND (owner_sid = @callerSid OR is_public_system_event = 1)");
                cmd.Parameters.AddWithValue("@callerSid", callerSid);
            }
            else
            {
                where.Append(" AND is_public_system_event = 1");
            }
        }

        cmd.CommandText = $"""
            SELECT id, timestamp_utc_ms, category, severity, title, detail, target_id,
                   is_in_progress, title_key, title_args_json, detail_key, detail_args_json,
                   diagnostic_trace, owner_sid
            FROM activity_entries
            {where}
            ORDER BY id ASC
            LIMIT @limitPlusOne;
            """;
        cmd.Parameters.AddWithValue("@limitPlusOne", limit + 1);

        return ReadBoundedEntries(cmd, limit, MaxResponseEstimatedBytes, restrictToNonAdmin, ensureAtLeastOne: true);
    }

    private long? TryResolveVisibleCompletedTimestamp(
        SqliteTransaction tx,
        long beforeId,
        bool restrictToNonAdmin,
        string? callerSid)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;

        var where = new StringBuilder("WHERE id = @id AND is_in_progress = 0");
        cmd.Parameters.AddWithValue("@id", beforeId);

        if (restrictToNonAdmin)
        {
            if (callerSid is not null)
            {
                where.Append(" AND (owner_sid = @callerSid OR is_public_system_event = 1)");
                cmd.Parameters.AddWithValue("@callerSid", callerSid);
            }
            else
            {
                where.Append(" AND is_public_system_event = 1");
            }
        }

        cmd.CommandText = $"SELECT timestamp_utc_ms FROM activity_entries {where} LIMIT 1;";
        object? scalar = cmd.ExecuteScalar();
        return scalar is null or DBNull ? null : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
    }

    private static (List<ActivityLogEntry> Entries, bool HasMore) ReadBoundedEntries(
        SqliteCommand cmd,
        int limit,
        int maxEstimatedBytes,
        bool restrictToNonAdmin,
        bool ensureAtLeastOne)
    {
        var result = new List<ActivityLogEntry>(Math.Min(limit, 128));
        bool hasMore = false;
        int estimatedBytes = 0;

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            if (result.Count >= limit)
            {
                hasMore = true;
                break;
            }

            ActivityLogEntry entry = ReadEntry(reader, restrictToNonAdmin);
            int entryBytes = EstimateSerializedBytes(entry);
            if (result.Count > 0 && estimatedBytes + entryBytes > maxEstimatedBytes)
            {
                hasMore = true;
                break;
            }

            if (!ensureAtLeastOne && result.Count == 0 && entryBytes > maxEstimatedBytes)
            {
                hasMore = true;
                break;
            }

            result.Add(entry);
            estimatedBytes += entryBytes;
        }

        return (result, hasMore);
    }

    private static void AppendOptionalFilters(
        StringBuilder where,
        SqliteCommand cmd,
        ActivityCategory? categoryFilter,
        ActivitySeverity? severityFilter)
    {
        if (categoryFilter.HasValue)
        {
            where.Append(" AND category = @catFilter");
            if (!cmd.Parameters.Contains("@catFilter"))
            {
                cmd.Parameters.AddWithValue("@catFilter", (int)categoryFilter.Value);
            }
        }

        if (severityFilter.HasValue)
        {
            where.Append(" AND severity = @sevFilter");
            if (!cmd.Parameters.Contains("@sevFilter"))
            {
                cmd.Parameters.AddWithValue("@sevFilter", (int)severityFilter.Value);
            }
        }
    }

    private static ActivityLogEntry ReadEntry(SqliteDataReader reader, bool restrictToNonAdmin)
    {
        long id = reader.GetInt64(0);
        long tsMs = reader.GetInt64(1);
        var category = (ActivityCategory)reader.GetInt32(2);
        var severity = (ActivitySeverity)reader.GetInt32(3);
        string title = reader.GetString(4);
        string? detail = reader.IsDBNull(5) ? null : reader.GetString(5);
        string? targetId = reader.IsDBNull(6) ? null : reader.GetString(6);
        bool isInProgress = reader.GetInt32(7) != 0;
        string? titleKey = reader.IsDBNull(8) ? null : reader.GetString(8);
        string[]? titleArgs = reader.IsDBNull(9) ? null : DeserializeArgs(reader.GetString(9));
        string? detailKey = reader.IsDBNull(10) ? null : reader.GetString(10);
        string[]? detailArgs = reader.IsDBNull(11) ? null : DeserializeArgs(reader.GetString(11));
        string? diagnosticTrace = reader.IsDBNull(12) ? null : reader.GetString(12);
        string? ownerSid = reader.IsDBNull(13) ? null : reader.GetString(13);

        if (restrictToNonAdmin)
        {
            diagnosticTrace = null;
            if (string.Equals(titleKey, "Activity.ServiceReady", StringComparison.Ordinal))
            {
                detail = null;
                detailKey = null;
                detailArgs = null;
            }
        }

        return new ActivityLogEntry(
            Id: id,
            TimestampUtc: DateTimeOffset.FromUnixTimeMilliseconds(tsMs),
            Category: category,
            Severity: severity,
            Title: title,
            Detail: detail,
            TargetId: targetId,
            IsInProgress: isInProgress,
            TitleKey: titleKey,
            TitleArgs: titleArgs,
            DetailKey: detailKey,
            DetailArgs: detailArgs,
            DiagnosticTrace: diagnosticTrace,
            OwnerSid: ownerSid);
    }

    internal static int CompareNewestFirst(ActivityLogEntry left, ActivityLogEntry right)
    {
        int progressCmp = right.IsInProgress.CompareTo(left.IsInProgress);
        if (progressCmp != 0)
        {
            return progressCmp;
        }

        int timeCmp = right.TimestampUtc.ToUnixTimeMilliseconds().CompareTo(left.TimestampUtc.ToUnixTimeMilliseconds());
        if (timeCmp != 0)
        {
            return timeCmp;
        }

        return right.Id.CompareTo(left.Id);
    }

    internal static int EstimateSerializedBytes(ActivityLogEntry entry)
    {
        // JavaScriptEncoder.Default escapes CJK characters as 6-byte \uXXXX sequences.
        int chars = (entry.Title?.Length ?? 0)
            + (entry.Detail?.Length ?? 0)
            + (entry.TargetId?.Length ?? 0)
            + (entry.TitleKey?.Length ?? 0)
            + (entry.DetailKey?.Length ?? 0)
            + (entry.DiagnosticTrace?.Length ?? 0)
            + (entry.OwnerSid?.Length ?? 0);

        if (entry.TitleArgs is { Count: > 0 })
        {
            for (int i = 0; i < entry.TitleArgs.Count; i++)
            {
                chars += entry.TitleArgs[i]?.Length ?? 0;
            }
        }

        if (entry.DetailArgs is { Count: > 0 })
        {
            for (int i = 0; i < entry.DetailArgs.Count; i++)
            {
                chars += entry.DetailArgs[i]?.Length ?? 0;
            }
        }

        return (chars * 6) + 256;
    }

    private void ConfigureConnectionPragmas()
    {
        ExecuteNonQuery("PRAGMA journal_mode = WAL;");
        ExecuteNonQuery("PRAGMA synchronous = NORMAL;");
        ExecuteNonQuery("PRAGMA temp_store = MEMORY;");
        ExecuteNonQuery("PRAGMA cache_size = -2000;");
        ExecuteNonQuery("PRAGMA busy_timeout = 5000;");
    }

    private void EnsureSchema(bool isBrandNew)
    {
        long userVersion = ExecuteScalarLong("PRAGMA user_version;");
        if (userVersion > CurrentSchemaVersion)
        {
            throw new ActivityFutureSchemaVersionException(DbPath, (int)userVersion, CurrentSchemaVersion);
        }

        if (!isBrandNew && userVersion > 0 && userVersion < CurrentSchemaVersion)
        {
            CreatePreMigrationBackup((int)userVersion);
        }

        using SqliteTransaction tx = _connection.BeginTransaction();
        using (SqliteCommand cmd = _connection.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = """
                CREATE TABLE IF NOT EXISTS meta (
                    key   TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS activity_entries (
                    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
                    revision                INTEGER NOT NULL,
                    timestamp_utc_ms        INTEGER NOT NULL,
                    category                INTEGER NOT NULL,
                    severity                INTEGER NOT NULL,
                    title                   TEXT NOT NULL,
                    detail                  TEXT NULL,
                    target_id               TEXT NULL,
                    is_in_progress          INTEGER NOT NULL DEFAULT 0,
                    title_key               TEXT NULL,
                    title_args_json         TEXT NULL,
                    detail_key              TEXT NULL,
                    detail_args_json        TEXT NULL,
                    diagnostic_trace        TEXT NULL,
                    owner_sid               TEXT NULL COLLATE NOCASE,
                    is_public_system_event  INTEGER NOT NULL DEFAULT 0
                );

                CREATE INDEX IF NOT EXISTS idx_activity_completed_time
                    ON activity_entries (timestamp_utc_ms DESC, id DESC)
                    WHERE is_in_progress = 0;

                CREATE INDEX IF NOT EXISTS idx_activity_issues_time
                    ON activity_entries (timestamp_utc_ms DESC, id DESC)
                    WHERE is_in_progress = 0 AND severity IN (3, 4);

                CREATE INDEX IF NOT EXISTS idx_activity_active
                    ON activity_entries (timestamp_utc_ms DESC, id DESC)
                    WHERE is_in_progress = 1;

                CREATE INDEX IF NOT EXISTS idx_activity_owner_time
                    ON activity_entries (owner_sid, timestamp_utc_ms DESC, id DESC)
                    WHERE is_in_progress = 0 AND owner_sid IS NOT NULL AND is_public_system_event = 0;

                CREATE INDEX IF NOT EXISTS idx_activity_public_time
                    ON activity_entries (timestamp_utc_ms DESC, id DESC)
                    WHERE is_in_progress = 0 AND is_public_system_event = 1;

                CREATE INDEX IF NOT EXISTS idx_activity_revision
                    ON activity_entries (revision);
                """;
            cmd.ExecuteNonQuery();
        }

        if (userVersion < CurrentSchemaVersion)
        {
            using SqliteCommand verCmd = _connection.CreateCommand();
            verCmd.Transaction = tx;
            verCmd.CommandText = string.Create(CultureInfo.InvariantCulture, $"PRAGMA user_version = {CurrentSchemaVersion};");
            verCmd.ExecuteNonQuery();
        }

        tx.Commit();
    }

    private void CreatePreMigrationBackup(int oldVersion)
    {
        string backupPath = $"{DbPath}.bak-v{oldVersion}";
        if (File.Exists(backupPath))
        {
            return;
        }

        try
        {
            ExecuteNonQuery("PRAGMA wal_checkpoint(TRUNCATE);");
            File.Copy(DbPath, backupPath, overwrite: false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SqliteException)
        {
            LogBackupFailed(_logger, backupPath, ex);
        }
    }

    private void LoadWatermarks()
    {
        using SqliteTransaction tx = _connection.BeginTransaction();
        long metaLatest = ReadMetaLong(tx, MetaKeyLatestRevision, 0L);
        long metaClear = ReadMetaLong(tx, MetaKeyClearRevision, 0L);

        long maxRowRev = 0L;
        long maxRowId = 0L;
        using (SqliteCommand cmd = _connection.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = "SELECT COALESCE(MAX(revision), 0), COALESCE(MAX(id), 0) FROM activity_entries;";
            using SqliteDataReader reader = cmd.ExecuteReader();
            if (reader.Read())
            {
                maxRowRev = reader.GetInt64(0);
                maxRowId = reader.GetInt64(1);
            }
        }

        long seqId = 0L;
        using (SqliteCommand seqCmd = _connection.CreateCommand())
        {
            seqCmd.Transaction = tx;
            seqCmd.CommandText = "SELECT seq FROM sqlite_sequence WHERE name = 'activity_entries' LIMIT 1;";
            object? scalar = seqCmd.ExecuteScalar();
            if (scalar is not null and not DBNull)
            {
                seqId = Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
            }
        }

        _latestRevision = Math.Max(Math.Max(metaLatest, metaClear), maxRowRev);
        _clearRevision = metaClear;
        _highestId = Math.Max(maxRowId, seqId);
        tx.Commit();
    }

    private long ReadMetaLong(SqliteTransaction tx, string key, long fallback)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "SELECT value FROM meta WHERE key = @key LIMIT 1;";
        cmd.Parameters.AddWithValue("@key", key);
        object? scalar = cmd.ExecuteScalar();
        if (scalar is string text && long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed))
        {
            return parsed;
        }

        return fallback;
    }

    private void UpsertMeta(SqliteTransaction tx, string key, string value)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO meta (key, value)
            VALUES (@key, @value)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value;
            """;
        cmd.Parameters.AddWithValue("@key", key);
        cmd.Parameters.AddWithValue("@value", value);
        cmd.ExecuteNonQuery();
    }

    private void ExecuteNonQuery(string sql)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    private long ExecuteScalarLong(string sql)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.CommandText = sql;
        object? scalar = cmd.ExecuteScalar();
        return scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
    }

    private static string? SerializeArgs(IReadOnlyList<string>? args)
    {
        if (args is null || args.Count == 0)
        {
            return null;
        }

        string[] arr = args as string[] ?? [.. args];
        return JsonSerializer.Serialize(arr, SandvisorIpcJsonContext.Default.StringArray);
    }

    private static string[]? DeserializeArgs(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize(json, SandvisorIpcJsonContext.Default.StringArray);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static object ToDbValue(string? value) => value is null ? DBNull.Value : value;

    private static void ThrowIfFileReparsePoint(string path)
    {
        if (Path.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException($"Activity database file '{path}' is a reparse point and cannot be opened.");
        }
    }

    private static bool TryReadCommittedWalPage1UserVersion(string walPath, int pageSize, out int committedUserVersion)
    {
        committedUserVersion = 0;
        try
        {
            using var fs = new FileStream(walPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (fs.Length < 32 + 24 + pageSize)
            {
                return false;
            }

            Span<byte> walHeader = stackalloc byte[32];
            if (!TryReadExact(fs, walHeader))
            {
                return false;
            }

            uint magic = BinaryPrimitives.ReadUInt32BigEndian(walHeader.Slice(0, 4));
            bool bigEndianChecksum;
            if (magic == WalMagicLittleEndian)
            {
                bigEndianChecksum = false;
            }
            else if (magic == WalMagicBigEndian)
            {
                bigEndianChecksum = true;
            }
            else
            {
                return false;
            }

            uint walPageSize = BinaryPrimitives.ReadUInt32BigEndian(walHeader.Slice(8, 4));
            if (walPageSize != (uint)pageSize)
            {
                return false;
            }

            uint headerSalt1 = BinaryPrimitives.ReadUInt32BigEndian(walHeader.Slice(16, 4));
            uint headerSalt2 = BinaryPrimitives.ReadUInt32BigEndian(walHeader.Slice(20, 4));
            uint expectedHdrS0 = BinaryPrimitives.ReadUInt32BigEndian(walHeader.Slice(24, 4));
            uint expectedHdrS1 = BinaryPrimitives.ReadUInt32BigEndian(walHeader.Slice(28, 4));

            (uint s0, uint s1) = ComputeWalChecksum(walHeader[..24], 0u, 0u, bigEndianChecksum);
            if (s0 != expectedHdrS0 || s1 != expectedHdrS1)
            {
                return false;
            }

            byte[] frameBuffer = new byte[24 + pageSize];
            int? pendingPage1UserVersion = null;
            bool foundCommitted = false;

            while (TryReadExact(fs, frameBuffer))
            {
                ReadOnlySpan<byte> frameHeader = frameBuffer.AsSpan(0, 24);
                ReadOnlySpan<byte> frameData = frameBuffer.AsSpan(24, pageSize);

                uint frameSalt1 = BinaryPrimitives.ReadUInt32BigEndian(frameHeader.Slice(8, 4));
                uint frameSalt2 = BinaryPrimitives.ReadUInt32BigEndian(frameHeader.Slice(12, 4));
                if (frameSalt1 != headerSalt1 || frameSalt2 != headerSalt2)
                {
                    break;
                }

                uint expectedFrameS0 = BinaryPrimitives.ReadUInt32BigEndian(frameHeader.Slice(16, 4));
                uint expectedFrameS1 = BinaryPrimitives.ReadUInt32BigEndian(frameHeader.Slice(20, 4));

                (s0, s1) = ComputeWalChecksum(frameHeader[..8], s0, s1, bigEndianChecksum);
                (s0, s1) = ComputeWalChecksum(frameData, s0, s1, bigEndianChecksum);
                if (s0 != expectedFrameS0 || s1 != expectedFrameS1)
                {
                    break;
                }

                uint pageNumber = BinaryPrimitives.ReadUInt32BigEndian(frameHeader.Slice(0, 4));
                uint dbSizeAfterCommit = BinaryPrimitives.ReadUInt32BigEndian(frameHeader.Slice(4, 4));

                if (pageNumber == 1 && pageSize >= 100 && frameData[..16].SequenceEqual(s_sqliteHeaderMagic))
                {
                    pendingPage1UserVersion = BinaryPrimitives.ReadInt32BigEndian(frameData.Slice(60, 4));
                }

                if (dbSizeAfterCommit > 0)
                {
                    if (pendingPage1UserVersion.HasValue)
                    {
                        committedUserVersion = pendingPage1UserVersion.Value;
                        foundCommitted = true;
                        pendingPage1UserVersion = null;
                    }
                }
            }

            return foundCommitted;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static (uint S0, uint S1) ComputeWalChecksum(
        ReadOnlySpan<byte> data,
        uint s0,
        uint s1,
        bool bigEndian)
    {
        for (int i = 0; i + 8 <= data.Length; i += 8)
        {
            uint x0 = bigEndian
                ? BinaryPrimitives.ReadUInt32BigEndian(data.Slice(i, 4))
                : BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(i, 4));
            uint x1 = bigEndian
                ? BinaryPrimitives.ReadUInt32BigEndian(data.Slice(i + 4, 4))
                : BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(i + 4, 4));
            unchecked
            {
                s0 += x0 + s1;
                s1 += x1 + s0;
            }
        }

        return (s0, s1);
    }

    private static bool TryReadExact(Stream stream, Span<byte> destination)
    {
        int totalRead = 0;
        while (totalRead < destination.Length)
        {
            int read = stream.Read(destination[totalRead..]);
            if (read <= 0)
            {
                return false;
            }

            totalRead += read;
        }

        return true;
    }

    private static void TryMoveOrDeleteFileWithRetry(string sourcePath, string destinationPath)
    {
        if (!File.Exists(sourcePath))
        {
            return;
        }

        for (int attempt = 0; attempt < 4; attempt++)
        {
            try
            {
                File.Move(sourcePath, destinationPath, overwrite: true);
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (attempt < 3)
                {
                    Thread.Sleep(25 * (attempt + 1));
                }
            }
        }

        try
        {
            File.Delete(sourcePath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    [LoggerMessage(
        EventId = 4301,
        Level = LogLevel.Debug,
        Message = "Final WAL checkpoint on Activity database '{DbPath}' skipped during dispose.")]
    private static partial void LogFinalCheckpointSkipped(ILogger logger, string dbPath, Exception exception);

    [LoggerMessage(
        EventId = 4302,
        Level = LogLevel.Warning,
        Message = "Could not create pre-migration backup '{BackupPath}' for Activity database.")]
    private static partial void LogBackupFailed(ILogger logger, string backupPath, Exception exception);
}
