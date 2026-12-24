using System.Diagnostics;
using System.Globalization;
using System.Text;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.Service.Orchestration;

internal readonly record struct CopiedInBaselineFile(
    string GuestPath,
    long SizeBytes,
    DateTime LastWriteTimeUtc,
    string? Sha256 = null);

internal readonly record struct CopiedInBaselineEntry(
    long SizeBytes,
    DateTime LastWriteTimeUtc,
    string? Sha256 = null);

internal sealed partial class SandboxTelemetryDatabase : IDisposable
{
    private sealed record LegacyProcessRow(
        int ProcessId,
        int ParentProcessId,
        string ImageName,
        string? ImagePath,
        string? CommandLine,
        long StartedAtTicks,
        string? RawStartedAt,
        long? ExitedAtTicks,
        int? ExitCode,
        bool IsAlive,
        bool IsTrackedRoot,
        int Source);

    internal const long DefaultMaxStorageBytes = 1024L * 1024L * 1024L;
    internal const int DefaultPageSize = 50;
    internal const int MaxPageSize = 200;
    internal const int MaxProcessTreePageSize = 500;

    private const int QuotaCheckInsertThreshold = 2000;
    private const long QuotaCheckBatchBytesThreshold = 2L * 1024L * 1024L;
    private const int MaxQuotaPrunePasses = 6;
    private const int GraphMaxProcesses = 12;
    private const int GraphMaxFiles = 5;
    private const int GraphMaxRegistry = 4;
    private const int GraphMaxNetwork = 5;
    private const int VacuumMaxPages = 2048;
    private const int MaxVacuumPagesPerPass = 65_536;
    private const int MaxProcessRows = 10_000;
    private const int MinRetainedProcessRows = 100;
    private const int MaxProcessIconRows = 512;
    private const int MaxProcessIconsQueryBase64Chars = 4 * 1024 * 1024;
    internal const int MaxBatchProcesses = 2_000;
    internal const int MaxBatchProcessIcons = 128;
    internal const int MaxBatchFileEvents = 4_000;
    internal const int MaxBatchRegistryEvents = 4_000;
    internal const int MaxBatchNetworkEvents = 4_000;
    private const int MaxPathChars = 2048;
    private const int MaxImageNameChars = 260;
    private const int MaxCommandLineChars = 4096;
    private const int MaxValueDataChars = 4096;
    private const int MaxCreationMethodChars = 64;
    private const double QuotaTriggerRatio = 0.95;
    private const double QuotaPruneFraction = 0.15;

    private const int CurrentSchemaVersionNumber = 4;
    private const string CurrentSchemaVersion = "4";
    private const string MetaKeySchemaVersion = "schema_version";
    private const string MetaKeySandboxName = "sandbox_name";
    private const string MetaKeyLastRuntimeVmId = "last_runtime_vm_id";
    private const string MetaKeyLastAgentInstanceId = "last_agent_instance_id";
    private const string MetaKeyLastGuestSequence = "last_guest_sequence";
    private const string MetaKeyGlobalSequence = "global_sequence";
    private const string MetaKeyHasOfflineScan = "has_offline_scan";
    private const string MetaKeyLastOfflineScanUtc = "last_offline_scan_utc";
    private const string MetaKeyOwnerSid = "owner_sid";

    private static readonly TimeSpan s_quotaCheckInterval = TimeSpan.FromSeconds(30);
    private static readonly Lock s_sqliteInitLock = new();
    private static bool s_sqliteInitialized;

    private readonly Lock _syncLock = new();
    private readonly SqliteConnection _connection;
    private readonly ILogger _logger;

    private string _sandboxName;
    private string? _ownerSid;
    private Guid _lastRuntimeVmId;
    private string _lastAgentInstanceId = string.Empty;
    private long _lastGuestSequence;
    private long _globalSequence;
    private bool _hasOfflineScan;
    private DateTimeOffset? _lastOfflineScanUtc;
    private int _insertsSinceQuotaCheck;
    private long _bytesSinceQuotaCheck;
    private DateTimeOffset _lastQuotaCheckUtc = DateTimeOffset.MinValue;
    private bool _disposed;

    public SandboxTelemetryDatabase(
        string sandboxId,
        string sandboxName,
        string dbPath,
        ILogger? logger = null,
        Detection.DetectionProfile? rules = null)
    {
        _rules = rules;
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentException.ThrowIfNullOrWhiteSpace(dbPath);

        EnsureSqliteInitialized();

        SandboxId = sandboxId.Trim();
        DbPath = Path.GetFullPath(dbPath);
        _sandboxName = string.IsNullOrWhiteSpace(sandboxName) ? SandboxId : sandboxName.Trim();
        _logger = logger ?? NullLogger.Instance;

        string? parentDir = Path.GetDirectoryName(DbPath);
        if (!string.IsNullOrWhiteSpace(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        var connectionStringBuilder = new SqliteConnectionStringBuilder
        {
            DataSource = DbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Default,
            Pooling = false,
        };

        _connection = new SqliteConnection(connectionStringBuilder.ToString());
        _connection.Open();

        try
        {
            ConfigurePragmasLocked();
            int? priorSchemaVersion = ValidateExistingSchemaVersionLocked();
            EnsureSchemaLocked(priorSchemaVersion);
            LoadOrInitializeMetaLocked();
        }
        catch
        {
            _connection.Dispose();
            throw;
        }
    }

    public string SandboxId { get; }

    public string DbPath { get; }

    public string SandboxName
    {
        get
        {
            lock (_syncLock)
            {
                return _sandboxName;
            }
        }
    }

    public void UpdateSandboxName(string sandboxName)
    {
        if (string.IsNullOrWhiteSpace(sandboxName))
        {
            return;
        }

        string trimmed = sandboxName.Trim();
        lock (_syncLock)
        {
            if (_disposed || string.Equals(_sandboxName, trimmed, StringComparison.Ordinal))
            {
                return;
            }

            _sandboxName = trimmed;
            using SqliteTransaction tx = _connection.BeginTransaction();
            UpsertMetaLocked(tx, MetaKeySandboxName, _sandboxName);
            tx.Commit();
        }
    }

    public string? OwnerSid
    {
        get
        {
            lock (_syncLock)
            {
                return _ownerSid;
            }
        }
    }

    public static string GetDatabasePath(string dataRootPath, string sandboxId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataRootPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);

        return Path.Combine(
            Path.GetFullPath(dataRootPath),
            "telemetry",
            $"{SanitizeId(sandboxId)}.db");
    }

    internal static string SanitizeId(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return "sandbox";
        }

        char[] invalid = Path.GetInvalidFileNameChars();
        string trimmed = sandboxId.Trim();
        var sb = new StringBuilder(trimmed.Length);

        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (Array.IndexOf(invalid, c) >= 0 || c is '/' or '\\' or ' ')
            {
                sb.Append('_');
            }
            else
            {
                sb.Append(c);
            }
        }

        string sanitized = sb.ToString().TrimEnd('.', ' ');
        if (string.IsNullOrWhiteSpace(sanitized) || sanitized is "." or "..")
        {
            return "sandbox";
        }

        return sanitized;
    }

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

    internal const int MaxCopiedInBaselineRows = 50_000;

    internal static void DeleteDatabaseFiles(string dbPath)
    {
        if (string.IsNullOrWhiteSpace(dbPath))
        {
            return;
        }

        string fullPath = Path.GetFullPath(dbPath);
        TryDeleteFileWithRetry(fullPath);
        TryDeleteFileWithRetry(fullPath + "-wal");
        TryDeleteFileWithRetry(fullPath + "-shm");

        string? parentDir = Path.GetDirectoryName(fullPath);
        string dbFileName = Path.GetFileName(fullPath);
        if (!string.IsNullOrWhiteSpace(parentDir)
            && !string.IsNullOrWhiteSpace(dbFileName)
            && Directory.Exists(parentDir))
        {
            string[] patterns = [$"{dbFileName}.corrupt-*", $"{dbFileName}.bak-*"];
            for (int p = 0; p < patterns.Length; p++)
            {
                try
                {
                    foreach (string sibling in Directory.EnumerateFiles(parentDir, patterns[p], SearchOption.TopDirectoryOnly))
                    {
                        TryDeleteFileWithRetry(sibling);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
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

    internal static bool TryNormalizeConcreteDrivePath(string? rawPath, out string normalizedPath)
    {
        normalizedPath = string.Empty;
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return false;
        }

        string candidate = rawPath.Trim().Trim('"').Replace('/', '\\');
        if (candidate.StartsWith(@"\\?\", StringComparison.Ordinal)
            || candidate.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            candidate = candidate[4..];
        }

        if (candidate.Length < 4
            || !char.IsAsciiLetter(candidate[0])
            || candidate[1] != ':'
            || candidate[2] != '\\')
        {
            return false;
        }

        var sb = new StringBuilder(candidate.Length);
        sb.Append(char.ToUpperInvariant(candidate[0]));
        sb.Append(":\\");
        bool previousSlash = true;

        for (int i = 3; i < candidate.Length; i++)
        {
            char c = candidate[i];
            if (c < 0x20)
            {
                return false;
            }

            if (c == '\\')
            {
                if (!previousSlash)
                {
                    sb.Append('\\');
                    previousSlash = true;
                }
            }
            else
            {
                sb.Append(c);
                previousSlash = false;
            }
        }

        while (sb.Length > 3 && sb[^1] == '\\')
        {
            sb.Length--;
        }

        if (sb.Length <= 3)
        {
            return false;
        }

        string result = sb.ToString();
        if (string.IsNullOrWhiteSpace(Path.GetFileName(result)))
        {
            return false;
        }

        normalizedPath = result;
        return true;
    }

    public int MarkRunningProcessesExited(DateTimeOffset? exitedAtUtc = null)
    {
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            using SqliteTransaction tx = _connection.BeginTransaction();
            int updated = MarkRunningProcessesExitedLocked(tx, exitedAtUtc ?? DateTimeOffset.UtcNow);
            if (updated > 0)
            {
                UpsertMetaLocked(tx, MetaKeyGlobalSequence, _globalSequence.ToString(CultureInfo.InvariantCulture));
            }

            tx.Commit();
            return updated;
        }
    }

    public void ResetGuestCursorForAgentRestart(string? newAgentInstanceId)
    {
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            string normalizedAgentId = GuestControlClient.TryNormalizeAgentInstanceId(newAgentInstanceId, out string? safeAgentId)
                && !string.IsNullOrEmpty(safeAgentId)
                ? safeAgentId
                : string.Empty;

            if (!string.IsNullOrEmpty(normalizedAgentId)
                && string.Equals(_lastAgentInstanceId, normalizedAgentId, StringComparison.Ordinal))
            {
                // Already transitioned to this agent instance (for example via an earlier telemetry poll).
                return;
            }

            _lastGuestSequence = 0;
            _lastAgentInstanceId = normalizedAgentId;

            using SqliteTransaction tx = _connection.BeginTransaction();
            _ = MarkRunningProcessesExitedLocked(tx, DateTimeOffset.UtcNow);
            UpsertMetaLocked(tx, MetaKeyLastAgentInstanceId, _lastAgentInstanceId);
            UpsertMetaLocked(tx, MetaKeyLastGuestSequence, _lastGuestSequence.ToString(CultureInfo.InvariantCulture));
            UpsertMetaLocked(tx, MetaKeyGlobalSequence, _globalSequence.ToString(CultureInfo.InvariantCulture));
            tx.Commit();
        }
    }

    public long PreparePollCursor(
        string? sandboxName,
        Guid runtimeVmId,
        string? agentInstanceId = null,
        string? ownerSid = null)
    {
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            string normalizedAgentId = GuestControlClient.TryNormalizeAgentInstanceId(agentInstanceId, out string? safeAgentId)
                && !string.IsNullOrEmpty(safeAgentId)
                ? safeAgentId
                : string.Empty;
            string? normalizedOwnerSid = string.IsNullOrWhiteSpace(ownerSid)
                ? null
                : ownerSid.Trim();

            bool metaChanged = false;
            bool shouldMarkProcessesExited = false;

            if (!string.IsNullOrWhiteSpace(sandboxName)
                && !string.Equals(_sandboxName, sandboxName.Trim(), StringComparison.Ordinal))
            {
                _sandboxName = sandboxName.Trim();
                metaChanged = true;
            }

            if (normalizedOwnerSid is not null
                && !string.Equals(_ownerSid, normalizedOwnerSid, StringComparison.OrdinalIgnoreCase))
            {
                _ownerSid = normalizedOwnerSid;
                metaChanged = true;
            }

            if (runtimeVmId != Guid.Empty && _lastRuntimeVmId != runtimeVmId)
            {
                // Fresh VM boot restarts GuestAgent's in-memory sequence counter at 0.
                _lastRuntimeVmId = runtimeVmId;
                _lastGuestSequence = 0;
                _lastAgentInstanceId = normalizedAgentId;
                shouldMarkProcessesExited = true;
                metaChanged = true;
            }
            else if (!string.IsNullOrEmpty(normalizedAgentId)
                && !string.Equals(_lastAgentInstanceId, normalizedAgentId, StringComparison.Ordinal))
            {
                bool hadPreviousAgent = !string.IsNullOrEmpty(_lastAgentInstanceId);
                _lastAgentInstanceId = normalizedAgentId;
                if (hadPreviousAgent)
                {
                    // GuestAgent restarted inside the same VM and lost prior in-memory ETW state.
                    _lastGuestSequence = 0;
                    shouldMarkProcessesExited = true;
                }

                metaChanged = true;
            }

            if (metaChanged)
            {
                using SqliteTransaction tx = _connection.BeginTransaction();
                if (shouldMarkProcessesExited)
                {
                    _ = MarkRunningProcessesExitedLocked(tx, DateTimeOffset.UtcNow);
                }

                UpsertMetaLocked(tx, MetaKeySandboxName, _sandboxName);
                UpsertMetaLocked(tx, MetaKeyLastRuntimeVmId, _lastRuntimeVmId.ToString("D"));
                UpsertMetaLocked(tx, MetaKeyLastAgentInstanceId, _lastAgentInstanceId);
                UpsertMetaLocked(tx, MetaKeyLastGuestSequence, _lastGuestSequence.ToString(CultureInfo.InvariantCulture));
                UpsertMetaLocked(tx, MetaKeyGlobalSequence, _globalSequence.ToString(CultureInfo.InvariantCulture));
                if (!string.IsNullOrWhiteSpace(_ownerSid))
                {
                    UpsertMetaLocked(tx, MetaKeyOwnerSid, _ownerSid);
                }

                tx.Commit();
            }

            return _lastGuestSequence;
        }
    }

    public void RecordCopiedInFiles(IReadOnlyList<CopiedInBaselineFile> files, string? ownerSid = null)
    {
        ArgumentNullException.ThrowIfNull(files);
        if (files.Count == 0)
        {
            return;
        }

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            string nowUtc = FormatUtc(DateTimeOffset.UtcNow);
            using SqliteTransaction tx = _connection.BeginTransaction();

            if (!string.IsNullOrWhiteSpace(ownerSid)
                && !string.Equals(_ownerSid, ownerSid.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                _ownerSid = ownerSid.Trim();
                UpsertMetaLocked(tx, MetaKeyOwnerSid, _ownerSid);
            }

            using SqliteCommand cmd = _connection.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO copied_in_files (normalized_path, size_bytes, last_write_utc_ticks, recorded_at_utc, sha256)
                VALUES (@path, @sizeBytes, @lastWriteTicks, @recordedAt, @sha256)
                ON CONFLICT(normalized_path) DO UPDATE SET
                    size_bytes = excluded.size_bytes,
                    last_write_utc_ticks = excluded.last_write_utc_ticks,
                    recorded_at_utc = excluded.recorded_at_utc,
                    sha256 = excluded.sha256;
                """;

            SqliteParameter pPath = cmd.Parameters.Add("@path", SqliteType.Text);
            SqliteParameter pSize = cmd.Parameters.Add("@sizeBytes", SqliteType.Integer);
            SqliteParameter pLastWrite = cmd.Parameters.Add("@lastWriteTicks", SqliteType.Integer);
            SqliteParameter pRecordedAt = cmd.Parameters.Add("@recordedAt", SqliteType.Text);
            SqliteParameter pSha256 = cmd.Parameters.Add("@sha256", SqliteType.Text);
            pRecordedAt.Value = nowUtc;

            for (int i = 0; i < files.Count; i++)
            {
                CopiedInBaselineFile file = files[i];
                if (!TryNormalizeConcreteDrivePath(file.GuestPath, out string normalizedPath))
                {
                    continue;
                }

                DateTime utc = file.LastWriteTimeUtc.Kind == DateTimeKind.Utc
                    ? file.LastWriteTimeUtc
                    : file.LastWriteTimeUtc.ToUniversalTime();
                pPath.Value = TruncateNonNull(normalizedPath, MaxPathChars);
                pSize.Value = Math.Max(0L, file.SizeBytes);
                pLastWrite.Value = utc.Ticks;
                pSha256.Value = ToDbValue(NormalizeOptionalSha256(file.Sha256));
                cmd.ExecuteNonQuery();
            }

            TrimCopiedInFilesToCapLocked(tx, MaxCopiedInBaselineRows);
            tx.Commit();
        }
    }

    private int TrimCopiedInFilesToCapLocked(SqliteTransaction tx, int maxRows)
    {
        long count;
        using (SqliteCommand countCmd = _connection.CreateCommand())
        {
            countCmd.Transaction = tx;
            countCmd.CommandText = "SELECT COUNT(*) FROM copied_in_files;";
            object? scalar = countCmd.ExecuteScalar();
            count = scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }

        long excess = count - maxRows;
        if (excess <= 0)
        {
            return 0;
        }

        using SqliteCommand deleteCmd = _connection.CreateCommand();
        deleteCmd.Transaction = tx;
        deleteCmd.CommandText = """
            DELETE FROM copied_in_files
            WHERE rowid IN (
                SELECT rowid
                FROM copied_in_files
                ORDER BY recorded_at_utc ASC, rowid ASC
                LIMIT @dropCount
            );
            """;
        deleteCmd.Parameters.AddWithValue("@dropCount", excess);
        return deleteCmd.ExecuteNonQuery();
    }

    private int DeleteOldestCopiedInFilesFractionLocked(SqliteTransaction tx)
    {
        long count;
        using (SqliteCommand countCmd = _connection.CreateCommand())
        {
            countCmd.Transaction = tx;
            countCmd.CommandText = "SELECT COUNT(*) FROM copied_in_files;";
            object? scalar = countCmd.ExecuteScalar();
            count = scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }

        if (count <= 0)
        {
            return 0;
        }

        long dropCount = Math.Max(1L, (long)Math.Ceiling(count * QuotaPruneFraction));
        using SqliteCommand deleteCmd = _connection.CreateCommand();
        deleteCmd.Transaction = tx;
        deleteCmd.CommandText = """
            DELETE FROM copied_in_files
            WHERE rowid IN (
                SELECT rowid
                FROM copied_in_files
                ORDER BY recorded_at_utc ASC, rowid ASC
                LIMIT @dropCount
            );
            """;
        deleteCmd.Parameters.AddWithValue("@dropCount", dropCount);
        return deleteCmd.ExecuteNonQuery();
    }

    public Dictionary<string, CopiedInBaselineEntry> GetCopiedInBaselineFiles()
    {
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            var map = new Dictionary<string, CopiedInBaselineEntry>(StringComparer.OrdinalIgnoreCase);
            using SqliteCommand cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT normalized_path, size_bytes, last_write_utc_ticks, sha256 FROM copied_in_files;";

            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string path = reader.GetString(0);
                long sizeBytes = reader.GetInt64(1);
                long ticks = Math.Clamp(reader.GetInt64(2), 0L, DateTime.MaxValue.Ticks);
                string? sha256 = reader.IsDBNull(3) ? null : NormalizeOptionalSha256(reader.GetString(3));
                map[path] = new CopiedInBaselineEntry(sizeBytes, new DateTime(ticks, DateTimeKind.Utc), sha256);
            }

            return map;
        }
    }

    public void MergeGuestBatch(
        string? sandboxName,
        GuestTelemetryBatch batch,
        Guid? runtimeVmId = null,
        long maxStorageBytes = DefaultMaxStorageBytes,
        string? ownerSid = null)
    {
        ArgumentNullException.ThrowIfNull(batch);

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            bool metaChanged = false;
            if (!string.IsNullOrWhiteSpace(sandboxName))
            {
                string trimmedName = sandboxName.Trim();
                if (!string.Equals(_sandboxName, trimmedName, StringComparison.Ordinal))
                {
                    _sandboxName = trimmedName;
                    metaChanged = true;
                }
            }

            if (!string.IsNullOrWhiteSpace(ownerSid))
            {
                string trimmedOwnerSid = ownerSid.Trim();
                if (!string.Equals(_ownerSid, trimmedOwnerSid, StringComparison.Ordinal))
                {
                    _ownerSid = trimmedOwnerSid;
                    metaChanged = true;
                }
            }

            string normalizedBatchAgentId = GuestControlClient.TryNormalizeAgentInstanceId(batch.AgentInstanceId, out string? safeBatchAgentId)
                && !string.IsNullOrEmpty(safeBatchAgentId)
                ? safeBatchAgentId
                : string.Empty;

            bool shouldMarkProcessesExited = false;
            if (runtimeVmId.HasValue && runtimeVmId.Value != Guid.Empty && _lastRuntimeVmId != runtimeVmId.Value)
            {
                _lastRuntimeVmId = runtimeVmId.Value;
                _lastGuestSequence = 0;
                _lastAgentInstanceId = normalizedBatchAgentId;
                shouldMarkProcessesExited = true;
                metaChanged = true;
            }
            else if (!string.IsNullOrEmpty(normalizedBatchAgentId)
                && !string.Equals(_lastAgentInstanceId, normalizedBatchAgentId, StringComparison.Ordinal))
            {
                bool hadPreviousAgent = !string.IsNullOrEmpty(_lastAgentInstanceId);
                _lastAgentInstanceId = normalizedBatchAgentId;
                if (hadPreviousAgent)
                {
                    _lastGuestSequence = 0;
                    shouldMarkProcessesExited = true;
                }

                metaChanged = true;
            }

            bool hasProcesses = batch.Processes is { Count: > 0 };
            bool hasIcons = batch.ProcessIconsBase64 is { Count: > 0 };
            bool hasFiles = batch.Files is { Count: > 0 };
            bool hasRegistry = batch.Registry is { Count: > 0 };
            bool hasNetwork = batch.Network is { Count: > 0 };
            bool sequenceAdvanced = batch.LastSequence > _lastGuestSequence;

            // Avoid opening a SQLite write transaction when an idle poll carries zero changes.
            if (!metaChanged
                && !shouldMarkProcessesExited
                && !hasProcesses
                && !hasIcons
                && !hasFiles
                && !hasRegistry
                && !hasNetwork
                && !sequenceAdvanced)
            {
                return;
            }

            int insertedEvents = 0;
            int processesChanged = 0;
            int iconsChanged = 0;
            long estimatedBatchBytes = 0;

            using (SqliteTransaction tx = _connection.BeginTransaction())
            {
                int markedExited = 0;
                if (shouldMarkProcessesExited)
                {
                    markedExited = MarkRunningProcessesExitedLocked(tx, DateTimeOffset.UtcNow);
                }

                if (hasProcesses)
                {
                    processesChanged = MergeProcessesLocked(tx, batch.Processes!, ref estimatedBatchBytes);
                }

                if (hasIcons)
                {
                    iconsChanged = MergeProcessIconsLocked(tx, batch.ProcessIconsBase64!, ref estimatedBatchBytes);
                }

                long previousGuestSequence = _lastGuestSequence;
                long maxMergedSequence = previousGuestSequence;

                // The tables use host sequence numbers. Only keep a translation
                // for this transaction so the Inspector can open the actual witness.
                Dictionary<long, long>? ruleEvidence = _rules is { Sources.Count: > 0 }
                    && !_rulesUnavailable && (hasFiles || hasRegistry || hasNetwork) ? [] : null;
                if (hasFiles)
                {
                    insertedEvents += MergeFileEventsLocked(
                        tx,
                        batch.Files!,
                        previousGuestSequence,
                        ruleEvidence,
                        ref maxMergedSequence,
                        ref estimatedBatchBytes);
                }

                if (hasRegistry)
                {
                    insertedEvents += MergeRegistryEventsLocked(
                        tx,
                        batch.Registry!,
                        previousGuestSequence,
                        ruleEvidence,
                        ref maxMergedSequence,
                        ref estimatedBatchBytes);
                }

                if (hasNetwork)
                {
                    insertedEvents += MergeNetworkEventsLocked(
                        tx,
                        batch.Network!,
                        previousGuestSequence,
                        ruleEvidence,
                        ref maxMergedSequence,
                        ref estimatedBatchBytes);
                }

                if ((processesChanged > 0 || iconsChanged > 0) && insertedEvents == 0)
                {
                    _globalSequence++;
                }

                long nextGuestSequence = Math.Max(maxMergedSequence, batch.LastSequence);
                bool sequenceChanged = nextGuestSequence != previousGuestSequence;
                _lastGuestSequence = nextGuestSequence;

                // Skip redundant meta row upserts (e.g., legacy GuestAgent re-sending unchanged process list)
                // so SQLite commits zero dirty WAL pages when nothing actually changed.
                if (metaChanged
                    || markedExited > 0
                    || processesChanged > 0
                    || iconsChanged > 0
                    || insertedEvents > 0
                    || sequenceChanged)
                {
                    UpsertMetaLocked(tx, MetaKeySandboxName, _sandboxName);
                    UpsertMetaLocked(tx, MetaKeyLastRuntimeVmId, _lastRuntimeVmId.ToString("D"));
                    UpsertMetaLocked(tx, MetaKeyLastAgentInstanceId, _lastAgentInstanceId);
                    UpsertMetaLocked(tx, MetaKeyLastGuestSequence, _lastGuestSequence.ToString(CultureInfo.InvariantCulture));
                    UpsertMetaLocked(tx, MetaKeyGlobalSequence, _globalSequence.ToString(CultureInfo.InvariantCulture));
                    if (!string.IsNullOrWhiteSpace(_ownerSid))
                    {
                        UpsertMetaLocked(tx, MetaKeyOwnerSid, _ownerSid);
                    }
                }

                MatchOpenRulesLocked(tx, batch, previousGuestSequence, ruleEvidence);
                try
                {
                    tx.Commit();
                }
                catch
                {
                    _ruleRun = null;
                    _clearedRuleCheckpoint = false;
                    throw;
                }
            }

            int totalRowsWritten = insertedEvents + processesChanged + iconsChanged;
            if (totalRowsWritten > 0)
            {
                if (insertedEvents > 0)
                {
                    LogTelemetryBatchMerged(_logger, SandboxId, insertedEvents, _globalSequence);
                }

                _insertsSinceQuotaCheck += totalRowsWritten;
                _bytesSinceQuotaCheck += estimatedBatchBytes;
                EnforceRollingQuotaIfDueLocked(maxStorageBytes);
            }
        }
    }

    public void MergeOfflineArtifacts(
        string? sandboxName,
        OfflineDiffResult diff,
        DateTimeOffset? scannedAtUtc = null,
        string? ownerSid = null)
    {
        ArgumentNullException.ThrowIfNull(diff);

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            if (!string.IsNullOrWhiteSpace(sandboxName))
            {
                _sandboxName = sandboxName.Trim();
            }

            if (!string.IsNullOrWhiteSpace(ownerSid))
            {
                _ownerSid = ownerSid.Trim();
            }

            using SqliteTransaction tx = _connection.BeginTransaction();

            // Replace ONLY pure DiskDiff rows; preserve live-attributed rows while resetting their DiskDiff flag
            // until the new scan confirms them.
            using (SqliteCommand deleteCmd = _connection.CreateCommand())
            {
                deleteCmd.Transaction = tx;
                deleteCmd.CommandText = "DELETE FROM artifacts WHERE is_from_disk_scan = 1 AND source = 2;";
                deleteCmd.ExecuteNonQuery();
            }

            using (SqliteCommand resetCmd = _connection.CreateCommand())
            {
                resetCmd.Transaction = tx;
                resetCmd.CommandText = "UPDATE artifacts SET is_from_disk_scan = 0 WHERE is_from_disk_scan = 1;";
                resetCmd.ExecuteNonQuery();
            }

            for (int i = 0; i < diff.Files.Count; i++)
            {
                TelemetryFileEvent ev = diff.Files[i];
                long seq = ++_globalSequence;
                UpsertOfflineArtifactLocked(tx, ev, seq);
            }

            _hasOfflineScan = true;
            _lastOfflineScanUtc = scannedAtUtc ?? DateTimeOffset.UtcNow;

            UpsertMetaLocked(tx, MetaKeySandboxName, _sandboxName);
            UpsertMetaLocked(tx, MetaKeyGlobalSequence, _globalSequence.ToString(CultureInfo.InvariantCulture));
            UpsertMetaLocked(tx, MetaKeyHasOfflineScan, "1");
            UpsertMetaLocked(tx, MetaKeyLastOfflineScanUtc, FormatUtc(_lastOfflineScanUtc.Value));
            if (!string.IsNullOrWhiteSpace(_ownerSid))
            {
                UpsertMetaLocked(tx, MetaKeyOwnerSid, _ownerSid);
            }

            tx.Commit();
        }
    }

    internal void EnforceRollingQuotaNow(long maxStorageBytes)
    {
        if (maxStorageBytes <= 0)
        {
            return;
        }

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _insertsSinceQuotaCheck = 0;
            _bytesSinceQuotaCheck = 0;
            _lastQuotaCheckUtc = DateTimeOffset.UtcNow;
            EnforceRollingQuotaCoreLocked(maxStorageBytes);
        }
    }

    internal void CheckpointAndShrinkMemory()
    {
        lock (_syncLock)
        {
            if (_disposed)
            {
                return;
            }

            try
            {
                ExecuteNonQueryLocked("PRAGMA wal_checkpoint(PASSIVE);");
                ExecuteNonQueryLocked("PRAGMA shrink_memory;");
            }
            catch (SqliteException ex)
            {
                LogDatabaseCloseWarning(_logger, SandboxId, DbPath, ex);
            }
        }
    }

    public void Dispose()
    {
        lock (_syncLock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            try
            {
                _connection.Close();
            }
            catch (SqliteException ex)
            {
                // Best-effort close on shutdown.
                LogDatabaseCloseWarning(_logger, SandboxId, DbPath, ex);
            }

            _connection.Dispose();
        }
    }

    private void ConfigurePragmasLocked()
    {
        ExecuteNonQueryLocked("PRAGMA journal_mode = WAL;");
        ExecuteNonQueryLocked("PRAGMA synchronous = NORMAL;");
        ExecuteNonQueryLocked("PRAGMA auto_vacuum = INCREMENTAL;");
        ExecuteNonQueryLocked("PRAGMA temp_store = MEMORY;");
        ExecuteNonQueryLocked("PRAGMA cache_size = -2000;");
        ExecuteNonQueryLocked("PRAGMA busy_timeout = 5000;");
    }

    private void EnsureSchemaLocked(int? priorSchemaVersion)
    {
        UpgradeProcessesTableIfLegacyLocked();

        if (priorSchemaVersion is int v && v >= 2 && v < CurrentSchemaVersionNumber)
        {
            TryBackupLegacyDatabaseBestEffort(string.Create(CultureInfo.InvariantCulture, $".bak-v{v}"));
        }

        ExecuteNonQueryLocked(
            """
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT
            );

            CREATE TABLE IF NOT EXISTS process_icons (
                image_path TEXT PRIMARY KEY COLLATE NOCASE,
                icon_png BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS processes (
                instance_key TEXT PRIMARY KEY,
                process_id INTEGER NOT NULL,
                parent_process_id INTEGER NOT NULL,
                process_start_key INTEGER NOT NULL DEFAULT 0,
                parent_process_start_key INTEGER NOT NULL DEFAULT 0,
                creator_process_id INTEGER NOT NULL DEFAULT 0,
                creation_method TEXT,
                image_name TEXT NOT NULL,
                image_path TEXT,
                command_line TEXT,
                started_at_ticks INTEGER NOT NULL,
                exited_at_ticks INTEGER,
                exit_code INTEGER,
                is_alive INTEGER NOT NULL,
                is_tracked_root INTEGER NOT NULL,
                source INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_processes_pid_started ON processes(process_id, started_at_ticks DESC);
            CREATE INDEX IF NOT EXISTS idx_processes_start_key ON processes(process_start_key);
            CREATE INDEX IF NOT EXISTS idx_processes_started_ticks ON processes(started_at_ticks);

            CREATE TABLE IF NOT EXISTS artifacts (
                normalized_path TEXT PRIMARY KEY COLLATE NOCASE,
                file_name TEXT NOT NULL,
                initial_action TEXT NOT NULL,
                first_sequence INTEGER NOT NULL,
                latest_sequence INTEGER NOT NULL,
                last_write_utc TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                sha256 TEXT,
                process_name TEXT,
                process_id INTEGER NOT NULL,
                can_extract INTEGER NOT NULL,
                source INTEGER NOT NULL,
                is_from_disk_scan INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_artifacts_can_extract ON artifacts(can_extract);
            CREATE INDEX IF NOT EXISTS idx_artifacts_is_from_disk_scan ON artifacts(is_from_disk_scan);
            CREATE INDEX IF NOT EXISTS idx_artifacts_last_write_utc ON artifacts(last_write_utc);

            CREATE TABLE IF NOT EXISTS file_events (
                sequence INTEGER PRIMARY KEY,
                timestamp_utc TEXT NOT NULL,
                action TEXT NOT NULL,
                path TEXT NOT NULL,
                process_name TEXT,
                process_id INTEGER NOT NULL,
                size_bytes INTEGER NOT NULL,
                sha256 TEXT,
                can_extract INTEGER NOT NULL,
                source INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_file_events_timestamp ON file_events(timestamp_utc);
            CREATE INDEX IF NOT EXISTS idx_file_events_action ON file_events(action);
            CREATE INDEX IF NOT EXISTS idx_file_events_can_extract ON file_events(can_extract);

            CREATE TABLE IF NOT EXISTS registry_events (
                sequence INTEGER PRIMARY KEY,
                timestamp_utc TEXT NOT NULL,
                action TEXT NOT NULL,
                key_path TEXT NOT NULL,
                value_name TEXT,
                value_data TEXT,
                process_name TEXT,
                process_id INTEGER NOT NULL,
                is_persistence INTEGER NOT NULL,
                source INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_registry_events_timestamp ON registry_events(timestamp_utc);
            CREATE INDEX IF NOT EXISTS idx_registry_events_is_persistence ON registry_events(is_persistence);
            CREATE INDEX IF NOT EXISTS idx_registry_events_action ON registry_events(action);

            CREATE TABLE IF NOT EXISTS network_events (
                sequence INTEGER PRIMARY KEY,
                timestamp_utc TEXT NOT NULL,
                protocol TEXT NOT NULL,
                remote_endpoint TEXT NOT NULL,
                domain_name TEXT,
                remote_port INTEGER NOT NULL,
                process_name TEXT,
                process_id INTEGER NOT NULL,
                is_blocked INTEGER NOT NULL,
                bytes_sent INTEGER NOT NULL,
                source INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_network_events_timestamp ON network_events(timestamp_utc);
            CREATE INDEX IF NOT EXISTS idx_network_events_is_blocked ON network_events(is_blocked);
            CREATE INDEX IF NOT EXISTS idx_network_events_protocol ON network_events(protocol);

            CREATE TABLE IF NOT EXISTS copied_in_files (
                normalized_path TEXT PRIMARY KEY COLLATE NOCASE,
                size_bytes INTEGER NOT NULL,
                last_write_utc_ticks INTEGER NOT NULL,
                recorded_at_utc TEXT NOT NULL,
                sha256 TEXT
            );
            """);

        UpgradeCopiedInFilesTableIfMissingSha256Locked();
    }

    private void UpgradeCopiedInFilesTableIfMissingSha256Locked()
    {
        bool hasSha256 = false;
        using (SqliteCommand cmd = _connection.CreateCommand())
        {
            cmd.CommandText = "PRAGMA table_info(copied_in_files);";
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                if (string.Equals(reader.GetString(1), "sha256", StringComparison.OrdinalIgnoreCase))
                {
                    hasSha256 = true;
                    break;
                }
            }
        }

        if (hasSha256)
        {
            return;
        }

        using SqliteTransaction tx = _connection.BeginTransaction();
        using SqliteCommand alterCmd = _connection.CreateCommand();
        alterCmd.Transaction = tx;
        alterCmd.CommandText = "ALTER TABLE copied_in_files ADD COLUMN sha256 TEXT;";
        alterCmd.ExecuteNonQuery();
        tx.Commit();
    }

    private int? ValidateExistingSchemaVersionLocked()
    {
        bool metaTableExists;
        using (SqliteCommand tableCmd = _connection.CreateCommand())
        {
            tableCmd.CommandText = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta' LIMIT 1;";
            object? result = tableCmd.ExecuteScalar();
            metaTableExists = result is not null and not DBNull;
        }

        if (!metaTableExists)
        {
            return null;
        }

        string? rawSchemaVersion = null;
        using (SqliteCommand versionCmd = _connection.CreateCommand())
        {
            versionCmd.CommandText = "SELECT value FROM meta WHERE key = @key LIMIT 1;";
            versionCmd.Parameters.AddWithValue("@key", MetaKeySchemaVersion);
            object? value = versionCmd.ExecuteScalar();
            if (value is string text)
            {
                rawSchemaVersion = text;
            }
            else if (value is not null and not DBNull)
            {
                rawSchemaVersion = Convert.ToString(value, CultureInfo.InvariantCulture);
            }
        }

        if (string.IsNullOrWhiteSpace(rawSchemaVersion))
        {
            return null;
        }

        if (!int.TryParse(rawSchemaVersion.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int storedVersion))
        {
            LogUnsupportedSchemaVersion(_logger, SandboxId, DbPath, rawSchemaVersion);
            throw new SqliteException(
                $"Telemetry database '{DbPath}' contains an unrecognized schema_version '{rawSchemaVersion}'.",
                SQLitePCL.raw.SQLITE_SCHEMA);
        }

        if (storedVersion > CurrentSchemaVersionNumber)
        {
            LogUnsupportedSchemaVersion(_logger, SandboxId, DbPath, rawSchemaVersion);
            throw new SqliteException(
                $"Telemetry database '{DbPath}' has unsupported future schema version {storedVersion} (max supported {CurrentSchemaVersionNumber}).",
                SQLitePCL.raw.SQLITE_SCHEMA);
        }

        return storedVersion;
    }

    private void UpgradeProcessesTableIfLegacyLocked()
    {
        var legacyColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        using (SqliteCommand cmd = _connection.CreateCommand())
        {
            cmd.CommandText = "PRAGMA table_info(processes);";
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                legacyColumns.Add(reader.GetString(1));
            }
        }

        if (legacyColumns.Count == 0 || legacyColumns.Contains("instance_key"))
        {
            return;
        }

        // Preserve a best-effort standalone snapshot of the legacy v1 database before rewriting schema.
        TryBackupLegacyDatabaseBestEffort(".bak-v1");

        string pidColumn = legacyColumns.Contains("process_id")
            ? "process_id"
            : legacyColumns.Contains("pid")
                ? "pid"
                : "0";
        string ppidColumn = legacyColumns.Contains("parent_process_id") ? "parent_process_id" : "0";
        string imageNameColumn = legacyColumns.Contains("image_name") ? "image_name" : "''";
        string imagePathColumn = legacyColumns.Contains("image_path") ? "image_path" : "NULL";
        string commandLineColumn = legacyColumns.Contains("command_line") ? "command_line" : "NULL";
        string startedColumn = legacyColumns.Contains("started_at_ticks")
            ? "started_at_ticks"
            : legacyColumns.Contains("started_at_utc")
                ? "started_at_utc"
                : "0";
        string exitedColumn = legacyColumns.Contains("exited_at_ticks")
            ? "exited_at_ticks"
            : legacyColumns.Contains("exited_at_utc")
                ? "exited_at_utc"
                : "NULL";
        string exitCodeColumn = legacyColumns.Contains("exit_code") ? "exit_code" : "NULL";
        string isAliveColumn = legacyColumns.Contains("is_alive") ? "is_alive" : "0";
        string isRootColumn = legacyColumns.Contains("is_tracked_root") ? "is_tracked_root" : "0";
        string sourceColumn = legacyColumns.Contains("source") ? "source" : "0";

        using SqliteTransaction tx = _connection.BeginTransaction();

        List<LegacyProcessRow> legacyRows = [];
        using (SqliteCommand selectCmd = _connection.CreateCommand())
        {
            selectCmd.Transaction = tx;
            selectCmd.CommandText = $"""
                SELECT {pidColumn}, {ppidColumn}, {imageNameColumn}, {imagePathColumn}, {commandLineColumn},
                       {startedColumn}, {exitedColumn}, {exitCodeColumn}, {isAliveColumn}, {isRootColumn}, {sourceColumn}
                FROM processes;
                """;

            using SqliteDataReader reader = selectCmd.ExecuteReader();
            while (reader.Read())
            {
                int processId = reader.IsDBNull(0) ? 0 : Convert.ToInt32(reader.GetValue(0), CultureInfo.InvariantCulture);
                int parentProcessId = reader.IsDBNull(1) ? 0 : Convert.ToInt32(reader.GetValue(1), CultureInfo.InvariantCulture);
                string imageName = reader.IsDBNull(2) ? string.Empty : Convert.ToString(reader.GetValue(2), CultureInfo.InvariantCulture) ?? string.Empty;
                string? imagePath = reader.IsDBNull(3) ? null : Convert.ToString(reader.GetValue(3), CultureInfo.InvariantCulture);
                string? commandLine = reader.IsDBNull(4) ? null : Convert.ToString(reader.GetValue(4), CultureInfo.InvariantCulture);

                object? rawStarted = reader.IsDBNull(5) ? null : reader.GetValue(5);
                if (!TryParseLegacyTimestampTicks(rawStarted, out long startedAtTicks, out string? rawStartedText))
                {
                    startedAtTicks = 0L;
                }

                object? rawExited = reader.IsDBNull(6) ? null : reader.GetValue(6);
                long? exitedAtTicks = TryParseLegacyTimestampTicks(rawExited, out long parsedExitedTicks, out _)
                    ? parsedExitedTicks
                    : null;

                int? exitCode = reader.IsDBNull(7) ? null : Convert.ToInt32(reader.GetValue(7), CultureInfo.InvariantCulture);
                bool isAlive = !reader.IsDBNull(8) && Convert.ToInt64(reader.GetValue(8), CultureInfo.InvariantCulture) != 0;
                bool isTrackedRoot = !reader.IsDBNull(9) && Convert.ToInt64(reader.GetValue(9), CultureInfo.InvariantCulture) != 0;
                int source = reader.IsDBNull(10) ? 0 : Convert.ToInt32(reader.GetValue(10), CultureInfo.InvariantCulture);

                legacyRows.Add(new LegacyProcessRow(
                    ProcessId: processId,
                    ParentProcessId: parentProcessId,
                    ImageName: imageName,
                    ImagePath: imagePath,
                    CommandLine: commandLine,
                    StartedAtTicks: startedAtTicks,
                    RawStartedAt: rawStartedText,
                    ExitedAtTicks: exitedAtTicks,
                    ExitCode: exitCode,
                    IsAlive: isAlive,
                    IsTrackedRoot: isTrackedRoot,
                    Source: source));
            }
        }

        using (SqliteCommand createCmd = _connection.CreateCommand())
        {
            createCmd.Transaction = tx;
            createCmd.CommandText = """
                DROP TABLE IF EXISTS processes_v2;
                CREATE TABLE processes_v2 (
                    instance_key TEXT PRIMARY KEY,
                    process_id INTEGER NOT NULL,
                    parent_process_id INTEGER NOT NULL,
                    process_start_key INTEGER NOT NULL DEFAULT 0,
                    parent_process_start_key INTEGER NOT NULL DEFAULT 0,
                    creator_process_id INTEGER NOT NULL DEFAULT 0,
                    creation_method TEXT,
                    image_name TEXT NOT NULL,
                    image_path TEXT,
                    command_line TEXT,
                    started_at_ticks INTEGER NOT NULL,
                    exited_at_ticks INTEGER,
                    exit_code INTEGER,
                    is_alive INTEGER NOT NULL,
                    is_tracked_root INTEGER NOT NULL,
                    source INTEGER NOT NULL
                );
                """;
            createCmd.ExecuteNonQuery();
        }

        if (legacyRows.Count > 0)
        {
            using SqliteCommand insertCmd = _connection.CreateCommand();
            insertCmd.Transaction = tx;
            insertCmd.CommandText = """
                INSERT OR REPLACE INTO processes_v2 (
                    instance_key, process_id, parent_process_id,
                    process_start_key, parent_process_start_key, creator_process_id, creation_method,
                    image_name, image_path, command_line,
                    started_at_ticks, exited_at_ticks, exit_code, is_alive, is_tracked_root, source)
                VALUES (
                    @instanceKey, @pid, @ppid,
                    0, 0, 0, NULL,
                    @imgName, @imgPath, @cmdLine,
                    @startedAtTicks, @exitedAtTicks, @exitCode, @isAlive, @isRoot, @source);
                """;

            SqliteParameter pInstanceKey = insertCmd.Parameters.Add("@instanceKey", SqliteType.Text);
            SqliteParameter pPid = insertCmd.Parameters.Add("@pid", SqliteType.Integer);
            SqliteParameter pPpid = insertCmd.Parameters.Add("@ppid", SqliteType.Integer);
            SqliteParameter pImgName = insertCmd.Parameters.Add("@imgName", SqliteType.Text);
            SqliteParameter pImgPath = insertCmd.Parameters.Add("@imgPath", SqliteType.Text);
            SqliteParameter pCmdLine = insertCmd.Parameters.Add("@cmdLine", SqliteType.Text);
            SqliteParameter pStartedAtTicks = insertCmd.Parameters.Add("@startedAtTicks", SqliteType.Integer);
            SqliteParameter pExitedAtTicks = insertCmd.Parameters.Add("@exitedAtTicks", SqliteType.Integer);
            SqliteParameter pExitCode = insertCmd.Parameters.Add("@exitCode", SqliteType.Integer);
            SqliteParameter pIsAlive = insertCmd.Parameters.Add("@isAlive", SqliteType.Integer);
            SqliteParameter pIsRoot = insertCmd.Parameters.Add("@isRoot", SqliteType.Integer);
            SqliteParameter pSource = insertCmd.Parameters.Add("@source", SqliteType.Integer);

            for (int i = 0; i < legacyRows.Count; i++)
            {
                LegacyProcessRow row = legacyRows[i];
                string instanceKey = row.StartedAtTicks > 0
                    ? string.Create(CultureInfo.InvariantCulture, $"p:{row.ProcessId}:{row.StartedAtTicks}")
                    : !string.IsNullOrWhiteSpace(row.RawStartedAt)
                        ? string.Create(CultureInfo.InvariantCulture, $"p:{row.ProcessId}:{row.RawStartedAt}")
                        : string.Create(CultureInfo.InvariantCulture, $"p:{row.ProcessId}:0");

                pInstanceKey.Value = instanceKey;
                pPid.Value = row.ProcessId;
                pPpid.Value = row.ParentProcessId;
                pImgName.Value = row.ImageName;
                pImgPath.Value = ToDbValue(row.ImagePath);
                pCmdLine.Value = ToDbValue(row.CommandLine);
                pStartedAtTicks.Value = row.StartedAtTicks;
                pExitedAtTicks.Value = row.ExitedAtTicks.HasValue ? row.ExitedAtTicks.Value : DBNull.Value;
                pExitCode.Value = ToDbValue(row.ExitCode);
                pIsAlive.Value = row.IsAlive ? 1 : 0;
                pIsRoot.Value = row.IsTrackedRoot ? 1 : 0;
                pSource.Value = row.Source;
                insertCmd.ExecuteNonQuery();
            }
        }

        using (SqliteCommand swapCmd = _connection.CreateCommand())
        {
            swapCmd.Transaction = tx;
            swapCmd.CommandText = """
                DROP TABLE processes;
                ALTER TABLE processes_v2 RENAME TO processes;
                """;
            swapCmd.ExecuteNonQuery();
        }

        tx.Commit();
        LogLegacySchemaMigrated(_logger, SandboxId, DbPath, legacyRows.Count);
    }

    private void TryBackupLegacyDatabaseBestEffort(string backupSuffix)
    {
        string backupPath = DbPath + backupSuffix;
        if (File.Exists(backupPath))
        {
            return;
        }

        try
        {
            var backupBuilder = new SqliteConnectionStringBuilder
            {
                DataSource = backupPath,
                Mode = SqliteOpenMode.ReadWriteCreate,
                Pooling = false,
            };

            using var backupConnection = new SqliteConnection(backupBuilder.ToString());
            backupConnection.Open();
            _connection.BackupDatabase(backupConnection);
        }
        catch (SqliteException ex)
        {
            LogLegacyBackupWarning(_logger, SandboxId, backupPath, ex);
            TryDeleteFileWithRetry(backupPath);
        }
        catch (IOException ex)
        {
            LogLegacyBackupWarning(_logger, SandboxId, backupPath, ex);
            TryDeleteFileWithRetry(backupPath);
        }
        catch (UnauthorizedAccessException ex)
        {
            LogLegacyBackupWarning(_logger, SandboxId, backupPath, ex);
            TryDeleteFileWithRetry(backupPath);
        }
    }

    private static bool TryParseLegacyTimestampTicks(
        object? rawValue,
        out long utcTicks,
        out string? rawText)
    {
        utcTicks = 0L;
        rawText = null;

        if (rawValue is null or DBNull)
        {
            return false;
        }

        if (rawValue is long longValue)
        {
            utcTicks = Math.Clamp(longValue, 0L, DateTime.MaxValue.Ticks);
            rawText = longValue.ToString(CultureInfo.InvariantCulture);
            return true;
        }

        if (rawValue is int intValue)
        {
            utcTicks = Math.Max(0L, intValue);
            rawText = intValue.ToString(CultureInfo.InvariantCulture);
            return true;
        }

        string? text = Convert.ToString(rawValue, CultureInfo.InvariantCulture)?.Trim();
        rawText = text;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        if (DateTimeOffset.TryParse(
            text,
            CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind,
            out DateTimeOffset parsedDto))
        {
            utcTicks = parsedDto.UtcTicks;
            return true;
        }

        if (long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedTicks))
        {
            utcTicks = Math.Clamp(parsedTicks, 0L, DateTime.MaxValue.Ticks);
            return true;
        }

        return false;
    }

    private void LoadOrInitializeMetaLocked()
    {
        var meta = new Dictionary<string, string?>(StringComparer.Ordinal);
        using (SqliteCommand cmd = _connection.CreateCommand())
        {
            cmd.CommandText = "SELECT key, value FROM meta;";
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string key = reader.GetString(0);
                string? value = reader.IsDBNull(1) ? null : reader.GetString(1);
                meta[key] = value;
            }
        }

        if (meta.TryGetValue(MetaKeySandboxName, out string? storedName) && !string.IsNullOrWhiteSpace(storedName))
        {
            _sandboxName = storedName.Trim();
        }

        if (meta.TryGetValue(MetaKeyLastRuntimeVmId, out string? storedVmId)
            && Guid.TryParse(storedVmId, out Guid parsedVmId))
        {
            _lastRuntimeVmId = parsedVmId;
        }

        if (meta.TryGetValue(MetaKeyLastAgentInstanceId, out string? storedAgentInstanceId)
            && !string.IsNullOrWhiteSpace(storedAgentInstanceId))
        {
            _lastAgentInstanceId = storedAgentInstanceId.Trim();
        }

        if (meta.TryGetValue(MetaKeyLastGuestSequence, out string? storedGuestSeq)
            && long.TryParse(storedGuestSeq, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedGuestSeq))
        {
            _lastGuestSequence = parsedGuestSeq;
        }

        if (meta.TryGetValue(MetaKeyGlobalSequence, out string? storedGlobalSeq)
            && long.TryParse(storedGlobalSeq, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedGlobalSeq))
        {
            _globalSequence = parsedGlobalSeq;
        }

        if (meta.TryGetValue(MetaKeyHasOfflineScan, out string? storedHasScan))
        {
            _hasOfflineScan = string.Equals(storedHasScan, "1", StringComparison.Ordinal)
                || string.Equals(storedHasScan, "true", StringComparison.OrdinalIgnoreCase);
        }

        if (meta.TryGetValue(MetaKeyLastOfflineScanUtc, out string? storedScanUtc)
            && !string.IsNullOrWhiteSpace(storedScanUtc)
            && DateTimeOffset.TryParse(storedScanUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset parsedScanUtc))
        {
            _lastOfflineScanUtc = parsedScanUtc;
        }

        if (meta.TryGetValue(MetaKeyOwnerSid, out string? storedOwnerSid)
            && !string.IsNullOrWhiteSpace(storedOwnerSid))
        {
            _ownerSid = storedOwnerSid.Trim();
        }

        int existingSchemaVersion = 0;
        bool hasStoredSchemaVersion = meta.TryGetValue(MetaKeySchemaVersion, out string? schemaVersion)
            && !string.IsNullOrWhiteSpace(schemaVersion)
            && int.TryParse(schemaVersion.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out existingSchemaVersion);

        bool shouldUpdateSchemaVersion = !hasStoredSchemaVersion || existingSchemaVersion < CurrentSchemaVersionNumber;
        bool needsInit = !meta.ContainsKey(MetaKeySandboxName) || shouldUpdateSchemaVersion;

        if (needsInit)
        {
            using SqliteTransaction tx = _connection.BeginTransaction();
            if (shouldUpdateSchemaVersion)
            {
                UpsertMetaLocked(tx, MetaKeySchemaVersion, CurrentSchemaVersion);
            }

            UpsertMetaLocked(tx, MetaKeySandboxName, _sandboxName);
            UpsertMetaLocked(tx, MetaKeyLastRuntimeVmId, _lastRuntimeVmId.ToString("D"));
            UpsertMetaLocked(tx, MetaKeyLastAgentInstanceId, _lastAgentInstanceId);
            UpsertMetaLocked(tx, MetaKeyLastGuestSequence, _lastGuestSequence.ToString(CultureInfo.InvariantCulture));
            UpsertMetaLocked(tx, MetaKeyGlobalSequence, _globalSequence.ToString(CultureInfo.InvariantCulture));
            UpsertMetaLocked(tx, MetaKeyHasOfflineScan, _hasOfflineScan ? "1" : "0");
            tx.Commit();
        }
    }

    private void UpsertMetaLocked(SqliteTransaction tx, string key, string? value)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO meta (key, value)
            VALUES (@key, @value)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value;
            """;
        cmd.Parameters.AddWithValue("@key", key);
        cmd.Parameters.AddWithValue("@value", ToDbValue(value));
        cmd.ExecuteNonQuery();
    }

    private int MarkRunningProcessesExitedLocked(SqliteTransaction tx, DateTimeOffset exitedAtUtc)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            UPDATE processes
            SET is_alive = 0,
                exited_at_ticks = COALESCE(exited_at_ticks, @exitedTicks)
            WHERE is_alive = 1;
            """;
        cmd.Parameters.AddWithValue("@exitedTicks", exitedAtUtc.UtcTicks);
        int rowsChanged = cmd.ExecuteNonQuery();
        if (rowsChanged > 0)
        {
            _globalSequence++;
        }

        return rowsChanged;
    }

    private int MergeProcessesLocked(
        SqliteTransaction tx,
        IReadOnlyList<TelemetryProcessRecord> processes,
        ref long estimatedBatchBytes)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO processes (
                instance_key, process_id, parent_process_id,
                process_start_key, parent_process_start_key, creator_process_id, creation_method,
                image_name, image_path, command_line,
                started_at_ticks, exited_at_ticks, exit_code, is_alive, is_tracked_root, source)
            VALUES (
                @instanceKey, @pid, @ppid,
                @startKey, @parentStartKey, @creatorPid, @creationMethod,
                @imgName, @imgPath, @cmdLine,
                @startedAtTicks, @exitedAtTicks, @exitCode, @isAlive, @isRoot, @source)
            ON CONFLICT(instance_key) DO UPDATE SET
                process_id = excluded.process_id,
                parent_process_id = CASE WHEN excluded.parent_process_id > 0 THEN excluded.parent_process_id ELSE processes.parent_process_id END,
                process_start_key = CASE WHEN excluded.process_start_key <> 0 THEN excluded.process_start_key ELSE processes.process_start_key END,
                parent_process_start_key = CASE
                    WHEN excluded.parent_process_id <= 0 THEN processes.parent_process_start_key
                    WHEN excluded.parent_process_id <> processes.parent_process_id THEN excluded.parent_process_start_key
                    WHEN excluded.parent_process_start_key <> 0 THEN excluded.parent_process_start_key
                    ELSE processes.parent_process_start_key END,
                creator_process_id = CASE WHEN excluded.creator_process_id > 0 THEN excluded.creator_process_id ELSE processes.creator_process_id END,
                creation_method = CASE WHEN excluded.creation_method IS NOT NULL AND length(trim(excluded.creation_method)) > 0 THEN excluded.creation_method ELSE processes.creation_method END,
                image_name = CASE WHEN length(trim(excluded.image_name)) > 0 THEN excluded.image_name ELSE processes.image_name END,
                image_path = CASE WHEN excluded.image_path IS NOT NULL AND length(trim(excluded.image_path)) > 0 THEN excluded.image_path ELSE processes.image_path END,
                command_line = CASE WHEN excluded.command_line IS NOT NULL AND length(trim(excluded.command_line)) > 0 THEN excluded.command_line ELSE processes.command_line END,
                started_at_ticks = CASE WHEN processes.started_at_ticks > 0 THEN processes.started_at_ticks ELSE excluded.started_at_ticks END,
                exited_at_ticks = COALESCE(excluded.exited_at_ticks, processes.exited_at_ticks),
                exit_code = COALESCE(excluded.exit_code, processes.exit_code),
                is_alive = excluded.is_alive,
                is_tracked_root = (processes.is_tracked_root OR excluded.is_tracked_root),
                source = excluded.source
            WHERE
                processes.process_id IS NOT excluded.process_id
                OR (excluded.parent_process_id > 0 AND processes.parent_process_id IS NOT excluded.parent_process_id)
                OR (excluded.process_start_key <> 0 AND processes.process_start_key IS NOT excluded.process_start_key)
                OR (excluded.parent_process_id > 0 AND excluded.parent_process_start_key <> 0 AND processes.parent_process_start_key IS NOT excluded.parent_process_start_key)
                OR (excluded.creator_process_id > 0 AND processes.creator_process_id IS NOT excluded.creator_process_id)
                OR (excluded.creation_method IS NOT NULL AND length(trim(excluded.creation_method)) > 0 AND processes.creation_method IS NOT excluded.creation_method)
                OR (length(trim(excluded.image_name)) > 0 AND processes.image_name IS NOT excluded.image_name)
                OR (excluded.image_path IS NOT NULL AND length(trim(excluded.image_path)) > 0 AND processes.image_path IS NOT excluded.image_path)
                OR (excluded.command_line IS NOT NULL AND length(trim(excluded.command_line)) > 0 AND processes.command_line IS NOT excluded.command_line)
                OR (processes.started_at_ticks <= 0 AND excluded.started_at_ticks > 0)
                OR (excluded.exited_at_ticks IS NOT NULL AND processes.exited_at_ticks IS NOT excluded.exited_at_ticks)
                OR (excluded.exit_code IS NOT NULL AND processes.exit_code IS NOT excluded.exit_code)
                OR processes.is_alive IS NOT excluded.is_alive
                OR (processes.is_tracked_root = 0 AND excluded.is_tracked_root <> 0)
                OR processes.source IS NOT excluded.source;
            """;

        SqliteParameter pInstanceKey = cmd.Parameters.Add("@instanceKey", SqliteType.Text);
        SqliteParameter pPid = cmd.Parameters.Add("@pid", SqliteType.Integer);
        SqliteParameter pPpid = cmd.Parameters.Add("@ppid", SqliteType.Integer);
        SqliteParameter pStartKey = cmd.Parameters.Add("@startKey", SqliteType.Integer);
        SqliteParameter pParentStartKey = cmd.Parameters.Add("@parentStartKey", SqliteType.Integer);
        SqliteParameter pCreatorPid = cmd.Parameters.Add("@creatorPid", SqliteType.Integer);
        SqliteParameter pCreationMethod = cmd.Parameters.Add("@creationMethod", SqliteType.Text);
        SqliteParameter pImgName = cmd.Parameters.Add("@imgName", SqliteType.Text);
        SqliteParameter pImgPath = cmd.Parameters.Add("@imgPath", SqliteType.Text);
        SqliteParameter pCmdLine = cmd.Parameters.Add("@cmdLine", SqliteType.Text);
        SqliteParameter pStartedAtTicks = cmd.Parameters.Add("@startedAtTicks", SqliteType.Integer);
        SqliteParameter pExitedAtTicks = cmd.Parameters.Add("@exitedAtTicks", SqliteType.Integer);
        SqliteParameter pExitCode = cmd.Parameters.Add("@exitCode", SqliteType.Integer);
        SqliteParameter pIsAlive = cmd.Parameters.Add("@isAlive", SqliteType.Integer);
        SqliteParameter pIsRoot = cmd.Parameters.Add("@isRoot", SqliteType.Integer);
        SqliteParameter pSource = cmd.Parameters.Add("@source", SqliteType.Integer);

        int changedCount = 0;
        int limit = Math.Min(processes.Count, MaxBatchProcesses);
        for (int i = 0; i < limit; i++)
        {
            TelemetryProcessRecord incoming = processes[i];
            long startedAtTicks = incoming.StartedAtUtc.UtcTicks;
            string instanceKey = ResolveProcessInstanceKeyLocked(tx, incoming, startedAtTicks);

            string? creationMethod = TruncateNullable(incoming.CreationMethod, MaxCreationMethodChars);
            string imageName = TruncateNonNull(incoming.ImageName, MaxImageNameChars);
            string? imagePath = TruncateNullable(incoming.ImagePath, MaxPathChars);
            string? commandLine = TruncateNullable(incoming.CommandLine, MaxCommandLineChars);

            pInstanceKey.Value = instanceKey;
            pPid.Value = incoming.ProcessId;
            pPpid.Value = incoming.ParentProcessId;
            pStartKey.Value = unchecked((long)incoming.ProcessStartKey);
            pParentStartKey.Value = unchecked((long)incoming.ParentProcessStartKey);
            pCreatorPid.Value = incoming.CreatorProcessId;
            pCreationMethod.Value = ToDbValue(creationMethod);
            pImgName.Value = imageName;
            pImgPath.Value = ToDbValue(imagePath);
            pCmdLine.Value = ToDbValue(commandLine);
            pStartedAtTicks.Value = startedAtTicks;
            pExitedAtTicks.Value = incoming.ExitedAtUtc.HasValue
                ? incoming.ExitedAtUtc.Value.UtcTicks
                : DBNull.Value;
            pExitCode.Value = ToDbValue(incoming.ExitCode);
            pIsAlive.Value = incoming.IsAlive ? 1 : 0;
            pIsRoot.Value = incoming.IsTrackedRoot ? 1 : 0;
            pSource.Value = (int)incoming.Source;

            int delta = cmd.ExecuteNonQuery();
            if (delta > 0)
            {
                changedCount += delta;
                estimatedBatchBytes += 128L
                    + instanceKey.Length
                    + imageName.Length
                    + (creationMethod?.Length ?? 0)
                    + (imagePath?.Length ?? 0)
                    + (commandLine?.Length ?? 0);
            }
        }

        if (changedCount > 0)
        {
            EnforceMaxProcessRowsLocked(tx);
        }

        return changedCount;
    }

    private void EnforceMaxProcessRowsLocked(SqliteTransaction tx)
    {
        long count;
        using (SqliteCommand countCmd = _connection.CreateCommand())
        {
            countCmd.Transaction = tx;
            countCmd.CommandText = "SELECT COUNT(*) FROM processes;";
            object? scalar = countCmd.ExecuteScalar();
            count = scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }

        long excess = count - MaxProcessRows;
        if (excess <= 0)
        {
            return;
        }

        using SqliteCommand deleteCmd = _connection.CreateCommand();
        deleteCmd.Transaction = tx;
        deleteCmd.CommandText = """
            DELETE FROM processes
            WHERE rowid IN (
                SELECT rowid
                FROM processes
                ORDER BY is_alive ASC, started_at_ticks ASC, rowid ASC
                LIMIT @excess
            );
            """;
        deleteCmd.Parameters.AddWithValue("@excess", excess);
        deleteCmd.ExecuteNonQuery();
    }

    private string ResolveProcessInstanceKeyLocked(
        SqliteTransaction tx,
        TelemetryProcessRecord incoming,
        long startedAtTicks)
    {
        bool hasBootScope = _lastRuntimeVmId != Guid.Empty;
        if (incoming.ProcessStartKey > 0)
        {
            return hasBootScope
                ? string.Create(CultureInfo.InvariantCulture, $"b:{_lastRuntimeVmId:N}:k:{incoming.ProcessStartKey}")
                : string.Create(CultureInfo.InvariantCulture, $"k:{incoming.ProcessStartKey}");
        }

        if (startedAtTicks > 0)
        {
            return hasBootScope
                ? string.Create(CultureInfo.InvariantCulture, $"b:{_lastRuntimeVmId:N}:p:{incoming.ProcessId}:{startedAtTicks}")
                : string.Create(CultureInfo.InvariantCulture, $"p:{incoming.ProcessId}:{startedAtTicks}");
        }

        if (incoming.ProcessId > 0)
        {
            using SqliteCommand findCmd = _connection.CreateCommand();
            findCmd.Transaction = tx;
            findCmd.CommandText = hasBootScope
                ? """
                  SELECT instance_key
                  FROM processes
                  WHERE process_id = @pid AND process_start_key = 0 AND instance_key LIKE @bootPrefix
                  ORDER BY is_alive DESC, started_at_ticks DESC
                  LIMIT 1;
                  """
                : """
                  SELECT instance_key
                  FROM processes
                  WHERE process_id = @pid AND process_start_key = 0
                  ORDER BY is_alive DESC, started_at_ticks DESC
                  LIMIT 1;
                  """;
            findCmd.Parameters.AddWithValue("@pid", incoming.ProcessId);
            if (hasBootScope)
            {
                findCmd.Parameters.AddWithValue("@bootPrefix", $"b:{_lastRuntimeVmId:N}:%");
            }

            object? existingKey = findCmd.ExecuteScalar();
            if (existingKey is string existingStr && !string.IsNullOrEmpty(existingStr))
            {
                return existingStr;
            }
        }

        return hasBootScope
            ? string.Create(CultureInfo.InvariantCulture, $"b:{_lastRuntimeVmId:N}:p:{incoming.ProcessId}:0")
            : string.Create(CultureInfo.InvariantCulture, $"p:{incoming.ProcessId}:0");
    }

    private int MergeProcessIconsLocked(
        SqliteTransaction tx,
        IReadOnlyDictionary<string, string> iconsBase64,
        ref long estimatedBatchBytes)
    {
        // Load the bounded set of existing icon keys (<= 512 rows) once so untrusted guest
        // batches with thousands of bogus icon entries never issue per-entry SQL SELECT queries.
        var existingKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using (SqliteCommand keysCmd = _connection.CreateCommand())
        {
            keysCmd.Transaction = tx;
            keysCmd.CommandText = "SELECT image_path FROM process_icons LIMIT @limit;";
            keysCmd.Parameters.AddWithValue("@limit", MaxProcessIconRows + 1);
            using SqliteDataReader reader = keysCmd.ExecuteReader();
            while (reader.Read())
            {
                if (!reader.IsDBNull(0))
                {
                    existingKeys.Add(reader.GetString(0));
                }
            }
        }

        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO process_icons (image_path, icon_png)
            VALUES (@imagePath, @iconPng)
            ON CONFLICT(image_path) DO UPDATE SET icon_png = excluded.icon_png
            WHERE process_icons.icon_png IS NOT excluded.icon_png;
            """;

        SqliteParameter pPath = cmd.Parameters.Add("@imagePath", SqliteType.Text);
        SqliteParameter pIcon = cmd.Parameters.Add("@iconPng", SqliteType.Blob);

        int changedCount = 0;
        int inspectedCount = 0;
        var seenBatchKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (KeyValuePair<string, string> pair in iconsBase64)
        {
            if (++inspectedCount > MaxBatchProcessIcons)
            {
                break;
            }

            if (string.IsNullOrWhiteSpace(pair.Key) || string.IsNullOrWhiteSpace(pair.Value))
            {
                continue;
            }

            string normalizedKey = TruncateNonNull(pair.Key.Trim(), MaxPathChars);
            if (normalizedKey.Length == 0 || !seenBatchKeys.Add(normalizedKey))
            {
                continue;
            }

            bool alreadyExists = existingKeys.Contains(normalizedKey);
            if (!alreadyExists && existingKeys.Count >= MaxProcessIconRows)
            {
                continue;
            }

            if (!PngHeaderValidator.TryValidateAndDecodeBase64(pair.Value, out byte[] pngBytes))
            {
                continue;
            }

            pPath.Value = normalizedKey;
            pIcon.Value = pngBytes;
            int delta = cmd.ExecuteNonQuery();
            if (!alreadyExists)
            {
                existingKeys.Add(normalizedKey);
            }

            if (delta > 0)
            {
                changedCount += delta;
                estimatedBatchBytes += normalizedKey.Length + pngBytes.Length + 64L;
            }
        }

        return changedCount;
    }

    private int MergeFileEventsLocked(
        SqliteTransaction tx,
        IReadOnlyList<TelemetryFileEvent> files,
        long previousGuestSequence,
        Dictionary<long, long>? ruleEvidence,
        ref long maxMergedSequence,
        ref long estimatedBatchBytes)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO file_events (
                sequence, timestamp_utc, action, path, process_name, process_id,
                size_bytes, sha256, can_extract, source)
            VALUES (
                @seq, @ts, @action, @path, @procName, @pid,
                @sizeBytes, @sha256, @canExtract, @source);
            """;

        SqliteParameter pSeq = cmd.Parameters.Add("@seq", SqliteType.Integer);
        SqliteParameter pTs = cmd.Parameters.Add("@ts", SqliteType.Text);
        SqliteParameter pAction = cmd.Parameters.Add("@action", SqliteType.Text);
        SqliteParameter pPath = cmd.Parameters.Add("@path", SqliteType.Text);
        SqliteParameter pProcName = cmd.Parameters.Add("@procName", SqliteType.Text);
        SqliteParameter pPid = cmd.Parameters.Add("@pid", SqliteType.Integer);
        SqliteParameter pSize = cmd.Parameters.Add("@sizeBytes", SqliteType.Integer);
        SqliteParameter pSha = cmd.Parameters.Add("@sha256", SqliteType.Text);
        SqliteParameter pCanExtract = cmd.Parameters.Add("@canExtract", SqliteType.Integer);
        SqliteParameter pSource = cmd.Parameters.Add("@source", SqliteType.Integer);

        int inserted = 0;
        int limit = Math.Min(files.Count, MaxBatchFileEvents);
        for (int i = 0; i < limit; i++)
        {
            TelemetryFileEvent ev = files[i];
            if (ev.Sequence <= previousGuestSequence)
            {
                continue;
            }

            long globalSeq = ++_globalSequence;
            ruleEvidence?.TryAdd(ev.Sequence, globalSeq);
            if (ev.Sequence > maxMergedSequence)
            {
                maxMergedSequence = ev.Sequence;
            }

            string action = TruncateNonNull(ev.Action, MaxCreationMethodChars);
            string path = TruncateNonNull(ev.Path, MaxPathChars);
            string? procName = TruncateNullable(ev.ProcessName, MaxImageNameChars);
            string? sha256 = TruncateNullable(ev.Sha256, MaxCreationMethodChars);
            TelemetryFileEvent sanitizedEv = ReferenceEquals(action, ev.Action)
                && ReferenceEquals(path, ev.Path)
                && ReferenceEquals(procName, ev.ProcessName)
                && ReferenceEquals(sha256, ev.Sha256)
                ? ev
                : ev with { Action = action, Path = path, ProcessName = procName, Sha256 = sha256 };

            pSeq.Value = globalSeq;
            pTs.Value = FormatUtc(ev.TimestampUtc);
            pAction.Value = action;
            pPath.Value = path;
            pProcName.Value = ToDbValue(procName);
            pPid.Value = ev.ProcessId;
            pSize.Value = ev.SizeBytes;
            pSha.Value = ToDbValue(sha256);
            pCanExtract.Value = ev.CanExtract ? 1 : 0;
            pSource.Value = (int)ev.Source;
            cmd.ExecuteNonQuery();

            if (action != TelemetryFileEvent.ReadRequestAction)
            {
                UpsertOrRemoveLiveArtifactLocked(tx, sanitizedEv, globalSeq);
            }
            inserted++;
            estimatedBatchBytes += 128L + action.Length + path.Length + (procName?.Length ?? 0) + (sha256?.Length ?? 0);
        }

        return inserted;
    }

    private int MergeRegistryEventsLocked(
        SqliteTransaction tx,
        IReadOnlyList<TelemetryRegistryEvent> registry,
        long previousGuestSequence,
        Dictionary<long, long>? ruleEvidence,
        ref long maxMergedSequence,
        ref long estimatedBatchBytes)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO registry_events (
                sequence, timestamp_utc, action, key_path, value_name, value_data,
                process_name, process_id, is_persistence, source)
            VALUES (
                @seq, @ts, @action, @keyPath, @valueName, @valueData,
                @procName, @pid, @isPersistence, @source);
            """;

        SqliteParameter pSeq = cmd.Parameters.Add("@seq", SqliteType.Integer);
        SqliteParameter pTs = cmd.Parameters.Add("@ts", SqliteType.Text);
        SqliteParameter pAction = cmd.Parameters.Add("@action", SqliteType.Text);
        SqliteParameter pKeyPath = cmd.Parameters.Add("@keyPath", SqliteType.Text);
        SqliteParameter pValueName = cmd.Parameters.Add("@valueName", SqliteType.Text);
        SqliteParameter pValueData = cmd.Parameters.Add("@valueData", SqliteType.Text);
        SqliteParameter pProcName = cmd.Parameters.Add("@procName", SqliteType.Text);
        SqliteParameter pPid = cmd.Parameters.Add("@pid", SqliteType.Integer);
        SqliteParameter pPersist = cmd.Parameters.Add("@isPersistence", SqliteType.Integer);
        SqliteParameter pSource = cmd.Parameters.Add("@source", SqliteType.Integer);

        int inserted = 0;
        int limit = Math.Min(registry.Count, MaxBatchRegistryEvents);
        for (int i = 0; i < limit; i++)
        {
            TelemetryRegistryEvent ev = registry[i];
            if (ev.Sequence <= previousGuestSequence)
            {
                continue;
            }

            long globalSeq = ++_globalSequence;
            ruleEvidence?.TryAdd(ev.Sequence, globalSeq);
            if (ev.Sequence > maxMergedSequence)
            {
                maxMergedSequence = ev.Sequence;
            }

            string action = TruncateNonNull(ev.Action, MaxCreationMethodChars);
            string keyPath = TruncateNonNull(ev.KeyPath, MaxPathChars);
            string? valueName = TruncateNullable(ev.ValueName, MaxImageNameChars);
            string? valueData = TruncateNullable(ev.ValueData, MaxValueDataChars);
            string? procName = TruncateNullable(ev.ProcessName, MaxImageNameChars);

            pSeq.Value = globalSeq;
            pTs.Value = FormatUtc(ev.TimestampUtc);
            pAction.Value = action;
            pKeyPath.Value = keyPath;
            pValueName.Value = ToDbValue(valueName);
            pValueData.Value = ToDbValue(valueData);
            pProcName.Value = ToDbValue(procName);
            pPid.Value = ev.ProcessId;
            pPersist.Value = ev.IsPersistence ? 1 : 0;
            pSource.Value = (int)ev.Source;
            cmd.ExecuteNonQuery();

            inserted++;
            estimatedBatchBytes += 128L
                + action.Length
                + keyPath.Length
                + (valueName?.Length ?? 0)
                + (valueData?.Length ?? 0)
                + (procName?.Length ?? 0);
        }

        return inserted;
    }

    private int MergeNetworkEventsLocked(
        SqliteTransaction tx,
        IReadOnlyList<TelemetryNetworkEvent> network,
        long previousGuestSequence,
        Dictionary<long, long>? ruleEvidence,
        ref long maxMergedSequence,
        ref long estimatedBatchBytes)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO network_events (
                sequence, timestamp_utc, protocol, remote_endpoint, domain_name, remote_port,
                process_name, process_id, is_blocked, bytes_sent, source)
            VALUES (
                @seq, @ts, @protocol, @endpoint, @domain, @port,
                @procName, @pid, @isBlocked, @bytesSent, @source);
            """;

        SqliteParameter pSeq = cmd.Parameters.Add("@seq", SqliteType.Integer);
        SqliteParameter pTs = cmd.Parameters.Add("@ts", SqliteType.Text);
        SqliteParameter pProto = cmd.Parameters.Add("@protocol", SqliteType.Text);
        SqliteParameter pEndpoint = cmd.Parameters.Add("@endpoint", SqliteType.Text);
        SqliteParameter pDomain = cmd.Parameters.Add("@domain", SqliteType.Text);
        SqliteParameter pPort = cmd.Parameters.Add("@port", SqliteType.Integer);
        SqliteParameter pProcName = cmd.Parameters.Add("@procName", SqliteType.Text);
        SqliteParameter pPid = cmd.Parameters.Add("@pid", SqliteType.Integer);
        SqliteParameter pBlocked = cmd.Parameters.Add("@isBlocked", SqliteType.Integer);
        SqliteParameter pBytes = cmd.Parameters.Add("@bytesSent", SqliteType.Integer);
        SqliteParameter pSource = cmd.Parameters.Add("@source", SqliteType.Integer);

        int inserted = 0;
        int limit = Math.Min(network.Count, MaxBatchNetworkEvents);
        for (int i = 0; i < limit; i++)
        {
            TelemetryNetworkEvent ev = network[i];
            if (ev.Sequence <= previousGuestSequence)
            {
                continue;
            }

            long globalSeq = ++_globalSequence;
            ruleEvidence?.TryAdd(ev.Sequence, globalSeq);
            if (ev.Sequence > maxMergedSequence)
            {
                maxMergedSequence = ev.Sequence;
            }

            string protocol = TruncateNonNull(ev.Protocol, MaxCreationMethodChars);
            string remoteEndpoint = TruncateNonNull(ev.RemoteEndpoint, MaxImageNameChars);
            string? domainName = TruncateNullable(ev.DomainName, MaxImageNameChars);
            string? procName = TruncateNullable(ev.ProcessName, MaxImageNameChars);

            pSeq.Value = globalSeq;
            pTs.Value = FormatUtc(ev.TimestampUtc);
            pProto.Value = protocol;
            pEndpoint.Value = remoteEndpoint;
            pDomain.Value = ToDbValue(domainName);
            pPort.Value = (int)ev.RemotePort;
            pProcName.Value = ToDbValue(procName);
            pPid.Value = ev.ProcessId;
            pBlocked.Value = ev.IsBlocked ? 1 : 0;
            pBytes.Value = ev.BytesSent;
            pSource.Value = (int)ev.Source;
            cmd.ExecuteNonQuery();

            inserted++;
            estimatedBatchBytes += 128L
                + protocol.Length
                + remoteEndpoint.Length
                + (domainName?.Length ?? 0)
                + (procName?.Length ?? 0);
        }

        return inserted;
    }

    private void UpsertOrRemoveLiveArtifactLocked(SqliteTransaction tx, TelemetryFileEvent ev, long sequence)
    {
        if (!TryNormalizeConcreteDrivePath(ev.Path, out string normalizedPath))
        {
            return;
        }

        string action = ev.Action?.Trim().ToUpperInvariant() ?? string.Empty;
        if (action is "DELETED" or "DELETE")
        {
            using SqliteCommand deleteCmd = _connection.CreateCommand();
            deleteCmd.Transaction = tx;
            deleteCmd.CommandText = "DELETE FROM artifacts WHERE normalized_path = @path;";
            deleteCmd.Parameters.AddWithValue("@path", normalizedPath);
            deleteCmd.ExecuteNonQuery();
            return;
        }

        if (action is not ("CREATED" or "CREATE" or "MODIFIED" or "MODIFY" or "WRITE" or "RENAMED" or "RENAME"))
        {
            return;
        }

        bool incomingIsGenericDiskDiff = ev.Source == TelemetrySource.DiskDiff && ev.ProcessId <= 0;
        string? incomingProcessName = incomingIsGenericDiskDiff
            && string.Equals(ev.ProcessName, "DiskDiff", StringComparison.OrdinalIgnoreCase)
            ? null
            : ev.ProcessName;

        TelemetryArtifactRecord? existing = ReadSingleArtifactLocked(tx, normalizedPath);
        if (existing is not null)
        {
            DateTimeOffset nextLastWrite = ev.TimestampUtc >= existing.LastWriteUtc
                ? ev.TimestampUtc
                : existing.LastWriteUtc;
            long nextLatestSeq = sequence > existing.LatestSequence ? sequence : existing.LatestSequence;
            long nextSize = ev.SizeBytes > 0 ? ev.SizeBytes : existing.SizeBytes;

            string? nextSha256 = existing.Sha256;
            if (!string.IsNullOrWhiteSpace(ev.Sha256))
            {
                nextSha256 = ev.Sha256;
            }
            else if (ev.Source != TelemetrySource.DiskDiff
                && action is "MODIFIED" or "MODIFY" or "WRITE" or "CREATED" or "CREATE")
            {
                nextSha256 = null;
            }

            string? nextProcName = existing.ProcessName;
            int nextPid = existing.ProcessId;
            bool existingHasAttribution = existing.ProcessId > 0 || !string.IsNullOrWhiteSpace(existing.ProcessName);
            if ((!incomingIsGenericDiskDiff || !existingHasAttribution)
                && (!string.IsNullOrWhiteSpace(incomingProcessName) || ev.ProcessId > 0))
            {
                nextProcName = incomingProcessName;
                nextPid = ev.ProcessId;
            }

            bool nextCanExtract = existing.CanExtract || ev.CanExtract;
            TelemetrySource nextSource = ev.Source;
            bool nextIsFromDiskScan = existing.IsFromDiskScan || ev.Source == TelemetrySource.DiskDiff;

            UpdateArtifactRowLocked(
                tx,
                existing.NormalizedPath,
                nextLatestSeq,
                nextLastWrite,
                nextSize,
                nextSha256,
                nextProcName,
                nextPid,
                nextCanExtract,
                nextSource,
                nextIsFromDiskScan);
        }
        else
        {
            string fileName = Path.GetFileName(normalizedPath);
            if (string.IsNullOrWhiteSpace(fileName))
            {
                return;
            }

            string initialAction = action switch
            {
                "CREATED" or "CREATE" => "Created",
                "RENAMED" or "RENAME" => "Renamed",
                _ => "Modified",
            };

            InsertArtifactRowLocked(
                tx,
                normalizedPath,
                fileName,
                initialAction,
                firstSequence: sequence,
                latestSequence: sequence,
                ev.TimestampUtc,
                ev.SizeBytes,
                string.IsNullOrWhiteSpace(ev.Sha256) ? null : ev.Sha256,
                incomingProcessName,
                ev.ProcessId,
                ev.CanExtract,
                ev.Source,
                isFromDiskScan: ev.Source == TelemetrySource.DiskDiff);
        }
    }

    private void UpsertOfflineArtifactLocked(SqliteTransaction tx, TelemetryFileEvent ev, long sequence)
    {
        if (!TryNormalizeConcreteDrivePath(ev.Path, out string normalizedPath))
        {
            return;
        }

        string action = ev.Action?.Trim().ToUpperInvariant() ?? string.Empty;
        if (action is not ("CREATED" or "CREATE" or "MODIFIED" or "MODIFY" or "WRITE" or "RENAMED" or "RENAME"))
        {
            return;
        }

        TelemetryArtifactRecord? existing = ReadSingleArtifactLocked(tx, normalizedPath);
        if (existing is not null)
        {
            DateTimeOffset nextLastWrite = ev.TimestampUtc >= existing.LastWriteUtc
                ? ev.TimestampUtc
                : existing.LastWriteUtc;
            long nextLatestSeq = sequence > existing.LatestSequence ? sequence : existing.LatestSequence;
            long nextSize = ev.SizeBytes > 0 ? ev.SizeBytes : existing.SizeBytes;
            string? nextSha256 = !string.IsNullOrWhiteSpace(ev.Sha256) ? ev.Sha256 : existing.Sha256;
            bool nextCanExtract = existing.CanExtract || ev.CanExtract;

            // Preserve existing live attribution and non-DiskDiff source so re-scans never wipe live origin.
            UpdateArtifactRowLocked(
                tx,
                existing.NormalizedPath,
                nextLatestSeq,
                nextLastWrite,
                nextSize,
                nextSha256,
                existing.ProcessName,
                existing.ProcessId,
                nextCanExtract,
                existing.Source,
                isFromDiskScan: true);
        }
        else
        {
            string fileName = Path.GetFileName(normalizedPath);
            if (string.IsNullOrWhiteSpace(fileName))
            {
                return;
            }

            string initialAction = action switch
            {
                "CREATED" or "CREATE" => "Created",
                "RENAMED" or "RENAME" => "Renamed",
                _ => "Modified",
            };

            InsertArtifactRowLocked(
                tx,
                normalizedPath,
                fileName,
                initialAction,
                firstSequence: sequence,
                latestSequence: sequence,
                ev.TimestampUtc,
                ev.SizeBytes,
                string.IsNullOrWhiteSpace(ev.Sha256) ? null : ev.Sha256,
                processName: null,
                processId: 0,
                canExtract: ev.CanExtract,
                source: TelemetrySource.DiskDiff,
                isFromDiskScan: true);
        }
    }

    private TelemetryArtifactRecord? ReadSingleArtifactLocked(SqliteTransaction tx, string normalizedPath)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            SELECT normalized_path, file_name, initial_action, first_sequence, latest_sequence,
                   last_write_utc, size_bytes, sha256, process_name, process_id, can_extract,
                   source, is_from_disk_scan
            FROM artifacts
            WHERE normalized_path = @path
            LIMIT 1;
            """;
        cmd.Parameters.AddWithValue("@path", normalizedPath);

        using SqliteDataReader reader = cmd.ExecuteReader();
        return reader.Read() ? ReadArtifactRecord(reader) : null;
    }

    private void InsertArtifactRowLocked(
        SqliteTransaction tx,
        string normalizedPath,
        string fileName,
        string initialAction,
        long firstSequence,
        long latestSequence,
        DateTimeOffset lastWriteUtc,
        long sizeBytes,
        string? sha256,
        string? processName,
        int processId,
        bool canExtract,
        TelemetrySource source,
        bool isFromDiskScan)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO artifacts (
                normalized_path, file_name, initial_action, first_sequence, latest_sequence,
                last_write_utc, size_bytes, sha256, process_name, process_id, can_extract,
                source, is_from_disk_scan)
            VALUES (
                @path, @fileName, @initialAction, @firstSeq, @latestSeq,
                @lastWrite, @sizeBytes, @sha256, @procName, @pid, @canExtract,
                @source, @isFromDiskScan);
            """;

        cmd.Parameters.AddWithValue("@path", normalizedPath);
        cmd.Parameters.AddWithValue("@fileName", fileName);
        cmd.Parameters.AddWithValue("@initialAction", initialAction);
        cmd.Parameters.AddWithValue("@firstSeq", firstSequence);
        cmd.Parameters.AddWithValue("@latestSeq", latestSequence);
        cmd.Parameters.AddWithValue("@lastWrite", FormatUtc(lastWriteUtc));
        cmd.Parameters.AddWithValue("@sizeBytes", sizeBytes);
        cmd.Parameters.AddWithValue("@sha256", ToDbValue(sha256));
        cmd.Parameters.AddWithValue("@procName", ToDbValue(processName));
        cmd.Parameters.AddWithValue("@pid", processId);
        cmd.Parameters.AddWithValue("@canExtract", canExtract ? 1 : 0);
        cmd.Parameters.AddWithValue("@source", (int)source);
        cmd.Parameters.AddWithValue("@isFromDiskScan", isFromDiskScan ? 1 : 0);
        cmd.ExecuteNonQuery();
    }

    private void UpdateArtifactRowLocked(
        SqliteTransaction tx,
        string normalizedPath,
        long latestSequence,
        DateTimeOffset lastWriteUtc,
        long sizeBytes,
        string? sha256,
        string? processName,
        int processId,
        bool canExtract,
        TelemetrySource source,
        bool isFromDiskScan)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            UPDATE artifacts
            SET latest_sequence = @latestSeq,
                last_write_utc = @lastWrite,
                size_bytes = @sizeBytes,
                sha256 = @sha256,
                process_name = @procName,
                process_id = @pid,
                can_extract = @canExtract,
                source = @source,
                is_from_disk_scan = @isFromDiskScan
            WHERE normalized_path = @path;
            """;

        cmd.Parameters.AddWithValue("@path", normalizedPath);
        cmd.Parameters.AddWithValue("@latestSeq", latestSequence);
        cmd.Parameters.AddWithValue("@lastWrite", FormatUtc(lastWriteUtc));
        cmd.Parameters.AddWithValue("@sizeBytes", sizeBytes);
        cmd.Parameters.AddWithValue("@sha256", ToDbValue(sha256));
        cmd.Parameters.AddWithValue("@procName", ToDbValue(processName));
        cmd.Parameters.AddWithValue("@pid", processId);
        cmd.Parameters.AddWithValue("@canExtract", canExtract ? 1 : 0);
        cmd.Parameters.AddWithValue("@source", (int)source);
        cmd.Parameters.AddWithValue("@isFromDiskScan", isFromDiskScan ? 1 : 0);
        cmd.ExecuteNonQuery();
    }

    private void EnforceRollingQuotaIfDueLocked(long maxStorageBytes)
    {
        if (maxStorageBytes <= 0)
        {
            return;
        }

        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (_insertsSinceQuotaCheck < QuotaCheckInsertThreshold
            && _bytesSinceQuotaCheck < QuotaCheckBatchBytesThreshold
            && (now - _lastQuotaCheckUtc) < s_quotaCheckInterval)
        {
            return;
        }

        _insertsSinceQuotaCheck = 0;
        _bytesSinceQuotaCheck = 0;
        _lastQuotaCheckUtc = now;
        EnforceRollingQuotaCoreLocked(maxStorageBytes);
    }

    private long GetTrackedDatabaseBytesLocked()
    {
        long pageCount = ExecuteScalarLongLocked("PRAGMA page_count;");
        long pageSize = ExecuteScalarLongLocked("PRAGMA page_size;");
        long walBytes = GetFileLengthSafe(DbPath + "-wal");
        return (pageCount * pageSize) + walBytes;
    }

    private void EnforceRollingQuotaCoreLocked(long maxStorageBytes)
    {
        long initialTotalBytes = GetTrackedDatabaseBytesLocked();
        long thresholdBytes = (long)(maxStorageBytes * QuotaTriggerRatio);
        if (initialTotalBytes < thresholdBytes)
        {
            return;
        }

        long startedAt = Stopwatch.GetTimestamp();
        long currentBytes = initialTotalBytes;
        bool includeSecondaryTables = false;
        int cumulativeDeleted = 0;

        for (int pass = 0; pass < MaxQuotaPrunePasses && currentBytes >= thresholdBytes; pass++)
        {
            int passDeleted = 0;
            using (SqliteTransaction tx = _connection.BeginTransaction())
            {
                int eventDeleted = 0;
                eventDeleted += DeleteOldestRowsFractionLocked(tx, "file_events");
                eventDeleted += DeleteOldestRowsFractionLocked(tx, "registry_events");
                eventDeleted += DeleteOldestRowsFractionLocked(tx, "network_events");
                passDeleted += eventDeleted;

                if (eventDeleted == 0 || includeSecondaryTables)
                {
                    passDeleted += DeleteOldestByRowIdFractionLocked(tx, "artifacts");
                    passDeleted += DeleteOldestByRowIdFractionLocked(tx, "process_icons");
                    passDeleted += DeleteOldestCopiedInFilesFractionLocked(tx);
                    passDeleted += DeleteOldestProcessesWithFloorLocked(tx);
                }

                tx.Commit();
            }

            if (passDeleted == 0)
            {
                if (!includeSecondaryTables)
                {
                    includeSecondaryTables = true;
                    continue;
                }

                break;
            }

            cumulativeDeleted += passDeleted;
            long freelistCount = ExecuteScalarLongLocked("PRAGMA freelist_count;");
            long vacuumPages = freelistCount > 0
                ? Math.Clamp(freelistCount, VacuumMaxPages, MaxVacuumPagesPerPass)
                : VacuumMaxPages;
            ExecuteNonQueryLocked(string.Create(CultureInfo.InvariantCulture, $"PRAGMA incremental_vacuum({vacuumPages});"));
            ExecuteNonQueryLocked("PRAGMA wal_checkpoint(TRUNCATE);");

            long nextBytes = GetTrackedDatabaseBytesLocked();
            long reclaimed = currentBytes - nextBytes;
            if (!includeSecondaryTables
                && nextBytes >= thresholdBytes
                && reclaimed < Math.Max(65_536L, (currentBytes - thresholdBytes) / 8))
            {
                // Event pruning reclaimed negligible storage (e.g., decoy events masking process/icon bloat).
                includeSecondaryTables = true;
            }

            currentBytes = nextBytes;
        }

        if (cumulativeDeleted > 0 && _logger.IsEnabled(LogLevel.Debug))
        {
            double elapsedMs = Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
            LogTelemetryQuotaEvicted(_logger, SandboxId, initialTotalBytes, maxStorageBytes, elapsedMs);
        }
    }

    private int DeleteOldestProcessesWithFloorLocked(SqliteTransaction tx)
    {
        long count;
        using (SqliteCommand countCmd = _connection.CreateCommand())
        {
            countCmd.Transaction = tx;
            countCmd.CommandText = "SELECT COUNT(*) FROM processes;";
            object? scalar = countCmd.ExecuteScalar();
            count = scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }

        long prunable = count - MinRetainedProcessRows;
        if (prunable <= 0)
        {
            return 0;
        }

        long dropCount = Math.Min(prunable, Math.Max(1L, (long)Math.Ceiling(count * QuotaPruneFraction)));
        using SqliteCommand deleteCmd = _connection.CreateCommand();
        deleteCmd.Transaction = tx;
        deleteCmd.CommandText = """
            DELETE FROM processes
            WHERE rowid IN (
                SELECT rowid
                FROM processes
                ORDER BY is_alive ASC, started_at_ticks ASC, rowid ASC
                LIMIT @dropCount
            );
            """;
        deleteCmd.Parameters.AddWithValue("@dropCount", dropCount);
        return deleteCmd.ExecuteNonQuery();
    }

    private int DeleteOldestRowsFractionLocked(SqliteTransaction tx, string tableName)
    {
        long count;
        using (SqliteCommand countCmd = _connection.CreateCommand())
        {
            countCmd.Transaction = tx;
            countCmd.CommandText = $"SELECT COUNT(*) FROM {tableName};";
            object? scalar = countCmd.ExecuteScalar();
            count = scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }

        if (count <= 0)
        {
            return 0;
        }

        long dropCount = Math.Max(1L, (long)Math.Ceiling(count * QuotaPruneFraction));
        long offset = Math.Min(count - 1L, dropCount - 1L);

        using SqliteCommand deleteCmd = _connection.CreateCommand();
        deleteCmd.Transaction = tx;
        deleteCmd.CommandText = $"""
            DELETE FROM {tableName}
            WHERE sequence <= (
                SELECT sequence
                FROM {tableName}
                ORDER BY sequence ASC
                LIMIT 1 OFFSET @offset
            );
            """;
        deleteCmd.Parameters.AddWithValue("@offset", offset);
        return deleteCmd.ExecuteNonQuery();
    }

    private int DeleteOldestByRowIdFractionLocked(SqliteTransaction tx, string tableName)
    {
        long count;
        using (SqliteCommand countCmd = _connection.CreateCommand())
        {
            countCmd.Transaction = tx;
            countCmd.CommandText = $"SELECT COUNT(*) FROM {tableName};";
            object? scalar = countCmd.ExecuteScalar();
            count = scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }

        if (count <= 0)
        {
            return 0;
        }

        long dropCount = Math.Max(1L, (long)Math.Ceiling(count * QuotaPruneFraction));

        using SqliteCommand deleteCmd = _connection.CreateCommand();
        deleteCmd.Transaction = tx;
        deleteCmd.CommandText = $"""
            DELETE FROM {tableName}
            WHERE rowid IN (
                SELECT rowid
                FROM {tableName}
                ORDER BY rowid ASC
                LIMIT @dropCount
            );
            """;
        deleteCmd.Parameters.AddWithValue("@dropCount", dropCount);
        return deleteCmd.ExecuteNonQuery();
    }

    private long GetDatabaseSizeBytesLocked()
    {
        long total = 0;
        total += GetFileLengthSafe(DbPath);
        total += GetFileLengthSafe(DbPath + "-wal");
        total += GetFileLengthSafe(DbPath + "-shm");
        return total;
    }

    private void ExecuteNonQueryLocked(string sql)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    private long ExecuteScalarLongLocked(string sql)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.CommandText = sql;
        object? scalar = cmd.ExecuteScalar();
        return scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
    }

    private static string FormatUtc(DateTimeOffset value)
    {
        return value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
    }

    private static DateTimeOffset ParseUtc(string raw)
    {
        return DateTimeOffset.Parse(raw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
    }

    private static DateTimeOffset FromUtcTicks(long ticks)
    {
        long clamped = Math.Clamp(ticks, 0L, DateTime.MaxValue.Ticks);
        return new DateTimeOffset(clamped, TimeSpan.Zero);
    }

    private static string TruncateNonNull(string? value, int maxChars)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        return value.Length <= maxChars ? value : value[..maxChars];
    }

    private static string? TruncateNullable(string? value, int maxChars)
    {
        if (value is null)
        {
            return null;
        }

        return value.Length <= maxChars ? value : value[..maxChars];
    }

    private static string? NormalizeOptionalSha256(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        string trimmed = value.Trim();
        if (trimmed.Length != 64)
        {
            return null;
        }

        for (int i = 0; i < trimmed.Length; i++)
        {
            if (!char.IsAsciiHexDigit(trimmed[i]))
            {
                return null;
            }
        }

        return trimmed.ToLowerInvariant();
    }

    private static object ToDbValue(string? value)
    {
        return value is null ? DBNull.Value : value;
    }

    private static object ToDbValue(int? value)
    {
        return value.HasValue ? value.Value : DBNull.Value;
    }

    private static long GetFileLengthSafe(string filePath)
    {
        try
        {
            return File.Exists(filePath) ? new FileInfo(filePath).Length : 0L;
        }
        catch (IOException)
        {
            return 0L;
        }
        catch (UnauthorizedAccessException)
        {
            return 0L;
        }
    }

    private static void TryMoveOrDeleteFileWithRetry(string sourcePath, string destinationPath)
    {
        const int MaxAttempts = 5;
        const int RetryDelayMs = 20;

        for (int attempt = 0; attempt < MaxAttempts; attempt++)
        {
            try
            {
                if (!File.Exists(sourcePath))
                {
                    return;
                }

                File.Move(sourcePath, destinationPath, overwrite: true);
                return;
            }
            catch (IOException) when (attempt + 1 < MaxAttempts)
            {
                Thread.Sleep(RetryDelayMs);
            }
            catch (UnauthorizedAccessException) when (attempt + 1 < MaxAttempts)
            {
                Thread.Sleep(RetryDelayMs);
            }
            catch (IOException)
            {
                break;
            }
            catch (UnauthorizedAccessException)
            {
                break;
            }
        }

        TryDeleteFileWithRetry(sourcePath);
    }

    private static void TryDeleteFileWithRetry(string filePath)
    {
        const int MaxAttempts = 5;
        const int RetryDelayMs = 20;

        for (int attempt = 0; attempt < MaxAttempts; attempt++)
        {
            try
            {
                if (File.Exists(filePath))
                {
                    File.Delete(filePath);
                }

                return;
            }
            catch (IOException) when (attempt + 1 < MaxAttempts)
            {
                Thread.Sleep(RetryDelayMs);
            }
            catch (UnauthorizedAccessException) when (attempt + 1 < MaxAttempts)
            {
                Thread.Sleep(RetryDelayMs);
            }
            catch (IOException)
            {
                return;
            }
            catch (UnauthorizedAccessException)
            {
                return;
            }
        }
    }

    [LoggerMessage(
        EventId = 2301,
        Level = LogLevel.Debug,
        Message = "Merged {InsertedEvents} telemetry event(s) for sandbox {SandboxId} (globalSequence={GlobalSequence}).")]
    private static partial void LogTelemetryBatchMerged(
        ILogger logger,
        string sandboxId,
        int insertedEvents,
        long globalSequence);

    [LoggerMessage(
        EventId = 2302,
        Level = LogLevel.Warning,
        Message = "SQLite close returned a warning for sandbox {SandboxId} ('{DbPath}').")]
    private static partial void LogDatabaseCloseWarning(
        ILogger logger,
        string sandboxId,
        string dbPath,
        Exception exception);

    [LoggerMessage(
        EventId = 2303,
        Level = LogLevel.Warning,
        Message = "Telemetry database for sandbox {SandboxId} ('{DbPath}') has unsupported schema_version '{SchemaVersion}'.")]
    private static partial void LogUnsupportedSchemaVersion(
        ILogger logger,
        string sandboxId,
        string dbPath,
        string schemaVersion);

    [LoggerMessage(
        EventId = 2304,
        Level = LogLevel.Information,
        Message = "Migrated legacy v1 telemetry processes table for sandbox {SandboxId} ('{DbPath}', rows={RowCount}).")]
    private static partial void LogLegacySchemaMigrated(
        ILogger logger,
        string sandboxId,
        string dbPath,
        int rowCount);

    [LoggerMessage(
        EventId = 2305,
        Level = LogLevel.Warning,
        Message = "Best-effort legacy v1 telemetry database backup failed for sandbox {SandboxId} ('{BackupPath}').")]
    private static partial void LogLegacyBackupWarning(
        ILogger logger,
        string sandboxId,
        string backupPath,
        Exception exception);

    [LoggerMessage(
        EventId = 2306,
        Level = LogLevel.Debug,
        Message = "Evicted oldest telemetry events for sandbox {SandboxId} (sizeBytes={TotalBytes}, quotaBytes={MaxStorageBytes}) in {ElapsedMs:F1} ms.")]
    private static partial void LogTelemetryQuotaEvicted(
        ILogger logger,
        string sandboxId,
        long totalBytes,
        long maxStorageBytes,
        double elapsedMs);
}
