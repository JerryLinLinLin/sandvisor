using System.Diagnostics;
using System.Globalization;
using System.Text;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Detection;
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

internal sealed record PersistentTelemetryWatchSeed(
    IReadOnlyList<string> WatchLaunchPaths,
    IReadOnlyList<string> WatchServiceNames,
    IReadOnlyList<string> WatchScheduledTaskNames);

internal sealed record TelemetryArchiveMetadata(
    string SandboxId,
    string SandboxName,
    LifecycleMode LifecycleMode,
    string? OwnerSid,
    string? TemplateName,
    string? LaunchTargetPath,
    bool LaunchTargetIsDirectory,
    DateTimeOffset? StartedAtUtc,
    DateTimeOffset ArchivedAtUtc,
    bool IsMonitoringEnabled,
    bool IsForensicHold = false);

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

    private sealed class CoalescedArtifactMutation
    {
        public bool IsDeleted;
        public bool DeleteBeforeUpsert;
        public string FileName = string.Empty;
        public string InitialAction = "Modified";
        public long FirstSequence;
        public long LatestSequence;
        public DateTimeOffset LastWriteUtc;
        public long SizeBytes;
        public string? Sha256;
        public bool ClearShaOnWrite;
        public string? ProcessName;
        public int ProcessId;
        public bool IncomingGenericDiskDiff;
        public bool CanExtract;
        public TelemetrySource Source;
        public bool IsFromDiskScan;
        public bool IsHostVerified;
    }

    internal const long DefaultMaxStorageBytes = 1024L * 1024L * 1024L;
    internal const int DefaultPageSize = 50;
    internal const int MaxPageSize = 500;
    internal const int MaxProcessTreePageSize = 500;

    private const int QuotaCheckInsertThreshold = 2000;
    private const long QuotaCheckBatchBytesThreshold = 2L * 1024L * 1024L;
    private const int MaxQuotaPrunePasses = 6;
    private const int GraphMaxProcesses = 12;
    private const int GraphMaxFiles = 5;
    private const int GraphMaxRegistry = 4;
    private const int GraphMaxNetwork = 5;
    private const int AdaptiveVacuumPages = 256;
    private const int MaxVacuumPagesPerPass = 65_536;
    private const int MaxProcessRows = 10_000;
    private const int MinRetainedProcessRows = 100;
    private const int MaxProcessIconRows = 512;
    private const int MaxProcessIconsQueryBase64Chars = 4 * 1024 * 1024;
    internal const int MaxGuestSecuritySignalRows = 8_000;
    internal const int MaxHostSecuritySignalRows = 2_000;
    private const int MaxHealthMetricRows = 5_000;
    internal const int MaxHostDetectionFindingRows = 256;
    internal const int MaxGuestDetectionFindingRows = 256;
    internal const int MaxDetectionSliceRows = 8_640;
    internal const int MaxDetectionReportRows = 16;
    internal const int MaxAstaProcessMarkerRows = 4_096;
    internal const int MaxBatchProcesses = 2_000;
    internal const int MaxBatchProcessIcons = 128;
    internal const int MaxBatchFileEvents = 4_000;
    internal const int MaxBatchRegistryEvents = 4_000;
    internal const int MaxBatchNetworkEvents = 4_000;
    internal const int MaxBatchApiEvents = 4_000;
    internal const int MaxBatchSecuritySignals = 4_000;
    internal const int MaxBatchHealthMetrics = 512;
    private const int MaxPathChars = 2048;
    private const int MaxImageNameChars = 260;
    private const int MaxCommandLineChars = 4096;
    private const int MaxValueDataChars = 4096;
    private const int MaxCreationMethodChars = 64;
    private const int MaxApiSummaryChars = 2048;
    private const int MaxSignalSummaryChars = 512;
    private const double QuotaSoftTriggerRatio = 0.90;
    private const double QuotaHardTriggerRatio = 0.98;
    private const double MinAdaptivePruneFraction = 0.02;
    private const double MaxAdaptivePruneFraction = 0.15;
    private const double QuotaPruneFraction = 0.15;
    private const long WalEscalateBytesThreshold = 32L * 1024L * 1024L;
    private const double WalEscalateQuotaRatio = 0.15;
    private const long BackupFreeSpaceReserveBytes = 1024L * 1024L * 1024L;

    internal const int CurrentSchemaVersionNumber = 8;
    private const string CurrentSchemaVersion = "8";
    private const string MetaKeySchemaVersion = "schema_version";
    private const string MetaKeySandboxName = "sandbox_name";
    private const string MetaKeyLastRuntimeVmId = "last_runtime_vm_id";
    private const string MetaKeyLastAgentInstanceId = "last_agent_instance_id";
    private const string MetaKeyLastGuestSequence = "last_guest_sequence";
    private const string MetaKeyLastGuestSignalSequence = "last_guest_signal_sequence";
    private const string MetaKeyGlobalSequence = "global_sequence";
    private const string MetaKeyHasOfflineScan = "has_offline_scan";
    private const string MetaKeyLastOfflineScanUtc = "last_offline_scan_utc";
    private const string MetaKeyOwnerSid = "owner_sid";
    private const string MetaKeyCurrentBootSeq = "current_boot_seq";
    private const string MetaKeyBootInstanceScope = "boot_instance_scope";
    private const string MetaKeyLastEventUtc = "last_event_utc";
    private const string MetaKeyForensicHoldActive = "forensic_hold_active";
    private const string MetaKeyForensicHoldReason = "forensic_hold_reason";
    private const string MetaKeyHasCoverageGap = "has_coverage_gap";
    private const string MetaKeyCoverageGapReason = "coverage_gap_reason";
    private const string MetaKeyActiveDecisionModelName = "active_decision_model_name";
    private const string MetaKeyIsUsingOfflineBaseline = "is_using_offline_baseline";
    private const string MetaKeyDecisionCallBudget = "decision_call_budget";
    private const string MetaKeyDetectionStateExtPrefix = "detection_state_ext:";
    private const string MetaKeyProcessTrustState = "process_trust_state";
    private const string MetaKeyLifecycleMode = "lifecycle_mode";
    private const string MetaKeyIsArchived = "is_archived";
    private const string MetaKeyArchivedAtUtc = "archived_at_utc";
    private const string MetaKeyStartedAtUtc = "started_at_utc";
    private const string MetaKeyTemplateName = "template_name";
    private const string MetaKeyLaunchTargetPath = "launch_target_path";
    private const string MetaKeyLaunchTargetIsDirectory = "launch_target_is_directory";
    private const string MetaKeyIsMonitoringEnabled = "is_monitoring_enabled";
    private const string MetaKeyIsForensicHold = "is_forensic_hold";

    private const string CounterMetricProcesses = "processes";
    private const string CounterMetricArtifacts = "artifacts";
    private const string CounterMetricExtractableArtifacts = "extractable_artifacts";
    private const string CounterMetricFiles = "files";
    private const string CounterMetricRegistry = "registry";
    private const string CounterMetricPersistenceReg = "persistence_reg";
    private const string CounterMetricNetwork = "network";
    private const string CounterMetricBlockedNet = "blocked_net";
    private const string CounterMetricApi = "api";
    private const string CounterMetricSecuritySignals = "security_signals";
    private const string CounterMetricDetectionFindings = "detection_findings";
    private const string CounterMetricDetectionAlerts = "detection_alerts";
    private const int MaxPersistentWatchPaths = 256;
    private const int MaxPersistentWatchServices = 64;
    private const int MaxPersistentWatchTasks = 64;

    private static readonly HashSet<string> s_persistentWatchArtifactExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
        ".wsf", ".wsh", ".hta", ".msi", ".msp", ".scr", ".pif", ".lnk", ".msc",
    };

    private static readonly HashSet<string> s_persistentWatchRegistryTargetExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
        ".wsf", ".wsh", ".hta", ".msi", ".msp", ".scr", ".pif", ".lnk", ".msc",
        ".dll", ".ocx", ".cpl",
    };

    private static readonly HashSet<string> s_ignoredBuiltInServiceContainers = new(StringComparer.OrdinalIgnoreCase)
    {
        "EventLog", "SharedAccess", "bam", "WinSock2", "Tcpip", "Tcpip6",
        "mpssvc", "Dnscache", "BFE", "Schedule", "Appinfo", "Dhcp", "NlaSvc", "NetBT",
    };

    private static readonly HashSet<string> s_serviceDefinitionValueNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "ImagePath", "ServiceDll", "Start", "Type", "ObjectName",
    };

    private static readonly HashSet<string> s_genericWindowsHostExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe", "schtasks.exe",
        "sc.exe", "reg.exe", "userinit.exe", "explorer.exe", "svchost.exe",
        "conhost.exe", "dllhost.exe", "taskhostw.exe", "backgroundTaskHost.exe",
        "RuntimeBroker.exe", "WmiPrvSE.exe", "ctfmon.exe", "sihost.exe",
    };

    private static readonly string[] s_ignoredPersistentArtifactPathFragments =
    [
        @"\Windows\WinSxS\",
        @"\Windows\SoftwareDistribution\",
        @"\Windows\servicing\",
        @"\Windows\Installer\",
        @"\Windows\System32\DriverStore\",
        @"\Windows\Logs\",
        @"\$Recycle.Bin\",
    ];

    private static readonly TimeSpan s_quotaCheckInterval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan s_walPassiveCheckpointDebounce = TimeSpan.FromSeconds(10);

    private readonly Lock _syncLock = new();
    private readonly Lock _readLock = new();
    private readonly SqliteConnection _connection = null!;
    private readonly SqliteConnection _readConnection;
    private readonly ILogger _logger;

    // Cached prepared writer commands to eliminate per-batch / per-event SQL compilation overhead.
    private SqliteCommand? _upsertMetaCmd;
    private SqliteCommand? _incrementCounterCmd;
    private SqliteCommand? _insertFileEventCmd;
    private SqliteCommand? _deleteArtifactCmd;
    private SqliteCommand? _upsertLiveArtifactCmd;
    private SqliteCommand? _insertRegistryEventCmd;
    private SqliteCommand? _insertNetworkEventCmd;
    private SqliteCommand? _insertApiEventCmd;
    private SqliteCommand? _insertSecuritySignalCmd;
    private SqliteCommand? _insertHealthMetricCmd;

    private string _sandboxName;
    private string? _ownerSid;
    private Guid _lastRuntimeVmId;
    private int _currentBootSeq = 1;
    private string _bootInstanceScope = string.Empty;
    private string _lastAgentInstanceId = string.Empty;
    private long _lastGuestSequence;
    private long _lastGuestSignalSequence;
    private long _globalSequence;
    private long _processRevision;
    private long _analysisRevision;
    private long _reportRevision;
    private long _pruneRevision;
    private int _hasOfflineScanFlag;
    private long _lastOfflineScanUtcTicks;
    private long _lastEventUtcTicks;
    private int _forensicHoldActiveFlag;
    private string? _forensicHoldReason;
    private int _hasCoverageGapFlag;
    private string? _coverageGapReason;
    private string? _activeDecisionModelName;
    private int _isUsingOfflineBaselineFlag = 1;
    private int _decisionCallBudget = JuliusScoringEngine.DefaultDecisionCallBudget;
    private int _lifecycleModeValue;
    private int _isArchivedFlag;
    private long _archivedAtUtcTicks;
    private long _startedAtUtcTicks;
    private string? _templateName;
    private string? _launchTargetPath;
    private int _launchTargetIsDirectoryFlag;
    private int _isMonitoringEnabledMetaFlag = 1;
    private int _insertsSinceQuotaCheck;
    private long _bytesSinceQuotaCheck;
    private DateTimeOffset _lastQuotaCheckUtc = DateTimeOffset.MinValue;
    private DateTimeOffset _lastWalCheckpointUtc = DateTimeOffset.MinValue;
    private int _disposedFlag;

    public SandboxTelemetryDatabase(
        string sandboxId,
        string sandboxName,
        string dbPath,
        ILogger? logger = null,
        bool readOnly = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentException.ThrowIfNullOrWhiteSpace(dbPath);

        SqliteDatabaseSupport.EnsureSqliteInitialized();

        SandboxId = sandboxId.Trim();
        DbPath = Path.GetFullPath(dbPath);
        IsReadOnly = readOnly;
        _sandboxName = string.IsNullOrWhiteSpace(sandboxName) ? SandboxId : sandboxName.Trim();
        _logger = logger ?? NullLogger.Instance;

        string? parentDir = Path.GetDirectoryName(DbPath);
        if (!string.IsNullOrWhiteSpace(parentDir))
        {
            SqliteDatabaseSupport.EnsurePathsNotReparsePoints(parentDir, DbPath, "Telemetry");
            if (!readOnly)
            {
                Directory.CreateDirectory(parentDir);
                SqliteDatabaseSupport.EnsurePathsNotReparsePoints(parentDir, DbPath, "Telemetry");
            }
        }

        bool existedBeforeOpen = File.Exists(DbPath);
        long existingFileLength = existedBeforeOpen ? new FileInfo(DbPath).Length : 0L;
        if (existedBeforeOpen && existingFileLength > 0)
        {
            if (SqliteDatabaseSupport.TryProbeFutureSchemaVersion(DbPath, CurrentSchemaVersionNumber, out int detectedVersion))
            {
                string versionText = detectedVersion.ToString(CultureInfo.InvariantCulture);
                LogUnsupportedSchemaVersion(_logger, SandboxId, DbPath, versionText);
                throw new SqliteException(
                    $"Telemetry database '{DbPath}' has unsupported future PRAGMA user_version {detectedVersion} (max supported {CurrentSchemaVersionNumber}).",
                    SQLitePCL.raw.SQLITE_SCHEMA);
            }
        }

        if (readOnly)
        {
            if (!existedBeforeOpen || existingFileLength == 0)
            {
                throw new FileNotFoundException($"Telemetry database '{DbPath}' does not exist.", DbPath);
            }

            _readConnection = OpenReadOnlyConnectionWithDirtyWalRecovery(DbPath);
            try
            {
                LoadedSchemaVersion = ValidateReadOnlySchemaVersionLocked(_readConnection);
                HasUnifiedEventsTable = TableExistsOnConnection(_readConnection, "unified_events");
                HasTimelineDensityTable = TableExistsOnConnection(_readConnection, "timeline_density_1s");
                HasStaticProfilesTable = TableExistsOnConnection(_readConnection, "static_profiles");
                HasFindingsPackIdColumn = TableExistsOnConnection(_readConnection, "detection_findings")
                    && ColumnExistsOnConnection(_readConnection, "detection_findings", "pack_id");
                LoadMetaReadOnlyLocked(_readConnection);
            }
            catch
            {
                _readConnection.Dispose();
                throw;
            }

            return;
        }

        var writerConnectionBuilder = new SqliteConnectionStringBuilder
        {
            DataSource = DbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Default,
            Pooling = false,
        };

        _connection = new SqliteConnection(writerConnectionBuilder.ToString());
        _connection.Open();

        SqliteConnection? readConnection = null;
        try
        {
            bool isBrandNew = !existedBeforeOpen || existingFileLength == 0;
            if (isBrandNew)
            {
                // Must execute BEFORE journal_mode = WAL and BEFORE any table creation so page 1 enables incremental vacuum.
                ExecuteNonQueryLocked("PRAGMA auto_vacuum = INCREMENTAL;");
            }

            ConfigurePragmasLocked();
            int? priorSchemaVersion = ValidateExistingSchemaVersionLocked();
            bool migratedFromLegacy = EnsureSchemaLocked(priorSchemaVersion, isBrandNew);
            LoadedSchemaVersion = CurrentSchemaVersionNumber;
            HasUnifiedEventsTable = true;
            HasTimelineDensityTable = true;
            HasStaticProfilesTable = true;
            HasFindingsPackIdColumn = true;
            LoadOrInitializeMetaLocked();
            if (migratedFromLegacy)
            {
                // Checkpoint migration WAL frames back into main .db BEFORE opening _readConnection
                // so upgraded legacy DBs never bloat -wal into false rolling-quota eviction.
                ExecuteNonQueryLocked("PRAGMA wal_checkpoint(TRUNCATE);");
            }

            InitializePreparedCommandsLocked();

            var readerConnectionBuilder = new SqliteConnectionStringBuilder
            {
                DataSource = DbPath,
                Mode = SqliteOpenMode.ReadOnly,
                Cache = SqliteCacheMode.Default,
                Pooling = false,
            };

            readConnection = new SqliteConnection(readerConnectionBuilder.ToString());
            readConnection.Open();
            ConfigureReadPragmasLocked(readConnection);
            _readConnection = readConnection;
        }
        catch
        {
            DisposePreparedCommandsLocked();
            readConnection?.Dispose();
            _connection.Dispose();
            throw;
        }
    }

    public bool IsReadOnly { get; }

    public int LoadedSchemaVersion { get; }

    public bool HasUnifiedEventsTable { get; }

    public bool HasTimelineDensityTable { get; }

    public bool HasStaticProfilesTable { get; }

    public bool HasFindingsPackIdColumn { get; }

    private void ThrowIfReadOnly()
    {
        if (IsReadOnly || _connection is null)
        {
            throw new InvalidOperationException("Cannot mutate a read-only telemetry database.");
        }
    }

    private static SqliteConnection OpenReadOnlyConnectionWithDirtyWalRecovery(string dbPath)
    {
        var readerConnectionBuilder = new SqliteConnectionStringBuilder
        {
            DataSource = dbPath,
            Mode = SqliteOpenMode.ReadOnly,
            Cache = SqliteCacheMode.Default,
            Pooling = false,
        };

        SqliteConnection? conn = null;
        try
        {
            conn = new SqliteConnection(readerConnectionBuilder.ToString());
            conn.Open();
            ConfigureReadPragmasLocked(conn);
            // Force header/WAL validation immediately so SQLITE_READONLY_RECOVERY (264) triggers here.
            using SqliteCommand probeCmd = conn.CreateCommand();
            probeCmd.CommandText = "PRAGMA user_version;";
            _ = probeCmd.ExecuteScalar();
            return conn;
        }
        catch (SqliteException ex) when (ex.SqliteExtendedErrorCode is 264 or 776 or 1288
            || (ex.SqliteErrorCode == SQLitePCL.raw.SQLITE_READONLY
                && (File.Exists(dbPath + "-wal")
                    || File.Exists(dbPath + "-journal")
                    || File.Exists(dbPath + "-shm"))))
        {
            conn?.Dispose();
            RecoverDirtyWalForReadOnly(dbPath);

            var retryConn = new SqliteConnection(readerConnectionBuilder.ToString());
            try
            {
                retryConn.Open();
                ConfigureReadPragmasLocked(retryConn);
                using SqliteCommand probeCmd = retryConn.CreateCommand();
                probeCmd.CommandText = "PRAGMA user_version;";
                _ = probeCmd.ExecuteScalar();
                return retryConn;
            }
            catch
            {
                retryConn.Dispose();
                throw;
            }
        }
        catch
        {
            conn?.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Recovers a pre-existing dirty WAL database into a clean single-file DELETE-journal database
    /// WITHOUT running schema migrations, WITHOUT writing .bak copies, and WITHOUT bumping user_version.
    /// </summary>
    private static void RecoverDirtyWalForReadOnly(string dbPath)
    {
        var recoverBuilder = new SqliteConnectionStringBuilder
        {
            DataSource = dbPath,
            Mode = SqliteOpenMode.ReadWrite,
            Cache = SqliteCacheMode.Default,
            Pooling = false,
        };

        using var recoverConn = new SqliteConnection(recoverBuilder.ToString());
        recoverConn.Open();
        using SqliteCommand cmd = recoverConn.CreateCommand();
        cmd.CommandText = """
            PRAGMA busy_timeout = 5000;
            PRAGMA mmap_size = 0;
            PRAGMA wal_checkpoint(TRUNCATE);
            PRAGMA journal_mode = DELETE;
            """;
        cmd.ExecuteNonQuery();
    }

    private static bool TableExistsOnConnection(SqliteConnection conn, string tableName)
    {
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = @name LIMIT 1;";
        cmd.Parameters.AddWithValue("@name", tableName);
        return cmd.ExecuteScalar() is not null and not DBNull;
    }

    private static bool ColumnExistsOnConnection(SqliteConnection conn, string tableName, string columnName)
    {
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = $"PRAGMA table_info({tableName});";
        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            if (string.Equals(reader.GetString(1), columnName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private int ValidateReadOnlySchemaVersionLocked(SqliteConnection conn)
    {
        long userVersion;
        using (SqliteCommand uvCmd = conn.CreateCommand())
        {
            uvCmd.CommandText = "PRAGMA user_version;";
            object? scalar = uvCmd.ExecuteScalar();
            userVersion = scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }

        if (userVersion > CurrentSchemaVersionNumber)
        {
            string versionText = userVersion.ToString(CultureInfo.InvariantCulture);
            LogUnsupportedSchemaVersion(_logger, SandboxId, DbPath, versionText);
            throw new SqliteException(
                $"Telemetry database '{DbPath}' has unsupported future PRAGMA user_version {userVersion} (max supported {CurrentSchemaVersionNumber}).",
                SQLitePCL.raw.SQLITE_SCHEMA);
        }

        if (TableExistsOnConnection(conn, "meta"))
        {
            using SqliteCommand verCmd = conn.CreateCommand();
            verCmd.CommandText = "SELECT value FROM meta WHERE key = @key LIMIT 1;";
            verCmd.Parameters.AddWithValue("@key", MetaKeySchemaVersion);
            object? val = verCmd.ExecuteScalar();
            if (val is string raw && !string.IsNullOrWhiteSpace(raw)
                && int.TryParse(raw.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int storedVer))
            {
                if (storedVer > CurrentSchemaVersionNumber)
                {
                    LogUnsupportedSchemaVersion(_logger, SandboxId, DbPath, raw);
                    throw new SqliteException(
                        $"Telemetry database '{DbPath}' has unsupported future schema version {storedVer} (max supported {CurrentSchemaVersionNumber}).",
                        SQLitePCL.raw.SQLITE_SCHEMA);
                }

                return Math.Max((int)userVersion, storedVer);
            }
        }

        return (int)Math.Clamp(userVersion, 0L, CurrentSchemaVersionNumber);
    }

    private void LoadMetaReadOnlyLocked(SqliteConnection conn)
    {
        if (!TableExistsOnConnection(conn, "meta"))
        {
            return;
        }

        var meta = new Dictionary<string, string?>(StringComparer.Ordinal);
        using (SqliteCommand cmd = conn.CreateCommand())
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

        ApplyLoadedMetaDictionary(meta, conn);
    }

    public string SandboxId { get; }

    public string DbPath { get; }

    public string SandboxName => Volatile.Read(ref _sandboxName);

    public long ProcessRevision => Volatile.Read(ref _processRevision);

    public long AnalysisRevision => Volatile.Read(ref _analysisRevision);

    public long ReportRevision => Volatile.Read(ref _reportRevision);

    public long PruneRevision => Volatile.Read(ref _pruneRevision);

    public int CurrentBootSeq => Math.Max(1, Volatile.Read(ref _currentBootSeq));

    public bool IsForensicHoldActive => Volatile.Read(ref _forensicHoldActiveFlag) != 0;

    public bool IsForensicHold => IsForensicHoldActive;

    public string? ForensicHoldReason => Volatile.Read(ref _forensicHoldReason);

    public bool HasCoverageGap => Volatile.Read(ref _hasCoverageGapFlag) != 0;

    public string? CoverageGapReason => Volatile.Read(ref _coverageGapReason);

    public LifecycleMode LifecycleMode => (LifecycleMode)Volatile.Read(ref _lifecycleModeValue);

    public bool IsArchived => Volatile.Read(ref _isArchivedFlag) != 0;

    public DateTimeOffset? ArchivedAtUtc
    {
        get
        {
            long ticks = Volatile.Read(ref _archivedAtUtcTicks);
            return ticks > 0 ? FromUtcTicks(ticks) : null;
        }
    }

    public DateTimeOffset? StartedAtUtc
    {
        get
        {
            long ticks = Volatile.Read(ref _startedAtUtcTicks);
            return ticks > 0 ? FromUtcTicks(ticks) : null;
        }
    }

    public string? TemplateName => Volatile.Read(ref _templateName);

    public string? LaunchTargetPath => Volatile.Read(ref _launchTargetPath);

    public bool LaunchTargetIsDirectory => Volatile.Read(ref _launchTargetIsDirectoryFlag) != 0;

    public bool IsMonitoringEnabledMeta => Volatile.Read(ref _isMonitoringEnabledMetaFlag) != 0;

    internal long LastGuestSequence
    {
        get
        {
            lock (_syncLock)
            {
                return _lastGuestSequence;
            }
        }
    }

    private bool IsDisposed => Volatile.Read(ref _disposedFlag) != 0;

    private long CurrentGlobalSequence => Volatile.Read(ref _globalSequence);

    private bool HasOfflineScanSnapshot => Volatile.Read(ref _hasOfflineScanFlag) != 0;

    private DateTimeOffset? LastOfflineScanUtcSnapshot
    {
        get
        {
            long ticks = Volatile.Read(ref _lastOfflineScanUtcTicks);
            return ticks > 0 ? FromUtcTicks(ticks) : null;
        }
    }

    private DateTimeOffset? LastEventUtcSnapshot
    {
        get
        {
            long ticks = Volatile.Read(ref _lastEventUtcTicks);
            return ticks > 0 ? FromUtcTicks(ticks) : null;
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
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();
            if (string.Equals(_sandboxName, trimmed, StringComparison.Ordinal))
            {
                return;
            }

            using SqliteTransaction tx = _connection.BeginTransaction();
            UpsertMetaLocked(tx, MetaKeySandboxName, trimmed);
            tx.Commit();

            Volatile.Write(ref _sandboxName, trimmed);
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

    internal const int MaxCopiedInBaselineRows = 50_000;

    internal static void DeleteActiveDatabaseFilesOnly(string dbPath)
    {
        if (string.IsNullOrWhiteSpace(dbPath))
        {
            return;
        }

        string fullPath = Path.GetFullPath(dbPath);
        SqliteDatabaseSupport.TryDeleteFileWithRetry(fullPath);
        SqliteDatabaseSupport.TryDeleteFileWithRetry(fullPath + "-wal");
        SqliteDatabaseSupport.TryDeleteFileWithRetry(fullPath + "-shm");
    }

    internal static bool HasQuarantinedDatabaseFiles(string dbPath)
    {
        if (string.IsNullOrWhiteSpace(dbPath))
        {
            return false;
        }

        string fullPath = Path.GetFullPath(dbPath);
        string? parentDir = Path.GetDirectoryName(fullPath);
        string dbFileName = Path.GetFileName(fullPath);
        if (string.IsNullOrWhiteSpace(parentDir)
            || string.IsNullOrWhiteSpace(dbFileName)
            || !Directory.Exists(parentDir))
        {
            return false;
        }

        try
        {
            return Directory.EnumerateFiles(parentDir, $"{dbFileName}.corrupt-*", SearchOption.TopDirectoryOnly).Any();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    internal static void DeleteDatabaseFiles(string dbPath)
    {
        if (string.IsNullOrWhiteSpace(dbPath))
        {
            return;
        }

        DeleteActiveDatabaseFilesOnly(dbPath);

        string fullPath = Path.GetFullPath(dbPath);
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
                        SqliteDatabaseSupport.TryDeleteFileWithRetry(sibling);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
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
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            long txGlobalSeq = _globalSequence;
            bool processRevisionDirty = false;
            int updated;
            using (SqliteTransaction tx = _connection.BeginTransaction())
            {
                updated = MarkRunningProcessesExitedLocked(
                    tx,
                    exitedAtUtc ?? DateTimeOffset.UtcNow,
                    ref txGlobalSeq,
                    ref processRevisionDirty);
                if (updated > 0)
                {
                    UpsertMetaLocked(tx, MetaKeyGlobalSequence, txGlobalSeq.ToString(CultureInfo.InvariantCulture));
                }

                tx.Commit();
            }

            if (txGlobalSeq != _globalSequence)
            {
                Volatile.Write(ref _globalSequence, txGlobalSeq);
            }

            if (processRevisionDirty)
            {
                _ = Interlocked.Increment(ref _processRevision);
            }

            return updated;
        }
    }

    public bool HasAnyRecordedTelemetry()
    {
        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            return ExecuteReadScalarLongLocked("""
                SELECT CASE
                    WHEN EXISTS(SELECT 1 FROM processes LIMIT 1)
                      OR EXISTS(SELECT 1 FROM artifacts LIMIT 1)
                      OR EXISTS(SELECT 1 FROM file_events LIMIT 1)
                      OR EXISTS(SELECT 1 FROM registry_events LIMIT 1)
                      OR EXISTS(SELECT 1 FROM network_events LIMIT 1)
                      OR EXISTS(SELECT 1 FROM api_events LIMIT 1)
                      OR EXISTS(SELECT 1 FROM security_signals LIMIT 1)
                    THEN 1 ELSE 0
                END;
                """) != 0;
        }
    }

    public void MarkArchived(TelemetryArchiveMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(metadata);

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            string effectiveName = string.IsNullOrWhiteSpace(metadata.SandboxName)
                ? _sandboxName
                : metadata.SandboxName.Trim();
            string? effectiveOwnerSid = !string.IsNullOrWhiteSpace(metadata.OwnerSid)
                ? metadata.OwnerSid.Trim()
                : _ownerSid;
            string? templateName = string.IsNullOrWhiteSpace(metadata.TemplateName)
                ? _templateName
                : metadata.TemplateName.Trim();
            string? launchTargetPath = string.IsNullOrWhiteSpace(metadata.LaunchTargetPath)
                ? _launchTargetPath
                : metadata.LaunchTargetPath.Trim();
            DateTimeOffset archivedAtUtc = metadata.ArchivedAtUtc.ToUniversalTime();
            DateTimeOffset? startedAtUtc = metadata.StartedAtUtc?.ToUniversalTime() ?? StartedAtUtc;
            bool effectiveForensicHold = metadata.IsForensicHold || IsForensicHoldActive;

            long txGlobalSeq = _globalSequence;
            bool processRevisionDirty = false;
            using (SqliteTransaction tx = _connection.BeginTransaction())
            {
                _ = MarkRunningProcessesExitedLocked(tx, archivedAtUtc, ref txGlobalSeq, ref processRevisionDirty);
                UpsertMetaLocked(tx, MetaKeySandboxName, effectiveName);
                if (!string.IsNullOrWhiteSpace(effectiveOwnerSid))
                {
                    UpsertMetaLocked(tx, MetaKeyOwnerSid, effectiveOwnerSid);
                }

                UpsertMetaLocked(tx, MetaKeyLifecycleMode, metadata.LifecycleMode.ToString());
                UpsertMetaLocked(tx, MetaKeyIsArchived, "1");
                UpsertMetaLocked(tx, MetaKeyArchivedAtUtc, FormatUtc(archivedAtUtc));
                if (startedAtUtc.HasValue)
                {
                    UpsertMetaLocked(tx, MetaKeyStartedAtUtc, FormatUtc(startedAtUtc.Value));
                }

                if (!string.IsNullOrWhiteSpace(templateName))
                {
                    UpsertMetaLocked(tx, MetaKeyTemplateName, templateName);
                }

                if (!string.IsNullOrWhiteSpace(launchTargetPath))
                {
                    UpsertMetaLocked(tx, MetaKeyLaunchTargetPath, launchTargetPath);
                }

                UpsertMetaLocked(tx, MetaKeyLaunchTargetIsDirectory, metadata.LaunchTargetIsDirectory ? "1" : "0");
                UpsertMetaLocked(tx, MetaKeyIsMonitoringEnabled, metadata.IsMonitoringEnabled ? "1" : "0");
                if (effectiveForensicHold)
                {
                    UpsertMetaLocked(tx, MetaKeyIsForensicHold, "1");
                    UpsertMetaLocked(tx, MetaKeyForensicHoldActive, "1");
                }

                UpsertMetaLocked(tx, MetaKeyGlobalSequence, txGlobalSeq.ToString(CultureInfo.InvariantCulture));
                tx.Commit();
            }

            // Publish all in-memory fields and revisions strictly after SQLite Commit.
            Volatile.Write(ref _sandboxName, effectiveName);
            _ownerSid = effectiveOwnerSid;
            Volatile.Write(ref _lifecycleModeValue, (int)metadata.LifecycleMode);
            Volatile.Write(ref _isArchivedFlag, 1);
            Volatile.Write(ref _archivedAtUtcTicks, archivedAtUtc.UtcTicks);
            if (startedAtUtc.HasValue)
            {
                Volatile.Write(ref _startedAtUtcTicks, startedAtUtc.Value.UtcTicks);
            }

            Volatile.Write(ref _templateName, templateName);
            Volatile.Write(ref _launchTargetPath, launchTargetPath);
            Volatile.Write(ref _launchTargetIsDirectoryFlag, metadata.LaunchTargetIsDirectory ? 1 : 0);
            Volatile.Write(ref _isMonitoringEnabledMetaFlag, metadata.IsMonitoringEnabled ? 1 : 0);
            if (effectiveForensicHold)
            {
                Volatile.Write(ref _forensicHoldActiveFlag, 1);
            }

            if (txGlobalSeq != _globalSequence)
            {
                Volatile.Write(ref _globalSequence, txGlobalSeq);
            }

            if (processRevisionDirty)
            {
                _ = Interlocked.Increment(ref _processRevision);
            }

            // Convert archived DB cleanly from WAL -> DELETE single-file mode while holding _syncLock -> _readLock
            // so future SqliteOpenMode.ReadOnly opens never encounter SQLITE_READONLY_RECOVERY (264) or orphan -shm files.
            lock (_readLock)
            {
                if (!IsDisposed)
                {
                    try
                    {
                        _readConnection.Close();
                        ExecuteNonQueryLocked("PRAGMA wal_checkpoint(TRUNCATE);");
                        ExecuteNonQueryLocked("PRAGMA journal_mode = DELETE;");
                    }
                    catch (SqliteException ex)
                    {
                        LogDatabaseCloseWarning(_logger, SandboxId, DbPath, ex);
                    }
                    finally
                    {
                        try
                        {
                            _readConnection.Open();
                            ConfigureReadPragmasLocked(_readConnection);
                        }
                        catch (SqliteException ex)
                        {
                            LogDatabaseCloseWarning(_logger, SandboxId, DbPath, ex);
                        }
                    }
                }
            }
        }
    }

    public void ResetGuestCursorForAgentRestart(string? newAgentInstanceId)
    {
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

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

            long txGlobalSeq = _globalSequence;
            bool processRevisionDirty = false;
            using (SqliteTransaction tx = _connection.BeginTransaction())
            {
                _ = MarkRunningProcessesExitedLocked(tx, DateTimeOffset.UtcNow, ref txGlobalSeq, ref processRevisionDirty);
                UpsertMetaLocked(tx, MetaKeyLastAgentInstanceId, normalizedAgentId);
                UpsertMetaLocked(tx, MetaKeyLastGuestSequence, "0");
                UpsertMetaLocked(tx, MetaKeyLastGuestSignalSequence, "0");
                UpsertMetaLocked(tx, MetaKeyGlobalSequence, txGlobalSeq.ToString(CultureInfo.InvariantCulture));
                tx.Commit();
            }

            _lastGuestSequence = 0;
            _lastGuestSignalSequence = 0;
            _lastAgentInstanceId = normalizedAgentId;
            if (txGlobalSeq != _globalSequence)
            {
                Volatile.Write(ref _globalSequence, txGlobalSeq);
            }

            if (processRevisionDirty)
            {
                _ = Interlocked.Increment(ref _processRevision);
            }
        }
    }

    public long PreparePollCursor(
        string? sandboxName,
        Guid runtimeVmId,
        string? agentInstanceId = null,
        string? ownerSid = null,
        bool isResumingSavedState = false)
    {
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            string normalizedAgentId = GuestControlClient.TryNormalizeAgentInstanceId(agentInstanceId, out string? safeAgentId)
                && !string.IsNullOrEmpty(safeAgentId)
                ? safeAgentId
                : string.Empty;
            string? normalizedOwnerSid = string.IsNullOrWhiteSpace(ownerSid)
                ? null
                : ownerSid.Trim();

            string nextSandboxName = _sandboxName;
            string? nextOwnerSid = _ownerSid;
            Guid nextRuntimeVmId = _lastRuntimeVmId;
            int nextBootSeq = Math.Max(1, _currentBootSeq);
            string nextBootInstanceScope = _bootInstanceScope;
            string nextAgentInstanceId = _lastAgentInstanceId;
            long nextGuestSequence = _lastGuestSequence;
            long nextGuestSignalSequence = _lastGuestSignalSequence;

            bool metaChanged = false;
            bool shouldMarkProcessesExited = false;

            if (!string.IsNullOrWhiteSpace(sandboxName)
                && !string.Equals(nextSandboxName, sandboxName.Trim(), StringComparison.Ordinal))
            {
                nextSandboxName = sandboxName.Trim();
                metaChanged = true;
            }

            if (normalizedOwnerSid is not null
                && !string.Equals(nextOwnerSid, normalizedOwnerSid, StringComparison.OrdinalIgnoreCase))
            {
                nextOwnerSid = normalizedOwnerSid;
                metaChanged = true;
            }

            if (runtimeVmId != Guid.Empty && nextRuntimeVmId != runtimeVmId)
            {
                bool hadPriorVm = nextRuntimeVmId != Guid.Empty;
                nextRuntimeVmId = runtimeVmId;
                metaChanged = true;

                if (isResumingSavedState && hadPriorVm)
                {
                    // .vmrs hibernation restore allocates a new HCS RuntimeVmId while resuming the same
                    // in-guest OS boot: preserve boot_seq, _bootInstanceScope, alive rows, and guest cursors.
                    if (string.IsNullOrEmpty(nextBootInstanceScope))
                    {
                        nextBootInstanceScope = string.Create(CultureInfo.InvariantCulture, $"b:{nextBootSeq}");
                    }

                    if (!string.IsNullOrEmpty(normalizedAgentId))
                    {
                        if (string.IsNullOrEmpty(nextAgentInstanceId))
                        {
                            nextAgentInstanceId = normalizedAgentId;
                        }
                        else if (!string.Equals(nextAgentInstanceId, normalizedAgentId, StringComparison.Ordinal))
                        {
                            nextAgentInstanceId = normalizedAgentId;
                            nextGuestSequence = 0;
                            nextGuestSignalSequence = 0;
                            shouldMarkProcessesExited = true;
                        }
                    }
                }
                else
                {
                    // Fresh VM boot restarts GuestAgent's in-memory sequence counter at 0 and starts a new boot session.
                    nextBootSeq = hadPriorVm ? nextBootSeq + 1 : nextBootSeq;
                    nextBootInstanceScope = string.Create(CultureInfo.InvariantCulture, $"b:{nextBootSeq}");
                    nextGuestSequence = 0;
                    nextGuestSignalSequence = 0;
                    nextAgentInstanceId = normalizedAgentId;
                    shouldMarkProcessesExited = true;
                }
            }
            else if (!string.IsNullOrEmpty(normalizedAgentId)
                && !string.Equals(nextAgentInstanceId, normalizedAgentId, StringComparison.Ordinal))
            {
                bool hadPreviousAgent = !string.IsNullOrEmpty(nextAgentInstanceId);
                nextAgentInstanceId = normalizedAgentId;
                if (hadPreviousAgent)
                {
                    // GuestAgent restarted inside the same VM and lost prior in-memory ETW state.
                    nextGuestSequence = 0;
                    nextGuestSignalSequence = 0;
                    shouldMarkProcessesExited = true;
                }

                metaChanged = true;
            }

            if (metaChanged)
            {
                long txGlobalSeq = _globalSequence;
                bool processRevisionDirty = false;
                using (SqliteTransaction tx = _connection.BeginTransaction())
                {
                    if (shouldMarkProcessesExited)
                    {
                        _ = MarkRunningProcessesExitedLocked(tx, DateTimeOffset.UtcNow, ref txGlobalSeq, ref processRevisionDirty);
                    }

                    UpsertMetaLocked(tx, MetaKeySandboxName, nextSandboxName);
                    UpsertMetaLocked(tx, MetaKeyLastRuntimeVmId, nextRuntimeVmId.ToString("D"));
                    UpsertMetaLocked(tx, MetaKeyCurrentBootSeq, nextBootSeq.ToString(CultureInfo.InvariantCulture));
                    UpsertMetaLocked(tx, MetaKeyBootInstanceScope, nextBootInstanceScope);
                    UpsertMetaLocked(tx, MetaKeyLastAgentInstanceId, nextAgentInstanceId);
                    UpsertMetaLocked(tx, MetaKeyLastGuestSequence, nextGuestSequence.ToString(CultureInfo.InvariantCulture));
                    UpsertMetaLocked(tx, MetaKeyLastGuestSignalSequence, nextGuestSignalSequence.ToString(CultureInfo.InvariantCulture));
                    UpsertMetaLocked(tx, MetaKeyGlobalSequence, txGlobalSeq.ToString(CultureInfo.InvariantCulture));
                    if (!string.IsNullOrWhiteSpace(nextOwnerSid))
                    {
                        UpsertMetaLocked(tx, MetaKeyOwnerSid, nextOwnerSid);
                    }

                    tx.Commit();
                }

                Volatile.Write(ref _sandboxName, nextSandboxName);
                _ownerSid = nextOwnerSid;
                _lastRuntimeVmId = nextRuntimeVmId;
                Volatile.Write(ref _currentBootSeq, nextBootSeq);
                _bootInstanceScope = nextBootInstanceScope;
                _lastAgentInstanceId = nextAgentInstanceId;
                _lastGuestSequence = nextGuestSequence;
                _lastGuestSignalSequence = nextGuestSignalSequence;
                if (txGlobalSeq != _globalSequence)
                {
                    Volatile.Write(ref _globalSequence, txGlobalSeq);
                }

                if (processRevisionDirty)
                {
                    _ = Interlocked.Increment(ref _processRevision);
                }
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
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            string nowUtc = FormatUtc(DateTimeOffset.UtcNow);
            string? nextOwnerSid = _ownerSid;
            bool ownerSidChanged = false;
            if (!string.IsNullOrWhiteSpace(ownerSid)
                && !string.Equals(nextOwnerSid, ownerSid.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                nextOwnerSid = ownerSid.Trim();
                ownerSidChanged = true;
            }

            using (SqliteTransaction tx = _connection.BeginTransaction())
            {
                if (ownerSidChanged)
                {
                    UpsertMetaLocked(tx, MetaKeyOwnerSid, nextOwnerSid);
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

            if (ownerSidChanged)
            {
                _ownerSid = nextOwnerSid;
            }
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

    private int DeleteOldestCopiedInFilesFractionLocked(SqliteTransaction tx, double pruneFraction = QuotaPruneFraction)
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

        long dropCount = Math.Max(1L, (long)Math.Ceiling(count * pruneFraction));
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
        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            var map = new Dictionary<string, CopiedInBaselineEntry>(StringComparer.OrdinalIgnoreCase);
            using SqliteCommand cmd = _readConnection.CreateCommand();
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

    public PersistentTelemetryWatchSeed GetPersistentWatchlistSeed()
    {
        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            var watchPaths = new List<string>();
            var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var watchServices = new List<string>();
            var seenServices = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var watchTasks = new List<string>();
            var seenTasks = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var deletedKeyPrefixes = new List<string>();
            var seenOrDeletedValues = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var deletedServices = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var deletedTasks = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // 1. Prioritize high-signal persistence registry entries (Run/RunOnce/Winlogon/IFEO/Services/Tasks)
            //    BEFORE general dropped artifacts so bulk app installs never starve persistence targets.
            using (SqliteCommand regCmd = _readConnection.CreateCommand())
            {
                regCmd.CommandText = """
                    SELECT action, key_path, value_name, value_data
                    FROM registry_events
                    WHERE is_persistence = 1
                    ORDER BY sequence DESC
                    LIMIT 1024;
                    """;

                using SqliteDataReader reader = regCmd.ExecuteReader();
                while (reader.Read())
                {
                    string action = reader.IsDBNull(0) ? string.Empty : reader.GetString(0).Trim();
                    string rawKeyPath = reader.IsDBNull(1) ? string.Empty : reader.GetString(1);
                    string? valueName = reader.IsDBNull(2) ? null : reader.GetString(2);
                    string? valueData = reader.IsDBNull(3) ? null : reader.GetString(3);

                    if (string.IsNullOrWhiteSpace(rawKeyPath))
                    {
                        continue;
                    }

                    string keyPath = rawKeyPath.Trim().TrimEnd('\\');
                    if (keyPath.Length == 0 || IsUnderDeletedRegistryKey(keyPath, deletedKeyPrefixes))
                    {
                        continue;
                    }

                    if (string.Equals(action, "DeleteKey", StringComparison.OrdinalIgnoreCase))
                    {
                        deletedKeyPrefixes.Add(keyPath);
                        if (TryExtractScmServiceNameFromRegistryKey(keyPath, out string delSvc, out bool isDelSvcRoot)
                            && isDelSvcRoot)
                        {
                            _ = deletedServices.Add(delSvc);
                        }
                        else if (TryExtractScheduledTaskNameFromRegistryKey(keyPath, out string delTask))
                        {
                            _ = deletedTasks.Add(delTask);
                        }

                        continue;
                    }

                    string valueSlotKey = string.Concat(keyPath, "\0", valueName ?? string.Empty);
                    if (string.Equals(action, "DeleteValue", StringComparison.OrdinalIgnoreCase))
                    {
                        _ = seenOrDeletedValues.Add(valueSlotKey);
                        continue;
                    }

                    if (string.Equals(action, "SetValue", StringComparison.OrdinalIgnoreCase)
                        && !seenOrDeletedValues.Add(valueSlotKey))
                    {
                        // Superseded by a newer SetValue or deleted by a newer DeleteValue.
                        continue;
                    }

                    if (TryExtractScmServiceNameFromRegistryKey(keyPath, out string serviceName, out _))
                    {
                        bool isServiceDefinitionWrite =
                            string.Equals(action, "CreateKey", StringComparison.OrdinalIgnoreCase)
                            || (!string.IsNullOrWhiteSpace(valueName) && s_serviceDefinitionValueNames.Contains(valueName.Trim()));

                        if (isServiceDefinitionWrite
                            && !deletedServices.Contains(serviceName)
                            && watchServices.Count < MaxPersistentWatchServices
                            && seenServices.Add(serviceName))
                        {
                            watchServices.Add(serviceName);
                        }

                        if (!deletedServices.Contains(serviceName)
                            && (string.Equals(valueName, "ImagePath", StringComparison.OrdinalIgnoreCase)
                                || string.Equals(valueName, "ServiceDll", StringComparison.OrdinalIgnoreCase))
                            && !string.IsNullOrWhiteSpace(valueData)
                            && watchPaths.Count < MaxPersistentWatchPaths)
                        {
                            ExtractConcreteTargetPathsFromCommandData(valueData, watchPaths, seenPaths, MaxPersistentWatchPaths);
                        }

                        continue;
                    }

                    if (TryExtractScheduledTaskNameFromRegistryKey(keyPath, out string regTaskName))
                    {
                        if (!deletedTasks.Contains(regTaskName)
                            && watchTasks.Count < MaxPersistentWatchTasks
                            && !regTaskName.StartsWith(@"Microsoft\Windows\", StringComparison.OrdinalIgnoreCase)
                            && seenTasks.Add(regTaskName))
                        {
                            watchTasks.Add(regTaskName);
                        }

                        continue;
                    }

                    if (!string.IsNullOrWhiteSpace(valueData) && watchPaths.Count < MaxPersistentWatchPaths)
                    {
                        ExtractConcreteTargetPathsFromCommandData(valueData, watchPaths, seenPaths, MaxPersistentWatchPaths);
                    }
                }
            }

            // 2. Fill remaining watch slots with dropped/modified runnable artifacts and Task XML files.
            using (SqliteCommand artifactCmd = _readConnection.CreateCommand())
            {
                artifactCmd.CommandText = """
                    SELECT normalized_path
                    FROM artifacts
                    WHERE is_host_verified = 0
                      AND initial_action <> 'MemoryCapture'
                    ORDER BY latest_sequence DESC
                    LIMIT 1024;
                    """;

                using SqliteDataReader reader = artifactCmd.ExecuteReader();
                while (reader.Read())
                {
                    if (reader.IsDBNull(0))
                    {
                        continue;
                    }

                    string rawPath = reader.GetString(0);
                    if (!TryNormalizeConcreteDrivePath(rawPath, out string normalized))
                    {
                        continue;
                    }

                    if (TryExtractScheduledTaskNameFromFilePath(normalized, out string taskName))
                    {
                        if (!deletedTasks.Contains(taskName)
                            && watchTasks.Count < MaxPersistentWatchTasks
                            && !taskName.StartsWith(@"Microsoft\Windows\", StringComparison.OrdinalIgnoreCase)
                            && seenTasks.Add(taskName))
                        {
                            watchTasks.Add(taskName);
                        }

                        continue;
                    }

                    if (watchPaths.Count >= MaxPersistentWatchPaths)
                    {
                        continue;
                    }

                    if (IsPersistentWatchArtifactCandidate(normalized) && seenPaths.Add(normalized))
                    {
                        watchPaths.Add(normalized);
                    }
                }
            }

            return new PersistentTelemetryWatchSeed(
                WatchLaunchPaths: watchPaths,
                WatchServiceNames: watchServices,
                WatchScheduledTaskNames: watchTasks);
        }
    }

    private static bool IsUnderDeletedRegistryKey(string normalizedKeyPath, List<string> deletedKeyPrefixes)
    {
        for (int i = 0; i < deletedKeyPrefixes.Count; i++)
        {
            string deleted = deletedKeyPrefixes[i];
            if (normalizedKeyPath.Equals(deleted, StringComparison.OrdinalIgnoreCase)
                || (normalizedKeyPath.Length > deleted.Length
                    && normalizedKeyPath.StartsWith(deleted, StringComparison.OrdinalIgnoreCase)
                    && normalizedKeyPath[deleted.Length] == '\\'))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsPersistentWatchArtifactCandidate(string normalizedPath)
    {
        for (int i = 0; i < s_ignoredPersistentArtifactPathFragments.Length; i++)
        {
            if (normalizedPath.Contains(s_ignoredPersistentArtifactPathFragments[i], StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        string fileName = Path.GetFileName(normalizedPath);
        if (string.IsNullOrWhiteSpace(fileName)
            || string.Equals(fileName, "desktop.ini", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (IsGenericWindowsHostBinaryPath(normalizedPath, fileName))
        {
            return false;
        }

        if (normalizedPath.Contains(@"\Start Menu\Programs\Startup\", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string extension = Path.GetExtension(fileName);
        return !string.IsNullOrEmpty(extension) && s_persistentWatchArtifactExtensions.Contains(extension);
    }

    private static bool IsGenericWindowsHostBinaryPath(string normalizedPath, string fileName)
    {
        if (string.Equals(fileName, "explorer.exe", StringComparison.OrdinalIgnoreCase)
            || string.Equals(fileName, "svchost.exe", StringComparison.OrdinalIgnoreCase)
            || string.Equals(fileName, "conhost.exe", StringComparison.OrdinalIgnoreCase)
            || string.Equals(fileName, "dllhost.exe", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return s_genericWindowsHostExecutables.Contains(fileName)
            && normalizedPath.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryExtractScheduledTaskNameFromFilePath(string normalizedPath, out string taskName)
    {
        const string Marker = @"\Windows\System32\Tasks\";
        int idx = normalizedPath.IndexOf(Marker, StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
        {
            taskName = string.Empty;
            return false;
        }

        taskName = normalizedPath[(idx + Marker.Length)..].Trim().Replace('/', '\\').TrimStart('\\');
        return !string.IsNullOrWhiteSpace(taskName);
    }

    private static bool TryExtractScmServiceNameFromRegistryKey(
        string keyPath,
        out string serviceName,
        out bool isServiceRootKey)
    {
        serviceName = string.Empty;
        isServiceRootKey = false;

        // Strictly scope to SCM service trees: \SYSTEM\CurrentControlSet\Services\<svc>
        // or \SYSTEM\ControlSetNNN\Services\<svc> (optionally \Parameters).
        const string SystemMarker = @"\SYSTEM\";
        int sysIdx = keyPath.IndexOf(SystemMarker, StringComparison.OrdinalIgnoreCase);
        if (sysIdx < 0)
        {
            return false;
        }

        ReadOnlySpan<char> afterSystem = keyPath.AsSpan(sysIdx + SystemMarker.Length);
        ReadOnlySpan<char> afterControlSet;
        if (afterSystem.StartsWith(@"CurrentControlSet\Services\".AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            afterControlSet = afterSystem[@"CurrentControlSet\Services\".Length..];
        }
        else if (afterSystem.StartsWith("ControlSet".AsSpan(), StringComparison.OrdinalIgnoreCase)
            && afterSystem.Length > "ControlSet000\\Services\\".Length
            && char.IsAsciiDigit(afterSystem[10])
            && char.IsAsciiDigit(afterSystem[11])
            && char.IsAsciiDigit(afterSystem[12])
            && afterSystem[13..].StartsWith(@"\Services\".AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            afterControlSet = afterSystem[("ControlSet000\\Services\\".Length)..];
        }
        else
        {
            return false;
        }

        int slash = afterControlSet.IndexOf('\\');
        ReadOnlySpan<char> candidateSpan = slash >= 0 ? afterControlSet[..slash] : afterControlSet;
        ReadOnlySpan<char> subkeyRemainder = slash >= 0 ? afterControlSet[(slash + 1)..] : ReadOnlySpan<char>.Empty;

        // Ignore unrelated deep subkeys (such as FirewallPolicy\FirewallRules or EventLog\Application\MyApp).
        if (!subkeyRemainder.IsEmpty && !subkeyRemainder.Equals("Parameters".AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string candidate = candidateSpan.Trim().ToString();
        if (string.IsNullOrWhiteSpace(candidate)
            || string.Equals(candidate, "Parameters", StringComparison.OrdinalIgnoreCase)
            || string.Equals(candidate, "Security", StringComparison.OrdinalIgnoreCase)
            || string.Equals(candidate, "Enum", StringComparison.OrdinalIgnoreCase)
            || s_ignoredBuiltInServiceContainers.Contains(candidate))
        {
            return false;
        }

        serviceName = candidate;
        isServiceRootKey = subkeyRemainder.IsEmpty;
        return true;
    }

    private static bool TryExtractScheduledTaskNameFromRegistryKey(string keyPath, out string taskName)
    {
        const string Marker = @"\Schedule\TaskCache\Tree\";
        int idx = keyPath.IndexOf(Marker, StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
        {
            taskName = string.Empty;
            return false;
        }

        taskName = keyPath[(idx + Marker.Length)..].Trim().Trim('"').Replace('/', '\\').TrimStart('\\');
        return !string.IsNullOrWhiteSpace(taskName);
    }

    private static void ExtractConcreteTargetPathsFromCommandData(
        string valueData,
        List<string> results,
        HashSet<string> seen,
        int maxCount)
    {
        if (string.IsNullOrWhiteSpace(valueData) || results.Count >= maxCount)
        {
            return;
        }

        string expanded = valueData
            .Replace("%SystemRoot%", @"C:\Windows", StringComparison.OrdinalIgnoreCase)
            .Replace("%WinDir%", @"C:\Windows", StringComparison.OrdinalIgnoreCase);

        int index = 0;
        while (index < expanded.Length && results.Count < maxCount)
        {
            // Look for drive-rooted paths (`X:\...`).
            if (index + 3 < expanded.Length
                && char.IsAsciiLetter(expanded[index])
                && expanded[index + 1] == ':'
                && expanded[index + 2] is '\\' or '/')
            {
                char quoteChar = index > 0 && expanded[index - 1] is '"' or '\''
                    ? expanded[index - 1]
                    : '\0';
                int end = index + 3;
                if (quoteChar != '\0')
                {
                    while (end < expanded.Length && expanded[end] != quoteChar)
                    {
                        end++;
                    }
                }
                else
                {
                    // Allow spaces inside unquoted paths when terminated by a known extension or delimiter;
                    // stop at illegal path characters (including ':') so extensionless host binaries like
                    // `C:\Windows\System32\cmd /c C:\Payload\run.bat` never swallow the subsequent target path.
                    int lastExtensionEnd = -1;
                    int scan = end;
                    while (scan < expanded.Length
                        && expanded[scan] is not (',' or ';' or '"' or '\'' or '|' or '&' or '<' or '>' or ':' or '*' or '?'))
                    {
                        if (expanded[scan] == '.')
                        {
                            int extEnd = scan + 1;
                            while (extEnd < expanded.Length && char.IsAsciiLetterOrDigit(expanded[extEnd]))
                            {
                                extEnd++;
                            }

                            if (extEnd > scan + 1
                                && (extEnd == expanded.Length
                                    || char.IsWhiteSpace(expanded[extEnd])
                                    || expanded[extEnd] is ',' or ';' or '"' or '\'' or ')'))
                            {
                                string ext = expanded[scan..extEnd];
                                if (s_persistentWatchRegistryTargetExtensions.Contains(ext))
                                {
                                    lastExtensionEnd = extEnd;
                                    break;
                                }
                            }
                        }

                        scan++;
                    }

                    if (lastExtensionEnd > index)
                    {
                        end = lastExtensionEnd;
                    }
                    else
                    {
                        while (end < expanded.Length
                            && !char.IsWhiteSpace(expanded[end])
                            && expanded[end] is not (',' or ';' or '"' or '\'' or ':'))
                        {
                            end++;
                        }
                    }
                }

                string rawCandidate = expanded[index..end].Trim().TrimEnd(',', ';', ')');
                if (rawCandidate.IndexOf(':', 2) < 0
                    && TryNormalizeConcreteDrivePath(rawCandidate, out string normalized))
                {
                    string fileName = Path.GetFileName(normalized);
                    string ext = Path.GetExtension(fileName);
                    if (!string.IsNullOrEmpty(ext)
                        && s_persistentWatchRegistryTargetExtensions.Contains(ext)
                        && !IsGenericWindowsHostBinaryPath(normalized, fileName)
                        && seen.Add(normalized))
                    {
                        results.Add(normalized);
                    }
                }

                index = Math.Max(end, index + 1);
                continue;
            }

            index++;
        }
    }

    public long GetMaxGuestNetworkSequence()
    {
        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            using SqliteCommand cmd = _readConnection.CreateCommand();
            cmd.CommandText = "SELECT COALESCE(MAX(sequence), 0) FROM network_events WHERE source = 0;";
            object? scalar = cmd.ExecuteScalar();
            return scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }
    }

    public long CountGuestNetworkEventsAfterSequence(long afterSequence)
    {
        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            using SqliteCommand cmd = _readConnection.CreateCommand();
            cmd.CommandText = "SELECT COUNT(1) FROM network_events WHERE source = 0 AND sequence > @afterSeq;";
            cmd.Parameters.AddWithValue("@afterSeq", afterSequence);
            object? scalar = cmd.ExecuteScalar();
            return scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }
    }

    public long GetMaxHealthMetricId()
    {
        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            using SqliteCommand cmd = _readConnection.CreateCommand();
            cmd.CommandText = "SELECT COALESCE(MAX(id), 0) FROM telemetry_health_metrics;";
            object? scalar = cmd.ExecuteScalar();
            return scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }
    }

    public long GetLatestGuestKernelNetworkObservedCount(long afterHealthMetricId = 0)
    {
        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            using SqliteCommand cmd = _readConnection.CreateCommand();
            cmd.CommandText = """
                SELECT detail
                FROM telemetry_health_metrics
                WHERE id > @afterId AND detail IS NOT NULL
                ORDER BY id DESC
                LIMIT 12;
                """;
            cmd.Parameters.AddWithValue("@afterId", afterHealthMetricId);
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                if (!reader.IsDBNull(0)
                    && TryParseHealthMetricLongField(reader.GetString(0), "NetObs=", out long observed))
                {
                    return observed;
                }
            }

            return 0L;
        }
    }

    internal static bool TryParseHealthMetricLongField(string detail, string token, out long value)
    {
        value = 0L;
        if (string.IsNullOrEmpty(detail))
        {
            return false;
        }

        int idx = detail.IndexOf(token, StringComparison.Ordinal);
        if (idx < 0)
        {
            return false;
        }

        int start = idx + token.Length;
        int end = start;
        while (end < detail.Length && char.IsAsciiDigit(detail[end]))
        {
            end++;
        }

        return end > start
            && long.TryParse(detail.AsSpan(start, end - start), NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
    }

    public int CountUnreportedOfflineFiles(IReadOnlyList<TelemetryFileEvent> offlineFiles)
    {
        ArgumentNullException.ThrowIfNull(offlineFiles);
        if (offlineFiles.Count == 0)
        {
            return 0;
        }

        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            var reportedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using (SqliteCommand cmd = _readConnection.CreateCommand())
            {
                cmd.CommandText = "SELECT normalized_path FROM artifacts WHERE is_from_disk_scan = 0;";
                using SqliteDataReader reader = cmd.ExecuteReader();
                while (reader.Read())
                {
                    if (!reader.IsDBNull(0))
                    {
                        reportedPaths.Add(reader.GetString(0));
                    }
                }
            }

            int unreported = 0;
            for (int i = 0; i < offlineFiles.Count; i++)
            {
                string candidatePath = TryNormalizeConcreteDrivePath(offlineFiles[i].Path, out string normalized)
                    ? normalized
                    : offlineFiles[i].Path;
                if (!reportedPaths.Contains(candidatePath))
                {
                    unreported++;
                }
            }

            return unreported;
        }
    }

    internal int CountUnreportedOfflineRegistryPersistence(IReadOnlyList<OfflineRegistryDiffEntry> offlineEntries)
    {
        ArgumentNullException.ThrowIfNull(offlineEntries);
        if (offlineEntries.Count == 0)
        {
            return 0;
        }

        lock (_readLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            var reportedKeyValues = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var reportedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using (SqliteCommand cmd = _readConnection.CreateCommand())
            {
                cmd.CommandText = "SELECT key_path, value_name FROM registry_events WHERE source != @diskDiff;";
                cmd.Parameters.AddWithValue("@diskDiff", (int)TelemetrySource.DiskDiff);
                using SqliteDataReader reader = cmd.ExecuteReader();
                while (reader.Read())
                {
                    if (reader.IsDBNull(0))
                    {
                        continue;
                    }

                    string canonicalKey = NormalizeRegistryKeyForOfflineComparison(reader.GetString(0));
                    if (canonicalKey.Length == 0)
                    {
                        continue;
                    }

                    reportedKeys.Add(canonicalKey);
                    string valName = reader.IsDBNull(1) ? string.Empty : reader.GetString(1).Trim();
                    reportedKeyValues.Add(string.Concat(canonicalKey, "\0", valName));
                }
            }

            int unreported = 0;
            for (int i = 0; i < offlineEntries.Count; i++)
            {
                OfflineRegistryDiffEntry entry = offlineEntries[i];
                string canonicalKey = NormalizeRegistryKeyForOfflineComparison(entry.KeyPath);
                if (canonicalKey.Length == 0)
                {
                    continue;
                }

                string valName = string.IsNullOrWhiteSpace(entry.ValueName) ? string.Empty : entry.ValueName.Trim();
                bool matched = valName.Length > 0
                    ? reportedKeyValues.Contains(string.Concat(canonicalKey, "\0", valName))
                        || reportedKeyValues.Contains(string.Concat(canonicalKey, "\0"))
                    : reportedKeys.Contains(canonicalKey);

                if (!matched)
                {
                    unreported++;
                }
            }

            return unreported;
        }
    }

    private static string NormalizeRegistryKeyForOfflineComparison(string? rawKeyPath)
    {
        if (string.IsNullOrWhiteSpace(rawKeyPath))
        {
            return string.Empty;
        }

        string s = rawKeyPath.Trim().Replace('/', '\\').Trim('\\');
        if (s.StartsWith(@"REGISTRY\MACHINE\", StringComparison.OrdinalIgnoreCase))
        {
            s = string.Concat(@"HKLM\", s[@"REGISTRY\MACHINE\".Length..]);
        }
        else if (s.StartsWith(@"HKEY_LOCAL_MACHINE\", StringComparison.OrdinalIgnoreCase))
        {
            s = string.Concat(@"HKLM\", s[@"HKEY_LOCAL_MACHINE\".Length..]);
        }
        else if (s.StartsWith(@"REGISTRY\USER\", StringComparison.OrdinalIgnoreCase))
        {
            string rest = s[@"REGISTRY\USER\".Length..];
            int slash = rest.IndexOf('\\');
            s = slash >= 0 ? string.Concat(@"HKCU\", rest[(slash + 1)..]) : "HKCU";
        }
        else if (s.StartsWith(@"HKEY_USERS\", StringComparison.OrdinalIgnoreCase))
        {
            string rest = s[@"HKEY_USERS\".Length..];
            int slash = rest.IndexOf('\\');
            s = slash >= 0 ? string.Concat(@"HKCU\", rest[(slash + 1)..]) : "HKCU";
        }
        else if (s.StartsWith(@"HKU\", StringComparison.OrdinalIgnoreCase))
        {
            string rest = s[@"HKU\".Length..];
            int slash = rest.IndexOf('\\');
            s = slash >= 0 ? string.Concat(@"HKCU\", rest[(slash + 1)..]) : "HKCU";
        }
        else if (s.StartsWith(@"HKEY_CURRENT_USER\", StringComparison.OrdinalIgnoreCase))
        {
            s = string.Concat(@"HKCU\", s[@"HKEY_CURRENT_USER\".Length..]);
        }

        const string controlSetPrefix = @"HKLM\SYSTEM\ControlSet";
        if (s.StartsWith(controlSetPrefix, StringComparison.OrdinalIgnoreCase)
            && s.Length > controlSetPrefix.Length + 4
            && char.IsAsciiDigit(s[controlSetPrefix.Length])
            && char.IsAsciiDigit(s[controlSetPrefix.Length + 1])
            && char.IsAsciiDigit(s[controlSetPrefix.Length + 2])
            && s[controlSetPrefix.Length + 3] == '\\')
        {
            s = string.Concat(@"HKLM\SYSTEM\CurrentControlSet\", s[(controlSetPrefix.Length + 4)..]);
        }

        return s;
    }

    public void InsertHostNetworkEvent(
        TelemetryNetworkEvent ev,
        long maxStorageBytes = DefaultMaxStorageBytes)
    {
        ArgumentNullException.ThrowIfNull(ev);

        long estimatedBytes = 0;
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            long txGlobalSeq = _globalSequence + 1;
            long txLastEventTicks = _lastEventUtcTicks;
            using (SqliteTransaction tx = _connection.BeginTransaction())
            {
                InsertNetworkEventRowLocked(tx, ev, txGlobalSeq, TelemetrySource.HostNetwork, ref estimatedBytes);
                ProjectNetworkEventToUnifiedLocked(
                    tx,
                    txGlobalSeq,
                    ev.TimestampUtc,
                    TruncateNonNull(ev.Protocol, MaxCreationMethodChars),
                    TruncateNonNull(ev.RemoteEndpoint, MaxImageNameChars),
                    TruncateNullable(ev.DomainName, MaxImageNameChars),
                    ev.RemotePort,
                    TruncateNullable(ev.ProcessName, MaxImageNameChars),
                    ev.ProcessId,
                    ev.ProcessStartKey,
                    ev.IsBlocked,
                    ev.BytesSent,
                    TelemetrySource.HostNetwork);
                IncrementTimelineDensityLocked(tx, ev.TimestampUtc, networkDelta: 1, severity: ev.IsBlocked ? 2 : 0);
                IncrementCounterLocked(tx, CounterMetricNetwork, 1);
                if (ev.IsBlocked)
                {
                    IncrementCounterLocked(tx, CounterMetricBlockedNet, 1);
                }

                UpdateLastEventUtcIfNewerLocked(tx, ev.TimestampUtc.UtcTicks, ref txLastEventTicks);
                UpsertMetaLocked(tx, MetaKeyGlobalSequence, txGlobalSeq.ToString(CultureInfo.InvariantCulture));
                tx.Commit();
            }

            if (txLastEventTicks > _lastEventUtcTicks)
            {
                Volatile.Write(ref _lastEventUtcTicks, txLastEventTicks);
            }

            Volatile.Write(ref _globalSequence, txGlobalSeq);

            _insertsSinceQuotaCheck++;
            _bytesSinceQuotaCheck += estimatedBytes;
            EnforceRollingQuotaIfDueLocked(maxStorageBytes);
        }
    }

    public void InsertHostSecuritySignal(TelemetrySecuritySignal signal)
    {
        ArgumentNullException.ThrowIfNull(signal);

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            long txGlobalSeq = _globalSequence + 1;
            long txLastEventTicks = _lastEventUtcTicks;
            using (SqliteTransaction tx = _connection.BeginTransaction())
            {
                InsertSecuritySignalRowLocked(
                    tx,
                    signal,
                    txGlobalSeq,
                    TelemetryTrustLevel.HostVerified,
                    TelemetrySource.HostAudit);
                IncrementTimelineDensityLocked(
                    tx,
                    signal.TimestampUtc,
                    signalDelta: 1,
                    severity: Enum.IsDefined(signal.Severity) ? (int)signal.Severity : 0);
                TrimSecuritySignalsToCapLocked(tx);
                UpdateLastEventUtcIfNewerLocked(tx, signal.TimestampUtc.UtcTicks, ref txLastEventTicks);
                UpsertMetaLocked(tx, MetaKeyGlobalSequence, txGlobalSeq.ToString(CultureInfo.InvariantCulture));
                tx.Commit();
            }

            if (txLastEventTicks > _lastEventUtcTicks)
            {
                Volatile.Write(ref _lastEventUtcTicks, txLastEventTicks);
            }

            Volatile.Write(ref _globalSequence, txGlobalSeq);
        }
    }

    public void InsertHostMemoryCaptureEvent(
        TelemetryFileEvent ev,
        long maxStorageBytes = DefaultMaxStorageBytes)
    {
        ArgumentNullException.ThrowIfNull(ev);

        long estimatedBytes = 0;
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            long txGlobalSeq = _globalSequence + 1;
            long txLastEventTicks = _lastEventUtcTicks;
            using (SqliteTransaction tx = _connection.BeginTransaction())
            {
                string action = TruncateNonNull(ev.Action, MaxCreationMethodChars);
                string path = TruncateNonNull(ev.Path, MaxPathChars);
                string? procName = TruncateNullable(ev.ProcessName, MaxImageNameChars);
                string? sha256 = TruncateNullable(ev.Sha256, MaxCreationMethodChars);
                string? oldPath = TruncateNullable(ev.OldPath, MaxPathChars);

                SqliteCommand cmd = _insertFileEventCmd!;
                cmd.Transaction = tx;
                try
                {
                    cmd.Parameters[0].Value = txGlobalSeq;
                    cmd.Parameters[1].Value = FormatUtc(ev.TimestampUtc);
                    cmd.Parameters[2].Value = action;
                    cmd.Parameters[3].Value = path;
                    cmd.Parameters[4].Value = ToDbValue(procName);
                    cmd.Parameters[5].Value = ev.ProcessId;
                    cmd.Parameters[6].Value = ev.SizeBytes;
                    cmd.Parameters[7].Value = ToDbValue(sha256);
                    cmd.Parameters[8].Value = ev.CanExtract ? 1 : 0;
                    cmd.Parameters[9].Value = (int)ev.Source;
                    cmd.Parameters[10].Value = ToDbValue(oldPath);
                    cmd.Parameters[11].Value = unchecked((long)ev.ProcessStartKey);
                    cmd.ExecuteNonQuery();
                }
                finally
                {
                    cmd.Transaction = null;
                }

                ProjectFileEventToUnifiedLocked(
                    tx,
                    txGlobalSeq,
                    ev.TimestampUtc,
                    action,
                    path,
                    oldPath,
                    procName,
                    ev.ProcessId,
                    ev.ProcessStartKey,
                    ev.SizeBytes,
                    sha256,
                    ev.CanExtract,
                    ev.Source);
                IncrementTimelineDensityLocked(tx, ev.TimestampUtc, fileDelta: 1);
                IncrementCounterLocked(tx, CounterMetricFiles, 1);

                Dictionary<string, CoalescedArtifactMutation>? artifactMutations = null;
                CoalesceLiveArtifactMutation(
                    ref artifactMutations,
                    action,
                    path,
                    ev.TimestampUtc,
                    ev.SizeBytes,
                    sha256,
                    procName,
                    ev.ProcessId,
                    ev.CanExtract,
                    ev.Source,
                    txGlobalSeq,
                    isHostVerified: true);
                if (artifactMutations is { Count: > 0 })
                {
                    FlushCoalescedArtifactMutationsLocked(tx, artifactMutations);
                }

                UpdateLastEventUtcIfNewerLocked(tx, ev.TimestampUtc.UtcTicks, ref txLastEventTicks);
                UpsertMetaLocked(tx, MetaKeyGlobalSequence, txGlobalSeq.ToString(CultureInfo.InvariantCulture));
                tx.Commit();
                estimatedBytes = 128L + action.Length + path.Length + (procName?.Length ?? 0) + (sha256?.Length ?? 0) + (oldPath?.Length ?? 0);
            }

            if (txLastEventTicks > _lastEventUtcTicks)
            {
                Volatile.Write(ref _lastEventUtcTicks, txLastEventTicks);
            }

            Volatile.Write(ref _globalSequence, txGlobalSeq);

            _insertsSinceQuotaCheck++;
            _bytesSinceQuotaCheck += estimatedBytes;
            EnforceRollingQuotaIfDueLocked(maxStorageBytes);
        }
    }

    public void MergeGuestBatch(
        string? sandboxName,
        GuestTelemetryBatch batch,
        Guid? runtimeVmId = null,
        long maxStorageBytes = DefaultMaxStorageBytes,
        string? ownerSid = null,
        bool isResumingSavedState = false)
    {
        ArgumentNullException.ThrowIfNull(batch);

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            string nextSandboxName = _sandboxName;
            string? nextOwnerSid = _ownerSid;
            Guid nextRuntimeVmId = _lastRuntimeVmId;
            int nextBootSeq = Math.Max(1, _currentBootSeq);
            string nextBootInstanceScope = _bootInstanceScope;
            string nextAgentInstanceId = _lastAgentInstanceId;
            long baseGuestSequence = _lastGuestSequence;
            long baseSignalSequence = _lastGuestSignalSequence;

            bool metaChanged = false;
            if (!string.IsNullOrWhiteSpace(sandboxName))
            {
                string trimmedName = sandboxName.Trim();
                if (!string.Equals(nextSandboxName, trimmedName, StringComparison.Ordinal))
                {
                    nextSandboxName = trimmedName;
                    metaChanged = true;
                }
            }

            if (!string.IsNullOrWhiteSpace(ownerSid))
            {
                string trimmedOwnerSid = ownerSid.Trim();
                if (!string.Equals(nextOwnerSid, trimmedOwnerSid, StringComparison.Ordinal))
                {
                    nextOwnerSid = trimmedOwnerSid;
                    metaChanged = true;
                }
            }

            string normalizedBatchAgentId = GuestControlClient.TryNormalizeAgentInstanceId(batch.AgentInstanceId, out string? safeBatchAgentId)
                && !string.IsNullOrEmpty(safeBatchAgentId)
                ? safeBatchAgentId
                : string.Empty;

            bool shouldMarkProcessesExited = false;
            if (runtimeVmId.HasValue && runtimeVmId.Value != Guid.Empty && nextRuntimeVmId != runtimeVmId.Value)
            {
                bool hadPriorVm = nextRuntimeVmId != Guid.Empty;
                nextRuntimeVmId = runtimeVmId.Value;
                metaChanged = true;

                if (isResumingSavedState && hadPriorVm)
                {
                    if (string.IsNullOrEmpty(nextBootInstanceScope))
                    {
                        nextBootInstanceScope = string.Create(CultureInfo.InvariantCulture, $"b:{nextBootSeq}");
                    }

                    if (!string.IsNullOrEmpty(normalizedBatchAgentId))
                    {
                        if (string.IsNullOrEmpty(nextAgentInstanceId))
                        {
                            nextAgentInstanceId = normalizedBatchAgentId;
                        }
                        else if (!string.Equals(nextAgentInstanceId, normalizedBatchAgentId, StringComparison.Ordinal))
                        {
                            nextAgentInstanceId = normalizedBatchAgentId;
                            baseGuestSequence = 0;
                            baseSignalSequence = 0;
                            shouldMarkProcessesExited = true;
                        }
                    }
                }
                else
                {
                    nextBootSeq = hadPriorVm ? nextBootSeq + 1 : nextBootSeq;
                    nextBootInstanceScope = string.Create(CultureInfo.InvariantCulture, $"b:{nextBootSeq}");
                    baseGuestSequence = 0;
                    baseSignalSequence = 0;
                    nextAgentInstanceId = normalizedBatchAgentId;
                    shouldMarkProcessesExited = true;
                }
            }
            else if (!string.IsNullOrEmpty(normalizedBatchAgentId)
                && !string.Equals(nextAgentInstanceId, normalizedBatchAgentId, StringComparison.Ordinal))
            {
                bool hadPreviousAgent = !string.IsNullOrEmpty(nextAgentInstanceId);
                nextAgentInstanceId = normalizedBatchAgentId;
                if (hadPreviousAgent)
                {
                    baseGuestSequence = 0;
                    baseSignalSequence = 0;
                    shouldMarkProcessesExited = true;
                }

                metaChanged = true;
            }

            bool hasProcesses = batch.Processes is { Count: > 0 };
            bool hasIcons = batch.ProcessIconsBase64 is { Count: > 0 };
            bool hasFiles = batch.Files is { Count: > 0 };
            bool hasRegistry = batch.Registry is { Count: > 0 };
            bool hasNetwork = batch.Network is { Count: > 0 };
            bool hasApiEvents = batch.ApiEvents is { Count: > 0 };
            bool hasSecuritySignals = batch.SecuritySignals is { Count: > 0 };
            bool hasHealthMetrics = batch.HealthMetrics is { Count: > 0 };
            bool sequenceAdvanced = batch.LastSequence > baseGuestSequence;

            // Avoid opening a SQLite write transaction when an idle poll carries zero changes.
            if (!metaChanged
                && !shouldMarkProcessesExited
                && !hasProcesses
                && !hasIcons
                && !hasFiles
                && !hasRegistry
                && !hasNetwork
                && !hasApiEvents
                && !hasSecuritySignals
                && !hasHealthMetrics
                && !sequenceAdvanced)
            {
                return;
            }

            int insertedEvents = 0;
            int insertedSignals = 0;
            int insertedHealth = 0;
            int processesChanged = 0;
            int iconsChanged = 0;
            long estimatedBatchBytes = 0;
            long maxBatchEventTicks = 0;

            long txGlobalSeq = _globalSequence;
            long txLastEventTicks = _lastEventUtcTicks;
            bool processRevisionDirty = false;
            long nextGuestSequence = baseGuestSequence;
            long nextSignalSequence = baseSignalSequence;

            using (SqliteTransaction tx = _connection.BeginTransaction())
            {
                int markedExited = 0;
                if (shouldMarkProcessesExited)
                {
                    markedExited = MarkRunningProcessesExitedLocked(
                        tx,
                        DateTimeOffset.UtcNow,
                        ref txGlobalSeq,
                        ref processRevisionDirty);
                }

                if (hasProcesses)
                {
                    processesChanged = MergeProcessesLocked(
                        tx,
                        batch.Processes!,
                        nextBootSeq,
                        nextBootInstanceScope,
                        ref estimatedBatchBytes,
                        ref maxBatchEventTicks,
                        ref processRevisionDirty);
                }

                if (hasIcons)
                {
                    iconsChanged = MergeProcessIconsLocked(tx, batch.ProcessIconsBase64!, ref estimatedBatchBytes);
                }

                long maxMergedSequence = baseGuestSequence;

                if (hasFiles)
                {
                    insertedEvents += MergeFileEventsLocked(
                        tx,
                        batch.Files!,
                        baseGuestSequence,
                        ref maxMergedSequence,
                        ref txGlobalSeq,
                        ref estimatedBatchBytes,
                        ref maxBatchEventTicks);
                }

                if (hasRegistry)
                {
                    insertedEvents += MergeRegistryEventsLocked(
                        tx,
                        batch.Registry!,
                        baseGuestSequence,
                        ref maxMergedSequence,
                        ref txGlobalSeq,
                        ref estimatedBatchBytes,
                        ref maxBatchEventTicks);
                }

                if (hasNetwork)
                {
                    insertedEvents += MergeNetworkEventsLocked(
                        tx,
                        batch.Network!,
                        baseGuestSequence,
                        ref maxMergedSequence,
                        ref txGlobalSeq,
                        ref estimatedBatchBytes,
                        ref maxBatchEventTicks);
                }

                if (hasApiEvents)
                {
                    insertedEvents += MergeApiEventsLocked(
                        tx,
                        batch.ApiEvents!,
                        baseGuestSequence,
                        nextBootSeq,
                        ref maxMergedSequence,
                        ref txGlobalSeq,
                        ref estimatedBatchBytes,
                        ref maxBatchEventTicks,
                        ref processRevisionDirty);
                }

                long maxMergedSignalSequence = baseSignalSequence;
                if (hasSecuritySignals)
                {
                    insertedSignals = MergeSecuritySignalsLocked(
                        tx,
                        batch.SecuritySignals!,
                        baseSignalSequence,
                        ref maxMergedSignalSequence,
                        ref txGlobalSeq,
                        ref maxBatchEventTicks);
                }

                if (hasHealthMetrics)
                {
                    insertedHealth = MergeHealthMetricsLocked(tx, batch.HealthMetrics!);
                }

                if ((processesChanged > 0 || iconsChanged > 0 || insertedHealth > 0) && insertedEvents == 0 && insertedSignals == 0)
                {
                    txGlobalSeq++;
                }

                if (maxBatchEventTicks > 0)
                {
                    UpdateLastEventUtcIfNewerLocked(tx, maxBatchEventTicks, ref txLastEventTicks);
                }

                nextGuestSequence = Math.Max(maxMergedSequence, batch.LastSequence);
                bool sequenceChanged = nextGuestSequence != baseGuestSequence;

                nextSignalSequence = maxMergedSignalSequence;
                bool signalSequenceChanged = nextSignalSequence != baseSignalSequence;

                // Skip redundant meta row upserts (e.g., legacy GuestAgent re-sending unchanged process list)
                // so SQLite commits zero dirty WAL pages when nothing actually changed.
                if (metaChanged
                    || markedExited > 0
                    || processesChanged > 0
                    || iconsChanged > 0
                    || insertedEvents > 0
                    || insertedSignals > 0
                    || insertedHealth > 0
                    || sequenceChanged
                    || signalSequenceChanged)
                {
                    UpsertMetaLocked(tx, MetaKeySandboxName, nextSandboxName);
                    UpsertMetaLocked(tx, MetaKeyLastRuntimeVmId, nextRuntimeVmId.ToString("D"));
                    UpsertMetaLocked(tx, MetaKeyCurrentBootSeq, nextBootSeq.ToString(CultureInfo.InvariantCulture));
                    UpsertMetaLocked(tx, MetaKeyBootInstanceScope, nextBootInstanceScope);
                    UpsertMetaLocked(tx, MetaKeyLastAgentInstanceId, nextAgentInstanceId);
                    UpsertMetaLocked(tx, MetaKeyLastGuestSequence, nextGuestSequence.ToString(CultureInfo.InvariantCulture));
                    UpsertMetaLocked(tx, MetaKeyLastGuestSignalSequence, nextSignalSequence.ToString(CultureInfo.InvariantCulture));
                    UpsertMetaLocked(tx, MetaKeyGlobalSequence, txGlobalSeq.ToString(CultureInfo.InvariantCulture));
                    if (!string.IsNullOrWhiteSpace(nextOwnerSid))
                    {
                        UpsertMetaLocked(tx, MetaKeyOwnerSid, nextOwnerSid);
                    }
                }

                tx.Commit();
            }

            // Publish metadata, sequences, and revisions strictly AFTER tx.Commit() succeeds so
            // concurrent WAL readers never cache stale trees or compute post-commit ETags on pre-commit snapshots.
            Volatile.Write(ref _sandboxName, nextSandboxName);
            _ownerSid = nextOwnerSid;
            _lastRuntimeVmId = nextRuntimeVmId;
            Volatile.Write(ref _currentBootSeq, nextBootSeq);
            _bootInstanceScope = nextBootInstanceScope;
            _lastAgentInstanceId = nextAgentInstanceId;
            _lastGuestSequence = nextGuestSequence;
            _lastGuestSignalSequence = nextSignalSequence;
            if (txLastEventTicks > _lastEventUtcTicks)
            {
                Volatile.Write(ref _lastEventUtcTicks, txLastEventTicks);
            }

            if (txGlobalSeq != _globalSequence)
            {
                Volatile.Write(ref _globalSequence, txGlobalSeq);
            }

            if (processRevisionDirty)
            {
                _ = Interlocked.Increment(ref _processRevision);
            }

            int totalRowsWritten = insertedEvents + insertedSignals + insertedHealth + processesChanged + iconsChanged;
            if (totalRowsWritten > 0)
            {
                if (insertedEvents > 0)
                {
                    LogTelemetryBatchMerged(_logger, SandboxId, insertedEvents, CurrentGlobalSequence);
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
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();

            string nextSandboxName = !string.IsNullOrWhiteSpace(sandboxName)
                ? sandboxName.Trim()
                : _sandboxName;
            string? nextOwnerSid = !string.IsNullOrWhiteSpace(ownerSid)
                ? ownerSid.Trim()
                : _ownerSid;

            DateTimeOffset effectiveScanUtc = scannedAtUtc ?? DateTimeOffset.UtcNow;
            long txGlobalSeq = _globalSequence;
            long txLastEventTicks = _lastEventUtcTicks;
            int staleReportsUpdated;

            using (SqliteTransaction tx = _connection.BeginTransaction())
            {
                // Replace ONLY pure DiskDiff rows; preserve live-attributed rows while resetting their DiskDiff flag
                // until the new scan confirms them.
                using (SqliteCommand deleteCmd = _connection.CreateCommand())
                {
                    deleteCmd.Transaction = tx;
                    deleteCmd.CommandText = "DELETE FROM artifacts WHERE is_from_disk_scan = 1 AND source = 2 AND is_host_verified = 0;";
                    deleteCmd.ExecuteNonQuery();
                }

                using (SqliteCommand resetCmd = _connection.CreateCommand())
                {
                    resetCmd.Transaction = tx;
                    resetCmd.CommandText = "UPDATE artifacts SET is_from_disk_scan = 0 WHERE is_from_disk_scan = 1;";
                    resetCmd.ExecuteNonQuery();
                }

                long maxOfflineEventTicks = 0;
                for (int i = 0; i < diff.Files.Count; i++)
                {
                    TelemetryFileEvent ev = diff.Files[i];
                    long seq = ++txGlobalSeq;
                    UpsertOfflineArtifactLocked(tx, ev, seq);
                    if (ev.TimestampUtc.UtcTicks > maxOfflineEventTicks)
                    {
                        maxOfflineEventTicks = ev.TimestampUtc.UtcTicks;
                    }
                }

                // Unconditionally advance sequence even on 0-file offline scans so ETags
                // and LastSequence reflect completed offline scans deterministically.
                txGlobalSeq++;

                if (maxOfflineEventTicks > 0)
                {
                    UpdateLastEventUtcIfNewerLocked(tx, maxOfflineEventTicks, ref txLastEventTicks);
                }

                staleReportsUpdated = MarkReportsStaleAfterOfflineScanLocked(tx);

                UpsertMetaLocked(tx, MetaKeySandboxName, nextSandboxName);
                UpsertMetaLocked(tx, MetaKeyGlobalSequence, txGlobalSeq.ToString(CultureInfo.InvariantCulture));
                UpsertMetaLocked(tx, MetaKeyHasOfflineScan, "1");
                UpsertMetaLocked(tx, MetaKeyLastOfflineScanUtc, FormatUtc(effectiveScanUtc));
                if (!string.IsNullOrWhiteSpace(nextOwnerSid))
                {
                    UpsertMetaLocked(tx, MetaKeyOwnerSid, nextOwnerSid);
                }

                tx.Commit();
            }

            Volatile.Write(ref _sandboxName, nextSandboxName);
            _ownerSid = nextOwnerSid;
            Volatile.Write(ref _hasOfflineScanFlag, 1);
            Volatile.Write(ref _lastOfflineScanUtcTicks, effectiveScanUtc.UtcTicks);
            if (txLastEventTicks > _lastEventUtcTicks)
            {
                Volatile.Write(ref _lastEventUtcTicks, txLastEventTicks);
            }

            Volatile.Write(ref _globalSequence, txGlobalSeq);
            if (staleReportsUpdated > 0)
            {
                _ = Interlocked.Increment(ref _reportRevision);
            }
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
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ThrowIfReadOnly();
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
            lock (_readLock)
            {
                if (IsDisposed)
                {
                    return;
                }

                try
                {
                    if (!IsReadOnly && _connection is not null)
                    {
                        ExecuteNonQueryLocked("PRAGMA wal_checkpoint(PASSIVE);");
                        ExecuteNonQueryLocked("PRAGMA shrink_memory;");
                    }

                    using SqliteCommand readShrink = _readConnection.CreateCommand();
                    readShrink.CommandText = "PRAGMA shrink_memory;";
                    readShrink.ExecuteNonQuery();
                }
                catch (SqliteException ex)
                {
                    LogDatabaseCloseWarning(_logger, SandboxId, DbPath, ex);
                }
            }
        }
    }

    public void Dispose()
    {
        lock (_syncLock)
        {
            lock (_readLock)
            {
                if (Interlocked.Exchange(ref _disposedFlag, 1) != 0)
                {
                    return;
                }

                DisposePreparedCommandsLocked();

                try
                {
                    _readConnection.Close();
                }
                catch (SqliteException ex)
                {
                    LogDatabaseCloseWarning(_logger, SandboxId, DbPath, ex);
                }

                _readConnection.Dispose();

                if (!IsReadOnly && _connection is not null)
                {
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
        }
    }

    private void ConfigurePragmasLocked()
    {
        ExecuteNonQueryLocked("PRAGMA journal_mode = WAL;");
        ExecuteNonQueryLocked("PRAGMA synchronous = NORMAL;");
        ExecuteNonQueryLocked("PRAGMA auto_vacuum = INCREMENTAL;");
        ExecuteNonQueryLocked("PRAGMA temp_store = MEMORY;");
        ExecuteNonQueryLocked("PRAGMA cache_size = -16384;");
        ExecuteNonQueryLocked("PRAGMA wal_autocheckpoint = 4000;");
        // MANDATORY on Windows to prevent ERROR_SHARING_VIOLATION during Delete/Quarantine.
        ExecuteNonQueryLocked("PRAGMA mmap_size = 0;");
        ExecuteNonQueryLocked("PRAGMA busy_timeout = 5000;");
    }

    private static void ConfigureReadPragmasLocked(SqliteConnection readConnection)
    {
        using SqliteCommand cmd = readConnection.CreateCommand();
        cmd.CommandText = """
            PRAGMA temp_store = MEMORY;
            PRAGMA cache_size = -8192;
            PRAGMA mmap_size = 0;
            PRAGMA busy_timeout = 5000;
            """;
        cmd.ExecuteNonQuery();
    }

    private bool EnsureSchemaLocked(int? priorSchemaVersion, bool isBrandNew)
    {
        if (!isBrandNew
            && priorSchemaVersion == CurrentSchemaVersionNumber
            && TableExistsLocked("sandbox_counters")
            && TableExistsLocked("detection_reports")
            && TableExistsLocked("unified_events")
            && TableExistsLocked("timeline_density_1s")
            && TableExistsLocked("static_profiles")
            && ColumnExistsOnConnection(_connection, "detection_findings", "pack_id")
            && IndexExistsLocked("idx_unified_domain_port_ticks")
            && IndexExistsLocked("idx_static_profiles_subject"))
        {
            return false;
        }

        UpgradeProcessesTableIfLegacyLocked();

        if (priorSchemaVersion is int v && v >= 2 && v < CurrentSchemaVersionNumber)
        {
            TryBackupLegacyDatabaseBestEffort(string.Create(CultureInfo.InvariantCulture, $".bak-v{v}"));
        }

        bool isLegacyMigration = !isBrandNew && (priorSchemaVersion is null || priorSchemaVersion < CurrentSchemaVersionNumber);

        // Execute all v6 table creation, O(1) metadata-only ALTER TABLE column additions,
        // partial/composite indexes, counter triggers, counter backfill, and schema version bump
        // inside ONE atomic migration transaction.
        using (SqliteTransaction tx = _connection.BeginTransaction())
        {
            using (SqliteCommand ddlCmd = _connection.CreateCommand())
            {
                ddlCmd.Transaction = tx;
                ddlCmd.CommandText = """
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
                        source INTEGER NOT NULL,
                        boot_seq INTEGER NOT NULL DEFAULT 1
                    );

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
                        is_from_disk_scan INTEGER NOT NULL,
                        is_host_verified INTEGER NOT NULL DEFAULT 0
                    );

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
                        source INTEGER NOT NULL,
                        old_path TEXT,
                        process_start_key INTEGER NOT NULL DEFAULT 0
                    );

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
                        source INTEGER NOT NULL,
                        process_start_key INTEGER NOT NULL DEFAULT 0
                    );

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
                        source INTEGER NOT NULL,
                        process_start_key INTEGER NOT NULL DEFAULT 0
                    );

                    CREATE TABLE IF NOT EXISTS copied_in_files (
                        normalized_path TEXT PRIMARY KEY COLLATE NOCASE,
                        size_bytes INTEGER NOT NULL,
                        last_write_utc_ticks INTEGER NOT NULL,
                        recorded_at_utc TEXT NOT NULL,
                        sha256 TEXT
                    );

                    CREATE TABLE IF NOT EXISTS api_events (
                        sequence INTEGER PRIMARY KEY,
                        timestamp_utc TEXT NOT NULL,
                        api_id INTEGER NOT NULL,
                        category TEXT NOT NULL,
                        api_name TEXT NOT NULL,
                        module_name TEXT,
                        arguments_summary TEXT,
                        return_status TEXT,
                        process_name TEXT,
                        process_id INTEGER NOT NULL,
                        thread_id INTEGER NOT NULL DEFAULT 0,
                        process_start_key INTEGER NOT NULL DEFAULT 0,
                        caller_trust_tier INTEGER NOT NULL DEFAULT 1,
                        caller_module TEXT,
                        flags INTEGER NOT NULL DEFAULT 0,
                        detail TEXT,
                        source INTEGER NOT NULL,
                        category_code INTEGER NOT NULL DEFAULT 0
                    );

                    CREATE TABLE IF NOT EXISTS security_signals (
                        sequence INTEGER PRIMARY KEY,
                        timestamp_utc TEXT NOT NULL,
                        signal_code TEXT NOT NULL,
                        category TEXT NOT NULL,
                        severity INTEGER NOT NULL,
                        trust_level INTEGER NOT NULL,
                        score INTEGER NOT NULL,
                        summary TEXT NOT NULL,
                        detail TEXT,
                        process_name TEXT,
                        process_id INTEGER NOT NULL DEFAULT 0,
                        process_start_key INTEGER NOT NULL DEFAULT 0,
                        source INTEGER NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS telemetry_health_metrics (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp_utc TEXT NOT NULL,
                        session_name TEXT NOT NULL,
                        events_lost INTEGER NOT NULL,
                        rt_buffers_lost INTEGER NOT NULL,
                        ring_dropped INTEGER NOT NULL,
                        hook_ring_dropped INTEGER NOT NULL DEFAULT 0,
                        bulk_shedding_active INTEGER NOT NULL DEFAULT 0,
                        detail TEXT
                    );

                    -- 7 normalized v6 performance & detection tables (Final v4 §7.1)
                    CREATE TABLE IF NOT EXISTS sandbox_counters (
                        metric TEXT PRIMARY KEY,
                        value INTEGER NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS process_signal_rollups (
                        instance_key TEXT PRIMARY KEY,
                        max_severity INTEGER NOT NULL,
                        total_count INTEGER NOT NULL,
                        top_badges_json TEXT
                    );

                    CREATE TABLE IF NOT EXISTS asta_process_markers (
                        boot_seq INTEGER NOT NULL,
                        process_start_key INTEGER NOT NULL,
                        pid INTEGER NOT NULL,
                        started_ticks INTEGER NOT NULL,
                        field_mask INTEGER NOT NULL,
                        pending_blob BLOB,
                        PRIMARY KEY (boot_seq, process_start_key)
                    );

                    CREATE TABLE IF NOT EXISTS detection_session_state (
                        boot_seq INTEGER PRIMARY KEY,
                        active_elapsed_sec REAL NOT NULL DEFAULT 0,
                        persist_risk REAL NOT NULL DEFAULT 0,
                        burst_risk REAL NOT NULL DEFAULT 0,
                        hard_ceiling INTEGER NOT NULL DEFAULT 100,
                        benign_discount_applied INTEGER NOT NULL DEFAULT 0,
                        irreversible_red_peak_hit INTEGER NOT NULL DEFAULT 0,
                        lowest_safety_score INTEGER NOT NULL DEFAULT 100,
                        lowest_safety_score_elapsed_sec REAL NOT NULL DEFAULT 0,
                        last_model_score REAL,
                        last_model_conf REAL,
                        last_model_slice_index INTEGER,
                        decision_calls_used INTEGER NOT NULL DEFAULT 0,
                        current_radar_benign_json TEXT,
                        current_radar_malicious_json TEXT,
                        group_hit_counts_json TEXT
                    );

                    CREATE TABLE IF NOT EXISTS detection_slices (
                        boot_seq INTEGER NOT NULL,
                        slice_index INTEGER NOT NULL,
                        start_utc TEXT NOT NULL,
                        end_utc TEXT NOT NULL,
                        active_elapsed_sec REAL NOT NULL,
                        safety_score INTEGER NOT NULL,
                        safety_delta INTEGER NOT NULL,
                        is_partial INTEGER NOT NULL DEFAULT 0,
                        gap_reason TEXT,
                        source TEXT NOT NULL,
                        drivers_json TEXT,
                        PRIMARY KEY (boot_seq, slice_index)
                    );

                    CREATE TABLE IF NOT EXISTS detection_findings (
                        finding_id TEXT PRIMARY KEY,
                        boot_seq INTEGER NOT NULL,
                        layer INTEGER NOT NULL,
                        rule_id TEXT NOT NULL,
                        group_key TEXT NOT NULL,
                        execution_tree_group TEXT NOT NULL DEFAULT '',
                        severity INTEGER NOT NULL,
                        trust_level INTEGER NOT NULL,
                        title TEXT NOT NULL,
                        detail TEXT NOT NULL,
                        attck_ids_json TEXT,
                        occurrences INTEGER NOT NULL DEFAULT 1,
                        first_utc TEXT NOT NULL,
                        last_utc TEXT NOT NULL,
                        lead_actor TEXT,
                        lead_pid INTEGER NOT NULL DEFAULT 0,
                        evidence_json TEXT,
                        pack_id TEXT,
                        UNIQUE(boot_seq, layer, group_key, execution_tree_group)
                    );

                    CREATE TABLE IF NOT EXISTS detection_reports (
                        report_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        boot_seq INTEGER NOT NULL,
                        generated_utc TEXT NOT NULL,
                        is_interim INTEGER NOT NULL DEFAULT 0,
                        is_stale_after_offline_scan INTEGER NOT NULL DEFAULT 0,
                        model_profile_id TEXT,
                        model_display_name TEXT,
                        is_deterministic_fallback INTEGER NOT NULL DEFAULT 0,
                        fallback_reason TEXT,
                        final_safety_score INTEGER NOT NULL,
                        lowest_safety_score INTEGER NOT NULL,
                        verdict TEXT NOT NULL,
                        kpi_json TEXT,
                        summary_paragraphs_json TEXT,
                        cited_finding_ids_json TEXT
                    );

                    -- v7 tables: 1s timeline density rollup + materialized ETW/API unified event projection
                    CREATE TABLE IF NOT EXISTS timeline_density_1s (
                        epoch_sec INTEGER PRIMARY KEY,
                        file_count INTEGER NOT NULL DEFAULT 0,
                        registry_count INTEGER NOT NULL DEFAULT 0,
                        network_count INTEGER NOT NULL DEFAULT 0,
                        api_count INTEGER NOT NULL DEFAULT 0,
                        signal_count INTEGER NOT NULL DEFAULT 0,
                        max_severity INTEGER NOT NULL DEFAULT 0
                    );

                    CREATE TABLE IF NOT EXISTS unified_events (
                        unified_seq INTEGER PRIMARY KEY,
                        timestamp_utc_ticks INTEGER NOT NULL,
                        timestamp_utc TEXT NOT NULL,
                        domain INTEGER NOT NULL,
                        subcategory TEXT,
                        sources_mask INTEGER NOT NULL,
                        linked_count INTEGER NOT NULL DEFAULT 1,
                        action TEXT NOT NULL,
                        target TEXT NOT NULL,
                        detail TEXT,
                        process_id INTEGER NOT NULL DEFAULT 0,
                        process_start_key INTEGER NOT NULL DEFAULT 0,
                        process_name TEXT,
                        severity INTEGER NOT NULL DEFAULT 0,
                        trust_level INTEGER NOT NULL DEFAULT 1,
                        is_highlighted INTEGER NOT NULL DEFAULT 0,
                        api_name TEXT,
                        return_status TEXT,
                        size_or_bytes INTEGER NOT NULL DEFAULT 0,
                        can_extract INTEGER NOT NULL DEFAULT 0,
                        sha256 TEXT,
                        old_path TEXT,
                        value_name TEXT,
                        value_data TEXT,
                        is_persistence INTEGER NOT NULL DEFAULT 0,
                        protocol TEXT,
                        remote_port INTEGER NOT NULL DEFAULT 0,
                        domain_name TEXT,
                        is_blocked INTEGER NOT NULL DEFAULT 0,
                        module_name TEXT,
                        caller_module TEXT,
                        caller_trust_tier INTEGER NOT NULL DEFAULT 0,
                        thread_id INTEGER NOT NULL DEFAULT 0,
                        anchor_table TEXT NOT NULL,
                        anchor_seq INTEGER NOT NULL,
                        match_key TEXT
                    );

                    CREATE TABLE IF NOT EXISTS unified_event_links (
                        unified_seq INTEGER NOT NULL,
                        source_table TEXT NOT NULL,
                        source_seq INTEGER NOT NULL,
                        source_kind INTEGER NOT NULL,
                        PRIMARY KEY (unified_seq, source_table, source_seq)
                    );

                    -- v8 table: persisted Host Authenticode + static analyzer profiles (processes & artifacts)
                    CREATE TABLE IF NOT EXISTS static_profiles (
                        profile_key TEXT PRIMARY KEY,
                        subject_kind INTEGER NOT NULL,
                        source_kind INTEGER NOT NULL DEFAULT 0,
                        process_start_key INTEGER NOT NULL DEFAULT 0,
                        normalized_path TEXT,
                        signature_trust_tier INTEGER NOT NULL DEFAULT 0,
                        signature_valid INTEGER NOT NULL DEFAULT 0,
                        verified_publisher_org TEXT,
                        signature_anomalies INTEGER NOT NULL DEFAULT 0,
                        is_lolbin INTEGER NOT NULL DEFAULT 0,
                        is_mixed_trust_lineage INTEGER NOT NULL DEFAULT 0,
                        installer_marker INTEGER NOT NULL DEFAULT 0,
                        format_kind INTEGER NOT NULL DEFAULT 0,
                        architecture TEXT,
                        file_size_bytes INTEGER NOT NULL DEFAULT 0,
                        max_entropy REAL NOT NULL DEFAULT 0,
                        overlay_size_bytes INTEGER NOT NULL DEFAULT 0,
                        overlay_entropy REAL,
                        import_count INTEGER NOT NULL DEFAULT 0,
                        export_count INTEGER NOT NULL DEFAULT 0,
                        imphash_md5 TEXT,
                        packer_or_runtime_tag TEXT,
                        structural_flags INTEGER NOT NULL DEFAULT 0,
                        capability_bits INTEGER NOT NULL DEFAULT 0,
                        capabilities_json TEXT,
                        attck_ids_json TEXT,
                        sha256 TEXT,
                        updated_utc TEXT NOT NULL
                    );
                    """;
                ddlCmd.ExecuteNonQuery();
            }

            // O(1) metadata-only ALTER TABLE ADD COLUMN upgrades for existing legacy tables (NEVER full-table UPDATE).
            EnsureColumnExistsLocked(tx, "copied_in_files", "sha256", "TEXT");
            EnsureColumnExistsLocked(tx, "artifacts", "is_host_verified", "INTEGER NOT NULL DEFAULT 0");
            EnsureColumnExistsLocked(tx, "processes", "boot_seq", "INTEGER NOT NULL DEFAULT 1");
            EnsureColumnExistsLocked(tx, "api_events", "category_code", "INTEGER NOT NULL DEFAULT 0");
            EnsureColumnExistsLocked(tx, "file_events", "old_path", "TEXT");
            EnsureColumnExistsLocked(tx, "file_events", "process_start_key", "INTEGER NOT NULL DEFAULT 0");
            EnsureColumnExistsLocked(tx, "registry_events", "process_start_key", "INTEGER NOT NULL DEFAULT 0");
            EnsureColumnExistsLocked(tx, "network_events", "process_start_key", "INTEGER NOT NULL DEFAULT 0");
            EnsureColumnExistsLocked(tx, "detection_findings", "pack_id", "TEXT");

            using (SqliteCommand idxAndTriggersCmd = _connection.CreateCommand())
            {
                idxAndTriggersCmd.Transaction = tx;
                idxAndTriggersCmd.CommandText = """
                    CREATE INDEX IF NOT EXISTS idx_processes_pid_started ON processes(process_id, started_at_ticks DESC);
                    CREATE INDEX IF NOT EXISTS idx_processes_start_key ON processes(process_start_key);
                    CREATE INDEX IF NOT EXISTS idx_processes_started_ticks ON processes(started_at_ticks);
                    CREATE INDEX IF NOT EXISTS idx_processes_boot_seq ON processes(boot_seq, started_at_ticks);
                    CREATE INDEX IF NOT EXISTS idx_processes_root_started ON processes(is_tracked_root DESC, started_at_ticks ASC, process_id ASC);

                    CREATE INDEX IF NOT EXISTS idx_artifacts_can_extract ON artifacts(can_extract);
                    CREATE INDEX IF NOT EXISTS idx_artifacts_is_from_disk_scan ON artifacts(is_from_disk_scan);
                    CREATE INDEX IF NOT EXISTS idx_artifacts_last_write_utc ON artifacts(last_write_utc);

                    CREATE INDEX IF NOT EXISTS idx_file_events_timestamp ON file_events(timestamp_utc);
                    CREATE INDEX IF NOT EXISTS idx_file_events_action ON file_events(action);
                    CREATE INDEX IF NOT EXISTS idx_file_events_can_extract ON file_events(can_extract);
                    CREATE INDEX IF NOT EXISTS idx_file_extractable_seq ON file_events(sequence) WHERE can_extract = 1;
                    CREATE INDEX IF NOT EXISTS idx_file_deleted_seq ON file_events(sequence) WHERE action = 'Deleted';

                    CREATE INDEX IF NOT EXISTS idx_registry_events_timestamp ON registry_events(timestamp_utc);
                    CREATE INDEX IF NOT EXISTS idx_registry_events_is_persistence ON registry_events(is_persistence);
                    CREATE INDEX IF NOT EXISTS idx_registry_events_action ON registry_events(action);
                    CREATE INDEX IF NOT EXISTS idx_registry_persistence_seq ON registry_events(sequence) WHERE is_persistence = 1;

                    CREATE INDEX IF NOT EXISTS idx_network_events_timestamp ON network_events(timestamp_utc);
                    CREATE INDEX IF NOT EXISTS idx_network_events_is_blocked ON network_events(is_blocked);
                    CREATE INDEX IF NOT EXISTS idx_network_events_protocol ON network_events(protocol);
                    CREATE INDEX IF NOT EXISTS idx_network_blocked_seq ON network_events(sequence) WHERE is_blocked = 1;

                    CREATE INDEX IF NOT EXISTS idx_api_events_category_seq ON api_events(category, sequence DESC);
                    CREATE INDEX IF NOT EXISTS idx_api_events_pid_seq ON api_events(process_id, sequence DESC);
                    CREATE INDEX IF NOT EXISTS idx_api_category_code_seq ON api_events(category_code, sequence DESC);

                    CREATE INDEX IF NOT EXISTS idx_security_signals_severity_seq ON security_signals(severity DESC, sequence DESC);
                    CREATE INDEX IF NOT EXISTS idx_security_signals_ts_sev ON security_signals(timestamp_utc, severity);
                    CREATE INDEX IF NOT EXISTS idx_api_events_ts_tier ON api_events(timestamp_utc, caller_trust_tier);
                    CREATE INDEX IF NOT EXISTS idx_telemetry_health_ts ON telemetry_health_metrics(timestamp_utc DESC);
                    CREATE INDEX IF NOT EXISTS idx_detection_findings_boot_sev ON detection_findings(boot_seq, severity DESC, last_utc DESC);
                    CREATE INDEX IF NOT EXISTS idx_detection_reports_boot_id ON detection_reports(boot_seq, report_id DESC);

                    CREATE INDEX IF NOT EXISTS idx_unified_domain_seq ON unified_events(domain, unified_seq DESC);
                    CREATE INDEX IF NOT EXISTS idx_unified_domain_src_seq ON unified_events(domain, sources_mask, unified_seq DESC);
                    CREATE INDEX IF NOT EXISTS idx_unified_domain_sub_seq ON unified_events(domain, subcategory, unified_seq DESC);
                    CREATE INDEX IF NOT EXISTS idx_unified_domain_pid_seq ON unified_events(domain, process_id, unified_seq DESC);
                    CREATE INDEX IF NOT EXISTS idx_unified_domain_psk_seq ON unified_events(domain, process_start_key, unified_seq DESC);
                    CREATE INDEX IF NOT EXISTS idx_unified_match_lookup ON unified_events(domain, process_start_key, match_key, timestamp_utc_ticks DESC);
                    CREATE INDEX IF NOT EXISTS idx_unified_domain_port_ticks ON unified_events(domain, remote_port, timestamp_utc_ticks DESC);
                    CREATE INDEX IF NOT EXISTS idx_unified_links_src ON unified_event_links(source_table, source_seq);
                    CREATE INDEX IF NOT EXISTS idx_static_profiles_subject ON static_profiles(subject_kind, process_start_key, normalized_path);

                    CREATE TRIGGER IF NOT EXISTS trg_processes_ai AFTER INSERT ON processes
                    BEGIN
                        INSERT INTO sandbox_counters (metric, value) VALUES ('processes', 1)
                        ON CONFLICT(metric) DO UPDATE SET value = value + 1;
                    END;

                    DROP TRIGGER IF EXISTS trg_processes_ad;
                    CREATE TRIGGER trg_processes_ad AFTER DELETE ON processes
                    BEGIN
                        UPDATE sandbox_counters SET value = MAX(0, value - 1) WHERE metric = 'processes';
                        DELETE FROM process_signal_rollups WHERE instance_key = OLD.instance_key;
                        DELETE FROM static_profiles WHERE profile_key = 'proc:' || OLD.instance_key;
                    END;

                    CREATE TRIGGER IF NOT EXISTS trg_artifacts_ai AFTER INSERT ON artifacts
                    BEGIN
                        INSERT INTO sandbox_counters (metric, value) VALUES ('artifacts', 1)
                        ON CONFLICT(metric) DO UPDATE SET value = value + 1;
                        INSERT INTO sandbox_counters (metric, value)
                        VALUES ('extractable_artifacts', CASE WHEN NEW.can_extract <> 0 THEN 1 ELSE 0 END)
                        ON CONFLICT(metric) DO UPDATE SET value = value + (CASE WHEN NEW.can_extract <> 0 THEN 1 ELSE 0 END);
                    END;

                    CREATE TRIGGER IF NOT EXISTS trg_artifacts_ad AFTER DELETE ON artifacts
                    BEGIN
                        UPDATE sandbox_counters SET value = MAX(0, value - 1) WHERE metric = 'artifacts';
                        UPDATE sandbox_counters
                        SET value = MAX(0, value - (CASE WHEN OLD.can_extract <> 0 THEN 1 ELSE 0 END))
                        WHERE metric = 'extractable_artifacts';
                    END;

                    CREATE TRIGGER IF NOT EXISTS trg_artifacts_au_extract AFTER UPDATE OF can_extract ON artifacts
                    WHEN (OLD.can_extract <> 0) <> (NEW.can_extract <> 0)
                    BEGIN
                        INSERT INTO sandbox_counters (metric, value)
                        VALUES ('extractable_artifacts', CASE WHEN NEW.can_extract <> 0 THEN 1 ELSE 0 END)
                        ON CONFLICT(metric) DO UPDATE SET value = MAX(0, value + (CASE WHEN NEW.can_extract <> 0 THEN 1 ELSE -1 END));
                    END;

                    CREATE TRIGGER IF NOT EXISTS trg_security_signals_ai AFTER INSERT ON security_signals
                    BEGIN
                        INSERT INTO sandbox_counters (metric, value) VALUES ('security_signals', 1)
                        ON CONFLICT(metric) DO UPDATE SET value = value + 1;
                    END;

                    CREATE TRIGGER IF NOT EXISTS trg_security_signals_ad AFTER DELETE ON security_signals
                    BEGIN
                        UPDATE sandbox_counters SET value = MAX(0, value - 1) WHERE metric = 'security_signals';
                    END;

                    CREATE TRIGGER IF NOT EXISTS trg_detection_findings_ai AFTER INSERT ON detection_findings
                    BEGIN
                        INSERT INTO sandbox_counters (metric, value) VALUES ('detection_findings', 1)
                        ON CONFLICT(metric) DO UPDATE SET value = value + 1;
                        INSERT INTO sandbox_counters (metric, value)
                        VALUES ('detection_alerts', CASE WHEN NEW.severity > 0 THEN 1 ELSE 0 END)
                        ON CONFLICT(metric) DO UPDATE SET value = value + (CASE WHEN NEW.severity > 0 THEN 1 ELSE 0 END);
                    END;

                    CREATE TRIGGER IF NOT EXISTS trg_detection_findings_ad AFTER DELETE ON detection_findings
                    BEGIN
                        UPDATE sandbox_counters SET value = MAX(0, value - 1) WHERE metric = 'detection_findings';
                        UPDATE sandbox_counters
                        SET value = MAX(0, value - (CASE WHEN OLD.severity > 0 THEN 1 ELSE 0 END))
                        WHERE metric = 'detection_alerts';
                    END;

                    CREATE TRIGGER IF NOT EXISTS trg_detection_findings_au_sev AFTER UPDATE OF severity ON detection_findings
                    WHEN (OLD.severity > 0) <> (NEW.severity > 0)
                    BEGIN
                        INSERT INTO sandbox_counters (metric, value)
                        VALUES ('detection_alerts', CASE WHEN NEW.severity > 0 THEN 1 ELSE 0 END)
                        ON CONFLICT(metric) DO UPDATE SET value = MAX(0, value + (CASE WHEN NEW.severity > 0 THEN 1 ELSE -1 END));
                    END;
                    """;
                idxAndTriggersCmd.ExecuteNonQuery();
            }

            long? seededLastEventUtcTicks = null;
            if (isBrandNew)
            {
                SeedZeroCountersLocked(tx);
            }
            else
            {
                if (priorSchemaVersion is null or < 7)
                {
                    BackfillV7TablesOnMigrationLocked(tx);
                }

                BackfillCountersLocked(tx);
                seededLastEventUtcTicks = SeedLastEventUtcFromExistingTablesLocked(tx);
            }

            UpsertMetaLocked(tx, MetaKeySchemaVersion, CurrentSchemaVersion);
            using (SqliteCommand userVerCmd = _connection.CreateCommand())
            {
                userVerCmd.Transaction = tx;
                userVerCmd.CommandText = string.Create(
                    CultureInfo.InvariantCulture,
                    $"PRAGMA user_version = {CurrentSchemaVersionNumber};");
                userVerCmd.ExecuteNonQuery();
            }

            tx.Commit();
            if (seededLastEventUtcTicks.HasValue)
            {
                Volatile.Write(ref _lastEventUtcTicks, seededLastEventUtcTicks.Value);
            }
        }

        return isLegacyMigration;
    }

    private bool TableExistsLocked(string tableName)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = @name LIMIT 1;";
        cmd.Parameters.AddWithValue("@name", tableName);
        return cmd.ExecuteScalar() is not null and not DBNull;
    }

    private bool IndexExistsLocked(string indexName)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = @name LIMIT 1;";
        cmd.Parameters.AddWithValue("@name", indexName);
        return cmd.ExecuteScalar() is not null and not DBNull;
    }

    private void EnsureColumnExistsLocked(SqliteTransaction tx, string tableName, string columnName, string columnDefinition)
    {
        bool exists = false;
        using (SqliteCommand infoCmd = _connection.CreateCommand())
        {
            infoCmd.Transaction = tx;
            infoCmd.CommandText = $"PRAGMA table_info({tableName});";
            using SqliteDataReader reader = infoCmd.ExecuteReader();
            while (reader.Read())
            {
                if (string.Equals(reader.GetString(1), columnName, StringComparison.OrdinalIgnoreCase))
                {
                    exists = true;
                    break;
                }
            }
        }

        if (exists)
        {
            return;
        }

        using SqliteCommand alterCmd = _connection.CreateCommand();
        alterCmd.Transaction = tx;
        alterCmd.CommandText = $"ALTER TABLE {tableName} ADD COLUMN {columnName} {columnDefinition};";
        alterCmd.ExecuteNonQuery();
    }

    private void SeedZeroCountersLocked(SqliteTransaction tx)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT OR REPLACE INTO sandbox_counters (metric, value) VALUES
                ('processes', 0),
                ('artifacts', 0),
                ('extractable_artifacts', 0),
                ('files', 0),
                ('registry', 0),
                ('persistence_reg', 0),
                ('network', 0),
                ('blocked_net', 0),
                ('api', 0),
                ('security_signals', 0),
                ('detection_findings', 0),
                ('detection_alerts', 0),
                ('unified_files', 0),
                ('unified_registry', 0),
                ('unified_network', 0),
                ('unified_api', 0);
            """;
        cmd.ExecuteNonQuery();
    }

    private void BackfillCountersLocked(SqliteTransaction tx)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT OR REPLACE INTO sandbox_counters (metric, value)
            SELECT 'processes', COUNT(*) FROM processes
            UNION ALL SELECT 'artifacts', COUNT(*) FROM artifacts
            UNION ALL SELECT 'extractable_artifacts', COUNT(*) FROM artifacts WHERE can_extract <> 0
            UNION ALL SELECT 'files', COUNT(*) FROM file_events
            UNION ALL SELECT 'registry', COUNT(*) FROM registry_events
            UNION ALL SELECT 'persistence_reg', COUNT(*) FROM registry_events WHERE is_persistence <> 0
            UNION ALL SELECT 'network', COUNT(*) FROM network_events
            UNION ALL SELECT 'blocked_net', COUNT(*) FROM network_events WHERE is_blocked <> 0
            UNION ALL SELECT 'api', COUNT(*) FROM api_events
            UNION ALL SELECT 'security_signals', COUNT(*) FROM security_signals
            UNION ALL SELECT 'detection_findings', COUNT(*) FROM detection_findings
            UNION ALL SELECT 'detection_alerts', COUNT(*) FROM detection_findings WHERE severity > 0
            UNION ALL SELECT 'unified_files', COUNT(*) FROM unified_events WHERE domain = 0
            UNION ALL SELECT 'unified_registry', COUNT(*) FROM unified_events WHERE domain = 1
            UNION ALL SELECT 'unified_network', COUNT(*) FROM unified_events WHERE domain = 2
            UNION ALL SELECT 'unified_api', COUNT(*) FROM unified_events WHERE domain = 3;
            """;
        cmd.ExecuteNonQuery();
    }

    private long? SeedLastEventUtcFromExistingTablesLocked(SqliteTransaction tx)
    {
        DateTimeOffset? latest = null;
        using (SqliteCommand procCmd = _connection.CreateCommand())
        {
            procCmd.Transaction = tx;
            procCmd.CommandText = "SELECT COALESCE(MAX(started_at_ticks), 0) FROM processes;";
            object? scalar = procCmd.ExecuteScalar();
            long maxTicks = scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
            if (maxTicks > 0 && maxTicks <= DateTime.MaxValue.Ticks)
            {
                latest = FromUtcTicks(maxTicks);
            }
        }

        string[] isoQueries =
        [
            "SELECT MAX(last_write_utc) FROM artifacts;",
            "SELECT timestamp_utc FROM file_events ORDER BY sequence DESC LIMIT 1;",
            "SELECT timestamp_utc FROM registry_events ORDER BY sequence DESC LIMIT 1;",
            "SELECT timestamp_utc FROM network_events ORDER BY sequence DESC LIMIT 1;",
            "SELECT timestamp_utc FROM api_events ORDER BY sequence DESC LIMIT 1;",
            "SELECT timestamp_utc FROM security_signals ORDER BY sequence DESC LIMIT 1;",
        ];

        for (int i = 0; i < isoQueries.Length; i++)
        {
            using SqliteCommand cmd = _connection.CreateCommand();
            cmd.Transaction = tx;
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

        if (latest.HasValue)
        {
            UpsertMetaLocked(tx, MetaKeyLastEventUtc, FormatUtc(latest.Value));
            return latest.Value.UtcTicks;
        }

        return null;
    }

    private int? ValidateExistingSchemaVersionLocked()
    {
        long userVersion = ExecuteScalarLongLocked("PRAGMA user_version;");
        if (userVersion > CurrentSchemaVersionNumber)
        {
            string versionText = userVersion.ToString(CultureInfo.InvariantCulture);
            LogUnsupportedSchemaVersion(_logger, SandboxId, DbPath, versionText);
            throw new SqliteException(
                $"Telemetry database '{DbPath}' has unsupported future PRAGMA user_version {userVersion} (max supported {CurrentSchemaVersionNumber}).",
                SQLitePCL.raw.SQLITE_SCHEMA);
        }

        bool metaTableExists;
        using (SqliteCommand tableCmd = _connection.CreateCommand())
        {
            tableCmd.CommandText = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta' LIMIT 1;";
            object? result = tableCmd.ExecuteScalar();
            metaTableExists = result is not null and not DBNull;
        }

        if (!metaTableExists)
        {
            return userVersion > 0 ? (int)userVersion : null;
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
            return userVersion > 0 ? (int)userVersion : null;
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
                    source INTEGER NOT NULL,
                    boot_seq INTEGER NOT NULL DEFAULT 1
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

        long dbBytes = SqliteDatabaseSupport.GetFileLengthSafe(DbPath);
        string walPath = DbPath + "-wal";
        long walBytes = SqliteDatabaseSupport.GetFileLengthSafe(walPath);
        long totalDbBytes = dbBytes + walBytes;

        if (!HasSufficientFreeSpaceForBackup(DbPath, totalDbBytes))
        {
            LogLegacyBackupSkippedLowDisk(_logger, SandboxId, backupPath, totalDbBytes);
            return;
        }

        string tempBackupPath = backupPath + ".tmp";
        try
        {
            SqliteDatabaseSupport.TryDeleteFileWithRetry(tempBackupPath);

            // Fast path: when no active -wal frames exist, copy the database file directly.
            bool copiedDirect = false;
            if (!File.Exists(walPath) || walBytes == 0)
            {
                try
                {
                    File.Copy(DbPath, tempBackupPath, overwrite: true);
                    copiedDirect = true;
                }
                catch (IOException)
                {
                    SqliteDatabaseSupport.TryDeleteFileWithRetry(tempBackupPath);
                }
            }

            if (!copiedDirect)
            {
                var backupBuilder = new SqliteConnectionStringBuilder
                {
                    DataSource = tempBackupPath,
                    Mode = SqliteOpenMode.ReadWriteCreate,
                    Pooling = false,
                };

                using var backupConnection = new SqliteConnection(backupBuilder.ToString());
                backupConnection.Open();
                using (SqliteCommand pragmaCmd = backupConnection.CreateCommand())
                {
                    pragmaCmd.CommandText = """
                        PRAGMA journal_mode = OFF;
                        PRAGMA synchronous = OFF;
                        PRAGMA mmap_size = 0;
                        """;
                    pragmaCmd.ExecuteNonQuery();
                }

                _connection.BackupDatabase(backupConnection);
                backupConnection.Close();
            }

            File.Move(tempBackupPath, backupPath, overwrite: false);
        }
        catch (SqliteException ex)
        {
            LogLegacyBackupWarning(_logger, SandboxId, backupPath, ex);
            SqliteDatabaseSupport.TryDeleteFileWithRetry(tempBackupPath);
            SqliteDatabaseSupport.TryDeleteFileWithRetry(backupPath);
        }
        catch (IOException ex)
        {
            LogLegacyBackupWarning(_logger, SandboxId, backupPath, ex);
            SqliteDatabaseSupport.TryDeleteFileWithRetry(tempBackupPath);
            SqliteDatabaseSupport.TryDeleteFileWithRetry(backupPath);
        }
        catch (UnauthorizedAccessException ex)
        {
            LogLegacyBackupWarning(_logger, SandboxId, backupPath, ex);
            SqliteDatabaseSupport.TryDeleteFileWithRetry(tempBackupPath);
            SqliteDatabaseSupport.TryDeleteFileWithRetry(backupPath);
        }
    }

    private static bool HasSufficientFreeSpaceForBackup(string dbPath, long dbSizeBytes)
    {
        try
        {
            string? root = Path.GetPathRoot(dbPath);
            if (string.IsNullOrWhiteSpace(root))
            {
                return true;
            }

            var drive = new DriveInfo(root);
            if (!drive.IsReady)
            {
                return false;
            }

            long requiredBytes = dbSizeBytes > long.MaxValue - BackupFreeSpaceReserveBytes
                ? long.MaxValue
                : dbSizeBytes + BackupFreeSpaceReserveBytes;
            return drive.AvailableFreeSpace >= requiredBytes;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            return true;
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

        ApplyLoadedMetaDictionary(meta, _connection);

        int existingSchemaVersion = 0;
        bool hasStoredSchemaVersion = meta.TryGetValue(MetaKeySchemaVersion, out string? schemaVersion)
            && !string.IsNullOrWhiteSpace(schemaVersion)
            && int.TryParse(schemaVersion.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out existingSchemaVersion);

        long currentUserVersion = ExecuteScalarLongLocked("PRAGMA user_version;");
        bool shouldUpdateSchemaVersion = !hasStoredSchemaVersion
            || existingSchemaVersion < CurrentSchemaVersionNumber
            || currentUserVersion < CurrentSchemaVersionNumber;
        bool needsInit = !meta.ContainsKey(MetaKeySandboxName) || shouldUpdateSchemaVersion;

        if (needsInit)
        {
            using SqliteTransaction tx = _connection.BeginTransaction();
            if (shouldUpdateSchemaVersion)
            {
                UpsertMetaLocked(tx, MetaKeySchemaVersion, CurrentSchemaVersion);
                using SqliteCommand userVerCmd = _connection.CreateCommand();
                userVerCmd.Transaction = tx;
                userVerCmd.CommandText = string.Create(
                    CultureInfo.InvariantCulture,
                    $"PRAGMA user_version = {CurrentSchemaVersionNumber};");
                userVerCmd.ExecuteNonQuery();
            }

            UpsertMetaLocked(tx, MetaKeySandboxName, _sandboxName);
            UpsertMetaLocked(tx, MetaKeyLastRuntimeVmId, _lastRuntimeVmId.ToString("D"));
            UpsertMetaLocked(tx, MetaKeyCurrentBootSeq, Math.Max(1, _currentBootSeq).ToString(CultureInfo.InvariantCulture));
            UpsertMetaLocked(tx, MetaKeyBootInstanceScope, _bootInstanceScope);
            UpsertMetaLocked(tx, MetaKeyLastAgentInstanceId, _lastAgentInstanceId);
            UpsertMetaLocked(tx, MetaKeyLastGuestSequence, _lastGuestSequence.ToString(CultureInfo.InvariantCulture));
            UpsertMetaLocked(tx, MetaKeyLastGuestSignalSequence, _lastGuestSignalSequence.ToString(CultureInfo.InvariantCulture));
            UpsertMetaLocked(tx, MetaKeyGlobalSequence, CurrentGlobalSequence.ToString(CultureInfo.InvariantCulture));
            UpsertMetaLocked(tx, MetaKeyHasOfflineScan, HasOfflineScanSnapshot ? "1" : "0");
            tx.Commit();
        }
    }

    private void ApplyLoadedMetaDictionary(Dictionary<string, string?> meta, SqliteConnection conn)
    {
        if (meta.TryGetValue(MetaKeySandboxName, out string? storedName) && !string.IsNullOrWhiteSpace(storedName))
        {
            Volatile.Write(ref _sandboxName, storedName.Trim());
        }

        if (meta.TryGetValue(MetaKeyLastRuntimeVmId, out string? storedVmId)
            && Guid.TryParse(storedVmId, out Guid parsedVmId))
        {
            _lastRuntimeVmId = parsedVmId;
        }

        if (meta.TryGetValue(MetaKeyCurrentBootSeq, out string? storedBootSeq)
            && int.TryParse(storedBootSeq, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedBootSeq)
            && parsedBootSeq >= 1)
        {
            Volatile.Write(ref _currentBootSeq, parsedBootSeq);
        }
        else if (TableExistsOnConnection(conn, "processes")
            && ColumnExistsOnConnection(conn, "processes", "boot_seq"))
        {
            using SqliteCommand bootCmd = conn.CreateCommand();
            bootCmd.CommandText = "SELECT COALESCE(MAX(boot_seq), 1) FROM processes;";
            object? scalar = bootCmd.ExecuteScalar();
            long maxBootSeq = scalar is null or DBNull ? 1L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
            Volatile.Write(ref _currentBootSeq, (int)Math.Clamp(maxBootSeq, 1L, int.MaxValue));
        }

        if (meta.TryGetValue(MetaKeyBootInstanceScope, out string? storedBootScope)
            && !string.IsNullOrWhiteSpace(storedBootScope))
        {
            _bootInstanceScope = storedBootScope.Trim();
        }
        else if (_lastRuntimeVmId != Guid.Empty)
        {
            // Preserve the legacy GUID-based instance_key prefix for pre-upgrade hibernated .vmrs resumes.
            _bootInstanceScope = string.Create(CultureInfo.InvariantCulture, $"b:{_lastRuntimeVmId:N}");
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

        if (meta.TryGetValue(MetaKeyLastGuestSignalSequence, out string? storedSignalSeq)
            && long.TryParse(storedSignalSeq, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedSignalSeq))
        {
            _lastGuestSignalSequence = parsedSignalSeq;
        }

        if (meta.TryGetValue(MetaKeyGlobalSequence, out string? storedGlobalSeq)
            && long.TryParse(storedGlobalSeq, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedGlobalSeq))
        {
            Volatile.Write(ref _globalSequence, parsedGlobalSeq);
        }

        if (meta.TryGetValue(MetaKeyHasOfflineScan, out string? storedHasScan))
        {
            bool hasScan = string.Equals(storedHasScan, "1", StringComparison.Ordinal)
                || string.Equals(storedHasScan, "true", StringComparison.OrdinalIgnoreCase);
            Volatile.Write(ref _hasOfflineScanFlag, hasScan ? 1 : 0);
        }

        if (meta.TryGetValue(MetaKeyLastOfflineScanUtc, out string? storedScanUtc)
            && !string.IsNullOrWhiteSpace(storedScanUtc)
            && DateTimeOffset.TryParse(storedScanUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset parsedScanUtc))
        {
            Volatile.Write(ref _lastOfflineScanUtcTicks, parsedScanUtc.UtcTicks);
        }

        if (meta.TryGetValue(MetaKeyLastEventUtc, out string? storedLastEventUtc)
            && !string.IsNullOrWhiteSpace(storedLastEventUtc)
            && DateTimeOffset.TryParse(storedLastEventUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset parsedLastEventUtc))
        {
            Volatile.Write(ref _lastEventUtcTicks, parsedLastEventUtc.UtcTicks);
        }

        if (meta.TryGetValue(MetaKeyForensicHoldActive, out string? storedHold))
        {
            bool active = string.Equals(storedHold, "1", StringComparison.Ordinal)
                || string.Equals(storedHold, "true", StringComparison.OrdinalIgnoreCase);
            Volatile.Write(ref _forensicHoldActiveFlag, active ? 1 : 0);
        }

        if (meta.TryGetValue(MetaKeyForensicHoldReason, out string? storedHoldReason)
            && !string.IsNullOrWhiteSpace(storedHoldReason))
        {
            Volatile.Write(ref _forensicHoldReason, storedHoldReason.Trim());
        }

        if (meta.TryGetValue(MetaKeyHasCoverageGap, out string? storedGap))
        {
            bool hasGap = string.Equals(storedGap, "1", StringComparison.Ordinal)
                || string.Equals(storedGap, "true", StringComparison.OrdinalIgnoreCase);
            Volatile.Write(ref _hasCoverageGapFlag, hasGap ? 1 : 0);
        }

        if (meta.TryGetValue(MetaKeyCoverageGapReason, out string? storedGapReason)
            && !string.IsNullOrWhiteSpace(storedGapReason))
        {
            Volatile.Write(ref _coverageGapReason, storedGapReason.Trim());
        }

        if (meta.TryGetValue(MetaKeyActiveDecisionModelName, out string? storedModelName)
            && !string.IsNullOrWhiteSpace(storedModelName))
        {
            Volatile.Write(ref _activeDecisionModelName, storedModelName.Trim());
        }

        if (meta.TryGetValue(MetaKeyIsUsingOfflineBaseline, out string? storedOfflineBaseline))
        {
            bool isOffline = string.Equals(storedOfflineBaseline, "1", StringComparison.Ordinal)
                || string.Equals(storedOfflineBaseline, "true", StringComparison.OrdinalIgnoreCase);
            Volatile.Write(ref _isUsingOfflineBaselineFlag, isOffline ? 1 : 0);
        }

        if (meta.TryGetValue(MetaKeyDecisionCallBudget, out string? storedBudget)
            && int.TryParse(storedBudget, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedBudget)
            && parsedBudget > 0)
        {
            Volatile.Write(ref _decisionCallBudget, parsedBudget);
        }

        if (meta.TryGetValue(MetaKeyOwnerSid, out string? storedOwnerSid)
            && !string.IsNullOrWhiteSpace(storedOwnerSid))
        {
            _ownerSid = storedOwnerSid.Trim();
        }

        LifecycleMode defaultLifecycle = SandboxId.StartsWith("eph-", StringComparison.OrdinalIgnoreCase)
            ? LifecycleMode.Ephemeral
            : LifecycleMode.Persistent;
        if (meta.TryGetValue(MetaKeyLifecycleMode, out string? storedLifecycle)
            && Enum.TryParse(storedLifecycle, ignoreCase: true, out LifecycleMode parsedLifecycle))
        {
            Volatile.Write(ref _lifecycleModeValue, (int)parsedLifecycle);
        }
        else
        {
            Volatile.Write(ref _lifecycleModeValue, (int)defaultLifecycle);
        }

        if (meta.TryGetValue(MetaKeyIsArchived, out string? storedArchived))
        {
            bool archived = string.Equals(storedArchived, "1", StringComparison.Ordinal)
                || string.Equals(storedArchived, "true", StringComparison.OrdinalIgnoreCase);
            Volatile.Write(ref _isArchivedFlag, archived ? 1 : 0);
        }

        if (meta.TryGetValue(MetaKeyArchivedAtUtc, out string? storedArchivedAt)
            && !string.IsNullOrWhiteSpace(storedArchivedAt)
            && DateTimeOffset.TryParse(storedArchivedAt, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset parsedArchivedAt))
        {
            Volatile.Write(ref _archivedAtUtcTicks, parsedArchivedAt.UtcTicks);
        }

        if (meta.TryGetValue(MetaKeyStartedAtUtc, out string? storedStartedAt)
            && !string.IsNullOrWhiteSpace(storedStartedAt)
            && DateTimeOffset.TryParse(storedStartedAt, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset parsedStartedAt))
        {
            Volatile.Write(ref _startedAtUtcTicks, parsedStartedAt.UtcTicks);
        }

        if (meta.TryGetValue(MetaKeyTemplateName, out string? storedTemplateName)
            && !string.IsNullOrWhiteSpace(storedTemplateName))
        {
            Volatile.Write(ref _templateName, storedTemplateName.Trim());
        }

        if (meta.TryGetValue(MetaKeyLaunchTargetPath, out string? storedLaunchPath)
            && !string.IsNullOrWhiteSpace(storedLaunchPath))
        {
            Volatile.Write(ref _launchTargetPath, storedLaunchPath.Trim());
        }

        if (meta.TryGetValue(MetaKeyLaunchTargetIsDirectory, out string? storedLaunchIsDir))
        {
            bool isDir = string.Equals(storedLaunchIsDir, "1", StringComparison.Ordinal)
                || string.Equals(storedLaunchIsDir, "true", StringComparison.OrdinalIgnoreCase);
            Volatile.Write(ref _launchTargetIsDirectoryFlag, isDir ? 1 : 0);
        }

        if (meta.TryGetValue(MetaKeyIsMonitoringEnabled, out string? storedMonitoringEnabled))
        {
            bool enabled = string.Equals(storedMonitoringEnabled, "1", StringComparison.Ordinal)
                || string.Equals(storedMonitoringEnabled, "true", StringComparison.OrdinalIgnoreCase);
            Volatile.Write(ref _isMonitoringEnabledMetaFlag, enabled ? 1 : 0);
        }

        if (meta.TryGetValue(MetaKeyIsForensicHold, out string? storedForensicHold))
        {
            bool hold = string.Equals(storedForensicHold, "1", StringComparison.Ordinal)
                || string.Equals(storedForensicHold, "true", StringComparison.OrdinalIgnoreCase);
            if (hold)
            {
                Volatile.Write(ref _forensicHoldActiveFlag, 1);
            }
        }
    }

    private void InitializePreparedCommandsLocked()
    {
        _upsertMetaCmd = _connection.CreateCommand();
        _upsertMetaCmd.CommandText = """
            INSERT INTO meta (key, value)
            VALUES (@key, @value)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value;
            """;
        _upsertMetaCmd.Parameters.Add("@key", SqliteType.Text);
        _upsertMetaCmd.Parameters.Add("@value", SqliteType.Text);
        _upsertMetaCmd.Prepare();

        _incrementCounterCmd = _connection.CreateCommand();
        _incrementCounterCmd.CommandText = """
            INSERT INTO sandbox_counters (metric, value)
            VALUES (@metric, MAX(0, @delta))
            ON CONFLICT(metric) DO UPDATE SET value = MAX(0, value + @delta);
            """;
        _incrementCounterCmd.Parameters.Add("@metric", SqliteType.Text);
        _incrementCounterCmd.Parameters.Add("@delta", SqliteType.Integer);
        _incrementCounterCmd.Prepare();

        _insertFileEventCmd = _connection.CreateCommand();
        _insertFileEventCmd.CommandText = """
            INSERT INTO file_events (
                sequence, timestamp_utc, action, path, process_name, process_id,
                size_bytes, sha256, can_extract, source, old_path, process_start_key)
            VALUES (
                @seq, @ts, @action, @path, @procName, @pid,
                @sizeBytes, @sha256, @canExtract, @source, @oldPath, @startKey);
            """;
        _insertFileEventCmd.Parameters.Add("@seq", SqliteType.Integer);
        _insertFileEventCmd.Parameters.Add("@ts", SqliteType.Text);
        _insertFileEventCmd.Parameters.Add("@action", SqliteType.Text);
        _insertFileEventCmd.Parameters.Add("@path", SqliteType.Text);
        _insertFileEventCmd.Parameters.Add("@procName", SqliteType.Text);
        _insertFileEventCmd.Parameters.Add("@pid", SqliteType.Integer);
        _insertFileEventCmd.Parameters.Add("@sizeBytes", SqliteType.Integer);
        _insertFileEventCmd.Parameters.Add("@sha256", SqliteType.Text);
        _insertFileEventCmd.Parameters.Add("@canExtract", SqliteType.Integer);
        _insertFileEventCmd.Parameters.Add("@source", SqliteType.Integer);
        _insertFileEventCmd.Parameters.Add("@oldPath", SqliteType.Text);
        _insertFileEventCmd.Parameters.Add("@startKey", SqliteType.Integer);
        _insertFileEventCmd.Prepare();

        _deleteArtifactCmd = _connection.CreateCommand();
        _deleteArtifactCmd.CommandText = "DELETE FROM artifacts WHERE normalized_path = @path AND is_host_verified = 0;";
        _deleteArtifactCmd.Parameters.Add("@path", SqliteType.Text);
        _deleteArtifactCmd.Prepare();

        _upsertLiveArtifactCmd = _connection.CreateCommand();
        _upsertLiveArtifactCmd.CommandText = """
            INSERT INTO artifacts (
                normalized_path, file_name, initial_action, first_sequence, latest_sequence,
                last_write_utc, size_bytes, sha256, process_name, process_id, can_extract,
                source, is_from_disk_scan, is_host_verified)
            VALUES (
                @path, @fileName, @initialAction, @firstSeq, @latestSeq,
                @lastWrite, @sizeBytes, @sha256, @procName, @pid, @canExtract,
                @source, @isFromDiskScan, @isHostVerified)
            ON CONFLICT(normalized_path) DO UPDATE SET
                initial_action = CASE WHEN excluded.is_host_verified = 1 THEN excluded.initial_action ELSE artifacts.initial_action END,
                latest_sequence = CASE WHEN excluded.latest_sequence > artifacts.latest_sequence THEN excluded.latest_sequence ELSE artifacts.latest_sequence END,
                last_write_utc = CASE WHEN excluded.last_write_utc >= artifacts.last_write_utc THEN excluded.last_write_utc ELSE artifacts.last_write_utc END,
                size_bytes = CASE WHEN excluded.is_host_verified = 1 OR excluded.size_bytes > 0 THEN excluded.size_bytes ELSE artifacts.size_bytes END,
                sha256 = CASE
                    WHEN excluded.sha256 IS NOT NULL AND length(trim(excluded.sha256)) > 0 THEN excluded.sha256
                    WHEN @clearShaOnWrite = 1 THEN NULL
                    ELSE artifacts.sha256
                END,
                process_name = CASE
                    WHEN (@incomingGenericDiskDiff = 0 OR (artifacts.process_id <= 0 AND (artifacts.process_name IS NULL OR length(trim(artifacts.process_name)) = 0)))
                         AND (excluded.process_id > 0 OR (excluded.process_name IS NOT NULL AND length(trim(excluded.process_name)) > 0))
                    THEN excluded.process_name
                    ELSE artifacts.process_name
                END,
                process_id = CASE
                    WHEN (@incomingGenericDiskDiff = 0 OR (artifacts.process_id <= 0 AND (artifacts.process_name IS NULL OR length(trim(artifacts.process_name)) = 0)))
                         AND (excluded.process_id > 0 OR (excluded.process_name IS NOT NULL AND length(trim(excluded.process_name)) > 0))
                    THEN excluded.process_id
                    ELSE artifacts.process_id
                END,
                can_extract = CASE WHEN artifacts.can_extract <> 0 OR excluded.can_extract <> 0 THEN 1 ELSE 0 END,
                source = excluded.source,
                is_from_disk_scan = CASE WHEN artifacts.is_from_disk_scan <> 0 OR excluded.is_from_disk_scan <> 0 THEN 1 ELSE 0 END,
                is_host_verified = CASE WHEN artifacts.is_host_verified <> 0 OR excluded.is_host_verified <> 0 THEN 1 ELSE 0 END
            WHERE artifacts.is_host_verified = 0 OR excluded.is_host_verified = 1;
            """;
        _upsertLiveArtifactCmd.Parameters.Add("@path", SqliteType.Text);
        _upsertLiveArtifactCmd.Parameters.Add("@fileName", SqliteType.Text);
        _upsertLiveArtifactCmd.Parameters.Add("@initialAction", SqliteType.Text);
        _upsertLiveArtifactCmd.Parameters.Add("@firstSeq", SqliteType.Integer);
        _upsertLiveArtifactCmd.Parameters.Add("@latestSeq", SqliteType.Integer);
        _upsertLiveArtifactCmd.Parameters.Add("@lastWrite", SqliteType.Text);
        _upsertLiveArtifactCmd.Parameters.Add("@sizeBytes", SqliteType.Integer);
        _upsertLiveArtifactCmd.Parameters.Add("@sha256", SqliteType.Text);
        _upsertLiveArtifactCmd.Parameters.Add("@procName", SqliteType.Text);
        _upsertLiveArtifactCmd.Parameters.Add("@pid", SqliteType.Integer);
        _upsertLiveArtifactCmd.Parameters.Add("@canExtract", SqliteType.Integer);
        _upsertLiveArtifactCmd.Parameters.Add("@source", SqliteType.Integer);
        _upsertLiveArtifactCmd.Parameters.Add("@isFromDiskScan", SqliteType.Integer);
        _upsertLiveArtifactCmd.Parameters.Add("@clearShaOnWrite", SqliteType.Integer);
        _upsertLiveArtifactCmd.Parameters.Add("@incomingGenericDiskDiff", SqliteType.Integer);
        _upsertLiveArtifactCmd.Parameters.Add("@isHostVerified", SqliteType.Integer);
        _upsertLiveArtifactCmd.Prepare();

        _insertRegistryEventCmd = _connection.CreateCommand();
        _insertRegistryEventCmd.CommandText = """
            INSERT INTO registry_events (
                sequence, timestamp_utc, action, key_path, value_name, value_data,
                process_name, process_id, is_persistence, source, process_start_key)
            VALUES (
                @seq, @ts, @action, @keyPath, @valueName, @valueData,
                @procName, @pid, @isPersistence, @source, @startKey);
            """;
        _insertRegistryEventCmd.Parameters.Add("@seq", SqliteType.Integer);
        _insertRegistryEventCmd.Parameters.Add("@ts", SqliteType.Text);
        _insertRegistryEventCmd.Parameters.Add("@action", SqliteType.Text);
        _insertRegistryEventCmd.Parameters.Add("@keyPath", SqliteType.Text);
        _insertRegistryEventCmd.Parameters.Add("@valueName", SqliteType.Text);
        _insertRegistryEventCmd.Parameters.Add("@valueData", SqliteType.Text);
        _insertRegistryEventCmd.Parameters.Add("@procName", SqliteType.Text);
        _insertRegistryEventCmd.Parameters.Add("@pid", SqliteType.Integer);
        _insertRegistryEventCmd.Parameters.Add("@isPersistence", SqliteType.Integer);
        _insertRegistryEventCmd.Parameters.Add("@source", SqliteType.Integer);
        _insertRegistryEventCmd.Parameters.Add("@startKey", SqliteType.Integer);
        _insertRegistryEventCmd.Prepare();

        _insertNetworkEventCmd = _connection.CreateCommand();
        _insertNetworkEventCmd.CommandText = """
            INSERT INTO network_events (
                sequence, timestamp_utc, protocol, remote_endpoint, domain_name, remote_port,
                process_name, process_id, is_blocked, bytes_sent, source, process_start_key)
            VALUES (
                @seq, @ts, @protocol, @endpoint, @domain, @port,
                @procName, @pid, @isBlocked, @bytesSent, @source, @startKey);
            """;
        _insertNetworkEventCmd.Parameters.Add("@seq", SqliteType.Integer);
        _insertNetworkEventCmd.Parameters.Add("@ts", SqliteType.Text);
        _insertNetworkEventCmd.Parameters.Add("@protocol", SqliteType.Text);
        _insertNetworkEventCmd.Parameters.Add("@endpoint", SqliteType.Text);
        _insertNetworkEventCmd.Parameters.Add("@domain", SqliteType.Text);
        _insertNetworkEventCmd.Parameters.Add("@port", SqliteType.Integer);
        _insertNetworkEventCmd.Parameters.Add("@procName", SqliteType.Text);
        _insertNetworkEventCmd.Parameters.Add("@pid", SqliteType.Integer);
        _insertNetworkEventCmd.Parameters.Add("@isBlocked", SqliteType.Integer);
        _insertNetworkEventCmd.Parameters.Add("@bytesSent", SqliteType.Integer);
        _insertNetworkEventCmd.Parameters.Add("@source", SqliteType.Integer);
        _insertNetworkEventCmd.Parameters.Add("@startKey", SqliteType.Integer);
        _insertNetworkEventCmd.Prepare();

        _insertApiEventCmd = _connection.CreateCommand();
        _insertApiEventCmd.CommandText = """
            INSERT INTO api_events (
                sequence, timestamp_utc, api_id, category, api_name, module_name,
                arguments_summary, return_status, process_name, process_id, thread_id,
                process_start_key, caller_trust_tier, caller_module, flags, detail, source, category_code)
            VALUES (
                @seq, @ts, @apiId, @category, @apiName, @moduleName,
                @argsSummary, @returnStatus, @procName, @pid, @tid,
                @startKey, @trustTier, @callerModule, @flags, @detail, @source, @categoryCode);
            """;
        _insertApiEventCmd.Parameters.Add("@seq", SqliteType.Integer);
        _insertApiEventCmd.Parameters.Add("@ts", SqliteType.Text);
        _insertApiEventCmd.Parameters.Add("@apiId", SqliteType.Integer);
        _insertApiEventCmd.Parameters.Add("@category", SqliteType.Text);
        _insertApiEventCmd.Parameters.Add("@apiName", SqliteType.Text);
        _insertApiEventCmd.Parameters.Add("@moduleName", SqliteType.Text);
        _insertApiEventCmd.Parameters.Add("@argsSummary", SqliteType.Text);
        _insertApiEventCmd.Parameters.Add("@returnStatus", SqliteType.Text);
        _insertApiEventCmd.Parameters.Add("@procName", SqliteType.Text);
        _insertApiEventCmd.Parameters.Add("@pid", SqliteType.Integer);
        _insertApiEventCmd.Parameters.Add("@tid", SqliteType.Integer);
        _insertApiEventCmd.Parameters.Add("@startKey", SqliteType.Integer);
        _insertApiEventCmd.Parameters.Add("@trustTier", SqliteType.Integer);
        _insertApiEventCmd.Parameters.Add("@callerModule", SqliteType.Text);
        _insertApiEventCmd.Parameters.Add("@flags", SqliteType.Integer);
        _insertApiEventCmd.Parameters.Add("@detail", SqliteType.Text);
        _insertApiEventCmd.Parameters.Add("@source", SqliteType.Integer);
        _insertApiEventCmd.Parameters.Add("@categoryCode", SqliteType.Integer);
        _insertApiEventCmd.Prepare();

        _insertSecuritySignalCmd = _connection.CreateCommand();
        _insertSecuritySignalCmd.CommandText = """
            INSERT INTO security_signals (
                sequence, timestamp_utc, signal_code, category, severity, trust_level,
                score, summary, detail, process_name, process_id, process_start_key, source)
            VALUES (
                @seq, @ts, @signalCode, @category, @severity, @trustLevel,
                @score, @summary, @detail, @procName, @pid, @startKey, @source);
            """;
        _insertSecuritySignalCmd.Parameters.Add("@seq", SqliteType.Integer);
        _insertSecuritySignalCmd.Parameters.Add("@ts", SqliteType.Text);
        _insertSecuritySignalCmd.Parameters.Add("@signalCode", SqliteType.Text);
        _insertSecuritySignalCmd.Parameters.Add("@category", SqliteType.Text);
        _insertSecuritySignalCmd.Parameters.Add("@severity", SqliteType.Integer);
        _insertSecuritySignalCmd.Parameters.Add("@trustLevel", SqliteType.Integer);
        _insertSecuritySignalCmd.Parameters.Add("@score", SqliteType.Integer);
        _insertSecuritySignalCmd.Parameters.Add("@summary", SqliteType.Text);
        _insertSecuritySignalCmd.Parameters.Add("@detail", SqliteType.Text);
        _insertSecuritySignalCmd.Parameters.Add("@procName", SqliteType.Text);
        _insertSecuritySignalCmd.Parameters.Add("@pid", SqliteType.Integer);
        _insertSecuritySignalCmd.Parameters.Add("@startKey", SqliteType.Integer);
        _insertSecuritySignalCmd.Parameters.Add("@source", SqliteType.Integer);
        _insertSecuritySignalCmd.Prepare();

        _insertHealthMetricCmd = _connection.CreateCommand();
        _insertHealthMetricCmd.CommandText = """
            INSERT INTO telemetry_health_metrics (
                timestamp_utc, session_name, events_lost, rt_buffers_lost,
                ring_dropped, hook_ring_dropped, bulk_shedding_active, detail)
            VALUES (
                @ts, @sessionName, @eventsLost, @rtBuffersLost,
                @ringDropped, @hookRingDropped, @bulkShedding, @detail);
            """;
        _insertHealthMetricCmd.Parameters.Add("@ts", SqliteType.Text);
        _insertHealthMetricCmd.Parameters.Add("@sessionName", SqliteType.Text);
        _insertHealthMetricCmd.Parameters.Add("@eventsLost", SqliteType.Integer);
        _insertHealthMetricCmd.Parameters.Add("@rtBuffersLost", SqliteType.Integer);
        _insertHealthMetricCmd.Parameters.Add("@ringDropped", SqliteType.Integer);
        _insertHealthMetricCmd.Parameters.Add("@hookRingDropped", SqliteType.Integer);
        _insertHealthMetricCmd.Parameters.Add("@bulkShedding", SqliteType.Integer);
        _insertHealthMetricCmd.Parameters.Add("@detail", SqliteType.Text);
        _insertHealthMetricCmd.Prepare();

        InitializeUnifiedPreparedCommandsLocked();
    }

    private void DisposePreparedCommandsLocked()
    {
        DisposeUnifiedPreparedCommandsLocked();
        _upsertMetaCmd?.Dispose();
        _upsertMetaCmd = null;
        _incrementCounterCmd?.Dispose();
        _incrementCounterCmd = null;
        _insertFileEventCmd?.Dispose();
        _insertFileEventCmd = null;
        _deleteArtifactCmd?.Dispose();
        _deleteArtifactCmd = null;
        _upsertLiveArtifactCmd?.Dispose();
        _upsertLiveArtifactCmd = null;
        _insertRegistryEventCmd?.Dispose();
        _insertRegistryEventCmd = null;
        _insertNetworkEventCmd?.Dispose();
        _insertNetworkEventCmd = null;
        _insertApiEventCmd?.Dispose();
        _insertApiEventCmd = null;
        _insertSecuritySignalCmd?.Dispose();
        _insertSecuritySignalCmd = null;
        _insertHealthMetricCmd?.Dispose();
        _insertHealthMetricCmd = null;
    }

    private void UpsertMetaLocked(SqliteTransaction tx, string key, string? value)
    {
        if (_upsertMetaCmd is not null)
        {
            _upsertMetaCmd.Transaction = tx;
            _upsertMetaCmd.Parameters[0].Value = key;
            _upsertMetaCmd.Parameters[1].Value = ToDbValue(value);
            _upsertMetaCmd.ExecuteNonQuery();
            _upsertMetaCmd.Transaction = null;
            return;
        }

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

    private void IncrementCounterLocked(SqliteTransaction tx, string metric, long delta)
    {
        if (delta == 0)
        {
            return;
        }

        if (_incrementCounterCmd is not null)
        {
            _incrementCounterCmd.Transaction = tx;
            try
            {
                _incrementCounterCmd.Parameters[0].Value = metric;
                _incrementCounterCmd.Parameters[1].Value = delta;
                _incrementCounterCmd.ExecuteNonQuery();
            }
            finally
            {
                _incrementCounterCmd.Transaction = null;
            }

            return;
        }

        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO sandbox_counters (metric, value)
            VALUES (@metric, MAX(0, @delta))
            ON CONFLICT(metric) DO UPDATE SET value = MAX(0, value + @delta);
            """;
        cmd.Parameters.AddWithValue("@metric", metric);
        cmd.Parameters.AddWithValue("@delta", delta);
        cmd.ExecuteNonQuery();
    }

    private void UpdateLastEventUtcIfNewerLocked(
        SqliteTransaction tx,
        long candidateTicks,
        ref long txLastEventUtcTicks)
    {
        if (candidateTicks <= 0 || candidateTicks > DateTime.MaxValue.Ticks)
        {
            return;
        }

        if (candidateTicks <= txLastEventUtcTicks)
        {
            return;
        }

        txLastEventUtcTicks = candidateTicks;
        UpsertMetaLocked(tx, MetaKeyLastEventUtc, FormatUtc(FromUtcTicks(candidateTicks)));
    }

    private int MarkRunningProcessesExitedLocked(
        SqliteTransaction tx,
        DateTimeOffset exitedAtUtc,
        ref long txGlobalSeq,
        ref bool processRevisionDirty)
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
            txGlobalSeq++;
            processRevisionDirty = true;
        }

        return rowsChanged;
    }

    private int MergeProcessesLocked(
        SqliteTransaction tx,
        IReadOnlyList<TelemetryProcessRecord> processes,
        int effectiveBootSeq,
        string bootInstanceScope,
        ref long estimatedBatchBytes,
        ref long maxBatchEventTicks,
        ref bool processRevisionDirty)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO processes (
                instance_key, process_id, parent_process_id,
                process_start_key, parent_process_start_key, creator_process_id, creation_method,
                image_name, image_path, command_line,
                started_at_ticks, exited_at_ticks, exit_code, is_alive, is_tracked_root, source, boot_seq)
            VALUES (
                @instanceKey, @pid, @ppid,
                @startKey, @parentStartKey, @creatorPid, @creationMethod,
                @imgName, @imgPath, @cmdLine,
                @startedAtTicks, @exitedAtTicks, @exitCode, @isAlive, @isRoot, @source, @bootSeq)
            ON CONFLICT(instance_key) DO UPDATE SET
                process_id = excluded.process_id,
                parent_process_id = CASE WHEN excluded.parent_process_id > 0 THEN excluded.parent_process_id ELSE processes.parent_process_id END,
                process_start_key = CASE WHEN excluded.process_start_key <> 0 THEN excluded.process_start_key ELSE processes.process_start_key END,
                parent_process_start_key = CASE WHEN excluded.parent_process_start_key <> 0 THEN excluded.parent_process_start_key ELSE processes.parent_process_start_key END,
                creator_process_id = CASE WHEN excluded.creator_process_id > 0 THEN excluded.creator_process_id ELSE processes.creator_process_id END,
                creation_method = CASE WHEN excluded.creation_method IS NOT NULL AND length(trim(excluded.creation_method)) > 0 THEN excluded.creation_method ELSE processes.creation_method END,
                image_name = CASE
                    WHEN length(trim(excluded.image_name)) > 0
                         AND (excluded.image_name NOT LIKE 'pid-%' OR processes.image_name = '' OR processes.image_name LIKE 'pid-%')
                    THEN excluded.image_name
                    ELSE processes.image_name
                END,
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
                OR (excluded.parent_process_start_key <> 0 AND processes.parent_process_start_key IS NOT excluded.parent_process_start_key)
                OR (excluded.creator_process_id > 0 AND processes.creator_process_id IS NOT excluded.creator_process_id)
                OR (excluded.creation_method IS NOT NULL AND length(trim(excluded.creation_method)) > 0 AND processes.creation_method IS NOT excluded.creation_method)
                OR (length(trim(excluded.image_name)) > 0
                    AND (excluded.image_name NOT LIKE 'pid-%' OR processes.image_name = '' OR processes.image_name LIKE 'pid-%')
                    AND processes.image_name IS NOT excluded.image_name)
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
        SqliteParameter pBootSeq = cmd.Parameters.Add("@bootSeq", SqliteType.Integer);
        int normalizedBootSeq = Math.Max(1, effectiveBootSeq);

        int changedCount = 0;
        bool promotedAny = false;
        int limit = Math.Min(processes.Count, MaxBatchProcesses);
        for (int i = 0; i < limit; i++)
        {
            TelemetryProcessRecord incoming = processes[i];
            long startedAtTicks = incoming.StartedAtUtc.UtcTicks;
            string instanceKey = ResolveProcessInstanceKeyLocked(
                tx,
                incoming,
                startedAtTicks,
                bootInstanceScope,
                out bool promoted);
            if (promoted)
            {
                promotedAny = true;
            }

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
            pSource.Value = (int)ClampGuestTelemetrySource(incoming.Source);
            pBootSeq.Value = normalizedBootSeq;

            int delta = cmd.ExecuteNonQuery();
            if (delta > 0)
            {
                changedCount += delta;
                if (startedAtTicks > maxBatchEventTicks)
                {
                    maxBatchEventTicks = startedAtTicks;
                }

                if (incoming.ExitedAtUtc.HasValue && incoming.ExitedAtUtc.Value.UtcTicks > maxBatchEventTicks)
                {
                    maxBatchEventTicks = incoming.ExitedAtUtc.Value.UtcTicks;
                }

                estimatedBatchBytes += 128L
                    + instanceKey.Length
                    + imageName.Length
                    + (creationMethod?.Length ?? 0)
                    + (imagePath?.Length ?? 0)
                    + (commandLine?.Length ?? 0);
            }
        }

        if (changedCount > 0 || promotedAny)
        {
            if (changedCount > 0)
            {
                EnforceMaxProcessRowsLocked(tx);
            }

            processRevisionDirty = true;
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
        long startedAtTicks,
        string bootInstanceScope,
        out bool promoted)
    {
        promoted = false;
        bool hasBootScope = !string.IsNullOrEmpty(bootInstanceScope);
        if (incoming.ProcessStartKey > 0)
        {
            string canonicalKey = hasBootScope
                ? string.Create(CultureInfo.InvariantCulture, $"{bootInstanceScope}:k:{incoming.ProcessStartKey}")
                : string.Create(CultureInfo.InvariantCulture, $"k:{incoming.ProcessStartKey}");

            // Promote any provisional pre-ETW row (process_start_key = 0) for the same PID in this boot
            // scope into the canonical ProcessStartKey row so directly launched processes never appear twice.
            if (incoming.ProcessId > 0)
            {
                promoted = PromoteProvisionalProcessRowLocked(
                    tx,
                    incoming,
                    startedAtTicks,
                    canonicalKey,
                    hasBootScope,
                    bootInstanceScope);
            }

            return canonicalKey;
        }

        if (incoming.ProcessId > 0)
        {
            // If an alive canonical ProcessStartKey row already exists for this PID (with compatible
            // image_name) in this boot scope, reuse it instead of spawning a duplicate provisional
            // p:<pid>:<ticks> row. Restricting to is_alive = 1 + compatible image_name prevents PID
            // reuse (even if a prior process missed ProcessStop) from hijacking an unrelated row.
            using SqliteCommand findCanonicalCmd = _connection.CreateCommand();
            findCanonicalCmd.Transaction = tx;
            findCanonicalCmd.CommandText = hasBootScope
                ? """
                  SELECT instance_key
                  FROM processes
                  WHERE process_id = @pid
                    AND process_start_key <> 0
                    AND is_alive = 1
                    AND instance_key LIKE @bootPrefix
                    AND (image_name = '' OR image_name LIKE 'pid-%' OR @imageName = '' OR @imageName LIKE 'pid-%' OR image_name = @imageName COLLATE NOCASE)
                  ORDER BY started_at_ticks DESC
                  LIMIT 1;
                  """
                : """
                  SELECT instance_key
                  FROM processes
                  WHERE process_id = @pid
                    AND process_start_key <> 0
                    AND is_alive = 1
                    AND (image_name = '' OR image_name LIKE 'pid-%' OR @imageName = '' OR @imageName LIKE 'pid-%' OR image_name = @imageName COLLATE NOCASE)
                  ORDER BY started_at_ticks DESC
                  LIMIT 1;
                  """;
            findCanonicalCmd.Parameters.AddWithValue("@pid", incoming.ProcessId);
            findCanonicalCmd.Parameters.AddWithValue("@imageName", incoming.ImageName ?? string.Empty);
            if (hasBootScope)
            {
                findCanonicalCmd.Parameters.AddWithValue("@bootPrefix", $"{bootInstanceScope}:%");
            }

            object? canonicalExisting = findCanonicalCmd.ExecuteScalar();
            if (canonicalExisting is string canonicalStr && !string.IsNullOrEmpty(canonicalStr))
            {
                return canonicalStr;
            }
        }

        if (startedAtTicks > 0)
        {
            return hasBootScope
                ? string.Create(CultureInfo.InvariantCulture, $"{bootInstanceScope}:p:{incoming.ProcessId}:{startedAtTicks}")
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
                findCmd.Parameters.AddWithValue("@bootPrefix", $"{bootInstanceScope}:%");
            }

            object? existingKey = findCmd.ExecuteScalar();
            if (existingKey is string existingStr && !string.IsNullOrEmpty(existingStr))
            {
                return existingStr;
            }
        }

        return hasBootScope
            ? string.Create(CultureInfo.InvariantCulture, $"{bootInstanceScope}:p:{incoming.ProcessId}:0")
            : string.Create(CultureInfo.InvariantCulture, $"p:{incoming.ProcessId}:0");
    }

    private bool PromoteProvisionalProcessRowLocked(
        SqliteTransaction tx,
        TelemetryProcessRecord incoming,
        long startedAtTicks,
        string canonicalKey,
        bool hasBootScope,
        string bootInstanceScope)
    {
        const long FastExitMergeWindowTicks = 5L * TimeSpan.TicksPerSecond;

        using SqliteCommand findProvCmd = _connection.CreateCommand();
        findProvCmd.Transaction = tx;
        findProvCmd.CommandText = hasBootScope
            ? """
              SELECT instance_key
              FROM processes
              WHERE process_id = @pid
                AND process_start_key = 0
                AND instance_key LIKE @bootPrefix
                AND (image_name = '' OR image_name LIKE 'pid-%' OR @imageName = '' OR @imageName LIKE 'pid-%' OR image_name = @imageName COLLATE NOCASE)
                AND (is_alive = 1 OR ABS(started_at_ticks - @startedTicks) <= @mergeWindow)
              ORDER BY is_alive DESC, started_at_ticks DESC
              LIMIT 1;
              """
            : """
              SELECT instance_key
              FROM processes
              WHERE process_id = @pid
                AND process_start_key = 0
                AND (image_name = '' OR image_name LIKE 'pid-%' OR @imageName = '' OR @imageName LIKE 'pid-%' OR image_name = @imageName COLLATE NOCASE)
                AND (is_alive = 1 OR ABS(started_at_ticks - @startedTicks) <= @mergeWindow)
              ORDER BY is_alive DESC, started_at_ticks DESC
              LIMIT 1;
              """;
        findProvCmd.Parameters.AddWithValue("@pid", incoming.ProcessId);
        findProvCmd.Parameters.AddWithValue("@imageName", incoming.ImageName ?? string.Empty);
        findProvCmd.Parameters.AddWithValue("@startedTicks", startedAtTicks);
        findProvCmd.Parameters.AddWithValue("@mergeWindow", FastExitMergeWindowTicks);
        if (hasBootScope)
        {
            findProvCmd.Parameters.AddWithValue("@bootPrefix", $"{bootInstanceScope}:%");
        }

        object? provObj = findProvCmd.ExecuteScalar();
        if (provObj is not string provKey
            || string.IsNullOrEmpty(provKey)
            || string.Equals(provKey, canonicalKey, StringComparison.Ordinal))
        {
            return false;
        }

        using SqliteCommand existsCmd = _connection.CreateCommand();
        existsCmd.Transaction = tx;
        existsCmd.CommandText = "SELECT 1 FROM processes WHERE instance_key = @canonicalKey LIMIT 1;";
        existsCmd.Parameters.AddWithValue("@canonicalKey", canonicalKey);
        bool canonicalAlreadyExists = existsCmd.ExecuteScalar() is not null;

        if (!canonicalAlreadyExists)
        {
            using SqliteCommand renameCmd = _connection.CreateCommand();
            renameCmd.Transaction = tx;
            renameCmd.CommandText = """
                UPDATE processes SET instance_key = @canonicalKey WHERE instance_key = @provKey;
                UPDATE OR IGNORE process_signal_rollups SET instance_key = @canonicalKey WHERE instance_key = @provKey;
                DELETE FROM process_signal_rollups WHERE instance_key = @provKey;
                INSERT INTO static_profiles (
                    profile_key, subject_kind, source_kind, process_start_key, normalized_path,
                    signature_trust_tier, signature_valid, verified_publisher_org, signature_anomalies,
                    is_lolbin, is_mixed_trust_lineage, installer_marker, format_kind, architecture,
                    file_size_bytes, max_entropy, overlay_size_bytes, overlay_entropy, import_count,
                    export_count, imphash_md5, packer_or_runtime_tag, structural_flags, capability_bits,
                    capabilities_json, attck_ids_json, sha256, updated_utc)
                SELECT
                    'proc:' || @canonicalKey, subject_kind, source_kind, process_start_key, normalized_path,
                    signature_trust_tier, signature_valid, verified_publisher_org, signature_anomalies,
                    is_lolbin, is_mixed_trust_lineage, installer_marker, format_kind, architecture,
                    file_size_bytes, max_entropy, overlay_size_bytes, overlay_entropy, import_count,
                    export_count, imphash_md5, packer_or_runtime_tag, structural_flags, capability_bits,
                    capabilities_json, attck_ids_json, sha256, updated_utc
                FROM static_profiles
                WHERE profile_key = 'proc:' || @provKey
                ON CONFLICT(profile_key) DO UPDATE SET
                    source_kind = MAX(static_profiles.source_kind, excluded.source_kind),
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
                DELETE FROM static_profiles WHERE profile_key = 'proc:' || @provKey;
                """;
            renameCmd.Parameters.AddWithValue("@canonicalKey", canonicalKey);
            renameCmd.Parameters.AddWithValue("@provKey", provKey);
            _ = renameCmd.ExecuteNonQuery();
            return true;
        }

        int provIsRoot = 0;
        int provPpid = 0;
        int provCreatorPid = 0;
        string? provCreationMethod = null;
        string? provImagePath = null;
        string? provCommandLine = null;

        using (SqliteCommand readProvCmd = _connection.CreateCommand())
        {
            readProvCmd.Transaction = tx;
            readProvCmd.CommandText = """
                SELECT is_tracked_root, parent_process_id, creator_process_id, creation_method, image_path, command_line
                FROM processes
                WHERE instance_key = @provKey
                LIMIT 1;
                """;
            readProvCmd.Parameters.AddWithValue("@provKey", provKey);
            using SqliteDataReader reader = readProvCmd.ExecuteReader();
            if (reader.Read())
            {
                provIsRoot = reader.IsDBNull(0) ? 0 : reader.GetInt32(0);
                provPpid = reader.IsDBNull(1) ? 0 : reader.GetInt32(1);
                provCreatorPid = reader.IsDBNull(2) ? 0 : reader.GetInt32(2);
                provCreationMethod = reader.IsDBNull(3) ? null : reader.GetString(3);
                provImagePath = reader.IsDBNull(4) ? null : reader.GetString(4);
                provCommandLine = reader.IsDBNull(5) ? null : reader.GetString(5);
            }
        }

        using SqliteCommand mergeRootCmd = _connection.CreateCommand();
        mergeRootCmd.Transaction = tx;
        mergeRootCmd.CommandText = """
            UPDATE processes
            SET
                is_tracked_root = (is_tracked_root OR @provIsRoot),
                parent_process_id = CASE WHEN parent_process_id <= 0 AND @provPpid > 0 THEN @provPpid ELSE parent_process_id END,
                creator_process_id = CASE WHEN creator_process_id <= 0 AND @provCreatorPid > 0 THEN @provCreatorPid ELSE creator_process_id END,
                creation_method = CASE WHEN (creation_method IS NULL OR length(trim(creation_method)) = 0) AND @provCreationMethod IS NOT NULL AND length(trim(@provCreationMethod)) > 0 THEN @provCreationMethod ELSE creation_method END,
                image_path = CASE WHEN (image_path IS NULL OR length(trim(image_path)) = 0) AND @provImagePath IS NOT NULL AND length(trim(@provImagePath)) > 0 THEN @provImagePath ELSE image_path END,
                command_line = CASE WHEN (command_line IS NULL OR length(trim(command_line)) = 0) AND @provCommandLine IS NOT NULL AND length(trim(@provCommandLine)) > 0 THEN @provCommandLine ELSE command_line END
            WHERE instance_key = @canonicalKey;
            UPDATE OR IGNORE process_signal_rollups SET instance_key = @canonicalKey WHERE instance_key = @provKey;
            DELETE FROM process_signal_rollups WHERE instance_key = @provKey;
            INSERT INTO static_profiles (
                profile_key, subject_kind, source_kind, process_start_key, normalized_path,
                signature_trust_tier, signature_valid, verified_publisher_org, signature_anomalies,
                is_lolbin, is_mixed_trust_lineage, installer_marker, format_kind, architecture,
                file_size_bytes, max_entropy, overlay_size_bytes, overlay_entropy, import_count,
                export_count, imphash_md5, packer_or_runtime_tag, structural_flags, capability_bits,
                capabilities_json, attck_ids_json, sha256, updated_utc)
            SELECT
                'proc:' || @canonicalKey, subject_kind, source_kind, process_start_key, normalized_path,
                signature_trust_tier, signature_valid, verified_publisher_org, signature_anomalies,
                is_lolbin, is_mixed_trust_lineage, installer_marker, format_kind, architecture,
                file_size_bytes, max_entropy, overlay_size_bytes, overlay_entropy, import_count,
                export_count, imphash_md5, packer_or_runtime_tag, structural_flags, capability_bits,
                capabilities_json, attck_ids_json, sha256, updated_utc
            FROM static_profiles
            WHERE profile_key = 'proc:' || @provKey
            ON CONFLICT(profile_key) DO UPDATE SET
                source_kind = MAX(static_profiles.source_kind, excluded.source_kind),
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
            DELETE FROM static_profiles WHERE profile_key = 'proc:' || @provKey;
            DELETE FROM processes WHERE instance_key = @provKey;
            """;
        mergeRootCmd.Parameters.AddWithValue("@canonicalKey", canonicalKey);
        mergeRootCmd.Parameters.AddWithValue("@provKey", provKey);
        mergeRootCmd.Parameters.AddWithValue("@provIsRoot", provIsRoot);
        mergeRootCmd.Parameters.AddWithValue("@provPpid", provPpid);
        mergeRootCmd.Parameters.AddWithValue("@provCreatorPid", provCreatorPid);
        mergeRootCmd.Parameters.AddWithValue("@provCreationMethod", ToDbValue(provCreationMethod));
        mergeRootCmd.Parameters.AddWithValue("@provImagePath", ToDbValue(provImagePath));
        mergeRootCmd.Parameters.AddWithValue("@provCommandLine", ToDbValue(provCommandLine));
        _ = mergeRootCmd.ExecuteNonQuery();
        return true;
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
        ref long maxMergedSequence,
        ref long txGlobalSeq,
        ref long estimatedBatchBytes,
        ref long maxBatchEventTicks)
    {
        SqliteCommand cmd = _insertFileEventCmd!;
        cmd.Transaction = tx;
        Dictionary<string, CoalescedArtifactMutation>? artifactMutations = null;

        int inserted = 0;
        int limit = Math.Min(files.Count, MaxBatchFileEvents);
        try
        {
            for (int i = 0; i < limit; i++)
            {
                TelemetryFileEvent ev = files[i];
                if (ev.Sequence <= previousGuestSequence)
                {
                    continue;
                }

                long globalSeq = ++txGlobalSeq;
                if (ev.Sequence > maxMergedSequence)
                {
                    maxMergedSequence = ev.Sequence;
                }

                string action = TruncateNonNull(ev.Action, MaxCreationMethodChars);
                string path = TruncateNonNull(ev.Path, MaxPathChars);
                string? procName = TruncateNullable(ev.ProcessName, MaxImageNameChars);
                string? sha256 = TruncateNullable(ev.Sha256, MaxCreationMethodChars);
                string? oldPath = TruncateNullable(ev.OldPath, MaxPathChars);
                TelemetrySource clampedSource = ClampGuestTelemetrySource(ev.Source);

                cmd.Parameters[0].Value = globalSeq;
                cmd.Parameters[1].Value = FormatUtc(ev.TimestampUtc);
                cmd.Parameters[2].Value = action;
                cmd.Parameters[3].Value = path;
                cmd.Parameters[4].Value = ToDbValue(procName);
                cmd.Parameters[5].Value = ev.ProcessId;
                cmd.Parameters[6].Value = ev.SizeBytes;
                cmd.Parameters[7].Value = ToDbValue(sha256);
                cmd.Parameters[8].Value = ev.CanExtract ? 1 : 0;
                cmd.Parameters[9].Value = (int)clampedSource;
                cmd.Parameters[10].Value = ToDbValue(oldPath);
                cmd.Parameters[11].Value = unchecked((long)ev.ProcessStartKey);
                cmd.ExecuteNonQuery();

                ProjectFileEventToUnifiedLocked(
                    tx,
                    globalSeq,
                    ev.TimestampUtc,
                    action,
                    path,
                    oldPath,
                    procName,
                    ev.ProcessId,
                    ev.ProcessStartKey,
                    ev.SizeBytes,
                    sha256,
                    ev.CanExtract,
                    clampedSource);
                IncrementTimelineDensityLocked(tx, ev.TimestampUtc, fileDelta: 1);

                CoalesceLiveArtifactMutation(
                    ref artifactMutations,
                    action,
                    path,
                    ev.TimestampUtc,
                    ev.SizeBytes,
                    sha256,
                    procName,
                    ev.ProcessId,
                    ev.CanExtract,
                    clampedSource,
                    globalSeq,
                    isHostVerified: false);

                if (ev.TimestampUtc.UtcTicks > maxBatchEventTicks)
                {
                    maxBatchEventTicks = ev.TimestampUtc.UtcTicks;
                }

                inserted++;
                estimatedBatchBytes += 128L + action.Length + path.Length + (procName?.Length ?? 0) + (sha256?.Length ?? 0) + (oldPath?.Length ?? 0);
            }
        }
        finally
        {
            cmd.Transaction = null;
        }

        if (inserted > 0)
        {
            IncrementCounterLocked(tx, CounterMetricFiles, inserted);
        }

        if (artifactMutations is { Count: > 0 })
        {
            FlushCoalescedArtifactMutationsLocked(tx, artifactMutations);
        }

        return inserted;
    }

    private static void CoalesceLiveArtifactMutation(
        ref Dictionary<string, CoalescedArtifactMutation>? mutations,
        string rawAction,
        string rawPath,
        DateTimeOffset timestampUtc,
        long sizeBytes,
        string? sha256,
        string? processName,
        int processId,
        bool canExtract,
        TelemetrySource source,
        long sequence,
        bool isHostVerified)
    {
        if (!TryNormalizeConcreteDrivePath(rawPath, out string normalizedPath))
        {
            return;
        }

        string action = rawAction.Trim().ToUpperInvariant();
        if (action is "DELETED" or "DELETE")
        {
            mutations ??= new Dictionary<string, CoalescedArtifactMutation>(StringComparer.OrdinalIgnoreCase);
            if (!mutations.TryGetValue(normalizedPath, out CoalescedArtifactMutation? delEntry))
            {
                delEntry = new CoalescedArtifactMutation();
                mutations[normalizedPath] = delEntry;
            }
            else if (delEntry.IsHostVerified && !isHostVerified)
            {
                return;
            }

            delEntry.IsDeleted = true;
            delEntry.DeleteBeforeUpsert = false;
            return;
        }

        if (action is not ("CREATED" or "CREATE" or "MODIFIED" or "MODIFY" or "WRITE" or "RENAMED" or "RENAME" or "MEMORYCAPTURE"))
        {
            return;
        }

        string fileName = Path.GetFileName(normalizedPath);
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return;
        }

        bool incomingIsGenericDiskDiff = source == TelemetrySource.DiskDiff && processId <= 0;
        string? incomingProcessName = incomingIsGenericDiskDiff
            && string.Equals(processName, "DiskDiff", StringComparison.OrdinalIgnoreCase)
            ? null
            : processName;
        string? incomingSha = string.IsNullOrWhiteSpace(sha256) ? null : sha256;
        bool clearsShaOnWrite = incomingSha is null
            && source != TelemetrySource.DiskDiff
            && action is "MODIFIED" or "MODIFY" or "WRITE" or "CREATED" or "CREATE";

        mutations ??= new Dictionary<string, CoalescedArtifactMutation>(StringComparer.OrdinalIgnoreCase);
        if (!mutations.TryGetValue(normalizedPath, out CoalescedArtifactMutation? entry) || entry.IsDeleted)
        {
            bool wasDeletedInBatch = entry is { IsDeleted: true };
            entry = new CoalescedArtifactMutation
            {
                IsDeleted = false,
                DeleteBeforeUpsert = wasDeletedInBatch,
                FileName = fileName,
                InitialAction = action switch
                {
                    "CREATED" or "CREATE" => "Created",
                    "RENAMED" or "RENAME" => "Renamed",
                    "MEMORYCAPTURE" => "MemoryCapture",
                    _ => "Modified",
                },
                FirstSequence = sequence,
                LatestSequence = sequence,
                LastWriteUtc = timestampUtc,
                SizeBytes = sizeBytes,
                Sha256 = incomingSha,
                ClearShaOnWrite = clearsShaOnWrite,
                ProcessName = incomingProcessName,
                ProcessId = processId,
                IncomingGenericDiskDiff = incomingIsGenericDiskDiff,
                CanExtract = canExtract,
                Source = source,
                IsFromDiskScan = source == TelemetrySource.DiskDiff,
                IsHostVerified = isHostVerified,
            };
            mutations[normalizedPath] = entry;
            return;
        }

        if (entry.IsHostVerified && !isHostVerified)
        {
            return;
        }

        if (timestampUtc >= entry.LastWriteUtc)
        {
            entry.LastWriteUtc = timestampUtc;
        }

        if (sequence > entry.LatestSequence)
        {
            entry.LatestSequence = sequence;
        }

        if (sizeBytes > 0)
        {
            entry.SizeBytes = sizeBytes;
        }

        if (incomingSha is not null)
        {
            entry.Sha256 = incomingSha;
            entry.ClearShaOnWrite = false;
        }
        else if (clearsShaOnWrite)
        {
            entry.Sha256 = null;
            entry.ClearShaOnWrite = true;
        }

        bool entryHasAttribution = entry.ProcessId > 0 || !string.IsNullOrWhiteSpace(entry.ProcessName);
        if ((!incomingIsGenericDiskDiff || !entryHasAttribution)
            && (!string.IsNullOrWhiteSpace(incomingProcessName) || processId > 0))
        {
            entry.ProcessName = incomingProcessName;
            entry.ProcessId = processId;
            entry.IncomingGenericDiskDiff = incomingIsGenericDiskDiff;
        }

        entry.CanExtract |= canExtract;
        entry.Source = source;
        entry.IsFromDiskScan |= source == TelemetrySource.DiskDiff;
        entry.IsHostVerified |= isHostVerified;
    }

    private void FlushCoalescedArtifactMutationsLocked(
        SqliteTransaction tx,
        Dictionary<string, CoalescedArtifactMutation> mutations)
    {
        SqliteCommand deleteCmd = _deleteArtifactCmd!;
        SqliteCommand upsertCmd = _upsertLiveArtifactCmd!;
        deleteCmd.Transaction = tx;
        upsertCmd.Transaction = tx;

        try
        {
            foreach (KeyValuePair<string, CoalescedArtifactMutation> pair in mutations)
            {
                string normalizedPath = pair.Key;
                CoalescedArtifactMutation m = pair.Value;

                if (m.IsDeleted)
                {
                    deleteCmd.Parameters[0].Value = normalizedPath;
                    deleteCmd.ExecuteNonQuery();
                    continue;
                }

                if (m.DeleteBeforeUpsert)
                {
                    deleteCmd.Parameters[0].Value = normalizedPath;
                    deleteCmd.ExecuteNonQuery();
                }

                upsertCmd.Parameters[0].Value = normalizedPath;
                upsertCmd.Parameters[1].Value = m.FileName;
                upsertCmd.Parameters[2].Value = m.InitialAction;
                upsertCmd.Parameters[3].Value = m.FirstSequence;
                upsertCmd.Parameters[4].Value = m.LatestSequence;
                upsertCmd.Parameters[5].Value = FormatUtc(m.LastWriteUtc);
                upsertCmd.Parameters[6].Value = m.SizeBytes;
                upsertCmd.Parameters[7].Value = ToDbValue(m.Sha256);
                upsertCmd.Parameters[8].Value = ToDbValue(m.ProcessName);
                upsertCmd.Parameters[9].Value = m.ProcessId;
                upsertCmd.Parameters[10].Value = m.CanExtract ? 1 : 0;
                upsertCmd.Parameters[11].Value = (int)m.Source;
                upsertCmd.Parameters[12].Value = m.IsFromDiskScan ? 1 : 0;
                upsertCmd.Parameters[13].Value = m.ClearShaOnWrite ? 1 : 0;
                upsertCmd.Parameters[14].Value = m.IncomingGenericDiskDiff ? 1 : 0;
                upsertCmd.Parameters[15].Value = m.IsHostVerified ? 1 : 0;
                upsertCmd.ExecuteNonQuery();
            }
        }
        finally
        {
            deleteCmd.Transaction = null;
            upsertCmd.Transaction = null;
        }
    }

    private int MergeRegistryEventsLocked(
        SqliteTransaction tx,
        IReadOnlyList<TelemetryRegistryEvent> registry,
        long previousGuestSequence,
        ref long maxMergedSequence,
        ref long txGlobalSeq,
        ref long estimatedBatchBytes,
        ref long maxBatchEventTicks)
    {
        SqliteCommand cmd = _insertRegistryEventCmd!;
        cmd.Transaction = tx;

        int inserted = 0;
        int persistenceInserted = 0;
        int limit = Math.Min(registry.Count, MaxBatchRegistryEvents);
        try
        {
            for (int i = 0; i < limit; i++)
            {
                TelemetryRegistryEvent ev = registry[i];
                if (ev.Sequence <= previousGuestSequence)
                {
                    continue;
                }

                long globalSeq = ++txGlobalSeq;
                if (ev.Sequence > maxMergedSequence)
                {
                    maxMergedSequence = ev.Sequence;
                }

                string action = TruncateNonNull(ev.Action, MaxCreationMethodChars);
                string keyPath = TruncateNonNull(ev.KeyPath, MaxPathChars);
                string? valueName = TruncateNullable(ev.ValueName, MaxImageNameChars);
                string? valueData = TruncateNullable(ev.ValueData, MaxValueDataChars);
                string? procName = TruncateNullable(ev.ProcessName, MaxImageNameChars);

                cmd.Parameters[0].Value = globalSeq;
                cmd.Parameters[1].Value = FormatUtc(ev.TimestampUtc);
                cmd.Parameters[2].Value = action;
                cmd.Parameters[3].Value = keyPath;
                cmd.Parameters[4].Value = ToDbValue(valueName);
                cmd.Parameters[5].Value = ToDbValue(valueData);
                cmd.Parameters[6].Value = ToDbValue(procName);
                cmd.Parameters[7].Value = ev.ProcessId;
                cmd.Parameters[8].Value = ev.IsPersistence ? 1 : 0;
                cmd.Parameters[9].Value = (int)ClampGuestTelemetrySource(ev.Source);
                cmd.Parameters[10].Value = unchecked((long)ev.ProcessStartKey);
                cmd.ExecuteNonQuery();

                ProjectRegistryEventToUnifiedLocked(
                    tx,
                    globalSeq,
                    ev.TimestampUtc,
                    action,
                    keyPath,
                    valueName,
                    valueData,
                    procName,
                    ev.ProcessId,
                    ev.ProcessStartKey,
                    ev.IsPersistence,
                    ClampGuestTelemetrySource(ev.Source));
                IncrementTimelineDensityLocked(tx, ev.TimestampUtc, registryDelta: 1, severity: ev.IsPersistence ? 2 : 0);

                if (ev.IsPersistence)
                {
                    persistenceInserted++;
                }

                if (ev.TimestampUtc.UtcTicks > maxBatchEventTicks)
                {
                    maxBatchEventTicks = ev.TimestampUtc.UtcTicks;
                }

                inserted++;
                estimatedBatchBytes += 128L
                    + action.Length
                    + keyPath.Length
                    + (valueName?.Length ?? 0)
                    + (valueData?.Length ?? 0)
                    + (procName?.Length ?? 0);
            }
        }
        finally
        {
            cmd.Transaction = null;
        }

        if (inserted > 0)
        {
            IncrementCounterLocked(tx, CounterMetricRegistry, inserted);
            if (persistenceInserted > 0)
            {
                IncrementCounterLocked(tx, CounterMetricPersistenceReg, persistenceInserted);
            }
        }

        return inserted;
    }

    private int MergeNetworkEventsLocked(
        SqliteTransaction tx,
        IReadOnlyList<TelemetryNetworkEvent> network,
        long previousGuestSequence,
        ref long maxMergedSequence,
        ref long txGlobalSeq,
        ref long estimatedBatchBytes,
        ref long maxBatchEventTicks)
    {
        int inserted = 0;
        int blockedInserted = 0;
        int limit = Math.Min(network.Count, MaxBatchNetworkEvents);
        for (int i = 0; i < limit; i++)
        {
            TelemetryNetworkEvent ev = network[i];
            if (ev.Sequence <= previousGuestSequence)
            {
                continue;
            }

            long globalSeq = ++txGlobalSeq;
            if (ev.Sequence > maxMergedSequence)
            {
                maxMergedSequence = ev.Sequence;
            }

            TelemetrySource clampedNetSrc = ClampGuestTelemetrySource(ev.Source);
            InsertNetworkEventRowLocked(
                tx,
                ev,
                globalSeq,
                clampedNetSrc,
                ref estimatedBatchBytes);
            ProjectNetworkEventToUnifiedLocked(
                tx,
                globalSeq,
                ev.TimestampUtc,
                TruncateNonNull(ev.Protocol, MaxCreationMethodChars),
                TruncateNonNull(ev.RemoteEndpoint, MaxImageNameChars),
                TruncateNullable(ev.DomainName, MaxImageNameChars),
                ev.RemotePort,
                TruncateNullable(ev.ProcessName, MaxImageNameChars),
                ev.ProcessId,
                ev.ProcessStartKey,
                ev.IsBlocked,
                ev.BytesSent,
                clampedNetSrc);
            IncrementTimelineDensityLocked(tx, ev.TimestampUtc, networkDelta: 1, severity: ev.IsBlocked ? 2 : 0);
            if (ev.IsBlocked)
            {
                blockedInserted++;
            }

            if (ev.TimestampUtc.UtcTicks > maxBatchEventTicks)
            {
                maxBatchEventTicks = ev.TimestampUtc.UtcTicks;
            }

            inserted++;
        }

        if (inserted > 0)
        {
            IncrementCounterLocked(tx, CounterMetricNetwork, inserted);
            if (blockedInserted > 0)
            {
                IncrementCounterLocked(tx, CounterMetricBlockedNet, blockedInserted);
            }
        }

        return inserted;
    }

    private void InsertNetworkEventRowLocked(
        SqliteTransaction tx,
        TelemetryNetworkEvent ev,
        long globalSeq,
        TelemetrySource source,
        ref long estimatedBatchBytes)
    {
        SqliteCommand cmd = _insertNetworkEventCmd!;
        cmd.Transaction = tx;
        try
        {
            string protocol = TruncateNonNull(ev.Protocol, MaxCreationMethodChars);
            string remoteEndpoint = TruncateNonNull(ev.RemoteEndpoint, MaxImageNameChars);
            string? domainName = TruncateNullable(ev.DomainName, MaxImageNameChars);
            string? procName = TruncateNullable(ev.ProcessName, MaxImageNameChars);

            cmd.Parameters[0].Value = globalSeq;
            cmd.Parameters[1].Value = FormatUtc(ev.TimestampUtc);
            cmd.Parameters[2].Value = protocol;
            cmd.Parameters[3].Value = remoteEndpoint;
            cmd.Parameters[4].Value = ToDbValue(domainName);
            cmd.Parameters[5].Value = (int)ev.RemotePort;
            cmd.Parameters[6].Value = ToDbValue(procName);
            cmd.Parameters[7].Value = ev.ProcessId;
            cmd.Parameters[8].Value = ev.IsBlocked ? 1 : 0;
            cmd.Parameters[9].Value = ev.BytesSent;
            cmd.Parameters[10].Value = (int)source;
            cmd.Parameters[11].Value = unchecked((long)ev.ProcessStartKey);
            cmd.ExecuteNonQuery();

            estimatedBatchBytes += 128L
                + protocol.Length
                + remoteEndpoint.Length
                + (domainName?.Length ?? 0)
                + (procName?.Length ?? 0);
        }
        finally
        {
            cmd.Transaction = null;
        }
    }

    private int MergeApiEventsLocked(
        SqliteTransaction tx,
        IReadOnlyList<TelemetryApiEvent> apiEvents,
        long previousGuestSequence,
        int effectiveBootSeq,
        ref long maxMergedSequence,
        ref long txGlobalSeq,
        ref long estimatedBatchBytes,
        ref long maxBatchEventTicks,
        ref bool processRevisionDirty)
    {
        SqliteCommand cmd = _insertApiEventCmd!;
        cmd.Transaction = tx;

        int inserted = 0;
        int limit = Math.Min(apiEvents.Count, MaxBatchApiEvents);
        try
        {
            for (int i = 0; i < limit; i++)
            {
                TelemetryApiEvent ev = apiEvents[i];
                if (ev.Sequence <= previousGuestSequence)
                {
                    continue;
                }

                long globalSeq = ++txGlobalSeq;
                if (ev.Sequence > maxMergedSequence)
                {
                    maxMergedSequence = ev.Sequence;
                }

                string category = TruncateNonNull(ev.Category, MaxCreationMethodChars);
                string apiName = TruncateNonNull(ev.ApiName, MaxImageNameChars);
                string? moduleName = TruncateNullable(ev.ModuleName, MaxImageNameChars);
                string? argsSummary = TruncateNullable(ev.ArgumentsSummary, MaxApiSummaryChars);
                string? returnStatus = TruncateNullable(ev.ReturnStatus, MaxCreationMethodChars);
                string? procName = TruncateNullable(ev.ProcessName, MaxImageNameChars);
                string? callerModule = TruncateNullable(ev.CallerModule, MaxPathChars);
                string? detail = TruncateNullable(ev.Detail, MaxApiSummaryChars);
                int categoryCode = TelemetryFilterSqlBuilder.ComputeApiCategoryCode(category, moduleName);

                cmd.Parameters[0].Value = globalSeq;
                cmd.Parameters[1].Value = FormatUtc(ev.TimestampUtc);
                cmd.Parameters[2].Value = unchecked((long)ev.ApiId);
                cmd.Parameters[3].Value = category;
                cmd.Parameters[4].Value = apiName;
                cmd.Parameters[5].Value = ToDbValue(moduleName);
                cmd.Parameters[6].Value = ToDbValue(argsSummary);
                cmd.Parameters[7].Value = ToDbValue(returnStatus);
                cmd.Parameters[8].Value = ToDbValue(procName);
                cmd.Parameters[9].Value = ev.ProcessId;
                cmd.Parameters[10].Value = ev.ThreadId;
                cmd.Parameters[11].Value = unchecked((long)ev.ProcessStartKey);
                cmd.Parameters[12].Value = unchecked((long)ev.CallerTrustTier);
                cmd.Parameters[13].Value = ToDbValue(callerModule);
                cmd.Parameters[14].Value = unchecked((long)ev.Flags);
                cmd.Parameters[15].Value = ToDbValue(detail);
                cmd.Parameters[16].Value = (int)ClampGuestTelemetrySource(ev.Source);
                cmd.Parameters[17].Value = categoryCode;
                cmd.ExecuteNonQuery();

                ProjectApiEventToUnifiedLocked(tx, globalSeq, ev, effectiveBootSeq, ref processRevisionDirty);
                IncrementTimelineDensityLocked(tx, ev.TimestampUtc, apiDelta: 1, severity: ev.CallerTrustTier >= 2 ? 3 : 0);

                if (ev.TimestampUtc.UtcTicks > maxBatchEventTicks)
                {
                    maxBatchEventTicks = ev.TimestampUtc.UtcTicks;
                }

                inserted++;
                estimatedBatchBytes += 160L
                    + category.Length
                    + apiName.Length
                    + (moduleName?.Length ?? 0)
                    + (argsSummary?.Length ?? 0)
                    + (callerModule?.Length ?? 0)
                    + (detail?.Length ?? 0);
            }
        }
        finally
        {
            cmd.Transaction = null;
        }

        if (inserted > 0)
        {
            IncrementCounterLocked(tx, CounterMetricApi, inserted);
        }

        return inserted;
    }

    private static TelemetrySource ClampGuestTelemetrySource(TelemetrySource source) =>
        source == TelemetrySource.UserApiHook
            ? TelemetrySource.UserApiHook
            : TelemetrySource.LiveKernel;

    private int MergeSecuritySignalsLocked(
        SqliteTransaction tx,
        IReadOnlyList<TelemetrySecuritySignal> signals,
        long previousSignalSequence,
        ref long maxMergedSignalSequence,
        ref long txGlobalSeq,
        ref long maxBatchEventTicks)
    {
        int inserted = 0;
        int limit = Math.Min(signals.Count, MaxBatchSecuritySignals);
        for (int i = 0; i < limit; i++)
        {
            TelemetrySecuritySignal sig = signals[i];
            if (sig.Sequence <= 0
                || sig.Sequence <= previousSignalSequence
                || sig.Sequence <= maxMergedSignalSequence)
            {
                continue;
            }

            long globalSeq = ++txGlobalSeq;
            maxMergedSignalSequence = sig.Sequence;

            // Zero-trust sanitization: NEVER trust guest-supplied TrustLevel or host-only TelemetrySource.
            InsertSecuritySignalRowLocked(
                tx,
                sig,
                globalSeq,
                TelemetryTrustLevel.GuestReported,
                ClampGuestTelemetrySource(sig.Source));
            IncrementTimelineDensityLocked(
                tx,
                sig.TimestampUtc,
                signalDelta: 1,
                severity: Enum.IsDefined(sig.Severity) ? (int)sig.Severity : 0);

            if (sig.TimestampUtc.UtcTicks > maxBatchEventTicks)
            {
                maxBatchEventTicks = sig.TimestampUtc.UtcTicks;
            }

            inserted++;
        }

        if (inserted > 0)
        {
            TrimSecuritySignalsToCapLocked(tx);
        }

        return inserted;
    }

    private void InsertSecuritySignalRowLocked(
        SqliteTransaction tx,
        TelemetrySecuritySignal sig,
        long globalSeq,
        TelemetryTrustLevel trustLevel,
        TelemetrySource source)
    {
        SqliteCommand cmd = _insertSecuritySignalCmd!;
        cmd.Transaction = tx;
        try
        {
            string signalCode = TruncateNonNull(sig.SignalCode, MaxImageNameChars);
            string category = TruncateNonNull(sig.Category, MaxCreationMethodChars);
            string summary = TruncateNonNull(sig.Summary, MaxSignalSummaryChars);
            string? detail = TruncateNullable(sig.Detail, MaxApiSummaryChars);
            string? procName = TruncateNullable(sig.ProcessName, MaxImageNameChars);
            TelemetrySignalSeverity safeSeverity = Enum.IsDefined(sig.Severity)
                ? sig.Severity
                : TelemetrySignalSeverity.Info;

            cmd.Parameters[0].Value = globalSeq;
            cmd.Parameters[1].Value = FormatUtc(sig.TimestampUtc);
            cmd.Parameters[2].Value = signalCode;
            cmd.Parameters[3].Value = category;
            cmd.Parameters[4].Value = (int)safeSeverity;
            cmd.Parameters[5].Value = (int)trustLevel;
            cmd.Parameters[6].Value = Math.Clamp(sig.Score, 0, 100);
            cmd.Parameters[7].Value = summary;
            cmd.Parameters[8].Value = ToDbValue(detail);
            cmd.Parameters[9].Value = ToDbValue(procName);
            cmd.Parameters[10].Value = sig.ProcessId;
            cmd.Parameters[11].Value = unchecked((long)sig.ProcessStartKey);
            cmd.Parameters[12].Value = (int)source;
            cmd.ExecuteNonQuery();
        }
        finally
        {
            cmd.Transaction = null;
        }
    }

    private void TrimSecuritySignalsToCapLocked(SqliteTransaction tx)
    {
        // Protect HostVerified (trust_level = 0) alerts in a dedicated cap partition so a
        // compromised guest flooding GuestReported (trust_level <> 0) signals can never evict them.
        TrimSecuritySignalPartitionToCapLocked(tx, hostVerifiedOnly: false, MaxGuestSecuritySignalRows);
        TrimSecuritySignalPartitionToCapLocked(tx, hostVerifiedOnly: true, MaxHostSecuritySignalRows);
    }

    private void TrimSecuritySignalPartitionToCapLocked(
        SqliteTransaction tx,
        bool hostVerifiedOnly,
        int maxRows)
    {
        long count;
        using (SqliteCommand countCmd = _connection.CreateCommand())
        {
            countCmd.Transaction = tx;
            countCmd.CommandText = hostVerifiedOnly
                ? "SELECT COUNT(*) FROM security_signals WHERE trust_level = 0;"
                : "SELECT COUNT(*) FROM security_signals WHERE trust_level <> 0;";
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
              DELETE FROM security_signals
              WHERE sequence IN (
                  SELECT sequence
                  FROM security_signals
                  WHERE trust_level = 0
                  ORDER BY sequence ASC
                  LIMIT @excess
              );
              """
            : """
              DELETE FROM security_signals
              WHERE sequence IN (
                  SELECT sequence
                  FROM security_signals
                  WHERE trust_level <> 0
                  ORDER BY sequence ASC
                  LIMIT @excess
              );
              """;
        deleteCmd.Parameters.AddWithValue("@excess", excess);
        deleteCmd.ExecuteNonQuery();
    }

    private int MergeHealthMetricsLocked(
        SqliteTransaction tx,
        IReadOnlyList<TelemetryHealthMetric> metrics)
    {
        SqliteCommand cmd = _insertHealthMetricCmd!;
        cmd.Transaction = tx;

        int inserted = 0;
        int limit = Math.Min(metrics.Count, MaxBatchHealthMetrics);
        try
        {
            for (int i = 0; i < limit; i++)
            {
                TelemetryHealthMetric metric = metrics[i];
                cmd.Parameters[0].Value = FormatUtc(metric.TimestampUtc);
                cmd.Parameters[1].Value = TruncateNonNull(metric.SessionName, MaxImageNameChars);
                cmd.Parameters[2].Value = metric.EventsLost;
                cmd.Parameters[3].Value = metric.RealTimeBuffersLost;
                cmd.Parameters[4].Value = metric.RingDropped;
                cmd.Parameters[5].Value = metric.HookRingDropped;
                cmd.Parameters[6].Value = metric.BulkSheddingActive ? 1 : 0;
                cmd.Parameters[7].Value = ToDbValue(TruncateNullable(metric.Detail, MaxSignalSummaryChars));
                cmd.ExecuteNonQuery();
                inserted++;
            }
        }
        finally
        {
            cmd.Transaction = null;
        }

        if (inserted > 0)
        {
            TrimHealthMetricsToCapLocked(tx);
        }

        return inserted;
    }

    private void TrimHealthMetricsToCapLocked(SqliteTransaction tx)
    {
        long count;
        using (SqliteCommand countCmd = _connection.CreateCommand())
        {
            countCmd.Transaction = tx;
            countCmd.CommandText = "SELECT COUNT(*) FROM telemetry_health_metrics;";
            object? scalar = countCmd.ExecuteScalar();
            count = scalar is null or DBNull ? 0L : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }

        long excess = count - MaxHealthMetricRows;
        if (excess <= 0)
        {
            return;
        }

        using SqliteCommand deleteCmd = _connection.CreateCommand();
        deleteCmd.Transaction = tx;
        deleteCmd.CommandText = """
            DELETE FROM telemetry_health_metrics
            WHERE id IN (
                SELECT id
                FROM telemetry_health_metrics
                ORDER BY id ASC
                LIMIT @excess
            );
            """;
        deleteCmd.Parameters.AddWithValue("@excess", excess);
        deleteCmd.ExecuteNonQuery();
    }

    private void UpsertOfflineArtifactLocked(SqliteTransaction tx, TelemetryFileEvent ev, long sequence)
    {
        if (!TryNormalizeConcreteDrivePath(ev.Path, out string normalizedPath))
        {
            return;
        }

        string action = ev.Action?.Trim().ToUpperInvariant() ?? string.Empty;
        if (action is not ("CREATED" or "CREATE" or "MODIFIED" or "MODIFY" or "WRITE" or "RENAMED" or "RENAME" or "MEMORYCAPTURE"))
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
                   source, is_from_disk_scan, is_host_verified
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
            WHERE normalized_path = @path AND is_host_verified = 0;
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
        long walBytes = SqliteDatabaseSupport.GetFileLengthSafe(DbPath + "-wal");
        return (pageCount * pageSize) + walBytes;
    }

    private void EnforceRollingQuotaCoreLocked(long maxStorageBytes)
    {
        long initialTotalBytes = GetTrackedDatabaseBytesLocked();
        long softThresholdBytes = (long)(maxStorageBytes * QuotaSoftTriggerRatio);
        if (initialTotalBytes < softThresholdBytes)
        {
            return;
        }

        long startedAt = Stopwatch.GetTimestamp();
        long currentBytes = initialTotalBytes;
        bool includeSecondaryTables = false;
        int cumulativeDeleted = 0;

        for (int pass = 0; pass < MaxQuotaPrunePasses && currentBytes >= softThresholdBytes; pass++)
        {
            double fillRatio = (double)currentBytes / maxStorageBytes;
            double pruneFraction = fillRatio >= QuotaHardTriggerRatio
                ? MaxAdaptivePruneFraction
                : MinAdaptivePruneFraction
                    + (((fillRatio - QuotaSoftTriggerRatio) / (QuotaHardTriggerRatio - QuotaSoftTriggerRatio))
                        * (MaxAdaptivePruneFraction - MinAdaptivePruneFraction));
            pruneFraction = Math.Clamp(pruneFraction, MinAdaptivePruneFraction, MaxAdaptivePruneFraction);

            int passDeleted = 0;
            int processesDeletedInPass = 0;
            using (SqliteTransaction tx = _connection.BeginTransaction())
            {
                int eventDeleted = 0;
                var prunedTables = new List<(string TableName, long CutoffSequence)>(4);

                (int fDel, long fCut) = DeleteOldestRowsFractionLocked(tx, "file_events", CounterMetricFiles, flagColumn: null, flagCounterMetric: null, pruneFraction);
                eventDeleted += fDel;
                if (fDel > 0)
                {
                    prunedTables.Add(("file_events", fCut));
                }

                (int rDel, long rCut) = DeleteOldestRowsFractionLocked(tx, "registry_events", CounterMetricRegistry, flagColumn: "is_persistence", flagCounterMetric: CounterMetricPersistenceReg, pruneFraction);
                eventDeleted += rDel;
                if (rDel > 0)
                {
                    prunedTables.Add(("registry_events", rCut));
                }

                (int nDel, long nCut) = DeleteOldestRowsFractionLocked(tx, "network_events", CounterMetricNetwork, flagColumn: "is_blocked", flagCounterMetric: CounterMetricBlockedNet, pruneFraction);
                eventDeleted += nDel;
                if (nDel > 0)
                {
                    prunedTables.Add(("network_events", nCut));
                }

                (int aDel, long aCut) = DeleteOldestRowsFractionLocked(tx, "api_events", CounterMetricApi, flagColumn: null, flagCounterMetric: null, pruneFraction);
                eventDeleted += aDel;
                if (aDel > 0)
                {
                    prunedTables.Add(("api_events", aCut));
                }

                if (prunedTables.Count > 0)
                {
                    CascadePruneUnifiedEventsLocked(tx, prunedTables);
                    PruneTimelineDensityBeforeOldestSurvivingLocked(tx);
                }

                // security_signals (10k cap), telemetry_health_metrics (5k cap), detection_findings (512 cap),
                // detection_slices (8,640 cap), and detection_reports (16 cap) are exempt from rolling event
                // quota eviction so floods can never erase security alerts or detection verdicts.
                passDeleted += eventDeleted;

                if (eventDeleted == 0 || includeSecondaryTables)
                {
                    passDeleted += DeleteOldestByRowIdFractionLocked(tx, "artifacts", pruneFraction);
                    passDeleted += DeleteOldestByRowIdFractionLocked(tx, "process_icons", pruneFraction);
                    passDeleted += DeleteOldestCopiedInFilesFractionLocked(tx, pruneFraction);
                    processesDeletedInPass = DeleteOldestProcessesWithFloorLocked(tx, pruneFraction);
                    passDeleted += processesDeletedInPass;
                }

                tx.Commit();
            }

            if (processesDeletedInPass > 0)
            {
                _ = Interlocked.Increment(ref _processRevision);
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

            // Micro-batch incremental vacuum (256 pages) to prevent multi-second writer stalls;
            // expand only under severe >= 98% quota pressure when freelist backlog is large.
            long freelistCount = ExecuteScalarLongLocked("PRAGMA freelist_count;");
            long vacuumPages = fillRatio >= QuotaHardTriggerRatio && freelistCount > AdaptiveVacuumPages
                ? Math.Clamp(freelistCount, AdaptiveVacuumPages, MaxVacuumPagesPerPass)
                : AdaptiveVacuumPages;
            ExecuteNonQueryLocked(string.Create(CultureInfo.InvariantCulture, $"PRAGMA incremental_vacuum({vacuumPages});"));

            DateTimeOffset now = DateTimeOffset.UtcNow;
            long walBytes = SqliteDatabaseSupport.GetFileLengthSafe(DbPath + "-wal");
            bool shouldEscalateTruncate = walBytes > WalEscalateBytesThreshold
                || walBytes > (long)(maxStorageBytes * WalEscalateQuotaRatio);
            if (shouldEscalateTruncate)
            {
                ExecuteNonQueryLocked("PRAGMA wal_checkpoint(TRUNCATE);");
                _lastWalCheckpointUtc = now;
            }
            else if ((now - _lastWalCheckpointUtc) >= s_walPassiveCheckpointDebounce)
            {
                ExecuteNonQueryLocked("PRAGMA wal_checkpoint(PASSIVE);");
                _lastWalCheckpointUtc = now;
            }

            long nextBytes = GetTrackedDatabaseBytesLocked();
            long reclaimed = currentBytes - nextBytes;
            if (!includeSecondaryTables
                && nextBytes >= softThresholdBytes
                && reclaimed < Math.Max(65_536L, (currentBytes - softThresholdBytes) / 8))
            {
                // Event pruning reclaimed negligible storage (e.g., decoy events masking process/icon bloat).
                includeSecondaryTables = true;
            }

            currentBytes = nextBytes;
        }

        if (cumulativeDeleted > 0)
        {
            _ = Interlocked.Increment(ref _pruneRevision);
            if (_logger.IsEnabled(LogLevel.Debug))
            {
                double elapsedMs = Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
                LogTelemetryQuotaEvicted(_logger, SandboxId, initialTotalBytes, maxStorageBytes, elapsedMs);
            }
        }
    }

    private int DeleteOldestProcessesWithFloorLocked(SqliteTransaction tx, double pruneFraction)
    {
        long count = ReadCounterInTxLocked(tx, CounterMetricProcesses, "SELECT COUNT(*) FROM processes;");
        long prunable = count - MinRetainedProcessRows;
        if (prunable <= 0)
        {
            return 0;
        }

        long dropCount = Math.Min(prunable, Math.Max(1L, (long)Math.Ceiling(count * pruneFraction)));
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
        int deleted = deleteCmd.ExecuteNonQuery();
        // trg_processes_ad automatically decrements sandbox_counters['processes'] and
        // cascade-deletes orphaned process_signal_rollups rows; caller bumps _processRevision post-commit.
        return deleted;
    }

    private (int Deleted, long CutoffSequence) DeleteOldestRowsFractionLocked(
        SqliteTransaction tx,
        string tableName,
        string counterMetric,
        string? flagColumn,
        string? flagCounterMetric,
        double pruneFraction)
    {
        long count = ReadCounterInTxLocked(tx, counterMetric, $"SELECT COUNT(*) FROM {tableName};");
        if (count <= 0)
        {
            return (0, 0);
        }

        long dropCount = Math.Max(1L, (long)Math.Ceiling(count * pruneFraction));
        long offset = Math.Min(count - 1L, dropCount - 1L);

        long cutoffSeq;
        using (SqliteCommand cutoffCmd = _connection.CreateCommand())
        {
            cutoffCmd.Transaction = tx;
            cutoffCmd.CommandText = $"SELECT sequence FROM {tableName} ORDER BY sequence ASC LIMIT 1 OFFSET @offset;";
            cutoffCmd.Parameters.AddWithValue("@offset", offset);
            object? scalar = cutoffCmd.ExecuteScalar();
            if (scalar is null or DBNull)
            {
                return (0, 0);
            }

            cutoffSeq = Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }

        int deleted = 0;
        int deletedFlagged = 0;

        using SqliteCommand deleteCmd = _connection.CreateCommand();
        deleteCmd.Transaction = tx;
        deleteCmd.Parameters.AddWithValue("@cutoff", cutoffSeq);

        if (!string.IsNullOrEmpty(flagColumn) && !string.IsNullOrEmpty(flagCounterMetric))
        {
            deleteCmd.CommandText = $"""
                DELETE FROM {tableName}
                WHERE sequence <= @cutoff
                RETURNING {flagColumn};
                """;
            using SqliteDataReader reader = deleteCmd.ExecuteReader();
            while (reader.Read())
            {
                deleted++;
                if (!reader.IsDBNull(0) && reader.GetInt64(0) != 0)
                {
                    deletedFlagged++;
                }
            }
        }
        else
        {
            deleteCmd.CommandText = $"DELETE FROM {tableName} WHERE sequence <= @cutoff;";
            deleted = deleteCmd.ExecuteNonQuery();
        }

        if (deleted > 0)
        {
            IncrementCounterLocked(tx, counterMetric, -deleted);
            if (deletedFlagged > 0 && !string.IsNullOrEmpty(flagCounterMetric))
            {
                IncrementCounterLocked(tx, flagCounterMetric, -deletedFlagged);
            }
        }

        return (deleted, cutoffSeq);
    }

    private int DeleteOldestByRowIdFractionLocked(SqliteTransaction tx, string tableName, double pruneFraction)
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

        long dropCount = Math.Max(1L, (long)Math.Ceiling(count * pruneFraction));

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

    private long ReadCounterInTxLocked(SqliteTransaction tx, string metric, string fallbackCountSql)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "SELECT value FROM sandbox_counters WHERE metric = @metric LIMIT 1;";
        cmd.Parameters.AddWithValue("@metric", metric);
        object? scalar = cmd.ExecuteScalar();
        if (scalar is not null and not DBNull)
        {
            return Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
        }

        using SqliteCommand fallbackCmd = _connection.CreateCommand();
        fallbackCmd.Transaction = tx;
        fallbackCmd.CommandText = fallbackCountSql;
        object? fallbackScalar = fallbackCmd.ExecuteScalar();
        return fallbackScalar is null or DBNull ? 0L : Convert.ToInt64(fallbackScalar, CultureInfo.InvariantCulture);
    }

    private long GetDatabaseSizeBytesLocked()
    {
        long total = 0;
        total += SqliteDatabaseSupport.GetFileLengthSafe(DbPath);
        total += SqliteDatabaseSupport.GetFileLengthSafe(DbPath + "-wal");
        total += SqliteDatabaseSupport.GetFileLengthSafe(DbPath + "-shm");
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

    private static DateTimeOffset ParseUtc(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return DateTimeOffset.UnixEpoch;
        }

        return DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset parsed)
            ? parsed
            : DateTimeOffset.UnixEpoch;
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

    [LoggerMessage(
        EventId = 2307,
        Level = LogLevel.Warning,
        Message = "Skipped pre-migration telemetry database backup for sandbox {SandboxId} ('{BackupPath}', dbBytes={DbBytes}) due to insufficient free disk space.")]
    private static partial void LogLegacyBackupSkippedLowDisk(
        ILogger logger,
        string sandboxId,
        string backupPath,
        long dbBytes);
}
