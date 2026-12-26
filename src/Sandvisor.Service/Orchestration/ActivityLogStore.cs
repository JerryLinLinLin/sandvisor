using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Orchestration;

/// <summary>
/// Thread-safe store of structured service activity events surfaced in the desktop UI's
/// Activity Timeline via <see cref="IpcCommandNames.GetActivityLog"/>. Supports both
/// bounded in-memory mode (tests / downgrade fallback) and persistent SQLite WAL mode
/// with adaptive size-cap enforcement across service restarts and upgrades.
/// </summary>
public sealed partial class ActivityLogStore : IDisposable
{
    private const int DefaultCapacity = 400;
    private const int MaxTitleChars = 256;
    private const int MaxDetailChars = 1024;
    private const int MaxDiagnosticTraceChars = 4096;
    private const int MaxArgCount = 16;
    private const int MaxArgChars = 256;
    private const int MaxTargetIdChars = 256;
    private const int MaxKeyChars = 128;
    private const int MaxOwnerSidChars = 128;
    internal const int MaxTotalChars = 1_048_576;

    private const int QuotaCheckWriteThreshold = 256;
    private const long QuotaCheckBytesThreshold = 1024L * 1024L;
    private const int ClientRateLimitBurst = 20;
    private const double ClientRateLimitRefillPerSecond = 30.0 / 60.0;
    private const int MaxTrackedClientRateLimitSids = 128;

    private static readonly TimeSpan s_quotaCheckMinInterval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan s_clientRateLimitIdleAge = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan s_pruneShutdownTimeout = TimeSpan.FromSeconds(3);

    private static readonly HashSet<string> s_allowedClientTitleKeys = new(StringComparer.Ordinal)
    {
        "AppActivity.DisplayConnectionFailed",
        "AppActivity.SessionError",
    };

    private static readonly HashSet<string> s_allowedClientDetailKeys = new(StringComparer.Ordinal)
    {
        "RailErr.DisconnectedUnexpectedly",
    };

    private readonly record struct StoredActivityEntry(
        ActivityLogEntry Entry,
        bool IsPublicSystemEvent,
        long Revision);

    private sealed class ClientRateBucket
    {
        public double Tokens;
        public long LastUpdateTimestamp;
    }

    private readonly Lock _lock = new();
    private readonly List<StoredActivityEntry> _entries = [];
    private readonly Dictionary<long, (ActivityLogEntry Entry, bool IsPublicSystemEvent)> _activeEntries = [];
    private readonly Dictionary<string, ClientRateBucket> _clientRateBuckets = new(StringComparer.OrdinalIgnoreCase);
    private readonly int _capacity;

    private ActivityLogDatabase? _database;
    private string? _databasePath;
    private ILogger _logger = NullLogger.Instance;
    private int _totalChars;
    private long _nextId;
    private long _latestRevision;
    private long _clearRevision;
    private long _maxStorageBytes = ActivityLogDatabase.DefaultMaxStorageBytes;
    private int _writesSinceQuotaCheck;
    private long _bytesSinceQuotaCheck;
    private DateTimeOffset _lastQuotaCheckUtc = DateTimeOffset.MinValue;
    private CancellationTokenSource? _pruneCts;
    private SemaphoreSlim? _pruneSignal;
    private Task? _pruneWorkerTask;
    private volatile bool _isDebugEnabled;
    private bool _disposed;

    public ActivityLogStore(int capacity = DefaultCapacity)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(capacity);
        _capacity = capacity;
    }

    public bool IsDebugEnabled
    {
        get => _isDebugEnabled;
        set => _isDebugEnabled = value;
    }

    public bool IsPersistent
    {
        get
        {
            lock (_lock)
            {
                return _database is not null;
            }
        }
    }

    public long MaxStorageBytes => Volatile.Read(ref _maxStorageBytes);

    public static string GetLifecycleKey(LifecycleMode mode) => mode switch
    {
        LifecycleMode.Ephemeral => "Enum.Lifecycle.Ephemeral",
        LifecycleMode.Persistent => "Enum.Lifecycle.Persistent",
        _ => mode.ToString(),
    };

    public static string GetNetworkKey(NetworkIsolationMode mode) => mode switch
    {
        NetworkIsolationMode.AirGapped => "Enum.Network.AirGapped",
        NetworkIsolationMode.InternetOnly => "Enum.Network.InternetOnly",
        NetworkIsolationMode.StandardNat => "Enum.Network.StandardNat",
        NetworkIsolationMode.Transparent => "Enum.Network.Transparent",
        NetworkIsolationMode.VpnTunnel => "Enum.Network.VpnTunnel",
        _ => mode.ToString(),
    };

    public void AttachPersistentDatabase(
        string activityDirectory,
        int maxStorageMb,
        ILogger? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(activityDirectory);

        long clampedBytes = ClampStorageMbToBytes(maxStorageMb);
        Volatile.Write(ref _maxStorageBytes, clampedBytes);

        string fullDirectory = Path.GetFullPath(activityDirectory);
        string dbPath = Path.Combine(fullDirectory, ActivityLogDatabase.DatabaseFileName);

        bool shouldSignalStartupPrune = false;
        lock (_lock)
        {
            if (_disposed || _database is not null)
            {
                return;
            }

            if (_activeEntries.Count > 0)
            {
                throw new InvalidOperationException(
                    "Cannot attach a persistent Activity database while in-progress operations already exist in memory.");
            }

            _logger = logger ?? NullLogger.Instance;
            _databasePath = dbPath;

            ActivityLogDatabase? opened = TryOpenDatabaseWithRecoveryLocked(dbPath, isInitialAttach: true);
            if (opened is null)
            {
                return;
            }

            for (int attempt = 0; attempt < 2; attempt++)
            {
                try
                {
                    // Reconcile any orphaned in-progress entries from a previous service process / upgrade restart.
                    string interruptedDetail = SandvisorLocalizer.Get("Activity.InterruptedByServiceRestart");
                    int reconciledCount = opened.ReconcileInterruptedOperations(
                        interruptedDetail,
                        "Activity.InterruptedByServiceRestart");
                    if (reconciledCount > 0)
                    {
                        LogInterruptedEntriesReconciled(_logger, reconciledCount);
                    }

                    // Migrate any pre-attach completed in-memory entries (e.g., very early startup milestones).
                    if (_entries.Count > 0)
                    {
                        for (int i = 0; i < _entries.Count; i++)
                        {
                            StoredActivityEntry pre = _entries[i];
                            if (pre.Entry.IsInProgress)
                            {
                                continue;
                            }

                            _ = opened.Insert(pre.Entry, pre.IsPublicSystemEvent);
                        }

                        _entries.Clear();
                        _totalChars = 0;
                    }

                    break;
                }
                catch (SqliteException ex) when (attempt == 0 && SqliteDatabaseSupport.IsCorruptionError(ex))
                {
                    opened.Dispose();
                    string quarantined = SqliteDatabaseSupport.QuarantineDatabaseFiles(dbPath);
                    LogDatabaseQuarantined(_logger, dbPath, quarantined, ex);
                    try
                    {
                        opened = new ActivityLogDatabase(dbPath, _logger);
                    }
                    catch (Exception recreateEx) when (recreateEx is SqliteException or IOException or UnauthorizedAccessException)
                    {
                        LogDatabaseRecreateFailed(_logger, dbPath, recreateEx);
                        return;
                    }
                }
                catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException)
                {
                    opened.Dispose();
                    LogDatabaseOpenFallback(_logger, dbPath, initialAttach: true, ex);
                    return;
                }
            }

            _database = opened;
            _nextId = Math.Max(_nextId, opened.HighestId);
            _latestRevision = Math.Max(_latestRevision, opened.LatestRevision);
            _clearRevision = Math.Max(_clearRevision, opened.ClearRevision);
            StartPruneWorkerLocked();
            shouldSignalStartupPrune = true;
        }

        if (shouldSignalStartupPrune)
        {
            SignalPruneWorker();
        }
    }

    public void SetMaxStorageMb(int maxStorageMb)
    {
        long nextBytes = ClampStorageMbToBytes(maxStorageMb);
        long prevBytes = Interlocked.Exchange(ref _maxStorageBytes, nextBytes);
        if (nextBytes < prevBytes)
        {
            SignalPruneWorker();
        }
    }

    public long Record(
        ActivityCategory category,
        ActivitySeverity severity,
        string title,
        string? detail = null,
        string? targetId = null,
        bool isInProgress = false,
        string? titleKey = null,
        IReadOnlyList<string>? titleArgs = null,
        string? detailKey = null,
        IReadOnlyList<string>? detailArgs = null,
        string? diagnosticTrace = null,
        string? ownerSid = null,
        bool isPublicSystemEvent = false)
    {
        return RecordCore(
            category,
            severity,
            title,
            detail,
            targetId,
            isInProgress,
            titleKey,
            titleArgs,
            detailKey,
            detailArgs,
            diagnosticTrace,
            ownerSid,
            isPublicSystemEvent,
            out _);
    }

    public bool TryRecordClientActivity(
        RecordClientActivityRequest? request,
        string? callerSid,
        out ActivityLogEntry? createdEntry,
        out string? errorCode,
        out string? errorMessage)
    {
        createdEntry = null;
        errorCode = null;
        errorMessage = null;

        if (request is null)
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = "Missing client activity payload.";
            return false;
        }

        string? normalizedCallerSid = NormalizeOptional(callerSid, MaxOwnerSidChars);
        if (normalizedCallerSid is null)
        {
            errorCode = IpcErrorCodes.AccessDenied;
            errorMessage = "Caller identity SID is required to record client activity.";
            return false;
        }

        if (request.Category is not (ActivityCategory.Sandbox or ActivityCategory.Template))
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = "Client activity category is not allowed.";
            return false;
        }

        if (request.Severity is not (ActivitySeverity.Warning or ActivitySeverity.Error))
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = "Client activity severity must be Warning or Error.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(request.Title))
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = "Client activity title cannot be empty.";
            return false;
        }

        string? normalizedTitleKey = NormalizeOptional(request.TitleKey, MaxKeyChars);
        if (normalizedTitleKey is null || !s_allowedClientTitleKeys.Contains(normalizedTitleKey))
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = "Client activity title key is not allowed.";
            return false;
        }

        string? normalizedDetailKey = NormalizeOptional(request.DetailKey, MaxKeyChars);
        if (normalizedDetailKey is not null && !s_allowedClientDetailKeys.Contains(normalizedDetailKey))
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = "Client activity detail key is not allowed.";
            return false;
        }

        if (!TryConsumeClientRateToken(normalizedCallerSid))
        {
            // Silently drop rate-limited bursts without failing the caller UI.
            return true;
        }

        long id = RecordCore(
            request.Category,
            request.Severity,
            request.Title,
            request.Detail,
            request.TargetId,
            isInProgress: false,
            titleKey: normalizedTitleKey,
            titleArgs: request.TitleArgs,
            detailKey: normalizedDetailKey,
            detailArgs: normalizedDetailKey is not null ? request.DetailArgs : null,
            diagnosticTrace: null,
            ownerSid: normalizedCallerSid,
            isPublicSystemEvent: false,
            out createdEntry);

        return id > 0 || createdEntry is null;
    }

    public long RecordDebug(
        ActivityCategory category,
        string title,
        string? detail = null,
        string? targetId = null,
        string? diagnosticTrace = null,
        ActivitySeverity severity = ActivitySeverity.Info,
        string? titleKey = null,
        IReadOnlyList<string>? titleArgs = null,
        string? detailKey = null,
        IReadOnlyList<string>? detailArgs = null,
        string? ownerSid = null)
    {
        if (!_isDebugEnabled)
        {
            return 0;
        }

        return Record(
            category,
            severity,
            title,
            detail,
            targetId,
            isInProgress: false,
            titleKey: titleKey,
            titleArgs: titleArgs,
            detailKey: detailKey,
            detailArgs: detailArgs,
            diagnosticTrace: diagnosticTrace,
            ownerSid: ownerSid);
    }

    public long StartOperation(
        ActivityCategory category,
        string title,
        string? detail = null,
        string? targetId = null,
        string? titleKey = null,
        IReadOnlyList<string>? titleArgs = null,
        string? detailKey = null,
        IReadOnlyList<string>? detailArgs = null,
        string? diagnosticTrace = null,
        string? ownerSid = null)
    {
        return Record(
            category,
            ActivitySeverity.InProgress,
            title,
            detail,
            targetId,
            isInProgress: true,
            titleKey: titleKey,
            titleArgs: titleArgs,
            detailKey: detailKey,
            detailArgs: detailArgs,
            diagnosticTrace: diagnosticTrace,
            ownerSid: ownerSid);
    }

    public void CompleteOperation(
        long operationId,
        ActivitySeverity finalSeverity,
        string? updatedTitle = null,
        string? updatedDetail = null,
        string? titleKey = null,
        IReadOnlyList<string>? titleArgs = null,
        string? detailKey = null,
        IReadOnlyList<string>? detailArgs = null,
        string? diagnosticTrace = null)
    {
        if (operationId <= 0)
        {
            return;
        }

        UpdateOperationCore(
            operationId,
            finalSeverity,
            isInProgress: false,
            updatedTitle,
            updatedDetail,
            titleKey,
            titleArgs,
            detailKey,
            detailArgs,
            diagnosticTrace);
    }

    public void UpdateOperationProgress(
        long operationId,
        string? updatedTitle = null,
        string? updatedDetail = null,
        string? titleKey = null,
        IReadOnlyList<string>? titleArgs = null,
        string? detailKey = null,
        IReadOnlyList<string>? detailArgs = null,
        string? diagnosticTrace = null)
    {
        if (operationId <= 0)
        {
            return;
        }

        UpdateOperationCore(
            operationId,
            finalSeverity: null,
            isInProgress: null,
            updatedTitle,
            updatedDetail,
            titleKey,
            titleArgs,
            detailKey,
            detailArgs,
            diagnosticTrace);
    }

    internal ActivityQueryResult Query(ActivityQueryParameters parameters)
    {
        lock (_lock)
        {
            if (_disposed)
            {
                return new ActivityQueryResult([], HasMore: false, _latestRevision, ResetRequired: false);
            }

            if (_database is not null)
            {
                try
                {
                    return _database.Query(parameters);
                }
                catch (SqliteException ex) when (SqliteDatabaseSupport.IsCorruptionError(ex))
                {
                    RecoverCorruptedDatabaseLocked(ex);
                    if (_database is not null)
                    {
                        try
                        {
                            return _database.Query(parameters);
                        }
                        catch (SqliteException retryEx)
                        {
                            LogQueryFailedAfterRecovery(_logger, retryEx);
                        }
                    }
                }
                catch (SqliteException ex)
                {
                    LogQueryFailed(_logger, ex);
                    return new ActivityQueryResult([], HasMore: false, _latestRevision, ResetRequired: false);
                }
            }

            return QueryInMemoryLocked(parameters);
        }
    }

    public IReadOnlyList<ActivityLogEntry> GetSnapshot(long? afterId = null, string? filterCallerSid = null)
    {
        return Query(new ActivityQueryParameters(
            AfterActivityId: afterId is >= 0 ? afterId : null,
            Limit: ActivityLogDatabase.MaxPageSize,
            FilterCallerSid: filterCallerSid)).Entries;
    }

    public IReadOnlyList<ActivityLogEntry> GetRecentForDiagnostics(
        int maxEntries,
        out long totalEntryCount,
        out long databaseSizeBytes)
    {
        lock (_lock)
        {
            if (_disposed)
            {
                totalEntryCount = 0;
                databaseSizeBytes = 0;
                return [];
            }

            if (_database is not null)
            {
                try
                {
                    IReadOnlyList<ActivityLogEntry> recent = _database.QueryRecentForDiagnostics(maxEntries);
                    (totalEntryCount, databaseSizeBytes) = _database.GetStats();
                    return recent;
                }
                catch (SqliteException ex)
                {
                    LogDiagnosticsReadFailed(_logger, ex);
                    totalEntryCount = 0;
                    databaseSizeBytes = 0;
                    return [];
                }
            }

            List<ActivityLogEntry> copy = new(_entries.Count);
            for (int i = 0; i < _entries.Count; i++)
            {
                copy.Add(_entries[i].Entry);
            }

            copy.Sort(ActivityLogDatabase.CompareNewestFirst);
            totalEntryCount = copy.Count;
            databaseSizeBytes = 0;
            if (copy.Count > maxEntries)
            {
                return copy.GetRange(0, maxEntries);
            }

            return copy;
        }
    }

    public void ClearCompleted()
    {
        _ = ClearCompleted(out _);
    }

    public long ClearCompleted(out long latestRevision)
    {
        lock (_lock)
        {
            if (_disposed)
            {
                latestRevision = _latestRevision;
                return latestRevision;
            }

            if (_database is not null)
            {
                try
                {
                    long rev = _database.ClearCompleted();
                    _latestRevision = Math.Max(_latestRevision, rev);
                    _clearRevision = Math.Max(_clearRevision, rev);
                    latestRevision = _latestRevision;
                    return latestRevision;
                }
                catch (SqliteException ex) when (SqliteDatabaseSupport.IsCorruptionError(ex))
                {
                    RecoverCorruptedDatabaseLocked(ex);
                    latestRevision = _latestRevision;
                    return latestRevision;
                }
                catch (SqliteException ex)
                {
                    LogClearFailed(_logger, ex);
                    latestRevision = _latestRevision;
                    return latestRevision;
                }
            }

            for (int i = _entries.Count - 1; i >= 0; i--)
            {
                if (!_entries[i].Entry.IsInProgress)
                {
                    _totalChars -= EstimateEntryChars(_entries[i].Entry);
                    _entries.RemoveAt(i);
                }
            }

            if (_totalChars < 0)
            {
                _totalChars = 0;
            }

            _latestRevision++;
            _clearRevision = _latestRevision;
            latestRevision = _latestRevision;
            return latestRevision;
        }
    }

    internal void EnforceQuotaNow(CancellationToken cancellationToken = default)
    {
        RunChunkedQuotaEnforcement(cancellationToken);
    }

    public void Dispose()
    {
        CancellationTokenSource? ctsToCancel;
        SemaphoreSlim? signalToDispose;
        Task? workerToWait;

        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            ctsToCancel = _pruneCts;
            signalToDispose = _pruneSignal;
            workerToWait = _pruneWorkerTask;
            _pruneCts = null;
            _pruneSignal = null;
            _pruneWorkerTask = null;
        }

        if (ctsToCancel is not null)
        {
            try
            {
                ctsToCancel.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }

        if (workerToWait is not null)
        {
            try
            {
                _ = workerToWait.Wait(s_pruneShutdownTimeout);
            }
            catch (AggregateException)
            {
            }
        }

        ctsToCancel?.Dispose();
        signalToDispose?.Dispose();

        lock (_lock)
        {
            _database?.Dispose();
            _database = null;
            _activeEntries.Clear();
            _entries.Clear();
            _clientRateBuckets.Clear();
        }
    }

    private long RecordCore(
        ActivityCategory category,
        ActivitySeverity severity,
        string title,
        string? detail,
        string? targetId,
        bool isInProgress,
        string? titleKey,
        IReadOnlyList<string>? titleArgs,
        string? detailKey,
        IReadOnlyList<string>? detailArgs,
        string? diagnosticTrace,
        string? ownerSid,
        bool isPublicSystemEvent,
        out ActivityLogEntry? createdEntry)
    {
        createdEntry = null;
        if (string.IsNullOrWhiteSpace(title))
        {
            return 0;
        }

        DateTimeOffset nowUtc = TruncateToMilliseconds(DateTimeOffset.UtcNow);
        string normalizedTitle = NormalizeRequired(title, MaxTitleChars);
        string? normalizedDetail = NormalizeOptional(detail, MaxDetailChars);
        string? normalizedTargetId = NormalizeOptional(targetId, MaxTargetIdChars);
        string? normalizedTitleKey = NormalizeOptional(titleKey, MaxKeyChars);
        string[]? normalizedTitleArgs = NormalizeArgs(titleArgs);
        string? normalizedDetailKey = NormalizeOptional(detailKey, MaxKeyChars);
        string[]? normalizedDetailArgs = NormalizeArgs(detailArgs);
        string? normalizedTrace = NormalizeOptional(diagnosticTrace, MaxDiagnosticTraceChars);
        string? normalizedOwnerSid = NormalizeOptional(ownerSid, MaxOwnerSidChars);

        bool shouldSignalPrune = false;
        long assignedId;

        lock (_lock)
        {
            if (_disposed)
            {
                return 0;
            }

            if (_database is not null)
            {
                var template = new ActivityLogEntry(
                    Id: 0,
                    TimestampUtc: nowUtc,
                    Category: category,
                    Severity: severity,
                    Title: normalizedTitle,
                    Detail: normalizedDetail,
                    TargetId: normalizedTargetId,
                    IsInProgress: isInProgress,
                    TitleKey: normalizedTitleKey,
                    TitleArgs: normalizedTitleArgs,
                    DetailKey: normalizedDetailKey,
                    DetailArgs: normalizedDetailArgs,
                    DiagnosticTrace: normalizedTrace,
                    OwnerSid: normalizedOwnerSid);

                if (TryInsertPersistentLocked(template, isPublicSystemEvent, out long dbId, out long dbRev))
                {
                    assignedId = dbId;
                    _nextId = Math.Max(_nextId, dbId);
                    _latestRevision = Math.Max(_latestRevision, dbRev);
                    createdEntry = template with { Id = dbId };
                    if (isInProgress)
                    {
                        _activeEntries[dbId] = (createdEntry, isPublicSystemEvent);
                    }

                    shouldSignalPrune = TrackWriteAndCheckQuotaDueLocked(createdEntry);
                }
                else
                {
                    return 0;
                }
            }
            else
            {
                assignedId = ++_nextId;
                long rev = ++_latestRevision;
                var entry = new ActivityLogEntry(
                    Id: assignedId,
                    TimestampUtc: nowUtc,
                    Category: category,
                    Severity: severity,
                    Title: normalizedTitle,
                    Detail: normalizedDetail,
                    TargetId: normalizedTargetId,
                    IsInProgress: isInProgress,
                    TitleKey: normalizedTitleKey,
                    TitleArgs: normalizedTitleArgs,
                    DetailKey: normalizedDetailKey,
                    DetailArgs: normalizedDetailArgs,
                    DiagnosticTrace: normalizedTrace,
                    OwnerSid: normalizedOwnerSid);

                _entries.Add(new StoredActivityEntry(entry, isPublicSystemEvent, rev));
                _totalChars += EstimateEntryChars(entry);
                if (isInProgress)
                {
                    _activeEntries[assignedId] = (entry, isPublicSystemEvent);
                }

                TrimExcessLocked(protectedEntryId: assignedId);
                createdEntry = entry;
            }
        }

        if (shouldSignalPrune)
        {
            SignalPruneWorker();
        }

        return assignedId;
    }

    private void UpdateOperationCore(
        long operationId,
        ActivitySeverity? finalSeverity,
        bool? isInProgress,
        string? updatedTitle,
        string? updatedDetail,
        string? titleKey,
        IReadOnlyList<string>? titleArgs,
        string? detailKey,
        IReadOnlyList<string>? detailArgs,
        string? diagnosticTrace)
    {
        DateTimeOffset nowUtc = TruncateToMilliseconds(DateTimeOffset.UtcNow);
        bool titleUpdated = !string.IsNullOrWhiteSpace(updatedTitle) || !string.IsNullOrWhiteSpace(titleKey);
        bool detailTextUpdated = updatedDetail is not null;
        bool detailUpdated = detailTextUpdated || !string.IsNullOrWhiteSpace(detailKey);
        bool traceUpdated = diagnosticTrace is not null;

        string? normalizedTitle = string.IsNullOrWhiteSpace(updatedTitle) ? null : NormalizeRequired(updatedTitle, MaxTitleChars);
        string? normalizedDetail = updatedDetail is null ? null : NormalizeOptional(updatedDetail, MaxDetailChars);
        string? normalizedTitleKey = titleUpdated ? NormalizeOptional(titleKey, MaxKeyChars) : null;
        string[]? normalizedTitleArgs = titleUpdated ? NormalizeArgs(titleArgs) : null;
        string? normalizedDetailKey = detailUpdated ? NormalizeOptional(detailKey, MaxKeyChars) : null;
        string[]? normalizedDetailArgs = detailUpdated ? NormalizeArgs(detailArgs) : null;
        string? normalizedTrace = traceUpdated ? NormalizeOptional(diagnosticTrace, MaxDiagnosticTraceChars) : null;

        bool shouldSignalPrune = false;

        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            if (_database is not null)
            {
                if (TryUpdatePersistentLocked(
                    operationId,
                    nowUtc,
                    finalSeverity,
                    isInProgress,
                    titleUpdated,
                    normalizedTitle,
                    normalizedTitleKey,
                    normalizedTitleArgs,
                    detailUpdated,
                    detailTextUpdated,
                    normalizedDetail,
                    normalizedDetailKey,
                    normalizedDetailArgs,
                    traceUpdated,
                    normalizedTrace,
                    out long dbRev))
                {
                    _latestRevision = Math.Max(_latestRevision, dbRev);
                    if (isInProgress == false)
                    {
                        _activeEntries.Remove(operationId);
                    }
                    else if (_activeEntries.TryGetValue(operationId, out (ActivityLogEntry Entry, bool IsPublic) tracked))
                    {
                        ActivityLogEntry updatedActive = tracked.Entry with
                        {
                            TimestampUtc = nowUtc,
                            Severity = finalSeverity ?? tracked.Entry.Severity,
                            Title = normalizedTitle ?? tracked.Entry.Title,
                            Detail = updatedDetail is null ? tracked.Entry.Detail : normalizedDetail,
                            IsInProgress = isInProgress ?? tracked.Entry.IsInProgress,
                            TitleKey = titleUpdated ? normalizedTitleKey : tracked.Entry.TitleKey,
                            TitleArgs = titleUpdated ? normalizedTitleArgs : tracked.Entry.TitleArgs,
                            DetailKey = detailUpdated ? normalizedDetailKey : tracked.Entry.DetailKey,
                            DetailArgs = detailUpdated ? normalizedDetailArgs : tracked.Entry.DetailArgs,
                            DiagnosticTrace = traceUpdated ? normalizedTrace : tracked.Entry.DiagnosticTrace,
                        };
                        _activeEntries[operationId] = (updatedActive, tracked.IsPublic);
                    }

                    _writesSinceQuotaCheck++;
                    _bytesSinceQuotaCheck += (normalizedDetail?.Length ?? 0) + (normalizedTrace?.Length ?? 0) + 128;
                    shouldSignalPrune = IsQuotaCheckDueLocked();
                }
            }
            else
            {
                for (int i = _entries.Count - 1; i >= 0; i--)
                {
                    if (_entries[i].Entry.Id == operationId)
                    {
                        StoredActivityEntry stored = _entries[i];
                        ActivityLogEntry existing = stored.Entry;
                        ActivityLogEntry updated = existing with
                        {
                            TimestampUtc = nowUtc,
                            Severity = finalSeverity ?? existing.Severity,
                            Title = normalizedTitle ?? existing.Title,
                            Detail = updatedDetail is null ? existing.Detail : normalizedDetail,
                            IsInProgress = isInProgress ?? existing.IsInProgress,
                            TitleKey = titleUpdated ? normalizedTitleKey : existing.TitleKey,
                            TitleArgs = titleUpdated ? normalizedTitleArgs : existing.TitleArgs,
                            DetailKey = detailUpdated ? normalizedDetailKey : existing.DetailKey,
                            DetailArgs = detailUpdated ? normalizedDetailArgs : existing.DetailArgs,
                            DiagnosticTrace = traceUpdated ? normalizedTrace : existing.DiagnosticTrace,
                        };

                        long rev = ++_latestRevision;
                        _totalChars += EstimateEntryChars(updated) - EstimateEntryChars(existing);
                        _entries[i] = new StoredActivityEntry(updated, stored.IsPublicSystemEvent, rev);
                        if (updated.IsInProgress)
                        {
                            _activeEntries[operationId] = (updated, stored.IsPublicSystemEvent);
                        }
                        else
                        {
                            _activeEntries.Remove(operationId);
                        }

                        TrimExcessLocked(protectedEntryId: operationId);
                        return;
                    }
                }
            }
        }

        if (shouldSignalPrune)
        {
            SignalPruneWorker();
        }
    }

    private bool TryInsertPersistentLocked(
        ActivityLogEntry template,
        bool isPublicSystemEvent,
        out long assignedId,
        out long assignedRevision)
    {
        assignedId = 0;
        assignedRevision = _latestRevision;

        for (int attempt = 0; attempt < 2 && _database is not null; attempt++)
        {
            try
            {
                (assignedId, assignedRevision) = _database.Insert(template, isPublicSystemEvent);
                return true;
            }
            catch (SqliteException ex) when (attempt == 0 && SqliteDatabaseSupport.IsCorruptionError(ex))
            {
                RecoverCorruptedDatabaseLocked(ex);
            }
            catch (SqliteException ex)
            {
                LogInsertFailed(_logger, template.Title, ex);
                return false;
            }
        }

        return false;
    }

    private bool TryUpdatePersistentLocked(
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
        assignedRevision = _latestRevision;

        for (int attempt = 0; attempt < 2 && _database is not null; attempt++)
        {
            try
            {
                return _database.UpdateOperation(
                    operationId,
                    timestampUtc,
                    finalSeverity,
                    isInProgress,
                    titleUpdated,
                    updatedTitle,
                    titleKey,
                    titleArgs,
                    detailUpdated,
                    detailTextUpdated,
                    updatedDetail,
                    detailKey,
                    detailArgs,
                    traceUpdated,
                    diagnosticTrace,
                    out assignedRevision);
            }
            catch (SqliteException ex) when (attempt == 0 && SqliteDatabaseSupport.IsCorruptionError(ex))
            {
                RecoverCorruptedDatabaseLocked(ex);
            }
            catch (SqliteException ex)
            {
                LogUpdateFailed(_logger, operationId, ex);
                return false;
            }
        }

        return false;
    }

    private ActivityLogDatabase? TryOpenDatabaseWithRecoveryLocked(string dbPath, bool isInitialAttach)
    {
        try
        {
            return new ActivityLogDatabase(dbPath, _logger);
        }
        catch (ActivityFutureSchemaVersionException ex)
        {
            LogFutureSchemaPreserved(_logger, ex.DbPath, ex.StoredVersion, ex.MaxSupportedVersion, ex);
            return null;
        }
        catch (SqliteException ex) when (SqliteDatabaseSupport.IsCorruptionError(ex))
        {
            string quarantined = SqliteDatabaseSupport.QuarantineDatabaseFiles(dbPath);
            LogDatabaseQuarantined(_logger, dbPath, quarantined, ex);
            try
            {
                return new ActivityLogDatabase(dbPath, _logger);
            }
            catch (Exception recreateEx) when (recreateEx is SqliteException or IOException or UnauthorizedAccessException)
            {
                LogDatabaseRecreateFailed(_logger, dbPath, recreateEx);
                return null;
            }
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException)
        {
            LogDatabaseOpenFallback(_logger, dbPath, isInitialAttach, ex);
            return null;
        }
    }

    private void RecoverCorruptedDatabaseLocked(SqliteException corruptionException)
    {
        string? dbPath = _databasePath;
        _database?.Dispose();
        _database = null;

        if (string.IsNullOrWhiteSpace(dbPath))
        {
            return;
        }

        string quarantined = SqliteDatabaseSupport.QuarantineDatabaseFiles(dbPath);
        LogMidRunCorruptionRecovered(_logger, dbPath, quarantined, corruptionException);

        try
        {
            var rebuilt = new ActivityLogDatabase(dbPath, _logger);
            List<(ActivityLogEntry Entry, bool IsPublicSystemEvent)> activeSnapshot = new(_activeEntries.Count);
            foreach ((ActivityLogEntry Entry, bool IsPublicSystemEvent) item in _activeEntries.Values)
            {
                activeSnapshot.Add(item);
            }

            rebuilt.SeedWatermarksAfterRecovery(_nextId, _latestRevision, activeSnapshot);
            _database = rebuilt;
            _nextId = Math.Max(_nextId, rebuilt.HighestId);
            _latestRevision = Math.Max(_latestRevision, rebuilt.LatestRevision);
            _clearRevision = Math.Max(_clearRevision, rebuilt.ClearRevision);
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException)
        {
            LogMidRunRebuildFailed(_logger, dbPath, ex);
            _database = null;
        }
    }

    private ActivityQueryResult QueryInMemoryLocked(ActivityQueryParameters parameters)
    {
        int limit = Math.Clamp(parameters.Limit ?? ActivityLogDatabase.DefaultPageSize, 1, ActivityLogDatabase.MaxPageSize);
        bool restrictToNonAdmin = parameters.FilterCallerSid is not null;
        string? callerSid = NormalizeOptional(parameters.FilterCallerSid, MaxOwnerSidChars);

        // Mode 1: AfterActivityId ascending drain
        if (parameters.AfterActivityId.HasValue)
        {
            List<ActivityLogEntry> matches = [];
            for (int i = 0; i < _entries.Count; i++)
            {
                StoredActivityEntry stored = _entries[i];
                if (stored.Entry.Id <= parameters.AfterActivityId.Value)
                {
                    continue;
                }

                if (!MatchesInMemoryFilters(stored, parameters.Filter, parameters.CategoryFilter, parameters.SeverityFilter, restrictToNonAdmin, callerSid))
                {
                    continue;
                }

                matches.Add(SanitizeForCaller(stored.Entry, restrictToNonAdmin));
            }

            matches.Sort(static (a, b) => a.Id.CompareTo(b.Id));
            return ApplyMemoryByteBudget(matches, limit, _latestRevision, resetRequired: false, ensureAtLeastOne: true);
        }

        // Mode 2: InProgress tab
        if (parameters.Filter == ActivityFilterMode.InProgress)
        {
            List<ActivityLogEntry> active = [];
            for (int i = 0; i < _entries.Count; i++)
            {
                StoredActivityEntry stored = _entries[i];
                if (!stored.Entry.IsInProgress)
                {
                    continue;
                }

                if (!MatchesInMemoryFilters(stored, parameters.Filter, parameters.CategoryFilter, parameters.SeverityFilter, restrictToNonAdmin, callerSid))
                {
                    continue;
                }

                active.Add(SanitizeForCaller(stored.Entry, restrictToNonAdmin));
            }

            active.Sort(ActivityLogDatabase.CompareNewestFirst);
            return ApplyMemoryByteBudget(active, limit, _latestRevision, resetRequired: false, ensureAtLeastOne: false);
        }

        // Mode 3: Revision delta
        if (parameters.AfterRevision.HasValue)
        {
            long afterRev = parameters.AfterRevision.Value;
            bool forceReset = afterRev > _latestRevision
                || _clearRevision > afterRev
                || (_latestRevision - afterRev) > ActivityLogDatabase.MaxRevisionDeltaWindow;

            if (!forceReset && _latestRevision <= afterRev)
            {
                return new ActivityQueryResult([], HasMore: false, _latestRevision, ResetRequired: false);
            }

            if (!forceReset)
            {
                List<ActivityLogEntry> changed = [];
                for (int i = 0; i < _entries.Count; i++)
                {
                    StoredActivityEntry stored = _entries[i];
                    if (stored.Revision <= afterRev)
                    {
                        continue;
                    }

                    if (!MatchesInMemoryFilters(stored, parameters.Filter, parameters.CategoryFilter, parameters.SeverityFilter, restrictToNonAdmin, callerSid))
                    {
                        continue;
                    }

                    changed.Add(SanitizeForCaller(stored.Entry, restrictToNonAdmin));
                }

                changed.Sort(ActivityLogDatabase.CompareNewestFirst);
                ActivityQueryResult bounded = ApplyMemoryByteBudget(changed, limit, _latestRevision, resetRequired: false, ensureAtLeastOne: false);
                if (!bounded.HasMore)
                {
                    return bounded;
                }
            }

            return QueryInMemoryPageLocked(
                beforeTsMs: null,
                beforeId: null,
                limit,
                parameters.Filter,
                parameters.CategoryFilter,
                parameters.SeverityFilter,
                restrictToNonAdmin,
                callerSid,
                resetRequired: true);
        }

        // Mode 4: Initial page or keyset tail page
        long? beforeTsMs = parameters.BeforeTimestampUtcMs;
        long? beforeId = parameters.BeforeActivityId;
        if (beforeId.HasValue && !beforeTsMs.HasValue)
        {
            for (int i = 0; i < _entries.Count; i++)
            {
                StoredActivityEntry stored = _entries[i];
                if (stored.Entry.Id == beforeId.Value
                    && !stored.Entry.IsInProgress
                    && IsVisibleToCaller(stored, restrictToNonAdmin, callerSid))
                {
                    beforeTsMs = stored.Entry.TimestampUtc.ToUnixTimeMilliseconds();
                    break;
                }
            }

            if (!beforeTsMs.HasValue)
            {
                return new ActivityQueryResult([], HasMore: false, _latestRevision, ResetRequired: false);
            }
        }

        return QueryInMemoryPageLocked(
            beforeTsMs,
            beforeId,
            limit,
            parameters.Filter,
            parameters.CategoryFilter,
            parameters.SeverityFilter,
            restrictToNonAdmin,
            callerSid,
            resetRequired: false);
    }

    private ActivityQueryResult QueryInMemoryPageLocked(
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
        List<ActivityLogEntry> active = [];
        List<ActivityLogEntry> completed = [];

        for (int i = 0; i < _entries.Count; i++)
        {
            StoredActivityEntry stored = _entries[i];
            if (!MatchesInMemoryFilters(stored, filter, categoryFilter, severityFilter, restrictToNonAdmin, callerSid))
            {
                continue;
            }

            if (stored.Entry.IsInProgress)
            {
                if (isInitialPage && filter != ActivityFilterMode.Issues)
                {
                    active.Add(SanitizeForCaller(stored.Entry, restrictToNonAdmin));
                }

                continue;
            }

            if (beforeTsMs.HasValue && beforeId.HasValue)
            {
                long rowTs = stored.Entry.TimestampUtc.ToUnixTimeMilliseconds();
                if (rowTs > beforeTsMs.Value || (rowTs == beforeTsMs.Value && stored.Entry.Id >= beforeId.Value))
                {
                    continue;
                }
            }

            completed.Add(SanitizeForCaller(stored.Entry, restrictToNonAdmin));
        }

        active.Sort(ActivityLogDatabase.CompareNewestFirst);
        completed.Sort(ActivityLogDatabase.CompareNewestFirst);

        var combined = new List<ActivityLogEntry>(Math.Min(active.Count, ActivityLogDatabase.MaxActiveEntriesPerPage) + Math.Min(completed.Count, limit));
        int usedBytes = 0;
        int activeTake = Math.Min(active.Count, ActivityLogDatabase.MaxActiveEntriesPerPage);
        for (int i = 0; i < activeTake; i++)
        {
            int entryBytes = ActivityLogDatabase.EstimateSerializedBytes(active[i]);
            if (usedBytes + entryBytes > ActivityLogDatabase.MaxResponseEstimatedBytes / 2)
            {
                break;
            }

            combined.Add(active[i]);
            usedBytes += entryBytes;
        }

        bool hasMore = false;
        int completedIncluded = 0;
        for (int i = 0; i < completed.Count; i++)
        {
            if (completedIncluded >= limit)
            {
                hasMore = true;
                break;
            }

            int entryBytes = ActivityLogDatabase.EstimateSerializedBytes(completed[i]);
            if (completedIncluded > 0 && usedBytes + entryBytes > ActivityLogDatabase.MaxResponseEstimatedBytes)
            {
                hasMore = true;
                break;
            }

            combined.Add(completed[i]);
            usedBytes += entryBytes;
            completedIncluded++;
        }

        return new ActivityQueryResult(combined, hasMore, _latestRevision, resetRequired);
    }

    private static ActivityQueryResult ApplyMemoryByteBudget(
        List<ActivityLogEntry> sortedMatches,
        int limit,
        long latestRevision,
        bool resetRequired,
        bool ensureAtLeastOne)
    {
        var result = new List<ActivityLogEntry>(Math.Min(sortedMatches.Count, limit));
        int usedBytes = 0;
        bool hasMore = false;

        for (int i = 0; i < sortedMatches.Count; i++)
        {
            if (result.Count >= limit)
            {
                hasMore = true;
                break;
            }

            int entryBytes = ActivityLogDatabase.EstimateSerializedBytes(sortedMatches[i]);
            if (result.Count > 0 && usedBytes + entryBytes > ActivityLogDatabase.MaxResponseEstimatedBytes)
            {
                hasMore = true;
                break;
            }

            if (!ensureAtLeastOne && result.Count == 0 && entryBytes > ActivityLogDatabase.MaxResponseEstimatedBytes)
            {
                hasMore = true;
                break;
            }

            result.Add(sortedMatches[i]);
            usedBytes += entryBytes;
        }

        return new ActivityQueryResult(result, hasMore, latestRevision, resetRequired);
    }

    private static bool MatchesInMemoryFilters(
        StoredActivityEntry stored,
        ActivityFilterMode? filter,
        ActivityCategory? categoryFilter,
        ActivitySeverity? severityFilter,
        bool restrictToNonAdmin,
        string? callerSid)
    {
        if (!IsVisibleToCaller(stored, restrictToNonAdmin, callerSid))
        {
            return false;
        }

        ActivityLogEntry entry = stored.Entry;
        if (filter == ActivityFilterMode.InProgress && !entry.IsInProgress)
        {
            return false;
        }

        if (filter == ActivityFilterMode.Issues && entry.Severity is not (ActivitySeverity.Warning or ActivitySeverity.Error))
        {
            return false;
        }

        if (categoryFilter.HasValue && entry.Category != categoryFilter.Value)
        {
            return false;
        }

        if (severityFilter.HasValue && entry.Severity != severityFilter.Value)
        {
            return false;
        }

        return true;
    }

    private static bool IsVisibleToCaller(StoredActivityEntry stored, bool restrictToNonAdmin, string? callerSid)
    {
        if (!restrictToNonAdmin)
        {
            return true;
        }

        if (stored.IsPublicSystemEvent)
        {
            return true;
        }

        return callerSid is not null
            && !string.IsNullOrWhiteSpace(stored.Entry.OwnerSid)
            && string.Equals(stored.Entry.OwnerSid, callerSid, StringComparison.OrdinalIgnoreCase);
    }

    private static ActivityLogEntry SanitizeForCaller(ActivityLogEntry entry, bool restrictToNonAdmin)
    {
        if (!restrictToNonAdmin)
        {
            return entry;
        }

        if (string.Equals(entry.TitleKey, "Activity.ServiceReady", StringComparison.Ordinal))
        {
            return entry with
            {
                Detail = null,
                DetailKey = null,
                DetailArgs = null,
                DiagnosticTrace = null,
            };
        }

        return entry.DiagnosticTrace is not null
            ? entry with { DiagnosticTrace = null }
            : entry;
    }

    private bool TryConsumeClientRateToken(string callerSid)
    {
        long nowTicks = Environment.TickCount64;
        lock (_lock)
        {
            if (_clientRateBuckets.Count >= MaxTrackedClientRateLimitSids
                && !_clientRateBuckets.ContainsKey(callerSid))
            {
                PruneStaleClientRateBucketsLocked(nowTicks);
                if (_clientRateBuckets.Count >= MaxTrackedClientRateLimitSids)
                {
                    return false;
                }
            }

            if (!_clientRateBuckets.TryGetValue(callerSid, out ClientRateBucket? bucket))
            {
                bucket = new ClientRateBucket
                {
                    Tokens = ClientRateLimitBurst,
                    LastUpdateTimestamp = nowTicks,
                };
                _clientRateBuckets[callerSid] = bucket;
            }
            else
            {
                double elapsedSeconds = Math.Max(0.0, (nowTicks - bucket.LastUpdateTimestamp) / 1000.0);
                bucket.Tokens = Math.Min(ClientRateLimitBurst, bucket.Tokens + (elapsedSeconds * ClientRateLimitRefillPerSecond));
                bucket.LastUpdateTimestamp = nowTicks;
            }

            if (bucket.Tokens < 1.0)
            {
                return false;
            }

            bucket.Tokens -= 1.0;
            return true;
        }
    }

    private void PruneStaleClientRateBucketsLocked(long nowTicks)
    {
        long idleMs = (long)s_clientRateLimitIdleAge.TotalMilliseconds;
        List<string>? staleKeys = null;
        foreach (KeyValuePair<string, ClientRateBucket> pair in _clientRateBuckets)
        {
            if (nowTicks - pair.Value.LastUpdateTimestamp >= idleMs)
            {
                staleKeys ??= [];
                staleKeys.Add(pair.Key);
            }
        }

        if (staleKeys is not null)
        {
            for (int i = 0; i < staleKeys.Count; i++)
            {
                _clientRateBuckets.Remove(staleKeys[i]);
            }
        }
    }

    private bool TrackWriteAndCheckQuotaDueLocked(ActivityLogEntry entry)
    {
        _writesSinceQuotaCheck++;
        _bytesSinceQuotaCheck += EstimateEntryChars(entry) * 2L + 256L;
        return IsQuotaCheckDueLocked();
    }

    private bool IsQuotaCheckDueLocked()
    {
        if (_writesSinceQuotaCheck < QuotaCheckWriteThreshold && _bytesSinceQuotaCheck < QuotaCheckBytesThreshold)
        {
            return false;
        }

        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (now - _lastQuotaCheckUtc < s_quotaCheckMinInterval)
        {
            return false;
        }

        _writesSinceQuotaCheck = 0;
        _bytesSinceQuotaCheck = 0;
        _lastQuotaCheckUtc = now;
        return true;
    }

    private void StartPruneWorkerLocked()
    {
        if (_pruneWorkerTask is not null)
        {
            return;
        }

        _pruneCts = new CancellationTokenSource();
        _pruneSignal = new SemaphoreSlim(0, 1);
        CancellationToken token = _pruneCts.Token;
        SemaphoreSlim signal = _pruneSignal;
        _pruneWorkerTask = Task.Run(() => PruneWorkerLoopAsync(signal, token), CancellationToken.None);
    }

    private void SignalPruneWorker()
    {
        SemaphoreSlim? signal;
        lock (_lock)
        {
            if (_disposed || _database is null)
            {
                return;
            }

            signal = _pruneSignal;
        }

        if (signal is not null)
        {
            try
            {
                _ = signal.Release();
            }
            catch (Exception ex) when (ex is SemaphoreFullException or ObjectDisposedException)
            {
            }
        }
    }

    private async Task PruneWorkerLoopAsync(SemaphoreSlim signal, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                await signal.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }

            RunChunkedQuotaEnforcement(cancellationToken);
        }
    }

    private void RunChunkedQuotaEnforcement(CancellationToken cancellationToken)
    {
        // Phase 1: check size and drain existing freelist/WAL in bounded slices before deleting live rows.
        const int maxFreelistSlices = 64;
        bool needsDelete = false;
        for (int slice = 0; slice < maxFreelistSlices && !cancellationToken.IsCancellationRequested; slice++)
        {
            long maxBytes = Volatile.Read(ref _maxStorageBytes);
            long triggerBytes = (long)(maxBytes * ActivityLogDatabase.QuotaTriggerRatio);
            long targetBytes = (long)(maxBytes * ActivityLogDatabase.QuotaTargetRatio);
            bool continueFreelistReclaim = false;

            lock (_lock)
            {
                if (_disposed || _database is null || cancellationToken.IsCancellationRequested)
                {
                    return;
                }

                try
                {
                    long currentBytes = _database.GetTrackedDatabaseBytes();
                    if (slice == 0 && currentBytes < triggerBytes)
                    {
                        return;
                    }

                    if (currentBytes <= targetBytes)
                    {
                        return;
                    }

                    bool reclaimed = _database.ReclaimFreelistAndCheckpoint(maxPasses: 1);
                    long afterBytes = _database.GetTrackedDatabaseBytes();
                    if (afterBytes <= targetBytes)
                    {
                        return;
                    }

                    if (reclaimed)
                    {
                        continueFreelistReclaim = true;
                    }
                    else
                    {
                        needsDelete = afterBytes >= triggerBytes;
                    }
                }
                catch (SqliteException ex) when (SqliteDatabaseSupport.IsCorruptionError(ex))
                {
                    RecoverCorruptedDatabaseLocked(ex);
                    return;
                }
                catch (SqliteException ex)
                {
                    LogQuotaPreCheckFailed(_logger, ex);
                    return;
                }
            }

            if (!continueFreelistReclaim)
            {
                break;
            }

            Thread.Yield();
        }

        if (!needsDelete)
        {
            lock (_lock)
            {
                if (_disposed || _database is null || cancellationToken.IsCancellationRequested)
                {
                    return;
                }

                try
                {
                    long maxBytes = Volatile.Read(ref _maxStorageBytes);
                    long triggerBytes = (long)(maxBytes * ActivityLogDatabase.QuotaTriggerRatio);
                    needsDelete = _database.GetTrackedDatabaseBytes() >= triggerBytes;
                }
                catch (SqliteException ex) when (SqliteDatabaseSupport.IsCorruptionError(ex))
                {
                    RecoverCorruptedDatabaseLocked(ex);
                    return;
                }
                catch (SqliteException ex)
                {
                    LogQuotaPreCheckFailed(_logger, ex);
                    return;
                }
            }

            if (!needsDelete)
            {
                return;
            }
        }

        // Phase 2: chunked deletes + freelist vacuum releasing _lock between slices so live IPC calls never stall.
        const int maxSafetySlices = 256;
        for (int slice = 0; slice < maxSafetySlices && !cancellationToken.IsCancellationRequested; slice++)
        {
            long maxBytes = Volatile.Read(ref _maxStorageBytes);
            bool continuePruning;

            lock (_lock)
            {
                if (_disposed || _database is null || cancellationToken.IsCancellationRequested)
                {
                    return;
                }

                try
                {
                    continuePruning = _database.PruneQuotaSlice(maxBytes, out _);
                }
                catch (SqliteException ex) when (SqliteDatabaseSupport.IsCorruptionError(ex))
                {
                    RecoverCorruptedDatabaseLocked(ex);
                    return;
                }
                catch (SqliteException ex)
                {
                    LogQuotaSliceFailed(_logger, ex);
                    return;
                }
            }

            if (!continuePruning)
            {
                return;
            }

            Thread.Yield();
        }
    }

    private void TrimExcessLocked(long protectedEntryId = 0)
    {
        // Pass 1: evict oldest completed entries first while over count or total-char budget.
        for (int i = 0; i < _entries.Count && (_entries.Count > _capacity || _totalChars > MaxTotalChars); i++)
        {
            if (!_entries[i].Entry.IsInProgress && _entries[i].Entry.Id != protectedEntryId)
            {
                _totalChars -= EstimateEntryChars(_entries[i].Entry);
                _entries.RemoveAt(i);
                i--;
            }
        }

        // Pass 2: if still over capacity/memory budget (e.g., flooded with in-progress operations),
        // evict oldest in-progress entries as a last resort while preserving the just-modified entry.
        for (int i = 0; i < _entries.Count && (_entries.Count > _capacity || _totalChars > MaxTotalChars); i++)
        {
            if (_entries[i].Entry.Id != protectedEntryId && _entries.Count > 1)
            {
                _activeEntries.Remove(_entries[i].Entry.Id);
                _totalChars -= EstimateEntryChars(_entries[i].Entry);
                _entries.RemoveAt(i);
                i--;
            }
        }

        if (_totalChars < 0)
        {
            _totalChars = 0;
        }
    }

    private static DateTimeOffset TruncateToMilliseconds(DateTimeOffset utcNow) =>
        DateTimeOffset.FromUnixTimeMilliseconds(utcNow.ToUnixTimeMilliseconds());

    private static long ClampStorageMbToBytes(int maxStorageMb)
    {
        int clampedMb = maxStorageMb <= 0 ? 1024 : Math.Clamp(maxStorageMb, 64, 16384);
        return (long)clampedMb * 1024L * 1024L;
    }

    private static string NormalizeRequired(string value, int maxChars)
    {
        string trimmed = value.Trim();
        return trimmed.Length <= maxChars ? trimmed : trimmed[..maxChars];
    }

    private static string? NormalizeOptional(string? value, int maxChars = MaxDetailChars)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        string trimmed = value.Trim();
        return trimmed.Length <= maxChars ? trimmed : trimmed[..maxChars];
    }

    private static string[]? NormalizeArgs(IReadOnlyList<string>? args)
    {
        if (args is null || args.Count == 0)
        {
            return null;
        }

        int count = Math.Min(args.Count, MaxArgCount);
        string[] result = new string[count];
        for (int i = 0; i < count; i++)
        {
            string raw = args[i] ?? string.Empty;
            result[i] = raw.Length <= MaxArgChars ? raw : raw[..MaxArgChars];
        }

        return result;
    }

    private static int EstimateEntryChars(ActivityLogEntry entry)
    {
        int total = (entry.Title?.Length ?? 0)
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
                total += entry.TitleArgs[i]?.Length ?? 0;
            }
        }

        if (entry.DetailArgs is { Count: > 0 })
        {
            for (int i = 0; i < entry.DetailArgs.Count; i++)
            {
                total += entry.DetailArgs[i]?.Length ?? 0;
            }
        }

        return total;
    }

    [LoggerMessage(EventId = 4310, Level = LogLevel.Information, Message = "Reconciled {Count} interrupted in-progress activity entry(ies) from a previous service session.")]
    private static partial void LogInterruptedEntriesReconciled(ILogger logger, int count);

    [LoggerMessage(EventId = 4311, Level = LogLevel.Warning, Message = "Activity database query failed after corruption recovery.")]
    private static partial void LogQueryFailedAfterRecovery(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 4312, Level = LogLevel.Warning, Message = "Activity database query failed; returning empty snapshot.")]
    private static partial void LogQueryFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 4313, Level = LogLevel.Warning, Message = "Failed to read recent activity entries for diagnostic export.")]
    private static partial void LogDiagnosticsReadFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 4314, Level = LogLevel.Warning, Message = "Failed to clear completed entries from Activity database.")]
    private static partial void LogClearFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 4315, Level = LogLevel.Warning, Message = "Failed to persist activity entry '{Title}'.")]
    private static partial void LogInsertFailed(ILogger logger, string title, Exception exception);

    [LoggerMessage(EventId = 4316, Level = LogLevel.Warning, Message = "Failed to update activity operation {OperationId}.")]
    private static partial void LogUpdateFailed(ILogger logger, long operationId, Exception exception);

    [LoggerMessage(EventId = 4317, Level = LogLevel.Warning, Message = "Activity database '{DbPath}' uses newer schema v{StoredVersion} (max supported v{MaxVersion}); preserving file untouched and falling back to bounded in-memory mode.")]
    private static partial void LogFutureSchemaPreserved(ILogger logger, string dbPath, int storedVersion, int maxVersion, Exception exception);

    [LoggerMessage(EventId = 4318, Level = LogLevel.Warning, Message = "Quarantined corrupted Activity database '{DbPath}' to '{QuarantinedPath}' and recreating.")]
    private static partial void LogDatabaseQuarantined(ILogger logger, string dbPath, string quarantinedPath, Exception exception);

    [LoggerMessage(EventId = 4319, Level = LogLevel.Error, Message = "Failed to recreate Activity database '{DbPath}'; falling back to in-memory mode.")]
    private static partial void LogDatabaseRecreateFailed(ILogger logger, string dbPath, Exception exception);

    [LoggerMessage(EventId = 4320, Level = LogLevel.Warning, Message = "Unable to open Activity database '{DbPath}' (initialAttach={InitialAttach}); continuing in bounded in-memory mode.")]
    private static partial void LogDatabaseOpenFallback(ILogger logger, string dbPath, bool initialAttach, Exception exception);

    [LoggerMessage(EventId = 4321, Level = LogLevel.Warning, Message = "Mid-run Activity database corruption detected; quarantined '{DbPath}' to '{QuarantinedPath}' and rebuilding.")]
    private static partial void LogMidRunCorruptionRecovered(ILogger logger, string dbPath, string quarantinedPath, Exception exception);

    [LoggerMessage(EventId = 4322, Level = LogLevel.Error, Message = "Failed to rebuild Activity database '{DbPath}'; falling back to in-memory mode.")]
    private static partial void LogMidRunRebuildFailed(ILogger logger, string dbPath, Exception exception);

    [LoggerMessage(EventId = 4323, Level = LogLevel.Warning, Message = "Activity database quota pre-check failed.")]
    private static partial void LogQuotaPreCheckFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 4324, Level = LogLevel.Warning, Message = "Activity database quota pruning slice failed.")]
    private static partial void LogQuotaSliceFailed(ILogger logger, Exception exception);
}
