using Sandvisor.Core.Models;

namespace Sandvisor.Service.Orchestration;

/// <summary>
/// Thread-safe in-memory ring buffer of structured service activity events surfaced in the
/// desktop UI's real-time Activity Timeline tab via <see cref="IpcCommandNames.GetActivityLog"/>.
/// </summary>
public sealed class ActivityLogStore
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

    private readonly record struct StoredActivityEntry(
        ActivityLogEntry Entry,
        bool IsPublicSystemEvent);

    private readonly Lock _lock = new();
    private readonly List<StoredActivityEntry> _entries = [];
    private readonly int _capacity;
    private int _totalChars;
    private long _nextId;
    private volatile bool _isDebugEnabled;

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
        if (string.IsNullOrWhiteSpace(title))
        {
            return 0;
        }

        lock (_lock)
        {
            long id = ++_nextId;
            var entry = new ActivityLogEntry(
                Id: id,
                TimestampUtc: DateTimeOffset.UtcNow,
                Category: category,
                Severity: severity,
                Title: NormalizeRequired(title, MaxTitleChars),
                Detail: NormalizeOptional(detail, MaxDetailChars),
                TargetId: NormalizeOptional(targetId, MaxTargetIdChars),
                IsInProgress: isInProgress,
                TitleKey: NormalizeOptional(titleKey, MaxKeyChars),
                TitleArgs: NormalizeArgs(titleArgs),
                DetailKey: NormalizeOptional(detailKey, MaxKeyChars),
                DetailArgs: NormalizeArgs(detailArgs),
                DiagnosticTrace: NormalizeOptional(diagnosticTrace, MaxDiagnosticTraceChars),
                OwnerSid: NormalizeOptional(ownerSid, MaxOwnerSidChars));

            _entries.Add(new StoredActivityEntry(entry, isPublicSystemEvent));
            _totalChars += EstimateEntryChars(entry);
            TrimExcessLocked(protectedEntryId: id);
            return id;
        }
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

        lock (_lock)
        {
            for (int i = _entries.Count - 1; i >= 0; i--)
            {
                if (_entries[i].Entry.Id == operationId)
                {
                    StoredActivityEntry stored = _entries[i];
                    ActivityLogEntry existing = stored.Entry;
                    bool titleUpdated = !string.IsNullOrWhiteSpace(updatedTitle) || !string.IsNullOrWhiteSpace(titleKey);
                    bool detailUpdated = updatedDetail is not null || !string.IsNullOrWhiteSpace(detailKey);
                    ActivityLogEntry updated = existing with
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        Severity = finalSeverity,
                        Title = string.IsNullOrWhiteSpace(updatedTitle) ? existing.Title : NormalizeRequired(updatedTitle, MaxTitleChars),
                        Detail = updatedDetail is null ? existing.Detail : NormalizeOptional(updatedDetail, MaxDetailChars),
                        IsInProgress = false,
                        TitleKey = titleUpdated ? NormalizeOptional(titleKey, MaxKeyChars) : existing.TitleKey,
                        TitleArgs = titleUpdated ? NormalizeArgs(titleArgs) : existing.TitleArgs,
                        DetailKey = detailUpdated ? NormalizeOptional(detailKey, MaxKeyChars) : existing.DetailKey,
                        DetailArgs = detailUpdated ? NormalizeArgs(detailArgs) : existing.DetailArgs,
                        DiagnosticTrace = diagnosticTrace is null ? existing.DiagnosticTrace : NormalizeOptional(diagnosticTrace, MaxDiagnosticTraceChars),
                    };
                    _totalChars += EstimateEntryChars(updated) - EstimateEntryChars(existing);
                    _entries[i] = stored with { Entry = updated };
                    TrimExcessLocked(protectedEntryId: operationId);
                    return;
                }
            }
        }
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

        lock (_lock)
        {
            for (int i = _entries.Count - 1; i >= 0; i--)
            {
                if (_entries[i].Entry.Id == operationId)
                {
                    StoredActivityEntry stored = _entries[i];
                    ActivityLogEntry existing = stored.Entry;
                    bool titleUpdated = !string.IsNullOrWhiteSpace(updatedTitle) || !string.IsNullOrWhiteSpace(titleKey);
                    bool detailUpdated = updatedDetail is not null || !string.IsNullOrWhiteSpace(detailKey);
                    ActivityLogEntry updated = existing with
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        Title = string.IsNullOrWhiteSpace(updatedTitle) ? existing.Title : NormalizeRequired(updatedTitle, MaxTitleChars),
                        Detail = updatedDetail is null ? existing.Detail : NormalizeOptional(updatedDetail, MaxDetailChars),
                        TitleKey = titleUpdated ? NormalizeOptional(titleKey, MaxKeyChars) : existing.TitleKey,
                        TitleArgs = titleUpdated ? NormalizeArgs(titleArgs) : existing.TitleArgs,
                        DetailKey = detailUpdated ? NormalizeOptional(detailKey, MaxKeyChars) : existing.DetailKey,
                        DetailArgs = detailUpdated ? NormalizeArgs(detailArgs) : existing.DetailArgs,
                        DiagnosticTrace = diagnosticTrace is null ? existing.DiagnosticTrace : NormalizeOptional(diagnosticTrace, MaxDiagnosticTraceChars),
                    };
                    _totalChars += EstimateEntryChars(updated) - EstimateEntryChars(existing);
                    _entries[i] = stored with { Entry = updated };
                    TrimExcessLocked(protectedEntryId: operationId);
                    return;
                }
            }
        }
    }

    public IReadOnlyList<ActivityLogEntry> GetSnapshot(long? afterId = null, string? filterCallerSid = null)
    {
        bool restrictToNonAdmin = filterCallerSid is not null;
        string? normalizedCallerSid = NormalizeOptional(filterCallerSid, MaxOwnerSidChars);

        lock (_lock)
        {
            if (afterId is null or <= 0 && !restrictToNonAdmin)
            {
                List<ActivityLogEntry> all = new(_entries.Count);
                for (int i = 0; i < _entries.Count; i++)
                {
                    all.Add(_entries[i].Entry);
                }

                return all;
            }

            List<ActivityLogEntry> result = [];
            for (int i = 0; i < _entries.Count; i++)
            {
                StoredActivityEntry stored = _entries[i];
                ActivityLogEntry entry = stored.Entry;
                if (afterId is > 0 && entry.Id <= afterId.Value)
                {
                    continue;
                }

                if (restrictToNonAdmin)
                {
                    bool isOwnedByCaller = normalizedCallerSid is not null
                        && !string.IsNullOrWhiteSpace(entry.OwnerSid)
                        && string.Equals(entry.OwnerSid, normalizedCallerSid, StringComparison.OrdinalIgnoreCase);
                    if (!isOwnedByCaller && !stored.IsPublicSystemEvent)
                    {
                        continue;
                    }

                    bool stripReadyDetails = string.Equals(
                        entry.TitleKey,
                        "Activity.ServiceReady",
                        StringComparison.Ordinal);
                    if (stripReadyDetails)
                    {
                        entry = entry with
                        {
                            Detail = null,
                            DetailKey = null,
                            DetailArgs = null,
                            DiagnosticTrace = null,
                        };
                    }
                    else if (entry.DiagnosticTrace is not null)
                    {
                        entry = entry with { DiagnosticTrace = null };
                    }
                }

                result.Add(entry);
            }

            return result;
        }
    }

    public void ClearCompleted()
    {
        lock (_lock)
        {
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
}
