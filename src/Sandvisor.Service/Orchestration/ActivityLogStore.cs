using Sandvisor.Core.Models;

namespace Sandvisor.Service.Orchestration;

/// <summary>
/// Thread-safe in-memory ring buffer of structured service activity events surfaced in the
/// desktop UI's real-time Activity Timeline tab via <see cref="IpcCommandNames.GetActivityLog"/>.
/// </summary>
public sealed class ActivityLogStore
{
    private const int DefaultCapacity = 400;

    private readonly Lock _lock = new();
    private readonly List<ActivityLogEntry> _entries = [];
    private readonly int _capacity;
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
        string? ownerSid = null)
    {
        if (string.IsNullOrWhiteSpace(title))
        {
            return 0;
        }

        lock (_lock)
        {
            long id = ++_nextId;
            _entries.Add(new ActivityLogEntry(
                Id: id,
                TimestampUtc: DateTimeOffset.UtcNow,
                Category: category,
                Severity: severity,
                Title: title.Trim(),
                Detail: NormalizeOptional(detail),
                TargetId: NormalizeOptional(targetId),
                IsInProgress: isInProgress,
                TitleKey: NormalizeOptional(titleKey),
                TitleArgs: titleArgs is { Count: > 0 } ? [.. titleArgs] : null,
                DetailKey: NormalizeOptional(detailKey),
                DetailArgs: detailArgs is { Count: > 0 } ? [.. detailArgs] : null,
                DiagnosticTrace: NormalizeOptional(diagnosticTrace),
                OwnerSid: NormalizeOptional(ownerSid)));

            TrimExcessLocked();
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
                if (_entries[i].Id == operationId)
                {
                    ActivityLogEntry existing = _entries[i];
                    bool titleUpdated = !string.IsNullOrWhiteSpace(updatedTitle) || !string.IsNullOrWhiteSpace(titleKey);
                    bool detailUpdated = updatedDetail is not null || !string.IsNullOrWhiteSpace(detailKey);
                    _entries[i] = existing with
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        Severity = finalSeverity,
                        Title = string.IsNullOrWhiteSpace(updatedTitle) ? existing.Title : updatedTitle.Trim(),
                        Detail = updatedDetail is null ? existing.Detail : NormalizeOptional(updatedDetail),
                        IsInProgress = false,
                        TitleKey = titleUpdated ? NormalizeOptional(titleKey) : existing.TitleKey,
                        TitleArgs = titleUpdated ? (titleArgs is { Count: > 0 } ? [.. titleArgs] : null) : existing.TitleArgs,
                        DetailKey = detailUpdated ? NormalizeOptional(detailKey) : existing.DetailKey,
                        DetailArgs = detailUpdated ? (detailArgs is { Count: > 0 } ? [.. detailArgs] : null) : existing.DetailArgs,
                        DiagnosticTrace = diagnosticTrace is null ? existing.DiagnosticTrace : NormalizeOptional(diagnosticTrace),
                    };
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
                if (_entries[i].Id == operationId)
                {
                    ActivityLogEntry existing = _entries[i];
                    bool titleUpdated = !string.IsNullOrWhiteSpace(updatedTitle) || !string.IsNullOrWhiteSpace(titleKey);
                    bool detailUpdated = updatedDetail is not null || !string.IsNullOrWhiteSpace(detailKey);
                    _entries[i] = existing with
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        Title = string.IsNullOrWhiteSpace(updatedTitle) ? existing.Title : updatedTitle.Trim(),
                        Detail = updatedDetail is null ? existing.Detail : NormalizeOptional(updatedDetail),
                        TitleKey = titleUpdated ? NormalizeOptional(titleKey) : existing.TitleKey,
                        TitleArgs = titleUpdated ? (titleArgs is { Count: > 0 } ? [.. titleArgs] : null) : existing.TitleArgs,
                        DetailKey = detailUpdated ? NormalizeOptional(detailKey) : existing.DetailKey,
                        DetailArgs = detailUpdated ? (detailArgs is { Count: > 0 } ? [.. detailArgs] : null) : existing.DetailArgs,
                        DiagnosticTrace = diagnosticTrace is null ? existing.DiagnosticTrace : NormalizeOptional(diagnosticTrace),
                    };
                    return;
                }
            }
        }
    }

    public IReadOnlyList<ActivityLogEntry> GetSnapshot(long? afterId = null, string? filterCallerSid = null)
    {
        string? normalizedCallerSid = NormalizeOptional(filterCallerSid);

        lock (_lock)
        {
            if (afterId is null or <= 0 && normalizedCallerSid is null)
            {
                return [.. _entries];
            }

            List<ActivityLogEntry> result = [];
            for (int i = 0; i < _entries.Count; i++)
            {
                ActivityLogEntry entry = _entries[i];
                if (afterId is > 0 && entry.Id <= afterId.Value)
                {
                    continue;
                }

                if (normalizedCallerSid is not null
                    && !string.IsNullOrWhiteSpace(entry.OwnerSid)
                    && !string.Equals(entry.OwnerSid, normalizedCallerSid, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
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
            _entries.RemoveAll(static e => !e.IsInProgress);
        }
    }

    private void TrimExcessLocked()
    {
        if (_entries.Count <= _capacity)
        {
            return;
        }

        int overflow = _entries.Count - _capacity;
        for (int i = 0; i < _entries.Count && overflow > 0; i++)
        {
            if (!_entries[i].IsInProgress)
            {
                _entries.RemoveAt(i);
                i--;
                overflow--;
            }
        }
    }

    private static string? NormalizeOptional(string? value)
    {
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }
}
