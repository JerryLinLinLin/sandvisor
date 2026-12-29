using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;
using Avalonia;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

public sealed partial class ActivityTimelineItemViewModel : ObservableObject
{
    private readonly string _fallbackTitle;
    private readonly string? _fallbackDetail;
    private readonly string? _titleKey;
    private readonly IReadOnlyList<string>? _titleArgs;
    private readonly string? _detailKey;
    private readonly IReadOnlyList<string>? _detailArgs;

    public ActivityTimelineItemViewModel(
        long sortKey,
        DateTimeOffset timestampUtc,
        ActivityCategory category,
        ActivitySeverity severity,
        string title,
        string? detail,
        string? targetId,
        bool isInProgress,
        bool isLastItem = false,
        string? titleKey = null,
        IReadOnlyList<string>? titleArgs = null,
        string? detailKey = null,
        IReadOnlyList<string>? detailArgs = null,
        string? diagnosticTrace = null)
    {
        SortKey = sortKey;
        TimestampUtc = timestampUtc;
        Category = category;
        Severity = severity;
        _fallbackTitle = title;
        _fallbackDetail = detail;
        _titleKey = titleKey;
        _titleArgs = titleArgs;
        _detailKey = detailKey;
        _detailArgs = detailArgs;
        TargetId = targetId;
        DiagnosticTrace = string.IsNullOrWhiteSpace(diagnosticTrace) ? null : diagnosticTrace.Trim();
        IsInProgress = isInProgress;
        IsLastItem = isLastItem;
    }

    public long SortKey { get; }

    public DateTimeOffset TimestampUtc { get; }

    public DateOnly LocalDate => DateOnly.FromDateTime(TimestampUtc.ToLocalTime().DateTime);

    public ActivityCategory Category { get; }

    public ActivitySeverity Severity { get; }

    public string Title => ResolveLocalizedText(_titleKey, _titleArgs, _fallbackTitle);

    public string? Detail => string.IsNullOrWhiteSpace(_detailKey) && string.IsNullOrWhiteSpace(_fallbackDetail)
        ? null
        : ResolveLocalizedText(_detailKey, _detailArgs, _fallbackDetail ?? string.Empty);

    public string? TargetId { get; }

    public bool HasTargetId => !string.IsNullOrWhiteSpace(TargetId);

    public string? DiagnosticTrace { get; }

    public bool HasDiagnosticTrace => !string.IsNullOrWhiteSpace(DiagnosticTrace);

    public bool IsInProgress { get; }

    [ObservableProperty]
    public partial bool IsSelected { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowConnectorLine))]
    public partial bool IsLastItem { get; set; }

    [ObservableProperty]
    public partial bool ShowDayHeader { get; set; }

    [ObservableProperty]
    public partial string DayHeaderText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool ShowTopDivider { get; set; }

    public bool ShowConnectorLine => !IsLastItem;

    public bool HasDetail => !string.IsNullOrWhiteSpace(Detail);

    public string LocalTimeText => TimestampUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);

    public string FullTimestampText => TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    public string SeverityLabel => IsInProgress || Severity == ActivitySeverity.InProgress
        ? Loc.Instance.ActivityInProgressTag
        : Severity switch
        {
            ActivitySeverity.Success => Loc.Instance.ActivitySeveritySuccess,
            ActivitySeverity.Warning => Loc.Instance.ActivitySeverityWarning,
            ActivitySeverity.Error => Loc.Instance.ActivitySeverityError,
            _ => Loc.Instance.ActivitySeverityInfo,
        };

    public string CategoryLabel => Category switch
    {
        ActivityCategory.System => Loc.Instance.ActivityCategorySystem,
        ActivityCategory.Sandbox => Loc.Instance.ActivityCategorySandbox,
        ActivityCategory.Template => Loc.Instance.ActivityCategoryTemplate,
        ActivityCategory.Image => Loc.Instance.ActivityCategoryImage,
        ActivityCategory.Network => Loc.Instance.ActivityCategoryNetwork,
        ActivityCategory.Standby => Loc.Instance.ActivityCategoryStandby,
        _ => Loc.Instance.ActivityCategorySystem,
    };

    public IconKind CategoryIcon => Category switch
    {
        ActivityCategory.Image => IconKind.Disc,
        ActivityCategory.Sandbox => IconKind.Box,
        ActivityCategory.Template => IconKind.Layers,
        ActivityCategory.Network => IconKind.Globe,
        ActivityCategory.Standby => IconKind.Zap,
        _ => IconKind.Settings,
    };

    public StatusIconState IconState => IsInProgress || Severity == ActivitySeverity.InProgress
        ? StatusIconState.Active
        : Severity switch
        {
            ActivitySeverity.Error => StatusIconState.Error,
            ActivitySeverity.Warning => StatusIconState.Warning,
            _ => StatusIconState.Neutral,
        };

    public bool IsDotBlue => IsInProgress || Severity == ActivitySeverity.InProgress;

    public bool IsDotGreen => !IsInProgress && Severity == ActivitySeverity.Success;

    public bool IsDotWarn => !IsInProgress && Severity == ActivitySeverity.Warning;

    public bool IsDotDanger => !IsInProgress && Severity == ActivitySeverity.Error;

    public bool IsDotNeutral => !IsDotBlue && !IsDotGreen && !IsDotWarn && !IsDotDanger;

    public bool MatchesEntry(ActivityLogEntry entry)
    {
        string? normalizedTrace = string.IsNullOrWhiteSpace(entry.DiagnosticTrace) ? null : entry.DiagnosticTrace.Trim();
        return SortKey == entry.Id
            && TimestampUtc == entry.TimestampUtc
            && Category == entry.Category
            && Severity == entry.Severity
            && IsInProgress == entry.IsInProgress
            && string.Equals(_fallbackTitle, entry.Title, StringComparison.Ordinal)
            && string.Equals(_fallbackDetail, entry.Detail, StringComparison.Ordinal)
            && string.Equals(TargetId, entry.TargetId, StringComparison.Ordinal)
            && string.Equals(_titleKey, entry.TitleKey, StringComparison.Ordinal)
            && string.Equals(_detailKey, entry.DetailKey, StringComparison.Ordinal)
            && AreStringListsEqual(_titleArgs, entry.TitleArgs)
            && AreStringListsEqual(_detailArgs, entry.DetailArgs)
            && string.Equals(DiagnosticTrace, normalizedTrace, StringComparison.Ordinal);
    }

    public void UpdateDayHeader(bool showDayHeader, string dayHeaderText, bool showTopDivider)
    {
        ShowDayHeader = showDayHeader;
        DayHeaderText = dayHeaderText;
        ShowTopDivider = showTopDivider;
    }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Title));
        OnPropertyChanged(nameof(Detail));
        OnPropertyChanged(nameof(HasDetail));
        OnPropertyChanged(nameof(CategoryLabel));
        OnPropertyChanged(nameof(SeverityLabel));
        if (ShowDayHeader)
        {
            DayHeaderText = FormatDayHeader(LocalDate, DateOnly.FromDateTime(DateTime.Now));
        }
    }

    internal static string FormatDayHeader(DateOnly localDate, DateOnly today)
    {
        if (localDate == today)
        {
            return Loc.Instance.ActivityDayToday;
        }

        if (localDate == today.AddDays(-1))
        {
            return Loc.Instance.ActivityDayYesterday;
        }

        return localDate.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
    }

    private static bool AreStringListsEqual(IReadOnlyList<string>? left, IReadOnlyList<string>? right)
    {
        int leftCount = left?.Count ?? 0;
        int rightCount = right?.Count ?? 0;
        if (leftCount != rightCount)
        {
            return false;
        }

        for (int i = 0; i < leftCount; i++)
        {
            if (!string.Equals(left![i], right![i], StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    private static string ResolveLocalizedText(string? key, IReadOnlyList<string>? args, string fallback)
    {
        if (string.IsNullOrWhiteSpace(key))
        {
            return fallback;
        }

        if (SandvisorLocalizer.HasKey(key))
        {
            return SandvisorLocalizer.FormatOrFallback(key, args, fallback);
        }

        if (Loc.HasAppKey(key))
        {
            return Loc.FormatAppOrFallback(key, args, fallback);
        }

        return fallback;
    }
}

public sealed partial class ActivityViewModel : ObservableObject, IDisposable
{
    public const int PageSize = 100;
    private const int MaxClientEntries = 150;
    private const int MaxLoadedServiceEntries = 5_000;

    private static readonly HashSet<string> s_persistedClientTitleKeys = new(StringComparer.Ordinal)
    {
        "AppActivity.DisplayConnectionFailed",
        "AppActivity.SessionError",
    };

    private readonly ISandvisorBackendClient _backend;
    private readonly Action<string, string> _showToast;
    private readonly List<ActivityLogEntry> _serviceEntries = [];
    private readonly List<ActivityLogEntry> _clientEntries = [];
    private readonly DelayedSkeletonGate _initialLoadSkeletonGate;
    private Task? _activeRefreshTask;
    private bool _rerunRefreshAfterActive;

    private long _nextClientEntryId = -1;
    private long _queryGeneration;
    private long? _lastServiceRevision;
    private long? _oldestCompletedTsMs;
    private long? _oldestCompletedId;
    private bool _forceFullRefresh = true;
    private bool _viewItemsReleased;
    private bool _hasLoadedCurrentFilterOnce;
    private long _pendingFilterSwitchSkeletonToken;
    private bool _disposed;
    private DateOnly _lastDayHeaderLocalDate = DateOnly.FromDateTime(DateTime.Now);
    private ActivityTimelineItemViewModel? _lastSelectedEntry;

    public ActivityViewModel(
        ISandvisorBackendClient backend,
        ShellUiCallbacks ui)
    {
        ArgumentNullException.ThrowIfNull(ui);

        _backend = backend;
        _showToast = ui.ShowInfoToast;
        _initialLoadSkeletonGate = new DelayedSkeletonGate(NotifyInitialLoadSkeletonChanged);
        SelectedFilter = ActivityFilterMode.All;
    }

    public event Action? ScrollToTopRequested;

    public event Action? HeadPrependStarting;

    public event Action? HeadPrependCompleted;

    public event Action? PageLoaded;

    public BulkObservableCollection<ActivityTimelineItemViewModel> VisibleEntries { get; } = [];

    public Func<string, Task>? CopyTextToClipboardAsync { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelectedEntry))]
    public partial ActivityTimelineItemViewModel? SelectedEntry { get; set; }

    public bool HasSelectedEntry => SelectedEntry is not null;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsFilterAll))]
    [NotifyPropertyChangedFor(nameof(IsFilterInProgress))]
    [NotifyPropertyChangedFor(nameof(IsFilterIssues))]
    [NotifyPropertyChangedFor(nameof(CanLoadMoreOlder))]
    public partial ActivityFilterMode SelectedFilter { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanLoadMoreOlder))]
    public partial bool HasMoreOlder { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanLoadMoreOlder))]
    [NotifyPropertyChangedFor(nameof(ShowFooterBar))]
    public partial bool IsLoadingMoreOlder { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanLoadMoreOlder))]
    [NotifyPropertyChangedFor(nameof(ShowFooterBar))]
    public partial bool LoadMoreFailed { get; set; }

    public bool IsFilterAll => SelectedFilter == ActivityFilterMode.All;

    public bool IsFilterInProgress => SelectedFilter == ActivityFilterMode.InProgress;

    public bool IsFilterIssues => SelectedFilter == ActivityFilterMode.Issues;

    public bool HasEntries => VisibleEntries.Count > 0;

    public bool HasNoEntries => VisibleEntries.Count == 0;

    public bool IsInitialLoadPending => _initialLoadSkeletonGate.IsPending;

    public bool ShowInitialLoadingSkeleton => _initialLoadSkeletonGate.IsSkeletonVisible;

    public bool ShowActivityEmptyState => HasNoEntries && !IsInitialLoadPending;

    public bool ShowActivityList => HasEntries && !ShowInitialLoadingSkeleton;

    public bool ShowFooterBar => IsLoadingMoreOlder || LoadMoreFailed;

    internal void SetSkeletonTimingsForTesting(TimeSpan showDelay, TimeSpan minHoldDuration)
    {
        _initialLoadSkeletonGate.ShowDelay = showDelay;
        _initialLoadSkeletonGate.MinHoldDuration = minHoldDuration;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _pendingFilterSwitchSkeletonToken = 0;
        _initialLoadSkeletonGate.Dispose();
    }

    public bool CanLoadMoreOlder => HasMoreOlder
        && !IsLoadingMoreOlder
        && !LoadMoreFailed
        && !_viewItemsReleased
        && SelectedFilter != ActivityFilterMode.InProgress
        && _oldestCompletedId.HasValue
        && _oldestCompletedTsMs.HasValue;

    partial void OnSelectedEntryChanged(ActivityTimelineItemViewModel? value)
    {
        if (_lastSelectedEntry is not null && !ReferenceEquals(_lastSelectedEntry, value))
        {
            _lastSelectedEntry.IsSelected = false;
        }

        _lastSelectedEntry = value;
        if (value is not null)
        {
            value.IsSelected = true;
        }
    }

    public void RecordClientEvent(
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
        string? diagnosticTrace = null)
    {
        if (string.IsNullOrWhiteSpace(title) && string.IsNullOrWhiteSpace(titleKey))
        {
            return;
        }

        bool shouldPersist = !isInProgress
            && severity is ActivitySeverity.Warning or ActivitySeverity.Error
            && category is ActivityCategory.Sandbox or ActivityCategory.Template
            && !string.IsNullOrWhiteSpace(titleKey)
            && s_persistedClientTitleKeys.Contains(titleKey.Trim());

        if (shouldPersist)
        {
            _ = PersistClientEventAsync(
                category,
                severity,
                title.Trim(),
                string.IsNullOrWhiteSpace(detail) ? null : detail.Trim(),
                string.IsNullOrWhiteSpace(targetId) ? null : targetId.Trim(),
                titleKey!.Trim(),
                titleArgs,
                detailKey,
                detailArgs,
                diagnosticTrace);
            return;
        }

        AddLocalClientEntry(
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
            diagnosticTrace);
    }

    public async Task RefreshFromServiceAsync(CancellationToken cancellationToken = default)
    {
        if (_activeRefreshTask is not null && !_activeRefreshTask.IsCompleted)
        {
            _rerunRefreshAfterActive = true;
            await _activeRefreshTask.ConfigureAwait(true);
            return;
        }

        Task refreshTask = RunCoalescedRefreshAsync(cancellationToken);
        _activeRefreshTask = refreshTask;
        try
        {
            await refreshTask.ConfigureAwait(true);
        }
        finally
        {
            if (ReferenceEquals(_activeRefreshTask, refreshTask))
            {
                _activeRefreshTask = null;
            }
        }
    }

    private async Task RunCoalescedRefreshAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (true)
            {
                _rerunRefreshAfterActive = false;
                await RefreshFromServiceCoreAsync(cancellationToken).ConfigureAwait(true);
                if (!_rerunRefreshAfterActive || cancellationToken.IsCancellationRequested)
                {
                    break;
                }
            }
        }
        finally
        {
            long orphanedSwitchToken = _pendingFilterSwitchSkeletonToken;
            _pendingFilterSwitchSkeletonToken = 0;
            if (orphanedSwitchToken > 0)
            {
                _initialLoadSkeletonGate.EndLoad(orphanedSwitchToken, allowMinHold: false);
            }
        }
    }

    private async Task RefreshFromServiceCoreAsync(CancellationToken cancellationToken)
    {
        long generation = _queryGeneration;
        ActivityFilterMode filter = SelectedFilter;
        bool isInProgressTab = filter == ActivityFilterMode.InProgress;
        bool useRevisionDelta = !isInProgressTab
            && !_forceFullRefresh
            && !_viewItemsReleased
            && _lastServiceRevision.HasValue;

        long pendingSwitchToken = _pendingFilterSwitchSkeletonToken;
        _pendingFilterSwitchSkeletonToken = 0;
        bool shouldGateSkeleton = !_hasLoadedCurrentFilterOnce && VisibleEntries.Count == 0;
        long skeletonToken = shouldGateSkeleton ? _initialLoadSkeletonGate.BeginLoad() : 0;
        if (!shouldGateSkeleton && pendingSwitchToken > 0)
        {
            _initialLoadSkeletonGate.EndLoad(pendingSwitchToken, allowMinHold: false);
        }

        bool allowMinHoldOnComplete = false;

        try
        {
            IpcRequest request = useRevisionDelta
                ? new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.GetActivityLog,
                    AfterActivityRevision: _lastServiceRevision,
                    ActivityLimit: PageSize,
                    ActivityFilter: filter)
                : new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.GetActivityLog,
                    ActivityLimit: PageSize,
                    ActivityFilter: filter);

            IpcResponse response = await _backend.SendAsync(request, cancellationToken).ConfigureAwait(true);
            if (generation != _queryGeneration || filter != SelectedFilter)
            {
                return;
            }

            _hasLoadedCurrentFilterOnce = true;

            if (!response.Success || response.ActivityEntries is null)
            {
                if (_viewItemsReleased)
                {
                    RebuildVisibleTimeline();
                }
                else
                {
                    RefreshDayHeadersIfDateRolledOver();
                }

                return;
            }

            allowMinHoldOnComplete = true;

            IReadOnlyList<ActivityLogEntry> incoming = response.ActivityEntries;
            bool isDeltaResponse = useRevisionDelta
                && !response.ActivityResetRequired
                && response.LatestActivityRevision.HasValue;

            if (isDeltaResponse)
            {
                _lastServiceRevision = response.LatestActivityRevision;
                if (incoming.Count == 0)
                {
                    if (_viewItemsReleased)
                    {
                        RebuildVisibleTimeline();
                    }
                    else
                    {
                        RefreshDayHeadersIfDateRolledOver();
                    }

                    return;
                }

                bool headChanged = UpsertDeltaEntries(incoming);
                RecomputeOldestCompletedCursor();
                if (headChanged)
                {
                    HeadPrependStarting?.Invoke();
                    try
                    {
                        RebuildVisibleTimeline();
                    }
                    finally
                    {
                        HeadPrependCompleted?.Invoke();
                    }
                }
                else
                {
                    RebuildVisibleTimeline();
                }

                return;
            }

            // Full page replacement (initial load, InProgress tab, ActivityResetRequired, manual refresh, or legacy mock).
            bool wasForcedFullRefresh = _forceFullRefresh;
            _forceFullRefresh = false;
            LoadMoreFailed = false;
            bool changed = _viewItemsReleased
                || response.ActivityResetRequired
                || !AreServiceEntriesEquivalent(_serviceEntries, incoming);

            if (!isInProgressTab && (changed || wasForcedFullRefresh || response.ActivityResetRequired))
            {
                // Invalidate any in-flight LoadMoreOlderAsync started before this full-page replacement
                // so stale tail pages cannot resurrect cleared rows or create permanent timeline gaps.
                _queryGeneration++;
                IsLoadingMoreOlder = false;
            }

            if (changed)
            {
                _serviceEntries.Clear();
                _serviceEntries.AddRange(incoming);
            }

            _lastServiceRevision = response.LatestActivityRevision;
            HasMoreOlder = !isInProgressTab && response.HasMoreActivityEntries;
            RecomputeOldestCompletedCursor();

            if (changed)
            {
                RebuildVisibleTimeline();
            }
            else
            {
                RefreshDayHeadersIfDateRolledOver();
            }

            if (!isInProgressTab && (wasForcedFullRefresh || response.ActivityResetRequired))
            {
                ScrollToTopRequested?.Invoke();
            }

            PageLoaded?.Invoke();
        }
        finally
        {
            if (skeletonToken > 0)
            {
                _initialLoadSkeletonGate.EndLoad(skeletonToken, allowMinHold: allowMinHoldOnComplete);
            }
        }
    }

    public async Task LoadMoreOlderAsync(CancellationToken cancellationToken = default)
    {
        if (!CanLoadMoreOlder)
        {
            return;
        }

        long generation = _queryGeneration;
        ActivityFilterMode filter = SelectedFilter;
        long beforeTsMs = _oldestCompletedTsMs!.Value;
        long beforeId = _oldestCompletedId!.Value;

        IsLoadingMoreOlder = true;
        LoadMoreFailed = false;

        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.GetActivityLog,
                    BeforeActivityId: beforeId,
                    BeforeActivityTimestampUtcMs: beforeTsMs,
                    ActivityLimit: PageSize,
                    ActivityFilter: filter),
                cancellationToken).ConfigureAwait(true);

            if (generation != _queryGeneration || filter != SelectedFilter)
            {
                return;
            }

            if (!response.Success || response.ActivityEntries is null)
            {
                LoadMoreFailed = true;
                return;
            }

            IReadOnlyList<ActivityLogEntry> incoming = response.ActivityEntries;
            if (incoming.Count > 0)
            {
                var knownIds = new HashSet<long>(_serviceEntries.Count);
                for (int i = 0; i < _serviceEntries.Count; i++)
                {
                    knownIds.Add(_serviceEntries[i].Id);
                }

                bool appendedAny = false;
                for (int i = 0; i < incoming.Count; i++)
                {
                    if (knownIds.Add(incoming[i].Id))
                    {
                        _serviceEntries.Add(incoming[i]);
                        appendedAny = true;
                    }
                }

                RecomputeOldestCompletedCursor();
                if (appendedAny)
                {
                    RebuildVisibleTimeline();
                }
            }

            HasMoreOlder = response.HasMoreActivityEntries
                && incoming.Count > 0
                && _serviceEntries.Count < MaxLoadedServiceEntries;
            PageLoaded?.Invoke();
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (generation == _queryGeneration && filter == SelectedFilter)
            {
                AppDiagnostics.Warning("Activity", $"LoadMoreOlderAsync failed: {ex.Message}");
                LoadMoreFailed = true;
            }
        }
        finally
        {
            if (generation == _queryGeneration)
            {
                IsLoadingMoreOlder = false;
            }
        }
    }

    /// <summary>
    /// Marks the next refresh as an atomic full-page replacement without blanking currently visible rows.
    /// Used by manual refresh and service reconnection.
    /// </summary>
    public void ResetServiceWatermark()
    {
        _forceFullRefresh = true;
        _lastServiceRevision = null;
    }

    /// <summary>
    /// Immediately scrubs all server-sourced entries from memory and the visible list when admin privilege
    /// status flips (e.g. hiding to tray / revoking admin lease) so privileged rows and diagnostic traces
    /// never remain cached in UI memory.
    /// </summary>
    public void ClearServiceEntriesOnAccessChange()
    {
        _queryGeneration++;
        _forceFullRefresh = true;
        _hasLoadedCurrentFilterOnce = false;
        _pendingFilterSwitchSkeletonToken = 0;
        _initialLoadSkeletonGate.Reset();
        _lastServiceRevision = null;
        _oldestCompletedTsMs = null;
        _oldestCompletedId = null;
        HasMoreOlder = false;
        IsLoadingMoreOlder = false;
        LoadMoreFailed = false;
        _serviceEntries.Clear();

        if (SelectedEntry is { SortKey: > 0 })
        {
            SelectedEntry = null;
        }

        if (!_viewItemsReleased)
        {
            RebuildVisibleTimeline();
        }
        else
        {
            OnPropertyChanged(nameof(CanLoadMoreOlder));
        }
    }

    public void ReleaseViewItems()
    {
        _queryGeneration++;
        _viewItemsReleased = true;
        _forceFullRefresh = true;
        _hasLoadedCurrentFilterOnce = false;
        _pendingFilterSwitchSkeletonToken = 0;
        _initialLoadSkeletonGate.Reset();
        _lastServiceRevision = null;
        _oldestCompletedTsMs = null;
        _oldestCompletedId = null;
        HasMoreOlder = false;
        IsLoadingMoreOlder = false;
        LoadMoreFailed = false;

        if (VisibleEntries.Count == 0 && _serviceEntries.Count == 0)
        {
            return;
        }

        _serviceEntries.Clear();
        SelectedEntry = null;
        VisibleEntries.Clear();
        OnPropertyChanged(nameof(HasEntries));
        OnPropertyChanged(nameof(HasNoEntries));
        OnPropertyChanged(nameof(ShowActivityEmptyState));
        OnPropertyChanged(nameof(ShowActivityList));
        OnPropertyChanged(nameof(CanLoadMoreOlder));
    }

    public string FormatTimelineForClipboard()
    {
        var sb = new StringBuilder(VisibleEntries.Count * 112);
        for (int i = 0; i < VisibleEntries.Count; i++)
        {
            ActivityTimelineItemViewModel item = VisibleEntries[i];
            sb.Append('[').Append(item.FullTimestampText).Append("] [").Append(item.CategoryLabel).Append("] ");
            sb.Append(item.Title);
            if (!string.IsNullOrWhiteSpace(item.Detail))
            {
                sb.Append(" — ").Append(item.Detail);
            }

            sb.AppendLine();
        }

        return sb.ToString();
    }

    public string FormatSelectedDetailForClipboard()
    {
        return FormatEntryForClipboard(SelectedEntry);
    }

    public string FormatEntryForClipboard(ActivityTimelineItemViewModel? item)
    {
        if (item is null)
        {
            return string.Empty;
        }

        var sb = new StringBuilder(256);
        sb.AppendLine(item.Title);
        sb.Append(Loc.Instance.ActivityDetailTimeLabel).Append(": ").AppendLine(item.FullTimestampText);
        sb.Append(Loc.Instance.ActivityDetailCategoryLabel).Append(": ").AppendLine(item.CategoryLabel);
        sb.Append(Loc.Instance.ActivityDetailSeverityLabel).Append(": ").AppendLine(item.SeverityLabel);
        if (item.HasTargetId)
        {
            sb.Append(Loc.Instance.ActivityDetailTargetLabel).Append(": ").AppendLine(item.TargetId);
        }

        if (item.HasDetail)
        {
            sb.AppendLine();
            sb.AppendLine(item.Detail);
        }

        if (item.HasDiagnosticTrace)
        {
            sb.AppendLine();
            sb.AppendLine(Loc.Instance.ActivityDetailDiagnosticLabel);
            sb.AppendLine(item.DiagnosticTrace);
        }

        return sb.ToString().TrimEnd();
    }

    public void NotifyCopied()
    {
        _showToast(Loc.Instance.ActivityTitle, Loc.Instance.ActivityCopiedToast);
    }

    public void RefreshLocalizedText()
    {
        _lastDayHeaderLocalDate = DateOnly.FromDateTime(DateTime.Now);
        for (int i = 0; i < VisibleEntries.Count; i++)
        {
            VisibleEntries[i].RefreshLocalizedText();
        }
    }

    [RelayCommand]
    private void SelectEntry(ActivityTimelineItemViewModel? entry)
    {
        SelectedEntry = entry;
    }

    [RelayCommand]
    private void CloseDetailDrawer()
    {
        SelectedEntry = null;
    }

    [RelayCommand]
    private Task CopySelectedDetailAsync()
    {
        return CopyEntryAsync(SelectedEntry);
    }

    public async Task CopyEntryAsync(ActivityTimelineItemViewModel? entry)
    {
        if (entry is null)
        {
            return;
        }

        string text = FormatEntryForClipboard(entry);
        if (string.IsNullOrWhiteSpace(text))
        {
            return;
        }

        if (CopyTextToClipboardAsync is not null)
        {
            await CopyTextToClipboardAsync(text);
        }

        _showToast(Loc.Instance.ActivityDetailTitle, Loc.Instance.ActivityDetailCopiedToast);
    }

    [RelayCommand]
    private void SetFilterAll()
    {
        SwitchFilter(ActivityFilterMode.All);
    }

    [RelayCommand]
    private void SetFilterInProgress()
    {
        SwitchFilter(ActivityFilterMode.InProgress);
    }

    [RelayCommand]
    private void SetFilterIssues()
    {
        SwitchFilter(ActivityFilterMode.Issues);
    }

    [RelayCommand]
    private async Task RetryLoadMoreAsync()
    {
        LoadMoreFailed = false;
        await LoadMoreOlderAsync();
    }

    [RelayCommand]
    private async Task RefreshAsync()
    {
        ResetServiceWatermark();
        await RefreshFromServiceAsync();
    }

    [RelayCommand]
    private async Task ClearAsync()
    {
        long generation = _queryGeneration;
        ActivityFilterMode filterAtStart = SelectedFilter;
        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.ClearActivityLog));

        if (!response.Success)
        {
            if (string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase))
            {
                AppDiagnostics.Info("Activity", "ClearActivityLog elevation prompt was cancelled.");
                _showToast(Loc.Instance.ActivityTitle, Loc.Instance.CommonElevationCancelled);
            }
            else
            {
                AppDiagnostics.Warning("Activity", $"ClearActivityLog failed: {response.ErrorMessage}");
                _showToast(Loc.Instance.ActivityTitle, response.ErrorMessage ?? Loc.Instance.CommonError);
            }

            return;
        }

        _clientEntries.RemoveAll(static e => !e.IsInProgress);

        // If the view navigated away, privilege level changed, filter switched, or another full
        // replacement superseded this view while ClearActivityLog was in flight, never apply
        // unfiltered admin response.ActivityEntries directly.
        if (_viewItemsReleased || generation != _queryGeneration || filterAtStart != SelectedFilter)
        {
            _queryGeneration++;
            _serviceEntries.Clear();
            _lastServiceRevision = null;
            _forceFullRefresh = true;
            _oldestCompletedTsMs = null;
            _oldestCompletedId = null;
            HasMoreOlder = false;
            IsLoadingMoreOlder = false;
            LoadMoreFailed = false;

            if (!_viewItemsReleased)
            {
                RebuildVisibleTimeline();
                await RefreshFromServiceAsync();
            }

            return;
        }

        _queryGeneration++;
        if (response.ActivityEntries is not null)
        {
            _serviceEntries.Clear();
            _serviceEntries.AddRange(response.ActivityEntries);
        }
        else
        {
            _serviceEntries.RemoveAll(static e => !e.IsInProgress);
        }

        _lastServiceRevision = response.LatestActivityRevision;
        _forceFullRefresh = !response.LatestActivityRevision.HasValue;
        HasMoreOlder = false;
        IsLoadingMoreOlder = false;
        LoadMoreFailed = false;
        RecomputeOldestCompletedCursor();
        RebuildVisibleTimeline();
        ScrollToTopRequested?.Invoke();
    }

    private void SwitchFilter(ActivityFilterMode nextFilter)
    {
        if (SelectedFilter == nextFilter)
        {
            return;
        }

        SelectedFilter = nextFilter;
        _queryGeneration++;
        _forceFullRefresh = true;
        _hasLoadedCurrentFilterOnce = false;
        _pendingFilterSwitchSkeletonToken = 0;
        _initialLoadSkeletonGate.Reset();
        _lastServiceRevision = null;
        _oldestCompletedTsMs = null;
        _oldestCompletedId = null;
        HasMoreOlder = false;
        IsLoadingMoreOlder = false;
        LoadMoreFailed = false;
        _serviceEntries.Clear();
        RebuildVisibleTimeline();
        ScrollToTopRequested?.Invoke();

        if (!_viewItemsReleased)
        {
            if (VisibleEntries.Count == 0)
            {
                _pendingFilterSwitchSkeletonToken = _initialLoadSkeletonGate.BeginLoad();
            }

            _ = RefreshFromServiceAsync();
        }
    }

    private async Task PersistClientEventAsync(
        ActivityCategory category,
        ActivitySeverity severity,
        string title,
        string? detail,
        string? targetId,
        string titleKey,
        IReadOnlyList<string>? titleArgs,
        string? detailKey,
        IReadOnlyList<string>? detailArgs,
        string? diagnosticTrace)
    {
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.RecordClientActivity,
                    RecordClientActivity: new RecordClientActivityRequest(
                        Category: category,
                        Severity: severity,
                        Title: title,
                        Detail: detail,
                        TargetId: targetId,
                        TitleKey: titleKey,
                        TitleArgs: titleArgs,
                        DetailKey: detailKey,
                        DetailArgs: detailArgs)));

            if (response.Success)
            {
                if (response.ActivityEntry is ActivityLogEntry persisted)
                {
                    RunOnUiThread(() =>
                    {
                        if (_viewItemsReleased)
                        {
                            return;
                        }

                        // Upsert by Id ONLY while Activity is open; never advance _lastServiceRevision here
                        // so contiguous server watermarks remain solely owned by GetActivityLog.
                        if (UpsertSingleServiceEntry(persisted))
                        {
                            RecomputeOldestCompletedCursor();
                            RebuildVisibleTimeline();
                        }
                    });
                }

                return;
            }
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("Activity", $"RecordClientActivity IPC fallback to local buffer: {ex.Message}");
        }

        // Fallback to local buffer when service is offline or IPC fails.
        RunOnUiThread(() => AddLocalClientEntry(
            category,
            severity,
            title,
            detail,
            targetId,
            isInProgress: false,
            titleKey,
            titleArgs,
            detailKey,
            detailArgs,
            diagnosticTrace));
    }

    private void AddLocalClientEntry(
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
        string? diagnosticTrace)
    {
        _clientEntries.Add(new ActivityLogEntry(
            Id: Interlocked.Decrement(ref _nextClientEntryId),
            TimestampUtc: DateTimeOffset.FromUnixTimeMilliseconds(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()),
            Category: category,
            Severity: severity,
            Title: title.Trim(),
            Detail: string.IsNullOrWhiteSpace(detail) ? null : detail.Trim(),
            TargetId: string.IsNullOrWhiteSpace(targetId) ? null : targetId.Trim(),
            IsInProgress: isInProgress,
            TitleKey: titleKey,
            TitleArgs: titleArgs,
            DetailKey: detailKey,
            DetailArgs: detailArgs,
            DiagnosticTrace: string.IsNullOrWhiteSpace(diagnosticTrace) ? null : diagnosticTrace.Trim()));

        if (_clientEntries.Count > MaxClientEntries)
        {
            _clientEntries.RemoveRange(0, _clientEntries.Count - MaxClientEntries);
        }

        if (!_viewItemsReleased)
        {
            RebuildVisibleTimeline();
        }
    }

    private bool UpsertDeltaEntries(IReadOnlyList<ActivityLogEntry> delta)
    {
        bool insertedNewHeadRow = false;
        for (int i = 0; i < delta.Count; i++)
        {
            ActivityLogEntry entry = delta[i];
            int existingIdx = FindServiceEntryIndex(entry.Id);
            if (existingIdx >= 0)
            {
                _serviceEntries[existingIdx] = entry;
            }
            else
            {
                _serviceEntries.Add(entry);
                insertedNewHeadRow = true;
            }
        }

        if (_serviceEntries.Count > MaxLoadedServiceEntries)
        {
            _serviceEntries.Sort(CompareNewestFirst);
            _serviceEntries.RemoveRange(MaxLoadedServiceEntries, _serviceEntries.Count - MaxLoadedServiceEntries);
            HasMoreOlder = true;
        }

        return insertedNewHeadRow;
    }

    private bool UpsertSingleServiceEntry(ActivityLogEntry entry)
    {
        int existingIdx = FindServiceEntryIndex(entry.Id);
        if (existingIdx >= 0)
        {
            _serviceEntries[existingIdx] = entry;
            return true;
        }

        _serviceEntries.Add(entry);
        return true;
    }

    private int FindServiceEntryIndex(long id)
    {
        for (int i = 0; i < _serviceEntries.Count; i++)
        {
            if (_serviceEntries[i].Id == id)
            {
                return i;
            }
        }

        return -1;
    }

    private void RecomputeOldestCompletedCursor()
    {
        long? oldestTs = null;
        long? oldestId = null;

        for (int i = 0; i < _serviceEntries.Count; i++)
        {
            ActivityLogEntry entry = _serviceEntries[i];
            if (entry.IsInProgress)
            {
                continue;
            }

            long tsMs = entry.TimestampUtc.ToUnixTimeMilliseconds();
            if (!oldestTs.HasValue
                || tsMs < oldestTs.Value
                || (tsMs == oldestTs.Value && entry.Id < oldestId!.Value))
            {
                oldestTs = tsMs;
                oldestId = entry.Id;
            }
        }

        _oldestCompletedTsMs = oldestTs;
        _oldestCompletedId = oldestId;
        OnPropertyChanged(nameof(CanLoadMoreOlder));
    }

    private void RefreshDayHeadersIfDateRolledOver()
    {
        DateOnly today = DateOnly.FromDateTime(DateTime.Now);
        if (today == _lastDayHeaderLocalDate)
        {
            return;
        }

        _lastDayHeaderLocalDate = today;
        ApplyDayHeaders(today);
    }

    private static bool AreServiceEntriesEquivalent(
        List<ActivityLogEntry> existing,
        IReadOnlyList<ActivityLogEntry> incoming)
    {
        if (existing.Count != incoming.Count)
        {
            return false;
        }

        for (int i = 0; i < existing.Count; i++)
        {
            ActivityLogEntry a = existing[i];
            ActivityLogEntry b = incoming[i];
            if (a.Id != b.Id
                || a.TimestampUtc != b.TimestampUtc
                || a.Category != b.Category
                || a.Severity != b.Severity
                || a.IsInProgress != b.IsInProgress
                || !string.Equals(a.Title, b.Title, StringComparison.Ordinal)
                || !string.Equals(a.Detail, b.Detail, StringComparison.Ordinal)
                || !string.Equals(a.TitleKey, b.TitleKey, StringComparison.Ordinal)
                || !string.Equals(a.DetailKey, b.DetailKey, StringComparison.Ordinal)
                || !string.Equals(a.DiagnosticTrace, b.DiagnosticTrace, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    private static int CompareNewestFirst(ActivityLogEntry a, ActivityLogEntry b)
    {
        int progressCmp = b.IsInProgress.CompareTo(a.IsInProgress);
        if (progressCmp != 0)
        {
            return progressCmp;
        }

        int timeCmp = b.TimestampUtc.CompareTo(a.TimestampUtc);
        if (timeCmp != 0)
        {
            return timeCmp;
        }

        return b.Id.CompareTo(a.Id);
    }

    private void RebuildVisibleTimeline()
    {
        _viewItemsReleased = false;
        List<ActivityLogEntry> merged = new(_serviceEntries.Count + _clientEntries.Count);
        merged.AddRange(_serviceEntries);
        merged.AddRange(_clientEntries);

        merged.Sort(CompareNewestFirst);

        List<ActivityLogEntry> filtered = [];
        for (int i = 0; i < merged.Count; i++)
        {
            ActivityLogEntry entry = merged[i];
            bool include = SelectedFilter switch
            {
                ActivityFilterMode.InProgress => entry.IsInProgress || entry.Severity == ActivitySeverity.InProgress,
                ActivityFilterMode.Issues => entry.Severity is ActivitySeverity.Warning or ActivitySeverity.Error,
                _ => true,
            };

            if (include)
            {
                filtered.Add(entry);
            }
        }

        long? selectedSortKey = SelectedEntry?.SortKey;
        ActivityTimelineItemViewModel? restoredSelection = null;
        DateOnly today = DateOnly.FromDateTime(DateTime.Now);
        _lastDayHeaderLocalDate = today;

        if (filtered.Count == 0)
        {
            VisibleEntries.Clear();
            _lastSelectedEntry = null;
        }
        else if (VisibleEntries.Count == 0)
        {
            // Cold load / filter switch: build off-tree and push a single Reset notification.
            var initialItems = new List<ActivityTimelineItemViewModel>(filtered.Count);
            DateOnly? previousDay = null;
            for (int i = 0; i < filtered.Count; i++)
            {
                ActivityLogEntry entry = filtered[i];
                bool isLast = i == filtered.Count - 1;
                var itemVm = new ActivityTimelineItemViewModel(
                    sortKey: entry.Id,
                    timestampUtc: entry.TimestampUtc,
                    category: entry.Category,
                    severity: entry.Severity,
                    title: entry.Title,
                    detail: entry.Detail,
                    targetId: entry.TargetId,
                    isInProgress: entry.IsInProgress,
                    isLastItem: isLast,
                    titleKey: entry.TitleKey,
                    titleArgs: entry.TitleArgs,
                    detailKey: entry.DetailKey,
                    detailArgs: entry.DetailArgs,
                    diagnosticTrace: entry.DiagnosticTrace);

                bool isSelected = selectedSortKey.HasValue && entry.Id == selectedSortKey.Value;
                itemVm.IsSelected = isSelected;
                if (isSelected)
                {
                    restoredSelection = itemVm;
                }

                if (itemVm.IsInProgress)
                {
                    itemVm.UpdateDayHeader(showDayHeader: false, dayHeaderText: string.Empty, showTopDivider: i == 0);
                }
                else
                {
                    DateOnly itemDay = itemVm.LocalDate;
                    bool isNewDay = !previousDay.HasValue || previousDay.Value != itemDay;
                    previousDay = itemDay;
                    string headerText = isNewDay ? ActivityTimelineItemViewModel.FormatDayHeader(itemDay, today) : string.Empty;
                    itemVm.UpdateDayHeader(showDayHeader: isNewDay, dayHeaderText: headerText, showTopDivider: isNewDay);
                }

                initialItems.Add(itemVm);
            }

            VisibleEntries.ReplaceAll(initialItems);
            _lastSelectedEntry = restoredSelection;
        }
        else
        {
            // Reconcile VisibleEntries IN PLACE to avoid tearing down and recreating UI rows when entries are unchanged.
            var desiredByKey = new HashSet<long>(filtered.Count);
            for (int i = 0; i < filtered.Count; i++)
            {
                desiredByKey.Add(filtered[i].Id);
            }

            for (int i = VisibleEntries.Count - 1; i >= 0; i--)
            {
                if (!desiredByKey.Contains(VisibleEntries[i].SortKey))
                {
                    VisibleEntries.RemoveAt(i);
                }
            }

            for (int i = 0; i < filtered.Count; i++)
            {
                ActivityLogEntry entry = filtered[i];
                bool isLast = i == filtered.Count - 1;

                int existingIdx = -1;
                for (int j = i; j < VisibleEntries.Count; j++)
                {
                    if (VisibleEntries[j].SortKey == entry.Id)
                    {
                        existingIdx = j;
                        break;
                    }
                }

                ActivityTimelineItemViewModel itemVm;
                if (existingIdx >= 0 && VisibleEntries[existingIdx].MatchesEntry(entry))
                {
                    itemVm = VisibleEntries[existingIdx];
                    itemVm.IsLastItem = isLast;
                    if (existingIdx != i)
                    {
                        VisibleEntries.Move(existingIdx, i);
                    }
                }
                else
                {
                    if (existingIdx >= 0)
                    {
                        VisibleEntries.RemoveAt(existingIdx);
                    }

                    itemVm = new ActivityTimelineItemViewModel(
                        sortKey: entry.Id,
                        timestampUtc: entry.TimestampUtc,
                        category: entry.Category,
                        severity: entry.Severity,
                        title: entry.Title,
                        detail: entry.Detail,
                        targetId: entry.TargetId,
                        isInProgress: entry.IsInProgress,
                        isLastItem: isLast,
                        titleKey: entry.TitleKey,
                        titleArgs: entry.TitleArgs,
                        detailKey: entry.DetailKey,
                        detailArgs: entry.DetailArgs,
                        diagnosticTrace: entry.DiagnosticTrace);
                    VisibleEntries.Insert(i, itemVm);
                }

                // Match strictly by SortKey (Id) so live progress updates & completions refresh the open drawer in place.
                bool isSelected = selectedSortKey.HasValue && entry.Id == selectedSortKey.Value;
                itemVm.IsSelected = isSelected;
                if (isSelected)
                {
                    restoredSelection = itemVm;
                }
            }

            ApplyDayHeaders(today);
            _lastSelectedEntry = restoredSelection;
        }

        if (!ReferenceEquals(SelectedEntry, restoredSelection))
        {
            SelectedEntry = restoredSelection;
        }

        OnPropertyChanged(nameof(HasEntries));
        OnPropertyChanged(nameof(HasNoEntries));
        OnPropertyChanged(nameof(ShowActivityEmptyState));
        OnPropertyChanged(nameof(ShowActivityList));
        OnPropertyChanged(nameof(CanLoadMoreOlder));
    }

    private void NotifyInitialLoadSkeletonChanged()
    {
        OnPropertyChanged(nameof(IsInitialLoadPending));
        OnPropertyChanged(nameof(ShowInitialLoadingSkeleton));
        OnPropertyChanged(nameof(ShowActivityEmptyState));
        OnPropertyChanged(nameof(ShowActivityList));
    }

    private void ApplyDayHeaders(DateOnly today)
    {
        DateOnly? previousDay = null;
        for (int i = 0; i < VisibleEntries.Count; i++)
        {
            ActivityTimelineItemViewModel item = VisibleEntries[i];
            if (item.IsInProgress)
            {
                item.UpdateDayHeader(showDayHeader: false, dayHeaderText: string.Empty, showTopDivider: i == 0);
                continue;
            }

            DateOnly itemDay = item.LocalDate;
            bool isNewDay = !previousDay.HasValue || previousDay.Value != itemDay;
            previousDay = itemDay;
            string headerText = isNewDay ? ActivityTimelineItemViewModel.FormatDayHeader(itemDay, today) : string.Empty;
            item.UpdateDayHeader(showDayHeader: isNewDay, dayHeaderText: headerText, showTopDivider: isNewDay);
        }
    }

    private static void RunOnUiThread(Action action)
    {
        if (Application.Current is null || Dispatcher.UIThread.CheckAccess())
        {
            action();
        }
        else
        {
            Dispatcher.UIThread.Post(action);
        }
    }
}
