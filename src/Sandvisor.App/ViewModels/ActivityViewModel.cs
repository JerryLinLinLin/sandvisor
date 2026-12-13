using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Controls;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;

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

    public bool IsIconActive => IsInProgress || Severity == ActivitySeverity.InProgress;

    public bool IsIconError => !IsIconActive && Severity == ActivitySeverity.Error;

    public bool IsIconWarn => !IsIconActive && Severity == ActivitySeverity.Warning;

    public bool IsDotBlue => IsInProgress || Severity == ActivitySeverity.InProgress;

    public bool IsDotGreen => !IsInProgress && Severity == ActivitySeverity.Success;

    public bool IsDotWarn => !IsInProgress && Severity == ActivitySeverity.Warning;

    public bool IsDotDanger => !IsInProgress && Severity == ActivitySeverity.Error;

    public bool IsDotNeutral => !IsDotBlue && !IsDotGreen && !IsDotWarn && !IsDotDanger;

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Title));
        OnPropertyChanged(nameof(Detail));
        OnPropertyChanged(nameof(HasDetail));
        OnPropertyChanged(nameof(CategoryLabel));
        OnPropertyChanged(nameof(SeverityLabel));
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

public sealed partial class ActivityViewModel : ObservableObject
{
    private const int MaxClientEntries = 150;

    private readonly ISandvisorBackendClient _backend;
    private readonly Action<string, string> _showToast;
    private readonly List<ActivityLogEntry> _serviceEntries = [];
    private readonly List<ActivityLogEntry> _clientEntries = [];
    private long _nextClientEntryId = -1;

    public ActivityViewModel(
        ISandvisorBackendClient backend,
        Action<string, string> showToast)
    {
        _backend = backend;
        _showToast = showToast;
        SelectedFilter = ActivityFilterMode.All;
    }

    public ObservableCollection<ActivityTimelineItemViewModel> VisibleEntries { get; } = [];

    public Func<string, Task>? CopyTextToClipboardAsync { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelectedEntry))]
    public partial ActivityTimelineItemViewModel? SelectedEntry { get; set; }

    public bool HasSelectedEntry => SelectedEntry is not null;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsFilterAll))]
    [NotifyPropertyChangedFor(nameof(IsFilterInProgress))]
    [NotifyPropertyChangedFor(nameof(IsFilterIssues))]
    public partial ActivityFilterMode SelectedFilter { get; set; }

    public bool IsFilterAll => SelectedFilter == ActivityFilterMode.All;

    public bool IsFilterInProgress => SelectedFilter == ActivityFilterMode.InProgress;

    public bool IsFilterIssues => SelectedFilter == ActivityFilterMode.Issues;

    public bool HasEntries => VisibleEntries.Count > 0;

    public bool HasNoEntries => VisibleEntries.Count == 0;

    partial void OnSelectedEntryChanged(ActivityTimelineItemViewModel? value)
    {
        for (int i = 0; i < VisibleEntries.Count; i++)
        {
            VisibleEntries[i].IsSelected = ReferenceEquals(VisibleEntries[i], value);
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

        _clientEntries.Add(new ActivityLogEntry(
            Id: Interlocked.Decrement(ref _nextClientEntryId),
            TimestampUtc: DateTimeOffset.UtcNow,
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

        RebuildVisibleTimeline();
    }

    public async Task RefreshFromServiceAsync(CancellationToken cancellationToken = default)
    {
        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetActivityLog),
            cancellationToken);

        if (!response.Success || response.ActivityEntries is null)
        {
            return;
        }

        _serviceEntries.Clear();
        _serviceEntries.AddRange(response.ActivityEntries);
        RebuildVisibleTimeline();
    }

    public string FormatTimelineForClipboard()
    {
        var sb = new StringBuilder(VisibleEntries.Count * 96);
        for (int i = 0; i < VisibleEntries.Count; i++)
        {
            ActivityTimelineItemViewModel item = VisibleEntries[i];
            sb.Append('[').Append(item.LocalTimeText).Append("] [").Append(item.CategoryLabel).Append("] ");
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
        if (SelectedEntry is null)
        {
            return string.Empty;
        }

        ActivityTimelineItemViewModel item = SelectedEntry;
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
    private async Task CopySelectedDetailAsync()
    {
        if (SelectedEntry is null)
        {
            return;
        }

        string text = FormatSelectedDetailForClipboard();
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
        SelectedFilter = ActivityFilterMode.All;
        RebuildVisibleTimeline();
    }

    [RelayCommand]
    private void SetFilterInProgress()
    {
        SelectedFilter = ActivityFilterMode.InProgress;
        RebuildVisibleTimeline();
    }

    [RelayCommand]
    private void SetFilterIssues()
    {
        SelectedFilter = ActivityFilterMode.Issues;
        RebuildVisibleTimeline();
    }

    [RelayCommand]
    private async Task RefreshAsync()
    {
        await RefreshFromServiceAsync();
    }

    [RelayCommand]
    private async Task ClearAsync()
    {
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
        if (response.ActivityEntries is not null)
        {
            _serviceEntries.Clear();
            _serviceEntries.AddRange(response.ActivityEntries);
        }
        else
        {
            _serviceEntries.RemoveAll(static e => !e.IsInProgress);
        }

        RebuildVisibleTimeline();
    }

    private void RebuildVisibleTimeline()
    {
        List<ActivityLogEntry> merged = new(_serviceEntries.Count + _clientEntries.Count);
        merged.AddRange(_serviceEntries);
        merged.AddRange(_clientEntries);

        // Pin active in-progress tasks at top, then reverse-chronological timeline.
        merged.Sort(static (a, b) =>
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
        });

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
        DateTimeOffset? selectedTimestamp = SelectedEntry?.TimestampUtc;
        ActivityTimelineItemViewModel? restoredSelection = null;

        VisibleEntries.Clear();
        for (int i = 0; i < filtered.Count; i++)
        {
            ActivityLogEntry entry = filtered[i];
            var itemVm = new ActivityTimelineItemViewModel(
                sortKey: entry.Id,
                timestampUtc: entry.TimestampUtc,
                category: entry.Category,
                severity: entry.Severity,
                title: entry.Title,
                detail: entry.Detail,
                targetId: entry.TargetId,
                isInProgress: entry.IsInProgress,
                isLastItem: i == filtered.Count - 1,
                titleKey: entry.TitleKey,
                titleArgs: entry.TitleArgs,
                detailKey: entry.DetailKey,
                detailArgs: entry.DetailArgs,
                diagnosticTrace: entry.DiagnosticTrace);

            if (selectedSortKey.HasValue
                && entry.Id == selectedSortKey.Value
                && entry.TimestampUtc == selectedTimestamp)
            {
                itemVm.IsSelected = true;
                restoredSelection = itemVm;
            }

            VisibleEntries.Add(itemVm);
        }

        if (!ReferenceEquals(SelectedEntry, restoredSelection))
        {
            SelectedEntry = restoredSelection;
        }

        OnPropertyChanged(nameof(HasEntries));
        OnPropertyChanged(nameof(HasNoEntries));
    }
}
