using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Controls;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

public sealed partial class InspectorViewModel
{
    private const int TimelinePageSize = 500;

    private string? _loadedTimelineSandboxId;
    private long _loadedTimelineSequence = -1;
    private DateTimeOffset? _timelineSessionStartUtc;
    private DateTimeOffset? _timelineSessionEndUtc;
    private long? _timelineFirstSeq;
    private long? _timelineLastSeq;
    private bool _suppressTimelineSliderQuery;
    private CancellationTokenSource? _timelineQueryCts;
    private CancellationTokenSource? _timelineDebounceCts;

    [ObservableProperty]
    public partial IReadOnlyList<TimelineDensityBucketDto> TimelineDensityBuckets { get; set; } = [];

    public ObservableCollection<InspectorTimelineProcessRow> TimelineProcessSpans { get; } = [];

    public ObservableCollection<InspectorTimelineEventRow> TimelineEvents { get; } = [];

    [ObservableProperty]
    public partial bool IsLoadingTimeline { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TimelineFromText))]
    [NotifyPropertyChangedFor(nameof(TimelineToText))]
    [NotifyPropertyChangedFor(nameof(HasTimelineFilter))]
    public partial double TimelineDurationSeconds { get; set; } = 60.0;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TimelineFromText))]
    [NotifyPropertyChangedFor(nameof(HasTimelineFilter))]
    public partial double TimelineFromSeconds { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TimelineToText))]
    [NotifyPropertyChangedFor(nameof(HasTimelineFilter))]
    public partial double TimelineToSeconds { get; set; } = 60.0;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasTimelineFilter))]
    [NotifyPropertyChangedFor(nameof(IsTimelineAllEvents))]
    public partial bool TimelineNotableOnly { get; set; }

    public bool IsTimelineAllEvents => !TimelineNotableOnly;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasTimelineSelectedProcess))]
    [NotifyPropertyChangedFor(nameof(HasTimelineFilter))]
    public partial string? TimelineSelectedProcessName { get; set; }

    private int? _timelineSelectedProcessId;
    private ulong? _timelineSelectedProcessStartKey;
    private string? _timelineSelectedProcessInstanceKey;

    public bool HasTimelineSelectedProcess => !string.IsNullOrWhiteSpace(TimelineSelectedProcessName);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasTimelineFilter))]
    public partial string TimelineSearchText { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TimelineEventCountText))]
    [NotifyPropertyChangedFor(nameof(TimelinePageIndicatorText))]
    [NotifyPropertyChangedFor(nameof(CanTimelinePreviousPage))]
    [NotifyPropertyChangedFor(nameof(CanTimelineNextPage))]
    public partial int TimelinePage { get; set; } = 1;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TimelinePageIndicatorText))]
    [NotifyPropertyChangedFor(nameof(CanTimelineNextPage))]
    public partial int TimelineTotalPages { get; set; } = 1;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TimelineEventCountText))]
    public partial int TimelineTotalCount { get; set; }

    [ObservableProperty]
    public partial InspectorTimelineEventRow? SelectedTimelineEventRow { get; set; }

    public bool HasTimelineProcessSpans => TimelineProcessSpans.Count > 0;

    public bool HasTimelineEvents => TimelineEvents.Count > 0;

    public bool HasNoTimelineEvents => TimelineEvents.Count == 0;

    public bool TimelineHasCoverageGap => _summary?.HasCoverageGap ?? AnalysisHasCoverageGap;

    public string TimelineCoverageGapTooltip => !string.IsNullOrWhiteSpace(_summary?.CoverageGapReason)
        ? _summary.CoverageGapReason
        : AnalysisCoverageGapTooltip;

    public string TimelineFromText => FormatElapsedMmSs(TimelineFromSeconds);

    public string TimelineToText => FormatElapsedMmSs(TimelineToSeconds);

    public string TimelineEventCountText => Loc.FormatApp("Inspector.TimelineEventCountFormat", TimelineTotalCount);

    public string TimelinePageIndicatorText => string.Create(CultureInfo.InvariantCulture, $"{TimelinePage} / {TimelineTotalPages}");

    public bool CanTimelinePreviousPage => TimelinePage > 1;

    public bool CanTimelineNextPage => TimelinePage < TimelineTotalPages;

    public bool HasTimelineFilter =>
        TimelineNotableOnly
        || HasTimelineSelectedProcess
        || !string.IsNullOrWhiteSpace(TimelineSearchText)
        || TimelineFromSeconds > 0.5
        || TimelineToSeconds < TimelineDurationSeconds - 0.5;

    partial void OnTimelineFromSecondsChanged(double value)
    {
        if (value > TimelineToSeconds - 0.5)
        {
            _suppressTimelineSliderQuery = true;
            try
            {
                TimelineToSeconds = Math.Min(TimelineDurationSeconds, value + 0.5);
            }
            finally
            {
                _suppressTimelineSliderQuery = false;
            }
        }

        UpdateGanttRowMasks();
        if (!_suppressTimelineSliderQuery)
        {
            TimelinePage = 1;
            ScheduleDebouncedTimelineQuery();
        }
    }

    partial void OnTimelineToSecondsChanged(double value)
    {
        if (value < TimelineFromSeconds + 0.5)
        {
            _suppressTimelineSliderQuery = true;
            try
            {
                TimelineFromSeconds = Math.Max(0.0, value - 0.5);
            }
            finally
            {
                _suppressTimelineSliderQuery = false;
            }
        }

        UpdateGanttRowMasks();
        if (!_suppressTimelineSliderQuery)
        {
            TimelinePage = 1;
            ScheduleDebouncedTimelineQuery();
        }
    }

    partial void OnTimelineSearchTextChanged(string value)
    {
        if (_suppressTimelineSliderQuery)
        {
            return;
        }

        TimelinePage = 1;
        ScheduleDebouncedTimelineQuery();
    }

    partial void OnSelectedTimelineEventRowChanged(InspectorTimelineEventRow? value)
    {
        if (_syncingListSelection || value is null)
        {
            return;
        }

        _highlightedRowKey = $"tl:{value.Sequence}";
        OpenTimelineEventDetail(value.Record);
    }

    [RelayCommand]
    private void SetTimelineAllEvents()
    {
        if (!TimelineNotableOnly)
        {
            return;
        }

        TimelineNotableOnly = false;
        TimelinePage = 1;
        _ = LoadTimelineAsync(forceRefresh: true);
    }

    [RelayCommand]
    private void SetTimelineNotableOnly()
    {
        if (TimelineNotableOnly)
        {
            return;
        }

        TimelineNotableOnly = true;
        TimelinePage = 1;
        _ = LoadTimelineAsync(forceRefresh: true);
    }

    [RelayCommand]
    private void ToggleTimelineProcessFilter(InspectorTimelineProcessRow? row)
    {
        if (row is null)
        {
            return;
        }

        if (string.Equals(_timelineSelectedProcessInstanceKey, row.InstanceKey, StringComparison.Ordinal))
        {
            _timelineSelectedProcessInstanceKey = null;
            _timelineSelectedProcessId = null;
            _timelineSelectedProcessStartKey = null;
            TimelineSelectedProcessName = null;
        }
        else
        {
            _timelineSelectedProcessInstanceKey = row.InstanceKey;
            _timelineSelectedProcessId = row.ProcessId;
            _timelineSelectedProcessStartKey = row.ProcessStartKey != 0 ? row.ProcessStartKey : null;
            TimelineSelectedProcessName = row.DisplayName;
        }

        for (int i = 0; i < TimelineProcessSpans.Count; i++)
        {
            TimelineProcessSpans[i].IsSelected = string.Equals(
                TimelineProcessSpans[i].InstanceKey,
                _timelineSelectedProcessInstanceKey,
                StringComparison.Ordinal);
        }

        TimelinePage = 1;
        _ = LoadTimelineAsync(forceRefresh: true);
    }

    [RelayCommand]
    private void ClearTimelineProcessFilter()
    {
        if (!HasTimelineSelectedProcess)
        {
            return;
        }

        _timelineSelectedProcessInstanceKey = null;
        _timelineSelectedProcessId = null;
        _timelineSelectedProcessStartKey = null;
        TimelineSelectedProcessName = null;
        for (int i = 0; i < TimelineProcessSpans.Count; i++)
        {
            TimelineProcessSpans[i].IsSelected = false;
        }

        TimelinePage = 1;
        _ = LoadTimelineAsync(forceRefresh: true);
    }

    [RelayCommand]
    private void ResetTimelineFilters()
    {
        CancelPendingTimelineDebounce();
        _suppressTimelineSliderQuery = true;
        try
        {
            TimelineFromSeconds = 0.0;
            TimelineToSeconds = TimelineDurationSeconds;
            TimelineNotableOnly = false;
            TimelineSearchText = string.Empty;
            _timelineSelectedProcessInstanceKey = null;
            _timelineSelectedProcessId = null;
            _timelineSelectedProcessStartKey = null;
            TimelineSelectedProcessName = null;
            TimelinePage = 1;
            for (int i = 0; i < TimelineProcessSpans.Count; i++)
            {
                TimelineProcessSpans[i].IsSelected = false;
            }
        }
        finally
        {
            _suppressTimelineSliderQuery = false;
        }

        UpdateGanttRowMasks();
        _ = LoadTimelineAsync(forceRefresh: true);
    }

    [RelayCommand]
    private void TimelinePreviousPage()
    {
        if (!CanTimelinePreviousPage)
        {
            return;
        }

        TimelinePage--;
        _ = LoadTimelineAsync(
            forceRefresh: true,
            cursorSequence: _timelineFirstSeq,
            cursorDirection: TelemetryCursorDirections.Previous);
    }

    [RelayCommand]
    private void TimelineNextPage()
    {
        if (!CanTimelineNextPage)
        {
            return;
        }

        TimelinePage++;
        _ = LoadTimelineAsync(
            forceRefresh: true,
            cursorSequence: _timelineLastSeq,
            cursorDirection: TelemetryCursorDirections.Next);
    }

    public void SelectTimelineDensityBucket(TimelineDensityBucketDto bucket)
    {
        if (_timelineSessionStartUtc is not DateTimeOffset startUtc)
        {
            return;
        }

        double bucketFrom = Math.Max(0.0, (bucket.StartUtc - startUtc).TotalSeconds);
        double bucketTo = Math.Min(TimelineDurationSeconds, Math.Max(bucketFrom + 1.0, (bucket.EndUtc - startUtc).TotalSeconds));

        _suppressTimelineSliderQuery = true;
        try
        {
            TimelineFromSeconds = bucketFrom;
            TimelineToSeconds = bucketTo;
            TimelinePage = 1;
        }
        finally
        {
            _suppressTimelineSliderQuery = false;
        }

        UpdateGanttRowMasks();
        _ = LoadTimelineAsync(forceRefresh: true);
    }

    private void ScheduleDebouncedTimelineQuery()
    {
        if (SelectedTab != InspectorTab.Timeline || _disposed)
        {
            return;
        }

        CancelPendingTimelineDebounce();
        if (SearchDebounceDelay <= TimeSpan.Zero)
        {
            _ = LoadTimelineAsync(forceRefresh: true);
            return;
        }

        var cts = new CancellationTokenSource();
        _timelineDebounceCts = cts;
        _ = RunDebouncedTimelineQueryAsync(cts);
    }

    private async Task RunDebouncedTimelineQueryAsync(CancellationTokenSource cts)
    {
        try
        {
            await Task.Delay(SearchDebounceDelay, cts.Token);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        if (_disposed || cts.IsCancellationRequested || SelectedTab != InspectorTab.Timeline)
        {
            return;
        }

        await LoadTimelineAsync(forceRefresh: true);
    }

    private async Task LoadTimelineAsync(
        bool forceRefresh = false,
        long? cursorSequence = null,
        string? cursorDirection = null,
        CancellationToken externalToken = default)
    {
        string? sandboxId = SelectedSandbox?.SandboxId;
        if (_disposed || string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        if (TimelineHasCoverageGap && AnalysisCoverageGaps.Count == 0)
        {
            _ = LoadAnalysisAsync(forceRefresh: false, externalToken);
        }

        long expectedSeq = _summary?.LastSequence ?? -1;
        if (!forceRefresh
            && string.Equals(_loadedTimelineSandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
            && expectedSeq >= 0
            && _loadedTimelineSequence == expectedSeq)
        {
            return;
        }

        CancellationTokenSource linkedCts = externalToken.CanBeCanceled
            ? CancellationTokenSource.CreateLinkedTokenSource(externalToken)
            : new CancellationTokenSource();
        ReplaceTimelineQueryCts(linkedCts);
        CancellationToken ct = linkedCts.Token;

        DateTimeOffset? windowStart = null;
        DateTimeOffset? windowEnd = null;
        if (_timelineSessionStartUtc is DateTimeOffset sessStart && TimelineDurationSeconds > 1.0)
        {
            if (TimelineFromSeconds > 0.5)
            {
                windowStart = sessStart.AddSeconds(TimelineFromSeconds);
            }

            if (TimelineToSeconds < TimelineDurationSeconds - 0.5)
            {
                windowEnd = sessStart.AddSeconds(TimelineToSeconds);
            }
        }

        var request = new SandboxTimelineRequest(
            SandboxId: sandboxId,
            Page: Math.Max(1, TimelinePage),
            PageSize: TimelinePageSize,
            CursorSequence: cursorSequence,
            CursorDirection: cursorDirection,
            WindowStartUtc: windowStart,
            WindowEndUtc: windowEnd,
            ProcessId: _timelineSelectedProcessId,
            ProcessStartKey: _timelineSelectedProcessStartKey,
            Categories: null,
            MinSeverity: TimelineNotableOnly ? TelemetrySignalSeverity.Medium : null,
            SearchText: string.IsNullOrWhiteSpace(TimelineSearchText) ? null : TimelineSearchText.Trim(),
            BucketCount: 128,
            IncludeProcessSpans: true,
            IncludeDensityBuckets: true);

        IsLoadingTimeline = true;
        try
        {
            IpcResponse response = await _backend.QuerySandboxTimelineAsync(request, ct);
            if (_disposed
                || ct.IsCancellationRequested
                || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            if (response.Success && response.SandboxTimeline is SandboxTimelineResponse timeline)
            {
                _loadedTimelineSandboxId = sandboxId;
                _loadedTimelineSequence = timeline.LastSequence;
                RunOnUiThread(() => ApplyTimelineResponse(timeline));
            }
            else if (!response.Success)
            {
                AppDiagnostics.Debug("Inspector", $"QuerySandboxTimeline failed for '{sandboxId}': {response.ErrorMessage}");
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            IsLoadingTimeline = false;
        }
    }

    private void ApplyTimelineResponse(SandboxTimelineResponse timeline)
    {
        bool wasFullRange = TimelineFromSeconds <= 0.5 && TimelineToSeconds >= TimelineDurationSeconds - 0.5;
        _timelineSessionStartUtc = timeline.SessionStartUtc;
        _timelineSessionEndUtc = timeline.SessionEndUtc;

        double totalDur = 60.0;
        if (timeline.SessionStartUtc.HasValue && timeline.SessionEndUtc.HasValue)
        {
            totalDur = Math.Max(1.5, (timeline.SessionEndUtc.Value - timeline.SessionStartUtc.Value).TotalSeconds);
        }

        _suppressTimelineSliderQuery = true;
        try
        {
            TimelineDurationSeconds = totalDur;
            if (wasFullRange)
            {
                TimelineFromSeconds = 0.0;
                TimelineToSeconds = totalDur;
            }
            else
            {
                TimelineFromSeconds = Math.Clamp(TimelineFromSeconds, 0.0, Math.Max(0.0, totalDur - 0.5));
                TimelineToSeconds = Math.Clamp(TimelineToSeconds, Math.Max(0.5, TimelineFromSeconds + 0.5), totalDur);
            }
        }
        finally
        {
            _suppressTimelineSliderQuery = false;
        }

        List<TimelineDensityBucketDto> nextBuckets = [];
        if (timeline.DensityBuckets is not null)
        {
            int maxBuckets = Math.Min(timeline.DensityBuckets.Count, 256);
            nextBuckets.Capacity = maxBuckets;
            for (int i = 0; i < maxBuckets; i++)
            {
                nextBuckets.Add(timeline.DensityBuckets[i]);
            }
        }

        TimelineDensityBuckets = nextBuckets;

        TimelineProcessSpans.Clear();
        if (timeline.ProcessSpans is not null && timeline.SessionStartUtc is DateTimeOffset sessStart)
        {
            for (int i = 0; i < timeline.ProcessSpans.Count; i++)
            {
                TimelineProcessSpanDto span = timeline.ProcessSpans[i];
                double startSec = Math.Max(0.0, (span.StartedAtUtc - sessStart).TotalSeconds);
                DateTimeOffset endUtc = span.ExitedAtUtc ?? timeline.SessionEndUtc ?? DateTimeOffset.UtcNow;
                double endSec = Math.Clamp((endUtc - sessStart).TotalSeconds, startSec, totalDur);
                bool isSel = string.Equals(span.InstanceKey, _timelineSelectedProcessInstanceKey, StringComparison.Ordinal);

                TimelineProcessSpans.Add(new InspectorTimelineProcessRow(
                    span,
                    startSec,
                    endSec,
                    totalDur,
                    TimelineFromSeconds,
                    TimelineToSeconds,
                    isSel));
            }
        }

        _syncingListSelection = true;
        try
        {
            TimelineEvents.Clear();
            _timelineFirstSeq = null;
            _timelineLastSeq = null;
            string? activeKey = SelectedDetail?.ItemKey ?? _highlightedRowKey;
            InspectorTimelineEventRow? matchedSelected = null;

            if (timeline.Events is { Count: > 0 } events)
            {
                _timelineFirstSeq = events[0].Sequence;
                _timelineLastSeq = events[^1].Sequence;
                for (int i = 0; i < events.Count; i++)
                {
                    var row = new InspectorTimelineEventRow(events[i])
                    {
                        IsSelected = string.Equals($"tl:{events[i].Sequence}", activeKey, StringComparison.Ordinal),
                    };
                    if (row.IsSelected)
                    {
                        matchedSelected = row;
                    }

                    TimelineEvents.Add(row);
                }
            }

            SelectedTimelineEventRow = matchedSelected;
        }
        finally
        {
            _syncingListSelection = false;
        }

        TimelineTotalCount = timeline.TotalCount;
        TimelineTotalPages = Math.Max(1, timeline.TotalPages);
        TimelinePage = Math.Clamp(timeline.Page, 1, TimelineTotalPages);

        OnPropertyChanged(nameof(HasTimelineProcessSpans));
        OnPropertyChanged(nameof(HasTimelineEvents));
        OnPropertyChanged(nameof(HasNoTimelineEvents));
        OnPropertyChanged(nameof(TimelineHasCoverageGap));
        OnPropertyChanged(nameof(TimelineCoverageGapTooltip));
    }

    private void UpdateGanttRowMasks()
    {
        for (int i = 0; i < TimelineProcessSpans.Count; i++)
        {
            TimelineProcessSpans[i].FromSeconds = TimelineFromSeconds;
            TimelineProcessSpans[i].ToSeconds = TimelineToSeconds;
        }
    }

    private void ClearTimelineState()
    {
        CancelPendingTimelineQuery();
        CancelPendingTimelineDebounce();
        _loadedTimelineSandboxId = null;
        _loadedTimelineSequence = -1;
        _timelineSessionStartUtc = null;
        _timelineSessionEndUtc = null;
        _timelineFirstSeq = null;
        _timelineLastSeq = null;
        _timelineSelectedProcessInstanceKey = null;
        _timelineSelectedProcessId = null;
        _timelineSelectedProcessStartKey = null;

        RunOnUiThread(() =>
        {
            _suppressTimelineSliderQuery = true;
            try
            {
                TimelineDurationSeconds = 60.0;
                TimelineFromSeconds = 0.0;
                TimelineToSeconds = 60.0;
                TimelineNotableOnly = false;
                TimelineSelectedProcessName = null;
                TimelineSearchText = string.Empty;
                TimelinePage = 1;
                TimelineTotalPages = 1;
                TimelineTotalCount = 0;
            }
            finally
            {
                _suppressTimelineSliderQuery = false;
            }

            TimelineDensityBuckets = [];
            TimelineProcessSpans.Clear();
            TimelineEvents.Clear();
            SelectedTimelineEventRow = null;
            OnPropertyChanged(nameof(HasTimelineProcessSpans));
            OnPropertyChanged(nameof(HasTimelineEvents));
            OnPropertyChanged(nameof(HasNoTimelineEvents));
        });
    }

    private void RefreshTimelineLocalizedText()
    {
        for (int i = 0; i < TimelineEvents.Count; i++)
        {
            TimelineEvents[i].RefreshLocalizedText();
        }

        OnPropertyChanged(nameof(TimelineEventCountText));
        OnPropertyChanged(nameof(TimelineCoverageGapTooltip));
    }

    private void CancelPendingTimelineQuery()
    {
        ReplaceTimelineQueryCts(null);
    }

    private void ReplaceTimelineQueryCts(CancellationTokenSource? next)
    {
        CancellationTokenSource? prev = Interlocked.Exchange(ref _timelineQueryCts, next);
        if (prev is not null)
        {
            try
            {
                prev.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            prev.Dispose();
        }
    }

    private void CancelPendingTimelineDebounce()
    {
        CancellationTokenSource? cts = _timelineDebounceCts;
        _timelineDebounceCts = null;
        if (cts is not null)
        {
            try
            {
                cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            cts.Dispose();
        }
    }

    internal static string FormatTimelineCategoryLabel(string? category)
    {
        return (category?.Trim().ToUpperInvariant() ?? string.Empty) switch
        {
            "FILE" or "FILES" => Loc.Instance.InspectorEventsSubFiles,
            "REGISTRY" => Loc.Instance.InspectorEventsSubRegistry,
            "NETWORK" => Loc.Instance.InspectorEventsSubNetwork,
            "API" => Loc.Instance.InspectorEventsSubApi,
            "SIGNAL" or "SIGNALS" or "SECURITYSIGNAL" => Loc.Instance.InspectorEventsSubSignals,
            _ => category ?? "—",
        };
    }
}
