using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

public sealed partial class InspectorViewModel
{
    private const int TimelinePageSize = 500;

    private string? _loadedTimelineSandboxId;
    private long _loadedTimelineSequence = -1;
    private bool _loadedTimelineWasArchived;
    private DateTimeOffset? _timelineSessionEndUtc;
    private long? _timelineFirstSeq;
    private long? _timelineLastSeq;
    private bool _suppressTimelineViewportQuery;
    private CancellationTokenSource? _timelineQueryCts;
    private CancellationTokenSource? _timelineDebounceCts;

    public event Action<int>? ScrollTimelineEventRowRequested;

    [ObservableProperty]
    public partial IReadOnlyList<TimelineDensityBucketDto> TimelineOverviewDensityBuckets { get; set; } = [];

    [ObservableProperty]
    public partial IReadOnlyList<TimelineDensityBucketDto> TimelineDensityBuckets { get; set; } = [];

    [ObservableProperty]
    public partial DateTimeOffset? TimelineSessionStartUtc { get; set; }

    public BulkObservableCollection<InspectorTimelineProcessRow> TimelineProcessSpans { get; } = [];

    public BulkObservableCollection<InspectorTimelineEventRow> TimelineEvents { get; } = [];

    [ObservableProperty]
    public partial bool IsLoadingTimeline { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasTimelineError))]
    public partial string? TimelineErrorMessage { get; set; }

    public bool HasTimelineError => !string.IsNullOrWhiteSpace(TimelineErrorMessage);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TimelineDurationText))]
    [NotifyPropertyChangedFor(nameof(IsTimelineZoomed))]
    [NotifyPropertyChangedFor(nameof(TimelineZoomRangeChipText))]
    [NotifyPropertyChangedFor(nameof(IsTimelineScoped))]
    public partial double TimelineDurationSeconds { get; set; } = 60.0;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsTimelineZoomed))]
    [NotifyPropertyChangedFor(nameof(TimelineZoomRangeChipText))]
    [NotifyPropertyChangedFor(nameof(IsTimelineScoped))]
    public partial double TimelineViewFromSeconds { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsTimelineZoomed))]
    [NotifyPropertyChangedFor(nameof(TimelineZoomRangeChipText))]
    [NotifyPropertyChangedFor(nameof(IsTimelineScoped))]
    public partial double TimelineViewToSeconds { get; set; } = 60.0;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TimelinePlayheadText))]
    public partial double TimelinePlayheadSeconds { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsTimelineScoped))]
    [NotifyPropertyChangedFor(nameof(IsTimelineAllEvents))]
    public partial bool TimelineNotableOnly { get; set; }

    public bool IsTimelineAllEvents => !TimelineNotableOnly;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasTimelineSelectedProcess))]
    [NotifyPropertyChangedFor(nameof(IsTimelineScoped))]
    public partial string? TimelineSelectedProcessName { get; set; }

    private int? _timelineSelectedProcessId;
    private ulong? _timelineSelectedProcessStartKey;
    private string? _timelineSelectedProcessInstanceKey;

    public bool HasTimelineSelectedProcess => !string.IsNullOrWhiteSpace(TimelineSelectedProcessName);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsTimelineScoped))]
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

    public bool HasNoTimelineEvents => TimelineEvents.Count == 0 && !HasTimelineError;

    public string TimelineDurationText => FormatElapsedMmSs(TimelineDurationSeconds);

    public string TimelinePlayheadText => FormatElapsedMmSsTenths(TimelinePlayheadSeconds);

    public bool IsTimelineZoomed =>
        TimelineDurationSeconds > 1.5
        && (TimelineViewFromSeconds > 0.25 || TimelineViewToSeconds < TimelineDurationSeconds - 0.25);

    public string TimelineZoomRangeChipText =>
        string.Create(
            CultureInfo.InvariantCulture,
            $"{FormatElapsedMmSs(TimelineViewFromSeconds)}–{FormatElapsedMmSs(TimelineViewToSeconds)}");

    public string TimelineEventCountText => Loc.FormatApp("Inspector.TimelineEventCountFormat", TimelineTotalCount);

    public string TimelinePageIndicatorText => string.Create(CultureInfo.InvariantCulture, $"{TimelinePage} / {TimelineTotalPages}");

    public bool CanTimelinePreviousPage => TimelinePage > 1;

    public bool CanTimelineNextPage => TimelinePage < TimelineTotalPages;

    private DateTimeOffset? _activeTimelineSeekUtc;

    public bool IsTimelineScoped =>
        IsTimelineZoomed
        || _activeTimelineSeekUtc.HasValue
        || TimelineNotableOnly
        || HasTimelineSelectedProcess
        || !string.IsNullOrWhiteSpace(TimelineSearchText);

    partial void OnTimelineSearchTextChanged(string value)
    {
        if (_suppressTimelineViewportQuery)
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

        if (TimelineSessionStartUtc is DateTimeOffset sessStart)
        {
            double sec = Math.Clamp((value.Record.TimestampUtc - sessStart).TotalSeconds, 0.0, TimelineDurationSeconds);
            TimelinePlayheadSeconds = sec;
        }

        _highlightedRowKey = $"tl:{value.Sequence}";
        OpenTimelineEventDetail(value.Record);
    }

    [RelayCommand]
    private Task RetryLoadTimelineAsync() => LoadTimelineAsync(forceRefresh: true, seekTimestampUtc: _activeTimelineSeekUtc);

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
        _activeTimelineSeekUtc = null;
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
    private void ResetTimelineZoom()
    {
        if (!IsTimelineZoomed)
        {
            return;
        }

        CancelPendingTimelineDebounce();
        _suppressTimelineViewportQuery = true;
        try
        {
            TimelineViewFromSeconds = 0.0;
            TimelineViewToSeconds = TimelineDurationSeconds;
            TimelinePage = 1;
        }
        finally
        {
            _suppressTimelineViewportQuery = false;
        }

        OnPropertyChanged(nameof(IsTimelineScoped));
        UpdateGanttRowViewport();
        _ = LoadTimelineAsync(forceRefresh: true);
    }

    [RelayCommand]
    private void ResetTimelineToOverview()
    {
        if (!IsTimelineScoped)
        {
            return;
        }

        CancelPendingTimelineDebounce();
        _suppressTimelineViewportQuery = true;
        try
        {
            TimelineViewFromSeconds = 0.0;
            TimelineViewToSeconds = TimelineDurationSeconds;
            _activeTimelineSeekUtc = null;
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
            _suppressTimelineViewportQuery = false;
        }

        OnPropertyChanged(nameof(IsTimelineScoped));
        UpdateGanttRowViewport();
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
            cursorDirection: TelemetryCursorDirections.Previous,
            seekTimestampUtc: _activeTimelineSeekUtc);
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
            cursorDirection: TelemetryCursorDirections.Next,
            seekTimestampUtc: _activeTimelineSeekUtc);
    }

    /// <summary>
    /// Updates zoomed viewport bounds immediately at 60 fps during minimap drag/resize with zero IPC.
    /// </summary>
    public void UpdateTimelineViewportPreview(double fromSeconds, double toSeconds)
    {
        double dur = Math.Max(1.0, TimelineDurationSeconds);
        double minSpan = Math.Min(1.0, dur * 0.05);
        double clampedFrom = Math.Clamp(fromSeconds, 0.0, Math.Max(0.0, dur - minSpan));
        double clampedTo = Math.Clamp(toSeconds, Math.Min(dur, clampedFrom + minSpan), dur);

        _suppressTimelineViewportQuery = true;
        try
        {
            TimelineViewFromSeconds = clampedFrom;
            TimelineViewToSeconds = clampedTo;
        }
        finally
        {
            _suppressTimelineViewportQuery = false;
        }

        UpdateGanttRowViewport();
    }

    /// <summary>
    /// Commits a zoomed viewport change (from minimap release, brush zoom, or wheel zoom) and queries the backend.
    /// </summary>
    public void CommitTimelineViewport(double fromSeconds, double toSeconds)
    {
        UpdateTimelineViewportPreview(fromSeconds, toSeconds);
        TimelinePage = 1;
        ScheduleDebouncedTimelineQuery();
    }

    /// <summary>
    /// Scrubs the Premiere playhead smoothly at 60 fps during drag with strictly zero IPC calls.
    /// Highlights the nearest loaded event row in memory if it falls inside the loaded page.
    /// </summary>
    public void UpdateTimelinePlayheadPreview(double seconds)
    {
        double clamped = Math.Clamp(seconds, 0.0, Math.Max(0.0, TimelineDurationSeconds));
        TimelinePlayheadSeconds = clamped;

        if (TimelineSessionStartUtc is DateTimeOffset sessStart && TimelineEvents.Count > 0)
        {
            DateTimeOffset targetUtc = sessStart.AddSeconds(clamped);
            TryHighlightLoadedTimelineEventNear(targetUtc, openDetail: false);
        }
    }

    /// <summary>
    /// Commits playhead position on pointer release: selects the nearest event row in memory when covered by
    /// the current loaded page (0 IPC), or issues a single <c>SeekTimestampUtc</c> IPC when outside the page.
    /// </summary>
    public Task CommitTimelinePlayheadAsync(double seconds)
    {
        double clamped = Math.Clamp(seconds, 0.0, Math.Max(0.0, TimelineDurationSeconds));
        TimelinePlayheadSeconds = clamped;

        if (TimelineSessionStartUtc is not DateTimeOffset sessStart)
        {
            return Task.CompletedTask;
        }

        DateTimeOffset targetUtc = sessStart.AddSeconds(clamped);
        if (TimelineEvents.Count > 0)
        {
            DateTimeOffset firstTs = TimelineEvents[0].Record.TimestampUtc;
            DateTimeOffset lastTs = TimelineEvents[^1].Record.TimestampUtc;
            DateTimeOffset minLoaded = firstTs <= lastTs ? firstTs : lastTs;
            DateTimeOffset maxLoaded = firstTs >= lastTs ? firstTs : lastTs;

            // TimelineEvents are sorted DESC (Page 1 = newest events, Page TotalPages = oldest events).
            // Highlight in memory with 0 IPC when:
            //   - the entire unseeked session fits on 1 page, OR
            //   - targetUtc falls within the currently loaded page, OR
            //   - user is on Page 1 (unzoomed, unseeked) and drags past the newest session event, OR
            //   - user is on the last page (unzoomed, unseeked) and drags before the oldest session event.
            bool isSingleUnseekedPage = TimelineTotalPages <= 1 && !_activeTimelineSeekUtc.HasValue;
            bool isCoveredByLoadedPage = targetUtc >= minLoaded && targetUtc <= maxLoaded;
            bool isAfterNewestOnFirstPage = TimelinePage <= 1 && targetUtc > maxLoaded && !IsTimelineZoomed && !_activeTimelineSeekUtc.HasValue;
            bool isBeforeOldestOnLastPage = TimelinePage >= TimelineTotalPages && targetUtc < minLoaded && !IsTimelineZoomed && !_activeTimelineSeekUtc.HasValue;
            if (isSingleUnseekedPage || isCoveredByLoadedPage || isAfterNewestOnFirstPage || isBeforeOldestOnLastPage)
            {
                TryHighlightLoadedTimelineEventNear(targetUtc, openDetail: false);
                return Task.CompletedTask;
            }
        }

        TimelinePage = 1;
        return LoadTimelineAsync(forceRefresh: true, seekTimestampUtc: targetUtc);
    }

    public void SelectTimelineDensityBucket(TimelineDensityBucketDto bucket)
    {
        if (TimelineSessionStartUtc is not DateTimeOffset startUtc)
        {
            return;
        }

        double bucketFrom = Math.Max(0.0, (bucket.StartUtc - startUtc).TotalSeconds);
        double bucketTo = Math.Min(TimelineDurationSeconds, Math.Max(bucketFrom + 1.5, (bucket.EndUtc - startUtc).TotalSeconds));

        _suppressTimelineViewportQuery = true;
        try
        {
            TimelinePlayheadSeconds = bucketFrom;
            TimelineViewFromSeconds = bucketFrom;
            TimelineViewToSeconds = bucketTo;
            TimelinePage = 1;
        }
        finally
        {
            _suppressTimelineViewportQuery = false;
        }

        OnPropertyChanged(nameof(IsTimelineScoped));
        UpdateGanttRowViewport();
        _ = LoadTimelineAsync(forceRefresh: true);
    }

    private void TryHighlightLoadedTimelineEventNear(DateTimeOffset targetUtc, bool openDetail)
    {
        if (TimelineEvents.Count == 0)
        {
            return;
        }

        int bestIdx = -1;
        long bestDeltaTicks = long.MaxValue;
        for (int i = 0; i < TimelineEvents.Count; i++)
        {
            long delta = Math.Abs(TimelineEvents[i].Record.TimestampUtc.UtcTicks - targetUtc.UtcTicks);
            if (delta < bestDeltaTicks)
            {
                bestDeltaTicks = delta;
                bestIdx = i;
            }
        }

        if (bestIdx < 0)
        {
            return;
        }

        _syncingListSelection = true;
        try
        {
            SetActiveHighlightedRow(TimelineEvents[bestIdx]);
            SelectedTimelineEventRow = TimelineEvents[bestIdx];
        }
        finally
        {
            _syncingListSelection = false;
        }

        ScrollTimelineEventRowRequested?.Invoke(bestIdx);
        if (openDetail)
        {
            OpenTimelineEventDetail(TimelineEvents[bestIdx].Record);
        }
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
        DateTimeOffset? seekTimestampUtc = null,
        bool isBackgroundRefresh = false,
        CancellationToken externalToken = default)
    {
        CancelPendingTimelineDebounce();

        InspectorSandboxOption? sandbox = SelectedSandbox;
        string? sandboxId = sandbox?.SandboxId;
        if (_disposed || string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        bool isArchived = sandbox?.IsArchived ?? false;
        long expectedSeq = _summary?.LastSequence ?? -1;
        if (!forceRefresh
            && !HasTimelineError
            && string.Equals(_loadedTimelineSandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
            && _loadedTimelineWasArchived == isArchived
            && expectedSeq >= 0
            && _loadedTimelineSequence == expectedSeq)
        {
            return;
        }

        long sessionGen = Volatile.Read(ref _sessionGeneration);
        CancellationTokenSource linkedCts = externalToken.CanBeCanceled
            ? CancellationTokenSource.CreateLinkedTokenSource(externalToken)
            : new CancellationTokenSource();
        ReplaceTimelineQueryCts(linkedCts);
        CancellationToken ct = linkedCts.Token;

        bool isCold = !string.Equals(_loadedTimelineSandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
            || (HasTimelineError && TimelineEvents.Count == 0 && TimelineProcessSpans.Count == 0);
        DelayedSkeletonGate? activeGate = isCold
            ? _timelineFullSkeletonGate
            : (!isBackgroundRefresh ? _timelineEventsSkeletonGate : null);
        long? gateToken = activeGate?.BeginLoad();
        bool handedOffToUiEnd = false;

        DateTimeOffset? windowStart = null;
        DateTimeOffset? windowEnd = null;
        if (TimelineSessionStartUtc is DateTimeOffset sessStart && TimelineDurationSeconds > 1.5 && IsTimelineZoomed)
        {
            if (TimelineViewFromSeconds > 0.25)
            {
                windowStart = sessStart.AddSeconds(TimelineViewFromSeconds);
            }

            if (TimelineViewToSeconds < TimelineDurationSeconds - 0.25)
            {
                windowEnd = sessStart.AddSeconds(TimelineViewToSeconds);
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
            IncludeDensityBuckets: true,
            SeekTimestampUtc: seekTimestampUtc);

        IsLoadingTimeline = true;
        try
        {
            IpcResponse response = await _backend.QuerySandboxTimelineAsync(request, ct);
            if (_disposed
                || ct.IsCancellationRequested
                || sessionGen != Volatile.Read(ref _sessionGeneration)
                || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            if (response.Success && response.SandboxTimeline is SandboxTimelineResponse timeline)
            {
                _loadedTimelineSandboxId = sandboxId;
                _loadedTimelineSequence = timeline.LastSequence;
                _loadedTimelineWasArchived = isArchived;
                handedOffToUiEnd = true;
                RunOnUiThread(() =>
                {
                    if (_disposed
                        || ct.IsCancellationRequested
                        || sessionGen != Volatile.Read(ref _sessionGeneration)
                        || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
                    {
                        if (activeGate is not null && gateToken is long staleToken)
                        {
                            activeGate.EndLoad(staleToken, allowMinHold: false);
                        }

                        return;
                    }

                    ApplyTimelineResponse(timeline, seekTimestampUtc);
                    if (activeGate is not null && gateToken is long t)
                    {
                        activeGate.EndLoad(t, allowMinHold: true);
                    }
                });
            }
            else
            {
                string err = !string.IsNullOrWhiteSpace(response.ErrorMessage)
                    ? response.ErrorMessage
                    : Loc.Instance.InspectorTimelineLoadFailedFallback;
                AppDiagnostics.Warning("Inspector", $"QuerySandboxTimeline failed for '{sandboxId}': {err}");
                RunOnUiThread(() =>
                {
                    TimelineErrorMessage = err;
                    OnPropertyChanged(nameof(HasNoTimelineEvents));
                    NotifyTimelineSkeletonChanged();
                });
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Inspector", $"QuerySandboxTimeline exception for '{sandboxId}'.", ex);
            if (!_disposed
                && !ct.IsCancellationRequested
                && sessionGen == Volatile.Read(ref _sessionGeneration)
                && string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                RunOnUiThread(() =>
                {
                    TimelineErrorMessage = !string.IsNullOrWhiteSpace(ex.Message)
                        ? ex.Message
                        : Loc.Instance.InspectorTimelineLoadFailedFallback;
                    OnPropertyChanged(nameof(HasNoTimelineEvents));
                    NotifyTimelineSkeletonChanged();
                });
            }
        }
        finally
        {
            if (ReferenceEquals(_timelineQueryCts, linkedCts))
            {
                RunOnUiThread(() =>
                {
                    if (ReferenceEquals(_timelineQueryCts, linkedCts))
                    {
                        IsLoadingTimeline = false;
                    }
                });
            }

            if (!handedOffToUiEnd && activeGate is not null && gateToken is long t)
            {
                activeGate.EndLoad(t, allowMinHold: false);
            }
        }
    }

    private void ApplyTimelineResponse(SandboxTimelineResponse timeline, DateTimeOffset? seekTimestampUtc)
    {
        TimelineErrorMessage = null;
        _activeTimelineSeekUtc = seekTimestampUtc;
        OnPropertyChanged(nameof(IsTimelineScoped));

        bool wasFullRange = !IsTimelineZoomed;
        TimelineSessionStartUtc = timeline.SessionStartUtc;
        _timelineSessionEndUtc = timeline.SessionEndUtc;

        double totalDur = 60.0;
        if (timeline.SessionStartUtc.HasValue && timeline.SessionEndUtc.HasValue)
        {
            totalDur = Math.Max(1.5, (timeline.SessionEndUtc.Value - timeline.SessionStartUtc.Value).TotalSeconds);
        }

        _suppressTimelineViewportQuery = true;
        try
        {
            TimelineDurationSeconds = totalDur;
            if (wasFullRange)
            {
                TimelineViewFromSeconds = 0.0;
                TimelineViewToSeconds = totalDur;
            }
            else
            {
                TimelineViewFromSeconds = Math.Clamp(TimelineViewFromSeconds, 0.0, Math.Max(0.0, totalDur - 0.5));
                TimelineViewToSeconds = Math.Clamp(TimelineViewToSeconds, Math.Max(0.5, TimelineViewFromSeconds + 0.5), totalDur);
            }

            TimelinePlayheadSeconds = Math.Clamp(TimelinePlayheadSeconds, 0.0, totalDur);
        }
        finally
        {
            _suppressTimelineViewportQuery = false;
        }

        List<TimelineDensityBucketDto> nextBuckets = CopyDensityBuckets(timeline.DensityBuckets);

        TimelineDensityBuckets = nextBuckets;
        TimelineOverviewDensityBuckets = nextBuckets;

        bool isRunningSandbox = SelectedSandbox?.IsRunning == true;
        if (timeline.ProcessSpans is { Count: > 0 } spans && timeline.SessionStartUtc is DateTimeOffset sessStart)
        {
            var spanRows = new List<InspectorTimelineProcessRow>(spans.Count);
            for (int i = 0; i < spans.Count; i++)
            {
                TimelineProcessSpanDto span = spans[i];
                double startSec = Math.Max(0.0, (span.StartedAtUtc - sessStart).TotalSeconds);

                // Stopped/archived sandboxes MUST clamp unexited spans strictly to SessionEndUtc, never UtcNow.
                DateTimeOffset endUtc = span.ExitedAtUtc
                    ?? timeline.SessionEndUtc
                    ?? (isRunningSandbox ? DateTimeOffset.UtcNow : span.StartedAtUtc);
                double endSec = Math.Clamp((endUtc - sessStart).TotalSeconds, startSec, totalDur);
                bool isSel = string.Equals(span.InstanceKey, _timelineSelectedProcessInstanceKey, StringComparison.Ordinal);

                spanRows.Add(new InspectorTimelineProcessRow(
                    span,
                    startSec,
                    endSec,
                    totalDur,
                    TimelineViewFromSeconds,
                    TimelineViewToSeconds,
                    isSel));
            }

            TimelineProcessSpans.ReplaceAll(spanRows);
        }
        else
        {
            TimelineProcessSpans.Clear();
        }

        _syncingListSelection = true;
        try
        {
            _timelineFirstSeq = null;
            _timelineLastSeq = null;
            string? activeKey = SelectedDetail?.ItemKey ?? _highlightedRowKey;
            long? targetTimelineSeq = TryParsePrefixedSequence(activeKey, "tl:");
            InspectorTimelineEventRow? matchedSelected = null;

            if (timeline.Events is { Count: > 0 } events)
            {
                var eventRows = new List<InspectorTimelineEventRow>(events.Count);
                _timelineFirstSeq = events[0].Sequence;
                _timelineLastSeq = events[^1].Sequence;
                for (int i = 0; i < events.Count; i++)
                {
                    bool isSelected = matchedSelected is null
                        && targetTimelineSeq.HasValue
                        && events[i].Sequence == targetTimelineSeq.Value;
                    var row = new InspectorTimelineEventRow(events[i])
                    {
                        IsSelected = isSelected,
                    };
                    if (isSelected)
                    {
                        matchedSelected = row;
                    }

                    eventRows.Add(row);
                }

                TimelineEvents.ReplaceAll(eventRows);
            }
            else
            {
                TimelineEvents.Clear();
            }

            SelectedTimelineEventRow = matchedSelected;
            SyncActiveHighlightedRowAfterReplace(matchedSelected);
        }
        finally
        {
            _syncingListSelection = false;
        }

        if (seekTimestampUtc.HasValue && TimelineEvents.Count > 0)
        {
            TryHighlightLoadedTimelineEventNear(seekTimestampUtc.Value, openDetail: false);
        }

        TimelineTotalCount = timeline.TotalCount;
        TimelineTotalPages = Math.Max(1, timeline.TotalPages);
        TimelinePage = Math.Clamp(timeline.Page, 1, TimelineTotalPages);

        OnPropertyChanged(nameof(HasTimelineProcessSpans));
        OnPropertyChanged(nameof(HasTimelineEvents));
        OnPropertyChanged(nameof(HasNoTimelineEvents));
        NotifyTimelineSkeletonChanged();
    }

    private static List<TimelineDensityBucketDto> CopyDensityBuckets(IReadOnlyList<TimelineDensityBucketDto>? source)
    {
        List<TimelineDensityBucketDto> copy = [];
        if (source is not null)
        {
            int maxBuckets = Math.Min(source.Count, 256);
            copy.Capacity = maxBuckets;
            for (int i = 0; i < maxBuckets; i++)
            {
                copy.Add(source[i]);
            }
        }

        return copy;
    }

    private void UpdateGanttRowViewport()
    {
        for (int i = 0; i < TimelineProcessSpans.Count; i++)
        {
            TimelineProcessSpans[i].ViewFromSeconds = TimelineViewFromSeconds;
            TimelineProcessSpans[i].ViewToSeconds = TimelineViewToSeconds;
        }
    }

    private void ClearTimelineState()
    {
        CancelPendingTimelineQuery();
        CancelPendingTimelineDebounce();
        _timelineFullSkeletonGate.Reset();
        _timelineEventsSkeletonGate.Reset();
        _loadedTimelineSandboxId = null;
        _loadedTimelineSequence = -1;
        _loadedTimelineWasArchived = false;
        _timelineSessionEndUtc = null;
        _timelineFirstSeq = null;
        _timelineLastSeq = null;
        _timelineSelectedProcessInstanceKey = null;
        _activeTimelineSeekUtc = null;
        _timelineSelectedProcessId = null;
        _timelineSelectedProcessStartKey = null;

        RunOnUiThread(() =>
        {
            IsLoadingTimeline = false;
            _suppressTimelineViewportQuery = true;
            try
            {
                TimelineErrorMessage = null;
                TimelineSessionStartUtc = null;
                TimelineDurationSeconds = 60.0;
                TimelineViewFromSeconds = 0.0;
                TimelineViewToSeconds = 60.0;
                TimelinePlayheadSeconds = 0.0;
                TimelineNotableOnly = false;
                TimelineSelectedProcessName = null;
                TimelineSearchText = string.Empty;
                TimelinePage = 1;
                TimelineTotalPages = 1;
                TimelineTotalCount = 0;
            }
            finally
            {
                _suppressTimelineViewportQuery = false;
            }

            TimelineOverviewDensityBuckets = [];
            TimelineDensityBuckets = [];
            TimelineProcessSpans.Clear();
            TimelineEvents.Clear();
            SelectedTimelineEventRow = null;
            SyncActiveHighlightedRowAfterReplace<InspectorTimelineEventRow>(null);
            OnPropertyChanged(nameof(IsTimelineScoped));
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

    private static string FormatElapsedMmSsTenths(double totalSeconds)
    {
        double clamped = Math.Max(0.0, totalSeconds);
        int mins = (int)(clamped / 60.0);
        double rem = clamped - (mins * 60.0);
        return string.Create(CultureInfo.InvariantCulture, $"{mins:00}:{rem:00.0}");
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
