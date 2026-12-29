using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Sandvisor.App.ViewModels;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Views;

public sealed partial class InspectorTimelineView : UserControl
{
    private const double BaseTrackRightMargin = 10.0;

    private InspectorViewModel? _wiredViewModel;
    private ScrollViewer? _ganttScrollViewer;
    private double _lastTrackRightInset = BaseTrackRightMargin;
    private int? _pendingScrollEventRowIndex;

    public InspectorTimelineView()
    {
        InitializeComponent();

        DataContextChanged += OnDataContextChanged;

        TimelineMinimap.ViewportRangeChanged += OnMinimapViewportChanged;
        TimelineMinimap.ViewportRangeCommitted += OnMinimapViewportCommitted;
        TimelineMinimap.OverviewResetRequested += OnOverviewResetRequested;

        TimelineDensityStrip.BucketClicked += OnDensityBucketClicked;
        TimelineDensityStrip.PlayheadChanged += OnPlayheadChanged;
        TimelineDensityStrip.PlayheadCommitted += OnPlayheadCommitted;
        TimelineDensityStrip.ViewportZoomRequested += OnDensityViewportZoomRequested;
        TimelineDensityStrip.OverviewResetRequested += OnOverviewResetRequested;

        TimelineProcessListBox.TemplateApplied += OnGanttListTemplateApplied;
        TimelineProcessListBox.SizeChanged += OnGanttListSizeChanged;
        TimelineProcessListBox.PropertyChanged += OnGanttListPropertyChanged;
        TimelineWorkspaceGrid.PropertyChanged += OnTimelineEventsListPropertyChanged;
        TimelineEventsListBox.PropertyChanged += OnTimelineEventsListPropertyChanged;
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        AttachGanttScrollViewer(TimelineProcessListBox.FindDescendantOfType<ScrollViewer>());
        SyncTrackRightInset();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        _pendingScrollEventRowIndex = null;
        DetachGanttScrollViewer();
        base.OnDetachedFromVisualTree(e);
    }

    private void OnDataContextChanged(object? sender, EventArgs e)
    {
        _pendingScrollEventRowIndex = null;
        if (_wiredViewModel is not null)
        {
            _wiredViewModel.ScrollTimelineEventRowRequested -= OnScrollTimelineEventRowRequested;
            _wiredViewModel = null;
        }

        if (DataContext is InspectorViewModel vm)
        {
            _wiredViewModel = vm;
            vm.ScrollTimelineEventRowRequested += OnScrollTimelineEventRowRequested;
        }
    }

    private void OnGanttListTemplateApplied(object? sender, TemplateAppliedEventArgs e)
    {
        AttachGanttScrollViewer(e.NameScope.Find<ScrollViewer>("PART_ScrollViewer"));
        SyncTrackRightInset();
    }

    private void AttachGanttScrollViewer(ScrollViewer? scrollViewer)
    {
        if (ReferenceEquals(_ganttScrollViewer, scrollViewer))
        {
            return;
        }

        DetachGanttScrollViewer();
        _ganttScrollViewer = scrollViewer;
        if (_ganttScrollViewer is not null)
        {
            _ganttScrollViewer.PropertyChanged += OnGanttScrollViewerPropertyChanged;
        }
    }

    private void DetachGanttScrollViewer()
    {
        if (_ganttScrollViewer is not null)
        {
            _ganttScrollViewer.PropertyChanged -= OnGanttScrollViewerPropertyChanged;
            _ganttScrollViewer = null;
        }
    }

    private void OnGanttListSizeChanged(object? sender, SizeChangedEventArgs e)
    {
        SyncTrackRightInset();
    }

    private void OnGanttListPropertyChanged(object? sender, AvaloniaPropertyChangedEventArgs e)
    {
        if (e.Property == Visual.IsVisibleProperty)
        {
            SyncTrackRightInset();
        }
    }

    private void OnGanttScrollViewerPropertyChanged(object? sender, AvaloniaPropertyChangedEventArgs e)
    {
        if (e.Property == ScrollViewer.ViewportProperty || e.Property == ScrollViewer.ExtentProperty)
        {
            SyncTrackRightInset();
        }
    }

    private void SyncTrackRightInset()
    {
        double scrollbarWidth = 0.0;
        if (TimelineProcessListBox.IsVisible && TimelineProcessListBox.Bounds.Width > 0.0)
        {
            if (_ganttScrollViewer is null)
            {
                AttachGanttScrollViewer(TimelineProcessListBox.FindDescendantOfType<ScrollViewer>());
            }

            if (_ganttScrollViewer is not null && _ganttScrollViewer.Viewport.Width > 0.0)
            {
                double diff = TimelineProcessListBox.Bounds.Width - _ganttScrollViewer.Viewport.Width;
                if (diff > 0.5 && diff < 48.0)
                {
                    scrollbarWidth = diff;
                }
            }
        }

        double nextInset = BaseTrackRightMargin + scrollbarWidth;
        if (Math.Abs(nextInset - _lastTrackRightInset) > 0.25)
        {
            _lastTrackRightInset = nextInset;
            TimelineMinimap.TrackRightInset = nextInset;
            TimelineDensityStrip.TrackRightInset = nextInset;
            TimelinePlayheadNeedle.TrackRightInset = nextInset;
        }
    }

    private void OnMinimapViewportChanged(double fromSeconds, double toSeconds)
    {
        if (DataContext is InspectorViewModel vm)
        {
            vm.UpdateTimelineViewportPreview(fromSeconds, toSeconds);
        }
    }

    private void OnMinimapViewportCommitted(double fromSeconds, double toSeconds)
    {
        if (DataContext is InspectorViewModel vm)
        {
            vm.CommitTimelineViewport(fromSeconds, toSeconds);
        }
    }

    private void OnDensityViewportZoomRequested(double fromSeconds, double toSeconds)
    {
        if (DataContext is InspectorViewModel vm)
        {
            vm.CommitTimelineViewport(fromSeconds, toSeconds);
        }
    }

    private void OnPlayheadChanged(double seconds)
    {
        if (DataContext is InspectorViewModel vm)
        {
            vm.UpdateTimelinePlayheadPreview(seconds);
        }
    }

    private void OnPlayheadCommitted(double seconds)
    {
        if (DataContext is InspectorViewModel vm)
        {
            _ = vm.CommitTimelinePlayheadAsync(seconds);
        }
    }

    private void OnOverviewResetRequested()
    {
        if (DataContext is InspectorViewModel vm && vm.IsTimelineScoped)
        {
            vm.ResetTimelineToOverviewCommand.Execute(null);
        }
    }

    private void OnDensityBucketClicked(TimelineDensityBucketDto bucket)
    {
        if (DataContext is InspectorViewModel vm)
        {
            vm.SelectTimelineDensityBucket(bucket);
        }
    }

    private void OnGanttProcessRowPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (sender is Border { DataContext: InspectorTimelineProcessRow row }
            && DataContext is InspectorViewModel vm)
        {
            vm.ToggleTimelineProcessFilterCommand.Execute(row);
            e.Handled = true;
        }
    }

    private void OnGanttListEmptySpacePointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (e.Handled || !e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        // Clicked whitespace below process items inside the Gantt list -> return to full overview.
        if (DataContext is InspectorViewModel { IsTimelineScoped: true } vm)
        {
            vm.ResetTimelineToOverviewCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnTimelineBlankResetPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (DataContext is InspectorViewModel { IsTimelineScoped: true } vm)
        {
            vm.ResetTimelineToOverviewCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnTimelineHeaderBackgroundPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (e.Handled || !e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (ReferenceEquals(e.Source, sender)
            && DataContext is InspectorViewModel { IsTimelineScoped: true } vm)
        {
            vm.ResetTimelineToOverviewCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnScrollTimelineEventRowRequested(int rowIndex)
    {
        _pendingScrollEventRowIndex = rowIndex;
        if (!TryFlushPendingTimelineEventScroll())
        {
            Dispatcher.UIThread.Post(() => TryFlushPendingTimelineEventScroll(), DispatcherPriority.Background);
        }
    }

    private void OnTimelineEventsListPropertyChanged(object? sender, AvaloniaPropertyChangedEventArgs e)
    {
        if (e.Property == Visual.IsVisibleProperty
            && _pendingScrollEventRowIndex.HasValue
            && TimelineWorkspaceGrid.IsVisible
            && TimelineEventsListBox.IsVisible)
        {
            Dispatcher.UIThread.Post(() => TryFlushPendingTimelineEventScroll(), DispatcherPriority.Background);
        }
    }

    private bool TryFlushPendingTimelineEventScroll()
    {
        if (_pendingScrollEventRowIndex is not int rowIndex
            || !this.IsAttachedToVisualTree()
            || !TimelineEventsListBox.IsEffectivelyVisible
            || DataContext is not InspectorViewModel vm)
        {
            return false;
        }

        _pendingScrollEventRowIndex = null;
        if (rowIndex >= 0 && rowIndex < vm.TimelineEvents.Count)
        {
            TimelineEventsListBox.ScrollIntoView(vm.TimelineEvents[rowIndex]);
        }

        return true;
    }
}
