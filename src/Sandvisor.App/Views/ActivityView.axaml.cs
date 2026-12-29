using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Sandvisor.App.Localization;
using Sandvisor.App.ViewModels;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.Views;

public sealed partial class ActivityView : UserControl
{
    private const double LazyLoadThresholdPixels = 160.0;
    private const int MaxConsecutiveShortViewportAutoFills = 3;

    private readonly ContextMenuSession _contextMenuSession;
    private ActivityViewModel? _wiredViewModel;
    private ScrollViewer? _scrollViewer;
    private bool _isCompensatingHeadPrepend;
    private bool _compensateNextHeadExtentDelta;
    private double _headPrependSavedOffsetY;
    private int _shortViewportAutoFillCount;

    public ActivityView()
    {
        InitializeComponent();
        _contextMenuSession = new ContextMenuSession(this);
        DataContextChanged += OnDataContextChanged;
        AttachedToVisualTree += OnAttachedToVisualTree;
        DetachedFromVisualTree += OnDetachedFromVisualTree;
        ActivityListBox.TemplateApplied += OnActivityListBoxTemplateApplied;
    }

    private void OnDataContextChanged(object? sender, EventArgs e)
    {
        if (_wiredViewModel is not null)
        {
            _wiredViewModel.CopyTextToClipboardAsync = null;
            _wiredViewModel.ScrollToTopRequested -= OnScrollToTopRequested;
            _wiredViewModel.HeadPrependStarting -= OnHeadPrependStarting;
            _wiredViewModel.HeadPrependCompleted -= OnHeadPrependCompleted;
            _wiredViewModel.PageLoaded -= OnPageLoaded;
            _wiredViewModel = null;
        }

        if (DataContext is ActivityViewModel vm)
        {
            _wiredViewModel = vm;
            vm.CopyTextToClipboardAsync = CopyTextAsync;
            vm.ScrollToTopRequested += OnScrollToTopRequested;
            vm.HeadPrependStarting += OnHeadPrependStarting;
            vm.HeadPrependCompleted += OnHeadPrependCompleted;
            vm.PageLoaded += OnPageLoaded;
        }
    }

    private void OnAttachedToVisualTree(object? sender, VisualTreeAttachmentEventArgs e)
    {
        _shortViewportAutoFillCount = 0;
        AttachScrollViewer();
        ScheduleShortViewportCheck();
    }

    private void OnDetachedFromVisualTree(object? sender, VisualTreeAttachmentEventArgs e)
    {
        DetachScrollViewer();
        _compensateNextHeadExtentDelta = false;
        _isCompensatingHeadPrepend = false;
        _shortViewportAutoFillCount = 0;
    }

    private void OnActivityListBoxTemplateApplied(object? sender, TemplateAppliedEventArgs e)
    {
        AttachScrollViewer();
        ScheduleShortViewportCheck();
    }

    private void AttachScrollViewer()
    {
        ScrollViewer? found = ActivityListBox.Scroll as ScrollViewer
            ?? ActivityListBox.GetVisualDescendants().OfType<ScrollViewer>().FirstOrDefault();
        if (ReferenceEquals(found, _scrollViewer))
        {
            return;
        }

        DetachScrollViewer();
        _scrollViewer = found;
        if (_scrollViewer is not null)
        {
            _scrollViewer.ScrollChanged += OnScrollViewerScrollChanged;
        }
    }

    private void DetachScrollViewer()
    {
        if (_scrollViewer is not null)
        {
            _scrollViewer.ScrollChanged -= OnScrollViewerScrollChanged;
            _scrollViewer = null;
        }
    }

    private void OnScrollToTopRequested()
    {
        _shortViewportAutoFillCount = 0;
        _compensateNextHeadExtentDelta = false;
        if (_scrollViewer is not null)
        {
            _scrollViewer.Offset = new Vector(_scrollViewer.Offset.X, 0);
        }
    }

    private void OnHeadPrependStarting()
    {
        if (_scrollViewer is not null && _scrollViewer.Offset.Y > 0.5)
        {
            _headPrependSavedOffsetY = _scrollViewer.Offset.Y;
            _compensateNextHeadExtentDelta = true;
        }
        else
        {
            _compensateNextHeadExtentDelta = false;
        }
    }

    private void OnHeadPrependCompleted()
    {
        if (!_compensateNextHeadExtentDelta)
        {
            return;
        }

        // Clear the flag on the next layout pass if no ExtentDelta occurred (e.g., item updated in place with identical height).
        Dispatcher.UIThread.Post(
            () => _compensateNextHeadExtentDelta = false,
            DispatcherPriority.Background);
    }

    private void OnPageLoaded()
    {
        ScheduleShortViewportCheck();
    }

    private void OnScrollViewerScrollChanged(object? sender, ScrollChangedEventArgs e)
    {
        if (_scrollViewer is null || _isCompensatingHeadPrepend)
        {
            return;
        }

        if (_compensateNextHeadExtentDelta && e.ExtentDelta.Y > 0.5)
        {
            _compensateNextHeadExtentDelta = false;
            _isCompensatingHeadPrepend = true;
            try
            {
                double maxOffset = Math.Max(0, _scrollViewer.Extent.Height - _scrollViewer.Viewport.Height);
                double adjustedY = Math.Min(maxOffset, _headPrependSavedOffsetY + e.ExtentDelta.Y);
                _scrollViewer.Offset = new Vector(_scrollViewer.Offset.X, adjustedY);
            }
            finally
            {
                _isCompensatingHeadPrepend = false;
            }

            return;
        }

        if (e.OffsetDelta.Y > 0)
        {
            _shortViewportAutoFillCount = 0;
            TryTriggerLazyLoad(isAutoFill: false);
        }
        else if (e.ViewportDelta.Y > 0)
        {
            TryTriggerLazyLoad(isAutoFill: true);
        }
    }

    private void ScheduleShortViewportCheck()
    {
        Dispatcher.UIThread.Post(
            () => TryTriggerLazyLoad(isAutoFill: true),
            DispatcherPriority.Background);
    }

    private void TryTriggerLazyLoad(bool isAutoFill)
    {
        if (_wiredViewModel is null
            || _scrollViewer is null
            || !IsEffectivelyVisible
            || !_wiredViewModel.CanLoadMoreOlder)
        {
            return;
        }

        double viewportHeight = _scrollViewer.Viewport.Height;
        double extentHeight = _scrollViewer.Extent.Height;
        if (viewportHeight <= 0 || extentHeight <= 0)
        {
            return;
        }

        if (isAutoFill)
        {
            if (extentHeight <= viewportHeight + 1.0 && _shortViewportAutoFillCount < MaxConsecutiveShortViewportAutoFills)
            {
                _shortViewportAutoFillCount++;
                _ = _wiredViewModel.LoadMoreOlderAsync();
            }

            return;
        }

        double distanceFromBottom = extentHeight - (_scrollViewer.Offset.Y + viewportHeight);
        if (distanceFromBottom <= LazyLoadThresholdPixels)
        {
            _ = _wiredViewModel.LoadMoreOlderAsync();
        }
    }

    private async Task CopyTextAsync(string text)
    {
        TopLevel? topLevel = TopLevel.GetTopLevel(this);
        if (topLevel?.Clipboard is not null)
        {
            await topLevel.Clipboard.SetTextAsync(text);
        }
    }

    private void OnActivityListContextRequested(object? sender, ContextRequestedEventArgs e)
    {
        if (DataContext is not ActivityViewModel vm || e.Source is not Visual sourceVisual)
        {
            return;
        }

        Border? rowBorder = sourceVisual
            .GetSelfAndVisualAncestors()
            .OfType<Border>()
            .FirstOrDefault(static border => border.Classes.Contains("ActivityRow"));
        if (rowBorder is null && !e.TryGetPosition(ActivityListBox, out _))
        {
            rowBorder = sourceVisual
                .FindAncestorOfType<ListBoxItem>(includeSelf: true)?
                .GetVisualDescendants()
                .OfType<Border>()
                .FirstOrDefault(static border => border.Classes.Contains("ActivityRow"));
        }

        if (rowBorder is not { DataContext: ActivityTimelineItemViewModel entry })
        {
            return;
        }

        var items = new List<object>(2)
        {
            ContextMenuFactory.CreateItem(
                Loc.Instance.StatusPopoverViewDetails,
                IconKind.Info,
                () => vm.SelectEntryCommand.Execute(entry)),
            ContextMenuFactory.CreateItem(
                Loc.Instance.ActivityMenuCopyEntry,
                IconKind.Copy,
                () => _ = vm.CopyEntryAsync(entry)),
        };

        _contextMenuSession.Show(rowBorder, e, items);
    }

    private void OnActivityRowPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (sender is Border { DataContext: ActivityTimelineItemViewModel entry }
            && DataContext is ActivityViewModel vm)
        {
            vm.SelectEntryCommand.Execute(entry);
        }
    }

    private async void OnCopyLogClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not ActivityViewModel vm)
        {
            return;
        }

        string text = vm.FormatTimelineForClipboard();
        if (!string.IsNullOrWhiteSpace(text))
        {
            await CopyTextAsync(text);
            vm.NotifyCopied();
        }
    }
}
