using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Sandvisor.App.ViewModels;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Controls;

/// <summary>
/// Shared horizontal header-scroll sync, live-tail vertical scroll reporting, column auto-fit,
/// and visual-tree-safe row scrolling (including deferred scroll flush when a delayed skeleton
/// temporarily hides the virtualized <see cref="ListBox"/>) for Inspector tables.
/// </summary>
internal sealed class InspectorTableScrollSync
{
    private readonly UserControl _owner;
    private readonly Grid _tableHost;
    private readonly ScrollViewer _headerScroller;
    private readonly ListBox _itemsList;
    private readonly TelemetryPageTab _tab;

    private ScrollViewer? _bodyScroller;
    private int? _pendingScrollRowIndex;

    public InspectorTableScrollSync(
        UserControl owner,
        Grid tableHost,
        ScrollViewer headerScroller,
        ListBox itemsList,
        TelemetryPageTab tab)
    {
        _owner = owner;
        _tableHost = tableHost;
        _headerScroller = headerScroller;
        _itemsList = itemsList;
        _tab = tab;

        _owner.DataContextChanged += OnDataContextChanged;
        _tableHost.SizeChanged += OnTableHostSizeChanged;
        _itemsList.TemplateApplied += OnItemsListTemplateApplied;
        _itemsList.PropertyChanged += OnItemsListPropertyChanged;
    }

    public void ScrollToRow(int rowIndexOnPage)
    {
        _pendingScrollRowIndex = rowIndexOnPage;
        Dispatcher.UIThread.Post(TryFlushPendingScroll, DispatcherPriority.Background);
    }

    public void ScrollToTop()
    {
        _pendingScrollRowIndex = null;
        Dispatcher.UIThread.Post(() =>
        {
            if (!_owner.IsAttachedToVisualTree() || _bodyScroller is null)
            {
                return;
            }

            _bodyScroller.Offset = new Vector(_bodyScroller.Offset.X, 0);
        }, DispatcherPriority.Background);
    }

    public void Detach()
    {
        _pendingScrollRowIndex = null;
        if (_bodyScroller is not null)
        {
            _bodyScroller.ScrollChanged -= OnBodyScrollChanged;
            _bodyScroller = null;
        }
    }

    private void OnDataContextChanged(object? sender, EventArgs e)
    {
        _pendingScrollRowIndex = null;
        AutoFit(_tableHost.Bounds.Width);
    }

    private void OnTableHostSizeChanged(object? sender, SizeChangedEventArgs e)
    {
        AutoFit(e.NewSize.Width);
    }

    private void AutoFit(double width)
    {
        if (_owner.DataContext is InspectorViewModel vm && width > 0)
        {
            vm.AutoFitTableColumns(_tab, width);
        }
    }

    private void OnItemsListTemplateApplied(object? sender, TemplateAppliedEventArgs e)
    {
        if (_bodyScroller is not null)
        {
            _bodyScroller.ScrollChanged -= OnBodyScrollChanged;
            _bodyScroller = null;
        }

        _bodyScroller = e.NameScope.Find<ScrollViewer>("PART_ScrollViewer");
        if (_bodyScroller is not null)
        {
            _bodyScroller.ScrollChanged += OnBodyScrollChanged;
        }

        if (_pendingScrollRowIndex.HasValue)
        {
            Dispatcher.UIThread.Post(TryFlushPendingScroll, DispatcherPriority.Background);
        }
    }

    private void OnItemsListPropertyChanged(object? sender, AvaloniaPropertyChangedEventArgs e)
    {
        if (e.Property == Visual.IsVisibleProperty
            && _pendingScrollRowIndex.HasValue
            && _itemsList.IsVisible)
        {
            Dispatcher.UIThread.Post(TryFlushPendingScroll, DispatcherPriority.Background);
        }
    }

    private void TryFlushPendingScroll()
    {
        if (_pendingScrollRowIndex is not int targetRow
            || !_owner.IsAttachedToVisualTree()
            || !_itemsList.IsEffectivelyVisible
            || _itemsList.ItemCount <= 0)
        {
            return;
        }

        _pendingScrollRowIndex = null;
        int clamped = Math.Clamp(targetRow, 0, _itemsList.ItemCount - 1);
        _itemsList.ScrollIntoView(clamped);
    }

    private void OnBodyScrollChanged(object? sender, ScrollChangedEventArgs e)
    {
        if (sender is not ScrollViewer scroller)
        {
            return;
        }

        if (Math.Abs(_headerScroller.Offset.X - scroller.Offset.X) > 0.5)
        {
            _headerScroller.Offset = new Vector(scroller.Offset.X, 0);
        }

        if (_owner.DataContext is InspectorViewModel vm && vm.ActiveTableTab == _tab)
        {
            vm.UpdateActiveTableScrollOffset(scroller.Offset.Y);
        }
    }
}
