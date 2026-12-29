using System.Collections;
using System.Collections.Specialized;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.VisualTree;

namespace Sandvisor.App.Controls;

/// <summary>
/// Uniform-height virtualizing items panel cooperating with an enclosing <see cref="ScrollViewer"/>.
/// Keeps a single seamless page scrollbar (zero nested scrollbars and zero scrollbar thumb jumps)
/// while realizing and recycling in-place strictly the visible items plus a small overscan buffer.
/// </summary>
public sealed class ViewportVirtualizedItemsControl : Panel
{
    public static readonly StyledProperty<IEnumerable?> ItemsSourceProperty =
        AvaloniaProperty.Register<ViewportVirtualizedItemsControl, IEnumerable?>(nameof(ItemsSource));

    public static readonly StyledProperty<IDataTemplate?> ItemTemplateProperty =
        AvaloniaProperty.Register<ViewportVirtualizedItemsControl, IDataTemplate?>(nameof(ItemTemplate));

    public static readonly StyledProperty<double> ItemHeightProperty =
        AvaloniaProperty.Register<ViewportVirtualizedItemsControl, double>(nameof(ItemHeight), 68.0);

    public static readonly StyledProperty<int> BufferItemCountProperty =
        AvaloniaProperty.Register<ViewportVirtualizedItemsControl, int>(nameof(BufferItemCount), 4);

    private const int InitialFallbackRealizeCount = 12;

    private readonly Dictionary<int, Control> _realizedByIndex = [];
    private readonly Stack<Control> _recyclePool = [];
    private readonly List<int> _indicesToRecycle = [];

    private IList? _itemsList;
    private INotifyCollectionChanged? _notifyCollection;
    private ScrollViewer? _scrollViewer;
    private bool _isAttached;
    private int _realizedFirst = -1;
    private int _realizedLast = -1;
    private double _lastViewportTop = double.NaN;
    private double _lastViewportBottom = double.NaN;
    private bool _forceRebindAll;

    static ViewportVirtualizedItemsControl()
    {
        AffectsMeasure<ViewportVirtualizedItemsControl>(ItemHeightProperty);
    }

    public IEnumerable? ItemsSource
    {
        get => GetValue(ItemsSourceProperty);
        set => SetValue(ItemsSourceProperty, value);
    }

    public IDataTemplate? ItemTemplate
    {
        get => GetValue(ItemTemplateProperty);
        set => SetValue(ItemTemplateProperty, value);
    }

    public double ItemHeight
    {
        get => GetValue(ItemHeightProperty);
        set => SetValue(ItemHeightProperty, value);
    }

    public int BufferItemCount
    {
        get => GetValue(BufferItemCountProperty);
        set => SetValue(BufferItemCountProperty, value);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);

        if (change.Property == ItemsSourceProperty)
        {
            BindItemsSource(change.GetNewValue<IEnumerable?>());
        }
        else if (change.Property == ItemTemplateProperty)
        {
            ClearAllRealizedAndPooled();
            InvalidateMeasure();
        }
        else if (change.Property == IsVisibleProperty && _isAttached && IsVisible)
        {
            _forceRebindAll = true;
            InvalidateMeasure();
        }
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        _isAttached = true;
        AttachScrollViewer();
        BindItemsSource(ItemsSource);
        _forceRebindAll = true;
        InvalidateMeasure();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        _isAttached = false;
        DetachScrollViewer();
        UnsubscribeCollection();
        ClearAllRealizedAndPooled();
        base.OnDetachedFromVisualTree(e);
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        int count = _itemsList?.Count ?? 0;
        double itemHeight = Math.Max(1.0, ItemHeight);
        double width = double.IsInfinity(availableSize.Width) ? 0.0 : availableSize.Width;

        if (count == 0 || !IsVisible)
        {
            RecycleAllActive();
            return new Size(width, 0.0);
        }

        SyncVisibleRange(count, itemHeight);

        var slotConstraint = new Size(
            double.IsInfinity(availableSize.Width) ? double.PositiveInfinity : availableSize.Width,
            itemHeight);
        double maxChildWidth = width;
        foreach (KeyValuePair<int, Control> kvp in _realizedByIndex)
        {
            kvp.Value.Measure(slotConstraint);
            if (double.IsInfinity(availableSize.Width) && kvp.Value.DesiredSize.Width > maxChildWidth)
            {
                maxChildWidth = kvp.Value.DesiredSize.Width;
            }
        }

        return new Size(maxChildWidth, count * itemHeight);
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        int count = _itemsList?.Count ?? 0;
        double itemHeight = Math.Max(1.0, ItemHeight);

        if (count == 0)
        {
            return finalSize;
        }

        foreach (KeyValuePair<int, Control> kvp in _realizedByIndex)
        {
            double y = kvp.Key * itemHeight;
            kvp.Value.Arrange(new Rect(0.0, y, finalSize.Width, itemHeight));
        }

        return new Size(finalSize.Width, Math.Max(finalSize.Height, count * itemHeight));
    }

    private void BindItemsSource(IEnumerable? source)
    {
        UnsubscribeCollection();
        _itemsList = source as IList ?? (source is not null ? MaterializeList(source) : null);

        if (_isAttached && source is INotifyCollectionChanged notify)
        {
            _notifyCollection = notify;
            notify.CollectionChanged += OnItemsCollectionChanged;
        }

        _forceRebindAll = true;
        _lastViewportTop = double.NaN;
        _lastViewportBottom = double.NaN;
        InvalidateMeasure();
    }

    private static List<object?> MaterializeList(IEnumerable source)
    {
        var list = new List<object?>();
        foreach (object? item in source)
        {
            list.Add(item);
        }

        return list;
    }

    private void UnsubscribeCollection()
    {
        if (_notifyCollection is not null)
        {
            _notifyCollection.CollectionChanged -= OnItemsCollectionChanged;
            _notifyCollection = null;
        }
    }

    private void OnItemsCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (!_isAttached)
        {
            return;
        }

        if (ItemsSource is not null && !ReferenceEquals(_itemsList, ItemsSource))
        {
            _itemsList = ItemsSource as IList ?? MaterializeList(ItemsSource);
        }

        _forceRebindAll = true;
        _lastViewportTop = double.NaN;
        _lastViewportBottom = double.NaN;
        InvalidateMeasure();
    }

    private void AttachScrollViewer()
    {
        DetachScrollViewer();
        _scrollViewer = this.FindAncestorOfType<ScrollViewer>();
        if (_scrollViewer is not null)
        {
            _scrollViewer.ScrollChanged += OnScrollViewerScrollChanged;
            _scrollViewer.SizeChanged += OnScrollViewerSizeChanged;
        }
    }

    private void DetachScrollViewer()
    {
        if (_scrollViewer is not null)
        {
            _scrollViewer.ScrollChanged -= OnScrollViewerScrollChanged;
            _scrollViewer.SizeChanged -= OnScrollViewerSizeChanged;
            _scrollViewer = null;
        }
    }

    private void OnScrollViewerScrollChanged(object? sender, ScrollChangedEventArgs e)
    {
        CheckViewportChanged();
    }

    private void OnScrollViewerSizeChanged(object? sender, SizeChangedEventArgs e)
    {
        CheckViewportChanged();
    }

    private void CheckViewportChanged()
    {
        if (!_isAttached || !IsVisible || _itemsList is not { Count: > 0 } items)
        {
            return;
        }

        double itemHeight = Math.Max(1.0, ItemHeight);
        (int first, int last) = ComputeVisibleRange(items.Count, itemHeight);
        if (first != _realizedFirst || last != _realizedLast)
        {
            InvalidateMeasure();
        }
    }

    private (int First, int Last) ComputeVisibleRange(int count, double itemHeight)
    {
        if (count <= 0)
        {
            return (0, -1);
        }

        int buffer = Math.Max(1, BufferItemCount);
        if (_scrollViewer is null || _scrollViewer.Viewport.Height <= 0.0)
        {
            return (0, Math.Min(count - 1, InitialFallbackRealizeCount - 1));
        }

        double viewportHeight = _scrollViewer.Viewport.Height;
        double topInSelf = 0.0;
        if (_scrollViewer.Content is Visual contentVisual)
        {
            Point? originInContent = this.TranslatePoint(default, contentVisual);
            if (originInContent.HasValue)
            {
                topInSelf = _scrollViewer.Offset.Y - originInContent.Value.Y;
            }
            else
            {
                topInSelf = _scrollViewer.Offset.Y;
            }
        }
        else
        {
            topInSelf = _scrollViewer.Offset.Y;
        }

        double bottomInSelf = topInSelf + viewportHeight;
        _lastViewportTop = topInSelf;
        _lastViewportBottom = bottomInSelf;

        double totalHeight = count * itemHeight;
        if (bottomInSelf < -itemHeight * buffer || topInSelf > totalHeight + (itemHeight * buffer))
        {
            // Keep at least a minimal slice realized when scrolled far above/below the findings section.
            if (bottomInSelf < 0.0)
            {
                return (0, Math.Min(count - 1, Math.Min(buffer, 3)));
            }

            return (Math.Max(0, count - Math.Min(buffer, 3) - 1), count - 1);
        }

        int first = Math.Clamp((int)Math.Floor(topInSelf / itemHeight) - buffer, 0, count - 1);
        int last = Math.Clamp((int)Math.Ceiling(bottomInSelf / itemHeight) + buffer, first, count - 1);
        return (first, last);
    }

    private void SyncVisibleRange(int count, double itemHeight)
    {
        IDataTemplate? template = ItemTemplate;
        if (template is null || _itemsList is null)
        {
            RecycleAllActive();
            return;
        }

        (int first, int last) = ComputeVisibleRange(count, itemHeight);
        if (!_forceRebindAll && first == _realizedFirst && last == _realizedLast)
        {
            return;
        }

        // 1. Move indices outside [first..last] into the recycle pool (keep attached).
        _indicesToRecycle.Clear();
        foreach (int existingIndex in _realizedByIndex.Keys)
        {
            if (existingIndex < first || existingIndex > last)
            {
                _indicesToRecycle.Add(existingIndex);
            }
        }

        for (int i = 0; i < _indicesToRecycle.Count; i++)
        {
            int idx = _indicesToRecycle[i];
            Control recycled = _realizedByIndex[idx];
            _realizedByIndex.Remove(idx);
            _recyclePool.Push(recycled);
        }

        // 2. Realize or rebind indices inside [first..last].
        for (int i = first; i <= last; i++)
        {
            object? item = _itemsList[i];
            if (_realizedByIndex.TryGetValue(i, out Control? existing))
            {
                if (!ReferenceEquals(existing.DataContext, item))
                {
                    existing.DataContext = item;
                }

                if (!existing.IsVisible)
                {
                    existing.IsVisible = true;
                }

                continue;
            }

            Control control;
            if (_recyclePool.Count > 0)
            {
                control = _recyclePool.Pop();
                if (!ReferenceEquals(control.DataContext, item))
                {
                    control.DataContext = item;
                }

                if (!control.IsVisible)
                {
                    control.IsVisible = true;
                }
            }
            else
            {
                Control? built = template.Build(item);
                if (built is null)
                {
                    continue;
                }

                control = built;
                control.DataContext = item;
                Children.Add(control);
            }

            _realizedByIndex[i] = control;
        }

        // 3. Hide and release DataContext on any containers remaining idle in the recycle pool
        // so shrinking/filtering a list retains zero stale row ViewModels or bitmaps.
        foreach (Control pooled in _recyclePool)
        {
            if (pooled.IsVisible)
            {
                pooled.IsVisible = false;
            }

            if (pooled.DataContext is not null)
            {
                pooled.DataContext = null;
            }
        }

        _realizedFirst = first;
        _realizedLast = last;
        _forceRebindAll = false;
    }

    private void RecycleAllActive()
    {
        if (_realizedByIndex.Count > 0)
        {
            foreach (Control control in _realizedByIndex.Values)
            {
                control.DataContext = null;
                control.IsVisible = false;
                _recyclePool.Push(control);
            }

            _realizedByIndex.Clear();
        }

        _realizedFirst = -1;
        _realizedLast = -1;
        _forceRebindAll = false;
    }

    private void ClearAllRealizedAndPooled()
    {
        foreach (Control control in _realizedByIndex.Values)
        {
            control.DataContext = null;
        }

        _realizedByIndex.Clear();
        while (_recyclePool.Count > 0)
        {
            _recyclePool.Pop().DataContext = null;
        }

        Children.Clear();
        _realizedFirst = -1;
        _realizedLast = -1;
        _forceRebindAll = false;
    }
}
