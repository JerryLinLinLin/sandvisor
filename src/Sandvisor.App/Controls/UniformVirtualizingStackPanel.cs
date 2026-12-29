using System.Collections.Specialized;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Generators;
using Avalonia.Input;
using Avalonia.Layout;

namespace Sandvisor.App.Controls;

/// <summary>
/// High-performance uniform-height <see cref="VirtualizingPanel"/> that pools off-screen
/// containers in-place (<c>IsVisible = false</c>) without removing them from
/// <see cref="Panel.Children"/> or the <see cref="ItemsControl"/> logical tree.
/// Stock Avalonia <see cref="VirtualizingStackPanel"/> calls <c>RemoveInternalChild</c> on every
/// recycle, which detaches and re-attaches every container's visual and logical subtree and
/// re-runs full style activation on hundreds of descendant controls per scrollbar jump.
/// </summary>
public sealed class UniformVirtualizingStackPanel : VirtualizingPanel
{
    public static readonly StyledProperty<double> ItemHeightProperty =
        AvaloniaProperty.Register<UniformVirtualizingStackPanel, double>(nameof(ItemHeight), 38.0);

    public static readonly StyledProperty<int> BufferItemCountProperty =
        AvaloniaProperty.Register<UniformVirtualizingStackPanel, int>(nameof(BufferItemCount), 4);

    private const int DefaultInitialFallbackRows = 18;

    private readonly Dictionary<int, Control> _realizedByIndex = [];
    private readonly Dictionary<Control, int> _indexByRealized = new(ReferenceEqualityComparer.Instance);
    private readonly Stack<Control> _recyclePool = [];
    private readonly List<int> _indicesToRecycle = [];

    private Rect _effectiveViewport;
    private bool _hasEffectiveViewport;
    private int _firstRealizedIndex = -1;
    private int _lastRealizedIndex = -1;
    private bool _forceRebindRealized;
    private int? _pinnedScrollIndex;
    private bool _isAttached;

    static UniformVirtualizingStackPanel()
    {
        AffectsMeasure<UniformVirtualizingStackPanel>(ItemHeightProperty);
    }

    public UniformVirtualizingStackPanel()
    {
        EffectiveViewportChanged += OnEffectiveViewportChanged;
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

    public int FirstRealizedIndex => _firstRealizedIndex;

    public int LastRealizedIndex => _lastRealizedIndex;

    protected override Control? ContainerFromIndex(int index)
    {
        return _realizedByIndex.TryGetValue(index, out Control? container) ? container : null;
    }

    protected override int IndexFromContainer(Control container)
    {
        return _indexByRealized.TryGetValue(container, out int index) ? index : -1;
    }

    protected override IEnumerable<Control> GetRealizedContainers()
    {
        return _realizedByIndex.Values;
    }

    protected override Control? ScrollIntoView(int index)
    {
        IReadOnlyList<object?> items = Items;
        if (index < 0 || index >= items.Count || ItemContainerGenerator is null)
        {
            return null;
        }

        double itemHeight = Math.Max(1.0, ItemHeight);
        if (!_realizedByIndex.TryGetValue(index, out Control? container))
        {
            _pinnedScrollIndex = index;
            container = GetOrCreateContainer(items, index);
            _realizedByIndex[index] = container;
            _indexByRealized[container] = index;

            double measureWidth = Bounds.Width > 0.0 ? Bounds.Width : double.PositiveInfinity;
            container.Measure(new Size(measureWidth, itemHeight));
            double arrangeWidth = Bounds.Width > 0.0 ? Bounds.Width : container.DesiredSize.Width;
            container.Arrange(new Rect(0.0, index * itemHeight, arrangeWidth, itemHeight));
        }

        container.BringIntoView();
        InvalidateMeasure();
        return container;
    }

    protected override IInputElement? GetControl(NavigationDirection direction, IInputElement? from, bool wrap)
    {
        int count = Items.Count;
        if (count == 0)
        {
            return null;
        }

        int currentIndex = from is Control fromControl ? IndexFromContainer(fromControl) : -1;
        int pageRows = Math.Max(1, (int)Math.Floor((_hasEffectiveViewport && _effectiveViewport.Height > 0.0
            ? _effectiveViewport.Height
            : ItemHeight * 10.0) / Math.Max(1.0, ItemHeight)));

        int targetIndex = direction switch
        {
            NavigationDirection.First => 0,
            NavigationDirection.Last => count - 1,
            NavigationDirection.Next or NavigationDirection.Down => currentIndex < 0
                ? 0
                : currentIndex + 1 < count ? currentIndex + 1 : (wrap ? 0 : count - 1),
            NavigationDirection.Previous or NavigationDirection.Up => currentIndex < 0
                ? count - 1
                : currentIndex - 1 >= 0 ? currentIndex - 1 : (wrap ? count - 1 : 0),
            NavigationDirection.PageDown => currentIndex < 0
                ? 0
                : Math.Min(count - 1, currentIndex + pageRows),
            NavigationDirection.PageUp => currentIndex < 0
                ? 0
                : Math.Max(0, currentIndex - pageRows),
            _ => -1,
        };

        return targetIndex >= 0 ? ScrollIntoView(targetIndex) : null;
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        _isAttached = true;
        InvalidateMeasure();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        _isAttached = false;
        ClearAllPooledContent();
        base.OnDetachedFromVisualTree(e);
    }

    protected override void OnItemsControlChanged(ItemsControl? oldValue)
    {
        base.OnItemsControlChanged(oldValue);

        if (oldValue is not null)
        {
            DetachAndClearAllContainers();
        }

        _forceRebindRealized = true;
        InvalidateMeasure();
    }

    protected override void OnItemsChanged(IReadOnlyList<object?> items, NotifyCollectionChangedEventArgs e)
    {
        base.OnItemsChanged(items, e);
        _pinnedScrollIndex = null;
        RecycleAllActive();
        if (items.Count == 0)
        {
            HideAndClearAllPooledContent();
        }

        _forceRebindRealized = true;
        InvalidateMeasure();
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        IReadOnlyList<object?> items = Items;
        int count = items.Count;
        double itemHeight = Math.Max(1.0, ItemHeight);
        double fallbackWidth = double.IsInfinity(availableSize.Width) ? 0.0 : availableSize.Width;

        if (count == 0 || ItemContainerGenerator is null || !IsVisible)
        {
            RecycleAllActive();
            HideAndClearAllPooledContent();
            return new Size(fallbackWidth, 0.0);
        }

        (int first, int last) = ComputeVisibleRange(count, itemHeight, availableSize.Height);

        if (_forceRebindRealized)
        {
            RecycleAllActive();
            _forceRebindRealized = false;
        }
        else
        {
            RecycleOutsideRange(first, last);
        }

        // Realize or retain containers inside [first..last].
        for (int index = first; index <= last; index++)
        {
            if (!_realizedByIndex.ContainsKey(index))
            {
                Control container = GetOrCreateContainer(items, index);
                _realizedByIndex[index] = container;
                _indexByRealized[container] = index;
            }
        }

        // Release pinned scroll target once layout covers it.
        if (_pinnedScrollIndex is int pinned && pinned >= first && pinned <= last)
        {
            _pinnedScrollIndex = null;
        }

        // Hide and clear DataContext ONLY on containers that remain idle in the recycle pool
        // after this pass. Containers reused within the same MeasureOverride stay IsVisible=true
        // continuously, avoiding per-node IsVisible cascades and animation activator churn.
        HideAndClearAllPooledContent();

        _firstRealizedIndex = first;
        _lastRealizedIndex = last;

        var childConstraint = new Size(availableSize.Width, itemHeight);
        double maxWidth = fallbackWidth;
        foreach (Control container in _realizedByIndex.Values)
        {
            container.Measure(childConstraint);
            if (container.DesiredSize.Width > maxWidth)
            {
                maxWidth = container.DesiredSize.Width;
            }
        }

        return new Size(maxWidth, count * itemHeight);
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        int count = Items.Count;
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

    private void OnEffectiveViewportChanged(object? sender, EffectiveViewportChangedEventArgs e)
    {
        _effectiveViewport = e.EffectiveViewport;
        _hasEffectiveViewport = true;

        int count = Items.Count;
        if (!_isAttached || !IsVisible || count == 0)
        {
            return;
        }

        double itemHeight = Math.Max(1.0, ItemHeight);
        (int first, int last) = ComputeVisibleRange(count, itemHeight, _effectiveViewport.Height);
        if (first != _firstRealizedIndex || last != _lastRealizedIndex)
        {
            InvalidateMeasure();
        }
    }

    private (int First, int Last) ComputeVisibleRange(int count, double itemHeight, double availableHeight)
    {
        int buffer = Math.Max(1, BufferItemCount);
        if (!_hasEffectiveViewport || _effectiveViewport.Height <= 0.0)
        {
            int fallbackRows = !double.IsInfinity(availableHeight) && availableHeight > 0.0
                ? (int)Math.Ceiling(availableHeight / itemHeight) + buffer
                : DefaultInitialFallbackRows;
            return (0, Math.Min(count - 1, Math.Max(0, fallbackRows - 1)));
        }

        double top = Math.Max(0.0, _effectiveViewport.Top);
        double bottom = Math.Max(top, _effectiveViewport.Bottom);
        int first = Math.Clamp((int)Math.Floor(top / itemHeight) - buffer, 0, count - 1);
        int last = Math.Clamp((int)Math.Ceiling(bottom / itemHeight) + buffer, first, count - 1);
        return (first, last);
    }

    private Control GetOrCreateContainer(IReadOnlyList<object?> items, int index)
    {
        object? item = items[index];
        ItemContainerGenerator generator = ItemContainerGenerator!;

        if (!generator.NeedsContainer(item, index, out object? recycleKey))
        {
            var ownContainer = (Control)item!;
            if (ownContainer.Parent is null)
            {
                AddInternalChild(ownContainer);
            }

            ownContainer.SetCurrentValue(Visual.IsVisibleProperty, true);
            return ownContainer;
        }

        Control container;
        if (_recyclePool.Count > 0)
        {
            container = _recyclePool.Pop();
            if (!container.IsVisible)
            {
                container.SetCurrentValue(Visual.IsVisibleProperty, true);
            }
        }
        else
        {
            container = generator.CreateContainer(item, index, recycleKey);
            AddInternalChild(container);
        }

        generator.PrepareItemContainer(container, item, index);
        generator.ItemContainerPrepared(container, item, index);
        return container;
    }

    private void RecycleOutsideRange(int first, int last)
    {
        if (_realizedByIndex.Count == 0)
        {
            return;
        }

        _indicesToRecycle.Clear();
        foreach (int index in _realizedByIndex.Keys)
        {
            if ((index < first || index > last) && index != _pinnedScrollIndex)
            {
                _indicesToRecycle.Add(index);
            }
        }

        for (int i = 0; i < _indicesToRecycle.Count; i++)
        {
            int idx = _indicesToRecycle[i];
            if (_realizedByIndex.TryGetValue(idx, out Control? container))
            {
                RecycleContainer(idx, container);
            }
        }
    }

    private void RecycleAllActive()
    {
        if (_realizedByIndex.Count > 0)
        {
            _indicesToRecycle.Clear();
            foreach (int index in _realizedByIndex.Keys)
            {
                _indicesToRecycle.Add(index);
            }

            for (int i = 0; i < _indicesToRecycle.Count; i++)
            {
                int idx = _indicesToRecycle[i];
                if (_realizedByIndex.TryGetValue(idx, out Control? container))
                {
                    RecycleContainer(idx, container);
                }
            }
        }

        _firstRealizedIndex = -1;
        _lastRealizedIndex = -1;
    }

    private void RecycleContainer(int index, Control container)
    {
        _realizedByIndex.Remove(index);
        _indexByRealized.Remove(container);

        ItemContainerGenerator?.ClearItemContainer(container);

        if (ItemsControl is not null && !ReferenceEquals(container, ItemsControl))
        {
            _recyclePool.Push(container);
        }
        else if (container.IsVisible)
        {
            container.SetCurrentValue(Visual.IsVisibleProperty, false);
        }
    }

    private void HideAndClearAllPooledContent()
    {
        if (_recyclePool.Count == 0)
        {
            return;
        }

        foreach (Control pooled in _recyclePool)
        {
            if (pooled.IsVisible)
            {
                pooled.SetCurrentValue(Visual.IsVisibleProperty, false);
            }

            RecyclingListBox.ClearPooledItemContent(pooled);
        }
    }

    private void ClearAllPooledContent()
    {
        if (_recyclePool.Count == 0)
        {
            return;
        }

        foreach (Control pooled in _recyclePool)
        {
            RecyclingListBox.ClearPooledItemContent(pooled);
        }
    }

    private void DetachAndClearAllContainers()
    {
        foreach (Control container in _realizedByIndex.Values)
        {
            ItemContainerGenerator?.ClearItemContainer(container);
            RecyclingListBox.ClearPooledItemContent(container);
        }

        _realizedByIndex.Clear();
        _indexByRealized.Clear();

        while (_recyclePool.Count > 0)
        {
            Control pooled = _recyclePool.Pop();
            RecyclingListBox.ClearPooledItemContent(pooled);
        }

        if (Children.Count > 0)
        {
            RemoveInternalChildRange(0, Children.Count);
        }

        _firstRealizedIndex = -1;
        _lastRealizedIndex = -1;
        _pinnedScrollIndex = null;
    }
}
