using System.Windows.Input;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;

namespace Sandvisor.App.Controls;

public sealed class InspectorColumnFilterClickEventArgs(
    RoutedEvent routedEvent,
    object source,
    string filterTag,
    Control placementTarget)
    : RoutedEventArgs(routedEvent, source)
{
    public string FilterTag { get; } = filterTag;

    public Control PlacementTarget { get; } = placementTarget;
}

public sealed class InspectorColumnResizeDeltaEventArgs(
    RoutedEvent routedEvent,
    object source,
    string resizeTag,
    double deltaX)
    : RoutedEventArgs(routedEvent, source)
{
    public string ResizeTag { get; } = resizeTag;

    public double DeltaX { get; } = deltaX;
}

public sealed class InspectorColumnResizeResetEventArgs(
    RoutedEvent routedEvent,
    object source,
    string resizeTag)
    : RoutedEventArgs(routedEvent, source)
{
    public string ResizeTag { get; } = resizeTag;
}

/// <summary>
/// Reusable Native AOT-safe templated column header for Behavior Inspector tables.
/// Never overrides <see cref="StyledElement.DataContext"/>, preserves the inner
/// <c>Button.ColFilterBtn</c> with <c>Tag="{TemplateBinding FilterTag}"</c> for popover anchoring
/// and UI inspection, and raises bubbling routed events handled once by <c>InspectorView</c>.
/// </summary>
public sealed class InspectorColumnHeader : TemplatedControl
{
    public static readonly StyledProperty<string> TitleProperty =
        AvaloniaProperty.Register<InspectorColumnHeader, string>(nameof(Title), string.Empty);

    public static readonly StyledProperty<bool> IsSortActiveProperty =
        AvaloniaProperty.Register<InspectorColumnHeader, bool>(nameof(IsSortActive));

    public static readonly StyledProperty<ICommand?> SortCommandProperty =
        AvaloniaProperty.Register<InspectorColumnHeader, ICommand?>(nameof(SortCommand));

    public static readonly StyledProperty<object?> SortCommandParameterProperty =
        AvaloniaProperty.Register<InspectorColumnHeader, object?>(nameof(SortCommandParameter));

    public static readonly StyledProperty<bool> ShowFilterButtonProperty =
        AvaloniaProperty.Register<InspectorColumnHeader, bool>(nameof(ShowFilterButton));

    public static readonly StyledProperty<bool> IsFilterActiveProperty =
        AvaloniaProperty.Register<InspectorColumnHeader, bool>(nameof(IsFilterActive));

    public static readonly StyledProperty<string?> FilterTagProperty =
        AvaloniaProperty.Register<InspectorColumnHeader, string?>(nameof(FilterTag));

    public static readonly StyledProperty<string?> ResizeTagProperty =
        AvaloniaProperty.Register<InspectorColumnHeader, string?>(nameof(ResizeTag));

    public static readonly RoutedEvent<InspectorColumnFilterClickEventArgs> FilterClickEvent =
        RoutedEvent.Register<InspectorColumnHeader, InspectorColumnFilterClickEventArgs>(
            nameof(FilterClick),
            RoutingStrategies.Bubble);

    public static readonly RoutedEvent<InspectorColumnResizeDeltaEventArgs> ResizeDeltaEvent =
        RoutedEvent.Register<InspectorColumnHeader, InspectorColumnResizeDeltaEventArgs>(
            nameof(ResizeDelta),
            RoutingStrategies.Bubble);

    public static readonly RoutedEvent<InspectorColumnResizeResetEventArgs> ResizeResetEvent =
        RoutedEvent.Register<InspectorColumnHeader, InspectorColumnResizeResetEventArgs>(
            nameof(ResizeReset),
            RoutingStrategies.Bubble);

    private Button? _filterButton;
    private Thumb? _resizeThumb;

    public event EventHandler<InspectorColumnFilterClickEventArgs>? FilterClick
    {
        add => AddHandler(FilterClickEvent, value);
        remove => RemoveHandler(FilterClickEvent, value);
    }

    public event EventHandler<InspectorColumnResizeDeltaEventArgs>? ResizeDelta
    {
        add => AddHandler(ResizeDeltaEvent, value);
        remove => RemoveHandler(ResizeDeltaEvent, value);
    }

    public event EventHandler<InspectorColumnResizeResetEventArgs>? ResizeReset
    {
        add => AddHandler(ResizeResetEvent, value);
        remove => RemoveHandler(ResizeResetEvent, value);
    }

    public string Title
    {
        get => GetValue(TitleProperty);
        set => SetValue(TitleProperty, value);
    }

    public bool IsSortActive
    {
        get => GetValue(IsSortActiveProperty);
        set => SetValue(IsSortActiveProperty, value);
    }

    public ICommand? SortCommand
    {
        get => GetValue(SortCommandProperty);
        set => SetValue(SortCommandProperty, value);
    }

    public object? SortCommandParameter
    {
        get => GetValue(SortCommandParameterProperty);
        set => SetValue(SortCommandParameterProperty, value);
    }

    public bool ShowFilterButton
    {
        get => GetValue(ShowFilterButtonProperty);
        set => SetValue(ShowFilterButtonProperty, value);
    }

    public bool IsFilterActive
    {
        get => GetValue(IsFilterActiveProperty);
        set => SetValue(IsFilterActiveProperty, value);
    }

    public string? FilterTag
    {
        get => GetValue(FilterTagProperty);
        set => SetValue(FilterTagProperty, value);
    }

    public string? ResizeTag
    {
        get => GetValue(ResizeTagProperty);
        set => SetValue(ResizeTagProperty, value);
    }

    protected override void OnApplyTemplate(TemplateAppliedEventArgs e)
    {
        base.OnApplyTemplate(e);

        if (_filterButton is not null)
        {
            _filterButton.Click -= OnPartFilterButtonClick;
        }

        if (_resizeThumb is not null)
        {
            _resizeThumb.DragDelta -= OnPartResizeThumbDragDelta;
            _resizeThumb.DoubleTapped -= OnPartResizeThumbDoubleTapped;
        }

        _filterButton = e.NameScope.Find<Button>("PART_FilterButton");
        if (_filterButton is not null)
        {
            _filterButton.Click += OnPartFilterButtonClick;
        }

        _resizeThumb = e.NameScope.Find<Thumb>("PART_ResizeThumb");
        if (_resizeThumb is not null)
        {
            _resizeThumb.DragDelta += OnPartResizeThumbDragDelta;
            _resizeThumb.DoubleTapped += OnPartResizeThumbDoubleTapped;
        }
    }

    private void OnPartFilterButtonClick(object? sender, RoutedEventArgs e)
    {
        if (sender is Button button && !string.IsNullOrWhiteSpace(FilterTag))
        {
            RaiseEvent(new InspectorColumnFilterClickEventArgs(FilterClickEvent, this, FilterTag, button));
            e.Handled = true;
        }
    }

    private void OnPartResizeThumbDragDelta(object? sender, VectorEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(ResizeTag))
        {
            RaiseEvent(new InspectorColumnResizeDeltaEventArgs(ResizeDeltaEvent, this, ResizeTag, e.Vector.X));
            e.Handled = true;
        }
    }

    private void OnPartResizeThumbDoubleTapped(object? sender, TappedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(ResizeTag))
        {
            RaiseEvent(new InspectorColumnResizeResetEventArgs(ResizeResetEvent, this, ResizeTag));
            e.Handled = true;
        }
    }
}
