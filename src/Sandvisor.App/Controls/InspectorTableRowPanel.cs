using Avalonia;
using Avalonia.Controls;
using Sandvisor.App.ViewModels;

namespace Sandvisor.App.Controls;

/// <summary>
/// Attached layout coordinator propagating a single <see cref="InspectorTableColumnWidths"/>
/// instance from an Inspector table <see cref="ListBox"/> down to every realized
/// <see cref="InspectorTableRowPanel"/> without per-cell <c>#ElementName</c> bindings.
/// </summary>
public static class InspectorTableColumns
{
    public static readonly AttachedProperty<InspectorTableColumnWidths?> LayoutProperty =
        AvaloniaProperty.RegisterAttached<Control, InspectorTableColumnWidths?>(
            "Layout",
            typeof(InspectorTableColumns),
            inherits: true);

    public static InspectorTableColumnWidths? GetLayout(Control control)
    {
        ArgumentNullException.ThrowIfNull(control);
        return control.GetValue(LayoutProperty);
    }

    public static void SetLayout(Control control, InspectorTableColumnWidths? value)
    {
        ArgumentNullException.ThrowIfNull(control);
        control.SetValue(LayoutProperty, value);
    }
}

/// <summary>
/// Flat column-aligned row panel for Behavior Inspector tables. Positions each column cell directly
/// from the inherited <see cref="InspectorTableColumns.LayoutProperty"/>, eliminating 5–7 wrapper
/// <see cref="Border"/> visuals and per-cell <c>#TableRoot</c>/<c>#TableHost.Bounds.Width</c>
/// bindings on every realized row.
/// </summary>
public sealed class InspectorTableRowPanel : Panel
{
    public static readonly StyledProperty<double> RowHeightProperty =
        AvaloniaProperty.Register<InspectorTableRowPanel, double>(nameof(RowHeight), 38.0);

    public static readonly StyledProperty<double> HorizontalInsetProperty =
        AvaloniaProperty.Register<InspectorTableRowPanel, double>(nameof(HorizontalInset), 10.0);

    public static readonly StyledProperty<double> CellRightPaddingProperty =
        AvaloniaProperty.Register<InspectorTableRowPanel, double>(nameof(CellRightPadding), 10.0);

    public static readonly StyledProperty<double> LastCellRightPaddingProperty =
        AvaloniaProperty.Register<InspectorTableRowPanel, double>(nameof(LastCellRightPadding), 6.0);

    private InspectorTableColumnWidths? _subscribedColumns;
    private bool _isAttached;

    static InspectorTableRowPanel()
    {
        AffectsMeasure<InspectorTableRowPanel>(
            RowHeightProperty,
            HorizontalInsetProperty,
            CellRightPaddingProperty,
            LastCellRightPaddingProperty);
    }

    public double RowHeight
    {
        get => GetValue(RowHeightProperty);
        set => SetValue(RowHeightProperty, value);
    }

    public double HorizontalInset
    {
        get => GetValue(HorizontalInsetProperty);
        set => SetValue(HorizontalInsetProperty, value);
    }

    public double CellRightPadding
    {
        get => GetValue(CellRightPaddingProperty);
        set => SetValue(CellRightPaddingProperty, value);
    }

    public double LastCellRightPadding
    {
        get => GetValue(LastCellRightPaddingProperty);
        set => SetValue(LastCellRightPaddingProperty, value);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);

        if (change.Property == InspectorTableColumns.LayoutProperty && _isAttached)
        {
            SubscribeColumns(change.GetNewValue<InspectorTableColumnWidths?>());
            InvalidateMeasure();
        }
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        _isAttached = true;
        SubscribeColumns(InspectorTableColumns.GetLayout(this));
        InvalidateMeasure();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        _isAttached = false;
        SubscribeColumns(null);
        base.OnDetachedFromVisualTree(e);
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        InspectorTableColumnWidths? columns = _subscribedColumns ?? InspectorTableColumns.GetLayout(this);
        double height = RowHeight;
        double inset = HorizontalInset;
        double cellPad = CellRightPadding;
        double lastPad = LastCellRightPadding;
        Avalonia.Controls.Controls children = Children;
        int childCount = children.Count;

        if (columns is null)
        {
            for (int i = 0; i < childCount; i++)
            {
                children[i].Measure(new Size(double.PositiveInfinity, height));
            }

            return new Size(double.IsInfinity(availableSize.Width) ? 0.0 : availableSize.Width, height);
        }

        int colCount = Math.Min(childCount, columns.ColumnCount);
        double sumCols = 0.0;
        for (int i = 0; i < colCount; i++)
        {
            double colWidth = columns.GetWidth(i);
            sumCols += colWidth;
            double pad = i == colCount - 1 ? lastPad : cellPad;
            double contentWidth = Math.Max(0.0, colWidth - pad);
            children[i].Measure(new Size(contentWidth, height));
        }

        double desiredWidth = Math.Max(columns.ViewportWidth, sumCols + (inset * 2.0));
        return new Size(desiredWidth, height);
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        InspectorTableColumnWidths? columns = _subscribedColumns ?? InspectorTableColumns.GetLayout(this);
        double height = finalSize.Height > 0.0 ? finalSize.Height : RowHeight;
        double inset = HorizontalInset;
        double cellPad = CellRightPadding;
        double lastPad = LastCellRightPadding;
        Avalonia.Controls.Controls children = Children;
        int childCount = children.Count;

        if (columns is null)
        {
            return finalSize;
        }

        int colCount = Math.Min(childCount, columns.ColumnCount);
        double x = inset;
        for (int i = 0; i < colCount; i++)
        {
            double colWidth = columns.GetWidth(i);
            double pad = i == colCount - 1 ? lastPad : cellPad;
            double contentWidth = Math.Max(0.0, colWidth - pad);
            children[i].Arrange(new Rect(x, 0.0, contentWidth, height));
            x += colWidth;
        }

        return finalSize;
    }

    private void SubscribeColumns(InspectorTableColumnWidths? next)
    {
        if (ReferenceEquals(_subscribedColumns, next))
        {
            return;
        }

        if (_subscribedColumns is not null)
        {
            _subscribedColumns.LayoutChanged -= OnColumnsLayoutChanged;
            _subscribedColumns = null;
        }

        if (next is not null)
        {
            _subscribedColumns = next;
            next.LayoutChanged += OnColumnsLayoutChanged;
        }
    }

    private void OnColumnsLayoutChanged(object? sender, EventArgs e)
    {
        if (_isAttached)
        {
            InvalidateMeasure();
        }
    }
}
