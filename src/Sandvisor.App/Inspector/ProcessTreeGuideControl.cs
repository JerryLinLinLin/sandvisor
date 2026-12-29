using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace Sandvisor.App.Controls;

/// <summary>
/// Lightweight Native AOT-safe vector control drawing razor-sharp 1px process tree
/// guide lines (vertical continuations, T-branches, and L-elbows) directly via
/// <see cref="DrawingContext"/>.
/// </summary>
public sealed class ProcessTreeGuideControl : Control
{
    public static readonly StyledProperty<int> DepthProperty =
        AvaloniaProperty.Register<ProcessTreeGuideControl, int>(nameof(Depth), 0);

    public static readonly StyledProperty<bool> IsLastSiblingProperty =
        AvaloniaProperty.Register<ProcessTreeGuideControl, bool>(nameof(IsLastSibling), false);

    public static readonly StyledProperty<ulong> AncestorContinuesMaskProperty =
        AvaloniaProperty.Register<ProcessTreeGuideControl, ulong>(nameof(AncestorContinuesMask), 0UL);

    public static readonly StyledProperty<double> IndentStepProperty =
        AvaloniaProperty.Register<ProcessTreeGuideControl, double>(nameof(IndentStep), 18.0);

    public static readonly StyledProperty<IBrush?> LineBrushProperty =
        AvaloniaProperty.Register<ProcessTreeGuideControl, IBrush?>(nameof(LineBrush));

    private const int MaxVisualDepth = 10;

    private IBrush? _fallbackLineBrush;
    private IBrush? _cachedPenBrush;
    private Pen? _cachedPen;

    static ProcessTreeGuideControl()
    {
        AffectsMeasure<ProcessTreeGuideControl>(DepthProperty, IndentStepProperty);
        AffectsRender<ProcessTreeGuideControl>(
            DepthProperty,
            IsLastSiblingProperty,
            AncestorContinuesMaskProperty,
            IndentStepProperty,
            LineBrushProperty);
    }

    public ProcessTreeGuideControl()
    {
        IsHitTestVisible = false;
    }

    public int Depth
    {
        get => GetValue(DepthProperty);
        set => SetValue(DepthProperty, value);
    }

    public bool IsLastSibling
    {
        get => GetValue(IsLastSiblingProperty);
        set => SetValue(IsLastSiblingProperty, value);
    }

    public ulong AncestorContinuesMask
    {
        get => GetValue(AncestorContinuesMaskProperty);
        set => SetValue(AncestorContinuesMaskProperty, value);
    }

    public double IndentStep
    {
        get => GetValue(IndentStepProperty);
        set => SetValue(IndentStepProperty, value);
    }

    public IBrush? LineBrush
    {
        get => GetValue(LineBrushProperty);
        set => SetValue(LineBrushProperty, value);
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        int clampedDepth = Math.Clamp(Depth, 0, MaxVisualDepth);
        double width = clampedDepth * Math.Max(8.0, IndentStep);
        return new Size(width, 0);
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        ActualThemeVariantChanged += OnThemeVariantChanged;
        _fallbackLineBrush = null;
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        ActualThemeVariantChanged -= OnThemeVariantChanged;
        base.OnDetachedFromVisualTree(e);
    }

    private void OnThemeVariantChanged(object? sender, EventArgs e)
    {
        _fallbackLineBrush = null;
        _cachedPenBrush = null;
        _cachedPen = null;
        InvalidateVisual();
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);

        int visualDepth = Math.Clamp(Depth, 0, MaxVisualDepth);
        if (visualDepth <= 0 || Bounds.Height <= 0)
        {
            return;
        }

        double step = Math.Max(8.0, IndentStep);
        double h = Bounds.Height;
        double midY = Math.Floor(h * 0.5) + 0.5;

        IBrush brush = LineBrush ?? ResolveLineBrush();
        if (!ReferenceEquals(_cachedPenBrush, brush) || _cachedPen is null)
        {
            _cachedPenBrush = brush;
            _cachedPen = new Pen(brush, 1.0);
        }

        Pen pen = _cachedPen;

        ulong mask = AncestorContinuesMask;
        for (int level = 0; level < visualDepth - 1; level++)
        {
            if (((mask >> level) & 1UL) != 0)
            {
                double x = Math.Floor((level * step) + (step * 0.5)) + 0.5;
                context.DrawLine(pen, new Point(x, 0), new Point(x, h));
            }
        }

        int branchLevel = visualDepth - 1;
        double bx = Math.Floor((branchLevel * step) + (step * 0.5)) + 0.5;
        double rightX = Math.Max(bx + 4.0, (visualDepth * step) - 2.0);

        // Vertical segment: T-branch continues full height; L-elbow terminates cleanly at midY.
        context.DrawLine(pen, new Point(bx, 0), new Point(bx, IsLastSibling ? midY : h));
        // Horizontal connector into the child row icon/toggle.
        context.DrawLine(pen, new Point(bx, midY), new Point(rightX, midY));
    }

    private IBrush ResolveLineBrush()
    {
        if (_fallbackLineBrush is not null)
        {
            return _fallbackLineBrush;
        }

        if (this.TryFindResource("LineStrongBrush", ActualThemeVariant, out object? resource) && resource is IBrush brush)
        {
            _fallbackLineBrush = brush;
            return brush;
        }

        _fallbackLineBrush = new SolidColorBrush(Color.Parse("#CFD5E0"));
        return _fallbackLineBrush;
    }
}
