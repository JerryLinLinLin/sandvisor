using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Styling;

namespace Sandvisor.App.Controls;

/// <summary>
/// Hit-test-transparent sibling overlay rendering the continuous crimson Premiere-style playhead needle
/// across the timeline density strip and virtualized Gantt rows. Synchronizes its right track inset
/// with the process ListBox vertical scrollbar for 0.0 px horizontal alignment error.
/// </summary>
public sealed class TimelinePlayheadOverlay : Control
{
    public static readonly StyledProperty<double> ViewFromSecondsProperty =
        AvaloniaProperty.Register<TimelinePlayheadOverlay, double>(nameof(ViewFromSeconds), 0.0);

    public static readonly StyledProperty<double> ViewToSecondsProperty =
        AvaloniaProperty.Register<TimelinePlayheadOverlay, double>(nameof(ViewToSeconds), 60.0);

    public static readonly StyledProperty<double> PlayheadSecondsProperty =
        AvaloniaProperty.Register<TimelinePlayheadOverlay, double>(nameof(PlayheadSeconds), 0.0);

    public static readonly StyledProperty<double> TrackRightInsetProperty =
        AvaloniaProperty.Register<TimelinePlayheadOverlay, double>(nameof(TrackRightInset), 10.0);

    public static readonly StyledProperty<double> TopOffsetProperty =
        AvaloniaProperty.Register<TimelinePlayheadOverlay, double>(nameof(TopOffset), 18.0);

    private ThemeVariant? _cachedTheme;
    private Pen? _needlePen;

    static TimelinePlayheadOverlay()
    {
        AffectsRender<TimelinePlayheadOverlay>(
            ViewFromSecondsProperty,
            ViewToSecondsProperty,
            PlayheadSecondsProperty,
            TrackRightInsetProperty,
            TopOffsetProperty);
    }

    public TimelinePlayheadOverlay()
    {
        IsHitTestVisible = false;
        ClipToBounds = true;
    }

    public double ViewFromSeconds
    {
        get => GetValue(ViewFromSecondsProperty);
        set => SetValue(ViewFromSecondsProperty, value);
    }

    public double ViewToSeconds
    {
        get => GetValue(ViewToSecondsProperty);
        set => SetValue(ViewToSecondsProperty, value);
    }

    public double PlayheadSeconds
    {
        get => GetValue(PlayheadSecondsProperty);
        set => SetValue(PlayheadSecondsProperty, value);
    }

    public double TrackRightInset
    {
        get => GetValue(TrackRightInsetProperty);
        set => SetValue(TrackRightInsetProperty, value);
    }

    public double TopOffset
    {
        get => GetValue(TopOffsetProperty);
        set => SetValue(TopOffsetProperty, value);
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        ActualThemeVariantChanged += OnThemeChanged;
        _cachedTheme = null;
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        ActualThemeVariantChanged -= OnThemeChanged;
        base.OnDetachedFromVisualTree(e);
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);
        double trackX = TimelineGanttCanvas.ProcessLabelColumnWidth + 10.0;
        double trackW = Bounds.Width - trackX - Math.Max(4.0, TrackRightInset);
        if (trackW < 20.0 || Bounds.Height <= TopOffset + 2.0)
        {
            return;
        }

        double viewFrom = ViewFromSeconds;
        double viewTo = ViewToSeconds;
        double span = viewTo - viewFrom;
        if (span <= 0.01)
        {
            return;
        }

        double playhead = PlayheadSeconds;
        if (playhead < viewFrom - 0.001 || playhead > viewTo + 0.001)
        {
            return;
        }

        EnsureThemeCache();

        double frac = Math.Clamp((playhead - viewFrom) / span, 0.0, 1.0);
        double x = Math.Floor(trackX + (frac * trackW)) + 0.5;
        context.DrawLine(_needlePen!, new Point(x, TopOffset), new Point(x, Bounds.Height));
    }

    private void OnThemeChanged(object? sender, EventArgs e)
    {
        _cachedTheme = null;
        InvalidateVisual();
    }

    private void EnsureThemeCache()
    {
        if (_cachedTheme == ActualThemeVariant)
        {
            return;
        }

        _cachedTheme = ActualThemeVariant;
        Color danger = this.TryFindResource("DangerBrush", ActualThemeVariant, out object? res)
            && res is ISolidColorBrush sb
                ? sb.Color
                : Color.Parse("#DC2626");
        _needlePen = new Pen(new SolidColorBrush(danger), 1.5);
    }
}
