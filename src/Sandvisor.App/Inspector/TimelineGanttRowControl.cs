using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Styling;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Controls;

/// <summary>
/// Lightweight per-row Gantt lifespan bar rendered inside a virtualized
/// <c>ListBox.VirtualizedFlatList</c> process row, mapped onto the zoomed <see cref="ViewFromSeconds"/>..
/// <see cref="ViewToSeconds"/> viewport in lockstep with the top ruler and playhead needle.
/// </summary>
public sealed class TimelineGanttRowControl : Control
{
    public static readonly StyledProperty<double> StartSecondsProperty =
        AvaloniaProperty.Register<TimelineGanttRowControl, double>(nameof(StartSeconds));

    public static readonly StyledProperty<double> EndSecondsProperty =
        AvaloniaProperty.Register<TimelineGanttRowControl, double>(nameof(EndSeconds));

    public static readonly StyledProperty<double> DurationSecondsProperty =
        AvaloniaProperty.Register<TimelineGanttRowControl, double>(nameof(DurationSeconds), 60.0);

    public static readonly StyledProperty<double> ViewFromSecondsProperty =
        AvaloniaProperty.Register<TimelineGanttRowControl, double>(nameof(ViewFromSeconds), 0.0);

    public static readonly StyledProperty<double> ViewToSecondsProperty =
        AvaloniaProperty.Register<TimelineGanttRowControl, double>(nameof(ViewToSeconds), 60.0);

    public static readonly StyledProperty<TelemetrySignalSeverity> MaxSeverityProperty =
        AvaloniaProperty.Register<TimelineGanttRowControl, TelemetrySignalSeverity>(nameof(MaxSeverity));

    public static readonly StyledProperty<bool> IsAliveProperty =
        AvaloniaProperty.Register<TimelineGanttRowControl, bool>(nameof(IsAlive));

    private ThemeVariant? _cachedTheme;
    private IBrush? _trackBrush;
    private IBrush? _accentFillBrush;
    private IBrush? _warnFillBrush;
    private IBrush? _dangerFillBrush;
    private Pen? _accentPen;
    private Pen? _warnPen;
    private Pen? _dangerPen;

    static TimelineGanttRowControl()
    {
        AffectsRender<TimelineGanttRowControl>(
            StartSecondsProperty,
            EndSecondsProperty,
            DurationSecondsProperty,
            ViewFromSecondsProperty,
            ViewToSecondsProperty,
            MaxSeverityProperty,
            IsAliveProperty);
    }

    public double StartSeconds { get => GetValue(StartSecondsProperty); set => SetValue(StartSecondsProperty, value); }

    public double EndSeconds { get => GetValue(EndSecondsProperty); set => SetValue(EndSecondsProperty, value); }

    public double DurationSeconds { get => GetValue(DurationSecondsProperty); set => SetValue(DurationSecondsProperty, value); }

    public double ViewFromSeconds { get => GetValue(ViewFromSecondsProperty); set => SetValue(ViewFromSecondsProperty, value); }

    public double ViewToSeconds { get => GetValue(ViewToSecondsProperty); set => SetValue(ViewToSecondsProperty, value); }

    public TelemetrySignalSeverity MaxSeverity { get => GetValue(MaxSeverityProperty); set => SetValue(MaxSeverityProperty, value); }

    public bool IsAlive { get => GetValue(IsAliveProperty); set => SetValue(IsAliveProperty, value); }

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
        double trackW = Bounds.Width;
        double trackH = Bounds.Height;
        if (trackW < 10.0 || trackH < 6.0)
        {
            return;
        }

        EnsureThemeCache();

        double dur = Math.Max(1.0, DurationSeconds);
        double viewFrom = Math.Clamp(ViewFromSeconds, 0.0, dur);
        double viewTo = ViewToSeconds > viewFrom + 0.05 ? Math.Clamp(ViewToSeconds, viewFrom + 0.25, dur) : dur;
        double viewSpan = Math.Max(0.25, viewTo - viewFrom);

        double XOf(double sec) => Math.Clamp((sec - viewFrom) / viewSpan, 0.0, 1.0) * trackW;

        var trackRect = new Rect(0.0, 4.0, trackW, Math.Max(4.0, trackH - 8.0));
        context.DrawRectangle(_trackBrush!, null, new RoundedRect(trackRect, 4.0));

        if (EndSeconds < viewFrom || StartSeconds > viewTo)
        {
            return;
        }

        double bx0 = XOf(Math.Max(StartSeconds, viewFrom));
        double bx1 = Math.Max(bx0 + 6.0, XOf(Math.Min(EndSeconds, viewTo)));
        bx1 = Math.Min(trackW, bx1);
        var barRect = new Rect(bx0, trackRect.Y + 2.0, Math.Max(4.0, bx1 - bx0), Math.Max(4.0, trackRect.Height - 4.0));

        IBrush fillBrush;
        Pen strokePen;
        if (MaxSeverity >= TelemetrySignalSeverity.Critical)
        {
            fillBrush = _dangerFillBrush!;
            strokePen = _dangerPen!;
        }
        else if (MaxSeverity >= TelemetrySignalSeverity.Medium)
        {
            fillBrush = _warnFillBrush!;
            strokePen = _warnPen!;
        }
        else
        {
            fillBrush = _accentFillBrush!;
            strokePen = _accentPen!;
        }

        context.DrawRectangle(fillBrush, strokePen, new RoundedRect(barRect, 3.5));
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
        Color subtleBg = ResolveColor("SubtleBgBrush", Color.Parse("#F6F7FA"));
        Color accentColor = ResolveColor("AccentTextBrush", Color.Parse("#0066CC"));
        Color warnColor = ResolveColor("DotWarnBrush", Color.Parse("#D97706"));
        Color dangerColor = ResolveColor("DangerBrush", Color.Parse("#DC2626"));

        _trackBrush = new SolidColorBrush(subtleBg);
        _accentFillBrush = new SolidColorBrush(Color.FromArgb(34, accentColor.R, accentColor.G, accentColor.B));
        _warnFillBrush = new SolidColorBrush(Color.FromArgb(38, warnColor.R, warnColor.G, warnColor.B));
        _dangerFillBrush = new SolidColorBrush(Color.FromArgb(40, dangerColor.R, dangerColor.G, dangerColor.B));
        _accentPen = new Pen(new SolidColorBrush(accentColor), 1.15);
        _warnPen = new Pen(new SolidColorBrush(warnColor), 1.15);
        _dangerPen = new Pen(new SolidColorBrush(dangerColor), 1.15);
    }

    private Color ResolveColor(string key, Color fallback) =>
        this.TryFindResource(key, ActualThemeVariant, out object? res) && res is ISolidColorBrush sb
            ? sb.Color
            : fallback;
}
