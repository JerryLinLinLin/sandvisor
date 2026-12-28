using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Styling;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Controls;

/// <summary>
/// Lightweight per-row Gantt lifespan bar rendered inside a virtualized
/// <c>ListBox.VirtualizedFlatList</c> process row (zero unbounded canvas height, zero O(N) hit-test, zero PushOpacity).
/// </summary>
public sealed class TimelineGanttRowControl : Control
{
    public static readonly StyledProperty<double> StartSecondsProperty =
        AvaloniaProperty.Register<TimelineGanttRowControl, double>(nameof(StartSeconds));

    public static readonly StyledProperty<double> EndSecondsProperty =
        AvaloniaProperty.Register<TimelineGanttRowControl, double>(nameof(EndSeconds));

    public static readonly StyledProperty<double> DurationSecondsProperty =
        AvaloniaProperty.Register<TimelineGanttRowControl, double>(nameof(DurationSeconds), 60.0);

    public static readonly StyledProperty<double> FromSecondsProperty =
        AvaloniaProperty.Register<TimelineGanttRowControl, double>(nameof(FromSeconds), 0.0);

    public static readonly StyledProperty<double> ToSecondsProperty =
        AvaloniaProperty.Register<TimelineGanttRowControl, double>(nameof(ToSeconds), 60.0);

    public static readonly StyledProperty<TelemetrySignalSeverity> MaxSeverityProperty =
        AvaloniaProperty.Register<TimelineGanttRowControl, TelemetrySignalSeverity>(nameof(MaxSeverity));

    public static readonly StyledProperty<bool> IsAliveProperty =
        AvaloniaProperty.Register<TimelineGanttRowControl, bool>(nameof(IsAlive));

    private ThemeVariant? _cachedTheme;
    private IBrush? _trackBrush;
    private IBrush? _maskBrush;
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
            FromSecondsProperty,
            ToSecondsProperty,
            MaxSeverityProperty,
            IsAliveProperty);
    }

    public double StartSeconds { get => GetValue(StartSecondsProperty); set => SetValue(StartSecondsProperty, value); }

    public double EndSeconds { get => GetValue(EndSecondsProperty); set => SetValue(EndSecondsProperty, value); }

    public double DurationSeconds { get => GetValue(DurationSecondsProperty); set => SetValue(DurationSecondsProperty, value); }

    public double FromSeconds { get => GetValue(FromSecondsProperty); set => SetValue(FromSecondsProperty, value); }

    public double ToSeconds { get => GetValue(ToSecondsProperty); set => SetValue(ToSecondsProperty, value); }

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
        double XOf(double sec) => Math.Clamp(sec, 0.0, dur) / dur * trackW;

        var trackRect = new Rect(0.0, 4.0, trackW, Math.Max(4.0, trackH - 8.0));
        context.DrawRectangle(_trackBrush!, null, new RoundedRect(trackRect, 4.0));

        double bx0 = XOf(StartSeconds);
        double bx1 = Math.Max(bx0 + 6.0, XOf(EndSeconds));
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

        if (FromSeconds > 0.1)
        {
            double fx = XOf(FromSeconds);
            context.DrawRectangle(_maskBrush!, null, new Rect(0.0, trackRect.Y, fx, trackRect.Height));
        }

        if (ToSeconds < dur - 0.1)
        {
            double tx = XOf(ToSeconds);
            context.DrawRectangle(_maskBrush!, null, new Rect(tx, trackRect.Y, trackW - tx, trackRect.Height));
        }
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
        Color railBg = ResolveColor("RailBgBrush", Color.Parse("#F3F5F8"));
        Color accentColor = ResolveColor("AccentTextBrush", Color.Parse("#0066CC"));
        Color warnColor = ResolveColor("DotWarnBrush", Color.Parse("#D97706"));
        Color dangerColor = ResolveColor("DangerBrush", Color.Parse("#DC2626"));

        _trackBrush = new SolidColorBrush(subtleBg);
        _maskBrush = new SolidColorBrush(Color.FromArgb(165, railBg.R, railBg.G, railBg.B));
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
