using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Styling;
using Sandvisor.App.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Controls;

/// <summary>
/// Top screen-width (&lt;= 256 buckets) density histogram strip + real-time axis ruler for the Timeline tab.
/// Performs O(1) bucket hit-testing, renders out-of-range From/To masks and coverage gaps without PushOpacity,
/// and pairs with virtualized <see cref="TimelineGanttRowControl"/> items inside a VirtualizingStackPanel ListBox.
/// </summary>
public sealed class TimelineGanttCanvas : Control
{
    public const double ProcessLabelColumnWidth = 172.0;

    public static readonly StyledProperty<IReadOnlyList<TimelineDensityBucketDto>?> BucketsProperty =
        AvaloniaProperty.Register<TimelineGanttCanvas, IReadOnlyList<TimelineDensityBucketDto>?>(nameof(Buckets));

    public static readonly StyledProperty<double> DurationSecondsProperty =
        AvaloniaProperty.Register<TimelineGanttCanvas, double>(nameof(DurationSeconds), 60.0);

    public static readonly StyledProperty<double> FromSecondsProperty =
        AvaloniaProperty.Register<TimelineGanttCanvas, double>(nameof(FromSeconds), 0.0);

    public static readonly StyledProperty<double> ToSecondsProperty =
        AvaloniaProperty.Register<TimelineGanttCanvas, double>(nameof(ToSeconds), 60.0);

    public static readonly StyledProperty<IReadOnlyList<InspectorCoverageGap>?> CoverageGapsProperty =
        AvaloniaProperty.Register<TimelineGanttCanvas, IReadOnlyList<InspectorCoverageGap>?>(nameof(CoverageGaps));

    private static readonly double[] s_ticks = [0.0, 0.25, 0.50, 0.75, 1.0];
    private static readonly Cursor s_handCursor = new(StandardCursorType.Hand);

    public event Action<TimelineDensityBucketDto>? BucketClicked;

    private int _hoveredBucketIndex = -1;
    private ThemeVariant? _cachedTheme;
    private double _cachedScaling;
    private string? _cachedCulture;
    private TopLevel? _topLevel;

    private IBrush? _subtleBgBrush;
    private IBrush? _maskBrush;
    private IBrush? _accentBarBrush;
    private IBrush? _accentHoverBrush;
    private IBrush? _warnBarBrush;
    private IBrush? _dangerBarBrush;
    private IBrush? _gapFillBrush;
    private IBrush? _inkSecondaryBrush;
    private IBrush? _mutedBrush;
    private Pen? _baselinePen;
    private Typeface _labelFace;
    private Typeface _monoFace;

    static TimelineGanttCanvas()
    {
        AffectsRender<TimelineGanttCanvas>(
            BucketsProperty,
            DurationSecondsProperty,
            FromSecondsProperty,
            ToSecondsProperty,
            CoverageGapsProperty);
    }

    public IReadOnlyList<TimelineDensityBucketDto>? Buckets
    {
        get => GetValue(BucketsProperty);
        set => SetValue(BucketsProperty, value);
    }

    public double DurationSeconds
    {
        get => GetValue(DurationSecondsProperty);
        set => SetValue(DurationSecondsProperty, value);
    }

    public double FromSeconds
    {
        get => GetValue(FromSecondsProperty);
        set => SetValue(FromSecondsProperty, value);
    }

    public double ToSeconds
    {
        get => GetValue(ToSecondsProperty);
        set => SetValue(ToSecondsProperty, value);
    }

    public IReadOnlyList<InspectorCoverageGap>? CoverageGaps
    {
        get => GetValue(CoverageGapsProperty);
        set => SetValue(CoverageGapsProperty, value);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == BucketsProperty)
        {
            _hoveredBucketIndex = -1;
            ToolTip.SetTip(this, null);
        }
    }

    protected override Size MeasureOverride(Size availableSize) =>
        new(double.IsInfinity(availableSize.Width) ? 640.0 : availableSize.Width, 62.0);

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        ActualThemeVariantChanged += OnCacheInvalidated;
        _topLevel = TopLevel.GetTopLevel(this);
        if (_topLevel is not null)
        {
            _topLevel.ScalingChanged += OnCacheInvalidated;
        }

        _cachedTheme = null;
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        ActualThemeVariantChanged -= OnCacheInvalidated;
        if (_topLevel is not null)
        {
            _topLevel.ScalingChanged -= OnCacheInvalidated;
            _topLevel = null;
        }

        base.OnDetachedFromVisualTree(e);
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        int idx = HitTestBucketO1(e.GetPosition(this));
        if (idx != _hoveredBucketIndex)
        {
            _hoveredBucketIndex = idx;
            Cursor = idx >= 0 ? s_handCursor : Cursor.Default;
            if (idx >= 0 && Buckets is { } buckets && idx < buckets.Count)
            {
                TimelineDensityBucketDto b = buckets[idx];
                string tip = string.Create(
                    CultureInfo.InvariantCulture,
                    $"{b.StartUtc.ToLocalTime():HH:mm:ss}–{b.EndUtc.ToLocalTime():HH:mm:ss} ({Loc.FormatApp("Inspector.TimelineEventCountFormat", b.TotalCount)})");
                ToolTip.SetTip(this, tip);
            }
            else
            {
                ToolTip.SetTip(this, null);
            }

            InvalidateVisual();
        }
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        if (_hoveredBucketIndex != -1)
        {
            _hoveredBucketIndex = -1;
            Cursor = Cursor.Default;
            ToolTip.SetTip(this, null);
            InvalidateVisual();
        }
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        int idx = HitTestBucketO1(e.GetPosition(this));
        if (idx >= 0 && Buckets is { } buckets && idx < buckets.Count)
        {
            BucketClicked?.Invoke(buckets[idx]);
            e.Handled = true;
        }
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);
        if (Bounds.Width < ProcessLabelColumnWidth + 60.0 || Bounds.Height < 30.0)
        {
            return;
        }

        EnsureRenderCache();

        double dur = Math.Max(1.0, DurationSeconds);
        double trackX = ProcessLabelColumnWidth + 10.0;
        double trackW = Math.Max(20.0, Bounds.Width - trackX - 10.0);
        const double RulerY = 2.0;
        const double StripTop = 22.0;
        double stripH = Math.Max(16.0, Bounds.Height - StripTop - 4.0);

        double XOf(double sec) => trackX + (Math.Clamp(sec, 0.0, dur) / dur * trackW);

        // Process column header label
        var hdrTitle = new FormattedText(
            Loc.Instance.InspectorColProcessName,
            CultureInfo.CurrentCulture,
            FlowDirection.LeftToRight,
            _labelFace,
            12.0,
            _inkSecondaryBrush!);
        context.DrawText(hdrTitle, new Point(6.0, RulerY));

        // Time ruler ticks
        for (int i = 0; i < s_ticks.Length; i++)
        {
            double f = s_ticks[i];
            double sec = Math.Round(f * dur);
            double x = XOf(sec);
            string lbl = FormatMmSs(sec);
            var tt = new FormattedText(lbl, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, _monoFace, 11.0, _mutedBrush!);
            double tx = i == 0 ? x : (i == s_ticks.Length - 1 ? x - tt.Width : x - (tt.Width / 2.0));
            context.DrawText(tt, new Point(Math.Clamp(tx, trackX, Math.Max(trackX, Bounds.Width - 10.0 - tt.Width)), RulerY));
        }

        // Histogram background well
        var stripRect = new Rect(trackX, StripTop, trackW, stripH);
        context.DrawRectangle(_subtleBgBrush!, null, new RoundedRect(stripRect, 4.0));

        // Coverage gaps
        IReadOnlyList<InspectorCoverageGap>? gaps = CoverageGaps;
        if (gaps is { Count: > 0 })
        {
            for (int g = 0; g < gaps.Count; g++)
            {
                double gx0 = XOf(gaps[g].StartSeconds);
                double gx1 = Math.Max(gx0 + 6.0, XOf(gaps[g].EndSeconds));
                context.DrawRectangle(_gapFillBrush!, null, new Rect(gx0, StripTop, gx1 - gx0, stripH));
            }
        }

        // Density bars (capped <= 256 buckets)
        IReadOnlyList<TimelineDensityBucketDto>? buckets = Buckets;
        if (buckets is { Count: > 0 })
        {
            int count = Math.Min(buckets.Count, 256);
            int maxCount = 1;
            for (int i = 0; i < count; i++)
            {
                if (buckets[i].TotalCount > maxCount)
                {
                    maxCount = buckets[i].TotalCount;
                }
            }

            double slotW = trackW / count;
            double barW = Math.Max(1.5, slotW - 1.0);
            for (int i = 0; i < count; i++)
            {
                TimelineDensityBucketDto b = buckets[i];
                if (b.TotalCount <= 0)
                {
                    continue;
                }

                double normH = Math.Sqrt((double)b.TotalCount / maxCount);
                double barH = Math.Max(3.0, normH * (stripH - 4.0));
                double bx = trackX + (i * slotW);
                double by = StripTop + stripH - barH - 1.0;

                IBrush brush = b.MaxSeverity >= TelemetrySignalSeverity.Critical
                    ? _dangerBarBrush!
                    : b.MaxSeverity >= TelemetrySignalSeverity.Medium
                        ? _warnBarBrush!
                        : (i == _hoveredBucketIndex ? _accentHoverBrush! : _accentBarBrush!);

                context.DrawRectangle(brush, null, new RoundedRect(new Rect(bx, by, barW, barH), 1.5));
            }
        }

        // Out-of-range masks synced to From/To sliders
        if (FromSeconds > 0.1)
        {
            double fx = XOf(FromSeconds);
            context.DrawRectangle(_maskBrush!, null, new Rect(trackX, StripTop, Math.Max(0.0, fx - trackX), stripH));
        }

        if (ToSeconds < dur - 0.1)
        {
            double tx = XOf(ToSeconds);
            context.DrawRectangle(_maskBrush!, null, new Rect(tx, StripTop, Math.Max(0.0, (trackX + trackW) - tx), stripH));
        }

        context.DrawLine(_baselinePen!, new Point(0.0, Bounds.Height - 0.5), new Point(Bounds.Width, Bounds.Height - 0.5));
    }

    /// <summary>
    /// Strict O(1) bucket index resolution directly from pointer X coordinate.
    /// </summary>
    private int HitTestBucketO1(Point pos)
    {
        IReadOnlyList<TimelineDensityBucketDto>? buckets = Buckets;
        if (buckets is null || buckets.Count == 0)
        {
            return -1;
        }

        double trackX = ProcessLabelColumnWidth + 10.0;
        double trackW = Bounds.Width - trackX - 10.0;
        if (trackW <= 0.0 || pos.X < trackX || pos.X > trackX + trackW || pos.Y < 20.0)
        {
            return -1;
        }

        int count = Math.Min(buckets.Count, 256);
        int idx = (int)(((pos.X - trackX) / trackW) * count);
        return idx >= 0 && idx < count ? idx : -1;
    }

    private static string FormatMmSs(double totalSeconds)
    {
        int total = Math.Max(0, (int)Math.Round(totalSeconds));
        return string.Create(CultureInfo.InvariantCulture, $"{total / 60:00}:{total % 60:00}");
    }

    private void OnCacheInvalidated(object? sender, EventArgs e)
    {
        _cachedTheme = null;
        InvalidateVisual();
    }

    private void EnsureRenderCache()
    {
        double scaling = _topLevel?.RenderScaling ?? 1.0;
        string culture = CultureInfo.CurrentUICulture.Name;
        if (_cachedTheme == ActualThemeVariant
            && Math.Abs(_cachedScaling - scaling) < 0.001
            && string.Equals(_cachedCulture, culture, StringComparison.Ordinal))
        {
            return;
        }

        _cachedTheme = ActualThemeVariant;
        _cachedScaling = scaling;
        _cachedCulture = culture;

        Color subtleBg = ResolveColor("SubtleBgBrush", Color.Parse("#F6F7FA"));
        Color railBg = ResolveColor("RailBgBrush", Color.Parse("#F3F5F8"));
        Color lineColor = ResolveColor("LineBrush", Color.Parse("#E5E8EE"));
        Color accentColor = ResolveColor("AccentTextBrush", Color.Parse("#0066CC"));
        Color warnColor = ResolveColor("DotWarnBrush", Color.Parse("#D97706"));
        Color dangerColor = ResolveColor("DangerBrush", Color.Parse("#DC2626"));

        _subtleBgBrush = new SolidColorBrush(subtleBg);
        _maskBrush = new SolidColorBrush(Color.FromArgb(165, railBg.R, railBg.G, railBg.B));
        _accentBarBrush = new SolidColorBrush(Color.FromArgb(168, accentColor.R, accentColor.G, accentColor.B));
        _accentHoverBrush = new SolidColorBrush(accentColor);
        _warnBarBrush = new SolidColorBrush(warnColor);
        _dangerBarBrush = new SolidColorBrush(dangerColor);
        _gapFillBrush = new SolidColorBrush(Color.FromArgb(40, warnColor.R, warnColor.G, warnColor.B));
        _inkSecondaryBrush = ResolveBrush("InkSecondaryBrush", Color.Parse("#525E70"));
        _mutedBrush = ResolveBrush("InkMutedBrush", Color.Parse("#8590A2"));
        _baselinePen = new Pen(new SolidColorBrush(lineColor), 1.0);

        FontFamily appFont = ResolveFontFamily("AppFontFamily", "Inter, Microsoft YaHei UI, Segoe UI");
        FontFamily monoFont = ResolveFontFamily("MonoFontFamily", "Cascadia Mono, Consolas");
        _labelFace = new Typeface(appFont, FontStyle.Normal, FontWeight.Medium);
        _monoFace = new Typeface(monoFont, FontStyle.Normal, FontWeight.Normal);
    }

    private IBrush ResolveBrush(string key, Color fallback) =>
        this.TryFindResource(key, ActualThemeVariant, out object? res) && res is IBrush b
            ? b
            : new SolidColorBrush(fallback);

    private Color ResolveColor(string key, Color fallback) =>
        ResolveBrush(key, fallback) is ISolidColorBrush sb ? sb.Color : fallback;

    private FontFamily ResolveFontFamily(string key, string fallback) =>
        this.TryFindResource(key, ActualThemeVariant, out object? res) && res is FontFamily ff
            ? ff
            : new FontFamily(fallback);
}
