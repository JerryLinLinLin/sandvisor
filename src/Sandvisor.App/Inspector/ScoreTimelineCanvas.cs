using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Styling;

namespace Sandvisor.App.Controls;

public sealed record InspectorScorePoint(
    int SliceIndex,
    double ActiveElapsedSec,
    DateTimeOffset EndUtc,
    int SafetyScore,
    int SafetyDelta,
    bool IsPartial,
    string? GapReason,
    string Source);

public sealed record InspectorCoverageGap(
    double StartSeconds,
    double EndSeconds,
    string Tooltip);

/// <summary>
/// Interactive non-monotonic safety score step-line canvas on real active execution elapsed time.
/// Uses O(log N) binary-search hit-testing, hatched amber coverage-gap regions, and pre-alpha'd
/// brushes/pens (zero PushOpacity SaveLayer calls).
/// </summary>
public sealed class ScoreTimelineCanvas : Control
{
    public static readonly StyledProperty<IReadOnlyList<InspectorScorePoint>?> PointsProperty =
        AvaloniaProperty.Register<ScoreTimelineCanvas, IReadOnlyList<InspectorScorePoint>?>(nameof(Points));

    public static readonly StyledProperty<double> DurationSecondsProperty =
        AvaloniaProperty.Register<ScoreTimelineCanvas, double>(nameof(DurationSeconds), 60.0);

    public static readonly StyledProperty<int> SelectedIndexProperty =
        AvaloniaProperty.Register<ScoreTimelineCanvas, int>(
            nameof(SelectedIndex),
            defaultValue: 0,
            defaultBindingMode: Avalonia.Data.BindingMode.TwoWay);

    public static readonly StyledProperty<IReadOnlyList<InspectorCoverageGap>?> CoverageGapsProperty =
        AvaloniaProperty.Register<ScoreTimelineCanvas, IReadOnlyList<InspectorCoverageGap>?>(nameof(CoverageGaps));

    private static readonly int[] s_yTicks = [100, 75, 40, 0];
    private static readonly double[] s_xTickFracs = [0.0, 0.25, 0.50, 0.75, 1.0];
    private static readonly DashStyle s_dashedGridStyle = new([3.0, 3.0], 0.0);
    private static readonly DashStyle s_selectedGuideStyle = new([2.0, 2.0], 0.0);
    private static readonly Cursor s_handCursor = new(StandardCursorType.Hand);

    public event Action<int>? PointSelected;

    private int _hoveredIndex = -1;
    private double? _hoverX;
    private ThemeVariant? _cachedTheme;
    private double _cachedScaling;
    private string? _cachedCulture;
    private TopLevel? _topLevel;

    private IBrush? _mutedBrush;
    private IBrush? _dotFillBrush;
    private IBrush? _goodFillBrush;
    private IBrush? _warnFillBrush;
    private IBrush? _dangerFillBrush;
    private IBrush? _goodHaloBrush;
    private IBrush? _warnHaloBrush;
    private IBrush? _dangerHaloBrush;
    private IBrush? _goodTextBrush;
    private IBrush? _warnTextBrush;
    private IBrush? _dangerTextBrush;
    private IBrush? _gapFillBrush;
    private Pen? _solidGridPen;
    private Pen? _dashedGridPen;
    private Pen? _gapHatchPen;
    private Pen? _gapBorderPen;
    private Pen? _selectedGuidePen;
    private Pen? _hoverGuidePen;
    private Pen? _goodLinePen;
    private Pen? _warnLinePen;
    private Pen? _dangerLinePen;
    private Pen? _goodDotPen;
    private Pen? _warnDotPen;
    private Pen? _dangerDotPen;
    private Typeface _monoNormal;
    private Typeface _monoSemi;

    static ScoreTimelineCanvas()
    {
        AffectsRender<ScoreTimelineCanvas>(
            PointsProperty,
            DurationSecondsProperty,
            SelectedIndexProperty,
            CoverageGapsProperty);
    }

    public IReadOnlyList<InspectorScorePoint>? Points
    {
        get => GetValue(PointsProperty);
        set => SetValue(PointsProperty, value);
    }

    public double DurationSeconds
    {
        get => GetValue(DurationSecondsProperty);
        set => SetValue(DurationSecondsProperty, value);
    }

    public int SelectedIndex
    {
        get => GetValue(SelectedIndexProperty);
        set => SetValue(SelectedIndexProperty, value);
    }

    public IReadOnlyList<InspectorCoverageGap>? CoverageGaps
    {
        get => GetValue(CoverageGapsProperty);
        set => SetValue(CoverageGapsProperty, value);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == PointsProperty || change.Property == CoverageGapsProperty)
        {
            _hoveredIndex = -1;
            ToolTip.SetTip(this, null);
        }
    }

    protected override Size MeasureOverride(Size availableSize) =>
        new(double.IsInfinity(availableSize.Width) ? 520.0 : availableSize.Width, 198.0);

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
        Point pos = e.GetPosition(this);
        (double padL, _, double padT, _, double plotW, double plotH) = GetPlotBox();
        _hoverX = pos.X >= padL && pos.X <= padL + plotW && pos.Y >= padT && pos.Y <= padT + plotH
            ? pos.X
            : null;

        int hit = HitTestPointBinarySearch(pos);
        if (hit != _hoveredIndex)
        {
            _hoveredIndex = hit;
            Cursor = hit >= 0 ? s_handCursor : Cursor.Default;
        }

        string? tip = null;
        IReadOnlyList<InspectorCoverageGap>? gaps = CoverageGaps;
        if (gaps is { Count: > 0 } && pos.Y >= padT && pos.Y <= padT + plotH)
        {
            for (int i = 0; i < gaps.Count; i++)
            {
                double gx0 = XOf(gaps[i].StartSeconds, padL, plotW);
                double gx1 = Math.Max(gx0 + 10.0, XOf(gaps[i].EndSeconds, padL, plotW));
                if (pos.X >= gx0 && pos.X <= gx1)
                {
                    tip = gaps[i].Tooltip;
                    break;
                }
            }
        }

        ToolTip.SetTip(this, tip);
        InvalidateVisual();
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        _hoverX = null;
        _hoveredIndex = -1;
        Cursor = Cursor.Default;
        ToolTip.SetTip(this, null);
        InvalidateVisual();
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        int hit = HitTestPointBinarySearch(e.GetPosition(this));
        if (hit >= 0)
        {
            SelectedIndex = hit;
            PointSelected?.Invoke(hit);
            InvalidateVisual();
            e.Handled = true;
        }
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);
        IReadOnlyList<InspectorScorePoint>? pts = Points;
        if (pts is null || pts.Count == 0 || Bounds.Width < 80.0 || Bounds.Height < 80.0)
        {
            return;
        }

        EnsureRenderCache();

        (double padL, double padR, double padT, double padB, double plotW, double plotH) = GetPlotBox();

        // Horizontal grid & Y labels (100, 75, 40, 0)
        for (int i = 0; i < s_yTicks.Length; i++)
        {
            int v = s_yTicks[i];
            double y = YOf(v, padT, plotH);
            bool isMid = v is not 0 and not 100;
            context.DrawLine(
                isMid ? _dashedGridPen! : _solidGridPen!,
                new Point(padL, y),
                new Point(Bounds.Width - padR, y));
            var yt = new FormattedText(
                v.ToString(CultureInfo.InvariantCulture),
                CultureInfo.CurrentCulture,
                FlowDirection.LeftToRight,
                _monoNormal,
                11.5,
                _mutedBrush!);
            context.DrawText(yt, new Point(padL - yt.Width - 7.0, y - (yt.Height / 2.0)));
        }

        // Hatched amber coverage-gap regions
        IReadOnlyList<InspectorCoverageGap>? gaps = CoverageGaps;
        if (gaps is { Count: > 0 })
        {
            for (int g = 0; g < gaps.Count; g++)
            {
                double gx0 = XOf(gaps[g].StartSeconds, padL, plotW);
                double gx1 = Math.Max(gx0 + 10.0, XOf(gaps[g].EndSeconds, padL, plotW));
                var gapRect = new Rect(gx0, padT, gx1 - gx0, plotH);
                context.DrawRectangle(_gapFillBrush!, null, gapRect);

                using (context.PushClip(gapRect))
                {
                    for (double hx = gx0 - plotH; hx < gx1 + plotH; hx += 8.0)
                    {
                        context.DrawLine(_gapHatchPen!, new Point(hx, padT + plotH), new Point(hx + plotH, padT));
                    }
                }

                context.DrawLine(_gapBorderPen!, new Point(gx0, padT), new Point(gx0, padT + plotH));
                context.DrawLine(_gapBorderPen!, new Point(gx1, padT), new Point(gx1, padT + plotH));
            }
        }

        // Real-time X ticks (00:00 .. duration)
        double effectiveDuration = Math.Max(1.0, DurationSeconds);
        for (int i = 0; i < s_xTickFracs.Length; i++)
        {
            double sec = Math.Round(s_xTickFracs[i] * effectiveDuration);
            double x = XOf(sec, padL, plotW);
            string lbl = FormatElapsedMmSs(sec);
            var xt = new FormattedText(lbl, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, _monoNormal, 11.5, _mutedBrush!);
            double labelX = Math.Clamp(x - (xt.Width / 2.0), padL, Math.Max(padL, Bounds.Width - padR - xt.Width));
            context.DrawText(xt, new Point(labelX, Bounds.Height - padB + 8.0));
        }

        // Selected point vertical guide
        int selIdx = Math.Clamp(SelectedIndex, 0, pts.Count - 1);
        double selX = XOf(pts[selIdx].ActiveElapsedSec, padL, plotW);
        context.DrawLine(_selectedGuidePen!, new Point(selX, padT - 3.0), new Point(selX, padT + plotH));

        if (_hoverX is double hxVal)
        {
            context.DrawLine(_hoverGuidePen!, new Point(hxVal, padT), new Point(hxVal, padT + plotH));
        }

        // Multi-band step-line spans + subtle area fills
        double curVal = 100.0;
        int curBand = 2; // 2=good, 1=warn, 0=danger
        double prevX = XOf(0.0, padL, plotW);
        double baseY = YOf(0.0, padT, plotH);

        for (int i = 0; i < pts.Count; i++)
        {
            InspectorScorePoint p = pts[i];
            double nextX = XOf(p.ActiveElapsedSec, padL, plotW);
            double nextVal = Math.Clamp(p.SafetyScore, 0, 100);
            double curY = YOf(curVal, padT, plotH);
            double nextY = YOf(nextVal, padT, plotH);
            int nextBand = GetBand(p.SafetyScore);

            if (nextX > prevX)
            {
                if (baseY > curY)
                {
                    context.DrawRectangle(GetFillBrush(curBand), null, new Rect(prevX, curY, nextX - prevX, baseY - curY));
                }

                context.DrawLine(GetLinePen(curBand), new Point(prevX, curY), new Point(nextX, curY));
            }

            if (Math.Abs(nextY - curY) > 0.25)
            {
                context.DrawLine(GetLinePen(nextBand), new Point(nextX, curY), new Point(nextX, nextY));
            }

            prevX = nextX;
            curVal = nextVal;
            curBand = nextBand;
        }

        double endX = XOf(effectiveDuration, padL, plotW);
        double endY = YOf(curVal, padT, plotH);
        if (endX > prevX)
        {
            if (baseY > endY)
            {
                context.DrawRectangle(GetFillBrush(curBand), null, new Rect(prevX, endY, endX - prevX, baseY - endY));
            }

            context.DrawLine(GetLinePen(curBand), new Point(prevX, endY), new Point(endX, endY));
        }

        // Draw interactive points + delta badges (decimate dense series markers cleanly while always drawing selected/hovered/changed)
        double lastMarkerX = double.NegativeInfinity;
        for (int i = 0; i < pts.Count; i++)
        {
            InspectorScorePoint p = pts[i];
            double x = XOf(p.ActiveElapsedSec, padL, plotW);
            bool isSelected = i == selIdx;
            bool isHovered = i == _hoveredIndex;
            bool isSignificant = p.SafetyDelta != 0 || i == 0 || i == pts.Count - 1;
            if (!isSelected && !isHovered && !isSignificant && (x - lastMarkerX) < 18.0)
            {
                continue;
            }

            lastMarkerX = x;
            double y = YOf(p.SafetyScore, padT, plotH);
            int band = GetBand(p.SafetyScore);

            if (isSelected || isHovered)
            {
                context.DrawEllipse(GetHaloBrush(band), null, new Point(x, y), 9.5, 9.5);
            }

            double dotR = isSelected ? 5.2 : 4.0;
            context.DrawEllipse(_dotFillBrush!, GetDotPen(band), new Point(x, y), dotR, dotR);

            if (p.SafetyDelta != 0 || isSelected || isHovered)
            {
                string deltaStr = p.SafetyDelta > 0
                    ? $"+{p.SafetyDelta}"
                    : p.SafetyDelta.ToString(CultureInfo.InvariantCulture);
                var dt = new FormattedText(
                    deltaStr,
                    CultureInfo.CurrentCulture,
                    FlowDirection.LeftToRight,
                    isSelected ? _monoSemi : _monoNormal,
                    11.0,
                    GetTextBrush(band));
                double labelX = Math.Clamp(x + 7.0, padL, Math.Max(padL, Bounds.Width - padR - dt.Width));
                double labelY = Math.Max(padT - 14.0, y - dt.Height - 5.0);
                context.DrawText(dt, new Point(labelX, labelY));
            }
        }
    }

    private (double PadL, double PadR, double PadT, double PadB, double PlotW, double PlotH) GetPlotBox()
    {
        const double PadL = 36.0;
        const double PadR = 24.0;
        const double PadT = 18.0;
        const double PadB = 28.0;
        double plotW = Math.Max(40.0, Bounds.Width - PadL - PadR);
        double plotH = Math.Max(40.0, Bounds.Height - PadT - PadB);
        return (PadL, PadR, PadT, PadB, plotW, plotH);
    }

    private double XOf(double sec, double padL, double plotW)
    {
        double dur = Math.Max(1.0, DurationSeconds);
        return padL + (Math.Clamp(sec, 0.0, dur) / dur * plotW);
    }

    private static double YOf(double score, double padT, double plotH) =>
        padT + ((100.0 - Math.Clamp(score, 0.0, 100.0)) / 100.0 * plotH);

    /// <summary>
    /// O(log N) binary-search hit-test across time-ordered score points.
    /// </summary>
    private int HitTestPointBinarySearch(Point pos)
    {
        IReadOnlyList<InspectorScorePoint>? pts = Points;
        if (pts is null || pts.Count == 0)
        {
            return -1;
        }

        (double padL, _, double padT, _, double plotW, double plotH) = GetPlotBox();
        if (pos.Y < padT - 12.0 || pos.Y > padT + plotH + 12.0)
        {
            return -1;
        }

        double dur = Math.Max(1.0, DurationSeconds);
        double targetSec = Math.Clamp((pos.X - padL) / plotW, 0.0, 1.0) * dur;

        int lo = 0;
        int hi = pts.Count - 1;
        while (lo < hi)
        {
            int mid = lo + ((hi - lo) >> 1);
            if (pts[mid].ActiveElapsedSec < targetSec)
            {
                lo = mid + 1;
            }
            else
            {
                hi = mid;
            }
        }

        int best = -1;
        double bestDist = 28.0;
        int startCheck = Math.Max(0, lo - 1);
        int endCheck = Math.Min(pts.Count - 1, lo + 1);
        for (int i = startCheck; i <= endCheck; i++)
        {
            double x = XOf(pts[i].ActiveElapsedSec, padL, plotW);
            double dist = Math.Abs(pos.X - x);
            if (dist < bestDist)
            {
                bestDist = dist;
                best = i;
            }
        }

        return best;
    }

    private static int GetBand(int safetyScore) => safetyScore >= 75 ? 2 : (safetyScore >= 40 ? 1 : 0);

    private IBrush GetFillBrush(int band) => band switch
    {
        2 => _goodFillBrush!,
        1 => _warnFillBrush!,
        _ => _dangerFillBrush!,
    };

    private IBrush GetHaloBrush(int band) => band switch
    {
        2 => _goodHaloBrush!,
        1 => _warnHaloBrush!,
        _ => _dangerHaloBrush!,
    };

    private IBrush GetTextBrush(int band) => band switch
    {
        2 => _goodTextBrush!,
        1 => _warnTextBrush!,
        _ => _dangerTextBrush!,
    };

    private Pen GetLinePen(int band) => band switch
    {
        2 => _goodLinePen!,
        1 => _warnLinePen!,
        _ => _dangerLinePen!,
    };

    private Pen GetDotPen(int band) => band switch
    {
        2 => _goodDotPen!,
        1 => _warnDotPen!,
        _ => _dangerDotPen!,
    };

    private static string FormatElapsedMmSs(double totalSeconds)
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

        Color lineColor = ResolveColor("LineBrush", Color.Parse("#E5E8EE"));
        Color mainBgColor = ResolveColor("MainBgBrush", Colors.White);
        Color accentColor = ResolveColor("AccentTextBrush", Color.Parse("#0066CC"));
        Color warnColor = ResolveColor("DotWarnBrush", Color.Parse("#D97706"));
        Color dangerColor = ResolveColor("DangerBrush", Color.Parse("#DC2626"));
        Color goodColor = ResolveColor("DotOnBrush", Color.Parse("#16A34A"));

        _mutedBrush = ResolveBrush("InkMutedBrush", Color.Parse("#8590A2"));
        _dotFillBrush = new SolidColorBrush(mainBgColor);

        _goodFillBrush = new SolidColorBrush(Color.FromArgb(18, goodColor.R, goodColor.G, goodColor.B));
        _warnFillBrush = new SolidColorBrush(Color.FromArgb(18, warnColor.R, warnColor.G, warnColor.B));
        _dangerFillBrush = new SolidColorBrush(Color.FromArgb(18, dangerColor.R, dangerColor.G, dangerColor.B));

        _goodHaloBrush = new SolidColorBrush(Color.FromArgb(42, goodColor.R, goodColor.G, goodColor.B));
        _warnHaloBrush = new SolidColorBrush(Color.FromArgb(42, warnColor.R, warnColor.G, warnColor.B));
        _dangerHaloBrush = new SolidColorBrush(Color.FromArgb(42, dangerColor.R, dangerColor.G, dangerColor.B));

        _goodTextBrush = new SolidColorBrush(goodColor);
        _warnTextBrush = new SolidColorBrush(warnColor);
        _dangerTextBrush = new SolidColorBrush(dangerColor);

        _gapFillBrush = new SolidColorBrush(Color.FromArgb(26, warnColor.R, warnColor.G, warnColor.B));

        _solidGridPen = new Pen(new SolidColorBrush(lineColor), 1.0);
        _dashedGridPen = new Pen(new SolidColorBrush(lineColor), 1.0, s_dashedGridStyle);
        _gapHatchPen = new Pen(new SolidColorBrush(Color.FromArgb(95, warnColor.R, warnColor.G, warnColor.B)), 1.0);
        _gapBorderPen = new Pen(new SolidColorBrush(Color.FromArgb(140, warnColor.R, warnColor.G, warnColor.B)), 1.0, s_dashedGridStyle);
        _selectedGuidePen = new Pen(new SolidColorBrush(Color.FromArgb(145, accentColor.R, accentColor.G, accentColor.B)), 1.0, s_selectedGuideStyle);
        _hoverGuidePen = new Pen(new SolidColorBrush(Color.FromArgb(80, lineColor.R, lineColor.G, lineColor.B)), 1.0);

        _goodLinePen = new Pen(_goodTextBrush, 2.1, lineCap: PenLineCap.Round);
        _warnLinePen = new Pen(_warnTextBrush, 2.1, lineCap: PenLineCap.Round);
        _dangerLinePen = new Pen(_dangerTextBrush, 2.1, lineCap: PenLineCap.Round);

        _goodDotPen = new Pen(_goodTextBrush, 2.0);
        _warnDotPen = new Pen(_warnTextBrush, 2.0);
        _dangerDotPen = new Pen(_dangerTextBrush, 2.0);

        FontFamily monoFont = ResolveFontFamily("MonoFontFamily", "Cascadia Mono, Consolas");
        _monoNormal = new Typeface(monoFont, FontStyle.Normal, FontWeight.Normal);
        _monoSemi = new Typeface(monoFont, FontStyle.Normal, FontWeight.SemiBold);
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
