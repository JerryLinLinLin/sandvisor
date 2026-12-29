using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Styling;
using Sandvisor.Core.Detection;

namespace Sandvisor.App.Controls;

public sealed record InspectorModelPoint(
    int SliceIndex,
    double ActiveElapsedSec,
    JuliusEstimateDto Estimate,
    double? SafetyDelta,
    bool IsPartial,
    bool? InsufficientEvidence,
    double? PuaProbability);

/// <summary>
/// A separate point for each saved Julius answer. Selection, evidence quality and
/// coverage are independent of the interactive host score and its verdict bands.
/// </summary>
public sealed class ModelTimelineCanvas : Control
{
    public static readonly StyledProperty<IReadOnlyList<InspectorModelPoint>?> ModelPointsProperty =
        AvaloniaProperty.Register<ModelTimelineCanvas, IReadOnlyList<InspectorModelPoint>?>(nameof(ModelPoints));

    public static readonly StyledProperty<double> DurationSecondsProperty =
        AvaloniaProperty.Register<ModelTimelineCanvas, double>(nameof(DurationSeconds), 60.0);

    public static readonly StyledProperty<int> SelectedIndexProperty =
        AvaloniaProperty.Register<ModelTimelineCanvas, int>(
            nameof(SelectedIndex),
            defaultValue: 0,
            defaultBindingMode: Avalonia.Data.BindingMode.TwoWay);

    public static readonly StyledProperty<IReadOnlyList<InspectorCoverageGap>?> CoverageGapsProperty =
        AvaloniaProperty.Register<ModelTimelineCanvas, IReadOnlyList<InspectorCoverageGap>?>(nameof(CoverageGaps));

    private static readonly int[] s_modelTicks = [100, 50, 0];
    private static readonly double[] s_xTickFracs = [0.0, 0.25, 0.50, 0.75, 1.0];
    private static readonly DashStyle s_dashedGridStyle = new([3.0, 3.0], 0.0);
    private static readonly DashStyle s_selectedGuideStyle = new([2.0, 2.0], 0.0);
    private static readonly Cursor s_handCursor = new(StandardCursorType.Hand);

    private int _hoveredIndex = -1;
    private double? _hoverX;
    private ThemeVariant? _cachedTheme;
    private double _cachedScaling;
    private string? _cachedCulture;
    private TopLevel? _topLevel;

    private IBrush? _mutedBrush;
    private IBrush? _dotFillBrush;
    private IBrush? _gapFillBrush;
    private Pen? _solidGridPen;
    private Pen? _dashedGridPen;
    private Pen? _gapHatchPen;
    private Pen? _gapBorderPen;
    private Pen? _modelPen;
    private Pen? _unknownPen;
    private Pen? _selectedGuidePen;
    private Pen? _hoverGuidePen;
    private Pen? _warnDotPen;
    private Typeface _monoNormal;

    static ModelTimelineCanvas()
    {
        AffectsRender<ModelTimelineCanvas>(
            ModelPointsProperty,
            DurationSecondsProperty,
            SelectedIndexProperty,
            CoverageGapsProperty);
    }

    public IReadOnlyList<InspectorModelPoint>? ModelPoints
    {
        get => GetValue(ModelPointsProperty);
        set => SetValue(ModelPointsProperty, value);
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
        if (change.Property == ModelPointsProperty || change.Property == CoverageGapsProperty)
        {
            _hoverX = null;
            _hoveredIndex = -1;
            ToolTip.SetTip(this, null);
        }
    }

    protected override Size MeasureOverride(Size availableSize) =>
        new(double.IsInfinity(availableSize.Width) ? 520.0 : availableSize.Width, 126.0);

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
            SetCurrentValue(SelectedIndexProperty, hit);
            e.Handled = true;
        }
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);
        if (ModelPoints is not { Count: > 0 } model || Bounds.Width < 80.0 || Bounds.Height < 80.0)
        {
            return;
        }

        EnsureRenderCache();

        (double padL, double padR, double padT, double padB, double plotW, double plotH) = GetPlotBox();

        foreach (int v in s_modelTicks)
        {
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
        int tickStep = plotW < 280 ? 2 : 1;
        for (int i = 0; i < s_xTickFracs.Length; i += tickStep)
        {
            double sec = Math.Round(s_xTickFracs[i] * effectiveDuration);
            double x = XOf(sec, padL, plotW);
            string lbl = FormatElapsedMmSs(sec);
            var xt = new FormattedText(lbl, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, _monoNormal, 11.5, _mutedBrush!);
            double labelX = Math.Clamp(x - (xt.Width / 2.0), padL, Math.Max(padL, Bounds.Width - padR - xt.Width));
            context.DrawText(xt, new Point(labelX, Bounds.Height - padB + 8.0));
        }

        // Selected point vertical guide
        int selIdx = Math.Clamp(SelectedIndex, 0, model.Count - 1);
        double selX = XOf(model[selIdx].ActiveElapsedSec, padL, plotW);
        context.DrawLine(_selectedGuidePen!, new Point(selX, padT - 3.0), new Point(selX, padT + plotH));

        if (_hoverX is double hxVal)
        {
            context.DrawLine(_hoverGuidePen!, new Point(hxVal, padT), new Point(hxVal, padT + plotH));
        }

        // Each point represents one answer. A signed comparison does not imply
        // a score at any time between the two observations.
        for (int i = 0; i < model.Count; i++)
        {
            InspectorModelPoint sample = model[i];
            double x = XOf(sample.ActiveElapsedSec, padL, plotW);
            double y = YOf(sample.Estimate.Safety, padT, plotH);
            Pen pen = sample.InsufficientEvidence switch
            {
                true => _warnDotPen!,
                false => _modelPen!,
                null => _unknownPen!,
            };
            IBrush? fill = i == selIdx ? pen.Brush : _dotFillBrush;
            double radius = i == selIdx || i == _hoveredIndex ? 4.5 : 3;
            if (sample.IsPartial)
            {
                context.DrawRectangle(fill, pen, new Rect(x - radius, y - radius, radius * 2, radius * 2));
            }
            else
            {
                context.DrawEllipse(fill, pen, new Point(x, y), radius, radius);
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
        if (ModelPoints is not { Count: > 0 } model)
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
        int hi = model.Count - 1;
        while (lo < hi)
        {
            int mid = lo + ((hi - lo) >> 1);
            if (model[mid].ActiveElapsedSec < targetSec)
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
        int endCheck = Math.Min(model.Count - 1, lo + 1);
        for (int i = startCheck; i <= endCheck; i++)
        {
            double x = XOf(model[i].ActiveElapsedSec, padL, plotW);
            double dist = Math.Abs(pos.X - x);
            if (dist < bestDist)
            {
                bestDist = dist;
                best = i;
            }
        }

        return best;
    }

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

        _mutedBrush = ResolveBrush("InkMutedBrush", Color.Parse("#8590A2"));
        _dotFillBrush = new SolidColorBrush(mainBgColor);

        _gapFillBrush = new SolidColorBrush(Color.FromArgb(26, warnColor.R, warnColor.G, warnColor.B));

        _solidGridPen = new Pen(new SolidColorBrush(lineColor), 1.0);
        _dashedGridPen = new Pen(new SolidColorBrush(lineColor), 1.0, s_dashedGridStyle);
        _gapHatchPen = new Pen(new SolidColorBrush(Color.FromArgb(95, warnColor.R, warnColor.G, warnColor.B)), 1.0);
        _gapBorderPen = new Pen(new SolidColorBrush(Color.FromArgb(140, warnColor.R, warnColor.G, warnColor.B)), 1.0, s_dashedGridStyle);
        _unknownPen = new Pen(_mutedBrush, 1.75);
        _modelPen = new Pen(new SolidColorBrush(accentColor), 1.75);
        _selectedGuidePen = new Pen(new SolidColorBrush(Color.FromArgb(145, accentColor.R, accentColor.G, accentColor.B)), 1.0, s_selectedGuideStyle);
        _hoverGuidePen = new Pen(new SolidColorBrush(Color.FromArgb(80, lineColor.R, lineColor.G, lineColor.B)), 1.0);

        _warnDotPen = new Pen(new SolidColorBrush(warnColor), 2.0);

        FontFamily monoFont = ResolveFontFamily("MonoFontFamily", "Cascadia Mono, Consolas");
        _monoNormal = new Typeface(monoFont, FontStyle.Normal, FontWeight.Normal);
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
