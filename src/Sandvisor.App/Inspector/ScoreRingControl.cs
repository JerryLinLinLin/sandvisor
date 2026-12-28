using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Styling;

namespace Sandvisor.App.Controls;

/// <summary>
/// Zero-SaveLayer Avalonia Skia ring gauge rendering non-monotonic 100 → 0 safety scores
/// with semantic green/amber/red bands, partial-coverage dashed track, and neutral empty state.
/// </summary>
public sealed class ScoreRingControl : Control
{
    public static readonly StyledProperty<int?> ScoreProperty =
        AvaloniaProperty.Register<ScoreRingControl, int?>(nameof(Score));

    public static readonly StyledProperty<string> VerdictProperty =
        AvaloniaProperty.Register<ScoreRingControl, string>(nameof(Verdict), string.Empty);

    public static readonly StyledProperty<bool> IsPartialProperty =
        AvaloniaProperty.Register<ScoreRingControl, bool>(nameof(IsPartial));

    private static readonly DashStyle s_partialTrackDash = new([4.0, 3.0], 0.0);

    private ThemeVariant? _cachedTheme;
    private double _cachedScaling;
    private string? _cachedCulture;
    private IBrush? _lineBrush;
    private IBrush? _inkBrush;
    private IBrush? _mutedBrush;
    private IBrush? _goodBrush;
    private IBrush? _warnBrush;
    private IBrush? _dangerBrush;
    private Pen? _solidTrackPen;
    private Pen? _partialTrackPen;
    private Pen? _goodArcPen;
    private Pen? _warnArcPen;
    private Pen? _dangerArcPen;
    private Typeface _monoTypeface;
    private Typeface _appTypeface;
    private TopLevel? _topLevel;

    static ScoreRingControl()
    {
        AffectsRender<ScoreRingControl>(ScoreProperty, VerdictProperty, IsPartialProperty);
    }

    public int? Score
    {
        get => GetValue(ScoreProperty);
        set => SetValue(ScoreProperty, value);
    }

    public string Verdict
    {
        get => GetValue(VerdictProperty);
        set => SetValue(VerdictProperty, value);
    }

    public bool IsPartial
    {
        get => GetValue(IsPartialProperty);
        set => SetValue(IsPartialProperty, value);
    }

    protected override Size MeasureOverride(Size availableSize) => new(124.0, 134.0);

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        ActualThemeVariantChanged += OnCacheInvalidated;
        _topLevel = TopLevel.GetTopLevel(this);
        if (_topLevel is not null)
        {
            _topLevel.ScalingChanged += OnCacheInvalidated;
        }

        InvalidateCache();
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

    public override void Render(DrawingContext context)
    {
        base.Render(context);
        if (Bounds.Width < 20.0 || Bounds.Height < 20.0)
        {
            return;
        }

        EnsureRenderCache();

        double cx = Bounds.Width / 2.0;
        const double Cy = 54.0;
        const double Radius = 44.0;

        Pen trackPen = IsPartial ? _partialTrackPen! : _solidTrackPen!;
        context.DrawEllipse(null, trackPen, new Point(cx, Cy), Radius, Radius);

        int? rawScore = Score;
        IBrush verdictBrush;
        string scoreDisplay;

        if (rawScore.HasValue)
        {
            int clamped = Math.Clamp(rawScore.Value, 0, 100);
            scoreDisplay = clamped.ToString(CultureInfo.InvariantCulture);

            Pen arcPen;
            if (clamped >= 75)
            {
                arcPen = _goodArcPen!;
                verdictBrush = _goodBrush!;
            }
            else if (clamped >= 40)
            {
                arcPen = _warnArcPen!;
                verdictBrush = _warnBrush!;
            }
            else
            {
                arcPen = _dangerArcPen!;
                verdictBrush = _dangerBrush!;
            }

            double ratio = clamped / 100.0;
            if (ratio > 0.005)
            {
                double sweepDeg = ratio >= 0.999 ? 359.5 : ratio * 360.0;
                const double StartRad = -Math.PI / 2.0;
                double endRad = StartRad + (sweepDeg * Math.PI / 180.0);

                var startPt = new Point(cx + (Math.Cos(StartRad) * Radius), Cy + (Math.Sin(StartRad) * Radius));
                var endPt = new Point(cx + (Math.Cos(endRad) * Radius), Cy + (Math.Sin(endRad) * Radius));

                var geom = new StreamGeometry();
                using (StreamGeometryContext gc = geom.Open())
                {
                    gc.BeginFigure(startPt, isFilled: false);
                    gc.ArcTo(
                        endPt,
                        new Size(Radius, Radius),
                        rotationAngle: 0,
                        isLargeArc: sweepDeg > 180.0,
                        sweepDirection: SweepDirection.Clockwise);
                    gc.EndFigure(isClosed: false);
                }

                context.DrawGeometry(null, arcPen, geom);
            }
        }
        else
        {
            scoreDisplay = "—";
            verdictBrush = _mutedBrush!;
        }

        var scoreText = new FormattedText(
            scoreDisplay,
            CultureInfo.CurrentCulture,
            FlowDirection.LeftToRight,
            _monoTypeface,
            24.0,
            rawScore.HasValue ? _inkBrush! : _mutedBrush!);
        context.DrawText(scoreText, new Point(cx - (scoreText.Width / 2.0), Cy - (scoreText.Height / 2.0)));

        string verdictLabel = Verdict;
        if (!string.IsNullOrWhiteSpace(verdictLabel))
        {
            var verdictText = new FormattedText(
                verdictLabel,
                CultureInfo.CurrentCulture,
                FlowDirection.LeftToRight,
                _appTypeface,
                12.5,
                verdictBrush);
            context.DrawText(verdictText, new Point(cx - (verdictText.Width / 2.0), Cy + Radius + 12.0));
        }
    }

    private void OnCacheInvalidated(object? sender, EventArgs e)
    {
        InvalidateCache();
        InvalidateVisual();
    }

    private void InvalidateCache()
    {
        _cachedTheme = null;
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

        _lineBrush = ResolveBrush("LineBrush", Color.Parse("#E5E8EE"));
        _inkBrush = ResolveBrush("InkBrush", Color.Parse("#111827"));
        _mutedBrush = ResolveBrush("InkMutedBrush", Color.Parse("#8590A2"));
        _goodBrush = ResolveBrush("DotOnBrush", Color.Parse("#16A34A"));
        _warnBrush = ResolveBrush("DotWarnBrush", Color.Parse("#D97706"));
        _dangerBrush = ResolveBrush("DangerBrush", Color.Parse("#DC2626"));

        _solidTrackPen = new Pen(_lineBrush, 6.0);
        _partialTrackPen = new Pen(_lineBrush, 6.0, s_partialTrackDash);
        _goodArcPen = new Pen(_goodBrush, 6.0, lineCap: PenLineCap.Round);
        _warnArcPen = new Pen(_warnBrush, 6.0, lineCap: PenLineCap.Round);
        _dangerArcPen = new Pen(_dangerBrush, 6.0, lineCap: PenLineCap.Round);

        _monoTypeface = new Typeface(ResolveFontFamily("MonoFontFamily", "Cascadia Mono, Consolas"), FontStyle.Normal, FontWeight.SemiBold);
        _appTypeface = new Typeface(ResolveFontFamily("AppFontFamily", "Inter, Microsoft YaHei UI, Segoe UI"), FontStyle.Normal, FontWeight.SemiBold);
    }

    private IBrush ResolveBrush(string key, Color fallback) =>
        this.TryFindResource(key, ActualThemeVariant, out object? res) && res is IBrush b
            ? b
            : new SolidColorBrush(fallback);

    private FontFamily ResolveFontFamily(string key, string fallback) =>
        this.TryFindResource(key, ActualThemeVariant, out object? res) && res is FontFamily ff
            ? ff
            : new FontFamily(fallback);
}
