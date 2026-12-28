using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Styling;
using Sandvisor.App.Localization;

namespace Sandvisor.App.Controls;

public sealed record InspectorRadarAxisPoint(
    string AxisKey,
    string Label,
    int Value,
    string Tooltip,
    bool IsStrongFloorActive = false);

/// <summary>
/// Dual-mode 6-axis hexagonal radar control (Benign or Malicious) using pre-computed alpha fills
/// (zero PushOpacity SaveLayer allocations), clamped edge labels, and hover vertex tooltips.
/// </summary>
public sealed class HexRadarControl : Control
{
    public static readonly StyledProperty<IReadOnlyList<InspectorRadarAxisPoint>?> AxesProperty =
        AvaloniaProperty.Register<HexRadarControl, IReadOnlyList<InspectorRadarAxisPoint>?>(nameof(Axes));

    public static readonly StyledProperty<bool> IsMaliciousProperty =
        AvaloniaProperty.Register<HexRadarControl, bool>(nameof(IsMalicious));

    public static readonly StyledProperty<string?> EmptyStateTextProperty =
        AvaloniaProperty.Register<HexRadarControl, string?>(nameof(EmptyStateText));

    private static readonly double[] s_gridRings = [0.33, 0.66, 1.0];

    private int _hoveredIndex = -1;
    private ThemeVariant? _cachedTheme;
    private double _cachedScaling;
    private string? _cachedCulture;
    private TopLevel? _topLevel;

    private IBrush? _inkBrush;
    private IBrush? _inkSecondaryBrush;
    private IBrush? _mutedBrush;
    private Pen? _gridPen;
    private Pen? _emptyGridPen;
    private IBrush? _benignFillBrush;
    private IBrush? _benignStrokeBrush;
    private Pen? _benignPolyPen;
    private IBrush? _maliciousFillBrush;
    private IBrush? _maliciousStrokeBrush;
    private Pen? _maliciousPolyPen;
    private Pen? _dotBorderPen;
    private Typeface _normalFace;
    private Typeface _boldFace;

    static HexRadarControl()
    {
        AffectsRender<HexRadarControl>(AxesProperty, IsMaliciousProperty, EmptyStateTextProperty);
    }

    public IReadOnlyList<InspectorRadarAxisPoint>? Axes
    {
        get => GetValue(AxesProperty);
        set => SetValue(AxesProperty, value);
    }

    public bool IsMalicious
    {
        get => GetValue(IsMaliciousProperty);
        set => SetValue(IsMaliciousProperty, value);
    }

    public string? EmptyStateText
    {
        get => GetValue(EmptyStateTextProperty);
        set => SetValue(EmptyStateTextProperty, value);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == AxesProperty)
        {
            _hoveredIndex = -1;
            ToolTip.SetTip(this, null);
        }
    }

    protected override Size MeasureOverride(Size availableSize) => new(178.0, 174.0);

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
        IReadOnlyList<InspectorRadarAxisPoint>? axes = Axes;
        if (axes is null || axes.Count == 0)
        {
            return;
        }

        Point pos = e.GetPosition(this);
        double cx = Bounds.Width / 2.0;
        double cy = Bounds.Height / 2.0;
        double radius = Math.Min(Bounds.Width, Bounds.Height) * 0.265;

        int found = -1;
        double bestDist = 26.0;
        for (int i = 0; i < axes.Count; i++)
        {
            Point labelPt = AxisPoint(cx, cy, radius * 1.24, i, axes.Count);
            Point vertexPt = AxisPoint(cx, cy, radius * Math.Max(0.12, Math.Clamp(axes[i].Value, 0, 100) / 100.0), i, axes.Count);
            double d = Math.Min(Dist(pos, labelPt), Dist(pos, vertexPt));
            if (d < bestDist)
            {
                bestDist = d;
                found = i;
            }
        }

        if (found != _hoveredIndex)
        {
            _hoveredIndex = found;
            ToolTip.SetTip(this, found >= 0 ? axes[found].Tooltip : null);
            InvalidateVisual();
        }
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        if (_hoveredIndex != -1)
        {
            _hoveredIndex = -1;
            ToolTip.SetTip(this, null);
            InvalidateVisual();
        }
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);
        IReadOnlyList<InspectorRadarAxisPoint>? axes = Axes;
        if (axes is null || axes.Count < 3 || Bounds.Width < 40.0 || Bounds.Height < 40.0)
        {
            return;
        }

        EnsureRenderCache();

        int count = axes.Count;
        double cx = Bounds.Width / 2.0;
        double cy = Bounds.Height / 2.0;
        double radius = Math.Min(Bounds.Width, Bounds.Height) * 0.265;

        int maxVal = 0;
        for (int i = 0; i < count; i++)
        {
            if (axes[i].Value > maxVal)
            {
                maxVal = axes[i].Value;
            }
        }

        bool isEmpty = maxVal < 12;
        Pen gridPen = isEmpty ? _emptyGridPen! : _gridPen!;

        for (int r = 0; r < s_gridRings.Length; r++)
        {
            double ringRadius = radius * s_gridRings[r];
            var g = new StreamGeometry();
            using (StreamGeometryContext gc = g.Open())
            {
                gc.BeginFigure(AxisPoint(cx, cy, ringRadius, 0, count), isFilled: false);
                for (int i = 1; i < count; i++)
                {
                    gc.LineTo(AxisPoint(cx, cy, ringRadius, i, count));
                }

                gc.EndFigure(isClosed: true);
            }

            context.DrawGeometry(null, gridPen, g);
        }

        var center = new Point(cx, cy);
        for (int i = 0; i < count; i++)
        {
            context.DrawLine(gridPen, center, AxisPoint(cx, cy, radius, i, count));
        }

        if (isEmpty)
        {
            context.DrawEllipse(_mutedBrush!, null, center, 2.5, 2.5);
            string emptyLabel = !string.IsNullOrWhiteSpace(EmptyStateText)
                ? EmptyStateText
                : (IsMalicious ? Loc.Instance.InspectorRadarEmptyMalicious : Loc.Instance.InspectorRadarEmptyBenign);
            var emptyText = new FormattedText(
                emptyLabel,
                CultureInfo.CurrentCulture,
                FlowDirection.LeftToRight,
                _normalFace,
                11.0,
                _mutedBrush!);
            context.DrawText(emptyText, new Point(cx - (emptyText.Width / 2.0), cy + 10.0));
        }
        else
        {
            IBrush fillBrush = IsMalicious ? _maliciousFillBrush! : _benignFillBrush!;
            IBrush strokeBrush = IsMalicious ? _maliciousStrokeBrush! : _benignStrokeBrush!;
            Pen polyPen = IsMalicious ? _maliciousPolyPen! : _benignPolyPen!;

            var poly = new StreamGeometry();
            using (StreamGeometryContext gc = poly.Open())
            {
                double firstRatio = Math.Max(0.06, Math.Clamp(axes[0].Value, 0, 100) / 100.0);
                gc.BeginFigure(AxisPoint(cx, cy, radius * firstRatio, 0, count), isFilled: true);
                for (int i = 1; i < count; i++)
                {
                    double ratio = Math.Max(0.06, Math.Clamp(axes[i].Value, 0, 100) / 100.0);
                    gc.LineTo(AxisPoint(cx, cy, radius * ratio, i, count));
                }

                gc.EndFigure(isClosed: true);
            }

            context.DrawGeometry(fillBrush, polyPen, poly);

            for (int i = 0; i < count; i++)
            {
                int val = Math.Clamp(axes[i].Value, 0, 100);
                if (val < 8)
                {
                    continue;
                }

                Point vp = AxisPoint(cx, cy, radius * (val / 100.0), i, count);
                double dotR = i == _hoveredIndex ? 4.4 : 3.2;
                context.DrawEllipse(strokeBrush, _dotBorderPen!, vp, dotR, dotR);
            }
        }

        for (int i = 0; i < count; i++)
        {
            bool dominant = axes[i].Value >= 35 || i == _hoveredIndex;
            Point lp = AxisPoint(cx, cy, radius * 1.25, i, count);
            var ft = new FormattedText(
                axes[i].Label,
                CultureInfo.CurrentCulture,
                FlowDirection.LeftToRight,
                dominant ? _boldFace : _normalFace,
                11.0,
                dominant ? _inkBrush! : _inkSecondaryBrush!);

            double x = Math.Abs(lp.X - cx) < 6.0
                ? lp.X - (ft.Width / 2.0)
                : lp.X > cx ? lp.X - 4.0 : lp.X - ft.Width + 4.0;
            double y = lp.Y - (ft.Height / 2.0);
            x = Math.Clamp(x, 5.0, Math.Max(5.0, Bounds.Width - ft.Width - 5.0));
            y = Math.Clamp(y, 2.0, Math.Max(2.0, Bounds.Height - ft.Height - 2.0));
            context.DrawText(ft, new Point(x, y));
        }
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
        Color dangerColor = ResolveColor("DangerBrush", Color.Parse("#DC2626"));

        _inkBrush = ResolveBrush("InkBrush", Color.Parse("#111827"));
        _inkSecondaryBrush = ResolveBrush("InkSecondaryBrush", Color.Parse("#525E70"));
        _mutedBrush = ResolveBrush("InkMutedBrush", Color.Parse("#8590A2"));

        _gridPen = new Pen(new SolidColorBrush(lineColor), 1.0);
        _emptyGridPen = new Pen(new SolidColorBrush(Color.FromArgb(155, lineColor.R, lineColor.G, lineColor.B)), 1.0);

        _benignFillBrush = new SolidColorBrush(Color.FromArgb(36, accentColor.R, accentColor.G, accentColor.B));
        _benignStrokeBrush = new SolidColorBrush(accentColor);
        _benignPolyPen = new Pen(_benignStrokeBrush, 1.75, lineJoin: PenLineJoin.Round);

        _maliciousFillBrush = new SolidColorBrush(Color.FromArgb(36, dangerColor.R, dangerColor.G, dangerColor.B));
        _maliciousStrokeBrush = new SolidColorBrush(dangerColor);
        _maliciousPolyPen = new Pen(_maliciousStrokeBrush, 1.75, lineJoin: PenLineJoin.Round);

        _dotBorderPen = new Pen(new SolidColorBrush(mainBgColor), 1.4);

        FontFamily appFont = ResolveFontFamily("AppFontFamily", "Inter, Microsoft YaHei UI, Segoe UI");
        _normalFace = new Typeface(appFont, FontStyle.Normal, FontWeight.Normal);
        _boldFace = new Typeface(appFont, FontStyle.Normal, FontWeight.SemiBold);
    }

    private static Point AxisPoint(double cx, double cy, double r, int index, int count)
    {
        double angle = (-Math.PI / 2.0) + (index * 2.0 * Math.PI / count);
        return new Point(cx + (Math.Cos(angle) * r), cy + (Math.Sin(angle) * r));
    }

    private static double Dist(Point a, Point b) => double.Hypot(a.X - b.X, a.Y - b.Y);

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
