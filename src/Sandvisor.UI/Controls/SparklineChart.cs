using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;

namespace Sandvisor.UI.Controls;

/// <summary>
/// Lightweight, Native-AOT-safe Avalonia sparkline chart rendered directly via <see cref="DrawingContext"/>.
/// Caches immutable geometries across hover repaints and invalidates pens immediately on theme brush changes.
/// </summary>
public sealed class SparklineChart : Control
{
    private const int DefaultMaxSlots = 30;
    private const double VerticalPaddingTop = 6.0;
    private const double VerticalPaddingBottom = 4.0;
    private const double HorizontalPadding = 2.0;

    private static readonly DashStyle s_guideDashStyle = new([2.0, 3.0], 0.0);
    private static readonly DashStyle s_secondaryDashStyle = new([3.0, 2.5], 0.0);

    public static readonly StyledProperty<IReadOnlyList<double>?> ValuesProperty =
        AvaloniaProperty.Register<SparklineChart, IReadOnlyList<double>?>(nameof(Values));

    public static readonly StyledProperty<IReadOnlyList<double>?> SecondaryValuesProperty =
        AvaloniaProperty.Register<SparklineChart, IReadOnlyList<double>?>(nameof(SecondaryValues));

    public static readonly StyledProperty<long> DataVersionProperty =
        AvaloniaProperty.Register<SparklineChart, long>(nameof(DataVersion));

    public static readonly StyledProperty<double> MaxValueProperty =
        AvaloniaProperty.Register<SparklineChart, double>(nameof(MaxValue), 0.0);

    public static readonly StyledProperty<double> MinAutoScaleProperty =
        AvaloniaProperty.Register<SparklineChart, double>(nameof(MinAutoScale), 1.0);

    public static readonly StyledProperty<int> MaxSlotsProperty =
        AvaloniaProperty.Register<SparklineChart, int>(nameof(MaxSlots), DefaultMaxSlots);

    public static readonly StyledProperty<int> SampleIntervalSecondsProperty =
        AvaloniaProperty.Register<SparklineChart, int>(nameof(SampleIntervalSeconds), 2);

    public static readonly StyledProperty<IBrush?> StrokeBrushProperty =
        AvaloniaProperty.Register<SparklineChart, IBrush?>(nameof(StrokeBrush));

    public static readonly StyledProperty<IBrush?> SecondaryStrokeBrushProperty =
        AvaloniaProperty.Register<SparklineChart, IBrush?>(nameof(SecondaryStrokeBrush));

    public static readonly StyledProperty<IBrush?> GuideBrushProperty =
        AvaloniaProperty.Register<SparklineChart, IBrush?>(nameof(GuideBrush));

    public static readonly StyledProperty<IBrush?> CursorBrushProperty =
        AvaloniaProperty.Register<SparklineChart, IBrush?>(nameof(CursorBrush));

    public static readonly StyledProperty<IBrush?> PointFillBrushProperty =
        AvaloniaProperty.Register<SparklineChart, IBrush?>(nameof(PointFillBrush));

    public static readonly StyledProperty<double> StrokeThicknessProperty =
        AvaloniaProperty.Register<SparklineChart, double>(nameof(StrokeThickness), 1.65);

    public static readonly StyledProperty<Func<double, double?, int, string>?> HoverFormatterProperty =
        AvaloniaProperty.Register<SparklineChart, Func<double, double?, int, string>?>(nameof(HoverFormatter));

    public static readonly DirectProperty<SparklineChart, string?> HoverReadoutProperty =
        AvaloniaProperty.RegisterDirect<SparklineChart, string?>(
            nameof(HoverReadout),
            o => o._hoverReadout);

    public static readonly DirectProperty<SparklineChart, bool> HasHoverReadoutProperty =
        AvaloniaProperty.RegisterDirect<SparklineChart, bool>(
            nameof(HasHoverReadout),
            o => !string.IsNullOrEmpty(o._hoverReadout));

    private StreamGeometry? _primaryLineGeometry;
    private StreamGeometry? _primaryAreaGeometry;
    private StreamGeometry? _secondaryLineGeometry;
    private Point[] _primaryPoints = [];
    private double[] _primaryValuesSnapshot = [];
    private double[] _secondaryValuesSnapshot = [];
    private Size _cachedBoundsSize;
    private long _cachedDataVersion = -1;
    private double _cachedMaxValue = double.NaN;
    private double _cachedMinAutoScale = double.NaN;
    private int _cachedMaxSlots = -1;

    private Pen? _primaryPen;
    private Pen? _secondaryPen;
    private Pen? _guidePen;
    private Pen? _cursorPen;
    private Pen? _hoverDotPen;
    private LinearGradientBrush? _areaFillBrush;

    private int _hoveredIndex = -1;
    private string? _hoverReadout;

    static SparklineChart()
    {
        AffectsRender<SparklineChart>(
            ValuesProperty,
            SecondaryValuesProperty,
            DataVersionProperty,
            MaxValueProperty,
            MinAutoScaleProperty,
            MaxSlotsProperty,
            StrokeBrushProperty,
            SecondaryStrokeBrushProperty,
            GuideBrushProperty,
            CursorBrushProperty,
            PointFillBrushProperty,
            StrokeThicknessProperty);
    }

    public SparklineChart()
    {
        ClipToBounds = true;
    }

    public IReadOnlyList<double>? Values
    {
        get => GetValue(ValuesProperty);
        set => SetValue(ValuesProperty, value);
    }

    public IReadOnlyList<double>? SecondaryValues
    {
        get => GetValue(SecondaryValuesProperty);
        set => SetValue(SecondaryValuesProperty, value);
    }

    public long DataVersion
    {
        get => GetValue(DataVersionProperty);
        set => SetValue(DataVersionProperty, value);
    }

    public double MaxValue
    {
        get => GetValue(MaxValueProperty);
        set => SetValue(MaxValueProperty, value);
    }

    public double MinAutoScale
    {
        get => GetValue(MinAutoScaleProperty);
        set => SetValue(MinAutoScaleProperty, value);
    }

    public int MaxSlots
    {
        get => GetValue(MaxSlotsProperty);
        set => SetValue(MaxSlotsProperty, value);
    }

    public int SampleIntervalSeconds
    {
        get => GetValue(SampleIntervalSecondsProperty);
        set => SetValue(SampleIntervalSecondsProperty, value);
    }

    public IBrush? StrokeBrush
    {
        get => GetValue(StrokeBrushProperty);
        set => SetValue(StrokeBrushProperty, value);
    }

    public IBrush? SecondaryStrokeBrush
    {
        get => GetValue(SecondaryStrokeBrushProperty);
        set => SetValue(SecondaryStrokeBrushProperty, value);
    }

    public IBrush? GuideBrush
    {
        get => GetValue(GuideBrushProperty);
        set => SetValue(GuideBrushProperty, value);
    }

    public IBrush? CursorBrush
    {
        get => GetValue(CursorBrushProperty);
        set => SetValue(CursorBrushProperty, value);
    }

    public IBrush? PointFillBrush
    {
        get => GetValue(PointFillBrushProperty);
        set => SetValue(PointFillBrushProperty, value);
    }

    public double StrokeThickness
    {
        get => GetValue(StrokeThicknessProperty);
        set => SetValue(StrokeThicknessProperty, value);
    }

    public Func<double, double?, int, string>? HoverFormatter
    {
        get => GetValue(HoverFormatterProperty);
        set => SetValue(HoverFormatterProperty, value);
    }

    public string? HoverReadout => _hoverReadout;

    public bool HasHoverReadout => !string.IsNullOrEmpty(_hoverReadout);

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);

        AvaloniaProperty prop = change.Property;
        if (prop == StrokeBrushProperty
            || prop == SecondaryStrokeBrushProperty
            || prop == GuideBrushProperty
            || prop == CursorBrushProperty
            || prop == StrokeThicknessProperty)
        {
            InvalidateCachedBrushes();
        }

        if (prop == ValuesProperty || prop == SecondaryValuesProperty)
        {
            _cachedDataVersion = -1;
            _primaryPoints = [];
            _primaryValuesSnapshot = [];
            _secondaryValuesSnapshot = [];
            ClearHoverState();
        }
        else if (prop == DataVersionProperty)
        {
            _primaryPoints = [];
            _primaryValuesSnapshot = [];
            _secondaryValuesSnapshot = [];
            ClearHoverState();
        }
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);

        if (_primaryPoints.Length == 0 || Bounds.Width <= 0)
        {
            ClearHoverState();
            return;
        }

        Point pointerPos = e.GetPosition(this);
        int nearestIndex = FindNearestPointIndex(pointerPos.X);
        if (nearestIndex != _hoveredIndex)
        {
            _hoveredIndex = nearestIndex;
            UpdateHoverReadout();
            InvalidateVisual();
        }
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        if (_hoveredIndex >= 0)
        {
            ClearHoverState();
            InvalidateVisual();
        }
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);

        double width = Bounds.Width;
        double height = Bounds.Height;
        if (width <= 2.0 || height <= 2.0)
        {
            return;
        }

        // Transparent fill ensures pointer hit-testing fires across the full chart surface.
        context.DrawRectangle(Brushes.Transparent, null, new Rect(0, 0, width, height));

        EnsureBrushes();
        EnsureGeometries(new Size(width, height));

        if (_guidePen is not null)
        {
            context.DrawLine(
                _guidePen,
                new Point(HorizontalPadding, VerticalPaddingTop),
                new Point(width - HorizontalPadding, VerticalPaddingTop));

            double baselineY = height - VerticalPaddingBottom;
            context.DrawLine(
                _guidePen,
                new Point(HorizontalPadding, baselineY),
                new Point(width - HorizontalPadding, baselineY));
        }

        if (_primaryPoints.Length == 0)
        {
            return;
        }

        if (_primaryAreaGeometry is not null && _areaFillBrush is not null)
        {
            context.DrawGeometry(_areaFillBrush, null, _primaryAreaGeometry);
        }

        if (_secondaryLineGeometry is not null && _secondaryPen is not null)
        {
            context.DrawGeometry(null, _secondaryPen, _secondaryLineGeometry);
        }

        if (_primaryLineGeometry is not null && _primaryPen is not null)
        {
            context.DrawGeometry(null, _primaryPen, _primaryLineGeometry);
        }

        IBrush strokeBrush = StrokeBrush ?? Brushes.DodgerBlue;
        Point lastPoint = _primaryPoints[^1];
        context.DrawEllipse(strokeBrush, null, lastPoint, 2.4, 2.4);

        if (_hoveredIndex >= 0 && _hoveredIndex < _primaryPoints.Length)
        {
            Point hoveredPt = _primaryPoints[_hoveredIndex];
            if (_cursorPen is not null)
            {
                context.DrawLine(_cursorPen, new Point(hoveredPt.X, 0), new Point(hoveredPt.X, height));
            }

            IBrush dotFill = PointFillBrush ?? Brushes.White;
            context.DrawEllipse(dotFill, _hoverDotPen, hoveredPt, 3.2, 3.2);
        }
    }

    private void EnsureBrushes()
    {
        IBrush strokeBrush = StrokeBrush ?? Brushes.DodgerBlue;
        double thickness = Math.Max(1.0, StrokeThickness);

        _primaryPen ??= new Pen(strokeBrush, thickness, lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round);
        _hoverDotPen ??= new Pen(strokeBrush, 1.8);

        if (_secondaryPen is null)
        {
            IBrush secBrush = SecondaryStrokeBrush ?? Brushes.Gray;
            _secondaryPen = new Pen(secBrush, Math.Max(1.0, thickness - 0.3), s_secondaryDashStyle, PenLineCap.Round, PenLineJoin.Round);
        }

        if (_guidePen is null)
        {
            IBrush guide = GuideBrush ?? Brushes.LightGray;
            _guidePen = new Pen(guide, 0.85, s_guideDashStyle);
        }

        if (_cursorPen is null)
        {
            IBrush cursor = CursorBrush ?? Brushes.Gray;
            _cursorPen = new Pen(cursor, 1.0);
        }

        if (_areaFillBrush is null)
        {
            Color baseColor = strokeBrush is ISolidColorBrush solid ? solid.Color : Colors.DodgerBlue;
            _areaFillBrush = new LinearGradientBrush
            {
                StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
                EndPoint = new RelativePoint(0, 1, RelativeUnit.Relative),
                GradientStops =
                [
                    new GradientStop(Color.FromArgb(40, baseColor.R, baseColor.G, baseColor.B), 0.0),
                    new GradientStop(Color.FromArgb(3, baseColor.R, baseColor.G, baseColor.B), 1.0),
                ],
            };
        }
    }

    private void InvalidateCachedBrushes()
    {
        _primaryPen = null;
        _secondaryPen = null;
        _guidePen = null;
        _cursorPen = null;
        _hoverDotPen = null;
        _areaFillBrush = null;
    }

    private void EnsureGeometries(Size size)
    {
        long version = DataVersion;
        double maxValue = MaxValue;
        double minAutoScale = MinAutoScale;
        int maxSlots = Math.Max(2, MaxSlots);

        if (_cachedDataVersion == version
            && _cachedBoundsSize == size
            && _cachedMaxValue.Equals(maxValue)
            && _cachedMinAutoScale.Equals(minAutoScale)
            && _cachedMaxSlots == maxSlots)
        {
            return;
        }

        _cachedDataVersion = version;
        _cachedBoundsSize = size;
        _cachedMaxValue = maxValue;
        _cachedMinAutoScale = minAutoScale;
        _cachedMaxSlots = maxSlots;

        _primaryLineGeometry = null;
        _primaryAreaGeometry = null;
        _secondaryLineGeometry = null;
        _primaryPoints = [];
        _primaryValuesSnapshot = [];
        _secondaryValuesSnapshot = [];
        if (_hoveredIndex >= 0)
        {
            ClearHoverState();
        }

        IReadOnlyList<double>? values = Values;
        if (values is null || values.Count == 0)
        {
            return;
        }

        int count = Math.Min(values.Count, maxSlots);
        int startOffset = values.Count - count;
        var primarySnap = new double[count];
        double peak = 0.0;

        for (int i = 0; i < count; i++)
        {
            double v = values[startOffset + i];
            if (!double.IsFinite(v) || v < 0.0)
            {
                v = 0.0;
            }

            primarySnap[i] = v;
            if (v > peak)
            {
                peak = v;
            }
        }

        IReadOnlyList<double>? secondary = SecondaryValues;
        double[] secondarySnap = [];
        if (secondary is not null && secondary.Count > 0)
        {
            secondarySnap = new double[count];
            int secStart = secondary.Count - count;
            for (int i = 0; i < count; i++)
            {
                int idx = secStart + i;
                double v = idx >= 0 && idx < secondary.Count ? secondary[idx] : 0.0;
                if (!double.IsFinite(v) || v < 0.0)
                {
                    v = 0.0;
                }

                secondarySnap[i] = v;
                if (v > peak)
                {
                    peak = v;
                }
            }
        }

        double effectiveCap = maxValue > 0.0
            ? maxValue
            : Math.Max(Math.Max(1.0, minAutoScale), peak * 1.2);

        double plotWidth = Math.Max(1.0, size.Width - (HorizontalPadding * 2.0));
        double plotHeight = Math.Max(1.0, size.Height - VerticalPaddingTop - VerticalPaddingBottom);
        double baselineY = VerticalPaddingTop + plotHeight;
        double stepX = plotWidth / Math.Max(1, maxSlots - 1);
        int slotStart = maxSlots - count;

        var points = new Point[count];
        for (int i = 0; i < count; i++)
        {
            double x = HorizontalPadding + ((slotStart + i) * stepX);
            double norm = Math.Clamp(primarySnap[i] / effectiveCap, 0.0, 1.0);
            double y = VerticalPaddingTop + ((1.0 - norm) * plotHeight);
            points[i] = new Point(x, y);
        }

        _primaryPoints = points;
        _primaryValuesSnapshot = primarySnap;
        _secondaryValuesSnapshot = secondarySnap;

        if (count >= 2)
        {
            var lineGeo = new StreamGeometry();
            using (StreamGeometryContext ctx = lineGeo.Open())
            {
                ctx.BeginFigure(points[0], isFilled: false);
                for (int i = 1; i < count; i++)
                {
                    ctx.LineTo(points[i]);
                }

                ctx.EndFigure(isClosed: false);
            }

            _primaryLineGeometry = lineGeo;

            var areaGeo = new StreamGeometry();
            using (StreamGeometryContext ctx = areaGeo.Open())
            {
                ctx.BeginFigure(new Point(points[0].X, baselineY), isFilled: true);
                for (int i = 0; i < count; i++)
                {
                    ctx.LineTo(points[i]);
                }

                ctx.LineTo(new Point(points[^1].X, baselineY));
                ctx.EndFigure(isClosed: true);
            }

            _primaryAreaGeometry = areaGeo;

            if (secondarySnap.Length == count)
            {
                var secGeo = new StreamGeometry();
                using (StreamGeometryContext ctx = secGeo.Open())
                {
                    for (int i = 0; i < count; i++)
                    {
                        double x = points[i].X;
                        double norm = Math.Clamp(secondarySnap[i] / effectiveCap, 0.0, 1.0);
                        double y = VerticalPaddingTop + ((1.0 - norm) * plotHeight);
                        var pt = new Point(x, y);
                        if (i == 0)
                        {
                            ctx.BeginFigure(pt, isFilled: false);
                        }
                        else
                        {
                            ctx.LineTo(pt);
                        }
                    }

                    ctx.EndFigure(isClosed: false);
                }

                _secondaryLineGeometry = secGeo;
            }
        }
    }

    private int FindNearestPointIndex(double pointerX)
    {
        int bestIndex = 0;
        double bestDist = double.MaxValue;
        for (int i = 0; i < _primaryPoints.Length; i++)
        {
            double dist = Math.Abs(_primaryPoints[i].X - pointerX);
            if (dist < bestDist)
            {
                bestDist = dist;
                bestIndex = i;
            }
        }

        return bestIndex;
    }

    private void ClearHoverState()
    {
        _hoveredIndex = -1;
        SetHoverReadout(null);
    }

    private void UpdateHoverReadout()
    {
        if (_hoveredIndex < 0 || _hoveredIndex >= _primaryValuesSnapshot.Length)
        {
            SetHoverReadout(null);
            return;
        }

        double primaryVal = _primaryValuesSnapshot[_hoveredIndex];
        double? secondaryVal = _hoveredIndex < _secondaryValuesSnapshot.Length
            ? _secondaryValuesSnapshot[_hoveredIndex]
            : null;
        int secondsAgo = (_primaryValuesSnapshot.Length - 1 - _hoveredIndex) * Math.Max(1, SampleIntervalSeconds);

        Func<double, double?, int, string>? formatter = HoverFormatter;
        string? text = formatter is not null
            ? formatter(primaryVal, secondaryVal, secondsAgo)
            : null;

        SetHoverReadout(text);
    }

    private void SetHoverReadout(string? next)
    {
        if (string.Equals(_hoverReadout, next, StringComparison.Ordinal))
        {
            return;
        }

        bool hadReadout = HasHoverReadout;
        string? prev = _hoverReadout;
        _hoverReadout = next;
        RaisePropertyChanged(HoverReadoutProperty, prev, next);
        if (hadReadout != HasHoverReadout)
        {
            RaisePropertyChanged(HasHoverReadoutProperty, hadReadout, HasHoverReadout);
        }
    }
}
