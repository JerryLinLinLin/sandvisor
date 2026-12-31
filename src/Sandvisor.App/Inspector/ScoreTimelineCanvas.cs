using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Styling;

namespace Sandvisor.App.Controls;

public enum ChartInteractionMode
{
    Pan = 0,
    BoxZoom = 1,
}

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
/// Interactive non-monotonic safety score step-line canvas (C2 Slim) with ultra-slim 4px visual
/// Y-axis &amp; X-axis zoom rails (14px hit targets), Ctrl+Wheel X-zoom (never hijacking bare scroll),
/// Shift+Wheel horizontal pan, Y-axis label vertical rescale, pan/box-zoom modes, auto-fit Y,
/// follow-live, hover crosshair + dynamic floating tooltip, and P2 zero coverage-gap clutter.
/// </summary>
public sealed class ScoreTimelineCanvas : Control
{
    private enum DragKind
    {
        None = 0,
        PlotPan = 1,
        PlotBoxZoom = 2,
        YAxisScale = 3,
        YRailMove = 4,
        YRailTop = 5,
        YRailBottom = 6,
        XRailMove = 7,
        XRailLeft = 8,
        XRailRight = 9,
    }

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

    public static readonly StyledProperty<ChartInteractionMode> InteractionModeProperty =
        AvaloniaProperty.Register<ScoreTimelineCanvas, ChartInteractionMode>(nameof(InteractionMode), ChartInteractionMode.Pan);

    private const double VisualRailThickness = 4.0;
    private const double RailHitThickness = 14.0;
    private const double RailHandleHit = 10.0;
    private const double MinVisibleXSpanSec = 2.0;
    private const double MinVisibleYSpan = 10.0;
    private const double DragThresholdPx = 4.0;

    private static readonly DashStyle s_dashedGridStyle = new([3.0, 3.0], 0.0);
    private static readonly DashStyle s_selectedGuideStyle = new([2.0, 2.0], 0.0);
    private static readonly DashStyle s_boxZoomDashStyle = new([4.0, 3.0], 0.0);
    private static readonly Cursor s_handCursor = new(StandardCursorType.Hand);
    private static readonly Cursor s_crossCursor = new(StandardCursorType.Cross);
    private static readonly Cursor s_sizeNsCursor = new(StandardCursorType.SizeNorthSouth);
    private static readonly Cursor s_sizeWeCursor = new(StandardCursorType.SizeWestEast);
    private static readonly Cursor s_moveCursor = new(StandardCursorType.SizeAll);

    public event Action<int>? PointSelected;

    public event Action? ViewStateChanged;

    private double _viewXMin;
    private double _viewXMax = 60.0;
    private double _viewYMin;
    private double _viewYMax = 100.0;
    private bool _isFollowingLive = true;
    private double _lastDurationSeconds = 60.0;

    private int _hoveredIndex = -1;
    private Point? _hoverPlotPos;
    private bool _isHoveringYRail;
    private bool _isHoveringXRail;

    private DragKind _dragKind = DragKind.None;
    private Point _dragStartPos;
    private Point _dragCurrentPos;
    private bool _didMoveBeyondThreshold;
    private double _dragOriginXMin;
    private double _dragOriginXMax;
    private double _dragOriginYMin;
    private double _dragOriginYMax;

    private ThemeVariant? _cachedTheme;
    private double _cachedScaling;
    private string? _cachedCulture;
    private TopLevel? _topLevel;

    private IBrush? _mutedBrush;
    private IBrush? _inkBrush;
    private IBrush? _dotFillBrush;
    private IBrush? _tooltipBgBrush;
    private IBrush? _railTrackBrush;
    private IBrush? _railThumbBrush;
    private IBrush? _railThumbHoverBrush;
    private IBrush? _boxZoomFillBrush;
    private IBrush? _goodFillBrush;
    private IBrush? _warnFillBrush;
    private IBrush? _dangerFillBrush;
    private IBrush? _goodHaloBrush;
    private IBrush? _warnHaloBrush;
    private IBrush? _dangerHaloBrush;
    private IBrush? _goodTextBrush;
    private IBrush? _warnTextBrush;
    private IBrush? _dangerTextBrush;
    private Pen? _solidGridPen;
    private Pen? _dashedGridPen;
    private Pen? _selectedGuidePen;
    private Pen? _hoverGuidePen;
    private Pen? _tooltipBorderPen;
    private Pen? _boxZoomBorderPen;
    private Pen? _goodLinePen;
    private Pen? _warnLinePen;
    private Pen? _dangerLinePen;
    private Pen? _goodDotPen;
    private Pen? _warnDotPen;
    private Pen? _dangerDotPen;
    private Typeface _monoNormal;
    private Typeface _monoSemi;
    private Typeface _appNormal;

    static ScoreTimelineCanvas()
    {
        AffectsRender<ScoreTimelineCanvas>(
            PointsProperty,
            DurationSecondsProperty,
            SelectedIndexProperty,
            InteractionModeProperty);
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

    public ChartInteractionMode InteractionMode
    {
        get => GetValue(InteractionModeProperty);
        set => SetValue(InteractionModeProperty, value);
    }

    public double ViewXMin => _viewXMin;

    public double ViewXMax => _viewXMax;

    public double ViewYMin => _viewYMin;

    public double ViewYMax => _viewYMax;

    public bool IsFollowingLive => _isFollowingLive;

    public bool IsZoomed
    {
        get
        {
            double dur = Math.Max(1.0, DurationSeconds);
            bool xZoomed = _viewXMin > 0.25 || _viewXMax < dur - 0.25;
            bool yZoomed = _viewYMin > 0.25 || _viewYMax < 99.75;
            return xZoomed || yZoomed;
        }
    }

    public void ResetZoom()
    {
        double dur = Math.Max(1.0, DurationSeconds);
        _viewXMin = 0.0;
        _viewXMax = dur;
        _viewYMin = 0.0;
        _viewYMax = 100.0;
        _isFollowingLive = true;
        NotifyViewChanged();
        InvalidateVisual();
    }

    public void ResetXZoom()
    {
        double dur = Math.Max(1.0, DurationSeconds);
        _viewXMin = 0.0;
        _viewXMax = dur;
        _isFollowingLive = true;
        NotifyViewChanged();
        InvalidateVisual();
    }

    public void ResetYZoom()
    {
        _viewYMin = 0.0;
        _viewYMax = 100.0;
        NotifyViewChanged();
        InvalidateVisual();
    }

    public void AutoFitYToVisibleData()
    {
        IReadOnlyList<InspectorScorePoint>? pts = Points;
        if (pts is null || pts.Count == 0)
        {
            ResetYZoom();
            return;
        }

        int minScore = 100;
        int maxScore = 0;
        bool any = false;
        for (int i = 0; i < pts.Count; i++)
        {
            InspectorScorePoint p = pts[i];
            if (p.ActiveElapsedSec >= _viewXMin - 0.5 && p.ActiveElapsedSec <= _viewXMax + 0.5)
            {
                int s = Math.Clamp(p.SafetyScore, 0, 100);
                if (s < minScore)
                {
                    minScore = s;
                }

                if (s > maxScore)
                {
                    maxScore = s;
                }

                any = true;
            }
        }

        if (!any)
        {
            for (int i = 0; i < pts.Count; i++)
            {
                int s = Math.Clamp(pts[i].SafetyScore, 0, 100);
                if (s < minScore)
                {
                    minScore = s;
                }

                if (s > maxScore)
                {
                    maxScore = s;
                }
            }
        }

        double pad = Math.Max(6.0, (maxScore - minScore) * 0.16);
        double lo = Math.Clamp(Math.Floor(minScore - pad), 0.0, 100.0 - MinVisibleYSpan);
        double hi = Math.Clamp(Math.Ceiling(maxScore + pad), lo + MinVisibleYSpan, 100.0);
        if (hi - lo < MinVisibleYSpan)
        {
            double mid = (lo + hi) * 0.5;
            lo = Math.Clamp(mid - (MinVisibleYSpan * 0.5), 0.0, 100.0 - MinVisibleYSpan);
            hi = lo + MinVisibleYSpan;
        }

        _viewYMin = lo;
        _viewYMax = hi;
        NotifyViewChanged();
        InvalidateVisual();
    }

    public void JumpToLive()
    {
        double dur = Math.Max(1.0, DurationSeconds);
        double span = Math.Clamp(_viewXMax - _viewXMin, MinVisibleXSpanSec, dur);
        if (span >= dur - 0.5)
        {
            _viewXMin = 0.0;
            _viewXMax = dur;
        }
        else
        {
            _viewXMax = dur;
            _viewXMin = Math.Max(0.0, dur - span);
        }

        _isFollowingLive = true;
        NotifyViewChanged();
        InvalidateVisual();
    }

    public void SetZoomRangeForTesting(double xMin, double xMax, double yMin = 0.0, double yMax = 100.0)
    {
        double dur = Math.Max(1.0, DurationSeconds);
        _viewXMin = Math.Clamp(xMin, 0.0, Math.Max(0.0, dur - MinVisibleXSpanSec));
        _viewXMax = Math.Clamp(xMax, _viewXMin + Math.Min(MinVisibleXSpanSec, dur), dur);
        _viewYMin = Math.Clamp(yMin, 0.0, 100.0 - MinVisibleYSpan);
        _viewYMax = Math.Clamp(yMax, _viewYMin + MinVisibleYSpan, 100.0);
        _isFollowingLive = _viewXMax >= dur - 0.25;
        NotifyViewChanged();
        InvalidateVisual();
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == DurationSecondsProperty)
        {
            double newDur = Math.Max(1.0, DurationSeconds);
            bool wasFull = _viewXMin <= 0.25 && _viewXMax >= _lastDurationSeconds - 0.25;
            if (wasFull || _viewXMax <= 0.0 || _viewXMax > newDur)
            {
                _viewXMin = 0.0;
                _viewXMax = newDur;
                _isFollowingLive = true;
            }
            else if (_isFollowingLive)
            {
                double span = Math.Min(_viewXMax - _viewXMin, newDur);
                _viewXMax = newDur;
                _viewXMin = Math.Max(0.0, newDur - span);
            }

            _lastDurationSeconds = newDur;
            NotifyViewChanged();
        }
        else if (change.Property == PointsProperty)
        {
            _hoveredIndex = -1;
            if (Points is not { Count: > 0 })
            {
                double dur = Math.Max(1.0, DurationSeconds);
                _viewXMin = 0.0;
                _viewXMax = dur;
                _viewYMin = 0.0;
                _viewYMax = 100.0;
                _isFollowingLive = true;
                _lastDurationSeconds = dur;
                NotifyViewChanged();
            }
        }
    }

    protected override Size MeasureOverride(Size availableSize) =>
        new(double.IsInfinity(availableSize.Width) ? 520.0 : availableSize.Width, 214.0);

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
        double dur = Math.Max(1.0, DurationSeconds);
        if (_viewXMax <= 0.0)
        {
            _viewXMin = 0.0;
            _viewXMax = dur;
            _lastDurationSeconds = dur;
        }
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

    protected override void OnPointerWheelChanged(PointerWheelEventArgs e)
    {
        base.OnPointerWheelChanged(e);
        double delta = e.Delta.Y;
        if (Math.Abs(delta) < 0.0001)
        {
            return;
        }

        bool ctrl = (e.KeyModifiers & KeyModifiers.Control) != 0;
        bool shift = (e.KeyModifiers & KeyModifiers.Shift) != 0;

        // NEVER hijack bare wheel scrolling inside AnalysisRightScrollViewer / AnalysisCompactOuterScroller!
        if (!ctrl && !shift)
        {
            return;
        }

        double dur = Math.Max(1.0, DurationSeconds);
        (_, _, _, _, double plotL, double plotT, double plotW, double plotH) = GetLayoutGeometry();
        Point pos = e.GetPosition(this);

        if (ctrl)
        {
            double anchorFrac = Math.Clamp((pos.X - plotL) / plotW, 0.0, 1.0);
            double anchorSec = _viewXMin + (anchorFrac * (_viewXMax - _viewXMin));
            double factor = Math.Pow(0.84, Math.Clamp(delta, -3.0, 3.0));
            double curSpan = _viewXMax - _viewXMin;
            double nextSpan = Math.Clamp(curSpan * factor, Math.Min(MinVisibleXSpanSec, dur), dur);
            double nextMin = anchorSec - (anchorFrac * nextSpan);
            double nextMax = nextMin + nextSpan;
            if (nextMin < 0.0)
            {
                nextMax -= nextMin;
                nextMin = 0.0;
            }

            if (nextMax > dur)
            {
                nextMin = Math.Max(0.0, nextMin - (nextMax - dur));
                nextMax = dur;
            }

            _viewXMin = nextMin;
            _viewXMax = nextMax;
            _isFollowingLive = _viewXMax >= dur - 0.25;
            NotifyViewChanged();
            InvalidateVisual();
            e.Handled = true;
            return;
        }

        if (shift && (_viewXMax - _viewXMin) < dur - 0.25)
        {
            double span = _viewXMax - _viewXMin;
            double shiftSec = -delta * span * 0.14;
            double nextMin = Math.Clamp(_viewXMin + shiftSec, 0.0, Math.Max(0.0, dur - span));
            _viewXMin = nextMin;
            _viewXMax = nextMin + span;
            _isFollowingLive = _viewXMax >= dur - 0.25;
            NotifyViewChanged();
            InvalidateVisual();
            e.Handled = true;
        }
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        Point pos = e.GetPosition(this);
        (Rect yRailHit, Rect xRailHit, Rect yLabelHit, Rect plotRect, _, _, _, _) = GetLayoutGeometry();

        if (e.ClickCount >= 2)
        {
            if (yRailHit.Contains(pos) || yLabelHit.Contains(pos))
            {
                ResetYZoom();
            }
            else if (xRailHit.Contains(pos))
            {
                ResetXZoom();
            }
            else
            {
                ResetZoom();
            }

            e.Handled = true;
            return;
        }

        _dragStartPos = pos;
        _dragCurrentPos = pos;
        _didMoveBeyondThreshold = false;
        _dragOriginXMin = _viewXMin;
        _dragOriginXMax = _viewXMax;
        _dragOriginYMin = _viewYMin;
        _dragOriginYMax = _viewYMax;

        if (yRailHit.Contains(pos))
        {
            (double thumbTop, double thumbBottom) = GetYRailThumbBounds(plotRect.Top, plotRect.Height);
            double effectiveHandle = Math.Min(RailHandleHit, (thumbBottom - thumbTop) * 0.3);
            if (Math.Abs(pos.Y - thumbTop) <= effectiveHandle)
            {
                _dragKind = DragKind.YRailTop;
            }
            else if (Math.Abs(pos.Y - thumbBottom) <= effectiveHandle)
            {
                _dragKind = DragKind.YRailBottom;
            }
            else
            {
                _dragKind = DragKind.YRailMove;
            }

            e.Pointer.Capture(this);
            e.Handled = true;
            return;
        }

        if (xRailHit.Contains(pos))
        {
            (double thumbLeft, double thumbRight) = GetXRailThumbBounds(plotRect.Left, plotRect.Width);
            double effectiveHandle = Math.Min(RailHandleHit, (thumbRight - thumbLeft) * 0.3);
            if (Math.Abs(pos.X - thumbLeft) <= effectiveHandle)
            {
                _dragKind = DragKind.XRailLeft;
            }
            else if (Math.Abs(pos.X - thumbRight) <= effectiveHandle)
            {
                _dragKind = DragKind.XRailRight;
            }
            else
            {
                _dragKind = DragKind.XRailMove;
            }

            e.Pointer.Capture(this);
            e.Handled = true;
            return;
        }

        if (yLabelHit.Contains(pos))
        {
            _dragKind = DragKind.YAxisScale;
            e.Pointer.Capture(this);
            e.Handled = true;
            return;
        }

        if (plotRect.Inflate(4.0).Contains(pos))
        {
            _dragKind = InteractionMode == ChartInteractionMode.BoxZoom
                ? DragKind.PlotBoxZoom
                : DragKind.PlotPan;
            e.Pointer.Capture(this);
            e.Handled = true;
        }
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        Point pos = e.GetPosition(this);
        (Rect yRailHit, Rect xRailHit, Rect yLabelHit, Rect plotRect, double plotL, double plotT, double plotW, double plotH) = GetLayoutGeometry();

        if (_dragKind != DragKind.None)
        {
            _dragCurrentPos = pos;
            Vector delta = pos - _dragStartPos;
            if (!_didMoveBeyondThreshold
                && (Math.Abs(delta.X) >= DragThresholdPx || Math.Abs(delta.Y) >= DragThresholdPx))
            {
                _didMoveBeyondThreshold = true;
            }

            if (_didMoveBeyondThreshold)
            {
                ApplyDragDelta(delta, plotL, plotT, plotW, plotH);
                InvalidateVisual();
            }

            e.Handled = true;
            return;
        }

        bool hoverYRail = yRailHit.Contains(pos);
        bool hoverXRail = xRailHit.Contains(pos);
        bool hoverYLabel = yLabelHit.Contains(pos);
        _isHoveringYRail = hoverYRail;
        _isHoveringXRail = hoverXRail;

        if (hoverYRail)
        {
            (double top, double bot) = GetYRailThumbBounds(plotT, plotH);
            double effectiveHandle = Math.Min(RailHandleHit, (bot - top) * 0.3);
            Cursor = Math.Abs(pos.Y - top) <= effectiveHandle || Math.Abs(pos.Y - bot) <= effectiveHandle
                ? s_sizeNsCursor
                : s_handCursor;
            _hoverPlotPos = null;
            _hoveredIndex = -1;
            InvalidateVisual();
            return;
        }

        if (hoverXRail)
        {
            (double left, double right) = GetXRailThumbBounds(plotL, plotW);
            double effectiveHandle = Math.Min(RailHandleHit, (right - left) * 0.3);
            Cursor = Math.Abs(pos.X - left) <= effectiveHandle || Math.Abs(pos.X - right) <= effectiveHandle
                ? s_sizeWeCursor
                : s_handCursor;
            _hoverPlotPos = null;
            _hoveredIndex = -1;
            InvalidateVisual();
            return;
        }

        if (hoverYLabel)
        {
            Cursor = s_sizeNsCursor;
            _hoverPlotPos = null;
            _hoveredIndex = -1;
            InvalidateVisual();
            return;
        }

        if (plotRect.Contains(pos))
        {
            _hoverPlotPos = pos;
            _hoveredIndex = HitTestPointBinarySearch(pos, plotL, plotT, plotW, plotH);
            Cursor = InteractionMode == ChartInteractionMode.BoxZoom
                ? s_crossCursor
                : (_hoveredIndex >= 0 ? s_handCursor : (IsZoomed ? s_moveCursor : Cursor.Default));
        }
        else
        {
            _hoverPlotPos = null;
            _hoveredIndex = -1;
            Cursor = Cursor.Default;
        }

        InvalidateVisual();
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        if (_dragKind == DragKind.None)
        {
            return;
        }

        DragKind active = _dragKind;
        bool moved = _didMoveBeyondThreshold;
        _dragKind = DragKind.None;
        _didMoveBeyondThreshold = false;
        if (Equals(e.Pointer.Captured, this))
        {
            e.Pointer.Capture(null);
        }

        (_, _, _, _, double plotL, double plotT, double plotW, double plotH) = GetLayoutGeometry();
        if (active == DragKind.PlotBoxZoom && moved)
        {
            double x0 = Math.Clamp(Math.Min(_dragStartPos.X, _dragCurrentPos.X), plotL, plotL + plotW);
            double x1 = Math.Clamp(Math.Max(_dragStartPos.X, _dragCurrentPos.X), plotL, plotL + plotW);
            double y0 = Math.Clamp(Math.Min(_dragStartPos.Y, _dragCurrentPos.Y), plotT, plotT + plotH);
            double y1 = Math.Clamp(Math.Max(_dragStartPos.Y, _dragCurrentPos.Y), plotT, plotT + plotH);

            double dur = Math.Max(1.0, DurationSeconds);
            if (x1 - x0 >= 8.0)
            {
                double nextXMin = SecFromX(x0, plotL, plotW);
                double nextXMax = SecFromX(x1, plotL, plotW);
                if (nextXMax - nextXMin < Math.Min(MinVisibleXSpanSec, dur))
                {
                    double mid = (nextXMin + nextXMax) * 0.5;
                    double half = Math.Min(MinVisibleXSpanSec, dur) * 0.5;
                    nextXMin = Math.Clamp(mid - half, 0.0, Math.Max(0.0, dur - (half * 2.0)));
                    nextXMax = nextXMin + (half * 2.0);
                }

                _viewXMin = nextXMin;
                _viewXMax = nextXMax;
                _isFollowingLive = _viewXMax >= dur - 0.25;
            }

            if (y1 - y0 >= 8.0)
            {
                double nextYMax = ScoreFromY(y0, plotT, plotH);
                double nextYMin = ScoreFromY(y1, plotT, plotH);
                if (nextYMax - nextYMin < MinVisibleYSpan)
                {
                    double mid = (nextYMin + nextYMax) * 0.5;
                    nextYMin = Math.Clamp(mid - (MinVisibleYSpan * 0.5), 0.0, 100.0 - MinVisibleYSpan);
                    nextYMax = nextYMin + MinVisibleYSpan;
                }

                _viewYMin = nextYMin;
                _viewYMax = nextYMax;
            }

            NotifyViewChanged();
        }
        else if (!moved && (active is DragKind.PlotPan or DragKind.PlotBoxZoom))
        {
            int hit = HitTestPointBinarySearch(e.GetPosition(this), plotL, plotT, plotW, plotH);
            if (hit >= 0)
            {
                SelectedIndex = hit;
                PointSelected?.Invoke(hit);
            }
        }

        InvalidateVisual();
        e.Handled = true;
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        if (_dragKind == DragKind.None)
        {
            _hoverPlotPos = null;
            _hoveredIndex = -1;
            _isHoveringYRail = false;
            _isHoveringXRail = false;
            Cursor = Cursor.Default;
            InvalidateVisual();
        }
    }

    protected override void OnPointerCaptureLost(PointerCaptureLostEventArgs e)
    {
        base.OnPointerCaptureLost(e);
        _dragKind = DragKind.None;
        _didMoveBeyondThreshold = false;
        Cursor = Cursor.Default;
        InvalidateVisual();
    }

    private void ApplyDragDelta(Vector delta, double plotL, double plotT, double plotW, double plotH)
    {
        double dur = Math.Max(1.0, DurationSeconds);
        double minXSpan = Math.Min(MinVisibleXSpanSec, dur);

        switch (_dragKind)
        {
            case DragKind.PlotPan:
            {
                double xSpan = _dragOriginXMax - _dragOriginXMin;
                if (xSpan < dur - 0.1)
                {
                    double dxSec = -(delta.X / plotW) * xSpan;
                    double nextXMin = Math.Clamp(_dragOriginXMin + dxSec, 0.0, Math.Max(0.0, dur - xSpan));
                    _viewXMin = nextXMin;
                    _viewXMax = nextXMin + xSpan;
                    _isFollowingLive = _viewXMax >= dur - 0.25;
                }

                double ySpan = _dragOriginYMax - _dragOriginYMin;
                if (ySpan < 99.5)
                {
                    double dyScore = (delta.Y / plotH) * ySpan;
                    double nextYMin = Math.Clamp(_dragOriginYMin + dyScore, 0.0, Math.Max(0.0, 100.0 - ySpan));
                    _viewYMin = nextYMin;
                    _viewYMax = nextYMin + ySpan;
                }

                NotifyViewChanged();
                break;
            }

            case DragKind.YAxisScale:
            {
                double factor = Math.Exp(delta.Y * 0.012);
                double origSpan = _dragOriginYMax - _dragOriginYMin;
                double mid = (_dragOriginYMin + _dragOriginYMax) * 0.5;
                double nextSpan = Math.Clamp(origSpan * factor, MinVisibleYSpan, 100.0);
                double nextMin = Math.Clamp(mid - (nextSpan * 0.5), 0.0, 100.0 - nextSpan);
                _viewYMin = nextMin;
                _viewYMax = nextMin + nextSpan;
                NotifyViewChanged();
                break;
            }

            case DragKind.YRailMove:
            {
                double ySpan = _dragOriginYMax - _dragOriginYMin;
                double deltaScore = -(delta.Y / plotH) * 100.0;
                double nextMin = Math.Clamp(_dragOriginYMin + deltaScore, 0.0, Math.Max(0.0, 100.0 - ySpan));
                _viewYMin = nextMin;
                _viewYMax = nextMin + ySpan;
                NotifyViewChanged();
                break;
            }

            case DragKind.YRailTop:
            {
                double deltaScore = -(delta.Y / plotH) * 100.0;
                _viewYMax = Math.Clamp(_dragOriginYMax + deltaScore, _viewYMin + MinVisibleYSpan, 100.0);
                NotifyViewChanged();
                break;
            }

            case DragKind.YRailBottom:
            {
                double deltaScore = -(delta.Y / plotH) * 100.0;
                _viewYMin = Math.Clamp(_dragOriginYMin + deltaScore, 0.0, _viewYMax - MinVisibleYSpan);
                NotifyViewChanged();
                break;
            }

            case DragKind.XRailMove:
            {
                double xSpan = _dragOriginXMax - _dragOriginXMin;
                double deltaSec = (delta.X / plotW) * dur;
                double nextMin = Math.Clamp(_dragOriginXMin + deltaSec, 0.0, Math.Max(0.0, dur - xSpan));
                _viewXMin = nextMin;
                _viewXMax = nextMin + xSpan;
                _isFollowingLive = _viewXMax >= dur - 0.25;
                NotifyViewChanged();
                break;
            }

            case DragKind.XRailLeft:
            {
                double deltaSec = (delta.X / plotW) * dur;
                _viewXMin = Math.Clamp(_dragOriginXMin + deltaSec, 0.0, _viewXMax - minXSpan);
                NotifyViewChanged();
                break;
            }

            case DragKind.XRailRight:
            {
                double deltaSec = (delta.X / plotW) * dur;
                _viewXMax = Math.Clamp(_dragOriginXMax + deltaSec, _viewXMin + minXSpan, dur);
                _isFollowingLive = _viewXMax >= dur - 0.25;
                NotifyViewChanged();
                break;
            }
        }
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);
        IReadOnlyList<InspectorScorePoint>? pts = Points;
        if (pts is null || pts.Count == 0 || Bounds.Width < 100.0 || Bounds.Height < 90.0)
        {
            return;
        }

        // Fill full control bounds transparently so Avalonia 12 RenderDataStream hit-testing
        // reaches the 14px Y/X zoom rail hit zones, Y-axis labels, and plot region above the curve.
        context.FillRectangle(Brushes.Transparent, new Rect(Bounds.Size));
        EnsureRenderCache();

        (_, _, _, Rect plotRect, double plotL, double plotT, double plotW, double plotH) = GetLayoutGeometry();
        double dur = Math.Max(1.0, DurationSeconds);
        double xMin = Math.Clamp(_viewXMin, 0.0, dur);
        double xMax = Math.Clamp(_viewXMax, Math.Min(dur, xMin + 0.5), dur);
        if (xMax <= xMin)
        {
            xMin = 0.0;
            xMax = dur;
        }

        double yMin = Math.Clamp(_viewYMin, 0.0, 100.0 - MinVisibleYSpan);
        double yMax = Math.Clamp(_viewYMax, yMin + MinVisibleYSpan, 100.0);

        // 1. Ultra-slim 4px Y-axis zoom rail (left)
        DrawSlimYRail(context, plotT, plotH);

        // 2. Horizontal gridlines + dynamic Y tick labels
        double ySpan = yMax - yMin;
        for (int t = 0; t <= 4; t++)
        {
            double scoreVal = yMin + (ySpan * t / 4.0);
            double y = YOf(scoreVal, yMin, yMax, plotT, plotH);
            bool isEdge = t is 0 or 4;
            context.DrawLine(
                isEdge ? _solidGridPen! : _dashedGridPen!,
                new Point(plotL, y),
                new Point(plotL + plotW, y));

            int rounded = (int)Math.Round(scoreVal);
            var yt = new FormattedText(
                rounded.ToString(CultureInfo.InvariantCulture),
                CultureInfo.CurrentCulture,
                FlowDirection.LeftToRight,
                _monoNormal,
                11.0,
                _mutedBrush!);
            context.DrawText(yt, new Point(plotL - yt.Width - 7.0, y - (yt.Height / 2.0)));
        }

        // 3. X-axis tick labels
        double xSpan = Math.Max(0.5, xMax - xMin);
        for (int i = 0; i <= 4; i++)
        {
            double sec = xMin + (xSpan * i / 4.0);
            double x = XOf(sec, xMin, xMax, plotL, plotW);
            var xt = new FormattedText(
                FormatElapsedMmSs(sec),
                CultureInfo.CurrentCulture,
                FlowDirection.LeftToRight,
                _monoNormal,
                11.0,
                _mutedBrush!);
            double labelX = Math.Clamp(x - (xt.Width / 2.0), plotL, Math.Max(plotL, plotL + plotW - xt.Width));
            context.DrawText(xt, new Point(labelX, plotT + plotH + 6.0));
        }

        // 4. Ultra-slim 4px X-axis zoom rail (bottom, cleanly below X tick labels)
        DrawSlimXRail(context, plotL, plotT + plotH + 24.0, plotW);

        // 5. Clipped plot area: step-line curve, area fill, selection guide, crosshair, box-zoom rect, points
        int selIdx = Math.Clamp(SelectedIndex, 0, pts.Count - 1);
        using (context.PushClip(plotRect))
        {
            double selX = XOf(pts[selIdx].ActiveElapsedSec, xMin, xMax, plotL, plotW);
            if (selX >= plotL && selX <= plotL + plotW)
            {
                context.DrawLine(_selectedGuidePen!, new Point(selX, plotT), new Point(selX, plotT + plotH));
            }

            // Multi-band step-line + subtle area fill (P2: zero coverage-gap orange stripes)
            double curVal = 100.0;
            int curBand = 2;
            double prevX = XOf(0.0, xMin, xMax, plotL, plotW);
            double baseY = plotT + plotH;

            for (int i = 0; i < pts.Count; i++)
            {
                InspectorScorePoint p = pts[i];
                double nextX = XOf(p.ActiveElapsedSec, xMin, xMax, plotL, plotW);
                double nextVal = Math.Clamp(p.SafetyScore, 0, 100);
                double curY = YOf(curVal, yMin, yMax, plotT, plotH);
                double nextY = YOf(nextVal, yMin, yMax, plotT, plotH);
                int nextBand = GetBand(p.SafetyScore);

                if (nextX > prevX)
                {
                    double clampedTop = Math.Clamp(curY, plotT, baseY);
                    if (baseY > clampedTop)
                    {
                        context.DrawRectangle(GetFillBrush(curBand), null, new Rect(prevX, clampedTop, nextX - prevX, baseY - clampedTop));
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

            double endX = XOf(dur, xMin, xMax, plotL, plotW);
            double endY = YOf(curVal, yMin, yMax, plotT, plotH);
            if (endX > prevX)
            {
                double clampedTop = Math.Clamp(endY, plotT, baseY);
                if (baseY > clampedTop)
                {
                    context.DrawRectangle(GetFillBrush(curBand), null, new Rect(prevX, clampedTop, endX - prevX, baseY - clampedTop));
                }

                context.DrawLine(GetLinePen(curBand), new Point(prevX, endY), new Point(endX, endY));
            }

            // Crosshair hairlines on hover
            if (_hoverPlotPos is Point hp && _dragKind == DragKind.None)
            {
                context.DrawLine(_hoverGuidePen!, new Point(hp.X, plotT), new Point(hp.X, plotT + plotH));
                context.DrawLine(_hoverGuidePen!, new Point(plotL, hp.Y), new Point(plotL + plotW, hp.Y));
            }

            // Box-zoom live marquee
            if (_dragKind == DragKind.PlotBoxZoom && _didMoveBeyondThreshold)
            {
                double bx0 = Math.Clamp(Math.Min(_dragStartPos.X, _dragCurrentPos.X), plotL, plotL + plotW);
                double bx1 = Math.Clamp(Math.Max(_dragStartPos.X, _dragCurrentPos.X), plotL, plotL + plotW);
                double by0 = Math.Clamp(Math.Min(_dragStartPos.Y, _dragCurrentPos.Y), plotT, plotT + plotH);
                double by1 = Math.Clamp(Math.Max(_dragStartPos.Y, _dragCurrentPos.Y), plotT, plotT + plotH);
                context.DrawRectangle(_boxZoomFillBrush!, _boxZoomBorderPen!, new Rect(bx0, by0, Math.Max(1.0, bx1 - bx0), Math.Max(1.0, by1 - by0)));
            }
        }

        // Interactive data points & delta labels rendered with slight clip inflation so edge markers/labels never clip
        Rect markerClipRect = plotRect.Inflate(new Thickness(10.0, 12.0, 14.0, 10.0));
        using (context.PushClip(markerClipRect))
        {
            double lastMarkerX = double.NegativeInfinity;
            var labelCandidates = new List<(int Index, FormattedText Text, Rect Bounds, bool IsPriority)>(Math.Min(pts.Count, 64));
            for (int i = 0; i < pts.Count; i++)
            {
                InspectorScorePoint p = pts[i];
                double x = XOf(p.ActiveElapsedSec, xMin, xMax, plotL, plotW);
                if (x < plotL - 0.5 || x > plotL + plotW + 0.5)
                {
                    continue;
                }

                bool isSelected = i == selIdx;
                bool isHovered = i == _hoveredIndex;
                bool isSignificant = p.SafetyDelta != 0 || i == 0 || i == pts.Count - 1;
                if (!isSelected && !isHovered && !isSignificant && (x - lastMarkerX) < 18.0)
                {
                    continue;
                }

                lastMarkerX = x;
                double y = YOf(p.SafetyScore, yMin, yMax, plotT, plotH);
                int band = GetBand(p.SafetyScore);

                if (isSelected || isHovered)
                {
                    context.DrawEllipse(GetHaloBrush(band), null, new Point(x, y), 9.0, 9.0);
                }

                double dotR = isSelected ? 4.8 : 3.8;
                context.DrawEllipse(_dotFillBrush!, GetDotPen(band), new Point(x, y), dotR, dotR);

                if (p.SafetyDelta != 0 || isSelected)
                {
                    string deltaStr = p.SafetyDelta > 0
                        ? $"+{p.SafetyDelta}"
                        : p.SafetyDelta.ToString(CultureInfo.InvariantCulture);
                    var dt = new FormattedText(
                        deltaStr,
                        CultureInfo.CurrentCulture,
                        FlowDirection.LeftToRight,
                        isSelected ? _monoSemi : _monoNormal,
                        10.5,
                        GetTextBrush(band));
                    double preferredX = x + 6.0;
                    if (preferredX + dt.Width > plotL + plotW + 4.0)
                    {
                        preferredX = x - dt.Width - 6.0;
                    }

                    double labelX = Math.Clamp(preferredX, plotL + 2.0, Math.Max(plotL + 2.0, plotL + plotW - dt.Width + 4.0));
                    double labelY = Math.Clamp(y - dt.Height - 5.0, plotT - 2.0, Math.Max(plotT - 2.0, plotT + plotH - dt.Height - 2.0));
                    labelCandidates.Add((i, dt, new Rect(labelX, labelY, dt.Width, dt.Height), isSelected || isHovered));
                }
            }

            // Two-pass 2D placed-rect collision guard: reserve & draw selected/hovered labels first,
            // then draw non-priority delta labels only when they do not collide with any placed label.
            var placedRects = new List<Rect>(labelCandidates.Count);
            for (int pass = 0; pass < 2; pass++)
            {
                bool priorityPass = pass == 0;
                for (int c = 0; c < labelCandidates.Count; c++)
                {
                    (int _, FormattedText dt, Rect bounds, bool isPriority) = labelCandidates[c];
                    if (isPriority != priorityPass)
                    {
                        continue;
                    }

                    Rect padded = bounds.Inflate(new Thickness(3.0, 1.5));
                    bool collides = false;
                    for (int pIdx = 0; pIdx < placedRects.Count; pIdx++)
                    {
                        if (placedRects[pIdx].Intersects(padded))
                        {
                            collides = true;
                            break;
                        }
                    }

                    if (!collides || (priorityPass && placedRects.Count == 0))
                    {
                        context.DrawText(dt, bounds.TopLeft);
                        placedRects.Add(padded);
                    }
                }
            }
        }

        // 6. Crisp floating dynamic-height glass tooltip on hover (drawn above clip bounds cleanly clamped)
        if (_hoveredIndex >= 0 && _hoveredIndex < pts.Count && _dragKind == DragKind.None)
        {
            InspectorScorePoint hp = pts[_hoveredIndex];
            double hx = XOf(hp.ActiveElapsedSec, xMin, xMax, plotL, plotW);
            double hy = YOf(hp.SafetyScore, yMin, yMax, plotT, plotH);
            if (hx >= plotL && hx <= plotL + plotW)
            {
                DrawHoverTooltip(context, hp, hx, hy, plotRect);
            }
        }
    }

    private void DrawSlimYRail(DrawingContext context, double plotT, double plotH)
    {
        const double RailCenterX = 7.0;
        double railX = RailCenterX - (VisualRailThickness * 0.5);
        context.DrawRectangle(_railTrackBrush!, null, new RoundedRect(new Rect(railX, plotT, VisualRailThickness, plotH), 2.0));

        (double thumbTop, double thumbBottom) = GetYRailThumbBounds(plotT, plotH);
        double thumbH = Math.Max(10.0, thumbBottom - thumbTop);
        bool active = _isHoveringYRail || _dragKind is DragKind.YRailMove or DragKind.YRailTop or DragKind.YRailBottom;
        IBrush thumbBrush = active ? _railThumbHoverBrush! : _railThumbBrush!;
        context.DrawRectangle(thumbBrush, null, new RoundedRect(new Rect(railX, thumbTop, VisualRailThickness, thumbH), 2.0));

        if (active)
        {
            context.DrawEllipse(thumbBrush, null, new Point(RailCenterX, thumbTop + 2.0), 3.2, 3.2);
            context.DrawEllipse(thumbBrush, null, new Point(RailCenterX, thumbTop + thumbH - 2.0), 3.2, 3.2);
        }
    }

    private void DrawSlimXRail(DrawingContext context, double plotL, double railTopY, double plotW)
    {
        context.DrawRectangle(_railTrackBrush!, null, new RoundedRect(new Rect(plotL, railTopY, plotW, VisualRailThickness), 2.0));

        (double thumbLeft, double thumbRight) = GetXRailThumbBounds(plotL, plotW);
        double thumbW = Math.Max(14.0, thumbRight - thumbLeft);
        bool active = _isHoveringXRail || _dragKind is DragKind.XRailMove or DragKind.XRailLeft or DragKind.XRailRight;
        IBrush thumbBrush = active ? _railThumbHoverBrush! : _railThumbBrush!;
        context.DrawRectangle(thumbBrush, null, new RoundedRect(new Rect(thumbLeft, railTopY, thumbW, VisualRailThickness), 2.0));

        if (active)
        {
            double cy = railTopY + (VisualRailThickness * 0.5);
            context.DrawEllipse(thumbBrush, null, new Point(thumbLeft + 2.0, cy), 3.2, 3.2);
            context.DrawEllipse(thumbBrush, null, new Point(thumbLeft + thumbW - 2.0, cy), 3.2, 3.2);
        }
    }

    private void DrawHoverTooltip(
        DrawingContext context,
        InspectorScorePoint pt,
        double anchorX,
        double anchorY,
        Rect plotRect)
    {
        string deltaStr = pt.SafetyDelta == 0
            ? "0"
            : (pt.SafetyDelta > 0 ? $"+{pt.SafetyDelta}" : pt.SafetyDelta.ToString(CultureInfo.InvariantCulture));
        string line1 = $"{FormatElapsedMmSs(pt.ActiveElapsedSec)}  ({pt.EndUtc.ToLocalTime():HH:mm:ss})";
        string line2 = $"{pt.SafetyScore} / 100   Δ {deltaStr}";

        var t1 = new FormattedText(line1, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, _monoNormal, 10.5, _mutedBrush!);
        var t2 = new FormattedText(line2, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, _monoSemi, 11.5, GetTextBrush(GetBand(pt.SafetyScore)));

        double cardW = Math.Max(t1.Width, t2.Width) + 18.0;
        double cardH = t1.Height + t2.Height + 14.0;
        double tx = anchorX + 12.0;
        if (tx + cardW > plotRect.Right - 4.0)
        {
            tx = anchorX - cardW - 12.0;
        }

        tx = Math.Clamp(tx, plotRect.Left + 4.0, Math.Max(plotRect.Left + 4.0, plotRect.Right - cardW - 4.0));
        double ty = Math.Clamp(anchorY - (cardH * 0.5), plotRect.Top + 4.0, Math.Max(plotRect.Top + 4.0, plotRect.Bottom - cardH - 4.0));

        var cardRect = new Rect(tx, ty, cardW, cardH);
        context.DrawRectangle(_tooltipBgBrush!, _tooltipBorderPen!, new RoundedRect(cardRect, 7.0));
        context.DrawText(t1, new Point(tx + 9.0, ty + 6.0));
        context.DrawText(t2, new Point(tx + 9.0, ty + 8.0 + t1.Height));
    }

    private (Rect YRailHit, Rect XRailHit, Rect YLabelHit, Rect PlotRect, double PlotL, double PlotT, double PlotW, double PlotH) GetLayoutGeometry()
    {
        const double PadL = 48.0; // 14px left Y-rail hit zone + 34px Y-axis tick labels
        const double PadR = 20.0;
        const double PadT = 14.0;
        const double PadB = 34.0; // 18px X tick labels + 16px bottom slim X-rail
        double plotW = Math.Max(40.0, Bounds.Width - PadL - PadR);
        double plotH = Math.Max(40.0, Bounds.Height - PadT - PadB);

        var yRailHit = new Rect(0.0, PadT - 4.0, RailHitThickness, plotH + 8.0);
        var yLabelHit = new Rect(RailHitThickness, PadT, PadL - RailHitThickness, plotH);
        var xRailHit = new Rect(PadL - 4.0, PadT + plotH + 19.0, plotW + 8.0, RailHitThickness);
        var plotRect = new Rect(PadL, PadT, plotW, plotH);
        return (yRailHit, xRailHit, yLabelHit, plotRect, PadL, PadT, plotW, plotH);
    }

    private (double Top, double Bottom) GetYRailThumbBounds(double plotT, double plotH)
    {
        const double MinThumbH = 12.0;
        double topFrac = 1.0 - (Math.Clamp(_viewYMax, 0.0, 100.0) / 100.0);
        double botFrac = 1.0 - (Math.Clamp(_viewYMin, 0.0, 100.0) / 100.0);
        double top = plotT + (topFrac * plotH);
        double bot = plotT + (botFrac * plotH);
        if (bot - top < MinThumbH)
        {
            top = Math.Clamp(top, plotT, Math.Max(plotT, plotT + plotH - MinThumbH));
            bot = Math.Min(plotT + plotH, top + MinThumbH);
        }

        return (top, bot);
    }

    private (double Left, double Right) GetXRailThumbBounds(double plotL, double plotW)
    {
        const double MinThumbW = 14.0;
        double dur = Math.Max(1.0, DurationSeconds);
        double leftFrac = Math.Clamp(_viewXMin / dur, 0.0, 1.0);
        double rightFrac = Math.Clamp(_viewXMax / dur, 0.0, 1.0);
        double left = plotL + (leftFrac * plotW);
        double right = plotL + (rightFrac * plotW);
        if (right - left < MinThumbW)
        {
            left = Math.Clamp(left, plotL, Math.Max(plotL, plotL + plotW - MinThumbW));
            right = Math.Min(plotL + plotW, left + MinThumbW);
        }

        return (left, right);
    }

    private static double XOf(double sec, double xMin, double xMax, double plotL, double plotW) =>
        plotL + ((sec - xMin) / Math.Max(0.5, xMax - xMin) * plotW);

    private static double YOf(double score, double yMin, double yMax, double plotT, double plotH) =>
        plotT + ((yMax - Math.Clamp(score, 0.0, 100.0)) / Math.Max(1.0, yMax - yMin) * plotH);

    private double SecFromX(double x, double plotL, double plotW) =>
        _viewXMin + (Math.Clamp((x - plotL) / plotW, 0.0, 1.0) * Math.Max(0.5, _viewXMax - _viewXMin));

    private double ScoreFromY(double y, double plotT, double plotH) =>
        Math.Clamp(_viewYMax - (Math.Clamp((y - plotT) / plotH, 0.0, 1.0) * Math.Max(1.0, _viewYMax - _viewYMin)), 0.0, 100.0);

    private int HitTestPointBinarySearch(Point pos, double plotL, double plotT, double plotW, double plotH)
    {
        IReadOnlyList<InspectorScorePoint>? pts = Points;
        if (pts is null || pts.Count == 0 || pos.Y < plotT - 10.0 || pos.Y > plotT + plotH + 10.0)
        {
            return -1;
        }

        double targetSec = SecFromX(pos.X, plotL, plotW);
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
            double x = XOf(pts[i].ActiveElapsedSec, _viewXMin, _viewXMax, plotL, plotW);
            double dist = Math.Abs(pos.X - x);
            if (dist < bestDist)
            {
                bestDist = dist;
                best = i;
            }
        }

        return best;
    }

    private void NotifyViewChanged() => ViewStateChanged?.Invoke();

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
        Color lineStrongColor = ResolveColor("LineStrongBrush", Color.Parse("#CFD5E0"));
        Color mainBgColor = ResolveColor("MainBgBrush", Colors.White);
        Color accentColor = ResolveColor("AccentTextBrush", Color.Parse("#0066CC"));
        Color warnColor = ResolveColor("DotWarnBrush", Color.Parse("#D97706"));
        Color dangerColor = ResolveColor("DangerBrush", Color.Parse("#DC2626"));
        Color goodColor = ResolveColor("DotOnBrush", Color.Parse("#16A34A"));

        _mutedBrush = ResolveBrush("InkMutedBrush", Color.Parse("#8590A2"));
        _inkBrush = ResolveBrush("InkBrush", Color.Parse("#111827"));
        _dotFillBrush = new SolidColorBrush(mainBgColor);
        _tooltipBgBrush = new SolidColorBrush(Color.FromArgb(242, mainBgColor.R, mainBgColor.G, mainBgColor.B));
        _railTrackBrush = new SolidColorBrush(Color.FromArgb(145, lineColor.R, lineColor.G, lineColor.B));
        _railThumbBrush = new SolidColorBrush(Color.FromArgb(140, accentColor.R, accentColor.G, accentColor.B));
        _railThumbHoverBrush = new SolidColorBrush(accentColor);
        _boxZoomFillBrush = new SolidColorBrush(Color.FromArgb(30, accentColor.R, accentColor.G, accentColor.B));

        _goodFillBrush = new SolidColorBrush(Color.FromArgb(18, goodColor.R, goodColor.G, goodColor.B));
        _warnFillBrush = new SolidColorBrush(Color.FromArgb(18, warnColor.R, warnColor.G, warnColor.B));
        _dangerFillBrush = new SolidColorBrush(Color.FromArgb(18, dangerColor.R, dangerColor.G, dangerColor.B));

        _goodHaloBrush = new SolidColorBrush(Color.FromArgb(42, goodColor.R, goodColor.G, goodColor.B));
        _warnHaloBrush = new SolidColorBrush(Color.FromArgb(42, warnColor.R, warnColor.G, warnColor.B));
        _dangerHaloBrush = new SolidColorBrush(Color.FromArgb(42, dangerColor.R, dangerColor.G, dangerColor.B));

        _goodTextBrush = new SolidColorBrush(goodColor);
        _warnTextBrush = new SolidColorBrush(warnColor);
        _dangerTextBrush = new SolidColorBrush(dangerColor);

        _solidGridPen = new Pen(new SolidColorBrush(lineColor), 1.0);
        _dashedGridPen = new Pen(new SolidColorBrush(lineColor), 1.0, s_dashedGridStyle);
        _selectedGuidePen = new Pen(new SolidColorBrush(Color.FromArgb(145, accentColor.R, accentColor.G, accentColor.B)), 1.0, s_selectedGuideStyle);
        _hoverGuidePen = new Pen(new SolidColorBrush(Color.FromArgb(95, lineStrongColor.R, lineStrongColor.G, lineStrongColor.B)), 1.0, s_dashedGridStyle);
        _tooltipBorderPen = new Pen(new SolidColorBrush(lineStrongColor), 1.0);
        _boxZoomBorderPen = new Pen(new SolidColorBrush(accentColor), 1.15, s_boxZoomDashStyle);

        _goodLinePen = new Pen(_goodTextBrush, 2.0, lineCap: PenLineCap.Round);
        _warnLinePen = new Pen(_warnTextBrush, 2.0, lineCap: PenLineCap.Round);
        _dangerLinePen = new Pen(_dangerTextBrush, 2.0, lineCap: PenLineCap.Round);

        _goodDotPen = new Pen(_goodTextBrush, 1.9);
        _warnDotPen = new Pen(_warnTextBrush, 1.9);
        _dangerDotPen = new Pen(_dangerTextBrush, 1.9);

        FontFamily monoFont = ResolveFontFamily("MonoFontFamily", "Cascadia Mono, Consolas");
        FontFamily appFont = ResolveFontFamily("AppFontFamily", "Inter, Microsoft YaHei UI, Segoe UI");
        _monoNormal = new Typeface(monoFont, FontStyle.Normal, FontWeight.Normal);
        _monoSemi = new Typeface(monoFont, FontStyle.Normal, FontWeight.SemiBold);
        _appNormal = new Typeface(appFont, FontStyle.Normal, FontWeight.Normal);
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
