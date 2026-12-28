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
/// Zoomed density histogram strip + time ruler + Premiere-style draggable playhead handle for the T2 Timeline tab.
/// Supports smooth 60 fps playhead scrubbing (0 IPC during drag, 1 seek on release), brush-drag region zoom,
/// mouse-wheel viewport zoom around cursor X, and double-click overview reset. Coverage gap shading is omitted (P2).
/// </summary>
public sealed class TimelineGanttCanvas : Control
{
    public const double ProcessLabelColumnWidth = 172.0;

    public static readonly StyledProperty<IReadOnlyList<TimelineDensityBucketDto>?> BucketsProperty =
        AvaloniaProperty.Register<TimelineGanttCanvas, IReadOnlyList<TimelineDensityBucketDto>?>(nameof(Buckets));

    public static readonly StyledProperty<double> DurationSecondsProperty =
        AvaloniaProperty.Register<TimelineGanttCanvas, double>(nameof(DurationSeconds), 60.0);

    public static readonly StyledProperty<double> ViewFromSecondsProperty =
        AvaloniaProperty.Register<TimelineGanttCanvas, double>(nameof(ViewFromSeconds), 0.0);

    public static readonly StyledProperty<double> ViewToSecondsProperty =
        AvaloniaProperty.Register<TimelineGanttCanvas, double>(nameof(ViewToSeconds), 60.0);

    public static readonly StyledProperty<double> PlayheadSecondsProperty =
        AvaloniaProperty.Register<TimelineGanttCanvas, double>(nameof(PlayheadSeconds), 0.0);

    public static readonly StyledProperty<double> TrackRightInsetProperty =
        AvaloniaProperty.Register<TimelineGanttCanvas, double>(nameof(TrackRightInset), 10.0);

    public static readonly StyledProperty<DateTimeOffset?> SessionStartUtcProperty =
        AvaloniaProperty.Register<TimelineGanttCanvas, DateTimeOffset?>(nameof(SessionStartUtc));

    private enum InteractionMode
    {
        None = 0,
        ScrubPlayhead = 1,
        BrushSelectRange = 2,
    }

    private const double RulerHeight = 22.0;
    private const double PlayheadHitHalfWidth = 10.0;
    private const double BrushDragThresholdPx = 6.0;

    private static readonly double[] s_ticks = [0.0, 0.25, 0.50, 0.75, 1.0];
    private static readonly Cursor s_handCursor = new(StandardCursorType.Hand);
    private static readonly Cursor s_scrubCursor = new(StandardCursorType.SizeWestEast);
    private static readonly Cursor s_arrowCursor = new(StandardCursorType.Arrow);

    public event Action<TimelineDensityBucketDto>? BucketClicked;

    public event Action<double>? PlayheadChanged;

    public event Action<double>? PlayheadCommitted;

    public event Action<double, double>? ViewportZoomRequested;

    public event Action? OverviewResetRequested;

    private InteractionMode _interactionMode;
    private Point _pressPoint;
    private double _brushAnchorSec;
    private double _brushCurrentSec;
    private bool _didBrushDrag;
    private long _lastClickTimestamp;
    private int _hoveredBucketIndex = -1;

    private ThemeVariant? _cachedTheme;
    private double _cachedScaling;
    private string? _cachedCulture;
    private TopLevel? _topLevel;

    private IBrush? _subtleBgBrush;
    private IBrush? _accentBarBrush;
    private IBrush? _accentHoverBrush;
    private IBrush? _warnBarBrush;
    private IBrush? _dangerBarBrush;
    private IBrush? _brushFillBrush;
    private Pen? _brushBorderPen;
    private IBrush? _playheadCapBrush;
    private Pen? _playheadCapOutlinePen;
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
            ViewFromSecondsProperty,
            ViewToSecondsProperty,
            PlayheadSecondsProperty,
            TrackRightInsetProperty,
            SessionStartUtcProperty);
    }

    public TimelineGanttCanvas()
    {
        ClipToBounds = true;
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

    public DateTimeOffset? SessionStartUtc
    {
        get => GetValue(SessionStartUtcProperty);
        set => SetValue(SessionStartUtcProperty, value);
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
        Point pos = e.GetPosition(this);
        if (!TryGetTrackBounds(out double trackX, out double trackW))
        {
            return;
        }

        if (_interactionMode == InteractionMode.ScrubPlayhead)
        {
            double sec = XToViewSeconds(pos.X, trackX, trackW);
            PlayheadSeconds = sec;
            PlayheadChanged?.Invoke(sec);
            e.Handled = true;
            return;
        }

        if (_interactionMode == InteractionMode.BrushSelectRange)
        {
            if (!_didBrushDrag && Math.Abs(pos.X - _pressPoint.X) >= BrushDragThresholdPx)
            {
                _didBrushDrag = true;
            }

            if (_didBrushDrag)
            {
                _brushCurrentSec = XToViewSeconds(pos.X, trackX, trackW);
                InvalidateVisual();
            }

            e.Handled = true;
            return;
        }

        if (pos.X >= trackX && pos.X <= trackX + trackW)
        {
            double playheadX = ViewSecondsToX(PlayheadSeconds, trackX, trackW);
            bool nearPlayhead = Math.Abs(pos.X - playheadX) <= PlayheadHitHalfWidth;
            if (pos.Y < RulerHeight + 2.0 || nearPlayhead)
            {
                Cursor = s_scrubCursor;
                if (_hoveredBucketIndex != -1)
                {
                    _hoveredBucketIndex = -1;
                    ToolTip.SetTip(this, null);
                    InvalidateVisual();
                }

                return;
            }
        }

        int idx = HitTestBucket(pos, trackX, trackW);
        if (idx != _hoveredBucketIndex)
        {
            _hoveredBucketIndex = idx;
            Cursor = idx >= 0 ? s_handCursor : s_arrowCursor;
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
        if (_interactionMode == InteractionMode.None)
        {
            Cursor = s_arrowCursor;
            if (_hoveredBucketIndex != -1)
            {
                _hoveredBucketIndex = -1;
                ToolTip.SetTip(this, null);
                InvalidateVisual();
            }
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
        if (!TryGetTrackBounds(out double trackX, out double trackW))
        {
            return;
        }

        if (pos.X < trackX || pos.X > trackX + trackW)
        {
            return;
        }

        long nowMs = Environment.TickCount64;
        if (e.ClickCount >= 2 || (nowMs - _lastClickTimestamp) < 340)
        {
            _lastClickTimestamp = 0;
            _interactionMode = InteractionMode.None;
            OverviewResetRequested?.Invoke();
            e.Handled = true;
            return;
        }

        _lastClickTimestamp = nowMs;
        _pressPoint = pos;

        double playheadX = ViewSecondsToX(PlayheadSeconds, trackX, trackW);
        bool onRulerOrNeedle = pos.Y < RulerHeight + 2.0
            || Math.Abs(pos.X - playheadX) <= PlayheadHitHalfWidth;

        if (onRulerOrNeedle)
        {
            _interactionMode = InteractionMode.ScrubPlayhead;
            double sec = XToViewSeconds(pos.X, trackX, trackW);
            PlayheadSeconds = sec;
            PlayheadChanged?.Invoke(sec);
            Cursor = s_scrubCursor;
            e.Pointer.Capture(this);
            e.Handled = true;
            return;
        }

        _interactionMode = InteractionMode.BrushSelectRange;
        _brushAnchorSec = XToViewSeconds(pos.X, trackX, trackW);
        _brushCurrentSec = _brushAnchorSec;
        _didBrushDrag = false;
        e.Pointer.Capture(this);
        e.Handled = true;
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        if (_interactionMode == InteractionMode.None)
        {
            return;
        }

        InteractionMode finished = _interactionMode;
        bool wasBrush = _didBrushDrag;
        _interactionMode = InteractionMode.None;
        _didBrushDrag = false;
        Cursor = s_arrowCursor;

        if (Equals(e.Pointer.Captured, this))
        {
            e.Pointer.Capture(null);
        }

        if (finished == InteractionMode.ScrubPlayhead)
        {
            PlayheadCommitted?.Invoke(PlayheadSeconds);
            e.Handled = true;
            return;
        }

        if (finished == InteractionMode.BrushSelectRange)
        {
            InvalidateVisual();
            if (wasBrush)
            {
                double dur = Math.Max(1.0, DurationSeconds);
                double minSpan = Math.Min(1.0, dur * 0.05);
                double from = Math.Min(_brushAnchorSec, _brushCurrentSec);
                double to = Math.Max(_brushAnchorSec, _brushCurrentSec);
                if (to - from < minSpan)
                {
                    to = Math.Min(dur, from + minSpan);
                    from = Math.Max(0.0, to - minSpan);
                }

                ViewportZoomRequested?.Invoke(from, to);
            }
            else if (TryGetTrackBounds(out double trackX, out double trackW))
            {
                Point pos = e.GetPosition(this);
                int idx = HitTestBucket(pos, trackX, trackW);
                if (idx >= 0 && Buckets is { } buckets && idx < buckets.Count)
                {
                    BucketClicked?.Invoke(buckets[idx]);
                }
                else
                {
                    // Click on empty strip space moves playhead directly.
                    double sec = XToViewSeconds(pos.X, trackX, trackW);
                    PlayheadSeconds = sec;
                    PlayheadChanged?.Invoke(sec);
                    PlayheadCommitted?.Invoke(sec);
                }
            }

            e.Handled = true;
        }
    }

    protected override void OnPointerCaptureLost(PointerCaptureLostEventArgs e)
    {
        base.OnPointerCaptureLost(e);
        _interactionMode = InteractionMode.None;
        _didBrushDrag = false;
        Cursor = s_arrowCursor;
        InvalidateVisual();
    }

    protected override void OnPointerWheelChanged(PointerWheelEventArgs e)
    {
        base.OnPointerWheelChanged(e);
        Point pos = e.GetPosition(this);
        if (!TryGetTrackBounds(out double trackX, out double trackW) || pos.X < trackX || pos.X > trackX + trackW)
        {
            return;
        }

        double deltaY = e.Delta.Y;
        if (Math.Abs(deltaY) < 0.0001)
        {
            return;
        }

        double dur = Math.Max(1.0, DurationSeconds);
        double curFrom = Math.Clamp(ViewFromSeconds, 0.0, dur);
        double curTo = Math.Clamp(ViewToSeconds, Math.Min(dur, curFrom + 0.5), dur);
        double curSpan = Math.Max(0.5, curTo - curFrom);
        double minSpan = Math.Min(1.0, dur);

        double factor = deltaY > 0 ? 1.0 / 1.24 : 1.24;
        double nextSpan = Math.Clamp(curSpan * factor, minSpan, dur);
        double anchorFrac = Math.Clamp((pos.X - trackX) / trackW, 0.0, 1.0);
        double anchorSec = curFrom + (anchorFrac * curSpan);

        double nextFrom = Math.Clamp(anchorSec - (anchorFrac * nextSpan), 0.0, Math.Max(0.0, dur - nextSpan));
        double nextTo = Math.Min(dur, nextFrom + nextSpan);
        if (Math.Abs(nextFrom - curFrom) < 0.01 && Math.Abs(nextTo - curTo) < 0.01)
        {
            e.Handled = true;
            return;
        }

        ViewportZoomRequested?.Invoke(nextFrom, nextTo);
        e.Handled = true;
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);
        if (!TryGetTrackBounds(out double trackX, out double trackW) || Bounds.Height < 30.0)
        {
            return;
        }

        // Transparent hit-test fill across full Bounds so Avalonia 12 routes clicks/drags across
        // the entire top 22px ruler and ±10px playhead hit margin without falling through.
        context.FillRectangle(Brushes.Transparent, new Rect(Bounds.Size));
        EnsureRenderCache();

        double dur = Math.Max(1.0, DurationSeconds);
        double viewFrom = Math.Clamp(ViewFromSeconds, 0.0, dur);
        double viewTo = Math.Clamp(ViewToSeconds, Math.Min(dur, viewFrom + 0.25), dur);
        double viewSpan = Math.Max(0.25, viewTo - viewFrom);

        const double RulerY = 2.0;
        const double StripTop = 22.0;
        double stripH = Math.Max(16.0, Bounds.Height - StripTop - 4.0);

        double XOf(double sec) => trackX + (Math.Clamp((sec - viewFrom) / viewSpan, 0.0, 1.0) * trackW);

        // Process column header label
        var hdrTitle = new FormattedText(
            Loc.Instance.InspectorColProcessName,
            CultureInfo.CurrentCulture,
            FlowDirection.LeftToRight,
            _labelFace,
            12.0,
            _inkSecondaryBrush!);
        context.DrawText(hdrTitle, new Point(6.0, RulerY));

        // Zoomed time ruler ticks
        bool subSecond = viewSpan < 10.0;
        for (int i = 0; i < s_ticks.Length; i++)
        {
            double f = s_ticks[i];
            double sec = viewFrom + (f * viewSpan);
            double x = trackX + (f * trackW);
            string lbl = subSecond ? FormatMmSsTenths(sec) : FormatMmSs(sec);
            var tt = new FormattedText(lbl, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, _monoFace, 10.5, _mutedBrush!);
            double tx = i == 0 ? x : (i == s_ticks.Length - 1 ? x - tt.Width : x - (tt.Width / 2.0));
            context.DrawText(tt, new Point(Math.Clamp(tx, trackX, Math.Max(trackX, (trackX + trackW) - tt.Width)), RulerY));
        }

        // Histogram background well
        var stripRect = new Rect(trackX, StripTop, trackW, stripH);
        context.DrawRectangle(_subtleBgBrush!, null, new RoundedRect(stripRect, 4.0));

        // Density bars mapped strictly onto zoomed [viewFrom, viewTo] viewport (zero coverage gap shading - P2).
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

            DateTimeOffset? sessStart = SessionStartUtc;
            double fallbackSlotSec = dur / count;

            for (int i = 0; i < count; i++)
            {
                TimelineDensityBucketDto b = buckets[i];
                if (b.TotalCount <= 0)
                {
                    continue;
                }

                double bs;
                double be;
                if (sessStart.HasValue)
                {
                    bs = (b.StartUtc - sessStart.Value).TotalSeconds;
                    be = Math.Max(bs + 0.1, (b.EndUtc - sessStart.Value).TotalSeconds);
                }
                else
                {
                    bs = i * fallbackSlotSec;
                    be = (i + 1) * fallbackSlotSec;
                }

                if (be < viewFrom || bs > viewTo)
                {
                    continue;
                }

                double x0 = XOf(Math.Max(bs, viewFrom));
                double x1 = XOf(Math.Min(be, viewTo));
                double barW = Math.Max(1.5, (x1 - x0) - 1.0);

                double normH = Math.Sqrt((double)b.TotalCount / maxCount);
                double barH = Math.Max(3.0, normH * (stripH - 4.0));
                double by = StripTop + stripH - barH - 1.0;

                IBrush brush = b.MaxSeverity >= TelemetrySignalSeverity.Critical
                    ? _dangerBarBrush!
                    : b.MaxSeverity >= TelemetrySignalSeverity.Medium
                        ? _warnBarBrush!
                        : (i == _hoveredBucketIndex ? _accentHoverBrush! : _accentBarBrush!);

                context.DrawRectangle(brush, null, new RoundedRect(new Rect(x0, by, barW, barH), 1.5));
            }
        }

        // Active brush-drag range preview
        if (_interactionMode == InteractionMode.BrushSelectRange && _didBrushDrag)
        {
            double bx0 = XOf(Math.Min(_brushAnchorSec, _brushCurrentSec));
            double bx1 = XOf(Math.Max(_brushAnchorSec, _brushCurrentSec));
            var selRect = new Rect(bx0, StripTop, Math.Max(2.0, bx1 - bx0), stripH);
            context.DrawRectangle(_brushFillBrush!, _brushBorderPen!, new RoundedRect(selRect, 2.0));
        }

        // Premiere-style crimson Playhead cap in the top ruler (needle continues smoothly via TimelinePlayheadOverlay).
        double playhead = PlayheadSeconds;
        if (playhead >= viewFrom - 0.001 && playhead <= viewTo + 0.001)
        {
            double px = Math.Floor(XOf(playhead)) + 0.5;
            var cap = new StreamGeometry();
            using (StreamGeometryContext gc = cap.Open())
            {
                gc.BeginFigure(new Point(px - 5.5, 11.0), isFilled: true);
                gc.LineTo(new Point(px + 5.5, 11.0));
                gc.LineTo(new Point(px + 5.5, 16.0));
                gc.LineTo(new Point(px, 21.0));
                gc.LineTo(new Point(px - 5.5, 16.0));
                gc.EndFigure(isClosed: true);
            }

            context.DrawGeometry(_playheadCapBrush!, _playheadCapOutlinePen!, cap);
        }

        context.DrawLine(_baselinePen!, new Point(0.0, Bounds.Height - 0.5), new Point(Bounds.Width, Bounds.Height - 0.5));
    }

    private bool TryGetTrackBounds(out double trackX, out double trackW)
    {
        trackX = ProcessLabelColumnWidth + 10.0;
        double rightInset = Math.Max(4.0, TrackRightInset);
        trackW = Bounds.Width - trackX - rightInset;
        return trackW >= 20.0;
    }

    private double XToViewSeconds(double x, double trackX, double trackW)
    {
        double dur = Math.Max(1.0, DurationSeconds);
        double viewFrom = Math.Clamp(ViewFromSeconds, 0.0, dur);
        double viewTo = Math.Clamp(ViewToSeconds, Math.Min(dur, viewFrom + 0.25), dur);
        double frac = Math.Clamp((x - trackX) / trackW, 0.0, 1.0);
        return viewFrom + (frac * (viewTo - viewFrom));
    }

    private double ViewSecondsToX(double sec, double trackX, double trackW)
    {
        double dur = Math.Max(1.0, DurationSeconds);
        double viewFrom = Math.Clamp(ViewFromSeconds, 0.0, dur);
        double viewTo = Math.Clamp(ViewToSeconds, Math.Min(dur, viewFrom + 0.25), dur);
        double span = Math.Max(0.25, viewTo - viewFrom);
        return trackX + (Math.Clamp((sec - viewFrom) / span, 0.0, 1.0) * trackW);
    }

    private int HitTestBucket(Point pos, double trackX, double trackW)
    {
        IReadOnlyList<TimelineDensityBucketDto>? buckets = Buckets;
        if (buckets is null || buckets.Count == 0 || pos.X < trackX || pos.X > trackX + trackW || pos.Y < RulerHeight)
        {
            return -1;
        }

        int count = Math.Min(buckets.Count, 256);
        double sec = XToViewSeconds(pos.X, trackX, trackW);
        DateTimeOffset? sessStart = SessionStartUtc;

        if (sessStart.HasValue)
        {
            for (int i = 0; i < count; i++)
            {
                TimelineDensityBucketDto b = buckets[i];
                if (b.TotalCount <= 0)
                {
                    continue;
                }

                double bs = (b.StartUtc - sessStart.Value).TotalSeconds;
                double be = (b.EndUtc - sessStart.Value).TotalSeconds;
                if (sec >= bs && sec <= be)
                {
                    return i;
                }
            }

            return -1;
        }

        double dur = Math.Max(1.0, DurationSeconds);
        int idx = (int)((sec / dur) * count);
        return idx >= 0 && idx < count && buckets[idx].TotalCount > 0 ? idx : -1;
    }

    private static string FormatMmSs(double totalSeconds)
    {
        int total = Math.Max(0, (int)Math.Round(totalSeconds));
        return string.Create(CultureInfo.InvariantCulture, $"{total / 60:00}:{total % 60:00}");
    }

    private static string FormatMmSsTenths(double totalSeconds)
    {
        double clamped = Math.Max(0.0, totalSeconds);
        int mins = (int)(clamped / 60.0);
        double rem = clamped - (mins * 60.0);
        return string.Create(CultureInfo.InvariantCulture, $"{mins:00}:{rem:00.0}");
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
        Color mainBg = ResolveColor("MainBgBrush", Color.Parse("#FFFFFF"));
        Color lineColor = ResolveColor("LineBrush", Color.Parse("#E5E8EE"));
        Color accentColor = ResolveColor("AccentTextBrush", Color.Parse("#0066CC"));
        Color warnColor = ResolveColor("DotWarnBrush", Color.Parse("#D97706"));
        Color dangerColor = ResolveColor("DangerBrush", Color.Parse("#DC2626"));

        _subtleBgBrush = new SolidColorBrush(subtleBg);
        _accentBarBrush = new SolidColorBrush(Color.FromArgb(168, accentColor.R, accentColor.G, accentColor.B));
        _accentHoverBrush = new SolidColorBrush(accentColor);
        _warnBarBrush = new SolidColorBrush(warnColor);
        _dangerBarBrush = new SolidColorBrush(dangerColor);
        _brushFillBrush = new SolidColorBrush(Color.FromArgb(46, accentColor.R, accentColor.G, accentColor.B));
        _brushBorderPen = new Pen(new SolidColorBrush(accentColor), 1.25);
        _playheadCapBrush = new SolidColorBrush(dangerColor);
        _playheadCapOutlinePen = new Pen(new SolidColorBrush(mainBg), 1.0);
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
