using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Styling;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Controls;

/// <summary>
/// Slim 20 px full-session overview density minimap for the T2 dual-layer video-editor timeline.
/// Displays the entire session density distribution alongside a draggable/resizable viewport window
/// and a crimson playhead hairline. Clicking the dimmed mask outside the viewport or double-clicking
/// resets smoothly back to the full session overview.
/// </summary>
public sealed class TimelineMinimapCanvas : Control
{
    public static readonly StyledProperty<IReadOnlyList<TimelineDensityBucketDto>?> OverviewBucketsProperty =
        AvaloniaProperty.Register<TimelineMinimapCanvas, IReadOnlyList<TimelineDensityBucketDto>?>(nameof(OverviewBuckets));

    public static readonly StyledProperty<double> DurationSecondsProperty =
        AvaloniaProperty.Register<TimelineMinimapCanvas, double>(nameof(DurationSeconds), 60.0);

    public static readonly StyledProperty<double> ViewFromSecondsProperty =
        AvaloniaProperty.Register<TimelineMinimapCanvas, double>(nameof(ViewFromSeconds), 0.0);

    public static readonly StyledProperty<double> ViewToSecondsProperty =
        AvaloniaProperty.Register<TimelineMinimapCanvas, double>(nameof(ViewToSeconds), 60.0);

    public static readonly StyledProperty<double> PlayheadSecondsProperty =
        AvaloniaProperty.Register<TimelineMinimapCanvas, double>(nameof(PlayheadSeconds), 0.0);

    public static readonly StyledProperty<double> TrackRightInsetProperty =
        AvaloniaProperty.Register<TimelineMinimapCanvas, double>(nameof(TrackRightInset), 10.0);

    public static readonly StyledProperty<DateTimeOffset?> SessionStartUtcProperty =
        AvaloniaProperty.Register<TimelineMinimapCanvas, DateTimeOffset?>(nameof(SessionStartUtc));

    private enum DragMode
    {
        None = 0,
        MoveWindow = 1,
        ResizeLeft = 2,
        ResizeRight = 3,
        SweepOrResetMask = 4,
    }

    private const double HandleHitWidth = 7.0;
    private const double DragThresholdPx = 4.0;

    private static readonly Cursor s_sizeWeCursor = new(StandardCursorType.SizeWestEast);
    private static readonly Cursor s_handCursor = new(StandardCursorType.Hand);
    private static readonly Cursor s_arrowCursor = new(StandardCursorType.Arrow);

    private DragMode _dragMode;
    private Point _dragStartPoint;
    private double _dragStartFrom;
    private double _dragStartTo;
    private double _dragAnchorSec;
    private bool _didMovePastThreshold;
    private bool _dragStartedZoomed;
    private long _lastClickTimestamp;

    private ThemeVariant? _cachedTheme;
    private double _cachedScaling;
    private TopLevel? _topLevel;

    private IBrush? _wellBrush;
    private IBrush? _maskBrush;
    private IBrush? _windowFillBrush;
    private Pen? _windowBorderPen;
    private IBrush? _handleBrush;
    private IBrush? _accentBarBrush;
    private IBrush? _warnBarBrush;
    private IBrush? _dangerBarBrush;
    private Pen? _playheadPen;
    private IBrush? _mutedBrush;
    private Typeface _monoFace;

    public event Action<double, double>? ViewportRangeChanged;

    public event Action<double, double>? ViewportRangeCommitted;

    public event Action? OverviewResetRequested;

    static TimelineMinimapCanvas()
    {
        AffectsRender<TimelineMinimapCanvas>(
            OverviewBucketsProperty,
            DurationSecondsProperty,
            ViewFromSecondsProperty,
            ViewToSecondsProperty,
            PlayheadSecondsProperty,
            TrackRightInsetProperty,
            SessionStartUtcProperty);
    }

    public TimelineMinimapCanvas()
    {
        ClipToBounds = true;
    }

    public IReadOnlyList<TimelineDensityBucketDto>? OverviewBuckets
    {
        get => GetValue(OverviewBucketsProperty);
        set => SetValue(OverviewBucketsProperty, value);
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

    protected override Size MeasureOverride(Size availableSize) =>
        new(double.IsInfinity(availableSize.Width) ? 640.0 : availableSize.Width, 20.0);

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

        // Double-click resets cleanly back to full overview.
        long nowMs = Environment.TickCount64;
        if (e.ClickCount >= 2 || (nowMs - _lastClickTimestamp) < 340)
        {
            _lastClickTimestamp = 0;
            _dragMode = DragMode.None;
            OverviewResetRequested?.Invoke();
            e.Handled = true;
            return;
        }

        _lastClickTimestamp = nowMs;

        double dur = Math.Max(1.0, DurationSeconds);
        double viewFrom = Math.Clamp(ViewFromSeconds, 0.0, dur);
        double viewTo = Math.Clamp(ViewToSeconds, Math.Min(dur, viewFrom + 0.5), dur);
        (double vx0, double vx1) = GetViewportFrameBounds(trackX, trackW, viewFrom, viewTo, dur);
        bool isZoomed = viewFrom > 0.25 || viewTo < dur - 0.25;
        double effectiveHandle = Math.Min(HandleHitWidth, (vx1 - vx0) * 0.3);

        _dragStartPoint = pos;
        _dragStartFrom = viewFrom;
        _dragStartTo = viewTo;
        _dragAnchorSec = Math.Clamp(((pos.X - trackX) / trackW) * dur, 0.0, dur);
        _didMovePastThreshold = false;
        _dragStartedZoomed = isZoomed;

        if (Math.Abs(pos.X - vx0) <= effectiveHandle)
        {
            _dragMode = DragMode.ResizeLeft;
        }
        else if (Math.Abs(pos.X - vx1) <= effectiveHandle)
        {
            _dragMode = DragMode.ResizeRight;
        }
        else if (isZoomed && pos.X > vx0 && pos.X < vx1)
        {
            _dragMode = DragMode.MoveWindow;
        }
        else
        {
            _dragMode = DragMode.SweepOrResetMask;
        }

        e.Pointer.Capture(this);
        e.Handled = true;
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        Point pos = e.GetPosition(this);
        if (!TryGetTrackBounds(out double trackX, out double trackW))
        {
            return;
        }

        double dur = Math.Max(1.0, DurationSeconds);
        double minSpan = Math.Min(1.0, dur * 0.08);

        if (_dragMode == DragMode.None)
        {
            if (pos.X < trackX || pos.X > trackX + trackW)
            {
                Cursor = s_arrowCursor;
                return;
            }

            double viewFrom = Math.Clamp(ViewFromSeconds, 0.0, dur);
            double viewTo = Math.Clamp(ViewToSeconds, Math.Min(dur, viewFrom + 0.5), dur);
            (double vx0, double vx1) = GetViewportFrameBounds(trackX, trackW, viewFrom, viewTo, dur);
            bool isZoomed = viewFrom > 0.25 || viewTo < dur - 0.25;
            double effectiveHandle = Math.Min(HandleHitWidth, (vx1 - vx0) * 0.3);

            if (Math.Abs(pos.X - vx0) <= effectiveHandle || Math.Abs(pos.X - vx1) <= effectiveHandle)
            {
                Cursor = s_sizeWeCursor;
            }
            else if (isZoomed && pos.X > vx0 && pos.X < vx1)
            {
                Cursor = s_handCursor;
            }
            else
            {
                Cursor = s_arrowCursor;
            }

            return;
        }

        double dx = pos.X - _dragStartPoint.X;
        if (!_didMovePastThreshold && Math.Abs(dx) >= DragThresholdPx)
        {
            _didMovePastThreshold = true;
        }

        if (!_didMovePastThreshold)
        {
            e.Handled = true;
            return;
        }

        double secAtCursor = Math.Clamp(((pos.X - trackX) / trackW) * dur, 0.0, dur);
        double nextFrom = _dragStartFrom;
        double nextTo = _dragStartTo;

        switch (_dragMode)
        {
            case DragMode.ResizeLeft:
                nextFrom = Math.Clamp(secAtCursor, 0.0, Math.Max(0.0, _dragStartTo - minSpan));
                break;

            case DragMode.ResizeRight:
                nextTo = Math.Clamp(secAtCursor, Math.Min(dur, _dragStartFrom + minSpan), dur);
                break;

            case DragMode.MoveWindow:
            {
                double span = _dragStartTo - _dragStartFrom;
                double deltaSec = (dx / trackW) * dur;
                nextFrom = Math.Clamp(_dragStartFrom + deltaSec, 0.0, Math.Max(0.0, dur - span));
                nextTo = nextFrom + span;
                break;
            }

            case DragMode.SweepOrResetMask:
            {
                double a = Math.Min(_dragAnchorSec, secAtCursor);
                double b = Math.Max(_dragAnchorSec, secAtCursor);
                if (b - a < minSpan)
                {
                    b = Math.Min(dur, a + minSpan);
                    a = Math.Max(0.0, b - minSpan);
                }

                nextFrom = a;
                nextTo = b;
                break;
            }
        }

        ViewFromSeconds = nextFrom;
        ViewToSeconds = nextTo;
        ViewportRangeChanged?.Invoke(nextFrom, nextTo);
        e.Handled = true;
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        if (_dragMode == DragMode.None)
        {
            return;
        }

        DragMode completedMode = _dragMode;
        bool moved = _didMovePastThreshold;
        _dragMode = DragMode.None;
        _didMovePastThreshold = false;

        if (Equals(e.Pointer.Captured, this))
        {
            e.Pointer.Capture(null);
        }

        if (completedMode == DragMode.SweepOrResetMask && !moved)
        {
            // Crisp click (<4 px) on dimmed mask returns cleanly to full overview ONLY when zoomed.
            if (_dragStartedZoomed)
            {
                OverviewResetRequested?.Invoke();
            }
        }
        else if (moved)
        {
            ViewportRangeCommitted?.Invoke(ViewFromSeconds, ViewToSeconds);
        }

        e.Handled = true;
    }

    protected override void OnPointerCaptureLost(PointerCaptureLostEventArgs e)
    {
        base.OnPointerCaptureLost(e);
        _dragMode = DragMode.None;
        _didMovePastThreshold = false;
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);
        if (!TryGetTrackBounds(out double trackX, out double trackW) || Bounds.Height < 12.0)
        {
            return;
        }

        // Transparent hit-test fill across full 20px Bounds so top/bottom 3px margins stay interactive.
        context.FillRectangle(Brushes.Transparent, new Rect(Bounds.Size));
        EnsureRenderCache();

        double dur = Math.Max(1.0, DurationSeconds);
        double viewFrom = Math.Clamp(ViewFromSeconds, 0.0, dur);
        double viewTo = Math.Clamp(ViewToSeconds, Math.Min(dur, viewFrom + 0.25), dur);
        double top = 3.0;
        double barH = Math.Max(10.0, Bounds.Height - 6.0);

        double XOf(double sec) => trackX + ((Math.Clamp(sec, 0.0, dur) / dur) * trackW);

        // Quiet total duration readout in left label gutter.
        string durText = FormatMmSs(dur);
        var durFt = new FormattedText(durText, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, _monoFace, 10.5, _mutedBrush!);
        double durX = Math.Max(6.0, TimelineGanttCanvas.ProcessLabelColumnWidth - durFt.Width - 6.0);
        context.DrawText(durFt, new Point(durX, (Bounds.Height - durFt.Height) * 0.5));

        // Slim recessed overview well.
        var wellRect = new Rect(trackX, top, trackW, barH);
        context.DrawRectangle(_wellBrush!, null, new RoundedRect(wellRect, 3.0));

        // Full-session mini density bars.
        IReadOnlyList<TimelineDensityBucketDto>? buckets = OverviewBuckets;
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
            double fallbackSlotW = trackW / count;
            for (int i = 0; i < count; i++)
            {
                TimelineDensityBucketDto b = buckets[i];
                if (b.TotalCount <= 0)
                {
                    continue;
                }

                double bx;
                double bw;
                if (sessStart.HasValue)
                {
                    double bs = (b.StartUtc - sessStart.Value).TotalSeconds;
                    double be = (b.EndUtc - sessStart.Value).TotalSeconds;
                    bx = XOf(bs);
                    bw = Math.Max(1.25, XOf(be) - bx - 0.5);
                }
                else
                {
                    bx = trackX + (i * fallbackSlotW);
                    bw = Math.Max(1.25, fallbackSlotW - 0.5);
                }

                double norm = Math.Sqrt((double)b.TotalCount / maxCount);
                double h = Math.Max(2.0, norm * (barH - 3.0));
                double by = top + barH - h - 1.0;

                IBrush brush = b.MaxSeverity >= TelemetrySignalSeverity.Critical
                    ? _dangerBarBrush!
                    : b.MaxSeverity >= TelemetrySignalSeverity.Medium
                        ? _warnBarBrush!
                        : _accentBarBrush!;

                context.DrawRectangle(brush, null, new Rect(bx, by, bw, h));
            }
        }

        // Dimmed masks outside zoomed viewport window.
        (double vx0, double vx1) = GetViewportFrameBounds(trackX, trackW, viewFrom, viewTo, dur);
        bool isZoomed = viewFrom > 0.25 || viewTo < dur - 0.25;
        if (isZoomed)
        {
            if (vx0 > trackX + 0.5)
            {
                context.DrawRectangle(_maskBrush!, null, new Rect(trackX, top, vx0 - trackX, barH));
            }

            if (vx1 < trackX + trackW - 0.5)
            {
                context.DrawRectangle(_maskBrush!, null, new Rect(vx1, top, (trackX + trackW) - vx1, barH));
            }
        }

        // Active viewport frame + subtle 2.5 px edge grip ticks (clamped inside track bounds).
        double frameW = Math.Max(10.0, vx1 - vx0);
        var frameRect = new Rect(vx0, top, frameW, barH);
        context.DrawRectangle(isZoomed ? _windowFillBrush : null, _windowBorderPen!, new RoundedRect(frameRect, 2.5));

        double gripH = Math.Max(6.0, barH - 6.0);
        double gripY = top + ((barH - gripH) * 0.5);
        context.DrawRectangle(_handleBrush!, null, new RoundedRect(new Rect(vx0 - 1.0, gripY, 2.5, gripH), 1.0));
        context.DrawRectangle(_handleBrush!, null, new RoundedRect(new Rect(vx0 + frameW - 1.5, gripY, 2.5, gripH), 1.0));

        // Playhead hairline indicator on minimap.
        double px = Math.Floor(XOf(PlayheadSeconds)) + 0.5;
        context.DrawLine(_playheadPen!, new Point(px, 1.0), new Point(px, Bounds.Height - 1.0));
    }

    private static (double Left, double Right) GetViewportFrameBounds(
        double trackX,
        double trackW,
        double viewFrom,
        double viewTo,
        double dur)
    {
        const double MinFrameW = 10.0;
        double vx0 = trackX + ((Math.Clamp(viewFrom, 0.0, dur) / dur) * trackW);
        double vx1 = trackX + ((Math.Clamp(viewTo, 0.0, dur) / dur) * trackW);
        if (vx1 - vx0 < MinFrameW)
        {
            vx0 = Math.Clamp(vx0, trackX, Math.Max(trackX, trackX + trackW - MinFrameW));
            vx1 = Math.Min(trackX + trackW, vx0 + MinFrameW);
        }

        return (vx0, vx1);
    }

    private bool TryGetTrackBounds(out double trackX, out double trackW)
    {
        trackX = TimelineGanttCanvas.ProcessLabelColumnWidth + 10.0;
        double rightInset = Math.Max(4.0, TrackRightInset);
        trackW = Bounds.Width - trackX - rightInset;
        return trackW >= 24.0;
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
        if (_cachedTheme == ActualThemeVariant && Math.Abs(_cachedScaling - scaling) < 0.001)
        {
            return;
        }

        _cachedTheme = ActualThemeVariant;
        _cachedScaling = scaling;

        Color subtleBg = ResolveColor("SubtleBgBrush", Color.Parse("#F6F7FA"));
        Color railBg = ResolveColor("RailBgBrush", Color.Parse("#F3F5F8"));
        Color accentColor = ResolveColor("AccentTextBrush", Color.Parse("#0066CC"));
        Color warnColor = ResolveColor("DotWarnBrush", Color.Parse("#D97706"));
        Color dangerColor = ResolveColor("DangerBrush", Color.Parse("#DC2626"));

        _wellBrush = new SolidColorBrush(subtleBg);
        _maskBrush = new SolidColorBrush(Color.FromArgb(175, railBg.R, railBg.G, railBg.B));
        _windowFillBrush = new SolidColorBrush(Color.FromArgb(24, accentColor.R, accentColor.G, accentColor.B));
        _windowBorderPen = new Pen(new SolidColorBrush(Color.FromArgb(190, accentColor.R, accentColor.G, accentColor.B)), 1.25);
        _handleBrush = new SolidColorBrush(accentColor);
        _accentBarBrush = new SolidColorBrush(Color.FromArgb(138, accentColor.R, accentColor.G, accentColor.B));
        _warnBarBrush = new SolidColorBrush(Color.FromArgb(190, warnColor.R, warnColor.G, warnColor.B));
        _dangerBarBrush = new SolidColorBrush(Color.FromArgb(215, dangerColor.R, dangerColor.G, dangerColor.B));
        _playheadPen = new Pen(new SolidColorBrush(dangerColor), 1.5);
        _mutedBrush = ResolveBrush("InkMutedBrush", Color.Parse("#8590A2"));

        FontFamily monoFont = ResolveFontFamily("MonoFontFamily", "Cascadia Mono, Consolas");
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
