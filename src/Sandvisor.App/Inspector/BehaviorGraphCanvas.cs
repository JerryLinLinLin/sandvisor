using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Threading;

namespace Sandvisor.App.Controls;

public enum BehaviorGraphNodeKind
{
    Process = 0,
    File = 1,
    Registry = 2,
    Network = 3,
    Api = 4,
}

public sealed class BehaviorGraphNode
{
    public required string Id { get; init; }

    public required BehaviorGraphNodeKind Kind { get; init; }

    public required string Label { get; init; }

    public string? SubLabel { get; init; }

    public bool IsRoot { get; init; }

    public bool IsWarning { get; init; }

    public bool IsDanger { get; init; }

    public int SignalCount { get; init; }

    public object? Payload { get; init; }

    public Point BasePosition { get; set; }

    public Point CurrentPosition { get; set; }

    public double VelX { get; set; }

    public double VelY { get; set; }

    public bool HasUserPosition { get; set; }

    public double FloatPhaseX { get; init; }

    public double FloatPhaseY { get; init; }

    public double FloatSpeedX { get; init; }

    public double FloatSpeedY { get; init; }
}

public sealed class BehaviorGraphEdge
{
    public required string SourceId { get; init; }

    public required string TargetId { get; init; }

    public string? Label { get; init; }

    public bool IsWarning { get; init; }

    public bool IsDanger { get; init; }

    public bool IsDashed { get; init; }
}

public sealed class BehaviorGraphModel
{
    public static BehaviorGraphModel Empty { get; } = new();

    public IReadOnlyList<BehaviorGraphNode> Nodes { get; init; } = [];

    public IReadOnlyList<BehaviorGraphEdge> Edges { get; init; } = [];
}

/// <summary>
/// Native AOT-compatible interactive behavior graph canvas using Avalonia <see cref="DrawingContext"/>.
/// Renders process, file, registry, and network entities with directional edges in Sandvisor's
/// restrained palette, supports pointer drag-and-drop with real-time VT-Graph elliptical collision
/// push-away physics, and runs gentle ambient sinusoidal floating motion only while animations are
/// enabled and the control is visible.
/// </summary>
public sealed class BehaviorGraphCanvas : Control
{
    public static readonly StyledProperty<BehaviorGraphModel?> GraphProperty =
        AvaloniaProperty.Register<BehaviorGraphCanvas, BehaviorGraphModel?>(nameof(Graph));

    public static readonly StyledProperty<string?> SelectedNodeIdProperty =
        AvaloniaProperty.Register<BehaviorGraphCanvas, string?>(nameof(SelectedNodeId));

    public static readonly StyledProperty<bool> EnableAnimationsProperty =
        AvaloniaProperty.Register<BehaviorGraphCanvas, bool>(nameof(EnableAnimations), defaultValue: true);

    public static readonly StyledProperty<int> LayoutResetVersionProperty =
        AvaloniaProperty.Register<BehaviorGraphCanvas, int>(nameof(LayoutResetVersion));

    public const double MinZoom = 0.35;
    public const double MaxZoom = 2.2;
    private const double DotGridWorldPitch = 28.0;
    private const double NodeDragThresholdPixels = 4.0;

    // VT-Graph real-time collision push-away physics constants.
    private const double CollisionRx = 104.0;
    private const double CollisionRy = 78.0;
    private const double CollisionMinEuclid = 68.0;
    private const double CollisionMinEuclidSq = CollisionMinEuclid * CollisionMinEuclid;
    private const double DragPushStiffness = 0.24;
    private const double NeighborPushStiffness = 0.20;
    private const double PhysicsDamping = 0.78;
    private const double MaxNodeSpeedPerTick = 22.0;
    private const double VelocityStopThresholdSq = 0.04;
    private const int PhysicsSubsteps = 4;
    private const int MaxSettleTicksAfterRelease = 45;

    private static readonly TimeSpan s_physicsTickInterval = TimeSpan.FromMilliseconds(16);
    private static readonly TimeSpan s_ambientTickInterval = TimeSpan.FromMilliseconds(33);

    private static readonly Geometry s_processBar = StreamGeometry.Parse("M4 9H20");
    private static readonly Geometry s_processLine = StreamGeometry.Parse("M8.5 14H15.5");
    private static readonly Geometry s_fileOuter = StreamGeometry.Parse("M15 2H6A2 2 0 0 0 4 4V20A2 2 0 0 0 6 22H18A2 2 0 0 0 20 20V7Z");
    private static readonly Geometry s_fileFold = StreamGeometry.Parse("M14 2V6A2 2 0 0 0 16 8H20");
    private static readonly Geometry s_regShaft = StreamGeometry.Parse("M10.8 12.2L20 3");
    private static readonly Geometry s_regTooth1 = StreamGeometry.Parse("M15.5 7.5L18.5 10.5");
    private static readonly Geometry s_regTooth2 = StreamGeometry.Parse("M18 5L20.5 7.5");
    private static readonly Geometry s_netEquator = StreamGeometry.Parse("M2.5 12H21.5");
    private static readonly Geometry s_netMeridian = StreamGeometry.Parse("M12 2.5A14.5 14.5 0 0 1 16 12A14.5 14.5 0 0 1 12 21.5A14.5 14.5 0 0 1 8 12A14.5 14.5 0 0 1 12 2.5Z");

    private static readonly Cursor s_handCursor = new(StandardCursorType.Hand);
    private static readonly Cursor s_panCursor = new(StandardCursorType.SizeAll);
    private static readonly Cursor s_arrowCursor = new(StandardCursorType.Arrow);

    private readonly Dictionary<string, Point> _preservedPositions = new(StringComparer.Ordinal);
    private readonly Dictionary<string, BehaviorGraphNode> _nodeLookup = new(StringComparer.Ordinal);
    private DispatcherTimer? _floatTimer;
    private BehaviorGraphNode? _draggedNode;
    private Point _nodePressStartScreen;
    private bool _didDragNode;
    private Vector _dragOffsetWorld;
    private Vector _panOffset;
    private double _zoomScale = 1.0;
    private bool _isPanning;
    private bool _panInitiatedByLeftButton;
    private bool _didPanMove;
    private Point _panStartScreen;
    private Vector _panStartOffset;
    private string? _hoveredNodeId;
    private double _animTime;
    private bool _hasActivePhysics;
    private int _physicsSettleSteps;
    private Size _lastLayoutSize;
    private bool _hasInitialLayoutAtRealBounds;
    private bool _isAttached;
    private bool _needsLayout = true;
    private Window? _hostWindow;
    private bool _isHostWindowDeactivated;
    private DrawingGroup? _dotGridDrawing;
    private DrawingBrush? _dotGridBrush;
    private IBrush? _dotGridSourceBrush;
    private double _dotGridCachedPitch;
    private double _dotGridCachedDotSize;
    private double _dotGridCachedOriginX = double.NaN;
    private double _dotGridCachedOriginY = double.NaN;

    public event Action<BehaviorGraphNode?>? NodeSelected;

    public event Action<double>? ZoomChanged;

    static BehaviorGraphCanvas()
    {
        GraphProperty.Changed.AddClassHandler<BehaviorGraphCanvas>((canvas, _) => canvas.OnGraphChanged());
        SelectedNodeIdProperty.Changed.AddClassHandler<BehaviorGraphCanvas>((canvas, _) => canvas.InvalidateVisual());
        EnableAnimationsProperty.Changed.AddClassHandler<BehaviorGraphCanvas>((canvas, _) => canvas.UpdateAnimationTimerState());
        LayoutResetVersionProperty.Changed.AddClassHandler<BehaviorGraphCanvas>((canvas, _) => canvas.ResetLayout());
        IsVisibleProperty.Changed.AddClassHandler<BehaviorGraphCanvas>((canvas, _) => canvas.UpdateAnimationTimerState());
    }

    public BehaviorGraphCanvas()
    {
        ClipToBounds = true;
    }

    public BehaviorGraphModel? Graph
    {
        get => GetValue(GraphProperty);
        set => SetValue(GraphProperty, value);
    }

    public string? SelectedNodeId
    {
        get => GetValue(SelectedNodeIdProperty);
        set => SetValue(SelectedNodeIdProperty, value);
    }

    public bool EnableAnimations
    {
        get => GetValue(EnableAnimationsProperty);
        set => SetValue(EnableAnimationsProperty, value);
    }

    public int LayoutResetVersion
    {
        get => GetValue(LayoutResetVersionProperty);
        set => SetValue(LayoutResetVersionProperty, value);
    }

    public bool IsAnimationTimerRunning => _floatTimer is { IsEnabled: true };

    public bool HasActivePhysics => _hasActivePhysics;

    public Vector PanOffset => _panOffset;

    public double ZoomScale => _zoomScale;

    public Point WorldToScreen(Point world)
    {
        return new Point(
            (world.X * _zoomScale) + _panOffset.X,
            (world.Y * _zoomScale) + _panOffset.Y);
    }

    public Point ScreenToWorld(Point screen)
    {
        return new Point(
            (screen.X - _panOffset.X) / _zoomScale,
            (screen.Y - _panOffset.Y) / _zoomScale);
    }

    public void ResetLayout()
    {
        _preservedPositions.Clear();
        _hasActivePhysics = false;
        _physicsSettleSteps = 0;

        BehaviorGraphModel? model = Graph;
        if (model is not null)
        {
            for (int i = 0; i < model.Nodes.Count; i++)
            {
                model.Nodes[i].HasUserPosition = false;
                model.Nodes[i].VelX = 0;
                model.Nodes[i].VelY = 0;
            }
        }

        bool zoomChanged = Math.Abs(_zoomScale - 1.0) > 0.0001;
        _panOffset = default;
        _zoomScale = 1.0;
        _isPanning = false;
        _draggedNode = null;
        _didDragNode = false;
        Cursor = s_arrowCursor;

        if (zoomChanged)
        {
            ZoomChanged?.Invoke(_zoomScale);
        }

        _lastLayoutSize = default;
        _hasInitialLayoutAtRealBounds = false;
        _needsLayout = true;
        EnsureLayoutComputed();
        UpdateAnimationTimerState();
        InvalidateVisual();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        _isAttached = true;
        ActualThemeVariantChanged += OnThemeVariantChanged;
        AttachHostWindowLifecycle();
        UpdateAnimationTimerState();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        DetachHostWindowLifecycle();
        ActualThemeVariantChanged -= OnThemeVariantChanged;
        _isAttached = false;
        _hasActivePhysics = false;
        _physicsSettleSteps = 0;
        StopAnimationTimer();
        base.OnDetachedFromVisualTree(e);
    }

    private void AttachHostWindowLifecycle()
    {
        DetachHostWindowLifecycle();

        if (TopLevel.GetTopLevel(this) is Window window)
        {
            _hostWindow = window;
            _isHostWindowDeactivated = false;
            window.Activated += OnHostWindowActivated;
            window.Deactivated += OnHostWindowDeactivated;
            window.PropertyChanged += OnHostWindowPropertyChanged;
        }
    }

    private void DetachHostWindowLifecycle()
    {
        if (_hostWindow is not null)
        {
            _hostWindow.Activated -= OnHostWindowActivated;
            _hostWindow.Deactivated -= OnHostWindowDeactivated;
            _hostWindow.PropertyChanged -= OnHostWindowPropertyChanged;
            _hostWindow = null;
        }

        _isHostWindowDeactivated = false;
    }

    private void OnHostWindowActivated(object? sender, EventArgs e)
    {
        _isHostWindowDeactivated = false;
        UpdateAnimationTimerState();
    }

    private void OnHostWindowDeactivated(object? sender, EventArgs e)
    {
        _isHostWindowDeactivated = true;
        UpdateAnimationTimerState();
    }

    private void OnHostWindowPropertyChanged(object? sender, AvaloniaPropertyChangedEventArgs e)
    {
        if (e.Property == Visual.IsVisibleProperty || e.Property == Window.WindowStateProperty)
        {
            UpdateAnimationTimerState();
        }
    }

    protected override void OnSizeChanged(SizeChangedEventArgs e)
    {
        base.OnSizeChanged(e);
        if (e.NewSize.Width <= 0 || e.NewSize.Height <= 0)
        {
            return;
        }

        if (!_hasInitialLayoutAtRealBounds && e.NewSize.Width > 120.0 && e.NewSize.Height > 120.0)
        {
            _needsLayout = true;
            EnsureLayoutComputed();
        }

        InvalidateVisual();
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);

        PointerPointProperties props = e.GetCurrentPoint(this).Properties;
        bool isLeft = props.IsLeftButtonPressed;
        bool isMiddle = props.IsMiddleButtonPressed;
        if (!isLeft && !isMiddle)
        {
            return;
        }

        Point pos = e.GetPosition(this);
        BehaviorGraphNode? hit = isLeft ? HitTestNode(pos) : null;

        if (hit is not null)
        {
            Point worldPos = ScreenToWorld(pos);
            _draggedNode = hit;
            _nodePressStartScreen = pos;
            _didDragNode = false;
            _dragOffsetWorld = hit.CurrentPosition - worldPos;
            e.Pointer.Capture(this);
            e.Handled = true;
            return;
        }

        _isPanning = true;
        _panInitiatedByLeftButton = isLeft;
        _didPanMove = false;
        _panStartScreen = pos;
        _panStartOffset = _panOffset;
        Cursor = s_panCursor;
        e.Pointer.Capture(this);
        e.Handled = true;
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);

        Point pos = e.GetPosition(this);
        if (_draggedNode is not null)
        {
            Vector screenDelta = pos - _nodePressStartScreen;
            if (!_didDragNode)
            {
                if (Math.Abs(screenDelta.X) <= NodeDragThresholdPixels
                    && Math.Abs(screenDelta.Y) <= NodeDragThresholdPixels)
                {
                    e.Handled = true;
                    return;
                }

                _didDragNode = true;
                _draggedNode.VelX = 0;
                _draggedNode.VelY = 0;
            }

            Point nextWorld = ScreenToWorld(pos) + _dragOffsetWorld;
            _draggedNode.BasePosition = nextWorld;
            _draggedNode.CurrentPosition = nextWorld;
            _draggedNode.VelX = 0;
            _draggedNode.VelY = 0;
            _draggedNode.HasUserPosition = true;
            _preservedPositions[_draggedNode.Id] = nextWorld;

            _hasActivePhysics = true;
            _physicsSettleSteps = MaxSettleTicksAfterRelease;
            StepCollisionPhysics(savePreservedPositions: true);
            UpdateAnimationTimerState();
            InvalidateVisual();
            e.Handled = true;
            return;
        }

        if (_isPanning)
        {
            Vector delta = pos - _panStartScreen;
            if (Math.Abs(delta.X) > 2.5 || Math.Abs(delta.Y) > 2.5)
            {
                _didPanMove = true;
            }

            _panOffset = _panStartOffset + delta;
            InvalidateVisual();
            e.Handled = true;
            return;
        }

        BehaviorGraphNode? hit = HitTestNode(pos);
        string? nextHover = hit?.Id;
        if (!string.Equals(_hoveredNodeId, nextHover, StringComparison.Ordinal))
        {
            _hoveredNodeId = nextHover;
            Cursor = hit is not null ? s_handCursor : s_arrowCursor;
            InvalidateVisual();
        }
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        if (_draggedNode is not null)
        {
            BehaviorGraphNode releasedNode = _draggedNode;
            bool wasClick = !_didDragNode;
            _draggedNode = null;
            _didDragNode = false;
            if (Equals(e.Pointer.Captured, this))
            {
                e.Pointer.Capture(null);
            }

            if (wasClick)
            {
                SelectedNodeId = releasedNode.Id;
                NodeSelected?.Invoke(releasedNode);
            }

            if (_hasActivePhysics)
            {
                _physicsSettleSteps = MaxSettleTicksAfterRelease;
            }

            UpdateAnimationTimerState();
            InvalidateVisual();
            e.Handled = true;
            return;
        }

        if (_isPanning)
        {
            bool shouldClearSelection = !_didPanMove && _panInitiatedByLeftButton && SelectedNodeId is not null;
            _isPanning = false;
            _panInitiatedByLeftButton = false;
            _didPanMove = false;

            if (Equals(e.Pointer.Captured, this))
            {
                e.Pointer.Capture(null);
            }

            BehaviorGraphNode? hit = HitTestNode(e.GetPosition(this));
            _hoveredNodeId = hit?.Id;
            Cursor = hit is not null ? s_handCursor : s_arrowCursor;

            if (shouldClearSelection)
            {
                SelectedNodeId = null;
                NodeSelected?.Invoke(null);
            }

            InvalidateVisual();
            e.Handled = true;
        }
    }

    protected override void OnPointerWheelChanged(PointerWheelEventArgs e)
    {
        base.OnPointerWheelChanged(e);

        double deltaY = e.Delta.Y;
        if (Math.Abs(deltaY) < 0.0001)
        {
            return;
        }

        Point cursor = e.GetPosition(this);
        double clampedDelta = Math.Clamp(deltaY, -3.0, 3.0);
        double factor = Math.Pow(1.12, clampedDelta);
        ApplyZoomAtPoint(cursor, _zoomScale * factor);
        e.Handled = true;
    }

    protected override void OnPointerCaptureLost(PointerCaptureLostEventArgs e)
    {
        base.OnPointerCaptureLost(e);
        _draggedNode = null;
        _didDragNode = false;
        _isPanning = false;
        _panInitiatedByLeftButton = false;
        _didPanMove = false;
        Cursor = s_arrowCursor;
        UpdateAnimationTimerState();
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        if (_draggedNode is null && !_isPanning && _hoveredNodeId is not null)
        {
            _hoveredNodeId = null;
            Cursor = s_arrowCursor;
            InvalidateVisual();
        }
    }

    private void ApplyZoomAtPoint(Point screenAnchor, double targetZoom)
    {
        double nextZoom = Math.Clamp(targetZoom, MinZoom, MaxZoom);
        if (Math.Abs(nextZoom - _zoomScale) < 0.0005)
        {
            return;
        }

        Point worldAnchor = ScreenToWorld(screenAnchor);
        _zoomScale = nextZoom;
        _panOffset = new Vector(
            screenAnchor.X - (worldAnchor.X * nextZoom),
            screenAnchor.Y - (worldAnchor.Y * nextZoom));

        if (_isPanning)
        {
            _panStartScreen = screenAnchor;
            _panStartOffset = _panOffset;
            _didPanMove = true;
        }

        ZoomChanged?.Invoke(_zoomScale);
        InvalidateVisual();
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);

        double width = Bounds.Width;
        double height = Bounds.Height;
        if (width <= 0 || height <= 0)
        {
            return;
        }

        IBrush subtleBg = ResolveBrush("SubtleBgBrush", Color.Parse("#F6F7FA"));
        IBrush mainBg = ResolveBrush("MainBgBrush", Color.Parse("#FFFFFF"));
        IBrush activeBg = ResolveBrush("ActiveBgBrush", Color.Parse("#E8F2FC"));
        IBrush accentSoft = ResolveBrush("AccentSoftBrush", Color.Parse("#EDF5FD"));
        IBrush lineBrush = ResolveBrush("LineBrush", Color.Parse("#E5E8EE"));
        IBrush lineStrong = ResolveBrush("LineStrongBrush", Color.Parse("#CFD5E0"));
        IBrush inkBrush = ResolveBrush("InkBrush", Color.Parse("#111827"));
        IBrush inkSecondary = ResolveBrush("InkSecondaryBrush", Color.Parse("#525E70"));
        IBrush inkMuted = ResolveBrush("InkMutedBrush", Color.Parse("#8590A2"));
        IBrush accentText = ResolveBrush("AccentTextBrush", Color.Parse("#0066CC"));
        IBrush warnBrush = ResolveBrush("DotWarnBrush", Color.Parse("#D97706"));
        IBrush dangerBrush = ResolveBrush("DangerBrush", Color.Parse("#DC2626"));

        context.FillRectangle(subtleBg, new Rect(0, 0, width, height));

        // Subtle infinite architectural dot grid locked to world coordinates.
        DrawDotGrid(context, width, height, lineBrush);

        BehaviorGraphModel? model = Graph;
        if (model is null || model.Nodes.Count == 0)
        {
            return;
        }

        bool windowVisible = _hostWindow is null
            || (_hostWindow.IsVisible && _hostWindow.WindowState != WindowState.Minimized);
        bool needsAmbientNow = EnableAnimations && windowVisible && !_isHostWindowDeactivated;
        if (_isAttached
            && IsEffectivelyVisible
            && _floatTimer is null
            && (needsAmbientNow || (_draggedNode is not null && _didDragNode) || _hasActivePhysics))
        {
            UpdateAnimationTimerState();
        }

        if (_needsLayout)
        {
            EnsureLayoutComputed();
        }

        string? selectedId = SelectedNodeId;
        var defaultEdgePen = new Pen(lineStrong, 1.25, lineCap: PenLineCap.Round);
        var activeEdgePen = new Pen(accentText, 1.5, lineCap: PenLineCap.Round);
        var warnEdgePen = new Pen(warnBrush, 1.4, lineCap: PenLineCap.Round);
        var dangerEdgePen = new Pen(dangerBrush, 1.4, lineCap: PenLineCap.Round);
        var dashedDash = new DashStyle([4.0, 3.0], 0.0);
        var dangerDashedEdgePen = new Pen(dangerBrush, 1.55, dashStyle: dashedDash, lineCap: PenLineCap.Round);
        var warnDashedEdgePen = new Pen(warnBrush, 1.5, dashStyle: dashedDash, lineCap: PenLineCap.Round);

        Matrix cameraMatrix = Matrix.CreateScale(_zoomScale, _zoomScale)
            * Matrix.CreateTranslation(_panOffset.X, _panOffset.Y);
        using DrawingContext.PushedState cameraState = context.PushTransform(cameraMatrix);

        // 1. Draw directional edges first (underneath nodes and labels).
        for (int i = 0; i < model.Edges.Count; i++)
        {
            BehaviorGraphEdge edge = model.Edges[i];
            if (!_nodeLookup.TryGetValue(edge.SourceId, out BehaviorGraphNode? src)
                || !_nodeLookup.TryGetValue(edge.TargetId, out BehaviorGraphNode? dst))
            {
                continue;
            }

            bool isSelectedEdge = selectedId is not null
                && (string.Equals(edge.SourceId, selectedId, StringComparison.Ordinal)
                    || string.Equals(edge.TargetId, selectedId, StringComparison.Ordinal));

            Pen edgePen;
            IBrush arrowBrush;
            if (edge.IsDanger)
            {
                edgePen = edge.IsDashed ? dangerDashedEdgePen : dangerEdgePen;
                arrowBrush = dangerBrush;
            }
            else if (edge.IsWarning)
            {
                edgePen = edge.IsDashed ? warnDashedEdgePen : warnEdgePen;
                arrowBrush = warnBrush;
            }
            else if (isSelectedEdge)
            {
                edgePen = activeEdgePen;
                arrowBrush = accentText;
            }
            else
            {
                edgePen = defaultEdgePen;
                arrowBrush = lineStrong;
            }

            DrawDirectedEdge(context, src, dst, edgePen, arrowBrush);
        }

        // 2. Draw node circles and vector glyphs.
        for (int i = 0; i < model.Nodes.Count; i++)
        {
            BehaviorGraphNode node = model.Nodes[i];
            double radius = GetNodeRadius(node);
            bool isSelected = string.Equals(node.Id, selectedId, StringComparison.Ordinal);
            bool isHovered = string.Equals(node.Id, _hoveredNodeId, StringComparison.Ordinal);
            Point center = node.CurrentPosition;

            IBrush strokeBrush;
            IBrush glyphBrush;
            if (node.Kind == BehaviorGraphNodeKind.Process)
            {
                if (node.IsDanger)
                {
                    strokeBrush = dangerBrush;
                    glyphBrush = dangerBrush;
                }
                else if (node.IsWarning)
                {
                    strokeBrush = warnBrush;
                    glyphBrush = warnBrush;
                }
                else
                {
                    strokeBrush = accentText;
                    glyphBrush = accentText;
                }
            }
            else if (node.IsDanger)
            {
                strokeBrush = dangerBrush;
                glyphBrush = dangerBrush;
            }
            else if (node.IsWarning)
            {
                strokeBrush = warnBrush;
                glyphBrush = warnBrush;
            }
            else
            {
                strokeBrush = isSelected || isHovered ? accentText : lineStrong;
                glyphBrush = isSelected ? accentText : inkSecondary;
            }

            IBrush fillBrush = isSelected
                ? activeBg
                : isHovered
                    ? accentSoft
                    : mainBg;

            if (isSelected)
            {
                var haloPen = new Pen(strokeBrush, 1.5);
                using (context.PushOpacity(0.32))
                {
                    context.DrawEllipse(null, haloPen, center, radius + 4.5, radius + 4.5);
                }
            }

            double strokeWidth = isSelected
                ? 2.2
                : node.Kind == BehaviorGraphNodeKind.Process
                    ? 1.9
                    : 1.5;

            var nodePen = new Pen(strokeBrush, strokeWidth);
            context.DrawEllipse(fillBrush, nodePen, center, radius, radius);

            DrawNodeGlyph(context, node.Kind, center, radius, glyphBrush);

            // Compact top-right numeric badge for processes with security signals (Scheme 1).
            if (node.SignalCount > 0)
            {
                IBrush badgeBg = node.IsDanger ? dangerBrush : warnBrush;
                var badgeCenter = new Point(center.X + (radius * 0.72), center.Y - (radius * 0.72));
                const double BadgeRadius = 8.2;
                var badgeBorderPen = new Pen(mainBg, 1.8);
                context.DrawEllipse(badgeBg, badgeBorderPen, badgeCenter, BadgeRadius, BadgeRadius);

                string countLabel = node.SignalCount > 9
                    ? "9+"
                    : node.SignalCount.ToString(CultureInfo.InvariantCulture);
                var countText = new FormattedText(
                    countLabel,
                    CultureInfo.CurrentCulture,
                    FlowDirection.LeftToRight,
                    ResolveAppTypeface(FontWeight.SemiBold),
                    9.5,
                    Brushes.White);
                context.DrawText(
                    countText,
                    new Point(badgeCenter.X - (countText.Width / 2.0), badgeCenter.Y - (countText.Height / 2.0)));
            }
        }

        Typeface labelTypeface = ResolveAppTypeface(FontWeight.Medium);
        Typeface subTypeface = ResolveAppTypeface(FontWeight.Normal);

        // 3. Draw crisp label pills and text on top so edges never slice through node names.
        for (int i = 0; i < model.Nodes.Count; i++)
        {
            BehaviorGraphNode node = model.Nodes[i];
            double radius = GetNodeRadius(node);
            bool isSelected = string.Equals(node.Id, selectedId, StringComparison.Ordinal);
            Point center = node.CurrentPosition;

            string truncated = TruncateLabel(node.Label, 22);
            var labelText = new FormattedText(
                truncated,
                CultureInfo.CurrentCulture,
                FlowDirection.LeftToRight,
                labelTypeface,
                11.5,
                isSelected ? accentText : inkBrush);

            double labelX = center.X - (labelText.Width / 2.0);
            double labelY = center.Y + radius + 5.0;
            double pillWidth = labelText.Width;
            double pillHeight = labelText.Height;

            FormattedText? subText = null;
            if (!string.IsNullOrWhiteSpace(node.SubLabel))
            {
                subText = new FormattedText(
                    TruncateLabel(node.SubLabel, 20),
                    CultureInfo.CurrentCulture,
                    FlowDirection.LeftToRight,
                    subTypeface,
                    10.0,
                    inkMuted);
                pillWidth = Math.Max(pillWidth, subText.Width);
                pillHeight += 1.0 + subText.Height;
            }

            const double PillPadX = 6.0;
            const double PillPadY = 2.0;
            var pillRect = new Rect(
                center.X - (pillWidth / 2.0) - PillPadX,
                labelY - PillPadY,
                pillWidth + (PillPadX * 2.0),
                pillHeight + (PillPadY * 2.0));

            using (context.PushOpacity(0.90))
            {
                context.DrawRectangle(subtleBg, null, new RoundedRect(pillRect, 5.0));
            }

            context.DrawText(labelText, new Point(labelX, labelY));

            if (subText is not null)
            {
                double subX = center.X - (subText.Width / 2.0);
                context.DrawText(subText, new Point(subX, labelY + labelText.Height + 1.0));
            }
        }
    }

    private void OnGraphChanged()
    {
        BehaviorGraphNode? previousDragged = _draggedNode;
        string? previousDraggedId = previousDragged?.Id;
        string? previousHoveredId = _hoveredNodeId;
        _nodeLookup.Clear();

        BehaviorGraphModel? model = Graph;
        if (model is not null)
        {
            for (int i = 0; i < model.Nodes.Count; i++)
            {
                BehaviorGraphNode node = model.Nodes[i];
                _nodeLookup[node.Id] = node;
                if (_preservedPositions.TryGetValue(node.Id, out Point saved))
                {
                    node.BasePosition = saved;
                    node.CurrentPosition = saved;
                    node.HasUserPosition = true;
                }
            }
        }

        if (previousDraggedId is not null && _nodeLookup.TryGetValue(previousDraggedId, out BehaviorGraphNode? rebound))
        {
            if (_didDragNode && !rebound.HasUserPosition && previousDragged is not null)
            {
                rebound.BasePosition = previousDragged.BasePosition;
                rebound.CurrentPosition = previousDragged.CurrentPosition;
                rebound.HasUserPosition = true;
            }

            _draggedNode = rebound;
        }
        else
        {
            _draggedNode = null;
            _didDragNode = false;
        }

        if (previousHoveredId is not null && _nodeLookup.ContainsKey(previousHoveredId))
        {
            _hoveredNodeId = previousHoveredId;
        }
        else
        {
            _hoveredNodeId = null;
            Cursor = s_arrowCursor;
        }

        if (model is null || model.Nodes.Count == 0)
        {
            _hasInitialLayoutAtRealBounds = false;
            _lastLayoutSize = default;
            _hasActivePhysics = false;
            _physicsSettleSteps = 0;
        }

        _needsLayout = true;
        EnsureLayoutComputed();
        UpdateAnimationTimerState();
        InvalidateVisual();
    }

    private void OnThemeVariantChanged(object? sender, EventArgs e)
    {
        _dotGridDrawing = null;
        _dotGridBrush = null;
        _dotGridSourceBrush = null;
        InvalidateVisual();
    }

    private void UpdateAnimationTimerState()
    {
        bool windowVisible = _hostWindow is null
            || (_hostWindow.IsVisible && _hostWindow.WindowState != WindowState.Minimized);
        bool hasGraph = _isAttached && IsEffectivelyVisible && windowVisible && Graph is { Nodes.Count: > 0 };
        bool needsPhysics = hasGraph && ((_draggedNode is not null && _didDragNode) || _hasActivePhysics);
        bool needsAmbient = hasGraph && EnableAnimations && !_isHostWindowDeactivated;

        if (needsPhysics || needsAmbient)
        {
            TimeSpan desiredInterval = needsPhysics ? s_physicsTickInterval : s_ambientTickInterval;
            if (_floatTimer is null)
            {
                _floatTimer = new DispatcherTimer
                {
                    Interval = desiredInterval,
                };
                _floatTimer.Tick += OnFloatTimerTick;
            }
            else if (_floatTimer.Interval != desiredInterval)
            {
                _floatTimer.Interval = desiredInterval;
            }

            if (!_floatTimer.IsEnabled)
            {
                _floatTimer.Start();
            }
        }
        else
        {
            if (!hasGraph)
            {
                _hasActivePhysics = false;
                _physicsSettleSteps = 0;
            }

            bool wasTimerRunning = _floatTimer is { IsEnabled: true };
            StopAnimationTimer();
            bool anyPositionReset = false;
            BehaviorGraphModel? model = Graph;
            if (model is not null)
            {
                for (int i = 0; i < model.Nodes.Count; i++)
                {
                    BehaviorGraphNode node = model.Nodes[i];
                    if (node.CurrentPosition != node.BasePosition)
                    {
                        node.CurrentPosition = node.BasePosition;
                        anyPositionReset = true;
                    }
                }
            }

            if (wasTimerRunning || anyPositionReset)
            {
                InvalidateVisual();
            }
        }
    }

    private void StopAnimationTimer()
    {
        if (_floatTimer is not null)
        {
            _floatTimer.Stop();
            _floatTimer.Tick -= OnFloatTimerTick;
            _floatTimer = null;
        }
    }

    private void OnFloatTimerTick(object? sender, EventArgs e)
    {
        BehaviorGraphModel? model = Graph;
        if (!_isAttached || !IsEffectivelyVisible || model is null || model.Nodes.Count == 0)
        {
            _hasActivePhysics = false;
            _physicsSettleSteps = 0;
            StopAnimationTimer();
            return;
        }

        bool physicsActive = (_draggedNode is not null && _didDragNode) || _hasActivePhysics;
        if (physicsActive)
        {
            StepCollisionPhysics(savePreservedPositions: true);
        }

        if (EnableAnimations)
        {
            double dt = _floatTimer is not null ? _floatTimer.Interval.TotalSeconds : 0.033;
            _animTime += dt;
            for (int i = 0; i < model.Nodes.Count; i++)
            {
                BehaviorGraphNode node = model.Nodes[i];
                if (ReferenceEquals(node, _draggedNode))
                {
                    continue;
                }

                node.CurrentPosition = ComputeAnimatedPosition(node);
            }
        }
        else
        {
            for (int i = 0; i < model.Nodes.Count; i++)
            {
                BehaviorGraphNode node = model.Nodes[i];
                if (!ReferenceEquals(node, _draggedNode))
                {
                    node.CurrentPosition = node.BasePosition;
                }
            }

            if (!_hasActivePhysics && _draggedNode is null)
            {
                StopAnimationTimer();
            }
        }

        InvalidateVisual();
    }

    /// <summary>
    /// Runs 4 lightweight substeps of VT-Graph elliptical collision separation with velocity damping.
    /// The actively dragged node acts as infinite-mass cursor-pinned collider pushing overlapping
    /// neighbors out smoothly, while pushed neighbors propagate 50/50 chain-reaction separation.
    /// </summary>
    private void StepCollisionPhysics(bool savePreservedPositions)
    {
        BehaviorGraphModel? model = Graph;
        if (model is null || model.Nodes.Count <= 1)
        {
            _hasActivePhysics = false;
            _physicsSettleSteps = 0;
            return;
        }

        IReadOnlyList<BehaviorGraphNode> nodes = model.Nodes;
        int count = nodes.Count;
        bool hadOverlap = false;

        for (int step = 0; step < PhysicsSubsteps; step++)
        {
            for (int i = 0; i < count; i++)
            {
                BehaviorGraphNode a = nodes[i];
                bool aPinned = _didDragNode && ReferenceEquals(a, _draggedNode);

                for (int j = i + 1; j < count; j++)
                {
                    BehaviorGraphNode b = nodes[j];
                    bool bPinned = _didDragNode && ReferenceEquals(b, _draggedNode);

                    double dx = b.BasePosition.X - a.BasePosition.X;
                    double dy = b.BasePosition.Y - a.BasePosition.Y;
                    double normX = dx / CollisionRx;
                    double normY = dy / CollisionRy;
                    double ellSq = (normX * normX) + (normY * normY);
                    double rawDistSq = (dx * dx) + (dy * dy);

                    if (ellSq >= 1.0 && rawDistSq >= CollisionMinEuclidSq)
                    {
                        continue;
                    }

                    hadOverlap = true;

                    double sepX = 0;
                    double sepY = 0;
                    if (ellSq < 1.0)
                    {
                        double ellDist = Math.Sqrt(Math.Max(ellSq, 0.0004));
                        double ux = ellDist < 0.02 ? Math.Cos((i + j + 1) * 1.37) : normX / ellDist;
                        double uy = ellDist < 0.02 ? Math.Sin((i + j + 1) * 1.37) : normY / ellDist;
                        double overlap = 1.0 - ellDist;
                        sepX = ux * overlap * CollisionRx;
                        sepY = uy * overlap * CollisionRy;
                    }

                    if (rawDistSq < CollisionMinEuclidSq)
                    {
                        double rawDist = Math.Sqrt(Math.Max(rawDistSq, 0.0004));
                        double rux = rawDist < 0.02 ? Math.Cos((i + j + 1) * 1.37) : dx / rawDist;
                        double ruy = rawDist < 0.02 ? Math.Sin((i + j + 1) * 1.37) : dy / rawDist;
                        double gap = CollisionMinEuclid - rawDist;
                        double gx = rux * gap;
                        double gy = ruy * gap;
                        if (Math.Abs(gx) > Math.Abs(sepX))
                        {
                            sepX = gx;
                        }

                        if (Math.Abs(gy) > Math.Abs(sepY))
                        {
                            sepY = gy;
                        }
                    }

                    if (aPinned && !bPinned)
                    {
                        double k = DragPushStiffness / PhysicsSubsteps;
                        b.VelX += sepX * k;
                        b.VelY += sepY * k;
                    }
                    else if (bPinned && !aPinned)
                    {
                        double k = DragPushStiffness / PhysicsSubsteps;
                        a.VelX -= sepX * k;
                        a.VelY -= sepY * k;
                    }
                    else if (!aPinned && !bPinned)
                    {
                        double k = (NeighborPushStiffness * 0.5) / PhysicsSubsteps;
                        a.VelX -= sepX * k;
                        a.VelY -= sepY * k;
                        b.VelX += sepX * k;
                        b.VelY += sepY * k;
                    }
                }
            }
        }

        bool anyMoving = hadOverlap;
        for (int i = 0; i < count; i++)
        {
            BehaviorGraphNode node = nodes[i];
            if (_didDragNode && ReferenceEquals(node, _draggedNode))
            {
                node.VelX = 0;
                node.VelY = 0;
                continue;
            }

            double speedSq = (node.VelX * node.VelX) + (node.VelY * node.VelY);
            if (speedSq > MaxNodeSpeedPerTick * MaxNodeSpeedPerTick)
            {
                double scale = MaxNodeSpeedPerTick / Math.Sqrt(speedSq);
                node.VelX *= scale;
                node.VelY *= scale;
                speedSq = MaxNodeSpeedPerTick * MaxNodeSpeedPerTick;
            }

            if (speedSq > 0.0001)
            {
                node.BasePosition = new Point(
                    node.BasePosition.X + node.VelX,
                    node.BasePosition.Y + node.VelY);
                node.HasUserPosition = true;
                if (savePreservedPositions)
                {
                    _preservedPositions[node.Id] = node.BasePosition;
                }
            }

            node.VelX *= PhysicsDamping;
            node.VelY *= PhysicsDamping;

            if (((node.VelX * node.VelX) + (node.VelY * node.VelY)) > VelocityStopThresholdSq)
            {
                anyMoving = true;
            }

            node.CurrentPosition = ComputeAnimatedPosition(node);
        }

        if (!_didDragNode || _draggedNode is null)
        {
            _physicsSettleSteps--;
            if (!anyMoving || _physicsSettleSteps <= 0)
            {
                for (int i = 0; i < count; i++)
                {
                    BehaviorGraphNode node = nodes[i];
                    node.VelX = 0;
                    node.VelY = 0;
                    if (node.HasUserPosition && savePreservedPositions)
                    {
                        _preservedPositions[node.Id] = node.BasePosition;
                    }
                }

                _hasActivePhysics = false;
                _physicsSettleSteps = 0;
                UpdateAnimationTimerState();
            }
        }
    }

    private Point ComputeAnimatedPosition(BehaviorGraphNode node)
    {
        if (!_isAttached || !EnableAnimations || !IsEffectivelyVisible || ReferenceEquals(node, _draggedNode))
        {
            return node.BasePosition;
        }

        double dx = Math.Sin((_animTime * node.FloatSpeedX) + node.FloatPhaseX) * 2.8;
        double dy = Math.Cos((_animTime * node.FloatSpeedY) + node.FloatPhaseY) * 2.8;
        return new Point(node.BasePosition.X + dx, node.BasePosition.Y + dy);
    }

    private void EnsureLayoutComputed()
    {
        BehaviorGraphModel? model = Graph;
        if (model is null || model.Nodes.Count == 0)
        {
            _needsLayout = false;
            return;
        }

        double width;
        double height;
        if (_hasInitialLayoutAtRealBounds && _lastLayoutSize.Width > 120.0 && _lastLayoutSize.Height > 120.0)
        {
            width = _lastLayoutSize.Width;
            height = _lastLayoutSize.Height;
        }
        else
        {
            bool hasRealBounds = Bounds.Width > 120.0 && Bounds.Height > 120.0;
            width = hasRealBounds ? Bounds.Width : 820.0;
            height = hasRealBounds ? Bounds.Height : 500.0;
            _lastLayoutSize = new Size(width, height);
            _hasInitialLayoutAtRealBounds = hasRealBounds;
        }

        _needsLayout = false;

        double cx = width * 0.5;
        double cy = (height * 0.5) + 18.0;
        double minDim = Math.Min(width, height - 60.0);

        List<BehaviorGraphNode> processes = [];
        List<BehaviorGraphNode> nonProcesses = [];
        for (int i = 0; i < model.Nodes.Count; i++)
        {
            if (model.Nodes[i].Kind == BehaviorGraphNodeKind.Process)
            {
                processes.Add(model.Nodes[i]);
            }
            else
            {
                nonProcesses.Add(model.Nodes[i]);
            }
        }

        Dictionary<string, string> parentByTarget = new(StringComparer.Ordinal);
        for (int i = 0; i < model.Edges.Count; i++)
        {
            BehaviorGraphEdge edge = model.Edges[i];
            parentByTarget.TryAdd(edge.TargetId, edge.SourceId);
        }

        if (processes.Count > 0)
        {
            List<BehaviorGraphNode> rootProcs = [];
            List<BehaviorGraphNode> childProcs = [];
            for (int i = 0; i < processes.Count; i++)
            {
                BehaviorGraphNode p = processes[i];
                if (p.IsRoot || !parentByTarget.TryGetValue(p.Id, out string? parentId) || !_nodeLookup.ContainsKey(parentId))
                {
                    rootProcs.Add(p);
                }
                else
                {
                    childProcs.Add(p);
                }
            }

            if (rootProcs.Count == 0)
            {
                rootProcs.Add(processes[0]);
                childProcs.Remove(processes[0]);
            }

            for (int i = 0; i < rootProcs.Count; i++)
            {
                if (rootProcs[i].HasUserPosition)
                {
                    continue;
                }

                double offsetX = rootProcs.Count == 1
                    ? 0.0
                    : (i - ((rootProcs.Count - 1) / 2.0)) * 136.0;
                Point pos = ClampNodePoint(new Point(cx + offsetX, cy), width, height);
                rootProcs[i].BasePosition = pos;
                rootProcs[i].CurrentPosition = pos;
            }

            double procRingRx = Math.Clamp(width * 0.26, 130.0, 285.0);
            double procRingRy = Math.Clamp(height * 0.26, 102.0, 205.0);
            for (int i = 0; i < childProcs.Count; i++)
            {
                if (childProcs[i].HasUserPosition)
                {
                    continue;
                }

                double angle = (-Math.PI / 2.0) + ((2.0 * Math.PI * i) / Math.Max(1, childProcs.Count));
                Point pos = ClampNodePoint(
                    new Point(cx + (Math.Cos(angle) * procRingRx), cy + (Math.Sin(angle) * procRingRy)),
                    width,
                    height);
                childProcs[i].BasePosition = pos;
                childProcs[i].CurrentPosition = pos;
            }

            Dictionary<string, List<BehaviorGraphNode>> leavesByParent = new(StringComparer.Ordinal);
            for (int i = 0; i < nonProcesses.Count; i++)
            {
                BehaviorGraphNode leaf = nonProcesses[i];
                string ownerId = parentByTarget.TryGetValue(leaf.Id, out string? pid) && _nodeLookup.ContainsKey(pid)
                    ? pid
                    : rootProcs[0].Id;

                if (!leavesByParent.TryGetValue(ownerId, out List<BehaviorGraphNode>? list))
                {
                    list = [];
                    leavesByParent[ownerId] = list;
                }

                list.Add(leaf);
            }

            foreach (KeyValuePair<string, List<BehaviorGraphNode>> group in leavesByParent)
            {
                BehaviorGraphNode owner = _nodeLookup[group.Key];
                List<BehaviorGraphNode> leaves = group.Value;
                leaves.Sort(static (a, b) => a.Kind.CompareTo(b.Kind));

                double outAngle = Math.Atan2(owner.BasePosition.Y - cy, owner.BasePosition.X - cx);
                bool ownerAtCenter = Math.Abs(owner.BasePosition.X - cx) < 15.0 && Math.Abs(owner.BasePosition.Y - cy) < 15.0;
                double arcSpan = ownerAtCenter ? Math.PI * 1.9 : Math.Min(Math.PI * 1.2, leaves.Count * 0.46);
                double startAngle = ownerAtCenter ? (-Math.PI / 2.0) : (outAngle - (arcSpan / 2.0));
                double radiusX = ownerAtCenter ? Math.Clamp(width * 0.41, 190.0, 420.0) : Math.Clamp(minDim * 0.28, 112.0, 198.0);
                double radiusY = ownerAtCenter ? Math.Clamp(height * 0.40, 145.0, 290.0) : Math.Clamp(minDim * 0.25, 96.0, 172.0);

                for (int i = 0; i < leaves.Count; i++)
                {
                    if (leaves[i].HasUserPosition)
                    {
                        continue;
                    }

                    double t = leaves.Count == 1 ? 0.5 : (double)i / (leaves.Count - 1);
                    double angle = ownerAtCenter
                        ? startAngle + ((2.0 * Math.PI * i) / leaves.Count)
                        : startAngle + (arcSpan * t);
                    double radialBoost = (i % 2 == 1 && leaves.Count > 6) ? 1.18 : 1.0;

                    Point pos = ClampNodePoint(
                        new Point(
                            owner.BasePosition.X + (Math.Cos(angle) * radiusX * radialBoost),
                            owner.BasePosition.Y + (Math.Sin(angle) * radiusY * radialBoost)),
                        width,
                        height);
                    leaves[i].BasePosition = pos;
                    leaves[i].CurrentPosition = pos;
                }
            }
        }
        else
        {
            double ringRx = Math.Clamp(width * 0.36, 130.0, 360.0);
            double ringRy = Math.Clamp(height * 0.36, 102.0, 245.0);
            for (int i = 0; i < nonProcesses.Count; i++)
            {
                if (nonProcesses[i].HasUserPosition)
                {
                    continue;
                }

                double angle = (-Math.PI / 2.0) + ((2.0 * Math.PI * i) / Math.Max(1, nonProcesses.Count));
                Point pos = ClampNodePoint(
                    new Point(cx + (Math.Cos(angle) * ringRx), cy + (Math.Sin(angle) * ringRy)),
                    width,
                    height);
                nonProcesses[i].BasePosition = pos;
                nonProcesses[i].CurrentPosition = pos;
            }
        }

        const double MinHorizontalSep = 114.0;
        const double MinVerticalSep = 88.0;
        const double MinEuclideanSep = 72.0;
        const double MinEuclideanSepSq = MinEuclideanSep * MinEuclideanSep;
        for (int iter = 0; iter < 64; iter++)
        {
            bool movedAny = false;
            for (int i = 0; i < model.Nodes.Count; i++)
            {
                BehaviorGraphNode a = model.Nodes[i];
                for (int j = i + 1; j < model.Nodes.Count; j++)
                {
                    BehaviorGraphNode b = model.Nodes[j];
                    double dx = b.BasePosition.X - a.BasePosition.X;
                    double dy = b.BasePosition.Y - a.BasePosition.Y;
                    double normX = dx / MinHorizontalSep;
                    double normY = dy / MinVerticalSep;
                    double distSq = (normX * normX) + (normY * normY);
                    double rawDistSq = (dx * dx) + (dy * dy);

                    if (distSq >= 1.0 && rawDistSq >= MinEuclideanSepSq)
                    {
                        continue;
                    }

                    double dist = Math.Sqrt(Math.Max(distSq, 0.0004));
                    double push = Math.Max(1.0 - dist, 0.0) * 0.45;
                    double ux = dist < 0.02 ? Math.Cos((i + j + 1) * 1.3) : normX / dist;
                    double uy = dist < 0.02 ? Math.Sin((i + j + 1) * 1.3) : normY / dist;
                    double shiftX = ux * push * MinHorizontalSep * 0.5;
                    double shiftY = uy * push * MinVerticalSep * 0.5;

                    if (rawDistSq < MinEuclideanSepSq)
                    {
                        double rawDist = Math.Sqrt(Math.Max(rawDistSq, 0.0004));
                        double rux = rawDist < 0.02 ? Math.Cos((i + j + 1) * 1.3) : dx / rawDist;
                        double ruy = rawDist < 0.02 ? Math.Sin((i + j + 1) * 1.3) : dy / rawDist;
                        double minPush = (MinEuclideanSep - rawDist) * 0.35;
                        if (Math.Abs(rux * minPush) > Math.Abs(shiftX))
                        {
                            shiftX = rux * minPush;
                        }

                        if (Math.Abs(ruy * minPush) > Math.Abs(shiftY))
                        {
                            shiftY = ruy * minPush;
                        }
                    }

                    if (!a.HasUserPosition)
                    {
                        a.BasePosition = ClampNodePoint(new Point(a.BasePosition.X - shiftX, a.BasePosition.Y - shiftY), width, height);
                        movedAny = true;
                    }

                    if (!b.HasUserPosition)
                    {
                        b.BasePosition = ClampNodePoint(new Point(b.BasePosition.X + shiftX, b.BasePosition.Y + shiftY), width, height);
                        movedAny = true;
                    }
                }
            }

            if (!movedAny)
            {
                break;
            }
        }

        for (int i = 0; i < model.Nodes.Count; i++)
        {
            BehaviorGraphNode node = model.Nodes[i];
            node.CurrentPosition = ComputeAnimatedPosition(node);
        }
    }

    private BehaviorGraphNode? HitTestNode(Point screenPoint)
    {
        BehaviorGraphModel? model = Graph;
        if (model is null)
        {
            return null;
        }

        Point worldPoint = ScreenToWorld(screenPoint);
        double hitPad = 6.0 / _zoomScale;

        for (int i = model.Nodes.Count - 1; i >= 0; i--)
        {
            BehaviorGraphNode node = model.Nodes[i];
            double radius = GetNodeRadius(node) + hitPad;
            double dx = worldPoint.X - node.CurrentPosition.X;
            double dy = worldPoint.Y - node.CurrentPosition.Y;
            if ((dx * dx) + (dy * dy) <= radius * radius)
            {
                return node;
            }
        }

        return null;
    }

    private static double GetNodeRadius(BehaviorGraphNode node)
    {
        return node.Kind == BehaviorGraphNodeKind.Process
            ? (node.IsRoot ? 21.0 : 17.5)
            : 15.5;
    }

    private static Point ClampNodePoint(Point point, double width, double height)
    {
        double padX = Math.Min(72.0, width * 0.18);
        double padYTop = Math.Min(86.0, height * 0.24);
        double padYBottom = Math.Min(56.0, height * 0.18);
        double x = Math.Clamp(point.X, padX, Math.Max(padX, width - padX));
        double y = Math.Clamp(point.Y, padYTop, Math.Max(padYTop, height - padYBottom));
        return new Point(x, y);
    }

    private void DrawDotGrid(DrawingContext context, double width, double height, IBrush dotBrush)
    {
        double worldPitch = DotGridWorldPitch;
        double screenPitch = worldPitch * _zoomScale;
        while (screenPitch < 16.0)
        {
            worldPitch *= 2.0;
            screenPitch = worldPitch * _zoomScale;
        }

        double dotSize = Math.Clamp(1.6 * Math.Sqrt(_zoomScale), 1.1, 2.2);
        double halfPitch = screenPitch * 0.5;
        double halfDot = dotSize * 0.5;
        double originX = (((_panOffset.X - halfPitch) % screenPitch) + screenPitch) % screenPitch;
        double originY = (((_panOffset.Y - halfPitch) % screenPitch) + screenPitch) % screenPitch;

        bool geometryChanged = _dotGridDrawing is null
            || !ReferenceEquals(_dotGridSourceBrush, dotBrush)
            || Math.Abs(_dotGridCachedPitch - screenPitch) > 0.01
            || Math.Abs(_dotGridCachedDotSize - dotSize) > 0.01;

        if (geometryChanged)
        {
            var group = new DrawingGroup();
            group.Children.Add(new GeometryDrawing
            {
                Brush = Brushes.Transparent,
                Geometry = new RectangleGeometry(new Rect(0, 0, screenPitch, screenPitch)),
            });
            group.Children.Add(new GeometryDrawing
            {
                Brush = dotBrush,
                Geometry = new RectangleGeometry(new Rect(halfPitch - halfDot, halfPitch - halfDot, dotSize, dotSize)),
            });

            _dotGridDrawing = group;
            _dotGridSourceBrush = dotBrush;
            _dotGridCachedPitch = screenPitch;
            _dotGridCachedDotSize = dotSize;
            _dotGridBrush = null;
        }

        if (_dotGridBrush is null
            || Math.Abs(_dotGridCachedOriginX - originX) > 0.01
            || Math.Abs(_dotGridCachedOriginY - originY) > 0.01)
        {
            _dotGridBrush = new DrawingBrush
            {
                Drawing = _dotGridDrawing,
                TileMode = TileMode.Tile,
                Stretch = Stretch.None,
                AlignmentX = AlignmentX.Left,
                AlignmentY = AlignmentY.Top,
                SourceRect = new RelativeRect(0, 0, screenPitch, screenPitch, RelativeUnit.Absolute),
                DestinationRect = new RelativeRect(originX, originY, screenPitch, screenPitch, RelativeUnit.Absolute),
                Opacity = 0.55,
            };
            _dotGridCachedOriginX = originX;
            _dotGridCachedOriginY = originY;
        }

        context.FillRectangle(_dotGridBrush, new Rect(0, 0, width, height));
    }

    private static void DrawDirectedEdge(
        DrawingContext context,
        BehaviorGraphNode source,
        BehaviorGraphNode target,
        Pen edgePen,
        IBrush arrowBrush)
    {
        Point p0 = source.CurrentPosition;
        Point p1 = target.CurrentPosition;
        double dx = p1.X - p0.X;
        double dy = p1.Y - p0.Y;
        double dist = Math.Sqrt((dx * dx) + (dy * dy));
        double r0 = GetNodeRadius(source) + 2.0;
        double r1 = GetNodeRadius(target) + 3.0;

        if (dist <= r0 + r1 + 4.0)
        {
            return;
        }

        double ux = dx / dist;
        double uy = dy / dist;

        Point start = new(p0.X + (ux * r0), p0.Y + (uy * r0));
        Point end = new(p1.X - (ux * r1), p1.Y - (uy * r1));

        context.DrawLine(edgePen, start, end);

        const double ArrowLen = 7.0;
        const double ArrowHalfWidth = 3.2;
        Point basePt = new(end.X - (ux * ArrowLen), end.Y - (uy * ArrowLen));
        Point leftPt = new(basePt.X - (uy * ArrowHalfWidth), basePt.Y + (ux * ArrowHalfWidth));
        Point rightPt = new(basePt.X + (uy * ArrowHalfWidth), basePt.Y - (ux * ArrowHalfWidth));

        var arrowGeometry = new StreamGeometry();
        using (StreamGeometryContext gctx = arrowGeometry.Open())
        {
            gctx.BeginFigure(end, isFilled: true);
            gctx.LineTo(leftPt);
            gctx.LineTo(rightPt);
            gctx.EndFigure(isClosed: true);
        }

        context.DrawGeometry(arrowBrush, null, arrowGeometry);
    }

    private static void DrawNodeGlyph(
        DrawingContext context,
        BehaviorGraphNodeKind kind,
        Point center,
        double nodeRadius,
        IBrush glyphBrush)
    {
        double glyphSize = nodeRadius * 0.92;
        double scale = glyphSize / 24.0;
        double tx = center.X - (glyphSize / 2.0);
        double ty = center.Y - (glyphSize / 2.0);

        var pen = new Pen(glyphBrush, 1.75, lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round);
        Matrix transform = Matrix.CreateScale(scale, scale) * Matrix.CreateTranslation(tx, ty);
        using DrawingContext.PushedState state = context.PushTransform(transform);

        switch (kind)
        {
            case BehaviorGraphNodeKind.Process:
                context.DrawRectangle(null, pen, new RoundedRect(new Rect(4, 4, 16, 16), 3));
                context.DrawGeometry(null, pen, s_processBar);
                context.DrawGeometry(null, pen, s_processLine);
                break;

            case BehaviorGraphNodeKind.File:
                context.DrawGeometry(null, pen, s_fileOuter);
                context.DrawGeometry(null, pen, s_fileFold);
                break;

            case BehaviorGraphNodeKind.Registry:
                context.DrawEllipse(null, pen, new Point(7.5, 15.5), 4.2, 4.2);
                context.DrawGeometry(null, pen, s_regShaft);
                context.DrawGeometry(null, pen, s_regTooth1);
                context.DrawGeometry(null, pen, s_regTooth2);
                break;

            case BehaviorGraphNodeKind.Network:
                context.DrawEllipse(null, pen, new Point(12, 12), 9.5, 9.5);
                context.DrawGeometry(null, pen, s_netEquator);
                context.DrawGeometry(null, pen, s_netMeridian);
                break;
        }
    }

    private IBrush ResolveBrush(string resourceKey, Color fallback)
    {
        if (this.TryFindResource(resourceKey, ActualThemeVariant, out object? resource) && resource is IBrush brush)
        {
            return brush;
        }

        return new SolidColorBrush(fallback);
    }

    private Typeface ResolveAppTypeface(FontWeight weight)
    {
        if (this.TryFindResource("AppFontFamily", ActualThemeVariant, out object? resource) && resource is FontFamily family)
        {
            return new Typeface(family, FontStyle.Normal, weight);
        }

        return new Typeface(FontFamily.Default, FontStyle.Normal, weight);
    }

    private static string TruncateLabel(string value, int maxChars)
    {
        if (string.IsNullOrEmpty(value) || value.Length <= maxChars)
        {
            return value;
        }

        return string.Concat(value.AsSpan(0, maxChars - 1), "…");
    }
}
