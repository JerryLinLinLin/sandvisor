using System.Diagnostics;
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Styling;
using Avalonia.Threading;
using Sandvisor.App.Localization;

namespace Sandvisor.App.Controls;

public enum BehaviorGraphNodeKind
{
    Process = 0,
    File = 1,
    Registry = 2,
    Network = 3,
    Api = 4,
    Signal = 5,
    Finding = 6,
    TimelineEvent = 7,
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
/// Arranges causal telemetry into left-to-right zero-overlap swimlanes with exact label-pill AABB
/// collision avoidance, zero-jump live node insertion, smooth S-curve Bezier edges, and a gentle 20 fps
/// ambient breathing float that automatically pauses when inactive, minimized, hidden, animations off,
/// or when node count exceeds 60. The 16 ms physics timer runs strictly during drag/collision settling.
/// </summary>
public sealed class BehaviorGraphCanvas : Control
{
    private readonly record struct NodeBoundsBox(
        double HalfWidth,
        double TopExtent,
        double BottomExtent,
        double PillHalfWidth,
        double PillTopOffset,
        double PillHeight);

    private sealed class CachedEdgeCurve
    {
        public Point Start { get; set; }

        public Point Control1 { get; set; }

        public Point Control2 { get; set; }

        public Point End { get; set; }

        public StreamGeometry? Geometry { get; set; }
    }

    private sealed record CachedNodeText(
        string Label,
        string? SubLabel,
        FormattedText NormalLabelText,
        FormattedText SelectedLabelText,
        FormattedText? SubLabelText);

    private sealed class GraphRenderCache
    {
        public required ThemeVariant Theme { get; init; }

        public required double Scaling { get; init; }

        public required string CultureName { get; init; }

        public required IBrush SubtleBg { get; init; }

        public required IBrush MainBg { get; init; }

        public required IBrush ActiveBg { get; init; }

        public required IBrush AccentSoft { get; init; }

        public required IBrush WarnNodeFill { get; init; }

        public required IBrush DangerNodeFill { get; init; }

        public required IBrush LabelPillBg { get; init; }

        public required IBrush DotGridColorBrush { get; init; }

        public required IBrush LineStrong { get; init; }

        public required IBrush InkBrush { get; init; }

        public required IBrush InkSecondary { get; init; }

        public required IBrush InkMuted { get; init; }

        public required IBrush AccentText { get; init; }

        public required IBrush WarnBrush { get; init; }

        public required IBrush DangerBrush { get; init; }

        public required Pen LaneHairlinePen { get; init; }

        public required Pen DefaultEdgePen { get; init; }

        public required Pen ActiveEdgePen { get; init; }

        public required Pen WarnEdgePen { get; init; }

        public required Pen DangerEdgePen { get; init; }

        public required Pen DangerDashedEdgePen { get; init; }

        public required Pen WarnDashedEdgePen { get; init; }

        public required Pen HaloAccentPen { get; init; }

        public required Pen HaloWarnPen { get; init; }

        public required Pen HaloDangerPen { get; init; }

        public required Pen HaloLineStrongPen { get; init; }

        public required Pen NodeProcessPen { get; init; }

        public required Pen NodeProcessSelectedPen { get; init; }

        public required Pen NodeWarnPen { get; init; }

        public required Pen NodeWarnSelectedPen { get; init; }

        public required Pen NodeDangerPen { get; init; }

        public required Pen NodeDangerSelectedPen { get; init; }

        public required Pen NodeDefaultPen { get; init; }

        public required Pen NodeAccentSelectedPen { get; init; }

        public required Pen NodeAccentHoverPen { get; init; }

        public required Pen GlyphAccentPen { get; init; }

        public required Pen GlyphSecondaryPen { get; init; }

        public required Pen GlyphWarnPen { get; init; }

        public required Pen GlyphDangerPen { get; init; }

        public required Pen BadgeBorderPen { get; init; }

        public required Typeface LabelTypeface { get; init; }

        public required Typeface SubTypeface { get; init; }

        public required Typeface BadgeTypeface { get; init; }

        public Dictionary<string, CachedNodeText> NodeTexts { get; } = new(StringComparer.Ordinal);

        public Dictionary<string, FormattedText> BadgeTexts { get; } = new(StringComparer.Ordinal);
    }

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

    // Exact measured AABB collision & causal swimlane constants.
    private const double AabbPadX = 16.0;
    private const double AabbPadY = 14.0;
    private const double SwimlaneGapX = 48.0;
    private const double SwimlaneMinPitchX = 160.0;
    private const double SwimlaneRowGapY = 20.0;
    private const double SwimlaneTopClearanceY = 66.0;
    private const double DragPushStiffness = 0.28;
    private const double NeighborPushStiffness = 0.22;
    private const double PhysicsDamping = 0.78;
    private const double MaxNodeSpeedPerTick = 22.0;
    private const double VelocityStopThresholdSq = 0.04;
    private const int PhysicsSubsteps = 4;
    private const int MaxSettleTicksAfterRelease = 45;

    // Gentle 20 fps zero-G ambient breathing float constants.
    private const int MaxAmbientFloatNodeCount = 60;
    private const double AmbientFloatAmplitudeX = 1.2;
    private const double AmbientFloatAmplitudeY = 2.4;
    private const double AmbientDampLerpRate = 0.30;

    private static readonly TimeSpan s_physicsTickInterval = TimeSpan.FromMilliseconds(16);
    private static readonly TimeSpan s_ambientFloatInterval = TimeSpan.FromMilliseconds(50);
    private static readonly DashStyle s_dashedEdgeStyle = new([4.0, 3.0], 0.0);
    private static readonly DashStyle s_laneHairlineDash = new([3.0, 5.0], 0.0);

    private static readonly Geometry s_processBar = StreamGeometry.Parse("M4 9H20");
    private static readonly Geometry s_processLine = StreamGeometry.Parse("M8.5 14H15.5");
    private static readonly Geometry s_fileOuter = StreamGeometry.Parse("M15 2H6A2 2 0 0 0 4 4V20A2 2 0 0 0 6 22H18A2 2 0 0 0 20 20V7Z");
    private static readonly Geometry s_fileFold = StreamGeometry.Parse("M14 2V6A2 2 0 0 0 16 8H20");
    private static readonly Geometry s_regShaft = StreamGeometry.Parse("M10.8 12.2L20 3");
    private static readonly Geometry s_regTooth1 = StreamGeometry.Parse("M15.5 7.5L18.5 10.5");
    private static readonly Geometry s_regTooth2 = StreamGeometry.Parse("M18 5L20.5 7.5");
    private static readonly Geometry s_netEquator = StreamGeometry.Parse("M2.5 12H21.5");
    private static readonly Geometry s_netMeridian = StreamGeometry.Parse("M12 2.5A14.5 14.5 0 0 1 16 12A14.5 14.5 0 0 1 12 21.5A14.5 14.5 0 0 1 8 12A14.5 14.5 0 0 1 12 2.5Z");
    private static readonly StreamGeometry s_unitArrowhead = BuildUnitArrowhead();

    private static readonly Cursor s_handCursor = new(StandardCursorType.Hand);
    private static readonly Cursor s_panCursor = new(StandardCursorType.SizeAll);
    private static readonly Cursor s_arrowCursor = new(StandardCursorType.Arrow);

    private readonly Dictionary<string, Point> _preservedPositions = new(StringComparer.Ordinal);
    private readonly HashSet<string> _userDraggedIds = new(StringComparer.Ordinal);
    private readonly Dictionary<string, BehaviorGraphNode> _nodeLookup = new(StringComparer.Ordinal);
    private readonly Dictionary<string, double> _nodeFloatDamp = new(StringComparer.Ordinal);
    private readonly List<double> _swimlaneCentersX = [];
    private readonly List<CachedEdgeCurve> _edgeCurveCache = [];

    private GraphRenderCache? _renderCache;
    private DispatcherTimer? _physicsTimer;
    private DispatcherTimer? _ambientFloatTimer;
    private double _ambientPhaseSeconds;
    private long _lastAmbientTickTimestamp;
    private Window? _hostWindow;
    private bool _isWindowDeactivated;
    private bool _isWindowMinimized;
    private BehaviorGraphNode? _draggedNode;
    private BehaviorGraphNode? _contextMenuNode;
    private ContextMenu? _contextMenu;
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
    private bool _hasActivePhysics;
    private int _physicsSettleSteps;
    private Size _lastLayoutSize;
    private bool _hasInitialLayoutAtRealBounds;
    private bool _isAttached;
    private bool _needsLayout = true;
    private TopLevel? _topLevel;
    private DrawingGroup? _dotGridDrawing;
    private DrawingBrush? _dotGridBrush;
    private IBrush? _dotGridSourceBrush;
    private double _dotGridCachedPitch;
    private double _dotGridCachedDotSize;
    private double _dotGridCachedOriginX = double.NaN;
    private double _dotGridCachedOriginY = double.NaN;

    public event Action<BehaviorGraphNode?>? NodeSelected;

    public event Action<double>? ZoomChanged;

    public event Action<BehaviorGraphNode>? NodeLocateRequested;

    public event Action<BehaviorGraphNode>? NodeCopyRequested;

    public event Action? LayoutResetRequested;

    static BehaviorGraphCanvas()
    {
        GraphProperty.Changed.AddClassHandler<BehaviorGraphCanvas>((canvas, _) => canvas.OnGraphChanged());
        SelectedNodeIdProperty.Changed.AddClassHandler<BehaviorGraphCanvas>((canvas, _) => canvas.InvalidateVisual());
        EnableAnimationsProperty.Changed.AddClassHandler<BehaviorGraphCanvas>((canvas, _) =>
        {
            canvas.UpdatePhysicsTimerState();
            canvas.UpdateAmbientFloatTimerState();
        });
        LayoutResetVersionProperty.Changed.AddClassHandler<BehaviorGraphCanvas>((canvas, _) => canvas.ResetLayout());
        IsVisibleProperty.Changed.AddClassHandler<BehaviorGraphCanvas>((canvas, _) =>
        {
            canvas.UpdatePhysicsTimerState();
            canvas.UpdateAmbientFloatTimerState();
        });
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

    public bool IsPhysicsTimerRunning => _physicsTimer is { IsEnabled: true };

    public bool IsAmbientFloatRunning => _ambientFloatTimer is { IsEnabled: true };

    public bool IsAnimationTimerRunning => IsPhysicsTimerRunning;

    public bool HasActivePhysics => _hasActivePhysics;

    public Vector PanOffset => _panOffset;

    public double ZoomScale => _zoomScale;

    public Rect GetNodeBoundingBox(BehaviorGraphNode node)
    {
        ArgumentNullException.ThrowIfNull(node);
        NodeBoundsBox box = MeasureNodeBox(node);
        Point pos = node.BasePosition;
        return new Rect(
            pos.X - box.HalfWidth,
            pos.Y - box.TopExtent,
            box.HalfWidth * 2.0,
            box.TopExtent + box.BottomExtent);
    }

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
        _userDraggedIds.Clear();
        _swimlaneCentersX.Clear();
        _edgeCurveCache.Clear();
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
        UpdatePhysicsTimerState();
        UpdateAmbientFloatTimerState();
        InvalidateVisual();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        _isAttached = true;
        ActualThemeVariantChanged += OnRenderCacheInvalidated;
        _topLevel = TopLevel.GetTopLevel(this);
        if (_topLevel is not null)
        {
            _topLevel.ScalingChanged += OnRenderCacheInvalidated;
        }

        if (_topLevel is Window hostWindow)
        {
            _hostWindow = hostWindow;
            _isWindowMinimized = hostWindow.WindowState == WindowState.Minimized;
            _isWindowDeactivated = false;
            hostWindow.Activated += OnHostWindowActivated;
            hostWindow.Deactivated += OnHostWindowDeactivated;
            hostWindow.PropertyChanged += OnHostWindowPropertyChanged;
        }

        if (_nodeLookup.Count == 0 && Graph is { Nodes.Count: > 0 } graph)
        {
            for (int i = 0; i < graph.Nodes.Count; i++)
            {
                BehaviorGraphNode node = graph.Nodes[i];
                _nodeLookup[node.Id] = node;
            }
        }

        InvalidateRenderCache();
        UpdatePhysicsTimerState();
        UpdateAmbientFloatTimerState();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        ActualThemeVariantChanged -= OnRenderCacheInvalidated;
        if (_hostWindow is not null)
        {
            _hostWindow.Activated -= OnHostWindowActivated;
            _hostWindow.Deactivated -= OnHostWindowDeactivated;
            _hostWindow.PropertyChanged -= OnHostWindowPropertyChanged;
            _hostWindow = null;
        }

        if (_topLevel is not null)
        {
            _topLevel.ScalingChanged -= OnRenderCacheInvalidated;
            _topLevel = null;
        }

        if (_contextMenu is not null)
        {
            _contextMenu.Close();
            _contextMenu = null;
        }

        _contextMenuNode = null;
        _draggedNode = null;
        _didDragNode = false;
        _isPanning = false;
        _hoveredNodeId = null;

        _isAttached = false;
        _hasActivePhysics = false;
        _physicsSettleSteps = 0;
        StopPhysicsTimer();
        StopAmbientFloatTimer(resetVisualOffsets: false);
        InvalidateRenderCache();
        _nodeLookup.Clear();
        _edgeCurveCache.Clear();
        base.OnDetachedFromVisualTree(e);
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
            if (_userDraggedIds.Count == 0)
            {
                _preservedPositions.Clear();
            }

            _needsLayout = true;
            EnsureLayoutComputed();
        }

        InvalidateVisual();
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);

        PointerPointProperties props = e.GetCurrentPoint(this).Properties;
        Point pos = e.GetPosition(this);

        if (props.IsRightButtonPressed)
        {
            BehaviorGraphNode? rightHit = HitTestNode(pos);
            _contextMenuNode = rightHit;
            if (rightHit is not null)
            {
                SelectedNodeId = rightHit.Id;
                NodeSelected?.Invoke(rightHit);
                InvalidateVisual();
            }

            OpenContextMenu(rightHit);
            e.Handled = true;
            return;
        }

        bool isLeft = props.IsLeftButtonPressed;
        bool isMiddle = props.IsMiddleButtonPressed;
        if (!isLeft && !isMiddle)
        {
            return;
        }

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
            _userDraggedIds.Add(_draggedNode.Id);
            _preservedPositions[_draggedNode.Id] = nextWorld;
            _nodeFloatDamp[_draggedNode.Id] = 0.0;

            _hasActivePhysics = true;
            _physicsSettleSteps = MaxSettleTicksAfterRelease;
            StepCollisionPhysics(savePreservedPositions: true);
            UpdatePhysicsTimerState();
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

            UpdatePhysicsTimerState();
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
        UpdatePhysicsTimerState();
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

    private void OpenContextMenu(BehaviorGraphNode? targetNode)
    {
        _contextMenu?.Close();

        var items = new List<object>(3);
        if (targetNode is not null)
        {
            var locateItem = new MenuItem { Header = Loc.Instance.InspectorGraphContextLocateInEvents };
            locateItem.Click += (_, _) =>
            {
                if (_contextMenuNode is not null)
                {
                    NodeLocateRequested?.Invoke(_contextMenuNode);
                }
            };
            items.Add(locateItem);

            var copyItem = new MenuItem { Header = Loc.Instance.InspectorDetailCopy };
            copyItem.Click += (_, _) =>
            {
                if (_contextMenuNode is not null)
                {
                    NodeCopyRequested?.Invoke(_contextMenuNode);
                }
            };
            items.Add(copyItem);
            items.Add(new Separator());
        }

        var resetItem = new MenuItem { Header = Loc.Instance.InspectorGraphResetLayout };
        resetItem.Click += (_, _) =>
        {
            ResetLayout();
            LayoutResetRequested?.Invoke();
        };
        items.Add(resetItem);

        _contextMenu = new ContextMenu { ItemsSource = items };
        _contextMenu.Open(this);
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

        GraphRenderCache cache = EnsureRenderCache();

        context.FillRectangle(cache.SubtleBg, new Rect(0, 0, width, height));

        // Subtle infinite architectural dot grid locked to world coordinates (pre-alpha'd color, zero Opacity SaveLayer).
        DrawDotGrid(context, width, height, cache.DotGridColorBrush);

        BehaviorGraphModel? model = Graph;
        if (model is null || model.Nodes.Count == 0)
        {
            return;
        }

        if (_needsLayout)
        {
            EnsureLayoutComputed();
        }

        string? selectedId = SelectedNodeId;

        Matrix cameraMatrix = Matrix.CreateScale(_zoomScale, _zoomScale)
            * Matrix.CreateTranslation(_panOffset.X, _panOffset.Y);
        using DrawingContext.PushedState cameraState = context.PushTransform(cameraMatrix);

        // 0. Whisper-quiet vertical causal swimlane hairlines (world-locked, never floating).
        if (_swimlaneCentersX.Count > 1)
        {
            Point worldTopLeft = ScreenToWorld(new Point(0.0, 0.0));
            Point worldBottomRight = ScreenToWorld(new Point(width, height));
            double laneTop = worldTopLeft.Y - 40.0;
            double laneBottom = worldBottomRight.Y + 40.0;
            for (int c = 0; c < _swimlaneCentersX.Count; c++)
            {
                double laneX = _swimlaneCentersX[c];
                if (laneX >= worldTopLeft.X - 40.0 && laneX <= worldBottomRight.X + 40.0)
                {
                    context.DrawLine(cache.LaneHairlinePen, new Point(laneX, laneTop), new Point(laneX, laneBottom));
                }
            }
        }

        // 1. Draw directional S-curve Bezier edges first (underneath nodes and labels).
        EnsureEdgeCurveCacheSize(model.Edges.Count);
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
                edgePen = edge.IsDashed ? cache.DangerDashedEdgePen : cache.DangerEdgePen;
                arrowBrush = cache.DangerBrush;
            }
            else if (edge.IsWarning)
            {
                edgePen = edge.IsDashed ? cache.WarnDashedEdgePen : cache.WarnEdgePen;
                arrowBrush = cache.WarnBrush;
            }
            else if (isSelectedEdge)
            {
                edgePen = cache.ActiveEdgePen;
                arrowBrush = cache.AccentText;
            }
            else
            {
                edgePen = cache.DefaultEdgePen;
                arrowBrush = cache.LineStrong;
            }

            DrawDirectedEdge(context, src, dst, edgePen, arrowBrush, _edgeCurveCache[i]);
        }

        // 2. Draw node circles, subtle severity tints, and vector glyphs.
        for (int i = 0; i < model.Nodes.Count; i++)
        {
            BehaviorGraphNode node = model.Nodes[i];
            double radius = GetNodeRadius(node);
            bool isSelected = string.Equals(node.Id, selectedId, StringComparison.Ordinal);
            bool isHovered = string.Equals(node.Id, _hoveredNodeId, StringComparison.Ordinal);
            Point center = node.CurrentPosition;

            Pen nodePen;
            Pen glyphPen;
            Pen haloPen;

            if (node.IsDanger)
            {
                nodePen = isSelected ? cache.NodeDangerSelectedPen : cache.NodeDangerPen;
                glyphPen = cache.GlyphDangerPen;
                haloPen = cache.HaloDangerPen;
            }
            else if (node.IsWarning)
            {
                nodePen = isSelected ? cache.NodeWarnSelectedPen : cache.NodeWarnPen;
                glyphPen = cache.GlyphWarnPen;
                haloPen = cache.HaloWarnPen;
            }
            else if (node.Kind == BehaviorGraphNodeKind.Process)
            {
                nodePen = isSelected ? cache.NodeProcessSelectedPen : cache.NodeProcessPen;
                glyphPen = cache.GlyphAccentPen;
                haloPen = cache.HaloAccentPen;
            }
            else if (isSelected)
            {
                nodePen = cache.NodeAccentSelectedPen;
                glyphPen = cache.GlyphAccentPen;
                haloPen = cache.HaloAccentPen;
            }
            else if (isHovered)
            {
                nodePen = cache.NodeAccentHoverPen;
                glyphPen = cache.GlyphSecondaryPen;
                haloPen = cache.HaloLineStrongPen;
            }
            else
            {
                nodePen = cache.NodeDefaultPen;
                glyphPen = cache.GlyphSecondaryPen;
                haloPen = cache.HaloLineStrongPen;
            }

            IBrush fillBrush = isSelected
                ? cache.ActiveBg
                : isHovered
                    ? cache.AccentSoft
                    : node.IsDanger
                        ? cache.DangerNodeFill
                        : node.IsWarning
                            ? cache.WarnNodeFill
                            : cache.MainBg;

            if (isSelected)
            {
                context.DrawEllipse(null, haloPen, center, radius + 4.5, radius + 4.5);
            }

            context.DrawEllipse(fillBrush, nodePen, center, radius, radius);
            DrawNodeGlyph(context, node.Kind, center, radius, glyphPen);

            if (node.SignalCount > 0)
            {
                IBrush badgeBg = node.IsDanger ? cache.DangerBrush : cache.WarnBrush;
                var badgeCenter = new Point(center.X + (radius * 0.72), center.Y - (radius * 0.72));
                const double BadgeRadius = 8.2;
                context.DrawEllipse(badgeBg, cache.BadgeBorderPen, badgeCenter, BadgeRadius, BadgeRadius);

                string countLabel = node.SignalCount > 9
                    ? "9+"
                    : node.SignalCount.ToString(CultureInfo.InvariantCulture);
                FormattedText countText = GetOrCreateBadgeText(cache, countLabel);
                context.DrawText(
                    countText,
                    new Point(badgeCenter.X - (countText.Width / 2.0), badgeCenter.Y - (countText.Height / 2.0)));
            }
        }

        // 3. Draw crisp pre-alpha'd label pills and cached dual FormattedText on top.
        for (int i = 0; i < model.Nodes.Count; i++)
        {
            BehaviorGraphNode node = model.Nodes[i];
            double radius = GetNodeRadius(node);
            bool isSelected = string.Equals(node.Id, selectedId, StringComparison.Ordinal);
            Point center = node.CurrentPosition;

            CachedNodeText cachedText = GetOrCreateNodeText(cache, node);
            FormattedText labelText = isSelected ? cachedText.SelectedLabelText : cachedText.NormalLabelText;
            FormattedText? subText = cachedText.SubLabelText;

            double labelX = center.X - (labelText.Width / 2.0);
            double labelY = center.Y + radius + 5.0;
            double pillWidth = labelText.Width;
            double pillHeight = labelText.Height;

            if (subText is not null)
            {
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

            context.DrawRectangle(cache.LabelPillBg, null, new RoundedRect(pillRect, 5.0));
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
                    node.HasUserPosition = _userDraggedIds.Contains(node.Id);
                }
            }
        }

        if (_renderCache is not null)
        {
            // Prune cached labels for removed nodes to keep memory bounded across refreshes.
            if (model is null || model.Nodes.Count == 0)
            {
                _renderCache.NodeTexts.Clear();
            }
            else if (_renderCache.NodeTexts.Count > model.Nodes.Count * 2)
            {
                _renderCache.NodeTexts.Clear();
            }
        }

        if (previousDraggedId is not null && _nodeLookup.TryGetValue(previousDraggedId, out BehaviorGraphNode? rebound))
        {
            if (_didDragNode && !rebound.HasUserPosition && previousDragged is not null)
            {
                rebound.BasePosition = previousDragged.BasePosition;
                rebound.CurrentPosition = previousDragged.CurrentPosition;
                rebound.HasUserPosition = true;
                _userDraggedIds.Add(rebound.Id);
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
            _swimlaneCentersX.Clear();
            _edgeCurveCache.Clear();
            _nodeFloatDamp.Clear();
        }

        _needsLayout = true;
        EnsureLayoutComputed();
        UpdatePhysicsTimerState();
        UpdateAmbientFloatTimerState();
        InvalidateVisual();
    }

    private void OnRenderCacheInvalidated(object? sender, EventArgs e)
    {
        InvalidateRenderCache();
        InvalidateVisual();
    }

    private void InvalidateRenderCache()
    {
        _renderCache = null;
        _dotGridDrawing = null;
        _dotGridBrush = null;
        _dotGridSourceBrush = null;
    }

    private GraphRenderCache EnsureRenderCache()
    {
        double scaling = _topLevel?.RenderScaling ?? 1.0;
        string culture = CultureInfo.CurrentUICulture.Name;
        if (_renderCache is not null
            && _renderCache.Theme == ActualThemeVariant
            && Math.Abs(_renderCache.Scaling - scaling) < 0.001
            && string.Equals(_renderCache.CultureName, culture, StringComparison.Ordinal))
        {
            return _renderCache;
        }

        Color subtleBgColor = ResolveColor("SubtleBgBrush", Color.Parse("#F6F7FA"));
        Color mainBgColor = ResolveColor("MainBgBrush", Color.Parse("#FFFFFF"));
        Color lineColor = ResolveColor("LineBrush", Color.Parse("#E5E8EE"));
        Color lineStrongColor = ResolveColor("LineStrongBrush", Color.Parse("#CFD5E0"));
        Color accentColor = ResolveColor("AccentTextBrush", Color.Parse("#0066CC"));
        Color warnColor = ResolveColor("DotWarnBrush", Color.Parse("#D97706"));
        Color dangerColor = ResolveColor("DangerBrush", Color.Parse("#DC2626"));

        IBrush subtleBg = ResolveBrush("SubtleBgBrush", subtleBgColor);
        IBrush mainBg = ResolveBrush("MainBgBrush", mainBgColor);
        IBrush activeBg = ResolveBrush("ActiveBgBrush", Color.Parse("#E8F2FC"));
        IBrush accentSoft = ResolveBrush("AccentSoftBrush", Color.Parse("#EDF5FD"));
        IBrush lineStrong = ResolveBrush("LineStrongBrush", lineStrongColor);
        IBrush inkBrush = ResolveBrush("InkBrush", Color.Parse("#111827"));
        IBrush inkSecondary = ResolveBrush("InkSecondaryBrush", Color.Parse("#525E70"));
        IBrush inkMuted = ResolveBrush("InkMutedBrush", Color.Parse("#8590A2"));
        IBrush accentText = ResolveBrush("AccentTextBrush", accentColor);
        IBrush warnBrush = ResolveBrush("DotWarnBrush", warnColor);
        IBrush dangerBrush = ResolveBrush("DangerBrush", dangerColor);

        FontFamily appFont = ResolveAppFontFamily();

        _renderCache = new GraphRenderCache
        {
            Theme = ActualThemeVariant,
            Scaling = scaling,
            CultureName = culture,
            SubtleBg = subtleBg,
            MainBg = mainBg,
            ActiveBg = activeBg,
            AccentSoft = accentSoft,
            WarnNodeFill = new SolidColorBrush(BlendOpaque(mainBgColor, warnColor, 0.08)),
            DangerNodeFill = new SolidColorBrush(BlendOpaque(mainBgColor, dangerColor, 0.08)),
            LabelPillBg = new SolidColorBrush(Color.FromArgb(230, subtleBgColor.R, subtleBgColor.G, subtleBgColor.B)),
            DotGridColorBrush = new SolidColorBrush(Color.FromArgb(140, lineColor.R, lineColor.G, lineColor.B)),
            LineStrong = lineStrong,
            InkBrush = inkBrush,
            InkSecondary = inkSecondary,
            InkMuted = inkMuted,
            AccentText = accentText,
            WarnBrush = warnBrush,
            DangerBrush = dangerBrush,
            LaneHairlinePen = new Pen(new SolidColorBrush(Color.FromArgb(92, lineColor.R, lineColor.G, lineColor.B)), 1.0, dashStyle: s_laneHairlineDash),
            DefaultEdgePen = new Pen(lineStrong, 1.25, lineCap: PenLineCap.Round),
            ActiveEdgePen = new Pen(accentText, 1.5, lineCap: PenLineCap.Round),
            WarnEdgePen = new Pen(warnBrush, 1.4, lineCap: PenLineCap.Round),
            DangerEdgePen = new Pen(dangerBrush, 1.4, lineCap: PenLineCap.Round),
            DangerDashedEdgePen = new Pen(dangerBrush, 1.55, dashStyle: s_dashedEdgeStyle, lineCap: PenLineCap.Round),
            WarnDashedEdgePen = new Pen(warnBrush, 1.5, dashStyle: s_dashedEdgeStyle, lineCap: PenLineCap.Round),
            HaloAccentPen = new Pen(new SolidColorBrush(Color.FromArgb(82, accentColor.R, accentColor.G, accentColor.B)), 1.5),
            HaloWarnPen = new Pen(new SolidColorBrush(Color.FromArgb(82, warnColor.R, warnColor.G, warnColor.B)), 1.5),
            HaloDangerPen = new Pen(new SolidColorBrush(Color.FromArgb(82, dangerColor.R, dangerColor.G, dangerColor.B)), 1.5),
            HaloLineStrongPen = new Pen(new SolidColorBrush(Color.FromArgb(82, lineStrongColor.R, lineStrongColor.G, lineStrongColor.B)), 1.5),
            NodeProcessPen = new Pen(accentText, 1.9),
            NodeProcessSelectedPen = new Pen(accentText, 2.2),
            NodeWarnPen = new Pen(warnBrush, 1.75),
            NodeWarnSelectedPen = new Pen(warnBrush, 2.2),
            NodeDangerPen = new Pen(dangerBrush, 1.9),
            NodeDangerSelectedPen = new Pen(dangerBrush, 2.2),
            NodeDefaultPen = new Pen(lineStrong, 1.5),
            NodeAccentSelectedPen = new Pen(accentText, 2.2),
            NodeAccentHoverPen = new Pen(accentText, 1.5),
            GlyphAccentPen = new Pen(accentText, 1.75, lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round),
            GlyphSecondaryPen = new Pen(inkSecondary, 1.75, lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round),
            GlyphWarnPen = new Pen(warnBrush, 1.75, lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round),
            GlyphDangerPen = new Pen(dangerBrush, 1.75, lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round),
            BadgeBorderPen = new Pen(mainBg, 1.8),
            LabelTypeface = new Typeface(appFont, FontStyle.Normal, FontWeight.Medium),
            SubTypeface = new Typeface(appFont, FontStyle.Normal, FontWeight.Normal),
            BadgeTypeface = new Typeface(appFont, FontStyle.Normal, FontWeight.SemiBold),
        };

        return _renderCache;
    }

    private static CachedNodeText GetOrCreateNodeText(GraphRenderCache cache, BehaviorGraphNode node)
    {
        if (cache.NodeTexts.TryGetValue(node.Id, out CachedNodeText? existing)
            && string.Equals(existing.Label, node.Label, StringComparison.Ordinal)
            && string.Equals(existing.SubLabel, node.SubLabel, StringComparison.Ordinal))
        {
            return existing;
        }

        string truncated = TruncateLabel(node.Label, 22);
        var normalLabel = new FormattedText(
            truncated,
            CultureInfo.CurrentCulture,
            FlowDirection.LeftToRight,
            cache.LabelTypeface,
            11.5,
            cache.InkBrush);
        var selectedLabel = new FormattedText(
            truncated,
            CultureInfo.CurrentCulture,
            FlowDirection.LeftToRight,
            cache.LabelTypeface,
            11.5,
            cache.AccentText);

        FormattedText? subText = null;
        if (!string.IsNullOrWhiteSpace(node.SubLabel))
        {
            subText = new FormattedText(
                TruncateLabel(node.SubLabel, 20),
                CultureInfo.CurrentCulture,
                FlowDirection.LeftToRight,
                cache.SubTypeface,
                10.0,
                cache.InkMuted);
        }

        var created = new CachedNodeText(node.Label, node.SubLabel, normalLabel, selectedLabel, subText);
        cache.NodeTexts[node.Id] = created;
        return created;
    }

    private static FormattedText GetOrCreateBadgeText(GraphRenderCache cache, string countLabel)
    {
        if (cache.BadgeTexts.TryGetValue(countLabel, out FormattedText? existing))
        {
            return existing;
        }

        var created = new FormattedText(
            countLabel,
            CultureInfo.CurrentCulture,
            FlowDirection.LeftToRight,
            cache.BadgeTypeface,
            9.5,
            Brushes.White);
        cache.BadgeTexts[countLabel] = created;
        return created;
    }

    private void OnHostWindowActivated(object? sender, EventArgs e)
    {
        _isWindowDeactivated = false;
        _isWindowMinimized = _hostWindow?.WindowState == WindowState.Minimized;
        UpdateAmbientFloatTimerState();
    }

    private void OnHostWindowDeactivated(object? sender, EventArgs e)
    {
        _isWindowDeactivated = true;
        UpdateAmbientFloatTimerState();
    }

    private void OnHostWindowPropertyChanged(object? sender, AvaloniaPropertyChangedEventArgs e)
    {
        if (e.Property == Window.WindowStateProperty || e.Property == Visual.IsVisibleProperty)
        {
            _isWindowMinimized = _hostWindow is { WindowState: WindowState.Minimized } || _hostWindow is { IsVisible: false };
            UpdateAmbientFloatTimerState();
        }
    }

    private void UpdatePhysicsTimerState()
    {
        bool hasGraph = _isAttached && IsEffectivelyVisible && Graph is { Nodes.Count: > 0 };
        bool needsPhysics = hasGraph && ((_draggedNode is not null && _didDragNode) || _hasActivePhysics);

        if (needsPhysics)
        {
            if (_physicsTimer is null)
            {
                _physicsTimer = new DispatcherTimer { Interval = s_physicsTickInterval };
                _physicsTimer.Tick += OnPhysicsTimerTick;
            }

            if (!_physicsTimer.IsEnabled)
            {
                _physicsTimer.Start();
            }
        }
        else
        {
            if (!hasGraph)
            {
                _hasActivePhysics = false;
                _physicsSettleSteps = 0;
            }

            StopPhysicsTimer();
        }
    }

    private void StopPhysicsTimer()
    {
        if (_physicsTimer is not null)
        {
            _physicsTimer.Stop();
            _physicsTimer.Tick -= OnPhysicsTimerTick;
            _physicsTimer = null;
        }
    }

    private void UpdateAmbientFloatTimerState()
    {
        BehaviorGraphModel? model = Graph;
        bool shouldFloat = _isAttached
            && IsEffectivelyVisible
            && EnableAnimations
            && !_isWindowDeactivated
            && !_isWindowMinimized
            && model is { Nodes.Count: > 0 and <= MaxAmbientFloatNodeCount };

        if (shouldFloat)
        {
            if (_ambientFloatTimer is null)
            {
                _ambientFloatTimer = new DispatcherTimer { Interval = s_ambientFloatInterval };
                _ambientFloatTimer.Tick += OnAmbientFloatTick;
            }

            if (!_ambientFloatTimer.IsEnabled)
            {
                _lastAmbientTickTimestamp = Stopwatch.GetTimestamp();
                _ambientFloatTimer.Start();
            }
        }
        else
        {
            StopAmbientFloatTimer(resetVisualOffsets: true);
        }
    }

    private void StopAmbientFloatTimer(bool resetVisualOffsets)
    {
        if (_ambientFloatTimer is not null)
        {
            _ambientFloatTimer.Stop();
            _ambientFloatTimer.Tick -= OnAmbientFloatTick;
            _ambientFloatTimer = null;
        }

        if (resetVisualOffsets && Graph is { Nodes.Count: > 0 } model)
        {
            bool changed = false;
            for (int i = 0; i < model.Nodes.Count; i++)
            {
                BehaviorGraphNode node = model.Nodes[i];
                if (node.CurrentPosition != node.BasePosition)
                {
                    node.CurrentPosition = node.BasePosition;
                    changed = true;
                }
            }

            if (changed)
            {
                InvalidateVisual();
            }
        }
    }

    private void OnAmbientFloatTick(object? sender, EventArgs e)
    {
        BehaviorGraphModel? model = Graph;
        if (!_isAttached
            || !IsEffectivelyVisible
            || !EnableAnimations
            || _isWindowDeactivated
            || _isWindowMinimized
            || model is null
            || model.Nodes.Count == 0
            || model.Nodes.Count > MaxAmbientFloatNodeCount)
        {
            StopAmbientFloatTimer(resetVisualOffsets: true);
            return;
        }

        long nowTs = Stopwatch.GetTimestamp();
        double dt = _lastAmbientTickTimestamp != 0
            ? Math.Clamp(Stopwatch.GetElapsedTime(_lastAmbientTickTimestamp, nowTs).TotalSeconds, 0.0, 0.1)
            : 0.05;
        _lastAmbientTickTimestamp = nowTs;
        _ambientPhaseSeconds += dt;

        ApplyAmbientFloatOffsets(model);
        InvalidateVisual();
    }

    private void ApplyAmbientFloatOffsets(BehaviorGraphModel model)
    {
        string? hoveredId = _hoveredNodeId;
        BehaviorGraphNode? dragged = _draggedNode;

        for (int i = 0; i < model.Nodes.Count; i++)
        {
            BehaviorGraphNode node = model.Nodes[i];
            bool suppressFloat = ReferenceEquals(node, dragged)
                || (hoveredId is not null && string.Equals(node.Id, hoveredId, StringComparison.Ordinal));

            double damp = _nodeFloatDamp.TryGetValue(node.Id, out double existingDamp) ? existingDamp : 1.0;
            double targetDamp = suppressFloat ? 0.0 : 1.0;
            damp += (targetDamp - damp) * AmbientDampLerpRate;
            if (Math.Abs(targetDamp - damp) < 0.01)
            {
                damp = targetDamp;
            }

            _nodeFloatDamp[node.Id] = damp;

            if (damp <= 0.001)
            {
                node.CurrentPosition = node.BasePosition;
                continue;
            }

            double phaseX = node.FloatPhaseX;
            double phaseY = node.FloatPhaseY;
            double speedX = node.FloatSpeedX;
            double speedY = node.FloatSpeedY;
            if (speedX <= 0.001 || speedY <= 0.001)
            {
                int seed = Math.Abs(StringComparer.Ordinal.GetHashCode(node.Id));
                phaseX = (seed % 628) / 100.0;
                phaseY = ((seed * 7) % 628) / 100.0;
                speedX = 0.65 + ((seed % 50) / 100.0);
                speedY = 0.55 + (((seed * 3) % 50) / 100.0);
            }

            double ox = Math.Sin((_ambientPhaseSeconds * speedX) + phaseX) * AmbientFloatAmplitudeX * damp;
            double oy = Math.Cos((_ambientPhaseSeconds * speedY) + phaseY) * AmbientFloatAmplitudeY * damp;
            node.CurrentPosition = new Point(node.BasePosition.X + ox, node.BasePosition.Y + oy);
        }
    }

    private void OnPhysicsTimerTick(object? sender, EventArgs e)
    {
        BehaviorGraphModel? model = Graph;
        if (!_isAttached || !IsEffectivelyVisible || model is null || model.Nodes.Count == 0)
        {
            _hasActivePhysics = false;
            _physicsSettleSteps = 0;
            StopPhysicsTimer();
            return;
        }

        if ((_draggedNode is not null && _didDragNode) || _hasActivePhysics)
        {
            StepCollisionPhysics(savePreservedPositions: true);
            if (IsAmbientFloatRunning)
            {
                ApplyAmbientFloatOffsets(model);
            }

            InvalidateVisual();
        }
        else
        {
            StopPhysicsTimer();
        }
    }

    /// <summary>
    /// Runs 4 lightweight substeps of exact measured circle+label-pill AABB collision separation with velocity damping.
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
        NodeBoundsBox[] boxes = new NodeBoundsBox[count];
        for (int i = 0; i < count; i++)
        {
            boxes[i] = MeasureNodeBox(nodes[i]);
        }

        bool hadOverlap = false;

        for (int step = 0; step < PhysicsSubsteps; step++)
        {
            for (int i = 0; i < count; i++)
            {
                BehaviorGraphNode a = nodes[i];
                NodeBoundsBox boxA = boxes[i];
                bool aPinned = _didDragNode && ReferenceEquals(a, _draggedNode);

                for (int j = i + 1; j < count; j++)
                {
                    BehaviorGraphNode b = nodes[j];
                    NodeBoundsBox boxB = boxes[j];
                    bool bPinned = _didDragNode && ReferenceEquals(b, _draggedNode);

                    if (!TryComputeAabbSeparation(
                        a.BasePosition,
                        boxA,
                        b.BasePosition,
                        boxB,
                        i + j + 1,
                        out double sepX,
                        out double sepY))
                    {
                        continue;
                    }

                    hadOverlap = true;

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
                _userDraggedIds.Add(node.Id);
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

            node.CurrentPosition = node.BasePosition;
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
                    node.CurrentPosition = node.BasePosition;
                    if (savePreservedPositions)
                    {
                        _preservedPositions[node.Id] = node.BasePosition;
                    }
                }

                _hasActivePhysics = false;
                _physicsSettleSteps = 0;
                UpdatePhysicsTimerState();
            }
        }
    }

    private void EnsureLayoutComputed()
    {
        BehaviorGraphModel? model = Graph;
        if (model is null || model.Nodes.Count == 0)
        {
            _swimlaneCentersX.Clear();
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

        int nodeCount = model.Nodes.Count;
        var boxById = new Dictionary<string, NodeBoundsBox>(nodeCount, StringComparer.Ordinal);
        for (int i = 0; i < nodeCount; i++)
        {
            BehaviorGraphNode n = model.Nodes[i];
            boxById[n.Id] = MeasureNodeBox(n);
        }

        // Build causal parent lookup, preferring Process parents when multiple edges point to a node.
        var parentByTarget = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int i = 0; i < model.Edges.Count; i++)
        {
            BehaviorGraphEdge edge = model.Edges[i];
            if (!_nodeLookup.TryGetValue(edge.SourceId, out BehaviorGraphNode? src)
                || !_nodeLookup.ContainsKey(edge.TargetId)
                || string.Equals(edge.SourceId, edge.TargetId, StringComparison.Ordinal))
            {
                continue;
            }

            if (!parentByTarget.TryGetValue(edge.TargetId, out string? existingParentId))
            {
                parentByTarget[edge.TargetId] = edge.SourceId;
            }
            else if (_nodeLookup.TryGetValue(existingParentId, out BehaviorGraphNode? existingParent)
                && existingParent.Kind != BehaviorGraphNodeKind.Process
                && src.Kind == BehaviorGraphNodeKind.Process)
            {
                parentByTarget[edge.TargetId] = edge.SourceId;
            }
        }

        // Compute true left-to-right tree depth for every node (cycle-safe, max depth 16).
        var depthById = new Dictionary<string, int>(nodeCount, StringComparer.Ordinal);
        int maxDepth = 0;
        for (int i = 0; i < nodeCount; i++)
        {
            int depth = ComputeNodeDepth(model.Nodes[i], parentByTarget, depthById);
            if (depth > maxDepth)
            {
                maxDepth = depth;
            }
        }

        // Group nodes by swimlane column.
        var columns = new List<BehaviorGraphNode>[maxDepth + 1];
        for (int c = 0; c <= maxDepth; c++)
        {
            columns[c] = [];
        }

        var anchoredIds = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < nodeCount; i++)
        {
            BehaviorGraphNode node = model.Nodes[i];
            int col = depthById[node.Id];
            columns[col].Add(node);
            if (_preservedPositions.ContainsKey(node.Id))
            {
                anchoredIds.Add(node.Id);
            }
        }

        // Compute dynamic swimlane center X coordinates from measured half-widths (never cramped, never viewport-clamped).
        _swimlaneCentersX.Clear();
        double[] colHalfWidths = new double[maxDepth + 1];
        for (int c = 0; c <= maxDepth; c++)
        {
            double maxHalf = 64.0;
            List<BehaviorGraphNode> colNodes = columns[c];
            for (int i = 0; i < colNodes.Count; i++)
            {
                double hw = boxById[colNodes[i].Id].HalfWidth;
                if (hw > maxHalf)
                {
                    maxHalf = hw;
                }
            }

            colHalfWidths[c] = Math.Clamp(maxHalf, 64.0, 140.0);
        }

        double[] colCenterX = new double[maxDepth + 1];
        for (int c = 0; c <= maxDepth; c++)
        {
            if (c == 0)
            {
                colCenterX[0] = Math.Max(88.0, colHalfWidths[0] + 24.0);
            }
            else
            {
                double pitch = Math.Max(
                    SwimlaneMinPitchX,
                    colHalfWidths[c - 1] + colHalfWidths[c] + SwimlaneGapX);
                colCenterX[c] = colCenterX[c - 1] + pitch;
            }

            // If this column already has anchored auto-laid-out nodes, keep the lane hairline aligned with them.
            double sumX = 0.0;
            int autoCount = 0;
            List<BehaviorGraphNode> colNodes = columns[c];
            for (int i = 0; i < colNodes.Count; i++)
            {
                BehaviorGraphNode n = colNodes[i];
                if (anchoredIds.Contains(n.Id) && !_userDraggedIds.Contains(n.Id))
                {
                    sumX += n.BasePosition.X;
                    autoCount++;
                }
            }

            if (autoCount > 0)
            {
                colCenterX[c] = sumX / autoCount;
            }

            _swimlaneCentersX.Add(colCenterX[c]);
        }

        // Center swimlanes horizontally inside viewport on fresh layout when total width fits comfortably.
        if (anchoredIds.Count == 0 && maxDepth >= 0)
        {
            double minLeft = colCenterX[0] - colHalfWidths[0];
            double maxRight = colCenterX[maxDepth] + colHalfWidths[maxDepth];
            double contentW = maxRight - minLeft;
            if (contentW + 96.0 < width)
            {
                double shiftX = ((width - contentW) * 0.5) - minLeft;
                shiftX = Math.Max(0.0, shiftX);
                for (int c = 0; c <= maxDepth; c++)
                {
                    colCenterX[c] += shiftX;
                    _swimlaneCentersX[c] = colCenterX[c];
                }
            }
        }

        // Place columns strictly left-to-right so child Y ordering can follow parent Y.
        double targetCenterY = Math.Max(160.0, (height * 0.5) + 18.0);
        var placedNodes = new List<(BehaviorGraphNode Node, NodeBoundsBox Box)>(nodeCount);
        var newlyPlaced = new List<BehaviorGraphNode>();

        // Pre-register all already-anchored nodes so newly arriving nodes never overlap them!
        for (int i = 0; i < nodeCount; i++)
        {
            BehaviorGraphNode node = model.Nodes[i];
            if (anchoredIds.Contains(node.Id))
            {
                placedNodes.Add((node, boxById[node.Id]));
            }
        }

        for (int c = 0; c <= maxDepth; c++)
        {
            List<BehaviorGraphNode> colNodes = columns[c];
            if (colNodes.Count == 0)
            {
                continue;
            }

            List<BehaviorGraphNode> unplacedInCol = [];
            for (int i = 0; i < colNodes.Count; i++)
            {
                if (!anchoredIds.Contains(colNodes[i].Id))
                {
                    unplacedInCol.Add(colNodes[i]);
                }
            }

            if (unplacedInCol.Count == 0)
            {
                continue;
            }

            unplacedInCol.Sort((a, b) =>
            {
                if (c == 0)
                {
                    int rootCmp = b.IsRoot.CompareTo(a.IsRoot);
                    if (rootCmp != 0)
                    {
                        return rootCmp;
                    }
                }
                else
                {
                    double pyA = GetPreferredParentY(a, parentByTarget, targetCenterY);
                    double pyB = GetPreferredParentY(b, parentByTarget, targetCenterY);
                    int pyCmp = pyA.CompareTo(pyB);
                    if (pyCmp != 0)
                    {
                        return pyCmp;
                    }
                }

                int procCmp = (a.Kind == BehaviorGraphNodeKind.Process ? 0 : 1)
                    .CompareTo(b.Kind == BehaviorGraphNodeKind.Process ? 0 : 1);
                if (procCmp != 0)
                {
                    return procCmp;
                }

                int kindCmp = a.Kind.CompareTo(b.Kind);
                if (kindCmp != 0)
                {
                    return kindCmp;
                }

                return string.Compare(a.Label, b.Label, StringComparison.OrdinalIgnoreCase);
            });

            bool columnHasAnchored = unplacedInCol.Count < colNodes.Count;
            if (!columnHasAnchored)
            {
                // Fresh column stacking with exact AABB vertical clearance, centered around preferred Y average.
                double totalHeight = 0.0;
                double sumPreferredY = 0.0;
                for (int i = 0; i < unplacedInCol.Count; i++)
                {
                    NodeBoundsBox box = boxById[unplacedInCol[i].Id];
                    totalHeight += box.TopExtent + box.BottomExtent;
                    if (i > 0)
                    {
                        totalHeight += SwimlaneRowGapY;
                    }

                    sumPreferredY += c == 0
                        ? targetCenterY
                        : GetPreferredParentY(unplacedInCol[i], parentByTarget, targetCenterY);
                }

                double avgY = sumPreferredY / unplacedInCol.Count;
                double cursorTop = avgY - (totalHeight * 0.5);
                if (cursorTop < SwimlaneTopClearanceY)
                {
                    cursorTop = SwimlaneTopClearanceY;
                }

                for (int i = 0; i < unplacedInCol.Count; i++)
                {
                    BehaviorGraphNode node = unplacedInCol[i];
                    NodeBoundsBox box = boxById[node.Id];
                    double idealY = cursorTop + box.TopExtent;
                    Point slot = FindNearestFreeSlot(
                        colCenterX[c],
                        idealY,
                        box,
                        placedNodes);
                    node.BasePosition = slot;
                    node.CurrentPosition = slot;
                    placedNodes.Add((node, box));
                    newlyPlaced.Add(node);
                    cursorTop = slot.Y + box.BottomExtent + SwimlaneRowGapY;
                }
            }
            else
            {
                // Zero-jump incremental arrival: keep all existing nodes fixed and insert each new node
                // into the nearest free non-overlapping vertical slot in its causal swimlane.
                for (int i = 0; i < unplacedInCol.Count; i++)
                {
                    BehaviorGraphNode node = unplacedInCol[i];
                    NodeBoundsBox box = boxById[node.Id];
                    double preferredY = c == 0
                        ? targetCenterY
                        : GetPreferredParentY(node, parentByTarget, targetCenterY);
                    Point slot = FindNearestFreeSlot(
                        colCenterX[c],
                        Math.Max(preferredY, SwimlaneTopClearanceY + box.TopExtent),
                        box,
                        placedNodes);
                    node.BasePosition = slot;
                    node.CurrentPosition = slot;
                    placedNodes.Add((node, box));
                    newlyPlaced.Add(node);
                }
            }
        }

        // Final deterministic zero-overlap verification pass strictly on newly placed nodes
        // (anchored nodes never jump; zero viewport clamping).
        if (newlyPlaced.Count > 0 && nodeCount > 1)
        {
            var movableIds = new HashSet<string>(newlyPlaced.Count, StringComparer.Ordinal);
            for (int i = 0; i < newlyPlaced.Count; i++)
            {
                movableIds.Add(newlyPlaced[i].Id);
            }

            for (int iter = 0; iter < 48; iter++)
            {
                bool movedAny = false;
                for (int i = 0; i < nodeCount; i++)
                {
                    BehaviorGraphNode a = model.Nodes[i];
                    NodeBoundsBox boxA = boxById[a.Id];
                    bool aMovable = movableIds.Contains(a.Id);

                    for (int j = i + 1; j < nodeCount; j++)
                    {
                        BehaviorGraphNode b = model.Nodes[j];
                        NodeBoundsBox boxB = boxById[b.Id];
                        bool bMovable = movableIds.Contains(b.Id);
                        if (!aMovable && !bMovable)
                        {
                            continue;
                        }

                        if (!TryComputeAabbSeparation(
                            a.BasePosition,
                            boxA,
                            b.BasePosition,
                            boxB,
                            i + j + 1,
                            out double sepX,
                            out double sepY))
                        {
                            continue;
                        }

                        if (aMovable && bMovable)
                        {
                            a.BasePosition = new Point(a.BasePosition.X - (sepX * 0.52), a.BasePosition.Y - (sepY * 0.52));
                            b.BasePosition = new Point(b.BasePosition.X + (sepX * 0.52), b.BasePosition.Y + (sepY * 0.52));
                        }
                        else if (aMovable)
                        {
                            a.BasePosition = new Point(a.BasePosition.X - (sepX * 1.02), a.BasePosition.Y - (sepY * 1.02));
                        }
                        else
                        {
                            b.BasePosition = new Point(b.BasePosition.X + (sepX * 1.02), b.BasePosition.Y + (sepY * 1.02));
                        }

                        movedAny = true;
                    }
                }

                if (!movedAny)
                {
                    break;
                }
            }
        }

        // Persist all placed positions so subsequent live updates never cause existing nodes to jump.
        for (int i = 0; i < nodeCount; i++)
        {
            BehaviorGraphNode node = model.Nodes[i];
            _preservedPositions[node.Id] = node.BasePosition;
            node.CurrentPosition = node.BasePosition;
        }
    }

    private int ComputeNodeDepth(
        BehaviorGraphNode node,
        Dictionary<string, string> parentByTarget,
        Dictionary<string, int> depthCache)
    {
        if (depthCache.TryGetValue(node.Id, out int cached))
        {
            return cached;
        }

        var stack = new List<BehaviorGraphNode>(8);
        var visiting = new HashSet<string>(StringComparer.Ordinal);
        BehaviorGraphNode? cursor = node;
        int resolvedBaseDepth = 0;

        while (cursor is not null)
        {
            if (depthCache.TryGetValue(cursor.Id, out int knownDepth))
            {
                resolvedBaseDepth = knownDepth;
                break;
            }

            if (!visiting.Add(cursor.Id) || stack.Count >= 16)
            {
                resolvedBaseDepth = 0;
                break;
            }

            stack.Add(cursor);

            if (cursor.IsRoot
                || !parentByTarget.TryGetValue(cursor.Id, out string? parentId)
                || !_nodeLookup.TryGetValue(parentId, out BehaviorGraphNode? parentNode))
            {
                resolvedBaseDepth = -1;
                break;
            }

            cursor = parentNode;
        }

        int currentDepth = resolvedBaseDepth;
        for (int i = stack.Count - 1; i >= 0; i--)
        {
            currentDepth++;
            depthCache[stack[i].Id] = Math.Clamp(currentDepth, 0, 16);
        }

        return depthCache[node.Id];
    }

    private double GetPreferredParentY(
        BehaviorGraphNode node,
        Dictionary<string, string> parentByTarget,
        double fallbackY)
    {
        if (parentByTarget.TryGetValue(node.Id, out string? parentId)
            && _nodeLookup.TryGetValue(parentId, out BehaviorGraphNode? parent))
        {
            return parent.BasePosition.Y;
        }

        return fallbackY;
    }

    private static Point FindNearestFreeSlot(
        double laneX,
        double preferredY,
        NodeBoundsBox candidateBox,
        List<(BehaviorGraphNode Node, NodeBoundsBox Box)> placed)
    {
        if (!OverlapsAnyPlaced(new Point(laneX, preferredY), candidateBox, placed))
        {
            return new Point(laneX, preferredY);
        }

        const double StepY = 22.0;
        double minY = SwimlaneTopClearanceY + candidateBox.TopExtent;
        for (int ring = 1; ring <= 160; ring++)
        {
            double delta = ring * StepY;
            Point down = new(laneX, preferredY + delta);
            if (!OverlapsAnyPlaced(down, candidateBox, placed))
            {
                return down;
            }

            double upY = preferredY - delta;
            if (upY >= minY)
            {
                Point up = new(laneX, upY);
                if (!OverlapsAnyPlaced(up, candidateBox, placed))
                {
                    return up;
                }
            }
        }

        // Fallback far below the lowest placed node in this lane.
        double maxBottom = preferredY;
        for (int i = 0; i < placed.Count; i++)
        {
            double bottom = placed[i].Node.BasePosition.Y + placed[i].Box.BottomExtent;
            if (bottom > maxBottom)
            {
                maxBottom = bottom;
            }
        }

        return new Point(laneX, maxBottom + candidateBox.TopExtent + AabbPadY + 8.0);
    }

    private static bool OverlapsAnyPlaced(
        Point candidatePos,
        NodeBoundsBox candidateBox,
        List<(BehaviorGraphNode Node, NodeBoundsBox Box)> placed)
    {
        for (int i = 0; i < placed.Count; i++)
        {
            (BehaviorGraphNode other, NodeBoundsBox otherBox) = placed[i];
            if (TryComputeAabbSeparation(
                other.BasePosition,
                otherBox,
                candidatePos,
                candidateBox,
                i + 1,
                out _,
                out _))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryComputeAabbSeparation(
        Point posA,
        NodeBoundsBox boxA,
        Point posB,
        NodeBoundsBox boxB,
        int tieSeed,
        out double sepX,
        out double sepY)
    {
        double aCenterY = posA.Y + ((boxA.BottomExtent - boxA.TopExtent) * 0.5);
        double bCenterY = posB.Y + ((boxB.BottomExtent - boxB.TopExtent) * 0.5);
        double aHalfH = (boxA.TopExtent + boxA.BottomExtent) * 0.5;
        double bHalfH = (boxB.TopExtent + boxB.BottomExtent) * 0.5;

        double dx = posB.X - posA.X;
        double dy = bCenterY - aCenterY;
        double minSepX = boxA.HalfWidth + boxB.HalfWidth + AabbPadX;
        double minSepY = aHalfH + bHalfH + AabbPadY;
        double overlapX = minSepX - Math.Abs(dx);
        double overlapY = minSepY - Math.Abs(dy);

        if (overlapX <= 0.0 || overlapY <= 0.0)
        {
            sepX = 0.0;
            sepY = 0.0;
            return false;
        }

        if (overlapY <= overlapX)
        {
            double signY = Math.Abs(dy) < 0.01 ? ((tieSeed % 2 == 0) ? 1.0 : -1.0) : Math.Sign(dy);
            sepX = 0.0;
            sepY = signY * overlapY;
        }
        else
        {
            double signX = Math.Abs(dx) < 0.01 ? ((tieSeed % 2 == 0) ? 1.0 : -1.0) : Math.Sign(dx);
            sepX = signX * overlapX;
            sepY = 0.0;
        }

        return true;
    }

    private NodeBoundsBox MeasureNodeBox(BehaviorGraphNode node)
    {
        double radius = GetNodeRadius(node);
        double topExtent = radius + (node.SignalCount > 0 ? 4.0 : 0.0);
        const double PillPadX = 6.0;
        const double PillPadY = 2.0;

        double pillW;
        double pillH;
        if (_isAttached || _renderCache is not null)
        {
            GraphRenderCache cache = EnsureRenderCache();
            CachedNodeText cachedText = GetOrCreateNodeText(cache, node);
            double textW = cachedText.NormalLabelText.Width;
            double textH = cachedText.NormalLabelText.Height;
            if (cachedText.SubLabelText is not null)
            {
                textW = Math.Max(textW, cachedText.SubLabelText.Width);
                textH += 1.0 + cachedText.SubLabelText.Height;
            }

            pillW = textW + (PillPadX * 2.0);
            pillH = textH + (PillPadY * 2.0);
        }
        else
        {
            int labelLen = Math.Min(node.Label.Length, 22);
            int subLen = string.IsNullOrWhiteSpace(node.SubLabel) ? 0 : Math.Min(node.SubLabel.Length, 20);
            double estW = Math.Max(labelLen * 7.2, subLen * 6.2);
            pillW = estW + (PillPadX * 2.0);
            pillH = (subLen > 0 ? 30.0 : 16.0) + (PillPadY * 2.0);
        }

        double pillHalfW = pillW * 0.5;
        double pillTopOffset = radius + 5.0 - PillPadY;
        double bottomExtent = pillTopOffset + pillH;
        return new NodeBoundsBox(
            HalfWidth: Math.Max(radius, pillHalfW),
            TopExtent: topExtent,
            BottomExtent: bottomExtent,
            PillHalfWidth: pillHalfW,
            PillTopOffset: pillTopOffset,
            PillHeight: pillH);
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
            Point center = node.CurrentPosition;
            double radius = GetNodeRadius(node) + hitPad;
            double dx = worldPoint.X - center.X;
            double dy = worldPoint.Y - center.Y;
            if ((dx * dx) + (dy * dy) <= radius * radius)
            {
                return node;
            }

            // Also hit-test exact rendered label pill so clicking/dragging the text selects & moves the node.
            NodeBoundsBox box = MeasureNodeBox(node);
            double pillLeft = center.X - box.PillHalfWidth - hitPad;
            double pillRight = center.X + box.PillHalfWidth + hitPad;
            double pillTop = center.Y + box.PillTopOffset - hitPad;
            double pillBottom = center.Y + box.PillTopOffset + box.PillHeight + hitPad;
            if (worldPoint.X >= pillLeft
                && worldPoint.X <= pillRight
                && worldPoint.Y >= pillTop
                && worldPoint.Y <= pillBottom)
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

    private void EnsureEdgeCurveCacheSize(int edgeCount)
    {
        while (_edgeCurveCache.Count < edgeCount)
        {
            _edgeCurveCache.Add(new CachedEdgeCurve());
        }

        if (_edgeCurveCache.Count > edgeCount * 2 + 16)
        {
            _edgeCurveCache.RemoveRange(edgeCount, _edgeCurveCache.Count - edgeCount);
        }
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
        IBrush arrowBrush,
        CachedEdgeCurve curveCache)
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

        Point start;
        Point c1;
        Point c2;
        Point end;
        double ux;
        double uy;

        if (dx >= (r0 + r1 + 14.0))
        {
            // Clean horizontal causal S-curve exiting right rim and entering left rim.
            start = new Point(p0.X + r0, p0.Y);
            end = new Point(p1.X - r1, p1.Y);
            double bend = Math.Clamp((end.X - start.X) * 0.48, 28.0, 124.0);
            c1 = new Point(start.X + bend, start.Y);
            c2 = new Point(end.X - bend, end.Y);
            double tx = end.X - c2.X;
            double ty = end.Y - c2.Y;
            double tLen = Math.Sqrt((tx * tx) + (ty * ty));
            ux = tLen > 0.001 ? tx / tLen : 1.0;
            uy = tLen > 0.001 ? ty / tLen : 0.0;
        }
        else
        {
            // Fallback smooth curve when user dragged target left/vertically relative to source.
            double dirX = dx / dist;
            double dirY = dy / dist;
            start = new Point(p0.X + (dirX * r0), p0.Y + (dirY * r0));
            end = new Point(p1.X - (dirX * r1), p1.Y - (dirY * r1));
            double span = Math.Clamp(dist * 0.32, 18.0, 90.0);
            c1 = new Point(start.X + (dirX * span), start.Y + (dirY * span));
            c2 = new Point(end.X - (dirX * span), end.Y - (dirY * span));
            ux = dirX;
            uy = dirY;
        }

        if (curveCache.Geometry is null
            || Math.Abs(curveCache.Start.X - start.X) > 0.05
            || Math.Abs(curveCache.Start.Y - start.Y) > 0.05
            || Math.Abs(curveCache.Control1.X - c1.X) > 0.05
            || Math.Abs(curveCache.Control1.Y - c1.Y) > 0.05
            || Math.Abs(curveCache.Control2.X - c2.X) > 0.05
            || Math.Abs(curveCache.Control2.Y - c2.Y) > 0.05
            || Math.Abs(curveCache.End.X - end.X) > 0.05
            || Math.Abs(curveCache.End.Y - end.Y) > 0.05)
        {
            var geom = new StreamGeometry();
            using (StreamGeometryContext gc = geom.Open())
            {
                gc.BeginFigure(start, isFilled: false);
                gc.CubicBezierTo(c1, c2, end);
                gc.EndFigure(isClosed: false);
            }

            curveCache.Start = start;
            curveCache.Control1 = c1;
            curveCache.Control2 = c2;
            curveCache.End = end;
            curveCache.Geometry = geom;
        }

        context.DrawGeometry(null, edgePen, curveCache.Geometry);

        // Reuse single static unit arrowhead via PushTransform aligned to exact Bezier arrival tangent.
        var arrowTransform = new Matrix(ux, uy, -uy, ux, end.X, end.Y);
        using DrawingContext.PushedState arrowState = context.PushTransform(arrowTransform);
        context.DrawGeometry(arrowBrush, null, s_unitArrowhead);
    }

    private static void DrawNodeGlyph(
        DrawingContext context,
        BehaviorGraphNodeKind kind,
        Point center,
        double nodeRadius,
        Pen glyphPen)
    {
        double glyphSize = nodeRadius * 0.92;
        double scale = glyphSize / 24.0;
        double tx = center.X - (glyphSize / 2.0);
        double ty = center.Y - (glyphSize / 2.0);

        Matrix transform = Matrix.CreateScale(scale, scale) * Matrix.CreateTranslation(tx, ty);
        using DrawingContext.PushedState state = context.PushTransform(transform);

        switch (kind)
        {
            case BehaviorGraphNodeKind.Process:
                context.DrawRectangle(null, glyphPen, new RoundedRect(new Rect(4, 4, 16, 16), 3));
                context.DrawGeometry(null, glyphPen, s_processBar);
                context.DrawGeometry(null, glyphPen, s_processLine);
                break;

            case BehaviorGraphNodeKind.File:
                context.DrawGeometry(null, glyphPen, s_fileOuter);
                context.DrawGeometry(null, glyphPen, s_fileFold);
                break;

            case BehaviorGraphNodeKind.Registry:
                context.DrawEllipse(null, glyphPen, new Point(7.5, 15.5), 4.2, 4.2);
                context.DrawGeometry(null, glyphPen, s_regShaft);
                context.DrawGeometry(null, glyphPen, s_regTooth1);
                context.DrawGeometry(null, glyphPen, s_regTooth2);
                break;

            case BehaviorGraphNodeKind.Network:
                context.DrawEllipse(null, glyphPen, new Point(12, 12), 9.5, 9.5);
                context.DrawGeometry(null, glyphPen, s_netEquator);
                context.DrawGeometry(null, glyphPen, s_netMeridian);
                break;
        }
    }

    private static StreamGeometry BuildUnitArrowhead()
    {
        var geom = new StreamGeometry();
        using StreamGeometryContext gc = geom.Open();
        gc.BeginFigure(new Point(0.0, 0.0), isFilled: true);
        gc.LineTo(new Point(-7.0, 3.2));
        gc.LineTo(new Point(-7.0, -3.2));
        gc.EndFigure(isClosed: true);
        return geom;
    }

    private static Color BlendOpaque(Color baseColor, Color tintColor, double tintAlpha)
    {
        double inv = 1.0 - tintAlpha;
        byte r = (byte)Math.Clamp(Math.Round((baseColor.R * inv) + (tintColor.R * tintAlpha)), 0, 255);
        byte g = (byte)Math.Clamp(Math.Round((baseColor.G * inv) + (tintColor.G * tintAlpha)), 0, 255);
        byte b = (byte)Math.Clamp(Math.Round((baseColor.B * inv) + (tintColor.B * tintAlpha)), 0, 255);
        return Color.FromArgb(255, r, g, b);
    }

    private IBrush ResolveBrush(string resourceKey, Color fallback)
    {
        if (this.TryFindResource(resourceKey, ActualThemeVariant, out object? resource) && resource is IBrush brush)
        {
            return brush;
        }

        return new SolidColorBrush(fallback);
    }

    private Color ResolveColor(string resourceKey, Color fallback)
    {
        return ResolveBrush(resourceKey, fallback) is ISolidColorBrush sb ? sb.Color : fallback;
    }

    private FontFamily ResolveAppFontFamily()
    {
        if (this.TryFindResource("AppFontFamily", ActualThemeVariant, out object? resource) && resource is FontFamily family)
        {
            return family;
        }

        return FontFamily.Default;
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
