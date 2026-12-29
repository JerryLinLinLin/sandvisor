using System.Collections.Specialized;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Sandvisor.App.Localization;
using Sandvisor.App.ViewModels;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.Controls;

/// <summary>
/// Single-visual owner-drawn micro-metrics strip for Inspector Overview specimen cards.
/// Replaces the 45-control <c>SpecimenMicroMetricsTemplate</c> visual subtree with one lightweight
/// <see cref="Control"/> that shares <see cref="SvgIcon"/>'s compiled geometry cache, dynamically
/// hit-tests per-badge tooltips on hover, and runs a compositor frame loop strictly while a card
/// is actively restarting and visible.
/// </summary>
public sealed class SpecimenMicroMetricsControl : Control
{
    public static readonly StyledProperty<InspectorSandboxOption?> OptionProperty =
        AvaloniaProperty.Register<SpecimenMicroMetricsControl, InspectorSandboxOption?>(nameof(Option));

    private const double StripHeight = 18.0;
    private const double BadgeSpacing = 7.0;
    private const double MetricIconTextGap = 2.5;
    private const double IdleIconTextGap = 4.0;
    private const double MetricFontSize = 11.5;
    private const double RestartSpinCycleSeconds = 1.1;

    private readonly List<HitBadge> _hitBadges = [];
    private readonly List<MetricSegment> _segments = [];
    private readonly List<Visual> _spinWatchedAncestors = [];

    private InspectorSandboxOption? _subscribedOption;
    private TopLevel? _subscribedTopLevel;
    private Window? _spinWatchedWindow;
    private bool _isAttached;
    private bool _spinRequested;
    private bool _frameCallbackPending;
    private bool _tooltipRefreshScheduled;
    private long _spinStartTimestamp;
    private double _spinAngleDegrees;
    private Point? _lastHoverPoint;
    private string? _lastAppliedTooltip;

    private bool _resourcesResolved;
    private IBrush _dotOnBrush = Brushes.ForestGreen;
    private IBrush _dotWarnBrush = Brushes.DarkOrange;
    private IBrush _dangerBrush = Brushes.Crimson;
    private IBrush _accentTextBrush = Brushes.RoyalBlue;
    private IBrush _inkMutedBrush = Brushes.Gray;
    private IBrush _inkMutedDimBrush = Brushes.Gray;
    private Typeface _monoNormalTypeface = new(FontFamily.Default, FontStyle.Normal, FontWeight.Normal);
    private Typeface _monoMediumTypeface = new(FontFamily.Default, FontStyle.Normal, FontWeight.Medium);
    private Typeface _appNormalTypeface = new(FontFamily.Default, FontStyle.Normal, FontWeight.Normal);

    private readonly record struct HitBadge(Rect Bounds, Func<string> GetTooltip);

    private readonly record struct MetricSegment(
        IconKind Icon,
        double IconSize,
        double StrokeThickness,
        IBrush Brush,
        FormattedText? Text,
        Func<string> GetTooltip);

    static SpecimenMicroMetricsControl()
    {
        AffectsRender<SpecimenMicroMetricsControl>(OptionProperty);
    }

    public SpecimenMicroMetricsControl()
    {
        Height = StripHeight;
        Margin = new Thickness(0, 6, 0, 0);
        HorizontalAlignment = HorizontalAlignment.Stretch;
        ClipToBounds = true;
    }

    public InspectorSandboxOption? Option
    {
        get => GetValue(OptionProperty);
        set => SetValue(OptionProperty, value);
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        double width = double.IsInfinity(availableSize.Width) ? 0.0 : availableSize.Width;
        return new Size(width, StripHeight);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);

        if (change.Property == OptionProperty)
        {
            if (_isAttached)
            {
                SubscribeOption(change.GetNewValue<InspectorSandboxOption?>());
                SyncRestartSpinState();
            }

            ClearTooltip();
        }
        else if (change.Property == IsVisibleProperty && _isAttached)
        {
            SyncRestartSpinState();
        }
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        _isAttached = true;
        _resourcesResolved = false;

        ActualThemeVariantChanged += OnThemeVariantChanged;
        _subscribedTopLevel = TopLevel.GetTopLevel(this);
        if (_subscribedTopLevel is not null)
        {
            _subscribedTopLevel.ScalingChanged += OnTopLevelScalingChanged;
        }

        SubscribeOption(Option);
        SyncRestartSpinState();
        if (_lastHoverPoint is null && _lastAppliedTooltip is not null)
        {
            ClearTooltip();
        }

        InvalidateVisual();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        _isAttached = false;
        ActualThemeVariantChanged -= OnThemeVariantChanged;

        if (_subscribedTopLevel is not null)
        {
            _subscribedTopLevel.ScalingChanged -= OnTopLevelScalingChanged;
            _subscribedTopLevel = null;
        }

        StopRestartSpin();
        SubscribeOption(null);
        _lastHoverPoint = null;
        _tooltipRefreshScheduled = false;
        ClearTooltip();
        _hitBadges.Clear();
        _segments.Clear();

        base.OnDetachedFromVisualTree(e);
    }

    protected override void OnPointerEntered(PointerEventArgs e)
    {
        base.OnPointerEntered(e);
        Point pos = e.GetPosition(this);
        _lastHoverPoint = pos;
        UpdateHoverTooltip(pos);
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        Point pos = e.GetPosition(this);
        _lastHoverPoint = pos;
        UpdateHoverTooltip(pos);
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        _lastHoverPoint = null;
        ClearTooltip();
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);
        _hitBadges.Clear();

        double width = Bounds.Width;
        double height = Bounds.Height;
        if (width <= 0.0 || height <= 0.0)
        {
            return;
        }

        // Transparent hit-test fill so hollow outline icons and tiny gaps remain hoverable.
        context.FillRectangle(Brushes.Transparent, new Rect(0.0, 0.0, width, height));

        if (Option is not { } opt)
        {
            return;
        }

        EnsureResourcesResolved();

        if (opt.IsRestarting)
        {
            RenderCenteredStatusIcon(
                context,
                width,
                height,
                IconKind.Refresh,
                iconSize: 12.5,
                strokeThickness: 1.75,
                _accentTextBrush,
                rotationDegrees: _spinRequested ? _spinAngleDegrees : 0.0,
                static () => Loc.Instance.SandboxesStatusRestarting);
        }
        else if (opt.IsAgentTampered)
        {
            RenderCenteredStatusIcon(
                context,
                width,
                height,
                IconKind.Shield,
                iconSize: 12.5,
                strokeThickness: 1.75,
                _dangerBrush,
                rotationDegrees: 0.0,
                static () => Loc.Instance.AgentTamperedShort);
        }
        else if (opt.IsAgentUnresponsive)
        {
            RenderCenteredStatusIcon(
                context,
                width,
                height,
                IconKind.Unplug,
                iconSize: 12.5,
                strokeThickness: 1.75,
                _dotWarnBrush,
                rotationDegrees: 0.0,
                static () => Loc.Instance.InspectorOverviewAgentUnresponsive);
        }
        else if (opt.ShowUnmonitoredIcon)
        {
            RenderCenteredStatusIcon(
                context,
                width,
                height,
                IconKind.EyeOff,
                iconSize: 12.5,
                strokeThickness: 1.65,
                _inkMutedDimBrush,
                rotationDegrees: 0.0,
                static () => Loc.Instance.InspectorOverviewMonitoringDisabled);
        }
        else if (opt.ShowMicroMetricsRow)
        {
            RenderMicroMetricsRow(context, opt, width, height);
        }
        else if (opt.ShowIdleTimeMetric)
        {
            RenderIdleTimeRow(context, opt, width, height);
        }

        ScheduleHoverTooltipRefreshIfNeeded();
    }

    private void RenderCenteredStatusIcon(
        DrawingContext context,
        double width,
        double height,
        IconKind kind,
        double iconSize,
        double strokeThickness,
        IBrush brush,
        double rotationDegrees,
        Func<string> getTooltip)
    {
        double left = (width - iconSize) / 2.0;
        double top = (height - iconSize) / 2.0;
        var iconRect = new Rect(left, top, iconSize, iconSize);

        if (Math.Abs(rotationDegrees) > 0.01)
        {
            double cx = width / 2.0;
            double cy = height / 2.0;
            Matrix rot = Matrix.CreateTranslation(-cx, -cy)
                * Matrix.CreateRotation(rotationDegrees * (Math.PI / 180.0))
                * Matrix.CreateTranslation(cx, cy);
            using DrawingContext.PushedState state = context.PushTransform(rot);
            SvgIcon.RenderIcon(context, kind, iconRect, brush, strokeThickness);
        }
        else
        {
            SvgIcon.RenderIcon(context, kind, iconRect, brush, strokeThickness);
        }

        _hitBadges.Add(new HitBadge(new Rect(left - 3.0, 0.0, iconSize + 6.0, height), getTooltip));
    }

    private void RenderMicroMetricsRow(
        DrawingContext context,
        InspectorSandboxOption opt,
        double width,
        double height)
    {
        _segments.Clear();

        if (opt.ShowForensicHoldBadge)
        {
            _segments.Add(new MetricSegment(
                IconKind.Lock,
                11.5,
                1.75,
                _dotWarnBrush,
                Text: null,
                static () => Loc.Instance.InspectorForensicHoldBadge));
        }

        if (opt.HasSafetyScore)
        {
            IBrush scoreBrush = opt.IsSafetyScoreGood
                ? _dotOnBrush
                : (opt.IsSafetyScoreWarn ? _dotWarnBrush : _dangerBrush);
            _segments.Add(new MetricSegment(
                IconKind.Shield,
                11.5,
                1.75,
                scoreBrush,
                CreateFormattedText(opt.SafetyScoreNumberText, _monoMediumTypeface, scoreBrush),
                () => opt.SafetyScoreTooltipText));
        }

        if (opt.HasDetectionAlerts)
        {
            _segments.Add(new MetricSegment(
                IconKind.AlertTriangle,
                12.0,
                1.75,
                _dangerBrush,
                CreateFormattedText(opt.DetectionAlertCountNumberText, _monoMediumTypeface, _dangerBrush),
                () => opt.DetectionAlertsText));
        }

        if (opt.HasProcesses)
        {
            _segments.Add(new MetricSegment(
                IconKind.Activity,
                12.0,
                1.7,
                _inkMutedBrush,
                CreateFormattedText(opt.ProcessCountNumberText, _monoNormalTypeface, _inkMutedBrush),
                () => opt.ProcessCountText));
        }

        if (opt.HasExtractableArtifacts)
        {
            _segments.Add(new MetricSegment(
                IconKind.Package,
                12.0,
                1.75,
                _accentTextBrush,
                CreateFormattedText(opt.ExtractableArtifactCountNumberText, _monoMediumTypeface, _accentTextBrush),
                () => opt.ExtractableArtifactsText));
        }

        if (opt.HasPersistenceAlerts)
        {
            _segments.Add(new MetricSegment(
                IconKind.AlertTriangle,
                12.0,
                1.75,
                _dotWarnBrush,
                CreateFormattedText(opt.PersistenceCountNumberText, _monoMediumTypeface, _dotWarnBrush),
                () => opt.PersistenceAlertsText));
        }

        if (opt.HasBlockedNetworkAlerts)
        {
            _segments.Add(new MetricSegment(
                IconKind.Ban,
                12.0,
                1.75,
                _dangerBrush,
                CreateFormattedText(opt.BlockedNetworkCountNumberText, _monoMediumTypeface, _dangerBrush),
                () => opt.BlockedNetworkAlertsText));
        }

        if (_segments.Count == 0)
        {
            return;
        }

        double totalWidth = 0.0;
        for (int i = 0; i < _segments.Count; i++)
        {
            MetricSegment seg = _segments[i];
            totalWidth += seg.IconSize;
            if (seg.Text is not null)
            {
                totalWidth += MetricIconTextGap + seg.Text.Width;
            }
        }

        totalWidth += BadgeSpacing * (_segments.Count - 1);

        double x = Math.Max(0.0, Math.Round((width - totalWidth) / 2.0));
        for (int i = 0; i < _segments.Count; i++)
        {
            MetricSegment seg = _segments[i];
            double segStart = x;
            double iconTop = (height - seg.IconSize) / 2.0;
            SvgIcon.RenderIcon(context, seg.Icon, new Rect(x, iconTop, seg.IconSize, seg.IconSize), seg.Brush, seg.StrokeThickness);
            x += seg.IconSize;

            if (seg.Text is not null)
            {
                x += MetricIconTextGap;
                double textTop = (height - seg.Text.Height) / 2.0;
                context.DrawText(seg.Text, new Point(x, textTop));
                x += seg.Text.Width;
            }

            double segWidth = x - segStart;
            _hitBadges.Add(new HitBadge(new Rect(segStart - 2.5, 0.0, segWidth + 5.0, height), seg.GetTooltip));
            x += BadgeSpacing;
        }
    }

    private void RenderIdleTimeRow(
        DrawingContext context,
        InspectorSandboxOption opt,
        double width,
        double height)
    {
        string text = opt.LastActiveRelativeText;
        if (string.IsNullOrEmpty(text))
        {
            return;
        }

        FormattedText ft = CreateFormattedText(text, _appNormalTypeface, _inkMutedDimBrush);
        const double iconSize = 11.5;
        double totalWidth = iconSize + IdleIconTextGap + ft.Width;
        double x = Math.Max(0.0, Math.Round((width - totalWidth) / 2.0));

        SvgIcon.RenderIcon(
            context,
            IconKind.Clock,
            new Rect(x, (height - iconSize) / 2.0, iconSize, iconSize),
            _inkMutedDimBrush,
            strokeThickness: 1.65);

        context.DrawText(ft, new Point(x + iconSize + IdleIconTextGap, (height - ft.Height) / 2.0));
    }

    private static FormattedText CreateFormattedText(string text, Typeface typeface, IBrush brush) =>
        new(
            text,
            CultureInfo.CurrentUICulture,
            FlowDirection.LeftToRight,
            typeface,
            MetricFontSize,
            brush);

    private void SubscribeOption(InspectorSandboxOption? next)
    {
        if (ReferenceEquals(_subscribedOption, next))
        {
            return;
        }

        if (_subscribedOption is not null)
        {
            _subscribedOption.PropertyChanged -= OnOptionPropertyChanged;
            _subscribedOption = null;
        }

        if (next is not null)
        {
            _subscribedOption = next;
            next.PropertyChanged += OnOptionPropertyChanged;
        }
    }

    private void OnOptionPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (!_isAttached)
        {
            return;
        }

        if (e.PropertyName is nameof(InspectorSandboxOption.Name)
            or nameof(InspectorSandboxOption.TemplateName)
            or nameof(InspectorSandboxOption.LaunchTargetPath)
            or nameof(InspectorSandboxOption.LaunchTargetIsDirectory)
            or nameof(InspectorSandboxOption.LaunchIconBitmap)
            or nameof(InspectorSandboxOption.HasLaunchIcon)
            or nameof(InspectorSandboxOption.HasNoLaunchIcon)
            or nameof(InspectorSandboxOption.IsSelectedForEdit)
            or nameof(InspectorSandboxOption.IsRenaming)
            or nameof(InspectorSandboxOption.ShowNameText)
            or nameof(InspectorSandboxOption.RenameEditorTarget)
            or nameof(InspectorSandboxOption.RenameDraftText)
            or nameof(InspectorSandboxOption.StorageSizeBytes)
            or nameof(InspectorSandboxOption.CanOfflineScan)
            or nameof(InspectorSandboxOption.HasDisk)
            or nameof(InspectorSandboxOption.LifecycleMode)
            or nameof(InspectorSandboxOption.SpecimenTooltip))
        {
            return;
        }

        if (string.IsNullOrEmpty(e.PropertyName)
            || e.PropertyName == nameof(InspectorSandboxOption.IsRestarting))
        {
            SyncRestartSpinState();
        }

        if (_lastHoverPoint is null && _lastAppliedTooltip is not null)
        {
            ClearTooltip();
        }

        InvalidateVisual();
    }

    private void OnThemeVariantChanged(object? sender, EventArgs e)
    {
        _resourcesResolved = false;
        if (_lastHoverPoint is null && _lastAppliedTooltip is not null)
        {
            ClearTooltip();
        }

        InvalidateVisual();
    }

    private void OnTopLevelScalingChanged(object? sender, EventArgs e)
    {
        if (_lastHoverPoint is null && _lastAppliedTooltip is not null)
        {
            ClearTooltip();
        }

        InvalidateVisual();
    }

    private void SyncRestartSpinState()
    {
        if (!_isAttached || Option is not { IsRestarting: true })
        {
            StopRestartSpin();
            return;
        }

        // Only subscribe to ancestor IsVisible and Window.Classes while this card is actually restarting
        // (zero subscriptions on normal resting cards) so Detail -> Overview returns and NoAnimations toggles resume spin cleanly.
        EnsureSpinWatchersAttached();

        bool canAnimate = IsEffectivelyVisible
            && _spinWatchedWindow is { IsVisible: true } window
            && window.WindowState != WindowState.Minimized
            && !window.Classes.Contains("NoAnimations");

        if (!canAnimate)
        {
            _spinRequested = false;
            _spinAngleDegrees = 0.0;
            InvalidateVisual();
            return;
        }

        if (!_spinRequested)
        {
            _spinRequested = true;
            _spinStartTimestamp = Stopwatch.GetTimestamp();
            if (!_frameCallbackPending)
            {
                _frameCallbackPending = true;
                _spinWatchedWindow!.RequestAnimationFrame(OnRestartSpinFrame);
            }
        }
    }

    private void EnsureSpinWatchersAttached()
    {
        if (_spinWatchedAncestors.Count == 0)
        {
            Visual? current = this.GetVisualParent();
            while (current is not null)
            {
                if (current is not Window)
                {
                    current.PropertyChanged += OnSpinAncestorPropertyChanged;
                    _spinWatchedAncestors.Add(current);
                }

                current = current.GetVisualParent();
            }
        }

        Window? window = _subscribedTopLevel as Window ?? TopLevel.GetTopLevel(this) as Window;
        if (window is not null && !ReferenceEquals(_spinWatchedWindow, window))
        {
            DetachSpinWindow();
            _spinWatchedWindow = window;
            window.PropertyChanged += OnSpinWindowPropertyChanged;
            window.Classes.CollectionChanged += OnSpinWindowClassesChanged;
        }
    }

    private void OnSpinAncestorPropertyChanged(object? sender, AvaloniaPropertyChangedEventArgs e)
    {
        if (e.Property == Visual.IsVisibleProperty)
        {
            SyncRestartSpinState();
        }
    }

    private void OnSpinWindowPropertyChanged(object? sender, AvaloniaPropertyChangedEventArgs e)
    {
        if (e.Property == Window.WindowStateProperty || e.Property == Visual.IsVisibleProperty)
        {
            SyncRestartSpinState();
        }
    }

    private void OnSpinWindowClassesChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        SyncRestartSpinState();
    }

    private void OnRestartSpinFrame(TimeSpan _)
    {
        _frameCallbackPending = false;

        if (!_spinRequested
            || !_isAttached
            || Option is not { IsRestarting: true }
            || !IsEffectivelyVisible
            || _spinWatchedWindow is not { IsVisible: true } window
            || window.WindowState == WindowState.Minimized
            || window.Classes.Contains("NoAnimations"))
        {
            _spinRequested = false;
            _spinAngleDegrees = 0.0;
            if (_isAttached)
            {
                InvalidateVisual();
            }

            return;
        }

        double elapsedSec = Stopwatch.GetElapsedTime(_spinStartTimestamp).TotalSeconds;
        _spinAngleDegrees = (elapsedSec / RestartSpinCycleSeconds * 360.0) % 360.0;
        InvalidateVisual();
        _frameCallbackPending = true;
        window.RequestAnimationFrame(OnRestartSpinFrame);
    }

    private void StopRestartSpin()
    {
        _spinRequested = false;
        _spinAngleDegrees = 0.0;
        DetachSpinWatchers();
    }

    private void DetachSpinWatchers()
    {
        for (int i = 0; i < _spinWatchedAncestors.Count; i++)
        {
            _spinWatchedAncestors[i].PropertyChanged -= OnSpinAncestorPropertyChanged;
        }

        _spinWatchedAncestors.Clear();
        DetachSpinWindow();
    }

    private void DetachSpinWindow()
    {
        if (_spinWatchedWindow is not null)
        {
            _spinWatchedWindow.PropertyChanged -= OnSpinWindowPropertyChanged;
            _spinWatchedWindow.Classes.CollectionChanged -= OnSpinWindowClassesChanged;
            _spinWatchedWindow = null;
        }
    }

    private void ScheduleHoverTooltipRefreshIfNeeded()
    {
        if (_lastHoverPoint is not Point hoverPoint || _tooltipRefreshScheduled)
        {
            return;
        }

        string? nextTip = ResolveTooltipAt(hoverPoint);
        if (string.Equals(_lastAppliedTooltip, nextTip, StringComparison.Ordinal))
        {
            return;
        }

        _tooltipRefreshScheduled = true;
        Dispatcher.UIThread.Post(() =>
        {
            _tooltipRefreshScheduled = false;
            if (!_isAttached)
            {
                return;
            }

            if (_lastHoverPoint is Point currentPoint)
            {
                UpdateHoverTooltip(currentPoint);
            }
            else
            {
                ClearTooltip();
            }
        }, DispatcherPriority.Normal);
    }

    private string? ResolveTooltipAt(Point point)
    {
        for (int i = 0; i < _hitBadges.Count; i++)
        {
            if (_hitBadges[i].Bounds.Contains(point))
            {
                return _hitBadges[i].GetTooltip();
            }
        }

        return null;
    }

    private void UpdateHoverTooltip(Point point)
    {
        string? nextTip = ResolveTooltipAt(point);
        if (!string.Equals(_lastAppliedTooltip, nextTip, StringComparison.Ordinal))
        {
            _lastAppliedTooltip = nextTip;
            ToolTip.SetTip(this, nextTip);
        }
    }

    private void ClearTooltip()
    {
        if (_lastAppliedTooltip is not null)
        {
            _lastAppliedTooltip = null;
            ToolTip.SetTip(this, null);
        }
    }

    private void EnsureResourcesResolved()
    {
        if (_resourcesResolved)
        {
            return;
        }

        _resourcesResolved = true;
        _dotOnBrush = ResolveBrush("DotOnBrush", Brushes.ForestGreen);
        _dotWarnBrush = ResolveBrush("DotWarnBrush", Brushes.DarkOrange);
        _dangerBrush = ResolveBrush("DangerBrush", Brushes.Crimson);
        _accentTextBrush = ResolveBrush("AccentTextBrush", Brushes.RoyalBlue);
        _inkMutedBrush = ResolveBrush("InkMutedBrush", Brushes.Gray);
        _inkMutedDimBrush = CreateDimmedBrush(_inkMutedBrush, 0.72);

        FontFamily monoFamily = ResolveFontFamily("MonoFontFamily");
        FontFamily appFamily = ResolveFontFamily("AppFontFamily");
        _monoNormalTypeface = new Typeface(monoFamily, FontStyle.Normal, FontWeight.Normal);
        _monoMediumTypeface = new Typeface(monoFamily, FontStyle.Normal, FontWeight.Medium);
        _appNormalTypeface = new Typeface(appFamily, FontStyle.Normal, FontWeight.Normal);
    }

    private IBrush ResolveBrush(string resourceKey, IBrush fallback)
    {
        if (this.TryFindResource(resourceKey, ActualThemeVariant, out object? value)
            && value is IBrush brush)
        {
            return brush;
        }

        return fallback;
    }

    private FontFamily ResolveFontFamily(string resourceKey)
    {
        if (this.TryFindResource(resourceKey, ActualThemeVariant, out object? value)
            && value is FontFamily font)
        {
            return font;
        }

        return FontFamily.Default;
    }

    private static IBrush CreateDimmedBrush(IBrush source, double alphaFactor)
    {
        if (source is ISolidColorBrush solid)
        {
            Color c = solid.Color;
            byte alpha = (byte)Math.Clamp(Math.Round(c.A * solid.Opacity * alphaFactor), 0.0, 255.0);
            return new SolidColorBrush(Color.FromArgb(alpha, c.R, c.G, c.B));
        }

        return source;
    }
}
