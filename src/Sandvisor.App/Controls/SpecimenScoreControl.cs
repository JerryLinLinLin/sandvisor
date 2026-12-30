using System.Collections.Specialized;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.VisualTree;
using Sandvisor.App.Localization;
using Sandvisor.App.ViewModels;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.Controls;

/// <summary>
/// Single-visual owner-drawn safety score strip for Inspector Overview specimen tiles
/// (Editorial Typography: semantic dot + monospace score + quiet verdict word, with compact
/// status fallbacks for restarting, tampered, unresponsive, unmonitored, and pending states).
/// Runs a compositor frame loop strictly while a tile is actively restarting and visible.
/// </summary>
public sealed class SpecimenScoreControl : Control
{
    public static readonly StyledProperty<InspectorSandboxOption?> OptionProperty =
        AvaloniaProperty.Register<SpecimenScoreControl, InspectorSandboxOption?>(nameof(Option));

    private const double StripHeight = 20.0;
    private const double DotRadius = 2.75;
    private const double DotToScoreGap = 5.5;
    private const double ScoreToVerdictGap = 5.0;
    private const double UnmonitoredIconSize = 11.5;
    private const double UnmonitoredIconGap = 4.5;
    private const double ScoreFontSize = 12.5;
    private const double VerdictFontSize = 12.0;
    private const double QuietStatusFontSize = 11.5;
    private const double RestartSpinCycleSeconds = 1.1;

    private readonly List<Visual> _spinWatchedAncestors = [];

    private InspectorSandboxOption? _subscribedOption;
    private TopLevel? _subscribedTopLevel;
    private Window? _spinWatchedWindow;
    private bool _isAttached;
    private bool _spinRequested;
    private bool _frameCallbackPending;
    private long _spinStartTimestamp;
    private double _spinAngleDegrees;

    private bool _resourcesResolved;
    private IBrush _dotOnBrush = Brushes.ForestGreen;
    private IBrush _dotWarnBrush = Brushes.DarkOrange;
    private IBrush _dangerBrush = Brushes.Crimson;
    private IBrush _accentTextBrush = Brushes.RoyalBlue;
    private IBrush _inkMutedBrush = Brushes.Gray;
    private IBrush _inkMutedDimBrush = Brushes.Gray;
    private Typeface _monoSemiBoldTypeface = new(FontFamily.Default, FontStyle.Normal, FontWeight.SemiBold);
    private Typeface _appNormalTypeface = new(FontFamily.Default, FontStyle.Normal, FontWeight.Normal);

    static SpecimenScoreControl()
    {
        AffectsRender<SpecimenScoreControl>(OptionProperty);
    }

    public SpecimenScoreControl()
    {
        Height = StripHeight;
        Margin = new Thickness(0, 5, 0, 0);
        HorizontalAlignment = HorizontalAlignment.Stretch;
        ClipToBounds = true;
        IsHitTestVisible = false;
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

        base.OnDetachedFromVisualTree(e);
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);

        double width = Bounds.Width;
        double height = Bounds.Height;
        if (width <= 0.0 || height <= 0.0 || Option is not { } opt)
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
                rotationDegrees: _spinRequested ? _spinAngleDegrees : 0.0);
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
                rotationDegrees: 0.0);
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
                rotationDegrees: 0.0);
        }
        else if (opt.ShowUnmonitoredIcon)
        {
            RenderUnmonitoredRow(context, width, height);
        }
        else if (opt.ShowScoreRow)
        {
            RenderEditorialScoreRow(context, opt, width, height);
        }
        else if (opt.ShowPendingScore)
        {
            RenderPendingRow(context, width, height);
        }
    }

    private static void RenderCenteredStatusIcon(
        DrawingContext context,
        double width,
        double height,
        IconKind kind,
        double iconSize,
        double strokeThickness,
        IBrush brush,
        double rotationDegrees)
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
    }

    private void RenderEditorialScoreRow(
        DrawingContext context,
        InspectorSandboxOption opt,
        double width,
        double height)
    {
        IBrush scoreBrush = opt.IsSafetyScoreGood
            ? _dotOnBrush
            : (opt.IsSafetyScoreWarn ? _dotWarnBrush : _dangerBrush);

        FormattedText scoreText = CreateFormattedText(
            opt.SafetyScoreNumberText,
            _monoSemiBoldTypeface,
            ScoreFontSize,
            scoreBrush);

        FormattedText verdictText = CreateFormattedText(
            opt.SafetyVerdictShortText,
            _appNormalTypeface,
            VerdictFontSize,
            _inkMutedBrush);

        double dotDiameter = DotRadius * 2.0;
        double totalWidth = dotDiameter
            + DotToScoreGap
            + scoreText.Width
            + ScoreToVerdictGap
            + verdictText.Width;

        double x = Math.Max(0.0, Math.Round((width - totalWidth) / 2.0));
        double cy = height / 2.0;

        context.DrawEllipse(scoreBrush, null, new Point(x + DotRadius, cy), DotRadius, DotRadius);
        x += dotDiameter + DotToScoreGap;

        context.DrawText(scoreText, new Point(x, (height - scoreText.Height) / 2.0));
        x += scoreText.Width + ScoreToVerdictGap;

        context.DrawText(verdictText, new Point(x, (height - verdictText.Height) / 2.0));
    }

    private void RenderUnmonitoredRow(DrawingContext context, double width, double height)
    {
        FormattedText labelText = CreateFormattedText(
            Loc.Instance.InspectorOverviewUnmonitoredShort,
            _appNormalTypeface,
            QuietStatusFontSize,
            _inkMutedDimBrush);

        double totalWidth = UnmonitoredIconSize + UnmonitoredIconGap + labelText.Width;
        double x = Math.Max(0.0, Math.Round((width - totalWidth) / 2.0));

        SvgIcon.RenderIcon(
            context,
            IconKind.EyeOff,
            new Rect(x, (height - UnmonitoredIconSize) / 2.0, UnmonitoredIconSize, UnmonitoredIconSize),
            _inkMutedDimBrush,
            strokeThickness: 1.65);

        context.DrawText(labelText, new Point(x + UnmonitoredIconSize + UnmonitoredIconGap, (height - labelText.Height) / 2.0));
    }

    private void RenderPendingRow(DrawingContext context, double width, double height)
    {
        FormattedText labelText = CreateFormattedText(
            Loc.Instance.InspectorVerdictUnknown,
            _appNormalTypeface,
            QuietStatusFontSize,
            _inkMutedDimBrush);

        double x = Math.Max(0.0, Math.Round((width - labelText.Width) / 2.0));
        context.DrawText(labelText, new Point(x, (height - labelText.Height) / 2.0));
    }

    private static FormattedText CreateFormattedText(
        string text,
        Typeface typeface,
        double fontSize,
        IBrush brush) =>
        new(
            text,
            CultureInfo.CurrentUICulture,
            FlowDirection.LeftToRight,
            typeface,
            fontSize,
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

        if (!string.IsNullOrEmpty(e.PropertyName)
            && e.PropertyName is not (nameof(InspectorSandboxOption.IsRunning)
                or nameof(InspectorSandboxOption.IsRestarting)
                or nameof(InspectorSandboxOption.AgentHealth)
                or nameof(InspectorSandboxOption.IsAgentUnresponsive)
                or nameof(InspectorSandboxOption.IsAgentTampered)
                or nameof(InspectorSandboxOption.IsMonitoringEnabled)
                or nameof(InspectorSandboxOption.ShowUnmonitoredIcon)
                or nameof(InspectorSandboxOption.SafetyScore)
                or nameof(InspectorSandboxOption.SafetyScoreNumberText)
                or nameof(InspectorSandboxOption.SafetyVerdictShortText)
                or nameof(InspectorSandboxOption.ShowScoreRow)
                or nameof(InspectorSandboxOption.ShowPendingScore)))
        {
            return;
        }

        if (string.IsNullOrEmpty(e.PropertyName)
            || e.PropertyName == nameof(InspectorSandboxOption.IsRestarting))
        {
            SyncRestartSpinState();
        }

        InvalidateVisual();
    }

    private void OnThemeVariantChanged(object? sender, EventArgs e)
    {
        _resourcesResolved = false;
        InvalidateVisual();
    }

    private void OnTopLevelScalingChanged(object? sender, EventArgs e)
    {
        InvalidateVisual();
    }

    private void SyncRestartSpinState()
    {
        if (!_isAttached || Option is not { IsRestarting: true })
        {
            StopRestartSpin();
            return;
        }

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
        _inkMutedDimBrush = CreateDimmedBrush(_inkMutedBrush, 0.78);

        FontFamily monoFamily = ResolveFontFamily("MonoFontFamily");
        FontFamily appFamily = ResolveFontFamily("AppFontFamily");
        _monoSemiBoldTypeface = new Typeface(monoFamily, FontStyle.Normal, FontWeight.SemiBold);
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
