using Avalonia;
using Avalonia.Animation;
using Avalonia.Animation.Easings;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;

namespace Sandvisor.UI.Controls;

public enum EntranceTransitionKind
{
    /// <summary>150ms CubicEaseOut fade + 6px upward glide (top-level pages &amp; Level 1 -> Level 2 drill-in).</summary>
    PageEntrance = 0,

    /// <summary>140ms CubicEaseOut fade + 4px downward settle (Level 2 -> Level 1 return).</summary>
    StageReturn = 1,

    /// <summary>125ms CubicEaseOut fade + 3px upward glide (primary underline tabs).</summary>
    PrimaryTabReveal = 2,

    /// <summary>100ms CubicEaseOut pure fade with zero vertical shift (dense table &amp; drawer sub-tabs).</summary>
    SubTabFade = 3,
}

/// <summary>
/// Coordinates lightweight GPU-composited entrance animations deferred to <see cref="DispatcherPriority.Loaded"/>
/// so newly lazy-mounted views complete their first template/layout pass before the wall-clock animation begins.
/// Prevents both pre-layout flash and <see cref="FillMode.None"/> end-of-animation blank blinks, while honoring
/// <c>Window.NoAnimations</c> and window visibility/minimized state cleanly.
/// </summary>
public sealed class EntranceTransitionRunner
{
    private static readonly Animation s_pageEntranceAnimation = BuildVerticalAnimation(150, 6.0);
    private static readonly Animation s_stageReturnAnimation = BuildVerticalAnimation(140, -4.0);
    private static readonly Animation s_primaryTabRevealAnimation = BuildVerticalAnimation(125, 3.0);
    private static readonly Animation s_subTabFadeAnimation = BuildFadeOnlyAnimation(100);

    private CancellationTokenSource? _activeCts;
    private Control? _activeTarget;

    public void Run(
        Control target,
        EntranceTransitionKind kind,
        Func<bool>? canAnimate = null)
    {
        ArgumentNullException.ThrowIfNull(target);

        Cancel();
        if (!CanAnimateTarget(target, canAnimate))
        {
            return;
        }

        var cts = new CancellationTokenSource();
        CancellationToken token = cts.Token;
        _activeCts = cts;
        _activeTarget = target;

        // Hide immediately before the first layout/render commit so newly mounted or newly visible views
        // never flash at full opacity prior to the Loaded-deferred animation starting.
        target.Opacity = 0.0;

        Dispatcher.UIThread.Post(
            () => _ = StartDeferredAnimationAsync(target, kind, cts, canAnimate, token),
            DispatcherPriority.Loaded);
    }

    public void Cancel()
    {
        Control? previousTarget = _activeTarget;
        CancellationTokenSource? previousCts = _activeCts;
        _activeTarget = null;
        _activeCts = null;

        if (previousCts is not null)
        {
            previousCts.Cancel();
            previousCts.Dispose();
        }

        previousTarget?.ClearValue(Visual.OpacityProperty);
    }

    private async Task StartDeferredAnimationAsync(
        Control target,
        EntranceTransitionKind kind,
        CancellationTokenSource cts,
        Func<bool>? canAnimate,
        CancellationToken token)
    {
        // If cancelled or superseded before Loaded ran, Cancel() already cleared the old target's Opacity;
        // never clear target.Opacity here or we could wipe out a replacement run's Opacity = 0.0 pre-hide.
        if (token.IsCancellationRequested || !ReferenceEquals(_activeCts, cts))
        {
            return;
        }

        if (!target.IsAttachedToVisualTree()
            || !target.IsEffectivelyVisible
            || !CanAnimateTarget(target, canAnimate))
        {
            if (ReferenceEquals(_activeCts, cts))
            {
                target.ClearValue(Visual.OpacityProperty);
            }

            ReleaseIfCurrent(cts);
            return;
        }

        Animation animation = ResolveAnimation(kind);

        try
        {
            Task animationTask = animation.RunAsync(target, token);

            // Clear the pre-deferral LocalValue (Opacity = 0.0) once Tick 0 has applied BindingPriority.Animation
            // so when FillMode.None drops the animation priority at t = duration, Opacity lands seamlessly on 1.0
            // without a 1-frame blank blink back to LocalValue 0.0.
            TopLevel? topLevel = TopLevel.GetTopLevel(target);
            if (topLevel is not null)
            {
                topLevel.RequestAnimationFrame(_ => Dispatcher.UIThread.Post(
                    () =>
                    {
                        if (!token.IsCancellationRequested && ReferenceEquals(_activeCts, cts))
                        {
                            target.ClearValue(Visual.OpacityProperty);
                        }
                    },
                    DispatcherPriority.Loaded));
            }
            else
            {
                Dispatcher.UIThread.Post(
                    () =>
                    {
                        if (!token.IsCancellationRequested && ReferenceEquals(_activeCts, cts))
                        {
                            target.ClearValue(Visual.OpacityProperty);
                        }
                    },
                    DispatcherPriority.Background);
            }

            await animationTask;
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            if (ReferenceEquals(_activeCts, cts))
            {
                target.ClearValue(Visual.OpacityProperty);
            }

            ReleaseIfCurrent(cts);
        }
    }

    private void ReleaseIfCurrent(CancellationTokenSource cts)
    {
        if (ReferenceEquals(_activeCts, cts))
        {
            _activeCts = null;
            _activeTarget = null;
            cts.Dispose();
        }
    }

    private static bool CanAnimateTarget(Control target, Func<bool>? canAnimate)
    {
        if (canAnimate is not null && !canAnimate())
        {
            return false;
        }

        if (TopLevel.GetTopLevel(target) is Window window)
        {
            return window.IsVisible
                && window.WindowState != WindowState.Minimized
                && !window.Classes.Contains("NoAnimations");
        }

        // Before first attachment (e.g., lazy-mounted content control whose presenter has not yet attached),
        // defer the final Window check to the Loaded callback when target is rooted.
        return !target.IsAttachedToVisualTree();
    }

    private static Animation ResolveAnimation(EntranceTransitionKind kind) => kind switch
    {
        EntranceTransitionKind.StageReturn => s_stageReturnAnimation,
        EntranceTransitionKind.PrimaryTabReveal => s_primaryTabRevealAnimation,
        EntranceTransitionKind.SubTabFade => s_subTabFadeAnimation,
        _ => s_pageEntranceAnimation,
    };

    private static Animation BuildVerticalAnimation(int durationMs, double startY) => new()
    {
        Duration = TimeSpan.FromMilliseconds(durationMs),
        Easing = new CubicEaseOut(),
        FillMode = FillMode.None,
        Children =
        {
            new KeyFrame
            {
                Cue = new Cue(0.0),
                Setters =
                {
                    new Setter(Visual.OpacityProperty, 0.0),
                    new Setter(TranslateTransform.YProperty, startY),
                },
            },
            new KeyFrame
            {
                Cue = new Cue(1.0),
                Setters =
                {
                    new Setter(Visual.OpacityProperty, 1.0),
                    new Setter(TranslateTransform.YProperty, 0.0),
                },
            },
        },
    };

    private static Animation BuildFadeOnlyAnimation(int durationMs) => new()
    {
        Duration = TimeSpan.FromMilliseconds(durationMs),
        Easing = new CubicEaseOut(),
        FillMode = FillMode.None,
        Children =
        {
            new KeyFrame
            {
                Cue = new Cue(0.0),
                Setters =
                {
                    new Setter(Visual.OpacityProperty, 0.0),
                },
            },
            new KeyFrame
            {
                Cue = new Cue(1.0),
                Setters =
                {
                    new Setter(Visual.OpacityProperty, 1.0),
                },
            },
        },
    };
}
