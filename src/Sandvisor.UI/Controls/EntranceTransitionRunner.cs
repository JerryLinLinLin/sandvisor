using Avalonia;
using Avalonia.Animation.Easings;
using Avalonia.Controls;
using Avalonia.Rendering.Composition;
using Avalonia.Rendering.Composition.Animations;
using Avalonia.VisualTree;

namespace Sandvisor.UI.Controls;

public enum EntranceTransitionKind
{
    /// <summary>115ms opacity + 150ms 6px upward glide (top-level pages &amp; Level 1 -> Level 2 drill-in).</summary>
    PageEntrance = 0,

    /// <summary>110ms opacity + 140ms 4px downward settle (Level 2 -> Level 1 return).</summary>
    StageReturn = 1,

    /// <summary>105ms opacity + 125ms 3px upward glide (primary underline tabs).</summary>
    PrimaryTabReveal = 2,

    /// <summary>100ms pure opacity fade with zero vertical shift (sub-tabs &amp; nested cold stage reveal).</summary>
    SubTabFade = 3,
}

/// <summary>
/// Runs GPU-composited entrance animations directly on Avalonia 12's <see cref="CompositionVisual"/>
/// (<c>Opacity</c> and <c>Translation</c>). Never writes <see cref="Visual.OpacityProperty"/> local
/// values, never mutates <see cref="Visual.RenderTransformProperty"/>, and never posts at
/// <c>DispatcherPriority.Loaded</c>, eliminating both pre-start blank white frames and
/// <c>FillMode.None</c> end-of-animation blinks while strictly honoring <c>Window.NoAnimations</c>.
/// </summary>
public sealed class EntranceTransitionRunner
{
    private static readonly CubicEaseOut s_cubicEaseOut = new();

    private Control? _activeTarget;
    private Control? _pendingTarget;
    private EntranceTransitionKind _pendingKind;
    private Func<bool>? _pendingCanAnimate;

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

        // For already-attached cached views (Home, Apps, Sandboxes, cached tabs), CompositionVisual is
        // immediately available even while IsVisible bindings are still propagating in the same PropertyChanged
        // turn. Starting directly on the compositor batches Opacity/Translation with IsVisible = true on Frame 0.
        CompositionVisual? visual = ElementComposition.GetElementVisual(target);
        if (visual is not null && !visual.IsDisposed)
        {
            _activeTarget = target;
            StartCompositionEntrance(visual, kind);
            return;
        }

        // For brand-new lazy-mounted views whose ContentPresenter has not yet attached them to the visual tree,
        // wait for AttachedToVisualTree (which fires before the first compositor commit with a valid visual).
        _pendingTarget = target;
        _pendingKind = kind;
        _pendingCanAnimate = canAnimate;
        target.AttachedToVisualTree += OnPendingTargetAttachedToVisualTree;
    }

    public void Cancel()
    {
        DetachPendingTarget();

        Control? previousTarget = _activeTarget;
        _activeTarget = null;
        if (previousTarget is null)
        {
            return;
        }

        CompositionVisual? visual = ElementComposition.GetElementVisual(previousTarget);
        if (visual is null || visual.IsDisposed)
        {
            return;
        }

        // Do NOT call CompositionObject.StopAnimation: in Avalonia 12.2 it mutates Server.Animations
        // directly on the UI thread without holding ServerCompositor._lock, fails to cancel same-batch
        // PendingAnimations, and leaves server opacity/translation frozen mid-frame because client defaults
        // (1.0f / default) skip equality checks. A client-side dirty-flip cancels both pending and active
        // server animations atomically on the next compositor batch commit and restores exact resting values.
        float targetOpacity = (float)Math.Clamp(previousTarget.Opacity, 0.0, 1.0);
        float nudge = targetOpacity > 0.5f ? targetOpacity - 0.001f : targetOpacity + 0.001f;
        visual.Opacity = nudge;
        visual.Opacity = targetOpacity;

        visual.Translation = new Vector3D(0.0, 0.001, 0.0);
        visual.Translation = default;
    }

    private void OnPendingTargetAttachedToVisualTree(object? sender, VisualTreeAttachmentEventArgs e)
    {
        Control? target = _pendingTarget;
        EntranceTransitionKind kind = _pendingKind;
        Func<bool>? canAnimate = _pendingCanAnimate;
        DetachPendingTarget();

        if (target is null
            || !ReferenceEquals(sender, target)
            || !target.IsAttachedToVisualTree()
            || !target.IsEffectivelyVisible
            || !CanAnimateTarget(target, canAnimate))
        {
            return;
        }

        CompositionVisual? visual = ElementComposition.GetElementVisual(target);
        if (visual is null || visual.IsDisposed)
        {
            return;
        }

        _activeTarget = target;
        StartCompositionEntrance(visual, kind);
    }

    private void DetachPendingTarget()
    {
        if (_pendingTarget is not null)
        {
            _pendingTarget.AttachedToVisualTree -= OnPendingTargetAttachedToVisualTree;
            _pendingTarget = null;
        }

        _pendingCanAnimate = null;
    }

    private static void StartCompositionEntrance(CompositionVisual visual, EntranceTransitionKind kind)
    {
        (int opacityDurationMs, int translateDurationMs, double startY) = ResolveSpec(kind);
        Compositor compositor = visual.Compositor;

        // Never cache CompositionAnimation across Compositor instances (multi-window / headless isolation).
        // Easing must be attached to the destination keyframe (1.0f) so EvaluateImpl applies CubicEaseOut.
        ScalarKeyFrameAnimation opacityAnim = compositor.CreateScalarKeyFrameAnimation();
        opacityAnim.Target = "Opacity";
        opacityAnim.Duration = TimeSpan.FromMilliseconds(opacityDurationMs);
        opacityAnim.InsertKeyFrame(0.0f, 0.0f);
        opacityAnim.InsertKeyFrame(1.0f, 1.0f, s_cubicEaseOut);
        visual.StartAnimation("Opacity", opacityAnim);

        if (Math.Abs(startY) > 0.01)
        {
            Vector3DKeyFrameAnimation translationAnim = compositor.CreateVector3DKeyFrameAnimation();
            translationAnim.Target = "Translation";
            translationAnim.Duration = TimeSpan.FromMilliseconds(translateDurationMs);
            translationAnim.InsertKeyFrame(0.0f, new Vector3D(0.0, startY, 0.0));
            translationAnim.InsertKeyFrame(1.0f, default, s_cubicEaseOut);
            visual.StartAnimation("Translation", translationAnim);
        }
    }

    private static (int OpacityDurationMs, int TranslateDurationMs, double StartY) ResolveSpec(EntranceTransitionKind kind) => kind switch
    {
        EntranceTransitionKind.StageReturn => (110, 140, -4.0),
        EntranceTransitionKind.PrimaryTabReveal => (105, 125, 3.0),
        EntranceTransitionKind.SubTabFade => (100, 0, 0.0),
        _ => (115, 150, 6.0),
    };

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

        // Before first attachment (lazy-mounted ContentControl whose presenter has not attached yet),
        // defer the final Window check to AttachedToVisualTree once the control is rooted.
        return !target.IsAttachedToVisualTree();
    }
}
