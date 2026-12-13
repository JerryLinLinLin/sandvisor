using System.Runtime.CompilerServices;
using Avalonia;
using Avalonia.Controls;
using Avalonia.VisualTree;

namespace Sandvisor.App.Controls;

/// <summary>
/// Tracks effective visual-tree visibility and host window minimized/hidden state for controls
/// with infinite XAML animations (such as <c>StatusPulseRing</c> and <c>OnboardingSpinner</c>),
/// toggling the <c>ActiveAnim</c> style class only while the control is genuinely rendered on screen.
/// Prevents Avalonia's VSync clock and render thread from burning idle CPU on hidden or tray-minimized controls.
/// </summary>
public static class EffectiveVisibilityAnimation
{
    public const string ActiveClassName = "ActiveAnim";

    private sealed class SubscriptionState
    {
        private readonly Control _control;
        private readonly List<Visual> _watchedVisuals = [];
        private Window? _hostWindow;
        private bool _attachedHandlers;

        public SubscriptionState(Control control)
        {
            _control = control;
        }

        public void Attach()
        {
            if (_attachedHandlers)
            {
                return;
            }

            _attachedHandlers = true;
            _control.AttachedToVisualTree += OnAttachedToVisualTree;
            _control.DetachedFromVisualTree += OnDetachedFromVisualTree;

            if (_control.IsAttachedToVisualTree())
            {
                SubscribeVisualChain();
                UpdateActiveClass();
            }
            else
            {
                _control.Classes.Set(ActiveClassName, false);
            }
        }

        public void Detach()
        {
            if (!_attachedHandlers)
            {
                return;
            }

            _attachedHandlers = false;
            _control.AttachedToVisualTree -= OnAttachedToVisualTree;
            _control.DetachedFromVisualTree -= OnDetachedFromVisualTree;
            UnsubscribeVisualChain();
            _control.Classes.Set(ActiveClassName, false);
        }

        private void OnAttachedToVisualTree(object? sender, VisualTreeAttachmentEventArgs e)
        {
            SubscribeVisualChain();
            UpdateActiveClass();
        }

        private void OnDetachedFromVisualTree(object? sender, VisualTreeAttachmentEventArgs e)
        {
            UnsubscribeVisualChain();
            _control.Classes.Set(ActiveClassName, false);
        }

        private void SubscribeVisualChain()
        {
            UnsubscribeVisualChain();

            Visual? current = _control;
            while (current is not null)
            {
                current.PropertyChanged += OnWatchedVisualPropertyChanged;
                _watchedVisuals.Add(current);

                if (current is Window window)
                {
                    _hostWindow = window;
                }

                current = current.GetVisualParent();
            }
        }

        private void UnsubscribeVisualChain()
        {
            for (int i = 0; i < _watchedVisuals.Count; i++)
            {
                _watchedVisuals[i].PropertyChanged -= OnWatchedVisualPropertyChanged;
            }

            _watchedVisuals.Clear();
            _hostWindow = null;
        }

        private void OnWatchedVisualPropertyChanged(object? sender, AvaloniaPropertyChangedEventArgs e)
        {
            if (e.Property == Visual.IsVisibleProperty
                || (ReferenceEquals(sender, _hostWindow) && e.Property == Window.WindowStateProperty))
            {
                UpdateActiveClass();
            }
        }

        private void UpdateActiveClass()
        {
            bool isEffectivelyShown = _control.IsAttachedToVisualTree()
                && _control.IsEffectivelyVisible
                && (_hostWindow is null
                    || (_hostWindow.IsVisible && _hostWindow.WindowState != WindowState.Minimized));

            _control.Classes.Set(ActiveClassName, isEffectivelyShown);
        }
    }

    private static readonly ConditionalWeakTable<Control, SubscriptionState> s_states = new();

    public static readonly AttachedProperty<bool> EnableProperty =
        AvaloniaProperty.RegisterAttached<Control, bool>(
            "Enable",
            typeof(EffectiveVisibilityAnimation));

    static EffectiveVisibilityAnimation()
    {
        EnableProperty.Changed.AddClassHandler<Control>(OnEnableChanged);
    }

    public static bool GetEnable(Control control)
    {
        ArgumentNullException.ThrowIfNull(control);
        return control.GetValue(EnableProperty);
    }

    public static void SetEnable(Control control, bool value)
    {
        ArgumentNullException.ThrowIfNull(control);
        control.SetValue(EnableProperty, value);
    }

    private static void OnEnableChanged(Control control, AvaloniaPropertyChangedEventArgs e)
    {
        if (e.NewValue is true)
        {
            SubscriptionState state = s_states.GetValue(control, static c => new SubscriptionState(c));
            state.Attach();
        }
        else if (s_states.TryGetValue(control, out SubscriptionState? existing))
        {
            existing.Detach();
        }
    }
}
