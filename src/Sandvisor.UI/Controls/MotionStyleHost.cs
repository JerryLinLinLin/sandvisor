using System.Collections.Specialized;
using System.Runtime.CompilerServices;
using Avalonia;
using Avalonia.Animation;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Styling;
using Sandvisor.UI.Themes;

namespace Sandvisor.UI.Controls;

/// <summary>
/// Dynamically attaches <see cref="SandvisorMotionStyles"/> rules to a host <see cref="Window"/>
/// only while the <c>NoAnimations</c> class is absent, eliminating expensive global
/// <c>Window:not(.NoAnimations)</c> descendant selector subscriptions on every visual node.
/// </summary>
public static class MotionStyleHost
{
    private const string NoAnimationsClass = "NoAnimations";

    private sealed class WindowMotionState
    {
        private readonly Window _window;
        private IStyle[]? _motionStyles;
        private IStyle[]? _noMotionOverrides;
        private bool _attached;
        private bool _stylesAdded;
        private bool _overridesAdded;

        public WindowMotionState(Window window)
        {
            _window = window;
        }

        public bool AreStylesAttached => _stylesAdded;

        public void Attach()
        {
            if (_attached)
            {
                return;
            }

            _attached = true;
            _window.Classes.CollectionChanged += OnWindowClassesChanged;
            _window.Closed += OnWindowClosed;
            SyncMotionStyles();
        }

        public void Detach()
        {
            if (!_attached)
            {
                return;
            }

            _attached = false;
            _window.Classes.CollectionChanged -= OnWindowClassesChanged;
            _window.Closed -= OnWindowClosed;
            RemoveMotionStyles(applyNoMotionOverrides: false);
            RemoveNoMotionOverrides();
        }

        private void OnWindowClassesChanged(object? sender, NotifyCollectionChangedEventArgs e)
        {
            SyncMotionStyles();
        }

        private void OnWindowClosed(object? sender, EventArgs e)
        {
            Detach();
        }

        private void SyncMotionStyles()
        {
            bool animationsEnabled = !_window.Classes.Contains(NoAnimationsClass);
            if (animationsEnabled)
            {
                RemoveNoMotionOverrides();
                if (_stylesAdded)
                {
                    return;
                }

                if (_motionStyles is null)
                {
                    var loaded = new SandvisorMotionStyles();
                    _motionStyles = [.. loaded];
                    loaded.Clear();
                }

                _stylesAdded = true;
                _window.Styles.AddRange(_motionStyles);
            }
            else
            {
                RemoveMotionStyles(applyNoMotionOverrides: true);
            }
        }

        private void RemoveMotionStyles(bool applyNoMotionOverrides)
        {
            if (_stylesAdded)
            {
                _stylesAdded = false;
                if (_motionStyles is not null)
                {
                    _window.Styles.RemoveAll(_motionStyles);
                }
            }

            if (applyNoMotionOverrides && !_overridesAdded)
            {
                // Avalonia's StylesRemoved does not detach already-applied /template/ Transitions
                // on template children; attaching explicit null Transitions overrides clears them
                // immediately while NoAnimations is active, and is removed when re-enabling motion.
                _noMotionOverrides ??= CreateNoMotionOverrides();
                _overridesAdded = true;
                _window.Styles.AddRange(_noMotionOverrides);
            }
        }

        private void RemoveNoMotionOverrides()
        {
            if (!_overridesAdded)
            {
                return;
            }

            _overridesAdded = false;
            if (_noMotionOverrides is not null)
            {
                _window.Styles.RemoveAll(_noMotionOverrides);
            }
        }

        private static IStyle[] CreateNoMotionOverrides()
        {
            static Style ClearTransitions(Func<Selector?, Selector> selector) =>
                new(selector)
                {
                    Setters = { new Setter(Animatable.TransitionsProperty, null) },
                };

            return
            [
                ClearTransitions(static s => s.OfType<Button>().Template().OfType<Border>().Name("PART_Border")),
                ClearTransitions(static s => s.OfType<Button>().Class("NavBtn").Template().OfType<Border>().Name("PART_SelectionIndicator")),
                ClearTransitions(static s => s.OfType<ToggleButton>().Class("FlatToggle").Template().OfType<Border>().Name("SwitchTrack")),
                ClearTransitions(static s => s.OfType<ToggleButton>().Class("FlatToggle").Template().OfType<Border>().Name("SwitchKnob")),
                ClearTransitions(static s => s.OfType<CheckBox>().Template().OfType<Border>().Name("PART_Box")),
                ClearTransitions(static s => s.OfType<Panel>().Class("TabWorkspace")),
                ClearTransitions(static s => s.OfType<Border>().Class("CollapsibleRail")),
            ];
        }
    }

    private static readonly ConditionalWeakTable<Window, WindowMotionState> s_states = new();

    public static readonly AttachedProperty<bool> EnableProperty =
        AvaloniaProperty.RegisterAttached<Window, bool>(
            "Enable",
            typeof(MotionStyleHost));

    static MotionStyleHost()
    {
        EnableProperty.Changed.AddClassHandler<Window>(OnEnableChanged);
    }

    public static bool GetEnable(Window window)
    {
        ArgumentNullException.ThrowIfNull(window);
        return window.GetValue(EnableProperty);
    }

    public static void SetEnable(Window window, bool value)
    {
        ArgumentNullException.ThrowIfNull(window);
        window.SetValue(EnableProperty, value);
    }

    public static bool AreMotionStylesAttached(Window window)
    {
        ArgumentNullException.ThrowIfNull(window);
        return s_states.TryGetValue(window, out WindowMotionState? state) && state.AreStylesAttached;
    }

    private static void OnEnableChanged(Window window, AvaloniaPropertyChangedEventArgs e)
    {
        // Only attach on transition to true; detach happens on Window.Closed so Avalonia's
        // style re-evaluation after Window.Styles.Add never bounces Enable false -> true in a loop.
        if (e.NewValue is true)
        {
            WindowMotionState state = s_states.GetValue(window, static w => new WindowMotionState(w));
            state.Attach();
        }
    }
}
