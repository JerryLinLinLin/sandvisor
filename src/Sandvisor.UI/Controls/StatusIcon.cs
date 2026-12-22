using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Metadata;
using Avalonia.Controls.Primitives;

namespace Sandvisor.UI.Controls;

public enum StatusIconState
{
    Neutral = 0,
    Active = 1,
    Warning = 2,
    Error = 3,
}

/// <summary>
/// Unified 28x28 Scheme B status-fused category icon: bare outline glyph when neutral,
/// circular orbiting spinner ring around a centered glyph when active, and a borderless
/// semantic soft halo for warning or error states.
/// </summary>
[PseudoClasses(":active", ":warn", ":error")]
public sealed class StatusIcon : TemplatedControl
{
    public static readonly StyledProperty<IconKind> KindProperty =
        AvaloniaProperty.Register<StatusIcon, IconKind>(nameof(Kind), IconKind.Info);

    public static readonly StyledProperty<StatusIconState> StateProperty =
        AvaloniaProperty.Register<StatusIcon, StatusIconState>(nameof(State), StatusIconState.Neutral);

    static StatusIcon()
    {
        StateProperty.Changed.AddClassHandler<StatusIcon>(
            static (control, _) => control.UpdateStatePseudoClasses());
    }

    public StatusIcon()
    {
        UpdateStatePseudoClasses();
    }

    public IconKind Kind
    {
        get => GetValue(KindProperty);
        set => SetValue(KindProperty, value);
    }

    public StatusIconState State
    {
        get => GetValue(StateProperty);
        set => SetValue(StateProperty, value);
    }

    private void UpdateStatePseudoClasses()
    {
        StatusIconState state = State;
        PseudoClasses.Set(":active", state == StatusIconState.Active);
        PseudoClasses.Set(":warn", state == StatusIconState.Warning);
        PseudoClasses.Set(":error", state == StatusIconState.Error);
    }
}
