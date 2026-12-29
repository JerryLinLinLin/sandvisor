using Avalonia.Markup.Xaml;
using Avalonia.Styling;

namespace Sandvisor.UI.Themes;

/// <summary>
/// Compiled motion stylesheet attached per-<see cref="Avalonia.Controls.Window"/> by
/// <see cref="Controls.MotionStyleHost"/> while animations are enabled, eliminating
/// global <c>Window:not(.NoAnimations)</c> ancestor selector walks on every visual.
/// </summary>
public sealed class SandvisorMotionStyles : Styles
{
    public SandvisorMotionStyles()
    {
        AvaloniaXamlLoader.Load(this);
    }
}
