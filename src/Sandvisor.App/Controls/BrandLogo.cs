using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace Sandvisor.App.Controls;

/// <summary>
/// Renders the locked Sandvisor "Split Cube" brand mark (48x48 coordinate space,
/// rounded cobalt square with isometric split white facets at 100%, 72%, and 48% opacity).
/// Automatically adapts its accent color to the active Light/Dark theme via <see cref="AccentBrushProperty"/>.
/// </summary>
public sealed class BrandLogo : Control
{
    public static readonly StyledProperty<IBrush?> AccentBrushProperty =
        AvaloniaProperty.Register<BrandLogo, IBrush?>(
            nameof(AccentBrush),
            defaultValue: new SolidColorBrush(Color.Parse("#0066CC")));

    private static readonly Geometry s_topFacet = StreamGeometry.Parse("M24,10 L36.5,17.2 L36.5,23 L24,30.2 L11.5,23 L11.5,17.2 Z");
    private static readonly Geometry s_leftFacet = StreamGeometry.Parse("M11.5,27.2 L22.2,33.4 L22.2,38.2 L11.5,32 Z");
    private static readonly Geometry s_rightFacet = StreamGeometry.Parse("M36.5,27.2 L25.8,33.4 L25.8,38.2 L36.5,32 Z");

    private static readonly IBrush s_whiteFull = Brushes.White;
    private static readonly IBrush s_white72 = new SolidColorBrush(Color.FromArgb(184, 255, 255, 255));
    private static readonly IBrush s_white48 = new SolidColorBrush(Color.FromArgb(122, 255, 255, 255));

    static BrandLogo()
    {
        AffectsRender<BrandLogo>(AccentBrushProperty);
    }

    public BrandLogo()
    {
        Width = 24;
        Height = 24;
    }

    public IBrush? AccentBrush
    {
        get => GetValue(AccentBrushProperty);
        set => SetValue(AccentBrushProperty, value);
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);

        double size = Math.Min(Bounds.Width, Bounds.Height);
        if (size <= 0)
        {
            return;
        }

        double scale = size / 48.0;
        double offsetX = (Bounds.Width - size) / 2.0;
        double offsetY = (Bounds.Height - size) / 2.0;

        Matrix transform = Matrix.CreateScale(scale, scale) * Matrix.CreateTranslation(offsetX, offsetY);
        using DrawingContext.PushedState state = context.PushTransform(transform);

        IBrush bg = AccentBrush ?? new SolidColorBrush(Color.Parse("#0066CC"));
        context.DrawRectangle(bg, null, new RoundedRect(new Rect(0, 0, 48, 48), 12));
        context.DrawGeometry(s_whiteFull, null, s_topFacet);
        context.DrawGeometry(s_white72, null, s_leftFacet);
        context.DrawGeometry(s_white48, null, s_rightFacet);
    }
}
