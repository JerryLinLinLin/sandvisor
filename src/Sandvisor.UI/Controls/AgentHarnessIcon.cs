using System.Collections.Concurrent;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Styling;

namespace Sandvisor.UI.Controls;

/// <summary>
/// Zero-dependency, Native-AOT vector icon control rendering official LobeHub AI agent
/// brand logos (and Lucide Layers for the cross-agent .agents standard) inside a quiet
/// optical rounded plate that adapts cleanly across Light and Dark themes.
/// </summary>
public sealed class AgentHarnessIcon : Control
{
    public static readonly StyledProperty<string?> HarnessIdProperty =
        AvaloniaProperty.Register<AgentHarnessIcon, string?>(nameof(HarnessId));

    public static readonly StyledProperty<double> BoxSizeProperty =
        AvaloniaProperty.Register<AgentHarnessIcon, double>(nameof(BoxSize), 28.0);

    public static readonly StyledProperty<double> IconSizeProperty =
        AvaloniaProperty.Register<AgentHarnessIcon, double>(nameof(IconSize), 17.0);

    public static readonly StyledProperty<double> BoxCornerRadiusProperty =
        AvaloniaProperty.Register<AgentHarnessIcon, double>(nameof(BoxCornerRadius), 7.0);

    public static readonly StyledProperty<bool> ShowFrameProperty =
        AvaloniaProperty.Register<AgentHarnessIcon, bool>(nameof(ShowFrame), true);

    private static readonly IBrush s_fallbackLightPlate = new SolidColorBrush(Color.Parse("#F3F5F8"));
    private static readonly IBrush s_fallbackDarkPlate = new SolidColorBrush(Color.Parse("#25272D"));
    private static readonly IBrush s_fallbackLightBorder = new SolidColorBrush(Color.Parse("#E2E6EE"));
    private static readonly IBrush s_fallbackDarkBorder = new SolidColorBrush(Color.Parse("#353841"));
    private static readonly IBrush s_fallbackLightInk = new SolidColorBrush(Color.Parse("#111827"));
    private static readonly IBrush s_fallbackDarkInk = new SolidColorBrush(Color.Parse("#F3F4F6"));
    private static readonly IBrush s_fallbackLightSecInk = new SolidColorBrush(Color.Parse("#525E70"));
    private static readonly IBrush s_fallbackDarkSecInk = new SolidColorBrush(Color.Parse("#A1A7B3"));

    private static readonly IBrush s_claudeBrush = new SolidColorBrush(Color.Parse("#D97757"));
    private static readonly IBrush s_whiteBrush = Brushes.White;
    private static readonly IBrush s_blackBrush = Brushes.Black;
    private static readonly IBrush s_geminiInnerBrush = new SolidColorBrush(Color.Parse("#1E1E2E"));
    private static readonly IBrush s_devinBlueBrush = new SolidColorBrush(Color.Parse("#3969CA"));
    private static readonly IBrush s_devinTealBrush = new SolidColorBrush(Color.Parse("#21C19A"));
    private static readonly IBrush s_devinCyanBrush = new SolidColorBrush(Color.Parse("#0294DE"));
    private static readonly IBrush s_openClawAntennaBrush = new SolidColorBrush(Color.Parse("#FF4D4D"));
    private static readonly IBrush s_openClawEyeBrush = new SolidColorBrush(Color.Parse("#050810"));
    private static readonly IBrush s_openClawSparkBrush = new SolidColorBrush(Color.Parse("#00E5CC"));
    private static readonly IBrush s_kiroPurpleBrush = new SolidColorBrush(Color.Parse("#9046FF"));
    private static readonly IBrush s_traeLightBrush = new SolidColorBrush(Color.Parse("#18B86A"));
    private static readonly IBrush s_traeDarkBrush = new SolidColorBrush(Color.Parse("#32F08C"));
    private static readonly IBrush s_antigravityBaseBrush = new SolidColorBrush(Color.Parse("#3186FF"));

    private static readonly IBrush s_codexGradient = new LinearGradientBrush
    {
        StartPoint = new RelativePoint(0.5, 0.125, RelativeUnit.Relative),
        EndPoint = new RelativePoint(0.5, 0.875, RelativeUnit.Relative),
        GradientStops =
        {
            new GradientStop(Color.Parse("#B1A7FF"), 0.0),
            new GradientStop(Color.Parse("#7A9DFF"), 0.5),
            new GradientStop(Color.Parse("#3941FF"), 1.0),
        },
    };

    private static readonly IBrush s_geminiCliGradient = new LinearGradientBrush
    {
        StartPoint = new RelativePoint(1.0, 0.274, RelativeUnit.Relative),
        EndPoint = new RelativePoint(0.0, 0.687, RelativeUnit.Relative),
        GradientStops =
        {
            new GradientStop(Color.Parse("#EE4D5D"), 0.0),
            new GradientStop(Color.Parse("#B381DD"), 0.328),
            new GradientStop(Color.Parse("#207CFE"), 0.476),
            new GradientStop(Color.Parse("#207CFE"), 1.0),
        },
    };

    private static readonly IBrush s_openClawBodyGradient = new LinearGradientBrush
    {
        StartPoint = new RelativePoint(0.0, 0.0, RelativeUnit.Relative),
        EndPoint = new RelativePoint(1.0, 1.0, RelativeUnit.Relative),
        GradientStops =
        {
            new GradientStop(Color.Parse("#FF4D4D"), 0.0),
            new GradientStop(Color.Parse("#991B1B"), 1.0),
        },
    };

    private static readonly IBrush s_antigravityGreenGlow = new RadialGradientBrush
    {
        Center = new RelativePoint(0.10, 0.38, RelativeUnit.Relative),
        GradientOrigin = new RelativePoint(0.10, 0.38, RelativeUnit.Relative),
        RadiusX = new RelativeScalar(0.56, RelativeUnit.Relative),
        RadiusY = new RelativeScalar(0.56, RelativeUnit.Relative),
        GradientStops =
        {
            new GradientStop(Color.Parse("#FF00B95C"), 0.0),
            new GradientStop(Color.Parse("#CC00B95C"), 0.45),
            new GradientStop(Color.Parse("#0000B95C"), 1.0),
        },
    };

    private static readonly IBrush s_antigravityYellowGlow = new RadialGradientBrush
    {
        Center = new RelativePoint(0.32, 0.14, RelativeUnit.Relative),
        GradientOrigin = new RelativePoint(0.32, 0.14, RelativeUnit.Relative),
        RadiusX = new RelativeScalar(0.46, RelativeUnit.Relative),
        RadiusY = new RelativeScalar(0.46, RelativeUnit.Relative),
        GradientStops =
        {
            new GradientStop(Color.Parse("#FFFFE432"), 0.0),
            new GradientStop(Color.Parse("#DDFBBC04"), 0.48),
            new GradientStop(Color.Parse("#00FBBC04"), 1.0),
        },
    };

    private static readonly IBrush s_antigravityRedGlow = new RadialGradientBrush
    {
        Center = new RelativePoint(0.82, 0.24, RelativeUnit.Relative),
        GradientOrigin = new RelativePoint(0.82, 0.24, RelativeUnit.Relative),
        RadiusX = new RelativeScalar(0.52, RelativeUnit.Relative),
        RadiusY = new RelativeScalar(0.52, RelativeUnit.Relative),
        GradientStops =
        {
            new GradientStop(Color.Parse("#FFFC413D"), 0.0),
            new GradientStop(Color.Parse("#CCFC413D"), 0.45),
            new GradientStop(Color.Parse("#00FC413D"), 1.0),
        },
    };

    private static readonly ConcurrentDictionary<string, Geometry> s_geoCache = new(StringComparer.Ordinal);

    private static readonly Rect s_unit24Rect = new(0, 0, 24, 24);

    static AgentHarnessIcon()
    {
        AffectsRender<AgentHarnessIcon>(
            HarnessIdProperty,
            BoxSizeProperty,
            IconSizeProperty,
            BoxCornerRadiusProperty,
            ShowFrameProperty);
        AffectsMeasure<AgentHarnessIcon>(BoxSizeProperty);
    }

    public AgentHarnessIcon()
    {
        IsHitTestVisible = false;
        ActualThemeVariantChanged += (_, _) => InvalidateVisual();
    }

    public string? HarnessId
    {
        get => GetValue(HarnessIdProperty);
        set => SetValue(HarnessIdProperty, value);
    }

    public double BoxSize
    {
        get => GetValue(BoxSizeProperty);
        set => SetValue(BoxSizeProperty, value);
    }

    public double IconSize
    {
        get => GetValue(IconSizeProperty);
        set => SetValue(IconSizeProperty, value);
    }

    public double BoxCornerRadius
    {
        get => GetValue(BoxCornerRadiusProperty);
        set => SetValue(BoxCornerRadiusProperty, value);
    }

    public bool ShowFrame
    {
        get => GetValue(ShowFrameProperty);
        set => SetValue(ShowFrameProperty, value);
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        double w = double.IsNaN(Width) ? BoxSize : Width;
        double h = double.IsNaN(Height) ? BoxSize : Height;
        return new Size(w, h);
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

        bool isDark = ActualThemeVariant == ThemeVariant.Dark;
        if (ShowFrame)
        {
            IBrush fill = ResolveBrush("AppIconPlateBgBrush", isDark ? s_fallbackDarkPlate : s_fallbackLightPlate);
            IBrush borderBrush = ResolveBrush("AppIconPlateBorderBrush", isDark ? s_fallbackDarkBorder : s_fallbackLightBorder);
            var pen = new Pen(borderBrush, 1.0);
            var frameRect = new Rect(0.5, 0.5, Math.Max(0, width - 1.0), Math.Max(0, height - 1.0));
            double radius = Math.Min(BoxCornerRadius, Math.Min(width, height) / 2.0);
            context.DrawRectangle(fill, pen, new RoundedRect(frameRect, radius));
        }

        double drawSize = Math.Min(IconSize, Math.Min(width, height));
        if (drawSize <= 0)
        {
            return;
        }

        double scale = drawSize / 24.0;
        double offsetX = (width - drawSize) / 2.0;
        double offsetY = (height - drawSize) / 2.0;
        Matrix transform = Matrix.CreateScale(scale, scale) * Matrix.CreateTranslation(offsetX, offsetY);
        using DrawingContext.PushedState state = context.PushTransform(transform);

        string key = (HarnessId ?? string.Empty).Trim().ToLowerInvariant();
        IBrush ink = ResolveBrush("InkBrush", isDark ? s_fallbackDarkInk : s_fallbackLightInk);
        IBrush secInk = ResolveBrush("InkSecondaryBrush", isDark ? s_fallbackDarkSecInk : s_fallbackLightSecInk);

        switch (key)
        {
            case "claude":
                context.DrawGeometry(
                    s_claudeBrush,
                    null,
                    Geo("claude", "F0 M20.998 10.949H24v3.102h-3v3.028h-1.487V20H18v-2.921h-1.487V20H15v-2.921H9V20H7.488v-2.921H6V20H4.487v-2.921H3V14.05H0V10.95h3V5h17.998v5.949zM6 10.949h1.488V8.102H6v2.847zm10.51 0H18V8.102h-1.49v2.847z"));
                break;

            case "cursor":
                context.DrawGeometry(
                    ink,
                    null,
                    Geo("cursor", "F0 M22.106 5.68L12.5.135a.998.998 0 00-.998 0L1.893 5.68a.84.84 0 00-.419.726v11.186c0 .3.16.577.42.727l9.607 5.547a.999.999 0 00.998 0l9.608-5.547a.84.84 0 00.42-.727V6.407a.84.84 0 00-.42-.726zm-.603 1.176L12.228 22.92c-.063.108-.228.064-.228-.061V12.34a.59.59 0 00-.295-.51l-9.11-5.26c-.107-.062-.063-.228.062-.228h18.55c.264 0 .428.286.296.514z"));
                break;

            case "codex":
                context.DrawGeometry(
                    s_whiteBrush,
                    null,
                    Geo("codex_bg", "F1 M19.503 0H4.496A4.496 4.496 0 000 4.496v15.007A4.496 4.496 0 004.496 24h15.007A4.496 4.496 0 0024 19.503V4.496A4.496 4.496 0 0019.503 0z"));
                context.DrawGeometry(
                    s_codexGradient,
                    null,
                    Geo("codex_fg", "F0 M9.064 3.344a4.578 4.578 0 012.285-.312c1 .115 1.891.54 2.673 1.275.01.01.024.017.037.021a.09.09 0 00.043 0 4.55 4.55 0 013.046.275l.047.022.116.057a4.581 4.581 0 012.188 2.399c.209.51.313 1.041.315 1.595a4.24 4.24 0 01-.134 1.223.123.123 0 00.03.115c.594.607.988 1.33 1.183 2.17.289 1.425-.007 2.71-.887 3.854l-.136.166a4.548 4.548 0 01-2.201 1.388.123.123 0 00-.081.076c-.191.551-.383 1.023-.74 1.494-.9 1.187-2.222 1.846-3.711 1.838-1.187-.006-2.239-.44-3.157-1.302a.107.107 0 00-.105-.024c-.388.125-.78.143-1.204.138a4.441 4.441 0 01-1.945-.466 4.544 4.544 0 01-1.61-1.335c-.152-.202-.303-.392-.414-.617a5.81 5.81 0 01-.37-.961 4.582 4.582 0 01-.014-2.298.124.124 0 00.006-.056.085.085 0 00-.027-.048 4.467 4.467 0 01-1.034-1.651 3.896 3.896 0 01-.251-1.192 5.189 5.189 0 01.141-1.6c.337-1.112.982-1.985 1.933-2.618.212-.141.413-.251.601-.33.215-.089.43-.164.646-.227a.098.098 0 00.065-.066 4.51 4.51 0 01.829-1.615 4.535 4.535 0 011.837-1.388zm3.482 10.565a.637.637 0 000 1.272h3.636a.637.637 0 100-1.272h-3.636zM8.462 9.23a.637.637 0 00-1.106.631l1.272 2.224-1.266 2.136a.636.636 0 101.095.649l1.454-2.455a.636.636 0 00.005-.64L8.462 9.23z"));
                break;

            case "copilot":
                context.DrawGeometry(
                    ink,
                    null,
                    Geo("copilot", "F0 M19.245 5.364c1.322 1.36 1.877 3.216 2.11 5.817.622 0 1.2.135 1.592.654l.73.964c.21.278.323.61.323.955v2.62c0 .339-.173.669-.453.868C20.239 19.602 16.157 21.5 12 21.5c-4.6 0-9.205-2.583-11.547-4.258-.28-.2-.452-.53-.453-.868v-2.62c0-.345.113-.679.321-.956l.73-.963c.392-.517.974-.654 1.593-.654l.029-.297c.25-2.446.81-4.213 2.082-5.52 2.461-2.54 5.71-2.851 7.146-2.864h.198c1.436.013 4.685.323 7.146 2.864zm-7.244 4.328c-.284 0-.613.016-.962.05-.123.447-.305.85-.57 1.108-1.05 1.023-2.316 1.18-2.994 1.18-.638 0-1.306-.13-1.851-.464-.516.165-1.012.403-1.044.996a65.882 65.882 0 00-.063 2.884l-.002.48c-.002.563-.005 1.126-.013 1.69.002.326.204.63.51.765 2.482 1.102 4.83 1.657 6.99 1.657 2.156 0 4.504-.555 6.985-1.657a.854.854 0 00.51-.766c.03-1.682.006-3.372-.076-5.053-.031-.596-.528-.83-1.046-.996-.546.333-1.212.464-1.85.464-.677 0-1.942-.157-2.993-1.18-.266-.258-.447-.661-.57-1.108-.32-.032-.64-.049-.96-.05zm-2.525 4.013c.539 0 .976.426.976.95v1.753c0 .525-.437.95-.976.95a.964.964 0 01-.976-.95v-1.752c0-.525.437-.951.976-.951zm5 0c.539 0 .976.426.976.95v1.753c0 .525-.437.95-.976.95a.964.964 0 01-.976-.95v-1.752c0-.525.437-.951.976-.951zM7.635 5.087c-1.05.102-1.935.438-2.385.906-.975 1.037-.765 3.668-.21 4.224.405.394 1.17.657 1.995.657h.09c.649-.013 1.785-.176 2.73-1.11.435-.41.705-1.433.675-2.47-.03-.834-.27-1.52-.63-1.813-.39-.336-1.275-.482-2.265-.394zm6.465.394c-.36.292-.6.98-.63 1.813-.03 1.037.24 2.06.675 2.47.968.957 2.136 1.104 2.776 1.11h.044c.825 0 1.59-.263 1.995-.657.555-.556.765-3.187-.21-4.224-.45-.468-1.335-.804-2.385-.906-.99-.088-1.875.058-2.265.394zM12 7.615c-.24 0-.525.015-.84.044.03.16.045.336.06.526l-.001.159a2.94 2.94 0 01-.014.25c.225-.022.425-.027.612-.028h.366c.187 0 .387.006.612.028-.015-.146-.015-.277-.015-.409.015-.19.03-.365.06-.526a9.29 9.29 0 00-.84-.044z"));
                break;

            case "antigravity":
            {
                Geometry arch = Geo("antigravity", "F1 M21.751 22.607c1.34 1.005 3.35.335 1.508-1.508C17.73 15.74 18.904 1 12.037 1 5.17 1 6.342 15.74.815 21.1c-2.01 2.009.167 2.511 1.507 1.506 5.192-3.517 4.857-9.714 9.715-9.714 4.857 0 4.522 6.197 9.714 9.715z");
                using DrawingContext.PushedState clip = context.PushGeometryClip(arch);
                context.FillRectangle(s_antigravityBaseBrush, s_unit24Rect);
                context.FillRectangle(s_antigravityGreenGlow, s_unit24Rect);
                context.FillRectangle(s_antigravityYellowGlow, s_unit24Rect);
                context.FillRectangle(s_antigravityRedGlow, s_unit24Rect);
                break;
            }

            case "gemini":
                context.DrawGeometry(
                    s_geminiCliGradient,
                    null,
                    Geo("gemini_bg", "F1 M0 4.391A4.391 4.391 0 014.391 0h15.217A4.391 4.391 0 0124 4.391v15.217A4.391 4.391 0 0119.608 24H4.391A4.391 4.391 0 010 19.608V4.391z"));
                context.DrawGeometry(
                    s_geminiInnerBrush,
                    null,
                    Geo("gemini_fg", "F0 M19.74 1.444a2.816 2.816 0 012.816 2.816v15.48a2.816 2.816 0 01-2.816 2.816H4.26a2.816 2.816 0 01-2.816-2.816V4.26A2.816 2.816 0 014.26 1.444h15.48zM7.236 8.564l7.752 3.728-7.752 3.727v2.802l9.557-4.596v-3.866L7.236 5.763v2.801z"));
                break;

            case "opencode":
                context.DrawGeometry(
                    ink,
                    null,
                    Geo("opencode", "F0 M16 6H8v12h8V6zm4 16H4V2h16v20z"));
                break;

            case "devin":
                context.DrawGeometry(
                    s_devinBlueBrush,
                    null,
                    Geo("devin_1", "F1 M2.033 9.867l2.554 1.483a.589.589 0 00.592 0l2.554-1.483.01-.008a.608.608 0 00.11-.084l.013-.015a.631.631 0 00.076-.1c.003-.005.008-.01.01-.016a.558.558 0 00.052-.125l.007-.028a.611.611 0 00.019-.14V7.868c0-.572.307-1.105.8-1.392a1.595 1.595 0 011.598 0l1.277.742a.54.54 0 00.129.053l.028.01c.044.01.088.015.133.016h.006l.013-.002a.587.587 0 00.27-.074l.011-.004 2.554-1.483a.596.596 0 00.297-.516V2.253a.595.595 0 00-.297-.516L12.293.257a.587.587 0 00-.591 0L9.148 1.737l-.01.01a.609.609 0 00-.109.083l-.014.015a.632.632 0 00-.076.1c-.003.005-.008.01-.01.016a.57.57 0 00-.052.124l-.007.028a.612.612 0 00-.018.14v1.483c0 .572-.307 1.105-.8 1.393a1.597 1.597 0 01-1.599 0l-1.276-.742a.603.603 0 00-.13-.053l-.028-.008a.658.658 0 00-.133-.018h-.02a.57.57 0 00-.269.074c-.003.002-.008.002-.012.005L2.033 5.872a.596.596 0 00-.297.515v2.966c0 .213.113.41.297.515z"));
                context.DrawGeometry(
                    s_devinTealBrush,
                    null,
                    Geo("devin_2", "F1 M15.943 10.607a1.596 1.596 0 011.599 0l1.276.74c.041.025.085.04.13.055l.028.008c.043.01.088.016.133.018h.005c.005 0 .01-.002.014-.003a.474.474 0 00.122-.016l.021-.005a.616.616 0 00.126-.052c.004-.002.009-.002.013-.005l2.554-1.482a.597.597 0 00.297-.516V6.383a.596.596 0 00-.297-.515l-2.552-1.483a.587.587 0 00-.592 0l-2.553 1.482-.011.008a.61.61 0 00-.108.084l-.014.016a.637.637 0 00-.076.1c-.003.005-.008.01-.01.016a.57.57 0 00-.052.124l-.007.029a.612.612 0 00-.018.14v1.482c0 .572-.307 1.105-.8 1.393a1.597 1.597 0 01-1.599 0l-1.276-.742a.584.584 0 00-.13-.053l-.028-.008a.62.62 0 00-.133-.018h-.02a.587.587 0 00-.269.074l-.012.004L9.15 10a.596.596 0 00-.296.516v2.966c0 .212.112.409.296.515l2.554 1.483s.008.002.012.005c.04.022.082.04.126.052l.02.004a.57.57 0 00.123.017l.014.002h.006c.054 0 .108-.01.16-.025a.587.587 0 00.13-.054l1.277-.741a1.597 1.597 0 012.398 1.392v1.482c0 .049.007.095.019.14l.007.028a.619.619 0 00.051.125c.004.006.008.01.01.016a.6.6 0 00.076.1l.014.015c.033.032.069.06.108.084.004.002.006.006.011.008l2.554 1.483a.59.59 0 00.593 0l2.554-1.483a.597.597 0 00.296-.516v-2.965a.595.595 0 00-.296-.516l-2.554-1.483s-.008-.002-.012-.005a.54.54 0 00-.126-.051c-.007-.003-.013-.003-.02-.005a.635.635 0 00-.125-.017h-.018a.557.557 0 00-.16.026.588.588 0 00-.13.053l-1.276.742a1.595 1.595 0 01-1.598 0 1.615 1.615 0 010-2.785l-.005-.001z"));
                context.DrawGeometry(
                    s_devinCyanBrush,
                    null,
                    Geo("devin_3", "F1 M14.848 18.265l-2.554-1.482-.012-.005a.526.526 0 00-.126-.052c-.007-.002-.014-.002-.02-.005a.64.64 0 00-.124-.017h-.02a.56.56 0 00-.16.026.588.588 0 00-.13.053l-1.276.742a1.594 1.594 0 01-1.598 0c-.493-.286-.8-.82-.8-1.393V14.65a.563.563 0 00-.018-.14l-.008-.028a.604.604 0 00-.051-.124l-.01-.017a.603.603 0 00-.076-.1l-.014-.015a.596.596 0 00-.109-.084c-.003-.002-.005-.006-.01-.008L5.178 12.65a.587.587 0 00-.591 0l-2.554 1.483a.596.596 0 00-.297.516v2.965c0 .213.113.41.297.516l2.554 1.483.012.004a.618.618 0 00.267.074l.016.002h.007a.55.55 0 00.16-.026.584.584 0 00.129-.053l1.277-.742a1.597 1.597 0 012.398 1.393v1.482c0 .05.007.095.019.14l.007.028c.013.044.03.085.051.125l.01.016c.022.036.047.07.076.1l.014.015c.032.032.069.06.109.084l.01.008 2.554 1.483a.587.587 0 00.593 0l2.554-1.483a.596.596 0 00.296-.515v-2.966a.596.596 0 00-.296-.516h-.002z"));
                break;

            case "openclaw":
                context.DrawGeometry(
                    s_openClawBodyGradient,
                    null,
                    Geo("openclaw_body", "F1 M12 2.568c-6.33 0-9.495 5.275-9.495 9.495 0 4.22 3.165 8.44 6.33 9.494v2.11h2.11v-2.11s1.055.422 2.11 0v2.11h2.11v-2.11c3.165-1.055 6.33-5.274 6.33-9.494S18.33 2.568 12 2.568z"));
                context.DrawGeometry(
                    s_openClawBodyGradient,
                    null,
                    Geo("openclaw_l", "F1 M3.56 9.953C.396 8.898-.66 11.008.396 13.118c1.055 2.11 3.164 1.055 4.22-1.055.632-1.477 0-2.11-1.056-2.11z"));
                context.DrawGeometry(
                    s_openClawBodyGradient,
                    null,
                    Geo("openclaw_r", "F1 M20.44 9.953c3.164-1.055 4.22 1.055 3.164 3.165-1.055 2.11-3.164 1.055-4.22-1.055-.632-1.477 0-2.11 1.056-2.11z"));
                context.DrawGeometry(
                    s_openClawAntennaBrush,
                    null,
                    Geo("openclaw_ant", "F1 M5.507 1.875c.476-.285 1.036-.233 1.615.037.577.27 1.223.774 1.937 1.488a.316.316 0 01-.447.447c-.693-.693-1.279-1.138-1.757-1.361-.475-.222-.795-.205-1.022-.069a.317.317 0 01-.326-.542zM16.877 1.913c.58-.27 1.14-.323 1.616-.038a.317.317 0 01-.326.542c-.227-.136-.547-.153-1.022.069-.478.223-1.064.668-1.756 1.361a.316.316 0 11-.448-.447c.714-.714 1.36-1.218 1.936-1.487z"));
                context.DrawGeometry(
                    s_openClawEyeBrush,
                    null,
                    Geo("openclaw_eyes", "F1 M8.835 9.109a1.266 1.266 0 100-2.532 1.266 1.266 0 000 2.532zM15.165 9.109a1.266 1.266 0 100-2.532 1.266 1.266 0 000 2.532z"));
                context.DrawGeometry(
                    s_openClawSparkBrush,
                    null,
                    Geo("openclaw_sparks", "F1 M9.046 8.16a.527.527 0 100-1.056.527.527 0 000 1.055zM15.376 8.16a.527.527 0 100-1.055.527.527 0 000 1.054z"));
                break;

            case "cline":
                context.DrawGeometry(
                    ink,
                    null,
                    Geo("cline_1", "F0 M17.035 3.991c2.75 0 4.98 2.24 4.98 5.003v1.667l1.45 2.896a1.01 1.01 0 01-.002.909l-1.448 2.864v1.668c0 2.762-2.23 5.002-4.98 5.002H7.074c-2.751 0-4.98-2.24-4.98-5.002V17.33l-1.48-2.855a1.01 1.01 0 01-.003-.927l1.482-2.887V8.994c0-2.763 2.23-5.003 4.98-5.003h9.962zM8.265 9.6a2.274 2.274 0 00-2.274 2.274v4.042a2.274 2.274 0 004.547 0v-4.042A2.274 2.274 0 008.265 9.6zm7.326 0a2.274 2.274 0 00-2.274 2.274v4.042a2.274 2.274 0 104.548 0v-4.042A2.274 2.274 0 0015.59 9.6z"));
                context.DrawGeometry(
                    ink,
                    null,
                    Geo("cline_2", "F1 M12.054 5.558a2.779 2.779 0 100-5.558 2.779 2.779 0 000 5.558z"));
                break;

            case "kilocode":
                context.DrawGeometry(
                    ink,
                    null,
                    Geo("kilocode", "F0 M0 0v24h24V0H0zm22.222 22.222H1.778V1.778h20.444v20.444zm-7.555-4.964h2.222v1.778h-2.794L12.89 17.83v-2.794h1.778v2.222zm4 0h-1.778v-2.222h-2.222v-1.778h2.793l1.207 1.207v2.793zm-7.556-2.591H9.333v-1.778h1.778v1.778zm-5.778-1.778h1.778v4h4v1.778H6.54L5.333 17.46V12.89zm13.334-3.556v1.778h-5.778V9.333h1.987V7.111h-1.987V5.333h2.558l1.206 1.207v2.793h2.014zm-11.556-2h2.222l1.778 1.778v2H9.333v-2H7.111v2H5.333V5.333h1.778v2zm4 0H9.333v-2h1.778v2z"));
                break;

            case "kiro":
                context.DrawGeometry(
                    s_kiroPurpleBrush,
                    null,
                    Geo("kiro_bg", "F1 M18.8 0H5.2A5.2 5.2 0 000 5.2v13.6A5.2 5.2 0 005.2 24h13.6a5.2 5.2 0 005.2-5.2V5.2A5.2 5.2 0 0018.8 0z"));
                context.DrawGeometry(
                    s_whiteBrush,
                    null,
                    Geo("kiro_body", "F1 M7.97 16.376c-1.644 3.642 1.86 4.556 4.443 2.424.76 2.39 3.608.607 4.631-1.247 2.251-4.084 1.342-8.249 1.108-9.108-1.6-5.859-9.6-5.869-10.976.03-.323 1.033-.328 2.206-.507 3.423-.09.617-.16 1.009-.393 1.655-.139.373-.323.7-.62 1.257-.458.865-.264 2.53 2.101 1.665l.224-.1h-.01l-.001.001z"));
                context.DrawGeometry(
                    s_blackBrush,
                    null,
                    Geo("kiro_eyes", "F1 M12.722 10.985c-.656 0-.755-.785-.755-1.252 0-.423.074-.756.218-.97a.61.61 0 01.537-.283c.229 0 .428.095.567.289.159.218.243.55.243.964 0 .785-.303 1.252-.805 1.252h-.005zm2.703 0c-.656 0-.755-.785-.755-1.252 0-.423.074-.756.219-.97a.61.61 0 01.536-.283c.229 0 .428.095.567.289.159.218.243.55.243.964 0 .785-.303 1.252-.805 1.252h-.005z"));
                break;

            case "trae":
                context.DrawGeometry(
                    isDark ? s_traeDarkBrush : s_traeLightBrush,
                    null,
                    Geo("trae", "F0 M24 20.541H3.428v-3.426H0V3.4h24V20.54zM3.428 17.115h17.144V6.827H3.428v10.288zm8.573-5.196l-2.425 2.424-2.424-2.424 2.424-2.424 2.425 2.424zm6.857-.001l-2.424 2.423-2.425-2.423 2.425-2.425 2.424 2.425z"));
                break;

            default:
            {
                var pen = new Pen(secInk, 1.75, lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round);
                context.DrawGeometry(null, pen, Geo("universal_1", "M12.83 2.18A2 2 0 0 0 11.17 2.18L2.6 6.08A1 1 0 0 0 2.6 7.91L11.18 11.82A2 2 0 0 0 12.84 11.82L21.42 7.92A1 1 0 0 0 21.42 6.09Z"));
                context.DrawGeometry(null, pen, Geo("universal_2", "M22 17.65L12.83 21.81A2 2 0 0 1 11.17 21.81L2 17.65"));
                context.DrawGeometry(null, pen, Geo("universal_3", "M22 12.65L12.83 16.81A2 2 0 0 1 11.17 16.81L2 12.65"));
                break;
            }
        }
    }

    private IBrush ResolveBrush(string key, IBrush fallback)
    {
        if (this.TryFindResource(key, ActualThemeVariant, out object? resource) && resource is IBrush brush)
        {
            return brush;
        }

        return fallback;
    }

    private static Geometry Geo(string key, string pathData) =>
        s_geoCache.GetOrAdd(key, static (_, data) => StreamGeometry.Parse(data), pathData);
}
