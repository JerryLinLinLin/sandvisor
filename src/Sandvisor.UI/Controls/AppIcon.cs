using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Styling;

namespace Sandvisor.UI.Controls;

/// <summary>
/// Pure visual real-application icon container with an optical rounded frame, automatic dark-theme
/// light-plate elevation for dark monochrome logos (<see cref="NeedsLightBackdrop"/>), and crisp
/// fallback initial rendering when an icon bitmap is not yet cached.
/// </summary>
public sealed class AppIcon : Control
{
    public static readonly StyledProperty<IImage?> SourceProperty =
        AvaloniaProperty.Register<AppIcon, IImage?>(nameof(Source));

    public static readonly StyledProperty<string?> FallbackGlyphProperty =
        AvaloniaProperty.Register<AppIcon, string?>(nameof(FallbackGlyph));

    public static readonly StyledProperty<bool> NeedsLightBackdropProperty =
        AvaloniaProperty.Register<AppIcon, bool>(nameof(NeedsLightBackdrop));

    public static readonly StyledProperty<double> BoxSizeProperty =
        AvaloniaProperty.Register<AppIcon, double>(nameof(BoxSize), 32.0);

    public static readonly StyledProperty<double> IconSizeProperty =
        AvaloniaProperty.Register<AppIcon, double>(nameof(IconSize), 22.0);

    public static readonly StyledProperty<double> BoxCornerRadiusProperty =
        AvaloniaProperty.Register<AppIcon, double>(nameof(BoxCornerRadius), 8.0);

    public static readonly StyledProperty<bool> ShowFrameProperty =
        AvaloniaProperty.Register<AppIcon, bool>(nameof(ShowFrame), true);

    private static readonly IBrush s_fallbackLightPlate = new SolidColorBrush(Color.Parse("#F3F5F8"));
    private static readonly IBrush s_fallbackDarkPlate = new SolidColorBrush(Color.Parse("#25272D"));
    private static readonly IBrush s_fallbackDarkLightPlate = new SolidColorBrush(Color.Parse("#EEF0F4"));
    private static readonly IBrush s_fallbackLightBorder = new SolidColorBrush(Color.Parse("#E2E6EE"));
    private static readonly IBrush s_fallbackDarkBorder = new SolidColorBrush(Color.Parse("#353841"));
    private static readonly IBrush s_fallbackLightInk = new SolidColorBrush(Color.Parse("#525E70"));
    private static readonly IBrush s_fallbackDarkInk = new SolidColorBrush(Color.Parse("#A1A7B3"));

    static AppIcon()
    {
        AffectsRender<AppIcon>(
            SourceProperty,
            FallbackGlyphProperty,
            NeedsLightBackdropProperty,
            BoxSizeProperty,
            IconSizeProperty,
            BoxCornerRadiusProperty,
            ShowFrameProperty);
        AffectsMeasure<AppIcon>(BoxSizeProperty);
    }

    public AppIcon()
    {
        IsHitTestVisible = false;
        RenderOptions.SetBitmapInterpolationMode(this, BitmapInterpolationMode.HighQuality);
        ActualThemeVariantChanged += (_, _) => InvalidateVisual();
    }

    public IImage? Source
    {
        get => GetValue(SourceProperty);
        set => SetValue(SourceProperty, value);
    }

    public string? FallbackGlyph
    {
        get => GetValue(FallbackGlyphProperty);
        set => SetValue(FallbackGlyphProperty, value);
    }

    public bool NeedsLightBackdrop
    {
        get => GetValue(NeedsLightBackdropProperty);
        set => SetValue(NeedsLightBackdropProperty, value);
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
        bool useLightPlate = isDark && NeedsLightBackdrop && Source is not null;

        if (ShowFrame || Source is null || useLightPlate)
        {
            IBrush fill = useLightPlate
                ? ResolveBrush("AppIconLightPlateBgBrush", s_fallbackDarkLightPlate)
                : ResolveBrush("AppIconPlateBgBrush", isDark ? s_fallbackDarkPlate : s_fallbackLightPlate);
            IBrush borderBrush = ResolveBrush(
                "AppIconPlateBorderBrush",
                isDark ? s_fallbackDarkBorder : s_fallbackLightBorder);
            var pen = new Pen(borderBrush, 1.0);
            var frameRect = new Rect(0.5, 0.5, Math.Max(0, width - 1.0), Math.Max(0, height - 1.0));
            double radius = Math.Min(BoxCornerRadius, Math.Min(width, height) / 2.0);
            context.DrawRectangle(fill, pen, new RoundedRect(frameRect, radius));
        }

        IImage? image = Source;
        if (image is not null)
        {
            double drawSize = Math.Min(IconSize, Math.Min(width, height));
            if (drawSize > 0)
            {
                double x = (width - drawSize) / 2.0;
                double y = (height - drawSize) / 2.0;
                var dest = new Rect(x, y, drawSize, drawSize);
                var src = new Rect(0, 0, image.Size.Width, image.Size.Height);
                context.DrawImage(image, src, dest);
            }

            return;
        }

        string glyph = ExtractGlyph(FallbackGlyph);
        if (glyph.Length > 0)
        {
            IBrush ink = ResolveBrush("InkSecondaryBrush", isDark ? s_fallbackDarkInk : s_fallbackLightInk);
            double fontSize = Math.Max(8.5, Math.Min(width * 0.42, 14.0));
            var typeface = new Typeface(FontFamily.Default, FontStyle.Normal, FontWeight.SemiBold);
            var text = new FormattedText(
                glyph,
                CultureInfo.CurrentUICulture,
                FlowDirection.LeftToRight,
                typeface,
                fontSize,
                ink);
            double tx = (width - text.Width) / 2.0;
            double ty = (height - text.Height) / 2.0;
            context.DrawText(text, new Point(tx, ty));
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

    private static string ExtractGlyph(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return "?";
        }

        string trimmed = text.Trim();
        return trimmed.Length <= 2
            ? trimmed.ToUpperInvariant()
            : trimmed[..1].ToUpperInvariant();
    }
}
