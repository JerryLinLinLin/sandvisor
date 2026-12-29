using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace Sandvisor.UI.Controls;

/// <summary>
/// Minimal rounded 3-segment horizontal proportion bar for storage breakdown views.
/// </summary>
public sealed class SegmentedBar : Control
{
    private const double SegmentGap = 2.0;

    public static readonly StyledProperty<double> PrimaryRatioProperty =
        AvaloniaProperty.Register<SegmentedBar, double>(nameof(PrimaryRatio));

    public static readonly StyledProperty<double> SecondaryRatioProperty =
        AvaloniaProperty.Register<SegmentedBar, double>(nameof(SecondaryRatio));

    public static readonly StyledProperty<double> TertiaryRatioProperty =
        AvaloniaProperty.Register<SegmentedBar, double>(nameof(TertiaryRatio));

    public static readonly StyledProperty<IBrush?> TrackBrushProperty =
        AvaloniaProperty.Register<SegmentedBar, IBrush?>(nameof(TrackBrush));

    public static readonly StyledProperty<IBrush?> PrimaryBrushProperty =
        AvaloniaProperty.Register<SegmentedBar, IBrush?>(nameof(PrimaryBrush));

    public static readonly StyledProperty<IBrush?> SecondaryBrushProperty =
        AvaloniaProperty.Register<SegmentedBar, IBrush?>(nameof(SecondaryBrush));

    public static readonly StyledProperty<IBrush?> TertiaryBrushProperty =
        AvaloniaProperty.Register<SegmentedBar, IBrush?>(nameof(TertiaryBrush));

    static SegmentedBar()
    {
        AffectsRender<SegmentedBar>(
            PrimaryRatioProperty,
            SecondaryRatioProperty,
            TertiaryRatioProperty,
            TrackBrushProperty,
            PrimaryBrushProperty,
            SecondaryBrushProperty,
            TertiaryBrushProperty);
    }

    public double PrimaryRatio
    {
        get => GetValue(PrimaryRatioProperty);
        set => SetValue(PrimaryRatioProperty, value);
    }

    public double SecondaryRatio
    {
        get => GetValue(SecondaryRatioProperty);
        set => SetValue(SecondaryRatioProperty, value);
    }

    public double TertiaryRatio
    {
        get => GetValue(TertiaryRatioProperty);
        set => SetValue(TertiaryRatioProperty, value);
    }

    public IBrush? TrackBrush
    {
        get => GetValue(TrackBrushProperty);
        set => SetValue(TrackBrushProperty, value);
    }

    public IBrush? PrimaryBrush
    {
        get => GetValue(PrimaryBrushProperty);
        set => SetValue(PrimaryBrushProperty, value);
    }

    public IBrush? SecondaryBrush
    {
        get => GetValue(SecondaryBrushProperty);
        set => SetValue(SecondaryBrushProperty, value);
    }

    public IBrush? TertiaryBrush
    {
        get => GetValue(TertiaryBrushProperty);
        set => SetValue(TertiaryBrushProperty, value);
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);

        double width = Bounds.Width;
        double height = Bounds.Height;
        if (width <= 2.0 || height <= 1.0)
        {
            return;
        }

        double radius = height / 2.0;
        IBrush trackBrush = TrackBrush ?? Brushes.LightGray;
        context.DrawRectangle(trackBrush, null, new RoundedRect(new Rect(0, 0, width, height), radius));

        double r1 = ClampPositive(PrimaryRatio);
        double r2 = ClampPositive(SecondaryRatio);
        double r3 = ClampPositive(TertiaryRatio);
        double sum = r1 + r2 + r3;
        if (sum <= 0.0)
        {
            return;
        }

        if (sum > 1.0)
        {
            r1 /= sum;
            r2 /= sum;
            r3 /= sum;
        }

        int activeCount = (r1 > 0 ? 1 : 0) + (r2 > 0 ? 1 : 0) + (r3 > 0 ? 1 : 0);
        double totalGaps = Math.Max(0, activeCount - 1) * SegmentGap;
        double usableWidth = Math.Max(0.0, width - totalGaps);
        double minSegW = Math.Min(height, usableWidth / activeCount);
        double flexWidth = Math.Max(0.0, usableWidth - (activeCount * minSegW));
        double x = 0.0;
        int remainingActive = activeCount;

        if (r1 > 0)
        {
            remainingActive--;
            double maxAllowed = Math.Max(0.0, width - x - (remainingActive * (minSegW + SegmentGap)));
            double segW = Math.Min(minSegW + (flexWidth * r1), maxAllowed);
            context.DrawRectangle(
                PrimaryBrush ?? Brushes.DodgerBlue,
                null,
                new RoundedRect(new Rect(x, 0, segW, height), radius));
            x += segW + SegmentGap;
        }

        if (r2 > 0 && x < width)
        {
            remainingActive--;
            double maxAllowed = Math.Max(0.0, width - x - (remainingActive * (minSegW + SegmentGap)));
            double segW = Math.Min(minSegW + (flexWidth * r2), maxAllowed);
            context.DrawRectangle(
                SecondaryBrush ?? Brushes.Gray,
                null,
                new RoundedRect(new Rect(x, 0, segW, height), radius));
            x += segW + SegmentGap;
        }

        if (r3 > 0 && x < width)
        {
            double segW = Math.Min(minSegW + (flexWidth * r3), Math.Max(0.0, width - x));
            context.DrawRectangle(
                TertiaryBrush ?? Brushes.Orange,
                null,
                new RoundedRect(new Rect(x, 0, segW, height), radius));
        }
    }

    private static double ClampPositive(double value)
    {
        return double.IsFinite(value) && value > 0.0 ? Math.Clamp(value, 0.0, 1.0) : 0.0;
    }
}
