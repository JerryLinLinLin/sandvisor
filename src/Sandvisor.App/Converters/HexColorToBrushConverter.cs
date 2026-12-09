using System.Globalization;
using Avalonia.Data.Converters;
using Avalonia.Media;

namespace Sandvisor.App.Converters;

public sealed class HexColorToBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush s_defaultBrush = new(Color.Parse("#0071E3"));

    public static HexColorToBrushConverter Instance { get; } = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is string hex && !string.IsNullOrWhiteSpace(hex) && Color.TryParse(hex.Trim(), out Color parsed))
        {
            return new SolidColorBrush(parsed);
        }

        return s_defaultBrush;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is ISolidColorBrush brush)
        {
            Color c = brush.Color;
            return $"#{c.R:X2}{c.G:X2}{c.B:X2}";
        }

        return "#0071E3";
    }
}
