using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;

namespace Sandvisor.App.Controls;

/// <summary>
/// Quiet circular outline information icon revealing explanatory context strictly on hover
/// via a styled tooltip, keeping the visible layout calm and uncluttered.
/// </summary>
public sealed class InfoTip : Border
{
    public static readonly StyledProperty<string?> TipProperty =
        AvaloniaProperty.Register<InfoTip, string?>(nameof(Tip));

    private readonly SvgIcon _icon;

    static InfoTip()
    {
        TipProperty.Changed.AddClassHandler<InfoTip>((tip, e) => tip.ApplyTip(e.NewValue as string));
    }

    public InfoTip()
    {
        Width = 18;
        Height = 18;
        CornerRadius = new CornerRadius(9);
        Background = Brushes.Transparent;
        VerticalAlignment = VerticalAlignment.Center;
        HorizontalAlignment = HorizontalAlignment.Center;
        Cursor = new Cursor(StandardCursorType.Help);
        Classes.Add("InfoTipBadge");

        _icon = new SvgIcon
        {
            Kind = IconKind.Info,
            IconSize = 14,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
        };

        Child = _icon;
        ToolTip.SetShowDelay(this, 160);
        ToolTip.SetPlacement(this, PlacementMode.Top);
    }

    public string? Tip
    {
        get => GetValue(TipProperty);
        set => SetValue(TipProperty, value);
    }

    private void ApplyTip(string? tipText)
    {
        if (string.IsNullOrWhiteSpace(tipText))
        {
            ToolTip.SetTip(this, null);
            return;
        }

        ToolTip.SetTip(
            this,
            new TextBlock
            {
                Text = tipText,
                TextWrapping = TextWrapping.Wrap,
                MaxWidth = 260,
                FontSize = 11.5,
                LineHeight = 16.5,
            });
    }
}
