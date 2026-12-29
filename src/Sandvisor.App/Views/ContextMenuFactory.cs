using Avalonia;
using Avalonia.Controls;
using Avalonia.VisualTree;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.Views;

/// <summary>
/// Shared item builder and hit-test helper for dynamically populated right-click context menus
/// across Sandvisor views, ensuring consistent Lucide outline icons, zero orphan separators,
/// and TextBox / inline-rename coexistence.
/// </summary>
internal static class ContextMenuFactory
{
    public const string DangerMenuItemClass = "DangerMenuItem";

    public static MenuItem CreateItem(
        string header,
        IconKind icon,
        Action onClick,
        bool isDanger = false,
        bool isEnabled = true)
    {
        var item = new MenuItem
        {
            Header = header,
            Icon = new SvgIcon { Kind = icon },
            IsEnabled = isEnabled,
        };

        if (isDanger)
        {
            item.Classes.Add(DangerMenuItemClass);
        }

        item.Click += (_, _) => onClick();
        return item;
    }

    public static void AddSeparatorIfNeeded(List<object> items)
    {
        if (items.Count > 0 && items[^1] is not Separator)
        {
            items.Add(new Separator());
        }
    }

    public static void TrimTrailingSeparators(List<object> items)
    {
        while (items.Count > 0 && items[^1] is Separator)
        {
            items.RemoveAt(items.Count - 1);
        }
    }

    public static bool IsInsideTextBox(object? source)
    {
        return source is Visual visual
            && visual.FindAncestorOfType<TextBox>(includeSelf: true) is not null;
    }

    public static bool IsRowInlineRenameActive(Visual? rowRoot)
    {
        if (rowRoot is null)
        {
            return false;
        }

        foreach (InlineEditableTitle title in rowRoot.GetVisualDescendants().OfType<InlineEditableTitle>())
        {
            if (title.IsEditing || title.IsSaving)
            {
                return true;
            }
        }

        return false;
    }
}
