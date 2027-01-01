using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.VisualTree;
using Sandvisor.App.ViewModels;

namespace Sandvisor.App.Views;

public sealed partial class TemplateSoftwareModalView : UserControl
{
    public TemplateSoftwareModalView()
    {
        InitializeComponent();
    }

    private void OnInventoryItemRowPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed
            || IsInsideInteractiveControl(e.Source, sender as Visual))
        {
            return;
        }

        if (sender is Control { DataContext: InventoryAppItemViewModel item }
            && DataContext is TemplateSoftwareModalViewModel vm)
        {
            vm.OpenInventoryItemDetailCommand.Execute(item);
            e.Handled = true;
        }
    }

    private static bool IsInsideInteractiveControl(object? source, Visual? stopAt)
    {
        for (Visual? current = source as Visual; current is not null && !ReferenceEquals(current, stopAt); current = current.GetVisualParent())
        {
            if (current is Button)
            {
                return true;
            }
        }

        return false;
    }
}
