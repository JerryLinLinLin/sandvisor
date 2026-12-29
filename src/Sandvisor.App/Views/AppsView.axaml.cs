using Avalonia.Controls;
using Avalonia.Input;
using Sandvisor.App.ViewModels;

namespace Sandvisor.App.Views;

public sealed partial class AppsView : UserControl
{
    public AppsView()
    {
        InitializeComponent();
    }

    private void OnHiddenPopoverBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (DataContext is AppsViewModel vm)
        {
            vm.CloseHiddenAppsPopoverCommand.Execute(null);
            e.Handled = true;
        }
    }
}
