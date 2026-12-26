using Avalonia.Controls;
using Avalonia.Input;
using Sandvisor.App.ViewModels;

namespace Sandvisor.App.Views;

public sealed partial class InspectorFilterDialogView : UserControl
{
    public InspectorFilterDialogView()
    {
        InitializeComponent();
    }

    private void OnGlobalFilterValueKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && DataContext is InspectorViewModel vm)
        {
            vm.ApplyGlobalFilterDialogCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnFilterDialogBackdropPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (ReferenceEquals(e.Source, InspectorFilterDialogBackdrop)
            && DataContext is InspectorViewModel vm)
        {
            vm.CloseGlobalFilterDialogCommand.Execute(null);
            e.Handled = true;
        }
    }
}
