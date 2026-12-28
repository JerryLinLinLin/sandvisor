using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Threading;
using Sandvisor.App.ViewModels;

namespace Sandvisor.App.Views;

public sealed partial class AiModelsModalView : UserControl
{
    public AiModelsModalView()
    {
        InitializeComponent();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Dispatcher.UIThread.Post(
            () => AiModelsModalCard.Focus(NavigationMethod.Pointer),
            DispatcherPriority.Loaded);
    }

    private void OnProxyUrlKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter
            && DataContext is AiModelsModalViewModel vm
            && vm.CanSaveProxy)
        {
            vm.SaveProxyUrlCommand.Execute(null);
            e.Handled = true;
        }
    }
}
