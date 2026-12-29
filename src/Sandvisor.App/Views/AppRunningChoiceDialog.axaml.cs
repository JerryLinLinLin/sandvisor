using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Threading;

namespace Sandvisor.App.Views;

public sealed partial class AppRunningChoiceDialog : UserControl
{
    public AppRunningChoiceDialog()
    {
        InitializeComponent();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Dispatcher.UIThread.Post(
            () => AppRunningChoiceCard.Focus(NavigationMethod.Pointer),
            DispatcherPriority.Loaded);
    }
}
