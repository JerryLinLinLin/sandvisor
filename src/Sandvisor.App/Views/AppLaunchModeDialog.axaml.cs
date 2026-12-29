using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Threading;

namespace Sandvisor.App.Views;

public sealed partial class AppLaunchModeDialog : UserControl
{
    public AppLaunchModeDialog()
    {
        InitializeComponent();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Dispatcher.UIThread.Post(
            () => AppLaunchModeCard.Focus(NavigationMethod.Pointer),
            DispatcherPriority.Loaded);
    }
}
