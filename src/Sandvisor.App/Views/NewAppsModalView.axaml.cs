using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Threading;

namespace Sandvisor.App.Views;

public sealed partial class NewAppsModalView : UserControl
{
    public NewAppsModalView()
    {
        InitializeComponent();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Dispatcher.UIThread.Post(
            () => NewAppsCard.Focus(NavigationMethod.Pointer),
            DispatcherPriority.Loaded);
    }
}
