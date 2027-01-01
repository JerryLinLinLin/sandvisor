using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Threading;

namespace Sandvisor.App.Views;

public sealed partial class ManualInstallDialog : UserControl
{
    public ManualInstallDialog()
    {
        InitializeComponent();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Dispatcher.UIThread.Post(
            () => ManualInstallCard.Focus(NavigationMethod.Pointer),
            DispatcherPriority.Loaded);
    }
}
