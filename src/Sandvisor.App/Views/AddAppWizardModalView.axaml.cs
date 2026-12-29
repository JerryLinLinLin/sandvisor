using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Threading;

namespace Sandvisor.App.Views;

public sealed partial class AddAppWizardModalView : UserControl
{
    public AddAppWizardModalView()
    {
        InitializeComponent();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Dispatcher.UIThread.Post(
            () => AddAppWizardCard.Focus(NavigationMethod.Pointer),
            DispatcherPriority.Loaded);
    }
}
