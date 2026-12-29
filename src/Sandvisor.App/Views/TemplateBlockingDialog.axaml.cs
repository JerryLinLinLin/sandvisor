using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Threading;

namespace Sandvisor.App.Views;

public sealed partial class TemplateBlockingDialog : UserControl
{
    public TemplateBlockingDialog()
    {
        InitializeComponent();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Dispatcher.UIThread.Post(
            () => TemplateBlockingCard.Focus(NavigationMethod.Pointer),
            DispatcherPriority.Loaded);
    }
}
