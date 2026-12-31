using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Threading;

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
}
