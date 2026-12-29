using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Threading;

namespace Sandvisor.App.Views;

public sealed partial class AppSettingsModalView : UserControl
{
    public AppSettingsModalView()
    {
        InitializeComponent();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Dispatcher.UIThread.Post(
            () => AppSettingsModalCard.Focus(NavigationMethod.Pointer),
            DispatcherPriority.Loaded);
    }
}
