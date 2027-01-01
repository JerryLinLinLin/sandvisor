using Avalonia.Controls;

namespace Sandvisor.App.Views;

/// <summary>
/// How new apps start, and which shortcuts they get. Shared by the wizard and the window for newly found apps.
/// </summary>
public sealed partial class AppLaunchSetupView : UserControl
{
    public AppLaunchSetupView()
    {
        InitializeComponent();
    }
}
