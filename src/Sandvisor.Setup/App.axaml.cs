using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Sandvisor.Setup.Engine;
using Sandvisor.Setup.ViewModels;

namespace Sandvisor.Setup;

public sealed partial class App : Application
{
    internal static SetupOptions CurrentOptions { get; set; } = SetupOptions.Parse([]);

    public override void Initialize()
    {
        AvaloniaXamlLoader.Load(this);
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var viewModel = new SetupViewModel(CurrentOptions);
            desktop.MainWindow = new MainWindow(viewModel);
        }

        base.OnFrameworkInitializationCompleted();
    }
}
