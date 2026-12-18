using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Media;
using Avalonia.Threading;
using Sandvisor.Setup.Engine;
using Sandvisor.Setup.Localization;
using Sandvisor.Setup.ViewModels;

namespace Sandvisor.Setup;

public sealed partial class App : Application
{
    private static readonly FontFamily s_defaultFontFamily = new(
        "avares://Avalonia.Fonts.Inter/Assets#Inter, Microsoft YaHei UI, Microsoft JhengHei UI, Yu Gothic UI, Segoe UI");
    private static readonly FontFamily s_traditionalChineseFontFamily = new(
        "avares://Avalonia.Fonts.Inter/Assets#Inter, Microsoft JhengHei UI, Microsoft YaHei UI, Segoe UI");
    private static readonly FontFamily s_japaneseFontFamily = new(
        "avares://Avalonia.Fonts.Inter/Assets#Inter, Yu Gothic UI, Meiryo UI, Segoe UI");

    internal static SetupOptions CurrentOptions { get; set; } = SetupOptions.Parse([]);

    internal static FontFamily ResolveFontFamilyForLanguage(string? languageCode)
    {
        if (string.Equals(languageCode, SetupLoc.TraditionalChineseLanguageCode, StringComparison.OrdinalIgnoreCase))
        {
            return s_traditionalChineseFontFamily;
        }

        if (string.Equals(languageCode, SetupLoc.JapaneseLanguageCode, StringComparison.OrdinalIgnoreCase))
        {
            return s_japaneseFontFamily;
        }

        return s_defaultFontFamily;
    }

    internal static void ApplyLocaleFontFamily(string? languageCode)
    {
        if (Current is not App app)
        {
            return;
        }

        FontFamily target = ResolveFontFamilyForLanguage(languageCode);

        void Apply()
        {
            app.Resources["AppFontFamily"] = target;
        }

        if (Dispatcher.UIThread.CheckAccess())
        {
            Apply();
        }
        else
        {
            Dispatcher.UIThread.Post(Apply);
        }
    }

    public override void Initialize()
    {
        AvaloniaXamlLoader.Load(this);
        ApplyLocaleFontFamily(SetupLoc.ResolveEffectiveLanguage(CurrentOptions.InitialLanguage));
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            if (CurrentOptions.Update)
            {
                var updateViewModel = new UpdateProgressViewModel(CurrentOptions);
                desktop.MainWindow = new Views.UpdateProgressWindow(updateViewModel);
            }
            else
            {
                var viewModel = new SetupViewModel(CurrentOptions);
                desktop.MainWindow = new MainWindow(viewModel);
            }
        }

        base.OnFrameworkInitializationCompleted();
    }
}
