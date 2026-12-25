using System.Runtime.CompilerServices;
using Avalonia;
using Avalonia.Headless;
using Sandvisor.App.Services;
using Sandvisor.Tests;
using Xunit;
using SandvisorApp = Sandvisor.App.App;

[assembly: AvaloniaTestApplication(typeof(TestAppBuilder))]
[assembly: AvaloniaTestIsolation(AvaloniaTestIsolationLevel.PerAssembly)]
[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace Sandvisor.Tests;

public static class TestAppBuilder
{
    [ModuleInitializer]
    internal static void InitializeTestHostIsolation()
    {
        // Prevent any automated test that instantiates MainViewModel/InspectorViewModel without an
        // explicit temp cacheDirectory from reading, writing, or pruning the live host user's
        // %LOCALAPPDATA%\Sandvisor\sandbox-icons directory.
        SandboxLaunchIconCache.DefaultCacheDirectoryOverride = string.Empty;
    }

    public static AppBuilder BuildAvaloniaApp()
    {
        return AppBuilder.Configure<SandvisorApp>()
            .UseSkia()
            .UseHeadless(new AvaloniaHeadlessPlatformOptions
            {
                UseHeadlessDrawing = false,
            })
            .WithInterFont();
    }
}
