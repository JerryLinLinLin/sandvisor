using System.Security.Principal;
using Avalonia;
using Sandvisor.App.Rail;
using Sandvisor.App.Services;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;

namespace Sandvisor.App;

public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        if (RailWorkerHost.IsWorkerCommandLine(args))
        {
            return RailWorkerHost.Run(args);
        }

        // Keep Sandvisor's Split Cube taskbar identity strictly on the main UI process.
        _ = ProcessAppUserModelId.TrySet(ProcessAppUserModelId.DesktopAppId);

        string currentUserSid = PipeSecurityHelper.GetCurrentUserSid();
        string pipeName = SingleInstanceActivationServer.BuildPerUserPipeName(currentUserSid);

        using var singleInstanceMutex = new Mutex(
            initiallyOwned: true,
            name: SandvisorConstants.MutexAppSingleInstance,
            createdNew: out bool createdNew);

        if (!createdNew)
        {
            _ = SingleInstanceActivationServer.TryForwardToExistingInstance(pipeName, args);
            return 0;
        }

        using var activationServer = new SingleInstanceActivationServer(
            pipeName,
            new SecurityIdentifier(currentUserSid));

        App.AttachActivationServer(activationServer);
        try
        {
            return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        }
        finally
        {
            App.DetachActivationServer(activationServer);
            singleInstanceMutex.ReleaseMutex();
        }
    }

    public static AppBuilder BuildAvaloniaApp()
    {
        return AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .WithInterFont()
            .LogToTrace();
    }
}
