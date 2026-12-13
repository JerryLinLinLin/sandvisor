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
        ProcessHardening.HardenDllSearchOrder();

        if (RailWorkerHost.IsWorkerCommandLine(args))
        {
            return RailWorkerHost.Run(args);
        }

        AppDiagnostics.Initialize();
        AppDiagnostics.AttachGlobalExceptionHandlers();
        try
        {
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
                bool forwarded = SingleInstanceActivationServer.TryForwardToExistingInstance(pipeName, args);
                AppDiagnostics.Debug("Startup", $"Forwarded startup activation to existing instance: forwarded={forwarded} argCount={args.Length}.");
                return 0;
            }

            AppDiagnostics.Info("Startup", $"Sandvisor.App starting (pid={Environment.ProcessId}, args={args.Length}).");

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
        finally
        {
            AppDiagnostics.Shutdown();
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
