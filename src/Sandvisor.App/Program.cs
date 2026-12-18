using System.Runtime.CompilerServices;
using System.Security.Principal;
using Avalonia;
using Sandvisor.App.Rail;
using Sandvisor.App.Services;
using Sandvisor.App.Tray;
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

        if (TrayDaemonHost.IsUiProcessCommandLine(args))
        {
            return RunUiProcess(args);
        }

        AppDiagnostics.Initialize(debugEnabled: false, filePrefix: "tray");
        AppDiagnostics.AttachGlobalExceptionHandlers();
        try
        {
            // Keep Sandvisor's Split Cube taskbar identity consistent across tray host and UI windows.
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
                AppDiagnostics.Debug("Startup", $"Forwarded startup activation to existing tray host: forwarded={forwarded} argCount={args.Length}.");
                return 0;
            }

            AppDiagnostics.Info("Startup", $"Sandvisor tray host starting (pid={Environment.ProcessId}, args={args.Length}).");

            var userSid = new SecurityIdentifier(currentUserSid);
            using var activationServer = new SingleInstanceActivationServer(pipeName, userSid);
            try
            {
                return TrayDaemonHost.Run(args, activationServer, userSid);
            }
            finally
            {
                singleInstanceMutex.ReleaseMutex();
            }
        }
        finally
        {
            AppDiagnostics.Shutdown();
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static int RunUiProcess(string[] args)
    {
        bool debugEnabled = TrayDaemonHost.HasDebugFlag(args);
        AppDiagnostics.Initialize(debugEnabled: debugEnabled, filePrefix: "ui");
        AppDiagnostics.AttachGlobalExceptionHandlers();
        AvaloniaDiagnosticsBridge.AttachForUiProcess();
        try
        {
            _ = ProcessAppUserModelId.TrySet(ProcessAppUserModelId.DesktopAppId);
            AppDiagnostics.Info("Startup", $"Sandvisor UI process starting (pid={Environment.ProcessId}, args={args.Length}, debug={debugEnabled}).");
            return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        }
        finally
        {
            AvaloniaDiagnosticsBridge.DetachForUiProcess();
            AppDiagnostics.Shutdown();
        }
    }

    public static AppBuilder BuildAvaloniaApp()
    {
        return AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .With(new SkiaOptions
            {
                MaxGpuResourceSizeBytes = 16 * 1024 * 1024,
            })
            .WithInterFont()
            .LogToTrace();
    }
}
