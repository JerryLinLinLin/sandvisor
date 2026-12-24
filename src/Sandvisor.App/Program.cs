using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Avalonia;
using Sandvisor.App.Rail;
using Sandvisor.App.Services;
using Sandvisor.App.Tray;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;

namespace Sandvisor.App;

public static partial class Program
{
    private const string UnsupportedOsMutexName = @"Local\Sandvisor.App.UnsupportedOs";
    private const int SwRestore = 9;

    [STAThread]
    public static int Main(string[] args)
    {
        ProcessHardening.HardenDllSearchOrder();

        // Hidden internal UAC lease bootstrapper; exit immediately before Avalonia, file logging,
        // or single-instance mutex initialization so elevated helpers never touch user-writable paths.
        if (AdminElevationHelper.IsGrantAdminSessionCommandLine(args))
        {
            return AdminElevationHelper.RunGrantAdminSession(args);
        }

        // Pure Win32 hidden one-shot RDP guest session primer (zero Avalonia, exits after logon).
        if (GuestSessionPrimeHost.IsPrimeSessionCommandLine(args))
        {
            return GuestSessionPrimeHost.Run(args);
        }

        if (RailWorkerHost.IsWorkerCommandLine(args))
        {
            return RailWorkerHost.Run(args);
        }

        HostPrerequisiteItem osCheck = HostPrerequisiteEvaluator.CheckWindowsVersion();
        if (osCheck.Status != PrerequisiteStatus.Passed)
        {
            if (App.ShouldStartSilentlyInTray(args))
            {
                return 0;
            }

            return RunUnsupportedOsWindow(osCheck, args);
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

            if (ProcessAppUserModelId.TryGetCurrentPackageFullName() is { } unexpectedPackageFullName)
            {
                AppDiagnostics.Warning(
                    "Startup",
                    $"Sandvisor tray host unexpectedly inherited package identity '{unexpectedPackageFullName}'. Re-enable the Windows 11 context menu in Settings to refresh ExternalLocation isolation.");
            }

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
    private static int RunUnsupportedOsWindow(HostPrerequisiteItem osCheck, string[] args)
    {
        using var singleInstanceMutex = new Mutex(
            initiallyOwned: true,
            name: UnsupportedOsMutexName,
            createdNew: out bool createdNew);

        if (!createdNew)
        {
            TryFocusExistingUnsupportedOsWindow();
            return 0;
        }

        try
        {
            _ = ProcessAppUserModelId.TrySet(ProcessAppUserModelId.DesktopAppId);
            App.UnsupportedOsCheckOverride = osCheck;
            return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        }
        finally
        {
            App.UnsupportedOsCheckOverride = null;
            singleInstanceMutex.ReleaseMutex();
        }
    }

    private static void TryFocusExistingUnsupportedOsWindow()
    {
        nint hwnd = FindWindowW(null, "Sandvisor");
        if (hwnd != nint.Zero)
        {
            _ = ShowWindow(hwnd, SwRestore);
            _ = SetForegroundWindow(hwnd);
        }
    }

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint FindWindowW(string? lpClassName, string? lpWindowName);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ShowWindow(nint hWnd, int nCmdShow);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetForegroundWindow(nint hWnd);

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
