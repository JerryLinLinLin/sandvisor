using Avalonia;
using Sandvisor.Setup.Engine;
using Sandvisor.Setup.Interop;

namespace Sandvisor.Setup;

public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        SetupOptions options;
        try
        {
            options = SetupOptions.Parse(args);
        }
        catch (ArgumentException ex)
        {
            TryAttachParentConsole();
            Console.Error.WriteLine($"Sandvisor Setup argument error: {ex.Message}");
            return 2;
        }

        if (options.WaitForPid > 0)
        {
            InstallerEngine.WaitForParentProcessExit(options.WaitForPid);
        }

        // Self-removing uninstall handoff: when invoked with --uninstall from inside InstallDir,
        // copy to %TEMP%\Sandvisor-Uninstall-{guid}\ and relaunch so InstallDir can be deleted completely.
        if (options.Uninstall && !options.IsUninstallWorker)
        {
            InstalledVersionInfo existing = InstallerEngine.DetectExistingInstallation();
            string targetDir = options.InstallDirOverride
                ?? existing.InstallLocation
                ?? InstallerEngine.DefaultInstallDirectory;

            if (InstallerEngine.IsRunningFromDirectory(targetDir))
            {
                try
                {
                    InstallerEngine.SpawnTempUninstallWorker(
                        installDir: targetDir,
                        silent: options.Silent,
                        purgeData: options.PurgeData,
                        autoConfirm: options.AutoConfirmUninstall,
                        language: options.InitialLanguage,
                        theme: options.InitialTheme);
                    return 0;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    TryAttachParentConsole();
                    Console.Error.WriteLine($"Sandvisor Setup uninstall handoff failed: {ex.Message}");
                    return 1;
                }
            }
        }

        try
        {
            if (options.Silent)
            {
                return RunSilent(options);
            }

            RuntimeBootstrap.EnsureAvaloniaNativeLibrariesLoaded();
            App.CurrentOptions = options;
            return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        }
        finally
        {
            if (options.IsUninstallWorker)
            {
                InstallerEngine.ScheduleSelfTempCleanup();
            }
        }
    }

    public static AppBuilder BuildAvaloniaApp()
    {
        return AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .WithInterFont()
            .LogToTrace();
    }

    private static int RunSilent(SetupOptions options)
    {
        TryAttachParentConsole();
        var engine = new InstallerEngine();
        InstalledVersionInfo existing = InstallerEngine.DetectExistingInstallation();
        string targetDir = options.UninstallTargetDir
            ?? options.InstallDirOverride
            ?? existing.InstallLocation
            ?? InstallerEngine.DefaultInstallDirectory;

        var progress = new Progress<SetupProgress>(report =>
        {
            Console.WriteLine($"[{report.Percent,3}%] {report.Step}");
        });

        try
        {
            if (options.Uninstall)
            {
                var uninstallRequest = new UninstallRequest(
                    InstallDirectory: targetDir,
                    PurgeData: options.PurgeData);

                engine.UninstallAsync(uninstallRequest, progress).GetAwaiter().GetResult();
                Console.WriteLine("Sandvisor uninstalled successfully.");
                return 0;
            }

            PrerequisiteReport prerequisites = PrerequisiteChecker.Evaluate(targetDir);
            if (!prerequisites.CanInstall)
            {
                Console.Error.WriteLine("Sandvisor Setup cannot install because one or more system requirements are not met:");
                for (int i = 0; i < prerequisites.RequiredChecks.Count; i++)
                {
                    PrerequisiteItem item = prerequisites.RequiredChecks[i];
                    if (item.Status != PrerequisiteStatus.Passed)
                    {
                        Console.Error.WriteLine($"  - {item.Title}: {item.Detail}");
                        if (!string.IsNullOrWhiteSpace(item.RemediationCommand))
                        {
                            Console.Error.WriteLine($"    Command: {item.RemediationCommand}");
                        }
                    }
                }

                return 3;
            }

            var installRequest = new InstallRequest(
                InstallDirectory: targetDir,
                InstallService: true,
                InstallContextMenu: true,
                CreateShortcuts: true,
                PayloadDirectory: options.PayloadDirectory);

            engine.InstallAsync(installRequest, progress).GetAwaiter().GetResult();
            Console.WriteLine($"Sandvisor installed successfully to '{targetDir}'.");
            return 0;
        }
        catch (InstallerRollbackException ex)
        {
            Console.Error.WriteLine($"Sandvisor Setup failed: {ex.Message}");
            Console.Error.WriteLine(ex.RollbackSucceeded
                ? "Previous installation was automatically restored."
                : "Automatic rollback encountered errors.");
            return 1;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Console.Error.WriteLine($"Sandvisor Setup failed: {ex.Message}");
            return 1;
        }
    }

    private static void TryAttachParentConsole()
    {
        _ = Kernel32.AttachConsole(Kernel32.ATTACH_PARENT_PROCESS);
    }
}
