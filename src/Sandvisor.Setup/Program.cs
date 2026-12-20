using System.Globalization;
using Avalonia;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Setup.Engine;
using Sandvisor.Setup.Interop;

namespace Sandvisor.Setup;

public static class Program
{
    private const string SingleInstanceLockDirName = "Sandvisor-Setup-Lock";
    private const string SingleInstanceLockFileName = "instance.lock";

    [STAThread]
    public static int Main(string[] args)
    {
        ProcessHardening.HardenDllSearchOrder(excludeApplicationDirectory: InstallerEngine.HasEmbeddedPayload());

        SetupOptions options;
        try
        {
            options = SetupOptions.Parse(args);
        }
        catch (ArgumentException ex)
        {
            SetupDiagnosticLog.Error("Sandvisor Setup argument parse error.", ex);
            TryAttachParentConsole();
            Console.Error.WriteLine($"Sandvisor Setup argument error: {ex.Message}");
            return 2;
        }

        SetupDiagnosticLog.Info(string.Create(
            CultureInfo.InvariantCulture,
            $"Sandvisor Setup v{InstallerEngine.CurrentVersion} started (update={options.Update}, silent={options.Silent}, uninstall={options.Uninstall}, worker={options.IsUninstallWorker}, purgeData={options.PurgeData}, waitForPid={options.WaitForPid})."));

        UnhandledExceptionEventHandler unhandledExceptionHandler = (_, eventArgs) =>
        {
            if (eventArgs.ExceptionObject is Exception ex)
            {
                SetupDiagnosticLog.Error(
                    $"Unhandled AppDomain exception (isTerminating={eventArgs.IsTerminating}).",
                    ex);
            }
            else
            {
                SetupDiagnosticLog.Error(
                    $"Unhandled non-Exception object (isTerminating={eventArgs.IsTerminating}): {eventArgs.ExceptionObject}");
            }
        };

        EventHandler<UnobservedTaskExceptionEventArgs> unobservedTaskHandler = (_, eventArgs) =>
        {
            SetupDiagnosticLog.Error("Unobserved background task exception.", eventArgs.Exception);
        };

        AppDomain.CurrentDomain.UnhandledException += unhandledExceptionHandler;
        TaskScheduler.UnobservedTaskException += unobservedTaskHandler;

        try
        {
            // For uninstall workers, wait synchronously before locking the install directory.
            // For --update mode, UpdateProgressWindow awaits --wait-pid asynchronously so progress appears immediately.
            if (options.WaitForPid > 0 && !options.Update)
            {
                InstallerEngine.WaitForParentProcessExit(options.WaitForPid);
            }

            // Self-removing uninstall handoff runs BEFORE acquiring the single-instance mutex so the spawned
            // uninstall worker never deadlocks against its parent process.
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
                        SetupDiagnosticLog.Info($"Handing off uninstall from '{targetDir}' to temporary uninstall worker.");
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
                        SetupDiagnosticLog.Error($"Uninstall handoff from '{targetDir}' failed.", ex);
                        TryAttachParentConsole();
                        Console.Error.WriteLine($"Sandvisor Setup uninstall handoff failed: {ex.Message}");
                        return 1;
                    }
                }
            }

            // Use an exclusive lock file inside an Admin+SYSTEM-only directory under %WINDIR%\Temp
            // so standard users cannot squat or DoS the lock (unlike a Global\ named mutex) and
            // --uninstall --purge-data on C:\ProgramData\Sandvisor never collides with the lock.
            using FileStream? instanceLock = TryAcquireAdminInstanceLock(
                waitTimeout: options.IsUninstallWorker ? TimeSpan.FromSeconds(5) : TimeSpan.Zero);
            if (instanceLock is null)
            {
                SetupDiagnosticLog.Warning("Another Sandvisor Setup instance is already running.");
                TryAttachParentConsole();
                Console.Error.WriteLine("Another Sandvisor installer or update is already in progress.");
                return 4;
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
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                SetupDiagnosticLog.Error("Sandvisor Setup terminated with an unhandled exception.", ex);
                throw;
            }
            finally
            {
                if (options.IsUninstallWorker)
                {
                    InstallerEngine.ScheduleSelfTempCleanup();
                }
            }
        }
        finally
        {
            RuntimeBootstrap.CleanupRuntimeDirectory();
            AppDomain.CurrentDomain.UnhandledException -= unhandledExceptionHandler;
            TaskScheduler.UnobservedTaskException -= unobservedTaskHandler;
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

            if (options.Update && !InstallerEngine.IsStrictUpgradeOverInstalled(existing))
            {
                SetupDiagnosticLog.Error(
                    $"Refusing silent --update downgrade from '{existing.InstalledVersion}' to '{InstallerEngine.CurrentVersion}'.");
                Console.Error.WriteLine(
                    $"Refusing update: installer version {InstallerEngine.CurrentVersion} is not newer than installed version {existing.InstalledVersion}.");
                return 5;
            }

            if (options.Update && options.WaitForPid > 0)
            {
                InstallerEngine.WaitForSandvisorAppExitAsync(options.WaitForPid, TimeSpan.FromSeconds(15))
                    .GetAwaiter().GetResult();
            }

            HostPrerequisiteReport prerequisites = PrerequisiteChecker.Evaluate(targetDir);
            if (!prerequisites.CanInstallSilent)
            {
                int blockerExitCode = PrerequisiteChecker.ResolveSilentBlockerExitCode(prerequisites);
                SetupDiagnosticLog.Error(string.Create(
                    CultureInfo.InvariantCulture,
                    $"Silent install blocked by {prerequisites.FailedInstallBlockerCount} install blocker(s) for '{targetDir}' (exitCode={blockerExitCode})."));
                Console.Error.WriteLine("Sandvisor Setup cannot install because one or more system requirements are not met:");
                for (int i = 0; i < prerequisites.Items.Count; i++)
                {
                    HostPrerequisiteItem item = prerequisites.Items[i];
                    if (item.Severity == PrerequisiteSeverity.InstallBlocker && item.Status != PrerequisiteStatus.Passed)
                    {
                        Console.Error.WriteLine($"  - {item.Title}: {item.Detail}");
                        if (!string.IsNullOrWhiteSpace(item.RemediationCommand))
                        {
                            Console.Error.WriteLine($"    Command: {item.RemediationCommand}");
                        }
                    }
                }

                return blockerExitCode;
            }

            if (prerequisites.HasRuntimeRequiredIssues)
            {
                SetupDiagnosticLog.Warning(string.Create(
                    CultureInfo.InvariantCulture,
                    $"Silent install proceeding with {prerequisites.FailedRuntimeRequiredCount} runtime prerequisite(s) pending first-launch configuration."));
                Console.WriteLine("Note: Runtime virtualization prerequisites are not active yet and will be guided on first launch:");
                for (int i = 0; i < prerequisites.Items.Count; i++)
                {
                    HostPrerequisiteItem item = prerequisites.Items[i];
                    if (item.Severity == PrerequisiteSeverity.RuntimeRequired && item.Status != PrerequisiteStatus.Passed)
                    {
                        Console.WriteLine($"  - {item.Title}: {item.Detail}");
                    }
                }
            }

            bool installContextMenu = options.Update
                ? InstallerEngine.ReadPersistedContextMenuPreference()
                : true;
            bool createDesktopShortcut = options.Update
                ? ShortcutHelper.DoesDesktopShortcutExist()
                : true;

            var installRequest = new InstallRequest(
                InstallDirectory: targetDir,
                InstallService: true,
                InstallContextMenu: installContextMenu,
                CreateShortcuts: true,
                PayloadDirectory: options.PayloadDirectory,
                CreateDesktopShortcut: createDesktopShortcut);

            engine.InstallAsync(installRequest, progress).GetAwaiter().GetResult();

            if (options.Update && !options.NoLaunch)
            {
                if (options.RelaunchUi)
                {
                    InstallerEngine.LaunchInstalledApp(targetDir, arguments: null);
                }
                else if (options.RelaunchTray)
                {
                    InstallerEngine.LaunchInstalledApp(targetDir, arguments: "--tray");
                }
            }

            Console.WriteLine($"Sandvisor installed successfully to '{targetDir}'.");
            return 0;
        }
        catch (InstallerRollbackException ex)
        {
            SetupDiagnosticLog.Error(
                $"Silent setup failed and triggered rollback (rollbackSucceeded={ex.RollbackSucceeded}).",
                ex.InnerException ?? ex);
            Console.Error.WriteLine($"Sandvisor Setup failed: {ex.Message}");
            Console.Error.WriteLine(ex.RollbackSucceeded
                ? "Previous installation was automatically restored."
                : "Automatic rollback encountered errors.");
            return 1;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            SetupDiagnosticLog.Error("Silent setup failed.", ex);
            Console.Error.WriteLine($"Sandvisor Setup failed: {ex.Message}");
            return 1;
        }
    }

    private static FileStream? TryAcquireAdminInstanceLock(TimeSpan waitTimeout)
    {
        string lockRoot = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "Temp",
            SingleInstanceLockDirName);

        try
        {
            _ = DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
                lockRoot,
                quarantineUntrustedExisting: true,
                takeOwnershipIfExistingRealDirectory: false);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            SetupDiagnosticLog.Warning($"Failed to harden Setup lock directory '{lockRoot}'.", ex);
            return null;
        }

        string lockFilePath = Path.Combine(lockRoot, SingleInstanceLockFileName);
        DateTime deadlineUtc = DateTime.UtcNow + waitTimeout;

        while (true)
        {
            try
            {
                if (File.Exists(lockFilePath) && (File.GetAttributes(lockFilePath) & FileAttributes.ReparsePoint) != 0)
                {
                    File.Delete(lockFilePath);
                }

                return new FileStream(
                    lockFilePath,
                    FileMode.OpenOrCreate,
                    FileAccess.ReadWrite,
                    FileShare.None,
                    bufferSize: 1,
                    FileOptions.DeleteOnClose);
            }
            catch (IOException) when (DateTime.UtcNow < deadlineUtc)
            {
                Thread.Sleep(150);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return null;
            }
        }
    }

    private static void TryAttachParentConsole()
    {
        _ = Kernel32.AttachConsole(Kernel32.ATTACH_PARENT_PROCESS);
    }
}
