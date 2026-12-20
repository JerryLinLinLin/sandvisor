using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Versioning;
using Sandvisor.Setup.Interop;

namespace Sandvisor.Setup.Engine;

internal enum SetupStep
{
    ValidatingPayload,
    ExtractingFiles,
    VerifyingIntegrity,
    StoppingProcesses,
    StoppingActiveSandboxes,
    StoppingService,
    BackingUpPrevious,
    DeployingFiles,
    RegisteringService,
    StartingService,
    ConfiguringSystem,
    CreatingShortcuts,
    RegisteringContextMenu,
    RollingBack,
    RemovingService,
    RemovingContextMenu,
    RemovingShortcuts,
    RemovingRegistry,
    RemovingFiles,
    RemovingData,
    Completed,
}

internal sealed record SetupProgress(int Percent, SetupStep Step);

internal sealed record InstalledVersionInfo(
    bool IsInstalled,
    string? InstalledVersion,
    string? InstallLocation,
    bool IsServiceInstalled);

internal sealed record InstallRequest(
    string InstallDirectory,
    bool InstallService,
    bool InstallContextMenu,
    bool CreateShortcuts,
    string? PayloadDirectory,
    bool CreateDesktopShortcut = true);

internal sealed record UninstallRequest(
    string InstallDirectory,
    bool PurgeData);

internal sealed class InstallerRollbackException : Exception
{
    public InstallerRollbackException(string message, Exception innerException, bool rollbackSucceeded)
        : base(message, innerException)
    {
        RollbackSucceeded = rollbackSucceeded;
    }

    public bool RollbackSucceeded { get; }
}

internal sealed class InstallerEngine
{
    private sealed class ProcessWaitHandle : WaitHandle
    {
        public ProcessWaitHandle(nint existingProcessHandle)
        {
            SafeWaitHandle = new SafeWaitHandle(existingProcessHandle, ownsHandle: true);
        }
    }

    public const string ProductName = "Sandvisor";
    public const string PublisherName = "Sandvisor";
    public static string CurrentVersion { get; } = ResolveCurrentVersion();
    public const string DefaultInstallDirectory = @"C:\Program Files\Sandvisor";
    public const string DefaultDataRoot = SandvisorConstants.DefaultDataRoot;
    public const string EmbeddedPayloadResourceName = "Sandvisor.Setup.payload.zip";
    public const string InstalledSetupFileName = "Sandvisor-Setup.exe";

    private const string ManifestFileName = "manifest.sha256";
    private const string UninstallRegistryPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Sandvisor";
    private const string AppPathsBasePath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";
    private const string AutoStartRunRegistryPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string MachineEnvironmentRegistryPath = @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
    private const string TempUninstallPrefix = "Sandvisor-Uninstall";
    private const string TempUninstallDirectoryPrefix = $"{TempUninstallPrefix}-";

    private static readonly TimeSpan s_serviceStopTimeout = TimeSpan.FromSeconds(45);

    private static string ResolveCurrentVersion()
    {
        Assembly assembly = typeof(InstallerEngine).Assembly;
        string? informational = assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(informational))
        {
            int plusIndex = informational.IndexOf('+');
            string clean = (plusIndex >= 0 ? informational[..plusIndex] : informational).Trim();
            if (!string.IsNullOrWhiteSpace(clean))
            {
                return clean;
            }
        }

        Version? version = assembly.GetName().Version;
        if (version is not null && (version.Major > 0 || version.Minor > 0 || version.Build > 0))
        {
            return $"{version.Major}.{version.Minor}.{Math.Max(0, version.Build)}";
        }

        return "1.0.0";
    }

    public static bool TryParseNormalizedVersion(string? rawVersion, out Version normalizedVersion)
    {
        normalizedVersion = new Version(0, 0, 0, 0);
        if (string.IsNullOrWhiteSpace(rawVersion))
        {
            return false;
        }

        string candidate = rawVersion.Trim();
        if (candidate.StartsWith('v') || candidate.StartsWith('V'))
        {
            candidate = candidate[1..];
        }

        int suffixIndex = candidate.IndexOfAny(['-', '+']);
        if (suffixIndex >= 0)
        {
            candidate = candidate[..suffixIndex];
        }

        if (!Version.TryParse(candidate, out Version? parsed))
        {
            return false;
        }

        normalizedVersion = new Version(
            Math.Max(0, parsed.Major),
            Math.Max(0, parsed.Minor),
            Math.Max(0, parsed.Build),
            Math.Max(0, parsed.Revision));
        return true;
    }

    public static bool TryCompareVersions(string? left, string? right, out int comparison)
    {
        if (SemVer2.TryParseLenient(left, out SemVer2 leftParsed)
            && SemVer2.TryParseLenient(right, out SemVer2 rightParsed))
        {
            comparison = leftParsed.CompareTo(rightParsed);
            return true;
        }

        comparison = 0;
        return false;
    }

    public static int CompareVersions(string? left, string? right)
    {
        if (TryCompareVersions(left, right, out int comparison))
        {
            return comparison;
        }

        return StringComparer.OrdinalIgnoreCase.Compare(
            left?.Trim() ?? string.Empty,
            right?.Trim() ?? string.Empty);
    }

    public static InstalledVersionInfo DetectExistingInstallation()
    {
        bool isServiceInstalled = ServiceControlManager.ServiceExists();

        using RegistryKey? key = Registry.LocalMachine.OpenSubKey(UninstallRegistryPath, writable: false);
        if (key is null)
        {
            return new InstalledVersionInfo(
                IsInstalled: false,
                InstalledVersion: null,
                InstallLocation: null,
                IsServiceInstalled: isServiceInstalled);
        }

        string? version = key.GetValue("DisplayVersion") as string;
        string? location = key.GetValue("InstallLocation") as string;

        return new InstalledVersionInfo(
            IsInstalled: true,
            InstalledVersion: string.IsNullOrWhiteSpace(version) ? null : version.Trim(),
            InstallLocation: string.IsNullOrWhiteSpace(location) ? DefaultInstallDirectory : location.Trim(),
            IsServiceInstalled: isServiceInstalled);
    }

    public static bool HasEmbeddedPayload()
    {
        return typeof(InstallerEngine).Assembly.GetManifestResourceInfo(EmbeddedPayloadResourceName) is not null;
    }

    public static bool IsRunningFromDirectory(string directory)
    {
        if (string.IsNullOrWhiteSpace(directory))
        {
            return false;
        }

        string? currentProcessPath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(currentProcessPath))
        {
            return false;
        }

        string normalizedProcess = Path.GetFullPath(currentProcessPath);
        string normalizedDir = EnsureTrailingSeparator(Path.GetFullPath(directory.Trim().Trim('"')));
        return normalizedProcess.StartsWith(normalizedDir, StringComparison.OrdinalIgnoreCase);
    }

    public static void SpawnTempUninstallWorker(
        string installDir,
        bool silent,
        bool purgeData,
        bool autoConfirm,
        string? language,
        string? theme)
    {
        string currentExe = Environment.ProcessPath
            ?? throw new InvalidOperationException("Unable to determine current executable path for uninstall handoff.");

        string tempDir = DirectoryAclHelper.CreateSecureAdminTempDirectory(TempUninstallPrefix);

        string tempExe = Path.Combine(tempDir, InstalledSetupFileName);
        File.Copy(currentExe, tempExe, overwrite: true);

        string? sourceDir = Path.GetDirectoryName(currentExe);
        if (!string.IsNullOrWhiteSpace(sourceDir))
        {
            IReadOnlyList<string> nativeDlls = RuntimeBootstrap.AvaloniaNativeLibraryNames;
            for (int i = 0; i < nativeDlls.Count; i++)
            {
                string sourceDll = Path.Combine(sourceDir, nativeDlls[i]);
                if (File.Exists(sourceDll))
                {
                    File.Copy(sourceDll, Path.Combine(tempDir, nativeDlls[i]), overwrite: true);
                }
            }
        }

        var startInfo = new ProcessStartInfo
        {
            FileName = tempExe,
            WorkingDirectory = tempDir,
            UseShellExecute = false,
        };

        startInfo.ArgumentList.Add("--uninstall-worker");
        startInfo.ArgumentList.Add(installDir);
        startInfo.ArgumentList.Add("--wait-pid");
        startInfo.ArgumentList.Add(Environment.ProcessId.ToString(CultureInfo.InvariantCulture));

        if (silent)
        {
            startInfo.ArgumentList.Add("--silent");
        }

        if (purgeData)
        {
            startInfo.ArgumentList.Add("--purge-data");
        }

        if (autoConfirm)
        {
            startInfo.ArgumentList.Add("--auto-confirm");
        }

        if (!string.IsNullOrWhiteSpace(language))
        {
            startInfo.ArgumentList.Add("--lang");
            startInfo.ArgumentList.Add(language);
        }

        if (!string.IsNullOrWhiteSpace(theme))
        {
            startInfo.ArgumentList.Add("--theme");
            startInfo.ArgumentList.Add(theme);
        }

        using Process? child = Process.Start(startInfo);
        if (child is null)
        {
            throw new InvalidOperationException("Failed to launch temporary uninstall worker process.");
        }
    }

    public static void WaitForParentProcessExit(int parentPid)
    {
        if (parentPid <= 0 || parentPid == Environment.ProcessId)
        {
            return;
        }

        try
        {
            using Process parent = Process.GetProcessById(parentPid);
            _ = parent.WaitForExit(5000);
        }
        catch (ArgumentException)
        {
            // Parent process already exited.
        }
        catch (InvalidOperationException)
        {
            // Parent process already exited.
        }
    }

    public static void ScheduleSelfTempCleanup()
    {
        string? currentExe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(currentExe))
        {
            return;
        }

        string? tempDir = Path.GetDirectoryName(Path.GetFullPath(currentExe));
        if (string.IsNullOrWhiteSpace(tempDir))
        {
            return;
        }

        string normalizedUserTempRoot = EnsureTrailingSeparator(Path.GetFullPath(Path.GetTempPath()));
        string normalizedWindowsTempRoot = EnsureTrailingSeparator(
            Path.GetFullPath(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp")));
        string normalizedWorkerDir = Path.GetFullPath(tempDir);
        string dirName = Path.GetFileName(normalizedWorkerDir.TrimEnd('\\', '/'));

        bool isUnderTempRoot = normalizedWorkerDir.StartsWith(normalizedWindowsTempRoot, StringComparison.OrdinalIgnoreCase)
            || normalizedWorkerDir.StartsWith(normalizedUserTempRoot, StringComparison.OrdinalIgnoreCase);

        if (!isUnderTempRoot
            || !dirName.StartsWith(TempUninstallDirectoryPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        // Register reboot-time fallback deletion for every file inside temp worker dir
        try
        {
            foreach (string file in Directory.EnumerateFiles(normalizedWorkerDir, "*", SearchOption.AllDirectories))
            {
                _ = Kernel32.MoveFileExW(file, null, Kernel32.MOVEFILE_DELAY_UNTIL_REBOOT);
            }

            _ = Kernel32.MoveFileExW(normalizedWorkerDir, null, Kernel32.MOVEFILE_DELAY_UNTIL_REBOOT);
        }
        catch (IOException)
        {
            // Best-effort reboot fallback.
        }

        // Spawn quiet detached cmd cleanup to delete temp worker folder immediately after exit
        try
        {
            string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
            var psi = new ProcessStartInfo
            {
                FileName = cmdPath,
                Arguments = $"/c ping 127.0.0.1 -n 3 > nul & rd /s /q \"{normalizedWorkerDir}\"",
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden,
            };

            _ = Process.Start(psi);
        }
        catch (Win32Exception)
        {
            // Reboot fallback is already registered.
        }
    }

    public static string ValidateInstallDirectory(string rawDirectory)
    {
        if (string.IsNullOrWhiteSpace(rawDirectory))
        {
            throw new ArgumentException("Install location cannot be empty.");
        }

        string normalized = Path.GetFullPath(rawDirectory.Trim().Trim('"')).TrimEnd('\\', '/');
        string? root = Path.GetPathRoot(normalized);
        if (string.IsNullOrWhiteSpace(root)
            || string.Equals(normalized, root.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Install location cannot be a drive root directory.");
        }

        string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\', '/');
        string programFilesDir = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\', '/');
        if (string.Equals(normalized, windowsDir, StringComparison.OrdinalIgnoreCase)
            || string.Equals(normalized, programFilesDir, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Please select a dedicated Sandvisor subdirectory for installation.");
        }

        return normalized;
    }

    public async Task InstallAsync(
        InstallRequest request,
        IProgress<SetupProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        string installDir = ValidateInstallDirectory(request.InstallDirectory);

        if (DirectoryAclHelper.IsDirectoryReparsePoint(installDir))
        {
            throw new UnauthorizedAccessException(
                $"Install directory '{installDir}' cannot be a reparse point or symbolic link.");
        }

        InstalledVersionInfo existingInstall = DetectExistingInstallation();
        string? previousInstallDir = existingInstall.IsInstalled
            ? ResolveDifferentInstallLocation(existingInstall.InstallLocation, installDir)
            : null;
        string previousServiceExePath = Path.Combine(previousInstallDir ?? installDir, "Sandvisor.Service.exe");
        SetupDiagnosticLog.Info(string.Create(
            CultureInfo.InvariantCulture,
            $"Starting install/upgrade (installerVersion={CurrentVersion}, existingInstalled={existingInstall.IsInstalled}, existingVersion={existingInstall.InstalledVersion ?? "none"}, targetDir='{installDir}', previousDir='{previousInstallDir ?? "none"}', installService={request.InstallService}, shortcuts={request.CreateShortcuts}, contextMenu={request.InstallContextMenu})."));
        Report(progress, 5, SetupStep.ValidatingPayload);

        // Stage and verify payload BEFORE touching any running service or existing install
        Directory.CreateDirectory(installDir);
        DirectoryAclHelper.HardenInstallDirectoryAcl(installDir);
        string stagingDir = Path.Combine(installDir, $".staging-{Guid.NewGuid():N}");
        string rollbackDir = Path.Combine(installDir, $".rollback-{Guid.NewGuid():N}");

        var deployedRelativePaths = new List<string>();
        var backedUpRelativePaths = new List<string>();
        bool serviceExistedBefore = ServiceControlManager.ServiceExists();
        bool serviceWasRunningBefore = serviceExistedBefore && ServiceControlManager.IsServiceRunning();
        bool startedMutatingInstallDir = false;

        try
        {
            Directory.CreateDirectory(stagingDir);

            Report(progress, 15, SetupStep.ExtractingFiles);
            IReadOnlyList<string> stagedRelativePaths = await StagePayloadAsync(
                request.PayloadDirectory,
                stagingDir,
                cancellationToken).ConfigureAwait(false);

            Report(progress, 32, SetupStep.VerifyingIntegrity);
            await VerifyStagedPayloadAsync(stagingDir, request.PayloadDirectory, stagedRelativePaths, cancellationToken)
                .ConfigureAwait(false);

            Report(progress, 42, SetupStep.StoppingProcesses);
            await StopRunningSandvisorProcessesAsync(installDir, previousInstallDir, cancellationToken)
                .ConfigureAwait(false);
            ReleaseShellExtensionLocks(installDir, previousInstallDir);

            if (ServiceControlManager.IsServiceActive())
            {
                Report(progress, 50, SetupStep.StoppingActiveSandboxes);
            }
            else
            {
                Report(progress, 50, SetupStep.StoppingService);
            }

            await ServiceControlManager.StopServiceAsync(s_serviceStopTimeout, cancellationToken: cancellationToken)
                .ConfigureAwait(false);

            IReadOnlyList<string> effectiveDataRoots = HardenEffectiveDataRoots(isUpgrade: existingInstall.IsInstalled);

            Report(progress, 60, SetupStep.BackingUpPrevious);
            Directory.CreateDirectory(rollbackDir);
            startedMutatingInstallDir = true;
            BackupExistingBinaries(installDir, rollbackDir, stagedRelativePaths, backedUpRelativePaths);

            Report(progress, 70, SetupStep.DeployingFiles);
            DeployStagedFiles(stagingDir, installDir, stagedRelativePaths, deployedRelativePaths);
            if (CopySelfToInstallDirectory(installDir))
            {
                deployedRelativePaths.Add(InstalledSetupFileName);
            }

            DirectoryAclHelper.HardenInstallDirectoryAcl(installDir);
            WriteInstallOwnerSidToDataRoots(effectiveDataRoots);
            if (!request.InstallContextMenu)
            {
                await PersistContextMenuOptOutToDataRootsAsync(effectiveDataRoots, cancellationToken)
                    .ConfigureAwait(false);
            }

            if (request.InstallService)
            {
                string serviceExePath = Path.Combine(installDir, "Sandvisor.Service.exe");
                if (File.Exists(serviceExePath))
                {
                    Report(progress, 78, SetupStep.RegisteringService);
                    await ServiceControlManager.InstallOrUpdateServiceAsync(serviceExePath, cancellationToken)
                        .ConfigureAwait(false);

                    Report(progress, 85, SetupStep.StartingService);
                    await ServiceControlManager.StartServiceAsync(
                        TimeSpan.FromSeconds(15),
                        cancellationToken: cancellationToken).ConfigureAwait(false);
                }
            }

            Report(progress, 90, SetupStep.ConfiguringSystem);
            RegisterUninstallEntry(installDir);
            RegisterAppPaths(installDir);
            RegisterToastIdentity(installDir);
            if (ModernContextMenuRegistrar.IsSupportedOnCurrentOs)
            {
                RegisterAutoStartRunEntry(installDir, isExistingInstall: existingInstall.IsInstalled);
            }
            else
            {
                SetupDiagnosticLog.Info("Skipping sign-in auto-start registration because current OS is older than Windows 11.");
            }

            UpdateMachinePath(installDir, previousInstallDir);

            if (request.CreateShortcuts)
            {
                Report(progress, 94, SetupStep.CreatingShortcuts);
                ShortcutHelper.CreateShortcuts(
                    installDir,
                    createStartMenu: true,
                    createDesktop: request.CreateDesktopShortcut);
            }

            if (request.InstallContextMenu)
            {
                if (ModernContextMenuRegistrar.IsSupportedOnCurrentOs)
                {
                    Report(progress, 97, SetupStep.RegisteringContextMenu);
                    await RunContextMenuCommandAsync(installDir, install: true, cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    SetupDiagnosticLog.Info("Skipping Windows 11 sparse-MSIX context menu registration on unsupported OS without altering saved preference.");
                }
            }

            // Clean staging & rollback folders only after all installation steps have succeeded
            TryDeleteDirectory(rollbackDir);
            TryDeleteDirectory(stagingDir);

            Report(progress, 100, SetupStep.Completed);
            SetupDiagnosticLog.Info($"Install/upgrade completed successfully at '{installDir}' (version={CurrentVersion}, deployedFiles={deployedRelativePaths.Count}).");
        }
        catch (Exception ex) when (ex is not OperationCanceledException && ex is not OutOfMemoryException)
        {
            SetupDiagnosticLog.Error(
                $"Install/upgrade failed at '{installDir}' (mutatedInstallDir={startedMutatingInstallDir}).",
                ex);

            if (startedMutatingInstallDir)
            {
                Report(progress, 80, SetupStep.RollingBack);
                bool rollbackSucceeded = await RollbackAsync(
                    installDir,
                    rollbackDir,
                    deployedRelativePaths,
                    backedUpRelativePaths,
                    serviceExistedBefore,
                    serviceWasRunningBefore,
                    previousServiceExePath).ConfigureAwait(false);

                SetupDiagnosticLog.Warning(string.Create(
                    CultureInfo.InvariantCulture,
                    $"Rollback completed for '{installDir}' (rollbackSucceeded={rollbackSucceeded}, restoredFiles={backedUpRelativePaths.Count})."));

                TryDeleteDirectory(stagingDir);
                TryDeleteDirectory(rollbackDir);
                throw new InstallerRollbackException(ex.Message, ex, rollbackSucceeded);
            }

            TryDeleteDirectory(stagingDir);
            TryDeleteDirectory(rollbackDir);
            throw;
        }
    }

    public async Task UninstallAsync(
        UninstallRequest request,
        IProgress<SetupProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        string installDir = ValidateInstallDirectory(request.InstallDirectory);
        SetupDiagnosticLog.Info(string.Create(
            CultureInfo.InvariantCulture,
            $"Starting uninstall (installerVersion={CurrentVersion}, installDir='{installDir}', purgeData={request.PurgeData})."));

        try
        {
            Report(progress, 10, SetupStep.StoppingProcesses);
            await StopRunningSandvisorProcessesAsync(installDir, additionalInstallDir: null, cancellationToken)
                .ConfigureAwait(false);

            Report(progress, 25, SetupStep.RemovingService);
            await ServiceControlManager.DeleteServiceAsync(
                s_serviceStopTimeout,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            Report(progress, 42, SetupStep.RemovingContextMenu);
            await RunContextMenuCommandAsync(installDir, install: false, cancellationToken).ConfigureAwait(false);
            (bool allUsersRemoved, string? allUsersError) = await Task.Run(
                static () => new ModernContextMenuRegistrar().Uninstall(allUsers: true),
                cancellationToken).ConfigureAwait(false);
            if (!allUsersRemoved)
            {
                SetupDiagnosticLog.Warning(
                    $"Machine-wide removal of {ModernContextMenuRegistrar.PackageName} sparse package reported an error: {allUsersError ?? "unknown error"}.");
            }

            ModernContextMenuRegistrar.RemoveLegacyClassicContextMenuKeys();

            Report(progress, 55, SetupStep.RemovingShortcuts);
            ShortcutHelper.RemoveShortcuts();

            Report(progress, 68, SetupStep.RemovingRegistry);
            RemoveFromMachinePath(installDir);
            UnregisterAutoStartRunEntry();
            WindowsToastIdentity.UnregisterMachineAndLoadedUsers();
            UnregisterAppPaths();
            UnregisterUninstallEntry();

            Report(progress, 82, SetupStep.RemovingFiles);
            ReleaseShellExtensionLocks(installDir, previousInstallDir: null);
            await DeleteDirectoryWithRetryAsync(installDir, allowRebootFallback: true, cancellationToken).ConfigureAwait(false);
            if (Directory.Exists(SandvisorConstants.DefaultUpdatesStagingRoot)
                && !DirectoryAclHelper.IsDirectoryReparsePoint(SandvisorConstants.DefaultUpdatesStagingRoot)
                && DirectoryAclHelper.IsOwnedByAdminOrSystem(SandvisorConstants.DefaultUpdatesStagingRoot))
            {
                await DeleteDirectoryWithRetryAsync(
                    SandvisorConstants.DefaultUpdatesStagingRoot,
                    allowRebootFallback: true,
                    cancellationToken).ConfigureAwait(false);
            }

            if (request.PurgeData && Directory.Exists(DefaultDataRoot))
            {
                Report(progress, 92, SetupStep.RemovingData);
                await DeleteDirectoryWithRetryAsync(DefaultDataRoot, allowRebootFallback: true, cancellationToken)
                    .ConfigureAwait(false);
            }

            // Do not recreate C:\ProgramData\Sandvisor\logs\setup.log after a full data purge.
            Report(progress, 100, SetupStep.Completed, logStep: !request.PurgeData);
            if (!request.PurgeData)
            {
                SetupDiagnosticLog.Info($"Uninstall completed successfully for '{installDir}' (data preserved).");
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException && ex is not OutOfMemoryException)
        {
            SetupDiagnosticLog.Error($"Uninstall failed for '{installDir}' (purgeData={request.PurgeData}).", ex);
            throw;
        }
    }

    public static void LaunchInstalledApp(string installDir, string? arguments = null)
    {
        string appExe = Path.Combine(installDir, "Sandvisor.App.exe");
        if (!File.Exists(appExe))
        {
            return;
        }

        LaunchDeElevated(appExe, installDir, arguments);
    }

    public static void LaunchDeElevated(string exePath, string? workingDirectory = null, string? arguments = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(exePath);

        string resolvedWorkingDir = string.IsNullOrWhiteSpace(workingDirectory)
            ? Path.GetDirectoryName(exePath) ?? string.Empty
            : workingDirectory;

        if (TryLaunchDeElevatedProcess(
                exePath,
                arguments: arguments,
                resolvedWorkingDir,
                hideWindow: false,
                out ProcessWaitHandle? launchedProcess,
                out string? failureReason))
        {
            launchedProcess?.Dispose();
            return;
        }

        // Security invariant: never fall back to launching the desktop UI elevated as Administrator.
        SetupDiagnosticLog.Warning(
            $"Skipping launch of '{exePath}' because de-elevation via the interactive desktop shell token failed ({failureReason}). Refusing to launch elevated as Administrator.");
    }

    public static async Task WaitForSandvisorAppExitAsync(
        int pid,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        if (pid <= 0 || pid == Environment.ProcessId)
        {
            return;
        }

        try
        {
            using Process process = Process.GetProcessById(pid);
            if (!string.Equals(process.ProcessName, "Sandvisor.App", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(timeout);
            try
            {
                await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
            }
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
        {
            // Process already exited or inaccessible.
        }
    }

    public static bool ReadPersistedContextMenuPreference()
    {
        IReadOnlyList<string> dataRoots = ResolveEffectiveDataRoots();
        for (int i = 0; i < dataRoots.Count; i++)
        {
            string dataRoot = dataRoots[i];
            if (string.IsNullOrWhiteSpace(dataRoot) || DirectoryAclHelper.IsDirectoryReparsePoint(dataRoot))
            {
                continue;
            }

            string stateFile = Path.Combine(dataRoot, SandvisorConfigStore.StateFileName);
            if (!File.Exists(stateFile) || (File.GetAttributes(stateFile) & FileAttributes.ReparsePoint) != 0)
            {
                continue;
            }

            try
            {
                using var stream = new FileStream(
                    stateFile,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);
                using JsonDocument doc = JsonDocument.Parse(stream);
                if (doc.RootElement.ValueKind == JsonValueKind.Object
                    && TryGetPropertyIgnoreCase(doc.RootElement, "settings", out JsonElement settingsEl)
                    && settingsEl.ValueKind == JsonValueKind.Object
                    && TryGetPropertyIgnoreCase(settingsEl, "modernContextMenuInstalled", out JsonElement menuEl)
                    && menuEl.ValueKind is JsonValueKind.True or JsonValueKind.False)
                {
                    return menuEl.GetBoolean();
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
            }
        }

        return true;
    }

    public static bool IsStrictUpgradeOverInstalled(InstalledVersionInfo existing)
    {
        if (!existing.IsInstalled || string.IsNullOrWhiteSpace(existing.InstalledVersion))
        {
            return true;
        }

        return CompareVersions(CurrentVersion, existing.InstalledVersion) > 0;
    }

    internal static IReadOnlyList<string> ResolveEffectiveDataRoots()
    {
        string? existingServiceBinaryPathName = ServiceControlManager.TryQueryExistingServiceConfig(
            out _,
            out string? binaryPathName)
            ? binaryPathName
            : null;

        return ResolveEffectiveDataRoots(DefaultDataRoot, existingServiceBinaryPathName);
    }

    internal static IReadOnlyList<string> ResolveEffectiveDataRoots(
        string defaultDataRoot,
        string? existingServiceBinaryPathName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(defaultDataRoot);

        string normalizedDefault = Path.TrimEndingDirectorySeparator(Path.GetFullPath(defaultDataRoot.Trim().Trim('"')));
        var roots = new List<string>(3) { normalizedDefault };
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { normalizedDefault };

        string? serviceDataRoot = ExtractDataRootFromServiceBinaryPath(existingServiceBinaryPathName);
        if (TryNormalizeCandidateDataRoot(serviceDataRoot, out string normalizedServiceRoot)
            && seen.Add(normalizedServiceRoot))
        {
            roots.Add(normalizedServiceRoot);
        }

        // Inspect state.json in the default root and any SCM-configured custom root (skipping reparse points).
        int initialRootCount = roots.Count;
        for (int i = 0; i < initialRootCount; i++)
        {
            string? stateDataRoot = TryReadDataRootPathFromStateFile(roots[i]);
            if (TryNormalizeCandidateDataRoot(stateDataRoot, out string normalizedStateRoot)
                && seen.Add(normalizedStateRoot))
            {
                roots.Add(normalizedStateRoot);
            }
        }

        return roots;
    }

    internal static string? TryGetInteractiveDesktopUserSid()
    {
        nint shellHwnd = User32.GetShellWindow();
        if (shellHwnd != nint.Zero)
        {
            _ = User32.GetWindowThreadProcessId(shellHwnd, out uint shellPid);
            if (shellPid > 0)
            {
                TryEnableCurrentProcessPrivilege(Advapi32.SE_DEBUG_NAME);
                try
                {
                    string shellSid = PipeSecurityHelper.GetProcessUserSid(checked((int)shellPid));
                    if (IsStandardUserSid(shellSid))
                    {
                        return shellSid;
                    }
                }
                catch (Exception ex) when (ex is Win32Exception or UnauthorizedAccessException or InvalidOperationException or ArgumentException)
                {
                    SetupDiagnosticLog.Warning(
                        $"Failed to query interactive desktop shell user SID from PID {shellPid}.",
                        ex);
                }
            }

            return null;
        }

        // Session 0 fallback (e.g. silent upgrade via winget/Intune/Task Scheduler running as SYSTEM):
        // query the active physical console user token via WTS APIs.
        string? consoleUserSid = TryGetActiveConsoleSessionUserSid();
        if (!string.IsNullOrEmpty(consoleUserSid))
        {
            return consoleUserSid;
        }

        // Only when no interactive desktop shell window or active console WTS token is available
        // (e.g. headless/silent admin session), record the current non-system user SID.
        try
        {
            string currentSid = PipeSecurityHelper.GetCurrentUserSid();
            if (IsStandardUserSid(currentSid))
            {
                return currentSid;
            }
        }
        catch (Exception ex) when (ex is Win32Exception or UnauthorizedAccessException or InvalidOperationException or ArgumentException)
        {
            SetupDiagnosticLog.Warning("Failed to query current process user SID for install-owner backfill.", ex);
        }

        return null;
    }

    internal static string? TryGetActiveConsoleSessionUserSid()
    {
        uint sessionId = Kernel32.WTSGetActiveConsoleSessionId();
        if (sessionId == Kernel32.INVALID_SESSION_ID)
        {
            return null;
        }

        TryEnableCurrentProcessPrivilege(Advapi32.SE_TCB_NAME);

        bool queried;
        SafeKernelHandle userToken;
        try
        {
            queried = Wtsapi32.WTSQueryUserToken(sessionId, out userToken);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return null;
        }

        using (userToken)
        {
            if (!queried || userToken.IsInvalid)
            {
                return null;
            }

            try
            {
                string? sid = TryExtractUserSidFromToken(userToken);
                return IsStandardUserSid(sid) ? sid : null;
            }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or ArgumentException)
            {
                SetupDiagnosticLog.Warning(
                    $"Failed to extract user SID from active console session {sessionId} token.",
                    ex);
                return null;
            }
        }
    }

    internal static bool TryWriteInstallOwnerSid(string dataRoot, string? explicitOwnerSid = null)
    {
        if (string.IsNullOrWhiteSpace(dataRoot))
        {
            return false;
        }

        if (DirectoryAclHelper.IsDirectoryReparsePoint(dataRoot))
        {
            SetupDiagnosticLog.Warning(
                $"Refusing to write '{SandvisorConstants.InstallOwnerSidFileName}' because data root '{dataRoot}' is a reparse point.");
            return false;
        }

        string? ownerSid = string.IsNullOrWhiteSpace(explicitOwnerSid)
            ? TryGetInteractiveDesktopUserSid()
            : explicitOwnerSid.Trim();

        if (!IsStandardUserSid(ownerSid))
        {
            SetupDiagnosticLog.Warning(
                "Skipping install-owner.sid creation because no non-system interactive desktop user SID could be determined.");
            return false;
        }

        string destinationPath = Path.Combine(dataRoot, SandvisorConstants.InstallOwnerSidFileName);
        if (File.Exists(destinationPath) && (File.GetAttributes(destinationPath) & FileAttributes.ReparsePoint) != 0)
        {
            SetupDiagnosticLog.Warning($"Refusing to overwrite '{destinationPath}' because it is a reparse point.");
            return false;
        }

        string tempPath = $"{destinationPath}.{Guid.NewGuid():N}.tmp";
        try
        {
            byte[] sidBytes = Encoding.UTF8.GetBytes(ownerSid!);
            using (var stream = new FileStream(
                tempPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 256,
                FileOptions.WriteThrough))
            {
                stream.Write(sidBytes, 0, sidBytes.Length);
                stream.Flush(flushToDisk: true);
            }

            File.Move(tempPath, destinationPath, overwrite: true);
            SetupDiagnosticLog.Info($"Recorded installing desktop user SID in '{destinationPath}'.");
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            SetupDiagnosticLog.Warning($"Failed to write '{destinationPath}' for OwnerSid upgrade backfill.", ex);
            TryDeleteFileBestEffort(tempPath);
            return false;
        }
    }

    private static unsafe bool TryLaunchDeElevatedProcess(
        string exePath,
        string? arguments,
        string resolvedWorkingDir,
        bool hideWindow,
        out ProcessWaitHandle? launchedProcess,
        out string? failureReason)
    {
        launchedProcess = null;
        failureReason = null;

        nint shellHwnd = User32.GetShellWindow();
        if (shellHwnd == nint.Zero)
        {
            failureReason = "no interactive desktop shell window found";
            return false;
        }

        _ = User32.GetWindowThreadProcessId(shellHwnd, out uint shellPid);
        if (shellPid == 0)
        {
            failureReason = "desktop shell window returned PID 0";
            return false;
        }

        TryEnableCurrentProcessPrivilege(Advapi32.SE_INCREASE_QUOTA_NAME);
        TryEnableCurrentProcessPrivilege(Advapi32.SE_DEBUG_NAME);

        nint rawShellProcess = Kernel32.OpenProcess(Kernel32.PROCESS_QUERY_INFORMATION, 0, shellPid);
        if (rawShellProcess == nint.Zero)
        {
            int error = Marshal.GetLastPInvokeError();
            failureReason = $"OpenProcess failed for desktop shell PID {shellPid} with Win32 error {error}";
            return false;
        }

        using var shellProcess = new SafeKernelHandle(rawShellProcess, ownsHandle: true);

        if (Advapi32.OpenProcessToken(
                shellProcess.DangerousGetHandle(),
                Advapi32.TOKEN_DUPLICATE,
                out nint rawShellToken) == 0)
        {
            int error = Marshal.GetLastPInvokeError();
            failureReason = $"OpenProcessToken failed for desktop shell PID {shellPid} with Win32 error {error}";
            return false;
        }

        using var shellToken = new SafeKernelHandle(rawShellToken, ownsHandle: true);

        const uint PrimaryTokenAccess = Advapi32.TOKEN_QUERY
            | Advapi32.TOKEN_ASSIGN_PRIMARY
            | Advapi32.TOKEN_DUPLICATE
            | Advapi32.TOKEN_ADJUST_DEFAULT
            | Advapi32.TOKEN_ADJUST_SESSIONID;

        if (Advapi32.DuplicateTokenEx(
                shellToken.DangerousGetHandle(),
                PrimaryTokenAccess,
                nint.Zero,
                Advapi32.SecurityImpersonation,
                Advapi32.TokenPrimary,
                out nint rawPrimaryToken) == 0)
        {
            int error = Marshal.GetLastPInvokeError();
            failureReason = $"DuplicateTokenEx failed with Win32 error {error}";
            return false;
        }

        using var primaryToken = new SafeKernelHandle(rawPrimaryToken, ownsHandle: true);

        string commandLine = string.IsNullOrWhiteSpace(arguments)
            ? $"\"{exePath}\""
            : $"\"{exePath}\" {arguments}";
        char[] commandLineBuffer = new char[commandLine.Length + 1];
        commandLine.CopyTo(commandLineBuffer);

        var startupInfo = new Advapi32.STARTUPINFOW
        {
            cb = (uint)sizeof(Advapi32.STARTUPINFOW),
            dwFlags = hideWindow ? Advapi32.STARTF_USESHOWWINDOW : 0u,
            wShowWindow = hideWindow ? Advapi32.SW_HIDE : (ushort)0,
        };

        uint creationFlags = hideWindow ? Advapi32.CREATE_NO_WINDOW : 0u;

        Advapi32.PROCESS_INFORMATION processInfo;
        fixed (char* commandLinePtr = commandLineBuffer)
        {
            if (Advapi32.CreateProcessWithTokenW(
                    primaryToken.DangerousGetHandle(),
                    Advapi32.LOGON_WITH_PROFILE,
                    exePath,
                    commandLinePtr,
                    dwCreationFlags: creationFlags,
                    lpEnvironment: nint.Zero,
                    lpCurrentDirectory: string.IsNullOrWhiteSpace(resolvedWorkingDir) ? null : resolvedWorkingDir,
                    ref startupInfo,
                    out processInfo) == 0)
            {
                int error = Marshal.GetLastPInvokeError();
                failureReason = $"CreateProcessWithTokenW failed for '{exePath}' with Win32 error {error}";
                return false;
            }
        }

        using var launchedThread = new SafeKernelHandle(processInfo.hThread, ownsHandle: true);
        launchedProcess = new ProcessWaitHandle(processInfo.hProcess);
        return true;
    }

    private static async Task<IReadOnlyList<string>> StagePayloadAsync(
        string? payloadDirectory,
        string stagingDir,
        CancellationToken cancellationToken)
    {
        if (!string.IsNullOrWhiteSpace(payloadDirectory))
        {
            if (!Directory.Exists(payloadDirectory))
            {
                throw new DirectoryNotFoundException($"Payload directory '{payloadDirectory}' was not found.");
            }

            return await CopyPayloadDirectoryAsync(payloadDirectory, stagingDir, cancellationToken).ConfigureAwait(false);
        }

        using Stream? resourceStream = typeof(InstallerEngine).Assembly
            .GetManifestResourceStream(EmbeddedPayloadResourceName);

        if (resourceStream is null)
        {
            throw new InvalidOperationException(
                "No embedded payload was found in this installer binary. Build with scripts/Build-Installer.ps1 or pass --payload <dir>.");
        }

        return await ExtractZipPayloadAsync(resourceStream, stagingDir, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<IReadOnlyList<string>> CopyPayloadDirectoryAsync(
        string sourceDir,
        string stagingDir,
        CancellationToken cancellationToken)
    {
        var relativePaths = new List<string>();
        string normalizedSource = Path.GetFullPath(sourceDir);

        foreach (string sourceFile in Directory.EnumerateFiles(normalizedSource, "*", SearchOption.AllDirectories))
        {
            cancellationToken.ThrowIfCancellationRequested();

            string relativePath = Path.GetRelativePath(normalizedSource, sourceFile);
            string destinationFile = Path.Combine(stagingDir, relativePath);
            string? destinationParent = Path.GetDirectoryName(destinationFile);
            if (!string.IsNullOrWhiteSpace(destinationParent))
            {
                Directory.CreateDirectory(destinationParent);
            }

            await CopyFileAsync(sourceFile, destinationFile, cancellationToken).ConfigureAwait(false);
            if (!string.Equals(relativePath, ManifestFileName, StringComparison.OrdinalIgnoreCase))
            {
                relativePaths.Add(relativePath);
            }
        }

        if (relativePaths.Count == 0)
        {
            throw new InvalidOperationException($"Payload directory '{sourceDir}' contains no files to install.");
        }

        return relativePaths;
    }

    private static async Task<IReadOnlyList<string>> ExtractZipPayloadAsync(
        Stream zipStream,
        string stagingDir,
        CancellationToken cancellationToken)
    {
        var relativePaths = new List<string>();
        string normalizedStaging = EnsureTrailingSeparator(Path.GetFullPath(stagingDir));

        using var archive = new ZipArchive(zipStream, ZipArchiveMode.Read, leaveOpen: false);
        for (int i = 0; i < archive.Entries.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            ZipArchiveEntry entry = archive.Entries[i];
            if (string.IsNullOrEmpty(entry.Name))
            {
                continue;
            }

            string normalizedRelative = entry.FullName.Replace('/', Path.DirectorySeparatorChar).TrimStart(Path.DirectorySeparatorChar);
            string destinationPath = Path.GetFullPath(Path.Combine(stagingDir, normalizedRelative));

            // Zip Slip protection
            if (!destinationPath.StartsWith(normalizedStaging, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"Payload archive contains an invalid path entry: '{entry.FullName}'.");
            }

            string? parentDir = Path.GetDirectoryName(destinationPath);
            if (!string.IsNullOrWhiteSpace(parentDir))
            {
                Directory.CreateDirectory(parentDir);
            }

            await using Stream entryStream = await entry.OpenAsync(cancellationToken).ConfigureAwait(false);
            await using FileStream fileStream = File.Create(destinationPath);
            await entryStream.CopyToAsync(fileStream, cancellationToken).ConfigureAwait(false);

            if (!string.Equals(normalizedRelative, ManifestFileName, StringComparison.OrdinalIgnoreCase))
            {
                relativePaths.Add(normalizedRelative);
            }
        }

        if (relativePaths.Count == 0)
        {
            throw new InvalidDataException("Embedded payload archive contains no files.");
        }

        return relativePaths;
    }

    private static async Task VerifyStagedPayloadAsync(
        string stagingDir,
        string? sourcePayloadDirectory,
        IReadOnlyList<string> stagedRelativePaths,
        CancellationToken cancellationToken)
    {
        string manifestPath = Path.Combine(stagingDir, ManifestFileName);
        if (File.Exists(manifestPath))
        {
            var expectedHashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string[] lines = await File.ReadAllLinesAsync(manifestPath, cancellationToken).ConfigureAwait(false);
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].Trim();
                if (string.IsNullOrEmpty(line))
                {
                    continue;
                }

                int splitIndex = line.IndexOf(' ', StringComparison.Ordinal);
                if (splitIndex <= 0)
                {
                    throw new InvalidDataException($"Malformed SHA-256 manifest line: '{line}'.");
                }

                string expectedHash = line[..splitIndex].Trim().ToLowerInvariant();
                string relativePath = line[splitIndex..].Trim().Replace('/', Path.DirectorySeparatorChar);
                expectedHashes[relativePath] = expectedHash;
            }

            foreach (KeyValuePair<string, string> pair in expectedHashes)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string stagedFile = Path.Combine(stagingDir, pair.Key);
                if (!File.Exists(stagedFile))
                {
                    throw new FileNotFoundException($"Expected payload file '{pair.Key}' is missing after extraction.", stagedFile);
                }

                string actualHash = await ComputeSha256HexAsync(stagedFile, cancellationToken).ConfigureAwait(false);
                if (!string.Equals(actualHash, pair.Value, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException(
                        $"SHA-256 verification failed for '{pair.Key}' (expected {pair.Value}, got {actualHash}).");
                }
            }

            return;
        }

        // For dev --payload <dir> without manifest.sha256, verify staged files match source hashes byte-for-byte
        if (!string.IsNullOrWhiteSpace(sourcePayloadDirectory))
        {
            for (int i = 0; i < stagedRelativePaths.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string relativePath = stagedRelativePaths[i];
                string sourceFile = Path.Combine(sourcePayloadDirectory, relativePath);
                string stagedFile = Path.Combine(stagingDir, relativePath);
                string sourceHash = await ComputeSha256HexAsync(sourceFile, cancellationToken).ConfigureAwait(false);
                string stagedHash = await ComputeSha256HexAsync(stagedFile, cancellationToken).ConfigureAwait(false);
                if (!string.Equals(sourceHash, stagedHash, StringComparison.Ordinal))
                {
                    throw new InvalidDataException($"SHA-256 verification failed while staging '{relativePath}'.");
                }
            }
        }
    }

    private static async Task<string> ComputeSha256HexAsync(string filePath, CancellationToken cancellationToken)
    {
        await using FileStream stream = File.OpenRead(filePath);
        byte[] hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
        return Convert.ToHexStringLower(hash);
    }

    private static async Task StopRunningSandvisorProcessesAsync(
        string installDir,
        string? additionalInstallDir,
        CancellationToken cancellationToken)
    {
        int currentPid = Environment.ProcessId;
        string normalizedInstallDir = EnsureTrailingSeparator(Path.GetFullPath(installDir));

        await StopProcessesByNameAsync("Sandvisor.App", currentPid, filterInstallDir: null, cancellationToken)
            .ConfigureAwait(false);
        await StopProcessesByNameAsync("sandvisor-cli", currentPid, filterInstallDir: normalizedInstallDir, cancellationToken)
            .ConfigureAwait(false);

        if (!string.IsNullOrWhiteSpace(additionalInstallDir))
        {
            string normalizedAdditionalDir = EnsureTrailingSeparator(Path.GetFullPath(additionalInstallDir));
            if (!string.Equals(normalizedAdditionalDir, normalizedInstallDir, StringComparison.OrdinalIgnoreCase))
            {
                await StopProcessesByNameAsync(
                    "sandvisor-cli",
                    currentPid,
                    filterInstallDir: normalizedAdditionalDir,
                    cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private static async Task StopProcessesByNameAsync(
        string processName,
        int excludePid,
        string? filterInstallDir,
        CancellationToken cancellationToken)
    {
        Process[] processes = Process.GetProcessesByName(processName);
        var targets = new List<Process>();

        try
        {
            for (int i = 0; i < processes.Length; i++)
            {
                Process proc = processes[i];
                if (proc.Id == excludePid)
                {
                    proc.Dispose();
                    continue;
                }

                if (filterInstallDir is not null)
                {
                    string? modulePath = TryGetMainModulePath(proc);
                    if (modulePath is null || !modulePath.StartsWith(filterInstallDir, StringComparison.OrdinalIgnoreCase))
                    {
                        proc.Dispose();
                        continue;
                    }
                }

                targets.Add(proc);
            }

            // Ask GUI windows to close gracefully first
            for (int i = 0; i < targets.Count; i++)
            {
                try
                {
                    _ = targets[i].CloseMainWindow();
                }
                catch (InvalidOperationException)
                {
                    // Process already exited.
                }
            }

            if (targets.Count == 0)
            {
                return;
            }

            var stopwatch = Stopwatch.StartNew();
            while (stopwatch.Elapsed < TimeSpan.FromSeconds(3))
            {
                cancellationToken.ThrowIfCancellationRequested();
                bool anyAlive = false;
                for (int i = 0; i < targets.Count; i++)
                {
                    if (!IsProcessExited(targets[i]))
                    {
                        anyAlive = true;
                        break;
                    }
                }

                if (!anyAlive)
                {
                    return;
                }

                await Task.Delay(150, cancellationToken).ConfigureAwait(false);
            }

            // Force terminate remaining instances
            for (int i = 0; i < targets.Count; i++)
            {
                try
                {
                    if (!targets[i].HasExited)
                    {
                        // Never kill entireProcessTree: Sandvisor-Setup.exe launched via ShellExecuteEx("runas")
                        // may inherit Sandvisor.App.exe as its parent process, and all Sandvisor.App workers
                        // (--tray, --ui, --rail-worker) are already enumerated individually by name.
                        targets[i].Kill(entireProcessTree: false);
                        _ = targets[i].WaitForExit(3000);
                    }
                }
                catch (InvalidOperationException)
                {
                    // Already exited.
                }
                catch (Win32Exception)
                {
                    // Terminating or inaccessible.
                }
            }
        }
        finally
        {
            for (int i = 0; i < targets.Count; i++)
            {
                targets[i].Dispose();
            }
        }
    }

    private static void BackupExistingBinaries(
        string installDir,
        string rollbackDir,
        IReadOnlyList<string> stagedRelativePaths,
        List<string> backedUpRelativePaths)
    {
        string? currentExe = Environment.ProcessPath is not null ? Path.GetFullPath(Environment.ProcessPath) : null;
        var candidateRelativePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < stagedRelativePaths.Count; i++)
        {
            candidateRelativePaths.Add(stagedRelativePaths[i]);
        }

        candidateRelativePaths.Add(InstalledSetupFileName);

        foreach (string relativePath in candidateRelativePaths)
        {
            string existingFile = Path.Combine(installDir, relativePath);
            if (!File.Exists(existingFile))
            {
                continue;
            }

            string fullExisting = Path.GetFullPath(existingFile);
            if (currentExe is not null && string.Equals(fullExisting, currentExe, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string backupDestination = Path.Combine(rollbackDir, relativePath);
            string? backupParent = Path.GetDirectoryName(backupDestination);
            if (!string.IsNullOrWhiteSpace(backupParent))
            {
                Directory.CreateDirectory(backupParent);
            }

            File.Move(existingFile, backupDestination, overwrite: true);
            backedUpRelativePaths.Add(relativePath);
        }
    }

    private static void DeployStagedFiles(
        string stagingDir,
        string installDir,
        IReadOnlyList<string> stagedRelativePaths,
        List<string> deployedRelativePaths)
    {
        string? currentExe = Environment.ProcessPath is not null ? Path.GetFullPath(Environment.ProcessPath) : null;

        for (int i = 0; i < stagedRelativePaths.Count; i++)
        {
            string relativePath = stagedRelativePaths[i];
            string sourcePath = Path.Combine(stagingDir, relativePath);
            string destinationPath = Path.Combine(installDir, relativePath);

            if (currentExe is not null
                && string.Equals(Path.GetFullPath(destinationPath), currentExe, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string? parentDir = Path.GetDirectoryName(destinationPath);
            if (!string.IsNullOrWhiteSpace(parentDir))
            {
                Directory.CreateDirectory(parentDir);
            }

            File.Move(sourcePath, destinationPath, overwrite: true);
            deployedRelativePaths.Add(relativePath);
        }
    }

    private static bool CopySelfToInstallDirectory(string installDir)
    {
        string? currentExe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(currentExe) || !File.Exists(currentExe))
        {
            return false;
        }

        string destinationSetupExe = Path.Combine(installDir, InstalledSetupFileName);
        if (string.Equals(
            Path.GetFullPath(currentExe),
            Path.GetFullPath(destinationSetupExe),
            StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        File.Copy(currentExe, destinationSetupExe, overwrite: true);
        return true;
    }

    private static async Task<bool> RollbackAsync(
        string installDir,
        string rollbackDir,
        List<string> deployedRelativePaths,
        List<string> backedUpRelativePaths,
        bool serviceExistedBefore,
        bool serviceWasRunningBefore,
        string previousServiceExePath)
    {
        bool succeeded = true;

        try
        {
            await ServiceControlManager.StopServiceAsync(TimeSpan.FromSeconds(15)).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is Win32Exception or TimeoutException)
        {
            SetupDiagnosticLog.Warning("Rollback: failed to stop SandvisorService before restoring binaries.", ex);
            succeeded = false;
        }

        for (int i = 0; i < deployedRelativePaths.Count; i++)
        {
            string deployedPath = Path.Combine(installDir, deployedRelativePaths[i]);
            try
            {
                if (File.Exists(deployedPath))
                {
                    File.Delete(deployedPath);
                }
            }
            catch (IOException ex)
            {
                SetupDiagnosticLog.Warning($"Rollback: failed to remove deployed file '{deployedPath}'.", ex);
                succeeded = false;
            }
        }

        for (int i = 0; i < backedUpRelativePaths.Count; i++)
        {
            string relativePath = backedUpRelativePaths[i];
            string backupFile = Path.Combine(rollbackDir, relativePath);
            string originalPath = Path.Combine(installDir, relativePath);
            try
            {
                if (File.Exists(backupFile))
                {
                    string? originalParent = Path.GetDirectoryName(originalPath);
                    if (!string.IsNullOrWhiteSpace(originalParent))
                    {
                        Directory.CreateDirectory(originalParent);
                    }

                    File.Move(backupFile, originalPath, overwrite: true);
                }
            }
            catch (IOException ex)
            {
                SetupDiagnosticLog.Warning($"Rollback: failed to restore backup file '{originalPath}'.", ex);
                succeeded = false;
            }
        }

        if (serviceExistedBefore)
        {
            string serviceExe = File.Exists(previousServiceExePath)
                ? previousServiceExePath
                : Path.Combine(installDir, "Sandvisor.Service.exe");
            try
            {
                if (File.Exists(serviceExe))
                {
                    await ServiceControlManager.InstallOrUpdateServiceAsync(serviceExe).ConfigureAwait(false);
                }

                if (serviceWasRunningBefore)
                {
                    await ServiceControlManager.StartServiceAsync(TimeSpan.FromSeconds(15)).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is Win32Exception or TimeoutException or InvalidOperationException)
            {
                SetupDiagnosticLog.Warning($"Rollback: failed to restore SandvisorService using '{serviceExe}'.", ex);
                succeeded = false;
            }
        }

        return succeeded;
    }

    private static void RegisterUninstallEntry(string installDir)
    {
        string setupExe = Path.Combine(installDir, InstalledSetupFileName);
        int estimatedSizeKb = ComputeDirectorySizeKb(installDir);

        using RegistryKey key = Registry.LocalMachine.CreateSubKey(UninstallRegistryPath, writable: true);
        key.SetValue("DisplayName", ProductName, RegistryValueKind.String);
        key.SetValue("DisplayVersion", CurrentVersion, RegistryValueKind.String);
        key.SetValue("Publisher", PublisherName, RegistryValueKind.String);
        key.SetValue("InstallLocation", installDir, RegistryValueKind.String);
        key.SetValue("DisplayIcon", $"{setupExe},0", RegistryValueKind.String);
        key.SetValue("UninstallString", $"\"{setupExe}\" --uninstall", RegistryValueKind.String);
        key.SetValue("QuietUninstallString", $"\"{setupExe}\" --uninstall --silent", RegistryValueKind.String);
        key.SetValue("EstimatedSize", estimatedSizeKb, RegistryValueKind.DWord);
        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
    }

    private static void UnregisterUninstallEntry()
    {
        Registry.LocalMachine.DeleteSubKeyTree(UninstallRegistryPath, throwOnMissingSubKey: false);
    }

    private static void RegisterAppPaths(string installDir)
    {
        RegisterSingleAppPath("sandvisor-cli.exe", Path.Combine(installDir, "sandvisor-cli.exe"), installDir);
        RegisterSingleAppPath("Sandvisor.App.exe", Path.Combine(installDir, "Sandvisor.App.exe"), installDir);
    }

    private static void RegisterSingleAppPath(string executableName, string fullPath, string installDir)
    {
        using RegistryKey key = Registry.LocalMachine.CreateSubKey($@"{AppPathsBasePath}\{executableName}", writable: true);
        key.SetValue(string.Empty, fullPath, RegistryValueKind.String);
        key.SetValue("Path", installDir, RegistryValueKind.String);
    }

    private static void UnregisterAppPaths()
    {
        Registry.LocalMachine.DeleteSubKeyTree($@"{AppPathsBasePath}\sandvisor-cli.exe", throwOnMissingSubKey: false);
        Registry.LocalMachine.DeleteSubKeyTree($@"{AppPathsBasePath}\Sandvisor.App.exe", throwOnMissingSubKey: false);
    }

    private static void RegisterToastIdentity(string installDir)
    {
        string appExePath = Path.Combine(installDir, "Sandvisor.App.exe");
        string? iconPath = WindowsToastIdentity.ResolveToastIconPath(appExePath);
        WindowsToastIdentity.UnregisterLoadedUsers();
        WindowsToastIdentity.Register(appExePath, iconPath, Registry.LocalMachine);
    }

    private static void RegisterAutoStartRunEntry(string installDir, bool isExistingInstall)
    {
        string appExePath = Path.Combine(installDir, "Sandvisor.App.exe");
        string expectedValue = $"\"{appExePath}\" --tray";

        if (isExistingInstall)
        {
            using RegistryKey? existingKey = Registry.LocalMachine.OpenSubKey(AutoStartRunRegistryPath, writable: true);
            if (existingKey?.GetValue(ProductName) is not null)
            {
                existingKey.SetValue(ProductName, expectedValue, RegistryValueKind.String);
            }

            return;
        }

        using RegistryKey key = Registry.LocalMachine.CreateSubKey(AutoStartRunRegistryPath, writable: true);
        key.SetValue(ProductName, expectedValue, RegistryValueKind.String);
    }

    private static void UnregisterAutoStartRunEntry()
    {
        using RegistryKey? key = Registry.LocalMachine.OpenSubKey(AutoStartRunRegistryPath, writable: true);
        key?.DeleteValue(ProductName, throwOnMissingValue: false);
    }

    private static void UpdateMachinePath(string installDir, string? previousInstallDir)
    {
        using RegistryKey? key = Registry.LocalMachine.OpenSubKey(MachineEnvironmentRegistryPath, writable: true);
        if (key is null)
        {
            return;
        }

        string currentPath = key.GetValue("Path", string.Empty, RegistryValueOptions.DoNotExpandEnvironmentNames) as string
            ?? string.Empty;

        string normalizedTarget = installDir.Trim().TrimEnd('\\', '/');
        string? normalizedPrevious = string.IsNullOrWhiteSpace(previousInstallDir)
            ? null
            : previousInstallDir.Trim().TrimEnd('\\', '/');

        string[] segments = currentPath.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var updatedSegments = new List<string>(segments.Length + 1);
        bool targetPresent = false;
        bool changed = false;

        for (int i = 0; i < segments.Length; i++)
        {
            string trimmedSegment = segments[i].TrimEnd('\\', '/');
            if (normalizedPrevious is not null
                && !string.Equals(normalizedPrevious, normalizedTarget, StringComparison.OrdinalIgnoreCase)
                && string.Equals(trimmedSegment, normalizedPrevious, StringComparison.OrdinalIgnoreCase))
            {
                changed = true;
                continue;
            }

            if (string.Equals(trimmedSegment, normalizedTarget, StringComparison.OrdinalIgnoreCase))
            {
                targetPresent = true;
            }

            updatedSegments.Add(segments[i]);
        }

        if (!targetPresent)
        {
            updatedSegments.Add(normalizedTarget);
            changed = true;
        }

        if (!changed)
        {
            return;
        }

        key.SetValue("Path", string.Join(';', updatedSegments), RegistryValueKind.ExpandString);
        BroadcastEnvironmentChange();
    }

    private static void RemoveFromMachinePath(string installDir)
    {
        using RegistryKey? key = Registry.LocalMachine.OpenSubKey(MachineEnvironmentRegistryPath, writable: true);
        if (key is null)
        {
            return;
        }

        string currentPath = key.GetValue("Path", string.Empty, RegistryValueOptions.DoNotExpandEnvironmentNames) as string
            ?? string.Empty;

        string normalizedTarget = installDir.Trim().TrimEnd('\\', '/');
        string[] segments = currentPath.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var kept = new List<string>(segments.Length);
        bool removed = false;

        for (int i = 0; i < segments.Length; i++)
        {
            if (string.Equals(segments[i].TrimEnd('\\', '/'), normalizedTarget, StringComparison.OrdinalIgnoreCase))
            {
                removed = true;
                continue;
            }

            kept.Add(segments[i]);
        }

        if (!removed)
        {
            return;
        }

        key.SetValue("Path", string.Join(';', kept), RegistryValueKind.ExpandString);
        BroadcastEnvironmentChange();
    }

    private static void BroadcastEnvironmentChange()
    {
        _ = User32.SendMessageTimeoutW(
            User32.HWND_BROADCAST,
            User32.WM_SETTINGCHANGE,
            0,
            "Environment",
            User32.SMTO_ABORTIFHUNG,
            3000,
            out _);
    }

    private static async Task RunContextMenuCommandAsync(
        string installDir,
        bool install,
        CancellationToken cancellationToken)
    {
        string cliExe = Path.Combine(installDir, "sandvisor-cli.exe");
        if (!File.Exists(cliExe))
        {
            return;
        }

        string formattedArguments = install ? "install-menu" : "uninstall-menu";
        TimeSpan timeout = TimeSpan.FromSeconds(35);

        // Launch strictly de-elevated under the interactive desktop shell token so per-user
        // sparse package registration and HKCU cleanup target the active desktop user and never
        // execute elevated as an OTS admin.
        if (TryLaunchDeElevatedProcess(
                cliExe,
                formattedArguments,
                installDir,
                hideWindow: true,
                out ProcessWaitHandle? deElevatedProcess,
                out string? failureReason))
        {
            using (deElevatedProcess)
            {
                if (deElevatedProcess is not null)
                {
                    await WaitForProcessHandleAsync(deElevatedProcess, timeout, cancellationToken)
                        .ConfigureAwait(false);
                }
            }

            return;
        }

        SetupDiagnosticLog.Warning(
            $"Skipping context menu {(install ? "registration" : "removal")} via '{cliExe}' because de-elevation via the interactive desktop shell token failed ({failureReason}). Refusing to run elevated.");
    }

    private static async Task WaitForProcessHandleAsync(
        WaitHandle waitHandle,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        RegisteredWaitHandle? registration = null;
        CancellationTokenRegistration cancellationRegistration = default;

        try
        {
            registration = ThreadPool.RegisterWaitForSingleObject(
                waitHandle,
                static (state, timedOut) =>
                {
                    var completionSource = (TaskCompletionSource<bool>)state!;
                    completionSource.TrySetResult(!timedOut);
                },
                tcs,
                timeout,
                executeOnlyOnce: true);

            cancellationRegistration = cancellationToken.Register(
                static state => ((TaskCompletionSource<bool>)state!).TrySetCanceled(),
                tcs);

            _ = await tcs.Task.ConfigureAwait(false);
        }
        finally
        {
            await cancellationRegistration.DisposeAsync().ConfigureAwait(false);
            registration?.Unregister(waitObject: null);
        }
    }

    private static string? ResolveDifferentInstallLocation(string? existingLocation, string newInstallDir)
    {
        if (string.IsNullOrWhiteSpace(existingLocation))
        {
            return null;
        }

        try
        {
            string normalizedExisting = Path.GetFullPath(existingLocation.Trim().Trim('"')).TrimEnd('\\', '/');
            if (string.Equals(normalizedExisting, newInstallDir, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            return normalizedExisting;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }
    }

    private static void ReleaseShellExtensionLocks(string installDir, string? previousInstallDir)
    {
        ShellExtensionLockReleaser.ReleaseDllHostLocksBestEffort(
            Path.Combine(installDir, ModernContextMenuRegistrar.ShellExtDllFileName));

        if (!string.IsNullOrWhiteSpace(previousInstallDir)
            && !string.Equals(previousInstallDir, installDir, StringComparison.OrdinalIgnoreCase))
        {
            ShellExtensionLockReleaser.ReleaseDllHostLocksBestEffort(
                Path.Combine(previousInstallDir, ModernContextMenuRegistrar.ShellExtDllFileName));
        }
    }

    private static async Task DeleteDirectoryWithRetryAsync(
        string path,
        bool allowRebootFallback,
        CancellationToken cancellationToken)
    {
        if (!Directory.Exists(path) || DirectoryAclHelper.IsDirectoryReparsePoint(path))
        {
            return;
        }

        var safeEnumOptions = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            AttributesToSkip = FileAttributes.ReparsePoint,
            IgnoreInaccessible = true,
        };

        for (int attempt = 0; attempt < 6; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                ClearReadOnlyAttributes(path);
                Directory.Delete(path, recursive: true);
                return;
            }
            catch (IOException) when (attempt < 5)
            {
                await Task.Delay(400, cancellationToken).ConfigureAwait(false);
            }
            catch (UnauthorizedAccessException) when (attempt < 5)
            {
                await Task.Delay(400, cancellationToken).ConfigureAwait(false);
            }
        }

        if (!allowRebootFallback)
        {
            Directory.Delete(path, recursive: true);
            return;
        }

        // Best-effort per-file cleanup (strictly skipping reparse points/junctions) + schedule stubborn locked entries for reboot
        foreach (string file in Directory.EnumerateFiles(path, "*", safeEnumOptions))
        {
            try
            {
                if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)
                {
                    continue;
                }

                File.SetAttributes(file, FileAttributes.Normal);
                File.Delete(file);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _ = Kernel32.MoveFileExW(file, null, Kernel32.MOVEFILE_DELAY_UNTIL_REBOOT);
            }
        }

        DeleteOrScheduleSubdirectoriesForReboot(path);

        try
        {
            Directory.Delete(path, recursive: false);
        }
        catch (DirectoryNotFoundException)
        {
            // Already removed.
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _ = Kernel32.MoveFileExW(path, null, Kernel32.MOVEFILE_DELAY_UNTIL_REBOOT);
        }
    }

    private static void ClearReadOnlyAttributes(string directory)
    {
        var safeEnumOptions = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            AttributesToSkip = FileAttributes.ReparsePoint,
            IgnoreInaccessible = true,
        };

        foreach (string file in Directory.EnumerateFiles(directory, "*", safeEnumOptions))
        {
            try
            {
                FileAttributes attrs = File.GetAttributes(file);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    continue;
                }

                if ((attrs & FileAttributes.ReadOnly) != 0)
                {
                    File.SetAttributes(file, attrs & ~FileAttributes.ReadOnly);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Ignore transient file access issues during cleanup.
            }
        }
    }

    private static int ComputeDirectorySizeKb(string directory)
    {
        long totalBytes = 0;
        foreach (string file in Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories))
        {
            string relativePath = Path.GetRelativePath(directory, file);
            if (relativePath.StartsWith(".staging-", StringComparison.OrdinalIgnoreCase)
                || relativePath.StartsWith(".rollback-", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            try
            {
                totalBytes += new FileInfo(file).Length;
            }
            catch (IOException)
            {
                // Ignore transient file stats error.
            }
        }

        long kb = (totalBytes + 1023) / 1024;
        return (int)Math.Clamp(kb, 1, int.MaxValue);
    }

    private static async Task CopyFileAsync(string source, string destination, CancellationToken cancellationToken)
    {
        await using FileStream input = File.OpenRead(source);
        await using FileStream output = File.Create(destination);
        await input.CopyToAsync(output, cancellationToken).ConfigureAwait(false);
    }

    private static string? TryGetMainModulePath(Process process)
    {
        try
        {
            return process.MainModule?.FileName;
        }
        catch (Win32Exception)
        {
            return null;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private static bool IsProcessExited(Process process)
    {
        try
        {
            return process.HasExited;
        }
        catch (InvalidOperationException)
        {
            return true;
        }
        catch (Win32Exception)
        {
            return true;
        }
    }

    private static string EnsureTrailingSeparator(string path)
    {
        return path.EndsWith(Path.DirectorySeparatorChar)
            ? path
            : $"{path}{Path.DirectorySeparatorChar}";
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path) && !DirectoryAclHelper.IsDirectoryReparsePoint(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Schedule locked rollback remnants (e.g., self-mapped DLL during in-place Repair) for reboot cleanup,
            // strictly refusing to traverse NTFS junctions or symbolic links.
            var safeEnumOptions = new EnumerationOptions
            {
                RecurseSubdirectories = true,
                AttributesToSkip = FileAttributes.ReparsePoint,
                IgnoreInaccessible = true,
            };

            try
            {
                foreach (string file in Directory.EnumerateFiles(path, "*", safeEnumOptions))
                {
                    try
                    {
                        if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)
                        {
                            continue;
                        }

                        File.SetAttributes(file, FileAttributes.Normal);
                        File.Delete(file);
                    }
                    catch (Exception fileEx) when (fileEx is IOException or UnauthorizedAccessException)
                    {
                        if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) == 0)
                        {
                            _ = Kernel32.MoveFileExW(file, null, Kernel32.MOVEFILE_DELAY_UNTIL_REBOOT);
                        }
                    }
                }

                DeleteOrScheduleSubdirectoriesForReboot(path);

                try
                {
                    Directory.Delete(path, recursive: false);
                }
                catch (DirectoryNotFoundException)
                {
                    // Already removed.
                }
                catch (Exception dirEx) when (dirEx is IOException or UnauthorizedAccessException)
                {
                    if (!DirectoryAclHelper.IsDirectoryReparsePoint(path))
                    {
                        _ = Kernel32.MoveFileExW(path, null, Kernel32.MOVEFILE_DELAY_UNTIL_REBOOT);
                    }
                }
            }
            catch (Exception cleanupEx) when (cleanupEx is IOException or UnauthorizedAccessException)
            {
                // Best-effort cleanup.
            }
        }
    }

    private static void DeleteOrScheduleSubdirectoriesForReboot(string rootPath)
    {
        if (DirectoryAclHelper.IsDirectoryReparsePoint(rootPath))
        {
            return;
        }

        var safeEnumOptions = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            AttributesToSkip = FileAttributes.ReparsePoint,
            IgnoreInaccessible = true,
        };

        var subdirectories = new List<string>(Directory.EnumerateDirectories(rootPath, "*", safeEnumOptions));
        subdirectories.Sort(static (left, right) => right.Length.CompareTo(left.Length));

        for (int i = 0; i < subdirectories.Count; i++)
        {
            string dir = subdirectories[i];
            try
            {
                if (DirectoryAclHelper.IsDirectoryReparsePoint(dir))
                {
                    continue;
                }

                Directory.Delete(dir, recursive: false);
            }
            catch (DirectoryNotFoundException)
            {
                // Already removed.
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (!DirectoryAclHelper.IsDirectoryReparsePoint(dir))
                {
                    _ = Kernel32.MoveFileExW(dir, null, Kernel32.MOVEFILE_DELAY_UNTIL_REBOOT);
                }
            }
        }
    }

    private static IReadOnlyList<string> HardenEffectiveDataRoots(bool isUpgrade)
    {
        string normalizedDefault = Path.TrimEndingDirectorySeparator(Path.GetFullPath(DefaultDataRoot));
        string? quarantinedDefaultRoot = DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
            normalizedDefault,
            quarantineUntrustedExisting: true,
            takeOwnershipIfExistingRealDirectory: isUpgrade);
        if (!string.IsNullOrEmpty(quarantinedDefaultRoot))
        {
            SetupDiagnosticLog.Warning(
                $"Quarantined untrusted pre-existing data root to '{quarantinedDefaultRoot}' during install.");
        }

        IReadOnlyList<string> effectiveDataRoots = ResolveEffectiveDataRoots();
        for (int i = 0; i < effectiveDataRoots.Count; i++)
        {
            string dataRoot = effectiveDataRoots[i];
            if (string.Equals(
                Path.TrimEndingDirectorySeparator(dataRoot),
                normalizedDefault,
                StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string? quarantinedCustomRoot = DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
                dataRoot,
                quarantineUntrustedExisting: true,
                takeOwnershipIfExistingRealDirectory: isUpgrade);
            if (!string.IsNullOrEmpty(quarantinedCustomRoot))
            {
                SetupDiagnosticLog.Warning(
                    $"Quarantined untrusted pre-existing custom data root to '{quarantinedCustomRoot}' during install.");
            }
        }

        return effectiveDataRoots;
    }

    private static void WriteInstallOwnerSidToDataRoots(IReadOnlyList<string> dataRoots)
    {
        string? ownerSid = TryGetInteractiveDesktopUserSid();
        if (!IsStandardUserSid(ownerSid))
        {
            SetupDiagnosticLog.Warning(
                "Skipping install-owner.sid creation because no non-system interactive desktop user SID could be determined.");
            return;
        }

        for (int i = 0; i < dataRoots.Count; i++)
        {
            _ = TryWriteInstallOwnerSid(dataRoots[i], ownerSid);
        }
    }

    internal static async Task PersistContextMenuOptOutToDataRootsAsync(
        IReadOnlyList<string> dataRoots,
        CancellationToken cancellationToken)
    {
        if (dataRoots.Count == 0)
        {
            return;
        }

        bool updatedAnyExistingState = false;
        for (int i = 0; i < dataRoots.Count; i++)
        {
            string dataRoot = dataRoots[i];
            if (string.IsNullOrWhiteSpace(dataRoot) || DirectoryAclHelper.IsDirectoryReparsePoint(dataRoot))
            {
                continue;
            }

            string stateFilePath = Path.Combine(dataRoot, SandvisorConfigStore.StateFileName);
            if (!File.Exists(stateFilePath))
            {
                continue;
            }

            if ((File.GetAttributes(stateFilePath) & FileAttributes.ReparsePoint) != 0)
            {
                SetupDiagnosticLog.Warning(
                    $"Skipping context menu opt-out persistence for '{stateFilePath}' because it is a reparse point.");
                continue;
            }

            await PersistModernContextMenuDisabledAsync(dataRoot, cancellationToken).ConfigureAwait(false);
            updatedAnyExistingState = true;
        }

        if (!updatedAnyExistingState)
        {
            string primaryRoot = dataRoots[0];
            if (!string.IsNullOrWhiteSpace(primaryRoot) && !DirectoryAclHelper.IsDirectoryReparsePoint(primaryRoot))
            {
                await PersistModernContextMenuDisabledAsync(primaryRoot, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private static async Task PersistModernContextMenuDisabledAsync(
        string dataRoot,
        CancellationToken cancellationToken)
    {
        try
        {
            using var configStore = new SandvisorConfigStore(dataRoot);
            SandvisorStateDocument state = await configStore.GetStateAsync(cancellationToken)
                .ConfigureAwait(false);
            if (state.Settings.ModernContextMenuInstalled || !File.Exists(configStore.StateFilePath))
            {
                SandvisorStateDocument updated = state with
                {
                    Settings = state.Settings with { ModernContextMenuInstalled = false },
                };
                await configStore.SaveStateAsync(updated, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            SetupDiagnosticLog.Warning(
                $"Failed to persist Explorer context menu opt-out setting in '{dataRoot}'.",
                ex);
        }
    }

    private static string? ExtractDataRootFromServiceBinaryPath(string? serviceBinaryPathName)
    {
        string serviceArgs = ServiceControlManager.ExtractServiceArguments(serviceBinaryPathName);
        if (string.IsNullOrWhiteSpace(serviceArgs))
        {
            return null;
        }

        List<string> tokens = TokenizeCommandLineArguments(serviceArgs);
        string? discovered = null;
        for (int i = 0; i < tokens.Count; i++)
        {
            string token = tokens[i];
            if (string.Equals(token, "--data-root", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 < tokens.Count && !string.IsNullOrWhiteSpace(tokens[i + 1]))
                {
                    discovered = tokens[++i].Trim().Trim('"');
                }

                continue;
            }

            if (token.StartsWith("--data-root=", StringComparison.OrdinalIgnoreCase))
            {
                string value = token["--data-root=".Length..].Trim().Trim('"');
                if (!string.IsNullOrWhiteSpace(value))
                {
                    discovered = value;
                }
            }
        }

        return discovered;
    }

    private static List<string> TokenizeCommandLineArguments(string arguments)
    {
        var tokens = new List<string>();
        if (string.IsNullOrWhiteSpace(arguments))
        {
            return tokens;
        }

        var current = new StringBuilder();
        int i = 0;
        while (i < arguments.Length)
        {
            while (i < arguments.Length && char.IsWhiteSpace(arguments[i]))
            {
                i++;
            }

            if (i >= arguments.Length)
            {
                break;
            }

            current.Clear();
            bool inQuotes = false;
            while (i < arguments.Length)
            {
                char ch = arguments[i];
                if (!inQuotes && char.IsWhiteSpace(ch))
                {
                    break;
                }

                if (ch == '\\')
                {
                    int backslashCount = 0;
                    while (i < arguments.Length && arguments[i] == '\\')
                    {
                        backslashCount++;
                        i++;
                    }

                    if (i < arguments.Length && arguments[i] == '"')
                    {
                        current.Append('\\', backslashCount / 2);
                        if ((backslashCount & 1) == 1)
                        {
                            current.Append('"');
                        }
                        else
                        {
                            inQuotes = !inQuotes;
                        }

                        i++;
                    }
                    else
                    {
                        current.Append('\\', backslashCount);
                    }

                    continue;
                }

                if (ch == '"')
                {
                    if (inQuotes && i + 1 < arguments.Length && arguments[i + 1] == '"')
                    {
                        current.Append('"');
                        i += 2;
                    }
                    else
                    {
                        inQuotes = !inQuotes;
                        i++;
                    }

                    continue;
                }

                current.Append(ch);
                i++;
            }

            tokens.Add(current.ToString());
        }

        return tokens;
    }

    private static string? TryReadDataRootPathFromStateFile(string dataRoot)
    {
        if (string.IsNullOrWhiteSpace(dataRoot)
            || !Directory.Exists(dataRoot)
            || DirectoryAclHelper.IsDirectoryReparsePoint(dataRoot))
        {
            return null;
        }

        string stateFilePath = Path.Combine(dataRoot, SandvisorConfigStore.StateFileName);
        if (!File.Exists(stateFilePath))
        {
            return null;
        }

        try
        {
            if ((File.GetAttributes(stateFilePath) & FileAttributes.ReparsePoint) != 0)
            {
                SetupDiagnosticLog.Warning(
                    $"Skipping state file '{stateFilePath}' during data root discovery because it is a reparse point.");
                return null;
            }

            using var stream = new FileStream(
                stateFilePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            using JsonDocument document = JsonDocument.Parse(stream);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            if (!TryGetPropertyIgnoreCase(document.RootElement, "settings", out JsonElement settingsElement)
                || settingsElement.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            if (!TryGetPropertyIgnoreCase(settingsElement, "dataRootPath", out JsonElement dataRootElement)
                || dataRootElement.ValueKind != JsonValueKind.String)
            {
                return null;
            }

            return dataRootElement.GetString();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            SetupDiagnosticLog.Warning(
                $"Unable to inspect '{stateFilePath}' while resolving effective data roots.",
                ex);
            return null;
        }
    }

    private static bool TryGetPropertyIgnoreCase(
        JsonElement obj,
        string propertyName,
        out JsonElement value)
    {
        if (obj.TryGetProperty(propertyName, out value))
        {
            return true;
        }

        foreach (JsonProperty property in obj.EnumerateObject())
        {
            if (string.Equals(property.Name, propertyName, StringComparison.OrdinalIgnoreCase))
            {
                value = property.Value;
                return true;
            }
        }

        value = default;
        return false;
    }

    private static bool TryNormalizeCandidateDataRoot(string? rawPath, out string normalizedPath)
    {
        normalizedPath = string.Empty;
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return false;
        }

        string fullPath;
        try
        {
            fullPath = PipeSecurityHelper.ValidateCallerHostPathSyntax(rawPath.Trim().Trim('"'));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        string? root = Path.GetPathRoot(fullPath);
        string candidate = Path.TrimEndingDirectorySeparator(fullPath);
        if (string.IsNullOrWhiteSpace(root)
            || string.Equals(candidate, Path.TrimEndingDirectorySeparator(root), StringComparison.OrdinalIgnoreCase)
            || !Directory.Exists(root)
            || IsProtectedSystemDirectory(candidate))
        {
            return false;
        }

        normalizedPath = candidate;
        return true;
    }

    private static bool IsProtectedSystemDirectory(string normalizedPath)
    {
        Environment.SpecialFolder[] protectedFolders =
        [
            Environment.SpecialFolder.Windows,
            Environment.SpecialFolder.System,
            Environment.SpecialFolder.SystemX86,
            Environment.SpecialFolder.ProgramFiles,
            Environment.SpecialFolder.ProgramFilesX86,
            Environment.SpecialFolder.CommonApplicationData,
            Environment.SpecialFolder.UserProfile,
        ];

        for (int i = 0; i < protectedFolders.Length; i++)
        {
            string rawFolder = Environment.GetFolderPath(protectedFolders[i]);
            if (string.IsNullOrWhiteSpace(rawFolder))
            {
                continue;
            }

            string folder = Path.TrimEndingDirectorySeparator(Path.GetFullPath(rawFolder));
            if (string.Equals(normalizedPath, folder, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (protectedFolders[i] is Environment.SpecialFolder.System or Environment.SpecialFolder.SystemX86
                && normalizedPath.StartsWith(EnsureTrailingSeparator(folder), StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (protectedFolders[i] == Environment.SpecialFolder.UserProfile)
            {
                string? usersRoot = Path.GetDirectoryName(folder);
                if (!string.IsNullOrWhiteSpace(usersRoot)
                    && string.Equals(
                        normalizedPath,
                        Path.TrimEndingDirectorySeparator(usersRoot),
                        StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static unsafe string? TryExtractUserSidFromToken(SafeKernelHandle tokenHandle)
    {
        if (tokenHandle.IsInvalid)
        {
            return null;
        }

        int sizeResult = Advapi32.GetTokenInformation(
            tokenHandle,
            Advapi32.TokenUser,
            tokenInformation: null,
            tokenInformationLength: 0,
            out uint requiredLength);

        if (sizeResult == 0)
        {
            int sizeError = Marshal.GetLastPInvokeError();
            if (sizeError != Advapi32.ERROR_INSUFFICIENT_BUFFER || requiredLength == 0)
            {
                return null;
            }
        }

        if (requiredLength < (uint)sizeof(Advapi32.TOKEN_USER))
        {
            return null;
        }

        byte[] buffer = new byte[requiredLength];
        fixed (byte* bufferPtr = buffer)
        {
            if (Advapi32.GetTokenInformation(
                    tokenHandle,
                    Advapi32.TokenUser,
                    bufferPtr,
                    requiredLength,
                    out uint returnedLength) == 0
                || returnedLength < (uint)sizeof(Advapi32.TOKEN_USER))
            {
                return null;
            }

            Advapi32.TOKEN_USER* tokenUser = (Advapi32.TOKEN_USER*)bufferPtr;
            nint sidPointer = tokenUser->User.Sid;
            if (sidPointer == nint.Zero)
            {
                return null;
            }

            if (Advapi32.ConvertSidToStringSidW(sidPointer, out nint stringSidPtr) == 0
                || stringSidPtr == nint.Zero)
            {
                return null;
            }

            try
            {
                return Marshal.PtrToStringUni(stringSidPtr);
            }
            finally
            {
                _ = Kernel32.LocalFree(stringSidPtr);
            }
        }
    }

    private static bool IsStandardUserSid(string? sid)
    {
        if (string.IsNullOrWhiteSpace(sid))
        {
            return false;
        }

        try
        {
            var identifier = new SecurityIdentifier(sid.Trim());
            return !identifier.IsWellKnown(WellKnownSidType.LocalSystemSid)
                && !identifier.IsWellKnown(WellKnownSidType.LocalServiceSid)
                && !identifier.IsWellKnown(WellKnownSidType.NetworkServiceSid)
                && !identifier.IsWellKnown(WellKnownSidType.AnonymousSid);
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static void TryDeleteFileBestEffort(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best-effort temp file cleanup.
        }
    }

    private static unsafe void TryEnableCurrentProcessPrivilege(string privilegeName)
    {
        if (Advapi32.OpenProcessToken(
                Kernel32.GetCurrentProcess(),
                Advapi32.TOKEN_ADJUST_PRIVILEGES | Advapi32.TOKEN_QUERY,
                out nint rawCurrentToken) == 0)
        {
            return;
        }

        using var currentToken = new SafeKernelHandle(rawCurrentToken, ownsHandle: true);

        if (Advapi32.LookupPrivilegeValueW(null, privilegeName, out Advapi32.LUID luid) == 0)
        {
            return;
        }

        var privileges = new Advapi32.TOKEN_PRIVILEGES
        {
            PrivilegeCount = 1,
            Privilege = new Advapi32.LUID_AND_ATTRIBUTES
            {
                Luid = luid,
                Attributes = Advapi32.SE_PRIVILEGE_ENABLED,
            },
        };

        _ = Advapi32.AdjustTokenPrivileges(
            currentToken.DangerousGetHandle(),
            disableAllPrivileges: 0,
            &privileges,
            bufferLength: 0,
            previousState: null,
            returnLength: null);
    }

    private static void Report(
        IProgress<SetupProgress>? progress,
        int percent,
        SetupStep step,
        bool logStep = true)
    {
        if (logStep)
        {
            SetupDiagnosticLog.Info(string.Create(CultureInfo.InvariantCulture, $"Step [{percent}%]: {step}"));
        }

        progress?.Report(new SetupProgress(percent, step));
    }
}
