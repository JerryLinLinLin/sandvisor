using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Diagnostics;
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
    bool CreateDesktopShortcut = true,
    bool EnableAutoStart = true,
    bool IsUpdate = false,
    bool PersistMachineWideContextMenuOptOut = false,
    bool SfxStaged = false);

internal sealed record UninstallRequest(
    string InstallDirectory,
    bool PurgeData,
    bool KeepData = false,
    bool AutoCleanEmptyDataRoot = false);

internal sealed record UninstallResult(bool UsedRebootFallback);

internal sealed class InstallerRollbackException : Exception
{
    public InstallerRollbackException(string message, Exception innerException, bool rollbackSucceeded)
        : base(message, innerException)
    {
        RollbackSucceeded = rollbackSucceeded;
    }

    public bool RollbackSucceeded { get; }
}

internal sealed partial class InstallerEngine
{
    private sealed class ProcessWaitHandle : WaitHandle
    {
        public ProcessWaitHandle(nint existingProcessHandle)
        {
            SafeWaitHandle = new SafeWaitHandle(existingProcessHandle, ownsHandle: true);
        }
    }

    public const string ProductName = "Sandvisor";
    public const string PublisherName = "JerryLinLinLin";
    public const string ProjectUrl = "https://github.com/JerryLinLinLin/sandvisor";
    public const string HelpUrl = "https://github.com/JerryLinLinLin/sandvisor/issues";
    public const int ExitCodeRebootRequired = 3010;
    public static string CurrentVersion { get; } = ResolveCurrentVersion();
    public const string DefaultInstallDirectory = @"C:\Program Files\Sandvisor";
    public const string DefaultDataRoot = SandvisorConstants.DefaultDataRoot;
    public const string EmbeddedManifestResourceName = "Sandvisor.Setup.manifest.sha256";
    public const string InstalledSetupFileName = "Sandvisor-Setup.exe";
    public const string CliExecutableFileName = "sandvisor.exe";

    private const string SfxStagingDirectoryPrefix = "Sandvisor-Sfx-";

    private const string LegacyCliFileName = "sandvisor-cli.exe";
    private const string CliProcessName = "sandvisor";
    private const string LegacyCliProcessName = "sandvisor-cli";

    private const string ManifestFileName = "manifest.sha256";
    private const string UninstallRegistryPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Sandvisor";
    private const string AppPathsBasePath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";
    private const string ProfileListRegistryPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    private const string MachineEnvironmentRegistryPath = @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
    private const string TempUninstallPrefix = "Sandvisor-Uninstall";
    private const string TempUninstallDirectoryPrefix = $"{TempUninstallPrefix}-";

    private static readonly HashSet<string> s_allowedCleanDataRootDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        SandvisorConfigStore.BaseImagesDirectoryName,
        SandvisorConfigStore.TemplatesDirectoryName,
        SandvisorConfigStore.SandboxesDirectoryName,
        SandvisorConfigStore.SnapshotsDirectoryName,
        SandvisorConfigStore.EphemeralDirectoryName,
        SandvisorConfigStore.CacheDirectoryName,
        SandvisorConfigStore.ActivityDirectoryName,
        "logs",
    };

    private static readonly HashSet<string> s_allowedCleanDataRootFiles = new(StringComparer.OrdinalIgnoreCase)
    {
        SandvisorConfigStore.StateFileName,
        SandvisorConstants.InstallOwnerSidFileName,
        SandvisorConstants.ServiceVersionFileName,
        HostPrerequisiteEvaluator.RebootPendingMarkerFileName,
    };

    private static readonly TimeSpan s_serviceStopTimeout = ServiceControlManager.ServiceStopTimeout;

    // Obsolete install-root files from older releases:
    // - <= v1.5.0 deployed Sandvisor.ShellExt.{dll,msix} directly in the install root.
    // - <= v1.7.x deployed the legacy sandvisor-cli.exe compatibility alias alongside sandvisor.exe.
    // Moving them into the rollback backup during upgrade ensures clean removal on success and
    // atomic restoration on rollback.
    private static readonly string[] s_obsoleteRootRelativePaths =
    [
        ModernContextMenuRegistrar.ShellExtDllFileName,
        ModernContextMenuRegistrar.MsixFileName,
        LegacyCliFileName,
    ];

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

    public static bool HasEmbeddedManifest()
    {
        return typeof(InstallerEngine).Assembly.GetManifestResourceInfo(EmbeddedManifestResourceName) is not null;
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

    public static bool ResetWorkingDirectoryIfInside(string targetDirectory, string? fallbackDirectory = null)
    {
        if (string.IsNullOrWhiteSpace(targetDirectory))
        {
            return false;
        }

        try
        {
            string normalizedTarget = Path.TrimEndingDirectorySeparator(Path.GetFullPath(targetDirectory.Trim().Trim('"')));
            string normalizedCurrent = Path.TrimEndingDirectorySeparator(Path.GetFullPath(Environment.CurrentDirectory));

            bool isInside = string.Equals(normalizedCurrent, normalizedTarget, StringComparison.OrdinalIgnoreCase)
                || normalizedCurrent.StartsWith(EnsureTrailingSeparator(normalizedTarget), StringComparison.OrdinalIgnoreCase);

            if (!isInside)
            {
                return false;
            }

            string candidateFallback = !string.IsNullOrWhiteSpace(fallbackDirectory)
                ? Path.GetFullPath(fallbackDirectory)
                : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp");

            if (!Directory.Exists(candidateFallback))
            {
                candidateFallback = Path.GetTempPath();
            }

            if (Directory.Exists(candidateFallback))
            {
                Environment.CurrentDirectory = candidateFallback;
                return true;
            }
        }
        catch (Exception ex) when (ex is ArgumentException
            or NotSupportedException
            or PathTooLongException
            or IOException
            or UnauthorizedAccessException)
        {
            // Best-effort CWD reset so uninstall does not self-lock the install folder.
        }

        return false;
    }

    public static int RunSynchronousTempUninstallWorker(
        string installDir,
        bool purgeData,
        bool keepData,
        bool autoConfirm,
        string? language,
        string? theme)
    {
        string currentExe = Environment.ProcessPath
            ?? throw new InvalidOperationException("Unable to determine current executable path for uninstall handoff.");

        return ExecuteSynchronousSelfUninstallHandoff(
            installDir: installDir,
            currentExePath: currentExe,
            baseTempDirectory: null,
            purgeData: purgeData,
            keepData: keepData,
            autoConfirm: autoConfirm,
            language: language,
            theme: theme,
            workerRunner: static (workerExe, workingDirectory, workerArgs) =>
            {
                var startInfo = new ProcessStartInfo
                {
                    FileName = workerExe,
                    WorkingDirectory = workingDirectory,
                    UseShellExecute = false,
                };

                for (int i = 0; i < workerArgs.Length; i++)
                {
                    startInfo.ArgumentList.Add(workerArgs[i]);
                }

                using Process child = Process.Start(startInfo)
                    ?? throw new InvalidOperationException("Failed to launch temporary uninstall worker process.");
                child.WaitForExit();
                return child.ExitCode;
            },
            cleanupScheduler: ScheduleSelfTempCleanup);
    }

    internal static int ExecuteSynchronousSelfUninstallHandoff(
        string installDir,
        string currentExePath,
        string? baseTempDirectory,
        bool purgeData,
        bool keepData,
        bool autoConfirm,
        string? language,
        string? theme,
        Func<string, string, string[], int> workerRunner,
        Action<string[]>? cleanupScheduler = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(installDir);
        ArgumentException.ThrowIfNullOrWhiteSpace(currentExePath);
        ArgumentNullException.ThrowIfNull(workerRunner);

        string normalizedInstallDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(installDir.Trim().Trim('"')));
        string originalExePath = Path.GetFullPath(currentExePath);

        ResetWorkingDirectoryIfInside(normalizedInstallDir, baseTempDirectory);

        string tempDir = DirectoryAclHelper.CreateSecureAdminTempDirectory(TempUninstallPrefix, baseTempDirectory);
        var cleanupDirs = new List<string>(2) { tempDir };
        string? movedOriginPath = null;

        try
        {
            string workerExePath = Path.Combine(tempDir, "worker.exe");
            File.Copy(originalExePath, workerExePath, overwrite: true);

            string? originRoot = Path.GetPathRoot(originalExePath);
            string? tempRoot = Path.GetPathRoot(tempDir);
            bool sameVolume = !string.IsNullOrWhiteSpace(originRoot)
                && string.Equals(originRoot, tempRoot, StringComparison.OrdinalIgnoreCase);

            if (sameVolume)
            {
                movedOriginPath = Path.Combine(tempDir, "origin.exe");
            }
            else
            {
                string siblingDir = CreateCrossVolumeTempUninstallDirectory(normalizedInstallDir);
                cleanupDirs.Add(siblingDir);
                movedOriginPath = Path.Combine(siblingDir, "origin.exe");
            }

            File.Move(originalExePath, movedOriginPath, overwrite: true);

            var workerArgs = new List<string>(10)
            {
                "--uninstall-worker",
                normalizedInstallDir,
                "--silent",
                "--parent-waits",
            };

            if (purgeData)
            {
                workerArgs.Add("--purge-data");
            }

            if (keepData)
            {
                workerArgs.Add("--keep-data");
            }

            if (autoConfirm)
            {
                workerArgs.Add("--auto-confirm");
            }

            if (!string.IsNullOrWhiteSpace(language))
            {
                workerArgs.Add("--lang");
                workerArgs.Add(language);
            }

            if (!string.IsNullOrWhiteSpace(theme))
            {
                workerArgs.Add("--theme");
                workerArgs.Add(theme);
            }

            int exitCode;
            try
            {
                exitCode = workerRunner(workerExePath, tempDir, [.. workerArgs]);
            }
            catch
            {
                TryRestoreMovedOriginOnFailure(normalizedInstallDir, originalExePath, movedOriginPath);
                throw;
            }

            if (exitCode is not (0 or ExitCodeRebootRequired))
            {
                TryRestoreMovedOriginOnFailure(normalizedInstallDir, originalExePath, movedOriginPath);
            }

            if (exitCode is 0 or ExitCodeRebootRequired)
            {
                SetupDiagnosticLog.SuppressWrites();
            }

            return exitCode;
        }
        finally
        {
            try
            {
                (cleanupScheduler ?? ScheduleSelfTempCleanup)([.. cleanupDirs]);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception)
            {
                // Best-effort temp cleanup after child completion.
            }
        }
    }

    private static string CreateCrossVolumeTempUninstallDirectory(string normalizedInstallDir)
    {
        string? parentDir = Path.GetDirectoryName(normalizedInstallDir);
        if (!string.IsNullOrWhiteSpace(parentDir) && Directory.Exists(parentDir))
        {
            try
            {
                return DirectoryAclHelper.CreateSecureAdminTempDirectory(TempUninstallPrefix, parentDir);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Fall back to volume root below.
            }
        }

        string? volumeRoot = Path.GetPathRoot(normalizedInstallDir);
        if (string.IsNullOrWhiteSpace(volumeRoot) || !Directory.Exists(volumeRoot))
        {
            throw new IOException($"Unable to create a same-volume temporary uninstall directory for '{normalizedInstallDir}'.");
        }

        return DirectoryAclHelper.CreateSecureAdminTempDirectory(TempUninstallPrefix, volumeRoot);
    }

    private static void TryRestoreMovedOriginOnFailure(
        string normalizedInstallDir,
        string originalExePath,
        string? movedOriginPath)
    {
        if (string.IsNullOrWhiteSpace(movedOriginPath)
            || !Directory.Exists(normalizedInstallDir)
            || File.Exists(originalExePath)
            || !File.Exists(movedOriginPath))
        {
            return;
        }

        try
        {
            File.Move(movedOriginPath, originalExePath, overwrite: false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best-effort restoration when worker failed before removing the install directory.
        }
    }

    public static void SpawnTempUninstallWorker(
        string installDir,
        bool silent,
        bool purgeData,
        bool autoConfirm,
        string? language,
        string? theme,
        bool keepData = false)
    {
        string currentExe = Environment.ProcessPath
            ?? throw new InvalidOperationException("Unable to determine current executable path for uninstall handoff.");

        ResetWorkingDirectoryIfInside(installDir);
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

        if (keepData)
        {
            startInfo.ArgumentList.Add("--keep-data");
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

        if (!silent)
        {
            _ = ForegroundWindowHelper.TryAllowAnySetForegroundWindow();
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

        ScheduleSelfTempCleanup(tempDir);
    }

    public static void ScheduleSelfTempCleanup(params string[] explicitTempDirs)
    {
        ScheduleSelfTempCleanupCore(explicitTempDirs, detachedCleaner: null, rebootFallbackScheduler: null);
    }

    internal static void ScheduleSelfTempCleanupCore(
        string[] explicitTempDirs,
        Func<string[], bool>? detachedCleaner,
        Action<string>? rebootFallbackScheduler)
    {
        if (explicitTempDirs is null || explicitTempDirs.Length == 0)
        {
            return;
        }

        bool isElevated = ProcessTokenHelper.IsCurrentProcessElevatedAdmin();
        var cmdEligibleDirs = new List<string>(explicitTempDirs.Length);
        var rebootFallbackDirs = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < explicitTempDirs.Length; i++)
        {
            string rawDir = explicitTempDirs[i];
            if (string.IsNullOrWhiteSpace(rawDir))
            {
                continue;
            }

            string normalizedDir;
            try
            {
                normalizedDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(rawDir.Trim().Trim('"')));
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                continue;
            }

            if (!seen.Add(normalizedDir) || !Directory.Exists(normalizedDir))
            {
                continue;
            }

            string dirName = Path.GetFileName(normalizedDir);
            if (!dirName.StartsWith(TempUninstallDirectoryPrefix, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (DirectoryAclHelper.IsDirectoryReparsePoint(normalizedDir))
            {
                continue;
            }

            if (isElevated && !DirectoryAclHelper.IsOwnedByAdminOrSystem(normalizedDir))
            {
                continue;
            }

            if (IsSafeForDetachedCmdRemoval(normalizedDir))
            {
                cmdEligibleDirs.Add(normalizedDir);
            }
            else
            {
                rebootFallbackDirs.Add(normalizedDir);
            }
        }

        Action<string> scheduleReboot = rebootFallbackScheduler ?? RegisterDirectoryTreeForRebootDeletion;

        if (cmdEligibleDirs.Count > 0)
        {
            bool started = (detachedCleaner ?? TryStartDetachedTempCleanupCmd)([.. cmdEligibleDirs]);
            if (!started)
            {
                for (int i = 0; i < cmdEligibleDirs.Count; i++)
                {
                    scheduleReboot(cmdEligibleDirs[i]);
                }
            }
        }

        for (int i = 0; i < rebootFallbackDirs.Count; i++)
        {
            scheduleReboot(rebootFallbackDirs[i]);
        }
    }

    private static bool IsSafeForDetachedCmdRemoval(string normalizedDir)
    {
        for (int i = 0; i < normalizedDir.Length; i++)
        {
            char c = normalizedDir[i];
            if (c is '"' or '%' or '!' or '\r' or '\n' or '\0')
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryStartDetachedTempCleanupCmd(string[] directories)
    {
        try
        {
            var argsBuilder = new StringBuilder("/d /v:off /c ping 127.0.0.1 -n 3 > nul");
            for (int i = 0; i < directories.Length; i++)
            {
                argsBuilder.Append(" & rd /s /q \"");
                argsBuilder.Append(directories[i]);
                argsBuilder.Append('"');
            }

            string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
            var psi = new ProcessStartInfo
            {
                FileName = cmdPath,
                Arguments = argsBuilder.ToString(),
                WorkingDirectory = Environment.SystemDirectory,
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden,
            };

            using Process? cleanupProcess = Process.Start(psi);
            return cleanupProcess is not null;
        }
        catch (Win32Exception)
        {
            return false;
        }
    }

    private static void RegisterDirectoryTreeForRebootDeletion(string normalizedDir)
    {
        if (!Directory.Exists(normalizedDir) || DirectoryAclHelper.IsDirectoryReparsePoint(normalizedDir))
        {
            return;
        }

        var safeEnumOptions = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            AttributesToSkip = FileAttributes.ReparsePoint,
            IgnoreInaccessible = true,
        };

        try
        {
            foreach (string file in Directory.EnumerateFiles(normalizedDir, "*", safeEnumOptions))
            {
                if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) == 0)
                {
                    _ = Kernel32.MoveFileExW(file, null, Kernel32.MOVEFILE_DELAY_UNTIL_REBOOT);
                }
            }

            var subdirs = new List<string>(Directory.EnumerateDirectories(normalizedDir, "*", safeEnumOptions));
            subdirs.Sort(static (left, right) => right.Length.CompareTo(left.Length));
            for (int i = 0; i < subdirs.Count; i++)
            {
                if (!DirectoryAclHelper.IsDirectoryReparsePoint(subdirs[i]))
                {
                    _ = Kernel32.MoveFileExW(subdirs[i], null, Kernel32.MOVEFILE_DELAY_UNTIL_REBOOT);
                }
            }

            _ = Kernel32.MoveFileExW(normalizedDir, null, Kernel32.MOVEFILE_DELAY_UNTIL_REBOOT);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best-effort reboot fallback.
        }
    }

    public static string ValidateInstallDirectory(
        string rawDirectory,
        IReadOnlyCollection<string>? additionalBlockedRoots = null)
    {
        if (string.IsNullOrWhiteSpace(rawDirectory))
        {
            throw new ArgumentException("Install location cannot be empty.");
        }

        string trimmed = rawDirectory.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            throw new ArgumentException("Install location cannot be empty.");
        }

        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (c < 0x20 || c is '"' or ';' or '%' or '*' or '?')
            {
                throw new ArgumentException(
                    "Install location contains an invalid character (semicolons, percent signs, wildcards, quotes, and control characters are not allowed).");
            }
        }

        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal)
            || trimmed.StartsWith("//", StringComparison.Ordinal)
            || trimmed.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            throw new ArgumentException("Install location must be a local drive path (UNC and device paths are not allowed).");
        }

        if (!Path.IsPathFullyQualified(trimmed)
            || trimmed.Length < 3
            || !char.IsAsciiLetter(trimmed[0])
            || trimmed[1] != ':'
            || (trimmed[2] != '\\' && trimmed[2] != '/')
            || trimmed.AsSpan(2).Contains(':'))
        {
            throw new ArgumentException("Install location must be an absolute local drive path without alternate data streams.");
        }

        string normalized = Path.GetFullPath(trimmed).TrimEnd('\\', '/');
        string? root = Path.GetPathRoot(normalized);
        if (string.IsNullOrWhiteSpace(root)
            || root.Length < 3
            || !char.IsAsciiLetter(root[0])
            || root[1] != ':'
            || root[2] != '\\'
            || string.Equals(normalized, root.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Install location must be a dedicated subdirectory on a local drive.");
        }

        string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\', '/');
        string systemDriveRoot = !string.IsNullOrEmpty(windowsDir)
            ? (Path.GetPathRoot(windowsDir)?.TrimEnd('\\', '/') ?? string.Empty)
            : string.Empty;
        string defaultUsersDir = !string.IsNullOrEmpty(systemDriveRoot)
            ? Path.Combine(systemDriveRoot, "Users")
            : string.Empty;
        string programFilesDir = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\', '/');
        string programFilesX86Dir = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86).TrimEnd('\\', '/');
        string programW6432Dir = (Environment.GetEnvironmentVariable("ProgramW6432") ?? string.Empty).TrimEnd('\\', '/');
        string programDataDir = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData).TrimEnd('\\', '/');
        string userProfileParentDir = Path.GetDirectoryName(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile).TrimEnd('\\', '/'))?.TrimEnd('\\', '/') ?? string.Empty;
        string defaultDataRoot = Path.GetFullPath(DefaultDataRoot).TrimEnd('\\', '/');
        string updatesRoot = Path.GetFullPath(SandvisorConstants.DefaultUpdatesStagingRoot).TrimEnd('\\', '/');

        if ((!string.IsNullOrEmpty(windowsDir) && HostPathMappingPolicy.IsSameOrDescendant(normalized, windowsDir))
            || (!string.IsNullOrEmpty(programDataDir) && HostPathMappingPolicy.IsSameOrDescendant(normalized, programDataDir))
            || string.Equals(normalized, programFilesDir, StringComparison.OrdinalIgnoreCase)
            || (!string.IsNullOrEmpty(programFilesX86Dir) && string.Equals(normalized, programFilesX86Dir, StringComparison.OrdinalIgnoreCase))
            || (!string.IsNullOrEmpty(programW6432Dir) && string.Equals(normalized, programW6432Dir, StringComparison.OrdinalIgnoreCase))
            || (!string.IsNullOrEmpty(defaultUsersDir) && string.Equals(normalized, defaultUsersDir, StringComparison.OrdinalIgnoreCase))
            || (!string.IsNullOrEmpty(userProfileParentDir) && string.Equals(normalized, userProfileParentDir, StringComparison.OrdinalIgnoreCase))
            || IsOverlappingDirectory(normalized, defaultDataRoot)
            || IsOverlappingDirectory(normalized, updatesRoot))
        {
            throw new ArgumentException("Please select a dedicated Sandvisor subdirectory for installation.");
        }

        if (additionalBlockedRoots is not null)
        {
            foreach (string blocked in additionalBlockedRoots)
            {
                if (!string.IsNullOrWhiteSpace(blocked)
                    && IsOverlappingDirectory(normalized, blocked.TrimEnd('\\', '/')))
                {
                    throw new ArgumentException("Install location cannot overlap Sandvisor's data directory.");
                }
            }
        }

        return normalized;
    }

    private static bool IsOverlappingDirectory(string left, string right) =>
        HostPathMappingPolicy.IsSameOrDescendant(left, right)
        || HostPathMappingPolicy.IsSameOrDescendant(right, left);

    public async Task InstallAsync(
        InstallRequest request,
        IProgress<SetupProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        string installDir = ValidateInstallDirectory(
            request.InstallDirectory,
            additionalBlockedRoots: ResolveEffectiveDataRoots());

        if (DirectoryAclHelper.IsDirectoryReparsePoint(installDir))
        {
            throw new UnauthorizedAccessException(
                $"Install directory '{installDir}' cannot be a reparse point or symbolic link.");
        }

        InstalledVersionInfo existingInstall = DetectExistingInstallation();
        string? registeredServiceInstallDir = TryGetRegisteredServiceInstallDirectory();
        if (request.IsUpdate
            && existingInstall.IsInstalled
            && !string.IsNullOrWhiteSpace(existingInstall.InstallLocation)
            && ResolveDifferentInstallLocation(existingInstall.InstallLocation, installDir) is not null)
        {
            throw new UnauthorizedAccessException(
                $"Update target directory '{installDir}' must match the registered installation location '{existingInstall.InstallLocation}'.");
        }

        DirectoryAclHelper.EnsureSecureInstallDirectoryAncestors(installDir);
        ValidateInstallTargetDirectoryNotForeignNonEmpty(installDir, existingInstall, registeredServiceInstallDir);

        string? previousInstallDir = existingInstall.IsInstalled
            ? ResolveDifferentInstallLocation(existingInstall.InstallLocation, installDir)
            : null;
        string previousServiceExePath = Path.Combine(previousInstallDir ?? installDir, "Sandvisor.Service.exe");
        SetupDiagnosticLog.Info(string.Create(
            CultureInfo.InvariantCulture,
            $"Starting install/upgrade (installerVersion={CurrentVersion}, existingInstalled={existingInstall.IsInstalled}, existingVersion={existingInstall.InstalledVersion ?? "none"}, targetDir='{installDir}', previousDir='{previousInstallDir ?? "none"}', installService={request.InstallService}, shortcuts={request.CreateShortcuts}, contextMenu={request.InstallContextMenu})."));
        Report(progress, 5, SetupStep.ValidatingPayload);

        // Stage and verify the payload inside an isolated temporary directory BEFORE mutating
        // installDir ACLs, stopping services, or modifying existing binaries.
        string stagingParent = ProcessTokenHelper.IsCurrentProcessElevatedAdmin()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp")
            : Path.GetTempPath();
        string stagingDir = Path.Combine(stagingParent, $"Sandvisor-Staging-{Guid.NewGuid():N}");
        string rollbackDir = Path.Combine(installDir, $".rollback-{Guid.NewGuid():N}");

        var deployedRelativePaths = new List<string>();
        var backedUpRelativePaths = new List<string>();
        bool serviceExistedBefore = ServiceControlManager.ServiceExists();
        bool serviceWasRunningBefore = serviceExistedBefore && ServiceControlManager.IsServiceRunning();
        bool startedMutatingInstallDir = false;

        try
        {
            DirectoryAclHelper.EnsureInstallReadableDirectoryRootAtomically(
                stagingDir,
                recurseSubtree: false,
                requireProtectedAncestors: false);

            Report(progress, 15, SetupStep.ExtractingFiles);
            IReadOnlyList<string> stagedRelativePaths = await StagePayloadAsync(
                request.PayloadDirectory,
                request.SfxStaged,
                stagingDir,
                request.IsUpdate,
                cancellationToken).ConfigureAwait(false);

            Report(progress, 32, SetupStep.VerifyingIntegrity);
            await VerifyStagedPayloadAsync(
                stagingDir,
                request.PayloadDirectory,
                request.SfxStaged,
                stagedRelativePaths,
                cancellationToken).ConfigureAwait(false);

            // Only after staging and SHA-256 verification succeed do we claim/harden installDir.
            DirectoryAclHelper.EnsureInstallReadableDirectoryRootAtomically(
                installDir,
                recurseSubtree: true,
                requireProtectedAncestors: true);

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
            PreCreateUpdatesStagingRootBestEffort();
            WriteInstallOwnerSidToDataRoots(effectiveDataRoots);
            if (!request.InstallContextMenu
                && request.PersistMachineWideContextMenuOptOut
                && ModernContextMenuRegistrar.IsSupportedOnCurrentOs)
            {
                await PersistContextMenuOptOutToDataRootsAsync(effectiveDataRoots, cancellationToken)
                    .ConfigureAwait(false);
            }

            if (request.InstallService)
            {
                string serviceExePath = Path.Combine(installDir, "Sandvisor.Service.exe");
                if (File.Exists(serviceExePath))
                {
                    if (DirectoryAclHelper.IsDirectoryReparsePoint(installDir))
                    {
                        throw new UnauthorizedAccessException(
                            $"Install directory '{installDir}' cannot be a reparse point when registering the service.");
                    }

                    DirectoryAclHelper.EnsureSecureInstallDirectoryAncestors(installDir);
                    if (ProcessTokenHelper.IsCurrentProcessElevatedAdmin()
                        && !DirectoryAclHelper.IsOwnedByAdminOrSystem(installDir))
                    {
                        throw new UnauthorizedAccessException(
                            $"Install directory '{installDir}' must be owned by Administrators or SYSTEM before starting the service.");
                    }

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
                RegisterAutoStartRunEntry(
                    installDir,
                    isExistingInstall: existingInstall.IsInstalled,
                    enableAutoStart: request.EnableAutoStart);
                SyncShellLanguagePreferenceFromState();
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
            else if (existingInstall.IsInstalled && ModernContextMenuRegistrar.IsSupportedOnCurrentOs)
            {
                if (request.PersistMachineWideContextMenuOptOut)
                {
                    // Machine-wide opt-out (explicit --no-context-menu, GUI uncheck, or admin global setting):
                    // remove stale pre-upgrade sparse package registrations for all users.
                    await RemoveModernContextMenuAllUsersBestEffortAsync(installDir, cancellationToken)
                        .ConfigureAwait(false);
                }
                else
                {
                    // Per-user opt-out only: unregister strictly for the active desktop user so other
                    // users' Explorer context menus on the same machine remain intact.
                    await RunContextMenuCommandAsync(installDir, install: false, cancellationToken)
                        .ConfigureAwait(false);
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

            TryDeleteDirectory(rollbackDir);
            throw;
        }
        finally
        {
            TryDeleteDirectory(stagingDir);
        }
    }

    public async Task<UninstallResult> UninstallAsync(
        UninstallRequest request,
        IProgress<SetupProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        InstalledVersionInfo existingInstall = DetectExistingInstallation();
        string? registeredServiceInstallDir = TryGetRegisteredServiceInstallDirectory();
        string installDir = ResolveAndValidateUninstallDirectory(
            request.InstallDirectory,
            existingInstall,
            registeredServiceInstallDir,
            additionalBlockedRoots: ResolveEffectiveDataRoots());
        ResetWorkingDirectoryIfInside(installDir);
        SetupDiagnosticLog.Info(string.Create(
            CultureInfo.InvariantCulture,
            $"Starting uninstall (installerVersion={CurrentVersion}, installDir='{installDir}', purgeData={request.PurgeData}, keepData={request.KeepData}, autoCleanEmptyDataRoot={request.AutoCleanEmptyDataRoot})."));

        try
        {
            Report(progress, 10, SetupStep.StoppingProcesses);
            await StopRunningSandvisorProcessesAsync(installDir, additionalInstallDir: null, cancellationToken)
                .ConfigureAwait(false);

            Report(progress, 25, SetupStep.RemovingService);
            await ServiceControlManager.DeleteServiceAsync(
                s_serviceStopTimeout,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            await TerminateOrphanedSandvisorVmsBestEffortAsync(cancellationToken).ConfigureAwait(false);
            await CleanupOrphanedSandvisorNetworksBestEffortAsync(cancellationToken).ConfigureAwait(false);
            UnregisterSandvisorHvSocketServicesBestEffort();

            Report(progress, 42, SetupStep.RemovingContextMenu);
            if (ModernContextMenuRegistrar.IsSupportedOnCurrentOs)
            {
                await RemoveModernContextMenuAllUsersBestEffortAsync(installDir, cancellationToken)
                    .ConfigureAwait(false);
            }

            ModernContextMenuRegistrar.RemoveLegacyClassicContextMenuKeys();

            Report(progress, 55, SetupStep.RemovingShortcuts);
            ShortcutHelper.RemoveShortcuts();

            Report(progress, 68, SetupStep.RemovingRegistry);
            RemoveFromMachinePath(installDir);
            UnregisterAutoStartRunEntry();
            UnregisterShellLanguagePreference();
            WindowsToastIdentity.UnregisterMachineAndLoadedUsers();
            UnregisterAppPaths();
            UnregisterUninstallEntry();

            Report(progress, 82, SetupStep.RemovingFiles);
            ReleaseShellExtensionLocks(installDir, previousInstallDir: null);
            bool usedRebootFallback = await DeleteDirectoryWithRetryAsync(
                installDir,
                allowRebootFallback: true,
                cancellationToken).ConfigureAwait(false);

            if (Directory.Exists(SandvisorConstants.DefaultUpdatesStagingRoot)
                && !DirectoryAclHelper.IsDirectoryReparsePoint(SandvisorConstants.DefaultUpdatesStagingRoot)
                && DirectoryAclHelper.IsOwnedByAdminOrSystem(SandvisorConstants.DefaultUpdatesStagingRoot))
            {
                usedRebootFallback |= await DeleteDirectoryWithRetryAsync(
                    SandvisorConstants.DefaultUpdatesStagingRoot,
                    allowRebootFallback: true,
                    cancellationToken).ConfigureAwait(false);
            }

            CleanupUserLocalAppDataRemnants();

            bool shouldDeleteDefaultDataRoot = false;
            if (request.PurgeData && Directory.Exists(DefaultDataRoot))
            {
                shouldDeleteDefaultDataRoot = true;
            }
            else if (request.AutoCleanEmptyDataRoot
                && !request.KeepData
                && Directory.Exists(DefaultDataRoot)
                && !HasUserCreatedSandboxData(DefaultDataRoot))
            {
                shouldDeleteDefaultDataRoot = true;
            }

            if (shouldDeleteDefaultDataRoot)
            {
                // Latch write suppression BEFORE removing DefaultDataRoot so setup.log is never recreated.
                SetupDiagnosticLog.SuppressWrites();
                Report(progress, 92, SetupStep.RemovingData, logStep: false);
                usedRebootFallback |= await DeleteDirectoryWithRetryAsync(
                    DefaultDataRoot,
                    allowRebootFallback: true,
                    cancellationToken).ConfigureAwait(false);
            }

            // Do not recreate C:\ProgramData\Sandvisor\logs\setup.log after a full or clean data-root removal.
            Report(progress, 100, SetupStep.Completed, logStep: !shouldDeleteDefaultDataRoot);
            if (!shouldDeleteDefaultDataRoot)
            {
                SetupDiagnosticLog.Info(string.Create(
                    CultureInfo.InvariantCulture,
                    $"Uninstall completed successfully for '{installDir}' (data preserved, usedRebootFallback={usedRebootFallback})."));
            }

            return new UninstallResult(usedRebootFallback);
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

    internal static void ValidateInstallTargetDirectoryNotForeignNonEmpty(
        string installDir,
        InstalledVersionInfo existingInstall,
        string? registeredServiceInstallDir)
    {
        if (!Directory.Exists(installDir) || !Directory.EnumerateFileSystemEntries(installDir).Any())
        {
            return;
        }

        string? normalizedTarget = TryNormalizeComparableDirectory(installDir);
        string? registeredLocation = existingInstall.IsInstalled
            ? TryNormalizeComparableDirectory(existingInstall.InstallLocation)
            : null;
        string? serviceLocation = TryNormalizeComparableDirectory(registeredServiceInstallDir);

        bool matchesRegistered = normalizedTarget is not null
            && ((registeredLocation is not null
                    && string.Equals(normalizedTarget, registeredLocation, StringComparison.OrdinalIgnoreCase))
                || (serviceLocation is not null
                    && string.Equals(normalizedTarget, serviceLocation, StringComparison.OrdinalIgnoreCase)));

        bool isElevated = ProcessTokenHelper.IsCurrentProcessElevatedAdmin();
        bool verifiedExistingSandvisor = (!isElevated || DirectoryAclHelper.IsOwnedByAdminOrSystem(installDir))
            && ContainsVerifiedSandvisorInstallationMarkers(installDir);

        if (!matchesRegistered && !verifiedExistingSandvisor)
        {
            throw new UnauthorizedAccessException(
                $"Refusing to install into non-empty directory '{installDir}' because it does not contain an existing Sandvisor installation. Choose an empty dedicated subdirectory.");
        }
    }

    internal static string ResolveAndValidateUninstallDirectory(
        string requestedInstallDir,
        InstalledVersionInfo existingInstall,
        string? registeredServiceInstallDir = null,
        IReadOnlyCollection<string>? additionalBlockedRoots = null)
    {
        string normalized = ValidateInstallDirectory(requestedInstallDir, additionalBlockedRoots);
        DirectoryAclHelper.EnsureNoNameSurrogateReparsePointsInAncestors(normalized);
        if (DirectoryAclHelper.IsDirectoryReparsePoint(normalized))
        {
            throw new UnauthorizedAccessException(
                $"Uninstall directory '{normalized}' cannot be a reparse point or symbolic link.");
        }

        string? registeredLocation = TryNormalizeComparableDirectory(existingInstall.InstallLocation);
        string? serviceLocation = TryNormalizeComparableDirectory(registeredServiceInstallDir);

        if (registeredLocation is not null || serviceLocation is not null)
        {
            bool matchesRegistered = (registeredLocation is not null
                    && string.Equals(normalized, registeredLocation, StringComparison.OrdinalIgnoreCase))
                || (serviceLocation is not null
                    && string.Equals(normalized, serviceLocation, StringComparison.OrdinalIgnoreCase));

            if (!matchesRegistered)
            {
                string expected = registeredLocation ?? serviceLocation!;
                throw new UnauthorizedAccessException(
                    $"Refusing to uninstall from '{normalized}' because it does not match the registered Sandvisor installation directory '{expected}'.");
            }

            return normalized;
        }

        // No HKLM uninstall registration or SCM service exists: never recursively delete an
        // arbitrary caller-supplied directory unless it is the default Sandvisor install root
        // or a secured admin-owned directory containing genuine Sandvisor installation binaries.
        bool isDefaultRoot = string.Equals(
            normalized,
            NormalizeComparableDirectory(DefaultInstallDirectory),
            StringComparison.OrdinalIgnoreCase);

        if (isDefaultRoot)
        {
            return normalized;
        }

        DirectoryAclHelper.EnsureSecureInstallDirectoryAncestors(normalized);
        if (ProcessTokenHelper.IsCurrentProcessElevatedAdmin()
            && Directory.Exists(normalized)
            && !DirectoryAclHelper.IsOwnedByAdminOrSystem(normalized))
        {
            throw new UnauthorizedAccessException(
                $"Refusing to delete unregistered directory '{normalized}' because it is not owned by Administrators or SYSTEM.");
        }

        if (!ContainsVerifiedSandvisorInstallationMarkers(normalized))
        {
            throw new UnauthorizedAccessException(
                $"Refusing to delete '{normalized}' because no registered Sandvisor installation or verified Sandvisor binaries were found there.");
        }

        return normalized;
    }

    private static bool ContainsVerifiedSandvisorInstallationMarkers(string directory)
    {
        if (!Directory.Exists(directory) || DirectoryAclHelper.IsDirectoryReparsePoint(directory))
        {
            return false;
        }

        string? currentExe = Environment.ProcessPath;
        SignerIdentity? setupSigner = null;
        BinarySignatureState setupSigState = !string.IsNullOrWhiteSpace(currentExe)
            ? AuthenticodeVerifier.GetBinarySignatureState(currentExe, out setupSigner)
            : BinarySignatureState.VerificationError;
        bool requireMatchingSignature = setupSigState != BinarySignatureState.ConfirmedUnsigned;

        if (requireMatchingSignature && (setupSigState != BinarySignatureState.VerifiedSigned || setupSigner is null))
        {
            return false;
        }

        string[] markerFiles = ["Sandvisor.Service.exe", "Sandvisor.App.exe"];
        for (int i = 0; i < markerFiles.Length; i++)
        {
            string candidate = Path.Combine(directory, markerFiles[i]);
            if (!File.Exists(candidate) || (File.GetAttributes(candidate) & FileAttributes.ReparsePoint) != 0)
            {
                continue;
            }

            if (requireMatchingSignature)
            {
                BinarySignatureState candidateState = AuthenticodeVerifier.GetBinarySignatureState(
                    candidate,
                    out SignerIdentity? candidateSigner);
                if (candidateState != BinarySignatureState.VerifiedSigned
                    || candidateSigner is null
                    || !AuthenticodeVerifier.IsMatchingPublisher(setupSigner!, candidateSigner))
                {
                    continue;
                }
            }

            return true;
        }

        return false;
    }

    internal static string? TryGetRegisteredServiceInstallDirectory()
    {
        if (!ServiceControlManager.TryQueryExistingServiceConfig(out _, out string? binaryPathName)
            || string.IsNullOrWhiteSpace(binaryPathName))
        {
            return null;
        }

        string? exePath = ExtractServiceExecutablePath(binaryPathName);
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return null;
        }

        try
        {
            return Path.GetDirectoryName(Path.GetFullPath(exePath));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }
    }

    private static string? ExtractServiceExecutablePath(string binaryPathName)
    {
        ReadOnlySpan<char> trimmed = binaryPathName.AsSpan().Trim();
        if (trimmed.IsEmpty)
        {
            return null;
        }

        if (trimmed[0] == '"')
        {
            int closingQuote = trimmed[1..].IndexOf('"');
            return closingQuote > 0 ? trimmed.Slice(1, closingQuote).ToString() : null;
        }

        int exeIndex = trimmed.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exeIndex >= 0)
        {
            return trimmed[..(exeIndex + 4)].ToString();
        }

        int firstSpace = trimmed.IndexOf(' ');
        return firstSpace > 0 ? trimmed[..firstSpace].ToString() : trimmed.ToString();
    }

    private static string NormalizeComparableDirectory(string path) =>
        Path.GetFullPath(path.Trim().Trim('"')).TrimEnd('\\', '/');

    private static string? TryNormalizeComparableDirectory(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        string trimmed = path.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            return null;
        }

        try
        {
            return Path.GetFullPath(trimmed).TrimEnd('\\', '/');
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }
    }

    public static bool IsStrictUpgradeOverInstalled(InstalledVersionInfo existing)
    {
        if (!existing.IsInstalled || string.IsNullOrWhiteSpace(existing.InstalledVersion))
        {
            return true;
        }

        return CompareVersions(CurrentVersion, existing.InstalledVersion) > 0;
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

    private static string EnsureTrailingSeparator(string path)
    {
        return path.EndsWith(Path.DirectorySeparatorChar)
            ? path
            : $"{path}{Path.DirectorySeparatorChar}";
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
