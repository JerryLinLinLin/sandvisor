using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Versioning;
using Sandvisor.Core.Virtualization;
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
    bool PersistMachineWideContextMenuOptOut = false);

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
    public const string PublisherName = "JerryLinLinLin";
    public const string ProjectUrl = "https://github.com/JerryLinLinLin/sandvisor";
    public const string HelpUrl = "https://github.com/JerryLinLinLin/sandvisor/issues";
    public const int ExitCodeRebootRequired = 3010;
    public static string CurrentVersion { get; } = ResolveCurrentVersion();
    public const string DefaultInstallDirectory = @"C:\Program Files\Sandvisor";
    public const string DefaultDataRoot = SandvisorConstants.DefaultDataRoot;
    public const string EmbeddedPayloadResourceName = "Sandvisor.Setup.payload.zip";
    public const string InstalledSetupFileName = "Sandvisor-Setup.exe";
    public const string CliExecutableFileName = "sandvisor.exe";
    public const string LegacyCliAliasFileName = "sandvisor-cli.exe";

    private const string CliProcessName = "sandvisor";
    private const string LegacyCliProcessName = "sandvisor-cli";
    private const int DefaultHardLinkLockRetryAttempts = 4;
    private const int DefaultHardLinkLockRetryDelayMs = 150;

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

    private static readonly TimeSpan s_serviceStopTimeout = TimeSpan.FromSeconds(45);

    // Legacy v1.5.0 and earlier deployed Sandvisor.ShellExt.{dll,msix} directly in the install root,
    // placing Sandvisor.App.exe inside the sparse package's ExternalLocation. Moving them into the
    // rollback backup during upgrade ensures clean removal on success and atomic restoration on rollback.
    private static readonly string[] s_obsoleteRootRelativePaths =
    [
        ModernContextMenuRegistrar.ShellExtDllFileName,
        ModernContextMenuRegistrar.MsixFileName,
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

        bool isElevated = PipeSecurityHelper.IsCurrentProcessElevatedAdmin();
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
        string stagingParent = PipeSecurityHelper.IsCurrentProcessElevatedAdmin()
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
                stagingDir,
                request.IsUpdate,
                cancellationToken).ConfigureAwait(false);

            Report(progress, 32, SetupStep.VerifyingIntegrity);
            await VerifyStagedPayloadAsync(stagingDir, request.PayloadDirectory, stagedRelativePaths, cancellationToken)
                .ConfigureAwait(false);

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
                    if (PipeSecurityHelper.IsCurrentProcessElevatedAdmin()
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

    internal static bool HasUserCreatedSandboxData(
        string dataRoot,
        string? expectedDefaultDataRoot = null,
        bool requireAdminOrSystemOwner = true)
    {
        if (string.IsNullOrWhiteSpace(dataRoot) || !Directory.Exists(dataRoot))
        {
            return true;
        }

        try
        {
            string fullDataRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(dataRoot));
            if (DirectoryAclHelper.IsDirectoryReparsePoint(fullDataRoot))
            {
                return true;
            }

            if (requireAdminOrSystemOwner && !DirectoryAclHelper.IsOwnedByAdminOrSystem(fullDataRoot))
            {
                return true;
            }

            string statePath = Path.Combine(fullDataRoot, SandvisorConfigStore.StateFileName);
            if (File.Exists(statePath))
            {
                if ((File.GetAttributes(statePath) & FileAttributes.ReparsePoint) != 0)
                {
                    return true;
                }

                string stateJson = File.ReadAllText(statePath);
                SandvisorStateDocument? state = JsonSerializer.Deserialize(
                    stateJson,
                    SandvisorStateJsonContext.Default.SandvisorStateDocument);
                if (state is null
                    || state.Settings is null
                    || state.BaseImages is null
                    || state.Templates is null
                    || state.Sandboxes is null)
                {
                    return true;
                }

                if (state.SchemaVersion <= 0
                    || state.SchemaVersion > SandvisorConfigStore.CurrentSchemaVersion)
                {
                    return true;
                }

                bool anyUserOnboardingCompleted = state.UserSettings is not null
                    && state.UserSettings.Values.Any(static ov => ov.OnboardingCompleted == true);
                if (state.BaseImages.Count > 0
                    || state.Templates.Count > 0
                    || state.Sandboxes.Count > 0
                    || state.Settings.OnboardingCompleted
                    || anyUserOnboardingCompleted)
                {
                    return true;
                }

                if (string.IsNullOrWhiteSpace(state.Settings.DataRootPath))
                {
                    return true;
                }

                string normalizedStateDataRoot = Path.TrimEndingDirectorySeparator(
                    Path.GetFullPath(state.Settings.DataRootPath.Trim()));
                string normalizedExpectedDefault = Path.TrimEndingDirectorySeparator(
                    Path.GetFullPath((expectedDefaultDataRoot ?? DefaultDataRoot).Trim()));
                if (!string.Equals(normalizedStateDataRoot, normalizedExpectedDefault, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            foreach (string entry in Directory.EnumerateFileSystemEntries(fullDataRoot))
            {
                FileAttributes attrs = File.GetAttributes(entry);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    return true;
                }

                string name = Path.GetFileName(entry);
                if ((attrs & FileAttributes.Directory) != 0)
                {
                    if (!s_allowedCleanDataRootDirectories.Contains(name))
                    {
                        return true;
                    }

                    bool isLogsDir = string.Equals(name, "logs", StringComparison.OrdinalIgnoreCase);
                    bool isActivityDir = string.Equals(name, SandvisorConfigStore.ActivityDirectoryName, StringComparison.OrdinalIgnoreCase);
                    foreach (string child in Directory.EnumerateFileSystemEntries(entry))
                    {
                        FileAttributes childAttrs = File.GetAttributes(child);
                        if ((childAttrs & FileAttributes.ReparsePoint) != 0)
                        {
                            return true;
                        }

                        if ((!isLogsDir && !isActivityDir) || (childAttrs & FileAttributes.Directory) != 0)
                        {
                            return true;
                        }

                        string childName = Path.GetFileName(child);
                        if (isLogsDir && !IsAllowedCleanLogFileName(childName))
                        {
                            return true;
                        }

                        if (isActivityDir && !IsAllowedCleanActivityFileName(childName))
                        {
                            return true;
                        }
                    }
                }
                else
                {
                    if (!s_allowedCleanDataRootFiles.Contains(name))
                    {
                        return true;
                    }
                }
            }

            return false;
        }
        catch (Exception ex) when (ex is IOException
            or UnauthorizedAccessException
            or JsonException
            or ArgumentException
            or NotSupportedException
            or PathTooLongException)
        {
            return true;
        }
    }

    internal static void CleanupUserLocalAppDataSandvisorDirectory(string userSandvisorDirectory)
    {
        if (string.IsNullOrWhiteSpace(userSandvisorDirectory) || !Directory.Exists(userSandvisorDirectory))
        {
            return;
        }

        string fullDir;
        try
        {
            fullDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(userSandvisorDirectory));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return;
        }

        if (DirectoryAclHelper.IsDirectoryReparsePoint(fullDir))
        {
            SetupDiagnosticLog.Warning(
                $"Refusing to clean '{fullDir}' because it is a reparse point.");
            return;
        }

        DeleteDirectoryTreeRefusingReparsePoints(Path.Combine(fullDir, "logs"));
        DeleteDirectoryTreeRefusingReparsePoints(Path.Combine(fullDir, "Updates"));

        string toastIconPath = Path.Combine(fullDir, "toast-icon.png");
        TryDeleteNonReparseFile(toastIconPath);

        try
        {
            if (Directory.Exists(fullDir) && !DirectoryAclHelper.IsDirectoryReparsePoint(fullDir))
            {
                Directory.Delete(fullDir, recursive: false);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Preserve non-empty directory or any skipped reparse-point entries.
        }
    }

    private static bool IsAllowedCleanActivityFileName(string fileName)
    {
        return string.Equals(fileName, "activity.db", StringComparison.OrdinalIgnoreCase)
            || string.Equals(fileName, "activity.db-wal", StringComparison.OrdinalIgnoreCase)
            || string.Equals(fileName, "activity.db-shm", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsAllowedCleanLogFileName(string fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName)
            || !fileName.EndsWith(".log", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return (fileName.StartsWith("setup", StringComparison.OrdinalIgnoreCase)
                && fileName.Length >= "setup.log".Length)
            || (fileName.StartsWith("service", StringComparison.OrdinalIgnoreCase)
                && fileName.Length >= "service.log".Length);
    }

    private static async Task CleanupOrphanedSandvisorNetworksBestEffortAsync(CancellationToken cancellationToken)
    {
        try
        {
            using var hcnManager = new HcnNetworkManager();
            await hcnManager.CleanupAllSandvisorNetworksAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is DllNotFoundException
            or EntryPointNotFoundException
            or HcnOperationException
            or WfpOperationException
            or Win32Exception
            or UnauthorizedAccessException)
        {
            SetupDiagnosticLog.Warning(
                "Best-effort cleanup of orphaned Sandvisor HCN/WFP resources was skipped or encountered an error.",
                ex);
        }
    }

    private static void UnregisterSandvisorHvSocketServicesBestEffort()
    {
        // Strictly remove ONLY Sandvisor's 3 custom HvSocket GUIDs.
        // Never remove Microsoft's shared Plan9ServiceId (0000C351-FACB-11E6-BD58-64006A7986D3)
        // or the shared LocalMachine\My VmmsCertificate.
        Guid[] sandvisorServiceIds =
        [
            SandvisorConstants.ControlChannelServiceId,
            SandvisorConstants.RdpTunnelServiceId,
            SandvisorConstants.VpnTunnelServiceId,
        ];

        for (int i = 0; i < sandvisorServiceIds.Length; i++)
        {
            try
            {
                HvSocket.UnregisterGuestCommunicationService(sandvisorServiceIds[i]);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                SetupDiagnosticLog.Warning(
                    $"Failed to remove HvSocket service key '{sandvisorServiceIds[i]:D}'.",
                    ex);
            }
        }
    }

    private static void CleanupUserLocalAppDataRemnants()
    {
        string? currentSid = null;
        string? currentLocalAppData = null;
        try
        {
            string candidateSid = PipeSecurityHelper.GetCurrentUserSid();
            if (IsStandardUserSid(candidateSid))
            {
                currentSid = candidateSid;
                currentLocalAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            }
        }
        catch (Exception ex) when (ex is Win32Exception or UnauthorizedAccessException or InvalidOperationException)
        {
            // Ignore current SID lookup error.
        }

        string? interactiveSid = TryGetInteractiveDesktopUserSid();
        string? interactiveProfilePath = IsStandardUserSid(interactiveSid)
            ? TryResolveUserProfileImagePath(interactiveSid!)
            : null;

        CleanupUserLocalAppDataRemnantsCore(
            currentSid,
            currentLocalAppData,
            IsCurrentProcessElevatedFailClosed(),
            interactiveSid,
            interactiveProfilePath,
            TryRunAsInteractiveNonElevatedUser,
            TryRunAsCurrentProcessNonElevatedUser,
            CleanupUserLocalAppDataSandvisorDirectory);
    }

    internal static void CleanupUserLocalAppDataRemnantsCore(
        string? currentSid,
        string? currentLocalAppData,
        bool isCurrentProcessElevated,
        string? interactiveSid,
        string? interactiveProfilePath,
        Func<string, Action, bool> runAsInteractiveNonElevatedUser,
        Func<Action, bool> runAsCurrentProcessNonElevatedUser,
        Action<string> cleanupDirectory)
    {
        ArgumentNullException.ThrowIfNull(runAsInteractiveNonElevatedUser);
        ArgumentNullException.ThrowIfNull(runAsCurrentProcessNonElevatedUser);
        ArgumentNullException.ThrowIfNull(cleanupDirectory);

        var cleanedSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // 1. Interactive desktop user's profile: ALWAYS clean under that user's own non-elevated
        //    impersonation token so Windows enforces the target user's DACLs on every syscall,
        //    eliminating NTFS oplock + junction/symlink TOCTOU EoP windows. If no non-elevated
        //    impersonation token can be obtained, skip gracefully rather than deleting a
        //    standard-user-owned directory as SYSTEM or another elevated account.
        if (IsStandardUserSid(interactiveSid) && !string.IsNullOrWhiteSpace(interactiveProfilePath))
        {
            string targetInteractiveSid = interactiveSid!.Trim();
            string targetProfilePath = interactiveProfilePath.Trim();
            bool ranImpersonated = runAsInteractiveNonElevatedUser(
                targetInteractiveSid,
                () => CleanupProfileLocalAppDataUnderCurrentToken(targetProfilePath, cleanupDirectory));
            if (ranImpersonated)
            {
                cleanedSids.Add(targetInteractiveSid);
            }
            else
            {
                SetupDiagnosticLog.Warning(
                    $"Skipping '%LOCALAPPDATA%\\{ProductName}' cleanup for interactive user '{targetInteractiveSid}' because a non-elevated user impersonation token could not be acquired.");
            }
        }

        // 2. Current process user's own %LOCALAPPDATA%\Sandvisor (only when the current process is a
        //    non-SYSTEM user SID and was not already cleaned above). If the process is already
        //    non-elevated, clean directly; if elevated, ONLY clean under a non-elevated
        //    impersonation token (never fall back to elevated deletion of a user-writable folder).
        if (IsStandardUserSid(currentSid)
            && !cleanedSids.Contains(currentSid!.Trim())
            && !string.IsNullOrWhiteSpace(currentLocalAppData))
        {
            string targetDir = Path.Combine(currentLocalAppData.Trim(), ProductName);
            if (!isCurrentProcessElevated)
            {
                cleanupDirectory(targetDir);
            }
            else if (!runAsCurrentProcessNonElevatedUser(() => cleanupDirectory(targetDir)))
            {
                SetupDiagnosticLog.Warning(
                    $"Skipping '%LOCALAPPDATA%\\{ProductName}' cleanup for elevated user '{currentSid!.Trim()}' because a non-elevated impersonation token could not be acquired.");
            }
        }
    }

    private static void CleanupProfileLocalAppDataUnderCurrentToken(
        string profilePath,
        Action<string> cleanupDirectory)
    {
        if (string.IsNullOrWhiteSpace(profilePath)
            || !Directory.Exists(profilePath)
            || DirectoryAclHelper.IsDirectoryReparsePoint(profilePath))
        {
            return;
        }

        string appDataDir = Path.Combine(profilePath, "AppData");
        string localDir = Path.Combine(appDataDir, "Local");
        if (DirectoryAclHelper.IsDirectoryReparsePoint(appDataDir)
            || DirectoryAclHelper.IsDirectoryReparsePoint(localDir))
        {
            return;
        }

        cleanupDirectory(Path.Combine(localDir, ProductName));
    }

    private static bool TryRunAsInteractiveNonElevatedUser(string expectedUserSid, Action action)
    {
        if (!TryAcquireInteractiveUserImpersonationToken(out SafeAccessTokenHandle? impToken, out string? tokenSid)
            || impToken is null)
        {
            return false;
        }

        using (impToken)
        {
            if (impToken.IsInvalid
                || !string.Equals(tokenSid, expectedUserSid, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            try
            {
                WindowsIdentity.RunImpersonated(impToken, action);
                return true;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or Win32Exception or IOException)
            {
                SetupDiagnosticLog.Warning(
                    $"Failed to impersonate interactive user '{expectedUserSid}' for local AppData cleanup.",
                    ex);
                return false;
            }
        }
    }

    private static bool TryRunAsCurrentProcessNonElevatedUser(Action action)
    {
        if (!TryAcquireCurrentProcessNonElevatedImpersonationToken(out SafeAccessTokenHandle? impToken, out _)
            || impToken is null)
        {
            return false;
        }

        using (impToken)
        {
            if (impToken.IsInvalid)
            {
                return false;
            }

            try
            {
                WindowsIdentity.RunImpersonated(impToken, action);
                return true;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or Win32Exception or IOException)
            {
                return false;
            }
        }
    }

    private static bool TryAcquireInteractiveUserImpersonationToken(
        out SafeAccessTokenHandle? impersonationToken,
        out string? interactiveUserSid)
    {
        impersonationToken = null;
        interactiveUserSid = null;

        nint shellHwnd = User32.GetShellWindow();
        if (shellHwnd != nint.Zero)
        {
            _ = User32.GetWindowThreadProcessId(shellHwnd, out uint shellPid);
            if (shellPid > 0)
            {
                TryEnableCurrentProcessPrivilege(Advapi32.SE_DEBUG_NAME);
                nint rawShellProcess = Kernel32.OpenProcess(Kernel32.PROCESS_QUERY_INFORMATION, 0, shellPid);
                if (rawShellProcess != nint.Zero)
                {
                    using var shellProcess = new SafeKernelHandle(rawShellProcess, ownsHandle: true);
                    if (Advapi32.OpenProcessToken(
                            shellProcess.DangerousGetHandle(),
                            Advapi32.TOKEN_DUPLICATE | Advapi32.TOKEN_QUERY,
                            out nint rawShellToken) != 0
                        && rawShellToken != nint.Zero)
                    {
                        using var shellToken = new SafeKernelHandle(rawShellToken, ownsHandle: true);
                        if (TryDuplicateAsNonElevatedImpersonationToken(
                                shellToken,
                                out impersonationToken,
                                out interactiveUserSid))
                        {
                            return true;
                        }
                    }
                }
            }
        }

        uint sessionId = Kernel32.WTSGetActiveConsoleSessionId();
        if (sessionId == Kernel32.INVALID_SESSION_ID)
        {
            return false;
        }

        TryEnableCurrentProcessPrivilege(Advapi32.SE_TCB_NAME);
        bool queried;
        SafeKernelHandle wtsToken;
        try
        {
            queried = Wtsapi32.WTSQueryUserToken(sessionId, out wtsToken);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return false;
        }

        using (wtsToken)
        {
            if (!queried || wtsToken.IsInvalid)
            {
                return false;
            }

            return TryDuplicateAsNonElevatedImpersonationToken(
                wtsToken,
                out impersonationToken,
                out interactiveUserSid);
        }
    }

    private static bool TryAcquireCurrentProcessNonElevatedImpersonationToken(
        out SafeAccessTokenHandle? impersonationToken,
        out string? currentUserSid)
    {
        impersonationToken = null;
        currentUserSid = null;

        if (Advapi32.OpenProcessToken(
                Kernel32.GetCurrentProcess(),
                Advapi32.TOKEN_DUPLICATE | Advapi32.TOKEN_QUERY,
                out nint rawSelfToken) == 0
            || rawSelfToken == nint.Zero)
        {
            return false;
        }

        using var selfToken = new SafeKernelHandle(rawSelfToken, ownsHandle: true);
        return TryDuplicateAsNonElevatedImpersonationToken(
            selfToken,
            out impersonationToken,
            out currentUserSid);
    }

    private static bool TryDuplicateAsNonElevatedImpersonationToken(
        SafeKernelHandle sourceToken,
        out SafeAccessTokenHandle? impersonationToken,
        out string? tokenUserSid)
    {
        impersonationToken = null;
        tokenUserSid = null;

        if (sourceToken.IsInvalid)
        {
            return false;
        }

        string? sid = TryExtractUserSidFromToken(sourceToken);
        if (!IsStandardUserSid(sid))
        {
            return false;
        }

        if (!TryIsTokenElevated(sourceToken, out bool isElevated))
        {
            return false;
        }

        if (!isElevated)
        {
            if (TryDuplicateAsImpersonationToken(sourceToken, out impersonationToken))
            {
                tokenUserSid = sid;
                return true;
            }

            return false;
        }

        SafeKernelHandle? linkedToken = null;
        SafeKernelHandle? luaToken = null;
        try
        {
            // 1. Prefer TokenLinkedToken when available at SecurityImpersonation level
            //    (succeeds under LocalSystem with SeTcbPrivilege for UAC split-token users).
            if (TryGetLinkedToken(sourceToken, out linkedToken)
                && linkedToken is not null
                && string.Equals(TryExtractUserSidFromToken(linkedToken), sid, StringComparison.OrdinalIgnoreCase)
                && TryIsTokenElevated(linkedToken, out bool linkedElevated)
                && !linkedElevated
                && TryDuplicateAsImpersonationToken(linkedToken, out impersonationToken))
            {
                tokenUserSid = sid;
                return true;
            }

            // 2. Fallback: CreateRestrictedToken(LUA_TOKEN) strips Administrators to DENY_ONLY and
            //    removes administrative privileges, returning a duplicable non-elevated primary token
            //    that works for elevated Admins without SeTcbPrivilege as well as Built-in Admin /
            //    UAC-disabled (EnableLUA=0) sessions.
            if (Advapi32.CreateRestrictedToken(
                    sourceToken.DangerousGetHandle(),
                    Advapi32.LUA_TOKEN,
                    disableSidCount: 0,
                    sidsToDisable: nint.Zero,
                    deletePrivilegeCount: 0,
                    privilegesToDelete: nint.Zero,
                    restrictedSidCount: 0,
                    sidsToRestrict: nint.Zero,
                    out nint rawLuaToken) != 0
                && rawLuaToken != nint.Zero)
            {
                luaToken = new SafeKernelHandle(rawLuaToken, ownsHandle: true);
                if (string.Equals(TryExtractUserSidFromToken(luaToken), sid, StringComparison.OrdinalIgnoreCase)
                    && TryIsTokenElevated(luaToken, out bool luaElevated)
                    && !luaElevated
                    && TryDuplicateAsImpersonationToken(luaToken, out impersonationToken))
                {
                    tokenUserSid = sid;
                    return true;
                }
            }

            return false;
        }
        finally
        {
            luaToken?.Dispose();
            linkedToken?.Dispose();
        }
    }

    private static bool TryDuplicateAsImpersonationToken(
        SafeKernelHandle tokenHandle,
        out SafeAccessTokenHandle? impersonationToken)
    {
        impersonationToken = null;
        if (Advapi32.DuplicateTokenEx(
                tokenHandle.DangerousGetHandle(),
                Advapi32.TOKEN_IMPERSONATE | Advapi32.TOKEN_QUERY,
                nint.Zero,
                Advapi32.SecurityImpersonation,
                Advapi32.TokenImpersonation,
                out nint rawImpersonationToken) == 0
            || rawImpersonationToken == nint.Zero)
        {
            return false;
        }

        impersonationToken = new SafeAccessTokenHandle(rawImpersonationToken);
        return true;
    }

    private static bool IsCurrentProcessElevatedFailClosed()
    {
        if (Advapi32.OpenProcessToken(
                Kernel32.GetCurrentProcess(),
                Advapi32.TOKEN_QUERY,
                out nint rawSelfToken) == 0
            || rawSelfToken == nint.Zero)
        {
            return true;
        }

        using var selfToken = new SafeKernelHandle(rawSelfToken, ownsHandle: true);
        return !TryIsTokenElevated(selfToken, out bool isElevated) || isElevated;
    }

    private static unsafe bool TryIsTokenElevated(SafeKernelHandle tokenHandle, out bool isElevated)
    {
        isElevated = true;
        uint elevation = 0;
        if (Advapi32.GetTokenInformation(
                tokenHandle,
                Advapi32.TokenElevation,
                &elevation,
                sizeof(uint),
                out uint returned) == 0
            || returned < sizeof(uint))
        {
            return false;
        }

        isElevated = elevation != 0;
        return true;
    }

    private static unsafe bool TryGetLinkedToken(SafeKernelHandle tokenHandle, out SafeKernelHandle? linkedToken)
    {
        linkedToken = null;
        nint rawLinked = nint.Zero;
        if (Advapi32.GetTokenInformation(
                tokenHandle,
                Advapi32.TokenLinkedToken,
                &rawLinked,
                (uint)sizeof(nint),
                out uint returned) == 0
            || returned < (uint)sizeof(nint)
            || rawLinked == nint.Zero)
        {
            return false;
        }

        linkedToken = new SafeKernelHandle(rawLinked, ownsHandle: true);
        return true;
    }

    private static string? TryResolveUserProfileImagePath(string userSid)
    {
        try
        {
            using RegistryKey? profileKey = Registry.LocalMachine.OpenSubKey(
                $@"{ProfileListRegistryPath}\{userSid.Trim()}",
                writable: false);
            string? rawPath = profileKey?.GetValue("ProfileImagePath") as string;
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                return null;
            }

            return Environment.ExpandEnvironmentVariables(rawPath.Trim());
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return null;
        }
    }

    private static void DeleteDirectoryTreeRefusingReparsePoints(string rootDir)
    {
        if (string.IsNullOrWhiteSpace(rootDir) || !Directory.Exists(rootDir))
        {
            return;
        }

        try
        {
            if ((File.GetAttributes(rootDir) & FileAttributes.ReparsePoint) != 0)
            {
                return;
            }

            foreach (string entry in Directory.EnumerateFileSystemEntries(rootDir))
            {
                FileAttributes attrs;
                try
                {
                    attrs = File.GetAttributes(entry);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    continue;
                }

                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    continue;
                }

                if ((attrs & FileAttributes.Directory) != 0)
                {
                    DeleteDirectoryTreeRefusingReparsePoints(entry);
                }
                else
                {
                    TryDeleteNonReparseFile(entry);
                }
            }

            if ((File.GetAttributes(rootDir) & FileAttributes.ReparsePoint) == 0)
            {
                Directory.Delete(rootDir, recursive: false);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best-effort non-reparse user cleanup.
        }
    }

    private static void TryDeleteNonReparseFile(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return;
        }

        try
        {
            FileAttributes attrs = File.GetAttributes(filePath);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                return;
            }

            if ((attrs & FileAttributes.ReadOnly) != 0)
            {
                File.SetAttributes(filePath, attrs & ~FileAttributes.ReadOnly);
            }

            File.Delete(filePath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best-effort file deletion.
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

        bool isElevated = PipeSecurityHelper.IsCurrentProcessElevatedAdmin();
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
        if (PipeSecurityHelper.IsCurrentProcessElevatedAdmin()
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

    private static async Task TerminateOrphanedSandvisorVmsBestEffortAsync(CancellationToken cancellationToken)
    {
        try
        {
            using var vmCleanupCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            vmCleanupCts.CancelAfter(TimeSpan.FromSeconds(15));
            var hcs = new HcsComputeManager();
            IReadOnlyList<HcsComputeSystemSummary> vms = await hcs
                .EnumerateSandvisorVmsAsync(vmCleanupCts.Token)
                .ConfigureAwait(false);

            for (int i = 0; i < vms.Count; i++)
            {
                string? vmId = vms[i].Id;
                if (string.IsNullOrWhiteSpace(vmId))
                {
                    continue;
                }

                try
                {
                    using SafeHcsSystemHandle handle = hcs.OpenVm(vmId);
                    await hcs.TerminateVmAsync(handle, vmId, vmCleanupCts.Token).ConfigureAwait(false);
                    SetupDiagnosticLog.Info($"Terminated orphaned Sandvisor VM '{vmId}' during uninstall.");
                }
                catch (Exception ex) when (ex is HcsOperationException
                    or DllNotFoundException
                    or EntryPointNotFoundException
                    or BadImageFormatException
                    or Win32Exception
                    or UnauthorizedAccessException
                    or OperationCanceledException)
                {
                    SetupDiagnosticLog.Warning($"Best-effort termination skipped for VM '{vmId}' during uninstall: {ex.Message}");
                }
            }
        }
        catch (Exception ex) when (ex is HcsOperationException
            or DllNotFoundException
            or EntryPointNotFoundException
            or BadImageFormatException
            or Win32Exception
            or UnauthorizedAccessException
            or OperationCanceledException)
        {
            SetupDiagnosticLog.Warning($"Best-effort orphan VM cleanup skipped during uninstall: {ex.Message}");
        }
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

    public static bool ReadPersistedContextMenuPreference() =>
        ReadPersistedContextMenuPreference(ResolveEffectiveDataRoots(), ResolveTargetUserSidForState());

    public static bool ReadMachineWideContextMenuPreference() =>
        ReadMachineWideContextMenuPreference(ResolveEffectiveDataRoots());

    internal static bool ReadMachineWideContextMenuPreference(IReadOnlyList<string> dataRoots)
    {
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
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                if (TryGetPropertyIgnoreCase(doc.RootElement, "settings", out JsonElement settingsEl)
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

    internal static bool ReadPersistedContextMenuPreference(
        IReadOnlyList<string> dataRoots,
        string? targetUserSid)
    {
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
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                if (TryGetUserOverridePropertyIgnoreCase(
                        doc.RootElement,
                        targetUserSid,
                        "modernContextMenuInstalled",
                        out JsonElement userMenuEl)
                    && userMenuEl.ValueKind is JsonValueKind.True or JsonValueKind.False)
                {
                    return userMenuEl.GetBoolean();
                }

                if (TryGetPropertyIgnoreCase(doc.RootElement, "settings", out JsonElement settingsEl)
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
            dwFlags = Advapi32.STARTF_USESHOWWINDOW,
            wShowWindow = hideWindow ? Advapi32.SW_HIDE : Advapi32.SW_SHOWNORMAL,
        };

        uint creationFlags = hideWindow ? Advapi32.CREATE_NO_WINDOW : 0u;
        bool isSilentTrayLaunch = !string.IsNullOrWhiteSpace(arguments)
            && string.Equals(arguments.Trim(), "--tray", StringComparison.OrdinalIgnoreCase);
        if (!hideWindow && !isSilentTrayLaunch)
        {
            _ = ForegroundWindowHelper.TryAllowAnySetForegroundWindow();
        }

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

    private static void PreCreateUpdatesStagingRootBestEffort()
    {
        try
        {
            DirectoryAclHelper.EnsureInstallReadableDirectoryRootAtomically(
                SandvisorConstants.DefaultUpdatesStagingRoot,
                recurseSubtree: false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            SetupDiagnosticLog.Warning(
                $"Pre-creating hardened updates staging root '{SandvisorConstants.DefaultUpdatesStagingRoot}' failed; Sandvisor.Service will retry on update staging: {ex.Message}");
        }
    }

    private static async Task<IReadOnlyList<string>> StagePayloadAsync(
        string? payloadDirectory,
        string stagingDir,
        bool isUpdate,
        CancellationToken cancellationToken)
    {
        if (!string.IsNullOrWhiteSpace(payloadDirectory))
        {
            string setupExePath = Environment.ProcessPath ?? string.Empty;
            bool allowExternalPayload = !isUpdate
                && !HasEmbeddedPayload()
                && !string.IsNullOrWhiteSpace(setupExePath)
                && AuthenticodeVerifier.GetBinarySignatureState(setupExePath) == BinarySignatureState.ConfirmedUnsigned;
            if (!allowExternalPayload)
            {
                throw new UnauthorizedAccessException(
                    "External '--payload' directories are not permitted for signed, update, or payload-embedded installers.");
            }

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
        }
        else if (!string.IsNullOrWhiteSpace(sourcePayloadDirectory))
        {
            // For dev --payload <dir> without manifest.sha256, verify staged files match source hashes byte-for-byte.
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

        VerifyStagedServicePublisherIfSetupSigned(stagingDir);
    }

    private static void VerifyStagedServicePublisherIfSetupSigned(string stagingDir)
    {
        string setupExePath = Environment.ProcessPath ?? string.Empty;
        if (string.IsNullOrWhiteSpace(setupExePath))
        {
            return;
        }

        BinarySignatureState setupState = AuthenticodeVerifier.GetBinarySignatureState(
            setupExePath,
            out string? setupThumbprint);
        if (setupState == BinarySignatureState.ConfirmedUnsigned)
        {
            return;
        }

        if (setupState == BinarySignatureState.VerificationError || string.IsNullOrEmpty(setupThumbprint))
        {
            throw new UnauthorizedAccessException(
                "Unable to verify the Authenticode signature of the running Sandvisor installer.");
        }

        string stagedServicePath = Path.Combine(stagingDir, "Sandvisor.Service.exe");
        if (!File.Exists(stagedServicePath))
        {
            return;
        }

        string? stagedServiceThumbprint = AuthenticodeVerifier.TryGetSignerThumbprint(stagedServicePath);
        if (string.IsNullOrEmpty(stagedServiceThumbprint)
            || !string.Equals(stagedServiceThumbprint, setupThumbprint, StringComparison.OrdinalIgnoreCase))
        {
            throw new UnauthorizedAccessException(
                "Staged Sandvisor.Service.exe Authenticode signature does not match the running Sandvisor installer.");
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
        await StopProcessesByNameAsync(CliProcessName, currentPid, filterInstallDir: normalizedInstallDir, cancellationToken)
            .ConfigureAwait(false);
        await StopProcessesByNameAsync(LegacyCliProcessName, currentPid, filterInstallDir: normalizedInstallDir, cancellationToken)
            .ConfigureAwait(false);

        if (!string.IsNullOrWhiteSpace(additionalInstallDir))
        {
            string normalizedAdditionalDir = EnsureTrailingSeparator(Path.GetFullPath(additionalInstallDir));
            if (!string.Equals(normalizedAdditionalDir, normalizedInstallDir, StringComparison.OrdinalIgnoreCase))
            {
                await StopProcessesByNameAsync(
                    CliProcessName,
                    currentPid,
                    filterInstallDir: normalizedAdditionalDir,
                    cancellationToken).ConfigureAwait(false);
                await StopProcessesByNameAsync(
                    LegacyCliProcessName,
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

    internal static void BackupExistingBinaries(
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

        for (int i = 0; i < s_obsoleteRootRelativePaths.Length; i++)
        {
            candidateRelativePaths.Add(s_obsoleteRootRelativePaths[i]);
        }

        candidateRelativePaths.Add(InstalledSetupFileName);
        candidateRelativePaths.Add(LegacyCliAliasFileName);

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

    internal static void DeployStagedFiles(
        string stagingDir,
        string installDir,
        IReadOnlyList<string> stagedRelativePaths,
        List<string> deployedRelativePaths)
    {
        string? currentExe = Environment.ProcessPath is not null ? Path.GetFullPath(Environment.ProcessPath) : null;
        bool deployedCanonicalCli = false;
        bool stagedLegacyCliAlias = false;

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

            if (string.Equals(relativePath, CliExecutableFileName, StringComparison.OrdinalIgnoreCase))
            {
                deployedCanonicalCli = true;
            }
            else if (string.Equals(relativePath, LegacyCliAliasFileName, StringComparison.OrdinalIgnoreCase))
            {
                stagedLegacyCliAlias = true;
            }
        }

        if (deployedCanonicalCli && !stagedLegacyCliAlias)
        {
            _ = EnsureCliCompatibilityAlias(installDir, deployedRelativePaths);
        }
    }

    internal static bool EnsureCliCompatibilityAlias(
        string installDir,
        List<string> deployedRelativePaths,
        Func<string, string, int>? hardLinkCreator = null,
        int maxLockRetryAttempts = DefaultHardLinkLockRetryAttempts,
        int retryDelayMs = DefaultHardLinkLockRetryDelayMs)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(installDir);
        ArgumentNullException.ThrowIfNull(deployedRelativePaths);

        string canonicalCliPath = Path.Combine(installDir, CliExecutableFileName);
        if (!File.Exists(canonicalCliPath))
        {
            throw new FileNotFoundException(
                $"Canonical CLI binary '{CliExecutableFileName}' was not found in '{installDir}'.",
                canonicalCliPath);
        }

        string legacyAliasPath = Path.Combine(installDir, LegacyCliAliasFileName);
        try
        {
            FileAttributes existingAttributes = File.GetAttributes(legacyAliasPath);
            if ((existingAttributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new UnauthorizedAccessException(
                    $"Refusing to overwrite reparse point at '{legacyAliasPath}'.");
            }

            if ((existingAttributes & FileAttributes.Directory) != 0)
            {
                throw new IOException(
                    $"Cannot create CLI compatibility alias '{legacyAliasPath}' because a directory exists at that path.");
            }

            if ((existingAttributes & FileAttributes.ReadOnly) != 0)
            {
                File.SetAttributes(legacyAliasPath, existingAttributes & ~FileAttributes.ReadOnly);
            }

            File.Delete(legacyAliasPath);
        }
        catch (FileNotFoundException)
        {
            // Expected when no pre-existing alias remains after backup.
        }
        catch (DirectoryNotFoundException)
        {
            // Expected when no pre-existing alias remains after backup.
        }

        if (!ContainsPathIgnoreCase(deployedRelativePaths, LegacyCliAliasFileName))
        {
            deployedRelativePaths.Add(LegacyCliAliasFileName);
        }

        Func<string, string, int> createLink = hardLinkCreator ?? CreateHardLinkWin32;
        int attempts = Math.Max(1, maxLockRetryAttempts);
        for (int attempt = 0; attempt < attempts; attempt++)
        {
            int win32Error = createLink(legacyAliasPath, canonicalCliPath);
            if (win32Error == 0)
            {
                return true;
            }

            if (win32Error is Kernel32.ERROR_INVALID_FUNCTION or Kernel32.ERROR_NOT_SUPPORTED)
            {
                SetupDiagnosticLog.Info(string.Create(
                    CultureInfo.InvariantCulture,
                    $"Hard links are not supported in '{installDir}' (Win32 error {win32Error}); copying '{LegacyCliAliasFileName}' from '{CliExecutableFileName}'."));

                CopyFileAtomically(canonicalCliPath, legacyAliasPath, installDir);
                return false;
            }

            bool isTransientLock = win32Error is Kernel32.ERROR_SHARING_VIOLATION
                or Kernel32.ERROR_LOCK_VIOLATION
                or Kernel32.ERROR_ACCESS_DENIED;
            if (isTransientLock && attempt + 1 < attempts)
            {
                if (retryDelayMs > 0)
                {
                    Thread.Sleep(retryDelayMs);
                }

                continue;
            }

            throw new Win32Exception(
                win32Error,
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Failed to create CLI compatibility alias '{legacyAliasPath}' linked to '{canonicalCliPath}' (Win32 error {win32Error})."));
        }

        throw new InvalidOperationException(
            $"Failed to create CLI compatibility alias '{legacyAliasPath}' linked to '{canonicalCliPath}'.");
    }

    private static int CreateHardLinkWin32(string linkPath, string targetPath)
    {
        if (Kernel32.CreateHardLinkW(linkPath, targetPath, nint.Zero) != 0)
        {
            return 0;
        }

        int error = Marshal.GetLastPInvokeError();
        return error != 0 ? error : Kernel32.ERROR_GEN_FAILURE;
    }

    private static void CopyFileAtomically(string sourcePath, string destinationPath, string directory)
    {
        string tempCopyPath = Path.Combine(directory, $".{LegacyCliAliasFileName}.{Guid.NewGuid():N}.tmp");
        try
        {
            File.Copy(sourcePath, tempCopyPath, overwrite: true);
            File.Move(tempCopyPath, destinationPath, overwrite: true);
        }
        finally
        {
            try
            {
                if (File.Exists(tempCopyPath))
                {
                    File.Delete(tempCopyPath);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Best-effort cleanup of staging copy.
            }
        }
    }

    private static bool ContainsPathIgnoreCase(List<string> paths, string candidate)
    {
        for (int i = 0; i < paths.Count; i++)
        {
            if (string.Equals(paths[i], candidate, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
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

        ReleaseShellExtensionLocks(installDir, previousInstallDir: null);

        if (!RollbackFiles(installDir, rollbackDir, deployedRelativePaths, backedUpRelativePaths))
        {
            succeeded = false;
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

    internal static bool RollbackFiles(
        string installDir,
        string rollbackDir,
        IReadOnlyList<string> deployedRelativePaths,
        IReadOnlyList<string> backedUpRelativePaths)
    {
        bool succeeded = true;
        string normalizedInstallDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(installDir));
        string installDirWithSeparator = EnsureTrailingSeparator(normalizedInstallDir);
        var candidateCleanupDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < deployedRelativePaths.Count; i++)
        {
            string deployedPath = Path.Combine(installDir, deployedRelativePaths[i]);
            string? deployedParent = Path.GetDirectoryName(Path.GetFullPath(deployedPath));
            if (!string.IsNullOrWhiteSpace(deployedParent))
            {
                candidateCleanupDirs.Add(Path.TrimEndingDirectorySeparator(deployedParent));
            }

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

        // Remove newly created subdirectories (e.g., ShellExt\) left empty after restoring prior files.
        List<string> orderedCleanupDirs = [.. candidateCleanupDirs];
        orderedCleanupDirs.Sort(static (a, b) => b.Length.CompareTo(a.Length));
        for (int i = 0; i < orderedCleanupDirs.Count; i++)
        {
            string current = orderedCleanupDirs[i];
            while (current.StartsWith(installDirWithSeparator, StringComparison.OrdinalIgnoreCase)
                && !string.Equals(current, normalizedInstallDir, StringComparison.OrdinalIgnoreCase))
            {
                if (!Directory.Exists(current) || DirectoryAclHelper.IsDirectoryReparsePoint(current))
                {
                    break;
                }

                try
                {
                    Directory.Delete(current, recursive: false);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    break;
                }

                string? parent = Path.GetDirectoryName(current);
                if (string.IsNullOrWhiteSpace(parent))
                {
                    break;
                }

                current = Path.TrimEndingDirectorySeparator(parent);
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
        key.SetValue("URLInfoAbout", ProjectUrl, RegistryValueKind.String);
        key.SetValue("HelpLink", HelpUrl, RegistryValueKind.String);
        key.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd", CultureInfo.InvariantCulture), RegistryValueKind.String);
        key.SetValue("EstimatedSize", estimatedSizeKb, RegistryValueKind.DWord);
        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
    }

    private static void UnregisterUninstallEntry()
    {
        Registry.LocalMachine.DeleteSubKeyTree(UninstallRegistryPath, throwOnMissingSubKey: false);
    }

    private static void RegisterAppPaths(string installDir)
    {
        RegisterSingleAppPath(CliExecutableFileName, Path.Combine(installDir, CliExecutableFileName), installDir);
        RegisterSingleAppPath(LegacyCliAliasFileName, Path.Combine(installDir, LegacyCliAliasFileName), installDir);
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
        Registry.LocalMachine.DeleteSubKeyTree($@"{AppPathsBasePath}\{CliExecutableFileName}", throwOnMissingSubKey: false);
        Registry.LocalMachine.DeleteSubKeyTree($@"{AppPathsBasePath}\{LegacyCliAliasFileName}", throwOnMissingSubKey: false);
        Registry.LocalMachine.DeleteSubKeyTree($@"{AppPathsBasePath}\Sandvisor.App.exe", throwOnMissingSubKey: false);
    }

    private static void RegisterToastIdentity(string installDir)
    {
        string appExePath = Path.Combine(installDir, "Sandvisor.App.exe");
        string? iconPath = WindowsToastIdentity.ResolveToastIconPath(appExePath);
        WindowsToastIdentity.UnregisterLoadedUsers();
        WindowsToastIdentity.Register(appExePath, iconPath, Registry.LocalMachine);
    }

    private static void RegisterAutoStartRunEntry(string installDir, bool isExistingInstall, bool enableAutoStart)
    {
        bool enableOnFreshInstall = enableAutoStart && ModernContextMenuRegistrar.IsSupportedOnCurrentOs;
        RegistryKey? ownedUserHive = null;
        try
        {
            RegistryKey? targetUserHive = TryResolveTargetUserRegistryHive(out ownedUserHive);
            AutoStartRegistryHelper.MigrateOrConfigureForUser(
                installDirectory: installDir,
                isExistingInstall: isExistingInstall,
                enableAutoStartOnFreshInstall: enableOnFreshInstall,
                userRootHive: targetUserHive);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            SetupDiagnosticLog.Warning("Failed to update per-user sign-in auto-start registration.", ex);
        }
        finally
        {
            ownedUserHive?.Dispose();
        }
    }

    private static void SyncShellLanguagePreferenceFromState()
    {
        RegistryKey? ownedUserHive = null;
        try
        {
            RegistryKey? targetUserHive = TryResolveTargetUserRegistryHive(out ownedUserHive);
            if (targetUserHive is null)
            {
                return;
            }

            string? existingServiceBinaryPathName = ServiceControlManager.TryQueryExistingServiceConfig(
                out _,
                out string? binaryPathName)
                ? binaryPathName
                : null;
            string? customServiceRoot = ExtractDataRootFromServiceBinaryPath(existingServiceBinaryPathName);
            string stateDataRoot = TryNormalizeCandidateDataRoot(customServiceRoot, out string normalizedCustomRoot)
                ? normalizedCustomRoot
                : DefaultDataRoot;

            _ = SyncShellLanguagePreferenceFromState(targetUserHive, stateDataRoot);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            SetupDiagnosticLog.Warning("Failed to synchronize per-user Explorer context menu language preference.", ex);
        }
        finally
        {
            ownedUserHive?.Dispose();
        }
    }

    internal static bool SyncShellLanguagePreferenceFromState(
        RegistryKey? userRootHive,
        string stateDataRoot,
        string registryKeyPath = ShellLanguageRegistryHelper.RegistryPath,
        string? targetUserSid = null)
    {
        if (userRootHive is null || string.IsNullOrWhiteSpace(stateDataRoot))
        {
            return false;
        }

        string? effectiveSid = string.IsNullOrWhiteSpace(targetUserSid)
            ? ResolveTargetUserSidForState()
            : targetUserSid.Trim();
        string? uiLanguage = TryReadUiLanguageFromStateFile(stateDataRoot, effectiveSid);
        if (string.IsNullOrWhiteSpace(uiLanguage))
        {
            return false;
        }

        ShellLanguageRegistryHelper.WriteConfiguredLanguage(uiLanguage, userRootHive, registryKeyPath);
        return true;
    }

    private static void UnregisterAutoStartRunEntry()
    {
        _ = AutoStartRegistryHelper.TryRemoveLegacyMachineEntry();
        AutoStartRegistryHelper.RemoveFromCurrentAndLoadedUsers(includeCurrentUser: IsCurrentProcessStandardUser());
    }

    private static void UnregisterShellLanguagePreference()
    {
        ShellLanguageRegistryHelper.RemoveFromCurrentAndLoadedUsers(includeCurrentUser: IsCurrentProcessStandardUser());
    }

    private static bool IsCurrentProcessStandardUser()
    {
        try
        {
            return IsStandardUserSid(PipeSecurityHelper.GetCurrentUserSid());
        }
        catch (Exception ex) when (ex is Win32Exception or UnauthorizedAccessException or InvalidOperationException)
        {
            return false;
        }
    }

    private static RegistryKey? TryResolveTargetUserRegistryHive(out RegistryKey? ownedHive)
    {
        ownedHive = null;

        string? interactiveSid = TryGetInteractiveDesktopUserSid();
        if (IsStandardUserSid(interactiveSid))
        {
            try
            {
                ownedHive = Registry.Users.OpenSubKey(interactiveSid!.Trim(), writable: true);
                if (ownedHive is not null)
                {
                    return ownedHive;
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                // Fall back to HKCU below if the current process belongs to a standard user.
            }
        }

        try
        {
            if (IsStandardUserSid(PipeSecurityHelper.GetCurrentUserSid()))
            {
                return Registry.CurrentUser;
            }
        }
        catch (Exception ex) when (ex is Win32Exception or UnauthorizedAccessException or InvalidOperationException)
        {
        }

        return null;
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
        if (normalizedTarget.IndexOfAny([';', '%', '"']) >= 0)
        {
            throw new ArgumentException("Install path cannot contain PATH delimiters or environment expansion characters.");
        }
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

    private static async Task RemoveModernContextMenuAllUsersBestEffortAsync(
        string installDir,
        CancellationToken cancellationToken)
    {
        await RunContextMenuCommandAsync(installDir, install: false, cancellationToken).ConfigureAwait(false);
        (bool allUsersRemoved, string? allUsersError) = await Task.Run(
            static () => new ModernContextMenuRegistrar().Uninstall(allUsers: true),
            cancellationToken).ConfigureAwait(false);
        if (!allUsersRemoved)
        {
            SetupDiagnosticLog.Warning(
                $"Machine-wide removal of {ModernContextMenuRegistrar.PackageName} sparse package reported an error: {allUsersError ?? "unknown error"}.");
        }
    }

    internal static string? ResolveContextMenuCliPath(string installDir, bool install)
    {
        string canonicalCli = Path.Combine(installDir, CliExecutableFileName);
        if (File.Exists(canonicalCli))
        {
            return canonicalCli;
        }

        // Cross-release uninstall migration boundary: allow vNext Setup to run uninstall-menu
        // cleanly against an existing v1.x installation that only has sandvisor-cli.exe.
        if (!install)
        {
            string legacyCli = Path.Combine(installDir, LegacyCliAliasFileName);
            if (File.Exists(legacyCli))
            {
                return legacyCli;
            }
        }

        return null;
    }

    private static async Task RunContextMenuCommandAsync(
        string installDir,
        bool install,
        CancellationToken cancellationToken)
    {
        string? cliExe = ResolveContextMenuCliPath(installDir, install);
        if (cliExe is null)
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
        ReleaseShellExtensionLocksInDirectory(installDir);

        if (!string.IsNullOrWhiteSpace(previousInstallDir)
            && !string.Equals(previousInstallDir, installDir, StringComparison.OrdinalIgnoreCase))
        {
            ReleaseShellExtensionLocksInDirectory(previousInstallDir);
        }
    }

    private static void ReleaseShellExtensionLocksInDirectory(string installDirectory)
    {
        // Release locks on both the isolated ShellExt\ path (current) and the legacy install-root path (<= v1.5.0).
        ShellExtensionLockReleaser.ReleaseDllHostLocksBestEffort(
            Path.Combine(
                installDirectory,
                ModernContextMenuRegistrar.ShellExtDirectoryName,
                ModernContextMenuRegistrar.ShellExtDllFileName));
        ShellExtensionLockReleaser.ReleaseDllHostLocksBestEffort(
            Path.Combine(installDirectory, ModernContextMenuRegistrar.ShellExtDllFileName));
    }

    internal static async Task<bool> DeleteDirectoryWithRetryAsync(
        string path,
        bool allowRebootFallback,
        CancellationToken cancellationToken,
        int retryDelayMs = 500,
        Action<string>? scheduleRebootDelete = null)
    {
        if (!Directory.Exists(path) || DirectoryAclHelper.IsDirectoryReparsePoint(path))
        {
            return false;
        }

        Action<string> scheduleDelete = scheduleRebootDelete
            ?? (static target => _ = Kernel32.MoveFileExW(target, null, Kernel32.MOVEFILE_DELAY_UNTIL_REBOOT));

        var safeEnumOptions = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            AttributesToSkip = FileAttributes.ReparsePoint,
            IgnoreInaccessible = true,
        };

        Exception? lastError = null;
        for (int attempt = 0; attempt < 10; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                ClearReadOnlyAttributes(path);
                Directory.Delete(path, recursive: true);
                return false;
            }
            catch (DirectoryNotFoundException)
            {
                return false;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                lastError = ex;
                if (attempt < 9 && retryDelayMs > 0)
                {
                    await Task.Delay(retryDelayMs, cancellationToken).ConfigureAwait(false);
                }
            }
        }

        if (!allowRebootFallback)
        {
            if (lastError is not null)
            {
                ExceptionDispatchInfo.Capture(lastError).Throw();
            }

            Directory.Delete(path, recursive: true);
            return false;
        }

        bool usedRebootFallback = false;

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
                scheduleDelete(file);
                usedRebootFallback = true;
            }
        }

        usedRebootFallback |= DeleteOrScheduleSubdirectoriesForReboot(path, scheduleDelete);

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
            scheduleDelete(path);
            usedRebootFallback = true;
        }

        return usedRebootFallback;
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

                _ = DeleteOrScheduleSubdirectoriesForReboot(
                    path,
                    static target => _ = Kernel32.MoveFileExW(target, null, Kernel32.MOVEFILE_DELAY_UNTIL_REBOOT));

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

    private static bool DeleteOrScheduleSubdirectoriesForReboot(
        string rootPath,
        Action<string> scheduleRebootDelete)
    {
        if (DirectoryAclHelper.IsDirectoryReparsePoint(rootPath))
        {
            return false;
        }

        var safeEnumOptions = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            AttributesToSkip = FileAttributes.ReparsePoint,
            IgnoreInaccessible = true,
        };

        var subdirectories = new List<string>(Directory.EnumerateDirectories(rootPath, "*", safeEnumOptions));
        subdirectories.Sort(static (left, right) => right.Length.CompareTo(left.Length));
        bool scheduledAny = false;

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
                    scheduleRebootDelete(dir);
                    scheduledAny = true;
                }
            }
        }

        return scheduledAny;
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

            await PersistModernContextMenuDisabledAsync(dataRoot, targetUserSid: null, cancellationToken).ConfigureAwait(false);
            updatedAnyExistingState = true;
        }

        if (!updatedAnyExistingState)
        {
            string primaryRoot = dataRoots[0];
            if (!string.IsNullOrWhiteSpace(primaryRoot) && !DirectoryAclHelper.IsDirectoryReparsePoint(primaryRoot))
            {
                await PersistModernContextMenuDisabledAsync(primaryRoot, targetUserSid: null, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private static async Task PersistModernContextMenuDisabledAsync(
        string dataRoot,
        string? targetUserSid = null,
        CancellationToken cancellationToken = default)
    {
        try
        {
            using var configStore = new SandvisorConfigStore(dataRoot);
            SandvisorStateDocument state = await configStore.GetStateAsync(cancellationToken)
                .ConfigureAwait(false);
            string? effectiveSid = string.IsNullOrWhiteSpace(targetUserSid)
                ? ResolveTargetUserSidForState()
                : targetUserSid.Trim();
            bool userHasOverride = !string.IsNullOrWhiteSpace(effectiveSid)
                && state.TryGetUserSettingsOverride(effectiveSid, out UserSettingsOverride? userOv)
                && userOv?.ModernContextMenuInstalled is not null;

            if (state.Settings.ModernContextMenuInstalled || userHasOverride || !File.Exists(configStore.StateFilePath))
            {
                Dictionary<string, UserSettingsOverride>? updatedUserSettings = state.UserSettings;
                if (userHasOverride && updatedUserSettings is not null && !string.IsNullOrWhiteSpace(effectiveSid))
                {
                    updatedUserSettings = new Dictionary<string, UserSettingsOverride>(updatedUserSettings, StringComparer.OrdinalIgnoreCase);
                    if (updatedUserSettings.TryGetValue(effectiveSid, out UserSettingsOverride? existingOv))
                    {
                        UserSettingsOverride cleared = existingOv with { ModernContextMenuInstalled = null };
                        if (cleared.IsEmpty())
                        {
                            updatedUserSettings.Remove(effectiveSid);
                        }
                        else
                        {
                            updatedUserSettings[effectiveSid] = cleared;
                        }
                    }

                    if (updatedUserSettings.Count == 0)
                    {
                        updatedUserSettings = null;
                    }
                }

                SandvisorStateDocument updated = state with
                {
                    Settings = state.Settings with { ModernContextMenuInstalled = false },
                    UserSettings = updatedUserSettings,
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

    private static string? ResolveTargetUserSidForState() =>
        TryGetInteractiveDesktopUserSid() ?? PipeSecurityHelper.GetCurrentUserSid();

    private static string? TryReadDataRootPathFromStateFile(string dataRoot) =>
        TryReadSettingsStringFromStateFile(dataRoot, "dataRootPath", targetUserSid: null);

    internal static string? TryReadUiLanguageFromStateFile(string dataRoot, string? targetUserSid = null) =>
        TryReadSettingsStringFromStateFile(dataRoot, "uiLanguage", targetUserSid ?? ResolveTargetUserSidForState());

    private static string? TryReadSettingsStringFromStateFile(
        string dataRoot,
        string propertyName,
        string? targetUserSid)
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
                    $"Skipping state file '{stateFilePath}' while reading setting '{propertyName}' because it is a reparse point.");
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

            if (!string.IsNullOrWhiteSpace(targetUserSid)
                && TryGetUserOverridePropertyIgnoreCase(document.RootElement, targetUserSid, propertyName, out JsonElement userVal)
                && userVal.ValueKind == JsonValueKind.String)
            {
                string? userValue = userVal.GetString();
                if (!string.IsNullOrWhiteSpace(userValue))
                {
                    return userValue;
                }
            }

            if (!TryGetPropertyIgnoreCase(document.RootElement, "settings", out JsonElement settingsElement)
                || settingsElement.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            if (!TryGetPropertyIgnoreCase(settingsElement, propertyName, out JsonElement valueElement)
                || valueElement.ValueKind != JsonValueKind.String)
            {
                return null;
            }

            return valueElement.GetString();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            SetupDiagnosticLog.Warning(
                $"Unable to inspect '{stateFilePath}' while reading setting '{propertyName}'.",
                ex);
            return null;
        }
    }

    private static bool TryGetUserOverridePropertyIgnoreCase(
        JsonElement rootElement,
        string? targetUserSid,
        string propertyName,
        out JsonElement value)
    {
        value = default;
        if (string.IsNullOrWhiteSpace(targetUserSid)
            || !TryGetPropertyIgnoreCase(rootElement, "userSettings", out JsonElement userSettingsEl)
            || userSettingsEl.ValueKind != JsonValueKind.Object
            || !TryGetPropertyIgnoreCase(userSettingsEl, targetUserSid.Trim(), out JsonElement userOverrideEl)
            || userOverrideEl.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        return TryGetPropertyIgnoreCase(userOverrideEl, propertyName, out value);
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
