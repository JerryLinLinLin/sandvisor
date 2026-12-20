using System.Security;
using Microsoft.Win32;

namespace Sandvisor.Core.Shell;

/// <summary>
/// Manages per-user Windows sign-in auto-start registration under
/// <c>HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Sandvisor</c>,
/// honors Windows <c>Explorer\StartupApproved\Run</c> disable flags,
/// and migrates or cleans up legacy machine-wide <c>HKLM\...\Run\Sandvisor</c> entries.
/// </summary>
public static class AutoStartRegistryHelper
{
    public const string RunRegistryPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    public const string StartupApprovedRunRegistryPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    public const string ValueName = "Sandvisor";
    public const string AppExecutableFileName = "Sandvisor.App.exe";
    public const string TrayArgument = "--tray";

    public static string BuildRunCommand(string installDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(installDirectory);

        string normalizedDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(installDirectory.Trim().Trim('"')));
        string appExePath = Path.Combine(normalizedDir, AppExecutableFileName);
        return $"\"{appExePath}\" {TrayArgument}";
    }

    public static bool IsEnabled(
        RegistryKey? rootHive = null,
        string runKeyPath = RunRegistryPath,
        string? startupApprovedRunKeyPath = null)
    {
        if (string.IsNullOrWhiteSpace(TryGetCommand(rootHive, runKeyPath)))
        {
            return false;
        }

        string? approvedPath = ResolveStartupApprovedRunKeyPath(runKeyPath, startupApprovedRunKeyPath);
        if (approvedPath is not null && IsDisabledInStartupApproved(rootHive ?? Registry.CurrentUser, approvedPath))
        {
            return false;
        }

        return true;
    }

    public static string? TryGetCommand(RegistryKey? rootHive = null, string runKeyPath = RunRegistryPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(runKeyPath);

        RegistryKey targetHive = rootHive ?? Registry.CurrentUser;
        string normalizedPath = runKeyPath.Trim('\\');
        try
        {
            using RegistryKey? key = targetHive.OpenSubKey(normalizedPath, writable: false);
            return key?.GetValue(ValueName) as string;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return null;
        }
    }

    public static void SetEnabled(
        bool enabled,
        string installDirectory,
        RegistryKey? rootHive = null,
        string runKeyPath = RunRegistryPath,
        string? startupApprovedRunKeyPath = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(runKeyPath);

        RegistryKey targetHive = rootHive ?? Registry.CurrentUser;
        string normalizedPath = runKeyPath.Trim('\\');
        string? approvedPath = ResolveStartupApprovedRunKeyPath(runKeyPath, startupApprovedRunKeyPath);

        if (!enabled)
        {
            using RegistryKey? existingKey = targetHive.OpenSubKey(normalizedPath, writable: true);
            existingKey?.DeleteValue(ValueName, throwOnMissingValue: false);
            if (approvedPath is not null)
            {
                TryDeleteStartupApprovedEntryBestEffort(targetHive, approvedPath);
            }

            return;
        }

        WriteRunCommandValue(targetHive, normalizedPath, installDirectory);

        // Clear any stale Windows Task Manager / Startup Apps disabled entry so re-enabling
        // auto-start inside Sandvisor Settings takes effect immediately.
        if (approvedPath is not null)
        {
            TryDeleteStartupApprovedEntryBestEffort(targetHive, approvedPath);
        }
    }

    public static void Remove(
        RegistryKey? rootHive = null,
        string runKeyPath = RunRegistryPath,
        string? startupApprovedRunKeyPath = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(runKeyPath);

        RegistryKey targetHive = rootHive ?? Registry.CurrentUser;
        string normalizedPath = runKeyPath.Trim('\\');
        using RegistryKey? key = targetHive.OpenSubKey(normalizedPath, writable: true);
        key?.DeleteValue(ValueName, throwOnMissingValue: false);

        string? approvedPath = ResolveStartupApprovedRunKeyPath(runKeyPath, startupApprovedRunKeyPath);
        if (approvedPath is not null)
        {
            TryDeleteStartupApprovedEntryBestEffort(targetHive, approvedPath);
        }
    }

    public static bool TryRemoveLegacyMachineEntry(
        RegistryKey? machineHive = null,
        string runKeyPath = RunRegistryPath,
        string? startupApprovedRunKeyPath = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(runKeyPath);

        RegistryKey targetHive = machineHive ?? Registry.LocalMachine;
        string normalizedPath = runKeyPath.Trim('\\');
        string? approvedPath = ResolveStartupApprovedRunKeyPath(runKeyPath, startupApprovedRunKeyPath);
        try
        {
            using RegistryKey? key = targetHive.OpenSubKey(normalizedPath, writable: true);
            bool existed = false;
            if (key is not null)
            {
                existed = key.GetValue(ValueName) is not null;
                if (existed)
                {
                    key.DeleteValue(ValueName, throwOnMissingValue: false);
                }
            }

            if (approvedPath is not null)
            {
                TryDeleteStartupApprovedEntryBestEffort(targetHive, approvedPath);
            }

            return existed;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return false;
        }
    }

    /// <summary>
    /// Migrates any legacy <c>HKLM\...\Run\Sandvisor</c> entry to the target user's per-user
    /// <c>HKCU\...\Run\Sandvisor</c> key (deleting the legacy machine value only after per-user
    /// registration succeeds) and applies the fresh-install preference when no prior installation existed.
    /// If no user hive is available (e.g. unattended Session 0 upgrade), any existing legacy machine entry
    /// is preserved and updated to the current install directory so auto-start is never silently lost.
    /// </summary>
    public static void MigrateOrConfigureForUser(
        string installDirectory,
        bool isExistingInstall,
        bool enableAutoStartOnFreshInstall,
        RegistryKey? userRootHive,
        string userRunKeyPath = RunRegistryPath,
        RegistryKey? machineRootHive = null,
        string machineRunKeyPath = RunRegistryPath,
        string? userStartupApprovedRunKeyPath = null,
        string? machineStartupApprovedRunKeyPath = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(installDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(userRunKeyPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(machineRunKeyPath);

        RegistryKey effectiveMachineHive = machineRootHive ?? Registry.LocalMachine;
        bool hasLegacyMachineEntry = !string.IsNullOrWhiteSpace(
            TryGetCommand(effectiveMachineHive, machineRunKeyPath));

        if (userRootHive is null)
        {
            // Unattended Session 0 upgrade without a loaded user hive: preserve and update the
            // legacy machine entry path so existing auto-start users never silently lose tray startup.
            if (isExistingInstall && hasLegacyMachineEntry)
            {
                try
                {
                    WriteRunCommandValue(effectiveMachineHive, machineRunKeyPath.Trim('\\'), installDirectory);
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
                {
                    // Best-effort update of existing legacy HKLM path.
                }
            }

            return;
        }

        if (isExistingInstall)
        {
            if (hasLegacyMachineEntry)
            {
                string? userApprovedPath = ResolveStartupApprovedRunKeyPath(userRunKeyPath, userStartupApprovedRunKeyPath);
                bool legacyDisabledInMachineApproved = !IsEnabled(
                    effectiveMachineHive,
                    machineRunKeyPath,
                    machineStartupApprovedRunKeyPath);
                bool disabledInUserApproved = userApprovedPath is not null
                    && IsDisabledInStartupApproved(userRootHive, userApprovedPath);

                if (legacyDisabledInMachineApproved || disabledInUserApproved)
                {
                    // Respect the user's Task Manager / Startup Apps disabled state: remove the legacy
                    // HKLM entry without re-enabling auto-start in HKCU (refreshing any existing HKCU
                    // Run path without clearing StartupApproved).
                    if (!string.IsNullOrWhiteSpace(TryGetCommand(userRootHive, userRunKeyPath)))
                    {
                        WriteRunCommandValue(userRootHive, userRunKeyPath.Trim('\\'), installDirectory);
                    }

                    _ = TryRemoveLegacyMachineEntry(
                        effectiveMachineHive,
                        machineRunKeyPath,
                        machineStartupApprovedRunKeyPath);
                }
                else
                {
                    // Write the per-user entry FIRST; only remove the legacy HKLM entry after writing succeeds.
                    SetEnabled(
                        enabled: true,
                        installDirectory,
                        userRootHive,
                        userRunKeyPath,
                        userStartupApprovedRunKeyPath);
                    _ = TryRemoveLegacyMachineEntry(
                        effectiveMachineHive,
                        machineRunKeyPath,
                        machineStartupApprovedRunKeyPath);
                }
            }
            else if (IsEnabled(userRootHive, userRunKeyPath, userStartupApprovedRunKeyPath))
            {
                SetEnabled(
                    enabled: true,
                    installDirectory,
                    userRootHive,
                    userRunKeyPath,
                    userStartupApprovedRunKeyPath);
            }
            else if (!string.IsNullOrWhiteSpace(TryGetCommand(userRootHive, userRunKeyPath)))
            {
                // User kept the HKCU Run value but disabled it via Windows Task Manager / Startup Apps:
                // refresh the executable path without clearing their StartupApproved disabled flag.
                WriteRunCommandValue(userRootHive, userRunKeyPath.Trim('\\'), installDirectory);
            }

            return;
        }

        if (enableAutoStartOnFreshInstall)
        {
            SetEnabled(
                enabled: true,
                installDirectory,
                userRootHive,
                userRunKeyPath,
                userStartupApprovedRunKeyPath);
        }

        if (hasLegacyMachineEntry)
        {
            _ = TryRemoveLegacyMachineEntry(
                effectiveMachineHive,
                machineRunKeyPath,
                machineStartupApprovedRunKeyPath);
        }
    }

    public static void RemoveFromCurrentAndLoadedUsers(bool includeCurrentUser = true)
    {
        if (includeCurrentUser)
        {
            TryRemoveBestEffort(Registry.CurrentUser, RunRegistryPath, StartupApprovedRunRegistryPath);
        }

        try
        {
            string[] userHiveNames = Registry.Users.GetSubKeyNames();
            for (int i = 0; i < userHiveNames.Length; i++)
            {
                string hiveName = userHiveNames[i];
                if (string.IsNullOrWhiteSpace(hiveName)
                    || hiveName.StartsWith(".DEFAULT", StringComparison.OrdinalIgnoreCase)
                    || hiveName.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                TryRemoveBestEffort(
                    Registry.Users,
                    $@"{hiveName}\{RunRegistryPath}",
                    $@"{hiveName}\{StartupApprovedRunRegistryPath}");
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            // Best-effort cleanup across loaded user hives.
        }
    }

    private static void WriteRunCommandValue(RegistryKey targetHive, string normalizedRunKeyPath, string installDirectory)
    {
        string command = BuildRunCommand(installDirectory);
        using RegistryKey key = targetHive.CreateSubKey(normalizedRunKeyPath, writable: true)
            ?? throw new InvalidOperationException($"Failed to open or create auto-start key '{normalizedRunKeyPath}'.");
        key.SetValue(ValueName, command, RegistryValueKind.String);
    }

    private static string? ResolveStartupApprovedRunKeyPath(string runKeyPath, string? startupApprovedRunKeyPath)
    {
        if (!string.IsNullOrWhiteSpace(startupApprovedRunKeyPath))
        {
            return startupApprovedRunKeyPath.Trim('\\');
        }

        return string.Equals(runKeyPath.Trim('\\'), RunRegistryPath, StringComparison.OrdinalIgnoreCase)
            ? StartupApprovedRunRegistryPath
            : null;
    }

    private static bool IsDisabledInStartupApproved(RegistryKey targetHive, string approvedKeyPath)
    {
        try
        {
            using RegistryKey? approvedKey = targetHive.OpenSubKey(approvedKeyPath, writable: false);
            return approvedKey?.GetValue(ValueName) is byte[] data
                && data.Length > 0
                && (data[0] & 1) != 0;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return false;
        }
    }

    private static void TryDeleteStartupApprovedEntryBestEffort(RegistryKey targetHive, string approvedKeyPath)
    {
        try
        {
            using RegistryKey? approvedKey = targetHive.OpenSubKey(approvedKeyPath, writable: true);
            approvedKey?.DeleteValue(ValueName, throwOnMissingValue: false);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            // Best-effort cleanup of Windows StartupApproved state.
        }
    }

    private static void TryRemoveBestEffort(
        RegistryKey rootHive,
        string runKeyPath,
        string? startupApprovedRunKeyPath)
    {
        try
        {
            Remove(rootHive, runKeyPath, startupApprovedRunKeyPath);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            // Ignore inaccessible hives during best-effort cleanup.
        }
    }
}
